"""Read-only CVE, OSV dependency, and MITRE ATT&CK adapters."""
from __future__ import annotations

import copy
import datetime as dt
import logging
import re
import threading
import time
from typing import Any, cast
from urllib.parse import urlparse

import requests

from config import (
    FEED_REQUEST_TIMEOUT,
    NVD_API_URL,
    NVD_REQUEST_TIMEOUT,
    get_default_headers,
    get_nvd_headers,
)
from fetcher import (
    _enrich_with_epss_with_error,
    _extract_cvss,
    _extract_description,
    _fetch_kev_with_error,
    calculate_composite_risk,
    extract_vendor,
)
from models import Vulnerability

logger = logging.getLogger(__name__)
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
ATTACK_STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
ALLOWED_HOSTS = frozenset({"services.nvd.nist.gov", "api.osv.dev", "raw.githubusercontent.com"})
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
PACKAGE_PATTERN = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9@._/+\-]{0,199}$")
ECOSYSTEMS = frozenset({"Alpine", "Android", "crates.io", "CRAN", "Debian", "GIT", "Go", "Hex", "Linux", "Maven", "npm", "NuGet", "Packagist", "Pub", "PyPI", "RubyGems", "SwiftURL", "Ubuntu"})
MAX_JSON_BYTES = 5 * 1024 * 1024
MAX_ATTACK_BYTES = 60 * 1024 * 1024
CACHE_TTL_SECONDS = 3600
ATTACK_CACHE_TTL_SECONDS = 86400
_CACHE: dict[str, tuple[float, Any]] = {}
_CACHE_LOCK = threading.RLock()
_ATTACK_CACHE: tuple[float, dict[str, Any]] | None = None

def clear_intelligence_cache() -> None:
    """Clear process-local caches (also used by offline tests)."""
    global _ATTACK_CACHE
    with _CACHE_LOCK:
        _CACHE.clear()
        _ATTACK_CACHE = None

def _cache_get(key: str) -> Any | None:
    with _CACHE_LOCK:
        entry = _CACHE.get(key)
        if entry is None:
            return None
        expires_at, value = entry
        if time.monotonic() >= expires_at:
            _CACHE.pop(key, None)
            return None
        return copy.deepcopy(value)

def _cache_set(key: str, value: Any, ttl: int = CACHE_TTL_SECONDS) -> None:
    with _CACHE_LOCK:
        _CACHE[key] = (time.monotonic() + ttl, copy.deepcopy(value))

def _validate_fixed_target(url: str) -> None:
    """Reject arbitrary hosts, non-HTTPS schemes, credentials, and nonstandard ports."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("Blocked outbound target: approved HTTPS intelligence hosts only.")
    if parsed.port not in (None, 443) or parsed.username or parsed.password:
        raise ValueError("Blocked outbound target: unsafe URL authority.")

def _get_json(url: str, *, params: dict[str, Any] | None = None, headers: dict[str, str] | None = None, timeout: int = FEED_REQUEST_TIMEOUT, max_bytes: int = MAX_JSON_BYTES) -> dict[str, Any]:
    _validate_fixed_target(url)
    response = requests.get(url, params=params, headers=headers or get_default_headers(), timeout=timeout, allow_redirects=False)
    if 300 <= response.status_code < 400:
        raise ValueError("Redirect refused by outbound security policy.")
    response.raise_for_status()
    if len(response.content) > max_bytes:
        raise ValueError("Intelligence response exceeded configured size limit.")
    data = response.json()
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object from intelligence source.")
    return data

def _post_json(url: str, payload: dict[str, Any]) -> dict[str, Any]:
    _validate_fixed_target(url)
    response = requests.post(url, json=payload, headers=get_default_headers(), timeout=FEED_REQUEST_TIMEOUT, allow_redirects=False)
    if 300 <= response.status_code < 400:
        raise ValueError("Redirect refused by outbound security policy.")
    response.raise_for_status()
    if len(response.content) > MAX_JSON_BYTES:
        raise ValueError("Intelligence response exceeded configured size limit.")
    data = response.json()
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object from intelligence source.")
    return data

def _validate_cve_id(cve_id: str) -> str:
    normalized = cve_id.strip().upper() if isinstance(cve_id, str) else ""
    if not CVE_PATTERN.fullmatch(normalized):
        raise ValueError("cve_id must match CVE-YYYY-NNNN.")
    return normalized

def get_cve_intelligence(cve_id: str) -> dict[str, Any]:
    """Use CyberRadar's NVD parser, KEV/EPSS enrichers, and existing score formula."""
    normalized = _validate_cve_id(cve_id)
    key = f"cve:{normalized}"
    cached = _cache_get(key)
    if cached is not None:
        return cast(dict[str, Any], cached)
    fetched_at = dt.datetime.now(dt.UTC).isoformat()
    result: dict[str, Any] = {"schema_version":"1.0.0","cve_id":normalized,"fetched_at":fetched_at,"partial":False,"risk":None,"evidence":[],"sources":{}}
    try:
        nvd = _get_json(NVD_API_URL, params={"cveId":normalized}, headers=get_nvd_headers(), timeout=NVD_REQUEST_TIMEOUT)
        items = nvd.get("vulnerabilities", [])
        if not isinstance(items, list) or not items:
            result["sources"]["nvd"] = {"status":"not_found"}
            result["partial"] = True
            return result
        cve = items[0].get("cve", {}) if isinstance(items[0], dict) else {}
        if not isinstance(cve, dict) or cve.get("id", "").upper() != normalized:
            raise ValueError("NVD returned an unexpected CVE record.")
        cvss, severity = _extract_cvss(cve.get("metrics"))
        vulnerability = Vulnerability(cve_id=normalized, description=_extract_description(cve.get("descriptions")), severity=severity, cvss_score=cvss, vendor=extract_vendor(cve))
        result["sources"]["nvd"] = {"status":"ok"}
        result["evidence"].append({"source":"NVD","url":f"https://nvd.nist.gov/vuln/detail/{normalized}","observed_at":fetched_at,"cvss_score":cvss,"severity":severity})
    except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
        logger.warning("NVD lookup failed for %s: %s", normalized, type(exc).__name__)
        result["sources"]["nvd"] = {"status":"error","error":type(exc).__name__}
        result["partial"] = True
        return result
    kev_ids, kev_error = _fetch_kev_with_error()
    is_kev = normalized in kev_ids
    result["sources"]["cisa_kev"] = {"status":"error" if kev_error else "ok", **({"error":"upstream_unavailable"} if kev_error else {"listed":is_kev})}
    if kev_error:
        result["partial"] = True
    else:
        result["evidence"].append({"source":"CISA KEV","url":"https://www.cisa.gov/known-exploited-vulnerabilities-catalog","observed_at":fetched_at,"listed":is_kev})
    epss_map, epss_error = _enrich_with_epss_with_error([vulnerability])
    epss = epss_map.get(normalized)
    result["sources"]["first_epss"] = {"status":"error" if epss_error else ("ok" if epss is not None else "no_score"), **({"error":"upstream_unavailable"} if epss_error else {})}
    if epss_error:
        result["partial"] = True
    elif epss is not None:
        result["evidence"].append({"source":"FIRST EPSS","url":"https://www.first.org/epss/","observed_at":fetched_at,"probability":epss})
    vulnerability.is_kev = is_kev
    vulnerability.epss_score = epss
    vulnerability.composite_risk = calculate_composite_risk(cvss, epss, is_kev)
    result["risk"] = {"score":vulnerability.composite_risk,"label":"CRITICAL" if is_kev else severity,"scoring_version":"cyberradar-cvss40-epss60-kev100-v1","formula":"KEV => 100; otherwise round(4*CVSS + 60*EPSS), missing values treated as 0","components":{"cvss":cvss,"epss":epss,"is_kev":is_kev}}
    result["vulnerability"] = vulnerability.model_dump(mode="json")
    _cache_set(key, result)
    return result

def _validate_package(package: str, ecosystem: str, version: str) -> tuple[str, str, str]:
    name = package.strip() if isinstance(package, str) else ""
    eco = ecosystem.strip() if isinstance(ecosystem, str) else ""
    ver = version.strip() if isinstance(version, str) else ""
    if not PACKAGE_PATTERN.fullmatch(name):
        raise ValueError("package must be a valid package name (1-200 safe characters).")
    if eco not in ECOSYSTEMS:
        raise ValueError("Unsupported OSV ecosystem.")
    if len(ver) > 128 or any(ord(ch) < 32 for ch in ver):
        raise ValueError("version must be at most 128 printable characters.")
    return name, eco, ver

def scan_dependency(package: str, ecosystem: str, version: str) -> dict[str, Any]:
    """Query OSV.dev for one package version; callers cannot supply a URL."""
    name, eco, ver = _validate_package(package, ecosystem, version)
    key = f"osv:{eco}:{name}:{ver}"
    cached = _cache_get(key)
    if cached is not None:
        return cast(dict[str, Any], cached)
    payload: dict[str, Any] = {"package":{"name":name,"ecosystem":eco}}
    if ver:
        payload["version"] = ver
    fetched_at = dt.datetime.now(dt.UTC).isoformat()
    try:
        data = _post_json(OSV_QUERY_URL, payload)
        vulns = data.get("vulns", [])
        if not isinstance(vulns, list):
            raise ValueError("Unexpected OSV response: vulns must be a list.")
        result = {"schema_version":"1.0.0","status":"ok","source":"OSV.dev","fetched_at":fetched_at,"package":name,"ecosystem":eco,"version":ver or None,"vulnerabilities":vulns}
        _cache_set(key, result)
    except (requests.RequestException, ValueError, TypeError) as exc:
        logger.warning("OSV query failed: %s", type(exc).__name__)
        result = {"schema_version":"1.0.0","status":"error","source":"OSV.dev","fetched_at":fetched_at,"package":name,"ecosystem":eco,"version":ver or None,"vulnerabilities":[],"error":type(exc).__name__}
    return result

def _load_attack_dataset() -> dict[str, Any]:
    global _ATTACK_CACHE
    now = time.monotonic()
    with _CACHE_LOCK:
        if _ATTACK_CACHE and now < _ATTACK_CACHE[0]:
            return copy.deepcopy(_ATTACK_CACHE[1])
    data = _get_json(ATTACK_STIX_URL, timeout=30, max_bytes=MAX_ATTACK_BYTES)
    with _CACHE_LOCK:
        _ATTACK_CACHE = (time.monotonic() + ATTACK_CACHE_TTL_SECONDS, data)
    return data

def map_cve_to_attack(cve_id: str) -> dict[str, Any]:
    """Return only ATT&CK techniques that explicitly reference the CVE in STIX."""
    normalized = _validate_cve_id(cve_id)
    key = f"attack:{normalized}"
    cached = _cache_get(key)
    if cached is not None:
        return cast(dict[str, Any], cached)
    fetched_at = dt.datetime.now(dt.UTC).isoformat()
    try:
        dataset = _load_attack_dataset()
        objects = dataset.get("objects", [])
        matches = []
        for obj in objects if isinstance(objects, list) else []:
            if not isinstance(obj, dict) or obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            description = obj.get("description", "") or ""
            refs = obj.get("external_references", [])
            found = normalized in description.upper()
            if isinstance(refs, list):
                found = found or any(isinstance(ref, dict) and normalized in (str(ref.get("description","")) + " " + str(ref.get("url",""))).upper() for ref in refs)
            if not found:
                continue
            mitre_ref = next((ref for ref in refs if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack"), {})
            matches.append({"technique_id":mitre_ref.get("external_id"),"name":obj.get("name",""),"description":description[:500],"url":mitre_ref.get("url"),"tactics":[phase.get("phase_name") for phase in obj.get("kill_chain_phases",[]) if isinstance(phase,dict) and phase.get("kill_chain_name")=="mitre-attack"]})
        result = {"schema_version":"1.0.0","status":"ok","source":"MITRE ATT&CK Enterprise","fetched_at":fetched_at,"cve_id":normalized,"techniques":matches,"mapping_semantics":"explicit CVE reference in ATT&CK technique description or external reference; not causal attribution"}
        _cache_set(key, result, ATTACK_CACHE_TTL_SECONDS)
    except (requests.RequestException, ValueError, TypeError) as exc:
        logger.warning("ATT&CK mapping failed: %s", type(exc).__name__)
        result = {"schema_version":"1.0.0","status":"error","source":"MITRE ATT&CK Enterprise","fetched_at":fetched_at,"cve_id":normalized,"techniques":[],"error":type(exc).__name__}
    return result
