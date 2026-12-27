import datetime
import logging
import math
import re
import time
from typing import Any

import requests

from config import (
    EPSS_API_URL,
    FEED_REQUEST_TIMEOUT,
    KEV_API_URL,
    NVD_API_URL,
    NVD_REQUEST_TIMEOUT,
    get_default_headers,
    get_nvd_headers,
)
from models import EnrichedFeedResult, Vulnerability

logger = logging.getLogger(__name__)

NVD_PAGE_SIZE = 500
EPSS_BATCH_SIZE = 100
_CPE_ESCAPE_RE = re.compile(r"\\(.)")


def _format_vendor(raw_vendor: str) -> str:
    """Format a raw CPE vendor token into a readable display label."""
    unescaped = _CPE_ESCAPE_RE.sub(r"\1", raw_vendor).strip()
    if not unescaped or unescaped in {"*", "-"}:
        return ""
    tokens = [token for token in unescaped.replace("_", " ").split() if token]
    if not tokens:
        return ""
    return " ".join(token.capitalize() for token in tokens)


def extract_vendor(cve_data: dict[str, Any] | None) -> str:
    """Extract the first valid vendor name from NVD CPE configurations."""
    if not isinstance(cve_data, dict):
        return "Unknown"

    configurations = cve_data.get("configurations")
    if not isinstance(configurations, list):
        return "Unknown"

    for config in configurations:
        if not isinstance(config, dict):
            continue
        nodes = config.get("nodes")
        if not isinstance(nodes, list):
            continue
        for node in nodes:
            if not isinstance(node, dict):
                continue
            cpe_matches = node.get("cpeMatch")
            if not isinstance(cpe_matches, list):
                continue
            for cpe in cpe_matches:
                if not isinstance(cpe, dict):
                    continue
                criteria = cpe.get("criteria")
                if not isinstance(criteria, str):
                    continue
                parts = criteria.split(":")
                if len(parts) > 3:
                    formatted = _format_vendor(parts[3])
                    if formatted:
                        return formatted
    return "Unknown"


def _severity_from_score(score: float | None) -> str:
    """Derive a standard CVSS severity label from a numeric base score."""
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def _parse_bounded_float(value: Any, low: float, high: float) -> float | None:
    """Convert a value to a finite float within [low, high], or return None."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(numeric):
        return None
    if numeric < low or numeric > high:
        return None
    return numeric


def _extract_cvss(metrics: Any) -> tuple[float | None, str]:
    """Extract CVSS base score and severity across v4.0, v3.1, v3.0, and v2.0 metrics."""
    if not isinstance(metrics, dict):
        return None, "UNKNOWN"

    for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_key)
        if not isinstance(entries, list) or not entries:
            continue

        valid_entries = [
            entry
            for entry in entries
            if isinstance(entry, dict) and isinstance(entry.get("cvssData"), dict)
        ]
        if not valid_entries:
            continue

        # Prefer NVD Primary assessments over Secondary CNA assessments when present.
        ordered = sorted(
            valid_entries,
            key=lambda entry: 0 if entry.get("type") == "Primary" else 1,
        )
        for entry in ordered:
            cvss_data = entry["cvssData"]
            score = _parse_bounded_float(cvss_data.get("baseScore"), 0.0, 10.0)
            raw_severity = cvss_data.get("baseSeverity") or entry.get("baseSeverity")
            if isinstance(raw_severity, str) and raw_severity.strip():
                severity = raw_severity.strip().upper()
            else:
                severity = _severity_from_score(score)
            if score is not None or severity != "UNKNOWN":
                return score, severity

    return None, "UNKNOWN"


def _extract_description(descriptions: Any) -> str:
    """Extract the English CVE description, falling back to any non-empty language."""
    if not isinstance(descriptions, list):
        return "No description."

    fallback: str | None = None
    for entry in descriptions:
        if not isinstance(entry, dict):
            continue
        value = entry.get("value")
        if not isinstance(value, str) or not value.strip():
            continue
        cleaned = value.strip()
        if entry.get("lang") == "en":
            return cleaned
        if fallback is None:
            fallback = cleaned

    return fallback if fallback is not None else "No description."


def _validate_query_bounds(days_back: int, max_limit: int) -> None:
    """Validate NVD query parameters."""
    if isinstance(days_back, bool) or not isinstance(days_back, int) or not 1 <= days_back <= 120:
        raise ValueError("days_back must be between 1 and 120 for NVD publication-date queries.")
    if isinstance(max_limit, bool) or not isinstance(max_limit, int) or max_limit < 0:
        raise ValueError("max_limit must be a non-negative integer.")


def _fetch_nvd_with_metadata(
    days_back: int = 30,
    max_limit: int = 1000,
) -> tuple[list[Vulnerability], bool, int | None, str | None]:
    """Fetch recent NVD CVEs and return (vulnerabilities, is_partial, total_available, error)."""
    _validate_query_bounds(days_back, max_limit)
    if max_limit == 0:
        return [], False, 0, None

    end_date = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
    start_date = end_date - datetime.timedelta(days=days_back)

    vulnerabilities: list[Vulnerability] = []
    seen_ids: set[str] = set()
    start_index = 0
    total_available: int | None = None
    is_partial = False
    nvd_error: str | None = None

    while len(vulnerabilities) < max_limit:
        remaining = max_limit - len(vulnerabilities)
        page_size = min(NVD_PAGE_SIZE, remaining)
        params: dict[str, str | int] = {
            "pubStartDate": start_date.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "pubEndDate": end_date.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "startIndex": start_index,
            "resultsPerPage": page_size,
        }

        headers = get_nvd_headers()
        try:
            response = requests.get(
                NVD_API_URL,
                params=params,
                headers=headers,
                timeout=NVD_REQUEST_TIMEOUT,
            )
            response.raise_for_status()
            data = response.json()
        except (requests.RequestException, ValueError, TypeError) as exc:
            logger.warning("NVD API error at startIndex=%d: %s", start_index, exc)
            nvd_error = str(exc)
            is_partial = True
            break

        if not isinstance(data, dict):
            nvd_error = "Unexpected non-object JSON payload from NVD API."
            logger.warning(nvd_error)
            is_partial = True
            break

        raw_vulns = data.get("vulnerabilities", [])
        if not isinstance(raw_vulns, list):
            nvd_error = "Unexpected NVD payload: 'vulnerabilities' is not a list."
            logger.warning(nvd_error)
            is_partial = True
            break

        if not raw_vulns:
            break

        raw_total = data.get("totalResults")
        if isinstance(raw_total, int) and not isinstance(raw_total, bool) and raw_total >= 0:
            total_available = raw_total

        for item in raw_vulns:
            if len(vulnerabilities) >= max_limit:
                break
            if not isinstance(item, dict):
                continue
            cve = item.get("cve")
            if not isinstance(cve, dict):
                continue

            raw_id = cve.get("id")
            cve_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else "Unknown"
            if cve_id != "Unknown":
                if cve_id in seen_ids:
                    continue
                seen_ids.add(cve_id)

            desc = _extract_description(cve.get("descriptions"))
            score, severity = _extract_cvss(cve.get("metrics"))
            vulnerabilities.append(
                Vulnerability(
                    cve_id=cve_id,
                    description=desc,
                    severity=severity,
                    cvss_score=score,
                    vendor=extract_vendor(cve),
                )
            )

        start_index += len(raw_vulns)
        if len(vulnerabilities) >= max_limit:
            break
        if total_available is not None and start_index >= total_available:
            break

        # Respect NVD API rate limits (higher throughput when apiKey is configured).
        time.sleep(1 if "apiKey" in headers else 6)

    return vulnerabilities, is_partial, total_available, nvd_error


def fetch_recent_cves(days_back: int = 30, max_limit: int = 1000) -> list[Vulnerability]:
    """Fetch recent CVEs published within the last `days_back` days from NVD API v2.0."""
    vulnerabilities, _, _, _ = _fetch_nvd_with_metadata(days_back=days_back, max_limit=max_limit)
    return vulnerabilities


def _fetch_kev_with_error() -> tuple[set[str], str | None]:
    """Fetch CISA KEV CVE IDs along with any upstream error message."""
    try:
        response = requests.get(
            KEV_API_URL,
            headers=get_default_headers(),
            timeout=FEED_REQUEST_TIMEOUT,
        )
        response.raise_for_status()
        payload = response.json()
    except (requests.RequestException, ValueError, TypeError) as exc:
        logger.warning("CISA KEV API error: %s", exc)
        return set(), str(exc)

    if not isinstance(payload, dict):
        error = "Unexpected non-object JSON payload from CISA KEV feed."
        logger.warning(error)
        return set(), error

    raw_vulns = payload.get("vulnerabilities", [])
    if not isinstance(raw_vulns, list):
        error = "Unexpected CISA KEV payload: 'vulnerabilities' is not a list."
        logger.warning(error)
        return set(), error

    kev_ids: set[str] = set()
    for entry in raw_vulns:
        if not isinstance(entry, dict):
            continue
        cve_id = entry.get("cveID")
        if isinstance(cve_id, str) and cve_id.strip():
            kev_ids.add(cve_id.strip())
    return kev_ids, None


def fetch_kev_list() -> set[str]:
    """Fetch the set of CVE IDs listed in the CISA Known Exploited Vulnerabilities catalog."""
    kev_ids, _ = _fetch_kev_with_error()
    return kev_ids


def _enrich_with_epss_with_error(cves: list[Vulnerability]) -> tuple[dict[str, float], str | None]:
    """Fetch FIRST EPSS exploitation probabilities in batches of 100 CVEs."""
    if not cves:
        return {}, None

    unique_ids: list[str] = []
    seen: set[str] = set()
    for cve in cves:
        cve_id = cve.cve_id.strip()
        if not cve_id or cve_id == "Unknown" or cve_id in seen:
            continue
        seen.add(cve_id)
        unique_ids.append(cve_id)

    if not unique_ids:
        return {}, None

    epss_scores: dict[str, float] = {}
    errors: list[str] = []

    for i in range(0, len(unique_ids), EPSS_BATCH_SIZE):
        batch_ids = unique_ids[i : i + EPSS_BATCH_SIZE]
        cve_ids = ",".join(batch_ids)
        try:
            response = requests.get(
                EPSS_API_URL,
                params={"cve": cve_ids},
                headers=get_default_headers(),
                timeout=FEED_REQUEST_TIMEOUT,
            )
            response.raise_for_status()
            payload = response.json()
        except (requests.RequestException, ValueError, TypeError) as exc:
            logger.warning("EPSS API error for batch starting at %d: %s", i, exc)
            errors.append(str(exc))
            payload = None

        if isinstance(payload, dict):
            items = payload.get("data", [])
            if isinstance(items, list):
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    cve_key = item.get("cve")
                    if not isinstance(cve_key, str) or not cve_key.strip():
                        continue
                    parsed_epss = _parse_bounded_float(item.get("epss"), 0.0, 1.0)
                    if parsed_epss is not None:
                        epss_scores[cve_key.strip()] = parsed_epss

        if i + EPSS_BATCH_SIZE < len(unique_ids):
            time.sleep(0.1)

    return epss_scores, ("; ".join(errors) if errors else None)


def enrich_with_epss(cves: list[Vulnerability]) -> dict[str, float]:
    """Return a mapping of CVE ID to EPSS probability (0.0 to 1.0)."""
    epss_scores, _ = _enrich_with_epss_with_error(cves)
    return epss_scores


def calculate_composite_risk(cvss: float | None, epss: float | None, is_kev: bool) -> int:
    """Calculate composite risk score (0-100): KEV=100, else 40% CVSS + 60% EPSS."""
    if is_kev:
        return 100

    cvss_val = 0.0
    if cvss is not None and not isinstance(cvss, bool) and math.isfinite(cvss):
        cvss_val = min(10.0, max(0.0, float(cvss)))

    epss_val = 0.0
    if epss is not None and not isinstance(epss, bool) and math.isfinite(epss):
        epss_val = min(1.0, max(0.0, float(epss)))

    score = (cvss_val * 4.0) + (epss_val * 60.0)
    return max(0, min(100, round(score)))


def _apply_enrichment(
    cves: list[Vulnerability],
    kev_list: set[str],
    epss_map: dict[str, float],
) -> list[Vulnerability]:
    """Annotate Vulnerability instances with KEV status, EPSS score, and composite risk."""
    for cve in cves:
        if cve.cve_id in kev_list:
            cve.is_kev = True
        cve.epss_score = epss_map.get(cve.cve_id)
        cve.composite_risk = calculate_composite_risk(
            cve.cvss_score,
            cve.epss_score,
            cve.is_kev,
        )
    return cves


def get_enriched_cves_with_metadata(days_back: int = 30, limit: int = 1000) -> EnrichedFeedResult:
    """Fetch and enrich CVEs with full provenance, partial-result flag, and source errors."""
    fetched_at = datetime.datetime.now(datetime.UTC)
    cves, is_partial, total_available, nvd_error = _fetch_nvd_with_metadata(
        days_back=days_back,
        max_limit=limit,
    )
    if not cves:
        return EnrichedFeedResult(
            vulnerabilities=[],
            fetched_at=fetched_at,
            is_partial=is_partial,
            total_available=total_available,
            nvd_error=nvd_error,
        )

    kev_list, kev_error = _fetch_kev_with_error()
    epss_map, epss_error = _enrich_with_epss_with_error(cves)
    _apply_enrichment(cves, kev_list, epss_map)

    return EnrichedFeedResult(
        vulnerabilities=cves,
        fetched_at=fetched_at,
        is_partial=is_partial or kev_error is not None or epss_error is not None,
        total_available=total_available,
        nvd_error=nvd_error,
        kev_error=kev_error,
        epss_error=epss_error,
    )


def get_enriched_cves(days_back: int = 30, limit: int = 1000) -> list[Vulnerability]:
    """Fetch recent NVD CVEs and enrich them with CISA KEV and FIRST EPSS intelligence."""
    cves = fetch_recent_cves(days_back, limit)
    if not cves:
        return []

    kev_list = fetch_kev_list()
    epss_map = enrich_with_epss(cves)
    return _apply_enrichment(cves, kev_list, epss_map)
