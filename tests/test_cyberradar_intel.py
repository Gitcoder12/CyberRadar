"""Offline tests for the read-only CVE/OSV/ATT&CK integration."""
from __future__ import annotations

import asyncio
import json
from unittest.mock import MagicMock

import pytest
import requests

import cyberradar_intel as intel


def response(payload: dict, status: int = 200) -> MagicMock:
    item = MagicMock()
    item.status_code = status
    item.content = json.dumps(payload).encode()
    item.json.return_value = payload
    item.raise_for_status.return_value = None
    return item

@pytest.fixture(autouse=True)
def clean_cache() -> None:
    intel.clear_intelligence_cache()

def test_fixed_target_policy_blocks_ssrf_and_non_https() -> None:
    for url in ("http://127.0.0.1/admin","https://127.0.0.1/","https://169.254.169.254/latest/meta-data/","https://attacker.example/collect","file:///etc/passwd"):
        with pytest.raises(ValueError):
            intel._validate_fixed_target(url)

def test_fixed_target_policy_allows_only_known_https_hosts() -> None:
    intel._validate_fixed_target(intel.OSV_QUERY_URL)
    intel._validate_fixed_target(intel.ATTACK_STIX_URL)

def test_cve_lookup_reuses_kev_epss_and_existing_score(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {"vulnerabilities":[{"cve":{"id":"CVE-2026-12345","descriptions":[{"lang":"en","value":"Synthetic test vulnerability"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":2.0,"baseSeverity":"LOW"}}]},"configurations":[]}}]}
    monkeypatch.setattr(intel,"_get_json",lambda *args,**kwargs:payload)
    monkeypatch.setattr(intel,"_fetch_kev_with_error",lambda:({"CVE-2026-12345"},None))
    monkeypatch.setattr(intel,"_enrich_with_epss_with_error",lambda _cves:({"CVE-2026-12345":0.01},None))
    result = intel.get_cve_intelligence("cve-2026-12345")
    assert result["schema_version"] == "1.0.0"
    assert result["risk"]["score"] == 100
    assert result["risk"]["scoring_version"] == "cyberradar-cvss40-epss60-kev100-v1"
    assert result["risk"]["components"]["is_kev"] is True
    assert {item["source"] for item in result["evidence"]} == {"NVD","CISA KEV","FIRST EPSS"}

def test_cve_lookup_reports_partial_source_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {"vulnerabilities":[{"cve":{"id":"CVE-2026-12345","descriptions":[],"metrics":{},"configurations":[]}}]}
    monkeypatch.setattr(intel,"_get_json",lambda *args,**kwargs:payload)
    monkeypatch.setattr(intel,"_fetch_kev_with_error",lambda:(set(),"offline"))
    monkeypatch.setattr(intel,"_enrich_with_epss_with_error",lambda _cves:({},"offline"))
    result = intel.get_cve_intelligence("CVE-2026-12345")
    assert result["partial"] is True
    assert result["sources"]["cisa_kev"]["status"] == "error"
    assert result["sources"]["first_epss"]["status"] == "error"

def test_osv_dependency_query_and_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict] = []
    payload = {"vulns":[{"id":"GHSA-0000-0000-0000"}]}
    def fake_post(url: str, **kwargs: object) -> MagicMock:
        calls.append(kwargs["json"])  # type: ignore[arg-type]
        return response(payload)
    monkeypatch.setattr(intel.requests,"post",fake_post)
    first = intel.scan_dependency("requests","PyPI","2.31.0")
    second = intel.scan_dependency("requests","PyPI","2.31.0")
    assert first["vulnerabilities"] == payload["vulns"]
    assert second == first
    assert len(calls) == 1

def test_osv_rejects_unsupported_ecosystem_and_malformed_package() -> None:
    with pytest.raises(ValueError):
        intel.scan_dependency("requests","UnknownRegistry","1.0")
    with pytest.raises(ValueError):
        intel.scan_dependency("https://127.0.0.1","PyPI","1.0")

def test_osv_partial_failure_is_structured_and_does_not_leak_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise requests.ConnectionError("offline")
    monkeypatch.setattr(intel,"_post_json",fail)
    result = intel.scan_dependency("requests","PyPI","2.31.0")
    assert result["status"] == "error"
    assert "api_key" not in str(result).lower()
    assert "secret" not in str(result).lower()

def test_attack_mapping_uses_explicit_stix_cve_references(monkeypatch: pytest.MonkeyPatch) -> None:
    dataset = {"objects":[{"type":"attack-pattern","name":"Exploit Public-Facing Application","description":"References CVE-2026-12345.","external_references":[{"source_name":"mitre-attack","external_id":"T1190","url":"https://attack.mitre.org/techniques/T1190/"}],"kill_chain_phases":[{"kill_chain_name":"mitre-attack","phase_name":"initial-access"}]}]}
    monkeypatch.setattr(intel,"_load_attack_dataset",lambda:dataset)
    result = intel.map_cve_to_attack("CVE-2026-12345")
    assert result["status"] == "ok"
    assert result["techniques"][0]["technique_id"] == "T1190"
    assert "not causal attribution" in result["mapping_semantics"]

def test_invalid_cve_is_rejected_before_network(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False
    def fail(*args: object, **kwargs: object) -> None:
        nonlocal called
        called = True
        raise AssertionError("network should not be called")
    monkeypatch.setattr(intel,"_get_json",fail)
    with pytest.raises(ValueError):
        intel.get_cve_intelligence("http://127.0.0.1/")
    assert called is False

def test_redirects_are_disabled_for_outbound_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}
    def fake_get(url: str, **kwargs: object) -> MagicMock:
        seen.update(kwargs)
        return response({"ok":True})
    monkeypatch.setattr(intel.requests,"get",fake_get)
    intel._get_json("https://api.osv.dev/v1/test")
    assert seen["allow_redirects"] is False



def test_nvd_api_key_is_sent_but_never_returned(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-54321",
                    "descriptions": [{"lang": "en", "value": "Synthetic secret test"}],
                    "metrics": {},
                    "configurations": [],
                }
            }
        ]
    }
    captured_headers: dict[str, str] = {}

    def fake_get(_url: str, **kwargs: object) -> dict:
        headers = kwargs.get("headers")
        assert isinstance(headers, dict)
        captured_headers.update(headers)
        return payload

    monkeypatch.setattr(intel, "get_nvd_headers", lambda: {
        "User-Agent": "CyberRadar test",
        "apiKey": "do-not-leak-this-key",
    })
    monkeypatch.setattr(intel, "_get_json", fake_get)
    monkeypatch.setattr(intel, "_fetch_kev_with_error", lambda: (set(), None))
    monkeypatch.setattr(
        intel,
        "_enrich_with_epss_with_error",
        lambda _cves: ({"CVE-2026-54321": 0.02}, None),
    )

    result = intel.get_cve_intelligence("CVE-2026-54321")
    assert captured_headers["apiKey"] == "do-not-leak-this-key"
    assert "do-not-leak-this-key" not in json.dumps(result)


def test_mcp_server_registers_only_read_only_intelligence_tools() -> None:
    from mcp_server import mcp

    tools = asyncio.run(mcp.list_tools())
    names = {tool.name for tool in tools}
    assert names == {
        "cyberradar_cve_intelligence",
        "cyberradar_scan_dependency",
        "cyberradar_map_attack",
    }
