"""Offline Streamlit AppTest end-to-end tests for dashboard.py and app.py (synthetic fixtures)."""

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import streamlit as st
from streamlit.testing.v1 import AppTest

from models import Vulnerability

REPO_ROOT = Path(__file__).resolve().parent.parent
DASHBOARD_PATH = REPO_ROOT / "dashboard.py"
APP_PATH = REPO_ROOT / "app.py"


def _synthetic_vulnerabilities() -> list[Vulnerability]:
    return [
        Vulnerability(
            cve_id="CVE-2026-0001",
            description="Synthetic critical KEV vulnerability.",
            severity="CRITICAL",
            cvss_score=9.8,
            epss_score=0.92,
            is_kev=True,
            vendor="Microsoft",
            composite_risk=100,
        ),
        Vulnerability(
            cve_id="CVE-2026-0002",
            description="Synthetic high non-KEV vulnerability.",
            severity="HIGH",
            cvss_score=7.5,
            epss_score=0.25,
            is_kev=False,
            vendor="Apache",
            composite_risk=45,
        ),
    ]


def test_dashboard_renders_metrics_charts_and_solidifier_offline() -> None:
    st.cache_data.clear()
    with patch("fetcher.get_enriched_cves", return_value=_synthetic_vulnerabilities()):
        at = AppTest.from_file(str(DASHBOARD_PATH)).run()

    assert not at.exception
    metrics = {m.label: m.value for m in at.metric}
    assert metrics == {
        "Total Detected": "2",
        "Known Exploited": "1",
        "Critical Alerts": "1",
        "Unique Vendors": "2",
    }
    assert any("SOLIDIFIER ACTIVE" in err.value for err in at.error)

    # Toggle KEV-only filter and verify metrics narrow cleanly without exceptions.
    at.checkbox[0].set_value(True).run()
    assert not at.exception
    filtered_metrics = {m.label: m.value for m in at.metric}
    assert filtered_metrics["Total Detected"] == "1"
    assert filtered_metrics["Known Exploited"] == "1"


def test_dashboard_handles_empty_fetch_gracefully() -> None:
    st.cache_data.clear()
    with patch("fetcher.get_enriched_cves", return_value=[]):
        at = AppTest.from_file(str(DASHBOARD_PATH)).run()

    assert not at.exception
    assert any("Failed to fetch data" in err.value for err in at.error)


def test_app_renders_all_three_threat_tabs_offline() -> None:
    st.cache_data.clear()

    def fake_get(url: str, **kwargs: Any) -> MagicMock:
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        if "cisa.gov" in url:
            resp.json.return_value = {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2026-0001",
                        "vendorProject": "SyntheticVendor",
                        "product": "SyntheticProduct",
                        "vulnerabilityName": "Synthetic RCE",
                        "dateAdded": "2026-12-01",
                        "shortDescription": "Synthetic test record.",
                    }
                ]
            }
        else:
            resp.json.return_value = [
                {
                    "published": "2026-12-02",
                    "post_title": "Synthetic Org",
                    "group_name": "synthetic_group",
                    "country": "US",
                }
            ]
        return resp

    def fake_post(_url: str, **kwargs: Any) -> MagicMock:
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        resp.json.return_value = {
            "query_status": "ok",
            "urls": [
                {
                    "date_added": "2026-12-02 10:00:00",
                    "url": "http://example.invalid/malware.bin",
                    "threat": "malware_download",
                    "tags": ["synthetic"],
                    "url_status": "online",
                }
            ],
        }
        return resp

    with patch("requests.get", side_effect=fake_get), patch("requests.post", side_effect=fake_post):
        at = AppTest.from_file(str(APP_PATH)).run()

    assert not at.exception
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Total Tracked Exploits"] == "1"
    assert metrics["Latest Exploit Added"] == "2026-12-01"
    assert metrics["Live Malware URLs Displayed"] == "1"
    assert metrics["Recent Victims Listed"] == "1"
