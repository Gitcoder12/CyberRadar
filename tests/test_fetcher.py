"""Regression tests for complete, source-aware CyberRadar snapshots."""

import unittest
from unittest.mock import Mock, patch

import requests

from fetcher import (
    ThreatFeedError,
    calculate_composite_risk,
    enrich_with_epss,
    fetch_kev_list,
    fetch_recent_cves,
)
from models import Vulnerability


def cve_record(cve_id):
    return {
        "cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": f"Description for {cve_id}"}],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "cvssData": {
                            "baseScore": 8.8,
                            "baseSeverity": "HIGH",
                        }
                    }
                ]
            },
        }
    }


def response(payload):
    result = Mock()
    result.raise_for_status.return_value = None
    result.json.return_value = payload
    return result


class ThreatFeedCompletenessTests(unittest.TestCase):
    @patch("fetcher.time.sleep")
    @patch("fetcher.requests.get")
    def test_nvd_second_page_failure_discards_partial_snapshot(self, get, _sleep):
        get.side_effect = [
            response({
                "totalResults": 3,
                "vulnerabilities": [cve_record("CVE-2026-0001"), cve_record("CVE-2026-0002")],
            }),
            requests.Timeout("NVD timed out"),
        ]

        with self.assertRaises(ThreatFeedError) as raised:
            fetch_recent_cves(days_back=7, max_limit=3)

        self.assertEqual(raised.exception.source, "NVD")
        self.assertEqual(raised.exception.partial_count, 2)
        self.assertIn("incomplete snapshot was discarded", str(raised.exception))

    @patch("fetcher.requests.get")
    def test_nvd_complete_page_returns_records(self, get):
        get.return_value = response({
            "totalResults": 2,
            "vulnerabilities": [cve_record("CVE-2026-0001"), cve_record("CVE-2026-0002")],
        })

        records = fetch_recent_cves(days_back=7, max_limit=10)

        self.assertEqual([item.cve_id for item in records], ["CVE-2026-0001", "CVE-2026-0002"])
        self.assertEqual(records[0].cvss_score, 8.8)

    @patch("fetcher.requests.get")
    def test_nvd_schema_failure_is_not_reported_as_empty_results(self, get):
        get.return_value = response({"totalResults": "unknown"})

        with self.assertRaises(ThreatFeedError) as raised:
            fetch_recent_cves(days_back=7, max_limit=10)

        self.assertEqual(raised.exception.source, "NVD")

    @patch("fetcher.requests.get")
    def test_kev_transport_failure_does_not_become_empty_catalogue(self, get):
        get.side_effect = requests.ConnectionError("CISA unavailable")

        with self.assertRaises(ThreatFeedError) as raised:
            fetch_kev_list()

        self.assertEqual(raised.exception.source, "CISA KEV")

    @patch("fetcher.requests.get")
    def test_kev_schema_failure_is_explicit(self, get):
        get.return_value = response({"unexpected": []})

        with self.assertRaises(ThreatFeedError) as raised:
            fetch_kev_list()

        self.assertEqual(raised.exception.source, "CISA KEV")

    @patch("fetcher.requests.get")
    def test_epss_transport_failure_is_explicit(self, get):
        get.side_effect = requests.Timeout("EPSS unavailable")
        cves = [Vulnerability(cve_id="CVE-2026-0001", description="test", severity="HIGH")]

        with self.assertRaises(ThreatFeedError) as raised:
            enrich_with_epss(cves)

        self.assertEqual(raised.exception.source, "FIRST EPSS")

    @patch("fetcher.requests.get")
    def test_epss_out_of_range_score_is_rejected(self, get):
        get.return_value = response({
            "data": [{"cve": "CVE-2026-0001", "epss": "1.5"}]
        })
        cves = [Vulnerability(cve_id="CVE-2026-0001", description="test", severity="HIGH")]

        with self.assertRaises(ThreatFeedError):
            enrich_with_epss(cves)

    def test_missing_required_risk_input_produces_no_composite_score(self):
        self.assertIsNone(calculate_composite_risk(9.8, None, False))
        self.assertIsNone(calculate_composite_risk(None, 0.9, False))
        self.assertEqual(calculate_composite_risk(9.8, None, True), 100)

    def test_model_allows_unscored_risk(self):
        item = Vulnerability(
            cve_id="CVE-2026-0001",
            description="Test CVE",
            severity="HIGH",
            cvss_score=8.8,
            epss_score=None,
            composite_risk=None,
        )

        self.assertIsNone(item.composite_risk)


if __name__ == "__main__":
    unittest.main()
