"""Offline unit and integration tests for fetcher.py using clearly labelled synthetic fixtures."""

from typing import Any
from unittest.mock import MagicMock

import pytest
import requests

import fetcher
from models import Vulnerability


def _mock_response(
    payload: Any,
    status_code: int = 200,
    http_error: Exception | None = None,
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    if http_error is not None:
        resp.raise_for_status.side_effect = http_error
    else:
        resp.raise_for_status.return_value = None
    resp.json.return_value = payload
    return resp


def _synthetic_nvd_item(
    cve_id: str,
    *,
    description: str = "Synthetic vulnerability description.",
    cvss_v31: float | None = 8.1,
    severity: str = "HIGH",
    vendor_cpe: str = "cpe:2.3:a:microsoft:exchange_server:2019:*:*:*:*:*:*:*",
) -> dict[str, Any]:
    metrics: dict[str, Any] = {}
    if cvss_v31 is not None:
        metrics["cvssMetricV31"] = [
            {
                "type": "Primary",
                "cvssData": {"baseScore": cvss_v31, "baseSeverity": severity},
            }
        ]
    return {
        "cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": description}],
            "metrics": metrics,
            "configurations": [{"nodes": [{"cpeMatch": [{"criteria": vendor_cpe}]}]}],
        }
    }


class TestExtractVendor:
    def test_extracts_standard_vendor(self) -> None:
        cve = {
            "configurations": [
                {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:apache:http_server:2.4"}]}]}
            ]
        }
        assert fetcher.extract_vendor(cve) == "Apache"

    def test_formats_underscores_and_escapes(self) -> None:
        cve = {
            "configurations": [
                {
                    "nodes": [
                        {"cpeMatch": [{"criteria": r"cpe:2.3:a:palo\_alto_networks:pan-os:11.0"}]}
                    ]
                }
            ]
        }
        assert fetcher.extract_vendor(cve) == "Palo Alto Networks"

    def test_skips_null_wildcards_and_malformed_entries(self) -> None:
        cve = {
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"criteria": None},
                                {"criteria": "cpe:2.3:a:*:product:1.0"},
                                {"criteria": "cpe:2.3:a:-:product:1.0"},
                                {"criteria": "cpe:2.3:a::product:1.0"},
                                {"criteria": "cpe:2.3:a:cisco:ios_xe:17.9"},
                            ]
                        }
                    ]
                }
            ]
        }
        assert fetcher.extract_vendor(cve) == "Cisco"

    def test_handles_missing_or_invalid_structures(self) -> None:
        assert fetcher.extract_vendor(None) == "Unknown"
        assert fetcher.extract_vendor({}) == "Unknown"
        assert fetcher.extract_vendor({"configurations": None}) == "Unknown"


class TestCompositeRisk:
    def test_kev_always_scores_100(self) -> None:
        assert fetcher.calculate_composite_risk(cvss=2.0, epss=0.01, is_kev=True) == 100
        assert fetcher.calculate_composite_risk(cvss=None, epss=None, is_kev=True) == 100

    def test_weighted_scoring_and_precision(self) -> None:
        # 40% CVSS (7.5 * 4 = 30) + 60% EPSS (0.5 * 60 = 30) = 60
        assert fetcher.calculate_composite_risk(cvss=7.5, epss=0.5, is_kev=False) == 60
        # IEEE-754 float check: 5.5*4 + 0.7*60 = 22.0 + 42.0 = 64 (must not truncate to 63)
        assert fetcher.calculate_composite_risk(cvss=5.5, epss=0.7, is_kev=False) == 64

    def test_clamps_out_of_range_and_non_finite_values(self) -> None:
        assert fetcher.calculate_composite_risk(cvss=-5.0, epss=-1.0, is_kev=False) == 0
        assert fetcher.calculate_composite_risk(cvss=99.0, epss=99.0, is_kev=False) == 100
        assert (
            fetcher.calculate_composite_risk(cvss=float("nan"), epss=float("inf"), is_kev=False)
            == 0
        )
        assert fetcher.calculate_composite_risk(cvss=None, epss=None, is_kev=False) == 0


class TestFetchRecentCves:
    @pytest.mark.parametrize("bad_days", [0, -1, 121, True, False])
    def test_rejects_invalid_days_back(self, bad_days: Any) -> None:
        with pytest.raises(ValueError, match="days_back"):
            fetcher.fetch_recent_cves(days_back=bad_days)

    @pytest.mark.parametrize("bad_limit", [-1, True, False])
    def test_rejects_invalid_max_limit(self, bad_limit: Any) -> None:
        with pytest.raises(ValueError, match="max_limit"):
            fetcher.fetch_recent_cves(days_back=7, max_limit=bad_limit)

    def test_zero_max_limit_makes_no_http_calls(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mock_get = MagicMock()
        monkeypatch.setattr(fetcher.requests, "get", mock_get)
        assert fetcher.fetch_recent_cves(days_back=7, max_limit=0) == []
        mock_get.assert_not_called()

    def test_respects_exact_max_limit_and_clamps_page_size(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        calls: list[dict[str, Any]] = []

        def fake_get(
            _url: str, *, params: dict[str, Any], headers: dict[str, str], timeout: int
        ) -> MagicMock:
            calls.append(dict(params))
            items = [_synthetic_nvd_item(f"CVE-2026-000{i}") for i in range(1, 6)]
            return _mock_response({"totalResults": 100, "vulnerabilities": items})

        monkeypatch.setattr(fetcher.requests, "get", fake_get)
        monkeypatch.setattr(fetcher.time, "sleep", MagicMock())

        results = fetcher.fetch_recent_cves(days_back=7, max_limit=3)
        assert len(results) == 3
        assert calls[0]["resultsPerPage"] == 3
        assert [v.cve_id for v in results] == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]

    def test_multi_page_pagination_advances_by_actual_count_and_deduplicates(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pages = [
            {
                "totalResults": 4,
                "vulnerabilities": [
                    _synthetic_nvd_item("CVE-2026-0001"),
                    _synthetic_nvd_item("CVE-2026-0002"),
                ],
            },
            {
                "totalResults": 4,
                "vulnerabilities": [
                    _synthetic_nvd_item("CVE-2026-0002"),  # duplicate across page boundary
                    _synthetic_nvd_item("CVE-2026-0003"),
                ],
            },
        ]
        seen_start_indices: list[int] = []
        sleep_calls: list[float] = []

        def fake_get(
            _url: str, *, params: dict[str, Any], headers: dict[str, str], timeout: int
        ) -> MagicMock:
            seen_start_indices.append(params["startIndex"])
            return _mock_response(pages[len(seen_start_indices) - 1])

        monkeypatch.setattr(fetcher.requests, "get", fake_get)
        monkeypatch.setattr(fetcher.time, "sleep", sleep_calls.append)
        monkeypatch.setattr(
            fetcher, "get_nvd_headers", lambda: {"User-Agent": "test", "apiKey": "k"}
        )

        results = fetcher.fetch_recent_cves(days_back=7, max_limit=10)
        assert seen_start_indices == [0, 2]
        assert [v.cve_id for v in results] == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]
        assert sleep_calls == [1]

    def test_handles_cvss_v4_v3_v2_empty_lists_and_missing_descriptions(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        payload = {
            "totalResults": 5,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2026-4000",
                        "descriptions": [{"lang": "es", "value": "Descripcion en espanol"}],
                        "metrics": {
                            "cvssMetricV40": [
                                {
                                    "type": "Primary",
                                    "cvssData": {"baseScore": 9.3, "baseSeverity": "CRITICAL"},
                                }
                            ],
                            "cvssMetricV31": [
                                {
                                    "type": "Primary",
                                    "cvssData": {"baseScore": 8.0, "baseSeverity": "HIGH"},
                                }
                            ],
                        },
                    }
                },
                {
                    "cve": {
                        "id": "CVE-2026-3100",
                        "descriptions": [{"value": "Missing lang key"}],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "type": "Secondary",
                                    "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"},
                                },
                                {
                                    "type": "Primary",
                                    "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"},
                                },
                            ]
                        },
                    }
                },
                {
                    "cve": {
                        "id": "CVE-2026-2000",
                        "descriptions": [],
                        "metrics": {
                            "cvssMetricV31": [],  # empty list previously raised IndexError
                            "cvssMetricV2": [
                                {"baseSeverity": "HIGH", "cvssData": {"baseScore": 7.5}}
                            ],
                        },
                    }
                },
                {
                    "cve": {
                        "id": "CVE-2026-0000",
                        "descriptions": None,
                        "metrics": {"cvssMetricV31": [{"cvssData": None}]},
                    }
                },
            ],
        }
        monkeypatch.setattr(fetcher.requests, "get", lambda *a, **kw: _mock_response(payload))

        results = fetcher.fetch_recent_cves(days_back=7, max_limit=10)
        by_id = {v.cve_id: v for v in results}

        assert by_id["CVE-2026-4000"].cvss_score == 9.3
        assert by_id["CVE-2026-4000"].severity == "CRITICAL"
        assert by_id["CVE-2026-4000"].description == "Descripcion en espanol"

        assert by_id["CVE-2026-3100"].cvss_score == 9.8
        assert by_id["CVE-2026-3100"].severity == "CRITICAL"
        assert by_id["CVE-2026-3100"].description == "Missing lang key"

        assert by_id["CVE-2026-2000"].cvss_score == 7.5
        assert by_id["CVE-2026-2000"].severity == "HIGH"
        assert by_id["CVE-2026-2000"].description == "No description."

        assert by_id["CVE-2026-0000"].cvss_score is None
        assert by_id["CVE-2026-0000"].severity == "UNKNOWN"


class TestKevAndEpss:
    def test_fetch_kev_list_survives_malformed_entries(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        payload = {
            "vulnerabilities": [
                {"cveID": "CVE-2026-0001"},
                {"missing_key": "ignored"},
                "not-a-dict",
                {"cveID": "  CVE-2026-0002  "},
            ]
        }
        monkeypatch.setattr(fetcher.requests, "get", lambda *a, **kw: _mock_response(payload))
        assert fetcher.fetch_kev_list() == {"CVE-2026-0001", "CVE-2026-0002"}

    def test_enrich_with_epss_batches_deduplicates_and_uses_params(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        captured_params: list[dict[str, str]] = []
        sleep_calls: list[float] = []

        def fake_get(
            url: str, *, params: dict[str, str], headers: dict[str, str], timeout: int
        ) -> MagicMock:
            assert url == fetcher.EPSS_API_URL
            captured_params.append(params)
            ids = params["cve"].split(",")
            data = [{"cve": cid, "epss": "0.42"} for cid in ids]
            data.append({"cve": "CVE-BAD-NUM", "epss": "not-a-number"})
            data.append({"missing": "cve"})
            return _mock_response({"data": data})

        monkeypatch.setattr(fetcher.requests, "get", fake_get)
        monkeypatch.setattr(fetcher.time, "sleep", sleep_calls.append)

        cves = [
            Vulnerability(cve_id=f"CVE-2026-{i:04d}", description="desc", severity="HIGH")
            for i in range(105)
        ]
        # Duplicate and Unknown should be filtered out before calling EPSS.
        cves.append(Vulnerability(cve_id="CVE-2026-0000", description="dup", severity="HIGH"))
        cves.append(Vulnerability(cve_id="Unknown", description="unknown", severity="LOW"))

        scores = fetcher.enrich_with_epss(cves)
        assert len(captured_params) == 2
        assert len(captured_params[0]["cve"].split(",")) == 100
        assert len(captured_params[1]["cve"].split(",")) == 5
        assert sleep_calls == [0.1]  # sleep only between batches, not after final batch
        assert scores["CVE-2026-0000"] == pytest.approx(0.42)
        assert "CVE-BAD-NUM" not in scores


class TestEndToEndEnrichment:
    def test_get_enriched_cves_full_pipeline_offline(self, monkeypatch: pytest.MonkeyPatch) -> None:
        nvd_payload = {
            "totalResults": 2,
            "vulnerabilities": [
                _synthetic_nvd_item("CVE-2026-1111", cvss_v31=9.8, severity="CRITICAL"),
                _synthetic_nvd_item(
                    "CVE-2026-2222",
                    cvss_v31=7.5,
                    severity="HIGH",
                    vendor_cpe="cpe:2.3:a:apache:tomcat:10",
                ),
            ],
        }
        kev_payload = {"vulnerabilities": [{"cveID": "CVE-2026-1111"}]}
        epss_payload = {
            "data": [
                {"cve": "CVE-2026-1111", "epss": "0.95"},
                {"cve": "CVE-2026-2222", "epss": "0.50"},
            ]
        }

        def fake_get(url: str, **kwargs: Any) -> MagicMock:
            if url == fetcher.NVD_API_URL:
                return _mock_response(nvd_payload)
            if url == fetcher.KEV_API_URL:
                return _mock_response(kev_payload)
            if url == fetcher.EPSS_API_URL:
                return _mock_response(epss_payload)
            raise AssertionError(f"Unexpected URL: {url}")

        monkeypatch.setattr(fetcher.requests, "get", fake_get)

        enriched = fetcher.get_enriched_cves(days_back=7, limit=10)
        assert len(enriched) == 2

        kev_cve = enriched[0]
        assert kev_cve.cve_id == "CVE-2026-1111"
        assert kev_cve.is_kev is True
        assert kev_cve.epss_score == pytest.approx(0.95)
        assert kev_cve.composite_risk == 100
        assert kev_cve.vendor == "Microsoft"

        normal_cve = enriched[1]
        assert normal_cve.cve_id == "CVE-2026-2222"
        assert normal_cve.is_kev is False
        assert normal_cve.epss_score == pytest.approx(0.50)
        assert normal_cve.composite_risk == 60
        assert normal_cve.vendor == "Apache"

    def test_get_enriched_cves_skips_kev_and_epss_when_nvd_empty(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        called_urls: list[str] = []

        def fake_get(url: str, **kwargs: Any) -> MagicMock:
            called_urls.append(url)
            return _mock_response({"totalResults": 0, "vulnerabilities": []})

        monkeypatch.setattr(fetcher.requests, "get", fake_get)

        assert fetcher.get_enriched_cves(days_back=7, limit=10) == []
        assert called_urls == [fetcher.NVD_API_URL]

    def test_get_enriched_cves_with_metadata_flags_partial_results(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        nvd_calls = 0

        def fake_get(url: str, **kwargs: Any) -> MagicMock:
            nonlocal nvd_calls
            if url == fetcher.NVD_API_URL:
                nvd_calls += 1
                if nvd_calls == 1:
                    return _mock_response(
                        {
                            "totalResults": 5,
                            "vulnerabilities": [_synthetic_nvd_item("CVE-2026-9999")],
                        }
                    )
                raise requests.Timeout("NVD page 2 timed out")
            if url == fetcher.KEV_API_URL:
                raise requests.ConnectionError("CISA unavailable")
            if url == fetcher.EPSS_API_URL:
                return _mock_response({"data": [{"cve": "CVE-2026-9999", "epss": "0.25"}]})
            raise AssertionError(f"Unexpected URL: {url}")

        monkeypatch.setattr(fetcher.requests, "get", fake_get)
        monkeypatch.setattr(fetcher.time, "sleep", MagicMock())

        result = fetcher.get_enriched_cves_with_metadata(days_back=7, limit=10)
        assert len(result.vulnerabilities) == 1
        assert result.is_partial is True
        assert result.total_available == 5
        assert result.nvd_error is not None and "timed out" in result.nvd_error
        assert result.kev_error is not None and "CISA unavailable" in result.kev_error
        assert result.epss_error is None
        assert result.vulnerabilities[0].epss_score == pytest.approx(0.25)
