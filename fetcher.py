"""Fetch and enrich defensive vulnerability intelligence from upstream feeds."""

from __future__ import annotations

import datetime
import math
import time
from typing import Any

import requests

from config import EPSS_API_URL, KEV_API_URL, NVD_API_URL, get_nvd_headers
from models import Vulnerability


class ThreatFeedError(RuntimeError):
    """An upstream threat feed failed; partial snapshots must not be presented."""

    def __init__(self, source: str, message: str, partial_count: int = 0):
        self.source = source
        self.partial_count = partial_count
        detail = f"{source} feed unavailable: {message}"
        if partial_count:
            detail += (
                f" {partial_count} record(s) were fetched before the failure; "
                "the incomplete snapshot was discarded."
            )
        super().__init__(detail)


def _expect_mapping(payload: Any, source: str) -> dict:
    if not isinstance(payload, dict):
        raise ThreatFeedError(source, "upstream response was not a JSON object.")
    return payload


def extract_vendor(cve_data: dict) -> str:
    """Extract the first concrete CPE vendor value when available."""
    configurations = cve_data.get("configurations", [])
    if not isinstance(configurations, list):
        return "Unknown"

    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        for node in configuration.get("nodes", []):
            if not isinstance(node, dict):
                continue
            for cpe in node.get("cpeMatch", []):
                if not isinstance(cpe, dict):
                    continue
                criteria = cpe.get("criteria", "")
                if not isinstance(criteria, str):
                    continue
                parts = criteria.split(":")
                if len(parts) > 3 and parts[3] not in {"*", "-"}:
                    return parts[3].capitalize()
    return "Unknown"


def _parse_nvd_vulnerability(item: Any) -> Vulnerability:
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("A vulnerability entry is missing its CVE object.")

    cve = item["cve"]
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not cve_id:
        raise ValueError("A vulnerability entry is missing its CVE identifier.")

    descriptions = cve.get("descriptions", [])
    description = "No English description available."
    if isinstance(descriptions, list):
        for entry in descriptions:
            if (
                isinstance(entry, dict)
                and entry.get("lang") == "en"
                and isinstance(entry.get("value"), str)
            ):
                description = entry["value"]
                break

    score = None
    severity = "UNKNOWN"
    metrics = cve.get("metrics", {})
    if isinstance(metrics, dict):
        for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_entries = metrics.get(metric_name, [])
            if not isinstance(metric_entries, list) or not metric_entries:
                continue
            first = metric_entries[0]
            if not isinstance(first, dict):
                continue
            cvss_data = first.get("cvssData", {})
            if not isinstance(cvss_data, dict):
                continue
            score = cvss_data.get("baseScore")
            severity = str(
                cvss_data.get("baseSeverity")
                or first.get("baseSeverity")
                or "UNKNOWN"
            ).upper()
            break

    return Vulnerability(
        cve_id=cve_id,
        description=description,
        severity=severity,
        cvss_score=score,
        vendor=extract_vendor(cve),
    )


def fetch_recent_cves(days_back: int = 30, max_limit: int = 1000) -> list[Vulnerability]:
    """Fetch all requested NVD pages or raise; never return a partial snapshot."""
    if isinstance(days_back, bool) or not isinstance(days_back, int) or not 1 <= days_back <= 120:
        raise ValueError("days_back must be an integer between 1 and 120.")
    if isinstance(max_limit, bool) or not isinstance(max_limit, int) or max_limit < 1:
        raise ValueError("max_limit must be a positive integer.")

    end_date = datetime.datetime.now(datetime.timezone.utc)
    start_date = end_date - datetime.timedelta(days=days_back)
    date_format = "%Y-%m-%dT%H:%M:%S.000Z"

    vulnerabilities: list[Vulnerability] = []
    start_index = 0
    results_per_page = min(500, max_limit)
    total_results: int | None = None

    while start_index < max_limit and (total_results is None or start_index < total_results):
        params = {
            "pubStartDate": start_date.strftime(date_format),
            "pubEndDate": end_date.strftime(date_format),
            "startIndex": start_index,
            "resultsPerPage": results_per_page,
        }

        try:
            response = requests.get(
                NVD_API_URL,
                params=params,
                headers=get_nvd_headers(),
                timeout=15,
            )
            response.raise_for_status()
            payload = _expect_mapping(response.json(), "NVD")
        except ThreatFeedError:
            raise
        except (requests.RequestException, ValueError, TypeError) as exc:
            raise ThreatFeedError("NVD", str(exc), len(vulnerabilities)) from exc

        raw_vulnerabilities = payload.get("vulnerabilities")
        reported_total = payload.get("totalResults")
        if (
            not isinstance(raw_vulnerabilities, list)
            or isinstance(reported_total, bool)
            or not isinstance(reported_total, int)
            or reported_total < 0
        ):
            raise ThreatFeedError(
                "NVD",
                "response schema is missing a valid vulnerabilities list or totalResults value.",
                len(vulnerabilities),
            )

        total_results = reported_total
        if not raw_vulnerabilities:
            if start_index < min(total_results, max_limit):
                raise ThreatFeedError(
                    "NVD",
                    "pagination returned an empty page before the requested result range was complete.",
                    len(vulnerabilities),
                )
            break

        remaining = max_limit - len(vulnerabilities)
        page_items = raw_vulnerabilities[:remaining]
        try:
            vulnerabilities.extend(_parse_nvd_vulnerability(item) for item in page_items)
        except (TypeError, ValueError, KeyError) as exc:
            raise ThreatFeedError("NVD", f"invalid vulnerability record: {exc}", len(vulnerabilities)) from exc

        start_index += len(raw_vulnerabilities)
        if start_index >= total_results or len(vulnerabilities) >= max_limit:
            break

        time.sleep(1 if "apiKey" in get_nvd_headers() else 6)

    return vulnerabilities


def fetch_kev_list() -> set[str]:
    """Fetch the KEV catalogue; a failed request is not an empty catalogue."""
    try:
        response = requests.get(KEV_API_URL, timeout=10)
        response.raise_for_status()
        payload = _expect_mapping(response.json(), "CISA KEV")
    except ThreatFeedError:
        raise
    except (requests.RequestException, ValueError, TypeError) as exc:
        raise ThreatFeedError("CISA KEV", str(exc)) from exc

    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ThreatFeedError("CISA KEV", "response schema is missing the vulnerabilities list.")

    identifiers = set()
    for item in vulnerabilities:
        if not isinstance(item, dict) or not isinstance(item.get("cveID"), str):
            raise ThreatFeedError("CISA KEV", "response contains a malformed vulnerability record.")
        identifiers.add(item["cveID"])
    return identifiers


def enrich_with_epss(cves: list[Vulnerability]) -> dict[str, float]:
    """Fetch EPSS scores in batches; raise on transport or schema failure."""
    if not cves:
        return {}

    epss_scores: dict[str, float] = {}
    for index in range(0, len(cves), 100):
        batch = cves[index:index + 100]
        cve_ids = ",".join(cve.cve_id for cve in batch)
        try:
            response = requests.get(
                EPSS_API_URL,
                params={"cve": cve_ids},
                timeout=10,
            )
            response.raise_for_status()
            payload = _expect_mapping(response.json(), "FIRST EPSS")
        except ThreatFeedError:
            raise
        except (requests.RequestException, ValueError, TypeError) as exc:
            raise ThreatFeedError("FIRST EPSS", str(exc)) from exc

        records = payload.get("data")
        if not isinstance(records, list):
            raise ThreatFeedError("FIRST EPSS", "response schema is missing the data list.")

        for item in records:
            if not isinstance(item, dict) or not isinstance(item.get("cve"), str):
                raise ThreatFeedError("FIRST EPSS", "response contains a malformed score record.")
            try:
                score = float(item["epss"])
            except (KeyError, TypeError, ValueError) as exc:
                raise ThreatFeedError("FIRST EPSS", "response contains a non-numeric EPSS score.") from exc
            if not math.isfinite(score) or not 0.0 <= score <= 1.0:
                raise ThreatFeedError("FIRST EPSS", "response contains an EPSS score outside [0, 1].")
            epss_scores[item["cve"]] = score

        if index + 100 < len(cves):
            time.sleep(0.1)

    return epss_scores


def calculate_composite_risk(
    cvss: float | None,
    epss: float | None,
    is_kev: bool,
) -> int | None:
    """Return a composite only when both weighted inputs are available."""
    if is_kev:
        return 100
    if cvss is None or epss is None:
        return None

    cvss_val = float(cvss)
    epss_val = float(epss)
    if not math.isfinite(cvss_val) or not 0.0 <= cvss_val <= 10.0:
        return None
    if not math.isfinite(epss_val) or not 0.0 <= epss_val <= 1.0:
        return None

    return min(100, int((cvss_val * 4) + (epss_val * 100 * 0.6)))


def get_enriched_cves(days_back: int = 30, limit: int = 1000) -> list[Vulnerability]:
    """Build an all-sources snapshot; any source failure aborts the snapshot."""
    cves = fetch_recent_cves(days_back, limit)
    kev_list = fetch_kev_list()
    epss_map = enrich_with_epss(cves)

    for cve in cves:
        cve.is_kev = cve.cve_id in kev_list
        cve.epss_score = epss_map.get(cve.cve_id)
        cve.composite_risk = calculate_composite_risk(
            cve.cvss_score,
            cve.epss_score,
            cve.is_kev,
        )

    return cves
