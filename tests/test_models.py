"""Unit tests for models.py using synthetic test fixtures."""

import datetime

import pytest
from pydantic import ValidationError

from models import EnrichedFeedResult, Vulnerability


def test_vulnerability_normalizes_fields_and_defaults() -> None:
    vuln = Vulnerability(
        cve_id="  CVE-2026-0001  ",
        description="  Synthetic test vulnerability.  ",
        severity="  high ",
        vendor="   ",
    )
    assert vuln.cve_id == "CVE-2026-0001"
    assert vuln.description == "Synthetic test vulnerability."
    assert vuln.severity == "HIGH"
    assert vuln.vendor == "Unknown"
    assert vuln.cvss_score is None
    assert vuln.epss_score is None
    assert vuln.is_kev is False
    assert vuln.composite_risk == 0


def test_vulnerability_enforces_score_bounds() -> None:
    with pytest.raises(ValidationError):
        Vulnerability(cve_id="CVE-2026-0002", description="desc", severity="HIGH", cvss_score=10.5)

    with pytest.raises(ValidationError):
        Vulnerability(cve_id="CVE-2026-0003", description="desc", severity="HIGH", epss_score=1.2)

    with pytest.raises(ValidationError):
        Vulnerability(
            cve_id="CVE-2026-0004",
            description="desc",
            severity="CRITICAL",
            composite_risk=101,
        )


def test_enriched_feed_result_defaults_to_utc_timestamp() -> None:
    result = EnrichedFeedResult()
    assert result.vulnerabilities == []
    assert result.is_partial is False
    assert result.fetched_at.tzinfo == datetime.UTC
    assert result.nvd_error is None
    assert result.kev_error is None
    assert result.epss_error is None
