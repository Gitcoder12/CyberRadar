import datetime

from pydantic import BaseModel, Field, field_validator


class Vulnerability(BaseModel):
    """Normalized vulnerability record enriched across NVD, CISA KEV, and FIRST EPSS."""

    cve_id: str
    description: str
    severity: str = "UNKNOWN"
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    epss_score: float | None = Field(default=None, ge=0.0, le=1.0)
    is_kev: bool = False
    vendor: str = "Unknown"
    composite_risk: int = Field(default=0, ge=0, le=100)

    @field_validator("cve_id", mode="before")
    @classmethod
    def _normalize_cve_id(cls, value: object) -> str:
        if isinstance(value, str) and value.strip():
            return value.strip()
        return "Unknown"

    @field_validator("description", mode="before")
    @classmethod
    def _normalize_description(cls, value: object) -> str:
        if isinstance(value, str) and value.strip():
            return value.strip()
        return "No description."

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: object) -> str:
        if isinstance(value, str) and value.strip():
            return value.strip().upper()
        return "UNKNOWN"

    @field_validator("vendor", mode="before")
    @classmethod
    def _normalize_vendor(cls, value: object) -> str:
        if isinstance(value, str) and value.strip():
            return value.strip()
        return "Unknown"


class EnrichedFeedResult(BaseModel):
    """Structured result containing vulnerabilities plus provenance and partial-fetch metadata."""

    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    fetched_at: datetime.datetime = Field(
        default_factory=lambda: datetime.datetime.now(datetime.UTC)
    )
    is_partial: bool = False
    total_available: int | None = None
    nvd_error: str | None = None
    kev_error: str | None = None
    epss_error: str | None = None
