"""Normalized security finding schemas."""

from __future__ import annotations

from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    """Canonical finding severity levels ordered from highest to lowest."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def base_weight(self) -> float:
        """Return the deterministic baseline risk weight for this severity."""
        return _SEVERITY_WEIGHTS[self]


_SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 4.0,
    Severity.LOW: 1.5,
    Severity.INFO: 0.2,
}


class Confidence(StrEnum):
    """Scanner confidence level for a finding."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def multiplier(self) -> float:
        """Return confidence scaling factor for MVP scoring."""
        return _CONFIDENCE_MULTIPLIERS[self]


_CONFIDENCE_MULTIPLIERS: dict[Confidence, float] = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.85,
    Confidence.LOW: 0.6,
}


class FindingLocation(BaseModel):
    """Normalized source, artifact, or package location of a finding."""

    model_config = ConfigDict(extra="forbid")

    asset_path: str = Field(min_length=1, max_length=1024)
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    symbol: str | None = Field(default=None, max_length=512)
    package_purl: str | None = Field(default=None, max_length=512)


class NormalizedFinding(BaseModel):
    """Scanner-agnostic representation of a security finding."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: str(uuid4()))
    fingerprint: str = Field(min_length=16, max_length=128)
    relocation_key: str = Field(min_length=16, max_length=128)
    scanner: str = Field(min_length=1, max_length=128)
    rule_id: str = Field(min_length=1, max_length=256)
    cwe_ids: list[str] = Field(default_factory=list)
    cve_id: str | None = Field(default=None, max_length=64)
    title: str = Field(min_length=1, max_length=512)
    message: str = Field(default="", max_length=8192)
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    location: FindingLocation
    raw_snippet_redacted: str | None = Field(default=None, max_length=4096)
    suppressed: bool = False
    suppression_reason: str | None = Field(default=None, max_length=1024)
    metadata: dict[str, str | int | float | bool] = Field(default_factory=dict)

    @property
    def risk_score(self) -> float:
        """Compute deterministic MVP finding risk contribution."""
        if self.suppressed:
            return 0.0
        return round(self.severity.base_weight * self.confidence.multiplier, 3)
