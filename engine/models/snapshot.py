"""Project scope and point-in-time security snapshot schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from engine.models.finding import NormalizedFinding, Severity


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class ProjectScope(BaseModel):
    """Logical project or service boundary tracked over time."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: str(uuid4()), min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=128)
    environment: Literal["local", "staging", "prod"] = "local"
    criticality_tier: int = Field(default=3, ge=1, le=5)
    created_at: datetime = Field(default_factory=utc_now)


class ToolManifest(BaseModel):
    """Provenance record for an ingested security scan report."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    version: str | None = Field(default=None, max_length=64)
    report_format: Literal["sarif", "json"]
    report_sha256: str = Field(min_length=64, max_length=64)


class SecuritySnapshot(BaseModel):
    """Immutable point-in-time security posture snapshot."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: str(uuid4()), min_length=1, max_length=128)
    project_id: str = Field(min_length=1, max_length=128)
    captured_at: datetime = Field(default_factory=utc_now)
    source_commit_sha: str | None = Field(default=None, max_length=64)
    branch: str | None = Field(default=None, max_length=256)
    tool_manifests: list[ToolManifest] = Field(default_factory=list)
    findings: list[NormalizedFinding] = Field(default_factory=list)
    findings_count: int = Field(default=0, ge=0)
    severity_counts: dict[str, int] = Field(default_factory=dict)
    aggregate_risk_score: float = Field(default=0.0, ge=0.0)

    @model_validator(mode="after")
    def _recompute_metrics(self) -> SecuritySnapshot:
        """Keep derived counts and aggregate risk aligned with findings."""
        self.findings_count = len(self.findings)
        counts = {sev.value: 0 for sev in Severity}
        total_risk = 0.0
        for finding in self.findings:
            counts[finding.severity.value] += 1
            total_risk += finding.risk_score
        self.severity_counts = counts
        self.aggregate_risk_score = round(total_risk, 3)
        return self
