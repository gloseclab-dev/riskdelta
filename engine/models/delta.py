"""Temporal delta schemas comparing two security snapshots."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from engine.models.finding import Severity


class DeltaChangeType(StrEnum):
    """Classification of a finding transition between baseline (t0) and target (t1)."""

    NEW = "NEW"
    PERSISTING = "PERSISTING"
    PERSISTING_RELOCATED = "PERSISTING_RELOCATED"
    REGRESSED = "REGRESSED"
    DISAPPEARED_UNVERIFIED = "DISAPPEARED_UNVERIFIED"
    REMEDIATED_PROVEN = "REMEDIATED_PROVEN"
    SUPPRESSED = "SUPPRESSED"


class FindingDelta(BaseModel):
    """Temporal transition record for a single finding across two snapshots."""

    model_config = ConfigDict(extra="forbid")

    fingerprint: str = Field(min_length=16, max_length=128)
    matched_baseline_fingerprint: str | None = Field(default=None, max_length=128)
    change_type: DeltaChangeType
    rule_id: str = Field(min_length=1, max_length=256)
    title: str = Field(min_length=1, max_length=512)
    asset_path: str = Field(min_length=1, max_length=1024)
    severity_before: Severity | None = None
    severity_after: Severity | None = None
    risk_contribution_delta: float
    relocated_from_line: int | None = Field(default=None, ge=1)
    relocated_to_line: int | None = Field(default=None, ge=1)
    recurrence_count: int = Field(default=0, ge=0)
    notes: str | None = Field(default=None, max_length=1024)


class DeltaSummaryCounts(BaseModel):
    """Aggregated counts per DeltaChangeType."""

    model_config = ConfigDict(extra="forbid")

    new: int = Field(default=0, ge=0)
    persisting: int = Field(default=0, ge=0)
    persisting_relocated: int = Field(default=0, ge=0)
    regressed: int = Field(default=0, ge=0)
    disappeared_unverified: int = Field(default=0, ge=0)
    remediated_proven: int = Field(default=0, ge=0)
    suppressed: int = Field(default=0, ge=0)


class TemporalRiskDelta(BaseModel):
    """Complete temporal comparison between baseline S_t0 and target S_t1."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: str(uuid4()))
    project_id: str = Field(min_length=1, max_length=128)
    baseline_snapshot_id: str = Field(min_length=1, max_length=128)
    target_snapshot_id: str = Field(min_length=1, max_length=128)
    computed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    time_elapsed_sec: float = Field(ge=0.0)
    baseline_risk_score: float = Field(ge=0.0)
    target_risk_score: float = Field(ge=0.0)
    net_risk_delta: float
    counts: DeltaSummaryCounts
    finding_deltas: list[FindingDelta] = Field(default_factory=list)
    verification_status: Literal[
        "clean_no_change",
        "regression_detected",
        "unverified_disappearance",
        "risk_increased",
        "mixed",
    ]
