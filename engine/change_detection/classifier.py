"""Deterministic classification rules for temporal finding transitions."""

from __future__ import annotations

from engine.models.delta import DeltaChangeType
from engine.models.finding import NormalizedFinding


def classify_matched_finding(
    baseline_finding: NormalizedFinding,
    target_finding: NormalizedFinding,
    *,
    relocated: bool,
) -> tuple[DeltaChangeType, str | None]:
    """Classify a finding matched between baseline (t0) and target (t1)."""
    if target_finding.suppressed:
        return DeltaChangeType.SUPPRESSED, target_finding.suppression_reason

    if relocated:
        from_line = baseline_finding.location.start_line
        to_line = target_finding.location.start_line
        return (
            DeltaChangeType.PERSISTING_RELOCATED,
            f"Relocated from line {from_line} to line {to_line}.",
        )

    if baseline_finding.severity != target_finding.severity:
        return (
            DeltaChangeType.PERSISTING,
            f"Severity changed: {baseline_finding.severity.value} "
            f"-> {target_finding.severity.value}.",
        )

    return DeltaChangeType.PERSISTING, None


def classify_unmatched_target(
    target_finding: NormalizedFinding,
    *,
    previously_resolved: bool,
) -> tuple[DeltaChangeType, int, str | None]:
    """Classify a finding present in target (t1) but absent in baseline (t0)."""
    if target_finding.suppressed:
        return DeltaChangeType.SUPPRESSED, 0, target_finding.suppression_reason

    if previously_resolved:
        return (
            DeltaChangeType.REGRESSED,
            1,
            "Previously disappeared/resolved finding reappeared in target snapshot.",
        )

    return DeltaChangeType.NEW, 0, None
