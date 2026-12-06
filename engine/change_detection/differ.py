"""Temporal snapshot differ comparing S_t0 (baseline) to S_t1 (target)."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Literal

from engine.change_detection.classifier import classify_matched_finding, classify_unmatched_target
from engine.models.delta import (
    DeltaChangeType,
    DeltaSummaryCounts,
    FindingDelta,
    TemporalRiskDelta,
)
from engine.models.finding import NormalizedFinding
from engine.models.snapshot import SecuritySnapshot


def _determine_verification_status(
    counts: DeltaSummaryCounts,
    net_risk_delta: float,
) -> Literal[
    "clean_no_change",
    "regression_detected",
    "unverified_disappearance",
    "risk_increased",
    "mixed",
]:
    if counts.regressed > 0:
        return "regression_detected"
    if (
        counts.new == 0
        and counts.disappeared_unverified == 0
        and counts.remediated_proven == 0
        and net_risk_delta == 0.0
    ):
        return "clean_no_change"
    if counts.disappeared_unverified > 0 and counts.new == 0:
        return "unverified_disappearance"
    if net_risk_delta > 0:
        return "risk_increased"
    return "mixed"


def _increment_count(counts: DeltaSummaryCounts, change_type: DeltaChangeType) -> None:
    attr_map = {
        DeltaChangeType.NEW: "new",
        DeltaChangeType.PERSISTING: "persisting",
        DeltaChangeType.PERSISTING_RELOCATED: "persisting_relocated",
        DeltaChangeType.REGRESSED: "regressed",
        DeltaChangeType.DISAPPEARED_UNVERIFIED: "disappeared_unverified",
        DeltaChangeType.REMEDIATED_PROVEN: "remediated_proven",
        DeltaChangeType.SUPPRESSED: "suppressed",
    }
    field = attr_map[change_type]
    setattr(counts, field, getattr(counts, field) + 1)


def compute_snapshot_delta(
    baseline: SecuritySnapshot,
    target: SecuritySnapshot,
    *,
    historical_resolved_fingerprints: set[str] | None = None,
    historical_resolved_relocation_keys: set[str] | None = None,
) -> TemporalRiskDelta:
    """Compute a deterministic TemporalRiskDelta between baseline (t0) and target (t1)."""
    if baseline.project_id != target.project_id:
        raise ValueError(
            f"Cannot diff snapshots from different projects: "
            f"{baseline.project_id!r} != {target.project_id!r}"
        )

    resolved_fps = historical_resolved_fingerprints or set()
    resolved_relocs = historical_resolved_relocation_keys or set()

    baseline_by_fp: dict[str, deque[NormalizedFinding]] = defaultdict(deque)
    for finding in baseline.findings:
        baseline_by_fp[finding.fingerprint].append(finding)

    finding_deltas: list[FindingDelta] = []
    unmatched_targets: list[NormalizedFinding] = []

    # Pass 1: Exact primary fingerprint matches
    for t_finding in target.findings:
        queue = baseline_by_fp.get(t_finding.fingerprint)
        if queue:
            b_finding = queue.popleft()
            change_type, notes = classify_matched_finding(
                b_finding, t_finding, relocated=False
            )
            finding_deltas.append(
                FindingDelta(
                    fingerprint=t_finding.fingerprint,
                    change_type=change_type,
                    rule_id=t_finding.rule_id,
                    title=t_finding.title,
                    asset_path=t_finding.location.asset_path,
                    severity_before=b_finding.severity,
                    severity_after=t_finding.severity,
                    risk_contribution_delta=round(t_finding.risk_score - b_finding.risk_score, 3),
                    notes=notes,
                )
            )
        else:
            unmatched_targets.append(t_finding)

    # Collect remaining unmatched baseline findings and index by relocation_key
    unmatched_baseline_by_reloc: dict[str, deque[NormalizedFinding]] = defaultdict(deque)
    for queue in baseline_by_fp.values():
        while queue:
            b_finding = queue.popleft()
            unmatched_baseline_by_reloc[b_finding.relocation_key].append(b_finding)

    still_unmatched_targets: list[NormalizedFinding] = []

    # Pass 2: Line-shift relocation fallback via relocation_key
    for t_finding in unmatched_targets:
        reloc_queue = unmatched_baseline_by_reloc.get(t_finding.relocation_key)
        if reloc_queue:
            b_finding = reloc_queue.popleft()
            change_type, notes = classify_matched_finding(
                b_finding, t_finding, relocated=True
            )
            finding_deltas.append(
                FindingDelta(
                    fingerprint=t_finding.fingerprint,
                    matched_baseline_fingerprint=b_finding.fingerprint,
                    change_type=change_type,
                    rule_id=t_finding.rule_id,
                    title=t_finding.title,
                    asset_path=t_finding.location.asset_path,
                    severity_before=b_finding.severity,
                    severity_after=t_finding.severity,
                    risk_contribution_delta=round(t_finding.risk_score - b_finding.risk_score, 3),
                    relocated_from_line=b_finding.location.start_line,
                    relocated_to_line=t_finding.location.start_line,
                    notes=notes,
                )
            )
        else:
            still_unmatched_targets.append(t_finding)

    # Pass 3: Remaining target findings are NEW, REGRESSED, or SUPPRESSED
    for t_finding in still_unmatched_targets:
        was_resolved = (
            t_finding.fingerprint in resolved_fps
            or t_finding.relocation_key in resolved_relocs
        )
        change_type, recurrence_count, notes = classify_unmatched_target(
            t_finding, previously_resolved=was_resolved
        )
        finding_deltas.append(
            FindingDelta(
                fingerprint=t_finding.fingerprint,
                change_type=change_type,
                rule_id=t_finding.rule_id,
                title=t_finding.title,
                asset_path=t_finding.location.asset_path,
                severity_before=None,
                severity_after=t_finding.severity,
                risk_contribution_delta=t_finding.risk_score,
                recurrence_count=recurrence_count,
                notes=notes,
            )
        )

    # Pass 4: Remaining baseline findings disappeared without proof (Milestone 1)
    remaining_baseline: list[NormalizedFinding] = []
    for reloc_queue in unmatched_baseline_by_reloc.values():
        while reloc_queue:
            remaining_baseline.append(reloc_queue.popleft())

    for b_finding in remaining_baseline:
        finding_deltas.append(
            FindingDelta(
                fingerprint=b_finding.fingerprint,
                change_type=DeltaChangeType.DISAPPEARED_UNVERIFIED,
                rule_id=b_finding.rule_id,
                title=b_finding.title,
                asset_path=b_finding.location.asset_path,
                severity_before=b_finding.severity,
                severity_after=None,
                risk_contribution_delta=round(-b_finding.risk_score, 3),
                notes="Absent in target snapshot without attached remediation evidence.",
            )
        )

    # Deterministic ordering for reproducible output
    finding_deltas.sort(key=lambda d: (d.change_type.value, d.asset_path, d.rule_id, d.fingerprint))

    counts = DeltaSummaryCounts()
    for item in finding_deltas:
        _increment_count(counts, item.change_type)

    elapsed = max(0.0, (target.captured_at - baseline.captured_at).total_seconds())
    net_delta = round(target.aggregate_risk_score - baseline.aggregate_risk_score, 3)

    return TemporalRiskDelta(
        project_id=target.project_id,
        baseline_snapshot_id=baseline.id,
        target_snapshot_id=target.id,
        time_elapsed_sec=elapsed,
        baseline_risk_score=baseline.aggregate_risk_score,
        target_risk_score=target.aggregate_risk_score,
        net_risk_delta=net_delta,
        counts=counts,
        finding_deltas=finding_deltas,
        verification_status=_determine_verification_status(counts, net_delta),
    )
