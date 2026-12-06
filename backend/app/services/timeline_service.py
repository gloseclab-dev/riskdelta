"""Temporal comparison and timeline aggregation service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.app.db.repositories import ProjectRepository, SnapshotRepository
from backend.app.services.ingestion_service import ResourceNotFoundError
from engine.change_detection import compute_snapshot_delta
from engine.models.delta import TemporalRiskDelta


class TimelineService:
    """Computes temporal deltas and chronological project timelines."""

    def __init__(self, session: Session) -> None:
        self.projects = ProjectRepository(session)
        self.snapshots = SnapshotRepository(session)

    def compare_snapshots(
        self,
        *,
        baseline_snapshot_id: str,
        target_snapshot_id: str,
    ) -> TemporalRiskDelta:
        """Compare two persisted snapshots and return their TemporalRiskDelta."""
        baseline = self.snapshots.get(baseline_snapshot_id)
        if baseline is None:
            raise ResourceNotFoundError(f"Baseline snapshot not found: {baseline_snapshot_id}")

        target = self.snapshots.get(target_snapshot_id)
        if target is None:
            raise ResourceNotFoundError(f"Target snapshot not found: {target_snapshot_id}")

        hist_fps, hist_relocs = self.snapshots.get_historical_resolved(
            baseline.project_id, baseline
        )
        return compute_snapshot_delta(
            baseline,
            target,
            historical_resolved_fingerprints=hist_fps,
            historical_resolved_relocation_keys=hist_relocs,
        )

    def get_project_timeline(self, project_id: str) -> list[TemporalRiskDelta]:
        """Compute sequential deltas across all snapshots of a project."""
        project = self.projects.get(project_id)
        if project is None:
            raise ResourceNotFoundError(f"Project not found: {project_id}")

        snapshots = sorted(
            self.snapshots.list_for_project(project_id=project_id),
            key=lambda snap: (snap.captured_at, snap.id),
        )
        if len(snapshots) < 2:
            return []

        deltas: list[TemporalRiskDelta] = []
        prior_fps: set[str] = set()
        prior_relocs: set[str] = set()

        for idx in range(1, len(snapshots)):
            baseline = snapshots[idx - 1]
            target = snapshots[idx]
            baseline_fps = {f.fingerprint for f in baseline.findings}
            baseline_relocs = {f.relocation_key for f in baseline.findings}
            resolved_fps = prior_fps - baseline_fps
            resolved_relocs = prior_relocs - baseline_relocs

            deltas.append(
                compute_snapshot_delta(
                    baseline,
                    target,
                    historical_resolved_fingerprints=resolved_fps,
                    historical_resolved_relocation_keys=resolved_relocs,
                )
            )
            prior_fps.update(baseline_fps)
            prior_relocs.update(baseline_relocs)

        return deltas
