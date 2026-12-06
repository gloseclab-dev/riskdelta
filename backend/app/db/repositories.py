"""Database repositories mapping ORM rows to canonical engine models."""

from __future__ import annotations

import json

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from backend.app.db.models import ProjectRecord, SnapshotRecord
from engine.models.finding import NormalizedFinding
from engine.models.snapshot import ProjectScope, SecuritySnapshot, ToolManifest


class ProjectRepository:
    """Persistence operations for ProjectScope."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def create(self, project: ProjectScope) -> ProjectScope:
        record = ProjectRecord(
            id=project.id,
            name=project.name,
            environment=project.environment,
            criticality_tier=project.criticality_tier,
            created_at=project.created_at,
        )
        self.session.add(record)
        self.session.commit()
        self.session.refresh(record)
        return self._to_domain(record)

    def get(self, project_id: str) -> ProjectScope | None:
        record = self.session.get(ProjectRecord, project_id)
        return self._to_domain(record) if record else None

    def get_by_name(self, name: str) -> ProjectScope | None:
        stmt = select(ProjectRecord).where(ProjectRecord.name == name)
        record = self.session.scalar(stmt)
        return self._to_domain(record) if record else None

    def list_all(self) -> list[ProjectScope]:
        stmt = select(ProjectRecord).order_by(
            ProjectRecord.created_at.asc(),
            ProjectRecord.id.asc(),
        )
        return [self._to_domain(row) for row in self.session.scalars(stmt).all()]

    @staticmethod
    def _to_domain(record: ProjectRecord) -> ProjectScope:
        return ProjectScope(
            id=record.id,
            name=record.name,
            environment=record.environment,
            criticality_tier=record.criticality_tier,
            created_at=record.created_at,
        )


class SnapshotRepository:
    """Persistence operations for immutable SecuritySnapshot records."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def create(self, snapshot: SecuritySnapshot) -> SecuritySnapshot:
        record = SnapshotRecord(
            id=snapshot.id,
            project_id=snapshot.project_id,
            captured_at=snapshot.captured_at,
            source_commit_sha=snapshot.source_commit_sha,
            branch=snapshot.branch,
            tool_manifests_json=json.dumps(
                [m.model_dump(mode="json") for m in snapshot.tool_manifests]
            ),
            findings_json=json.dumps([f.model_dump(mode="json") for f in snapshot.findings]),
            findings_count=snapshot.findings_count,
            severity_counts_json=json.dumps(snapshot.severity_counts),
            aggregate_risk_score=snapshot.aggregate_risk_score,
        )
        self.session.add(record)
        self.session.commit()
        self.session.refresh(record)
        return self._to_domain(record)

    def get(self, snapshot_id: str) -> SecuritySnapshot | None:
        record = self.session.get(SnapshotRecord, snapshot_id)
        return self._to_domain(record) if record else None

    def list_for_project(self, project_id: str | None = None) -> list[SecuritySnapshot]:
        stmt = select(SnapshotRecord).order_by(
            SnapshotRecord.captured_at.asc(),
            SnapshotRecord.id.asc(),
        )
        if project_id is not None:
            stmt = stmt.where(SnapshotRecord.project_id == project_id)
        return [self._to_domain(row) for row in self.session.scalars(stmt).all()]

    def get_historical_resolved(
        self, project_id: str, baseline: SecuritySnapshot
    ) -> tuple[set[str], set[str]]:
        """Identify fingerprints & relocation keys resolved prior to baseline."""
        stmt = (
            select(SnapshotRecord)
            .where(
                SnapshotRecord.project_id == project_id,
                or_(
                    SnapshotRecord.captured_at < baseline.captured_at,
                    and_(
                        SnapshotRecord.captured_at == baseline.captured_at,
                        SnapshotRecord.id < baseline.id,
                    ),
                ),
            )
            .order_by(SnapshotRecord.captured_at.asc(), SnapshotRecord.id.asc())
        )
        prior_snapshots = [self._to_domain(row) for row in self.session.scalars(stmt).all()]
        baseline_fps = {f.fingerprint for f in baseline.findings}
        baseline_relocs = {f.relocation_key for f in baseline.findings}

        prior_fps: set[str] = set()
        prior_relocs: set[str] = set()
        for snap in prior_snapshots:
            for finding in snap.findings:
                prior_fps.add(finding.fingerprint)
                prior_relocs.add(finding.relocation_key)

        return prior_fps - baseline_fps, prior_relocs - baseline_relocs

    @staticmethod
    def _to_domain(record: SnapshotRecord) -> SecuritySnapshot:
        manifests = [
            ToolManifest.model_validate(item)
            for item in json.loads(record.tool_manifests_json)
        ]
        findings = [
            NormalizedFinding.model_validate(item)
            for item in json.loads(record.findings_json)
        ]
        return SecuritySnapshot(
            id=record.id,
            project_id=record.project_id,
            captured_at=record.captured_at,
            source_commit_sha=record.source_commit_sha,
            branch=record.branch,
            tool_manifests=manifests,
            findings=findings,
        )
