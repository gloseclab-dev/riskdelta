"""Orchestrates untrusted report validation, engine normalization, and snapshot storage."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from backend.app.config import Settings
from backend.app.db.repositories import ProjectRepository, SnapshotRepository
from engine.ingestion import ingest_report_bytes
from engine.models.snapshot import SecuritySnapshot


class ResourceNotFoundError(LookupError):
    """Raised when a requested project or snapshot does not exist."""


class IngestionService:
    """Service coordinating report ingestion into persisted SecuritySnapshots."""

    def __init__(self, session: Session, settings: Settings) -> None:
        self.projects = ProjectRepository(session)
        self.snapshots = SnapshotRepository(session)
        self.settings = settings

    def ingest_bytes(
        self,
        *,
        project_id: str,
        raw_bytes: bytes,
        report_format: str | None = None,
        source_commit_sha: str | None = None,
        branch: str | None = None,
    ) -> SecuritySnapshot:
        """Validate project ownership, parse report bytes, and persist snapshot."""
        project = self.projects.get(project_id)
        if project is None:
            raise ResourceNotFoundError(f"Project not found: {project_id}")

        snapshot = ingest_report_bytes(
            raw_bytes,
            project_id=project.id,
            report_format=report_format,
            source_commit_sha=source_commit_sha,
            branch=branch,
            max_bytes=self.settings.max_report_bytes,
            max_depth=self.settings.max_json_depth,
        )
        return self.snapshots.create(snapshot)

    def ingest_dict(
        self,
        *,
        project_id: str,
        report_payload: dict[str, Any],
        report_format: str | None = None,
        source_commit_sha: str | None = None,
        branch: str | None = None,
    ) -> SecuritySnapshot:
        """Serialize a JSON dictionary payload and run strict ingestion."""
        raw_bytes = json.dumps(report_payload).encode("utf-8")
        return self.ingest_bytes(
            project_id=project_id,
            raw_bytes=raw_bytes,
            report_format=report_format,
            source_commit_sha=source_commit_sha,
            branch=branch,
        )
