"""Local-first SQLite (WAL mode) persistence shared between CLI and API."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from engine.models.finding import NormalizedFinding
from engine.models.snapshot import ProjectScope, SecuritySnapshot, ToolManifest

DEFAULT_DB_PATH = Path(".riskdelta/riskdelta.db")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    environment TEXT NOT NULL,
    criticality_tier INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    captured_at TEXT NOT NULL,
    source_commit_sha TEXT,
    branch TEXT,
    tool_manifests_json TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    findings_count INTEGER NOT NULL,
    severity_counts_json TEXT NOT NULL,
    aggregate_risk_score REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_snapshots_project_captured
    ON snapshots (project_id, captured_at);
"""


def _parse_utc(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class LocalSQLiteStore:
    """Zero-dependency local SQLite WAL store for projects and security snapshots."""

    def __init__(self, db_path: Path = DEFAULT_DB_PATH) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def ensure_project(
        self,
        name_or_id: str,
        *,
        environment: str = "local",
        criticality_tier: int = 3,
    ) -> ProjectScope:
        """Fetch an existing project by id or name, or create one locally."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM projects WHERE id = ? OR name = ?",
                (name_or_id, name_or_id),
            ).fetchone()
            if row is not None:
                return ProjectScope(
                    id=row["id"],
                    name=row["name"],
                    environment=row["environment"],
                    criticality_tier=row["criticality_tier"],
                    created_at=_parse_utc(row["created_at"]),
                )

            project = ProjectScope(
                name=name_or_id,
                environment=environment,
                criticality_tier=criticality_tier,
            )
            conn.execute(
                """
                INSERT INTO projects (id, name, environment, criticality_tier, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    project.id,
                    project.name,
                    project.environment,
                    project.criticality_tier,
                    project.created_at.astimezone(UTC).isoformat(),
                ),
            )
            return project

    def list_projects(self) -> list[ProjectScope]:
        """Return all stored projects ordered by creation time."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM projects ORDER BY created_at ASC, id ASC"
            ).fetchall()
        return [
            ProjectScope(
                id=row["id"],
                name=row["name"],
                environment=row["environment"],
                criticality_tier=row["criticality_tier"],
                created_at=_parse_utc(row["created_at"]),
            )
            for row in rows
        ]

    def save_snapshot(self, snapshot: SecuritySnapshot) -> SecuritySnapshot:
        """Persist an immutable SecuritySnapshot to SQLite."""
        manifests_json = json.dumps(
            [m.model_dump(mode="json") for m in snapshot.tool_manifests]
        )
        findings_json = json.dumps([f.model_dump(mode="json") for f in snapshot.findings])
        severity_counts_json = json.dumps(snapshot.severity_counts)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO snapshots (
                    id, project_id, captured_at, source_commit_sha, branch,
                    tool_manifests_json, findings_json, findings_count,
                    severity_counts_json, aggregate_risk_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.id,
                    snapshot.project_id,
                    snapshot.captured_at.astimezone(UTC).isoformat(),
                    snapshot.source_commit_sha,
                    snapshot.branch,
                    manifests_json,
                    findings_json,
                    snapshot.findings_count,
                    severity_counts_json,
                    snapshot.aggregate_risk_score,
                ),
            )
        return snapshot

    def get_snapshot(self, snapshot_id: str) -> SecuritySnapshot | None:
        """Fetch a single snapshot by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM snapshots WHERE id = ?", (snapshot_id,)
            ).fetchone()
        if row is None:
            return None
        return self._row_to_snapshot(row)

    def list_snapshots(self, project_id: str | None = None) -> list[SecuritySnapshot]:
        """List snapshots chronologically (optionally filtered by project_id)."""
        with self._connect() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM snapshots WHERE project_id = ? "
                    "ORDER BY captured_at ASC, id ASC",
                    (project_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM snapshots ORDER BY captured_at ASC, id ASC"
                ).fetchall()
        return [self._row_to_snapshot(row) for row in rows]

    def get_historical_resolved(
        self, project_id: str, baseline: SecuritySnapshot
    ) -> tuple[set[str], set[str]]:
        """Return fingerprints & relocation keys present before baseline but absent in baseline."""
        snapshots = self.list_snapshots(project_id=project_id)
        baseline_fps = {f.fingerprint for f in baseline.findings}
        baseline_relocs = {f.relocation_key for f in baseline.findings}

        prior_fps: set[str] = set()
        prior_relocs: set[str] = set()
        for snap in snapshots:
            if (snap.captured_at, snap.id) >= (baseline.captured_at, baseline.id):
                continue
            for finding in snap.findings:
                prior_fps.add(finding.fingerprint)
                prior_relocs.add(finding.relocation_key)

        return prior_fps - baseline_fps, prior_relocs - baseline_relocs

    @staticmethod
    def _row_to_snapshot(row: sqlite3.Row) -> SecuritySnapshot:
        manifests = [
            ToolManifest.model_validate(item)
            for item in json.loads(row["tool_manifests_json"])
        ]
        findings = [
            NormalizedFinding.model_validate(item)
            for item in json.loads(row["findings_json"])
        ]
        return SecuritySnapshot(
            id=row["id"],
            project_id=row["project_id"],
            captured_at=_parse_utc(row["captured_at"]),
            source_commit_sha=row["source_commit_sha"],
            branch=row["branch"],
            tool_manifests=manifests,
            findings=findings,
        )
