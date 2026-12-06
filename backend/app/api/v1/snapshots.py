"""Security snapshot ingestion and query endpoints."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from backend.app.api.deps import get_app_settings, get_db
from backend.app.config import Settings
from backend.app.db.repositories import SnapshotRepository
from backend.app.services.ingestion_service import IngestionService, ResourceNotFoundError
from engine.ingestion import IngestionValidationError
from engine.models.snapshot import SecuritySnapshot

router = APIRouter(prefix="/snapshots", tags=["snapshots"])


class IngestSnapshotRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=128)
    report: dict[str, Any]
    report_format: Literal["sarif", "json"] | None = None
    source_commit_sha: str | None = Field(default=None, max_length=64)
    branch: str | None = Field(default=None, max_length=256)


@router.post("/ingest", response_model=SecuritySnapshot, status_code=status.HTTP_201_CREATED)
def ingest_snapshot(
    payload: IngestSnapshotRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> SecuritySnapshot:
    """Ingest a JSON/SARIF report payload into an immutable SecuritySnapshot."""
    service = IngestionService(db, settings)
    try:
        return service.ingest_dict(
            project_id=payload.project_id,
            report_payload=payload.report,
            report_format=payload.report_format,
            source_commit_sha=payload.source_commit_sha,
            branch=payload.branch,
        )
    except ResourceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except IngestionValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc


@router.post("/upload", response_model=SecuritySnapshot, status_code=status.HTTP_201_CREATED)
async def upload_snapshot_file(
    project_id: str = Form(...),
    file: UploadFile = File(...),
    report_format: Literal["sarif", "json"] | None = Form(default=None),
    source_commit_sha: str | None = Form(default=None),
    branch: str | None = Form(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> SecuritySnapshot:
    """Upload a local SARIF/JSON report file into an immutable SecuritySnapshot."""
    raw_bytes = await file.read(settings.max_report_bytes + 1)
    if len(raw_bytes) > settings.max_report_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=(
                f"Uploaded file exceeds maximum allowed size "
                f"({settings.max_report_bytes} bytes)."
            ),
        )

    service = IngestionService(db, settings)
    try:
        return await run_in_threadpool(
            service.ingest_bytes,
            project_id=project_id,
            raw_bytes=raw_bytes,
            report_format=report_format,
            source_commit_sha=source_commit_sha,
            branch=branch,
        )
    except ResourceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except IngestionValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc


@router.get("", response_model=list[SecuritySnapshot])
def list_snapshots(
    project_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[SecuritySnapshot]:
    """List ingested snapshots chronologically, optionally filtered by project_id."""
    return SnapshotRepository(db).list_for_project(project_id=project_id)


@router.get("/{snapshot_id}", response_model=SecuritySnapshot)
def get_snapshot(snapshot_id: str, db: Session = Depends(get_db)) -> SecuritySnapshot:
    """Fetch a single SecuritySnapshot by ID."""
    snapshot = SnapshotRepository(db).get(snapshot_id)
    if snapshot is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Snapshot not found: {snapshot_id}",
        )
    return snapshot
