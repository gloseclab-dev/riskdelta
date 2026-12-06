"""Temporal delta comparison and timeline endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from backend.app.api.deps import get_db
from backend.app.services.ingestion_service import ResourceNotFoundError
from backend.app.services.timeline_service import TimelineService
from engine.models.delta import TemporalRiskDelta

router = APIRouter(prefix="/deltas", tags=["deltas"])


class CompareSnapshotsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    baseline_snapshot_id: str = Field(min_length=1, max_length=128)
    target_snapshot_id: str = Field(min_length=1, max_length=128)


@router.post("/compare", response_model=TemporalRiskDelta)
def compare_snapshots_post(
    payload: CompareSnapshotsRequest,
    db: Session = Depends(get_db),
) -> TemporalRiskDelta:
    """Compute a TemporalRiskDelta between baseline (t0) and target (t1) snapshots."""
    service = TimelineService(db)
    try:
        return service.compare_snapshots(
            baseline_snapshot_id=payload.baseline_snapshot_id,
            target_snapshot_id=payload.target_snapshot_id,
        )
    except ResourceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("", response_model=TemporalRiskDelta)
def compare_snapshots_get(
    baseline_id: str = Query(..., min_length=1, max_length=128),
    target_id: str = Query(..., min_length=1, max_length=128),
    db: Session = Depends(get_db),
) -> TemporalRiskDelta:
    """Query-parameter variant for comparing two snapshots."""
    service = TimelineService(db)
    try:
        return service.compare_snapshots(
            baseline_snapshot_id=baseline_id,
            target_snapshot_id=target_id,
        )
    except ResourceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/timeline/{project_id}", response_model=list[TemporalRiskDelta])
def get_project_timeline(
    project_id: str,
    db: Session = Depends(get_db),
) -> list[TemporalRiskDelta]:
    """Return sequential TemporalRiskDeltas across a project's chronological snapshots."""
    service = TimelineService(db)
    try:
        return service.get_project_timeline(project_id)
    except ResourceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
