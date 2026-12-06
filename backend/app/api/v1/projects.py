"""Project scope endpoints."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from backend.app.api.deps import get_db
from backend.app.db.repositories import ProjectRepository
from engine.models.snapshot import ProjectScope

router = APIRouter(prefix="/projects", tags=["projects"])


class CreateProjectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    environment: Literal["local", "staging", "prod"] = "local"
    criticality_tier: int = Field(default=3, ge=1, le=5)


@router.post("", response_model=ProjectScope, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: CreateProjectRequest,
    db: Session = Depends(get_db),
) -> ProjectScope:
    """Create a new ProjectScope."""
    repo = ProjectRepository(db)
    if repo.get_by_name(payload.name) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Project with name {payload.name!r} already exists.",
        )
    scope = ProjectScope(
        name=payload.name,
        environment=payload.environment,
        criticality_tier=payload.criticality_tier,
    )
    return repo.create(scope)


@router.get("", response_model=list[ProjectScope])
def list_projects(db: Session = Depends(get_db)) -> list[ProjectScope]:
    """List all tracked ProjectScopes."""
    return ProjectRepository(db).list_all()


@router.get("/{project_id}", response_model=ProjectScope)
def get_project(project_id: str, db: Session = Depends(get_db)) -> ProjectScope:
    """Retrieve a single ProjectScope by ID."""
    project = ProjectRepository(db).get(project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project not found: {project_id}",
        )
    return project
