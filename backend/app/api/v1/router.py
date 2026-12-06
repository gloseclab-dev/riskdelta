"""API v1 router aggregation."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.app.api.deps import get_current_user
from backend.app.api.v1 import auth, deltas, health, projects, snapshots

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(health.router)
api_v1_router.include_router(auth.router)

_protected_deps = [Depends(get_current_user)]
api_v1_router.include_router(projects.router, dependencies=_protected_deps)
api_v1_router.include_router(snapshots.router, dependencies=_protected_deps)
api_v1_router.include_router(deltas.router, dependencies=_protected_deps)
