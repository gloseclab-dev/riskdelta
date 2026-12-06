"""Health and readiness endpoints."""

from __future__ import annotations

from fastapi import APIRouter

from engine import __version__ as engine_version

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check() -> dict[str, str]:
    """Return service health and domain engine version."""
    return {"status": "ok", "engine_version": engine_version}
