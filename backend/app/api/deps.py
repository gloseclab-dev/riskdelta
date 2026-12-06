"""FastAPI dependency injection providers."""

from __future__ import annotations

from collections.abc import Generator

from fastapi import Request
from sqlalchemy.orm import Session

from backend.app.config import Settings, get_settings


def get_app_settings(request: Request) -> Settings:
    """Return app-scoped settings if attached, otherwise cached defaults."""
    settings: Settings | None = getattr(request.app.state, "settings", None)
    return settings or get_settings()


def get_db(request: Request) -> Generator[Session, None, None]:
    """Yield a scoped SQLAlchemy Session per request."""
    session_factory = request.app.state.session_factory
    session: Session = session_factory()
    try:
        yield session
    finally:
        session.close()
