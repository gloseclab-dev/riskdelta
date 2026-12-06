"""FastAPI dependency injection providers."""

from __future__ import annotations

from collections.abc import Generator

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.app.config import Settings, get_settings
from backend.app.services.auth_service import (
    AuthenticatedUser,
    AuthService,
    LoginRateLimiter,
)

SESSION_COOKIE_NAME = "riskdelta_session"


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


def get_rate_limiter(request: Request) -> LoginRateLimiter:
    """Return app-scoped login brute-force rate limiter."""
    limiter: LoginRateLimiter = request.app.state.rate_limiter
    return limiter


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthenticatedUser:
    """Verify the riskdelta_session cookie against SQLite and return the active user."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    user = AuthService(db, settings).resolve_session(raw_token)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session.",
        )
    return user
