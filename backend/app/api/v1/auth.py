"""Local authentication endpoints (login, logout, current user, password change)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from backend.app.api.deps import (
    SESSION_COOKIE_NAME,
    get_app_settings,
    get_current_user,
    get_db,
    get_rate_limiter,
)
from backend.app.config import Settings
from backend.app.services.auth_service import (
    AuthenticatedUser,
    AuthService,
    InvalidCredentialsError,
    LoginRateLimiter,
    RateLimitExceededError,
)

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=8, max_length=256)


class UserResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    username: str
    is_default_password: bool


@router.post("/login", response_model=UserResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    rate_limiter: LoginRateLimiter = Depends(get_rate_limiter),
) -> UserResponse:
    """Authenticate local credentials and set an HttpOnly session cookie."""
    client_key = request.client.host if request.client else "unknown"
    try:
        rate_limiter.check_allowed(client_key)
    except RateLimitExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
            headers={"Retry-After": str(exc.retry_after_sec)},
        ) from exc

    service = AuthService(db, settings)
    try:
        user, raw_token, _expires_at = service.login(
            username=payload.username,
            password=payload.password,
        )
    except InvalidCredentialsError as exc:
        rate_limiter.record_failure(client_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    rate_limiter.reset(client_key)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )
    return UserResponse(
        id=user.id,
        username=user.username,
        is_default_password=user.is_default_password,
    )


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, str]:
    """Revoke the active SQLite session and clear the session cookie."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    AuthService(db, settings).logout(raw_token)
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )
    return {"status": "logged_out"}


@router.get("/me", response_model=UserResponse)
def get_me(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> UserResponse:
    """Return the currently authenticated user's profile and password status."""
    return UserResponse(
        id=current_user.id,
        username=current_user.username,
        is_default_password=current_user.is_default_password,
    )


@router.post("/change-password", response_model=UserResponse)
def change_password(
    payload: ChangePasswordRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> UserResponse:
    """Update the authenticated user's password and revoke all other sessions."""
    service = AuthService(db, settings)
    try:
        updated = service.change_password(
            user_id=current_user.id,
            current_session_id=current_user.session_id,
            current_password=payload.current_password,
            new_password=payload.new_password,
        )
    except InvalidCredentialsError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return UserResponse(
        id=updated.id,
        username=updated.username,
        is_default_password=updated.is_default_password,
    )
