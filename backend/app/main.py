"""FastAPI application factory with local-first security defaults."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.app.api.v1.router import api_v1_router
from backend.app.config import Settings, get_settings
from backend.app.db.session import create_session_factory, create_sqlite_engine, init_db
from backend.app.services.auth_service import LoginRateLimiter, seed_default_user
from engine import __version__

_SECURITY_HEADERS: list[tuple[bytes, bytes]] = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
]


class _BodyTooLargeError(BaseException):
    """Internal control-flow signal raised before Starlette spools oversized bodies."""


class SecurityHeadersMiddleware:
    """Pure ASGI middleware appending defensive security response headers."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing_keys = {k.lower() for k, _ in headers}
                for key, val in _SECURITY_HEADERS:
                    if key not in existing_keys:
                        headers.append((key, val))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


class MaxRequestBodyMiddleware:
    """ASGI middleware enforcing body size bounds before multipart/JSON parsing."""

    def __init__(self, app: ASGIApp, *, max_report_bytes: int) -> None:
        self.app = app
        self.max_report_bytes = max_report_bytes

    def _compute_limit(self, headers: list[tuple[bytes, bytes]]) -> int:
        # Allow small framing overhead for multipart boundaries/form fields or JSON envelope
        overhead = min(65_536, max(512, self.max_report_bytes // 10))
        _ = headers
        return self.max_report_bytes + overhead

    @staticmethod
    async def _send_413(send: Send, limit: int) -> None:
        body = json.dumps(
            {"detail": f"Request body exceeds maximum allowed size ({limit} bytes)."}
        ).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            *_SECURITY_HEADERS,
        ]
        await send({"type": "http.response.start", "status": 413, "headers": headers})
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method") not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return

        raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers", []))
        limit = self._compute_limit(raw_headers)

        for key, value in raw_headers:
            if key.lower() == b"content-length":
                try:
                    declared_len = int(value.decode("ascii"))
                except (UnicodeDecodeError, ValueError):
                    break
                if declared_len > limit:
                    await self._send_413(send, limit)
                    return

        received_bytes = 0
        response_started = False

        async def tracked_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        async def limited_receive() -> dict[str, Any]:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                received_bytes += len(chunk)
                if received_bytes > limit:
                    raise _BodyTooLargeError()
            return dict(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _BodyTooLargeError:
            if not response_started:
                await self._send_413(send, limit)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the RISKDELTA FastAPI application."""
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        db_engine = create_sqlite_engine(resolved_settings.db_path)
        init_db(db_engine)
        session_factory = create_session_factory(db_engine)
        seed_default_user(session_factory, resolved_settings)
        app_instance.state.settings = resolved_settings
        app_instance.state.db_engine = db_engine
        app_instance.state.session_factory = session_factory
        app_instance.state.rate_limiter = LoginRateLimiter(
            max_attempts=resolved_settings.auth_rate_limit_max_attempts,
            window_sec=resolved_settings.auth_rate_limit_window_sec,
        )
        try:
            yield
        finally:
            db_engine.dispose()

    app = FastAPI(
        title="RISKDELTA API",
        description="Temporal Security Intelligence Platform — Evidence-driven risk analysis.",
        version=__version__,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Accept"],
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        MaxRequestBodyMiddleware,
        max_report_bytes=resolved_settings.max_report_bytes,
    )

    app.include_router(api_v1_router)
    return app


app = create_app()
