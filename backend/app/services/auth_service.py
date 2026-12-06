"""Local-first authentication, scrypt hashing, session lifecycle, and rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from backend.app.config import Settings
from backend.app.db.models import SessionRecord, UserRecord

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 32 * 1024 * 1024


class InvalidCredentialsError(ValueError):
    """Raised when username or password verification fails."""


class RateLimitExceededError(ValueError):
    """Raised when too many failed login attempts occur within the time window."""

    def __init__(self, retry_after_sec: int) -> None:
        super().__init__(
            f"Too many failed login attempts. Try again in {retry_after_sec} seconds."
        )
        self.retry_after_sec = retry_after_sec


@dataclass(frozen=True)
class AuthenticatedUser:
    """Authenticated user context attached to verified requests."""

    id: str
    username: str
    is_default_password: bool
    session_id: str


def hash_password(password: str) -> str:
    """Hash a password with stdlib hashlib.scrypt and a 16-byte random salt."""
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False

    computed = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=_SCRYPT_MAXMEM,
        dklen=len(expected),
    )
    return hmac.compare_digest(computed, expected)


def hash_session_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of an opaque session token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class LoginRateLimiter:
    """Thread-safe in-memory sliding-window brute-force limiter."""

    def __init__(self, *, max_attempts: int = 5, window_sec: int = 60) -> None:
        self.max_attempts = max_attempts
        self.window_sec = window_sec
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        bucket = self._failures[key]
        cutoff = now - self.window_sec
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        return bucket

    def check_allowed(self, key: str) -> None:
        """Raise RateLimitExceededError if key has hit max failed attempts."""
        now = time.monotonic()
        with self._lock:
            bucket = self._prune(key, now)
            if len(bucket) >= self.max_attempts:
                retry_after = max(1, int(self.window_sec - (now - bucket[0])) + 1)
                raise RateLimitExceededError(retry_after_sec=retry_after)

    def record_failure(self, key: str) -> None:
        """Record a failed login timestamp for key."""
        now = time.monotonic()
        with self._lock:
            bucket = self._prune(key, now)
            bucket.append(now)

    def reset(self, key: str) -> None:
        """Clear failed login history after a successful authentication."""
        with self._lock:
            self._failures.pop(key, None)


def seed_default_user(session_factory: sessionmaker[Session], settings: Settings) -> None:
    """Seed the initial default user on startup if no users exist yet."""
    with session_factory() as session:
        existing = session.scalar(select(UserRecord.id).limit(1))
        if existing is not None:
            return

        now = datetime.now(UTC)
        user = UserRecord(
            id=str(uuid4()),
            username=settings.default_user.strip(),
            password_hash=hash_password(settings.default_password),
            is_default_password=True,
            created_at=now,
            updated_at=now,
        )
        session.add(user)
        session.commit()


class AuthService:
    """Handles login, session resolution/revocation, and password updates."""

    def __init__(self, session: Session, settings: Settings) -> None:
        self.session = session
        self.settings = settings

    def login(self, *, username: str, password: str) -> tuple[AuthenticatedUser, str, datetime]:
        """Verify credentials and issue a new revocable session token."""
        user = self.session.scalar(
            select(UserRecord).where(UserRecord.username == username.strip())
        )
        if user is None or not verify_password(password, user.password_hash):
            raise InvalidCredentialsError("Invalid username or password.")

        raw_token = secrets.token_urlsafe(32)
        now = datetime.now(UTC)
        expires_at = now + timedelta(hours=self.settings.session_ttl_hours)

        session_record = SessionRecord(
            id=str(uuid4()),
            user_id=user.id,
            token_hash=hash_session_token(raw_token),
            expires_at=expires_at,
            created_at=now,
        )
        self.session.add(session_record)
        self.session.commit()

        return (
            AuthenticatedUser(
                id=user.id,
                username=user.username,
                is_default_password=user.is_default_password,
                session_id=session_record.id,
            ),
            raw_token,
            expires_at,
        )

    def resolve_session(self, raw_token: str) -> AuthenticatedUser | None:
        """Resolve a valid, non-expired session token to an AuthenticatedUser."""
        token_hash = hash_session_token(raw_token)
        record = self.session.scalar(
            select(SessionRecord).where(SessionRecord.token_hash == token_hash)
        )
        if record is None:
            return None

        now = datetime.now(UTC)
        if record.expires_at <= now:
            self.session.delete(record)
            self.session.commit()
            return None

        user = self.session.get(UserRecord, record.user_id)
        if user is None:
            return None

        return AuthenticatedUser(
            id=user.id,
            username=user.username,
            is_default_password=user.is_default_password,
            session_id=record.id,
        )

    def logout(self, raw_token: str | None) -> None:
        """Delete the session corresponding to raw_token if it exists."""
        if not raw_token:
            return
        token_hash = hash_session_token(raw_token)
        self.session.execute(
            delete(SessionRecord).where(SessionRecord.token_hash == token_hash)
        )
        self.session.commit()

    def change_password(
        self,
        *,
        user_id: str,
        current_session_id: str,
        current_password: str,
        new_password: str,
    ) -> AuthenticatedUser:
        """Verify current password, update hash, and revoke all other sessions."""
        user = self.session.get(UserRecord, user_id)
        if user is None or not verify_password(current_password, user.password_hash):
            raise InvalidCredentialsError("Current password is incorrect.")

        user.password_hash = hash_password(new_password)
        user.is_default_password = False
        user.updated_at = datetime.now(UTC)

        # Revoke all other sessions for this user while preserving the current session
        self.session.execute(
            delete(SessionRecord).where(
                SessionRecord.user_id == user.id,
                SessionRecord.id != current_session_id,
            )
        )
        self.session.commit()
        self.session.refresh(user)

        return AuthenticatedUser(
            id=user.id,
            username=user.username,
            is_default_password=user.is_default_password,
            session_id=current_session_id,
        )
