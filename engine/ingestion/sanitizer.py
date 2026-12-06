"""Secret redaction and path traversal sanitization for untrusted reports."""

from __future__ import annotations

import posixpath
import re
from urllib.parse import unquote

_ASSIGNED_KEY_PREFIX = (
    r"\b(?:api_?key|secret_?key|access_?token|auth_?token|"
    r"password|passwd|client_?secret)\b[\"']?\s*[:=]\s*"
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
            re.IGNORECASE,
        ),
    ),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b")),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|github_pat_[A-Za-z0-9_]{20,}"),
    ),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    ),
    (
        "CONNECTION_URI",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/?#]+:[^\s@]+@[^\s\"']+"
        ),
    ),
    (
        "ASSIGNED_SECRET",
        re.compile(
            rf'(?i)({_ASSIGNED_KEY_PREFIX}")((?:\\.|[^"\\])+)(")'
        ),
    ),
    (
        "ASSIGNED_SECRET",
        re.compile(
            rf"(?i)({_ASSIGNED_KEY_PREFIX}')((?:\\.|[^'\\])+)(')"
        ),
    ),
    (
        "ASSIGNED_SECRET",
        re.compile(
            rf"(?i)({_ASSIGNED_KEY_PREFIX})([^\s\"',;}}{{]{{6,}})()"
        ),
    ),
)


class PathSanitizationError(ValueError):
    """Raised when an artifact path attempts directory traversal or unsafe escape."""


def redact_secrets(text: str | None) -> str | None:
    """Scrub high-confidence secrets and credentials before persistence or display."""
    if text is None:
        return None
    redacted = text
    for label, pattern in _SECRET_PATTERNS:
        if label == "ASSIGNED_SECRET":
            redacted = pattern.sub(rf"\1[REDACTED:{label}]\3", redacted)
        else:
            redacted = pattern.sub(f"[REDACTED:{label}]", redacted)
    return redacted


def sanitize_asset_path(raw_path: str) -> str:
    """Normalize an artifact URI/path and reject traversal outside the workspace root."""
    if not raw_path or not raw_path.strip():
        raise PathSanitizationError("Artifact path cannot be empty.")

    cleaned = unquote(raw_path.strip())
    if "\x00" in cleaned:
        raise PathSanitizationError("Artifact path contains null byte.")

    # Strip file:// scheme if provided by SARIF tools, then inspect for traversal
    if cleaned.lower().startswith("file://"):
        cleaned = cleaned[7:]

    # Normalize separators to POSIX style
    cleaned = cleaned.replace("\\", "/")

    # Strip Windows drive letters like C:/
    if len(cleaned) >= 2 and cleaned[1] == ":" and cleaned[0].isalpha():
        cleaned = cleaned[2:]

    cleaned = cleaned.lstrip("/")

    if not cleaned:
        raise PathSanitizationError("Artifact path resolves to empty after normalization.")

    normalized = posixpath.normpath(cleaned)
    if normalized == "." or normalized == ".." or normalized.startswith("../"):
        raise PathSanitizationError(
            f"Unsafe path traversal detected in artifact path: {raw_path!r}"
        )

    return normalized
