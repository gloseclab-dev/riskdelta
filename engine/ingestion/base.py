"""Shared ingestion validation, size/depth guards, and dispatcher."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from engine.models.snapshot import SecuritySnapshot


class IngestionValidationError(ValueError):
    """Raised when an untrusted report fails size, depth, path, or schema validation."""


DEFAULT_MAX_REPORT_BYTES = 50 * 1024 * 1024  # 50 MiB
DEFAULT_MAX_JSON_DEPTH = 64


def compute_sha256_hex(raw_bytes: bytes) -> str:
    """Return lowercase SHA-256 hex digest of raw report bytes."""
    return hashlib.sha256(raw_bytes).hexdigest()


def _check_json_depth(value: Any, max_depth: int, current_depth: int = 1) -> None:
    if current_depth > max_depth:
        raise IngestionValidationError(f"JSON nesting depth exceeds maximum allowed ({max_depth}).")
    if isinstance(value, dict):
        for child in value.values():
            _check_json_depth(child, max_depth, current_depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_json_depth(item, max_depth, current_depth + 1)


def validate_json_payload(
    raw_bytes: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_REPORT_BYTES,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> dict[str, Any]:
    """Safely decode and validate raw JSON bytes with strict size and depth bounds."""
    if not raw_bytes:
        raise IngestionValidationError("Report payload is empty.")
    if len(raw_bytes) > max_bytes:
        raise IngestionValidationError(
            f"Report payload ({len(raw_bytes)} bytes) exceeds limit ({max_bytes} bytes)."
        )

    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IngestionValidationError("Report payload is not valid UTF-8.") from exc

    try:
        parsed = json.loads(decoded)
    except json.JSONDecodeError as exc:
        raise IngestionValidationError(f"Invalid JSON payload: {exc.msg}") from exc

    if not isinstance(parsed, dict):
        raise IngestionValidationError("Top-level JSON report must be an object.")

    _check_json_depth(parsed, max_depth=max_depth)
    return parsed


def ingest_report_bytes(
    raw_bytes: bytes,
    *,
    project_id: str,
    report_format: str | None = None,
    source_commit_sha: str | None = None,
    branch: str | None = None,
    max_bytes: int = DEFAULT_MAX_REPORT_BYTES,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> SecuritySnapshot:
    """Validate, sanitize, normalize, and convert raw report bytes into a SecuritySnapshot."""
    from engine.ingestion.generic_json import parse_generic_json
    from engine.ingestion.sarif import parse_sarif

    payload = validate_json_payload(raw_bytes, max_bytes=max_bytes, max_depth=max_depth)
    report_sha256 = compute_sha256_hex(raw_bytes)

    detected_format = report_format
    if detected_format is None:
        if "runs" in payload and payload.get("version") == "2.1.0":
            detected_format = "sarif"
        elif "findings" in payload and "schema_version" in payload:
            detected_format = "json"
        else:
            raise IngestionValidationError(
                "Unable to auto-detect report format; expected SARIF 2.1.0 or RISKDELTA JSON 1.0."
            )

    if detected_format == "sarif":
        return parse_sarif(
            payload,
            project_id=project_id,
            report_sha256=report_sha256,
            source_commit_sha=source_commit_sha,
            branch=branch,
        )
    if detected_format == "json":
        return parse_generic_json(
            payload,
            project_id=project_id,
            report_sha256=report_sha256,
            source_commit_sha=source_commit_sha,
            branch=branch,
        )

    raise IngestionValidationError(f"Unsupported report format: {detected_format!r}")


def ingest_report_file(
    file_path: Path,
    *,
    project_id: str,
    report_format: str | None = None,
    source_commit_sha: str | None = None,
    branch: str | None = None,
    max_bytes: int = DEFAULT_MAX_REPORT_BYTES,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> SecuritySnapshot:
    """Read a local report file safely and ingest it into a SecuritySnapshot."""
    if not file_path.exists() or not file_path.is_file():
        raise IngestionValidationError(f"Report file does not exist: {file_path}")
    file_size = file_path.stat().st_size
    if file_size > max_bytes:
        raise IngestionValidationError(
            f"Report file ({file_size} bytes) exceeds limit ({max_bytes} bytes)."
        )
    raw_bytes = file_path.read_bytes()
    return ingest_report_bytes(
        raw_bytes,
        project_id=project_id,
        report_format=report_format,
        source_commit_sha=source_commit_sha,
        branch=branch,
        max_bytes=max_bytes,
        max_depth=max_depth,
    )
