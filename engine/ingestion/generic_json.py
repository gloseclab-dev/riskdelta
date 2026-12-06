"""Strict parser for RISKDELTA native JSON security reports."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from engine.ingestion.base import IngestionValidationError
from engine.ingestion.fingerprint import compute_primary_fingerprint, compute_relocation_key
from engine.ingestion.sanitizer import PathSanitizationError, redact_secrets, sanitize_asset_path
from engine.models.finding import Confidence, FindingLocation, NormalizedFinding, Severity
from engine.models.snapshot import SecuritySnapshot, ToolManifest


class _JsonFindingInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=256)
    title: str = Field(min_length=1, max_length=512)
    message: str = Field(default="", max_length=8192)
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    asset_path: str = Field(min_length=1, max_length=1024)
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    symbol: str | None = Field(default=None, max_length=512)
    package_purl: str | None = Field(default=None, max_length=512)
    snippet: str | None = Field(default=None, max_length=4096)
    cwe_ids: list[str] = Field(default_factory=list)
    cve_id: str | None = Field(default=None, max_length=64)
    suppressed: bool = False
    suppression_reason: str | None = Field(default=None, max_length=1024)


class _GenericJsonReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    scanner: str = Field(min_length=1, max_length=128)
    scanner_version: str | None = Field(default=None, max_length=64)
    findings: list[_JsonFindingInput] = Field(default_factory=list)


def parse_generic_json(
    payload: dict[str, Any],
    *,
    project_id: str,
    report_sha256: str,
    source_commit_sha: str | None = None,
    branch: str | None = None,
) -> SecuritySnapshot:
    """Strictly validate and normalize a RISKDELTA native JSON 1.0 report."""
    try:
        doc = _GenericJsonReport.model_validate(payload)
    except ValidationError as exc:
        raise IngestionValidationError(f"Invalid RISKDELTA JSON report: {exc}") from exc

    findings: list[NormalizedFinding] = []
    for item in doc.findings:
        try:
            asset_path = redact_secrets(sanitize_asset_path(item.asset_path)) or "unknown"
        except PathSanitizationError as exc:
            raise IngestionValidationError(str(exc)) from exc

        redacted_snippet = redact_secrets(item.snippet)
        redacted_message = redact_secrets(item.message) or ""
        redacted_title = redact_secrets(item.title) or item.rule_id
        redacted_symbol = redact_secrets(item.symbol)
        if redacted_symbol is not None:
            redacted_symbol = redacted_symbol[:512]
        redacted_purl = redact_secrets(item.package_purl)
        if redacted_purl is not None:
            redacted_purl = redacted_purl[:512]

        primary_fp = compute_primary_fingerprint(
            project_id=project_id,
            scanner=doc.scanner,
            rule_id=item.rule_id,
            asset_path=asset_path,
            start_line=item.start_line,
            symbol=redacted_symbol,
            package_purl=redacted_purl,
            snippet=redacted_snippet,
        )
        reloc_key = compute_relocation_key(
            project_id=project_id,
            rule_id=item.rule_id,
            asset_path=asset_path,
            primary_fingerprint=primary_fp,
            symbol=redacted_symbol,
            package_purl=redacted_purl,
            snippet=redacted_snippet,
        )

        findings.append(
            NormalizedFinding(
                fingerprint=primary_fp,
                relocation_key=reloc_key,
                scanner=doc.scanner,
                rule_id=item.rule_id,
                cwe_ids=item.cwe_ids,
                cve_id=item.cve_id,
                title=redacted_title,
                message=redacted_message,
                severity=item.severity,
                confidence=item.confidence,
                location=FindingLocation(
                    asset_path=asset_path,
                    start_line=item.start_line,
                    end_line=item.end_line,
                    symbol=redacted_symbol,
                    package_purl=redacted_purl,
                ),
                raw_snippet_redacted=redacted_snippet,
                suppressed=item.suppressed,
                suppression_reason=redact_secrets(item.suppression_reason),
            )
        )

    return SecuritySnapshot(
        project_id=project_id,
        source_commit_sha=source_commit_sha,
        branch=branch,
        tool_manifests=[
            ToolManifest(
                name=doc.scanner,
                version=doc.scanner_version,
                report_format="json",
                report_sha256=report_sha256,
            )
        ],
        findings=findings,
    )
