"""Strict SARIF 2.1.0 parser and normalizer."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from engine.ingestion.base import IngestionValidationError
from engine.ingestion.fingerprint import compute_primary_fingerprint, compute_relocation_key
from engine.ingestion.sanitizer import PathSanitizationError, redact_secrets, sanitize_asset_path
from engine.models.finding import Confidence, FindingLocation, NormalizedFinding, Severity
from engine.models.snapshot import SecuritySnapshot, ToolManifest

_CWE_RE = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


class _SarifMessage(BaseModel):
    model_config = ConfigDict(extra="allow")
    text: str | None = None
    markdown: str | None = None


class _SarifSnippet(BaseModel):
    model_config = ConfigDict(extra="allow")
    text: str | None = None


class _SarifRegion(BaseModel):
    model_config = ConfigDict(extra="allow")
    startLine: int | None = Field(default=None, ge=1)
    endLine: int | None = Field(default=None, ge=1)
    snippet: _SarifSnippet | None = None


class _SarifArtifactLocation(BaseModel):
    model_config = ConfigDict(extra="allow")
    uri: str = Field(min_length=1, max_length=2048)


class _SarifPhysicalLocation(BaseModel):
    model_config = ConfigDict(extra="allow")
    artifactLocation: _SarifArtifactLocation
    region: _SarifRegion | None = None


class _SarifLogicalLocation(BaseModel):
    model_config = ConfigDict(extra="allow")
    name: str | None = None
    fullyQualifiedName: str | None = None


class _SarifLocation(BaseModel):
    model_config = ConfigDict(extra="allow")
    physicalLocation: _SarifPhysicalLocation | None = None
    logicalLocations: list[_SarifLogicalLocation] = Field(default_factory=list)


class _SarifSuppression(BaseModel):
    model_config = ConfigDict(extra="allow")
    kind: str = "inSource"
    justification: str | None = None


class _SarifRule(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str = Field(min_length=1, max_length=256)
    name: str | None = None
    shortDescription: _SarifMessage | None = None
    fullDescription: _SarifMessage | None = None
    properties: dict[str, Any] = Field(default_factory=dict)


class _SarifDriver(BaseModel):
    model_config = ConfigDict(extra="allow")
    name: str = Field(min_length=1, max_length=128)
    semanticVersion: str | None = None
    version: str | None = None
    rules: list[_SarifRule] = Field(default_factory=list)


class _SarifTool(BaseModel):
    model_config = ConfigDict(extra="allow")
    driver: _SarifDriver


class _SarifResult(BaseModel):
    model_config = ConfigDict(extra="allow")
    ruleId: str = Field(min_length=1, max_length=256)
    level: Literal["error", "warning", "note", "none"] | None = None
    message: _SarifMessage
    locations: list[_SarifLocation] = Field(default_factory=list)
    suppressions: list[_SarifSuppression] = Field(default_factory=list)
    properties: dict[str, Any] = Field(default_factory=dict)


class _SarifRun(BaseModel):
    model_config = ConfigDict(extra="allow")
    tool: _SarifTool
    results: list[_SarifResult] = Field(default_factory=list)


class _SarifDocument(BaseModel):
    model_config = ConfigDict(extra="allow")
    version: Literal["2.1.0"]
    runs: list[_SarifRun] = Field(min_length=1)


def _map_severity(
    level: str | None,
    rule_props: dict[str, Any],
    result_props: dict[str, Any],
) -> Severity:
    """Resolve canonical Severity from SARIF security-severity score or level."""
    raw_score = result_props.get("security-severity") or rule_props.get("security-severity")
    if raw_score is not None:
        try:
            score = float(raw_score)
            if score >= 9.0:
                return Severity.CRITICAL
            if score >= 7.0:
                return Severity.HIGH
            if score >= 4.0:
                return Severity.MEDIUM
            if score > 0.0:
                return Severity.LOW
            return Severity.INFO
        except (TypeError, ValueError):
            pass

    explicit = (result_props.get("severity") or rule_props.get("severity") or "").lower()
    if explicit in {"critical", "high", "medium", "low", "info"}:
        return Severity(explicit)

    mapping = {
        "error": Severity.HIGH,
        "warning": Severity.MEDIUM,
        "note": Severity.LOW,
        "none": Severity.INFO,
    }
    return mapping.get(level or "warning", Severity.MEDIUM)


def _map_confidence(rule_props: dict[str, Any], result_props: dict[str, Any]) -> Confidence:
    raw = str(result_props.get("confidence") or rule_props.get("precision") or "").lower()
    if raw in {"very-high", "high"}:
        return Confidence.HIGH
    if raw == "low":
        return Confidence.LOW
    return Confidence.MEDIUM


def _extract_cwe_and_cve(
    rule: _SarifRule | None, result: _SarifResult
) -> tuple[list[str], str | None]:
    haystack_parts: list[str] = [result.ruleId, result.message.text or ""]
    if rule:
        for tag in rule.properties.get("tags", []):
            haystack_parts.append(str(tag))
        for cwe in rule.properties.get("cwe", []):
            haystack_parts.append(str(cwe))
    for tag in result.properties.get("tags", []):
        haystack_parts.append(str(tag))

    combined = " ".join(haystack_parts)
    cwes = sorted({f"CWE-{num}" for num in _CWE_RE.findall(combined)})
    cve_match = _CVE_RE.search(combined)
    cve_id = cve_match.group(0).upper() if cve_match else None
    return cwes, cve_id


def parse_sarif(
    payload: dict[str, Any],
    *,
    project_id: str,
    report_sha256: str,
    source_commit_sha: str | None = None,
    branch: str | None = None,
) -> SecuritySnapshot:
    """Strictly validate a SARIF 2.1.0 payload and normalize it to a SecuritySnapshot."""
    try:
        doc = _SarifDocument.model_validate(payload)
    except ValidationError as exc:
        raise IngestionValidationError(f"Invalid SARIF 2.1.0 document: {exc}") from exc

    manifests: list[ToolManifest] = []
    findings: list[NormalizedFinding] = []

    for run in doc.runs:
        driver = run.tool.driver
        scanner_name = driver.name.strip()
        scanner_version = driver.semanticVersion or driver.version
        manifests.append(
            ToolManifest(
                name=scanner_name,
                version=scanner_version,
                report_format="sarif",
                report_sha256=report_sha256,
            )
        )
        rules_by_id = {rule.id: rule for rule in driver.rules}

        for result in run.results:
            rule = rules_by_id.get(result.ruleId)
            rule_props = rule.properties if rule else {}

            raw_uri = "unknown"
            start_line: int | None = None
            end_line: int | None = None
            raw_snippet: str | None = None
            symbol: str | None = None

            if result.locations:
                loc = result.locations[0]
                if loc.physicalLocation:
                    raw_uri = loc.physicalLocation.artifactLocation.uri
                    if loc.physicalLocation.region:
                        start_line = loc.physicalLocation.region.startLine
                        end_line = loc.physicalLocation.region.endLine
                        if loc.physicalLocation.region.snippet:
                            raw_snippet = loc.physicalLocation.region.snippet.text
                if loc.logicalLocations:
                    logical = loc.logicalLocations[0]
                    symbol = logical.fullyQualifiedName or logical.name

            try:
                asset_path = redact_secrets(sanitize_asset_path(raw_uri)) or "unknown"
            except PathSanitizationError as exc:
                raise IngestionValidationError(str(exc)) from exc

            redacted_snippet = redact_secrets(raw_snippet)
            raw_msg = result.message.text or result.message.markdown or result.ruleId
            redacted_msg = redact_secrets(raw_msg) or result.ruleId
            redacted_symbol = redact_secrets(symbol)
            if redacted_symbol is not None:
                redacted_symbol = redacted_symbol[:512]

            title = (
                (rule.shortDescription.text if rule and rule.shortDescription else None)
                or (rule.name if rule else None)
                or result.ruleId
            )
            redacted_title = (redact_secrets(title) or result.ruleId)[:512]

            raw_purl = result.properties.get("purl")
            redacted_purl = redact_secrets(str(raw_purl)) if raw_purl is not None else None
            if redacted_purl is not None:
                redacted_purl = redacted_purl[:512]

            primary_fp = compute_primary_fingerprint(
                project_id=project_id,
                scanner=scanner_name,
                rule_id=result.ruleId,
                asset_path=asset_path,
                start_line=start_line,
                symbol=redacted_symbol,
                package_purl=redacted_purl,
                snippet=redacted_snippet,
            )
            reloc_key = compute_relocation_key(
                project_id=project_id,
                rule_id=result.ruleId,
                asset_path=asset_path,
                primary_fingerprint=primary_fp,
                symbol=redacted_symbol,
                package_purl=redacted_purl,
                snippet=redacted_snippet,
            )

            cwes, cve_id = _extract_cwe_and_cve(rule, result)
            suppressed = len(result.suppressions) > 0
            suppression_reason = (
                redact_secrets(result.suppressions[0].justification)
                if suppressed and result.suppressions[0].justification
                else ("Suppressed in SARIF report" if suppressed else None)
            )

            findings.append(
                NormalizedFinding(
                    fingerprint=primary_fp,
                    relocation_key=reloc_key,
                    scanner=scanner_name,
                    rule_id=result.ruleId,
                    cwe_ids=cwes,
                    cve_id=cve_id,
                    title=redacted_title,
                    message=redacted_msg[:8192],
                    severity=_map_severity(result.level, rule_props, result.properties),
                    confidence=_map_confidence(rule_props, result.properties),
                    location=FindingLocation(
                        asset_path=asset_path,
                        start_line=start_line,
                        end_line=end_line,
                        symbol=redacted_symbol,
                        package_purl=redacted_purl,
                    ),
                    raw_snippet_redacted=redacted_snippet[:4096] if redacted_snippet else None,
                    suppressed=suppressed,
                    suppression_reason=suppression_reason,
                )
            )

    return SecuritySnapshot(
        project_id=project_id,
        source_commit_sha=source_commit_sha,
        branch=branch,
        tool_manifests=manifests,
        findings=findings,
    )
