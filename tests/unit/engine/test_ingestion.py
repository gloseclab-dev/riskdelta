"""Unit tests for SARIF/JSON ingestion, secret redaction, and security guards."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.ingestion import (
    IngestionValidationError,
    ingest_report_bytes,
    ingest_report_file,
    redact_secrets,
    sanitize_asset_path,
)
from engine.ingestion.sanitizer import PathSanitizationError
from engine.models.finding import Severity

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures"


def test_ingest_sarif_fixture_and_redact_secrets() -> None:
    snapshot = ingest_report_file(
        FIXTURES_DIR / "t0.sarif",
        project_id="proj-1",
        source_commit_sha="abc1234",
        branch="main",
    )

    assert snapshot.project_id == "proj-1"
    assert snapshot.findings_count == 3
    assert snapshot.tool_manifests[0].name == "semgrep"
    assert snapshot.tool_manifests[0].report_format == "sarif"
    assert len(snapshot.tool_manifests[0].report_sha256) == 64

    secret_finding = next(
        f for f in snapshot.findings if f.rule_id == "generic.secrets.security.detected-aws-key"
    )
    assert secret_finding.severity == Severity.CRITICAL
    assert "CWE-798" in secret_finding.cwe_ids
    assert "AKIAIOSFODNN7EXAMPLE" not in secret_finding.message
    assert "[REDACTED:AWS_ACCESS_KEY]" in secret_finding.message
    assert "[REDACTED:BEARER_TOKEN]" in secret_finding.message
    assert secret_finding.raw_snippet_redacted is not None
    assert "AKIAIOSFODNN7EXAMPLE" not in secret_finding.raw_snippet_redacted
    assert "[REDACTED:AWS_ACCESS_KEY]" in secret_finding.raw_snippet_redacted


def test_redact_secrets_covers_multiple_credential_types() -> None:
    sample = (
        "db=postgresql://admin:Sup3rSecretPass@db.internal:5432/prod "
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature12345 "
        "gh=ghp_1234567890abcdefghijklmnop "
        "api_key='my_very_secret_api_key_999'"
    )
    redacted = redact_secrets(sample)
    assert redacted is not None
    assert "Sup3rSecretPass" not in redacted
    assert "signature12345" not in redacted
    assert "ghp_1234567890abcdefghijklmnop" not in redacted
    assert "my_very_secret_api_key_999" not in redacted
    assert "[REDACTED:CONNECTION_URI]" in redacted
    assert "[REDACTED:JWT]" in redacted
    assert "[REDACTED:GITHUB_TOKEN]" in redacted
    assert "[REDACTED:ASSIGNED_SECRET]" in redacted


def test_sanitize_asset_path_blocks_traversal() -> None:
    assert sanitize_asset_path("./app\\db\\queries.py") == "app/db/queries.py"
    assert sanitize_asset_path("file:///src/main.py") == "src/main.py"

    with pytest.raises(PathSanitizationError):
        sanitize_asset_path("../../etc/passwd")

    with pytest.raises(PathSanitizationError):
        sanitize_asset_path("app/../../secret.key")

    with pytest.raises(PathSanitizationError):
        sanitize_asset_path("app/\x00evil.py")


def test_ingest_rejects_oversized_and_deep_payloads() -> None:
    tiny_limit_bytes = b'{"version": "2.1.0", "runs": []}'
    with pytest.raises(IngestionValidationError, match="exceeds limit"):
        ingest_report_bytes(tiny_limit_bytes, project_id="p1", max_bytes=10)

    nested: dict[str, object] = {"a": "leaf"}
    for _ in range(20):
        nested = {"nested": nested}
    deep_bytes = json.dumps(nested).encode("utf-8")
    with pytest.raises(IngestionValidationError, match="nesting depth"):
        ingest_report_bytes(deep_bytes, project_id="p1", max_depth=10)


def test_ingest_generic_json_report() -> None:
    payload = {
        "schema_version": "1.0",
        "scanner": "trivy",
        "scanner_version": "0.56.0",
        "findings": [
            {
                "rule_id": "CVE-2024-9999",
                "title": "Outdated requests library",
                "severity": "high",
                "confidence": "high",
                "asset_path": "requirements.txt",
                "package_purl": "pkg:pypi/requests@2.30.0",
                "cve_id": "CVE-2024-9999",
            }
        ],
    }
    snap = ingest_report_bytes(json.dumps(payload).encode("utf-8"), project_id="proj-json")
    assert snap.findings_count == 1
    assert snap.findings[0].location.package_purl == "pkg:pypi/requests@2.30.0"
    assert snap.aggregate_risk_score == 7.5


def test_redact_quoted_secrets_with_spaces_and_escaped_quotes() -> None:
    samples = [
        'password="two words with spaces"',
        "secret_key='another multi word secret'",
        r'password="pass\"word with spaces"',
        r"api_key='it\'s still secret'",
        '{"password": "json two words"}',
    ]
    for sample in samples:
        redacted = redact_secrets(sample)
        assert redacted is not None
        assert "[REDACTED:ASSIGNED_SECRET]" in redacted
        assert "two words" not in redacted
        assert "multi word secret" not in redacted
        assert "still secret" not in redacted


def test_redact_persisted_symbol_fields_in_sarif_and_generic_json() -> None:
    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "semgrep"}},
                "results": [
                    {
                        "ruleId": "SEC-SYM-1",
                        "level": "error",
                        "message": {"text": "Secret leaked in symbol"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/auth.py"},
                                    "region": {"startLine": 10},
                                },
                                "logicalLocations": [
                                    {
                                        "fullyQualifiedName": (
                                            'login(password="two words", '
                                            'token=ghp_1234567890abcdefghijklmnop)'
                                        )
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ],
    }
    sarif_snap = ingest_report_bytes(
        json.dumps(sarif_doc).encode("utf-8"), project_id="proj-sym"
    )
    sarif_symbol = sarif_snap.findings[0].location.symbol
    assert sarif_symbol is not None
    assert "two words" not in sarif_symbol
    assert "ghp_1234567890abcdefghijklmnop" not in sarif_symbol
    assert "[REDACTED:ASSIGNED_SECRET]" in sarif_symbol
    assert "[REDACTED:GITHUB_TOKEN]" in sarif_symbol

    json_doc = {
        "schema_version": "1.0",
        "scanner": "custom",
        "findings": [
            {
                "rule_id": "SEC-SYM-2",
                "title": "Symbol secret",
                "severity": "medium",
                "asset_path": "app/client.py",
                "symbol": 'connect(api_key="secret with spaces")',
            }
        ],
    }
    json_snap = ingest_report_bytes(
        json.dumps(json_doc).encode("utf-8"), project_id="proj-sym"
    )
    json_symbol = json_snap.findings[0].location.symbol
    assert json_symbol is not None
    assert "secret with spaces" not in json_symbol
    assert "[REDACTED:ASSIGNED_SECRET]" in json_symbol


def test_sarif_malformed_structures_rejected() -> None:
    malformed_cases: list[bytes] = [
        b"",
        b"\xff\xfe\x00",
        b"[]",
        b"{not valid json",
        json.dumps({"version": "2.0.0", "runs": []}).encode("utf-8"),
        json.dumps({"version": "2.1.0", "runs": []}).encode("utf-8"),
        json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {}}}]}).encode("utf-8"),
    ]
    for raw in malformed_cases:
        with pytest.raises(IngestionValidationError):
            ingest_report_bytes(raw, project_id="p-bad", report_format="sarif")


def test_sarif_multiple_runs_locations_and_missing_physical_location() -> None:
    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "semgrep", "semanticVersion": "1.0.0"}},
                "results": [
                    {
                        "ruleId": "R-MULTI-LOC",
                        "level": "warning",
                        "message": {"text": "Multiple locations"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/first.py"},
                                    "region": {"startLine": 5},
                                }
                            },
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/second.py"},
                                    "region": {"startLine": 9},
                                }
                            },
                        ],
                    },
                    {
                        "ruleId": "R-NO-LOC",
                        "level": "note",
                        "message": {"text": "No locations array"},
                    },
                ],
            },
            {
                "tool": {"driver": {"name": "trivy", "version": "0.55.0"}},
                "results": [
                    {
                        "ruleId": "R-LOGICAL-ONLY",
                        "level": "error",
                        "message": {"text": "Logical location only"},
                        "locations": [
                            {
                                "logicalLocations": [{"name": "module.init"}],
                            }
                        ],
                    }
                ],
            },
        ],
    }

    snap = ingest_report_bytes(json.dumps(sarif_doc).encode("utf-8"), project_id="p-multi")
    assert len(snap.tool_manifests) == 2
    assert [m.name for m in snap.tool_manifests] == ["semgrep", "trivy"]
    assert snap.findings_count == 3
    assert snap.findings[0].location.asset_path == "src/first.py"
    assert snap.findings[1].location.asset_path == "unknown"
    assert snap.findings[2].location.asset_path == "unknown"
    assert snap.findings[2].location.symbol == "module.init"


def test_sarif_duplicate_findings_and_severity_boundaries() -> None:
    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "scanner"}},
                "results": [
                    {
                        "ruleId": "DUP-1",
                        "level": "error",
                        "message": {"text": "Duplicate finding"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/a.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "DUP-1",
                        "level": "error",
                        "message": {"text": "Duplicate finding"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/a.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "SEV-CRIT",
                        "level": "note",
                        "message": {"text": "Boundary 9.0"},
                        "properties": {"security-severity": "9.0"},
                    },
                    {
                        "ruleId": "SEV-HIGH",
                        "level": "note",
                        "message": {"text": "Boundary 7.0"},
                        "properties": {"security-severity": "7.0"},
                    },
                    {
                        "ruleId": "SEV-MED",
                        "level": "note",
                        "message": {"text": "Boundary 4.0"},
                        "properties": {"security-severity": "4.0"},
                    },
                    {
                        "ruleId": "SEV-LOW",
                        "level": "error",
                        "message": {"text": "Boundary 0.1"},
                        "properties": {"security-severity": "0.1"},
                    },
                    {
                        "ruleId": "SEV-INFO",
                        "level": "error",
                        "message": {"text": "Boundary 0.0"},
                        "properties": {"security-severity": "0.0"},
                    },
                    {
                        "ruleId": "SEV-MALFORMED",
                        "level": "error",
                        "message": {"text": "Malformed score"},
                        "properties": {"security-severity": "not-a-number"},
                    },
                ],
            }
        ],
    }

    snap = ingest_report_bytes(json.dumps(sarif_doc).encode("utf-8"), project_id="p-edge")
    assert snap.findings_count == 8
    by_rule = {f.rule_id: f for f in snap.findings}
    assert by_rule["SEV-CRIT"].severity == Severity.CRITICAL
    assert by_rule["SEV-HIGH"].severity == Severity.HIGH
    assert by_rule["SEV-MED"].severity == Severity.MEDIUM
    assert by_rule["SEV-LOW"].severity == Severity.LOW
    assert by_rule["SEV-INFO"].severity == Severity.INFO
    assert by_rule["SEV-MALFORMED"].severity == Severity.HIGH

