"""Unit tests for deterministic temporal diffing, relocation fallback, regressions, and CLI."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from engine.change_detection import compute_snapshot_delta
from engine.cli import app
from engine.ingestion import ingest_report_bytes, ingest_report_file
from engine.models.delta import DeltaChangeType

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures"


def test_deterministic_diff_t0_to_t1_with_relocation() -> None:
    t0 = ingest_report_file(FIXTURES_DIR / "t0.sarif", project_id="proj-diff")
    t1 = ingest_report_file(FIXTURES_DIR / "t1.sarif", project_id="proj-diff")
    t1.captured_at = t0.captured_at + timedelta(hours=2)

    delta_run1 = compute_snapshot_delta(t0, t1)
    delta_run2 = compute_snapshot_delta(t0, t1)

    assert delta_run1.counts.persisting == 1
    assert delta_run1.counts.persisting_relocated == 1
    assert delta_run1.counts.new == 1
    assert delta_run1.counts.disappeared_unverified == 1
    assert delta_run1.counts.suppressed == 1
    assert delta_run1.counts.regressed == 0

    relocated = next(
        d
        for d in delta_run1.finding_deltas
        if d.change_type == DeltaChangeType.PERSISTING_RELOCATED
    )
    assert relocated.relocated_from_line == 20
    assert relocated.relocated_to_line == 27
    assert relocated.matched_baseline_fingerprint is not None

    # Ensure ordering and values are deterministic across runs
    assert [
        (d.fingerprint, d.change_type, d.risk_contribution_delta)
        for d in delta_run1.finding_deltas
    ] == [
        (d.fingerprint, d.change_type, d.risk_contribution_delta)
        for d in delta_run2.finding_deltas
    ]


def test_regression_detected_across_three_snapshots() -> None:
    base_time = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    finding_payload = {
        "schema_version": "1.0",
        "scanner": "custom",
        "findings": [
            {
                "rule_id": "SEC-001",
                "title": "Unsafe pickle usage",
                "severity": "high",
                "confidence": "high",
                "asset_path": "app/loader.py",
                "start_line": 12,
                "snippet": "pickle.loads(data)",
            }
        ],
    }
    empty_payload = {"schema_version": "1.0", "scanner": "custom", "findings": []}

    s0 = ingest_report_bytes(json.dumps(finding_payload).encode("utf-8"), project_id="p-reg")
    s0.captured_at = base_time

    s1 = ingest_report_bytes(json.dumps(empty_payload).encode("utf-8"), project_id="p-reg")
    s1.captured_at = base_time + timedelta(days=1)

    s2 = ingest_report_bytes(json.dumps(finding_payload).encode("utf-8"), project_id="p-reg")
    s2.captured_at = base_time + timedelta(days=2)

    resolved_before_s1 = {f.fingerprint for f in s0.findings} - {f.fingerprint for f in s1.findings}
    delta_s1_s2 = compute_snapshot_delta(
        s1, s2, historical_resolved_fingerprints=resolved_before_s1
    )

    assert delta_s1_s2.counts.regressed == 1
    assert delta_s1_s2.counts.new == 0
    assert delta_s1_s2.verification_status == "regression_detected"


def test_cli_ingest_list_and_diff(tmp_path: Path) -> None:
    runner = CliRunner()
    db_file = tmp_path / "cli_test.db"

    res_ingest_0 = runner.invoke(
        app,
        [
            "ingest",
            str(FIXTURES_DIR / "t0.sarif"),
            "--project",
            "demo-app",
            "--commit",
            "111aaaa",
            "--db",
            str(db_file),
            "--json",
        ],
    )
    assert res_ingest_0.exit_code == 0, res_ingest_0.stdout
    snap0_id = json.loads(res_ingest_0.stdout)["id"]

    res_ingest_1 = runner.invoke(
        app,
        [
            "ingest",
            str(FIXTURES_DIR / "t1.sarif"),
            "--project",
            "demo-app",
            "--commit",
            "222bbbb",
            "--db",
            str(db_file),
            "--json",
        ],
    )
    assert res_ingest_1.exit_code == 0, res_ingest_1.stdout
    snap1_id = json.loads(res_ingest_1.stdout)["id"]

    res_list = runner.invoke(app, ["list", "--project", "demo-app", "--db", str(db_file), "--json"])
    assert res_list.exit_code == 0
    listed = json.loads(res_list.stdout)
    assert len(listed["snapshots"]) == 2

    res_diff = runner.invoke(
        app,
        ["diff", snap0_id, snap1_id, "--db", str(db_file), "--json"],
    )
    assert res_diff.exit_code == 0, res_diff.stdout
    diff_data = json.loads(res_diff.stdout)
    assert diff_data["counts"]["persisting_relocated"] == 1
    assert diff_data["counts"]["disappeared_unverified"] == 1
    assert diff_data["counts"]["new"] == 1
