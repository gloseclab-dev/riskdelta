"""Local-first CLI for RISKDELTA (`ingest`, `diff`, `list`)."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from engine.change_detection import compute_snapshot_delta
from engine.ingestion import IngestionValidationError, ingest_report_file
from engine.models.delta import DeltaChangeType, TemporalRiskDelta
from engine.models.snapshot import SecuritySnapshot
from engine.storage import DEFAULT_DB_PATH, LocalSQLiteStore

app = typer.Typer(
    name="riskdelta",
    help="RISKDELTA — Temporal Security Intelligence CLI (local-first).",
    no_args_is_help=True,
)
console = Console()


def _render_delta_table(delta: TemporalRiskDelta) -> None:
    summary = Table(title="Temporal Risk Delta Summary", show_header=True)
    summary.add_column("Metric", style="bold cyan")
    summary.add_column("Value")
    summary.add_row("Baseline Snapshot", delta.baseline_snapshot_id)
    summary.add_row("Target Snapshot", delta.target_snapshot_id)
    summary.add_row("Baseline Risk", f"{delta.baseline_risk_score:.3f}")
    summary.add_row("Target Risk", f"{delta.target_risk_score:.3f}")
    summary.add_row("Net Risk Delta", f"{delta.net_risk_delta:+.3f}")
    summary.add_row("Verification Status", delta.verification_status)
    summary.add_row("New", str(delta.counts.new))
    summary.add_row("Persisting", str(delta.counts.persisting))
    summary.add_row("Persisting (Relocated)", str(delta.counts.persisting_relocated))
    summary.add_row("Regressed", str(delta.counts.regressed))
    summary.add_row("Disappeared (Unverified)", str(delta.counts.disappeared_unverified))
    summary.add_row("Suppressed", str(delta.counts.suppressed))
    console.print(summary)

    if delta.finding_deltas:
        findings_tbl = Table(title="Finding Transitions", show_header=True)
        findings_tbl.add_column("Change")
        findings_tbl.add_column("Rule")
        findings_tbl.add_column("Asset")
        findings_tbl.add_column("Severity")
        findings_tbl.add_column("Risk Delta", justify="right")

        style_map = {
            DeltaChangeType.NEW: "bold red",
            DeltaChangeType.REGRESSED: "bold magenta",
            DeltaChangeType.PERSISTING: "yellow",
            DeltaChangeType.PERSISTING_RELOCATED: "cyan",
            DeltaChangeType.DISAPPEARED_UNVERIFIED: "green",
            DeltaChangeType.REMEDIATED_PROVEN: "bold green",
            DeltaChangeType.SUPPRESSED: "dim",
        }
        for item in delta.finding_deltas:
            sev_text = (
                f"{item.severity_before.value if item.severity_before else '-'} -> "
                f"{item.severity_after.value if item.severity_after else '-'}"
            )
            style = style_map.get(item.change_type, "")
            findings_tbl.add_row(
                f"[{style}]{item.change_type.value}[/{style}]" if style else item.change_type.value,
                item.rule_id,
                item.asset_path,
                sev_text,
                f"{item.risk_contribution_delta:+.3f}",
            )
        console.print(findings_tbl)


@app.command("ingest")
def ingest_cmd(
    report_path: Path = typer.Argument(..., help="Path to local SARIF 2.1.0 or JSON report."),
    project: str = typer.Option("default", "--project", "-p", help="Project name or ID."),
    report_format: str | None = typer.Option(
        None, "--format", "-f", help="Explicit format: 'sarif' or 'json'."
    ),
    commit: str | None = typer.Option(None, "--commit", "-c", help="Source Git commit SHA."),
    branch: str | None = typer.Option(None, "--branch", "-b", help="Git branch name."),
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db", help="Local SQLite DB path."),
    json_output: bool = typer.Option(False, "--json", help="Emit raw JSON output."),
) -> None:
    """Ingest a local security report into an immutable snapshot."""
    store = LocalSQLiteStore(db_path=db_path)
    scope = store.ensure_project(project)
    try:
        snapshot = ingest_report_file(
            report_path,
            project_id=scope.id,
            report_format=report_format,
            source_commit_sha=commit,
            branch=branch,
        )
    except IngestionValidationError as exc:
        typer.secho(f"Ingestion failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    store.save_snapshot(snapshot)

    if json_output:
        typer.echo(snapshot.model_dump_json(indent=2))
        return

    console.print(
        f"[bold green]Ingested snapshot[/bold green] {snapshot.id} "
        f"for project [bold]{scope.name}[/bold] ({scope.id})"
    )
    console.print(
        f"Findings: {snapshot.findings_count} | Aggregate Risk: {snapshot.aggregate_risk_score:.3f}"
    )


@app.command("diff")
def diff_cmd(
    baseline: str = typer.Argument(..., help="Baseline snapshot ID or local report path (t0)."),
    target: str = typer.Argument(..., help="Target snapshot ID or local report path (t1)."),
    project: str = typer.Option(
        "cli-diff", "--project", "-p", help="Project scope for file diffs."
    ),
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db", help="Local SQLite DB path."),
    json_output: bool = typer.Option(False, "--json", help="Emit raw JSON output."),
) -> None:
    """Compare two snapshots (by ID) or two local report files (t0 -> t1)."""
    b_path = Path(baseline)
    t_path = Path(target)
    hist_fps: set[str] = set()
    hist_relocs: set[str] = set()

    if b_path.is_file() and t_path.is_file():
        try:
            snap_b = ingest_report_file(b_path, project_id=project)
            snap_t = ingest_report_file(t_path, project_id=project)
        except IngestionValidationError as exc:
            typer.secho(f"Ingestion failed: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1) from exc
    else:
        store = LocalSQLiteStore(db_path=db_path)
        maybe_b: SecuritySnapshot | None = store.get_snapshot(baseline)
        maybe_t: SecuritySnapshot | None = store.get_snapshot(target)
        if maybe_b is None or maybe_t is None:
            missing = baseline if maybe_b is None else target
            typer.secho(f"Snapshot or file not found: {missing}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1)
        snap_b, snap_t = maybe_b, maybe_t
        hist_fps, hist_relocs = store.get_historical_resolved(snap_b.project_id, snap_b)

    try:
        delta = compute_snapshot_delta(
            snap_b,
            snap_t,
            historical_resolved_fingerprints=hist_fps,
            historical_resolved_relocation_keys=hist_relocs,
        )
    except ValueError as exc:
        typer.secho(f"Diff error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(delta.model_dump_json(indent=2))
        return

    _render_delta_table(delta)


@app.command("list")
def list_cmd(
    project: str | None = typer.Option(
        None, "--project", "-p", help="Filter by project name/ID."
    ),
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db", help="Local SQLite DB path."),
    json_output: bool = typer.Option(False, "--json", help="Emit raw JSON output."),
) -> None:
    """List projects and ingested snapshots from the local store."""
    store = LocalSQLiteStore(db_path=db_path)
    projects = store.list_projects()
    project_id: str | None = None
    if project:
        matched = [p for p in projects if p.id == project or p.name == project]
        if not matched:
            typer.secho(f"Project not found: {project}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1)
        project_id = matched[0].id

    snapshots = store.list_snapshots(project_id=project_id)

    if json_output:
        payload = {
            "projects": [p.model_dump(mode="json") for p in projects],
            "snapshots": [s.model_dump(mode="json") for s in snapshots],
        }
        import json

        typer.echo(json.dumps(payload, indent=2))
        return

    if not snapshots:
        console.print("No snapshots found in local store.")
        return

    table = Table(title="RISKDELTA Snapshots", show_header=True)
    table.add_column("Snapshot ID")
    table.add_column("Project ID")
    table.add_column("Captured At")
    table.add_column("Findings", justify="right")
    table.add_column("Risk Score", justify="right")
    table.add_column("Commit")
    for snap in snapshots:
        table.add_row(
            snap.id,
            snap.project_id,
            snap.captured_at.isoformat(),
            str(snap.findings_count),
            f"{snap.aggregate_risk_score:.3f}",
            snap.source_commit_sha or "-",
        )
    console.print(table)


if __name__ == "__main__":
    app()
