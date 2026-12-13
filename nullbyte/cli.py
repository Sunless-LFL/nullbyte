"""Main CLI entry point for Nullbyte."""

import sys
from pathlib import Path

import click
from rich.console import Console

from nullbyte import __version__
from nullbyte.constants import SEVERITY_LEVELS

console = Console()


@click.group()
@click.version_option(version=__version__, prog_name="Nullbyte")
@click.option("--debug", is_flag=True, default=False, help="Enable debug output.")
@click.pass_context
def cli(ctx: click.Context, debug: bool) -> None:
    """Nullbyte — Security Log Analyzer.

    Parse, detect threats, and report on system/web/auth logs.
    """
    ctx.ensure_object(dict)
    ctx.obj["debug"] = debug


@cli.command()
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--severity",
    type=click.Choice(SEVERITY_LEVELS, case_sensitive=False),
    default=None,
    help="Only report findings at or above this severity.",
)
@click.option("--output", type=click.Path(), default=None, help="Write report to file.")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["table", "json", "minimal"], case_sensitive=False),
    default="table",
    help="Output format.",
)
@click.option(
    "--no-geo",
    is_flag=True,
    default=False,
    help="Do not send public IPs to the Geo-IP service (ip-api.com).",
)
@click.pass_context
def analyze(ctx: click.Context, path: str, severity: str | None, output: str | None, fmt: str, no_geo: bool) -> None:
    """Analyze log files at PATH and detect security threats."""
    from nullbyte.engine import run_analysis

    run_analysis(
        path=Path(path),
        severity_filter=severity,
        output_path=Path(output) if output else None,
        fmt=fmt,
        debug=ctx.obj.get("debug", False),
        geo_enabled=False if no_geo else None,
    )


@cli.command()
@click.option(
    "--severity",
    type=click.Choice(SEVERITY_LEVELS, case_sensitive=False),
    default=None,
    help="Filter findings by minimum severity.",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["table", "json", "minimal"], case_sensitive=False),
    default="table",
    help="Output format.",
)
@click.option("--output", type=click.Path(), default=None, help="Write report to file.")
def report(severity: str | None, fmt: str, output: str | None) -> None:
    """Display findings from the most recent scan session."""
    from nullbyte.reports.renderer import render_report
    from nullbyte.storage.repository import FindingsRepository

    repo = FindingsRepository()
    findings = repo.get_latest_session_findings(severity_filter=severity)
    render_report(findings, fmt=fmt, output_path=Path(output) if output else None)


@cli.command()
@click.option("--limit", default=10, show_default=True, help="Number of past sessions to show.")
def history(limit: int) -> None:
    """Show past scan sessions stored in the database."""
    from nullbyte.storage.repository import FindingsRepository

    repo = FindingsRepository()
    sessions = repo.get_sessions(limit=limit)

    if not sessions:
        console.print("[yellow]No scan history found.[/yellow]")
        return

    from rich.table import Table

    table = Table(title="Scan History", show_lines=True)
    table.add_column("Session ID", style="cyan")
    table.add_column("Timestamp", style="white")
    table.add_column("Files Scanned", justify="right")
    table.add_column("Threats Found", justify="right", style="red")
    table.add_column("Risk Score", justify="right", style="yellow")

    for s in sessions:
        table.add_row(
            str(s["id"]),
            s["timestamp"],
            str(s["files_scanned"]),
            str(s["threat_count"]),
            str(s["risk_score"]),
        )

    console.print(table)


@cli.command()
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["json", "csv"], case_sensitive=False),
    default="json",
    help="Export format.",
)
@click.option("--output", type=click.Path(), required=True, help="Output file path.")
@click.option(
    "--severity",
    type=click.Choice(SEVERITY_LEVELS, case_sensitive=False),
    default=None,
    help="Filter by minimum severity.",
)
def export(fmt: str, output: str, severity: str | None) -> None:
    """Export findings from the latest scan to JSON or CSV."""
    from nullbyte.storage.repository import FindingsRepository

    repo = FindingsRepository()
    findings = repo.get_latest_session_findings(severity_filter=severity)

    if not findings:
        console.print("[yellow]No findings to export.[/yellow]")
        return

    output_path = Path(output)

    if fmt == "json":
        repo.export_json(findings, output_path)
    else:
        repo.export_csv(findings, output_path)

    console.print(f"[green]Exported {len(findings)} findings to {output_path}[/green]")


@cli.command()
@click.argument("logfile", type=click.Path(exists=True))
@click.option(
    "--severity",
    type=click.Choice(SEVERITY_LEVELS, case_sensitive=False),
    default="LOW",
    help="Minimum severity to alert on.",
)
def watch(logfile: str, severity: str) -> None:
    """Tail LOGFILE and alert on new threats in real time."""
    from nullbyte.watcher import tail_and_detect

    tail_and_detect(Path(logfile), severity_filter=severity)


def main() -> None:
    cli(obj={})


if __name__ == "__main__":
    main()
