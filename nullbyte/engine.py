"""Core analysis engine — parsers + detectors."""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeElapsedColumn

from nullbyte import config as cfg
from nullbyte.constants import SEVERITY_LEVELS
from nullbyte.detectors.base import Finding, severity_gte
from nullbyte.detectors.brute_force import BruteForceDetector
from nullbyte.detectors.injection import SQLInjectionDetector, XSSDetector
from nullbyte.detectors.port_scan import PortScanDetector
from nullbyte.detectors.windows_logon import WindowsLogonFailureDetector
from nullbyte.detectors.priv_esc import PrivilegeEscalationDetector
from nullbyte.detectors.suspicious_ua import SuspiciousUserAgentDetector
from nullbyte.parsers.base import LogEntry
from nullbyte.parsers.ingestion import collect_log_files, ingest_files
from nullbyte.reports.renderer import render_report
from nullbyte.storage.repository import FindingsRepository
from nullbyte.utils import geo_ip as geo
from nullbyte.utils.reputation import overall_risk_score

console = Console()


def _build_detectors() -> list:
    detection_cfg = cfg.get("detection", {})
    return [
        BruteForceDetector(config=detection_cfg.get("brute_force", {})),
        WindowsLogonFailureDetector(config=detection_cfg.get("brute_force_windows", {})),
        PortScanDetector(config=detection_cfg.get("port_scan", {})),
        SQLInjectionDetector(),
        XSSDetector(),
        PrivilegeEscalationDetector(),
        SuspiciousUserAgentDetector(),
    ]


def run_analysis(
    path: Path,
    severity_filter: str | None = None,
    output_path: Path | None = None,
    fmt: str = "table",
    debug: bool = False,
    offline: bool = False,
) -> list[Finding]:
    """Run the full analysis pipeline on the given path."""
    files = collect_log_files(path)

    if not files:
        console.print(f"[yellow]No log files found under {path}[/yellow]")
        return []

    console.print(f"[cyan]Found {len(files)} log file(s) to analyze...[/cyan]")

    all_entries: list[LogEntry] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Parsing logs...", total=len(files))
        current_file = None

        for file_path, entry in ingest_files(files):
            all_entries.append(entry)
            if file_path != current_file:
                current_file = file_path
                progress.update(
                    task,
                    description=f"Parsing [cyan]{file_path.name}[/cyan]",
                    advance=1,
                )

    console.print(f"[green]Parsed {len(all_entries):,} log entries[/green]")

    detectors = _build_detectors()
    all_findings: list[Finding] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Running detectors...", total=len(detectors))
        for detector in detectors:
            progress.update(task, description=f"[cyan]{detector.rule_name}[/cyan]")
            all_findings.extend(detector.analyze(all_entries))
            progress.advance(task)

    # Geo-IP enrichment
    geo_enabled = cfg.get("detection.geo_ip.enabled", False)
    if not offline and geo_enabled is True and all_findings:
        console.print("[dim]Enriching IPs with geo data...[/dim]")
        seen_ips: set[str] = set()
        for finding in all_findings:
            if finding.source_ip and finding.source_ip not in seen_ips:
                seen_ips.add(finding.source_ip)
                geo.enrich_finding(finding, enabled=True)
            elif finding.source_ip:
                finding.geo = geo.lookup(finding.source_ip)

    if severity_filter:
        all_findings = [f for f in all_findings if severity_gte(f.severity, severity_filter)]

    risk_score = overall_risk_score(all_findings)

    repo = FindingsRepository()
    session_id = repo.save_session(
        files_scanned=len(files),
        entries_parsed=len(all_entries),
        threat_count=len(all_findings),
        risk_score=risk_score,
    )
    repo.save_findings(session_id, all_findings)

    render_report(
        findings=all_findings,
        fmt=fmt,
        output_path=output_path,
        metadata={
            "files_scanned": len(files),
            "entries_parsed": len(all_entries),
            "risk_score": risk_score,
        },
    )

    return all_findings
