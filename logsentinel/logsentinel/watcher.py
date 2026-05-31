"""Real-time log file tailing with live threat detection."""

from __future__ import annotations

import hashlib
import time
from collections import deque
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from logsentinel.constants import SEVERITY_COLORS, WATCH_POLL_INTERVAL
from logsentinel.detectors.base import Finding, severity_gte
from logsentinel.engine import _build_detectors
from logsentinel.parsers.detector import detect_parser

console = Console()

_ROLLING_WINDOW = 5_000


def tail_and_detect(logfile: Path, severity_filter: str = "LOW") -> None:
    """Tail *logfile* and print an alert whenever a new threat is detected."""
    parser = detect_parser(logfile)
    detectors = _build_detectors()

    console.print(
        Panel(
            f"[cyan]File:[/cyan]    {logfile}\n"
            f"[cyan]Parser:[/cyan]  {parser.log_format}\n"
            f"[cyan]Filter:[/cyan]  severity ≥ {severity_filter}\n\n"
            "[dim]Press Ctrl+C to stop.[/dim]",
            title="[bold cyan]LogSentinel — Live Watch[/bold cyan]",
            border_style="cyan",
        )
    )
    _print_header()

    recent: deque = deque(maxlen=_ROLLING_WINDOW)
    seen: set[str] = set()
    total_alerts = 0

    try:
        file_size = logfile.stat().st_size
        with logfile.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(file_size)

            while True:
                line = fh.readline()

                if not line:
                    time.sleep(WATCH_POLL_INTERVAL)
                    try:
                        if logfile.stat().st_size < fh.tell():
                            fh.seek(0)
                    except OSError:
                        pass
                    continue

                entry = parser.parse_line(line.rstrip("\n\r"))
                if entry is None:
                    continue

                recent.append(entry)
                snapshot = list(recent)

                for detector in detectors:
                    for finding in detector.analyze(snapshot):
                        fp = _fingerprint(finding)
                        if fp in seen:
                            continue
                        seen.add(fp)
                        if severity_gte(finding.severity, severity_filter):
                            _print_alert(finding)
                            total_alerts += 1

    except KeyboardInterrupt:
        console.print(
            f"\n[yellow]Watch stopped.[/yellow]  "
            f"Total alerts: [bold]{total_alerts}[/bold]"
        )


# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------

def _fingerprint(finding: Finding) -> str:
    raw = f"{finding.rule_name}|{finding.source_ip}|{finding.description[:80]}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _print_header() -> None:
    console.print(
        f"  [bold dim]{'SEVERITY':<10}{'TIME':<10}{'SOURCE IP':<18}{'RULE':<28}DESCRIPTION[/bold dim]"
    )
    console.print("[dim]" + "─" * 100 + "[/dim]")


def _print_alert(finding: Finding) -> None:
    sev = finding.severity
    color = SEVERITY_COLORS.get(sev, "white")
    ts = finding.timestamp.strftime("%H:%M:%S") if finding.timestamp else "--:--:--"
    ip = (finding.source_ip or "—")[:17]
    rule = finding.rule_name[:27]
    desc = finding.description[:50]

    console.print(
        Text.assemble(
            Text(f"  {sev:<10}", style=f"bold {color}"),
            Text(f"{ts:<10}", style="dim"),
            Text(f"{ip:<18}", style="cyan"),
            Text(f"{rule:<28}", style="white"),
            Text(desc, style="dim"),
        )
    )
