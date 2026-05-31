"""Real-time log file tailing with threat detection."""

from __future__ import annotations

import time
from pathlib import Path

from rich.console import Console

from logsentinel.constants import SEVERITY_COLORS, WATCH_POLL_INTERVAL
from logsentinel.detectors.base import Finding, severity_gte
from logsentinel.engine import _build_detectors
from logsentinel.parsers.detector import detect_parser

console = Console()


def tail_and_detect(logfile: Path, severity_filter: str = "LOW") -> None:
    """Tail *logfile* and print an alert whenever a new threat is detected."""
    parser = detect_parser(logfile)
    detectors = _build_detectors()
    console.print(f"Watching {logfile} (parser: {parser.log_format})...")

    file_size = logfile.stat().st_size
    with logfile.open("r", encoding="utf-8", errors="replace") as fh:
        fh.seek(file_size)
        try:
            while True:
                line = fh.readline()
                if not line:
                    time.sleep(WATCH_POLL_INTERVAL)
                    continue
                entry = parser.parse_line(line.rstrip("\n\r"))
                if entry is None:
                    continue
                for detector in detectors:
                    for finding in detector.analyze([entry]):
                        if severity_gte(finding.severity, severity_filter):
                            sev = finding.severity
                            color = SEVERITY_COLORS.get(sev, "white")
                            console.print(f"[{color}]{sev}[/]  {finding.description}")
        except KeyboardInterrupt:
            console.print("\nWatch stopped.")
