"""Real-time log file tailing with threat detection."""

from __future__ import annotations

import hashlib
import time
from collections import deque
from pathlib import Path

from rich.console import Console

from logsentinel.constants import SEVERITY_COLORS, WATCH_POLL_INTERVAL
from logsentinel.detectors.base import Finding, severity_gte
from logsentinel.engine import _build_detectors
from logsentinel.parsers.detector import detect_parser

console = Console()

_ROLLING_WINDOW = 5_000


def _fingerprint(finding: Finding) -> str:
    raw = f"{finding.rule_name}|{finding.source_ip}|{finding.description[:80]}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def tail_and_detect(logfile: Path, severity_filter: str = "LOW") -> None:
    """Tail *logfile* and print an alert whenever a new threat is detected."""
    parser = detect_parser(logfile)
    detectors = _build_detectors()
    console.print(f"Watching {logfile} (parser: {parser.log_format})...")

    recent: deque = deque(maxlen=_ROLLING_WINDOW)
    seen: set[str] = set()
    total_alerts = 0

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
                recent.append(entry)
                snapshot = list(recent)
                for detector in detectors:
                    for finding in detector.analyze(snapshot):
                        fp = _fingerprint(finding)
                        if fp in seen:
                            continue
                        seen.add(fp)
                        if severity_gte(finding.severity, severity_filter):
                            sev = finding.severity
                            color = SEVERITY_COLORS.get(sev, "white")
                            console.print(f"[{color}]{sev}[/]  {finding.description}")
                            total_alerts += 1
        except KeyboardInterrupt:
            console.print(f"\nWatch stopped.  Total alerts: {total_alerts}")
