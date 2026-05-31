"""Brute force SSH login detection rule."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Iterable

from nullbyte.constants import RULE_BRUTE_FORCE
from nullbyte.detectors.base import BaseDetector, Finding
from nullbyte.parsers.base import LogEntry


class BruteForceDetector(BaseDetector):
    """Detects repeated SSH login failures from the same source IP within a time window."""

    rule_name = RULE_BRUTE_FORCE

    # Default: 10 failures within 60 seconds = brute force
    _DEFAULT_THRESHOLD = 10
    _DEFAULT_WINDOW = 60

    def analyze(self, entries: Iterable[LogEntry]) -> list[Finding]:
        threshold = self._cfg("threshold", self._DEFAULT_THRESHOLD)
        window_secs = self._cfg("window_seconds", self._DEFAULT_WINDOW)

        failures: dict[str, list[datetime]] = defaultdict(list)
        usernames: dict[str, set[str]] = defaultdict(set)

        for entry in entries:
            if entry.log_format != "ssh_auth":
                continue
            if entry.fields.get("event") not in ("failed_password", "invalid_user"):
                continue
            if not entry.source_ip or not entry.timestamp:
                continue

            failures[entry.source_ip].append(entry.timestamp)
            if entry.fields.get("username"):
                usernames[entry.source_ip].add(entry.fields["username"])

        findings: list[Finding] = []
        window = timedelta(seconds=window_secs)

        for ip, timestamps in failures.items():
            timestamps.sort()
            max_burst = self._max_burst_in_window(timestamps, window)

            if max_burst >= threshold:  # >= so exactly threshold failures triggers detection
                severity = "CRITICAL" if max_burst >= threshold * 5 else "HIGH"
                targets = list(usernames[ip])
                findings.append(Finding(
                    rule_name=self.rule_name,
                    severity=severity,
                    description=(
                        f"SSH brute force detected from {ip}: "
                        f"{max_burst} failed attempts within {window_secs}s "
                        f"targeting accounts: {', '.join(targets)}"
                    ),
                    source_ip=ip,
                    timestamp=timestamps[0],
                    evidence=self._build_evidence(ip, timestamps, max_burst),
                    extra={
                        "attempt_count": max_burst,
                        "targeted_accounts": targets,
                        "window_seconds": window_secs,
                    },
                ))

        return findings

    @staticmethod
    def _max_burst_in_window(timestamps: list[datetime], window: timedelta) -> int:
        max_count = 0
        for i, start in enumerate(timestamps):
            count = sum(1 for t in timestamps[i:] if t - start <= window)
            max_count = max(max_count, count)
        return max_count

    @staticmethod
    def _build_evidence(ip: str, timestamps: list[datetime], count: int) -> list[str]:
        sample = timestamps[:5]
        lines = [f"Source IP: {ip}", f"Total failures: {count}"]
        for ts in sample:
            lines.append(f"  - {ts.isoformat()}")
        if len(timestamps) > 5:
            lines.append(f"  ... and {len(timestamps) - 5} more")
        return lines
