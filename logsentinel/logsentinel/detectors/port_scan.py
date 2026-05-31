"""Port scan / directory scan detection rule."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Iterable

from logsentinel.constants import RULE_PORT_SCAN
from logsentinel.detectors.base import BaseDetector, Finding
from logsentinel.parsers.base import LogEntry


class PortScanDetector(BaseDetector):
    """Detects rapid 404/403 responses to the same IP — typical of scanners."""

    rule_name = RULE_PORT_SCAN

    _DEFAULT_THRESHOLD = 20
    _DEFAULT_WINDOW = 30

    def analyze(self, entries: Iterable[LogEntry]) -> list[Finding]:
        threshold = self._cfg("threshold", self._DEFAULT_THRESHOLD)
        window_secs = self._cfg("window_seconds", self._DEFAULT_WINDOW)
        window = timedelta(seconds=window_secs)

        # ip → list of (timestamp, path) for error responses
        error_hits: dict[str, list[tuple[datetime, str]]] = defaultdict(list)

        for entry in entries:
            if entry.log_format not in ("apache_access",):
                continue
            status = entry.fields.get("status", 200)
            if status not in (400, 401, 403, 404, 405):
                continue
            if not entry.source_ip or not entry.timestamp:
                continue
            error_hits[entry.source_ip].append((entry.timestamp, entry.fields.get("path", "")))

        findings: list[Finding] = []

        for ip, hits in error_hits.items():
            hits.sort(key=lambda x: x[0])
            max_burst = self._max_burst(hits, window)

            if max_burst >= threshold:
                severity = "HIGH" if max_burst < threshold * 3 else "CRITICAL"
                paths = list({p for _, p in hits[:20]})
                findings.append(Finding(
                    rule_name=self.rule_name,
                    severity=severity,
                    description=(
                        f"Port/directory scan detected from {ip}: "
                        f"{max_burst} error responses in {window_secs}s"
                    ),
                    source_ip=ip,
                    timestamp=hits[0][0],
                    evidence=[f"Error response count: {max_burst}", f"Sample paths: {paths[:5]}"],
                    extra={"error_count": max_burst, "sample_paths": paths[:10]},
                ))

        return findings

    @staticmethod
    def _max_burst(hits: list[tuple[datetime, str]], window: timedelta) -> int:
        max_count = 0
        for i, (start, _) in enumerate(hits):
            count = sum(1 for t, _ in hits[i:] if t - start <= window)
            max_count = max(max_count, count)
        return max_count
