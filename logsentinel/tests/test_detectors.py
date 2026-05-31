"""Unit tests for detection rules."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from logsentinel.detectors.brute_force import BruteForceDetector
from logsentinel.parsers.base import LogEntry


def _ssh_entry(ip: str, ts: datetime, event: str = "failed_password", user: str = "root") -> LogEntry:
    return LogEntry(
        timestamp=ts,
        source_ip=ip,
        raw_line="",
        log_format="ssh_auth",
        fields={"event": event, "username": user},
    )


def _http_entry(ip: str, path: str, ua: str = "Mozilla/5.0", method: str = "GET", status: int = 200) -> LogEntry:
    return LogEntry(
        timestamp=datetime.now(),
        source_ip=ip,
        raw_line="",
        log_format="apache_access",
        fields={"method": method, "path": path, "user_agent": ua, "status": status},
    )


def _syslog_entry(event: str, user: str = "alice", cmd: str = "/bin/bash") -> LogEntry:
    return LogEntry(
        timestamp=datetime.now(),
        source_ip=None,
        raw_line="",
        log_format="syslog",
        fields={"event": event, "username": user, "command": cmd, "run_as": "root"},
    )


# ── Brute Force ────────────────────────────────────────────────────────────────

class TestBruteForceDetector:
    def setup_method(self):
        self.detector = BruteForceDetector(config={"threshold": 5, "window_seconds": 60})

    def test_detects_brute_force(self):
        base = datetime(2024, 10, 10, 14, 0, 0)
        entries = [_ssh_entry("192.168.1.100", base + timedelta(seconds=i)) for i in range(10)]
        findings = self.detector.analyze(entries)
        assert len(findings) == 1
        assert findings[0].source_ip == "192.168.1.100"
        assert findings[0].severity in ("HIGH", "CRITICAL")

    def test_no_finding_below_threshold(self):
        base = datetime(2024, 10, 10, 14, 0, 0)
        entries = [_ssh_entry("10.0.0.1", base + timedelta(seconds=i)) for i in range(3)]
        findings = self.detector.analyze(entries)
        assert len(findings) == 0

    def test_ignores_non_ssh_entries(self):
        base = datetime(2024, 10, 10, 14, 0, 0)
        entries = [_http_entry("10.0.0.5", "/login") for _ in range(20)]
        findings = self.detector.analyze(entries)
        assert len(findings) == 0

    def test_ignores_accepted_logins(self):
        base = datetime(2024, 10, 10, 14, 0, 0)
        entries = [_ssh_entry("10.0.0.1", base + timedelta(seconds=i), event="accepted") for i in range(10)]
        findings = self.detector.analyze(entries)
        assert len(findings) == 0

    def test_separate_ips_tracked_independently(self):
        base = datetime(2024, 10, 10, 14, 0, 0)
        entries = (
            [_ssh_entry("1.1.1.1", base + timedelta(seconds=i)) for i in range(10)] +
            [_ssh_entry("2.2.2.2", base + timedelta(seconds=i)) for i in range(10)]
        )
        findings = self.detector.analyze(entries)
        ips = {f.source_ip for f in findings}
        assert "1.1.1.1" in ips
        assert "2.2.2.2" in ips

    def test_critical_severity_for_massive_burst(self):
        base = datetime(2024, 10, 10, 14, 0, 0)
        entries = [_ssh_entry("10.10.10.10", base + timedelta(seconds=i)) for i in range(50)]
        findings = self.detector.analyze(entries)
        assert any(f.severity == "CRITICAL" for f in findings)

    def test_finding_includes_targeted_accounts(self):
        base = datetime(2024, 10, 10, 14, 0, 0)
        entries = [
            _ssh_entry("10.0.0.5", base + timedelta(seconds=i), user=u)
            for i, u in enumerate(["root", "admin", "user", "test", "oracle", "postgres"])
        ]
        findings = self.detector.analyze(entries)
        assert findings[0].extra["targeted_accounts"]
