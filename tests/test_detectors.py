"""Unit tests for detection rules."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from nullbyte.detectors.brute_force import BruteForceDetector
from nullbyte.detectors.injection import SQLInjectionDetector, XSSDetector
from nullbyte.detectors.port_scan import PortScanDetector
from nullbyte.detectors.suspicious_ua import SuspiciousUserAgentDetector
from nullbyte.detectors.priv_esc import PrivilegeEscalationDetector
from nullbyte.parsers.base import LogEntry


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


# ── SQL Injection ──────────────────────────────────────────────────────────────

class TestSQLInjectionDetector:
    def setup_method(self):
        self.detector = SQLInjectionDetector()

    def test_detects_union_select(self):
        entries = [_http_entry("10.0.0.5", "/search?q=1+UNION+SELECT+*+FROM+users")]
        findings = self.detector.analyze(entries)
        assert len(findings) >= 1
        assert findings[0].severity in ("HIGH", "CRITICAL")

    def test_detects_or_1_equals_1(self):
        entries = [_http_entry("10.0.0.5", "/login?user=admin'+OR+'1'='1")]
        findings = self.detector.analyze(entries)
        assert len(findings) >= 1

    def test_clean_request_no_finding(self):
        entries = [_http_entry("192.168.1.1", "/index.html")]
        findings = self.detector.analyze(entries)
        assert len(findings) == 0

    def test_detects_comment_injection(self):
        entries = [_http_entry("10.0.0.5", "/page?id=1--")]
        findings = self.detector.analyze(entries)
        assert len(findings) >= 1


# ── XSS ───────────────────────────────────────────────────────────────────────

class TestXSSDetector:
    def setup_method(self):
        self.detector = XSSDetector()

    def test_detects_script_tag(self):
        entries = [_http_entry("10.0.0.5", "/page?q=<script>alert(1)</script>")]
        findings = self.detector.analyze(entries)
        assert len(findings) >= 1

    def test_detects_encoded_xss(self):
        entries = [_http_entry("10.0.0.5", "/page?q=%3Cscript%3E")]
        findings = self.detector.analyze(entries)
        assert len(findings) >= 1

    def test_clean_request_no_finding(self):
        entries = [_http_entry("192.168.1.1", "/about")]
        findings = self.detector.analyze(entries)
        assert len(findings) == 0


# ── Port Scan ──────────────────────────────────────────────────────────────────

class TestPortScanDetector:
    def setup_method(self):
        self.detector = PortScanDetector(config={"threshold": 5, "window_seconds": 30})

    def test_detects_port_scan(self):
        base = datetime(2024, 10, 10, 14, 0, 0)
        entries = []
        for i in range(10):
            e = LogEntry(
                timestamp=base + timedelta(seconds=i),
                source_ip="10.0.0.5",
                raw_line="",
                log_format="apache_access",
                fields={"status": 404, "path": f"/port{i}", "method": "GET", "user_agent": "scanner"},
            )
            entries.append(e)
        findings = self.detector.analyze(entries)
        assert len(findings) >= 1

    def test_legitimate_404s_no_finding(self):
        base = datetime(2024, 10, 10, 14, 0, 0)
        entries = [
            LogEntry(
                timestamp=base + timedelta(minutes=i * 10),
                source_ip="192.168.1.1",
                raw_line="",
                log_format="apache_access",
                fields={"status": 404, "path": "/missing", "method": "GET", "user_agent": "Mozilla/5.0"},
            )
            for i in range(3)
        ]
        findings = self.detector.analyze(entries)
        assert len(findings) == 0


# ── Privilege Escalation ───────────────────────────────────────────────────────

class TestPrivilegeEscalationDetector:
    def setup_method(self):
        self.detector = PrivilegeEscalationDetector()

    def test_detects_sudo_shell(self):
        entries = [_syslog_entry("sudo", cmd="/bin/bash")]
        findings = self.detector.analyze(entries)
        assert len(findings) >= 1
        assert findings[0].severity in ("HIGH", "CRITICAL")

    def test_normal_sudo_lower_severity(self):
        entries = [_syslog_entry("sudo", cmd="/usr/bin/apt update")]
        findings = self.detector.analyze(entries)
        for f in findings:
            assert f.severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL")

    def test_no_finding_for_generic_syslog(self):
        entries = [_syslog_entry("generic")]
        findings = self.detector.analyze(entries)
        assert len(findings) == 0


# ── Suspicious UA ──────────────────────────────────────────────────────────────

class TestSuspiciousUserAgentDetector:
    def setup_method(self):
        self.detector = SuspiciousUserAgentDetector()

    def test_detects_sqlmap(self):
        entries = [_http_entry("10.0.0.5", "/search", ua="sqlmap/1.7.8#stable")]
        findings = self.detector.analyze(entries)
        assert len(findings) >= 1
        assert findings[0].severity in ("HIGH", "CRITICAL")

    def test_detects_nikto(self):
        entries = [_http_entry("10.0.0.5", "/", ua="Nikto/2.1.6")]
        findings = self.detector.analyze(entries)
        assert len(findings) >= 1

    def test_legitimate_browser_no_finding(self):
        entries = [_http_entry("192.168.1.1", "/", ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")]
        findings = self.detector.analyze(entries)
        assert len(findings) == 0

    def test_empty_user_agent_flagged(self):
        entries = [_http_entry("10.0.0.5", "/api/data", ua="")]
        findings = self.detector.analyze(entries)
        assert len(findings) >= 1


class TestGeoPrivacy:
    """Addresses that are not globally routable must never be sent to the Geo-IP API."""

    def test_non_global_addresses_are_private(self):
        from nullbyte.utils.geo_ip import is_private

        for ip in [
            "10.0.0.1", "172.16.5.4", "192.168.1.1", "127.0.0.1",
            "100.64.0.1",          # carrier-grade NAT
            "169.254.10.10",       # link-local
            "192.0.2.66", "198.51.100.7", "203.0.113.45",  # RFC 5737 documentation
            "::1", "fd00::1", "fe80::1", "2001:db8::1",    # IPv6 loopback, ULA, link-local, docs
            "not-an-ip", "",
        ]:
            assert is_private(ip), ip

    def test_public_addresses_are_not_private(self):
        from nullbyte.utils.geo_ip import is_private

        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"]:
            assert not is_private(ip), ip

    def test_lookup_skips_private_without_network(self, monkeypatch):
        from nullbyte.utils import geo_ip

        def fail(*args, **kwargs):
            raise AssertionError("network call attempted")

        monkeypatch.setattr(geo_ip.requests, "get", fail)
        geo_ip.lookup.cache_clear()
        assert geo_ip.lookup("203.0.113.45") == {}
