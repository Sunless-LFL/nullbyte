"""Integration tests for the full detection pipeline."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from logsentinel.detectors.base import Finding
from logsentinel.detectors.registry import get_all_detectors, list_rules
from logsentinel.parsers.base import LogEntry
from logsentinel.utils.reputation import compute_ip_reputation, overall_risk_score


def _ssh_failures(ip: str, count: int) -> list[LogEntry]:
    base = datetime(2024, 10, 10, 14, 0, 0)
    return [
        LogEntry(
            timestamp=base + timedelta(seconds=i),
            source_ip=ip,
            raw_line="",
            log_format="ssh_auth",
            fields={"event": "failed_password", "username": "root"},
        )
        for i in range(count)
    ]


def _sqli_request(ip: str) -> LogEntry:
    return LogEntry(
        timestamp=datetime.now(),
        source_ip=ip,
        raw_line="",
        log_format="apache_access",
        fields={
            "method": "GET",
            "path": "/search?q=1+UNION+SELECT+*+FROM+users--",
            "user_agent": "sqlmap/1.7",
            "status": 200,
        },
    )


class TestFullDetectionPipeline:
    def test_all_detectors_registered(self):
        rules = list_rules()
        assert "brute_force_ssh" in rules
        assert "sql_injection" in rules
        assert "port_scan" in rules
        assert "suspicious_user_agent" in rules
        assert "privilege_escalation" in rules

    def test_brute_force_detected_in_pipeline(self):
        entries = _ssh_failures("192.168.1.100", 20)
        detectors = get_all_detectors({"brute_force_ssh": {"threshold": 5, "window_seconds": 60}})
        all_findings: list[Finding] = []
        for d in detectors:
            all_findings.extend(d.analyze(entries))
        assert any(f.rule_name == "brute_force_ssh" for f in all_findings)

    def test_sqli_and_ua_detected_together(self):
        entries = [_sqli_request("10.0.0.5")]
        detectors = get_all_detectors()
        all_findings: list[Finding] = []
        for d in detectors:
            all_findings.extend(d.analyze(entries))
        rule_names = {f.rule_name for f in all_findings}
        assert "sql_injection" in rule_names
        assert "suspicious_user_agent" in rule_names

    def test_overall_risk_score_zero_for_no_findings(self):
        assert overall_risk_score([]) == 0

    def test_overall_risk_score_increases_with_severity(self):
        low_finding = Finding(
            rule_name="test", severity="LOW", description="", source_ip=None, timestamp=None
        )
        crit_finding = Finding(
            rule_name="test", severity="CRITICAL", description="", source_ip=None, timestamp=None
        )
        score_low = overall_risk_score([low_finding])
        score_crit = overall_risk_score([crit_finding])
        assert score_crit > score_low

    def test_ip_reputation_aggregates_findings(self):
        findings = [
            Finding("brute_force_ssh", "CRITICAL", "brute force", "10.0.0.1", datetime.now()),
            Finding("sql_injection", "HIGH", "sqli", "10.0.0.1", datetime.now()),
            Finding("suspicious_user_agent", "MEDIUM", "ua", "10.0.0.2", datetime.now()),
        ]
        rep = compute_ip_reputation(findings)
        assert "10.0.0.1" in rep
        assert rep["10.0.0.1"]["finding_count"] == 2
        assert rep["10.0.0.1"]["max_severity"] == "CRITICAL"
        assert "10.0.0.2" in rep

    def test_severity_filter_logic(self):
        from logsentinel.detectors.base import severity_gte
        assert severity_gte("HIGH", "LOW") is True
        assert severity_gte("LOW", "HIGH") is False
        assert severity_gte("CRITICAL", "CRITICAL") is True
        assert severity_gte("MEDIUM", "MEDIUM") is True

    def test_empty_entries_no_findings(self):
        detectors = get_all_detectors()
        all_findings: list[Finding] = []
        for d in detectors:
            all_findings.extend(d.analyze([]))
        assert all_findings == []
