"""End-to-end integration test for the rendering pipeline."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from logsentinel.detectors.base import Finding
from logsentinel.reports.renderer import render_report


def _make_findings(n: int = 5) -> list[Finding]:
    base = datetime(2024, 10, 10, 14, 0, 0)
    severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL", "HIGH"]
    rules = ["brute_force_ssh", "port_scan", "sql_injection", "xss_attempt", "suspicious_user_agent"]
    ips = ["10.0.0.1", "10.0.0.2", "192.168.1.100", "10.0.0.1", "172.16.0.5"]
    return [
        Finding(
            rule_name=rules[i % len(rules)],
            severity=severities[i % len(severities)],
            description=f"Test finding {i} from {ips[i % len(ips)]}",
            source_ip=ips[i % len(ips)],
            timestamp=base + timedelta(hours=i),
            geo={"country": "US", "city": "New York"},
        )
        for i in range(n)
    ]


class TestEndToEndRendering:
    def test_table_format_runs_fully(self):
        findings = _make_findings(10)
        metadata = {"files_scanned": 3, "entries_parsed": 1500, "risk_score": 65}
        render_report(findings, fmt="table", metadata=metadata)

    def test_json_format_produces_valid_json(self, tmp_path):
        findings = _make_findings(5)
        out = tmp_path / "report.json"
        render_report(findings, fmt="json", output_path=out)
        data = json.loads(out.read_text())
        assert len(data) == 5
        assert all("rule_name" in item for item in data)
        assert all("severity" in item for item in data)

    def test_minimal_format_to_file(self, tmp_path):
        findings = _make_findings(5)
        out = tmp_path / "report.txt"
        render_report(findings, fmt="minimal", output_path=out, metadata={"risk_score": 30})
        content = out.read_text()
        assert "Total findings: 5" in content

    def test_rendering_with_empty_findings(self):
        render_report([], fmt="table", metadata={"risk_score": 0, "files_scanned": 1, "entries_parsed": 100})

    def test_timeline_with_multiple_hours(self):
        base = datetime(2024, 10, 10, 0, 0, 0)
        findings = [
            Finding(
                rule_name="brute_force_ssh",
                severity="HIGH",
                description=f"Attack at hour {h}",
                source_ip="10.0.0.1",
                timestamp=base + timedelta(hours=h, minutes=m),
            )
            for h in range(6) for m in range(0, 60, 15)
        ]
        render_report(findings, fmt="table", metadata={"risk_score": 80, "files_scanned": 1, "entries_parsed": 240})

    def test_ip_chart_with_multiple_attackers(self):
        findings = []
        for i in range(10):
            for _ in range(i + 1):
                findings.append(Finding(
                    rule_name="port_scan",
                    severity="HIGH",
                    description=f"Scan from 10.0.0.{i}",
                    source_ip=f"10.0.0.{i}",
                    timestamp=datetime(2024, 10, 10, 14, 0, 0),
                ))
        render_report(findings, fmt="table", metadata={"risk_score": 90, "files_scanned": 2, "entries_parsed": 5000})
