"""Unit tests for the report renderer."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from logsentinel.reports.renderer import render_report, _normalize


def _finding_dict(sev: str = "HIGH", rule: str = "brute_force_ssh", ip: str = "10.0.0.1") -> dict:
    return {
        "rule_name": rule,
        "severity": sev,
        "description": f"Test finding from {ip}",
        "source_ip": ip,
        "timestamp": "2024-10-10T14:00:00",
        "evidence": [],
        "extra": {},
        "geo": {"country": "US"},
    }


class TestNormalize:
    def test_dicts_pass_through(self):
        d = _finding_dict()
        result = _normalize([d])
        assert result == [d]

    def test_finding_objects_converted(self):
        from logsentinel.detectors.base import Finding
        from datetime import datetime
        f = Finding(
            rule_name="test",
            severity="LOW",
            description="desc",
            source_ip="1.2.3.4",
            timestamp=datetime(2024, 1, 1),
        )
        result = _normalize([f])
        assert isinstance(result[0], dict)
        assert result[0]["rule_name"] == "test"


class TestRenderJSON:
    def test_json_to_stdout(self, capsys):
        render_report([_finding_dict()], fmt="json")

    def test_json_to_file(self, tmp_path):
        out = tmp_path / "findings.json"
        render_report([_finding_dict()], fmt="json", output_path=out)
        assert out.exists()
        data = json.loads(out.read_text())
        assert isinstance(data, list)
        assert len(data) == 1


class TestRenderMinimal:
    def test_minimal_to_stdout(self, capsys):
        render_report([_finding_dict("CRITICAL")], fmt="minimal", metadata={"risk_score": 50})

    def test_minimal_to_file(self, tmp_path):
        out = tmp_path / "report.txt"
        render_report(
            [_finding_dict("HIGH"), _finding_dict("LOW")],
            fmt="minimal",
            metadata={"risk_score": 25, "files_scanned": 3},
            output_path=out,
        )
        content = out.read_text()
        assert "Total findings: 2" in content
        assert "HIGH: 1" in content
        assert "Risk score: 25/100" in content


class TestRenderTable:
    def test_table_with_no_findings(self):
        render_report([], fmt="table", metadata={"risk_score": 0, "files_scanned": 1})

    def test_table_with_findings(self):
        findings = [
            _finding_dict("CRITICAL", "sql_injection", "1.2.3.4"),
            _finding_dict("HIGH", "brute_force_ssh", "5.6.7.8"),
            _finding_dict("MEDIUM", "xss_attempt", "1.2.3.4"),
        ]
        render_report(findings, fmt="table", metadata={"risk_score": 71, "files_scanned": 2, "entries_parsed": 500})

    def test_table_to_file(self, tmp_path):
        out = tmp_path / "report.txt"
        render_report([_finding_dict()], fmt="table", output_path=out)
        assert out.exists()
