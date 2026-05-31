"""Unit tests for the analysis engine."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from logsentinel.detectors.base import Finding
from logsentinel.engine import _build_detectors, run_analysis


class TestBuildDetectors:
    def test_returns_all_detectors(self):
        detectors = _build_detectors()
        assert len(detectors) == 6

    def test_detector_names_are_unique(self):
        detectors = _build_detectors()
        names = [d.rule_name for d in detectors]
        assert len(names) == len(set(names))

    def test_each_detector_has_analyze(self):
        for det in _build_detectors():
            assert callable(det.analyze)


class TestRunAnalysis:
    def test_returns_empty_for_missing_path(self, tmp_path):
        empty_dir = tmp_path / "empty"
        empty_dir.mkdir()
        result = run_analysis(empty_dir)
        assert result == []

    def test_returns_list_of_findings(self, tmp_path):
        log = tmp_path / "access.log"
        log.write_text(
            '10.0.0.5 - - [10/Oct/2024:14:00:00 +0000] '
            '"GET /search?q=1+UNION+SELECT+*+FROM+users HTTP/1.1" 200 512\n'
        )
        with patch("logsentinel.engine.FindingsRepository") as mock_repo:
            mock_repo.return_value.save_session.return_value = 1
            mock_repo.return_value.save_findings.return_value = 1
            with patch("logsentinel.engine.render_report"):
                findings = run_analysis(tmp_path, severity_filter="LOW")
        assert isinstance(findings, list)

    def test_severity_filter_applied(self, tmp_path):
        log = tmp_path / "access.log"
        log.write_text(
            '10.0.0.5 - - [10/Oct/2024:14:00:00 +0000] '
            '"GET /search?q=1+UNION+SELECT+*+FROM+users HTTP/1.1" 200 512\n'
        )
        with patch("logsentinel.engine.FindingsRepository") as mock_repo:
            mock_repo.return_value.save_session.return_value = 1
            mock_repo.return_value.save_findings.return_value = 1
            with patch("logsentinel.engine.render_report"):
                findings = run_analysis(tmp_path, severity_filter="CRITICAL")
        for f in findings:
            assert f.severity == "CRITICAL"
