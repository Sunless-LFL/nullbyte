"""Integration tests for CLI commands."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from logsentinel.cli import cli


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture
def sample_log(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        '192.168.1.1 - - [10/Oct/2024:13:55:36 -0700] "GET / HTTP/1.1" 200 512\n'
        '10.0.0.5 - - [10/Oct/2024:13:55:37 -0700] "GET /search?q=test HTTP/1.1" 200 128\n'
    )
    return log


class TestAnalyzeCommand:
    def test_analyze_runs_without_error(self, runner, sample_log):
        with patch("logsentinel.engine.FindingsRepository") as mock_repo:
            mock_repo.return_value.save_session.return_value = 1
            mock_repo.return_value.save_findings.return_value = 0
            result = runner.invoke(cli, ["analyze", str(sample_log.parent)])
        assert result.exit_code == 0

    def test_analyze_with_severity_filter(self, runner, sample_log):
        with patch("logsentinel.engine.FindingsRepository") as mock_repo:
            mock_repo.return_value.save_session.return_value = 1
            mock_repo.return_value.save_findings.return_value = 0
            result = runner.invoke(cli, ["analyze", str(sample_log.parent), "--severity", "HIGH"])
        assert result.exit_code == 0

    def test_analyze_json_format(self, runner, sample_log):
        with patch("logsentinel.engine.FindingsRepository") as mock_repo:
            mock_repo.return_value.save_session.return_value = 1
            mock_repo.return_value.save_findings.return_value = 0
            result = runner.invoke(cli, ["analyze", str(sample_log.parent), "--format", "json"])
        assert result.exit_code == 0


class TestReportCommand:
    def test_report_no_history(self, runner):
        with patch("logsentinel.storage.repository.FindingsRepository") as mock_repo:
            mock_repo.return_value.get_latest_session_findings.return_value = []
            result = runner.invoke(cli, ["report"])
        assert result.exit_code == 0


class TestHistoryCommand:
    def test_history_no_sessions(self, runner):
        with patch("logsentinel.storage.repository.FindingsRepository") as mock_repo:
            mock_repo.return_value.get_sessions.return_value = []
            result = runner.invoke(cli, ["history"])
        assert result.exit_code == 0

    def test_history_with_limit(self, runner):
        with patch("logsentinel.storage.repository.FindingsRepository") as mock_repo:
            mock_repo.return_value.get_sessions.return_value = []
            result = runner.invoke(cli, ["history", "--limit", "5"])
        assert result.exit_code == 0


class TestExportCommand:
    def test_export_no_findings(self, runner, tmp_path):
        out = tmp_path / "out.json"
        with patch("logsentinel.storage.repository.FindingsRepository") as mock_repo:
            mock_repo.return_value.get_latest_session_findings.return_value = []
            result = runner.invoke(cli, ["export", "--output", str(out)])
        assert result.exit_code == 0
