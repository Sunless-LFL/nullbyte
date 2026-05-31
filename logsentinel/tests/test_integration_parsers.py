"""Integration tests for the full parser pipeline."""

from __future__ import annotations

from pathlib import Path

import pytest

from logsentinel.parsers.detector import detect_parser
from logsentinel.parsers.ingestion import collect_log_files, ingest_path


class TestParserPipelineIntegration:
    def test_ingest_mixed_directory(self, tmp_path):
        access_log = tmp_path / "access.log"
        access_log.write_text(
            '192.168.1.1 - - [10/Oct/2024:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326\n'
        )

        auth_log = tmp_path / "auth.log"
        auth_log.write_text(
            "Oct 10 14:00:01 server sshd[1234]: Failed password for root from 10.0.0.1 port 22 ssh2\n"
        )

        entries = list(ingest_path(tmp_path))
        assert len(entries) == 2
        formats = {e.log_format for _, e in entries}
        assert "apache_access" in formats
        assert "ssh_auth" in formats

    def test_collect_log_files_recursive(self, tmp_path):
        sub = tmp_path / "subdir"
        sub.mkdir()
        (tmp_path / "a.log").write_text("line1\n")
        (sub / "b.log").write_text("line2\n")
        files = collect_log_files(tmp_path)
        assert len(files) == 2

    def test_detect_parser_apache(self, sample_apache_log):
        parser = detect_parser(sample_apache_log)
        assert parser.log_format == "apache_access"

    def test_detect_parser_ssh(self, sample_ssh_log):
        parser = detect_parser(sample_ssh_log)
        assert parser.log_format == "ssh_auth"

    def test_detect_parser_windows_csv(self, sample_windows_log):
        parser = detect_parser(sample_windows_log)
        assert parser.log_format == "windows_event"

    def test_ingest_single_file(self, sample_apache_log):
        entries = list(ingest_path(sample_apache_log))
        assert len(entries) > 0
        assert all(path == sample_apache_log for path, _ in entries)

    def test_ingest_empty_directory(self, tmp_path):
        entries = list(ingest_path(tmp_path))
        assert entries == []

    def test_all_entries_have_timestamps_or_none(self, sample_ssh_log):
        from logsentinel.parsers.ssh import SSHLogParser
        from datetime import datetime
        parser = SSHLogParser()
        entries = list(parser.parse_file(sample_ssh_log))
        for entry in entries:
            assert entry.timestamp is None or isinstance(entry.timestamp, datetime)
