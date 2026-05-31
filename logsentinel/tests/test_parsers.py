"""Unit tests for log parsers."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from logsentinel.parsers.apache import ApacheLogParser
from logsentinel.parsers.ssh import SSHLogParser
from logsentinel.parsers.syslog import SyslogParser
from logsentinel.parsers.windows import WindowsEventParser


# ── Apache parser ─────────────────────────────────────────────────────────────

class TestApacheLogParser:
    def setup_method(self):
        self.parser = ApacheLogParser()

    def test_parse_valid_combined_line(self):
        line = '192.168.1.1 - frank [10/Oct/2024:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://example.com/" "Mozilla/5.0"'
        entry = self.parser.parse_line(line)
        assert entry is not None
        assert entry.source_ip == "192.168.1.1"
        assert entry.fields["status"] == 200
        assert entry.fields["method"] == "GET"
        assert entry.fields["path"] == "/apache_pb.gif"
        assert entry.fields["user_agent"] == "Mozilla/5.0"
        assert entry.timestamp is not None

    def test_parse_common_log_format(self):
        line = '10.0.0.5 - - [10/Oct/2024:13:55:37 -0700] "POST /login HTTP/1.1" 401 64'
        entry = self.parser.parse_line(line)
        assert entry is not None
        assert entry.fields["status"] == 401
        assert entry.fields["method"] == "POST"

    def test_parse_invalid_line_returns_none(self):
        assert self.parser.parse_line("not a log line at all") is None

    def test_parse_empty_line_returns_none(self):
        assert self.parser.parse_line("") is None

    def test_can_parse_recognises_access_log(self, sample_apache_log):
        lines = sample_apache_log.read_text().splitlines()
        assert self.parser.can_parse(lines) is True

    def test_can_parse_rejects_ssh_log(self, sample_ssh_log):
        lines = sample_ssh_log.read_text().splitlines()
        assert self.parser.can_parse(lines) is False

    def test_parse_file_yields_entries(self, sample_apache_log):
        entries = list(self.parser.parse_file(sample_apache_log))
        assert len(entries) > 0
        for entry in entries:
            assert entry.log_format == "apache_access"

    def test_parse_file_tracks_stats(self, sample_apache_log):
        list(self.parser.parse_file(sample_apache_log))
        assert self.parser.stats["lines_parsed"] > 0

    def test_size_parsed_as_int(self):
        line = '127.0.0.1 - - [10/Oct/2024:00:00:00 +0000] "GET / HTTP/1.1" 200 1024'
        entry = self.parser.parse_line(line)
        assert entry is not None
        assert isinstance(entry.fields["size"], int)
        assert entry.fields["size"] == 1024

    def test_missing_size_defaults_zero(self):
        line = '127.0.0.1 - - [10/Oct/2024:00:00:00 +0000] "GET / HTTP/1.1" 200 -'
        entry = self.parser.parse_line(line)
        assert entry is not None
        assert entry.fields["size"] == 0


# ── SSH parser ─────────────────────────────────────────────────────────────────

class TestSSHLogParser:
    def setup_method(self):
        self.parser = SSHLogParser()

    def test_parse_failed_password(self):
        line = "Oct 10 14:00:01 server sshd[1234]: Failed password for root from 192.168.1.100 port 54321 ssh2"
        entry = self.parser.parse_line(line)
        assert entry is not None
        assert entry.source_ip == "192.168.1.100"
        assert entry.fields["event"] == "failed_password"
        assert entry.fields["username"] == "root"

    def test_parse_accepted_login(self):
        line = "Oct 10 14:00:04 server sshd[1234]: Accepted password for ubuntu from 10.0.0.1 port 22 ssh2"
        entry = self.parser.parse_line(line)
        assert entry is not None
        assert entry.fields["event"] == "accepted"
        assert entry.fields["username"] == "ubuntu"

    def test_parse_invalid_user(self):
        line = "Oct 10 14:00:01 server sshd[5678]: Invalid user hacker from 10.10.10.10 port 22222"
        entry = self.parser.parse_line(line)
        assert entry is not None
        assert entry.fields["event"] == "invalid_user"
        assert entry.fields["username"] == "hacker"

    def test_parse_unrelated_line_returns_none(self):
        line = "Oct 10 14:00:00 server kernel: something unrelated"
        result = self.parser.parse_line(line)
        assert result is None

    def test_can_parse_ssh_log(self, sample_ssh_log):
        lines = sample_ssh_log.read_text().splitlines()
        assert self.parser.can_parse(lines) is True

    def test_parse_file_yields_ssh_entries(self, sample_ssh_log):
        entries = list(self.parser.parse_file(sample_ssh_log))
        assert len(entries) > 0
        for entry in entries:
            assert entry.log_format == "ssh_auth"


# ── Syslog parser ──────────────────────────────────────────────────────────────

class TestSyslogParser:
    def setup_method(self):
        self.parser = SyslogParser()

    def test_parse_sudo_event(self):
        line = "Oct 10 14:00:02 server sudo[9999]:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"
        entry = self.parser.parse_line(line)
        assert entry is not None
        assert entry.fields["event"] == "sudo"
        assert entry.fields["username"] == "alice"

    def test_parse_generic_syslog_line(self):
        line = "Oct 10 14:00:03 server cron[8888]: (root) CMD (/usr/lib/cron/run-crons)"
        entry = self.parser.parse_line(line)
        assert entry is not None
        assert entry.fields["process"] == "cron"

    def test_can_parse_syslog(self, sample_syslog):
        lines = sample_syslog.read_text().splitlines()
        assert self.parser.can_parse(lines) is True

    def test_parse_file_yields_entries(self, sample_syslog):
        entries = list(self.parser.parse_file(sample_syslog))
        assert len(entries) > 0


# ── Windows Event parser ───────────────────────────────────────────────────────

class TestWindowsEventParser:
    def setup_method(self):
        self.parser = WindowsEventParser()

    def test_parse_file_yields_entries(self, sample_windows_log):
        entries = list(self.parser.parse_file(sample_windows_log))
        assert len(entries) > 0

    def test_failed_logon_event(self, sample_windows_log):
        entries = list(self.parser.parse_file(sample_windows_log))
        failed = [e for e in entries if e.fields.get("event_id") == 4625]
        assert len(failed) >= 1

    def test_can_parse_windows_csv(self, sample_windows_log):
        lines = sample_windows_log.read_text().splitlines()
        assert self.parser.can_parse(lines) is True

    def test_entry_has_machine_name(self, sample_windows_log):
        entries = list(self.parser.parse_file(sample_windows_log))
        assert all(e.fields.get("machine") for e in entries)


# ── Edge cases ─────────────────────────────────────────────────────────────────

class TestEdgeCases:
    def test_empty_log_file(self, tmp_path):
        empty = tmp_path / "empty.log"
        empty.write_text("")
        parser = ApacheLogParser()
        entries = list(parser.parse_file(empty))
        assert entries == []

    def test_malformed_lines_are_skipped(self, tmp_path):
        bad_log = tmp_path / "bad.log"
        bad_log.write_text("GARBAGE LINE\nMORE GARBAGE\n")
        parser = ApacheLogParser()
        entries = list(parser.parse_file(bad_log))
        assert entries == []

    def test_mixed_valid_invalid_lines(self, tmp_path):
        content = (
            'GARBAGE\n'
            '192.168.1.1 - - [10/Oct/2024:13:55:36 -0700] "GET / HTTP/1.1" 200 512\n'
            'MORE GARBAGE\n'
        )
        f = tmp_path / "mixed.log"
        f.write_text(content)
        parser = ApacheLogParser()
        entries = list(parser.parse_file(f))
        assert len(entries) == 1
