"""Windows logon-failure rule (Security 4625) and the .gz suffix fix."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from nullbyte.detectors.windows_logon import WindowsLogonFailureDetector
from nullbyte.parsers.base import LogEntry
from nullbyte.parsers.detector import detect_parser
from nullbyte.parsers.windows import WindowsEventParser

T0 = datetime(2026, 10, 10, 15, 0, 0)


def _win(event_id, seconds, ip="192.0.2.140", account="Administrator", machine="WIN-DC01"):
    return LogEntry(timestamp=T0 + timedelta(seconds=seconds), source_ip=ip, raw_line="",
                    log_format="windows_event",
                    fields={"event_id": event_id, "account": account, "machine": machine})


def test_threshold_reached_inside_window():
    findings = WindowsLogonFailureDetector().analyze([_win(4625, 3 * i) for i in range(10)])
    assert len(findings) == 1
    f = findings[0]
    assert (f.rule_name, f.severity, f.source_ip) == ("brute_force_windows", "HIGH", "192.0.2.140")
    assert f.extra["attempt_count"] == 10 and f.extra["targeted_accounts"] == ["Administrator"]
    assert f.timestamp == T0
    assert "threshold 10" in f.extra["severity_reason"]


def test_below_threshold_or_spread_out():
    assert WindowsLogonFailureDetector().analyze([_win(4625, i) for i in range(9)]) == []
    assert WindowsLogonFailureDetector().analyze([_win(4625, 61 * i) for i in range(20)]) == []


def test_window_boundary_is_inclusive():
    entries = [_win(4625, 0)] + [_win(4625, 30) for _ in range(8)] + [_win(4625, 60)]
    assert WindowsLogonFailureDetector().analyze(entries)[0].extra["attempt_count"] == 10
    entries[-1] = _win(4625, 61)
    assert WindowsLogonFailureDetector().analyze(entries) == []


def test_success_after_burst_raises_severity_with_reason():
    entries = [_win(4625, i) for i in range(10)] + [_win(4624, 20)]
    f = WindowsLogonFailureDetector().analyze(entries)[0]
    assert f.severity == "CRITICAL" and f.extra["success_after"] is True
    assert "successful logon" in f.extra["severity_reason"]


def test_success_from_other_source_does_not_count():
    entries = [_win(4625, i) for i in range(10)] + [_win(4624, 20, ip="192.0.2.9")]
    assert WindowsLogonFailureDetector().analyze(entries)[0].severity == "HIGH"


def test_sources_are_separate_and_local_logons_grouped_by_account():
    entries = [_win(4625, i, ip="192.0.2.1") for i in range(5)] + [_win(4625, i, ip="192.0.2.2") for i in range(5)]
    assert WindowsLogonFailureDetector().analyze(entries) == []
    local = [_win(4625, i, ip=None, account="bob") for i in range(10)]
    f = WindowsLogonFailureDetector().analyze(local)[0]
    assert f.source_ip is None and f.extra["source_kind"] == "local"


def test_configuration_and_validation():
    entries = [_win(4625, i) for i in range(3)]
    assert len(WindowsLogonFailureDetector({"threshold": 3, "window_seconds": 5}).analyze(entries)) == 1
    with pytest.raises(ValueError):
        WindowsLogonFailureDetector({"threshold": 0}).analyze(entries)


def test_ignores_other_formats_and_events():
    other = LogEntry(timestamp=T0, source_ip="192.0.2.1", raw_line="", log_format="ssh_auth",
                     fields={"event_id": 4625})
    assert WindowsLogonFailureDetector().analyze([other] * 20 + [_win(4672, i) for i in range(20)]) == []


def test_sample_log_produces_one_finding():
    path = Path(__file__).resolve().parents[1] / "sample_logs" / "windows_events.csv"
    findings = WindowsLogonFailureDetector().analyze(list(WindowsEventParser().parse_file(path)))
    assert len(findings) == 1
    assert findings[0].extra["attempt_count"] == 14 and findings[0].severity == "HIGH"


@pytest.mark.parametrize("name, parser", [("events.csv.gz", "WindowsEventParser"), ("events.csv", "WindowsEventParser"),
                                          ("events.evtx", "WindowsEventParser")])
def test_gz_suffix_is_looked_through(tmp_path, name, parser):
    path = tmp_path / name
    path.write_bytes(b"")
    assert type(detect_parser(path)).__name__ == parser

