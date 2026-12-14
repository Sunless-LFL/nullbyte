"""Regression tests for the independent review of the Windows logon rule and .gz ingestion.

Synthetic data only. Each test names the defect it covers.
"""

from __future__ import annotations

import gzip
from datetime import datetime, timedelta
from pathlib import Path

from nullbyte.detectors.windows_logon import WindowsLogonFailureDetector
from nullbyte.parsers.base import LogEntry
from nullbyte.parsers.ingestion import ingest_files

T0 = datetime(2026, 10, 10, 15, 0, 0)
SAMPLE = Path(__file__).resolve().parents[1] / "sample_logs" / "windows_events.csv"


def _win(event_id, seconds, ip="192.0.2.140", account="Administrator", machine="WIN-DC01"):
    return LogEntry(timestamp=T0 + timedelta(seconds=seconds), source_ip=ip, raw_line="",
                    log_format="windows_event",
                    fields={"event_id": event_id, "account": account, "machine": machine})


def _burst(**kw):
    return [_win(4625, i, **kw) for i in range(10)]


def _rows(path):
    return [(e.timestamp, e.fields.get("event_id"), e.source_ip, e.fields.get("account"))
            for _, e in ingest_files([path])]


# ---- compressed ingestion ---------------------------------------------------

def test_compressed_variants_give_identical_rows_and_findings(tmp_path):
    plain = _rows(SAMPLE)
    assert len(plain) > 0
    for name in ("windows_events.csv.gz", "WINDOWS_EVENTS.CSV.GZ"):
        gz = tmp_path / name
        gz.write_bytes(gzip.compress(SAMPLE.read_bytes()))
        assert _rows(gz) == plain, name
        entries = [e for _, e in ingest_files([gz])]
        findings = WindowsLogonFailureDetector().analyze(entries)
        assert [(f.timestamp, f.severity, f.extra["attempt_count"]) for f in findings] == \
               [(f.timestamp, f.severity, f.extra["attempt_count"])
                for f in WindowsLogonFailureDetector().analyze([e for _, e in ingest_files([SAMPLE])])]


def test_corrupt_and_truncated_archives_are_reported_not_silent(tmp_path, capsys):
    corrupt = tmp_path / "bad.csv.gz"
    corrupt.write_bytes(b"\x1f\x8b\x08\x00garbage that is not deflate data")
    truncated = tmp_path / "cut.csv.gz"
    truncated.write_bytes(gzip.compress(SAMPLE.read_bytes())[:-20])
    notgz = tmp_path / "plain.csv.gz"
    notgz.write_bytes(b"TimeCreated,Id\n")
    for path in (corrupt, truncated, notgz):
        list(ingest_files([path]))
        err = capsys.readouterr().err
        assert f"skipped {path.name}: compressed file is corrupt or truncated" in err
        assert "garbage" not in err and "Traceback" not in err


# ---- attribution ------------------------------------------------------------

def test_targeted_accounts_come_from_the_burst_only():
    entries = _burst() + [_win(4625, 3600, account="late_account")]
    f = WindowsLogonFailureDetector().analyze(entries)[0]
    assert f.extra["targeted_accounts"] == ["Administrator"]


def test_unattributable_local_failures_are_not_aggregated():
    for kw in ({"ip": None, "machine": None, "account": None}, {"ip": None, "machine": "", "account": "-"},
               {"ip": None, "machine": "WIN-DC01", "account": None}, {"ip": "unknown", "machine": None, "account": "x"}):
        assert WindowsLogonFailureDetector().analyze(_burst(**kw)) == [], kw


def test_same_time_success_is_not_subsequent():
    entries = _burst() + [_win(4624, 9)]  # same second as the last failure
    f = WindowsLogonFailureDetector().analyze(entries)[0]
    assert f.severity == "HIGH" and f.extra["success_after"] is False


def test_success_for_another_account_or_machine_is_context_only():
    for success in (_win(4624, 20, account="someone_else"), _win(4624, 20, machine="WIN-WS07"),
                    _win(4624, 20, account=None)):
        f = WindowsLogonFailureDetector().analyze(_burst() + [success])[0]
        assert f.severity == "HIGH", success.fields
        assert f.extra["unrelated_successes"] == 1
        assert "context only" in f.extra["severity_reason"]


def test_later_success_for_a_targeted_account_escalates():
    f = WindowsLogonFailureDetector().analyze(_burst() + [_win(4624, 20)])[0]
    assert f.severity == "CRITICAL" and f.extra["success_after"] is True
    assert f.extra["unrelated_successes"] == 0
    # Outside the window after the burst: no escalation.
    f = WindowsLogonFailureDetector().analyze(_burst() + [_win(4624, 9 + 61)])[0]
    assert f.severity == "HIGH"


def test_success_without_known_machine_still_matches_by_account():
    f = WindowsLogonFailureDetector().analyze(_burst() + [_win(4624, 20, machine=None)])[0]
    assert f.severity == "CRITICAL"
