"""Windows Event Log CSV export parser."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from pathlib import Path
from typing import Generator

from nullbyte.parsers.base import BaseLogParser, LogEntry
from nullbyte.parsers.compressed import guarded, open_text

_WINDOWS_EVENT_IDS = {
    4624: "logon_success",
    4625: "logon_failure",
    4634: "logoff",
    4648: "explicit_credential_logon",
    4672: "special_privilege_assigned",
    4688: "process_created",
    4698: "scheduled_task_created",
    4720: "user_account_created",
    4728: "member_added_security_group",
    4732: "member_added_local_group",
    4756: "member_added_universal_group",
    7045: "service_installed",
}

_HIGH_VALUE_IDS = {4625, 4648, 4672, 4688, 4698, 4720, 7045}


class WindowsEventParser(BaseLogParser):
    """Parses Windows Event Log exports in CSV format (e.g. from Event Viewer)."""

    log_format = "windows_event"

    # Required column names (case-insensitive match)
    _REQUIRED_COLS = {"id", "timecreated"}

    def can_parse(self, sample_lines: list[str]) -> bool:
        if not sample_lines:
            return False
        header = sample_lines[0].lower()
        return "id" in header and "timecreated" in header

    def parse_file(self, path: Path) -> Generator[LogEntry, None, None]:
        try:
            with open_text(path, "utf-8-sig") as fh:
                reader = csv.DictReader(guarded(fh))
                if reader.fieldnames is None:
                    return

                col_map = {col.strip().lower(): col for col in reader.fieldnames}

                if not self._REQUIRED_COLS.issubset(col_map.keys()):
                    return

                for row in reader:
                    self._lines_parsed += 1
                    try:
                        entry = self._parse_row(row, col_map)
                        if entry:
                            yield entry
                    except Exception:
                        self._parse_errors += 1
        except (OSError, IOError) as exc:
            raise RuntimeError(f"Cannot open {path}: {exc}") from exc

    def parse_line(self, line: str) -> LogEntry | None:
        return None

    def _parse_row(self, row: dict, col_map: dict) -> LogEntry | None:
        def get(name: str) -> str:
            col = col_map.get(name, "")
            return (row.get(col) or "").strip()

        raw_id = get("id")
        if not raw_id.isdigit():
            return None

        event_id = int(raw_id)
        timestamp = self._parse_ts(get("timecreated"))
        message = get("message")
        machine = get("machinename")
        level = get("leveldisplayname")
        user_id = get("userid")

        account = self._extract_account(message)
        source_ip = self._extract_ip(message)

        fields = {
            "event_id": event_id,
            "event_name": _WINDOWS_EVENT_IDS.get(event_id, f"event_{event_id}"),
            "level": level,
            "machine": machine,
            "user_id": user_id,
            "account": account,
            "message": message,
            "high_value": event_id in _HIGH_VALUE_IDS,
        }

        return LogEntry(
            timestamp=timestamp,
            source_ip=source_ip,
            raw_line=str(row),
            log_format=self.log_format,
            fields=fields,
        )

    @staticmethod
    def _parse_ts(ts_str: str) -> datetime | None:
        for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%m/%d/%Y %H:%M:%S"):
            try:
                return datetime.strptime(ts_str, fmt)
            except ValueError:
                continue
        return None

    @staticmethod
    def _extract_account(message: str) -> str | None:
        for keyword in ["Account:", "Account Name:", "New Logon:"]:
            idx = message.find(keyword)
            if idx != -1:
                chunk = message[idx + len(keyword):].strip().split()[0] if message[idx + len(keyword):].strip() else ""
                if chunk:
                    return chunk.rstrip(".,")
        return None
