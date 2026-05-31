"""SSH / auth.log parser."""

from __future__ import annotations

import re
from datetime import datetime

from logsentinel.parsers.base import BaseLogParser, LogEntry

_SYSLOG_HEADER = re.compile(
    r"(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>\S+):\s+(?P<msg>.*)"
)

_FAILED_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"
)
_DISCONNECT_RE = re.compile(
    r"Disconnected from (?:invalid user )?(?P<user>\S+)?\s*(?P<ip>\d+\.\d+\.\d+\.\d+)"
)
_CONNECTION_CLOSED_RE = re.compile(
    r"Connection closed by (?:invalid user )?(?P<user>\S+)?\s*(?P<ip>\d+\.\d+\.\d+\.\d+)"
)

_MONTH_MAP = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1
)}


class SSHLogParser(BaseLogParser):
    """Parses OpenSSH sshd entries from /var/log/auth.log (Linux/BSD)."""

    log_format = "ssh_auth"

    def can_parse(self, sample_lines: list[str]) -> bool:
        return any("sshd" in line for line in sample_lines[:20])

    def parse_line(self, line: str) -> LogEntry | None:
        hdr = _SYSLOG_HEADER.match(line)
        if not hdr or "sshd" not in hdr.group("proc"):
            return None

        msg = hdr.group("msg")
        timestamp = self._parse_timestamp(hdr)

        for pattern, event_name in [
            (_FAILED_RE, "failed_password"),
            (_ACCEPTED_RE, "accepted"),
            (_INVALID_USER_RE, "invalid_user"),
            (_DISCONNECT_RE, "disconnect"),
            (_CONNECTION_CLOSED_RE, "connection_closed"),
        ]:
            m = pattern.search(msg)
            if m:
                groups = m.groupdict()
                return LogEntry(
                    timestamp=timestamp,
                    source_ip=groups.get("ip"),
                    raw_line=line,
                    log_format=self.log_format,
                    fields={
                        "event": event_name,
                        "username": groups.get("user", ""),
                        "port": int(groups["port"]) if groups.get("port") else None,
                        "host": hdr.group("host"),
                        "process": hdr.group("proc"),
                    },
                )

        return None

    @staticmethod
    def _parse_timestamp(hdr) -> datetime | None:
        try:
            month = _MONTH_MAP.get(hdr.group("month"), 1)
            day = int(hdr.group("day"))
            h, m, s = map(int, hdr.group("time").split(":"))
            return datetime(datetime.now().year, month, day, h, m, s)
        except (ValueError, KeyError):
            return None
