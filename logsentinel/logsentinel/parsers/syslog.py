"""Generic syslog parser (RFC 3164 style)."""

from __future__ import annotations

import re
from datetime import datetime

from logsentinel.parsers.base import BaseLogParser, LogEntry

_SYSLOG_RE = re.compile(
    r"(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)"
)

_SUDO_RE = re.compile(
    r"\s*(?P<user>\S+)\s+:\s+TTY=\S+\s+;\s+PWD=\S+\s+;\s+USER=(?P<runas>\S+)\s+;\s+COMMAND=(?P<cmd>.*)"
)
_OOM_RE = re.compile(r"Out of memory|OOM killer|Killed process")
_KERNEL_FIREWALL_RE = re.compile(r"Firewall:|iptables:|UFW\s+BLOCK")

_MONTH_MAP = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1
)}


class SyslogParser(BaseLogParser):
    """Parses standard RFC 3164 syslog format."""

    log_format = "syslog"

    def can_parse(self, sample_lines: list[str]) -> bool:
        matched = sum(1 for line in sample_lines[:15] if _SYSLOG_RE.match(line))
        return matched >= 1

    def parse_line(self, line: str) -> LogEntry | None:
        m = _SYSLOG_RE.match(line)
        if not m:
            return None

        timestamp = self._parse_timestamp(m)
        msg = m.group("msg")
        process = m.group("process")
        pid = m.group("pid")

        fields: dict = {
            "host": m.group("host"),
            "process": process,
            "pid": int(pid) if pid else None,
            "message": msg,
        }

        source_ip = self._extract_ip(msg)

        sudo_m = _SUDO_RE.match(msg)
        if sudo_m:
            fields["event"] = "sudo"
            fields["username"] = sudo_m.group("user")
            fields["run_as"] = sudo_m.group("runas")
            fields["command"] = sudo_m.group("cmd").strip()
        elif _OOM_RE.search(msg):
            fields["event"] = "oom_kill"
        elif _KERNEL_FIREWALL_RE.search(msg):
            fields["event"] = "firewall_block"
            source_ip = self._extract_ip(msg) or source_ip
        else:
            fields["event"] = "generic"

        return LogEntry(
            timestamp=timestamp,
            source_ip=source_ip,
            raw_line=line,
            log_format=self.log_format,
            fields=fields,
        )

    @staticmethod
    def _parse_timestamp(m) -> datetime | None:
        try:
            month = _MONTH_MAP.get(m.group("month"), 1)
            day = int(m.group("day"))
            h, mi, s = map(int, m.group("time").split(":"))
            return datetime(datetime.now().year, month, day, h, mi, s)
        except (ValueError, KeyError):
            return None
