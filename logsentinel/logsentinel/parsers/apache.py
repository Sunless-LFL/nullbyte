"""Apache / Nginx combined access log parser."""

from __future__ import annotations

import re
from datetime import datetime

from logsentinel.parsers.base import BaseLogParser, LogEntry

# Combined Log Format + optional referrer/UA fields
_COMBINED_RE = re.compile(
    r'(?P<ip>\S+)\s+'          # client IP
    r'\S+\s+'                   # ident
    r'(?P<user>\S+)\s+'         # auth user
    r'\[(?P<time>[^\]]+)\]\s+'  # [timestamp]
    r'"(?P<method>\S+)\s+'      # HTTP method
    r'(?P<path>\S+)\s+'         # request path
    r'(?P<proto>[^"]+)"\s+'     # protocol
    r'(?P<status>\d{3})\s+'     # status code
    r'(?P<size>\S+)'            # response size
    r'(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<ua>[^"]*)")?'  # optional referer + UA
)

_TIMESTAMP_FMT = "%d/%b/%Y:%H:%M:%S %z"


class ApacheLogParser(BaseLogParser):
    """Parses Apache and Nginx combined/common access log format."""

    log_format = "apache_access"

    def can_parse(self, sample_lines: list[str]) -> bool:
        return any(_COMBINED_RE.match(line) for line in sample_lines[:10])

    def parse_line(self, line: str) -> LogEntry | None:
        m = _COMBINED_RE.match(line)
        if not m:
            return None

        timestamp = None
        try:
            timestamp = datetime.strptime(m.group("time"), _TIMESTAMP_FMT)
        except ValueError:
            pass

        size_raw = m.group("size")
        size = int(size_raw) if size_raw.isdigit() else 0

        fields = {
            "user": m.group("user"),
            "method": m.group("method"),
            "path": m.group("path"),
            "protocol": m.group("proto"),
            "status": int(m.group("status")),
            "size": size,
            "referrer": m.group("referrer") or "",
            "user_agent": m.group("ua") or "",
        }

        return LogEntry(
            timestamp=timestamp,
            source_ip=m.group("ip"),
            raw_line=line,
            log_format=self.log_format,
            fields=fields,
        )
