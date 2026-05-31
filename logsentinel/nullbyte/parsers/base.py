"""Abstract base class for all log parsers."""

from __future__ import annotations

import gzip
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Generator


@dataclass
class LogEntry:
    """Normalized log entry produced by all parsers."""

    timestamp: datetime | None
    source_ip: str | None
    raw_line: str
    log_format: str
    fields: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.fields is None:
            self.fields = {}

    @property
    def ip(self) -> str | None:
        return self.source_ip

    def get(self, key: str, default=None):
        return self.fields.get(key, default)


class BaseLogParser(ABC):
    """Abstract log parser. Subclasses must implement `parse_line`."""

    def __init__(self, encoding: str = "utf-8"):
        self.encoding = encoding
        self._parse_errors = 0
        self._lines_parsed = 0

    @property
    @abstractmethod
    def log_format(self) -> str:
        """Identifier string for this log format."""

    @abstractmethod
    def parse_line(self, line: str) -> LogEntry | None:
        """Parse a single log line. Return None if the line cannot be parsed."""

    @abstractmethod
    def can_parse(self, sample_lines: list[str]) -> bool:
        """Return True if this parser recognises the given sample lines."""

    def parse_file(self, path: Path) -> Generator[LogEntry, None, None]:
        """Yield LogEntry objects from a file, handling gzip and encoding errors."""
        if path.stat().st_size == 0:
            return

        opener = gzip.open if path.suffix == ".gz" else open
        mode = "rt"

        try:
            with opener(path, mode, encoding=self.encoding, errors="replace") as fh:
                for line in fh:
                    line = line.rstrip("\n\r")
                    if not line.strip():
                        continue
                    self._lines_parsed += 1
                    try:
                        entry = self.parse_line(line)
                        if entry is not None:
                            yield entry
                    except Exception:
                        self._parse_errors += 1
        except (OSError, IOError) as exc:
            raise RuntimeError(f"Cannot open log file {path}: {exc}") from exc

    @property
    def stats(self) -> dict:
        return {
            "lines_parsed": self._lines_parsed,
            "parse_errors": self._parse_errors,
        }

    @staticmethod
    def _extract_ip(text: str) -> str | None:
        match = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text)
        return match.group(1) if match else None
