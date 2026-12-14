"""Auto-detect the correct parser for a given log file."""

from __future__ import annotations

from pathlib import Path

from nullbyte.parsers.apache import ApacheLogParser
from nullbyte.parsers.base import BaseLogParser
from nullbyte.parsers.ssh import SSHLogParser
from nullbyte.parsers.syslog import SyslogParser
from nullbyte.parsers.windows import WindowsEventParser

_ALL_PARSERS: list[BaseLogParser] = [
    ApacheLogParser(),
    SSHLogParser(),
    WindowsEventParser(),
    SyslogParser(),
]

_EXTENSION_HINTS: dict[str, type[BaseLogParser]] = {
    ".csv": WindowsEventParser,
    ".evtx": WindowsEventParser,
}


def detect_parser(path: Path) -> BaseLogParser:
    """Return the most appropriate parser for the given file."""
    # Look through a trailing .gz to the real extension (rstrip would strip characters, not a suffix).
    suffix = Path(path.stem).suffix.lower() if path.suffix.lower() == ".gz" else path.suffix.lower()
    if suffix in _EXTENSION_HINTS:
        return _EXTENSION_HINTS[suffix]()

    try:
        sample = _read_sample(path)
    except Exception:
        return SyslogParser()

    for parser in _ALL_PARSERS:
        if parser.can_parse(sample):
            return parser.__class__()

    return SyslogParser()


def _read_sample(path: Path, n: int = 20) -> list[str]:
    from nullbyte.parsers.compressed import guarded, open_text
    lines: list[str] = []
    with open_text(path, "utf-8") as fh:
        for line in guarded(fh):
            lines.append(line.rstrip())
            if len(lines) >= n:
                break
    return lines
