"""Multi-file batch ingestion pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Generator

from logsentinel.parsers.base import BaseLogParser, LogEntry
from logsentinel.parsers.detector import detect_parser

_SUPPORTED_EXTENSIONS = {".log", ".txt", ".gz", ".csv", ".evtx", ""}


def collect_log_files(root: Path) -> list[Path]:
    """Return all log-like files under root (recursive)."""
    if root.is_file():
        return [root]

    files: list[Path] = []
    for path in root.rglob("*"):
        if path.is_file() and path.suffix.lower() in _SUPPORTED_EXTENSIONS:
            files.append(path)

    return sorted(files)


def ingest_files(paths: list[Path]) -> Generator[tuple[Path, LogEntry], None, None]:
    """Yield (file_path, LogEntry) tuples from all provided log files."""
    for path in paths:
        parser = detect_parser(path)
        try:
            for entry in parser.parse_file(path):
                yield path, entry
        except RuntimeError:
            continue


def ingest_path(root: Path) -> Generator[tuple[Path, LogEntry], None, None]:
    """Convenience: collect files under root and ingest them all."""
    files = collect_log_files(root)
    yield from ingest_files(files)
