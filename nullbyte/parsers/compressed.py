"""Helpers for reading compressed (gzip) log files."""

from __future__ import annotations

import gzip
import io
import shutil
import zlib
from pathlib import Path
from typing import IO, Iterator


class UnreadableLogError(RuntimeError):
    """A log file could not be read. The message never includes file content."""


def is_compressed(path: Path) -> bool:
    return path.suffix.lower() == ".gz"


def open_text(path: Path, encoding: str = "utf-8", errors: str = "replace") -> IO[str]:
    """Open a log as text, through gzip when the name ends in .gz (any case)."""
    if is_compressed(path):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding=encoding, errors=errors, newline=None)
    return open(path, "r", encoding=encoding, errors=errors)


def guarded(lines: IO[str]) -> Iterator[str]:
    """Iterate a text handle, turning archive damage into UnreadableLogError."""
    try:
        yield from lines
    except (gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise UnreadableLogError("compressed file is corrupt or truncated") from exc


def decompress_to_temp(gz_path: Path, dest_dir: Path) -> Path:
    """Decompress a .gz log file into dest_dir and return the destination path."""
    dest_name = gz_path.stem
    dest_path = dest_dir / dest_name
    with gzip.open(gz_path, "rb") as f_in, open(dest_path, "wb") as f_out:
        shutil.copyfileobj(f_in, f_out)
    return dest_path
