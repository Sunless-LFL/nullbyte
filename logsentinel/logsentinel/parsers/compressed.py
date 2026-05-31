"""Helpers for reading compressed (gzip) log files."""

from __future__ import annotations

import gzip
import shutil
from pathlib import Path


def decompress_to_temp(gz_path: Path, dest_dir: Path) -> Path:
    """Decompress a .gz log file into dest_dir and return the destination path."""
    dest_name = gz_path.stem
    dest_path = dest_dir / dest_name
    with gzip.open(gz_path, "rb") as f_in, open(dest_path, "wb") as f_out:
        shutil.copyfileobj(f_in, f_out)
    return dest_path


def is_compressed(path: Path) -> bool:
    return path.suffix.lower() == ".gz"
