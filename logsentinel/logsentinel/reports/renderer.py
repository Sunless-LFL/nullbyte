"""Render scan findings as JSON."""

from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console

from logsentinel.constants import SEVERITY_LEVELS

_console = Console()


def render_report(
    findings: list,
    fmt: str = "table",
    output_path: Path | None = None,
    metadata: dict | None = None,
) -> None:
    """Render findings to stdout or a file."""
    rows = _normalize(findings)
    _render_json(rows, output_path)


def _normalize(findings: list) -> list[dict]:
    result = []
    for f in findings:
        if isinstance(f, dict):
            result.append(f)
        else:
            result.append(f.to_dict())
    return result


def _parse_geo(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except Exception:
            return {}
    return {}


def _render_json(rows: list[dict], output_path: Path | None) -> None:
    payload = json.dumps(rows, indent=2, default=str)
    if output_path:
        output_path.write_text(payload, encoding="utf-8")
    else:
        _console.print_json(payload)
