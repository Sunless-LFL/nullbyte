"""Render scan findings as Rich tables, JSON, or plain text."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from logsentinel.constants import SEVERITY_COLORS, SEVERITY_LEVELS

_console = Console()
_BAR_WIDTH = 38


def render_report(
    findings: list,
    fmt: str = "table",
    output_path: Path | None = None,
    metadata: dict | None = None,
) -> None:
    """Render findings to stdout or a file."""
    rows = _normalize(findings)
    meta = metadata or {}
    if fmt == "json":
        _render_json(rows, output_path)
    elif fmt == "minimal":
        _render_minimal(rows, meta, output_path)
    else:
        _render_table(rows, meta, output_path)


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


def _make_console(output_path: Path | None) -> tuple[Console, bool]:
    if output_path:
        fh = open(output_path, "w", encoding="utf-8")  # noqa: SIM115
        return Console(file=fh, highlight=False, markup=False), True
    return _console, False


def _risk_color(score: int) -> str:
    if score >= 75:
        return "red"
    if score >= 50:
        return "orange1"
    if score >= 25:
        return "yellow"
    return "green"


def _sev_order(sev: str) -> int:
    return SEVERITY_LEVELS.index(sev) if sev in SEVERITY_LEVELS else 0


def _render_table(rows: list[dict], meta: dict, output_path: Path | None) -> None:
    con, owns_file = _make_console(output_path)
    try:
        _print_summary_panel(con, rows, meta)
        if not rows:
            con.print("[green]No findings to display.[/green]")
            return
        _print_severity_bars(con, rows)
        _print_timeline(con, rows)
        _print_findings_table(con, rows)
        _print_ip_bar_chart(con, rows)
    finally:
        if owns_file:
            con.file.close()


def _print_summary_panel(con: Console, rows: list[dict], meta: dict) -> None:
    counts = Counter(r.get("severity", "LOW") for r in rows)
    risk = meta.get("risk_score", 0)
    files = meta.get("files_scanned", "?")
    entries = meta.get("entries_parsed", "?")
    entries_str = f"{entries:,}" if isinstance(entries, int) else str(entries)

    rule_counts = Counter(r.get("rule_name", "") for r in rows if r.get("rule_name"))
    top_rule = rule_counts.most_common(1)[0][0] if rule_counts else "—"

    ip_score: dict[str, tuple[int, int]] = {}
    for r in rows:
        ip = r.get("source_ip")
        if not ip:
            continue
        sev_idx = _sev_order(r.get("severity", "LOW"))
        cur = ip_score.get(ip, (-1, 0))
        ip_score[ip] = (max(cur[0], sev_idx), cur[1] + 1)

    top_ip = max(ip_score, key=lambda k: ip_score[k], default="—")
    unique_ips = len(ip_score)

    sev_parts = "  ".join(
        f"[{SEVERITY_COLORS.get(s, 'white')} bold]{s}[/]: {counts.get(s, 0)}"
        for s in reversed(SEVERITY_LEVELS)
        if counts.get(s, 0) > 0
    ) or "[dim]none[/dim]"

    risk_col = _risk_color(risk)
    body = (
        f"[bold]Files scanned:[/bold]  {files}    "
        f"[bold]Log entries:[/bold]  {entries_str}    "
        f"[bold]Unique IPs:[/bold]  {unique_ips}\n"
        f"[bold]Total findings:[/bold]  {len(rows)}    {sev_parts}\n"
        f"[bold]Risk score:[/bold]  [{risk_col} bold]{risk}/100[/]    "
        f"[bold]Top rule:[/bold]  [cyan]{top_rule}[/cyan]    "
        f"[bold]Most active IP:[/bold]  [cyan]{top_ip}[/cyan]"
    )
    con.print(Panel(body, title="[bold cyan]LogSentinel — Scan Dashboard[/bold cyan]", border_style="cyan"))


def _parse_ts(raw) -> datetime | None:
    if isinstance(raw, datetime):
        return raw
    if not raw:
        return None
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def _print_timeline(con: Console, rows: list[dict]) -> None:
    buckets: dict[str, int] = {}
    for r in rows:
        ts = _parse_ts(r.get("timestamp"))
        if ts is None:
            continue
        key = ts.strftime("%m-%d %H:00")
        buckets[key] = buckets.get(key, 0) + 1
    if not buckets:
        return
    sorted_buckets = sorted(buckets.items())
    if len(sorted_buckets) > 24:
        sorted_buckets = sorted_buckets[-24:]
    max_count = max(v for _, v in sorted_buckets)
    grid = Table.grid(padding=(0, 1))
    for label, count in sorted_buckets:
        bar_len = max(1, round(count / max_count * _BAR_WIDTH))
        intensity = count / max_count
        color = "red" if intensity >= 0.75 else "orange1" if intensity >= 0.50 else "yellow" if intensity >= 0.25 else "green"
        grid.add_row(
            Text(label, style="dim"),
            Text("█" * bar_len, style=color),
            Text(f" {count}", style=f"bold {color}"),
        )
    con.print(Panel(grid, title="[bold]Attack Timeline (per hour)[/bold]", border_style="dim"))


def _print_findings_table(con: Console, rows: list[dict]) -> None:
    table = Table(
        show_lines=True,
        border_style="dim",
        header_style="bold",
        title=f"[bold]Findings ({len(rows)})[/bold]",
        expand=True,
    )
    table.add_column("#", style="dim", width=4, justify="right", no_wrap=True)
    table.add_column("Severity", width=10, no_wrap=True)
    table.add_column("Rule", style="cyan", no_wrap=True)
    table.add_column("Source IP", no_wrap=True)
    table.add_column("Description", ratio=3)
    table.add_column("Geo", style="dim", no_wrap=True)
    table.add_column("Timestamp", style="dim", no_wrap=True, width=19)

    for i, row in enumerate(rows, 1):
        sev = row.get("severity", "LOW")
        color = SEVERITY_COLORS.get(sev, "white")
        geo = _parse_geo(row.get("geo"))
        geo_str = geo.get("country") or "—"
        ts = _parse_ts(row.get("timestamp"))
        ts_str = ts.strftime("%Y-%m-%d %H:%M:%S") if ts else "—"
        table.add_row(
            str(i),
            Text(sev, style=f"bold {color}"),
            row.get("rule_name", ""),
            row.get("source_ip") or "—",
            row.get("description", ""),
            geo_str,
            ts_str,
        )
    con.print(table)


def _print_ip_bar_chart(con: Console, rows: list[dict]) -> None:
    ip_data: dict[str, dict] = {}
    for r in rows:
        ip = r.get("source_ip")
        if not ip:
            continue
        if ip not in ip_data:
            geo = _parse_geo(r.get("geo"))
            ip_data[ip] = {"count": 0, "max_sev": "LOW", "country": geo.get("country") or ""}
        ip_data[ip]["count"] += 1
        rsev = r.get("severity", "LOW")
        if _sev_order(rsev) > _sev_order(ip_data[ip]["max_sev"]):
            ip_data[ip]["max_sev"] = rsev
    if not ip_data:
        return
    top = sorted(ip_data.items(), key=lambda x: x[1]["count"], reverse=True)[:10]
    max_count = top[0][1]["count"]
    grid = Table.grid(padding=(0, 1))
    for ip, data in top:
        color = SEVERITY_COLORS.get(data["max_sev"], "white")
        bar_len = max(1, round(data["count"] / max_count * _BAR_WIDTH))
        country = f" [{data['country']}]" if data["country"] else ""
        grid.add_row(
            Text(f"{ip:15}", style="cyan"),
            Text("█" * bar_len, style=color),
            Text(f" {data['count']}", style=f"bold {color}"),
            Text(country, style="dim"),
        )
    con.print(Panel(grid, title="[bold]Top Attacker IPs[/bold]", border_style="dim"))


def _print_severity_bars(con: Console, rows: list[dict]) -> None:
    counts = Counter(r.get("severity", "LOW") for r in rows)
    total = len(rows)
    if total == 0:
        return
    grid = Table.grid(padding=(0, 1))
    for sev in reversed(SEVERITY_LEVELS):
        cnt = counts.get(sev, 0)
        if cnt == 0:
            continue
        color = SEVERITY_COLORS.get(sev, "white")
        bar_len = max(1, round(cnt / total * _BAR_WIDTH))
        grid.add_row(
            Text(f"{sev:8}", style=f"bold {color}"),
            Text("█" * bar_len, style=color),
            Text(f" {cnt}", style=f"dim {color}"),
        )
    con.print(Panel(grid, title="[bold]Severity Distribution[/bold]", border_style="dim"))


def _render_minimal(rows: list[dict], meta: dict, output_path: Path | None) -> None:
    counts = Counter(r.get("severity", "LOW") for r in rows)
    lines = [f"Total findings: {len(rows)}"]
    for sev in reversed(SEVERITY_LEVELS):
        if counts[sev]:
            lines.append(f"  {sev}: {counts[sev]}")
    if "risk_score" in meta:
        lines.append(f"Risk score: {meta['risk_score']}/100")
    if "files_scanned" in meta:
        lines.append(f"Files scanned: {meta['files_scanned']}")
    text = "\n".join(lines)
    if output_path:
        output_path.write_text(text, encoding="utf-8")
    else:
        _console.print(text)


def _render_json(rows: list[dict], output_path: Path | None) -> None:
    payload = json.dumps(rows, indent=2, default=str)
    if output_path:
        output_path.write_text(payload, encoding="utf-8")
    else:
        _console.print_json(payload)
