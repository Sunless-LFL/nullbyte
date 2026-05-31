"""SQLite-backed findings repository with CRUD, deduplication, and export."""

from __future__ import annotations

import csv
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from logsentinel.constants import DEFAULT_DB_PATH, SEVERITY_ORDER
from logsentinel.detectors.base import Finding
from logsentinel.storage.models import SCHEMA_SQL


def _fingerprint(finding: Finding) -> str:
    raw = f"{finding.rule_name}|{finding.source_ip}|{finding.description[:80]}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


class FindingsRepository:
    """Manages persistence of scan sessions and findings in SQLite."""

    def __init__(self, db_path: Path | str | None = None):
        self._db_path = Path(db_path) if db_path else Path(DEFAULT_DB_PATH)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def save_session(
        self,
        files_scanned: int = 0,
        entries_parsed: int = 0,
        threat_count: int = 0,
        risk_score: int = 0,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO sessions (files_scanned, entries_parsed, threat_count, risk_score) "
                "VALUES (?, ?, ?, ?)",
                (files_scanned, entries_parsed, threat_count, risk_score),
            )
            return cur.lastrowid

    def save_findings(self, session_id: int, findings: list[Finding]) -> int:
        """Persist findings, deduplicating within the session."""
        seen_fps: set[str] = set()
        rows = []
        for f in findings:
            fp = _fingerprint(f)
            if fp in seen_fps:
                continue
            seen_fps.add(fp)
            rows.append((
                session_id,
                f.rule_name,
                f.severity,
                f.description,
                f.source_ip,
                f.timestamp.isoformat() if f.timestamp else None,
                json.dumps(f.evidence),
                json.dumps(f.extra),
                json.dumps(f.geo),
                fp,
            ))

        with self._connect() as conn:
            conn.executemany(
                "INSERT INTO findings "
                "(session_id, rule_name, severity, description, source_ip, timestamp, "
                "evidence, extra, geo, fingerprint) VALUES (?,?,?,?,?,?,?,?,?,?)",
                rows,
            )
        return len(rows)

    def get_latest_session_findings(
        self, severity_filter: str | None = None
    ) -> list[dict]:
        with self._connect() as conn:
            row = conn.execute("SELECT id FROM sessions ORDER BY id DESC LIMIT 1").fetchone()
            if not row:
                return []
            session_id = row["id"]

            query = "SELECT * FROM findings WHERE session_id = ?"
            params: list[Any] = [session_id]

            if severity_filter:
                min_idx = SEVERITY_ORDER.get(severity_filter.upper(), 0)
                valid = [s for s, i in SEVERITY_ORDER.items() if i >= min_idx]
                placeholders = ",".join("?" * len(valid))
                query += f" AND severity IN ({placeholders})"
                params.extend(valid)

            query += " ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END"

            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def get_sessions(self, limit: int = 10) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_session(self, session_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))

    def export_json(self, findings: list[dict], path: Path) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(findings, f, indent=2, default=str)

    def export_csv(self, findings: list[dict], path: Path) -> None:
        if not findings:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=findings[0].keys())
            writer.writeheader()
            writer.writerows(findings)

    def get_finding_by_id(self, finding_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return dict(row) if row else None
