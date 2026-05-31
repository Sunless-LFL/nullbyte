"""SQLite schema definitions for LogSentinel."""

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sessions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT    NOT NULL DEFAULT (datetime('now')),
    files_scanned   INTEGER NOT NULL DEFAULT 0,
    entries_parsed  INTEGER NOT NULL DEFAULT 0,
    threat_count    INTEGER NOT NULL DEFAULT 0,
    risk_score      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    rule_name   TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    description TEXT    NOT NULL,
    source_ip   TEXT,
    timestamp   TEXT,
    evidence    TEXT,   -- JSON array
    extra       TEXT,   -- JSON object
    geo         TEXT,   -- JSON object
    fingerprint TEXT,   -- SHA256 of (rule_name + source_ip + description[:80])
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_findings_session ON findings(session_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_source_ip ON findings(source_ip);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
"""
