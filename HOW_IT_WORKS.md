# How Nullbyte Works

Nullbyte is a command-line security tool that reads system/web/auth log files, spots suspicious patterns (threats), and gives you a report.

---

## The Big Picture

```
Log Files  →  Parsers  →  Log Entries  →  Detectors  →  Findings  →  Report
```

1. You point the tool at a log file or folder.
2. The right parser reads and normalizes each line into a `LogEntry`.
3. Every detector scans all entries looking for a specific threat pattern.
4. Matching threats become `Finding` objects (with severity, IP, evidence).
5. Findings are saved to a local SQLite database and printed as a report.

---

## Main Commands

| Command | What it does |
|---|---|
| `nullbyte analyze <path>` | Full scan — parse + detect + report |
| `nullbyte watch <logfile>` | Tail a live log file and alert in real time |
| `nullbyte report` | Re-display results from the last scan |
| `nullbyte history` | Show a table of past scan sessions |
| `nullbyte export` | Export last scan's findings to JSON or CSV |

---

## Step 1 — Parsing (`nullbyte/parsers/`)

Each parser handles one log format:

| Parser | Format |
|---|---|
| `apache.py` | Apache / Nginx access logs |
| `ssh.py` | SSH auth logs (`/var/log/auth.log`) |
| `syslog.py` | Generic Linux syslog |
| `windows.py` | Windows Event Log |

`parsers/detector.py` auto-detects which parser to use by sampling the first few lines of a file.

Every parser produces `LogEntry` objects with a consistent shape: `timestamp`, `source_ip`, `raw_line`, `log_format`, and a `fields` dict for format-specific data.

Compressed `.gz` files are handled automatically.

---

## Step 2 — Detection (`nullbyte/detectors/`)

Six detectors run against the full list of entries:

| Detector | What it catches |
|---|---|
| `BruteForceDetector` | Many SSH login failures from one IP in a short window |
| `PortScanDetector` | One IP hitting many different ports |
| `SQLInjectionDetector` | SQL keywords in HTTP request paths |
| `XSSDetector` | Script injection patterns in HTTP requests |
| `PrivilegeEscalationDetector` | `sudo` failures or `su` abuse in auth logs |
| `SuspiciousUserAgentDetector` | Known scanner/exploit tool user-agents |

Each detector implements `analyze(entries) → list[Finding]`. A `Finding` records the rule name, severity (`LOW / MEDIUM / HIGH / CRITICAL`), description, source IP, and supporting evidence lines.

---

## Step 3 — Enrichment

After detection, findings are enriched with:
- **Geo-IP** — maps the source IP to a country/city (optional, disabled by default).
- **Risk score** — a single number summarising the overall severity of all findings.

---

## Step 4 — Storage (`nullbyte/storage/`)

Results are persisted to a local SQLite database so you can re-run `nullbyte report` or `nullbyte history` without re-scanning. Each run is stored as a **session** with a timestamp, file count, and threat count.

---

## Step 5 — Reporting (`nullbyte/reports/renderer.py`)

The renderer supports three output formats:

- `table` — rich colored table in the terminal (default)
- `json` — machine-readable JSON
- `minimal` — plain text, one line per finding

Reports can be written to a file with `--output`.

---

## Live Watch Mode

`nullbyte watch` is different from `analyze`:

1. It seeks to the **end** of the file on startup (skips old content).
2. It loops, reading new lines as they arrive (polling every ~0.5 s).
3. Each new line is parsed and added to a rolling window of the last 5,000 entries.
4. All detectors re-run against that window, and any *new* finding is printed immediately.
5. Duplicate alerts are suppressed via a fingerprint hash.

---

## Configuration

`nullbyte/config.py` loads settings (thresholds, geo-IP toggle, etc.) from a config file. Detection thresholds like "10 failures in 60 seconds = brute force" can be tuned there without touching code.
