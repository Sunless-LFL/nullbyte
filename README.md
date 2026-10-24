# Nullbyte

A powerful command-line security log analyzer for detecting threats, analyzing attack patterns, and generating actionable security reports.

## Features

- **Multi-format parsing** — Apache/Nginx access logs, SSH auth logs, syslog, Windows Event logs
- **Threat detection** — Brute force, port scans, SQLi, XSS, privilege escalation, suspicious user agents
- **Geo-IP enrichment** — Automatically resolves attacker IPs to countries/cities
- **IP reputation scoring** — Scores IPs based on attack frequency and pattern severity
- **Persistent storage** — SQLite-backed findings with full scan history
- **Rich terminal UI** — Color-coded severity tables, ASCII charts, animated progress
- **Flexible export** — JSON, CSV, and formatted reports
- **Live tailing** — Watch mode for real-time log monitoring

## Installation

```bash
git clone https://github.com/Sunless-LFL/nullbyte.git
cd nullbyte
pip install -r requirements.txt
pip install -e .
```

## Quick Start

```bash
# Analyze a directory of logs
python -m nullbyte analyze sample_logs/

# Analyze a single file with severity filter
python -m nullbyte analyze sample_logs/access.log --severity HIGH

# Generate a formatted report
python -m nullbyte report --format table

# View scan history
python -m nullbyte history

# Export findings to JSON
python -m nullbyte export --format json --output findings.json

# Watch a log file in real time
python -m nullbyte watch /var/log/auth.log
```

## Demo

> Screenshot coming soon.

## Demo Output

```
╔══════════════════════════════════════════════════════════════╗
║              Nullbyte — Security Analysis Report           ║
╚══════════════════════════════════════════════════════════════╝

 Scan Summary
 ┌─────────────────────┬────────────┐
 │ Metric              │ Value      │
 ├─────────────────────┼────────────┤
 │ Total Log Lines     │ 15,234     │
 │ Threats Detected    │ 47         │
 │ Unique Attacker IPs │ 12         │
 │ Risk Score          │ 87/100     │
 │ Scan Duration       │ 2.3s       │
 └─────────────────────┴────────────┘

 Threat Findings
 ┌──────────────────────────┬──────────┬───────────────┬──────────┐
 │ Rule                     │ Severity │ Source IP     │ Count    │
 ├──────────────────────────┼──────────┼───────────────┼──────────┤
 │ SSH Brute Force          │ CRITICAL │ 192.168.1.100 │ 523      │
 │ SQL Injection Attempt    │ HIGH     │ 10.0.0.45     │ 12       │
 │ Suspicious User Agent    │ MEDIUM   │ 172.16.0.8    │ 34       │
 │ Privilege Escalation     │ HIGH     │ local         │ 2        │
 └──────────────────────────┴──────────┴───────────────┴──────────┘

 Top Attacker IPs
 192.168.1.100 ████████████████████ 523
 10.0.0.45     ████                 12
 172.16.0.8    ███████              34
```

## CLI Reference

| Command    | Description                              |
|------------|------------------------------------------|
| `analyze`  | Parse logs and run detection engine      |
| `report`   | Display findings from last scan          |
| `history`  | Show past scan sessions                  |
| `export`   | Export findings to JSON or CSV           |
| `watch`    | Tail a log file and detect in real time  |

### Flags

| Flag           | Description                              |
|----------------|------------------------------------------|
| `--severity`   | Filter by severity: LOW/MEDIUM/HIGH/CRITICAL |
| `--output`     | Output file path for export/report       |
| `--format`     | Output format: table/json/minimal        |

## Project Structure

```
nullbyte/
├── nullbyte/
│   ├── cli.py          # Click entry point & commands
│   ├── config.py       # YAML config loader
│   ├── constants.py    # All magic strings & thresholds
│   ├── parsers/        # Log format parsers
│   ├── detectors/      # Threat detection rules
│   ├── storage/        # SQLite persistence layer
│   ├── reports/        # Report rendering
│   └── utils/          # Geo-IP, helpers
├── tests/              # Pytest test suite
├── sample_logs/        # Demo log files
└── .github/workflows/  # CI pipeline
```

## Sample Logs

The `sample_logs/` directory contains realistic fake log files for immediate demo use:
- `access.log` — Apache access log with SQLi and scanner traffic
- `auth.log` — SSH brute force attempts
- `syslog` — System log with sudo escalation events
- `windows_events.csv` — Windows Event Log export

## License

MIT License — see [LICENSE](LICENSE) for details.
