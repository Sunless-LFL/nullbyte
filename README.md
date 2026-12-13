# Nullbyte

[![Verification](https://github.com/Sunless-LFL/nullbyte/actions/workflows/verify.yml/badge.svg)](https://github.com/Sunless-LFL/nullbyte/actions/workflows/verify.yml)

A command-line security log analyzer. Nullbyte parses web, SSH, syslog and Windows event logs, runs detection rules for common attack patterns, stores findings in SQLite and renders a terminal dashboard. Everything runs locally by default.

![Output of nullbyte analyze sample_logs/](docs/demo-analyze.svg)

*Unedited output of `nullbyte analyze sample_logs/`, captured by [`tools/capture_demo_svg.py`](tools/capture_demo_svg.py). The logs are synthetic; see [Sample logs](#sample-logs).*

## Detections

| Rule | Source | Example in the sample logs |
| --- | --- | --- |
| `brute_force_ssh` | SSH auth log | 40 failed passwords from one address within 60 s |
| `sql_injection` | Web access log | `UNION SELECT`, `' OR '1'='1`, `;DROP TABLE` |
| `xss_attempt` | Web access log | `<script>` in the query string |
| `suspicious_user_agent` | Web access log | `sqlmap`, `Nikto` |
| `privilege_escalation` | syslog `sudo`, Windows 4672 | `www-data` running `/bin/bash -i` as root |
| `port_scan` | Firewall lines in syslog | many destination ports from one source within 30 s |

Severities run from `LOW` to `CRITICAL`; each scan gets a heuristic 0–100 risk score. Thresholds are configurable (`detection.brute_force.threshold`, `window_seconds`, …).

## Architecture

```mermaid
flowchart LR
    F["files or directory<br/>.log .txt .csv .gz"] --> D["format detection"]
    D --> P1[Apache / Nginx] & P2[SSH auth] & P3[syslog] & P4[Windows CSV]
    P1 & P2 & P3 & P4 --> E["LogEntry stream"]
    E --> R["detector registry"]
    R --> S[("SQLite<br/>sessions · findings")]
    S --> UI["dashboard · report · history · export"]
    R -. "opt-in, public IPs only" .-> G["Geo-IP"]
    W["watch: tail a file"] --> R
```

Details in [HOW_IT_WORKS.md](HOW_IT_WORKS.md).

## Install and run

Python 3.10 or newer.

```sh
git clone https://github.com/Sunless-LFL/nullbyte.git
cd nullbyte
python -m venv .venv
# activate: source .venv/bin/activate   or   .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"

nullbyte analyze sample_logs/                   # directory or single file
nullbyte analyze /var/log/auth.log --severity HIGH
nullbyte report --severity CRITICAL             # findings of the latest scan
nullbyte history                                # past scans
nullbyte export --format json --output findings.json
nullbyte watch /var/log/auth.log                # tail a file and alert live
```

`python -m nullbyte …` works the same way.

![Output of nullbyte history](docs/demo-history.svg)

## Data boundary

- Treat `nullbyte.db` and exports as sensitive; they contain log excerpts.
- **Geo-IP enrichment is off by default.** Enabling it (`detection.geo_ip.enabled: true` in `nullbyte.yml`) sends attacker addresses to `ip-api.com` over plain HTTP.
- Even when enabled, private, loopback, link-local, CGNAT, multicast, documentation and malformed addresses are never sent.
- `analyze --offline` overrides a config file that enables it.

## Sample logs

[`sample_logs/`](sample_logs) is produced by [`tools/generate_sample_logs.py`](tools/generate_sample_logs.py) with a fixed seed. All addresses are RFC 5737 documentation or private addresses. A test regenerates the files and checks that they match byte for byte.

## Verification

```sh
python -m pytest
```

126 tests: parsers, detectors, engine, renderer, watcher, CLI, Geo-IP privacy, reproducible samples. [CI](.github/workflows/verify.yml) runs them on Ubuntu and Windows with Python 3.10–3.12. It then builds the sdist and wheel, installs the wheel outside the source tree and checks the result on the sample logs (22 findings, no enrichment).

## Limitations

- **No Windows logon brute-force rule.** Event 4625 is parsed but not aggregated; the 14 failures in the sample raise no finding.
- **`.evtx` is not parsed natively.** It is routed to the CSV parser; export with `Get-WinEvent … | Export-Csv` first.
- **Repeated findings are not grouped.** Each scanner request is its own row (12 rows for two scanners above).
- **Pattern matching only.** Injection and XSS rules are regular expressions on the request line. They miss encoded or POST-body payloads and can flag benign URLs.
- **Compressed file suffix bug.** `parsers/detector.py` uses `rstrip(".gz")`, which strips characters, not a suffix.
- `report` on a filtered view shows `Files scanned: ?` and a risk score of 0.

## Roadmap

1. Windows 4625 brute-force rule and native `.evtx` parsing.
2. Group repeated findings by rule and source (count, first and last seen).
3. Offline Geo-IP database instead of a web API.
4. Sigma rule import.

## License

[MIT](LICENSE)
