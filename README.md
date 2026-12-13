# Nullbyte  /  Log triage

**Which events deserve a second look?** Run a reproducible SSH failure burst through a Python detection pipeline, then inspect its findings locally.

```mermaid
flowchart LR
  A[Log files] --> B[Parsers] --> C[Detectors]
  C --> D[Severity filter] --> E[(SQLite)]
  E --> F[Report or export]
```

## First run

Use Python 3.10+ in a fresh environment. From the repository root,

```sh
python -m venv .venv
# Activate with source .venv/bin/activate or .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m nullbyte analyze sample_logs/ --format minimal --offline
nullbyte history
python -m pytest
```

![Terminal transcript of the synthetic SSH sample](docs/run.svg)

The twelve records use a documentation address. One HIGH finding describes the burst, not twelve separate compromises. The score is a heuristic. Use `nullbyte analyze --help` for severity and export options.

## Data boundary

Treat the SQLite history and exports as sensitive. Geo-IP enrichment is disabled by default. Opting in sends addresses to an external HTTP endpoint in plaintext. Use `analyze --offline` to override local YAML settings. Malformed, private and documentation addresses are excluded from enrichment. Keep it off for real incident data. Use synthetic records for issues and test reports.

[Internals](HOW_IT_WORKS.md) · [Build and test](.github/workflows/verify.yml)
