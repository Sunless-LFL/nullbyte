import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "sample_logs"


@pytest.mark.parametrize("flag", ["--help", "--version"])
def test_module(flag):
    result = subprocess.run([sys.executable, "-m", "nullbyte", flag],
                            capture_output=True, text=True, check=True)
    assert "Nullbyte" in result.stdout


def test_sample_logs_are_reproducible(tmp_path):
    """The committed sample logs are exactly what the seeded generator produces."""
    generator = ROOT / "tools" / "generate_sample_logs.py"
    if not generator.exists():  # sdist ships the logs but not the tools/ folder
        pytest.skip("generator not shipped")
    subprocess.run([sys.executable, str(generator), str(tmp_path)], check=True, capture_output=True)
    names = ["access.log", "auth.log", "syslog", "windows_events.csv"]
    for name in names:
        committed = (SAMPLES / name).read_bytes().replace(b"\r\n", b"\n")
        assert (tmp_path / name).read_bytes() == committed, name


def test_sample_analysis(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    result = subprocess.run(
        [sys.executable, "-m", "nullbyte", "analyze", str(SAMPLES), "--format", "minimal"],
        cwd=tmp_path, capture_output=True, text=True, check=True,
        env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8"},
    )
    assert "Total findings: 23" in result.stdout
    assert "CRITICAL: 14" in result.stdout
    assert "Enriching IPs" not in result.stdout  # Geo-IP is off unless opted in
