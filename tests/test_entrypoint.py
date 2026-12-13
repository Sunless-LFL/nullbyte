import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("flag", ["--help", "--version"])
def test_module(flag):
    result = subprocess.run([sys.executable, "-m", "nullbyte", flag],
                            capture_output=True, text=True, check=True)
    assert "Nullbyte" in result.stdout


def test_fixture():
    log = Path(__file__).resolve().parents[1] / "sample_logs" / "auth.log"
    assert len(log.read_text().splitlines()) == 12


def test_sample_analysis(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    log = Path(__file__).resolve().parents[1] / "sample_logs"
    result = subprocess.run(
        [sys.executable, "-m", "nullbyte", "analyze", str(log), "--format", "minimal"],
        cwd=tmp_path, capture_output=True, text=True, check=True,
    )
    assert "HIGH: 1" in result.stdout
    assert "Enriching IPs" not in result.stdout
