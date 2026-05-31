"""Shared pytest fixtures for LogSentinel test suite."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from logsentinel import config


@pytest.fixture(autouse=True)
def reset_config():
    """Reset config cache between tests so each test starts clean."""
    config.reset()
    yield
    config.reset()


@pytest.fixture
def tmp_db(tmp_path: Path):
    """Provide a temporary SQLite database path."""
    return tmp_path / "test_logsentinel.db"


@pytest.fixture
def sample_apache_log(tmp_path: Path) -> Path:
    """Create a minimal Apache access log file for testing."""
    log_content = (
        '192.168.1.1 - - [10/Oct/2024:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326\n'
        '10.0.0.5 - - [10/Oct/2024:13:55:37 -0700] "GET /admin?id=1 OR 1=1-- HTTP/1.1" 200 512\n'
        '192.168.1.2 - - [10/Oct/2024:13:55:38 -0700] "GET /page HTTP/1.1" 404 128\n'
        '10.0.0.5 - - [10/Oct/2024:13:55:39 -0700] "POST /login HTTP/1.1" 401 64\n'
        '10.0.0.5 - - [10/Oct/2024:13:55:40 -0700] "POST /login HTTP/1.1" 401 64\n'
    )
    log_file = tmp_path / "access.log"
    log_file.write_text(log_content, encoding="utf-8")
    return log_file


@pytest.fixture
def sample_ssh_log(tmp_path: Path) -> Path:
    """Create a minimal SSH auth.log file for testing."""
    log_content = (
        "Oct 10 14:00:01 server sshd[1234]: Failed password for root from 192.168.1.100 port 54321 ssh2\n"
        "Oct 10 14:00:02 server sshd[1234]: Failed password for root from 192.168.1.100 port 54322 ssh2\n"
        "Oct 10 14:00:03 server sshd[1234]: Failed password for admin from 192.168.1.100 port 54323 ssh2\n"
        "Oct 10 14:00:04 server sshd[1234]: Accepted password for ubuntu from 10.0.0.1 port 22 ssh2\n"
        "Oct 10 14:00:05 server sshd[1234]: Failed password for root from 192.168.1.100 port 54324 ssh2\n"
    )
    log_file = tmp_path / "auth.log"
    log_file.write_text(log_content, encoding="utf-8")
    return log_file


@pytest.fixture
def sample_syslog(tmp_path: Path) -> Path:
    """Create a minimal syslog file for testing."""
    log_content = (
        "Oct 10 14:00:01 server kernel: [12345.678] Firewall: IN=eth0 SRC=192.168.1.50 DST=10.0.0.1\n"
        "Oct 10 14:00:02 server sudo[9999]:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash\n"
        "Oct 10 14:00:03 server cron[8888]: (root) CMD (/usr/lib/cron/run-crons)\n"
        "Oct 10 14:00:04 server kernel: [12346.000] Out of memory: Kill process 1234 (stress) score 900\n"
    )
    log_file = tmp_path / "syslog"
    log_file.write_text(log_content, encoding="utf-8")
    return log_file


@pytest.fixture
def sample_windows_log(tmp_path: Path) -> Path:
    """Create a minimal Windows Event Log CSV for testing."""
    csv_content = (
        "TimeCreated,Id,LevelDisplayName,Message,MachineName,UserId\n"
        "2024-10-10T14:00:01Z,4625,Audit Failure,An account failed to log on. Account: Administrator,WIN-SERVER,S-1-0-0\n"
        "2024-10-10T14:00:02Z,4624,Audit Success,An account was successfully logged on. Account: alice,WIN-SERVER,S-1-5-21\n"
        "2024-10-10T14:00:03Z,4625,Audit Failure,An account failed to log on. Account: Administrator,WIN-SERVER,S-1-0-0\n"
        "2024-10-10T14:00:04Z,4672,Audit Success,Special privileges assigned to new logon. Account: SYSTEM,WIN-SERVER,S-1-5-18\n"
    )
    log_file = tmp_path / "windows_events.csv"
    log_file.write_text(csv_content, encoding="utf-8")
    return log_file
