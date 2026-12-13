"""Generate the synthetic logs in sample_logs/ (deterministic, no real hosts).

All addresses come from the documentation ranges of RFC 5737
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or private ranges, so the
files never point at real machines and Geo-IP lookups are skipped.

Usage:  python tools/generate_sample_logs.py
"""

from __future__ import annotations

import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "sample_logs"
rng = random.Random(1337)


def apache() -> str:
    start = datetime(2026, 10, 10, 13, 55, 0)
    lines = []
    normal_paths = ["/", "/index.html", "/rooms", "/about", "/static/app.css", "/static/app.js", "/contact"]
    agents_ok = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
                 "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0"]
    t = start
    for i in range(160):
        t += timedelta(seconds=rng.randint(1, 4))
        ip = f"198.51.100.{rng.randint(10, 60)}"
        path = rng.choice(normal_paths)
        lines.append(f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" 200 {rng.randint(300, 9000)} "-" "{rng.choice(agents_ok)}"')
    # SQL injection and XSS probes
    probes = ["/products?id=1' OR '1'='1", "/products?id=1 UNION SELECT username,password FROM users--",
              "/search?q=<script>alert(1)</script>", "/login?user=admin'--", "/item?id=5;DROP TABLE orders"]
    for p in probes:
        t += timedelta(seconds=2)
        lines.append(f'203.0.113.45 - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "GET {p.replace(" ", "%20")} HTTP/1.1" 500 512 "-" "sqlmap/1.8#stable (https://sqlmap.org)"')
    # Scanner with a known tool user agent, many 404s
    for p in ["/wp-admin", "/.env", "/phpmyadmin", "/backup.zip", "/.git/config", "/admin.php", "/server-status"]:
        t += timedelta(seconds=1)
        lines.append(f'203.0.113.77 - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "GET {p} HTTP/1.1" 404 196 "-" "Nikto/2.5.0"')
    return "\n".join(lines) + "\n"


def auth() -> str:
    t = datetime(2026, 10, 10, 14, 0, 0)
    lines = []
    users = ["root", "admin", "ubuntu", "test", "oracle", "postgres"]
    for i in range(40):  # brute force: 40 failures in about 50 seconds from one source
        t += timedelta(seconds=rng.randint(1, 2))
        u = rng.choice(users)
        lines.append(f"{t:%b %d %H:%M:%S} bastion sshd[{4100 + i}]: Failed password for {u} from 192.0.2.66 port {50000 + i} ssh2")
    for i in range(6):
        t += timedelta(seconds=3)
        lines.append(f"{t:%b %d %H:%M:%S} bastion sshd[{4200 + i}]: Invalid user deploy{i} from 192.0.2.91 port {51000 + i}")
    t += timedelta(minutes=2)
    lines.append(f"{t:%b %d %H:%M:%S} bastion sshd[4301]: Accepted publickey for alice from 10.20.0.15 port 52011 ssh2")
    t += timedelta(seconds=5)
    lines.append(f"{t:%b %d %H:%M:%S} bastion sshd[4302]: Failed password for alice from 10.20.0.15 port 52012 ssh2")
    return "\n".join(lines) + "\n"


def syslog() -> str:
    t = datetime(2026, 10, 10, 14, 5, 0)
    lines = []
    def add(msg: str) -> None:
        nonlocal t
        t += timedelta(seconds=rng.randint(2, 20))
        lines.append(f"{t:%b %d %H:%M:%S} bastion {msg}")
    add("systemd[1]: Started Daily apt download activities.")
    add("cron[812]: (root) CMD (/usr/lib/apt/apt.systemd.daily)")
    add("sudo[9001]:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update")
    add("sudo[9002]:  www-data : TTY=unknown ; PWD=/var/www ; USER=root ; COMMAND=/bin/bash -i")
    add("sudo[9003]:  www-data : TTY=unknown ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/chmod u+s /tmp/.x")
    for port in [22, 23, 25, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017, 1433, 21, 53]:
        add(f"kernel: [8812.{port:03d}] UFW BLOCK IN=eth0 OUT= SRC=203.0.113.200 DST=10.20.0.5 PROTO=TCP SPT=40404 DPT={port}")
    add("kernel: [9001.554] Out of memory: Killed process 3311 (java) total-vm:4194304kB")
    return "\n".join(lines) + "\n"


def windows() -> str:
    t = datetime(2026, 10, 10, 15, 0, 0)
    rows = ["TimeCreated,Id,LevelDisplayName,Message,MachineName,UserId"]
    for i in range(14):
        t += timedelta(seconds=3)
        rows.append(f"{t:%Y-%m-%dT%H:%M:%SZ},4625,Audit Failure,An account failed to log on. Account: Administrator Source: 192.0.2.140,WIN-DC01,S-1-0-0")
    t += timedelta(seconds=10)
    rows.append(f"{t:%Y-%m-%dT%H:%M:%SZ},4624,Audit Success,An account was successfully logged on. Account: alice,WIN-DC01,S-1-5-21-1001")
    t += timedelta(seconds=10)
    rows.append(f"{t:%Y-%m-%dT%H:%M:%SZ},4672,Audit Success,Special privileges assigned to new logon. Account: svc_backup,WIN-DC01,S-1-5-21-1104")
    t += timedelta(seconds=10)
    rows.append(f"{t:%Y-%m-%dT%H:%M:%SZ},4720,Audit Success,A user account was created. Account: helpdesk2,WIN-DC01,S-1-5-21-1104")
    return "\n".join(rows) + "\n"


def main(out: Path = OUT) -> None:
    out.mkdir(exist_ok=True)
    (out / "access.log").write_text(apache(), encoding="utf-8", newline="\n")
    (out / "auth.log").write_text(auth(), encoding="utf-8", newline="\n")
    (out / "syslog").write_text(syslog(), encoding="utf-8", newline="\n")
    (out / "windows_events.csv").write_text(windows(), encoding="utf-8", newline="\n")
    print(f"Sample logs written to {out}")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else OUT)
