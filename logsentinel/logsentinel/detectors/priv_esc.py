"""Privilege escalation detection rule."""

from __future__ import annotations

import re
from typing import Iterable

from logsentinel.constants import RULE_PRIV_ESC
from logsentinel.detectors.base import BaseDetector, Finding
from logsentinel.parsers.base import LogEntry

_DANGEROUS_COMMANDS = re.compile(
    r"/bin/(bash|sh|zsh|dash|ksh|csh|tcsh)|"
    r"/usr/bin/(python\d?|perl|ruby|nc|ncat|netcat|socat|vim?|nano|tee)|"
    r"chmod\s+[0-7]*[67][0-7]{2}|"
    r"chown\s+root|"
    r"passwd\s+root|"
    r"visudo|"
    r"usermod\s+.*-G\s+sudo|"
    r"crontab\s+-[ei]|"
    r"LD_PRELOAD|"
    r"pkexec|"
    r"NOPASSWD",
    re.IGNORECASE,
)

_WINDOWS_PRIV_IDS = {4672, 4728, 4732, 4756, 7045}


class PrivilegeEscalationDetector(BaseDetector):
    """Detects privilege escalation events in syslog (sudo) and Windows events."""

    rule_name = RULE_PRIV_ESC

    def analyze(self, entries: Iterable[LogEntry]) -> list[Finding]:
        findings: list[Finding] = []

        for entry in entries:
            finding = None

            if entry.log_format == "syslog":
                finding = self._check_sudo(entry)
            elif entry.log_format == "windows_event":
                finding = self._check_windows(entry)

            if finding:
                findings.append(finding)

        return findings

    def _check_sudo(self, entry: LogEntry) -> Finding | None:
        if entry.fields.get("event") != "sudo":
            return None

        user = entry.fields.get("username", "unknown")
        run_as = entry.fields.get("run_as", "")
        command = entry.fields.get("command", "")

        if run_as != "root":
            return None

        if _DANGEROUS_COMMANDS.search(command):
            severity = "CRITICAL"
        else:
            severity = "MEDIUM"

        return Finding(
            rule_name=self.rule_name,
            severity=severity,
            description=f"Privilege escalation: {user} ran '{command}' as root via sudo",
            source_ip=entry.source_ip,
            timestamp=entry.timestamp,
            evidence=[f"User: {user}", f"Command: {command}", f"RunAs: {run_as}"],
            extra={"username": user, "command": command, "run_as": run_as},
        )

    def _check_windows(self, entry: LogEntry) -> Finding | None:
        event_id = entry.fields.get("event_id")
        if event_id not in _WINDOWS_PRIV_IDS:
            return None

        event_name = entry.fields.get("event_name", f"event_{event_id}")
        account = entry.fields.get("account", "unknown")
        machine = entry.fields.get("machine", "")

        severity = "HIGH" if event_id in (4728, 4732, 4756, 7045) else "MEDIUM"

        return Finding(
            rule_name=self.rule_name,
            severity=severity,
            description=f"Windows privilege event {event_id} ({event_name}) for account '{account}' on {machine}",
            source_ip=entry.source_ip,
            timestamp=entry.timestamp,
            evidence=[f"Event ID: {event_id}", f"Account: {account}", f"Machine: {machine}"],
            extra={"event_id": event_id, "event_name": event_name, "account": account},
        )
