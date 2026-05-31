"""Suspicious HTTP User-Agent detection rule."""

from __future__ import annotations

import re
from typing import Iterable

from logsentinel.constants import RULE_SUSPICIOUS_UA
from logsentinel.detectors.base import BaseDetector, Finding
from logsentinel.parsers.base import LogEntry

_CRITICAL_UAS = re.compile(
    r"sqlmap|nikto|nessus|nmap|masscan|zap|acunetix|appscan|"
    r"skipfish|wfuzz|dirbuster|gobuster|ffuf|nuclei|metasploit|"
    r"havij|pangolin|jbrofuzz|paros|webscarab|burpsuite",
    re.IGNORECASE,
)

_HIGH_UAS = re.compile(
    r"python-requests|curl/|wget/|libwww-perl|lwp-|java/|go-http|"
    r"httpclient|httpunit|jakarta|mechanize|scrapy|python-urllib|"
    r"ruby|perl|axios|got/|node-fetch|crawler|spider|bot/|scanner",
    re.IGNORECASE,
)

_MEDIUM_UAS = re.compile(
    r"semrush|ahrefs|mj12bot|dotbot|spbot|yandex|bingbot|googlebot-image",
    re.IGNORECASE,
)


class SuspiciousUserAgentDetector(BaseDetector):
    """Flags HTTP requests with known attack tool user-agent strings."""

    rule_name = RULE_SUSPICIOUS_UA

    def analyze(self, entries: Iterable[LogEntry]) -> list[Finding]:
        findings: list[Finding] = []

        for entry in entries:
            if entry.log_format != "apache_access":
                continue

            ua = entry.fields.get("user_agent", "")
            finding = self._classify_ua(ua, entry)
            if finding:
                findings.append(finding)

        return findings

    def _classify_ua(self, ua: str, entry: LogEntry) -> Finding | None:
        if not ua or ua.strip() == "-":
            return Finding(
                rule_name=self.rule_name,
                severity="MEDIUM",
                description=f"Empty/missing User-Agent from {entry.source_ip} — possible automated tool",
                source_ip=entry.source_ip,
                timestamp=entry.timestamp,
                evidence=[f"User-Agent: '{ua}'", f"Path: {entry.fields.get('path', '')}"],
                extra={"user_agent": ua, "category": "empty"},
            )

        if _CRITICAL_UAS.search(ua):
            return Finding(
                rule_name=self.rule_name,
                severity="CRITICAL",
                description=f"Known attack tool UA from {entry.source_ip}: '{ua[:80]}'",
                source_ip=entry.source_ip,
                timestamp=entry.timestamp,
                evidence=[f"User-Agent: {ua}", f"Path: {entry.fields.get('path', '')}"],
                extra={"user_agent": ua, "category": "attack_tool"},
            )

        if _HIGH_UAS.search(ua):
            return Finding(
                rule_name=self.rule_name,
                severity="HIGH",
                description=f"Suspicious automated UA from {entry.source_ip}: '{ua[:80]}'",
                source_ip=entry.source_ip,
                timestamp=entry.timestamp,
                evidence=[f"User-Agent: {ua}"],
                extra={"user_agent": ua, "category": "automation"},
            )

        if _MEDIUM_UAS.search(ua):
            return Finding(
                rule_name=self.rule_name,
                severity="MEDIUM",
                description=f"Known crawler UA from {entry.source_ip}: '{ua[:80]}'",
                source_ip=entry.source_ip,
                timestamp=entry.timestamp,
                evidence=[f"User-Agent: {ua}"],
                extra={"user_agent": ua, "category": "crawler"},
            )

        return None
