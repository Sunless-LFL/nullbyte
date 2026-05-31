"""SQL injection and XSS pattern detection rules."""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import unquote_plus

from logsentinel.constants import RULE_SQLI, RULE_XSS
from logsentinel.detectors.base import BaseDetector, Finding
from logsentinel.parsers.base import LogEntry

# SQL injection patterns
_SQLI_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"(\bUNION\b.{0,30}\bSELECT\b)",
        r"(\bSELECT\b.{0,30}\bFROM\b)",
        r"(\bINSERT\b.{0,30}\bINTO\b)",
        r"(\bDROP\b.{0,30}\bTABLE\b)",
        r"(\bOR\b\s+['\d].{0,10}=.{0,10}['\d])",
        r"(\bAND\b\s+['\d].{0,10}=.{0,10}['\d])",
        r"(--\s*$|;\s*--)",
        r"(/\*.*\*/)",
        r"(\bEXEC\b\s*\()",
        r"(\bxp_cmdshell\b)",
        r"(\bINFORMATION_SCHEMA\b)",
        r"(\bSLEEP\s*\()",
        r"(\bWAITFOR\s+DELAY\b)",
        r"(BENCHMARK\s*\()",
        r"(\bCHAR\s*\(\d)",
    ]
]

# XSS patterns
_XSS_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"(<\s*script[^>]*>)",
        r"(javascript\s*:)",
        r"(on\w+\s*=\s*[\"']?[^\"'>]+[\"']?)",
        r"(<\s*iframe[^>]*>)",
        r"(<\s*img[^>]+onerror)",
        r"(document\.cookie)",
        r"(document\.write\s*\()",
        r"(eval\s*\()",
        r"(%3Cscript)",
        r"(&#x?[0-9a-f]+;.*script)",
        r"(vbscript\s*:)",
        r"(<\s*svg[^>]+on\w+)",
    ]
]


def _decode(s: str) -> str:
    try:
        return unquote_plus(s)
    except Exception:
        return s


class SQLInjectionDetector(BaseDetector):
    """Detects SQL injection attempts in HTTP request paths and parameters."""

    rule_name = RULE_SQLI

    def analyze(self, entries: Iterable[LogEntry]) -> list[Finding]:
        findings: list[Finding] = []

        for entry in entries:
            if entry.log_format != "apache_access":
                continue
            path = _decode(entry.fields.get("path", ""))
            if not path:
                continue

            matched = [p.pattern for p in _SQLI_PATTERNS if p.search(path)]
            if matched:
                severity = "CRITICAL" if len(matched) >= 3 else "HIGH"
                findings.append(Finding(
                    rule_name=self.rule_name,
                    severity=severity,
                    description=f"SQL injection attempt detected from {entry.source_ip} on path: {path[:120]}",
                    source_ip=entry.source_ip,
                    timestamp=entry.timestamp,
                    evidence=[f"Path: {path}", f"Matched patterns: {matched[:3]}"],
                    extra={"path": path, "pattern_count": len(matched)},
                ))

        return findings


class XSSDetector(BaseDetector):
    """Detects cross-site scripting attempts in HTTP request paths."""

    rule_name = RULE_XSS

    def analyze(self, entries: Iterable[LogEntry]) -> list[Finding]:
        findings: list[Finding] = []

        for entry in entries:
            if entry.log_format != "apache_access":
                continue
            path = _decode(entry.fields.get("path", ""))
            if not path:
                continue

            matched = [p.pattern for p in _XSS_PATTERNS if p.search(path)]
            if matched:
                severity = "HIGH" if len(matched) >= 2 else "MEDIUM"
                findings.append(Finding(
                    rule_name=self.rule_name,
                    severity=severity,
                    description=f"XSS attempt detected from {entry.source_ip} on path: {path[:120]}",
                    source_ip=entry.source_ip,
                    timestamp=entry.timestamp,
                    evidence=[f"Path: {path}", f"Matched patterns: {matched[:3]}"],
                    extra={"path": path, "pattern_count": len(matched)},
                ))

        return findings
