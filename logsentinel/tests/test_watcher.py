"""Unit tests for the live watcher module."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from logsentinel.detectors.base import Finding
from logsentinel.watcher import _fingerprint, _print_alert


class TestFingerprint:
    def _make_finding(self, rule: str, ip: str, desc: str) -> Finding:
        return Finding(
            rule_name=rule,
            severity="HIGH",
            description=desc,
            source_ip=ip,
            timestamp=datetime(2024, 10, 10, 14, 0, 0),
        )

    def test_same_finding_produces_same_fingerprint(self):
        f1 = self._make_finding("brute_force_ssh", "10.0.0.1", "SSH brute force from 10.0.0.1")
        f2 = self._make_finding("brute_force_ssh", "10.0.0.1", "SSH brute force from 10.0.0.1")
        assert _fingerprint(f1) == _fingerprint(f2)

    def test_different_ips_produce_different_fingerprints(self):
        f1 = self._make_finding("brute_force_ssh", "10.0.0.1", "SSH brute force from 10.0.0.1")
        f2 = self._make_finding("brute_force_ssh", "10.0.0.2", "SSH brute force from 10.0.0.2")
        assert _fingerprint(f1) != _fingerprint(f2)

    def test_fingerprint_is_16_hex_chars(self):
        f = self._make_finding("test_rule", "1.2.3.4", "test description")
        fp = _fingerprint(f)
        assert len(fp) == 16
        assert all(c in "0123456789abcdef" for c in fp)

    def test_different_rules_produce_different_fingerprints(self):
        f1 = self._make_finding("rule_a", "10.0.0.1", "desc")
        f2 = self._make_finding("rule_b", "10.0.0.1", "desc")
        assert _fingerprint(f1) != _fingerprint(f2)


class TestPrintAlert:
    def test_print_alert_does_not_raise(self):
        f = Finding(
            rule_name="brute_force_ssh",
            severity="HIGH",
            description="SSH brute force detected",
            source_ip="192.168.1.100",
            timestamp=datetime(2024, 10, 10, 14, 0, 0),
        )
        _print_alert(f)

    def test_print_alert_without_timestamp(self):
        f = Finding(
            rule_name="sql_injection",
            severity="CRITICAL",
            description="SQLi attempt",
            source_ip=None,
            timestamp=None,
        )
        _print_alert(f)
