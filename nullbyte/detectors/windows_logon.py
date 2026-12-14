"""Repeated Windows logon failures (Security event 4625) from one source."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Iterable

from nullbyte.constants import RULE_BRUTE_FORCE_WINDOWS
from nullbyte.detectors.base import BaseDetector, Finding
from nullbyte.parsers.base import LogEntry


class WindowsLogonFailureDetector(BaseDetector):
    """Flags at least ``threshold`` 4625 failures from one source within ``window_seconds``.

    The source is the network address in the event; when there is none (a
    local logon), failures are grouped by machine and account instead. A
    4624 success for the same source inside the window after the burst is
    reported, because a success after many failures changes the meaning.
    """

    rule_name = RULE_BRUTE_FORCE_WINDOWS
    _DEFAULT_THRESHOLD = 10
    _DEFAULT_WINDOW = 60

    def analyze(self, entries: Iterable[LogEntry]) -> list[Finding]:
        threshold = int(self._cfg("threshold", self._DEFAULT_THRESHOLD))
        window = timedelta(seconds=int(self._cfg("window_seconds", self._DEFAULT_WINDOW)))
        if threshold < 1 or window.total_seconds() <= 0:
            raise ValueError("threshold and window_seconds must be positive")

        failures: dict[tuple, list[datetime]] = defaultdict(list)
        accounts: dict[tuple, set[str]] = defaultdict(set)
        successes: dict[tuple, list[datetime]] = defaultdict(list)
        for entry in entries:
            if entry.log_format != "windows_event" or not entry.timestamp:
                continue
            event_id = entry.fields.get("event_id")
            if event_id not in (4624, 4625):
                continue
            key = self._source(entry)
            if event_id == 4625:
                failures[key].append(entry.timestamp)
                if entry.fields.get("account"):
                    accounts[key].add(entry.fields["account"])
            else:
                successes[key].append(entry.timestamp)

        findings = []
        for key, times in failures.items():
            times.sort()
            count, start, end = self._densest(times, window)
            if count < threshold:
                continue
            after = [t for t in sorted(successes.get(key, [])) if end <= t <= end + window]
            reasons = [f"{count} failures within {int(window.total_seconds())}s (threshold {threshold})"]
            severity = "HIGH"
            if count >= threshold * 5:
                severity = "CRITICAL"
                reasons.append("at least five times the threshold")
            if after:
                severity = "CRITICAL"
                reasons.append("a successful logon from the same source followed")
            kind, value = key
            targets = sorted(accounts[key])
            findings.append(Finding(
                rule_name=self.rule_name,
                severity=severity,
                description=(f"Windows logon failures from {value}: {count} within "
                             f"{int(window.total_seconds())}s targeting accounts: {', '.join(targets) or 'unknown'}"
                             + ("; followed by a successful logon" if after else "")),
                source_ip=value if kind == "ip" else None,
                timestamp=start,
                evidence=[f"First failure: {start.isoformat()}", f"Last failure in burst: {end.isoformat()}",
                          f"Failures in burst: {count}"] + ([f"Success: {after[0].isoformat()}"] if after else []),
                extra={"attempt_count": count, "targeted_accounts": targets,
                       "window_seconds": int(window.total_seconds()), "source_kind": kind,
                       "success_after": bool(after), "severity_reason": "; ".join(reasons)},
            ))
        return findings

    @staticmethod
    def _source(entry: LogEntry) -> tuple[str, str]:
        if entry.source_ip:
            return ("ip", entry.source_ip)
        machine = entry.fields.get("machine") or "unknown-machine"
        account = entry.fields.get("account") or "unknown-account"
        return ("local", f"{machine}/{account}")

    @staticmethod
    def _densest(times: list[datetime], window: timedelta) -> tuple[int, datetime, datetime]:
        """Largest number of sorted times inside any window; O(n) with two pointers."""
        best, best_start, best_end = 0, times[0], times[0]
        left = 0
        for right, t in enumerate(times):
            while t - times[left] > window:
                left += 1
            if right - left + 1 > best:
                best, best_start, best_end = right - left + 1, times[left], t
        return best, best_start, best_end
