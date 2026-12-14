"""Repeated Windows logon failures (Security event 4625) from one source."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Iterable

from nullbyte.constants import RULE_BRUTE_FORCE_WINDOWS
from nullbyte.detectors.base import BaseDetector, Finding
from nullbyte.parsers.base import LogEntry


_UNKNOWN = {"", "-", "unknown", "n/a", "null", "none"}


def _known(value) -> str | None:
    """A usable identity value, or None for missing and placeholder values."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    return v if v and v.lower() not in _UNKNOWN else None


class WindowsLogonFailureDetector(BaseDetector):
    """Flags at least ``threshold`` 4625 failures from one source within ``window_seconds``.

    Attribution rules:
    - The source is the network address; for local logons it is the machine
      and account, and both must be known. Failures with no attributable
      source are not aggregated (they would merge unrelated events).
    - Targeted accounts are those of the failures inside the burst only.
    - Escalation to CRITICAL for a success needs a 4624 strictly after the
      last failure of the burst, within the window, for an account the burst
      targeted, on the same machine when both machines are known. A success
      from the same address for another account or machine is reported as
      context and does not change the severity.
    """

    rule_name = RULE_BRUTE_FORCE_WINDOWS
    _DEFAULT_THRESHOLD = 10
    _DEFAULT_WINDOW = 60

    def analyze(self, entries: Iterable[LogEntry]) -> list[Finding]:
        threshold = int(self._cfg("threshold", self._DEFAULT_THRESHOLD))
        window = timedelta(seconds=int(self._cfg("window_seconds", self._DEFAULT_WINDOW)))
        if threshold < 1 or window.total_seconds() <= 0:
            raise ValueError("threshold and window_seconds must be positive")

        # key -> [(time, account, machine)]
        failures: dict[tuple, list[tuple]] = defaultdict(list)
        successes: dict[tuple, list[tuple]] = defaultdict(list)
        for entry in entries:
            if entry.log_format != "windows_event" or not entry.timestamp:
                continue
            event_id = entry.fields.get("event_id")
            if event_id not in (4624, 4625):
                continue
            key = self._source(entry)
            if key is None:
                continue
            item = (entry.timestamp, _known(entry.fields.get("account")), _known(entry.fields.get("machine")))
            (failures if event_id == 4625 else successes)[key].append(item)

        findings = []
        seconds = int(window.total_seconds())
        for key, items in failures.items():
            items.sort(key=lambda x: x[0])
            count, lo, hi = self._densest([t for t, _, _ in items], window)
            if count < threshold:
                continue
            burst = items[lo:hi + 1]
            start, end = burst[0][0], burst[-1][0]
            targets = sorted({a for _, a, _ in burst if a})
            machines = {m for _, _, m in burst if m}
            later = [s for s in sorted(successes.get(key, []), key=lambda x: x[0]) if end < s[0] <= end + window]
            matching = [s for s in later if s[1] and s[1] in targets
                        and (not s[2] or not machines or s[2] in machines)]
            unrelated = len(later) - len(matching)

            reasons = [f"{count} failures within {seconds}s (threshold {threshold})"]
            severity = "HIGH"
            if count >= threshold * 5:
                severity = "CRITICAL"
                reasons.append("at least five times the threshold")
            if matching:
                severity = "CRITICAL"
                reasons.append("a later successful logon for a targeted account followed")
            elif unrelated:
                reasons.append(f"{unrelated} later success(es) from the same source for another account or "
                               "machine (context only)")
            kind, value = key
            findings.append(Finding(
                rule_name=self.rule_name,
                severity=severity,
                description=(f"Windows logon failures from {value}: {count} within {seconds}s targeting "
                             f"accounts: {', '.join(targets) or 'unknown'}"
                             + ("; followed by a successful logon for a targeted account" if matching else "")),
                source_ip=value if kind == "ip" else None,
                timestamp=start,
                evidence=[f"First failure: {start.isoformat()}", f"Last failure in burst: {end.isoformat()}",
                          f"Failures in burst: {count}"]
                         + ([f"Success: {matching[0][0].isoformat()}"] if matching else []),
                extra={"attempt_count": count, "targeted_accounts": targets, "window_seconds": seconds,
                       "source_kind": kind, "success_after": bool(matching),
                       "unrelated_successes": unrelated, "severity_reason": "; ".join(reasons)},
            ))
        return findings

    @staticmethod
    def _source(entry: LogEntry) -> tuple[str, str] | None:
        ip = _known(entry.source_ip)
        if ip:
            return ("ip", ip)
        machine, account = _known(entry.fields.get("machine")), _known(entry.fields.get("account"))
        if machine and account:
            return ("local", f"{machine}/{account}")
        return None

    @staticmethod
    def _densest(times: list[datetime], window: timedelta) -> tuple[int, int, int]:
        """Largest number of sorted times inside any window, with its first and last
        index; O(n) with two pointers."""
        best, best_lo, best_hi = 0, 0, 0
        left = 0
        for right, t in enumerate(times):
            while t - times[left] > window:
                left += 1
            if right - left + 1 > best:
                best, best_lo, best_hi = right - left + 1, left, right
        return best, best_lo, best_hi
