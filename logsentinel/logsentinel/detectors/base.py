"""Abstract base class for all detection rules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable

from logsentinel.constants import SEVERITY_LEVELS
from logsentinel.parsers.base import LogEntry


@dataclass
class Finding:
    """A detected security threat or anomaly."""

    rule_name: str
    severity: str
    description: str
    source_ip: str | None
    timestamp: datetime | None
    evidence: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)
    geo: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.severity not in SEVERITY_LEVELS:
            raise ValueError(f"Invalid severity: {self.severity}")

    def to_dict(self) -> dict:
        return {
            "rule_name": self.rule_name,
            "severity": self.severity,
            "description": self.description,
            "source_ip": self.source_ip,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "evidence": self.evidence,
            "extra": self.extra,
            "geo": self.geo,
        }


class BaseDetector(ABC):
    """Abstract detector. Subclasses accumulate log entries and emit findings."""

    def __init__(self, config: dict | None = None):
        self._config = config or {}

    @property
    @abstractmethod
    def rule_name(self) -> str:
        """Unique identifier for this detection rule."""

    @abstractmethod
    def analyze(self, entries: Iterable[LogEntry]) -> list[Finding]:
        """Process all log entries and return any findings."""

    def _cfg(self, key: str, default):
        return self._config.get(key, default)


def severity_gte(a: str, b: str) -> bool:
    """Return True if severity a >= severity b."""
    return SEVERITY_LEVELS.index(a) >= SEVERITY_LEVELS.index(b)
