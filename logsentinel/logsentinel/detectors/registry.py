"""Dynamic detector registry — load and instantiate all available rules."""

from __future__ import annotations

from logsentinel.detectors.base import BaseDetector
from logsentinel.detectors.brute_force import BruteForceDetector
from logsentinel.detectors.injection import SQLInjectionDetector, XSSDetector
from logsentinel.detectors.port_scan import PortScanDetector
from logsentinel.detectors.priv_esc import PrivilegeEscalationDetector
from logsentinel.detectors.suspicious_ua import SuspiciousUserAgentDetector

_REGISTRY: list[type[BaseDetector]] = [
    BruteForceDetector,
    PortScanDetector,
    SQLInjectionDetector,
    XSSDetector,
    PrivilegeEscalationDetector,
    SuspiciousUserAgentDetector,
]


def get_all_detectors(config: dict | None = None) -> list[BaseDetector]:
    """Instantiate and return all registered detectors with optional config."""
    cfg = config or {}
    instances: list[BaseDetector] = []
    for cls in _REGISTRY:
        rule_cfg = cfg.get(cls.rule_name, {}) if hasattr(cls, "rule_name") else {}
        instances.append(cls(config=rule_cfg))
    return instances


def register(cls: type[BaseDetector]) -> type[BaseDetector]:
    """Decorator to add a detector class to the registry."""
    if cls not in _REGISTRY:
        _REGISTRY.append(cls)
    return cls


def list_rules() -> list[str]:
    """Return names of all registered rules."""
    return [cls.rule_name for cls in _REGISTRY if hasattr(cls, "rule_name")]
