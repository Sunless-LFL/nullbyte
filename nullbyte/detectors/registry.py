"""Dynamic detector registry — load and instantiate all available rules."""

from __future__ import annotations

from nullbyte.detectors.base import BaseDetector
from nullbyte.detectors.brute_force import BruteForceDetector
from nullbyte.detectors.injection import SQLInjectionDetector, XSSDetector
from nullbyte.detectors.port_scan import PortScanDetector
from nullbyte.detectors.priv_esc import PrivilegeEscalationDetector
from nullbyte.detectors.suspicious_ua import SuspiciousUserAgentDetector
from nullbyte.detectors.windows_logon import WindowsLogonFailureDetector

_REGISTRY: list[type[BaseDetector]] = [
    BruteForceDetector,
    WindowsLogonFailureDetector,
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
