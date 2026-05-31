"""Threat detection rules package."""

from logsentinel.detectors.brute_force import BruteForceDetector
from logsentinel.detectors.injection import SQLInjectionDetector, XSSDetector
from logsentinel.detectors.port_scan import PortScanDetector
from logsentinel.detectors.suspicious_ua import SuspiciousUserAgentDetector
from logsentinel.detectors.priv_esc import PrivilegeEscalationDetector

__all__ = [
    "BruteForceDetector",
    "SQLInjectionDetector",
    "XSSDetector",
    "PortScanDetector",
    "SuspiciousUserAgentDetector",
    "PrivilegeEscalationDetector",
]
