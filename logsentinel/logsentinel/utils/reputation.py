"""IP reputation scoring based on finding frequency and severity."""

from __future__ import annotations

from collections import defaultdict

from logsentinel.constants import RISK_WEIGHTS, MAX_RISK_SCORE, SEVERITY_ORDER
from logsentinel.detectors.base import Finding


def compute_ip_reputation(findings: list[Finding]) -> dict[str, dict]:
    """Return a dict mapping IP → reputation info (score, findings, severities)."""
    ip_data: dict[str, dict] = defaultdict(lambda: {
        "raw_score": 0,
        "finding_count": 0,
        "severities": [],
        "rules": set(),
        "geo": {},
    })

    for finding in findings:
        ip = finding.source_ip or "unknown"
        data = ip_data[ip]
        data["raw_score"] += RISK_WEIGHTS.get(finding.severity, 1)
        data["finding_count"] += 1
        data["severities"].append(finding.severity)
        data["rules"].add(finding.rule_name)
        if finding.geo and not data["geo"]:
            data["geo"] = finding.geo

    result: dict[str, dict] = {}
    for ip, data in ip_data.items():
        score = min(data["raw_score"], MAX_RISK_SCORE)
        max_sev = max(data["severities"], key=lambda s: SEVERITY_ORDER.get(s, 0))
        result[ip] = {
            "score": score,
            "finding_count": data["finding_count"],
            "max_severity": max_sev,
            "rules_triggered": sorted(data["rules"]),
            "geo": data["geo"],
        }

    return result


def overall_risk_score(findings: list[Finding]) -> int:
    """Compute a single 0–100 risk score for an entire scan session."""
    if not findings:
        return 0
    total = sum(RISK_WEIGHTS.get(f.severity, 1) for f in findings)
    return min(total, MAX_RISK_SCORE)
