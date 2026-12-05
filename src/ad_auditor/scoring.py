"""Risk scoring for AD audit findings."""

from __future__ import annotations

from typing import Dict

from ad_auditor.models import AuditResult, CheckCategory, Severity

CATEGORY_WEIGHTS: Dict[CheckCategory, float] = {
    CheckCategory.KERBEROS: 1.0,
    CheckCategory.DELEGATION: 0.9,
    CheckCategory.PASSWORDS: 0.8,
    CheckCategory.PRIVILEGES: 1.0,
    CheckCategory.STALE: 0.5,
    CheckCategory.ACL: 0.9,
    CheckCategory.TRUSTS: 0.8,
    CheckCategory.GPO: 0.7,
    CheckCategory.CERTIFICATES: 1.0,
    CheckCategory.DNS: 0.6,
}

SEVERITY_SCORES: Dict[Severity, float] = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.5,
    Severity.INFO: 0.0,
}


def calculate_domain_risk_score(result: AuditResult) -> float:
    if not result.findings:
        return 0.0

    total_score = 0.0
    for finding in result.findings:
        base = SEVERITY_SCORES.get(finding.severity, 0)
        weight = CATEGORY_WEIGHTS.get(finding.category, 0.5)
        total_score += base * weight

    max_possible = len(result.findings) * 10.0
    if max_possible == 0:
        return 0.0

    normalized = (total_score / max_possible) * 10.0
    return min(10.0, round(normalized, 1))


def risk_grade(score: float) -> str:
    if score >= 8.0:
        return "F"
    if score >= 6.0:
        return "D"
    if score >= 4.0:
        return "C"
    if score >= 2.0:
        return "B"
    return "A"
