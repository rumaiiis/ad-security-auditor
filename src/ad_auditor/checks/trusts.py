"""Trust relationship security checks."""

from __future__ import annotations

from typing import List

from ad_auditor.frameworks import get_cis_reference, get_mitre_mapping
from ad_auditor.models import ADTrust, CheckCategory, Finding, Severity


def check_sid_filtering(trusts: List[ADTrust]) -> List[Finding]:
    findings: List[Finding] = []
    no_filter = [t for t in trusts if not t.sid_filtering]

    if no_filter:
        mitre = get_mitre_mapping("sid_history_abuse")
        findings.append(Finding(
            category=CheckCategory.TRUSTS,
            severity=Severity.HIGH,
            title=f"SID filtering disabled on trusts ({len(no_filter)})",
            description=(
                f"{len(no_filter)} trust(s) have SID filtering disabled. Without SID "
                f"filtering, accounts from trusted domains can inject arbitrary SIDs "
                f"into their tokens to gain unauthorized access."
            ),
            remediation="Enable SID filtering (quarantine) on all external trusts.",
            affected_objects=[t.trust_partner for t in no_filter],
            cis_reference=get_cis_reference("sid_filtering"),
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
        ))

    return findings


def check_selective_auth(trusts: List[ADTrust]) -> List[Finding]:
    findings: List[Finding] = []
    no_selective = [
        t for t in trusts
        if not t.selective_auth and t.trust_direction in ("Bidirectional", "Inbound")
    ]

    if no_selective:
        findings.append(Finding(
            category=CheckCategory.TRUSTS,
            severity=Severity.MEDIUM,
            title=f"Trusts without selective authentication ({len(no_selective)})",
            description=(
                f"{len(no_selective)} trust(s) allow forest-wide authentication. "
                f"Users from trusted domains can authenticate to any resource in this "
                f"forest without restriction."
            ),
            remediation=(
                "Enable selective authentication on external trusts to limit "
                "which resources trusted users can access."
            ),
            affected_objects=[t.trust_partner for t in no_selective],
        ))

    return findings


def check_trust_direction(trusts: List[ADTrust]) -> List[Finding]:
    findings: List[Finding] = []
    bidirectional = [t for t in trusts if t.trust_direction == "Bidirectional"]

    if bidirectional:
        findings.append(Finding(
            category=CheckCategory.TRUSTS,
            severity=Severity.LOW,
            title=f"Bidirectional trusts ({len(bidirectional)})",
            description=(
                f"{len(bidirectional)} bidirectional trust(s) exist. Bidirectional trusts "
                f"expand the attack surface in both directions -- compromising either "
                f"domain can lead to lateral movement into the other."
            ),
            remediation="Review if bidirectional trusts are necessary. Convert to one-way where possible.",
            affected_objects=[t.trust_partner for t in bidirectional],
        ))

    return findings


def run_all(trusts: List[ADTrust]) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(check_sid_filtering(trusts))
    findings.extend(check_selective_auth(trusts))
    findings.extend(check_trust_direction(trusts))
    return findings
