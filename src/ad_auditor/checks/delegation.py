"""Delegation security checks - unconstrained, constrained, RBCD."""

from __future__ import annotations

from typing import List

from ad_auditor.frameworks import get_cis_reference, get_mitre_mapping
from ad_auditor.models import ADComputer, CheckCategory, Finding, Severity


def check_unconstrained_delegation(computers: List[ADComputer]) -> List[Finding]:
    findings: List[Finding] = []
    unconstrained = [c for c in computers if c.unconstrained_delegation and c.enabled]

    if unconstrained:
        mitre = get_mitre_mapping("unconstrained_delegation")
        findings.append(Finding(
            category=CheckCategory.DELEGATION,
            severity=Severity.CRITICAL,
            title=f"Unconstrained delegation enabled ({len(unconstrained)} computers)",
            description=(
                f"{len(unconstrained)} computer(s) have unconstrained delegation enabled. "
                f"Any service ticket presented to these machines is cached, allowing an "
                f"attacker who compromises one to impersonate any user (including admins) "
                f"who authenticates to it."
            ),
            remediation=(
                "Replace unconstrained delegation with constrained delegation or "
                "resource-based constrained delegation (RBCD). Only domain controllers "
                "should have unconstrained delegation."
            ),
            affected_objects=[c.sam_account_name for c in unconstrained],
            cis_reference=get_cis_reference("unconstrained_delegation"),
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
        ))

    return findings


def check_constrained_delegation(computers: List[ADComputer]) -> List[Finding]:
    findings: List[Finding] = []
    constrained = [c for c in computers if c.constrained_delegation and c.enabled]

    if constrained:
        mitre = get_mitre_mapping("constrained_delegation")
        sensitive_targets = []
        for c in constrained:
            for target in c.delegation_targets:
                if any(svc in target.lower() for svc in ["ldap/", "cifs/", "krbtgt/"]):
                    sensitive_targets.append((c.sam_account_name, target))

        if sensitive_targets:
            findings.append(Finding(
                category=CheckCategory.DELEGATION,
                severity=Severity.HIGH,
                title=f"Constrained delegation to sensitive services ({len(sensitive_targets)})",
                description=(
                    f"{len(sensitive_targets)} constrained delegation target(s) point to "
                    f"sensitive services (LDAP, CIFS, KRBTGT). Compromising the delegating "
                    f"computer could allow privilege escalation."
                ),
                remediation=(
                    "Review delegation targets and remove access to sensitive services. "
                    "Use RBCD where possible for better security control."
                ),
                affected_objects=[f"{c}: {t}" for c, t in sensitive_targets],
                cis_reference=get_cis_reference("constrained_delegation"),
                mitre_id=mitre.get("id"),
                mitre_technique=mitre.get("technique"),
            ))
        else:
            findings.append(Finding(
                category=CheckCategory.DELEGATION,
                severity=Severity.MEDIUM,
                title=f"Constrained delegation configured ({len(constrained)} computers)",
                description=(
                    f"{len(constrained)} computer(s) have constrained delegation enabled. "
                    f"While less risky than unconstrained, compromised machines can still "
                    f"impersonate users to the configured target services."
                ),
                remediation="Review delegation targets and ensure they follow least privilege.",
                affected_objects=[c.sam_account_name for c in constrained],
                cis_reference=get_cis_reference("constrained_delegation"),
            ))

    return findings


def check_rbcd(computers: List[ADComputer]) -> List[Finding]:
    findings: List[Finding] = []
    rbcd_configured = [c for c in computers if c.rbcd_allowed and c.enabled]

    if rbcd_configured:
        mitre = get_mitre_mapping("rbcd_misconfigured")
        for computer in rbcd_configured:
            if len(computer.rbcd_allowed) > 5:
                findings.append(Finding(
                    category=CheckCategory.DELEGATION,
                    severity=Severity.MEDIUM,
                    title=f"Excessive RBCD allowed-to-delegate entries on {computer.sam_account_name}",
                    description=(
                        f"Computer '{computer.sam_account_name}' allows {len(computer.rbcd_allowed)} "
                        f"principals to delegate to it. A large number of allowed principals "
                        f"increases the attack surface."
                    ),
                    remediation="Review and minimize the msDS-AllowedToActOnBehalfOfOtherIdentity list.",
                    affected_objects=computer.rbcd_allowed[:5] + ["..."],
                    mitre_id=mitre.get("id"),
                    mitre_technique=mitre.get("technique"),
                ))

    return findings


def run_all(computers: List[ADComputer]) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(check_unconstrained_delegation(computers))
    findings.extend(check_constrained_delegation(computers))
    findings.extend(check_rbcd(computers))
    return findings
