"""Privilege and admin group checks - nested groups, shadow admins."""

from __future__ import annotations

from typing import Dict, List, Set

from ad_auditor.frameworks import get_mitre_mapping
from ad_auditor.models import ADGroup, ADUser, CheckCategory, Finding, Severity

SENSITIVE_GROUPS = {
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Administrators",
    "Account Operators",
    "Server Operators",
    "Backup Operators",
    "Print Operators",
    "DnsAdmins",
}


def check_admin_group_size(groups: List[ADGroup]) -> List[Finding]:
    findings: List[Finding] = []
    for group in groups:
        if group.name in SENSITIVE_GROUPS and len(group.members) > 5:
            severity = Severity.HIGH if group.name in ("Domain Admins", "Enterprise Admins") else Severity.MEDIUM
            findings.append(Finding(
                category=CheckCategory.PRIVILEGES,
                severity=severity,
                title=f"Large privileged group: {group.name} ({len(group.members)} members)",
                description=(
                    f"Group '{group.name}' has {len(group.members)} members. "
                    f"Excessive membership in privileged groups increases attack surface."
                ),
                remediation=(
                    f"Review membership in '{group.name}'. Remove users who do not "
                    f"require this level of access. Use role-based access with separate "
                    f"admin accounts."
                ),
                affected_objects=group.members[:10],
            ))

    return findings


def check_nested_admin_groups(groups: List[ADGroup]) -> List[Finding]:
    findings: List[Finding] = []
    group_map: Dict[str, ADGroup] = {g.name: g for g in groups}

    for group in groups:
        if group.name not in SENSITIVE_GROUPS:
            continue
        nested = [m for m in group.members if m in group_map]
        if nested:
            findings.append(Finding(
                category=CheckCategory.PRIVILEGES,
                severity=Severity.MEDIUM,
                title=f"Nested groups in {group.name}",
                description=(
                    f"Group '{group.name}' contains {len(nested)} nested group(s). "
                    f"Nested groups make it difficult to audit effective membership and "
                    f"can hide unauthorized access."
                ),
                remediation=(
                    f"Flatten group membership. Add users directly to '{group.name}' "
                    f"instead of nesting groups."
                ),
                affected_objects=nested,
            ))

    return findings


def check_shadow_admins(users: List[ADUser], groups: List[ADGroup]) -> List[Finding]:
    findings: List[Finding] = []
    admin_dns: Set[str] = set()
    for g in groups:
        if g.name in ("Domain Admins", "Enterprise Admins", "Administrators"):
            admin_dns.update(g.members)

    shadow = []
    for u in users:
        if u.admin_count > 0 and u.sam_account_name not in admin_dns and u.enabled:
            shadow.append(u.sam_account_name)

    if shadow:
        mitre = get_mitre_mapping("shadow_admins")
        findings.append(Finding(
            category=CheckCategory.PRIVILEGES,
            severity=Severity.HIGH,
            title=f"Shadow admin accounts detected ({len(shadow)})",
            description=(
                f"{len(shadow)} account(s) have adminCount=1 but are not direct members "
                f"of standard admin groups. These 'shadow admins' may have inherited "
                f"privileges through ACLs or were previously in admin groups."
            ),
            remediation=(
                "Review each shadow admin account. If no longer needed, reset their "
                "adminCount and remove elevated ACLs. Use AdminSDHolder to verify."
            ),
            affected_objects=shadow,
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
        ))

    return findings


def check_guest_account(users: List[ADUser]) -> List[Finding]:
    findings: List[Finding] = []
    guest = [u for u in users if u.sam_account_name.lower() == "guest" and u.enabled]
    if guest:
        findings.append(Finding(
            category=CheckCategory.PRIVILEGES,
            severity=Severity.MEDIUM,
            title="Guest account is enabled",
            description=(
                "The built-in Guest account is enabled. This allows unauthenticated "
                "access to domain resources."
            ),
            remediation="Disable the Guest account.",
            affected_objects=["Guest"],
        ))

    return findings


def run_all(users: List[ADUser], groups: List[ADGroup]) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(check_admin_group_size(groups))
    findings.extend(check_nested_admin_groups(groups))
    findings.extend(check_shadow_admins(users, groups))
    findings.extend(check_guest_account(users))
    return findings
