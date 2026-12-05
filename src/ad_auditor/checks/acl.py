"""Dangerous ACL checks - GenericAll, WriteDACL, WriteOwner, DCSync."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from ad_auditor.frameworks import get_mitre_mapping
from ad_auditor.models import CheckCategory, Finding, Severity


@dataclass
class ACLEntry:
    target_dn: str
    target_name: str
    principal: str
    right: str
    inherited: bool = False


DANGEROUS_RIGHTS = {
    "GenericAll": Severity.CRITICAL,
    "WriteDACL": Severity.CRITICAL,
    "WriteOwner": Severity.HIGH,
    "GenericWrite": Severity.HIGH,
    "WriteProperty": Severity.MEDIUM,
    "ExtendedRight": Severity.HIGH,
    "Self": Severity.MEDIUM,
}

SAFE_PRINCIPALS = {
    "Domain Admins",
    "Enterprise Admins",
    "SYSTEM",
    "NT AUTHORITY\\SYSTEM",
    "BUILTIN\\Administrators",
}


def check_dangerous_acls(acl_entries: List[ACLEntry]) -> List[Finding]:
    findings: List[Finding] = []
    mitre = get_mitre_mapping("dangerous_acls")

    dangerous = [
        e for e in acl_entries
        if e.right in DANGEROUS_RIGHTS
        and e.principal not in SAFE_PRINCIPALS
        and not e.inherited
    ]

    if not dangerous:
        return findings

    by_severity: dict[Severity, list] = {}
    for entry in dangerous:
        sev = DANGEROUS_RIGHTS.get(entry.right, Severity.MEDIUM)
        by_severity.setdefault(sev, []).append(entry)

    for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM]:
        entries = by_severity.get(severity, [])
        if not entries:
            continue

        rights_summary: dict[str, list] = {}
        for e in entries:
            rights_summary.setdefault(e.right, []).append(
                f"{e.principal} -> {e.target_name}"
            )

        for right, targets in rights_summary.items():
            findings.append(Finding(
                category=CheckCategory.ACL,
                severity=severity,
                title=f"Non-standard {right} permissions ({len(targets)} ACEs)",
                description=(
                    f"{len(targets)} non-default ACE(s) grant '{right}' to "
                    f"non-administrative principals. This can enable object takeover, "
                    f"credential theft, or privilege escalation."
                ),
                remediation=(
                    f"Remove unnecessary '{right}' ACEs from non-admin accounts. "
                    f"Use the principle of least privilege for AD object permissions."
                ),
                affected_objects=targets[:10],
                mitre_id=mitre.get("id"),
                mitre_technique=mitre.get("technique"),
            ))

    return findings


def check_dcsync_rights(acl_entries: List[ACLEntry]) -> List[Finding]:
    findings: List[Finding] = []
    mitre = get_mitre_mapping("dcsync_risk")

    replication_rights = [
        e for e in acl_entries
        if "Replicating Directory Changes" in e.right
        and e.principal not in SAFE_PRINCIPALS
    ]

    if replication_rights:
        principals = list({e.principal for e in replication_rights})
        findings.append(Finding(
            category=CheckCategory.ACL,
            severity=Severity.CRITICAL,
            title=f"DCSync-capable non-admin accounts ({len(principals)})",
            description=(
                f"{len(principals)} non-admin principal(s) have replication rights "
                f"on the domain. These accounts can perform DCSync to extract all "
                f"password hashes from the domain."
            ),
            remediation=(
                "Remove 'Replicating Directory Changes' and 'Replicating Directory "
                "Changes All' rights from non-admin accounts immediately."
            ),
            affected_objects=principals,
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
        ))

    return findings


def run_all(acl_entries: List[ACLEntry]) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(check_dangerous_acls(acl_entries))
    findings.extend(check_dcsync_rights(acl_entries))
    return findings
