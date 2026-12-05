"""Stale account and object checks."""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
from typing import List

from ad_auditor.frameworks import get_mitre_mapping
from ad_auditor.models import ADComputer, ADUser, ADGroup, CheckCategory, Finding, Severity


def check_inactive_users(users: List[ADUser], threshold_days: int = 90) -> List[Finding]:
    findings: List[Finding] = []
    now = datetime.now(timezone.utc)
    inactive = []

    for u in users:
        if u.enabled and u.last_logon:
            days = (now - u.last_logon).days
            if days > threshold_days:
                inactive.append((u, days))

    if inactive:
        inactive.sort(key=lambda x: x[1], reverse=True)
        findings.append(Finding(
            category=CheckCategory.STALE,
            severity=Severity.MEDIUM,
            title=f"Inactive user accounts ({len(inactive)} over {threshold_days} days)",
            description=(
                f"{len(inactive)} enabled user account(s) have not logged in for over "
                f"{threshold_days} days. Inactive accounts can be targeted for credential "
                f"stuffing or account takeover."
            ),
            remediation=(
                "Disable accounts that have not logged in within the threshold. "
                "Implement automated stale account cleanup."
            ),
            affected_objects=[f"{u.sam_account_name} ({d}d)" for u, d in inactive[:15]],
            cis_reference="CIS 2.3.1.4 - Disable inactive accounts",
        ))

    return findings


def check_stale_computers(computers: List[ADComputer], threshold_days: int = 90) -> List[Finding]:
    findings: List[Finding] = []
    now = datetime.now(timezone.utc)
    stale = []

    for c in computers:
        if c.enabled and c.last_logon:
            days = (now - c.last_logon).days
            if days > threshold_days:
                stale.append((c, days))

    if stale:
        mitre = get_mitre_mapping("stale_computer_takeover")
        stale.sort(key=lambda x: x[1], reverse=True)
        findings.append(Finding(
            category=CheckCategory.STALE,
            severity=Severity.MEDIUM,
            title=f"Stale computer objects ({len(stale)} over {threshold_days} days)",
            description=(
                f"{len(stale)} enabled computer object(s) have not authenticated in over "
                f"{threshold_days} days. Stale computer accounts can be re-joined by "
                f"attackers to gain domain access."
            ),
            remediation=(
                "Disable or remove stale computer objects. Implement automated "
                "computer account cleanup."
            ),
            affected_objects=[f"{c.sam_account_name} ({d}d)" for c, d in stale[:10]],
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
        ))

    return findings


def check_empty_groups(groups: List[ADGroup]) -> List[Finding]:
    findings: List[Finding] = []
    empty = [g for g in groups if not g.members]

    if len(empty) > 10:
        findings.append(Finding(
            category=CheckCategory.STALE,
            severity=Severity.INFO,
            title=f"Empty groups ({len(empty)})",
            description=(
                f"{len(empty)} groups have no members. While not a direct security risk, "
                f"empty groups add noise and make it harder to audit group membership."
            ),
            remediation="Review and remove unused groups to maintain a clean directory.",
            affected_objects=[g.name for g in empty[:10]],
        ))

    return findings


def check_disabled_users_in_groups(users: List[ADUser], groups: List[ADGroup]) -> List[Finding]:
    findings: List[Finding] = []
    disabled_names = {u.sam_account_name for u in users if not u.enabled}
    issues = []

    for g in groups:
        disabled_in_group = [m for m in g.members if m in disabled_names]
        if disabled_in_group:
            issues.extend([(g.name, m) for m in disabled_in_group])

    if issues:
        findings.append(Finding(
            category=CheckCategory.STALE,
            severity=Severity.LOW,
            title=f"Disabled accounts still in groups ({len(issues)} memberships)",
            description=(
                f"{len(issues)} disabled account(s) remain members of groups. "
                f"If re-enabled, they would inherit all group permissions."
            ),
            remediation="Remove disabled accounts from all groups.",
            affected_objects=[f"{m} in {g}" for g, m in issues[:10]],
        ))

    return findings


def run_all(
    users: List[ADUser],
    computers: List[ADComputer],
    groups: List[ADGroup],
) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(check_inactive_users(users))
    findings.extend(check_stale_computers(computers))
    findings.extend(check_empty_groups(groups))
    findings.extend(check_disabled_users_in_groups(users, groups))
    return findings
