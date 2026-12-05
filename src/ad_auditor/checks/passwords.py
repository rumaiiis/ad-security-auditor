"""Password policy and account security checks."""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional

from ad_auditor.frameworks import get_cis_reference
from ad_auditor.models import ADUser, CheckCategory, Finding, Severity


def check_password_policy(policy: Dict) -> List[Finding]:
    findings: List[Finding] = []

    min_length = policy.get("min_length", 0)
    if min_length < 14:
        findings.append(Finding(
            category=CheckCategory.PASSWORDS,
            severity=Severity.HIGH if min_length < 8 else Severity.MEDIUM,
            title=f"Weak minimum password length ({min_length} characters)",
            description=(
                f"Domain password policy requires only {min_length} characters. "
                f"Short passwords are vulnerable to brute-force and dictionary attacks."
            ),
            remediation="Set minimum password length to at least 14 characters.",
            cis_reference=get_cis_reference("password_min_length"),
        ))

    if not policy.get("complexity_enabled", True):
        findings.append(Finding(
            category=CheckCategory.PASSWORDS,
            severity=Severity.HIGH,
            title="Password complexity requirements disabled",
            description=(
                "Password complexity is not enforced. Users can set simple "
                "passwords without requiring mixed character types."
            ),
            remediation="Enable password complexity requirements in the Default Domain Policy.",
            cis_reference=get_cis_reference("password_complexity"),
        ))

    max_age = policy.get("max_age_days", 0)
    if max_age == 0 or max_age > 365:
        findings.append(Finding(
            category=CheckCategory.PASSWORDS,
            severity=Severity.MEDIUM,
            title=f"Password max age too long ({max_age} days)" if max_age > 0 else "No password expiration",
            description=(
                "Passwords do not expire or have an excessively long maximum age. "
                "While frequent rotation is no longer recommended, unlimited lifetimes "
                "mean compromised passwords persist indefinitely."
            ),
            remediation=(
                "Set a reasonable maximum password age (90-365 days) combined with "
                "breach detection and monitoring."
            ),
            cis_reference=get_cis_reference("password_never_expires"),
        ))

    history = policy.get("history_count", 0)
    if history < 24:
        findings.append(Finding(
            category=CheckCategory.PASSWORDS,
            severity=Severity.LOW,
            title=f"Password history too short ({history} passwords remembered)",
            description=(
                f"Domain remembers only {history} previous passwords. Users can cycle "
                f"back to old passwords relatively quickly."
            ),
            remediation="Set password history to remember at least 24 passwords.",
            cis_reference=get_cis_reference("password_policy_weak"),
        ))

    lockout = policy.get("lockout_threshold", 0)
    if lockout == 0:
        findings.append(Finding(
            category=CheckCategory.PASSWORDS,
            severity=Severity.MEDIUM,
            title="No account lockout policy",
            description=(
                "No account lockout threshold is configured. Attackers can attempt "
                "unlimited password guesses without triggering a lockout."
            ),
            remediation="Configure account lockout threshold (recommended: 5-10 attempts).",
            cis_reference=get_cis_reference("account_lockout"),
        ))

    if policy.get("reversible_encryption", False):
        findings.append(Finding(
            category=CheckCategory.PASSWORDS,
            severity=Severity.CRITICAL,
            title="Reversible encryption enabled for passwords",
            description=(
                "Passwords are stored with reversible encryption, which is equivalent "
                "to storing them in plaintext. Any domain admin can recover all user passwords."
            ),
            remediation="Disable 'Store passwords using reversible encryption' immediately.",
            cis_reference=get_cis_reference("reversible_encryption"),
        ))

    return findings


def check_password_never_expires(users: List[ADUser]) -> List[Finding]:
    findings: List[Finding] = []
    never_expire = [u for u in users if u.password_never_expires and u.enabled]

    if never_expire:
        admin_ne = [u for u in never_expire if u.admin_count > 0]
        normal_ne = [u for u in never_expire if u.admin_count == 0]

        if admin_ne:
            findings.append(Finding(
                category=CheckCategory.PASSWORDS,
                severity=Severity.MEDIUM,
                title=f"Admin accounts with non-expiring passwords ({len(admin_ne)})",
                description=(
                    f"{len(admin_ne)} privileged account(s) have 'Password Never Expires' set. "
                    f"Compromised admin passwords will remain valid indefinitely."
                ),
                remediation=(
                    "Remove 'Password Never Expires' from admin accounts. "
                    "Use strong, unique passwords with regular rotation."
                ),
                affected_objects=[u.sam_account_name for u in admin_ne],
                cis_reference=get_cis_reference("password_never_expires"),
            ))

        if len(normal_ne) > 10:
            findings.append(Finding(
                category=CheckCategory.PASSWORDS,
                severity=Severity.LOW,
                title=f"Many user accounts with non-expiring passwords ({len(normal_ne)})",
                description=(
                    f"{len(normal_ne)} standard user account(s) have 'Password Never Expires' set."
                ),
                remediation="Review and remove non-expiring password flags where not required.",
                affected_objects=[u.sam_account_name for u in normal_ne[:10]] + ["..."],
            ))

    return findings


def check_stale_passwords(users: List[ADUser], threshold_days: int = 180) -> List[Finding]:
    findings: List[Finding] = []
    now = datetime.now(timezone.utc)
    stale = []

    for u in users:
        if u.enabled and u.password_last_set:
            age = (now - u.password_last_set).days
            if age > threshold_days:
                stale.append((u, age))

    if stale:
        stale.sort(key=lambda x: x[1], reverse=True)
        findings.append(Finding(
            category=CheckCategory.PASSWORDS,
            severity=Severity.MEDIUM,
            title=f"Accounts with old passwords ({len(stale)} over {threshold_days} days)",
            description=(
                f"{len(stale)} enabled account(s) have not changed their password in "
                f"over {threshold_days} days. The oldest password is {stale[0][1]} days old."
            ),
            remediation="Enforce password rotation or investigate if accounts are still needed.",
            affected_objects=[f"{u.sam_account_name} ({age}d)" for u, age in stale[:10]],
        ))

    return findings


def run_all(users: List[ADUser], policy: Optional[Dict] = None) -> List[Finding]:
    findings: List[Finding] = []
    if policy:
        findings.extend(check_password_policy(policy))
    findings.extend(check_password_never_expires(users))
    findings.extend(check_stale_passwords(users))
    return findings
