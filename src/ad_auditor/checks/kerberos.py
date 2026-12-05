"""Kerberos security checks - Kerberoasting, AS-REP roasting, encryption types."""

from __future__ import annotations

from typing import List

from ad_auditor.frameworks import get_cis_reference, get_mitre_mapping
from ad_auditor.models import ADUser, CheckCategory, Finding, Severity


def check_kerberoastable(users: List[ADUser]) -> List[Finding]:
    findings: List[Finding] = []
    kerberoastable = [u for u in users if u.spn_set and u.enabled]

    if kerberoastable:
        mitre = get_mitre_mapping("kerberoastable_accounts")
        affected = [u.sam_account_name for u in kerberoastable]
        findings.append(Finding(
            category=CheckCategory.KERBEROS,
            severity=Severity.HIGH,
            title=f"Kerberoastable service accounts found ({len(kerberoastable)})",
            description=(
                f"{len(kerberoastable)} enabled user account(s) have Service Principal Names (SPNs) "
                f"set, making them vulnerable to Kerberoasting attacks. An attacker with any "
                f"domain user credentials can request TGS tickets for these accounts and attempt "
                f"offline password cracking."
            ),
            remediation=(
                "Use Group Managed Service Accounts (gMSA) instead of regular accounts for services. "
                "If regular accounts must be used, set strong (25+ character) passwords and rotate "
                "them regularly. Remove unnecessary SPNs."
            ),
            affected_objects=affected,
            cis_reference=get_cis_reference("kerberoastable_accounts"),
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
            evidence=f"SPNs: {', '.join(kerberoastable[0].spns[:3])}..." if kerberoastable[0].spns else None,
        ))

        admin_spn = [u for u in kerberoastable if u.admin_count > 0]
        if admin_spn:
            findings.append(Finding(
                category=CheckCategory.KERBEROS,
                severity=Severity.CRITICAL,
                title=f"Admin accounts with SPNs ({len(admin_spn)})",
                description=(
                    f"{len(admin_spn)} privileged account(s) have SPNs set. Kerberoasting "
                    f"these accounts would give an attacker domain admin or equivalent access."
                ),
                remediation=(
                    "Remove SPNs from all admin accounts immediately. Use gMSA for services "
                    "that require admin-level access."
                ),
                affected_objects=[u.sam_account_name for u in admin_spn],
                cis_reference=get_cis_reference("kerberoastable_accounts"),
                mitre_id=mitre.get("id"),
                mitre_technique=mitre.get("technique"),
            ))

    return findings


def check_asrep_roastable(users: List[ADUser]) -> List[Finding]:
    findings: List[Finding] = []
    asrep = [u for u in users if u.no_preauth and u.enabled]

    if asrep:
        mitre = get_mitre_mapping("asrep_roastable")
        findings.append(Finding(
            category=CheckCategory.KERBEROS,
            severity=Severity.HIGH,
            title=f"AS-REP roastable accounts found ({len(asrep)})",
            description=(
                f"{len(asrep)} account(s) do not require Kerberos pre-authentication. "
                f"An attacker can request AS-REP tickets for these accounts without any "
                f"credentials and attempt offline password cracking."
            ),
            remediation=(
                "Enable Kerberos pre-authentication for all accounts. "
                "Review the 'Do not require Kerberos preauthentication' flag."
            ),
            affected_objects=[u.sam_account_name for u in asrep],
            cis_reference=get_cis_reference("asrep_roastable"),
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
        ))

    return findings


def check_weak_encryption(users: List[ADUser]) -> List[Finding]:
    findings: List[Finding] = []
    des_users = [
        u for u in users
        if u.enabled and (u.user_account_control & 0x200000)
    ]

    if des_users:
        findings.append(Finding(
            category=CheckCategory.KERBEROS,
            severity=Severity.HIGH,
            title=f"Accounts using DES encryption ({len(des_users)})",
            description=(
                f"{len(des_users)} account(s) are configured to use DES encryption for "
                f"Kerberos. DES is cryptographically broken and can be cracked trivially."
            ),
            remediation=(
                "Disable DES encryption on all accounts. Update the msDS-SupportedEncryptionTypes "
                "attribute to only allow AES128/AES256."
            ),
            affected_objects=[u.sam_account_name for u in des_users],
            cis_reference=get_cis_reference("kerberos_weak_encryption"),
        ))

    return findings


def run_all(users: List[ADUser]) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(check_kerberoastable(users))
    findings.extend(check_asrep_roastable(users))
    findings.extend(check_weak_encryption(users))
    return findings
