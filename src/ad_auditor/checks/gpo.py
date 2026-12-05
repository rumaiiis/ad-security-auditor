"""GPO security checks."""

from __future__ import annotations

from typing import List

from ad_auditor.frameworks import get_cis_reference, get_mitre_mapping
from ad_auditor.models import CheckCategory, Finding, GPOInfo, Severity


def check_gpo_permissions(gpos: List[GPOInfo]) -> List[Finding]:
    findings: List[Finding] = []

    writable = [g for g in gpos if g.settings.get("writable_by_non_admins", False)]
    if writable:
        mitre = get_mitre_mapping("gpo_abuse")
        findings.append(Finding(
            category=CheckCategory.GPO,
            severity=Severity.HIGH,
            title=f"GPOs modifiable by non-admin users ({len(writable)})",
            description=(
                f"{len(writable)} GPO(s) can be modified by non-administrative users. "
                f"An attacker with write access to a GPO can deploy malicious settings "
                f"to all computers and users in the GPO scope."
            ),
            remediation=(
                "Restrict GPO edit permissions to Domain Admins and Group Policy Creator Owners. "
                "Review delegation on each affected GPO."
            ),
            affected_objects=[g.display_name for g in writable],
            cis_reference=get_cis_reference("gpo_sysvol_permissions"),
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
        ))

    return findings


def check_gpo_settings(gpos: List[GPOInfo]) -> List[Finding]:
    findings: List[Finding] = []

    for gpo in gpos:
        settings = gpo.settings

        if settings.get("lmhash_storage", False):
            findings.append(Finding(
                category=CheckCategory.GPO,
                severity=Severity.HIGH,
                title=f"LM hash storage enabled in GPO: {gpo.display_name}",
                description=(
                    f"GPO '{gpo.display_name}' allows storage of LanMan password hashes. "
                    f"LM hashes are trivially crackable."
                ),
                remediation="Disable 'Network security: Do not store LAN Manager hash value'.",
                affected_objects=[gpo.display_name],
            ))

        if settings.get("anonymous_access", False):
            findings.append(Finding(
                category=CheckCategory.GPO,
                severity=Severity.MEDIUM,
                title=f"Anonymous access allowed in GPO: {gpo.display_name}",
                description=(
                    f"GPO '{gpo.display_name}' allows anonymous enumeration of "
                    f"SAM accounts or shares."
                ),
                remediation="Restrict anonymous access in security options.",
                affected_objects=[gpo.display_name],
            ))

        if settings.get("wdigest_enabled", False):
            findings.append(Finding(
                category=CheckCategory.GPO,
                severity=Severity.HIGH,
                title=f"WDigest plaintext credential caching in GPO: {gpo.display_name}",
                description=(
                    f"GPO '{gpo.display_name}' has WDigest authentication enabled. "
                    f"This stores plaintext credentials in memory, extractable with "
                    f"credential dumping tools."
                ),
                remediation="Disable WDigest by setting UseLogonCredential to 0.",
                affected_objects=[gpo.display_name],
            ))

        if not settings.get("laps_deployed", True):
            findings.append(Finding(
                category=CheckCategory.GPO,
                severity=Severity.MEDIUM,
                title="LAPS not deployed",
                description=(
                    "Local Administrator Password Solution (LAPS) is not deployed. "
                    "Without LAPS, local admin passwords are often shared across machines, "
                    "enabling lateral movement."
                ),
                remediation="Deploy LAPS to manage local administrator passwords.",
                cis_reference=get_cis_reference("laps_not_deployed"),
            ))

    return findings


def run_all(gpos: List[GPOInfo]) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(check_gpo_permissions(gpos))
    findings.extend(check_gpo_settings(gpos))
    return findings
