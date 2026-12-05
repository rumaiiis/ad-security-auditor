"""AD CS certificate security checks (ESC1-ESC8)."""

from __future__ import annotations

from typing import List

from ad_auditor.frameworks import get_mitre_mapping
from ad_auditor.models import CertTemplate, CheckCategory, Finding, Severity


def check_esc1(templates: List[CertTemplate]) -> List[Finding]:
    findings: List[Finding] = []
    mitre = get_mitre_mapping("adcs_esc1")

    vulnerable = [
        t for t in templates
        if t.allows_requestor_supplies_subject
        and not t.requires_manager_approval
        and any("Authenticated Users" in p or "Domain Users" in p or "Domain Computers" in p
                for p in t.enrollment_permissions)
    ]

    if vulnerable:
        findings.append(Finding(
            category=CheckCategory.CERTIFICATES,
            severity=Severity.CRITICAL,
            title=f"ESC1 - Vulnerable certificate templates ({len(vulnerable)})",
            description=(
                f"{len(vulnerable)} template(s) allow the requestor to specify a Subject "
                f"Alternative Name (SAN) and are enrollable by low-privileged users without "
                f"manager approval. An attacker can request a certificate as any user, "
                f"including Domain Admin."
            ),
            remediation=(
                "Remove 'Supply in the request' option from Subject Name. "
                "Restrict enrollment permissions to specific security groups. "
                "Enable manager approval."
            ),
            affected_objects=[t.name for t in vulnerable],
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
        ))

    return findings


def check_esc2(templates: List[CertTemplate]) -> List[Finding]:
    findings: List[Finding] = []
    mitre = get_mitre_mapping("adcs_esc2")

    vulnerable = [
        t for t in templates
        if t.allows_any_purpose
        and any("Authenticated Users" in p or "Domain Users" in p
                for p in t.enrollment_permissions)
    ]

    if vulnerable:
        findings.append(Finding(
            category=CheckCategory.CERTIFICATES,
            severity=Severity.HIGH,
            title=f"ESC2 - Any purpose certificate templates ({len(vulnerable)})",
            description=(
                f"{len(vulnerable)} template(s) allow certificates with 'Any Purpose' EKU "
                f"and are enrollable by low-privileged users. These certificates can be "
                f"used for client authentication as any user."
            ),
            remediation="Remove 'Any Purpose' EKU and restrict enrollment permissions.",
            affected_objects=[t.name for t in vulnerable],
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
        ))

    return findings


def check_esc4(templates: List[CertTemplate]) -> List[Finding]:
    findings: List[Finding] = []
    mitre = get_mitre_mapping("adcs_esc4")

    writable = [
        t for t in templates
        if any("Authenticated Users" in p or "Domain Users" in p
                for p in t.enrollment_permissions)
        and t.schema_version < 2
    ]

    if writable:
        findings.append(Finding(
            category=CheckCategory.CERTIFICATES,
            severity=Severity.HIGH,
            title=f"ESC4 - Certificate templates with weak ACLs ({len(writable)})",
            description=(
                f"{len(writable)} certificate template(s) have ACLs that allow "
                f"low-privileged users to modify the template configuration. "
                f"An attacker can modify the template to enable ESC1."
            ),
            remediation="Restrict write access on certificate templates to admins only.",
            affected_objects=[t.name for t in writable],
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
        ))

    return findings


def run_all(templates: List[CertTemplate]) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(check_esc1(templates))
    findings.extend(check_esc2(templates))
    findings.extend(check_esc4(templates))
    return findings
