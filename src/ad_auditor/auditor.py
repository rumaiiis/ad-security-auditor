"""Main audit orchestrator."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from ad_auditor.checks import acl as acl_checks
from ad_auditor.checks import certificates as cert_checks
from ad_auditor.checks import delegation as deleg_checks
from ad_auditor.checks import dns as dns_checks
from ad_auditor.checks import gpo as gpo_checks
from ad_auditor.checks import kerberos as kerb_checks
from ad_auditor.checks import passwords as pw_checks
from ad_auditor.checks import privileges as priv_checks
from ad_auditor.checks import stale as stale_checks
from ad_auditor.checks import trusts as trust_checks
from ad_auditor.checks.acl import ACLEntry
from ad_auditor.checks.dns import DNSZone
from ad_auditor.demo import (
    generate_demo_acls,
    generate_demo_cert_templates,
    generate_demo_computers,
    generate_demo_dns_zones,
    generate_demo_gpos,
    generate_demo_groups,
    generate_demo_password_policy,
    generate_demo_trusts,
    generate_demo_users,
)
from ad_auditor.models import (
    ADComputer,
    ADGroup,
    ADTrust,
    ADUser,
    AuditResult,
    CertTemplate,
    GPOInfo,
)


def run_demo_audit() -> AuditResult:
    users = generate_demo_users()
    computers = generate_demo_computers()
    groups = generate_demo_groups()
    trust_list = generate_demo_trusts()
    gpo_list = generate_demo_gpos()
    cert_templates = generate_demo_cert_templates()
    acl_entries = generate_demo_acls()
    dns_zones = generate_demo_dns_zones()
    pw_policy = generate_demo_password_policy()

    return _run_checks(
        domain="corp.test",
        dc="dc01.corp.test",
        users=users,
        computers=computers,
        groups=groups,
        trusts=trust_list,
        gpos=gpo_list,
        cert_templates=cert_templates,
        acl_entries=acl_entries,
        dns_zones=dns_zones,
        password_policy=pw_policy,
    )


def run_checks_on_data(
    domain: str,
    dc: str,
    users: List[ADUser],
    computers: List[ADComputer],
    groups: List[ADGroup],
    trusts: Optional[List[ADTrust]] = None,
    gpos: Optional[List[GPOInfo]] = None,
    cert_templates: Optional[List[CertTemplate]] = None,
    acl_entries: Optional[List[ACLEntry]] = None,
    dns_zones: Optional[List[DNSZone]] = None,
    password_policy: Optional[dict] = None,
) -> AuditResult:
    return _run_checks(
        domain=domain,
        dc=dc,
        users=users,
        computers=computers,
        groups=groups,
        trusts=trusts or [],
        gpos=gpos or [],
        cert_templates=cert_templates or [],
        acl_entries=acl_entries or [],
        dns_zones=dns_zones or [],
        password_policy=password_policy,
    )


def _run_checks(
    domain: str,
    dc: str,
    users: List[ADUser],
    computers: List[ADComputer],
    groups: List[ADGroup],
    trusts: List[ADTrust],
    gpos: List[GPOInfo],
    cert_templates: List[CertTemplate],
    acl_entries: List[ACLEntry],
    dns_zones: List[DNSZone],
    password_policy: Optional[dict] = None,
) -> AuditResult:
    result = AuditResult(
        domain=domain,
        domain_controller=dc,
        scan_time=datetime.now(timezone.utc),
        users_scanned=len(users),
        computers_scanned=len(computers),
        groups_scanned=len(groups),
    )

    result.findings.extend(kerb_checks.run_all(users))
    result.findings.extend(deleg_checks.run_all(computers))
    result.findings.extend(pw_checks.run_all(users, password_policy))
    result.findings.extend(priv_checks.run_all(users, groups))
    result.findings.extend(stale_checks.run_all(users, computers, groups))
    result.findings.extend(acl_checks.run_all(acl_entries))
    result.findings.extend(trust_checks.run_all(trusts))
    result.findings.extend(gpo_checks.run_all(gpos))
    result.findings.extend(cert_checks.run_all(cert_templates))
    result.findings.extend(dns_checks.run_all(dns_zones))

    result.findings.sort(
        key=lambda f: {
            "critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4
        }.get(f.severity.value, 5)
    )

    return result
