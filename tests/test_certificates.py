"""Tests for AD CS certificate checks."""

from ad_auditor.checks.certificates import check_esc1, check_esc2, check_esc4, run_all
from ad_auditor.models import CertTemplate, Severity


def test_esc1_vulnerable():
    templates = [CertTemplate(
        name="VulnTemplate", dn="CN=VulnTemplate",
        allows_requestor_supplies_subject=True,
        enrollment_permissions=["Authenticated Users"],
        requires_manager_approval=False,
    )]
    findings = check_esc1(templates)
    assert len(findings) >= 1
    assert findings[0].severity == Severity.CRITICAL


def test_esc1_safe_with_approval():
    templates = [CertTemplate(
        name="SafeTemplate", dn="CN=SafeTemplate",
        allows_requestor_supplies_subject=True,
        enrollment_permissions=["Authenticated Users"],
        requires_manager_approval=True,
    )]
    findings = check_esc1(templates)
    assert len(findings) == 0


def test_esc2_any_purpose():
    templates = [CertTemplate(
        name="AnyPurpose", dn="CN=AnyPurpose",
        allows_any_purpose=True,
        enrollment_permissions=["Domain Users"],
    )]
    findings = check_esc2(templates)
    assert len(findings) >= 1


def test_esc4_weak_acl():
    templates = [CertTemplate(
        name="Legacy", dn="CN=Legacy",
        enrollment_permissions=["Domain Users"],
        schema_version=1,
    )]
    findings = check_esc4(templates)
    assert len(findings) >= 1


def test_run_all():
    templates = [
        CertTemplate(name="V1", dn="CN=V1", allows_requestor_supplies_subject=True,
                     enrollment_permissions=["Authenticated Users"]),
        CertTemplate(name="V2", dn="CN=V2", allows_any_purpose=True,
                     enrollment_permissions=["Authenticated Users"]),
    ]
    findings = run_all(templates)
    assert len(findings) >= 2
