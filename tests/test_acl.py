"""Tests for ACL checks."""

from ad_auditor.checks.acl import ACLEntry, check_dangerous_acls, check_dcsync_rights, run_all
from ad_auditor.models import Severity


def test_generic_all_detected():
    entries = [ACLEntry(
        target_dn="CN=DA,DC=test", target_name="Domain Admins",
        principal="helpdesk", right="GenericAll",
    )]
    findings = check_dangerous_acls(entries)
    assert len(findings) >= 1
    assert any(f.severity == Severity.CRITICAL for f in findings)


def test_safe_principal_ignored():
    entries = [ACLEntry(
        target_dn="CN=DA,DC=test", target_name="Domain Admins",
        principal="Domain Admins", right="GenericAll",
    )]
    findings = check_dangerous_acls(entries)
    assert len(findings) == 0


def test_inherited_ignored():
    entries = [ACLEntry(
        target_dn="CN=DA,DC=test", target_name="Domain Admins",
        principal="helpdesk", right="GenericAll", inherited=True,
    )]
    findings = check_dangerous_acls(entries)
    assert len(findings) == 0


def test_dcsync_detected():
    entries = [ACLEntry(
        target_dn="DC=test", target_name="corp.test",
        principal="exchange_svc", right="Replicating Directory Changes",
    )]
    findings = check_dcsync_rights(entries)
    assert len(findings) >= 1
    assert findings[0].severity == Severity.CRITICAL


def test_run_all():
    entries = [
        ACLEntry(target_dn="CN=DA", target_name="DA",
                 principal="hacker", right="WriteDACL"),
        ACLEntry(target_dn="DC=test", target_name="corp.test",
                 principal="svc", right="Replicating Directory Changes"),
    ]
    findings = run_all(entries)
    assert len(findings) >= 2
