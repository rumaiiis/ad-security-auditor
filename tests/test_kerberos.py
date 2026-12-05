"""Tests for Kerberos security checks."""

from ad_auditor.checks.kerberos import (
    check_asrep_roastable,
    check_kerberoastable,
    check_weak_encryption,
    run_all,
)
from ad_auditor.models import ADUser, Severity


def _make_user(name, **kwargs):
    return ADUser(
        dn=f"CN={name},DC=corp,DC=test",
        name=name,
        object_class="user",
        attributes={"sAMAccountName": name},
        **kwargs,
    )


def test_kerberoastable_detected():
    users = [_make_user("svc_sql", spn_set=True, spns=["MSSQLSvc/sql01:1433"], enabled=True)]
    findings = check_kerberoastable(users)
    assert len(findings) >= 1
    assert findings[0].severity == Severity.HIGH


def test_kerberoastable_admin():
    users = [_make_user("svc_admin", spn_set=True, spns=["HTTP/web:80"], enabled=True, admin_count=1)]
    findings = check_kerberoastable(users)
    critical = [f for f in findings if f.severity == Severity.CRITICAL]
    assert len(critical) >= 1


def test_no_kerberoastable():
    users = [_make_user("normal_user", spn_set=False, enabled=True)]
    findings = check_kerberoastable(users)
    assert len(findings) == 0


def test_disabled_spn_ignored():
    users = [_make_user("disabled_svc", spn_set=True, spns=["SVC/x"], enabled=False)]
    findings = check_kerberoastable(users)
    assert len(findings) == 0


def test_asrep_roastable():
    users = [_make_user("legacy", no_preauth=True, enabled=True)]
    findings = check_asrep_roastable(users)
    assert len(findings) >= 1
    assert findings[0].severity == Severity.HIGH


def test_no_asrep():
    users = [_make_user("normal", no_preauth=False, enabled=True)]
    findings = check_asrep_roastable(users)
    assert len(findings) == 0


def test_weak_encryption():
    users = [_make_user("old_svc", user_account_control=0x200000, enabled=True)]
    findings = check_weak_encryption(users)
    assert len(findings) >= 1


def test_run_all():
    users = [
        _make_user("svc1", spn_set=True, spns=["SVC/x"], enabled=True),
        _make_user("asrep", no_preauth=True, enabled=True),
    ]
    findings = run_all(users)
    assert len(findings) >= 2
