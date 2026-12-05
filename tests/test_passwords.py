"""Tests for password policy checks."""

from ad_auditor.checks.passwords import check_password_policy, check_password_never_expires, run_all
from ad_auditor.models import ADUser, Severity


def _make_user(name, **kwargs):
    return ADUser(
        dn=f"CN={name},DC=corp,DC=test",
        name=name,
        object_class="user",
        attributes={"sAMAccountName": name},
        **kwargs,
    )


def test_weak_min_length():
    policy = {"min_length": 6}
    findings = check_password_policy(policy)
    pw_findings = [f for f in findings if "length" in f.title.lower()]
    assert len(pw_findings) >= 1
    assert pw_findings[0].severity == Severity.HIGH


def test_no_complexity():
    policy = {"complexity_enabled": False, "min_length": 14}
    findings = check_password_policy(policy)
    comp = [f for f in findings if "complexity" in f.title.lower()]
    assert len(comp) >= 1


def test_no_lockout():
    policy = {"lockout_threshold": 0, "min_length": 14}
    findings = check_password_policy(policy)
    lock = [f for f in findings if "lockout" in f.title.lower()]
    assert len(lock) >= 1


def test_reversible_encryption():
    policy = {"reversible_encryption": True, "min_length": 14}
    findings = check_password_policy(policy)
    rev = [f for f in findings if "reversible" in f.title.lower()]
    assert len(rev) >= 1
    assert rev[0].severity == Severity.CRITICAL


def test_never_expires():
    users = [_make_user("admin1", password_never_expires=True, admin_count=1, enabled=True)]
    findings = check_password_never_expires(users)
    assert len(findings) >= 1


def test_run_all():
    policy = {"min_length": 6, "lockout_threshold": 0}
    users = [_make_user("admin1", password_never_expires=True, admin_count=1, enabled=True)]
    findings = run_all(users, policy)
    assert len(findings) >= 2
