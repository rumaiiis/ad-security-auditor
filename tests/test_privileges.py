"""Tests for privilege and admin group checks."""

from ad_auditor.checks.privileges import (
    check_admin_group_size,
    check_shadow_admins,
    check_guest_account,
    run_all,
)
from ad_auditor.models import ADGroup, ADUser, Severity


def _make_user(name, **kwargs):
    return ADUser(
        dn=f"CN={name},DC=test", name=name, object_class="user",
        attributes={"sAMAccountName": name}, **kwargs,
    )


def _make_group(name, members):
    return ADGroup(
        dn=f"CN={name},DC=test", name=name, object_class="group",
        attributes={"sAMAccountName": name}, members=members,
    )


def test_large_admin_group():
    group = _make_group("Domain Admins", [f"user{i}" for i in range(10)])
    findings = check_admin_group_size([group])
    assert len(findings) >= 1
    assert findings[0].severity == Severity.HIGH


def test_normal_admin_group():
    group = _make_group("Domain Admins", ["admin1", "admin2"])
    findings = check_admin_group_size([group])
    assert len(findings) == 0


def test_shadow_admins():
    users = [_make_user("shadow1", admin_count=1, enabled=True)]
    groups = [_make_group("Domain Admins", ["real_admin"])]
    findings = check_shadow_admins(users, groups)
    assert len(findings) >= 1


def test_no_shadow_admins():
    users = [_make_user("admin1", admin_count=1, enabled=True)]
    groups = [_make_group("Domain Admins", ["admin1"])]
    findings = check_shadow_admins(users, groups)
    assert len(findings) == 0


def test_guest_enabled():
    users = [_make_user("Guest", enabled=True)]
    findings = check_guest_account(users)
    assert len(findings) >= 1


def test_guest_disabled():
    users = [_make_user("Guest", enabled=False)]
    findings = check_guest_account(users)
    assert len(findings) == 0


def test_run_all():
    users = [
        _make_user("shadow1", admin_count=1, enabled=True),
        _make_user("Guest", enabled=True),
    ]
    groups = [_make_group("Domain Admins", [f"u{i}" for i in range(8)])]
    findings = run_all(users, groups)
    assert len(findings) >= 2
