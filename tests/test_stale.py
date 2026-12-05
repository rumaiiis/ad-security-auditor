"""Tests for stale object checks."""

from datetime import datetime, timezone, timedelta

from ad_auditor.checks.stale import check_inactive_users, check_stale_computers, run_all
from ad_auditor.models import ADComputer, ADUser, ADGroup, Severity


def _make_user(name, **kwargs):
    return ADUser(
        dn=f"CN={name},DC=test", name=name, object_class="user",
        attributes={"sAMAccountName": name}, **kwargs,
    )


def _make_computer(name, **kwargs):
    return ADComputer(
        dn=f"CN={name},DC=test", name=name, object_class="computer",
        attributes={"sAMAccountName": f"{name}$"}, **kwargs,
    )


def test_inactive_users():
    now = datetime.now(timezone.utc)
    users = [_make_user("old_user", enabled=True, last_logon=now - timedelta(days=120))]
    findings = check_inactive_users(users)
    assert len(findings) >= 1


def test_active_users():
    now = datetime.now(timezone.utc)
    users = [_make_user("active", enabled=True, last_logon=now - timedelta(days=5))]
    findings = check_inactive_users(users)
    assert len(findings) == 0


def test_stale_computers():
    now = datetime.now(timezone.utc)
    computers = [_make_computer("OLD-PC", enabled=True, last_logon=now - timedelta(days=200))]
    findings = check_stale_computers(computers)
    assert len(findings) >= 1


def test_run_all():
    now = datetime.now(timezone.utc)
    users = [_make_user("old", enabled=True, last_logon=now - timedelta(days=200))]
    computers = [_make_computer("OLD-PC", enabled=True, last_logon=now - timedelta(days=200))]
    groups = []
    findings = run_all(users, computers, groups)
    assert len(findings) >= 2
