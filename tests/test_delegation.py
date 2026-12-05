"""Tests for delegation security checks."""

from ad_auditor.checks.delegation import (
    check_constrained_delegation,
    check_rbcd,
    check_unconstrained_delegation,
    run_all,
)
from ad_auditor.models import ADComputer, Severity


def _make_computer(name, **kwargs):
    return ADComputer(
        dn=f"CN={name},DC=corp,DC=test",
        name=name,
        object_class="computer",
        attributes={"sAMAccountName": f"{name}$"},
        **kwargs,
    )


def test_unconstrained_found():
    computers = [_make_computer("FILE01", unconstrained_delegation=True, enabled=True)]
    findings = check_unconstrained_delegation(computers)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL


def test_no_unconstrained():
    computers = [_make_computer("WEB01", unconstrained_delegation=False, enabled=True)]
    findings = check_unconstrained_delegation(computers)
    assert len(findings) == 0


def test_constrained_sensitive_targets():
    computers = [_make_computer(
        "WEB01",
        constrained_delegation=True,
        delegation_targets=["LDAP/dc01.corp.test"],
        enabled=True,
    )]
    findings = check_constrained_delegation(computers)
    assert len(findings) >= 1
    assert any(f.severity == Severity.HIGH for f in findings)


def test_constrained_normal():
    computers = [_make_computer(
        "APP01",
        constrained_delegation=True,
        delegation_targets=["HTTP/api.corp.test"],
        enabled=True,
    )]
    findings = check_constrained_delegation(computers)
    assert len(findings) >= 1
    assert findings[0].severity == Severity.MEDIUM


def test_rbcd_excessive():
    computers = [_make_computer(
        "SRV01",
        rbcd_allowed=["a", "b", "c", "d", "e", "f", "g"],
        enabled=True,
    )]
    findings = check_rbcd(computers)
    assert len(findings) >= 1


def test_run_all():
    computers = [
        _make_computer("FILE01", unconstrained_delegation=True, enabled=True),
        _make_computer("WEB01", constrained_delegation=True,
                       delegation_targets=["LDAP/dc01"], enabled=True),
    ]
    findings = run_all(computers)
    assert len(findings) >= 2
