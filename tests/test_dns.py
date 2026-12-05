"""Tests for DNS security checks."""

from ad_auditor.checks.dns import DNSZone, check_dynamic_updates, check_zone_transfers, run_all
from ad_auditor.models import Severity


def test_unrestricted_zone_transfer():
    zones = [DNSZone(name="corp.test", zone_transfer="ToAnyServer")]
    findings = check_zone_transfers(zones)
    assert len(findings) >= 1


def test_restricted_zone_transfer():
    zones = [DNSZone(name="corp.test", zone_transfer="None")]
    findings = check_zone_transfers(zones)
    assert len(findings) == 0


def test_nonsecure_dynamic_update():
    zones = [DNSZone(name="corp.test", dynamic_update="Nonsecure")]
    findings = check_dynamic_updates(zones)
    assert len(findings) >= 1
    assert findings[0].severity == Severity.HIGH


def test_secure_dynamic_update():
    zones = [DNSZone(name="corp.test", dynamic_update="Secure")]
    findings = check_dynamic_updates(zones)
    assert len(findings) == 0


def test_run_all():
    zones = [DNSZone(
        name="corp.test",
        zone_transfer="ToAnyServer",
        dynamic_update="Nonsecure",
        aging_enabled=False,
        wildcard_records=["*.corp.test"],
    )]
    findings = run_all(zones)
    assert len(findings) >= 3
