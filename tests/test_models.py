"""Tests for data models."""

from ad_auditor.models import AuditResult, CheckCategory, Finding, Severity


def test_audit_result_counts():
    result = AuditResult()
    result.findings = [
        Finding(category=CheckCategory.KERBEROS, severity=Severity.CRITICAL,
                title="t1", description="d1", remediation="r1"),
        Finding(category=CheckCategory.ACL, severity=Severity.HIGH,
                title="t2", description="d2", remediation="r2"),
        Finding(category=CheckCategory.PASSWORDS, severity=Severity.MEDIUM,
                title="t3", description="d3", remediation="r3"),
        Finding(category=CheckCategory.STALE, severity=Severity.LOW,
                title="t4", description="d4", remediation="r4"),
        Finding(category=CheckCategory.DNS, severity=Severity.INFO,
                title="t5", description="d5", remediation="r5"),
    ]
    assert result.critical_count == 1
    assert result.high_count == 1
    assert result.medium_count == 1
    assert result.low_count == 1
    assert result.info_count == 1
    assert result.total_findings == 5
    assert result.overall_severity == Severity.CRITICAL


def test_findings_by_category():
    result = AuditResult()
    result.findings = [
        Finding(category=CheckCategory.KERBEROS, severity=Severity.HIGH,
                title="k1", description="d", remediation="r"),
        Finding(category=CheckCategory.KERBEROS, severity=Severity.MEDIUM,
                title="k2", description="d", remediation="r"),
        Finding(category=CheckCategory.ACL, severity=Severity.HIGH,
                title="a1", description="d", remediation="r"),
    ]
    by_cat = result.findings_by_category()
    assert len(by_cat[CheckCategory.KERBEROS]) == 2
    assert len(by_cat[CheckCategory.ACL]) == 1


def test_empty_result():
    result = AuditResult()
    assert result.overall_severity == Severity.INFO
    assert result.total_findings == 0
