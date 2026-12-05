"""Tests for the main audit orchestrator."""

from ad_auditor.auditor import run_demo_audit
from ad_auditor.models import Severity
from ad_auditor.reporter import generate_html_report
from ad_auditor.scoring import calculate_domain_risk_score, risk_grade


def test_demo_audit_runs():
    result = run_demo_audit()
    assert result.total_findings > 0
    assert result.domain == "corp.test"


def test_demo_has_critical():
    result = run_demo_audit()
    assert result.critical_count > 0


def test_demo_has_high():
    result = run_demo_audit()
    assert result.high_count > 0


def test_demo_covers_multiple_categories():
    result = run_demo_audit()
    categories = {f.category for f in result.findings}
    assert len(categories) >= 5


def test_demo_sorted_by_severity():
    result = run_demo_audit()
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    orders = [severity_order.get(f.severity.value, 5) for f in result.findings]
    assert orders == sorted(orders)


def test_risk_score():
    result = run_demo_audit()
    score = calculate_domain_risk_score(result)
    assert 0.0 <= score <= 10.0


def test_risk_grade():
    assert risk_grade(9.0) == "F"
    assert risk_grade(7.0) == "D"
    assert risk_grade(5.0) == "C"
    assert risk_grade(3.0) == "B"
    assert risk_grade(1.0) == "A"


def test_report_generates():
    result = run_demo_audit()
    html = generate_html_report(result)
    assert len(html) > 1000
    assert "AD Security Audit Report" in html
    assert "corp.test" in html


def test_report_has_charts():
    result = run_demo_audit()
    html = generate_html_report(result)
    assert "<svg" in html


def test_report_has_findings():
    result = run_demo_audit()
    html = generate_html_report(result)
    assert "Kerberos" in html
    assert "Remediation" in html
