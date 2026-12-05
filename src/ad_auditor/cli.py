"""CLI entry point for ad-security-auditor."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from ad_auditor import __version__
from ad_auditor.auditor import run_demo_audit
from ad_auditor.models import Severity
from ad_auditor.reporter import generate_html_report
from ad_auditor.scoring import calculate_domain_risk_score, risk_grade


SEVERITY_CLI = {
    Severity.CRITICAL: "red",
    Severity.HIGH: "yellow",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "white",
}


@click.group()
@click.version_option(version=__version__)
def main() -> None:
    """Active Directory security auditor - 50+ checks with CIS and MITRE mapping."""
    pass


@main.command()
@click.option("-o", "--output", default="ad_audit_report.html", help="Output HTML report path")
def demo(output: str) -> None:
    """Run audit with synthetic AD data (no real AD needed)."""
    click.echo(f"[*] AD Security Auditor v{__version__}")
    click.echo("[*] Running demo audit with synthetic AD data...")

    result = run_demo_audit()
    score = calculate_domain_risk_score(result)
    grade = risk_grade(score)

    click.echo(f"[*] Domain: {result.domain}")
    click.echo(f"[*] Scanned: {result.users_scanned} users, "
               f"{result.computers_scanned} computers, "
               f"{result.groups_scanned} groups")
    click.echo()

    _print_summary(result, score, grade)

    html = generate_html_report(result)
    Path(output).write_text(html, encoding="utf-8")
    click.echo(f"\n[+] HTML report saved: {output}")


@main.command()
@click.option("--server", required=True, help="Domain controller hostname or IP")
@click.option("--domain", required=True, help="Domain name (e.g. corp.test)")
@click.option("--username", "-u", required=True, help="Audit account username")
@click.option("--password", "-p", prompt=True, hide_input=True, help="Password")
@click.option("--use-ssl/--no-ssl", default=True, help="Use LDAPS (default: yes)")
@click.option("--port", default=636, help="LDAP port (default: 636 for LDAPS)")
@click.option("--checks", help="Comma-separated check categories to run")
@click.option("-o", "--output", default="ad_audit_report.html", help="Output HTML report path")
def audit(
    server: str,
    domain: str,
    username: str,
    password: str,
    use_ssl: bool,
    port: int,
    checks: str | None,
    output: str,
) -> None:
    """Audit a real Active Directory environment via LDAP(S)."""
    click.echo(f"[*] AD Security Auditor v{__version__}")
    click.echo(f"[*] Connecting to {server}:{port} ({'LDAPS' if use_ssl else 'LDAP'})...")
    click.echo("[!] Live AD audit requires ldap3. Use 'demo' mode for testing.")
    click.echo("[!] Live audit is not yet implemented in this version.")
    click.echo("[!] Use 'ad-auditor demo' to generate a report with synthetic data.")
    sys.exit(1)


@main.command()
@click.option("--server", required=True, help="Domain controller hostname or IP")
@click.option("--domain", default="corp.test", help="Domain name")
@click.option("--username", "-u", default="auditor", help="Audit account")
@click.option("-o", "--output", default="quick_report.html", help="Output report path")
def quick(server: str, domain: str, username: str, output: str) -> None:
    """Quick check - critical findings only (uses demo data)."""
    click.echo(f"[*] AD Security Auditor v{__version__} - Quick Check")
    click.echo(f"[*] Target: {server} ({domain})")
    click.echo("[*] Running critical-only checks with demo data...")

    result = run_demo_audit()
    critical_findings = [f for f in result.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    result.findings = critical_findings

    click.echo(f"\n[!] Found {len(critical_findings)} critical/high findings:")
    for f in critical_findings:
        color = SEVERITY_CLI.get(f.severity, "white")
        click.secho(f"  [{f.severity.value.upper()}] {f.title}", fg=color)

    html = generate_html_report(result)
    Path(output).write_text(html, encoding="utf-8")
    click.echo(f"\n[+] Report saved: {output}")


def _print_summary(result, score, grade):
    click.echo(f"Security Grade: {grade} (Risk Score: {score}/10.0)")
    click.echo()
    click.echo("Finding Summary:")
    click.secho(f"  Critical:  {result.critical_count}", fg="red" if result.critical_count else None)
    click.secho(f"  High:      {result.high_count}", fg="yellow" if result.high_count else None)
    click.echo(f"  Medium:    {result.medium_count}")
    click.echo(f"  Low:       {result.low_count}")
    click.echo(f"  Info:      {result.info_count}")
    click.echo(f"  Total:     {result.total_findings}")

    click.echo()
    click.echo("Top findings:")
    for f in result.findings[:5]:
        color = SEVERITY_CLI.get(f.severity, "white")
        click.secho(f"  [{f.severity.value.upper()}] {f.title}", fg=color)
        if f.mitre_id:
            click.echo(f"    MITRE: {f.mitre_id} - {f.mitre_technique}")


if __name__ == "__main__":
    main()
