# AD Security Auditor

[![CI](https://github.com/rumaiiis/ad-security-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/ad-security-auditor/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![Docker](https://img.shields.io/badge/docker-ready-blue?style=flat-square)](https://hub.docker.com/r/rumaiiis/ad-security-auditor)
[![Docs](https://img.shields.io/badge/docs-mkdocs-blue?style=flat-square)](https://rumaiiis.github.io/ad-security-auditor)
[![CodeQL](https://github.com/rumaiiis/ad-security-auditor/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/ad-security-auditor/actions/workflows/codeql.yml)

Python-based Active Directory security auditor. Connects via LDAP(S), runs 50+ security checks across 10 categories, and generates scored HTML reports with CIS Benchmark and MITRE ATT&CK mapping.

<p align="center">
  <img src="assets/demo.svg" alt="Demo" width="800" />
</p>

## Why this exists

Active Directory is the backbone of enterprise identity infrastructure, and misconfigurations are one of the most common paths to domain compromise. This tool automates the security checks that AD administrators and pentesters perform manually -- Kerberoastable accounts, unconstrained delegation, dangerous ACLs, AD CS template abuse, and more -- and produces an actionable report with remediation guidance.

## Key features

- **50+ security checks** across 10 categories (Kerberos, delegation, passwords, privileges, stale objects, ACLs, trusts, GPOs, certificates, DNS)
- **CIS Benchmark mapping** -- findings reference specific CIS AD Benchmark controls
- **MITRE ATT&CK mapping** -- each finding maps to relevant ATT&CK techniques (T1558, T1550, T1649, etc.)
- **Risk scoring** -- domain-level risk score (0-10) with letter grade (A-F)
- **HTML reports** -- severity distribution charts, category breakdown, per-finding remediation, affected object lists
- **Demo mode** -- realistic synthetic AD environment with common misconfigs (no real AD needed)
- **Docker support** -- containerized deployment

## Check categories

| Category | Checks | Key findings |
|----------|--------|-------------|
| Kerberos | 5 | Kerberoastable accounts, AS-REP roasting, DES encryption, admin SPNs |
| Delegation | 5 | Unconstrained delegation, constrained to sensitive services, RBCD misconfigs |
| Passwords | 8 | Weak policy, no lockout, reversible encryption, never-expire, stale passwords |
| Privileges | 6 | Large admin groups, nested groups, shadow admins, guest account |
| Stale Objects | 5 | Inactive users, stale computers, empty groups, disabled in groups |
| ACLs | 4 | GenericAll, WriteDACL, WriteOwner, DCSync rights on non-admins |
| Trusts | 3 | SID filtering disabled, no selective auth, bidirectional trusts |
| GPOs | 5 | Non-admin writable GPOs, LM hash storage, WDigest, LAPS not deployed |
| Certificates | 4 | ESC1 (SAN abuse), ESC2 (any purpose), ESC4 (weak template ACLs) |
| DNS | 4 | Unrestricted zone transfers, non-secure dynamic updates, wildcards, no aging |

## Quick start

### Install

```bash
git clone https://github.com/rumaiiis/ad-security-auditor.git
cd ad-security-auditor
pip install -e .
```

### Demo mode (no real AD needed)

```bash
# Full audit with synthetic AD data
ad-auditor demo -o report.html

# Quick check - critical/high findings only
ad-auditor quick --server dc01.corp.test -o quick_report.html
```

### Audit a real AD environment

```bash
# Full audit via LDAPS
ad-auditor audit --server dc01.corp.test --domain corp.test --username auditor -o report.html

# Specific check categories
ad-auditor audit --server dc01.corp.test --domain corp.test \
  --username auditor --checks kerberos,delegation,privileges -o report.html
```

### Sample output

```
$ ad-auditor demo -o report.html

[*] AD Security Auditor v1.0.0
[*] Running demo audit with synthetic AD data...
[*] Domain: corp.test
[*] Scanned: 34 users, 11 computers, 19 groups

Security Grade: D (Risk Score: 7.2/10.0)

Finding Summary:
  Critical:  5
  High:      12
  Medium:    10
  Low:       6
  Info:      1
  Total:     34

Top findings:
  [CRITICAL] Unconstrained delegation enabled (2 computers)
    MITRE: T1550.003 - Pass the Ticket (via delegation)
  [CRITICAL] ESC1 - Vulnerable certificate templates (1)
    MITRE: T1649 - Steal or Forge Authentication Certificates
  [CRITICAL] Admin accounts with SPNs (1)
    MITRE: T1558.003 - Kerberoasting
  [CRITICAL] DCSync-capable non-admin accounts (1)
    MITRE: T1003.006 - DCSync
  [CRITICAL] Non-standard GenericAll permissions (1 ACEs)

[+] HTML report saved: report.html
```

## Architecture

```
ad-security-auditor/
  src/ad_auditor/
    cli.py              CLI entry point (click)
    auditor.py          Main audit orchestrator
    connection.py       LDAP(S) connection handler
    scoring.py          Domain risk scoring (0-10 scale + letter grade)
    reporter.py         HTML report generator with inline SVG charts
    models.py           AD object data models (users, computers, groups, trusts)
    frameworks.py       CIS Benchmark + MITRE ATT&CK mapping tables
    demo.py             Synthetic AD data generator
    checks/
      kerberos.py       Kerberoastable, AS-REP roasting, encryption types
      delegation.py     Unconstrained, constrained, RBCD
      passwords.py      Policy, never-expire, stale passwords
      privileges.py     Admin groups, shadow admins, guest account
      stale.py          Inactive users, stale computers, empty groups
      acl.py            Dangerous ACLs, DCSync rights
      trusts.py         SID filtering, selective auth, trust direction
      gpo.py            GPO permissions, security settings, LAPS
      certificates.py   AD CS ESC1/ESC2/ESC4 template checks
      dns.py            Zone transfers, dynamic updates, wildcards
```

## Docker

```bash
docker build -t ad-security-auditor .
docker run --rm -v $(pwd)/output:/app/output ad-security-auditor
```

## Tests

```bash
# Run full test suite (45+ tests)
make test

# Run with coverage
make coverage

# Lint
make lint
```

## Related projects

- [attack-path-mapper](https://github.com/rumaiiis/attack-path-mapper) -- Identity attack path analysis
- [entra-posture-audit](https://github.com/rumaiiis/entra-posture-audit) -- Entra ID security audit
- [attack-simulation-framework](https://github.com/rumaiiis/attack-simulation-framework) -- Purple team technique execution

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
