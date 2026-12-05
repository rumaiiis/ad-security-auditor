# Architecture

## Project structure

```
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

## Module responsibilities

### auditor.py

Orchestrates the audit:

1. Establishes LDAP connection (or loads demo data)
2. Queries AD for users, computers, groups, trusts, GPOs, certificates, DNS zones
3. Runs each check module against the collected data
4. Aggregates findings and calculates risk score
5. Generates the HTML report

### connection.py

Handles LDAP(S) connections with:

- Simple bind authentication
- LDAPS (port 636) support
- Connection pooling for large environments
- Automatic base DN detection from domain name

### checks/

Each module implements checks that return findings with:

- `severity` -- Critical, High, Medium, Low, Info
- `title` -- Short finding description
- `description` -- Detailed explanation
- `affected_objects` -- List of affected AD objects with DNs
- `remediation` -- Step-by-step fix guidance
- `cis_reference` -- CIS AD Benchmark control ID
- `attack_technique` -- MITRE ATT&CK technique ID

**Key checks by category:**

- **kerberos.py** -- Queries for SPNs on user accounts (Kerberoastable), accounts without pre-auth (AS-REP), DES-only encryption
- **delegation.py** -- Finds TRUSTED_FOR_DELEGATION flag (unconstrained), msDS-AllowedToDelegateTo (constrained), msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD)
- **acl.py** -- Parses ntSecurityDescriptor for GenericAll, WriteDACL, WriteOwner on domain head, AdminSDHolder, and key containers
- **certificates.py** -- Checks AD CS templates for ESC1 (enrollee-specified SAN), ESC2 (Any Purpose EKU), ESC4 (low-privilege template modification)

### scoring.py

Calculates domain risk score based on finding severities:

- Each Critical finding adds 2.0 points
- Each High adds 1.0
- Each Medium adds 0.3
- Each Low adds 0.1
- Capped at 10.0

Letter grade mapped from score.

### demo.py

Generates a realistic synthetic AD environment with intentional misconfigurations. Used for demos and testing without needing access to a real domain controller.

## Data flow

```
LDAP Connection / Demo Data
       |
       v
  auditor.py  <-- checks/*.py (security checks)
       |
       v
  scoring.py  <-- frameworks.py (CIS/ATT&CK mappings)
       |
       v
  reporter.py  -->  HTML Report
```
