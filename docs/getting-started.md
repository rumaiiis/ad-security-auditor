# Getting Started

## Prerequisites

- Python 3.9 or later
- pip package manager
- For real audits: LDAP access to a domain controller (read-only permissions sufficient)

## Installation

```bash
git clone https://github.com/rumaiiis/ad-security-auditor.git
cd ad-security-auditor
pip install -e .
```

## Demo audit (no real AD needed)

Demo mode uses synthetic AD data showing common misconfigurations:

```bash
ad-auditor demo -o report.html
```

The demo environment includes:

- 3 Kerberoastable service accounts
- 2 computers with unconstrained delegation
- 15 stale accounts (90+ days inactive)
- 5 shadow admin accounts
- Password policy gaps
- Dangerous ACLs on key objects
- ESC1-vulnerable certificate template

## Auditing a real AD environment

### Full audit

```bash
ad-auditor audit \
  --server dc01.corp.test \
  --domain corp.test \
  --username auditor \
  -o report.html
```

You will be prompted for the password. The tool connects via LDAP and runs all 50+ checks.

### LDAPS (encrypted)

```bash
ad-auditor audit \
  --server dc01.corp.test \
  --domain corp.test \
  --username auditor \
  --ldaps \
  -o report.html
```

### Specific check categories

```bash
ad-auditor audit \
  --server dc01.corp.test \
  --domain corp.test \
  --username auditor \
  --checks kerberos,delegation,privileges \
  -o report.html
```

### Quick check (critical/high only)

```bash
ad-auditor quick \
  --server dc01.corp.test \
  --domain corp.test \
  --username auditor \
  -o quick_report.html
```

## Understanding the report

The HTML report includes:

1. **Domain summary** -- Domain name, functional level, object counts, risk grade
2. **Finding summary** -- Critical/High/Medium/Low/Info counts
3. **Severity distribution** -- Pie chart of findings by severity
4. **Category breakdown** -- Per-category finding tables
5. **Detailed findings** -- Each finding with affected objects, ATT&CK mapping, CIS reference, and remediation steps
6. **Top critical findings** -- Prioritized action items

## Docker

```bash
docker build -t ad-security-auditor .

# Demo
docker run --rm -v $(pwd)/output:/app/output ad-security-auditor

# Real audit
docker run --rm -it -v $(pwd)/output:/app/output ad-security-auditor \
  audit --server dc01.corp.test --domain corp.test --username auditor \
  -o /app/output/report.html
```

## Next steps

- [CLI Reference](cli-reference.md) -- All commands and options
- [Architecture](architecture.md) -- Check modules and data flow
- [Configuration](configuration.md) -- LDAP connection and check customization
