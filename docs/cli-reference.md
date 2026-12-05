# CLI Reference

All commands use the `ad-auditor` entry point.

## Commands

### `audit`

Run a full security audit against a real Active Directory domain.

```bash
ad-auditor audit [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--server` | Domain controller hostname or IP | Required |
| `--domain` | AD domain name (e.g., `corp.test`) | Required |
| `--username` | LDAP bind username | Required |
| `--password` | LDAP bind password (prompted if omitted) | Prompted |
| `--ldaps` | Use LDAPS (port 636) | False |
| `--checks` | Comma-separated check categories | All |
| `-o`, `--output` | Output HTML report path | `report.html` |

**Available check categories:** `kerberos`, `delegation`, `passwords`, `privileges`, `stale`, `acl`, `trusts`, `gpo`, `certificates`, `dns`

**Examples:**

```bash
# Full audit
ad-auditor audit --server dc01.corp.test --domain corp.test --username auditor -o report.html

# Specific checks
ad-auditor audit --server dc01.corp.test --domain corp.test --username auditor \
  --checks kerberos,delegation,acl -o report.html

# LDAPS
ad-auditor audit --server dc01.corp.test --domain corp.test --username auditor \
  --ldaps -o report.html
```

### `demo`

Run a demo audit with synthetic AD data. No real AD connection needed.

```bash
ad-auditor demo [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-o`, `--output` | Output HTML report path | `report.html` |

### `quick`

Run only critical and high-severity checks for a rapid assessment.

```bash
ad-auditor quick [OPTIONS]
```

Same flags as `audit`.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Audit completed |
| 1 | Error (connection failed, auth failed, etc.) |
