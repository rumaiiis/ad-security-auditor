# Configuration

## LDAP connection

### Authentication

The auditor uses simple LDAP bind authentication. The account needs read access to:

- Domain root (users, computers, groups)
- Configuration partition (AD CS templates, sites)
- Schema partition (attribute definitions)

A standard domain user account is typically sufficient for read-only auditing.

### Connection modes

| Mode | Port | Flag | Notes |
|------|------|------|-------|
| LDAP | 389 | (default) | Unencrypted -- use only on trusted networks |
| LDAPS | 636 | `--ldaps` | TLS-encrypted -- recommended |

### Base DN

The base DN is automatically derived from the domain name:

- `corp.test` becomes `DC=corp,DC=test`
- `sub.corp.test` becomes `DC=sub,DC=corp,DC=test`

## Check selection

Run specific check categories with `--checks`:

```bash
ad-auditor audit --server dc01.corp.test --domain corp.test \
  --username auditor --checks kerberos,delegation,privileges
```

### Category details

| Category | What it checks |
|----------|---------------|
| `kerberos` | Kerberoastable SPNs, AS-REP roasting, weak encryption |
| `delegation` | Unconstrained, constrained, resource-based constrained delegation |
| `passwords` | Password policy, fine-grained policies, never-expire, stale |
| `privileges` | Admin group sizes, nested groups, shadow admins, guest status |
| `stale` | Inactive users (90+ days), old computers, empty/disabled groups |
| `acl` | Dangerous permissions on domain head, AdminSDHolder, containers |
| `trusts` | SID filtering, selective auth, trust direction and type |
| `gpo` | GPO edit rights, LM hash, WDigest, LAPS deployment |
| `certificates` | AD CS template ESC1/ESC2/ESC4 abuse vectors |
| `dns` | Zone transfer restrictions, dynamic update security, wildcards |

## Environment variables

| Variable | Description | Default |
|----------|-------------|---------|
| `AD_AUDITOR_PASSWORD` | LDAP bind password | None |
| `AD_AUDITOR_LOG_LEVEL` | Logging verbosity | `INFO` |
| `AD_AUDITOR_TIMEOUT` | LDAP connection timeout (seconds) | 10 |

## Stale object thresholds

Default thresholds for stale object detection:

| Object type | Threshold | Meaning |
|-------------|-----------|---------|
| Inactive users | 90 days | No logon in 90+ days |
| Stale computers | 90 days | No logon in 90+ days |
| Stale passwords | 365 days | Password unchanged for 1+ year |

## Docker

```bash
docker run --rm -it \
  -v $(pwd)/output:/app/output \
  ad-security-auditor audit \
    --server dc01.corp.test \
    --domain corp.test \
    --username auditor \
    -o /app/output/report.html
```

For demo mode:

```bash
docker run --rm -v $(pwd)/output:/app/output ad-security-auditor
```
