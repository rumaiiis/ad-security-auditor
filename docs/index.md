# AD Security Auditor

Python-based Active Directory security auditor. Connects via LDAP(S), runs 50+ security checks across 10 categories, and generates scored HTML reports with CIS Benchmark and MITRE ATT&CK mapping.

## Overview

Active Directory misconfigurations are one of the most common paths to domain compromise. This tool automates the security checks that AD administrators and pentesters perform manually -- Kerberoastable accounts, unconstrained delegation, dangerous ACLs, AD CS template abuse, and more.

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
| DNS | 4 | Unrestricted zone transfers, non-secure dynamic updates, wildcards |

## Scoring

Domain-level risk score (0-10) with letter grade:

| Grade | Score | Meaning |
|-------|-------|---------|
| A | 0-2 | Strong posture |
| B | 2-4 | Minor issues |
| C | 4-6 | Needs improvement |
| D | 6-8 | Significant risks |
| F | 8-10 | Critical -- immediate action required |

## Framework mapping

- **CIS AD Benchmark** -- Findings reference specific CIS controls
- **MITRE ATT&CK** -- Each finding maps to relevant techniques (T1558, T1550, T1649, etc.)

## Quick links

- [Getting Started](getting-started.md) -- Installation, demo audit, real AD audit
- [CLI Reference](cli-reference.md) -- All commands and flags
- [Architecture](architecture.md) -- Project structure and check modules
- [Configuration](configuration.md) -- Connection setup and check selection
