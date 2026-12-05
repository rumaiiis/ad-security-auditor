"""CIS Benchmark and MITRE ATT&CK framework mappings."""

from __future__ import annotations

from typing import Dict

CIS_REFERENCES: Dict[str, str] = {
    "kerberos_weak_encryption": "CIS 2.3.6.1 - Configure Kerberos encryption types",
    "kerberoastable_accounts": "CIS 2.3.11.4 - Service account SPN hardening",
    "asrep_roastable": "CIS 2.3.11.5 - Require Kerberos preauthentication",
    "password_policy_weak": "CIS 1.1.1 - Enforce password history",
    "password_min_length": "CIS 1.1.2 - Minimum password length",
    "password_complexity": "CIS 1.1.5 - Password complexity requirements",
    "password_never_expires": "CIS 1.1.6 - Maximum password age",
    "account_lockout": "CIS 1.2.1 - Account lockout duration",
    "admin_group_large": "CIS 2.3.1.1 - Restrict administrator group membership",
    "stale_accounts": "CIS 2.3.1.4 - Disable inactive accounts",
    "unconstrained_delegation": "CIS 2.3.11.6 - Restrict delegation privileges",
    "constrained_delegation": "CIS 2.3.11.6 - Restrict delegation privileges",
    "dangerous_acls": "CIS 2.3.10.1 - Restrict object permission delegation",
    "sid_filtering": "CIS 2.3.11.7 - Enable SID filtering on trusts",
    "gpo_sysvol_permissions": "CIS 2.3.4.1 - Secure SYSVOL permissions",
    "adcs_esc1": "CIS - Certificate template enrollment restrictions",
    "dns_zone_transfer": "CIS 2.3.9.1 - Restrict DNS zone transfers",
    "laps_not_deployed": "CIS 2.3.1.5 - Deploy LAPS for local admin passwords",
    "reversible_encryption": "CIS 1.1.7 - Store passwords using reversible encryption",
    "guest_account_enabled": "CIS 2.3.1.2 - Disable guest account",
}

MITRE_MAPPINGS: Dict[str, Dict[str, str]] = {
    "kerberoastable_accounts": {
        "id": "T1558.003",
        "technique": "Kerberoasting",
        "tactic": "Credential Access",
    },
    "asrep_roastable": {
        "id": "T1558.004",
        "technique": "AS-REP Roasting",
        "tactic": "Credential Access",
    },
    "unconstrained_delegation": {
        "id": "T1550.003",
        "technique": "Pass the Ticket (via delegation)",
        "tactic": "Credential Access",
    },
    "constrained_delegation": {
        "id": "T1550.003",
        "technique": "Pass the Ticket (via constrained delegation)",
        "tactic": "Lateral Movement",
    },
    "rbcd_misconfigured": {
        "id": "T1550.003",
        "technique": "Resource-Based Constrained Delegation abuse",
        "tactic": "Lateral Movement",
    },
    "dangerous_acls": {
        "id": "T1222.001",
        "technique": "Windows File and Directory Permissions Modification",
        "tactic": "Defense Evasion",
    },
    "shadow_admins": {
        "id": "T1078.002",
        "technique": "Valid Accounts - Domain Accounts",
        "tactic": "Persistence",
    },
    "password_spraying_risk": {
        "id": "T1110.003",
        "technique": "Password Spraying",
        "tactic": "Credential Access",
    },
    "golden_ticket_risk": {
        "id": "T1558.001",
        "technique": "Golden Ticket",
        "tactic": "Credential Access",
    },
    "dcsync_risk": {
        "id": "T1003.006",
        "technique": "DCSync",
        "tactic": "Credential Access",
    },
    "adcs_esc1": {
        "id": "T1649",
        "technique": "Steal or Forge Authentication Certificates",
        "tactic": "Credential Access",
    },
    "adcs_esc2": {
        "id": "T1649",
        "technique": "Certificate template abuse (ESC2)",
        "tactic": "Credential Access",
    },
    "adcs_esc4": {
        "id": "T1649",
        "technique": "Certificate template ACL abuse (ESC4)",
        "tactic": "Credential Access",
    },
    "adcs_esc6": {
        "id": "T1649",
        "technique": "EDITF_ATTRIBUTESUBJECTALTNAME2 abuse (ESC6)",
        "tactic": "Credential Access",
    },
    "adcs_esc8": {
        "id": "T1649",
        "technique": "NTLM relay to AD CS HTTP endpoint (ESC8)",
        "tactic": "Credential Access",
    },
    "sid_history_abuse": {
        "id": "T1134.005",
        "technique": "SID-History Injection",
        "tactic": "Privilege Escalation",
    },
    "gpo_abuse": {
        "id": "T1484.001",
        "technique": "Group Policy Modification",
        "tactic": "Defense Evasion",
    },
    "dns_poisoning": {
        "id": "T1557.001",
        "technique": "LLMNR/NBT-NS Poisoning via ADIDNS",
        "tactic": "Credential Access",
    },
    "stale_computer_takeover": {
        "id": "T1078.002",
        "technique": "Machine account takeover",
        "tactic": "Persistence",
    },
    "laps_missing": {
        "id": "T1078.003",
        "technique": "Local Accounts - shared local admin",
        "tactic": "Lateral Movement",
    },
}


def get_cis_reference(check_id: str) -> str:
    return CIS_REFERENCES.get(check_id, "")


def get_mitre_mapping(check_id: str) -> Dict[str, str]:
    return MITRE_MAPPINGS.get(check_id, {})
