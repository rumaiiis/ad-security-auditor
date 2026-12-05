"""DNS zone security checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from ad_auditor.frameworks import get_mitre_mapping
from ad_auditor.models import CheckCategory, Finding, Severity


@dataclass
class DNSZone:
    name: str
    zone_type: str = "Primary"
    dynamic_update: str = "Secure"
    zone_transfer: str = "None"
    aging_enabled: bool = False
    stale_records: int = 0
    wildcard_records: List[str] = field(default_factory=list)


def check_zone_transfers(zones: List[DNSZone]) -> List[Finding]:
    findings: List[Finding] = []
    unrestricted = [z for z in zones if z.zone_transfer not in ("None", "OnlyToServers")]

    if unrestricted:
        findings.append(Finding(
            category=CheckCategory.DNS,
            severity=Severity.MEDIUM,
            title=f"Unrestricted DNS zone transfers ({len(unrestricted)})",
            description=(
                f"{len(unrestricted)} DNS zone(s) allow zone transfers to any server. "
                f"This exposes the full DNS zone contents, revealing internal hostnames, "
                f"IP addresses, and service locations."
            ),
            remediation="Restrict zone transfers to specific DNS servers or disable entirely.",
            affected_objects=[z.name for z in unrestricted],
        ))

    return findings


def check_dynamic_updates(zones: List[DNSZone]) -> List[Finding]:
    findings: List[Finding] = []
    mitre = get_mitre_mapping("dns_poisoning")
    insecure = [z for z in zones if z.dynamic_update == "Nonsecure"]

    if insecure:
        findings.append(Finding(
            category=CheckCategory.DNS,
            severity=Severity.HIGH,
            title=f"Non-secure dynamic DNS updates allowed ({len(insecure)})",
            description=(
                f"{len(insecure)} DNS zone(s) accept non-secure dynamic updates. "
                f"Any client can register or modify DNS records, enabling DNS poisoning "
                f"and man-in-the-middle attacks."
            ),
            remediation="Set dynamic updates to 'Secure only' (AD-integrated zones).",
            affected_objects=[z.name for z in insecure],
            mitre_id=mitre.get("id"),
            mitre_technique=mitre.get("technique"),
        ))

    return findings


def check_wildcard_records(zones: List[DNSZone]) -> List[Finding]:
    findings: List[Finding] = []

    zones_with_wildcards = [z for z in zones if z.wildcard_records]
    if zones_with_wildcards:
        findings.append(Finding(
            category=CheckCategory.DNS,
            severity=Severity.MEDIUM,
            title=f"Wildcard DNS records found ({sum(len(z.wildcard_records) for z in zones_with_wildcards)})",
            description=(
                "Wildcard DNS records (*.zone) exist in AD-integrated DNS zones. "
                "These can be abused for name resolution attacks, intercepting traffic "
                "for non-existent hostnames."
            ),
            remediation="Remove wildcard records unless specifically required.",
            affected_objects=[
                f"{z.name}: {', '.join(z.wildcard_records)}"
                for z in zones_with_wildcards
            ],
        ))

    return findings


def check_stale_records(zones: List[DNSZone]) -> List[Finding]:
    findings: List[Finding] = []
    no_aging = [z for z in zones if not z.aging_enabled]

    if no_aging:
        findings.append(Finding(
            category=CheckCategory.DNS,
            severity=Severity.LOW,
            title=f"DNS aging/scavenging not enabled ({len(no_aging)} zones)",
            description=(
                f"{len(no_aging)} zone(s) do not have aging/scavenging enabled. "
                f"Stale DNS records accumulate over time and may point to decommissioned "
                f"systems, creating confusion and potential security issues."
            ),
            remediation="Enable aging and scavenging on AD-integrated DNS zones.",
            affected_objects=[z.name for z in no_aging],
        ))

    return findings


def run_all(zones: List[DNSZone]) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(check_zone_transfers(zones))
    findings.extend(check_dynamic_updates(zones))
    findings.extend(check_wildcard_records(zones))
    findings.extend(check_stale_records(zones))
    return findings
