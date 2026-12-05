"""Data models for AD objects and audit findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class CheckCategory(Enum):
    KERBEROS = "kerberos"
    DELEGATION = "delegation"
    PASSWORDS = "passwords"
    PRIVILEGES = "privileges"
    STALE = "stale"
    ACL = "acl"
    TRUSTS = "trusts"
    GPO = "gpo"
    CERTIFICATES = "certificates"
    DNS = "dns"


@dataclass
class ADObject:
    dn: str
    name: str
    object_class: str
    attributes: Dict = field(default_factory=dict)

    @property
    def sam_account_name(self) -> str:
        return str(self.attributes.get("sAMAccountName", self.name))


@dataclass
class ADUser(ADObject):
    enabled: bool = True
    last_logon: Optional[datetime] = None
    password_last_set: Optional[datetime] = None
    password_never_expires: bool = False
    admin_count: int = 0
    spn_set: bool = False
    spns: List[str] = field(default_factory=list)
    no_preauth: bool = False
    member_of: List[str] = field(default_factory=list)
    user_account_control: int = 0


@dataclass
class ADComputer(ADObject):
    enabled: bool = True
    os: Optional[str] = None
    os_version: Optional[str] = None
    last_logon: Optional[datetime] = None
    unconstrained_delegation: bool = False
    constrained_delegation: bool = False
    delegation_targets: List[str] = field(default_factory=list)
    rbcd_allowed: List[str] = field(default_factory=list)


@dataclass
class ADGroup(ADObject):
    members: List[str] = field(default_factory=list)
    member_of: List[str] = field(default_factory=list)
    group_type: str = "Global"


@dataclass
class ADTrust(ADObject):
    trust_partner: str = ""
    trust_direction: str = ""
    trust_type: str = ""
    sid_filtering: bool = True
    selective_auth: bool = False


@dataclass
class GPOInfo:
    name: str
    display_name: str
    dn: str
    path: Optional[str] = None
    settings: Dict = field(default_factory=dict)


@dataclass
class CertTemplate:
    name: str
    dn: str
    allows_requestor_supplies_subject: bool = False
    allows_any_purpose: bool = False
    enrollment_permissions: List[str] = field(default_factory=list)
    requires_manager_approval: bool = False
    schema_version: int = 1


@dataclass
class Finding:
    category: CheckCategory
    severity: Severity
    title: str
    description: str
    remediation: str
    affected_objects: List[str] = field(default_factory=list)
    cis_reference: Optional[str] = None
    mitre_id: Optional[str] = None
    mitre_technique: Optional[str] = None
    evidence: Optional[str] = None


@dataclass
class AuditResult:
    domain: str = "corp.test"
    domain_controller: str = "dc01.corp.test"
    scan_time: Optional[datetime] = None
    findings: List[Finding] = field(default_factory=list)
    users_scanned: int = 0
    computers_scanned: int = 0
    groups_scanned: int = 0

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def overall_severity(self) -> Severity:
        if self.critical_count > 0:
            return Severity.CRITICAL
        if self.high_count > 0:
            return Severity.HIGH
        if self.medium_count > 0:
            return Severity.MEDIUM
        if self.low_count > 0:
            return Severity.LOW
        return Severity.INFO

    def findings_by_category(self) -> Dict[CheckCategory, List[Finding]]:
        result: Dict[CheckCategory, List[Finding]] = {}
        for f in self.findings:
            result.setdefault(f.category, []).append(f)
        return result
