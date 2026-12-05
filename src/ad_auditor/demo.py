"""Demo mode with synthetic AD data showing common misconfigurations."""

from __future__ import annotations

from datetime import datetime, timezone, timedelta

from ad_auditor.checks.acl import ACLEntry
from ad_auditor.checks.dns import DNSZone
from ad_auditor.models import (
    ADComputer,
    ADGroup,
    ADTrust,
    ADUser,
    CertTemplate,
    GPOInfo,
)


def generate_demo_users() -> list[ADUser]:
    now = datetime.now(timezone.utc)
    users = []

    users.append(ADUser(
        dn="CN=svc_sql,OU=Service Accounts,DC=corp,DC=test",
        name="svc_sql",
        object_class="user",
        attributes={"sAMAccountName": "svc_sql"},
        enabled=True,
        spn_set=True,
        spns=["MSSQLSvc/sql01.corp.test:1433", "MSSQLSvc/sql01.corp.test"],
        password_last_set=now - timedelta(days=400),
        password_never_expires=True,
        admin_count=0,
    ))

    users.append(ADUser(
        dn="CN=svc_web,OU=Service Accounts,DC=corp,DC=test",
        name="svc_web",
        object_class="user",
        attributes={"sAMAccountName": "svc_web"},
        enabled=True,
        spn_set=True,
        spns=["HTTP/web01.corp.test", "HTTP/web02.corp.test"],
        password_last_set=now - timedelta(days=300),
        password_never_expires=True,
    ))

    users.append(ADUser(
        dn="CN=svc_backup,OU=Service Accounts,DC=corp,DC=test",
        name="svc_backup",
        object_class="user",
        attributes={"sAMAccountName": "svc_backup"},
        enabled=True,
        spn_set=True,
        spns=["CIFS/backup01.corp.test"],
        admin_count=1,
        password_last_set=now - timedelta(days=600),
        password_never_expires=True,
    ))

    users.append(ADUser(
        dn="CN=legacy_app,OU=Service Accounts,DC=corp,DC=test",
        name="legacy_app",
        object_class="user",
        attributes={"sAMAccountName": "legacy_app"},
        enabled=True,
        no_preauth=True,
        password_last_set=now - timedelta(days=500),
    ))

    users.append(ADUser(
        dn="CN=test_user1,OU=Service Accounts,DC=corp,DC=test",
        name="test_user1",
        object_class="user",
        attributes={"sAMAccountName": "test_user1"},
        enabled=True,
        no_preauth=True,
    ))

    users.append(ADUser(
        dn="CN=old_svc,OU=Service Accounts,DC=corp,DC=test",
        name="old_svc",
        object_class="user",
        attributes={"sAMAccountName": "old_svc"},
        enabled=True,
        user_account_control=0x200000,
        password_last_set=now - timedelta(days=900),
    ))

    for i in range(5):
        users.append(ADUser(
            dn=f"CN=shadow_admin{i},OU=IT,DC=corp,DC=test",
            name=f"shadow_admin{i}",
            object_class="user",
            attributes={"sAMAccountName": f"shadow_admin{i}"},
            enabled=True,
            admin_count=1,
        ))

    for i in range(15):
        last_logon = now - timedelta(days=100 + i * 30)
        users.append(ADUser(
            dn=f"CN=stale_user{i},OU=Users,DC=corp,DC=test",
            name=f"stale_user{i}",
            object_class="user",
            attributes={"sAMAccountName": f"stale_user{i}"},
            enabled=True,
            last_logon=last_logon,
            password_last_set=last_logon - timedelta(days=60),
        ))

    users.append(ADUser(
        dn="CN=Guest,CN=Users,DC=corp,DC=test",
        name="Guest",
        object_class="user",
        attributes={"sAMAccountName": "Guest"},
        enabled=True,
    ))

    for i in range(5):
        users.append(ADUser(
            dn=f"CN=admin{i},OU=Admins,DC=corp,DC=test",
            name=f"admin{i}",
            object_class="user",
            attributes={"sAMAccountName": f"admin{i}"},
            enabled=True,
            admin_count=1,
            password_never_expires=True,
        ))

    for i in range(3):
        users.append(ADUser(
            dn=f"CN=disabled_user{i},OU=Disabled,DC=corp,DC=test",
            name=f"disabled_user{i}",
            object_class="user",
            attributes={"sAMAccountName": f"disabled_user{i}"},
            enabled=False,
        ))

    return users


def generate_demo_computers() -> list[ADComputer]:
    now = datetime.now(timezone.utc)
    computers = []

    computers.append(ADComputer(
        dn="CN=FILE01,OU=Servers,DC=corp,DC=test",
        name="FILE01$",
        object_class="computer",
        attributes={"sAMAccountName": "FILE01$"},
        enabled=True,
        unconstrained_delegation=True,
        os="Windows Server 2019",
        last_logon=now - timedelta(days=1),
    ))

    computers.append(ADComputer(
        dn="CN=PRINT01,OU=Servers,DC=corp,DC=test",
        name="PRINT01$",
        object_class="computer",
        attributes={"sAMAccountName": "PRINT01$"},
        enabled=True,
        unconstrained_delegation=True,
        os="Windows Server 2016",
        last_logon=now - timedelta(days=5),
    ))

    computers.append(ADComputer(
        dn="CN=WEB01,OU=Servers,DC=corp,DC=test",
        name="WEB01$",
        object_class="computer",
        attributes={"sAMAccountName": "WEB01$"},
        enabled=True,
        constrained_delegation=True,
        delegation_targets=["LDAP/dc01.corp.test", "CIFS/fs01.corp.test"],
        os="Windows Server 2022",
        last_logon=now - timedelta(days=1),
    ))

    computers.append(ADComputer(
        dn="CN=APP01,OU=Servers,DC=corp,DC=test",
        name="APP01$",
        object_class="computer",
        attributes={"sAMAccountName": "APP01$"},
        enabled=True,
        constrained_delegation=True,
        delegation_targets=["HTTP/api01.corp.test"],
        os="Windows Server 2022",
        last_logon=now - timedelta(days=2),
    ))

    for i in range(5):
        computers.append(ADComputer(
            dn=f"CN=OLD-PC{i},OU=Workstations,DC=corp,DC=test",
            name=f"OLD-PC{i}$",
            object_class="computer",
            attributes={"sAMAccountName": f"OLD-PC{i}$"},
            enabled=True,
            os="Windows 10",
            last_logon=now - timedelta(days=120 + i * 30),
        ))

    return computers


def generate_demo_groups() -> list[ADGroup]:
    groups = []

    groups.append(ADGroup(
        dn="CN=Domain Admins,CN=Users,DC=corp,DC=test",
        name="Domain Admins",
        object_class="group",
        attributes={"sAMAccountName": "Domain Admins"},
        members=["admin0", "admin1", "admin2", "admin3", "admin4",
                 "svc_backup", "IT-Team", "legacy_admin"],
    ))

    groups.append(ADGroup(
        dn="CN=Enterprise Admins,CN=Users,DC=corp,DC=test",
        name="Enterprise Admins",
        object_class="group",
        attributes={"sAMAccountName": "Enterprise Admins"},
        members=["admin0", "admin1"],
    ))

    groups.append(ADGroup(
        dn="CN=Schema Admins,CN=Users,DC=corp,DC=test",
        name="Schema Admins",
        object_class="group",
        attributes={"sAMAccountName": "Schema Admins"},
        members=["admin0"],
    ))

    groups.append(ADGroup(
        dn="CN=Administrators,CN=Builtin,DC=corp,DC=test",
        name="Administrators",
        object_class="group",
        attributes={"sAMAccountName": "Administrators"},
        members=["admin0", "admin1", "admin2", "Domain Admins"],
    ))

    groups.append(ADGroup(
        dn="CN=IT-Team,OU=Groups,DC=corp,DC=test",
        name="IT-Team",
        object_class="group",
        attributes={"sAMAccountName": "IT-Team"},
        members=["user1", "user2", "user3"],
    ))

    groups.append(ADGroup(
        dn="CN=DnsAdmins,CN=Users,DC=corp,DC=test",
        name="DnsAdmins",
        object_class="group",
        attributes={"sAMAccountName": "DnsAdmins"},
        members=["admin0", "svc_dns", "help_desk1", "help_desk2",
                 "help_desk3", "help_desk4", "help_desk5", "contractor1"],
    ))

    groups.append(ADGroup(
        dn="CN=Backup Operators,CN=Builtin,DC=corp,DC=test",
        name="Backup Operators",
        object_class="group",
        attributes={"sAMAccountName": "Backup Operators"},
        members=["svc_backup", "disabled_user0", "disabled_user1"],
    ))

    for i in range(12):
        groups.append(ADGroup(
            dn=f"CN=Empty-Group-{i},OU=Groups,DC=corp,DC=test",
            name=f"Empty-Group-{i}",
            object_class="group",
            attributes={"sAMAccountName": f"Empty-Group-{i}"},
            members=[],
        ))

    return groups


def generate_demo_trusts() -> list[ADTrust]:
    return [
        ADTrust(
            dn="CN=partner.test,CN=System,DC=corp,DC=test",
            name="partner.test",
            object_class="trustedDomain",
            attributes={},
            trust_partner="partner.test",
            trust_direction="Bidirectional",
            trust_type="External",
            sid_filtering=False,
            selective_auth=False,
        ),
        ADTrust(
            dn="CN=subsidiary.test,CN=System,DC=corp,DC=test",
            name="subsidiary.test",
            object_class="trustedDomain",
            attributes={},
            trust_partner="subsidiary.test",
            trust_direction="Inbound",
            trust_type="Forest",
            sid_filtering=True,
            selective_auth=False,
        ),
    ]


def generate_demo_gpos() -> list[GPOInfo]:
    return [
        GPOInfo(
            name="{6AC1786C-016F-11D2-945F-00C04fB984F9}",
            display_name="Default Domain Policy",
            dn="CN={6AC1786C-016F-11D2-945F-00C04fB984F9},CN=Policies,CN=System,DC=corp,DC=test",
            settings={
                "laps_deployed": False,
                "wdigest_enabled": True,
            },
        ),
        GPOInfo(
            name="{31B2F340-016D-11D2-945F-00C04FB984F9}",
            display_name="Default Domain Controllers Policy",
            dn="CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=test",
            settings={},
        ),
        GPOInfo(
            name="{CUSTOM-GPO-001}",
            display_name="IT Workstation Policy",
            dn="CN={CUSTOM-GPO-001},CN=Policies,CN=System,DC=corp,DC=test",
            settings={
                "writable_by_non_admins": True,
                "anonymous_access": True,
            },
        ),
    ]


def generate_demo_cert_templates() -> list[CertTemplate]:
    return [
        CertTemplate(
            name="WebServer-Vuln",
            dn="CN=WebServer-Vuln,CN=Certificate Templates,CN=Public Key Services,DC=corp,DC=test",
            allows_requestor_supplies_subject=True,
            allows_any_purpose=False,
            enrollment_permissions=["Authenticated Users", "Domain Computers"],
            requires_manager_approval=False,
            schema_version=2,
        ),
        CertTemplate(
            name="SubCA-Template",
            dn="CN=SubCA-Template,CN=Certificate Templates,CN=Public Key Services,DC=corp,DC=test",
            allows_requestor_supplies_subject=False,
            allows_any_purpose=True,
            enrollment_permissions=["Authenticated Users"],
            requires_manager_approval=False,
            schema_version=2,
        ),
        CertTemplate(
            name="LegacyUser",
            dn="CN=LegacyUser,CN=Certificate Templates,CN=Public Key Services,DC=corp,DC=test",
            allows_requestor_supplies_subject=False,
            allows_any_purpose=False,
            enrollment_permissions=["Domain Users"],
            requires_manager_approval=False,
            schema_version=1,
        ),
    ]


def generate_demo_acls() -> list[ACLEntry]:
    return [
        ACLEntry(
            target_dn="CN=Domain Admins,CN=Users,DC=corp,DC=test",
            target_name="Domain Admins",
            principal="helpdesk_svc",
            right="GenericAll",
        ),
        ACLEntry(
            target_dn="CN=admin0,OU=Admins,DC=corp,DC=test",
            target_name="admin0",
            principal="svc_web",
            right="WriteDACL",
        ),
        ACLEntry(
            target_dn="CN=admin1,OU=Admins,DC=corp,DC=test",
            target_name="admin1",
            principal="contractor_group",
            right="WriteOwner",
        ),
        ACLEntry(
            target_dn="CN=Users,DC=corp,DC=test",
            target_name="Users Container",
            principal="svc_sql",
            right="GenericWrite",
        ),
        ACLEntry(
            target_dn="DC=corp,DC=test",
            target_name="corp.test",
            principal="exchange_svc",
            right="Replicating Directory Changes",
        ),
        ACLEntry(
            target_dn="DC=corp,DC=test",
            target_name="corp.test",
            principal="exchange_svc",
            right="Replicating Directory Changes All",
        ),
        ACLEntry(
            target_dn="CN=GPO,CN=System,DC=corp,DC=test",
            target_name="GPO Container",
            principal="Domain Admins",
            right="GenericAll",
            inherited=True,
        ),
    ]


def generate_demo_dns_zones() -> list[DNSZone]:
    return [
        DNSZone(
            name="corp.test",
            zone_type="Primary",
            dynamic_update="Nonsecure",
            zone_transfer="ToAnyServer",
            aging_enabled=False,
            wildcard_records=["*.corp.test"],
        ),
        DNSZone(
            name="10.in-addr.arpa",
            zone_type="Primary",
            dynamic_update="Secure",
            zone_transfer="None",
            aging_enabled=False,
        ),
    ]


def generate_demo_password_policy() -> dict:
    return {
        "min_length": 8,
        "complexity_enabled": True,
        "max_age_days": 0,
        "history_count": 12,
        "lockout_threshold": 0,
        "reversible_encryption": False,
    }
