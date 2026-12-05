"""LDAP(S) connection handler for Active Directory."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

try:
    from ldap3 import ALL, NTLM, SUBTREE, Connection, Server
    HAS_LDAP3 = True
except ImportError:
    HAS_LDAP3 = False


@dataclass
class ADConnection:
    server: str
    domain: str
    username: str
    password: str = ""
    use_ssl: bool = True
    port: int = 636
    base_dn: Optional[str] = None

    def __post_init__(self) -> None:
        if not self.base_dn:
            parts = self.domain.split(".")
            self.base_dn = ",".join(f"DC={p}" for p in parts)

    def connect(self) -> "Connection":
        if not HAS_LDAP3:
            raise ImportError("ldap3 is required for live AD connections. pip install ldap3")

        server = Server(
            self.server,
            port=self.port,
            use_ssl=self.use_ssl,
            get_info=ALL,
        )
        conn = Connection(
            server,
            user=f"{self.domain}\\{self.username}",
            password=self.password,
            authentication=NTLM,
            auto_bind=True,
        )
        return conn

    def search(self, conn: "Connection", search_filter: str, attributes: list) -> list:
        conn.search(
            search_base=self.base_dn,
            search_filter=search_filter,
            search_scope=SUBTREE,
            attributes=attributes,
        )
        return list(conn.entries)
