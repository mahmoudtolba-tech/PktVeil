"""Consistent pseudonyms under a per-analysis random key (HMAC-SHA256).

Stable within one session, unlinkable across sessions. At least 8 hex
characters (security T046 (2)); on the rare collision the newcomer gets 16.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
from dataclasses import dataclass, field

HEX = 8


def ip_scope(ip: str) -> tuple[str, str]:
    """(family, scope) for an address: v4|v6 and private|public|multicast|broadcast|other."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ("other", "other")
    fam = "v4" if a.version == 4 else "v6"
    if fam == "v4" and str(a) == "255.255.255.255":
        return (fam, "broadcast")
    if a.is_multicast:
        return (fam, "multicast")
    if a.is_unspecified:
        return (fam, "unspecified")
    if a.is_private or a.is_loopback or a.is_link_local:
        return (fam, "private")
    if a.is_global:
        return (fam, "public")
    return (fam, "other")


def mac_vendor(mac: str) -> str:
    """OUI vendor short name, 'local' for locally administered, 'group' for multicast."""
    try:
        first = int(mac.split(":")[0], 16)
    except (ValueError, IndexError):
        return "unknown"
    if mac.lower() == "ff:ff:ff:ff:ff:ff":
        return "broadcast"
    if first & 0x01:
        return "group"
    if first & 0x02:
        return "local"
    try:
        from scapy.config import conf

        v = conf.manufdb._get_short_manuf(mac)
    except Exception:  # noqa: BLE001 - vendor names are a nicety, never fatal
        return "unknown"
    return "unknown" if not v or v.lower() == mac.lower() or ":" in v else str(v)


@dataclass
class Pseudonymizer:
    key: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    _fwd: dict = field(default_factory=dict)
    _rev: dict = field(default_factory=dict)

    def _make(self, kind: str, value: str) -> str:
        k = (kind, value)
        if k in self._fwd:
            return self._fwd[k]
        digest = hmac.new(self.key, f"{kind}\0{value}".encode(), hashlib.sha256).hexdigest()
        pid = f"{kind}-{digest[:HEX]}"
        if pid in self._rev:
            pid = f"{kind}-{digest[:HEX * 2]}"
        self._fwd[k] = pid
        self._rev[pid] = (kind, value)
        return pid

    def host(self, ip: str) -> str:
        return self._make("host", ip)

    def mac(self, mac: str) -> str:
        return self._make("mac", mac.lower())

    def name(self, name: str) -> str:
        return self._make("name", name.lower().rstrip("."))

    def reveal(self, pid: str):
        """Real value for a pseudonym, or None. Human-only (no MCP tool, ever)."""
        got = self._rev.get(pid)
        return got[1] if got else None


class Identity:
    """Same interface as Pseudonymizer, real values: for the human's local --real report."""

    def host(self, ip: str) -> str:
        return ip

    def mac(self, mac: str) -> str:
        return mac

    def name(self, name: str) -> str:
        return name

    def reveal(self, pid: str):
        return pid
