"""MikroTik RouterOS REST API connector (/rest/ip/arp + /rest/ip/dhcp-server/lease)."""

from __future__ import annotations

from typing import Any

from aegis.config import RouterConfig
from aegis.enrichment.mac import InvalidMac, is_ignorable, normalize_mac
from aegis.integrations.base import RouterEntry, RouterSyncError, get_json_basic


class MikroTikSource:
    """Pulls ARP table and DHCP server leases from MikroTik RouterOS v7 REST API."""

    def __init__(self, cfg: RouterConfig) -> None:
        if not cfg.username or cfg.password is None:
            raise RouterSyncError(f"router {cfg.name!r}: missing username/password")
        self.cfg = cfg

    def _get(self, path: str) -> Any:
        assert self.cfg.username is not None and self.cfg.password is not None
        return get_json_basic(
            f"{self.cfg.url}{path}",
            self.cfg.username,
            self.cfg.password,
            verify_ssl=self.cfg.verify_ssl,
            timeout=self.cfg.timeout,
        )

    def fetch(self) -> list[RouterEntry]:
        arp_rows = self._get("/rest/ip/arp")
        if not isinstance(arp_rows, list):
            raise RouterSyncError(f"router {self.cfg.name!r}: unexpected /rest/ip/arp payload")

        lease_hostnames: dict[str, str] = {}
        try:
            leases = self._get("/rest/ip/dhcp-server/lease")
            if isinstance(leases, list):
                for row in leases:
                    if not isinstance(row, dict):
                        continue
                    raw_mac = str(row.get("mac-address") or "")
                    hname = str(row.get("host-name") or "").strip()
                    if raw_mac and hname:
                        try:
                            lease_hostnames[normalize_mac(raw_mac)] = hname
                        except InvalidMac:
                            pass
        except RouterSyncError:
            pass

        entries: list[RouterEntry] = []
        for row in arp_rows:
            if not isinstance(row, dict):
                continue
            ip = str(row.get("address") or "").strip()
            raw_mac = str(row.get("mac-address") or "").strip()
            if not ip or not raw_mac:
                continue
            try:
                mac = normalize_mac(raw_mac)
            except InvalidMac:
                continue
            if is_ignorable(mac):
                continue
            intf = str(row.get("interface") or "").strip() or None
            entries.append(
                RouterEntry(
                    ip=ip,
                    mac=mac,
                    hostname=lease_hostnames.get(mac),
                    interface=intf,
                    source=f"mikrotik:{self.cfg.name}",
                )
            )
        return entries
