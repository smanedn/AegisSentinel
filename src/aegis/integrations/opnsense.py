"""OPNsense REST API connector (ARP table + DHCPv4 leases)."""

from __future__ import annotations

from typing import Any

from aegis.config import RouterConfig
from aegis.enrichment.mac import InvalidMac, is_ignorable, normalize_mac
from aegis.integrations.base import RouterEntry, RouterSyncError, get_json_basic


class OpnsenseSource:
    """Pulls ARP neighbors and DHCPv4 lease hostnames from OPNsense."""

    def __init__(self, cfg: RouterConfig) -> None:
        if not cfg.api_key or not cfg.api_secret:
            raise RouterSyncError(f"router {cfg.name!r}: missing api_key/api_secret")
        self.cfg = cfg

    def _get(self, path: str) -> Any:
        assert self.cfg.api_key is not None and self.cfg.api_secret is not None
        return get_json_basic(
            f"{self.cfg.url}{path}",
            self.cfg.api_key,
            self.cfg.api_secret,
            verify_ssl=self.cfg.verify_ssl,
            timeout=self.cfg.timeout,
        )

    def fetch(self) -> list[RouterEntry]:
        arp_raw = self._get("/api/diagnostics/interface/getArp")
        arp_rows = arp_raw if isinstance(arp_raw, list) else arp_raw.get("rows", [])

        lease_hostnames: dict[str, str] = {}
        try:
            leases_raw = self._get("/api/dhcpv4/leases/searchLease")
            lease_rows = (
                leases_raw if isinstance(leases_raw, list) else leases_raw.get("rows", [])
            )
            for row in lease_rows:
                if not isinstance(row, dict):
                    continue
                raw_mac = str(row.get("mac") or "")
                hname = str(row.get("hostname") or "").strip()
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
            ip = str(row.get("ip") or "").strip()
            raw_mac = str(row.get("mac") or "").strip()
            if not ip or not raw_mac:
                continue
            try:
                mac = normalize_mac(raw_mac)
            except InvalidMac:
                continue
            if is_ignorable(mac):
                continue
            hostname = (
                str(row.get("hostname") or "").strip()
                or lease_hostnames.get(mac)
                or None
            )
            intf = str(row.get("intf") or row.get("interface") or "").strip() or None
            entries.append(
                RouterEntry(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    interface=intf,
                    source=f"opnsense:{self.cfg.name}",
                )
            )
        return entries
