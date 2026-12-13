"""Router and firewall integrations for pulling ARP tables and DHCP leases."""

from __future__ import annotations

from aegis.config import RouterConfig
from aegis.integrations.base import RouterEntry, RouterSource, RouterSyncError
from aegis.integrations.mikrotik import MikroTikSource
from aegis.integrations.opnsense import OpnsenseSource


def build_router_source(cfg: RouterConfig) -> RouterSource:
    if cfg.type == "opnsense":
        return OpnsenseSource(cfg)
    if cfg.type == "mikrotik":
        return MikroTikSource(cfg)
    raise RouterSyncError(f"unsupported router type {cfg.type!r}")


__all__ = [
    "MikroTikSource",
    "OpnsenseSource",
    "RouterEntry",
    "RouterSource",
    "RouterSyncError",
    "build_router_source",
]
