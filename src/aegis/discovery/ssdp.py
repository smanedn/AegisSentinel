"""SSDP / UPnP active discovery (UDP M-SEARCH, standard library only)."""

from __future__ import annotations

import logging
import select
import socket
import time
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger(__name__)

SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900


@dataclass(slots=True)
class SsdpService:
    st: str
    usn: str | None = None
    server: str | None = None
    location: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "st": self.st,
            "usn": self.usn,
            "server": self.server,
            "location": self.location,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SsdpService:
        return cls(
            st=str(data["st"]),
            usn=data.get("usn"),
            server=data.get("server"),
            location=data.get("location"),
        )


@dataclass(slots=True)
class SsdpHost:
    ip: str
    services: list[SsdpService] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "services": [s.to_dict() for s in self.services],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SsdpHost:
        return cls(
            ip=str(data["ip"]),
            services=[SsdpService.from_dict(s) for s in data.get("services") or []],
        )


def short_ssdp_type(st: str) -> str:
    """Normalize UPnP search targets into a compact identifier.

    ``urn:schemas-upnp-org:device:MediaRenderer:1`` -> ``upnp:device:MediaRenderer``.
    """
    cleaned = st.strip()
    lower = cleaned.lower()
    if lower.startswith("urn:schemas-upnp-org:"):
        parts = cleaned.split(":")
        if len(parts) >= 4:
            return f"upnp:{parts[2]}:{parts[3]}"
    return lower


def build_msearch(st: str = "ssdp:all", mx: int = 2) -> bytes:
    lines = [
        "M-SEARCH * HTTP/1.1",
        f"HOST: {SSDP_ADDR}:{SSDP_PORT}",
        'MAN: "ssdp:discover"',
        f"MX: {max(1, int(mx))}",
        f"ST: {st}",
        "",
        "",
    ]
    return "\r\n".join(lines).encode("ascii")


def parse_ssdp_response(data: bytes) -> dict[str, str] | None:
    """Parse an SSDP ``HTTP/1.1 200 OK`` response packet into lower-cased headers."""
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if not lines:
        return None
    status_line = lines[0].strip().upper()
    if not status_line.startswith("HTTP/1.") or " 200" not in status_line:
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        k = key.strip().lower()
        v = val.strip()
        if k and k not in headers:
            headers[k] = v
    return headers


def ssdp_discover(
    timeout: float = 2.0,
    interface_ip: str | None = None,
    mx: int = 2,
) -> list[SsdpHost]:
    """Send SSDP M-SEARCH probes and collect responding hosts."""
    hosts: dict[str, SsdpHost] = {}
    seen_keys: dict[str, set[tuple[str, str | None]]] = {}

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        if interface_ip:
            sock.setsockopt(
                socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(interface_ip)
            )
            sock.bind((interface_ip, 0))
        else:
            sock.bind(("", 0))
        sock.setblocking(False)

        for target in ("ssdp:all", "upnp:rootdevice"):
            try:
                sock.sendto(build_msearch(target, mx=mx), (SSDP_ADDR, SSDP_PORT))
            except OSError as exc:
                log.warning("SSDP send failed: %s", exc)

        deadline = time.monotonic() + max(0.1, timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([sock], [], [], remaining)
            if not ready:
                break
            try:
                data, (src_ip, _port) = sock.recvfrom(8192)
            except (BlockingIOError, ConnectionResetError):
                continue
            headers = parse_ssdp_response(data)
            if not headers:
                continue
            st = headers.get("st") or headers.get("nt")
            if not st:
                continue
            usn = headers.get("usn")
            dedup = seen_keys.setdefault(src_ip, set())
            key = (st, usn)
            if key in dedup:
                continue
            dedup.add(key)
            host = hosts.setdefault(src_ip, SsdpHost(ip=src_ip))
            host.services.append(
                SsdpService(
                    st=st,
                    usn=usn,
                    server=headers.get("server"),
                    location=headers.get("location"),
                )
            )
    finally:
        sock.close()

    return sorted(hosts.values(), key=lambda h: tuple(int(p) for p in h.ip.split(".")))
