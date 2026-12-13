"""Local network interface helpers (Linux first, graceful elsewhere)."""

from __future__ import annotations

import ipaddress
import re
import socket
import struct
import subprocess
import sys
from pathlib import Path

SIOCGIFADDR = 0x8915

_DEFAULT_ROUTE_RE = re.compile(
    r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s*$"
)
_ROUTE_ROW_RE = re.compile(
    r"^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+\S.*?\s+(\d+\.\d+\.\d+\.\d+)\s+\d+\s*$"
)


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def is_windows() -> bool:
    return sys.platform.startswith("win")


def has_af_packet() -> bool:
    return hasattr(socket, "AF_PACKET")


def parse_windows_route_print(
    output: str,
) -> tuple[str, ipaddress.IPv4Network, str | None] | None:
    """Parse ``route print -4`` output in a locale-independent way.

    Returns ``(local_ip, subnet, gateway_ip)`` for the primary default route.
    """
    best_default: tuple[int, str, str] | None = None
    lines = output.splitlines()
    for line in lines:
        m = _DEFAULT_ROUTE_RE.match(line)
        if not m:
            continue
        gw, iface_ip, metric_s = m.groups()
        try:
            ipaddress.IPv4Address(gw)
            ipaddress.IPv4Address(iface_ip)
            metric = int(metric_s)
        except ValueError:
            continue
        if best_default is None or metric < best_default[0]:
            best_default = (metric, gw, iface_ip)

    if best_default is None:
        return None

    _, gateway_ip, local_ip = best_default
    local_addr = ipaddress.IPv4Address(local_ip)
    best_net: ipaddress.IPv4Network | None = None

    for line in lines:
        m = _ROUTE_ROW_RE.match(line)
        if not m:
            continue
        dest, mask, iface_ip = m.groups()
        if iface_ip != local_ip:
            continue
        if mask in ("0.0.0.0", "255.255.255.255") or dest.startswith(("127.", "224.")):
            continue
        try:
            net = ipaddress.IPv4Network(f"{dest}/{mask}", strict=False)
        except ValueError:
            continue
        if not (8 <= net.prefixlen <= 30) or local_addr not in net:
            continue
        if best_net is None or net.prefixlen > best_net.prefixlen:
            best_net = net

    if best_net is None:
        best_net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)

    return local_ip, best_net, gateway_ip


def detect_local_network() -> tuple[str, ipaddress.IPv4Network, str | None] | None:
    """Detect the active primary IPv4 ``(local_ip, subnet, gateway_ip)`` on Windows."""
    if not is_windows():
        return None
    try:
        proc = subprocess.run(
            ["route", "print", "-4"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return parse_windows_route_print(proc.stdout)


def interface_mac(interface: str) -> str | None:
    path = Path("/sys/class/net") / interface / "address"
    try:
        return path.read_text().strip().lower() or None
    except OSError:
        pass
    try:  # optional scapy fallback on non-Linux hosts
        from scapy.all import get_if_hwaddr  # type: ignore[import-not-found]

        return str(get_if_hwaddr(interface)).lower()
    except Exception:  # noqa: BLE001 - scapy missing or interface unknown
        return None


def interface_ipv4(interface: str) -> str | None:
    try:
        ipaddress.IPv4Address(interface)
        return interface
    except ValueError:
        pass
    if interface == "auto" and is_windows():
        detected = detect_local_network()
        return detected[0] if detected else None
    if is_linux():
        try:
            import fcntl

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                packed = struct.pack("256s", interface[:15].encode())
                res = fcntl.ioctl(sock.fileno(), SIOCGIFADDR, packed)
                return socket.inet_ntoa(res[20:24])
        except OSError:
            return None
    try:
        from scapy.all import get_if_addr  # type: ignore[import-not-found]

        addr = str(get_if_addr(interface))
        return None if addr == "0.0.0.0" else addr  # noqa: S104
    except Exception:  # noqa: BLE001
        return None
