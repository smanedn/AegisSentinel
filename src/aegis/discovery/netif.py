"""Local network interface helpers (Linux first, graceful elsewhere)."""

from __future__ import annotations

import socket
import struct
import sys
from pathlib import Path

SIOCGIFADDR = 0x8915


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def has_af_packet() -> bool:
    return hasattr(socket, "AF_PACKET")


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
