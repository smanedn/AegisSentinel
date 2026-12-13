"""ICMP echo probing.

Uses an unprivileged ICMP datagram socket when the kernel allows it
(Linux ``net.ipv4.ping_group_range``), otherwise a raw socket (root /
``CAP_NET_RAW``). When neither is possible the result is ``unsupported``,
which the segmentation checker reports as inconclusive.
"""

from __future__ import annotations

import os
import select
import socket
import struct
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any

ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACH = 3
ICMP_ECHO_REQUEST = 8


class IcmpState(str, Enum):
    REPLY = "reply"
    UNREACHABLE = "unreachable"
    TIMEOUT = "timeout"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True, slots=True)
class IcmpResult:
    ip: str
    state: IcmpState
    rtt_ms: float | None = None
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"ip": self.ip, "state": self.state.value, "rtt_ms": self.rtt_ms,
                "detail": self.detail}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IcmpResult:
        return cls(ip=data["ip"], state=IcmpState(data["state"]), rtt_ms=data.get("rtt_ms"),
                   detail=data.get("detail"))


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def build_echo_request(ident: int, seq: int, payload: bytes = b"aegis-sentinel") -> bytes:
    header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, 0, ident, seq)
    csum = checksum(header + payload)
    return struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, csum, ident, seq) + payload


def _open_socket() -> tuple[socket.socket, bool] | None:
    """Return (socket, is_raw) or None if ICMP is not available."""
    try:
        return socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP), False
    except (PermissionError, OSError):
        pass
    try:
        return socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP), True
    except (PermissionError, OSError):
        return None


def parse_icmp(packet: bytes, is_raw: bool, ident: int | None) -> tuple[int, int, int] | None:
    """Return (type, code, ident) for the ICMP message in ``packet``.

    For destination-unreachable messages the identifier is taken from the
    embedded original echo request, so callers can match it to their probe.
    """
    if is_raw:
        if len(packet) < 20:
            return None
        ihl = (packet[0] & 0x0F) * 4
        packet = packet[ihl:]
    if len(packet) < 8:
        return None
    icmp_type, code = packet[0], packet[1]
    if icmp_type == ICMP_ECHO_REPLY:
        (pkt_ident,) = struct.unpack("!H", packet[4:6])
        return icmp_type, code, pkt_ident
    if icmp_type == ICMP_DEST_UNREACH and len(packet) >= 8 + 20 + 8:
        inner = packet[8:]
        inner_ihl = (inner[0] & 0x0F) * 4
        inner_icmp = inner[inner_ihl:inner_ihl + 8]
        if len(inner_icmp) == 8 and inner_icmp[0] == ICMP_ECHO_REQUEST:
            (pkt_ident,) = struct.unpack("!H", inner_icmp[4:6])
            return icmp_type, code, pkt_ident
        return icmp_type, code, ident if ident is not None else -1
    return icmp_type, code, -1


def icmp_echo(ip: str, timeout: float = 1.0, count: int = 2) -> IcmpResult:
    opened = _open_socket()
    if opened is None:
        return IcmpResult(ip, IcmpState.UNSUPPORTED, detail="no permission for ICMP sockets")
    sock, is_raw = opened
    ident = os.getpid() & 0xFFFF
    with sock:
        try:
            if not is_raw:
                # A connected datagram socket surfaces ICMP errors as exceptions.
                sock.connect((ip, 0))
            for seq in range(1, count + 1):
                start = time.perf_counter()
                packet = build_echo_request(ident, seq)
                if is_raw:
                    sock.sendto(packet, (ip, 0))
                else:
                    sock.send(packet)
                deadline = time.monotonic() + timeout
                while (remaining := deadline - time.monotonic()) > 0:
                    ready, _, _ = select.select([sock], [], [], remaining)
                    if not ready:
                        break
                    data, addr = sock.recvfrom(2048)
                    parsed = parse_icmp(data, is_raw, None if is_raw else ident)
                    if parsed is None:
                        continue
                    icmp_type, code, pkt_ident = parsed
                    # Datagram sockets: the kernel rewrites the ident, so do not filter on it.
                    ident_ok = (not is_raw) or pkt_ident == ident
                    if icmp_type == ICMP_ECHO_REPLY and ident_ok and addr[0] == ip:
                        rtt = round((time.perf_counter() - start) * 1000, 2)
                        return IcmpResult(ip, IcmpState.REPLY, rtt_ms=rtt)
                    if icmp_type == ICMP_DEST_UNREACH and ident_ok:
                        return IcmpResult(
                            ip, IcmpState.UNREACHABLE,
                            detail=f"ICMP destination unreachable code {code} from {addr[0]}",
                        )
        except PermissionError as exc:
            # Usually the sensor's own firewall (OUTPUT chain), not the network.
            return IcmpResult(ip, IcmpState.UNSUPPORTED, detail=f"local: {exc.strerror or exc}")
        except OSError as exc:
            return IcmpResult(ip, IcmpState.UNREACHABLE, detail=exc.strerror or str(exc))
    return IcmpResult(ip, IcmpState.TIMEOUT, detail="no echo reply")


def icmp_many(ips: list[str], timeout: float = 1.0, count: int = 2) -> list[IcmpResult]:
    from concurrent.futures import ThreadPoolExecutor

    if not ips:
        return []
    with ThreadPoolExecutor(max_workers=min(16, len(ips))) as pool:
        return list(pool.map(lambda ip: icmp_echo(ip, timeout, count), ips))
