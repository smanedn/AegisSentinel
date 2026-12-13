"""NetBIOS Name Service (NBNS / UDP 137) node status queries (RFC 1002)."""

from __future__ import annotations

import random
import select
import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from aegis.enrichment.mac import InvalidMac, is_ignorable, normalize_mac

NBNS_PORT = 137
# RFC 1001/1002 first-level encoding of "*" (0x2A) followed by 15 NUL bytes
_WILDCARD_NAME = b"\x20CK" + b"AA" * 15 + b"\x00"


def build_nbns_status_query(tx_id: int = 0x1337) -> bytes:
    """Build an NBSTAT (Node Status Request) UDP/137 payload."""
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0000, 1, 0, 0, 0)
    question = _WILDCARD_NAME + struct.pack("!HH", 0x0021, 0x0001)
    return header + question


def _skip_nbns_name(data: bytes, offset: int) -> int:
    pos = offset
    while pos < len(data):
        length = data[pos]
        if length == 0:
            return pos + 1
        if length & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + length
    return len(data)


def parse_nbns_status_response(data: bytes) -> tuple[str | None, str | None, str | None]:
    """Decode an NBSTAT reply into ``(computer_name, workgroup, mac_or_none)``."""
    if len(data) < 12:
        return None, None, None
    _tx, flags, qd, an, _ns, _ar = struct.unpack_from("!HHHHHH", data, 0)
    if not (flags & 0x8000) or an < 1:
        return None, None, None

    pos = 12
    for _ in range(qd):
        pos = _skip_nbns_name(data, pos) + 4
        if pos > len(data):
            return None, None, None

    pos = _skip_nbns_name(data, pos)
    if pos + 10 > len(data):
        return None, None, None
    rtype, _rclass, _ttl, rdlength = struct.unpack_from("!HHIH", data, pos)
    pos += 10
    if rtype != 0x0021 or rdlength < 1 or pos + rdlength > len(data):
        return None, None, None

    num_names = data[pos]
    pos += 1
    computer_name: str | None = None
    workgroup: str | None = None
    for _ in range(num_names):
        if pos + 18 > len(data):
            break
        raw_name = data[pos : pos + 15].decode("ascii", errors="ignore").strip()
        suffix = data[pos + 15]
        (name_flags,) = struct.unpack_from("!H", data, pos + 16)
        pos += 18
        is_group = bool(name_flags & 0x8000)
        if suffix == 0x00 and raw_name:
            if is_group and workgroup is None:
                workgroup = raw_name
            elif not is_group and computer_name is None:
                computer_name = raw_name

    mac_str: str | None = None
    if pos + 6 <= len(data):
        try:
            cand = normalize_mac(data[pos : pos + 6])
            if not is_ignorable(cand):
                mac_str = cand
        except InvalidMac:
            pass
    return computer_name, workgroup, mac_str


def nbns_query(ip: str, timeout: float = 1.0) -> dict[str, Any] | None:
    """Query a single IPv4 host over UDP/137; returns None on timeout or error."""
    tx_id = random.randint(1, 0xFFFF)  # noqa: S311 - transaction ID only
    pkt = build_nbns_status_query(tx_id)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        try:
            sock.sendto(pkt, (ip, NBNS_PORT))
        except OSError:
            return None
        ready, _, _ = select.select([sock], [], [], max(0.05, timeout))
        if not ready:
            return None
        try:
            data, _addr = sock.recvfrom(2048)
        except OSError:
            return None
    name, workgroup, mac = parse_nbns_status_response(data)
    if not name and not workgroup:
        return None
    return {"ip": ip, "hostname": name, "workgroup": workgroup, "mac": mac}


def nbns_query_many(ips: list[str], timeout: float = 1.0) -> list[dict[str, Any]]:
    if not ips:
        return []
    with ThreadPoolExecutor(max_workers=min(16, len(ips))) as pool:
        results = list(pool.map(lambda ip: nbns_query(ip, timeout), ips))
    return [r for r in results if r is not None]
