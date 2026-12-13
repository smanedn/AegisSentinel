"""Passive DHCP (BOOTP / RFC 2132) packet parser for OS and hostname fingerprinting."""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

from aegis.discovery.packets import ETH_P_8021Q, ETH_P_IP
from aegis.enrichment.mac import InvalidMac, is_ignorable, normalize_mac

DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"
_BOOTP_MIN_LEN = 236


@dataclass(frozen=True, slots=True)
class DhcpFingerprint:
    mac: str
    msg_type: int
    hostname: str | None = None
    vendor_class: str | None = None
    prl: tuple[int, ...] = ()
    requested_ip: str | None = None
    client_ip: str | None = None
    vlan: int | None = None

    @property
    def prl_csv(self) -> str:
        return ",".join(str(p) for p in self.prl)


def parse_dhcp_payload(
    payload: bytes, *, vlan: int | None = None
) -> DhcpFingerprint | None:
    """Decode a UDP/67-68 DHCP payload into a ``DhcpFingerprint``."""
    if len(payload) < _BOOTP_MIN_LEN + 4:
        return None
    op, htype, hlen = payload[0], payload[1], payload[2]
    if op not in (1, 2) or htype != 1 or hlen != 6:
        return None
    if payload[_BOOTP_MIN_LEN : _BOOTP_MIN_LEN + 4] != DHCP_MAGIC_COOKIE:
        return None

    ciaddr = str(ipaddress.IPv4Address(payload[12:16]))
    yiaddr = str(ipaddress.IPv4Address(payload[16:20]))
    try:
        mac = normalize_mac(payload[28:34])
    except InvalidMac:
        return None
    if is_ignorable(mac):
        return None

    msg_type = 0
    hostname: str | None = None
    vendor_class: str | None = None
    prl: tuple[int, ...] = ()
    requested_ip: str | None = None

    pos = _BOOTP_MIN_LEN + 4
    while pos < len(payload):
        opt = payload[pos]
        pos += 1
        if opt == 0:  # PAD
            continue
        if opt == 255:  # END
            break
        if pos >= len(payload):
            break
        opt_len = payload[pos]
        pos += 1
        if pos + opt_len > len(payload):
            break
        val = payload[pos : pos + opt_len]
        pos += opt_len

        if opt == 53 and opt_len == 1:
            msg_type = val[0]
        elif opt == 12 and opt_len > 0:
            hostname = val.decode("utf-8", errors="replace").strip("\x00 ").strip() or None
        elif opt == 50 and opt_len == 4:
            requested_ip = str(ipaddress.IPv4Address(val))
        elif opt == 55 and opt_len > 0:
            prl = tuple(val)
        elif opt == 60 and opt_len > 0:
            vendor_class = val.decode("utf-8", errors="replace").strip("\x00 ").strip() or None

    if msg_type == 0:
        return None

    client_ip: str | None = None
    if yiaddr != "0.0.0.0":  # noqa: S104
        client_ip = yiaddr
    elif ciaddr != "0.0.0.0":  # noqa: S104
        client_ip = ciaddr

    return DhcpFingerprint(
        mac=mac,
        msg_type=msg_type,
        hostname=hostname,
        vendor_class=vendor_class,
        prl=prl,
        requested_ip=requested_ip,
        client_ip=client_ip,
        vlan=vlan,
    )


def parse_dhcp_frame(frame: bytes) -> DhcpFingerprint | None:
    """Decode a raw Ethernet (optionally 802.1Q-tagged) IPv4 UDP/67-68 DHCP frame."""
    if len(frame) < 14:
        return None
    (ethertype,) = struct.unpack_from("!H", frame, 12)
    offset = 14
    vlan: int | None = None
    if ethertype == ETH_P_8021Q:
        if len(frame) < 18:
            return None
        tci, ethertype = struct.unpack_from("!HH", frame, 14)
        vlan = tci & 0x0FFF
        offset = 18
    if ethertype != ETH_P_IP or len(frame) < offset + 20:
        return None

    ihl = (frame[offset] & 0x0F) * 4
    proto = frame[offset + 9]
    if proto != 17 or ihl < 20 or len(frame) < offset + ihl + 8:
        return None

    udp_off = offset + ihl
    sport, dport, _ulen, _csum = struct.unpack_from("!HHHH", frame, udp_off)
    if not ({sport, dport} & {67, 68}):
        return None

    return parse_dhcp_payload(frame[udp_off + 8 :], vlan=vlan)


def build_dhcp_request_payload(
    mac: str,
    *,
    hostname: str | None = None,
    vendor_class: str | None = None,
    prl: list[int] | None = None,
    requested_ip: str | None = None,
    msg_type: int = 3,
) -> bytes:
    """Construct a synthetic DHCP BOOTP payload for tests."""
    from aegis.enrichment.mac import mac_to_bytes

    header = bytearray(_BOOTP_MIN_LEN)
    header[0] = 1  # BOOTREQUEST
    header[1] = 1  # Ethernet
    header[2] = 6  # hwlen
    header[28:34] = mac_to_bytes(mac)

    opts = bytearray(DHCP_MAGIC_COOKIE)
    opts.extend((53, 1, msg_type & 0xFF))
    if hostname:
        raw_h = hostname.encode("utf-8")[:255]
        opts.extend((12, len(raw_h)))
        opts.extend(raw_h)
    if requested_ip:
        opts.extend((50, 4))
        opts.extend(ipaddress.IPv4Address(requested_ip).packed)
    if prl:
        opts.extend((55, len(prl)))
        opts.extend(bytes(p & 0xFF for p in prl))
    if vendor_class:
        raw_v = vendor_class.encode("utf-8")[:255]
        opts.extend((60, len(raw_v)))
        opts.extend(raw_v)
    opts.append(255)
    return bytes(header) + bytes(opts)
