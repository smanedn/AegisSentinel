"""Ethernet / 802.1Q / ARP frame encoding and decoding."""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

from aegis.enrichment.mac import mac_to_bytes, normalize_mac

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_ARP = 0x0806
ETH_P_8021Q = 0x8100

ARP_REQUEST = 1
ARP_REPLY = 2

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
ZERO_MAC = "00:00:00:00:00:00"
ZERO_IP = "0.0.0.0"  # noqa: S104 - not a bind address, ARP probe sender

_ARP_STRUCT = struct.Struct("!HHBBH6s4s6s4s")
_MIN_FRAME = 60  # Ethernet minimum frame size without FCS


@dataclass(frozen=True, slots=True)
class ArpPacket:
    op: int
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str
    eth_src: str
    eth_dst: str
    vlan: int | None = None

    @property
    def is_request(self) -> bool:
        return self.op == ARP_REQUEST

    @property
    def is_reply(self) -> bool:
        return self.op == ARP_REPLY

    @property
    def is_probe(self) -> bool:
        """RFC 5227 ARP probe (sender IP 0.0.0.0): the host has not claimed an IP yet."""
        return self.sender_ip == ZERO_IP

    @property
    def is_gratuitous(self) -> bool:
        return self.sender_ip == self.target_ip and not self.is_probe


def build_arp(
    op: int,
    sender_mac: str,
    sender_ip: str,
    target_mac: str,
    target_ip: str,
    eth_dst: str | None = None,
    vlan: int | None = None,
) -> bytes:
    eth_src = mac_to_bytes(sender_mac)
    dst = mac_to_bytes(eth_dst or (BROADCAST_MAC if op == ARP_REQUEST else target_mac))
    if vlan is not None:
        header = dst + eth_src + struct.pack("!HHH", ETH_P_8021Q, vlan & 0x0FFF, ETH_P_ARP)
    else:
        header = dst + eth_src + struct.pack("!H", ETH_P_ARP)
    payload = _ARP_STRUCT.pack(
        1,  # hardware type: Ethernet
        ETH_P_IP,
        6,
        4,
        op,
        eth_src,
        ipaddress.IPv4Address(sender_ip).packed,
        mac_to_bytes(target_mac),
        ipaddress.IPv4Address(target_ip).packed,
    )
    frame = header + payload
    return frame.ljust(_MIN_FRAME, b"\x00")


def build_arp_request(sender_mac: str, sender_ip: str, target_ip: str) -> bytes:
    return build_arp(ARP_REQUEST, sender_mac, sender_ip, ZERO_MAC, target_ip)


def parse_arp_frame(frame: bytes) -> ArpPacket | None:
    """Decode an Ethernet frame; returns ``None`` if it is not a valid IPv4-over-Ethernet ARP."""
    if len(frame) < 14:
        return None
    eth_dst = normalize_mac(frame[0:6])
    eth_src = normalize_mac(frame[6:12])
    (ethertype,) = struct.unpack("!H", frame[12:14])
    offset = 14
    vlan: int | None = None
    if ethertype == ETH_P_8021Q:
        if len(frame) < 18:
            return None
        tci, ethertype = struct.unpack("!HH", frame[14:18])
        vlan = tci & 0x0FFF
        offset = 18
    if ethertype != ETH_P_ARP or len(frame) < offset + _ARP_STRUCT.size:
        return None
    htype, ptype, hlen, plen, op, sha, spa, tha, tpa = _ARP_STRUCT.unpack_from(frame, offset)
    if htype != 1 or ptype != ETH_P_IP or hlen != 6 or plen != 4:
        return None
    if op not in (ARP_REQUEST, ARP_REPLY):
        return None
    return ArpPacket(
        op=op,
        sender_mac=normalize_mac(sha),
        sender_ip=str(ipaddress.IPv4Address(spa)),
        target_mac=normalize_mac(tha),
        target_ip=str(ipaddress.IPv4Address(tpa)),
        eth_src=eth_src,
        eth_dst=eth_dst,
        vlan=vlan,
    )
