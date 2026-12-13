"""MAC address helpers."""

from __future__ import annotations

import re

_HEX_ONLY = re.compile(r"^[0-9a-f]{12}$")

#: Well-known locally-administered prefixes used by virtualization stacks.
#: These look "randomized" (LAA bit set) but are stable virtual NICs.
KNOWN_VIRTUAL_LAA_PREFIXES: dict[str, str] = {
    "52:54:00": "QEMU/KVM",
    "02:42": "Docker",
    "0a:00:27": "VirtualBox host-only",
}

#: Globally-unique OUIs that belong to virtual NICs.
KNOWN_VIRTUAL_OUIS: dict[str, str] = {
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "00:05:69": "VMware",
    "00:1c:14": "VMware",
    "08:00:27": "VirtualBox",
    "00:15:5d": "Hyper-V",
    "00:16:3e": "Xen",
    "bc:24:11": "Proxmox",
}


class InvalidMac(ValueError):
    pass


def normalize_mac(value: str | bytes) -> str:
    """Return ``aa:bb:cc:dd:ee:ff`` for any common MAC notation (or 6 raw bytes)."""
    if isinstance(value, bytes | bytearray):
        if len(value) != 6:
            raise InvalidMac(f"expected 6 bytes, got {len(value)}")
        return ":".join(f"{b:02x}" for b in value)
    cleaned = re.sub(r"[\s:\-\.]", "", value.strip().lower())
    if not _HEX_ONLY.match(cleaned):
        raise InvalidMac(f"invalid MAC address: {value!r}")
    return ":".join(cleaned[i:i + 2] for i in range(0, 12, 2))


def mac_to_bytes(mac: str) -> bytes:
    return bytes.fromhex(normalize_mac(mac).replace(":", ""))


def first_octet(mac: str) -> int:
    return int(normalize_mac(mac)[:2], 16)


def is_multicast(mac: str) -> bool:
    return bool(first_octet(mac) & 0x01)


def is_locally_administered(mac: str) -> bool:
    return bool(first_octet(mac) & 0x02)


def is_ignorable(mac: str) -> bool:
    """Broadcast, multicast and all-zero MACs never identify a device."""
    norm = normalize_mac(mac)
    return norm == "00:00:00:00:00:00" or is_multicast(norm)


def virtual_nic_kind(mac: str) -> str | None:
    norm = normalize_mac(mac)
    for prefix, kind in {**KNOWN_VIRTUAL_LAA_PREFIXES, **KNOWN_VIRTUAL_OUIS}.items():
        if norm.startswith(prefix):
            return kind
    return None


def is_randomized(mac: str) -> bool:
    """True for locally-administered unicast MACs that are not known virtual NICs.

    Modern phones, tablets and laptops use such addresses for privacy
    ("private Wi-Fi address"), which means they can rotate over time.
    """
    norm = normalize_mac(mac)
    if is_multicast(norm) or not is_locally_administered(norm):
        return False
    return not any(norm.startswith(p) for p in KNOWN_VIRTUAL_LAA_PREFIXES)
