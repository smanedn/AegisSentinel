"""Active ARP sweep of a subnet.

Two backends are available:

* ``raw``: Linux ``AF_PACKET`` raw socket, standard library only (default on Linux).
* ``scapy``: used on other platforms if scapy is installed (Windows needs Npcap).

Both require elevated privileges (``CAP_NET_RAW`` on Linux).
"""

from __future__ import annotations

import ipaddress
import logging
import select
import socket
import time
from dataclasses import dataclass

from aegis.discovery import netif
from aegis.discovery.packets import ETH_P_ARP, ZERO_IP, build_arp_request, parse_arp_frame
from aegis.enrichment.mac import is_ignorable

log = logging.getLogger(__name__)


class ArpBackendUnavailable(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class ArpReply:
    ip: str
    mac: str


def _targets(subnet: ipaddress.IPv4Network, exclude: set[str], max_hosts: int) -> list[str]:
    if subnet.num_addresses - 2 > max_hosts:
        raise ValueError(
            f"subnet {subnet} has {subnet.num_addresses} addresses, above max_hosts={max_hosts}; "
            "raise scan.max_hosts if this is intended"
        )
    return [str(h) for h in subnet.hosts() if str(h) not in exclude]


def arp_scan(
    interface: str,
    subnet: str | ipaddress.IPv4Network,
    timeout: float = 2.0,
    retries: int = 1,
    rate_pps: int = 200,
    max_hosts: int = 4096,
    backend: str = "auto",
) -> list[ArpReply]:
    """Sweep ``subnet`` on ``interface`` and return every (ip, mac) pair that answered.

    Duplicate IPs with different MACs are all returned: they indicate an IP
    conflict or ARP spoofing and are evaluated by the detection engine.
    """
    net = ipaddress.IPv4Network(subnet, strict=False)
    if backend == "auto":
        backend = "raw" if netif.has_af_packet() else "scapy"
    if backend == "raw":
        return _raw_scan(interface, net, timeout, retries, rate_pps, max_hosts)
    if backend == "scapy":
        return _scapy_scan(interface, net, timeout, retries, rate_pps, max_hosts)
    raise ValueError(f"unknown ARP backend {backend!r}")


def _raw_scan(
    interface: str,
    net: ipaddress.IPv4Network,
    timeout: float,
    retries: int,
    rate_pps: int,
    max_hosts: int,
) -> list[ArpReply]:
    if not netif.has_af_packet():
        raise ArpBackendUnavailable("AF_PACKET sockets are only available on Linux")
    src_mac = netif.interface_mac(interface)
    if src_mac is None:
        raise ArpBackendUnavailable(f"cannot read MAC address of interface {interface!r}")
    src_ip = netif.interface_ipv4(interface) or ZERO_IP
    targets = _targets(net, {src_ip}, max_hosts)
    target_set = set(targets)
    found: set[tuple[str, str]] = set()
    interval = 1.0 / max(1, rate_pps)

    af_packet = socket.AF_PACKET  # type: ignore[attr-defined]
    with socket.socket(af_packet, socket.SOCK_RAW, socket.htons(ETH_P_ARP)) as sock:
        sock.bind((interface, ETH_P_ARP))
        sock.setblocking(False)

        def drain(until: float) -> None:
            while True:
                remaining = until - time.monotonic()
                if remaining <= 0:
                    return
                ready, _, _ = select.select([sock], [], [], remaining)
                if not ready:
                    return
                try:
                    frame = sock.recv(65535)
                except BlockingIOError:
                    continue
                pkt = parse_arp_frame(frame)
                if pkt is None or pkt.is_probe or is_ignorable(pkt.sender_mac):
                    continue
                # Replies to our sweep, plus any ARP traffic from hosts in the subnet.
                if pkt.sender_ip in target_set:
                    found.add((pkt.sender_ip, pkt.sender_mac))

        pending = list(targets)
        for attempt in range(retries + 1):
            for ip in pending:
                sock.send(build_arp_request(src_mac, src_ip, ip))
                drain(time.monotonic() + interval)
            drain(time.monotonic() + timeout)
            answered = {ip for ip, _ in found}
            pending = [ip for ip in pending if ip not in answered]
            log.debug(
                "arp sweep %s attempt %d: %d answered, %d pending",
                net, attempt + 1, len(answered), len(pending),
            )
            if not pending:
                break
    return sorted((ArpReply(ip, mac) for ip, mac in found), key=lambda r: (
        ipaddress.IPv4Address(r.ip), r.mac))


def _scapy_scan(
    interface: str,
    net: ipaddress.IPv4Network,
    timeout: float,
    retries: int,
    rate_pps: int,
    max_hosts: int,
) -> list[ArpReply]:
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ArpBackendUnavailable(
            "no ARP backend: run on Linux, or install the optional 'scapy' extra "
            "(plus Npcap on Windows)"
        ) from exc
    targets = _targets(net, set(), max_hosts)
    answered, _ = srp(
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=targets),
        iface=interface,
        timeout=timeout,
        retry=retries,
        inter=1.0 / max(1, rate_pps),
        verbose=False,
    )
    found = {
        (str(rcv[ARP].psrc), str(rcv[ARP].hwsrc).lower())
        for _, rcv in answered
        if not is_ignorable(str(rcv[ARP].hwsrc))
    }
    return sorted((ArpReply(ip, mac) for ip, mac in found), key=lambda r: (
        ipaddress.IPv4Address(r.ip), r.mac))
