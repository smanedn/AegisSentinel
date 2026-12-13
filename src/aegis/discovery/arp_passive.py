"""Passive ARP monitoring.

Listening to ARP traffic catches devices between active sweeps and is the
data source for ARP spoofing detection (gratuitous ARP claiming the gateway IP,
one MAC answering for many IPs, ...).
"""

from __future__ import annotations

import logging
import select
import socket
import threading
import time
from collections.abc import Callable

from aegis.discovery import netif
from aegis.discovery.arp import ArpBackendUnavailable
from aegis.discovery.packets import ETH_P_ARP, ArpPacket, parse_arp_frame

log = logging.getLogger(__name__)

ArpCallback = Callable[[ArpPacket, float], None]


def sniff_arp(interface: str, callback: ArpCallback, stop: threading.Event) -> None:
    """Block until ``stop`` is set, invoking ``callback(packet, timestamp)`` for each ARP frame."""
    if netif.has_af_packet():
        _sniff_raw(interface, callback, stop)
    else:
        _sniff_scapy(interface, callback, stop)


def _sniff_raw(interface: str, callback: ArpCallback, stop: threading.Event) -> None:
    af_packet = socket.AF_PACKET  # type: ignore[attr-defined]
    with socket.socket(af_packet, socket.SOCK_RAW, socket.htons(ETH_P_ARP)) as sock:
        sock.bind((interface, ETH_P_ARP))
        sock.setblocking(False)
        log.info("passive ARP monitor started on %s", interface)
        while not stop.is_set():
            ready, _, _ = select.select([sock], [], [], 1.0)
            if not ready:
                continue
            try:
                frame = sock.recv(65535)
            except BlockingIOError:
                continue
            pkt = parse_arp_frame(frame)
            if pkt is not None:
                try:
                    callback(pkt, time.time())
                except Exception:
                    log.exception("passive ARP callback failed")


def _sniff_scapy(interface: str, callback: ArpCallback, stop: threading.Event) -> None:
    try:
        from scapy.all import sniff  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ArpBackendUnavailable("passive ARP needs Linux or the optional scapy extra") from exc

    def handle(raw_pkt: object) -> None:
        pkt = parse_arp_frame(bytes(raw_pkt))  # type: ignore[call-overload]
        if pkt is not None:
            callback(pkt, time.time())

    while not stop.is_set():
        sniff(iface=interface, filter="arp", prn=handle, store=False, timeout=2)
