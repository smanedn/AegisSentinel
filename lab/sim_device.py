#!/usr/bin/env python3
"""Minimal simulated LAN device for the Docker multi-VLAN lab (stdlib only)."""

from __future__ import annotations

import argparse
import ipaddress
import select
import socket
import struct
import subprocess
import threading

MDNS_ADDR = "224.0.0.251"
MDNS_PORT = 5353


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        if label:
            raw = label.encode("utf-8")
            out.append(len(raw))
            out += raw
    out.append(0)
    return bytes(out)


def _build_mdns_response(ip: str, hostname: str, services: list[tuple[str, int]]) -> bytes:
    fqdn = f"{hostname}.local"
    answers = bytearray()
    count = 0
    for stype, port in services:
        full_type = f"{stype}.local"
        instance = f"{hostname}.{full_type}"
        ptr_data = _encode_name(instance)
        answers += _encode_name(full_type) + struct.pack("!HHIH", 12, 1, 120, len(ptr_data)) + ptr_data
        srv_data = struct.pack("!HHH", 0, 0, port) + _encode_name(fqdn)
        answers += _encode_name(instance) + struct.pack("!HHIH", 33, 0x8001, 120, len(srv_data)) + srv_data
        txt_data = b"\x00"
        answers += _encode_name(instance) + struct.pack("!HHIH", 16, 0x8001, 120, len(txt_data)) + txt_data
        count += 3
    a_data = ipaddress.IPv4Address(ip).packed
    answers += _encode_name(fqdn) + struct.pack("!HHIH", 1, 0x8001, 120, len(a_data)) + a_data
    count += 1
    header = struct.pack("!HHHHHH", 0, 0x8400, 0, count, 0, 0)
    return header + bytes(answers)


def _serve_tcp(port: int) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        conn.close()


def _serve_mdns(ip: str, hostname: str, services: list[tuple[str, int]]) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("", MDNS_PORT))
    mreq = socket.inet_aton(MDNS_ADDR) + socket.inet_aton(ip)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    payload = _build_mdns_response(ip, hostname, services)
    while True:
        ready, _, _ = select.select([sock], [], [], 1.0)
        if not ready:
            continue
        _data, addr = sock.recvfrom(4096)
        sock.sendto(payload, addr)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", required=True)
    ap.add_argument("--gateway", required=True)
    ap.add_argument("--hostname", required=True)
    ap.add_argument("--ports", default="")
    ap.add_argument("--mdns", action="append", default=[])
    args = ap.parse_args()

    # Route inter-VLAN traffic via the lab router rather than Docker's bridge gateway
    subprocess.run(["ip", "route", "replace", "default", "via", args.gateway], check=False)

    for p in (int(x) for x in args.ports.split(",") if x.strip()):
        threading.Thread(target=_serve_tcp, args=(p,), daemon=True).start()

    svcs: list[tuple[str, int]] = []
    for item in args.mdns:
        stype, _, port_s = item.partition("=")
        svcs.append((stype.strip(), int(port_s)))

    _serve_mdns(args.ip, args.hostname, svcs)


if __name__ == "__main__":
    main()
