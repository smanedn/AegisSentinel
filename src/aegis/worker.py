"""Task worker.

Every network action (ARP sweep, mDNS browse, TCP/ICMP probe) is expressed as
a JSON task so it can run either in-process or inside a zone's network
namespace via ``ip netns exec <ns> python -m aegis.worker``.

Running inside the namespace is what makes segmentation tests meaningful: the
traffic leaves through that VLAN's interface and is routed by the real
inter-VLAN firewall instead of short-circuiting through another leg of the sensor.
"""

from __future__ import annotations

import json
import logging
import sys
import threading
from typing import Any

from aegis.discovery import netif

log = logging.getLogger(__name__)


class TaskError(RuntimeError):
    pass


def _op_info(task: dict[str, Any]) -> dict[str, Any]:
    iface = task["interface"]
    return {"interface": iface, "mac": netif.interface_mac(iface), "ip": netif.interface_ipv4(iface)}


def _op_arp_scan(task: dict[str, Any]) -> dict[str, Any]:
    from aegis.discovery.arp import arp_scan

    replies = arp_scan(
        interface=task["interface"],
        subnet=task["subnet"],
        timeout=float(task.get("timeout", 2.0)),
        retries=int(task.get("retries", 1)),
        rate_pps=int(task.get("rate_pps", 200)),
        max_hosts=int(task.get("max_hosts", 4096)),
        backend=str(task.get("backend", "auto")),
    )
    return {"replies": [[r.ip, r.mac] for r in replies]}


def _op_mdns_browse(task: dict[str, Any]) -> dict[str, Any]:
    from aegis.discovery.mdns import MdnsBrowser

    interface_ip = task.get("interface_ip")
    if interface_ip is None and task.get("interface"):
        interface_ip = netif.interface_ipv4(task["interface"])
    hosts = MdnsBrowser(timeout=float(task.get("timeout", 4.0)), interface_ip=interface_ip).browse()
    return {"hosts": [h.to_dict() for h in hosts]}


def _op_ssdp_discover(task: dict[str, Any]) -> dict[str, Any]:
    from aegis.discovery.ssdp import ssdp_discover

    interface_ip = task.get("interface_ip")
    if interface_ip is None and task.get("interface"):
        interface_ip = netif.interface_ipv4(task["interface"])
    hosts = ssdp_discover(timeout=float(task.get("timeout", 2.0)), interface_ip=interface_ip)
    return {"hosts": [h.to_dict() for h in hosts]}


def _op_netbios_query(task: dict[str, Any]) -> dict[str, Any]:
    from aegis.discovery.netbios import nbns_query_many

    hosts = nbns_query_many(
        [str(ip) for ip in task["targets"]],
        timeout=float(task.get("timeout", 1.0)),
    )
    return {"hosts": hosts}


def _op_tcp_probe(task: dict[str, Any]) -> dict[str, Any]:
    from aegis.discovery.portprobe import probe_tcp_sync

    targets = [(str(ip), int(port)) for ip, port in task["targets"]]
    results = probe_tcp_sync(
        targets,
        timeout=float(task.get("timeout", 1.0)),
        concurrency=int(task.get("concurrency", 64)),
    )
    return {"results": [r.to_dict() for r in results]}


def _op_icmp_probe(task: dict[str, Any]) -> dict[str, Any]:
    from aegis.discovery.icmp import icmp_many

    results = icmp_many(
        [str(ip) for ip in task["targets"]],
        timeout=float(task.get("timeout", 1.0)),
        count=int(task.get("count", 2)),
    )
    return {"results": [r.to_dict() for r in results]}


OPERATIONS = {
    "info": _op_info,
    "arp_scan": _op_arp_scan,
    "mdns_browse": _op_mdns_browse,
    "ssdp_discover": _op_ssdp_discover,
    "netbios_query": _op_netbios_query,
    "tcp_probe": _op_tcp_probe,
    "icmp_probe": _op_icmp_probe,
}


def execute(task: dict[str, Any]) -> dict[str, Any]:
    op = task.get("op")
    handler = OPERATIONS.get(str(op))
    if handler is None:
        raise TaskError(f"unknown worker operation {op!r}")
    try:
        return handler(task)
    except KeyError as exc:
        raise TaskError(f"task {op!r} is missing field {exc}") from exc


def stream_passive_arp(interface: str, out: Any = None) -> None:
    """Print one JSON line per ARP packet until stdin closes or the process is killed."""
    from aegis.discovery.arp_passive import sniff_arp
    from aegis.discovery.packets import ArpPacket

    out = out or sys.stdout
    stop = threading.Event()
    lock = threading.Lock()

    def emit(pkt: ArpPacket, ts: float) -> None:
        line = json.dumps({
            "ts": ts, "op": pkt.op, "sender_mac": pkt.sender_mac, "sender_ip": pkt.sender_ip,
            "target_mac": pkt.target_mac, "target_ip": pkt.target_ip, "eth_src": pkt.eth_src,
            "eth_dst": pkt.eth_dst, "vlan": pkt.vlan,
        })
        with lock:
            out.write(line + "\n")
            out.flush()

    def watch_stdin() -> None:
        # The parent closes our stdin to ask us to stop.
        sys.stdin.read()
        stop.set()

    threading.Thread(target=watch_stdin, daemon=True).start()
    sniff_arp(interface, emit, stop)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    if argv[:1] == ["--stream-passive-arp"] and len(argv) == 2:
        stream_passive_arp(argv[1])
        return 0
    try:
        task = json.loads(sys.stdin.read())
        result = {"ok": True, "result": execute(task)}
    except Exception as exc:  # noqa: BLE001 - report every failure to the parent as JSON
        result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    sys.stdout.write(json.dumps(result))
    sys.stdout.flush()
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
