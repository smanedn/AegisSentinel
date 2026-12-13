"""Windows one-click interactive launcher (Demo mode, Live LAN scan, or Unit tests)."""

from __future__ import annotations

import argparse
import ipaddress
import sys
import threading
import unittest
import webbrowser
from pathlib import Path
from typing import Any

from aegis.api import ApiServer
from aegis.config import AlertingConfig, ApiConfig, AppConfig, ScanConfig, ZoneConfig
from aegis.db import Store
from aegis.discovery.netif import detect_local_network
from aegis.domain import DeviceStatus, fmt_ts
from aegis.healthcheck import run_healthcheck
from aegis.logging_setup import configure_logging
from aegis.pipeline import Pipeline
from aegis.segmentation import SegmentationPolicy, load_policy, parse_policy

_INLINE_DEMO_POLICY: dict[str, Any] = {
    "placement": {
        "iot.*": ["iot"],
        "server.*": ["servers"],
        "client.*": ["trusted", "guest"],
        "printer": ["trusted", "iot"],
        "infra.*": ["*"],
    },
    "rules": [
        {
            "name": "iot-cannot-reach-nas",
            "description": "IoT devices must never reach NAS storage or management ports.",
            "from": ["iot"],
            "to": {"category": "server.nas"},
            "ports": [22, 80, 443, 445, 548, 2049, 5000, 5001],
            "icmp": True,
            "expect": "deny",
            "severity": "critical",
        },
        {
            "name": "trusted-smb-to-nas",
            "description": "Trusted workstations should reach NAS SMB file sharing.",
            "from": ["trusted"],
            "to": {"category": "server.nas"},
            "ports": [445],
            "expect": "allow",
            "severity": "high",
        },
        {
            "name": "guest-isolated-from-lan",
            "description": "Guest VLAN must not reach internal VLANs.",
            "from": ["guest"],
            "to": {"zones": ["trusted", "servers", "iot"]},
            "ports": [22, 80, 443, 445, 554, 3389],
            "icmp": True,
            "expect": "deny",
            "severity": "critical",
        },
    ],
}


class DemoLabRunner:
    """Simulated multi-VLAN environment demonstrating inventory, rogue & VLAN checks."""

    _ARP_BY_ZONE: dict[str, list[list[str]]] = {
        "trusted": [
            ["192.168.10.1", "4c:5e:0c:10:00:01"],
            ["192.168.10.25", "00:14:22:aa:11:22"],
        ],
        "servers": [
            ["192.168.20.10", "00:11:32:aa:bb:cc"],
            ["192.168.20.88", "3c:ef:8c:99:88:77"],
        ],
        "iot": [
            ["192.168.30.15", "44:19:b6:01:02:03"],
        ],
        "guest": [
            ["192.168.40.55", "da:a1:19:44:55:66"],
        ],
    }

    _MDNS_BY_ZONE: dict[str, list[dict[str, Any]]] = {
        "trusted": [
            {
                "ip": "192.168.10.1",
                "hostnames": ["gw-mikrotik"],
                "services": [],
            },
            {
                "ip": "192.168.10.25",
                "hostnames": ["desktop-office"],
                "services": [
                    {
                        "instance": "desktop-office",
                        "service_type": "_workstation._tcp",
                        "hostname": "desktop-office",
                        "port": 9,
                        "txt": {},
                    }
                ],
            },
        ],
        "servers": [
            {
                "ip": "192.168.20.10",
                "hostnames": ["diskstation"],
                "services": [
                    {
                        "instance": "diskstation",
                        "service_type": "_smb._tcp",
                        "hostname": "diskstation",
                        "port": 445,
                        "txt": {},
                    }
                ],
            },
            {
                "ip": "192.168.20.88",
                "hostnames": ["ipcam-misplaced"],
                "services": [
                    {
                        "instance": "MisplacedCam",
                        "service_type": "_rtsp._tcp",
                        "hostname": "ipcam-misplaced",
                        "port": 554,
                        "txt": {},
                    }
                ],
            },
        ],
        "iot": [
            {
                "ip": "192.168.30.15",
                "hostnames": ["ipcam-garden"],
                "services": [
                    {
                        "instance": "GardenCam",
                        "service_type": "_rtsp._tcp",
                        "hostname": "ipcam-garden",
                        "port": 554,
                        "txt": {},
                    }
                ],
            }
        ],
        "guest": [
            {
                "ip": "192.168.40.55",
                "hostnames": ["guest-iphone"],
                "services": [],
            }
        ],
    }

    _OPEN_PORTS: dict[str, set[int]] = {
        "192.168.10.25": {3389},
        "192.168.20.10": {445, 5000},
        "192.168.20.88": {554},
        "192.168.30.15": {554},
        "192.168.40.55": {62078},
    }

    def run(self, zone: ZoneConfig, task: dict[str, Any], timeout: float = 300.0) -> dict[str, Any]:
        op = task["op"]
        if op == "arp_scan":
            return {"replies": self._ARP_BY_ZONE.get(zone.name, [])}
        if op == "mdns_browse":
            return {"hosts": self._MDNS_BY_ZONE.get(zone.name, [])}
        if op == "ssdp_discover":
            if zone.name == "trusted":
                return {
                    "hosts": [
                        {
                            "ip": "192.168.10.1",
                            "services": [
                                {
                                    "st": "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                                    "server": "MikroTik RouterOS UPnP/1.0",
                                }
                            ],
                        }
                    ]
                }
            if zone.name == "servers":
                return {
                    "hosts": [
                        {
                            "ip": "192.168.20.10",
                            "services": [
                                {
                                    "st": "upnp:rootdevice",
                                    "server": "Synology/DSM UPnP/1.0",
                                }
                            ],
                        }
                    ]
                }
            return {"hosts": []}
        if op == "netbios_query":
            return {"hosts": []}
        if op == "tcp_probe":
            results: list[dict[str, Any]] = []
            for ip, port in task["targets"]:
                port = int(port)
                state = "filtered"
                open_set = self._OPEN_PORTS.get(ip, set())
                if port in open_set:
                    if zone.name == "servers" and ip.startswith("192.168.20."):
                        state = "open"
                    elif zone.name == "trusted" and (ip.startswith("192.168.10.") or (ip == "192.168.20.10" and port == 445)):
                        state = "open"
                    elif zone.name == "iot" and (ip.startswith("192.168.30.") or ip == "192.168.20.10"):
                        # Simulate a firewall leak where IoT VLAN reaches the NAS
                        state = "open"
                    elif zone.name == "guest" and ip.startswith("192.168.40."):
                        state = "open"
                results.append({"ip": ip, "port": port, "state": state})
            return {"results": results}
        if op == "icmp_probe":
            return {
                "results": [
                    {
                        "ip": ip,
                        "state": "reply" if (zone.name == "iot" and ip == "192.168.20.10") else "timeout",
                    }
                    for ip in task["targets"]
                ]
            }
        raise AssertionError(f"unsupported demo operation {op!r}")


def _load_demo_policy(known_zones: set[str]) -> SegmentationPolicy:
    example_policy = Path("config/policy.example.toml")
    if example_policy.is_file():
        return load_policy(example_policy, known_zones=known_zones)
    return parse_policy(_INLINE_DEMO_POLICY, known_zones=known_zones)


def build_demo_pipeline(store: Store, *, port: int = 8088) -> Pipeline:
    """Create a populated multi-VLAN demo pipeline (no real network traffic)."""
    cfg = AppConfig(
        zones=[
            ZoneConfig(
                name="trusted",
                vlan=10,
                interface="eth0.10",
                subnet=ipaddress.IPv4Network("192.168.10.0/24"),
                gateway="192.168.10.1",
                sensitive=True,
                passive=False,
            ),
            ZoneConfig(
                name="servers",
                vlan=20,
                interface="eth0.20",
                subnet=ipaddress.IPv4Network("192.168.20.0/24"),
                gateway="192.168.20.1",
                sensitive=True,
                passive=False,
            ),
            ZoneConfig(
                name="iot",
                vlan=30,
                interface="eth0.30",
                subnet=ipaddress.IPv4Network("192.168.30.0/24"),
                gateway="192.168.30.1",
                passive=False,
            ),
            ZoneConfig(
                name="guest",
                vlan=40,
                interface="eth0.40",
                subnet=ipaddress.IPv4Network("192.168.40.0/24"),
                gateway="192.168.40.1",
                expect_randomized_macs=True,
                passive=False,
            ),
        ],
        alerting=AlertingConfig(cooldown_seconds=3600.0),
        api=ApiConfig(bind="127.0.0.1", port=port),
    )
    policy = _load_demo_policy(set(cfg.zone_names()))
    pipeline = Pipeline(store, cfg, runner=DemoLabRunner(), policy=policy)
    pipeline.full_scan()

    # Mark baseline infrastructure/workstation/NAS as approved; leave cameras/guest as new.
    for mac, critical in (
        ("4c:5e:0c:10:00:01", True),
        ("00:14:22:aa:11:22", False),
        ("00:11:32:aa:bb:cc", True),
    ):
        dev = store.get_device(mac)
        if dev is not None:
            dev.status = DeviceStatus.APPROVED
            dev.critical = critical
            store.save_device(dev)

    pipeline.check_segmentation()
    return pipeline


def build_live_windows_pipeline(
    store: Store,
    local_ip: str,
    subnet: ipaddress.IPv4Network,
    gateway: str | None,
    *,
    port: int = 8088,
) -> Pipeline:
    """Create a pipeline targeting the active local Windows subnet (agentless)."""
    cfg = AppConfig(
        zones=[
            ZoneConfig(
                name="lan",
                interface=local_ip,
                subnet=subnet,
                gateway=gateway,
                passive=False,
            )
        ],
        scan=ScanConfig(
            arp_timeout=1.0,
            mdns_timeout=2.5,
            port_timeout=0.6,
            port_concurrency=64,
        ),
        api=ApiConfig(bind="127.0.0.1", port=port),
    )
    pipeline = Pipeline(store, cfg)
    pipeline.full_scan()
    return pipeline


def _print_summary(pipeline: Pipeline) -> None:
    devices = pipeline.store.list_devices()
    alerts = pipeline.store.list_alerts(limit=20)
    print("\n=== Discovered Devices ===")
    if not devices:
        print("  (no devices discovered)")
    else:
        print(f"  {'ZONE':<8} {'IP':<15} {'MAC':<17} {'CATEGORY':<20} {'STATUS':<9} NAME")
        print(f"  {'-'*8} {'-'*15} {'-'*17} {'-'*20} {'-'*9} {'-'*24}")
        for d in devices:
            name = d.hostname or d.vendor or "-"
            cat = f"{d.effective_category} ({int(d.effective_confidence * 100)}%)"
            print(
                f"  {(d.last_zone or '-'):<8} {(d.last_ip or '-'):<15} {d.mac:<17} "
                f"{cat:<20} {d.status.value:<9} {name}"
            )

    print("\n=== Recent Alerts ===")
    if not alerts:
        print("  (none)")
    else:
        for a in alerts:
            print(f"  [{a.severity.name:<8}] {a.type.value:<23} {fmt_ts(a.ts)}  {a.message}")

    seg = pipeline.store.latest_seg_run()
    if seg is not None:
        print(
            f"\n=== VLAN Segmentation Check ===\n"
            f"  Probes: {seg.total} | Violations: {seg.violations} | Inconclusive: {seg.inconclusive}"
        )


def _start_api_with_fallback(pipeline: Pipeline) -> ApiServer:
    try:
        server = ApiServer(pipeline)
    except OSError:
        pipeline.config.api.port = 0
        server = ApiServer(pipeline)
    server.start_background()
    return server


def _run_interactive_menu(detected: tuple[str, ipaddress.IPv4Network, str | None] | None) -> str:
    print("============================================================")
    print("  AegisSentinel - Windows Quick Launcher")
    print("============================================================")
    if detected:
        ip, subnet, gw = detected
        print(f"  Detected local network: {ip} in {subnet} (gateway: {gw or '-'})")
    else:
        print("  Detected local network: none")
    print()
    print("  [1] Demo Mode (Recommended first test)")
    print("      Simulated multi-VLAN LAN (Camera, NAS, Router, Misplaced &")
    print("      IoT->NAS segmentation violation) + Web Dashboard")
    print("  [2] Live Local LAN Scan + Web Dashboard")
    print("      Scans your active Windows network (ARP cache + mDNS + TCP)")
    print("  [3] Run Automated Unit Tests")
    print("  [4] Run System Healthcheck")
    print()
    choice = input("Select an option [1/2/3/4] (default 1): ").strip()
    mapping = {"": "demo", "1": "demo", "2": "live", "3": "tests", "4": "healthcheck"}
    return mapping.get(choice, "demo")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="AegisSentinel Windows Quick Launcher")
    ap.add_argument(
        "--mode", choices=["demo", "live", "tests", "healthcheck"], help="Run mode"
    )
    ap.add_argument("--port", type=int, default=8088, help="Dashboard HTTP port")
    ap.add_argument("--db", default=None, help="SQLite database path (or ':memory:')")
    ap.add_argument("--no-browser", action="store_true", help="Do not open web browser")
    ap.add_argument("--one-shot", action="store_true", help="Print summary and exit immediately")
    args = ap.parse_args(argv)

    configure_logging("WARNING", "text")
    detected = detect_local_network()
    mode = args.mode or _run_interactive_menu(detected)

    if mode == "tests":
        suite = unittest.defaultTestLoader.discover("tests")
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    if mode == "healthcheck":
        healthy, items = run_healthcheck()
        print()
        for item in items:
            print(f"  [{item.status.upper():<4}] {item.name:<22} {item.detail}")
        print(f"\n  Overall status: {'HEALTHY' if healthy else 'UNHEALTHY'}")
        return 0 if healthy else 1

    if args.db is not None:
        db_path: str | Path = args.db
    elif mode == "demo":
        db_path = ":memory:"
    else:
        db_path = Path("data/windows-live.db")

    store = Store(db_path)
    api: ApiServer | None = None
    try:
        if mode == "demo":
            print("\nRunning simulated multi-VLAN discovery & segmentation checks...")
            pipeline = build_demo_pipeline(store, port=args.port)
        else:
            if detected is None:
                print(
                    "Could not detect an active Windows IPv4 network. Run Demo Mode instead.",
                    file=sys.stderr,
                )
                return 1
            local_ip, subnet, gw = detected
            print(f"\nScanning local network {subnet} from {local_ip} (no Npcap required)...")
            pipeline = build_live_windows_pipeline(store, local_ip, subnet, gw, port=args.port)

        _print_summary(pipeline)
        if args.one_shot:
            return 0

        api = _start_api_with_fallback(pipeline)
        url = f"http://127.0.0.1:{api.port}/"
        print(f"\nWeb Dashboard running at: {url}")
        print("Press Ctrl+C in this window to stop.")
        if not args.no_browser:
            webbrowser.open(url)
        stop = threading.Event()
        try:
            while not stop.is_set():
                stop.wait(1.0)
        except KeyboardInterrupt:
            print("\nShutting down...")
        return 0
    finally:
        if api is not None:
            api.stop()
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
