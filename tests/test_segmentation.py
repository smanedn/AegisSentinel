from __future__ import annotations

import ipaddress
import unittest
from typing import Any

from aegis.config import AppConfig, ZoneConfig
from aegis.db import Store
from aegis.discovery.icmp import IcmpState
from aegis.discovery.portprobe import PortState
from aegis.domain import AlertType, Device, DeviceStatus
from aegis.segmentation import (
    PolicyError,
    SegmentationChecker,
    check_placement,
    evaluate_icmp_probe,
    evaluate_tcp_probe,
    parse_policy,
    setup_zone,
    teardown_zone,
)


class FakeRunner:
    def __init__(self, tcp_states: dict[tuple[str, str, int], str], icmp_states: dict[tuple[str, str], str]) -> None:
        self.tcp_states = tcp_states
        self.icmp_states = icmp_states

    def run(self, zone: ZoneConfig, task: dict[str, Any], timeout: float = 300.0) -> dict[str, Any]:
        op = task["op"]
        if op == "tcp_probe":
            return {
                "results": [
                    {
                        "ip": ip,
                        "port": port,
                        "state": self.tcp_states.get((zone.name, ip, int(port)), "filtered"),
                    }
                    for ip, port in task["targets"]
                ]
            }
        if op == "icmp_probe":
            return {
                "results": [
                    {
                        "ip": ip,
                        "state": self.icmp_states.get((zone.name, ip), "timeout"),
                    }
                    for ip in task["targets"]
                ]
            }
        raise AssertionError(f"unexpected op {op}")


class SegmentationTests(unittest.TestCase):
    def _config(self) -> AppConfig:
        return AppConfig(
            zones=[
                ZoneConfig(
                    name="trusted",
                    subnet=ipaddress.IPv4Network("192.168.10.0/24"),
                    interface="eth0.10",
                    vlan=10,
                    parent="eth0",
                    netns="aegis-trusted",
                    probe_ip="192.168.10.250/24",
                    gateway="192.168.10.1",
                ),
                ZoneConfig(
                    name="servers",
                    subnet=ipaddress.IPv4Network("192.168.20.0/24"),
                    interface="eth0.20",
                    vlan=20,
                    parent="eth0",
                    netns="aegis-servers",
                    probe_ip="192.168.20.250/24",
                    gateway="192.168.20.1",
                    sensitive=True,
                ),
                ZoneConfig(
                    name="iot",
                    subnet=ipaddress.IPv4Network("192.168.30.0/24"),
                    interface="eth0.30",
                    vlan=30,
                    parent="eth0",
                    netns="aegis-iot",
                    probe_ip="192.168.30.250/24",
                    gateway="192.168.30.1",
                ),
            ]
        )

    def test_probe_truth_tables(self) -> None:
        self.assertEqual(evaluate_tcp_probe(PortState.OPEN, "deny"), ("reachable", True))
        self.assertEqual(evaluate_tcp_probe(PortState.CLOSED, "deny", firewall_rejects=False), ("reachable", True))
        self.assertEqual(evaluate_tcp_probe(PortState.CLOSED, "deny", firewall_rejects=True), ("blocked", False))
        self.assertEqual(evaluate_tcp_probe(PortState.FILTERED, "deny"), ("blocked", False))
        self.assertEqual(evaluate_tcp_probe(PortState.FILTERED, "allow"), ("blocked", True))
        self.assertEqual(evaluate_tcp_probe(PortState.ERROR, "deny"), ("inconclusive", False))

        self.assertEqual(evaluate_icmp_probe(IcmpState.REPLY, "deny"), ("reachable", True))
        self.assertEqual(evaluate_icmp_probe(IcmpState.TIMEOUT, "deny"), ("blocked", False))
        self.assertEqual(evaluate_icmp_probe(IcmpState.UNSUPPORTED, "deny"), ("inconclusive", False))

    def test_policy_validation_and_placement(self) -> None:
        policy = parse_policy(
            {
                "placement": {
                    "iot.*": ["iot"],
                    "server.*": ["servers"],
                    "infra.*": ["*"],
                },
                "rules": [
                    {
                        "name": "iot-no-nas",
                        "from": ["iot"],
                        "to": {"category": "server.nas"},
                        "ports": [445, 5000],
                        "icmp": True,
                        "expect": "deny",
                    },
                    {
                        "name": "trusted-smb-nas",
                        "from": ["trusted"],
                        "to": {"category": "server.nas"},
                        "ports": [445],
                        "expect": "allow",
                    },
                ],
            },
            known_zones={"trusted", "servers", "iot"},
        )
        zones = {z.name: z for z in self._config().zones}
        cam_in_servers = Device(
            mac="44:19:b6:01:02:03",
            first_seen=1.0,
            last_seen=1.0,
            category="iot.camera",
            last_ip="192.168.20.44",
            last_zone="servers",
            status=DeviceStatus.APPROVED,
        )
        gw_in_iot = Device(
            mac="4c:5e:0c:01:02:03",
            first_seen=1.0,
            last_seen=1.0,
            category="infra.router",
            last_ip="192.168.30.1",
            last_zone="iot",
        )
        alerts = check_placement([cam_in_servers, gw_in_iot], policy, zones, ts=100.0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].type, AlertType.MISPLACED_DEVICE)
        self.assertEqual(alerts[0].mac, "44:19:b6:01:02:03")

        with self.assertRaises(PolicyError):
            parse_policy({"rules": [{"name": "bad", "from": ["nope"], "to": {"ip": "1.2.3.4"}, "ports": [80]}]}, known_zones={"iot"})

    def test_segmentation_checker_pass_and_violation(self) -> None:
        cfg = self._config()
        policy = parse_policy(
            {
                "rules": [
                    {
                        "name": "iot-no-nas",
                        "from": ["iot"],
                        "to": {"category": "server.nas"},
                        "ports": [445, 5000],
                        "icmp": True,
                        "expect": "deny",
                    },
                    {
                        "name": "trusted-smb",
                        "from": ["trusted"],
                        "to": {"category": "server.nas"},
                        "ports": [445],
                        "expect": "allow",
                    },
                ]
            },
            known_zones=set(cfg.zone_names()),
        )
        store = Store(":memory:")
        try:
            nas = Device(
                mac="00:11:32:aa:bb:cc",
                first_seen=1.0,
                last_seen=10.0,
                vendor="Synology Incorporated",
                hostname="nas01",
                category="server.nas",
                confidence=0.95,
                status=DeviceStatus.APPROVED,
                last_ip="192.168.20.10",
                last_zone="servers",
            )
            store.save_device(nas)

            # 1. Compliant firewall: iot -> nas blocked, trusted -> nas:445 open
            ok_runner = FakeRunner(
                tcp_states={
                    ("iot", "192.168.20.10", 445): "filtered",
                    ("iot", "192.168.20.10", 5000): "filtered",
                    ("trusted", "192.168.20.10", 445): "open",
                },
                icmp_states={("iot", "192.168.20.10"): "timeout"},
            )
            run_ok, results_ok, alerts_ok = SegmentationChecker(store, cfg, ok_runner).run(policy)
            self.assertEqual(run_ok.total, 4)
            self.assertEqual(run_ok.violations, 0)
            self.assertEqual(alerts_ok, [])
            self.assertTrue(all(not r.violation for r in results_ok))

            # 2. Misconfigured firewall: iot can reach nas:445 and ICMP
            bad_runner = FakeRunner(
                tcp_states={
                    ("iot", "192.168.20.10", 445): "open",
                    ("iot", "192.168.20.10", 5000): "filtered",
                    ("trusted", "192.168.20.10", 445): "open",
                },
                icmp_states={("iot", "192.168.20.10"): "reply"},
            )
            run_bad, _results_bad, alerts_bad = SegmentationChecker(store, cfg, bad_runner).run(policy)
            self.assertEqual(run_bad.violations, 2)
            self.assertEqual(len(alerts_bad), 1)
            self.assertEqual(alerts_bad[0].type, AlertType.SEGMENTATION_VIOLATION)
            self.assertIn("445", alerts_bad[0].message)
        finally:
            store.close()

    def test_netns_dry_run_commands(self) -> None:
        cfg = self._config()
        iot = cfg.zone("iot")
        cmds = setup_zone(iot, dry_run=True)
        joined = [" ".join(c) for c in cmds]
        self.assertTrue(any("netns add aegis-iot" in c for c in joined))
        self.assertTrue(any("type vlan id 30" in c for c in joined))
        self.assertTrue(any("addr replace 192.168.30.250/24" in c for c in joined))
        self.assertTrue(any("route replace default via 192.168.30.1" in c for c in joined))
        self.assertEqual(teardown_zone(iot, dry_run=True), [["ip", "netns", "delete", "aegis-iot"]])


if __name__ == "__main__":
    unittest.main()
