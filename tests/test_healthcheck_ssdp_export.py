from __future__ import annotations

import ipaddress
import json
import unittest
from typing import Any

from aegis import cli
from aegis.api import ApiServer
from aegis.classify import Classifier
from aegis.config import AlertingConfig, ApiConfig, AppConfig, ZoneConfig
from aegis.db import SegResult, Store
from aegis.discovery.ssdp import parse_ssdp_response, short_ssdp_type
from aegis.domain import Alert, AlertType, Device, DeviceStatus, ServiceRecord, Severity
from aegis.export import (
    export_alerts_csv,
    export_devices_csv,
    render_html_report,
    render_prometheus_metrics,
)
from aegis.healthcheck import run_healthcheck
from aegis.pipeline import Pipeline
from aegis.segmentation import parse_policy, teardown_zone


class _SsdpFakeRunner:
    def run(self, zone: ZoneConfig, task: dict[str, Any], timeout: float = 300.0) -> dict[str, Any]:
        op = task["op"]
        if op == "arp_scan":
            return {"replies": [["192.168.10.1", "00:11:22:33:44:55"]]}
        if op == "mdns_browse":
            return {"hosts": []}
        if op == "ssdp_discover":
            return {
                "hosts": [
                    {
                        "ip": "192.168.10.1",
                        "services": [
                            {
                                "st": "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                                "usn": "uuid:gw-01::urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                                "server": "RouterOS/7.14 UPnP/1.0",
                            }
                        ],
                    }
                ]
            }
        if op == "tcp_probe":
            return {"results": []}
        if op == "netbios_query":
            return {"hosts": []}
        raise AssertionError(f"unexpected op {op}")


class HealthcheckSsdpExportTests(unittest.TestCase):
    def test_ssdp_parse_and_classification(self) -> None:
        raw = (
            b"HTTP/1.1 200 OK\r\n"
            b"CACHE-CONTROL: max-age=1800\r\n"
            b"LOCATION: http://192.168.10.1:1900/igd.xml\r\n"
            b"SERVER: RouterOS/7.14 UPnP/1.0\r\n"
            b"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            b"USN: uuid:gw-01::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
        )
        parsed = parse_ssdp_response(raw)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["st"], "urn:schemas-upnp-org:device:InternetGatewayDevice:1")
        self.assertEqual(
            short_ssdp_type(parsed["st"]),
            "upnp:device:InternetGatewayDevice",
        )
        self.assertIsNone(parse_ssdp_response(b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n"))

        clf = Classifier.load()
        dev = Device(mac="aa:bb:cc:11:22:33", first_seen=1.0, last_seen=1.0)
        nas_cls = clf.classify(
            dev,
            [ServiceRecord("ssdp", "upnp:rootdevice", txt={"server": "Synology/DSM UPnP/1.0"})],
        )
        self.assertEqual(nas_cls.category, "server.nas")

        media_cls = clf.classify(
            dev,
            [ServiceRecord("ssdp", "upnp:device:MediaRenderer", txt={"st": "urn:schemas-upnp-org:device:MediaRenderer:1"})],
        )
        self.assertEqual(media_cls.category, "iot.media")

        # End-to-end Pipeline.enrich_zone ingesting SSDP
        store = Store(":memory:")
        try:
            cfg = AppConfig(
                zones=[
                    ZoneConfig(
                        name="trusted",
                        subnet=ipaddress.IPv4Network("192.168.10.0/24"),
                        interface="eth0.10",
                    )
                ]
            )
            pipeline = Pipeline(store, cfg, runner=_SsdpFakeRunner())
            pipeline.full_scan()
            gw = store.get_device("00:11:22:33:44:55")
            assert gw is not None
            self.assertEqual(gw.category, "infra.router")
            svcs = store.services_for("00:11:22:33:44:55")
            self.assertTrue(any(s.kind == "ssdp" and s.name == "upnp:device:InternetGatewayDevice" for s in svcs))
        finally:
            store.close()

    def test_export_csv_html_and_prometheus_metrics(self) -> None:
        store = Store(":memory:")
        try:
            store.save_device(
                Device(
                    mac="44:19:b6:01:02:03",
                    first_seen=100.0,
                    last_seen=200.0,
                    vendor="Hikvision",
                    hostname='<script>alert("xss")</script>',
                    category="iot.camera",
                    confidence=0.9,
                    status=DeviceStatus.NEW,
                    last_ip="192.168.30.15",
                    last_zone="iot",
                )
            )
            store.add_alert(
                Alert(
                    type=AlertType.NEW_DEVICE,
                    severity=Severity.MEDIUM,
                    message="New cam",
                    fingerprint="fp:1",
                    ts=200.0,
                    mac="44:19:b6:01:02:03",
                    zone="iot",
                )
            )
            rid = store.create_seg_run(200.0)
            store.add_seg_results(
                rid,
                [
                    SegResult(
                        rule="iot-no-nas",
                        src_zone="iot",
                        dst_ip="192.168.20.10",
                        protocol="tcp",
                        port=445,
                        expected="deny",
                        observed="open",
                        verdict="reachable",
                        violation=True,
                    )
                ],
            )
            store.finish_seg_run(rid, 201.0, 1, 1, 0)

            dev_csv = export_devices_csv(store)
            self.assertIn("44:19:b6:01:02:03,192.168.30.15,iot,Hikvision", dev_csv)
            alert_csv = export_alerts_csv(store)
            self.assertIn("NEW_DEVICE,iot,44:19:b6:01:02:03,false,New cam", alert_csv)

            metrics = render_prometheus_metrics(store)
            self.assertIn('aegis_devices_total{zone="iot",category="iot.camera",status="new"} 1', metrics)
            self.assertIn("aegis_segmentation_violations_total 1", metrics)

            report = render_html_report(store)
            self.assertNotIn('<script>alert("xss")</script>', report)
            self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", report)

            cfg = AppConfig(api=ApiConfig(bind="127.0.0.1", port=0, token="tok"))
            api = ApiServer(Pipeline(store, cfg))
            try:
                st_csv, h_csv, b_csv = api.request(
                    "GET", "/api/export/devices.csv", headers={"Authorization": "Bearer tok"}
                )
                self.assertEqual(st_csv, 200)
                self.assertIn("text/csv", h_csv.get("content-type", ""))
                self.assertIn(b"44:19:b6:01:02:03", b_csv)

                st_rep, _, b_rep = api.request(
                    "GET", "/api/export/report.html", headers={"Authorization": "Bearer tok"}
                )
                self.assertEqual(st_rep, 200)
                self.assertIn(b"Audit Report", b_rep)

                st_m, _, b_m = api.request(
                    "GET", "/api/metrics", headers={"Authorization": "Bearer tok"}
                )
                self.assertEqual(st_m, 200)
                self.assertIn(b"aegis_segmentation_violations_total 1", b_m)
            finally:
                api.stop()
        finally:
            store.close()

    def test_api_hardening_and_netns_teardown_fixes(self) -> None:
        store = Store(":memory:")
        try:
            cfg = AppConfig(
                zones=[
                    ZoneConfig(
                        name="servers",
                        subnet=ipaddress.IPv4Network("192.168.20.0/24"),
                        interface="eth0.20",
                        sensitive=True,
                    ),
                    ZoneConfig(
                        name="iot",
                        subnet=ipaddress.IPv4Network("192.168.30.0/24"),
                        interface="eth1",
                        netns="aegis-raw-iface",
                    ),
                ],
                alerting=AlertingConfig(cooldown_seconds=0.0),
                api=ApiConfig(bind="127.0.0.1", port=0, token="tok"),
            )
            policy = parse_policy(
                {"placement": {"iot.*": ["iot"], "server.*": ["servers"]}},
                known_zones={"servers", "iot"},
            )
            store.save_device(
                Device(
                    mac="44:19:b6:aa:bb:cc",
                    first_seen=10.0,
                    last_seen=20.0,
                    category="unknown",
                    status=DeviceStatus.APPROVED,
                    last_ip="192.168.20.99",
                    last_zone="servers",
                )
            )
            store.add_alert(
                Alert(
                    type=AlertType.NEW_DEVICE,
                    severity=Severity.MEDIUM,
                    message="seen",
                    fingerprint="fp:seen",
                    ts=20.0,
                    mac="44:19:b6:aa:bb:cc",
                    zone="servers",
                )
            )

            api = ApiServer(Pipeline(store, cfg, policy=policy))
            try:
                hdrs = {"Authorization": "Bearer tok", "Content-Type": "application/json"}
                st_bad_lim, _, _ = api.request("GET", "/api/alerts?limit=abc", headers=hdrs)
                self.assertEqual(st_bad_lim, 400)

                st_bad_mac, _, _ = api.request("GET", "/api/alerts?mac=not-a-mac", headers=hdrs)
                self.assertEqual(st_bad_mac, 400)

                st_ok_mac, _, b_ok_mac = api.request(
                    "GET", "/api/alerts?mac=44-19-B6-AA-BB-CC", headers=hdrs
                )
                self.assertEqual(st_ok_mac, 200)
                self.assertEqual(len(json.loads(b_ok_mac)["alerts"]), 1)

                st_det, _, b_det = api.request("GET", "/api/devices/44:19:b6:aa:bb:cc", headers=hdrs)
                self.assertEqual(st_det, 200)
                self.assertIn("observations", json.loads(b_det))

                # Overriding category to iot.camera in servers zone must trigger MISPLACED_DEVICE
                st_patch, _, _ = api.request(
                    "PATCH",
                    "/api/devices/44:19:b6:aa:bb:cc",
                    headers=hdrs,
                    body=json.dumps({"category_override": "iot.camera"}).encode("utf-8"),
                )
                self.assertEqual(st_patch, 200)
                alerts = store.list_alerts(mac="44:19:b6:aa:bb:cc")
                self.assertTrue(any(a.type == AlertType.MISPLACED_DEVICE for a in alerts))

                # Full healthcheck endpoint
                st_hc, _, b_hc = api.request("GET", "/api/health?full=1", headers=hdrs)
                self.assertEqual(st_hc, 200)
                self.assertTrue(json.loads(b_hc)["healthy"])
            finally:
                api.stop()

            # Non-VLAN interface teardown returns link back to root netns (1) before netns delete
            cmds = teardown_zone(cfg.zone("iot"), dry_run=True)
            self.assertEqual(
                cmds,
                [
                    ["ip", "netns", "exec", "aegis-raw-iface", "ip", "link", "set", "eth1", "netns", "1"],
                    ["ip", "netns", "delete", "aegis-raw-iface"],
                ],
            )
        finally:
            store.close()

    def test_healthcheck_runner_and_cli(self) -> None:
        healthy, items = run_healthcheck()
        self.assertTrue(healthy, items)
        self.assertGreaterEqual(len(items), 8)
        self.assertEqual(cli.main(["healthcheck", "--json"]), 0)


if __name__ == "__main__":
    unittest.main()
