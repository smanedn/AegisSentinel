from __future__ import annotations

import ipaddress
import struct
import unittest
from typing import Any

from aegis.classify import Classifier
from aegis.config import AlertingConfig, AppConfig, ZoneConfig
from aegis.db import Store
from aegis.discovery.dhcp_passive import (
    build_dhcp_request_payload,
    parse_dhcp_frame,
    parse_dhcp_payload,
)
from aegis.discovery.netbios import build_nbns_status_query, parse_nbns_status_response
from aegis.domain import Device, ServiceRecord
from aegis.pipeline import Pipeline


class _NbnsFakeRunner:
    def run(self, zone: ZoneConfig, task: dict[str, Any], timeout: float = 300.0) -> dict[str, Any]:
        op = task["op"]
        if op == "arp_scan":
            return {"replies": [["192.168.10.30", "00:14:22:11:22:33"]]}
        if op in ("mdns_browse", "ssdp_discover"):
            return {"hosts": []}
        if op == "netbios_query":
            return {
                "hosts": [
                    {
                        "ip": "192.168.10.30",
                        "hostname": "DESKTOP-WIN11",
                        "workgroup": "WORKGROUP",
                    }
                ]
            }
        if op == "tcp_probe":
            return {"results": []}
        raise AssertionError(f"unexpected op {op}")


class DhcpAndNetbiosTests(unittest.TestCase):
    def test_nbns_query_and_response_parsing(self) -> None:
        query = build_nbns_status_query(0x4242)
        self.assertEqual(struct.unpack_from("!HH", query, 0), (0x4242, 0x0000))

        # Synthetic NBSTAT response: header + 1 question + 1 answer (2 names + 6-byte MAC)
        qname = b"\x20CK" + b"AA" * 15 + b"\x00"
        name1 = b"DESKTOP-LAB01  " + bytes([0x00]) + struct.pack("!H", 0x0400)
        name2 = b"WORKGROUP      " + bytes([0x00]) + struct.pack("!H", 0x8400)
        mac_bytes = bytes.fromhex("001422aabbcc")
        rdata = bytes([2]) + name1 + name2 + mac_bytes + bytes(10)
        resp = (
            struct.pack("!HHHHHH", 0x4242, 0x8400, 1, 1, 0, 0)
            + qname
            + struct.pack("!HH", 0x0021, 0x0001)
            + b"\xc0\x0c"
            + struct.pack("!HHIH", 0x0021, 0x0001, 0, len(rdata))
            + rdata
        )
        comp, wg, mac = parse_nbns_status_response(resp)
        self.assertEqual(comp, "DESKTOP-LAB01")
        self.assertEqual(wg, "WORKGROUP")
        self.assertEqual(mac, "00:14:22:aa:bb:cc")

    def test_dhcp_payload_and_8021q_frame_parsing(self) -> None:
        payload = build_dhcp_request_payload(
            "da:a1:19:11:22:33",
            hostname="Galaxy-S24",
            vendor_class="android-dhcp-14",
            prl=[1, 3, 6, 15, 26, 28, 51, 58, 59, 43],
            requested_ip="192.168.40.77",
        )
        fp = parse_dhcp_payload(payload)
        self.assertIsNotNone(fp)
        assert fp is not None
        self.assertEqual(fp.mac, "da:a1:19:11:22:33")
        self.assertEqual(fp.hostname, "Galaxy-S24")
        self.assertEqual(fp.vendor_class, "android-dhcp-14")
        self.assertEqual(fp.requested_ip, "192.168.40.77")
        self.assertEqual(fp.prl, (1, 3, 6, 15, 26, 28, 51, 58, 59, 43))

        # Wrap inside Ethernet + 802.1Q (VLAN 40) + IPv4 + UDP (68 -> 67)
        udp_hdr = struct.pack("!HHHH", 68, 67, 8 + len(payload), 0)
        ip_total = 20 + len(udp_hdr) + len(payload)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, ip_total, 1, 0, 64, 17, 0, b"\x00\x00\x00\x00", b"\xff\xff\xff\xff"
        )
        eth = (
            b"\xff\xff\xff\xff\xff\xff"
            + bytes.fromhex("daa119112233")
            + struct.pack("!HHH", 0x8100, 40, 0x0800)
        )
        fp_vlan = parse_dhcp_frame(eth + ip_hdr + udp_hdr + payload)
        self.assertIsNotNone(fp_vlan)
        assert fp_vlan is not None
        self.assertEqual(fp_vlan.vlan, 40)
        self.assertEqual(fp_vlan.hostname, "Galaxy-S24")

    def test_dhcp_classification_and_pipeline_ingestion(self) -> None:
        clf = Classifier.load()
        ios_dev = Device(mac="de:11:22:33:44:55", first_seen=1.0, last_seen=1.0, mac_randomized=True)
        ios_cls = clf.classify(
            ios_dev,
            [ServiceRecord("dhcp", "dhcp", txt={"prl": "1,121,3,6,15,108,114,119,252"})],
        )
        self.assertEqual(ios_cls.category, "client.mobile")

        win_dev = Device(mac="00:1b:21:00:00:01", first_seen=1.0, last_seen=1.0)
        win_cls = clf.classify(
            win_dev,
            [ServiceRecord("dhcp", "dhcp", txt={"vendor_class": "MSFT 5.0"})],
        )
        self.assertEqual(win_cls.category, "client.workstation")

        iot_dev = Device(mac="a0:20:a6:00:00:01", first_seen=1.0, last_seen=1.0)
        iot_cls = clf.classify(
            iot_dev,
            [ServiceRecord("dhcp", "dhcp", txt={"vendor_class": "udhcp 1.35.0"})],
        )
        self.assertEqual(iot_cls.category, "iot.generic")

        store = Store(":memory:")
        try:
            zone = ZoneConfig(
                name="trusted",
                subnet=ipaddress.IPv4Network("192.168.10.0/24"),
                interface="eth0.10",
            )
            cfg = AppConfig(zones=[zone], alerting=AlertingConfig(cooldown_seconds=0.0))
            pipeline = Pipeline(store, cfg, runner=_NbnsFakeRunner())

            # Test NetBIOS enrichment via full_scan
            pipeline.full_scan()
            nb_dev = store.get_device("00:14:22:11:22:33")
            assert nb_dev is not None
            self.assertEqual(nb_dev.hostname, "DESKTOP-WIN11")
            self.assertEqual(nb_dev.category, "client.workstation")

            # Test DHCP fingerprint ingestion with no open ports
            fp = parse_dhcp_payload(
                build_dhcp_request_payload(
                    "de:00:11:22:33:44",
                    hostname="Pixel-8",
                    vendor_class="android-dhcp-14",
                    requested_ip="192.168.10.77",
                )
            )
            assert fp is not None
            alerts = pipeline.ingest_dhcp_fingerprint(zone, fp, ts=500.0)
            self.assertEqual(len(alerts), 1)
            mobile = store.get_device("de:00:11:22:33:44")
            assert mobile is not None
            self.assertEqual(mobile.hostname, "Pixel-8")
            self.assertEqual(mobile.category, "client.mobile")
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
