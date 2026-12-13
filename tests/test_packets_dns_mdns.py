from __future__ import annotations

import struct
import unittest

from aegis.discovery.dns import (
    CLASS_IN,
    TYPE_A,
    TYPE_PTR,
    TYPE_SRV,
    TYPE_TXT,
    DnsError,
    Record,
    SrvData,
    build_query,
    build_response,
    parse_message,
    Question,
)
from aegis.discovery.mdns import RecordCache
from aegis.discovery.packets import (
    ARP_REPLY,
    ARP_REQUEST,
    build_arp,
    build_arp_request,
    parse_arp_frame,
)


class PacketAndDnsTests(unittest.TestCase):
    def test_arp_request_and_reply_roundtrip(self) -> None:
        req = build_arp_request("aa:bb:cc:dd:ee:01", "192.168.10.5", "192.168.10.20")
        parsed_req = parse_arp_frame(req)
        self.assertIsNotNone(parsed_req)
        assert parsed_req is not None
        self.assertTrue(parsed_req.is_request)
        self.assertEqual(parsed_req.sender_mac, "aa:bb:cc:dd:ee:01")
        self.assertEqual(parsed_req.sender_ip, "192.168.10.5")
        self.assertEqual(parsed_req.target_ip, "192.168.10.20")
        self.assertIsNone(parsed_req.vlan)

        vlan_reply = build_arp(
            ARP_REPLY,
            "44:19:b6:01:02:03",
            "192.168.30.15",
            "aa:bb:cc:dd:ee:01",
            "192.168.10.5",
            vlan=30,
        )
        parsed_rep = parse_arp_frame(vlan_reply)
        self.assertIsNotNone(parsed_rep)
        assert parsed_rep is not None
        self.assertTrue(parsed_rep.is_reply)
        self.assertEqual(parsed_rep.vlan, 30)
        self.assertEqual(parsed_rep.sender_mac, "44:19:b6:01:02:03")

    def test_arp_probe_and_gratuitous(self) -> None:
        probe_frame = build_arp(
            ARP_REQUEST, "aa:bb:cc:dd:ee:99", "0.0.0.0", "00:00:00:00:00:00", "192.168.10.50"
        )
        probe = parse_arp_frame(probe_frame)
        assert probe is not None
        self.assertTrue(probe.is_probe)
        self.assertFalse(probe.is_gratuitous)

        grat_frame = build_arp(
            ARP_REPLY, "aa:bb:cc:dd:ee:99", "192.168.10.1", "ff:ff:ff:ff:ff:ff", "192.168.10.1"
        )
        grat = parse_arp_frame(grat_frame)
        assert grat is not None
        self.assertTrue(grat.is_gratuitous)

    def test_dns_roundtrip_and_pointer_loop_guard(self) -> None:
        qbytes = build_query([Question("_rtsp._tcp.local", TYPE_PTR)], msg_id=42)
        qmsg = parse_message(qbytes)
        self.assertFalse(qmsg.is_response)
        self.assertEqual(qmsg.questions[0].name, "_rtsp._tcp.local")

        raw_resp = build_response(
            answers=[
                Record("_rtsp._tcp.local", TYPE_PTR, CLASS_IN, 120, "Cam01._rtsp._tcp.local"),
                Record(
                    "Cam01._rtsp._tcp.local",
                    TYPE_SRV,
                    CLASS_IN,
                    120,
                    SrvData(0, 0, 554, "cam01.local"),
                ),
                Record(
                    "Cam01._rtsp._tcp.local",
                    TYPE_TXT,
                    CLASS_IN,
                    120,
                    {"model": "DS-2CD2043", "fw": "5.7"},
                ),
            ],
            additionals=[Record("cam01.local", TYPE_A, CLASS_IN, 120, "192.168.30.15")],
        )
        rmsg = parse_message(raw_resp)
        self.assertTrue(rmsg.is_response)

        cache = RecordCache()
        cache.add_message(rmsg, "192.168.30.15")
        hosts = cache.build_hosts()
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0].ip, "192.168.30.15")
        self.assertIn("cam01", hosts[0].hostnames)
        self.assertEqual(hosts[0].services[0].service_type, "_rtsp._tcp")
        self.assertEqual(hosts[0].services[0].port, 554)
        self.assertEqual(hosts[0].services[0].txt["model"], "DS-2CD2043")

        # Self-referential DNS compression pointer loop must raise DnsError
        loop_pkt = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
        with self.assertRaises(DnsError):
            parse_message(loop_pkt)


if __name__ == "__main__":
    unittest.main()
