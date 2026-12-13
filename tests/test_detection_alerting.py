from __future__ import annotations

import io
import ipaddress
import json
import unittest
from unittest.mock import MagicMock, patch

from aegis.alerting import AlertDispatcher, StdoutChannel, SyslogChannel, WebhookChannel
from aegis.config import AlertingConfig, DetectionConfig, ZoneConfig
from aegis.db import Store
from aegis.detection import (
    ArpAnomalyDetector,
    RogueDetector,
    is_learning,
    start_learning,
    stop_learning,
)
from aegis.discovery.packets import ARP_REPLY, ArpPacket
from aegis.domain import (
    Alert,
    AlertType,
    Classification,
    Device,
    DeviceStatus,
    Observation,
    Severity,
    Source,
)


class DetectionAndAlertingTests(unittest.TestCase):
    def _zone(self, name: str = "trusted", sensitive: bool = False, expect_rand: bool = False) -> ZoneConfig:
        return ZoneConfig(
            name=name,
            subnet=ipaddress.IPv4Network("192.168.10.0/24"),
            interface="eth0.10",
            gateway="192.168.10.1",
            sensitive=sensitive,
            expect_randomized_macs=expect_rand,
        )

    def test_baseline_learning_and_new_device(self) -> None:
        store = Store(":memory:")
        try:
            rogue = RogueDetector()
            zone = self._zone("servers", sensitive=True)

            start_learning(store, 3600.0, now_ts=1000.0)
            self.assertTrue(is_learning(store, ts=1500.0))

            d1 = Device(mac="00:11:32:00:00:01", first_seen=1100.0, last_seen=1100.0, last_ip="192.168.10.10")
            alerts = rogue.on_device_seen(store, zone, d1, is_new=True, ts=1100.0)
            self.assertEqual(alerts, [])
            self.assertEqual(d1.status, DeviceStatus.APPROVED)

            stop_learning(store)
            d2 = Device(mac="aa:bb:cc:00:00:02", first_seen=2000.0, last_seen=2000.0, last_ip="192.168.10.99")
            alerts2 = rogue.on_device_seen(store, zone, d2, is_new=True, ts=2000.0)
            self.assertEqual(len(alerts2), 1)
            self.assertEqual(alerts2[0].type, AlertType.NEW_DEVICE)
            self.assertEqual(alerts2[0].severity, Severity.HIGH)
        finally:
            store.close()

    def test_randomized_mac_rotation_and_rejected_device(self) -> None:
        store = Store(":memory:")
        try:
            rogue = RogueDetector()
            guest = self._zone("guest", expect_rand=True)
            old_phone = Device(
                mac="da:00:00:00:00:01",
                first_seen=100.0,
                last_seen=100.0,
                mac_randomized=True,
                hostname="lorenzo-iphone",
                status=DeviceStatus.APPROVED,
                last_zone="guest",
            )
            store.save_device(old_phone)

            rotated = Device(
                mac="de:00:00:00:00:02",
                first_seen=200.0,
                last_seen=200.0,
                mac_randomized=True,
                hostname="lorenzo-iphone",
                last_zone="guest",
            )
            alerts = rogue.on_device_seen(store, guest, rotated, is_new=True, ts=200.0)
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0].severity, Severity.INFO)
            self.assertEqual(alerts[0].details.get("rotated_from"), "da:00:00:00:00:01")

            bad = Device(
                mac="aa:aa:aa:aa:aa:aa",
                first_seen=10.0,
                last_seen=200.0,
                status=DeviceStatus.REJECTED,
            )
            rej_alerts = rogue.on_device_seen(store, guest, bad, is_new=False, ts=200.0)
            self.assertEqual(rej_alerts[0].type, AlertType.REJECTED_DEVICE_ACTIVE)
        finally:
            store.close()

    def test_arp_anomalies_and_fingerprint_change(self) -> None:
        store = Store(":memory:")
        try:
            det = ArpAnomalyDetector()
            cfg = DetectionConfig(max_ips_per_mac=3)
            zone = self._zone()

            # Header mismatch (unicast Ethernet src != ARP sender MAC)
            bad_pkt = ArpPacket(
                ARP_REPLY, "aa:00:00:00:00:01", "192.168.10.5",
                "ff:ff:ff:ff:ff:ff", "192.168.10.5",
                eth_src="b2:00:00:00:00:02", eth_dst="ff:ff:ff:ff:ff:ff",
            )
            self.assertEqual(det.check_packet_headers(bad_pkt, zone, 100.0)[0].type, AlertType.ARP_SPOOF_SUSPECT)

            # Gateway MAC pin + change
            gw_real = Observation("00:00:0c:00:00:01", "192.168.10.1", "trusted", Source.ARP_ACTIVE, 100.0)
            store.add_observation(gw_real)
            self.assertEqual(det.check_observation(store, cfg, zone, gw_real), [])

            gw_spoof = Observation("de:ad:be:ef:00:01", "192.168.10.1", "trusted", Source.ARP_PASSIVE, 105.0)
            store.add_observation(gw_spoof)
            gw_alerts = det.check_observation(store, cfg, zone, gw_spoof)
            self.assertEqual(gw_alerts[0].type, AlertType.ARP_SPOOF_SUSPECT)
            self.assertEqual(gw_alerts[0].severity, Severity.CRITICAL)

            # IP conflict
            o1 = Observation("11:11:11:11:11:11", "192.168.10.50", "trusted", Source.ARP_ACTIVE, 110.0)
            o2 = Observation("22:22:22:22:22:22", "192.168.10.50", "trusted", Source.ARP_PASSIVE, 115.0)
            store.add_observation(o1)
            store.add_observation(o2)
            conf_alerts = det.check_observation(store, cfg, zone, o2)
            self.assertTrue(any(a.type == AlertType.IP_CONFLICT for a in conf_alerts))

            # Fingerprint change (e.g. MAC cloned from printer to server)
            rogue = RogueDetector()
            approved = Device(
                mac="00:80:77:11:22:33",
                first_seen=1.0,
                last_seen=100.0,
                status=DeviceStatus.APPROVED,
            )
            fp_alert = rogue.check_fingerprint_change(
                cfg,
                approved,
                "printer",
                0.9,
                Classification("server.web", 0.85),
                200.0,
            )
            self.assertIsNotNone(fp_alert)
            assert fp_alert is not None
            self.assertEqual(fp_alert.type, AlertType.FINGERPRINT_CHANGE)
        finally:
            store.close()

    def test_dispatcher_cooldown_and_channels(self) -> None:
        received: list[dict[str, object]] = []

        class _DummyResp:
            def __enter__(self) -> _DummyResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def fake_urlopen(req: object, timeout: float = 10.0) -> _DummyResp:
            received.append(json.loads(req.data.decode("utf-8")))  # type: ignore[attr-defined]
            return _DummyResp()

        mock_sock = MagicMock()
        mock_sock_cm = MagicMock()
        mock_sock_cm.__enter__.return_value = mock_sock
        mock_sock_cm.__exit__.return_value = None

        store = Store(":memory:")
        try:
            buf = io.StringIO()
            dispatcher = AlertDispatcher(
                store,
                AlertingConfig(cooldown_seconds=600.0),
                channels=[
                    (Severity.INFO, StdoutChannel(fmt="json", stream=buf)),
                    (Severity.HIGH, WebhookChannel("http://127.0.0.1:9999/hook")),
                    (Severity.MEDIUM, SyslogChannel("127.0.0.1", 514, "udp")),
                ],
            )
            a1 = Alert(AlertType.NEW_DEVICE, Severity.HIGH, "new cam", "fp:cam", 100.0)
            a_dup = Alert(AlertType.NEW_DEVICE, Severity.HIGH, "new cam", "fp:cam", 200.0)
            a_after = Alert(AlertType.NEW_DEVICE, Severity.HIGH, "new cam", "fp:cam", 800.0)

            with (
                patch("aegis.alerting.channels.urllib.request.urlopen", side_effect=fake_urlopen),
                patch("aegis.alerting.channels.socket.socket", return_value=mock_sock_cm),
            ):
                self.assertTrue(dispatcher.emit(a1))
                self.assertFalse(dispatcher.emit(a_dup))
                self.assertTrue(dispatcher.emit(a_after))

            self.assertEqual(len(received), 2)
            self.assertEqual(len(buf.getvalue().strip().splitlines()), 2)
            self.assertEqual(mock_sock.sendto.call_count, 2)
            sent_payload = mock_sock.sendto.call_args_list[0].args[0]
            self.assertIn(b"aegis-sentinel:", sent_payload)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
