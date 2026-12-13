from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from aegis.config import ConfigError, load_config, parse_config
from aegis.db import SegResult, Store
from aegis.domain import (
    Alert,
    AlertType,
    Device,
    DeviceStatus,
    Evidence,
    Observation,
    ServiceRecord,
    Severity,
    Source,
)


class ConfigAndDbTests(unittest.TestCase):
    def test_parse_config_and_validation(self) -> None:
        cfg = parse_config(
            {
                "zones": [
                    {
                        "name": "iot",
                        "subnet": "192.168.30.0/24",
                        "interface": "eth0.30",
                        "vlan": 30,
                        "parent": "eth0",
                        "netns": "aegis-iot",
                        "probe_ip": "192.168.30.250/24",
                        "gateway": "192.168.30.1",
                        "expect_randomized_macs": True,
                    }
                ],
                "alerting": {
                    "cooldown_seconds": 120,
                    "channels": [{"type": "stdout", "min_severity": "high"}],
                },
            }
        )
        self.assertEqual(cfg.zone("iot").vlan, 30)
        self.assertEqual(cfg.alerting.channels[0].min_severity, Severity.HIGH)

        with self.assertRaises(ConfigError):
            parse_config({"unknown_key": 1})

        with self.assertRaises(ConfigError):
            parse_config(
                {
                    "zones": [
                        {"name": "a", "subnet": "192.168.10.0/24", "interface": "eth0.10"},
                        {"name": "b", "subnet": "192.168.10.128/25", "interface": "eth0.11"},
                    ]
                }
            )

    def test_env_overrides_and_file_loading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "aegis.toml"
            cfg_path.write_text('database = "local.db"\n', encoding="utf-8")
            old = os.environ.get("AEGIS_API_TOKEN")
            os.environ["AEGIS_API_TOKEN"] = "secret-token"
            try:
                cfg = load_config(cfg_path)
            finally:
                if old is None:
                    os.environ.pop("AEGIS_API_TOKEN", None)
                else:
                    os.environ["AEGIS_API_TOKEN"] = old
            self.assertEqual(cfg.api.token, "secret-token")
            self.assertEqual(cfg.database, Path(tmp).resolve() / "local.db")

    def test_store_crud_and_segmentation_results(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "aegis.db"
            store = Store(db_path)
            try:
                dev = Device(
                    mac="00:11:32:aa:bb:cc",
                    first_seen=100.0,
                    last_seen=120.0,
                    vendor="Synology Incorporated",
                    hostname="diskstation",
                    category="server.nas",
                    confidence=0.95,
                    evidence=[Evidence("nas-vendor", "vendor", "Synology", "server.nas", 65)],
                    status=DeviceStatus.APPROVED,
                    last_ip="192.168.20.10",
                    last_zone="servers",
                )
                store.save_device(dev)
                loaded = store.get_device("00:11:32:aa:bb:cc")
                self.assertIsNotNone(loaded)
                assert loaded is not None
                self.assertEqual(loaded.category, "server.nas")
                self.assertEqual(loaded.evidence[0].rule, "nas-vendor")

                store.add_observation(
                    Observation("00:11:32:aa:bb:cc", "192.168.20.10", "servers", Source.ARP_ACTIVE, 120.0)
                )
                self.assertEqual(store.mac_for_ip("servers", "192.168.20.10"), "00:11:32:aa:bb:cc")

                store.upsert_service("00:11:32:aa:bb:cc", ServiceRecord("tcp", "tcp/445", 445), 120.0)
                store.upsert_service("00:11:32:aa:bb:cc", ServiceRecord("tcp", "tcp/5000", 5000), 120.0)
                store.remove_services("00:11:32:aa:bb:cc", "tcp", [("tcp/445", 445)])
                svcs = store.services_for("00:11:32:aa:bb:cc")
                self.assertEqual([s.port for s in svcs], [445])

                aid = store.add_alert(
                    Alert(
                        type=AlertType.NEW_DEVICE,
                        severity=Severity.MEDIUM,
                        message="test alert",
                        fingerprint="fp-1",
                        ts=120.0,
                        mac="00:11:32:aa:bb:cc",
                        zone="servers",
                    )
                )
                self.assertTrue(store.ack_alert(aid))
                self.assertEqual(store.list_alerts(unacknowledged_only=True), [])

                run_id = store.create_seg_run(200.0)
                store.add_seg_results(
                    run_id,
                    [
                        SegResult(
                            rule="iot-no-nas",
                            src_zone="iot",
                            dst_ip="192.168.20.10",
                            protocol="tcp",
                            port=445,
                            expected="deny",
                            observed="filtered",
                            verdict="blocked",
                            violation=False,
                        )
                    ],
                )
                store.finish_seg_run(run_id, 201.0, 1, 0, 0)
                latest = store.latest_seg_run()
                self.assertIsNotNone(latest)
                assert latest is not None
                self.assertEqual(latest.total, 1)
                self.assertEqual(store.seg_results(run_id)[0].observed, "filtered")
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
