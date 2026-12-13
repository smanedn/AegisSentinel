from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from aegis import cli
from aegis.api import ApiServer
from aegis.config import ApiConfig, AppConfig
from aegis.db import SegResult, Store
from aegis.detection import export_baseline, import_baseline
from aegis.domain import (
    Alert,
    AlertType,
    Device,
    DeviceStatus,
    Observation,
    Severity,
    Source,
)
from aegis.pipeline import Pipeline


class HistoryRetentionBaselineTests(unittest.TestCase):
    def test_db_prune_retention(self) -> None:
        store = Store(":memory:")
        try:
            now_ts = 100 * 86400.0
            old_ts = now_ts - (40 * 86400.0)
            fresh_ts = now_ts - (5 * 86400.0)

            store.add_observation(
                Observation("00:11:22:33:44:55", "192.168.10.5", "trusted", Source.ARP_ACTIVE, old_ts)
            )
            store.add_observation(
                Observation("00:11:22:33:44:55", "192.168.10.5", "trusted", Source.ARP_ACTIVE, fresh_ts)
            )

            a_old_ack = store.add_alert(
                Alert(AlertType.NEW_DEVICE, Severity.MEDIUM, "old ack", "fp:1", old_ts, acknowledged=True)
            )
            store.ack_alert(a_old_ack)
            store.add_alert(
                Alert(AlertType.NEW_DEVICE, Severity.MEDIUM, "old unacked", "fp:2", old_ts, acknowledged=False)
            )
            store.add_alert(
                Alert(AlertType.NEW_DEVICE, Severity.MEDIUM, "fresh ack", "fp:3", fresh_ts, acknowledged=True)
            )

            r_old = store.create_seg_run(old_ts)
            store.add_seg_results(
                r_old,
                [SegResult("r", "iot", "192.168.20.10", "tcp", 445, "deny", "filtered", "blocked", False)],
            )
            store.finish_seg_run(r_old, old_ts + 1.0, 1, 0, 0)

            r_new = store.create_seg_run(fresh_ts)
            store.add_seg_results(
                r_new,
                [SegResult("r", "iot", "192.168.20.10", "tcp", 445, "deny", "open", "reachable", True)],
            )
            store.finish_seg_run(r_new, fresh_ts + 1.0, 1, 1, 0)

            counts = store.prune_all(30, now_ts=now_ts)
            self.assertEqual(counts, {"observations": 1, "seg_runs": 1, "alerts": 1})
            self.assertEqual(len(store.observations_for("00:11:22:33:44:55")), 1)
            self.assertEqual(len(store.list_alerts()), 2)  # old unacked + fresh ack preserved
            self.assertEqual([r.id for r in store.list_seg_runs()], [r_new])
            self.assertEqual(store.seg_results(r_old), [])
        finally:
            store.close()

    def test_segmentation_history_and_diff_endpoint(self) -> None:
        store = Store(":memory:")
        try:
            r1 = store.create_seg_run(100.0)
            store.add_seg_results(
                r1,
                [
                    SegResult("iot-no-nas", "iot", "192.168.20.10", "tcp", 445, "deny", "open", "reachable", True),
                    SegResult("iot-no-nas", "iot", "192.168.20.10", "tcp", 5000, "deny", "filtered", "blocked", False),
                ],
            )
            store.finish_seg_run(r1, 101.0, 2, 1, 0)

            r2 = store.create_seg_run(200.0)
            store.add_seg_results(
                r2,
                [
                    SegResult("iot-no-nas", "iot", "192.168.20.10", "tcp", 445, "deny", "filtered", "blocked", False),
                    SegResult("iot-no-nas", "iot", "192.168.20.10", "tcp", 5000, "deny", "open", "reachable", True),
                ],
            )
            store.finish_seg_run(r2, 201.0, 2, 1, 0)

            cfg = AppConfig(api=ApiConfig(bind="127.0.0.1", port=0, token="tok"))
            api = ApiServer(Pipeline(store, cfg))
            try:
                st, _, body = api.request(
                    "GET", "/api/segmentation/history?limit=5", headers={"Authorization": "Bearer tok"}
                )
                self.assertEqual(st, 200)
                data = json.loads(body.decode("utf-8"))
                self.assertEqual([r["id"] for r in data["runs"]], [r2, r1])
                self.assertEqual(data["diff"]["new_violations"][0]["port"], 5000)
                self.assertEqual(data["diff"]["resolved_violations"][0]["port"], 445)
            finally:
                api.stop()
        finally:
            store.close()

    def test_portable_baseline_export_import_and_cli(self) -> None:
        src_store = Store(":memory:")
        dst_store = Store(":memory:")
        try:
            src_store.save_device(
                Device(
                    mac="00:11:32:aa:bb:cc",
                    first_seen=10.0,
                    last_seen=20.0,
                    vendor="Synology",
                    hostname="diskstation",
                    status=DeviceStatus.APPROVED,
                    category_override="server.nas",
                    owner="Infra",
                    critical=True,
                )
            )
            src_store.save_device(
                Device(mac="aa:bb:cc:dd:ee:02", first_seen=10.0, last_seen=20.0, status=DeviceStatus.NEW)
            )
            exported = export_baseline(src_store)
            self.assertEqual(len(exported["devices"]), 1)

            res = import_baseline(dst_store, exported, ts=500.0)
            self.assertEqual(res, {"created": 1, "updated": 0})
            imported = dst_store.get_device("00:11:32:aa:bb:cc")
            assert imported is not None
            self.assertEqual(imported.status, DeviceStatus.APPROVED)
            self.assertEqual(imported.category_override, "server.nas")
            self.assertEqual(imported.owner, "Infra")
            self.assertTrue(imported.critical)
        finally:
            src_store.close()
            dst_store.close()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "aegis.db"
            cfg_path = tmp_dir / "aegis.toml"
            base_path = tmp_dir / "baseline.json"
            cfg_path.write_text(f'database = "{db_path.as_posix()}"\n', encoding="utf-8")

            s = Store(db_path)
            try:
                s.save_device(
                    Device(
                        mac="00:11:32:aa:bb:cc",
                        first_seen=10.0,
                        last_seen=20.0,
                        status=DeviceStatus.APPROVED,
                        critical=True,
                    )
                )
            finally:
                s.close()

            self.assertEqual(
                cli.main(["-c", str(cfg_path), "baseline", "export", "-o", str(base_path)]), 0
            )
            self.assertEqual(
                cli.main(["-c", str(cfg_path), "baseline", "import", str(base_path)]), 0
            )
            self.assertEqual(cli.main(["-c", str(cfg_path), "db", "prune", "--days", "30"]), 0)


if __name__ == "__main__":
    unittest.main()
