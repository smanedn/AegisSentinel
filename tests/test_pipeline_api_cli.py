from __future__ import annotations

import ipaddress
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from aegis import cli
from aegis.api import ApiServer
from aegis.config import AlertingConfig, ApiConfig, AppConfig, ZoneConfig
from aegis.db import Store
from aegis.pipeline import Pipeline
from aegis.segmentation import parse_policy


class FakeLabRunner:
    """Simulates a multi-VLAN network for end-to-end Pipeline, API, and CLI tests."""

    def __init__(self, *, iot_reaches_nas: bool = False) -> None:
        self.iot_reaches_nas = iot_reaches_nas

    def run(self, zone: ZoneConfig, task: dict[str, Any], timeout: float = 300.0) -> dict[str, Any]:
        op = task["op"]
        if op == "arp_scan":
            if zone.name == "servers":
                return {"replies": [["192.168.20.10", "00:11:32:aa:bb:cc"]]}
            if zone.name == "iot":
                return {"replies": [["192.168.30.15", "44:19:b6:01:02:03"]]}
            return {"replies": []}
        if op == "mdns_browse":
            if zone.name == "servers":
                return {
                    "hosts": [
                        {
                            "ip": "192.168.20.10",
                            "hostnames": ["nas01"],
                            "services": [
                                {
                                    "instance": "nas01",
                                    "service_type": "_smb._tcp",
                                    "hostname": "nas01",
                                    "port": 445,
                                    "txt": {},
                                }
                            ],
                        }
                    ]
                }
            if zone.name == "iot":
                return {
                    "hosts": [
                        {
                            "ip": "192.168.30.15",
                            "hostnames": ["ipcam-garage"],
                            "services": [
                                {
                                    "instance": "GarageCam",
                                    "service_type": "_rtsp._tcp",
                                    "hostname": "ipcam-garage",
                                    "port": 554,
                                    "txt": {},
                                }
                            ],
                        }
                    ]
                }
            return {"hosts": []}
        if op == "ssdp_discover":
            return {"hosts": []}
        if op == "netbios_query":
            return {"hosts": []}
        if op == "tcp_probe":
            out = []
            for ip, port in task["targets"]:
                port = int(port)
                state = "filtered"
                if ip == "192.168.20.10" and port in (445, 5000):
                    if zone.name == "servers" or (zone.name == "iot" and self.iot_reaches_nas):
                        state = "open"
                elif ip == "192.168.30.15" and port == 554 and zone.name == "iot":
                    state = "open"
                out.append({"ip": ip, "port": port, "state": state})
            return {"results": out}
        if op == "icmp_probe":
            return {
                "results": [
                    {
                        "ip": ip,
                        "state": "reply" if (zone.name == "iot" and self.iot_reaches_nas) else "timeout",
                    }
                    for ip in task["targets"]
                ]
            }
        raise AssertionError(f"unexpected op {op}")


class PipelineApiCliTests(unittest.TestCase):
    def _config(self, db_path: str | Path, token: str | None = "tok-123") -> AppConfig:
        return AppConfig(
            database=Path(db_path),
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
                    interface="eth0.30",
                ),
            ],
            alerting=AlertingConfig(cooldown_seconds=0.0),
            api=ApiConfig(bind="127.0.0.1", port=0, token=token),
        )

    def _policy(self) -> Any:
        return parse_policy(
            {
                "placement": {"iot.*": ["iot"], "server.*": ["servers"]},
                "rules": [
                    {
                        "name": "iot-no-nas",
                        "from": ["iot"],
                        "to": {"category": "server.nas"},
                        "ports": [445, 5000],
                        "icmp": True,
                        "expect": "deny",
                    }
                ],
            },
            known_zones={"servers", "iot"},
        )

    def test_end_to_end_pipeline_and_api(self) -> None:
        store = Store(":memory:")
        runner = FakeLabRunner(iot_reaches_nas=True)
        cfg = self._config(":memory:", token="secret-api-tok")
        pipeline = Pipeline(store, cfg, runner=runner, policy=self._policy())
        api = ApiServer(pipeline)
        try:
            summary = pipeline.full_scan()
            self.assertEqual(summary.devices_seen, 2)
            self.assertEqual(summary.new_devices, 2)

            nas = store.get_device("00:11:32:aa:bb:cc")
            cam = store.get_device("44:19:b6:01:02:03")
            assert nas is not None and cam is not None
            self.assertEqual(nas.category, "server.nas")
            self.assertEqual(cam.category, "iot.camera")

            # Unauthenticated request to /api/devices must be rejected
            status, _hdrs, _body = api.request("GET", "/api/devices")
            self.assertEqual(status, 401)

            def req(path: str, method: str = "GET", body: dict[str, Any] | None = None) -> Any:
                data = json.dumps(body).encode("utf-8") if body is not None else None
                st, _h, resp_body = api.request(
                    method,
                    path,
                    headers={
                        "Authorization": "Bearer secret-api-tok",
                        "Content-Type": "application/json",
                    },
                    body=data,
                )
                self.assertEqual(st, 200, resp_body.decode("utf-8", errors="replace"))
                return json.loads(resp_body.decode("utf-8"))

            # Dashboard HTML loads with query token and sets HttpOnly cookie
            st_dash, dash_hdrs, dash_body = api.request("GET", "/?token=secret-api-tok")
            self.assertEqual(st_dash, 200)
            self.assertIn("AegisSentinel", dash_body.decode("utf-8"))
            self.assertIn("aegis_token=", dash_hdrs.get("set-cookie", ""))

            devs = req("/api/devices")
            self.assertEqual(len(devs["devices"]), 2)

            patched = req("/api/devices/44:19:b6:01:02:03", method="PATCH", body={"status": "approved"})
            self.assertEqual(patched["device"]["status"], "approved")

            seg = req("/api/segmentation/check", method="POST", body={})
            self.assertEqual(seg["run"]["violations"], 3)

            latest = req("/api/segmentation/latest")
            self.assertEqual(latest["run"]["violations"], 3)

            alerts = req("/api/alerts?unacked=true")
            self.assertGreaterEqual(len(alerts["alerts"]), 1)
            aid = alerts["alerts"][0]["id"]
            ack = req(f"/api/alerts/{aid}/ack", method="POST", body={})
            self.assertTrue(ack["acknowledged"])
        finally:
            api.stop()
            store.close()

    def test_cli_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "aegis.db"
            pol_path = tmp_dir / "policy.toml"
            cfg_path = tmp_dir / "aegis.toml"

            pol_path.write_text(
                '\n[placement]\n"iot.*" = ["iot"]\n"server.*" = ["servers"]\n',
                encoding="utf-8",
            )
            cfg_path.write_text(
                "\n".join([
                    f'database = "{db_path.as_posix()}"',
                    f'policy_file = "{pol_path.as_posix()}"',
                    "",
                    "[[zones]]",
                    'name = "servers"',
                    'subnet = "192.168.20.0/24"',
                    'interface = "eth0.20"',
                    "sensitive = true",
                    "",
                    "[[zones]]",
                    'name = "iot"',
                    'subnet = "192.168.30.0/24"',
                    'interface = "eth0.30"',
                    "",
                ]),
                encoding="utf-8",
            )

            # Seed one device so CLI device/baseline/alert commands have data
            store = Store(db_path)
            try:
                cfg = self._config(db_path)
                p = Pipeline(store, cfg, runner=FakeLabRunner())
                p.full_scan()
            finally:
                store.close()

            self.assertEqual(cli.main(["-c", str(cfg_path), "devices", "list"]), 0)
            self.assertEqual(
                cli.main(["-c", str(cfg_path), "devices", "show", "44:19:b6:01:02:03"]), 0
            )
            self.assertEqual(
                cli.main(["-c", str(cfg_path), "devices", "approve", "44:19:b6:01:02:03"]), 0
            )
            self.assertEqual(cli.main(["-c", str(cfg_path), "baseline", "learn", "--duration", "1h"]), 0)
            self.assertEqual(cli.main(["-c", str(cfg_path), "baseline", "status"]), 0)
            self.assertEqual(cli.main(["-c", str(cfg_path), "baseline", "stop"]), 0)
            self.assertEqual(cli.main(["-c", str(cfg_path), "alerts", "list", "--unacked"]), 0)
            self.assertEqual(cli.main(["-c", str(cfg_path), "seg", "check"]), 0)
            self.assertEqual(cli.main(["oui", "lookup", "44:19:b6:aa:bb:cc"]), 0)


if __name__ == "__main__":
    unittest.main()
