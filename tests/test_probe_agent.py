from __future__ import annotations

import ipaddress
import json
import unittest
from unittest.mock import patch

from aegis.config import ConfigError, ZoneConfig, parse_config
from aegis.probe_agent import ProbeAgentServer
from aegis.runner import RunnerError, ZoneRunner


class ProbeAgentTests(unittest.TestCase):
    def test_zone_remote_validation(self) -> None:
        cfg = parse_config({
            "zones": [
                {
                    "name": "iot",
                    "subnet": "192.168.30.0/24",
                    "interface": "eth0",
                    "remote_url": "http://192.168.30.250:8099/",
                    "remote_token": "tok-iot",
                }
            ]
        })
        self.assertEqual(cfg.zone("iot").remote_url, "http://192.168.30.250:8099")

        with self.assertRaises(ConfigError):
            parse_config({
                "zones": [
                    {
                        "name": "bad",
                        "subnet": "192.168.30.0/24",
                        "interface": "eth0",
                        "netns": "ns1",
                        "remote_url": "http://192.168.30.250:8099",
                    }
                ]
            })

    def test_probe_agent_auth_dispatch_and_remote_runner(self) -> None:
        with self.assertRaises(ConfigError):
            ProbeAgentServer("127.0.0.1", 0, token="")

        agent = ProbeAgentServer("127.0.0.1", 0, token="agent-secret")
        try:
            st_h, _, b_h = agent.request("GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(json.loads(b_h)["role"], "probe-agent")

            st_unauth, _, _ = agent.request(
                "POST", "/task", body=json.dumps({"op": "info", "interface": "eth0"}).encode("utf-8")
            )
            self.assertEqual(st_unauth, 401)

            st_ok, _, b_ok = agent.request(
                "POST",
                "/task",
                headers={"Authorization": "Bearer agent-secret", "Content-Type": "application/json"},
                body=json.dumps({"op": "info", "interface": "127.0.0.1"}).encode("utf-8"),
            )
            self.assertEqual(st_ok, 200)
            payload = json.loads(b_ok)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["result"]["ip"], "127.0.0.1")

            st_err, _, b_err = agent.request(
                "POST",
                "/task",
                headers={"Authorization": "Bearer agent-secret", "Content-Type": "application/json"},
                body=json.dumps({"op": "does_not_exist"}).encode("utf-8"),
            )
            self.assertEqual(st_err, 200)
            self.assertFalse(json.loads(b_err)["ok"])
        finally:
            agent.stop()

        # Test ZoneRunner routing to remote_url via mocked urlopen
        zone = ZoneConfig(
            name="iot",
            subnet=ipaddress.IPv4Network("192.168.30.0/24"),
            interface="eth0",
            remote_url="http://192.168.30.250:8099",
            remote_token="agent-secret",
        )
        runner = ZoneRunner()

        class _FakeResp:
            def __init__(self, body: dict[str, object]) -> None:
                self._raw = json.dumps(body).encode("utf-8")

            def read(self) -> bytes:
                return self._raw

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        with patch(
            "aegis.runner.urllib.request.urlopen",
            return_value=_FakeResp({"ok": True, "result": {"replies": [["192.168.30.15", "44:19:b6:01:02:03"]]}}),
        ):
            res = runner.run(zone, {"op": "arp_scan", "interface": "eth0", "subnet": "192.168.30.0/24"})
            self.assertEqual(res["replies"], [["192.168.30.15", "44:19:b6:01:02:03"]])

        with patch(
            "aegis.runner.urllib.request.urlopen",
            return_value=_FakeResp({"ok": False, "error": "TaskError: boom"}),
        ):
            with self.assertRaises(RunnerError):
                runner.run(zone, {"op": "arp_scan"})


if __name__ == "__main__":
    unittest.main()
