from __future__ import annotations

import io
import json
import unittest
from unittest.mock import patch

from aegis.config import ConfigError, parse_config
from aegis.db import Store
from aegis.integrations import MikroTikSource, OpnsenseSource
from aegis.pipeline import Pipeline


class _FakeHttpResp:
    def __init__(self, payload: object) -> None:
        self._data = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self) -> _FakeHttpResp:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class IntegrationsTests(unittest.TestCase):
    def test_router_config_validation(self) -> None:
        cfg = parse_config(
            {
                "zones": [
                    {"name": "iot", "subnet": "192.168.30.0/24", "interface": "eth0.30"}
                ],
                "routers": [
                    {
                        "name": "gw-opn",
                        "type": "opnsense",
                        "url": "https://192.168.1.1/",
                        "api_key": "k",
                        "api_secret": "s",
                        "verify_ssl": False,
                        "zone_map": {"igb2": "iot"},
                    }
                ],
            }
        )
        self.assertEqual(cfg.routers[0].url, "https://192.168.1.1")
        self.assertEqual(cfg.routers[0].zone_map["igb2"], "iot")

        with self.assertRaises(ConfigError):
            parse_config(
                {
                    "routers": [
                        {"name": "bad", "type": "opnsense", "url": "https://1.2.3.4"}
                    ]
                }
            )

    def test_opnsense_mikrotik_and_pipeline_sync(self) -> None:
        cfg = parse_config(
            {
                "zones": [
                    {"name": "servers", "subnet": "192.168.20.0/24", "interface": "eth0.20", "sensitive": True},
                    {"name": "iot", "subnet": "192.168.30.0/24", "interface": "eth0.30"},
                ],
                "routers": [
                    {
                        "name": "opn",
                        "type": "opnsense",
                        "url": "https://192.168.1.1",
                        "api_key": "key",
                        "api_secret": "sec",
                        "zone_map": {"vlan30": "iot"},
                    },
                    {
                        "name": "mt",
                        "type": "mikrotik",
                        "url": "https://192.168.1.2",
                        "username": "audit",
                        "password": "pw",
                    },
                ],
            }
        )

        def fake_urlopen(req: object, timeout: float = 15.0, context: object = None) -> _FakeHttpResp:
            url = req.full_url  # type: ignore[attr-defined]
            if url.endswith("/api/diagnostics/interface/getArp"):
                return _FakeHttpResp([
                    {"ip": "192.168.30.15", "mac": "44:19:b6:01:02:03", "intf": "vlan30", "hostname": ""},
                    {"ip": "192.168.30.255", "mac": "ff:ff:ff:ff:ff:ff", "intf": "vlan30"},
                ])
            if url.endswith("/api/dhcpv4/leases/searchLease"):
                return _FakeHttpResp({"rows": [{"mac": "44:19:b6:01:02:03", "hostname": "ipcam-porch"}]})
            if url.endswith("/rest/ip/arp"):
                return _FakeHttpResp([
                    {"address": "192.168.20.10", "mac-address": "00:11:32:AA:BB:CC", "interface": "bridge-srv"}
                ])
            if url.endswith("/rest/ip/dhcp-server/lease"):
                return _FakeHttpResp([
                    {"address": "192.168.20.10", "mac-address": "00:11:32:AA:BB:CC", "host-name": "diskstation"}
                ])
            raise AssertionError(f"unexpected URL {url}")

        store = Store(":memory:")
        try:
            pipeline = Pipeline(store, cfg)
            with patch("aegis.integrations.base.urllib.request.urlopen", side_effect=fake_urlopen):
                opn_entries = OpnsenseSource(cfg.routers[0]).fetch()
                self.assertEqual(len(opn_entries), 1)
                self.assertEqual(opn_entries[0].hostname, "ipcam-porch")

                mt_entries = MikroTikSource(cfg.routers[1]).fetch()
                self.assertEqual(len(mt_entries), 1)
                self.assertEqual(mt_entries[0].hostname, "diskstation")

                summary = pipeline.sync_routers()

            self.assertEqual(summary.devices_seen, 2)
            self.assertEqual(summary.new_devices, 2)
            self.assertEqual(summary.zones_scanned, ["iot", "servers"])
            cam = store.get_device("44:19:b6:01:02:03")
            nas = store.get_device("00:11:32:aa:bb:cc")
            assert cam is not None and nas is not None
            self.assertEqual(cam.category, "iot.camera")
            self.assertEqual(nas.category, "server.nas")
            self.assertEqual(cam.last_zone, "iot")
            self.assertEqual(nas.last_zone, "servers")
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
