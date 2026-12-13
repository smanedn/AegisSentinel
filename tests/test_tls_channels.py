from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from aegis.alerting import DiscordChannel, SlackChannel, build_channel
from aegis.api import ApiServer
from aegis.config import ApiConfig, AppConfig, ChannelConfig, ConfigError, parse_config
from aegis.db import Store
from aegis.domain import Alert, AlertType, Severity
from aegis.pipeline import Pipeline


class TlsAndChannelsTests(unittest.TestCase):
    def test_slack_and_discord_channels(self) -> None:
        sent_bodies: list[dict[str, object]] = []

        class _DummyResp:
            def __enter__(self) -> _DummyResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def fake_urlopen(req: object, timeout: float = 10.0) -> _DummyResp:
            sent_bodies.append(json.loads(req.data.decode("utf-8")))  # type: ignore[attr-defined]
            return _DummyResp()

        slack = build_channel(
            ChannelConfig(
                type="slack",
                min_severity=Severity.HIGH,
                options={"url": "https://hooks.slack.com/services/T/B/X", "channel": "#sec"},
            )
        )
        discord = build_channel(
            ChannelConfig(
                type="discord",
                min_severity=Severity.HIGH,
                options={"url": "https://discord.com/api/webhooks/1/2"},
            )
        )
        self.assertIsInstance(slack, SlackChannel)
        self.assertIsInstance(discord, DiscordChannel)

        alert = Alert(
            type=AlertType.SEGMENTATION_VIOLATION,
            severity=Severity.CRITICAL,
            message="IoT reached NAS",
            fingerprint="seg:test",
            ts=1700000000.0,
            mac="00:11:32:aa:bb:cc",
            zone="iot",
        )
        with patch("aegis.alerting.channels.urllib.request.urlopen", side_effect=fake_urlopen):
            slack.send(alert)
            discord.send(alert)

        self.assertEqual(len(sent_bodies), 2)
        self.assertEqual(sent_bodies[0]["channel"], "#sec")
        self.assertEqual(sent_bodies[0]["attachments"][0]["color"], "#dc2626")  # type: ignore[index]
        self.assertEqual(sent_bodies[1]["embeds"][0]["color"], 0xDC2626)  # type: ignore[index]

    def test_api_tls_config_validation_and_wrapping(self) -> None:
        with self.assertRaises(ConfigError):
            parse_config({"api": {"tls_cert": "only-cert.pem"}})

        store = Store(":memory:")
        try:
            bad_cfg = AppConfig(
                api=ApiConfig(
                    bind="127.0.0.1",
                    port=0,
                    tls_cert=Path("nonexistent.crt"),
                    tls_key=Path("nonexistent.key"),
                )
            )
            with self.assertRaises(ConfigError):
                ApiServer(Pipeline(store, bad_cfg))

            # Mock SSLContext to verify wrap_socket and scheme == "https"
            fake_ctx = MagicMock()
            fake_ctx.wrap_socket.side_effect = lambda sock, server_side=True: sock
            cfg = AppConfig(
                api=ApiConfig(
                    bind="127.0.0.1",
                    port=0,
                    tls_cert=Path("cert.pem"),
                    tls_key=Path("key.pem"),
                )
            )
            with patch("aegis.api.server.ssl.SSLContext", return_value=fake_ctx):
                srv = ApiServer(Pipeline(store, cfg))
                try:
                    self.assertEqual(srv.scheme, "https")
                    fake_ctx.load_cert_chain.assert_called_once()
                    fake_ctx.wrap_socket.assert_called_once()
                finally:
                    srv.stop()
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
