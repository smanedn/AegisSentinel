from __future__ import annotations

import struct
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from aegis.api import ApiServer
from aegis.config import ApiConfig, AppConfig
from aegis.db import Store
from aegis.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"


class BrandingTests(unittest.TestCase):
    def test_svg_png_and_ico_assets(self) -> None:
        self.assertFalse((ASSETS / "logo-light.svg").exists())
        self.assertFalse((ASSETS / "logo-dark.svg").exists())

        logo_svg = ASSETS / "logo.svg"
        self.assertTrue(logo_svg.is_file(), f"missing {logo_svg}")
        logo_text = logo_svg.read_text(encoding="utf-8")
        tree = ET.fromstring(logo_text)
        self.assertTrue(tree.tag.endswith("svg"))
        for expected in ("shieldGrad", "accentGrad", "Aegis", "Sentinel"):
            self.assertIn(expected, logo_text)

        mark_svg = ASSETS / "logo-mark.svg"
        self.assertTrue(mark_svg.is_file(), f"missing {mark_svg}")
        mark_tree = ET.fromstring(mark_svg.read_text(encoding="utf-8"))
        self.assertTrue(mark_tree.tag.endswith("svg"))

        png_path = ASSETS / "logo-mark.png"
        self.assertTrue(png_path.is_file(), f"missing {png_path}")
        png_bytes = png_path.read_bytes()
        self.assertEqual(png_bytes[:8], b"\x89PNG\r\n\x1a\n")
        width, height = struct.unpack("!II", png_bytes[16:24])
        self.assertEqual((width, height), (256, 256))

        ico_path = ASSETS / "aegis.ico"
        self.assertTrue(ico_path.is_file(), f"missing {ico_path}")
        ico_bytes = ico_path.read_bytes()
        reserved, kind, count = struct.unpack("<HHH", ico_bytes[:6])
        self.assertEqual((reserved, kind, count), (0, 1, 3))

    def test_dashboard_and_favicon_endpoints(self) -> None:
        store = Store(":memory:")
        cfg = AppConfig(api=ApiConfig(bind="127.0.0.1", port=0, token="secret-tok"))
        pipeline = Pipeline(store, cfg)
        api = ApiServer(pipeline)
        try:
            # Favicon loads without bearer auth
            st_fav, hdrs_fav, body_fav = api.request("GET", "/favicon.svg")
            self.assertEqual(st_fav, 200)
            self.assertIn("image/svg+xml", hdrs_fav.get("content-type", ""))
            self.assertIn(b"shieldGrad", body_fav)

            st_ico, hdrs_ico, _ = api.request("GET", "/favicon.ico")
            self.assertEqual(st_ico, 302)
            self.assertEqual(hdrs_ico.get("location"), "/favicon.svg")

            # Dashboard includes inline SVG logo and favicon link
            st_dash, _hdrs_dash, body_dash = api.request("GET", "/?token=secret-tok")
            self.assertEqual(st_dash, 200)
            html = body_dash.decode("utf-8")
            self.assertIn('href="/favicon.svg"', html)
            self.assertIn("shieldGrad", html)
        finally:
            api.stop()
            store.close()


if __name__ == "__main__":
    unittest.main()
