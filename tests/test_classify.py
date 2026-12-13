from __future__ import annotations

import unittest

from aegis.classify import Classifier, RuleError
from aegis.domain import Device, ServiceRecord, UNKNOWN_CATEGORY


class ClassifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clf = Classifier.load()

    def _dev(self, mac: str = "aa:bb:cc:dd:ee:ff", **kwargs: object) -> Device:
        return Device(mac=mac, first_seen=1.0, last_seen=1.0, **kwargs)  # type: ignore[arg-type]

    def test_hikvision_camera(self) -> None:
        dev = self._dev(
            mac="44:19:b6:10:20:30",
            vendor="Hangzhou Hikvision Digital Technology Co.Ltd.",
            hostname="ipcam-front",
        )
        svcs = [
            ServiceRecord("mdns", "_rtsp._tcp", 554),
            ServiceRecord("tcp", "tcp/554", 554),
        ]
        res = self.clf.classify(dev, svcs)
        self.assertEqual(res.category, "iot.camera")
        self.assertGreaterEqual(res.confidence, 0.8)
        self.assertGreaterEqual(len(res.evidence), 3)

    def test_synology_nas(self) -> None:
        dev = self._dev(
            mac="00:11:32:aa:bb:cc",
            vendor="Synology Incorporated",
            hostname="diskstation",
        )
        svcs = [
            ServiceRecord("tcp", "tcp/445", 445),
            ServiceRecord("tcp", "tcp/5000", 5000),
            ServiceRecord("mdns", "_smb._tcp", 445),
        ]
        res = self.clf.classify(dev, svcs)
        self.assertEqual(res.category, "server.nas")
        self.assertGreaterEqual(res.confidence, 0.8)

    def test_printer_and_media_and_smarthome(self) -> None:
        printer = self._dev(vendor="Brother Industries LTD.", hostname="brw008077112233")
        self.assertEqual(
            self.clf.classify(printer, [ServiceRecord("tcp", "tcp/9100", 9100)]).category,
            "printer",
        )

        chromecast = self._dev(vendor="Google Inc.")
        media_svcs = [
            ServiceRecord("mdns", "_googlecast._tcp", 8009, txt={"md": "Chromecast Ultra"})
        ]
        self.assertEqual(self.clf.classify(chromecast, media_svcs).category, "iot.media")

        hue = self._dev(vendor="Signify Netherlands B.V.", hostname="hue-bridge")
        hue_svcs = [ServiceRecord("mdns", "_hue._tcp", 80)]
        self.assertEqual(self.clf.classify(hue, hue_svcs).category, "iot.smart_home")

    def test_mobile_workstation_gateway_and_unknown(self) -> None:
        iphone = self._dev(mac="da:11:22:33:44:55", mac_randomized=True, hostname="iPhone-15")
        self.assertEqual(
            self.clf.classify(iphone, [ServiceRecord("tcp", "tcp/62078", 62078)]).category,
            "client.mobile",
        )

        pc = self._dev(vendor="Dell Inc.", hostname="DESKTOP-LAB01")
        self.assertEqual(
            self.clf.classify(pc, [ServiceRecord("tcp", "tcp/3389", 3389)]).category,
            "client.workstation",
        )

        gw = self._dev(vendor="Routerboard.com (MikroTik)")
        self.assertEqual(self.clf.classify(gw, [], is_gateway=True).category, "infra.router")

        mystery = self._dev()
        res_unknown = self.clf.classify(mystery, [])
        self.assertEqual(res_unknown.category, UNKNOWN_CATEGORY)
        self.assertEqual(res_unknown.confidence, 0.0)

    def test_manual_override_and_invalid_rules(self) -> None:
        dev = self._dev(vendor="Espressif Inc.", category_override="iot.camera")
        self.assertEqual(dev.effective_category, "iot.camera")
        self.assertEqual(dev.effective_confidence, 1.0)

        with self.assertRaises(RuleError):
            Classifier.from_toml_text('[[rules]]\nname = "bad"\ncategory = "nope"\npoints = 10\nports_any = [80]\n')


if __name__ == "__main__":
    unittest.main()
