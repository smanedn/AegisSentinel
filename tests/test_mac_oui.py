from __future__ import annotations

import unittest

from aegis.enrichment.mac import (
    InvalidMac,
    is_ignorable,
    is_locally_administered,
    is_multicast,
    is_randomized,
    normalize_mac,
    virtual_nic_kind,
)
from aegis.enrichment.oui import OuiDatabase


class MacAndOuiTests(unittest.TestCase):
    def test_normalize_mac_formats(self) -> None:
        self.assertEqual(normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(normalize_mac("aabb.ccdd.eeff"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(normalize_mac("AABBCCDDEEFF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(normalize_mac(b"\x01\x02\x03\x04\x05\x06"), "01:02:03:04:05:06")
        with self.assertRaises(InvalidMac):
            normalize_mac("zz:bb:cc:dd:ee:ff")
        with self.assertRaises(InvalidMac):
            normalize_mac(b"\x01\x02")

    def test_mac_properties(self) -> None:
        self.assertTrue(is_multicast("ff:ff:ff:ff:ff:ff"))
        self.assertTrue(is_multicast("01:00:5e:00:00:fb"))
        self.assertTrue(is_ignorable("00:00:00:00:00:00"))
        self.assertFalse(is_ignorable("44:19:b6:11:22:33"))

        # Locally administered bit (0x02) -> randomized phone MAC
        self.assertTrue(is_locally_administered("02:aa:bb:cc:dd:ee"))
        self.assertTrue(is_randomized("da:a1:19:00:11:22"))
        self.assertFalse(is_randomized("44:19:b6:00:11:22"))

        # Virtual NIC LAA prefixes should NOT be flagged as randomized phones
        self.assertEqual(virtual_nic_kind("52:54:00:12:34:56"), "QEMU/KVM")
        self.assertFalse(is_randomized("52:54:00:12:34:56"))
        self.assertEqual(virtual_nic_kind("bc:24:11:aa:bb:cc"), "Proxmox")

    def test_oui_longest_prefix_match(self) -> None:
        db = OuiDatabase()
        db.load_csv_text(
            "\n".join([
                "Registry,Assignment,Organization Name,Organization Address",
                "MA-L,AABBCC,Generic Corp,Addr",
                "MA-M,AABBCCD,Mid Range Vendor,Addr",
                "MA-S,AABBCCDEE,Specific IoT Maker,Addr",
            ])
        )
        self.assertEqual(db.lookup("aa:bb:cc:11:22:33"), "Generic Corp")
        self.assertEqual(db.lookup("aa:bb:cc:d0:11:22"), "Mid Range Vendor")
        self.assertEqual(db.lookup("aa:bb:cc:de:e1:22"), "Specific IoT Maker")
        self.assertIsNone(db.lookup("11:22:33:44:55:66"))

    def test_bundled_oui_seed(self) -> None:
        db = OuiDatabase.load(None)
        self.assertGreater(len(db), 30)
        self.assertIn("Hikvision", db.lookup("44:19:b6:aa:bb:cc") or "")
        self.assertIn("Synology", db.lookup("00:11:32:12:34:56") or "")


if __name__ == "__main__":
    unittest.main()
