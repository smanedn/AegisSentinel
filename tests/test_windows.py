from __future__ import annotations

import ipaddress
import unittest

from aegis.db import Store
from aegis.discovery.arp import parse_arp_table
from aegis.discovery.netif import parse_windows_route_print
from aegis.domain import AlertType
from aegis.windows_launcher import build_demo_pipeline

_ROUTE_PRINT_IT = """
===========================================================================
Elenco interfacce
 14...aa bb cc dd ee ff ......Intel(R) Wi-Fi 6 AX201 160MHz
===========================================================================

IPv4 Tabella route
===========================================================================
Route attive:
Indirizzo rete             Mask            Gateway       Interfaccia Metrica
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.42     35
        127.0.0.0        255.0.0.0         In linea        127.0.0.1    331
      192.168.1.0    255.255.255.0         In linea     192.168.1.42    291
    192.168.1.255  255.255.255.255         In linea     192.168.1.42    291
        224.0.0.0        240.0.0.0         In linea     192.168.1.42    291
===========================================================================
"""

_ROUTE_PRINT_EN = """
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      10.20.30.1      10.20.30.50     25
       10.20.30.0    255.255.254.0         On-link      10.20.30.50    281
      192.168.0.0    255.255.255.0      192.168.0.1    192.168.0.10     90
"""

_ARP_TABLE_IT = """
Interfaccia: 192.168.1.42 --- 0xe
  Indirizzo Internet    Indirizzo fisico      Tipo
  192.168.1.1           4c-5e-0c-aa-bb-cc     dinamico
  192.168.1.10          00-11-32-12-34-56     dinamico
  192.168.1.42          aa-bb-cc-dd-ee-ff     statico
  192.168.1.255         ff-ff-ff-ff-ff-ff     statico
  224.0.0.22            01-00-5e-00-00-16     statico
  192.168.1.99          00-00-00-00-00-00     non valido
  10.0.0.5              11-22-33-44-55-66     dinamico
"""


class WindowsTests(unittest.TestCase):
    def test_parse_windows_route_print_italian_and_english(self) -> None:
        res_it = parse_windows_route_print(_ROUTE_PRINT_IT)
        self.assertIsNotNone(res_it)
        assert res_it is not None
        self.assertEqual(res_it[0], "192.168.1.42")
        self.assertEqual(res_it[1], ipaddress.IPv4Network("192.168.1.0/24"))
        self.assertEqual(res_it[2], "192.168.1.1")

        res_en = parse_windows_route_print(_ROUTE_PRINT_EN)
        self.assertIsNotNone(res_en)
        assert res_en is not None
        self.assertEqual(res_en[0], "10.20.30.50")
        self.assertEqual(res_en[1], ipaddress.IPv4Network("10.20.30.0/23"))
        self.assertEqual(res_en[2], "10.20.30.1")

    def test_parse_arp_table_filtering(self) -> None:
        net = ipaddress.IPv4Network("192.168.1.0/24")
        replies = parse_arp_table(_ARP_TABLE_IT, net, exclude_ips={"192.168.1.42"})
        self.assertEqual(
            [(r.ip, r.mac) for r in replies],
            [
                ("192.168.1.1", "4c:5e:0c:aa:bb:cc"),
                ("192.168.1.10", "00:11:32:12:34:56"),
            ],
        )

    def test_demo_pipeline_end_to_end(self) -> None:
        store = Store(":memory:")
        try:
            pipeline = build_demo_pipeline(store)
            nas = store.get_device("00:11:32:aa:bb:cc")
            cam_iot = store.get_device("44:19:b6:01:02:03")
            cam_bad = store.get_device("3c:ef:8c:99:88:77")
            router = store.get_device("4c:5e:0c:10:00:01")
            pc = store.get_device("00:14:22:aa:11:22")
            phone = store.get_device("da:a1:19:44:55:66")

            assert nas and cam_iot and cam_bad and router and pc and phone
            self.assertEqual(nas.category, "server.nas")
            self.assertEqual(cam_iot.category, "iot.camera")
            self.assertEqual(cam_bad.category, "iot.camera")
            self.assertEqual(router.category, "infra.router")
            self.assertEqual(pc.category, "client.workstation")
            self.assertEqual(phone.category, "client.mobile")

            alert_types = {a.type for a in store.list_alerts(limit=50)}
            self.assertIn(AlertType.NEW_DEVICE, alert_types)
            self.assertIn(AlertType.MISPLACED_DEVICE, alert_types)
            self.assertIn(AlertType.SEGMENTATION_VIOLATION, alert_types)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
