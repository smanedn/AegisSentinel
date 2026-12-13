"""High-level orchestration of discovery, enrichment, classification, detection, and checks."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from typing import Any

from aegis.alerting.dispatcher import AlertDispatcher
from aegis.classify.engine import Classifier
from aegis.config import AppConfig, RouterConfig, ZoneConfig
from aegis.db import SegResult, SegRun, Store
from aegis.detection.arp_anomaly import ArpAnomalyDetector
from aegis.detection.rogue import RogueDetector
from aegis.discovery.dhcp_passive import DhcpFingerprint
from aegis.discovery.packets import ARP_REPLY, ARP_REQUEST, ArpPacket, ZERO_IP, ZERO_MAC
from aegis.discovery.portprobe import PortState
from aegis.discovery.ssdp import short_ssdp_type
from aegis.domain import (
    Alert,
    Device,
    Observation,
    ServiceRecord,
    Source,
    now,
)
from aegis.enrichment.mac import is_ignorable, is_randomized, normalize_mac, virtual_nic_kind
from aegis.enrichment.oui import OuiDatabase
from aegis.integrations import RouterSource, RouterSyncError, build_router_source
from aegis.runner import Runner, RunnerError, ZoneRunner
from aegis.segmentation.checker import SegmentationChecker, check_placement
from aegis.segmentation.policy import SegmentationPolicy, load_policy

log = logging.getLogger(__name__)


@dataclass(slots=True)
class ScanSummary:
    zones_scanned: list[str] = field(default_factory=list)
    devices_seen: int = 0
    new_devices: int = 0
    alerts_emitted: int = 0
    errors: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "zones_scanned": self.zones_scanned,
            "devices_seen": self.devices_seen,
            "new_devices": self.new_devices,
            "alerts_emitted": self.alerts_emitted,
            "errors": self.errors,
        }


class Pipeline:
    """Thread-safe coordinator binding storage, runner, classifier, and detectors."""

    def __init__(
        self,
        store: Store,
        config: AppConfig,
        *,
        runner: Runner | None = None,
        oui: OuiDatabase | None = None,
        classifier: Classifier | None = None,
        policy: SegmentationPolicy | None = None,
        dispatcher: AlertDispatcher | None = None,
    ) -> None:
        self.store = store
        self.config = config
        self.runner: Runner = runner or ZoneRunner()
        self.oui = oui or OuiDatabase.load(config.oui_dir)
        self.classifier = classifier or Classifier.load(config.rules_file)
        if policy is not None:
            self.policy: SegmentationPolicy | None = policy
        elif config.policy_file is not None:
            self.policy = load_policy(config.policy_file, known_zones=set(config.zone_names()))
        else:
            self.policy = None
        self.dispatcher = dispatcher or AlertDispatcher(store, config.alerting)
        self.rogue = RogueDetector()
        self.arp_anomaly = ArpAnomalyDetector()
        self._scan_lock = threading.Lock()
        self._passive_seen: dict[tuple[str, str, str], float] = {}

    def _classify_and_save(self, device: Device, zone: ZoneConfig | None, ts: float) -> list[Alert]:
        services = self.store.services_for(device.mac)
        is_gw = bool(zone and zone.gateway and device.last_ip == zone.gateway)
        prev_cat = device.category
        prev_conf = device.confidence
        result = self.classifier.classify(device, services, is_gateway=is_gw)
        device.category = result.category
        device.confidence = result.confidence
        device.evidence = result.evidence
        alerts: list[Alert] = []
        fp_alert = self.rogue.check_fingerprint_change(
            self.config.detection, device, prev_cat, prev_conf, result, ts
        )
        if fp_alert is not None:
            alerts.append(fp_alert)
        self.store.save_device(device)
        if self.policy is not None:
            zones_map = {z.name: z for z in self.config.zones}
            alerts.extend(check_placement([device], self.policy, zones_map, ts=ts))
        return alerts

    def ingest_arp_observations(
        self,
        zone: ZoneConfig,
        pairs: list[tuple[str, str]],
        source: Source,
        ts: float | None = None,
    ) -> tuple[int, int, int]:
        """Persist observed ``(ip, mac)`` pairs, classify, and emit rogue/ARP alerts.

        Returns ``(seen_count, new_count, alerts_emitted)``.
        """
        current = now() if ts is None else ts
        seen = 0
        new_count = 0
        pending_alerts: list[Alert] = []
        seen_macs: set[str] = set()

        for ip, raw_mac in pairs:
            try:
                mac = normalize_mac(raw_mac)
            except ValueError:
                continue
            if is_ignorable(mac):
                continue

            obs = Observation(mac=mac, ip=ip, zone=zone.name, source=source, ts=current, vlan=zone.vlan)
            self.store.add_observation(obs)

            device = self.store.get_device(mac)
            is_new = device is None
            if device is None:
                device = Device(
                    mac=mac,
                    first_seen=current,
                    last_seen=current,
                    vendor=self.oui.lookup(mac),
                    mac_randomized=is_randomized(mac),
                    virtual_nic=virtual_nic_kind(mac),
                    last_ip=ip,
                    last_zone=zone.name,
                )
                new_count += 1
            else:
                device.last_seen = max(device.last_seen, current)
                device.last_ip = ip
                device.last_zone = zone.name
                if device.vendor is None:
                    device.vendor = self.oui.lookup(mac)

            pending_alerts.extend(
                self.rogue.on_device_seen(self.store, zone, device, is_new=is_new, ts=current)
            )
            pending_alerts.extend(self._classify_and_save(device, zone, current))
            pending_alerts.extend(
                self.arp_anomaly.check_observation(self.store, self.config.detection, zone, obs)
            )
            if mac not in seen_macs:
                seen_macs.add(mac)
                seen += 1

        emitted = self.dispatcher.emit_many(pending_alerts)
        return seen, new_count, len(emitted)

    def scan_arp(self, zone_names: list[str] | None = None) -> ScanSummary:
        zones = self._select_zones(zone_names, require_scan_flag=True)
        summary = ScanSummary()
        for zone in zones:
            try:
                resp = self.runner.run(
                    zone,
                    {
                        "op": "arp_scan",
                        "interface": zone.interface,
                        "subnet": str(zone.subnet),
                        "timeout": self.config.scan.arp_timeout,
                        "retries": self.config.scan.arp_retries,
                        "rate_pps": self.config.scan.arp_rate_pps,
                        "max_hosts": self.config.scan.max_hosts,
                    },
                )
                pairs = [(str(ip), str(mac)) for ip, mac in resp.get("replies", [])]
                seen, new_c, alerts_c = self.ingest_arp_observations(zone, pairs, Source.ARP_ACTIVE)
                summary.zones_scanned.append(zone.name)
                summary.devices_seen += seen
                summary.new_devices += new_c
                summary.alerts_emitted += alerts_c
            except RunnerError as exc:
                log.warning("ARP scan failed for zone %s: %s", zone.name, exc)
                summary.errors[zone.name] = str(exc)
        return summary

    def enrich_zone(self, zone: ZoneConfig, *, force_probe: bool = False) -> int:
        """Run mDNS browse + lightweight TCP port probe inside ``zone``."""
        ts = now()
        alerts: list[Alert] = []
        updated_macs: set[str] = set()

        # 1. mDNS browse
        try:
            mdns_resp = self.runner.run(
                zone,
                {
                    "op": "mdns_browse",
                    "interface": zone.interface,
                    "timeout": self.config.scan.mdns_timeout,
                },
            )
        except RunnerError as exc:
            log.warning("mDNS browse failed for zone %s: %s", zone.name, exc)
            mdns_resp = {"hosts": []}

        for host in mdns_resp.get("hosts", []):
            ip = str(host.get("ip") or "")
            if not ip:
                continue
            mac = self.store.mac_for_ip(zone.name, ip)
            if mac is None:
                continue
            device = self.store.get_device(mac)
            if device is None:
                continue
            hostnames = [str(h) for h in host.get("hostnames", []) if h]
            if hostnames and not device.hostname:
                device.hostname = hostnames[0]
            for svc_raw in host.get("services", []):
                stype = str(svc_raw.get("service_type") or "")
                if not stype:
                    continue
                svc = ServiceRecord(
                    kind="mdns",
                    name=stype,
                    port=svc_raw.get("port"),
                    txt={str(k): str(v) for k, v in (svc_raw.get("txt") or {}).items()},
                    hostname=svc_raw.get("hostname"),
                    instance=svc_raw.get("instance"),
                )
                self.store.upsert_service(mac, svc, ts)
                if not device.hostname and svc.hostname:
                    device.hostname = svc.hostname
            self.store.save_device(device)
            updated_macs.add(mac)

        # 1b. SSDP / UPnP discovery
        try:
            ssdp_resp = self.runner.run(
                zone,
                {
                    "op": "ssdp_discover",
                    "interface": zone.interface,
                    "timeout": self.config.scan.ssdp_timeout,
                },
            )
        except RunnerError as exc:
            log.warning("SSDP discovery failed for zone %s: %s", zone.name, exc)
            ssdp_resp = {"hosts": []}

        for host in ssdp_resp.get("hosts", []):
            ip = str(host.get("ip") or "")
            if not ip:
                continue
            mac = self.store.mac_for_ip(zone.name, ip)
            if mac is None:
                continue
            for svc_raw in host.get("services", []):
                st = str(svc_raw.get("st") or "")
                if not st:
                    continue
                txt = {
                    k: str(v)
                    for k, v in (
                        ("st", st),
                        ("usn", svc_raw.get("usn")),
                        ("server", svc_raw.get("server")),
                        ("location", svc_raw.get("location")),
                    )
                    if v
                }
                self.store.upsert_service(
                    mac,
                    ServiceRecord(kind="ssdp", name=short_ssdp_type(st), txt=txt),
                    ts,
                )
            updated_macs.add(mac)

        # 1c. NetBIOS Name Service (UDP/137) fallback for hosts still lacking a hostname
        need_nbns = [
            d
            for d in self.store.list_devices(zone=zone.name)
            if d.last_ip and not d.hostname
        ]
        if need_nbns and self.config.scan.netbios_timeout > 0:
            try:
                nbns_resp = self.runner.run(
                    zone,
                    {
                        "op": "netbios_query",
                        "targets": [d.last_ip for d in need_nbns if d.last_ip],
                        "timeout": self.config.scan.netbios_timeout,
                    },
                )
            except RunnerError as exc:
                log.debug("NetBIOS query failed for zone %s: %s", zone.name, exc)
                nbns_resp = {"hosts": []}

            for host in nbns_resp.get("hosts", []):
                ip = str(host.get("ip") or "")
                hname = host.get("hostname")
                wg = host.get("workgroup")
                mac = self.store.mac_for_ip(zone.name, ip) if ip else None
                if mac is None:
                    continue
                dev = self.store.get_device(mac)
                if dev is None:
                    continue
                if hname and not dev.hostname:
                    dev.hostname = str(hname)
                    self.store.save_device(dev)
                txt = {k: str(v) for k, v in (("hostname", hname), ("workgroup", wg)) if v}
                if txt:
                    self.store.upsert_service(
                        mac,
                        ServiceRecord(kind="netbios", name="nbns", hostname=hname, txt=txt),
                        ts,
                    )
                updated_macs.add(mac)

        # 2. TCP connect probe on active devices needing probing
        devices_in_zone = [
            d
            for d in self.store.list_devices(zone=zone.name)
            if d.last_ip
            and (
                force_probe
                or d.last_probed is None
                or (ts - d.last_probed) >= self.config.scan.probe_max_age
            )
        ]
        if devices_in_zone and self.config.scan.ports:
            ip_to_device = {d.last_ip: d for d in devices_in_zone if d.last_ip}
            targets = [[ip, p] for ip in ip_to_device for p in self.config.scan.ports]
            try:
                probe_resp = self.runner.run(
                    zone,
                    {
                        "op": "tcp_probe",
                        "targets": targets,
                        "timeout": self.config.scan.port_timeout,
                        "concurrency": self.config.scan.port_concurrency,
                    },
                )
                open_by_ip: dict[str, set[int]] = {ip: set() for ip in ip_to_device}
                for entry in probe_resp.get("results", []):
                    if entry.get("state") == PortState.OPEN.value:
                        ip_str = str(entry["ip"])
                        if ip_str in open_by_ip:
                            open_by_ip[ip_str].add(int(entry["port"]))

                for ip, dev in ip_to_device.items():
                    open_ports = open_by_ip.get(ip, set())
                    keep: list[tuple[str, int]] = []
                    for port in sorted(open_ports):
                        svc = ServiceRecord(kind="tcp", name=f"tcp/{port}", port=port)
                        self.store.upsert_service(dev.mac, svc, ts)
                        keep.append((svc.name, port))
                    self.store.remove_services(dev.mac, "tcp", keep)
                    dev.last_probed = ts
                    self.store.save_device(dev)
                    updated_macs.add(dev.mac)
            except RunnerError as exc:
                log.warning("TCP probe failed for zone %s: %s", zone.name, exc)

        for mac in updated_macs:
            dev = self.store.get_device(mac)
            if dev is not None:
                alerts.extend(self._classify_and_save(dev, zone, ts))

        emitted = self.dispatcher.emit_many(alerts)
        return len(emitted)

    def ingest_dhcp_fingerprint(
        self, zone: ZoneConfig, fp: DhcpFingerprint, ts: float | None = None
    ) -> list[Alert]:
        """Record passive DHCP Option 12/55/60 hints for ``fp.mac`` and reclassify."""
        current = now() if ts is None else ts
        mac = normalize_mac(fp.mac)
        if is_ignorable(mac):
            return []

        ip = fp.client_ip or fp.requested_ip
        alerts: list[Alert] = []
        device = self.store.get_device(mac)
        is_new = device is None
        if device is None:
            device = Device(
                mac=mac,
                first_seen=current,
                last_seen=current,
                vendor=self.oui.lookup(mac),
                mac_randomized=is_randomized(mac),
                virtual_nic=virtual_nic_kind(mac),
                hostname=fp.hostname,
                last_ip=ip,
                last_zone=zone.name,
            )
            alerts.extend(
                self.rogue.on_device_seen(self.store, zone, device, is_new=True, ts=current)
            )
        else:
            device.last_seen = max(device.last_seen, current)
            device.last_zone = zone.name
            if ip:
                device.last_ip = ip
            if fp.hostname and not device.hostname:
                device.hostname = fp.hostname

        if ip:
            self.store.add_observation(
                Observation(
                    mac=mac,
                    ip=ip,
                    zone=zone.name,
                    source=Source.DHCP,
                    ts=current,
                    vlan=fp.vlan if fp.vlan is not None else zone.vlan,
                )
            )

        txt: dict[str, str] = {}
        if fp.vendor_class:
            txt["vendor_class"] = fp.vendor_class
        if fp.prl:
            txt["prl"] = fp.prl_csv
        if fp.hostname:
            txt["hostname"] = fp.hostname
        self.store.upsert_service(
            mac,
            ServiceRecord(kind="dhcp", name="dhcp", hostname=fp.hostname, txt=txt),
            current,
        )
        self.store.save_device(device)
        alerts.extend(self._classify_and_save(device, zone, current))
        return self.dispatcher.emit_many(alerts)

    def full_scan(
        self,
        zone_names: list[str] | None = None,
        *,
        enrich: bool = True,
        force_probe: bool = False,
    ) -> ScanSummary:
        with self._scan_lock:
            summary = self.scan_arp(zone_names)
            if enrich:
                for zone_name in list(summary.zones_scanned):
                    zone = self.config.zone(zone_name)
                    summary.alerts_emitted += self.enrich_zone(zone, force_probe=force_probe)
            return summary

    def reclassify_all(self) -> int:
        ts = now()
        zones_map = {z.name: z for z in self.config.zones}
        alerts: list[Alert] = []
        count = 0
        for device in self.store.list_devices():
            zone = zones_map.get(device.last_zone) if device.last_zone else None
            alerts.extend(self._classify_and_save(device, zone, ts))
            count += 1
        self.dispatcher.emit_many(alerts)
        return count

    def check_segmentation(
        self, rule_filter: str | None = None
    ) -> tuple[SegRun, list[SegResult], list[Alert]]:
        if self.policy is None:
            raise ValueError("no segmentation policy configured (set policy_file in aegis.toml)")
        checker = SegmentationChecker(self.store, self.config, self.runner)
        run, results, alerts = checker.run(self.policy, rule_filter=rule_filter)
        zones_map = {z.name: z for z in self.config.zones}
        alerts.extend(check_placement(self.store.list_devices(), self.policy, zones_map, ts=run.finished))
        emitted = self.dispatcher.emit_many(alerts)
        return run, results, emitted

    def check_assets(self) -> list[Alert]:
        alerts = self.rogue.check_critical_assets(self.store, self.config.detection)
        return self.dispatcher.emit_many(alerts)

    def sync_routers(
        self,
        names: list[str] | None = None,
        *,
        sources: list[tuple[RouterConfig, RouterSource]] | None = None,
    ) -> ScanSummary:
        """Pull ARP tables and DHCP leases from configured routers into zone inventory."""
        ts = now()
        summary = ScanSummary()
        if sources is None:
            selected = [
                r for r in self.config.routers if not names or r.name in names
            ]
            if names:
                known = {r.name for r in self.config.routers}
                for req_name in names:
                    if req_name not in known:
                        raise KeyError(f"unknown router {req_name!r}")
            pairs_src = [(r, build_router_source(r)) for r in selected]
        else:
            pairs_src = list(sources)

        zones_touched: set[str] = set()
        for rcfg, src in pairs_src:
            try:
                entries = src.fetch()
            except RouterSyncError as exc:
                log.warning("router sync failed for %s: %s", rcfg.name, exc)
                summary.errors[rcfg.name] = str(exc)
                continue

            by_zone: dict[str, list[tuple[str, str]]] = {}
            hostnames_by_mac: dict[str, str] = {}
            for entry in entries:
                zone_obj: ZoneConfig | None = None
                if entry.interface and entry.interface in rcfg.zone_map:
                    try:
                        zone_obj = self.config.zone(rcfg.zone_map[entry.interface])
                    except KeyError:
                        zone_obj = None
                if zone_obj is None:
                    zone_obj = self.config.zone_for_ip(entry.ip)
                if zone_obj is None:
                    continue
                by_zone.setdefault(zone_obj.name, []).append((entry.ip, entry.mac))
                if entry.hostname:
                    hostnames_by_mac[entry.mac] = entry.hostname

            for zname, obs_pairs in by_zone.items():
                zcfg = self.config.zone(zname)
                seen, new_c, alerts_c = self.ingest_arp_observations(
                    zcfg, obs_pairs, Source.ARP_ACTIVE, ts=ts
                )
                zones_touched.add(zname)
                summary.devices_seen += seen
                summary.new_devices += new_c
                summary.alerts_emitted += alerts_c

            for mac, hostname in hostnames_by_mac.items():
                dev = self.store.get_device(mac)
                if dev is not None and not dev.hostname:
                    dev.hostname = hostname
                    zcfg = self.config.zone(dev.last_zone) if dev.last_zone else None
                    extra = self._classify_and_save(dev, zcfg, ts)
                    summary.alerts_emitted += len(self.dispatcher.emit_many(extra))

        summary.zones_scanned = sorted(zones_touched)
        return summary

    def handle_passive_arp_event(self, zone: ZoneConfig, event: dict[str, Any]) -> None:
        ts = float(event.get("ts") or now())
        sender_mac = str(event.get("sender_mac") or "")
        sender_ip = str(event.get("sender_ip") or "")
        if not sender_mac or not sender_ip:
            return
        try:
            sender_mac = normalize_mac(sender_mac)
        except ValueError:
            return

        eth_src = str(event.get("eth_src") or sender_mac)
        try:
            eth_src = normalize_mac(eth_src)
        except ValueError:
            eth_src = sender_mac

        pkt = ArpPacket(
            op=int(event.get("op", ARP_REPLY)),
            sender_mac=sender_mac,
            sender_ip=sender_ip,
            target_mac=str(event.get("target_mac") or ZERO_MAC),
            target_ip=str(event.get("target_ip") or ZERO_IP),
            eth_src=eth_src,
            eth_dst=str(event.get("eth_dst") or "ff:ff:ff:ff:ff:ff"),
            vlan=event.get("vlan"),
        )
        hdr_alerts = self.arp_anomaly.check_packet_headers(pkt, zone, ts)
        if hdr_alerts:
            self.dispatcher.emit_many(hdr_alerts)

        if pkt.is_probe or is_ignorable(pkt.sender_mac):
            return
        if not zone.contains(pkt.sender_ip):
            return

        dedup_key = (zone.name, pkt.sender_ip, pkt.sender_mac)
        last = self._passive_seen.get(dedup_key)
        is_gratuitous = pkt.op in (ARP_REQUEST, ARP_REPLY) and pkt.is_gratuitous
        if not is_gratuitous and last is not None and (ts - last) < self.config.scan.passive_dedup_seconds:
            return
        self._passive_seen[dedup_key] = ts
        self.ingest_arp_observations(zone, [(pkt.sender_ip, pkt.sender_mac)], Source.ARP_PASSIVE, ts=ts)

    def _select_zones(
        self, zone_names: list[str] | None, *, require_scan_flag: bool
    ) -> list[ZoneConfig]:
        if zone_names:
            return [self.config.zone(name) for name in zone_names]
        if require_scan_flag:
            return [z for z in self.config.zones if z.scan]
        return list(self.config.zones)
