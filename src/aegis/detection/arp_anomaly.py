"""ARP spoofing and IP conflict detection."""

from __future__ import annotations

from aegis.config import DetectionConfig, ZoneConfig
from aegis.db import Store
from aegis.discovery.packets import ArpPacket
from aegis.domain import Alert, AlertType, Observation, Severity
from aegis.enrichment.mac import is_ignorable


class ArpAnomalyDetector:
    """Detects gateway MAC hijacking, IP conflicts, and multi-IP MAC spoofing."""

    def check_packet_headers(
        self, pkt: ArpPacket, zone: ZoneConfig, ts: float
    ) -> list[Alert]:
        if is_ignorable(pkt.eth_src) or is_ignorable(pkt.sender_mac):
            return []
        if pkt.eth_src == pkt.sender_mac:
            return []
        return [
            Alert(
                type=AlertType.ARP_SPOOF_SUSPECT,
                severity=Severity.HIGH,
                message=(
                    f"ARP/Ethernet header mismatch in zone {zone.name}: "
                    f"Ethernet src {pkt.eth_src} != ARP sender MAC {pkt.sender_mac}"
                ),
                fingerprint=f"arp_spoof:hdr:{zone.name}:{pkt.eth_src}:{pkt.sender_mac}",
                ts=ts,
                mac=pkt.sender_mac,
                zone=zone.name,
                details={
                    "eth_src": pkt.eth_src,
                    "sender_mac": pkt.sender_mac,
                    "sender_ip": pkt.sender_ip,
                },
            )
        ]

    def check_observation(
        self,
        store: Store,
        cfg: DetectionConfig,
        zone: ZoneConfig,
        obs: Observation,
    ) -> list[Alert]:
        alerts: list[Alert] = []

        # 1. Gateway MAC pinning / change detection
        if zone.gateway and obs.ip == zone.gateway:
            meta_key = f"gateway_mac:{zone.name}"
            pinned_mac = store.get_meta(meta_key)
            if pinned_mac is None:
                store.set_meta(meta_key, obs.mac)
            elif pinned_mac != obs.mac:
                alerts.append(
                    Alert(
                        type=AlertType.ARP_SPOOF_SUSPECT,
                        severity=Severity.CRITICAL,
                        message=(
                            f"Gateway MAC changed in zone {zone.name} ({zone.gateway}): "
                            f"expected {pinned_mac}, observed {obs.mac}"
                        ),
                        fingerprint=f"arp_spoof:gw:{zone.name}:{obs.mac}",
                        ts=obs.ts,
                        mac=obs.mac,
                        zone=zone.name,
                        details={
                            "gateway_ip": zone.gateway,
                            "expected_mac": pinned_mac,
                            "observed_mac": obs.mac,
                        },
                    )
                )

        # 2. One MAC claiming unusually many IPs within window
        ips = store.ips_for_mac(obs.mac, since=obs.ts - cfg.max_ips_window, zone=zone.name)
        if len(ips) >= cfg.max_ips_per_mac:
            alerts.append(
                Alert(
                    type=AlertType.ARP_SPOOF_SUSPECT,
                    severity=Severity.CRITICAL,
                    message=(
                        f"MAC {obs.mac} claimed {len(ips)} IPs in zone {zone.name} "
                        f"within {int(cfg.max_ips_window)}s"
                    ),
                    fingerprint=f"arp_spoof:multi_ip:{zone.name}:{obs.mac}",
                    ts=obs.ts,
                    mac=obs.mac,
                    zone=zone.name,
                    details={"ips": sorted(ips), "count": len(ips)},
                )
            )

        # 3. Multiple MACs claiming the same non-gateway IP within window
        if not (zone.gateway and obs.ip == zone.gateway):
            macs = store.macs_for_ip(zone.name, obs.ip, since=obs.ts - cfg.ip_conflict_window)
            if len(macs) > 1:
                sorted_macs = sorted(macs)
                alerts.append(
                    Alert(
                        type=AlertType.IP_CONFLICT,
                        severity=Severity.MEDIUM,
                        message=(
                            f"IP conflict for {obs.ip} in zone {zone.name}: "
                            f"claimed by {', '.join(sorted_macs)}"
                        ),
                        fingerprint=f"ip_conflict:{zone.name}:{obs.ip}:{','.join(sorted_macs)}",
                        ts=obs.ts,
                        mac=obs.mac,
                        zone=zone.name,
                        details={"ip": obs.ip, "macs": sorted_macs},
                    )
                )

        return alerts
