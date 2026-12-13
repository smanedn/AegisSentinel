"""Rogue device, MAC rotation, fingerprint change, and critical asset detection."""

from __future__ import annotations

from aegis.config import DetectionConfig, ZoneConfig
from aegis.db import Store
from aegis.detection.baseline import is_learning
from aegis.domain import (
    UNKNOWN_CATEGORY,
    Alert,
    AlertType,
    Classification,
    Device,
    DeviceStatus,
    Severity,
    category_family,
    now,
)


class RogueDetector:
    """Evaluates device lifecycle and fingerprint transitions."""

    def on_device_seen(
        self,
        store: Store,
        zone: ZoneConfig,
        device: Device,
        *,
        is_new: bool,
        ts: float,
    ) -> list[Alert]:
        if device.status == DeviceStatus.IGNORED:
            return []

        if is_new:
            if is_learning(store, ts):
                device.status = DeviceStatus.APPROVED
                return []

            severity = Severity.HIGH if zone.sensitive else Severity.MEDIUM
            details: dict[str, object] = {
                "ip": device.last_ip,
                "vendor": device.vendor,
                "hostname": device.hostname,
                "mac_randomized": device.mac_randomized,
            }
            if device.mac_randomized and zone.expect_randomized_macs:
                severity = Severity.LOW
                if device.hostname:
                    host_norm = device.hostname.strip().lower()
                    for existing in store.list_devices(zone=zone.name, status=DeviceStatus.APPROVED):
                        if (
                            existing.mac != device.mac
                            and existing.mac_randomized
                            and existing.hostname
                            and existing.hostname.strip().lower() == host_norm
                        ):
                            details["rotated_from"] = existing.mac
                            severity = Severity.INFO
                            break

            return [
                Alert(
                    type=AlertType.NEW_DEVICE,
                    severity=severity,
                    message=f"New device observed in zone {zone.name}: {device.label()}",
                    fingerprint=f"new_device:{device.mac}",
                    ts=ts,
                    mac=device.mac,
                    zone=zone.name,
                    details=details,
                )
            ]

        if device.status == DeviceStatus.REJECTED:
            severity = Severity.CRITICAL if zone.sensitive else Severity.HIGH
            return [
                Alert(
                    type=AlertType.REJECTED_DEVICE_ACTIVE,
                    severity=severity,
                    message=f"Rejected device active in zone {zone.name}: {device.label()}",
                    fingerprint=f"rejected_active:{device.mac}:{zone.name}",
                    ts=ts,
                    mac=device.mac,
                    zone=zone.name,
                    details={"ip": device.last_ip, "vendor": device.vendor},
                )
            ]

        return []

    def check_fingerprint_change(
        self,
        cfg: DetectionConfig,
        device: Device,
        prev_category: str,
        prev_confidence: float,
        new_cls: Classification,
        ts: float,
    ) -> Alert | None:
        if device.status != DeviceStatus.APPROVED or device.category_override is not None:
            return None
        if prev_category == UNKNOWN_CATEGORY or new_cls.category == UNKNOWN_CATEGORY:
            return None
        if prev_confidence < cfg.fingerprint_min_confidence:
            return None
        if new_cls.confidence < cfg.fingerprint_min_confidence:
            return None
        if category_family(prev_category) == category_family(new_cls.category):
            return None
        return Alert(
            type=AlertType.FINGERPRINT_CHANGE,
            severity=Severity.HIGH,
            message=(
                f"Fingerprint changed for {device.label()}: "
                f"{prev_category} ({prev_confidence:.2f}) -> "
                f"{new_cls.category} ({new_cls.confidence:.2f})"
            ),
            fingerprint=f"fp_change:{device.mac}:{prev_category}->{new_cls.category}",
            ts=ts,
            mac=device.mac,
            zone=device.last_zone,
            details={
                "previous_category": prev_category,
                "previous_confidence": prev_confidence,
                "new_category": new_cls.category,
                "new_confidence": new_cls.confidence,
            },
        )

    def check_critical_assets(
        self,
        store: Store,
        cfg: DetectionConfig,
        ts: float | None = None,
    ) -> list[Alert]:
        current = now() if ts is None else ts
        alerts: list[Alert] = []
        for device in store.list_devices():
            if not device.critical or device.status == DeviceStatus.IGNORED:
                continue
            age = current - device.last_seen
            if age > cfg.critical_asset_down_after:
                alerts.append(
                    Alert(
                        type=AlertType.CRITICAL_ASSET_DOWN,
                        severity=Severity.HIGH,
                        message=(
                            f"Critical asset unseen for {int(age)}s: {device.label()}"
                        ),
                        fingerprint=f"asset_down:{device.mac}",
                        ts=current,
                        mac=device.mac,
                        zone=device.last_zone,
                        details={
                            "last_seen": device.last_seen,
                            "unseen_seconds": round(age, 1),
                        },
                    )
                )
        return alerts
