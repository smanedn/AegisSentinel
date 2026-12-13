"""Baseline learning window management."""

from __future__ import annotations

from typing import Any

from aegis.db import Store
from aegis.domain import CATEGORIES, Device, DeviceStatus, fmt_ts, now
from aegis.enrichment.mac import InvalidMac, normalize_mac

LEARNING_META_KEY = "learning_until"


def start_learning(
    store: Store,
    duration_seconds: float,
    *,
    approve_existing: bool = True,
    now_ts: float | None = None,
) -> float:
    """Open a baseline learning window; devices seen before ``until`` are auto-approved."""
    if duration_seconds <= 0:
        raise ValueError("duration_seconds must be positive")
    ts = now() if now_ts is None else now_ts
    until = ts + duration_seconds
    store.set_meta(LEARNING_META_KEY, f"{until:.3f}")
    if approve_existing:
        approve_all_new(store)
    return until


def stop_learning(store: Store) -> None:
    store.delete_meta(LEARNING_META_KEY)


def learning_until(store: Store) -> float | None:
    raw = store.get_meta(LEARNING_META_KEY)
    if raw is None:
        return None
    try:
        return float(raw)
    except ValueError:
        return None


def is_learning(store: Store, ts: float | None = None) -> bool:
    until = learning_until(store)
    if until is None:
        return False
    current = now() if ts is None else ts
    return current <= until


def approve_all_new(store: Store, since: float | None = None) -> int:
    """Approve every device currently in ``NEW`` status."""
    count = 0
    for device in store.list_devices(status=DeviceStatus.NEW, seen_since=since):
        device.status = DeviceStatus.APPROVED
        store.save_device(device)
        count += 1
    return count


def export_baseline(store: Store) -> dict[str, Any]:
    """Export approved/rejected/ignored devices and overrides as portable JSON."""
    entries: list[dict[str, Any]] = []
    for dev in store.list_devices():
        if dev.status == DeviceStatus.NEW and dev.category_override is None and not dev.critical:
            continue
        entries.append({
            "mac": dev.mac,
            "status": dev.status.value,
            "category_override": dev.category_override,
            "owner": dev.owner,
            "notes": dev.notes,
            "critical": dev.critical,
            "hostname": dev.hostname,
            "vendor": dev.vendor,
        })
    return {
        "schema": "aegis.baseline.v1",
        "exported_at": fmt_ts(now()),
        "devices": entries,
    }


def import_baseline(
    store: Store, payload: dict[str, Any], *, ts: float | None = None
) -> dict[str, int]:
    """Import portable baseline entries into ``store`` without losing seen timestamps."""
    raw_devices = payload.get("devices")
    if not isinstance(raw_devices, list):
        raise ValueError("baseline payload must contain a 'devices' list")

    current = now() if ts is None else ts
    created = 0
    updated = 0
    for idx, item in enumerate(raw_devices):
        if not isinstance(item, dict) or "mac" not in item:
            raise ValueError(f"baseline devices[{idx}]: missing 'mac'")
        try:
            mac = normalize_mac(str(item["mac"]))
        except InvalidMac as exc:
            raise ValueError(f"baseline devices[{idx}]: {exc}") from exc

        status_raw = str(item.get("status", DeviceStatus.APPROVED.value))
        try:
            status = DeviceStatus(status_raw)
        except ValueError as exc:
            raise ValueError(f"baseline devices[{idx}]: invalid status {status_raw!r}") from exc

        cat_override = item.get("category_override")
        if cat_override is not None:
            cat_override = str(cat_override)
            if cat_override not in CATEGORIES:
                raise ValueError(
                    f"baseline devices[{idx}]: unknown category {cat_override!r}"
                )

        existing = store.get_device(mac)
        if existing is None:
            dev = Device(
                mac=mac,
                first_seen=current,
                last_seen=current,
                vendor=item.get("vendor"),
                hostname=item.get("hostname"),
                status=status,
                category_override=cat_override,
                owner=item.get("owner"),
                notes=item.get("notes"),
                critical=bool(item.get("critical", False)),
            )
            created += 1
        else:
            dev = existing
            dev.status = status
            dev.category_override = cat_override
            if "owner" in item:
                dev.owner = item["owner"]
            if "notes" in item:
                dev.notes = item["notes"]
            if "critical" in item:
                dev.critical = bool(item["critical"])
            if not dev.hostname and item.get("hostname"):
                dev.hostname = str(item["hostname"])
            if not dev.vendor and item.get("vendor"):
                dev.vendor = str(item["vendor"])
            updated += 1
        store.save_device(dev)

    return {"created": created, "updated": updated}
