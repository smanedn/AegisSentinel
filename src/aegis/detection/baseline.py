"""Baseline learning window management."""

from __future__ import annotations

from aegis.db import Store
from aegis.domain import DeviceStatus, now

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
