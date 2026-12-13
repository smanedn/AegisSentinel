"""Deduplicating alert dispatcher."""

from __future__ import annotations

import logging

from aegis.alerting.channels import AlertChannel, build_channel
from aegis.config import AlertingConfig
from aegis.db import Store
from aegis.domain import Alert, Severity

log = logging.getLogger(__name__)


class AlertDispatcher:
    """Persists alerts to SQLite with cooldown deduplication and notifies channels."""

    def __init__(
        self,
        store: Store,
        config: AlertingConfig | None = None,
        channels: list[tuple[Severity, AlertChannel]] | None = None,
    ) -> None:
        self.store = store
        self.config = config or AlertingConfig()
        if channels is not None:
            self.channels = list(channels)
        else:
            self.channels = [
                (ch.min_severity, build_channel(ch)) for ch in self.config.channels
            ]

    def emit(self, alert: Alert) -> bool:
        """Persist and dispatch ``alert`` unless an identical fingerprint is within cooldown."""
        if self.config.cooldown_seconds > 0:
            last_ts = self.store.last_alert_ts(alert.fingerprint)
            if last_ts is not None and (alert.ts - last_ts) < self.config.cooldown_seconds:
                log.debug(
                    "suppressing duplicate alert %s (cooldown active)", alert.fingerprint
                )
                return False
        self.store.add_alert(alert)
        for min_severity, channel in self.channels:
            if alert.severity < min_severity:
                continue
            try:
                channel.send(alert)
            except Exception:
                log.exception("alert channel %s failed", type(channel).__name__)
        return True

    def emit_many(self, alerts: list[Alert]) -> list[Alert]:
        emitted: list[Alert] = []
        for alert in alerts:
            if self.emit(alert):
                emitted.append(alert)
        return emitted
