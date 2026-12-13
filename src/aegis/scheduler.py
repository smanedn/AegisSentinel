"""Background scheduler and passive ARP listener threads."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable

from aegis.config import ZoneConfig
from aegis.enrichment.oui_update import update_oui
from aegis.pipeline import Pipeline

log = logging.getLogger(__name__)


class Scheduler:
    """Runs periodic discovery/check loops and passive ARP sniffers."""

    def __init__(self, pipeline: Pipeline, *, passive: bool = True) -> None:
        self.pipeline = pipeline
        self.passive = passive
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def _loop(self, name: str, interval: float, fn: Callable[[], object]) -> None:
        log.info("scheduler task %s started (interval=%.0fs)", name, interval)
        # Wait a short beat before running so startup completes cleanly, except ARP on boot.
        if name != "arp_scan" and self._stop.wait(min(5.0, interval)):
            return
        while not self._stop.is_set():
            try:
                fn()
            except Exception:
                log.exception("scheduled task %s failed", name)
            if self._stop.wait(interval):
                break

    def _passive_worker(self, zone: ZoneConfig) -> None:
        while not self._stop.is_set():
            try:
                self.pipeline.runner.stream_passive_arp(
                    zone,
                    lambda ev, z=zone: self.pipeline.handle_passive_arp_event(z, ev),
                    self._stop,
                )
            except Exception:
                if self._stop.is_set():
                    break
                log.exception("passive ARP monitor on %s crashed; restarting in 10s", zone.name)
                if self._stop.wait(10.0):
                    break

    def _enrich_all_zones(self) -> None:
        for zone in self.pipeline.config.zones:
            if zone.scan:
                self.pipeline.enrich_zone(zone)

    def _update_oui(self) -> None:
        update_oui(self.pipeline.config.oui_dir)

    def _prune_db(self) -> None:
        days = self.pipeline.config.retention_days
        if days > 0:
            self.pipeline.store.prune_all(days)

    def start(self) -> None:
        sched = self.pipeline.config.schedule
        jobs: list[tuple[str, float, Callable[[], object]]] = [
            ("arp_scan", sched.arp_interval, self.pipeline.scan_arp),
            ("enrich", sched.enrich_interval, self._enrich_all_zones),
            ("asset_check", sched.asset_check_interval, self.pipeline.check_assets),
        ]
        if self.pipeline.policy is not None and sched.segmentation_interval > 0:
            jobs.append(
                ("segmentation", sched.segmentation_interval, self.pipeline.check_segmentation)
            )
        if self.pipeline.config.routers and sched.router_sync_interval > 0:
            jobs.append(
                ("router_sync", sched.router_sync_interval, self.pipeline.sync_routers)
            )
        if self.pipeline.config.retention_days > 0 and sched.prune_interval > 0:
            jobs.append(("db_prune", sched.prune_interval, self._prune_db))
        if sched.oui_update_interval > 0:
            jobs.append(("oui_update", sched.oui_update_interval, self._update_oui))

        for name, interval, fn in jobs:
            if interval <= 0:
                continue
            t = threading.Thread(
                target=self._loop, args=(name, interval, fn), name=f"aegis-{name}", daemon=True
            )
            t.start()
            self._threads.append(t)

        if self.passive:
            for zone in self.pipeline.config.zones:
                if not zone.passive:
                    continue
                t = threading.Thread(
                    target=self._passive_worker,
                    args=(zone,),
                    name=f"aegis-passive-{zone.name}",
                    daemon=True,
                )
                t.start()
                self._threads.append(t)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=timeout)
        self._threads.clear()
