"""Self-diagnostic healthcheck runner (verifies runtime, DB, rules, E2E pipeline & XSS)."""

from __future__ import annotations

import importlib
import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aegis.classify import Classifier
from aegis.config import load_config
from aegis.db import Store
from aegis.discovery import netif
from aegis.domain import AlertType, Device
from aegis.enrichment.oui import OuiDatabase
from aegis.export import render_html_report
from aegis.segmentation.policy import load_policy


@dataclass(slots=True)
class CheckItem:
    name: str
    status: str  # "ok" | "warn" | "fail"
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


def _active_arp_backend() -> str:
    if netif.has_af_packet():
        return "raw (AF_PACKET)"
    if importlib.util.find_spec("scapy") is not None:
        return "scapy"
    return "system (arp -a)"


def run_healthcheck(config_path: str | Path | None = None) -> tuple[bool, list[CheckItem]]:
    items: list[CheckItem] = []

    # 1. Python runtime & ARP backend
    ver = sys.version_info
    if ver >= (3, 11):
        items.append(
            CheckItem(
                "python_runtime",
                "ok",
                f"Python {ver.major}.{ver.minor}.{ver.micro}; ARP backend={_active_arp_backend()}",
            )
        )
    else:
        items.append(
            CheckItem(
                "python_runtime",
                "fail",
                f"Python >= 3.11 required, found {ver.major}.{ver.minor}.{ver.micro}",
            )
        )

    # 2. Core module imports
    modules = [
        "aegis.domain",
        "aegis.config",
        "aegis.db",
        "aegis.classify",
        "aegis.detection",
        "aegis.alerting",
        "aegis.segmentation",
        "aegis.discovery.arp",
        "aegis.discovery.mdns",
        "aegis.discovery.ssdp",
        "aegis.discovery.netbios",
        "aegis.discovery.dhcp_passive",
        "aegis.discovery.portprobe",
        "aegis.discovery.icmp",
        "aegis.integrations",
        "aegis.probe_agent",
        "aegis.export",
        "aegis.pipeline",
        "aegis.api",
        "aegis.cli",
    ]
    try:
        for mod in modules:
            importlib.import_module(mod)
        items.append(CheckItem("module_imports", "ok", f"{len(modules)} core modules imported"))
    except Exception as exc:  # noqa: BLE001
        items.append(CheckItem("module_imports", "fail", f"{type(exc).__name__}: {exc}"))

    # 3. IEEE OUI database
    try:
        oui = OuiDatabase.load(None)
        hik = oui.lookup("44:19:b6:aa:bb:cc") or ""
        syn = oui.lookup("00:11:32:aa:bb:cc") or ""
        if len(oui) > 0 and "Hikvision" in hik and "Synology" in syn:
            items.append(CheckItem("oui_database", "ok", f"{len(oui)} entries loaded (seed verified)"))
        else:
            items.append(CheckItem("oui_database", "fail", "OUI lookup mismatch on seed vendors"))
    except Exception as exc:  # noqa: BLE001
        items.append(CheckItem("oui_database", "fail", f"{type(exc).__name__}: {exc}"))

    # 4. Classification rules
    try:
        clf = Classifier.load(None)
        if len(clf.rules) >= 40:
            items.append(CheckItem("classification_rules", "ok", f"{len(clf.rules)} default rules loaded"))
        else:
            items.append(
                CheckItem("classification_rules", "fail", f"only {len(clf.rules)} rules loaded")
            )
    except Exception as exc:  # noqa: BLE001
        items.append(CheckItem("classification_rules", "fail", f"{type(exc).__name__}: {exc}"))

    # 5. Configuration & policy validation
    try:
        if config_path is not None:
            cfg = load_config(config_path)
            pol_msg = ""
            if cfg.policy_file is not None:
                pol = load_policy(cfg.policy_file, known_zones=set(cfg.zone_names()))
                pol_msg = f", {len(pol.rules)} policy rules"
            db_check = Store(cfg.database)
            try:
                integrity = db_check._query("PRAGMA integrity_check")[0][0]
            finally:
                db_check.close()
            items.append(
                CheckItem(
                    "config_and_database",
                    "ok" if integrity == "ok" else "fail",
                    f"{len(cfg.zones)} zone(s){pol_msg}; sqlite={integrity}",
                )
            )
        else:
            root = Path(__file__).resolve().parents[2]
            ex_cfg = root / "config" / "aegis.example.toml"
            ex_pol = root / "config" / "policy.example.toml"
            if ex_cfg.is_file() and ex_pol.is_file():
                cfg = load_config(ex_cfg)
                pol = load_policy(ex_pol, known_zones=set(cfg.zone_names()))
                items.append(
                    CheckItem(
                        "example_configs",
                        "ok",
                        f"validated {len(cfg.zones)} zones and {len(pol.rules)} policy rules",
                    )
                )
            else:
                items.append(
                    CheckItem(
                        "example_configs",
                        "warn",
                        "example configs not present in package install; pass -c CONFIG to validate live config",
                    )
                )
    except Exception as exc:  # noqa: BLE001
        items.append(CheckItem("config_validation", "fail", f"{type(exc).__name__}: {exc}"))

    # 6. In-memory SQLite store integrity
    try:
        mem = Store(":memory:")
        try:
            with mem.transaction():
                mem.set_meta("healthcheck", "ok")
            integrity = mem._query("PRAGMA integrity_check")[0][0]
            if integrity != "ok" or mem.get_meta("healthcheck") != "ok":
                raise RuntimeError(f"integrity_check={integrity}")
        finally:
            mem.close()
        items.append(CheckItem("sqlite_store", "ok", "transactions and PRAGMA integrity_check passed"))
    except Exception as exc:  # noqa: BLE001
        items.append(CheckItem("sqlite_store", "fail", f"{type(exc).__name__}: {exc}"))

    # 7. Mocked E2E pipeline dry-run (discovery -> classify -> rogue -> segmentation)
    try:
        from aegis.windows_launcher import build_demo_pipeline

        demo_store = Store(":memory:")
        try:
            build_demo_pipeline(demo_store)
            devs = demo_store.list_devices()
            alert_types = {a.type for a in demo_store.list_alerts(limit=50)}
            seg = demo_store.latest_seg_run()
            if (
                len(devs) == 6
                and AlertType.NEW_DEVICE in alert_types
                and AlertType.MISPLACED_DEVICE in alert_types
                and AlertType.SEGMENTATION_VIOLATION in alert_types
                and seg is not None
                and seg.violations > 0
            ):
                items.append(
                    CheckItem(
                        "e2e_pipeline_dry_run",
                        "ok",
                        f"6 devices classified, {seg.violations} segmentation violations detected",
                    )
                )
            else:
                items.append(
                    CheckItem("e2e_pipeline_dry_run", "fail", "unexpected demo pipeline results")
                )
        finally:
            demo_store.close()
    except Exception as exc:  # noqa: BLE001
        items.append(CheckItem("e2e_pipeline_dry_run", "fail", f"{type(exc).__name__}: {exc}"))

    # 8. HTML report XSS escaping verification
    try:
        xss_store = Store(":memory:")
        try:
            xss_store.save_device(
                Device(
                    mac="aa:bb:cc:dd:ee:01",
                    first_seen=1.0,
                    last_seen=2.0,
                    hostname="<script>alert(1)</script>",
                    last_ip="192.0.2.10",
                    last_zone="iot",
                )
            )
            rendered = render_html_report(xss_store)
            if "<script>alert(1)</script>" in rendered:
                raise RuntimeError("unescaped <script> tag found in HTML report")
            if "&lt;script&gt;alert(1)&lt;/script&gt;" not in rendered:
                raise RuntimeError("escaped payload missing from HTML report")
        finally:
            xss_store.close()
        items.append(CheckItem("html_xss_escaping", "ok", "HTML report safely escaped XSS payload"))
    except Exception as exc:  # noqa: BLE001
        items.append(CheckItem("html_xss_escaping", "fail", f"{type(exc).__name__}: {exc}"))

    healthy = all(item.status != "fail" for item in items)
    return healthy, items
