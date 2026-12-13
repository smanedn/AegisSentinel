"""Command-line interface for AegisSentinel (stdlib argparse)."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from pathlib import Path
from typing import Any

from aegis import __version__
from aegis.api.server import ApiServer
from aegis.config import AppConfig, ConfigError, load_config
from aegis.db import Store
from aegis.detection.baseline import (
    approve_all_new,
    export_baseline,
    import_baseline,
    is_learning,
    learning_until,
    start_learning,
    stop_learning,
)
from aegis.domain import CATEGORIES, DeviceStatus, category_matches, fmt_ts
from aegis.enrichment.mac import InvalidMac, is_randomized, normalize_mac, virtual_nic_kind
from aegis.enrichment.oui import OuiDatabase
from aegis.enrichment.oui_update import update_oui
from aegis.export import (
    export_alerts_csv,
    export_alerts_json,
    export_devices_csv,
    export_devices_json,
    render_html_report,
    render_prometheus_metrics,
)
from aegis.healthcheck import run_healthcheck
from aegis.logging_setup import configure_logging
from aegis.pipeline import Pipeline
from aegis.probe_agent import ProbeAgentServer
from aegis.runner import ZoneRunner
from aegis.scheduler import Scheduler
from aegis.segmentation.netns import setup_all, teardown_all, zone_netns_status
from aegis.segmentation.policy import PolicyError


def parse_duration(spec: str) -> float:
    """Parse ``30s``, ``15m``, ``24h``, ``7d``, or plain seconds into a float."""
    s = spec.strip().lower()
    if not s:
        raise ValueError("empty duration")
    multipliers = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
    if s[-1] in multipliers:
        num = float(s[:-1])
        val = num * multipliers[s[-1]]
    else:
        val = float(s)
    if val <= 0:
        raise ValueError("duration must be positive")
    return val


def _print_table(headers: list[str], rows: list[list[str]]) -> None:
    if not rows:
        return
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*headers))
    print(fmt.format(*("-" * w for w in widths)))
    for row in rows:
        print(fmt.format(*row))


def _open_pipeline(cfg: AppConfig) -> tuple[Store, Pipeline]:
    store = Store(cfg.database)
    try:
        return store, Pipeline(store, cfg)
    except BaseException:
        store.close()
        raise


def _cmd_scan(args: argparse.Namespace, cfg: AppConfig) -> int:
    store, pipeline = _open_pipeline(cfg)
    try:
        summary = pipeline.full_scan(
            args.zone or None,
            enrich=not args.no_enrich,
            force_probe=args.force_probe,
        )
        if args.json:
            print(json.dumps(summary.to_dict(), indent=2))
        else:
            print(
                f"Scanned zones: {', '.join(summary.zones_scanned) or '-'}; "
                f"devices seen: {summary.devices_seen}; new: {summary.new_devices}; "
                f"alerts emitted: {summary.alerts_emitted}"
            )
            for zone_name, err in summary.errors.items():
                print(f"Error [{zone_name}]: {err}", file=sys.stderr)
        return 1 if summary.errors and not summary.zones_scanned else 0
    finally:
        store.close()


def _cmd_devices(args: argparse.Namespace, cfg: AppConfig) -> int:
    store = Store(cfg.database)
    try:
        if args.dev_action == "list":
            status = DeviceStatus(args.status) if args.status else None
            devices = store.list_devices(zone=args.zone, status=status)
            if args.category:
                devices = [
                    d for d in devices if category_matches(args.category, d.effective_category)
                ]
            if args.json:
                print(json.dumps([d.to_dict() for d in devices], indent=2))
                return 0
            if not devices:
                print("No devices in inventory.")
                return 0
            rows = [
                [
                    d.last_zone or "-",
                    d.last_ip or "-",
                    d.mac + ("*" if d.mac_randomized else ""),
                    d.vendor or "-",
                    d.hostname or "-",
                    f"{d.effective_category} ({int(d.effective_confidence * 100)}%)",
                    d.status.value,
                    fmt_ts(d.last_seen),
                ]
                for d in devices
            ]
            _print_table(
                ["ZONE", "IP", "MAC", "VENDOR", "HOSTNAME", "CATEGORY", "STATUS", "LAST SEEN"],
                rows,
            )
            return 0

        mac = normalize_mac(args.mac)
        device = store.get_device(mac)
        if device is None:
            print(f"Device not found: {mac}", file=sys.stderr)
            return 1

        if args.dev_action == "show":
            svcs = store.services_for(mac)
            if args.json:
                payload = device.to_dict()
                payload["services"] = [
                    {
                        "kind": s.kind,
                        "name": s.name,
                        "port": s.port,
                        "txt": s.txt,
                        "hostname": s.hostname,
                        "instance": s.instance,
                    }
                    for s in svcs
                ]
                print(json.dumps(payload, indent=2))
                return 0
            print(f"MAC:         {device.mac} (randomized={device.mac_randomized})")
            print(f"Vendor:      {device.vendor or '-'}")
            print(f"Hostname:    {device.hostname or '-'}")
            print(f"Zone / IP:   {device.last_zone or '-'} / {device.last_ip or '-'}")
            print(
                f"Category:    {device.effective_category} "
                f"(confidence={device.effective_confidence:.2f}, auto={device.category})"
            )
            print(f"Status:      {device.status.value} (critical={device.critical})")
            print(f"Owner:       {device.owner or '-'}")
            print(f"First seen:  {fmt_ts(device.first_seen)}")
            print(f"Last seen:   {fmt_ts(device.last_seen)}")
            if device.evidence:
                print("Evidence:")
                for ev in device.evidence:
                    print(
                        f"  - [{ev.category}] +{ev.points} ({ev.rule}: {ev.kind}={ev.value})"
                    )
            if svcs:
                print("Services:")
                for s in svcs:
                    print(f"  - {s.kind}: {s.name} (port={s.port or '-'})")
            return 0

        if args.dev_action in ("approve", "reject", "ignore"):
            mapping = {
                "approve": DeviceStatus.APPROVED,
                "reject": DeviceStatus.REJECTED,
                "ignore": DeviceStatus.IGNORED,
            }
            device.status = mapping[args.dev_action]
            store.save_device(device)
            print(f"{device.mac} -> {device.status.value}")
            return 0

        if args.dev_action == "set":
            if args.status:
                device.status = DeviceStatus(args.status)
            if args.category is not None:
                if args.category == "clear":
                    device.category_override = None
                elif args.category not in CATEGORIES:
                    print(f"Unknown category: {args.category}", file=sys.stderr)
                    return 2
                else:
                    device.category_override = args.category
            if args.owner is not None:
                device.owner = args.owner or None
            if args.notes is not None:
                device.notes = args.notes or None
            if args.critical is not None:
                device.critical = args.critical
            store.save_device(device)
            print(f"Updated {device.mac}")
            return 0
    finally:
        store.close()
    return 0


def _cmd_baseline(args: argparse.Namespace, cfg: AppConfig) -> int:
    store = Store(cfg.database)
    try:
        if args.base_action == "learn":
            dur = parse_duration(args.duration)
            until = start_learning(store, dur, approve_existing=not args.keep_existing)
            print(f"Baseline learning enabled until {fmt_ts(until)}")
            return 0
        if args.base_action == "stop":
            stop_learning(store)
            print("Baseline learning stopped.")
            return 0
        if args.base_action == "approve-all":
            count = approve_all_new(store)
            print(f"Approved {count} new device(s).")
            return 0
        if args.base_action == "status":
            until = learning_until(store)
            active = is_learning(store)
            if active and until is not None:
                print(f"Learning mode ACTIVE until {fmt_ts(until)}")
            else:
                print("Learning mode inactive.")
            return 0
        if args.base_action == "export":
            text = json.dumps(export_baseline(store), indent=2)
            if args.output:
                out_path = Path(args.output)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(text, encoding="utf-8")
                print(f"Exported baseline to {out_path}")
            else:
                print(text)
            return 0
        if args.base_action == "import":
            payload = json.loads(Path(args.file).read_text(encoding="utf-8"))
            counts = import_baseline(store, payload)
            print(
                f"Imported baseline: {counts['created']} created, {counts['updated']} updated."
            )
            return 0
    finally:
        store.close()
    return 0


def _cmd_alerts(args: argparse.Namespace, cfg: AppConfig) -> int:
    store = Store(cfg.database)
    try:
        if args.alert_action == "list":
            mac = normalize_mac(args.mac) if args.mac else None
            alerts = store.list_alerts(
                unacknowledged_only=args.unacked, limit=args.limit, mac=mac
            )
            if args.json:
                print(json.dumps([a.to_dict() for a in alerts], indent=2))
                return 0
            if not alerts:
                print("No alerts found.")
                return 0
            rows = [
                [
                    str(a.id or "-"),
                    a.severity.name,
                    a.type.value,
                    a.zone or "-",
                    "yes" if a.acknowledged else "no",
                    fmt_ts(a.ts),
                    a.message,
                ]
                for a in alerts
            ]
            _print_table(["ID", "SEVERITY", "TYPE", "ZONE", "ACK", "TIME", "MESSAGE"], rows)
            return 0
        if args.alert_action == "ack":
            if not store.ack_alert(args.id):
                print(f"Alert #{args.id} not found", file=sys.stderr)
                return 1
            print(f"Acknowledged alert #{args.id}")
            return 0
    finally:
        store.close()
    return 0


def _cmd_seg(args: argparse.Namespace, cfg: AppConfig) -> int:
    if args.seg_action in ("setup", "teardown"):
        fn = setup_all if args.seg_action == "setup" else teardown_all
        plan = fn(cfg.zones, dry_run=args.dry_run)
        if not plan:
            print("No zones define a 'netns' in configuration.")
            return 0
        for zname, cmds in plan.items():
            prefix = "[dry-run] " if args.dry_run else ""
            print(f"{prefix}Zone {zname}:")
            for cmd in cmds:
                print("  " + " ".join(cmd))
        return 0

    if args.seg_action == "status":
        runner = ZoneRunner()
        rows = []
        for z in cfg.zones:
            st = zone_netns_status(z, runner)
            rows.append([
                st["zone"],
                st["netns"],
                st["interface"],
                "ok" if st["ok"] else "error",
                str(st.get("ip") or st.get("error") or "-"),
            ])
        _print_table(["ZONE", "NETNS", "IFACE", "STATE", "DETAIL"], rows)
        return 0

    if args.seg_action == "check":
        store, pipeline = _open_pipeline(cfg)
        try:
            run, results, alerts = pipeline.check_segmentation(rule_filter=args.rule)
            if args.json:
                print(
                    json.dumps(
                        {
                            "run": {
                                "id": run.id,
                                "total": run.total,
                                "violations": run.violations,
                                "inconclusive": run.inconclusive,
                            },
                            "results": [r.to_dict() for r in results],
                            "alerts": [a.to_dict() for a in alerts],
                        },
                        indent=2,
                    )
                )
            else:
                rows = [
                    [
                        r.rule,
                        r.src_zone,
                        r.dst_label or r.dst_ip,
                        f"{r.protocol}/{r.port}" if r.port else r.protocol,
                        r.expected,
                        f"{r.observed} ({r.verdict})",
                        "VIOLATION"
                        if r.violation
                        else ("INCONCLUSIVE" if r.verdict == "inconclusive" else "PASS"),
                    ]
                    for r in results
                ]
                _print_table(
                    ["RULE", "FROM", "TARGET", "ENDPOINT", "EXPECT", "OBSERVED", "RESULT"],
                    rows,
                )
                print(
                    f"\nSummary: {run.total} probe(s), {run.violations} violation(s), "
                    f"{run.inconclusive} inconclusive."
                )
            return 1 if run.violations > 0 else 0
        finally:
            store.close()
    return 0


def _cmd_oui(args: argparse.Namespace, cfg: AppConfig | None) -> int:
    oui_dir = cfg.oui_dir if cfg else Path("data/oui")
    if args.oui_action == "lookup":
        mac = normalize_mac(args.mac)
        db = OuiDatabase.load(oui_dir)
        vendor = db.lookup(mac)
        print(f"MAC:        {mac}")
        print(f"Vendor:     {vendor or 'Unknown'}")
        print(f"Randomized: {is_randomized(mac)}")
        print(f"Virtual:    {virtual_nic_kind(mac) or '-'}")
        return 0
    if args.oui_action == "update":
        counts = update_oui(oui_dir)
        for name, count in counts.items():
            print(f"Updated {name}: {count} entries")
        return 0
    return 0


def _cmd_export(args: argparse.Namespace, cfg: AppConfig) -> int:
    store = Store(cfg.database)
    try:
        kind = args.export_kind
        fmt = args.format
        if kind == "devices":
            content = export_devices_csv(store) if fmt == "csv" else export_devices_json(store)
        elif kind == "alerts":
            content = (
                export_alerts_csv(store, unacked_only=args.unacked)
                if fmt == "csv"
                else export_alerts_json(store, unacked_only=args.unacked)
            )
        elif kind == "report":
            content = render_html_report(store)
        elif kind == "metrics":
            content = render_prometheus_metrics(store)
        else:
            raise ValueError(f"unsupported export kind {kind!r}")
    finally:
        store.close()

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")
        print(f"Exported {kind} to {out_path}")
    else:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")
    return 0


def _cmd_sync(args: argparse.Namespace, cfg: AppConfig) -> int:
    store, pipeline = _open_pipeline(cfg)
    try:
        summary = pipeline.sync_routers(args.router or None)
        if args.json:
            print(json.dumps(summary.to_dict(), indent=2))
        else:
            print(
                f"Synced zones: {', '.join(summary.zones_scanned) or '-'}; "
                f"devices seen: {summary.devices_seen}; new: {summary.new_devices}; "
                f"alerts emitted: {summary.alerts_emitted}"
            )
            for name, err in summary.errors.items():
                print(f"Error [{name}]: {err}", file=sys.stderr)
        return 1 if summary.errors and not summary.zones_scanned else 0
    finally:
        store.close()


def _cmd_db(args: argparse.Namespace, cfg: AppConfig) -> int:
    store = Store(cfg.database)
    try:
        if args.db_action == "prune":
            days = cfg.retention_days if args.days is None else args.days
            if days <= 0:
                print("Retention is disabled (days <= 0); nothing pruned.")
                return 0
            counts = store.prune_all(days)
            print(
                f"Pruned records older than {days} day(s): "
                f"observations={counts['observations']}, "
                f"seg_runs={counts['seg_runs']}, alerts={counts['alerts']}"
            )
            return 0
    finally:
        store.close()
    return 0


def _cmd_run(args: argparse.Namespace, cfg: AppConfig) -> int:
    store, pipeline = _open_pipeline(cfg)
    api: ApiServer | None = None
    scheduler = Scheduler(pipeline, passive=not args.no_passive)
    stop_ev = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_ev.set()

    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)

    try:
        if cfg.api.enabled and not args.no_api:
            api = ApiServer(pipeline)
            api.start_background()
            print(f"API/Dashboard listening on {api.scheme}://{cfg.api.bind}:{api.port}/")
        scheduler.start()
        while not stop_ev.is_set():
            stop_ev.wait(1.0)
    finally:
        scheduler.stop()
        if api is not None:
            api.stop()
        store.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="AegisSentinel: LAN asset inventory, rogue device detector, and VLAN segmentation verifier.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-c", "--config", help="Path to aegis.toml configuration file")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Run active ARP + mDNS + TCP probe discovery")
    p_scan.add_argument("--zone", action="append", help="Limit scan to a specific zone (repeatable)")
    p_scan.add_argument("--no-enrich", action="store_true", help="Skip mDNS and TCP port probing")
    p_scan.add_argument("--force-probe", action="store_true", help="Re-probe ports regardless of age")
    p_scan.add_argument("--json", action="store_true", help="Output JSON")

    # devices
    p_dev = sub.add_parser("devices", help="Inspect and manage discovered devices")
    dev_sub = p_dev.add_subparsers(dest="dev_action", required=True)
    p_dev_list = dev_sub.add_parser("list", help="List known devices")
    p_dev_list.add_argument("--zone", help="Filter by zone")
    p_dev_list.add_argument("--status", choices=[s.value for s in DeviceStatus], help="Filter by status")
    p_dev_list.add_argument("--category", help="Filter by category glob (e.g. 'iot.*')")
    p_dev_list.add_argument("--json", action="store_true")

    p_dev_show = dev_sub.add_parser("show", help="Show device details and evidence")
    p_dev_show.add_argument("mac")
    p_dev_show.add_argument("--json", action="store_true")

    for act in ("approve", "reject", "ignore"):
        p_act = dev_sub.add_parser(act, help=f"Mark device as {act}d")
        p_act.add_argument("mac")

    p_dev_set = dev_sub.add_parser("set", help="Update device attributes")
    p_dev_set.add_argument("mac")
    p_dev_set.add_argument("--status", choices=[s.value for s in DeviceStatus])
    p_dev_set.add_argument("--category", help="Override category, or 'clear'")
    p_dev_set.add_argument("--owner")
    p_dev_set.add_argument("--notes")
    p_dev_set.add_argument("--critical", action="store_true", default=None)
    p_dev_set.add_argument("--no-critical", dest="critical", action="store_false")

    # baseline
    p_base = sub.add_parser("baseline", help="Manage baseline learning mode")
    base_sub = p_base.add_subparsers(dest="base_action", required=True)
    p_learn = base_sub.add_parser("learn", help="Enable learning window (e.g. 24h)")
    p_learn.add_argument("--duration", default="24h")
    p_learn.add_argument("--keep-existing", action="store_true", help="Do not approve existing NEW devices")
    base_sub.add_parser("status", help="Show learning mode status")
    base_sub.add_parser("stop", help="Stop learning mode")
    base_sub.add_parser("approve-all", help="Approve all NEW devices")
    p_base_exp = base_sub.add_parser("export", help="Export portable baseline JSON")
    p_base_exp.add_argument("-o", "--output", help="Write baseline JSON to file")
    p_base_imp = base_sub.add_parser("import", help="Import portable baseline JSON")
    p_base_imp.add_argument("file", help="Path to baseline JSON file")

    # alerts
    p_alr = sub.add_parser("alerts", help="View and acknowledge alerts")
    alr_sub = p_alr.add_subparsers(dest="alert_action", required=True)
    p_alr_list = alr_sub.add_parser("list", help="List alerts")
    p_alr_list.add_argument("--unacked", action="store_true", help="Only unacknowledged alerts")
    p_alr_list.add_argument("--mac", help="Filter by MAC")
    p_alr_list.add_argument("--limit", type=int, default=100)
    p_alr_list.add_argument("--json", action="store_true")
    p_alr_ack = alr_sub.add_parser("ack", help="Acknowledge an alert")
    p_alr_ack.add_argument("id", type=int)

    # seg
    p_seg = sub.add_parser("seg", help="Verify VLAN segmentation and manage netns")
    seg_sub = p_seg.add_subparsers(dest="seg_action", required=True)
    p_seg_check = seg_sub.add_parser("check", help="Run segmentation reachability & placement checks")
    p_seg_check.add_argument("--rule", help="Run only the named rule")
    p_seg_check.add_argument("--json", action="store_true")
    seg_sub.add_parser("status", help="Check zone network namespace status")
    p_seg_setup = seg_sub.add_parser("setup", help="Create per-zone network namespaces")
    p_seg_setup.add_argument("--dry-run", action="store_true")
    p_seg_tear = seg_sub.add_parser("teardown", help="Delete per-zone network namespaces")
    p_seg_tear.add_argument("--dry-run", action="store_true")

    # oui
    p_oui = sub.add_parser("oui", help="IEEE OUI vendor database utilities")
    oui_sub = p_oui.add_subparsers(dest="oui_action", required=True)
    p_oui_l = oui_sub.add_parser("lookup", help="Look up vendor and MAC properties")
    p_oui_l.add_argument("mac")
    oui_sub.add_parser("update", help="Download latest IEEE OUI CSV registries")

    # export
    p_exp = sub.add_parser("export", help="Export inventory, alerts, HTML report, or Prometheus metrics")
    p_exp.add_argument("export_kind", choices=["devices", "alerts", "report", "metrics"])
    p_exp.add_argument("--format", choices=["json", "csv"], default="json")
    p_exp.add_argument("--unacked", action="store_true", help="Only unacknowledged alerts")
    p_exp.add_argument("-o", "--output", help="Write output to file instead of stdout")

    # healthcheck
    p_hc = sub.add_parser("healthcheck", help="Run self-diagnostic healthcheck")
    p_hc.add_argument("--json", action="store_true", help="Output JSON")

    # sync
    p_sync = sub.add_parser("sync", help="Pull ARP & DHCP leases from configured routers")
    p_sync.add_argument("--router", action="append", help="Limit sync to named router(s)")
    p_sync.add_argument("--json", action="store_true", help="Output JSON")

    # db
    p_db = sub.add_parser("db", help="Database maintenance utilities")
    db_sub = p_db.add_subparsers(dest="db_action", required=True)
    p_db_prune = db_sub.add_parser("prune", help="Remove historical records past retention")
    p_db_prune.add_argument("--days", type=int, default=None, help="Override retention_days")

    # probe-agent
    p_pa = sub.add_parser("probe-agent", help="Run remote HTTP worker agent on a VLAN host")
    p_pa.add_argument("--bind", default="0.0.0.0")  # noqa: S104
    p_pa.add_argument("--port", type=int, default=8099)
    p_pa.add_argument("--token", required=True, help="Bearer authentication token")
    p_pa.add_argument("--tls-cert", help="Optional TLS certificate path")
    p_pa.add_argument("--tls-key", help="Optional TLS private key path")

    # run
    p_run = sub.add_parser("run", help="Run the continuous sensor daemon (scheduler + API)")
    p_run.add_argument("--no-api", action="store_true")
    p_run.add_argument("--no-passive", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        # `oui lookup` and `healthcheck` work even without an aegis.toml file.
        if args.command == "oui" and args.oui_action == "lookup":
            cfg: AppConfig | None = None
            if args.config:
                cfg = load_config(args.config)
            return _cmd_oui(args, cfg)

        if args.command == "healthcheck":
            healthy, items = run_healthcheck(args.config)
            if args.json:
                print(
                    json.dumps(
                        {"healthy": healthy, "checks": [i.to_dict() for i in items]},
                        indent=2,
                    )
                )
            else:
                for item in items:
                    print(f"[{item.status.upper():<4}] {item.name:<22} {item.detail}")
                print(f"\nOverall status: {'HEALTHY' if healthy else 'UNHEALTHY'}")
            return 0 if healthy else 1

        if args.command == "probe-agent":
            agent = ProbeAgentServer(
                bind=args.bind,
                port=args.port,
                token=args.token,
                tls_cert=Path(args.tls_cert) if args.tls_cert else None,
                tls_key=Path(args.tls_key) if args.tls_key else None,
            )
            scheme = "https" if args.tls_cert else "http"
            print(f"Probe agent listening on {scheme}://{args.bind}:{agent.port}/")
            try:
                agent.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                agent.stop()
            return 0

        cfg = load_config(args.config)
        configure_logging(cfg.log_level, cfg.log_format)

        if args.command == "scan":
            return _cmd_scan(args, cfg)
        if args.command == "devices":
            return _cmd_devices(args, cfg)
        if args.command == "baseline":
            return _cmd_baseline(args, cfg)
        if args.command == "alerts":
            return _cmd_alerts(args, cfg)
        if args.command == "seg":
            return _cmd_seg(args, cfg)
        if args.command == "oui":
            return _cmd_oui(args, cfg)
        if args.command == "export":
            return _cmd_export(args, cfg)
        if args.command == "sync":
            return _cmd_sync(args, cfg)
        if args.command == "db":
            return _cmd_db(args, cfg)
        if args.command == "run":
            return _cmd_run(args, cfg)
    except (ConfigError, PolicyError, InvalidMac, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0
