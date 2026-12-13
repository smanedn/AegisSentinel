"""Inventory/alert export (CSV, JSON), Prometheus metrics, and standalone HTML audit reports."""

from __future__ import annotations

import csv
import html
import io
import json
from collections import Counter

from aegis.db import Store
from aegis.domain import DeviceStatus, fmt_ts, now


def export_devices_json(store: Store) -> str:
    return json.dumps([d.to_dict() for d in store.list_devices()], indent=2)


def export_devices_csv(store: Store) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "mac", "ip", "zone", "vendor", "hostname", "category", "confidence",
        "status", "critical", "mac_randomized", "owner", "first_seen", "last_seen",
    ])
    for d in store.list_devices():
        writer.writerow([
            d.mac,
            d.last_ip or "",
            d.last_zone or "",
            d.vendor or "",
            d.hostname or "",
            d.effective_category,
            f"{d.effective_confidence:.2f}",
            d.status.value,
            str(d.critical).lower(),
            str(d.mac_randomized).lower(),
            d.owner or "",
            fmt_ts(d.first_seen),
            fmt_ts(d.last_seen),
        ])
    return buf.getvalue()


def export_alerts_json(store: Store, *, unacked_only: bool = False) -> str:
    alerts = store.list_alerts(unacknowledged_only=unacked_only, limit=5000)
    return json.dumps([a.to_dict() for a in alerts], indent=2)


def export_alerts_csv(store: Store, *, unacked_only: bool = False) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["id", "ts", "severity", "type", "zone", "mac", "acknowledged", "message"])
    for a in store.list_alerts(unacknowledged_only=unacked_only, limit=5000):
        writer.writerow([
            a.id or "",
            fmt_ts(a.ts),
            a.severity.name.lower(),
            a.type.value,
            a.zone or "",
            a.mac or "",
            str(a.acknowledged).lower(),
            a.message,
        ])
    return buf.getvalue()


def _prom_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus_metrics(store: Store) -> str:
    devices = store.list_devices()
    open_alerts = store.list_alerts(unacknowledged_only=True, limit=5000)
    seg = store.latest_seg_run()

    lines: list[str] = [
        "# HELP aegis_devices_total Discovered LAN devices by zone, category, and status.",
        "# TYPE aegis_devices_total gauge",
    ]
    dev_counts: Counter[tuple[str, str, str]] = Counter(
        (d.last_zone or "unknown", d.effective_category, d.status.value) for d in devices
    )
    for (zone, cat, status), count in sorted(dev_counts.items()):
        lines.append(
            f'aegis_devices_total{{zone="{_prom_escape(zone)}",'
            f'category="{_prom_escape(cat)}",status="{_prom_escape(status)}"}} {count}'
        )

    lines.extend([
        "# HELP aegis_alerts_open_total Unacknowledged alerts by type and severity.",
        "# TYPE aegis_alerts_open_total gauge",
    ])
    alert_counts: Counter[tuple[str, str]] = Counter(
        (a.type.value, a.severity.name.lower()) for a in open_alerts
    )
    for (atype, sev), count in sorted(alert_counts.items()):
        lines.append(
            f'aegis_alerts_open_total{{type="{_prom_escape(atype)}",'
            f'severity="{_prom_escape(sev)}"}} {count}'
        )

    if seg is not None:
        lines.extend([
            "# HELP aegis_segmentation_probes_total Total probes in the latest segmentation check.",
            "# TYPE aegis_segmentation_probes_total gauge",
            f"aegis_segmentation_probes_total {seg.total}",
            "# HELP aegis_segmentation_violations_total Violations in the latest segmentation check.",
            "# TYPE aegis_segmentation_violations_total gauge",
            f"aegis_segmentation_violations_total {seg.violations}",
        ])

    return "\n".join(lines) + "\n"


def render_html_report(store: Store) -> str:
    """Render an offline, XSS-escaped single-file HTML audit report."""
    from aegis.api.dashboard import LOGO_MARK_SVG

    devices = store.list_devices()
    alerts = store.list_alerts(limit=500)
    open_alerts = [a for a in alerts if not a.acknowledged]
    seg_run = store.latest_seg_run()
    seg_results = store.seg_results(seg_run.id) if seg_run is not None else []
    generated = fmt_ts(now())

    def esc(val: object) -> str:
        return html.escape("" if val is None else str(val), quote=True)

    dev_rows = []
    for d in devices:
        ev_text = ", ".join(f"{e.rule} (+{e.points})" for e in d.evidence[:4]) or "-"
        dev_rows.append(
            "<tr>"
            f"<td>{esc(d.last_zone or '-')}</td>"
            f"<td class='mono'>{esc(d.last_ip or '-')}</td>"
            f"<td class='mono'>{esc(d.mac)}</td>"
            f"<td>{esc(d.vendor or '-')}</td>"
            f"<td>{esc(d.hostname or '-')}</td>"
            f"<td class='mono'>{esc(d.effective_category)} ({int(d.effective_confidence * 100)}%)</td>"
            f"<td>{esc(d.status.value)}</td>"
            f"<td class='muted'>{esc(ev_text)}</td>"
            f"<td class='mono'>{esc(fmt_ts(d.last_seen))}</td>"
            "</tr>"
        )
    if not dev_rows:
        dev_rows.append("<tr><td colspan='9' class='muted'>No devices recorded.</td></tr>")

    alert_rows = []
    for a in alerts:
        sev_name = a.severity.name.lower()
        alert_rows.append(
            "<tr>"
            f"<td><span class='badge sev-{esc(sev_name)}'>{esc(sev_name)}</span></td>"
            f"<td class='mono'>{esc(a.type.value)}</td>"
            f"<td>{esc(a.zone or '-')}</td>"
            f"<td class='mono'>{esc(a.mac or '-')}</td>"
            f"<td>{'yes' if a.acknowledged else 'no'}</td>"
            f"<td class='mono'>{esc(fmt_ts(a.ts))}</td>"
            f"<td>{esc(a.message)}</td>"
            "</tr>"
        )
    if not alert_rows:
        alert_rows.append("<tr><td colspan='7' class='muted'>No alerts recorded.</td></tr>")

    seg_rows = []
    for r in seg_results:
        endpoint = f"{r.protocol}/{r.port}" if r.port else r.protocol
        if r.violation:
            verdict_cls, verdict_txt = "fail", "VIOLATION"
        elif r.verdict == "inconclusive":
            verdict_cls, verdict_txt = "warn", "INCONCLUSIVE"
        else:
            verdict_cls, verdict_txt = "pass", "PASS"
        seg_rows.append(
            "<tr>"
            f"<td>{esc(r.rule)}</td>"
            f"<td>{esc(r.src_zone)}</td>"
            f"<td class='mono'>{esc(r.dst_label or r.dst_ip)}</td>"
            f"<td class='mono'>{esc(endpoint)}</td>"
            f"<td>{esc(r.expected)}</td>"
            f"<td>{esc(r.observed)} ({esc(r.verdict)})</td>"
            f"<td class='{verdict_cls}'>{verdict_txt}</td>"
            "</tr>"
        )
    if not seg_rows:
        seg_rows.append("<tr><td colspan='7' class='muted'>No segmentation check run yet.</td></tr>")

    new_count = sum(1 for d in devices if d.status == DeviceStatus.NEW)
    seg_viol = "-" if seg_run is None else str(seg_run.violations)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AegisSentinel Security Audit Report</title>
<style>
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; padding: 24px; }}
  .wrap {{ max-width: 1240px; margin: 0 auto; display: grid; gap: 20px; }}
  header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; padding: 16px 20px; background: #1e293b; border-radius: 10px; border: 1px solid #334155; }}
  .brand {{ display: flex; align-items: center; gap: 12px; }}
  h1 {{ margin: 0; font-size: 1.25rem; }}
  h2 {{ margin: 0 0 12px; font-size: 1rem; }}
  .muted {{ color: #94a3b8; font-size: 0.85rem; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px 16px; }}
  .card .val {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
  section {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.84rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #334155; vertical-align: top; }}
  th {{ color: #94a3b8; text-transform: uppercase; font-size: 0.75rem; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 0.72rem; font-weight: 600; }}
  .sev-critical, .sev-high {{ background: rgba(239,68,68,0.22); color: #f87171; }}
  .sev-medium {{ background: rgba(245,158,11,0.2); color: #fbbf24; }}
  .sev-low, .sev-info {{ background: rgba(56,189,248,0.2); color: #7dd3fc; }}
  .pass {{ color: #4ade80; font-weight: 600; }}
  .warn {{ color: #fbbf24; font-weight: 600; }}
  .fail {{ color: #f87171; font-weight: 600; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      {LOGO_MARK_SVG}
      <div>
        <h1>Aegis<span style="color:#38bdf8">Sentinel</span> Audit Report</h1>
        <div class="muted">Generated at {esc(generated)}</div>
      </div>
    </div>
  </header>
  <div class="cards">
    <div class="card"><div class="muted">Devices</div><div class="val">{len(devices)}</div></div>
    <div class="card"><div class="muted">New Devices</div><div class="val">{new_count}</div></div>
    <div class="card"><div class="muted">Open Alerts</div><div class="val">{len(open_alerts)}</div></div>
    <div class="card"><div class="muted">Seg Violations</div><div class="val">{esc(seg_viol)}</div></div>
  </div>
  <section>
    <h2>Device Inventory</h2>
    <table>
      <thead><tr><th>Zone</th><th>IP</th><th>MAC</th><th>Vendor</th><th>Hostname</th><th>Category</th><th>Status</th><th>Evidence</th><th>Last Seen</th></tr></thead>
      <tbody>{"".join(dev_rows)}</tbody>
    </table>
  </section>
  <section>
    <h2>Alerts</h2>
    <table>
      <thead><tr><th>Severity</th><th>Type</th><th>Zone</th><th>MAC</th><th>Ack</th><th>Time</th><th>Message</th></tr></thead>
      <tbody>{"".join(alert_rows)}</tbody>
    </table>
  </section>
  <section>
    <h2>VLAN Segmentation Matrix</h2>
    <table>
      <thead><tr><th>Rule</th><th>From Zone</th><th>Target</th><th>Endpoint</th><th>Expected</th><th>Observed</th><th>Result</th></tr></thead>
      <tbody>{"".join(seg_rows)}</tbody>
    </table>
  </section>
</div>
</body>
</html>
"""
