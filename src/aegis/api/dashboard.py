"""Self-contained HTML/CSS/JS dashboard served at ``GET /`` (no CDN dependencies)."""

from __future__ import annotations

import json

from aegis.domain import CATEGORIES

LOGO_MARK_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="16 14 80 84" width="38" height="38" role="img" aria-label="AegisSentinel">
  <defs>
    <linearGradient id="shieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0f172a" />
      <stop offset="100%" stop-color="#1e293b" />
    </linearGradient>
    <linearGradient id="accentGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38bdf8" />
      <stop offset="100%" stop-color="#2563eb" />
    </linearGradient>
  </defs>
  <path d="M56 20 L86 31 V54 C86 73 72 86 56 92 C40 86 26 73 26 54 V31 Z"
        fill="url(#shieldGrad)" stroke="url(#accentGrad)" stroke-width="3" stroke-linejoin="round" />
  <circle cx="56" cy="55" r="17.5" fill="#1e293b" fill-opacity="0.6" stroke="#38bdf8" stroke-width="1.5" />
  <circle cx="56" cy="55" r="10" fill="none" stroke="#2563eb" stroke-width="1.4" />
  <line x1="38.5" y1="55" x2="73.5" y2="55" stroke="#94a3b8" stroke-width="1.2" stroke-opacity="0.55" />
  <line x1="56" y1="37.5" x2="56" y2="72.5" stroke="#94a3b8" stroke-width="1.2" stroke-opacity="0.55" />
  <path d="M56 55 L56 37.5 A17.5 17.5 0 0 1 68.4 42.6 Z" fill="#38bdf8" fill-opacity="0.24" />
  <line x1="56" y1="55" x2="68.4" y2="42.6" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" />
  <circle cx="56" cy="55" r="2.8" fill="#38bdf8" />
  <circle cx="63.5" cy="47.5" r="2.1" fill="#f8fafc" />
  <circle cx="47.5" cy="61.5" r="2" fill="#2563eb" />
</svg>"""

_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AegisSentinel - LAN Asset Inventory &amp; Segmentation</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
  :root {
    --bg: #0f1419;
    --panel: #171e27;
    --border: #263140;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --bad: #ef4444;
    --crit: #dc2626;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 16px 24px;
    border-bottom: 1px solid var(--border);
    background: var(--panel);
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .brand svg { flex-shrink: 0; display: block; }
  header h1 { margin: 0; font-size: 1.2rem; letter-spacing: 0.02em; }
  .subtitle { color: var(--muted); font-size: 0.85rem; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; }
  button {
    background: #1f2937;
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 12px;
    font-size: 0.85rem;
    cursor: pointer;
  }
  button:hover { border-color: var(--accent); }
  button.primary { background: #0369a1; border-color: #0284c7; }
  button.small { padding: 3px 8px; font-size: 0.78rem; }
  main { max-width: 1280px; margin: 0 auto; padding: 20px 24px; display: grid; gap: 20px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }
  .card .label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }
  .card .value { font-size: 1.65rem; font-weight: 600; margin-top: 4px; }
  section {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
  }
  section h2 { margin: 0 0 12px; font-size: 1rem; display: flex; justify-content: space-between; align-items: center; }
  .filters { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
  input, select {
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 0.85rem;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 500; font-size: 0.78rem; text-transform: uppercase; }
  .badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 600;
  }
  .st-new { background: rgba(245, 158, 11, 0.18); color: #fbbf24; }
  .st-approved { background: rgba(34, 197, 94, 0.18); color: #4ade80; }
  .st-rejected { background: rgba(239, 68, 68, 0.22); color: #f87171; }
  .st-ignored { background: rgba(139, 148, 158, 0.18); color: var(--muted); }
  .sev-critical, .sev-high { background: rgba(239, 68, 68, 0.22); color: #f87171; }
  .sev-medium { background: rgba(245, 158, 11, 0.2); color: #fbbf24; }
  .sev-low, .sev-info { background: rgba(56, 189, 248, 0.18); color: #7dd3fc; }
  .pass { color: #4ade80; font-weight: 600; }
  .inconclusive { color: var(--warn); font-weight: 600; }
  .fail { color: #f87171; font-weight: 600; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.72);
    display: none; align-items: center; justify-content: center; padding: 16px; z-index: 50;
  }
  .modal-backdrop.open { display: flex; }
  .modal {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
    max-width: 760px; width: 100%; max-height: 90vh; overflow-y: auto; padding: 20px;
    display: grid; gap: 14px;
  }
  .modal-head { display: flex; justify-content: space-between; align-items: center; }
  .modal-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
  .field { display: grid; gap: 4px; font-size: 0.82rem; }
  .field label { color: var(--muted); }
  .sublist { margin: 0; padding-left: 18px; font-size: 0.83rem; color: var(--text); }
  .sublist li { margin-bottom: 3px; }
  #toast {
    position: fixed; bottom: 16px; right: 16px;
    background: #1e293b; border: 1px solid var(--accent);
    padding: 10px 14px; border-radius: 6px; display: none; font-size: 0.85rem;
  }
  .empty { color: var(--muted); padding: 12px 0; }
</style>
</head>
<body>
<header>
  <div class="brand">
    __LOGO_MARK__
    <div>
      <h1>Aegis<span style="color:var(--accent)">Sentinel</span></h1>
      <div class="subtitle">LAN Asset Inventory, Rogue Device Detector &amp; VLAN Segmentation</div>
    </div>
  </div>
  <div class="actions">
    <button class="primary" onclick="triggerScan()">Run Scan</button>
    <button onclick="triggerSegCheck()">Run Segmentation Check</button>
    <button onclick="window.location='/api/export/devices.csv'">Export CSV</button>
    <button onclick="window.open('/api/export/report.html', '_blank')">Export Report</button>
    <button onclick="refreshAll()">Refresh</button>
  </div>
</header>

<main>
  <div class="cards">
    <div class="card"><div class="label">Devices</div><div class="value" id="stat-devices">-</div></div>
    <div class="card"><div class="label">New / Unreviewed</div><div class="value" id="stat-new">-</div></div>
    <div class="card"><div class="label">Open Alerts</div><div class="value" id="stat-alerts">-</div></div>
    <div class="card"><div class="label">Seg Violations</div><div class="value" id="stat-seg">-</div></div>
  </div>

  <section>
    <h2>Device Inventory</h2>
    <div class="filters">
      <input id="filter-search" placeholder="Search IP, MAC, vendor, hostname..." oninput="renderDevices()">
      <select id="filter-zone" onchange="renderDevices()"><option value="">All zones</option></select>
      <select id="filter-status" onchange="renderDevices()">
        <option value="">All statuses</option>
        <option value="new">new</option>
        <option value="approved">approved</option>
        <option value="rejected">rejected</option>
        <option value="ignored">ignored</option>
      </select>
    </div>
    <div style="overflow-x:auto">
      <table>
        <thead>
          <tr><th>Zone</th><th>IP</th><th>MAC</th><th>Vendor / Hostname</th><th>Category</th><th>Status</th><th>Last Seen</th><th>Actions</th></tr>
        </thead>
        <tbody id="devices-body"></tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>Recent Alerts</h2>
    <div style="overflow-x:auto">
      <table>
        <thead>
          <tr><th>Severity</th><th>Type</th><th>Zone</th><th>Message</th><th>Time</th><th>Action</th></tr>
        </thead>
        <tbody id="alerts-body"></tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>Latest VLAN Segmentation Check</h2>
    <div id="seg-summary" class="subtitle" style="margin-bottom:4px">No segmentation check run yet.</div>
    <div id="seg-history" class="subtitle" style="margin-bottom:8px"></div>
    <div style="overflow-x:auto">
      <table>
        <thead>
          <tr><th>Rule</th><th>From Zone</th><th>Target</th><th>Endpoint</th><th>Expected</th><th>Observed</th><th>Result</th></tr>
        </thead>
        <tbody id="seg-body"></tbody>
      </table>
    </div>
  </section>
</main>

<div id="device-modal" class="modal-backdrop" onclick="if (event.target === this) closeInspector()">
  <div class="modal">
    <div class="modal-head">
      <h2 id="insp-title" style="margin:0">Device Inspector</h2>
      <button onclick="closeInspector()">Close</button>
    </div>
    <div id="insp-meta" class="subtitle mono"></div>
    <div>
      <strong style="font-size:0.85rem">Classification Evidence</strong>
      <ul id="insp-evidence" class="sublist"></ul>
    </div>
    <div>
      <strong style="font-size:0.85rem">Discovered Services (mDNS / SSDP / TCP)</strong>
      <ul id="insp-services" class="sublist"></ul>
    </div>
    <div>
      <strong style="font-size:0.85rem">Recent Observations</strong>
      <ul id="insp-obs" class="sublist"></ul>
    </div>
    <div class="modal-grid">
      <div class="field">
        <label for="insp-status">Status</label>
        <select id="insp-status">
          <option value="new">new</option>
          <option value="approved">approved</option>
          <option value="rejected">rejected</option>
          <option value="ignored">ignored</option>
        </select>
      </div>
      <div class="field">
        <label for="insp-category">Category Override</label>
        <select id="insp-category"></select>
      </div>
      <div class="field">
        <label for="insp-owner">Owner</label>
        <input id="insp-owner" placeholder="e.g. Network Ops">
      </div>
      <div class="field">
        <label for="insp-notes">Notes</label>
        <input id="insp-notes" placeholder="Optional notes">
      </div>
    </div>
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
      <label style="font-size:0.85rem; display:flex; align-items:center; gap:6px;">
        <input type="checkbox" id="insp-critical"> Critical asset (alert if unseen)
      </label>
      <button class="primary" onclick="saveInspector()">Save Changes</button>
    </div>
  </div>
</div>

<div id="toast"></div>

<script>
const ALL_CATEGORIES = __CATEGORIES_JSON__;
let state = { devices: [], alerts: [], seg: null, segHistory: null, inspectingMac: null };

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.display = "block";
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = "none"; }, 3500);
}

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  if (!res.ok) {
    const txt = await res.text();
    throw new Error(txt || res.statusText);
  }
  return res.json();
}

async function refreshAll() {
  try {
    const [summary, devs, alerts, seg, segHistory] = await Promise.all([
      api("/api/summary"),
      api("/api/devices"),
      api("/api/alerts?limit=50"),
      api("/api/segmentation/latest"),
      api("/api/segmentation/history?limit=5"),
    ]);
    state.devices = devs.devices || [];
    state.alerts = alerts.alerts || [];
    state.seg = seg;
    state.segHistory = segHistory;

    document.getElementById("stat-devices").textContent = summary.devices_total;
    document.getElementById("stat-new").textContent = summary.devices_new;
    document.getElementById("stat-alerts").textContent = summary.alerts_unacked;
    document.getElementById("stat-seg").textContent =
      summary.latest_seg_violations === null ? "-" : summary.latest_seg_violations;

    const zoneSel = document.getElementById("filter-zone");
    const currentZone = zoneSel.value;
    const zones = Array.from(new Set(state.devices.map(d => d.last_zone).filter(Boolean))).sort();
    zoneSel.innerHTML = "";
    zoneSel.appendChild(el("option", "", "All zones")).value = "";
    zones.forEach(z => {
      const opt = el("option", "", z);
      opt.value = z;
      zoneSel.appendChild(opt);
    });
    zoneSel.value = currentZone;

    renderDevices();
    renderAlerts();
    renderSeg();
  } catch (err) {
    toast("Refresh error: " + err.message);
  }
}

function renderDevices() {
  const tbody = document.getElementById("devices-body");
  tbody.innerHTML = "";
  const q = document.getElementById("filter-search").value.trim().toLowerCase();
  const z = document.getElementById("filter-zone").value;
  const st = document.getElementById("filter-status").value;

  const filtered = state.devices.filter(d => {
    if (z && d.last_zone !== z) return false;
    if (st && d.status !== st) return false;
    if (q) {
      const hay = [d.last_ip, d.mac, d.vendor, d.hostname, d.effective_category].join(" ").toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    const tr = document.createElement("tr");
    const td = el("td", "empty", "No matching devices.");
    td.colSpan = 8;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  filtered.forEach(d => {
    const tr = document.createElement("tr");
    tr.appendChild(el("td", "", d.last_zone || "-"));
    tr.appendChild(el("td", "mono", d.last_ip || "-"));
    tr.appendChild(el("td", "mono", d.mac + (d.mac_randomized ? " [rand]" : "")));
    const vh = [d.vendor || "Unknown vendor", d.hostname ? "(" + d.hostname + ")" : ""].filter(Boolean).join(" ");
    tr.appendChild(el("td", "", vh));
    const conf = Math.round((d.confidence || 0) * 100);
    tr.appendChild(el("td", "mono", `${d.effective_category} (${conf}%)`));
    const stTd = document.createElement("td");
    stTd.appendChild(el("span", `badge st-${d.status}`, d.status));
    tr.appendChild(stTd);
    tr.appendChild(el("td", "mono", d.last_seen));

    const actTd = document.createElement("td");
    const detBtn = el("button", "small", "Details");
    detBtn.onclick = () => openInspector(d.mac);
    actTd.appendChild(detBtn);
    actTd.appendChild(document.createTextNode(" "));
    ["approved", "rejected", "ignored"].forEach(targetStatus => {
      if (d.status !== targetStatus) {
        const btn = el("button", "small", targetStatus.slice(0, 1).toUpperCase() + targetStatus.slice(1, 3));
        btn.title = "Set status to " + targetStatus;
        btn.onclick = () => setDeviceStatus(d.mac, targetStatus);
        actTd.appendChild(btn);
        actTd.appendChild(document.createTextNode(" "));
      }
    });
    tr.appendChild(actTd);
    tbody.appendChild(tr);
  });
}

function renderAlerts() {
  const tbody = document.getElementById("alerts-body");
  tbody.innerHTML = "";
  if (!state.alerts.length) {
    const tr = document.createElement("tr");
    const td = el("td", "empty", "No alerts recorded.");
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  state.alerts.forEach(a => {
    const tr = document.createElement("tr");
    const sTd = document.createElement("td");
    sTd.appendChild(el("span", `badge sev-${a.severity}`, a.severity));
    tr.appendChild(sTd);
    tr.appendChild(el("td", "mono", a.type));
    tr.appendChild(el("td", "", a.zone || "-"));
    tr.appendChild(el("td", "", a.message));
    tr.appendChild(el("td", "mono", a.ts));
    const actTd = document.createElement("td");
    if (a.acknowledged) {
      actTd.appendChild(el("span", "subtitle", "Acked"));
    } else {
      const btn = el("button", "small", "Ack");
      btn.onclick = () => ackAlert(a.id);
      actTd.appendChild(btn);
    }
    tr.appendChild(actTd);
    tbody.appendChild(tr);
  });
}

function renderSeg() {
  const summaryEl = document.getElementById("seg-summary");
  const historyEl = document.getElementById("seg-history");
  const tbody = document.getElementById("seg-body");
  tbody.innerHTML = "";
  const seg = state.seg;
  if (!seg || !seg.run) {
    summaryEl.textContent = "No segmentation check run yet.";
    historyEl.textContent = "";
    return;
  }
  summaryEl.textContent =
    `Run #${seg.run.id}: ${seg.run.total} probes, ${seg.run.violations} violation(s), ` +
    `${seg.run.inconclusive} inconclusive`;
  const hist = state.segHistory;
  if (hist && hist.runs && hist.runs.length > 1) {
    const newV = (hist.diff && hist.diff.new_violations ? hist.diff.new_violations.length : 0);
    const resV = (hist.diff && hist.diff.resolved_violations ? hist.diff.resolved_violations.length : 0);
    const trend = hist.runs.map(r => `#${r.id}:${r.violations}v`).join(" -> ");
    historyEl.textContent = `Recent runs: ${trend} | Diff vs previous: +${newV} new, -${resV} resolved`;
  } else {
    historyEl.textContent = "";
  }
  (seg.results || []).forEach(r => {
    const tr = document.createElement("tr");
    tr.appendChild(el("td", "", r.rule));
    tr.appendChild(el("td", "", r.src_zone));
    tr.appendChild(el("td", "mono", r.dst_label || r.dst_ip));
    tr.appendChild(el("td", "mono", r.port ? `${r.protocol}/${r.port}` : r.protocol));
    tr.appendChild(el("td", "", r.expected));
    tr.appendChild(el("td", "", `${r.observed} (${r.verdict})`));
    const resText = r.violation ? "VIOLATION" : (r.verdict === "inconclusive" ? "INCONCLUSIVE" : "PASS");
    const resCls = r.violation ? "fail" : (r.verdict === "inconclusive" ? "inconclusive" : "pass");
    tr.appendChild(el("td", resCls, resText));
    tbody.appendChild(tr);
  });
}

async function setDeviceStatus(mac, status) {
  await api(`/api/devices/${encodeURIComponent(mac)}`, {
    method: "PATCH",
    body: JSON.stringify({ status }),
  });
  toast(`Updated ${mac} -> ${status}`);
  refreshAll();
}

async function ackAlert(id) {
  await api(`/api/alerts/${id}/ack`, { method: "POST", body: "{}" });
  toast(`Acknowledged alert #${id}`);
  refreshAll();
}

async function triggerScan() {
  toast("Running discovery scan...");
  try {
    const res = await api("/api/scan", { method: "POST", body: "{}" });
    toast(`Scan done: ${res.devices_seen} seen, ${res.new_devices} new`);
    refreshAll();
  } catch (err) {
    toast("Scan error: " + err.message);
  }
}

async function triggerSegCheck() {
  toast("Running segmentation check...");
  try {
    const res = await api("/api/segmentation/check", { method: "POST", body: "{}" });
    toast(`Check done: ${res.run.violations} violation(s)`);
    refreshAll();
  } catch (err) {
    toast("Segmentation check error: " + err.message);
  }
}

async function openInspector(mac) {
  try {
    const data = await api(`/api/devices/${encodeURIComponent(mac)}`);
    const d = data.device;
    state.inspectingMac = d.mac;
    document.getElementById("insp-title").textContent = `Device ${d.mac}`;
    document.getElementById("insp-meta").textContent =
      `Zone: ${d.last_zone || "-"} | IP: ${d.last_ip || "-"} | Vendor: ${d.vendor || "Unknown"} | ` +
      `Randomized: ${d.mac_randomized} | First: ${d.first_seen} | Last: ${d.last_seen}`;

    const evList = document.getElementById("insp-evidence");
    evList.innerHTML = "";
    (d.evidence || []).forEach(e => {
      evList.appendChild(el("li", "", `[${e.category}] +${e.points} (${e.rule}: ${e.kind}=${e.value})`));
    });
    if (!evList.children.length) evList.appendChild(el("li", "subtitle", "No matching classification rules."));

    const svcList = document.getElementById("insp-services");
    svcList.innerHTML = "";
    (data.services || []).forEach(s => {
      const txtSummary = Object.keys(s.txt || {}).length ? " " + JSON.stringify(s.txt) : "";
      svcList.appendChild(el("li", "mono", `${s.kind}: ${s.name}${s.port ? ":" + s.port : ""}${txtSummary}`));
    });
    if (!svcList.children.length) svcList.appendChild(el("li", "subtitle", "No services recorded."));

    const obsList = document.getElementById("insp-obs");
    obsList.innerHTML = "";
    (data.observations || []).slice(0, 8).forEach(o => {
      obsList.appendChild(el("li", "mono", `${o.ts}  ${o.zone}  ${o.ip}  (${o.source})`));
    });
    if (!obsList.children.length) obsList.appendChild(el("li", "subtitle", "No observations."));

    const catSel = document.getElementById("insp-category");
    catSel.innerHTML = "";
    const autoOpt = el("option", "", `Auto (${d.category})`);
    autoOpt.value = "";
    catSel.appendChild(autoOpt);
    ALL_CATEGORIES.forEach(c => {
      const opt = el("option", "", c);
      opt.value = c;
      catSel.appendChild(opt);
    });
    catSel.value = d.category_override || "";
    document.getElementById("insp-status").value = d.status;
    document.getElementById("insp-owner").value = d.owner || "";
    document.getElementById("insp-notes").value = d.notes || "";
    document.getElementById("insp-critical").checked = Boolean(d.critical);
    document.getElementById("device-modal").classList.add("open");
  } catch (err) {
    toast("Inspector error: " + err.message);
  }
}

function closeInspector() {
  document.getElementById("device-modal").classList.remove("open");
  state.inspectingMac = null;
}

async function saveInspector() {
  if (!state.inspectingMac) return;
  const catVal = document.getElementById("insp-category").value;
  await api(`/api/devices/${encodeURIComponent(state.inspectingMac)}`, {
    method: "PATCH",
    body: JSON.stringify({
      status: document.getElementById("insp-status").value,
      category_override: catVal || null,
      owner: document.getElementById("insp-owner").value.trim() || null,
      notes: document.getElementById("insp-notes").value.trim() || null,
      critical: document.getElementById("insp-critical").checked,
    }),
  });
  toast(`Saved ${state.inspectingMac}`);
  closeInspector();
  refreshAll();
}

refreshAll();
</script>
</body>
</html>
"""


def render_dashboard() -> str:
    return (
        _DASHBOARD_HTML
        .replace("__LOGO_MARK__", LOGO_MARK_SVG)
        .replace("__CATEGORIES_JSON__", json.dumps(sorted(CATEGORIES)))
    )
