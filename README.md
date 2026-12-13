<p align="center">
  <img src="assets/logo.svg" alt="AegisSentinel Logo" width="440" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Core-Zero%20Dependencies-0f172a?style=for-the-badge" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/Discovery-ARP%20%7C%20mDNS%20%7C%20OUI-2563eb?style=for-the-badge" alt="Discovery" />
  <img src="https://img.shields.io/badge/Security-Rogue%20%26%20VLAN%20Audit-0ea5e9?style=for-the-badge" alt="Security" />
</p>

**AegisSentinel** is a zero-dependency Python network security tool for LAN asset discovery, device classification, rogue device detection, and VLAN segmentation verification.

AegisSentinel discovers devices across your local network segments using active and passive ARP plus mDNS/DNS-SD, enriches each host with IEEE OUI vendor data and MAC randomization analysis, classifies devices with explainable evidence (`iot.camera`, `server.nas`, `client.workstation`, `infra.router`, `printer`, etc.), detects rogue devices and ARP spoofing anomalies, and continuously verifies both **VLAN placement** and **inter-VLAN reachability** (for example: ensuring an IoT camera VLAN cannot reach your NAS).

Built in **Python 3.11+ with zero runtime dependencies** (standard library only), making it trivial to deploy on a minimal Linux sensor host or Raspberry Pi.

---

## Architecture

```mermaid
flowchart LR
    subgraph Sensor["Linux Sensor (802.1Q Trunk)"]
        direction TB
        SCH["Scheduler / CLI"] --> DISC
        subgraph DISC["Per-Zone Discovery"]
            ARP["Active + Passive ARP (AF_PACKET)"]
            MDNS["mDNS / DNS-SD Browser"]
            PORT["Async TCP Connect Probe"]
        end
        DISC --> ENR["Enrichment: IEEE OUI + MAC Flags"]
        ENR --> CLS["Rule-Based Classifier + Evidence"]
        CLS --> DB[("SQLite Store")]
        DB --> DET["Rogue & ARP Anomaly Detector"]
        DB --> SEG["VLAN Segmentation Checker"]
        SEG --> NS["Per-Zone netns Workers"]
        DET --> ALR["Alert Dispatcher (Cooldown Dedup)"]
        SEG --> ALR
        DB --> API["HTTP REST API + Embedded Dashboard"]
    end
    ALR --> CH["stdout / Webhook / ntfy / Telegram / Email / Syslog"]
    NS -->|"Traffic traverses real firewall"| FW["Inter-VLAN Router / Firewall"]
```

### Why Linux + 802.1Q Trunk + Network Namespaces?

ARP and mDNS are Layer-2 broadcast/multicast protocols that do not cross VLAN boundaries. To observe multiple VLANs and accurately verify inter-VLAN firewall rules:

1. The sensor connects to a managed switch **802.1Q trunk port** carrying each monitored VLAN (`eth0.10`, `eth0.20`, `eth0.30`, ...).
2. `aegis seg setup` places each VLAN sub-interface into its own **Linux network namespace** (`aegis-trusted`, `aegis-iot`, etc.) with its own IP and default route.
3. Without network namespaces, a probe from the sensor toward a NAS on VLAN 20 would short-circuit directly out of the sensor's VLAN 20 interface without ever traversing your router/firewall. Running probes inside the source zone's `netns` forces traffic through the real inter-VLAN firewall.

> [!NOTE]
> On non-Linux hosts (Windows/macOS), you can develop, run unit tests, inspect the database, and optionally run single-segment ARP discovery using the `[scapy]` extra (Windows requires Npcap). Full multi-VLAN segmentation verification requires Linux with `iproute2` and `CAP_NET_RAW`, `CAP_NET_ADMIN`, and `CAP_SYS_ADMIN`.

---

## Features

- **Discovery**:
  - Active rate-limited ARP sweeps (`AF_PACKET` raw sockets on Linux, optional Scapy fallback).
  - Continuous passive ARP sniffing to catch transient hosts and ARP anomalies between sweeps.
  - Ephemeral-port legacy-unicast mDNS / DNS-SD browsing (`_services._dns-sd._udp.local` + common service types) without conflicting with `avahi-daemon`.
  - SSDP / UPnP `M-SEARCH` discovery (`239.255.255.250:1900`), NetBIOS Name Service queries (`UDP/137`), and passive DHCP Option 12/55/60 fingerprinting.
  - Router/firewall sync (`OPNsense` and `MikroTik` REST APIs) plus optional remote `probe-agent` HTTP workers for non-trunked VLANs.
  - Lightweight asynchronous TCP `connect()` probing (no raw SYN scanning).
- **Enrichment & Explainable Classification**:
  - Longest-prefix IEEE OUI lookup (`MA-S /36` > `MA-M /28` > `MA-L /24`) with a bundled seed and `aegis oui update`.
  - Randomized MAC detection (locally administered unicast addresses) distinguished from known virtual NIC prefixes (QEMU/KVM, Docker, VMware, VirtualBox, Hyper-V, Proxmox).
  - TOML rule-based scoring engine (`default_rules.toml` or custom `rules_file`) recording per-rule `Evidence` and confidence scores, plus manual `category_override`.
- **Rogue & Anomaly Detection**:
  - Baseline learning window (`aegis baseline learn --duration 24h`) and per-device lifecycle (`new` -> `approved` | `rejected` | `ignored`).
  - Alerts for `NEW_DEVICE` (with guest randomized-MAC rotation correlation), `REJECTED_DEVICE_ACTIVE`, `ARP_SPOOF_SUSPECT` (gateway MAC pinning/change, Ethernet/ARP header mismatch, multi-IP claiming), `IP_CONFLICT`, `FINGERPRINT_CHANGE`, and `CRITICAL_ASSET_DOWN`.
- **VLAN Segmentation Verification**:
  - **Placement check**: detects misplaced devices (e.g., `iot.camera` appearing in `servers` VLAN where L2 traffic bypasses the firewall) -> `MISPLACED_DEVICE`.
  - **Reachability check**: dynamically expands targets from inventory (e.g., `to = { category = "server.nas" }`) and probes TCP ports + ICMP echo from inside each source zone's `netns` -> `SEGMENTATION_VIOLATION`.
  - Supports both `DROP` firewalls (host RST = L3 reachable = violation on `deny`) and `REJECT` firewalls (`firewall_rejects = true`).
- **Alerting, API & Dashboard**:
  - Cooldown-deduplicated dispatcher supporting `stdout`, `webhook`, `ntfy`, `telegram`, `slack`, `discord`, `email`, and `syslog` (`udp`/`tcp`).
  - Self-contained embedded HTML/JS dashboard (with Device Inspector & segmentation trend diff) and authenticated HTTP/HTTPS JSON REST API bound to `127.0.0.1:8088` by default.

---

## Quick Start (Linux Sensor)

### 1. Install or Run from Source

```bash
git clone https://github.com/Smane/AegisSentinel.git
cd AegisSentinel

# Option A: install editable into a virtualenv (no external packages needed)
python3 -m venv .venv
.venv/bin/pip install --no-deps -e .

# Option B: run directly from checkout
PYTHONPATH=src python3 -m aegis --help
```

### 2. Configure Zones and Policy

```bash
cp config/aegis.example.toml aegis.toml
cp config/policy.example.toml policy.toml
# Edit aegis.toml and policy.toml to match your trunk parent NIC, VLAN IDs, subnets, and gateways.
```

Download the full IEEE OUI registries (optional; a curated seed is bundled):

```bash
aegis oui update
```

### 3. Set Up Per-VLAN Namespaces & Run Initial Baseline

```bash
# Preview the iproute2 commands first
sudo aegis -c aegis.toml seg setup --dry-run

# Create VLAN interfaces and network namespaces
sudo aegis -c aegis.toml seg setup
sudo aegis -c aegis.toml seg status

# Open a 24h learning window, scan, and verify segmentation
sudo aegis -c aegis.toml baseline learn --duration 24h
sudo aegis -c aegis.toml scan
sudo aegis -c aegis.toml devices list
sudo aegis -c aegis.toml seg check
```

### 4. Run as a Daemon

```bash
sudo aegis -c aegis.toml run
```

Open `http://127.0.0.1:8088/` (or `http://127.0.0.1:8088/?token=<your-token>` if `api.token` is configured).

---

## Running on Windows (One-Click Launcher)

To test AegisSentinel on Windows without installing extra dependencies or Npcap, double-click [`run_windows.bat`](run_windows.bat) in Explorer (or run it from a terminal). It opens an interactive menu with three modes:

1. **Demo Mode (Recommended first test)**: Runs a simulated multi-VLAN network (Hikvision & Dahua cameras, Synology NAS, MikroTik router, Dell workstation, randomized-MAC guest phone, a misplaced IoT camera on the servers VLAN, and an IoT-to-NAS firewall leak) and opens the live Web Dashboard at `http://127.0.0.1:8088/`.
2. **Live Local LAN Scan + Web Dashboard**: Automatically detects your active Windows IPv4 subnet via `route print -4`, warms the OS ARP cache, reads `arp -a`, runs mDNS and TCP port probing (no Npcap or admin required), and opens the live Web Dashboard.
3. **Run Automated Unit Tests**: Runs the full standard-library test suite in the console.
4. **Run System Healthcheck**: Verifies Python runtime, module imports, OUI seed, rules, example configs, SQLite integrity, mocked E2E pipeline, and HTML XSS escaping.

You can also invoke the launcher directly with flags, for example:

```powershell
$env:PYTHONPATH="src"; python -m aegis.windows_launcher --mode demo --one-shot --no-browser
```

---

## Switch Trunk Configuration Examples

The switch port connected to the sensor must be configured as an **802.1Q tagged trunk** carrying all monitored VLANs (with an unused or dedicated native VLAN):

- **Generic Managed Switch**:
  - Port mode: `Trunk` (tagged for VLANs `10, 20, 30, 40`).
  - Ensure port isolation / private VLANs do not block the sensor from reaching local hosts or the gateway.
- **UniFi Network**:
  - Port Profile / VLAN tagging: set Native VLAN to a dedicated management/unused VLAN and **Tagged VLAN Management** to `Allow All` (or custom list `10, 20, 30, 40`).
- **MikroTik RouterOS (Bridge VLAN Filtering)**:
  ```rsc
  /interface bridge vlan
  add bridge=bridge tagged=ether5-sensor vlan-ids=10,20,30,40
  ```

---

## CLI Reference

```text
aegis [-c CONFIG] scan [--zone ZONE ...] [--no-enrich] [--force-probe] [--json]
aegis [-c CONFIG] devices list [--zone ZONE] [--status STATUS] [--category GLOB] [--json]
aegis [-c CONFIG] devices show <MAC> [--json]
aegis [-c CONFIG] devices approve|reject|ignore <MAC>
aegis [-c CONFIG] devices set <MAC> [--status ...] [--category CAT|clear] [--owner ...] [--notes ...] [--critical|--no-critical]
aegis [-c CONFIG] baseline learn [--duration 24h] [--keep-existing]
aegis [-c CONFIG] baseline status|stop|approve-all
aegis [-c CONFIG] baseline export [-o FILE] | import <FILE>
aegis [-c CONFIG] alerts list [--unacked] [--mac MAC] [--limit N] [--json]
aegis [-c CONFIG] alerts ack <ID>
aegis [-c CONFIG] seg check [--rule NAME] [--json]
aegis [-c CONFIG] seg status
aegis [-c CONFIG] seg setup|teardown [--dry-run]
aegis [-c CONFIG] sync [--router NAME ...] [--json]
aegis probe-agent [--bind ADDR] [--port PORT] --token TOKEN [--tls-cert CRT --tls-key KEY]
aegis [-c CONFIG] db prune [--days N]
aegis oui lookup <MAC>
aegis [-c CONFIG] oui update
aegis [-c CONFIG] export {devices|alerts|report|metrics} [--format json|csv] [--unacked] [-o FILE]
aegis [-c CONFIG] healthcheck [--json]
aegis [-c CONFIG] run [--no-api] [--no-passive]
```

Environment variable overrides: `AEGIS_CONFIG`, `AEGIS_DATABASE`, `AEGIS_API_TOKEN`, `AEGIS_LOG_LEVEL`.

---

## REST API Endpoints

When `api.token` is set (required when binding to a non-loopback address unless `allow_insecure_bind = true`), send `Authorization: Bearer <token>` on API calls, or pass `/?token=<token>` once in the browser to receive an `HttpOnly; SameSite=Strict` session cookie.

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Embedded single-page web dashboard |
| `GET` | `/api/health` | Unauthenticated liveness check (`?full=1` runs full authenticated diagnostics) |
| `GET` | `/api/summary` | Device, alert, and latest segmentation counters |
| `GET` | `/api/devices` | List devices (optional `?zone=`, `?status=`) |
| `GET` | `/api/devices/{mac}` | Device details, services, and recent observations |
| `PATCH` | `/api/devices/{mac}` | Update `status`, `category_override`, `owner`, `notes`, `critical` |
| `GET` | `/api/alerts` | List alerts (`?unacked=true`, `?mac=`, `?limit=`) |
| `POST` | `/api/alerts/{id}/ack` | Acknowledge an alert |
| `POST` | `/api/scan` | Trigger an immediate discovery scan |
| `GET` | `/api/segmentation/latest` | Latest `SegRun` and per-probe `SegResult` rows |
| `GET` | `/api/segmentation/history` | Recent segmentation runs and diff vs previous run |
| `POST` | `/api/segmentation/check` | Trigger an immediate segmentation verification run |
| `GET` | `/api/export/devices.csv` | Download device inventory as CSV |
| `GET` | `/api/export/report.html` | Download standalone offline HTML security audit report |
| `GET` | `/api/metrics` | Prometheus text exposition metrics |

---

## Deployment (Docker & systemd)

### Docker Compose

```bash
cp config/aegis.example.toml config/aegis.toml
cp config/policy.example.toml config/policy.toml
docker compose up -d --build
```

`docker-compose.yml` uses `network_mode: host` and grants `NET_RAW`, `NET_ADMIN`, and `SYS_ADMIN` so the container can create per-VLAN network namespaces on the host trunk interface.

### systemd

See [`deploy/aegis-sentinel.service`](deploy/aegis-sentinel.service) for a unit file that runs `aegis seg setup` before starting `aegis run` and tears namespaces down on stop.

---

## Verification & Testing

### Unit & Component Tests

Run the standard-library test suite without installing any third-party packages:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

On Windows PowerShell:

```powershell
$env:PYTHONPATH="src"; python -m unittest discover -s tests -v
```

### Multi-VLAN Docker Integration Lab

The [`lab/`](lab/) directory spins up three isolated bridge networks (`trusted`, `servers`, `iot`), an `iptables` router container, simulated `nas` (`00:11:32:aa:bb:cc`, ports `445,5000`, `_smb._tcp`), `camera` (`44:19:b6:01:02:03`, port `554`, `_rtsp._tcp`), `client`, and a privileged `sensor` container:

```bash
./lab/verify_lab.sh
```

The script verifies device discovery and classification (`iot.camera`, `server.nas`), asserts `aegis seg check` passes when `iot -> servers` is dropped, removes the `DROP` rule on the router, and confirms `aegis seg check` exits non-zero with a `SEGMENTATION_VIOLATION` alert.

---

## Known Limitations & Authorized Use

- **Zone-level probe perspective**: Reachability tests originate from each zone's configured `probe_ip` rather than spoofing a real device's IP/MAC (avoiding ARP conflicts in production). If your firewall defines per-host exceptions inside a zone, those exceptions will differ from the zone-wide result.
- **Authorized networks only**: Run AegisSentinel only on networks you own or have explicit permission to monitor. Active ARP sweeps and TCP `connect()` probes are lightweight and rate-limited, but may still trigger corporate IDS/IPS policies if run without authorization.

## License

MIT — see [LICENSE](LICENSE).
