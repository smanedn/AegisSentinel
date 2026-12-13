"""Placement verification and inter-VLAN reachability probing."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from aegis.config import AppConfig, ZoneConfig
from aegis.db import SegResult, SegRun, Store
from aegis.discovery.icmp import IcmpState
from aegis.discovery.portprobe import PortState
from aegis.domain import (
    UNKNOWN_CATEGORY,
    Alert,
    AlertType,
    Device,
    DeviceStatus,
    Severity,
    category_matches,
    now,
)
from aegis.runner import Runner, RunnerError
from aegis.segmentation.policy import (
    ReachabilityRule,
    SegmentationPolicy,
    allowed_zones_for,
)


def check_placement(
    devices: Iterable[Device],
    policy: SegmentationPolicy,
    zones: dict[str, ZoneConfig],
    ts: float | None = None,
) -> list[Alert]:
    """Flag devices whose effective category is disallowed in their current VLAN/zone."""
    current = now() if ts is None else ts
    alerts: list[Alert] = []
    for device in devices:
        if device.status == DeviceStatus.IGNORED or not device.last_zone:
            continue
        category = device.effective_category
        if category == UNKNOWN_CATEGORY:
            continue
        allowed = allowed_zones_for(policy, category)
        if allowed is None or device.last_zone in allowed:
            continue
        zone_cfg = zones.get(device.last_zone)
        severity = Severity.CRITICAL if (zone_cfg and zone_cfg.sensitive) else Severity.HIGH
        allowed_str = ", ".join(sorted(allowed))
        alerts.append(
            Alert(
                type=AlertType.MISPLACED_DEVICE,
                severity=severity,
                message=(
                    f"Device {device.label()} classified as {category} is in zone "
                    f"{device.last_zone!r} (allowed: {allowed_str})"
                ),
                fingerprint=f"misplaced:{device.mac}:{device.last_zone}:{category}",
                ts=current,
                mac=device.mac,
                zone=device.last_zone,
                details={
                    "category": category,
                    "zone": device.last_zone,
                    "allowed_zones": sorted(allowed),
                    "ip": device.last_ip,
                },
            )
        )
    return alerts


def evaluate_tcp_probe(
    state: PortState,
    expected: str,
    *,
    firewall_rejects: bool = False,
) -> tuple[str, bool]:
    """Return ``(verdict, violation)`` for a TCP connect probe.

    On a DROP firewall, a ``CLOSED`` (TCP RST) response comes from the target host
    itself and therefore proves L3 routing allowed traffic into the target VLAN —
    so it is ``reachable`` (a violation if ``expected == 'deny'``).
    When ``firewall_rejects`` is True, RST is interpreted as an active firewall REJECT
    and therefore ``blocked``.
    """
    if state == PortState.OPEN:
        return "reachable", expected == "deny"
    if state == PortState.CLOSED:
        if firewall_rejects:
            return "blocked", expected == "allow"
        return "reachable", expected == "deny"
    if state in (PortState.FILTERED, PortState.UNREACHABLE):
        return "blocked", expected == "allow"
    return "inconclusive", False


def evaluate_icmp_probe(state: IcmpState, expected: str) -> tuple[str, bool]:
    """Return ``(verdict, violation)`` for an ICMP echo probe."""
    if state == IcmpState.REPLY:
        return "reachable", expected == "deny"
    if state in (IcmpState.TIMEOUT, IcmpState.UNREACHABLE):
        return "blocked", expected == "allow"
    return "inconclusive", False


def resolve_targets(
    rule: ReachabilityRule,
    devices: list[Device],
    src_zone: str,
    max_hosts_per_zone: int = 10,
) -> list[tuple[str, str | None, str | None]]:
    """Expand a rule's target selector into ``(ip, mac, label)`` tuples."""
    sel = rule.target
    resolved: list[tuple[str, str | None, str | None]] = []
    seen_ips: set[str] = set()

    for ip in sel.ips:
        if ip not in seen_ips:
            seen_ips.add(ip)
            dev = next((d for d in devices if d.last_ip == ip), None)
            resolved.append((ip, dev.mac if dev else None, dev.label() if dev else ip))

    has_device_selector = (
        sel.category is not None or bool(sel.zones) or sel.critical is not None
    )
    if not has_device_selector:
        return resolved

    per_zone_counts: dict[str, int] = defaultdict(int)
    sorted_devices = sorted(
        devices,
        key=lambda d: (not d.critical, d.last_zone or "", d.last_ip or "", d.mac),
    )
    for dev in sorted_devices:
        if dev.status == DeviceStatus.IGNORED or not dev.last_ip:
            continue
        if dev.last_zone == src_zone:
            # Intra-zone L2 traffic bypasses the inter-VLAN firewall; placement checks cover it.
            continue
        if sel.zones and dev.last_zone not in sel.zones:
            continue
        if sel.category is not None and not category_matches(sel.category, dev.effective_category):
            continue
        if sel.critical is not None and dev.critical != sel.critical:
            continue
        if dev.last_ip in seen_ips:
            continue
        # Cap broad zone-wide sweeps, while never dropping explicitly selected categories/criticals.
        if sel.zones and sel.category is None and sel.critical is None:
            zkey = dev.last_zone or ""
            if per_zone_counts[zkey] >= max_hosts_per_zone:
                continue
            per_zone_counts[zkey] += 1
        seen_ips.add(dev.last_ip)
        resolved.append((dev.last_ip, dev.mac, dev.label()))

    return resolved


class SegmentationChecker:
    """Executes reachability probes from each source zone and persists results."""

    def __init__(self, store: Store, config: AppConfig, runner: Runner) -> None:
        self.store = store
        self.config = config
        self.runner = runner

    def run(
        self,
        policy: SegmentationPolicy,
        rule_filter: str | None = None,
    ) -> tuple[SegRun, list[SegResult], list[Alert]]:
        started = now()
        run_id = self.store.create_seg_run(started)
        devices = self.store.list_devices()
        zones_by_name = {z.name: z for z in self.config.zones}

        selected_rules = [
            r for r in policy.rules if rule_filter is None or r.name == rule_filter
        ]
        if rule_filter is not None and not selected_rules:
            raise ValueError(f"unknown segmentation rule {rule_filter!r}")

        # Group planned checks by source zone so each netns worker invocation is batched.
        tcp_jobs: dict[str, list[tuple[ReachabilityRule, str, str | None, str | None, int]]] = (
            defaultdict(list)
        )
        icmp_jobs: dict[str, list[tuple[ReachabilityRule, str, str | None, str | None]]] = (
            defaultdict(list)
        )

        for rule in selected_rules:
            src_list = self.config.zone_names() if "*" in rule.src_zones else list(rule.src_zones)
            for src_zone in src_list:
                if src_zone not in zones_by_name:
                    continue
                targets = resolve_targets(
                    rule, devices, src_zone, max_hosts_per_zone=policy.max_hosts_per_zone
                )
                for dst_ip, dst_mac, dst_label in targets:
                    for port in rule.ports:
                        tcp_jobs[src_zone].append((rule, dst_ip, dst_mac, dst_label, port))
                    if rule.icmp:
                        icmp_jobs[src_zone].append((rule, dst_ip, dst_mac, dst_label))

        all_results: list[SegResult] = []
        rule_by_name = {r.name: r for r in selected_rules}

        # Run TCP probes per source zone
        for src_zone, items in tcp_jobs.items():
            zone_cfg = zones_by_name[src_zone]
            unique_targets = list(dict.fromkeys((ip, port) for _, ip, _, _, port in items))
            probe_map: dict[tuple[str, int], tuple[PortState, str | None]] = {}
            runner_err: str | None = None
            try:
                resp = self.runner.run(
                    zone_cfg,
                    {
                        "op": "tcp_probe",
                        "targets": [[ip, port] for ip, port in unique_targets],
                        "timeout": policy.probe_timeout,
                        "concurrency": policy.probe_concurrency,
                    },
                )
                for entry in resp.get("results", []):
                    key = (str(entry["ip"]), int(entry["port"]))
                    probe_map[key] = (PortState(entry["state"]), entry.get("detail"))
            except RunnerError as exc:
                runner_err = str(exc)

            for rule, dst_ip, dst_mac, dst_label, port in items:
                if runner_err is not None:
                    state, detail = PortState.ERROR, runner_err
                else:
                    state, detail = probe_map.get(
                        (dst_ip, port), (PortState.ERROR, "missing probe response")
                    )
                verdict, violation = evaluate_tcp_probe(
                    state,
                    rule.expect,
                    firewall_rejects=zone_cfg.firewall_rejects,
                )
                all_results.append(
                    SegResult(
                        run_id=run_id,
                        rule=rule.name,
                        src_zone=src_zone,
                        dst_ip=dst_ip,
                        dst_mac=dst_mac,
                        dst_label=dst_label,
                        protocol="tcp",
                        port=port,
                        expected=rule.expect,
                        observed=state.value,
                        verdict=verdict,
                        violation=violation,
                        detail=detail,
                    )
                )

        # Run ICMP probes per source zone
        for src_zone, items in icmp_jobs.items():
            zone_cfg = zones_by_name[src_zone]
            unique_ips = list(dict.fromkeys(ip for _, ip, _, _ in items))
            icmp_map: dict[str, tuple[IcmpState, str | None]] = {}
            runner_err = None
            try:
                resp = self.runner.run(
                    zone_cfg,
                    {
                        "op": "icmp_probe",
                        "targets": unique_ips,
                        "timeout": policy.probe_timeout,
                        "count": 2,
                    },
                )
                for entry in resp.get("results", []):
                    icmp_map[str(entry["ip"])] = (IcmpState(entry["state"]), entry.get("detail"))
            except RunnerError as exc:
                runner_err = str(exc)

            for rule, dst_ip, dst_mac, dst_label in items:
                if runner_err is not None:
                    istate, detail = IcmpState.UNSUPPORTED, runner_err
                else:
                    istate, detail = icmp_map.get(
                        dst_ip, (IcmpState.UNSUPPORTED, "missing icmp response")
                    )
                verdict, violation = evaluate_icmp_probe(istate, rule.expect)
                all_results.append(
                    SegResult(
                        run_id=run_id,
                        rule=rule.name,
                        src_zone=src_zone,
                        dst_ip=dst_ip,
                        dst_mac=dst_mac,
                        dst_label=dst_label,
                        protocol="icmp",
                        port=None,
                        expected=rule.expect,
                        observed=istate.value,
                        verdict=verdict,
                        violation=violation,
                        detail=detail,
                    )
                )

        self.store.add_seg_results(run_id, all_results)
        finished = now()
        violations_count = sum(1 for r in all_results if r.violation)
        inconclusive_count = sum(1 for r in all_results if r.verdict == "inconclusive")
        self.store.finish_seg_run(
            run_id, finished, len(all_results), violations_count, inconclusive_count
        )
        run = SegRun(
            id=run_id,
            started=started,
            finished=finished,
            total=len(all_results),
            violations=violations_count,
            inconclusive=inconclusive_count,
        )

        # Aggregate violations per (rule, src_zone, dst_ip) into readable alerts
        grouped: dict[tuple[str, str, str], list[SegResult]] = defaultdict(list)
        for res in all_results:
            if res.violation:
                grouped[(res.rule, res.src_zone, res.dst_ip)].append(res)

        alerts: list[Alert] = []
        for (rule_name, src_zone, dst_ip), hits in sorted(grouped.items()):
            rule = rule_by_name[rule_name]
            endpoints = ", ".join(
                f"{h.protocol}/{h.port} ({h.observed})"
                if h.port is not None
                else f"icmp ({h.observed})"
                for h in hits
            )
            dst_desc = hits[0].dst_label or dst_ip
            alerts.append(
                Alert(
                    type=AlertType.SEGMENTATION_VIOLATION,
                    severity=rule.severity,
                    message=(
                        f"Segmentation violation [{rule_name}]: zone {src_zone} -> "
                        f"{dst_desc} [{endpoints}], expected {rule.expect.upper()}"
                    ),
                    fingerprint=f"seg:{rule_name}:{src_zone}:{dst_ip}",
                    ts=finished,
                    mac=hits[0].dst_mac,
                    zone=src_zone,
                    details={
                        "rule": rule_name,
                        "src_zone": src_zone,
                        "dst_ip": dst_ip,
                        "expected": rule.expect,
                        "hits": [h.to_dict() for h in hits],
                    },
                )
            )
        return run, all_results, alerts
