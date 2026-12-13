"""Linux per-VLAN network namespace lifecycle via ``iproute2`` (``ip``)."""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Iterable
from typing import Any

from aegis.config import ZoneConfig
from aegis.runner import Runner, RunnerError


class NetnsError(RuntimeError):
    pass


CommandExecutor = Callable[[list[str]], subprocess.CompletedProcess[str]]


def _default_executor(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def _run_cmd(cmd: list[str], executor: CommandExecutor, dry_run: bool, *, check: bool = True) -> None:
    if dry_run:
        return
    proc = executor(cmd)
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise NetnsError(f"command {' '.join(cmd)!r} failed (rc={proc.returncode}): {detail}")


def setup_zone(
    zone: ZoneConfig,
    *,
    executor: CommandExecutor = _default_executor,
    dry_run: bool = False,
    ip_binary: str = "ip",
) -> list[list[str]]:
    """Create the zone's network namespace, VLAN sub-interface, IP and default route."""
    if not zone.netns:
        return []

    cmds: list[list[str]] = []

    def step(cmd: list[str], *, check: bool = True) -> None:
        cmds.append(cmd)
        _run_cmd(cmd, executor, dry_run, check=check)

    # Check if netns already exists; create idempotently.
    ns_exists = False
    if not dry_run:
        probe = executor([ip_binary, "netns", "exec", zone.netns, "true"])
        ns_exists = probe.returncode == 0
    if not ns_exists:
        step([ip_binary, "netns", "add", zone.netns])

    step([ip_binary, "netns", "exec", zone.netns, ip_binary, "link", "set", "lo", "up"])

    if zone.vlan is not None and zone.parent:
        # Ensure parent link is up and create the 802.1Q VLAN interface if missing.
        step([ip_binary, "link", "set", zone.parent, "up"])
        in_ns = False
        if not dry_run:
            chk_ns = executor([
                ip_binary, "netns", "exec", zone.netns, ip_binary, "link", "show", "dev",
                zone.interface,
            ])
            in_ns = chk_ns.returncode == 0
        if not in_ns:
            in_root = False
            if not dry_run:
                chk_root = executor([ip_binary, "link", "show", "dev", zone.interface])
                in_root = chk_root.returncode == 0
            if not in_root:
                step([
                    ip_binary, "link", "add", "link", zone.parent, "name", zone.interface,
                    "type", "vlan", "id", str(zone.vlan),
                ])
            step([ip_binary, "link", "set", zone.interface, "netns", zone.netns])
    else:
        # Non-VLAN interface moved directly into the namespace if still in root ns.
        in_ns = False
        if not dry_run:
            chk_ns = executor([
                ip_binary, "netns", "exec", zone.netns, ip_binary, "link", "show", "dev",
                zone.interface,
            ])
            in_ns = chk_ns.returncode == 0
        if not in_ns:
            step([ip_binary, "link", "set", zone.interface, "netns", zone.netns])

    step([ip_binary, "netns", "exec", zone.netns, ip_binary, "link", "set", zone.interface, "up"])

    if zone.probe_ip == "dhcp":
        step([
            ip_binary, "netns", "exec", zone.netns, "dhclient", "-1", "-q", zone.interface
        ])
    elif zone.probe_ip:
        step([
            ip_binary, "netns", "exec", zone.netns, ip_binary, "addr", "replace",
            zone.probe_ip, "dev", zone.interface,
        ])

    if zone.gateway:
        step([
            ip_binary, "netns", "exec", zone.netns, ip_binary, "route", "replace",
            "default", "via", zone.gateway, "dev", zone.interface,
        ])

    return cmds


def teardown_zone(
    zone: ZoneConfig,
    *,
    executor: CommandExecutor = _default_executor,
    dry_run: bool = False,
    ip_binary: str = "ip",
) -> list[list[str]]:
    if not zone.netns:
        return []
    cmds: list[list[str]] = []
    move_cmd = [
        ip_binary, "netns", "exec", zone.netns, ip_binary, "link", "set", zone.interface,
        "netns", "1",
    ]
    del_cmd = [ip_binary, "netns", "delete", zone.netns]
    if dry_run:
        if zone.vlan is None:
            cmds.append(move_cmd)
        cmds.append(del_cmd)
        return cmds

    probe = executor([ip_binary, "netns", "exec", zone.netns, "true"])
    if probe.returncode != 0:
        return []
    if zone.vlan is None:
        cmds.append(move_cmd)
        _run_cmd(move_cmd, executor, dry_run=False, check=False)
    cmds.append(del_cmd)
    _run_cmd(del_cmd, executor, dry_run=False)
    return cmds


def setup_all(
    zones: Iterable[ZoneConfig],
    *,
    executor: CommandExecutor = _default_executor,
    dry_run: bool = False,
    ip_binary: str = "ip",
) -> dict[str, list[list[str]]]:
    return {
        z.name: setup_zone(z, executor=executor, dry_run=dry_run, ip_binary=ip_binary)
        for z in zones
        if z.netns
    }


def teardown_all(
    zones: Iterable[ZoneConfig],
    *,
    executor: CommandExecutor = _default_executor,
    dry_run: bool = False,
    ip_binary: str = "ip",
) -> dict[str, list[list[str]]]:
    return {
        z.name: teardown_zone(z, executor=executor, dry_run=dry_run, ip_binary=ip_binary)
        for z in zones
        if z.netns
    }


def zone_netns_status(zone: ZoneConfig, runner: Runner) -> dict[str, Any]:
    try:
        info = runner.run(zone, {"op": "info", "interface": zone.interface}, timeout=10.0)
        return {
            "zone": zone.name,
            "netns": zone.netns or "<host>",
            "interface": zone.interface,
            "ok": True,
            "ip": info.get("ip"),
            "mac": info.get("mac"),
        }
    except RunnerError as exc:
        return {
            "zone": zone.name,
            "netns": zone.netns or "<host>",
            "interface": zone.interface,
            "ok": False,
            "error": str(exc),
        }
