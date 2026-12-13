"""Execute worker tasks in the right network context (host or per-zone netns)."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Protocol

from aegis import worker
from aegis.config import ZoneConfig

log = logging.getLogger(__name__)


class RunnerError(RuntimeError):
    pass


class Runner(Protocol):
    def run(self, zone: ZoneConfig, task: dict[str, Any], timeout: float = 300.0) -> dict[str, Any]:
        ...


class ZoneRunner:
    """Run tasks in-process, or via ``ip netns exec`` when the zone has a namespace."""

    def __init__(self, python: str = sys.executable, ip_binary: str = "ip") -> None:
        self.python = python
        self.ip_binary = ip_binary

    def _netns_cmd(self, zone: ZoneConfig, *args: str) -> list[str]:
        assert zone.netns is not None
        return [self.ip_binary, "netns", "exec", zone.netns, self.python, "-m", "aegis.worker",
                *args]

    @staticmethod
    def _worker_env() -> dict[str, str]:
        env = dict(os.environ)
        src_root = str(Path(__file__).resolve().parents[1])
        existing = env.get("PYTHONPATH", "")
        parts = [p for p in existing.split(os.pathsep) if p]
        if src_root not in parts:
            env["PYTHONPATH"] = os.pathsep.join([src_root, *parts]) if parts else src_root
        return env

    def run(self, zone: ZoneConfig, task: dict[str, Any], timeout: float = 300.0) -> dict[str, Any]:
        if zone.remote_url:
            return self._run_remote(zone, task, timeout)
        if not zone.netns:
            try:
                return worker.execute(task)
            except Exception as exc:
                raise RunnerError(f"zone {zone.name}: {type(exc).__name__}: {exc}") from exc
        cmd = self._netns_cmd(zone)
        try:
            proc = subprocess.run(
                cmd, input=json.dumps(task), capture_output=True, text=True, timeout=timeout,
                env=self._worker_env(), check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RunnerError(f"zone {zone.name}: cannot run worker: {exc}") from exc
        try:
            payload = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise RunnerError(
                f"zone {zone.name}: invalid worker output (rc={proc.returncode}): "
                f"{proc.stderr.strip()[:500]}"
            ) from exc
        if not payload.get("ok"):
            raise RunnerError(f"zone {zone.name}: {payload.get('error') or proc.stderr.strip()}")
        result: dict[str, Any] = payload["result"]
        return result

    @staticmethod
    def _run_remote(zone: ZoneConfig, task: dict[str, Any], timeout: float) -> dict[str, Any]:
        assert zone.remote_url is not None
        url = f"{zone.remote_url.rstrip('/')}/task"
        headers = {"Content-Type": "application/json"}
        if zone.remote_token:
            headers["Authorization"] = f"Bearer {zone.remote_token}"
        req = urllib.request.Request(  # noqa: S310
            url,
            data=json.dumps(task).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
                payload = json.loads(resp.read().decode("utf-8"))
        except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
            raise RunnerError(f"zone {zone.name}: remote agent {url} failed: {exc}") from exc
        if not payload.get("ok"):
            raise RunnerError(
                f"zone {zone.name}: remote agent error: {payload.get('error', 'unknown error')}"
            )
        result: dict[str, Any] = payload["result"]
        return result

    def stream_passive_arp(
        self, zone: ZoneConfig, on_event: Callable[[dict[str, Any]], None], stop: threading.Event
    ) -> None:
        """Run the passive ARP monitor for ``zone`` until ``stop`` is set."""
        if zone.remote_url:
            log.info("passive ARP streaming skipped for remote zone %s", zone.name)
            stop.wait()
            return
        if not zone.netns:
            from aegis.discovery.arp_passive import sniff_arp

            def callback(pkt: Any, ts: float) -> None:
                on_event({
                    "ts": ts, "op": pkt.op, "sender_mac": pkt.sender_mac,
                    "sender_ip": pkt.sender_ip, "target_mac": pkt.target_mac,
                    "target_ip": pkt.target_ip, "vlan": pkt.vlan,
                })

            sniff_arp(zone.interface, callback, stop)
            return
        for event in self._stream_lines(
            self._netns_cmd(zone, "--stream-passive-arp", zone.interface),
            stop,
            env=self._worker_env(),
        ):
            on_event(event)

    @staticmethod
    def _stream_lines(
        cmd: list[str], stop: threading.Event, env: dict[str, str] | None = None
    ) -> Iterator[dict[str, Any]]:
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env,
        )

        def stopper() -> None:
            stop.wait()
            try:
                if proc.stdin:
                    proc.stdin.close()
                proc.terminate()
            except OSError:
                pass

        threading.Thread(target=stopper, daemon=True).start()
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                log.debug("ignoring non-JSON worker line: %r", line[:200])
        rc = proc.wait()
        if not stop.is_set():
            err = proc.stderr.read() if proc.stderr else ""
            raise RunnerError(f"passive ARP worker exited (rc={rc}): {err.strip()[:500]}")
