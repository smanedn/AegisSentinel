"""Lightweight TCP connect() probing (no raw sockets, no SYN scanning)."""

from __future__ import annotations

import asyncio
import errno
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any


class PortState(str, Enum):
    OPEN = "open"  # SYN-ACK: service reachable
    CLOSED = "closed"  # RST / ICMP port-unreachable: host reachable (or firewall REJECT)
    FILTERED = "filtered"  # no answer: dropped somewhere
    UNREACHABLE = "unreachable"  # ICMP host/net unreachable or admin-prohibited
    ERROR = "error"  # local error (e.g. blocked by the sensor's own firewall)


_UNREACHABLE_ERRNOS = {errno.EHOSTUNREACH, errno.ENETUNREACH}
_WINDOWS_UNREACHABLE = {10065, 10051}  # WSAEHOSTUNREACH, WSAENETUNREACH


@dataclass(frozen=True, slots=True)
class ProbeResult:
    ip: str
    port: int
    state: PortState
    rtt_ms: float | None = None
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "port": self.port,
            "state": self.state.value,
            "rtt_ms": self.rtt_ms,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProbeResult:
        return cls(
            ip=data["ip"],
            port=int(data["port"]),
            state=PortState(data["state"]),
            rtt_ms=data.get("rtt_ms"),
            detail=data.get("detail"),
        )


def classify_os_error(exc: OSError) -> tuple[PortState, str]:
    if isinstance(exc, ConnectionRefusedError):
        return PortState.CLOSED, "connection refused"
    if exc.errno in _UNREACHABLE_ERRNOS or getattr(exc, "winerror", None) in _WINDOWS_UNREACHABLE:
        return PortState.UNREACHABLE, exc.strerror or str(exc)
    return PortState.ERROR, exc.strerror or str(exc)


async def probe_tcp(ip: str, port: int, timeout: float = 1.0) -> ProbeResult:
    start = time.perf_counter()
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except TimeoutError:
        return ProbeResult(ip, port, PortState.FILTERED, detail="timeout")
    except OSError as exc:
        state, detail = classify_os_error(exc)
        return ProbeResult(ip, port, state, detail=detail)
    rtt = round((time.perf_counter() - start) * 1000, 2)
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1.0)
    except (TimeoutError, OSError):
        pass
    return ProbeResult(ip, port, PortState.OPEN, rtt_ms=rtt)


async def probe_many(
    targets: list[tuple[str, int]], timeout: float = 1.0, concurrency: int = 64
) -> list[ProbeResult]:
    sem = asyncio.Semaphore(max(1, concurrency))

    async def run(ip: str, port: int) -> ProbeResult:
        async with sem:
            return await probe_tcp(ip, port, timeout)

    return list(await asyncio.gather(*(run(ip, port) for ip, port in targets)))


def probe_tcp_sync(
    targets: list[tuple[str, int]], timeout: float = 1.0, concurrency: int = 64
) -> list[ProbeResult]:
    if not targets:
        return []
    return asyncio.run(probe_many(targets, timeout, concurrency))
