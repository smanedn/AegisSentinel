"""Shared models and HTTP/TLS helpers for router integrations."""

from __future__ import annotations

import base64
import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol


class RouterSyncError(RuntimeError):
    """Raised when querying a router/firewall API fails."""


@dataclass(frozen=True, slots=True)
class RouterEntry:
    ip: str
    mac: str
    hostname: str | None = None
    interface: str | None = None
    source: str = "router"


class RouterSource(Protocol):
    def fetch(self) -> list[RouterEntry]:
        ...


def make_ssl_context(verify_ssl: bool) -> ssl.SSLContext:
    if verify_ssl:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def get_json_basic(
    url: str,
    username: str,
    password: str,
    *,
    verify_ssl: bool = True,
    timeout: float = 15.0,
) -> Any:
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    req = urllib.request.Request(  # noqa: S310
        url,
        headers={"Authorization": f"Basic {token}", "Accept": "application/json"},
        method="GET",
    )
    ctx = make_ssl_context(verify_ssl) if url.startswith("https://") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:  # noqa: S310
            return json.loads(resp.read().decode("utf-8"))
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        raise RouterSyncError(f"GET {url} failed: {exc}") from exc
