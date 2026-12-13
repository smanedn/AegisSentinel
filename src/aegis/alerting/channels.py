"""Alert notification channels using the Python standard library."""

from __future__ import annotations

import json
import smtplib
import socket
import sys
import urllib.request
from email.message import EmailMessage
from typing import Any, Protocol, TextIO

from aegis.config import ChannelConfig, ConfigError
from aegis.domain import Alert, Severity, fmt_ts


class AlertChannel(Protocol):
    def send(self, alert: Alert) -> None:
        ...


def _format_text(alert: Alert) -> str:
    return (
        f"[{alert.severity.name}] {alert.type.value} ({fmt_ts(alert.ts)}): {alert.message}"
    )


class StdoutChannel:
    def __init__(self, fmt: str = "text", stream: TextIO | None = None) -> None:
        if fmt not in ("text", "json"):
            raise ConfigError(f"stdout channel: invalid format {fmt!r} (expected 'text' or 'json')")
        self.fmt = fmt
        self.stream = stream

    def send(self, alert: Alert) -> None:
        target = self.stream or sys.stdout
        line = json.dumps(alert.to_dict()) if self.fmt == "json" else _format_text(alert)
        target.write(line + "\n")
        target.flush()


class WebhookChannel:
    def __init__(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.url = url
        self.headers = dict(headers or {})
        self.timeout = timeout

    def send(self, alert: Alert) -> None:
        body = json.dumps(alert.to_dict()).encode("utf-8")
        headers = {"Content-Type": "application/json", **self.headers}
        req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")  # noqa: S310
        with urllib.request.urlopen(req, timeout=self.timeout):  # noqa: S310
            pass


class NtfyChannel:
    _PRIORITY_MAP = {
        Severity.INFO: "2",
        Severity.LOW: "2",
        Severity.MEDIUM: "3",
        Severity.HIGH: "4",
        Severity.CRITICAL: "5",
    }

    def __init__(
        self,
        url: str,
        token: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.url = url
        self.token = token
        self.timeout = timeout

    def send(self, alert: Alert) -> None:
        headers = {
            "Title": f"AegisSentinel: {alert.type.value}",
            "Priority": self._PRIORITY_MAP.get(alert.severity, "3"),
            "Tags": alert.severity.name.lower(),
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(  # noqa: S310
            self.url,
            data=alert.message.encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout):  # noqa: S310
            pass


class TelegramChannel:
    def __init__(
        self,
        bot_token: str,
        chat_id: str,
        api_base: str = "https://api.telegram.org",
        timeout: float = 10.0,
    ) -> None:
        self.bot_token = bot_token
        self.chat_id = str(chat_id)
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout

    def send(self, alert: Alert) -> None:
        url = f"{self.api_base}/bot{self.bot_token}/sendMessage"
        payload = json.dumps({"chat_id": self.chat_id, "text": _format_text(alert)}).encode("utf-8")
        req = urllib.request.Request(  # noqa: S310
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout):  # noqa: S310
            pass


class EmailChannel:
    def __init__(
        self,
        host: str,
        port: int = 587,
        sender: str = "",
        recipients: list[str] | None = None,
        username: str | None = None,
        password: str | None = None,
        starttls: bool = True,
        ssl: bool = False,
        timeout: float = 15.0,
    ) -> None:
        self.host = host
        self.port = port
        self.sender = sender
        self.recipients = list(recipients or [])
        self.username = username
        self.password = password
        self.starttls = starttls
        self.ssl = ssl
        self.timeout = timeout

    def send(self, alert: Alert) -> None:
        msg = EmailMessage()
        msg["Subject"] = f"[AegisSentinel][{alert.severity.name}] {alert.type.value}"
        msg["From"] = self.sender
        msg["To"] = ", ".join(self.recipients)
        msg.set_content(
            f"{alert.message}\n\n"
            f"Time: {fmt_ts(alert.ts)}\n"
            f"Zone: {alert.zone or '-'}\n"
            f"MAC: {alert.mac or '-'}\n"
            f"Details: {json.dumps(alert.details, indent=2, default=str)}\n"
        )
        smtp_cls = smtplib.SMTP_SSL if self.ssl else smtplib.SMTP
        with smtp_cls(self.host, self.port, timeout=self.timeout) as client:
            if not self.ssl and self.starttls:
                client.starttls()
            if self.username and self.password is not None:
                client.login(self.username, self.password)
            client.send_message(msg)


class SyslogChannel:
    _SYSLOG_SEV = {
        Severity.CRITICAL: 2,
        Severity.HIGH: 3,
        Severity.MEDIUM: 4,
        Severity.LOW: 5,
        Severity.INFO: 6,
    }

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 514,
        protocol: str = "udp",
        facility: int = 16,
    ) -> None:
        if protocol not in ("udp", "tcp"):
            raise ConfigError(f"syslog channel: invalid protocol {protocol!r}")
        self.host = host
        self.port = port
        self.protocol = protocol
        self.facility = facility

    def format_message(self, alert: Alert) -> bytes:
        pri = self.facility * 8 + self._SYSLOG_SEV.get(alert.severity, 6)
        payload = json.dumps(alert.to_dict())
        return f"<{pri}>aegis-sentinel: {payload}".encode()

    def send(self, alert: Alert) -> None:
        data = self.format_message(alert)
        if self.protocol == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(data, (self.host, self.port))
        else:
            with socket.create_connection((self.host, self.port), timeout=5.0) as sock:
                sock.sendall(data + b"\n")


class SlackChannel:
    _COLORS = {
        Severity.CRITICAL: "#dc2626",
        Severity.HIGH: "#ef4444",
        Severity.MEDIUM: "#f59e0b",
        Severity.LOW: "#38bdf8",
        Severity.INFO: "#64748b",
    }

    def __init__(
        self,
        url: str,
        channel: str | None = None,
        username: str = "AegisSentinel",
        timeout: float = 10.0,
    ) -> None:
        self.url = url
        self.channel = channel
        self.username = username
        self.timeout = timeout

    def send(self, alert: Alert) -> None:
        attachment: dict[str, Any] = {
            "color": self._COLORS.get(alert.severity, "#38bdf8"),
            "title": f"[{alert.severity.name}] {alert.type.value}",
            "text": alert.message,
            "fields": [
                {"title": "Zone", "value": alert.zone or "-", "short": True},
                {"title": "MAC", "value": alert.mac or "-", "short": True},
            ],
            "footer": fmt_ts(alert.ts),
        }
        payload: dict[str, Any] = {"username": self.username, "attachments": [attachment]}
        if self.channel:
            payload["channel"] = self.channel
        req = urllib.request.Request(  # noqa: S310
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout):  # noqa: S310
            pass


class DiscordChannel:
    _COLORS = {
        Severity.CRITICAL: 0xDC2626,
        Severity.HIGH: 0xEF4444,
        Severity.MEDIUM: 0xF59E0B,
        Severity.LOW: 0x38BDF8,
        Severity.INFO: 0x64748B,
    }

    def __init__(
        self,
        url: str,
        username: str = "AegisSentinel",
        timeout: float = 10.0,
    ) -> None:
        self.url = url
        self.username = username
        self.timeout = timeout

    def send(self, alert: Alert) -> None:
        embed = {
            "title": f"[{alert.severity.name}] {alert.type.value}",
            "description": alert.message,
            "color": self._COLORS.get(alert.severity, 0x38BDF8),
            "fields": [
                {"name": "Zone", "value": alert.zone or "-", "inline": True},
                {"name": "MAC", "value": alert.mac or "-", "inline": True},
            ],
            "timestamp": fmt_ts(alert.ts),
        }
        payload = {"username": self.username, "embeds": [embed]}
        req = urllib.request.Request(  # noqa: S310
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout):  # noqa: S310
            pass


def _require_str(opts: dict[str, Any], key: str, ctx: str) -> str:
    val = opts.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ConfigError(f"{ctx}: missing required string option {key!r}")
    return val


def build_channel(cfg: ChannelConfig) -> AlertChannel:
    ctype = cfg.type.strip().lower()
    opts = cfg.options
    ctx = f"alerting.channels[{ctype}]"
    if ctype == "stdout":
        return StdoutChannel(fmt=str(opts.get("format", "text")))
    if ctype == "webhook":
        url = _require_str(opts, "url", ctx)
        headers = opts.get("headers")
        if headers is not None and not isinstance(headers, dict):
            raise ConfigError(f"{ctx}.headers: expected table")
        return WebhookChannel(
            url=url,
            headers={str(k): str(v) for k, v in (headers or {}).items()},
            timeout=float(opts.get("timeout", 10.0)),
        )
    if ctype == "ntfy":
        return NtfyChannel(
            url=_require_str(opts, "url", ctx),
            token=str(opts["token"]) if opts.get("token") else None,
            timeout=float(opts.get("timeout", 10.0)),
        )
    if ctype == "telegram":
        return TelegramChannel(
            bot_token=_require_str(opts, "bot_token", ctx),
            chat_id=str(opts.get("chat_id") or _require_str(opts, "chat_id", ctx)),
            api_base=str(opts.get("api_base", "https://api.telegram.org")),
            timeout=float(opts.get("timeout", 10.0)),
        )
    if ctype == "email":
        host = _require_str(opts, "host", ctx)
        sender = _require_str(opts, "sender", ctx)
        recipients = opts.get("recipients")
        if not isinstance(recipients, list) or not recipients:
            raise ConfigError(f"{ctx}.recipients: expected non-empty list of email addresses")
        return EmailChannel(
            host=host,
            port=int(opts.get("port", 587)),
            sender=sender,
            recipients=[str(r) for r in recipients],
            username=str(opts["username"]) if opts.get("username") else None,
            password=str(opts["password"]) if "password" in opts else None,
            starttls=bool(opts.get("starttls", True)),
            ssl=bool(opts.get("ssl", False)),
            timeout=float(opts.get("timeout", 15.0)),
        )
    if ctype == "syslog":
        return SyslogChannel(
            host=str(opts.get("host", "127.0.0.1")),
            port=int(opts.get("port", 514)),
            protocol=str(opts.get("protocol", "udp")),
            facility=int(opts.get("facility", 16)),
        )
    if ctype == "slack":
        return SlackChannel(
            url=_require_str(opts, "url", ctx),
            channel=str(opts["channel"]) if opts.get("channel") else None,
            username=str(opts.get("username", "AegisSentinel")),
            timeout=float(opts.get("timeout", 10.0)),
        )
    if ctype == "discord":
        return DiscordChannel(
            url=_require_str(opts, "url", ctx),
            username=str(opts.get("username", "AegisSentinel")),
            timeout=float(opts.get("timeout", 10.0)),
        )
    raise ConfigError(f"unknown alert channel type {cfg.type!r}")
