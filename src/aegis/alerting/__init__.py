"""Alerting channels and deduplicating dispatcher."""

from aegis.alerting.channels import (
    AlertChannel,
    EmailChannel,
    NtfyChannel,
    StdoutChannel,
    SyslogChannel,
    TelegramChannel,
    WebhookChannel,
    build_channel,
)
from aegis.alerting.dispatcher import AlertDispatcher

__all__ = [
    "AlertChannel",
    "AlertDispatcher",
    "EmailChannel",
    "NtfyChannel",
    "StdoutChannel",
    "SyslogChannel",
    "TelegramChannel",
    "WebhookChannel",
    "build_channel",
]
