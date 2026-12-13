"""Alerting channels and deduplicating dispatcher."""

from aegis.alerting.channels import (
    AlertChannel,
    DiscordChannel,
    EmailChannel,
    NtfyChannel,
    SlackChannel,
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
    "DiscordChannel",
    "EmailChannel",
    "NtfyChannel",
    "SlackChannel",
    "StdoutChannel",
    "SyslogChannel",
    "TelegramChannel",
    "WebhookChannel",
    "build_channel",
]
