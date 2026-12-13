"""Core domain model shared by every subsystem."""

from __future__ import annotations

import fnmatch
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 10
    LOW = 20
    MEDIUM = 30
    HIGH = 40
    CRITICAL = 50

    @classmethod
    def parse(cls, value: str | int | Severity) -> Severity:
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(value)
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"invalid severity {value!r} (expected one of: {valid})") from exc

    def lower(self) -> Severity:
        """Return the next lower severity level (floor: INFO)."""
        levels = list(Severity)
        idx = levels.index(self)
        return levels[max(0, idx - 1)]

    def raise_(self) -> Severity:
        """Return the next higher severity level (ceiling: CRITICAL)."""
        levels = list(Severity)
        idx = levels.index(self)
        return levels[min(len(levels) - 1, idx + 1)]


class DeviceStatus(str, Enum):
    NEW = "new"
    APPROVED = "approved"
    REJECTED = "rejected"
    IGNORED = "ignored"


class Source(str, Enum):
    ARP_ACTIVE = "arp_active"
    ARP_PASSIVE = "arp_passive"
    MDNS = "mdns"
    SSDP = "ssdp"
    NETBIOS = "netbios"
    DHCP = "dhcp"
    TCP = "tcp"


class AlertType(str, Enum):
    NEW_DEVICE = "NEW_DEVICE"
    REJECTED_DEVICE_ACTIVE = "REJECTED_DEVICE_ACTIVE"
    MISPLACED_DEVICE = "MISPLACED_DEVICE"
    ARP_SPOOF_SUSPECT = "ARP_SPOOF_SUSPECT"
    IP_CONFLICT = "IP_CONFLICT"
    FINGERPRINT_CHANGE = "FINGERPRINT_CHANGE"
    SEGMENTATION_VIOLATION = "SEGMENTATION_VIOLATION"
    CRITICAL_ASSET_DOWN = "CRITICAL_ASSET_DOWN"


UNKNOWN_CATEGORY = "unknown"

#: Category taxonomy. Rules may only assign categories listed here.
CATEGORIES: dict[str, str] = {
    "iot.camera": "IP camera / NVR",
    "iot.media": "Smart TV, streamer, speaker",
    "iot.smart_home": "Smart home hub, plug, bulb, thermostat",
    "iot.generic": "Generic embedded / IoT device",
    "server.nas": "Network attached storage",
    "server.hypervisor": "Virtualization host",
    "server.virtual": "Virtual machine",
    "server.web": "Web / application server",
    "server.generic": "Generic server",
    "client.workstation": "Desktop or laptop",
    "client.mobile": "Phone or tablet",
    "infra.router": "Router / firewall / gateway",
    "infra.switch": "Managed switch",
    "infra.ap": "Wireless access point",
    "printer": "Printer / scanner / MFP",
    UNKNOWN_CATEGORY: "Not classified",
}


def category_family(category: str) -> str:
    """``iot.camera`` -> ``iot``; ``printer`` -> ``printer``."""
    return category.split(".", 1)[0]


def category_matches(pattern: str, category: str) -> bool:
    """Glob-style match, e.g. ``iot.*`` matches ``iot.camera``."""
    return fnmatch.fnmatchcase(category, pattern)


def now() -> float:
    return time.time()


def fmt_ts(ts: float | None) -> str:
    if ts is None:
        return "-"
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(slots=True)
class Observation:
    mac: str
    ip: str
    zone: str
    source: Source
    ts: float
    vlan: int | None = None


@dataclass(slots=True)
class ServiceRecord:
    """A service exposed by a device (mDNS advertisement or open TCP port)."""

    kind: str  # "mdns" | "tcp"
    name: str  # "_rtsp._tcp" for mdns, "tcp/554" for tcp
    port: int | None = None
    txt: dict[str, str] = field(default_factory=dict)
    hostname: str | None = None
    instance: str | None = None


@dataclass(slots=True)
class Evidence:
    rule: str
    kind: str
    value: str
    category: str
    points: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "kind": self.kind,
            "value": self.value,
            "category": self.category,
            "points": self.points,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Evidence:
        return cls(
            rule=str(data["rule"]),
            kind=str(data["kind"]),
            value=str(data["value"]),
            category=str(data["category"]),
            points=int(data["points"]),
        )


@dataclass(slots=True)
class Classification:
    category: str
    confidence: float
    evidence: list[Evidence] = field(default_factory=list)
    scores: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class Device:
    mac: str
    first_seen: float
    last_seen: float
    vendor: str | None = None
    mac_randomized: bool = False
    virtual_nic: str | None = None
    hostname: str | None = None
    category: str = UNKNOWN_CATEGORY
    confidence: float = 0.0
    evidence: list[Evidence] = field(default_factory=list)
    status: DeviceStatus = DeviceStatus.NEW
    category_override: str | None = None
    owner: str | None = None
    notes: str | None = None
    critical: bool = False
    last_ip: str | None = None
    last_zone: str | None = None
    last_probed: float | None = None

    @property
    def effective_category(self) -> str:
        return self.category_override or self.category

    @property
    def effective_confidence(self) -> float:
        return 1.0 if self.category_override else self.confidence

    def label(self) -> str:
        name = self.hostname or self.vendor or "unknown"
        return f"{name} ({self.mac}, {self.last_ip or '?'})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "mac": self.mac,
            "vendor": self.vendor,
            "mac_randomized": self.mac_randomized,
            "virtual_nic": self.virtual_nic,
            "hostname": self.hostname,
            "category": self.category,
            "category_override": self.category_override,
            "effective_category": self.effective_category,
            "confidence": round(self.effective_confidence, 2),
            "evidence": [e.to_dict() for e in self.evidence],
            "status": self.status.value,
            "owner": self.owner,
            "notes": self.notes,
            "critical": self.critical,
            "last_ip": self.last_ip,
            "last_zone": self.last_zone,
            "first_seen": fmt_ts(self.first_seen),
            "last_seen": fmt_ts(self.last_seen),
            "last_probed": fmt_ts(self.last_probed),
        }


@dataclass(slots=True)
class Alert:
    type: AlertType
    severity: Severity
    message: str
    fingerprint: str
    ts: float
    mac: str | None = None
    zone: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    id: int | None = None
    acknowledged: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type.value,
            "severity": self.severity.name.lower(),
            "message": self.message,
            "mac": self.mac,
            "zone": self.zone,
            "details": self.details,
            "fingerprint": self.fingerprint,
            "ts": fmt_ts(self.ts),
            "acknowledged": self.acknowledged,
        }
