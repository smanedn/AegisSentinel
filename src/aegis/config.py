"""Configuration loading (TOML, standard library only)."""

from __future__ import annotations

import ipaddress
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aegis.domain import Severity

DEFAULT_CONFIG_LOCATIONS = (
    Path("aegis.toml"),
    Path("config/aegis.toml"),
    Path("/etc/aegis/aegis.toml"),
)

DEFAULT_PORTS = [
    21, 22, 23, 53, 80, 443, 445, 548, 554, 1883, 2049, 3389, 5000, 5001,
    8000, 8080, 8443, 8554, 9100, 32400, 62078,
]


class ConfigError(ValueError):
    """Raised when a configuration file is invalid."""


@dataclass(slots=True)
class ZoneConfig:
    """A network zone (usually one VLAN) the sensor has a leg in."""

    name: str
    subnet: ipaddress.IPv4Network
    interface: str
    vlan: int | None = None
    parent: str | None = None
    netns: str | None = None
    probe_ip: str | None = None  # "dhcp" | "a.b.c.d/nn" | None (already configured)
    gateway: str | None = None
    sensitive: bool = False
    expect_randomized_macs: bool = False
    # True when the inter-VLAN firewall uses REJECT (TCP RST / ICMP port-unreachable)
    # instead of DROP: a "connection refused" is then treated as blocked, not reachable.
    firewall_rejects: bool = False
    scan: bool = True
    passive: bool = True
    remote_url: str | None = None
    remote_token: str | None = None

    def contains(self, ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip) in self.subnet
        except ValueError:
            return False


@dataclass(slots=True)
class ScanConfig:
    arp_timeout: float = 2.0
    arp_retries: int = 1
    arp_rate_pps: int = 200
    max_hosts: int = 4096
    ports: list[int] = field(default_factory=lambda: list(DEFAULT_PORTS))
    port_timeout: float = 1.0
    port_concurrency: int = 64
    probe_max_age: float = 86400.0
    mdns_timeout: float = 4.0
    ssdp_timeout: float = 2.0
    netbios_timeout: float = 1.0
    passive_dedup_seconds: float = 60.0


@dataclass(slots=True)
class ScheduleConfig:
    arp_interval: float = 300.0
    enrich_interval: float = 1800.0
    segmentation_interval: float = 21600.0
    asset_check_interval: float = 300.0
    router_sync_interval: float = 0.0  # 0 = manual (`aegis sync`)
    prune_interval: float = 86400.0  # daily DB retention cleanup
    oui_update_interval: float = 0.0  # 0 = disabled (requires Internet access)


@dataclass(slots=True)
class DetectionConfig:
    ip_conflict_window: float = 600.0
    max_ips_per_mac: int = 8
    max_ips_window: float = 600.0
    critical_asset_down_after: float = 900.0
    fingerprint_min_confidence: float = 0.6


@dataclass(slots=True)
class ChannelConfig:
    type: str
    min_severity: Severity = Severity.MEDIUM
    options: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class AlertingConfig:
    cooldown_seconds: float = 3600.0
    channels: list[ChannelConfig] = field(default_factory=list)


@dataclass(slots=True)
class ApiConfig:
    enabled: bool = True
    bind: str = "127.0.0.1"
    port: int = 8088
    token: str | None = None
    allow_insecure_bind: bool = False
    tls_cert: Path | None = None
    tls_key: Path | None = None


@dataclass(slots=True)
class RouterConfig:
    """Router/firewall API source for ARP & DHCP lease synchronization."""

    name: str
    type: str  # "opnsense" | "mikrotik"
    url: str
    zone_map: dict[str, str] = field(default_factory=dict)
    username: str | None = None
    password: str | None = None
    api_key: str | None = None
    api_secret: str | None = None
    verify_ssl: bool = True
    timeout: float = 15.0


@dataclass(slots=True)
class AppConfig:
    database: Path = Path("data/aegis.db")
    oui_dir: Path = Path("data/oui")
    rules_file: Path | None = None  # None = bundled default rules
    policy_file: Path | None = None
    log_format: str = "text"  # "text" | "json"
    log_level: str = "INFO"
    retention_days: int = 90  # 0 = disable automatic pruning
    zones: list[ZoneConfig] = field(default_factory=list)
    routers: list[RouterConfig] = field(default_factory=list)
    scan: ScanConfig = field(default_factory=ScanConfig)
    schedule: ScheduleConfig = field(default_factory=ScheduleConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    alerting: AlertingConfig = field(default_factory=AlertingConfig)
    api: ApiConfig = field(default_factory=ApiConfig)
    source_path: Path | None = None

    def zone(self, name: str) -> ZoneConfig:
        for zone in self.zones:
            if zone.name == name:
                return zone
        raise KeyError(f"unknown zone {name!r}")

    def zone_names(self) -> list[str]:
        return [z.name for z in self.zones]

    def zone_for_ip(self, ip: str) -> ZoneConfig | None:
        for zone in self.zones:
            if zone.contains(ip):
                return zone
        return None


# --------------------------------------------------------------------------- parsing helpers


def _take(data: dict[str, Any], key: str, typ: type | tuple[type, ...], default: Any, ctx: str) -> Any:
    if key not in data:
        return default
    value = data[key]
    # bool is a subclass of int: reject it where a number is expected.
    if typ in (int, float, (int, float)) and isinstance(value, bool):
        raise ConfigError(f"{ctx}.{key}: expected number, got bool")
    if not isinstance(value, typ):
        raise ConfigError(f"{ctx}.{key}: expected {typ}, got {type(value).__name__}")
    return value


def _check_unknown(data: dict[str, Any], allowed: set[str], ctx: str) -> None:
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(f"{ctx}: unknown key(s): {', '.join(sorted(unknown))}")


def _resolve(base: Path | None, value: str | None) -> Path | None:
    if value is None:
        return None
    path = Path(value)
    if not path.is_absolute() and base is not None:
        path = base / path
    return path


def _parse_zone(raw: dict[str, Any], idx: int) -> ZoneConfig:
    ctx = f"zones[{idx}]"
    allowed = {
        "name", "subnet", "interface", "vlan", "parent", "netns", "probe_ip", "gateway",
        "sensitive", "expect_randomized_macs", "firewall_rejects", "scan", "passive",
        "remote_url", "remote_token",
    }
    _check_unknown(raw, allowed, ctx)
    for required in ("name", "subnet", "interface"):
        if required not in raw:
            raise ConfigError(f"{ctx}: missing required key {required!r}")
    name = _take(raw, "name", str, None, ctx)
    if not name or not name.replace("-", "").replace("_", "").isalnum():
        raise ConfigError(f"{ctx}.name: must be alphanumeric (dashes/underscores allowed)")
    try:
        subnet = ipaddress.IPv4Network(_take(raw, "subnet", str, None, ctx), strict=False)
    except ValueError as exc:
        raise ConfigError(f"{ctx}.subnet: {exc}") from exc
    vlan = _take(raw, "vlan", int, None, ctx)
    if vlan is not None and not 1 <= vlan <= 4094:
        raise ConfigError(f"{ctx}.vlan: must be between 1 and 4094")
    parent = _take(raw, "parent", str, None, ctx)
    if vlan is not None and parent is None and raw.get("netns"):
        raise ConfigError(f"{ctx}: 'parent' is required when 'vlan' and 'netns' are set")
    interface = _take(raw, "interface", str, None, ctx)
    if len(interface) > 15:
        raise ConfigError(f"{ctx}.interface: Linux interface names are limited to 15 chars")
    probe_ip = _take(raw, "probe_ip", str, None, ctx)
    if probe_ip not in (None, "dhcp"):
        try:
            iface = ipaddress.IPv4Interface(probe_ip)
        except ValueError as exc:
            raise ConfigError(f"{ctx}.probe_ip: {exc}") from exc
        if iface.ip not in subnet:
            raise ConfigError(f"{ctx}.probe_ip: {probe_ip} is outside subnet {subnet}")
    gateway = _take(raw, "gateway", str, None, ctx)
    if gateway is not None:
        try:
            gw = ipaddress.IPv4Address(gateway)
        except ValueError as exc:
            raise ConfigError(f"{ctx}.gateway: {exc}") from exc
        if gw not in subnet:
            raise ConfigError(f"{ctx}.gateway: {gateway} is outside subnet {subnet}")
    remote_url = _take(raw, "remote_url", str, None, ctx)
    if remote_url is not None:
        remote_url = remote_url.strip().rstrip("/")
        if not remote_url.startswith(("http://", "https://")):
            raise ConfigError(f"{ctx}.remote_url: must start with http:// or https://")
        if raw.get("netns"):
            raise ConfigError(f"{ctx}: cannot combine 'netns' and 'remote_url' on the same zone")

    return ZoneConfig(
        name=name,
        subnet=subnet,
        interface=interface,
        vlan=vlan,
        parent=parent,
        netns=_take(raw, "netns", str, None, ctx),
        probe_ip=probe_ip,
        gateway=gateway,
        sensitive=_take(raw, "sensitive", bool, False, ctx),
        expect_randomized_macs=_take(raw, "expect_randomized_macs", bool, False, ctx),
        firewall_rejects=_take(raw, "firewall_rejects", bool, False, ctx),
        scan=_take(raw, "scan", bool, True, ctx),
        passive=_take(raw, "passive", bool, True, ctx),
        remote_url=remote_url,
        remote_token=_take(raw, "remote_token", str, None, ctx),
    )


def _parse_dataclass(cls: type, raw: dict[str, Any], ctx: str) -> Any:
    defaults = cls()
    allowed = set(cls.__slots__)  # type: ignore[attr-defined]
    _check_unknown(raw, allowed, ctx)
    kwargs: dict[str, Any] = {}
    for key, value in raw.items():
        current = getattr(defaults, key)
        if isinstance(current, bool):
            kwargs[key] = _take(raw, key, bool, current, ctx)
        elif isinstance(current, float):
            kwargs[key] = float(_take(raw, key, (int, float), current, ctx))
        elif isinstance(current, int):
            kwargs[key] = _take(raw, key, int, current, ctx)
        elif isinstance(current, list):
            items = _take(raw, key, list, current, ctx)
            if not all(isinstance(i, int) and not isinstance(i, bool) for i in items):
                raise ConfigError(f"{ctx}.{key}: expected a list of integers")
            kwargs[key] = items
        else:
            kwargs[key] = value
    return cls(**kwargs)


def _parse_channels(raw_list: list[Any]) -> list[ChannelConfig]:
    channels: list[ChannelConfig] = []
    for idx, raw in enumerate(raw_list):
        ctx = f"alerting.channels[{idx}]"
        if not isinstance(raw, dict) or "type" not in raw:
            raise ConfigError(f"{ctx}: each channel needs a 'type'")
        options = {k: v for k, v in raw.items() if k not in ("type", "min_severity")}
        try:
            min_sev = Severity.parse(raw.get("min_severity", "medium"))
        except ValueError as exc:
            raise ConfigError(f"{ctx}.min_severity: {exc}") from exc
        channels.append(ChannelConfig(type=str(raw["type"]), min_severity=min_sev, options=options))
    return channels


def _parse_router(raw: Any, idx: int) -> RouterConfig:
    ctx = f"routers[{idx}]"
    if not isinstance(raw, dict):
        raise ConfigError(f"{ctx}: expected table")
    allowed = {
        "name", "type", "url", "zone_map", "username", "password",
        "api_key", "api_secret", "verify_ssl", "timeout",
    }
    _check_unknown(raw, allowed, ctx)
    for req in ("name", "type", "url"):
        if req not in raw:
            raise ConfigError(f"{ctx}: missing required key {req!r}")
    name = _take(raw, "name", str, None, ctx).strip()
    rtype = _take(raw, "type", str, None, ctx).strip().lower()
    url = _take(raw, "url", str, None, ctx).strip()
    if not name:
        raise ConfigError(f"{ctx}.name: cannot be empty")
    if rtype not in ("opnsense", "mikrotik"):
        raise ConfigError(f"{ctx}.type: expected 'opnsense' or 'mikrotik'")
    if not url.startswith(("http://", "https://")):
        raise ConfigError(f"{ctx}.url: must start with http:// or https://")

    zone_map_raw = _take(raw, "zone_map", dict, {}, ctx)
    zone_map = {str(k): str(v) for k, v in zone_map_raw.items()}
    api_key = _take(raw, "api_key", str, None, ctx)
    api_secret = _take(raw, "api_secret", str, None, ctx)
    username = _take(raw, "username", str, None, ctx)
    password = _take(raw, "password", str, None, ctx)
    if rtype == "opnsense" and (not api_key or not api_secret):
        raise ConfigError(f"{ctx}: opnsense requires 'api_key' and 'api_secret'")
    if rtype == "mikrotik" and (not username or password is None):
        raise ConfigError(f"{ctx}: mikrotik requires 'username' and 'password'")

    return RouterConfig(
        name=name,
        type=rtype,
        url=url.rstrip("/"),
        zone_map=zone_map,
        username=username,
        password=password,
        api_key=api_key,
        api_secret=api_secret,
        verify_ssl=_take(raw, "verify_ssl", bool, True, ctx),
        timeout=float(_take(raw, "timeout", (int, float), 15.0, ctx)),
    )


def parse_config(data: dict[str, Any], base_dir: Path | None = None) -> AppConfig:
    allowed = {
        "database", "oui_dir", "rules_file", "policy_file", "log_format", "log_level",
        "retention_days", "zones", "routers", "scan", "schedule", "detection", "alerting", "api",
    }
    _check_unknown(data, allowed, "config")
    cfg = AppConfig()
    if "database" in data:
        cfg.database = _resolve(base_dir, _take(data, "database", str, None, "config")) or cfg.database
    if "oui_dir" in data:
        cfg.oui_dir = _resolve(base_dir, _take(data, "oui_dir", str, None, "config")) or cfg.oui_dir
    cfg.rules_file = _resolve(base_dir, _take(data, "rules_file", str, None, "config"))
    cfg.policy_file = _resolve(base_dir, _take(data, "policy_file", str, None, "config"))
    cfg.log_format = _take(data, "log_format", str, cfg.log_format, "config")
    if cfg.log_format not in ("text", "json"):
        raise ConfigError("config.log_format: expected 'text' or 'json'")
    cfg.log_level = _take(data, "log_level", str, cfg.log_level, "config").upper()
    cfg.retention_days = _take(data, "retention_days", int, cfg.retention_days, "config")
    if cfg.retention_days < 0:
        raise ConfigError("config.retention_days: must be >= 0")

    zones_raw = _take(data, "zones", list, [], "config")
    cfg.zones = [_parse_zone(z, i) for i, z in enumerate(zones_raw)]
    names = [z.name for z in cfg.zones]
    if len(names) != len(set(names)):
        raise ConfigError("zones: zone names must be unique")
    netns_names = [z.netns for z in cfg.zones if z.netns]
    if len(netns_names) != len(set(netns_names)):
        raise ConfigError("zones: netns names must be unique")
    for i, a in enumerate(cfg.zones):
        for b in cfg.zones[i + 1:]:
            if a.subnet.overlaps(b.subnet):
                raise ConfigError(f"zones: subnets of {a.name!r} and {b.name!r} overlap")

    routers_raw = _take(data, "routers", list, [], "config")
    cfg.routers = [_parse_router(r, i) for i, r in enumerate(routers_raw)]
    router_names = [r.name for r in cfg.routers]
    if len(router_names) != len(set(router_names)):
        raise ConfigError("routers: router names must be unique")

    cfg.scan = _parse_dataclass(ScanConfig, _take(data, "scan", dict, {}, "config"), "scan")
    for port in cfg.scan.ports:
        if not 1 <= port <= 65535:
            raise ConfigError(f"scan.ports: invalid port {port}")
    cfg.schedule = _parse_dataclass(
        ScheduleConfig, _take(data, "schedule", dict, {}, "config"), "schedule"
    )
    cfg.detection = _parse_dataclass(
        DetectionConfig, _take(data, "detection", dict, {}, "config"), "detection"
    )

    alerting_raw = dict(_take(data, "alerting", dict, {}, "config"))
    channels_raw = alerting_raw.pop("channels", [])
    _check_unknown(alerting_raw, {"cooldown_seconds"}, "alerting")
    cfg.alerting = AlertingConfig(
        cooldown_seconds=float(
            _take(alerting_raw, "cooldown_seconds", (int, float), 3600.0, "alerting")
        ),
        channels=_parse_channels(channels_raw),
    )

    api_raw = _take(data, "api", dict, {}, "config")
    _check_unknown(api_raw, set(ApiConfig.__slots__), "api")
    tls_cert = _resolve(base_dir, _take(api_raw, "tls_cert", str, None, "api"))
    tls_key = _resolve(base_dir, _take(api_raw, "tls_key", str, None, "api"))
    if bool(tls_cert) != bool(tls_key):
        raise ConfigError("api: both 'tls_cert' and 'tls_key' must be set together")
    cfg.api = ApiConfig(
        enabled=_take(api_raw, "enabled", bool, True, "api"),
        bind=_take(api_raw, "bind", str, "127.0.0.1", "api"),
        port=_take(api_raw, "port", int, 8088, "api"),
        token=_take(api_raw, "token", str, None, "api"),
        allow_insecure_bind=_take(api_raw, "allow_insecure_bind", bool, False, "api"),
        tls_cert=tls_cert,
        tls_key=tls_key,
    )
    _apply_env_overrides(cfg)
    return cfg


def _apply_env_overrides(cfg: AppConfig) -> None:
    if os.environ.get("AEGIS_DATABASE"):
        cfg.database = Path(os.environ["AEGIS_DATABASE"])
    if os.environ.get("AEGIS_API_TOKEN"):
        cfg.api.token = os.environ["AEGIS_API_TOKEN"]
    if os.environ.get("AEGIS_LOG_LEVEL"):
        cfg.log_level = os.environ["AEGIS_LOG_LEVEL"].upper()


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load the configuration from ``path``, ``$AEGIS_CONFIG`` or a default location."""
    candidate: Path | None = None
    if path is not None:
        candidate = Path(path)
    elif os.environ.get("AEGIS_CONFIG"):
        candidate = Path(os.environ["AEGIS_CONFIG"])
    else:
        for loc in DEFAULT_CONFIG_LOCATIONS:
            if loc.is_file():
                candidate = loc
                break
    if candidate is None:
        raise ConfigError(
            "no configuration file found; copy config/aegis.example.toml to aegis.toml "
            "or pass --config"
        )
    try:
        with candidate.open("rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"configuration file not found: {candidate}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{candidate}: {exc}") from exc
    cfg = parse_config(data, base_dir=candidate.resolve().parent)
    cfg.source_path = candidate
    return cfg
