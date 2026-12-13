"""Declarative VLAN segmentation policy (placement + reachability)."""

from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aegis.domain import Severity, category_matches


class PolicyError(ValueError):
    """Raised when a segmentation policy file is invalid."""


@dataclass(frozen=True, slots=True)
class PlacementRule:
    pattern: str
    allowed_zones: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class TargetSelector:
    category: str | None = None
    zones: tuple[str, ...] = ()
    ips: tuple[str, ...] = ()
    critical: bool | None = None


@dataclass(frozen=True, slots=True)
class ReachabilityRule:
    name: str
    src_zones: tuple[str, ...]
    target: TargetSelector
    ports: tuple[int, ...] = ()
    icmp: bool = False
    expect: str = "deny"  # "allow" | "deny"
    severity: Severity = Severity.CRITICAL
    description: str | None = None


@dataclass(slots=True)
class SegmentationPolicy:
    placement: list[PlacementRule] = field(default_factory=list)
    rules: list[ReachabilityRule] = field(default_factory=list)
    default_expect: str = "deny"
    max_hosts_per_zone: int = 10
    probe_timeout: float = 1.5
    probe_concurrency: int = 32


def _as_str_tuple(value: Any, ctx: str) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, list) and all(isinstance(v, str) for v in value):
        items = list(value)
    else:
        raise PolicyError(f"{ctx}: expected string or list of strings")
    cleaned = tuple(v.strip() for v in items if v.strip())
    if not cleaned:
        raise PolicyError(f"{ctx}: list cannot be empty")
    return cleaned


def _validate_zones(zones: tuple[str, ...], known_zones: set[str] | None, ctx: str) -> None:
    if known_zones is None:
        return
    for z in zones:
        if z != "*" and z not in known_zones:
            raise PolicyError(f"{ctx}: unknown zone {z!r}")


def _parse_placement(raw: Any, known_zones: set[str] | None) -> list[PlacementRule]:
    if not isinstance(raw, dict):
        raise PolicyError("placement: expected a table of category_pattern = [zones]")
    rules: list[PlacementRule] = []
    for pattern, zones_raw in raw.items():
        ctx = f"placement[{pattern!r}]"
        allowed = _as_str_tuple(zones_raw, ctx)
        _validate_zones(allowed, known_zones, ctx)
        rules.append(PlacementRule(pattern=str(pattern).strip(), allowed_zones=allowed))
    return rules


def _parse_target(raw: Any, known_zones: set[str] | None, ctx: str) -> TargetSelector:
    if not isinstance(raw, dict):
        raise PolicyError(f"{ctx}: expected a table (e.g. {{ category = 'server.nas' }})")
    allowed_keys = {"category", "zone", "zones", "ip", "ips", "critical"}
    unknown = set(raw) - allowed_keys
    if unknown:
        raise PolicyError(f"{ctx}: unknown key(s): {', '.join(sorted(unknown))}")

    category: str | None = None
    if "category" in raw:
        if not isinstance(raw["category"], str) or not raw["category"].strip():
            raise PolicyError(f"{ctx}.category: expected non-empty string")
        category = raw["category"].strip()

    zones_list: list[str] = []
    if "zone" in raw:
        zones_list.extend(_as_str_tuple(raw["zone"], f"{ctx}.zone"))
    if "zones" in raw:
        zones_list.extend(_as_str_tuple(raw["zones"], f"{ctx}.zones"))
    zones = tuple(dict.fromkeys(zones_list))
    _validate_zones(zones, known_zones, f"{ctx}.zones")

    ips_list: list[str] = []
    if "ip" in raw:
        ips_list.extend(_as_str_tuple(raw["ip"], f"{ctx}.ip"))
    if "ips" in raw:
        ips_list.extend(_as_str_tuple(raw["ips"], f"{ctx}.ips"))
    for ip in ips_list:
        try:
            ipaddress.IPv4Address(ip)
        except ValueError as exc:
            raise PolicyError(f"{ctx}.ips: invalid IPv4 address {ip!r}") from exc
    ips = tuple(dict.fromkeys(ips_list))

    critical: bool | None = None
    if "critical" in raw:
        if not isinstance(raw["critical"], bool):
            raise PolicyError(f"{ctx}.critical: expected boolean")
        critical = raw["critical"]

    if category is None and not zones and not ips and critical is None:
        raise PolicyError(f"{ctx}: target selector must specify category, zones, ips, or critical")

    return TargetSelector(category=category, zones=zones, ips=ips, critical=critical)


def _parse_rule(
    raw: Any,
    idx: int,
    default_expect: str,
    known_zones: set[str] | None,
) -> ReachabilityRule:
    ctx = f"rules[{idx}]"
    if not isinstance(raw, dict):
        raise PolicyError(f"{ctx}: expected a table")
    allowed = {"name", "from", "to", "ports", "icmp", "expect", "severity", "description"}
    unknown = set(raw) - allowed
    if unknown:
        raise PolicyError(f"{ctx}: unknown key(s): {', '.join(sorted(unknown))}")
    for req in ("name", "from", "to"):
        if req not in raw:
            raise PolicyError(f"{ctx}: missing required key {req!r}")
    name = raw["name"]
    if not isinstance(name, str) or not name.strip():
        raise PolicyError(f"{ctx}.name: expected non-empty string")
    src_zones = _as_str_tuple(raw["from"], f"{ctx}.from")
    _validate_zones(src_zones, known_zones, f"{ctx}.from")
    target = _parse_target(raw["to"], known_zones, f"{ctx}.to")

    ports: tuple[int, ...] = ()
    if "ports" in raw:
        raw_ports = raw["ports"]
        if not isinstance(raw_ports, list) or not all(
            isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in raw_ports
        ):
            raise PolicyError(f"{ctx}.ports: expected a list of valid TCP port numbers")
        ports = tuple(dict.fromkeys(raw_ports))

    icmp = raw.get("icmp", False)
    if not isinstance(icmp, bool):
        raise PolicyError(f"{ctx}.icmp: expected boolean")
    if not ports and not icmp:
        raise PolicyError(f"{ctx}: rule must specify at least one port or icmp = true")

    expect = str(raw.get("expect", default_expect)).strip().lower()
    if expect not in ("allow", "deny"):
        raise PolicyError(f"{ctx}.expect: expected 'allow' or 'deny'")

    try:
        severity = Severity.parse(raw.get("severity", "critical" if expect == "deny" else "high"))
    except ValueError as exc:
        raise PolicyError(f"{ctx}.severity: {exc}") from exc

    desc = raw.get("description")
    if desc is not None and not isinstance(desc, str):
        raise PolicyError(f"{ctx}.description: expected string")

    return ReachabilityRule(
        name=name.strip(),
        src_zones=src_zones,
        target=target,
        ports=ports,
        icmp=icmp,
        expect=expect,
        severity=severity,
        description=desc,
    )


def parse_policy(
    data: dict[str, Any], known_zones: set[str] | None = None
) -> SegmentationPolicy:
    allowed_top = {
        "default_expect",
        "max_hosts_per_zone",
        "probe_timeout",
        "probe_concurrency",
        "placement",
        "rules",
    }
    unknown = set(data) - allowed_top
    if unknown:
        raise PolicyError(f"policy: unknown top-level key(s): {', '.join(sorted(unknown))}")

    default_expect = str(data.get("default_expect", "deny")).strip().lower()
    if default_expect not in ("allow", "deny"):
        raise PolicyError("policy.default_expect: expected 'allow' or 'deny'")

    max_hosts = data.get("max_hosts_per_zone", 10)
    if isinstance(max_hosts, bool) or not isinstance(max_hosts, int) or max_hosts <= 0:
        raise PolicyError("policy.max_hosts_per_zone: expected positive integer")

    probe_timeout = data.get("probe_timeout", 1.5)
    if isinstance(probe_timeout, bool) or not isinstance(probe_timeout, (int, float)) or probe_timeout <= 0:
        raise PolicyError("policy.probe_timeout: expected positive number")

    probe_concurrency = data.get("probe_concurrency", 32)
    if (
        isinstance(probe_concurrency, bool)
        or not isinstance(probe_concurrency, int)
        or probe_concurrency <= 0
    ):
        raise PolicyError("policy.probe_concurrency: expected positive integer")

    placement = _parse_placement(data.get("placement", {}), known_zones)
    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, list):
        raise PolicyError("policy.rules: expected array of tables ([[rules]])")
    rules = [_parse_rule(r, i, default_expect, known_zones) for i, r in enumerate(raw_rules)]
    seen: set[str] = set()
    for r in rules:
        if r.name in seen:
            raise PolicyError(f"policy.rules: duplicate rule name {r.name!r}")
        seen.add(r.name)

    return SegmentationPolicy(
        placement=placement,
        rules=rules,
        default_expect=default_expect,
        max_hosts_per_zone=max_hosts,
        probe_timeout=float(probe_timeout),
        probe_concurrency=probe_concurrency,
    )


def load_policy(path: Path, known_zones: set[str] | None = None) -> SegmentationPolicy:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise PolicyError(f"policy file not found: {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"{path}: {exc}") from exc
    return parse_policy(data, known_zones=known_zones)


def allowed_zones_for(policy: SegmentationPolicy, category: str) -> set[str] | None:
    """Return allowed zone names for ``category``, or ``None`` if unrestricted."""
    exact = [r for r in policy.placement if "*" not in r.pattern and "?" not in r.pattern]
    wild = [r for r in policy.placement if "*" in r.pattern or "?" in r.pattern]
    for rule in (*exact, *wild):
        if category_matches(rule.pattern, category):
            if "*" in rule.allowed_zones:
                return None
            return set(rule.allowed_zones)
    return None
