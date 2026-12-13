"""Rule-based scoring classifier with explainable evidence."""

from __future__ import annotations

import re
import tomllib
from collections import defaultdict
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from aegis.discovery.mdns import short_type
from aegis.domain import (
    CATEGORIES,
    UNKNOWN_CATEGORY,
    Classification,
    Device,
    Evidence,
    ServiceRecord,
)


class RuleError(ValueError):
    """Raised when a classification rules file is invalid."""


@dataclass(slots=True)
class Rule:
    """A single classification rule whose conditions are ANDed together."""

    name: str
    category: str
    points: int
    vendor_regex: re.Pattern[str] | None = None
    hostname_regex: re.Pattern[str] | None = None
    mdns_types: tuple[str, ...] = ()
    mdns_txt_regex: tuple[tuple[str, re.Pattern[str]], ...] = ()
    ssdp_regex: re.Pattern[str] | None = None
    dhcp_vendor_regex: re.Pattern[str] | None = None
    dhcp_prl_prefix: str | None = None
    ports_any: tuple[int, ...] = ()
    ports_all: tuple[int, ...] = ()
    virtual_nic: bool | None = None
    mac_randomized: bool | None = None
    is_gateway: bool | None = None

    def __post_init__(self) -> None:
        if self.category not in CATEGORIES or self.category == UNKNOWN_CATEGORY:
            raise RuleError(f"rule {self.name!r}: invalid category {self.category!r}")
        if self.points <= 0:
            raise RuleError(f"rule {self.name!r}: points must be positive")
        has_condition = any([
            self.vendor_regex is not None,
            self.hostname_regex is not None,
            bool(self.mdns_types),
            bool(self.mdns_txt_regex),
            self.ssdp_regex is not None,
            self.dhcp_vendor_regex is not None,
            self.dhcp_prl_prefix is not None,
            bool(self.ports_any),
            bool(self.ports_all),
            self.virtual_nic is not None,
            self.mac_randomized is not None,
            self.is_gateway is not None,
        ])
        if not has_condition:
            raise RuleError(f"rule {self.name!r}: must define at least one condition")


def _compile_regex(pattern: Any, ctx: str) -> re.Pattern[str]:
    if not isinstance(pattern, str) or not pattern:
        raise RuleError(f"{ctx}: expected non-empty regex string")
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise RuleError(f"{ctx}: invalid regex {pattern!r}: {exc}") from exc


def _parse_int_tuple(raw: Any, ctx: str) -> tuple[int, ...]:
    if not isinstance(raw, list) or not all(
        isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 65535 for x in raw
    ):
        raise RuleError(f"{ctx}: expected a list of valid TCP port numbers")
    return tuple(raw)


def _parse_rule(raw: dict[str, Any], idx: int) -> Rule:
    ctx = f"rules[{idx}]"
    allowed = {
        "name", "category", "points", "vendor_regex", "hostname_regex",
        "mdns_types", "mdns_txt_regex", "ssdp_regex", "dhcp_vendor_regex", "dhcp_prl_prefix",
        "ports_any", "ports_all", "virtual_nic", "mac_randomized", "is_gateway",
    }
    unknown = set(raw) - allowed
    if unknown:
        raise RuleError(f"{ctx}: unknown key(s): {', '.join(sorted(unknown))}")
    for req in ("name", "category", "points"):
        if req not in raw:
            raise RuleError(f"{ctx}: missing required key {req!r}")
    name = raw["name"]
    category = raw["category"]
    points = raw["points"]
    if not isinstance(name, str) or not name.strip():
        raise RuleError(f"{ctx}.name: expected non-empty string")
    if not isinstance(category, str):
        raise RuleError(f"{ctx}.category: expected string")
    if isinstance(points, bool) or not isinstance(points, int):
        raise RuleError(f"{ctx}.points: expected integer")

    vendor_re = _compile_regex(raw["vendor_regex"], f"{ctx}.vendor_regex") if "vendor_regex" in raw else None
    hostname_re = (
        _compile_regex(raw["hostname_regex"], f"{ctx}.hostname_regex")
        if "hostname_regex" in raw
        else None
    )
    ssdp_re = (
        _compile_regex(raw["ssdp_regex"], f"{ctx}.ssdp_regex")
        if "ssdp_regex" in raw
        else None
    )
    dhcp_vendor_re = (
        _compile_regex(raw["dhcp_vendor_regex"], f"{ctx}.dhcp_vendor_regex")
        if "dhcp_vendor_regex" in raw
        else None
    )
    dhcp_prl_prefix: str | None = None
    if "dhcp_prl_prefix" in raw:
        val = raw["dhcp_prl_prefix"]
        if not isinstance(val, str) or not val.strip():
            raise RuleError(f"{ctx}.dhcp_prl_prefix: expected non-empty string")
        dhcp_prl_prefix = val.strip()

    mdns_types: tuple[str, ...] = ()
    if "mdns_types" in raw:
        mt = raw["mdns_types"]
        if not isinstance(mt, list) or not all(isinstance(x, str) and x.strip() for x in mt):
            raise RuleError(f"{ctx}.mdns_types: expected a list of service type strings")
        mdns_types = tuple(short_type(x) for x in mt)

    mdns_txt: tuple[tuple[str, re.Pattern[str]], ...] = ()
    if "mdns_txt_regex" in raw:
        txt_raw = raw["mdns_txt_regex"]
        if not isinstance(txt_raw, dict) or not txt_raw:
            raise RuleError(f"{ctx}.mdns_txt_regex: expected a table of key = regex")
        pairs: list[tuple[str, re.Pattern[str]]] = []
        for k, v in txt_raw.items():
            pairs.append((str(k).strip().lower(), _compile_regex(v, f"{ctx}.mdns_txt_regex.{k}")))
        mdns_txt = tuple(pairs)

    ports_any = _parse_int_tuple(raw["ports_any"], f"{ctx}.ports_any") if "ports_any" in raw else ()
    ports_all = _parse_int_tuple(raw["ports_all"], f"{ctx}.ports_all") if "ports_all" in raw else ()

    for bool_key in ("virtual_nic", "mac_randomized", "is_gateway"):
        if bool_key in raw and not isinstance(raw[bool_key], bool):
            raise RuleError(f"{ctx}.{bool_key}: expected boolean")

    return Rule(
        name=name.strip(),
        category=category,
        points=points,
        vendor_regex=vendor_re,
        hostname_regex=hostname_re,
        mdns_types=mdns_types,
        mdns_txt_regex=mdns_txt,
        ssdp_regex=ssdp_re,
        dhcp_vendor_regex=dhcp_vendor_re,
        dhcp_prl_prefix=dhcp_prl_prefix,
        ports_any=ports_any,
        ports_all=ports_all,
        virtual_nic=raw.get("virtual_nic"),
        mac_randomized=raw.get("mac_randomized"),
        is_gateway=raw.get("is_gateway"),
    )


class Classifier:
    """Evaluates classification rules against a device and its discovered services."""

    def __init__(
        self,
        rules: list[Rule],
        full_confidence_score: int = 100,
        min_score: int = 20,
    ) -> None:
        if full_confidence_score <= 0:
            raise RuleError("full_confidence_score must be positive")
        if min_score <= 0:
            raise RuleError("min_score must be positive")
        self.rules = list(rules)
        self.full_confidence_score = full_confidence_score
        self.min_score = min_score

    @classmethod
    def from_toml_text(cls, text: str) -> Classifier:
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise RuleError(f"invalid TOML in rules file: {exc}") from exc
        allowed_top = {"full_confidence_score", "min_score", "rules"}
        unknown = set(data) - allowed_top
        if unknown:
            raise RuleError(f"rules config: unknown top-level key(s): {', '.join(sorted(unknown))}")
        full_score = data.get("full_confidence_score", 100)
        min_score = data.get("min_score", 20)
        if isinstance(full_score, bool) or not isinstance(full_score, int):
            raise RuleError("full_confidence_score must be an integer")
        if isinstance(min_score, bool) or not isinstance(min_score, int):
            raise RuleError("min_score must be an integer")
        raw_rules = data.get("rules", [])
        if not isinstance(raw_rules, list):
            raise RuleError("rules must be an array of tables ([[rules]])")
        rules = [_parse_rule(r, i) for i, r in enumerate(raw_rules)]
        seen_names: set[str] = set()
        for r in rules:
            if r.name in seen_names:
                raise RuleError(f"duplicate rule name: {r.name!r}")
            seen_names.add(r.name)
        return cls(rules, full_confidence_score=full_score, min_score=min_score)

    @classmethod
    def load(cls, path: Path | None = None) -> Classifier:
        if path is not None:
            try:
                text = path.read_text(encoding="utf-8")
            except OSError as exc:
                raise RuleError(f"cannot read rules file {path}: {exc}") from exc
            return cls.from_toml_text(text)
        default = resources.files("aegis.data").joinpath("default_rules.toml")
        return cls.from_toml_text(default.read_text(encoding="utf-8"))

    def classify(
        self,
        device: Device,
        services: list[ServiceRecord],
        *,
        is_gateway: bool = False,
    ) -> Classification:
        open_ports = {s.port for s in services if s.kind == "tcp" and s.port is not None}
        mdns_svcs = [s for s in services if s.kind == "mdns"]
        mdns_types = {short_type(s.name) for s in mdns_svcs}
        ssdp_candidates: list[str] = []
        dhcp_vendors: list[str] = []
        dhcp_prls: list[str] = []
        for s in services:
            if s.kind == "ssdp":
                for val in (s.name, s.txt.get("st", ""), s.txt.get("server", ""), s.txt.get("usn", "")):
                    if val:
                        ssdp_candidates.append(val)
            elif s.kind == "dhcp":
                if s.txt.get("vendor_class"):
                    dhcp_vendors.append(s.txt["vendor_class"])
                if s.txt.get("prl"):
                    dhcp_prls.append(s.txt["prl"])
        candidate_names: list[str] = []
        if device.hostname:
            candidate_names.append(device.hostname)
        for svc in mdns_svcs:
            if svc.hostname:
                candidate_names.append(svc.hostname)
            if svc.instance:
                candidate_names.append(svc.instance)

        evidence: list[Evidence] = []
        scores: dict[str, int] = defaultdict(int)
        max_rule_pts: dict[str, int] = defaultdict(int)

        for rule in self.rules:
            matched = _match_rule(
                rule,
                device,
                open_ports,
                mdns_types,
                mdns_svcs,
                ssdp_candidates,
                dhcp_vendors,
                dhcp_prls,
                candidate_names,
                is_gateway,
            )
            if matched is None:
                continue
            kind, value = matched
            evidence.append(
                Evidence(
                    rule=rule.name,
                    kind=kind,
                    value=value,
                    category=rule.category,
                    points=rule.points,
                )
            )
            scores[rule.category] += rule.points
            if rule.points > max_rule_pts[rule.category]:
                max_rule_pts[rule.category] = rule.points

        score_dict = dict(scores)
        eligible = [(cat, sc) for cat, sc in score_dict.items() if sc >= self.min_score]
        if not eligible:
            return Classification(
                category=UNKNOWN_CATEGORY,
                confidence=0.0,
                evidence=evidence,
                scores=score_dict,
            )

        eligible.sort(key=lambda item: (-item[1], -max_rule_pts[item[0]], item[0]))
        top_cat, top_score = eligible[0]
        base = min(1.0, top_score / self.full_confidence_score)
        runner_up_score = max(
            (sc for cat, sc in score_dict.items() if cat != top_cat),
            default=0,
        )
        if runner_up_score > 0:
            confidence = base * (top_score / (top_score + 0.5 * runner_up_score))
        else:
            confidence = base
        return Classification(
            category=top_cat,
            confidence=round(confidence, 3),
            evidence=evidence,
            scores=score_dict,
        )


def _match_rule(
    rule: Rule,
    device: Device,
    open_ports: set[int],
    mdns_types: set[str],
    mdns_svcs: list[ServiceRecord],
    ssdp_candidates: list[str],
    dhcp_vendors: list[str],
    dhcp_prls: list[str],
    candidate_names: list[str],
    is_gateway: bool,
) -> tuple[str, str] | None:
    parts: list[tuple[str, str]] = []

    if rule.vendor_regex is not None:
        if not device.vendor or not rule.vendor_regex.search(device.vendor):
            return None
        parts.append(("vendor", device.vendor))

    if rule.hostname_regex is not None:
        hit = next((n for n in candidate_names if rule.hostname_regex.search(n)), None)
        if hit is None:
            return None
        parts.append(("hostname", hit))

    if rule.mdns_types:
        hits = sorted(t for t in rule.mdns_types if t in mdns_types)
        if not hits:
            return None
        parts.append(("mdns", ",".join(hits)))

    if rule.mdns_txt_regex:
        txt_hits: list[str] = []
        for key, pattern in rule.mdns_txt_regex:
            matched_val: str | None = None
            for svc in mdns_svcs:
                val = svc.txt.get(key)
                if val is not None and pattern.search(val):
                    matched_val = f"{key}={val}"
                    break
            if matched_val is None:
                return None
            txt_hits.append(matched_val)
        parts.append(("mdns_txt", ";".join(txt_hits)))

    if rule.ssdp_regex is not None:
        hit_ssdp = next((c for c in ssdp_candidates if rule.ssdp_regex.search(c)), None)
        if hit_ssdp is None:
            return None
        parts.append(("ssdp", hit_ssdp))

    if rule.dhcp_vendor_regex is not None:
        hit_dv = next((v for v in dhcp_vendors if rule.dhcp_vendor_regex.search(v)), None)
        if hit_dv is None:
            return None
        parts.append(("dhcp_vendor", hit_dv))

    if rule.dhcp_prl_prefix is not None:
        hit_prl = next(
            (p for p in dhcp_prls if p.startswith(rule.dhcp_prl_prefix)),
            None,
        )
        if hit_prl is None:
            return None
        parts.append(("dhcp_prl", hit_prl))

    if rule.ports_any:
        hits_p = sorted(p for p in rule.ports_any if p in open_ports)
        if not hits_p:
            return None
        parts.append(("port", ",".join(str(p) for p in hits_p)))

    if rule.ports_all:
        if not all(p in open_ports for p in rule.ports_all):
            return None
        parts.append(("ports", ",".join(str(p) for p in rule.ports_all)))

    if rule.virtual_nic is not None:
        if bool(device.virtual_nic) != rule.virtual_nic:
            return None
        parts.append(("virtual_nic", device.virtual_nic or "false"))

    if rule.mac_randomized is not None:
        if device.mac_randomized != rule.mac_randomized:
            return None
        parts.append(("mac_randomized", str(device.mac_randomized).lower()))

    if rule.is_gateway is not None:
        if is_gateway != rule.is_gateway:
            return None
        parts.append(("gateway", str(is_gateway).lower()))

    if len(parts) == 1:
        return parts[0]
    kind = "+".join(k for k, _ in parts)
    value = " & ".join(f"{k}={v}" for k, v in parts)
    return kind, value
