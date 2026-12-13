"""mDNS / DNS-SD service browser (RFC 6762 / RFC 6763), standard library only.

Queries are sent from an ephemeral port ("legacy unicast", RFC 6762 section 6.7),
so responders answer directly to us: no need to bind UDP/5353, which is usually
owned by avahi-daemon or mDNSResponder on the sensor host.

Multicast does not cross VLANs, therefore one browse must run per zone
(inside that zone's network namespace when namespaces are used).
"""

from __future__ import annotations

import logging
import random
import select
import socket
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from aegis.discovery.dns import (
    TYPE_A,
    TYPE_PTR,
    TYPE_SRV,
    TYPE_TXT,
    DnsError,
    Message,
    Question,
    SrvData,
    build_query,
    normalize_name,
    parse_message,
)

log = logging.getLogger(__name__)

MDNS_ADDR = "224.0.0.251"
MDNS_PORT = 5353
SERVICES_META = "_services._dns-sd._udp.local"

#: Service types queried even if the device does not answer the meta-query.
DEFAULT_SERVICE_TYPES = [
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_googlecast._tcp.local",
    "_spotify-connect._tcp.local",
    "_sonos._tcp.local",
    "_hap._tcp.local",
    "_homekit._tcp.local",
    "_matter._tcp.local",
    "_hue._tcp.local",
    "_esphomelib._tcp.local",
    "_mqtt._tcp.local",
    "_rtsp._tcp.local",
    "_onvif._tcp.local",
    "_axis-video._tcp.local",
    "_ipp._tcp.local",
    "_ipps._tcp.local",
    "_printer._tcp.local",
    "_pdl-datastream._tcp.local",
    "_scanner._tcp.local",
    "_uscan._tcp.local",
    "_smb._tcp.local",
    "_afpovertcp._tcp.local",
    "_nfs._tcp.local",
    "_adisk._tcp.local",
    "_device-info._tcp.local",
    "_workstation._tcp.local",
    "_ssh._tcp.local",
    "_sftp-ssh._tcp.local",
    "_rfb._tcp.local",
    "_http._tcp.local",
    "_https._tcp.local",
    "_companion-link._tcp.local",
    "_apple-mobdev2._tcp.local",
    "_sleep-proxy._udp.local",
    "_amzn-wplay._tcp.local",
    "_plexmediasvr._tcp.local",
]

_QUESTIONS_PER_PACKET = 12


@dataclass(slots=True)
class MdnsService:
    instance: str
    service_type: str
    hostname: str | None
    port: int | None
    txt: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "instance": self.instance,
            "service_type": self.service_type,
            "hostname": self.hostname,
            "port": self.port,
            "txt": self.txt,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MdnsService:
        return cls(
            instance=data["instance"],
            service_type=data["service_type"],
            hostname=data.get("hostname"),
            port=data.get("port"),
            txt=dict(data.get("txt") or {}),
        )


@dataclass(slots=True)
class MdnsHost:
    ip: str
    hostnames: set[str] = field(default_factory=set)
    services: list[MdnsService] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "hostnames": sorted(self.hostnames),
            "services": [s.to_dict() for s in self.services],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MdnsHost:
        return cls(
            ip=data["ip"],
            hostnames=set(data.get("hostnames") or []),
            services=[MdnsService.from_dict(s) for s in data.get("services") or []],
        )


def short_type(service_type: str) -> str:
    """``_rtsp._tcp.local`` -> ``_rtsp._tcp``."""
    name = normalize_name(service_type)
    return name[: -len(".local")] if name.endswith(".local") else name


def strip_local(hostname: str) -> str:
    name = hostname.rstrip(".")
    return name[: -len(".local")] if name.lower().endswith(".local") else name


class RecordCache:
    """Accumulates mDNS records from many responses and assembles hosts."""

    def __init__(self) -> None:
        self.service_types: set[str] = set()
        self.instances: dict[str, set[str]] = defaultdict(set)  # type -> instance keys
        self.instance_names: dict[str, str] = {}  # key -> display name
        self.srv: dict[str, SrvData] = {}
        self.txt: dict[str, dict[str, str]] = {}
        self.addresses: dict[str, set[str]] = defaultdict(set)  # hostname key -> IPv4s
        self.hostname_display: dict[str, str] = {}
        self.instance_source: dict[str, str] = {}  # instance key -> responder IP

    def add_message(self, msg: Message, source_ip: str) -> None:
        for rec in msg.records:
            key = normalize_name(rec.name)
            if rec.rtype == TYPE_PTR and isinstance(rec.data, str):
                target_key = normalize_name(rec.data)
                if key == normalize_name(SERVICES_META):
                    self.service_types.add(target_key)
                else:
                    self.instances[key].add(target_key)
                    self.instance_names.setdefault(target_key, rec.data.rstrip("."))
                    self.instance_source.setdefault(target_key, source_ip)
            elif rec.rtype == TYPE_SRV and isinstance(rec.data, SrvData):
                self.srv[key] = rec.data
                self.instance_names.setdefault(key, rec.name.rstrip("."))
                self.instance_source.setdefault(key, source_ip)
            elif rec.rtype == TYPE_TXT and isinstance(rec.data, dict):
                self.txt[key] = rec.data
            elif rec.rtype == TYPE_A and isinstance(rec.data, str):
                self.addresses[key].add(rec.data)
                self.hostname_display.setdefault(key, rec.name.rstrip("."))

    # ---------------------------------------------------------------- follow-up helpers

    def unresolved_instances(self) -> set[str]:
        all_instances = {i for group in self.instances.values() for i in group}
        return {i for i in all_instances if i not in self.srv or i not in self.txt}

    def unresolved_hostnames(self) -> set[str]:
        targets = {normalize_name(s.target) for s in self.srv.values()}
        return {t for t in targets if t not in self.addresses}

    # ---------------------------------------------------------------- assembly

    def build_hosts(self) -> list[MdnsHost]:
        hosts: dict[str, MdnsHost] = {}

        def host(ip: str) -> MdnsHost:
            if ip not in hosts:
                hosts[ip] = MdnsHost(ip=ip)
            return hosts[ip]

        for stype, instance_keys in self.instances.items():
            for ikey in sorted(instance_keys):
                srv = self.srv.get(ikey)
                hostname = strip_local(srv.target) if srv else None
                ips: set[str] = set()
                if srv:
                    ips |= self.addresses.get(normalize_name(srv.target), set())
                if not ips and ikey in self.instance_source:
                    ips.add(self.instance_source[ikey])
                display = self.instance_names.get(ikey, ikey)
                suffix = "." + stype
                instance = display[: -len(suffix)] if display.lower().endswith(suffix) else display
                svc = MdnsService(
                    instance=instance,
                    service_type=short_type(stype),
                    hostname=hostname,
                    port=srv.port if srv else None,
                    txt=self.txt.get(ikey, {}),
                )
                for ip in ips:
                    h = host(ip)
                    h.services.append(svc)
                    if hostname:
                        h.hostnames.add(hostname)

        for hkey, ips in self.addresses.items():
            for ip in ips:
                host(ip).hostnames.add(strip_local(self.hostname_display.get(hkey, hkey)))
        return sorted(hosts.values(), key=lambda h: tuple(int(p) for p in h.ip.split(".")))


class MdnsBrowser:
    def __init__(
        self,
        timeout: float = 4.0,
        interface_ip: str | None = None,
        service_types: list[str] | None = None,
    ) -> None:
        self.timeout = timeout
        self.interface_ip = interface_ip
        self.service_types = service_types or DEFAULT_SERVICE_TYPES

    def _open_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        if self.interface_ip:
            sock.setsockopt(
                socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.interface_ip)
            )
            sock.bind((self.interface_ip, 0))
        else:
            sock.bind(("", 0))
        sock.setblocking(False)
        return sock

    def _send(self, sock: socket.socket, questions: list[Question], msg_id: int) -> None:
        for i in range(0, len(questions), _QUESTIONS_PER_PACKET):
            packet = build_query(questions[i:i + _QUESTIONS_PER_PACKET], msg_id)
            try:
                sock.sendto(packet, (MDNS_ADDR, MDNS_PORT))
            except OSError as exc:
                log.warning("mDNS send failed: %s", exc)

    @staticmethod
    def _collect(sock: socket.socket, cache: RecordCache, duration: float) -> None:
        deadline = time.monotonic() + duration
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            ready, _, _ = select.select([sock], [], [], remaining)
            if not ready:
                return
            try:
                data, (src_ip, _port) = sock.recvfrom(9000)
            except (BlockingIOError, ConnectionResetError):
                continue
            try:
                msg = parse_message(data)
            except DnsError as exc:
                log.debug("ignoring malformed mDNS packet from %s: %s", src_ip, exc)
                continue
            if msg.is_response:
                cache.add_message(msg, src_ip)

    def browse(self) -> list[MdnsHost]:
        cache = RecordCache()
        msg_id = random.randint(1, 0xFFFF)  # noqa: S311 - not security sensitive
        phase = self.timeout / 3
        with self._open_socket() as sock:
            # Phase 1: enumerate service types + query well-known types directly.
            initial = [Question(SERVICES_META, TYPE_PTR)]
            initial += [Question(t, TYPE_PTR) for t in self.service_types]
            self._send(sock, initial, msg_id)
            self._collect(sock, cache, phase)

            # Phase 2: browse types discovered via the meta-query.
            new_types = cache.service_types - {normalize_name(t) for t in self.service_types}
            followup = [Question(t, TYPE_PTR) for t in sorted(new_types)]
            followup += self._resolution_questions(cache)
            if followup:
                self._send(sock, followup, msg_id)
            self._collect(sock, cache, phase)

            # Phase 3: resolve remaining SRV/TXT/A records.
            remaining = self._resolution_questions(cache)
            if remaining:
                self._send(sock, remaining, msg_id)
            self._collect(sock, cache, phase)
        return cache.build_hosts()

    @staticmethod
    def _resolution_questions(cache: RecordCache) -> list[Question]:
        questions: list[Question] = []
        for ikey in sorted(cache.unresolved_instances()):
            name = cache.instance_names.get(ikey, ikey)
            questions.append(Question(name, TYPE_SRV))
            questions.append(Question(name, TYPE_TXT))
        for hkey in sorted(cache.unresolved_hostnames()):
            questions.append(Question(hkey, TYPE_A))
        return questions


def browse(timeout: float = 4.0, interface_ip: str | None = None) -> list[MdnsHost]:
    return MdnsBrowser(timeout=timeout, interface_ip=interface_ip).browse()
