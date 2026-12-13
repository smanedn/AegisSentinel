"""Minimal DNS message codec, sufficient for mDNS / DNS-SD (RFC 1035, 6762, 6763)."""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from typing import Any

TYPE_A = 1
TYPE_PTR = 12
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_SRV = 33
TYPE_NSEC = 47
TYPE_ANY = 255
CLASS_IN = 1

_CLASS_MASK = 0x7FFF  # top bit = mDNS cache-flush (responses) / unicast-response (questions)
_MAX_POINTER_JUMPS = 32

_HEADER = struct.Struct("!HHHHHH")


class DnsError(ValueError):
    pass


@dataclass(slots=True)
class Question:
    name: str
    qtype: int
    qclass: int = CLASS_IN
    unicast_response: bool = False


@dataclass(slots=True)
class SrvData:
    priority: int
    weight: int
    port: int
    target: str


@dataclass(slots=True)
class Record:
    name: str
    rtype: int
    rclass: int
    ttl: int
    data: Any  # str (PTR/A/AAAA), SrvData, dict[str, str] (TXT) or raw bytes
    cache_flush: bool = False


@dataclass(slots=True)
class Message:
    id: int
    flags: int
    questions: list[Question] = field(default_factory=list)
    answers: list[Record] = field(default_factory=list)
    authorities: list[Record] = field(default_factory=list)
    additionals: list[Record] = field(default_factory=list)

    @property
    def is_response(self) -> bool:
        return bool(self.flags & 0x8000)

    @property
    def records(self) -> list[Record]:
        return [*self.answers, *self.authorities, *self.additionals]


def normalize_name(name: str) -> str:
    """Lower-case and strip the trailing dot (DNS names are case-insensitive)."""
    return name.rstrip(".").lower()


# --------------------------------------------------------------------------- encoding


def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("utf-8")
        if len(raw) > 63:
            raise DnsError(f"label too long: {label!r}")
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def build_query(questions: list[Question], msg_id: int = 0) -> bytes:
    out = bytearray(_HEADER.pack(msg_id, 0, len(questions), 0, 0, 0))
    for q in questions:
        qclass = q.qclass | (0x8000 if q.unicast_response else 0)
        out += encode_name(q.name) + struct.pack("!HH", q.qtype, qclass)
    return bytes(out)


def _encode_rdata(record: Record) -> bytes:
    if record.rtype == TYPE_A:
        return ipaddress.IPv4Address(record.data).packed
    if record.rtype == TYPE_AAAA:
        return ipaddress.IPv6Address(record.data).packed
    if record.rtype == TYPE_PTR:
        return encode_name(record.data)
    if record.rtype == TYPE_SRV:
        srv: SrvData = record.data
        return struct.pack("!HHH", srv.priority, srv.weight, srv.port) + encode_name(srv.target)
    if record.rtype == TYPE_TXT:
        out = bytearray()
        for key, value in dict(record.data).items():
            item = (f"{key}={value}" if value != "" else key).encode("utf-8")[:255]
            out.append(len(item))
            out += item
        return bytes(out or b"\x00")
    if isinstance(record.data, bytes):
        return record.data
    raise DnsError(f"cannot encode record type {record.rtype}")


def build_response(answers: list[Record], additionals: list[Record] | None = None,
                   msg_id: int = 0) -> bytes:
    """Encode a response without name compression (used by tests and the lab)."""
    additionals = additionals or []
    out = bytearray(_HEADER.pack(msg_id, 0x8400, 0, len(answers), 0, len(additionals)))
    for rec in [*answers, *additionals]:
        rdata = _encode_rdata(rec)
        rclass = rec.rclass | (0x8000 if rec.cache_flush else 0)
        out += encode_name(rec.name)
        out += struct.pack("!HHIH", rec.rtype, rclass, rec.ttl, len(rdata)) + rdata
    return bytes(out)


# --------------------------------------------------------------------------- decoding


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumps = 0
    end_offset: int | None = None
    pos = offset
    while True:
        if pos >= len(data):
            raise DnsError("name runs past end of message")
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                raise DnsError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if end_offset is None:
                end_offset = pos + 2
            jumps += 1
            if jumps > _MAX_POINTER_JUMPS or pointer >= len(data):
                raise DnsError("invalid compression pointer")
            pos = pointer
            continue
        if length & 0xC0:
            raise DnsError("unsupported label type")
        pos += 1
        if pos + length > len(data):
            raise DnsError("label runs past end of message")
        labels.append(data[pos:pos + length].decode("utf-8", errors="replace"))
        pos += length
    return ".".join(labels), (end_offset if end_offset is not None else pos)


def _parse_txt(rdata: bytes) -> dict[str, str]:
    result: dict[str, str] = {}
    pos = 0
    while pos < len(rdata):
        length = rdata[pos]
        pos += 1
        item = rdata[pos:pos + length].decode("utf-8", errors="replace")
        pos += length
        if not item:
            continue
        key, sep, value = item.partition("=")
        key = key.strip().lower()
        if key and key not in result:  # RFC 6763 6.4: first occurrence wins
            result[key] = value if sep else ""
    return result


def _read_record(data: bytes, offset: int) -> tuple[Record, int]:
    name, pos = _read_name(data, offset)
    if pos + 10 > len(data):
        raise DnsError("truncated resource record")
    rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", data, pos)
    pos += 10
    if pos + rdlength > len(data):
        raise DnsError("truncated rdata")
    rdata = data[pos:pos + rdlength]
    parsed: Any
    if rtype == TYPE_A and rdlength == 4:
        parsed = str(ipaddress.IPv4Address(rdata))
    elif rtype == TYPE_AAAA and rdlength == 16:
        parsed = str(ipaddress.IPv6Address(rdata))
    elif rtype == TYPE_PTR:
        parsed, _ = _read_name(data, pos)
    elif rtype == TYPE_SRV and rdlength >= 7:
        priority, weight, port = struct.unpack_from("!HHH", data, pos)
        target, _ = _read_name(data, pos + 6)
        parsed = SrvData(priority, weight, port, target)
    elif rtype == TYPE_TXT:
        parsed = _parse_txt(rdata)
    else:
        parsed = rdata
    record = Record(
        name=name,
        rtype=rtype,
        rclass=rclass & _CLASS_MASK,
        ttl=ttl,
        data=parsed,
        cache_flush=bool(rclass & 0x8000),
    )
    return record, pos + rdlength


def parse_message(data: bytes) -> Message:
    if len(data) < _HEADER.size:
        raise DnsError("message shorter than DNS header")
    msg_id, flags, qd, an, ns, ar = _HEADER.unpack_from(data, 0)
    msg = Message(id=msg_id, flags=flags)
    pos = _HEADER.size
    for _ in range(qd):
        name, pos = _read_name(data, pos)
        if pos + 4 > len(data):
            raise DnsError("truncated question")
        qtype, qclass = struct.unpack_from("!HH", data, pos)
        pos += 4
        msg.questions.append(
            Question(name, qtype, qclass & _CLASS_MASK, bool(qclass & 0x8000))
        )
    for count, bucket in ((an, msg.answers), (ns, msg.authorities), (ar, msg.additionals)):
        for _ in range(count):
            record, pos = _read_record(data, pos)
            bucket.append(record)
    return msg
