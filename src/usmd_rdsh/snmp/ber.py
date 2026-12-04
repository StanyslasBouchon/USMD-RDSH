"""The BER subset SNMPv1/v2c messages use (RFC 1157, RFC 3416, X.690).

A value is a :class:`Value`: its tag and its Python value. Encoding and
decoding cover what a read-only agent meets: INTEGER, OCTET STRING, NULL,
OBJECT IDENTIFIER, SEQUENCE, the application types of SNMPv2-SMI, the three
exceptions of a v2c response, and the PDUs.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

INTEGER = 0x02
OCTET_STRING = 0x04
NULL = 0x05
OID = 0x06
SEQUENCE = 0x30
IP_ADDRESS = 0x40
COUNTER32 = 0x41
GAUGE32 = 0x42
TIMETICKS = 0x43
COUNTER64 = 0x46
NO_SUCH_OBJECT = 0x80
NO_SUCH_INSTANCE = 0x81
END_OF_MIB_VIEW = 0x82

GET = 0xA0
GET_NEXT = 0xA1
RESPONSE = 0xA2
SET = 0xA3
TRAP_V1 = 0xA4
GET_BULK = 0xA5
INFORM = 0xA6
TRAP_V2 = 0xA7
REPORT = 0xA8

_UNSIGNED = {COUNTER32: 0xFFFFFFFF, GAUGE32: 0xFFFFFFFF, TIMETICKS: 0xFFFFFFFF,
             COUNTER64: 0xFFFFFFFFFFFFFFFF}


class BerError(ValueError):
    """A message that is not the BER it claims to be."""


@dataclass(frozen=True, slots=True)
class Value:
    """A typed SNMP value."""

    tag: int
    value: Any = None

    @staticmethod
    def integer(value: int) -> Value:
        return Value(INTEGER, int(value))

    @staticmethod
    def string(value: str | bytes) -> Value:
        return Value(OCTET_STRING, value.encode() if isinstance(value, str) else bytes(value))

    @staticmethod
    def oid(value: tuple[int, ...]) -> Value:
        return Value(OID, tuple(value))

    @staticmethod
    def ip(value: str) -> Value:
        try:
            packed = ipaddress.IPv4Address(value or "0.0.0.0").packed
        except ValueError:
            packed = bytes(4)
        return Value(IP_ADDRESS, packed)

    @staticmethod
    def gauge(value: int) -> Value:
        return Value(GAUGE32, max(0, min(int(value), 0xFFFFFFFF)))

    @staticmethod
    def unsigned(value: int) -> Value:
        return Value.gauge(value)  # Unsigned32 and Gauge32 share tag 0x42

    @staticmethod
    def counter(value: int) -> Value:
        return Value(COUNTER32, int(value) & 0xFFFFFFFF)

    @staticmethod
    def ticks(value: int) -> Value:
        return Value(TIMETICKS, int(value) & 0xFFFFFFFF)

    @staticmethod
    def truth(value: bool) -> Value:
        return Value(INTEGER, 1 if value else 2)  # TruthValue: true(1), false(2)


NULL_VALUE = Value(NULL)


# -- encoding ---------------------------------------------------------------

def _length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    body = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, body: bytes) -> bytes:
    """One tag-length-value."""
    return bytes([tag]) + _length(len(body)) + body


def _signed(value: int) -> bytes:
    size = max(1, (value + (value < 0)).bit_length() // 8 + 1)
    return value.to_bytes(size, "big", signed=True)


def _unsigned(value: int) -> bytes:
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return b"\x00" + body if body[0] & 0x80 else body


def _oid(arcs: tuple[int, ...]) -> bytes:
    if len(arcs) < 2:
        raise BerError("an OID has at least two arcs")
    out = bytearray()
    for arc in (arcs[0] * 40 + arcs[1], *arcs[2:]):
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunk))
    return bytes(out)


def encode(value: Value) -> bytes:
    """A :class:`Value` as BER."""
    tag = value.tag
    if tag == INTEGER:
        return tlv(tag, _signed(value.value))
    if tag in _UNSIGNED:
        return tlv(tag, _unsigned(value.value))
    if tag in (OCTET_STRING, IP_ADDRESS):
        return tlv(tag, value.value)
    if tag == OID:
        return tlv(tag, _oid(value.value))
    if tag in (NULL, NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW):
        return tlv(tag, b"")
    raise BerError(f"cannot encode tag 0x{tag:02x}")


def sequence(*parts: bytes, tag: int = SEQUENCE) -> bytes:
    """A constructed value of already-encoded parts."""
    return tlv(tag, b"".join(parts))


# -- decoding ---------------------------------------------------------------

def read_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    """``(tag, body, next offset)`` of the TLV at *offset*."""
    if offset + 2 > len(data):
        raise BerError("truncated")
    tag, first = data[offset], data[offset + 1]
    offset += 2
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise BerError("bad length")
        size = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    else:
        size = first
    if offset + size > len(data):
        raise BerError("truncated")
    return tag, data[offset:offset + size], offset + size


def children(body: bytes) -> list[tuple[int, bytes]]:
    """The TLVs inside a constructed value."""
    out, offset = [], 0
    while offset < len(body):
        tag, inner, offset = read_tlv(body, offset)
        out.append((tag, inner))
    return out


def decode_int(body: bytes) -> int:
    if not body:
        raise BerError("empty INTEGER")
    return int.from_bytes(body, "big", signed=True)


def decode_oid(body: bytes) -> tuple[int, ...]:
    if not body:
        raise BerError("empty OID")
    arcs: list[int] = []
    value = 0
    for byte in body:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    if body[-1] & 0x80:
        raise BerError("unterminated OID arc")
    first = arcs[0]
    head = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    return tuple(head + arcs[1:])


def decode_value(tag: int, body: bytes) -> Value:
    """A primitive TLV as a :class:`Value` (what a request's varbinds carry)."""
    if tag == INTEGER:
        return Value(tag, decode_int(body))
    if tag in _UNSIGNED:
        return Value(tag, int.from_bytes(body, "big") if body else 0)
    if tag == OID:
        return Value(tag, decode_oid(body))
    return Value(tag, bytes(body))


def oid_text(arcs: tuple[int, ...]) -> str:
    return ".".join(str(a) for a in arcs)


def parse_oid(text: str) -> tuple[int, ...]:
    return tuple(int(a) for a in text.strip(".").split("."))
