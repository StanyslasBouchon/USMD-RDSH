"""The node's SNMP agent: SNMPv1 and SNMPv2c, read-only, and v2c traps.

Turned on and off by ``config system snmp`` / ``set status``, like the web
interface: a commit stops the agent and starts it again with the new
settings. It answers GET, GETNEXT and GETBULK from a snapshot of the node
(:mod:`usmd_rdsh.snmp.mib`) taken at most once a second, so a walk sees one
consistent node; SET is refused (notWritable in v2c, noSuchName in v1).

A request is dropped, unanswered, when it comes from an address outside
``allowed-managers`` or carries another community (RFC 3416 has no error for
either). Traps go to ``trap-receivers``: coldStart when the agent starts,
then the notifications of USMD-MIB as the node changes.
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from usmd_rdsh.snmp import ber, mib
from usmd_rdsh.snmp.ber import Value

if TYPE_CHECKING:  # pragma: no cover
    from usmd_rdsh.cli.views.system import SnmpConfig

log = logging.getLogger("usmd_rdsh.snmp")

V1, V2C = 0, 1
NO_ERROR, TOO_BIG, NO_SUCH_NAME, GEN_ERR, NOT_WRITABLE = 0, 1, 2, 5, 17
#: A GETBULK answer is cut to fit; a GET too large for it is tooBig.
MAX_RESPONSE = 8192
MAX_REPETITIONS = 256
SNAPSHOT_TTL = 1.0
WATCH_INTERVAL = 5.0
TRAP_PORT = 162


def parse_managers(items: list[str]) -> list[ipaddress.IPv4Network]:
    """``allowed-managers``: IPv4 addresses or prefixes."""
    out = []
    for item in items:
        try:
            out.append(ipaddress.IPv4Network(item.strip(), strict=False))
        except ValueError as exc:
            raise ValueError(f"allowed-managers '{item}': not an IPv4 address or prefix") from exc
    return out


def parse_receivers(items: list[str]) -> list[tuple[str, int]]:
    """``trap-receivers``: ``address`` or ``address:port`` (162 by default)."""
    out = []
    for item in items:
        host, _, port = item.strip().partition(":")
        try:
            ipaddress.IPv4Address(host)
            number = int(port) if port else TRAP_PORT
            if not 1 <= number <= 65535:
                raise ValueError
        except ValueError as exc:
            raise ValueError(f"trap-receivers '{item}': expected IPv4 or IPv4:port") from exc
        out.append((host, number))
    return out


@dataclass
class AgentStats:
    """What ``show snmp`` counts, since the agent last started."""

    in_packets: int = 0
    out_responses: int = 0
    bad_community: int = 0
    bad_version: int = 0
    malformed: int = 0
    denied: int = 0
    gets: int = 0
    get_nexts: int = 0
    get_bulks: int = 0
    sets: int = 0
    traps_sent: int = 0
    last_manager: str = ""
    last_trap: str = ""


@dataclass
class _Request:
    version: int
    community: bytes
    tag: int
    request_id: int
    field1: int  # error-status, or non-repeaters
    field2: int  # error-index, or max-repetitions
    varbinds: list[tuple[tuple[int, ...], Value]] = field(default_factory=list)


class _Protocol(asyncio.DatagramProtocol):
    def __init__(self, agent: SnmpAgent) -> None:
        self.agent = agent
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:  # type: ignore[override]
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        reply = self.agent.handle(data, addr[0])
        if reply is not None and self.transport is not None:
            self.transport.sendto(reply, addr)


class SnmpAgent:  # pylint: disable=too-many-instance-attributes
    """One agent per node; :meth:`reconfigure` applies ``system snmp``."""

    def __init__(self, snapshot: Callable[..., mib.Snapshot] = mib.snapshot) -> None:
        self._snapshot_fn = snapshot
        self._lock = asyncio.Lock()
        self._transport: asyncio.DatagramTransport | None = None
        self._watch_task: asyncio.Task | None = None
        self._address: tuple[str, int] | None = None
        self._snap: mib.Snapshot | None = None
        self._snap_at = 0.0
        self._request_id = 0
        self._watched: dict[str, Any] | None = None
        self.started = time.time()
        self.stats = AgentStats()
        self.enabled = False
        self.error = ""
        self.community = b""
        self.trap_community = b""
        self.managers: list[ipaddress.IPv4Network] = []
        self.receivers: list[tuple[str, int]] = []
        self.contact = ""
        self.location = ""

    # -- lifecycle ---------------------------------------------------------

    @property
    def listening(self) -> bool:
        return self._transport is not None

    @property
    def address(self) -> str | None:
        return f"{self._address[0]}:{self._address[1]}" if self._address else None

    async def reconfigure(self, config: SnmpConfig) -> None:
        """Apply a committed ``system snmp``: stop, then start if enabled."""
        async with self._lock:
            await self._stop()
            self.enabled = config.status
            self.community = config.community.encode()
            self.trap_community = (config.trap_community or config.community).encode()
            self.managers = parse_managers(config.allowed_managers)
            self.receivers = parse_receivers(config.trap_receivers)
            self.contact, self.location = config.contact, config.location
            self.error = ""
            if not config.status:
                log.info("[SNMP] Agent disabled")
                return
            loop = asyncio.get_running_loop()
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: _Protocol(self), local_addr=(config.listen_address, config.port))
            except OSError as exc:
                self.error = f"cannot bind UDP {config.listen_address}:{config.port}: {exc}"
                log.error("[SNMP] %s", self.error)
                return
            self._transport = transport  # type: ignore[assignment]
            self._address = transport.get_extra_info("sockname")[:2]
            self.started = time.time()
            self.stats = AgentStats()
            self._snap = None
            log.warning("[SNMP] Agent listening on UDP %s (SNMPv1/v2c, read-only)", self.address)
            if self.receivers:
                self.send_trap(mib.COLD_START, [])
                self._watched = None
                self._watch_task = asyncio.create_task(self._watch(), name="snmp-watch")

    async def _stop(self) -> None:
        task, self._watch_task = self._watch_task, None
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        transport, self._transport = self._transport, None
        self._address = None
        if transport is not None:
            transport.close()

    async def stop(self) -> None:
        """Stop answering, at shutdown."""
        async with self._lock:
            self.enabled = False
            await self._stop()

    # -- requests ----------------------------------------------------------

    def snapshot(self) -> mib.Snapshot:
        now = time.monotonic()
        if self._snap is None or now - self._snap_at > SNAPSHOT_TTL:
            self._snap = self._snapshot_fn(contact=self.contact, location=self.location,
                                           agent_started=self.started)
            self._snap_at = now
        return self._snap

    def allowed(self, source: str) -> bool:
        if not self.managers:
            return True
        try:
            address = ipaddress.IPv4Address(source)
        except ValueError:
            return False
        return any(address in network for network in self.managers)

    @staticmethod
    def parse(data: bytes) -> _Request:
        tag, body, _ = ber.read_tlv(data)
        if tag != ber.SEQUENCE:
            raise ber.BerError("not a SEQUENCE")
        parts = ber.children(body)
        if len(parts) != 3 or parts[0][0] != ber.INTEGER or parts[1][0] != ber.OCTET_STRING:
            raise ber.BerError("not an SNMP message")
        pdu_tag, pdu = parts[2]
        fields = ber.children(pdu)
        if len(fields) != 4 or any(t != ber.INTEGER for t, _ in fields[:3]) \
                or fields[3][0] != ber.SEQUENCE:
            raise ber.BerError("bad PDU")
        varbinds = []
        for vb_tag, vb in ber.children(fields[3][1]):
            inner = ber.children(vb)
            if vb_tag != ber.SEQUENCE or len(inner) != 2 or inner[0][0] != ber.OID:
                raise ber.BerError("bad varbind")
            varbinds.append((ber.decode_oid(inner[0][1]), ber.decode_value(*inner[1])))
        return _Request(ber.decode_int(parts[0][1]), parts[1][1], pdu_tag,
                        ber.decode_int(fields[0][1]), ber.decode_int(fields[1][1]),
                        ber.decode_int(fields[2][1]), varbinds)

    def handle(self, data: bytes, source: str) -> bytes | None:
        """The response to one datagram, or None to drop it."""
        self.stats.in_packets += 1
        if not self.allowed(source):
            self.stats.denied += 1
            return None
        try:
            request = self.parse(data)
        except (ber.BerError, IndexError, ValueError):
            self.stats.malformed += 1
            return None
        if request.version not in (V1, V2C):
            self.stats.bad_version += 1  # SNMPv3 and others: not served
            return None
        if not self.community or not hmac.compare_digest(request.community, self.community):
            self.stats.bad_community += 1
            return None
        self.stats.last_manager = source
        try:
            answer = self._answer(request)
        except Exception as exc:  # pylint: disable=broad-except
            log.error("[SNMP] Request from %s failed: %s", source, exc)
            answer = (GEN_ERR, 1, request.varbinds)
        if answer is None:
            return None
        self.stats.out_responses += 1
        return self._response(request, *answer)

    def _answer(self, request: _Request):
        v1 = request.version == V1
        if request.tag == ber.GET:
            self.stats.gets += 1
            return self._get(request.varbinds, v1)
        if request.tag == ber.GET_NEXT:
            self.stats.get_nexts += 1
            return self._get_next(request.varbinds, v1)
        if request.tag == ber.GET_BULK and not v1:
            self.stats.get_bulks += 1
            return self._get_bulk(request)
        if request.tag == ber.SET:
            self.stats.sets += 1  # every object is read-only
            return (NO_SUCH_NAME if v1 else NOT_WRITABLE, 1, request.varbinds)
        return None  # responses, traps, reports: not for an agent

    def _get(self, varbinds, v1: bool):
        snap = self.snapshot()
        out = []
        for i, (oid, _) in enumerate(varbinds, start=1):
            value = snap.get(oid)
            if value is None:
                if v1:
                    return (NO_SUCH_NAME, i, varbinds)
                value = Value(ber.NO_SUCH_INSTANCE if snap.has_object(oid) else ber.NO_SUCH_OBJECT)
            out.append((oid, value))
        return (NO_ERROR, 0, out)

    def _get_next(self, varbinds, v1: bool):
        snap = self.snapshot()
        out = []
        for i, (oid, _) in enumerate(varbinds, start=1):
            found = snap.next(oid)
            if found is None:
                if v1:
                    return (NO_SUCH_NAME, i, varbinds)
                found = (oid, Value(ber.END_OF_MIB_VIEW))
            out.append(found)
        return (NO_ERROR, 0, out)

    def _get_bulk(self, request: _Request):
        snap = self.snapshot()
        varbinds = request.varbinds
        non_repeaters = max(0, min(request.field1, len(varbinds)))
        repetitions = max(0, min(request.field2, MAX_REPETITIONS))
        out = []
        for oid, _ in varbinds[:non_repeaters]:
            out.append(snap.next(oid) or (oid, Value(ber.END_OF_MIB_VIEW)))
        cursors = [oid for oid, _ in varbinds[non_repeaters:]]
        size = 0
        for _ in range(repetitions if cursors else 0):
            row, ended = [], True
            for j, oid in enumerate(cursors):
                found = snap.next(oid)
                if found is None:
                    row.append((oid, Value(ber.END_OF_MIB_VIEW)))
                else:
                    ended = False
                    row.append(found)
                    cursors[j] = found[0]
            row_size = sum(len(_varbind(o, v)) for o, v in row)
            if out and size + row_size > MAX_RESPONSE - 100:
                break  # RFC 3416 4.2.3: fewer repetitions rather than tooBig
            out.extend(row)
            size += row_size
            if ended:
                break
        return (NO_ERROR, 0, out)

    @staticmethod
    def _response(request: _Request, status: int, index: int, varbinds) -> bytes:
        def build(status: int, index: int, varbinds) -> bytes:
            pdu = ber.sequence(
                ber.encode(Value.integer(request.request_id)),
                ber.encode(Value.integer(status)),
                ber.encode(Value.integer(index)),
                ber.sequence(*(_varbind(o, v) for o, v in varbinds)),
                tag=ber.RESPONSE)
            return ber.sequence(ber.encode(Value.integer(request.version)),
                                ber.encode(Value.string(request.community)), pdu)

        message = build(status, index, varbinds)
        if len(message) > MAX_RESPONSE + 4096:
            message = build(TOO_BIG, 0, request.varbinds)
        return message

    # -- notifications -----------------------------------------------------

    def send_trap(self, trap_oid: tuple[int, ...],
                  objects: list[tuple[tuple[int, ...], Value]]) -> int:
        """An SNMPv2-Trap to every receiver; returns how many were sent."""
        if self._transport is None or not self.receivers:
            return 0
        self._request_id = (self._request_id + 1) & 0x7FFFFFFF
        uptime = Value.ticks(int((time.time() - self.started) * 100))
        varbinds = [(mib.SYS_UPTIME_0, uptime), (mib.SNMP_TRAP_OID_0, Value.oid(trap_oid))]
        pdu = ber.sequence(
            ber.encode(Value.integer(self._request_id)),
            ber.encode(Value.integer(0)), ber.encode(Value.integer(0)),
            ber.sequence(*(_varbind(o, v) for o, v in varbinds + objects)),
            tag=ber.TRAP_V2)
        message = ber.sequence(ber.encode(Value.integer(V2C)),
                               ber.encode(Value.string(self.trap_community)), pdu)
        sent = 0
        for receiver in self.receivers:
            try:
                self._transport.sendto(message, receiver)
                sent += 1
            except OSError as exc:
                log.warning("[SNMP] Trap to %s:%d not sent: %s", *receiver, exc)
        self.stats.traps_sent += sent
        self.stats.last_trap = ber.oid_text(trap_oid)
        return sent

    def watched(self) -> dict[str, Any]:
        """What the notifications follow, read from a fresh snapshot."""
        self._snap = None
        snap = self.snapshot()
        owners = {oid[-1]: v for oid, v in zip(snap.oids, snap.values)
                  if oid[:-1] == mib.SERVICE_ENTRY + (7,)}
        return {
            "state": snap.get(mib.NODE_STATE_0),
            "master": snap.get(mib.MASTER_ID_0),
            "load": snap.get(mib.LOAD_STATUS_0),
            "owners": owners,
            "snap": snap,
        }

    def check(self) -> list[tuple[int, ...]]:
        """Send the notifications of what changed since the last check."""
        now = self.watched()
        before, self._watched = self._watched, now
        if before is None:
            return []
        snap: mib.Snapshot = now["snap"]
        sent = []

        def pick(*oids: tuple[int, ...]) -> list[tuple[tuple[int, ...], Value]]:
            return [(o, snap.get(o)) for o in oids if snap.get(o) is not None]

        if now["state"] is not None and now["state"] != before["state"]:
            self.send_trap(mib.NODE_STATE_CHANGE, pick(mib.NODE_ID_0, mib.NODE_STATE_0))
            sent.append(mib.NODE_STATE_CHANGE)
        if now["master"] is not None and now["master"] != before["master"]:
            self.send_trap(mib.MASTER_CHANGE, pick(mib.MASTER_ID_0, mib.RAFT_TERM_0))
            sent.append(mib.MASTER_CHANGE)
        if now["load"] is not None and now["load"] != before["load"]:
            self.send_trap(mib.LOAD_STATUS_CHANGE,
                           pick(mib.NODE_ID_0, mib.LOAD_REFERENCE_0, mib.LOAD_STATUS_0))
            sent.append(mib.LOAD_STATUS_CHANGE)
        for sid in sorted(set(now["owners"]) | set(before["owners"])):
            if sid in now["owners"] and now["owners"][sid] != before["owners"].get(sid):
                self.send_trap(mib.VIP_OWNER_CHANGE,
                               pick(mib.service_name_oid(sid), mib.service_owner_oid(sid)))
                sent.append(mib.VIP_OWNER_CHANGE)
        return sent

    async def _watch(self) -> None:
        while True:
            try:
                self.check()
            except Exception as exc:  # pylint: disable=broad-except
                log.debug("[SNMP] Notification check failed: %s", exc)
            await asyncio.sleep(WATCH_INTERVAL)


def _varbind(oid: tuple[int, ...], value: Value) -> bytes:
    return ber.sequence(ber.encode(Value.oid(oid)), ber.encode(value))
