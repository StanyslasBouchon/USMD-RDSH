"""The node's SNMP agent: SNMPv2c (and v1) with a community, SNMPv3 with USM users.

Turned on and off by ``config system snmp`` / ``set status``, like the web
interface; its SNMPv3 users are the rows of ``config system usm-user``. A
commit stops the agent and starts it again with the new settings. The agent
stands in for snmpd on the machine: it serves the host's MIBs (IF-MIB, IP-MIB,
HOST-RESOURCES-MIB, UCD-SNMP-MIB, :mod:`usmd_rdsh.snmp.host`) beside USMD-MIB.

It answers GET, GETNEXT and GETBULK from a snapshot taken at most once a
second, so a walk sees one consistent node; SET is refused (notWritable in
v2c and v3, noSuchName in v1).

* v1/v2c are served while a community is set, v3 while a user is. Either can
  be left out: a node polled in v3 only keeps no community at all.
* A v1/v2c request from outside ``allowed-managers`` or with another community
  is dropped (RFC 3416 has no error for either). ``allowed-managers`` applies
  to v3 as well.
* v3 follows RFC 3412/3414: engine discovery, the usmStats reports (unknown
  engine or user, wrong digest, time window, unsupported level, decryption),
  HMAC-MD5/SHA/SHA-2 and DES/AES-128/192/256. A user is served at exactly the
  security level its protocols give it.

Traps go to ``trap-receivers``, in v2c with ``trap-community`` or in v3 as
``trap-user`` from this engine: coldStart when the agent starts, then the
notifications of USMD-MIB as the node changes.
"""

from __future__ import annotations

import asyncio
import errno
import hmac
import ipaddress
import logging
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from usmd_rdsh.snmp import ber, mib, usm
from usmd_rdsh.snmp.ber import Value

if TYPE_CHECKING:  # pragma: no cover
    from usmd_rdsh.cli.views.system import SnmpConfig, UsmUserConfig

log = logging.getLogger("usmd_rdsh.snmp")

V1, V2C, V3 = 0, 1, 3
NO_ERROR, TOO_BIG, NO_SUCH_NAME, GEN_ERR, NOT_WRITABLE = 0, 1, 2, 5, 17
#: A GETBULK answer is cut to fit; a GET too large for it is tooBig.
MAX_RESPONSE = 8192
MAX_REPETITIONS = 256
SNAPSHOT_TTL = 1.0
WATCH_INTERVAL = 5.0
#: How often the host's MIBs are read again, in a thread.
HOST_INTERVAL = 5.0
TRAP_PORT = 162
ENGINE_FILE = "snmp-engine.json"
BIND_ATTEMPTS = 20
BIND_RETRY = 0.1
ADDRESS_IN_USE = (errno.EADDRINUSE, 10048)  # 10048: WSAEADDRINUSE on Windows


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


def parse_engine_id(text: str) -> bytes:
    """``engine-id``: 5 to 32 octets in hex, colons allowed (RFC 3411 5)."""
    raw = text.replace(":", "").replace(" ", "").strip()
    try:
        value = bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError(f"engine-id '{text}': not hexadecimal") from exc
    if not 5 <= len(value) <= 32:
        raise ValueError("engine-id is 5 to 32 octets")
    return value


@dataclass
class AgentStats:  # pylint: disable=too-many-instance-attributes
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
    reports: int = 0
    last_manager: str = ""
    last_trap: str = ""
    #: usmStats / MPD counters by object, served in the reports.
    usm: dict[tuple[int, ...], int] = field(default_factory=dict)

    def count(self, counter: tuple[int, ...]) -> int:
        self.usm[counter] = (self.usm.get(counter, 0) + 1) & 0xFFFFFFFF
        return self.usm[counter]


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
        self.closed: asyncio.Future = asyncio.get_running_loop().create_future()

    def connection_made(self, transport) -> None:  # type: ignore[override]
        self.transport = transport

    def connection_lost(self, exc: Exception | None) -> None:
        # The loop releases the socket here, a turn after close(): a new bind
        # to the same port before this point fails with EADDRINUSE.
        if not self.closed.done():
            self.closed.set_result(None)

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        reply = self.agent.handle(data, addr[0])
        if reply is not None and self.transport is not None:
            self.transport.sendto(reply, addr)


def _parse_pdu(tag: int, pdu: bytes) -> tuple[int, int, int, list]:
    """(request-id, field1, field2, varbinds) of a PDU body."""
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
    del tag
    return (ber.decode_int(fields[0][1]), ber.decode_int(fields[1][1]),
            ber.decode_int(fields[2][1]), varbinds)


def _pdu(tag: int, request_id: int, status: int, index: int, varbinds) -> bytes:
    return ber.sequence(
        ber.encode(Value.integer(request_id)), ber.encode(Value.integer(status)),
        ber.encode(Value.integer(index)),
        ber.sequence(*(_varbind(o, v) for o, v in varbinds)), tag=tag)


class SnmpAgent:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """One agent per node; :meth:`reconfigure` applies ``system snmp`` and its users."""

    def __init__(self, snapshot: Callable[..., mib.Snapshot] = mib.snapshot,
                 state: Any = None) -> None:
        self._snapshot_fn = snapshot
        self._state = state
        self._lock = asyncio.Lock()
        self._transport: asyncio.DatagramTransport | None = None
        self._tasks: list[asyncio.Task] = []
        self._address: tuple[str, int] | None = None
        self._snap: mib.Snapshot | None = None
        self._snap_at = 0.0
        self._request_id = 0
        self._watched: dict[str, Any] | None = None
        self._host = None
        self._applied: Any = None
        self.started = time.time()
        self.stats = AgentStats()
        self.enabled = False
        self.error = ""
        self.community = b""
        self.trap_community = b""
        self.trap_version = "v2c"
        self.trap_user: usm.User | None = None
        self.managers: list[ipaddress.IPv4Network] = []
        self.receivers: list[tuple[str, int]] = []
        self.contact = ""
        self.location = ""
        self.engine: usm.Engine | None = None
        self.users: dict[bytes, usm.User] = {}

    # -- lifecycle ---------------------------------------------------------

    @property
    def listening(self) -> bool:
        return self._transport is not None

    @property
    def address(self) -> str | None:
        return f"{self._address[0]}:{self._address[1]}" if self._address else None

    @property
    def versions(self) -> list[str]:
        out = ["v1", "v2c"] if self.community else []
        return out + (["v3"] if self.users else [])

    def host(self):
        """The host reader, made on first use (it keeps stable indexes)."""
        if self._host is None:
            from usmd_rdsh.snmp.host import Host  # pylint: disable=import-outside-toplevel

            self._host = Host(self._state)
        return self._host

    def load_engine(self, configured: bytes = b"") -> usm.Engine:
        """snmpEngineID and snmpEngineBoots: read from the state directory, the
        boots counted up once per process (RFC 3414 2.2.2), the id kept unless
        ``engine-id`` names another one (which starts the boots again)."""
        if self.engine is not None and (not configured or configured == self.engine.engine_id):
            return self.engine
        data: dict = {}
        if self._state is not None:
            try:
                data = self._state.read_json(ENGINE_FILE, default=None) or {}
            except Exception as exc:  # pylint: disable=broad-except
                log.warning("[SNMP] %s unreadable: %s", ENGINE_FILE, exc)
        stored = bytes.fromhex(data.get("engine_id", "")) if data.get("engine_id") else b""
        engine_id = configured or stored or usm.engine_id_for(os.urandom(8))
        boots = int(data.get("boots", 0)) if engine_id == stored else 0
        boots = 1 if boots >= usm.MAX_BOOTS else boots + 1
        if self._state is not None:
            try:
                self._state.write_json({"engine_id": engine_id.hex(), "boots": boots}, ENGINE_FILE)
            except Exception as exc:  # pylint: disable=broad-except
                log.warning("[SNMP] %s not saved: %s", ENGINE_FILE, exc)
        self.engine = usm.Engine(engine_id, boots)
        return self.engine

    async def reconfigure(self, config: SnmpConfig,
                          users: dict[str, UsmUserConfig] | None = None) -> None:
        """Apply a committed ``system snmp`` and ``system usm-user``: stop, then
        start if enabled. A commit that changes neither leaves the agent alone."""
        users = users or {}
        key = (config.model_dump_json(), tuple(sorted((k, u.model_dump_json())
                                                      for k, u in users.items())))
        async with self._lock:
            if key == self._applied and (self.listening or not config.status):
                return
            self._applied = key
            await self._stop()
            self.enabled = config.status
            self.community = config.community.encode()
            self.trap_community = (config.trap_community or config.community).encode()
            self.managers = parse_managers(config.allowed_managers)
            self.receivers = parse_receivers(config.trap_receivers)
            self.contact, self.location = config.contact, config.location
            self.trap_version = str(config.trap_version)
            self.error = ""
            engine = self.load_engine(parse_engine_id(config.engine_id)
                                      if config.engine_id else b"")
            self.users = {u.name.encode(): usm.User.build(
                u.name, engine.engine_id, usm.AuthProtocol(u.auth), u.auth_password,
                usm.PrivProtocol(u.priv), u.priv_password) for u in users.values()}
            self.trap_user = self.users.get(config.trap_user.encode()) if config.trap_user \
                else None
            if not config.status:
                log.info("[SNMP] Agent disabled")
                return
            try:
                transport = await self._bind(config.listen_address, config.port)
            except OSError as exc:
                self.error = f"cannot bind UDP {config.listen_address}:{config.port}: {exc}"
                log.error("[SNMP] %s", self.error)
                self._applied = None
                return
            self._transport = transport  # type: ignore[assignment]
            self._address = transport.get_extra_info("sockname")[:2]
            self.started = time.time()
            self.stats = AgentStats()
            self._snap = None
            log.warning("[SNMP] Agent listening on UDP %s (%s, read-only)", self.address,
                        ", ".join(self.versions) or "no version: set a community or a user")
            self._tasks.append(asyncio.create_task(self._refresh_host(), name="snmp-host"))
            if self.receivers:
                self.send_trap(mib.COLD_START, [])
                self._watched = None
                self._tasks.append(asyncio.create_task(self._watch(), name="snmp-watch"))

    async def _bind(self, address: str, port: int) -> asyncio.DatagramTransport:
        """Bind the UDP socket, trying again for a short while when the port is
        still held (by the socket just closed, or one still going away)."""
        loop = asyncio.get_running_loop()
        for attempt in range(BIND_ATTEMPTS):
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: _Protocol(self), local_addr=(address, port))
                return transport  # type: ignore[return-value]
            except OSError as exc:
                if exc.errno not in ADDRESS_IN_USE or attempt == BIND_ATTEMPTS - 1:
                    raise
                await asyncio.sleep(BIND_RETRY)
        raise AssertionError("unreachable")

    async def _stop(self) -> None:
        tasks, self._tasks = self._tasks, []
        for task in tasks:
            task.cancel()
        for task in tasks:
            try:
                await task
            except asyncio.CancelledError:
                pass
        transport, self._transport = self._transport, None
        self._address = None
        if transport is not None:
            protocol = transport.get_protocol()
            transport.close()
            if isinstance(protocol, _Protocol):
                try:
                    await asyncio.wait_for(asyncio.shield(protocol.closed), 2)
                except asyncio.TimeoutError:
                    log.warning("[SNMP] UDP socket still not released after 2 s")

    async def stop(self) -> None:
        """Stop answering, at shutdown."""
        async with self._lock:
            self.enabled = False
            self._applied = None
            await self._stop()

    # -- requests ----------------------------------------------------------

    def snapshot(self) -> mib.Snapshot:
        now = time.monotonic()
        if self._snap is None or now - self._snap_at > SNAPSHOT_TTL:
            kwargs: dict[str, Any] = {"contact": self.contact, "location": self.location,
                                      "agent_started": self.started, "engine": self.engine}
            if self._snapshot_fn is mib.snapshot:
                kwargs["host"] = self.host()
            self._snap = self._snapshot_fn(**kwargs)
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
        request_id, field1, field2, varbinds = _parse_pdu(pdu_tag, pdu)
        return _Request(ber.decode_int(parts[0][1]), parts[1][1], pdu_tag, request_id,
                        field1, field2, varbinds)

    @staticmethod
    def _version_of(data: bytes) -> int:
        _tag, body, _ = ber.read_tlv(data)
        tag, first, _ = ber.read_tlv(body)
        if _tag != ber.SEQUENCE or tag != ber.INTEGER:
            raise ber.BerError("not an SNMP message")
        return ber.decode_int(first)

    def handle(self, data: bytes, source: str) -> bytes | None:
        """The response to one datagram, or None to drop it."""
        self.stats.in_packets += 1
        if not self.allowed(source):
            self.stats.denied += 1
            return None
        try:
            version = self._version_of(data)
        except (ber.BerError, IndexError, ValueError):
            self.stats.malformed += 1
            return None
        if version == V3 and self.users and self.engine is not None:
            return self._handle_v3(data, source)
        if version not in (V1, V2C):
            self.stats.bad_version += 1  # v3 with no user, and others: not served
            return None
        try:
            request = self.parse(data)
        except (ber.BerError, IndexError, ValueError):
            self.stats.malformed += 1
            return None
        if not self.community or not hmac.compare_digest(request.community, self.community):
            self.stats.bad_community += 1
            return None
        self.stats.last_manager = source
        answer = self._safe_answer(request, source)
        if answer is None:
            return None
        self.stats.out_responses += 1
        return self._response(request, *answer)

    def _safe_answer(self, request: _Request, source: str):
        try:
            return self._answer(request)
        except Exception as exc:  # pylint: disable=broad-except
            log.error("[SNMP] Request from %s failed: %s", source, exc)
            return (GEN_ERR, 1, request.varbinds)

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

    def _get_bulk(self, request: _Request, limit: int = MAX_RESPONSE):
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
            if out and size + row_size > limit - 100:
                break  # RFC 3416 4.2.3: fewer repetitions rather than tooBig
            out.extend(row)
            size += row_size
            if ended:
                break
        return (NO_ERROR, 0, out)

    @staticmethod
    def _response(request: _Request, status: int, index: int, varbinds) -> bytes:
        def build(status: int, index: int, varbinds) -> bytes:
            pdu = _pdu(ber.RESPONSE, request.request_id, status, index, varbinds)
            return ber.sequence(ber.encode(Value.integer(request.version)),
                                ber.encode(Value.string(request.community)), pdu)

        message = build(status, index, varbinds)
        if len(message) > MAX_RESPONSE + 4096:
            message = build(TOO_BIG, 0, request.varbinds)
        return message

    # -- SNMPv3 ------------------------------------------------------------

    def _report(self, message: usm.Message | None, counter: tuple[int, ...], *,
                request_id: int = 0, user: usm.User | None = None,
                flags: int = 0) -> bytes | None:
        """A Report PDU carrying one usmStats/MPD counter (RFC 3412 7.1 3b)."""
        value = self.stats.count(counter)
        if message is None or not message.reportable or self.engine is None:
            return None
        self.stats.reports += 1
        pdu = _pdu(ber.REPORT, request_id, 0, 0, [(counter, Value.counter(value))])
        return usm.build(msg_id=message.msg_id, max_size=mib.MAX_MESSAGE_SIZE, flags=flags,
                         engine=self.engine, user=user,
                         user_name=message.user_name,
                         context_engine_id=self.engine.engine_id, pdu=pdu)

    @staticmethod
    def _plain_request_id(message: usm.Message) -> int:
        if message.encrypted:
            return 0
        try:
            _ce, _cn, tag, pdu = usm.parse_scoped(message.scoped)
            return _parse_pdu(tag, pdu)[0]
        except (ber.BerError, usm.UsmError, IndexError, ValueError):
            return 0

    def _handle_v3(self, data: bytes, source: str) -> bytes | None:  # pylint: disable=too-many-return-statements
        engine = self.engine
        assert engine is not None
        try:
            message = usm.parse(data)
        except usm.UsmError as exc:
            self.stats.count(exc.counter)
            return None
        except (ber.BerError, IndexError, ValueError):
            self.stats.count(usm.INVALID_MSGS)
            self.stats.malformed += 1
            return None
        if message.security_model != usm.USM:
            self.stats.count(usm.UNKNOWN_SECURITY_MODELS)
            return None
        if message.engine_id != engine.engine_id:
            # Discovery (RFC 3414 4): the manager learns the engine id, boots, time.
            return self._report(message, usm.UNKNOWN_ENGINE_IDS,
                                request_id=self._plain_request_id(message))
        user = self.users.get(message.user_name)
        if user is None:
            return self._report(message, usm.UNKNOWN_USER_NAMES,
                                request_id=self._plain_request_id(message))
        if message.level != user.flags:
            return self._report(message, usm.UNSUPPORTED_SEC_LEVELS,
                                request_id=self._plain_request_id(message))
        if user.flags & usm.FLAG_AUTH:
            try:
                usm.check_digest(message, user)
            except usm.UsmError as exc:
                return self._report(message, exc.counter,
                                    request_id=self._plain_request_id(message))
            if not usm.in_time_window(message, engine):
                # Authenticated, so the manager can trust the boots and time in it.
                return self._report(message, usm.NOT_IN_TIME_WINDOWS,
                                    request_id=self._plain_request_id(message),
                                    user=user, flags=usm.FLAG_AUTH)
        scoped = message.scoped
        try:
            if message.encrypted:
                scoped = user.decrypt(scoped, message.priv_params, message.boots,
                                      message.engine_time)
            context_engine, context_name, tag, pdu = usm.parse_scoped(scoped)
            request_id, field1, field2, varbinds = _parse_pdu(tag, pdu)
        except usm.UsmError as exc:
            return self._report(message, exc.counter)
        except (ber.BerError, IndexError, ValueError):
            return self._report(message, usm.DECRYPTION_ERRORS if message.encrypted
                                else usm.INVALID_MSGS)
        if context_name or context_engine not in (b"", engine.engine_id):
            return self._report(message, usm.UNKNOWN_CONTEXTS, request_id=request_id,
                                user=user, flags=message.level)
        self.stats.last_manager = source
        request = _Request(V3, b"", tag, request_id, field1, field2, varbinds)
        limit = max(484, min(message.max_size, mib.MAX_MESSAGE_SIZE)) - 200
        if tag == ber.GET_BULK:
            self.stats.get_bulks += 1
            try:
                answer = self._get_bulk(request, min(limit, MAX_RESPONSE))
            except Exception as exc:  # pylint: disable=broad-except
                log.error("[SNMP] Request from %s failed: %s", source, exc)
                answer = (GEN_ERR, 1, varbinds)
        else:
            answer = self._safe_answer(request, source)
        if answer is None:
            return None
        status, index, out = answer
        pdu_bytes = _pdu(ber.RESPONSE, request_id, status, index, out)
        if len(pdu_bytes) > limit:
            pdu_bytes = _pdu(ber.RESPONSE, request_id, TOO_BIG, 0, [])
        self.stats.out_responses += 1
        return usm.build(msg_id=message.msg_id, max_size=mib.MAX_MESSAGE_SIZE,
                         flags=message.level, engine=engine, user=user,
                         user_name=message.user_name, context_engine_id=engine.engine_id,
                         pdu=pdu_bytes)

    # -- notifications -----------------------------------------------------

    def trap_message(self, pdu: bytes) -> bytes | None:
        """The trap as sent: v2c with the trap community, or v3 from this
        engine as ``trap-user`` (the receiver knows the user under our engine id)."""
        if self.trap_version == "v3":
            if self.trap_user is None or self.engine is None:
                return None
            self._request_id = (self._request_id + 1) & 0x7FFFFFFF
            return usm.build(msg_id=self._request_id, max_size=mib.MAX_MESSAGE_SIZE,
                             flags=self.trap_user.flags, engine=self.engine,
                             user=self.trap_user, user_name=self.trap_user.name,
                             context_engine_id=self.engine.engine_id, pdu=pdu)
        return ber.sequence(ber.encode(Value.integer(V2C)),
                            ber.encode(Value.string(self.trap_community)), pdu)

    def send_trap(self, trap_oid: tuple[int, ...],
                  objects: list[tuple[tuple[int, ...], Value]]) -> int:
        """An SNMPv2-Trap to every receiver; returns how many were sent."""
        if self._transport is None or not self.receivers:
            return 0
        self._request_id = (self._request_id + 1) & 0x7FFFFFFF
        uptime = Value.ticks(int((time.time() - self.started) * 100))
        varbinds = [(mib.SYS_UPTIME_0, uptime), (mib.SNMP_TRAP_OID_0, Value.oid(trap_oid))]
        pdu = _pdu(ber.TRAP_V2, self._request_id, 0, 0, varbinds + objects)
        message = self.trap_message(pdu)
        if message is None:
            log.warning("[SNMP] Trap not sent: trap-user is not a usm-user")
            return 0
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

    async def _refresh_host(self) -> None:
        """Read the host again every few seconds, off the event loop."""
        if self._snapshot_fn is not mib.snapshot:
            return
        host = self.host()
        host.background = True
        try:
            while True:
                try:
                    await asyncio.to_thread(host.refresh)
                except Exception as exc:  # pylint: disable=broad-except
                    log.debug("[SNMP] Host refresh failed: %s", exc)
                await asyncio.sleep(HOST_INTERVAL)
        finally:
            host.background = False


def _varbind(oid: tuple[int, ...], value: Value) -> bytes:
    return ber.sequence(ber.encode(Value.oid(oid)), ber.encode(value))
