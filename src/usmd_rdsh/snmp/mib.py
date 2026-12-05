"""What the agent serves: the host, the SNMP engine and USMD-MIB.

:func:`snapshot` reads the machine and the running node once and returns every
instance as a sorted list of ``(oid, value)``; GET, GETNEXT and GETBULK are
answered from it. The node's agent stands in for snmpd, so beside USMD-MIB
(``mibs/USMD-MIB``, under ``usmd 2`` of DEVLING-SMI) it serves the system group,
the host MIBs of :mod:`usmd_rdsh.snmp.host` and the snmpEngine group of
SNMP-FRAMEWORK-MIB.
"""

from __future__ import annotations

import bisect
import logging
import platform
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from usmd_rdsh.snmp.ber import Value

log = logging.getLogger("usmd_rdsh.snmp")

ENTERPRISE = (1, 3, 6, 1, 4, 1, 66200)
USMD = ENTERPRISE + (3,)
#: sysObjectID of a node: usmdNode, DEVLING-SMI.
USMD_NODE = USMD + (1, 1)
USMD_MIB = USMD + (2,)
NOTIFICATIONS = USMD_MIB + (0,)
OBJECTS = USMD_MIB + (1,)

NODE_INFO = OBJECTS + (1,)
DOMAIN = OBJECTS + (2,)
LOAD = OBJECTS + (3,)
PROTOCOLS = OBJECTS + (4,)
MEMBER_ENTRY = OBJECTS + (5, 1)
SERVICE_ENTRY = OBJECTS + (6, 1)

SYSTEM = (1, 3, 6, 1, 2, 1, 1)
SYS_UPTIME_0 = SYSTEM + (3, 0)
SNMP_TRAP_OID_0 = (1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0)
COLD_START = (1, 3, 6, 1, 6, 3, 1, 1, 5, 1)

# Notifications of USMD-MIB.
NODE_STATE_CHANGE = NOTIFICATIONS + (1,)
MASTER_CHANGE = NOTIFICATIONS + (2,)
LOAD_STATUS_CHANGE = NOTIFICATIONS + (3,)
VIP_OWNER_CHANGE = NOTIFICATIONS + (4,)

# Scalars used in notifications.
NODE_ID_0 = NODE_INFO + (1, 0)
NODE_STATE_0 = NODE_INFO + (2, 0)
MASTER_ID_0 = DOMAIN + (7, 0)
RAFT_TERM_0 = DOMAIN + (9, 0)
LOAD_REFERENCE_0 = LOAD + (5, 0)
LOAD_STATUS_0 = LOAD + (8, 0)

#: snmpEngineMaxMessageSize, and what the agent announces in msgMaxSize.
MAX_MESSAGE_SIZE = 65507

RAFT_ROLES = {"follower": 2, "candidate": 3, "leader": 4}
LOAD_STATUS = {"normal": 1, "weakened": 2, "emergency": 3}


def member_index(node_id: str) -> tuple[int, ...]:
    """A UsmdNodeId index: 26 characters, fixed size, so no length arc."""
    return tuple(node_id.encode("ascii", "replace")[:26].ljust(26, b"0"))


def service_name_oid(service_id: int) -> tuple[int, ...]:
    return SERVICE_ENTRY + (2, service_id)


def service_owner_oid(service_id: int) -> tuple[int, ...]:
    return SERVICE_ENTRY + (7, service_id)


@dataclass
class Snapshot:
    """Every instance, sorted by OID."""

    oids: list[tuple[int, ...]] = field(default_factory=list)
    values: list[Value] = field(default_factory=list)
    by_oid: dict[tuple[int, ...], Value] = field(default_factory=dict)

    @classmethod
    def of(cls, pairs: dict[tuple[int, ...], Value]) -> Snapshot:
        oids = sorted(pairs)
        return cls(oids, [pairs[o] for o in oids], pairs)

    def get(self, oid: tuple[int, ...]) -> Value | None:
        return self.by_oid.get(oid)

    def next(self, oid: tuple[int, ...]) -> tuple[tuple[int, ...], Value] | None:
        """The first instance strictly after *oid*, or None at the end of the MIB."""
        i = bisect.bisect_right(self.oids, oid)
        return (self.oids[i], self.values[i]) if i < len(self.oids) else None

    def has_object(self, oid: tuple[int, ...]) -> bool:
        """Whether some instance lies below *oid*'s object (noSuchInstance
        rather than noSuchObject for a GET)."""
        prefix = oid[:-1]
        i = bisect.bisect_left(self.oids, prefix)
        return i < len(self.oids) and self.oids[i][:len(prefix)] == prefix


def _section(pairs: dict, name: str, fill: Callable[[dict], None]) -> None:
    """One part of the MIB; a failure leaves it out instead of the whole walk."""
    try:
        fill(pairs)
    except Exception as exc:  # pylint: disable=broad-except
        log.debug("[SNMP] %s left out of the snapshot: %s", name, exc)


def snapshot(*, contact: str = "", location: str = "", agent_started: float | None = None,
             runtime=None, host=None, engine=None) -> Snapshot:
    """Read the machine and the node once.

    *host* is the agent's :class:`~usmd_rdsh.snmp.host.Host` (left out: no host
    MIBs), *engine* its SNMPv3 :class:`~usmd_rdsh.snmp.usm.Engine`."""
    if runtime is None:
        from usmd_rdsh.cli.runtime import RUNTIME  # pylint: disable=import-outside-toplevel
        runtime = RUNTIME
    started = agent_started or runtime.started_at
    pairs: dict[tuple[int, ...], Value] = {}

    def system(p: dict) -> None:
        p[SYSTEM + (1, 0)] = Value.string(
            f"USMD-RDSH node {_version()} on {platform.system()} {platform.release()} "
            f"({platform.machine()})")
        p[SYSTEM + (2, 0)] = Value.oid(USMD_NODE)
        p[SYS_UPTIME_0] = Value.ticks(int((time.time() - started) * 100))
        p[SYSTEM + (4, 0)] = Value.string(contact)
        p[SYSTEM + (5, 0)] = Value.string(runtime.hostname())
        p[SYSTEM + (6, 0)] = Value.string(location)
        p[SYSTEM + (7, 0)] = Value.integer(72)  # transport (4) and application (7) layers

    _section(pairs, "system", system)
    if host is not None:
        host.fill(pairs, started)
    if engine is not None:
        _section(pairs, "snmpEngine", lambda p: _engine(p, engine))
    node = runtime.node
    if node is not None:
        _section(pairs, "usmdNodeInfo", lambda p: _node_info(p, node, runtime))
        _section(pairs, "usmdDomain", lambda p: _domain(p, node))
        _section(pairs, "usmdLoad", _load)
        _section(pairs, "usmdProtocols", lambda p: _protocols(p, node))
        _section(pairs, "usmdMemberTable", lambda p: _members(p, node))
        _section(pairs, "usmdServiceTable", lambda p: _services(p, node))
    return Snapshot.of(pairs)


def _engine(p: dict, engine) -> None:
    from usmd_rdsh.snmp.usm import SNMP_ENGINE  # pylint: disable=import-outside-toplevel

    p[SNMP_ENGINE + (1, 0)] = Value.string(engine.engine_id)
    p[SNMP_ENGINE + (2, 0)] = Value.integer(engine.boots)
    p[SNMP_ENGINE + (3, 0)] = Value.integer(engine.time)
    p[SNMP_ENGINE + (4, 0)] = Value.integer(MAX_MESSAGE_SIZE)


def _version() -> str:
    from usmd_rdsh.cli.actions.show_system import (
        _version as version,  # pylint: disable=import-outside-toplevel
    )

    return version()


def _node_info(p: dict, node, runtime) -> None:
    from usmd_rdsh.cli.actions.show_system import (
        role_text,  # pylint: disable=import-outside-toplevel
    )

    p[NODE_ID_0] = Value.string(node.node_id)
    p[NODE_STATE_0] = Value.integer(int(node.state))
    p[NODE_INFO + (3, 0)] = Value.truth(node.admitted)
    p[NODE_INFO + (4, 0)] = Value.ip(node.settings.address)
    p[NODE_INFO + (5, 0)] = Value.string(node.mutation or "")
    p[NODE_INFO + (6, 0)] = Value.string(", ".join(role_text(r) for r in sorted(node.roles)))
    p[NODE_INFO + (7, 0)] = Value.gauge(len(node.hosted))
    p[NODE_INFO + (8, 0)] = Value.gauge(len(node.references))
    p[NODE_INFO + (9, 0)] = Value.string(_version())
    p[NODE_INFO + (10, 0)] = Value.ticks(int(runtime.uptime() * 100))


def master_of(node) -> str:
    raft = node.raft
    return (raft.leader or "") if raft else ""


def _domain(p: dict, node) -> None:
    from usmd_rdsh.node.states import State  # pylint: disable=import-outside-toplevel

    usd, usc, raft = node.signed.usd, node.signed.usc, node.raft
    p[DOMAIN + (1, 0)] = Value.string(usd.usdn if usd else "")
    p[DOMAIN + (2, 0)] = Value.string(usd.label if usd else "")
    p[DOMAIN + (3, 0)] = Value.string(usc.uscn if usc else "")
    p[DOMAIN + (4, 0)] = Value.string(usc.label if usc else "")
    entries = node.tables.nodes.entries
    p[DOMAIN + (5, 0)] = Value.gauge(len(entries))
    p[DOMAIN + (6, 0)] = Value.gauge(len(node.active_nodes())
                                     + (1 if node.state == State.ACTIVE else 0))
    p[MASTER_ID_0] = Value.string(master_of(node))
    role = RAFT_ROLES.get(raft.role, 1) if raft is not None and raft.is_voter else 1
    p[DOMAIN + (8, 0)] = Value.integer(role)
    p[RAFT_TERM_0] = Value.unsigned(raft.term if raft else 0)
    p[DOMAIN + (10, 0)] = Value.unsigned(raft.commit_index if raft else 0)
    p[DOMAIN + (11, 0)] = Value.gauge(len(node.signed.catalog()))


def load_values() -> dict:
    from usmd_rdsh.cli.actions.show_system import (
        load_view,  # pylint: disable=import-outside-toplevel
    )

    return load_view()


def _load(p: dict) -> None:
    view = load_values()
    for arc, name in enumerate(("memory", "cpu", "disk", "network", "reference",
                                "weakened_threshold", "emergency_threshold"), start=1):
        p[LOAD + (arc, 0)] = Value.gauge(min(1000, int(view[name])))
    p[LOAD_STATUS_0] = Value.integer(LOAD_STATUS.get(view["status"], 1))


def _protocols(p: dict, node) -> None:
    nndp, ncp, sp = node.nndp, node.ncp, node.sp
    p[PROTOCOLS + (1, 0)] = Value.truth(bool(nndp and nndp.running))
    p[PROTOCOLS + (2, 0)] = Value.gauge(len(nndp.neighbors) if nndp else 0)
    p[PROTOCOLS + (3, 0)] = Value.truth(bool(ncp and ncp._transport))  # pylint: disable=protected-access
    p[PROTOCOLS + (4, 0)] = Value.truth(sp is not None)
    p[PROTOCOLS + (5, 0)] = Value.gauge(len(sp.sessions) if sp else 0)
    p[PROTOCOLS + (6, 0)] = Value.gauge(len(sp.flows.flows) if sp else 0)


def _members(p: dict, node) -> None:
    for entry in node.tables.nodes.sorted():
        record = entry.record
        index = member_index(record.node_id)
        is_self = entry.key == node.key
        excluded = node.tables.exclusions.by_key.get(entry.key)
        observed = (int(node.state) if is_self else
                    int(excluded.state) if excluded else int(node.peer_state(entry.key)))
        p[MEMBER_ENTRY + (2,) + index] = Value.ip(record.address)
        p[MEMBER_ENTRY + (3,) + index] = Value.integer(int(record.state))
        p[MEMBER_ENTRY + (4,) + index] = Value.integer(observed)
        p[MEMBER_ENTRY + (5,) + index] = Value.string(record.mutation or "")
        p[MEMBER_ENTRY + (6,) + index] = Value.truth(bool(record.voter))
        if record.node_id in node.loads:
            p[MEMBER_ENTRY + (7,) + index] = Value.gauge(min(1000, int(node.loads[record.node_id])))
        p[MEMBER_ENTRY + (8,) + index] = Value.truth(is_self)


def _services(p: dict, node) -> None:
    usd = node.signed.usd
    if usd is None:
        return
    areas = {a.area_id: a.name for a in usd.areas}
    instances: dict[int, int] = {}
    for entry in node.tables.nodes.entries.values():
        for name in node.signed.mutation_services(entry.record.mutation):
            svc = node.signed.service_by_name(name)
            if svc is not None:
                instances[svc.service_id] = instances.get(svc.service_id, 0) + 1
    for e in usd.catalog:
        sid = e.service_id
        p[SERVICE_ENTRY + (2, sid)] = Value.string(e.name)
        p[SERVICE_ENTRY + (3, sid)] = Value.string(areas.get(e.area_id, str(e.area_id)))
        p[SERVICE_ENTRY + (4, sid)] = Value.ip(e.vip)
        p[SERVICE_ENTRY + (5, sid)] = Value.gauge(instances.get(sid, 0))
        p[SERVICE_ENTRY + (6, sid)] = Value.truth(sid in node.hosted)
        p[SERVICE_ENTRY + (7, sid)] = Value.string(node.balance_owners.get(sid, ""))
