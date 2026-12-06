"""Balance VIPs: one address for a whole service (extension, not in the drafts).

A service whose file declares ``balance: {vip, port, vlan, mode}`` (with
``expose``) is reached by clients outside USMD at *vip*:*port*. The USD
master elects, in its Raft log, one node hosting the service to hold the VIP
(``BALANCE_OWNER`` records, announced with Send_balance to the nodes without
the log); it keeps the owner while that node is Active and hosts the service,
and elects another as soon as it is not.

The owner, and only it:

- puts the VIP on its physical interface (``system service-host
  balance-interface``, by default the one holding the node's address), or on
  that interface's VLAN sub-interface ``<interface>.<vlan>``, created if needed
  and shared with the node's management addresses (:class:`VlanLinks`);
- announces it with gratuitous ARP, so that the switch and the clients move
  to it at once after a failover;
- spreads the new connections over the instances that take clients (Active,
  hosting, probe passing: asked with Balance_status), in the kernel: nftables
  table ``ip usmd_balance``, DNAT to each instance's exposed port (60000 + id;
  its own instance directly), with address substitution so that the answers
  come back through it.

Redundancy without a cut (the native standby): the master also elects a
standby among the other hosts (``BALANCE_STANDBY``). The holder sends it a
signed advertisement every ``balance-advert-interval`` (200 ms) on UDP 5223;
the standby, once it has heard one, takes the VIP over by itself after three
missed (gratuitous ARP, no Raft round), tells the holder (which yields) and
asks the master to ratify (Balance_takeover), which makes it the owner of the
next epoch. A standby that took over but still hears the holder after three
more intervals (the holder did not yield: it does not hear the standby) steps
back, so that one node holds the VIP; the master, asked to ratify, either
makes the standby the owner or confirms the owner in a new epoch. The holder
keeps advertising from a thread while its event loop is held up (``ip`` and
``nft`` run in it, as when a VIP moves to another VLAN), for at most
``ADVERT_STALL_S``: a gap there is not a silent holder. Connections in progress survive: the instance is chosen by a hash
of the client's address and port (the same on every holder, the instances
listed in node id order), and the address substituted is the VIP itself (on
the physical interface; in a VLAN the holder's own address, masquerade), so
that the new holder rebuilds the same translation for a connection it picks
up in the middle, and the instance sees the same peer.

The instance sees the substituted address, not the client's; and a
connection served by the instance of the old or of the new holder is cut at
a failover (the instance sees another pair of addresses).

Direct return (``mode: dr``) keeps every connection whose instance survives,
and the client's address. The holder does not translate: at the entrance of
its interface (nftables, family netdev, table ``usmd_balance_dr``) it sends
each frame to the node of the instance as it is (``fwd ip to``), or lets it
up when that instance is its own. The instance is chosen in a table of
BUCKETS buckets, by a hash of the client's address and port; each bucket goes
to the node that wins the rendezvous hash of (bucket, node id) among the nodes
whose instance takes clients: the same table on every holder, without state,
and a node that leaves moves only its own buckets. Every node running the
service, the holder included, translates VIP:port to its instance (DNAT in
``ip usmd_balance``, its own connection tracking), so that the instance sees
the client and the same pair of addresses whichever holder forwarded the
frame; it answers the client directly, from the VIP. A node that joins takes
its share of buckets: the connections in them are cut.

Linux only, with ``ip``, ``nft``, CAP_NET_ADMIN and CAP_NET_RAW
(scripts/install.sh gives both), and module nft_fwd_netdev for direct return.
"""

from __future__ import annotations

import logging
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from usmd_rdsh.node.crypto import SigningKey, is_valid
from usmd_rdsh.node.wire import Reader, WireError, Writer, now_ms

log = logging.getLogger("usmd_rdsh.balance")

TABLE = "usmd_balance"
DR_TABLE = "usmd_balance_dr"  # family netdev
#: Buckets of the direct-return table: a node leaving moves only its own.
BUCKETS = 256
#: Before the exposure table (-100): a public port equal to 60000 + id still
#: reaches the balance, not the owner's own instance.
PRIORITY = -101
#: The management VIPs' filter: after connection tracking (-200), before any nat.
GUARD_PRIORITY = -150
IFNAMSIZ = 15

#: Balance_status answers (NCP 0x0018).
NOT_HOSTED, NO_CLIENTS, TAKES_CLIENTS = 0, 1, 2

#: Same seed on every holder: a connection maps to the same instance after a failover.
HASH_SEED = 0x55534D44
ADVERT_PORT = 5223
ADVERT_VERSION = 1
HELD, TAKEOVER = 0, 1  # advertisement kinds
#: Missed advertisements before the standby takes the VIP over.
MISSED = 3
#: How long the advertisements go on from a thread while the event loop is
#: held up; after that the holder counts as silent.
ADVERT_STALL_S = 5.0
MAX_ADVERT_BACKENDS = 40


@dataclass(frozen=True, slots=True)
class Plan:  # pylint: disable=too-many-instance-attributes
    """One VIP this node holds, and where its connections go."""

    service: str
    vip: str  # address/prefix
    interface: str  # the physical (parent) interface
    vlan: int
    port: int  # public port on the VIP
    protocol: str
    backends: tuple[tuple[str, int], ...] = ()  # (address, port), in turn
    local: str = ""  # address of the owner's own instance (its SP VIP)
    nodes: tuple[str, ...] = ()  # node of each backend, in the same order (node id order)
    mode: str = "snat"
    me: str = ""  # with dr: this node's own address, whose buckets go up locally
    #: "management": the service's management VIP (always snat), reached from
    #: *allow* only (empty: any source), and on *port* only.
    role: str = "balance"
    allow: tuple[str, ...] = ()

    @property
    def address(self) -> str:
        return self.vip.partition("/")[0]

    @property
    def forwards(self) -> bool:
        """Connections leave for other nodes: the interface must forward
        (with dr the frames leave at the entrance, the IP stack never sees them)."""
        return self.mode != "dr" and any(a != self.local for a, _ in self.backends)

    @property
    def device(self) -> str:
        return f"{self.interface}.{self.vlan}" if self.vlan else self.interface

    def dnat(self) -> str:
        """With snat, the rule spreading new connections, "" while no instance
        takes clients (or with dr: :meth:`forward` does it):
        by a hash of the client's address and port, so that another holder sends
        a connection it picks up in the middle to the same instance."""
        if not self.backends or self.mode == "dr":
            return ""
        targets = ", ".join(f"{i} : {a} . {p}" for i, (a, p) in enumerate(self.backends))
        return (f"{self.sources()}ip daddr {self.address} {self.protocol} dport {self.port} "
                f"dnat ip to jhash ip saddr . {self.protocol} sport mod {len(self.backends)} "
                f"seed 0x{HASH_SEED:08x} map {{ {targets} }}")

    def substitution(self) -> str:
        """The VIP itself on the physical interface, the same on every holder, so
        that the instance keeps its peer after a failover; in a VLAN the holder's
        address (the instances may not reach the VLAN directly)."""
        return "masquerade" if self.vlan else f"snat ip to {self.address}"

    def local_substitution(self) -> str:
        """The same substitution for a connection the owner's own instance
        takes: delivered locally, it never reaches postrouting, so it is made at
        the input hook (no masquerade there: the holder's address, as named)."""
        return f"snat ip to {self.me or self.address}" if self.vlan \
            else f"snat ip to {self.address}"

    def sources(self) -> str:
        """The match on the allowed sources, "" when any may connect."""
        return f"ip saddr {{ {', '.join(self.allow)} }} " if self.allow else ""

    def guard(self) -> list[str]:
        """A management VIP: what reaches the holder for it, except the allowed
        sources on its port, is dropped before any translation - the holder's
        other ports (SSH, the instance on 0.0.0.0) are not reached through it."""
        if self.role != "management":
            return []
        return [f"{self.sources()}ip daddr {self.address} {self.protocol} dport {self.port} "
                f"accept comment \"{self.service}\"",
                f"ip daddr {self.address} drop comment \"{self.service}\""]


@dataclass(frozen=True, slots=True)
class Served:  # pylint: disable=too-many-instance-attributes
    """A direct-return VIP whose service this node runs: VIP:port reaches its
    instance (holder or not), the client's address kept."""

    service: str
    address: str  # the VIP, without prefix
    port: int
    protocol: str
    instance: str  # the instance's address (the service's SP VIP)
    instance_port: int
    allow: tuple[str, ...] = ()

    def rule(self) -> str:
        sources = f"ip saddr {{ {', '.join(self.allow)} }} " if self.allow else ""
        return (f"{sources}ip daddr {self.address} {self.protocol} dport {self.port} "
                f"dnat ip to {self.instance}:{self.instance_port} comment \"{self.service}\"")


def ruleset(plans: list[Plan], served: list[Served] | None = None) -> str:
    """The ``nft -f`` text that replaces the table at once (none: removes it)."""
    lines = [f"table ip {TABLE}", f"delete table ip {TABLE}"]
    rules = [(p, p.dnat()) for p in sorted(plans, key=lambda p: p.address)]
    rules = [(p, r) for p, r in rules if r]
    local = [f"\t\t{s.rule()}" for s in sorted(served or [], key=lambda s: s.address)]
    guard = [f"\t\t{line}" for p in sorted(plans, key=lambda p: p.address) for line in p.guard()]
    if guard:
        # Before connection tracking translates (nat, -100): answers are let through.
        lines += [f"table ip {TABLE} {{",
                  "\tchain guard {",
                  f"\t\ttype filter hook prerouting priority {GUARD_PRIORITY}; policy accept;",
                  "\t\tct direction reply accept",
                  *guard,
                  "\t}",
                  "}"]
    if rules or local:
        body = [f"\t\t{rule} comment \"{plan.service}\"" for plan, rule in rules]
        lines += [f"table ip {TABLE} {{",
                  "\tchain prerouting {",
                  f"\t\ttype nat hook prerouting priority {PRIORITY}; policy accept;",
                  *body, *local,
                  "\t}"]
        if rules:
            lines += ["\tchain output {",  # connections opened on the owner itself
                      f"\t\ttype nat hook output priority {PRIORITY}; policy accept;",
                      *body,
                      "\t}",
                      # Address substitution: the instance answers the owner.
                      "\tchain postrouting {",
                      "\t\ttype nat hook postrouting priority 100; policy accept;",
                      *[f"\t\tct original ip daddr {plan.address} {plan.substitution()} "
                        f"comment \"{plan.service}\"" for plan, _ in rules],
                      "\t}",
                      # The owner's own instance: delivered locally, not routed;
                      # it must see the same address as the other instances.
                      "\tchain input {",
                      "\t\ttype nat hook input priority 100; policy accept;",
                      *[f"\t\tct original ip daddr {plan.address} {plan.local_substitution()} "
                        f"comment \"{plan.service}\"" for plan, _ in rules],
                      "\t}"]
        lines.append("}")
    return "\n".join(lines) + "\n"


def buckets(nodes: tuple[str, ...]) -> list[int]:
    """Bucket -> index in *nodes*: the node winning the rendezvous hash of
    (bucket, node id). Order-free, and a node leaving moves only its buckets."""
    if not nodes:
        return []
    return [max(range(len(nodes)), key=lambda i: hashlib.blake2b(
        f"{bucket}/{nodes[i]}".encode("ascii"), digest_size=8).digest())
        for bucket in range(BUCKETS)]


def dr_ruleset(plans: list[Plan]) -> str:
    """The netdev table of the direct-return VIPs this node holds: one ingress
    chain per interface, each frame for VIP:port sent as it is to the node of
    its bucket, or let up when that node is this one."""
    lines = [f"table netdev {DR_TABLE}", f"delete table netdev {DR_TABLE}"]
    held = [p for p in sorted(plans, key=lambda p: p.address)
            if p.mode == "dr" and p.backends and len(p.backends) == len(p.nodes)]
    if not held:
        return "\n".join(lines) + "\n"
    lines.append(f"table netdev {DR_TABLE} {{")
    rules: dict[str, list[str]] = {}
    for number, plan in enumerate(held):
        targets = {}
        for index, (address, _) in enumerate(plan.backends):
            if address == plan.me:
                targets[index] = "accept"
            else:
                chain = f"to_{number}_{index}"
                lines += [f"\tchain {chain} {{",
                          f"\t\tfwd ip to {address} device \"{plan.interface}\"",
                          "\t}"]
                targets[index] = f"jump {chain}"
        table = ", ".join(f"{b} : {targets[i]}" for b, i in enumerate(buckets(plan.nodes)))
        rules.setdefault(plan.device, []).append(
            f"\t\tip daddr {plan.address} {plan.protocol} dport {plan.port} "
            f"jhash ip saddr . {plan.protocol} sport mod {BUCKETS} seed 0x{HASH_SEED:08x} "
            f"vmap {{ {table} }} comment \"{plan.service}\"")
    for device, body in sorted(rules.items()):
        lines += [f"\tchain in_{device.replace('.', '_').replace('-', '_')} {{",
                  f"\t\ttype filter hook ingress device \"{device}\" priority -100; "
                  "policy accept;",
                  *body,
                  "\t}"]
    lines.append("}")
    return "\n".join(lines) + "\n"


# -- advertisements: holder <-> standby ------------------------------------------------


@dataclass(frozen=True, slots=True)
class Advert:
    """One signed advertisement (UDP 5223)::

        version (8) ‖ kind (8: 0 held, 1 takeover) ‖ service id (16) ‖ epoch (64)
        ‖ sender (Identifiant) ‖ timestamp (64, ms) ‖ count (8) ‖ Identifiant*
        ‖ Ed25519 signature (64) of all that precedes

    The nodes listed are those whose instance takes clients, in node id order:
    a standby taking over spreads the connections at once as the holder did.
    """

    kind: int
    service: int
    epoch: int
    sender: str
    timestamp: int
    nodes: tuple[str, ...] = ()

    def body(self) -> bytes:
        out = (Writer().u8(ADVERT_VERSION).u8(self.kind).u16(self.service).u64(self.epoch)
               .ident(self.sender).u64(self.timestamp).u8(len(self.nodes)))
        for node_id in self.nodes:
            out.ident(node_id)
        return out.bytes()

    def sign(self, key: SigningKey) -> bytes:
        if len(self.nodes) > MAX_ADVERT_BACKENDS:
            raise ValueError(f"at most {MAX_ADVERT_BACKENDS} instances in an advertisement")
        body = self.body()
        return body + key.sign(body)

    @classmethod
    def decode(cls, datagram: bytes) -> tuple[Advert, bytes, bytes]:
        """(advertisement, signed part, signature); the signature is checked by
        the caller, which knows the sender's key."""
        if len(datagram) < 64:
            raise WireError("advertisement too short")
        body, signature = datagram[:-64], datagram[-64:]
        reader = Reader(body)
        if reader.u8() != ADVERT_VERSION:
            raise WireError("unknown advertisement version")
        kind, service, epoch = reader.u8(), reader.u16(), reader.u64()
        sender, timestamp = reader.ident(), reader.u64()
        count = reader.u8()
        if kind not in (HELD, TAKEOVER) or count > MAX_ADVERT_BACKENDS:
            raise WireError("malformed advertisement")
        nodes = tuple(reader.ident() for _ in range(count))
        reader.end()
        return cls(kind, service, epoch, sender, timestamp, nodes), body, signature

    @staticmethod
    def valid(public: bytes, body: bytes, signature: bytes) -> bool:
        return is_valid(public, signature, body)


def advert(kind: int, service: int, epoch: int, sender: str,  # pylint: disable=too-many-arguments
           nodes: tuple[str, ...], key: SigningKey) -> bytes:
    return Advert(kind, service, epoch, sender, now_ms(), nodes).sign(key)


#: One advertisement to send: (address, port), kind, service id, epoch, nodes.
Pending = tuple[tuple[str, int], int, int, int, tuple[str, ...]]


class AdvertKeeper:
    """The holder's advertisements while its event loop is held up.

    The loop sends them every interval and notes what it sent; ``ip`` and
    ``nft`` run in that loop, and while they take long (a VIP moved to another
    VLAN: the address released, the sub-interface made, the address held,
    ARP) the standby would hear nothing and take the VIP over. This thread
    sends the last noted advertisements again, freshly signed, once the loop
    is late by half an interval, for at most *stall* seconds: a node whose loop
    is stuck longer is silent.
    """

    def __init__(self, interval: float, sender: str, key: SigningKey,  # pylint: disable=too-many-arguments
                 send: Callable[[bytes, tuple[str, int]], None],
                 stall: float = ADVERT_STALL_S,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.interval, self.sender, self.key = interval, sender, key
        self.send, self.stall, self.clock = send, stall, clock
        self._pending: list[Pending] = []
        self._noted = clock()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def note(self, pending: list[Pending]) -> None:
        """The event loop has just sent *pending* (possibly none)."""
        with self._lock:
            self._pending, self._noted = list(pending), self.clock()

    def due(self) -> list[Pending]:
        with self._lock:
            late = self.clock() - self._noted
            return list(self._pending) if 1.5 * self.interval < late <= self.stall else []

    def tick(self) -> int:
        """Send what is due; how many were sent."""
        pending = self.due()
        for to, kind, service, epoch, nodes in pending:
            try:
                self.send(advert(kind, service, epoch, self.sender, nodes, self.key), to)
            except (OSError, ValueError):
                continue
        return len(pending)

    def start(self) -> None:
        if self._thread is None:
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="balance-adverts",
                                            daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self.tick()


def _run(argv: list[str], text: str | None = None) -> str:
    """Run a command; its error text, or "" when it succeeded."""
    try:
        done = subprocess.run(argv, input=text, capture_output=True, text=True, check=False,
                              timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return str(exc)
    return "" if done.returncode == 0 else (done.stderr or done.stdout).strip() or \
        f"{argv[0]} exited with {done.returncode}"


def gratuitous_arp(device: str, address: str, count: int = 3) -> str:
    """Announce *address* on *device* (ARP request for itself, broadcast)."""
    try:
        mac = bytes.fromhex(Path(f"/sys/class/net/{device}/address").read_text(
            encoding="ascii").strip().replace(":", ""))
        ip = socket.inet_aton(address)
        arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac + ip + bytes(6) + ip
        frame = (b"\xff" * 6 + mac + b"\x08\x06" + arp).ljust(60, b"\x00")
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as raw:  # type: ignore[attr-defined]
            raw.bind((device, 0))
            for _ in range(count):
                raw.send(frame)
    except (OSError, ValueError, AttributeError) as exc:
        return f"gratuitous ARP on {device}: {exc}"
    return ""


def default_interface(address: str) -> str:
    """The interface holding *address*, "" when none does."""
    try:
        done = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True,
                              check=False, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    for line in done.stdout.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[3].partition("/")[0] == address:
            return parts[1].partition("@")[0]
    return ""


@dataclass
class System:
    """What the balance changes on the host; replaced in the tests."""

    run: Callable[[list[str], str | None], str] = _run
    arp: Callable[[str, str], str] = gratuitous_arp
    read: Callable[[str], str] = lambda path: Path(path).read_text(encoding="ascii").strip()
    write: Callable[[str, str], None] = lambda path, value: Path(path).write_text(
        value + "\n", encoding="ascii")


def keep_secondaries(system: System, device: str) -> str:
    """Removing the first address of a subnet from an interface removes the other
    addresses of that subnet too, unless ``promote_secondaries`` is set: a VIP or
    management address leaving *device* must not take the others with it (on a VLAN
    sub-interface the kernel default is 0). "" or the error."""
    path = f"/proc/sys/net/ipv4/conf/{device}/promote_secondaries"
    try:
        if system.read(path) != "1":
            system.write(path, "1")
    except OSError as exc:
        return f"{device}: promote_secondaries: {exc}"
    return ""


#: Metric of the route an address puts on a VLAN sub-interface, above the one
#: of the physical interface (DHCP gives it 100, a static one 0... up to 1023).
VLAN_ROUTE_METRIC = 1024


def addr_add(address: str, device: str, vlan: int) -> list[str]:
    """``ip addr add`` of *address* (with its prefix) on *device*.

    On a VLAN sub-interface, the route of its prefix gets VLAN_ROUTE_METRIC.
    Seen on VMs: a VIP 172.20.63.240/20 on eth0.30, its prefix the nodes' own
    network, made a route there at metric 0, ahead of eth0's at 100: the
    holder then reached the other nodes through VLAN 30 from the VIP, and no
    longer heard them nor they it (two holders, no Raft quorum). The route of
    the physical interface stays first; on a VLAN of its own prefix, the
    address's route is the only one and the metric does not matter.
    """
    argv = ["ip", "addr", "add", address, "dev", device]
    return argv + ["metric", str(VLAN_ROUTE_METRIC)] if vlan else argv


#: What ``ip addr del`` says of an address that is no longer there.
GONE = ("Cannot assign", "not exist", "Address not found")


@dataclass
class VlanLinks:
    """VLAN sub-interfaces ``<interface>.<vlan>`` shared by the addresses on them
    (balance VIPs, management addresses): created for the first address, deleted
    after the last, and only when this node created it (one that existed stays).
    One per node, given to every host that puts addresses on a VLAN."""

    users: dict[str, set[str]] = field(default_factory=dict)  # device -> users
    created: set[str] = field(default_factory=set)  # devices this node created

    def acquire(self, system: System, interface: str, vlan: int, user: str) -> str:
        """*user* needs ``<interface>.<vlan>`` up: "" when it is, else the error."""
        device = f"{interface}.{vlan}"
        if len(device) > IFNAMSIZ:
            return f"{device}: an interface name has at most {IFNAMSIZ} characters"
        if not self.users.get(device):
            problem = system.run(["ip", "link", "add", "link", interface, "name", device,
                                  "type", "vlan", "id", str(vlan)], None)
            if problem and "exists" not in problem:
                return f"VLAN {vlan} on {interface}: {problem}"
            if not problem:
                self.created.add(device)
            problem = system.run(["ip", "link", "set", device, "up"], None)
            if problem:
                self._delete(system, device)
                return f"{device} up: {problem}"
        self.users.setdefault(device, set()).add(user)
        return ""

    def release(self, system: System, device: str, user: str) -> str:
        """*user* no longer needs *device*: deleted when it was the last and this
        node created it. "" or the error."""
        users = self.users.get(device, set())
        users.discard(user)
        if users:
            return ""
        self.users.pop(device, None)
        return self._delete(system, device)

    def adopt(self, device: str, user: str, created: bool) -> None:
        """A sub-interface a previous run left, with one of its users."""
        self.users.setdefault(device, set()).add(user)
        if created:
            self.created.add(device)

    def created_here(self, device: str) -> bool:
        return device in self.created

    def _delete(self, system: System, device: str) -> str:
        if device not in self.created:
            return ""
        self.created.discard(device)
        problem = system.run(["ip", "link", "del", device], None)
        return f"{device}: {problem}" if problem else ""


@dataclass
class _Held:
    plan: Plan


@dataclass
class BalanceHost:
    """The VIPs this node holds, and whether the kernel does what they say."""

    system: System | None = None
    available: bool = field(default=False)
    plans: list[Plan] = field(default_factory=list)
    error: str = ""
    _held: dict[str, _Held] = field(default_factory=dict)  # VIP address -> held
    _forwarding: dict[str, str] = field(default_factory=dict)  # device -> value before
    _applied: str | None = None
    _direct: bool = False  # the netdev table of direct return was applied
    served: list[Served] = field(default_factory=list)
    #: Called with :meth:`held` when it changed, to find them again after a crash.
    on_change: Callable[[list[dict]], None] | None = None
    #: VLAN sub-interfaces, shared with the management addresses of the node.
    links: VlanLinks = field(default_factory=VlanLinks)

    def __post_init__(self) -> None:
        if self.system is None:
            self.system = System()
            self.available = sys.platform.startswith("linux") and \
                shutil.which("ip") is not None and shutil.which("nft") is not None
        else:
            self.available = True

    def update(self, plans: list[Plan], served: list[Served] | None = None) -> None:
        """Hold exactly *plans* and reach this node's instance for *served*
        (direct return): VIPs added or removed, the tables replaced."""
        self.plans = sorted(plans, key=lambda p: p.address)
        self.served = sorted(served or [], key=lambda s: s.address)
        if not plans and not self.served and not self._held and self._applied is None:
            return  # nothing held, nothing ever applied: the host is left alone
        if not self.available:
            if (plans or self.served) and not self.error:
                self.error = "ip or nft is not available: no balance VIP is held"
                log.error("[BALANCE] %s", self.error)
            return
        errors: list[str] = []
        before = self.held()
        wanted = {p.address: p for p in self.plans}
        for address in [a for a in self._held if a not in wanted or
                        self._held[a].plan.device != wanted[a].device or
                        self._held[a].plan.vip != wanted[a].vip]:
            errors += self._release(self._held.pop(address))
        for address, plan in wanted.items():
            if address in self._held:
                self._held[address].plan = plan
                continue
            held, problems = self._take(plan)
            errors += problems
            if held is not None:
                self._held[address] = held
        errors += self._forward({p.device for p in self.plans if p.forwards})
        held_plans = [h.plan for h in self._held.values()]
        text = ruleset(held_plans, self.served)
        if any(p.mode == "dr" for p in held_plans) or self._direct:
            text += dr_ruleset(held_plans)  # in the same transaction
        if text != self._applied:
            problem = self.system.run(["nft", "-f", "-"], text)
            if problem:
                errors.append(f"nftables refused the rules: {problem}")
            else:
                self._applied = text
                self._direct = any(p.mode == "dr" for p in held_plans)
                for held in self._held.values():
                    plan = held.plan
                    log.info("[BALANCE] %s at %s:%d/%s -> %s", plan.service, plan.address,
                             plan.port, plan.protocol,
                             ", ".join(f"{a}:{p}" for a, p in plan.backends) or "no instance")
        error = "; ".join(errors)
        if error and error != self.error:
            log.error("[BALANCE] %s", error)
        self.error = error
        if self.on_change is not None and self.held() != before:
            self.on_change(self.held())

    def held(self) -> list[dict]:
        """The VIPs on the interfaces now, as saved in the state directory."""
        return [{"vip": h.plan.vip, "interface": h.plan.interface, "vlan": h.plan.vlan,
                 "created_link": bool(h.plan.vlan) and self.links.created_here(h.plan.device)}
                for _, h in sorted(self._held.items())]

    def adopt(self, saved: list[dict]) -> None:
        """VIPs a previous run left (it ended without releasing them): the next
        :meth:`update` keeps those still wanted and releases the others."""
        for item in saved:
            try:
                plan = Plan("(previous run)", str(item["vip"]), str(item["interface"]),
                            int(item.get("vlan", 0)), 0, "tcp")
            except (KeyError, TypeError, ValueError):
                continue
            if plan.address in self._held:
                continue
            self._held[plan.address] = _Held(plan)
            if plan.vlan:
                self.links.adopt(plan.device, _user(plan), bool(item.get("created_link")))

    def _take(self, plan: Plan) -> tuple[_Held | None, list[str]]:
        system = self.system
        held = _Held(plan)
        if plan.vlan:
            problem = self.links.acquire(system, plan.interface, plan.vlan, _user(plan))
            if problem:
                return None, [problem]
        errors = [e for e in [keep_secondaries(system, plan.device)] if e]
        problem = system.run(addr_add(plan.vip, plan.device, plan.vlan), None)
        if problem and "exists" not in problem:
            return None, self._release(held) + [f"VIP {plan.vip} on {plan.device}: {problem}"]
        log.warning("[BALANCE] %s: VIP %s held on %s", plan.service, plan.vip, plan.device)
        problem = system.arp(plan.device, plan.address)
        return held, errors + ([problem] if problem else [])

    def _release(self, held: _Held) -> list[str]:
        system, plan = self.system, held.plan
        errors = []
        problem = system.run(["ip", "addr", "del", plan.vip, "dev", plan.device], None)
        if problem and not any(gone in problem for gone in GONE):
            errors.append(f"VIP {plan.vip} off {plan.device}: {problem}")
        else:
            log.warning("[BALANCE] %s: VIP %s released from %s", plan.service, plan.vip,
                        plan.device)
        if plan.vlan:
            problem = self.links.release(system, plan.device, _user(plan))
            if problem:
                errors.append(problem)
        return errors

    def _forward(self, devices: set[str]) -> list[str]:
        """Forwarding on the VIP's interface while connections leave for other nodes;
        its previous value back when no longer needed."""
        errors = []
        for device in sorted(set(self._forwarding) - devices):
            try:
                self.system.write(_knob(device), self._forwarding.pop(device))
            except OSError:
                pass  # the VLAN sub-interface is gone with its knob
        for device in sorted(devices - set(self._forwarding)):
            try:
                before = self.system.read(_knob(device))
                if before != "1":
                    self.system.write(_knob(device), "1")
                self._forwarding[device] = before
            except OSError as exc:
                errors.append(f"forwarding on {device}: {exc}")
        return errors

    def stop(self) -> None:
        """Release every VIP and remove the table (the node stops)."""
        if self._held or self._applied:
            self.update([])


def _knob(device: str) -> str:
    return f"/proc/sys/net/ipv4/conf/{device}/forwarding"


def _user(plan: Plan) -> str:
    """A balance VIP among the users of a VLAN sub-interface."""
    return f"balance {plan.address}"
