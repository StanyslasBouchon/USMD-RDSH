"""The host the node runs on, in the MIBs a monitoring station already reads.

The node's agent replaces snmpd on the machine: it has to answer what snmpd
would, so that LibreNMS (or any NMS) graphs CPU, memory, volumes and
interfaces without knowing anything of USMD:

* IF-MIB: ``ifTable`` and ``ifXTable`` (64-bit counters, ifName, ifHighSpeed);
* IP-MIB: ``ipAddrTable`` (IPv4) and ``ipAddressTable`` (IPv4 and IPv6), and
  the neighbour (ARP/NDP) cache in ``ipNetToMediaTable`` (IPv4) and
  ``ipNetToPhysicalTable`` (both);
* BRIDGE-MIB and Q-BRIDGE-MIB: the forwarding database (FDB) of the Linux
  bridges, every bridge port numbered by its ifIndex;
* HOST-RESOURCES-MIB: hrSystem, hrStorage (memory, swap, volumes), hrDevice and
  hrProcessorTable;
* UCD-SNMP-MIB: memory, load averages and the raw CPU counters (systemStats);
* UCD-DISKIO-MIB: per-disk I/O counters.

The layout follows net-snmp's where the MIBs leave a choice (hrStorage indexes
1, 3, 6, 7, 8, 10 for memory, 31 and up for volumes; processors at 196608 and
up), because pollers know that layout. A volume or a disk keeps its index for
as long as the state directory lives (:class:`IndexMap`), so a graph never
jumps to another volume when one is mounted or unmounted.

Everything comes from psutil, with Linux's ``/sys`` and ``/proc`` for what
psutil does not say (interface type, administrative status, multicast), and
iproute2 (``ip -j neigh``, ``bridge -j fdb``) for the neighbour cache and the
FDB, with ``/proc/net/arp`` when iproute2 is missing. Each
group is read on its own: one that fails is left out, not the whole walk.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import platform
import shutil
import socket
import subprocess
import time
from collections import deque
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import psutil

from usmd_rdsh.snmp.ber import Value

log = logging.getLogger("usmd_rdsh.snmp")

MIB2 = (1, 3, 6, 1, 2, 1)
IF_NUMBER = MIB2 + (2, 1, 0)
IF_ENTRY = MIB2 + (2, 2, 1)
IP = MIB2 + (4,)
IP_ADDR_ENTRY = IP + (20, 1)
IP_ADDRESS_ENTRY = IP + (34, 1)
IP_ADDRESS_PREFIX_ORIGIN = IP + (32, 1, 5)
IP_NET_TO_MEDIA_ENTRY = IP + (22, 1)
IP_NET_TO_PHYSICAL_ENTRY = IP + (35, 1)
BRIDGE = MIB2 + (17,)
DOT1D_BASE = BRIDGE + (1,)
DOT1D_BASE_PORT_ENTRY = BRIDGE + (1, 4, 1)
DOT1D_TP_FDB_ENTRY = BRIDGE + (4, 3, 1)
DOT1Q_TP_FDB_ENTRY = BRIDGE + (7, 1, 2, 2, 1)
HR = MIB2 + (25,)
HR_SYSTEM = HR + (1,)
HR_STORAGE_TYPES = HR + (2, 1)
HR_MEMORY_SIZE = HR + (2, 2, 0)
HR_STORAGE_ENTRY = HR + (2, 3, 1)
HR_DEVICE_TYPES = HR + (3, 1)
HR_DEVICE_ENTRY = HR + (3, 2, 1)
HR_PROCESSOR_ENTRY = HR + (3, 3, 1)
IF_X_ENTRY = MIB2 + (31, 1, 1, 1)
UCD = (1, 3, 6, 1, 4, 1, 2021)
UCD_MEMORY = UCD + (4,)
UCD_LA_ENTRY = UCD + (10, 1)
UCD_SYSTEM_STATS = UCD + (11,)
UCD_DISKIO_ENTRY = UCD + (13, 15, 1, 1)

INT32_MAX = 2**31 - 1
#: hrStorageType of a volume, by file system.
_NETWORK_FS = {"nfs", "nfs4", "cifs", "smbfs", "smb3", "fuse.sshfs", "afs", "9p"}
_RAM_FS = {"tmpfs", "ramfs", "devtmpfs"}
#: net-snmp's hrDeviceIndex of the first processor (hrDeviceProcessor << 16).
FIRST_PROCESSOR = 196608
FIRST_VOLUME = 31

# ifType (IANAifType-MIB).
OTHER, ETHERNET, LOOPBACK, WIFI, TUNNEL, VLAN, LAG, BRIDGE = 1, 6, 24, 71, 131, 135, 161, 209
#: /sys/class/net/<if>/type (ARPHRD_*) to ifType.
_ARPHRD = {1: ETHERNET, 772: LOOPBACK, 768: TUNNEL, 776: TUNNEL, 778: TUNNEL, 65534: TUNNEL,
           801: WIFI, 803: WIFI}
#: /sys/class/net/<if>/operstate to ifOperStatus.
_OPERSTATE = {"up": 1, "down": 2, "testing": 3, "dormant": 5, "notpresent": 6,
              "lowerlayerdown": 7}
IFF_UP, IFF_RUNNING, IFF_PROMISC = 0x1, 0x40, 0x100

SYS_NET = Path("/sys/class/net")
#: ip neigh states to ipNetToPhysicalState (IP-MIB).
_NEIGH_STATE = {"REACHABLE": 1, "STALE": 2, "DELAY": 3, "PROBE": 4, "FAILED": 5,
                "INCOMPLETE": 7, "PERMANENT": 1, "NOARP": 1}
#: dot1dTpFdbStatus.
FDB_LEARNED, FDB_SELF, FDB_MGMT = 3, 4, 5
COMMAND_TIMEOUT = 3.0


def _json_command(*argv: str) -> list | None:
    """The JSON an iproute2 command prints, or None when it cannot run."""
    if shutil.which(argv[0]) is None:
        return None
    try:
        done = subprocess.run(argv, capture_output=True, timeout=COMMAND_TIMEOUT, check=True)
        data = json.loads(done.stdout or b"[]")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return data if isinstance(data, list) else None


def _mac(text: str | None) -> bytes:
    try:
        value = bytes.fromhex((text or "").replace(":", "").replace("-", ""))
    except ValueError:
        return b""
    return value if len(value) == 6 else b""


def _c32(value: int) -> Value:
    """A Counter32 that wraps, as a 32-bit counter does."""
    return Value.counter(int(value) & 0xFFFFFFFF)


def _c64(value: int) -> Value:
    return Value(0x46, int(value) & 0xFFFFFFFFFFFFFFFF)


def _int32(value: float) -> Value:
    return Value.integer(max(0, min(INT32_MAX, int(value))))


def _read(path: Path, default: str = "") -> str:
    try:
        return path.read_text(encoding="ascii", errors="replace").strip()
    except OSError:
        return default


def _read_int(path: Path, default: int | None = None) -> int | None:
    text = _read(path)
    try:
        return int(text, 0)
    except ValueError:
        return default


class IndexMap:
    """Indexes that stay with their name across restarts: volumes, disks.

    Held in ``snmp-index.json`` of the state directory when there is one; a
    name never seen gets the next free index, and a name gone keeps its index
    so that it comes back under it.
    """

    FILE = "snmp-index.json"

    def __init__(self, state: Any = None) -> None:
        self._state = state
        self._maps: dict[str, dict[str, int]] = {}
        if state is not None:
            try:
                data = state.read_json(self.FILE, default=None) or {}
                self._maps = {k: {n: int(i) for n, i in v.items()}
                              for k, v in data.get("maps", {}).items()}
            except Exception as exc:  # pylint: disable=broad-except
                log.warning("[SNMP] %s unreadable, indexes start again: %s", self.FILE, exc)

    def index(self, kind: str, name: str, first: int) -> int:
        known = self._maps.setdefault(kind, {})
        if name not in known:
            known[name] = max([first - 1, *known.values()]) + 1
            self._save()
        return known[name]

    def _save(self) -> None:
        if self._state is None:
            return
        try:
            self._state.write_json({"version": 1, "maps": self._maps}, self.FILE)
        except Exception as exc:  # pylint: disable=broad-except
            log.warning("[SNMP] %s not saved: %s", self.FILE, exc)


class CpuSampler:
    """hrProcessorLoad: the busy share of each processor over the last minute.

    A sample is taken at each refresh of the host (every few seconds); the load compares the latest with the newest sample at least a minute
    old (or the oldest there is, or the counters since boot).
    """

    WINDOW = 60.0

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._samples: deque[tuple[float, list[Any], Any]] = deque()

    def sample(self) -> None:
        now = self._clock()
        self._samples.append((now, psutil.cpu_times(percpu=True), psutil.cpu_times()))
        while len(self._samples) > 2 and now - self._samples[1][0] >= self.WINDOW:
            self._samples.popleft()

    def _reference(self) -> tuple[list[Any] | None, Any]:
        if len(self._samples) < 2:
            return None, None
        now = self._samples[-1][0]
        base = self._samples[0]
        for sample in self._samples:
            if now - sample[0] >= self.WINDOW:
                base = sample
        return base[1], base[2]

    @staticmethod
    def _busy(now: Any, before: Any) -> float:
        def idle(t: Any) -> float:
            return t.idle + getattr(t, "iowait", 0.0)

        total = sum(now) - (sum(before) if before is not None else 0.0)
        idle_part = idle(now) - (idle(before) if before is not None else 0.0)
        if total <= 0:
            return 0.0
        return max(0.0, min(100.0, 100.0 * (1.0 - idle_part / total)))

    def loads(self) -> list[int]:
        if not self._samples:
            self.sample()
        _, per_now, _ = self._samples[-1]
        per_before, _ = self._reference()
        return [round(self._busy(now, per_before[i] if per_before and i < len(per_before)
                                 else None)) for i, now in enumerate(per_now)]

    def overall(self) -> tuple[float, float, float]:
        """(user, system, idle) percent over the same window, for ssCpu*."""
        if not self._samples:
            self.sample()
        _, _, now = self._samples[-1]
        _, before = self._reference()

        def delta(name: str) -> float:
            return getattr(now, name, 0.0) - (getattr(before, name, 0.0) if before else 0.0)

        total = sum(now) - (sum(before) if before is not None else 0.0)
        if total <= 0:
            return 0.0, 0.0, 100.0
        return (100.0 * (delta("user") + delta("nice")) / total,
                100.0 * delta("system") / total, 100.0 * delta("idle") / total)


class Host:
    """Reads the host for one snapshot; holds what must outlive a snapshot
    (stable indexes, the CPU samples, when each interface last changed)."""

    def __init__(self, state: Any = None, *, sys_net: Path = SYS_NET) -> None:
        self.indexes = IndexMap(state)
        self.cpu = CpuSampler()
        self.sys_net = sys_net
        self._oper: dict[int, tuple[int, float]] = {}
        self._agent_started = time.time()
        self._fragment: dict | None = None
        self.refreshed = 0.0
        #: Set by the agent while its task refreshes the fragment in a thread.
        self.background = False

    def refresh(self) -> dict:
        """Read every group into a new fragment, swapped in whole.

        The agent runs this in a thread every few seconds: a volume that hangs
        (an NFS server gone) holds up that thread, never the node's event loop
        nor a request, which is answered from the last fragment."""
        pairs: dict = {}
        self.cpu.sample()
        for name, group in (("IF-MIB", self._interfaces), ("IP-MIB", self._ip),
                            ("ARP/NDP", self._neighbours), ("FDB", self._fdb),
                            ("hrSystem", self._hr_system), ("hrStorage", self._hr_storage),
                            ("hrDevice", self._hr_devices), ("UCD memory", self._ucd_memory),
                            ("UCD load", self._ucd_load), ("UCD systemStats", self._ucd_stats),
                            ("UCD-DISKIO-MIB", self._ucd_diskio)):
            try:
                group(pairs)
            except Exception as exc:  # pylint: disable=broad-except
                log.debug("[SNMP] %s left out of the snapshot: %s", name, exc)
        self._fragment = pairs
        self.refreshed = time.monotonic()
        return pairs

    def fill(self, pairs: dict, agent_started: float) -> None:
        """Add the host's instances to a snapshot: the last fragment the
        background refresh made (none for the instant before its first one),
        or a fresh read when nothing refreshes it in the background."""
        self._agent_started = agent_started
        if not self.background and (self._fragment is None
                                    or time.monotonic() - self.refreshed > 1.0):
            self.refresh()
        pairs.update(self._fragment or {})

    # -- interfaces --------------------------------------------------------

    def _if_type(self, name: str) -> int:
        base = self.sys_net / name
        if (base / "wireless").exists() or (base / "phy80211").exists():
            return WIFI
        if (base / "bridge").exists():
            return BRIDGE
        if (base / "bonding").exists():
            return LAG
        if Path("/proc/net/vlan", name).exists():
            return VLAN
        arphrd = _read_int(base / "type")
        if arphrd is not None:
            return _ARPHRD.get(arphrd, OTHER)
        lowered = name.lower()
        if lowered.startswith("lo") or "loopback" in lowered:
            return LOOPBACK
        return ETHERNET

    def _status(self, name: str, isup: bool) -> tuple[int, int, bool]:
        """(ifAdminStatus, ifOperStatus, promiscuous)."""
        base = self.sys_net / name
        flags = _read_int(base / "flags")
        if flags is None:
            return (1 if isup else 2), (1 if isup else 2), False
        admin = 1 if flags & IFF_UP else 2
        state = _read(base / "operstate", "unknown")
        if state in _OPERSTATE:
            oper = _OPERSTATE[state]
        else:  # 'unknown': loopback and tunnels say nothing; their carrier does
            carrier = _read_int(base / "carrier")
            oper = 1 if flags & IFF_UP and (carrier or flags & IFF_RUNNING) else 2
        return admin, oper, bool(flags & IFF_PROMISC)

    def _last_change(self, index: int, oper: int) -> int:
        """ifLastChange: sysUpTime when the operational status last changed."""
        now = time.time()
        known = self._oper.get(index)
        if known is None:
            self._oper[index] = (oper, self._agent_started)
        elif known[0] != oper:
            self._oper[index] = (oper, now)
        return max(0, int((self._oper[index][1] - self._agent_started) * 100))

    def _interfaces(self, pairs: dict) -> None:
        stats = psutil.net_if_stats()
        counters = psutil.net_io_counters(pernic=True)
        addrs = psutil.net_if_addrs()
        try:
            indexes = {name: index for index, name in socket.if_nameindex()}
        except (OSError, AttributeError):
            indexes = {}
        names = sorted(set(stats) | set(counters), key=lambda n: (indexes.get(n, 1 << 30), n))
        next_free = max(indexes.values(), default=0) + 1
        count = 0
        for name in names:
            index = indexes.get(name)
            if index is None:  # a name the OS does not number (Windows aliases)
                index = self.indexes.index("interface", name, max(next_free, 1000))
            count += 1
            st = stats.get(name)
            io = counters.get(name)
            isup = bool(st and st.isup)
            admin, oper, promiscuous = self._status(name, isup)
            speed = (st.speed if st and st.speed else 0)  # Mb/s
            mac = b""
            for a in addrs.get(name, []):
                if a.family == psutil.AF_LINK and a.address:
                    try:
                        mac = bytes.fromhex(a.address.replace(":", "").replace("-", ""))
                    except ValueError:
                        mac = b""
            stats_dir = self.sys_net / name / "statistics"
            multicast_in = _read_int(stats_dir / "multicast", 0) or 0
            rx_packets = io.packets_recv if io else 0
            tx_packets = io.packets_sent if io else 0
            ucast_in = max(0, rx_packets - multicast_in)
            e = IF_ENTRY
            pairs[e + (1, index)] = Value.integer(index)
            pairs[e + (2, index)] = Value.string(name)
            pairs[e + (3, index)] = Value.integer(self._if_type(name))
            pairs[e + (4, index)] = Value.integer(st.mtu if st else 0)
            pairs[e + (5, index)] = Value.gauge(min(0xFFFFFFFF, speed * 1_000_000))
            pairs[e + (6, index)] = Value.string(mac)
            pairs[e + (7, index)] = Value.integer(admin)
            pairs[e + (8, index)] = Value.integer(oper)
            pairs[e + (9, index)] = Value.ticks(self._last_change(index, oper) & 0xFFFFFFFF)
            pairs[e + (10, index)] = _c32(io.bytes_recv if io else 0)
            pairs[e + (11, index)] = _c32(ucast_in)
            pairs[e + (13, index)] = _c32(io.dropin if io else 0)
            pairs[e + (14, index)] = _c32(io.errin if io else 0)
            pairs[e + (15, index)] = _c32(0)
            pairs[e + (16, index)] = _c32(io.bytes_sent if io else 0)
            pairs[e + (17, index)] = _c32(tx_packets)
            pairs[e + (19, index)] = _c32(io.dropout if io else 0)
            pairs[e + (20, index)] = _c32(io.errout if io else 0)
            x = IF_X_ENTRY
            pairs[x + (1, index)] = Value.string(name)
            pairs[x + (2, index)] = _c32(multicast_in)
            pairs[x + (3, index)] = _c32(0)
            pairs[x + (4, index)] = _c32(0)
            pairs[x + (5, index)] = _c32(0)
            pairs[x + (6, index)] = _c64(io.bytes_recv if io else 0)
            pairs[x + (7, index)] = _c64(ucast_in)
            pairs[x + (8, index)] = _c64(multicast_in)
            pairs[x + (9, index)] = _c64(0)
            pairs[x + (10, index)] = _c64(io.bytes_sent if io else 0)
            pairs[x + (11, index)] = _c64(tx_packets)
            pairs[x + (12, index)] = _c64(0)
            pairs[x + (13, index)] = _c64(0)
            pairs[x + (14, index)] = Value.integer(2)  # linkUpDownTrapEnable: disabled
            pairs[x + (15, index)] = Value.gauge(speed)
            pairs[x + (16, index)] = Value.truth(promiscuous)
            pairs[x + (17, index)] = Value.truth(self._if_type(name) in (ETHERNET, WIFI))
            pairs[x + (18, index)] = Value.string(_read(self.sys_net / name / "ifalias"))
            pairs[x + (19, index)] = Value.ticks(0)
        pairs[IF_NUMBER] = Value.integer(count)

    # -- IP addresses ------------------------------------------------------

    def _ip(self, pairs: dict) -> None:
        try:
            indexes = {name: index for index, name in socket.if_nameindex()}
        except (OSError, AttributeError):
            indexes = {}
        forwarding = _read_int(Path("/proc/sys/net/ipv4/ip_forward"))
        if forwarding is not None:
            pairs[IP + (1, 0)] = Value.integer(1 if forwarding else 2)
        pairs[IP + (2, 0)] = Value.integer(64)
        for name, addrs in psutil.net_if_addrs().items():
            index = indexes.get(name) or self.indexes.index("interface", name, 1000)
            for a in addrs:
                try:
                    self._one_address(pairs, index, a)
                except ValueError as exc:  # one odd address, not the table
                    log.debug("[SNMP] %s %s left out of IP-MIB: %s", name, a.address, exc)

    def _one_address(self, pairs: dict, index: int, a: Any) -> None:
        """One address in ipAddrTable (IPv4) and ipAddressTable (both)."""
        if a.family == socket.AF_INET and a.address:
            address = ipaddress.IPv4Address(a.address)
            netmask = a.netmask or "255.255.255.255"
            arcs = tuple(address.packed)
            pairs[IP_ADDR_ENTRY + (1,) + arcs] = Value.ip(a.address)
            pairs[IP_ADDR_ENTRY + (2,) + arcs] = Value.integer(index)
            pairs[IP_ADDR_ENTRY + (3,) + arcs] = Value.ip(netmask)
            pairs[IP_ADDR_ENTRY + (4,) + arcs] = Value.integer(1)
            pairs[IP_ADDR_ENTRY + (5,) + arcs] = Value.integer(65535)
            prefix = ipaddress.IPv4Network(f"0.0.0.0/{netmask}").prefixlen
            self._ip_address(pairs, index, 1, address.packed, prefix)
        elif a.family == socket.AF_INET6 and a.address:
            text = a.address.split("%")[0]
            address6 = ipaddress.IPv6Address(text)
            self._ip_address(pairs, index, 2, address6.packed, _prefix6(a.netmask))

    @staticmethod
    def _ip_address(pairs: dict, if_index: int, kind: int, packed: bytes, prefix: int) -> None:
        """ipAddressTable, indexed by InetAddressType and InetAddress."""
        index = (kind, len(packed)) + tuple(packed)
        e = IP_ADDRESS_ENTRY
        network = bytearray(packed)
        for bit in range(prefix, len(packed) * 8):
            network[bit // 8] &= ~(0x80 >> (bit % 8)) & 0xFF
        pairs[e + (3,) + index] = Value.integer(if_index)
        pairs[e + (4,) + index] = Value.integer(1)  # unicast
        pairs[e + (5,) + index] = Value.oid(
            IP_ADDRESS_PREFIX_ORIGIN + (if_index, kind, len(packed)) + tuple(network) + (prefix,))
        pairs[e + (6,) + index] = Value.integer(1)  # origin: other
        pairs[e + (7,) + index] = Value.integer(1)  # status: preferred
        pairs[e + (10,) + index] = Value.integer(1)  # rowStatus: active
        pairs[e + (11,) + index] = Value.integer(2)  # storageType: volatile

    # -- neighbours (ARP / NDP) --------------------------------------------

    def neighbours(self) -> list[tuple[str, str, bytes, str]]:
        """(interface, address, MAC, state) of the neighbour cache."""
        data = _json_command("ip", "-j", "neigh", "show")
        if data is not None:
            out = []
            for entry in data:
                state = (entry.get("state") or ["NONE"])[0]
                out.append((entry.get("dev", ""), entry.get("dst", ""),
                            _mac(entry.get("lladdr")), state))
            return out
        out = []
        lines = _read(Path("/proc/net/arp")).splitlines()[1:]
        for line in lines:  # IP, HW type, Flags, HW address, Mask, Device
            cols = line.split()
            if len(cols) >= 6:
                flags = int(cols[2], 16)
                state = "PERMANENT" if flags & 0x4 else "REACHABLE" if flags & 0x2 else "INCOMPLETE"
                out.append((cols[5], cols[0], _mac(cols[3]), state))
        return out

    def _neighbours(self, pairs: dict) -> None:
        indexes = _if_indexes()
        for dev, address, mac, state in self.neighbours():
            index = indexes.get(dev)
            if index is None or not address:
                continue
            try:
                ip = ipaddress.ip_address(address.split("%")[0])
            except ValueError:
                continue
            kind = 1 if ip.version == 4 else 2
            static = state in ("PERMANENT", "NOARP")
            invalid = state in ("FAILED", "INCOMPLETE") or not mac
            row = (index, kind, len(ip.packed)) + tuple(ip.packed)
            e = IP_NET_TO_PHYSICAL_ENTRY
            pairs[e + (4,) + row] = Value.string(mac)
            pairs[e + (5,) + row] = Value.ticks(0)
            pairs[e + (6,) + row] = Value.integer(2 if invalid else 4 if static else 3)
            pairs[e + (7,) + row] = Value.integer(_NEIGH_STATE.get(state, 6))
            pairs[e + (8,) + row] = Value.integer(1)  # active
            if kind == 1 and not invalid:
                media = (index,) + tuple(ip.packed)
                m = IP_NET_TO_MEDIA_ENTRY
                pairs[m + (1,) + media] = Value.integer(index)
                pairs[m + (2,) + media] = Value.string(mac)
                pairs[m + (3,) + media] = Value.ip(str(ip))
                pairs[m + (4,) + media] = Value.integer(4 if static else 3)

    # -- bridges: the FDB --------------------------------------------------

    def fdb(self) -> list[tuple[str, str, bytes, int | None, int]]:
        """(bridge, port, MAC, VLAN, dot1dTpFdbStatus) of every bridge's FDB.

        Only entries a bridge holds (``master``); a NIC's own multicast list
        (``self`` without a master) is not a forwarding database."""
        data = _json_command("bridge", "-j", "fdb", "show")
        out = []
        for entry in data or []:
            bridge, port = entry.get("master"), entry.get("ifname")
            mac = _mac(entry.get("mac"))
            if not bridge or not port or not mac:
                continue
            permanent = entry.get("state") == "permanent"
            status = FDB_SELF if permanent and port == bridge else \
                FDB_MGMT if permanent else FDB_LEARNED
            out.append((bridge, port, mac, entry.get("vlan"), status))
        return out

    def _fdb(self, pairs: dict) -> None:
        indexes = _if_indexes()
        bridges = sorted(n for n in indexes if (self.sys_net / n / "bridge").exists())
        if not bridges:
            return
        ports = {}
        for bridge in bridges:
            try:
                members = sorted(p.name for p in (self.sys_net / bridge / "brif").iterdir())
            except OSError:
                members = []
            for member in members:
                if member in indexes:
                    ports[indexes[member]] = member
        first = bridges[0]
        address = _mac(_read(self.sys_net / first / "address"))
        pairs[DOT1D_BASE + (1, 0)] = Value.string(address)
        pairs[DOT1D_BASE + (2, 0)] = Value.integer(len(ports))
        pairs[DOT1D_BASE + (3, 0)] = Value.integer(2)  # transparent-only
        for index in ports:  # dot1dBasePort is the ifIndex: unique across bridges
            pairs[DOT1D_BASE_PORT_ENTRY + (1, index)] = Value.integer(index)
            pairs[DOT1D_BASE_PORT_ENTRY + (2, index)] = Value.integer(index)
        for _bridge, port, mac, vlan, status in self.fdb():
            index = indexes.get(port)
            if index is None:
                continue
            # The bridge's own address is on no port: dot1dTpFdbPort 0.
            port_no = 0 if index not in ports else index
            row = tuple(mac)
            d = DOT1D_TP_FDB_ENTRY
            known = pairs.get(d + (3,) + row)
            if known is None or (known.value != FDB_LEARNED and status == FDB_LEARNED):
                pairs[d + (1,) + row] = Value.string(mac)
                pairs[d + (2,) + row] = Value.integer(port_no)
                pairs[d + (3,) + row] = Value.integer(status)
            if vlan:
                q = DOT1Q_TP_FDB_ENTRY
                pairs[q + (2, int(vlan)) + row] = Value.integer(port_no)
                pairs[q + (3, int(vlan)) + row] = Value.integer(status)

    # -- HOST-RESOURCES-MIB ------------------------------------------------

    def _hr_system(self, pairs: dict) -> None:
        boot = psutil.boot_time()
        pairs[HR_SYSTEM + (1, 0)] = Value.ticks(int((time.time() - boot) * 100) & 0xFFFFFFFF)
        pairs[HR_SYSTEM + (2, 0)] = Value.string(date_and_time(datetime.now().astimezone()))
        pairs[HR_SYSTEM + (5, 0)] = Value.gauge(len(psutil.users()))
        pairs[HR_SYSTEM + (6, 0)] = Value.gauge(len(psutil.pids()))
        pid_max = _read_int(Path("/proc/sys/kernel/pid_max"), 0) or 0
        pairs[HR_SYSTEM + (7, 0)] = _int32(pid_max)

    def _storage(self, pairs: dict, index: int, kind: int, descr: str, unit: int,
                 size: int, used: int) -> None:
        while size // unit > INT32_MAX:
            unit *= 2
        e = HR_STORAGE_ENTRY
        pairs[e + (1, index)] = Value.integer(index)
        pairs[e + (2, index)] = Value.oid(HR_STORAGE_TYPES + (kind,))
        pairs[e + (3, index)] = Value.string(descr)
        pairs[e + (4, index)] = Value.integer(unit)
        pairs[e + (5, index)] = _int32(size // unit)
        pairs[e + (6, index)] = _int32(used // unit)
        pairs[e + (7, index)] = Value.counter(0)

    def _hr_storage(self, pairs: dict) -> None:
        vm = psutil.virtual_memory()
        swap = psutil.swap_memory()
        pairs[HR_MEMORY_SIZE] = _int32(vm.total // 1024)
        free = getattr(vm, "free", vm.available)
        self._storage(pairs, 1, 2, "Physical memory", 1024, vm.total, vm.total - free)
        self._storage(pairs, 3, 3, "Virtual memory", 1024, vm.total + swap.total,
                      vm.total - free + swap.used)
        if hasattr(vm, "buffers"):
            self._storage(pairs, 6, 1, "Memory buffers", 1024, vm.total, vm.buffers)
        if hasattr(vm, "cached"):
            self._storage(pairs, 7, 1, "Cached memory", 1024, vm.total, vm.cached)
        if hasattr(vm, "shared"):
            self._storage(pairs, 8, 1, "Shared memory", 1024, vm.total, vm.shared)
        self._storage(pairs, 10, 3, "Swap space", 1024, swap.total, swap.used)
        seen = set()
        # The shortest mount point first: a device mounted again elsewhere (a
        # bind mount, docker's /var/lib/docker) is the same volume, shown once.
        for part in sorted(psutil.disk_partitions(all=False),
                           key=lambda p: (len(p.mountpoint), p.mountpoint)):
            key = part.device or part.mountpoint
            if key in seen or part.mountpoint in seen:
                continue
            seen.update((key, part.mountpoint))
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except OSError:
                continue  # an empty drive, a mount gone between the two calls
            fstype = (part.fstype or "").lower()
            kind = 10 if fstype in _NETWORK_FS else 8 if fstype in _RAM_FS else \
                5 if "removable" in (part.opts or "") or fstype == "cdrom" else 4
            try:
                unit = os.statvfs(part.mountpoint).f_frsize or 4096  # type: ignore[attr-defined]
            except (AttributeError, OSError):
                unit = 4096
            index = self.indexes.index("volume", part.mountpoint, FIRST_VOLUME)
            self._storage(pairs, index, kind, part.mountpoint, unit, usage.total, usage.used)

    def _hr_devices(self, pairs: dict) -> None:
        loads = self.cpu.loads()
        model = cpu_model()
        for n, load in enumerate(loads):
            index = FIRST_PROCESSOR + n
            e = HR_DEVICE_ENTRY
            pairs[e + (1, index)] = Value.integer(index)
            pairs[e + (2, index)] = Value.oid(HR_DEVICE_TYPES + (3,))  # hrDeviceProcessor
            pairs[e + (3, index)] = Value.string(model)
            pairs[e + (4, index)] = Value.oid((0, 0))
            pairs[e + (5, index)] = Value.integer(2)  # running
            pairs[e + (6, index)] = Value.counter(0)
            pairs[HR_PROCESSOR_ENTRY + (1, index)] = Value.oid((0, 0))
            pairs[HR_PROCESSOR_ENTRY + (2, index)] = Value.integer(load)

    # -- UCD-SNMP-MIB ------------------------------------------------------

    def _ucd_memory(self, pairs: dict) -> None:
        vm, swap = psutil.virtual_memory(), psutil.swap_memory()
        kb = 1024
        free = getattr(vm, "free", vm.available)
        values = {
            3: swap.total // kb, 4: swap.free // kb, 5: vm.total // kb, 6: free // kb,
            11: (free + swap.free) // kb, 12: 16000, 13: getattr(vm, "shared", 0) // kb,
            14: getattr(vm, "buffers", 0) // kb, 15: getattr(vm, "cached", 0) // kb,
        }
        pairs[UCD_MEMORY + (1, 0)] = Value.integer(0)
        pairs[UCD_MEMORY + (2, 0)] = Value.string("swap")
        for arc, value in values.items():
            pairs[UCD_MEMORY + (arc, 0)] = _int32(value)
            # memTotalSwapX (18) .. memCachedX (26): the same, 64 bits wide.
        for arc, x_arc in ((3, 18), (4, 19), (5, 20), (6, 21), (11, 22), (12, 23), (13, 24),
                           (14, 25), (15, 26)):
            pairs[UCD_MEMORY + (x_arc, 0)] = _c64(values[arc])
        pairs[UCD_MEMORY + (27, 0)] = _int32(vm.available // kb)  # memSysAvail
        pairs[UCD_MEMORY + (100, 0)] = Value.integer(1 if swap.total and swap.free < 16000 * kb
                                                     else 0)
        pairs[UCD_MEMORY + (101, 0)] = Value.string(
            "Running out of swap space" if swap.total and swap.free < 16000 * kb else "")

    def _ucd_load(self, pairs: dict) -> None:
        for n, (name, load) in enumerate(zip(("Load-1", "Load-5", "Load-15"),
                                             psutil.getloadavg()), start=1):
            e = UCD_LA_ENTRY
            pairs[e + (1, n)] = Value.integer(n)
            pairs[e + (2, n)] = Value.string(name)
            pairs[e + (3, n)] = Value.string(f"{load:.2f}")
            pairs[e + (4, n)] = Value.string("12.00")
            pairs[e + (5, n)] = _int32(load * 100)
            pairs[e + (100, n)] = Value.integer(0)
            pairs[e + (101, n)] = Value.string("")

    def _ucd_stats(self, pairs: dict) -> None:
        times = psutil.cpu_times()
        stats = psutil.cpu_stats()
        swap = psutil.swap_memory()
        try:
            disk = psutil.disk_io_counters(perdisk=False)
        except (RuntimeError, OSError):
            disk = None
        user, system, idle = self.cpu.overall()
        s = UCD_SYSTEM_STATS

        def ticks(name: str) -> Value:
            return _c32(int(getattr(times, name, 0.0) * 100))

        pairs[s + (1, 0)] = Value.integer(1)
        pairs[s + (2, 0)] = Value.string("systemStats")
        for arc in (3, 4, 5, 6):  # ssSwapIn/Out, ssIOSent/Receive: rates, not kept
            pairs[s + (arc, 0)] = Value.integer(0)
        pairs[s + (7, 0)] = Value.integer(0)
        pairs[s + (8, 0)] = Value.integer(0)
        pairs[s + (9, 0)] = Value.integer(round(user))
        pairs[s + (10, 0)] = Value.integer(round(system))
        pairs[s + (11, 0)] = Value.integer(round(idle))
        pairs[s + (50, 0)] = ticks("user")
        pairs[s + (51, 0)] = ticks("nice")
        pairs[s + (52, 0)] = ticks("system")
        pairs[s + (53, 0)] = ticks("idle")
        pairs[s + (54, 0)] = ticks("iowait")
        pairs[s + (56, 0)] = ticks("irq")
        pairs[s + (57, 0)] = _c32((disk.write_bytes // 1024) if disk else 0)
        pairs[s + (58, 0)] = _c32((disk.read_bytes // 1024) if disk else 0)
        pairs[s + (59, 0)] = _c32(stats.interrupts)
        pairs[s + (60, 0)] = _c32(stats.ctx_switches)
        pairs[s + (61, 0)] = ticks("softirq")
        pairs[s + (62, 0)] = _c32(getattr(swap, "sin", 0) // 4096)
        pairs[s + (63, 0)] = _c32(getattr(swap, "sout", 0) // 4096)
        pairs[s + (64, 0)] = ticks("steal")
        pairs[s + (65, 0)] = ticks("guest")
        pairs[s + (66, 0)] = ticks("guest_nice")

    def _ucd_diskio(self, pairs: dict) -> None:
        disks = psutil.disk_io_counters(perdisk=True) or {}
        for name in sorted(disks):
            io = disks[name]
            if name.startswith(("ram", "loop")) and not io.read_count and not io.write_count:
                continue  # the kernel's idle RAM disks and loop devices
            index = self.indexes.index("disk", name, 1)
            e = UCD_DISKIO_ENTRY
            pairs[e + (1, index)] = Value.integer(index)
            pairs[e + (2, index)] = Value.string(name)
            pairs[e + (3, index)] = _c32(io.read_bytes)
            pairs[e + (4, index)] = _c32(io.write_bytes)
            pairs[e + (5, index)] = _c32(io.read_count)
            pairs[e + (6, index)] = _c32(io.write_count)
            pairs[e + (12, index)] = _c64(io.read_bytes)
            pairs[e + (13, index)] = _c64(io.write_bytes)


def _if_indexes() -> dict[str, int]:
    try:
        return {name: index for index, name in socket.if_nameindex()}
    except (OSError, AttributeError):
        return {}


def _prefix6(netmask: str | None) -> int:
    """The prefix length of an IPv6 netmask as psutil gives it (ffff:ffff:: or 64)."""
    if not netmask:
        return 128
    if netmask.isdigit():
        return int(netmask)
    return int(ipaddress.IPv6Address(netmask)).bit_count()


def date_and_time(when: datetime) -> bytes:
    """A DateAndTime (SNMPv2-TC) of 11 octets, with the UTC offset."""
    offset = when.utcoffset()
    minutes = int(offset.total_seconds() // 60) if offset is not None else 0
    sign = b"+" if minutes >= 0 else b"-"
    minutes = abs(minutes)
    return (when.year.to_bytes(2, "big") + bytes([when.month, when.day, when.hour, when.minute,
                                                   when.second, when.microsecond // 100000])
            + sign + bytes([minutes // 60, minutes % 60]))


def cpu_model() -> str:
    """The processor's name: /proc/cpuinfo on Linux, the platform's elsewhere."""
    for line in _read(Path("/proc/cpuinfo")).splitlines():
        key, _, value = line.partition(":")
        if key.strip() in ("model name", "Model", "Hardware") and value.strip():
            return value.strip()
    return platform.processor() or platform.machine() or "processor"
