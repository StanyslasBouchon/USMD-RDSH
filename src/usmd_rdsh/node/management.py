"""Management addresses of the USC and of the USD (extension, not in the drafts).

The authority may give the USC and the USD each one management address
(``config usc management-address``, ``config usd management-address``, with an
optional VLAN). Both are signed with the USD properties, as parameters
0x0016..0x001B [ARCH-02 9.2: unknown codes are ignored by earlier versions]:
the USD whose properties carry the USC's address is the one whose usc-operator
holds it.

The address always leads to the node allowed to change the cluster and its
nodes [ARCH 12.5]: the elected usd-operator holds the USD's, the elected
usc-operator the USC's. Every node computes the holder the same way, from the
table of operators the master replicates (Raft, Send_operators): among the
elected operators of the role that are Active, the smallest identifier. No
Raft round of its own: when the master elects another operator, or the holder
leaves Active, the address moves with the table.

The holder puts the address on its physical interface (the one of the balance
VIPs: ``system service-host balance-interface``, by default the interface
holding the node's address), or on ``<interface>.<vlan>``, and announces it by
gratuitous ARP. Linux only, with ``ip`` and CAP_NET_ADMIN / CAP_NET_RAW.
"""

from __future__ import annotations

import ipaddress
import logging
import shutil
import sys
from dataclasses import dataclass, field
from typing import Callable

from usmd_rdsh.node.balance import GONE, System, VlanLinks, addr_add, keep_secondaries

log = logging.getLogger("usmd_rdsh.management")

#: Parameter codes in the USD properties: (address, prefix length, VLAN) per scope.
CODES: dict[str, tuple[int, int, int]] = {
    "usd": (0x0016, 0x0017, 0x0018),
    "usc": (0x0019, 0x001A, 0x001B),
}
DEFAULT_PREFIX = 32


@dataclass(frozen=True, slots=True)
class Management:
    """One management address, as the authority signed it."""

    scope: str  # "usc" or "usd"
    address: str
    prefix: int = DEFAULT_PREFIX
    vlan: int = 0

    @property
    def cidr(self) -> str:
        return f"{self.address}/{self.prefix}"


def from_parameters(parameters: dict[int, int], scope: str) -> Management | None:
    """The management address of *scope* in the USD parameters, None when absent."""
    address_code, prefix_code, vlan_code = CODES[scope]
    value = parameters.get(address_code)
    if not value:
        return None
    return Management(scope, str(ipaddress.IPv4Address(value)),
                      parameters.get(prefix_code, DEFAULT_PREFIX), parameters.get(vlan_code, 0))


def to_parameters(cidr: str, vlan: int, scope: str) -> dict[int, int]:
    """``a.b.c.d/len`` and a VLAN as USD parameters ({} when *cidr* is empty)."""
    if not cidr:
        return {}
    interface = ipaddress.IPv4Interface(cidr if "/" in cidr else f"{cidr}/{DEFAULT_PREFIX}")
    address_code, prefix_code, vlan_code = CODES[scope]
    out = {address_code: int(interface.ip), prefix_code: interface.network.prefixlen}
    if vlan:
        out[vlan_code] = vlan
    return out


def check_cidr(value: str) -> str:
    """A management address: a usable IPv4 address with its prefix length (8..32)."""
    if not value:
        return ""
    try:
        interface = ipaddress.IPv4Interface(value if "/" in value else f"{value}/{DEFAULT_PREFIX}")
    except ValueError as exc:
        raise ValueError(f"'{value}' is not an IPv4 address with a prefix length") from exc
    ip, length = interface.ip, interface.network.prefixlen
    if not 8 <= length <= 32:
        raise ValueError("the prefix length of a management address is 8..32")
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved or \
            ip == interface.network.broadcast_address and length < 31 or \
            ip == interface.network.network_address and length < 31:
        raise ValueError(f"{ip} cannot be a management address")
    return f"{ip}/{length}"


@dataclass(frozen=True, slots=True)
class Plan:
    """A management address this node holds, and where."""

    scope: str
    cidr: str  # address/prefix
    interface: str
    vlan: int = 0

    @property
    def address(self) -> str:
        return self.cidr.partition("/")[0]

    @property
    def device(self) -> str:
        return f"{self.interface}.{self.vlan}" if self.vlan else self.interface


@dataclass
class ManagementHost:
    """The management addresses on this node's interfaces."""

    system: System | None = None
    available: bool = field(default=False)
    error: str = ""
    _held: dict[str, Plan] = field(default_factory=dict)  # scope -> held
    #: Called with :meth:`held` when it changed, to find them again after a crash.
    on_change: Callable[[list[dict]], None] | None = None
    #: VLAN sub-interfaces, shared with the balance VIPs of the node: one that a
    #: VIP still uses stays when the management address leaves it, and the reverse.
    links: VlanLinks = field(default_factory=VlanLinks)

    def __post_init__(self) -> None:
        if self.system is None:
            self.system = System()
            self.available = sys.platform.startswith("linux") and shutil.which("ip") is not None
        else:
            self.available = True

    @property
    def plans(self) -> list[Plan]:
        return [plan for _, plan in sorted(self._held.items())]

    def holds(self, scope: str) -> bool:
        return scope in self._held

    def update(self, plans: list[Plan]) -> None:
        """Hold exactly *plans*: the others released, the new ones taken."""
        wanted = {p.scope: p for p in plans}
        if not wanted and not self._held:
            return
        if not self.available:
            if wanted and not self.error:
                self.error = "ip is not available: no management address is held"
                log.error("[MANAGEMENT] %s", self.error)
            return
        before, errors = self.held(), []
        for scope in [s for s, plan in self._held.items() if wanted.get(s) != plan]:
            errors += self._release(self._held.pop(scope))
        for scope, plan in sorted(wanted.items()):
            if scope in self._held:
                continue
            taken, problems = self._take(plan)
            errors += problems
            if taken:
                self._held[scope] = plan
        error = "; ".join(errors)
        if error and error != self.error:
            log.error("[MANAGEMENT] %s", error)
        self.error = error
        if self.on_change is not None and self.held() != before:
            self.on_change(self.held())

    def held(self) -> list[dict]:
        """The addresses on the interfaces now, as saved in the state directory."""
        return [{"scope": s, "cidr": plan.cidr, "interface": plan.interface, "vlan": plan.vlan,
                 "created_link": bool(plan.vlan) and self.links.created_here(plan.device)}
                for s, plan in sorted(self._held.items())]

    def adopt(self, saved: list[dict]) -> None:
        """Addresses a previous run left: the next :meth:`update` keeps those
        still wanted and releases the others."""
        for item in saved:
            try:
                plan = Plan(str(item["scope"]), str(item["cidr"]), str(item["interface"]),
                            int(item.get("vlan", 0)))
            except (KeyError, TypeError, ValueError):
                continue
            if plan.scope in self._held:
                continue
            self._held[plan.scope] = plan
            if plan.vlan:
                self.links.adopt(plan.device, _user(plan), bool(item.get("created_link")))

    def stop(self) -> None:
        """Release every address (the node stops: the next operator takes it)."""
        if self._held:
            self.update([])

    def _take(self, plan: Plan) -> tuple[bool, list[str]]:
        """Whether the address is now held, and the errors."""
        system = self.system
        if plan.vlan:
            problem = self.links.acquire(system, plan.interface, plan.vlan, _user(plan))
            if problem:
                return False, [problem]
        errors = [e for e in [keep_secondaries(system, plan.device)] if e]
        problem = system.run(addr_add(plan.cidr, plan.device, plan.vlan), None)
        if problem and "exists" not in problem:
            return False, self._release(plan) + [
                f"{plan.scope.upper()} management address {plan.cidr} on {plan.device}: "
                f"{problem}"]
        log.warning("[MANAGEMENT] %s management address %s held on %s", plan.scope.upper(),
                    plan.cidr, plan.device)
        problem = system.arp(plan.device, plan.address)
        return True, errors + ([problem] if problem else [])

    def _release(self, plan: Plan) -> list[str]:
        system = self.system
        errors = []
        problem = system.run(["ip", "addr", "del", plan.cidr, "dev", plan.device], None)
        if problem and not any(gone in problem for gone in GONE):
            errors.append(f"{plan.scope.upper()} management address {plan.cidr} off "
                          f"{plan.device}: {problem}")
        else:
            log.warning("[MANAGEMENT] %s management address %s released from %s",
                        plan.scope.upper(), plan.cidr, plan.device)
        if plan.vlan:
            problem = self.links.release(system, plan.device, _user(plan))
            if problem:
                errors.append(problem)
        return errors


def _user(plan: Plan) -> str:
    """A management address among the users of a VLAN sub-interface."""
    return f"management {plan.scope}"
