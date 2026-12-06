"""Balance VIPs: one address for a whole service, owner elected by the master (extension)."""
# pylint: disable=protected-access

import asyncio
import time
from types import SimpleNamespace

import pytest
from nan_runtime.state import StateDirectory

from usmd_rdsh.node import balance
from usmd_rdsh.node.balance import BalanceHost, Plan, System, ruleset
from usmd_rdsh.node.ncp.codec import (
    Area,
    CatalogEntry,
    LogRecord,
    MutationProperties,
    RecordType,
    Role,
    UsdProperties,
)
from usmd_rdsh.node.node import Node
from usmd_rdsh.node.raft import Raft, StateMachine, balance_record, standby_record
from usmd_rdsh.node.crypto import SigningKey
from usmd_rdsh.node.services import Balance, Management, ServiceFileError, parse_service_file
from usmd_rdsh.node.states import State
from usmd_rdsh.node.wire import Reader

from tests.test_ncp02_transport import IDS, Cluster, until

USDN = "01JAB7R9F2W5H1N3S8D0Q4K6ME"
WEEK_MS = 7 * 24 * 3600 * 1000
PG_FILE = (b"name: pg\nexpose: {port: 5432}\n"
           b"balance: {vip: 192.168.1.50/24, port: 5432, vlan: 30}\n")
PLAN = Plan("pg", "192.168.1.50/24", "eth0", 0, 5432, "tcp",
            (("10.80.0.20", 5432), ("192.168.1.12", 60209)))


# -- the definition, in the service file -----------------------------------------------


def test_balance_is_read_from_the_service_file():
    (spec,) = parse_service_file(PG_FILE)
    assert spec.balance == Balance("192.168.1.50/24", 5432, 30, "snat")
    assert spec.balance.address == "192.168.1.50"
    (plain,) = parse_service_file("name: pg\nexpose: {port: 5432}\n"
                                  "balance: {vip: 192.168.1.50, port: 5432}\n")
    assert plain.balance == Balance("192.168.1.50/32", 5432, 0, "snat")
    (direct,) = parse_service_file("name: pg\nexpose: {port: 5432}\n"
                                   "balance: {vip: 192.168.1.50/24, port: 5432, mode: dr}\n")
    assert direct.balance.mode == "dr"
    for wrong, reason in (("{vip: 192.168.1.50, port: 0}", "1 to 65535"),
                          ("{vip: nowhere, port: 80}", "IPv4 address/prefix"),
                          ("{vip: 224.0.0.5, port: 80}", "cannot be held"),
                          ("{vip: 192.168.1.255/24, port: 80}", "cannot be held"),
                          ("{vip: 192.168.1.50, port: 80, vlan: 4095}", "VLAN id"),
                          ("{vip: 192.168.1.50, port: 80, mode: nat}", "is snat or dr"),
                          ("{address: 192.168.1.50}", "has vip")):
        with pytest.raises(ServiceFileError, match=reason):
            parse_service_file(f"name: x\nexpose: {{port: 80}}\nbalance: {wrong}\n")
    with pytest.raises(ServiceFileError, match="needs 'expose'"):
        parse_service_file("name: x\nbalance: {vip: 192.168.1.50, port: 80}\n")
    with pytest.raises(ServiceFileError, match="same VIP"):
        parse_service_file("name: a\nexpose: {port: 80}\nbalance: {vip: 10.1.1.1, port: 80}\n"
                           "---\nname: b\nexpose: {port: 81}\nbalance: {vip: 10.1.1.1/24, "
                           "port: 81}\n")


# -- the kernel side: nftables, the VIP, ARP ---------------------------------------------


def test_connections_are_spread_by_hash_with_the_vip_substituted():
    text = ruleset([PLAN])
    assert text.startswith("table ip usmd_balance\ndelete table ip usmd_balance\n")
    rule = ("ip daddr 192.168.1.50 tcp dport 5432 dnat ip to jhash ip saddr . tcp sport "
            "mod 2 seed 0x55534d44 map { 0 : 10.80.0.20 . 5432, 1 : 192.168.1.12 . 60209 }")
    assert text.count(rule) == 2  # prerouting, and output for the owner itself
    assert "priority -101" in text  # before the exposure table
    # The VIP itself, the same on every holder: the instance keeps its peer.
    assert "ct original ip daddr 192.168.1.50 snat ip to 192.168.1.50" in text
    in_vlan = Plan("pg", "192.168.1.50/24", "eth0", 30, 5432, "tcp", PLAN.backends)
    assert "ct original ip daddr 192.168.1.50 masquerade" in ruleset([in_vlan])
    # No instance takes clients: no rule, the VIP refuses connections.
    empty = Plan("pg", "192.168.1.50/24", "eth0", 0, 5432, "tcp")
    assert ruleset([empty]) == ruleset([]) == \
        "table ip usmd_balance\ndelete table ip usmd_balance\n"


def test_the_owners_own_instance_sees_the_same_substituted_address():
    """Delivered locally (DNAT to the owner's own SP VIP), a connection never
    reaches postrouting: the input hook substitutes it the same way, or the
    owner's instance would see the client and the others the VIP (seen on VM:
    pg_hba's reject of dba from the balance VIP did not apply)."""
    text = ruleset([PLAN])
    chain = text[text.index("chain input {"):]
    chain = chain[:chain.index("\n\t}")]
    assert "type nat hook input priority 100;" in chain
    assert "ct original ip daddr 192.168.1.50 snat ip to 192.168.1.50" in chain
    # In a VLAN: no masquerade at input, the holder's own address, as named.
    in_vlan = Plan("pg", "192.168.1.50/24", "eth0", 30, 5432, "tcp", PLAN.backends,
                   me="192.168.1.11")
    assert "ct original ip daddr 192.168.1.50 snat ip to 192.168.1.11" in ruleset([in_vlan])


def test_no_instance_takes_clients_no_rule():
    empty = Plan("pg", "192.168.1.50/24", "eth0", 0, 5432, "tcp")
    assert ruleset([empty]) == ruleset([]) == \
        "table ip usmd_balance\ndelete table ip usmd_balance\n"


class FakeSystem:
    """What a BalanceHost does on the host, recorded."""

    def __init__(self):
        self.calls: list[str] = []
        self.knobs: dict[str, str] = {}
        self.fail: dict[str, str] = {}

    def run(self, argv, text):
        line = " ".join(argv)
        self.calls.append(line if text is None else f"{line} <{text}>")
        return next((error for prefix, error in self.fail.items() if line.startswith(prefix)), "")

    def arp(self, device, address):
        self.calls.append(f"arp {device} {address}")
        return ""

    def read(self, path):
        return self.knobs.get(path, "0")

    def write(self, path, value):
        self.knobs[path] = value

    def system(self) -> System:
        return System(self.run, self.arp, self.read, self.write)


def test_owner_takes_and_releases_the_vip_on_its_vlan():
    fake = FakeSystem()
    saved = []
    host = BalanceHost(system=fake.system(), on_change=saved.append)
    plan = Plan("pg", "192.168.1.50/24", "eth0", 30, 5432, "tcp", (("192.168.1.12", 60209),))
    host.update([plan])
    assert fake.calls[:4] == [
        "ip link add link eth0 name eth0.30 type vlan id 30", "ip link set eth0.30 up",
        "ip addr add 192.168.1.50/24 dev eth0.30 metric 1024", "arp eth0.30 192.168.1.50"]
    assert fake.calls[4].startswith("nft -f - <") and "60209" in fake.calls[4]
    assert fake.knobs["/proc/sys/net/ipv4/conf/eth0.30/forwarding"] == "1"
    assert host.error == "" and saved[-1] == [{"vip": "192.168.1.50/24", "interface": "eth0",
                                               "vlan": 30, "created_link": True}]
    fake.calls.clear()
    host.update([plan])
    assert not fake.calls  # nothing changed, nothing done
    host.update([])
    assert fake.calls[:2] == ["ip addr del 192.168.1.50/24 dev eth0.30", "ip link del eth0.30"]
    assert fake.calls[2] == f"nft -f - <{ruleset([])}>"
    assert saved[-1] == []


def test_an_existing_vlan_is_used_and_kept():
    fake = FakeSystem()
    fake.fail["ip link add"] = "RTNETLINK answers: File exists"
    host = BalanceHost(system=fake.system())
    plan = Plan("pg", "192.168.1.50/24", "eth0", 30, 5432, "tcp")
    host.update([plan])
    assert host.error == ""
    host.update([])
    assert "ip link del eth0.30" not in fake.calls  # the administrator's, not ours


def test_a_vlan_address_leaves_the_physical_route_first():
    """Seen on VMs: a /20 VIP on eth0.30 covering the nodes' network took
    their traffic into VLAN 30 (route at metric 0, eth0's at 100)."""
    assert balance.addr_add("172.20.63.240/20", "eth0", 0) ==         ["ip", "addr", "add", "172.20.63.240/20", "dev", "eth0"]
    assert balance.addr_add("172.20.63.240/20", "eth0.30", 30) ==         ["ip", "addr", "add", "172.20.63.240/20", "dev", "eth0.30", "metric", "1024"]


def test_a_refused_vip_is_reported_and_retried():
    fake = FakeSystem()
    fake.fail["ip addr add"] = "RTNETLINK answers: Operation not permitted"
    host = BalanceHost(system=fake.system())
    host.update([PLAN])
    assert "not permitted" in host.error and not host.held()
    del fake.fail["ip addr add"]
    host.update([PLAN])
    assert host.error == "" and host.held()


def test_vips_left_by_a_previous_run_are_released_or_kept():
    fake = FakeSystem()
    host = BalanceHost(system=fake.system())
    host.adopt([{"vip": "192.168.1.50/24", "interface": "eth0", "vlan": 0},
                {"vip": "192.168.1.60/24", "interface": "eth0", "vlan": 0}, {"bad": 1}])
    host.update([PLAN])
    assert "ip addr del 192.168.1.60/24 dev eth0" in fake.calls
    assert not any(c.startswith("ip addr add") for c in fake.calls)  # .50 still held
    assert [h["vip"] for h in host.held()] == ["192.168.1.50/24"]


def test_forwarding_gets_its_value_back():
    fake = FakeSystem()
    host = BalanceHost(system=fake.system())
    knob = "/proc/sys/net/ipv4/conf/eth0/forwarding"
    local = Plan("pg", "192.168.1.50/24", "eth0", 0, 5432, "tcp", (("10.80.0.20", 5432),),
                 "10.80.0.20")
    host.update([local])  # its own instance only: nothing forwarded
    assert knob not in fake.knobs
    host.update([PLAN])
    assert fake.knobs[knob] == "1"
    host.update([])
    assert fake.knobs[knob] == "0"


def test_nothing_is_touched_when_nothing_is_held():
    fake = FakeSystem()
    BalanceHost(system=fake.system()).update([])
    assert not fake.calls


# -- Raft: the owner is replicated, snapshotted, persisted ------------------------------


def test_balance_records():
    state = StateMachine()
    for record in (balance_record(1, 0x0D1, IDS[0]), balance_record(1, 0x0D2, IDS[1]),
                   balance_record(2, 0x0D1, IDS[2]), balance_record(2, 0x0D2, None)):
        read = LogRecord.read(Reader(record.encode()))
        state.apply(read)
    assert state.balance == {0x0D1: IDS[2]}
    assert state.copy().balance == state.balance and state.copy().balance is not state.balance
    assert balance_record(1, 0x0D1, None).type == RecordType.BALANCE_RELEASE


def test_standby_records_and_epochs():
    state = StateMachine()
    for record in (balance_record(1, 0x0D1, IDS[0]), standby_record(1, 0x0D1, IDS[1]),
                   standby_record(1, 0x0D2, IDS[2]), standby_record(1, 0x0D2, None)):
        state.apply(LogRecord.read(Reader(record.encode())))
    assert (state.balance, state.standby, state.epoch) == \
        ({0x0D1: IDS[0]}, {0x0D1: IDS[1]}, {0x0D1: 1})
    state.apply(balance_record(2, 0x0D1, IDS[1]))  # the standby becomes the owner
    assert (state.balance, state.standby, state.epoch) == ({0x0D1: IDS[1]}, {}, {0x0D1: 2})
    state.apply(standby_record(2, 0x0D1, IDS[2]))
    state.apply(balance_record(3, 0x0D1, None))  # released: no standby either
    assert (state.balance, state.standby, state.epoch) == ({}, {}, {0x0D1: 3})
    assert state.copy().epoch == state.epoch and state.copy().epoch is not state.epoch
    assert standby_record(1, 0x0D1, None).type == RecordType.BALANCE_STANDBY_RELEASE


def test_balance_owners_are_snapshotted_and_persisted(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path, snapshot_page_bytes=400)
        try:
            leader = await cluster.form()
            lagging = cluster.nodes[IDS[2]]
            cluster.down.add(lagging.node_id)
            assert await leader.propose([balance_record(leader.term, 0x0D1, IDS[1]),
                                         balance_record(leader.term, 0x0D2, IDS[0])], timeout=3.0)
            leader.compact()
            cluster.down.clear()
            await until(lambda: lagging.snapshot_index == leader.snapshot_index)
            assert lagging.state.balance == {0x0D1: IDS[1], 0x0D2: IDS[0]}
            reloaded = Raft(IDS[2], b"\x03" * 32, tmp_path / f"{IDS[2]}.json", None)
            assert reloaded.state.balance == {0x0D1: IDS[1], 0x0D2: IDS[0]}
            assert await leader.propose([standby_record(leader.term, 0x0D1, IDS[0])], 3.0)
            cluster.down.add(lagging.node_id)
            assert await leader.propose([balance_record(leader.term, 0x0D2, IDS[1])], 3.0)
            leader.compact()
            cluster.down.clear()
            await until(lambda: lagging.snapshot_index == leader.snapshot_index)
            assert lagging.state.standby == {0x0D1: IDS[0]}
            assert lagging.state.epoch == {0x0D1: 1, 0x0D2: 2}
            reloaded = Raft(IDS[2], b"\x03" * 32, tmp_path / f"{IDS[2]}.json", None)
            assert (reloaded.state.standby, reloaded.state.epoch) == \
                ({0x0D1: IDS[0]}, {0x0D1: 1, 0x0D2: 2})
        finally:
            await cluster.stop()
    asyncio.run(scenario())


def test_a_snapshot_without_owners_is_still_read(tmp_path):
    """Page 0 of an earlier version ends with the assignments."""
    leader = Raft(IDS[0], b"\x01" * 32, tmp_path / "a.json", None)
    leader.found()
    leader.applied = leader.commit_index
    leader.compact()
    (page,) = leader.snapshot_pages()
    follower = Raft(IDS[1], b"\x02" * 32, tmp_path / "b.json", None)
    follower.handle_snapshot(page, 0.0)
    assert follower.snapshot_index == leader.snapshot_index and follower.state.balance == {}


# -- the master elects, the owner holds -----------------------------------------------


def _master(tmp_path) -> tuple[Node, FakeSystem]:
    node = Node(StateDirectory(tmp_path))
    node.authority.generate("usc")
    node.authority.generate("usd")
    node.token = node.authority.mint_token(USDN, node.key, [Role.NODE_EXECUTOR],
                                           validity_ms=WEEK_MS, founder=True)
    node.state = State.ACTIVE
    node.raft = Raft(node.node_id, node.key, tmp_path / "raft.json", None)
    node.raft.found()
    node.signed.usd = UsdProperties(USDN, 1, bytes(32), [Area(1, "front", "10.80.0.0", 16)],
                                    [CatalogEntry(0x0D1, "pg", 1, "10.80.0.20", "0.0.0.0")], {})
    node.signed.mutations["db"] = MutationProperties("db", 1, 1000, 1, 3, PG_FILE).sign(
        node.authority.usc)
    node.mutation = "db"
    node.hosted = {0x0D1}
    node.settings.balance_interface = "eth0"
    fake = FakeSystem()
    node.balancer = BalanceHost(system=fake.system())
    return node, fake


def test_master_elects_the_owner_which_holds_the_vip(tmp_path):
    async def scenario():
        node, fake = _master(tmp_path)
        assert await node.elect_balance()
        node._sync_balance()
        assert node.balance_owners == {0x0D1: node.node_id}
        assert not await node.elect_balance()  # the owner stays while it serves
        assert node.balance_answer(0x0D1) == balance.TAKES_CLIENTS
        node.refresh_balance()
        (plan,) = node.balancer.plans
        assert (plan.device, plan.address, plan.backends) == \
            ("eth0.30", "192.168.1.50", (("10.80.0.20", 5432),))  # its own instance, directly
        assert "ip addr add 192.168.1.50/24 dev eth0.30 metric 1024" in fake.calls
        node.probes["pg"] = False  # a replica: healthy, takes no clients
        assert node.balance_answer(0x0D1) == balance.NO_CLIENTS
        node.refresh_balance()
        assert node.balancer.plans[0].backends == ()
        body = node.balance_body()
        reader = Reader(body)
        assert reader.u64() >= 1 and reader.ident() == node.node_id and reader.u16() == 1
        node.state = State.INACTIVE_EMERGENCY_HEALTH_CHECK  # no longer serves
        assert node.balance_answer(0x0D1) == balance.NOT_HOSTED
        assert await node.elect_balance()
        node._sync_balance()
        assert node.balance_owners == {}
        assert "ip addr del 192.168.1.50/24 dev eth0.30" in fake.calls
        assert any("released: no Active node runs it" in e for e in node.events)
    asyncio.run(scenario())


def test_show_service_balance(tmp_path):
    from usmd_rdsh.cli.actions.catalog import _balance_text, balance_rows  # pylint: disable=import-outside-toplevel
    from usmd_rdsh.cli.runtime import RUNTIME  # pylint: disable=import-outside-toplevel

    async def scenario():
        node, _ = _master(tmp_path)
        RUNTIME.node = node
        try:
            (row,) = balance_rows()
            assert row["owner"] == "none" and row["vip"] == "192.168.1.50/24 vlan 30"
            assert await node.elect_balance()
            node._sync_balance()
            node.refresh_balance()
            (row,) = balance_rows()
            assert row["owner"] == f"{node.node_id} (self)" and row["interface"] == "eth0.30"
            assert row["instances"] == "10.80.0.20:5432" and row["port"] == "5432/tcp snat"
            assert "direct return" in _balance_text([row])
        finally:
            RUNTIME.node = None
    asyncio.run(scenario())


def test_an_owner_that_no_longer_runs_the_service_is_replaced(tmp_path):
    async def scenario():
        node, _ = _master(tmp_path)
        assert await node.raft.propose([balance_record(node.raft.term, 0x0D1, IDS[1])], 5)
        assert await node.elect_balance()  # IDS[1] is not Active here: this node instead
        node._sync_balance()
        assert node.balance_owners == {0x0D1: node.node_id}
        assert any(f"instead of {IDS[1]}" in e for e in node.events)
        assert node.balance_answer(0x0FF) == balance.NOT_HOSTED  # not catalogued
        node.signed.mutations["db"] = MutationProperties(  # balance withdrawn
            "db", 2, 1000, 1, 3, b"name: pg\nexpose: {port: 5432}\n").sign(node.authority.usc)
        assert await node.elect_balance()
        node._sync_balance()
        assert node.balance_owners == {}
        assert any("no longer declared" in e for e in node.events)
    asyncio.run(scenario())


def test_master_elects_a_standby_and_prefers_it_after_the_owner(tmp_path):
    async def scenario():
        node, _ = _master(tmp_path)
        hosts = sorted([node.node_id, IDS[1]])
        node.service_hosts = lambda name: list(hosts)
        assert await node.elect_balance()
        assert await node.elect_balance()
        state = node.raft.state
        assert state.balance == {0x0D1: hosts[0]} and state.standby == {0x0D1: hosts[1]}
        assert not await node.elect_balance()
        old = state.balance[0x0D1]
        hosts.remove(old)  # the owner stops serving: its standby holds the VIP
        assert await node.elect_balance()
        assert state.balance == {0x0D1: hosts[0]} and state.standby == {}
        assert not await node.elect_balance()  # no other host: no standby
        hosts.append(old)
        hosts.sort()
        assert await node.elect_balance()
        assert state.standby == {0x0D1: old} and state.epoch == {0x0D1: 2}
        node._sync_balance()
        reader = Reader(node.balance_standby_body())
        assert reader.u64() >= 1 and reader.ident() == node.node_id and reader.u16() == 1
        assert (reader.u16(), reader.ident(), reader.u64()) == (0x0D1, state.balance[0x0D1], 2)
        assert reader.raw(26).decode() == old
    asyncio.run(scenario())


OWNER_KEY = SigningKey.generate()
OWNER = IDS[1]


def _peer(node: Node, address: str = "10.80.1.2") -> None:
    """OWNER, signing with OWNER_KEY, at *address*, in this node's table."""
    peer = SimpleNamespace(key=OWNER_KEY.public, record=SimpleNamespace(
        node_id=OWNER, address=address))
    node.tables.nodes.by_id = lambda node_id: peer if node_id == OWNER else None


def _standby(tmp_path) -> tuple[Node, FakeSystem]:
    """This node is the standby of the VIP of pg (0x0D1), epoch 3; OWNER holds it."""
    node, fake = _master(tmp_path)
    node.raft = None  # a node outside the configuration
    _peer(node)
    node.service_hosts = lambda name: sorted([node.node_id, OWNER])
    node.set_balance_owners({0x0D1: OWNER}, 1, standby={0x0D1: node.node_id},
                            epochs={0x0D1: 3})
    return node, fake


_SENT = iter(range(1, 10**6))


def _advert(kind=balance.HELD, epoch=3, nodes=(OWNER,), key=OWNER_KEY, timestamp=None):
    """Each one a millisecond after the previous: one in the same millisecond is a replay."""
    from usmd_rdsh.node.wire import now_ms  # pylint: disable=import-outside-toplevel
    timestamp = timestamp or now_ms() + next(_SENT)
    return balance.Advert(kind, 0x0D1, epoch, OWNER, timestamp, nodes).sign(key)


def test_advertisements_are_checked():
    data = _advert(nodes=(OWNER, IDS[2]))
    ad, body, signature = balance.Advert.decode(data)
    assert (ad.kind, ad.service, ad.epoch, ad.sender, ad.nodes) == \
        (balance.HELD, 0x0D1, 3, OWNER, (OWNER, IDS[2]))
    assert balance.Advert.valid(OWNER_KEY.public, body, signature)
    assert not balance.Advert.valid(SigningKey.generate().public, body, signature)
    for wrong in (data[:40], b"\x02" + data[1:], data[:1] + b"\x07" + data[2:]):
        with pytest.raises(ValueError):
            balance.Advert.decode(wrong)


def test_the_standby_takes_the_vip_over_once_the_owner_is_silent(tmp_path):
    node, fake = _standby(tmp_path)
    assert node.balancer.plans == [] and node.balance_holding() == set()
    node.tick_adverts(now=10**9)  # never heard: not armed, the master decides
    assert node.balance_takeover == {}
    node.on_advert(_advert(key=SigningKey.generate()), "10.80.1.2")  # forged
    node.on_advert(_advert(), "10.80.1.9")  # from elsewhere
    node.on_advert(_advert(epoch=2), "10.80.1.2")  # an earlier epoch
    assert node.balance_heard == {}
    node.on_advert(_advert(), "10.80.1.2")
    heard = node.balance_heard[0x0D1]
    assert heard[0] == 3
    node.on_advert(_advert(timestamp=1), "10.80.1.2")  # older than the last one
    assert node.balance_heard[0x0D1] == heard
    node.tick_adverts(now=heard[1] + 0.5)  # 2.5 intervals of 200 ms: still the owner's
    assert node.balance_takeover == {}
    node.tick_adverts(now=heard[1] + 0.7)
    assert node.balance_takeover == {0x0D1: 3} and node.balance_holding() == {0x0D1}
    (plan,) = node.balancer.plans
    # The owner's instance, as it advertised it, and this node's own, in node id order.
    expected = sorted([(OWNER, ("10.80.1.2", 60209)), (node.node_id, ("10.80.0.20", 5432))])
    assert plan.backends == tuple(b for _, b in expected)
    assert plan.nodes == tuple(n for n, _ in expected)
    assert "ip addr add 192.168.1.50/24 dev eth0.30 metric 1024" in fake.calls
    assert any("taken over from" in e for e in node.events)
    # The master's next decision ends the takeover: this node owns epoch 4.
    node.set_balance_owners({0x0D1: node.node_id}, 2, epochs={0x0D1: 4})
    assert node.balance_takeover == {} and node.balance_holding() == {0x0D1}
    # Or another node: the VIP is released here.
    node.set_balance_owners({0x0D1: OWNER}, 3, epochs={0x0D1: 5})
    assert node.balancer.plans == []


def test_the_owner_yields_to_its_standby(tmp_path):
    node, fake = _master(tmp_path)
    _peer(node)
    node.set_balance_owners({0x0D1: node.node_id}, 1, standby={0x0D1: OWNER},
                            epochs={0x0D1: 3})
    assert node.balancer.plans
    node.on_advert(_advert(kind=balance.HELD), "10.80.1.2")  # not from its owner: ignored
    assert node.balance_yielded == {}
    node.on_advert(_advert(kind=balance.TAKEOVER), "10.80.1.2")
    assert node.balance_yielded == {0x0D1: 3} and node.balancer.plans == []
    assert "ip addr del 192.168.1.50/24 dev eth0.30" in fake.calls
    sent = []
    node._adverts = SimpleNamespace(sendto=lambda data, to: sent.append(to))
    node.tick_adverts()
    assert sent == []  # no longer holds: no advertisement


def test_the_holder_advertises_to_the_other_of_the_pair(tmp_path):
    node, _ = _master(tmp_path)
    _peer(node)
    node.set_balance_owners({0x0D1: node.node_id}, 1, standby={0x0D1: OWNER},
                            epochs={0x0D1: 3})
    sent = []
    node._adverts = SimpleNamespace(sendto=lambda data, to: sent.append((data, to)))
    node.tick_adverts()
    ((data, to),) = sent
    ad, body, signature = balance.Advert.decode(data)
    assert to == ("10.80.1.2", 5223) and ad.kind == balance.HELD and ad.epoch == 3
    assert ad.nodes == (node.node_id,) and ad.sender == node.node_id
    assert balance.Advert.valid(node.key, body, signature)


def test_the_master_ratifies_a_takeover(tmp_path):
    async def scenario():
        node, _ = _master(tmp_path)
        raft = node.raft
        assert await raft.propose([balance_record(raft.term, 0x0D1, IDS[1]),
                                   standby_record(raft.term, 0x0D1, node.node_id)], 5)
        assert raft.state.epoch == {0x0D1: 1}
        assert not await node.accept_takeover(node.node_id, 0x0D1, 0)  # another epoch
        assert not await node.accept_takeover(IDS[1], 0x0D1, 1)  # not the standby
        assert await node.ratify_takeover(0x0D1, 1)  # the master is the standby itself
        assert raft.state.balance == {0x0D1: node.node_id} and raft.state.standby == {}
        assert raft.state.epoch == {0x0D1: 2}
        assert any("takeover is ratified" in e for e in node.events)
    asyncio.run(scenario())


def test_the_master_waits_for_a_balance_record_on_its_way(tmp_path):
    """Seen on VMs: while the commit lagged after an election, the master
    ratified the same takeover every 2 s, each time one more owner record and
    one more epoch. A record of the service not yet applied holds any other."""
    async def scenario():
        node, _ = _master(tmp_path)
        raft = node.raft
        assert await raft.propose([balance_record(raft.term, 0x0D1, IDS[1]),
                                   standby_record(raft.term, 0x0D1, node.node_id)], 5)
        assert not raft.balance_pending(0x0D1)
        raft.log.append(balance_record(raft.term, 0x0D1, node.node_id))  # not committed
        assert raft.balance_pending(0x0D1) and not raft.balance_pending(0x0E2)
        assert not await node.accept_takeover(node.node_id, 0x0D1, 1)
        assert not await node.elect_balance()
        assert raft.state.epoch == {0x0D1: 1}
    asyncio.run(scenario())


class _Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def test_the_keeper_advertises_while_the_loop_is_held_up():
    clock, sent = _Clock(), []
    keeper = balance.AdvertKeeper(0.2, OWNER, OWNER_KEY, lambda data, to: sent.append((data, to)),
                                  clock=clock)
    keeper.note([(("10.80.1.3", 5223), balance.HELD, 0x0D1, 3, (OWNER,))])
    clock.now += 0.25
    assert keeper.tick() == 0 and sent == []  # the loop is on time
    clock.now += 0.5
    assert keeper.tick() == 1
    ((data, to),) = sent
    ad, body, signature = balance.Advert.decode(data)
    assert to == ("10.80.1.3", 5223) and (ad.kind, ad.epoch, ad.sender) == (balance.HELD, 3, OWNER)
    assert balance.Advert.valid(OWNER_KEY.public, body, signature)
    clock.now += balance.ADVERT_STALL_S
    assert keeper.tick() == 0  # stuck for longer: the holder is silent
    keeper.note([])  # the loop no longer holds anything
    clock.now += 1
    assert keeper.tick() == 0


def test_the_owner_keeps_advertising_while_its_vip_moves_to_a_vlan(tmp_path):
    """Seen on VMs: a new mutation version moved the VIP from eth0 to eth0.30;
    ip and nft held the owner's loop up for 700 ms, and the standby took over."""
    node, fake = _master(tmp_path)
    _peer(node)
    node.signed.mutations["db"] = MutationProperties(
        "db", 1, 1000, 1, 3, PG_FILE.replace(b"vlan: 30", b"vlan: 0")).sign(node.authority.usc)
    node.set_balance_owners({0x0D1: node.node_id}, 1, standby={0x0D1: OWNER},
                            epochs={0x0D1: 3})
    assert "ip addr add 192.168.1.50/24 dev eth0" in fake.calls
    clock, sent = _Clock(), []
    node._adverts = SimpleNamespace(sendto=lambda data, to: None)
    node._advert_keeper = balance.AdvertKeeper(
        node.advert_interval, node.node_id, node.identity.signing,
        lambda data, to: sent.append(balance.Advert.decode(data)[0]), clock=clock)
    node.tick_adverts()
    run = fake.run

    def slow(argv, text):  # each command a quarter of a second, the thread awake
        clock.now += 0.25
        node._advert_keeper.tick()
        return run(argv, text)

    fake.run = slow
    node.balancer.system.run = slow
    node.signed.mutations["db"] = MutationProperties("db", 2, 1000, 1, 3, PG_FILE).sign(
        node.authority.usc)
    node.refresh_balance()
    assert "ip addr del 192.168.1.50/24 dev eth0" in fake.calls
    assert "ip addr add 192.168.1.50/24 dev eth0.30 metric 1024" in fake.calls
    assert sent and all(ad.kind == balance.HELD and ad.epoch == 3 for ad in sent)


def _taken_over(tmp_path, monkeypatch):
    node, fake = _standby(tmp_path)
    clock = _Clock()
    monkeypatch.setattr(time, "monotonic", clock)
    node.on_advert(_advert(), "10.80.1.2")
    clock.now += 0.7
    node.tick_adverts(now=clock.now)
    assert node.balance_takeover == {0x0D1: 3} and node.balancer.plans
    return node, fake, clock


def test_a_standby_steps_back_when_the_owner_goes_on_holding(tmp_path, monkeypatch):
    """Seen on VMs: after the takeover both nodes held the VIP for 2 minutes."""
    node, fake, clock = _taken_over(tmp_path, monkeypatch)
    node.on_advert(_advert(), "10.80.1.2")  # the owner is back: it yields on hearing us
    clock.now += 0.4
    node.on_advert(_advert(), "10.80.1.2")
    assert node.balance_takeover == {0x0D1: 3}  # not for long enough yet
    clock.now += 0.2
    node.on_advert(_advert(), "10.80.1.2")  # 600 ms on: it does not hear this node
    assert node.balance_takeover == {} and node.balancer.plans == []
    assert node.balance_holding() == set() and node.balance_contested == {}
    assert "ip addr del 192.168.1.50/24 dev eth0.30" in fake.calls
    assert any("stepped back" in e for e in node.events)
    node.tick_adverts(now=clock.now + 0.3)  # the owner is heard: no new takeover
    assert node.balance_takeover == {}
    node.tick_adverts(now=clock.now + 0.7)  # silent again: taken over again
    assert node.balance_takeover == {0x0D1: 3}


def test_a_standby_keeps_the_vip_once_the_owner_yielded(tmp_path, monkeypatch):
    node, _, clock = _taken_over(tmp_path, monkeypatch)
    node.on_advert(_advert(), "10.80.1.2")  # sent before it heard this node
    clock.now += 2  # then it yielded: nothing more
    node.tick_adverts(now=clock.now)
    node.on_advert(_advert(), "10.80.1.2")  # long after: not the same run of them
    assert node.balance_takeover == {0x0D1: 3} and node.balancer.plans


def test_the_master_owner_ratifies_as_it_yields(tmp_path):
    async def scenario():
        node, _ = _master(tmp_path)
        _peer(node)
        node._tasks = [asyncio.get_running_loop().create_future()]  # running
        node._serving = lambda node_id: True
        raft = node.raft
        assert await raft.propose([balance_record(raft.term, 0x0D1, node.node_id),
                                   standby_record(raft.term, 0x0D1, OWNER)], 5)
        node._sync_balance()
        assert node.balance_holding() == {0x0D1} and node.balance_epoch == {0x0D1: 1}
        node.on_advert(_advert(kind=balance.TAKEOVER, epoch=1), "10.80.1.2")
        assert node.balancer.plans == []
        await until(lambda: raft.state.balance == {0x0D1: OWNER})
        assert raft.state.epoch == {0x0D1: 2}
        node._tasks[0].cancel()
    asyncio.run(scenario())


def test_the_master_rejects_a_takeover_by_a_node_not_active(tmp_path):
    async def scenario():
        node, _ = _master(tmp_path)
        raft = node.raft
        assert await raft.propose([balance_record(raft.term, 0x0D1, node.node_id),
                                   standby_record(raft.term, 0x0D1, OWNER)], 5)
        node._serving = lambda node_id: node_id == node.node_id
        assert not await node.accept_takeover(OWNER, 0x0D1, 1)
        # The owner confirmed in a new epoch: the takeover and the yield end.
        assert raft.state.balance == {0x0D1: node.node_id} and raft.state.epoch == {0x0D1: 2}
        assert raft.state.standby == {0x0D1: OWNER}
        assert any("is rejected" in e for e in node.events)
        assert not await node.accept_takeover(OWNER, 0x0D1, 1)  # an old epoch now
        assert raft.state.epoch == {0x0D1: 2}
        refused = [e for e in node.events if "refused" in e]
        assert len(refused) == 2  # once per reason
    asyncio.run(scenario())


# -- direct return ------------------------------------------------------------------------


def test_buckets_are_order_free_and_a_leaving_node_moves_only_its_own():
    nodes = (IDS[0], IDS[1], IDS[2])
    table = balance.buckets(nodes)
    assert len(table) == balance.BUCKETS and set(table) == {0, 1, 2}
    by_node = [nodes[i] for i in table]
    shuffled = (IDS[2], IDS[0], IDS[1])
    assert [shuffled[i] for i in balance.buckets(shuffled)] == by_node  # order-free
    left = (IDS[0], IDS[2])  # IDS[1] leaves
    after = [left[i] for i in balance.buckets(left)]
    moved = [b for b in range(balance.BUCKETS) if after[b] != by_node[b]]
    assert moved and all(by_node[b] == IDS[1] for b in moved)
    assert balance.buckets(()) == []


DR_PLAN = Plan("pg", "192.168.1.50/24", "eth0", 0, 5432, "tcp",
               (("192.168.1.11", 5432), ("192.168.1.12", 5432)), "10.80.0.20",
               (IDS[0], IDS[1]), "dr", "192.168.1.11")


def test_the_holder_forwards_frames_as_they_are():
    assert DR_PLAN.dnat() == "" and not DR_PLAN.forwards
    text = balance.dr_ruleset([DR_PLAN])
    assert text.startswith("table netdev usmd_balance_dr\ndelete table netdev usmd_balance_dr\n")
    assert 'fwd ip to 192.168.1.12 device "eth0"' in text
    assert "fwd ip to 192.168.1.11" not in text  # its own instance: let up
    assert 'type filter hook ingress device "eth0" priority -100' in text
    rule = next(line for line in text.splitlines() if "jhash" in line)
    assert rule.strip().startswith("ip daddr 192.168.1.50 tcp dport 5432 jhash ip saddr . "
                                   "tcp sport mod 256 seed 0x55534d44 vmap {")
    table = balance.buckets(DR_PLAN.nodes)
    assert f"0 : {'accept' if table[0] == 0 else 'jump to_0_1'}" in rule
    assert rule.count(" : ") == balance.BUCKETS
    in_vlan = Plan("pg", "192.168.1.50/24", "eth0", 30, 5432, "tcp", DR_PLAN.backends,
                   "10.80.0.20", DR_PLAN.nodes, "dr", "192.168.1.11")
    vlan_text = balance.dr_ruleset([in_vlan])
    assert 'hook ingress device "eth0.30"' in vlan_text and "chain in_eth0_30" in vlan_text
    assert 'fwd ip to 192.168.1.12 device "eth0"' in vlan_text  # the instances: physical
    assert balance.dr_ruleset([PLAN]) == \
        "table netdev usmd_balance_dr\ndelete table netdev usmd_balance_dr\n"  # snat only


def test_every_host_reaches_its_instance_from_the_vip():
    served = balance.Served("pg", "192.168.1.50", 5432, "tcp", "10.80.0.20", 5432,
                            ("192.168.0.0/16",))
    text = ruleset([], [served])
    assert ('ip saddr { 192.168.0.0/16 } ip daddr 192.168.1.50 tcp dport 5432 '
            'dnat ip to 10.80.0.20:5432 comment "pg"') in text
    assert "postrouting" not in text and "chain output" not in text  # nothing substituted


def test_a_direct_return_owner_and_its_hosts(tmp_path):
    async def scenario():
        node, fake = _master(tmp_path)
        node.signed.mutations["db"] = MutationProperties("db", 2, 1000, 1, 3, PG_FILE.replace(
            b"vlan: 30}", b"vlan: 0, mode: dr}")).sign(node.authority.usc)
        node.settings.address = "192.168.1.11"
        node.refresh_balance()  # a host, not the owner: its instance only
        assert node.balancer.plans == []
        (served,) = node.balancer.served
        assert (served.address, served.port, served.instance, served.instance_port) == \
            ("192.168.1.50", 5432, "10.80.0.20", 5432)
        assert any("dnat ip to 10.80.0.20:5432" in c for c in fake.calls)
        assert await node.elect_balance()
        node._sync_balance()
        node.refresh_balance()
        (plan,) = node.balancer.plans
        assert (plan.mode, plan.me, plan.backends) == \
            ("dr", "192.168.1.11", (("192.168.1.11", 5432),))
        applied = fake.calls[-1]
        assert "table netdev usmd_balance_dr {" in applied and "accept" in applied
        assert "ip addr add 192.168.1.50/24 dev eth0" in fake.calls
        node.balancer.stop()
        assert fake.calls[-1].endswith("delete table netdev usmd_balance_dr\n>")
    asyncio.run(scenario())


# -- the management VIP: the same holder, its VLAN, its sources only --------------------


PG_MANAGED = PG_FILE + (b"management: {vip: 10.99.0.40/24, port: 5433, vlan: 99, "
                        b"allow: [10.99.0.0/24, 10.98.1.7]}\n")


def test_management_is_read_from_the_service_file():
    (spec,) = parse_service_file(PG_MANAGED)
    assert spec.management == Management("10.99.0.40/24", 5433, 99,
                                         ("10.99.0.0/24", "10.98.1.7/32"))
    assert spec.elected and spec.management.address == "10.99.0.40"
    (alone,) = parse_service_file("name: pg\nexpose: {port: 5432}\n"
                                  "management: {vip: 10.99.0.40, port: 5432}\n")
    assert alone.balance is None and alone.elected and alone.management.allow == ()
    assert not parse_service_file("name: pg\nexpose: {port: 5432}\n")[0].elected
    for wrong, reason in (("{vip: 10.99.0.40, port: 0}", "'management: port'"),
                          ("{vip: 10.99.0.255/24, port: 80}", "cannot be held"),
                          ("{vip: 10.99.0.40, port: 80, vlan: 5000}", "'management: vlan'"),
                          ("{vip: 10.99.0.40, port: 80, allow: [nowhere]}", "allow"),
                          ("{vip: 10.99.0.40, port: 80, allow: 10.0.0.0/8}", "list of IPv4"),
                          ("{vip: 10.99.0.40, port: 80, mode: dr}", "vip, port, vlan and allow")):
        with pytest.raises(ServiceFileError, match=reason):
            parse_service_file(f"name: x\nexpose: {{port: 80}}\nmanagement: {wrong}\n")
    with pytest.raises(ServiceFileError, match="needs 'expose'"):
        parse_service_file("name: x\nmanagement: {vip: 10.99.0.40, port: 80}\n")
    with pytest.raises(ServiceFileError, match="needs its own"):
        parse_service_file("name: x\nexpose: {port: 80}\nbalance: {vip: 10.1.1.1, port: 80}\n"
                           "management: {vip: 10.1.1.1, port: 81}\n")
    with pytest.raises(ServiceFileError, match="needs its own"):
        parse_service_file("name: a\nexpose: {port: 80}\nbalance: {vip: 10.1.1.1, port: 80}\n"
                           "---\nname: b\nexpose: {port: 81}\nmanagement: {vip: 10.1.1.1, "
                           "port: 81}\n")


def test_only_the_allowed_sources_reach_the_management_vip():
    plan = Plan("pg", "10.99.0.40/24", "eth0", 99, 5433, "tcp", PLAN.backends,
                role="management", allow=("10.99.0.0/24",))
    text = ruleset([plan])
    assert "ip saddr { 10.99.0.0/24 } ip daddr 10.99.0.40 tcp dport 5433 dnat ip to jhash" in text
    guard = text[text.index("chain guard"):]
    guard = guard[:guard.index("\n\t}")]
    assert "type filter hook prerouting priority -150" in guard
    assert "ct direction reply accept" in guard  # the instances' answers come back
    assert guard.index("ip saddr { 10.99.0.0/24 } ip daddr 10.99.0.40 tcp dport 5433 accept") \
        < guard.index("ip daddr 10.99.0.40 drop")  # nothing else: no SSH, no other port
    assert "ct original ip daddr 10.99.0.40 masquerade" in text  # in its VLAN
    # No instance takes clients: still guarded, the VIP refuses everything.
    idle = Plan("pg", "10.99.0.40/24", "eth0", 99, 5433, "tcp", role="management")
    assert "ip daddr 10.99.0.40 drop" in ruleset([idle]) and "dnat" not in ruleset([idle])
    assert "chain guard" not in ruleset([PLAN])  # a balance VIP is not filtered


def test_the_owner_holds_the_management_vip_in_its_vlan(tmp_path):
    from usmd_rdsh.cli.actions.catalog import balance_rows  # pylint: disable=import-outside-toplevel
    from usmd_rdsh.cli.runtime import RUNTIME  # pylint: disable=import-outside-toplevel

    async def scenario():
        node, fake = _master(tmp_path)
        node.signed.mutations["db"] = MutationProperties("db", 2, 1000, 1, 3, PG_MANAGED).sign(
            node.authority.usc)
        assert await node.elect_balance()
        node._sync_balance()
        node.refresh_balance()
        plans = {p.role: p for p in node.balancer.plans}
        assert set(plans) == {"balance", "management"}
        managed = plans["management"]
        assert (managed.device, managed.port, managed.mode, managed.allow) == \
            ("eth0.99", 5433, "snat", ("10.99.0.0/24", "10.98.1.7/32"))
        assert managed.backends == (("10.80.0.20", 5432),)  # the same instance, directly
        assert "ip addr add 10.99.0.40/24 dev eth0.99 metric 1024" in fake.calls
        assert "ip addr add 192.168.1.50/24 dev eth0.30 metric 1024" in fake.calls
        RUNTIME.node = node
        try:
            rows = {r["vip"]: r for r in balance_rows()}
            row = rows["10.99.0.40/24 vlan 99"]
            assert row["port"] == "5433/tcp management, from 10.99.0.0/24, 10.98.1.7/32"
            assert row["interface"] == "eth0.99" and row["instances"] == "10.80.0.20:5432"
            assert rows["192.168.1.50/24 vlan 30"]["port"] == "5432/tcp snat"
        finally:
            RUNTIME.node = None
        node.state = State.INACTIVE_EMERGENCY_HEALTH_CHECK  # no longer serves: both go
        assert await node.elect_balance()
        node._sync_balance()
        assert "ip addr del 10.99.0.40/24 dev eth0.99" in fake.calls
        assert "ip addr del 192.168.1.50/24 dev eth0.30" in fake.calls
    asyncio.run(scenario())


def test_a_management_vip_alone_is_elected_and_held(tmp_path):
    async def scenario():
        node, fake = _master(tmp_path)
        alone = (b"name: pg\nexpose: {port: 5432}\nmanagement: {vip: 10.99.0.40/24, "
                 b"port: 5432, vlan: 99, allow: [10.99.0.0/24]}\n")
        node.signed.mutations["db"] = MutationProperties("db", 2, 1000, 1, 3, alone).sign(
            node.authority.usc)
        assert await node.elect_balance()
        node._sync_balance()
        node.refresh_balance()
        (plan,) = node.balancer.plans
        assert (plan.role, plan.device) == ("management", "eth0.99")
        assert any("10.99.0.40/24" in e for e in node.events)
        assert not any("192.168.1.50" in c for c in fake.calls)
    asyncio.run(scenario())


def test_a_vip_in_a_vlan_may_not_cover_a_node_address():
    """Seen on VM: .242/20 in VLAN 30 while the nodes are in that /20 - the
    holder routed the nodes' network to eth0.30 and a replica, cut off,
    promoted itself. The authority refuses such a mutation at commit."""
    from types import SimpleNamespace

    from usmd_rdsh.cli.bridge import _check_vlan_vips
    from usmd_rdsh.node.ncp.codec import MutationProperties

    entries = {"b": SimpleNamespace(record=SimpleNamespace(address="172.20.58.110"))}
    node = SimpleNamespace(settings=SimpleNamespace(address="172.20.62.115"),
                           tables=SimpleNamespace(nodes=SimpleNamespace(entries=entries)))

    def mutation(management: str) -> MutationProperties:
        text = PG_FILE + f"management: {management}\n".encode("utf-8")
        return MutationProperties("pgcluster", 0, 0, 1, 3, text)

    with pytest.raises(ValueError, match=r"VLAN 30 covers the node address\(es\) "
                                         r"172.20.58.110, 172.20.62.115"):
        _check_vlan_vips(node, mutation("{vip: 172.20.63.242/20, port: 5432, vlan: 30}"))
    # Its own network in the VLAN, or the physical interface: accepted.
    _check_vlan_vips(node, mutation("{vip: 10.99.0.40/24, port: 5432, vlan: 30}"))
    _check_vlan_vips(node, mutation("{vip: 172.20.63.242/20, port: 5432, vlan: 0}"))
