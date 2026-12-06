"""Management addresses of the USC and the USD, held by their elected operator (extension)."""
# pylint: disable=protected-access

import asyncio

import pytest
from nan_actions.views import ConfigDocument
from nan_runtime.state import StateDirectory

from usmd_rdsh.cli import bridge
from usmd_rdsh.cli.actions import catalog
from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.cli.views.domain import ServiceAreaConfig, UscConfig, UsdConfig
from usmd_rdsh.node import management
from usmd_rdsh.node.balance import BalanceHost, VlanLinks
from usmd_rdsh.node.balance import Plan as BalancePlan
from usmd_rdsh.node.management import ManagementHost, Plan
from usmd_rdsh.node.ncp.codec import Area, Role, UsdProperties
from usmd_rdsh.node.node import Node
from usmd_rdsh.node.signed import check_ranges
from usmd_rdsh.node.states import State

from tests.test_balance import FakeSystem

USDN = "01JAB7R9F2W5H1N3S8D0Q4K6ME"
LOW = "0" * 26  # before any node id
HIGH = "7" + "Z" * 25  # after any node id


def test_parameters_round_trip_and_ranges():
    parameters = {**management.to_parameters("192.168.10.5/24", 30, "usd"),
                  **management.to_parameters("192.168.10.6", 0, "usc")}
    assert parameters == {0x0016: 0xC0A80A05, 0x0017: 24, 0x0018: 30,
                          0x0019: 0xC0A80A06, 0x001A: 32}
    assert management.from_parameters(parameters, "usd") == management.Management(
        "usd", "192.168.10.5", 24, 30)
    assert management.from_parameters(parameters, "usc").cidr == "192.168.10.6/32"
    assert management.from_parameters({}, "usd") is None
    check_ranges(UsdProperties(USDN, 1, bytes(32), [], [], parameters))
    with pytest.raises(Exception, match="out of"):
        check_ranges(UsdProperties(USDN, 1, bytes(32), [], [], {0x0018: 4095}))


@pytest.mark.parametrize("bad", ["10.0.0.0/24", "10.0.0.255/24", "224.0.0.1", "127.0.0.1",
                                 "10.0.0.1/7", "not-an-address"])
def test_a_management_address_is_a_usable_host_address(bad):
    with pytest.raises(ValueError):
        management.check_cidr(bad)
    assert management.check_cidr("10.0.0.9") == "10.0.0.9/32"
    with pytest.raises(ValueError):
        UsdConfig(management_address=bad)


def test_holder_takes_and_releases_the_address_on_its_vlan():
    fake, saved = FakeSystem(), []
    host = ManagementHost(system=fake.system(), on_change=saved.append)
    plan = Plan("usd", "192.168.10.5/24", "eth0", 30)
    host.update([plan])
    assert fake.calls == ["ip link add link eth0 name eth0.30 type vlan id 30",
                          "ip link set eth0.30 up", "ip addr add 192.168.10.5/24 dev eth0.30 metric 1024",
                          "arp eth0.30 192.168.10.5"]
    assert host.holds("usd") and saved[-1][0]["cidr"] == "192.168.10.5/24"
    fake.calls.clear()
    host.update([plan])  # nothing to do
    assert not fake.calls
    host.stop()
    assert fake.calls == ["ip addr del 192.168.10.5/24 dev eth0.30", "ip link del eth0.30"]
    assert saved[-1] == [] and not host.holds("usd")


def test_a_failure_is_reported_then_retried_and_a_crash_is_cleaned_up():
    fake = FakeSystem()
    fake.fail["ip addr add"] = "RTNETLINK answers: Operation not permitted"
    host = ManagementHost(system=fake.system())
    plan = Plan("usc", "192.168.10.6/24", "eth0")
    host.update([plan])
    assert "not permitted" in host.error and not host.holds("usc")
    del fake.fail["ip addr add"]
    host.update([plan])
    assert host.error == "" and host.holds("usc")

    after_crash = ManagementHost(system=fake.system())
    after_crash.adopt(host.held() + [{"scope": "usd", "cidr": "192.168.10.5/24",
                                      "interface": "eth0"}, {"bad": 1}])
    fake.calls.clear()
    after_crash.update([plan])  # the USC's still held, the USD's no longer
    assert fake.calls == ["ip addr del 192.168.10.5/24 dev eth0"]


def _node(tmp_path) -> Node:
    node = Node(StateDirectory(tmp_path / "node"))
    node.state = State.ACTIVE
    node.management_host = ManagementHost(system=FakeSystem().system())
    node._balance_default = (node.settings.address, "eth0")
    parameters = {**management.to_parameters("192.168.10.5/24", 0, "usd"),
                  **management.to_parameters("192.168.10.6/24", 0, "usc")}
    node.signed.usd = UsdProperties(USDN, 1, bytes(32), [Area(1, "front", "10.80.0.0", 16)],
                                    [], parameters)
    return node


def test_each_address_leads_to_its_elected_operator(tmp_path, monkeypatch):
    node = _node(tmp_path)
    me = node.node_id
    monkeypatch.setattr(node, "_serving", lambda n: n in {me, HIGH})
    node.set_operators({Role.USD_OPERATOR: {me}, Role.USC_OPERATOR: {HIGH}}, 1)
    assert node.management_holder("usd") == me
    assert node.management_holder("usc") == HIGH
    assert [p.cidr for p in node.management_host.plans] == ["192.168.10.5/24"]

    # Two usd-operators (a replacement elected while the first was away): the
    # Active one with the smallest identifier holds it, the same on every node.
    node.set_operators({Role.USD_OPERATOR: {LOW, me}, Role.USC_OPERATOR: {me}}, 2)
    assert node.management_holder("usd") == me  # LOW is not Active
    assert sorted(p.scope for p in node.management_host.plans) == ["usc", "usd"]
    monkeypatch.setattr(node, "_serving", lambda n: True)
    node.refresh_management()
    assert node.management_holder("usd") == LOW
    assert [p.scope for p in node.management_host.plans] == ["usc"]

    node.state = State.INACTIVE
    node.refresh_management()
    assert not node.management_host.plans  # a node not Active holds nothing


# -- the authority signs it with the USD properties ---------------------------------


@pytest.fixture(name="authority_node")
def _authority_node(tmp_path):
    RUNTIME.document = ConfigDocument()
    node = Node(StateDirectory(tmp_path / "authority"))
    node.authority.generate("usc")
    node.authority.generate("usd")
    RUNTIME.node = node
    yield node
    RUNTIME.node = None


def _commit(usc: UscConfig, usd: UsdConfig) -> None:
    auth = bridge.AUTHORITY
    auth.record("usc", usc)
    auth.record("usd", usd)
    auth.record("service-area", {"front": ServiceAreaConfig(name="front", id=1,
                                                            prefix="10.80.0.0",
                                                            prefix_length=16)})
    auth.record("service", {})
    auth.record("mutation", {})
    asyncio.run(auth.settle())


def test_authority_signs_both_addresses_in_the_usd_properties(authority_node):
    _commit(UscConfig(management_address="192.168.10.6/24"),
            UsdConfig(name=USDN, management_address="192.168.10.5/24", management_vlan=30))
    found = authority_node.management_addresses()
    assert [(m.scope, m.cidr, m.vlan) for m in found] == [
        ("usd", "192.168.10.5/24", 30), ("usc", "192.168.10.6/24", 0)]
    bridge.reflect()
    assert RUNTIME.document.fields(("usd",))["management_address"] == "192.168.10.5/24"
    assert RUNTIME.document.fields(("usc",))["management_address"] == "192.168.10.6/24"
    assert "usd_mgmt_address" not in RUNTIME.document.fields(("usd",))
    rows = asyncio.run(catalog.show_usd_management())
    assert [(r["scope"], r["address"], r["vlan"], r["holder"]) for r in rows] == [
        ("USD", "192.168.10.5/24", "30", "(no Active usd-operator)"),
        ("USC", "192.168.10.6/24", "-", "(no Active usc-operator)")]


def test_authority_refuses_a_shared_or_misplaced_address(authority_node):
    with pytest.raises(ValueError, match="cannot share"):
        _commit(UscConfig(management_address="192.168.10.5/24"),
                UsdConfig(name=USDN, management_address="192.168.10.5/24"))
    with pytest.raises(ValueError, match="service area"):
        _commit(UscConfig(), UsdConfig(name=USDN, management_address="10.80.0.5/16"))
    authority_node.settings.address = "192.168.10.1"
    with pytest.raises(ValueError, match="own address"):
        _commit(UscConfig(), UsdConfig(name=USDN, management_address="192.168.10.1/24"))
    assert authority_node.signed.usd is None


# -- one VLAN sub-interface for the balance VIPs and the management addresses -------


def test_a_vlan_sub_interface_is_shared_with_the_balance_vips():
    fake, links = FakeSystem(), VlanLinks()
    managed = ManagementHost(system=fake.system(), links=links)
    balanced = BalanceHost(system=fake.system(), links=links)
    vip = BalancePlan("pg", "192.168.10.50/24", "eth0", 30, 5432, "tcp")
    managed.update([Plan("usd", "192.168.10.5/24", "eth0", 30)])
    balanced.update([vip])
    assert sum(c.startswith("ip link add") for c in fake.calls) == 1  # created once
    assert balanced.held()[0]["created_link"]  # both remember who created it

    fake.calls.clear()
    managed.stop()  # the VIP still uses eth0.30
    assert fake.calls == ["ip addr del 192.168.10.5/24 dev eth0.30"]
    fake.calls.clear()
    balanced.update([])  # the last one leaves: the link goes
    assert "ip link del eth0.30" in fake.calls


def test_a_shared_sub_interface_survives_a_crash_until_its_last_user():
    fake = FakeSystem()
    saved_vip = [{"vip": "192.168.10.50/24", "interface": "eth0", "vlan": 30,
                  "created_link": True}]
    saved_mgmt = [{"scope": "usd", "cidr": "192.168.10.5/24", "interface": "eth0",
                   "vlan": 30, "created_link": True}]
    links = VlanLinks()
    balanced = BalanceHost(system=fake.system(), links=links)
    managed = ManagementHost(system=fake.system(), links=links)
    balanced.adopt(saved_vip)
    managed.adopt(saved_mgmt)
    balanced.update([])  # this node no longer holds the VIP
    assert "ip link del eth0.30" not in fake.calls
    managed.update([])
    assert fake.calls[-1] == "ip link del eth0.30"


def test_a_sub_interface_that_existed_is_never_deleted():
    fake = FakeSystem()
    fake.fail["ip link add"] = "RTNETLINK answers: File exists"
    managed = ManagementHost(system=fake.system())
    managed.update([Plan("usc", "192.168.10.6/24", "eth0", 30)])
    assert managed.holds("usc") and not managed.held()[0]["created_link"]
    managed.stop()
    assert not any(c.startswith("ip link del") for c in fake.calls)


def test_an_address_leaving_never_takes_the_others_of_its_subnet():
    # Removing the first address of a subnet from a device removes the others too,
    # unless promote_secondaries is set: the hosts set it on every device they use.
    fake, links = FakeSystem(), VlanLinks()
    managed = ManagementHost(system=fake.system(), links=links)
    balanced = BalanceHost(system=fake.system(), links=links)
    managed.update([Plan("usc", "192.168.10.6/24", "eth0", 30)])
    balanced.update([BalancePlan("pg", "192.168.10.50/24", "eth0", 30, 5432, "tcp")])
    assert fake.knobs == {"/proc/sys/net/ipv4/conf/eth0.30/promote_secondaries": "1"}
    managed.update([Plan("usd", "192.168.10.5/24", "eth0")])
    assert fake.knobs["/proc/sys/net/ipv4/conf/eth0/promote_secondaries"] == "1"


def test_an_address_already_gone_is_released_without_error():
    fake = FakeSystem()
    managed = ManagementHost(system=fake.system())
    managed.update([Plan("usc", "192.168.10.6/24", "eth0")])
    fake.fail["ip addr del"] = "Error: ipv4: Address not found."
    managed.update([])
    assert managed.error == "" and not managed.holds("usc")


def test_authority_refuses_a_vlan_address_covering_a_node(authority_node):
    authority_node.settings.address = "192.168.10.1"
    with pytest.raises(ValueError, match="covers the node address"):
        _commit(UscConfig(), UsdConfig(name=USDN, management_address="192.168.10.5/24",
                                       management_vlan=30))
    assert authority_node.signed.usd is None
    # Its own network in the VLAN, or the nodes' network without a VLAN: accepted.
    _commit(UscConfig(management_address="192.168.10.6/24"),
            UsdConfig(name=USDN, management_address="10.99.0.5/24", management_vlan=30))
    assert [m.cidr for m in authority_node.management_addresses()] == [
        "10.99.0.5/24", "192.168.10.6/24"]
