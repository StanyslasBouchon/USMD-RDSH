"""``show topology``: the USC, the USD and the nodes a manager draws as clusters."""

import asyncio

from nan_runtime.log import reset_log_sink, set_log_sink
from nan_runtime.state import StateDirectory

from usmd_rdsh.cli import runtime
from usmd_rdsh.cli.actions import show_system, topology
from usmd_rdsh.cli.runtime import RUNTIME, machine_id
from usmd_rdsh.node.authority import Authority
from usmd_rdsh.node.crypto import b64u
from usmd_rdsh.node.ncp.codec import Area, Role, UscProperties, UsdProperties
from usmd_rdsh.node.node import Node
from usmd_rdsh.node.wire import now_ms

USCN = "01JAB7R3KX0Y2P8M4T6VQ9C1DZ"
USD1 = "01JAB7R9F2W5H1N3S8D0Q4K6ME"
USD2 = "01JAB7R9F2W5H1N3S8D0Q4K6MF"


def _node(tmp_path) -> Node:
    auth = Authority(StateDirectory(tmp_path / "auth"))
    auth.generate("usc")
    auth.generate("usd")
    node = Node(StateDirectory(tmp_path / "n"))
    node.settings.address = "10.0.0.1"
    node.settings.usc_anchor, node.settings.usd_anchor = b64u(auth.usc.public), b64u(auth.usd.public)
    version = now_ms()
    usc = UscProperties(USCN, version, auth.usc.public, [USD1, USD2], label="dho").sign(auth.usc)
    usd = UsdProperties(USD1, version, auth.usd.public, [Area(1, "front", "10.9.0.0", 16)],
                        [], {}, label="prod").sign(auth.usc)
    assert node.inject(usc=usc, usd=usd)
    return node


def _show(node):
    RUNTIME.node = node
    lines = []
    sink = set_log_sink(lines.append)
    try:
        result = asyncio.run(topology.show_topology())
        topology._print(result)  # pylint: disable=protected-access
    finally:
        reset_log_sink(sink)
        RUNTIME.node = None
    return result, lines


def test_a_node_shows_its_usc_its_usd_and_itself(tmp_path):
    node = _node(tmp_path)
    result, lines = _show(node)
    assert (result["usc"], result["usc_label"], result["usd"], result["usd_label"]) == \
        (USCN, "dho", USD1, "prod")
    assert result["usds"] == [USD1, USD2] and result["scope"].startswith("usd")
    [row] = result["nodes"]
    assert (row["usc"], row["usd"], row["id"], row["address"]) == \
        (USCN, USD1, node.node_id, "10.0.0.1")
    text = "\n".join(lines)
    assert f"{USCN} (dho)" in text and f"{USD1} (prod)" in text
    assert f"{node.node_id} (self)" in text and "Total nodes: 1 in 1 USD(s)" in text


def test_an_elected_usd_operator_lists_its_roles(tmp_path):
    node = _node(tmp_path)
    node.operators = {int(Role.USD_OPERATOR): {node.node_id}}
    result, _ = _show(node)
    assert result["scope"] == "usd (this USD)"
    assert result["nodes"][0]["roles"] == ["usd-operator"]


def test_no_node_running_shows_nothing(tmp_path):  # pylint: disable=unused-argument
    RUNTIME.node = None
    result = asyncio.run(topology.show_topology())
    assert result["nodes"] == [] and result["usc"] == ""


MACHINE = "0123456789abcdef0123456789abcdef"


def _machine(tmp_path, monkeypatch, text):
    path = tmp_path / "machine-id"
    path.write_text(text, encoding="ascii")
    monkeypatch.setattr(runtime, "MACHINE_ID_FILES", (str(tmp_path / "missing"), str(path)))


def test_the_machine_id_is_read_from_the_host(tmp_path, monkeypatch):
    _machine(tmp_path, monkeypatch, MACHINE.upper() + "\n")
    assert machine_id() == MACHINE
    _machine(tmp_path, monkeypatch, "not a machine id\n")
    assert machine_id() == ""


def test_show_node_and_show_topology_carry_the_machine_id(tmp_path, monkeypatch):
    _machine(tmp_path, monkeypatch, MACHINE + "\n")
    node = _node(tmp_path)
    result, lines = _show(node)
    assert result["nodes"][0]["machine_id"] == MACHINE
    assert "Machine ID" in lines[-3] and MACHINE in lines[-3]
    RUNTIME.node = node
    try:
        assert asyncio.run(show_system.show_node())["machine_id"] == MACHINE
    finally:
        RUNTIME.node = None