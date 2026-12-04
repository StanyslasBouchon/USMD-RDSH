"""SNMP agent of the node: BER, GET/GETNEXT/GETBULK, access, traps, USMD-MIB, console."""

import asyncio
import socket

import pytest
from nan_actions.views import ConfigDocument
from nan_runtime.state import StateDirectory

from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.cli.shell import ShellFactory
from usmd_rdsh.cli.store import ConfigStore, TokenStore
from usmd_rdsh.cli.views.system import SnmpConfig
from usmd_rdsh.node.node import Node
from usmd_rdsh.snmp import ber, mib
from usmd_rdsh.snmp.agent import SnmpAgent, parse_receivers
from usmd_rdsh.snmp.ber import Value

SYS_DESCR = mib.SYSTEM + (1, 0)
SYS_OBJECT_ID = mib.SYSTEM + (2, 0)


def _request(tag, varbinds, *, community=b"public", version=1, field1=0, field2=0,
             request_id=42):
    pdu = ber.sequence(
        ber.encode(Value.integer(request_id)), ber.encode(Value.integer(field1)),
        ber.encode(Value.integer(field2)),
        ber.sequence(*(ber.sequence(ber.encode(Value.oid(o)), ber.encode(ber.NULL_VALUE))
                       for o in varbinds)),
        tag=tag)
    return ber.sequence(ber.encode(Value.integer(version)), ber.encode(Value.string(community)),
                        pdu)


def _response(data):
    """(request id, error status, error index, [(oid, Value)])."""
    _tag, body, _ = ber.read_tlv(data)
    parts = ber.children(body)
    pdu_tag, pdu = parts[2]
    fields = ber.children(pdu)
    varbinds = []
    for _vb_tag, vb in ber.children(fields[3][1]):
        (_, oid), (vtag, vbody) = ber.children(vb)
        varbinds.append((ber.decode_oid(oid), ber.decode_value(vtag, vbody)))
    return pdu_tag, ber.decode_int(fields[0][1]), ber.decode_int(fields[1][1]), \
        ber.decode_int(fields[2][1]), varbinds


def _fake(pairs):
    return lambda **_kw: mib.Snapshot.of(pairs)


PAIRS = {
    SYS_DESCR: Value.string("USMD-RDSH node"),
    SYS_OBJECT_ID: Value.oid(mib.USMD_NODE),
    mib.NODE_ID_0: Value.string("01JAB7R9F2W5H1N3S8D0Q4K6ME"),
    mib.NODE_STATE_0: Value.integer(0x2000),
    mib.LOAD_REFERENCE_0: Value.gauge(120),
}


def _agent(pairs=None, **settings):
    agent = SnmpAgent(snapshot=_fake(pairs or PAIRS))
    agent.community = b"public"
    for name, value in settings.items():
        setattr(agent, name, value)
    return agent


def test_ber_round_trips():
    for value in (0, 1, 127, 128, 255, 256, -1, -128, -129, 2**31 - 1, -(2**31)):
        _tag, body, _ = ber.read_tlv(ber.encode(Value.integer(value)))
        assert ber.decode_int(body) == value
    for oid in ((1, 3, 6, 1, 4, 1, 66200, 3, 2, 1, 1, 0), (2, 999, 3), (1, 3, 268435455)):
        _tag, body, _ = ber.read_tlv(ber.encode(Value.oid(oid)))
        assert ber.decode_oid(body) == oid
    _tag, body, _ = ber.read_tlv(ber.encode(Value.gauge(0xFFFFFFFF)))
    assert body == b"\x00\xff\xff\xff\xff"  # unsigned: a leading zero keeps it positive
    long = ber.encode(Value.string(b"x" * 300))
    assert long[:4] == b"\x04\x82\x01\x2c"


def test_get_answers_and_v2c_exceptions():
    agent = _agent()
    tag, rid, status, _index, varbinds = _response(agent.handle(
        _request(ber.GET, [SYS_OBJECT_ID, mib.NODE_ID_0, mib.NODE_INFO + (2, 7),
                           (1, 3, 6, 1, 9, 9, 9)]), "10.0.0.5"))
    assert (tag, rid, status) == (ber.RESPONSE, 42, 0)
    assert varbinds[0] == (SYS_OBJECT_ID, Value.oid((1, 3, 6, 1, 4, 1, 66200, 3, 1, 1)))
    assert varbinds[1][1] == Value.string("01JAB7R9F2W5H1N3S8D0Q4K6ME")
    assert varbinds[2][1].tag == ber.NO_SUCH_INSTANCE  # object known, instance not
    assert varbinds[3][1].tag == ber.NO_SUCH_OBJECT
    assert agent.stats.gets == 1 and agent.stats.last_manager == "10.0.0.5"


def test_v1_reports_no_such_name():
    agent = _agent()
    _tag, _rid, status, index, _vb = _response(agent.handle(
        _request(ber.GET, [SYS_DESCR, (1, 3, 6, 1, 9)], version=0), "10.0.0.5"))
    assert (status, index) == (2, 2)
    _tag, _rid, status, index, _vb = _response(agent.handle(
        _request(ber.GET_NEXT, [mib.LOAD_REFERENCE_0], version=0), "10.0.0.5"))
    assert (status, index) == (2, 1)  # end of the MIB


def test_walk_with_getnext_visits_every_instance_in_order():
    agent = _agent()
    seen, oid = [], (1, 3)
    while True:
        _tag, _rid, _status, _index, varbinds = _response(
            agent.handle(_request(ber.GET_NEXT, [oid]), "10.0.0.5"))
        oid, value = varbinds[0]
        if value.tag == ber.END_OF_MIB_VIEW:
            break
        seen.append(oid)
    assert seen == sorted(PAIRS)


def test_getbulk_repeats_and_stops_at_the_end():
    agent = _agent()
    _tag, _rid, status, _index, varbinds = _response(agent.handle(
        _request(ber.GET_BULK, [SYS_DESCR, mib.SYSTEM], field1=1, field2=10), "10.0.0.5"))
    assert status == 0
    assert varbinds[0][0] == SYS_OBJECT_ID  # the non-repeater
    repeated = [o for o, v in varbinds[1:] if v.tag != ber.END_OF_MIB_VIEW]
    assert repeated == sorted(PAIRS)
    assert varbinds[-1][1].tag == ber.END_OF_MIB_VIEW
    assert agent.handle(_request(ber.GET_BULK, [SYS_DESCR], version=0), "10.0.0.5") is None


def test_getbulk_is_cut_to_fit():
    big = {mib.OBJECTS + (9, i): Value.string("x" * 200) for i in range(200)}
    agent = _agent(big)
    data = agent.handle(_request(ber.GET_BULK, [mib.OBJECTS], field2=200), "10.0.0.5")
    assert len(data) < 9000
    assert 10 < len(_response(data)[4]) < 200


def test_set_is_refused():
    agent = _agent()
    _tag, _rid, status, index, _vb = _response(
        agent.handle(_request(ber.SET, [SYS_DESCR]), "10.0.0.5"))
    assert (status, index) == (17, 1)  # notWritable
    _tag, _rid, status, _index, _vb = _response(
        agent.handle(_request(ber.SET, [SYS_DESCR], version=0), "10.0.0.5"))
    assert status == 2


def test_wrong_community_version_manager_or_garbage_are_dropped():
    from usmd_rdsh.snmp.agent import parse_managers

    agent = _agent(managers=parse_managers(["10.0.0.0/24", "192.168.1.7"]))
    assert agent.handle(_request(ber.GET, [SYS_DESCR], community=b"private"), "10.0.0.5") is None
    assert agent.handle(_request(ber.GET, [SYS_DESCR], version=3), "10.0.0.5") is None
    assert agent.handle(_request(ber.GET, [SYS_DESCR]), "10.0.1.5") is None
    assert agent.handle(b"\x30\x03\x02\x01", "10.0.0.5") is None
    assert agent.handle(_request(ber.GET, [SYS_DESCR]), "192.168.1.7") is not None
    s = agent.stats
    assert (s.bad_community, s.bad_version, s.denied, s.malformed) == (1, 1, 1, 1)


def test_trap_receivers_are_checked():
    assert parse_receivers(["10.0.0.9", "10.0.0.10:1162"]) == [("10.0.0.9", 162),
                                                               ("10.0.0.10", 1162)]
    with pytest.raises(ValueError):
        parse_receivers(["nms.example:162"])


def test_agent_serves_udp_and_sends_traps():
    """Bind on loopback, walk over UDP, and receive coldStart then a state change."""
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 0))
    receiver.settimeout(5)
    trap_port = receiver.getsockname()[1]
    pairs = dict(PAIRS)
    agent = SnmpAgent(snapshot=lambda **_kw: mib.Snapshot.of(dict(pairs)))

    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(agent.reconfigure(SnmpConfig(
            status=True, listen_address="127.0.0.1", port=_free_port(), community="public",
            trap_receivers=[f"127.0.0.1:{trap_port}"], trap_community="traps")))
        assert agent.listening and agent.error == ""
        host, port = agent.address.split(":")

        trap, _ = receiver.recvfrom(4096)
        _tag, body, _ = ber.read_tlv(trap)
        assert ber.children(body)[1][1] == b"traps"
        tag, _rid, _st, _ix, varbinds = _response(trap)
        assert tag == ber.TRAP_V2 and varbinds[1] == (mib.SNMP_TRAP_OID_0, Value.oid(mib.COLD_START))

        async def ask():
            future = loop.create_future()

            class _P(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr):
                    future.set_result(data)

            transport, _ = await loop.create_datagram_endpoint(
                _P, remote_addr=(host, int(port)))
            transport.sendto(_request(ber.GET, [SYS_OBJECT_ID]))
            data = await asyncio.wait_for(future, 5)
            transport.close()
            return data

        answer = loop.run_until_complete(ask())
        assert _response(answer)[4][0][1] == Value.oid(mib.USMD_NODE)

        assert agent.check() == []  # first look: the baseline
        pairs[mib.NODE_STATE_0] = Value.integer(0x3000)
        assert agent.check() == [mib.NODE_STATE_CHANGE]
        trap, _ = receiver.recvfrom(4096)
        varbinds = _response(trap)[4]
        assert varbinds[1][1] == Value.oid(mib.NODE_STATE_CHANGE)
        assert (mib.NODE_STATE_0, Value.integer(0x3000)) in varbinds
        assert agent.stats.traps_sent == 2
    finally:
        loop.run_until_complete(agent.stop())
        loop.close()
        receiver.close()
    assert not agent.listening


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_vip_owner_change_is_notified():
    pairs = dict(PAIRS)
    pairs[mib.service_name_oid(5)] = Value.string("pg")
    pairs[mib.service_owner_oid(5)] = Value.string("01JAB7R9F2W5H1N3S8D0Q4K6ME")
    agent = SnmpAgent(snapshot=lambda **_kw: mib.Snapshot.of(dict(pairs)))
    agent.check()
    pairs[mib.service_owner_oid(5)] = Value.string("01JAB7R9F2W5H1N3S8D0Q4K6MF")
    assert agent.check() == [mib.VIP_OWNER_CHANGE]


@pytest.fixture(name="factory")
def _factory(tmp_path, monkeypatch):
    monkeypatch.setenv("USMD_STATE_DIR", str(tmp_path))
    RUNTIME.config_store = ConfigStore()
    RUNTIME.tokens = TokenStore()
    RUNTIME.document = ConfigDocument()
    RUNTIME.node = None
    RUNTIME.web = None
    RUNTIME.snmp = None
    yield ShellFactory()
    RUNTIME.node = None


def _run(factory, *lines):
    from nan_runtime.log import reset_log_sink, set_log_sink

    printed = []

    async def go():
        shell = factory.console()
        token = set_log_sink(printed.append)
        try:
            for line in lines:
                await shell.execute_line(line)
        finally:
            reset_log_sink(token)

    asyncio.run(go())
    return "\n".join(printed)


def test_snmp_is_configured_from_the_console(factory):
    out = _run(factory, "config system snmp", "set status enable", "end")
    assert "community" in out  # refused: no community yet
    out = _run(factory, "config system snmp", "set community s3cret", "set status enable",
               "set allowed-managers 10.0.0.0/24", "set trap-receivers 10.0.0.9",
               "set location rack-2", "end", "show snmp", "show running-config")
    assert "Committed 1 node(s)." in out
    assert "1.3.6.1.4.1.66200.3.1.1" in out
    assert "10.0.0.0/24" in out and "10.0.0.9" in out
    assert "s3cret" not in out  # a Secret is never shown
    config = RUNTIME.config("system snmp")
    assert config.status and config.community == "s3cret" and config.location == "rack-2"
    out = _run(factory, "config system snmp", "set trap-receivers nms:abc", "end")
    assert "trap-receivers" in out


def test_snapshot_of_a_node(factory, tmp_path):
    RUNTIME.node = Node(StateDirectory(tmp_path / "node"))
    snap = mib.snapshot(contact="ops@example.org", location="rack-2")
    assert snap.get(SYS_OBJECT_ID) == Value.oid(mib.USMD_NODE)
    assert snap.get(mib.SYSTEM + (4, 0)) == Value.string("ops@example.org")
    assert snap.get(mib.NODE_ID_0) == Value.string(RUNTIME.node.node_id)
    assert snap.get(mib.NODE_STATE_0) == Value.integer(0)  # approval required
    # Every scalar group of USMD-MIB is there, none left out by a failure.
    for group, count in ((mib.NODE_INFO, 10), (mib.DOMAIN, 11), (mib.LOAD, 8),
                         (mib.PROTOCOLS, 6)):
        assert [o for o in snap.oids if o[:len(group)] == group] == \
            [group + (i, 0) for i in range(1, count + 1)]
    assert snap.get(mib.DOMAIN + (8, 0)) == Value.integer(1)  # not a voter


def test_member_index_is_the_node_id():
    index = mib.member_index("01JAB7R9F2W5H1N3S8D0Q4K6ME")
    assert len(index) == 26 and bytes(index).decode() == "01JAB7R9F2W5H1N3S8D0Q4K6ME"


def test_usmd_yaml_carries_the_snmp_section():
    from usmd_rdsh.cli import yaml_config

    text = ("system:\n  snmp:\n    status: true\n    community: s3cret\n"
            "    trap-receivers: [10.0.0.9]\n    location: rack-2\n")
    loaded = yaml_config.parse(text)
    assert loaded.warnings == []
    fields = loaded.document.fields(("system", "snmp"))
    assert fields["community"] == "s3cret" and fields["trap_receivers"] == ["10.0.0.9"]
    again = yaml_config.parse(yaml_config.dump(loaded.document))
    assert again.document.fields(("system", "snmp")) == fields
