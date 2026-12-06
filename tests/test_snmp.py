"""SNMP agent of the node: BER, GET/GETNEXT/GETBULK, access, traps, USMD-MIB, console."""

import asyncio
import socket

import pytest
from nan_actions.views import ConfigDocument
from nan_runtime.state import StateDirectory

from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.cli.shell import ShellFactory
from usmd_rdsh.cli.store import ConfigStore, TokenStore
from usmd_rdsh.cli.views.system import SnmpConfig, UsmUserConfig
from usmd_rdsh.node.node import Node
from usmd_rdsh.snmp import ber, host, mib, usm
from usmd_rdsh.snmp.agent import SnmpAgent, parse_receivers
from usmd_rdsh.snmp.ber import Value
from usmd_rdsh.snmp.usm import AuthProtocol, PrivProtocol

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


def test_a_second_commit_listens_again_on_the_same_port():
    """A commit that changes the agent closes its socket and binds the same port
    again at once: the old socket is released a loop turn after close()."""
    agent = SnmpAgent(snapshot=lambda **_kw: mib.Snapshot.of(dict(PAIRS)))
    port = _free_port()
    loop = asyncio.new_event_loop()
    try:
        for community in ("public", "other", "third"):
            loop.run_until_complete(agent.reconfigure(SnmpConfig(
                status=True, listen_address="127.0.0.1", port=port, community=community)))
            assert agent.listening and agent.error == "", agent.error
            assert agent.address == f"127.0.0.1:{port}"
    finally:
        loop.run_until_complete(agent.stop())
        loop.close()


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


# -- SNMPv3 -------------------------------------------------------------------

PASS = "usmdpass123"


def test_keys_match_rfc_3414_a3():
    """RFC 3414 A.3: 'maplesyrup' localised to engine 00..02."""
    engine = bytes.fromhex("000000000000000000000002")
    md5 = usm.password_to_key(b"maplesyrup", AuthProtocol.MD5)
    assert md5.hex() == "9faf3283884e92834ebc9847d8edd963"
    assert usm.localize(md5, engine, AuthProtocol.MD5).hex() == "526f5eed9fcce26f8964c2930787d82b"
    sha = usm.password_to_key(b"maplesyrup", AuthProtocol.SHA)
    assert sha.hex() == "9fb5cc0381497b3793528939ff788d5d79145211"
    assert usm.localize(sha, engine, AuthProtocol.SHA).hex() == \
        "6695febc9288e36282235fc7151f128497b38f3f"


class _State:
    def __init__(self):
        self.files = {}

    def read_json(self, name, default=None):
        return self.files.get(name, default)

    def write_json(self, data, name):
        self.files[name] = data


def _v3_agent(*users, state=None):
    agent = _agent()
    agent._state = state  # pylint: disable=protected-access
    engine = agent.load_engine()
    for name, auth, priv in users:
        agent.users[name.encode()] = usm.User.build(
            name, engine.engine_id, auth, PASS, priv, PASS + "x")
    return agent


def _v3_request(agent, user, tag, oids, *, engine_id=None, boots=None, engine_time=None,
                flags=None, key_user=None, field1=0, field2=0):
    """A manager's request, built as our own engine would build it."""
    real = agent.engine
    engine = usm.Engine(real.engine_id if engine_id is None else engine_id,
                        real.boots if boots is None else boots)
    if engine_time is not None:
        engine.started = real.started + real.time - engine_time
    else:
        engine.started = real.started
    pdu = ber.sequence(
        ber.encode(Value.integer(77)), ber.encode(Value.integer(field1)),
        ber.encode(Value.integer(field2)),
        ber.sequence(*(ber.sequence(ber.encode(Value.oid(o)), ber.encode(ber.NULL_VALUE))
                       for o in oids)), tag=tag)
    flags = (user.flags if user else 0) if flags is None else flags
    return usm.build(msg_id=5, max_size=65507, flags=flags | usm.FLAG_REPORTABLE, engine=engine,
                     user=key_user or user, user_name=user.name if user else b"",
                     context_engine_id=engine.engine_id, pdu=pdu)


def _v3_answer(data, user=None):
    """(pdu tag, error status, varbinds) of an answer, decrypted with *user*'s key."""
    message = usm.parse(data)
    scoped = message.scoped
    if message.encrypted:
        scoped = user.decrypt(scoped, message.priv_params, message.boots, message.engine_time)
    if message.flags & usm.FLAG_AUTH:
        usm.check_digest(message, user)
    _ce, _cn, tag, pdu = usm.parse_scoped(scoped)
    fields = ber.children(pdu)
    varbinds = []
    for _t, vb in ber.children(fields[3][1]):
        (_, oid), (vtag, vbody) = ber.children(vb)
        varbinds.append((ber.decode_oid(oid), ber.decode_value(vtag, vbody)))
    return tag, ber.decode_int(fields[1][1]), varbinds


@pytest.mark.parametrize("auth,priv", [
    (AuthProtocol.SHA, PrivProtocol.AES), (AuthProtocol.MD5, PrivProtocol.DES),
    (AuthProtocol.SHA256, PrivProtocol.AES256), (AuthProtocol.SHA512, PrivProtocol.AES192),
    (AuthProtocol.SHA224, PrivProtocol.NONE), (AuthProtocol.NONE, PrivProtocol.NONE),
])
def test_v3_get_at_every_level(auth, priv):
    agent = _v3_agent(("ops", auth, priv))
    user = agent.users[b"ops"]
    answer = agent.handle(_v3_request(agent, user, ber.GET, [SYS_OBJECT_ID]), "10.0.0.5")
    tag, status, varbinds = _v3_answer(answer, user)
    assert (tag, status) == (ber.RESPONSE, 0)
    assert varbinds == [(SYS_OBJECT_ID, Value.oid(mib.USMD_NODE))]
    assert usm.parse(answer).level == user.flags  # answered at the request's level


def test_v3_discovery_reports_the_engine():
    agent = _v3_agent(("ops", AuthProtocol.SHA, PrivProtocol.AES))
    report = agent.handle(_v3_request(agent, None, ber.GET, [], engine_id=b""), "10.0.0.5")
    message = usm.parse(report)
    assert message.engine_id == agent.engine.engine_id
    assert message.boots == agent.engine.boots and message.level == 0
    tag, _status, varbinds = _v3_answer(report)
    assert tag == ber.REPORT and varbinds[0][0] == usm.UNKNOWN_ENGINE_IDS


def test_v3_refusals_are_reported():
    agent = _v3_agent(("ops", AuthProtocol.SHA, PrivProtocol.AES),
                      ("auth", AuthProtocol.SHA256, PrivProtocol.NONE))
    ops, auth = agent.users[b"ops"], agent.users[b"auth"]

    def report_of(data, user=None):
        tag, _status, varbinds = _v3_answer(agent.handle(data, "10.0.0.5"), user)
        assert tag == ber.REPORT
        return varbinds[0][0]

    ghost = usm.User.build("ghost", agent.engine.engine_id, AuthProtocol.SHA, PASS,
                           PrivProtocol.NONE, "")
    assert report_of(_v3_request(agent, ghost, ber.GET, [SYS_DESCR])) == usm.UNKNOWN_USER_NAMES
    wrong = usm.User.build("ops", agent.engine.engine_id, AuthProtocol.SHA, "otherpass1",
                           PrivProtocol.AES, "otherpass2")
    assert report_of(_v3_request(agent, wrong, ber.GET, [SYS_DESCR])) == usm.WRONG_DIGESTS
    # authPriv user asked at authNoPriv, authNoPriv user asked at authPriv.
    assert report_of(_v3_request(agent, ops, ber.GET, [SYS_DESCR], flags=usm.FLAG_AUTH)) == \
        usm.UNSUPPORTED_SEC_LEVELS
    assert report_of(_v3_request(agent, auth, ber.GET, [SYS_DESCR],
                                 flags=usm.FLAG_AUTH | usm.FLAG_PRIV, key_user=ops)) == \
        usm.UNSUPPORTED_SEC_LEVELS
    # Out of the time window: reported authenticated, so the manager trusts it.
    late = agent.handle(_v3_request(agent, auth, ber.GET, [SYS_DESCR], boots=7), "10.0.0.5")
    assert usm.parse(late).level == usm.FLAG_AUTH
    assert _v3_answer(late, auth)[2][0][0] == usm.NOT_IN_TIME_WINDOWS
    far = _v3_request(agent, auth, ber.GET, [SYS_DESCR],
                      engine_time=agent.engine.time + 1000)
    assert report_of(far, auth) == usm.NOT_IN_TIME_WINDOWS
    assert agent.stats.usm[usm.UNSUPPORTED_SEC_LEVELS] == 2
    # A v3 message with no user configured is not served at all.
    assert _agent().handle(_v3_request(agent, ops, ber.GET, [SYS_DESCR]), "10.0.0.5") is None


def test_v3_walk_set_and_bulk():
    agent = _v3_agent(("ops", AuthProtocol.SHA256, PrivProtocol.AES))
    ops = agent.users[b"ops"]
    _tag, status, _vb = _v3_answer(
        agent.handle(_v3_request(agent, ops, ber.SET, [SYS_DESCR]), "10.0.0.5"), ops)
    assert status == NOT_WRITABLE_V2
    _tag, status, varbinds = _v3_answer(agent.handle(
        _v3_request(agent, ops, ber.GET_BULK, [mib.SYSTEM], field2=50), "10.0.0.5"), ops)
    assert [o for o, v in varbinds if v.tag != ber.END_OF_MIB_VIEW] == sorted(PAIRS)


NOT_WRITABLE_V2 = 17


def test_engine_boots_count_up_and_follow_the_engine_id():
    state = _State()
    first = SnmpAgent(state=state).load_engine()
    second = SnmpAgent(state=state).load_engine()
    assert second.engine_id == first.engine_id and second.boots == first.boots + 1
    assert first.engine_id[:5] == bytes.fromhex("8001029805")  # PEN 66200, format octets
    other = SnmpAgent(state=state).load_engine(bytes.fromhex("800102980501020304"))
    assert other.boots == 1


def test_v3_traps_are_signed_and_encrypted_by_this_engine():
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 0))
    receiver.settimeout(5)
    agent = SnmpAgent(snapshot=_fake(PAIRS), state=_State())
    users = {"traps": UsmUserConfig(name="traps", auth="sha256", auth_password=PASS,
                                    priv="aes", priv_password=PASS + "x")}
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(agent.reconfigure(SnmpConfig(
            status=True, listen_address="127.0.0.1", port=_free_port(),
            trap_receivers=[f"127.0.0.1:{receiver.getsockname()[1]}"], trap_version="v3",
            trap_user="traps"), users))
        assert agent.versions == ["v3"]  # no community: v1/v2c are not served
        trap, _ = receiver.recvfrom(4096)
        message = usm.parse(trap)
        assert message.engine_id == agent.engine.engine_id and message.user_name == b"traps"
        tag, _status, varbinds = _v3_answer(trap, agent.users[b"traps"])
        assert tag == ber.TRAP_V2 and varbinds[1][1] == Value.oid(mib.COLD_START)
    finally:
        loop.run_until_complete(agent.stop())
        loop.close()
        receiver.close()


def test_usm_users_are_configured_from_the_console(factory):
    out = _run(factory, "config system snmp", "set status enable", "end")
    assert "usm-user" in out  # neither a community nor a user yet
    out = _run(factory, "config system usm-user", "edit nms", "set auth sha256",
               f"set auth-password {PASS}", "set priv aes", "set priv-password short", "end")
    assert "8 characters" in out
    out = _run(factory, "config system usm-user", "edit nms", "set auth sha256",
               f"set auth-password {PASS}", "set priv aes256", f"set priv-password {PASS}x",
               "next", "end", "config system snmp", "set status enable",
               "set trap-receivers 10.0.0.9", "set trap-version v3", "set trap-user nms", "end",
               "show snmp", "show running-config")
    assert "nms (authPriv, sha256/aes256)" in out
    assert PASS not in out
    assert RUNTIME.config("system usm-user")["nms"].priv == PrivProtocol.AES256
    out = _run(factory, "config system snmp", "set trap-user nobody", "end")
    assert "trap-user" in out


def test_usmd_yaml_carries_the_usm_users():
    from usmd_rdsh.cli import yaml_config

    text = ("system:\n  snmp:\n    status: true\n    trap-version: v3\n    trap-user: nms\n"
            "  usm-user:\n    nms:\n      auth: sha256\n      auth-password: usmdpass123\n"
            "      priv: aes\n      priv-password: usmdpass123x\n")
    loaded = yaml_config.parse(text)
    assert loaded.warnings == []
    rows = loaded.document.rows(("system", "usm-user"))
    assert rows["nms"]["auth"] == "sha256" and rows["nms"]["name"] == "nms"
    again = yaml_config.parse(yaml_config.dump(loaded.document))
    assert again.document.rows(("system", "usm-user")) == rows


# -- the host -----------------------------------------------------------------


def test_host_mibs_are_served(tmp_path):
    reader = host.Host(StateDirectory(tmp_path))
    snap = mib.snapshot(host=reader, runtime=_NoNode())

    def table(prefix):
        return [o for o in snap.oids if o[:len(prefix)] == prefix]

    assert snap.get(host.IF_NUMBER).value == len(table(host.IF_ENTRY + (1,))) > 0
    assert table(host.IF_X_ENTRY + (6,))  # ifHCInOctets
    assert snap.get(host.HR_STORAGE_ENTRY + (3, 1)) == Value.string("Physical memory")
    assert table(host.HR_STORAGE_ENTRY + (3,))[-1][-1] >= host.FIRST_VOLUME  # a volume
    loads = table(host.HR_PROCESSOR_ENTRY + (2,))
    assert loads and loads[0][-1] == host.FIRST_PROCESSOR
    assert all(0 <= snap.get(o).value <= 100 for o in loads)
    assert snap.get(host.UCD_MEMORY + (5, 0)).value > 0  # memTotalReal
    assert snap.get(host.UCD_LA_ENTRY + (2, 1)) == Value.string("Load-1")
    assert snap.get(host.UCD_SYSTEM_STATS + (53, 0)).tag == ber.COUNTER32  # ssCpuRawIdle
    assert table(host.IP_ADDR_ENTRY + (1,))
    assert len(snap.get(host.HR_SYSTEM + (2, 0)).value) == 11  # DateAndTime with its zone


def test_host_volumes_keep_their_index(tmp_path):
    state = StateDirectory(tmp_path)
    first = host.IndexMap(state)
    assert first.index("volume", "/", 31) == 31
    assert first.index("volume", "/srv", 31) == 32
    again = host.IndexMap(state)
    assert again.index("volume", "/data", 31) == 33  # /srv's index is kept for it
    assert again.index("volume", "/srv", 31) == 32


def test_host_is_not_read_on_the_event_loop_while_refreshed_in_the_background():
    reader = host.Host(None)
    reader.background = True
    pairs = {}
    reader.fill(pairs, 0.0)
    assert pairs == {}  # nothing yet: the thread's first read is not done
    reader.refresh()
    reader.fill(pairs, 0.0)
    assert host.IF_NUMBER in pairs


def test_ipv6_prefix_and_linux_interfaces(tmp_path):
    assert host._prefix6("ffff:ffff:ffff:ffff::") == 64  # pylint: disable=protected-access
    assert host._prefix6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") == 128  # pylint: disable=protected-access
    assert host._prefix6("64") == 64  # pylint: disable=protected-access
    net = tmp_path / "net"
    for name, kind, flags, oper, carrier in (("lo", 772, "0x9", "unknown", "1"),
                                             ("eth0", 1, "0x1003", "up", "1"),
                                             ("br0", 1, "0x1003", "down", "0")):
        base = net / name
        base.mkdir(parents=True)
        (base / "type").write_text(str(kind))
        (base / "flags").write_text(flags)
        (base / "operstate").write_text(oper)
        (base / "carrier").write_text(carrier)
    (net / "br0" / "bridge").mkdir()
    reader = host.Host(None, sys_net=net)
    assert [reader._if_type(n) for n in ("lo", "eth0", "br0")] == [24, 6, 209]  # pylint: disable=protected-access
    assert reader._status("lo", False)[:2] == (1, 1)  # pylint: disable=protected-access
    assert reader._status("br0", True)[:2] == (1, 2)  # pylint: disable=protected-access


class _NoNode:
    node = None
    started_at = 0.0

    @staticmethod
    def hostname():
        return "test"


def test_arp_ndp_and_fdb_tables(tmp_path, monkeypatch):
    """ip -j neigh and bridge -j fdb as iproute2 prints them, on a bridge br0 with port eth1."""
    net = tmp_path / "net"
    (net / "br0" / "bridge").mkdir(parents=True)
    (net / "br0" / "brif" / "eth1").mkdir(parents=True)
    (net / "br0" / "address").write_text("02:00:00:00:00:01")
    indexes = {"eth0": 2, "br0": 3, "eth1": 4}
    monkeypatch.setattr(host, "_if_indexes", lambda: indexes)
    outputs = {
        "ip": [{"dst": "10.0.0.1", "dev": "eth0", "lladdr": "00:15:5d:0f:9a:2c",
                "state": ["REACHABLE"]},
               {"dst": "10.0.0.9", "dev": "eth0", "state": ["FAILED"]},
               {"dst": "fe80::1", "dev": "br0", "lladdr": "2a:25:7b:84:6e:ac",
                "state": ["STALE"]}],
        "bridge": [{"mac": "33:33:00:00:00:01", "ifname": "eth0", "flags": ["self"],
                    "state": "permanent"},
                   {"mac": "02:00:00:00:00:01", "ifname": "br0", "master": "br0",
                    "state": "permanent", "vlan": 1},
                   {"mac": "de:50:ca:89:37:5c", "ifname": "eth1", "master": "br0",
                    "state": "", "vlan": 10}],
    }
    monkeypatch.setattr(host, "_json_command", lambda *argv: outputs[argv[0]])
    reader = host.Host(None, sys_net=net)
    pairs = {}
    reader._neighbours(pairs)  # pylint: disable=protected-access
    reader._fdb(pairs)  # pylint: disable=protected-access
    media = host.IP_NET_TO_MEDIA_ENTRY
    assert pairs[media + (2, 2, 10, 0, 0, 1)] == Value.string(bytes.fromhex("00155d0f9a2c"))
    assert media + (2, 2, 10, 0, 0, 9) not in pairs  # a failed resolution has no MAC
    physical = host.IP_NET_TO_PHYSICAL_ENTRY
    v6 = (3, 2, 16, 0xfe, 0x80) + (0,) * 13 + (1,)
    assert pairs[physical + (7,) + v6] == Value.integer(2)  # stale
    assert pairs[physical + (6, 2, 1, 4, 10, 0, 0, 9)] == Value.integer(2)  # invalid
    assert pairs[host.DOT1D_BASE_PORT_ENTRY + (2, 4)] == Value.integer(4)
    learned = tuple(bytes.fromhex("de50ca89375c"))
    assert pairs[host.DOT1D_TP_FDB_ENTRY + (2,) + learned] == Value.integer(4)
    assert pairs[host.DOT1D_TP_FDB_ENTRY + (3,) + learned] == Value.integer(host.FDB_LEARNED)
    assert pairs[host.DOT1Q_TP_FDB_ENTRY + (2, 10) + learned] == Value.integer(4)
    own = tuple(bytes.fromhex("020000000001"))
    assert pairs[host.DOT1D_TP_FDB_ENTRY + (2,) + own] == Value.integer(0)
    assert pairs[host.DOT1D_TP_FDB_ENTRY + (3,) + own] == Value.integer(host.FDB_SELF)
    assert host.DOT1D_TP_FDB_ENTRY + (2, 0x33, 0x33, 0, 0, 0, 1) not in pairs  # NIC multicast
