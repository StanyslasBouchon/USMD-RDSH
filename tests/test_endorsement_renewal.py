"""EXPO-33: an admitted node stays endorsed after its token or packet expired.

The founder signs its self-endorsement afresh with USD parameter 0x000D, not
its token's expiry; an endorsed node renews its packet with its endorser
(Renew_endorsement, extension 0x001B); a genuine but expired packet is a
temporary exclusion (0x4200), no longer a permanent one (0x4100).
"""

import asyncio

from nan_runtime.state import StateDirectory

from usmd_rdsh.node.authority import Authority
from usmd_rdsh.node.crypto import b64u
from usmd_rdsh.node.ncp.codec import Command, CreationToken, EndorsementPacket, Role
from usmd_rdsh.node.node import Node
from usmd_rdsh.node.states import State
from usmd_rdsh.node.wire import Reader, now_ms

DAY = 24 * 3600 * 1000
USDN = "01JAB7R9F2W5H1N3S8D0Q4K6ME"


def _node(tmp_path, name, address, authority):
    node = Node(StateDirectory(tmp_path / name))
    s = node.settings
    s.address = s.bind_address = address
    s.ncp_port = 19992
    s.nndp_enabled = False
    s.usc_anchor = b64u(authority.usc.public)
    s.usd_anchor = b64u(authority.usd.public)
    s.ncp_retransmit = 0.5
    s.relay_delay = 0.05
    s.raft_election = (0.5, 1.0)
    s.raft_heartbeat = 0.1
    return node


async def _until(predicate, timeout=10.0):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.05)
    return False


async def _admit(node, endorser, address):
    assert await node.request_approval(endorser.key, address, endorser.identity.x25519_public)
    assert await _until(lambda: len(node.tables.nodes.entries) >= 2)
    await node.finish_synchronisation()
    assert node.state == State.ACTIVE


def _expired_founder_token(authority, node):
    """The founder token as it was on the VMs: issued 6 weeks ago, 7 days long."""
    issued = now_ms() - 42 * DAY
    return CreationToken(USDN, node.key, [Role.NODE_EXECUTOR], issued, issued + 7 * DAY,
                         b"", founder=True).sign(authority.usd)


def _forget(verifier, key):
    """What a restart of either side leaves: no verified packet, no exclusion."""
    verifier.tables.endorsements.pop(key, None)
    verifier.tables.exclusions.by_key.pop(key, None)


def test_expired_packets_no_longer_exclude_admitted_nodes(tmp_path):
    asyncio.run(_scenario(tmp_path))


async def _scenario(tmp_path):  # pylint: disable=too-many-statements
    authority = Authority(StateDirectory(tmp_path / "operator"))
    authority.generate("usc")
    authority.generate("usd")

    a = _node(tmp_path, "a", "127.0.0.2", authority)
    a.token = authority.mint_token(USDN, a.key, [Role.NODE_EXECUTOR], validity_ms=DAY,
                                   founder=True)
    await a.start()
    await a.found()
    b = _node(tmp_path, "b", "127.0.0.3", authority)
    b.token = authority.mint_token(USDN, b.key, [Role.NODE_EXECUTOR], validity_ms=DAY)
    c = _node(tmp_path, "c", "127.0.0.4", authority)
    c.token = authority.mint_token(USDN, c.key, [Role.NODE_EXECUTOR], validity_ms=DAY)
    await b.start()
    await c.start()
    try:
        await _admit(b, a, "127.0.0.2")
        await _admit(c, a, "127.0.0.2")
        assert await _until(lambda: c.tables.nodes.get(b.key) is not None)

        # 1. The founder's token expired long ago (node1 on the VMs, EXPO-33).
        # Its peer checks it again after a restart and keeps it.
        a.token = _expired_founder_token(authority, a)
        _forget(b, a.key)
        await b.verify_endorsement_of(a.key, "127.0.0.2")
        assert not b.tables.exclusions.is_excluded(a.key)
        assert b.tables.endorsements[a.key].expiration > now_ms() + 20 * DAY

        # 2. An endorsed node whose packet expired: a peer that is not its
        # endorser excludes it for a while only, not for good.
        old = b.endorsement
        expired = EndorsementPacket(a.key, old.node_id, old.node_key, old.node_x25519,
                                    list(old.roles), now_ms() - DAY).sign(a.identity.signing)
        a.tables.nel = [p for p in a.tables.nel if p.node_key != b.key] + [expired]
        b.endorsement = expired
        _forget(c, b.key)
        await c.verify_endorsement_of(b.key, "127.0.0.3")
        verdict = c.tables.exclusions.by_key[b.key]
        assert verdict.state == State.EXCLUDED_UNVERIFIABLE_ENDORSEMENT
        assert verdict.until is not None

        # It renews at startup (packet due), and is accepted once the exclusion ends.
        assert b.endorsement_due()
        assert await b.renew_endorsement()
        assert b.endorsement.expiration > now_ms() + 20 * DAY
        assert b.endorsement.serial != expired.serial
        assert [p for p in a.tables.nel if p.node_key == b.key] == [b.endorsement]
        assert not b.endorsement_due()
        _forget(c, b.key)
        await c.verify_endorsement_of(b.key, "127.0.0.3")
        assert not c.tables.exclusions.is_excluded(b.key)
        assert c.tables.endorsements[b.key].serial == b.endorsement.serial

        # The renewal survives a restart of the endorsed node (admission.json).
        saved = Node(StateDirectory(tmp_path / "b"))
        assert saved.endorsement is not None
        assert saved.endorsement.serial == b.endorsement.serial

        # 3. A peer that fetched the previous packet just before the renewal
        # still gets it approved by the endorser.
        previous = EndorsementPacket(a.key, old.node_id, old.node_key, old.node_x25519,
                                     list(old.roles), now_ms() + DAY).sign(a.identity.signing)
        answer = await c.call(a.key, Command.VERIFY_ENDORSEMENT, previous.encode())
        assert Reader(answer).boolean()
        # ... but not once the node is no longer endorsed (revocation).
        a.tables.nel = [p for p in a.tables.nel if p.node_key != b.key]
        answer = await c.call(a.key, Command.VERIFY_ENDORSEMENT, b.endorsement.encode())
        assert not Reader(answer).boolean()

        # 4. Only the endorsed node renews, and only with its own endorser.
        assert not await b.renew_endorsement()  # no longer in A's NEL
        c_packet = c.endorsement
        b.endorsement = c_packet
        assert not await b.renew_endorsement()  # C's packet, sent by B

        # 5. A forged packet is still a permanent exclusion [NCP 7.4].
        forged = EndorsementPacket(a.key, c_packet.node_id, c_packet.node_key,
                                   c_packet.node_x25519, list(c_packet.roles),
                                   now_ms() + DAY).sign(b.identity.signing)
        forged.endorser = a.key  # signature by B under A's name
        c.endorsement = forged
        _forget(b, c.key)
        await b.verify_endorsement_of(c.key, "127.0.0.4")
        assert b.tables.exclusions.by_key[c.key].state == State.EXCLUDED_INVALID_ENDORSEMENT
        assert b.tables.exclusions.by_key[c.key].until is None
    finally:
        await c.stop()
        await b.stop()
        await a.stop()


def test_renewal_is_due_past_half_the_validity(tmp_path):
    node = Node(StateDirectory(tmp_path / "n"))
    assert not node.endorsement_due()  # not endorsed (founder or not admitted)
    validity = node.endorsement_validity_ms()
    assert validity == 30 * DAY  # USD parameter 0x000D by default
    now = now_ms()
    node.endorser = b"\x01" * 32
    node.endorsement = EndorsementPacket(node.endorser, node.node_id, node.key,
                                         node.identity.x25519_public, [Role.NODE_EXECUTOR],
                                         now + validity // 2 + 60_000)
    assert not node.endorsement_due(now)
    assert node.endorsement_due(now + 120_000)
    node.endorsement.expiration = now - 1
    assert node.endorsement_due(now)
