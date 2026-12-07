"""A node whose address changed (a new DHCP lease) is found again from its HIAs."""

import os
from types import SimpleNamespace

from nan_runtime.state import StateDirectory

from usmd_rdsh.node.ncp.codec import Command, Role
from usmd_rdsh.node.nndp import Neighbor
from usmd_rdsh.node.node import Node
from usmd_rdsh.node.states import State
from usmd_rdsh.node.wire import now_ms

PEER_ID = "01M5MYAV9N0WM8GM6QBZZ8BAN5"
OLD, NEW = "172.20.58.110", "172.20.94.78"


def _node_with_peer(tmp_path):
    """A node whose table holds a peer recorded at OLD, with an empty NIT (its
    TTL ran out while the peer could not be reached)."""
    node = Node(StateDirectory(tmp_path))
    key, x25519 = os.urandom(32), os.urandom(32)
    entry = SimpleNamespace(
        key=key, token=SimpleNamespace(node_key=key, roles=[int(Role.NODE_EXECUTOR)]),
        record=SimpleNamespace(node_id=PEER_ID, address=OLD, x25519=x25519))
    node.tables.nodes.get = lambda k: entry if k == key else None
    node.nndp = SimpleNamespace(neighbors={})
    return node, key, x25519


def _hear(node, key, x25519, address):
    neighbor = Neighbor(key, address, PEER_ID, int(State.ACTIVE), x25519, [], now_ms(),
                        15_000, now_ms())
    node.nndp.neighbors[(key, address)] = neighbor
    node._on_neighbor(neighbor, False)  # pylint: disable=protected-access
    return neighbor


def test_a_peer_heard_at_a_new_address_is_associated_with_it(tmp_path):
    node, key, x25519 = _node_with_peer(tmp_path)
    assert not node.tables.nit.knows(key)
    _hear(node, key, x25519, NEW)
    assert node.tables.nit.accepts(key, NEW) and node.tables.nit.address_of(key) == NEW
    assert node.tables.nal.allows(key, Role.NODE_EXECUTOR)


def test_an_hia_with_another_x25519_key_is_not_associated(tmp_path):
    node, key, _x25519 = _node_with_peer(tmp_path)
    _hear(node, key, os.urandom(32), NEW)
    assert not node.tables.nit.knows(key)


def test_an_excluded_peer_is_not_associated(tmp_path):
    node, key, x25519 = _node_with_peer(tmp_path)
    node.tables.exclusions.exclude(key, State.EXCLUDED_NIT_ASSOCIATION)
    _hear(node, key, x25519, NEW)
    assert not node.tables.nit.knows(key)


def test_ncp_from_a_new_address_is_accepted_once_heard_and_excluded_otherwise(tmp_path):
    node, key, x25519 = _node_with_peer(tmp_path)
    node.tables.endorsements[key] = object()  # endorsement already checked
    check = node._check_sender  # pylint: disable=protected-access
    # Not heard there: the key is unknown to the NIT, the message refused.
    assert check(Command.GET_STATUS, key, NEW) not in (False, None)
    assert not node.tables.exclusions.is_excluded(key)
    # Heard there: accepted, and the NIT carries the new address.
    node.nndp.neighbors[(key, NEW)] = Neighbor(key, NEW, PEER_ID, int(State.ACTIVE), x25519,
                                               [], now_ms(), 15_000, now_ms())
    assert check(Command.GET_STATUS, key, NEW) is False
    assert node.tables.nit.accepts(key, NEW)
    # A third address, never heard, with the key in the NIT: excluded [NCP 7.6].
    assert check(Command.GET_STATUS, key, "172.20.99.1") is None
    assert node.tables.exclusions.is_excluded(key)
