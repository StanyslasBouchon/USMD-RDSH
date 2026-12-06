"""Between the configuration tree and the running node.

Two kinds of configuration meet in the tree:

* **local settings** - protocol timers, bootstrap, trust anchors, static NAL:
  this node's own, applied directly to :class:`~usmd_rdsh.node.node.Node`;
* **authority objects** - USC, USD (parameters, service areas, catalogue) and
  mutations [ARCH-02 3.3, 9]: no node decides them. On a node holding the USC
  key a commit builds the objects, signs a new version (the date in ms) and
  injects it; anywhere else the tree mirrors what is in force, and a change is
  refused with the reason.

The node calls :func:`reflect` whenever it applies newer signed objects, so
``show configuration`` and the web forms always show what is in force.
"""

from __future__ import annotations

import base64
import ipaddress
import logging
from pathlib import Path
from typing import Any

import yaml

from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.node.crypto import b64u, unb64u
from usmd_rdsh.node.ncp.codec import (
    Area,
    CatalogEntry,
    MutationProperties,
    Role,
    UscProperties,
    UsdProperties,
)
from usmd_rdsh.node.services import (
    check_file_name,
    load_yaml_stream,
    parse_packages,
    parse_service_file,
)
from usmd_rdsh.node import management
from usmd_rdsh.node.ephemeral import EphemeralError, preparation_document, preparations
from usmd_rdsh.node.signed import MANAGEMENT_CODES, USD_PARAMETERS, is_retired
from usmd_rdsh.node.wire import WireError, is_ulid, now_ms

log = logging.getLogger("usmd_rdsh.cli")

AUTHORITY_PATHS = ("usc", "usd", "service-area", "service", "mutation", "preparation")
_CODES = {name: code for code, (name, *_rest) in USD_PARAMETERS.items()}
_ROLE = {"usc-operator": Role.USC_OPERATOR, "usd-operator": Role.USD_OPERATOR,
         "node-operator": Role.NODE_OPERATOR, "node-executor": Role.NODE_EXECUTOR}


# ---------------------------------------------------------------------------
# Local settings
# ---------------------------------------------------------------------------


async def apply_local(path: str, config: Any) -> None:
    """Push one local node of the tree into the running node."""
    node = RUNTIME.node
    if node is None:
        return
    s = node.settings
    if path == "protocol nndp":
        changed = (s.nndp_enabled, s.hia_interval, s.nndp_freshness_s) != (
            config.status, config.hia_interval, config.freshness_window)
        s.nndp_enabled, s.hia_interval, s.nndp_freshness_s = (
            config.status, config.hia_interval, config.freshness_window)
        if changed and node.nndp is not None:
            await node.restart_nndp()
    elif path == "protocol ncp":
        s.ncp_port = config.port
        s.ncp_retransmit, s.ncp_attempts = config.retransmit_timeout, config.retransmit_attempts
        s.freshness_s = config.freshness_window
        s.properties_interval = config.properties_interval
        s.exclusion_ms = config.exclusion_duration * 1000
        s.relay_delay = config.node_table_relay_delay
        s.reconcile_interval = config.node_table_reconcile
        s.raft_heartbeat = config.raft_heartbeat
        s.raft_election = (config.raft_election_min, config.raft_election_max)
        if node.ncp is not None:
            node.ncp.freshness_ms = s.freshness_s * 1000
            node.ncp.retransmit_s, node.ncp.attempts = s.ncp_retransmit, s.ncp_attempts
    elif path == "protocol sp":
        s.sp_margin, s.sp_flow_idle = config.selection_margin, config.flow_idle_timeout
        s.sp_pending, s.sp_ineligible = config.pending_per_peer, config.ineligible_after_failure
        s.sp_replay_window, s.sp_broadcast_rate = config.replay_window, config.broadcast_rate
        if node.sp is not None:
            node.sp.margin = config.selection_margin
            node.sp.flows.idle_s = config.flow_idle_timeout
            node.sp.pending_per_peer = config.pending_per_peer
            node.sp.ineligible_s = config.ineligible_after_failure
            node.sp.replay_window = config.replay_window
            node.sp.broadcast_rate = config.broadcast_rate
    elif path == "system bootstrap":
        anchors = RUNTIME.config("system trust-anchor")
        roles = roles_of(config.roles)
        _check_anchors(node, roles, config.creation_token,
                       anchors.usc_public_key, anchors.usd_public_key)
        s.roles = roles
        s.contact_node = config.contact_node
        s.contact_ed25519, s.contact_x25519 = config.contact_node_ed25519, config.contact_node_x25519
        s.edb_domain = config.edb_domain
        if config.creation_token and (node.token is None or
                                      b64u(node.token.encode()) != config.creation_token):
            node.install_token(config.creation_token)
        s.creation_token = config.creation_token
        node.apply_anchors()
    elif path == "system trust-anchor":
        for key in (config.usc_public_key, config.usd_public_key):
            if key and len(unb64u(key)) != 32:
                raise ValueError("an Ed25519 public key is 32 bytes (base64url)")
        bootstrap = RUNTIME.config("system bootstrap")
        _check_anchors(node, roles_of(bootstrap.roles), bootstrap.creation_token,
                       config.usc_public_key, config.usd_public_key)
        s.usc_anchor, s.usd_anchor = config.usc_public_key, config.usd_public_key
        node.apply_anchors()
    elif path == "trust nal":
        _apply_nal(node, config)
    elif path == "trust usc-peer":
        _apply_usc_peers(node, config)


def roles_of(names) -> list[Role]:
    """Configured role names, deduplicated, in code order; executor when none."""
    return sorted({_ROLE[str(n)] for n in names or []} or {Role.NODE_EXECUTOR})


def _check_anchors(node, roles: list[Role], token: str, usc_anchor: str,
                   usd_anchor: str) -> None:
    """Refuse trust anchors that cannot support the configured roles [ARCH 4.4].

    A USD operator verifies objects signed by the USC: it needs the USC key.
    A node operator or executor verifies both the USC's objects and the USD's
    creation tokens: it needs both keys. A key the node holds itself, or (for
    the USD) the one carried by USD properties in force, counts as an anchor.
    Checked only once a creation token is set, so that a fresh node can be
    configured step by step.
    """
    if not token:
        return
    has_usc = bool(usc_anchor) or node.authority.usc is not None
    has_usd = bool(usd_anchor) or node.authority.usd is not None or node.signed.usd is not None
    for role in roles:  # each role brings its own needs
        if role == Role.USD_OPERATOR and not has_usc:
            raise ValueError("a usd-operator needs the USC trust anchor "
                             "('config system trust-anchor' / 'set usc-public-key') [ARCH 4.4]")
        if role in (Role.NODE_OPERATOR, Role.NODE_EXECUTOR) and not (has_usc and has_usd):
            missing = " and ".join(name for name, ok in (("USC", has_usc), ("USD", has_usd))
                                   if not ok)
            raise ValueError(f"a {role.name.lower().replace('_', '-')} needs the {missing} "
                             "trust anchor(s) ('config system trust-anchor') [ARCH 4.4]")


def _apply_usc_peers(node, config: dict) -> None:
    """One contact node per other USD of the USC [ARCH 12.5]."""
    peers = {}
    for usdn, entry in config.items():
        if not is_ulid(str(usdn).upper()):
            raise ValueError(f"'{usdn}' is not a USDN (a ULID) [NCP-03 6.9]")
        try:
            ipaddress.IPv4Address(entry.address)
            keys = unb64u(entry.public_key), unb64u(entry.x25519_key)
        except ValueError as exc:
            raise ValueError(f"usc-peer {usdn}: address, public-key and x25519-key are "
                             "required (IPv4, base64url)") from exc
        if any(len(k) != 32 for k in keys):
            raise ValueError(f"usc-peer {usdn}: Ed25519 and X25519 keys are 32 bytes")
        peers[str(usdn).upper()] = (entry.address, *keys)
    node.usc_peers = peers


#: Keys granted by ``config trust nal`` at the previous apply, to revoke the
#: ones an administrator removes from the table.
_NAL_APPLIED: set[bytes] = set()


def _apply_nal(node, config: dict) -> None:
    """Grant the static NAL; revoke the entries removed since last time [ARCH 4.3]."""
    keys = {unb64u(key_text): entry for key_text, entry in config.items()}
    for key in _NAL_APPLIED - set(keys):
        node.tables.nal.anchors.discard(key)
        node.tables.nal.revoke(key)
    for key, entry in keys.items():
        node.tables.nal.grant(key, [_ROLE[str(r)] for r in entry.roles], anchor=True)
    _NAL_APPLIED.clear()
    _NAL_APPLIED.update(keys)
    node.apply_anchors()  # the node's own key and the USC/USD keys stay granted


# ---------------------------------------------------------------------------
# Authority objects
# ---------------------------------------------------------------------------


class AuthorityBridge:
    """Collects one commit's authority nodes, then signs or refuses them once."""

    def __init__(self) -> None:
        self.pending: dict[str, Any] = {}
        #: USCN / USDN generated by this commit, written into the tree once it
        #: is committed (see :func:`after_commit`) [ARCH-03 9.1].
        self.generated: dict[str, str] = {}

    def record(self, path: str, config: Any) -> None:
        self.pending[path] = config

    def _generate(self, path: str, wanted: bool) -> str:
        """A new ULID for an unnamed USC or USD that is being configured; only
        the authority names them, so only a node holding the USC key does."""
        node = RUNTIME.node
        if not wanted or node is None:
            return ""
        if node.authority.usc is None:
            raise ValueError(
                f"this node does not hold the USC key: only the authority creates the "
                f"{path.upper()} and generates its identifier [ARCH 3.3]")
        if path not in self.generated:
            import ulid  # pylint: disable=import-outside-toplevel

            self.generated[path] = ulid.new().str
        return self.generated[path]

    def _current(self, path: str) -> Any:
        return self.pending[path] if path in self.pending else RUNTIME.config(path)

    async def settle(self) -> None:
        if not self.pending:
            return
        pending, self.pending = self.pending, {}
        node = RUNTIME.node
        if node is None:
            return
        self.pending = pending  # _current reads it while building
        self.generated = {}
        try:
            usc, usd, mutations = self.build()
            catalogue = self._catalogue(usd)
        finally:
            self.pending = {}
        if node.authority.usc is None:
            if self._differs(node, usc, usd, mutations):
                raise ValueError(
                    "this node does not hold the USC key: USC, USD, areas, catalogue and "
                    "mutations come signed from the authority [ARCH 3.3]"
                )
            return
        key = node.authority.usc
        version = max(now_ms(), self._latest_version(node) + 1)
        out_usc = out_usd = None
        out_mut = []
        if usc is not None and _changed(node.signed.usc, usc):
            usc.version = version
            out_usc = usc.sign(key)
        retired: set[int] = set()
        if usd is not None and _changed(node.signed.usd, usd):
            usd.version = version
            try:
                usd.validate()
            except WireError as exc:
                raise ValueError(str(exc)) from exc
            _check_node_addresses(node, usd)
            _check_management(node, usd)
            retired = _check_service_ids(node, usd)
            out_usd = usd.sign(key)
        for mutation in mutations:
            # Every mutation is checked against the catalogue being signed, so a
            # catalogue change cannot move a dependency to another area [ARCH 8.4].
            _check_mutation(mutation, catalogue)
            if _changed(node.signed.mutations.get(mutation.name), mutation):
                _check_vlan_vips(node, mutation)
                mutation.version = version
                out_mut.append(mutation.sign(key))
        if out_usc or out_usd or out_mut:
            applied = node.inject(out_usc, out_usd, out_mut)
            if "usd" in applied:
                for service_id in retired:
                    node.authority.retire_service(service_id)
            log.warning("[AUTHORITY] Signed and injected %s (version %d)",
                        ", ".join(applied), version)

    def _catalogue(self, usd: UsdProperties | None) -> dict[str, int | str]:
        """Service name -> area, from the USD being signed or else the tree."""
        if usd is not None:
            return {e.name: e.area_id for e in usd.catalog}
        return {name: svc.area for name, svc in self._current("service").items()}

    @staticmethod
    def _latest_version(node) -> int:
        versions = [o.version for o in (node.signed.usc, node.signed.usd) if o]
        versions += [m.version for m in node.signed.mutations.values()]
        return max(versions or [0])

    def _differs(self, node, usc, usd, mutations) -> bool:
        if usc is not None and node.signed.usc is not None and _changed(node.signed.usc, usc):
            return True
        if usd is not None and (node.signed.usd is None and _non_default_usd(usd)
                                or node.signed.usd is not None and _changed(node.signed.usd, usd)):
            return True
        held = node.signed.in_force()
        built = [m for m in mutations if not is_retired(m)]
        if {m.name for m in built} != set(held):
            return True
        return any(_mutation_differs(held[m.name], m) for m in built)

    # -- tree -> signed objects ------------------------------------------------

    def build(self):
        node = RUNTIME.node
        usc_cfg, usd_cfg = self._current("usc"), self._current("usd")
        areas_cfg, services_cfg = self._current("service-area"), self._current("service")
        mutations_cfg = self._current("mutation")
        usc = None
        usc_name = usc_cfg.name or self._generate("usc", bool(usc_cfg.label or usc_cfg.usd))
        if usc_name:
            authority = node.authority.usc.public if node.authority.usc else node.usc_key
            usc = UscProperties(usc_name, 0, authority or bytes(32), list(usc_cfg.usd),
                                label=usc_cfg.label)
        usd = None
        usd_name = usd_cfg.name or self._generate("usd", bool(usd_cfg.label))
        if usc_cfg.management_address and not usd_name:
            raise ValueError("the USC management address is signed with the properties of a "
                             "USD: configure this USD first")
        if usd_name:
            usd_key = unb64u(usd_cfg.public_key) if usd_cfg.public_key else (
                node.authority.usd.public if node.authority.usd else bytes(32))
            area_ids = {name: a.id for name, a in areas_cfg.items()}
            areas = [Area(a.id, name, a.prefix, a.prefix_length)
                     for name, a in sorted(areas_cfg.items(), key=lambda kv: kv[1].id)]
            catalog = []
            for name, svc in sorted(services_cfg.items(), key=lambda kv: kv[1].id):
                if svc.area not in area_ids:
                    raise ValueError(f"service '{name}' names unknown area '{svc.area}'")
                catalog.append(CatalogEntry(int(svc.id, 16), name, area_ids[svc.area],
                                            svc.vip or "0.0.0.0", svc.group or "0.0.0.0"))
            parameters = {}
            for field_name, code in _CODES.items():
                value = getattr(usd_cfg, field_name, None)
                if value is not None and code not in MANAGEMENT_CODES:
                    parameters[code] = int(value)
            for scope, cfg in (("usd", usd_cfg), ("usc", usc_cfg)):
                parameters.update(management.to_parameters(
                    cfg.management_address, cfg.management_vlan, scope))
            usd = UsdProperties(usd_name, 0, usd_key, areas, catalog, parameters,
                                label=usd_cfg.label)
        for name, m in mutations_cfg.items():
            if not m.services:
                raise ValueError(f"mutation '{name}' runs no service: give it one, or delete it "
                                 "to retire it [ARCH 8]")
        preparations_cfg = self._current("preparation") or {}
        mutations = [
            MutationProperties(name, 0, m.average_transmutation * 1000, m.min_instances,
                               m.max_instances,
                               _service_file(m.services, services_cfg,
                                             list(getattr(m, "prepare", None) or []),
                                             preparations_cfg))
            for name, m in sorted(mutations_cfg.items())
        ]
        # A mutation in force that the tree no longer holds is retired: a newer
        # version with no service, so that its hosts unbuild what it ran.
        for name in sorted(set(node.signed.in_force()) - set(mutations_cfg)):
            mutations.append(MutationProperties(name, 0, 0, 0, 0, b""))
        return usc, usd, mutations


def _mutation_differs(held: MutationProperties, built: MutationProperties) -> bool:
    """What a node without the USC key can tell of a mutation: its bounds, its
    transmutation time and the services it runs. The service file's content
    (sequences, attached files) exists only on the authority; every other node
    rebuilds an empty one, which says nothing about what is in force."""
    def names(props: MutationProperties) -> list[str]:
        return [spec.name for spec in parse_service_file(props.service_file)] +             [f"prepare {name}" for name in prepare_names(props.service_file)]

    return (held.min_instances, held.max_instances, held.average_transmutation_ms,
            names(held)) != (built.min_instances, built.max_instances,
                             built.average_transmutation_ms, names(built))


def _check_node_addresses(node, usd: UsdProperties) -> None:
    """Area prefixes are disjoint from the nodes' own addresses [ARCH 11.2]."""
    addresses = {node.settings.address} if node.settings.address else set()
    addresses |= {e.record.address for e in node.tables.nodes.entries.values()
                  if e.record.address}
    for area in usd.areas:
        net = ipaddress.IPv4Network(f"{area.prefix}/{area.length}", strict=False)
        inside = sorted(a for a in addresses if _in(a, net))
        if inside:
            raise ValueError(
                f"area '{area.name}' ({net}) contains the node address(es) {', '.join(inside)}; "
                "area prefixes must be disjoint from the addresses nodes use [ARCH 11.2]"
            )


def _check_management(node, usd: UsdProperties) -> None:
    """A management address is nobody's own address, outside the service areas,
    and the USC's differs from the USD's."""
    held = [m for m in (management.from_parameters(usd.parameters, s) for s in ("usd", "usc"))
            if m is not None]
    if len(held) == 2 and held[0].address == held[1].address:
        raise ValueError(f"the USC and the USD cannot share the management address "
                         f"{held[0].address}")
    addresses = {node.settings.address} if node.settings.address else set()
    addresses |= {e.record.address for e in node.tables.nodes.entries.values()
                  if e.record.address}
    for item in held:
        if item.address in addresses:
            raise ValueError(f"{item.address} is a node's own address: the {item.scope.upper()} "
                             "management address moves from node to node, give it its own")
        if item.vlan:
            # As for a VIP in a VLAN: the holder would route the nodes' network
            # to the VLAN and lose the other nodes (_check_vlan_vips).
            net = ipaddress.IPv4Network(item.cidr, strict=False)
            inside = sorted(a for a in addresses if _in(a, net))
            if inside:
                raise ValueError(
                    f"the {item.scope.upper()} management address {item.cidr} in VLAN "
                    f"{item.vlan} covers the node address(es) {', '.join(inside)}; an address "
                    "in a VLAN needs a network of its own (management-vlan 0 puts it on the "
                    "physical interface)")
        for area in usd.areas:
            net = ipaddress.IPv4Network(f"{area.prefix}/{area.length}", strict=False)
            if _in(item.address, net):
                raise ValueError(f"the {item.scope.upper()} management address {item.address} "
                                 f"is in service area '{area.name}' ({net}) [ARCH 11.2]")


def _check_vlan_vips(node, mutation: MutationProperties) -> None:
    """A balance or management VIP in a VLAN has its own network: its prefix
    contains no node's address. Otherwise the holder routes that network to the
    VLAN and loses the other nodes (seen on VM: a replica, cut off, promoted
    itself)."""
    addresses = {node.settings.address} if node.settings.address else set()
    addresses |= {e.record.address for e in node.tables.nodes.entries.values()
                  if e.record.address}
    for spec in parse_service_file(mutation.service_file):
        for kind, vip in (("balance", spec.balance), ("management", spec.management)):
            if vip is None or not vip.vlan:
                continue
            net = ipaddress.IPv4Network(vip.vip, strict=False)
            inside = sorted(a for a in addresses if _in(a, net))
            if inside:
                raise ValueError(
                    f"service '{spec.name}': the {kind} VIP {vip.vip} in VLAN {vip.vlan} "
                    f"covers the node address(es) {', '.join(inside)}; a VIP in a VLAN needs "
                    "a network of its own, or the holder would route the nodes' network to "
                    "the VLAN (vlan: 0 puts it on the physical interface)")


def _in(address: str, net: ipaddress.IPv4Network) -> bool:
    try:
        return ipaddress.IPv4Address(address) in net
    except ValueError:
        return False


def _check_service_ids(node, usd: UsdProperties) -> set[int]:
    """Refuse reusing a recently retired identifier; return those now retired [ARCH 11.1]."""
    held = {e.service_id: e.name for e in node.signed.usd.catalog} if node.signed.usd else {}
    new = {e.service_id: e.name for e in usd.catalog}
    for service_id, name in new.items():
        if held.get(service_id) == name:
            continue
        if service_id in held:
            raise ValueError(
                f"service id {service_id:03x} designates '{held[service_id]}': retire it first, "
                "an id is not given to another service at once [ARCH 11.1]"
            )
        if not node.authority.reuse_allowed(service_id):
            raise ValueError(
                f"service id {service_id:03x} was retired from the catalogue less than an hour "
                "ago: NNDP entries may still announce it; choose another id [ARCH 11.1]"
            )
    return set(held) - set(new)


def _check_mutation(mutation: MutationProperties, catalogue: dict[str, int | str]) -> None:
    """Only catalogue services, with dependencies in their own area [ARCH 8.3, 8.4, 11.1];
    preparations a node can run (extension)."""
    try:
        preparations(mutation.name, mutation.service_file)
    except EphemeralError as exc:
        raise ValueError(f"mutation '{mutation.name}': a preparation is not valid: {exc} "
                         "(give it a job file: 'config preparation')") from exc
    for spec in parse_service_file(mutation.service_file):
        if spec.name not in catalogue:
            raise ValueError(f"mutation '{mutation.name}': service '{spec.name}' is not in the "
                             "catalogue; only catalogue services can be hosted [ARCH 11.1]")
        for dependency in spec.dependencies:
            if dependency not in catalogue:
                raise ValueError(f"service '{spec.name}' depends on '{dependency}', which is "
                                 "not in the catalogue [ARCH 8.4]")
            if catalogue[dependency] != catalogue[spec.name]:
                raise ValueError(f"service '{spec.name}' depends on '{dependency}' of another "
                                 "area; a service and its dependencies share one area [ARCH 8.4]")


def prepare_names(service_file: bytes) -> list[str]:
    """The preparations a service file carries, by name, in order."""
    text = service_file.decode("utf-8") if isinstance(service_file, bytes) else service_file
    return [str(d["prepare"]) for d in load_yaml_stream(text)
            if isinstance(d, dict) and "prepare" in d]


def _preparation(name: str, preparations_cfg: dict) -> dict:
    """The ``prepare:`` document of a preparation. A node without the job file
    (every node but the authority) gets its name only: enough to compare."""
    cfg = preparations_cfg.get(name)
    if cfg is None:
        raise ValueError(f"mutation names unknown preparation '{name}' ('config preparation')")
    if not cfg.job_file:
        return {"prepare": name}
    try:
        text = Path(cfg.job_file).expanduser().read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"preparation '{name}': cannot read {cfg.job_file}: {exc}") from exc
    try:
        document = preparation_document(name, text)
    except EphemeralError as exc:
        raise ValueError(f"preparation '{name}': {exc}") from exc
    if cfg.files:
        document["files"] = {**(document.get("files") or {}),
                             **_attached_files(name, cfg.files)}
    return document


def _service_file(names: list[str], services_cfg: dict, prepare: list[str] | None = None,
                  preparations_cfg: dict | None = None) -> bytes:
    """One YAML stream for a mutation, from each service's file [ARCH 8.3], after
    its preparations (extension)."""
    documents = [_preparation(name, preparations_cfg or {}) for name in prepare or []]
    for name in names:
        svc = services_cfg.get(name)
        if svc is None:
            raise ValueError(f"mutation names unknown service '{name}'")
        document = None
        if svc.service_file:
            try:
                text = Path(svc.service_file).expanduser().read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise ValueError(f"service '{name}': cannot read {svc.service_file}: {exc}") from exc
            for candidate in load_yaml_stream(text):
                if isinstance(candidate, dict) and candidate.get("name") == name:
                    document = candidate
        if svc.service_file and document is None:
            raise ValueError(f"service '{name}': {svc.service_file} has no document with "
                             f"'name: {name}' [ARCH 8.3]")
        if document is None:
            document = {"name": name, "type": str(svc.type),
                        "dependencies": list(svc.dependencies)}
        if svc.files:
            document["files"] = {**(document.get("files") or {}),
                                 **_attached_files(name, svc.files)}
        packages = getattr(svc, "packages", None)
        if packages:
            declared = parse_packages(document.get("packages"))
            document["packages"] = declared + [p for p in packages if p not in declared]
        documents.append(document)
    text = yaml.safe_dump_all(documents, sort_keys=False, allow_unicode=True)
    parse_service_file(text)  # refuse what a node would refuse
    return text.encode("utf-8")


def _attached_files(service: str, paths: list[str]) -> dict[str, str]:
    """The ``files`` of a service document: base name -> base64 content."""
    files: dict[str, str] = {}
    for item in paths:
        path = Path(item).expanduser()
        name = check_file_name(path.name)
        if name in files:
            raise ValueError(f"service '{service}': two files are named '{name}'")
        try:
            files[name] = base64.b64encode(path.read_bytes()).decode("ascii")
        except OSError as exc:
            raise ValueError(f"service '{service}': cannot read {path}: {exc.strerror}") from exc
    return files


def _content(obj) -> bytes:
    """What a signed object says, version and signature aside."""
    version, signature = obj.version, obj.signature
    obj.version, obj.signature = 0, b""
    try:
        return obj.encode()
    finally:
        obj.version, obj.signature = version, signature


def _changed(held, new) -> bool:
    return held is None or _content(held) != _content(new)


def _non_default_usd(usd: UsdProperties) -> bool:
    return bool(usd.usdn)


AUTHORITY = AuthorityBridge()


async def after_commit(document) -> None:
    """The ``on_commit`` hook of every view session: the identifiers this
    commit generated join the tree, then the configuration is saved. Done
    here because the session adopts its working copy only after ``settle``."""
    for path, name in AUTHORITY.generated.items():
        document.set_field((path,), "name", name)
        log.warning("[AUTHORITY] %s named %s", path.upper(), name)
    AUTHORITY.generated = {}
    await RUNTIME.config_store.save(document)


# ---------------------------------------------------------------------------
# Signed objects -> tree
# ---------------------------------------------------------------------------


def reflect() -> None:
    """Rewrite the authority part of the tree from what is in force."""
    node = RUNTIME.node
    if node is None:
        return
    doc = RUNTIME.document
    signed = node.signed
    if signed.usc is not None:
        doc.set_field(("usc",), "name", signed.usc.uscn)
        doc.set_field(("usc",), "label", signed.usc.label)
        doc.set_field(("usc",), "public_key", b64u(signed.usc.public_key))
        doc.set_field(("usc",), "usd", list(signed.usc.usd))
    if signed.usd is not None:
        usd = signed.usd
        doc.set_field(("usd",), "name", usd.usdn)
        doc.set_field(("usd",), "label", usd.label)
        doc.set_field(("usd",), "public_key", b64u(usd.public_key))
        for code, value in usd.parameters.items():
            if code in USD_PARAMETERS and code not in MANAGEMENT_CODES:
                doc.set_field(("usd",), USD_PARAMETERS[code][0], value)
        for scope in ("usd", "usc"):
            held = management.from_parameters(usd.parameters, scope)
            doc.set_field((scope,), "management_address", held.cidr if held else "")
            doc.set_field((scope,), "management_vlan", held.vlan if held else 0)
        doc.purge(("service-area",))
        names = {}
        for area in usd.areas:
            names[area.area_id] = area.name
            for field_name, value in (("name", area.name), ("id", area.area_id),
                                      ("prefix", area.prefix), ("prefix_length", area.length)):
                doc.set_field(("service-area",), field_name, value, key=area.name)
        kept = doc.rows(("service",))
        doc.purge(("service",))
        for entry in usd.catalog:
            local = kept.get(entry.name, {})
            values = {**local, "name": entry.name, "id": f"{entry.service_id:03x}",
                      "area": names.get(entry.area_id, str(entry.area_id)), "vip": entry.vip,
                      "group": "" if entry.group == "0.0.0.0" else entry.group}
            for field_name, value in values.items():
                doc.set_field(("service",), field_name, value, key=entry.name)
    if signed.mutations:
        doc.purge(("mutation",))
        prepared: set[str] = set()
        for name, props in signed.in_force().items():  # a retired mutation is gone
            prepare = prepare_names(props.service_file)
            prepared.update(prepare)
            values = {"name": name, "services": signed.mutation_services(name),
                      "min_instances": props.min_instances, "max_instances": props.max_instances,
                      "average_transmutation": props.average_transmutation_ms // 1000,
                      "prepare": prepare}
            for field_name, value in values.items():
                doc.set_field(("mutation",), field_name, value, key=name)
        # The authority keeps its job files; another node learns the names only.
        kept = doc.rows(("preparation",))
        doc.purge(("preparation",))
        for name in sorted(prepared | (set(kept) if node.authority.usc else set())):
            for field_name, value in {**kept.get(name, {}), "name": name}.items():
                doc.set_field(("preparation",), field_name, value, key=name)
    RUNTIME.config_store.save_now(doc)
