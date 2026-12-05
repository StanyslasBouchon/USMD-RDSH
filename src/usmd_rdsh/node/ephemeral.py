"""Ephemeral mutations: a one-off job the authority signs, run once per node (extension).

A mutation is a role a node keeps; an ephemeral mutation is a change a node
makes once and forgets: a clustered upgrade of a package, SNMP installed and
configured everywhere, a certificate replaced... It never changes the node's
mutation, state or catalogue.

The job is a YAML document, the service file's format restricted to what a
one-off needs::

    name: snmp                   (required: what the logs and history show)
    packages: [snmpd]            installed first, as for a service
    files: {snmpd.conf: ...}     base64, written to $USMD_FILES_DIR
    run:                         the steps (command, or timeout), as a sequence
      - command: sudo usmd-root install -m 600 "$USMD_FILES_DIR/snmpd.conf" /etc/snmp/
      - command: sudo usmd-root systemctl restart snmpd
    check:                       optional: run after 'run'; its failure fails the job
      - command: sudo usmd-root systemctl is-active snmpd

Nothing runs unless the USC authority signed it, with the key that signs the
mutations [ARCH 14]: an elected operator only carries it to the nodes
(Operate, NCP 0x0016). The signature covers a random identifier and a validity
window; a node runs one identifier once and refuses it once expired, so a
signed job cannot be replayed. Running it again means signing it again.

A mutation may also carry preparations: documents ``prepare: <name>`` of its
signed service file, with the keys of a job (packages, files, run, check). A
node taking the mutation runs them in order, before building its services,
and once only: each is remembered by the digest of its mutation name and
content, so a restart does not run it again and a changed preparation runs
again (before the ``update`` of the new version). They need no expiry: the
mutation's signature covers them.

Wire form (signed): ``"USMD-EPHEMERAL-1" | string name | id(16) | u64 issued
ms | u64 expires ms | u32 length | job YAML`` then the 64-byte Ed25519
signature. The prefix keeps the signature from ever passing for another
signed object of the same key.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import logging
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from usmd_rdsh.node.crypto import CryptoError, SigningKey, verify
from usmd_rdsh.node.services import (
    DEFAULT_TIMEOUT,
    ServiceFileError,
    ServiceRunner,
    ServiceSpec,
    Step,
    _parse_files,
    check_file_name,
    load_yaml_stream,
    parse_packages,
    write_files,
)
from usmd_rdsh.node.wire import Reader, WireError, Writer, now_ms

if TYPE_CHECKING:  # pragma: no cover
    from usmd_rdsh.node.node import Node

log = logging.getLogger("usmd_rdsh.ephemeral")

DOMAIN = b"USMD-EPHEMERAL-1"
SEQUENCES = ("run", "check")
KNOWN_KEYS = {"name", "packages", "files", *SEQUENCES}
DEFAULT_VALIDITY_S = 3600
#: A preparation is remembered as long as its mutation carries it.
PERMANENT_MS = 2**62
MAX_VALIDITY_S = 7 * 86_400
#: Clock difference tolerated between the authority and a node.
SKEW_MS = 300_000
HISTORY = 50


class EphemeralError(ValueError):
    """A job that is not valid, not signed, expired or already run."""


# ---------------------------------------------------------------------------
# The job and its signed envelope
# ---------------------------------------------------------------------------


def parse_job(text: str | bytes) -> ServiceSpec:
    """The job document as a :class:`ServiceSpec` whose sequences are run and check."""
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    try:
        documents = [d for d in load_yaml_stream(text) if d is not None]
    except yaml.YAMLError as exc:
        raise EphemeralError(f"invalid YAML: {exc}") from exc
    if len(documents) != 1 or not isinstance(documents[0], dict):
        raise EphemeralError("an ephemeral mutation is one YAML document")
    document = documents[0]
    unknown = set(document) - KNOWN_KEYS
    if unknown:
        raise EphemeralError(f"unknown keys: {', '.join(sorted(unknown))} "
                             f"(name, packages, files, run, check)")
    name = document.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 64:
        raise EphemeralError("'name' is required (at most 64 characters)")
    sequences: dict[str, list[Step]] = {}
    for sequence in SEQUENCES:
        steps = document.get(sequence) or []
        if not isinstance(steps, list):
            raise EphemeralError(f"'{sequence}' is a list of steps")
        parsed = []
        for step in steps:
            if not isinstance(step, dict) or not isinstance(step.get("command"), str) \
                    or set(step) - {"command", "timeout"}:
                raise EphemeralError(f"a step of '{sequence}' has command (and timeout)")
            timeout = int(step.get("timeout", DEFAULT_TIMEOUT))
            if timeout <= 0:
                raise EphemeralError("timeout is a positive number of seconds")
            parsed.append(Step(step["command"], None, timeout))
        sequences[sequence] = parsed
    try:
        packages = parse_packages(document.get("packages"))
        files = _parse_files(document.get("files"))
    except ServiceFileError as exc:
        raise EphemeralError(str(exc)) from exc
    if not sequences["run"] and not packages:
        raise EphemeralError("an ephemeral mutation installs packages or runs steps ('run')")
    return ServiceSpec(name.strip(), sequences=sequences, files=files, packages=packages)


def preparations(mutation: str, service_file: bytes | str) -> list[tuple[str, ServiceSpec]]:
    """The ``prepare:`` documents of a service file, in order, with their identifiers."""
    if isinstance(service_file, bytes):
        service_file = service_file.decode("utf-8")
    try:
        documents = [d for d in load_yaml_stream(service_file) if d is not None]
    except yaml.YAMLError as exc:
        raise EphemeralError(f"invalid YAML: {exc}") from exc
    found = []
    for document in documents:
        if not isinstance(document, dict) or "prepare" not in document:
            continue
        job = {("name" if k == "prepare" else k): v for k, v in document.items()}
        if "name" in document:
            raise EphemeralError("a preparation has 'prepare: <name>', not 'name'")
        spec = parse_job(yaml.safe_dump(job, sort_keys=True, allow_unicode=True))
        digest = hashlib.sha256(b"USMD-PREPARE-1|" + mutation.encode("utf-8") + b"|"
                                + yaml.safe_dump(job, sort_keys=True).encode("utf-8"))
        found.append((digest.hexdigest()[:32], spec))
    names = [spec.name for _, spec in found]
    if len(names) != len(set(names)):
        raise EphemeralError("a preparation appears twice")
    return found


def preparation_document(name: str, text: str) -> dict:
    """A job file as the ``prepare:`` document of a service file."""
    documents = [d for d in load_yaml_stream(text) if d is not None]
    if len(documents) != 1 or not isinstance(documents[0], dict):
        raise EphemeralError("a preparation is one YAML document")
    document = {k: v for k, v in documents[0].items() if k != "name"}
    parse_job(yaml.safe_dump({"name": name, **document}))  # refuse what a node would refuse
    return {"prepare": name, **document}


def attach_files(text: str, paths: list[str]) -> str:
    """The job with these files added to its ``files`` (base name -> base64)."""
    contents: list[tuple[str, bytes]] = []
    for item in paths:
        path = Path(item).expanduser()
        try:
            contents.append((path.name, path.read_bytes()))
        except OSError as exc:
            raise EphemeralError(f"cannot read {path}: {exc}") from exc
    return attach_contents(text, contents)


def attach_contents(text: str, contents: list[tuple[str, bytes]]) -> str:
    """The job with these (name, content) files added to its ``files``."""
    if not contents:
        return text
    documents = [d for d in load_yaml_stream(text) if d is not None]
    if len(documents) != 1 or not isinstance(documents[0], dict):
        raise EphemeralError("an ephemeral mutation is one YAML document")
    document = documents[0]
    files = dict(document.get("files") or {})
    for raw_name, content in contents:
        try:
            name = check_file_name(raw_name)
        except ServiceFileError as exc:
            raise EphemeralError(str(exc)) from exc
        if name in files:
            raise EphemeralError(f"two files are named '{name}'")
        files[name] = base64.b64encode(content).decode("ascii")
    document["files"] = files
    return yaml.safe_dump(document, sort_keys=False, allow_unicode=True)


@dataclass(slots=True)
class EphemeralMutation:
    name: str
    job_id: bytes
    issued_ms: int
    expires_ms: int
    content: bytes
    signature: bytes = b""

    @property
    def id(self) -> str:
        return self.job_id.hex()

    def _unsigned(self) -> bytes:
        return (Writer().raw(DOMAIN).string(self.name).raw(self.job_id).u64(self.issued_ms)
                .u64(self.expires_ms).u32(len(self.content)).raw(self.content).bytes())

    def sign(self, key: SigningKey) -> "EphemeralMutation":
        self.signature = key.sign(self._unsigned())
        return self

    def verify(self, authority: bytes) -> None:
        verify(authority, self.signature, self._unsigned())

    def encode(self) -> bytes:
        return self._unsigned() + self.signature

    def text(self) -> str:
        """base64url, what travels and what the signed file holds."""
        return base64.urlsafe_b64encode(self.encode()).decode("ascii").rstrip("=")

    @classmethod
    def decode(cls, data: bytes) -> "EphemeralMutation":
        reader = Reader(data)
        if reader.raw(len(DOMAIN)) != DOMAIN:
            raise WireError("not an ephemeral mutation")
        name, job_id = reader.string(), reader.raw(16)
        issued, expires = reader.u64(), reader.u64()
        content = reader.raw(reader.u32())
        signature = reader.raw(64)
        reader.end()
        return cls(name, job_id, issued, expires, content, signature)

    @classmethod
    def from_text(cls, text: str) -> "EphemeralMutation":
        text = text.strip()
        try:
            return cls.decode(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
        except (binascii.Error, ValueError, WireError) as exc:
            raise EphemeralError(f"not a signed ephemeral mutation: {exc}") from exc


def sign_job(text: str, key: SigningKey, *, validity_s: int = DEFAULT_VALIDITY_S,
             now: int | None = None) -> EphemeralMutation:
    """The job checked, then signed for *validity_s* seconds under a fresh identifier."""
    if not 60 <= validity_s <= MAX_VALIDITY_S:
        raise EphemeralError(f"validity is 60 s to {MAX_VALIDITY_S // 86_400} days")
    spec = parse_job(text)
    issued = now_ms() if now is None else now
    return EphemeralMutation(spec.name, secrets.token_bytes(16), issued,
                             issued + validity_s * 1000, text.encode("utf-8")).sign(key)


# ---------------------------------------------------------------------------
# A node running the jobs it receives
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Job:  # pylint: disable=too-many-instance-attributes
    id: str
    name: str
    origin: str
    started: float
    status: str = "running"  # running, succeeded, failed
    duration: float = 0.0
    log: list[str] = field(default_factory=list)
    expires_ms: int = 0

    def row(self, *, with_log: bool = False) -> dict[str, Any]:
        row = {"id": self.id, "name": self.name, "origin": self.origin,
               "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.started)),
               "status": self.status, "duration": round(self.duration, 1)}
        if with_log:
            row["log"] = list(self.log)
        return row


class EphemeralHost:
    """The ephemeral mutations of one node: checked, run once, remembered."""

    def __init__(self, node: "Node") -> None:
        self.node = node
        self.jobs: dict[str, Job] = {}
        self._tasks: set[asyncio.Task] = set()
        self._load()

    # -- memory ------------------------------------------------------------------

    def _load(self) -> None:
        for raw in self.node.state_dir.read_json("ephemeral.json", default=None) or []:
            try:
                job = Job(raw["id"], raw["name"], raw.get("origin", ""), float(raw["started"]),
                          raw["status"], float(raw.get("duration", 0)), list(raw.get("log", [])),
                          int(raw.get("expires_ms", 0)))
            except (KeyError, TypeError, ValueError):
                continue
            if job.status == "running":  # the node stopped while it ran
                job.status = "interrupted"
            self.jobs[job.id] = job

    def _save(self) -> None:
        # Kept: the last jobs, and every job still valid (it must not run twice).
        ordered = sorted(self.jobs.values(), key=lambda j: j.started)
        keep = {j.id for j in ordered[-HISTORY:]} | \
            {j.id for j in ordered if j.expires_ms + SKEW_MS > now_ms()}
        self.jobs = {j.id: j for j in ordered if j.id in keep}
        self.node.state_dir.write_json(
            [{**j.row(with_log=True), "started": j.started, "expires_ms": j.expires_ms}
             for j in self.jobs.values()], "ephemeral.json")

    # -- checks --------------------------------------------------------------------

    def check(self, job: EphemeralMutation) -> ServiceSpec:
        """The job's spec, if this node may run it now; EphemeralError otherwise."""
        authority = self.node.usc_key
        if authority is None:
            raise EphemeralError("no USC authority key known here to check the signature")
        try:
            job.verify(authority)
        except (CryptoError, ValueError) as exc:
            raise EphemeralError("signature refused: not signed by the USC authority") from exc
        now = now_ms()
        if now > job.expires_ms:
            raise EphemeralError(f"expired at {_when(job.expires_ms)}")
        if job.issued_ms > now + SKEW_MS:
            raise EphemeralError(f"issued in the future ({_when(job.issued_ms)}): check the clocks")
        return parse_job(job.content)

    # -- running -------------------------------------------------------------------

    def start(self, job: EphemeralMutation, origin: str = "local") -> Job:
        """The job started in the background, or the one already known by its id."""
        known = self.jobs.get(job.id)
        if known is not None:
            return known
        spec = self.check(job)
        record = Job(job.id, spec.name, origin, time.time(), expires_ms=job.expires_ms)
        self.jobs[job.id] = record
        self._save()
        self.node.event(f"Ephemeral mutation {spec.name} ({job.id[:8]}) started, from {origin}")
        task = asyncio.get_running_loop().create_task(self._run(record, spec),
                                                      name=f"ephemeral-{job.id[:8]}")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return record

    async def prepare(self, props) -> bool:
        """The preparations of a mutation (``MutationProperties``) this node has not
        run yet, in order; False at the first that fails (it runs again next time)."""
        origin = f"mutation {props.name}"
        try:
            props.verify(self.node.usc_key or bytes(32))
            jobs = preparations(props.name, props.service_file)
        except (CryptoError, ValueError) as exc:
            self.node.event(f"Preparations of {props.name} refused: {exc}", logging.ERROR)
            return False
        carried = {job_id for job_id, _ in jobs}
        for stale in [j.id for j in self.jobs.values()
                      if j.origin == origin and j.id not in carried and j.status != "running"]:
            del self.jobs[stale]
        for job_id, spec in jobs:
            known = self.jobs.get(job_id)
            if known is not None and known.status == "succeeded":
                continue
            record = Job(job_id, spec.name, origin, time.time(), expires_ms=PERMANENT_MS)
            self.jobs[job_id] = record
            self._save()
            self.node.event(f"Preparation {spec.name} of {props.name} started")
            await self._run(record, spec)
            if record.status != "succeeded":
                return False
        return True

    async def run(self, job: EphemeralMutation, origin: str = "local") -> Job:
        """The job run to its end (started here, or already running)."""
        record = self.start(job, origin)
        while record.status == "running":
            await asyncio.sleep(0.2)
        return record

    def files_dir(self, job_id: str) -> Path:
        return self.node.state_dir.path("ephemeral", job_id)

    def environment(self, record: Job) -> dict[str, str]:
        node = self.node
        return {
            "USMD_EPHEMERAL": record.name,
            "USMD_EPHEMERAL_ID": record.id,
            "USMD_USDN": node.signed.usd.usdn if node.signed.usd else "",
            "USMD_NODE_ID": node.node_id,
            "USMD_NODE_ADDRESS": node.settings.address,
            "USMD_MUTATION": node.mutation,
            "USMD_FILES_DIR": str(self.files_dir(record.id).resolve()),
        }

    def runner(self, record: Job) -> ServiceRunner:
        """A runner with the node's privileges and package commands, its own variables."""
        own = self.node.runner
        runner = ServiceRunner(run_as=own.run_as,
                               environment=lambda spec, sequence: {
                                   **self.environment(record), "USMD_SEQUENCE": sequence})
        runner.install_command = own.install_command
        runner.refresh_command = own.refresh_command
        return runner

    async def _run(self, record: Job, spec: ServiceSpec) -> None:
        started = time.monotonic()
        directory = self.files_dir(record.id)
        ok = True
        try:
            write_files(directory, spec.files)
            runner = self.runner(record)
            for sequence in SEQUENCES:
                if sequence == "check" and not spec.sequences.get("check"):
                    continue
                result = await runner.run(spec, sequence)
                record.log.extend([f"[{sequence}]", *result.log])
                if not result.ok:
                    ok = False
                    break
        except OSError as exc:
            ok = False
            record.log.append(f"files not written: {exc}")
        except Exception as exc:  # pylint: disable=broad-except
            ok = False
            record.log.append(f"internal error: {exc}")
            log.exception("[EPHEMERAL] %s", record.name)
        finally:
            record.log = record.log[-200:]
            record.status = "succeeded" if ok else "failed"
            record.duration = time.monotonic() - started
            self._save()
            for name in os.listdir(directory) if directory.is_dir() else []:
                try:
                    (directory / name).unlink()
                except OSError:
                    pass
            kind = "Preparation" if record.origin.startswith("mutation ") else "Ephemeral mutation"
            self.node.event(f"{kind} {record.name} ({record.id[:8]}) {record.status} "
                            f"in {record.duration:.1f}s",
                            logging.INFO if ok else logging.ERROR)

    # -- Operate requests ----------------------------------------------------------

    def answer(self, request: Any, origin: str) -> dict[str, Any]:
        """``{"start": <signed>}`` or ``{"status": <id>}``, from an operator."""
        if not isinstance(request, dict):
            return {"error": "ephemeral: start or status"}
        try:
            if "start" in request:
                job = EphemeralMutation.from_text(str(request["start"]))
                return {"job": self.start(job, origin).row(with_log=True)}
            if "status" in request:
                record = self.jobs.get(str(request["status"]))
                if record is None:
                    return {"error": "no such ephemeral mutation here"}
                return {"job": record.row(with_log=True)}
        except EphemeralError as exc:
            return {"error": f"refused: {exc}"}
        return {"error": "ephemeral: start or status"}


def host_of(node: "Node") -> EphemeralHost:
    """The node's ephemeral mutations, made at first use."""
    host = getattr(node, "ephemeral", None)
    if host is None:
        host = EphemeralHost(node)
        node.ephemeral = host
    return host


def _when(ms: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ms / 1000))
