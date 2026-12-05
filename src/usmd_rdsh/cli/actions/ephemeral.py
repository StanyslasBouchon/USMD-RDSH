"""Ephemeral mutations: one-off jobs signed by the authority (usmd_rdsh.node.ephemeral).

    execute ephemeral sign      the authority signs a job file (YAML) for a while
    execute ephemeral run       this node runs a job, and waits for its end
    execute ephemeral deploy    an elected operator runs a job on targets, batch by batch
    show ephemeral              the jobs this node ran, or one with its output
"""

from __future__ import annotations

import asyncio
import secrets
import time
from pathlib import Path

from nan_actions import action
from nan_actions.api.permissions import ApiPermission
from nan_actions.errors import SdkError
from nan_runtime.log import emit
from pydantic import BaseModel, Field, field_validator

from usmd_rdsh.cli.permissions import READ, WRITE
from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.cli.text import fields, printer, table
from usmd_rdsh.node.ephemeral import (
    DEFAULT_VALIDITY_S,
    EphemeralError,
    EphemeralMutation,
    attach_files,
    host_of,
    sign_job,
)

POLL_S = 2.0


def _node():
    if RUNTIME.node is None:
        raise SdkError("the node is not running")
    return RUNTIME.node


def _read(path_text: str) -> str:
    path = Path(path_text).expanduser()
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SdkError(f"cannot read {path}: {exc}") from exc


def _sign(text: str, files: list[str], validity_s: int) -> EphemeralMutation:
    node = _node()
    if node.authority.usc is None:
        raise SdkError("this node does not hold the USC authority key: sign the job on the "
                       "authority ('execute ephemeral sign') and give the signed file here")
    try:
        return sign_job(attach_files(text, files), node.authority.usc, validity_s=validity_s)
    except EphemeralError as exc:
        raise SdkError(str(exc)) from exc


def load(path_text: str, validity_s: int = DEFAULT_VALIDITY_S) -> EphemeralMutation:
    """A signed job file as is; a YAML job signed here, if this node is the authority."""
    text = _read(path_text)
    stripped = text.strip()
    if stripped and not any(c.isspace() for c in stripped) and ":" not in stripped:
        try:
            return EphemeralMutation.from_text(stripped)
        except EphemeralError as exc:
            raise SdkError(str(exc)) from exc
    return _sign(text, [], validity_s)


def _split(value):
    if isinstance(value, str):
        return value.replace(",", " ").split()
    return value


# ---------------------------------------------------------------------------
# sign
# ---------------------------------------------------------------------------


class SignInput(BaseModel):
    file: str = Field(description="The job: a YAML document (name, packages, files, run, check)")
    files: list[str] = Field([], description="Files to attach (scripts, configuration...), "
                                             "written to $USMD_FILES_DIR on each node")
    validity_minutes: int = Field(DEFAULT_VALIDITY_S // 60, ge=1, le=7 * 24 * 60,
                                  description="How long nodes accept it (60 by default)")
    out: str = Field("", description="Signed file to write (default: <file>.signed)")

    @field_validator("files", mode="before")
    @classmethod
    def _files(cls, value):
        # The console passes every argument as text: files=a.conf,b.sh
        return _split(value)


@action(cli="execute ephemeral sign",
        description="Sign a one-off job for the nodes (USC authority) [extension]",
        permissions=[ApiPermission.MANAGE],
        cli_output=printer(lambda r: fields([
            ("Ephemeral mutation", r["name"]), ("Identifier", r["id"]),
            ("Accepted until", r["expires"]), ("Signed file", r["out"]),
        ]) + "\n\nRun it from an elected operator: execute ephemeral deploy file=<signed file> "
             "targets=\"...\""))
async def execute_ephemeral_sign(data: SignInput) -> dict:
    job = _sign(_read(data.file), data.files, data.validity_minutes * 60)
    out = Path(data.out or f"{data.file}.signed").expanduser()
    try:
        out.write_text(job.text() + "\n", encoding="utf-8")
    except OSError as exc:
        raise SdkError(f"cannot write {out}: {exc}") from exc
    return {"name": job.name, "id": job.id, "out": str(out),
            "expires": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(job.expires_ms / 1000))}


# ---------------------------------------------------------------------------
# run (this node)
# ---------------------------------------------------------------------------


class RunInput(BaseModel):
    file: str = Field(description="Signed job file (or a YAML job, on the authority)")


def _job_output(r: dict) -> str:
    return fields([("Ephemeral mutation", f"{r['name']} ({r['id'][:8]})"),
                   ("Result", r["status"]), ("Duration", f"{r['duration']} s")]) + \
        ("\n\n" + "\n".join(r.get("log", [])) if r.get("log") else "")


@action(cli="execute ephemeral run", description="Run a signed one-off job on this node",
        permissions=[WRITE], cli_confirm="Run this ephemeral mutation on this node?",
        cli_output=printer(_job_output))
async def execute_ephemeral_run(data: RunInput) -> dict:
    job = load(data.file)
    try:
        record = await host_of(_node()).run(job, origin="local console")
    except EphemeralError as exc:
        raise SdkError(f"refused: {exc}") from exc
    return record.row(with_log=True)


# ---------------------------------------------------------------------------
# deploy (an elected operator, several nodes)
# ---------------------------------------------------------------------------


class DeployInput(BaseModel):
    file: str = Field(description="Signed job file (or a YAML job, on the authority)")
    targets: str = Field("all", description="Nodes, as after 'on': all, mutation <name>, "
                                            "usd <USDN>, area <name>, node <id>, role <role>...")
    batch: int = Field(1, ge=0, description="Nodes at a time; the next batch starts once this "
                                            "one succeeded (0: all at once)")
    keep_going: bool = Field(False, description="Go on with the next batches after a failure")
    timeout: int = Field(1800, ge=10, description="Seconds a node may take")


async def _on_node(fleet, target, session: int, job: EphemeralMutation,
                   deadline: float, row: dict) -> dict:
    """The job on one node; *row* follows its log while it runs."""
    answer = await fleet.send(target, session, {"ephemeral": {"start": job.text()}})
    while "error" not in answer and answer.get("job", {}).get("status") == "running":
        row["log"] = answer["job"].get("log", row["log"])
        if time.monotonic() > deadline:
            return {"status": "timeout", "log": [*row["log"],
                                                 "still running when the deploy gave up"]}
        await asyncio.sleep(POLL_S)
        answer = await fleet.send(target, session, {"ephemeral": {"status": job.id}})
        if answer.get("error") == "no answer":  # busy or lost: ask again
            answer = {"job": {"status": "running", "log": row["log"]}}
    if "error" in answer:
        return {"status": "error", "log": [answer["error"]]}
    return answer["job"]


async def resolve_targets(text: str) -> list:
    """The nodes *text* designates, as after 'on' (elected operator)."""
    # pylint: disable=import-outside-toplevel
    from usmd_rdsh.cli.operate import FLEET, OperateError, parse_targets

    try:
        selectors, rest = parse_targets(text)
        if not selectors or rest:
            raise OperateError("targets: all, node <id|address>, usd <USDN>, mutation <name>, "
                               "area <name>, state <state>, role <role>")
        targets = await FLEET.resolve(selectors)
    except OperateError as exc:
        raise SdkError(str(exc)) from exc
    if not targets:
        raise SdkError("no node matches the targets")
    return targets


def waiting_rows(targets: list) -> list[dict]:
    """One row per target, before the deploy reaches it."""
    return [{"node_id": t.node_id, "address": t.address, "status": "waiting",
             "duration": "", "log": []} for t in targets]


async def deploy(job: EphemeralMutation, targets: list, rows: list[dict], *,  # pylint: disable=too-many-arguments
                 batch: int = 1, keep_going: bool = False, timeout: int = 1800,
                 say=emit) -> None:
    """*job* on *targets*, batch by batch; *rows* (``waiting_rows``) change in place:
    waiting, running, then the result, or 'not run' after a failure."""
    # pylint: disable=import-outside-toplevel
    from usmd_rdsh.cli.operate import FLEET

    size = batch or len(targets)
    session = secrets.randbits(64) or 1
    stopped = False
    for start in range(0, len(targets), size):
        chunk = list(zip(targets[start:start + size], rows[start:start + size]))
        if stopped:
            for _, row in chunk:
                row["status"] = "not run"
            continue
        say(f"Batch {start // size + 1}/{-(-len(targets) // size)}: "
            f"{', '.join(t.node_id for t, _ in chunk)}")
        for _, row in chunk:
            row["status"] = "running"
        deadline = time.monotonic() + timeout
        results = await asyncio.gather(*(_on_node(FLEET, t, session, job, deadline, row)
                                         for t, row in chunk))
        for (target, row), result in zip(chunk, results):
            row.update(status=result.get("status", "error"),
                       duration=result.get("duration", ""), log=result.get("log", []))
            say(f"  {target.node_id}: {row['status']}")
            if row["status"] != "succeeded" and not keep_going:
                stopped = True


def _deploy_output(r: dict) -> str:
    text = table(r["nodes"], [("node_id", "Node"), ("address", "Address"),
                              ("status", "Result"), ("duration", "Seconds")])
    for row in r["nodes"]:
        if row["status"] not in ("succeeded", "not run") and row.get("log"):
            text += f"\n\n--- {row['node_id']} ---\n" + "\n".join(row["log"][-20:])
    done = sum(1 for n in r["nodes"] if n["status"] == "succeeded")
    return text + f"\n\n{r['name']} ({r['id'][:8]}): {done}/{len(r['nodes'])} node(s) succeeded"


@action(cli="execute ephemeral deploy",
        description="Run a signed one-off job on nodes, batch by batch (elected operator)",
        permissions=[WRITE],
        cli_confirm="Run this ephemeral mutation on '{targets}', {batch} node(s) at a time?",
        cli_output=printer(_deploy_output))
async def execute_ephemeral_deploy(data: DeployInput) -> dict:
    job = load(data.file)
    targets = await resolve_targets(data.targets)
    rows = waiting_rows(targets)
    await deploy(job, targets, rows, batch=data.batch, keep_going=data.keep_going,
                 timeout=data.timeout)
    return {"name": job.name, "id": job.id, "nodes": rows}


# ---------------------------------------------------------------------------
# show
# ---------------------------------------------------------------------------


class ShowInput(BaseModel):
    id: str = Field("", description="An identifier (or its start): that job with its output")


def _show_output(r: dict) -> str:
    if r.get("job"):
        return _job_output(r["job"])
    if not r["jobs"]:
        return "No ephemeral mutation has run on this node."
    return table(r["jobs"], [("id8", "Id"), ("name", "Name"), ("started", "Started"),
                             ("status", "Result"), ("duration", "Seconds"), ("origin", "From")])


@action(cli="show ephemeral", description="Ephemeral mutations run on this node",
        permissions=[READ], cli_output=printer(_show_output))
async def show_ephemeral(data: ShowInput) -> dict:
    node = RUNTIME.node
    if node is None:
        return {"jobs": []}
    jobs = sorted(host_of(node).jobs.values(), key=lambda j: j.started, reverse=True)
    if data.id:
        found = [j for j in jobs if j.id.startswith(data.id.lower())]
        if len(found) != 1:
            raise SdkError(f"'{data.id}' designates {len(found)} job(s)")
        return {"job": found[0].row(with_log=True)}
    return {"jobs": [{**j.row(), "id8": j.id[:8]} for j in jobs]}
