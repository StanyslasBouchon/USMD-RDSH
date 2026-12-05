"""The Ephemeral mutations page of the web interface (``/web/ephemeral``).

    GET                      the jobs this node ran, the deploys started from
                             the page, and what this node may do (sign, deploy)
    GET  ?id=<id>            one job of this node, with its output
    POST {"action": ...}     check | sign | run | deploy, on a job given as text:
                             a signed job (base64url) or, on the authority, a
                             YAML job signed on the spot, with attached files

A deploy outlives the request: it runs in the background on this node (an
elected operator) and the page reads its progress node by node, so a batch
that takes longer than an HTTP request is still followed to its end. The same
code as ``execute ephemeral deploy`` runs it (cli/actions/ephemeral.py).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import secrets
import time
from typing import Any

from nan_actions import ActionActor, action_is_available
from nan_actions.api.response import ApiResponse
from nan_actions.errors import SdkError

from usmd_rdsh.cli.permissions import WRITE
from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.node.ephemeral import (
    DEFAULT_VALIDITY_S,
    MAX_VALIDITY_S,
    EphemeralError,
    EphemeralMutation,
    attach_contents,
    host_of,
    parse_job,
    sign_job,
)
from usmd_rdsh.node.services import MAX_FILES_BYTES

log = logging.getLogger("usmd_rdsh.web")

KEPT_DEPLOYS = 20
DEPLOYS: dict[str, dict[str, Any]] = {}
_TASKS: set[asyncio.Task] = set()


class Refused(ValueError):
    """A request the page refuses, with the reason and the HTTP status."""

    def __init__(self, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


def _when(seconds: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(seconds))


def _node():
    if RUNTIME.node is None:
        raise Refused("the node is not running", 409)
    return RUNTIME.node


def _is_signed(text: str) -> bool:
    stripped = text.strip()
    return bool(stripped) and ":" not in stripped and not any(c.isspace() for c in stripped)


def _contents(files: Any) -> list[tuple[str, bytes]]:
    """``[{name, content (base64)}]`` -> (name, bytes), within the size a job carries."""
    out, total = [], 0
    for item in files or []:
        if not isinstance(item, dict):
            raise Refused("files: a list of {name, content}")
        try:
            content = base64.b64decode(str(item.get("content", "")), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise Refused("the content of a file is base64") from exc
        total += len(content)
        out.append((str(item.get("name", "")), content))
    if total > MAX_FILES_BYTES:
        raise Refused(f"the attached files are at most {MAX_FILES_BYTES // 1024} KiB in all")
    return out


def _signed(request: dict, *, sign: bool = True) -> EphemeralMutation:
    """The job of the request: as signed, or a YAML job signed here (authority)."""
    text = str(request.get("job", ""))
    if not text.strip():
        raise Refused("paste or load a job first")
    files = _contents(request.get("files"))
    if _is_signed(text):
        if files:
            raise Refused("a signed job carries its files already: attach them before signing")
        return EphemeralMutation.from_text(text)
    node = _node()
    if not sign or node.authority.usc is None:
        raise Refused("this node does not hold the USC authority key: sign the job on the "
                      "authority and paste the signed job here")
    try:
        validity = int(request.get("validity_minutes", DEFAULT_VALIDITY_S // 60)) * 60
    except (TypeError, ValueError) as exc:
        raise Refused("validity_minutes is a number") from exc
    return sign_job(attach_contents(text, files), node.authority.usc, validity_s=validity)


def _summary(job: EphemeralMutation | None, text: str = "") -> dict[str, Any]:
    """What a job does, for the page to show before it is run."""
    spec = parse_job(job.content if job else text)
    out: dict[str, Any] = {
        "name": spec.name, "packages": spec.packages, "files": sorted(spec.files),
        "run": [s.command for s in spec.sequences.get("run", [])],
        "check": [s.command for s in spec.sequences.get("check", [])],
    }
    if job is not None:
        out.update(id=job.id, issued=_when(job.issued_ms / 1000),
                   expires=_when(job.expires_ms / 1000), signed=True)
    return out


def _check(request: dict) -> dict[str, Any]:
    text = str(request.get("job", ""))
    if _is_signed(text):
        job = EphemeralMutation.from_text(text)
        summary = _summary(job)
        node = RUNTIME.node
        try:
            if node is not None:
                host_of(node).check(job)
            summary["valid"], summary["problem"] = True, ""
        except EphemeralError as exc:
            summary["valid"], summary["problem"] = False, str(exc)
        return summary
    contents = _contents(request.get("files"))
    summary = _summary(None, attach_contents(text, contents) if contents else text)
    summary.update(signed=False, valid=True, problem="")
    return summary


def overview(actor: ActionActor) -> dict[str, Any]:
    """The jobs of this node, the deploys of the page, and the rights of *actor*."""
    node = RUNTIME.node
    jobs = sorted(host_of(node).jobs.values(), key=lambda j: j.started, reverse=True) \
        if node is not None else []
    return {
        "jobs": [j.row() for j in jobs],
        "deploys": list(reversed(DEPLOYS.values())),
        "authority": bool(node is not None and node.authority.usc is not None),
        "can_write": action_is_available([WRITE], actor),
        "validity": {"default": DEFAULT_VALIDITY_S // 60, "max": MAX_VALIDITY_S // 60},
        "max_files": MAX_FILES_BYTES,
    }


def one_job(job_id: str) -> dict[str, Any]:
    node = _node()
    found = [j for j in host_of(node).jobs.values() if j.id.startswith(job_id.lower())]
    if len(found) != 1:
        raise Refused(f"'{job_id}' designates {len(found)} job(s)", 404)
    return found[0].row(with_log=True)


async def _start_deploy(actor: ActionActor, request: dict) -> dict[str, Any]:
    # pylint: disable=import-outside-toplevel
    from usmd_rdsh.cli.actions.ephemeral import deploy, resolve_targets, waiting_rows

    job = _signed(request)
    try:
        batch = max(0, int(request.get("batch", 1)))
        timeout = max(10, int(request.get("timeout", 1800)))
    except (TypeError, ValueError) as exc:
        raise Refused("batch and timeout are numbers") from exc
    keep_going = request.get("keep_going") is True
    targets_text = str(request.get("targets", "all") or "all")
    try:
        targets = await resolve_targets(targets_text)
    except SdkError as exc:
        raise Refused(str(exc)) from exc
    record: dict[str, Any] = {
        "id": secrets.token_hex(4), "name": job.name, "job_id": job.id,
        "targets": targets_text, "batch": batch, "keep_going": keep_going,
        "by": actor.username, "started": _when(time.time()), "status": "running",
        "error": "", "nodes": waiting_rows(targets),
    }
    DEPLOYS[record["id"]] = record
    finished = [k for k, d in DEPLOYS.items() if d["status"] != "running"]
    for key in finished[:max(0, len(DEPLOYS) - KEPT_DEPLOYS)]:
        del DEPLOYS[key]

    async def run() -> None:
        try:
            await deploy(job, targets, record["nodes"], batch=batch, keep_going=keep_going,
                         timeout=timeout, say=lambda _text: None)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            record["error"] = str(exc)
            log.exception("[WEB] Deploy of %s failed", job.name)
        done = sum(1 for n in record["nodes"] if n["status"] == "succeeded")
        record["status"] = "done"
        log.info("[WEB] Deploy of %s (%s) by %s: %d/%d node(s) succeeded", job.name,
                 job.id[:8], actor.username, done, len(record["nodes"]))

    task = asyncio.get_running_loop().create_task(run(), name=f"web-deploy-{record['id']}")
    _TASKS.add(task)
    task.add_done_callback(_TASKS.discard)
    log.info("[WEB] %s deploys %s (%s) on '%s', %s at a time", actor.username, job.name,
             job.id[:8], targets_text, batch or "all")
    return record


async def act(actor: ActionActor, request: dict) -> dict[str, Any]:
    """One POST of the page."""
    action = request.get("action")
    if action == "check":
        return _check(request)
    if action == "sign":
        # usmd:write, as for run and deploy, which sign a YAML job here too: a web
        # token never holds api:manage, which 'execute ephemeral sign' asks for.
        if not action_is_available([WRITE], actor):
            raise Refused(f"'{WRITE}' is required", 403)
        if _is_signed(str(request.get("job", ""))):
            raise Refused("this job is signed already")
        job = _signed(request)
        log.info("[WEB] %s signed %s (%s)", actor.username, job.name, job.id[:8])
        return {**_summary(job), "text": job.text()}
    if action not in ("run", "deploy"):
        raise Refused("action is check, sign, run or deploy", 400)
    if not action_is_available([WRITE], actor):
        raise Refused(f"'{WRITE}' is required", 403)
    if action == "deploy":
        return await _start_deploy(actor, request)
    job = _signed(request)
    record = host_of(_node()).start(job, origin=f"web ({actor.username})")
    log.info("[WEB] %s ran %s (%s) on this node", actor.username, job.name, job.id[:8])
    return record.row(with_log=True)


async def handle(actor: ActionActor, method: str, request: Any, query: dict) -> ApiResponse:
    """The answer to one request of the page."""
    try:
        if method == "GET":
            if query.get("id"):
                return ApiResponse(200, one_job(query["id"]))
            return ApiResponse(200, overview(actor))
        if method != "POST":
            return ApiResponse.error(404, "not_found", "Nothing is served here.")
        if not isinstance(request, dict):
            return ApiResponse.error(400, "bad_request", "Send a JSON object.")
        return ApiResponse(200, await act(actor, request))
    except Refused as exc:
        code = {403: "missing_permissions", 404: "not_found"}.get(exc.status, "refused")
        return ApiResponse.error(exc.status, code, str(exc))
    except EphemeralError as exc:
        return ApiResponse.error(422, "invalid_input", str(exc))
