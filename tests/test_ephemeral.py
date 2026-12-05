"""Packages of services and ephemeral mutations (one-off signed jobs)."""

import asyncio
import sys

import pytest
import yaml
from nan_runtime.state import StateDirectory

from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.node.crypto import SigningKey
from usmd_rdsh.node.ephemeral import (
    EphemeralError,
    EphemeralMutation,
    host_of,
    parse_job,
    sign_job,
)
from usmd_rdsh.node.node import Node
from usmd_rdsh.node.services import ServiceFileError, ServiceRunner, parse_service_file

PY = f'"{sys.executable}"'


def _py(code: str) -> str:
    return f'{PY} -c "{code}"'


# -- packages of a service -----------------------------------------------------------


def test_service_file_declares_packages():
    spec, = parse_service_file("name: web\npackages: [nginx, 'curl=7.88*', nginx]\n")
    assert spec.packages == ["nginx", "curl=7.88*"]
    with pytest.raises(ServiceFileError):
        parse_service_file("name: web\npackages: ['nginx; rm -rf /']\n")


def test_packages_installed_before_build_not_before_unbuild(tmp_path):
    marks = tmp_path / "marks"
    spec, = parse_service_file(yaml.safe_dump({
        "name": "web", "packages": ["nginx"],
        "build": [{"command": _py(f"open(r'{marks}','a').write('B')")}],
        "unbuild": [{"command": "echo bye"}]}))
    runner = ServiceRunner()
    runner.install_command = _py(f"import sys; open(r'{marks}','a').write('I'+sys.argv[1])")
    result = asyncio.run(runner.run(spec, "build"))
    assert result.ok, result.log
    assert marks.read_text() == "InginxB"
    assert asyncio.run(runner.run(spec, "unbuild")).ok
    assert marks.read_text() == "InginxB"


def test_failed_install_refreshes_then_fails_the_build(tmp_path):
    marks = tmp_path / "marks"
    spec, = parse_service_file("name: web\npackages: [nginx]\n"
                               "build:\n  - command: 'echo never'\n")
    runner = ServiceRunner()
    runner.install_command = _py(f"open(r'{marks}','a').write('I'); raise SystemExit(1)")
    runner.refresh_command = _py(f"open(r'{marks}','a').write('R')")
    result = asyncio.run(runner.run(spec, "build"))
    assert not result.ok
    assert marks.read_text() == "IRI"
    assert not any("never" in line for line in result.log)


def test_configured_packages_join_the_signed_service_file(tmp_path):
    from usmd_rdsh.cli.bridge import _service_file
    from usmd_rdsh.cli.views.services import ServiceConfig

    file = tmp_path / "web.yaml"
    file.write_text("name: web\npackages: [nginx]\n", encoding="utf-8")
    services = {"web": ServiceConfig(name="web", id="0a1", area="front",
                                     service_file=str(file), packages="curl,nginx")}
    spec, = parse_service_file(_service_file(["web"], services))
    assert spec.packages == ["nginx", "curl"]


# -- ephemeral mutations -----------------------------------------------------------------


def test_job_file_is_checked():
    assert parse_job("name: up\npackages: [openssl]\n").packages == ["openssl"]
    for bad in ("name: x\n", "run: [{command: ls}]\n", "name: x\nbuild: []\n",
                "name: x\nrun: [{action: build}]\n"):
        with pytest.raises(EphemeralError):
            parse_job(bad)


def test_signature_covers_everything():
    key = SigningKey.generate()
    job = sign_job("name: up\nrun: [{command: ls}]\n", key)
    again = EphemeralMutation.from_text(job.text())
    again.verify(key.public)
    assert again.id == job.id and again.name == "up"
    tampered = EphemeralMutation(again.name, again.job_id, again.issued_ms,
                                 again.expires_ms + 1, again.content, again.signature)
    with pytest.raises(ValueError):
        tampered.verify(key.public)


@pytest.fixture(name="node")
def _node(tmp_path):
    node = Node(StateDirectory(tmp_path / "node"))
    node.authority.generate("usc")
    RUNTIME.node = node
    yield node
    RUNTIME.node = None


def _counting_job(node, marks, **kwargs):
    code = (f"import os; open(r'{marks}','a').write("
            "open(os.path.join(os.environ['USMD_FILES_DIR'],'note.txt')).read())")
    text = yaml.safe_dump({"name": "count", "files": {"note.txt": "aGVsbG8="},
                           "run": [{"command": _py(code)}]})
    return sign_job(text, node.authority.usc, **kwargs)


def test_node_runs_a_signed_job_once(node, tmp_path):
    marks = tmp_path / "marks"
    job = _counting_job(node, marks)

    async def scenario():
        host = host_of(node)
        first = await host.run(job, "test")
        second = await host.run(job, "test")  # the same id: not run again
        return first, second

    first, second = asyncio.run(scenario())
    assert first.status == "succeeded", first.log
    assert second is first
    assert marks.read_text() == "hello"
    # Remembered across a restart: still not run twice.
    node.ephemeral = None
    assert host_of(node).jobs[job.id].status == "succeeded"


def test_node_refuses_unsigned_expired_or_foreign(node, tmp_path):
    marks = tmp_path / "marks"
    host = host_of(node)
    foreign = sign_job("name: x\nrun: [{command: ls}]\n", SigningKey.generate())
    with pytest.raises(EphemeralError, match="signature"):
        host.check(foreign)
    expired = _counting_job(node, marks, now=1_000_000)
    with pytest.raises(EphemeralError, match="expired"):
        host.check(expired)
    answer = host.answer({"start": expired.text()}, "operator")
    assert answer["error"].startswith("refused")
    assert not marks.exists()


def test_operate_start_then_status(node, tmp_path):
    marks = tmp_path / "marks"
    job = _counting_job(node, marks)

    async def scenario():
        host = host_of(node)
        started = host.answer({"start": job.text()}, "operator N1")
        while host.jobs[job.id].status == "running":
            await asyncio.sleep(0.05)
        return started, host.answer({"status": job.id}, "operator N1")

    started, status = asyncio.run(scenario())
    assert started["job"]["status"] == "running"
    assert status["job"]["status"] == "succeeded"
    assert status["job"]["origin"] == "operator N1"


# -- preparations: ephemeral mutations tied to a mutation ----------------------------------


def test_preparations_ride_in_the_service_file_and_are_not_services():
    from usmd_rdsh.node.ephemeral import preparations

    text = yaml.safe_dump_all([
        {"prepare": "repo", "run": [{"command": "echo repo"}]},
        {"prepare": "snmpd", "packages": ["snmpd"]},
        {"name": "web", "build": [{"command": "echo web"}]}])
    assert [s.name for s in parse_service_file(text)] == ["web"]
    found = preparations("frontal", text)
    assert [spec.name for _, spec in found] == ["repo", "snmpd"]
    assert preparations("frontal", text)[0][0] == found[0][0]  # stable identifiers
    assert preparations("other", text)[0][0] != found[0][0]
    changed = text.replace("echo repo", "echo repo2")
    assert preparations("frontal", changed)[0][0] != found[0][0]
    assert preparations("frontal", changed)[1][0] == found[1][0]


@pytest.fixture(name="authority")
def _authority(tmp_path):
    from nan_actions.views import ConfigDocument

    RUNTIME.document = ConfigDocument()
    node = Node(StateDirectory(tmp_path / "authority"))
    node.authority.generate("usc")
    node.authority.generate("usd")
    RUNTIME.node = node
    yield node
    RUNTIME.node = None


def _commit(tmp_path, prepare, preparations, build_mark, packages=()):
    from usmd_rdsh.cli import bridge
    from usmd_rdsh.cli.views.domain import ServiceAreaConfig, UscConfig, UsdConfig
    from usmd_rdsh.cli.views.services import MutationConfig, PreparationConfig, ServiceConfig

    service_file = tmp_path / "web.yaml"
    service_file.write_text(yaml.safe_dump({"name": "web", "build": [
        {"command": _py(f"open(r'{build_mark}','a').write('B')")}]}), encoding="utf-8")
    auth = bridge.AUTHORITY
    auth.record("usc", UscConfig())
    auth.record("usd", UsdConfig(name="01JAB7R9F2W5H1N3S8D0Q4K6ME"))
    auth.record("service-area", {"front": ServiceAreaConfig(
        name="front", id=1, prefix="10.80.0.0", prefix_length=16)})
    auth.record("service", {"web": ServiceConfig(name="web", id="0a1", area="front",
                                                 vip="10.80.0.10",
                                                 service_file=str(service_file),
                                                 packages=list(packages))})
    auth.record("preparation", {name: PreparationConfig(name=name, **cfg)
                                for name, cfg in preparations.items()})
    auth.record("mutation", {"frontal": MutationConfig(name="frontal", services=["web"],
                                                       prepare=prepare)})
    asyncio.run(auth.settle())


def _job(tmp_path, name, marks, letter, fail=False):
    job = tmp_path / f"{name}.yaml"
    code = f"open(r'{marks}','a').write('{letter}')" + ("; raise SystemExit(1)" if fail else "")
    job.write_text(yaml.safe_dump({"run": [{"command": _py(code)}]}), encoding="utf-8")
    return {"job_file": str(job)}


def test_a_mutation_is_prepared_once_before_its_build(authority, tmp_path):
    from usmd_rdsh.node.states import State

    marks = tmp_path / "marks"
    _commit(tmp_path, ["repo", "agent"],
            {"repo": _job(tmp_path, "repo", marks, "R"),
             "agent": _job(tmp_path, "agent", marks, "A")}, marks)
    node = authority
    node.settings.address = "192.168.1.11"
    node.management[0x0A1] = 0x0001
    node.set_state(State.ACTIVE, reason="test", force=True)

    asyncio.run(node.transmute("frontal"))
    assert marks.read_text() == "RAB"  # in order, before the build
    asyncio.run(node.transmute(""))
    asyncio.run(node.transmute("frontal"))
    assert marks.read_text() == "RABB"  # remembered: not run again
    statuses = {j.name: j.status for j in host_of(node).jobs.values()}
    assert statuses == {"repo": "succeeded", "agent": "succeeded"}


def test_a_failed_preparation_stops_the_build_and_runs_again(authority, tmp_path):
    from usmd_rdsh.node.states import State

    marks = tmp_path / "marks"
    _commit(tmp_path, ["broken"], {"broken": _job(tmp_path, "broken", marks, "X", fail=True)},
            marks)
    node = authority
    node.settings.address = "192.168.1.11"
    node.management[0x0A1] = 0x0001
    node.set_state(State.ACTIVE, reason="test", force=True)
    asyncio.run(node.transmute("frontal"))
    assert marks.read_text() == "X"  # no build
    assert not asyncio.run(host_of(node).prepare(node.signed.mutations["frontal"]))
    assert marks.read_text() == "XX"  # failed: tried again


def test_a_preparation_needs_a_valid_job_on_the_authority(authority, tmp_path):
    marks = tmp_path / "marks"
    with pytest.raises(ValueError, match="unknown preparation"):
        _commit(tmp_path, ["nope"], {}, marks)
    with pytest.raises(ValueError, match="preparation is not valid"):
        _commit(tmp_path, ["empty"], {"empty": {}}, marks)
    bad = tmp_path / "bad.yaml"
    bad.write_text("run: [{action: build}]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="preparation 'bad'"):
        _commit(tmp_path, ["bad"], {"bad": {"job_file": str(bad)}}, marks)


def test_new_packages_install_on_update_without_an_update_sequence(authority, tmp_path):
    from usmd_rdsh.node.states import State

    marks = tmp_path / "marks"
    _commit(tmp_path, [], {}, marks)
    node = authority
    node.settings.address = "192.168.1.11"
    node.management[0x0A1] = 0x0001
    node.mutation = "frontal"
    node.set_state(State.ACTIVE, reason="test", force=True)
    node.runner.install_command = _py(f"import sys; open(r'{marks}','a').write('I'+sys.argv[1])")
    previous = node.signed.mutations["frontal"]

    _commit(tmp_path, [], {}, marks, packages=["jq"])
    assert asyncio.run(node.apply_mutation_update("frontal", previous))
    assert marks.read_text() == "Ijq"
    # The same packages in the next version: nothing installed again.
    again = node.signed.mutations["frontal"]
    assert asyncio.run(node.apply_mutation_update("frontal", again))
    assert marks.read_text() == "Ijq"


# -- the Ephemeral mutations page of the web interface -------------------------------------


def test_web_page_checks_signs_runs_and_deploys(node, tmp_path, monkeypatch):
    import base64
    import json
    from types import SimpleNamespace

    from usmd_rdsh.cli import operate
    from usmd_rdsh.cli.actions import ephemeral as actions
    from usmd_rdsh.cli.shell import ShellFactory
    from usmd_rdsh.cli.store import ConfigStore, TokenStore
    from usmd_rdsh.web.server import WebRouter

    monkeypatch.setenv("USMD_STATE_DIR", str(tmp_path))
    RUNTIME.config_store = ConfigStore()
    RUNTIME.tokens = TokenStore()
    router = WebRouter(ShellFactory())
    admin = RUNTIME.tokens.mint("adm", "admin").plaintext
    monitor = RUNTIME.tokens.mint("mon", "monitor").plaintext
    marks = tmp_path / "marks"
    code = (f"import os; open(r'{marks}','a').write("
            "open(os.path.join(os.environ['USMD_FILES_DIR'],'note.txt')).read())")
    text = yaml.safe_dump({"name": "page", "run": [{"command": _py(code)}]})
    files = [{"name": "note.txt", "content": base64.b64encode(b"hi").decode()}]

    async def call(method, path, body=None, token=admin):
        return await router.handle(method, path, {"Authorization": f"Bearer {token}"},
                                   json.dumps(body).encode() if body is not None else b"")

    async def wait_job(job_id):
        while True:
            got = await call("GET", f"/web/ephemeral?id={job_id}")
            if got.body["status"] != "running":
                return got.body
            await asyncio.sleep(0.05)

    targets = [SimpleNamespace(node_id="N1", address="10.0.0.1"),
               SimpleNamespace(node_id="N2", address="10.0.0.2")]

    async def resolve(_text):
        return targets

    async def send(_target, _session, request):
        return host_of(node).answer(request["ephemeral"], "operator")

    monkeypatch.setattr(actions, "resolve_targets", resolve)
    monkeypatch.setattr(operate.FLEET, "send", send)

    async def scenario():
        checked = await call("POST", "/web/ephemeral", {"action": "check", "job": text,
                                                        "files": files})
        assert checked.status == 200, checked.body
        assert checked.body["files"] == ["note.txt"] and not checked.body["signed"]
        assert (await call("POST", "/web/ephemeral", {"action": "sign", "job": text},
                           monitor)).status == 403
        assert (await call("POST", "/web/ephemeral", {"action": "run", "job": text},
                           monitor)).status == 403
        signed = await call("POST", "/web/ephemeral", {"action": "sign", "job": text,
                                                       "files": files})
        assert signed.status == 200, signed.body
        again = await call("POST", "/web/ephemeral", {"action": "check",
                                                      "job": signed.body["text"]})
        assert again.body["valid"] and again.body["id"] == signed.body["id"]
        bad = await call("POST", "/web/ephemeral", {"action": "check", "job": "name: x\n"})
        assert bad.status == 422
        ran = await call("POST", "/web/ephemeral", {"action": "run",
                                                    "job": signed.body["text"]})
        assert ran.status == 200, ran.body
        assert (await wait_job(ran.body["id"]))["status"] == "succeeded"
        page = await call("GET", "/web/ephemeral", token=monitor)
        assert page.body["authority"] and not page.body["can_write"]
        assert [j["name"] for j in page.body["jobs"]] == ["page"]
        # A YAML job is signed on the spot (authority), then deployed batch by batch.
        started = await call("POST", "/web/ephemeral", {"action": "deploy", "job": text,
                                                        "files": files, "batch": 1})
        assert started.status == 200, started.body
        assert [n["status"] for n in started.body["nodes"]] == ["waiting", "waiting"]
        while True:
            deploys = (await call("GET", "/web/ephemeral")).body["deploys"]
            if deploys[0]["status"] == "done":
                return deploys[0]
            await asyncio.sleep(0.05)

    deployed = asyncio.run(scenario())
    assert [n["status"] for n in deployed["nodes"]] == ["succeeded", "succeeded"]
    assert marks.read_text() == "hihi"  # the page's run, then the deployed job once
