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
