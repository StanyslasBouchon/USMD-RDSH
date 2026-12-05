"""The console of a running node through its Unix socket (``sudo usmd``)."""

import asyncio
import os
import threading

import pytest
from nan_actions.views import ConfigDocument

from usmd_rdsh.cli import control
from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.cli.shell import ShellFactory
from usmd_rdsh.cli.store import ConfigStore, TokenStore


@pytest.fixture(name="factory")
def _factory(tmp_path, monkeypatch):
    monkeypatch.setenv("USMD_STATE_DIR", str(tmp_path))
    RUNTIME.config_store = ConfigStore()
    RUNTIME.tokens = TokenStore()
    RUNTIME.document = ConfigDocument()
    RUNTIME.node = None
    RUNTIME.web = None
    return ShellFactory()


def test_answers_lines_prompts_completion_and_confirmation(factory):
    shell = factory.console()

    async def go():
        ask = control.ControlServer._answer  # pylint: disable=protected-access
        entered = await ask(shell, {"line": "config system global"})
        await ask(shell, {"line": "set hostname node1"})
        committed = await ask(shell, {"line": "end"})
        listed = await ask(shell, {"line": "show ?"})
        completed = await ask(shell, {"complete": "show n"})
        refused = await ask(shell, {"line": "write erase"})
        kept = RUNTIME.hostname()
        erased = await ask(shell, {"line": "write erase", "confirm": True})
        left = await ask(shell, {"line": "exit"})
        return entered, committed, listed, completed, refused, kept, erased, left

    entered, committed, listed, completed, refused, kept, erased, left = asyncio.run(go())
    assert entered["prompt"].endswith("(config-global)#")
    assert committed["prompt"] == "node1#"
    assert any("running-config" in line for line in listed["output"])
    assert "node" in [c["value"] for c in completed["candidates"]]
    assert refused["needs_confirm"] and kept == "node1"
    assert not erased["needs_confirm"] and RUNTIME.hostname() == "usmd"
    assert left["exit"] is True


class _Node:
    """What the node answers a confirmed command (transmute) through the socket."""

    def __init__(self):
        self.sent = []

    def request(self, message):
        self.sent.append(message)
        question = "Transmute this node to 'bdd'?"
        if message.get("confirm"):
            return {"output": [question, "  ok       : yes"], "prompt": "node1#"}
        return {"output": [question, "Operation cancelled."], "prompt": "node1#",
                "needs_confirm": True}


def test_a_confirmation_is_shown_once_without_the_refusal(capsys):
    node = _Node()
    control._run(node, "execute node transmute mutation=bdd", lambda: True)  # pylint: disable=protected-access
    assert capsys.readouterr().out.splitlines() == ["Transmute this node to 'bdd'?",
                                                    "  ok       : yes"]
    assert node.sent[-1]["confirm"] is True
    control._run(node, "execute node transmute mutation=bdd", lambda: False)  # pylint: disable=protected-access
    assert capsys.readouterr().out.splitlines() == ["Transmute this node to 'bdd'?",
                                                    control._NOT_CONFIRMED]  # pylint: disable=protected-access


def _script(factory, lines, yes=False):
    shell = factory.console()

    async def request(message):
        return await control.run_line(shell, message["line"], message.get("confirm") is True)

    return asyncio.run(control.run_script(request, lines, yes=yes)), shell


def test_a_script_runs_every_line_and_exits_0(factory, capsys):
    status, _ = _script(factory, ["config system global", "set hostname node1", "end",
                                  "show running-config"])
    out = capsys.readouterr().out
    assert status == 0 and "set hostname node1" in out
    assert "% Error" not in out and "\x1b[" not in out and "node1#" not in out


def test_a_failed_commit_stops_the_script_and_aborts_the_block(factory, capsys):
    status, shell = _script(factory, ["config system global", "set hostname node1", "end",
                                      "config system snmp", "set contact x", "set port abc",
                                      "end", "show running-config"])
    out = capsys.readouterr().out.splitlines()
    assert status == control.SCRIPT_FAILED
    assert any(line.startswith("% Error: port: Input should be") for line in out)
    assert out[-1] == "% Stopped at line 7: end"
    assert "(config-" not in shell.prompt()  # aborted: nothing half-committed
    assert RUNTIME.hostname() == "node1" and RUNTIME.config("system snmp").contact == ""


def test_an_unknown_line_stops_the_script(factory, capsys):
    status, _ = _script(factory, ["foo bar", "config system global", "set hostname n2", "end"])
    out = capsys.readouterr().out.splitlines()
    assert status == control.SCRIPT_FAILED
    assert out == ["% Error: Unknown command: foo bar", "% Stopped at line 1: foo bar"]
    assert RUNTIME.hostname() != "n2"


def test_a_confirmation_not_given_stops_the_script(factory, capsys):
    status, _ = _script(factory, ["write erase", "show version"])
    out = capsys.readouterr().out.splitlines()
    assert status == control.SCRIPT_FAILED
    assert out[-2:] == [f"% Error: {control._NOT_CONFIRMED}",  # pylint: disable=protected-access
                        "% Stopped at line 1: write erase"]
    status, _ = _script(factory, ["write erase"], yes=True)
    assert status == 0


def test_a_paste_of_several_lines_is_several_commands():
    lines = control._lines("config usd\r\nset sp-port 9993\nend\n")  # pylint: disable=protected-access
    assert lines == ["config usd", "set sp-port 9993", "end"]
    assert control._lines("") == [""]  # pylint: disable=protected-access


def test_socket_path_follows_the_service_then_the_state(tmp_path, monkeypatch):
    monkeypatch.setenv(control.SOCKET_ENV_VAR, str(tmp_path / "x.sock"))
    assert control.socket_path() == tmp_path / "x.sock"
    monkeypatch.delenv(control.SOCKET_ENV_VAR)
    monkeypatch.setenv("USMD_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(control, "SERVICE_RUN_DIR", tmp_path / "absent")
    assert control.socket_path() == tmp_path / "usmd.sock"


@pytest.mark.skipif(not control.available(), reason="Unix sockets (Linux nodes)")
def test_usmd_attaches_to_the_running_node(factory, tmp_path, capsys):
    path = tmp_path / "usmd.sock"
    server = control.ControlServer(factory, path)
    loop = asyncio.new_event_loop()
    started = threading.Event()

    def serve():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(server.start())
        started.set()
        loop.run_forever()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    started.wait(5)
    try:
        assert oct(os.stat(path).st_mode & 0o777) == "0o660"
        control.run_lines(path, ["config system global", "set hostname node1", "end",
                                 "show running-config"], yes=False)
        assert "set hostname node1" in capsys.readouterr().out
        control.run_lines(path, ["write erase"], yes=False)
        assert "Not confirmed" in capsys.readouterr().out and RUNTIME.hostname() == "node1"
        control.run_lines(path, ["write erase"], yes=True)
        assert RUNTIME.hostname() == "usmd"
    finally:
        asyncio.run_coroutine_threadsafe(server.stop(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
    assert not path.exists()
