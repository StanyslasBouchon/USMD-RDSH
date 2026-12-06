"""``show topology``: the USC, its USDs and their nodes, as this node sees them.

What a manager (NAN) draws as clusters: every node prints its own USD, and an
elected usc-operator also lists the nodes of the other USDs of the USC
[ARCH 12.5], as ``GET /web/fleet`` does for the web interface. The text
form is for ``usmd -c`` over SSH; ``/web/shows`` gives the same as JSON.

Each row carries the machine id (/etc/machine-id) of the host where the node
runs, so a manager can attach the node to that server. Nodes do not exchange it:
a row has it only for this node, and for the operator that listed another USD.
"""

from __future__ import annotations

from typing import Any

from nan_actions import action
from nan_runtime.log import LogLevel, emit, log

from usmd_rdsh.cli import operate
from usmd_rdsh.cli.permissions import READ
from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.cli.text import fields, table

_COLUMNS = [("usc", "USC"), ("usd", "USD"), ("id", "Node ID"), ("machine_id", "Machine ID"), ("address", "Address"),
            ("state", "State"), ("roles", "Operator roles"), ("mutation", "Mutation"),
            ("areas", "Areas")]


def _named(ident: str, label: str) -> str:
    if not ident:
        return "(not configured)"
    return f"{ident} ({label})" if label else ident


def _print(result: dict[str, Any]) -> None:
    emit(fields([
        ("USC", _named(result["usc"], result["usc_label"])),
        ("USD", _named(result["usd"], result["usd_label"])),
        ("This node", result["self"]),
        ("Master", result["master"] or "unknown"),
        ("Scope", result["scope"]),
        ("USDs", " ".join(result["usds"]) or "-"),
    ]))
    emit("")
    rows = [{**n, "id": n["id"] + (" (self)" if n["id"] == result["self"] else ""),
             "usc": n["usc"] or "-", "roles": ", ".join(n["roles"]) or "-",
             "mutation": n["mutation"] or "-", "machine_id": n["machine_id"] or "-", "areas": ", ".join(n["areas"]) or "-"}
            for n in result["nodes"]]
    emit(table(rows, _COLUMNS))
    emit("")
    emit(f"Total nodes: {len(rows)} in {len({n['usd'] for n in result['nodes']})} USD(s)")


@action(cli="show topology", description="The USC, its USDs and their nodes (clusters, for a manager)",
        permissions=[READ], cli_output=_print)
async def show_topology() -> dict[str, Any]:
    node = RUNTIME.node
    empty = {"usc": "", "usc_label": "", "usd": "", "usd_label": "", "self": "",
             "master": "", "scope": "node", "usds": [], "nodes": []}
    if node is None:
        return empty
    usc, usd = node.signed.usc, node.signed.usd
    uscn = usc.uscn if usc else ""
    usdn = usd.usdn if usd else ""
    scope = ""
    try:
        scope = operate.FLEET.scope()
    except operate.OperateError:
        pass
    if scope == "usc":
        nodes = [t.row() for t in await operate.FLEET.everyone(quiet=True)]
        reached = {n["usdn"] for n in nodes}
        for other in operate.FLEET.other_usds():
            if other not in reached:
                log(f"% USD {other} not reached: its nodes are missing", LogLevel.WARNING)
    else:
        nodes = operate.node_rows(node)
    usds = [usdn] + [u for u in (usc.usd if usc else []) if u != usdn]
    return {
        "usc": uscn, "usc_label": usc.label if usc else "",
        "usd": usdn, "usd_label": usd.label if usd else "",
        "self": node.node_id,
        "master": node.raft.leader if node.raft and node.raft.leader else "",
        "scope": {"usc": "usc (every USD of the USC)", "usd": "usd (this USD)"}.get(
            scope, "usd (this USD, as its node table shows it)"),
        "usds": [u for u in usds if u],
        "nodes": [{"usc": uscn, "usd": n.get("usdn", ""), "id": n["id"],
                   "machine_id": n.get("machine_id", ""),
                   "address": n.get("address", ""), "state": n.get("state", ""),
                   "roles": list(n.get("roles", [])), "mutation": n.get("mutation", ""),
                   "areas": list(n.get("areas", []))} for n in nodes],
    }
