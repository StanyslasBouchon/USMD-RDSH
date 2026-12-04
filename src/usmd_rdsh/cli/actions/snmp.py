"""``show snmp``: the SNMP agent, its counters and its traps."""

from __future__ import annotations

from nan_actions import action

from usmd_rdsh.cli.permissions import READ
from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.cli.text import fields, printer
from usmd_rdsh.snmp import mib


@action(cli="show snmp", description="SNMP agent status, counters and trap receivers",
        permissions=[READ], cli_output=printer(lambda r: fields([
            ("SNMP agent", r["status"]),
            ("Configured", "enabled" if r["enabled"] else "disabled"),
            ("Address", r["address"] or "-"),
            ("Versions", "SNMPv1, SNMPv2c (read-only)"),
            ("sysObjectID", r["sys_object_id"]),
            ("MIB", "USMD-MIB (" + r["mib"] + "), DEVLING-SMI"),
            ("Allowed managers", ", ".join(r["allowed_managers"]) or "any"),
            ("Trap receivers", ", ".join(r["trap_receivers"]) or "(none)"),
            ("Packets in", r["in_packets"]),
            ("Responses", r["responses"]),
            ("Get / GetNext / GetBulk", f"{r['gets']} / {r['get_nexts']} / {r['get_bulks']}"),
            ("Set refused", r["sets"]),
            ("Bad community", r["bad_community"]),
            ("Bad version", r["bad_version"]),
            ("Malformed", r["malformed"]),
            ("Denied (allowed-managers)", r["denied"]),
            ("Traps sent", r["traps_sent"]),
            ("Last trap", r["last_trap"] or "-"),
            ("Last manager", r["last_manager"] or "-"),
            ("Error", r["error"] or "-"),
        ])))
async def show_snmp() -> dict:
    """The agent as configured and as running."""
    config = RUNTIME.config("system snmp")
    agent = RUNTIME.snmp
    stats = agent.stats if agent else None
    return {
        "enabled": config.status,
        "status": "listening" if agent and agent.listening else "down",
        "address": agent.address if agent and agent.listening else None,
        "sys_object_id": ".".join(map(str, mib.USMD_NODE)),
        "mib": ".".join(map(str, mib.USMD_MIB)),
        "allowed_managers": list(config.allowed_managers),
        "trap_receivers": list(config.trap_receivers),
        "in_packets": stats.in_packets if stats else 0,
        "responses": stats.out_responses if stats else 0,
        "gets": stats.gets if stats else 0,
        "get_nexts": stats.get_nexts if stats else 0,
        "get_bulks": stats.get_bulks if stats else 0,
        "sets": stats.sets if stats else 0,
        "bad_community": stats.bad_community if stats else 0,
        "bad_version": stats.bad_version if stats else 0,
        "malformed": stats.malformed if stats else 0,
        "denied": stats.denied if stats else 0,
        "traps_sent": stats.traps_sent if stats else 0,
        "last_trap": stats.last_trap if stats else "",
        "last_manager": stats.last_manager if stats else "",
        "error": agent.error if agent else "",
    }
