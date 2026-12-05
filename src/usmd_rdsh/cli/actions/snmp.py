"""``show snmp``: the SNMP agent, its counters and its traps."""

from __future__ import annotations

from nan_actions import action

from usmd_rdsh.cli.permissions import READ
from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.cli.text import fields, printer
from usmd_rdsh.snmp import mib, usm

#: usmStats and MPD counters ``show snmp`` names, in the order RFC 3414 lists them.
USM_COUNTERS = (
    ("Unknown engine id (discovery)", usm.UNKNOWN_ENGINE_IDS),
    ("Unknown user", usm.UNKNOWN_USER_NAMES),
    ("Unsupported security level", usm.UNSUPPORTED_SEC_LEVELS),
    ("Wrong digest", usm.WRONG_DIGESTS),
    ("Not in time window", usm.NOT_IN_TIME_WINDOWS),
    ("Decryption error", usm.DECRYPTION_ERRORS),
)


@action(cli="show snmp", description="SNMP agent status, counters and trap receivers",
        permissions=[READ], cli_output=printer(lambda r: fields([
            ("SNMP agent", r["status"]),
            ("Configured", "enabled" if r["enabled"] else "disabled"),
            ("Address", r["address"] or "-"),
            ("Versions", ", ".join(r["versions"]) + " (read-only)" if r["versions"] else "none"),
            ("Engine id", r["engine_id"] or "-"),
            ("Engine boots", r["engine_boots"]),
            ("USM users", ", ".join(f"{u['name']} ({u['level']}, {u['auth']}/{u['priv']})"
                                    for u in r["usm_users"]) or "(none)"),
            ("sysObjectID", r["sys_object_id"]),
            ("MIBs", "host (IF-MIB, IP-MIB, HOST-RESOURCES-MIB, UCD-SNMP-MIB), "
                     "USMD-MIB (" + r["mib"] + ")"),
            ("Allowed managers", ", ".join(r["allowed_managers"]) or "any"),
            ("Trap receivers", ", ".join(r["trap_receivers"]) or "(none)"),
            ("Traps", r["trap_version"] + (f" as {r['trap_user']}" if r["trap_user"] else "")),
            ("Packets in", r["in_packets"]),
            ("Responses", r["responses"]),
            ("Get / GetNext / GetBulk", f"{r['gets']} / {r['get_nexts']} / {r['get_bulks']}"),
            ("Set refused", r["sets"]),
            ("Bad community", r["bad_community"]),
            ("Bad version", r["bad_version"]),
            ("Malformed", r["malformed"]),
            ("Denied (allowed-managers)", r["denied"]),
            ("v3 reports sent", r["reports"]),
            *((label, r["usm_stats"][label]) for label, _oid in USM_COUNTERS),
            ("Traps sent", r["traps_sent"]),
            ("Last trap", r["last_trap"] or "-"),
            ("Last manager", r["last_manager"] or "-"),
            ("Error", r["error"] or "-"),
        ])))
async def show_snmp() -> dict:
    """The agent as configured and as running."""
    config = RUNTIME.config("system snmp")
    users = RUNTIME.config("system usm-user")
    agent = RUNTIME.snmp
    stats = agent.stats if agent else None
    engine = agent.engine if agent else None
    levels = {0: "noAuthNoPriv", 1: "authNoPriv", 3: "authPriv"}
    return {
        "enabled": config.status,
        "versions": (["v1", "v2c"] if config.community else []) + (["v3"] if users else []),
        "engine_id": engine.engine_id.hex() if engine else "",
        "engine_boots": engine.boots if engine else 0,
        "usm_users": [{"name": u.name, "auth": str(u.auth), "priv": str(u.priv),
                       "level": levels[(u.auth != usm.AuthProtocol.NONE)
                                       | (u.priv != usm.PrivProtocol.NONE) << 1]}
                      for u in users.values()],
        "trap_version": str(config.trap_version),
        "trap_user": config.trap_user if str(config.trap_version) == "v3" else "",
        "reports": stats.reports if stats else 0,
        "usm_stats": {label: (stats.usm.get(oid, 0) if stats else 0)
                      for label, oid in USM_COUNTERS},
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
