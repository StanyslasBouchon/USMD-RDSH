#!/usr/bin/env python3
"""Show what a node's persisted Raft state says of each balance VIP: the
snapshot's owners, standbys and epochs, then the owner and standby records
of the log after it. Compare its output between nodes: the epochs must match.

    sudo python3 epochs.py [/var/lib/usmd/.usmd/raft.json] [FROM-TO]

With FROM-TO (log indexes), every record of that range is listed instead.
"""

import json
import sys

ARGS = [a for a in sys.argv[1:] if "-" not in a or a.startswith("/")]
RANGE = [a for a in sys.argv[1:] if a not in ARGS]
PATH = ARGS[0] if ARGS else "/var/lib/usmd/.usmd/raft.json"
NAMES = {8: "owner", 9: "release", 10: "standby", 11: "standby-release"}

data = json.load(open(PATH, encoding="utf-8"))
first = data["snapshot_index"] + 1
print(f"term {data['term']}, snapshot index {data['snapshot_index']}, "
      f"log {first}..{first + len(data['log']) - 1}")
print("snapshot owners:", data.get("snapshot_balance"))
print("snapshot epochs (service, epoch, standby):", data.get("snapshot_standby", "absent"))
if RANGE:
    low, high = (int(x) for x in RANGE[0].split("-"))
    for offset, (term, kind, hexdata) in enumerate(data["log"]):
        if low <= first + offset <= high:
            print(f"  index {first + offset} term {term} type {kind} {hexdata[:40]}")
    sys.exit(0)
for offset, (term, kind, hexdata) in enumerate(data["log"]):
    if kind in NAMES:
        raw = bytes.fromhex(hexdata)
        service = int.from_bytes(raw[:2], "big")
        node = raw[2:].rstrip(b"\0").decode("ascii") or "-"
        print(f"  index {first + offset} term {term} {NAMES[kind]} service {service:03x} {node}")
