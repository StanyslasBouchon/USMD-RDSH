#!/usr/bin/env python3
"""A client outside USMD: keeps connections open to the balance VIP, sends a
line on each every 200 ms, and says which node answers. Stop it with Ctrl-C:
it sums up which connections survived the failover, and the longest pause.

    python3 client.py VIP [PORT] [CONNECTIONS]

Each second it also opens a new connection: its failures measure how long
the VIP was unreachable for new clients.
"""

import socket
import sys
import time

VIP = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 7000
COUNT = int(sys.argv[3]) if len(sys.argv) > 3 else 6
STEP = 0.2


def stamp() -> str:
    now = time.time()
    return time.strftime("%H:%M:%S", time.localtime(now)) + f".{int(now * 1000) % 1000:03d}"


def connect() -> tuple[socket.socket, object]:
    sock = socket.create_connection((VIP, PORT), timeout=2)
    return sock, sock.makefile("rb")


def main() -> None:
    conns = [connect() for _ in range(COUNT)]
    served = [""] * COUNT  # node serving each connection
    first = [""] * COUNT
    cut = [False] * COUNT
    last_ok = [time.monotonic()] * COUNT
    longest = [0.0] * COUNT
    refused_since, refused_longest, seq = None, 0.0, 0
    print(f"{stamp()} {COUNT} connections to {VIP}:{PORT}; Ctrl-C to stop")
    try:
        while True:
            seq += 1
            for i, (sock, lines) in enumerate(conns):
                if cut[i]:
                    continue
                try:
                    sock.sendall(f"{seq}\n".encode())
                    reply = lines.readline().decode().strip()
                    if not reply:
                        raise ConnectionError("closed by the other end")
                except OSError as exc:
                    cut[i] = True
                    print(f"{stamp()} connection {i} CUT ({exc}); it was served by {served[i]}")
                    continue
                now = time.monotonic()
                longest[i] = max(longest[i], now - last_ok[i])
                last_ok[i] = now
                node = reply.split()[0]
                if node != served[i]:
                    if served[i]:
                        print(f"{stamp()} connection {i}: now {node} (was {served[i]})")
                    served[i] = node
                    first[i] = first[i] or node
            if seq % int(1 / STEP) == 0:
                try:
                    socket.create_connection((VIP, PORT), timeout=1).close()
                    if refused_since is not None:
                        gap = time.monotonic() - refused_since
                        refused_longest = max(refused_longest, gap)
                        print(f"{stamp()} new connections accepted again after {gap:.1f} s")
                        refused_since = None
                except OSError as exc:
                    if refused_since is None:
                        refused_since = time.monotonic()
                        print(f"{stamp()} a new connection fails: {exc}")
            time.sleep(STEP)
    except KeyboardInterrupt:
        pass
    print()
    for i in range(COUNT):
        state = "cut" if cut[i] else "alive"
        print(f"connection {i}: {state}, served by {first[i]}"
              f"{'' if served[i] == first[i] else ' then ' + served[i]}, "
              f"longest pause {longest[i]:.1f} s")
    alive = cut.count(False)
    print(f"{alive}/{COUNT} connections alive; new connections refused for at most "
          f"{refused_longest:.1f} s")


if __name__ == "__main__":
    main()
