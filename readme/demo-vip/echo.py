#!/usr/bin/env python3
"""The "echo" instance: answers each line with this node's address and the line.

    echo.py PORT NODE_ADDRESS

Every instance takes clients; the balance VIP spreads the connections over
them. A client that keeps its connection open sees, line after line, which
node serves it, and whether a failover of the VIP cut it.
"""

import socket
import sys
import threading

PORT, NODE = int(sys.argv[1]), sys.argv[2].encode()


def serve(conn: socket.socket, peer: tuple[str, int]) -> None:
    with conn, conn.makefile("rb") as lines:
        for line in lines:
            conn.sendall(NODE + b" (peer " + peer[0].encode() + b") " + line)


def main() -> None:
    server = socket.create_server(("0.0.0.0", PORT), reuse_port=True)
    while True:
        conn, peer = server.accept()
        threading.Thread(target=serve, args=(conn, peer), daemon=True).start()


if __name__ == "__main__":
    main()
