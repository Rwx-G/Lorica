#!/usr/bin/env python3
"""A PROXY-reading TCP relay for the L4 phase (Story 12.15 IV2), standard
library only.

Every connection opens with a PROXY protocol header (v1 or v2), which the
relay reads, logs and drops; it then connects to --target, sends what the
client sent past the header and relays both ways until either side
closes. It stands in front of a server that does not read PROXY headers
(OpenSSH), behind a stream whose `proxy_protocol_send` reaches every
backend of the stream, the hairpin's and the others alike.

One line per connection is appended to --log: `src=<carried address>
peer=<socket peer>`, or `refused <reason>` when the header is missing or
unreadable (the connection is then closed).
"""

from __future__ import annotations

import argparse
import os
import signal
import socket
import threading

# The script's own directory leads sys.path when it runs as a script.
from tcp_backend import read_proxy_header

LOG_LOCK = threading.Lock()


def log(path: str, line: str) -> None:
    with LOG_LOCK, open(path, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def handle(conn: socket.socket, target: tuple[str, int], log_path: str) -> None:
    with conn:
        peer = conn.getpeername()[0]
        try:
            carried, pending = read_proxy_header(conn)
        except (OSError, ValueError, IndexError) as e:
            log(log_path, f"refused {type(e).__name__} peer={peer}")
            return
        if carried == "invalid":
            log(log_path, f"refused no-proxy-header peer={peer}")
            return
        log(log_path, f"src={carried} peer={peer}")
        try:
            upstream = socket.create_connection(target, timeout=5)
        except OSError as e:
            log(log_path, f"upstream {type(e).__name__}")
            return
        with upstream:
            upstream.settimeout(None)
            if pending:
                upstream.sendall(pending)
            back = threading.Thread(target=pump, args=(upstream, conn), daemon=True)
            back.start()
            pump(conn, upstream)
            back.join()


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--target", required=True, help="host:port")
    p.add_argument("--log", required=True)
    args = p.parse_args()
    host, _, port = args.target.rpartition(":")
    target = (host, int(port))

    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", args.port))
    listener.listen(128)
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handle, args=(conn, target, args.log), daemon=True).start()


if __name__ == "__main__":
    main()
