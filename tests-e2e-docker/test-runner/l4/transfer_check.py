#!/usr/bin/env python3
"""Checked traffic across hot upgrades (Story 12.16, Lot 6), standard library only.

Author: Romain G.

The traffic side of the live-transfer scenarios: long TCP connections whose
every byte is checked in both directions, UDP sessions whose answers are
counted and whose backend source ports are recorded, and a DNS client with
a fixed source port. Ported in spirit from the spike's harness
(`spikes/12.16-live-transfer/src/util.rs` and `harness.rs`).

Subcommands:

  backends     The TCP and the UDP backend below, in one process (the
               hot-upgrade profile's `hot-upgrade-xfer-backend` service).
  tcp-backend  For every connection: reads the client's header, checks the
               client-to-backend stream byte for byte, sends the
               backend-to-client stream paced at the rate the header asks
               until the client's FIN, then a tail of the size the header
               asks (paced the same way, so a half-closed connection can be
               kept open across an upgrade), then a trailer with what it
               received and sent, then its own FIN.
  udp-backend  Answers every request datagram with itself, and records per
               client the source addresses it arrived from and the
               sequence numbers it saw (a sequence seen twice is a
               duplicate the path created). A query datagram (`LXUQ` and
               the run's nonce) is answered with that record as JSON.
  tcp-client   N long connections, each direction a deterministic byte
               stream both ends generate, paced at --rate bytes/s, compared
               byte for byte and FNV-1a hashed per direction. Runs until
               --duration or --stop-file, then half-closes every connection
               and reads the backend's tail and trailer. A connection that
               breaks is counted and, unless --no-reconnect, replaced.
  udp-client   N UDP clients, each one socket (one source port) for the
               whole run, sending sequence-numbered requests at --rate per
               second. Counts answers, duplicates and missing answers, and
               with --backend-query reads the backend's record of the
               source ports it saw per client.
  dns-client   One socket, one source port, A queries at --rate per second
               to a DNS server (the profile's dnsmasq), each answer checked
               against --expect.
  udp-query    Prints the UDP backend's record for one nonce as JSON.
  selftest     Every client against every backend over loopback, with no
               proxy, then through in-process relays that corrupt, drop,
               reset, duplicate and re-create sessions, each of which must
               be reported as a failure.

Each client prints one summary line and exits non-zero on any failure:

  TRANSFER_CHECK mode=<mode> result=PASS|FAIL key=value ...

The line is also written to --summary FILE when given (atomically), and
--ready-file FILE is created once every first connection or socket is up.
Failure details precede the summary as `TRANSFER_CHECK_FAIL ...` lines.

Why the byte stream is SHAKE-256 blocks and not the spike's xorshift64*: a
per-byte generator in Python costs more than the rates the scenarios need,
and the stream only has to be deterministic and known to both ends. The
per-direction hash stays FNV-1a 64 as in the spike, for a hash the two ends
can compare.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import selectors
import signal
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Callable

# ---------------------------------------------------------------------------
# Wire formats
# ---------------------------------------------------------------------------

TCP_MAGIC = b"LXT1"
# magic, connection id, run nonce, backend-to-client rate (bytes/s, 0 =
# unpaced), tail size (bytes sent after the client's FIN).
TCP_HEADER = struct.Struct("!4sIIQQ")
TCP_TRAILER_MAGIC = b"LXTE"
# magic, connection id, bytes received, their FNV-1a, first mismatching
# offset (-1 for none), bytes sent, their FNV-1a.
TCP_TRAILER = struct.Struct("!4sIQQqQQ")

UDP_MAGIC = b"LXU1"
# magic, run nonce, client id, sequence number.
UDP_REQUEST = struct.Struct("!4sIIQ")
UDP_QUERY_MAGIC = b"LXUQ"
UDP_QUERY = struct.Struct("!4sI")
UDP_QUERY_REPLY_MAX = 60000

C2B = 1
B2C = 2

FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK64 = 0xFFFFFFFFFFFFFFFF

RECV_SIZE = 65536
SEND_CHUNK = 16384
PACE_TICK_S = 0.01


# ---------------------------------------------------------------------------
# Byte streams, hashes, verification
# ---------------------------------------------------------------------------


def stream_seed(nonce: int, conn: int, direction: int) -> bytes:
    return struct.pack("!IIB", nonce, conn, direction)


class ByteStream:
    """A deterministic byte stream: SHAKE-256 of (seed, block index), block after block."""

    BLOCK = 4096

    def __init__(self, seed: bytes) -> None:
        self._seed = seed
        self._index = 0
        self._block = b""
        self._pos = 0

    def take(self, n: int) -> bytes:
        parts = []
        while n > 0:
            if self._pos == len(self._block):
                self._block = hashlib.shake_256(self._seed + self._index.to_bytes(8, "big")).digest(self.BLOCK)
                self._index += 1
                self._pos = 0
            k = min(n, len(self._block) - self._pos)
            parts.append(self._block[self._pos : self._pos + k])
            self._pos += k
            n -= k
        return b"".join(parts)


class Fnv:
    """FNV-1a 64 over a whole direction."""

    def __init__(self) -> None:
        self.value = FNV_OFFSET

    def update(self, data: bytes) -> None:
        h = self.value
        for b in data:
            h = ((h ^ b) * FNV_PRIME) & MASK64
        self.value = h


class Verifier:
    """Checks a received direction against the stream its sender generated."""

    def __init__(self, seed: bytes) -> None:
        self._expected = ByteStream(seed)
        self.offset = 0
        self.first_mismatch: int | None = None
        self.fnv = Fnv()

    def check(self, data: bytes) -> None:
        expected = self._expected.take(len(data))
        if self.first_mismatch is None and data != expected:
            i = next(i for i, (a, b) in enumerate(zip(data, expected)) if a != b)
            self.first_mismatch = self.offset + i
        self.fnv.update(data)
        self.offset += len(data)


def paced_send(
    sock: socket.socket,
    gen: ByteStream,
    fnv: Fnv,
    rate: int,
    should_stop: Callable[[], bool],
    limit: int | None,
) -> int:
    """Sends `gen` at `rate` bytes/s (0: as fast as the socket takes it)
    until `should_stop()` or `limit` bytes. Returns the bytes sent.

    The credit is capped at a tenth of a second, so the time a send spent
    blocked (a handover pause, a lossy path) is not repaid as a burst."""
    sent = 0
    credit = 0.0
    burst = max(rate / 10.0, 1.0)
    last = time.monotonic()
    while not should_stop():
        if limit is not None and sent >= limit:
            break
        if rate > 0:
            now = time.monotonic()
            credit = min(credit + rate * (now - last), burst)
            last = now
            if credit < 1.0:
                time.sleep(PACE_TICK_S)
                continue
            n = int(min(credit, SEND_CHUNK))
        else:
            n = SEND_CHUNK
        if limit is not None:
            n = min(n, limit - sent)
        data = gen.take(n)
        sock.sendall(data)
        fnv.update(data)
        sent += n
        credit -= n
    return sent


def recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def split_target(target: str) -> tuple[str, int]:
    host, port = target.rsplit(":", 1)
    return host.strip("[]"), int(port)


def log_event(event: dict) -> None:
    print(json.dumps(event, sort_keys=True), flush=True)


def write_atomic(path: str, text: str) -> None:
    tmp = Path(path + ".tmp")
    tmp.write_text(text)
    tmp.replace(path)


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------


class TcpBackend:
    def __init__(self, listen: str, quiet: bool = False) -> None:
        host, port = split_target(listen)
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.sock = socket.socket(family, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(1024)
        self.port = self.sock.getsockname()[1]
        self.quiet = quiet

    def serve_forever(self) -> None:
        while True:
            conn, peer = self.sock.accept()
            threading.Thread(target=self._serve, args=(conn, peer), daemon=True).start()

    def _serve(self, sock: socket.socket, peer: tuple) -> None:
        event: dict = {"event": "tcp-connection", "peer": f"{peer[0]}:{peer[1]}"}
        # A client gone without a FIN must not hold a thread forever.
        sock.settimeout(600)
        try:
            raw = recv_exact(sock, TCP_HEADER.size)
            if raw is None:
                event["error"] = "closed before the header"
                return
            magic, conn, nonce, rate, tail = TCP_HEADER.unpack(raw)
            if magic != TCP_MAGIC:
                event["error"] = f"bad header magic {magic!r}"
                return
            event.update(conn=conn, nonce=nonce)
            verifier = Verifier(stream_seed(nonce, conn, C2B))
            eof = threading.Event()
            read_error: list[str] = []

            def reader() -> None:
                try:
                    while True:
                        data = sock.recv(RECV_SIZE)
                        if not data:
                            break
                        verifier.check(data)
                except OSError as e:
                    read_error.append(f"read: {e}")
                eof.set()

            reader_thread = threading.Thread(target=reader, daemon=True)
            reader_thread.start()
            gen = ByteStream(stream_seed(nonce, conn, B2C))
            fnv = Fnv()
            sent = paced_send(sock, gen, fnv, rate, eof.is_set, None)
            reader_thread.join()
            if read_error:
                event["error"] = read_error[0]
                return
            sent += paced_send(sock, gen, fnv, rate, lambda: False, tail)
            mismatch = -1 if verifier.first_mismatch is None else verifier.first_mismatch
            sock.sendall(
                TCP_TRAILER.pack(TCP_TRAILER_MAGIC, conn, verifier.offset, verifier.fnv.value, mismatch, sent, fnv.value)
            )
            sock.shutdown(socket.SHUT_WR)
            event.update(received=verifier.offset, sent=sent, mismatch=mismatch)
        except OSError as e:
            event["error"] = str(e)
        finally:
            sock.close()
            if not self.quiet:
                log_event(event)


class UdpBackend:
    def __init__(self, listen: str, quiet: bool = False) -> None:
        host, port = split_target(listen)
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.port = self.sock.getsockname()[1]
        self.quiet = quiet
        self.lock = threading.Lock()
        # (nonce, client) -> {"sources": set, "seqs": set, "requests": int, "duplicates": int}
        self.clients: dict[tuple[int, int], dict] = {}

    def serve_forever(self) -> None:
        while True:
            data, peer = self.sock.recvfrom(RECV_SIZE)
            if data[:4] == UDP_QUERY_MAGIC and len(data) >= UDP_QUERY.size:
                _, nonce = UDP_QUERY.unpack_from(data)
                self.sock.sendto(self.report(nonce).encode(), peer)
                continue
            if data[:4] != UDP_MAGIC or len(data) < UDP_REQUEST.size:
                continue
            _, nonce, client, seq = UDP_REQUEST.unpack_from(data)
            source = f"{peer[0]}:{peer[1]}"
            with self.lock:
                rec = self.clients.setdefault(
                    (nonce, client), {"sources": set(), "seqs": set(), "requests": 0, "duplicates": 0}
                )
                rec["requests"] += 1
                if seq in rec["seqs"]:
                    rec["duplicates"] += 1
                rec["seqs"].add(seq)
                new_source = source not in rec["sources"]
                rec["sources"].add(source)
            if new_source and not self.quiet:
                log_event({"event": "udp-source", "nonce": nonce, "client": client, "source": source})
            self.sock.sendto(data, peer)

    def report(self, nonce: int) -> str:
        with self.lock:
            clients = {
                str(client): {
                    "sources": sorted(rec["sources"]),
                    "requests": rec["requests"],
                    "duplicates": rec["duplicates"],
                }
                for (n, client), rec in sorted(self.clients.items())
                if n == nonce
            }
        text = json.dumps({"nonce": nonce, "clients": clients}, sort_keys=True)
        if len(text) > UDP_QUERY_REPLY_MAX:
            text = json.dumps({"nonce": nonce, "truncated": True, "client_count": len(clients)})
        return text


def start_thread(target: Callable[[], None]) -> None:
    threading.Thread(target=target, daemon=True).start()


def cmd_backends(args: argparse.Namespace) -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    if args.tcp_listen:
        tcp = TcpBackend(args.tcp_listen)
        start_thread(tcp.serve_forever)
        log_event({"event": "listening", "proto": "tcp", "port": tcp.port})
    if args.udp_listen:
        udp = UdpBackend(args.udp_listen)
        start_thread(udp.serve_forever)
        log_event({"event": "listening", "proto": "udp", "port": udp.port})
    while True:
        time.sleep(3600)


# ---------------------------------------------------------------------------
# Client plumbing
# ---------------------------------------------------------------------------


class Run:
    """What every client mode shares: the stop condition and the ready file."""

    def __init__(self, args: argparse.Namespace, expected_ready: int) -> None:
        if getattr(args, "nonce", 0) is None:
            args.nonce = random.getrandbits(32)
        self.args = args
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self._ready_left = expected_ready
        self.start = time.monotonic()

    def mark_ready(self) -> None:
        with self.lock:
            self._ready_left -= 1
            done = self._ready_left == 0
        if done and self.args.ready_file:
            write_atomic(self.args.ready_file, "ready\n")

    def wait_for_stop(self) -> None:
        """Blocks until --duration has elapsed or --stop-file exists."""
        deadline = self.start + self.args.duration if self.args.duration > 0 else None
        stop_file = Path(self.args.stop_file) if self.args.stop_file else None
        while not self.stop.is_set():
            if deadline is not None and time.monotonic() >= deadline:
                break
            if stop_file is not None and stop_file.exists():
                break
            time.sleep(0.05)
        self.stop.set()


def finish(mode: str, result: dict, failures: list[str], args: argparse.Namespace, emit: bool = True) -> dict:
    result = {"mode": mode, "result": "FAIL" if failures else "PASS", **result}
    line = "TRANSFER_CHECK " + " ".join(f"{k}={v}" for k, v in result.items())
    if emit:
        for f in failures[:20]:
            print(f"TRANSFER_CHECK_FAIL mode={mode} {f}", flush=True)
        if len(failures) > 20:
            print(f"TRANSFER_CHECK_FAIL mode={mode} ... {len(failures) - 20} more", flush=True)
        print(line, flush=True)
    if args.summary:
        write_atomic(args.summary, line + "\n")
    result["failures"] = failures
    return result


def install_sigterm(run: Run) -> None:
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, lambda *_: run.stop.set())


# ---------------------------------------------------------------------------
# TCP client
# ---------------------------------------------------------------------------


def tcp_connection(args: argparse.Namespace, run: Run, conn: int, early_fin: bool, on_up: Callable[[], None]) -> dict:
    res = {"conn": conn, "ok": False, "kind": "", "reason": "", "c2b": 0, "b2c": 0, "early_fin": early_fin}
    host, port = split_target(args.target)
    try:
        sock = socket.create_connection((host, port), timeout=args.connect_timeout)
    except OSError as e:
        on_up()
        res.update(kind="connect", reason=f"connect: {e}")
        return res
    on_up()
    sock.settimeout(args.read_timeout)
    tail = args.early_tail if early_fin else args.tail
    header = TCP_HEADER.pack(TCP_MAGIC, conn, args.nonce, args.rate, tail)
    fin_sent = threading.Event()
    writer_out: dict = {}
    fin_at = time.monotonic() + args.early_fin_after if early_fin else None

    def should_stop() -> bool:
        return run.stop.is_set() or (fin_at is not None and time.monotonic() >= fin_at)

    def writer() -> None:
        gen = ByteStream(stream_seed(args.nonce, conn, C2B))
        fnv = Fnv()
        writer_out.update(sent=0, fnv=fnv.value)
        try:
            sock.sendall(header)
            writer_out["sent"] = paced_send(sock, gen, fnv, args.rate, should_stop, None)
            writer_out["fnv"] = fnv.value
            # Set before the shutdown, not after: the reader may see the
            # backend's EOF while this thread waits to get the GIL back from
            # shutdown(), and no EOF can answer a FIN not yet sent.
            fin_sent.set()
            sock.shutdown(socket.SHUT_WR)
        except OSError as e:
            writer_out["error"] = e

    writer_thread = threading.Thread(target=writer, daemon=True)
    writer_thread.start()
    verifier = Verifier(stream_seed(args.nonce, conn, B2C))
    pending = b""
    size = TCP_TRAILER.size
    kind, reason = "", ""
    try:
        while True:
            data = sock.recv(RECV_SIZE)
            if not data:
                if not fin_sent.is_set():
                    kind, reason = "unexpected_close", "EOF from the proxy before the client's FIN"
                break
            pending += data
            if len(pending) > size:
                verifier.check(pending[:-size])
                pending = pending[-size:]
    except socket.timeout:
        kind, reason = "stall", f"no byte for {args.read_timeout} s"
    except (ConnectionResetError, BrokenPipeError) as e:
        kind, reason = "reset", f"read: {e}"
    except OSError as e:
        kind, reason = "reset", f"read: {e}"
    if kind:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    writer_thread.join(timeout=args.read_timeout)
    sock.close()
    res.update(c2b=writer_out.get("sent", 0), b2c=verifier.offset)
    if not kind and "error" in writer_out:
        kind, reason = "reset", f"write: {writer_out['error']}"
    if not kind:
        if len(pending) != size or pending[:4] != TCP_TRAILER_MAGIC:
            kind, reason = "unexpected_close", "stream ended without the backend's trailer"
        else:
            _, t_conn, b_recv, b_recv_fnv, b_mismatch, b_sent, b_sent_fnv = TCP_TRAILER.unpack(pending)
            problems = []
            if t_conn != conn:
                problems.append(f"trailer of connection {t_conn}")
            if verifier.first_mismatch is not None:
                problems.append(f"backend-to-client byte {verifier.first_mismatch} differs")
            if b_mismatch >= 0:
                problems.append(f"client-to-backend byte {b_mismatch} differs at the backend")
            if b_recv != res["c2b"] or b_recv_fnv != writer_out.get("fnv"):
                problems.append(f"client-to-backend sent {res['c2b']} B, backend received {b_recv} B (fnv equal: {b_recv_fnv == writer_out.get('fnv')})")
            if b_sent != verifier.offset or b_sent_fnv != verifier.fnv.value:
                problems.append(f"backend-to-client sent {b_sent} B, client received {verifier.offset} B (fnv equal: {b_sent_fnv == verifier.fnv.value})")
            if problems:
                kind, reason = "mismatch", "; ".join(problems)
    res.update(ok=not kind, kind=kind, reason=reason)
    return res


def cmd_tcp_client(args: argparse.Namespace, emit: bool = True) -> dict:
    run = Run(args, args.connections)
    install_sigterm(run)
    results: list[dict] = []
    counters = {"reconnects": 0}
    next_conn = [0]

    def new_conn_id() -> int:
        with run.lock:
            next_conn[0] += 1
            return next_conn[0]

    def slot(index: int) -> None:
        first = True
        while True:
            early = first and index < args.early_fin
            on_up = run.mark_ready if first else (lambda: None)
            conn = new_conn_id()
            try:
                res = tcp_connection(args, run, conn, early, on_up)
            except Exception as e:  # noqa: BLE001 - a checker bug must fail the run, never vanish with its thread
                res = {"conn": conn, "ok": False, "kind": "error", "reason": f"checker error: {e!r}",
                       "c2b": 0, "b2c": 0, "early_fin": early}
            with run.lock:
                results.append(res)
            first = False
            if res["ok"] or run.stop.is_set() or not args.reconnect:
                return
            with run.lock:
                counters["reconnects"] += 1
            time.sleep(0.2)

    threads = [threading.Thread(target=slot, args=(i,), daemon=True) for i in range(args.connections)]
    for t in threads:
        t.start()
    run.wait_for_stop()
    deadline = time.monotonic() + args.drain_timeout
    for t in threads:
        t.join(timeout=max(0.0, deadline - time.monotonic()))
    stuck = sum(1 for t in threads if t.is_alive())

    with run.lock:
        results = list(results)
    count = lambda k: sum(1 for r in results if r["kind"] == k)  # noqa: E731
    failures = [f"conn={r['conn']} kind={r['kind']} reason={r['reason']!r}" for r in results if not r["ok"]]
    if stuck:
        failures.append(f"{stuck} connection(s) still open {args.drain_timeout} s after the stop")
    if not any(r["ok"] for r in results):
        failures.append("no connection verified")
    summary = {
        "nonce": args.nonce,
        "connections": len(results),
        "verified": sum(1 for r in results if r["ok"]),
        "failed": len(results) - sum(1 for r in results if r["ok"]),
        "bytes_c2b": sum(r["c2b"] for r in results),
        "bytes_b2c": sum(r["b2c"] for r in results),
        "mismatches": count("mismatch"),
        "resets": count("reset"),
        "unexpected_closes": count("unexpected_close"),
        "stalls": count("stall") + stuck,
        "connect_failures": count("connect"),
        "checker_errors": count("error"),
        "reconnects": counters["reconnects"],
        "half_closed": sum(1 for r in results if r["ok"] and r["early_fin"]),
        "duration_s": f"{time.monotonic() - run.start:.1f}",
    }
    return finish("tcp-client", summary, failures, args, emit)


# ---------------------------------------------------------------------------
# UDP client
# ---------------------------------------------------------------------------


def udp_query(backend: str, nonce: int, timeout: float = 2.0) -> dict:
    host, port = split_target(backend)
    family, _, _, _, addr = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        for _ in range(3):
            s.sendto(UDP_QUERY.pack(UDP_QUERY_MAGIC, nonce), addr)
            try:
                return json.loads(s.recv(RECV_SIZE))
            except socket.timeout:
                continue
    raise TimeoutError(f"no answer from the UDP backend {backend}")


def cmd_udp_client(args: argparse.Namespace, emit: bool = True) -> dict:
    run = Run(args, args.clients)
    install_sigterm(run)
    host, port = split_target(args.target)
    family, _, _, _, addr = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    size = max(args.size, UDP_REQUEST.size)
    sent = [0] * args.clients
    seen = [bytearray() for _ in range(args.clients)]
    dups = [0] * args.clients
    foreign = [0] * args.clients
    socks: list[socket.socket] = []
    for _ in range(args.clients):
        s = socket.socket(family, socket.SOCK_DGRAM)
        s.connect(addr)
        s.settimeout(0.2)
        socks.append(s)
    receiving = threading.Event()
    receiving.set()

    def sender(i: int) -> None:
        payload = bytearray(size)
        interval = 1.0 / args.rate
        next_at = time.monotonic() + random.random() * interval
        run.mark_ready()
        while not run.stop.is_set():
            now = time.monotonic()
            if now < next_at:
                time.sleep(min(next_at - now, 0.05))
                continue
            UDP_REQUEST.pack_into(payload, 0, UDP_MAGIC, args.nonce, i, sent[i])
            try:
                socks[i].send(payload)
                sent[i] += 1
            except OSError:
                # ECONNREFUSED from an ICMP of an earlier datagram: the
                # datagram is not sent, so not counted.
                pass
            next_at += interval

    def receiver(i: int) -> None:
        while receiving.is_set():
            try:
                data = socks[i].recv(RECV_SIZE)
            except socket.timeout:
                continue
            except OSError:
                continue
            if len(data) < UDP_REQUEST.size or data[:4] != UDP_MAGIC:
                foreign[i] += 1
                continue
            _, nonce, client, seq = UDP_REQUEST.unpack_from(data)
            if nonce != args.nonce or client != i or seq >= sent[i] + 1:
                foreign[i] += 1
                continue
            if len(seen[i]) <= seq:
                seen[i].extend(bytes(seq + 1 - len(seen[i])))
            if seen[i][seq]:
                dups[i] += 1
            seen[i][seq] = 1

    threads = []
    for i in range(args.clients):
        for target in (sender, receiver):
            t = threading.Thread(target=target, args=(i,), daemon=True)
            t.start()
            threads.append(t)
    run.wait_for_stop()
    time.sleep(args.linger)
    receiving.clear()
    for t in threads:
        t.join(timeout=2)
    for s in socks:
        s.close()

    total_sent = sum(sent)
    answered = sum(sum(b) for b in seen)
    duplicates = sum(dups)
    missing = total_sent - answered
    failures = []
    if answered == 0:
        failures.append("no request answered")
    if duplicates:
        failures.append(f"{duplicates} answer(s) received twice")
    if sum(foreign):
        failures.append(f"{sum(foreign)} datagram(s) that answer no request of this client")
    if args.max_missing >= 0 and missing > args.max_missing:
        failures.append(f"{missing} request(s) unanswered (allowed {args.max_missing})")
    summary = {
        "nonce": args.nonce,
        "clients": args.clients,
        "sent": total_sent,
        "answered": answered,
        "missing": missing,
        "duplicates": duplicates,
        "foreign": sum(foreign),
    }
    if args.backend_query:
        try:
            record = udp_query(args.backend_query, args.nonce)
        except (OSError, TimeoutError, ValueError) as e:
            failures.append(f"backend query: {e}")
            record = {"clients": {}}
        if record.get("truncated"):
            failures.append("backend record truncated: too many clients for one query datagram")
        clients = record.get("clients", {})
        per_client = [len(c["sources"]) for c in clients.values()]
        backend_dups = sum(c["duplicates"] for c in clients.values())
        multi = sum(1 for n in per_client if n > 1)
        summary.update(
            backend_clients=len(clients),
            backend_requests=sum(c["requests"] for c in clients.values()),
            backend_duplicates=backend_dups,
            sources_max=max(per_client, default=0),
            clients_multi_source=multi,
        )
        if len(clients) != args.clients:
            failures.append(f"the backend saw {len(clients)} of {args.clients} clients")
        if multi:
            failures.append(f"{multi} client(s) reached the backend from more than one source port")
        if backend_dups:
            failures.append(f"the backend received {backend_dups} request(s) twice")
    summary["duration_s"] = f"{time.monotonic() - run.start:.1f}"
    return finish("udp-client", summary, failures, args, emit)


# ---------------------------------------------------------------------------
# DNS client
# ---------------------------------------------------------------------------


def dns_query(txid: int, name: str) -> bytes:
    qname = b"".join(bytes([len(p)]) + p for p in name.encode().split(b".") if p) + b"\0"
    # Flags 0x0100: a standard query, recursion desired.
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def skip_name(msg: bytes, off: int) -> int:
    while True:
        n = msg[off]
        if n & 0xC0 == 0xC0:
            return off + 2
        if n == 0:
            return off + 1
        off += 1 + n


def dns_answer(msg: bytes) -> tuple[int, int, list[str]]:
    """(txid, rcode, A addresses) of a response; ValueError if not one."""
    if len(msg) < 12:
        raise ValueError("short")
    txid, flags, qd, an, _, _ = struct.unpack_from("!HHHHHH", msg)
    if not flags & 0x8000:
        raise ValueError("not a response")
    off = 12
    for _ in range(qd):
        off = skip_name(msg, off) + 4
    addrs = []
    for _ in range(an):
        off = skip_name(msg, off)
        rtype, rclass, _, rdlen = struct.unpack_from("!HHIH", msg, off)
        off += 10
        if rtype == 1 and rclass == 1 and rdlen == 4:
            addrs.append(socket.inet_ntoa(msg[off : off + 4]))
        off += rdlen
    return txid, flags & 0x000F, addrs


def cmd_dns_client(args: argparse.Namespace, emit: bool = True) -> dict:
    run = Run(args, 1)
    install_sigterm(run)
    host, port = split_target(args.target)
    family, _, _, _, addr = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.connect(addr)
    sock.settimeout(0.2)
    source_port = sock.getsockname()[1]
    sent = [0]
    seq_of_txid: dict[int, int] = {}
    answered = bytearray()
    counts = {"duplicates": 0, "wrong": 0, "foreign": 0}
    receiving = threading.Event()
    receiving.set()
    lock = threading.Lock()

    def sender() -> None:
        interval = 1.0 / args.rate
        next_at = time.monotonic()
        run.mark_ready()
        while not run.stop.is_set():
            now = time.monotonic()
            if now < next_at:
                time.sleep(min(next_at - now, 0.05))
                continue
            seq = sent[0]
            txid = seq & 0xFFFF
            with lock:
                seq_of_txid[txid] = seq
            try:
                sock.send(dns_query(txid, args.name))
                sent[0] += 1
            except OSError:
                pass
            next_at += interval

    def receiver() -> None:
        while receiving.is_set():
            try:
                data = sock.recv(RECV_SIZE)
            except OSError:
                continue
            try:
                txid, rcode, addrs = dns_answer(data)
            except (ValueError, IndexError, struct.error):
                counts["foreign"] += 1
                continue
            with lock:
                seq = seq_of_txid.get(txid)
            if seq is None:
                counts["foreign"] += 1
                continue
            if len(answered) <= seq:
                answered.extend(bytes(seq + 1 - len(answered)))
            if answered[seq]:
                counts["duplicates"] += 1
            answered[seq] = 1
            if rcode != 0 or (args.expect and args.expect not in addrs):
                counts["wrong"] += 1

    threads = [threading.Thread(target=f, daemon=True) for f in (sender, receiver)]
    for t in threads:
        t.start()
    run.wait_for_stop()
    time.sleep(args.linger)
    receiving.clear()
    for t in threads:
        t.join(timeout=2)
    sock.close()

    got = sum(answered)
    missing = sent[0] - got
    failures = []
    if got == 0:
        failures.append("no query answered")
    if counts["duplicates"]:
        failures.append(f"{counts['duplicates']} answer(s) received twice")
    if counts["wrong"]:
        failures.append(f"{counts['wrong']} answer(s) with an error code or without {args.expect}")
    if counts["foreign"]:
        failures.append(f"{counts['foreign']} datagram(s) that answer no query sent")
    if args.max_missing >= 0 and missing > args.max_missing:
        failures.append(f"{missing} query(ies) unanswered (allowed {args.max_missing})")
    summary = {
        "source_port": source_port,
        "queries": sent[0],
        "answered": got,
        "missing": missing,
        "duplicates": counts["duplicates"],
        "wrong": counts["wrong"],
        "foreign": counts["foreign"],
        "duration_s": f"{time.monotonic() - run.start:.1f}",
    }
    return finish("dns-client", summary, failures, args, emit)


def cmd_udp_query(args: argparse.Namespace) -> int:
    print(json.dumps(udp_query(args.backend, args.nonce), sort_keys=True))
    return 0


# ---------------------------------------------------------------------------
# Self-test: loopback, no proxy, then relays that must be caught
# ---------------------------------------------------------------------------


class TcpRelay:
    """A two-way TCP relay that relays half-closes, with one sabotage on
    the first connection it accepts: `flip` one backend-to-client byte,
    `drop` one client-to-backend read, or `rst` the client mid-stream."""

    def __init__(self, upstream: tuple[str, int], mode: str) -> None:
        self.upstream = upstream
        self.mode = mode
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.accepted = 0
        start_thread(self.serve_forever)

    def serve_forever(self) -> None:
        while True:
            client, _ = self.sock.accept()
            index = self.accepted
            self.accepted += 1
            upstream = socket.create_connection(self.upstream)
            sabotage = self.mode if index == 0 else "clean"
            start_thread(lambda c=client, u=upstream, m=sabotage: self.pump(c, u, m, "c2b"))
            start_thread(lambda c=client, u=upstream, m=sabotage: self.pump(u, c, m, "b2c"))

    @staticmethod
    def pump(src: socket.socket, dst: socket.socket, mode: str, direction: str) -> None:
        forwarded = 0
        done = False
        try:
            while True:
                data = src.recv(RECV_SIZE)
                if not data:
                    dst.shutdown(socket.SHUT_WR)
                    return
                if not done and forwarded > 1000:
                    if mode == "flip" and direction == "b2c":
                        data = bytes([data[0] ^ 0xFF]) + data[1:]
                        done = True
                    elif mode == "drop" and direction == "c2b":
                        done = True
                        continue
                    elif mode == "rst" and direction == "c2b":
                        # Reset from the pump that reads the client socket:
                        # a close while another thread sits in recv() on it
                        # is deferred, and the client then sees a FIN.
                        src.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                        src.close()
                        dst.close()
                        return
                dst.sendall(data)
                forwarded += len(data)
        except OSError:
            return


class UdpRelay:
    """A UDP relay, one upstream socket per client address. Sabotage:
    `recreate` replaces the first client's upstream socket (a new backend
    source port) after 20 requests and sends its 10th answer twice."""

    def __init__(self, upstream: tuple[str, int], mode: str) -> None:
        self.upstream = upstream
        self.mode = mode
        self.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.front.bind(("127.0.0.1", 0))
        self.port = self.front.getsockname()[1]
        self.sel = selectors.DefaultSelector()
        self.sel.register(self.front, selectors.EVENT_READ, None)
        self.sessions: dict[tuple, socket.socket] = {}
        self.requests: dict[tuple, int] = {}
        self.first: tuple | None = None
        start_thread(self.serve_forever)

    def open(self, client: tuple) -> socket.socket:
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.connect(self.upstream)
        self.sel.register(up, selectors.EVENT_READ, client)
        self.sessions[client] = up
        return up

    def serve_forever(self) -> None:
        answers = 0
        while True:
            for key, _ in self.sel.select():
                if key.data is None:
                    data, client = self.front.recvfrom(RECV_SIZE)
                    if self.first is None:
                        self.first = client
                    up = self.sessions.get(client) or self.open(client)
                    self.requests[client] = self.requests.get(client, 0) + 1
                    if self.mode == "recreate" and client == self.first and self.requests[client] == 20:
                        self.sel.unregister(up)
                        up.close()
                        up = self.open(client)
                    up.send(data)
                else:
                    data = key.fileobj.recv(RECV_SIZE)
                    self.front.sendto(data, key.data)
                    if key.data == self.first:
                        answers += 1
                        if self.mode == "recreate" and answers == 10:
                            self.front.sendto(data, key.data)


class DnsStub:
    """Answers every A query with one address; `duplicate` sends the 10th answer twice."""

    def __init__(self, address: str, duplicate: bool) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.address = address
        self.duplicate = duplicate
        start_thread(self.serve_forever)

    def serve_forever(self) -> None:
        n = 0
        while True:
            msg, peer = self.sock.recvfrom(RECV_SIZE)
            txid = struct.unpack_from("!H", msg)[0]
            question = msg[12 : skip_name(msg, 12) + 4]
            answer = struct.pack("!HHIH", 1, 1, 0, 4) + socket.inet_aton(self.address)
            reply = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + question + b"\xc0\x0c" + answer
            self.sock.sendto(reply, peer)
            n += 1
            if self.duplicate and n == 10:
                self.sock.sendto(reply, peer)


def cmd_selftest(args: argparse.Namespace) -> int:
    parser = build_parser()
    tcp = TcpBackend("127.0.0.1:0", quiet=True)
    start_thread(tcp.serve_forever)
    udp = UdpBackend("127.0.0.1:0", quiet=True)
    start_thread(udp.serve_forever)
    tcp_addr = ("127.0.0.1", tcp.port)
    udp_addr = ("127.0.0.1", udp.port)
    outcomes: list[bool] = []

    def case(name: str, result: dict, expect_pass: bool, expect: dict[str, Callable[[int], bool]]) -> None:
        problems = []
        if (result["result"] == "PASS") != expect_pass:
            problems.append(f"result={result['result']}")
        for key, pred in expect.items():
            if not pred(int(result[key])):
                problems.append(f"{key}={result[key]}")
        ok = not problems
        outcomes.append(ok)
        shown = " ".join(f"{k}={v}" for k, v in result.items() if k not in ("failures", "mode"))
        print(f"SELFTEST {name}: {'ok' if ok else 'WRONG (' + ', '.join(problems) + ')'} | {shown}", flush=True)

    def tcp_run(port: int, extra: list[str]) -> dict:
        argv = ["tcp-client", "--target", f"127.0.0.1:{port}", "--read-timeout", "5", "--drain-timeout", "20"]
        return cmd_tcp_client(parser.parse_args(argv + extra), emit=False)

    zero = lambda v: v == 0  # noqa: E731
    positive = lambda v: v > 0  # noqa: E731

    # Half the long connections half-close early and get a paced tail that
    # outlives the run: the half-closed case the scenarios cross upgrades with.
    common = ["--connections", "4", "--rate", "200000", "--duration", "1.5", "--tail", "32768",
              "--early-fin", "2", "--early-fin-after", "0.5", "--early-tail", "150000"]
    case("tcp-direct", tcp_run(tcp.port, common), True,
         {"verified": lambda v: v == 4, "half_closed": lambda v: v == 2, "bytes_b2c": positive, "reconnects": zero})
    relay = TcpRelay(tcp_addr, "clean")
    case("tcp-relay-clean", tcp_run(relay.port, common), True, {"verified": lambda v: v == 4, "half_closed": lambda v: v == 2})
    short = ["--connections", "2", "--rate", "100000", "--duration", "1.0", "--tail", "8192"]
    case("tcp-relay-flip", tcp_run(TcpRelay(tcp_addr, "flip").port, short), False, {"mismatches": lambda v: v == 1})
    case("tcp-relay-drop", tcp_run(TcpRelay(tcp_addr, "drop").port, short), False, {"mismatches": lambda v: v == 1})
    case("tcp-relay-rst", tcp_run(TcpRelay(tcp_addr, "rst").port, short), False,
         {"resets": lambda v: v == 1, "reconnects": lambda v: v == 1, "verified": lambda v: v == 2})

    def udp_run(port: int, nonce: int) -> dict:
        argv = ["udp-client", "--target", f"127.0.0.1:{port}", "--clients", "4", "--rate", "100",
                "--duration", "1.0", "--linger", "0.5", "--nonce", str(nonce), "--backend-query", f"127.0.0.1:{udp.port}"]
        return cmd_udp_client(parser.parse_args(argv), emit=False)

    case("udp-direct", udp_run(udp.port, 1), True,
         {"answered": positive, "missing": zero, "sources_max": lambda v: v == 1, "backend_clients": lambda v: v == 4})
    case("udp-relay-clean", udp_run(UdpRelay(udp_addr, "clean").port, 2), True, {"sources_max": lambda v: v == 1, "missing": zero})
    case("udp-relay-recreate", udp_run(UdpRelay(udp_addr, "recreate").port, 3), False,
         {"clients_multi_source": lambda v: v == 1, "duplicates": lambda v: v == 1, "backend_duplicates": zero})

    def dns_run(duplicate: bool) -> dict:
        stub = DnsStub("192.0.2.53", duplicate)
        argv = ["dns-client", "--target", f"127.0.0.1:{stub.port}", "--name", "iv2.hot-upgrade.e2e.test",
                "--expect", "192.0.2.53", "--rate", "50", "--duration", "1.0", "--linger", "0.5"]
        return cmd_dns_client(parser.parse_args(argv), emit=False)

    case("dns-stub", dns_run(False), True, {"answered": positive, "missing": zero, "wrong": zero})
    case("dns-stub-duplicate", dns_run(True), False, {"duplicates": lambda v: v == 1})

    passed = all(outcomes)
    print(f"SELFTEST {'PASS' if passed else 'FAIL'} ({sum(outcomes)}/{len(outcomes)} cases)", flush=True)
    return 0 if passed else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def add_run_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--target", required=True, help="host:port to send to (the stream's listener)")
    p.add_argument("--duration", type=float, default=0.0, help="seconds to run; 0: until --stop-file")
    p.add_argument("--stop-file", help="the run stops once this file exists")
    p.add_argument("--ready-file", help="created once every first connection or socket is up")
    p.add_argument("--summary", help="also write the summary line to this file")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("backends", help="the TCP and the UDP backend in one process")
    p.add_argument("--tcp-listen", help="e.g. 0.0.0.0:7500")
    p.add_argument("--udp-listen", help="e.g. 0.0.0.0:5400")
    p = sub.add_parser("tcp-backend")
    p.add_argument("--listen", dest="tcp_listen", required=True)
    p.set_defaults(udp_listen=None)
    p = sub.add_parser("udp-backend")
    p.add_argument("--listen", dest="udp_listen", required=True)
    p.set_defaults(tcp_listen=None)

    p = sub.add_parser("tcp-client")
    add_run_options(p)
    p.add_argument("--connections", type=int, default=8)
    p.add_argument("--rate", type=int, default=65536, help="bytes/s per direction per connection; 0: unpaced")
    p.add_argument("--tail", type=int, default=65536, help="bytes the backend sends after the client's FIN")
    p.add_argument("--early-fin", type=int, default=0, help="how many connections half-close early")
    p.add_argument("--early-fin-after", type=float, default=1.0, help="seconds before an early half-close")
    p.add_argument("--early-tail", type=int, default=1048576, help="tail of an early half-closed connection, paced at --rate")
    p.add_argument("--nonce", type=int, default=None)
    p.add_argument("--connect-timeout", type=float, default=5.0)
    p.add_argument("--read-timeout", type=float, default=30.0, help="seconds without a byte that count as a stall")
    p.add_argument("--drain-timeout", type=float, default=120.0, help="seconds after the stop for every connection to end")
    p.add_argument("--no-reconnect", dest="reconnect", action="store_false", help="do not replace a broken connection")

    p = sub.add_parser("udp-client")
    add_run_options(p)
    p.add_argument("--clients", type=int, default=8)
    p.add_argument("--rate", type=float, default=50.0, help="requests per second per client")
    p.add_argument("--size", type=int, default=64)
    p.add_argument("--linger", type=float, default=2.0, help="seconds to wait for late answers after the stop")
    p.add_argument("--max-missing", type=int, default=0, help="unanswered requests allowed; -1: any (counted only)")
    p.add_argument("--backend-query", help="host:port of the UDP backend, queried directly at the end")
    p.add_argument("--nonce", type=int, default=None)

    p = sub.add_parser("dns-client")
    add_run_options(p)
    p.add_argument("--name", required=True)
    p.add_argument("--expect", help="the A address every answer must carry")
    p.add_argument("--rate", type=float, default=20.0, help="queries per second")
    p.add_argument("--linger", type=float, default=2.0)
    p.add_argument("--max-missing", type=int, default=0, help="unanswered queries allowed; -1: any (counted only)")

    p = sub.add_parser("udp-query")
    p.add_argument("--backend", required=True)
    p.add_argument("--nonce", type=int, required=True)

    sub.add_parser("selftest")
    return ap


def main() -> int:
    args = build_parser().parse_args()
    if args.cmd in ("tcp-client", "udp-client", "dns-client") and args.duration <= 0 and not args.stop_file:
        print("one of --duration or --stop-file is required", file=sys.stderr)
        return 2
    if args.cmd in ("backends", "tcp-backend", "udp-backend"):
        return cmd_backends(args)
    if args.cmd == "tcp-client":
        return 0 if cmd_tcp_client(args)["result"] == "PASS" else 1
    if args.cmd == "udp-client":
        return 0 if cmd_udp_client(args)["result"] == "PASS" else 1
    if args.cmd == "dns-client":
        return 0 if cmd_dns_client(args)["result"] == "PASS" else 1
    if args.cmd == "udp-query":
        return cmd_udp_query(args)
    return cmd_selftest(args)


if __name__ == "__main__":
    sys.exit(main())
