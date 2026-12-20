#!/usr/bin/env python3
"""Checked TCP traffic across a signed hot upgrade, for the performance phase
(Story 12.18), standard library only.

Author: Romain G.

Runs in the perf client (perf-client), which perf/run-perf.sh drives:

  load     N long TCP connections through a stream, every byte checked both
           ways by the hot-upgrade profile's checker
           (test-runner/l4/transfer_check.py, imported unchanged), unpaced, with
           the bytes the client receives counted per tick of TICK_S. Runs until
           --stop-file exists, then half-closes every connection and reads the
           backend's tail and trailer, as the checker does. Writes the
           checker's summary and the tick series as JSON (--out).
  upgrade  Posts a signed binary to the node's upgrade endpoint, then waits
           until the generation it replaced has finished: the new supervisor
           answers, holds that generation's drain report and names no previous
           generation still draining. Writes what it saw, with the wall-clock
           times the load's ticks are compared with, as JSON (--out).

perf/analyse.py (`record --kind upgrade`) reads both files: whether every
connection crossed the upgrade (the gate) and the throughput figures, the
lowest one-second window and the mean over the upgrade window, each as a
ratio of the steady state before it (reported).

Both run in one container, so their time.time() is one clock.
"""

from __future__ import annotations

import argparse
import http.client
import json
import secrets
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

# The resolution of the received-bytes series. analyse.py reads it from the
# file and slides its one-second windows tick by tick.
TICK_S = 0.1
POLL_S = 0.25


# ---- load ------------------------------------------------------------------

class TickCounter:
    """Bytes per tick of TICK_S since `origin` (time.time())."""

    def __init__(self, origin: float) -> None:
        self.origin = origin
        self.ticks: list[int] = []
        self._lock = threading.Lock()

    def add(self, n: int) -> None:
        index = int((time.time() - self.origin) / TICK_S)
        with self._lock:
            if len(self.ticks) <= index:
                self.ticks.extend([0] * (index + 1 - len(self.ticks)))
            self.ticks[index] += n

    def snapshot(self) -> list[int]:
        with self._lock:
            return list(self.ticks)


def cmd_load(args: argparse.Namespace) -> int:
    # The hot-upgrade profile's checker, whose mount point is an argument.
    sys.path.insert(0, args.checker_dir)
    import transfer_check

    started_at = time.time()
    counter = TickCounter(started_at)
    marks: dict[str, float] = {}

    # The checker builds one Verifier per connection for the direction the
    # client receives; counting what it checks counts the bytes that came
    # through the proxy, as they came.
    class CountingVerifier(transfer_check.Verifier):
        def check(self, data: bytes) -> None:
            super().check(data)
            counter.add(len(data))

    # When each connection ended and how: a connection the proxy closes
    # is placed against the upgrade's times.
    ended: list[dict] = []
    tcp_connection = transfer_check.tcp_connection

    def timed_connection(*args: object, **kwargs: object) -> dict:
        res = tcp_connection(*args, **kwargs)
        ended.append({"conn": res["conn"], "ended_at": time.time(), "ok": res["ok"], "kind": res["kind"],
                      "reason": res["reason"], "c2b": res["c2b"], "b2c": res["b2c"]})
        return res

    wait_for_stop = transfer_check.Run.wait_for_stop

    def wait_and_mark(run: transfer_check.Run) -> None:
        wait_for_stop(run)
        marks["stopped_at"] = time.time()

    transfer_check.Verifier = CountingVerifier
    transfer_check.tcp_connection = timed_connection
    transfer_check.Run.wait_for_stop = wait_and_mark

    checker_args = transfer_check.build_parser().parse_args([
        "tcp-client", "--target", args.target, "--connections", str(args.connections),
        "--rate", "0", "--tail", str(args.tail), "--no-reconnect",
        "--read-timeout", str(args.read_timeout), "--drain-timeout", str(args.drain_timeout),
        "--stop-file", args.stop_file, "--ready-file", args.ready_file,
    ])
    summary = transfer_check.cmd_tcp_client(checker_args)
    write_json(args.out, {
        "started_at": started_at,
        "stopped_at": marks.get("stopped_at"),
        "tick_s": TICK_S,
        "received": counter.snapshot(),
        "summary": summary,
        "connections": sorted(ended, key=lambda c: c["conn"]),
    })
    return 0 if summary["result"] == "PASS" else 1


# ---- upgrade ---------------------------------------------------------------

class Api:
    """The node's management API with the session the driver's API client
    keeps (run-perf.sh refreshes it just before)."""

    def __init__(self, base: str, cookie: str) -> None:
        self.base = base
        self.cookie = cookie
        self.ctx = ssl._create_unverified_context()

    def call(self, method: str, path: str, body: bytes | None = None, content_type: str | None = None,
             timeout: float = 10.0) -> tuple[int, dict | None]:
        req = urllib.request.Request(self.base + path, data=body, method=method)
        req.add_header("Cookie", self.cookie)
        if content_type:
            req.add_header("Content-Type", content_type)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=timeout) as resp:
                status, text = resp.status, resp.read().decode()
        except urllib.error.HTTPError as err:
            status, text = err.code, err.read().decode()
        try:
            return status, json.loads(text) if text.strip() else None
        except ValueError:
            return status, {"text": text[:500]}

    def get(self, path: str) -> dict | None:
        """The `data` of a 200 answer; None on any other answer, a
        connection that failed or an answer cut short (IncompleteRead,
        BadStatusLine), which the handover window can produce."""
        try:
            status, payload = self.call("GET", path)
        except (OSError, http.client.HTTPException):
            return None
        if status == 401:
            raise PermissionError(f"GET {path}: the session was refused (HTTP 401)")
        return payload.get("data") if status == 200 and isinstance(payload, dict) else None


def system_pid(api: Api) -> int | None:
    data = api.get("/api/v1/system")
    return ((data or {}).get("proxy") or {}).get("pid")


def stream_preview(api: Api, stream_id: str) -> tuple[dict | None, dict | None]:
    """The whole preview and the stream's entry in it."""
    data = api.get("/api/v1/system/upgrade/preview")
    entry = next((s for s in (data or {}).get("streams", []) if s.get("stream_id") == stream_id), None)
    return data, entry


def multipart(binary: bytes, signature: str) -> tuple[bytes, str]:
    boundary = "perf-upgrade-" + secrets.token_hex(16)
    head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"binary\"; filename=\"lorica\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n").encode()
    tail = (f"\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"signature\"\r\n\r\n"
            f"{signature}\r\n--{boundary}--\r\n").encode()
    return head + binary + tail, f"multipart/form-data; boundary={boundary}"


def upgrade(args: argparse.Namespace, out: dict) -> None:
    api = Api(args.api, Path(args.cookie_file).read_text(encoding="utf-8").strip())
    out["old_pid"] = old = system_pid(api)
    if old is None:
        raise RuntimeError("the node answered no supervisor pid before the upgrade")

    # Every connection the load opened, in a loop that can park now: what
    # the gate holds the upgrade to. The preview's figures come from the
    # workers' metrics, so they may trail the connections a moment.
    deadline = time.monotonic() + args.preview_timeout
    while True:
        _, entry = stream_preview(api, args.stream_id)
        out["preview_before"] = entry
        if (entry and entry.get("established") == args.connections
                and entry.get("transfer_eligible") == args.connections) or time.monotonic() >= deadline:
            break
        time.sleep(POLL_S)

    body, content_type = multipart(Path(args.binary).read_bytes(), args.signature)
    out["posted_at"] = time.time()
    status, payload = api.call("POST", "/api/v1/system/upgrade", body, content_type, timeout=300)
    out["upload_answered_at"] = time.time()
    out["upload_status"] = status
    out["upload_response"] = payload
    if status != 200:
        return

    deadline = time.monotonic() + args.settle_timeout
    new = None
    while time.monotonic() < deadline:
        pid = system_pid(api)
        if new is None and pid is not None and pid != old:
            out["new_pid"] = new = pid
            out["new_answered_at"] = time.time()
        if new is not None and pid == new:
            report = api.get("/api/v1/system/upgrade/report")
            last = (report or {}).get("last")
            preview, _ = stream_preview(api, args.stream_id)
            if (last and last.get("report", {}).get("new_pid") == new
                    and preview is not None and preview.get("previous_generation") is None):
                out["settled_at"] = time.time()
                out["report"] = last
                return
        time.sleep(POLL_S)


def cmd_upgrade(args: argparse.Namespace) -> int:
    out: dict = {"stream_id": args.stream_id, "connections": args.connections}
    try:
        upgrade(args, out)
    except (OSError, http.client.HTTPException, PermissionError, RuntimeError, ValueError) as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
    if "settled_at" not in out and "error" not in out:
        out["error"] = (f"upload answered HTTP {out.get('upload_status')}" if out.get("upload_status") != 200
                        else f"the replaced generation had not finished {args.settle_timeout} s after the upload")
    write_json(args.out, out)
    print(f"  upgrade: pid {out.get('old_pid')} to {out.get('new_pid')}, upload HTTP {out.get('upload_status')}, "
          + (f"settled {out['settled_at'] - out['posted_at']:.1f} s after the post" if "settled_at" in out
             else f"ERROR {out['error']}"))
    return 0 if "settled_at" in out else 1


# ---- CLI -------------------------------------------------------------------

def write_json(path: str, value: dict) -> None:
    tmp = Path(path + ".tmp")
    tmp.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    lo = sub.add_parser("load")
    lo.add_argument("--target", required=True, help="host:port of the stream's listener")
    lo.add_argument("--connections", type=int, required=True)
    lo.add_argument("--stop-file", required=True)
    lo.add_argument("--ready-file", required=True)
    lo.add_argument("--out", required=True)
    lo.add_argument("--tail", type=int, default=65536, help="bytes the backend sends after the client's FIN")
    lo.add_argument("--read-timeout", type=float, default=30.0)
    lo.add_argument("--drain-timeout", type=float, default=60.0)
    lo.add_argument("--checker-dir", default="/opt/perf-l4", help="where transfer_check.py is mounted")

    up = sub.add_parser("upgrade")
    up.add_argument("--api", required=True, help="https://<node>:9443")
    up.add_argument("--cookie-file", required=True, help="the session cookie run-perf.sh's API client keeps")
    up.add_argument("--binary", required=True)
    up.add_argument("--signature", required=True, help="the binary's Ed25519 signature, hex")
    up.add_argument("--stream-id", required=True)
    up.add_argument("--connections", type=int, required=True)
    up.add_argument("--out", required=True)
    up.add_argument("--preview-timeout", type=float, default=10.0)
    up.add_argument("--settle-timeout", type=float, default=120.0)

    args = p.parse_args()
    return cmd_load(args) if args.cmd == "load" else cmd_upgrade(args)


if __name__ == "__main__":
    sys.exit(main())
