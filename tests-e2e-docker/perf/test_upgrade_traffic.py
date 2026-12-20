"""Tests of the upgrade measurement's traffic tool, upgrade_traffic.py (Story 12.18).

Author: Romain G.

Standard library only. The load runs over loopback against the hot-upgrade
profile's checked backend (test-runner/l4/transfer_check.py, imported from
its place in the tree); the upgrade runs against a stand-in of the
management API that swaps its supervisor pid on the upload. Run from this
directory:

    python3 -m unittest test_upgrade_traffic

or in a container, from tests-e2e-docker/ (the whole directory: the load
imports test-runner/l4/transfer_check.py):

    docker run --rm -v "$PWD:/t:ro" -w /t/perf python:3-slim python3 -m unittest -v test_upgrade_traffic
"""

from __future__ import annotations

import contextlib
import email.parser
import email.policy
import io
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECKER_DIR = HERE.parent / "test-runner" / "l4"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(CHECKER_DIR))

import transfer_check  # noqa: E402
import upgrade_traffic  # noqa: E402


def run_main(*argv: str) -> int:
    saved = sys.argv
    sys.argv = ["upgrade_traffic.py", *argv]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            return upgrade_traffic.main()
    finally:
        sys.argv = saved


class Load(unittest.TestCase):
    def test_every_byte_received_is_in_the_tick_series(self) -> None:
        # The load in a process of its own, as in the phase: it patches the
        # checker's module, which the backend here must not share.
        backend = transfer_check.TcpBackend("127.0.0.1:0", quiet=True)
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as tmp:
            stop = Path(tmp) / "stop"
            threading.Timer(1.5, stop.touch).start()
            proc = subprocess.run(
                [sys.executable, str(HERE / "upgrade_traffic.py"), "load", "--target", f"127.0.0.1:{backend.port}",
                 "--connections", "3", "--stop-file", str(stop), "--ready-file", str(Path(tmp) / "ready"),
                 "--out", str(Path(tmp) / "load.json"), "--tail", "4096", "--checker-dir", str(CHECKER_DIR)],
                capture_output=True, text=True, timeout=120, check=False)
            out = json.loads((Path(tmp) / "load.json").read_text(encoding="utf-8"))
            self.assertTrue((Path(tmp) / "ready").exists())
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("TRANSFER_CHECK mode=tcp-client result=PASS", proc.stdout)
        self.assertEqual((out["summary"]["result"], out["summary"]["verified"]), ("PASS", 3))
        # Every byte the checker verified, the backend's tail included; the
        # trailer it holds back is never part of the stream.
        self.assertEqual(sum(out["received"]), out["summary"]["bytes_b2c"])
        self.assertEqual(out["tick_s"], upgrade_traffic.TICK_S)
        self.assertGreater(out["stopped_at"], out["started_at"] + 1.0)
        self.assertGreater(sum(out["received"][: int(1.0 / out["tick_s"])]), 0)
        # Each connection's end, timed on the same clock as the ticks.
        self.assertEqual([c["conn"] for c in out["connections"]], [1, 2, 3])
        for conn in out["connections"]:
            self.assertTrue(conn["ok"], conn)
            self.assertGreaterEqual(conn["ended_at"], out["stopped_at"])


class FakeNode:
    """The endpoints `upgrade` reads. The upload answers `upload_status`;
    on a 200, `answers_new_after` s later the system answers the new pid,
    and `settles_after` s later the report and the preview say the old
    generation finished. The first `cut_short` system answers after the
    upload end before their announced length, as a supervisor going away
    mid-answer leaves them."""

    OLD, NEW = 100, 200

    def __init__(self, upload_status: int = 200, answers_new_after: float = 0.3, settles_after: float = 0.8,
                 established: int = 4, cut_short: int = 0) -> None:
        self.upload_status = upload_status
        self.cut_short = cut_short
        self.answers_new_after = answers_new_after
        self.settles_after = settles_after
        self.established = established
        self.uploaded_at: float | None = None
        self.upload: dict = {}
        node = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def answer(self, status: int, data: object, missing: int = 0) -> None:
                body = json.dumps({"data": data}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body) + missing))
                self.end_headers()
                self.wfile.write(body)
                if missing:
                    self.close_connection = True

            def do_GET(self) -> None:  # noqa: N802 - http.server's name
                if self.headers.get("Cookie") != "__Host-lorica_session=s":
                    self.answer(401, None)
                    return
                since = None if node.uploaded_at is None else time.time() - node.uploaded_at
                new = since is not None and since >= node.answers_new_after
                settled = since is not None and since >= node.settles_after
                if self.path == "/api/v1/system":
                    cut = node.uploaded_at is not None and node.cut_short > 0
                    if cut:
                        node.cut_short -= 1
                    self.answer(200, {"proxy": {"pid": node.NEW if new else node.OLD}}, missing=100 if cut else 0)
                elif self.path == "/api/v1/system/upgrade/preview":
                    self.answer(200, {"previous_generation": None if settled or not new else {"pid": node.OLD},
                                      "streams": [{"stream_id": "s-1", "established": node.established,
                                                   "transfer": "transfer", "transfer_eligible": node.established,
                                                   "draining": 0}]})
                elif self.path == "/api/v1/system/upgrade/report":
                    report = {"received_at": "2026-12-19T00:00:00Z",
                              "report": {"old_pid": node.OLD, "new_pid": node.NEW,
                                         "streams": {"s-1": {"transferred": 4}}}}
                    self.answer(200, {"last": report if settled else None})
                else:
                    self.answer(404, None)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers["Content-Length"])
                raw = (f"Content-Type: {self.headers['Content-Type']}\r\n\r\n").encode() + self.rfile.read(length)
                message = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(raw)
                node.upload = {part.get_param("name", header="content-disposition"): part.get_payload(decode=True)
                               for part in message.iter_parts()}
                if node.upload_status == 200:
                    node.uploaded_at = time.time()
                self.answer(node.upload_status, {"handoff": "started"} if node.upload_status == 200 else None)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Upgrade(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "cookie").write_text("__Host-lorica_session=s\n", encoding="utf-8")
        self.binary = bytes(range(256)) * 64
        (self.dir / "lorica-bin").write_bytes(self.binary)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def upgrade(self, node: FakeNode, *extra: str) -> tuple[int, dict]:
        try:
            status = run_main("upgrade", "--api", node.base, "--cookie-file", str(self.dir / "cookie"),
                              "--binary", str(self.dir / "lorica-bin"), "--signature", "ab" * 64,
                              "--stream-id", "s-1", "--connections", "4", "--out", str(self.dir / "up.json"),
                              "--preview-timeout", "1", *extra)
        finally:
            node.close()
        return status, json.loads((self.dir / "up.json").read_text(encoding="utf-8"))

    def test_the_upload_carries_the_binary_and_its_signature(self) -> None:
        node = FakeNode()
        status, out = self.upgrade(node)
        self.assertEqual(status, 0, out)
        self.assertEqual(node.upload["binary"], self.binary)
        self.assertEqual(node.upload["signature"].decode(), "ab" * 64)

    def test_the_window_ends_once_the_old_generation_finished(self) -> None:
        node = FakeNode(answers_new_after=0.3, settles_after=1.0)
        status, out = self.upgrade(node)
        self.assertEqual(status, 0, out)
        self.assertEqual((out["old_pid"], out["new_pid"], out["upload_status"]), (FakeNode.OLD, FakeNode.NEW, 200))
        self.assertLessEqual(out["posted_at"], out["upload_answered_at"])
        self.assertGreaterEqual(out["settled_at"] - out["upload_answered_at"], 1.0 - 0.1)
        self.assertLess(out["settled_at"] - out["upload_answered_at"], 1.0 + 4 * upgrade_traffic.POLL_S)
        self.assertEqual(out["report"]["report"]["new_pid"], FakeNode.NEW)
        self.assertEqual(out["preview_before"]["transfer_eligible"], 4)

    def test_an_answer_cut_short_in_the_handover_is_polled_again(self) -> None:
        node = FakeNode(cut_short=2)
        status, out = self.upgrade(node)
        self.assertEqual(status, 0, out)
        self.assertEqual(node.cut_short, 0)
        self.assertEqual(out["new_pid"], FakeNode.NEW)

    def test_a_refused_upload_is_written_down_not_waited_out(self) -> None:
        status, out = self.upgrade(FakeNode(upload_status=400))
        self.assertEqual(status, 1)
        self.assertEqual(out["upload_status"], 400)
        self.assertNotIn("settled_at", out)
        self.assertIn("HTTP 400", out["error"])

    def test_a_generation_that_never_finishes_times_out(self) -> None:
        status, out = self.upgrade(FakeNode(settles_after=3600), "--settle-timeout", "1")
        self.assertEqual(status, 1)
        self.assertEqual(out["new_pid"], FakeNode.NEW)
        self.assertIn("had not finished", out["error"])

    def test_a_lapsed_session_is_an_error(self) -> None:
        (self.dir / "cookie").write_text("__Host-lorica_session=expired", encoding="utf-8")
        status, out = self.upgrade(FakeNode())
        self.assertEqual(status, 1)
        self.assertIn("401", out["error"])

    def test_the_preview_is_waited_for_until_it_counts_every_connection(self) -> None:
        # It never does here: the upload goes ahead once the wait is over,
        # with the preview it last read, which analyse.py holds against it.
        status, out = self.upgrade(FakeNode(established=3))
        self.assertEqual(status, 0)
        self.assertEqual(out["preview_before"]["established"], 3)


if __name__ == "__main__":
    unittest.main()
