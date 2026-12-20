"""Tests of the performance phase's statistics, analyse.py (Story 12.12 D-k,
Story 12.18's upgrade measurement).

Standard library only, like analyse.py. Run from this directory:

    python3 -m unittest test_analyse

or in a container, from tests-e2e-docker/ (the whole directory: the tests
also read docker-compose.perf.yml):

    docker run --rm -v "$PWD:/t:ro" -w /t/perf python:3 python3 -m unittest -v test_analyse
"""

from __future__ import annotations

import contextlib
import gzip
import io
import json
import random
import re
import sqlite3
import statistics
import sys
import tempfile
import unittest
from array import array
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import analyse  # noqa: E402

CONNECT = next(c for c in analyse.CHECKS if c["id"] == "connect-p99")
HTTPS_P99 = next(c for c in analyse.CHECKS if c["id"] == "nfr1-https-p99-l0")
TCP_UP = next(c for c in analyse.CHECKS if c["id"] == "tcp-up-throughput")
UPGRADE_GATE = next(c for c in analyse.CHECKS if c.get("kind") == "transfer")
UPGRADE_FIGURES = [c for c in analyse.CHECKS if c.get("kind") == "figure"]


def nearest_rank(values: list[float], percent: int) -> float:
    ordered = sorted(values)
    rank = -(-len(ordered) * percent // 100)
    return ordered[max(1, rank) - 1]


def latencies(rng: random.Random, n: int, scale: float, tail: float) -> list[float]:
    """n latencies around `scale` with a 2 % tail near `scale * tail`."""
    return [scale * (tail if rng.random() < 0.02 else 1.0) * rng.uniform(0.9, 1.1) for _ in range(n)]


def run_main(*argv: str, out: io.StringIO | None = None) -> int:
    saved = sys.argv
    sys.argv = ["analyse.py", *argv]
    try:
        with contextlib.redirect_stdout(out or io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            analyse.main()
    except SystemExit as exit_:
        return int(exit_.code or 0)
    finally:
        sys.argv = saved
    return 0


class PooledPercentile(unittest.TestCase):
    def test_matches_the_nearest_rank_of_the_weighted_concatenation(self) -> None:
        rng = random.Random(1)
        for _ in range(50):
            runs = [sorted(rng.uniform(0, 100) for _ in range(rng.randint(1, 40))) for _ in range(rng.randint(1, 6))]
            weights = [rng.randint(0, 3) for _ in runs]
            if not any(weights):
                weights[0] = 1
            for percent in (50, 99):
                flat = [v for run, w in zip(runs, weights) for _ in range(w) for v in run]
                got = analyse.pooled_percentile([array("d", r) for r in runs], weights, percent,
                                                analyse.merged([array("d", r) for r in runs]))
                self.assertEqual(got, nearest_rank(flat, percent))

    def test_pooled_p99_is_not_the_median_of_the_per_run_p99s(self) -> None:
        # One run of ten carries the tail: its own p99 is high, every
        # other run's is low, so the median of the per-run p99s hides it;
        # the pooled p99 of 1,000 values sits on the 990th.
        quiet = [array("d", [1.0] * 100) for _ in range(9)]
        tail = array("d", [1.0] * 80 + [9.0] * 20)
        pooled = analyse.pooled_percentile(quiet + [tail], [1] * 10, 99, analyse.merged(quiet + [tail]))
        self.assertEqual(pooled, 9.0)


class Resampling(unittest.TestCase):
    def test_a_resample_draws_n_runs(self) -> None:
        rng = random.Random(2)
        for n in (1, 5, 10):
            self.assertEqual(sum(analyse.resample_weights(rng, n)), n)

    def test_the_interval_is_reproducible_from_its_seed(self) -> None:
        rng = random.Random(3)
        num = [array("d", sorted(latencies(rng, 500, 1.0, 3.0))) for _ in range(10)]
        den = [array("d", sorted(latencies(rng, 500, 1.0, 3.0))) for _ in range(10)]
        first = analyse.bootstrap_interval(num, den, random.Random("s"), resamples=200)
        again = analyse.bootstrap_interval(num, den, random.Random("s"), resamples=200)
        self.assertEqual(first, again)
        low, high = first
        self.assertLessEqual(low, high)

    def test_the_interval_brackets_a_known_ratio(self) -> None:
        rng = random.Random(4)
        num = [array("d", sorted(latencies(rng, 1000, 2.0, 3.0))) for _ in range(10)]
        den = [array("d", sorted(latencies(rng, 1000, 1.0, 3.0))) for _ in range(10)]
        low, high = analyse.bootstrap_interval(num, den, random.Random("k"), resamples=300)
        self.assertTrue(1.7 < low <= high < 2.3, (low, high))

    def test_whole_runs_carry_the_run_to_run_variation(self) -> None:
        # Two runs of ten with a tail twice as heavy widen the interval;
        # resampling single latencies would average them away.
        rng = random.Random(5)
        steady = [array("d", sorted(latencies(rng, 1000, 1.0, 3.0))) for _ in range(10)]
        uneven = [array("d", sorted(latencies(rng, 1000, 1.0, 3.0 if i > 1 else 6.0))) for i in range(10)]
        reference = [array("d", sorted(latencies(rng, 1000, 1.0, 3.0))) for _ in range(10)]
        narrow = analyse.bootstrap_interval(steady, reference, random.Random("w"), resamples=300)
        wide = analyse.bootstrap_interval(uneven, reference, random.Random("w"), resamples=300)
        self.assertGreater(wide[1] - wide[0], 2 * (narrow[1] - narrow[0]))


class IntervalVerdict(unittest.TestCase):
    def test_at_most_threshold(self) -> None:
        check = {"op": "<=", "threshold": 1.05}
        self.assertEqual(analyse.interval_verdict(check, 0.90, 1.05), "PASS")
        self.assertEqual(analyse.interval_verdict(check, 0.90, 1.06), "INCONCLUSIVE")
        self.assertEqual(analyse.interval_verdict(check, 1.05, 1.20), "INCONCLUSIVE")
        self.assertEqual(analyse.interval_verdict(check, 1.06, 1.20), "FAIL")

    def test_at_least_threshold(self) -> None:
        check = {"op": ">=", "threshold": 0.95}
        self.assertEqual(analyse.interval_verdict(check, 0.95, 1.10), "PASS")
        self.assertEqual(analyse.interval_verdict(check, 0.94, 1.10), "INCONCLUSIVE")
        self.assertEqual(analyse.interval_verdict(check, 0.80, 0.94), "FAIL")


class Phase(unittest.TestCase):
    """Runs recorded through `analyse.py record`, judged by `report`."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.runs = str(self.dir / "perf-t.runs.jsonl")
        analyse.load_samples.cache_clear()

    def tearDown(self) -> None:
        analyse.load_samples.cache_clear()
        self.tmp.cleanup()

    def record_connect(self, attempt: int, rep: int, arm: str, values: list[float]) -> None:
        ordered = sorted(values)
        (self.dir / "run.json").write_text(json.dumps(
            {"p99_us": nearest_rank(ordered, 99), "p50_us": nearest_rank(ordered, 50)}), encoding="utf-8")
        (self.dir / "run.samples").write_text("".join(f"{v:.3f}\n" for v in values), encoding="ascii")
        self.assertEqual(run_main("record", "--runs", self.runs, "--measurement", "connect",
                                  "--attempt", str(attempt), "--rep", str(rep), "--arm", arm, "--kind", "connect",
                                  "--file", str(self.dir / "run.json"), "--samples", str(self.dir / "run.samples")), 0)

    def connect_attempt(self, attempt: int, reps: int, lorica: float, rng: random.Random,
                        uneven_p99: bool = False) -> None:
        for rep in range(reps + 1):
            for arm, scale in (("lorica", lorica), ("nginx", 1.0)):
                # With uneven_p99, every other run is 20 % slower than
                # the one before: the per-run p99s spread past 5 %.
                jitter = (1.1 if rep % 2 else 0.9) if uneven_p99 else 1.0
                self.record_connect(attempt, rep, arm, latencies(rng, 2000, 400.0 * scale * jitter, 3.0))

    def report(self, seed: int = 7) -> tuple[int, dict, str]:
        status = run_main("report", "--runs", self.runs, "--json", str(self.dir / "perf.json"),
                          "--markdown", str(self.dir / "summary.md"), "--seed", str(seed))
        return (status, json.loads((self.dir / "perf.json").read_text(encoding="utf-8")),
                (self.dir / "summary.md").read_text(encoding="utf-8"))

    def connect_result(self, report: dict) -> dict:
        return next(c for c in report["checks"] if c["id"] == "connect-p99")

    def test_a_record_keeps_the_runs_every_latency(self) -> None:
        self.record_connect(1, 1, "lorica", [3.0, 1.0, 2.0])
        record = analyse.load(self.runs)[0]
        self.assertTrue(record["ok"])
        self.assertEqual(record["samples"], "perf-t.samples/connect.a1.r1.lorica.txt.gz")
        self.assertEqual(record["raw"]["samples_n"], 3)
        with gzip.open(self.dir / record["samples"], "rt", encoding="ascii") as f:
            self.assertEqual(sorted(float(v) for v in f.read().split()), [1.0, 2.0, 3.0])

    def test_oha_samples_are_read_from_its_database_in_ms(self) -> None:
        db = self.dir / "run.db"
        conn = sqlite3.connect(db)
        # oha 1.16's table, as `--db-url` creates it (durations in s).
        conn.execute("CREATE TABLE oha (url TEXT NOT NULL, start REAL NOT NULL, start_latency_correction REAL, "
                     "end REAL NOT NULL, duration REAL NOT NULL, status INTEGER NOT NULL, "
                     "len_bytes INTEGER NOT NULL, run INTEGER NOT NULL)")
        conn.executemany("INSERT INTO oha VALUES ('u', 0, 0, 0, ?, 200, 1, 0)", [(0.002,), (0.004,)])
        conn.commit()
        conn.close()
        (self.dir / "oha.json").write_text(json.dumps({
            "summary": {"successRate": 1.0, "total": 20.0, "requestsPerSec": 8000.0},
            "statusCodeDistribution": {"200": 2},
            "latencyPercentiles": {"p50": 0.002, "p99": 0.004}}), encoding="utf-8")
        run_main("record", "--runs", self.runs, "--measurement", "nfr1-http-p99", "--attempt", "1", "--rep", "1",
                 "--arm", "B", "--kind", "oha", "--file", str(self.dir / "oha.json"), "--db", str(db))
        record = analyse.load(self.runs)[0]
        self.assertTrue(record["ok"], record["error"])
        self.assertEqual(list(analyse.load_samples(self.dir, record["samples"])), [2.0, 4.0])

    def test_a_run_with_no_sample_is_not_ok(self) -> None:
        (self.dir / "run.json").write_text(json.dumps({"p99_us": 1.0, "p50_us": 1.0}), encoding="utf-8")
        (self.dir / "run.samples").write_text("", encoding="ascii")
        run_main("record", "--runs", self.runs, "--measurement", "connect", "--attempt", "1", "--rep", "1",
                 "--arm", "lorica", "--kind", "connect", "--file", str(self.dir / "run.json"),
                 "--samples", str(self.dir / "run.samples"))
        record = analyse.load(self.runs)[0]
        self.assertFalse(record["ok"])
        self.assertEqual(record["error"], "the run kept no latency sample")

    def test_a_missing_sample_file_is_an_error_not_a_crash(self) -> None:
        (self.dir / "run.json").write_text(json.dumps({"p99_us": 1.0, "p50_us": 1.0}), encoding="utf-8")
        run_main("record", "--runs", self.runs, "--measurement", "connect", "--attempt", "1", "--rep", "1",
                 "--arm", "lorica", "--kind", "connect", "--file", str(self.dir / "run.json"),
                 "--samples", str(self.dir / "absent"))
        record = analyse.load(self.runs)[0]
        self.assertFalse(record["ok"])
        self.assertIn("FileNotFoundError", record["error"])

    def test_uneven_per_run_p99s_still_reach_a_verdict(self) -> None:
        # The spread rule calls this INCONCLUSIVE on every attempt (the
        # per-run p99s alternate 20 % apart); pooled, with a bootstrap
        # interval on whole runs, equal arms pass the 1.5 threshold.
        self.connect_attempt(1, analyse.P99_RUNS, 1.0, random.Random(10), uneven_p99=True)
        per_run = [r["metrics"]["p99_us"] for r in analyse.load(self.runs)
                   if r["arm"] == "lorica" and not r["warmup"]]
        self.assertGreater(analyse.spread(per_run), analyse.MAX_SPREAD)
        status, report, summary = self.report()
        result = self.connect_result(report)
        self.assertEqual(result["verdict"], "PASS", result["interval"])
        self.assertEqual(result["decided_on"], 1)
        self.assertLessEqual(result["interval"][1], CONNECT["threshold"])
        self.assertIn("seed 7", summary)
        self.assertEqual(report["bootstrap"]["seed"], 7)

    def test_an_arm_p99_pools_every_latency_of_its_runs(self) -> None:
        # One run carries the whole tail: the median of the per-run p99s
        # would not see it, the pooled p99 does. The tail is twice the
        # pool's top 1 % (P99_RUNS values of P99_RUNS * 100), so the
        # pooled p99 lands in it whatever the run count.
        tail = 2 * analyse.P99_RUNS
        values = {"lorica": [], "nginx": []}
        for rep in range(1, analyse.P99_RUNS + 1):
            for arm in values:
                run = [100.0] * (100 - tail) + [900.0] * tail if arm == "lorica" and rep == 1 else [100.0] * 100
                values[arm] += run
                self.record_connect(1, rep, arm, run)
        attempt = analyse.bootstrap_attempt(CONNECT, analyse.load(self.runs), 1, self.dir)
        for arm, pooled in values.items():
            self.assertEqual(attempt[arm]["pooled_p99"], nearest_rank(pooled, 99))
        self.assertEqual(attempt["ratio"], 9.0)

    def test_a_slower_arm_fails(self) -> None:
        self.connect_attempt(1, analyse.P99_RUNS, 2.0, random.Random(11))
        _, report, _ = self.report()
        result = self.connect_result(report)
        self.assertEqual(result["verdict"], "FAIL", result["interval"])
        self.assertGreater(result["interval"][0], CONNECT["threshold"])

    def test_an_interval_across_the_threshold_is_inconclusive(self) -> None:
        self.connect_attempt(1, analyse.P99_RUNS, CONNECT["threshold"], random.Random(12), uneven_p99=True)
        _, report, _ = self.report()
        result = self.connect_result(report)
        self.assertEqual(result["verdict"], "INCONCLUSIVE", result["interval"])
        low, high = result["interval"]
        self.assertTrue(low <= CONNECT["threshold"] < high, result["interval"])

    def test_the_seed_makes_the_report_reproducible(self) -> None:
        self.connect_attempt(1, analyse.P99_RUNS, 1.2, random.Random(13), uneven_p99=True)
        first = self.connect_result(self.report(seed=5)[1])["interval"]
        analyse.load_samples.cache_clear()
        self.assertEqual(self.connect_result(self.report(seed=5)[1])["interval"], first)
        self.assertNotEqual(self.connect_result(self.report(seed=6)[1])["interval"], first)

    def test_an_attempt_short_of_p99_runs_is_incomplete(self) -> None:
        self.connect_attempt(1, analyse.P99_RUNS - 1, 1.0, random.Random(14))
        self.assertEqual(run_main("settled", "--runs", self.runs, "--measurement", "connect"), 1)
        _, report, _ = self.report()
        result = self.connect_result(report)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIsNone(result["decided_on"])

    def test_failed_and_warm_up_runs_do_not_count(self) -> None:
        self.connect_attempt(1, analyse.P99_RUNS - 1, 1.0, random.Random(15))
        (self.dir / "run.json").write_text("{}", encoding="utf-8")
        for arm in ("lorica", "nginx"):
            run_main("record", "--runs", self.runs, "--measurement", "connect", "--attempt", "1",
                     "--rep", str(analyse.P99_RUNS), "--arm", arm, "--kind", "connect",
                     "--file", str(self.dir / "run.json"))
        attempt = analyse.bootstrap_attempt(CONNECT, analyse.load(self.runs), 1)
        self.assertEqual((attempt["lorica"]["n"], attempt["nginx"]["n"]), (analyse.P99_RUNS - 1,) * 2)
        self.assertFalse(attempt["conclusive"])
        self.assertEqual(len(attempt["errors"]), 2)

    def test_the_first_complete_attempt_decides(self) -> None:
        rng = random.Random(16)
        self.connect_attempt(1, analyse.P99_RUNS - 1, 2.0, rng)
        self.connect_attempt(2, analyse.P99_RUNS, 1.0, rng)
        self.connect_attempt(3, analyse.P99_RUNS, 2.0, rng)
        self.assertEqual(run_main("settled", "--runs", self.runs, "--measurement", "connect"), 0)
        _, report, _ = self.report()
        result = self.connect_result(report)
        self.assertEqual((result["decided_on"], result["verdict"]), (2, "PASS"))

    def test_a_reported_p99_check_is_never_gated(self) -> None:
        runs = [{"type": "run", "measurement": HTTPS_P99["measurement"], "attempt": 1, "rep": 1, "arm": arm,
                 "warmup": False, "ok": True, "error": None, "metrics": {}, "raw": {}, "samples": None}
                for arm in ("L0", "B")]
        self.assertEqual(analyse.evaluate(HTTPS_P99, runs)["verdict"], "REPORTED")

    def test_throughput_keeps_the_spread_rule(self) -> None:
        runs = [{"type": "run", "measurement": "tcp-up", "attempt": 1, "rep": rep, "arm": arm, "warmup": False,
                 "ok": True, "error": None, "metrics": {"gbps": value}, "raw": {}}
                for rep in range(1, analyse.MIN_REPS + 1)
                for arm, value in (("lorica", 9.5 + rep * 0.01), ("nginx", 10.0 + rep * 0.01))]
        result = analyse.evaluate(TCP_UP, runs)
        self.assertEqual((result["decided_on"], result["verdict"], result["interval"]), (1, "PASS", None))
        runs[0]["metrics"]["gbps"] = 5.0
        runs[2]["metrics"]["gbps"] = 5.0
        self.assertEqual(analyse.evaluate(TCP_UP, runs)["verdict"], "INCONCLUSIVE")


TICK = 0.1
ORIGIN = 1_000.0
STREAM = "s-1"


def load_run(ticks: list[int], stopped_after: float | None = None, result: str = "PASS",
             connections: int = 4, verified: int | None = None) -> dict:
    """upgrade_traffic.py load's output: `ticks` bytes per tick from ORIGIN."""
    verified = connections if verified is None else verified
    return {"started_at": ORIGIN, "tick_s": TICK, "received": ticks,
            "stopped_at": ORIGIN + (len(ticks) * TICK if stopped_after is None else stopped_after),
            "summary": {"result": result, "connections": connections, "verified": verified,
                        "failures": [] if result == "PASS" else ["conn=1 kind=reset reason='read: reset'"],
                        "bytes_c2b": 1, "bytes_b2c": sum(ticks)}}


def upgrade_run(connections: int = 4, posted: float = 14.0, settled: float | None = 16.0,
                transferred: int | None = None, closed: int = 0, finished: int = 0, applied: bool = True,
                eligible: int | None = None, error: str | None = None) -> dict:
    """upgrade_traffic.py upgrade's output, times in seconds after ORIGIN."""
    out = {"stream_id": STREAM, "connections": connections, "old_pid": 10, "new_pid": 20,
           "posted_at": ORIGIN + posted, "upload_answered_at": ORIGIN + posted + 0.5, "upload_status": 200,
           "preview_before": {"stream_id": STREAM, "established": connections, "on_upgrade": "transfer",
                              "transfer": "transfer", "draining": 0,
                              "transfer_eligible": connections if eligible is None else eligible}}
    if settled is not None:
        out["settled_at"] = ORIGIN + settled
        out["report"] = {"received_at": "2026-12-19T00:00:00Z", "report": {
            "old_pid": 10, "new_pid": 20,
            "transfer": {"applied": applied, "skipped": None, "worker_pairs": 2, "pairs_committed": 2},
            "streams": {STREAM: {"transferred": connections if transferred is None else transferred,
                                 "closed": closed, "finished": finished, "slot_overflow": 0}}}}
    if error:
        out["error"] = error
    return out


def steady_ticks(seconds: float = 20.0, per_tick: int = 1000) -> list[int]:
    return [per_tick] * round(seconds / TICK)


class UpgradeFigures(unittest.TestCase):
    """The throughput through an upgrade, from the bytes received per tick."""

    def test_a_half_second_gap_reads_as_half_the_lowest_second(self) -> None:
        ticks = steady_ticks()
        for i in range(145, 150):
            ticks[i] = 0
        figures = analyse.upgrade_figures(load_run(ticks), upgrade_run(posted=14.0, settled=16.0))
        self.assertAlmostEqual(figures["steady_bytes_per_s"], 1000 / TICK)
        self.assertAlmostEqual(figures["lowest_second_ratio"], 0.5)
        # 2 s of window, 0.5 s of it empty.
        self.assertAlmostEqual(figures["upgrade_mean_ratio"], 0.75)
        self.assertAlmostEqual(figures["steady_lowest_second_ratio"], 1.0)
        self.assertAlmostEqual(figures["after_ratio"], 1.0)

    def test_a_gap_at_the_edge_of_the_window_is_still_seen(self) -> None:
        # The windows that overlap the upgrade window, not only those
        # inside it: a gap that straddles its end counts whole.
        ticks = steady_ticks()
        for i in range(158, 163):
            ticks[i] = 0
        figures = analyse.upgrade_figures(load_run(ticks), upgrade_run(posted=14.0, settled=16.0))
        self.assertAlmostEqual(figures["lowest_second_ratio"], 0.5)

    def test_a_window_under_a_second_is_read_as_one(self) -> None:
        figures = analyse.upgrade_figures(load_run(steady_ticks()), upgrade_run(posted=14.0, settled=14.2))
        self.assertAlmostEqual(figures["upgrade_window_s"], 1.0)
        self.assertAlmostEqual(figures["upgrade_mean_ratio"], 1.0)

    def test_a_load_that_stopped_receiving_reads_zeros(self) -> None:
        # The series ends at 14.5 s: every connection broke there.
        figures = analyse.upgrade_figures(load_run(steady_ticks(14.5), stopped_after=20.0),
                                          upgrade_run(posted=14.0, settled=16.0))
        self.assertEqual(figures["lowest_second_ratio"], 0.0)
        self.assertAlmostEqual(figures["upgrade_mean_ratio"], 0.25)
        self.assertEqual(figures["after_ratio"], 0.0)

    def test_the_backend_tail_after_the_stop_is_not_throughput(self) -> None:
        # A burst past the stop (the tail the backend sends after the
        # client's FIN) is not part of any window.
        ticks = steady_ticks(17.0) + [50_000] * 10
        figures = analyse.upgrade_figures(load_run(ticks, stopped_after=17.0), upgrade_run(posted=14.0, settled=16.0))
        self.assertAlmostEqual(figures["upgrade_mean_ratio"], 1.0)
        self.assertNotIn("after_ratio", figures)

    def test_too_short_a_steady_state_gives_no_figure(self) -> None:
        posted = analyse.STEADY_SKIP_S + analyse.MIN_STEADY_S - 1
        self.assertEqual(analyse.upgrade_figures(load_run(steady_ticks()), upgrade_run(posted=posted)), {})

    def test_an_upgrade_that_did_not_finish_gives_no_figure(self) -> None:
        self.assertEqual(analyse.upgrade_figures(load_run(steady_ticks()), upgrade_run(settled=None)), {})


class UpgradeTransfer(unittest.TestCase):
    """The gate: every connection open at the upgrade crosses it intact."""

    def problems(self, load: dict | None = None, upgrade: dict | None = None) -> list[str]:
        load = load or load_run(steady_ticks())
        return analyse.transfer_problems(load["summary"], upgrade or upgrade_run(), 4, STREAM)

    def test_every_connection_transferred_and_intact_passes(self) -> None:
        self.assertEqual(self.problems(), [])

    def test_each_way_of_losing_a_connection_is_named(self) -> None:
        cases = {
            "drained": upgrade_run(transferred=3, closed=1),
            "ended while draining": upgrade_run(transferred=3, finished=1),
            "not eligible at the upload": upgrade_run(eligible=3),
            "transfer not applied": upgrade_run(applied=False),
            "no drain report": upgrade_run(settled=None),
            "upgrade error": upgrade_run(settled=None, error="upload answered HTTP 400"),
        }
        for name, upgrade in cases.items():
            with self.subTest(name):
                self.assertTrue(self.problems(upgrade=upgrade))
        with self.subTest("broken connection"):
            self.assertTrue(self.problems(load=load_run(steady_ticks(), result="FAIL", verified=3)))

    def test_a_report_for_another_generation_is_not_this_upgrades(self) -> None:
        upgrade = upgrade_run()
        upgrade["report"]["report"]["new_pid"] = 99
        self.assertTrue(self.problems(upgrade=upgrade))


class UpgradePhase(unittest.TestCase):
    """Upgrade runs recorded through `analyse.py record`, judged by `report`."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.runs = str(self.dir / "perf-u.runs.jsonl")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def record(self, attempt: int, rep: int, load: dict, upgrade: dict | None) -> None:
        (self.dir / "load.json").write_text(json.dumps(load), encoding="utf-8")
        (self.dir / "upgrade.json").unlink(missing_ok=True)
        if upgrade is not None:
            (self.dir / "upgrade.json").write_text(json.dumps(upgrade), encoding="utf-8")
        run_main("record", "--runs", self.runs, "--measurement", UPGRADE_GATE["measurement"],
                 "--attempt", str(attempt), "--rep", str(rep), "--arm", "lorica", "--kind", "upgrade",
                 "--file", str(self.dir / "load.json"), "--upgrade-file", str(self.dir / "upgrade.json"),
                 "--connections", "4", "--stream-id", STREAM)

    def attempt(self, attempt: int, reps: int = analyse.MIN_REPS, broken_rep: int | None = None) -> None:
        for rep in range(reps + 1):
            ticks = steady_ticks()
            # Rep r loses r ticks in the window: lowest second 1 - r/10.
            for i in range(145, 145 + rep):
                ticks[i] = 0
            upgrade = upgrade_run(transferred=3, closed=1) if rep == broken_rep else upgrade_run()
            self.record(attempt, rep, load_run(ticks), upgrade)

    def report(self) -> tuple[int, dict, str]:
        status = run_main("report", "--runs", self.runs, "--json", str(self.dir / "perf.json"),
                          "--markdown", str(self.dir / "summary.md"))
        return (status, json.loads((self.dir / "perf.json").read_text(encoding="utf-8")),
                (self.dir / "summary.md").read_text(encoding="utf-8"))

    def checks(self, report: dict) -> dict[str, dict]:
        return {c["id"]: c for c in report["checks"]}

    def test_clean_upgrades_pass_and_report_their_figures(self) -> None:
        self.attempt(1)
        self.assertEqual(run_main("settled", "--runs", self.runs, "--measurement", UPGRADE_GATE["measurement"]), 0)
        _, report, summary = self.report()
        checks = self.checks(report)
        self.assertEqual((checks[UPGRADE_GATE["id"]]["verdict"], checks[UPGRADE_GATE["id"]]["decided_on"]), ("PASS", 1))
        lowest = next(c for c in UPGRADE_FIGURES if c["metric"] == "lowest_second_ratio")
        # Reps 1 to MIN_REPS lose 1 to MIN_REPS ticks: the median loses the middle one.
        middle = statistics.median(range(1, analyse.MIN_REPS + 1))
        self.assertAlmostEqual(checks[lowest["id"]]["ratio"], 1 - middle * TICK)
        for figure in UPGRADE_FIGURES:
            with self.subTest(figure["id"]):
                self.assertEqual(checks[figure["id"]]["verdict"], "REPORTED")
                self.assertFalse(figure["gated"])
        self.assertIn(UPGRADE_GATE["label"], summary)

    def test_a_connection_lost_in_the_warm_up_fails(self) -> None:
        self.attempt(1, broken_rep=0)
        _, report, summary = self.report()
        self.assertEqual(self.checks(report)[UPGRADE_GATE["id"]]["verdict"], "FAIL")
        self.assertIn("drain report: transferred 3, closed 1", summary)

    def test_a_loss_in_an_incomplete_attempt_is_not_undone_by_a_clean_one(self) -> None:
        self.attempt(1, reps=analyse.MIN_REPS - 1, broken_rep=2)
        self.assertEqual(run_main("settled", "--runs", self.runs, "--measurement", UPGRADE_GATE["measurement"]), 0)
        self.attempt(2)
        _, report, _ = self.report()
        gate = self.checks(report)[UPGRADE_GATE["id"]]
        self.assertEqual((gate["verdict"], gate["decided_on"]), ("FAIL", 1))

    def test_too_few_measured_upgrades_are_inconclusive(self) -> None:
        self.attempt(1, reps=analyse.MIN_REPS - 1)
        self.assertEqual(run_main("settled", "--runs", self.runs, "--measurement", UPGRADE_GATE["measurement"]), 1)
        _, report, _ = self.report()
        self.assertEqual(self.checks(report)[UPGRADE_GATE["id"]]["verdict"], "INCONCLUSIVE")

    def test_an_upgrade_whose_output_did_not_parse_fails_closed(self) -> None:
        self.attempt(1, reps=analyse.MIN_REPS - 1)
        self.record(1, analyse.MIN_REPS, load_run(steady_ticks()), None)
        runs = analyse.load(self.runs)
        self.assertFalse(runs[-1]["ok"])
        # Decided: a later clean attempt does not undo it.
        self.assertEqual(run_main("settled", "--runs", self.runs, "--measurement", UPGRADE_GATE["measurement"]), 0)
        self.attempt(2)
        _, report, summary = self.report()
        gate = self.checks(report)[UPGRADE_GATE["id"]]
        self.assertEqual((gate["verdict"], gate["decided_on"]), ("FAIL", 1))
        self.assertIn("NO (unparsed)", summary)

    def test_a_null_streams_map_in_the_report_is_a_loss_not_a_crash(self) -> None:
        upgrade = upgrade_run()
        upgrade["report"]["report"]["streams"] = None
        self.record(1, 0, load_run(steady_ticks()), upgrade)
        run = analyse.load(self.runs)[-1]
        self.assertTrue(run["ok"])
        self.assertEqual(run["metrics"]["transferred_all"], 0)

    def test_the_figures_leave_out_lost_upgrades_and_follow_the_gates_attempt(self) -> None:
        lowest = next(c for c in UPGRADE_FIGURES if c["metric"] == "lowest_second_ratio")
        # Attempt 1 complete but for one rep that lost a connection: the
        # gate fails on it, and the figure is that attempt's clean reps.
        self.attempt(1, broken_rep=analyse.MIN_REPS)
        self.attempt(2)
        _, report, _ = self.report()
        checks = self.checks(report)
        self.assertEqual((checks[UPGRADE_GATE["id"]]["verdict"], checks[UPGRADE_GATE["id"]]["decided_on"]), ("FAIL", 1))
        figure = checks[lowest["id"]]
        self.assertEqual(figure["decided_on"], 1)
        shown = figure["attempts"][0]
        self.assertEqual(shown["n"], analyse.MIN_REPS - 1)
        self.assertAlmostEqual(figure["ratio"], 1 - statistics.median(range(1, analyse.MIN_REPS)) * TICK)

    def test_counts_are_the_gated_checks_that_passed_and_the_rest(self) -> None:
        self.attempt(1)
        self.report()
        out = io.StringIO()
        self.assertEqual(run_main("counts", "--json", str(self.dir / "perf.json"), out=out), 0)
        gated = [c for c in analyse.CHECKS if c["gated"]]
        # Only the upgrade gate ran: every other gated check is NOT-RUN.
        self.assertEqual(out.getvalue().split(), ["1", str(len(gated) - 1)])


class Driver(unittest.TestCase):
    """run-perf.sh's limits are analyse.py's constants, not copies that drift."""

    SCRIPT = (Path(__file__).resolve().parent / "run-perf.sh").read_text(encoding="utf-8")

    def shell_value(self, pattern: str) -> int:
        found = re.search(pattern, self.SCRIPT, re.MULTILINE)
        self.assertIsNotNone(found, pattern)
        assert found is not None
        return int(found.group(1))

    def test_p99_series_have_p99_runs_by_default_and_at_least(self) -> None:
        self.assertEqual(self.shell_value(r'^PERF_P99_REPS="\$\{PERF_P99_REPS:-(\d+)\}"'), analyse.P99_RUNS)
        self.assertEqual(self.shell_value(r'"\$PERF_P99_REPS" -lt (\d+)'), analyse.P99_RUNS)

    def test_spread_rule_series_have_min_reps_at_least(self) -> None:
        self.assertEqual(self.shell_value(r'"\$PERF_REPS" -lt (\d+)'), analyse.MIN_REPS)

    def test_the_default_seed_is_analyses(self) -> None:
        self.assertEqual(self.shell_value(r'^PERF_BOOTSTRAP_SEED="\$\{PERF_BOOTSTRAP_SEED:-(\d+)\}"'),
                         analyse.DEFAULT_SEED)

    def test_every_p99_measurement_runs_p99_series(self) -> None:
        p99 = {c["measurement"] for c in analyse.CHECKS if c.get("method") == "bootstrap"}
        calls = dict(re.findall(r'^\s*(?:wanted \S+ && )?measure (\S+) \S+ \S+ "\$(\w+)"', self.SCRIPT, re.MULTILINE))
        self.assertTrue(p99 <= set(calls), (p99, calls))
        for measurement, reps in calls.items():
            with self.subTest(measurement):
                self.assertEqual(reps, "PERF_P99_REPS" if measurement in p99 else "PERF_REPS")

    def test_every_measurement_runs_by_default(self) -> None:
        # A PERF_MEASUREMENTS entry names a measurement or the pair its
        # -rps and -p99 series make (nfr1-http).
        found = re.search(r'^PERF_MEASUREMENTS="\$\{PERF_MEASUREMENTS:-([^}]*)\}"', self.SCRIPT, re.MULTILINE)
        self.assertIsNotNone(found)
        assert found is not None
        wanted = set(found.group(1).split(","))
        for measurement in {c["measurement"] for c in analyse.CHECKS}:
            with self.subTest(measurement):
                self.assertTrue(measurement in wanted or measurement.rsplit("-", 1)[0] in wanted)

    def test_the_upgrade_load_runs_long_enough_for_a_steady_state(self) -> None:
        self.assertGreaterEqual(self.shell_value(r"^UPGRADE_STEADY_S=(\d+)$"),
                                analyse.STEADY_SKIP_S + analyse.MIN_STEADY_S)
        self.assertGreaterEqual(self.shell_value(r"^UPGRADE_AFTER_S=(\d+)$"),
                                analyse.AFTER_SKIP_S + analyse.MIN_AFTER_S)

    def test_the_last_line_is_the_e2e_result(self) -> None:
        finish = re.search(r"^finish\(\) \{\n(.*?)^\}", self.SCRIPT, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(finish)
        assert finish is not None
        last = [line for line in finish.group(1).splitlines() if line.strip()][-1]
        self.assertIn('echo "E2E-RESULT perf ${E2E_COUNTS}${E2E_ADVISORY}"', last)
        # Only --advisory marks the line advisory, which report.py never fails on.
        self.assertRegex(self.SCRIPT, r'(?m)^\[ "\$ADVISORY" = false \] \|\| E2E_ADVISORY=" advisory"$')


class Compose(unittest.TestCase):
    """The B arm the compose file builds is the one the labels name."""

    COMPOSE = (Path(__file__).resolve().parent.parent / "docker-compose.perf.yml").read_text(encoding="utf-8")

    def baseline_service(self) -> str:
        found = re.search(r"^  perf-lorica-baseline:\n((?:    .*\n|\s*\n)+)", self.COMPOSE, re.MULTILINE)
        self.assertIsNotNone(found)
        assert found is not None
        return found.group(1)

    def test_the_baseline_is_built_and_tagged_at_nfr1_baseline(self) -> None:
        service = self.baseline_service()
        self.assertRegex(service, rf'(?m)^\s+LORICA_BASELINE_VERSION: "{re.escape(analyse.NFR1_BASELINE)}"$')
        self.assertRegex(service, rf"(?m)^    image: lorica-e2e/baseline:{re.escape(analyse.NFR1_BASELINE)}$")

    def test_the_labels_name_the_baseline_and_no_other_release(self) -> None:
        for check in analyse.CHECKS:
            for version in re.findall(r"\b\d+\.\d+\.\d+\b", check["label"]):
                with self.subTest(check["id"]):
                    self.assertEqual(version, analyse.NFR1_BASELINE)


if __name__ == "__main__":
    unittest.main()
