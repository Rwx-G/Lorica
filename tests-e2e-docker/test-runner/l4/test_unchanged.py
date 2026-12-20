"""Tests of the 12.8 IV3 harness check, unchanged.py (Story 12.18).

Standard library only, like the check. Run from this directory:

    python3 -m unittest test_unchanged

or in a container, from tests-e2e-docker/ (the whole harness mounted:
one test checks the committed tables against it):

    docker run --rm -v "$PWD:/h:ro" -w /h/test-runner/l4 python:3-slim python3 -m unittest -v test_unchanged
"""

from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import unchanged  # noqa: E402

SCENARIO = "12.8-iv3-proxy-off-suite-unchanged"


class ContentHash(unittest.TestCase):
    def test_crlf_hashes_as_lf(self) -> None:
        self.assertEqual(unchanged.content_hash(b"a\r\nb\r\n"), unchanged.content_hash(b"a\nb\n"))

    def test_a_lone_carriage_return_is_content(self) -> None:
        self.assertNotEqual(unchanged.content_hash(b"a\rb\n"), unchanged.content_hash(b"ab\n"))


class Check(unittest.TestCase):
    """A harness of two files, `run.sh` and `old.sh`, whose v1.11.2
    content is ORIGINAL."""

    ORIGINAL = b"echo v1.11.2\n"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.harness = Path(self.tmp.name)
        for name in ("run.sh", "old.sh"):
            (self.harness / name).write_bytes(self.ORIGINAL)
        self.reference = [{"path": name, "sha256": unchanged.content_hash(self.ORIGINAL)} for name in ("run.sh", "old.sh")]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def edit(self, name: str, content: bytes = b"echo edited\n") -> str:
        (self.harness / name).write_bytes(content)
        return unchanged.content_hash(content)

    def check(self, *reviewed: tuple[str, str, str]) -> unchanged.Outcome:
        entries = [{"path": p, "sha256": h, "reason": r} for p, h, r in reviewed]
        return unchanged.check(self.harness, self.reference, entries)

    def line(self, outcome: unchanged.Outcome) -> str:
        return unchanged.verdict_line(SCENARIO, "suite passed", outcome)

    def test_an_untouched_harness_passes(self) -> None:
        outcome = self.check()
        self.assertEqual(outcome.errors, [])
        self.assertEqual(
            self.line(outcome),
            f"L4-SCENARIO {SCENARIO} PASS suite passed; 2 harness files compared with v1.11.2, 0 differ, "
            "each by a reviewed entry: none",
        )

    def test_a_windows_checkout_of_the_same_content_passes(self) -> None:
        self.edit("run.sh", self.ORIGINAL.replace(b"\n", b"\r\n"))
        self.assertEqual(self.check().errors, [])

    def test_an_edit_without_a_reviewed_entry_fails_naming_the_file(self) -> None:
        now = self.edit("old.sh")
        line = self.line(self.check())
        self.assertTrue(line.startswith(f"L4-SCENARIO {SCENARIO} FAIL suite passed; "), line)
        self.assertIn(f"old.sh: differs from v1.11.2 with no reviewed entry (now {now})", line)

    def test_an_edit_with_a_matching_reviewed_entry_passes(self) -> None:
        now = self.edit("old.sh")
        outcome = self.check(("old.sh", now, "Story 12.18: the result line"))
        self.assertEqual(outcome.errors, [])
        self.assertEqual(outcome.reviewed, ["old.sh"])
        self.assertIn(" PASS ", self.line(outcome))
        self.assertTrue(self.line(outcome).endswith("1 differ, each by a reviewed entry: old.sh"))

    def test_a_stale_reviewed_entry_fails(self) -> None:
        reviewed = self.edit("old.sh")
        now = self.edit("old.sh", b"echo edited again\n")
        self.assertEqual(self.check(("old.sh", reviewed, "reviewed once")).errors,
                         [f"old.sh: reviewed entry is stale (reviewed {reviewed}, now {now})"])

    def test_a_deleted_file_needs_an_absent_entry(self) -> None:
        (self.harness / "old.sh").unlink()
        self.assertEqual(self.check().errors,
                         [f"old.sh: differs from v1.11.2 with no reviewed entry (now {unchanged.ABSENT})"])
        self.assertEqual(self.check(("old.sh", unchanged.ABSENT, "retired with its phase")).errors, [])

    def test_entry_shape_errors(self) -> None:
        now = self.edit("old.sh")
        original = unchanged.content_hash(self.ORIGINAL)
        cases = {
            "run.sh: reviewed entry, but the file is its v1.11.2 content: remove the entry": (
                ("old.sh", now, "edited"), ("run.sh", original, "nothing to review")),
            "new.sh: reviewed entry for a file the v1.11.2 reference does not list": (
                ("old.sh", now, "edited"), ("new.sh", now, "a new phase")),
            "old.sh: reviewed entry gives no reason": (("old.sh", now, " "),),
            "old.sh: more than one reviewed entry": (("old.sh", now, "edited"), ("old.sh", now, "edited twice")),
        }
        for expected, reviewed in cases.items():
            with self.subTest(expected):
                self.assertEqual(self.check(*reviewed).errors, [expected])


class Main(unittest.TestCase):
    def test_the_line_from_the_committed_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            harness = Path(tmp)
            (harness / "l4" / "unchanged").mkdir(parents=True)
            (harness / "run.sh").write_bytes(b"echo edited\n")
            original = unchanged.content_hash(b"echo v1.11.2\n")
            now = unchanged.content_hash(b"echo edited\n")
            (harness / "l4" / "unchanged" / "reference.tsv").write_text(
                f"# generated\npath\tsha256\nrun.sh\t{original}\n", encoding="utf-8")
            (harness / "l4" / "unchanged" / "reviewed.tsv").write_text(
                f"# reviewed\npath\tsha256\treason\nrun.sh\t{now}\tStory 12.18: the unchanged check\n", encoding="utf-8")
            saved = sys.argv
            sys.argv = ["unchanged.py", "--harness", str(harness), "--context", "suite passed"]
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out):
                    self.assertEqual(unchanged.main(), 0)
            finally:
                sys.argv = saved
        self.assertEqual(
            out.getvalue(),
            f"L4-SCENARIO {SCENARIO} PASS suite passed; 1 harness files compared with v1.11.2, 1 differ, "
            "each by a reviewed entry: run.sh\n",
        )

    def test_a_reference_with_a_wrong_header_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "reference.tsv"
            path.write_text("name\thash\nrun.sh\tx\n", encoding="utf-8")
            errors: list[str] = []
            unchanged.read_table(path, unchanged.REFERENCE_COLUMNS, errors)
        self.assertEqual(errors, ["reference.tsv line 1: header is ['name', 'hash'], expected ['path', 'sha256']"])


class CommittedTables(unittest.TestCase):
    """The committed reference and reviewed entries against the harness
    they sit in: an edit to a reviewed file without refreshing its entry
    fails here, before a suite run reports it."""

    HARNESS = Path(__file__).resolve().parents[2]

    def test_the_committed_tables_hold_for_this_harness(self) -> None:
        tables = self.HARNESS / "l4" / "unchanged"
        errors: list[str] = []
        reference = unchanged.read_table(tables / "reference.tsv", unchanged.REFERENCE_COLUMNS, errors)
        reviewed = unchanged.read_table(tables / "reviewed.tsv", unchanged.REVIEWED_COLUMNS, errors)
        self.assertTrue(reference, f"{tables / 'reference.tsv'} lists no file")
        outcome = unchanged.check(self.HARNESS, reference, reviewed)
        self.assertEqual(errors + outcome.errors, [])


if __name__ == "__main__":
    unittest.main()
