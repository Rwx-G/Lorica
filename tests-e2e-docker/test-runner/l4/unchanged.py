"""The "unchanged" half of Story 12.8 IV3 (Story 12.18): the harness of
the pre-existing suite is the v1.11.2 one, except where a reviewed entry
says why it is not.

Every file the reference lists (l4/unchanged/reference.tsv, generated
from the v1.11.2 tag by l4/unchanged/make_reference.py, which also says
which files are in scope) is hashed in the working tree and compared
with its v1.11.2 hash. A difference passes only when l4/unchanged/
reviewed.tsv holds an entry for that path whose hash is the file's
current one, with a reason. A stale entry (the file moved on since it
was reviewed), an entry for an unchanged file or for a path the
reference does not list, and an entry with no reason each fail. A file
added since v1.11.2 is not compared: it can only add assertions, never
change an old one, and an old phase that reaches a new file (the
hot-upgrade smoke calling transfer_check.py, new in Story 12.16) does
so from a call site in an old file, which is compared and reviewed
here.

Prints one `L4-SCENARIO <scenario> <PASS|FAIL> <context>; <detail>`
line, which run.sh emits under the `suite` profile and report.py
judges. Exits 0 once the line is printed, whatever its verdict: the
report is the gate.

Standard library only; runs in the runner image, with the harness
mounted read-only, and on any host with Python 3.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from dataclasses import dataclass, field
from pathlib import Path

REFERENCE_COLUMNS = ["path", "sha256"]
REVIEWED_COLUMNS = ["path", "sha256", "reason"]
# The hash a reviewed entry gives a file deleted since the reference.
ABSENT = "absent"


def content_hash(data: bytes) -> str:
    """SHA-256 of a file's content with CRLF read as LF: a Windows
    checkout (core.autocrlf) holds the same commit as the tag's blob."""
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def file_hash(path: Path) -> str:
    return content_hash(path.read_bytes()) if path.is_file() else ABSENT


def read_table(path: Path, columns: list[str], errors: list[str]) -> list[dict[str, str]]:
    """The rows of a tab-separated file whose first non-comment line is
    the header `columns`."""
    rows: list[dict[str, str]] = []
    header_seen = False
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.rstrip("\r")
        if not line.strip() or line.startswith("#"):
            continue
        cells = line.split("\t")
        if not header_seen:
            header_seen = True
            if cells != columns:
                errors.append(f"{path.name} line {number}: header is {cells}, expected {columns}")
            continue
        if len(cells) != len(columns):
            errors.append(f"{path.name} line {number}: {len(cells)} columns, expected {len(columns)}")
            continue
        rows.append(dict(zip(columns, cells)))
    return rows


@dataclass
class Outcome:
    compared: int = 0
    reviewed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def check(harness: Path, reference: list[dict[str, str]], reviewed: list[dict[str, str]]) -> Outcome:
    outcome = Outcome()
    entries: dict[str, dict[str, str]] = {}
    for entry in reviewed:
        path = entry["path"]
        if path in entries:
            outcome.errors.append(f"{path}: more than one reviewed entry")
        entries[path] = entry
        if not entry["reason"].strip():
            outcome.errors.append(f"{path}: reviewed entry gives no reason")
    known = {row["path"] for row in reference}
    for path in sorted(set(entries) - known):
        outcome.errors.append(f"{path}: reviewed entry for a file the v1.11.2 reference does not list")

    for row in reference:
        path = row["path"]
        outcome.compared += 1
        current = file_hash(harness / path)
        entry = entries.get(path)
        if current == row["sha256"]:
            if entry is not None:
                outcome.errors.append(f"{path}: reviewed entry, but the file is its v1.11.2 content: remove the entry")
        elif entry is None:
            outcome.errors.append(f"{path}: differs from v1.11.2 with no reviewed entry (now {current})")
        elif entry["sha256"] != current:
            outcome.errors.append(f"{path}: reviewed entry is stale (reviewed {entry['sha256']}, now {current})")
        else:
            outcome.reviewed.append(path)
    return outcome


def verdict_line(scenario: str, context: str, outcome: Outcome) -> str:
    if outcome.errors:
        return f"L4-SCENARIO {scenario} FAIL {context}; harness against v1.11.2: {'; '.join(outcome.errors)}"
    differing = ", ".join(outcome.reviewed) if outcome.reviewed else "none"
    return (
        f"L4-SCENARIO {scenario} PASS {context}; {outcome.compared} harness files compared with v1.11.2, "
        f"{len(outcome.reviewed)} differ, each by a reviewed entry: {differing}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--harness", type=Path, required=True, help="the tests-e2e-docker directory")
    parser.add_argument("--reference", type=Path, help="default: <harness>/l4/unchanged/reference.tsv")
    parser.add_argument("--reviewed", type=Path, help="default: <harness>/l4/unchanged/reviewed.tsv")
    parser.add_argument("--scenario", default="12.8-iv3-proxy-off-suite-unchanged")
    parser.add_argument("--context", default="harness check only", help="what the caller already established")
    args = parser.parse_args()
    reference_path = args.reference or args.harness / "l4" / "unchanged" / "reference.tsv"
    reviewed_path = args.reviewed or args.harness / "l4" / "unchanged" / "reviewed.tsv"

    table_errors: list[str] = []
    reference = read_table(reference_path, REFERENCE_COLUMNS, table_errors)
    reviewed = read_table(reviewed_path, REVIEWED_COLUMNS, table_errors)
    if not reference:
        table_errors.append(f"{reference_path.name} lists no file")
    outcome = check(args.harness, reference, reviewed)
    outcome.errors = table_errors + outcome.errors
    print(verdict_line(args.scenario, args.context, outcome))
    return 0


if __name__ == "__main__":
    sys.exit(main())
