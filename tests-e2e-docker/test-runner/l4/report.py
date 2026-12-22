"""The L4 report (Story 12.12 D-c): checks a run's log against the
scenario registry and prints the scenario table and the parity matrix;
and the profile table (Story 12.18): checks every profile's result line
and generates the CONTRIBUTING.md e2e profile table from them.

The log is the tee of a whole run.sh run. Three kinds of lines matter,
each at the start of a line:

    L4-PROFILE <profile>                       a profile (phase) starts
    L4-SCENARIO <name> <PASS|FAIL|PARTIAL> ... one scenario's verdict
    E2E-RESULT <profile> <passed> <failed>     a runner's last line
    E2E-RESULT <profile> <p> <f> advisory      the same, from a runner
                                               told not to gate (perf
                                               with --perf-advisory)

A verdict belongs to the profile of the last marker before it. For every
registry row and every profile of that row that ran (every profile, with
--strict), exactly one verdict is expected. The run fails on a missing
verdict (unless the row is still pending and the run is not strict), a
duplicate, a FAIL, a PARTIAL from a `full` row, a verdict from a pending
row, a verdict under a profile the row does not name, a name the registry
does not know, and a P1 row of the PRD coverage matrix that no registry
row proves.

A result line must name the profile of the marker before it, and count
no failure unless it is advisory, whose counts are shown and never fail
the run; every profile announced, except those the registry alone
uses (REGISTRY_ONLY_PROFILES), must print at least one. With
--contributing, the profile table of that file (between TABLE_BEGIN and
TABLE_END) supplies each profile's description; --contributing-table
writes the file back with the profile and assertion columns regenerated
from the result lines, in the order the profiles ran; with --strict, a
committed table that differs from the regenerated one fails the run.

Standard library only; runs in the runner image.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

COLUMNS = ["name", "source", "story", "profiles", "level", "lot", "state", "matrix"]
# D-c names a kind after the story (iv<n>, ac<n>, x, matrix), but keeps
# names already chosen (D-f's 12.12-fd-reserve-http-unaffected), so only
# the story prefix and the character set are enforced.
NAME_PATTERN = re.compile(r"^\d+\.\d+-[a-z0-9][a-z0-9.-]*$")
LEVELS = {"full", "partial", "not-e2e"}
STATES = {"live", "pending"}
VERDICT_LINE = re.compile(r"^L4-SCENARIO (\S+) (PASS|FAIL|PARTIAL)(?: (.*))?$")
PROFILE_LINE = re.compile(r"^L4-PROFILE (\S+)\s*$")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# Results that fail the run; PASS, PARTIAL (on a partial row), PENDING,
# NOT-RUN and NOT-E2E do not.
FAILING = {"FAIL", "MISSING", "DUPLICATE", "DOWNGRADED", "UNMARKED"}
RESULT_LINE = re.compile(r"^E2E-RESULT (\S+) (\d+) (\d+)( advisory)?$")
# Announced by run.sh for the registry alone (12.8 IV3), with no runner.
REGISTRY_ONLY_PROFILES = {"suite"}
TABLE_BEGIN = "<!-- e2e-profile-table:begin"
TABLE_END = "<!-- e2e-profile-table:end -->"
TABLE_HEADER = ["| Profile | Assertions | What it proves |", "|---|---|---|"]


@dataclass
class Row:
    name: str
    source: str
    story: str
    profiles: list[str]
    level: str
    lot: str
    state: str
    matrix: list[str]


@dataclass
class Verdict:
    profile: str | None
    name: str
    status: str
    detail: str


@dataclass
class Outcome:
    row: Row
    profile: str
    result: str
    detail: str


@dataclass
class Report:
    outcomes: list[Outcome] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class Result:
    """One E2E-RESULT line, with the profile of the marker before it."""

    marker: str | None
    profile: str
    passed: int
    failed: int
    # The runner was told its verdicts are not gated: its failures are
    # shown, never counted against the run.
    advisory: bool = False


@dataclass
class TableRow:
    profile: str
    assertions: str
    proves: str


@dataclass
class Contributing:
    """CONTRIBUTING.md split around its profile table."""

    head: list[str]
    rows: list[TableRow]
    tail: list[str]


def read_registry(path: Path, errors: list[str]) -> list[Row]:
    rows: list[Row] = []
    header_seen = False
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.rstrip("\r")
        if not line.strip() or line.startswith("#"):
            continue
        cells = line.split("\t")
        if not header_seen:
            header_seen = True
            if cells != COLUMNS:
                errors.append(f"registry line {number}: header is {cells}, expected {COLUMNS}")
            continue
        if len(cells) != len(COLUMNS):
            errors.append(f"registry line {number}: {len(cells)} columns, expected {len(COLUMNS)}")
            continue
        values = dict(zip(COLUMNS, cells))
        row = Row(
            name=values["name"],
            source=values["source"],
            story=values["story"],
            profiles=[] if values["profiles"] == "-" else values["profiles"].split(","),
            level=values["level"],
            lot=values["lot"],
            state=values["state"],
            matrix=[] if values["matrix"] == "-" else values["matrix"].split(";"),
        )
        rows.append(row)
        if not NAME_PATTERN.match(row.name):
            errors.append(f"registry line {number}: {row.name!r} is not <story>-<lowercase slug>")
        if not row.name.startswith(f"{row.story}-"):
            errors.append(f"registry line {number}: {row.name} does not start with its story {row.story}")
        if row.level not in LEVELS:
            errors.append(f"registry line {number}: level {row.level!r} is not one of {sorted(LEVELS)}")
        if row.level == "not-e2e":
            if row.profiles or row.state != "-":
                errors.append(f"registry line {number}: a not-e2e row has no profile and no state")
        else:
            if not row.profiles:
                errors.append(f"registry line {number}: {row.name} names no profile")
            if row.state not in STATES:
                errors.append(f"registry line {number}: state {row.state!r} is not one of {sorted(STATES)}")
    names = [row.name for row in rows]
    for name in sorted({n for n in names if names.count(n) > 1}):
        errors.append(f"registry: {name} appears more than once")
    return rows


def log_lines(path: Path) -> list[str]:
    return [ANSI.sub("", raw).rstrip("\r").strip() for raw in path.read_text(encoding="utf-8", errors="replace").splitlines()]


def read_log(path: Path) -> tuple[list[Verdict], list[str]]:
    verdicts: list[Verdict] = []
    profiles_ran: list[str] = []
    current: str | None = None
    for line in log_lines(path):
        marker = PROFILE_LINE.match(line)
        if marker:
            current = marker.group(1)
            if current not in profiles_ran:
                profiles_ran.append(current)
            continue
        verdict = VERDICT_LINE.match(line)
        if verdict:
            verdicts.append(Verdict(current, verdict.group(1), verdict.group(2), verdict.group(3) or ""))
    return verdicts, profiles_ran


def read_results(path: Path) -> list[Result]:
    results: list[Result] = []
    current: str | None = None
    for line in log_lines(path):
        marker = PROFILE_LINE.match(line)
        if marker:
            current = marker.group(1)
            continue
        result = RESULT_LINE.match(line)
        if result:
            results.append(Result(current, result.group(1), int(result.group(2)), int(result.group(3)),
                                  advisory=result.group(4) is not None))
    return results


def check_results(results: list[Result], profiles_ran: list[str]) -> list[str]:
    """What the result lines say against the markers: a line under
    another profile than the one it names, a line that counts a failure
    (an advisory one excepted), and a profile that ran and printed none."""
    errors: list[str] = []
    for result in results:
        if result.profile != result.marker:
            errors.append(
                f"E2E-RESULT {result.profile}: printed under profile {result.marker or '(none)'}; "
                f"a runner names the profile run.sh announced (E2E_PROFILE)"
            )
        if result.failed and not result.advisory:
            errors.append(f"E2E-RESULT {result.profile}: {result.failed} failed")
    reported = {result.marker for result in results}
    for profile in profiles_ran:
        if profile not in REGISTRY_ONLY_PROFILES and profile not in reported:
            errors.append(f"{profile}: the profile ran and printed no E2E-RESULT line")
    return errors


def profile_assertions(results: list[Result]) -> list[tuple[str, str]]:
    """(profile, assertions) in the order the profiles first reported;
    a profile with several runners reads `a + b`, in their order."""
    counts: dict[str, list[str]] = {}
    for result in results:
        counts.setdefault(result.profile, []).append(str(result.passed + result.failed))
    return [(profile, " + ".join(values)) for profile, values in counts.items()]


def read_contributing(text: str) -> tuple[Contributing | None, list[str]]:
    lines = text.replace("\r\n", "\n").split("\n")
    begins = [i for i, line in enumerate(lines) if line.startswith(TABLE_BEGIN)]
    ends = [i for i, line in enumerate(lines) if line.strip() == TABLE_END]
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        return None, [f"CONTRIBUTING.md: expected one `{TABLE_BEGIN} ...` line, then one `{TABLE_END}` line"]
    body = lines[begins[0] + 1 : ends[0]]
    errors: list[str] = []
    rows: list[TableRow] = []
    if body[:2] != TABLE_HEADER:
        errors.append(f"CONTRIBUTING.md: the profile table does not start with {' '.join(TABLE_HEADER)}")
    for line in body[2:]:
        stripped = line.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            errors.append(f"CONTRIBUTING.md: not a table row inside the profile table: {line!r}")
            continue
        cells = [cell.strip() for cell in stripped[1:-1].split("|", 2)]
        if len(cells) != 3:
            errors.append(f"CONTRIBUTING.md: a profile table row has {len(cells)} cells: {line!r}")
            continue
        rows.append(TableRow(*cells))
    return Contributing(lines[: begins[0] + 1], rows, lines[ends[0] :]), errors


def regenerate_rows(results: list[Result], committed: list[TableRow]) -> list[TableRow]:
    proves = {row.profile: row.proves for row in committed}
    return [TableRow(profile, assertions, proves.get(profile, "")) for profile, assertions in profile_assertions(results)]


def table_drift(committed: list[TableRow], generated: list[TableRow]) -> list[str]:
    errors: list[str] = []
    mine = {row.profile: row for row in committed}
    theirs = {row.profile: row for row in generated}
    for row in generated:
        if row.profile not in mine:
            errors.append(f"CONTRIBUTING.md: no row for {row.profile}, which counted {row.assertions}")
        elif mine[row.profile].assertions != row.assertions:
            errors.append(f"CONTRIBUTING.md: {row.profile} reads {mine[row.profile].assertions}, the run counted {row.assertions}")
        if not row.proves:
            errors.append(f"CONTRIBUTING.md: {row.profile} has no description in the table's third column")
    for row in committed:
        if row.profile not in theirs:
            errors.append(f"CONTRIBUTING.md: a row for {row.profile}, which printed no E2E-RESULT line in this run")
    shared_committed = [row.profile for row in committed if row.profile in theirs]
    shared_generated = [row.profile for row in generated if row.profile in mine]
    if shared_committed != shared_generated:
        errors.append(f"CONTRIBUTING.md: rows not in the order the profiles ran ({', '.join(shared_generated)})")
    return errors


def render_contributing(contributing: Contributing, rows: list[TableRow]) -> str:
    table = TABLE_HEADER + [f"| {row.profile} | {row.assertions} | {row.proves} |" for row in rows]
    return "\n".join(contributing.head + table + contributing.tail)


def p1_features(prd: Path) -> list[str]:
    """The Feature cells of the PRD coverage matrix whose Lorica column
    commits to Phase 1."""
    features: list[str] = []
    in_matrix = False
    for line in prd.read_text(encoding="utf-8").splitlines():
        if line.startswith("### "):
            in_matrix = line.startswith("### Coverage matrix")
            continue
        if not in_matrix or not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if cells[0] in ("Feature", "") or set(cells[0]) <= {"-"}:
            continue
        if re.search(r"\bP1\b", cells[-1]):
            features.append(cells[0])
    return features


def judge_row(
    row: Row, verdicts: list[Verdict], profiles_ran: list[str], strict: bool, lots: set[str] | None
) -> list[Outcome]:
    outcomes: list[Outcome] = []
    for profile in row.profiles:
        mine = [v for v in verdicts if v.name == row.name and v.profile == profile]
        ran = strict or profile in profiles_ran
        if not ran:
            outcomes.append(Outcome(row, profile, "NOT-RUN", "profile did not run"))
        elif lots is not None and row.lot not in lots and not mine:
            outcomes.append(Outcome(row, profile, "NOT-RUN", f"Lot {row.lot} not selected (L4_LOTS)"))
        elif not mine:
            if row.state == "pending" and not strict:
                outcomes.append(Outcome(row, profile, "PENDING", f"Lot {row.lot} has not landed"))
            else:
                outcomes.append(Outcome(row, profile, "MISSING", "no L4-SCENARIO line"))
        elif len(mine) > 1:
            statuses = ", ".join(v.status for v in mine)
            outcomes.append(Outcome(row, profile, "DUPLICATE", f"{len(mine)} lines ({statuses})"))
        else:
            verdict = mine[0]
            if row.state == "pending":
                outcomes.append(Outcome(row, profile, "UNMARKED", f"reported {verdict.status} while its row is pending: mark it live"))
            elif verdict.status == "PARTIAL" and row.level == "full":
                outcomes.append(Outcome(row, profile, "DOWNGRADED", f"PARTIAL from a full row: {verdict.detail}"))
            else:
                outcomes.append(Outcome(row, profile, verdict.status, verdict.detail))
    return outcomes


def build_report(
    rows: list[Row],
    verdicts: list[Verdict],
    profiles_ran: list[str],
    features: list[str],
    strict: bool,
    lots: set[str] | None = None,
) -> Report:
    report = Report()
    by_name: dict[str, Row] = {row.name: row for row in rows}
    for verdict in verdicts:
        row = by_name.get(verdict.name)
        if row is None:
            report.errors.append(f"{verdict.name}: reported {verdict.status} but is not in the registry")
        elif verdict.profile not in row.profiles:
            report.errors.append(
                f"{verdict.name}: reported {verdict.status} under profile {verdict.profile or '(none)'}, "
                f"the registry names {','.join(row.profiles) or 'none'}"
            )
    for row in rows:
        if row.level == "not-e2e":
            report.outcomes.append(Outcome(row, "-", "NOT-E2E", row.source))
        else:
            report.outcomes.extend(judge_row(row, verdicts, profiles_ran, strict, lots))
    for outcome in report.outcomes:
        if outcome.result in FAILING:
            report.errors.append(f"{outcome.row.name} [{outcome.profile}]: {outcome.result} {outcome.detail}")
    known = set(features)
    for row in rows:
        for label in row.matrix:
            if label not in known:
                report.errors.append(f"{row.name}: matrix row {label!r} is not a P1 Feature of the PRD coverage matrix")
    proved = {label for row in rows for label in row.matrix}
    for feature in features:
        if feature not in proved:
            report.errors.append(f"PRD coverage matrix: P1 row {feature!r} has no registry row proving it")
    return report


def row_result(outcomes: list[Outcome]) -> str:
    """One result for a row across its profiles: the first failing one,
    else the first that is not a pass, else PASS."""
    results = [o.result for o in outcomes]
    for result in results:
        if result in FAILING:
            return result
    for result in results:
        if result != "PASS":
            return result
    return "PASS"


def render(report: Report, features: list[str], profiles_ran: list[str], strict: bool) -> tuple[str, str]:
    by_row: dict[str, list[Outcome]] = {}
    for outcome in report.outcomes:
        by_row.setdefault(outcome.row.name, []).append(outcome)

    counts: dict[str, int] = {}
    for outcome in report.outcomes:
        counts[outcome.result] = counts.get(outcome.result, 0) + 1
    summary = ", ".join(f"{result} {count}" for result, count in sorted(counts.items()))
    mode = "strict (every row must report)" if strict else "per profile that ran"
    verdict = "FAILED" if report.errors else "PASSED"

    text: list[str] = ["", "=== L4 scenario report ===", f"Profiles that ran: {', '.join(profiles_ran) or 'none'}; mode: {mode}"]
    md: list[str] = ["## L4 scenarios", "", f"Profiles that ran: {', '.join(profiles_ran) or 'none'}; mode: {mode}.", ""]
    md += ["| Scenario | Profile | Result | Detail |", "|---|---|---|---|"]
    width = max(len(o.row.name) for o in report.outcomes) if report.outcomes else 10
    for outcome in report.outcomes:
        text.append(f"  {outcome.result:<10} {outcome.row.name:<{width}}  {outcome.profile:<15} {outcome.detail}")
        md.append(f"| `{outcome.row.name}` | {outcome.profile} | {outcome.result} | {outcome.detail.replace('|', '/')} |")

    text += ["", "=== Parity matrix (PRD coverage matrix, P1 rows) ==="]
    md += ["", "## Parity matrix", "", "| P1 row | Proved by |", "|---|---|"]
    for feature in features:
        provers = [o for o in report.outcomes if feature in o.row.matrix]
        names = sorted({o.row.name for o in provers})
        cells = [f"{name} ({row_result(by_row[name])})" for name in names]
        text.append(f"  {feature}: {'; '.join(cells) or 'NONE'}")
        md.append(f"| {feature} | {'<br>'.join(cells) or 'NONE'} |")

    text += ["", f"Results: {summary}"]
    md += ["", f"Results: {summary}."]
    if report.errors:
        text += ["", "Failures:"] + [f"  - {error}" for error in report.errors]
        md += ["", "### Failures", ""] + [f"- {error}" for error in report.errors]
    text.append(f"=== L4 REPORT {verdict} ===")
    md += ["", f"**L4 report {verdict}.**"]
    return "\n".join(text), "\n".join(md) + "\n"


def render_profiles(results: list[Result], errors: list[str], table_checked: bool) -> tuple[str, str]:
    """The result lines per profile, then the profile table's verdict."""
    verdict = "FAILED" if errors else "passed"
    scope = "result lines and the CONTRIBUTING.md table" if table_checked else "result lines"
    text: list[str] = ["", "=== E2E profile results ==="]
    md: list[str] = ["", "## E2E profile results", "", "| Profile | Passed | Failed |", "|---|---|---|"]
    for result in results:
        note = " (advisory, not gated)" if result.advisory else ""
        text.append(f"  {result.profile:<20} {result.passed:>5} passed {result.failed:>3} failed{note}")
        md.append(f"| {result.profile}{note} | {result.passed} | {result.failed} |")
    if errors:
        text += ["", "Failures:"] + [f"  - {error}" for error in errors]
        md += ["", "### Failures", ""] + [f"- {error}" for error in errors]
    text.append(f"=== Profile check ({scope}) {verdict} ===")
    md += ["", f"**Profile check ({scope}) {verdict}.**"]
    return "\n".join(text), "\n".join(md) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--registry", type=Path, default=Path("/l4/scenarios.tsv"))
    parser.add_argument("--prd", type=Path, default=Path("/l4/prd.md"))
    parser.add_argument("--markdown", type=Path, help="write the tables as Markdown here")
    parser.add_argument("--strict", action="store_true", help="every row must report, whatever ran (the release run)")
    parser.add_argument(
        "--lots",
        help="comma-separated Lots the run selected (L4_LOTS): a row of another Lot that did not "
        "report is NOT-RUN rather than MISSING; refused with --strict",
    )
    parser.add_argument(
        "--contributing",
        type=Path,
        help="CONTRIBUTING.md, whose profile table gives each profile's description; with --strict, "
        "a table that differs from the run's E2E-RESULT lines fails",
    )
    parser.add_argument(
        "--contributing-table",
        type=Path,
        help="write CONTRIBUTING.md here with its profile table regenerated from the run (needs --contributing)",
    )
    args = parser.parse_args()
    if args.lots and args.strict:
        parser.error("--lots selects part of the registry; the strict run checks all of it")
    if args.contributing_table and not args.contributing:
        parser.error("--contributing-table needs --contributing, whose descriptions it keeps")
    lots = {lot.strip() for lot in args.lots.split(",")} if args.lots else None

    registry_errors: list[str] = []
    rows = read_registry(args.registry, registry_errors)
    verdicts, profiles_ran = read_log(args.log)
    features = p1_features(args.prd)
    if not features:
        registry_errors.append(f"no P1 row found in the coverage matrix of {args.prd}")
    report = build_report(rows, verdicts, profiles_ran, features, args.strict, lots)
    report.errors = registry_errors + report.errors

    results = read_results(args.log)
    profile_errors = check_results(results, profiles_ran)
    table_checked = False
    if args.contributing:
        contributing, contributing_errors = read_contributing(args.contributing.read_text(encoding="utf-8"))
        profile_errors += contributing_errors
        if contributing is not None:
            generated = regenerate_rows(results, contributing.rows)
            if args.strict:
                table_checked = True
                profile_errors += table_drift(contributing.rows, generated)
            if args.contributing_table:
                args.contributing_table.write_text(render_contributing(contributing, generated), encoding="utf-8")

    text, markdown = render(report, features, profiles_ran, args.strict)
    profiles_text, profiles_markdown = render_profiles(results, profile_errors, table_checked)
    print(text)
    print(profiles_text)
    if args.contributing_table:
        print(f"CONTRIBUTING.md with the regenerated profile table: {args.contributing_table}")
    if args.markdown:
        args.markdown.write_text(markdown + profiles_markdown, encoding="utf-8")
    return 1 if report.errors or profile_errors else 0


if __name__ == "__main__":
    sys.exit(main())
