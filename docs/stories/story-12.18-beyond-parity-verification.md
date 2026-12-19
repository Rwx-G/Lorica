---
title: 'Story 12.18: Beyond-parity verification'
type: 'chore'
created: '2026-12-19'
status: 'in-progress'
route: 'dispatch'
baseline_commit: '18133b1a904f1fa19948c3fbcc98cf1f86535a2e'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-12-context.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Phase 2 (Stories 12.13 to 12.17) is built but not yet proven the way Phase 1 was: the perf phase still measures against 1.10.10 and never measures a stream through a hot upgrade, "every existing e2e profile passes unchanged" rests on a manual review (row `12.8-iv3` stays PARTIAL), and the `CONTRIBUTING.md` profile table is hand-typed, stale and missing `adcs`, `streams`, `streams-single`.

**Approach:** Move the perf baseline to 1.11.2 and add a measured TCP passthrough run across a live-transfer hot upgrade; make "unchanged" a mechanical check against the 1.11.2 harness; end every smoke script with one `E2E-RESULT <profile> <passed> <failed>` line and have `report.py` generate and check the table from the release run's log; then run the full local release suite on the release candidate (IV1).

## Boundaries & Constraints

**Always:**
- AC #1 holds already (every IV of 12.13 to 12.17 has a live registry row; 12.16's in `hot-upgrade`): keep it true, and let `report.py --strict` prove it on the release run.
- Same perf method and thresholds as Story 12.12 (`analyse.py`), baseline 1.11.2 everywhere it is named (`NFR1_BASELINE`, compose arg and image tag, the labels that say "1.11.0", stale prose), still held equal by `perf/test_analyse.py`.
- Upgrade throughput: the hot-upgrade run in perf uploads this tree's own binary, signed as the `hot-upgrade` profile does; traffic is checksummed (reuse `test-runner/l4/transfer_lib.sh` / `transfer_check.py`); every connection alive at the upgrade must be transferred, not drained, and complete with intact bytes.
- "Unchanged" check: every file of the harness of a pre-existing profile is compared with its `v1.11.2` content; a difference passes only when a committed reviewed entry (path, content hash at HEAD, one-line reason) covers it, and the row `12.8-iv3-proxy-off-suite-unchanged` becomes `full`. Additions of new phases do not count as changes to old ones.
- `E2E-RESULT` line counts come from each script's own counters; the profile name is the one `run.sh` announces. Sub-scripts that print `L4-SCENARIO` lines only are not profiles.
- The `CONTRIBUTING.md` table is generated from those lines (`report.py`), and the release run fails when the committed table differs from the log.
- Owner decision 2026-12-19, upgrade throughput: the gate is correctness only (every connection transferred, none drained, none broken, checksums intact); the throughput is reported as figures (lowest one-second window and mean over the upgrade window, each as a ratio of steady state), never gated.

**Never:**
- No change to a pre-existing assertion to make a run pass; a real regression is a product fix.
- No new threshold invented for Phase 1 checks; no product change except a fix a measurement exposes.
- Phase 1 rows whose level is `partial` by their own story (12.2-ac3, 12.9-iv1, 12.10-iv1) stay as they are.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Release run | `run.sh` with no skip, larger cpuset | every profile passes, `report.py --strict` passes, table matches | any FAIL, MISSING or table drift fails the run |
| Upgrade under load | N TCP passthrough connections streaming, upgrade signed and posted | all N transferred, checksums intact, throughput figure reported | a drained or broken connection fails |
| Harness edited | a pre-existing smoke script differs from v1.11.2 without a reviewed entry | `12.8-iv3` FAIL naming the file | N/A |
| Reviewed edit | difference covered by an entry whose hash matches | `12.8-iv3` PASS | stale hash fails |
| Script without line | a profile ran but printed no `E2E-RESULT` | table check fails naming the profile | N/A |

</frozen-after-approval>

## Code Map

- `tests-e2e-docker/l4/scenarios.tsv` -- registry; all Phase 2 IVs live (12.13 :91, 12.14 :97-98, 12.15 :101-104, 12.16 :81-86 in `hot-upgrade`, 12.17 :111); `12.8-iv3` :72 partial; `lot` column already widened (:12-14).
- `tests-e2e-docker/test-runner/l4/report.py` -- parses `L4-PROFILE`/`L4-SCENARIO` (:37-38), `judge_row` :164, `main` :285; gains `E2E-RESULT` parsing, table generation and check.
- `tests-e2e-docker/run.sh` -- phases; perf at :965 (`--only-perf`, `--skip-perf`, `--perf-advisory`); `12.8-iv3` PARTIAL emitted at :884-905 (comment still says 1.10.7 at :891).
- `tests-e2e-docker/perf/analyse.py` -- thresholds :76-107, `NFR1_BASELINE = "1.10.10"` :71, "1.11.0" labels :93,95; `perf/test_analyse.py` :362-371 holds compose arg and tag equal to it.
- `tests-e2e-docker/docker-compose.perf.yml` -- `LORICA_BASELINE_VERSION` and `lorica-e2e/baseline` tag :71-72, prose :2-3, :23; `perf/entrypoint-perf.sh` (`exec lorica` as PID 1, must change so the old supervisor can exit after handoff), `perf/run-perf.sh` (measurements :67, prose :3).
- `tests-e2e-docker/baseline/Dockerfile` -- fetches the signed release asset; default ARG already 1.11.2.
- Hot-upgrade model to copy: `test-runner/entrypoint-hot-upgrade.sh` (binary to `/shared/lorica-bin`, lorica in background behind socat, pubkey seeded with sqlite3), `test-runner/run-hot-upgrade-smoke.sh` (`sign_hex` :210, `upload` :222, `x_upgrade` :1007), `test-runner/l4/transfer_lib.sh`, `transfer_check.py`.
- `tests-e2e-docker/test-runner/helpers.sh:140-148` -- `print_results` (12 scripts end through it: adcs, audit, automation, cert-export, cluster, cluster-mcp, cluster-restart, cluster-revocation, hot-upgrade, mcp, rbac, tests-workers); own `Tests: ... | Passed: ... | Failed: ...` summary in acme, ai-bot, bot, capture, capture-workers, geoip, log-sinks, log-sinks-workers, otel, rdns; `run-tests.sh` report block :4933-4940; `l4/run-l4.sh` and `perf/run-perf.sh` have no counts yet.
- `CONTRIBUTING.md:73-92` -- table (Profile, Assertions, What it proves); hot-upgrade count stale.
- `docs/streams.md:2823-2825` -- "since 1.10.7" wording for the unchanged review.
- Since `v1.11.2`, only the `hot-upgrade` profile's harness changed among pre-existing profiles (`run-hot-upgrade-smoke.sh`, `entrypoint-hot-upgrade.sh`, `docker-compose.yml` hot-upgrade services, `fixtures/dnsmasq-hot-upgrade.conf`); its 12.11 scenarios were kept on the drain path when transfer became the default (commit `db69c6d0`).

## Tasks & Acceptance

**Execution:**
- [ ] Lot 1 `tests-e2e-docker/perf/**`, `docker-compose.perf.yml` -- baseline 1.11.2 everywhere, labels and prose; hot-upgrade-capable perf node (non-PID-1 lorica, shared binary, pubkey, signer); a `tcp-upgrade` measurement with checksummed streams across a signed upgrade; `analyse.py` judges it per the decided criterion; `test_analyse.py` covers it.
- [ ] Lot 2 every smoke script, `run-tests.sh`, `l4/run-l4.sh`, `perf/run-perf.sh`, `helpers.sh` -- one final `E2E-RESULT <profile> <passed> <failed>` line from the script's own counters.
- [ ] Lot 3 `report.py`, `run.sh`, `CONTRIBUTING.md` -- generate the table from the log (`--contributing-table`), check it in the strict release run; add `adcs`, `streams`, `streams-single`; the unchanged check with its committed reviewed-entries file, `12.8-iv3` to `full`; wording to 1.11.2 (`run.sh:891`, `docs/streams.md:2823-2825`); tests for `report.py`.
- [ ] Lot 4 -- the local release run (IV1): `run.sh` with no skip on the larger cpuset; regenerate the table from its log; record the results line, perf figures and the report in Implementation Notes.

**Acceptance Criteria:**
- Given the release candidate, when the full local suite runs, then every profile passes, `report.py --strict` passes and the committed table equals the generated one.
- Given the perf phase on the Phase 2 head, when it runs, then every Story 12.12 check passes against 1.11.2 and the upgrade measurement meets the decided criterion.
- Given a pre-existing harness file edited without a reviewed entry, when the release run checks it, then `12.8-iv3` fails naming the file.

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Verification

**Commands:**
- `python3 -m pytest tests-e2e-docker/perf/test_analyse.py` and the `report.py` tests -- expected: pass.
- `tests-e2e-docker/run.sh` (release run, no skip) -- expected: ALL E2E TESTS PASSED, L4 REPORT PASSED, table check passed.
