---
title: 'Story 12.18: Beyond-parity verification'
type: 'chore'
created: '2026-12-19'
status: 'in-review'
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

Line numbers below are anchors at the baseline commit `18133b1a`, written before implementation; the files have moved since.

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
- [x] Lot 1 `tests-e2e-docker/perf/**`, `docker-compose.perf.yml` -- baseline 1.11.2 everywhere, labels and prose; hot-upgrade-capable perf node (non-PID-1 lorica, shared binary, pubkey, signer); a `tcp-upgrade` measurement with checksummed streams across a signed upgrade; `analyse.py` judges it per the decided criterion; `test_analyse.py` covers it.
- [x] Lot 2 every smoke script, `run-tests.sh`, `l4/run-l4.sh`, `perf/run-perf.sh`, `helpers.sh` -- one final `E2E-RESULT <profile> <passed> <failed>` line from the script's own counters.
- [x] Lot 3 `report.py`, `run.sh`, `CONTRIBUTING.md` -- generate the table from the log (`--contributing-table`), check it in the strict release run; add `adcs`, `streams`, `streams-single`; the unchanged check with its committed reviewed-entries file, `12.8-iv3` to `full`; wording to 1.11.2 (`run.sh:891`, `docs/streams.md:2823-2825`); tests for `report.py`.
- [ ] Lot 4 -- the local release run (IV1): `run.sh` with no skip on the larger cpuset; regenerate the table from its log; record the results line, perf figures and the report in Implementation Notes.

**Acceptance Criteria:**
- Given the release candidate, when the full local suite runs, then every profile passes, `report.py --strict` passes and the committed table equals the generated one.
- Given the perf phase on the Phase 2 head, when it runs, then every Story 12.12 check passes against 1.11.2 and the upgrade measurement meets the decided criterion.
- Given a pre-existing harness file edited without a reviewed entry, when the release run checks it, then `12.8-iv3` fails naming the file.

## Implementation Notes

**2026-12-19, Lot 1 (perf).** Baseline 1.11.2 in `NFR1_BASELINE` and the compose build arg and tag (still held equal by `test_analyse.py`); the NFR1 labels say "this build" instead of a version, and a test refuses any release number in a label but the baseline's. `entrypoint-perf.sh` no longer `exec`s Lorica: a sleeping shell is PID 1 and leaves on `docker stop`, so a replaced supervisor can exit; with `PERF_UPGRADE_DIR` (perf-lorica only) it publishes the running binary on a volume the client mounts read-only at `/upgrade`. The signing key is made in the client, its public half written beside the binary, and `upgrade_signing_pubkey_path` set through `PUT /api/v1/settings`, which does accept it (the hot-upgrade entrypoint's comment saying otherwise, and its sqlite3 seed, predate that). The new measurement `tcp-upgrade` runs last, as `measure tcp-upgrade run_upgrade gated "$PERF_REPS" lorica`: per run, `UPGRADE_CONNECTIONS_PER_WORKER` x workers unpaced connections through a TCP stream to `transfer_check.py backends` on perf-backend, driven by `perf/upgrade_traffic.py load`, which imports `transfer_check.py` unchanged and counts what its `Verifier` checks per 0.1 s tick; after `UPGRADE_STEADY_S`, `upgrade_traffic.py upgrade` waits for the preview to count every connection eligible, posts the signed binary, and waits until the new supervisor holds the replaced generation's drain report and names no previous generation; the load stops `UPGRADE_AFTER_S` later. Gate (`tcp-upgrade-transfer`, owner decision of this date): on every upgrade, warm-up included, checker PASS with every connection verified, preview established = eligible = N with none draining, upload 200, report for this new pid with `transfer.applied`, the stream's transferred N, closed 0, finished 0; conclusive at `MIN_REPS` parsed upgrades, and one failed upgrade in any attempt fails it. Figures (reported, median over the measured upgrades): the lowest one-second window overlapping the upgrade window and the mean over it, each over the steady state (from `STEADY_SKIP_S` after the load started to the post); the upgrade window runs from the post to the settle, so it holds the upload's verification and staging too. Beside them, per run: the steady state's own lowest second (the noise floor) and the mean after the settle. The client's checker is Python, so the steady rate is the checker's ceiling, not Lorica's: the figures are ratios against it, not throughput claims. `run-perf.sh` ends with `E2E-RESULT perf <passed> <failed>` over the gated checks (`analyse.py counts`); a harness error writes no report and no line. Verified: `python3 -m pytest perf/test_analyse.py perf/test_upgrade_traffic.py` in `python:3-slim`, 53 passed; the latter runs the load against the real checker over loopback and the upgrade against a stand-in API. The Docker runs are in the next paragraph.

**2026-12-20, Lot 1 (perf), runs.** All runs use `PERF_LAYOUT=large`; the figures below come from each run's `results/perf-<stamp>.json`. (1) `perf-20261219T211754Z`, `tcp-upgrade` alone: 6 upgrades (warm-up included), each 16 of 16 connections verified and reported transferred 16, closed 0, finished 0, `transfer.applied`; settled 2.6 to 2.7 s after the post; lowest second median 0.998, mean median 1.04. (2) `perf-20261219T212046Z`, the full phase on `c55c7818`, `E2E-RESULT perf 8 3`, no foreign container: PASS for both TCP throughputs (up 0.979, down 1.00) and CPU per GiB (up 1.02, down 1.00), each on attempt 2 after an attempt with a one-worker nginx run, connect p99 1.02 [0.936, 1.137], UDP hold 5 of 5, NFR1 HTTP rps 0.976 (no stream) and 0.987 (idle stream); INCONCLUSIVE NFR1 HTTP p99 0.99 [0.882, 1.072] and 0.98 [0.856, 1.092], whose intervals cross the threshold (the Story 12.12 rule: a complete p99 attempt is not re-run, the release waits on an owner decision); FAIL `tcp-upgrade-transfer`, rep 5: one connection `unexpected_close`, "EOF from the proxy before the client's FIN", while the node reported 16 transferred. (3) `perf-20261219T230312Z`, `tcp-upgrade` with 20 reps, cut short by a shutdown after 2: rep 1 reproduced it, and the per-run evidence added in `434735d7` settled it. The failed connection's node rows show every byte crossing: the stream log's upload is the client's sent count plus the 28-byte checker header, its download the client's verified count plus the 48-byte trailer, the same offsets as the 15 verified connections; its end reason is `client_close`, so the client's FIN reached the node before the backend's FIN was passed on; it ended 0.179 s after the stop, among the others (0.085 to 0.265 s), not at the upgrade. The checker set `fin_sent` after `shutdown(SHUT_WR)`, and its writer thread, waiting to get the GIL back from that call behind 16 busy readers, could be overtaken by the whole FIN, tail, trailer and EOF round trip. Harness race, not a transfer defect: `fin_sent` is now set before the shutdown (`05c4fb14`). (4) `perf-20261220T074630Z`, the full phase on `05c4fb14`, `E2E-RESULT perf 0 11`: every gated check INCONCLUSIVE (environment), as the guard requires, since containers of another project ran during the phase (`recursing_gagarin` at the start of `nfr1-https-rps`, a `tabellarius-s2-pages:local` container from 09:23:45 to 09:28:33 UTC, across `tcp-upgrade`). The NFR1 HTTP p99 attempt shows that load: arms of every kind took isolated p99s of 35 to 356 ms where the rest sit near 2 ms, so 8.59 [0.110, 56.5] and 7.50 [0.140, 42.0] say nothing of Lorica. TCP up throughput read 0.897 against a 0.9 floor with both arms about 20 % below run (2) (Lorica 36.3, nginx 40.5); the guard saw nothing at either attempt's start, but it samples only there and the daemon's event history no longer reaches that hour, so this is not a measurement either. Upgrade gate, contended as it was: 6 of 6 upgrades with 16 of 16 connections verified, transferred 16, closed 0, finished 0, `transfer.applied`, 2 worker pairs committed; settled 2.9 to 3.7 s after the post (upload 0.39 to 1.25 s); lowest second median 0.974 (lowest 0.950), mean median 1.05 (lowest 1.02). Across the four runs, 0 upgrades dropped, reset or corrupted a connection. Open: a full run on an idle machine, for the verdicts of record and the NFR1 HTTP p99 question.

**2026-12-19, Lots 2 and 3.** Every runner ends on `E2E-RESULT <profile> <passed> <failed>` from its own `PASS`/`FAIL` counters: `helpers.sh` `e2e_result_line`, called by `print_results` and after the own summary of acme, ai-bot, bot (both exits), capture, capture-workers, geoip, log-sinks, log-sinks-workers, otel, rdns and `run-tests.sh`; `l4/run-l4.sh` prints one per profile (scenarios passed and failed, a node that never became ready counted as one failure); `perf/run-perf.sh` is Lot 1's. The profile is not the script's to choose: `announce_profile` in `run.sh` sets `E2E_PROFILE` and every `docker compose run` of a runner passes it with `-e`, so the name is literally the one announced; a run outside `run.sh` prints `unannounced`. Decision: a phase with its own runner announces its own profile, so the cluster profile's later runners became `cluster-restart`, `automation`, `cluster-mcp` and `cluster-revocation` (no registry row prints from them, checked), and `run.sh` announces `perf` before the performance phase. `run-proxy-protocol-smoke.sh` prints no result line (L4-SCENARIO only). `report.py` reads the result lines with the marker before each and always fails a line under another profile, a line counting a failure, and a profile that ran and printed none (`suite` exempt, `REGISTRY_ONLY_PROFILES`). With `--contributing` it takes each profile's description from the table between the `e2e-profile-table` markers of `CONTRIBUTING.md`; `--contributing-table <out>` writes the file back with the Profile and Assertions columns regenerated in run order (`a + b` for a profile with several runners); with `--strict` a difference fails. The release run passes all three and writes `results/CONTRIBUTING.md`; for that the report moved after the performance phase (it no longer gates whether perf runs; a phase failure still does), and CI's union report, which passes no `--contributing`, is unchanged. The "unchanged" check is `test-runner/l4/unchanged.py`: it hashes, CRLF read as LF, every file of `l4/unchanged/reference.tsv` and passes a difference only on a `l4/unchanged/reviewed.tsv` entry with the current hash and a reason; stale, needless, unknown, reasonless and duplicate entries fail, a deleted file needs `absent`. The reference is committed because the runner has no `.git`; `l4/unchanged/make_reference.py` writes it from `git cat-file blob v1.11.2:<path>` (`--check` compares). Scope decision: every v1.11.2 file of `tests-e2e-docker/` except what no pre-existing phase reads (`l4/`, `perf/`, `perf-tools/`, the L4 and perf compose files, `entrypoint-streams*.sh`, `report.py` and its tests), listed with reasons in the generator and in the reference's header; files added since the tag are not compared, as a new file reaches an old phase only through an old file that changed to use it. `run.sh` runs it under `suite` in the report's image (`l4-report`, now mounting `tests-e2e-docker/` read-only as `/harness` and `CONTRIBUTING.md`), and `12.8-iv3` is `full`. At writing, 88 files compared, 17 differ, each reviewed: the Story 12.13 and 12.16 hot-upgrade changes (compose, entrypoint, smoke, baseline default), `run.sh`, `helpers.sh` and the eleven own-summary runners of Lot 2. The committed table's figures come from the latest runs available (2026-12-12 full run, 2026-12-19 default, hot-upgrade and L4 runs; `perf` assumed), not from a run with result lines: Lot 4 regenerates it. Tests: `test_report.py` and `test_unchanged.py`, 69 cases, pass in `python:3-slim`.

## Spec Change Log

## Review Triage Log

Step-04 review, 2026-12-20, of `git diff 18133b1a..7f690dfd` plus the audit commits up to `779390cb`, restricted to `tests-e2e-docker`, `CONTRIBUTING.md` and `.gitignore` (Lots 1 to 3; Lot 4 adds notes and the regenerated table only). Layers: blind (B*), edge cases (E*), verification gap (V*).

- V1/B1/E1/E2, medium, patch: the `test-runner/run-tests.sh` entry of `reviewed.tsv` went stale when `f416f6e0` moved an assertion from 400 to 422, and its reason said no assertion changed; `unchanged.py` on HEAD prints 12.8-iv3 FAIL, so the release run would fail hours in. Refresh the entry with a true reason, and add a host-runnable test of the committed tables against the real tree.
- B6, medium, patch: none of the host-runnable harness tests runs in CI, which is how V1 went unseen. A CI step runs them.
- B2/E4/E5/E6, medium, patch: `--perf-advisory` on a run that is not `--only-perf` fails the report on a non-PASS perf verdict (also with `LAYOUT=none`), against run.sh's own contract. Verified in `report.py` `check_results` and `run-perf.sh` `report()`.
- B4/E7, medium, patch: a measured upgrade whose output did not parse is left out of the gate's failures, so a clean later attempt can PASS. Fail closed.
- E8, medium, patch: an `http.client.HTTPException` during the handover escapes the upgrade tool; with E7 fixed it would read as a FAIL of Lorica. Caught like OSError.
- B3, low, patch: a loader that overran its wait is never stopped and can write the next rep's file. Killed, per-rep path.
- B9, low, patch: the reported throughput figures include upgrades that lost connections and may come from another attempt than the gate's.
- E9, low, patch: `"streams": null` in a drain report raises outside the caught set; a direct `or {}`.
- B8/E11, low, patch: both proxies now run under a shell wrapper, so a crashed lorica leaves its container up; `exec` when no upgrade dir, and the wrapper ends with lorica.
- B5, low, patch: `unchanged.py`'s docstring reason for not comparing new files is inaccurate for `transfer_check.py`, reached by the pre-existing hot-upgrade profile through a reviewed call site. Docstring corrected; the check itself holds, since new files carry new assertions only.
- E3, medium, patch: the `perf` row of the CONTRIBUTING table says 12 where the phase counts 11 gated checks; the strict run would fail on it.
- B10/B11, low, patch: the CONTRIBUTING text implies the PROXY protocol sub-runner's assertions are in the geoip and workers counts (it runs as a child whose counts never reach the parent), and understates what fails the release run.
- B13, low, patch: the documented command for `test_upgrade_traffic.py` pip-installs pytest for a stdlib unittest file.
- B7, false: the `fin_sent` reorder in `transfer_check.py` does not mask a failed `shutdown`: the writer records the `OSError` in `writer_out["error"]`, which the connection reports as `reset` regardless of `fin_sent`.
- B12, low, rejected: `unchanged.py` raising on a missing table is met only when someone deletes a committed file, and the run already reports the scenario as not run; handling it adds a branch.
- E10, low, rejected: `upgrade.json` not being an object needs a broken upgrade tool of our own; the guard would cover an unreachable state.

## Verification

**Commands:**
- `python3 -m pytest tests-e2e-docker/perf/test_analyse.py` and the `report.py` tests -- expected: pass.
- `tests-e2e-docker/run.sh` (release run, no skip) -- expected: ALL E2E TESTS PASSED, L4 REPORT PASSED, table check passed.
