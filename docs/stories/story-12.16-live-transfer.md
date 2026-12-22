---
title: 'Story 12.16: Live transfer across hot upgrades'
type: 'feature'
created: '2026-12-13'
status: 'done'
baseline_commit: 'fb8c3a988b26ea06c267d27828c6ef8495600279'
route: 'dispatch'
review_loop_iteration: 1
context:
  - '{project-root}/docs/stories/epic-12-context.md'
  - '{project-root}/docs/prd/epic-12-v1.11.0.md'
  - '{project-root}/docs/stories/story-12.15-protocol-detection.md'
---

# Story 12.16: Live Transfer Across Hot Upgrades

**Epic:** [Epic 12 - TCP and UDP Stream Proxying (v1.11.0 and v1.12.0)](../prd/epic-12-v1.11.0.md)
**Author:** Romain G.
**Depends on:** Story 12.11 (the drain a connection falls back to, the UDP slot handover of its D-e), Story 12.3 (the forwarding loop), Story 12.5 (UDP sessions), Story 12.15 (the detection result that crosses).
**Blocks:** Story 12.18 (throughput during a live-transfer upgrade).

As an operator, I want an upgrade to hand my SSH connections and UDP sessions to the new binary, so that an upgrade stops being a maintenance window for them. The PRD's ACs #1 to #11 and IV1 to IV5 (`docs/prd/epic-12-v1.11.0.md`, "Story 12.16", as amended 2026-12-12) are the contract; the spike outcome kept at the end of this file is their evidence.

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A hot upgrade today drains every stream connection: the old generation stops reading, closes its UDP sessions' reads, and cuts whatever outlives `worker_drain_timeout_s` with `drained_by_upgrade`. An SSH session, a database connection or a DNS/VPN session therefore breaks or reconnects at every upgrade, which no competitor avoids either.

**Approach:** In workers mode, old worker slot `k` hands its eligible established TCP connections (both sockets, parked at once with the bytes its two forwarding buffers hold) and its UDP sessions (upstream socket, datagrams in hand) to new worker slot `k` over a dedicated transfer channel with `SCM_RIGHTS`, under the spike's READY / COMMIT / COMMITTED protocol, per item all-or-fallback: what does not transfer stays with the old generation and drains exactly as in 1.11.x. A switch turns the whole mechanism off.

## Boundaries & Constraints

**Always:**
- Eligible: a stream for which `Stream::drains_on_upgrade()` is false (no TLS termination, no upstream TLS), workers mode, transfer switched on. Eligible TCP connection: in the forwarding phase (backend connected, `Forwarder` running). Not eligible, drain as today: PROXY-header, ClientHello or detection read, backend connect in flight, accept in flight. Eligible UDP session: open (upstream socket connected); a session still opening drains.
- Park at once (AC #2 as amended): a connection parks by a per-connection compare-and-swap (`PARK_REQ -> PARKED` against `PARK_REQ -> DRAIN` at the deadline, one winner), deregisters its sockets from the old runtime before they leave, and carries the unwritten part of each direction's buffer (at most `MAX_HELD_BYTES` per direction, the larger of `FORWARD_BUFFER_SIZE` and `CLIENTHELLO_BUFFER`, so a connection still replaying a ClientHello or still classified for a PROXY signature transfers too; amended 2026-12-18 with the owner). The new generation writes held bytes first, per direction, before reading anything new. No quiesce wait.
- State that crosses (AC #3): stream id, bind generation, backend id and address, the full `ConnectionRecord` (client from an accepted PROXY header, peer, `detected_protocol`, attempts, cumulative byte and datagram counters, accepted and connected times), each direction's state (reading, closed, held bytes), the idle and total-duration deadlines and last activity as absolute `CLOCK_MONOTONIC` values, the bandwidth buckets' state, the hop count. `duration_ms` keeps meaning accepted to end.
- Caps (AC #3, audit reading adopted): the new worker admits a transferred connection in its own caps region (stream, source and backend slot) without charging a new open to the per-source rate, before it answers READY for it; the old permit is released only after COMMITTED. An item the new side cannot admit or adopt is refused in READY and stays with the old generation, which resumes and drains it. Drained remainders keep the up-to-twice-the-caps window; threat-model residual risk #19 names the fresh per-source rate burst each upgrade grants.
- Protocol, per old/new worker pair: the new side sends HELLO; the old side parks, sends one message per item then END with the counts; the new side adopts without forwarding and answers READY listing refused items; the old side sends COMMIT; the new side answers COMMITTED and only then forwards. No READY within `transfer_timeout`, or EOF before COMMITTED: the old side sends ABORT, resumes every parked item and drains it (the new side provably never forwarded). On ABORT the new side closes the descriptors it received, never `shutdown`s them. A bare EOF after READY is a commit on the new side (the old side sends ABORT before it ever resumes). The old side keeps its descriptors until it reads COMMITTED.
- Channel: one `SOCK_SEQPACKET` socketpair per slot, brokered by the supervisors: the old supervisor creates them, hands one end to each old worker over `stream_ctl` (supervisor to worker, the direction that exists), and serves the other ends on a separate `upgrade/xfer.sock` (0600, in the 0700 directory), never in the `lorica-fds/2` table (a 1.11.x receiver files unknown keys as HTTP listeners). The new supervisor pulls them and hands end `k` to new worker `k`. A new generation that never pulls (1.11.x, or worker counts that differ) means no transfer: everything drains as today, with no wait. Frames are typed and length-checked against a named maximum (state plus two forwarding buffers for a connection, state plus the datagrams in hand for a session), at most two fds per frame, stop-and-wait per frame.
- UDP (AC #5, #9, #10): the old worker stops reading a slot socket before it snapshots the sessions on it; datagrams it read but did not forward travel in the session's message (bounded by a named count and byte cap), and the new worker forwards them before it reads the slot. New worker `k` holds its slot sockets of a transferring stream unread until its transfer ends (commit, abort or timeout): this replaces Story 12.11 D-e's overlap for transferring streams. Slot sockets get an explicit `SO_RCVBUF` (named constant, the kernel clamps it to `net.core.rmem_max`; the effective size is read back and reported) and `SO_RXQ_OVFL`; overflow is counted per stream. A session refused in READY stays with the old worker; the new worker forwards that client's datagrams to it over the same channel through a bounded queue whose drops are counted, until the session ends or the old drain ends; it never opens a second backend session for that client. The upstream socket moves, so the backend sees one 4-tuple.
- Events and accounting (AC #6): the old generation writes a `Transferred` stream log row (`StreamLogEntryKind::Transferred`) per transferred item; only the generation that ends it writes the one `Ended` row, with cumulative counters. Metrics count only what each generation forwarded. `Transferred` rows never count as ends in SLA, metrics or end-reason filters.
- Preview and report (AC #7, #11): the preview splits each stream's `established` into eligible for transfer and draining (TLS, pending reads), says whether transfer applies, and `UpgradePolicy` gains `transfer` for an eligible stream when the switch is on. The report gains `transferred` in `StreamDrainCounts` (`#[serde(default)]`, so 1.12 reads a 1.11.2 report and 1.11.2 ignores the field) and as an `outcome` of `lorica_hot_upgrade_stream_connections_total`, plus whether transfer applied, and is served by the management API beside the preview, the CLI and the dashboard upgrade tab.
- Rollback and mixed versions: an upgrade from 1.11.x to 1.12.0 and a hot rollback from 1.12.0 to 1.11.2 drain as today (the 1.11.x side has no transfer channel); new settings keys are ignored by 1.11.2's settings reader; no migration, no canonical format bump (format 4 gains the settings fields).
- Never change file status flags or socket options on a socket being transferred; UDP sends on adopted sockets stay `sendmsg`/`send` syscalls.
- The switch (AC #11, owner decision 2026-12-13: both levels). Two replicated global settings beside `worker_drain_timeout_s`: `stream_transfer_on_upgrade` (default true, the node-wide kill switch) and `stream_transfer_timeout_ms` (default 1000, 100 to 10000, the bound on each step of the old side's protocol: HELLO, park, items, READY, COMMITTED; at worst `STREAM_TRANSFER_STEPS` times the setting per worker pair, and one step fewer of pause for a parked connection; amended 2026-12-18 with the owner). A per-stream `transfer_on_upgrade` (default true) lets one stream keep draining (a sensitive stream during the first upgrades with transfer, or long-lived connections that must reconnect to pick up new backends or weights). Transfer applies to a stream only when both are on and the stream is eligible; the preview and the report name which of the three decided. The per-stream field is stored in an additive column (migration 90 since 1.11.3 was merged in, a `REPLAYED` step, `NOT NULL DEFAULT 1`, which a 1.11.2 binary ignores and whose inserts keep the default), rides canonical format 4 with a serde default of true, and is accepted on any stream; on a stream that drains on upgrade it has no effect, which the API description says and the dashboard shows by hiding the toggle.

**Never:**
- No transfer of TLS-terminated or TLS-originating streams (D8), of pending reads, or in single-process mode (no handoff exists there; the docs say so).
- No connection served by both generations or by neither; no second backend session for a client the old generation still holds.
- No quiesce wait, no `shutdown(2)` on a received or about-to-be-resumed socket, no fds through the `lorica-fds/2` table, no new dependency.
- No handover of a worker the supervisor restarts after it exited (AC #5 as amended: nothing remains to hand over).

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| SSH across upgrade | interactive SSH through a TCP stream, upgrade 1.12 to 1.12 | session stays interactive; one `Transferred` row, one `Ended` row with cumulative bytes | N/A |
| Held bytes | backend slow, 16 KiB unwritten per direction at park | new worker writes them first; checksums equal at both ends | N/A |
| Half-closed | client sent FIN, backend still sending | direction states cross; connection ends normally on the new side | N/A |
| TLS stream | terminate or upstream TLS | drains, `drained_by_upgrade`; preview counts it draining | N/A |
| Pending read | connection in ClientHello or detection read | drains | N/A |
| New side slow | no READY within `transfer_timeout` | ABORT; old resumes, drains; new closes without shutdown | counted as drained |
| Item refused | new region cannot admit one connection | that item stays old and drains; others transfer | per-item |
| New side dies after READY | EOF before COMMITTED, old saw no COMMITTED | old kills the decision: ABORT path, resume and drain | N/A |
| Old dies after READY | new sees bare EOF | new forwards (presumed commit) | N/A |
| DNS session | live UDP session, upgrade | same backend source port after; datagrams in hand forwarded first | overflow counted |
| UDP refused | session refused in READY | new worker forwards its datagrams to the old worker; replies reach the client; no second backend session | queue drops counted |
| Switch off | `stream_transfer_on_upgrade` false | every connection drains `drained_by_upgrade`, as 1.11.0; preview and report say transfer off | N/A |
| Stream opt-out | global on, one stream `transfer_on_upgrade` false | that stream drains, the others transfer; preview names the stream setting | N/A |
| 1.11.2 to 1.12 or back | mixed generations | drains as today, no wait | N/A |
| Worker count differs | new generation started with another count | no transfer, drains | N/A |

</frozen-after-approval>

## Code Map

- `lorica-config/src/models/stream.rs` -- `UpgradePolicy` (:489, gains `Transfer`), `drains_on_upgrade` (:1566, eligibility, "reserved for excluding streams from transfer"), `upgrade_policy` (:1579, gets the switch as input), the `Stream` struct (the per-stream `transfer_on_upgrade`). `lorica-config/src/store/{mod.rs (`REPLAYED`: migration 90, 89 until the 1.11.3 merge-back), streams.rs (`row_to_stream`, insert and update columns)}`.
- `lorica-config/src/models/settings.rs`, `lorica-config/src/store/settings.rs` (key arms :132; unknown keys ignored :500, so 1.11.2 tolerates new keys), `lorica-config/src/canonical.rs` (`CanonicalGlobalSettings` :416 pattern with serde default, shape digest) -- the switch and the timeout.
- `lorica-stream/src/tcp/forward.rs` -- `Direction` states `Reading/Classifying/Writing{filled,written}/Closed` (:61), one buffer each (:133), `poll_step` (:221), `at_quiesce_point` (:528, doc :32-38 names the park point), `run` (:556, cancel-safe, selects the close watch :581), `close()` = `shutdown(Both)` (:620): never on a parked or received socket. `FORWARD_BUFFER_SIZE` 16 KiB (`tcp/mod.rs:39`); bandwidth buckets `tcp/bandwidth.rs`.
- `lorica-stream/src/tcp/engine.rs` -- `serve` (:383), `Live{client,conn}` (:246), `connect_and_forward` (:1077), `Connected{.., socket: Upstream, backend_slot}` (`connect.rs:232`, `Upstream::Plain` only is eligible), the copy of bytes into the record (:1200), the close sequence (:464-475). Adoption builds a `Forwarder` from received sockets and state, bypassing accept, PROXY, detection and connect.
- `lorica-stream/src/tracker.rs` -- `ConnectionTracker` (:150, the registry of live connections, holds no sockets), `closed()` watch of `Option<StreamEndReason>` (:431): park needs its own signal beside it; `drain_all`/`close_expired` (:266) for the fallback.
- `lorica-stream/src/handler.rs` -- `ConnectionRecord` (:162, doc says this story carries it), `StreamLogKey::of` (:382, exhaustive).
- `lorica-stream/src/admission.rs` -- `admit_connection` (:275: `charge_open`, `admit_stream`, `admit_source`), `ended` (:493); `lorica-shmem/src/stream_caps.rs` (regions per generation :81, `StreamPermit` doc :1350 allows re-admitting before the old permit drops, `end_pending` :1436, `Drop` :1457); `caps.rs` `CapsRegistry` (:102).
- `lorica-stream/src/udp/engine.rs` -- session table (:144, key `{bind_gen, local, client}` `session.rs:56`), session task (:407/:410), upstream socket in an `Arc` (:837-863, `SO_RCVBUF` 32 KiB :844), idle end and `DrainedByUpgrade` (:692/:801), end (:488-509); `udp/session.rs` `sendmsg` (:511); receive loop `listener.rs:266`.
- `lorica-stream/src/runtime.rs` -- `quiesce` (:810) and `stop_binding`, upgrade quiesce semantics (:57-66), `quiesce_end_reason` (:149), `reap` (:910): the old side's resume-then-drain path.
- `lorica-stream/src/counters.rs` and `lorica-command/src/messages.rs` (`MetricsReport`, last prost tag 27) -- new per-stream gauges/counters (eligible connections, slot overflow, forward drops), through `lorica/src/stream_report.rs` and `lorica-api/src/stream_metrics.rs`.
- `lorica-worker/src/stream_ctl.rs` (`StreamCtlMsg`, `QuiesceReason` :171, `MAX_FDS`, `send_with`/`recv_msg` carry fds both ways), `fd_passing.rs` (`PAYLOAD_BUF_SIZE` 8192, `recv_with_rights`), `stream_sockets.rs:224` (slot socket options) -- a new `stream_ctl` message hands a worker its transfer channel end; the transfer channel itself is a new module (e.g. `lorica-worker/src/transfer.rs`).
- `lorica/src/startup/hot_upgrade.rs` -- `run_old_side_handoff` (:831), `serve_listener_fds_blocking` (:471), key classification (:547-620, unknown keys filed as HTTP listeners by 1.11.x: why `xfer.sock` is separate), `StreamDrainCounts` (:974), `DrainReport` (:984), `write_drain_report` (:1006), `record_drain_report` (:1099). `lorica/src/startup/supervisor.rs` -- new side `pull_inherited_listeners` (:140), `adopt_inherited_udp` (:1155), `after_commit` attaches (:1593), `handshake_ready_with_old` (:1609), old side `HandoffDecision::Drain` (:1792), `receive_drain_report` (:1963). `lorica/src/startup/stream_plane/{handoff.rs (take_inherited_udp :113), handle.rs (drain_for_upgrade :336), quiesce.rs (quiesce_for_upgrade :254, UpgradeDrainReports :148)}`, `lorica/src/startup/drain.rs` (`arm_worker_drain` :264). `lorica/src/metrics.rs` (:2492-2538 outcome labels).
- `lorica/src/stream_log.rs` (`StreamLogObserver` :167/:182) and `lorica-api/src/stream_logs.rs` (`StreamLogEntryKind` :58, `ALL` :68, filters :955-963) -- the `Transferred` kind on API, automation (`automation/read.rs:965`), MCP (`lorica-mcp/src/tools.rs:1231`).
- `lorica-api/src/upgrade.rs` -- `UpgradePreview` (:141), `UpgradePreviewStream` (:169), `upgrade_preview` (:200, `established` :218), handler (:247), route `server.rs:1277` (SuperAdmin): add the split and a report endpoint beside it. `lorica/src/cli.rs` `--preview` (:266, render :1357). `lorica-api/src/settings.rs` (:290, :726) for the settings.
- Dashboard -- `components/settings-tabs/BinaryUpgradeTab.svelte` (preview table, report), `GlobalConfigTab.svelte` and `lib/settings-form.ts` (the settings), `lib/api.ts`, stream log kind filter, tests beside each.
- Tests to extend: `lorica-stream/tests/runtime.rs:1039`, `tcp_engine.rs:1330`, `udp_engine.rs:1531`, `lorica-worker/tests/stream_ctl.rs`, `hot_upgrade.rs` unit tests (:1127 on).
- E2E -- `tests-e2e-docker/test-runner/run-hot-upgrade-smoke.sh` (stream section :406-879, `k_ok/k_fail/k_line` :456-474, rollback :881-1108 runs last), `docker-compose.yml` `lorica-hot-upgrade` (:729, `--workers 2`), `hot-upgrade-smoke` (:755), `ssh-backend` (:788), `hot-upgrade-l4-backends` (:800, `udp_hold.py`, `tcp_backend.py`), no DNS backend and no `NET_ADMIN` in this profile today; runner image has iproute2. Spike traffic code to port: `spikes/12.16-live-transfer/src/util.rs` (`ByteStream`, `Fnv`, `Verifier`), `harness.rs` clients and backends.
- Docs -- `docs/hot-upgrade.md` (:11-13, :98-124, preview :171, report :196, rollback :281), `docs/streams.md` (:1373, :1517, :1743, :2183, :2238), `docs/security/threat-model.md:358` (#19), `docs/architecture/data-models-and-schema-changes.md`, `docs/mcp.md`, `docs/automation.md`, `COMPARISON.md`, `CHANGELOG.md`.

## Tasks & Acceptance

**Execution:**
- [x] Lot 1 (cargo, first): the two global settings (store, model, canonical with serde defaults, API, OpenAPI, validation), the per-stream `transfer_on_upgrade` (model, migration 89, store tests including a row written as 1.11.2 writes it, canonical shape digest, stream API requests and response, OpenAPI, `AUTOMATION_READ_FIELD_NAMES`), `UpgradePolicy::Transfer` and `upgrade_policy` taking the switch, `StreamLogEntryKind::Transferred` with its `ALL` lists and filters, `StreamDrainCounts.transferred` with `#[serde(default)]` and a round-trip test against a 1.11.2-shaped report, every compile fix the variants force.
- [x] Lot 2 (cargo, after 1): the engine in `lorica-stream`: the transfer wire format module (frames, named bounds, encode/decode unit tests including truncated and oversized frames), TCP park (CAS, deregister, held bytes, state snapshot) and adopt (admission without rate charge, `Forwarder` resumed with held bytes first), resume-and-drain on abort, close-without-shutdown for received sockets; UDP park (stop slot reads, snapshot, datagrams in hand) and adopt, held slot reads, refused-session forwarding queue, slot `SO_RCVBUF` and `SO_RXQ_OVFL`; counters. In-process tests: two runtimes in one test process over a socketpair, with byte checksums, per matrix row.
- [x] Lot 3 (cargo, after 2): the channel and orchestration: socketpair brokering through `stream_ctl` and `upgrade/xfer.sock`, the per-pair protocol driven from the old side's drain path before `quiesce_for_upgrade`, `transfer_timeout`, the new side's held slot sockets, drain report and metric outcome, preview split, report endpoint, CLI, fault-injection test hook (`cfg(test)` or a debug-only env read by the e2e image, never in release builds' defaults) for IV3.
- [x] Lot 4 (frontend + MCP + OpenAPI, after 3, parallel with 5): settings fields, the per-stream toggle in the stream form (shown for eligible streams only) and the drains-on-upgrade badge for an opted-out stream, MCP `lorica_streams` showing it, preview split and report in `BinaryUpgradeTab`, `Transferred` in the stream log filters, MCP and automation kinds, contract tests.
- [x] Lot 5 (docs, after 3).
- [x] Lot 6 (e2e, after 3): in the `hot-upgrade` profile: IV1 (interactive SSH across an upgrade), IV2 (a DNS backend and client, one backend source port), IV3 (forced transfer failure and forced UDP adoption failure through the test hook), IV4 (`NET_ADMIN` and `tc netem` loss and reordering, 50 consecutive upgrades, checksummed TCP both ways, UDP one source port per client, losses equal to counted overflow), IV5 (switch off drains `drained_by_upgrade`; a stream opted out drains while another transfers in the same upgrade); the existing hot rollback to 1.11.2 still drains; registry rows.

**Acceptance Criteria:**
- Given a TCP stream with an SSH session and a UDP stream with a DNS session, when the node hot-upgrades 1.12 to 1.12, then both continue with no reconnect, the backend sees one source port per client, and each has one `Transferred` row and, at its end, one `Ended` row with cumulative counters.
- Given 50 consecutive upgrades under netem loss and reordering, then no TCP byte is lost, duplicated or reordered in either direction, no UDP datagram is duplicated, and every UDP datagram lost is counted as overflow.
- Given a forced transfer failure, then the connection drains on the old generation and completes; given a forced UDP adoption failure, then the session keeps answering through the old generation with no second backend session.
- Given one stream with `transfer_on_upgrade` false beside a transferring one, when the node upgrades, then that stream's connections drain and the other's transfer.
- Given the switch off, or a hot rollback to 1.11.2, then every connection drains `drained_by_upgrade` and the preview and report say transfer did not apply.
- Given every gate (`cargo test --workspace`, clippy with `CARGO_BUILD_WARNINGS=deny` and `--features lorica/otel`, frontend gates, L4 and `hot-upgrade` e2e), then all are green at the story's end.

## Implementation Notes

**Lot 1 (2026-12-13, Romain G.).** The settings, the per-stream switch, the new words and the report field; no transfer happens yet.

- Global settings: `GlobalSettings.stream_transfer_on_upgrade` (serde default true) and `stream_transfer_timeout_ms` (default `DEFAULT_STREAM_TRANSFER_TIMEOUT_MS` 1000, bounds `STREAM_TRANSFER_TIMEOUT_MS_MIN`/`_MAX` 100 and 10000 as associated constants, mirrored in `validation::settings::bounds` and `SETTING_BOUNDS`, so `settings_schema()` publishes the integer bound). The store reads and writes both keys (a non-number timeout is `Corrupt`, as `worker_drain_timeout_s`). The switch is published in the schema as a boolean with its default. Both ride `CanonicalGlobalSettings` (format 4) with serde defaults equal to the shipped values, are routed in `every_global_setting_is_explicitly_routed`, and stay out of the automation admin-tier allowlist (not added: an agent turning transfer off fleet-wide is an operator decision). `PUT /api/v1/settings` takes both (`apply_plain`, `apply_ranged`).
- Per stream: `Stream.transfer_on_upgrade` (serde default true, `Stream::new` true), migration 90 (89 until the 1.11.3 merge-back, which turned `migrate_stream_transfer_on_upgrade` into a `Replayed::AddColumn` step; `INTEGER NOT NULL DEFAULT 1`), column 56 in `STREAM_COLUMNS`, written on insert (`?57`) and update (`?56`). Never refused and never reset by `validate` or `reset_for_shape`: accepted on UDP and on a stream that drains on upgrade. Create and update requests carry it through `EngineSettings` (absent on create is on, absent on update keeps it); `StreamResponse` mirrors it. Canonical shape digest updated with its paragraph.
- Policy: `UpgradePolicy::Transfer`; `Stream::upgrade_policy(node_transfers: bool)` answers `Transfer` when `transfers_on_upgrade(node_transfers)` (switch, stream setting, `!drains_on_upgrade()`), else the new `Stream::drain_policy()`, the 1.11 rule (`drain`, `relay_in_flight`, `close`, never `transfer`). The preview passes `stream_transfer_on_upgrade && handoff_available`, so single-process mode never previews `transfer`.
- Log kind: `StreamLogEntryKind::Transferred` (`"transferred"`, in `ALL`), `records_ends()`, and `StreamLogEntry::from_transfer(&ConnectionRecord)`, which keeps the record's counters and clears `end_reason` and `refusal_reason`. That empty end reason is what keeps a `transferred` row out of every `end_reason` and `refusal_reason` filter, locally and in the fleet fan-in alike (both filter on the column), so no SQL change was needed; a store test pins it against every end and refusal word.
- Report: `StreamDrainCounts.transferred` with `#[serde(default)]`; tests read a report shaped as 1.11.2 writes it, and read this release's report through 1.11.2's struct (no `deny_unknown_fields` there, checked against the `v1.11.2` tag).
- Forced edits outside Lot 1's files, both one-liners: `lorica-stream/src/runtime.rs` (the quiesce reads `drain_policy()` instead of `upgrade_policy()`, behaviour unchanged) and the two `StreamDrainCounts` literals in the tests of `lorica/src/startup/stream_plane/quiesce.rs` (`transferred: 0`).
- For Lots 2 and 3: the worker's drain must keep reading `drain_policy()` for what stays with the old generation; the transfer decision is `transfers_on_upgrade(node_transfers)` with `node_transfers` the switch as read at the handoff. Write the `transferred` row with `from_transfer` (its `timestamp` is `record.ended_at`, so set that to the handover instant) and never count it as an end in the SLA or metrics paths. `StreamDrainCounts.transferred` is never incremented yet; `HotUpgradeStreamOutcome` and the `lorica_hot_upgrade_stream_connections_total` `transferred` outcome are Lot 3's, as are the preview's split of `established` and which of the three switches decided. A stream update that only flips `transfer_on_upgrade` goes through the ordinary stream reload path; check in Lot 2 that it does not rebind or drain the stream.
- For Lot 4: the dashboard's `UpgradePolicy` type, the stream form toggle, the settings form fields, the stream log kind filter, the MCP `lorica_streams` summary and the automation kinds do not know the new words yet. The OpenAPI already documents `transfer_on_upgrade` (response, create, update), both settings, `transfer` in `UpgradePreviewStream.on_upgrade` (pinned by `the_published_upgrade_preview_names_exactly_the_fields_it_answers`) and the `transferred` entry.

**Lot 4a (2026-12-13, Romain G.).** The part of Lot 4 that reads Lot 1 only: the new settings, field, policy and log word on the dashboard, MCP and the automation document.

- Settings: `stream_transfer_on_upgrade` and `stream_transfer_timeout_ms` in `api.ts`, `settings-form.ts` (global section) and `GlobalConfigTab.svelte` under "Draining and streams", beside the drain timeout. The timeout's bounds and default and the switch's default are read from `GET /settings/schema` (new `settingsBooleanDefault` in `validators.ts`); nothing is stated before the schema loads.
- Stream form: `transfer_on_upgrade` is a scalar of a new "Hot upgrade" section of the Connection tab, on TCP and UDP. `fieldsFor` takes it on every shape (the server accepts it everywhere); the new `draftFields(draft)` drops it when `draftDrainsOnUpgrade(draft)`, which mirrors `Stream::drains_on_upgrade` from the draft's own fields (TLS mode `terminate`, or upstream TLS on a shape that takes it). The drawer and `buildBody` read `draftFields`, so a draining stream neither shows nor sends the toggle, and the section says why instead.
- Badge: the existing `drains_on_upgrade` badge also marks an eligible stream with `transfer_on_upgrade` false, suffixed "opted out" with its own help (`STREAM_OPTED_OUT_OF_TRANSFER`); a TLS stream keeps the plain badge whatever the setting. The badge's stale 1.11.0 help text is replaced.
- Words: `transfer` in `UpgradePolicy` and in the upgrade dialog's "On upgrade" column (`BinaryUpgradeTab.svelte`); `transferred` rows in `StreamLogView.svelte` as a blue "transferred" badge, not an end. The stream log has no entry-kind filter in the API or the UI, and its end-reason list is built from the rows' non-empty end reasons, so a `transferred` row offers no word there.
- MCP: `lorica_streams` names `transfer_on_upgrade` beside `drains_on_upgrade`; `lorica_stream_logs` names each `entry` kind. The tools enumerate no kinds as parameters, so nothing else moved.
- Automation: the read plane answers `PagedAnswer` with no field schema, so only the prose moved in `openapi-automation.yaml` (`/automation/v1/streams` and `/automation/v1/stream-logs`). Two contract tests in `lorica-api/tests/openapi_contract.rs` hold it: every `StreamLogEntryKind::ALL` word is named by the management `StreamLogEntry.entry`, the automation stream-log description and the MCP tool; every `*_on_upgrade` field of `StreamResponse` is named by the automation streams description and `lorica_streams`.
- For Lot 4b (after Lot 3): the preview's split of `established` into eligible and draining, and the switch that decided, in the upgrade dialog (the "Open connections drain for up to N seconds" sentence must then say what transfers); the report endpoint and its view in the upgrade tab, with `StreamDrainCounts.transferred` and whether transfer applied; `api.ts` types and vitest for both. None of their API exists yet, so none was guessed.

**Lot 2a (2026-12-17, Romain G.).** The wire format and the TCP half of the engine, in `lorica-stream` only; UDP is Lot 2b, the channel and the orchestration Lot 3.

- Wire format, `lorica-stream/src/transfer/frame.rs`: a frame is its type byte, a big-endian `u32` body length, then the body; one frame per `SOCK_SEQPACKET` message, so the length is checked, never used to split. Types `HELLO` (version `TRANSFER_PROTOCOL_VERSION`, worker slot), `TCP_CONNECTION` (2 fds, client then backend), `UDP_SESSION` (type 3 and 1 fd reserved; the decoder refuses it as `Reserved` until Lot 2b), `END` (TCP and UDP counts), `READY` (item count, then one bit per item, set when refused; padding bits refused), `COMMIT`, `COMMITTED`, `ABORT`. Items carry no id: an item is its index in send order. Named bounds: `MAX_TEXT_LEN` (one-byte length prefix), `MAX_ALPN_PROTOCOLS`, `MAX_HELD_BYTES` (= `FORWARD_BUFFER_SIZE`), `MAX_TRANSFER_ITEMS` (65,536), `MAX_FDS_PER_FRAME`, `MAX_TCP_STATE_LEN`, and `MAX_FRAME_LEN`, derived and pinned by a test against the largest connection frame (every text at its maximum, both directions holding a full buffer). `decode(bytes, fds)` checks the exact descriptor count per type and drops (closes, never shuts down) the descriptors of any frame it refuses. A record that does not fit (a text past 255 bytes, more ALPN protocols) cannot be encoded: that connection declines the park and drains.
- What crosses: the hop count, the whole `ConnectionRecord` with cumulative byte counts (the TLS record's mode as its word), the idle timeout, the total deadline and last activity as absolute `CLOCK_MONOTONIC` nanoseconds (`lorica_shmem::now_ns`, converted against tokio's `Instant` by delta, so tests must not pause tokio's clock), the side that ended first, and per direction its phase (`Reading`, `Writing(held bytes)`, `ShuttingDown`, `Closed`), its pending FIN and its bucket (rate, tokens as `f64` bits, last refill). `ended_at` and `end_reason` do not cross.
- Park (old side): each tracker entry carries an `Arc<ParkSignal>` beside its close watch, an `AtomicU8` moved by compare-and-swap only (`UNARMED`, `RUNNING`, `PARK_REQ`, `PARKED`, `DRAIN`, `ENDED`). Only `TcpEngine::forward_plain` arms it, the phase 4 loop of a connection whose client and backend sides are both plain sockets: every earlier phase, a terminated client and upstream TLS stay `UNARMED` and are never asked. `Forwarder::run_or_park` selects the park wake right after the tracker's close; the loop then encodes its frame first, declines (`PARK_REQ -> DRAIN`) when the state cannot cross (a client's first bytes not yet classified against a PROXY signature, more held bytes than one buffer from a replayed ClientHello, a record too large), otherwise claims (`PARK_REQ -> PARKED`), takes both sockets out with `into_std` (no `shutdown`, no flag or option touched) and hands a `ParkedTcp` to the requester, then waits for its decision. The requester moves `PARK_REQ -> DRAIN` at the deadline and, when that fails on `PARKED`, awaits the item: one winner. A resumed loop returns to its forwarder as it stood and never parks again in the generation.
- Adopt (new side): `Adoption::offer_tcp` registers the connection in the tracker under its carried `bind_gen` (inherited bindings keep theirs), refuses a stream the new table lacks or that would no longer forward plain TCP, registers both sockets with the stream runtime (`TcpStream::from_std` under the runtime's context, nothing else), then `StreamHandler::adopt` (default: refuse, `NoEngine`). The TCP engine checks the backend is still linked, admits with `AdmissionControl::admit_transferred` (stream cap then source cap on the record's client, in this generation's region, never pending, no open charged to either rate, no source judging), and claims the link's `max_active` slot. Any failure is a `TransferRefusal` and the item's index goes in `READY`. The adopted task waits on a `watch` until the whole transfer is committed or aborted; nothing is forwarded before. On commit it takes the gauges (`StreamStats::adopted`, `LinkStats::adopted`: active only, no accept, no connect, no latency), tells the selector (`BackendSelector::adopted`) and forwards through `Forwarder::resume`, which writes each direction's held bytes before reading anything new in it. It can park again (`hops` + 1).
- Resume and release: dropping a `ParkedTcp` undecided resumes it; `ParkedBatch::resume(refused)` and dropping (or `abort`ing) the batch resume, the upgrade quiesce then drains them as any connection that stayed. On commit each old task writes `ConnectionObserver::transferred(&record)` (counters cumulative, `ended_at` the batch's one handover instant), leaves the tracker counted in the new `UpgradeDrainCounts.transferred`, then gives back its permit, slot, gauges and selector count; the batch closes its descriptors without `shutdown`. Only the generation that ends a connection writes its end record, with cumulative counters; each generation's stream and link counters hold only what it forwarded. An aborted adoption drops its connections without a row: tokio deregisters and closes, never shuts down.
- API for Lot 3, all documented on the items: old side `StreamRuntimeHandle::park_for_transfer(node_transfers, wait) -> ParkedBatch` (async; runs on the stream runtime), then `ParkedBatch::items()` (`ParkedItem { index, stream_id, frame, fds: [BorrowedFd; 2] }`, send each frame with its two descriptors), `end_frame()`, `resume(&refused)` on `READY`, `commit().await` once `COMMITTED` is read (resolves when every task gave everything back, returns the count), `abort()` or drop. New side `StreamRuntimeHandle::adoption() -> Adoption` (sync; call it after the runtime has its table and caps), `transfer::decode`, `offer_tcp(state, fds)`, `refuse_item()` for a frame it cannot read, `ready_frame()`, `commit()` on `COMMIT` or a bare EOF after `READY`, `abort()` or drop. Lot 3 owns `HELLO`, the protocol version check, the socket I/O, `stream_transfer_timeout_ms` and the order "transfer, then `quiesce reason=upgrade`": the quiesce is what drains resumed and refused connections. `UpgradeDrainCounts.transferred` is counted but `send_drain_report` does not carry it yet: `DrainedEntry` (in `lorica-worker`) has no field for it, and `StreamDrainCounts.transferred` is Lot 3's. A production `ConnectionObserver::transferred` that writes the `Transferred` row (`StreamLogEntry::from_transfer`) is Lot 3's too; the default logs at debug.
- Forced edit outside `lorica-stream`: `BackendSelector::adopted` is a required method, so `lorica/src/stream_engine.rs` gains its three-line implementation (the least-connections count, no EWMA sample). A default no-op would have left `closed` decrementing a count `adopted` never incremented.
- Limits and residual risks: the selector's least-connections and EWMA state are per process, so the new generation's EWMA has no sample for a backend it only adopted connections to. A hairpin connection (Story 12.15) transfers its stream side only; its HTTP side stays in the old worker and drains with the HTTP plane. A failed `into_std` or `from_std` (deregistration or registration refused, not expected in practice) loses that socket and ends the connection `drained_by_upgrade` with a warning. A park request reaches only connections not already draining; a connection whose park is declined drains.
- Tests: frame unit tests (every type round-trips, every direction phase, the largest connection frame at the named maximum, every truncation, an oversized header per type, unknown and reserved types, wrong descriptor counts, trailing bytes, READY padding bits, held bytes outside a write); park signal and batch unit tests (the deadline against the claim, decline, wake, an undecided item resumes, a batch resumes what READY refused and commits the rest); the monotonic clock round trip; `flipping_transfer_on_upgrade_is_no_action` in `reconcile` (with the runtime's `refresh` draining only what `table.holds` drops, a flip neither rebinds nor drains). `lorica-stream/tests/transfer_tcp.rs` runs two stream runtimes in one process, the test playing the channel (frames through the codec, descriptors duplicated as `SCM_RIGHTS` does), checksums compared at both ends: commit with one `Transferred` and one cumulative end record and per-generation counters, held bytes in both directions, half-closed, ClientHello read not asked then drained, switch off, opt-out and TLS not asked then drained, an item the new region cannot admit stays and drains while the others transfer with no region past its cap, abort resumes then drains, total and idle deadlines crossing.
- For Lot 2b: `FrameType::UdpSession` (3, one descriptor) is reserved and `max_body_len` 0 until its body is defined; `Adoption` numbers items across kinds, so a UDP offer must count through `items` and `refused` the same way; `ParkedBatch::end_frame` writes `udp: 0`; `MAX_TRANSFER_ITEMS` bounds both kinds together; the tracker's `request_parks` asks only armed entries, which UDP sessions never are.

**Lot 2b (2026-12-18, Romain G.).** The UDP half of the engine, in `lorica-stream`, plus the slot socket options in `lorica-worker/src/stream_sockets.rs`, and one more TCP rule.

- Wire format: `UDP_SESSION` (type 3, one descriptor, the upstream socket) carries a `UdpSessionState`: hops, the record (shared encoder with the TCP frame) with its cumulative datagram and byte counts, `reply_to` (the client as the slot socket reports it, IPv4-mapped on a dual-stack socket), `reply_from` (the source a wildcard slot answers from), `slot` (the slot socket's own address), the session's `taken` and `received` counts and `retired`, the idle timeout, total deadline and last activity as absolute `CLOCK_MONOTONIC` nanoseconds, then its datagrams in hand, bounded by `MAX_DATAGRAMS_IN_HAND` (16) and `MAX_IN_HAND_BYTES` (65,536). Two frames for the time after `COMMITTED`, no descriptor: `DATAGRAM` (type 9, a `UdpSessionKey` then a payload up to `MAX_DATAGRAM_LEN`, the receive buffer) and `SESSION_ENDED` (type 10, a key). `MAX_FRAME_LEN` is the largest of every type's bound; tests pin the largest session frame at its named maximum and run every truncation of the new types. `FrameError::Reserved` is gone.
- Park (old side): `park_for_transfer` first holds this worker's reads of the slot sockets of every UDP stream that transfers, then asks. An open session is armed in its serve loop; asked, it declines when not open or with its end decided, otherwise claims, takes its upstream socket out with `into_std` and hands a `ParkedUdp` over. An open session forwards each client datagram as it takes it, so it crosses with no datagram in hand in this engine; the frame field and the new side's ordering are there for an engine that holds some, and are tested with a crafted frame. A session still selecting its backend is not armed and drains. Items of both kinds share one generic `Parked<S>` and one `Decision<S>`; `ParkedItem` gains `protocol`, and its `fds` is now a `Vec<BorrowedFd>` (two for TCP, one for UDP); `end_frame` counts each kind. The batch holds the slot reads: drop or `abort` resumes them (the old generation reads again), `commit` keeps them stopped for the rest of the generation.
- Adopt (new side): `Adoption::offer_udp` finds this worker's handle on the slot socket the frame names (`SlotRegistry`, filled at `attach`, refusal `SlotGone`), registers the upstream socket as it came, then `DatagramHandler::adopt`: the UDP engine checks the backend is still linked, admits in this generation's region (stream and source session caps, nothing charged to any rate), claims the link's slot, and builds the session with its carried counts, its datagrams in hand queued as an opening session's, its key taken at once so a datagram of its client is never a new session's. On commit it sends the datagrams in hand, then serves as any session, and can park again; on abort it is forgotten without a row. `Adoption::commit` now returns `KeptSessions`.
- Held slot reads (AC #9): `StreamRuntimeHandle::hold_slot_reads() -> SlotReadHold` holds every UDP stream that transfers on an upgrade as each receive loop reads its stream's current snapshot, so streams attached later are held too; `release()` or drop resumes. A receive loop checks the holds before each read on the runtime's thread.
- Refused sessions (AC #10): a session refused after its frame was read stays with the old generation, which no longer reads its slot socket. After the commit the new generation's receive loops route its client's datagrams, before the engine, to `KeptSessions` (bounded by `FORWARD_QUEUE_DATAGRAMS`, 1,024; past it dropped and counted `forward_queue_full`), never to a backend. The caller sends each as `DATAGRAM`; the old side hands it to `StreamRuntimeHandle::inject_datagram`, which offers it to the kept session as if read from the slot (charged, bounded, forwarded on its own upstream socket) and answers `Injection::SessionGone` once no session of that key takes datagrams there; the caller answers `SESSION_ENDED` and the new side calls `KeptSessions::ended`, after which that client's next datagram opens a session on the new side. The datagram answered `SessionGone` is lost. A session refused unread (`refuse_item`) is not known by its key.
- Slot sockets: `bind_udp_group` asks `SO_RCVBUF` of `SLOT_RECEIVE_BUFFER` (4 MiB) and turns `SO_RXQ_OVFL` on, both before `bind`; nothing changes an option after a slot reaches a worker. `receive_buffer_size` reads back what is in force; the runtime logs it at each `attach` and warns when `net.core.rmem_max` clamped it. The receive loop reads every datagram with `recvmsg` and the overflow count it carries (the socket's drop count when the datagram was queued) and counts what it moved by since the first datagram that loop read as `slot_overflow`. Two new `DatagramDropReason` words, `slot_overflow` and `forward_queue_full`, flow through the counters, the metrics report and `lorica_stream_datagrams_dropped_total` like the others (`lorica-config` and `openapi.yaml` edited for them).
- TCP: a connection whose backend is the HTTPS hairpin (Story 12.15) is never armed, so never asked, and drains.
- Forced edit: `StreamRuntimeHandle`'s `#[derive(Debug)]` became a manual impl, since Lot 3's `TransferDriver` closure field has no `Debug`.
- Residual risks: drops that fall between the last datagram one generation read and the first the next one read are not counted (only an overload already running at the handover); on a stream two generations read at once (one that does not transfer, until the upgrade quiesce) a drop is counted by both. An opening session of a transferring stream drains in the old generation while its client's next datagram opens a second session in the new one. A non-transferring UDP stream keeps the 1.11 overlap. `try_unwrap` of the upstream socket failing (not expected: the session gives its handle up first) abandons the park and serves on.
- Tests: frame unit tests (round trip of every type, the largest session frame, caps on datagrams in hand and payloads, truncations); slot hold and kept-route unit tests; batch tests with both kinds and the hold's release and keep; `stream_sockets` asserts `SO_RXQ_OVFL` and the doubled, clamped buffer. `lorica-stream/tests/transfer_udp.rs`, two runtimes sharing one slot socket: a committed session keeps one backend source port with one `Transferred` row and one cumulative end; datagrams in hand reach the backend before what was read from the slot; a refused session served through the queue and `inject_datagram` with no second backend session, then `SESSION_ENDED` and a new session on the new side; the full queue dropping and counting; held reads waiting for their release, an opted-out stream never held; a slot flooded while held counting its overflow. `transfer_tcp.rs` gains the hairpin row.

**Lot 3 (2026-12-17, Romain G.).** The channel, the brokering, the per-pair protocol and its wiring, the drain report, the preview split, the report endpoint, the CLI and the fault-injection hook. Written alongside Lot 2b; its UDP points were wired on 2026-12-18 against Lot 2b's API (`offer_udp`, `hold_slot_reads`, `KeptSessions`, `inject_datagram`).

- Channel, `lorica-worker/src/transfer.rs`: `TransferChannel` wraps one end of an `AF_UNIX` `SOCK_SEQPACKET` pair, one frame per message, `MSG_NOSIGNAL`, `MSG_CMSG_CLOEXEC`, every wait bounded by a deadline through `poll(2)`. A frame with descriptors returns only once the peer has read it: `SIOCOUTQ` on the sender falls to zero when the receiver's `recvmsg` has taken the packet and installed its descriptors, so stop-and-wait needs no acknowledgement frame and at most one frame's descriptors are ever in flight (spike race #17, `RLIMIT_NOFILE`). The reader refuses a packet past its length bound (one byte of headroom tells it from one of exactly the bound), past its descriptor bound, or truncated in its control data, closing whatever arrived. `shut_down()` is `shutdown(SHUT_RDWR)` on one end: the peer's next send fails with `EPIPE` while what it queued before stays readable, which the protocol's commit rule rests on.
- Brokering: the outgoing supervisor binds `upgrade/xfer.sock` (`SOCK_SEQPACKET`, 0600, in the 0700 directory) before the fork, as the readiness socket, and serves it on a blocking thread (`TransferBrokering`). The incoming supervisor connects right after pulling its listeners and says `lorica-xfer/1 workers=<n>`; on the same count the broker creates one pair per slot, sends `slots=<n>` then `slot <k>` with that slot's end, stop-and-wait, and waits for `taken`; on another count it answers `refused`. No socket (a 1.11.x outgoing binary), nobody listening, or `refused` reads as no channels: the incoming workers adopt nothing and the outgoing side never waits for a pull past `READY_DEADLINE`, giving up at once on the drain or rollback decision. The ends are never in the `lorica-fds/2` table. The new `WorkerManager` hands end `k` to worker `k` in its fork bundle (`FdKind::StreamTransfer`, token `stream-xfer`), once: a respawned worker gets none.
- Orchestration: on `HandoffDecision::Drain`, after reading the drain delay and before `quiesce reason=upgrade`, the supervisor finishes the brokering, reads `stream_transfer_on_upgrade` and `stream_transfer_timeout_ms` (clamped to its bounds; an unreadable store reads as off), and when both the switch and the channels are there sends each worker the new `stream_ctl` message `transfer <seq> slot=<k> timeout_ms=<n> stream-xfer` with its end. The worker's stream runtime awaits the protocol before it answers `ack <seq> <transferred>`, so the quiesce that follows drains only what stayed; the supervisor bounds the answer by `4 x timeout + ack timeout`. A quiesced runtime, or one without the driver, answers 0 at once and closes its end.
- Protocol, `lorica/src/stream_transfer.rs`, generic over `OutgoingBatch` (`ParkedBatch` on its runtime) and `IncomingAdoption` (`Adoption`): the incoming worker sends `HELLO` (version, slot) at start; the outgoing one waits for it by the timeout (another version or slot: nothing parks), parks with `park_for_transfer(true, timeout)`, sends each item and `END` by one deadline, reads `READY` (a count other than what it sent, or anything else, aborts), resumes the refused items, sends `COMMIT`, and releases what crossed once `COMMITTED` is read. Without `COMMITTED` in time it shuts the channel down and reads the queue once: a `COMMITTED` already there commits, nothing aborts. The incoming side sends `COMMITTED` before it forwards anything, so a `COMMITTED` the outgoing side can no longer read fails its send and the incoming side lets go: one side keeps each connection, decided by the kernel's ordering of that one send against the shutdown. A bare end of file after `READY` is a presumed commit (the outgoing worker died, and its descriptors with it); before `END` it lets go. `ABORT` on every outgoing failure after the park, then `shut_down`, then the batch's `abort`. The incoming bounds cannot know the outgoing timeout, so each takes the longest the setting allows (`incoming_transfer_bounds`), the first frame also the outgoing generation's way to its drain decision.
- Wirings: `DrainedEntry` gains `transferred` (wire token `closed:finished:transferred:stream_id`), filled by the runtime's drain report from `UpgradeDrainCounts.transferred`, summed by `UpgradeDrainReports` into `StreamDrainCounts.transferred`, and rendered as the `transferred` outcome of `lorica_hot_upgrade_stream_connections_total` (`HotUpgradeStreamOutcome::Transferred`). `StreamLogObserver::transferred` writes `StreamLogEntry::from_transfer` and judges no SLA verdict. `DrainReport` gains `transfer: Option<GenerationTransfer>` (`applied`, `skipped` as `node_switch` or `not_pulled`, `timeout_ms`), `null` in a 1.11.x report. The drain report types moved from the `lorica` binary to `lorica_api::upgrade` so the API can serve them.
- Preview and report: `GET /api/v1/system/upgrade/preview` gives per stream `transfer` (the first switch that says no, in order `single_process`, `node_switch`, `not_eligible`, `stream_setting`, else `transfer`; a test pins it against `upgrade_policy` over every combination), `transfer_eligible` and `draining` (summing to `established`). Eligible is what a park would ask now: the workers' metrics reports carry per stream the tracker's armed, non-draining entries as `StreamCountersEntry.transfer_eligible` (prost tag 28, a gauge), kept per worker in the collector and dropped with a dead worker. `GET /api/v1/system/upgrade/report` (SuperAdmin, beside the preview) serves the last drain report this process received, with when; in memory, so a restart forgets it. Both in the OpenAPI, the schema fields pinned by tests. `lorica upgrade --preview` prints the eligible, draining and deciding columns, then the last report.
- Fault injection (IV3): the `transfer-fault-injection` cargo feature of `lorica`, off by default, makes each incoming worker read `LORICA_TRANSFER_FAULT`: `fail-mid-way` lets go after the first item, before `READY`; `refuse-first-udp` fails the adoption of the first UDP session (its frame decoded, its descriptor withheld, so `offer_udp` refuses it as a real failure does and the old generation keeps it, its datagrams relayed). Without the feature, and outside tests, the read is compiled out. Lot 6's e2e image must build with `--features transfer-fault-injection`.
- Forced edits in `lorica-stream`, minimal and outside Lot 2b's files: `runtime.rs` applies the new `StreamCtlMsg::Transfer` (its `apply` match is exhaustive) through a `TransferDriver` installed with `drive_transfers_with`, and carries `transferred` in the drain report; `tracker.rs` gains `parkable_counts`; `lib.rs` re-exports `TransferDriver` and `TransferRequest`; `tests/runtime.rs` gains `transferred: 0` in a literal.
- Tests: channel framing over real socketpairs (a descriptor arrives as the same socket, stop-and-wait returns only after the read and times out without one, too many descriptors and a truncated control buffer refused, oversized frames, close and shutdown semantics), brokering (round trip with each slot reaching its own pair and the socket at 0600 then removed, no socket means nothing at once, give-up ends at once, another worker count refused on both sides, the supervisor wrappers likewise), `stream_ctl` (`transfer` wire form, bound and refusals, the integration round trip of a real channel end, a wrong descriptor count closing what arrived, `drained` carrying `transferred`), the protocol at each failure point with fakes over real socketpairs (full transfer with a refused item and the adopted sockets checked end to end, no `HELLO`, another version or slot, nothing parked, no `READY` in time, a `READY` miscounting, end of file before `COMMITTED`, no `COMMITTED` in time with the late send refused, `ABORT`, presumed commit, end of file before `END`, an `END` miscounting, both injected faults; the outgoing relay injecting each datagram and answering `SESSION_ENDED`, stopping at a frame out of turn or without a runtime; the incoming relay sending each queued datagram, applying `SESSION_ENDED`, ending with its queue or the peer), the quiesce's `transfer` per slot, the drain report's transfer total and record, the preview split and deciding switch, the report endpoint and its role, the OpenAPI fields, the CLI rendering. The incoming `CommittedNotSent` branch has no deterministic unit test: the window between the outgoing side's `COMMIT` and its shutdown cannot be held open from a test; the kernel property it relies on is the one the outgoing timeout test checks.
- UDP wiring: `impl IncomingAdoption for Adoption` offers `UDP_SESSION` frames to `offer_udp`. The new worker takes `hold_slot_reads()` right after its stream runtime starts, when it was given a channel end, and the incoming thread releases it once the transfer is over, after `Adoption::commit` when there is one. After a commit the channel carries the datagrams of the sessions `READY` refused (AC #10): the incoming side drains `KeptSessions` onto it as `DATAGRAM` frames (`relay_kept_datagrams`, on a current-thread runtime of the incoming thread, the channel registered with `AsyncFd` for its `SESSION_ENDED` answers) and closes it once none is kept; the outgoing side runs `relay_to_kept_sessions` on a thread of its own, handing each one to `inject_datagram` and answering `SESSION_ENDED` on `SessionGone`, until the channel closes or its runtime is gone. The transfer's `ack` does not wait for that relay. Residual: the hold is taken just after `StreamRuntime::spawn` returns, since the runtime takes no hold at spawn; an `attach` the supervisor sent in that window lets one receive loop read before the hold, which only matters for a datagram of a session about to cross.

**Lot 4b (2026-12-18, Romain G.).** The part of Lot 4 that reads Lot 3: the preview split and the last upgrade report in `BinaryUpgradeTab.svelte`, dashboard only.

- Types, `lib/api.ts`: `UpgradePreviewStream` gains `transfer`, `transfer_eligible` and `draining`; new `DrainReport`, `StreamDrainCounts`, `GenerationTransfer` and `UpgradeReport`, read from `lorica-api/src/upgrade.rs` and `openapi.yaml`, and `api.getUpgradeReport()`. The three word lists (`TRANSFER_DECISIONS`, `TRANSFER_SKIPS`, `GENERATION_DRAIN_ENDS`) are `as const` arrays the types derive from. `lib/api-upgrade.test.ts` pins them to the documented enums and pins every field: each fixture is typed as the dashboard's interface, so a field the interface gains must be in it to compile, and its keys must equal the schema's `required` list (preview stream, report envelope and `last`, drain report, its per-stream counts, its `transfer`). lorica-api already pins the document to the Rust structs, so a field renamed on either side turns one test red.
- Confirm dialog: the "drain for up to N seconds" sentence now says that stream connections and sessions eligible for transfer go to the new process and that everything else, HTTP included, drains for the drain timeout. When a stream's deciding switch is `node_switch` it says instead that transfer is off on this node and everything drains (the preview has no node-level field, but on a node that hands off every stream carries that decision when the switch is off). A second sentence says an upgrade from or to a 1.11.x binary, or to one run with another worker count, transfers nothing. The streams table gains Transfer (`transfer_eligible`), Drain (`draining`) and "Decided by", with one label per `TransferDecision`; a test renders one stream per word of `TRANSFER_DECISIONS` and requires distinct, non-empty labels.
- Last upgrade: a "Last upgrade" section, shown and read for the SuperAdmin role alone (`isSuperAdminRole`, not `isSuperAdmin`: it is a read, which a follower serves). `last: null` reads as "no upgrade report on this node yet" with why (the report arrives once the replaced process has finished draining, and a restart forgets it). Otherwise: when it was received, the two PIDs, the HTTP requests cut, how the drain ended, whether the transfer ran or which switch skipped it (`null` transfer = a 1.11.x predecessor, every connection drained), a warning for unreported workers, and per stream transferred / finished while draining / closed by the upgrade. The report carries stream ids only, so the tab reads `GET /streams` beside it for names; a stream deleted since, or a list that cannot be read, shows its id. An empty `streams` map reads as "drained or transferred no stream connection", since the runtime reports only streams it counted something for.
- Tests: `BinaryUpgradeTab.test.ts` (the drain sentence with and without the node switch, the mixed-version sentence and its absence in single-process mode, the split and deciding columns, every decision labelled, the report absent, by name, by id when the list fails, each skip, a 1.11.x report, the killed end with unreported workers, the read error, nothing read below SuperAdmin), `api.test.ts` (the preview's new fields, the report call and its `null`), `api-upgrade.test.ts` (the schema pins above).

**Lot 5 (2026-12-18, Romain G.).** The documentation, written from the code at `ce443492`, not from this spec. The UDP points being fixed alongside (sessions the old worker keeps, whether refused, unreadable or still opening at park, declared by it and their clients relayed to it; a datagram for a kept session that just ended handed back and served by the new generation; slot overflow counted with no gap across the handover and once per drop; the new worker starting with its slot reads held) are documented as the target behaviour, with no limitation stated.

- `docs/hot-upgrade.md`: a "Live transfer" section (what moves, what drains and why, when it applies with the mixed-version, worker-count and restarted-worker cases, the three settings, the handover in operator terms with all-or-fallback per item and what an operator sees on a fallback, UDP held reads, `SLOT_RECEIVE_BUFFER` against `net.core.rmem_max` with the pause-times-rate bound, overflow, kept sessions, caps, log rows, metrics, the fault-injection feature); the drain, preview, report (with `GET /api/v1/system/upgrade/report`, the CLI and the dashboard panel), rollback (migration 90, no transfer either way) and metrics sections updated. `docs/streams.md`: no forward reference to the transfer left, the `transfer_on_upgrade` field, the hot upgrade section rewritten around `transfer`, links to hot-upgrade.md. Threat model: residual risk 19 and two T12 rows (the channel and its brokering socket, the frame bounds). Data models (migration 90, the two settings keys), cluster (format 4 fields, per-node transfer with fleet switches), MCP and automation (`transfer_on_upgrade`, the `transferred` row, the transfer settings out of the admin tier), `COMPARISON.md` (a row, a strength, a differentiator, from the PRD's 2026-12-12 survey), `CHANGELOG.md` (Added twice, Changed, Security).
- Found in the code, not in this spec, and documented: (1) the slot options are set at bind and never after, so slot sockets a 1.11.x generation bound and handed to 1.12.0 keep 1.11.x's buffer and carry no `SO_RXQ_OVFL` until the stream is bound again or the node restarts; overflow on them is not counted. (2) "The effective size is read back and reported" is a log line at each `attach` only (a warning below twice `SLOT_RECEIVE_BUFFER`), on no API or metric; with most distributions' default `net.core.rmem_max` it fires on every UDP stream. (3) `stream_transfer_timeout_ms` bounds every outgoing step (the `HELLO` wait, the park, the items, `READY`, `COMMITTED`), not `READY` alone; the supervisor bounds each worker's answer by four timeouts plus the ack timeout, and the incoming side waits by the longest the setting allows. (4) Eligible is narrower than "forwarding phase": a connection whose client has not yet sent enough bytes to rule out a PROXY signature declines the park and drains (a server-first protocol before the client speaks), and so does one still writing a replayed ClientHello past one buffer. (5) `GenerationTransfer.applied` is true whenever the switch was on and the channels were taken, even if every pair then aborted; only the per-stream `transferred` counts say what crossed. (6) The brokering socket checks no peer credentials; the threat model states the filesystem trust it shares with `transfer.sock`.
- Left out: the e2e image does not yet build with `transfer-fault-injection` (only `lorica/Cargo.toml` declares the feature), which Lot 6 owns, so the docs say the feature exists for the end-to-end suite without claiming the image uses it. `docs/streams.md` keeps its one forward reference to Story 12.17.

**Lot 6 (2026-12-18, Romain G.).** The IVs as scenarios of the `hot-upgrade` profile, written on the checker, backends, DNS server and netem helpers already in the profile (`test-runner/l4/transfer_check.py`, `transfer_lib.sh`, `hot-upgrade-xfer-backend`, `hot-upgrade-dns`, `NET_ADMIN` on the runner). Written before the Rust side settled; first run 2026-12-19, see the closing note.

- Fault per upgrade: the old supervisor `execv`s the staged file, so every generation inherits the first one's environment, and nothing sets a variable for one upgrade. Each upgrade of the 12.16 section therefore stages a signed two-line script that sets or clears `LORICA_TRANSFER_FAULT` and `exec`s the published binary (`/shared/lorica-bin`, the same path in both containers); `none` clears it, so a fault never leaks into a later upgrade. The upload path verifies the signature and digest and nothing else, so a script stages like a binary. Only the `lorica-hot-upgrade` service builds with `--features transfer-fault-injection` (its `LORICA_FEATURES` build argument in `docker-compose.yml`); the release `Dockerfile` and `dist/` are untouched.
- The node's log moved to the shared volume (`/shared/lorica-hot-upgrade.log`, `entrypoint-hot-upgrade.sh`), so the smoke reads the old supervisor's `hot upgrade: no live transfer` line.
- Scenarios, in order, each on fresh `x-` streams and each started once the previous old generation is gone: `12.16-iv1-ssh-interactive-across-upgrade` and `12.16-iv2-dns-session-one-backend-port` share one upgrade (an SSH session fed by a fifo answers two lines before and three after; the preview says `transfer` with one eligible; the report and the `transferred` outcome count 1; the stream log has one `transferred` row and one `ended` row whose bytes exceed it both ways, same client port, `duration_ms` from accept; the DNS client at 20 queries/s loses none, dnsmasq logs one requester port, and the session's `ended` row counts every query); `12.16-iv5-stream-opt-out-beside-transfer` (drain 8 s, three checked connections on each of two streams: the transferring one verifies and reports `transferred 3`, the opted-out one is cut `drained_by_upgrade` and reports `closed 3`, the preview names `stream_setting`); `12.16-iv3-tcp-transfer-failure-drains` (`fail-mid-way`, six checked connections complete on the old generation, report `finished 6`, no `transferred` row, none `drained_by_upgrade`); `12.16-iv3-udp-adoption-failure-forwarded` (`refuse-first-udp`, one client: one backend source port, not transferred, one `ended` row, unanswered requests at most the new generation's counted `forward_queue_full` plus `slot_overflow`); `12.16-iv5-switch-off-drains` (switch off: preview `node_switch`, four connections `drained_by_upgrade`, report `applied false`, `skipped node_switch`, outcome `drained` 4); `12.16-iv4-netem-50-upgrades` (netem "lossy" on the TCP stream's port, eight checked TCP connections of which two half-close and take a two-minute paced tail, eight UDP clients at 50/s; each upgrade must report both streams transferred and nothing closed; at the end the TCP checker passes, UDP has one source port per client and no duplicate, unanswered requests equal the `slot_overflow` counts read from each generation just before it was replaced, and the stream log's `transferred` rows equal the reports' sum).
- Expected time: one handoff takes about 2 s to the new supervisor's API (the 12.11 scenario's measure), the old generation of a full transfer leaves within a few seconds, so an IV4 iteration is about 5 s and the section about 8 to 10 minutes, IV4 about 5.
- 12.11: its SSH and UDP streams are created with `transfer_on_upgrade: false`, so they keep proving the 1.11.0 drain; the preview check names `stream_setting`, and the SSH stream must have no `transferred` row. The 1.11.2 rollback, still last, asserts no `transferred` row for its stream, and on a completed handoff the 1.12 supervisor's `not_pulled` line (1.11.2 has no report endpoint and deletes the report file once read).
- Registry: seven rows in `l4/scenarios.tsv`, profile `hot-upgrade`, Lot `12.16`, live.

**Review round 1 (Lot 2b and 3 gaps) (2026-12-18, Romain G.).** The holes in "never a second backend session for a client the old generation still holds" and "every loss counted" left by Lots 2b and 3, and the six points Lot 5 found in the code; this paragraph supersedes the residual risks stated for them in the Lot 2b and Lot 3 paragraphs and the "Found in the code" list of Lot 5.

- Kept sessions are declared by the old side: after `READY` and the resume of the refused items it sends one `SESSION_KEPT` frame (type 11, a `UdpSessionKey`) per UDP session it keeps, refused, unreadable (`refuse_item` on a frame the new side could not decode) or still opening at park time, bounded by `MAX_KEPT_SESSIONS` (past it the old side aborts, `OutgoingAbort::TooManyKept`, and the new side refuses the declaration). `KeptSessions` is built from that declaration only (`Adoption::commit(kept)`), so those clients are routed to the old worker and never open a second backend session. A transfer with kept sessions and nothing parked still commits.
- No lost datagram on `SessionGone`: `SESSION_ENDED` now carries the datagram back (`Frame::SessionEnded(ForwardedDatagram)`); the new side's `KeptSessions::ended` forgets the key and hands the datagram to the receive loop through `Returns`, which serves it as a new session's first datagram.
- Overflow counted once, with no gap: before its items the old side sends `SLOT_DROPS` frames (type 12: stream id, binding, slot address, count), one per slot socket it held, even when nothing parked. The rule, stated on `SlotOverflow`: the old generation counts `slot_overflow` until its park and then hands the count over (`hand_counting_over`); a new generation started with a channel end counts nothing on its slot sockets until its transfer ends, then counts from the carried value (`StreamRuntimeHandle::carry_slot_drops`), its own first reading otherwise. A slot socket two generations read at once is therefore counted by one of them at any time.
- Hold at spawn: `StreamRuntime::spawn_held` returns the runtime with its `SlotReadHold` already taken, so no receive loop reads before it; the new worker uses it when it was given a channel end.
- The incoming "`COMMITTED` could not be sent" branch is tested deterministically: the outgoing fake shuts its end's reads down before the `COMMITTED`, and the incoming side closes everything it adopted without forwarding a byte.
- Slot options on inherited sockets: `apply_slot_options` (`SO_RCVBUF` of `SLOT_RECEIVE_BUFFER`, `SO_RXQ_OVFL` on) runs at every `attach`, so a slot socket bound by 1.11.x gets them too. Checked against the 1.11.x receive path (`git show v1.11.2:lorica-stream/src/listener.rs`, unchanged from v1.11.0 to v1.11.3): its control buffer is `cmsg_space!(in6_pktinfo, in_pktinfo)`, so one packet-info message plus the overflow one fits, no `MSG_CTRUNC`, and a specific-address slot reads with no control data; a hot rollback can take these sockets back. A test reads a flooded slot through that exact buffer.
- The effective slot buffer is reported: `StreamCountersEntry.udp_slot_rcvbuf_bytes` (prost tag 29), exported as the gauge `lorica_stream_udp_slot_rcvbuf_bytes{stream_id}`, the least over the workers (the one that drops first); the clamp warning is logged once per process, each `attach` logs at debug.
- Eligibility is the forwarding phase: a direction still classifying an untrusted client's first bytes against a PROXY signature crosses as `DirectionPhase::Classifying(held)` with the direction's `classify` flag (new byte in the direction encoding), and the new generation goes on classifying; a replayed preamble past one buffer crosses whole, `MAX_HELD_BYTES` now being the larger of the forwarding and ClientHello buffers.
- Pair outcomes in the report: each worker answers its transfer with the new `stream_ctl` message `transferred <seq> <count> <end>`, `end` a `TransferEnd` word. `GenerationTransfer` gains `worker_pairs`, `pairs_committed`, `pairs_idle` (nothing to hand over), `pairs_aborted` and `pair_aborts` (`[{reason, pairs}]`, `reason` one of `no_peer`, `send_failed`, `no_ready`, `ready_mismatch`, `not_committed`, `too_many_kept`, `violation`, `not_run`, `no_answer`); `applied` keeps its meaning. The CLI prints "N of M worker pairs committed" with the idle and aborted counts.
- `stream_transfer_timeout_ms` bounds each step of the outgoing side, `GlobalSettings::STREAM_TRANSFER_STEPS` of them (the `HELLO` wait, the park, the slot counts with the items, `END` and `READY`, then `COMMITTED`), so a worker's part takes at most that many timeouts and its parked connections pause at most one fewer; the supervisor bounds each answer by that worst case plus the ack timeout. Since 2026-12-22 the bound also adds `TRANSFER_RELEASE_BUDGET` (`lorica-worker/src/stream_ctl.rs`), the old worker's release after COMMITTED, which the PR #78 CI measured past the ack timeout alone (`transfer_answer_bound`, Story 12.18 Implementation Notes). The setting's doc comment and the OpenAPI description say so, the latter pinned by a test.
- The brokering socket checks `SO_PEERCRED`: a peer is served only when it runs with this process's effective uid and is the child this supervisor forked (`BrokerPeer`, its pid set right after the fork and waited for within the I/O bound); another peer is logged, closed, and the broker goes on accepting.
- Residual: a hot upgrade that never reaches the park (the node's switch off, no channel, no `HELLO` in time) hands no count over, so from the new generation's transfer end until the old one's quiesce both count a slot socket they both read; stated in the `slots` module doc.
- Tests: `transfer_udp.rs` gains a session opening at park time whose client sends again after the commit (one backend session), a datagram handed back by `SESSION_ENDED` and served, a runtime started held reading nothing before its release, the overflow count handed over with no gap; `stream_transfer` gains the unsendable `COMMITTED`, the slot counts and kept keys reaching the incoming side, kept sessions alone, too many kept, and each outgoing step having the whole timeout; frame tests for the new types and the classifying phase; forwarder tests for a classifying client crossing then refused or forwarded, and a preamble past one buffer crossing whole; `stream_sockets` for the 1.11 receive path and an inherited slot; the broker's credential check; the gauge's aggregation; the `transferred` wire form over every `TransferEnd`; the quiesce's pair ends; the report's new fields against the schema.

**Lot 5 and 4b alignment (2026-12-18, Romain G.).** The docs of `5259d659` and the dashboard of `af231997` brought to the code at `b5208059`; the "Found in the code" list of Lot 5 is superseded by the review round above and by what follows.

- `docs/hot-upgrade.md`: held bytes up to `MAX_HELD_BYTES` per direction (a forwarding buffer or a whole replayed preamble); a direct client of a `proxy_protocol_accept` stream still being checked against a PROXY signature now crosses (its "What drains" row removed), and a UDP session still opening is a row of its own, kept and served. `stream_transfer_timeout_ms` bounds each of `GlobalSettings::STREAM_TRANSFER_STEPS` steps, with the worker's worst case, the parked connections' pause one step fewer, and the supervisor's bound (no count written, the constant named). The handover names `SLOT_DROPS` and the kept-session declaration (`MAX_KEPT_SESSIONS`, past it the pair aborts); the supervisor's log line now carries pair counts; the broker's `SO_PEERCRED` refusal is a log an operator can see; a restarted new worker shows as a `no_peer` pair. UDP: the hold from spawn; the slot options applied at every attach, 1.11.x sockets included, with the rollback reasoning; the gauge `lorica_stream_udp_slot_rcvbuf_bytes` and the once-per-process clamp warning. Overflow is stated per case: with a park, one generation counts at a time and the count is handed over; without one (switch off, no channel, no `HELLO` in time), both count until the old quiesce; only the new process's metrics are served after the handoff, so the served counter holds each drop from the new worker's first datagram on, once, a drop before it is on no served metric, and with a transfer what the old worker counted between the handoff and its park is not served either. The preview's `draining`, the drain report's pair fields (`applied` keeps its meaning and does not say anything crossed), the CLI's "N of M worker pairs committed" and the metrics list (the gauge) follow.
- `docs/streams.md`: the classifying client crossing, the gauge and who counts overflow. `docs/security/threat-model.md`: the brokering row states the `SO_PEERCRED` check (effective uid and forked pid; stricter than `transfer.sock`), the frame row `MAX_HELD_BYTES` as the larger buffer, `MAX_KEPT_SESSIONS` and the per-step bound. `CHANGELOG.md`: the Added entries (preamble and classifying bytes, per-step timeout, kept sessions declared, handed-back datagram, pair outcomes in the report), the Changed slot-socket entry rewritten (options at every attach, gauge, once-per-process warning, overflow hand-over and the no-transfer case), the Security entry (`SO_PEERCRED`). `COMPARISON.md`, `docs/cluster.md`, `docs/mcp.md`, `docs/automation.md` and the data-models document held nothing this round changed.
- Dashboard: `lib/api.ts` gains `PAIR_ABORTS` (`as const`), `PairAbort`, `PairAborts` and the five pair fields of `GenerationTransfer`; `api-upgrade.test.ts` pins the fixture to the four `required` lists of `DrainReport` (the pair-abort item included) and `PAIR_ABORTS` to the documented `reason` enum. `BinaryUpgradeTab.svelte` shows "N of M worker pairs committed" with the idle and aborted counts, and one line per abort reason in words (an exhaustive switch over `PairAbort`); a test renders every word of `PAIR_ABORTS` and requires distinct, non-empty labels that are not the raw words. `GlobalConfigTab.svelte`'s timeout hint says it bounds each step, not the handover, without restating the step count.
- Left as found, outside this round's files: `openapi.yaml`'s `UpgradePreviewStream.draining` still lists only the first reads and already draining, not the backend connect, the hairpin or a UDP session still opening, which the preview also counts there.

**Drain report slot overflow and preview wording (2026-12-19, Romain G.).** Two gaps found after Review round 1: the slot overflow the old generation counted between the last scrape of its metrics and its park was on no served metric, and the OpenAPI description of the preview's `draining` listed fewer cases than the code counts. This note supersedes the wire format given in the Lot 3 paragraph.

- Wire format: the `drained` entry is now `<closed>:<finished>:<transferred>:<slot_overflow>:<stream_id>` (`DrainedEntry.slot_overflow`), the stream id still last. Each worker reports its `slot_overflow` count over its life per stream; a stream that only overflowed gets an entry of its own (`drained_entries` in `lorica-stream/src/runtime.rs`).
- Report: `StreamDrainCounts.slot_overflow`, `#[serde(default)]`, summed over the workers by `UpgradeDrainReports`, required in the OpenAPI `DrainReport` schema and pinned to the serialized keys; a report written without it reads as 0.
- Metric: the new family `lorica_hot_upgrade_stream_slot_overflow_total{stream_id}`, recorded by the new supervisor from the report (a series only for a count above 0, pruned with the stream). Not an outcome of `lorica_hot_upgrade_stream_connections_total`: that family counts connections and sessions, this one datagrams, and a sum over its outcomes must stay a number of connections.
- Counting: when the transfer reached the park, each drop is counted by one generation, so the report's count plus the new process's served `slot_overflow` is every drop across the handover. Without a transfer the old worker's count includes the overlap both generations read, which the new worker counted too: those drops are in both. Stated in the schema, the doc comments, the metric's doc and `docs/hot-upgrade.md`.
- Shown by `lorica upgrade --preview` (a `SLOT OVERFLOW` column) and the dashboard's last upgrade report ("Datagrams lost to a full slot").
- IV4 (`run-hot-upgrade-smoke.sh`): the overflow total is the `slot_overflow` of each report a successor received plus the last generation's served counter, exact since each drop is counted once on a transferring upgrade; each upgrade also checks the new family equals its report's count.
- Preview: the `draining` description now says it is `established` minus `transfer_eligible` and names what is not in a loop that can park (a TCP connection before its forwarding loop, the backend connect in flight included, the HTTPS hairpin, a UDP session still opening, anything draining or that declined a park), pinned by a test on the phrase the preview computes.
- Tests: the wire forms and round trip with the new field, `drained_entries`, the quiesce sum, the report's schema pin and a report without the field, the family's count and prune, `record_drain_report` recording it, the CLI column, the dashboard column.

**The new generation's binding keys (2026-12-19, Romain G.).** Found by the e2e suite at `2f8d5cf3` (IV2, IV3 UDP and IV4 failed): the new supervisor gives every binding a fresh `bind_gen`, inherited sockets included (`adopt_inherited` and `adopt_inherited_udp` raise `next_gen` past the old numbers), while the new worker looked up what a frame named by the old generation's number. Every UDP session was refused `SlotGone`, a kept session's client was routed as a new session (a second backend session), the overflow count was never carried, and an adopted TCP connection was registered under a binding the new worker does not have, out of reach of a removal or rebind drain. The integration tests attached both generations on `bind_gen` 1, so none of it showed.

- Design: the new side finds a binding by what both generations share, the stream and the address of a socket it attached (`SlotRegistry`, now holding TCP listeners too), and translates once: an adopted connection or session has its record's `bind_gen` rewritten to this generation's before the tracker and the engine see it, a kept session is routed under this generation's engine key, a datagram handed back is served by the binding its address reaches. Exact address before a wildcard on its port, serving before draining, newest first; an item lands only on a serving binding. The old generation's keys travel back unchanged, since the old side finds its own sessions by its own number.
- Slot counts are the exception: `SO_RXQ_OVFL` belongs to the kernel socket, and when the worker count changes the new supervisor binds a fresh group on the same address. `SlotDrops` now carries the socket's inode in place of the old `bind_gen` (same wire size), and the count is carried only onto the socket with that inode.
- New refusal `NotBound`: a connection whose stream has no serving listener here at its local address stays in the old generation and drains there, instead of being adopted outside every binding. The first reconcile, which attaches the inherited listeners and slot sockets, runs before `READY` to the old supervisor, so in production the bindings exist before any transfer.
- Refusals are counted per reason (`TransferRefusal::as_str`, `Adoption::refusals`) and the incoming side logs one `warn` per worker pair after `READY` with the counts, in place of the per-item `debug`.
- Second cause, found by the e2e rerun at `453c3c83` once the slot lookup succeeded (every UDP item refused `no_engine`, IV4 included, and each kept client still opening a second backend session): the binary wraps the UDP engine in `ObservedUdp` (`lorica/src/stream_engine.rs`) to tell the stream log observer every table, and the wrapper forwarded only `handle` and `table_changed`. The trait's defaults then answered for the rest: `adopt` refused `NoEngine` on the new side, `sessions_on` declared no kept session on the old side, so the new side routed nothing to it, and `inject` answered `SessionGone`. The engine tests drive `UdpEngine` directly and never saw it. The wrapper now forwards every method, and `#[deny(clippy::missing_trait_methods)]` on that impl fails the lint gate when a method added to `DatagramHandler` is not forwarded. `lorica/tests/stream_transfer_engines.rs` builds both runtimes with `stream_engines`, the incoming one spawned held, as the worker does, on two binding numbers: a session crosses with one backend source port, and a session the new side refuses is declared kept by the old side and fed its client's datagram.
- Tests: the integration harnesses give each generation its own number and the new TCP generation inherits the old one's listeners before the transfer, so every existing UDP case (adoption, kept routing with one backend session, the handed-back datagram, the overflow carry) runs across two numbers; an adopted TCP connection closes when the new generation removes its binding; a connection whose listener is not attached is refused `NotBound` and keeps forwarding in the old generation; registry units for the address lookup, its preferences, kept routing under the new key with the old key sent back, and a carry onto the same socket only.

**Matrix audit rows (2026-12-19, Romain G.).** Three rows of the I/O matrix had no covering test; tests only, no code change.

- TLS row: `a_tls_terminating_connection_is_not_asked_and_drains` (`lorica-stream/tests/transfer_tcp.rs`, the harness engine now built with a `CertResolver`) completes a handshake on a terminating stream and forwards over it, then checks it is not parked and ends `drained_by_upgrade` at the quiesce; the preview test in `lorica-api/src/tests.rs` lists a terminating stream as `not_eligible` with `drains_on_upgrade`, all its connections `draining` even when a worker gauge claims one eligible, and `node_switch` once the switch is off.
- Pending read row: `a_connection_in_its_detection_read_is_not_asked_and_drains` holds a detect stream's connection in its Story 12.15 detection read (two bytes of an SSH banner, deadline past the test), checks it is not parked and ends `drained_by_upgrade`.
- Held bytes row: `held_bytes_at_the_bound_of_each_direction_cross_whole` crosses `MAX_HELD_BYTES` held in the upload direction (a replayed ClientHello buffer, past one forwarding buffer) and a whole `FORWARD_BUFFER_SIZE` in the download direction; both ends checksum every byte in order and the end record counts them. The held bytes are set in the frame: on loopback the upstream socket's send buffer takes a whole ClientHello, so no stall leaves that much unwritten on its own.

**Review round fixes (2026-12-19, Romain G.).** The patch rows of the Review Triage Log below.

- B1: once `END` is queued, a failed step resumes the parked items only after `ABORT` is queued (`queue_abort` retries a send timeout without shutting down) or the send reports the peer closed, so the incoming side reads `ABORT` or times out with no decision and lets go; it never reads EOF after an unqueued `ABORT`. From `END` on, not from `READY` only, so a `READY` sent just past the `NoReady` timeout is covered too. Test: `after_ready_nothing_resumes_until_abort_is_queued`, a reader stalled after `READY` behind enough `SESSION_KEPT` to fill the send buffer, then reading again or dropping.
- B2: neither relay blocks on a send while it cannot read. The incoming relay holds one pending `DATAGRAM` and selects on writable beside readable, pausing its queue while a frame is pending; the outgoing relay retries `SESSION_ENDED` on short deadlines while it can still read, skips a frame out of turn instead of stopping. Any incoming exit other than `Closed` (decode error, frame out of turn, runtime build, `AsyncFd` registration) keeps every route and drops and counts what it can no longer relay until the channel closes (`hold_kept_routes`); the outgoing relay failing to spawn leaves its channel open until the old worker exits, so the routes stand. Tests: `the_two_relays_never_wait_on_each_other`, `a_relay_stopped_by_a_frame_out_of_turn_holds_the_routes_until_the_close`, and `a_kept_session_ending_on_a_full_forward_queue_opens_no_second_backend_session` (`lorica/tests/stream_transfer_engines.rs`, both real engines: a kept session ends while a flood fills the forward queue, and the backend sees no second session).
- E6, E7: a datagram the relay holds when it stops, and every one still queued when the kept set drops, is counted `forward_queue_full`, whose doc now reads "could not be relayed" (model, OpenAPI, `docs/hot-upgrade.md`); no new reason word.
- B3: `TransferBroker::serve` checks its deadline at the top of each accept, so refused connections cannot hold it past `READY_DEADLINE`. Test: `a_steady_stream_of_refused_connections_still_ends_at_the_deadline`.
- B4: `every_frame_type_is_written_as_its_golden_bytes` pins one byte vector per frame type; changing any requires bumping `TRANSFER_PROTOCOL_VERSION`.
- B5, E11: measured, not bounded. `the_release_of_a_full_transfer_fits_the_answer_budget` (`lorica-stream/tests/transfer_tcp.rs`) times `ParkedBatch::commit` over 2,048 live connections in a debug build, projects it linearly to `MAX_TRANSFER_ITEMS` and asserts it fits `STREAM_CTL_ACK_TIMEOUT`, which moved to `lorica_worker::stream_ctl` so the test reads the constant the supervisor waits by. Measured: 27 ms for 2,048, 872 ms projected, against 2 s.
- V1, V2, V3: `least_conn_counts_an_adopted_connection_until_it_closes`, `parkable_counts_only_armed_entries_not_draining`, `a_transferred_row_records_no_sla_verdict_and_the_end_records_one`.
- V4: the stream form's drain table is gone. `STREAM_UPGRADE_DRAIN_VECTORS` in `stream-vocabulary.generated.ts` is rendered by `lorica-api/tests/stream_vocabulary_fixture.rs` from `Stream::drains_on_upgrade` over every protocol, TLS mode and upstream TLS choice `Stream::validate` accepts, pinned byte for byte, and replayed by `stream-form.test.ts`; a test there requires a vector for every shape the form edits.
- B9: the CI lint job fails when lorica's features, as the release builds the binaries and with otel, include `transfer-fault-injection`. Read with `-i lorica`, since a plain `-e features` tree does not list the root's own features.
- B10: `docs/hot-upgrade.md` states the aggregate (slot sockets per stream, address and worker, about twice the buffer each under a flood) against `net.ipv4.udp_mem`; residual risk 23 in the threat model.
- B11: the CHANGELOG entry is split into short bullets, and the claim about datagrams in hand is dropped.

**Closing verification (2026-12-19, Romain G.).** At `4479ed7a`, after the review round: every `cargo fmt`, `cargo clippy` and `cargo test` line of `.github/workflows/ci.yml` passes, the frontend gates pass (check, lint, 2159 tests), the `hot-upgrade` e2e profile passes 108 of 108 (12.16 IV1 to IV5, the 12.11 scenarios, the hot rollback to 1.11.2 and the upgrade back from it, both draining what they find), and the L4 phase (`--only-l4 --build`, at `0e0a34ef`, before the review round touched only transfer code and tests) passes with no FAIL. Nothing deferred.

## Spec Change Log

- 2026-12-18, amended with the owner after the Lot 2b and 3 fix round. Triggering findings: the code carries up to `MAX_HELD_BYTES` (17,408) held bytes per direction so a connection replaying a ClientHello or still classified for a PROXY signature transfers instead of draining; `stream_transfer_timeout_ms` bounds every old-side step, not READY alone. Amended in the frozen block: the held-bytes bound, the timeout's meaning, and the migration number (90 after the 1.11.3 merge-back). Known-bad state avoided: connections draining for an eligibility rule narrower than the forwarding phase; a protocol step that could wait without bound. KEEP: everything else in Lots 1 to 6 and the fix round.

## Review Triage Log

Review round at `8925073c` (Blind Hunter B, Edge Case Hunter E, Verification Gap V), triaged 2026-12-19 by Romain G.

| Id | Verdict | Route | Evidence |
|---|---|---|---|
| B1, E1, E2, E16 | high | patch | After READY, `run_outgoing`'s abort ignores whether ABORT was queued; if the send times out (stalled reader, full send buffer of SESSION_KEPT) it shuts down and resumes, and the incoming side drains the queue, reads EOF and presumes a commit: both generations forward the same sockets. ABORT queued before the shutdown is always read before EOF, so the gap is only an unqueued ABORT. |
| B2, E17 | high | patch | Both relays block in `send` inside their `select!`; a kept session ending with queued datagrams fills both SEQPACKET directions with SESSION_ENDED/DATAGRAM, both time out, and dropping `KeptSessions` removes every route, so the new worker opens a second backend session for a client still served by the old one. Every other relay exit (decode error, runtime build, AsyncFd, thread spawn) drops the routes the same way. |
| B3 | low | patch | `TransferBroker::serve` checks its deadline only on EAGAIN; a same-uid process connecting steadily keeps it past `READY_DEADLINE` and blocks the old supervisor's handoff. Only reachable by the service uid or root; the fix moves one check. |
| B4 | medium | patch | Frame tests are round trips only; a layout change that round-trips passes while `TRANSFER_PROTOCOL_VERSION` stays 1, and from 1.12.0 two independently built binaries decode each other. |
| B5, E11 | maybe-false | patch (measure) | The release after COMMITTED is synchronous per task and budgeted by the ack timeout, not bounded on its own; whether `MAX_TRANSFER_ITEMS` releases fit is unmeasured. A timing test settles it; if real, the effect is reporting only (`no_answer` beside non-zero `transferred`). |
| E10 | false | reject | The abort closure replaces the steps it skips; the latest abort ends step 4, so HELLO, park, READY, commit sends and ABORT stay within `STREAM_TRANSFER_STEPS` x timeout; the commit-timeout path sends no ABORT. |
| E12 | false | reject | No await between `arm.claim()` and `hand_off` in either engine; the multi-thread runtime bounds `item.await` by the rest of one synchronous poll. |
| E13 | false | reject | The broker accepts every 20 ms with backlog 1 and closes and unlinks when `serve` returns; a blocking connect needs a hostile same-uid actor (B3). |
| E3, E4 | false | reject | A UDP rebind on the same port stays pending until the old binding's drain ends (`a_udp_rebind_on_the_same_port_waits_for_the_drain_without_an_alert`), and two streams cannot share a UDP port, so two old keys for one address and client cannot exist at park time. |
| E5 | false | reject | The only sender is the old worker on a `SO_PEERCRED`-checked pair, whose tokens stay at or above about -1; a crafted frame panics one task only. |
| E6, E7 | medium | patch | On relay exit after a failed DATAGRAM send, or when the relay runtime or AsyncFd fails, the datagram in hand and those queued in `kept` are dropped with no counter, against "a bounded queue whose drops are counted". |
| E8, E9 | false | reject | A handed-back datagram reaching no slot, engine or stream is the same uncounted case as the receive loop's (`listener.rs:486-493`), not a queue drop; the Returns task ends only with the runtime and its counters. |
| E14 | false | reject | Only `Opening` and `Parked` sessions hold datagrams; `carried()` returns `None` unless `Open`, so a session holding datagrams is still opening and stays, as the frozen block says; documented in `park_frame`. The CHANGELOG wording it exposes is B11. |
| B9 | low | patch | No release path enables `transfer-fault-injection` today (Dockerfile, build-deb.sh, build-rpm.sh, ci.yml release build use default features), but nothing would fail if one did; the project fixes every finding in the cycle, and the guard is one CI check beside the existing feature checks. |
| B10 | medium | patch | `docs/hot-upgrade.md` advises `rmem_max` 4 MiB without the aggregate (UDP streams x addresses x workers slot sockets, each up to about twice the buffer under a flood) or `net.ipv4.udp_mem`; nothing in the docs or threat model states it. |
| B11 | medium | patch | The live-transfer Added bullet is one 453-word paragraph; "never served by both or by neither" fails on B1's path, "never opens a second backend session" on B2's, and "the datagrams it had in hand" describes an always-empty field. |
| B6, B7, B8 | n/a | reject | Fix edits this build's spec (frozen-block wording, change log, status); the status and notes are updated at step 5. |
| B12 | false | reject | The patch is two ranges on purpose: the 1.11.3 merge-back sits between them and is not this story's change. |
| V1 | medium | patch | `StreamSelector::adopted` raises the least-conn count for adopted connections; no test drives it, so emptying it fails nothing and the new generation would undercount backends carrying transferred sessions. |
| V2 | medium | patch | `ConnectionTracker::parkable_counts` feeds the preview's eligible/draining split; no test runs its filter, so dropping a condition would show pending reads as eligible. |
| V3 | medium | patch | `StreamLogObserver::transferred` records no SLA verdict; no test pins it, so a change would double-count every transferred session of a no-response UDP stream. |
| V4 | low | patch | `draftDrainsOnUpgrade` matches `Stream::drains_on_upgrade` for every shape validation accepts, but through a hand-typed table, not a vector set derived from the Rust rule (`.claude/rules/derived-not-transcribed.md`); fixed in the cycle rather than deferred, per the project rule of no debt in a cycle. |

## Design Notes

- Why brokered socketpairs and not two hops: no channel carries fds out of a worker today, and two hops copy every held buffer twice and add a supervisor round trip per item. The supervisors only create and hand out channel ends, in the directions that already exist; old worker `k` and new worker `k` then talk directly.
- First upgrade to 1.12.0 drains: the old generation is 1.11.x and has no channel. Transfer applies from 1.12.0 to any later release, and the docs and the preview say so.
- Slot `SO_RCVBUF`: Lorica runs without `CAP_NET_ADMIN`, so `SO_RCVBUFFORCE` is out; the request is a named constant, the kernel clamps it to `net.core.rmem_max`, the effective value is reported, and `docs/hot-upgrade.md` tells the operator when to raise `rmem_max` (the bound is pause times datagram rate).
- Timers cross as absolute `CLOCK_MONOTONIC` values: both generations run in one unit, so one time namespace.

## Verification

**Commands:**
- Full CI cargo gates in Docker (`scratchpad/full/gates.sh`: fmt, clippy with otel, every test line of `ci.yml`, `CARGO_BUILD_WARNINGS=deny`) -- expected: ALL GATES PASSED.
- Frontend gates (`pnpm check`, lint, vitest) -- expected: green.
- `tests-e2e-docker/run.sh` with the `hot-upgrade` phase (IV1 to IV5, rollback) and `--only-l4 --build` -- expected: no FAIL.

## Spike outcome (evidence for the ACs as amended)

**Status:** Spike done (2026-11-18), on `feat/v1.11.0` at `77212d46`.
**Prototype:** `spikes/12.16-live-transfer/` (standalone Cargo project,
excluded from the workspace, no production code touched).

### Recommendation: ships reduced

The core mechanism works and is not the risk the PRD feared. Passing a
connected socket with `SCM_RIGHTS` moves the kernel's whole TCP state
with it (receive and send queues, retransmission queue, SACK and window
state, a pending FIN or RST): across 21,798 connection transfers and
2,240 UDP session transfers under 1 % loss with reordering, about 3.9 GB
was checked byte for byte in both directions with no byte lost,
duplicated or reordered, one end row per connection, and every injected
fault in the handover protocol fell back to the old generation without
losing a connection. What did not hold up is three things the PRD
wrote, so the story ships with these changes and only these:

1. **AC #2 is amended: no quiesce wait.** Waiting until "no forwarded
   bytes are held in userspace" makes the park time the time the
   slowest peer takes to accept one buffer, which under loss is a TCP
   retransmission timeout or more, and never ends for a reader that
   stopped reading. A connection should instead park at once and carry
   the bytes its two buffers hold (at most one buffer per direction) in
   the transfer message. The handover pause drops from a p50 of 74 ms
   and a p95 of 238 ms (bounded only by `transfer_timeout`, reached in
   the runs) to a p50 of 1.3 ms and a maximum of 2.4 ms, and the "not
   quiesced in time" fallback disappears. `transfer_timeout` remains, as
   the bound on the new generation's `READY`, not on the connection.
   Connections in a PROXY-header, ClientHello or detection read still
   drain, as the PRD says (that is a choice of scope, not a limit the
   spike found).
2. **AC #5 is reduced to the upgrade.** The supervisor replaces a worker
   only after it has exited (`restart_worker`, called from the worker
   monitor in `lorica/src/startup/supervisor.rs`): its established
   connections and session sockets died with it, and nothing remains to
   hand over. "A worker the supervisor replaces hands its sessions over
   the same way" cannot be built; the slot-to-worker affinity across an
   upgrade (12.11 D-e) is what remains, and it holds.
3. **IV4 is reduced for UDP.** "No byte lost" cannot be asserted for
   datagrams under injected loss. The verifiable claim is: no datagram
   duplicated, no session re-created on the backend (one source port per
   client for the whole run), and datagrams dropped by the handover
   counted (`UdpRcvbufErrors`) and bounded. The bound is the pause times
   the client datagram rate against the slot socket's receive buffer; it
   was zero at 2,000 datagrams/s and about 870 datagrams per upgrade at
   25,000 datagrams/s with 1,000 TCP connections transferred alongside.

Two ordering rules come with it, both found by the spike and both
contradicting text written before it:

- **UDP: the new generation must not read a slot socket before the
  sessions on it are adopted.** Story 12.11 D-e lets both generations
  read the group between the new generation's attach and the old one's
  `quiesce`. For a stream that transfers, every client datagram read by
  the new generation in that window opens a second backend session; the
  `udp-naive` scenario reproduces it (249 sessions re-created over 20
  upgrades, 32 clients).
- **TCP: the new generation's abort path closes, it never shuts down.**
  Lorica closes a connection with `shutdown(Both)` then drop
  (`lorica-stream/src/tcp/engine.rs`); on sockets the old generation is
  about to resume, a `shutdown` acts on the shared socket. The
  `abort-shutdown` negative control breaks 8 connections out of 8.

Everything else in the PRD's ACs (#1, #3, #4, #6, #7, #8) is not
contradicted by the spike; #3's cap permits and bandwidth budget were
not prototyped (see "What remains unknown").

### Method

One Rust binary, two roles. `harness` runs a TCP backend, a UDP backend
and every client in one process, starts generation 0 of the proxy, and
checks the outcome. `proxy` is one generation. Generation `n` serves for
`--interval-ms`, then spawns generation `n+1` itself with one end of a
`SOCK_SEQPACKET` socketpair on fd 3 (the way the old supervisor execs
the new binary), hands over, drains what did not transfer and exits.
Every generation is a separate process with its own fd table and epoll
instance; 50 consecutive upgrades is 51 processes in a chain.

The forwarding loop mirrors `lorica-stream/src/tcp/forward.rs`: one
fixed buffer per direction (16 KiB), one read then the whole chunk
written before the next read, so "both directions reading or closed" is
the PRD's quiesce point. `--carry-held 1` parks at once instead and
serializes the unwritten part of each buffer.

The handover, old generation O, new generation N:

1. N sends `HELLO`. O stops accepting and stops reading the UDP slot
   socket, and sends `LISTENERS` (TCP listener, UDP slot socket).
2. O asks every forwarding connection to park. A connection parks by a
   compare-and-swap `PARK_REQ -> PARKED`; at `transfer_timeout` O swaps
   `PARK_REQ -> DRAIN`. Exactly one of the two wins. Each parked
   connection deregisters from O's epoll (`into_std`) before its fds
   leave. UDP session tasks stop and give back their upstream socket.
3. O sends one message per connection (state and both sockets) and per
   session (state and upstream socket), then `END` with the counts.
4. N answers `READY` once it holds everything; it forwards nothing yet.
   O sends `COMMIT`; N answers `COMMITTED` and only then forwards. O
   keeps its own descriptors until it reads `COMMITTED`.
5. No `READY` within the bound, or EOF before `COMMITTED`: O kills and
   reaps N, then resumes everything it parked (N provably never
   forwarded). A `COMMIT` without answer in time: O kills and reaps N,
   then reads what N had queued: `COMMITTED` there means N forwarded and
   O must not resume. N treats `ABORT` as "close what you received" and
   a bare EOF after `READY` (O died without deciding) as a commit, which
   is safe because O sends `ABORT` before it ever resumes.

State that crosses: connection id, client address, both direction
states (reading, closed, or with `--carry-held` the held bytes), byte
counters, start time, last activity and the total-duration deadline as
absolute `CLOCK_MONOTONIC` values, the hop count. A session crosses with
its client address, counters and times.

Traffic, all at once in each scenario: long connections (1 MB/s each way,
paced, until the run ends, then the backend sends a 64 KiB tail after the
client's FIN); churn connections (16 workers opening connections of
0 to 256 KiB each way at full speed, closing in either order, so
half-closed connections cross handovers, and 10 % aborted with an RST
after 0 to 60 ms); UDP clients (one 64-byte request every 2 ms, one
response each). Every byte is a deterministic stream both ends generate,
compared byte for byte and hashed (FNV-1a) per direction; UDP requests
carry a sequence number and the backend records the source ports it
sees per client. Every generation logs `TRANSFER` events and `END` rows;
the harness checks one `END` row per connection whose counters equal
what the two ends counted.

Network: `tc netem` on the container's loopback (MTU set to 1500), TCP
only unless `NETEM_UDP=1`. "Lossy" is `delay 2ms 1ms loss 1%
reorder 5%`; "harsh" is `delay 5ms 3ms loss 5% duplicate 1% reorder
25%`. The kernel's `TcpRetransSegs` is reported per run so the
retransmissions during handovers are a fact, not an assumption (tens of
thousands per run).

`run-all.sh` builds and runs every scenario; `run.sh` is the in-container
entry point. Cargo runs in `rust:1-bookworm`; the scenarios run in
`debian:bookworm-slim` with `iproute2`, `--init` and `NET_ADMIN` on that
container only. Dependencies: tokio, nix and libc, all at the versions
the workspace `Cargo.lock` pins (checked: the spike's lockfile is a
subset of the workspace's).

### Machine

Intel Core Ultra 9 285K, 24 logical CPUs visible to Docker, 95 GiB RAM,
Windows 11 host, Docker 29.9.3 on WSL2, Linux kernel
6.18.33.2-microsoft-standard-WSL2, Rust 1.99.1, tokio 1.54.1. Client,
proxy and backend share one container's loopback: no NIC, no second
host.

### Measurements

All runs 2026-11-18, every TCP connection checked byte for byte.
"Pause" is the time from the old generation's park request to the new
generation's adoption, which is what every transferred connection sees.
"Protocol" is `END` sent to `COMMITTED` received.

| Scenario | Upgrades | TCP transfers | UDP transfers | Failed | Pause p50 / p95 / max (ms) | Protocol p50 (ms) | UDP lost by handover |
|---|---|---|---|---|---|---|---|
| `baseline` (no upgrade, lossy) | 0 | 0 | 0 | 0 of 1,818 | - | - | 0 |
| `main` (lossy, quiesce wait) | 50 | 631 | 200 | 0 of 2,173 | 74 / 238 / 1,002 | 0.38 | 3,521 of 26,004 |
| `main-carry` (lossy) | 50 | 653 | 200 | 0 of 2,504 | 1.28 / 1.78 / 2.28 | 0.33 | 0 of 26,004 |
| `harsh` (quiesce wait) | 50 | 368 | 128 | 0 of 391, 2 fallbacks | 216 / 862 / 1,002 | 0.35 | 11,273 of 26,000 |
| `harsh-carry` | 50 | 752 | 200 | 0 of 505 | 1.79 / 2.20 / 2.35 | 0.37 | 0 of 26,004 |
| `udp-netem` (netem on UDP too) | 50 | 131 | 400 | 0 of 253 | 33 / 217 / 377 | 0.32 | 5,387 (plus netem's own) |
| `scale` (1,000 long, quiesce wait) | 10 | 9,544 | 500 | 0 of 1,000 | 37 / 44 / 44 | 2.82 | 8,724 of 288,950 |
| `scale-carry` | 10 | 9,409 | 500 | 0 of 1,000 | 43 / 52 / 52 | 2.91 | 12,703 of 289,200 |
| `stall` (reader pauses 2.5 s, quiesce wait) | 12 | 46 | 24 | 0 of 512, 1 fallback | 39 / 68 / 1,002 | 0.34 | 781 of 10,262 |
| `stall-carry` | 12 | 52 | 24 | 0 of 469 | 0.89 / 1.09 / 1.09 | 0.30 | 0 of 10,262 |
| `faults` (9 injected faults) | 20 | 176 | 64 | 0 of 725 | 65 / 205 / 232 | 0.32 | 6,662 of 14,204 |
| `total-timeout` (3 s cap) | 15 | 36 | 0 | 0 of 4 | 0.58 / 24 / 31 | 0.28 | - |
| `udp-naive` (negative control) | 20 | 0 | 640 | 249 sessions re-created | 1.7 / 3.0 / 16 | 0.34 | 31 |
| `abort-shutdown` (negative control) | 6 | 24 | 0 | 8 of 8 | - | - | - |

`scale` is from a rerun after the harness's backend listen backlog was
raised: the first run lost 4 connections at startup, before any upgrade
(`hops=0`), to the default backlog. Every other row is from one full
run of `run-all.sh`.

Reading the table:

- **Transfer success**: every handover that was not sabotaged committed
  (50/50, 12/12, 10/10, 15/15). Under `faults`, 8 handovers aborted on
  purpose and their retries committed; one commit was presumed after
  the old generation died after `READY`. No connection was lost,
  duplicated or served by two generations.
- **Bytes**: zero lost, duplicated or reordered in both directions in
  every non-control scenario, with up to 178 MB of kernel in-queue bytes
  summed across parked sockets in one run (`main`), and 2.5 MB of
  userspace bytes carried in `harsh-carry`.
- **Accounting**: exactly one `END` row per connection in every run,
  counters equal to what both ends counted, `TRANSFER` rows in between,
  up to 50 hops for one connection. A handful of RST-ing clients per run
  never reached any generation (the kernel dropped them from the accept
  queue); `baseline` shows the same without an upgrade.
- **Timers**: in `total-timeout` the 4 capped connections ended
  `total_timeout` within 3.0 to 4.1 s of their start after 9 hops each
  (the check interval is 1 s).
- **Scale**: the pause grows by about 40 to 50 microseconds per
  connection (deregister, ioctls, re-register, task spawn): 43 ms for
  1,000 connections, with the protocol itself 3 ms.
- **UDP**: one source port per client at the backend in every
  non-control run. The losses in the table are all `UdpRcvbufErrors`
  (the slot socket's queue overflowing while nobody reads it), so they
  follow the pause, not the transfer.

### Races found, and how each was handled

| # | Race | Found how | Handled in the prototype | For 1.12.0 |
|---|---|---|---|---|
| 1 | Bytes read but not yet written (the userspace buffer) | `main`, `harsh`, `stall` | Quiesce wait (as written) or carry the held bytes | Carry the held bytes (AC #2 amended) |
| 2 | One handover batch waits for its slowest connection, and UDP reading stops for the whole TCP park | pause = slowest connection; `UdpRcvbufErrors` | Carrying makes the park immediate | Hand UDP in its own phase, do not stop slot reads for the TCP park; decide slot `SO_RCVBUF` |
| 3 | A connection reaching the quiesce point as the deadline fires | design, then `main` (a park at 1,002 ms, no fallback) | Compare-and-swap on a per-connection mode, one winner | Same |
| 4 | An accept in flight, a connection still connecting to its backend | design | Not eligible, drains on the old generation (up to 97 per run) | Same; stop accept by a flag, never by aborting the task (an aborted task drops an accepted socket) |
| 5 | Half-closed connections | churn connections close in both orders | Each direction's state (reading, closed) crosses | Same |
| 6 | FIN or RST arriving mid-handover | churn and RST clients | Nothing to do: the kernel holds it, the owner reads it after adoption | Same. A lost RST leaves a connection to its idle timeout, as without an upgrade |
| 7 | Kernel buffers and TCP retransmission state | in/out-queue bytes at park, `TcpRetransSegs` | Nothing to do: they are the socket, and the socket moves | Same |
| 8 | An fd left registered in the old generation's epoll | design (`epoll(7)`: an interest entry goes away only when every fd on the open file description is closed) | Deregister before sending (`into_std`) | Same. Not tested in the negative |
| 9 | State shared by both generations' descriptors: `O_NONBLOCK`, socket options | design | Both generations non-blocking | Never change file status flags or socket options on a socket being transferred |
| 10 | Readiness of a socket registered a moment ago | smoke run: 2 datagrams dropped | UDP sends by the syscall (`send`, `sendto`), not tokio's `try_send` | Lorica's `udp/session.rs` already sends with `sendmsg`; keep it that way on adopted sockets |
| 11 | Abort path shutting down shared sockets | `abort-shutdown`: 8 of 8 broken | The new generation only closes on abort | The engine's close (`shutdown(Both)`) must not run on an abort |
| 12 | Split ownership: who forwards when the handshake fails | `faults`: 9 points | `READY` / `COMMIT` / `COMMITTED`; O keeps its fds until `COMMITTED`; kill and reap before resuming; presumed commit on bare EOF | Same protocol |
| 13 | UDP: a datagram read by the new generation before its session arrives | `udp-naive` | New generation reads slot sockets only after adoption | Changes 12.11 D-e's overlap for transferring streams |
| 14 | UDP: ephemeral source port of the upstream socket | backend port sets | The upstream fd moves, the 4-tuple stays | Same |
| 15 | Timers: idle and total | `total-timeout` | Absolute `CLOCK_MONOTONIC` deadlines cross; the parked time counts as idle | Same; both generations must share the time namespace (they do under one unit) |
| 16 | Access-log row ownership | every run | `TRANSFER` event rows; the generation that ends the connection writes the one `END` row, with cumulative counters | Same; metrics must count only what each generation forwarded, the log row the cumulative total |
| 17 | Descriptors in flight | design | Not exercised (container limit far above 2,000 in flight) | `SCM_RIGHTS` in flight count against the sender's `RLIMIT_NOFILE` (`lorica-worker/src/stream_ctl.rs`); chunk with stop-and-wait as `stream_ctl` does |

### What remains unknown

- **Lorica's topology.** The prototype has one process per generation.
  In Lorica a connection lives in a worker, and today fds travel only
  supervisor to supervisor (`transfer.sock`) and supervisor to worker
  (`stream_ctl`); nothing carries a socket from a worker back out. The
  1.12.0 cycle has to choose between a direct old-worker-to-new-worker
  channel (slot `k` to worker `k`) and two hops through the supervisors,
  and the extra latency of either is unmeasured.
- **Cap permits and the bandwidth budget (AC #3).** The per-generation
  caps regions of Story 12.5 D-d and the token bucket were not
  prototyped. Re-registering a permit before releasing the old one is
  plain bookkeeping on paper; it has not run.
- **Other kernels and a real network.** Only WSL2's 6.18 kernel on
  loopback. `SCM_RIGHTS` and socket state are decades old and stable,
  but Debian 12 (6.1), Ubuntu 24.04 (6.8) and RHEL 9 (5.14) were not
  run, and no NIC offload, conntrack or second host was involved.
- **UDP at high datagram rates.** The pause is short but not zero; how
  much a slot socket must queue (and whether Lorica raises its
  `SO_RCVBUF`, which needs `net.core.rmem_max` or `CAP_NET_ADMIN` for
  `SO_RCVBUFFORCE`) is a decision, not a finding.
- **The Integration Verifications as written.** IV1 (an interactive SSH
  session) and IV2 (a DNS client) were not run; the spike used
  synthetic, checksummed streams, which are stricter on bytes but say
  nothing about a real client's timers.

### Constraints from the Phase 1 audit (2026-11-21)

Recorded in the PRD under "Story 12.16", "Constraints recorded by the
Phase 1 audit"; the 1.12.0 cycle starts from them with the outcome
above.

- **AC #3 holds for transferred connections only.** The caps regions
  are per generation, so the connections that drain keep the
  up-to-twice-the-caps window of the threat model's residual risk #19,
  and each upgrade gives every source a fresh rate burst. This answers
  half of "Cap permits and the bandwidth budget" above: the permit of a
  transferred connection moves, the drained remainder does not.
- **The worker-to-worker path above is a channel of its own**, not an
  extension of `stream_ctl`: length-prefixed, able to carry the held
  bytes of the no-quiesce park (outcome item 1) and fds out of a
  worker, with `stream_ctl`'s stop-and-wait flow control and its bound
  on fds in flight.

## Story history

- 2026-11-18: Spike outcome recorded (Romain G.). Status: Spike done.
- 2026-11-21: Constraints from the Phase 1 audit recorded (A-M4 on AC
  #3, A-L4 on the transfer channel) (Romain G.).
- 2026-12-12: The 1.12.0 cycle adopts the outcome above as written,
  plus three additions (UDP datagrams in hand travel with the session,
  forwarding to the old generation for a session that fails adoption,
  a `transfer` switch in the upgrade policy). The PRD's ACs and IVs are
  amended accordingly, under "Story 12.16", "Decided at the start of
  the 1.12.0 cycle" (Romain G.).
