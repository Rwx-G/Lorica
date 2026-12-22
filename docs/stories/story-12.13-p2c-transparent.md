---
title: 'Story 12.13: Weighted P2C and transparent proxying'
type: 'feature'
created: '2026-12-12'
status: 'done'
baseline_commit: '52311fb7492d7326acf97e242087f17bb8c3960d'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-12-context.md'
  - '{project-root}/docs/prd/epic-12-v1.11.0.md'
---

# Story 12.13: Weighted P2C and Transparent Proxying

**Epic:** [Epic 12 - TCP and UDP Stream Proxying (v1.11.0 and v1.12.0)](../prd/epic-12-v1.11.0.md)
**Author:** Romain G.
**Blocks:** Stories 12.14 and 12.15 (their shape changes ride the format-4 move made here), Story 12.17 (`proxy_bind ... transparent` maps to this field), Story 12.18 (IVs join the L4 phase).

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Lorica's balancing lacks weighted power of two choices, and a stream cannot connect to its backend from the client's own address, two rows where nginx, HAProxy and Envoy are ahead. The canonical format must move to 4 for Phase 2, and nothing yet says what a 1.11.x rollback does with the new values.

**Approach:** Add `p2c` to `LoadBalancing` for routes and streams, and an opt-in `transparent` flag on TCP streams that binds the backend socket to the client address with `IP_TRANSPARENT`, gated on a capability the default unit does not grant. Move the canonical format to 4 once, strict, and make every new value survive or fail loudly on a rollback.

## Boundaries & Constraints

**Always:**
- P2C: two distinct candidates drawn from the already-filtered candidate set with probability proportional to `weight`; the one with fewer open connections (the existing per-process counters) wins; a tie goes to the first draw; one candidate means that candidate. Deterministic for a given `random_seed` `u64`. Valid on HTTP routes, TCP streams and UDP streams.
- `transparent`: TCP streams only; mutually exclusive with `source_addresses`; binds `(client_ip, 0)` with `IP_BIND_ADDRESS_NO_PORT`, where `client_ip` is `record.client` (the PROXY-carried address when PROXY accept supplied one). A PROXY `LOCAL` or `UNKNOWN` header leaves no client address: that connection connects from the node's own address and is counted (`transparent_fallback`), never refused.
- The capability is probed once at supervisor start by setting `IP_TRANSPARENT` on a throwaway socket (the kernel's own rule, no `/proc` parsing). Without it, a transparent stream is `BindState::Failed` with `BindFailureKind::TransparentCapability`, at bind and when an already-bound stream is edited to transparent (re-check of held bindings each reconcile pass; `BindKey` is not widened).
- `CANONICAL_FORMAT_VERSION` 3 to 4, strict equality kept; the reason (a rolled-back control plane's defaults would silently disable transparency and detection on followers) is written beside it. Migrations start at 86.
- Every copy of the `LoadBalancing` value list is rendered from `LoadBalancing::VARIANTS` or asserted against it, including the three OpenAPI route schemas that miss `least_conn` today.
- HTTP non-regression: a route without `p2c` selects exactly as before.
- **Rollback-safe algorithm storage (owner decision 2026-12-12).** A 1.11.x binary reads an unknown `load_balancing` as `ConfigError::Corrupt` and `list_routes`/`list_streams` fail whole (`r??`): a `p2c` route would keep the node from starting, a `p2c` stream would unbind every stream and stop certificate reloads. So migration 86 adds `load_balancing_ext TEXT NULL` to `routes` and `streams`. A value 1.11.x knows is written to `load_balancing` with `ext` NULL; `p2c` is written as `load_balancing = 'least_conn'` and `load_balancing_ext = 'p2c'`; the reader takes `ext` only when it is present and known and `load_balancing` is `least_conn`, else `load_balancing` (so an edit a rolled-back 1.11.x node made, which leaves `ext` untouched, survives the roll-forward). A rolled-back node serves `p2c` routes and streams as `least_conn` and starts. The canonical blob carries the one logical value (format 4).
- **Raw sockets taken away from workers (owner decision 2026-12-12).** `CAP_NET_RAW` lets an `AF_INET` raw socket receive a copy of every inbound TCP or UDP datagram addressed to the host (`raw(7)`), not only spoof. Every worker therefore installs a seccomp filter at start, always, capability or not: `socket()` (and `socketpair()`) with type `SOCK_RAW` or `SOCK_PACKET` fails with `EPERM`; any other syscall is allowed; the filter checks the architecture and is implemented for x86_64 and aarch64 (other architectures log once and run unfiltered). Built with libc (`prctl(PR_SET_NO_NEW_PRIVS)`, `PR_SET_SECCOMP`, a hand-written BPF program), no new dependency. The guide and the threat model state the residual (`SO_BINDTODEVICE`, which the capability also permits).

**Never:**
- No new dependency (socket2 0.6 `set_ip_transparent_v4/_v6` and libc are already there).
- No transparent mode on UDP, no client source port reuse, no Lorica-managed policy routing or firewall rules.
- No change to `LocalCheck`, to `BindKey`, or to the frozen `STREAM_ENGINE_COLUMNS`.
- No automation or MCP write path for `transparent` (D9: streams are read-only there; the field appears in reads).

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| P2C pick | weights 5/1, 1 and 9 open connections | lighter-loaded of two weighted draws | N/A |
| P2C single | one healthy candidate | that candidate | N/A |
| Transparent TCP | client 192.0.2.10, capability held | backend sees peer 192.0.2.10 | setsockopt failure ends `connect_failed`, counted `source_bind_failed` |
| Transparent after PROXY | trusted LB sends PROXY v2 for 198.51.100.7 | backend sees 198.51.100.7 | N/A |
| PROXY LOCAL on transparent | LB health check, `LOCAL` command | connects from node address | counted `transparent_fallback` |
| No capability | create or edit a transparent stream | stream Failed, kind `transparent_capability`, audit row, alert | other streams and HTTP unaffected |
| Transparent on UDP | API create | 422 naming the field | refused at validation |
| Transparent + `source_addresses` | API create | 422 | refused at validation |
| Rollback to 1.11.x | `p2c` route and stream stored | 1.11.2 starts and serves them as `least_conn` | N/A |
| Raw socket in a worker | `socket(AF_INET, SOCK_RAW, IPPROTO_TCP)` | `EPERM`, with or without `CAP_NET_RAW` | N/A |

</frozen-after-approval>

## Code Map

- `lorica-config/src/models/enums.rs:29` -- `LoadBalancing`; add `P2c` (`p2c`) and `strum::VariantArray`.
- `lorica/src/proxy_wiring/lb.rs:195` -- `select_index`, the only production exhaustive match; `random_seed` (:167) gives one `u64`: split or rehash it for the second draw, do not use `rand`. Weights are `i32` 1..=1000 (`backend.rs:88,92`).
- `lorica-api/src/connections.rs` (`BackendConnections`, per process), `lorica/src/stream_engine.rs:120,212` (`StreamSelector`, one per process, counts TCP connections and UDP sessions) -- P2C's load signal; TCP counts at `connected()`, so in-flight connects are not counted (already true for `least_conn`; say so in `docs/streams.md`).
- `lorica-config/src/models/stream.rs` -- `Stream` (:98), `TCP_ENGINE_FIELDS` (:1035, add `transparent` with `OnUdp::KeepsDefault`), `reset_for_shape` (:1518/1538), `validate_protocol_settings` (:2196, P2C allowed on UDP), `validate_source_addresses` (:2247, exclusion).
- `lorica-config/src/store/{mod.rs,streams.rs,routes.rs,row_helpers.rs}` -- `MIGRATIONS` last is 84 (:219); `add_column_if_absent` (:1974); `STREAM_COLUMNS` (:24), `row_to_stream` (:212), insert/update; `row_to_route` (:118). Migration test pattern: `a_certificate_stored_before_migration_82_reads_with_no_contact` (:3128).
- `lorica-config/src/canonical.rs` -- version (:129) and doc history (:95-128); `the_canonical_format_version_is_three` (:2444), `every_1_11_0_shape_rides_format_version_three` (:3042) become version-4 tests; add "a version-3 blob is refused by version" beside :3157; `CANONICAL_SHAPE_DIGEST` (:2641); reword "version-3" comments (:401, :1745, :2208, :2237, :2376).
- `lorica-stream/src/tcp/connect.rs:532` (`open()`) -- set `IP_TRANSPARENT` via `SockRef` before bind; `lorica-stream/src/selection.rs:147` (`Rotation::sources`) returns `[client_ip]` for a transparent stream; family mismatch follows the existing `source_family_mismatch` path; `tcp/engine.rs:560-571,874` give `record.client`.
- `lorica-worker/src/stream_sockets.rs:57,78` -- `BindFailureKind` + `ALL` (`[_; 7]` to 8); contract tests :472 and `lorica-api/src/streams/tests.rs:2811`.
- `lorica/src/startup/stream_plane/bind.rs` -- `bind_one` (:347) pre-bind checks, `fail()` (:319), `retryable()` (:41); injectable probe modelled on `SourcePortsReader` (`stream_plane/mod.rs:142`, `budget.rs:121`); `lorica-stream/src/reconcile.rs:49` (`BindKey`, do not widen).
- `lorica-worker/src/manager.rs:296-370` -- workers are fork + exec of the same binary; no capability dropping anywhere. The seccomp filter installs in the worker entry, after exec, before any socket is opened.
- API and surfaces: `lorica-api/src/streams.rs` (`StreamResponse` :112, requests :660/:804, `EngineSettings` :931), `lorica-api/openapi.yaml` (route schemas :8446, :8903, :9349; `StreamResponse` :11403/:11495; bind-failure prose :12229/:12245), `lorica-api/tests/route_bounds_fixture.rs` (renders `route-bounds.generated.ts`; add `LOAD_BALANCING_VALUES` and assert the four `enum:` lines; helpers in `compression_fixture.rs:282`, `openapi_contract.rs:2104`), `lorica-api/src/automation/read/plane_tests.rs:45` (`AUTOMATION_READ_FIELD_NAMES`).
- Dashboard: `lib/api.ts:3588` (`StreamLoadBalancing` becomes `typeof LOAD_BALANCING_VALUES[number]`), `lib/proxy-wording.ts:12`, `components/route-tabs/RoutingTab.svelte:45,542-570`, `lib/stream-form.ts:65-134,331,429`, `lib/streams.ts:112,226` (`StreamBadgeKind` `transparent`), `test-stream-fixtures.ts`.
- Tests: `lorica/src/proxy_wiring/tests.rs` (`select_index_*` :4938-5058; `test_least_conn_*` :462/:490 copy the logic inline and cannot fail: rewrite on `select_index`), `lorica/tests/stream_engine_adapters.rs:120-182`, `lorica-config/src/models/tests.rs:8` (round trip misses `least_conn`), `lorica-api/src/streams/tests.rs:2843` (replace hand list with `VARIANTS`).
- Docs: `docs/cluster.md` (new "From 1.11.x to 1.12.0" beside :1560), `docs/hot-upgrade.md` (rollback), `docs/streams.md` (:29-31, :121-125, :135, :356, :612-618, :795-810, :1119, :1713, parity table ~:2002, bind kinds :445), `docs/security/hardening-guide.md:451` (placeholder; drop-in in the `nofile.conf` format :470-474), `docs/security/threat-model.md:295,322`, `docs/architecture.md:145`, `docs/architecture/data-models-and-schema-changes.md:49,149`, `docs/architecture/source-tree.md:16`, `COMPARISON.md:397`, `CHANGELOG.md`.
- E2E: `tests-e2e-docker/docker-compose.l4.yml` (`lorica-streams` :50, `streams-probe` :87 has `NET_ADMIN` and iproute2), `entrypoint-streams.sh:18-20` (`setpriv --ambient-caps`: add `+net_raw` behind an env var, `streams-single` stays without it for AC #3), `l4/scenarios.tsv`, new `l4/scenarios/12.13.sh` modelled on `12.3.sh:575-599`, `test-runner/l4/tcp_backend.py` (prints `peer=`).

## Tasks & Acceptance

**Execution:**
- [x] Lot 1 (cargo, first): `enums.rs`, `lb.rs`, `proxy_wiring/tests.rs`, `stream_engine_adapters.rs`, `models/tests.rs`, `stream.rs` validation -- P2C variant and selection, `VariantArray`, the rewritten least-conn tests, a seeded distribution test (seeds `0..N`, wide window), HTTP non-regression for every other algorithm.
- [x] Lot 2 (cargo, after 1): store and migrations 86+ (`load_balancing_ext` on routes and streams, `transparent`), the ext reader and writer rule, `transparent` model field and validation, canonical format 4 with its tests and digest, rollback tests on the stored values.
- [x] Lot 3 (cargo, after 2): `connect.rs`, `selection.rs`, `stream_sockets.rs`, `stream_plane/bind.rs` and reconcile re-check, capability probe, `transparent_fallback` counter, the worker seccomp filter (`lorica-worker`, with tests that a raw socket is refused and a TCP, UDP and Unix socket is not).
- [x] Lot 4 (cargo + frontend, after 2, parallel with 3): API structs, OpenAPI, rendered `LOAD_BALANCING_VALUES` fixture and its assertions, automation read field list, dashboard types, labels, help modal, stream form, badge, tests.
- [x] Lot 5 (docs, last): every doc in the Code Map, CHANGELOG under Added and Security, PRD wording fixes (`row_to_route`, the capability's real cost).
- [x] Lot 6 (e2e, after 3): compose capability switch, policy routing in `streams-probe`, `12.13.sh` with IV1, the no-capability failed state, P2C spread, the rollback scenario moved to the 1.11.2 binary with a `p2c` route and stream (`docker-compose.l4.yml`, `docker-compose.yml`, `l4/build-images.sh`, `l4/scenarios/12.1.sh`), registry rows.

**Acceptance Criteria:**
- Given a route or stream on `p2c` with weights 1 and 9, when 10,000 selections run over seeds `0..10000` with equal loads, then the heavier backend wins between 80 % and 95 % of them, and with unequal loads the lighter-loaded draw always wins.
- Given the L4 phase, when IV1 runs, then the backend's `getpeername` is the client's address.
- Given a node without `CAP_NET_RAW`, when a stream is created or edited to `transparent`, then it is Failed with `transparent_capability`, one audit row and one alert, and HTTP is unaffected.
- Given a 1.12.0 database with a `p2c` route, when the 1.11.2 binary opens it, then it starts and serves the route as `least_conn`, proven by a unit test that the `load_balancing` column holds only values 1.11.x parses, and by the e2e rollback scenario on the real 1.11.2 binary (Lot 6).
- Given a 1.11.x control plane blob (format 3), when a 1.12.0 node decodes it, then it is refused by version.
- Given a worker, when it opens a raw socket, then the call fails with `EPERM`, and every e2e profile passes with the filter on.
- Given every gate (`cargo test --workspace`, clippy with `CARGO_BUILD_WARNINGS=deny`, `cargo audit`, frontend gates), then all are green at every lot's commit.

## Implementation Notes

## Spec Change Log

- 2026-12-12, owner decision during Lot 4: the two validation rows of the matrix say 422, not 400. The API answers 422 to any model-rule break (as it does for `peak_ewma` on UDP) and 400 only to a malformed request; the 400 was a spec error.

- 2026-12-12, orchestrator, Lot 3 (security tightening of the frozen seccomp line, reported to the owner): netlink sockets stay allowed (`getifaddrs` in the workers opens one; it is not a raw IP socket); the filter is installed with `seccomp(SECCOMP_FILTER_FLAG_TSYNC)` so threads started earlier are covered; a foreign-architecture syscall gets EPERM; a failed install exits the process. `io_uring_setup` also fails with EPERM, since `IORING_OP_SOCKET` would otherwise open a raw socket around the filter. The filter covers every Lorica process (supervisor at start, single-process mode, workers), because the capability is process-wide and the management API runs in the supervisor.

- 2026-12-12, owner decision during Lot 6: the `load_balancing_ext` reader honours `ext` only when `load_balancing` is `least_conn`. Found by the e2e agent: a 1.11.x node edits `load_balancing` and never touches `ext`, so "ext wins" would silently revert a rollback-time edit on roll-forward. Frozen Boundaries line amended with the owner's approval.
- 2026-12-12, orchestrator: the canonical format move to 4 rode Lot 1, since adding the `p2c` variant changes the shape digest and every lot's commit must be green.
- 2026-12-20, owner decision (frozen block): the 1.11.3 merge-back took migration 85, so every 1.12.0 migration moved up by one (85 to 89 became 86 to 90). The Boundaries block said migrations start at 85 and that migration 85 adds `load_balancing_ext`: they start at 86, and 86 adds it. The numbers in this spec now name the migrations as they ship; nothing else changed.

## Review Triage Log

| Id | Layer | Finding | Verdict | Route | Evidence |
|----|-------|---------|---------|-------|----------|
| VG1 | verification-gap | `bind.rs` edit-to-transparent test cannot see the pre-commit release | medium | patch | Deleting the `release_stale` call leaves the test green because `bind_desired` emits the same events; assert on `release_stale`'s own return and the Detach first. |
| VG2 | verification-gap | The documented `CAP_NET_RAW` drop-in is never applied under the real unit | medium | patch | No CI or e2e applies it; `dist/tests/deb-upgrade.sh` already boots the unit, so it can apply the drop-in and assert the workers' effective set holds `CAP_NET_RAW`. |
| VG3 | verification-gap | Capable branch of the transparent engine test binds 127.0.0.2/3, local without `IP_TRANSPARENT` | low | patch | `127.0.0.0/8` is local, so the branch passes without the option; use a TEST-NET client as the probe test does. |
| EC1+BH1 | edge-case, blind | A kernel or sandbox without seccomp filter support refuses to start Lorica | medium | patch | `install_seccomp_filter` exits 1 on any error; the spec already runs unfiltered on an unsupported architecture, so EINVAL from `PR_SET_SECCOMP` takes the same path with a warning, and the CHANGELOG says under Changed where Lorica now refuses to start. |
| EC2+EC8 | edge-case | `setcap` install: supervisor probe passes, workers exec'd under no_new_privs lack the capability | false | reject | Tested in Docker with a `cap_net_raw+ep` binary: started without no_new_privs, the parent gains the capability and a child exec'd after setting no_new_privs keeps it; started under no_new_privs (the unit), neither has it. Probe and workers always agree. `CAP_NET_ADMIN` passing the probe is correct (the kernel grants the option for it). |
| EC3+EC4+EC7+BH5 | edge-case, blind | Rows edited by a rolled-back 1.11.x keep `transparent = 1` beside UDP or `source_addresses` | high | patch | 1.11.x never writes the column; back on 1.12.0 a UDP stream is held failed for `transparent_capability`, every API edit is refused 422 and the dashboard cannot clear the hidden toggle, and replication validation may refuse the snapshot. The reader normalises, as for `load_balancing_ext`: the 1.11.x edit is the newer intent, so `transparent` reads false on UDP or beside `source_addresses`, and the bind check also requires TCP. |
| EC5 | edge-case | Clock stepped backwards: acknowledge refused 422, or new alerts read as acknowledged | low | patch (first half) / reject (second half) | Clamping `up_to` to now is a direct correction; alerts stamped before a stored mark after a backward step need a clock step of the alert window, unlikely, and the fix would add state. |
| EC6 | edge-case | Transparent stream with a loopback backend fails at connect | low | reject | Needs `allow_local_backend` plus transparent to a loopback backend, an unlikely configuration; the failure is loud (`connect_failed`), and the fix would add a validation rule. |
| BH2 | blind | Stacked-filter headroom is not observable | low | patch | The install already reads `/proc/self/status`; log `Seccomp_filters` with the install line so an operator sees it grow across hot upgrades. |
| BH3 | blind | Residual risk list omits `SO_MARK` (permitted by `CAP_NET_RAW` since Linux 5.17) | medium | patch | Lorica's code sets neither `SO_MARK` nor `SO_BINDTODEVICE`; if no dependency does either, the filter refuses both with EPERM and the residual list shrinks to binding foreign addresses; otherwise document `SO_MARK`. |
| BH4 | blind | A PROXY-carried address becomes the transparent source unchecked | medium | patch | Unspecified, loopback, multicast or broadcast carried addresses cannot be a connect source; fall back to the node address, counted `transparent_fallback`, and state in T12 and `docs/streams.md` that a trusted PROXY peer chooses the source address. |
| BH6 | blind | OpenAPI promises a JSON 422 for an unknown field on acknowledge; axum answers plain text | low | patch | No `JsonRejection` mapping exists in `lorica-api/src`; document what the endpoint actually answers, as other endpoints do. |
| BH7 | blind | Acknowledge offered on a node without a log store, where it can only 503 | low | reject | A node without a log store is a degraded state, rare, and telling it apart needs a new response field. |
| BH8 | blind | The capability probe blames a missing capability for any socket error | low | patch | Only EPERM means a missing capability; any other error is reported as itself. |
| BH9 | blind | An unknown `load_balancing_ext` warns on every read | low | reject | Only after rolling back from a release newer than 1.12.0; deduplicating needs state. |
| BH10 | blind | No TOML export/import round-trip test for `p2c` and `transparent` | medium | patch | A backup that lost either would silently change behaviour on restore; add the round-trip and import-preview tests. |

## Design Notes

P2C on one seed: `let a = weighted_pick(seed); let b = weighted_pick_excluding(a, mix(seed));` where `mix` is a fixed 64-bit finaliser (splitmix64), so tests stay deterministic and production keeps `random_seed(&Instant)`.

Capability probe: `socket2::Socket::new(Domain::IPV4, Type::STREAM, None)?.set_ip_transparent_v4(true)` at supervisor start; `EPERM` means absent. A hot upgrade inherits the old process's capabilities, so adding the drop-in needs a full restart; `docs/hot-upgrade.md` and the guide say so.

## Verification

**Commands:**
- `cargo test --workspace` in the Docker gate with `CARGO_BUILD_WARNINGS=deny` -- expected: green.
- `cargo clippy --workspace --all-targets --features lorica/otel -- -D warnings` -- expected: green.
- `cargo audit` -- expected: clean against `.cargo/audit.toml`.
- Frontend: `pnpm check`, `pnpm lint`, `pnpm test` in `lorica-dashboard/frontend` -- expected: green.
- L4 profile `streams` with the 12.13 scenarios -- expected: pass.
