---
title: 'Story 12.14: Active health checks for UDP backends'
type: 'feature'
created: '2026-12-12'
status: 'done'
baseline_commit: 'ca6b59b0c1ecf8aba57ca013c6c5f42c9eb5dac3'
route: 'dispatch'
review_loop_iteration: 1
context:
  - '{project-root}/docs/stories/epic-12-context.md'
  - '{project-root}/docs/prd/epic-12-v1.11.0.md'
  - '{project-root}/docs/stories/story-12.13-p2c-transparent.md'
---

# Story 12.14: Active Health Checks for UDP Backends

**Epic:** [Epic 12 - TCP and UDP Stream Proxying (v1.11.0 and v1.12.0)](../prd/epic-12-v1.11.0.md)
**Author:** Romain G.
**Blocks:** Story 12.17 (nginx `max_fails` diagnostics point at these checks), Story 12.18 (IVs join the L4 phase).

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Since Story 12.5 D-i the circuit breaker counts only ICMP errors on UDP, so a UDP backend that stops answering without ICMP (a hung DNS resolver) stays in the pool; UDP backends cannot carry an active check at all, `close_on_backend_down` is refused on UDP, and a range stream's portless backend has no way to be probed.

**Approach:** Add UDP check kinds (`udp_template` with a DNS template, `udp_send_expect`) run by the health loop, an optional `health_check_port` on every backend that any probe targets instead of the traffic port, replace the "no checks on UDP / on portless" link rules with rules on the check kind and the check port, and lift `close_on_backend_down` on UDP. Every new stored value stays harmless to a node rolled back to 1.11.x.

## Boundaries & Constraints

**Always:**
- Kinds: `udp_template { template, timeout_ms }` and `udp_send_expect { send, expect, timeout_ms }` in `HealthCheck`. `send` is required on UDP (a datagram must go out); `expect` may be empty, meaning any response datagram passes. One connected `SOCK_DGRAM` socket per probe; one deadline (`timeout_ms`, clamped as TCP's) covers send and receive; an ICMP error reported on the connected socket (`ECONNREFUSED`) fails the probe at once; no answer before the deadline fails it. Payload and expectation limits, matching and the D9 payload rule are Story 12.7's: `udp_send_expect` carries a raw payload (`carries_raw_payload` true), `udp_template` does not.
- UDP catalogue beside `TCP_CHECK_TEMPLATES`, rendered to the same consumers (Rust name enum, generated TypeScript fixture, `docs/health-checks.md` section, MCP schema). One template: `dns`, a fixed query; a response passes when it carries the query's transaction ID with the QR bit set, whatever its RCODE (the check proves the service answers, not that a name resolves). Templates are offered, never applied by default; the dashboard suggests `dns` when a linked UDP stream listens on port 53.
- `health_check_port: Option<u16>` (1..=65535) on every backend. When set, every probe kind (HTTP, TCP connect, TCP template or send/expect, UDP) targets `host:health_check_port`; when unset, probes run exactly as in 1.11.2 (non-regression test per kind). The local-backend rules of Story 12.3 AC #11 apply to the check port as to a traffic port (`local_backend_conflicts` checks it). It is a port, not a payload: writable by `backends:write` and the MCP config tier.
- Link rules: `AttachmentRule::UdpWithActiveChecks` is replaced by a kind rule: with checks enabled, a non-UDP kind on a backend linked to a UDP stream is refused, and a UDP kind on a backend linked to a route or a TCP stream is refused. `PortlessWithActiveChecks` narrows to a portless backend with checks enabled and no `health_check_port`. Same rules on every surface that runs `check_backend_attachments` today.
- `close_on_backend_down` is accepted on UDP streams (the `OnUdp::KeepsDefault` entry goes, its test is inverted). On a range stream it is refused unless every backend it links carries an enabled check.
- Probes run in the health loop (`probe_for` / `probe`), never in the stream engine: no `source_addresses`, no connect-time `LocalCheck`. Plain UDP sockets only: nothing the process-wide seccomp filter refuses, no raw ICMP.
- Rollback safety, the Story 12.13 principle ("every new value survives or fails loudly on a rollback"): 1.11.2 tolerates an unknown `health_check_json` kind (warns, reads it as absent, reconciles to `tcp_connect`) and would then TCP-probe the traffic port of an enabled backend, taking a UDP or portless backend out of the pool. So a check 1.11.x cannot run correctly (a UDP kind, or any kind with a `health_check_port`) is stored with the legacy `health_check_enabled = 0` and the new `health_check_enabled_ext` naming why: `2` for a UDP kind, `1` for a check port on a kind 1.11.x knows; any other check stores `health_check_enabled` as today and `ext` NULL. The reader honours `ext` only when the legacy column is 0 and the reason still holds (`2`: the stored check is still a UDP kind; `1`: a check port is still set), so an edit a rolled-back node made survives, including its rewrite of a UDP check as `tcp_connect` on a backend that also has a check port (amended 2026-12-12, owner decision after review). A rolled-back node serves those backends with passive detection only. Migration 88 adds both columns. Canonical blob and API carry the one logical `health_check_enabled`; the canonical format stays 4 (digest moves).
- HTTP and TCP non-regression: a backend without `health_check_port` and with a 1.11.x kind is stored, probed and served exactly as before.

**Never:**
- No new dependency. No RADIUS template (refused in the PRD). No configurable flip thresholds (`HEALTH_FLIP_THRESHOLD` stays 3).
- No "representative port" chosen by Lorica for a portless backend.
- No raw ICMP or packet socket; no probe from a worker.
- No canonical format bump.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| DNS answers | `udp_template dns`, resolver up | probe passes, backend Healthy | N/A |
| DNS hung | resolver paused, no ICMP | 3 failed probes at `health_check_interval_s`, Down, leaves the stream | N/A |
| Port closed | ICMP port unreachable | probe fails at once (`ECONNREFUSED`) | N/A |
| Any answer | `udp_send_expect`, empty `expect`, any datagram back | passes | N/A |
| Wrong answer | response not matching `expect` | fails | N/A |
| Check port | TCP backend `:5432`, `health_check_port 9187` | probes `:9187`, traffic still `:5432` | N/A |
| No check port | any 1.11.x kind, no port | probed exactly as 1.11.2 | N/A |
| Range backend | portless, `udp_template dns`, port 53 | probed on 53; Down closes the range stream's sessions with `close_on_backend_down` | N/A |
| Portless, no port | checks enabled, no `health_check_port` | refused (`PortlessWithActiveChecks`) | 422 naming the backend |
| Kind mismatch | `tcp_*`/`http` on a backend linked to a UDP stream, or `udp_*` on one linked to a route or TCP stream | refused | 422 naming stream and backend |
| Local check port | `health_check_port` on a reserved or stream port of a local backend | refused as a traffic port would be | 409 `stream_local_backend`, as for a traffic port |
| Token write | `udp_send_expect` via token or MCP | refused (raw payload); `udp_template` and `health_check_port` accepted | 403/422 per D9 |
| Range + close | range stream, `close_on_backend_down`, a backend without check | refused | 422 |
| Rollback to 1.11.2 | UDP-checked and port-checked backends stored | 1.11.2 starts, probes neither, keeps them in the pool (passive only) | N/A |

</frozen-after-approval>

## Code Map

- `lorica-config/src/models/health_check.rs` -- `HealthCheck` (:75, `#[serde(tag="kind")]`), `HealthCheckWire` (:119, `deny_unknown_fields`, `timeout_ms` default 5000), `TcpCheckTemplateName` (:173), `Payload`/`Expectation`/`Exchange` (:236/:294/:309), limits (:34-58). Exhaustive matches to extend: `legacy_path` :322, `kind` :355, `template_name` :365, `carries_raw_payload` :378, `exchanges_plaintext_bytes` :387, `validate` :402, `exchange` :459; `set_health_check` :555, `reconcile` :342.
- `lorica-automation-policy/src/health_templates.rs` -- `CheckTemplate`, `TemplateExpectation`, `TCP_CHECK_TEMPLATES` (:57-110), `tcp_check_template()` :113; add the UDP catalogue and lookup beside them.
- `lorica-config/src/models/backend.rs:16-51` -- `Backend` (`deny_unknown_fields`): add `health_check_port`.
- `lorica-config/src/store/{mod.rs,backends.rs,row_helpers.rs}` -- `REPLAYED`: migration 88 (87 until the 1.11.3 merge-back, a `Replayed::AddColumns` step since) adds `backends.health_check_port INTEGER NULL` and `backends.health_check_enabled_ext INTEGER NULL`; `BACKEND_COLUMNS` (`backends.rs:16`), `health_check_columns` (:35), INSERT (:91-124), UPDATE (:168-203), `row_to_backend` (`row_helpers.rs:432`, already tolerant of an undecodable JSON); keep `migrations_after_1_11_2_and_1_11_3_are_additive` green; flips persist through `set_backend_health_status` (:229) only.
- `lorica-config/src/models/stream.rs` -- `AttachmentRule` (:2445), `UdpWithActiveChecks` (:2461, raised :2712), `PortlessWithActiveChecks` (:2475, raised :2740), messages :2545/:2564, `check_backend_attachments` (:2638, doc :2608); tests :3473/:3504/:3543; `TcpEngineField` `close_on_backend_down` with `OnUdp::KeepsDefault` (:1090-1101); test `close_on_backend_down_is_refused_on_udp_until_udp_backends_have_checks` (:4249). Callers of the attachment check: `store/backends.rs:84,:162,:327` (`check_attachments_of` :406), `store/streams.rs:341,:463,:648` (`check_attachments_of_stream` :721), `store/replica.rs:278`, `import.rs:398`.
- `lorica-config/src/listen_ports.rs:370` -- `local_backend_conflicts` (portless ranges :390-395, tests :739-839); API callers `lorica-api/src/streams.rs:1299,:1333,:1750,:1972,:1388`, `backends.rs:669`, `config.rs:112`.
- `lorica-config/src/canonical.rs` -- `CANONICAL_SHAPE_DIGEST` (:2667), `health_check_shape_lines` (:2789), `every_1_12_0_shape_rides_format_version_four` (:3069); version stays 4.
- `lorica-config/src/{import.rs,export.rs,diff.rs}` -- round-trip and preview tests for the new kinds and the port (12.13 added the same for `p2c`).
- `lorica/src/health.rs` -- `HEALTH_FLIP_THRESHOLD` (:77), `run_health_cycle` (:307, filter :328), `ProbeTarget` (:611), `probe_for` (:698), `probe` (:722), `tcp_probe` (:736), `send_expect_probe` (:869, one deadline), `read_budget` (:949), `Matcher` (:987), `ProbeFailure` (:111). Add `ProbeTarget::UdpExchange`; the target address applies `health_check_port`. Supervisor and single mode only (`startup/mod.rs:951`, `single.rs:822`).
- `lorica-stream/src/runtime.rs:551` `table_changed` already closes tracked UDP sessions on Down (`udp/engine.rs:394`): no runtime change.
- API and surfaces: `lorica-api/src/backends.rs` (`CreateBackendRequest` :99, `UpdateBackendRequest` :139, `:233`, `:635`, portless test :1815), `lorica-api/src/automation/write.rs:842` (`ensure_no_new_raw_payload`), `lorica-api/src/automation/redact.rs:325,:346`, `lorica-api/tests/openapi_contract.rs` (`AUTOMATION_WRITE_FIELD_NAMES` :466, `every_health_check_kind` :1975, :2021, :2104, :2161), `automation/read/plane_tests.rs:139`, `lorica-api/openapi.yaml` (`HealthCheck` ~10739 with discriminator mapping, `Backend` 10905, create/update 10990/11048), `openapi-automation.yaml` (2230/2254/2272), `lorica-api/tests/health_check_template_fixture.rs` (renders `health-check-templates.generated.ts` and the `docs/health-checks.md` section), `lorica-mcp/src/tools.rs` (`BACKEND_FIELDS` :1661, `HEALTH_CHECK_FIELDS` :1679, payload fields :1684, `template_names()` :1691, descriptions :1134/:1839/:1871, tests :2154/:2226).
- Dashboard: `lib/api.ts:900-941` (`HealthCheck` union, template names), create/update bodies (:4008/:4024), `routes/Backends.svelte` (`checksBlockedBy` :152-171 "not available until 1.12.0", health section ~:782-883, `lib/backend-usage.ts` `udpStreamsOf`), `routes/Backends.test.ts` (:107, :253, :413, :489, :498).
- Docs: `docs/health-checks.md`, `docs/streams.md` (:364, :741-749 "accepted and never fires", :1211-1213, :1225-1226), `docs/hot-upgrade.md` ("From 1.12.0 back to 1.11.x"), `docs/architecture/data-models-and-schema-changes.md` (migration 88), `CHANGELOG.md`, `COMPARISON.md` (UDP active health row).
- E2E: `tests-e2e-docker/l4/scenarios/12.7.sh` (pattern: `scenario_12_7_iv1_redis_paused_marked_down` :97, `l4_compose pause`), CoreDNS services `coredns`/`coredns-2` (`docker-compose.l4.yml:269,:351`, zones in `l4/coredns/Corefile`; a paused CoreDNS drops queries silently, the IV1 case), `l4s_backend` (`lib.sh:498`), `l4/scenarios.tsv`, rollback `scenario_12_1_ac3_rollback_cold_1_11_2` (`12.1.sh:135`).

## Tasks & Acceptance

**Execution:**
- [x] Lot 1 (cargo, first): model (kinds, UDP catalogue, `health_check_port`, validation, the kind and portless link rules, `close_on_backend_down` on UDP and on range streams), store (migration 88, the `ext` writer and reader rule, rollback tests on stored rows), `local_backend_conflicts` for the check port, canonical digest, import/export/diff tests, and every compile fix the new variants force (including the HTTP-visible API structs so `lorica-api` stays green).
- [x] Lot 2 (cargo, after 1): the health loop: `UdpExchange` probe, `health_check_port` targeting for every kind, unit tests against a local UDP socket (answer, silence, ICMP refusal, wrong answer, empty expect) and the per-kind non-regression without a port.
- [x] Lot 3 (cargo + frontend, after 1, parallel with 2): API (OpenAPI both documents, contract tests, automation write list, D9 predicate, redaction), the template fixture, MCP schema and descriptions, dashboard (types, kind and port fields, DNS suggestion on port 53, `checksBlockedBy` rewritten, tests).
- [x] Lot 4 (docs, after 2 and 3): every doc in the Code Map and the CHANGELOG.
- [x] Lot 5 (e2e, after 2 and 3): IV1 (CoreDNS paused, Down within three probes, leaves the stream, comes back), IV2 (range stream, portless backend with `health_check_port`, sessions closed by `close_on_backend_down`), the check port on a TCP backend, the kind-mismatch refusal, and the rollback scenario extended with a UDP-checked and a port-checked backend that 1.11.2 keeps in the pool; registry rows.

**Acceptance Criteria:**
- Given a UDP stream on a DNS backend with `udp_template dns` at `health_check_interval_s` 5, when the resolver stops answering, then the backend is Down within three failed probes and the stream stops sending it new sessions; when it answers again it comes back.
- Given a range stream whose portless backend carries `health_check_port` and `close_on_backend_down` is on, when the checked port stops answering, then the backend is Down and its tracked sessions are closed.
- Given a backend without `health_check_port`, when it is probed with any 1.11.x kind, then the probe targets the traffic port exactly as 1.11.2 did.
- Given a 1.12.0 database with a UDP-checked and a port-checked backend, when 1.11.2 opens it, then it starts, probes neither and keeps both in the pool, proven by a unit test on the stored columns and by the e2e rollback scenario on the real 1.11.2 binary.
- Given an automation token or the MCP config tier, when it writes `udp_send_expect`, then it is refused; `udp_template` and `health_check_port` are accepted.
- Given every gate (`cargo test --workspace`, clippy with `CARGO_BUILD_WARNINGS=deny`, `cargo audit`, frontend gates, L4 `streams` profile), then all are green at the story's end.

## Implementation Notes

- 2026-12-12, Lot 1. Catalogue: `UDP_CHECK_TEMPLATES` and `udp_check_template` beside the TCP ones (`lorica-automation-policy/src/health_templates.rs`); `dns` sends a 17-byte root/NS/IN query with transaction ID `0x4c6f` and accepts that ID followed by a first flags byte in `0x80..=0x87`, pinned by a test that derives acceptance from the QR/opcode rule over every flags byte. `UdpCheckTemplateName` and `TcpCheckTemplateName` come from one macro, so the two references decode alike.
- Model: `HealthCheck::UdpTemplate` and `HealthCheck::UdpSendExpect` (`send` required, `expect` defaulting to empty on the wire), `HealthCheck::probes_over_udp()` for the kind rule, `validate_expectations` shared by both send/expect kinds. `exchanges_plaintext_bytes` stays false for UDP kinds: `tls_upstream` speaks of routes, and the kind rule keeps a UDP-checked backend off routes. `Backend.health_check_port: Option<u16>`, `skip_serializing_if` none; `0` is refused in `Backend::validate_health_check`, which every writer runs (replica apply and import included).
- Link rules: `UdpWithActiveChecks` became `NonUdpCheckOnUdpStream { kind }`, plus `UdpCheckOnRoute { route_id }` and `UdpCheckOnTcpStream`; `PortlessWithActiveChecks` now needs no `health_check_port`. The range-stream rule for `close_on_backend_down` is the new `AttachmentRule::RangeCloseWithoutCheck`, checked in `check_backend_attachments` rather than `Stream::validate`, since it reads the linked backends and must also refuse a later write that disables a linked backend's check.
- Store: migration 88 (87 until the 1.11.3 merge-back) adds `backends.health_check_port` and `backends.health_check_enabled_ext` (both nullable INTEGER). `row_helpers::health_check_enabled_to_columns` / `_from_columns` implement the `ext` rule; the predicate "a check 1.11.x cannot run" is a UDP kind or any check port. Tests in `store/mod.rs` pin the stored pairs, the reads, the update both ways, and four edits a rolled-back node can make (switch on, rewrite the check as `tcp_connect`, set a path, edit a port-checked row whose port it never sees).
- Canonical: the shape guard reads both catalogues (`TemplateNames`); format stays 4, digest moved. The 1.12.0 version-four test carries a port-checked and a UDP-checked backend.
- Interim until Lot 2: `lorica/src/health.rs` maps a UDP kind to `ProbeTarget::UdpNotRunYet`, which fails every probe (`connect_failed`) with a WARN saying the loop does not run UDP checks yet; `health_check_port` is not yet applied to any probe. Lot 2 replaces both.
- Pulled forward from Lot 3 to keep `cargo test -p lorica-api` green: the two UDP kinds in both OpenAPI documents (read `oneOf` and discriminator, `udp_template` in `AutomationHealthCheck`), `every_health_check_kind` and the catalogue/limits pins in `openapi_contract.rs`, and the redaction arms (`udp_send_expect`'s `send` is masked like a TCP payload, with a test). Not done here: `health_check_port` in the API request/response structs and OpenAPI, MCP schema and descriptions, the template fixture, dashboard (`stream-form.ts` still says `close_on_backend_down` waits for Story 12.14).

- 2026-12-12, Lot 2. `ProbeTarget::UdpExchange` replaces the interim arm: one connected socket, one datagram, one deadline over resolution, send and receive; `ECONNREFUSED` fails at once as `connect_failed`, a stray datagram is ignored, the deadline fails as `no_match` when a datagram came back and `response_timeout` when none did. No new `ProbeFailure` reason, so metric labels stay as documented. `probe_address()` returns the stored address byte for byte without a check port, and host plus check port with one (bracketed IPv6 and portless addresses handled); HTTP's `Host` follows the check port, its SNI stays the host. The Down log line carries `probed=<host:port>`.
- Lot 2 judgment call: a `udp_send_expect` whose datagram does not decode (only an unvalidated row can hold one) maps to `ProbeTarget::Unprobed`: no probe, no status change, a WARN each interval. TCP kinds fall back to a TCP connect there, UDP has nothing to fall back on, and the TCP precedent never marks a backend down over bytes it could not send. A backend already Down stays Down until its check is rewritten.
- 2026-12-12, Lot 3. `health_check_port` on the backend response, create and update (`null` clears it, absent keeps it; `absent_or_nullable` in `routes/crud.rs` became `pub(crate)`), both OpenAPI documents, the automation read and write pins. `CheckTemplate` is generic over its name type; the fixture renders both catalogues into `health-check-templates.generated.ts` and `docs/health-checks.md`. MCP: the port in `BACKEND_FIELDS`, the template enum spans both catalogues. Dashboard: the UDP kinds, a datagram editor, a check-port field, a kind-mismatch note that blocks the save while checks are on, the `dns` suggestion when a linked UDP stream covers port 53 (applied on click; on a portless backend it also fills port 53), `close_on_backend_down` offered on UDP streams.

- 2026-12-12, Lot 4. Docs follow the code at HEAD, not the spec: `docs/health-checks.md` (UDP probe decision, check port, which check fits which backend, failure reasons, `probed=`), `docs/streams.md` (active checks section, `close_on_backend_down` on UDP and range streams, rule B for the check port), `docs/hot-upgrade.md` and `docs/cluster.md` (migration 88, rollback), `docs/architecture/data-models-and-schema-changes.md`, `docs/automation.md`, `docs/mcp.md`, `docs/security/threat-model.md`, `docs/features.md`, `COMPARISON.md`, `CHANGELOG.md`. Two rollback limits found and documented rather than fixed, because 1.11.x code cannot be changed: a backend already Down when the node rolls back stays Down (1.11.x never probes it again; the way out is an update with checks off under 1.11.x), and any 1.11.x save of a UDP-checked backend rewrites its check as `tcp_connect` (it returns to 1.12.0 as a disabled `tcp_connect`, pinned by the store tests).
- 2026-12-12, Lot 5. `tests-e2e-docker/l4/scenarios/12.14.sh`: `12.14-iv1-dns-hung-marked-down` (paused CoreDNS, Down in 15.5 s after three `response_timeout`, all new sessions to the other backend, back after unpause), `12.14-iv2-range-check-port-closes-sessions` (portless range backend checked on its check port, ICMP refusal, sessions ended `backend_down`), `12.14-x-check-port-on-tcp-backend`, `12.14-x-kind-and-portless-link-rules`; `12.1-ac3-rollback-cold-1.11.2` extended with a UDP-checked and a port-checked backend (stored `0|1|` and `0|1|9000`, no probe and both serving under 1.11.2, unchanged and switched on back on 1.12.0). Four helpers moved into `l4/lib.sh`. `./run.sh --only-l4 --build`: PASS 54, PARTIAL 2 (pre-existing partial rows), NOT-RUN 15 (other phases), FAIL 0.

## Spec Change Log

- 2026-12-12, owner decision (frozen block): the "Local check port" matrix row said 422 while the same row said "refused as a traffic port would be", which is 409 `stream_local_backend`. The owner chose 409, so one rule answers with one status whichever port it concerns.
- 2026-12-12, Lot 1 (no change to the frozen block): the OpenAPI kind schemas, their contract-test samples and the redaction arms for the UDP kinds moved from Lot 3 into Lot 1, because adding the variants turns `every_health_check_kind_is_sampled` and the read/write kind pins red in `cargo test -p lorica-api`. Lot 3 keeps `health_check_port` on the API surfaces, MCP, the fixture and the dashboard.
- 2026-12-12, upgrade fix after Lot 4 (no change to the frozen block, which only asks for the refusal): `RangeCloseWithoutCheck` left `check_backend_attachments` for its own `check_range_close_backends`, called from the store's `check_attachments_of` only. 1.11.x accepted `close_on_backend_down` on a range stream over unchecked backends (inert), and `check_backend_attachments` also runs on the replica apply and the import, so a 1.12.0 follower would have refused a 1.11.x control plane's whole configuration under the documented upgrade order. Such a stream now replicates and imports, stays inert, is logged once per round by `kept_outside_write_rules`, and the next management write touching it or its backends is refused until its backends carry a check or the flag is off.
- 2026-12-12, owner decision after review (frozen block): `health_check_enabled_ext` now names why the check was hidden from 1.11.x (`2` UDP kind, `1` check port). Triggering finding: a 1.11.x save of a backend with a UDP check and a check port rewrites the check as `tcp_connect`; with a bare `1` the port kept `ext` live, so 1.12.0 read an enabled TCP check aimed at a UDP port, marked the backend Down and closed its sessions. Known-bad state avoided: an enabled non-UDP check on a UDP stream's backend after a roll-forward. KEEP: the two columns of migration 88, legacy `0` for every check 1.11.x cannot run, NULL `ext` for every other row, and every existing rollback test.
- 2026-12-20, owner decision (frozen block): the 1.11.3 merge-back took migration 85, so every 1.12.0 migration moved up by one (85 to 89 became 86 to 90). The Boundaries block and the 2026-12-12 entry above said migration 87 adds the two backend columns: it is migration 88. The numbers in this spec now name the migrations as they ship; nothing else changed.

## Review Triage Log

| # | Source | Finding | Verdict | Evidence | Route |
|---|--------|---------|---------|----------|-------|
| 1 | Edge Case | A 1.11.x edit of a UDP-checked backend with a check port reads back as an enabled `tcp_connect` | high | `health_check_enabled_from_columns` honours `ext == 1` whenever a port is set; 1.11.2 writes `tcp_connect` on save; the health loop then TCP-probes a UDP port | intent_gap, resolved by the owner (ext names its reason), patched |
| 2 | Blind, Edge | A token keeps a stored custom payload while moving `health_check_port`, sending the operator's bytes to another port (C18) | high | `ensure_no_new_raw_payload` compares `address` only, and `health_check_port` is token-writable | patch |
| 3 | Blind | The drain delete of a backend under a 1.11.x closing range stream is refused | medium | `delete_backend_as` marks `Closing` through `update_backend`, which runs `check_range_close_backends` | patch |
| 4 | Blind, Edge | The UDP probe tries only the first resolved address | medium | `connected_udp_socket` takes `lookup_host(..).next()`; TCP probes connect through every address | patch |
| 5 | Edge | A UDP answer longer than the read budget is truncated before a suffix or contains match | medium | the UDP buffer is `read_budget(&exchange.expect)` long and `recv` truncates a longer datagram | patch |
| 6 | Verification Gap | The IPv6 branch of the UDP probe socket never runs in a test | medium | every UDP probe test binds `127.0.0.1` | patch |
| 7 | Blind | The port-to-template suggestion is transcribed in `Backends.svelte` | medium | `UDP_TEMPLATE_BY_PORT` exists only in the dashboard; a template added to `UDP_CHECK_TEMPLATES` turns nothing red (`derived-not-transcribed.md`) | patch |
| 8 | Verification Gap | `LIFTED_ON_UDP` in `stream-form.ts` copies the Rust `OnUdp` rule by hand | medium | no generated vector ties it to `TCP_ENGINE_FIELDS`; this story edited both sides | patch |
| 9 | Edge | A UDP stream with `close_on_backend_down` cannot be edited on a rolled-back 1.11.x node | medium | 1.11.2 `Stream::validate` refuses the field on UDP at every write, its dashboard hides it; reads are not validated, so it fails loudly and the API can clear it | patch (document the way out) |
| 10 | Blind, Edge, Verification Gap | A 1.11.x on-then-off of a port-checked backend reads back as on | low | the row is byte-identical to an untouched one; the comment and CHANGELOG claim every edit survives | patch (state the exception) |
| 11 | Blind | The threat model has no row for the UDP probe risks (fixed DNS ID, probes outside `source_addresses` and the connect-time local check, a check port on the node's own address) | low | T11 was only reworded | patch |
| 12 | Edge | Rule B refuses a local check port while checks are off | low | `local_backend_conflicts` reads `health_check_port` whatever `health_check_enabled` says; enabling checks later runs rule B again | patch |
| 13 | Blind | Changing the check port or the kind keeps the health state | low | same behaviour as a 1.11.x path or kind change; three probes settle it | reject |
| 14 | Blind | An unprobed UDP check is visible only in the log | low | only an unvalidated row can hold one; every writer validates | reject |
| 15 | Blind | The story file contradicts itself (Lot 1 note) | low | the fix edits this spec | reject |
| 16 | Blind | The MCP schema offers both catalogues to both template kinds | low | documented trade-off, refused with a named 422; a per-kind schema adds complexity | reject |

## Design Notes

UDP probe: `UdpSocket::bind(unspecified of the target's family, 0)`, `connect(target)`, `send(payload)`, then `recv` in a loop under the one deadline until a datagram matches or the deadline passes; a connected UDP socket surfaces ICMP port unreachable as `ECONNREFUSED` on `recv`, which is the immediate failure. A datagram that does not match is not a failure by itself (a stray reply); only the deadline is.

DNS template query: a fixed 17-byte query for the root name, type NS, class IN, RD clear, with a fixed transaction ID; expected prefixes are that ID followed by each flags byte with QR set (`0x80..=0x87` covers opcode 0 with AA, TC and RD variations), expressed as `CheckTemplate` prefix alternatives so the matcher needs no DNS parsing.

## Verification

**Commands:**
- `cargo test --workspace` in the Docker gate with `CARGO_BUILD_WARNINGS=deny` -- expected: green.
- `cargo clippy --workspace --all-targets --features lorica/otel -- -D warnings` -- expected: green.
- `cargo audit` -- expected: clean against `.cargo/audit.toml`.
- Frontend: `pnpm check`, `pnpm lint`, `pnpm test` in `lorica-dashboard/frontend` -- expected: green.
- L4 profile `streams` with the 12.14 scenarios and the rollback scenario -- expected: pass.
