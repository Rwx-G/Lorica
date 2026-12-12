---
title: 'Story 12.15: Protocol detection on a shared TCP port'
type: 'feature'
created: '2026-12-12'
status: 'in-progress'
baseline_commit: '57d97a446da8b32273520b6dcea7d4e9cfb5685d'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-12-context.md'
  - '{project-root}/docs/prd/epic-12-v1.11.0.md'
  - '{project-root}/docs/stories/story-12.14-udp-health-checks.md'
---

# Story 12.15: Protocol Detection on a Shared TCP Port

**Epic:** [Epic 12 - TCP and UDP Stream Proxying (v1.11.0 and v1.12.0)](../prd/epic-12-v1.11.0.md)
**Author:** Romain G.
**Blocks:** Story 12.17 (sslh migration diagnostics point at these matchers), Story 12.18 (IVs join the L4 phase).

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A TCP stream today can only route on a TLS ClientHello (`tls_mode` passthrough or terminate). An operator whose network opens a single port cannot serve SSH, PostgreSQL, HTTP, RDP or OpenVPN beside TLS on it, and cannot share 443 with Lorica's own HTTPS listener.

**Approach:** A fourth `tls_mode`, `detect`: the stream reads the client's first bytes within the stream's one read deadline and byte bound, routes them through a closed set of protocol matchers (TLS by SNI and ALPN, HTTP/1.x, the HTTP/2 preface, SSH, PostgreSQL, RDP, OpenVPN over TCP) and the D7 silent-client matcher, refuses anything else, and forwards the bytes read unchanged. The 443 hairpin to Lorica's HTTPS listener with PROXY v2 becomes the one carve-out of the reserved-port rule, checked against each node's live PROXY trust. A detect stream is stored so a node rolled back to 1.11.x fails it closed, never misroutes and never loses its stream list.

## Boundaries & Constraints

**Always:**
- `StreamTlsMode::Detect` (`"detect"`): a TCP stream only. It reads before choosing a backend like passthrough (pending slot of Story 12.6 AC #5, `clienthello_timeout_ms` as its one read deadline, default 5 s, range unchanged), never terminates TLS, and forwards every byte read to the chosen backend unchanged, then splices. Every site that keys on `reads_client_hello()` keys on "reads before choosing" instead (the engine's `pending` and deadline, `LinkWithoutRule`, `RuleOnNonTlsStream`, `written_links` in `lorica-api/src/streams.rs`).
- Matcher kinds added to `StreamMatcher`, accepted only on a detect stream: `http1`, `http2`, `ssh`, `postgresql`, `rdp`, `openvpn`, `silent_client { after_ms }`. `tls` and `no_sni` are accepted on detect as on passthrough (D7 rules of Story 12.4 unchanged, including the allowlist-or-acknowledgement for `no_sni`). Every non-TLS kind appears in at most one rule of a stream. Signatures, on the client's first bytes (each matcher answers match, need more, or no match; the signatures are disjoint, so the first match wins regardless of rule order):
  - `tls`/`no_sni`: a TLS handshake record, parsed and matched exactly as passthrough does today (`parse`, `matcher::select`).
  - `http1`: a request line starting with a method from a named constant of RFC 9110 methods (`GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `CONNECT`, `OPTIONS`, `TRACE`, `PATCH`) followed by a space.
  - `http2`: the 24-byte client connection preface of RFC 9113.
  - `ssh`: `SSH-` (RFC 4253 version exchange; a client sends it first).
  - `postgresql`: an 8-byte header whose int32 length fits the message and whose int32 code is SSLRequest (80877103), GSSENCRequest (80877104), CancelRequest (80877102, length 16) or a StartupMessage protocol 3.x (major 3); length bounded by a named constant.
  - `rdp`: a TPKT header (version 3, reserved 0, length at least 11) carrying an X.224 Connection Request (code `0xE0`).
  - `openvpn`: a 2-byte length followed by the opcode of `P_CONTROL_HARD_RESET_CLIENT_V2` or `_V3`.
- Detection ends with: a match (route to its rule's links, `detected_protocol` set to the kind name in the record); every matcher answering no match, or the byte bound (`CLIENTHELLO_BUFFER`) reached undecided: `refused` with `StreamRefusal::NoMatch`, counted, never sent to a default; the read deadline: `StreamEndReason::DetectionTimeout`. Bytes from a trusted PROXY header are consumed first, as today.
- Silent client (D7): `silent_client { after_ms }`, `after_ms` 100 ms or more and below the stream's read deadline, default 2000. It fires only when the client has sent zero bytes after `after_ms`; its rule has exactly one link, a primary. Validation refuses it beside `ssh` or `openvpn` (clients that may wait before sending), and without a source allowlist or `silent_client_acknowledged: true` (an acknowledgement without the matcher is refused, as for `no_sni`). Counted (`lorica_stream_silent_client_matched_total`), badged `silent_client` with the allowlisted/acknowledged suffix, listed in the MCP stream tool's risky flags.
- 443 hairpin (AC #5 as amended): a backend on a loopback address and the node's reserved HTTPS port is accepted by `local_backend_conflicts` and `LocalCheck::check` only on a stream with `proxy_protocol_send: v2`; `allow_local_backend` is still required as for any loopback backend (rule A unchanged), and still lifts no other reserved port. Each node checks with `ProxyProtocolGate::trusts` that its HTTPS listener trusts the loopback source: at bind, a stream whose hairpin is not trusted fails with a new `BindFailureKind::HairpinUntrusted`; at connect, an untrusted hairpin backend is excluded and logged once (named reason), so a settings change between binds cannot silently send unauthenticated PROXY headers. Applies to any TCP stream, detect or not.
- Rollback safety (the cycle's principle: every new value survives or fails loudly on rollback). 1.11.2 fails its whole stream list on an unknown `tls_mode` or matcher kind, so a detect stream stores its legacy columns at 1.11-legal values (`tls_mode 'none'`, `match_rules '[]'`, `no_sni_acknowledged 0`, `clienthello_timeout_ms NULL`) and its detect state in new columns 1.11.x never reads (migration 88). The reader honours the new columns only while the legacy `tls_mode` column is `'none'`, so a rolled-back node's conversion to passthrough survives. On 1.11.x such a stream binds, finds no link whose rule it asks for and ends every connection `no_healthy_backend`; any 1.11.x write touching it is refused by `RuleOnNonTlsStream`. A passthrough or terminate stream is stored exactly as in 1.11.2. Canonical format stays 4 (digest moves).
- Non-regression: passthrough, terminate and none streams behave and store exactly as before; a passthrough stream refuses every new matcher kind.

**Never:**
- No default backend; no detection on UDP; no TLS termination on a detect stream; no second read timeout; no new dependency; no configurable signature (the set is closed).
- No hairpin to any reserved port but HTTPS, and never without PROXY v2.
- No canonical format bump.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| SSH | `SSH-2.0-...` on a detect stream with an `ssh` rule | routed to the SSH rule's backend, bytes replayed, `detected_protocol ssh` | N/A |
| TLS by SNI | ClientHello `db.example.com` | routed by the `tls` rule as passthrough | N/A |
| PG SSLRequest / Startup | 8-byte SSLRequest, or StartupMessage 3.0 | `postgresql` rule, each in its own test | N/A |
| PG 17 direct SSL | ClientHello with ALPN `postgresql` and an SNI | `tls` rule on that SNI and ALPN | N/A |
| HTTP/1.x, HTTP/2 | `GET / HTTP/1.1`, the h2 preface | their rules, forwarded as bytes | N/A |
| RDP, OpenVPN | TPKT + X.224 CR, OpenVPN hard reset v2 | their rules | N/A |
| Random bytes | no matcher matches | closed `refused` `no_match`, counted | N/A |
| Undecided at bound | 17,408 bytes, no decision | `refused` `no_match` | N/A |
| Slow client | some bytes, deadline passes | `detection_timeout` | N/A |
| Silent client | zero bytes after `after_ms`, silent rule | routed to its one backend, counted | N/A |
| Silent, no rule | zero bytes until the deadline | `detection_timeout` | N/A |
| Silent beside SSH | rules `ssh` + `silent_client` | refused | 422 naming the stream |
| Silent unacknowledged | no allowlist, no acknowledgement | refused | 422 |
| Kind on passthrough | `ssh` rule with `tls_mode passthrough` | refused | 422 |
| Duplicate kind | two `ssh` rules | refused | 422 |
| Pending cap | 10,000 silent clients | held within Story 12.6 AC #5 caps | N/A |
| Hairpin | loopback:HTTPS port, PROXY v2, loopback trusted | client's real address reaches HTTPS routes | N/A |
| Hairpin without v2 | loopback:HTTPS port, PROXY off | refused | 409 `stream_local_backend` |
| Hairpin untrusted | node's HTTPS listener does not trust loopback | bind fails `hairpin_untrusted`; at connect the backend is excluded | N/A |
| Rollback to 1.11.2 | a detect stream stored | 1.11.2 lists every stream, binds it, ends its connections `no_healthy_backend` | N/A |

</frozen-after-approval>

## Code Map

- `lorica-config/src/models/stream.rs` -- `StreamTlsMode` (:397-423), `reads_client_hello()` (:433; call sites `lorica-stream/src/tcp/engine.rs:364`, `:464`, `stream.rs:2820`, `lorica-api/src/streams.rs:1140`), `StreamMatchRule` (:484), `StreamMatcher` (:496-517, `#[serde(tag="kind")]`, doc :494 reserves this story), `no_sni_acknowledged` (:299), `clienthello_timeout_ms` (:305, `DEFAULT_CLIENTHELLO_TIMEOUT_MS` :1263, range :1268, `effective_clienthello_timeout_ms` :1353), D7 helpers `has_no_sni_rule` :1387, `no_sni_needs_acknowledgement` :1397, `has_source_allowlist` :1410, `validate_tls` (:1904, timeout refused under none :1933), `validate_match_rules` (:2001), `tls_fields_set` (:1886), `reset_for_shape`/`clear_client_hello_fields` (:1542/:1588), `check_backend_attachments` (:2819-2837: `LinkWithoutRule` :2506, `RuleOnNonTlsStream` :2519, `UnknownRule`, `RuleWithoutPrimary`), `StreamEndReason::DetectionTimeout` (:3049).
- `lorica-config/src/store/{mod.rs,streams.rs}` -- streams columns (:1812-1815), `tls_to_columns` (`streams.rs:148`), `row_to_stream` (:232; unknown `tls_mode` and `match_rules` decode are `Corrupt` :298/:300), `list_streams` (:442, one bad row fails the list); `MIGRATIONS` ends at 87: migration 88. Precedents: `transparent_from_column`, `load_balancing_ext` (migration 85), `health_check_enabled_ext` (`row_helpers.rs`).
- `lorica-config/src/listen_ports.rs` -- `ReservedPorts` (:28-41), `local_backend_conflicts` (:372, reserved clash ~:405): the hairpin carve-out.
- `lorica-config/src/canonical.rs` -- format 4 (:140, doc :109-119 names the detection read mode), `CANONICAL_SHAPE_DIGEST` (:2671), `every_enum_field_of_the_inventory_has_a_variant_line` (~:2974), `every_1_12_0_shape_rides_format_version_four` (:3103).
- `lorica-stream/src/tcp/engine.rs` -- module doc reserves detection (:29-31); `serve` (:356, `pending` :364, `admission.admit_connection`), `pipeline` (:461, `hello_deadline` :464, `classify` :482, PROXY read `read_proxy_header` :569, `read_hello` :629), `read_client_hello` (:788, `CLIENTHELLO_BUFFER` in `tls/client_hello.rs:56`), `select_rule` (:654; `NoMatch` :666, `no_sni_matched` :672, per-rule `matched` :676), replay through `Route.preamble` (:544-551, :309-311), `end_pending` (:890). Detection is a third reader beside `read_hello`, in a new module (e.g. `lorica-stream/src/detect.rs`) holding the signatures and their unit tests; the TLS branch reuses `parse` and `matcher::select` on the same buffer.
- `lorica-stream/src/local.rs` -- `NodeLocality::check` (:124, `LocalRefusal::NodePort` :131), called from `LocalCheck::destinations` (`selection.rs:222`): the hairpin carve-out and the trust flag the engine receives.
- `lorica-stream/src/counters.rs` -- `refused` (:413), `no_sni_matched` (:391/:511/:547/:972) is the pattern for `silent_client_matched`, through `lorica-command/src/messages.rs:621`, `lorica/src/stream_report.rs:165/192/316`, `lorica-api/src/stream_metrics.rs:169/607`. `ConnectionRecord.detected_protocol` (`lorica-stream/src/handler.rs:209`, never set yet); log columns already exist (`lorica-api/src/stream_logs.rs:145`, fleet, cluster proto field 23).
- `lorica-worker/src/stream_sockets.rs` -- `BindFailureKind` (:57-78, `ALL` :82); `lorica/src/startup/stream_plane/bind.rs` (precedent `TransparentCapability` :446-458, `ReservedPort` :433-441); `ProxyProtocolGate::trusts` and `mode` (`lorica/src/connection_filter.rs:375-380`, settings `from_global` :243-257, node-local per Story 12.8 D-d and D-l).
- API and surfaces: `lorica-api/src/streams.rs` (`StreamResponse` :112, `StreamMatchRuleResponse` :224, `CreateStreamRequest` :619, `StreamMatchRuleRequest` :731, `UpdateStreamRequest` :767), `lorica-api/src/streams/tls_checks.rs`, `openapi.yaml` (stream fields :11879-11920, `StreamMatcher` oneOf and discriminator :12066-12077), `openapi-automation.yaml`, `lorica-api/tests/openapi_contract.rs`, `automation/read/plane_tests.rs:45` (`AUTOMATION_READ_FIELD_NAMES`), `lorica-api/tests/stream_vocabulary_fixture.rs` (renders `STREAM_TLS_MODES`, `STREAM_BIND_FAILURE_KINDS` into `stream-vocabulary.generated.ts`: add the matcher kinds there), `lorica-mcp/src/tools.rs` (`lorica_streams` :1187-1199).
- Dashboard: `lib/stream-form.ts` (`fieldsFor` :129-141, `RuleDraft.kind` :451, `ruleOf` :618), `components/stream-tabs/TlsTab.svelte` (kind select :61-64), `lib/api.ts` (`StreamMatcher` :3665), `components/StreamDrawer.svelte:146`, `lib/streams.ts` (`StreamBadgeKind`, `STREAM_BADGES` :111-134, `deriveBadge` :247; Story 12.10 reserves `silent_client`), tests beside each.
- Docs: `docs/streams.md` (:37, :1879), `docs/security/threat-model.md` (:307-308 slow detection and bypass, :315 loopback trust), `docs/hot-upgrade.md`, `docs/cluster.md`, `docs/architecture/data-models-and-schema-changes.md`, `docs/mcp.md`, `docs/automation.md`, `COMPARISON.md`, `CHANGELOG.md`.
- E2E: `tests-e2e-docker/docker-compose.l4.yml` profile `streams` (`pg-1..3` and `pg-client` are PostgreSQL 17.12 with `psql`; `smtp-banner`/`smtp-silent` from `test-runner/l4/smtp_banner.py` serve server-first tests; no SSH backend in l4: the `ssh-backend` image of `docker-compose.yml:788` is reused), `l4/scenarios/12.4.sh` (SNI patterns), `l4/scenarios.tsv`, `l4/lib.sh`, runner image has `openssh-client`, `openssl`, `socat`, `python3`; rollback `scenario_12_1_ac3_rollback_cold_1_11_2` (`12.1.sh`). No 12.8 L4 file: PROXY smoke lives in `test-runner/run-proxy-protocol-smoke.sh`.

## Tasks & Acceptance

**Execution:**
- [x] Lot 1 (cargo, first): model (`Detect`, matcher kinds, silent fields, validation, attachment rules on "reads before choosing"), store (migration 88, rollback-safe writer and reader, tests on stored rows including a 1.11.x edit), hairpin carve-out in `local_backend_conflicts`, canonical digest and guard, import/export/diff tests, and every compile fix the new variants force (API structs included so `lorica-api` stays green).
- [ ] Lot 2 (cargo, after 1): the engine: detection reader and signature module with byte-vector unit tests per matcher and per matrix row, silent client, `detected_protocol`, counters through to the metric, hairpin in `LocalCheck` with the trust flag, `BindFailureKind::HairpinUntrusted` and its bind check.
- [ ] Lot 3 (cargo + frontend, after 1, parallel with 2): API, both OpenAPI documents, contract and automation pins, vocabulary fixture, MCP, dashboard (mode, kinds, silent fields, badge, tests).
- [ ] Lot 4 (docs, after 2 and 3).
- [ ] Lot 5 (e2e, after 2 and 3): an SSH backend in the l4 `streams` profile; IV1 (SSH, TLS, PostgreSQL on one port, random bytes refused within the limit), IV2 (443 hairpin: HTTPS route sees the client's address, SSH on the same port), IV3 (SSLRequest and StartupMessage in their own scenario), IV4 (PostgreSQL 17 `sslnegotiation=direct` by host name, through the `tls` matcher on its SNI and ALPN `postgresql`, in its own scenario), the silent client against `smtp-banner`, the refusals, and the rollback scenario extended with a detect stream; registry rows.

**Acceptance Criteria:**
- Given a detect stream with `ssh`, `tls` and `postgresql` rules on one port, when an SSH client, a TLS client and a PostgreSQL client connect, then each reaches its own backend, and random bytes are closed `no_match` within the read deadline.
- Given Lorica's HTTPS listener moved off 443 with loopback trusted and a detect stream on 443 with a `tls` rule to loopback:HTTPS port over PROXY v2 and an `ssh` rule, when an HTTPS client and an SSH client connect to 443, then the HTTPS route sees the client's real address and SSH reaches its backend.
- Given the same node without loopback in its HTTPS trust list, when the stream binds, then it fails `hairpin_untrusted` and no connection is forwarded to the HTTPS port.
- Given a detect stream with a `silent_client` rule and an allowlist, when a client sends nothing for `after_ms`, then it reaches the one silent backend and the silent counter moves.
- Given a 1.12.0 database with a detect stream, when 1.11.2 opens it, then every stream is listed and bound and the detect stream's connections end `no_healthy_backend`, proven by a store test and the e2e rollback scenario on the real 1.11.2 binary.
- Given every gate (`cargo test --workspace`, clippy with `CARGO_BUILD_WARNINGS=deny`, `cargo audit`, frontend gates, L4 `streams` profile), then all are green at the story's end.

## Implementation Notes

Lot 1 (Romain G.):

- Model: `StreamTlsMode::Detect`, `StreamMatcherKind` (the closed kind set, `VARIANTS` the source of every derived list, `reads_tls()` and `clients_may_wait()` as exhaustive matches), the six protocol matchers and `silent_client { after_ms }` on `StreamMatcher`, `Stream.silent_client_acknowledged`. `reads_client_hello()` is gone: `reads_before_choosing()` is the one predicate for pending-from-accept, rule links and the read deadline, and `accepts_matcher(kind)` says which kinds a mode takes. A silent rule with no link is accepted, as any rule with no link is.
- Store: migration 88 adds five nullable `*_ext` columns to `streams`. Only a detect stream fills them; its 1.11 columns read `none`, `[]`, `0`, `NULL`; its links keep their rules, so 1.11.2 binds it and ends its connections `no_healthy_backend`. The reader honours the ext columns only while `tls_mode` is `none`; an ext mode or rule this binary does not know reads the 1.11 columns with a warning (the `load_balancing_ext` precedent). Known limit: a 1.11.x switch to another mode and back to `none` leaves the row as it found it, so it reads back as the detect stream it was.
- Rollback cost beyond the stream itself: on a rolled-back 1.11.2 control plane, the detect stream's rule links make `prepare_replica` refuse the blob on followers (`RuleOnNonTlsStream`), so replication stops until the roll-forward. It fails loudly, never misroutes.
- Hairpin: `listen_ports::is_https_hairpin` (TCP, PROXY v2, loopback IP literal, the node's HTTPS port) lifts the HTTPS listener only in `local_backend_conflicts`. `localhost` is no hairpin: what it resolves to is the node's business. A check port on the HTTPS listener stays refused, since probes carry no PROXY header. Lot 2 can reuse the helper in `LocalCheck`.
- Engine, before Lot 2: a detect stream is pending from accept, reads a trusted PROXY header under its read deadline (`detection_timeout` when missed), then refuses every connection `refused(no_match)` without opening a backend. This is fail-closed behaviour, not a stub. Lot 2 replaces the refusal with the reader.
- Pulled forward from Lot 3 so `lorica-api` stays green: `detect` in the OpenAPI `StreamTlsMode` enum; `StreamProtocolMatcher` and `StreamSilentClientMatcher` in the `StreamMatcher` oneOf and discriminator, pinned to `StreamMatcherKind::VARIANTS` by `the_published_tls_words_and_limits_are_the_models`; `detect` in `stream-vocabulary.generated.ts`. The dashboard maps keyed by `StreamTlsMode` (`stream-form.ts` `TLS_MODES`, `Streams.svelte` `TLS_MODE_HELP`) have no `detect` entry yet, and `pnpm check` will fail until Lot 3 adds one. `silent_client_acknowledged` is on `StreamResponse`, both write requests and their OpenAPI schemas, and in `AUTOMATION_READ_FIELD_NAMES`, because the view-equals-model test requires it. The MCP tool, the dashboard and the 422 wording through the API are still Lot 3 work.
- Canonical: the format stays 4. `CANONICAL_SHAPE_DIGEST` moved; `every_1_12_0_shape_rides_format_version_four` carries two detect streams covering every kind.

## Spec Change Log

## Review Triage Log

## Design Notes

Why `tls_mode: detect` rather than a separate read field: `tls_mode` already says what a stream reads before choosing and what it does with TLS; a fourth value keeps one enum with no invalid combination (detect with terminate is meaningless, since detection forwards bytes unchanged), and the attachment rules key on one predicate.

Why the signatures are disjoint: TLS opens with `0x16 0x03`, RDP with `0x03 0x00`, PostgreSQL with a big-endian int32 length whose two high bytes are zero, OpenVPN with a 2-byte length whose low byte is non-zero followed by an opcode byte, SSH with `S`, HTTP/2 with `PRI *` (no RFC 9110 method is `PRI`), HTTP/1.x with a method token. A unit test asserts that no matcher's positive vector matches any other matcher.

Silent default 2000 ms: below the 5 s read deadline, so a stream with both still lets a slow TLS or PostgreSQL client finish its first bytes; validation keeps `after_ms` below the effective deadline.

## Verification

**Commands:**
- `cargo test --workspace` in the Docker gate with `CARGO_BUILD_WARNINGS=deny` -- expected: green.
- `cargo clippy --workspace --all-targets --features lorica/otel -- -D warnings` -- expected: green.
- `cargo audit` -- expected: clean against `.cargo/audit.toml`.
- Frontend: `pnpm check`, `pnpm lint`, `pnpm test` in `lorica-dashboard/frontend` -- expected: green.
- L4 profile `streams` with the 12.15 scenarios and the rollback scenario -- expected: pass.
