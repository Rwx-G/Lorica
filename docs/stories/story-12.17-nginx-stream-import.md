---
title: 'Story 12.17: Importing nginx stream {} configurations'
type: 'feature'
created: '2026-12-19'
status: 'in-progress'
route: 'dispatch'
baseline_commit: 'e37a74d573c1d3a5e0ff8c02aad172992a211998'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-12-context.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
  - '{project-root}/.claude/rules/lorica-frontend.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The nginx import wizard parses `stream {}` blocks (Story 12.0) but imports none of them: each stream `server` ends in a "not imported" warning, upstream `server` parameters, balancing directives and `map` blocks are dropped silently. An operator migrating from nginx rebuilds every L4 proxy by hand.

**Approach:** Extend the parser and the wizard so each stream `server` becomes one Lorica stream per `listen` line and each stream `upstream` becomes backends, through one exported stream directive map that drives the mapping, the per-directive diagnostics and the `docs/streams.md` equivalence table. The preview shows streams and backends before anything is applied; apply reuses the existing pipeline order (backends, certificates, then streams).

## Boundaries & Constraints

**Always:**
- Every directive inside `stream {}` (server, upstream, `map`, top level) is either mapped by the directive map or produces a diagnostic carrying its line; none is ignored silently. The HTTP side's behaviour is unchanged.
- Mapping (PRD AC #2 as corrected 2026-12-12): `listen` (address, port or range, `udp`, `ssl`, `proxy_protocol`, IPv6), `proxy_pass` (upstream or address), `proxy_connect_timeout`, `proxy_timeout`, `proxy_responses`, `proxy_requests`, `proxy_protocol`, `proxy_bind` (address, or `$remote_addr transparent` to `transparent`, TCP only), `proxy_socket_keepalive`, `proxy_ssl*`, `ssl_preread` with `map $ssl_preread_server_name` to TLS match rules (exact and `*.` names; regex and `default` entries are diagnostics, since Lorica has no default backend), `ssl_certificate`, `allow`/`deny`, `limit_conn` keyed on the client address (TCP `source_max_connections`, UDP `udp.source_session_cap`; any other key is a diagnostic), `proxy_upload_rate`/`proxy_download_rate`, upstream `server` `weight` and `backup`, `hash $remote_addr consistent`, `least_conn`, `random`, `random two [least_conn]` (to `p2c`). `max_fails`/`fail_timeout` produce a diagnostic naming the global breaker thresholds.
- `allow`/`deny`: Lorica's deny always wins and refuses `/0`; the importer translates `allow all`/`deny all` and emits a diagnostic whenever nginx's first-match order would decide differently from Lorica's.
- A directive not applicable to the stream's protocol or TLS mode (as `fieldsFor` in `lib/stream-form.ts` says) is a diagnostic, not a mapping.
- Several `listen` lines in one `server` become several streams, shown as such; stream names are generated within the server's name rule (`[a-z0-9_-]`, 1 to 64) and unique against existing streams.
- Backend dedup reuses an existing backend at the same address only when every `AttachmentRule` allows the link; otherwise a new backend is created and the preview says why. An imported `weight` differing from an existing backend's is a diagnostic and the existing weight stays (D2).
- D6: a UDP stream on a non-local address with neither a source allowlist nor a per-source cap at most `UDP_EXPOSED_SOURCE_SESSION_CAP_MAX` is shown in the preview as blocked, and cannot be applied until the operator supplies one there. The address classification the preview uses is a vector set rendered from the Rust rule, never a hand copy.
- The `docs/streams.md` "Directive by directive" table is asserted by a vitest against the exported directive map (read with `readFileSync`); its `max_fails`/`fail_timeout` row is corrected to the diagnostic.
- Certificates (owner decision 2026-12-19): `ssl_certificate` and `proxy_ssl_certificate` are matched by their path: the domain and file name in the path are compared with each Lorica certificate's domain and SANs; a unique match is pre-selected, the operator confirms or picks in the preview, and a terminating stream with no chosen certificate stays blocked.
- Upstream TLS verification (owner decision 2026-12-19): imported faithfully. `proxy_ssl_verify off` (nginx's default) becomes `skip_verify: true`, shown with its badge; `proxy_ssl_verify on` keeps verification and emits a diagnostic that the CA (`proxy_ssl_trusted_certificate`, a path) must be set after import.
- IV1: a reference nginx configuration (TCP, UDP, SNI preread, PROXY protocol) and the importer's output on it are committed; a vitest asserts the output equals the fixture; the L4 harness applies the fixture and runs traffic checks on the imported streams.

**Never:**
- No change to the Rust validators or to the HTTP import path; the importer targets the server's rules, and a server refusal at apply is shown per item.
- No default backend, no `0.0.0.0/0` allow, no lifted UDP bounds from an import.
- No hand-typed TypeScript copy of a Rust rule.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|---|---|---|---|
| TCP passthrough | `listen 5432; proxy_pass pg;` upstream of 3 `server` with `weight` | 1 TCP stream, 3 backends with weights, `round_robin` | N/A |
| UDP DNS | `listen 53 udp; proxy_responses 1; allow 10.0.0.0/8;` | UDP stream, bounds mapped, allowlist set | N/A |
| Public UDP, no cap | `listen 0.0.0.0:53 udp;` without allow or `limit_conn` | preview blocks it, asks for an allowlist or a cap | not applied until given |
| SNI preread | `ssl_preread on; map $ssl_preread_server_name $u {a.example.com up1; default up2;}` | passthrough stream, one rule per mapped name | `default` line diagnostic |
| PROXY | `listen 443 proxy_protocol; proxy_protocol on;` | accept with trusted CIDRs from `set_real_ip_from`, else diagnostic; send v1 (TCP) | v1 on UDP: diagnostic |
| Two listens | `listen 10.0.0.1:80; listen 10.0.0.2:80;` | two streams | N/A |
| v4 and v6 wildcards | `listen 80; listen [::]:80;` | one stream on `::` (Lorica binds it dual-stack), info diagnostic (owner amendment 2026-12-19) | N/A |
| Port range | `listen 7300-7315;` with portless upstream | range stream, portless backends | ported backend: diagnostic |
| Balancing | `hash $remote_addr consistent;` / `random two least_conn;` / `hash $foo;` | `consistent_hash` / `p2c` / diagnostic | N/A |
| Unknown directive | `proxy_buffer_size 16k;` | diagnostic with its line | N/A |
| Existing backend | same address, attachment rule forbids the link | new backend, reason shown | N/A |
| Weight conflict | existing backend weight 1, import says 5 | existing weight kept, diagnostic | N/A |
| Apply refused | server answers 422 for one stream | that item failed with the server's message, others applied | per-item result |

</frozen-after-approval>

## Code Map

- `lorica-dashboard/frontend/src/lib/nginx-parser.ts` -- `NginxStreamUpstream` :53, `NginxStreamServer` :66, `NginxDiagnostic` :76, `parseNginxConfig` :774 (block stack `BlockType` :621; "not imported" warning :874-882; upstream `server` keeps only the address :984-987; `map` and unknown blocks fall in a generic `other` frame :941-947). HTTP: `DIRECTIVE_MAP` :344, `applyDirective` :1363, `LORICA_HANDLED_DIRECTIVES` :1166 (its `listen`, `least_conn`, `hash` entries have HTTP meanings; do not reuse for streams), `parseNginxTime` :217, `parseNginxSize` :246, `withDefaultPort` :298. Leave the HTTP path as is.
- `lorica-dashboard/frontend/src/components/NginxImportWizard.svelte` -- `parseAndAnalyze` :134, `recomputeBackendChecks` :113 (exact address dedup), certificates :141-157.
- `components/nginx-wizard/` -- `Step2Analysis.svelte` (`getAnnotation` :46 is line-based and context-blind: make stream lines get stream annotations), `Step3Preview.svelte` (routes only today), `Step4Results.svelte`, `types.ts` (`ApplyResult.type` gains `stream`), `import-pipeline.ts` (`runImport` :284: backend TLS sync, backends, certificates, routes; streams go last), `maps.ts`.
- `lorica-dashboard/frontend/src/lib/api.ts` -- `CreateStreamRequest` :3965, `StreamMatchRule` :3830, `StreamTlsTerminate` :3845, `StreamUpstreamTls` :3856, `StreamUdpSettings` :3865, `CreateBackendRequest` :4189, `api.createStream` :2537, `listStreams` :2531, `createBackend` :2873, `listBackends` :2415, `listCertificates` :2418 (`CertificateResponse` :972).
- `lorica-dashboard/frontend/src/lib/stream-form.ts` -- `fieldsFor(protocol, tlsMode)` :151 for applicability. Generated: `stream-vocabulary.generated.ts`, `route-bounds.generated.ts` (`LOAD_BALANCING_VALUES`), rendered by `lorica-api/tests/stream_vocabulary_fixture.rs`.
- `lorica-config/src/models/stream.rs` -- field ranges :150-240 (`connect_timeout_ms` 100..=60000 TCP; `idle_timeout_s` TCP 1..=86400, UDP 1..=3600; rates 1024..=1e10 bytes/s TCP; `source_max_connections` 1..=65535; v1 PROXY refused on UDP :176), name rule :1944-1953, `udp_exposure_check` :1199 and `UDP_EXPOSED_SOURCE_SESSION_CAP_MAX` :1172 (D6), `AttachmentRule` :2809, `check_backend_attachments` :3062. Not changed.
- `docs/streams.md` -- "Coming from nginx or HAProxy" :105, "Directive by directive" :117, table :119-170 (`| nginx stream | HAProxy mode tcp | Lorica |`, nginx cells as link references), the row at :129 maps `max_fails`/`fail_timeout` to the breaker and must be corrected; text after the table :175-180.
- Tests -- `lib/nginx-parser.test.ts` `describe('stream {} blocks')` :429 (assertions at :498 and :539 assert the "not imported" warning and must be rewritten), `components/nginx-wizard/import-pipeline.test.ts` (`vi.spyOn(api, ...)`), `wizard-css.test.ts` and `lib/stream-form.test.ts:515` (`readFileSync(new URL('../../../../...', import.meta.url))` with CRLF normalisation).
- L4 harness -- `tests-e2e-docker/l4/run-l4.sh`, `l4/lib.sh` (`l4s_create_backend`/`l4s_create_stream` :493-500, `l4s_ip` :502, `l4s_wait_bind` :484, `l4s_cleanup_streams` :448; a helper shared by two scenario files lives in `lib.sh`), `l4/scenarios.tsv` (row `12.0-matrix-nginx-import-fix` may be superseded), `test-runner/l4/report.py`. Backends: `tcp-backend-1/2/3:9000`, `tcp-backend-proxy:9000`, `tcp-backend-range` 7300-7315, `tls-raw-1/2:9443`, `coredns` at `${L4_DNS_IP:-10.89.53.53}:53`, `pg-1/2/3:5432`. The fixture uses documentation addresses the harness substitutes with `l4s_ip`, as `lib/stream-iv1-create.json` does with placeholders.

## Tasks & Acceptance

**Execution:**
- [ ] Lot 1 (frontend, parser and map): `lib/nginx-stream-map.ts` (new) exporting the stream directive map (directive, contexts, Lorica field or diagnostic text); `lib/nginx-parser.ts` parses upstream `server` parameters, `hash`/`least_conn`/`random`, `map` blocks inside `stream {}`, and keeps every stream directive with its line; `lib/nginx-stream-import.ts` (new) turns the parse result into stream drafts, backend drafts and diagnostics; unit tests for every matrix row.
- [ ] Lot 2 (Rust fixture, then frontend): render the D6 address classification as a vector set in the existing stream vocabulary fixture (`lorica-api/tests/stream_vocabulary_fixture.rs`, `stream-vocabulary.generated.ts`), replayed by a vitest.
- [ ] Lot 3 (frontend, wizard): `Step2Analysis` stream annotations, `Step3Preview` stream cards (one per listen, backends, blocked D6 and certificate choice), `import-pipeline.ts` creates streams last with per-item results, `types.ts` `ApplyResult.type` `stream`; dedup through the attachment rules; tests with mocked API.
- [ ] Lot 4 (docs): `docs/streams.md` table aligned and asserted by a vitest against the map; the `max_fails` row corrected; the wizard section of the docs; `CHANGELOG.md` Added.
- [ ] Lot 5 (e2e): reference config and committed output fixture, the vitest equality, an L4 scenario applying the fixture with traffic checks (TCP, UDP, SNI, PROXY), registry row.

**Acceptance Criteria:**
- Given the reference configuration, when it is imported, then the preview lists every stream and backend and the importer's output equals the committed fixture.
- Given the fixture applied by the L4 harness, when its traffic checks run, then TCP, UDP DNS, SNI preread and PROXY traffic pass through the imported streams.
- Given any stream directive the map does not know, when the configuration is analysed, then a diagnostic names it with its line.
- Given the equivalence table in `docs/streams.md`, when the frontend tests run, then it matches the exported map.
- Given every gate (frontend check, lint, tests; cargo fmt, clippy, tests; L4 e2e), when the story ends, then all pass.

## Implementation Notes

**Lot 2 (2026-12-19).** `lorica-api/tests/stream_vocabulary_fixture.rs` renders three more constants into `stream-vocabulary.generated.ts`: `UDP_EXPOSED_SOURCE_SESSION_CAP_MAX` (the bound itself), `STREAM_UDP_LISTEN_ADDRESS_VECTORS` (`{ address, exposed }`, from `is_unexposed_udp_listen_address`, the classification `udp_exposure_check` applies) and `STREAM_UDP_EXPOSURE_VECTORS` (`{ listen_address, source_allow_cidrs, source_session_cap, refused }`, from `udp_exposure_check` called as `Stream::validate` calls it). Two sets rather than one: the classification is asked of every address, the limits only of the first unexposed and exposed address of each family, without then with an allowlist, with no cap, both ends of `SOURCE_SESSION_CAP_RANGE` and both sides of the bound. The address list covers every class of each family, both sides of every edge of an unexposed range, IPv4-mapped, IPv4-compatible and NAT64 addresses and non-canonical spellings; tests fail when it stops holding a class (by the standard library's predicates), an edge without its neighbour across it, or a limit case. The decision cannot be derived as code: the Rust rule is predicates, not a prefix table, so `lib/stream-exposure.ts` reads addresses itself (IPv6 through the URL parser, as `cert-san-match.ts` does) and `stream-exposure.test.ts` replays both sets. Lot 3 calls `udpStreamNeedsSourceLimit(listenAddress, sourceAllowCidrs, sourceSessionCap)`, true when the stream is refused; `isExposedUdpListenAddress(address)` answers the address question alone. A text that is no address counts as exposed. The address must be unbracketed, as the API reads it.

**Lot 1 (2026-12-19), parser, map, importer.** `parseNginxConfig` now keeps every `stream {}` statement with its line: upstream `server` lines as an address and `name=value` parameters, the balancing directive parsed (`NginxStreamBalancing`), `map` blocks inside `stream {}` (`streamMaps`), the statements written directly in `stream {}` (`streamDirectives`), and the opener of any other block there as a statement of its holder (its body is not read). The parser's "not imported yet" warning is gone; the importer reports instead. `lib/nginx-stream-map.ts` exports `NGINX_STREAM_DIRECTIVES` (directive, contexts among `stream`, `server`, `upstream`, `upstream_server`, `listen`, `map`, the Lorica fields or none, the annotation or diagnostic text, a level) and `streamDirectiveEntry`. `lib/nginx-stream-import.ts` exports `importNginxStreams(parsed, context)`, pure, returning stream drafts (create bodies whose backend links hold backend draft keys, the listen and server lines, certificate choices, blockers), backend drafts (`key` is the address, `#2` for a second draft at one address), diagnostics and per-line annotations; `streamBlockers(request)` recomputes the blockers after an operator edit; `certificateCandidates(path, certificates)` is the path match. Applicability goes through `fieldsFor` and `choicesOf` of `stream-form.ts` (v1 on UDP, `peak_ewma` on UDP), D6 through Lot 2's `udpStreamNeedsSourceLimit`. Decisions the spec leaves open: a map on `$ssl_preread_server_name` yields one rule per distinct target carrying every name mapped to it, not one per name, because a backend serves at most one rule of a stream; a terminating stream gets one `tls` rule whose names are those of its chosen certificates, re-derived when the wizard re-runs the import with `certificateChoices`; PROXY accept without `set_real_ip_from` is imported with an empty trusted list and a `proxy_trusted_cidrs` blocker (the server refuses accept without one); `allow` entries are imported as the allowlist even with no `deny all`, with a diagnostic since nginx admits the rest; `deny all` alone imports the stream disabled; a portless upstream server on a single-port stream takes the listen port, as nginx does; backends of a UDP stream and portless ones are created with `health_check_enabled: false` (nginx OSS checks are passive, and the server's default check would break 12.14's link rules); a UDP stream's backend draft is never shared with a TCP stream; when any server of an upstream sets `weight`, every one is created with its nginx weight (default 1), otherwise the server default. `max_fails`/`fail_timeout` name the breaker's global threshold and cooldown without numbers, as those are constants of `lorica/src/startup/supervisor.rs` no generated file carries. Open for Lot 3: `context.nameMaxLen` must come from a rendered `STREAM_NAME_MAX_LEN` (and `Stream::MATCH_RULE_NAME_MAX_LEN`, the same bound today), which no generated file carries yet; dedup against existing backends through the attachment rules, the existing-weight diagnostic and per-item apply results are not in this lot. `listen 80; listen [::]:80;` yields two streams as the matrix asks; Lorica binds `::` dual-stack, so the second may meet a port conflict at apply, shown per item.

## Spec Change Log

- 2026-12-19, amended with the owner during Lot 1. Triggering finding: Lorica binds `[::]` with `IPV6_V6ONLY` off (`lorica-config/src/listen_ports.rs:115`), so `0.0.0.0:P` and `[::]:P` conflict and the matrix's two streams for `listen 80; listen [::]:80;` would be refused at apply. Amended: the IPv4 and IPv6 wildcards of one port become one stream on `::` with an info diagnostic; distinct specific addresses stay separate streams. Known-bad state avoided: an import whose second stream always fails. KEEP: Lots 1 and 2 as written.

## Review Triage Log

## Verification

**Commands:**
- Frontend gates (`pnpm check`, `pnpm lint`, `pnpm test`) through `node:22-bookworm` -- expected: clean, all pass.
- `cargo fmt`, workspace clippy with otel, `cargo test -p lorica-api --test stream_vocabulary_fixture` -- expected: clean, pass.
- `tests-e2e-docker/run.sh --only-l4 --build` -- expected: no FAIL.
