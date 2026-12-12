# Epic 12 Context: TCP and UDP Stream Proxying

<!-- Compiled from planning artifacts. Edit freely. Regenerate with compile-epic-context if planning docs change. -->

## Goal

Make Lorica a layer-4 reverse proxy for TCP and UDP on a par with nginx `stream {}` and HAProxy `mode tcp`, so adopters reading a feature matrix find no empty L4 section, then go past parity where the field leaves gaps. Phase 1 (parity, Stories 12.0 to 12.12) shipped as 1.11.0; 1.11.1 and 1.11.2 followed without touching the stream engine. Phase 2 (Stories 12.13 to 12.18) ships as 1.12.0 on `feat/v1.12.0`, starting from `main` at 1.11.2 (`1e079c78`): weighted P2C, transparent proxying, active UDP checks, protocol detection on a shared port, live transfer of connections across hot upgrades, the full nginx stream importer, and a measured verification. Phase 2 is a complete cycle of its own and carries no debt. Where the PRD's "Decided at the start of the 1.12.0 cycle" notes differ from older story text, the notes win.

## Stories

- Phase 1, shipped in 1.11.0: `lorica-fleet` extraction, Stories 12.0 to 12.12
- Story 12.13: Weighted P2C and transparent proxying (done)
- Story 12.14: Active health checks for UDP backends (plus a check port)
- Story 12.15: Protocol detection on a shared TCP port
- Story 12.16: Live transfer across hot upgrades (ships reduced, per its spike)
- Story 12.17: Importing nginx `stream {}` configurations
- Story 12.18: Beyond-parity verification

## Requirements & Constraints

- **No HTTP regression** against the 1.11.2 binary in the same run: HTTP median throughput at least 0.95 x, p99 latency at most 1.05 x (p99 series pool 20 runs per arm), every existing e2e profile passes unchanged relative to the 1.11.2 harness.
- **Bounded everything**: every buffer, session table, cap table, PROXY/ClientHello/detection read, pending count and port range has a hard ceiling with a documented default; no setting lets memory or fd use grow with attacker-controlled input; streams never consume the HTTP fd reserve.
- **Safe defaults**: a stream with only a port and a backend is not an open relay. UDP response/request bounds apply, PROXY accept off, transparent off, local backends refused, detection refuses unknown bytes.
- **Nothing ends or is refused silently**: every end has a named reason, every refusal and drop is counted; refusal log rows are rate-limited with a "suppressed" row.
- **No default backend (D7)**: unmatched connections close. The only exceptions are the badged, counted "no SNI" and "silent client after N ms" matchers, each requiring a source allowlist or explicit acknowledgement.
- **Stream mutations stay on the management plane (D9)**: automation gets `streams:read` only, MCP read tier only. Raw payloads, lifted UDP bounds, PROXY trusted CIDRs and local backends are refused on every automation and MCP surface; `backends:write` may pick a named check template but never write a payload. A check port is a port, not a payload, so it is allowed there.
- **HTTP-visible changes need a non-regression test**: a backend without `health_check_port` probes exactly as before (P2C already covered by 12.13).
- Linux only; transparent mode documents its kernel minimums.
- Release gates at every commit: `cargo test --workspace`, `cargo clippy --workspace --all-targets --features lorica/otel -- -D warnings` with `CARGO_BUILD_WARNINGS=deny` exported in local Docker runs, `cargo audit`, frontend gates. Opus audit before the PR, full local e2e suite, signed tag from the Tag Release workflow.
- Release-blocking docs still open for Phase 2: `docs/hot-upgrade.md` on live transfer and the `transfer` policy; `docs/streams.md` gains UDP checks, the check port, detection and the hairpin, and drops "1.12.0" forward references; `CONTRIBUTING.md`'s e2e profile table generated or checked; `CHANGELOG.md` under Added and Security.

## Technical Decisions

- **Canonical format 3 to 4, once, strict.** The decoder accepts only its own version. Format 4 carries every Phase 2 shape change together: the P2C variant and `transparent` (landed in 12.13), the UDP check kinds and `health_check_port` (12.14), and the detection read mode (12.15). Upgrade order: followers first, control plane last; no config change reaches any node in between. Later stories add inside format 4, they do not bump it again.
- **Migrations**: 1.11.2 ended at 84; 85 is Story 12.13's nullable `load_balancing_ext`. Each migration stays additive so a rolled-back 1.11.2 binary still opens the database. Rollback and mixed-version scenarios pin 1.11.2.
- **Rollback-safe enum storage.** A 1.11.x binary fails the whole route or stream list load on one unknown `load_balancing` value, so 1.12.0 stores `least_conn` there and `p2c` in `load_balancing_ext`, read only while the base column still says `least_conn`. A 1.11.x binary ignores `transparent`. Any new enum value a later story stores must face the same rollback question.
- **Weighted P2C**: two distinct candidates drawn from the healthy set proportionally to weight, fewer open connections wins, ties to the first draw. Valid on HTTP routes, TCP and UDP streams. Every copy of the `LoadBalancing` variant list (OpenAPI, dashboard types and labels) is derived or pinned.
- **Transparent mode** is TCP only, excludes `source_addresses`, uses the PROXY-carried address when PROXY accept is on, and needs `CAP_NET_RAW` via an opt-in drop-in. A missing capability is the `transparent_capability` `BindFailureKind`. Every invocation of the binary installs a seccomp filter first thing in `main` (`lorica-worker/src/seccomp.rs`): raw and packet sockets (except `AF_NETLINK`), `io_uring_setup`, foreign-architecture calls, `SO_MARK`, `SO_BINDTODEVICE` and `SO_BINDTOIFINDEX` fail with `EPERM`; it runs unfiltered only on a kernel without seccomp support. New syscalls a later story needs must pass that filter and the unit's `@system-service`.
- **UDP checks** run in the health loop, not the stream engine, with a UDP template catalogue beside the TCP one and `udp_template` / `udp_send_expect` kinds (only the latter counts as a raw payload); templates are offered, never applied by default. RADIUS is refused. The link rule keys on check kind (non-UDP kind on a UDP-linked backend refused, and vice versa). Health flip thresholds stay non-configurable. `close_on_backend_down` on UDP is lifted; on range streams it is refused unless backends carry a check, and the operator names the check port, Lorica never picks one.
- **Detection** uses a read mode distinct from `tls_mode`, which drives the engine's pending state and the link checks. Existing end reasons, refusals and the `detected_protocol` field are reused. One read deadline, `clienthello_timeout_ms` (default 5 s), also bounds detection; the byte bound is at least the ClientHello buffer (17,408 bytes). The 443 hairpin is a narrow carve-out of the reserved-port rule (loopback backend on the node's HTTPS port with PROXY v2 send), checked at bind and connect against the node-local HTTPS PROXY trust list.
- **Live transfer** (eligible = streams that do not drain on upgrade: no TLS termination, no upstream TLS; workers mode only): park at once and carry held buffer bytes, no quiesce wait; `transfer_timeout` (default 1 s) bounds new-generation readiness. All-or-fallback per connection, never split. UDP slot `k` adopts into new slot `k`; the new generation reads a slot socket only after adopting its sessions; on abort it closes descriptors and never shuts them down. UDP datagrams in hand travel with the session; slot sockets get an explicit `SO_RCVBUF` and overflow is counted; a session that fails adoption stays with the old generation, which the new one forwards to through a bounded, counted queue. A separate length-prefixed transfer channel with stop-and-wait and bounded fds in flight. A transferred connection re-registers its cap permit before the old one is released; drained remainders keep the up-to-2x caps window. `Transferred` becomes a log entry kind; the final row carries cumulative counters while metrics count only what each generation forwarded. `UpgradePolicy.transfer` (default on) switches it off. Never change file status flags or socket options on a socket being transferred.
- **Importer**: dedup respects every attachment rule; weight lives on the backend, so a differing imported weight is a diagnostic and the existing weight stays; one listen address per stream; `max_fails`/`fail_timeout` produce diagnostics, not mappings; `proxy_bind ... transparent` maps to `transparent`, TCP only.

## UX & Interaction Patterns

- Permanent badges over confirmation modals for risky settings (unbounded UDP responses, "no SNI", silent client, local backend, transparent, drains on upgrade, failed bind).
- The UDP check form suggests the template matching the stream port (53 for DNS) but never applies it automatically.
- The upgrade preview splits each stream's established count into eligible for transfer and draining (TLS, pending reads); the post-upgrade report, served beside the preview, shows the actual split and whether transfer applied.
- The import wizard previews streams and backends before applying, emits a diagnostic with line number for every unmapped directive, and asks for an allowlist or per-source cap before applying a public UDP stream.

## Cross-Story Dependencies

- Story 12.13 (done) opened format 4 and wrote `docs/cluster.md` "From 1.11.x to 1.12.0"; Stories 12.14 and 12.15 add their shape changes into that same format and keep the cluster doc accurate.
- Story 12.15's hairpin relies on Phase 1's PROXY accept on the HTTPS listener and its pending caps on Phase 1's pre-forwarding caps.
- Story 12.16 carries 12.15's detection result and is constrained by 12.11's drain path, slot affinity and the per-generation caps regions; its IVs live in the `hot-upgrade` e2e profile with `tc netem`.
- Story 12.17 maps `proxy_bind ... transparent` to 12.13's field and must respect 12.14's link rules.
- Story 12.18 registers every IV of 12.13 to 12.17 in the L4 scenario registry, re-runs the perf phase against a 1.11.2 baseline plus throughput during a live-transfer upgrade (needs a second staged binary in the perf compose), moves rollback scenarios to 1.11.2 with 12.13's cases (a `p2c` row, a transparent stream), and generates or checks the `CONTRIBUTING.md` e2e profile table from uniform `E2E-RESULT` lines.
