# Epic 12 Context: TCP and UDP Stream Proxying

<!-- Compiled from planning artifacts. Edit freely. Regenerate with compile-epic-context if planning docs change. -->

## Goal

Make Lorica a layer-4 reverse proxy for TCP and UDP on a par with nginx `stream {}` and HAProxy `mode tcp`, so adopters reading a feature matrix find no empty L4 section, then go past parity where the field leaves gaps. Phase 1 (parity, Stories 12.0 to 12.12) shipped as 1.11.0; 1.11.1 and 1.11.2 followed without touching the stream engine. Phase 2 (Stories 12.13 to 12.18) ships as 1.12.0 on `feat/v1.12.0`, starting from `main` at 1.11.2 (`1e079c78`): weighted P2C, transparent proxying, active UDP checks with a check port, protocol detection on a shared port, live transfer of connections across hot upgrades, the full nginx stream importer, and a measured verification. Phase 2 is a complete cycle of its own and carries no debt. Owner decisions taken at the start of the 1.12.0 cycle (2026-12-12) and the 2026-12-13 hairpin amendment supersede older story text where the two differ.

## Stories

- Phase 1, shipped in 1.11.0: `lorica-fleet` extraction, Stories 12.0 to 12.12
- Story 12.13: Weighted P2C and transparent proxying (done)
- Story 12.14: Active health checks for UDP backends, plus a check port (done)
- Story 12.15: Protocol detection on a shared TCP port (done)
- Story 12.16: Live transfer across hot upgrades (ships reduced, per its spike)
- Story 12.17: Importing nginx `stream {}` configurations
- Story 12.18: Beyond-parity verification

## Requirements & Constraints

- **No HTTP regression** against the 1.11.2 binary in the same run: HTTP median throughput at least 0.95 x, p99 latency at most 1.05 x (p99 series pool 20 runs per arm), every existing e2e profile passes unchanged relative to the 1.11.2 harness.
- **Bounded everything**: every buffer, session table, cap table, PROXY/ClientHello/detection read, pending count, transfer message and port range has a hard ceiling with a documented default; no setting lets memory or fd use grow with attacker-controlled input; streams never consume the HTTP fd reserve.
- **Safe defaults**: a stream with only a port and a backend is not an open relay. UDP response/request bounds apply, PROXY accept off, transparent off, local backends refused, detection refuses unknown bytes.
- **Nothing ends or is refused silently**: every end has a named reason, every refusal, drop and handover loss is counted; refusal log rows are rate-limited with a "suppressed" row.
- **No default backend**: unmatched connections close. The only exceptions are the badged, counted "no SNI" and "silent client after N ms" matchers, each requiring a source allowlist or explicit acknowledgement.
- **Stream mutations stay on the management plane**: automation gets `streams:read` only, MCP read tier only. Raw payloads, lifted UDP bounds, PROXY trusted CIDRs and local backends are refused on every automation and MCP surface; `backends:write` may pick a named check template or set a check port, never a payload.
- **HTTP-visible changes need a non-regression test**; with PROXY accept off and P2C unused, HTTP behaviour is unchanged.
- Linux only; transparent mode documents its kernel minimums. Live transfer is workers mode only; single-process mode has no handoff.
- Release gates at every commit: `cargo test --workspace`, `cargo clippy --workspace --all-targets --features lorica/otel -- -D warnings` with `CARGO_BUILD_WARNINGS=deny` exported in local Docker runs, `cargo audit`, frontend gates. Opus audit before the PR, full local e2e suite, signed tag from the Tag Release workflow.
- Release-blocking docs for Phase 2: `docs/hot-upgrade.md` on live transfer, the `transfer` policy and rollback to 1.11.x; `docs/streams.md` covers UDP checks, the check port, detection and the hairpin, with no "1.12.0" forward references; threat model residual risk on the fresh per-source rate burst each upgrade grants; `CONTRIBUTING.md` e2e profile table generated or checked; `CHANGELOG.md` under Added and Security.

## Technical Decisions

- **Canonical format 3 to 4, once, strict.** The decoder accepts only its own version. Format 4 carries every Phase 2 shape change; later stories add inside it, never bump again. Upgrade order: followers first, control plane last; no config change reaches any node in between.
- **Rollback safety.** Migrations stay additive so a rolled-back 1.11.2 binary still opens the database (1.12.0's started at 85, each new one follows the last `MIGRATIONS` entry). A 1.11.x binary fails the whole route or stream list load on one unknown enum value, so new values go in nullable extension columns (`p2c` in `load_balancing_ext` behind `least_conn`). Any new enum value a story stores faces the same question.
- **Seccomp filter** installed first thing in `main` on every invocation: raw and packet sockets (except `AF_NETLINK`), `io_uring_setup`, foreign-architecture calls, `SO_MARK`, `SO_BINDTODEVICE`, `SO_BINDTOIFINDEX` fail with `EPERM`. Any syscall a later story needs must pass it and the unit's `@system-service`.
- **UDP checks and check port**: probes run in the health loop, not the stream engine; templates offered, never applied by default; the link rule keys on check kind; `health_check_port` is the only way to actively check a portless range backend; flip thresholds stay non-configurable.
- **Detection** uses a read mode distinct from `tls_mode`, which drives the engine's pending state. One read deadline, `clienthello_timeout_ms` (default 5 s). The 443 hairpin is a narrow carve-out of the reserved-port rule: a loopback backend on the node's HTTPS port, on a TCP stream leaving from the node's own loopback (no `source_addresses`, not transparent). The hairpin backend always gets a PROXY v2 header regardless of the stream's `proxy_protocol_send`, which still governs its other backends; each node checks at bind and connect that its node-local HTTPS listener trusts loopback, and names the failure otherwise.
- **Live transfer.** Eligible streams are those that do not drain on upgrade (no TLS termination, no upstream TLS). Connections in a PROXY, ClientHello or detection read drain. Park at once, carry held buffer bytes (at most one per direction), no quiesce wait; the new generation writes held bytes before reading. `transfer_timeout` (default 1 s) bounds new-generation readiness; past it everything drains. All-or-fallback per connection, never split, never served by both or neither. State moved: ids, start time, byte counters, PROXY client address, detection result, duration timer, bandwidth budget. Cap permits re-register in the new region before the old is released; drained remainders keep the up-to-2x caps window. UDP slot `k` adopts into new slot `k`; the new generation reads a slot socket only after adopting its sessions; on abort it closes descriptors, never `shutdown`s them. UDP datagrams in hand travel with the session; slot sockets get an explicit `SO_RCVBUF`, kernel overflow is counted (`SO_RXQ_OVFL`). A session that fails adoption stays with the old generation, which the new one forwards to through a bounded, counted queue; never a second backend session. A separate length-prefixed transfer channel with stop-and-wait and one message's fds in flight per worker, sized on two 32 KiB forwarding buffers plus state per connection. `Transferred` becomes a stream log entry kind; the final row carries cumulative counters. `UpgradePolicy.transfer` (default on) switches it off. Never change file status flags or socket options on a socket being transferred.
- **Importer**: dedup respects every attachment rule; weight lives on the backend, so a differing imported weight is a diagnostic and the existing weight stays; one listen address per stream; `max_fails`/`fail_timeout` and non-address `limit_conn` keys produce diagnostics, not mappings; `proxy_bind ... transparent` maps to `transparent`, TCP only. The upstream `server` parameters, `hash`/`least_conn`/`random` and `map` blocks must be parsed first.

## UX & Interaction Patterns

- Permanent badges over confirmation modals for risky settings (unbounded UDP responses, "no SNI", silent client, local backend, transparent, drains on upgrade, failed bind).
- The upgrade preview splits each stream's established count into eligible for transfer and draining (TLS, pending reads); the post-upgrade report, served beside the preview, shows the actual split and whether transfer applied.
- The import wizard previews streams and backends before applying, emits a diagnostic with line number for every unmapped directive, shows several `listen` lines as several streams, and asks for an allowlist or per-source cap before applying a public UDP stream.

## Cross-Story Dependencies

- Story 12.16 carries 12.15's detection result, changes 12.11's slot overlap for transferring streams, and is constrained by 12.11's drain path and the per-generation caps regions. It adds `transferred` to the drain counts and the upgrade connection metric. Its IVs live in the `hot-upgrade` e2e profile, which needs `tc netem` for loss and reordering.
- Story 12.17 maps `proxy_bind ... transparent` to 12.13's field and must respect 12.14's link rules (UDP backend with a non-UDP check, ported versus portless backends). Its IV runs from a committed JSON fixture of the importer's output, asserted by a vitest and applied by the L4 harness; the `docs/streams.md` equivalence table is asserted against the importer's directive map.
- Story 12.18 registers every IV of 12.13 to 12.17 in the L4 scenario registry (12.16's stay in `hot-upgrade`), re-runs the perf phase against a 1.11.2 baseline plus throughput during a live-transfer upgrade (needs a second staged binary in the perf compose), moves rollback scenarios to 1.11.2 with 12.13's cases (a `p2c` row, a transparent stream), and generates or checks the `CONTRIBUTING.md` e2e profile table from uniform `E2E-RESULT` lines.
