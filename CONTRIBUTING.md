# Contributing to Lorica

Thank you for considering contributing to Lorica! This document explains how to get started.

## Getting Started

### Prerequisites

- Rust 1.100.1. `rust-toolchain.toml` pins it for local builds and CI both, and rustup installs it on first use; do not override it locally, a version skew is exactly what the pin exists to prevent
- Node.js 22+ (for dashboard frontend; Vite 8 rejects Node 18)
- Linux x86_64 (native builds) or Docker (for development on other platforms)
- The GSS-API headers and libclang, for the AD CS client's bindings:
  `libkrb5-dev` and `libclang-dev` (Debian/Ubuntu), `krb5-devel` and
  `clang-devel` (Fedora/RHEL)
- A C toolchain, `cmake` and `pkg-config`, for the crates that build native
  code. CI's `Build binaries` job installs the full list, on AlmaLinux 9.

### Building

```bash
git clone https://github.com/Rwx-G/Lorica.git
cd Lorica
cargo build --release
```

The binary is at `target/release/lorica`. The Svelte frontend is compiled
automatically during `cargo build` via `build.rs`.

### Running Tests

```bash
# Every Rust test in the workspace
cargo test --workspace

# The CI `Test` job's steps: the product crates, the binary crate with
# `otel`, the Pingora-forked crates, and the forked crates' rustls build.
# The crate lists live in the workflow; print them rather than copy them.
grep -E '^\s+run: cargo test' .github/workflows/ci.yml

# The cluster crate's integration binaries, including the frozen v1.7.0
# wire corpus (every message's encoding, pinned)
cargo test -p lorica-cluster --tests

# Frontend and its gates
cd lorica-dashboard/frontend && pnpm install --frozen-lockfile && pnpm run check && pnpm run lint && pnpm exec vitest run

# E2E tests (Docker required)
cd tests-e2e-docker && ./run.sh --build
```

At 1.11.3 the two product-crate steps run 5433 Rust tests and the
forked-crate step 1044; the rustls build runs 617 more, most of them the
default-feature tests of `lorica-core` and `lorica-lb` again with TLS on,
so they are left out of the forked figure. The frontend suite is 2017
Vitest cases across 124 files.

The `lorica` binary crate carries 38 end-to-end binaries under
`lorica/tests/` that drive a real Pingora `Server` against mock backends
(mTLS, the certificate for a client dialing an IP, the post-quantum key
exchange of the TLS listeners, header values and redirect targets outside
ASCII, response rewriting, mirroring, forward auth, stale-while-revalidate,
the connection pre-filter, canary and header routing, config reload, rate
limits and their cross-worker sync, the circuit breaker, the downstream
idle timeout, the timeouts of an upgraded tunnel, the RPC plane, PROXY
protocol on the HTTP listeners and the TCP, UDP and TLS stream engines). They run as part of `cargo test -p lorica`.

### Docker end-to-end suites

`tests-e2e-docker/` spins Lorica up against real backend containers and
drives every profile through the actual network stack. `./run.sh --build`
runs them all in sequence; each `--skip-<profile>` flag drops one.

| Profile | Assertions | What it proves |
|---|---|---|
| base (single-process) | 372 | routing, TLS, WAF, rate limits, cache, SLA, load tests, ACME challenge path, `/metrics` gated by default |
| workers | 91 | the same under `--workers 2`: two-phase reload, cross-worker breaker, shmem auto-ban, metrics pull-on-scrape, forward-auth cache |
| cert-export | 39 | PEM disk export, ACL, reapply, orphans |
| ai-bot, ai-bot-workers | 52, 49 | AI crawler verdicts, robots.txt, verified-bot headers, in both modes |
| rbac, rbac-workers | 37, 37 | per-role 403 matrix, user CRUD, session invalidation |
| audit | 17 | the hash chain, tamper localisation, role floors |
| hot-upgrade | 29 | signature verification, socket handover, rollback of a failing binary |
| log-sinks | 23 | RFC 5424 syslog over TCP and OTLP logs, delivered to real collectors |
| log-sinks-workers | 21 | the same sinks under `--workers 2`: frames from both worker PIDs reach the collector, and the supervisor's sent, truncated and dropped counters are the sum across workers |
| acme | 15 | HTTP-01 and manual DNS-01 issuance against the Pebble fixture |
| capture | 163 | two-phase matching from two source addresses, a 10 MiB body truncated at the cap while the upstream still receives all of it, credential headers and named query parameters redacted on every sink, a binary body round-tripping through base64, the per-rule budget and the TTL each self-disabling their rule, the recent-captures ring, and an `output.dir` that is read-only and then writable |
| capture-workers | 160 + 50 | the same profile under `--workers 2`, sharing the 163 assertions above behind a flag rather than forking them (three become ranges, because a budget is spent per worker), plus what only worker mode can show: the per-rule budget overshooting its total by at most the worker count, the recent-captures ring answering 503 rather than an empty 200, all four sinks fed from inside a worker, and the counters aggregating across workers on `/metrics` |
| cluster | 66 | a control plane and two followers (one in workers mode): enrollment, activation, replication, an HTTP-01 order validated through the selected follower, need-to-know key distribution, telemetry and audit fan-in, a load phase at 300 rps per follower, per-node SLA reads, break-glass, revocation |
| automation | 104 | on the same fleet fixture, since the listener belongs to the control plane: the source allowlist refusing a foreign address before the TLS handshake, bearer-only authentication and the scope gate, the idempotent environment `PUT` with `If-Match`, hostname and backend-CIDR grants, the TTL reaper, the management API refusing to edit a managed row, GitLab ID tokens against a local issuer fixture with a replayed `jti` refused, and a follower refusing to open the listener at all |
| cluster mcp phase | 13 | on the same fleet: a config-tier token minted by `lorica mcp token create --tier config` drives a route create and a route update through `lorica-mcp` on the control plane, each lands its audit row, and both followers converge on the route and on the changed WAF flag |
| cluster restart + revocation | 22 | the same fleet across a process boundary: a follower re-opens its session unaided and keeps its generation, SLA history and served certificate; a restarted control plane reports its policy-state reset, takes its followers back and clears the flag after a round; then revocation, last because it is terminal for a node |
| mcp | 53 | `lorica-mcp` spawned over stdio for each tier, with tokens minted by the real `lorica mcp token create --tier`: the tool list of each tier, one mutation and one refusal per mutating tier with their audit rows, a revocation mid-session, a token spanning two tiers refused at start (exit 78), and the audit chain verified at the end |
| bot, bot-workers, geoip, rdns, otel, otel-workers | 29, 29, 16, 7, 16, 16 | bot challenges, country policy, rDNS bypass, OTLP traces; run individually with `docker compose --profile <name> run --rm <name>-smoke` |

The two intentional gaps in the Docker harness are:

- **mTLS client-cert handshake** (495 / 496 / 200 based on the
  presented cert). The e2e container starts without any TLS certs
  pre-loaded so the HTTPS listener on port 8443 is never built -
  driving `curl --cert` needs a staged environment. The config
  surface (CA PEM validation, `required` + `allowed_organizations`
  hot-reload) is covered.
- **Connection pre-filter TCP drop** (scanner IP refused at
  `accept()` before TLS). The test-runner sits on the same Docker
  network as Lorica, so any CIDR that would cover a real scanner
  also covers the runner - asserting the drop from inside would be
  self-blocking. The config round-trip (valid CIDR accepted, garbage
  rejected 400) is covered.

Validate both manually on staging when touching the surrounding
code paths.

## Development Workflow

1. **Fork** the repository and create a branch: `feat/<name>` or `fix/<name>`
2. **Develop** - write code, tests, and docs
3. **Validate** - all tests pass, clippy clean, rustfmt applied
4. **Submit** a pull request against `main`

### Commit Convention

We use [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <description>
```

**Types:** `feat`, `fix`, `docs`, `refactor`, `test`, `ci`, `chore`

**Scopes:** `ui`, `api`, `waf`, `tls`, `proxy`, `worker`, `notify`, `acme`, `config`, `auth`, `health`, `ci`, `security`, `cluster`, `mcp`, `adcs`, `deps`

`mcp` covers the `lorica-mcp` crate and the MCP endpoint of the
automation listener; `api` is the management API. `adcs` covers the
`lorica-adcs` crate and the AD CS enrollment it serves, not `acme`.
`deps` is a routine dependency update (`chore(deps): ...`); a bump that
clears an advisory is `fix(security)`.

### Code Quality

Before submitting, run the gates CI runs, on Linux or inside the
`rust:1-bookworm` image with `cmake` and `protobuf-compiler` installed.
The commands, crate lists included, live in `.github/workflows/ci.yml`
and nowhere else: a copy of them here ran half of CI's test set before
anyone noticed. Print them from the workflow and run each line:

```bash
grep -E '^\s+run: cargo (fmt|clippy|test)' .github/workflows/ci.yml
```

then `cargo audit`, which the workflow's "Cargo audit" step runs after
`cargo install cargo-audit --locked`. CI exports
`CARGO_BUILD_WARNINGS=deny` (set by
`actions-rust-lang/setup-rust-toolchain`), so a rustc warning in a test
target fails the Test and Coverage jobs even when clippy is clean:
`export CARGO_BUILD_WARNINGS=deny` locally too.

For the dashboard, run `pnpm install --frozen-lockfile`, `pnpm audit --prod`,
`pnpm run check`, `pnpm run lint` and `pnpm exec vitest run` in
`lorica-dashboard/frontend`, as CI does: `pnpm-lock.yaml` is the only
lock file and carries the security overrides; an `npm install` would
resolve without them. The Docker e2e suite
(`tests-e2e-docker/run.sh --build`) is the release gate.

- New code has corresponding tests
- Public functions have doc comments (`///`)

### Changelog

If your change adds a feature, fixes a bug, or changes behavior, update `CHANGELOG.md`:

- Add an entry under `[Unreleased]`
- Use the correct category: Added, Changed, Fixed, Removed, Security

## Architecture

Lorica is a Rust workspace with 36 crates. See [FORK.md](FORK.md) for the Pingora fork lineage and [docs/architecture/source-tree.md](docs/architecture/source-tree.md) for what each crate does.

### Key Directories

| Directory | Purpose |
|-----------|---------|
| `lorica/` | CLI binary, supervisor, proxy wiring |
| `lorica-api/` | axum REST API |
| `lorica-config/` | SQLite store, models |
| `lorica-dashboard/` | Svelte 5 frontend |
| `lorica-waf/` | WAF engine, rules |
| `lorica-proxy/` | Pingora proxy engine (forked) |
| `tests-e2e-docker/` | Docker-based E2E tests |
| `docs/` | PRD, architecture, stories |

## Reporting Issues

Use [GitHub Issues](https://github.com/Rwx-G/Lorica/issues). Include:

- Lorica version (`lorica --version`)
- OS and kernel version
- Steps to reproduce
- Expected vs actual behavior
- Relevant log output

## License

By contributing, you agree that your contributions will be licensed under the Apache-2.0 License.
