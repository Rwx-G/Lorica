# Fork Information

Lorica is a fork of [Cloudflare Pingora](https://github.com/cloudflare/pingora), modified to serve as a dashboard-first reverse proxy product.

## Origin

| Field | Value |
|-------|-------|
| Upstream repository | <https://github.com/cloudflare/pingora> |
| Upstream license | Apache-2.0 |
| Fork date | 2026-03-29 |
| Upstream version at fork | `0.8.0` baseline (upstream `main` as of the fork date: after the `0.8.0` release of 2026-03-02, before `0.8.1`) |
| Git remote | `upstream` - `https://github.com/cloudflare/pingora.git` |

## Renaming Rules

All crate names and Rust module paths were renamed:

| Upstream name | Lorica name | Notes |
|---------------|-------------|-------|
| `pingora-core` | `lorica-core` | Core server framework |
| `pingora-proxy` | `lorica-proxy` | HTTP proxy engine |
| `pingora-http` | `lorica-http` | HTTP utilities |
| `pingora-error` | `lorica-error` | Error types |
| `pingora-pool` | `lorica-pool` | Connection pool |
| `pingora-timeout` | `lorica-timeout` | Timeout utilities |
| `pingora-header-serde` | `lorica-header-serde` | Header serialization |
| `pingora-runtime` | `lorica-runtime` | Tokio runtime wrapper |
| `pingora-ketama` | `lorica-ketama` | Consistent hashing |
| `pingora-limits` | `lorica-limits` | Rate estimator |
| `pingora-load-balancing` | `lorica-lb` | Load balancing strategies |
| `pingora-cache` | `lorica-cache` | HTTP response cache |
| `pingora-memory-cache` | `lorica-memory-cache` | In-memory cache backend |
| `pingora-lru` | `lorica-lru` | LRU eviction |
| `pingora-rustls` | `lorica-tls` | rustls integration, plus Lorica-owned modules (below) |
| `tinyufo` | `tinyufo` | TinyUFO cache algorithm (unchanged) |

**Rust imports**: all `use pingora_*` became `use lorica_*`.

**`lorica-tls` is half upstream.** A source file whose header carries
Cloudflare's copyright tracks `pingora-rustls` and is diffed against it
on a sync; one that carries Lorica's has no upstream counterpart and is
not (the SNI certificate resolver and its hot swap, OCSP stapling, the
inlined `no_debug`, `http_client`, the TLS policy of every outbound
`reqwest` client, and `x509`, the rule that says which certificate
issued another). `grep -l Cloudflare lorica-tls/src/*.rs` lists the
first kind.

## Removed Components

The following upstream crates and features were **deleted** during the fork:

| Removed | Reason |
|---------|--------|
| `pingora-openssl` | Lorica uses rustls exclusively |
| `pingora-boringssl` | Lorica uses rustls exclusively |
| `pingora-s2n` | Lorica uses rustls exclusively |
| The OpenSSL/BoringSSL and s2n backends of `lorica-core` (the `boringssl_openssl` and `s2n` modules under `connectors/tls`, `listeners/tls`, `protocols/tls` and `utils/tls`) | Lorica uses rustls exclusively. Until v1.10.2 their sources stayed on disk, declared by no `mod` and never compiled; they are deleted now |
| The `openssl`, `boringssl`, `s2n` and `openssl_derived` features and the `#[cfg]` branches on them | Only rustls remains. The `rustls` feature (which implies `any_tls`) still chooses between rustls and the no-TLS stub in `protocols/tls/noop_tls` |
| Sentry integration | Cloudflare-specific observability |
| `cf-rustracing` | Cloudflare-specific tracing |
| Example binaries, except the `lorica-core` ones that build on rustls | Replaced by Lorica's own binary. The OpenSSL-only `client_cert` example of `lorica-core` and its keys went with the backends in v1.10.2 |
| Windows support (787 lines) | Linux-only project |

## Added Crates (Lorica-specific)

These crates do not exist in upstream Pingora:

| Crate | Purpose |
|-------|---------|
| `lorica` | CLI binary, supervisor, worker orchestration |
| `lorica-api` | axum REST API, auth, session management, RBAC |
| `lorica-config` | SQLite store, versioned migrations, TOML export/import |
| `lorica-dashboard` | Svelte 5 frontend embedded via rust-embed |
| `lorica-waf` | WAF engine, OWASP rules, IP blocklist |
| `lorica-notify` | Alert dispatch (stdout, SMTP, webhook, Slack) |
| `lorica-bench` | SLA monitoring, load testing engine |
| `lorica-worker` | fork+exec worker isolation, socket passing |
| `lorica-command` | Protobuf supervisor-worker command channel |
| `lorica-acme` | Pure ACME core: HTTP-01 / DNS-01 issuance driver, DNS challengers (Cloudflare / Route53 / OVH / Alibaba Cloud DNS) |
| `lorica-metrics` | Shared Prometheus registry + cross-worker counter aggregation |
| `lorica-challenge` | Bot-protection challenge engine (PoW / captcha / cookie) |
| `lorica-geoip` | GeoIP / ASN country and network lookups |
| `lorica-shmem` | Anonymous `memfd` shared regions: per-IP WAF flood / auto-ban counters and, since v1.11.0, the stream breaker states and the stream caps |
| `lorica-cluster` | Multi-node fleet: enrollment, the mutually authenticated cluster plane, configuration and certificate replication, telemetry fan-in |
| `lorica-mcp` | Management MCP server: a scope-gated tool surface over the automation plane, spoken over stdio or over a path on the automation listener |
| `lorica-automation-policy` | The automation plane's policy as data: scope vocabulary, MCP tier table, admin settings allowlist, one-way protections |
| `lorica-adcs` | AD CS enrollment client: CSR to issued certificate through CES, WS-Trust over HTTPS with Kerberos SPNEGO bound to the TLS channel |
| `lorica-fleet` | Fleet runtime: the control-plane and follower runtimes, the cluster telemetry store and the ingest policy, between the transport crate and the management API |
| `lorica-stream` | Stream data plane: layer-4 TCP and UDP listeners served outside Pingora's, their engines, layer-4 TLS, the connection tracker and the fd budget |

## Comparing with Upstream

To compare Lorica's forked crates against upstream Pingora:

```bash
# Fetch upstream changes
git fetch upstream

# Compare a specific forked crate (account for renaming)
# Example: compare lorica-core against pingora-core
diff <(git show upstream/main:pingora-core/src/server.rs) lorica-core/src/server.rs

# List files changed in a forked crate
diff -rq <(git archive upstream/main pingora-proxy/src | tar -tf -) \
     <(ls lorica-proxy/src/)
```

### Name mapping for diffs

When comparing files across repositories, apply these substitutions:

- Directory: `pingora-{name}` - `lorica-{name}` (except `pingora-load-balancing` - `lorica-lb` and `pingora-rustls` - `lorica-tls`)
- Cargo.toml package names: `pingora-{name}` - `lorica-{name}`
- Rust imports: `pingora_{name}` - `lorica_{name}`
- Feature flags: `pingora_` prefix - `lorica_` prefix (where applicable)

### What to check on upstream updates

1. **Security patches** in `pingora-core`, `pingora-proxy`, `pingora-http` - apply to corresponding `lorica-*` crates
2. **Performance improvements** in connection pool, load balancing, cache
3. **New TLS features** in `pingora-rustls` (Lorica's TLS is based on this)
4. **Breaking API changes** that affect `lorica-proxy` integration points

## Lorica divergences in forked crates

Behaviour changes Lorica made inside a forked crate, beyond the renaming.
Each is marked `Lorica:` in a comment at its site, except an upstream
test the fork skips, whose `#[ignore = "..."]` reason is the marker.
Re-apply every one after any upstream sync that touches the function it
lives in.

- **`lorica-proxy`, the initial body send of the upstream leg (v1.9.0).**
  Sites: `proxy_h1.rs` `proxy_handle_downstream`, `proxy_h2.rs`
  `bidirection_down_to_up`, `proxy_custom.rs`
  `custom_bidirection_down_to_up`. Upstream runs the initial body send
  only for a retry buffer (and, on HTTP/1, an empty body). Lorica also
  runs it when the downstream body was already read in full before the
  upstream leg (`downstream_state.is_done()`), except an empty body on
  HTTP/2 and the custom protocol, whose stream was already ended with
  the request header. Without it, a body a request filter consumed never
  gets an end-of-body `request_body_filter` call and the upstream
  request hangs. The WAF's Blocking-mode body hold (`WafBodyHold` in
  `lorica/src/proxy_wiring.rs`) hands the held body over through that
  call. On HTTP/2 that send handles a failed write as upstream's
  retry-buffer send does since `394ae317` (1.11.0 row below): when the
  upstream ended the stream, an early answer and a reset, the downstream
  stops being read and the response is still delivered, rather than the
  attempt failing. The held-body cases of
  `upstream_reset_of_body_sent_before_loop_still_delivers_response` and
  its HTTP/2 client twin in `proxy_h2.rs` pin it.
- **`lorica-core` and `lorica-proxy`, the downstream idle timeout
  (v1.9.0, backlog #82).** Sites: `lorica-core/src/apps/mod.rs`
  (`HttpServerApp::downstream_idle_timeout`, a new defaulted method,
  read in `ServerApp::process_new` for the HTTP/2 accept loop, the
  wait before the first HTTP/1.x request and every HTTP/1.x keepalive
  reuse), `lorica-proxy/src/proxy_trait.rs`
  (`ProxyHttp::downstream_idle_timeout`, defaulted to `None`) and
  `lorica-proxy/src/lib.rs` (`HttpProxy` forwards it). Upstream waits
  without bound between HTTP/1.1 requests (`read_request` resets
  keepalive to `Some(0)` on every request) unless the application sets
  a bound per request, waits a fixed 60 s for the first one, and reads
  the HTTP/2 idle timeout from the static `HttpServerOptions`. The new
  method is asked per connection and per reuse, so Lorica's
  `downstream_idle_timeout_s` setting applies on reload; with `None`
  every site behaves as upstream does. Two more sites carry the same
  bound on HTTP/2. `ServerApp::process_new` applies it to
  `server::handshake`, which completes only once the client has sent its
  connection preface: upstream waits for it without bound, so a client
  that went silent after TLS held the connection before the accept
  loop's idle timeout could start. And
  `lorica-core/src/protocols/http/v2/server.rs`
  (`accept_downstream_sessions`, `wait_for_idle_timeout`) keeps one idle
  deadline per idle period, cleared only by an accepted session: upstream
  restarts the idle sleep on every loop iteration, so each stream
  rejected during acceptance (ambiguous `Content-Length`, conflicting
  authority) started the period over, up to the malformed-stream budget.
  The deadline is a Tokio `Instant` awaited with `sleep_until`, where
  upstream sleeps on `lorica_timeout`'s fast timer (since 1.11.1): the
  fast timer truncates a deadline to the millisecond before rounding it
  to its 10 ms tick, so it could fire just short of the period, and its
  wall clock kept `test_rejected_streams_do_not_restart_the_idle_period`
  off Tokio's paused clock, which the test now runs on.
- **`lorica-core`, the HTTP/2 request body read timeout (v1.9.0).**
  Sites: `lorica-core/src/protocols/http/v2/server.rs`
  (`HttpSession::read_body_bytes`, where upstream leaves
  `// TODO: timeout`, and the new `set_read_timeout` /
  `get_read_timeout`) and `lorica-core/src/protocols/http/server.rs`
  (`ServerSession::set_read_timeout` and `get_read_timeout`, which
  upstream makes a no-op for HTTP/2). Upstream bounds an HTTP/1.x body
  read by the session's read timeout (60 s by default) and an HTTP/2 one
  by nothing. Lorica's HTTP/2 session takes the same per-read timeout,
  reset on every read, failing with `ReadTimedout` past it. The default
  stays `None`, as upstream, so only a caller that sets it is affected;
  Lorica sets none globally, since a gRPC client stream may pause
  between messages for as long as it likes, and its WAF body hold bounds
  its own reads (`hold_body_until_verdict` in
  `lorica/src/proxy_wiring.rs`).
- **`lorica-core` and `lorica-proxy`, the request-header timeout
  (v1.9.0, slowloris).** Sites: `lorica-core/src/protocols/http/v1/server.rs`
  (`HttpSession::read_request` bounds the whole header from its first
  byte when `set_header_timeout` was given a value, and records
  `header_read_duration`), `lorica-core/src/protocols/http/server.rs`
  (the `ServerSession` forwarders, HTTP/1.x only),
  `lorica-core/src/apps/mod.rs` (`HttpServerApp::downstream_header_timeout`,
  a new defaulted method, applied to the first HTTP/1.x session and to
  every keepalive reuse in `ServerApp::process_new`),
  `lorica-proxy/src/proxy_trait.rs` (`ProxyHttp::downstream_header_timeout`,
  defaulted to `None`) and `lorica-proxy/src/lib.rs` (`HttpProxy` forwards
  it, and `handle_new_request` answers a `ReadTimedout` header read with
  `408` where upstream closes without a response). Upstream bounds each
  read of the header separately (keepalive or read timeout), so a client
  sending one byte per gap holds the read indefinitely, and offers no
  measure of how long the header took. Lorica's `header_timeout_s` is
  read per request from the live snapshot; with `None` the read loop
  behaves as upstream does. The `408` also covers upstream's own read
  timeout on a header (`KeepaliveStatus::Off`), which RFC 9110 15.5.9
  describes as well as the new bound.
- **`lorica-core` and `lorica-proxy`, the first request of a new
  connection at shutdown (v1.11.0).** Sites: `lorica-proxy/src/lib.rs`
  (`handle_new_request`, `SHUTDOWN_FIRST_REQUEST_WAIT`),
  `lorica-core/src/protocols/http/v1/server.rs` and
  `lorica-core/src/protocols/http/server.rs` (whether an HTTP/1.x
  connection already served a request), `lorica-core/src/apps/mod.rs`
  (marks a reused one). Upstream drops every connection waiting for a
  request once the service shuts down, the one accepted a moment earlier
  included. Such a connection now has 500 ms to send its first request;
  idle keepalive connections are dropped as upstream.
- **`lorica-core`, two HTTP/2 server tests rewritten for h2 0.4.20
  (v1.10.0, tests only).** Sites:
  `lorica-core/src/protocols/http/v2/server.rs`,
  `test_req_conflicting_content_length_rejected` (same name upstream) and
  `test_req_malformed_stream_budget_exhausted`. h2 0.4.20 resets a request
  carrying conflicting `Content-Length` values in its own codec, before
  `accept` yields it, so `validate_content_length_without_transfer_encoding`
  never sees it and the stream never counts against
  `MAX_MALFORMED_STREAMS_PER_CONN`. Upstream's version expects
  `H2Accept::Rejected` from the acceptance check; Lorica's accepts either
  layer and asserts the property instead: the request never surfaces as a
  session, the client sees `PROTOCOL_ERROR`, and a client repeating it gets
  the connection torn down after a bounded number of streams (h2's own
  limit on locally reset streams, `max_local_error_reset_streams`, left at
  h2's default by `default_h2_options`). The malformed-stream
  budget stays exercised by `test_authority_mismatch_exhausts_malformed_stream_budget`.
  Take upstream's version of these two tests only once upstream runs on
  h2 0.4.20 or later.
- **`lorica-core`, one HTTP/2 server test skipped since h2 0.4.16 (tests
  only).** Site: `lorica-core/src/protocols/http/v2/server.rs`,
  `test_req_header_no_eos_empty_data_with_eos`, under
  `#[ignore = "h2 >= 0.4.16 (RUSTSEC-2026-0258 fix): ..."]`. Its client
  drops the stream right after the trailing empty DATA frame, and since
  the RUSTSEC-2026-0258 fix the resulting `RST_STREAM(CANCEL)` overtakes
  that frame, so the server sees a reset rather than the end of the body:
  the test racing itself, not a server defect. Kept as upstream wrote it
  so the file stays rebaseable; drop the `ignore` once upstream reworks
  the test.
- **`lorica-tls`, the platform trust store load on `rustls-native-certs`
  0.8 (v1.10.2, RUSTSEC-2025-0134).** Site: `lorica-tls/src/lib.rs`
  (`load_platform_certs_incl_env_into_store` and the crate-private
  `add_native_certs_into_store` it calls, which the Lorica module
  `http_client::public_roots` calls too, so outbound HTTP reads the
  platform store on the same rule as backend TLS). Upstream pins
  `rustls-native-certs` 0.7, the last thing in the tree pulling the
  unmaintained `rustls-pemfile`. 0.8 no longer returns `Result<Vec<_>>`
  but every certificate it could load beside every error it met.
  Upstream failed the whole load on the first read error or the first
  certificate the root store rejected; Lorica keeps what loaded, logs the
  rest at WARN, and fails only when nothing loaded and something went
  wrong, with the first read error, else the first rejection. An empty
  store with no error is still `Ok`, as upstream. The re-exported
  `load_native_certs` now has the 0.8 signature; nothing in the
  workspace calls it. `load_ca_file_into_store` in the same file reads its
  PEM through `http_client::add_pem_roots`, with the refusals it already
  had (a block that does not decode, a certificate the store refuses, a
  file with none), and now leaves the store untouched when it refuses.
- **`lorica-core` and `lorica-lb`, no `derivative` (v1.10.2,
  RUSTSEC-2024-0388).** Sites: `lorica-core/src/upstreams/peer.rs`
  (`impl Debug for PeerOptions`) and `lorica-lb/src/lib.rs` (`Backend`:
  `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`). Upstream derives these
  with the unmaintained `derivative` crate. Lorica writes them by hand
  with the same semantics: `PeerOptions`' `Debug` prints every field in
  declaration order except the two hook closures, and `Backend` compares
  and hashes `addr` then `weight` and never `ext`. `Backend`'s `Clone`
  and `Debug` are plain std derives. Each hand-written impl starts from a
  destructuring that names every field (`PeerOptions`' `Debug`, and
  `Backend::identity`, which `Backend`'s comparisons and hash read), so a field
  an upstream sync adds to either struct fails to compile there until it
  is printed or compared, or explicitly left out.
- **`lorica-core`, no YAML server configuration (v1.10.2,
  RUSTSEC-2024-0449).** Sites: `lorica-core/src/server/configuration/mod.rs`
  (`ServerConf`, `Opt`) and `lorica-core/src/server/mod.rs`
  (`Server::new`, `Server::new_with_opt_and_conf`). Upstream reads
  `ServerConf` from the YAML file the `-c` / `--conf` flag names
  (`load_from_yaml`, `load_yaml_with_opt_override`, `from_yaml`,
  `to_yaml`) and builds even its defaults by parsing the document
  `version: 1`, through `serde_yaml_ng` and the unmaintained
  `unsafe-libyaml`. Lorica only ever calls `Server::new(None)`, so all of
  it is gone, with the `Opt::conf` field and the serde derives on
  `ServerConf` that nothing else used. `ServerConf::new` constructs
  `ServerConf::default()` with `version: 1`, the value the YAML parse
  produced (a test pins every field), and returns `Self` instead of
  `Option<Self>`; `new_with_opt_override` likewise. `ServerConf::validate`
  is gone with the loader that was its only caller: it refused a
  `max_blocking_threads` of zero, which `ServerConf::new` never sets; a
  configuration built by hand with it still stops the server at startup,
  on the assertion in tokio's runtime builder rather than with an error.
  `Server::new` keeps its `Result` signature, which nothing can fail any
  more. The integration-test server of `lorica-core` builds
  the configuration its `tests/pingora_conf.yaml` used to hold in code,
  and the file is deleted (as is `lorica-proxy`'s, with the suites below
  that read it). On an upstream
  sync, take new `ServerConf` fields with their `Default` value and leave
  the YAML path out.
- **Forked crates on newer dependency majors (v1.10.2, API adaptations
  only).** Upstream's forked crates pin dependency majors the rest of the
  workspace has left, which kept a second copy of each in the binary.
  Lorica moves them to the workspace's version, in each fork's
  `Cargo.toml` (the authority on which crate is at which version), and
  adapts the call sites without changing what the code does. The moves
  that needed code: `rand` 0.10 everywhere (`thread_rng` is `rng`,
  `gen` / `gen_range` are `random` / `random_range` on `RngExt`,
  `SliceRandom::choose` is `IndexedRandom::choose`, `distributions` is
  `distr`, `Uniform::new` returns a `Result`); `nix` 0.31 in
  `lorica-core` (`transfer_fd` passes `AT_FDCWD` to `fchmodat` where it
  passed `None`); `sfv` 0.17 in `lorica-core` (the Accept-Encoding parser
  calls `Parser::new(..).parse::<List>()` and reads tokens through
  `as_str`). `openssl-probe` left `lorica-core` altogether: its one call
  site was the never-compiled OpenSSL connector, deleted with the other
  backends (see Removed Components). `arc-swap` is optional in
  `lorica-core` and turned on by its `rustls` feature, the only
  connector that uses it, since cargo's `unused_dependencies` lint
  flags it in the default build and CI denies warnings (1.11.0). The `x509-parser`, `strum`, `blake2`,
  `brotli`, `daggy`, `float-cmp`, `hashbrown`, `i_key_sort`, `rstest` and
  `quick_cache` moves needed none; `lorica-lru` takes `hashbrown` with
  only the `default-hasher` and `inline-more` features. In 1.12.0
  `quick_cache` 0.8 (a `tinyufo` benchmark dev-dependency) needed none
  either. `parking_lot` stays on 0.12 in every crate, forks included:
  0.13 drops the eventual fairness 0.12 applies on its own, so a
  contended lock would be handed over fairly only where the code asks
  for it with an `unlock_fair` (backlog #103). On an upstream
  sync, keep Lorica's version and port the new code to its API rather
  than taking upstream's manifest line.
- **`lorica-proxy`, no integration suites (v1.10.2, tests only).** Gone:
  `tests/test_basic.rs`, `tests/test_upstream.rs` and everything under
  `tests/` only they used (the `utils/` harness with its mock origin,
  WebSocket echo servers and certificate loaders, the openresty
  configuration and key material under `utils/conf/`, `tests/keys/`,
  `tests/headers.dict`), the two `[[test]]` targets, the
  `integration-tests` feature and the dev-dependencies nothing else in the
  crate uses (`hyper` 0.14, `hyperlocal` 0.8, `reqwest`, `httparse`,
  `env_logger`, `tokio-tungstenite`, `futures-util`, and the `lorica-lb`,
  `lorica-limits`, `prometheus`, `serde` and `serde_json` entries left
  over from upstream's example binaries). The suites drive the proxy
  against an openresty origin the fork never provisioned, sat behind a
  feature no job enabled, and had stopped compiling (hyper 0.14 types
  against the `http` 1 API, the `tungstenite` `Utf8Bytes` change). The
  crate's unit tests in `src/` are unaffected. Upstream fixes and new
  tests in these files no longer port: a fix whose only test lives there
  is ported with a unit test written against the fork, or recorded as not
  ported in the sync record below.
- **`lorica-core` and `lorica-lb`, the TLS-gated tests run, minus the
  ones that dial the Internet (v1.10.2, tests only).** Upstream gates its
  connector, listener and TLS tests on `any_tls`; the forked-crate test
  job now has a rustls step that compiles and runs them. The ones that
  connect to `1.1.1.1` / `one.one.one.one` carry
  `#[ignore = "needs network access to ..."]` (`cargo test -- --ignored`
  still runs them): sites in `lorica-core/src/connectors/mod.rs`,
  `connectors/http/mod.rs`, `connectors/http/v1.rs`,
  `connectors/http/v2.rs` and `lorica-lb/src/health_check.rs`. Plain-TCP
  tests in the default-feature build that dial the same hosts are left as
  upstream wrote them. On an upstream sync, keep the `ignore` on those
  tests, and give one to any new test of these modules that leaves the
  machine.
- **`lorica-tls` and `lorica-core`, reqwest 0.13 on a preconfigured TLS
  configuration (v1.10.2).** Sites: the reqwest entry of the workspace
  `Cargo.toml`, which the forks' manifests take with `workspace = true`;
  `lorica-tls/src/http_client.rs` (a Lorica module, no upstream
  counterpart) and the `PemObject` re-export in `lorica-tls/src/lib.rs`;
  the reqwest clients of `lorica-core/tests/test_basic.rs` and of
  `lorica-core/src/listeners/mod.rs`'s tests. Upstream's forks use reqwest
  0.12 with `rustls-tls-webpki-roots`, which falls back to the `ring`
  provider and seeds the root store from the webpki bundle. reqwest 0.13
  has no such feature: left to itself it verifies through
  `rustls-platform-verifier` on the process-wide provider and panics in
  `Client::build` when none is installed, and its default provider is
  `aws-lc-rs`. Lorica builds every client, the forks' test clients
  included, on a `ClientConfig` from `lorica_tls::http_client`, handed
  over by `http_client::client_builder`: the workspace's provider
  (`aws-lc-rs` since v1.11.1, the crypto provider entry below), rustls' default protocol
  versions, ALPN `http/1.1`, and the webpki bundle plus the platform store
  (`public()`), or no verification at all where upstream called
  `danger_accept_invalid_certs(true)` (`unverified()`). reqwest leaves the
  ALPN of a preconfigured configuration alone, so a client that must be
  able to negotiate HTTP/2 is built on `offering_http2(..)`, as the h2
  assertions of `test_basic.rs` are; `.http1_only()` clients keep the
  `http/1.1`-only offer. `reqwest::get` there becomes a client built the
  same way. On an upstream sync, a new test client goes through the same
  helpers: the workspace `clippy.toml` refuses `reqwest::Client::builder`
  and its siblings everywhere else, the forks included.
- **`lorica-core`, the client certificate chain in the TLS digest
  (v1.10.3).** Sites: `lorica-core/src/protocols/tls/digest.rs` (the
  `SslDigest::peer_cert_chain` and `peer_chain_verdicts` fields and the
  `PeerCertChain` and `PeerChainVerdicts` types, which upstream does not
  have) and
  `lorica-core/src/protocols/tls/rustls/stream.rs`
  (`SslDigest::from_stream` fills the chain, on an accepted connection
  only). Upstream's digest keeps the organization, serial number and a
  hash of the peer's end-entity certificate and drops the rest, which is
  enough when one listener trusts one set of roots. Lorica installs on its
  HTTPS listener the union of every mTLS route's CA bundle, so a
  certificate the handshake accepted may come from another route's CA:
  the proxy verifies the chain again against the route's own bundle
  (`lorica::mtls::RouteClientVerifier`), and needs the chain to do it.
  `PeerCertChain` bounds the copy, since rustls keeps its own for the
  life of the connection: past its certificate count or byte bound the
  chain is kept truncated, still counts as presented, and is withheld
  from verification, so it is refused rather than judged on a prefix; its
  `Debug` prints the shape, never the certificates.
  `PeerChainVerdicts` keeps those verdicts per connection, so a keep-alive
  or HTTP/2 connection verifies once per route rather than once per
  request. `SslDigest::new` keeps upstream's signature and starts both
  empty. On an upstream sync, keep the two fields and the fill in
  `from_stream`; a new field upstream adds goes beside them.
- **`lorica-core`, each subject organization kept apart (v1.10.3).**
  Sites: `lorica-core/src/utils/tls/rustls.rs`
  (`get_organizations_x509` and `get_organizations_serial_bytes`, which
  upstream does not have), the `SslDigest::peer_organizations` field in
  `digest.rs`, and `SslDigest::from_stream` in
  `protocols/tls/rustls/stream.rs`. Upstream's `organization` joins every
  `O=` value of the peer's subject with no separator, so `O=Ac, O=me`
  reads as `Acme`, which is harmless for display and wrong for an
  allowlist. `from_stream` now parses the end-entity once, through the
  new function, and derives `organization` from the list by the same
  join, so that field is unchanged; Lorica's mTLS allowlist reads the
  list. On an upstream sync, keep `from_stream` on the list function.
- **`lorica-core`, the client's server name in the TLS digest
  (v1.10.3).** Sites: the `SslDigest::server_name` field in
  `lorica-core/src/protocols/tls/digest.rs` and its fill in
  `SslDigest::from_stream` (`protocols/tls/rustls/stream.rs`), on an
  accepted connection only. Upstream keeps no SNI in the digest. A
  client chooses its certificate for the server name of its handshake,
  and a request on the connection may name another host (HTTP/2
  coalescing, a reused connection); Lorica's mTLS check answers 421
  rather than 495 or 496 in that case, so the client retries on a new
  connection for the right host. `SslDigest::new` starts it `None`.
- **`lorica-core`, a certificate for a client that sends no SNI
  (v1.10.5, issue #53).** Site: `lorica-core/src/listeners/tls/rustls/mod.rs`
  (`TlsSettings::with_resolver`, `TlsSettings::build`, the
  `local_ip_configs` field of `Acceptor`, and `Acceptor::tls_handshake`
  with its helper `local_ip_acceptor`). rustls chooses the certificate
  from the ClientHello alone, and a client dialing an IP sends no SNI
  (RFC 6066), so Lorica's resolver cannot answer it. `with_resolver`,
  Lorica's constructor for its hot-swapped resolver, now takes a
  `lorica_tls::cert_resolver::ResolvesServerCertByLocalIp` (a Lorica
  trait, beside `CertResolver` in `lorica-tls`), and `build` hands the
  listener's `ServerConfig` and that resolver to a
  `lorica_tls::cert_resolver::LocalIpConfigs`. Before the handshake,
  `tls_handshake` asks it for a config, giving it a closure that reads
  the local address from the stream's socket digest; when it answers,
  the handshake runs on that config, otherwise on the listener's own,
  as upstream. Which config, when the local address is read (the
  digest's `local_addr` is a lazy `getsockname`, read only while some
  loaded certificate carries an address), the caching and what the
  copy keeps all live in `lorica-tls`, so a stream TLS terminator
  outside Pingora's listeners can use the same type. No
  `LazyConfigAcceptor`. On an upstream sync, keep the extra `Acceptor`
  field and its fill in `build`, and keep `tls_handshake` choosing the
  acceptor before it calls `handshake` or `handshake_with_callback`.
- **`lorica-core`, a certificate x509-parser refuses is an error
  (v1.10.3).** Site: `parse_der_reporting_errors` in
  `lorica-core/src/utils/tls/rustls.rs`, behind
  `get_organization_serial_bytes` and `get_organizations_serial_bytes`.
  Upstream's `get_organization_serial_bytes` returns a `Result` and
  still `expect`s the parse, so a peer certificate the handshake
  accepted and x509-parser refused would panic the connection task; its
  caller in `from_stream` already treats an error as "no organization".
- **`lorica-core`, `HttpPeer::new` refuses an address that yields no
  socket address (v1.4.0, folded into `new` in v1.10.5).** Site:
  `HttpPeer::new` in `lorica-core/src/upstreams/peer.rs`. Upstream made
  `new` return a `Result` in `b44baef4` but still panics when the address
  converts and yields no socket address; Lorica returns a `SocketError`
  there too, because the address comes from an operator's backend
  configuration and a panic would take down the proxy task serving it.
  Until 1.10.5 this lived in a Lorica-only `HttpPeer::try_new` beside a
  panicking `new`. On an upstream sync, keep the second `or_err` in `new`
  and leave out upstream's `# Panics` section.
- **`lorica-core`, the HTTP/1 body reader carries half of `bd054bad`
  (v1.10.5).** Sites: `lorica-core/src/protocols/http/v1/body.rs`
  (`BodyReader::prepare_buf` through `release_completed_buf`,
  `convert_to_close_delimited`, the excess warning in `do_read_body`,
  the partial chunk head and last-chunk split in `do_read_chunked_body`,
  the split-tail parse in `do_read_chunked_body_final`),
  `lorica-core/src/protocols/l4/stream.rs` (`BUF_READ_SIZE` and
  `Stream::set_buffer_capacity`) and the tests built on them
  (`http/v1/body_fuzz.rs`, which reads through `set_buffer_capacity`).
  Upstream's `f8ecae90` (release empty read buffers, 1.10.5 row below)
  is written on the buffer handling of `bd054bad`, which belongs to
  HTTP/1 request pipelining, a feature the fork does not take (`4a9a34c5`,
  1.7.0 row). The port brings the half `f8ecae90` needs, as upstream
  wrote it: the body buffer holds only the bytes read and is filled by
  `read_buf`, the partial chunk head is compacted in place with its
  offsets committed before the await so a cancelled read resumes, and
  the bytes after the last chunk are split off rather than copied and
  parsed in place for the trailers. The other half is absent:
  `prepare_owned_buf` and `init_chunked_owned`,
  `init_content_length_owned`, `init_close_delimited_owned` (adopting
  the header parser's allocation instead of copying the preread),
  `take_body_overread` and `push_body_overread` (handing the excess to
  the next pipelined session), and the downgrade of downstream excess
  from a warning to debug. So every init copies its preread,
  `convert_to_close_delimited` copies the overread, and downstream excess
  still warns. On the transport side the fork has no `L4BufferSettings`
  (`c0845a86`, per-listener buffer sizes, never taken): `set_buffer`
  keeps fixed sizes and `set_buffer_capacity` stands in for upstream's
  `set_buffer(L4BufferSettings)` for the tests that vary the read-ahead
  capacity. Each site carries a `Lorica:` comment. On an upstream sync,
  a change to these functions is ported onto this shape, checked by
  `body_reader_fuzz_fixed_seeds` (and the ignored soak for a longer run).
  A port of `bd054bad` proper, with pipelining, replaces the copies by
  the owned variants and the overread hand-off, restores upstream's
  debug log, and drops this entry; taking `L4BufferSettings` replaces
  `set_buffer_capacity` and `BUF_READ_SIZE` with upstream's settings and
  `DEFAULT_L4_READ_BUFFER_SIZE`.
- **`lorica-core`, 64 KiB read buffers where upstream uses 32 KiB
  (v1.10.5).** Sites: `BODY_BUFFER_SIZE` in
  `lorica-core/src/protocols/http/v1/body.rs` and `BUF_READ_SIZE` in
  `lorica-core/src/protocols/l4/stream.rs`. Upstream's `f8ecae90` halves
  both to fit jemalloc's default tcache; no Lorica binary sets a global
  allocator, so production runs on glibc malloc, where that reason does
  not hold. Measured on the 1.10.5 branch (one host, WSL2, a worker on
  two pinned vCPUs, 100 MiB transfers through the proxy to nginx, nine
  runs per cell, 2,000 idle connections for memory): at 64 KiB,
  chunked uploads ran 65 to 113 % faster, plaintext downloads 10 to
  16 % faster and the other transfers up to 11 % faster or within
  noise, for idle memory within 0.6 KiB per connection of 32 KiB.
  Upstream's release of empty read storage while a connection waits is
  kept: against 1.10.4 it saves 24 and 22 KiB per idle plaintext
  connection (keep-alive, stalled upload) and 10 and 17 KiB over TLS,
  with worker CPU per GiB never more than 4.7 % worse. On an upstream
  sync, keep both constants at 64 KiB; taking `L4BufferSettings` makes
  the read-ahead a setting whose Lorica default is 64 KiB.
- **`lorica-cache` and `lorica-proxy`, a response of undeclared length is
  not read while it is written (v1.12.1).** Sites: `MemCache` and
  `MemMissHandler` in `lorica-cache/src/memory.rs`,
  `HttpCache::set_miss_handler` in `lorica-cache/src/lib.rs`, the body
  branch of `cache_http_task` in `lorica-proxy/src/proxy_cache.rs`.
  Upstream serves a miss from the object being written whenever the
  storage streams partial writes, and fails the request when a body of
  undeclared length passes `max_file_size_bytes`, cutting off every
  reader. Here `MemCache` lets readers follow a write only if the
  response declares its length; `lookup_streaming_write` answers `None`
  otherwise, which `set_miss_handler` takes as a storage that does not
  stream (upstream panics): it keeps the cache lock and the client gets
  the upstream response itself, so passing the cap disables the cache
  instead of failing. `MemMissHandler::finish` also stores nothing when a
  purge or an eviction took its object away, where upstream unwraps, and
  a key goes with its last write. Upstream labels `MemCache` as for tests
  only; Lorica ships it. On an upstream sync, keep the three sites
  together. Held by the `Lorica:` tests of `memory.rs` and the
  `undeclared_length` tests of `lorica/tests/response_rewrite_e2e_test.rs`.
- **`lorica-cache`, `lorica-proxy` and `lorica-core`, what the audit of the
  cache changed (v1.12.1).** Each keeps its test next to it, marked
  `Lorica:`, or in `response_rewrite_e2e_test.rs`:
  - `ServeFromCache::HeaderOnlyMiss` (`proxy_cache.rs`): a client that
    takes the header alone (HEAD, 304) while the cache fills gets it at
    once and nothing after; upstream sends it the body asked for the cache.
    `SessionV2::write_response_header` ends HEAD, 204 and 304 with the
    header, as HTTP/1 does.
  - `MemCache::with_body_budget` bounds the bodies in memory, from the
    first byte written to the last reader, by what is allocated for them;
    a declared length is allocated once, and only one that parses counts as
    declared. An entry weighs its header, key and overhead beside its body;
    a hit serves slices of the stored body, never a copy, and decodes the
    header outside the lock of the cache. A refusal by the budget is
    `ERR_STORAGE_FULL`, which `NoCacheReason::for_write_error` tells from
    the other storage errors: `NoCacheReason::StorageFull` releases the
    cache lock as `GiveUp`, where upstream has every waiter try in turn.
    `MemCache::body_bytes_held` and `MemCache::body_refusals` are for the
    metrics.
  - `read_ahead.rs`: while a write to the client is pending and the
    response is being cached, the HTTP/1 and HTTP/2 upstream loops read on
    and cache it, up to `READ_AHEAD_MAX` ahead of a client that is not
    itself served from the copy. The upstream body and trailer filters of
    `ProxyHttp` do not see what is read ahead; Lorica implements neither.
    `proxy_custom.rs`, which Lorica does not use, does not read ahead. A
    client that takes nothing for `STALLED_CLIENT_TIMEOUT` once
    `READ_AHEAD_MAX` waits for it costs the copy
    (`NoCacheReason::ClientTooSlow`), not its own response. The
    body branch of `cache_http_task` is `cache_body_task`, and
    `Session::write_response_tasks` is `write_tasks`, so that both can run
    at once.
  - `PartialHit` fails when the write it follows is abandoned (open
    upstream PR #932), and `update_meta` answers `false` for an object
    that is gone, where upstream panics.
  - `no-cache` forbids serving stale (open upstream PR #1159).
  - `CacheLock::release` removes its own entry whatever its status, and
    only its own.
  - `ProxyHttp::also_purged`: the other keys a `PURGE` removes.
- **`lorica-proxy`, a client that has its whole answer is no upstream
  failure (v1.12.1).** Sites: `proxy_handle_upstream` in `proxy_h1.rs`,
  `pipe_up_to_down_response` in `proxy_h2.rs` and
  `custom_pipe_up_to_down_response` in `proxy_custom.rs`. The downstream
  half of a request may end before the backend's body does: a HEAD, a 304
  or a short range answered from a response the backend was asked for
  whole. Upstream then fails the request with an `InternalError` when the
  other half sends the next piece, and Lorica's circuit breaker counted it
  against the backend. Here a failed send ends that half with `Ok`, the
  HTTP/1 connection not reusable; a downstream half that fails still
  surfaces its own error, since it ends `try_join!` first. The HTTP/1 half
  also watches for the end of the other one while it reads, as the HTTP/2
  half does upstream. An upgraded connection is handled as before. Tests:
  the two `a_client_that_has_its_whole_answer` tests, and
  `a_client_served_before_the_backend_is_done_does_not_count_as_a_failure`
  in `lorica/tests/swr_e2e_test.rs`; the custom path, which Lorica does not
  use, has none.
- **`lorica-core`, writes to a client are bounded on progress (v1.12.1).**
  Sites: `lorica-core/src/protocols/http/write_progress.rs` (new,
  additive), the writes of `protocols/http/v1/server.rs`
  (`write_response_header`, `write_body`, `finish_body`, `flush_response`,
  `shutdown`), `write_body` in `protocols/http/v2/server.rs` and
  `v2/mod.rs`, `write_progress` on the server `Session`, and the default
  `fail_to_proxy` in `lorica-proxy/src/proxy_trait.rs`, which sends no
  error page to a client whose write timed out. Upstream has no write
  timeout unless one is set, applies it to a whole body write, so that a
  slow client is cut the sooner the larger the write, and never bounds the
  header, the flushes or the shutdown. Here a server session starts with
  `DEFAULT_DOWNSTREAM_WRITE_TIMEOUT` and the timeout is on the time
  without progress. HTTP/1 progress is what the stream takes or, when that
  is nothing, what the client acknowledges (`TCP_INFO`), since a full send
  buffer takes nothing for a while from a slow client; HTTP/2 progress is
  the capacity the client gives the stream. The error is `WriteTimedout`
  from `ErrorSource::Downstream`, and an HTTP/1 session writes nothing
  after it. `min_send_rate` still bounds a whole body write when set, and
  subrequest and custom sessions are as upstream has them. On an upstream
  sync, a new write to `underlying_stream` goes through `BoundedWrite`.
  Tests: the `Lorica:` ones beside `test_get_write_timeout_default` in
  `v1/server.rs`, and `the_write_timeout_is_on_the_wait_for_the_window` in
  `v2/mod.rs`.
- **`lorica-core`, the PROXY protocol parser and encoder (v1.11.0,
  Stories 12.8 and 12.3).**
  Site: `lorica-core/src/protocols/proxy_protocol.rs`, an additive
  Lorica-only file declared by one `pub mod` line in
  `protocols/mod.rs`. Upstream has no PROXY protocol parser at the fork's
  last sync point (`4aa2e5ab`). The module is a sans-IO parser for v1 and
  v2 (`parse`, `classify_prefix`) with the bounds both of Lorica's planes
  apply (`MAX_HEADER_LEN`, `HEADER_READ_TIMEOUT`), and, since Story
  12.3, the encoder the stream engine sends to backends with
  (`encode_v1`, `encode_v2`, `encode_v2_dgram`, `encode_v1_unknown`,
  `encode_v2_unspec`; no TLV), and, since the v1.11.0 audit (finding
  C22), `accept_vectors`: the connections and outcomes both accept
  paths are held to, replayed by the unit tests of this crate's
  `listeners/proxy_protocol.rs` and by
  `lorica-stream/tests/proxy_vectors.rs`. It does no I/O, is std only
  and sits behind no feature, so `lorica-stream` reaches it without
  `connection_filter`. An upstream sync leaves the file alone and keeps
  the `pub mod` line. Its fuzz target is
  `fuzz/fuzz_targets/fuzz_proxy_protocol.rs`, which also round-trips
  every encoder through the parser.
- **`lorica-core`, PROXY protocol accept and the reordered connection
  filter (v1.11.0, Story 12.8).** Upstream runs the connection filter on
  the socket peer in the accept loop and has no PROXY protocol accept
  (checked at `4aa2e5ab`): its only PROXY surface is `PreTlsProcess`, a
  hook through which the application reads the header itself
  (`600c5c0d`, ruled out in the 1.7.0 row below).
  An endpoint registered with
  `Listeners::add_endpoint_with_proxy_protocol` holds a
  `ProxyProtocolPolicy` whose mode it reads on every accept. With the
  mode off, or on any endpoint registered the upstream way, the path is
  upstream's. Otherwise a peer the policy trusts skips the filter at
  accept; its connection task reads the header before `set_buffer`
  (bounded by the parser's `MAX_HEADER_LEN` and `HEADER_READ_TIMEOUT`),
  rewinds the bytes read past it, installs the carried addresses in a
  new socket digest, and only then runs the filter, with its per-IP
  permit, on the carried client address. Any other peer is filtered at
  accept as upstream does, and its first bytes are sniffed: a PROXY
  signature closes the connection. The sniff is bounded by
  `HEADER_READ_TIMEOUT` from accept too (audit finding C19): a peer
  whose first bytes have not told it apart by then goes on to the
  handshake as a direct client, its bytes rewound, so a silent plaintext
  client is handed to the HTTP read as upstream hands it, instead of
  waiting out the 60 s handshake timeout. Sites, each marked `Lorica:`:
  `listeners/proxy_protocol.rs` (new, additive: the policy trait, the
  mode, the outcome enum, the header read and the sniff),
  `listeners/l4.rs` (`ListenerEndpoint::accept_staged` beside an
  unchanged-signature `accept`, the filter verdict moved into
  `filter_on_socket_peer` and `proxy_protocol::apply_verdict`, the
  builder's `proxy_protocol`), `listeners/mod.rs` (the policy on
  `TransportStackBuilder`, `TransportStack::accept` through the staged
  accept, the pending read on `UninitializedStream`, run first in
  `handshake`, and `add_endpoint_with_proxy_protocol`),
  `protocols/digest.rs` (`SocketDigest::proxied`, `proxied_from` and
  `ProxiedFrom`, re-exported from `protocols/mod.rs`) and
  `services/listening.rs` (`run_endpoint` logs a refusal the policy or
  the filter already reported at debug level, not as a handshake
  error). Everything but the digest field sits behind the existing
  `connection_filter` feature. On an upstream sync, keep the staged
  accept in `ListenerEndpoint`, the header read before `set_buffer` in
  `UninitializedStream::handshake`, and the extra `SocketDigest` field.
  Upstream `5104a3e0` (accept limits per endpoint, deferred in the
  1.10.5 row and ruled out for these listeners by Story 12.2) lands on
  this same accept path, so any later upstream commit building on it
  conflicts here first. Tests: `lorica-core/tests/proxy_protocol.rs` and
  the unit tests of `listeners/proxy_protocol.rs`, which replay
  `accept_vectors`, both run by the rustls line of CI.
- **`lorica-timeout`, the timer manager tests assert no wall-clock
  ceiling (v1.11.0, tests only).** Sites: `test_timer_manager` and
  `test_timer_manager_pause` in `lorica-timeout/src/timer.rs`, with
  `TRUNCATION_ALLOWANCE` beside them. Upstream asserts elapsed whole
  seconds on both sides (`as_secs() == 1`, `== 0`, `== 2`), so a stall
  of a second in the test or its clock thread fails them: injected
  1.2 s stalls failed 23 of 120 runs (`left: 2, right: 1` and
  `left: 3, right: 2`), and both failed this way under load in full gate
  runs. The fork asserts the timers instead: the two shared registrations
  are one timer (retried until both provably fall in one 10 ms slot) and
  the second is fired once the first returns; the pause test starts its
  clock already paused, checks that a timer past its deadline does not
  fire before the unpause, and that a later one still waits for its own
  deadline. Elapsed time is bounded from below only, less 1 ms, because
  a deadline is truncated to whole milliseconds before it is rounded up
  to a slot (a probe of 7,200 timers saw 36 fire early, by up to
  0.9 ms). With the same stalls on four contended cores: 0 failures in
  480 runs of the two tests and in 720 runs of the whole crate. Upstream `main` still has the old tests (checked at
  `4aa2e5ab`). On an upstream sync, keep these two tests.
- **`lorica-proxy` and `lorica-core`, the compression of a response
  chosen per response (v0.1.2, repaired in v1.10.8, negotiated in
  v1.11.0).** Sites: `lorica-proxy/src/proxy_trait.rs`
  (`ProxyHttp::response_compression`, defaulted to `None`, and the
  `ResponseCompression` it answers, re-exported from the crate root,
  whose `configure` sets a context up, the session's or one Lorica runs
  itself after a body rewrite), `lorica-proxy/src/lib.rs`
  (`apply_response_compression`, called before
  `upstream_compression.response_filter` in `proxy_h1.rs`, `proxy_h2.rs`
  and `proxy_custom.rs`) and `lorica-core/src/protocols/http/compression/mod.rs`
  (`ResponseCompressionCtx::negotiated_encoding`). Upstream's own
  response-time hook, `adjust_upstream_modules` (feature
  `upstream_modules`, `21fa5929` and `6ac51b38`), is not ported, so this
  is the only place compression is set. Lorica asks for it on the final
  response header, so the route's settings decide. Upstream's context
  compresses with the first coding the client lists and ignores quality
  values, so `gzip;q=0` gets gzip; Lorica negotiates the coding itself,
  by the route's order among the codings the client accepts with a
  quality above zero, and `negotiated_encoding` replaces the context's
  list with that one coding, or with none, which leaves the body as it
  is and still marks `Vary: Accept-Encoding`. The context is created
  disabled and a disabled context does not record the request's
  `Accept-Encoding`; until 1.10.8 nothing compensated and no response
  was ever compressed (#59), from 1.10.8 to 1.11.0 a second
  `request_filter` call did. On an upstream sync, keep
  `negotiated_encoding` and the hook; a sync that teaches the context
  quality values and a server preference could replace both.
- **`lorica-core`, compressors that flush after every chunk (v1.11.0).**
  Sites: `lorica-core/src/protocols/http/compression/gzip.rs`,
  `brotli.rs` and `zstd.rs` (`Compressor::flushing` and the
  `flush_each_write` flag `encode` reads), and `mod.rs`
  (`Algorithm::flushing_compressor`,
  `ResponseCompressionCtx::adjust_flush_each_chunk` and the
  `flush_each_chunk` field of the header phase, which
  `response_header_filter` reads to pick the compressor). Upstream's
  compressors return nothing until the encoder has filled a block or the
  body ends, which `compress_zstd_data` pins, so a compressed long poll
  or log tail stalls; Lorica compressed no body without
  `Content-Length` for that reason until 1.11.0. A flushing compressor
  sync-flushes (gzip), flushes (Brotli) or ends the block (zstd) after
  every non-empty input that is not the last, so each chunk reaches the
  client decodable; the stream stays one valid gzip, Brotli or zstd
  stream. Off by default, so every upstream path compresses as upstream
  does; Lorica turns it on for a body of undeclared length
  (`ResponseCompression::flush_each_chunk`). Tests: the
  `tests_flushing` module of each encoder and `tests_flush_each_chunk`
  in `mod.rs`. On an upstream sync, keep the flag and the flush in each
  `encode`, and keep `response_header_filter` choosing the compressor by
  it.
- **`lorica-tls`, `lorica-core` and `lorica-lb`, the `aws-lc-rs` crypto
  provider, switched by Lorica beside upstream's own switch (v1.11.1).**
  Upstream moved `pingora-rustls` from `ring` to `aws-lc-rs` in
  `34bda86c`, the end of the 1.11.1 sync range; Lorica made its own
  switch in the same release and did not take that commit (sync record
  below). The two agree on the provider, on the `aws_lc_rs` feature of
  `rustls` and `tokio-rustls`, and on the `aws-lc-rs` SHA-256 in
  `hash_certificate` (`lorica-tls/src/lib.rs`). What stays Lorica's
  own: rustls' `prefer-post-quantum` on the `lorica-tls` entry, which
  upstream's `default-features = false` leaves out, so the hybrid
  X25519MLKEM768 is offered first rather than only supported; the
  `aws-lc-rs` dependency taken from the workspace entry rather than
  upstream's own version and feature pin; and the sites upstream's diff
  does not cover because upstream does not carry them or names no
  provider there: the OCSP request's digests in `lorica-tls/src/ocsp.rs`
  (fork-only), the `rustls` dev-dependency of `lorica-lb/Cargo.toml`,
  and every test that installs or names the provider, in
  `lorica-tls/src/lib.rs`, `lorica-core/src/connectors/`,
  `lorica-core/src/listeners/mod.rs`, `lorica-core/tests/` and
  `lorica-lb/src/` (upstream's diff changes one test, in the test module
  of its `protocols/tls/rustls/server.rs`, which the fork's copy does
  not carry). The backend connector
  (`lorica-core/src/connectors/tls/rustls/mod.rs`) and the TLS listener
  (`lorica-core/src/listeners/tls/rustls/mod.rs`) also name the provider
  of every configuration and verifier they build, through
  `lorica_tls::http_client::config_builder` and `crypto_provider`, where
  upstream's `builder_with_protocol_versions` and
  `WebPkiServerVerifier::builder` take the process-wide default. The
  workspace `clippy.toml` refuses those constructors, so an incoming hunk
  that uses one fails the lint until it names the provider. The manifest
  entries carry a `Lorica:` comment; in the code the provider path is the
  marker, and `grep -rnE 'aws_lc_rs|crypto_provider|config_builder'
  lorica-core lorica-lb lorica-tls` lists the sites. Upstream's `ring` provider is
  deprecated from rustls 0.23.48 for lacking post-quantum key exchange,
  and `aws-lc-rs` was already in the binary through `jsonwebtoken` and
  `rcgen`, so the fork runs on the one stack the rest of the workspace
  uses (audit M-6) and its listeners negotiate the hybrid X25519MLKEM768
  with a client that offers it (`lorica/tests/tls_key_exchange_test.rs`).
  On an upstream sync, a hunk from `34bda86c` on is already on
  `aws-lc-rs`; a `ring` provider or digest in an older hunk becomes its
  `aws_lc_rs` counterpart, and a new `ring` dependency is not taken.
- **`lorica-core`, the backend connector's CRL on every verifier
  (v1.11.1).** Sites: `lorica-core/src/connectors/tls/rustls/mod.rs`
  (`Verification`, `verifying_config`, `server_verifier`,
  `DerivedConfigKey`, `TlsConnector::reload_crl`, `derive_config`, and
  the body of `connect`), the `crl_file` of `ConnectorOptions` and the
  `upstream_crl_file` of `ServerConf` it is read from. Upstream's
  connector has no CRL. Lorica's reads `--upstream-crl-file`, reloads it
  when its mtime changes (checked at most every 60 s, from `connect`),
  and every verifier the connector builds carries it: its own
  configuration, the one derived for a peer's own CA list or client
  certificate, and the delegate of the custom verifier a peer gets with
  the hostname check off or no SNI, where upstream builds each from the
  roots alone. Until 1.11.1 only the connector's own configuration had
  it, and a reload rebuilt that one without the connector's client
  certificate. rustls refuses a certificate whose issuer no CRL in the
  file covers (`UnknownStatusPolicy::Deny`), on every path alike. Tests:
  `lorica-core/tests/tls_connector_verification.rs`, and the per-peer
  CA cases in the connector's unit tests, since only the crate can build
  a per-peer CA list (`WrappedX509::parsed`, test-only, in
  `lorica-core/src/utils/tls/rustls.rs`); both drive the TLS backend of
  `lorica-core/tests/utils/tls_backend.rs`. On an upstream sync, a
  verifier or configuration an incoming hunk builds in `connect` goes
  through `verifying_config` or `server_verifier`.
- **`lorica-core`, the backend connector derives a peer's configuration
  once per distinct settings (v1.11.1).** Sites:
  `lorica-core/src/connectors/tls/rustls/mod.rs`
  (`TlsConnector::client_config`, the `derived` map of `Verification`,
  `MAX_DERIVED_CONFIGS`, and the session store `derive_config` shares).
  Upstream derives the configuration on every connection, and rustls
  resumes a session only under the verifier and client certificate that
  stored it, so a peer whose settings get a verifier of their own never
  resumed: in Lorica, a backend with `tls_skip_verify` and the HTTP
  health check of a TLS backend. The connector keeps each derived
  configuration under its `DerivedConfigKey` (the peer's CA list, client
  certificate and key, ALPN, whether it sends SNI, and the two checks),
  at most `MAX_DERIVED_CONFIGS` of them, and starts over when that is
  reached; they share the session store of the connector's own
  configuration, which rustls bounds. The map belongs to the CRL
  generation, so a reload starts over with new configurations and an
  empty session store: rustls does not check a certificate again on
  resumption, and a session from before the reload would outlive the
  revocation. Tests: `an_unverified_backend_resumes` and the resumption
  step of `a_crl_reload_reaches_derived_configurations` in
  `lorica-core/tests/tls_connector_verification.rs`, and in the
  connector's unit tests `a_per_peer_ca_list_resumes_only_under_itself`,
  `derived_configurations_are_shared_per_settings_and_crl_generation` and
  `the_derived_configurations_stay_bounded`.

## Upstream sync record

Each release cycle that pulls upstream commits into the forked crates is
recorded here, most recent first. Commit ids are upstream `main` ids
(`git fetch upstream`). `docs/backlog.md` #81 carries the reasoning per
commit; the `[1.7.0]` CHANGELOG entries describe the user-visible effect.

| Cycle | Upstream range | Ported | Not ported (deliberate) |
|-------|----------------|--------|-------------------------|
| 1.12.4 (2026-12-31) | `34bda86c`..`cdf55a0f` | `496e1cee` (as written; `lorica-core` no longer depends on `chrono`), `b0578fae` (as written), `88808982` (as written; its test on the fork's `NoopProxy` and pending socket), `fc9b10e8` (the hunk of the default `fail_to_proxy`, without its tests, on a harness the fork does not carry; Lorica overrides that hook, so the same mapping goes into its own, `failure_status` in `lorica/src/proxy_wiring/error_pages.rs`, tested there), `80dbd419` (only its `pingora-timeout` hunk, which stops a zero-millisecond timer from underflowing) | Deferred: the rest of `80dbd419` (an HTTP/1 checkout no longer waits for the connection's idle watcher): a rewrite of the idle pool on the path of every reused backend connection, written over the connection admission the fork defers (`9cc79fde`), so a hand port onto the fork's pool, due its own cycle with the performance phase before and after. `0241c2fa` (`h2_stream_id()`) and `f5a53de4` (`negotiated_key_exchange_group()`): additive accessors nothing in Lorica reads. Ruled out: `168a3947` (a race in a test of the selector generations, which the fork's `lorica-lb` predates), `2f0c499b` (the BoringSSL and OpenSSL write coalescer; rustls only), `cdf55a0f` (docs and integration suites the fork does not carry) |
| 1.11.1 (2026-12-09) | `4aa2e5ab`..`34bda86c` (`1f0925b2` and `bc4bdf87` weighed first, with the `http` 1.6 bump) | `1889a636` (a zero suffix-length `bytes=-0` is unsatisfiable, and a suffix range on an empty representation serves all of it instead of a 206 whose `Content-Range` end is `0 - 1`; with the multipart framing validation that rides along. Three hunks by hand: the `MultiRangeInfo` doc hunk, on the fork's private `content_type`, the length hunk, next to the fork's rand 0.10 boundary, and the test hunk, whose anchor test the fork does not carry; the `test_upstream.rs` and nginx origin hunks land in suites the fork removed in 1.10.2), `8f6abe2f` + `69b58ed4` (the fix as written on the fork's pre-task-API `proxy_handle_upstream`; the tests drop the `PipeState` argument and use the fork's `NoopProxy` in place of `ResponseFilter101` and `AbandonmentSignalProxy`, plus a case for a body a request filter held, which the fork queues before the duplex loop like the end of a bodyless request), `ef23407c` + `98651233` (as written; latent in Lorica, which calls `Rate` only from the request path of its one proxy service, run by a single runtime thread, while the race needs two threads in `maybe_reset` at once), `59f0c429` (by hand: the fork's `Lru` predates upstream's per-shard counters, and the same three methods, `evict_shard`, `remove` and `insert_tail`, moved the global counters after the guard dropped; the tests compare `len()` and `weight()` only, since the fork's `shard_len` takes the shard lock the observer holds, and use `remove` in place of `remove_if`. Lorica's HTTP cache evicts through `simple_lru`, not this `Lru`, so no running node was exposed), `ac63f3df` (by hand: the fork's `LinkedListIter` is not generic, same two-line fix, upstream's tests as written), `fb3c639f` (the rustls hunk only; the s2n hunks touch code the fork does not carry, and the admission test, on admission the fork defers, is replaced by a handshake against a server whose self-signed certificate the client does not trust, with a closed-connection control that stays `TLSHandshakeFailure`), `e55d680e` (test only; the `health_check.rs` test by hand at the end of its module, and the cache eviction test rewritten, since the fork's `Manager` has no `peek_lru` or `CacheEntryKey` and its `CacheKey::new` takes a namespace, so the order after a peek shows in what the next admission past the limit evicts), `1f0925b2` (`test_non_ascii` in `lorica-cache/src/cache_control.rs` builds its `Cache-Control` value with `HeaderValue::from_bytes`, since `http` 1.6 refuses non-ASCII text in the string conversions; taken with the `http` 1.6 bump, backlog #100) | Deferred: connection admission `9cc79fde` and `f993e8ab` (an opt-in connect queue, backoff and breaker for HTTP/1 dials, about 4,800 lines with 11 of 13 `connectors/mod.rs` hunks rejected on the fork's `RwLock` pool, and the proxy-side race that drops an admission wait for a client that left; the second builds on `adf99468`'s `downstream_gone`, deferred in 1.11.0, adding `wait_downstream_gone()` to every session type and a provided `GetTransportState::wait_transport_state()`; revisit both with `adf99468` and `5825456f` when Lorica wants backend connect-storm protection). `34bda86c` (aws-lc-rs as the rustls crypto provider of `pingora-rustls`): Lorica makes its own provider switch in this release, across `lorica-tls`, `lorica-core`, `lorica-lb` and the product crates, including the fork-only `lorica-tls` sites upstream's diff does not cover, so upstream's commit is not taken as such. Ruled out: `298e06a4` + `17f5ac9a` (reuse hash per ALPN class, and h2 downgrade retries over HTTP/1.1): both need a peer whose ALPN allows h2 and h1 together, and Lorica builds only `H1` or h2-only peers, so neither defect is reachable; revisit the day a backend can offer h2 with an h1 fallback, then port both (`17f5ac9a` also needs `DS` dropped and its `mark_shutdown` on the fork's `H2` session). `79b44fa1` (custom clients driving transport on the request task): the custom-protocol path Lorica does not wire, as `7de472d2` (1.10.0) and `33a9e210` (1.10.5). `2642b033` (`Lru::unload`): additive, for owners that persist the index, which Lorica's cache does not. `4fa603e0`, `df2257c0`, `aa0719ed`: BoringSSL only; `4fa603e0` also removes `upstream_tls_verify_callback`, which the fork never had (`cb16c871`, 1.10.2). `c0521b39`: a 32-bit Windows build fix; Linux only. `037d47e6`: points the crate docs at Pingora's user guide, which a Lorica crate should not. `bc4bdf87` (`#[allow(clippy::large_enum_variant)]` on the server `Session` enum, because `http` 1.6 shrinks `HeaderMap` and upstream's variants then differ in size past the lint's threshold): the workspace clippy gate (`--all-targets`, `-D warnings`) runs clean on `http` 1.6 without it, so on the fork's `Session` (`lorica-core/src/protocols/http/server.rs`, whose variants differ from upstream's) the `allow` would silence nothing. Take it if a later bump makes the lint fire. Docs only: `16b6b195`, `ffeda870`, on guides the fork does not carry |
| 1.11.0 (2026-11-30) | `3f87e92c`..`4aa2e5ab` | `394ae317` + `0720194b` (by hand: upstream writes the fix on code the fork does not carry, the terminal `Errored` of the proxy task API family (`8683056e`, backlog #83) and the `H2BodySendError` that the cache-fill abandonment opt-in `989ed973` introduced (ruled out in the 1.10.0 row), all generic over `ProxyHttp<DS>` (`6dad9c44`, not taken); the port brings `ReadingStopped` onto the fork's state machine, where `maybe_finished` and `reset` leave it alone and `Errored` keeps the fork's semantics, an `H2BodySendError` carrying `upstream_write_failed` only, and the same handling in the transport loop and in the send before it, which in the fork also carries a body a request filter held (the initial body send divergence above); the `proxy_h1.rs` hunk keeps the upload error and adds the response read error as context, its test on a no-op test proxy in place of `AbandonmentSignalProxy`; the unit tests are upstream's on the fork's `bidirection_down_to_up` signature, with a `MemCache` in place of `WRITER_DEMAND_CACHE`, a caching test proxy in place of `AbandonmentSignalProxy`, a held-body case beside each retry-buffer case, and none for `early_body_buffer`, a feature the fork lacks (`da2af11e`, 1.10.2 row); the `test_upstream.rs` and `server_utils.rs` hunks land in suites the fork removed in 1.10.2), `66c1364c`, `18cf8ddb` (upstream PR #983, carried from its head `12fc297b` earlier in this cycle: the code and test were already identical, so only the `Lorica:` markers and the divergence entry go), `40e1d170` (the `lorica-core` and `lorica-pool` hunks; `pingora-foundations` is not in the fork, `lorica-cache/src/trace.rs` no longer names the `cf_rustracing` items it linked, and the `subrequest/pipe.rs` doc sits on `snapshot_for_error`, from the subrequest outcome API `c4beff8f`, one of the April commits under #83) | Deferred: `adf99468` (`ServerSession::downstream_gone`, a one-time check that the client has left): a new API with a public trait break, since every `IO` type must implement the new `GetTransportState`; its HTTP/1 close rule rests on `abort_on_close`, one of the April commits under #83, and its change to the idle read of `read_body_or_idle` (keep the early byte as overread, refuse reuse) sits on the pipelining overread the fork does not take (`4a9a34c5`, 1.7.0 row). The fork's idle read still returns `ConnectError` on early data, and the proxy then fails the downstream, so the byte it drops never reaches a reused connection. `5825456f` (the failover guide pattern that calls it from `upstream_peer` to stop retries, its test proxy, and a subrequest pipe disconnect test on a test module the fork does not carry) goes with it. Revisit both when Lorica wants its retries to stop for a client that already left. CI only: `4aa2e5ab` (upstream's stable job to Rust 1.99.1, which `rust-toolchain.toml` already pins). No commit in the range touches the response compression modules, so none is held for the compression rework (backlog #98) |
| 1.10.5 (2026-11-12) | `1adcb381`..`3f87e92c` | `0358ae7f` (rand 0.10 calls; its test keeps a file of its own, as upstream's), `790916e1` (moves `thread_local` from a dependency of `lorica-runtime` to a dev-dependency, as upstream does), `47613cc8`, `b44baef4` + `c261234c` (by hand: the fork already had the fallible constructor as the Lorica-only `HttpPeer::try_new`, with `new` panicking on it; `try_new` is folded into `new`, which keeps its stricter refusal of an address that yields no socket address, where upstream still panics, so the `# Panics` section of `c261234c` is not carried; the docs/ and example hunks touch files the fork does not carry), `f8ecae90` (by hand: its `body.rs` hunks sit on the buffer handling of `bd054bad`, HTTP/1 pipelining without copies, which no pass took since it serves the pipelining feature `4a9a34c5` ruled out in the 1.7.0 row; the port brings the part of `bd054bad` the commit needs, a `BytesMut` holding only the bytes read and filled by `read_buf`, the partial chunk head compacted with its offsets committed before the await, the tail after the last chunk split off rather than copied, and leaves out its owned-preread init variants and overread hand-off, so upstream's tests run their borrowed-preread half; `stream.rs` has no `L4BufferSettings`, so `set_buffer` keeps its fixed sizes through a new `set_buffer_capacity`; recorded as a divergence above), `f2fca311` (by hand: borrowed prereads only, the L4 transport through `set_buffer_capacity`, rand 0.10, so its seeds do not replay upstream's cases), `8b91e00c` (it rewrites `FixedBuffer` whole and so also brings `b1572eee`, the release of a truncated retry buffer, an earlier upstream commit no pass recorded) | Deferred to Epic 12 by this pass, then ruled out in 1.11.0 (Story 12.2 D-l): `5104a3e0` (opt-in accept limits per listening endpoint: handshake timeout, open-connection and pending-handshake caps, closing peers that already left), because the HTTP listeners already bound what it bounds, with the fork's per-IP accept permit (Story 8.9) charged at accept and held through the handshake, and a second cap per endpoint and per process would refuse apart from the one operators configure; the HTTP fd reserve of Story 12.2 is subtracted from what streams may use and needs no cap on HTTP itself. Any later upstream commit building on it is ruled out with it. `4a9d66d8` (a listener `Tracer` reporting downstream connection lifetime from accept), because no HTTP consumer exists and the stream plane measures connection lifetime in its own accept loop, outside Pingora's listeners (Story 12.9's rows carry duration from accept); port it the day per-connection HTTP lifetime is wanted. `5104a3e0` also lands on `listeners/tls/rustls/mod.rs` and `l4/stream.rs`. `33a9e210` (abandon unfinished custom upstream responses): it extends the custom-session abandonment of the cache-fill opt-in `989ed973`, ruled out in the 1.10.0 row, so `proxy_custom.rs` here has nothing to extend, and Lorica does not wire the custom-protocol path; the same reason as `7de472d2` there. `2578e3a2` + `9c7b63ce` (`WrappedX509::parse` and its refusal of trailing bytes): additive API, and nothing in the workspace builds a `WrappedX509` outside `utils/tls`. `4f203931` (despite its title, wires `upgrade_sock_connect_accept_max_retries` into Pingora's own graceful upgrade): Lorica never sets the field (`ServerConf::new` leaves it `None`), with `None` the wired path behaves as it does now, and Lorica's hot upgrade calls `Fds::send_to_sock` and `get_from_sock` directly. CI only: `3f87e92c` (cargo nextest), `b5592940` (a soak step for the body reader fuzz in upstream's CI; the soak is ported as the ignored `body_reader_fuzz_soak`) |
| 1.10.2 (2026-11-04) | `84f21ee9`..`1adcb381` | `80b68c34` + `56965c34` (by hand: neither connector hunk applied, the fork's `reused_stream` calls `matches_fd` without the `cfg(unix)` and its imports differ; the `idle_poll` signature change in `lorica-pool` came over as upstream wrote it, the `RwLock` pool itself is untouched; the hand-off race test sits in its own `reuse_race_tests` module rather than upstream's `any_tls`-gated `tests`, so that it also runs in the forked-crate test job's default-feature build; the gated module itself runs in that job's rustls step since the same cycle), `b5dea5a6` (with its strict round-trip tests), `1adcb381`, `a7106806` | early request body buffering before peer selection `da2af11e`, `23d43604`, `9836342e`, `7b709f12` (a new opt-in feature, its phase docs, and a fix to its `body_routing` example, an example binary the fork does not carry); it lands on exactly the sites of the initial body send divergence in `proxy_h1.rs`, `proxy_h2.rs` and `proxy_custom.rs`, which the WAF body hold depends on. `cb16c871` (TLS verify callback for upstream connections) and `b0c6e442` (vectored TLS write coalescing), both OpenSSL/BoringSSL-only; the fork is rustls-only. `95857fe8` (illumos and Solaris builds; Linux-only project). `e479d66c` (docs.rs metadata). `6502a633` (audit ignore for `crypto-bigint` 0.5.5, absent from Lorica's lockfile). `8d1adda2` (zstd 0.14.3, which Lorica's lockfile already resolves) |
| 1.10.0 (2026-10-27) | `4487f7b2`..`84f21ee9` | `b62452fc` (by hand: the completion sync lands in the inlined upstream task branch, no `PipeState` assertions in its tests), `81463f8a` (by hand: `read_body_or_idle` stays an `async_trait` method on the dyn custom session, `custom_session_tests.rs` adapted), `10a83456` (the `do_write_chunked_body` hunk and its unit test; the body-task hunk patches the proxy task API path the fork lacks, and the `test_basic.rs` test needs the upstream `HttpOrigin` utilities), `c1c4a0da`, `a554e713` (with `read_response_header_non_utf8`, not the HEAD-response tests that rode along in the conflicting hunk), `5b30d71d` (by hand: no `L4BufferSettings` here, so a stream-level zero-capacity test replaces the listener one) | `7de472d2` (custom upload failure handling): its fix is written against `PipeState` and the producer/delivery split of `ResponseStateMachine` from `7142ad46`, part of the proxy task API family deferred in the 1.7.0 row (backlog #83), and its tests sit on the `989ed973` cache-fill abandonment harness and `tokio` `test-util`; Lorica does not wire the custom-protocol path it fixes. Features: `5641e50c` (configurable HTTP/1 response parser; this fork already normalises obsolete line folding since 1.7.0 and keeps its lenient defaults), `5dc98c41` (runtime groups shared across services; Lorica runs one proxy service per worker), `62b3227e` (Dial9 profiling runtime options, no Dial9 here), `42df06a3` (downstream fd in the TLS certificate callback, an OpenSSL/BoringSSL-only change; the fork is rustls-only). Cache opt-ins `989ed973`, `0741cf08`, `565ec1ef`, `ac7cf04e` (downstream abandonment of a cache fill, early cancellation, client watch during a stalled hit or a subrequest pipe: new opt-in APIs, defaults unchanged). LRU and storage `9c589336`, `11b9eb3c`, `327cc69c` (new conditional and paired LRU mutations, eviction-accounting hooks for out-of-band storage, a data-peek helper), `27e90f93`, `1f59e578` (an `unwrap` on a write into a `Vec` turned into an error, and its message). CI and test-only: `84f21ee9`, `1b0a4b97`, `d316bab1`, `9b88c0ff`, `623e163d`, `3e204141`, `952b5caa`, `a884c5b3`, `962a6b63`, `7010f0d5`, `3658dafb` |
| 1.9.2 (2026-10-14) | commits deferred by the `4487f7b2` pass | `b01edce5` (sharded shutdown `Notify`, which also closes a lost wakeup: a request that started waiting for its header after `http_cleanup()` had fired waited out the grace period; both tests in `lorica-proxy/src/lib.rs`, not the `benches/shutdown_signal.rs` benchmark, which mirrors private types) | the request-target chain, upstream order `ffab8302` -> `1e551289` -> `baf4fe5c` -> `ee78ceb6`. Only the authority checks of `ffab8302` were ported (1.7.2); its absolute-form and CONNECT classifier, its H2 egress rewrite and the three commits after it were not. Together they make absolute-form, authority-form CONNECT and non-UTF-8 targets parse, then fix how they are stored, fragment-stripped and forwarded. None of those shapes reach a header here, whatever the method (`non_origin_form_targets_do_not_reach_the_header` in `lorica-core/src/protocols/http/v1/server.rs`, which sends authority-form as both `GET` and `CONNECT`, and `absolute_form_targets_do_not_survive_header_parsing` in `authority.rs`), so for this fork the chain is a feature: RFC 9112 absolute-form acceptance |
| 1.7.0 (2026-09-09) | fork baseline to `09696b51` (2026-08-25) | `aece9932`, `6e2158d5` (re-implemented on the `RwLock` pool), `d5ade3a2`, `e21646be`, `f486cd84`, `b8aacad8`, `28c18e6b` + `ca23f166` (source, not the integration tests), `ff6693b7`, `d248583f` (source), `0c081493`, `7166d81e`, `6dcc236a`, `5bec4059`, `915590a9`, `3e657e2f` + `3dd51643`, `7fa8d390` (missed by this pass, ported in 1.11.0: `fast_timeout` hands a timeout above 15 minutes to Tokio's timer, which frees it when the wait ends, with its four tests; `ServerConf` takes `fast_timeout_to_tokio_threshold_seconds` with its default and no YAML key, so upstream's two YAML parsing tests are not carried and the defaults test pins the field instead) | proxy task API family `d7728cac`, `5a822047`, `8683056e`, `7142ad46`, `9c16af9c`, `17325ff4`, `b90d4203` and the six April feature commits it sits on (backlog #83); feature commits `21140569`, `4a9a34c5`, `600c5c0d`, `402acae5` |
| 1.5.8 (2026-06-05) | `0.8.1` | bounded HTTP/2 server limits (`default_h2_options`) | - |

How a commit is ported: `git format-patch -1 <sha>`, rename the paths and
identifiers per the mapping above, then `git -c rerere.enabled=false apply
--3way`. A hunk that does not apply is ported by hand; the fork's
`Box<HttpSession>` in `H2Accept::Session` and its `RwLock<HashMap>`
connection pool are the two places upstream has since diverged. Never
stage a file that still carries conflict markers: rerere would record the
broken state as a resolution.

## Attribution

See [NOTICE](NOTICE) for full attribution. Lorica is licensed under Apache-2.0, same as upstream Pingora.
