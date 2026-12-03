# Story 12.8: PROXY Protocol on the HTTP Listeners

**Epic:** [Epic 12 - TCP and UDP Stream Proxying (v1.11.0 and v1.12.0)](../prd/epic-12-v1.11.0.md)
**Status:** Review
**Priority:** P1
**Author:** Romain G.
**Depends on:** nothing from the stream plane. This story touches the
HTTP listeners only (D4's last bullet) and can be built before Stories
12.1 to 12.7. One file-level ordering applies, named in the Lots: Story
12.2's Lot D also edits `lorica/src/startup/worker.rs` and
`lorica/src/startup/single.rs`.

**Blocks:**
- Story 12.3 AC #9 (PROXY accept on TCP streams) uses the parser and the
  bounds of Lot A through `lorica-core`, and Story 12.3 AC #8 (PROXY
  send) adds its encoder beside the parser in the same module.
- Story 12.15 AC #5 (the 443 hairpin) relies on the HTTPS listener
  accepting a PROXY header from loopback (D-l).
- Story 12.16 AC #3 carries "the client address taken from an accepted
  PROXY header" for streams; it reuses the parsed-header type of Lot A.

---

As an operator running Lorica behind a cloud layer-4 load balancer,
I want Lorica to take the client address from the PROXY header,
so that logs, WAF, rate limits and GeoIP see the real client instead of the load balancer.

## Acceptance Criteria

These are the PRD's, unchanged. They are the contract.

1. **PROXY protocol v1 and v2 accept on the HTTP and HTTPS listeners**, off by default, per listener.
2. **The accept path is reordered in the forked listener** (`lorica-core`, where the connection filter runs on the socket peer at accept): the header is read first, from a trusted peer only, then the connection filter runs on the address it carries. This modification of the fork is named in the fork's sync notes, since it will conflict with future upstream changes to that path.
3. **One trust list, and no stacking.** A dedicated `proxy_protocol_trusted_cidrs`, separate from `trusted_proxies`. On a connection whose client address came from a PROXY header, `X-Forwarded-For` from the client is never read.
4. **Header required from trusted peers**, unless the listener sets an `optional` flag for load balancers whose health checks send none. The same size and time bounds as Story 12.3 AC #9.
5. **When on, the carried address is the client address for every HTTP control**: access logs, WAF and bot verdicts, rate limits, GeoIP, the connection filter, and the `X-Forwarded-For` Lorica sends upstream.
6. **The setting is refused on every automation and MCP surface**, in the same family as the trusted proxies the Epic 11 admin tier already refuses.

## Integration Verification

- IV1: Behind an L4 load balancer sending PROXY v2, an HTTPS route logs, rate-limits, GeoIP-filters and forwards `X-Forwarded-For` with the original client address.
- IV2: A direct connection from outside the trusted CIDRs carrying a PROXY header is disconnected, and one carrying a forged `X-Forwarded-For` behind a trusted PROXY peer is logged with the PROXY address.
- IV3: With PROXY accept off, every existing HTTP e2e profile passes unchanged.

## What the code does today

Read on `feat/v1.11.0` at `26597077`. Function names, not line numbers.
Read, not run, unless said otherwise.

- **No PROXY protocol code exists in the workspace or its lockfile.**
  `proxy_protocol` matches nothing in `lorica-core`, `lorica-proxy` or
  `lorica-http`, and `Cargo.lock` holds no PROXY protocol crate (`ppp`,
  `proxy-protocol` or similar). The only mention is
  `StreamEndReason::ProxyHeaderInvalid` in
  `lorica-config/src/models/stream.rs` (Story 12.1). Upstream Pingora had
  no PROXY protocol accept at the fork's last sync point (`3f87e92c`,
  `FORK.md`); whether upstream `main` gained one since was not checked.
- **The accept loop** is `ListenerEndpoint::accept`
  (`lorica-core/src/listeners/l4.rs`). With the `connection_filter`
  feature (Lorica enables it through `lorica/Cargo.toml`), it accepts,
  reads the socket peer from the stream's `SocketDigest`, calls
  `ConnectionFilter::try_accept(peer)`, drops a rejected stream and loops,
  attaches the `AcceptPermit` of an accepted one (`Stream::set_accept_permit`,
  Story 8.9) and applies socket options. This runs serially in the
  endpoint's accept task: anything that waits here waits for every
  connection behind it.
- **The per-connection task** is spawned in `Service::run_endpoint`
  (`lorica-core/src/services/listening.rs`): it calls
  `UninitializedStream::handshake()` under a fixed 60 s timeout, which
  calls `Stream::set_buffer()` and then the TLS handshake
  (`Acceptor::tls_handshake`) or nothing for plaintext.
  `TransportStack::accept` wraps the accepted `Stream` and the listener's
  TLS acceptor into the `UninitializedStream`.
- **The client address** every Lorica consumer reads is
  `SocketDigest::peer_addr()` (`lorica-core/src/protocols/digest.rs`), a
  lazy `getpeername` cached in a public `OnceCell`; `local_addr` is the
  same for `getsockname`. The TLS stream delegates `get_socket_digest` to
  the L4 stream, so one digest serves HTTP/1, HTTP/2 and TLS. The
  1.10.5 no-SNI certificate selection reads `local_addr` from this digest
  inside `Acceptor::tls_handshake` (`listeners/tls/rustls/mod.rs`).
- **`Stream::rewind`** (`protocols/l4/stream.rs`, `pub(crate)`) pushes
  bytes onto `rewind_read_buf`, which `poll_read` serves before the
  socket. `set_buffer` rebuilds the `BufferedStream` through
  `set_buffer_capacity`, which takes the inner stream out of the old
  buffer with `into_inner()`: bytes buffered there are lost, bytes in
  `rewind_read_buf` are not.
- **Client address resolution in Lorica**, all from
  `session.client_addr()`:
  - `resolve_client_ip` (`lorica/src/proxy_wiring/filters.rs`) read the
    leftmost `X-Forwarded-For` entry when the socket peer was in
    `trusted_proxies` (since 1.10.10 it reads the header from the right,
    `helpers::forwarded_client`, and `X-Forwarded-Proto` under the same
    trust), and stamps `ctx.client_ip`, `ctx.client_ip_addr`,
    `ctx.is_xff`, `ctx.xff_proxy_ip`. Access logs, WAF, the ban list and
    blocklist, GeoIP, rate limits, bot protection, the consistent-hash
    key, capture and forward-auth all read `ctx`.
  - `check_bot_endpoints` (same file) repeated the `trusted_proxies` and
    `X-Forwarded-For` logic for the bot solve path, which returned before
    `resolve_client_ip` ran (since 1.10.10 `resolve_client_ip` runs first
    and the solve path reads `ctx`).
  - `is_purge` (`lorica/src/proxy_wiring.rs`) admits `PURGE` from a
    loopback or `trusted_proxies` socket peer.
  - `upstream_request_filter` (`lorica/src/proxy_wiring.rs`) sets
    `X-Real-IP` to the socket peer and appends it to the client's
    `X-Forwarded-For` (or starts one).
- **The connection filter** is `GlobalConnectionFilter`
  (`lorica/src/connection_filter.rs`): allow and deny CIDRs behind an
  `ArcSwap`, and the per-IP live-connection cap with its RAII permit.
  `commit_prepared_reload` (`lorica/src/reload.rs`) reloads it from the
  settings in every process. `run_worker` and `run_single_process` create
  it, call `set_connection_filter` on the proxy service, then add the
  HTTP endpoint (`add_tcp` / `add_tcp_with_settings`) and the HTTPS one
  (`add_tls_with_settings` with `TlsSettings::with_resolver`).
- **`trusted_proxies`** is a node-local `GlobalSettings` field (Epic 9
  PRD Story 9.4 AC #1: replicating it would let one control-plane
  compromise rewrite client-address trust on every edge). It is listed
  under "Node-local by decision" in the exhaustive destructure of
  `canonical.rs`, validated by
  `lorica_config::connection_filter::validate_cidr_list` through
  `apply_cidr_list` in `lorica-api/src/settings.rs`, and edited in the
  dashboard's `NetworkTab.svelte`. On a follower, a settings write
  answers 409 unless a break-glass window is open
  (`follower_read_only`, `lorica-api/src/middleware/authorize.rs`).
- **The automation admin tier is an allowlist.** `SETTINGS_ALLOWLIST`
  (`lorica-automation-policy/src/settings.rs`) is the whole surface
  `PUT /automation/v1/settings` and the MCP settings tool accept; any
  other key is a 403 before a validator runs. Its doc comment and
  `docs/mcp.md` ("What it refuses, by family") name the trusted proxies
  among the settings that can lock the operator out.
- **Worker counters** reach the supervisor's `/metrics` only when listed
  in `PER_WORKER_COUNTERS` and mapped in the match below it
  (`lorica-api/src/metrics.rs`), as
  `lorica_per_ip_connection_refused_total` is.
- **CI and the `connection_filter` feature (inferred, not run).** No
  `cargo test` line in `.github/workflows/ci.yml` enables
  `lorica-core/connection_filter` for a `lorica-core` test run: the
  forked-crate line uses default features and the rustls line adds
  `rustls` and `integration-tests`. `-p lorica` builds `lorica-core` with
  the feature but runs `lorica`'s tests, not `lorica-core`'s. If that
  reading is right, `test_connection_filter_inheritance` and every
  `cfg(feature = "connection_filter")` test in `lorica-core` never ran
  in CI. Lot 0 checks it and fixes the line before any fork change.

## Decisions taken in this story

Each with its reason and what it costs.

### D-a. One sans-IO parser, a Lorica-only module of `lorica-core`

The PROXY header parser is an additive, Lorica-only module of the fork:
`lorica-core/src/protocols/proxy_protocol.rs`, marked `Lorica:` at its
head, not behind any feature, std only. It reads bytes and returns a
verdict; it does no I/O, owns no timer and knows nothing of trust. Both
consumers do their own I/O around it: the listener code of `lorica-core`
for the HTTP listeners (this story) and `lorica-stream` for TCP streams
(Story 12.3 AC #9), which reaches it as
`lorica_core::protocols::proxy_protocol` and adds the encoder for PROXY
send (AC #8) beside it.

Public surface (names are the contract Lot B and Story 12.3 build on):

- `parse(buf: &[u8]) -> Result<Parsed<'_>, ParseError>`, where `Parsed`
  is `Incomplete` or `Complete { header: Header<'_>, consumed: usize }`.
  `consumed` is the header length; bytes after it belong to the client.
- `classify_prefix(buf: &[u8]) -> Prefix` with `V1`, `V2`, `NotProxy`,
  `NeedMore`: decides from the first bytes whether a stream opens with a
  PROXY signature, without parsing further (D-c).
- `Header { version, command, addresses, tlvs }`: `Command::{Local,
  Proxy}`; `Addresses::{Unspecified, Tcp { source, destination },
  Udp { source, destination }, Unix}`; `tlvs` an iterator of
  `(type: u8, value: &[u8])` over the validated TLV area.
- `ParseError::{Malformed, Oversized, Unsupported}`, each with a short
  static detail for the log line.
- `MAX_HEADER_LEN: usize = 4096` and `HEADER_READ_TIMEOUT: Duration` (5 s),
  the bounds both planes apply (D-e).

**Why a module of the fork, not a new crate (maintainer, Resolved 1):**
forked crates sit at `0.1.0` and depend only on forked crates. A
dependency of `lorica-core` on a product crate would put a
`version = "1.x"` pin in a fork manifest that every release bump must
edit, and would invert the layering (the fork below, the product
above). An additive file never conflicts with an upstream sync, since
upstream has no file of that name. **Cost:** `lorica-stream` gains a
dependency on `lorica-core` (Dev Notes, "`lorica-stream` on
`lorica-core`"), and the parser is recorded as a divergence of its own
(D-k). No new crate, no crate-list edit, no third-party crate.

### D-b. Where the header is read: the per-connection task, with a staged accept

The header is never read in the accept loop. `ListenerEndpoint::accept`
runs serially for the whole listener, so a trusted peer that opens a
connection and sends its header slowly (or never) would stall every
accept behind it. The read goes into the per-connection task, inside
`UninitializedStream::handshake`, which already runs under the 60 s
handshake timeout.

The reorder, per accepted connection on an endpoint that carries a PROXY
policy (D-d) whose mode for that listener is not `off`:

1. **Accept loop** (`l4.rs`). Read the socket peer. If the policy trusts
   it, **skip the connection filter** and hand the stream on marked
   *awaiting header*. Otherwise run the connection filter on the socket
   peer exactly as today and hand the stream on marked *direct*.
2. **Per-connection task** (`listeners/mod.rs`, `handshake`), before
   `set_buffer`:
   - *awaiting header*: read and parse the header within
     `HEADER_READ_TIMEOUT` (measured from accept) and `MAX_HEADER_LEN`
     (D-e); rewind any bytes read past it; install the carried addresses
     in the stream's digest (D-f); **then run the connection filter on
     the carried client address**, attach its permit, or drop the
     connection on a reject. On a refusal (D-j), close.
   - *direct*: sniff the prefix (D-c); a PROXY signature closes the
     connection, anything else is rewound and served as today.
3. TLS handshake or plaintext, as today.

With the mode `off` for the listener, step 1 runs today's code path and
step 2 does nothing: one atomic load per accept is the whole cost, which
NFR1 measures.

`ListenerEndpoint::accept` keeps its signature for upstream's callers;
the staged variant returns an enum (`Accepted::{Filtered, AwaitingHeader,
Direct}`) used by `TransportStack::accept`, and `UninitializedStream`
carries the stage, the policy and the filter it needs to run late.

**Why `handshake` and before `set_buffer`:** `set_buffer` swaps the
`BufferedStream` and drops what it buffered, while `rewind_read_buf`
survives it. Reading the header first, on the unbuffered stream, and
rewinding the excess is the one order that loses no client byte.
**Cost:** the filter, for trusted peers, now runs inside the connection
task instead of the accept loop. That is the reorder AC #2 asks for, and
it is the fork modification D-k records.

### D-c. Untrusted peers on a PROXY listener are direct clients, and a header from them closes

A listener with PROXY accept on still serves direct clients: a peer
outside `proxy_protocol_trusted_cidrs` is a direct client whose address
is its socket peer, as AC #4 implies ("required from trusted peers").
What it may not do is send a PROXY header (IV2). The per-connection task
reads the first bytes, asks `classify_prefix`, and reads more only while
the answer is `NeedMore` (at most 12 bytes: the v2 signature; `PROXY `
for v1). `V1` or `V2` closes the connection, counted as `untrusted_peer`.
`NotProxy` rewinds what was read and the handshake goes on.

This is decided on the first byte for every real client: a TLS record
starts with `0x16`, an HTTP method with an uppercase letter other than
`P`; `P` (a `POST`, `PUT`, `PATCH`) and `\r` (a leading empty line,
which RFC 9112 lets a server ignore) need one to five more bytes. The
wait is inside the 60 s handshake timeout every direct client already
has, so no new timer applies to them.

**Why not leave it to the HTTP parser and the TLS handshake**, which
would both fail on a PROXY header anyway: the failure would be a
handshake error or a 400 with no reason, uncounted, and a spoofing
attempt is the one refusal an operator most needs to see. **Cost:** a
read and a rewind per direct connection on a listener with PROXY on,
none on a listener with it off.

*Note (2026-11-24, audit lot E, finding C19):* "no new timer applies to
them" did not hold for plaintext listeners. Without a PROXY policy a
plaintext `handshake` returns at once and the HTTP read owns the wait;
with one, a client that sent nothing sat in the sniff until the 60 s
handshake timeout and ended in one `error!` line per connection,
outside the rate-limited refusal log. The sniff is now bounded by
`HEADER_READ_TIMEOUT` from accept, as the trusted read is. On expiry the
bytes read so far are rewound and the connection goes on as a direct
client: a signature completed later reaches the HTTP parser (a 400) or
the TLS handshake as bytes, never as a header, and is not counted
`untrusted_peer`. A TLS listener keeps the 60 s handshake timeout it
always had for the handshake itself. Pinned by
`a_silent_direct_client_is_served_once_the_read_timeout_passes` and
`a_signature_completed_after_the_read_timeout_reaches_the_parser_as_bytes`.

### D-d. Configuration: two listener modes and one node-local trust list

Three `GlobalSettings` fields, key/value rows like the rest (no
migration):

| Field | Type | Default |
|---|---|---|
| `proxy_protocol_http` | `ProxyProtocolMode`: `off`, `required`, `optional` | `off` |
| `proxy_protocol_https` | same | `off` |
| `proxy_protocol_trusted_cidrs` | list of CIDRs, a bare IP promoted to a host prefix as `trusted_proxies` does | empty |

- **A mode, not a boolean plus a flag.** `optional` is the AC #4 flag;
  folding it into one three-valued field leaves no meaningless
  combination (`optional` while off) to validate.
- **HTTP and HTTPS separately** (AC #1): an operator commonly puts an L4
  balancer in front of 443 only and keeps 80 direct for ACME and
  redirects, or the reverse.
- **One trust list for both listeners.** AC #3 names one field, and a
  node has one HTTP and one HTTPS listener behind, in practice, the same
  balancer. Per-listener lists would double the surface for no case the
  survey shows.
- **Node-local, not replicated**, like `trusted_proxies` and for the
  same reason (Epic 9 Story 9.4 AC #1): a replicated trust list would
  let one control-plane compromise make every edge accept forged client
  addresses from a network the attacker chose, which defeats every IP
  allowlist in the fleet at once. The listener modes are node-local with
  it: the listeners themselves are node-local (their ports are CLI
  arguments). All three join the "Node-local by decision" arm of
  `canonical.rs` and get no `CanonicalGlobalSettings` field.
  **Cost:** on a fleet, each node is configured on its own; on a
  follower that means before enrollment or inside a break-glass window,
  which is already true of `trusted_proxies`. No new follower write
  path; the docs say how (Resolved 2).
- **Live, no restart.** The listeners are fixed, but the policy each
  endpoint holds reads the current values through an `ArcSwap`, reloaded
  with the connection filter in `commit_prepared_reload`. A change
  applies to connections accepted after it.
- **Validation**, in `lorica_config::connection_filter` beside
  `validate_cidr_list` so import and the API share it: every entry
  parses; `0.0.0.0/0` and `::/0` are refused (trusting every address is
  the same as having no trust check); a mode other than `off` with an
  empty list is refused on the merged result, naming both fields (no
  peer could ever send a header, and `required` would then mean
  nothing).

### D-e. Parsing rules and bounds

- **Bounds, shared with Story 12.3 AC #9:** a header longer than
  `MAX_HEADER_LEN` (4,096 bytes) is `Oversized`; a header not complete
  `HEADER_READ_TIMEOUT` (5 s) after accept is `timeout`. Both are
  constants of the parser module, not settings (Resolved 5): a balancer writes the header with the
  connection, 5 s is already generous for that, and a setting nobody
  needs is surface. nginx's `proxy_protocol_timeout` defaults to 30 s;
  Lorica is stricter on purpose, since only trusted peers reach this
  read. A v1 header is at most 107 bytes by the specification; a longer
  line without CRLF is `Malformed` at 107 bytes, not at 4 KiB.
- **v1:** `PROXY TCP4|TCP6 <src> <dst> <sport> <dport>\r\n`, single
  spaces, decimal ports in 0..=65535, the family matching both
  addresses. `PROXY UNKNOWN ...\r\n` is accepted as `Unspecified`.
  Anything else is `Malformed`.
- **v2:** the 12-byte signature, version 2 (another version is
  `Unsupported`), command `LOCAL` or `PROXY` (another is
  `Unsupported`). `LOCAL` and `AF_UNSPEC` mean "use the socket
  addresses"; `AF_UNIX` is treated the same way, since a Unix path is not
  a client address any control can use. `AF_INET`/`AF_INET6` over
  `STREAM` give the carried addresses. `DGRAM` on an HTTP listener is
  `Unsupported` (the parser returns `Udp`; the HTTP caller refuses it,
  Story 12.5 is the one consumer that wants it). An address block
  shorter than its family requires is `Malformed`.
- **TLVs: structure validated, contents ignored.** Every TLV must fit
  inside the declared length; a TLV area that does not parse is
  `Malformed`. No TLV is acted on: `PP2_TYPE_SSL`, `ALPN` and `AUTHORITY`
  describe a TLS session a balancer terminated, and on these listeners
  Lorica terminates TLS itself; the cloud TLVs (AWS VPC endpoint, Azure
  link id, GCP PSC) carry nothing a control here uses. The parser still
  exposes them, so a later consumer reads them without a parser change.
  `CRC32C` is not verified, for the same reason.
- **IPv4-mapped IPv6** carried addresses are canonicalised to IPv4
  (`IpAddr::to_canonical`), so CIDR lists, GeoIP and the per-IP tables
  see one form.

### D-f. How the carried address replaces the peer

After a header with carried addresses, the per-connection task installs
a fresh `SocketDigest` on the stream with `peer_addr` pre-set to the
carried source and `local_addr` pre-set to the carried destination, and
records where they came from in a new field:
`SocketDigest::proxied_from() -> Option<&ProxiedFrom>`, with
`ProxiedFrom { peer: SocketAddr, local: Option<SocketAddr>, version }`
holding the balancer's socket address and the real local one. A `LOCAL`,
`UNKNOWN`, `AF_UNSPEC` or `AF_UNIX` header, and a trusted peer that sent
none under `optional`, leave the digest as it is: the socket peer is the
client, and `proxied_from` is `None`.

Every consumer reads the digest, so the replacement reaches each control
AC #5 lists without per-consumer code:

| AC #5 control | Path | Change needed |
|---|---|---|
| Connection filter, per-IP cap | deferred `try_accept` (D-b, D-h) | Lot B |
| Access logs | `ctx.client_ip` from `resolve_client_ip` | none beyond D-g |
| WAF verdicts, ban list, blocklist, auto-ban | `ctx.client_ip` / `ctx.client_ip_addr` | none |
| Bot verdicts | `ctx`, and the solve path's own resolution | D-g |
| Rate limits, flood counters | `ctx.client_ip` | none |
| GeoIP | `ctx.client_ip_addr` | none |
| `X-Forwarded-For` and `X-Real-IP` upstream | `session.client_addr()` | none (D-g) |

Also reached, and correct: the consistent-hash key, capture records,
forward-auth's `X-Forwarded-For`, and `is_purge`, which now judges the
real client (so a hairpinned or balanced client is no longer "loopback"
or "the balancer" for `PURGE`).

**`local_addr` follows the carried destination** because the one reader
is the 1.10.5 no-SNI certificate selection, and the address a client
dialed is the one it verifies an IP Address SAN against; behind a
balancer that is the balancer's address, not Lorica's interface. The
lazy `getsockname` the 1.10.5 test guards is not run for a proxied
connection either, since the cell is pre-set.

**Why the digest, not a Lorica-side override:** AC #5 is "every HTTP
control", and the controls read the digest in more places than any list
would stay accurate about. Replacing the address at the source makes a
consumer added next year right by default. **Cost:** `SocketDigest` gains
a field, part of the fork divergence D-k records.

### D-g. No stacking: one rule for when `X-Forwarded-For` is read

The `trusted_proxies` decision is written twice today
(`resolve_client_ip`, `check_bot_endpoints`). Lot D moves it into one
helper, `forwarded_for_is_trusted(session, config) -> bool`, used by
both, which answers `false` whenever `proxied_from()` is `Some`. So:

- a connection whose address came from a PROXY header never reads the
  client's `X-Forwarded-For` (AC #3), whatever `trusted_proxies` holds,
  even if the carried address is itself in `trusted_proxies`;
- a connection from a trusted PROXY peer that carried no address
  (`LOCAL`, `UNKNOWN`, or none under `optional`) is a direct connection
  from that peer and follows today's rule on its socket address;
- the two lists may overlap; nothing refuses it, and `docs/security.md`
  states the precedence above.

**Upstream headers keep today's semantics (Resolved 4):** `X-Real-IP` is
the client address, and Lorica appends it to whatever `X-Forwarded-For`
the client sent. A proxied connection is treated exactly as a direct
connection is today: the client's header is passed on as data Lorica
does not vouch for, and the entry Lorica appends, the carried address,
is the one hop it does vouch for, since it came from a peer in the trust
list. A backend that reads the rightmost entry gets the same guarantee
with or without a balancer in front. Stripping the client's header
instead would make what backends receive depend on whether a balancer
sits in front, for no gain in what they can trust.

### D-h. The connection filter and the per-IP permit on the carried address

- For a trusted peer, the filter's allow and deny lists and the per-IP
  live-connection cap (Story 8.9) run once, on the carried client
  address, after the header. The balancer itself is not filtered: the
  trust list is its gate. An operator who has `connection_allow_cidrs`
  set (allowlist mode) does not need to add the balancer to it, and
  does need the real clients in it; `docs/security.md` says so, because
  turning PROXY on changes what that list is matched against.
- A trusted peer with no carried address (`LOCAL`, absent under
  `optional`) is filtered and capped on its socket address, like any
  direct connection.
- **No pending-header cap.** Headers are read from trusted peers only,
  each bounded to 4 KiB and 5 s. A separate cap on connections still in
  the header read would be the per-endpoint pending cap of upstream
  `5104a3e0`, which Story 12.2 D-l ruled out for these listeners for
  reasons that hold here. **Cost:** a trusted balancer that opens
  connections and never writes holds one task and one fd per connection
  for up to 5 s; the balancer is the most trusted peer a node has.

### D-i. Refused on every automation and MCP surface, by construction and by test

The three fields are not added to `SETTINGS_ALLOWLIST`, so
`PUT /automation/v1/settings` answers 403 for each and the MCP settings
tool, whose body vocabulary is built from that constant, has no field
for them. Nothing in this story adds code to refuse them. What it adds:

- a test in `lorica-automation-policy` that no allowlisted key starts
  with `proxy_protocol_`, so the family stays out under any future name;
- a test in `lorica-api` that sends each `proxy_protocol_*` key of
  `GlobalSettings` (derived by serialising `GlobalSettings::default()`
  and filtering on the prefix, not typed out) to
  `PUT /automation/v1/settings` and gets 403, and one that the MCP
  settings tool refuses the same keys;
- the family line in `SETTINGS_ALLOWLIST`'s doc comment and in
  `docs/mcp.md` ("What it refuses, by family") becomes "the trusted
  proxies and the PROXY protocol listener settings", stated as a family
  with no field count.

### D-j. Refusals: closed reasons, counters, a rate-limited log

The outcome of every header read is one value of a closed enum in
`lorica-core` (`ProxyHeaderOutcome`), reported to the policy object that
Lorica implements:

- accepted: `v1`, `v2`, `local` (a header with no carried address),
  `absent` (a trusted peer with no header under `optional`);
- refused: `untrusted_peer` (D-c), `missing` (no header under
  `required`), `malformed`, `oversized`, `unsupported`, `timeout`.

Lorica records them as two per-worker counters, listed in
`PER_WORKER_COUNTERS` so the supervisor's `/metrics` sees them:
`lorica_proxy_protocol_accepted_total{listener, kind}` and
`lorica_proxy_protocol_refused_total{listener, reason}`, with
`listener` `http` or `https`. Label values come from the enum's
`as_str`; the docs name the enum and a test renders the table from it.

A refusal also writes one `warn` line (listener, reason, socket peer,
the parser's detail). Refusals are attacker-driven for
`untrusted_peer`, so lines are rate-limited per listener and reason: at
most one per 10 s, then one "N refusals suppressed" line when the window
closes with suppressions. The limiter is a small type in
`lorica/src/connection_filter.rs`; if Story 12.6 has shipped its own
refusal-log limiter (12.6 AC #6) before Lot D starts, Lot D uses that
one instead and says so in its Completion Notes.

A filter rejection after a header is counted where it is today (the
per-IP refusal counter and the filter's own path), not here.

### D-k. The fork modification and its sync note

`lorica-core` changes, each site marked `Lorica:` in a comment:

- `protocols/proxy_protocol.rs` (new, additive, Lot A): the sans-IO
  parser of D-a, declared in `protocols/mod.rs` with one `pub mod` line.
  Not feature-gated, so `lorica-stream` uses it without the
  `connection_filter` feature.
- `listeners/proxy_protocol.rs` (new, additive, Lot B): the
  `ProxyProtocolPolicy` trait (`mode() -> ProxyProtocolMode`,
  `is_trusted(&SocketAddr) -> bool`, `record(ProxyHeaderOutcome)`),
  `ProxyHeaderOutcome`, and the async header read built on
  `protocols::proxy_protocol::parse`.
- `listeners/l4.rs`: the staged accept (D-b).
- `listeners/mod.rs`: `TransportStackBuilder`, `TransportStack` and
  `UninitializedStream` carry the policy and the stage;
  `Listeners::add_endpoint_with_proxy_protocol(l4, tls, policy)`;
  `handshake` runs the header read or the sniff before `set_buffer`.
- `protocols/digest.rs`: `SocketDigest::proxied_from` and a constructor
  that pre-sets the two address cells.
- `protocols/l4/stream.rs`: nothing beyond using the existing `rewind`
  from inside the crate, unless Lot B finds the stage cannot ride on
  `UninitializedStream` (then a field here, recorded).

Everything but the parser compiles under the existing
`connection_filter` feature, which the reorder cannot exist without; no
new feature.

Records:

- `FORK.md`, "Lorica divergences in forked crates": one entry for the
  parser, "`lorica-core`, the PROXY protocol parser (v1.11.0, Story
  12.8)", naming `protocols/proxy_protocol.rs` as an additive Lorica-only
  file that an upstream sync leaves alone (Lot A).
- `FORK.md`, same section: one entry,
  "`lorica-core`, PROXY protocol accept and the reordered connection
  filter (v1.11.0, Story 12.8)", naming the sites above and what an
  upstream sync must keep: the staged accept in
  `ListenerEndpoint::accept`, the header read before `set_buffer` in
  `UninitializedStream::handshake`, and the extra `SocketDigest` field.
  It also says that upstream `5104a3e0` (ruled out by Story 12.2 D-l)
  lands on the same accept path, so any later upstream commit building
  on it conflicts here first.
- `docs/backlog.md` #81: one sentence that the next sync checks whether
  upstream gained a PROXY protocol accept of its own, and if so weighs
  it against this divergence before porting anything on
  `listeners/l4.rs` or `listeners/mod.rs`.
- The CI gap of "What the code does today" is not part of this
  modification: Lot 0 settles it first, as its own commit.

### D-l. The 443 hairpin of Story 12.15

Story 12.15 AC #5 moves HTTPS to another port and has a stream on 443
forward TLS to it with PROXY v2 from loopback. This story makes that
possible and grants nothing implicitly:

- loopback is never trusted by default; the operator (or 12.15's
  validation) puts `127.0.0.1/32` and `::1/128` in
  `proxy_protocol_trusted_cidrs`, which D-d's validation accepts;
- the recommended mode for the hairpinned HTTPS listener is `optional`:
  local processes that connect to it over loopback without a header
  (a load test from `lorica-bench`, an operator's `curl`) keep working
  as the loopback client they are today, while the hairpin stream's
  connections carry the real client;
- Lot D exposes `ProxyProtocolGate::trusts(listener, addr) -> bool` and
  the listener mode, so Story 12.15 validates the hairpin shape against
  the live policy instead of re-deriving it.

`docs/security/threat-model.md` states the cost: with loopback trusted,
any local process can present any client address to that listener.

### D-m. Management API, dashboard, import

- `UpdateSettingsRequest` gains the three fields; the handler validates
  through D-d's function; the change is audited by the existing settings
  audit; writes need the role `trusted_proxies` needs today.
- `GET /api/v1/settings` returns them; `lorica-api/openapi.yaml` gains
  them in both settings schemas, under the contract test.
- The dashboard's Network tab gets a "PROXY protocol" section beside
  "Trusted proxies": two mode selects and the CIDR list, with text
  saying the values are node-local, apply to new connections, and are
  not the same thing as trusted proxies (one line on which to use).
- TOML export and import carry the fields (serde defaults, so an older
  export imports with PROXY off).
- The management and automation listeners are not touched: AC #1 names
  the HTTP and HTTPS listeners only.

## Tasks

Lots with hard file allowlists. A Lot touches only its files; two Lots
that share a file are sequential, never parallel, and say so. Every Lot
that runs cargo ends on a tree that passes the gate chain CI runs
(`cargo fmt --all -- --check`, the workspace clippy with `--all-targets
--features lorica/otel -- -D warnings` under `CARGO_BUILD_WARNINGS=deny`,
the CI `cargo test` lines, `cargo audit`), through Docker on Linux. Lot E
runs the frontend gates of `.claude/rules/lorica-frontend.md`. No agent
runs `git checkout`, `git restore` or `git stash`.

**Independent of the stream plane:** every Lot can run before Stories
12.1 to 12.7. Only Lot A matters to them, as the parser Story 12.3
consumes, so it is worth landing early.

Order: Lot 0 first, alone, as its own commit. Then A and C1 in
parallel. B after A (shared files: `FORK.md`, `lorica-core/Cargo.toml`
if A needs it). C2 and E after C1. D after B and C1, and after Story
12.2's Lot D if that Lot is in flight (shared files:
`lorica/src/startup/worker.rs`, `lorica/src/startup/single.rs`). F and G
after D. No Lot edits a crate list, so none conflicts with Story 12.2's
Lot B.

### Lot 0: the `connection_filter` tests in CI - cargo

Allowlist: `.github/workflows/ci.yml` (one `cargo test` line).
Depends on: nothing. Before every other Lot, since Lot B's tests are
`connection_filter` tests and must run in CI from the start.

- [x] Confirm, by reading every `cargo test` line of `ci.yml` and the
      feature lists of the packages each selects, whether any CI run
      builds `lorica-core`'s own tests with `lorica-core/connection_filter`.
      Record the answer and its evidence in the Debug Log.
- [x] If none does: add `lorica-core/connection_filter` to the rustls
      test line (`--features lorica-core/rustls,lorica-core/integration-tests,...`),
      run that exact line in Docker with `CARGO_BUILD_WARNINGS=deny`,
      and confirm the existing `cfg(feature = "connection_filter")`
      tests (`test_connection_filter_inheritance` among them) are listed
      and pass. A test that fails here is a pre-existing defect: stop and
      report it, do not fix it under this commit.
- [x] Commit alone as `fix(ci): ...`, before any fork change.
- [x] If one already does: no change, and the Debug Log says which line.
      (Not the case: none did, see the Debug Log.)

### Lot A: the parser in `lorica-core` - cargo

Allowlist: `lorica-core/src/protocols/proxy_protocol.rs` (new),
`lorica-core/src/protocols/mod.rs` (the `pub mod` line only),
`lorica-core/Cargo.toml` (only if a dev-dependency is missing),
`fuzz/Cargo.toml` (a `lorica-core` path dependency with
`default-features = false`, and the `[[bin]]` entry),
`fuzz/fuzz_targets/fuzz_proxy_protocol.rs` (new),
`.github/workflows/fuzz.yml` (the target matrix),
`docs/security.md` ("Fuzz Testing" list only), `FORK.md` (the parser's
divergence entry only), `Cargo.lock` (only if `fuzz/` keeps one of its
own and it moves).
Depends on: Lot 0.

- [x] The module, marked `Lorica:` at its head, std only, not
      feature-gated: `parse`, `classify_prefix`, `Header`, `Command`,
      `Addresses`, the TLV iterator, `ParseError`, `MAX_HEADER_LEN`,
      `HEADER_READ_TIMEOUT` (D-a), with doc comments and one runnable
      example on `parse`.
- [x] v1 per D-e: both families, `UNKNOWN`, the 107-byte line limit,
      strict spacing and port range, family mismatch refused.
- [x] v2 per D-e: signature, version, command, the four families,
      `STREAM` and `DGRAM`, address-block length checks, TLV structure,
      the 4 KiB bound on the declared length, IPv4-mapped
      canonicalisation.
- [x] `classify_prefix` on every prefix length of both signatures, on
      `GET`, `POST`, `PUT`, `PATCH`, a TLS record and a leading CRLF.
- [x] Tests: vectors for every accepted shape and every `ParseError`;
      a header split at every byte boundary returns `Incomplete` until
      complete and the same `Complete` after; bytes after the header are
      never counted in `consumed`; randomized inputs (seeded `rand` 0.10,
      already a `lorica-core` dependency) never panic. Unit tests live in
      the module and run in the forked-crate CI line.
- [x] Fuzz target `fuzz_proxy_protocol` over `parse` and
      `classify_prefix`, in `fuzz/` beside the existing targets and in
      `fuzz.yml`'s matrix; `docs/security.md` lists it.
- [x] The `FORK.md` divergence entry for the parser (D-k).

### Lot B: the fork, `lorica-core` - cargo

Allowlist: `lorica-core/src/listeners/proxy_protocol.rs` (new),
`lorica-core/src/listeners/l4.rs`, `lorica-core/src/listeners/mod.rs`,
`lorica-core/src/protocols/digest.rs`,
`lorica-core/src/protocols/l4/stream.rs` (only if D-k's condition is
met), `lorica-core/Cargo.toml`, `lorica-core/tests/proxy_protocol.rs`
(new), `FORK.md` (the accept-path divergence entry only),
`docs/backlog.md` (#81 only).
Depends on: Lot 0, A.

- [x] `ProxyProtocolPolicy`, `ProxyProtocolMode`, `ProxyHeaderOutcome`
      and the header read (D-k), the read bounded by
      `HEADER_READ_TIMEOUT` from accept and `MAX_HEADER_LEN`, excess
      rewound.
- [x] Staged accept in `l4.rs` and the stage, policy and filter carried
      to `UninitializedStream` (D-b); `add_endpoint_with_proxy_protocol`.
- [x] `handshake`: header read or sniff before `set_buffer`; the
      deferred `try_accept` on the carried address with its permit; the
      digest swap (D-f).
- [x] `SocketDigest::proxied_from` and the pre-set constructor.
- [x] `Lorica:` markers at every site; the `FORK.md` entry and the #81
      sentence (D-k).
- [x] `lorica-core/Cargo.toml` lists its integration tests as explicit
      `[[test]]` entries: the new file needs one, gated on
      `connection_filter` (and `rustls` for the TLS case).
- [x] Tests (Linux, real sockets): v1 and v2 accepted with the carried
      address in `peer_addr` and `local_addr` and `proxied_from` set;
      `LOCAL` keeps the socket addresses; client bytes in the same
      segment as the header reach the HTTP parser; TLS completes after a
      v2 header and the no-SNI certificate path reads the carried
      destination; untrusted peer with v1 and with v2 closed, without
      header served; `required` without header closed; `optional`
      without header served on the socket address; a header trickled
      past 5 s closed; 4,097 declared bytes closed; a deny list holding
      the carried address rejects the connection; a deny list holding
      only the balancer's address lets a proxied connection through; the
      per-IP permit is charged to the carried address and released on
      close; mode `off`: a PROXY header reaches the HTTP parser as bytes,
      as today; a slow trusted peer does not delay another connection's
      accept.

### Lot C1: the settings - cargo

Allowlist: `lorica-config/src/models/settings.rs`,
`lorica-config/src/models/enums.rs` (`ProxyProtocolMode`),
`lorica-config/src/store/settings.rs`, `lorica-config/src/canonical.rs`
(the node-local arm of the routing destructure only),
`lorica-config/src/connection_filter.rs`, `lorica-config/src/tests.rs`,
`lorica-api/src/settings.rs`, `lorica-api/openapi.yaml`,
`lorica-api/src/tests.rs`.
Depends on: nothing. Parallel with A.

- [x] The three fields and the enum (D-d), load and save arms, an
      unparseable stored value is `ConfigError::Corrupt`.
- [x] Node-local in `canonical.rs`, with no `CanonicalGlobalSettings`
      field.
- [x] `validate_proxy_protocol` beside `validate_cidr_list` (D-d), used
      by the API handler and by import.
- [x] `UpdateSettingsRequest`, `GET` and `PUT /api/v1/settings`,
      `openapi.yaml`.
- [x] Tests: round trip of each field; the defaults; `/0` refused for
      both families; a mode on with an empty list refused, in one
      request and across two; clearing the list while a mode is on
      refused; TOML export and import round trip, and an export without
      the fields imports with PROXY off; the OpenAPI contract test.

### Lot C2: refusal on automation and MCP - cargo

Allowlist: `lorica-automation-policy/src/settings.rs` (doc comment and
a test), `lorica-api/src/automation/write.rs` (tests only),
`lorica-mcp/src/tools.rs` (tests only), `docs/mcp.md` (the family line).
Depends on: C1.

- [x] The three tests and the two doc lines of D-i.

### Lot D: Lorica wiring - cargo

Allowlist: `lorica/src/connection_filter.rs`, `lorica/src/reload.rs`,
`lorica/src/startup/worker.rs` and `lorica/src/startup/single.rs` (the
endpoint registration only), `lorica/src/proxy_wiring/filters.rs`,
`lorica/src/proxy_wiring.rs` (the `trusted_proxies` reads only),
`lorica/src/proxy_wiring/tests.rs`, `lorica-api/src/metrics.rs`.
Depends on: B, C1; after Story 12.2's Lot D on the two startup files.

- [x] `ProxyProtocolGate` in `connection_filter.rs`: the live policy
      behind an `ArcSwap`, one `ProxyProtocolPolicy` view per listener,
      `trusts(listener, addr)` for Story 12.15 (D-l), and the refusal
      log limiter (D-j).
- [x] `commit_prepared_reload` reloads it with the filter; the prepared
      reload carries the three settings.
- [x] `run_worker` and `run_single_process` register both endpoints
      through `add_endpoint_with_proxy_protocol` with their view, always
      (the mode is read live).
- [x] `forwarded_for_is_trusted` (D-g) used by `resolve_client_ip` and
      `check_bot_endpoints`; `is_purge` left on the client address.
- [x] The two counters in `metrics.rs` and `PER_WORKER_COUNTERS` (D-j).
- [x] Tests: XFF ignored on a proxied session whose carried address is
      in `trusted_proxies`; XFF read for a trusted socket peer without
      a carried address; upstream `X-Real-IP` and `X-Forwarded-For` on a
      proxied session; `PURGE` refused for a proxied client behind a
      loopback peer; the gate reflects a reload; the limiter's window and
      suppressed count; the counters aggregate across workers.

### Lot E: dashboard - frontend gates

Allowlist: `lorica-dashboard/frontend/src/components/settings-tabs/NetworkTab.svelte`,
`lorica-dashboard/frontend/src/components/settings-tabs/NetworkTab.test.ts`,
`lorica-dashboard/frontend/src/lib/api.ts`,
`lorica-dashboard/frontend/src/routes/Settings.svelte` (only if the
save payload is built there).
Depends on: C1.

- [x] The section of D-m, with the same CIDR input and error display as
      "Trusted proxies"; the API's 422 messages shown as returned.
- [x] Tests: renders the stored values; sends the three fields; shows a
      refusal.

### Lot F: documentation - no cargo

Allowlist: `docs/security.md`, `docs/security/threat-model.md`,
`docs/cluster.md` (the node-local paragraph), `README.md` (feature list),
`CHANGELOG.md`.
Depends on: D.

- [x] `docs/security.md`: a "Client address from a PROXY header
      (v1.11.0)" section: when to use it rather than `trusted_proxies`,
      the modes, mixed listeners (D-c), the precedence of D-g, what
      changes for `connection_allow_cidrs` (D-h), node-local and how to
      set it on a follower (before enrollment, or in a break-glass
      window; Resolved 2), the counters and log lines.
- [x] `docs/security/threat-model.md`: PROXY-header spoofing (the
      cross-cutting deliverable), the loopback trust of D-l.
- [x] `docs/cluster.md`: the PROXY protocol settings join the node-local
      family.
- [x] `CHANGELOG.md` `[Unreleased]`: Added (PROXY accept on the HTTP
      listeners), Security (spoofing refused and counted).

### Lot G: end-to-end, IV1 to IV3 - Docker e2e

Delivered by Story 12.12 Lot H.

Allowlist: `tests-e2e-docker/test-runner/run-proxy-protocol-smoke.sh`
(new), `tests-e2e-docker/test-runner/proxy_protocol_client.py` (new),
`tests-e2e-docker/test-runner/Dockerfile` (the `COPY` and `chmod`
lines), `tests-e2e-docker/test-runner/run-geoip-smoke.sh` and
`tests-e2e-docker/test-runner/run-tests-workers.sh` (one call each),
`tests-e2e-docker/docker-compose.yml` (only if the geoip profile needs
an environment variable).
Depends on: D.

- [x] A Python client (the runner already ships `python3`; no new
      image, no HAProxy) that opens TCP, writes a v1 or v2 header with a
      chosen source, then speaks HTTP or TLS (`ssl` module) over the
      same socket.
- [x] In the geoip profile (it has the MaxMind test database): with the
      runner's address trusted and HTTPS `required`, a v2 header
      carrying a test-database address of a denied country gets 403 and
      another gets 200; the access-log row shows the carried address;
      the echo backend receives it in `X-Real-IP` and as the last
      `X-Forwarded-For` entry; a per-IP rate limit hit for one carried
      address does not limit another (IV1). A forged `X-Forwarded-For`
      behind the header is logged with the carried address (IV2, second
      half).
- [x] With the runner removed from the trust list, a v1 and a v2 header
      are disconnected and `lorica_proxy_protocol_refused_total{reason="untrusted_peer"}`
      counts both, while a plain request from the same runner is served
      (IV2, first half).
- [x] In the workers profile, the accepted and untrusted cases once
      more, since settings reach workers through the reload RPC.
- [x] IV3: the full suite with PROXY off, untouched profiles.
      *2026-12-02: Story 12.12 Lot O, `12.8-iv3-proxy-off-suite-unchanged`
      PARTIAL as planned: every pre-existing profile passed with PROXY
      accept off, and the review of `git diff v1.10.7 --
      tests-e2e-docker/` found no pre-existing assertion loosened and
      none touching PROXY protocol (12.12's Lot O Completion Notes).*

## Dev Notes

### Where to extend, verified

- Accept loop: `ListenerEndpoint::accept` (`lorica-core/src/listeners/l4.rs`).
- Per-connection path: `TransportStack::accept`,
  `UninitializedStream::handshake` (`lorica-core/src/listeners/mod.rs`),
  spawned by `Service::run_endpoint` (`lorica-core/src/services/listening.rs`)
  under `timeout(Duration::from_secs(60), io.handshake())`.
- Digest: `SocketDigest` (`lorica-core/src/protocols/digest.rs`);
  `GetSocketDigest::set_socket_digest` on the L4 stream; the TLS stream
  delegates (`protocols/tls/rustls/stream.rs`).
- Rewind: `Stream::rewind` and `rewind_read_buf`
  (`lorica-core/src/protocols/l4/stream.rs`).
- Lorica's filter, reload and endpoints: `GlobalConnectionFilter`,
  `commit_prepared_reload`, `run_worker`, `run_single_process`.
- Client IP: `resolve_client_ip` and `check_bot_endpoints`
  (`lorica/src/proxy_wiring/filters.rs`), `is_purge` and
  `upstream_request_filter` (`lorica/src/proxy_wiring.rs`).
- Settings: `GlobalSettings` (`lorica-config/src/models/settings.rs`),
  `store/settings.rs`, the routing destructure in `canonical.rs`,
  `lorica_config::connection_filter::validate_cidr_list`,
  `apply_cidr_list` in `lorica-api/src/settings.rs`.
- Automation surface: `SETTINGS_ALLOWLIST`
  (`lorica-automation-policy/src/settings.rs`), re-exported by
  `lorica-api/src/automation/write.rs`.

### `lorica-stream` on `lorica-core`

Story 12.3 reaches the parser by adding
`lorica-core = { version = "0.1.0", path = "../lorica-core", default-features = false }`
to `lorica-stream`, the form `lorica` and `lorica-proxy` already use.
Checked on this tree, not built:

- **No cycle.** `lorica-core` depends only on forked crates
  (`lorica-runtime`, `lorica-pool`, `lorica-error`, `lorica-timeout`,
  `lorica-http`, optional `lorica-tls`); `lorica-stream` (on the 12.2
  branch: `lorica-config`, `lorica-worker`) is depended on by none of
  them.
- **The right direction.** A product crate depending on the fork is the
  layering every product crate that touches the data plane already
  follows; the fork's manifest is unchanged.
- **No new third-party crate.** `lorica`, which links `lorica-stream`,
  already links `lorica-core`, so the lockfile does not move beyond the
  new edge.
- **Cost:** `lorica-stream` compiles after `lorica-core` and its
  unconditional dependencies (tokio, the HTTP stack), even though it
  uses one std-only module of it. The parser is not feature-gated, so
  `default-features = false` is enough. Story 12.4 may want more of
  `lorica-core` (or of `lorica-tls`) for stream TLS, which this edge
  then already provides.

### Pitfalls

- **Read the header before `set_buffer`.** After it, the read-ahead
  buffer swallows client bytes that `set_buffer_capacity` would later
  drop on a rebuild, and `rewind` is the only safe hand-back (D-b).
- **Do not read the socket peer through the digest you will replace and
  then expect the new cell.** The accept loop initialises
  `peer_addr` on the original digest; the carried address goes into a
  new digest set on the stream, never into the old cell.
- **The deferred filter must keep the RAII contract.** The permit is
  attached to the same `Stream` before the TLS handshake, so a handshake
  failure still releases it on drop.
- **A refused connection is dropped, not answered.** No 400 and no TLS
  alert on a PROXY refusal: the peer is either an attacker or a
  misconfigured balancer, and the counter and log line are the signal.
- **`classify_prefix` must not wait for 12 bytes from a direct client**
  that sent fewer; it decides as soon as the prefix diverges (D-c).
- **Heredocs with apostrophes break the Bash tool** (project memory):
  write test scripts with the Write tool, and keep `.sh` files LF.

### Tests per Lot

Listed in each Lot. Lots 0, A, B and D need Linux and run through the
`run-tests` skill in Docker; Lot G is the e2e suite, run alone on the
machine. NFR1 (mode off costs nothing measurable) is measured by Story
12.12's performance phase, not here.

## Resolved (maintainer, 2026-11-14)

1. **No new crate, and no forked-crate dependency on a product crate.**
   Forked crates sit at `0.1.0` and depend only on forked crates; a
   product-crate dependency would put a `1.x` pin in a fork manifest
   that every release bump must edit, and invert the layering. The
   parser is the additive Lorica-only module
   `lorica-core/src/protocols/proxy_protocol.rs`, with its own `FORK.md`
   divergence line and its fuzz target; Story 12.3 reaches it through
   `lorica-core` and adds the send encoder beside it (D-a, Lot A, Dev
   Notes "`lorica-stream` on `lorica-core`").
2. **Follower writes:** documented (before enrollment, or in a
   break-glass window), no new write path (D-d, Lot F).
3. **No access-log column** for the balancer's address in 1.11.0; it
   stays in `proxied_from` and in the refusal log (D-f).
4. **Upstream `X-Forwarded-For`:** appended, as today, with the
   reasoning in D-g.
5. **The 5 s header timeout** is a constant (D-e).
6. **The CI gap** is Lot 0, its own `fix(ci)` commit with the existing
   tests passing, before any fork change.

## Dev Agent Record

### Debug Log

- **Lot 0, the CI gap was real (read, then run).** Read: of the four
  `cargo test` lines of `ci.yml`, the forked-crate line selects
  `lorica-core`, `lorica-proxy`, `lorica-lb`, `lorica-cache` and the
  other forks with default features, and none of them enables
  `lorica-core/connection_filter` by default (`lorica-proxy` exposes it
  only as its own opt-in `connection_filter` feature); the rustls line
  adds `rustls` and `integration-tests`; `-p lorica --features otel`
  builds `lorica-core` with the feature through `lorica`'s defaults but
  runs `lorica`'s tests. Only the workspace clippy compiled the gated
  tests. Run: the full gate chain on `a3bdcaf3` printed no
  `test_connection_filter` line in any test step. With
  `lorica-core/connection_filter` added to the rustls line, that exact
  line (Docker, `CARGO_BUILD_WARNINGS=deny`) lists and passes
  `listeners::test::test_connection_filter_inheritance`,
  `listeners::l4::test::test_connection_filter_accept` and
  `listeners::l4::test::test_connection_filter_blocks_all` (512
  `lorica-core` unit tests passed, 0 failed). No pre-existing defect
  surfaced.

- **Lot A gates.** On the Lot A tree, through Docker
  (`rust:1-bookworm`, `CARGO_BUILD_WARNINGS=deny`): the full cargo gate
  chain of `ci.yml` (fmt, workspace clippy with `lorica/otel`, the four
  test lines, the rustls line now with `connection_filter`) and
  `cargo audit`, all green. The module's 22 unit tests and its doc test
  run in both forked-crate lines. Fuzz smoke run: `cargo +nightly fuzz run fuzz_proxy_protocol -- -max_total_time=180` on a copy of the tree, 47.9 million inputs in 181 s, no crash and no assertion failure.

- **Lot B gates.** On the Lot B tree, through Docker (`rust:1-bookworm`,
  `CARGO_BUILD_WARNINGS=deny`): the full cargo gate chain of `ci.yml`
  and `cargo audit`, all green. The forked-crate default line builds
  without `connection_filter` and skips `tests/proxy_protocol.rs`
  (its `required-features`); the rustls line runs its 16 cases (5.2 s,
  the timeout case included) beside the 536 `lorica-core` unit tests,
  among them the pre-existing listener tests that pin the default path.

- **Lot C1 gates.** On the Lot C1 tree, the same full chain and
  `cargo audit`, all green, the `lorica-config` doc test of
  `validate_proxy_protocol` and the existing
  `every_cidr_bearing_setting_is_enumerated` and
  `every_global_setting_is_explicitly_routed` included.

- **Lot E gates.** In `node:22` with `CI=true` and `pnpm install
  --frozen-lockfile` on a throwaway `node_modules` volume: `pnpm run
  check` (0 errors, 0 warnings), `pnpm run lint`, `vitest run` (49
  files, 866 tests). No lockfile or `package.json` change.
- **Lot C2 gates.** On the Lot C2 tree, the same full chain and
  `cargo audit`, all green. The first run of the `lorica-api` test
  showed that the MCP tool refuses an undeclared settings key as a
  JSON-RPC invalid-params error (`-32602`), not as a tool result with
  `isError`; the test asserts that.

- **Lot D gates.** On the Lot D tree, the same full chain and
  `cargo audit`, all green, the new `lorica` tests (gate, limiter,
  counters, reload, session-level client address) and
  `proxy_protocol_e2e_test` included.

### Completion Notes

- **Lot 0** (`fix(ci)`): the gap was real; see the Debug Log.
- **Lot A** (`feat(proxy)`): `lorica_core::protocols::proxy_protocol`
  exposes the D-a surface as named: `parse`, `classify_prefix`,
  `Parsed::{Incomplete, Complete { header, consumed }}`,
  `Prefix::{V1, V2, NotProxy, NeedMore}`,
  `Header { version, command, addresses, tlvs }`, `Command`,
  `Addresses::{Unspecified, Tcp, Udp, Unix}`, the `Tlvs` iterator of
  `(u8, &[u8])`, `ParseError::{Malformed, Oversized, Unsupported}` with
  `detail()`, `MAX_HEADER_LEN` and `HEADER_READ_TIMEOUT`. Additions the
  contract did not name, all additive: a `Version` enum for the
  `version` field, the public constants `V1_MAX_LEN`, `V1_SIGNATURE` and
  `V2_SIGNATURE`, `Tlvs::is_empty`, and `Display` plus
  `std::error::Error` on `ParseError`.
- Choices inside D-e, each pinned by a test:
  - The 4 KiB bound is on the whole header (16 fixed bytes plus the
    declared length), and is refused as soon as the fixed 16 bytes are
    read, before the rest arrives.
  - A v2 `LOCAL` header has its whole protocol block discarded, family
    byte included, as the specification asks: no family is refused and
    no TLV is validated or exposed under `LOCAL`. Under `PROXY`, the
    family byte must be one of the seven defined combinations
    (`AF_UNSPEC` with `UNSPEC` transport, or `AF_INET`, `AF_INET6`,
    `AF_UNIX` over `STREAM` or `DGRAM`); any other is `Unsupported`.
  - An address block longer than its family needs is not an error: the
    excess is the TLV area, validated structurally.
  - A v1 line holding a byte outside printable ASCII, or a CR not
    followed by LF, is `Malformed` as soon as that byte arrives, so
    binary garbage does not wait for 107 bytes. Ports are digits only,
    without a sign or a leading zero.
  - A refusal is final: every prefix of an accepted or incomplete input
    is `Incomplete`. The split-at-every-byte test and the fuzz target
    both check it.
- `docs/security.md`, "Fuzz Testing": the list named a
  `fuzz_http_parse` target that does not exist and missed
  `fuzz_ocsp_response`; it now lists the four targets `fuzz/` has, says
  the `fuzz.yml` matrix is what runs, and its example runs the new
  target.
- `fuzz/` keeps no `Cargo.lock` in the repository, so none moved. The
  root `Cargo.lock` did not move either: no dependency was added.
- Not wired anywhere; Lots B and D consume it.
- **Lot B** (`feat(proxy)`): the accept path of D-b, behind the
  existing `connection_filter` feature, as `lorica_core::listeners`
  exports `ProxyProtocolPolicy`, `ProxyProtocolMode` and
  `ProxyHeaderOutcome` (module `listeners::proxy_protocol`), and
  `Listeners::add_endpoint_with_proxy_protocol(l4, tls, policy)`.
  Lot D reaches it through `Service::endpoints()`, which already
  returns the service's `Listeners`; no `Service` method was added.
- **The default path is unchanged.** An endpoint added the upstream way
  carries no policy, and `ListenerEndpoint::accept_staged` then returns
  `accept()` itself with no pending read; `UninitializedStream` with no
  pending read runs `handshake` as before. `accept()` keeps its
  signature and its behaviour: its filter verdict moved, unchanged,
  into `filter_on_socket_peer` and `proxy_protocol::apply_verdict`
  (the latter shared with the deferred filter). Proved by every
  pre-existing listener test passing on both forked-crate lines
  (`test_connection_filter_accept`, `test_connection_filter_blocks_all`,
  `test_connection_filter_inheritance`, `test_listen_tcp`,
  `test_listen_tls`) and by two new end-to-end cases: an endpoint
  without a policy, and one with the mode `Off`, each hand a PROXY
  header to the HTTP parser as bytes, filtered at accept on the socket
  peer, with no outcome recorded.
- Choices inside the contract, each pinned by a test in
  `lorica-core/tests/proxy_protocol.rs`:
  - `ProxyProtocolPolicy::record` takes the outcome, the socket peer and
    a static detail (`None` for an accepted outcome), not the outcome
    alone as D-k sketched: D-j's log line names the peer and the
    parser's detail, and the policy is where Lot D writes it.
  - The staged accept returns `(Stream, Option<PendingProxyHeader>)`
    rather than the `Accepted` enum D-b sketched; the pending read
    carries the stage (`AwaitingHeader` with the peer and the accept
    instant, or `Direct`), the policy and the filter. Same states, one
    fewer type.
  - A refusal, or a rejection by the filter run after the header,
    returns a `RefusedBeforeHandshake` error from `handshake`, which
    `run_endpoint` (`services/listening.rs`) logs at debug level instead
    of as "Downstream handshake error". Without it every
    `untrusted_peer` refusal would write an unthrottled `error` line,
    defeating D-j's limiter, and a deferred filter rejection would be
    louder than the same rejection at accept is today.
  - Under `required`, bytes that do not open with a PROXY signature are
    `missing`; a connection that closes before sending anything is
    `missing` too, and one that closes inside a header `malformed`.
    Under `optional` both the non-PROXY bytes and an immediate close
    are `absent`, then filtered on the socket peer.
  - `ProxiedFrom.local` is read with one `getsockname` per proxied
    connection, when the digest is swapped.
  - `ProxyHeaderOutcome::all()` iterates the enum (strum's `EnumIter`,
    already a `lorica-core` dependency), so Lot D's counter table and
    docs derive from it.
- Two files outside the Lot B allowlist, each one marked line:
  `lorica-core/src/services/listening.rs` (the debug-level refusal arm
  above) and `lorica-core/src/protocols/mod.rs` (`ProxiedFrom` added to
  the `digest` re-export, without which the type `proxied_from()`
  returns could not be named outside the crate). `stream.rs` needed
  nothing: `rewind` is `pub(crate)` and the stage rides on
  `UninitializedStream`.
- **Lot C1** (`feat(config)`): `GlobalSettings` gains
  `proxy_protocol_http`, `proxy_protocol_https`
  (`lorica_config::models::ProxyProtocolMode`, `off` / `required` /
  `optional`, default `off`) and `proxy_protocol_trusted_cidrs` (empty
  by default), stored as key/value rows with no migration. A stored mode
  outside the enum is `ConfigError::Corrupt` rather than read as off. The
  three join the node-local arm of the routing destructure in
  `canonical.rs` and have no `CanonicalGlobalSettings` field.
- `lorica_config::connection_filter::validate_proxy_protocol(http,
  https, trusted_cidrs)` refuses a malformed entry, a `/0` of either
  family (any spelling the parser accepts, `10.0.0.0/0` included), and
  a mode other than off while the list holds no non-blank entry, naming
  the settings. `GlobalSettings::validate_proxy_protocol` applies it to
  a whole document; the management API runs it on the merged result
  (beside `validate_cross_fields`, answering 400) and import runs it
  after `validate_cidr_lists`. The trust list also joins
  `GlobalSettings::cidr_lists`, so every writer that validates address
  lists covers it.
- `PUT /api/v1/settings` takes the three fields (a mode outside the
  enum is refused by serde, before the handler); `GET` returns them as
  part of the settings document. `openapi.yaml` documents them on the
  `PUT` body; the `GET` document is an untyped object there, so it has
  no second schema to extend. They are not in `SETTINGS_ALLOWLIST`, so
  the automation tier and MCP refuse them (Lot C2 adds the tests).
- Two files outside the C1 allowlist, one line each:
  `lorica-config/src/models/mod.rs` (`ProxyProtocolMode` in the
  `enums` re-export, which `enums` being private requires) and
  `lorica-config/src/import.rs` (the `validate_proxy_protocol` call, the
  "used by import" of the task). The node-local list in the
  `CanonicalGlobalSettings` doc comment is left as it was: the Lot
  allowlists the routing destructure only.
- **Lot E** (`feat(ui)`): the Network tab gains a "PROXY protocol"
  subsection after the proxy trust and connection filter rows: two
  selects (`HTTP listener`, `HTTPS listener`, `off` / `required` /
  `optional`) and a "PROXY Protocol Trusted Peers (CIDR)" textarea, one
  entry per line, with the same per-line error display as "Trusted
  Proxies". Its text says the values are node-local (a follower is set
  before enrollment or in a break-glass window), apply to connections
  accepted after the save, and are not trusted proxies, with one line on
  when to use which.
- Client-side, `proxyProtocolError` (exported from the tab's module
  script) mirrors `validate_proxy_protocol`: each entry parses, no `/0`
  of either family, and no mode other than off with an empty list. It
  is a `$derived` over the three fields rather than an input handler,
  since a mode switched on is as much a cause as a list emptied. The
  server stays the authority: its refusal (a `400`, from the merged
  settings, as Lot C1 built it, not the `422` the task sketched) is
  shown as returned through the tab's existing settings error line.
- The save: `proxyProtocolPayload` (same module script) turns the form
  into the three request fields, the list split by line, and
  `Settings.svelte` spreads it into the `PUT /api/v1/settings` body; all
  three always ride, so an emptied list reaches the server as `[]`.
  `api.ts` gains `ProxyProtocolMode` and the fields on the settings read
  and write types.
- The save button stays gated on `isSuperAdmin`, which is false on a
  follower outside a break-glass window, the only time a follower may
  take the node-local write (Resolved 2).
- Not visually checked: no browser here. The Network tab's new
  subsection needs a look in both themes.
- **Lot C2** (`test(mcp)`): three tests, no code. In
  `lorica-automation-policy`, no allowlisted key starts with
  `proxy_protocol_`, so the family stays out under any future name. In
  `lorica-api` (`automation/write/admin_tier_tests.rs`, the admin-tier
  test module of `write.rs`), every `proxy_protocol_*` key of
  `GlobalSettings`, derived by serialising the default document and
  filtering on the prefix, is sent with a value the dashboard accepts to
  `PUT /automation/v1/settings` by a token holding every scope and by
  the admin tier's own, and answers 403 naming the key; every tool of the
  admin tier, taken from the catalogue rather than named, refuses the
  same keys as invalid parameters before the plane is called; neither the
  canonical document nor the three stored fields move, and no
  `settings.*` audit row lands. In `lorica-mcp`, no admin tool's body
  declares a key of the family and a body naming one is refused by
  `call_for`. The family line of `SETTINGS_ALLOWLIST`'s doc comment and
  of `docs/mcp.md` ("What it refuses, by family") names the PROXY
  protocol listener settings beside the trusted proxies.
- The `lorica-api` test lives in `admin_tier_tests.rs`, the file
  `write.rs` declares its admin-tier tests in, rather than in `write.rs`
  itself: the helpers it needs (`an_admin_tier_token`,
  `stored_settings`) are private to that module.
- **Lot D** (`feat(proxy)`): `lorica::connection_filter` gains
  `ProxyProtocolGate` (the two listener modes and the parsed trust list
  behind an `ArcSwap`), `HttpListener` (`http`, `https`, the `listener`
  label), `ProxyProtocolSettings` (the three stored fields as a reload
  carries them) and `RefusalLogLimiter`. The gate is a field of
  `GlobalConnectionFilter` (`proxy_protocol()`), not a separate object:
  every reload path already hands the filter to `commit_prepared_reload`
  (startup, the worker command channel, the two-phase worker RPC, the
  single-process reload loop), so the gate reloads in all of them with
  no signature change. `ProxyProtocolGate::policy(listener)` is the
  `ProxyProtocolPolicy` view an endpoint registers with;
  `ProxyProtocolGate::trusts(listener, addr)` and `mode(listener)` are
  what Story 12.15 reads (D-l). `trusts` is true only while the
  listener's mode is not off, and matches an IPv4-mapped peer as the
  IPv4 address it maps.
- How each AC #5 control receives the carried address: Lot B installs
  it as the socket digest's `peer_addr` before the handshake, so
  `session.client_addr()` returns it. The connection filter and the
  per-IP cap run on it in Lot B's deferred `try_accept`.
  `resolve_client_ip` stamps it in `ctx.client_ip` /
  `ctx.client_ip_addr`, which the access log, WAF and ban list, the
  blocklist, rate limits and flood counters, GeoIP and bot protection
  read; the bot solve path resolves it through the same helper.
  `X-Real-IP` and the entry Lorica appends to `X-Forwarded-For` come
  from `client_addr()` in `upstream_request_filter`, unchanged.
- `forwarded_for_is_trusted(session, config)` in
  `proxy_wiring/filters.rs` is the one rule for reading the client's
  `X-Forwarded-For`, used by `resolve_client_ip` and
  `check_bot_endpoints`: false whenever the session's digest carries
  `proxied_from`, otherwise today's `trusted_proxies` test on the socket
  peer. Its decision is the pure `forwarded_for_trusted_from`, tested
  on its own. `is_purge` is unchanged: it reads `client_addr()`, so it
  now judges the carried client.
- Metrics: `lorica_proxy_protocol_accepted_total{listener, kind}` and
  `lorica_proxy_protocol_refused_total{listener, reason}` in
  `lorica-api/src/metrics.rs`, both in `PER_WORKER_COUNTERS` and the
  resolver. Label values are `ProxyHeaderOutcome::as_str`; a test walks
  `ProxyHeaderOutcome::all()` and checks each outcome lands on exactly
  one counter under its own listener.
- The refusal log: one `warn` line per listener and reason per 10 s
  (`REFUSAL_LOG_WINDOW`), naming the listener, the reason, the socket
  peer and the parser's detail. The first refusal held back in a window
  spawns one task that writes "refusals suppressed" with the count when
  the window closes; a refusal arriving after the window but before that
  task runs carries the count itself, and the task then finds nothing,
  so a count is reported once. Story 12.6 had shipped no limiter, so
  this one is new (D-j).
- Choices inside the contract:
  - `PreparedReload.proxy_protocol` is an `Option`: `None` when the
    settings row could not be read, and the gate then keeps its last
    applied state with a warning, rather than falling back to off as the
    other settings of that function do. Off would turn a `required`
    listener's balancer traffic into bytes the HTTP parser refuses.
  - The runtime skips a `/0` trust entry with a warning, as it skips a
    malformed one. The validators refuse both; a stored list predating
    them must not widen trust to every address.
  - The endpoints are registered with `Service::endpoints()` and
    `ServerAddress::Tcp`, keeping the socket options single-process
    passes (`so_reuseport`) and the TLS settings the worker builds.
- Outside the Lot D allowlist: `lorica/src/proxy_wiring/cert_reload_commit_tests.rs`
  (three `PreparedReload` literals gain `proxy_protocol: None`),
  `lorica/tests/proxy_protocol_e2e_test.rs` (new: a real `LoricaProxy`
  with its HTTP endpoint registered as the startup code does, proving
  live apply from off to `required`, the carried client in `X-Real-IP`,
  `X-Forwarded-For` and the access log with a forged header beside it,
  and an untrusted peer's header disconnected and counted while its
  plain request is served), and `lorica-config/src/canonical.rs` (the
  `CanonicalGlobalSettings` doc comment names the three settings among
  the node-local fields, which Lot C1 could not; its own commit).
  `lorica/src/proxy_wiring.rs` is not edited: `is_purge` and
  `upstream_request_filter` already read `client_addr()`.
- The session-level tests (`proxy_wiring/tests.rs`, module
  `proxy_protocol_client_address`) build a real HTTP/1 session over a
  loopback socket whose digest is the one Lot B installs
  (`SocketDigest::proxied`), so `resolve_client_ip`, `is_purge` and
  `upstream_request_filter` are exercised as the proxy calls them.
- Not run here: the HTTPS listener end to end (Lot B covers the TLS
  path in `lorica-core`; the wiring registers it with the `https` view),
  and the worker-mode reload RPC with a live worker (Lot G).

- Lot F, security, operations and architecture documentation, 2026-11-18: `docs/security.md` "Client address from a PROXY header (v1.11.0)": when to use it rather than `trusted_proxies`, the three settings and modes, mixed listeners (D-c), the precedence of D-g, what changes for `connection_allow_cidrs` (D-h), node-local and how to set it on a follower, the outcome enum named rather than transcribed, the two counters and the rate-limited log. Threat model T12: PROXY-header spoofing on the HTTP listeners and the loopback trust of D-l. `docs/cluster.md`: the PROXY settings join `trusted_proxies` as node-local trust lists, the stream trust list being the replicated exception. The hardening guide gains a PROXY bullet. The other documentation agent of this cycle owns `docs/streams.md`, `README.md` and `CHANGELOG.md`; the items of this Lot in those files are theirs and stay unticked here until they land. Commits `9473b7d6` (security), `c17ff277` (worker), `df122844` (cluster), `619b55bb` (mcp), `5e4d0d69` (security, `stream_listen_socket_cap`).

- **Lot F, the `CHANGELOG.md` part (2026-11-18).** `[Unreleased]`: Added (PROXY protocol on the HTTP and HTTPS listeners, its settings and counters) and Security (a PROXY header believed only from the listed peers, shared with the stream entry). `docs/streams.md` points at `docs/security.md` for the HTTP listeners. `docs/security.md`, the threat model and `docs/cluster.md` the other documentation pass of this cycle covered (commit `11b46697` and those it names); with this, every box of Lot F is ticked.

## File List

- `.github/workflows/ci.yml` (Lot 0: the rustls test line and its comment)
- `lorica-core/src/protocols/proxy_protocol.rs` (Lot A, new)
- `lorica-core/src/protocols/mod.rs` (Lot A: the `pub mod` line)
- `fuzz/Cargo.toml` (Lot A: the `lorica-core` dependency and the target)
- `fuzz/fuzz_targets/fuzz_proxy_protocol.rs` (Lot A, new)
- `.github/workflows/fuzz.yml` (Lot A: the target matrix)
- `docs/security.md` (Lot A: the "Fuzz Testing" list)
- `FORK.md` (Lot A: the parser's divergence entry)
- `lorica-core/src/listeners/proxy_protocol.rs` (Lot B, new)
- `lorica-core/src/listeners/l4.rs` (Lot B: the staged accept)
- `lorica-core/src/listeners/mod.rs` (Lot B: the policy, the pending read in `handshake`, `add_endpoint_with_proxy_protocol`)
- `lorica-core/src/protocols/digest.rs` (Lot B: `ProxiedFrom`, `SocketDigest::proxied`, `proxied_from`)
- `lorica-core/src/protocols/mod.rs` (Lot B: `ProxiedFrom` in the `digest` re-export)
- `lorica-core/src/services/listening.rs` (Lot B: a refusal logged at debug level)
- `lorica-core/Cargo.toml` (Lot B: the `proxy_protocol` `[[test]]` entry)
- `lorica-core/tests/proxy_protocol.rs` (Lot B, new)
- `FORK.md` (Lot B: the accept-path divergence entry)
- `docs/backlog.md` (Lot B: the #81 sentence)
- `lorica-config/src/models/enums.rs` (Lot C1: `ProxyProtocolMode`)
- `lorica-config/src/models/mod.rs` (Lot C1: the re-export)
- `lorica-config/src/models/settings.rs` (Lot C1: the three fields, `cidr_lists`, `validate_proxy_protocol`)
- `lorica-config/src/store/settings.rs` (Lot C1: load and save arms)
- `lorica-config/src/canonical.rs` (Lot C1: three lines in the node-local arm)
- `lorica-config/src/connection_filter.rs` (Lot C1: `validate_proxy_protocol` and its tests)
- `lorica-config/src/import.rs` (Lot C1: the validator call)
- `lorica-config/src/tests.rs` (Lot C1)
- `lorica-api/src/settings.rs` (Lot C1: `UpdateSettingsRequest`, the handler)
- `lorica-api/openapi.yaml` (Lot C1: the `PUT /api/v1/settings` body)
- `lorica-api/src/tests.rs` (Lot C1)
- `lorica-dashboard/frontend/src/components/settings-tabs/NetworkTab.svelte`, `lorica-dashboard/frontend/src/components/settings-tabs/NetworkTab.test.ts` (Lot E: the PROXY protocol section, its validation and payload)
- `lorica-dashboard/frontend/src/lib/api.ts` (Lot E: `ProxyProtocolMode`, the three settings fields)
- `lorica-dashboard/frontend/src/routes/Settings.svelte` (Lot E: the form fields and the save payload)
- `lorica-automation-policy/src/settings.rs` (Lot C2: the family line and a test)
- `lorica-api/src/automation/write/admin_tier_tests.rs` (Lot C2: a test)
- `lorica-mcp/src/tools.rs` (Lot C2: a test)
- `docs/mcp.md` (Lot C2: the family line)
- `lorica/src/connection_filter.rs` (Lot D: `ProxyProtocolGate`, `HttpListener`, `ProxyProtocolSettings`, `RefusalLogLimiter`, tests)
- `lorica/src/reload.rs` (Lot D: the prepared reload carries the settings, the commit reloads the gate, tests)
- `lorica/src/startup/worker.rs` (Lot D: endpoint registration)
- `lorica/src/startup/single.rs` (Lot D: endpoint registration)
- `lorica/src/proxy_wiring/filters.rs` (Lot D: `forwarded_for_is_trusted`, its two callers)
- `lorica/src/proxy_wiring/tests.rs` (Lot D: module `proxy_protocol_client_address`)
- `lorica/src/proxy_wiring/cert_reload_commit_tests.rs` (Lot D: `PreparedReload` literals)
- `lorica/tests/proxy_protocol_e2e_test.rs` (Lot D, new)
- `lorica-api/src/metrics.rs` (Lot D: the two counters, `PER_WORKER_COUNTERS`, tests)
- `lorica-config/src/canonical.rs` (the `CanonicalGlobalSettings` doc comment)
- `docs/security.md`, `docs/security/threat-model.md`, `docs/cluster.md`, `docs/security/hardening-guide.md` (Lot F, all but README and CHANGELOG)
- `CHANGELOG.md` (Lot F, the CHANGELOG part)

## Change Log

| Date | Version | Description | Author |
|------|---------|-------------|--------|
| 2026-11-14 | 0.1 | Story drafted from the Epic 12 PRD. Status Draft. | Romain G. |
| 2026-11-14 | 0.2 | Maintainer answers folded in: the parser moves into `lorica-core` as an additive module (no new crate), Lot 0 for the CI feature gap, `X-Forwarded-For` reasoning stated, open questions resolved. Status Draft. | Romain G. |
| 2026-11-14 | 0.3 | Lot 0: the rustls test line of CI enables `lorica-core/connection_filter`, so the gated listener tests run. Status InProgress. | Romain G. |
| 2026-11-14 | 0.4 | Lot A: the PROXY protocol parser in `lorica-core`, its fuzz target and its `FORK.md` entry. Status InProgress. | Romain G. |
| 2026-11-14 | 0.5 | Lot B: PROXY protocol accept in the forked listener, the reordered connection filter, `SocketDigest::proxied_from`, the `FORK.md` entry and the #81 sentence. Status InProgress. | Romain G. |
| 2026-11-14 | 0.6 | Lot C1: the three node-local PROXY protocol settings, their validation at the API and at import, the OpenAPI entry. Status InProgress. | Romain G. |
| 2026-11-14 | 0.7 | Lot E: the PROXY protocol section of the dashboard's Network tab, the server's rules mirrored client-side, the three fields in the settings save. Status InProgress. | Romain G. |
| 2026-11-14 | 0.8 | Lot C2: the PROXY protocol settings refused on the automation plane and by the MCP tools, by test, and named in the refused family. Status InProgress. | Romain G. |
| 2026-11-15 | 0.9 | Lot D: PROXY accept wired on the HTTP and HTTPS listeners through a live gate on the connection filter, one `X-Forwarded-For` trust rule, the two per-worker counters and the rate-limited refusal log. Status InProgress. | Romain G. |
| 2026-11-18 | 0.10 | Lot F, all but `README.md` and `CHANGELOG.md`: the PROXY header section of `docs/security.md`, PROXY-header spoofing and loopback trust in the threat model, the node-local family in `docs/cluster.md`. | Romain G. |
| 2026-11-18 | 0.11 | Lot F, the CHANGELOG part: Added and Security entries for PROXY accept on the HTTP listeners; with the other documentation pass's boxes, every box of the Lot is ticked. Status InProgress. | Romain G. |
| 2026-11-24 | 0.12 | Phase 1 audit lot E, finding C19: a direct client's signature sniff is bounded by `HEADER_READ_TIMEOUT` and serves the client on expiry (dated note under D-c). | Romain G. |
| 2026-12-02 | 0.13 | Story 12.12 Lot O, the release run: `12.8-iv1-proxy-v2-https-real-client` PASS in `geoip`, `12.8-iv2-untrusted-and-forged-xff` PASS in `geoip` and `workers`, `12.8-iv3-proxy-off-suite-unchanged` PARTIAL as planned with 12.12's review of `git diff v1.10.7` (no pre-existing assertion loosened, none touching PROXY protocol); Lot G's IV3 box ticked. Every Lot done. Status Review. | Romain G. |
