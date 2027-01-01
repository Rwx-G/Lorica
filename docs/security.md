# Lorica Security Documentation

## Threat Model

The threat model lives in [docs/security/threat-model.md](security/threat-model.md):
assets, trust boundaries, and the threat categories T1 to T12 with one
mitigation table each (network, application, management API, data at rest,
supply chain, cluster plane, operational, automation plane and request
capture, the management MCP server, the AD CS authority, active health
checks that send bytes, and stream listeners with the PROXY protocol),
followed by the residual risks. It is one document rather than a
summary here and a copy there, because the copy that used to sit in this
section stopped being true two releases before anyone noticed.

### Known Limitations

- **WAF body scan is bounded.** The WAF engine inspects the URI path, query string, selected headers AND the first `waf_body_scan_max_bytes` of an inspectable request body (per route since v1.8.0, 1 MiB when unset; path-traversal and protocol-violation rules are excluded from body scanning to limit false positives - see v1.1.0 changelog). Bodies exceeding the scan window are handled per the route's `waf_mode` (v1.5.2 audit H-2) : Blocking mode returns `413 Payload Too Large` ; Detection mode emits a `BodyTruncated` WAF event, increments `lorica_waf_events_total{category="protocol_violation",action="detected"}`, and lets the request through with a partial scan of the window. Backend applications remain responsible for input validation past the window. See [WAF body inspection](#waf-body-inspection-v172-v180).
- **HTTP-01 ACME challenge** requires port 80 reachable from Internet. Not suitable for NAT/internal deployments: use DNS-01 there (automated through a configured DNS provider, or manual).
- **HTTPS listener** requires the operator to bind port 443 at boot ; the listener itself is up before any cert is loaded. Certificate add / update / delete + ACME issuance (HTTP-01 / DNS-01 / DNS-01 manual) + ACME auto-renewal hot-reload into the running process across both single-process and multi-worker modes (v1.5.2 fix). A new cert becomes serveable as soon as at least one route's `certificate_id` references it - the resolver filters by route-reference to avoid loading orphan certs. Same window exists for cert removal. Port-level changes (`http_port` / `https_port`) still require a restart - those re-bind the TCP listener.

## Hardening Guide

### systemd (production deployment)

The provided `dist/lorica.service` includes:
- `NoNewPrivileges=yes` - prevents privilege escalation
- `ProtectSystem=strict` - read-only filesystem except data directory
- `ProtectHome=yes` - no access to home directories
- `PrivateTmp=yes` - isolated /tmp
- `MemoryDenyWriteExecute=yes` - W^X enforcement
- `SystemCallFilter=@system-service` - syscall allowlist
- `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` - only port binding capability
- `RestrictNamespaces=yes` - no namespace creation
- `UMask=0077` - restrictive file permissions

The unit also carries `Type=notify` + `NotifyAccess=all` + `KillMode=mixed`
+ `TimeoutStopSec=90` for the zero-downtime hot binary upgrade. Upgrade
uploads are gated on an operator-managed Ed25519 signature; see
[hot-upgrade.md](hot-upgrade.md) and
[installation.md](installation.md#hot-binary-upgrade). Since 1.11.0 a stop
drains for `worker_drain_timeout_s` and extends systemd's stop timeout while
it does, so `TimeoutStopSec` no longer has to exceed the drain.

Since 1.12.0 every Lorica process also installs a seccomp filter of its
own, which refuses raw and packet sockets, io_uring and the socket
options that bypass routing, and a transparent TCP stream needs
`CAP_NET_RAW`, which only an opt-in drop-in grants
([hardening guide](security/hardening-guide.md#transparent-streams-the-capability-drop-in)).

### Network
- Management API binds to **localhost only** (127.0.0.1)
- Use socat or SSH tunnel for remote administration
- Proxy ports (80/443) are the only externally exposed services by default.
  Since 1.11.0 every stream an operator creates opens one more port, or a
  range of them, on the nodes it targets ([streams.md](streams.md)); review a
  stream as a firewall change ([hardening guide](security/hardening-guide.md#stream-listeners-v1110))

### Access control (RBAC, v1.6.0)

Multi-user role-based access control on the management API and
dashboard (Story 8.3):

- Three roles: `super_admin` (everything, including user management,
  settings writes, config import, and binary upgrades), `operator`
  (full CRUD on the traffic plane: routes, backends, certificates,
  WAF, SLA, probes, load tests, cache, bans; read-only settings),
  `viewer` (read-only; certificate downloads and config export are
  blocked, and stored secrets are masked in every response).
- **What a Viewer reads masked since 1.12.1.** The values that can carry
  a credential read as `[redacted]`: a route's proxy header values,
  header rule values and forward-auth address (userinfo and query), the
  query values of a backend's or an SLA probe's path, a load test's
  request header values, body and URL (userinfo and query), and any URL
  quoted by a probe error or an alert of the notification history. The
  first Viewer accounts (1.6.0) to 1.12.0 read them whole: rotate a
  credential stored there if a Viewer account was held by someone who
  must not have it. A write that sends the mask back is refused, so it
  is never stored.
- **An Operator's config export lists no account (since 1.12.1).**
  `POST /api/v1/config/export` writes the `[[users]]` rows, password
  hashes redacted, for a SuperAdmin only, as `/api/v1/users` answers
  only one. An import of a file without them leaves the accounts as they
  are; one that carries them is held to the username rule of the users
  page and refuses a password hash that is not an Argon2 string.
- Authorization is a single fail-closed policy middleware
  (`lorica-api/src/middleware/authorize.rs`): any state-mutating
  method requires Operator minimum by default, so a future endpoint
  cannot accidentally ship Viewer-mutable.
- Sessions carry the role at login; any role change, disable, or
  admin password reset invalidates every session of the target user
  immediately (no stale-privilege window). A login or a password change
  that crosses one of them opens its session on the account as it is
  then: none on a disabled account, one with the new role on a demoted
  one.
- **The session cookie is `__Host-lorica_session` (since 1.11.1)**,
  `HttpOnly; Secure; SameSite=Strict; Path=/`. A browser stores a
  `__Host-` cookie only when it is `Secure`, has `Path=/` and no
  `Domain`, so no other host of the site (a sibling subdomain, a page
  served over plain HTTP) can set or overwrite the session cookie. The
  management listener terminates TLS on every connection and has no
  plain-HTTP mode, so the `Secure` cookie always reaches the browser.
- **The database holds no usable session (since 1.11.1).** The
  `sessions` table stores the SHA-256 of each session id, never the id
  the cookie carries, and every lookup hashes the cookie it is given,
  so a backup or a copy of `lorica.db` opens no session. A session
  stored before 1.11.1 is keyed by its raw id, which no cookie hashes
  to, so the upgrade signs every user out once; those rows are purged
  as they expire.
- Login rejects disabled accounts with the same generic message and
  post-verification timing as a wrong password (no account
  enumeration oracle).
- **Login attempts are limited per address and username (since
  1.12.1)**, under a looser ceiling per address over every username
  (`LOGIN_MAX` and `LOGIN_ADDRESS_MAX` in
  `lorica-api/src/middleware/rate_limit.rs`). The listener binds
  loopback, so behind an SSH tunnel or a proxied dashboard every
  operator has the same address: before, a few wrong passwords from any
  of them kept all of them out for a minute. What remains: someone who
  can reach the login page and knows a username can hold that one
  account's login for as long as they keep trying, or every login by
  exceeding the address ceiling. Restrict the dashboard route to the
  management network. The other management budgets belong to the signed-in
  account.
- **The forced password change is enforced by the server (since
  1.11.0).** After the first run or an admin reset, a session that
  owes a password change reaches the password change
  (`PUT /api/v1/auth/password`), `/auth/me` and logout, and nothing
  else: every other call answers `403` with `error.code`
  `password_change_required`, whatever client holds the session.
  Before 1.11.0 only the dashboard's change screen stood in the way,
  and reloading the page walked past it. Every role can change its own
  password from the dashboard's sidebar; a wrong current password is a
  `400` and does not end the session.
- **Background polling does not renew a session (since 1.11.0).** A
  request the dashboard makes more than 10 s after the operator's last
  click or key press carries `X-Lorica-Background: 1` and leaves the
  30-minute idle timeout running, so an unattended tab signs out.
- **Every session ends 12 hours after its login (since 1.11.1)**,
  however active it is, the break-glass SuperAdmin's included. Before,
  a session in use slid its idle expiry forever. The lifetime is a
  constant (`SESSION_ABSOLUTE_LIFETIME_HOURS` in
  `lorica-api/src/middleware/auth.rs`), as the idle timeout is.
- Password policy on set/change: minimum 14 characters plus
  upper/lower/digit/symbol classes by default; Argon2id (19 MiB, t=2)
  for storage. A SuperAdmin tunes it with `password_min_length` and
  `password_require_complexity` on `PUT /api/v1/settings` (since
  1.11.0; before that only a config import could). The accepted range
  of the minimum is published by `GET /api/v1/settings/schema` and an
  import is held to the same range. The policy replicates to every node
  of a fleet, and applies to the next password set, never to a stored
  hash.
- Migration details: [migrations/v1.6.0-rbac.md](migrations/v1.6.0-rbac.md).

### Tamper-evident admin audit log (v1.6.0)

Every state-mutating management-API call is recorded in a dedicated
`audit_log` table (Story 8.9):

- Each row carries `{operator_username, operator_role, action,
  target_type, target_id, before/after payload SHA-256 hashes, ip,
  user_agent}` plus a hash chain. The payloads themselves are never
  stored - only their hashes - so no secret material lands in the
  audit trail by construction.
- **Hash chain**: `chain_hash = SHA-256(prev_chain_hash ||
  length-prefixed row fields)`, genesis row anchors on 32 zero bytes.
  `GET /api/v1/audit/verify` (SuperAdmin only) walks the chain from
  genesis and returns the earliest row where recomputation diverges,
  localising any tampering (a modified field, or a deleted middle row
  breaking its successor's `prev_chain_hash`).
- `GET /api/v1/audit` (Operator+) lists entries with operator /
  action-prefix / date-range filters; the dashboard Security tab
  renders them with a chain-status column and a verify button.
- Emission is fail-open: an audit-write failure logs an error but
  never fails the underlying mutation (availability over
  auditability; the chain covers integrity, not liveness). Events are
  also emitted on the `lorica::audit` tracing target and attach to the
  request span, so OTel users can pivot from a trace to its audit
  footprint.
- **Retention** is day-based (`audit_log_retention_days`, default 90;
  `0` = keep forever) and chain-safe: before truncating, the earliest
  surviving row's `prev_chain_hash` is stored as a "retention seal" in
  `audit_log_meta`, which `verify` treats as the new genesis so the
  surviving suffix still verifies. On a control plane it applies to
  every follower's fanned-in chain too, by arrival time, and to the
  per-node fan-in backup, so no audit row outlives the setting.
- **Fan-in ceiling** (control plane, v1.9.3): each follower's chain is
  capped per node, and the first rows ever cut from it are moved into
  a per-node backup rather than deleted, up to the same ceiling, so a
  compromised follower cannot evict its pre-compromise record by
  flooding. Every cut is recorded in the control plane's own chain
  (`cluster.audit.cap_cut`), and verify checks the backup. See
  [cluster.md, "Audit rows are never shed"](cluster.md#audit-rows-are-never-shed).

### Resource-exhaustion caps (v1.6.0)

Story 8.9 hardening knobs, all live-reloadable via settings:

- **Per-source-IP TCP connection cap** (`connection_limits_per_ip`,
  default off): connections beyond the cap for one source IP are
  refused at `accept()`, before the TLS handshake, so a single IP
  cannot exhaust `max_global_connections`. The cap is enforced per
  worker process (effective ceiling `value x workers` in multi-worker
  mode); refusals surface on `lorica_per_ip_connection_refused_total`.
- **Bot-challenge stash caps** (`bot_stash_max_entries` default 10000,
  `bot_stash_per_prefix_max` default 100 per /24 IPv4 or /48 IPv6):
  over-cap challenge issuance is REFUSED with `503 Retry-After: 30`
  instead of evicting legitimate pending challenges, so captcha
  flooding cannot OOM the process or displace honest users. Since
  v1.12.1 both caps are looked at before a captcha image is drawn, so a
  refused request costs no drawing, and the IPv6 cap counts the /48 as
  written here; it counted each /64 of it apart before.
- **Per-route mirror concurrency** (`mirror_max_concurrent_per_route`
  default 32, `mirror_max_concurrent_global` default 4096): shadow /
  mirror sub-requests use a per-route semaphore plus a coarse global
  net, so one slow shadow target cannot starve every other route's
  mirrors. Both are sized from the settings and resized on reload: a
  change applies to the next mirror without a restart, and a mirror
  already in flight keeps its slot, so a lower value takes full effect
  within one mirror timeout. Both are held per process, so under
  `--workers` each worker has its own. Before v1.11.2 the global net
  was fixed at 4096 whatever `mirror_max_concurrent_global` said.
  Since v1.11.0 a mirror copy is set up only after every
  stage that can refuse the request on security grounds, the WAF
  included, so a shadow backend never sees a request the primary was
  protected from. Before v1.11.0 it was set up right after backend
  selection, ahead of the IP lists, Basic auth and the WAF.
  Since v1.12.1 the copy also carries what the primary is told about the
  request under the same names: the client address, the scheme, the
  identity the auth service returned and the route's `proxy_headers`,
  never what the client wrote there (next section but one).

### Who may try a password, and how often (v1.12.1)

A route's IP lists and its GeoIP list are applied before Basic auth,
`return_status` and `redirect_to`, so an address they refuse gets a 403
and neither a password to try nor the route's own answer. Two requests
stay outside them: an ACME challenge, and `/robots.txt` on a route that
serves the AI-crawler one and has no Basic auth.

On a route with Basic auth:

- **The password is verified whatever the username**, so the time an
  answer takes does not tell a known username from an unknown one.
- **Failed attempts are limited per client address** (per /64 for IPv6),
  over every route together: `BASIC_AUTH_MAX_FAILURES` within a sliding
  `BASIC_AUTH_FAILURE_WINDOW`. Past it the answer is 429 with a
  `Retry-After`, and the password is not verified. A request without
  credentials is a plain 401 and does not count.
- **Verifications running at once are bounded**
  (`BASIC_AUTH_MAX_VERIFICATIONS`), since each costs a thread and the
  memory of the hash. An attempt that finds none free within
  `BASIC_AUTH_VERIFICATION_WAIT` is answered 429.
- **A credential verified lately is accepted ahead of both**, for
  `BASIC_AUTH_CREDENTIAL_TTL`: a signed-in user is not locked out by
  someone guessing from the same address.

The constants are in `lorica/src/proxy_wiring/basic_auth.rs`. The counts
are kept per process, so under `--workers` each worker has its own.

### Headers a backend can believe (v1.12.1)

Lorica sets or removes a number of request headers on the way to a
backend: `Host`, `X-Real-IP`, the `X-Forwarded-*` it writes, the
verified-crawler pair, the route's forward-auth `response_headers`, its
`proxy_headers` and its `proxy_headers_remove`. A backend that exposes
headers as CGI-style variables (PHP, WSGI, Rack) reads `Remote_User` and
`Remote-User` as one, so a client header spelled with `_` for a `-` of
one of these names is dropped, for the primary and for a mirror. Any
other header with an underscore is forwarded as sent.

### Route access controls refuse what they cannot enforce (v1.11.0)

A route's access controls are refused on write when they would be
stored but not enforced, rather than read leniently:

- **Basic auth.** A `basic_auth_username` without a password is refused
  (`400`, "basic_auth_password is required when basic_auth_username is
  set"). Before 1.11.0 such a route was stored and shown as protected
  while the proxy enforced nothing. Clear the username to turn Basic
  auth off. A route stored that way before 1.11.0 is not rewritten, and
  an edit that does not touch Basic auth still passes on it, so it
  still enforces nothing: give it a password or clear its username.
- **IP lists.** Every entry of `ip_allowlist` and `ip_denylist` must
  parse as an address or a CIDR, or the write is refused (`400`, naming
  the list). Before 1.11.0 a mistyped entry was dropped, which on a
  deny list admitted the very client it named.

### Client address from a PROXY header (v1.11.0)

Behind a layer-4 load balancer (a cloud NLB, HAProxy in `mode tcp`, a
Lorica stream), every connection reaches Lorica from the balancer's
address. The HTTP and HTTPS listeners can take the real client address
from a PROXY protocol header (v1 or v2) the balancer writes at the start
of each connection, so that access logs, WAF and bot verdicts, rate
limits, GeoIP, the connection filter and the per-IP connection cap all
see the client rather than the balancer, and so does the
`X-Forwarded-For` Lorica sends upstream.

**PROXY header or `trusted_proxies`.** They answer the same question at
two different layers. `trusted_proxies` trusts an HTTP proxy's
`X-Forwarded-For` header, read once the request is parsed; that works
only for a proxy that terminates HTTP. A layer-4 balancer forwards
bytes and cannot write a header into an HTTPS request it never
decrypts: use the PROXY header there. Use `trusted_proxies` behind an
HTTP proxy or a CDN.

**Settings** (Settings, Network tab, "PROXY protocol"; management API
`PUT /api/v1/settings`):

| Setting | Values | Default |
|---|---|---|
| `proxy_protocol_http` | `off`, `required`, `optional` | `off` |
| `proxy_protocol_https` | `off`, `required`, `optional` | `off` |
| `proxy_protocol_trusted_cidrs` | CIDRs; a bare IP is a host prefix | empty |

- `required`: a peer in the trust list must send a header, or its
  connection is closed. `optional`: a peer in the trust list may send
  none (a balancer's health check that sends no header), and is then
  served on its own socket address. HTTP and HTTPS are set apart
  because one balancer commonly fronts 443 only while 80 stays direct.
- A mode other than `off` with an empty trust list is refused, and so
  are `0.0.0.0/0` and `::/0`: trusting every address is no trust check.
- A change applies to connections accepted after it, with no restart.

**Mixed listeners: direct clients keep working.** A listener with PROXY
on still serves peers outside the trust list, as direct clients whose
address is their socket address. What they may not do is send a PROXY
header: the first bytes of a direct connection are classified before
the TLS handshake or the HTTP parser sees them, and a v1 or v2 signature
closes the connection, counted as `untrusted_peer`. A real client is
decided on its first byte or within a few more, inside the handshake
timeout every direct client already has.

**Precedence: no stacking.** On a connection whose client address came
from a PROXY header, the client's `X-Forwarded-For` is never read,
whatever `trusted_proxies` holds, even when the carried address is
itself in `trusted_proxies`, and neither is its `X-Forwarded-Proto`: the
scheme of such a connection is the one Lorica sees, `https` when it
terminated TLS and `http` otherwise. A trusted peer whose header carried no
address (`LOCAL`, `UNKNOWN`) or that sent none under `optional` is a
direct connection from that peer and follows the `trusted_proxies` rule
on its socket address, as before. The two lists may overlap; nothing
refuses it. Upstream, `X-Real-IP` is the client address and Lorica
appends it to whatever `X-Forwarded-For` the client sent, exactly as for
a direct connection, so a backend that reads the rightmost entry gets
the same guarantee with or without a balancer in front.

**Behind a balancer that terminates TLS.** A balancer that decrypts
HTTPS, then sends a PROXY header and plain HTTP to Lorica's HTTP
listener, produces connections Lorica sees as `http`. Lorica does not
read the balancer's `X-Forwarded-Proto`, by the precedence rule above,
nor the TLS flag of a PROXY v2 header (`PP2_TYPE_SSL`), which any peer
in the trust list could set. On such a listener a route with
`force_https` redirects every request to `https://` and the browser
loops, and backends receive `X-Forwarded-Proto: http`. Pick one of:

- TLS passthrough (recommended): the balancer forwards the encrypted
  bytes with the PROXY header to Lorica's HTTPS listener, and Lorica
  terminates TLS. The scheme is `https`, the client address comes from
  the header, and the certificate, mTLS and SNI routing stay Lorica's.
- A balancer that terminates TLS and speaks HTTP: leave PROXY `off` on
  that listener and list the balancer in `trusted_proxies`. Its
  `X-Forwarded-For` and `X-Forwarded-Proto` are then believed, under the
  rules of "The client address (v1.10.10)" below.
- Keep the PROXY header with TLS terminated at the balancer only for
  routes without `force_https` whose backends do not depend on the
  scheme.

**What changes for `connection_allow_cidrs`.** For a trusted peer, the
global connection filter and the per-IP connection cap run on the
carried client address, after the header, and the balancer itself is
not filtered: the trust list is its gate. A node in allowlist mode does
not need the balancer in `connection_allow_cidrs`, and does need the
real clients there. Turning PROXY on therefore changes what that list is
matched against; review it in the same change.

**Bounds.** The header is read only from a trusted peer, at most 4,096
bytes, complete within 5 s of accept (constants of
`lorica-core/src/protocols/proxy_protocol.rs`, shared with the stream
listeners). A v2 header's TLVs are checked for structure and otherwise
ignored, and an IPv4-mapped carried address is read as IPv4. The
balancer's own address is not in the access log; it appears in the
refusal log.

**Node-local, on purpose.** The three settings never replicate, like
`trusted_proxies`: a replicated trust list would let one control-plane
compromise make every edge trust forged addresses from a network of
the attacker's choosing. Set them on each node. On a follower, whose
local writes are refused, set them before enrollment or inside a
break-glass window ([cluster.md](cluster.md#follower-read-only-and-break-glass)).
They are refused on every automation and MCP surface: they are not on
the admin tier's settings allowlist, and a test keeps every
`proxy_protocol_` key off it.

**Watching it.** Every header read ends in one outcome of the closed
`ProxyHeaderOutcome` enum (`lorica-core/src/listeners/proxy_protocol.rs`):
an accepted one (a v1 or v2 header with an address, a header with none,
no header under `optional`) or a refusal (a header from an untrusted
peer, none under `required`, malformed, oversized, unsupported, or too
late). They are counted per listener (`http`, `https`) on
`lorica_proxy_protocol_accepted_total{listener,kind}` and
`lorica_proxy_protocol_refused_total{listener,reason}`, summed across
workers. A refusal also writes a `warn` line with the listener, the
reason, the socket peer and the parser's detail, at most one per
listener and reason every 10 s, then one line counting what the window
held back, so a spoofing attempt cannot set the log's write rate. A
rising `untrusted_peer` count is someone sending headers from outside
the trust list.

**Loopback.** Never trusted by default. Putting `127.0.0.1/32` or
`::1/128` in the trust list lets any local process present any client
address to that listener; do it only for the 443 hairpin of a stream in
front of Lorica's own HTTPS listener, with that listener in `optional`
so local tools that send no header keep working as the loopback client
they are. Since 1.12.0 each node checks that trust for every stream that
hairpins to it, at bind and at every connect
([streams.md](streams.md#the-https-hairpin)). The hairpin backend always
receives a PROXY v2 header, whatever the stream's `proxy_protocol_send`,
and leaves from the node's own loopback (a stream with
`source_addresses` or `transparent` cannot hairpin), so the address to
trust is that loopback and nothing wider.

Streams have a PROXY accept of their own, per stream and replicated with
it, with no `optional` mode and never on UDP; [streams.md](streams.md)
describes it.

### Request authority validation

Lorica routes, matches WAF rules, and applies per-route IP lists and
Basic-auth on one value: the request's authority. A request that
carries two of them is refused rather than resolved, because any
resolution rule the proxy picks can differ from the one the upstream
picks, and the gap between the two is a policy bypass.

Refused on HTTP/1 and HTTP/2 alike:

- more than one `Host` header field (RFC 9112 section 3.2);
- userinfo in `Host` or in the URI authority, for example
  `Host: evil.example@target.example`. `http::Uri::host` strips
  userinfo, so a check comparing raw bytes and a router parsing the
  authority disagree about which host this is;
- a `Host` that differs from the URI authority (`:authority` on
  HTTP/2). This is stricter than RFC 9112 section 3.2.2, which says to
  replace the conflicting `Host`.

HTTP/2 additionally answers 400 to a stream that carries neither
`:authority` nor `Host`, and keeps its per-connection budget for
malformed streams: a client that sends enough of them has the
connection torn down rather than the rejections running unbounded.

An absolute-form request target (`GET http://host/path HTTP/1.1`) is
refused earlier still, when the request header is parsed, so it never
reaches routing. Legitimate clients do not send one to a reverse proxy.

The authority that passes is looked up in one form (v1.10.2): without
its port, an IPv6 literal keeping its brackets (`[2001:db8::1]:8443` is
`[2001:db8::1]`), ASCII letters lowercased and one trailing dot dropped
(`route_selection::canonical_hostname` in `lorica-config`), the form
route names are stored in. `Host: App.Example.COM.` therefore reaches
the route `app.example.com` and its controls rather than a wildcard or
the catch-all. Since v1.10.5 an IPv6 literal is also written in its
RFC 5952 spelling on both sides, so a route stored as
`[2001:DB8:0:0::1]` and a client sending `[2001:db8::1]` name one host;
migration 70 rewrites the names stored before. An IPv4-mapped literal
stays an IPv6 name, apart from the dotted IPv4 one, and a literal with
a zone id is refused as a route name. The `Host` sent to the backend is
the client's, unchanged.

A `Host` (or HTTP/2 `:authority`) must be a host optionally followed by
`:` and a port of decimal digits from 1 to 65535, and a bracketed host
must be an IPv6 address (v1.10.5). Anything else (`app.example.com:junk`,
`192.0.2.10:443junk`, `host:`, `host:0`, `[2001:db8::1]junk`, a zone id,
bracketed text that is not an address, and since v1.12.1 a name holding
a space, a control character or one of `/ \ ? # @`) is answered 400, like the other
malformed hosts above: routed by its host alone, it would reach that
route's backend, and its forward-auth service as `X-Forwarded-Host`,
carrying what followed.

**Addresses as route names (v1.10.5).** A browser's URL parser reads a
name whose last label is a number (decimal, hex `0x..` or octal `0..`)
as an IPv4 address and sends it as four decimal numbers: `010.0.0.1`
goes out as `8.0.0.1`, `0xc0.0.2.10` and `3221225994` as `192.0.2.10`,
and `1.2.3.256` is refused. A route stored under such a spelling could
never match, so a route hostname, alias or `redirect_hostname`, an
automation token or OIDC issuer `allowed_hostnames` entry, a
certificate export ACL pattern and a configuration import accept an
IPv4 address only as dotted decimal without leading zeros, and refuse
the other spellings. A wildcard never covers an address: `*.0.2.10` is
refused at save, and a wildcard route or grant stored before (and so
still on disk) never matches a request or a route named by an address,
in route selection, token grants and the certificate export ACL. Such
a host now falls to the next rule: an exact route or the catch-all
route under its own controls, or the next export ACL (a `*` one, if
any). The upgrade (migration 70) keeps those rows and names each one in
a warning (table, row id, pattern) so an operator can replace it with
exact names. A route already stored under another spelling of an address is left as it
is; it never matched a browser request, and it still does not. The rule
is `lorica_config::host_shape`; the dashboard replays its vector set
(`ip-literal.generated.ts`).

### What the response cache keeps apart (v1.12.1)

On a route with `cache_enabled`, one client's request decides what others
receive, so the cache holds only what does not depend on that client. The
rules are under "Cache Tuning" in [tuning.md](tuning.md#cache-tuning): which
requests bypass it, which responses are never stored, what selects an entry
and which headers the backend does not receive. A route's access controls
(IP lists, Basic auth, forward auth, mTLS, WAF) run before the cache is
read, on a hit too. One case is left to the operator: a credential Lorica
does not know, such as an `X-Api-Key` header.

### Request path validation (v1.10.3)

Routes on one host are told apart by their path prefix, and the path
rules of a route by their path, both matched on the path as the client
sent it, which is also the path the backend receives. Backends often
read a path differently: nginx decodes every percent-encoded octet,
merges runs of `/` and resolves `.` and `..` before it matches a
location; a Java servlet container drops each segment's `;` parameters
(`/a;jsessionid=1/b` is `/a/b`); a Windows backend reads `\` as `/`.
Lorica therefore also reads each path the way all of them together
would, and refuses with 400 a request whose two readings select
different routes, or different path rules of one route (or a rule on
one reading and none on the other). On a host where `/admin` is a route
of its own, or the path of a rule that denies or throttles it,
`/%61dmin`, `//admin`, `/x/../admin`, `/..;/admin` and `/x\..\admin`
are each refused. A path whose readings agree, which is every path a
browser sends, is forwarded as sent.

The second reading, step by step:

1. `\` is read as `/`, and a `;` drops the rest of its segment, up to
   the next `/` or `\`;
2. every percent-encoded octet is decoded once;
3. step 1 again, so `%5C` and `%3B` count as `\` and `;`;
4. runs of `/` are merged and `.` and `..` segments resolved.

Parameters are read before the decoding because Tomcat and Spring strip
them from the undecoded path, so an encoded `/` inside a parameter does
not start a segment there. The same reading decides whether a request
under `/.well-known/acme-challenge/` is an ACME challenge and so exempt
from a route's HTTPS redirect: it has to be one under both readings.

The two hex digits of an encoded octet compare in either case on both
readings, as every backend decodes them alike: a request for
`/caf%c3%a9` is served by a route or a rule stored as `/caf%C3%A9`.

Case is significant by default. A route whose backend treats paths
case-insensitively (IIS, a case-insensitive file system) says so with
`case_insensitive_paths` (dashboard: Security tab, *Path matching*):
its `path_prefix`, each of its path rules and its `strip_path_prefix`
then match with ASCII case folded, under both readings, so `/ADMIN/x`
is served by the route on `/admin` and held to its rules, and a route
on `/api` that strips `/api` forwards `/API/x` as `/x`. `/%41DMIN/x`,
which only the second reading folds into `/admin`, is still refused.
The path sent to the backend is otherwise never changed. An automation
token may switch the flag on and never off (`docs/mcp.md`), and a
token's route that folds case is weighed against every route it would
take a spelling from, as one that takes a path is.

On a route with forward auth, the auth service has rules of its own on
the path it is told in `X-Forwarded-Uri`, which Lorica cannot compare.
Since v1.12.1 it is asked about both readings: first the path as sent,
then, when the second reading differs by more than the letter case of
its hex digits, that one with the same query. The request goes on only
when both are allowed, with the identity headers of the first answer;
a refusal of the second is returned as any refusal is. For
`/public/../admin` the service is thus asked about `/admin` too. A path
with one reading, which is every path a browser sends, still costs one
request, and each verdict is cached on its own.

#### When Lorica answers 400, and what to do about it

Lorica answers 400 (`Bad request`) to exactly one class of path: a
request whose path, read the second way, selects a different route, or
a different path rule of its route (or a rule on one reading and none
on the other), than the path as sent. The access log records it with
the error `request path selects another route or path rule once
normalised`; the upstream is never contacted. A path that selects the
same route and rule both ways is forwarded as sent, however it is
spelled, and so is a request target without a path to read: the query
string is never part of the path, and `OPTIONS *` is answered by the
selection like any other target.

The check takes the union of every backend's reading, because the
proxy cannot know which one the backend applies. On a host where a
deeper route or a path rule exists, that also refuses some spellings a
browser does not send but a client or a script may:

- `//static/x` from a base URL and a path joined with two slashes, when
  `/static` is a route of its own;
- `/health;jsessionid=...` against an *exact* rule on `/health`, or any
  `;` parameter that moves a path out of a rule's reach;
- an encoded letter or slash (`/%61pi`, `/a%2Fb`) where the decoded
  path reaches another route or rule;
- `/x/../admin`, `/./admin` and their encoded forms.

What an operator does about one, in order of preference:

1. **Fix the client.** Each of these is a non-canonical spelling of
   the path the client means; sending the plain one (`/static/x`,
   `/health`, `/api`) is always accepted. This is the answer for a
   script that joins URLs or encodes letters.
2. **Make the rule or the route match both readings** when the
   spelling is legitimate for the application: an exact rule that
   clients reach with `;` parameters becomes a prefix rule, and a
   prefix stored encoded can stay as it is, since its octets match in
   either hex case and once decoded.
3. **Say the backend ignores case** with `case_insensitive_paths` when
   it does, rather than adding a route per spelling.

There is no switch to turn the check off: a request it refuses is one
a normalising backend would serve as a resource whose route or rule
the proxy did not apply.

### Certificates for an IP address

A client dialing `https://192.0.2.10` sends no SNI: RFC 6066 forbids an
IP literal there. The HTTPS listener then picks the certificate whose
leaf lists, as an `IP Address` SAN entry, the local address the
connection arrived on; when several do, the one that expires last. The
address is read from the certificate itself, so a certificate stored
before v1.10.5 needs no re-upload. A route whose hostname is that IP
(`192.0.2.10`, or `[2001:db8::1]` for IPv6) then serves the request.

- **Only without SNI.** A client that sends SNI is served by name as
  before; a name no certificate covers fails the handshake and never
  falls back to the address.
- **The local address, not the dialed one.** Behind NAT, for example a
  Docker bridge with published ports, the address the connection
  arrives on is the container's, not the one the client dialed, so the
  certificate for the dialed address is not found. Put the address the
  listener sees in the certificate, or run Lorica on the host network.
  A dual-stack listener's IPv4 clients are matched by their IPv4
  address.
- **An address in the family it is written in.** An IPv4-mapped SAN
  such as `::ffff:192.0.2.10` is an IPv6 entry: no IPv4 client is
  served that certificate, since a browser that dialed `192.0.2.10`
  refuses it. Put an IPv4 address in the certificate as IPv4.
- **Exposure.** Anyone who reaches the address without SNI, a scanner
  sweeping IP ranges included, now receives that certificate and so
  learns every name in its SAN list. Before, such a handshake failed.
  Keep names you do not want disclosed out of a certificate that
  carries an IP.
- **Display only in the API.** The management API's certificate views
  list these entries as `san_ips`. They are never part of
  `san_domains`, which ACME and AD CS renewal and automation token
  grants read as DNS names, and the automation plane and the MCP
  server do not answer them: a grant is checked against DNS names
  only.

### mTLS client verification

A route with mTLS checks the client certificate against its own CA
bundle (`mtls.ca_cert_pem`), on top of the HTTPS listener's handshake.

- **What the bundle trusts.** Every certificate in the bundle is a
  trust anchor on its own, as in nginx. A bundle that carries a root
  trusts every CA that root signed, not only the issuing CA pasted
  beside it; the "full chain" a PKI portal exports is such a bundle. To
  trust one or a few issuing CAs, put those in the bundle and leave
  their root out: a client then sends its own issuing CA if it is not
  in the bundle, and a sibling issuing CA under the same root is
  refused. The dashboard's *Validate PEM* (`POST
  /api/v1/validate/mtls-pem`) lists, under `warnings`, every root found
  beside other certificates and every CA found beside a certificate it
  issued; such a bundle is still accepted, and a route save logs the
  same warnings.
- **`required`.** On, a request without a certificate is answered 496
  and one whose certificate does not chain to the bundle 495. Either is
  421 (Misdirected Request) when the request names another host than
  the TLS handshake of its connection did, which happens when a browser
  coalesces two hosts on one HTTP/2 connection or reuses one: the
  client retries on a new connection, opened for this host, and can
  present the certificate meant for it. A handshake without a server
  name counts as one for another host when the request names a DNS
  host (v1.10.5): such a connection was opened for an address and given
  the certificate of the local address, and a request for a DNS name
  coalesced onto it would otherwise be locked out for the connection's
  life. Off, both pass as anonymous.
- **`allowed_organizations`.** Matched against each `O=` value of the
  certificate subject, whole and case-sensitively; a subject with
  several matches when one of them is listed. It applies only to a
  certificate that chains to the bundle, so on a route that is not
  `required` it restricts nobody who presents no certificate.
- **Changes.** A bundle edit reaches the route's check on reload. The
  listener only learns a CA no route trusted at startup on a restart,
  and until then refuses its certificates at the handshake.
- **No revocation check.** Neither a CRL nor OCSP is consulted for a
  client certificate, and a chain is judged once per connection, so a
  certificate revoked by its CA, or one that expires while its
  connection is open, is still accepted: to cut a client off before its
  certificate expires, change the bundle or `allowed_organizations`.
- **Bounds.** A client certificate chain is kept for verification up
  to a bounded count and size (`PeerCertChain::MAX_CERTIFICATES` and
  `MAX_BYTES` in `lorica-core`), far above any real chain; a longer one
  is refused (495 on a required route, anonymous otherwise).

### WAF body inspection (v1.7.2, v1.8.0)

The WAF buffers a request body only when it can parse it, and the
decision is taken on the declared `Content-Type` before the first
chunk is buffered.

**What is inspected.** `application/json`,
`application/x-www-form-urlencoded`, `application/xml`, `text/xml`,
every `text/` subtype, and the RFC 6839 structured suffixes `+json`
and `+xml` (so `application/activity+json` and
`application/atom+xml`). The media type is read up to the first `;`
and compared without regard to case. A request that declares several
types, on several lines or separated by commas, is inspected when one
of them is in the list (since 1.12.1): which one counts is the
backend's choice. Everything else, **an absent or malformed
`Content-Type` included**, is not inspected.

**In what encoding (since 1.12.1).** The rules read the text the
backend will read. UTF-16 and UTF-32 are recognised by their byte order
mark or their first bytes, and the escapes of JSON (`\u003c`) and XML
(`&lt;`, `&#60;`, the entities a document declares) are resolved. A
body in an encoding that spells ASCII characters otherwise, such as
UTF-7 or EBCDIC, or whose `charset` Lorica does not know, trips rule
920160: a blocking route refuses it. A client that sends an unusual but
harmless charset is let through by disabling that rule.

**Why the list is that list.** The engine scans text, and a binary
upload is not text: before 1.11.1 a body that did not decode as UTF-8
returned a Pass on its first byte, so every byte buffered for it was
wasted work, and on a WAF-Blocking route the `413` that followed was a
rejection with no rule behind it. Since 1.11.1 an inspected body is
read lossily (a stray byte becomes U+FFFD and the rest is still
scanned, so one byte no longer hides a payload), which makes scanning
a binary upload pure cost: the list keeps it out. That is the choice this removes: a route serving
Nextcloud, ownCloud, Seafile, WebDAV or any S3-style upload endpoint
no longer has to pick between "WAF on the route" and "uploads work".

**`multipart/form-data` is not inspected.** Lorica has no multipart
parser, so scanning it would mean running SQL and XSS signatures over
the raw envelope, base64 and binary part payloads included: high
false-positive, low value. A parser with a separate limit for the
non-file parts (the ModSecurity `SecRequestBodyNoFilesLimit` model)
is tracked in `docs/backlog.md`.

**How much of an inspected body is read (v1.8.0).** Two caps, and they
answer different questions.

| Setting | Scope | Default | Range | Answers |
|---|---|---|---|---|
| `max_request_body_bytes` | per route | unset | | what the proxy accepts at all |
| `waf_body_scan_max_bytes` | per route | 1 MiB | `WAF_BODY_SCAN_MAX_BYTES_MIN` to `WAF_BODY_SCAN_MAX_BYTES_MAX` (`lorica_config::validation::route`) | how much of an accepted, inspectable body the WAF reads |
| `waf_body_scan_max_inflight_bytes` | global | 256 MiB | 1 MiB to 16 GiB | how much the node holds in scan buffers at once |

A body the `Content-Type` rules above exclude is never buffered, so
none of the three applies to it: the only ceiling a binary upload meets
is the route's `max_request_body_bytes`. Raising
`waf_body_scan_max_bytes` widens the window for the bodies that are
actually inspected, which is what a JSON API legitimately posting 5 MB
documents needs, and it costs that value times the concurrent inspected
requests on that route. The oversize behaviour past the window does not
change: Blocking answers `413`, Detection emits one truncation event and
scans what it has. The padding bypass closed by the v1.5.1 audit stays
closed, because a megabyte of inert text in front of a payload still
reaches the window.

**The global budget fails OPEN, deliberately.** When a request would
push the node past `waf_body_scan_max_inflight_bytes`, its body is not
buffered, not scanned, and the request is **allowed through** in both
Blocking and Detection mode, with one WAF event
(`protocol_violation` / `skipped`) and
`lorica_waf_body_scans_total{outcome="skipped_budget"}`.

Failing closed was the other option and it is worse. The budget is
shared by every route on the node, so any client able to fill it would
be able to turn it into a `413` for everyone else: a denial of service
handed out by the control that exists to prevent one. A scan gap that
increments a counter is a gap you can alarm on; a fleet-wide `413`
storm is an outage. Alarm on that series, and on
`lorica_waf_body_scan_inflight_bytes` sitting near the ceiling.

Under `--workers N` the budget is per worker, like every other
process-wide byte ceiling in Lorica, so the node's real worst case is
`N` times the setting. Size the host accordingly.

**A worked example, the case this exists for.** A Nextcloud route:
uploads flow untouched while the WAF stays armed on everything the
engine can actually read.

```jsonc
{
  "waf_enabled": true,
  "waf_mode": "blocking",
  // Multi-gigabyte uploads are accepted...
  "max_request_body_bytes": 2147483648,
  // ...and never buffered: application/octet-stream is not inspectable,
  // so this window applies only to the JSON and form traffic on the
  // same route, where 1 MiB is plenty.
  "waf_body_scan_max_bytes": 1048576
}
```

A `PUT` of a 100 MB file with `Content-Type: application/octet-stream`
reaches the upstream byte for byte,
`lorica_waf_body_scan_inflight_bytes` never leaves zero, and
`lorica_waf_body_scans_total{outcome="skipped_content_type"}`
increments. A `POST` of a JSON body carrying a SQL injection payload on
the same route is still answered `403`.

**The residual risk, stated plainly.** A client that declares
`application/octet-stream` skips inspection, whatever the bytes
actually are. The mitigating argument is that the upstream will also
treat the body as an opaque blob, so a SQL payload declared as a
binary blob reaches an application that was never going to parse it
as SQL. **The argument does not hold for an application that ignores
the declared type and sniffs the body instead.** If that describes
your upstream, the WAF is not the control to rely on for its request
bodies: the application's own input handling is.

A second gap of the same family: a `Content-Encoding: gzip` body is
scanned in its compressed form, where no signature can match, so it
passes uninspected in effect. Decompressing before inspection needs a decompression-bomb
budget of its own and is backlog, not shipped.

**What the backend sees (v1.9.0).** In Blocking mode an inspectable
body is held: Lorica reads it to its end, at most the scan window,
scans it, and only then opens the backend connection and sends it. A
refused body costs the backend nothing, not a byte and not a
connection, and its mirror copy is not sent either; a clean body
arrives byte for byte. A client sending `Expect: 100-continue` gets its
`100 Continue` from Lorica, and the upstream request carries no
`Expect`. The cost is latency: the backend connect and the body write
no longer overlap with the client's upload. Detection mode and bodies
the WAF does not inspect stream as before. If the node-wide scan budget
refuses a body mid-read, the bytes read so far are forwarded and the
rest streams unscanned, the fail-open path the budget always had.

**The caps and how they interact.** Two ceilings apply to a request
body, and only one of them moved:

| Cap | Scope | Applies to | Over the cap |
|-----|-------|-----------|--------------|
| `max_request_body_bytes` | per route, operator-set | every body | `413`, always |
| WAF scan window (`waf_body_scan_max_bytes`, 1 MiB when unset) | per route, operator-set since v1.8.0 | inspectable bodies only | `413` in Blocking, `BodyTruncated` event plus a partial scan in Detection |

So an inspectable body is bounded by both, and a non-inspectable body
by `max_request_body_bytes` alone. Set it: with the WAF no longer
bounding large uploads, it is the only thing standing between a route
and an unbounded `PUT`.

The v1.5.1 audit H-2 padding bypass stays closed. An attacker who
prefixes a megabyte of inert text to a JSON payload is sending a body
that IS inspectable, so the scan window still applies and a Blocking
route still answers `413`.

**A Nextcloud route.**

```
max_request_body_bytes = 17179869184   # 16 GiB, your largest upload
waf_enabled            = true
waf_mode               = blocking
```

`PUT /remote.php/dav/files/user01/big.iso` with
`Content-Type: application/octet-stream` now streams through
untouched. The JSON and form endpoints on the same host keep full
WAF coverage, because those bodies are inspectable and under the scan
window.

### IP blocklist source (v1.11.2)

The IP blocklist is a plain-text list of addresses, one per line,
that every node fetches for itself. Under `--workers` the supervisor
is the one process that fetches it: every list it loads is handed to
each worker on the command channel, packed and in parts
(`lorica-command/src/blocklist.rs`), and a worker started later is
sent the list in place, so every process of a node enforces the same
list and `GET /api/v1/waf/blocklist` describes all of them. Up to
1.11.1 the supervisor and each worker fetched their own copy on their
own schedule. Up to 1.11.1 its URL was also a constant; since 1.11.2
settings decide it (issue #74), and since 1.12.5 a node may fetch
several lists (issue #88):

| Setting | Meaning | Bounds |
|---|---|---|
| `ip_blocklist_source_url` | The URL fetched. Empty is the built-in Data-Shield feed (`GlobalSettings::DEFAULT_IP_BLOCKLIST_SOURCE_URL`) | `http` or `https`, a host, no `user:password@`, at most `IP_BLOCKLIST_SOURCE_URL_MAX_LEN` characters |
| `ip_blocklist_extra_source_urls` | More URLs fetched beside it. Empty by default | Each as above, at most `IP_BLOCKLIST_EXTRA_SOURCES_MAX` |
| `ip_blocklist_refresh_interval_s` | Seconds between two fetches by one node | `IP_BLOCKLIST_REFRESH_INTERVAL_S_MIN` to `IP_BLOCKLIST_REFRESH_INTERVAL_S_MAX` |

The bounds are the constants in `lorica_config::validation::settings`,
which `GET /api/v1/settings/schema` publishes and the dashboard, the
settings write, the configuration import and a follower's check of a
replicated blob all enforce. A super admin edits them on the Security
page; a change reaches every process on the reload it signals, without
a restart: a new interval reschedules the refresh, a new URL is fetched
at once when the blocklist is on. The status reports the interval the
refresh runs on, the stored one held to its bounds. The first fetch
after a start runs in the background: an unreachable source delays the
list, never the start of the node.

**Several sources.** The node blocks an address as soon as one source
lists it, so each list added can block a visitor no other one would:
add only lists you trust. The sources are fetched together and each
keeps its own last good list. One that fails goes on blocking what it
brought before, whatever the others do; one removed from the settings
takes its addresses with it, except those another still lists. Only
when every source is replaced at once does the old list stay until one
of the new ones answers. The
status gives each its count, its age and its last failure (`sources`),
and the Overview warns on one that could not be loaded, or on the
stalest one. A source that fails at every
fetch never withdraws its old list by itself: remove it.

**Between a start and the first fetch.** The process that fetches (the
supervisor, or the single process) saves what each source last brought
in the data directory, `ip-blocklist.saved` (written whole or not at all,
mode `0600`), and puts it back at the next start, a hot upgrade
included, before the first fetch is spawned. Until that fetch lands the
node enforces the list it had, and the status reports its age through
`last_refreshed_at`; if the source is down at start, it keeps enforcing
it, as after any failed refresh. Up to this release a start enforced an
empty list until the first fetch landed, a whole interval when the
source was down then. A saved list is put back only when the
blocklist is on and the list was fetched for a source and the
protected networks the settings hold now: a change of either leaves it
aside, since it holds an old source's addresses or an address now
trusted. The file names each source by a SHA-256 digest of the URL and
the networks, not by the URL, which may carry a key. With one source it
is the file 1.12.4 writes; a rollback to that release leaves one of
several aside until its first fetch. A missing,
unreadable or foreign file is left aside (logged) and overwritten by
the next fetch (`lorica/src/blocklist_share.rs`).

A fetch that was in flight when the blocklist was turned off, when its
source changed, or when `trusted_proxies` or
`proxy_protocol_trusted_cidrs` changed, is dropped when it lands rather
than installed: it neither turns the blocklist back on, nor puts the
old source's list over the new one's, nor installs a list that still
holds an address the operator just declared trusted
(`IpBlocklist::begin_load` and `install` in
`lorica-waf/src/ip_blocklist.rs`, checked against the `ListOrigin`
of the fetch). A manual reload that loses that race answers 409
`blocklist_fetch_superseded`.

**These settings are fleet policy.** They replicate with the enable
flag, so the nodes behind one load balancer refuse the same addresses.
Every node fetches the URL from its own network, so it must be one
every node reaches; a site whose egress differs serves the list from a
mirror. A follower holds a replicated URL to the same rule as the API
before applying the blob, and refuses the round otherwise.

**The fetch is blind.** Whoever can set a URL can make every node
send a GET to an address of their choosing, so what comes back is
fenced so that the request can only ever download a list:

- no redirect is followed (a 3xx is a failure), so a source cannot
  bounce the fetch to an internal address;
- the body is read in chunks and the fetch fails past
  `BLOCKLIST_MAX_BYTES` (`lorica-api/src/waf.rs`, sized at about ten
  times the default feed), whatever length it declares, within a
  timeout of `BLOCKLIST_FETCH_TIMEOUT`;
- the fetch also fails past `BLOCKLIST_MAX_ADDRESSES` distinct
  addresses (class `too_large`), a cap on every source together: the
  source that passes it is the one that fails. Short IPv6 forms fit about three times
  as many addresses in the byte cap as IPv4 lines do, and every node
  holds the whole set in memory;
- a listed address the node must never block is left out and counted:
  loopback, unspecified and link-local addresses, and any address
  inside `trusted_proxies` or `proxy_protocol_trusted_cidrs`, so a
  broken or hostile feed cannot cut the node off from its load balancer
  or its own health checks. The count is `excluded_count` on the status
  and on the Security page, and each load that leaves some out logs one
  line saying how many;
- a body that holds no address the node would block loads nothing;
- on any failure the list in place stays, and what is reported is a
  class from a closed vocabulary (`BlocklistFetchError::CLASSES`) and a
  sentence of the node's own: `last_error` on
  `GET /api/v1/waf/blocklist`, `load_error` on the toggle and
  `error.step` on the reload's 502, both when no source loaded; when
  some did, `failed_sources` counts the others. Nothing the source answered is
  echoed, logged or stored, so the URL cannot be used to read a page
  the node can reach and the operator cannot.

**The URL is not a secret store.** It is stored as typed and shown to
Operators and above. A Viewer reads `null` for a stored source (an
empty list for the extra ones in the settings), on
`GET /api/v1/waf/blocklist` and `GET /api/v1/settings` alike, as for
the log pipeline's topology: an internal mirror's address, or a feed
whose query string carries a key, is not shown to the least-trusted
role. A failed transfer is logged without the URL. A key in the query
string is still readable by every Operator: serve the list where no key
is needed, from a mirror the nodes alone reach.

**Plaintext is accepted, and said.** An `http://` source is allowed
(an internal mirror may have no certificate), but anyone on the path
can then rewrite the list and choose who the fleet blocks. Saving one
logs a warning, and the status (`source_plaintext`) and the Security
page flag it.

**Not writable by automation.** None of these keys is on the admin tier's
settings allowlist: an automation token or an MCP tool that names one
is refused (403 on the plane, an invalid-params error from the tool)
before anything is written. The family is held out by prefix, so a
later blocklist setting stays out too (`docs/mcp.md`).

### Outbound requests and their User-Agent (v1.11.2)

Every HTTP request the `lorica` binary makes on its own initiative
carries `User-Agent: Lorica/<major>.<minor>` (`Lorica/1.11` on any
1.11.x), so a forward proxy, a firewall or the remote server can tell
this traffic apart and audit it (issue #74): the IP blocklist and
GeoIP downloads, notifications (webhook, Slack), AD CS enrollment, OCSP,
OIDC key sets, the ACME client and the DNS-01 provider APIs, the load
test and active probes, OTLP export over HTTP, and the HTTP health
checks of backends. The value is `lorica::OUTBOUND_USER_AGENT`, built
from the crate version at compile time and installed once at start in
the shared client builder (`lorica_tls::http_client::set_user_agent`),
which every outbound `reqwest` client starts from. `lorica-mcp` names
itself `lorica-mcp/<major>.<minor>` to the automation listener, so the
audit tells its requests apart.

The patch number is left out on purpose. RFC 9110 section 10.1.5 asks
a user agent not to send needlessly fine-grained detail, and Lorica's
security fixes ship in patch releases: `Lorica/1.11.1` would tell a
third-party feed, a webhook receiver or anyone on the path exactly
which advisories the node has not applied. The major and minor version
still say which line, and so which behaviour, a request comes from.

The ACME library (instant-acme) takes a hyper client rather than a
`reqwest` one and writes its own `User-Agent` on every request it
builds. The client Lorica hands it puts `Lorica/<major>.<minor>` in
front of that value on the way out (`lorica-acme`, `driver.rs`), so an
ACME request reads `Lorica/<major>.<minor> instant-acme/<version>`: a
rule matching
`Lorica/` matches it, and RFC 8555 section 6.1, which asks an ACME
client to name its software and the HTTP client under it, is met. The
instant-acme version is the one the library itself sends.

Two kinds of request keep another value:

- a request made on a client's behalf, the forward-auth subrequest and
  a mirrored request, carries the client's own `User-Agent` when it sent
  one, and `Lorica/<major>.<minor>` only when it sent none;
- OTLP over gRPC goes through tonic rather than the shared builder and
  sends the gRPC library's value.

### Database
- SQLite with WAL mode for crash safety
- `PRAGMA busy_timeout=5000` for concurrent worker access
- Private keys encrypted with AES-256-GCM at rest
- Database file permissions: 0600 (owner read/write only)

### Monitoring
- `/metrics` endpoint available for Prometheus (localhost only; optional auth, see "Management plane authentication")
- Structured JSON logging via tracing for SIEM integration
- WAF events logged with alert_type and matched rule details

### The client address (v1.10.10)

Every per-IP control (bans, the IP blocklist, rate limits, GeoIP, the
WAF whitelist, bot protection) and every record of a request (the
access log, the console request line, the `client.address` span
attribute, the `X-Real-IP` sent upstream) use one address, resolved once
per request before any stage can answer it:

- From a peer outside `trusted_proxies` (the default, an empty list), the
  TCP peer. `X-Forwarded-For` is ignored.
- From a peer inside `trusted_proxies`, `X-Forwarded-For` is read from
  the right, every field line counted: the client is the first entry that
  is not itself a trusted proxy, or the leftmost entry when all are. An
  entry that is not an IP stops the reading at the trusted hop that wrote
  it. What a client writes into the header itself sits left of what the
  trusted proxy appends, so it is never picked.
- On a connection whose client address came from a PROXY header (v1.11.0,
  see "Client address from a PROXY header" above), the carried address.
  `X-Forwarded-For` is ignored whatever `trusted_proxies` holds, even when
  the balancer or the carried address is in it: the balancer already
  named the client, and a header the client wrote cannot override it.
  This is one rule for both headers, applied in one place.

The result is only as narrow as `trusted_proxies`: a range clients can
also connect from, or a front proxy that passes the header through
without appending, lets a client choose its address again.

The management API and the automation API follow the first two rules for
the address in their audit rows and, on the management API, for the login
and per-address rate limits (v1.12.4), so an operator who reaches the
dashboard through Lorica itself is recorded as themselves once
`127.0.0.1` is a trusted proxy. The automation listener's source
allowlist and connection budgets always judge the TCP peer.

**What counts as one IPv6 client (v1.12.1).** One subscriber holds a /64
at least and can use any address in it, so whatever is counted or
decided automatically per client is counted per /64: the per-IP scope of
a rate limit, the rate-limit and WAF violations behind an automatic ban,
the failed Basic auth attempts, the dashboard login attempts (v1.12.4).
The ban then holds on the network and is
listed under its first address (`2001:db8:1:2::`), which lifts it when
unbanned. An IPv4 address counts by itself, written as IPv4-mapped IPv6
or not. A ban an operator sets on a full IPv6 address stays on that
address alone; one set on the first address of a /64 covers the /64.

A route's GeoIP list is not an access control: a client whose address is
not in the GeoIP database, or has no country there, passes an allowlist
as well as a denylist, and so does everyone while no database is loaded.

`X-Forwarded-Proto` follows the same trust. On a plain-HTTP connection
from a peer inside `trusted_proxies` that did not come through a PROXY
header, its value decides the scheme `force_https` and
`redirect_hostname` see and the `X-Forwarded-Proto` sent upstream,
provided it is `http` or `https`; any other value is ignored. From any
other peer, and on a PROXY-header connection, the header is ignored and
a plain-HTTP connection is `http`, so a client cannot skip `force_https`
or tell a backend its connection was encrypted. A connection Lorica
terminated TLS on is `https` whatever the header says.

Up to 1.10.9 the header was believed from any peer. A deployment behind
a proxy that terminates TLS and forwards plain HTTP to a `force_https`
route must list that proxy in `trusted_proxies`, or every request is
redirected to `https://` again and the browser loops.

Each request produces one console line, `request completed` or
`request completed with error`, and `client_ip` is its first field. In
`--log-format text` it comes right after the message, before `path` and
`host`, which carry text the client chose:

```
... lorica::proxy_wiring: request completed with error client_ip=203.0.113.7 method="GET" path="/.git/config" host="www.example.com" status=403 latency_ms=0 backend="-" error=IP banned
```

A tool that bans from these lines (Fail2ban reading `docker logs` or the
journal) must anchor on that position, never on a `client_ip=` found
anywhere in the line, or a request whose path or `Host` contains
`client_ip=<someone else>` gets that address banned:

```
failregex = request completed with error client_ip=<HOST> .* error=IP banned$
```

The WAF `rules matched` warnings (request and body, detection and
blocking) lead with `client_ip` the same way, so a filter on those lines
anchors after their message too.

In the default JSON format the field is `"client_ip":"<address>"`, and
JSON escaping keeps a client's text from forming that sequence. The text
format carries colour escapes only when stdout is a terminal, so
`docker logs` and the journal hold the plain line shown above.

### Management plane authentication (v1.6.0)

The management API (default port 9443) binds to loopback only and is
served over TLS. Three controls harden it.

**TLS listener.** The management API terminates TLS. A self-signed
certificate is generated on first boot (SANs `localhost`, the machine
hostname, `127.0.0.1`, `::1`; ~1 year validity), persisted under
`<data-dir>/management/` (directory `0700`, private key `0600`), and
regenerated automatically once it is within 30 days of expiry. Serving
the management plane over TLS lets the `Secure`-flagged session cookie
round-trip through a fronting reverse proxy instead of being silently
dropped. Operators who terminate TLS at Lorica with their own
certificate set `management_cert_pem_path` + `management_key_pem_path`;
when both point at readable files the self-signed material is ignored.
Clients reach the API over `https://`. The bundled `lorica` CLI uses
`https://127.0.0.1` and does not take loopback as proof of identity:
the management port is unprivileged, so any local user can bind it
while Lorica is stopped or restarting. Each time the management
listener starts it records the certificate it serves, self-signed or
the operator's, at `<data-dir>/management/served-cert.pem`, and every
CLI command that logs in pins that exact leaf and sends nothing, the
password included, to a peer that presents anything else. The CLI must
therefore run as root or as the `lorica` user, who can read the
`0700` directory. The pin is the CLI's alone: a browser that accepts a
certificate warning on the dashboard is outside what it protects, since
a squatter's self-signed certificate raises the same warning as the
node's own. Compare the fingerprint of `served-cert.pem` with the one
the browser shows before accepting it (the hardening guide gives the
command). When `management_cert_pem_path` names an operator pair, the
pin is only as unique as that pair's key: a certificate whose key also
lives on other machines, a wildcard or fleet-wide one, lets any holder
of that key present the pinned leaf, so give the management listener a
pair of its own.

**`/metrics` authentication (on by default since v1.7.0).** The
endpoint exposes the full backend topology and certificate inventory,
which on a shared or multi-tenant host any local user could otherwise
read. Since v1.7.0 the global setting `metrics_require_auth` defaults
to `true` and every scrape must present ONE of:

- a valid dashboard session cookie, which a signed-in browser sends
  and an API client sends as a header
  (`curl -H "Cookie: __Host-lorica_session=..."`). The dashboard reads
  the same text at `GET /api/v1/metrics`, behind the ordinary session
  gate, whatever `metrics_require_auth` says, or
- a static bearer token supplied as `Authorization: Bearer <token>`.

The token is configured via the `prometheus_scrape_token` setting or,
preferably, injected out of band through the environment variable
`LORICA_PROMETHEUS_SCRAPE_TOKEN` (the env value overrides the stored
one). The token is compared in constant time so a failed attempt does
not leak how many leading bytes matched. A rejected scrape returns
`401` with `WWW-Authenticate: Bearer realm="lorica-metrics"`. The
token is masked (`**REDACTED**`) in `GET /api/v1/settings` responses
and is never written to the reload diff.

> Migration note (v1.6.0 to v1.7.0): v1.6.0 shipped this setting off
> for back-compat. An install that never changed it has no stored
> value, so it takes the new default on upgrade and its unauthenticated
> scrapes answer `401` from the first boot on v1.7.0. Before upgrading,
> either configure `prometheus_scrape_token` (or set
> `LORICA_PROMETHEUS_SCRAPE_TOKEN` in the unit's environment) and add
> the `Authorization: Bearer` header to the scrape job, or set
> `metrics_require_auth = false` explicitly to keep the v1.6.0
> behaviour. An install that had already set the value either way is
> unaffected: a stored value always wins over the default.

**Dashboard CSP.** The dashboard document carries a strict CSP3 policy
(built in `lorica-dashboard/src/csp.rs`): `default-src 'self'`,
`script-src 'self'`, `frame-ancestors 'none'`, `form-action 'self'`,
`base-uri 'none'`, `object-src 'none'`, and a `connect-src` scoped to
the loopback WebSocket origins. `style-src` drops `'unsafe-inline'` in
favour of a per-request 128-bit nonce, regenerated on every document
load and injected into both the `Content-Security-Policy` header and the
served HTML, so an injected inline `<style>` block is blocked. A
companion `style-src-attr 'unsafe-inline'` keeps Svelte's runtime inline
`style=` attributes working, which a `style-src` nonce cannot authorize.

## Fuzz Testing

Fuzz targets are set up for:
1. **API JSON input** (`fuzz_api_input`) - invalid JSON, extreme values, nested objects
2. **WAF rule evaluation** (`fuzz_waf_evaluate`) - crafted attack payloads
3. **OCSP response verification** (`fuzz_ocsp_verify`, v1.11.3) - the DER navigation of a responder's answer before it is stapled: responseBytes, BasicOCSPResponse, responderID and certs, then, through a fuzzing-only entry point since random input never passes the signature check, the SingleResponse with its CertID, certStatus and times
4. **TLS stream ClientHello** (`fuzz_client_hello`, v1.11.0) - the reader a TLS stream runs on a client's first bytes, before any rule admits it: no panic, never more bytes than given, the same verdict however the bytes arrive, and a rustls-written hello parsed back to its name and ALPN list
5. **PROXY protocol headers** (`fuzz_proxy_protocol`, v1.11.0) - the v1 and v2 parser and the signature check a listener runs on its first bytes: no panic, a header never longer than its input or the 4 KiB bound, and the same verdict however the bytes are split

The `Fuzz Testing` workflow (`.github/workflows/fuzz.yml`) runs every
target of its matrix weekly; that matrix, not this list, is what runs.

Run fuzz tests (requires nightly Rust):
```bash
# Install cargo-fuzz
cargo install cargo-fuzz

# Run one target, for example the PROXY protocol parser
cargo +nightly fuzz run fuzz_proxy_protocol -- -max_total_time=3600
```

Fuzz targets are in `fuzz/` directory (not included in release builds).
