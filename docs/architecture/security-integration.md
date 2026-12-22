# Security Integration

## Existing Security Measures (Pingora)

**Authentication:** None (framework, no user-facing auth)
**Authorization:** None
**Data Protection:** TLS termination via rustls. Connection pooling prevents upstream credential leakage.
**Security Tools:** None built-in. Relies on consumer implementation.

## Enhancement Security Requirements

**New Security Measures:**
- Admin authentication with argon2 password hashing
- Session-based auth with HTTP-only secure cookies
- Rate limiting on login endpoint (brute-force protection)
- Management port bound to localhost only (non-configurable)
- Private key material encrypted at rest in SQLite
- WAF engine for request inspection (Phase 2+)
- Structured security event logging for SIEM integration

**Integration Points:**
- Auth middleware in axum tower stack
- WAF evaluation in `ProxyHttp::request_filter()` phase
- Notification system for security events

**Compliance Requirements:**
- No secrets in logs (private keys, passwords masked)
- No secrets in TOML export (private keys exported separately or encrypted)
- Dependency auditing via `cargo audit` in CI

## Planes and controls added after the v1.0 blueprint

The management port stays loopback-only. The surfaces below are the ones a later release added beside it; `docs/security/threat-model.md` carries their actors and threats, `docs/security/hardening-guide.md` their operator guidance.

- **Automation plane (v1.8.0, opt-in).** A second HTTPS listener, `--automation-listen`, with a mandatory source-CIDR allowlist enforced at TCP accept, bearer-token authentication only (a minted token stored as an HMAC, or a GitLab OIDC ID token), a fail-closed per-path scope gate and an audit row for every request. Tokens are minted on the management plane only, so no token can mint a successor. Reference: `docs/automation.md`.
- **Automation read, write and admin surfaces (v1.9.0).** Read paths behind the read scopes (`streams:read` added in v1.11.0), route, backend and certificate writes behind their write scopes, and `PUT /automation/v1/settings` behind `settings:write`; the vocabulary is `AutomationScope` in `lorica-automation-policy/src/scope.rs`. Each runs the management handler with the token as the actor; the plane adds authorization only: the token's hostname and CIDR grants checked on what a write claims and on the row it targets, route fields no token may set, route and backend protections a token may only strengthen, and a settings allowlist (`SETTINGS_ALLOWLIST`) with a bound and a safe direction per key. The rules are data in `lorica-automation-policy`.
- **Management MCP server (v1.9.0).** `lorica-mcp` is a client of the automation plane, never of the management API. A server is one tier (read, config or admin), resolved from its token's scopes; a token spanning two tiers starts no server over stdio and is refused with 403 on the Streamable HTTP path, `POST /automation/v1/mcp`, which sits behind everything the automation listener enforces. Attacker-written text reaches the model inside a fence marked as data, the audit row separates what the node established from what the caller asserted, and credentials and a short list of withheld values never cross. Reference: `docs/mcp.md`.
- **WAF body hold (v1.9.0).** In Blocking mode, `request_filter` reads and scans an inspectable request body in full, bounded by the route's scan window and the node-wide scan budget, before the upstream is dialled; a refused body reaches no backend and no mirror. Detection mode and bodies the WAF does not inspect still stream, and a body the scan budget refuses mid-read is forwarded unscanned past that point (fail-open by design).
- **Layer-4 streams (v1.11.0, management plane only).** Every TCP or UDP listener a stream opens is written from the management API and the dashboard alone: no automation scope or MCP tier creates, changes or deletes one. A stream may not reach a local service (loopback, unspecified, link-local, `localhost`, the node's own addresses, the cloud metadata addresses) without its badged `allow_local_backend`, and never one of the node's own listeners, checked at every write and again at every connect. The one exception since v1.12.0 is the HTTPS hairpin: a TCP stream leaving from the node's own loopback may link a loopback IP literal on the HTTPS listener's port, which always receives a PROXY v2 header, and a node whose HTTPS listener does not trust loopback for PROXY holds such a stream failed (`hairpin_untrusted`). A PROXY header is believed only from the stream's trusted CIDRs (`/0` refused, never on UDP). A TLS stream has no default backend: a ClientHello that matches no rule is closed, and a client without SNI reaches a backend only through an explicit, acknowledged `no_sni` rule. A UDP stream is bounded against reflection by default, and one on a public address needs a source allowlist or a small per-source session cap. The WAF auto-ban list does not apply to streams, by decision. Reference: `docs/streams.md`.
- **Transparent streams, the seccomp filter and the live-transfer channel (v1.12.0).** A transparent TCP stream connects from the client's address and needs `CAP_NET_RAW` or `CAP_NET_ADMIN` in the workers, which the packaged unit does not grant: the hardening guide's opt-in drop-in grants `CAP_NET_RAW`, and a node whose processes cannot set `IP_TRANSPARENT` holds such a stream failed (`transparent_capability`). Every invocation of the `lorica` binary installs a seccomp filter first thing in `main`, before any thread (`lorica-worker/src/seccomp.rs`, through `prctl(PR_SET_SECCOMP)`, which the unit's `SystemCallFilter=@system-service` allows): raw and packet sockets, `io_uring`, the socket options that bypass routing and foreign-architecture calls fail with `EPERM`, capability or not, and a process that cannot install it refuses to start, except on a kernel without seccomp filters. A UDP check's custom datagram (`udp_send_expect`) is written from the management plane only, as a TCP one is. The live-transfer channels between two generations are unnamed socketpairs brokered over `<data_dir>/upgrade/xfer.sock` to the supervisor the outgoing one forked only (`SO_PEERCRED`), with typed, length-bounded frames. Reference: `docs/security/threat-model.md`, T12 and residual risk 22.
- **Controls that now fail closed (v1.11.0).** The forced password change is enforced by the server (`403 password_change_required` on every call but the change, `/auth/me` and logout), a route's request mirror is set up after the WAF, IP lists, Basic auth and bot protection so a refused request is not mirrored, and a Basic auth username without a password or a malformed IP list entry is refused on write. PROXY protocol on the HTTP and HTTPS listeners is believed only from `proxy_protocol_trusted_cidrs`, a list separate from `trusted_proxies`.
- **Management CLI pin (v1.9.0).** Every CLI command that logs in pins the exact certificate the management listener records as served (`<data-dir>/management/served-cert.pem`) before the password is sent, so a local process holding the unprivileged loopback port during a restart cannot receive it. A failed management bind is fatal in both run modes.

## Security Testing

**Existing Security Tests:** None in Pingora (framework responsibility delegated to consumer)
**New Security Test Requirements:**
- Auth bypass attempts (invalid sessions, expired cookies, missing tokens)
- SQL injection on API endpoints (parameterized queries should prevent)
- Path traversal on dashboard asset serving
- TLS configuration validation (no weak ciphers, no TLS < 1.2)
- Rate limiting verification under concurrent login attempts
**Penetration Testing:** Manual security review before first production deployment. Fuzz testing for TLS handshake and HTTP parsing paths.
