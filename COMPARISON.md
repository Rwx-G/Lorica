# Lorica - Competitive Feature Comparison

> Last updated: 2026-12-23 | Lorica v1.12.3
>
> **Legend:** Y = Yes | N = No | P = Partial | Paid = Paid/Enterprise only | Plug = Plugin, third-party module or external agent (not built-in) | ? = not verified | - = not applicable
>
> **Competitors:** Pingora (framework), Sozu, Nginx OSS, Traefik OSS v3, BunkerWeb, Caddy v2, HAProxy CE
>
> **Versions checked (2026-12-02):** Pingora 0.9.1, Sozu 2.3.7, Nginx OSS 1.30.8 (stable branch), Traefik OSS 3.8.0, BunkerWeb 1.6.18, Caddy 2.11.9, HAProxy CE 3.4.9 with Data Plane API 3.4.8.
> The layer-4 rows, the rows that held `?` and the cells changed in this pass were
> checked against these versions' documentation; a cell the check could not
> settle keeps its value from the 2026-11-04 pass, or `?`.
>
> **Rechecked on 2026-12-19** for v1.12.0, every competitor column, against
> Pingora 0.9.1, Sozu 2.3.8, Nginx 1.30.9 (1.31.11 mainline where named),
> Traefik 3.8.3, BunkerWeb 1.6.20, Caddy 2.11.9 with caddy-l4 0.1.3, HAProxy
> CE 3.4.10 and 3.5.1 with Data Plane API 3.5.0, and Envoy 1.40 for the
> upgrade rows: each project's documentation, and its source where the
> documentation is silent. A feature that only a mainline or an unreleased
> branch has stays out of the cell and is named in a note. The one `?` left
> is Traefik's cache predictor: no catalog plugin was found with one, which
> does not prove none exists.
> The transparent TCP proxying row was added on 2026-12-22 against the same
> versions, none of which had a newer release by then.
>
> Every cell describes the FREE edition as documented by its own project. The
> Pingora column is a framework, not a shipped proxy: an `N` there usually
> means "no module exists to build on", not "a product is missing a feature".
> The HAProxy management rows rest on the Data Plane API (Apache-2.0, free and
> official), not on the `haproxy` binary.
>
> A feature that needs a plugin, a third-party module or an external agent (an
> SPOA agent, a CrowdSec agent and its bouncer, fail2ban) is `Plug`, for every
> product. Modules a project publishes itself (nginx.org's `nginx-module-acme`,
> `nginx-module-otel`, `nginx-module-geoip`) count as built-in. For Caddy,
> built-in means the standard `caddy` build; anything that needs `xcaddy build
> --with ...` is `Plug`.

---

## 1. Proxy & Routing

| Feature | Lorica | Pingora | Sozu | Nginx | Traefik | BunkerWeb | Caddy | HAProxy |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| HTTP/HTTPS reverse proxy | Y | Y | Y | Y | Y | Y | Y | Y |
| Host-based routing | Y | P | Y | Y | Y | Y | Y | Y |
| Path-based routing | Y | P | Y | Y | Y | Y | Y | Y |
| Path rewriting (regex) | Y | P | Y | Y | Y | P | Y | Y |
| WebSocket proxying | Y | Y | Y | Y | Y | Y | Y | Y |
| gRPC proxying | Y | Y | Y | Y | Y | Y | Y | Y |
| gRPC-Web to gRPC bridge | Y | Y | N | N | Y | N | Plug | N |
| HTTP/2 upstream (h2c) | Y | Y | Y | Y | Y | Y | Y | Y |
| HTTP/3 (QUIC) | N | N | N | P | Y | Y | Y | Y |
| TLS termination | Y | Y | Y | Y | Y | Y | Y | Y |
| SNI-based cert selection | Y | P | Y | Y | Y | Y | Y | Y |
| Wildcard cert support | Y | P | Y | Y | Y | Y | Y | Y |
| Catch-all fallback host | Y | P | Y | Y | Y | P | Y | Y |
| Domain redirects (301) | Y | P | Y | Y | Y | Y | Y | Y |
| Direct status responses | Y | P | P | Y | P | P | Y | Y |
| Custom error pages and maintenance mode per route | Y | P | P | Y | P | P | Y | Y |
| Response compression (gzip, brotli, zstd) | Y | Y | N | P | Y | Y | P | P |
| Connection pooling | Y | Y | Y | Y | Y | P | Y | Y |
| Sticky sessions (cookie) | Y | P | Y | Y | Y | Paid | Y | Y |
| Forward auth | Y | N | N | Y | Y | Y | Y | P |
| Header-based routing | Y | P | Y | Y | Y | N | Y | Y |
| Canary / traffic split (weighted) | Y | P | P | Y | Y | N | P | Y |
| Response body rewriting | Y | P | N | Y | Plug | P | Plug | P |
| TCP/L4 proxying | Y | P | Y | Y | Y | P | Plug | Y |
| UDP proxying | Y | N | Y | Y | Y | P | Plug | Paid |
| TLS passthrough routed by SNI (layer 4) | Y | P | Y | Y | Y | N | Plug | Y |
| TLS termination on a TCP listener | Y | P | N | Y | Y | P | Plug | Y |
| PROXY protocol accepted, from trusted sources only | Y | P | P | Y | Y | Y | Y | Y |
| PROXY protocol sent to backends | Y | N | P | P | Y | P | Y | Y |
| Transparent TCP proxying (the backend sees the client's address) | Y | P | N | Y | N | P | N | Y |
| Protocol detection on a shared TCP port | Y | P | N | P | P | N | Plug | Y |

### Lorica Notes

- **TLS termination** - Lorica terminates TLS with rustls only, with aws-lc-rs (AWS-LC) as its crypto provider; no OpenSSL, BoringSSL or s2n is linked. The competitors terminate TLS with their own stacks (Go `crypto/tls` for Traefik, OpenSSL or a compatible library such as AWS-LC or wolfSSL for HAProxy).
- **BunkerWeb layer-4 cells** - its "Protect UDP/TCP applications" page carries an "Experimental feature ... not production-ready" banner and its web UI does not manage stream services, hence `P` on its TCP, UDP and TCP-TLS rows, as a feature its own project documents as experimental is `P` throughout this table. It forwards a stream port to one upstream: no SNI routing (`ssl_preread` is not used), no protocol detection; it sends PROXY v1 only through the global switch that also makes every listener require it, hence `P` there.
- **Host matching** - case-insensitive, and a trailing dot or an IPv6 literal with a port resolves to the same route (canonical hostnames, fixed in v1.10.2); since v1.10.5 an IPv6 literal however it is written, and an IPv4 address only in dotted decimal, as browsers send it.
- **Layer-4 rows** (v1.11.0) - Lorica sends a PROXY header from TCP streams (v1 or v2) and UDP streams (v2, per datagram), never from HTTP routes; Caddy's row is the reverse, sent from its HTTP transport. Nginx 1.30 sends v1 only, v2 being in the 1.31 mainline, and Sozu 2.3.8 accepts and sends v2 only and believes a header from any peer of an `expect_proxy` listener (a trusted-source list is only on its unreleased main branch), hence `P`. Pingora's `P` cells are building blocks (`ServerApp`, the L4 connectors, `PreTlsProcess`) with no proxy app on top. HAProxy CE has no general UDP proxying; HAProxy Enterprise does.
- **Protocol detection on a shared TCP port** (v1.12.0) - a `detect` stream reads a client's first bytes and routes TLS (by SNI and ALPN) and each protocol of a closed set (SSH and PostgreSQL among them; the set is `StreamMatcherKind` in `lorica-config/src/models/stream.rs`, described in [docs/streams.md](docs/streams.md#the-matchers)) to their own backends, refuses bytes no rule recognises, and sends a client that stays silent to one server-first backend only behind an allowlist or an acknowledgement; its HTTPS hairpin hands TLS to Lorica's own HTTPS listener with a PROXY v2 header, so 443 serves both. Checked on 2026-12-12 against each project's own documentation: Nginx's `ssl_preread` tells TLS from anything else (its "ssh and https on the same port" example maps an empty `$ssl_preread_protocol` to SSH) and names no other protocol, hence `P`; HAProxy matches any opening with `tcp-request inspect-delay` and `req.payload`, `req.proto_http` and `req.ssl_hello_type` ACLs written by the operator, hence `Y`; Traefik's TCP routers match `HostSNI`, `HostSNIRegexp`, `ClientIP` and `ALPN`, with HTTP routers taking over an entrypoint when no TCP router matches, and no matcher for SSH or PostgreSQL, hence `P`; Caddy needs the `caddy-l4` plugin, built with `xcaddy`. Sozu's TCP listener routes TLS by SNI and ALPN and, once one frontend on it is SNI-scoped, rejects anything that is not a ClientHello (`tcp.sni_preread.rejected.not_tls`, checked on 2026-12-19), hence `N`. sslh, which has no column here, documents probes for HTTP, TLS with SNI and ALPN, SSH, WireGuard, OpenVPN, tinc, XMPP and SOCKS5, plus regular expressions. Pingora ships the pieces and no detector: a `ServerApp` receives the raw stream, `Peek::try_peek` and `Stream::rewind` read and push back its first bytes, and its only built-in sniff tells an h2c preface from HTTP/1.1 on a plaintext HTTP listener, hence `P`.
- **Transparent TCP proxying** (v1.12.0) - a TCP stream with `transparent` connects to its backends from the client's address (`IP_TRANSPARENT`), which needs `CAP_NET_RAW` or `CAP_NET_ADMIN` and policy routing that sends the backends' replies back through the node (`docs/streams.md`, `docs/security/hardening-guide.md`). Lorica offers it on TCP streams only, not on UDP streams or HTTP routes. Nginx's `proxy_bind $remote_addr transparent` covers its stream (TCP and UDP) and http modules alike, and HAProxy CE's `source 0.0.0.0 usesrc clientip` everything it proxies (TCP and HTTP; the Linux build enables it). Pingora's `BindTo` takes a local address with no transparent option, and it binds before the socket hook runs, so an application has to leave it unset and bind in the hook or bring its own connector, hence `P`. BunkerWeb exposes no setting for it; a `server-stream` or `server-http` custom configuration can carry nginx's directive, hence `P`. Sozu, Traefik and Caddy have no source-address option of this kind: Caddy's maintainers closed the request ([caddy#6262](https://github.com/caddyserver/caddy/issues/6262)) in favour of the PROXY protocol, and caddy-l4 0.1.3's upstream `local_address` picks one of the host's own addresses without `IP_TRANSPARENT`.
- **Response body rewriting and direct status responses, other columns** - HAProxy has no directive for body rewriting, but its built-in Lua API rewrites bodies from a filter the operator writes (`core.register_filter()`, `HTTPMessage.set`), hence `P`. Traefik returns a fixed status only from the `return` directive of its Kubernetes Ingress NGINX provider's snippet annotations, which the file, label and KV providers cannot set, hence `P`. Sozu 2.3.8 answers from a frontend only a redirect, a 401 or a silent close (its `redirect = "answer"` is unreleased), hence `P`. BunkerWeb returns a fixed status only from a custom configuration snippet, and its `REVERSE_PROXY_KEEPALIVE` "does not create a connection pool by itself" without a hand-written upstream block, hence `P` on both rows. Pingora's `P` on rewriting, redirects, body rewriting and the weighted split rests on the same kind of hooks as its routing cells (`upstream_request_filter`, `response_body_filter`, `Weighted` selection); Sozu's weighted split is per-backend weights with no group split, hence `P`, as Caddy's.
- **Clients dialing an IP** (v1.10.5) - a client that sends no SNI gets the certificate whose IP SAN is the address it connected to, so a route named by an IP is served over HTTPS without a DNS name. Every competitor treats this as table stakes, so it carries no row.

### Gaps for Lorica

- ~~TCP/L4 and UDP proxying~~ - Implemented in v1.11.0 at parity with the table stakes of nginx `stream {}` and HAProxy `mode tcp`: TLS passthrough with SNI and ALPN routing, layer-4 TLS termination, PROXY protocol both ways, UDP bounded by default against reflection. v1.12.0 goes beyond: weighted power of two choices, transparent TCP streams, active UDP health checks with a check port, protocol detection on a shared port with the HTTPS hairpin, the live transfer of stream connections across a hot upgrade, and the import of nginx `stream {}` blocks.
- **Layer-4 features Lorica does not have** - refused in writing in the [Epic 12 PRD](docs/prd/epic-12-v1.11.0.md): hashing on an arbitrary key (`hash $variable`), generic stick tables, agent checks, arbitrary payload inspection (`tcp-request content`, njs), PROXY protocol accept on UDP, Unix socket backends, DTLS termination, QUIC routing. Not refused and not built: DNS SRV records for backends (nginx `service=`, open source since 1.27.3; HAProxy SRV labels) and slow start (HAProxy `slowstart`, community edition). [docs/streams.md](docs/streams.md#coming-from-nginx-or-haproxy) maps each nginx directive.
- **HTTP/3 (QUIC)** - Caddy (since 2.6), Traefik v3 and HAProxy (frontend QUIC since 2.8) have production support, BunkerWeb enables NGINX's QUIC by default, and Nginx still documents `ngx_http_v3_module` as experimental. Upstream Pingora has no QUIC code: [issue #95](https://github.com/cloudflare/pingora/issues/95) is open and labelled a long-term goal, and the `quiche::h3` PRs #514 and #524 were closed unmerged. Long-term gap.

---

## 2. Load Balancing

| Algorithm | Lorica | Pingora | Sozu | Nginx | Traefik | BunkerWeb | Caddy | HAProxy |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Round Robin (weighted) | Y | Y | Y | Y | Y | P | Y | Y |
| Least Connections | Y | N | Y | Y | P | N | Y | Y |
| Power of two choices | Y | N | Y | Y | P | N | Y | Y |
| Peak EWMA | P | N | Y | N | P | N | N | N |
| Consistent Hash | Y | Y | Y | Y | Y | N | Y | Y |
| Random | Y | Y | Y | Y | N | N | Y | Y |
| IP Hash | Y | Y | Y | Y | Y | Paid | Y | Y |
| Health-aware filtering | Y | Y | Y | P | Y | Paid | Y | Y |
| Traffic mirroring | Y | N | N | Y | Y | N | Plug | Plug |

### Lorica Notes

- **IP Hash** - Lorica has no algorithm under that name, and does not need one: `consistent_hash` is a ketama ring keyed on the client IP, X-Forwarded-For aware when the immediate peer is in `trusted_proxies`. The operator-visible property is the one Nginx's `ip_hash` delivers, a client that keeps reaching the same backend. What differs is the remap when the backend set changes: the ring moves roughly 1/N of the clients, a modulo over N backends moves nearly all of them. A separate modulo variant would be strictly worse and is not planned.
- **Power of two choices** (v1.12.0) - `p2c`, on routes and on TCP and UDP streams: two distinct backends drawn in proportion to their weight, the one with fewer open connections wins (`power_of_two_choices` in `lorica/src/proxy_wiring/lb.rs`). Checked on 2026-12-19: Nginx `random two` (open source, weighted, `least_conn` by default), HAProxy `balance random(2)`, Caddy `lb_policy random_choose 2` and Sozu `POWER_OF_TWO` (load per unit of weight) are equivalents; Traefik's `p2c` strategy exists for HTTP services only, its TCP services balancing by weighted round robin alone, hence `P`; Pingora's selection module ships round robin, random and hashing only. BunkerWeb's free reverse proxy sends each location to one upstream and its PRO load balancer offers round robin and sticky modes only, hence `N`. Its weighted round robin is `P`: `REVERSE_PROXY_HOST` takes one URL, and a pool needs an NGINX `upstream` block with `weight=` written in an `http` custom configuration, which its documentation describes; the PRO load balancer documents no weights.
- **Least Connections, Traefik** - Traefik 3.8's strategies are `wrr`, `p2c`, `hrw` and `leasttime`; `p2c` and `leasttime` weigh active connections, but behind a random draw or together with response time, and there is no plain least-connections strategy, hence `P`.
- **Consistent Hash** - the ring is keyed on the client IP only. Nginx, HAProxy and Caddy can also hash an arbitrary key (URI, header, cookie); Lorica cannot.
- **Peak EWMA** - the `PeakEwma` strategy is a plain latency EWMA: each response latency feeds a moving average, the backend with the lowest score wins, and a bounded share of calls explores backends that have no score yet. The score does not rise toward a latency peak or with in-flight load, which is what a peak EWMA does, hence `P`. Pingora ships no EWMA selector; the tracker is Lorica's own code (`lorica/src/proxy_wiring/lb.rs`). Traefik's `leasttime` strategy scores a server by its average response time weighted by its active connections, also short of a peak EWMA, hence `P` too. Nginx's `least_time` is free only in the 1.31 mainline, not in the 1.30 stable branch. Sozu's `load_metric = "connection_time"`, read by its `LEAST_LOADED` and `POWER_OF_TWO` policies, is a real peak EWMA, decayed and re-stamped at each read; it measures the connection setup, not the response, hence `Y` with that caveat.

### Lorica Strengths

- **Traffic mirroring** - Nginx (`ngx_http_mirror_module`, core since 1.13.4), Traefik, and Lorica ship this natively; Caddy and HAProxy need a plugin or an SPOA agent. Lorica's implementation adds request-body mirroring up to a configurable cap, deterministic sampling on a hash of the request id, and a per-route concurrency cap under a global cap, both set node-wide, so a slow shadow cannot starve other routes' mirrors - guardrails that the Nginx directive leaves to the operator.

### Gaps for Lorica

- ~~Least Connections~~ - Implemented in v1.2.0.

---

## 3. Security

| Feature | Lorica | Pingora | Sozu | Nginx | Traefik | BunkerWeb | Caddy | HAProxy |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| WAF engine (OWASP rules) | Y | N | N | Plug | Plug | Y | Plug | Plug |
| Custom WAF rules | Y | N | N | Plug | Plug | Y | Plug | Plug |
| IP blocklist (auto-fetched) | Y | N | N | Plug | Plug | Y | Plug | Plug |
| Rate limiting per route | Y | P | P | Y | Y | Y | Plug | Y |
| Auto-ban (repeat offenders) | Y | N | N | Plug | Plug | Y | Plug | P |
| Trusted proxies (XFF) | Y | N | P | Y | Y | Y | Y | P |
| DDoS protection (flood) | Y | N | P | P | P | P | Plug | P |
| Slowloris detection | Y | P | P | P | P | P | P | P |
| Security header presets | Y | N | N | N | P | Y | N | N |
| IP allowlist/denylist | Y | N | N | Y | Y | Y | Y | Y |
| CORS per route | Y | N | N | P | Y | Y | P | P |
| Basic auth per route | Y | N | Y | Y | Y | Y | Y | Y |
| Bot detection (PoW / captcha / cookie) | Y | N | N | Plug | Plug | Y | Plug | Paid |
| Country blocking (GeoIP) | Y | N | N | P | Plug | Y | Plug | P |
| ASN-based bypass / filter | P | N | N | N | Plug | Y | Plug | P |
| Request body scanning | Y | N | N | Plug | Plug | Y | Plug | Plug |
| Request body size limit and connection cap per route | Y | P | P | Y | Y | Y | P | Y |
| Layer-4 connection caps and new-connection rate limits | Y | P | P | P | P | P | N | Y |
| mTLS client verification | Y | Y | Y | Y | Y | Y | Y | Y |
| Connection pre-filter (pre-TLS CIDR) | Y | P | N | P | N | P | P | Y |
| AI / LLM crawler deny-list (verified) | Y | N | N | N | Plug | P | Plug | Paid |

### Lorica Notes

- **Layer-4 caps** (v1.11.0) - per stream and per source connection or session caps, a cap on connections still reading a PROXY header or a ClientHello, and new-connection rates per stream and per source. Nginx `stream` caps connections (`limit_conn`) with no new-connection rate, Traefik caps connections per source (`InFlightConn`), BunkerWeb caps stream connections, and Sozu caps concurrent connections and UDP flows; HAProxy limits both with `rate-limit sessions` and stick-table connection rates.
- **ASN** - an ASN only exempts a client from the bot challenge, as one category of the bypass matrix. There is no ASN block or allow filter, and it needs an ASN database configured, which is off by default. BunkerWeb's free core blacklists, whitelists and greylists by ASN. HAProxy filters by ASN as it does by country, through `map_ip` on a list the operator supplies, hence `P` on both rows. Traefik's core has no ASN support; the catalog plugin "GeoBlock ASN" (`T0ut4t1s/traefik-geoblock-asn`) blocks and allows by ASN through the external GeoJS API, hence `Plug`.
- **DDoS protection, other columns** - Traefik's `rateLimit` and `inFlightReq` middlewares are the same primitives as Nginx's `limit_req` and `limit_conn`, hence `P` for both; Caddy has no rate limiting in its standard build, hence `Plug`, as on the rate-limiting row. Pingora's HTTP/1 server bounds each header and body read with a default `read_timeout`, hence `P` on slowloris, as for the timeouts of the others.
- **Connection pre-filter, Caddy** - its standard build refuses a ClientHello from an address outside `tls.handshake_match.remote_ip` ranges before the handshake, in JSON configuration only and on TLS listeners only, hence `P`; the Summary's "at TCP accept" row still leaves it out, as it decides at the ClientHello. Sozu 2.3.8 has no source-address allow or deny list: its per-IP and per-subnet caps count connections, after the cluster is resolved, hence `N`.
### Lorica Strengths

- **Built-in WAF** with OWASP CRS-inspired rules (Lorica's own regexes, numbered after the CRS, held in `lorica-waf/src/rules.rs`; it does not run the CRS itself) - only BunkerWeb, which runs ModSecurity with the OWASP CRS, matches this out of the box. Nginx, Traefik and Caddy need a plugin, HAProxy the third-party Coraza SPOA agent (OWASP Coraza, pre-1.0).
- **Auto-ban** - Only BunkerWeb ships it turnkey (Bad Behavior plugin). HAProxy builds it from stick tables; Nginx, Traefik and Caddy need fail2ban or a CrowdSec agent and bouncer.
- **IP blocklist auto-fetch** - Only BunkerWeb has it built in (Blacklist plugin + BunkerNet). Nginx, Traefik, Caddy and HAProxy consume CrowdSec blocklists through a bouncer and an external agent.
- **Slowloris detection** - a per-route threshold on how long the request headers take to arrive, on top of the global header timeout. Nginx, BunkerWeb (`CLIENT_HEADER_TIMEOUT`, `CLIENT_BODY_TIMEOUT`), Sozu, Traefik, Caddy and HAProxy mitigate the same attack with header and body timeouts.
- **Connection pre-filter at TCP accept** - CIDR allow/deny evaluated before the TLS handshake, hot-reloaded without rebuilding listeners.
- **AI / LLM crawler deny-list** (v1.6.0) - the only built-in curated list with per-vendor verification outside HAProxy's Enterprise Bot Management Module. BunkerWeb's free `robotstxt` plugin ships community AI-crawler lists but only ADVERTISES them in `robots.txt`; Lorica serves the same advisory file AND enforces the policy per route, with forward-confirmed rDNS or bundled published IP ranges where the vendor offers one, a counted User-Agent-only match where it does not, and an explicit stance on a spoofed User-Agent.

### Gaps for Lorica

- ~~Basic auth per route~~ - Implemented in v1.2.0.
- ~~mTLS client verification~~ - Implemented in v1.3.0.
- ~~Bot detection~~ - Implemented in v1.4.0 (three modes: cookie, JavaScript PoW, image captcha). Five-category bypass matrix (IP CIDR, ASN, country, User-Agent regex, rDNS with forward confirmation).
- ~~Country blocking~~ - Implemented in v1.4.0 (GeoIP via DB-IP Lite Country, weekly auto-update once enabled, per-route allowlist / denylist).

---

## 4. Caching

| Feature | Lorica | Pingora | Sozu | Nginx | Traefik | BunkerWeb | Caddy | HAProxy |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| HTTP response cache | Y | P | N | Y | Plug | Y | Plug | Y |
| Cache lock (thundering-herd protection) | Y | Y | N | Y | Plug | Paid | Plug | N |
| LRU eviction | Y | Y | N | Y | Plug | Y | Plug | Y |
| Per-route toggle | Y | P | N | Y | Plug | Y | Plug | Y |
| Cache-Control respect | Y | P | N | Y | Plug | Y | Plug | Y |
| Cache purge API | Y | P | N | Plug | Plug | N | Plug | N |
| X-Cache-Status header | Y | N | N | P | Plug | Y | Plug | P |
| Vary header partitioning | Y | P | N | Y | Plug | Y | Plug | P |
| Stale-while-revalidate (background refresh) | Y | P | N | Y | Plug | Paid | Plug | N |
| Cache predictor (learn-uncacheable) | Y | Y | N | N | ? | N | N | N |

### Lorica Notes

- **HTTP response cache** - in memory only, with a fixed size per process (`CACHE_SIZE_LIMIT` in `lorica/src/proxy_wiring.rs`), and each worker holds its own cache. There is no disk tier, where Nginx's `proxy_cache` lives on disk.
- **Cache rows, other columns** - Traefik's cache cells rest on catalog plugins: Souin serves stale and revalidates in the background, and the traefik-http-cache-plugin evicts by LRU, hence `Plug` on both rows. HAProxy's cache treats an entry still being stored as a miss, so concurrent misses all reach the backend (`src/cache.c`, 3.5.0), hence `N` on the cache lock; its manual says nothing on the point.

### Lorica Strengths

- **Built-in HTTP cache** - Nginx, HAProxy and BunkerWeb (NGINX `proxy_cache` in its free reverse-proxy plugin) match this natively. Traefik OSS and Caddy need the Souin or cache-handler plugin; Traefik's native cache is a paid Traefik Hub middleware.
- **Cache purge API** - Not available natively in Nginx OSS, HAProxy or BunkerWeb. Pingora provides the PURGE hooks Lorica builds on.
- **Stale-while-revalidate with background refresh** - shared with Nginx (`proxy_cache_background_update`, a background subrequest while the stale response is served). HAProxy has none, and BunkerWeb's background update is PRO.
- **Cache predictor** - a sharded LRU (`CACHE_PREDICTOR_SHARDS` in `lorica/src/proxy_wiring.rs`) remembers deterministically-uncacheable responses so future requests for the same key skip the cache state machine entirely. Only Pingora's framework ships the equivalent.

---

## 5. TLS & Certificates

| Feature | Lorica | Pingora | Sozu | Nginx | Traefik | BunkerWeb | Caddy | HAProxy |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| ACME HTTP-01 | Y | N | N | Y | Y | Y | Y | P |
| ACME DNS-01 | Y | N | N | N | Y | Y | Plug | P |
| ACME TLS-ALPN-01 | N | N | N | Y | Y | Paid | Y | N |
| AD CS enrollment (CES, Kerberos) | Y | N | N | N | N | N | N | N |
| Auto-renewal | Y | N | N | Y | Y | Y | Y | P |
| Multi-domain SAN | Y | N | N | Y | Y | Y | Y | P |
| Wildcard via DNS-01 | Y | N | N | N | Y | Y | Plug | P |
| SNI hot-swap | Y | P | Y | Y | Y | N | Y | Y |
| CRL support | P | P | Y | Y | Plug | Y | Plug | Y |
| OCSP stapling | Y | P | N | Y | Y | Paid | Y | Y |
| mTLS client certs | Y | Y | Y | Y | Y | Y | Y | Y |
| Certificate export to the filesystem | Y | N | N | Y | P | P | P | Y |

### Lorica Notes

- **SNI hot-swap, Nginx** - since 1.15.9 `ssl_certificate` takes variables and loads the file at the handshake, and since 1.27.4 `ssl_certificate_cache ... valid=` re-reads it on a timer, so a renewed certificate is served without a reload, hence `Y`. BunkerWeb does not configure it that way and reloads, hence `N`. Pingora's `P` on OCSP stapling rests on the TLS library its listener exposes (`TlsSettings` derefs to the OpenSSL or BoringSSL acceptor builder), as its CRL cell does.
- **HAProxy ACME** - built into HAProxy for http-01, dns-01 and dns-persist-01, but its section of the 3.4 and 3.5 manuals says "This feature is experimental" and needs `expose-experimental-directives`, and dns-01 needs the Data Plane API (or another tool) to reach the DNS provider, hence `P` on the ACME, renewal and DNS-01 wildcard rows, as a feature its own project documents as experimental is `P` throughout this table (Nginx's HTTP/3, Traefik's OTLP logs). The multi-domain SAN row is about issuance (Sozu, which serves SAN certificates but issues none, is `N`), so HAProxy's ACME `domains` list is `P` there too.
- **BunkerWeb certificate export** - certbot's PEM files sit under `/var/cache/bunkerweb/letsencrypt/etc/live/` on every instance and the API serves a certificate archive to admins, with no export setting or chosen path, hence `P`, as Caddy's.

### Lorica Strengths

- **ACME DNS-01 with 4 providers, 3 in the packaged build** (Cloudflare, Route53, OVH, Alibaba Cloud DNS) + manual mode. Traefik ships many more DNS providers built in, and Caddy offers many as caddy-dns plugins (none in the standard build); Lorica's spread covers the common European-centric set plus Alibaba Cloud DNS for domains hosted there. Route 53 is an opt-in Cargo feature (not in the default `.deb` / `.rpm` build) to keep the AWS SDK dep graph out of the default binary.
- **Internal certificates from Active Directory Certificate Services** (v1.10.0, first packaged in v1.10.1) - Lorica enrolls, renews and adopts certificates from an AD CS authority through its Certificate Enrollment Web Service, with Kerberos and a TLS channel binding, so an internal PKI is served the way Let's Encrypt is. The others serve public names through ACME and leave an AD CS estate to a separate enrollment tool or a manual CSR workflow.
- **SNI hot-swap** via arc-swap - zero-downtime cert rotation.
- **Per-route mTLS policy** - chain verification at the TLS listener plus per-route enforcement knobs (`required`, org allowlist) that hot-reload without restart. Nginx, Caddy, Traefik and HAProxy also scope client-certificate verification per host name, and BunkerWeb's free mTLS plugin per service and per path (`MTLS_URL`); Nginx and HAProxy can express an organization allowlist in configuration, where BunkerWeb only forwards the verification result to the backend. Lorica's difference is the organization allowlist as a turnkey per-route field.
- **One outbound TLS policy** (v1.10.2) - the outbound clients (ACME, DNS providers, notifications, GeoIP and blocklist downloads, OCSP, OIDC keys, forward auth, mirroring, the MCP client, the CLI) are built from `lorica-tls/src/http_client.rs`, and a clippy lint refuses a client built anywhere else; the opt-in Route 53 SDK keeps its own stack. Upstream TLS verifies against the system roots, with a per-backend SNI override and a per-backend skip-verify.

### Gaps for Lorica

- ~~mTLS client verification~~ - Implemented in v1.3.0.
- ~~OCSP stapling~~ - Implemented in v1.2.0.
- **CRL on downstream client certificates** - Lorica checks CRLs on upstream server certificates (`--upstream-crl-file`, reloaded on a timer) and on the fleet's own certificates, but not on client certificates presented to an mTLS route. Nginx, HAProxy, Sozu and BunkerWeb check those, hence `P`.

---

## 6. Monitoring & Observability

| Feature | Lorica | Pingora | Sozu | Nginx | Traefik | BunkerWeb | Caddy | HAProxy |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Passive SLA monitoring | Y | N | N | N | N | N | N | N |
| Active SLA probes | Y | P | Y | Paid | Y | Paid | Y | Y |
| Prometheus metrics | Y | P | Plug | Plug | Y | Paid | Y | Y |
| Grafana dashboard shipped with the project | Y | N | N | Plug | Y | Paid | N | N |
| Real-time access logs (WS) | Y | N | N | N | N | P | N | N |
| Built-in load testing | Y | N | N | N | N | N | N | N |
| SLA breach alerts | Y | N | N | N | N | N | N | N |
| OpenTelemetry tracing (OTLP) | P | P | N | Y | Y | N | Y | Plug |
| Structured JSON logs | Y | P | P | Y | Y | P | Y | Y |
| Syslog export (RFC 5424, TCP + TLS) | Y | N | N | N | N | P | N | Y |
| OTLP log export (logs signal) | P | N | N | N | P | N | Plug | Plug |
| Conditional request + response capture | Y | P | N | P | P | P | P | P |
| Per-connection layer-4 access log | Y | N | P | Y | N | N | Plug | Y |

### Lorica Notes

- **OpenTelemetry tracing and OTLP log export** - both need a binary built with `--features otel`; the `.deb`, the `.rpm` and the Dockerfile build without it, hence `P`, as a feature that needs a rebuild is not counted built in for anyone else. W3C `traceparent` propagation is always on.
- **Grafana dashboard** - `dist/grafana/lorica-dashboard.json` covers the HTTP plane: request rate, latency percentiles, 4xx and 5xx rates, active connections, backend health and EWMA scores, certificate expiry, WAF events, host CPU and memory. It has no panel for streams, the cluster, ACME or the automation plane, whose families `/metrics` exports all the same, and the packages do not install it: it is imported by hand. Since 1.12.0 every query names a metric Lorica exports, which a test holds, and the latency panel fills under `--workers` as well; before, most queries named `lorica_lorica_*` and those panels stayed empty.
- **Prometheus, Sozu** - Sozu exports StatsD; Prometheus needs an external `statsd_exporter`, hence `Plug`.
- **Layer-4 access log** (v1.11.0) - one row per TCP connection, UDP session and refusal, with one end reason from a closed set. Sozu logs TCP sessions but not UDP, hence `P`. Traefik's access log covers HTTP only up to 3.8.3; a TCP access log ([PR #11998](https://github.com/traefik/traefik/pull/11998)) was merged on 2026-12-15 for its next minor release, not yet published. caddy-l4 writes one undocumented debug-level line per connection and per UDP session with addresses, bytes and duration but no end reason, hence `Plug`.
- **Other columns** - Traefik's OTLP log export sits behind `experimental.otlpLogs`, hence `P`. BunkerWeb's access log has no JSON format (its `LOG_FORMAT` has no room for `escape=json`; only the ModSecurity audit log is JSON), hence `P` on structured logs. Its Grafana dashboard reads the PRO Prometheus exporter, hence `Paid`. HAProxy and Caddy ship no Grafana dashboard; the popular HAProxy ones on grafana.com are community-made. Sozu's active HTTP and TCP health checks per cluster earn the `Y` that the same kind of check earns Traefik, Caddy and HAProxy on active probes. Pingora's `P` on capture rests on its body-filter and `logging` hooks. Sozu 2.3.8 only passes a W3C `traceparent` along, creates no spans and has no OTLP exporter, and even that needs a cargo feature its release builds leave out, hence `N` on tracing.

### Lorica Strengths

- **Traffic history** (v1.12.2) - requests, 5xx, response time and what security refused, charted over 60 days from a database Lorica keeps itself, for one node or the whole cluster. No Prometheus and no Grafana to run for it.
- **Passive SLA monitoring** - Unique feature. No competitor offers built-in SLA tracking from real traffic. Since v1.11.0 it counts a request the backend failed (connect refused or timed out, read timeout, reset) as a failure, and covers layer-4 streams too (availability, and connect latency on TCP).
- **Active SLA probes** - Combined with passive SLA, provides comprehensive uptime monitoring.
- **Built-in load testing** - Unique. No competitor includes this.
- **Real-time WebSocket log streaming** - access-log rows streamed to the dashboard over a WebSocket. BunkerWeb's web UI also live-tails its raw log files, over Server-Sent Events and for super-admins only, hence its `P`; HAProxy streams a log ring on its CLI socket (`show events -w`), not to a dashboard.
- **SLA breach alerts** - Unique: an alert on an SLA threshold, not only on a server state change (HAProxy's `email-alert`).
- **Syslog in RFC 5424 over TCP and TLS** (v1.7.0) - HAProxy is the only competitor that frames RFC 5424 and can wrap a log ring in TLS. Nginx's `syslog:` emits an RFC 3164 header over UDP or a unix datagram socket with no TLS path at all, BunkerWeb inherits that for its NGINX logs and sends its scheduler, UI and API logs over UDP or TCP through Python's `SysLogHandler`, still with no RFC 5424 framing or TLS, and Traefik and Caddy ship no syslog sink (Caddy's `net` writer is raw bytes with no framing).
- **OTLP LOG records** (v1.7.0, `--features otel`, not in the packaged builds) - Traefik v3.3+ is the only other first-party logs exporter, and it is still behind `experimental.otlpLogs`. HAProxy's is an out-of-tree addon that requires rebuilding HAProxy; Caddy's is a third-party module (`xorfox-llc/caddy-otlp-logs`); stock Caddy exports OTLP traces and metrics only. Everyone else exports traces or metrics and stops there.
- **Conditional capture of the whole exchange** (v1.8.0) - Nginx decides at log time (`access_log ... if=`, so on the status) but records headers and the request body only. Caddy's `log_append` can record the response body, in a mode its own documentation labels debug-only. BunkerWeb's ModSecurity audit log (`RelevantOnly`) keeps the request body on WAF matches and relevant statuses, and the response body once part `E` is added to `MODSECURITY_SEC_AUDIT_LOG_PARTS` (default `BCFH`), in ModSecurity's native format or as JSON. Traefik 3.8's `tap` middleware sends the request and the response, bodies included, as JSON records to a service, with no predicate and no redaction. None of them combines request-side buffering predicates, credential redaction and one structured record. Lorica decides buffering on request-side predicates, emission on the status, latency or upstream error, redacts credentials, and emits one structured record that joins the access-log row on `request_id`.

### Gaps for Lorica

- ~~OpenTelemetry tracing~~ - Implemented in v1.4.0 as an off-by-default Cargo feature (`otel`), not built into the `.deb`, the `.rpm` or an image built from the `Dockerfile`. W3C trace context propagation, per-request spans with OTel HTTP semconv, log/trace correlation. Non-OTel users do not pay the dep-graph cost.
- ~~SIEM export~~ - Implemented in v1.7.0 (syslog RFC 5424 over UDP / TCP / TCP+TLS, and OTLP log records under `--features otel`), extended in v1.8.0 with capture records and a per-event-kind switch on each sink.
- ~~Structured JSON logs to file/syslog~~ - Implemented in v1.2.0.

---

## 7. Management & Dashboard

| Feature | Lorica | Pingora | Sozu | Nginx | Traefik | BunkerWeb | Caddy | HAProxy |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Web dashboard (full CRUD) | Y | N | N | Paid | P (RO) | Y | N | P |
| REST API (full CRUD) | Y | N | N | Paid | P (RO) | Y | Y | Y |
| Config export/import | Y | N | Y | N | N | Y | Y | Y |
| Nginx config import | Y | N | N | - | P | N | Plug | N |
| Notification channels | Y | N | N | N | N | Plug | N | P |
| SMTP/Slack/Webhook alerts | Y | N | N | N | N | Plug | N | P |
| CLI management | P | N | Y | Y | N | Y | Y | Y |
| Multi-user RBAC (management plane) | Y | N | N | N | Paid | P | P | P |
| Tamper-evident audit log (hash chain) | Y | N | P | N | N | N | N | P |
| Multi-node control plane (built-in) | Y | N | N | N | Paid | Y | P | Paid |
| Scoped API tokens (management plane) | Y | N | N | N | N | Y | P | N |
| OIDC / workload identity for CI | Y | N | N | N | N | N | N | N |
| Management MCP server (read / config / admin tiers) | Y | N | N | N | Paid | P | N | Plug |
| Ephemeral CI environments (route, backends and certificate in one call, with a TTL) | Y | N | N | N | N | N | N | N |
| Automation writes cannot weaken a route's access controls | Y | N | N | N | N | N | N | N |
| **Docker label discovery** | **N** | N | N | N | Y | Y | Plug | N |
| **Kubernetes Ingress** | **N** | N | N | Y | Y | Y | P | Y |
| **Config providers (etcd/Consul)** | **N** | N | N | N | Y | N | N | P |

### Lorica Notes

- **Nginx automation cells** - Nginx OSS has no configuration write API: the REST API is Plus, and the free Control API of the 1.31 mainline (1.31.5, `--with-control-api`) only dumps the configuration and triggers a reload, so it has no automation surface to bound. That Control API, `nginx -T` aside, is also why Nginx stays `N` on config export/import in the stable column. Nginx has no management MCP server of its own: `nginx/nginx-mcp-js` holds recipes for proxying MCP traffic.
- **CLI management** - the `lorica` CLI covers key rotation, unban, hot upgrade, the cluster lifecycle and break-glass, and minting automation and MCP tokens. Route, backend and certificate CRUD goes through the dashboard or the API, hence `P`.

### Lorica Strengths

- **Full CRUD dashboard** - Only BunkerWeb matches this, with a separate web UI service on its own database where Lorica's is embedded in the binary. Traefik's dashboard is read-only. HAProxy's stats page is read-only by default; `stats admin` adds enabling and disabling servers.
- **Nginx config import** - a dashboard wizard, which since v1.12.0 also brings in `stream {}` blocks as streams; none of the tools below reads them (Caddy's adapter warns on `stream` as unsupported, Traefik's migration guide lists `stream-snippet` without an equivalent, BunkerWeb's script turns every `server` block into an HTTP one). Caddy's official-org `nginx-adapter` plugin converts an nginx.conf to Caddy JSON but is incomplete by its own README and has no wizard. Traefik's Kubernetes Ingress NGINX provider reads ingress-nginx annotations and a subset of NGINX directives in snippet annotations, with a migration guide, but it reads Kubernetes Ingress resources, not an nginx.conf, hence its `P`. BunkerWeb's repository carries `misc/nginx2bw.sh`, an undocumented script that scaffolds a BunkerWeb project from an nginx tree, copying each server block as a custom snippet rather than converting it.
- **Notification channels** (SMTP, Slack, Webhook) - built in. BunkerWeb sends attack alerts through free official Slack, Discord, Matrix and WebHook plugins (its built-in SMTP and webhook reporting are PRO), and HAProxy CE mails server state changes through `mailers` and `email-alert`, SMTP only, through the Lua script the project ships (mandatory since 3.3). The others have none.
- **Config export/import with diff preview** - Unique. Sozu, BunkerWeb, Caddy and HAProxy (Data Plane API) export and import configuration; Lorica previews the diff before applying it.
- **Multi-user RBAC** (v1.6.0) - three roles on the product's own management plane. Traefik's OSS dashboard has no accounts at all (RBAC is Hub). BunkerWeb's free web UI has a single admin (UI accounts and roles need the PRO User Manager), while its free API takes extra users with per-resource scopes from a bootstrap file. HAProxy's Data Plane API authenticates several users who are all full admins; its runtime API only has the coarse `level user | operator | admin` of the stats socket. Caddy scopes remote admin per client certificate, which is an ACL, not an account model.
- **Tamper-evident audit log** (v1.6.0) - Sozu records every command-socket mutation and HAProxy's Data Plane API versions each configuration with an MD5 and keeps backups, but neither CHAINS its entries nor ships a verification command. Lorica's chain is verifiable end to end and localises the earliest broken row; in a fleet each node's trail is its own chain, verified separately.
- **Multi-node control plane** (v1.7.0) - BunkerWeb is the only free competitor with a built-in equivalent: its scheduler pushes rendered configuration to instances listed in `BUNKERWEB_INSTANCES`, authenticated by an IP allowlist and an optional shared bearer token mirrored on every node. Lorica enrolls each follower under the fleet's own CA, so every node holds a distinct identity and the plane is mutually authenticated, and since v1.8.0 the control plane cuts the payload per recipient: a follower receives only the routes, backends, certificates and rules it serves, and never the rest of the fleet's topology. Bans apply fleet-wide, and a follower carries a break-glass command. Caddy coordinates ACME through shared storage and can push a configuration to one known address, but enumerates no roster; Traefik's clustered control plane is Traefik Enterprise and HAProxy's configuration push is Fusion, both paid. `peers` synchronises stick tables, not configuration.
- **Scoped API tokens** (v1.8.0) - BunkerWeb's free API is the one real peer, issuing Biscuit tokens with a TTL and per-resource permissions, on an API service separate from its web UI. Caddy's remote admin scopes paths and methods but the credential is a client certificate, and its local endpoint is unauthenticated; HAProxy's Data Plane API declares basic auth or mTLS with no scopes. Lorica's token also carries the hostname patterns and the backend CIDRs it may reach, which BunkerWeb's does not, and answers on an automation listener separate from the management plane, where BunkerWeb's scoped tokens and admin credentials share one API.
- **OIDC workload identity for CI** (v1.8.0) - unique. Every competitor's OIDC or JWT support authenticates PROXIED application traffic; none of them lets a CI job authenticate to the management plane with its own short-lived ID token. Lorica accepts a GitLab ID token under RS256 with a pinned issuer and audience and bound claims on the project or namespace path, on whether the ref and the environment are protected, and on the deployment tier, which removes the shared secret from the CI variables entirely.
- **Management MCP server** (v1.9.0) - three tiers (read, config, admin) that are scope sets on the automation tokens, one tier per token (fixed for the process over stdio, checked on every request over Streamable HTTP), every call in the audit chain. BunkerWeb ships an official free MCP server as a separate image, with a single global read-only switch, no per-client roles and no documented per-call audit; a single bearer token guards it, and its `/mcp/` endpoint stays open in read-only mode when no token is set. Traefik Labs' MCP server (October 2026) is read-only and needs a Traefik Hub licence. HAProxy has only third-party servers on its Runtime API.
- **Automation guard rails** (v1.8.0, v1.10.2) - one idempotent `environment` call binds a hostname, backends and a certificate for a review app, with a TTL and a reaper; since v1.10.2 an automation write cannot weaken a route's access controls, in place or through a delete, a rename or an alias drop (route protection records).

### Out of Scope by Design

- **Service discovery** (Docker labels, Kubernetes Ingress) and **config providers** (etcd, Consul, etc.) are deliberately out of scope. Lorica targets the **standalone edge / bastion** use case (runs in front of clusters, not inside them). Operators that need in-cluster service discovery are better served by Traefik. Lorica's positioning is "the bastion-class reverse proxy with a dashboard": cert auto-renewal, WAF, bot protection, GeoIP, SLA, auto-ban, audit trail, all in one binary that an SRE drops on a VM.

---

## 8. Reliability & Operations

| Feature | Lorica | Pingora | Sozu | Nginx | Traefik | BunkerWeb | Caddy | HAProxy |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Worker process isolation | Y | N | Y | Y | N | Y | N | N |
| Zero-downtime reload | Y | Y | Y | Y | Y | Y | Y | Y |
| Health checks (TCP/HTTP) | Y | Y | Y | Paid | Y | Paid | Y | Y |
| Active TCP health checks that speak the protocol (send / expect) | Y | P | N | Paid | Y | N | N | Y |
| Active UDP health checks (send a datagram, expect an answer) | Y | N | P | Paid | N | N | N | Paid |
| Circuit breaker | Y | N | P | P | Y | N | P | P |
| Graceful drain | Y | Y | Y | Y | Y | Y | Y | Y |
| Secrets encrypted at rest (AES) | Y | N | N | N | N | N | N | N |
| Retry with backoff | P | P | P | P | Y | P | P | P |
| Hot binary upgrade | Y | Y | Y | Y | N | N | N | Y |
| Established L4 connections and UDP sessions handed to the new binary at an upgrade | Y | N | N | N | N | N | N | N |

### Lorica Strengths

- **Live transfer of stream connections across a hot upgrade** (v1.12.0) - in workers mode the old generation hands its established TCP connections (both sockets, with the bytes its forwarding buffers held) and its UDP sessions (the upstream socket, so the backend sees one source port per client) to the new binary, which forwards them with no reconnect; TLS that Lorica terminates or originates, connections still in their first reads, and anything a failed handover leaves behind drain as before, never served by both generations or by neither. A per-stream and a node-wide switch turn it off. Surveyed on 2026-12-12 against each project's own documentation: nginx, HAProxy, Pingora, Traefik and Caddy, `caddy-l4` included, hand over listening sockets at most and drain established connections, hence `N`. Sozu (2.3.8) keeps a replacement worker's ingress paused until its configuration replay and readiness check succeed, as Lorica holds its new workers' UDP reads, then soft-stops the old worker, which closes its established TCP sessions on the first pass and its UDP flows, whose state "is not migrated", so neither moves to the new worker, hence `N` (checked on 2026-12-19; draining TCP sessions on a soft stop, `drain_timeout_seconds`, is on its unreleased main branch only). Envoy, which has no column here, also drains TCP on a hot restart, and since 1.40 keeps established `udp_proxy` sticky sessions on the draining parent until their idle timeout, the parent forwarding the datagrams of sessions it does not hold to the child. Lorica moves the sessions instead; only a session it cannot hand over stays with the old generation, the new one forwarding that client's datagrams to it through a bounded queue that counts what it drops (`FORWARD_QUEUE_DATAGRAMS`, `lorica-stream/src/transfer/slots.rs`). Two systems without a column here do transfer established TCP connections: MOSN, which ships the connection's read buffer with it, and Cloudflare's internal Oxy Splicer. No surveyed system transfers UDP session state. BunkerWeb documents no hot upgrade at all: its packages restart the service and a container upgrade recreates the containers, hence `N` on both rows.

- **Other columns** - BunkerWeb documents no hot upgrade: its packages restart the service and a container upgrade recreates the containers, hence `N`; its only retry settings are its gRPC plugin's `GRPC_NEXT_UPSTREAM*` (NGINX's `grpc_next_upstream`, with no delay), hence `P` on retries. Sozu 2.3.8 retries a failed connect at once on another backend; its exponential window delays the failed backend's next selection, not the retry, hence `P`, as Lorica's and Caddy's. Its graceful drain covers HTTP/1 and HTTP/2; a soft stop closes TCP sessions on its first pass, and draining them is on its unreleased main branch only.

- **Worker process isolation** with protobuf command channel - only Nginx, the NGINX-based BunkerWeb and Sozu have comparable models.
- **Circuit breaker** - failure tracking per (route, backend) with a half-open probe, so two routes sharing an upstream trip independently.
- **Active UDP health checks** (v1.12.0) - a shipped `dns` template or the operator's own datagram and expected answers, so a UDP backend that stops answering without sending ICMP (a hung resolver) leaves the pool; an ICMP port unreachable fails the probe at once. Checked on 2026-12-19: Sozu's `UDP_PROBE` mode (since 2.1.0) sends a configured datagram and takes any reply as healthy, but its companion TCP connect probe runs alongside it in every mode and both feed one success and failure count (`lib/src/udp/health.rs`, `lib/src/backends.rs` at 2.3.8), so a hung resolver whose TCP port still answers is not reliably marked down (read from the code, not run), hence `P`, where Lorica matches the answer against what the check expects; Nginx keeps `health_check udp` in its commercial subscription and HAProxy keeps `udp-check` send/expect in its Enterprise UDP module; Traefik's UDP services have no health check; caddy-l4's active check on a UDP upstream only dials it, which sends nothing; Pingora has no UDP proxying; BunkerWeb's only active checks are its PRO load balancer's HTTP and HTTPS probes, which do not apply to stream services. A `health_check_port` on any backend moves every probe to another port than the traffic port, as nginx Plus `health_check port=`, HAProxy `port` on a `server`, Traefik's TCP `healthCheck.port`, Sozu's `port` on its HTTP and TCP checks (its UDP datagram probe always targets the data port) and caddy-l4's `health_port` do; on the portless backends of a port-range stream it is what gives them a check.
- **Protocol-aware TCP health checks** (v1.11.0) - shipped templates and the operator's own send/expect probes, on the backends of routes and TCP streams, in plaintext TCP. HAProxy (`tcp-check`, `redis-check`, `mysql-check`) and Traefik (TCP `healthCheck` with `send` and `expect`) match it; Nginx keeps `match` in its commercial subscription, and Pingora's `TcpHealthCheck` only connects but its `HealthCheck` trait accepts a custom check.
- **Secrets encrypted at rest** - Lorica encrypts with AES-256-GCM the private keys, the DNS-provider, notification, log-sink and AD CS credentials and its HMAC keys, not the routes, backends and settings themselves (`lorica-config/src/store/`). No competitor encrypts the secrets of its configuration store at rest built in. Nginx (`ssl_password_file`) and HAProxy (`ssl-passphrase-cmd`) load passphrase-protected private keys, BunkerWeb encrypts only its 2FA seeds, and Caddy needs the `caddy-encrypted-storage` module for its certificate storage, listed on its download page but kept outside the standard build and the `caddyserver` organisation (in a Caddy maintainer's own repository).

### Gaps for Lorica

- **Retry backoff** - Retries shipped in v1.2.0 (`retry_attempts`, `retry_on_methods`, through the fork's `max_request_retries` hook) as immediate re-attempts on errors the framework marks retryable, and since v1.11.0 on a failed connection to the backend (`fail_to_connect`); there is no delay or backoff between attempts. Sozu backs off exponentially per backend; Caddy waits a fixed `lb_try_interval` between attempts, with no backoff, hence its `P`.
- ~~Hot binary upgrade~~ - Implemented in v1.6.0 (SuperAdmin-only, Ed25519-signature-verified; the old supervisor execs the new binary and hands over its listening sockets with `SCM_RIGHTS` over a Unix socket. Opt-in: every upload is refused until a public key is configured. Worker mode only: with `--workers 0` the binary is only staged. See `docs/hot-upgrade.md`).

---

## 9. Packaging & Deployment

| Feature | Lorica | Pingora | Sozu | Nginx | Traefik | BunkerWeb | Caddy | HAProxy |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| .deb package | Y | N | N | Y | N | Y | Y | Y |
| .rpm package | Y | N | N | Y | N | Y | Y | Y |
| Signed apt / dnf repository | Y | N | N | Y | N | Y | Y | Y |
| Docker image | P | N | Y | Y | Y | Y | Y | Y |
| Systemd hardened unit | Y | N | N | N | N | N | P | N |
| Single binary | Y | N | Y | Y | Y | N | Y | Y |
| GPG-signed releases | Y | N | N | Y | N | N | N | P |
| **Helm chart** | **N** | N | N | Y | Y | Y | P | Y |

### Lorica Notes

- **Single binary** - `lorica` holds the proxy, the API and the dashboard; the packages also ship the optional `lorica-mcp` binary.
- **Release signatures** - Caddy signs its release artifacts with Sigstore (cosign) rather than GPG, hence `N` on a GPG row. HAProxy signs its Git release tags with maintainer GPG keys but publishes tarballs with checksums only, hence `P` on the GPG row; its packages come from signed repositories, apt from the Debian HAProxy packaging team (haproxy.debian.net) and apt and dnf from HAProxy Technologies' free community performance packages (Debian, Ubuntu, RHEL 9 and 10). BunkerWeb ships in-toto provenance and SHA-256 sums, no GPG signature. Caddy's systemd unit runs as its own user with `ProtectSystem=full` and `PrivateTmp`, but without `NoNewPrivileges`, `ProtectHome` or a syscall filter, hence `P`. Sozu's 2.3.8 unit (`os-build/systemd/sozu.service`) has no hardening directive, as Nginx's, and HAProxy's (`admin/systemd/haproxy.service.in`) and Traefik's (`contrib/systemd/traefik.service`) ship theirs commented out, hence `N`.
- **Package repositories** (v1.10.6) - each release is also published as a signed apt repository and a signed dnf repository on GitHub Pages, holding the latest release only; both clients trust a local copy of the project key, never one fetched again from the site.

### Gaps for Lorica

- **Published Docker image** - a `Dockerfile` ships in the repository since v1.2.0 and builds locally (`docker build -t lorica .`); no image is published to a registry, hence `P`.
- **Helm chart** - Traefik, BunkerWeb and HAProxy publish official charts. Nginx's chart belongs to F5's NGINX Ingress Controller, a separate project (the Kubernetes `ingress-nginx` chart retired with that project in March 2026), and Caddy's sits in the work-in-progress `caddyserver/ingress` repository. Useful for Kubernetes adoption.

---

## Summary: Lorica's Unique Differentiators

These features are either unique to Lorica or extremely rare among competitors:

| Feature | Available In |
|---|---|
| Full CRUD web dashboard | Lorica, BunkerWeb (Lorica's is embedded in the binary; BunkerWeb's is a separate service on its own database) |
| Built-in SLA monitoring (passive + active) | Lorica only |
| Built-in load testing with live WebSocket progress | Lorica only |
| Real-time WebSocket log streaming | Lorica (BunkerWeb's web UI live-tails raw log files over Server-Sent Events) |
| SLA breach notifications (SMTP/Slack/Webhook) | Lorica only |
| Nginx config import wizard | Lorica only (Caddy's incomplete `nginx-adapter` plugin converts the file, with no wizard; Traefik migrates ingress-nginx Ingress annotations, not an nginx.conf; BunkerWeb's repository script `nginx2bw.sh` scaffolds a project from one) |
| Config export/import with diff preview | Lorica only |
| Encrypted secrets at rest (AES-256-GCM) | Lorica only, built in (BunkerWeb encrypts only its 2FA seeds; Caddy needs a storage module outside its standard build) |
| Built-in WAF + auto-ban + IP blocklist | Lorica, BunkerWeb |
| Cache predictor (learn-uncacheable) | Lorica, Pingora |
| Forward-auth verdict cache (opt-in, allow verdicts only, TTL capped at 60 s, only for requests carrying a cookie, keyed on the whole auth sub-request) | Lorica built in (Nginx builds a verdict cache from stock directives, `proxy_cache` on the `auth_request` location, keyed and bounded by the operator) |
| Connection pre-filter at TCP accept (hot-reloaded CIDR) | Lorica, HAProxy |
| Tamper-evident, verifiable admin audit chain | Lorica only |
| Multi-node control plane with per-recipient configuration cuts | Lorica only (BunkerWeb pushes one fleet-wide configuration) |
| Predicate-driven request AND response capture as structured, redacted records | Lorica only (BunkerWeb's ModSecurity audit log keeps the request body on WAF matches, and the response body when its audit parts include `E`; Traefik's `tap` middleware sends both bodies with no predicate or redaction) |
| Scoped automation tokens bounded by hostname patterns and backend CIDRs | Lorica only (BunkerWeb's scoped tokens and admin credentials share one API, with no host or CIDR constraints) |
| OIDC workload identity for the management plane | Lorica only |
| Built-in MCP server in three tiers (read, config, admin), one tier per token, each call audited | Lorica (BunkerWeb's MCP server has one read-only switch and no per-call audit; Traefik's is read-only and paid) |
| Syslog RFC 5424 over TCP/TLS and OTLP log records | Lorica (syslog built in, OTLP with `--features otel`); HAProxy has RFC 5424 syslog over TLS built in and OTLP log records only with its out-of-tree OpenTelemetry filter (Traefik: OTLP only, experimental) |
| AI / LLM crawler deny-list with per-vendor verification | Lorica, HAProxy Enterprise |
| UDP session state handed to the new binary at a hot upgrade, one backend source port per client | Lorica only among the surveyed proxies (Envoy keeps sessions on the draining process until their idle timeout; established TCP connections also move in MOSN and Cloudflare's internal Oxy Splicer) |

---

## Summary: Remaining Gaps

All table-stakes features (forward auth, basic auth, mTLS, retries, custom error pages, etc.) are shipped. All major differentiators planned through v1.12.0 are shipped: v1.6.0 added the hot binary upgrade, multi-user RBAC and the AI/LLM crawler deny-list; v1.7.0 added the multi-node cluster and the syslog / OTLP log export; v1.8.0 added conditional request capture and the CI automation API with GitLab OIDC; v1.9.0 added the management MCP server in three tiers; v1.10.0 added certificate enrollment from Active Directory Certificate Services (first packaged in v1.10.1); v1.11.0 added TCP and UDP stream proxying at parity with nginx `stream {}`; v1.12.0 took it beyond parity with weighted power of two choices, transparent TCP streams, active UDP health checks, protocol detection on a shared port, the live transfer of stream connections across a hot upgrade and the import of nginx `stream {}` blocks. Remaining gaps are by design or planned for future versions.

| Gap | Plan |
|---|---|
| HTTP/3 (QUIC) | Planned for v2.0.0. Upstream Pingora has no QUIC code yet: [issue #95](https://github.com/cloudflare/pingora/issues/95) is open and labelled a long-term goal, and the `quiche::h3` PRs #514 and #524 were closed unmerged |
| Service discovery (Docker labels, K8s Ingress) | Out of scope by design. Lorica targets standalone edge / bastion, not in-cluster deployment |
| Config providers (etcd, Consul) | Out of scope by design. Same rationale as service discovery |
| ACME TLS-ALPN-01 | Low priority. HTTP-01 and DNS-01 cover all real-world scenarios |
| Helm chart | Low priority. Out of the primary positioning; may ship on community demand |
| Single sign-on (OIDC) for the dashboard | Planned for v1.13.0 ([Epic 14](docs/prd/epic-14-sso.md)): login through an OpenID Connect provider, the role derived from group membership, a local SuperAdmin kept as break-glass |

---

## Pingora Framework: Untapped Capabilities

Lorica is a fork of Cloudflare Pingora. The forked crates already contain significant capabilities that the product does not yet expose. These represent **low-hanging fruit** - the code exists in the workspace, it just needs wiring into the product layer.

### ProxyHttp Trait Hooks

The `ProxyHttp` trait in `lorica-proxy/src/proxy_trait.rs` defines the hooks the proxy calls on each request, and `impl ProxyHttp for LoricaProxy` in `lorica/src/proxy_wiring.rs` overrides the ones the product needs; every other hook keeps the framework default. The trait and that `impl` block are the authority for the full lists. The tables below name the hooks that carry a Lorica feature and those that would still unlock one.

#### Tapped

| Hook | Shipped As | Version |
|---|---|---|
| `fail_to_proxy()` | Custom error pages + maintenance mode | v1.2.0 |
| `should_serve_stale()` | Stale-while-error, and stale-while-revalidate by answering `true` on `None` (the background refresh is the framework's own revalidation) | v1.2.0 / v1.3.0 |
| `logging()` | Structured access logs (JSON with `--log-format`) | v1.2.0 |
| `is_purge()` | Cache purge via the HTTP PURGE method, from loopback and trusted proxies only, on their own behalf (`purge_response_filter()` keeps its default) | v1.2.0 |
| `response_body_filter()` | Response body rewriting | v1.3.0 |
| `cache_vary_filter()` | Cache Vary partitioning | v1.3.0 |
| Root span in `request_filter()` + `#[tracing::instrument]` on `upstream_request_filter()`, `response_filter()`, `fail_to_proxy()` and `logging()` + W3C traceparent | OpenTelemetry tracing (OTLP) | v1.4.0 |
| `suppress_error_log()` | No error line for downstream HTTP-status refusals | v1.9.0 |
| `upstream_response_filter()` | An upgraded (`101`) WebSocket tunnel takes the route's read and send timeouts on the client side | v1.10.7 |
| `fail_to_connect()` | A failed connection to the backend is retried when the route asks for retries and the method may be retried | v1.11.0 |
| `init_downstream_modules()` | The gRPC-Web bridge and the response compression module installed per connection | v1.2.0 / v1.10.8 |
| `downstream_idle_timeout()` | An idle client connection closed after `downstream_idle_timeout_s` | v1.9.0 |
| `response_compression()` (a hook the fork added) | Per-route response compression (gzip, Brotli, zstd), held back behind a body rewrite | v1.10.8 / v1.11.0 |

Two shipped features use no Lorica hook. HTTP Range requests (v1.2.0) come from the default `range_header_filter()`. Forward auth (v1.3.0) is a `reqwest` call through the shared outbound TLS policy (`lorica/src/proxy_wiring/forward_auth.rs`), not a subrequest: `allow_spawning_subrequest()` keeps its default.

#### Still Untapped (remaining opportunities)

| Hook | Feature It Unlocks | Effort |
|---|---|---|
| `upstream_response_filter()` | **Header injection/removal** on upstream responses before caching (the hook carries only the WebSocket timeouts today) | Low |
| `error_while_proxy()` | **Error context enrichment** for better diagnostics | Low |

### Load Balancing (lorica-lb)

Lorica implements backend selection and health checks itself: the selectors, the EWMA tracker and the circuit breaker live in `lorica/src/proxy_wiring.rs` and `lorica/src/proxy_wiring/lb.rs`, and the health checker in `lorica/src/health.rs`. `lorica-lb` is compiled and re-exported by `lorica/src/lib.rs`, but the product does not use it. Least Connections (v1.2.0) is Lorica's own selector; upstream Pingora's selection module still carries its `// TODO: least conn`.

### Cache (lorica-cache)

All the cache capabilities are now wired:

| Capability | Location | What It Does | Effort | Status |
|---|---|---|---|---|
| ~~Cache Lock~~ | `lorica-cache/src/lock.rs` | Thundering-herd protection | Low | v1.2.0 |
| ~~Cache Predictor~~ | `lorica-cache/src/predictor.rs` | Learn-uncacheable short-circuit | Medium | v1.3.0 |
| ~~Vary/Variance~~ | `lorica-cache/src/variance.rs` | `Vary`-header cache partitioning | Medium | v1.3.0 |
| ~~Stale-while-revalidate~~ | `lock.rs` `stale_writer` | Serve stale + background refresh | Low | v1.2.0 / v1.3.0 |
| ~~Streaming Miss~~ | `storage.rs` `lookup_streaming_write()` | Serve partial content while still fetching from upstream - reduces TTFB for cache misses | Medium | Active by default (`lorica-cache/src/memory.rs`), for a response that declares its length; since v1.12.1 the requests waiting for one of undeclared length get the complete copy |

### TLS / mTLS (lorica-core)

| Capability | Location | What It Does | Effort | Status |
|---|---|---|---|---|
| ~~mTLS client verification~~ | `lorica-core/src/listeners/tls/rustls/mod.rs` `set_client_cert_verifier()` | Client-cert chain validation at the listener, per-route `required` and org allowlist | Medium | v1.3.0 |

### Protocol Support (lorica-core)

| Capability | Location | What It Does | Effort | Status |
|---|---|---|---|---|
| ~~gRPC-Web module~~ | `lorica-core/src/modules/http/grpc_web.rs` | gRPC-Web to gRPC translation (browser-compatible gRPC) | Low | v1.2.0 |
| ~~Connection filter~~ | `lorica-core/src/listeners/connection_filter.rs` | Per-connection admission control. CIDR allow/deny pre-TLS | Low | v1.3.0 |
| **Custom protocol connectors** | `lorica-core/src/connectors/http/custom/mod.rs` | Non-standard HTTP protocol handling via trait | High | Untapped |

### Error Handling

`fail_to_proxy()`, `should_serve_stale()`, `suppress_error_log()` and, since v1.11.0, `fail_to_connect()` carry Lorica code (see Tapped above). The error hook that still uses its default would enable:

| Hook | Feature | Effort |
|---|---|---|
| `error_while_proxy()` | Error context enrichment for better diagnostics | Low |

### Priority Matrix: Pingora Quick Wins (consolidated ledger)

Baseline audit of Pingora-coded-but-unused capabilities, updated as each one ships.

| Feature | Effort | Impact | Status |
|---|---|---|---|
| ~~Cache lock (thundering herd protection)~~ | Very Low | High | v1.2.0 |
| ~~Stale-while-error~~ | Low | High | v1.2.0 |
| ~~Custom error pages~~ | Low | High | v1.2.0 |
| ~~Structured JSON logs~~ | Low | High | v1.2.0 |
| ~~HTTP Range requests~~ | Low | Medium | v1.2.0 |
| ~~Cache purge via PURGE method~~ | Low | Medium | v1.2.0 |
| ~~gRPC-Web module~~ | Low | Medium | v1.2.0 |
| ~~Least Connections LB~~ | Low | Medium | v1.2.0 |
| ~~Connection pre-filter~~ | Low | Medium | v1.3.0 |
| ~~Forward auth~~ | Medium | High | v1.3.0 |
| ~~Response body rewriting~~ | Medium | High | v1.3.0 |
| ~~mTLS client verification~~ | Medium | High | v1.3.0 |
| ~~Cache Vary support~~ | Medium | Medium | v1.3.0 |
| ~~Cache predictor~~ | Medium | Medium | v1.3.0 |
| ~~Stale-while-revalidate (background refresh)~~ | Low | High | v1.3.0 |
| ~~Request mirroring~~ | Medium | Medium | v1.3.0 |
| ~~Canary / traffic split~~ | Medium | High | v1.3.0 |
| ~~Header-based routing~~ | Low-Medium | High | v1.3.0 |
| ~~Streaming cache miss~~ | Medium | Medium | Active by default, for a response that declares its length |
| Upstream response header filter | Low | Low | Hook tapped in v1.10.7 for WebSocket timeouts; header changes before caching still untapped |
| Custom protocol connectors | High | Low | Untapped |

---

Author: Romain G.
