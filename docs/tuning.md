# Performance Tuning Guide

This guide covers Linux kernel and Lorica settings to optimize throughput, latency, and connection handling under high load.

## Kernel Parameters

Apply these via `sysctl` or persist in `/etc/sysctl.d/99-lorica.conf`:

```bash
# --- Connection handling ---
# Maximum pending connections in the listen queue (default 4096)
net.core.somaxconn = 65535

# Allow reuse of TIME_WAIT sockets for new connections
net.ipv4.tcp_tw_reuse = 1

# Widen the ephemeral port range for outgoing connections (and for the
# UDP stream sessions, one source port each). Keep it clear of every
# port a service on the host listens on, Lorica's own included, or
# list those in net.ipv4.ip_local_reserved_ports.
net.ipv4.ip_local_port_range = 10240 65000

# Maximum number of tracked connections (for conntrack/firewall)
net.netfilter.nf_conntrack_max = 1000000

# --- TCP buffers ---
# Increase default and max socket buffer sizes (bytes)
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216

# TCP auto-tuning buffer sizes: min, default, max (bytes)
net.ipv4.tcp_rmem = 4096 262144 16777216
net.ipv4.tcp_wmem = 4096 262144 16777216

# --- TCP performance ---
# Enable TCP Fast Open for both client and server (bitmask 3)
net.ipv4.tcp_fastopen = 3

# Enable BBR congestion control (better than cubic for high-bandwidth)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

# --- File descriptors ---
# Maximum open files system-wide
fs.file-max = 2097152
```

Apply immediately:

```bash
sudo sysctl -p /etc/sysctl.d/99-lorica.conf
```

## File Descriptor Limits

Each proxied HTTP connection holds a descriptor towards the client and,
while it is forwarded, one towards the backend. For 10k+ concurrent
connections:

```bash
# /etc/security/limits.d/lorica.conf
lorica soft nofile 65536
lorica hard nofile 65536

# Or for the current session:
ulimit -n 65536
```

The packaged systemd unit (`.deb` and `.rpm`) sets `LimitNOFILE=65536`;
raise it with a drop-in, not by editing the unit
([hardening guide](security/hardening-guide.md#stream-capacity-descriptors-and-source-ports)).

**Streams (v1.11.0) share this limit with HTTP, and never all of it.**
Half the limit and a fixed base reserve are kept for HTTP and the
process; the TCP and UDP streams work within the rest, and a stream
that would not fit at its cap is refused when it is written, not at
accept. The UDP sessions also need ephemeral source ports
(`net.ipv4.ip_local_port_range`, read without a restart). The System
page and `GET /api/v1/streams/budget` show each node's figures;
[streams.md, "The fd budget"](streams.md#the-fd-budget) has the
arithmetic and how to raise capacity.

## Lorica Settings

### Workers

```bash
# Multi-worker mode: one process per CPU core (the packaged unit's choice)
lorica --workers auto --data-dir /var/lib/lorica

# A fixed worker count
lorica --workers 4 --data-dir /var/lib/lorica

# Single-process mode (the command-line default)
lorica --data-dir /var/lib/lorica
```

Each worker runs an independent proxy engine. SO_REUSEPORT is enabled automatically so the kernel distributes connections across workers. What changes under worker mode is in [worker-mode.md](worker-mode.md).

**Rule of thumb:** set `--workers` to the number of CPU cores dedicated to proxying. Leave 1-2 cores for the OS and API server.

### Global Settings (via API or dashboard)

| Setting | Default | Description |
|---------|---------|-------------|
| `max_global_connections` | 0 (unlimited) | Cap on requests being proxied to a backend at once, across the node's routes. 503 when exceeded. It counts requests, not client sockets: a connection waiting for a request, reading a header or holding a body back is not counted. **Counted per worker process**: under `--workers N` the node admits up to `N` times this value. |
| `connection_limits_per_ip` | None (off) | Cap on live client connections from one source IP, enforced at accept. **Counted per worker**: the effective ceiling is this value times `--workers`. It is the only bound on how many sockets one client holds (the timeouts below bound how long each lives), so set it on internet-facing nodes. Size it above what one legitimate source opens, divided by the worker count: a browser opens about six HTTP/1.1 connections per host, and a NAT gateway or corporate proxy carries many users behind one address. |
| `flood_threshold_rps` | 0 (disabled) | While the node takes more requests per second than this (over the latest completed second, every worker together), per-IP rate limits tighten: each request costs `flood_threshold_rps / flood_strict_rps` tokens, 2 with the default `flood_strict_rps`, which halves them. Before 1.11.0 each worker compared its own share to this value, so the defence engaged at about `--workers` times it. |
| `header_timeout_s` | 10 | Time an HTTP/1.1 client has to send its whole request header, from its first byte, before it is answered 408 and disconnected, on every route. Enforced while the header is read, so a client trickling header bytes is cut at this bound however short its gaps; the wait before the first byte belongs to `downstream_idle_timeout_s`. Applies to the next request after a save, no restart. 1 to 3600, no "off" value: per-route thresholds are judged only once a header is complete and cannot cut one still arriving. Before 1.9.0 it was measured after the header had been read and cut nothing. |
| `downstream_idle_timeout_s` | 75 | How long a client connection may sit idle before it is closed: an HTTP/1.1 keep-alive connection waiting for its next (or first) request, an HTTP/2 connection with no stream in flight. 1 to 3600, no "no limit" value. A response in progress (long poll, SSE) and a WebSocket are not idle. Bounds the sockets idle clients can hold against the file-descriptor limit above; lower it on nodes that face many idle clients, raise it only for clients that pause long between requests on purpose. Applies after a save to every connection and keep-alive wait that starts afterwards, no restart. It also bounds the wait for an HTTP/2 client's connection preface after TLS, and each read of a request body held for Blocking-mode WAF inspection. The TLS handshake itself has its own fixed 60 s bound. |
| `worker_drain_timeout_s` | 30 | (v1.11.0) How long a stop or a hot upgrade lets in-flight HTTP requests and established stream connections finish before it closes them; a deadline, not a delay, since a process with nothing in flight ends after one second. 1 to 3600. Replicated to every node. Under systemd a stop extends the unit's stop timeout while it drains; under Docker set the stop grace above it ([hot-upgrade.md](hot-upgrade.md#what-the-drain-does)). |
| `stream_listen_socket_cap` | `GlobalSettings::DEFAULT_STREAM_LISTEN_SOCKET_CAP` | (v1.11.0) Bound on the stream listening sockets one node holds, one per port of every stream bound on it; a sanity bound on configuration, not a capacity figure: the fd budget above refuses what the process cannot hold whatever the cap says. Replicated; each node applies it to its own sockets. |

### Per-Route Settings

| Setting | Default | Impact |
|---------|---------|--------|
| `rate_limit_rps` | None | Per-client-IP request rate. Set to avoid a single client saturating a route. |
| `rate_limit_burst` | None | Extra requests allowed above RPS before throttling. |
| `max_connections` | None | Per-route cap on requests in flight on the route at once. 503 when exceeded. **Counted per worker process**: under `--workers N` the route admits up to `N` times this value. |
| `slowloris_threshold_ms` | 5000 | A request whose header took longer than this, from its first byte, is answered 408 and never reaches the backend. Judged once the header is complete (the route is only known then); a header that never completes is cut by the global `header_timeout_s`. HTTP/1.1 only. 0 = off. Before 1.9.0 it was measured after the header had been read and refused nothing. |
| `cache_enabled` | false | Enables in-memory response cache. Reduces backend load for cacheable content. |
| `cache_ttl_s` | 300 | Cache lifetime in seconds. |
| `compression_enabled` | false | Response compression with the first of `compression_encodings` the client accepts, at that encoding's level (see [Response Compression](#response-compression)). Applies to `200`, `403` and `404` responses of a textual type (`text/*`, JSON, JavaScript, XML, SVG and other `+json` / `+xml` types, WebAssembly, uncompressed fonts) that the backend did not encode itself; never to an event stream or gRPC. Saves bandwidth at CPU cost. Before 1.10.8 it compressed nothing. |
| `compression_encodings` | gzip, br, zstd | The codings compression may use, most preferred first. |
| `compression_gzip_level`, `compression_brotli_level`, `compression_zstd_level` | 6 | The level of each coding, each within its own range. |
| `connect_timeout_s` | 5 | Backend connection timeout. Lower values fail-fast on dead backends. |
| `read_timeout_s` | 60 | Backend response timeout. Also the total time a request body held for Blocking-mode WAF inspection may take to arrive (408 past it): the same time a streamed body has, since the backend answers only once the body is complete. Once a backend accepts an upgrade (`101`, a WebSocket), it bounds both sides of the tunnel: the connection is closed when nothing has crossed it in either direction for this long. Raise it for WebSocket applications that send no heartbeat of their own. |
| `send_timeout_s` | 60 | How long one write to the backend may block; bounds uploads and other long request bodies. It also bounds the client's side of every response: a client that takes nothing for this long is disconnected, at the latest after twice as long. It is not a limit on the whole response, so a slow client that keeps reading is not cut. Before 1.12.1 this side applied to upgraded (`101`) connections only, and a client that stopped reading any other response held it for as long as it liked. |

### Per-Backend Settings

| Setting | Default | Impact |
|---------|---------|--------|
| `h2_upstream` | false | Force HTTP/2 to backend (h2c or ALPN h2). Enables multiplexing and gRPC. |

## Connection Pooling

Lorica (via Pingora) maintains a keepalive pool for upstream connections. This avoids TCP/TLS handshake overhead for repeated requests to the same backend.

The pool is shared across all routes pointing to the same backend address. Connections are reused until idle timeout.

## Cache Tuning

The in-memory cache evicts the least recently used entries past 128 MiB, per process: under `--workers N` each worker holds its own cache. An entry counts for its body, its headers and a fixed overhead (only the body before 1.12.1). The bodies in memory, counting those being written and those evicted that a client is still reading, take 256 MiB at most; a response that would pass that is served and not stored, and the requests waiting for it go to the backend at once.

- **Best for:** static assets, API responses with known TTL
- **Not for:** authenticated responses. A request with `Cookie`, `Authorization` or `Proxy-Authorization`, or one the route's auth service gave headers for, bypasses the cache. Lorica does not know any other credential: a backend that identifies its clients by another header (`X-Api-Key`) must answer `Cache-Control: private` or `no-store`, or the route must name that header in `cache_vary_headers`
- **Never stored:** a response with `Set-Cookie` or `Vary: *`, whatever its `Cache-Control` (since 1.12.1)
- **What one entry covers:** a route, a scheme, a host with its port, a path with its query, the backends a header rule or a traffic split chose, and the headers of `Vary` and `cache_vary_headers`. The route's own backends are not part of it: after pointing a route at another application, purge the cache
- **What the backend does not see:** its answer may be served to other clients, so on a request the cache handles it does not receive the headers by which a client that is not a trusted proxy could name another host, scheme, path or method (`Forwarded`, `X-Forwarded-Host`, `X-Original-URL`, `X-HTTP-Method-Override` and the like, `is_unkeyed_forwarding_header` in `lorica/src/proxy_wiring.rs`), nor `X-Lorica-Verified-Bot` and `X-Lorica-Bot-Verification`
- **A slow first client** does not hold the others back (since 1.12.1): while the cache is filled, the backend is read at its own pace. One limit remains, for a response of undeclared length, compressed ones included: up to 1 MiB of it is kept for that client, and past that the copy goes at its pace. The requests waiting for the copy go to the backend after 10 seconds, or as soon as that client has read nothing for 5 seconds: the copy is then given up, and the client served on
- Cache status is visible via the `X-Cache-Status` header: `HIT`, `MISS`, `REVALIDATED` (the backend confirmed the copy) or `STALE` (served because the backend failed). A response without it did not go through the cache
- Purge one URL with the `PURGE` method, from loopback or a trusted proxy that sends it for itself: every scheme and group of backends of that URL, for the host and port of the request. From anyone else it is refused with `403` on a cached route (since 1.12.1); on another route it goes to the backend as any method does. Under `--workers` it reaches one worker's cache only
- Purge via `DELETE /api/v1/cache/routes/:id`. Entries cannot be listed by route, so it clears every cached entry, not only the route's. Under `--workers` it answers `503` (since v1.11.0): the supervisor that serves the API holds no cache, and the workers' caches expire by TTL

## Response Compression

A route with `compression_enabled` answers with the first of its
`compression_encodings` that the client accepts, at that encoding's
level, and marks the response `Vary: Accept-Encoding`.

- **The route's order decides.** A client accepts a coding by giving it
  a quality above zero in `Accept-Encoding`, by name or through `*`;
  among the codings it accepts, the route picks, whatever order the
  client lists them in. A browser sending `gzip, deflate, br, zstd`
  accepts all three, so with the default list it gets gzip, and with
  `["zstd", "br", "gzip"]` it gets zstd. `gzip;q=0` refuses gzip.
  `x-gzip` is gzip. A client that accepts none of the route's codings,
  or sends no `Accept-Encoding`, gets the body as the backend sent it.
  Before 1.11.0 the first coding the client listed won and quality
  values were ignored, so `gzip;q=0` got gzip.
- **One level per coding**, as nginx (`gzip_comp_level`,
  `brotli_comp_level`) and Caddy expose them: the scales differ, and
  Brotli quality 6 is not the cost of gzip level 6. Higher means smaller
  responses for more CPU per response. zstd stops at 19: past it the encoder's window exceeds the 8 MiB an
  HTTP client must accept (RFC 9659), and browsers refuse the body.
- **A body without `Content-Length`** (a long poll, a log tail, a page
  rendered as it is written) is compressed one chunk at a time: each
  chunk the backend sends is flushed through the encoder, so it reaches
  the client as it comes, at some cost in ratio. A body of declared
  length is compressed whole, as before. Before 1.11.0 a body without
  `Content-Length` was not compressed.
- **On a route with a response-body rewrite**, a response the rewrite
  may rewrite is compressed after it, on the rewritten body; any other
  response of the route is compressed as on any route, one the route's
  cache stores included (since 1.12.1): the cache wins over the rewrite,
  which never runs on it. The first response of a URL without
  `Content-Length` counts as one the cache stores until it passes
  `cache_max_bytes`, so that one goes out without the rewrite, and the
  next ones, which bypass the cache, with it. A response held back for
  the rewrite that the route's header overrides then move out of the
  rewrite's types goes out uncompressed. A rewritten, compressed response
  is compressed again for every request and never cached compressed,
  since the rewrite and the cache never both apply to one response.
  Before 1.11.0 a route with a rewrite compressed nothing.
- **With the cache on**, the compressed and plain variants of a URL are
  cached apart, by the codings the client accepts. How it writes them
  (order, case, quality above zero, codings Lorica does not know) makes
  no other entry, and the backend is sent the same short form, such as
  `Accept-Encoding: gzip, br` (since 1.12.1). A compressed response has no
  declared length: like any such response, it can be served to other
  requests only once its copy is complete (since 1.12.1), so those that
  arrive during the first one wait for it, 10 seconds at most.
- **The nginx import** maps `gzip on` and `brotli on` onto
  `compression_enabled` and the encodings (Brotli first when both are
  on, as nginx's filters run), and `gzip_comp_level` and
  `brotli_comp_level` onto the levels, read from `http {}`, the server
  and its `location /`. A module turned on without a level takes
  nginx's default, gzip 1 and Brotli 6, and a level outside Lorica's
  range is moved to the nearest bound with a warning.

The encodings a route may use and the level each one takes:

<!-- BEGIN compression-encodings: rendered by lorica-api/tests/compression_fixture.rs, never edit by hand -->
| Encoding | Token | Level field | Levels | Default |
|---|---|---|---|---|
| gzip | `gzip` | `compression_gzip_level` | 1 to 9 | 6 |
| Brotli | `br` | `compression_brotli_level` | 1 to 11 | 6 |
| Zstandard | `zstd` | `compression_zstd_level` | 1 to 19 | 6 |

<!-- END compression-encodings -->

## Monitoring Under Load

### Prometheus

Scrape `/metrics` for real-time visibility. Since v1.7.0 the endpoint
requires authentication by default (`metrics_require_auth`), so the
scrape job carries `Authorization: Bearer <prometheus_scrape_token>`,
the token preferably injected through `LORICA_PROMETHEUS_SCRAPE_TOKEN`
rather than stored in the settings:

- `lorica_http_requests_total{route_id, status_code}` - request throughput
- `lorica_http_request_duration_seconds` - latency histogram (under
  `--workers`, on the supervisor's `/metrics` since 1.12.0)
- `lorica_backend_health{backend_id, address}` - backend health status
- `lorica_active_connections` - current connection count
- `lorica_log_store_up{role, worker_id}` - 0 while a process cannot
  open `access-log.db` and persists no audit trail, access logs or WAF
  events (see `docs/installation.md`); alert on `min(...) == 0`
- `lorica_log_sink_up{sink}` - 0 when any worker's syslog sink is not
  connected or its last OTLP export failed; over UDP, syslog "up" only
  means the socket is open
- `lorica_stream_*` - per stream and per (stream, backend): active and
  pending connections or sessions, ends by reason, refusals by reason,
  bytes, connect attempts and latency; the families and their labels
  are in `docs/streams.md`, "Metrics"
- `lorica_waf_auto_ban_uncounted_total` and
  `lorica_rate_limit_auto_ban_uncounted_total` - violations the
  workers' shared table could not count (v1.11.0); a steadily rising
  value means more clients are counted at once than the table holds
- `lorica_cache_body_bytes` and `lorica_cache_storage_full_total`
  (since 1.12.1) - bytes the cached response bodies hold, and the
  responses served without being stored because they held all they may.
  Each worker has a cache of its own, so under `--workers` the gauge is
  the sum. A rising counter means many large responses in flight at
  once, or slow clients holding evicted ones

### Dashboard

The Overview page charts requests, 5xx errors, response time and blocked requests over up to 28 days, for the node, one route or a whole cluster, each against the period before, and lists what needs attention (backends down, SLA breaches, a nearly full disk, unhealthy workers). It needs no Prometheus: each node keeps 60 days of these figures. For anything finer, or longer, use Prometheus.

### NFR Validation

For formal capacity testing, use the NFR validation script:

```bash
sudo ./docs/testing/nfr-validate.sh
```

This tests 10k concurrent connections and 10-minute memory stability.

## Request Capture Memory (v1.8.0)

A capture rule is an operator-authored allocation on a node that also
terminates production TLS, so its budget is sized here rather than
discovered under load.

- `request_body_max_bytes` and `response_body_max_bytes` default to
  64 KiB per candidate exchange and are capped at 4 MiB. Both halves of
  one exchange can be in flight at once.
- One node-wide ceiling, 64 MiB of in-flight capture bytes, covers
  every rule together. Past it a candidate is not buffered: the record
  still goes out if the response-side predicate matches, marked
  `body_skipped: "budget"`, and `lorica_captures_total{outcome="dropped_budget"}`
  counts it. The request never waits for the ceiling.
- Under `--workers N` the ceiling is PER WORKER, because each worker
  holds its own buffers. Size the host for `N x 64 MiB` in the worst
  case, not 64 MiB.
- `lorica_capture_inflight_bytes` is the gauge to watch. A rule that
  keeps it near the ceiling is a rule matching too much traffic:
  tighten its request-side predicates rather than raising the caps.

## Quick Checklist

Before going to production:

- [ ] `LimitNOFILE` (or `ulimit -n`) at 65536 or higher, more on a node that serves streams
- [ ] `net.core.somaxconn = 65535`
- [ ] `net.ipv4.tcp_tw_reuse = 1`
- [ ] `--workers auto` (the packaged default) or `--workers N` set to the cores dedicated to proxying
- [ ] `max_global_connections` set to a sane cap (e.g. 50000)
- [ ] `rate_limit_rps` configured on public-facing routes
- [ ] `cache_enabled` on static/cacheable routes
- [ ] Prometheus scraping `/metrics`
