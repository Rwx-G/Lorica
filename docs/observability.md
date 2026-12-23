# Monitoring and observability

What Lorica measures, where it sends it, and how to wire it to an existing
SIEM or OpenTelemetry collector. Traffic capture has its own page,
[capture.md](capture.md); the fleet's metrics and telemetry fan-in are in
[cluster.md](cluster.md#fleet-metrics), and what to watch under load is in
[tuning.md](tuning.md#monitoring-under-load).

## Features

- **Passive SLA** - per-route uptime, latency percentiles (p50/p95/p99), rolling windows (1h/24h/7d/30d); since v1.11.0 a request the backend failed (connect refused or timed out, read timeout, reset, unreadable response) counts as a failure, while requests the proxy refused itself (WAF, ban, rate limit, configured status), 101 upgrades and client aborts are left out
- **Passive SLA per stream** (v1.11.0) - availability, and connect latency on TCP, per TCP or UDP stream with its own target, in a section of the SLA page and on the management, automation and MCP reads; a breach is counted on `lorica_stream_sla_breach_total{stream_id, threshold_kind}` (`docs/streams.md`, "SLA per stream")
- **Active SLA** - synthetic HTTP probes at configurable intervals, detects outages during low-traffic periods; since v1.11.0 a probe of a TLS backend speaks TLS
- **Backend health checks** - each backend probed at its own interval by an HTTP request, a TCP connect, and since v1.11.0 a named protocol template or a custom send/expect exchange. Every failed probe is counted on `lorica_backend_health_probe_failures_total{backend_id, reason}`, whether or not it marked the backend down; a backend confirmed down logs one `info` line naming the check and the reason, and its `backend_down` alert carries both. See [health-checks.md](health-checks.md)
- **Traffic history** (v1.12.2) - requests, status classes, response times, refusals by security feature, bytes and cache hits, kept 60 days on the node in `traffic-history.db` with nothing to install, drawn by the Overview page and answered by `GET /api/v1/traffic/history`; a control plane holds the whole cluster's (`docs/architecture/traffic-history.md`)
- **Prometheus metrics** - `/metrics` endpoint with request counts, latency histograms, backend health, WAF events, cert expiry. Per-feature counters for cache-predictor bypass, header-rule matches, canary split selection, mirror outcomes (spawned / dropped / errored), forward-auth verdict cache hit rate - all bounded by route count. Since v1.11.0 the `lorica_stream_*` families count every stream's connections, sessions, refusals, bytes and backend connects, with no client address in a label (`docs/streams.md`, "Metrics"). `lorica_log_store_up{role,worker_id}` reads 0 for any process that cannot open `access-log.db` (since v1.9.3 the proxy keeps serving, alerts, shows a dashboard banner and retries the open every minute; see `docs/installation.md`). Since v1.11.0 also `lorica_proxy_protocol_accepted_total{listener, kind}` and `lorica_proxy_protocol_refused_total{listener, reason}` (PROXY protocol on the HTTP and HTTPS listeners), `lorica_waf_auto_ban_uncounted_total` and `lorica_rate_limit_auto_ban_uncounted_total` (violations the workers' shared table could not count: at or near 0 is normal, a steadily rising value means the table's capacity is exceeded and some clients are blocked but not moving toward a ban), and `lorica_hot_upgrade_stream_connections_total{stream_id, outcome}` (`docs/hot-upgrade.md`). Since v1.12.1 also `lorica_cache_body_bytes` and `lorica_cache_storage_full_total` (the memory the response cache holds and what it had no room to store; `docs/tuning.md`). Under `--workers N` every scrape triggers a pull-on-scrape fan-out over the pipelined RPC channel so per-worker counters are sub-second fresh; concurrent scrapes dedup into a single fan-out and stuck workers fall back to cached state within a 500 ms per-worker timeout (WPAR-7)
- **Request mirroring (shadow testing)** - duplicate every request to one or more secondary backends (deterministic per `X-Request-Id` sampling, 256-slot concurrency cap, body mirroring up to a configurable cap). Fire-and-forget: mirror failure can never impact the primary
- **Real-time access logs** - WebSocket streaming to the dashboard with filtering. Since v1.11.0 the stream access log has its own table and a Streams view on the Logs page: one row per TCP connection, UDP session or refusal, with its end reason (`docs/streams.md`, "The stream access log")
- **Access-log persistence and retention** - access-log, WAF and stream rows are written by a background writer that, since v1.11.0, gathers rows for up to 25 ms (`GATHER_WINDOW` in `lorica-api/src/log_writer.rs`, less once one queue holds a full batch) and commits them together, so a row reaches the log views up to 25 ms after its request ends; clearing the logs and a stop still flush at once. Each table is bounded by its own row count (`access_log_retention`, `waf_event_retention`, and since v1.11.0 `stream_access_log_retention`, so a chatty UDP stream cannot evict HTTP rows), enforced by an hourly pass that, since v1.11.0, deletes the excess oldest first in chunks (`LOG_RETENTION_CHUNK` in `lorica-api/src/log_store.rs`), on the blocking pool rather than the runtime that answers the workers, releasing the store between chunks so log writes and dashboard reads go on
- **Console request lines** - `request completed` and `request completed with error` on stdout (journald, `docker logs`) start with `client_ip` since v1.10.10, the address the access log, bans and rate limits use; the OpenTelemetry `http_request` span records it as `client.address`. With `--log-format text`, colour escapes are written only to an interactive terminal (`NO_COLOR` disables them everywhere)
- **Load testing** - built-in load test engine with live WebSocket progress, cron scheduling, CPU circuit breaker, and result comparison
- **SLA breach alerts** - automatic notifications when SLA drops below target
- **Request capture** (v1.8.0) - per-route rules that keep the full request and response for a subset of traffic, evaluated in two phases: request-side predicates (source CIDR, method, path prefix / regex, headers) decide which requests are buffered as they stream through, response-side predicates (status, latency, upstream error) decide which buffered exchange becomes a record, so the 502 one client in twenty gets is kept with the body that caused it. Every rule carries a hard expiry, a total and a per-minute budget, capped bodies and a node-wide in-flight ceiling; credential headers and named query parameters are redacted and no rule can turn that off. A record joins the access-log row on `request_id` and reaches the process log, the last-50 ring behind the Capture page, the syslog / OTLP sinks and optionally a per-rule directory; a sink that stalls loses records, never latency. Arming a rule is SuperAdmin, stopping one is Operator. `lorica_capture_rules_active`, `lorica_captures_total{rule_id,outcome}`, `lorica_capture_inflight_bytes`. See `docs/capture.md`
- **Syslog export** (v1.7.0) - ship access logs, WAF events, audit entries, since v1.8.0 capture records and since v1.11.0 stream access-log rows (the `stream` kind, see `docs/streams.md`) to an existing SIEM as RFC 5424 messages over UDP, TCP (RFC 6587 octet-counting framing) or TCP+TLS (optional mutual TLS towards the collector). Configurable facility, per-event-kind severity mapping, per-kind toggles, and static structured-data parameters (`env=prod,dc=eu-west`). Fire-and-forget with a bounded queue: an unreachable collector sheds export rows (`lorica_log_sink_dropped_total`) and never affects request serving; since v1.11.0 `lorica_log_sink_up{sink}` reads 0 when any worker's sink is not connected (syslog) or its last export failed (OTLP)
- **OTLP logs export** (v1.7.0, needs a build with `--features otel`) - the same event kinds, each behind its own switch since v1.8.0, as OTLP log records to the OpenTelemetry collector already configured for tracing, with `trace_id` / `span_id` attached from the request's span context so a log record joins its trace in Grafana / Tempo / Loki-style backends. Optional `Authorization` header for authenticated collectors (HTTP transports)

## Worked examples: SIEM (syslog) and OTLP collector

Syslog towards an rsyslog / SIEM ingest listening in TCP on 6514 with TLS:
set **Settings → Log export** to endpoint `siem.example.com:6514`, transport
`tcp-tls`, facility 16 (`local0`), keep the default severities
(access=info, waf=warning, audit=notice), paste the collector CA if it is
private. Matching rsyslog receiver:

```conf
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1")
input(type="imtcp" port="6514")
template(name="lorica" type="string" string="/var/log/lorica/%APP-NAME%-%$YEAR%%$MONTH%%$DAY%.log")
if $app-name == "lorica" then action(type="omfile" dynaFile="lorica")
```

OTLP logs towards an OpenTelemetry collector: enable **OTLP logs** in the
same tab (the collector endpoint and protocol come from the Observability
tab). Minimal collector pipeline:

```yaml
receivers:
  otlp:
    protocols:
      http:
exporters:
  file:
    path: /var/log/otel/lorica-logs.json
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [file]
```

Both sinks hot-reload on save (no restart) and each has a per-sink test
button reporting success, failure reason and round-trip time.

Capacity note: sinks are per-process by design (mode-independent, no
cross-process queue). Under `--workers auto` an N-core node holds N
worker connections plus one supervisor connection to the same
collector, each with its own bounded queue - size collector
connection limits for `cores`, not `1`, per node. Ordering across
processes is the collector's concern.
