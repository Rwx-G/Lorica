# Monitoring and observability

What Lorica measures, where it sends it, and how to wire it to an existing
SIEM or OpenTelemetry collector. Traffic capture has its own page,
[capture.md](capture.md); the fleet's metrics and telemetry fan-in are in
[cluster.md](cluster.md#fleet-metrics), and what to watch under load is in
[tuning.md](tuning.md#monitoring-under-load).

## Features

- **Passive SLA** - per-route uptime, latency percentiles (p50/p95/p99), rolling windows (1h/24h/7d/30d); since v1.11.0 a request the backend failed (connect refused or timed out, read timeout, reset, unreadable response) counts as a failure, while requests the proxy refused itself (WAF, ban, rate limit, configured status), 101 upgrades and client aborts are left out
- **Active SLA** - synthetic HTTP probes at configurable intervals, detects outages during low-traffic periods
- **Prometheus metrics** - `/metrics` endpoint with request counts, latency histograms, backend health, WAF events, cert expiry. Per-feature counters for cache-predictor bypass, header-rule matches, canary split selection, mirror outcomes (spawned / dropped / errored), forward-auth verdict cache hit rate - all bounded by route count. Since v1.11.0 the `lorica_stream_*` families count every stream's connections, sessions, refusals, bytes and backend connects, with no client address in a label (`docs/streams.md`, "Metrics"). `lorica_log_store_up{role,worker_id}` reads 0 for any process that cannot open `access-log.db` (since v1.9.3 the proxy keeps serving, alerts, shows a dashboard banner and retries the open every minute; see `docs/installation.md`). Under `--workers N` every scrape triggers a pull-on-scrape fan-out over the pipelined RPC channel so per-worker counters are sub-second fresh; concurrent scrapes dedup into a single fan-out and stuck workers fall back to cached state within a 500 ms per-worker timeout (WPAR-7)
- **Request mirroring (shadow testing)** - duplicate every request to one or more secondary backends (deterministic per `X-Request-Id` sampling, 256-slot concurrency cap, body mirroring up to a configurable cap). Fire-and-forget: mirror failure can never impact the primary
- **Real-time access logs** - WebSocket streaming to the dashboard with filtering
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
