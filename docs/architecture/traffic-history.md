# Traffic history

Author: Romain G.

What the Overview charts read: 60 days of HTTP traffic figures, recorded by
every node and gathered on the control plane. Added in v1.12.2.

## Why a store of its own

The counters `/metrics` serves are cumulative and die with the process. The
access log keeps a bounded number of rows, a few hours of a busy node, and may
be turned off per route. The SLA buckets leave out what the proxy refused and
store percentiles, which cannot be added up. None of them can draw a week.

`traffic-history.db` sits beside `lorica.db` in the data directory, on the same
terms as `access-log.db` and `cluster-telemetry.db`: created on open, never
part of a configuration export, safe to delete while Lorica is stopped (the
history starts again). `lorica.db` does not change, so a node of an earlier
1.12 release and a 1.12.2 node share a cluster.

## What is recorded

One row per route, per node, per time span, holding only **counts that add
up**: requests by status class, the four usual 5xx codes, refusals by the
feature that refused, body bytes sent, cache lookups and hits, SLA verdicts,
and a latency histogram. Adding rows gives a longer span, all routes, or the
whole cluster. Percentiles are computed from the added histograms and never
averaged.

- The unit of record is `lorica_api::traffic_history::Counts`. Its columns are
  the variants of `Column`, in an order that is also the wire order: append
  only, never reorder.
- A request is recorded under the route it matched, whether a backend, the
  cache or the proxy itself answered. The rest is recorded under the route id
  `_unknown`: a request that matched no route, and one refused before a route
  is looked up, which bans, the IP blocklist and the limit on connections do.
  `/metrics` puts more there: everything that never reached a backend.
- Latency is timed when a backend was asked or the cache answered. It leaves
  out what the proxy answered itself (a refusal, a redirect, a set status) and
  protocol upgrades, whose duration is the tunnel's.
- The requests the cache sends of its own accord, to refresh an entry it
  already answered from, are not counted.
- Rows have no text besides the route id. No client address, URL or host is
  recorded.

Every minute, the process that serves the API also writes one row with an
empty route id. It says "this node was recording", which is how a minute
without traffic differs from a minute nobody recorded.

## Spans and retention

Each flush adds to three rows of the same shape, so that a long range reads
few rows and a short one stays precise.

| Span | Kept | Read by |
|---|---|---|
| 1 minute | 3 days | the 1 h and 6 h ranges, and a zoom |
| 15 minutes | 60 days | the 24 h range, and a zoom into an older day |
| 1 hour | 60 days | the 7 day and 28 day ranges |

A row exists only for a route that served something in the span. Four nodes
with 50 routes each, all busy every minute, is the size this was measured at:
under 500 MiB, and a 28 day chart read in a third of a second.

A query reads the longest span that divides all its edges. Where `until` falls
inside an interval, the part of that interval before it is read by a finer one.
Time zones are the reason for the 15 minutes: every offset in use is a multiple
of it.

## Recording path

`logging`, the last hook of every request, adds to an in-memory slot of its
route (`Recorder`). No database call happens there. Every 15 seconds, and once
more at exit, each process that runs the proxy writes what it holds. The write
adds to the stored rows, so the workers, and the two generations of a hot
upgrade, share them without coordination. A write that fails keeps the counts
for the next flush, up to a bound, past which the oldest minutes are dropped
and logged.

A process that exits marks the minute under way as recorded, so a restart that
crosses a minute leaves no gap.

## Fan-in

A follower ships its rows in `TelemetryPush.traffic`. Each write stamps the
rows it touches with a growing sequence number, and the follower's cursor
(`TelemetryCursor::Traffic`) walks that number, so a row that changed after it
was sent is sent again. A row carries its absolute counts and the control
plane **replaces** its copy: sending twice is harmless. The control plane
stamps the node id from the mutual-TLS session, as for every fanned-in row.

A node that joins starts at the present, like the other cursors. A node that
was away sends what it recorded meanwhile. Traffic rows are not shed by the
log quota: a figure that silently lost a node's hour would be worse than a
missing log line, and their number is bounded by routes and time, not by
traffic. Past the size limit of the fan-in databases the control plane stops
taking them, and they wait on the follower, as they do behind a control plane
before 1.12.2, which skips the field. The other classes of a push do not wait
for them.

The control plane bounds what one node can store. Rows are kept for the routes
of its configuration, and for a limited number of others
(`UNKNOWN_ROUTES_MAX`), which are the routes deleted since the node recorded
them. A row that starts more than a day ahead of the control plane's clock is
left out; under that, a node whose clock is wrong has its figures at the times
it gave them.

The rows of a node that left the cluster stay until they age out: its requests
were served, and taking them away would draw a drop that never happened. A node
that enrols again has a new id, and its first rows by the quarter and by the
hour hold what it recorded since the start of that quarter or hour: what it had
sent of it under the old id counts twice there, for that hour at most.

## API

`GET /api/v1/traffic/history`, Viewer and above. Viewers read the figures of
every node; the access log of another node stays reserved to operators.

| Parameter | Meaning |
|---|---|
| `edges` | Required. Unix seconds, comma separated, strictly ascending, 2 to 201 of them, each a multiple of 60. N edges give N-1 intervals, `[edge, next edge)`. The caller computes them, which is what puts a day's bar on local midnight across a clock change. |
| `until` | Optional, a multiple of 60 inside the edges, of 900 past three days. `total`, `routes` and `nodes` stop there; `intervals` do not. Used to compare a period in progress with the same elapsed part of an earlier one. |
| `route` | Optional route id, or `_unknown`. |
| `node` | Optional: `all` (default), `local` for the node that answers, or a node id. A node that is not a control plane only knows itself, and `all` is itself. |

`400` for malformed edges, or for edges older than three days that are not on a
quarter of an hour. `404` for an unknown node.

```json
{
  "data": {
    "available": true,
    "recording_since": 1797000000,
    "span_seconds": 900,
    "intervals": [
      { "start": 1797800400, "end": 1797801300, "recorded_minutes": 15, "nodes": 4, "requests": 5120, "...": 0 }
    ],
    "total": { "requests": 520000, "...": 0 },
    "routes": [ { "route_id": "b7c0...", "requests": 221000, "...": 0 } ],
    "nodes": [
      { "node_id": "local", "name": null, "removed": false, "recorded_from": 1797000000, "recorded_until": 1797886800, "requests": 62400, "...": 0 }
    ],
    "recent": { "start": 1797886500, "end": 1797886800, "requests": 1680, "...": 0 },
    "pace": { "requests": 5040, "requests_yesterday": 5200 }
  }
}
```

- `available` is false when the database could not be opened; every list is
  then empty.
- Every object that carries counts has the same fields:

```json
{
  "requests": 0,
  "status_2xx": 0, "status_3xx": 0, "status_4xx": 0, "status_5xx": 0,
  "status_500": 0, "status_502": 0, "status_503": 0, "status_504": 0,
  "blocked": {
    "total": 0, "waf": 0, "rate_limit": 0, "banned_ip": 0,
    "ip_list": 0, "country": 0, "ai_crawler": 0, "slow_request": 0
  },
  "bytes_sent": 0,
  "cache_lookups": 0, "cache_hits": 0,
  "sla_judged": 0, "sla_met": 0,
  "latency": { "count": 0, "average_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0 }
}
```

- `latency` is `null` when nothing was timed. A percentile is interpolated
  inside its histogram bucket, so it is an estimate; one that falls past the
  last bound is answered as that bound, 30000 ms, and reads "over 30 s".
- `intervals[].recorded_minutes` is how many minutes the node that recorded the
  most of the interval recorded; 0 is a gap. `nodes` is how many of the chosen
  nodes recorded any of it.
- `routes` honours `node` and not `route`; `nodes` honours `route` and not
  `node`: they are the tables the filters are picked from. `total`,
  `intervals`, `recent` and `pace` honour both. A route without a request in
  the range is absent; a node of the cluster is always present, its counts at
  zero and its bounds `null` if it never recorded. A node that left the
  cluster and recorded part of the range follows, `removed`, so that the lines
  add up to the total; its `name` is `null` once it is deleted.
- `recorded_until` is the end of the last minute the node recorded. On the
  control plane, a follower lags by up to a minute.
- `recent` is the last five whole minutes the chosen nodes had time to report,
  whatever the edges. A node more than three minutes late is not waited for.
  `pace` compares the last fifteen of them with the same fifteen minutes a day
  before, over the nodes that recorded both in full, so that a node that stopped
  reporting or joined since does not read as traffic lost or won;
  `requests_yesterday` is `null` when no node did.
