# Worker Mode - Operator Notes

Author: Romain G.

This page documents operational behaviours that change between the
default single-process mode and the multi-worker mode (`--workers N`).
Read it before promoting a `--workers N >= 1` deployment to production.

---

## What worker mode is

`--workers N` forks `N` proxy worker processes from a long-lived
supervisor. The command-line default is `0` (single-process); the
packaged systemd unit runs `--workers auto`, one worker per CPU core,
because a hot binary upgrade needs a supervisor to hand its sockets
over ([hot-upgrade.md](hot-upgrade.md)). The supervisor owns the REST
API, the SQLite store, the TLS cert resolver, the ACME provisioning
loop, the notification dispatcher, the session store, the active probes
and the worker lifecycle. Workers own the proxy data plane and the
listener file descriptors (passed at fork via `SCM_RIGHTS`).
`SO_REUSEPORT` distributes incoming connections across workers.
Stream listeners (v1.11.0) are the exception to "bound before the
fork": see [Stream listeners](#stream-listeners) below.

This split improves crash isolation (a worker that segfaults takes
down ~`1/N` of the data plane and is respawned by the supervisor) and
lets the proxy take advantage of multiple cores without sharing a
single Tokio runtime.

---

## Settings that require a supervisor restart

The following settings cannot be changed at runtime in worker mode.
The dashboard accepts the change and writes it to the database, but
the new value will only take effect after a `systemctl restart lorica`
(or equivalent).

### `--workers N`

The worker count is fixed at supervisor startup. Adding or removing
workers requires creating new socket pairs, a fork, FD passing, and
re-wiring the heartbeat / reload tasks; removing a worker needs a
draining protocol that does not exist today.

To change the worker count:

```bash
# Edit the systemd unit or CLI invocation, then:
sudo systemctl restart lorica
```

Hot-scalable workers are tracked as a future enhancement; until then,
treat `--workers N` as deployment-time configuration.

### Listener ports (`--http-port`, `--https-port`, `--management-port`, `--cluster-listen`, `--automation-listen`)

The HTTP, HTTPS and management listeners, the cluster plane (v1.7.0)
and the automation listener (v1.8.0) are bound by the supervisor before
the fork and passed to workers as inherited file descriptors. Workers
have no mechanism to bind a new address at runtime, and the supervisor
cannot hot-rebind without a kernel-level dance that would also need a
drain protocol for in-flight connections on the old port.

Every one of those ports is a command-line flag
([cli.md](cli.md)), not a setting; the management port shown under
Settings -> Global configuration is read-only. To change one, edit the
unit's `ExecStart` (or the container command) and
`sudo systemctl restart lorica`. Backend addresses (per-route upstreams)
are not affected - those reload live via the normal config reload path.

What those listeners ENFORCE does reload live, which is the
distinction worth holding on to. `automation_allowed_cidrs` is a
setting, so narrowing the automation plane's source allowlist during an
incident bites on the next connection without a restart; the address it
listens on does not.

---

## Stream listeners

The TCP and UDP stream listeners ([streams.md](streams.md), v1.11.0)
are bound at runtime, not at fork. Creating, enabling, disabling or
deleting a stream binds or releases its ports on the running process,
without a restart. The supervisor binds, so a port below 1024 works
under the packaged unit, and hands the sockets to each worker over a
stream control channel of its own: one shared socket per TCP port, one
socket per worker per UDP port in a `SO_REUSEPORT` group, so the kernel
keeps a UDP client on one worker. A respawned worker gets every live
stream socket again.

- **Caps are per node, not per worker.** A stream's connection,
  session, per-source and per-backend caps and its rates are counted in
  a shared-memory region per stream that every worker maps, so `N`
  workers do not multiply them.
- **The fd budget counts the worst worker.** Since a cap is per node,
  the budget assumes every connection of a stream may land on one
  worker, and the supervisor holds one socket per worker per UDP port.
  More workers therefore cost descriptors in the supervisor, not
  capacity per stream. [streams.md, "The fd budget"](streams.md#the-fd-budget)
  has the arithmetic and the System page shows it.
- **A stop or a hot upgrade drains streams** for
  `worker_drain_timeout_s`, as it does HTTP requests
  ([hot-upgrade.md, "What the drain does"](hot-upgrade.md#what-the-drain-does)).
  Since 1.12.0 a hot upgrade first hands established stream connections
  and UDP sessions over, old worker `k` to new worker `k`, and drains
  only what it does not transfer
  ([hot-upgrade.md, "Live transfer"](hot-upgrade.md#live-transfer)).

---

## Things to keep in mind under `N > 1`

These items are not bugs; they are consequences of running independent
worker processes that the operator should be aware of when choosing
`N`.

- **HTTP connection caps are per worker.** `max_global_connections`
  and a route's `max_connections` are counted by each worker process on
  its own, so under `--workers N` the node admits up to `N` times the
  value, and a route up to `N` times its cap. Unlike the stream caps and
  the auto-ban and flood counts, nothing shares them across workers.
  `connection_limits_per_ip` is per worker too ([tuning.md](tuning.md)).
- **Process figures.** The System page sums Lorica's memory and CPU
  over the supervisor and every worker it reports, and says how many
  processes that is. CPU is summed over cores, so a busy node reads
  above 100 %.
- **Clears reach the workers** (v1.11.0, the `TelemetryClear` worker
  command). A Logs Clear and a WAF events Clear have every worker drain
  its log writer, whose one queue carries access-log and WAF event rows
  alike, before the rows are deleted, and an SLA Clear has every worker drop
  the route's or stream's unflushed minutes first, so neither is undone
  a moment later by a worker's batch. A worker that does not answer
  within a few seconds is logged and the clear goes on.
- **Bans, unbans and WAF changes reach every worker.** A WAF or
  rate-limit auto-ban one worker decides is applied by every worker
  through the supervisor; an unban (dashboard, API or `lorica unban`)
  reaches every worker through the `UnbanIp` command (it answered `404`
  before 1.11.0); a WAF rule toggle, a custom rule and the IP blocklist
  switch reach the workers on the next reload, without a restart.
- **One IP blocklist per node.** Since 1.11.2 the supervisor is the only
  process that fetches the list; it hands every list it loads to each
  worker on the command channel, and a worker started later receives
  the list in place. Every worker enforces the same list, the source
  sees one request per node per interval instead of one per process,
  and the Security page's counts describe every worker. A delivery cut
  part way is sent again whole once the worker answers a heartbeat. The
  supervisor saves the list for its next start, so a restart or a hot
  upgrade enforces the last list from the start rather than none until
  the first fetch ([security.md](security.md), "IP blocklist source").
- **Auto-ban and flood counts are shared.** Since 1.11.0 the rate-limit
  auto-ban and the flood defence count every worker's traffic together
  in shared memory, as the WAF auto-ban already did, so a client whose
  connections spread over `N` workers is banned at the configured
  threshold, not at `N` times it.
- **Some per-process reads answer `503`.** `GET /api/v1/ai-crawlers/stats`
  and the per-route cache purge (`DELETE /api/v1/cache/routes/{id}`)
  answer `503` under `--workers`, where the supervisor holds neither the
  counters nor the cache, rather than an empty answer or a purge that
  cleared nothing.
- **SLA percentiles.** Each worker computes its own minute
  percentiles; a minute's stored p50, p95 and p99 are the highest of
  the workers', and a window's are the highest of its minutes'. They are
  an upper bound, not a percentile of the requests.

How the workers share state (rate-limit buckets, the forward-auth
verdict cache, the circuit breaker, metrics, config reload) is in
[architecture/worker-shared-state.md](architecture/worker-shared-state.md).

---

## Reference

- Architecture overview: [docs/architecture/](architecture/index.md).
