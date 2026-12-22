# Hot binary upgrade

Lorica replaces its own running binary with no dropped connections and no
systemd restart (Story 8.4). The old supervisor hands its listening
sockets to a freshly exec'd new supervisor over a Unix-socket
`SCM_RIGHTS` transfer; both sets of workers accept from the same kernel
sockets during the overlap, so there is always an acceptor and no
connection is lost. The old supervisor then drains its in-flight
connections for `worker_drain_timeout_s` at most and exits 0.

Since 1.11.0 the same handoff carries the stream listeners (TCP and
UDP, see [docs/streams.md](streams.md)): their ports never close during
an upgrade. Since 1.12.0 the old generation also hands its established
TCP connections and UDP sessions to the new binary, which forwards
them from where they stood, with no reconnect seen by the client or the
backend ([Live transfer](#live-transfer)). What cannot cross drains as
in 1.11.x: the old generation keeps serving it for
`worker_drain_timeout_s` at most, then closes it with the end reason
`drained_by_upgrade`. That is the case of a stream whose TLS Lorica
terminates or originates, of a connection still reading its first
bytes, of a connection to the HTTPS hairpin, of a node or a stream
with transfer turned off, and of every
connection of an upgrade from or to a 1.11.x binary, which has no live
transfer.

This is opt-in: until you configure a signing public key, the upgrade
endpoint rejects every upload.

**Requires multi-process mode.** The handoff hands listening sockets from
the old supervisor to a new one, which only exists when Lorica runs with
worker processes. The packaged systemd unit starts `lorica` with
`--workers auto` (one worker per CPU core) for exactly this reason. In
single-process mode (`--workers 0`) an upload is still verified and staged,
but no live swap happens: the API response's `handoff` field reports
`staged_only`, and the binary takes effect on the next restart.

## Workflow

1. **Sign the new binary.** On an offline or CI signing host, produce a
   detached Ed25519 signature over the new `lorica` executable bytes with
   the release private key. The private key never touches the proxy host.
2. **Upload it.** Either:
   - Dashboard: Settings -> Binary upgrade panel (SuperAdmin only). Pick
     the binary and its signature, review the verification result and the
     current-vs-uploaded version, then Start upgrade. The confirmation
     dialog loads the upgrade preview (below): the drain delay that will
     apply, the streams holding connections and what the upgrade does to
     them, and a warning when an earlier generation is still draining.
     A preview that cannot be read is said in one line and does not
     block the upgrade.
   - CLI: `lorica upgrade --binary <path> --signature <path>` (the admin
     password comes from `--password-file`, `--password-stdin` or
     `LORICA_ADMIN_PASSWORD`). It prints the preview to stderr before it
     uploads, without prompting, so scripts are unchanged; a node too old
     to answer the preview gets a one-line note and the upload anyway.
     `lorica upgrade --preview` prints the preview and exits without
     uploading (no `--binary` needed), and fails if the preview cannot be
     read.
   Both post a `multipart/form-data` body to
   `POST /api/v1/system/upgrade` (the `binary` part is the raw executable,
   the `signature` part is the 128-hex-char detached signature).
3. **Verify + stage.** The server verifies the signature against the
   configured public key (`verify_strict`, rejecting non-canonical /
   small-order edge cases), then atomically stages the binary at
   `<data_dir>/upgrade/lorica.new` (mode 0755, written to a temp file and
   renamed). A bad signature returns `400` and changes nothing.
4. **Zero-downtime handoff.** The supervisor re-verifies the staged
   binary's SHA-256 against the value computed at stage time (so a file
   swapped in the staging directory between staging and exec is refused),
   then fork+execv's `lorica.new` with the live arguments (reconstructed
   from the running process's CLI) plus `--hot-upgrade`. The new
   supervisor pulls the inherited listeners, spawns its workers, starts
   the management API, then runs the readiness handshake: it resends a
   "ready" datagram to the old supervisor until it gets an ack back. Only
   after the ack does it reassign the systemd MainPID (`sd_notify
   MAINPID=`) and record `lorica_hot_upgrade_total{outcome="completed"}`.
   Deferring the MainPID handover until the old has acked is what keeps a
   lost datagram from stranding systemd on a killed PID.
   The listening sockets cross on `<data_dir>/upgrade/transfer.sock`. A
   table that holds no stream socket and fits the legacy single message
   (at most 32 descriptors, keys within 2,048 bytes) is sent in it, so a
   node without streams still hands over to a 1.10.x binary. Any other
   table, which every node with a stream bound produces, is sent in
   acknowledged chunks of at most 32 descriptors (`lorica-fds/2`), a
   format a 1.10.x binary refuses (see [Rollback](#rollback)). A
   receiver that meets any framing error closes everything it received
   and fails the pull, and the upgrade rolls back.
5. **Drain.** Once it has acked the new process, the old supervisor
   shuts its cluster planes down, stops its worker monitor and **stops
   serving its management and automation APIs**: the new supervisor
   holds its own copies of those sockets, so every request from then on
   reaches the new binary, and the old one ends its open API
   connections (a response in flight completes, an idle keep-alive
   closes, a log or load-test WebSocket gets a `1001` close). Its health
   loop and its periodic background loops (probe scheduler, SLA flush,
   retention, load-test cron, GeoIP and ASN updaters, blocklist refresh,
   certificate checks, prunes) stop with them; what its draining
   workers still call stays up (their command and RPC channels, the
   log and WAF fan-in, the stream plane, the shared-memory eviction,
   the alert dispatcher). It then reads `worker_drain_timeout_s` once,
   hands what can cross to the new generation (since 1.12.0,
   [Live transfer](#live-transfer)), then
   tells every worker to drain for that long (next section), waits for
   them with a 10 s kill margin, collects their drain reports, writes
   the generation's report for the new supervisor, and exits 0. The new
   process owns the unit from the ack on.

## Live transfer

Since 1.12.0 a hot upgrade hands the old generation's established
stream connections and UDP sessions to the new one, worker slot by
worker slot: old worker `k` to new worker `k`. The new generation takes
the sockets themselves, so the kernel's whole connection state goes
with them (queued bytes both ways, retransmissions, a pending FIN), and
neither the client nor the backend sees a reconnect: an SSH session
stays interactive, a database connection keeps its transaction, a UDP
client keeps reaching its backend from the same source port. HTTP is
not concerned: HTTP connections drain as before.

### What moves

- **A TCP connection in its forwarding loop between two plain sockets**:
  its backend connected, its client side and its backend side both
  plain TCP. It parks at once, wherever its loop stands, and the bytes
  its two forwarding buffers still hold travel with it, at most
  `MAX_HELD_BYTES` per direction (`lorica-stream/src/transfer/frame.rs`:
  one forwarding buffer, or a whole replayed preamble such as a
  ClientHello read for SNI routing, whichever is larger); the new
  generation writes them first, in each direction, before reading
  anything new. A connection whose client's first bytes are still being
  checked against a PROXY signature (a direct client, outside
  `proxy_protocol_trusted_cidrs`, of a stream with
  `proxy_protocol_accept` whose `tls_mode` is `none`, or that a
  `detect` stream's `silent_client` rule routed before it sent a byte;
  on a stream that reads a ClientHello or detects, that check is
  otherwise part of the first reads, which drain) crosses too: the new generation
  goes on checking them, and refuses or forwards them exactly as the
  old one would have. With it go its
  connection record (the client a trusted PROXY header carried, the
  protocol a `detect` stream recognised, the connect attempts, the
  cumulative byte counts, when it was accepted and connected), each
  direction's state (half-closed connections included), its idle and
  total-duration deadlines and last activity, and its bandwidth
  buckets. Time spent parked counts as idle time, and `duration_ms`
  keeps meaning accepted to end.
- **An open UDP session**: its upstream socket, the one its backend
  knows, so the backend sees one source port per client across the
  upgrade, with its counters, deadlines and the datagrams it had read
  and not yet forwarded, which the new generation sends first.

The slot sockets and the TCP listeners do not move here: both
generations already hold them from the handoff.

### What drains, and why

| What | Why it cannot cross |
|---|---|
| A stream whose TLS Lorica terminates or originates (`drains_on_upgrade`) | The session keys live in the old process, and no other process can take a TLS session over. |
| A TCP connection still in its first reads (a PROXY header, a ClientHello, protocol detection) or still connecting to its backend | Its state is half-built; it is cheaper and safer to finish it where it started. |
| A connection to the HTTPS hairpin backend ([streams.md](streams.md#the-https-hairpin)) | Its other side is an HTTP connection of the old process, which drains with HTTP. |
| A UDP session still selecting its backend when its stream parks | It has no upstream socket to hand over yet. The old generation keeps it and goes on serving its client through the new one ([below](#udp-slot-reads-overflow-and-kept-sessions)). |
| A connection or session already draining (a configuration change reached it first) | It keeps the drain it is in, and its `config_removed`. |
| An item the new generation refuses: its stream is gone or changed shape there, its backend is no longer linked, the new generation's caps or the link's `max_active` have no room for it, or it serves no listener or slot socket the item came through (`TransferRefusal` in `lorica-stream/src/transfer/adopt.rs` is the closed set, whose words the new worker's warning names) | Refused per item; the others still cross. |
| A stream with `transfer_on_upgrade` off, a node with `stream_transfer_on_upgrade` off | The operator asked for a drain. |

An item that crosses is not judged again by its stream's source
controls (`source_allow_cidrs`, `source_deny_cidrs`, the node's): a
filter change never ends a connection already open
([streams.md](streams.md#configuration-changes-stops-and-upgrades)),
and a transfer keeps exactly what a drain would keep serving. A deny
added before an upgrade applies to new connections and sessions only.

Whatever drains, drains exactly as in 1.11.x ([What the drain does](#what-the-drain-does)).
A UDP session the old generation keeps is the one exception to "drains
as in 1.11.x": its client is still served, below.

### When it applies

Every condition below must hold; the first one that fails makes every
stream connection of the node drain.

- **Workers mode.** Single-process mode has no handoff, so it has no
  transfer either; the preview says `single_process`.
- **Both releases have live transfer, and speak the same version of
  it.** An upgrade from 1.11.x to 1.12.0 drains: the 1.11.x generation
  has no transfer channel to offer. A hot rollback from 1.12.0 to
  1.11.x drains too: the 1.11.x binary never asks for one, and the
  1.12.0 generation stops offering it once the new binary is ready,
  without delaying the handoff (its log line names `not_pulled`, or
  `node_switch` when the node's switch is off, which is named first).
  So the first upgrade that transfers is from 1.12.0 to a later
  release.
- **The same worker count on both sides.** The new generation asks for
  one channel per worker; with another count than the old one runs
  (`--workers` changed), it gets none.
- **The node's switch is on**, `stream_transfer_on_upgrade`, read by
  the old supervisor at the handoff.

Then, per stream: the stream's own `transfer_on_upgrade` is on, and the
stream does not drain on upgrade (no TLS terminated or originated).
And per worker slot: a new worker that the supervisor restarted before
the handover gets no channel, and the old worker of that slot drains
everything it holds, while the other slots transfer; the report counts
that pair aborted, `no_peer`. A worker that
exits never hands anything over; what it held died with it.

### The settings

| Setting | Where | Default | What it does |
|---|---|---|---|
| `stream_transfer_on_upgrade` | global, Settings, replicated fleet policy | on | The node-wide switch. Off, every stream connection drains as in 1.11.x. |
| `stream_transfer_timeout_ms` | global, Settings, replicated fleet policy | `GlobalSettings::DEFAULT_STREAM_TRANSFER_TIMEOUT_MS`, in milliseconds, within `STREAM_TRANSFER_TIMEOUT_MS_MIN` to `STREAM_TRANSFER_TIMEOUT_MS_MAX` (`lorica-config/src/models/settings.rs`) | The bound on each step of an old worker's handover, `GlobalSettings::STREAM_TRANSFER_STEPS` of them (the wait for the new worker's hello, the park, the handing over up to the new worker's `READY`, the commit or the abort, the wait for `COMMITTED`); a step that takes longer aborts that worker's transfer, and its connections drain. It bounds each step, not the handover: one worker's part takes at most `STREAM_TRANSFER_STEPS` times the setting, and what it parked forwards nothing for at most one step fewer, the park being the second step. After a commit the old worker then releases what crossed (its `transferred` log rows, permits and backend slots) within a budget of its own, `TRANSFER_RELEASE_BUDGET` (`lorica-worker/src/stream_ctl.rs`). The old supervisor waits for each worker's answer that long, plus that release budget, plus its acknowledgement timeout (`transfer_answer_bound` in `lorica/src/startup/stream_plane/quiesce.rs`). A value outside the range is refused (`422`, naming the setting). |
| `transfer_on_upgrade` | per stream, the stream form's "Hot upgrade" section | on | Off, that stream's connections drain while the others transfer: a sensitive stream during the first upgrades with transfer, or long-lived connections that should reconnect to pick up new backends or weights. Accepted on every stream; on one that drains on upgrade it changes nothing, and the dashboard hides it there. |

Both global settings are read once, at the handoff, so a change applies
to the next upgrade with no restart; an unreadable store reads as the
switch off. Flipping a stream's `transfer_on_upgrade` neither rebinds
nor drains it: it only decides what the next upgrade does. The two
global settings are written with `PUT /api/v1/settings` (SuperAdmin),
`transfer_on_upgrade` with the stream (Operator). An automation token
and the MCP admin tier cannot change any of the three: neither global
setting is in the admin tier's allowlist, and no scope writes a stream
([mcp.md](mcp.md#the-admin-tier-and-where-it-stops)).

### The handover, in operator terms

Each pair of workers runs its own handover, independently of the
others, over a channel of its own. The new worker says hello as soon as
it starts. When the old supervisor reaches its drain, it gives each old
worker its channel; the worker parks what can cross, sends the overflow
count of each UDP slot socket it held (below), then each connection or
session with its sockets, one at a time, and says how many it sent.
The new worker takes each one into its own tables and caps without
forwarding anything yet, and answers which ones it refuses. The old
worker takes the refused ones back, declares every UDP session it
keeps, and confirms; the new worker acknowledges, and only then
forwards. The old worker lets go of a connection's descriptors only
once it has read that acknowledgement.

**All or fallback, per item.** A connection or session is served by
exactly one generation at every moment, never by both and never by
neither:

- an item the new worker refuses goes back to the old one, which drains
  it; the rest of the batch still crosses. The new worker logs one
  warning per pair with how many it refused and why. It finds the
  binding an item lands on by the inherited socket it came through,
  never by the old generation's binding number, so an item whose
  listener or slot socket it does not serve is one of these;
- a handover that fails before the acknowledgement (a new worker that
  never says hello, one too slow for `stream_transfer_timeout_ms` on a
  step, one that dies, a count that does not match, more kept UDP
  sessions than one transfer can declare) is aborted as a whole for
  that pair: the new worker
  closes what it received without touching the shared sockets, and the
  old worker resumes every parked connection where it stood, then
  drains it. Other pairs are not affected;
- an old worker that dies after the new one answered leaves the new one
  forwarding: the old descriptors died with it, and nothing else holds
  the connection.

**What an operator sees when it falls back.** Nothing on the wire: a
connection that falls back keeps forwarding in the old generation and
ends on its own or at the drain deadline with `drained_by_upgrade`, as
in 1.11.x. In the logs and the report:

- the old supervisor logs `hot upgrade: live transfer done; draining
  what stayed` with the worker pairs the transfer ran on and how many
  committed and aborted, or `hot upgrade: no live transfer; every
  stream connection drains` with why (`node_switch`, `not_pulled`); the
  brokering logs another worker count in its own line, and warns of a
  connection to its socket (`<data_dir>/upgrade/xfer.sock`) from any
  other process than the new supervisor, which it closes by its
  credentials (`SO_PEERCRED`: same user, the pid it forked); the new
  supervisor logs a binary that offered no channel;
- each worker logs `live transfer: outgoing side done` (old) or
  `live transfer: incoming side done` (new) with its slot and how the
  handover ended: committed with its count, aborted with the reason,
  no peer, or nothing to hand over;
- the [drain report](#the-drain-report) says how many worker pairs
  committed, had nothing to hand over or aborted, and why each aborted;
  it and `lorica_hot_upgrade_stream_connections_total` count, per
  stream, what was transferred, what was drained and what finished on
  its own;
- the stream log carries a `transferred` row for every item that
  crossed, and none for one that fell back.

### UDP: slot reads, overflow and kept sessions

**Nobody reads a transferring stream's slot sockets during the
handover.** Both generations hold the same slot sockets, one kernel
receive queue each. A client datagram the new generation read before
its session crossed would open a second session on the backend, so for
a UDP stream that transfers: a new worker given a channel starts with
its reads of those slot sockets held, before any receive loop runs, and
releases them once its transfer has ended
(committed, aborted, timed out, or none came); the old worker stops
reading them just before it parks its sessions, and on a commit never
reads them again. Between the two, datagrams wait in the kernel's
queue. A UDP stream that does not transfer keeps the 1.11.x overlap,
both generations reading the group until the old one quiesces
([What the drain does](#what-the-drain-does)).

**The queue is sized by `SO_RCVBUF`.** Every UDP slot socket asks for
`SLOT_RECEIVE_BUFFER` (4 MiB, `lorica-worker/src/stream_sockets.rs`),
and the kernel caps the request at `net.core.rmem_max` without an
error. The size in force is the gauge
`lorica_stream_udp_slot_rcvbuf_bytes{stream_id}`, the least over the
node's workers (the worker whose queue fills first). Most distributions
ship a `rmem_max` far below 4 MiB, so the request is cut: the stream
runtime then logs `UDP slot receive buffer below the size asked for
(net.core.rmem_max)` with the size in force, once per process (a
default `rmem_max` cuts every UDP stream alike; the gauge names each
one). What the queue must hold is the handover's pause times the
stream's client datagram rate, and the kernel charges each queued
datagram its own bookkeeping beside its payload, so small datagrams
fill it sooner than their bytes suggest. Raise `net.core.rmem_max` when
a UDP stream takes a sustained datagram rate and its overflow counter
(next paragraph) moves at upgrades, for instance to 4 MiB:

```bash
echo 'net.core.rmem_max = 4194304' | sudo tee /etc/sysctl.d/90-lorica-udp.conf
sudo sysctl --system
```

That size is per slot socket, and a node holds one per UDP stream, per
address of its range and per worker: a flooded queue can take up to
about twice its `SO_RCVBUF` in kernel memory (the kernel doubles the
request for its bookkeeping), so the worst case for the node is that
product of streams, addresses and workers times about twice the
buffer, which a wide range or many workers make large. All of it comes
from the host-wide UDP pool `net.ipv4.udp_mem` (in pages: low,
pressure, high): past the pressure mark the kernel shrinks what every
UDP socket may queue, and past the high mark it drops UDP datagrams on
every socket of the host, Lorica's and the others alike. Raise
`rmem_max` with that product in mind, and on a node with many UDP
streams or wide ranges compare it with `udp_mem` (the `UDP: ... mem`
line of `/proc/net/sockstat` is what the pool holds now).

Both options, the buffer and the overflow count (`SO_RXQ_OVFL`), are
applied each time a worker is given a slot socket: when the stream is
bound, and when a new generation inherits the socket at a hot upgrade.
Slot sockets a 1.11.x generation bound get them at the first upgrade to
1.12.0, and a new `rmem_max` reaches a stream at its next upgrade,
restart, or bind (disabled and enabled, or moved). Changing them on a
socket the other generation still reads is safe both ways: a 1.11.x
binary taking the sockets back at a hot rollback reads no control data
on a slot bound to one address, and on a wildcard slot its control
buffer has room for the overflow count beside the packet information,
so nothing it reads is truncated (a test replays that buffer against a
slot with both options on).

**Overflow is counted.** Every datagram read from a slot socket
carries the socket's drop count (`SO_RXQ_OVFL`), and a worker counts
what that count moved by since the previous datagram it read on
`lorica_stream_datagrams_dropped_total{reason="slot_overflow"}`; the
first datagram a worker reads on a socket only sets where it counts
from. Both generations hold the same sockets, so who counts at an
upgrade is decided per worker pair (`lorica-stream/src/transfer/slots.rs`):

- **When the transfer reaches the park**, the old worker counts until
  it parks, then counts nothing on any slot socket for the rest of its
  life and hands each socket's last count to the new worker, which
  counts nothing on any slot socket until its transfer is over and then
  counts from that count. Every drop is counted once, by one generation,
  with no gap, whether or not the transfer then commits. A count lands
  only on the kernel socket it was read on (matched by inode), and a
  socket the old worker never read a datagram on has no count to hand
  over: the new worker counts either from its own first datagram, as
  after a bind.
- **When it does not** (the node's switch off, no channel, no hello
  from the new worker in time), no count is handed over: the new worker
  counts from the first datagram it reads once its transfer is over (at
  once when it was given no channel), and the old one goes on counting
  until its quiesce, so between the two both count the drops of a
  socket they both read.

Only the new process's metrics are served once it took over: the old
supervisor stops serving its API at the handoff. So each old worker
sends its `slot_overflow` count over its whole life, per stream, in the
drain report (`slot_overflow` in each stream's counts), and the new
process serves the sum as
`lorica_hot_upgrade_stream_slot_overflow_total{stream_id}`, drops the
old one counted after the last scrape of its own metrics included.
With a transfer that reached the park, that counter plus the served
`slot_overflow` is every drop across the handover, each once. Without
one, the old worker's count in the report includes the drops of the
overlap above, which the new worker counted as well, so the sum counts
those drops twice. The kernel's `UdpRcvbufErrors` counts every drop
host-wide, whatever the generation.

**A session the old generation keeps is still served, and never opened
twice.** A session that cannot cross stays with the old worker: one the
new worker refused, one whose state the new worker could not read, one
still selecting its backend when its stream parked. The old worker
declares each one before it commits (at most `MAX_KEPT_SESSIONS`,
`lorica-stream/src/transfer/frame.rs`; past it, that pair's transfer
aborts), and from the commit on the new worker sends that client's
datagrams over the channel to the old one, which forwards them on the
session's own upstream socket and relays the answers as before. The
new generation never opens a second backend session for such a client.
The queue towards the old worker is bounded (`FORWARD_QUEUE_DATAGRAMS`,
`lorica-stream/src/transfer/slots.rs`); a datagram past it is dropped
and counted `forward_queue_full`. Neither side of the relay waits on a
send while it cannot read, so a full channel in one direction never
stalls the other. Should the relay stop early (a frame out of turn, a
runtime that cannot start), the new worker still keeps every kept
client's route until the channel closes, dropping and counting
`forward_queue_full` what it can no longer relay rather than opening a
second session. Once the kept session ends, on its
own or at the old generation's drain, the old worker says so, and the
new generation serves that client itself from its next datagram on; a
datagram that arrived for the session just as it ended is handed back
and served by the new generation, not lost.

### Caps, logs and metrics

- **Caps.** A transferred connection or session is admitted in the new
  generation's caps regions (the stream's cap, its source's cap, the
  backend link's `max_active`) before the new worker accepts it, and
  its old permit is released only after the commit, so a transferred
  connection never takes a stream or a source past its caps. It is not
  charged as a new open against the stream's or the source's open
  rate. What drains keeps the 1.11.x window: the two generations count
  in their own regions, so the stream may hold up to twice its caps
  while the old generation drains. The per-source rate state starts
  fresh in each generation, so each upgrade grants every source a fresh
  burst ([threat model](security/threat-model.md), residual risk 19).
- **The stream log.** The old generation writes one `transferred` row
  per item that crossed, at the handover, with the counts as they stood
  then. It is an event, not an end: its end reason is empty, so no end
  reason or refusal filter selects it, and it counts in no SLA or end
  metric. The generation that ends the connection writes its one
  `ended` row, with the cumulative counts since accept and `duration_ms`
  from accept; a connection that crossed several upgrades has one
  `transferred` row per upgrade and one `ended` row.
- **Metrics.** Each process counts what it forwarded itself: the new
  generation's byte and datagram counters start at the handover, and an
  adopted connection counts in its `lorica_stream_active` without
  counting as an accept or a connect. The per-stream totals across the
  upgrade are the log rows'.
- **Balancing state** is per process: the new generation's
  least-connections counts include what it adopted, but its `peak_ewma`
  latency has no sample for a backend it has only adopted connections
  to.

### Testing the failure paths

The `transfer-fault-injection` cargo feature of the `lorica` crate,
off by default and in no packaged build, makes each new worker read
`LORICA_TRANSFER_FAULT` and fail its side on purpose: `fail-mid-way`
closes the channel after the first item, before answering, so the old
generation drains what it parked; `refuse-first-udp` refuses the first
UDP session offered, so the old generation keeps it and its client's
datagrams are relayed. A build without the feature ignores the
variable. It exists for the failure scenarios of the end-to-end
suite, never for a node that serves traffic.

## What the drain does

`D` is `worker_drain_timeout_s` (global setting, default
`GlobalSettings::DEFAULT_WORKER_DRAIN_TIMEOUT_S`, at most
`WORKER_DRAIN_TIMEOUT_MAX_S`, never 0; replicated fleet policy), read
by the old supervisor at the
handoff. The drain an operator previewed is the one applied, unless the
setting changed in between. Each worker ends once it has had no HTTP
request and no stream connection in flight for one second, or at `D`;
`D` is a deadline, not a length.

- **HTTP.** Each old worker stops accepting; requests in flight
  complete, and a connection accepted just before may still send its
  first request. A request still open at `D` is cut when the worker exits.
  HTTP has no end-reason field: the cut requests are counted in the
  drain report (`http_cut`) and in the new supervisor's summary line.
- **TCP streams.** The listening socket is one kernel object both
  generations hold, so a connection belongs for life to the generation
  that accepted it. An old worker closes its own descriptor of each
  stream listener (never `shutdown`, which would stop the new
  generation's accepts too); the port stays open through the new
  generation. Every connection it still holds once the live transfer is
  over, in any phase (forwarding, connecting, reading a PROXY header or
  a ClientHello), is marked draining with the deadline `D` and closed
  then with `drained_by_upgrade`. A connection that ends on its own
  keeps its natural reason, and one already draining for a
  configuration change keeps `config_removed`. Streams that terminate
  or originate TLS drain the same way.
- **UDP streams.** The slot sockets of each UDP stream are handed to
  the new generation slot by slot, worker `k`'s to worker `k`, so the
  `SO_REUSEPORT` group keeps its size and no client is moved to another
  worker. (If the slot count does not match the new worker count, the
  inherited sockets are closed, a warning names the stream, and a fresh
  group is bound.) On a stream that transfers, the old workers stopped
  reading at the transfer and the new ones read only once it is over
  ([Live transfer](#live-transfer)); on any other stream both
  generations read the group from the new one's start until the old
  one quiesces, then the old workers stop reading. What happens to the
  sessions the old generation still holds depends on the stream:
  - responses bounded and at least one per request (`relay_in_flight`
    in the preview): a session keeps its upstream socket only to relay
    responses already owed. It ends at its request or response bound
    with that natural reason, otherwise at the earlier of its idle
    timeout and `D`, with `drained_by_upgrade`;
  - `udp.unbounded_responses`, or no response expected
    (`udp.responses_per_request = 0`) (`close` in the preview): every
    session ends at once with `drained_by_upgrade`, since nothing is
    owed and a session kept open would serve one client flow from two
    generations.

  A session the old generation kept after a transfer keeps receiving
  its client's datagrams through the new generation until it ends
  ([Live transfer](#udp-slot-reads-overflow-and-kept-sessions)).
- During the drain each generation counts a stream's caps in its own
  shared-memory regions, so a stream may briefly hold up to twice its
  caps on the node. A connection that transfers is admitted in the new
  generation's regions before the commit and leaves the old one's after
  it, so for a moment it counts in both, and never in neither.

| Event | End reason of a stream connection it closes |
|---|---|
| Hot upgrade, connection transferred | none: the new generation serves it, and its old generation writes a `transferred` row, not an end |
| Hot upgrade, handoff succeeded, connection not transferred | `drained_by_upgrade` |
| Hot upgrade rolled back | none: nothing drains, the old generation never stopped |
| Stop (`systemctl stop`, `SIGTERM`, single-process shutdown) and `systemctl restart` | `node_shutdown` |
| Configuration change that removes a stream, a stream's backend or a listen address | `config_removed` |
| A worker `SIGTERM`ed without the drain message reaching it (degraded path, logged with the worker id) | `node_shutdown` |

Each closed connection writes its stream access-log row with that end
reason, from the old worker. At the deadline an old worker also logs
one warning per stream with the count it closed, and one for the HTTP
requests it cut.

**The IP blocklist across the handover** (v1.11.2). The new supervisor
does not wait for its first fetch to block anyone: it puts back the
list the node last installed, which the old generation saved in
`<data_dir>/ip-blocklist.saved`, before it starts fetching, and hands
it to its new workers. Its workers so enforce the same list as the old
ones from their first request, and keep it if the source is down at
the handover. The list is put back only when the blocklist is on and
the source and the trusted networks are those it was fetched for; the
status shows its age until the first fetch replaces it. Up to 1.11.1
the new generation enforced an empty list until its first fetch landed.
A plain restart (`systemctl restart`) does the same. Details in
[security.md](security.md), "IP blocklist source".

## The upgrade preview

`GET /api/v1/system/upgrade/preview` (management API, SuperAdmin, the
role of the upload itself; never on the automation plane or the MCP
server) answers what an upgrade started now would do on **this node**:

- `drain_timeout_s`: the stored `worker_drain_timeout_s`, the delay
  that will apply;
- `handoff_available`: `false` in single-process mode, where an upload
  is only staged;
- `previous_generation`: `null`, or `{ "pid": ... }` while an earlier
  generation of this node is still draining (see "Chained upgrades");
- `streams`: one entry per stream bound on this node, with its
  `stream_id`, `name`, `protocol`, `established` (open connections on
  TCP, live sessions on UDP, read after the workers' counters are
  pulled), and:
  - `on_upgrade`: `transfer` for a stream whose connections would
    cross, otherwise what its drain does, `drain`, `relay_in_flight`
    or `close` (above);
  - `transfer`: what decided, the first switch that says no, in this
    order: `single_process`, `node_switch`
    (`stream_transfer_on_upgrade` off), `not_eligible` (TLS terminated
    or originated), `stream_setting` (the stream's
    `transfer_on_upgrade` off), else `transfer` (`TransferDecision` in
    `lorica-api/src/upgrade.rs`, which the published schema is pinned
    to);
  - `transfer_eligible`: of `established`, those a transfer would hand
    over now, in their forwarding loop over two plain sockets (0 when
    `transfer` is not `transfer`);
  - `draining`: the rest of `established`, which the old generation
    would keep: every connection of a stream that does not transfer,
    and on one that does, those not forwarding yet (first reads,
    backend connect, a UDP session still opening), those to the HTTPS
    hairpin, and those already draining;
  - `drains_on_upgrade`: the stream terminates or originates TLS, so it
    drains whatever the transfer settings say;
- `as_of`: when the figures were read.

The preview cannot know what the new binary will do: an upgrade from a
1.11.x binary, a hot rollback to one, or a new worker count drains every
connection whatever `transfer` says, and the report says so afterwards.
Before a hot rollback to 1.11.x, the preview still answers this binary's
own decision, `transfer` for an eligible stream; the 1.11.x process the
rollback starts serves no report, so the record that nothing crossed is
the 1.12.0 supervisor's log line `hot upgrade: no live transfer; every
stream connection drains` with `skipped` `not_pulled`.

The dashboard's confirmation dialog and `lorica upgrade` show the same
answer; the CLI prints, per stream, the established, eligible and
draining counts, `on_upgrade` and the deciding switch. An upgrade is
per node, and so is its preview: on a fleet, ask each node you upgrade.

## The drain report

Each old worker sends its supervisor, before it exits, the counts of
its drain per stream; the old supervisor sums them and writes
`<data_dir>/upgrade/drain-report.<new_pid>.json` (mode 0600, temp file
then rename): both pids, `drain_timeout_s`, the drain's length, how it
ended (`idle`, `deadline`, or `killed` when a worker had to be
`SIGKILL`ed), the workers that sent no report, `http_cut`, and per
stream the connections `closed` by the upgrade, those `finished` on
their own during it and, since 1.12.0, those `transferred` to the new
generation and `slot_overflow`, the datagrams the kernel dropped on the
stream's full slot sockets that the old generation counted over its
life, summed over its workers (0 in a report written without the
field). Since 1.12.0 it also carries `transfer`: `applied`
(the node's switch was on and the new binary took its channels, so the
transfer ran, however far each pair went), `skipped` (`node_switch`
or `not_pulled`, the new binary took no channel: a 1.11.x binary,
another worker count, a brokering that failed; `TransferSkip` in
`lorica-api/src/upgrade.rs`), `timeout_ms`, the
`stream_transfer_timeout_ms` read at the handoff, and how each worker
pair ended: `worker_pairs` (one per worker slot, 0 when the transfer
did not run), split into `pairs_committed` (the new worker took what
crossed), `pairs_idle` (the old worker had nothing to hand over) and
`pairs_aborted` (everything stayed on the old side, to drain), with
`pair_aborts`, the aborted pairs per reason (`PairAbort` in
`lorica-api/src/upgrade.rs` lists the reasons; the OpenAPI document
describes each). `applied` alone does not say anything crossed: a
transfer whose every pair aborted is still `applied`, and the
per-stream `transferred` counts say what did. A report a 1.11.x
generation wrote has no `transfer`, and is read as no transfer (served
as `"transfer": null`). The new
supervisor polls for its own report every
second, records the metrics below from it, logs one summary line
(`hot upgrade: the previous generation drained`, with the `closed`,
`finished` and `transferred` totals and `transfer_applied`) and
deletes the file. It gives up with a warning when its predecessor is no
longer its parent, or after the longest drain plus the kill margin plus
60 s. A supervisor at start deletes reports addressed to another
process once they are older than that bound.

`GET /api/v1/system/upgrade/report` (since 1.12.0, management API,
SuperAdmin, beside the preview) answers the last report this process
received, as `last`: `received_at` and the `report` itself, or `null`
when no hot upgrade started this process. It is kept in memory, so a
restart forgets it. `lorica upgrade --preview` prints it after the
preview: when the previous generation drained and how it ended, whether
the live transfer ran (or why not, or that the previous binary had
none) with "N of M worker pairs committed" and the idle and aborted
pairs by reason, and per stream the transferred, closed and finished
counts and the slot overflow (its `SLOT OVERFLOW` column). The
dashboard's binary upgrade panel shows the same, each abort reason in
words, the slot overflow as "Datagrams lost to a full slot".

## Chained upgrades and stops

- **A second upgrade while an earlier generation still drains is
  allowed.** The preview names the draining generation and the
  dashboard warns, but nothing refuses: a security upgrade must not
  wait up to an hour. The cost is a third generation holding its
  connections' descriptors until its own deadline.
- **A stop ends an earlier generation's drain.** The unit's
  `KillMode=mixed` sends `SIGTERM` to the main process, the new
  supervisor, and `SIGKILL`s the rest of the cgroup once it has exited.
  A generation still draining is in that rest: its remaining
  connections are cut without an end reason.
- **A stop on its own** drains for the same `worker_drain_timeout_s`,
  closing what is left with `node_shutdown`, and extends systemd's stop
  timeout while it drains ([docs/installation.md](installation.md#unit-directives-that-make-it-work)).
  The management API stops answering when the stop begins, not when it
  ends.

**From 1.8.0 to 1.9.0.** The CLI pins the certificate the node records
at `<data-dir>/management/served-cert.pem`. A node older than 1.9.0
writes no such record; the 1.9.0 CLI then pins the certificate that
node serves (`management_cert_pem_path` when both override paths are
set, `<data-dir>/management/cert.pem` otherwise) and says so on
stderr, so a 1.8.0 node can be hot-upgraded with the new binary. Run
it as root or as `lorica`: it reads that certificate and the settings
in `lorica.db`. If neither can be read the command refuses and sends
nothing; there is deliberately no fallback that skips the pin, which
would reopen the path by which a local user holding the port received
the password.

The CLI opens that older node's `lorica.db` read-only and runs no
migration in it, whatever version the CLI is: the schema stays the one
the running node knows. It refuses a `lorica.db` or a certificate under
the data directory that is a symbolic link, and a `lorica.db` the data
directory's owner does not own. An operator certificate may sit behind
links (an ACME client's `live/` tree); it is resolved, and pinned only
if the file it resolves to belongs to root or to `lorica` and its group
and others cannot write it.

## Signature model

- **Algorithm:** Ed25519, detached signature over the raw binary bytes.
- **Public key:** operator-managed. A file at
  `upgrade_signing_pubkey_path` holding the 32-byte verifying key as a
  single 64-hex-character line. A natural location is
  `/etc/lorica/upgrade-signing.pub`. No key is compiled into the binary,
  by design: a development key must never be trusted in production.
- **Private key:** stays offline. It signs releases on a signing host or
  in CI; it is never copied to the proxy.
- **Not GPG:** the binary-upgrade path uses Ed25519 rather than GPG to
  keep verification to a small, audited, dependency-light primitive
  (`ed25519-dalek`) with no keyring, agent, or web-of-trust state on the
  proxy host. The GPG key that signs the `.deb` / `.rpm` packages is a
  separate, distribution-level trust path and is unaffected.

If `upgrade_signing_pubkey_path` is unset or blank, the endpoint returns
`400 "no upgrade signing key configured"` and the running binary is
untouched.

> **Trust boundary (RBAC, Story 8.3).** The upgrade endpoint and the
> `upgrade_signing_pubkey_path` setting are ONE trust unit and are gated
> to the same role. Whoever can point `upgrade_signing_pubkey_path` at a
> key they control can then upload a binary signed with the matching
> private key. As of v1.6.0 both `POST /api/v1/system/upgrade` and the
> settings write that changes `upgrade_signing_pubkey_path` are
> `SuperAdmin`-only (enforced by the `authorize` middleware, which gates
> `/api/v1/settings*` and the upgrade endpoint alike), so the weaker gate
> can never become the effective one.

## Rollback

If the new process fails to come up or panics within 10 seconds of being
forked, the upgrade rolls back with zero impact:

- The old supervisor never stopped accepting (the shared listening sockets
  stayed open throughout), so no connection is dropped.
- The failed child is killed and reaped.
- The staged binary is quarantined to
  `<data_dir>/upgrade/lorica.failed.<unix_ts>` for inspection, so a retry
  stages a fresh `lorica.new` and the failed image is preserved.
- The old supervisor resumes its normal control loop and keeps serving.

A drain that reaches `worker_drain_timeout_s` with traffic still open
records the `drain_timeout` outcome but is still a completed upgrade,
not a rollback.

**Hot-downgrading a node that serves streams is refused.** Uploading an
older binary is an upgrade like any other, but a binary before 1.11.0
has no stream plane, and it files every listener whose key it does not
know with its HTTP listeners: handed a stream's socket, it would serve
HTTP routes on a port opened for a TCP or UDP service. So a table that
holds any stream socket is never sent in the format those binaries
read. It goes chunked, whatever its size, and a 1.8.0 to 1.10.x binary
refuses it before taking any socket: it logs `hot upgrade: failed to
pull inherited listeners; aborting` (`EINVAL`) and exits. The 1.11.0
generation logs that it sent the table chunked and, at the rollback,
why the transfer failed; it counts `exec_failed`, quarantines the
binary, and keeps serving every route and every stream with no request
dropped (proven against 1.10.7 during the 1.11.0 cycle by the e2e
scenario that is now `12.1-ac3-rollback-hot-1.11.2`, which rolls back to
1.11.2 since 1.12.0). To go back
to 1.10.x on a node with streams, disable or delete its streams first
and wait until the upgrade preview lists none (a UDP stream keeps its
sockets while its sessions drain): the table then hands down as
before. Or downgrade by package with a restart.

After a rollback from 1.9.0 to an older binary, or a package downgrade,
`<data-dir>/management/served-cert.pem` stays behind, and the older
node never updates it. If that node then serves another certificate (a
rotation, or a 1.9.0 start that regenerated the self-signed pair before
it was rolled back), the CLI refuses it as it refuses a stranger on the
port: the failure is closed, and the message blames another process.
Delete `served-cert.pem` in that case; the CLI then pins what the older
node serves, as above. A token minted by 1.9.0 is unreadable by 1.8.0.

**From 1.11.0 back to 1.10.7.** The new supervisor runs the database
migrations before it forks its workers, so a 1.11.0 process that is
rolled back has usually already taken `lorica.db` to schema 81, and a
package downgrade always finds it there. 1.10.7 opens that database
and serves HTTP as before. Its migration runner applies nothing above
its own last migration (70), and migrations 71 to 81 are additive by
construction: new tables (the streams, their backend links and their
SLA targets and buckets), nullable or defaulted columns on them and on
`backends`, `cluster_nodes` and `routes`, and the new stream alert types appended
to the notification channels saved with an explicit type list, which
1.10.7 reads as strings and never raises. No `UNIQUE` index, trigger or
`NOT NULL` column without a default is added to a table 1.10.7 writes,
and no column it knows changes. A test
(`migrations_after_1_10_6_are_additive`) holds every later migration to
that. The access-log database gains a stream log table, created on open
with no numbered migration, which 1.10.7 does not see.

What the rolled-back node does not do:

- **It serves no stream.** The stream rows stay in the database
  untouched, and 1.11.0 finds them again on the next upgrade.
- **It compresses as 1.10.7 does**: level 6, the first coding the
  client lists, and nothing on a body without `Content-Length` or on a
  route with a body rewrite. A route's compression encodings and levels
  stay in the database untouched, and 1.11.0 applies them again on the
  next upgrade.
- **It reads a backend's active check from `health_check_path` only**:
  a path is an HTTP check, no path a TCP connect. 1.11.0 keeps writing
  that column beside the typed `health_check` for exactly this case.
  A probe path edited under 1.10.7 is the one 1.11.0 honours when it
  comes back: the typed definition is trusted only while it still
  agrees with `health_check_path`.
- **It probes a protocol check by TCP connect.** A backend with a
  template (`tcp_template`) or a custom send/expect check
  (`tcp_send_expect`) has no `health_check_path`, so 1.10.7 probes it
  by TCP connect: weaker, since a hung backend whose port still accepts
  stays in rotation, and never the other way, since a healthy backend is
  not marked down by it. 1.10.7 never writes the typed column, so the
  check survives the rollback, and 1.11.0 probes with it again on
  re-upgrade, unless a probe path was set under 1.10.7 meanwhile, in
  which case that HTTP check is the one kept.
- **A configuration import run under 1.10.7** deletes every backend,
  which removes the streams' backend links with them; the streams
  remain, without backends. And a 1.11.0 export is refused by 1.10.7,
  which does not know the `health_check` field it carries.

In a fleet, rolling the control plane alone back to 1.10.7 stops
configuration replication until it runs 1.11.0 again; the nodes keep
serving. `docs/cluster.md`, "From 1.10.x to 1.11.0", has the reason
and the upgrade order.

**From 1.11.2 back to 1.11.1.** 1.11.2 adds three migrations: 82, a
nullable `acme_contact_email` column on `certificates`, the ACME
contact a certificate was issued with; 83, a `certificate_renewals`
table holding each certificate's last renewal attempt; and 84, a
nullable `leaf_fingerprint` column on that table, the fingerprint of
the leaf the attempt was made on. 1.11.1 opens a database at schema 84
and runs as before: its migration runner applies only the migrations
above the highest recorded version, so it applies nothing, and it does
not refuse a schema newer than its own.

1.11.1 never reads `certificate_renewals`. Each of its rows references
its certificate with `ON DELETE CASCADE`, and 1.11.1 turns foreign keys
on for every connection, so a certificate deleted under 1.11.1, by hand
or by an import, takes its row with it: nothing blocks a delete and
nothing is left to clean up. Back on 1.11.2, a certificate shows no
last renewal until its next attempt. A PEM replaced, or auto-renew
turned off, under 1.11.1 leaves the certificate's last attempt in
place, where 1.11.2 drops it. Back on 1.11.2, a failed attempt made on
a leaf other than the one the certificate now serves is not shown,
whatever that leaf's `notBefore` (a CA that backdates it, as Let's
Encrypt does, no longer makes an old failure look current), and the
renewal task drops the failure of a certificate it no longer renews as
soon as the node starts, not at its first pass 12 hours later.

Every statement 1.11.1 runs on `certificates` names its columns, so it
ignores the contact column:

- a contact 1.11.2 stored stays in the database untouched, since a
  renewal under 1.11.1 updates the row in place and leaves that column
  alone, and 1.11.2 renews with it again on the next upgrade;
- a certificate 1.11.1 issues stores no contact (the column stays
  NULL), whatever contact its request named;
- 1.11.1 renews every certificate without a contact, as it always did,
  including one 1.11.2 stored a contact for.

A configuration import run under 1.11.1 deletes the certificates and
recreates them through its own certificate model, which has no
contact, so the stored contacts are gone after it.

1.11.1 neither reads nor writes `<data_dir>/ip-blocklist.saved`, and it
enforces an empty list until its first fetch, as it always did. Back
on 1.11.2, the file still holds the list saved before the rollback,
and it is put back until the first fetch if the source and the trusted
networks have not changed meanwhile: an old list, whose age the status
shows, for the few seconds a fetch takes. Deleting the file before
upgrading again starts with none.

**From 1.11.3 back to 1.11.2.** 1.11.3 adds one migration, 85: a
nullable `issuer_cert_pem` column on `certificates`, the certificate
that issued a leaf its served bundle stops before (an AD CS root that
signs leaves directly), kept for OCSP stapling and never served.
A standalone node or a control plane on 1.11.2 opens a database at
schema 85 and runs as before, for the reason 1.11.1 opens one at
schema 84; a follower does not, see below. Every statement 1.11.2 runs on
`certificates` names its columns, so it neither reads nor writes this
one: a certificate it renews, or whose PEM is replaced under it, keeps
the issuer stored for the previous leaf. Back on 1.11.3, the start of
a node that is not a follower drops every stored issuer that did not
issue its certificate's leaf, checked by signature, and fills in again
the AD CS certificates the authority's issuing CA signed. A 1.11.3
export that carries an issuer certificate is refused by 1.11.2, which
does not know the field.

A fleet whose control plane is rolled back to 1.11.2 while its
followers stay on 1.11.3 runs, as any fleet with followers ahead does,
but the configurations it sends have no issuer field, which a 1.11.3
follower reads as no issuer certificate: each certificate row it
writes from them loses the one it stored. A follower then staples OCSP
for an AD CS certificate its root signs directly only when the
certificate names an `http` or `https` caIssuers URL that serves the
root. It gets the issuer back with the first configuration a 1.11.3
control plane sends it.

**Do not roll back one follower to 1.11.2 while its control plane stays
on 1.11.3: it stalls configuration replication for the whole fleet.**
1.11.2 reports the schema version its database records, 85, so the
control plane admits it at the handshake. Its decoder then refuses
every configuration on the `issuer_cert_pem` field it does not know,
and one node refusing a configuration aborts that round for every node
([Cluster](cluster.md), "The two phases, and what the guarantee
actually is"). From then on no configuration
change reaches any node until that follower runs 1.11.3 again or
leaves the fleet; traffic keeps flowing everywhere on what each node
last applied. Roll the control plane back first, or take the follower
out of the fleet before rolling it back. From 1.11.3 on, a follower
reports the schema version its build understands, so rolling a later
release back on one follower below its control plane gets that
follower refused at the handshake, and stalls it alone. A 1.11.3 or
later control plane reports what its build understands too, so rolling
a later release back on the whole fleet, the control plane first, ends
with every node admitted again once each runs the same build.

**From 1.12.0 back to 1.11.x.** Story 12.13 adds two migrations: 86, a
nullable `load_balancing_ext` column on `routes` and on `streams`, and
87, `streams.transparent`, `INTEGER NOT NULL DEFAULT 0`. Story 12.14
adds 88: `backends.health_check_port` and
`backends.health_check_enabled_ext`, both nullable. Story 12.15 adds
89: five nullable columns on `streams`, `tls_mode_ext`,
`match_rules_ext`, `no_sni_acknowledged_ext`,
`clienthello_timeout_ms_ext` and `silent_client_acknowledged_ext`.
Story 12.16 adds 90: `streams.transfer_on_upgrade`, `INTEGER NOT NULL
DEFAULT 1`, on for every existing stream.
1.11.3 and 1.11.2 open a database carrying them and run as before:
1.11.2's runner applies nothing above its own last migration (84), and
1.11.3's runs its own migrations above 81 again, which find what they
add already there. All of them are additive, which
`migrations_after_1_11_2_and_1_11_3_are_additive` holds every later
migration to. Every statement 1.11.x runs on `routes`, `streams` and
`backends` names its columns, so it never reads or writes any new one.

- **A `p2c` route or stream is served as `least_conn`, and the node
  starts.** 1.11.x reads `load_balancing` with a parser that takes an
  algorithm it does not know as a corrupt row, and one corrupt row fails
  every read of the whole route or stream list, the configuration load
  included. So 1.12.0 never writes
  `p2c` to `load_balancing`. It writes `least_conn` there and `p2c` to
  `load_balancing_ext`, and writes an algorithm 1.11.x knows as before,
  with `load_balancing_ext` empty (`load_balancing_to_columns` in
  `lorica-config/src/store/row_helpers.rs`). The rolled-back node
  balances those routes and streams by least connections, and its API
  and dashboard show `least_conn`.
- **Back on 1.12.0, what was edited under 1.11.x wins.** 1.12.0 reads
  `load_balancing_ext` only while `load_balancing` still holds
  `least_conn`. A row saved under 1.11.x without changing its algorithm
  is `p2c` again; one whose algorithm was changed there keeps that
  change. One changed and then set back to `least_conn` under 1.11.x
  reads `p2c` again, since 1.11.x never clears the column. A route or a
  stream created under 1.11.x has no `load_balancing_ext`.
- **A transparent stream connects from the node's own address.** 1.11.x
  binds it as a plain TCP stream, whether or not the node holds
  `CAP_NET_RAW` (a node without it, which holds the stream failed under
  1.12.0, serves it under 1.11.x), and its backends see the node as the
  client. Before rolling back, disable any transparent stream whose
  backends must not see that address, one that admits clients by source
  address for instance. The flag stays stored: 1.11.x never writes it,
  and a stream it creates is not transparent. Back on 1.12.0 the stream
  is transparent again, unless it was switched to UDP or given
  `source_addresses` under 1.11.x: that edit wins, as for the algorithm,
  and 1.12.0 reads the stream as not transparent (a combination its
  validation refuses), so the stream binds, validates and replicates as
  edited. The stored flag is cleared by the next save under 1.12.0
  (`transparent_from_column` in `lorica-config/src/store/streams.rs`).
- **A UDP-checked or port-checked backend is not probed, and stays in
  the pool on passive detection alone.** 1.11.x would run such a check
  wrongly: it reads a UDP kind as a kind it does not know, warns, and
  takes it for a TCP connect, and it never reads `health_check_port`, so
  it would probe the traffic port, or, on a portless backend, an address
  with no port at all. Either way it would mark a healthy UDP or range
  backend down. So 1.12.0 stores an enabled check that is a UDP kind or
  carries a check port with `health_check_enabled` at 0, the column
  1.11.x probes by, and `health_check_enabled_ext` naming why: 2 for a
  UDP kind, with or without a check port, 1 for a check port on a kind
  1.11.x knows. Every other check stores `health_check_enabled` as
  before and `ext` empty (`health_check_enabled_to_columns` in
  `lorica-config/src/store/row_helpers.rs`). The rolled-back node shows
  those backends with checks off and judges them by its circuit breaker
  only: a UDP backend that goes silent without ICMP stays in the pool
  there. A backend such a check had marked down before the rollback
  stays down, since nothing probes it again. Roll back with every such
  backend up, or, under 1.11.x, send the backend an update with
  `health_check_enabled: false`, which puts its status back to unknown
  (that save rewrites its check, as the next point says).
- **Back on 1.12.0, an edit made under 1.11.x wins here too, with one
  exception.** 1.12.0 reads `ext` only while `health_check_enabled` is
  0 and the reason it names still holds: 2 while the stored check is
  still a UDP kind, 1 while a check port is still set. 1.11.x never
  writes `ext` or the check port, but any save of a backend under it
  writes back the check as it read it: a UDP-checked backend saved
  there, for any field, comes back as a disabled `tcp_connect` (or as
  the HTTP check of a path set there), with or without a check port,
  and needs its UDP check picked again. A port-checked backend whose
  kind 1.11.x knows keeps its port, so it comes back with its check on,
  under whatever kind 1.11.x saved. The exception: switching its check
  off there changes nothing stored, since 1.11.x already reads it off,
  and switching it on and then off again leaves a row identical to one
  1.11.x never touched, so either way it comes back on. Switch it off
  again under 1.12.0. 1.11.x refuses to switch checks on for a backend
  of a UDP stream or a portless one; a port-checked backend it switches
  on is probed there on its traffic port, and stays on back on 1.12.0.
  Linking such a backend under 1.11.x rewrites nothing either, so one
  relinked where its check does not fit (a UDP-checked backend moved to
  a route or a TCP stream, a port-checked TCP one linked to a UDP
  stream) comes back with that check on: 1.12.0 does not probe it and
  its followers keep replicating, but a write to it or its links is
  refused until it gets a check that fits or `health_check_enabled:
  false` (`docs/health-checks.md`, "Rolling back, and checks a binary
  does not know").
- **A UDP stream setting `close_on_backend_down` cannot be edited under
  1.11.x.** 1.12.0 accepts the setting on UDP; 1.11.x refuses it there
  on every write of the stream (its `Stream::validate` requires the
  default on UDP), while it reads and serves the stream as stored, so
  any save of that stream fails with that refusal, and its dashboard
  hides the field, so the form cannot clear it either. A 1.11.x
  follower runs the same validation on every stream of a replicated
  configuration, so it refuses every round while such a stream exists
  (below). The way out is
  an API update of the stream with `close_on_backend_down: false`,
  under 1.12.0 before the rollback or under 1.11.x after it.
- **A `detect` stream binds and ends every connection
  `no_healthy_backend`.** 1.11.x fails its whole stream list on a
  `tls_mode` or a matcher kind it does not know, so 1.12.0 never writes
  `detect` or a protocol matcher where 1.11.x reads. A `detect` stream
  stores, in the columns 1.11.x reads, the values of a stream that reads
  nothing (`tls_mode` `none`, no rule, no acknowledgement, no read
  deadline), and its mode, rules, acknowledgements and deadline in the
  columns of migration 89; a `passthrough`, `terminate` or `none` stream
  is stored exactly as 1.11.2 stores it (`tls_to_columns` in
  `lorica-config/src/store/streams.rs`). Its links still name its rules,
  so under 1.11.x the stream lists, binds and forwards nothing: a plain
  stream asks for the links that serve no rule, finds none, and ends
  each connection `no_healthy_backend`. Nothing is misrouted.
- **Under 1.11.x, a write to a `detect` stream either fails or unlinks
  it.** An update that leaves its backend lists out, and any write to a
  backend it links, is refused: its rule links on a stream 1.11.x reads
  as `none` break the attachment rule (`RuleOnNonTlsStream`). An update
  that sends a backend list replaces its links, and is accepted: 1.11.x
  shows the stream with no backend (its rule links appear nowhere in
  the 1.11.x API answer), and its dashboard sends that empty list on
  every save, so **any dashboard save of the stream under 1.11.x unlinks
  every backend from it**. Deleting it is accepted too. Back on 1.12.0
  an unlinked stream is the `detect` stream again with its rules and no
  link, whose matched connections end `no_healthy_backend` until its
  rules are linked again; one relinked under 1.11.x with a non-empty
  `backend_ids` comes back with links that name no rule, which 1.12.0
  refuses on any write touching the stream (`LinkWithoutRule`) until an
  update sends its links per rule again, and which a 1.12.0 follower
  refuses in a replicated configuration.
- **Back on 1.12.0, a mode set under 1.11.x wins.** 1.12.0 reads the
  migration-89 columns only while `tls_mode` still holds `none`, so a
  `detect` stream switched to `passthrough` or `terminate` under 1.11.x
  stays what it was switched to. One edit cannot be told apart: a switch
  to another mode and back to `none` leaves the row as 1.11.x found it,
  and it reads back as the `detect` stream it was. A mode or a rule in
  those columns that this release does not know (written by a newer
  one) is read as the 1.11 columns say, with a warning, rather than
  failing the stream list. They are read on a TCP stream only: a
  `detect` stream switched to UDP under 1.11.x comes back the UDP
  stream that edit made, which reads nothing before choosing, and its
  next save under 1.12.0 clears them.
- **The HTTPS hairpin stops under 1.11.x.** 1.11.x has no carve-out:
  its connect-time check refuses a local destination on a reserved port
  whatever the stream sends, so a hairpin backend is excluded from every
  stream there, logged once, and a connection with no other candidate
  ends `no_healthy_backend`; a 1.11.x write of a stream linking it is
  refused (`409`, `stream_local_backend`). HTTPS clients of the shared
  port are not served until the node runs 1.12.0 again, or its HTTPS
  listener is moved back to that port with the stream disabled.
- **No live transfer, either way.** A hot upgrade from 1.11.x to
  1.12.0 and a hot rollback from 1.12.0 to 1.11.x both drain every
  stream connection with `drained_by_upgrade`, as 1.11.x did: the
  1.11.x side has no transfer channel, and the 1.12.0 side neither
  waits for one nor offers one that is not asked for. The rolled-back
  node ignores `stream_transfer_on_upgrade` and
  `stream_transfer_timeout_ms` (its settings reader skips keys it does
  not know, and leaves them stored) and never names
  `streams.transfer_on_upgrade`, so a stream it creates takes the
  column's default, on. Back on 1.12.0 every stream and both settings
  read as they were left.
- **The seccomp filter.** 1.11.x installs none. A hot downgrade still
  runs under the filter of the 1.12.0 process it replaces, since a
  filter is inherited and cannot be removed, until the next restart. A
  package downgrade with a restart runs unfiltered: if the transparent
  drop-in of the hardening guide is installed, every 1.11.x process then
  holds `CAP_NET_RAW` with raw sockets open to it. Remove the drop-in
  before downgrading by package, or before the first restart after a
  hot downgrade.
- **Hot-downgrading a node that serves streams is not refused for its
  format**, as it is towards 1.10.x: 1.11.x reads the chunked listener
  table. The e2e scenario `12.1-ac3-rollback-hot-1.11.2` hot-downgrades
  to 1.11.2 a node holding a `p2c` stream, under HTTP traffic, and
  requires that no request fails and that the stream still forwards
  (`least_conn` there); `12.16-ac5-rollback-1.11.2-drains` and
  `12.16-ac5-forward-from-1.11.2-drains` ride the same round trip with a
  TCP connection and a UDP session open each way, which must drain. Its
  cold twin, `12.1-ac3-rollback-cold-1.11.2`, runs 1.11.2 on a migrated
  database holding a `p2c` route, a `p2c` stream, a transparent stream,
  a UDP-checked and a port-checked backend and a `detect` stream, checks
  each point above it covers (the 1.11.x edits included), and goes back.

In a fleet, rolling the control plane alone back to 1.11.x stops
configuration replication until it runs 1.12.0 again: its blobs carry
the canonical format 3, which every 1.12.0 follower refuses. The nodes
keep serving. A fleet rolled back whole to 1.11.x stops replicating too
while a `detect` stream links backends, since every 1.11.x follower
refuses its rule links, and while a UDP stream sets
`close_on_backend_down`, since every 1.11.x follower refuses the stream.
`docs/cluster.md`, "From 1.11.x to 1.12.0", has the reasons, the ways
out and the upgrade order.

## Metrics to watch

- `lorica_hot_upgrade_total{outcome="ok"}` - a successful verify + stage.
- `lorica_hot_upgrade_total{outcome="completed"}` - the new supervisor
  acked the readiness handshake and took over the systemd MainPID (the
  terminal success of the handoff started by an `ok` verify + stage).
- `lorica_hot_upgrade_total{outcome="signature_failed"}` - a rejected
  upload (wrong key, tampered binary, or malformed signature).
- `lorica_hot_upgrade_total{outcome="exec_failed"}` - the new process did
  not signal ready in time and the upgrade rolled back.
- `lorica_hot_upgrade_total{outcome="drain_timeout"}` - the handoff
  succeeded but the drain reached `worker_drain_timeout_s` with traffic
  still open (or a worker had to be killed). Since 1.11.0 a worker ends
  its drain as soon as nothing is in flight, so this no longer fires on
  idle upstream keep-alives alone.
- `lorica_hot_upgrade_drain_seconds` - histogram of drain duration, with
  buckets up to 3,600 s; alert if it approaches `worker_drain_timeout_s`.
- `lorica_hot_upgrade_stream_connections_total{stream_id, outcome}` -
  per stream, the connections and sessions an upgrade drained or
  transferred: `outcome="drained"` counts those it closed with
  `drained_by_upgrade`, `outcome="finished"` those that ended on their
  own during the drain, and `outcome="transferred"` (since 1.12.0)
  those handed to the new generation. The outcome words are
  `HotUpgradeStreamOutcome` in `lorica-api/src/metrics.rs`, also named
  in the family's help text.
  It counts connections; `lorica_hot_upgrade_total` counts upgrades and
  is unchanged. The label is the stream id, never its name, and a
  deleted stream's series are removed.
- `lorica_stream_datagrams_dropped_total{stream_id, reason}` - since
  1.12.0 two reasons concern upgrades: `slot_overflow`, datagrams the
  kernel dropped on a full slot socket queue (during a transfer's held
  reads above all, see [Live transfer](#udp-slot-reads-overflow-and-kept-sessions)),
  and `forward_queue_full`, datagrams for a session the old generation
  kept that could not be relayed to it: the bounded queue towards it was
  full, or the relay stopped with them queued; and, on the new
  generation, those a session whose adoption was aborted had taken and
  never sent. Who counts
  `slot_overflow` across an upgrade, and what the served counter then
  holds, is in [Live transfer](#udp-slot-reads-overflow-and-kept-sessions).
- `lorica_hot_upgrade_stream_slot_overflow_total{stream_id}` (since
  1.12.0) - per stream, the datagrams the kernel dropped on its full
  slot sockets that the replaced generation counted as `slot_overflow`
  over its life, recorded from its drain report, so the drops it counted
  after the last scrape of its own metrics are visible. A family of its
  own rather than an outcome of
  `lorica_hot_upgrade_stream_connections_total`, which counts
  connections and sessions, not datagrams. A series exists only once a
  replaced generation counted a drop on the stream, so never for a TCP
  stream; a deleted stream's series is removed. When the transfer
  reached the park, it plus the new process's
  `lorica_stream_datagrams_dropped_total{reason="slot_overflow"}` is
  every drop across the handover; without a transfer the drops of the
  overlap are in both (see [Live transfer](#udp-slot-reads-overflow-and-kept-sessions)).
- `lorica_stream_udp_slot_rcvbuf_bytes{stream_id}` (since 1.12.0) - a
  UDP stream's slot socket receive buffer in force, the least over the
  node's workers: below what a transfer's pause times the stream's
  datagram rate needs, raise `net.core.rmem_max`.

The drain metrics are recorded by the **new** process, from the old
generation's drain report, so they appear on the `/metrics` that is
scraped after the upgrade (before 1.11.0 the old process recorded them
just before it exited, and they were lost with it). They appear once
the report has arrived, at the end of the old generation's drain.

After an upgrade, confirm the new PID is live at `GET /api/v1/system`.

## systemd integration

The packaged unit is configured for the MainPID handover:
`Type=notify` + `NotifyAccess=all` + `KillMode=mixed` +
`TimeoutStopSec=90`. An upgrade involves no stop job, so
`TimeoutStopSec` does not bound its drain: the old supervisor bounds it
itself, at `worker_drain_timeout_s` plus a 10 s kill margin. See
[docs/installation.md](installation.md#hot-binary-upgrade) for the per-directive
rationale. When the new process is accepting it sends
`sd_notify READY=1\nMAINPID=<newpid>`, and systemd reassigns the unit's
main PID to the new supervisor while the old one drains and exits 0
(a clean exit code that `Restart=on-failure` correctly ignores).

The new supervisor is forked and exec'd by the old one, not started by
systemd, so it runs with the capabilities, the `RLIMIT_NOFILE` and the
seccomp filter of the process it replaces. A drop-in that changes what
the unit grants (the transparent-stream capability of the hardening
guide, a higher `LimitNOFILE`) takes effect at a restart, never at an
upgrade. Each generation installs Lorica's seccomp filter again over the
inherited one, so each hot upgrade stacks one more. With the shipped
unit's own filters, 600 hot upgrades (x86_64) fit between two restarts
(measured on Debian 12, systemd 252; the hardening guide has the
arithmetic). Past it, the new generation cannot install its filter and
exits with status 1 before it is ready. The running generation, which
never stopped accepting, sees the child exit, kills and reaps it,
quarantines the staged binary as `lorica.failed.<unix_ts>`, counts
`lorica_hot_upgrade_total{outcome="exec_failed"}` and keeps serving.
Every later upload fails the same way until a restart clears the
lineage.

When `$NOTIFY_SOCKET` is unset (running outside systemd: a manual run or a
plain Docker container) the `sd_notify` step is skipped cleanly and the
handoff still completes; the old supervisor falls back to a liveness-based
readiness check on the new child.

## Docker

The in-container supervisor honours the same handoff. The typical Docker
workflow is still "rebuild the image and `docker compose up -d`", which is
simpler to reason about and keeps the image immutable. For an in-place
swap without recreating the container:

```bash
docker exec lorica lorica upgrade --binary /path/in/container/lorica.new \
  --signature /path/in/container/lorica.new.sig
```

(The first `lorica` is the container name, the second is the `lorica`
binary inside it.)

This requires the binary and its signature to be readable inside the
container (bind-mount or `docker cp` them first), a configured signing
key, and the container running Lorica in multi-process mode
(`--workers auto`), exactly as on a bare-metal install. Outside systemd
there is no `$NOTIFY_SOCKET`, so the MainPID notify is skipped, but the
new-to-old readiness ack handshake still runs (it is independent of
systemd), and the zero-downtime drain is unchanged. A `docker stop`,
on the other hand, is bounded by Docker, not by the drain: set
`stop_grace_period` above `worker_drain_timeout_s` (the hardening guide,
"The drain on a stop", has the figure).

## See also

- [docs/installation.md](installation.md#hot-binary-upgrade) - unit directives and signing setup
- [docs/worker-mode.md](worker-mode.md) - supervisor / worker drain behaviour
- [docs/streams.md](streams.md) - stream listeners, their end reasons and their upgrade policy
- [docs/security/hardening-guide.md](security/hardening-guide.md) - the drain on a stop, under systemd and Docker
- [docs/security.md](security.md) - security posture overview
