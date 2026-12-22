# Active health checks

Lorica probes each backend that has `health_check_enabled` on, from the
supervisor (or the single process), and keeps one health state per
backend: `healthy`, `degraded` or `down` (`unknown` before its first
probe, or with checks off). Routes and streams that share a backend
share that state. In a fleet every node probes on its own and keeps its
own state: the health state does not replicate, since a backend down
from one network may be up from another. This page says what a probe is, how often it
runs, when a backend changes state, and how to read a failure.

Every probe targets the backend's address, or, when the backend sets
`health_check_port`, the host of that address on that port ([The check
port](#the-check-port)). Since 1.12.0 a backend of UDP streams can be
checked too, by a UDP kind; which kinds a backend may carry follows
from what it serves ([Which check fits which
backend](#which-check-fits-which-backend)).

## The kinds of check

A backend's check is `health_check`, an object tagged by `kind`. It is
replaced whole by an update. Every kind refuses a field it does not
have.

| `kind` | What one probe does | Healthy when |
|---|---|---|
| `tcp_connect` | Opens a TCP connection to the backend's address. The default. | The connection completes. |
| `http` | Sends a GET of `path` to the backend the way the proxy reaches it: over TLS when `tls_upstream` is on, with `tls_sni` as the server name when set, and over HTTP/2 when `h2_upstream` is on (h2c in plaintext). On a backend of a route or of a TCP stream; a backend of a UDP stream refuses it. | The answer has a success status. |
| `tcp_template` | Connects, sends the bytes of a template the release ships, reads the answer. Plaintext TCP. | The answer matches one of the template's expected answers. |
| `tcp_send_expect` | Connects, sends bytes the operator chose (or nothing), reads the answer. Plaintext TCP. | The answer matches one of the operator's expected answers. |
| `udp_template` | Sends the datagram of a template the release ships, waits for a datagram back. Since 1.12.0. | A datagram back matches one of the template's expected answers. |
| `udp_send_expect` | Sends a datagram the operator chose, waits for a datagram back. Since 1.12.0. | A datagram back matches one of the operator's expected answers, or any datagram comes back when `expect` is empty. |

```json
{"kind": "tcp_connect"}
{"kind": "http", "path": "/healthz"}
{"kind": "tcp_template", "template": "redis_ping"}
{"kind": "tcp_send_expect",
 "send": {"text": "PING\r\n"},
 "expect": [{"match": "prefix", "bytes": {"text": "+PONG"}}],
 "timeout_ms": 2000}
{"kind": "udp_template", "template": "dns"}
{"kind": "udp_send_expect",
 "send": {"text": "ping\n"},
 "expect": [],
 "timeout_ms": 1000}
```

**Why `tcp_connect` is not enough.** The kernel completes a TCP
handshake from the listen backlog, so a connection succeeds against a
process that is frozen, deadlocked or still loading its data. A
database or a cache in that state stays in rotation under a connect
check until clients time out. A template or a send/expect check asks
the backend to answer, which a hung process does not do.

**Why a UDP check always sends.** UDP has no handshake: a datagram to a
port nobody listens on draws an ICMP error at best, and a datagram to a
process that is frozen draws nothing at all, exactly as a datagram the
service chose to ignore. The only proof that a UDP service is up is an
answer, so both UDP kinds send a datagram and wait for one back. Since
the circuit breaker judges a UDP backend by ICMP errors alone
([streams](streams.md#sessions)), a UDP check is what takes a backend
that went silent out of the pool.

`health_check_path` is the deprecated, older spelling of the same thing:
a path is an `http` check, the empty string a `tcp_connect`. It is still
accepted and still answered beside `health_check`. On a check of any
other kind than `http` it is `null`, and sending it empty leaves such a
check as it is: the field only ever speaks of an HTTP path.

An `http` check's path is the target of the probe's request line, so
since 1.11.2 a write that sets one holds it to what that line can
carry: it starts with `/`, holds no whitespace or control character,
and fits in `HEALTH_CHECK_PATH_MAX_BYTES` bytes
(`lorica_config::validation::backend`, the bound the OpenAPI
description states). A create, an update that changes the path and an
import refuse anything else with `422` naming `health_check.path`.
A path stored before 1.11.2 is not refused for itself: the node loads
it and probes with it, an update leaving it as it is (a weight change,
a drain) goes through, and a follower applies it from a control plane
that stored it, logging the backend at WARN. An import refuses it,
naming the backend, as it refuses a certificate domain from before its
rule: set a path the probe can send in the file.

### Templates

A template is referenced by name, not copied into the backend: the
backend stores `"template": "redis_ping"`, and the bytes come from the
release. A template corrected in a later release reaches every backend
that names it. A name the release does not ship is refused (`422`).
`timeout_ms` is optional.

There are two catalogues, one per transport: a `tcp_template` names a
template of `TCP_CHECK_TEMPLATES` and a `udp_template` one of
`UDP_CHECK_TEMPLATES` (both in
`lorica-automation-policy/src/health_templates.rs`); a name from the
other catalogue is refused. The templates, their bytes and their
answers are in the tables below, which are rendered from the catalogues
and checked against them by a test, so they are the lists this release
ships.

`redis_ping` accepts `-NOAUTH`: a Redis that requires authentication
answers an unauthenticated `PING` with it, which proves the server is up
and speaking its protocol. Any other answer, `-LOADING` while the
dataset loads included, is a failure.

`dns` sends one query for the root name servers, under a transaction ID
each probe draws afresh, and accepts any DNS response carrying that ID
back, whatever its response code: the check proves that the server
answers, not that a name resolves. An answer to another query, or a
datagram forged by a sender who did not see this one, does not count.
Its expected answers are prefixes of the response header, so the probe
parses no DNS. A
template is never applied by default: a backend has no protocol until a
stream links it, and a DNS check on a syslog, game or WireGuard backend
would take it out of the pool. A UDP backend is checked only once an
operator picks a check for it.

### A custom send/expect check

- `send` is optional. Absent, the probe sends nothing and reads what the
  backend says first (a banner). Present, it may not be empty.
- `expect` lists the accepted answers, at least one; the probe is
  healthy when **any** of them matches. Each is `{"match": "prefix" |
  "contains", "bytes": <payload>}`: `prefix` when the bytes read start
  with it, `contains` when it occurs anywhere in what the probe read.
  Matching is literal: there is no regular expression and no wildcard.
  List the alternatives instead.
- A payload, in `send` or in an answer, is spelled one of two ways,
  exactly one per payload: `{"text": "PING\r\n"}`, the UTF-8 bytes of
  the string with its JSON escapes, or `{"hex": "0000000804d2162f"}`, an
  even number of hexadecimal digits, stored lowercased. Use hex for any
  byte above `0x7f`, which a JSON string cannot carry as itself.
- `timeout_ms` is optional and bounds the whole probe.

A `udp_send_expect` check differs in two places, because a UDP service
that is sent nothing answers nothing:

- `send` is **required** and may not be empty: it is the datagram the
  probe sends.
- `expect` may be empty or left out, and then **any** datagram back
  passes. Otherwise it lists alternatives as above, each matched
  against one whole datagram.

The limits a custom check is held to, and the timeout's bounds and
default, are in the table below; they are the same for both transports.
A check that breaks one is refused with `422`, the message naming the
field (`health_check.expect[2].bytes`) and the limit; an empty `send`,
an empty `expect` on `tcp_send_expect`, an empty answer and a malformed
hex string are refused the same way. Every writer checks them: the
management API, the automation plane, the TOML import and a follower
applying a replicated configuration.

In the dashboard, the backend form's "Health Check Type" offers every
kind, the UDP ones marked for UDP streams only. The text field of a
payload takes the escapes `\r`, `\n`, `\t` and `\\`, since a text input
cannot hold a carriage return; any other byte is sent as hex. When the
backend serves a UDP stream whose ports include a UDP template's
well-known port (`well_known_port` in `UDP_CHECK_TEMPLATES`, the
"Suggested for port" column below), the form suggests that template; it
is applied only on a click, and on a portless backend the click also
fills the check port with that stream port. The form says before the
save when the chosen kind does not fit what the backend serves, and
keeps checks off on a portless backend until it has a check port. The
backend list badges a template check `TCP <template>` or
`UDP <template>`, a custom one `TCP send/expect` or `UDP send/expect`,
and adds "on port N" when a check port is set.

## Check templates and the limits of a custom check

<!-- BEGIN health-check-templates: rendered by lorica-api/tests/health_check_template_fixture.rs, never edit by hand -->
`tcp_template` (`TCP_CHECK_TEMPLATES`):

| Template | Sends | Expects, any of | What it proves | Suggested for port |
|---|---|---|---|---|
| `redis_ping` | `PING\r\n` (hex `50494e470d0a`) | prefix `+PONG`, prefix `-NOAUTH` | Redis: PING answered by +PONG, or by -NOAUTH from a server that requires authentication (it is up and speaking its protocol) | none |
| `smtp_banner` | nothing | prefix `220` | SMTP: the server's greeting starts with 220 | none |
| `postgresql_ssl_request` | `\x00\x00\x00\x08\x04\xd2\x16/` (hex `0000000804d2162f`) | prefix `S`, prefix `N` | PostgreSQL: an SSLRequest answered by S (TLS offered) or N (TLS declined) | none |

`udp_template` (`UDP_CHECK_TEMPLATES`):

| Template | Sends | Expects, any of | What it proves | Suggested for port |
|---|---|---|---|---|
| `dns` | `\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01` (hex `0000000000010000000000000000020001`), bytes 0 to 1 drawn afresh by each probe and expected back in the answer | prefix `\x00\x00\x80`, prefix `\x00\x00\x81`, prefix `\x00\x00\x82`, prefix `\x00\x00\x83`, prefix `\x00\x00\x84`, prefix `\x00\x00\x85`, prefix `\x00\x00\x86`, prefix `\x00\x00\x87` | DNS: a query for the root name servers under a transaction ID each probe draws afresh, answered by any DNS response carrying that ID back, whatever its response code (the server answers, whether or not a name resolves) | 53 |

| Limit | Meaning | Value |
|---|---|---|
| `SEND_MAX_BYTES` | most bytes a custom `send` carries, decoded | 1024 |
| `EXPECT_MAX_ALTERNATIVES` | most alternatives a custom `expect` lists | 8 |
| `EXPECT_MAX_BYTES` | most bytes one expected alternative carries, decoded | 256 |
| `PROBE_READ_MAX_BYTES` | most bytes one TCP probe reads, whatever the check says (a UDP probe matches each datagram whole) | 4096 |
| `PROBE_TIMEOUT_MS_MIN` | shortest `timeout_ms` a check may set | 100 |
| `PROBE_TIMEOUT_MS_MAX` | longest `timeout_ms` a check may set | 10000 |
| `PROBE_TIMEOUT_MS_DEFAULT` | `timeout_ms` of a check that sets none | 5000 |

<!-- END health-check-templates -->

## How a send/expect probe decides

A `tcp_template` or `tcp_send_expect` probe (`send_expect_probe` in
`lorica/src/health.rs`):

1. Takes one deadline, `timeout_ms` from now, for the whole probe:
   connect, send and read. No step gets a timeout of its own, so no
   probe outlives the check's timeout.
2. Connects, with `TCP_NODELAY` on, and writes `send` when there is one.
   It does not half-close the connection, since some servers close on a
   FIN before answering.
3. Reads into one buffer. When every expected answer is a `prefix`, the
   buffer is the length of the longest one: no byte after it can change
   the outcome. Otherwise it is `PROBE_READ_MAX_BYTES`. A backend that
   floods is bounded by the buffer, one that dribbles by the deadline.
4. After each read, compares the bytes read with the expected answers.
   A match ends the probe healthy. When every answer is a `prefix` and
   the bytes read already differ from all of them, the probe fails at
   once, without waiting for more bytes or the deadline. The end of the
   stream or a full buffer settles the outcome on what was read. The
   matching is incremental: each byte is compared a bounded number of
   times however the backend splits its answer.
5. Closes the connection once decided. It sends no farewell (no SMTP
   `QUIT`).

A healthy probe that took longer than `DEGRADED_THRESHOLD_MS`
(`lorica/src/health.rs`) from the start of the connect makes the backend
`degraded`, as for the other kinds.

A stored custom payload that does not decode, which no validated write
can produce, makes the probe a TCP connect rather than a failure, and a
stored `timeout_ms` outside the bounds is held to them.

## How a UDP probe decides

A `udp_template` or `udp_send_expect` probe (`udp_probe` in
`lorica/src/health.rs`):

1. Takes one deadline, `timeout_ms` from now, for the whole probe:
   resolving the address, sending and waiting for an answer. A host
   name is resolved by the system resolver, and its addresses are tried
   in the order it returns them: the first one a socket connects to is
   probed, as a TCP probe falls back across them.
2. Opens one UDP socket per probe, on an ephemeral port of the
   target's address family, and connects it to the target. A connected
   socket takes datagrams from that peer only, and reports an ICMP
   port unreachable for it as a refused connection.
3. Sends the datagram once. There is no retransmission within a probe:
   a lost datagram is a failed probe, which one probe alone never turns
   into a state change (below).
4. Waits for datagrams until the deadline. Each one is matched whole and
   alone against the expected answers, read into a buffer that holds
   the largest datagram UDP carries, so a `contains` answer is matched
   on the whole datagram, never on a cut prefix. The first datagram that matches ends the probe healthy. One
   that does not match is not a failure by itself, since it may be a
   stray reply: the probe keeps waiting.
5. Fails at once on an ICMP port unreachable (`connect_failed`), and at
   the deadline otherwise: `no_match` when datagrams came back and none
   matched, `response_timeout` when nothing came back. A paused or hung
   service that sends no ICMP is the `response_timeout` case.

A healthy UDP probe that took longer than `DEGRADED_THRESHOLD_MS` from
its start makes the backend `degraded`.

Probes run in the health loop, never in the stream engine. So a UDP
probe leaves from the node's own address whatever the stream's
`source_addresses` say, and the connect-time check the stream engine
makes on every backend address ([streams](streams.md#local-backends))
does not run on it. The sockets are plain UDP sockets: the ICMP error
is read from the connected socket, never from a raw socket, which the
process's seccomp filter refuses.

A stored `udp_send_expect` whose payload does not decode, which no
validated write can produce, is not probed at all: there is no connect
to fall back on, and a backend is never marked down over bytes Lorica
could not send. The backend keeps the status it has, as with passive
detection alone, and the loop logs a warning at each interval until the
check is rewritten.

## TLS upstreams

An `http` check connects with the proxy's own upstream connector, so it
speaks to a backend as the proxy does: TLS when `tls_upstream` is on,
certificates unverified (this is a liveness check, not a chain check),
HTTP/2 when `h2_upstream` is on. The server name it sends is the
backend's `tls_sni` when one is set; otherwise the host of the address
when it is a name, and none for an IP address. A check belongs to the
backend, not to a route, so the route hostname the proxy falls back on
is not available to it: a backend that routes on the name it is asked
for needs `tls_sni` set for its check to reach the right service. The
`Host` header is `tls_sni` when set, the address otherwise.

With a check port, the `http` check connects to that port, and a `Host`
header taken from the address carries it; `tls_sni`, when set, still
wins, and the server name sent is unchanged.

The two TCP protocol kinds speak plaintext TCP. A backend's `tls_upstream` is
an HTTP route setting, and a stream configures its upstream TLS on the
stream, so a backend shared by two streams has no single TLS setting a
probe could use. A plaintext exchange can never succeed against a TLS
port, so a `tcp_template` or `tcp_send_expect` check on a backend with
`tls_upstream` on is refused (`422`, naming both fields). A TLS-only
service (`rediss`, SMTPS) is checked by `tcp_connect`. The UDP kinds
are not held to `tls_upstream`: a backend with a UDP check serves UDP
streams only, where the field means nothing.

## The check port

`health_check_port` (since 1.12.0, `1` to `65535`, absent by default)
is the port every probe of the backend targets instead of its traffic
port, whatever the check's kind: `http`, `tcp_connect`, the TCP and the
UDP protocol kinds alike. The probe reaches the host of the backend's
address on that port; traffic keeps going to the address as written. It
is what nginx Plus's `health_check port=`, HAProxy's `port` on a
`server` and Envoy's `health_check_config.port_value` do: a PostgreSQL
backend on `5432` checked through its exporter on `9187`, for one.

- **Without it, nothing changes.** A backend that does not set it is
  probed on the stored address byte for byte, as before 1.12.0.
- **On a portless backend it is the only way to a check.** A backend of
  a port-range stream carries no port ([streams](streams.md)), and Lorica
  never picks one for it: one portless backend may serve several ranges,
  and its health is one state. With checks on and no check port, such a
  backend is refused (`422`, below). The check then proves one port for
  the whole range, as one circuit breaker covers every port of a range
  backend.
- **A local backend's check port answers to the same rule as its
  traffic port**: it may not be a reserved port of a node that binds a
  stream the backend serves, nor a listen port of a stream that node
  binds (`stream_local_backend`, `409`; [local
  backends](streams.md#local-backends)). The rule is checked at
  validation; the connect-time check of the stream engine does not run
  on probes.
- **It is a port, not a payload.** An automation token with
  `backends:write` and the MCP config tier may set and clear it, except
  on a backend that keeps a custom check (below).
- On the management API, a create without it probes the traffic port;
  an update leaves it as stored when the field is absent and clears it
  with `null`. `0` is refused (`422`).

## Which check fits which backend

A check must speak the transport of what the backend serves. With
checks enabled, a write is refused (`422`, naming the backend and the
stream or route) when:

- a backend linked to a UDP stream carries a check that is not a UDP
  kind (`tcp_connect`, the default kind, included: enabling checks on
  such a backend takes a UDP kind in the same write);
- a backend linked to an HTTP route or a TCP stream carries a UDP kind;
- a portless backend has no `health_check_port`;
- a port-range stream sets `close_on_backend_down` and one of its
  backends has no enabled check, since nothing would ever mark it down.
  This holds both ways: disabling the check of a backend such a stream
  links is refused too.

With checks disabled, a backend may carry any kind: nothing runs it.
The rules are those of `check_backend_attachments`
(`lorica-config/src/models/stream.rs`), run on every write path: the
management API for backends and streams, the replica apply and the
import. Two are exceptions, held on the management writes alone. The
`close_on_backend_down` one is `check_range_close_backends`, since
1.11.x accepted the setting over unchecked backends and a follower or an
import must keep taking a configuration that holds one. And the two
check-kind rules (a UDP stream's backend with a check that is not a UDP
kind, a route's or a TCP stream's backend with a UDP kind), since a
node rolled back to 1.11.x can leave a backend that breaks them (see
"Rolling back" below): the replica apply and the import keep it, a
follower logs it once per replica round, and the health loop does not
probe it.

## How often a backend is probed, and when it changes state

- The health loop wakes every second. It probes a backend once the
  backend's own `health_check_interval_s` has passed since its last
  probe started, never more often than `MIN_PROBE_INTERVAL`
  (`lorica/src/health.rs`). A backend not probed yet is probed at once.
  An edited interval acts from the next probe.
- A backend created without an interval takes
  `default_health_check_interval_s` from Settings at the create. Changing
  that setting changes no stored backend.
- Probes run concurrently, at most `health_max_concurrent_probes` at a
  time. A backend that is draining (`Closing`) is not probed.
- A cycle ends when the last of its probes ends, and the next one starts
  only then. Every probe is bounded by its own timeout (a send/expect or
  UDP check's `timeout_ms`, at most `PROBE_TIMEOUT_MS_MAX` in
  `lorica-config/src/models/health_check.rs`), so a cycle lasts at most
  the longest timeout among the probes it runs, more when more backends
  are due than `health_max_concurrent_probes` and some wait for a free
  slot. Meanwhile no
  backend is probed and no drain is checked: a backend that neither
  answers nor refuses, a silent UDP backend for one, delays every other
  backend's next probe by up to its own timeout each time it is due, so
  a backend may be probed less often than its interval while another
  one times out.
- A backend changes state only when `HEALTH_FLIP_THRESHOLD`
  (`lorica/src/health.rs`) consecutive probes report the same new state,
  so one lost probe moves nothing. A hung backend is therefore marked
  `down` after that many of its own intervals, plus the timeout of the
  last probe. The probes counted are those of the check in force: an
  edit of the check (its kind, path, template, payload or timeout) or of
  the address it probes (the backend's address or `health_check_port`)
  starts the count over. A confirmed change reloads the proxy
  configuration and refreshes the stream plane's backend table, and a
  change to `down` sends the `backend_down` alert once it is stored.
- A backend whose enabled check does not fit its links (see "Which check
  fits which backend") is not probed and keeps its state, as with
  passive detection alone: a probe of the wrong kind would mark a
  healthy backend down. One `warn` line names it when it is first set
  aside, and one `info` line when it fits again and is probed.
- The loop writes only the health state, or only the lifecycle state, of
  the backend it changes: an edit saved while a cycle was running is
  never overwritten.

## When a check fails

Every failed probe has a reason. The reasons are a closed set,
`ProbeFailure` in `lorica/src/health.rs`, where each one's doc comment
says when it applies. They group as: the connection (refused, or not
completed before the deadline), the send, the read (an error, or no byte
before the deadline), the answer (the backend closed before sending a
byte, or sent bytes none of the expected answers matched, whether by
end of stream, full buffer, early mismatch or deadline), and the two
HTTP outcomes (a non-success status, no answer). Each reason is
published as its snake_case name, `response_timeout` for a backend that
accepted the connection and said nothing, `no_match` for one that
answered something else.

A UDP probe reports from the same set, so the metric's labels are the
same for every kind: `connect_failed` for an ICMP port unreachable (or
an address that resolves to nothing), `response_timeout` when no
datagram came back before the deadline, `no_match` when datagrams came
back and none matched. Another ICMP error reported on the socket (a
host or network unreachable) is `read_failed`, and a send the kernel
refused is `send_failed`.

The reason is visible in three places:

- **The metric.** `lorica_backend_health_probe_failures_total`, labelled
  `backend_id` and `reason`, counts every failed probe of every kind,
  whether or not it changed the backend's state. A rising count on a
  backend still `healthy` is a backend failing some probes and not
  enough in a row to be marked down. It is served on `/metrics` by the
  process that runs the health loop, beside `lorica_backend_health`, and
  carries no address and no byte read.
- **The log.** Each probe logs at `debug`. When a backend is confirmed
  `down`, one `info` line, "backend marked down by its health check",
  names the backend id, the address, the address probed (`probed=`,
  since 1.12.0: the address itself, or its host on the check port), the
  kind, the template (`-` for none), the reason and how many bytes were
  read (for a UDP check, those of the last datagram that came back); for
  `no_match` it adds the first bytes read (`LOGGED_READ_BYTES`),
  printable ASCII as is and
  every other byte, the backslash included, as `\xNN`. It is written
  once per change of state and never per probe, so a backend cannot
  choose how fast Lorica writes its log.
- **The alert.** The `backend_down` notification carries `check` (the
  template's name, or the kind) and `reason`, beside the backend's id,
  address (the traffic address, not the probed one) and name. It
  carries no payload and no byte the backend sent.

## A custom payload is the dashboard's, and it is not a secret store

A custom check (`tcp_send_expect` or `udp_send_expect`) makes the node
send bytes an operator chose to the backend's host on every probe. So:

- **It is written from the management plane only.** The dashboard and
  the management API (Operator and above) create and change it. An
  automation token, and the MCP config tier through it, may set
  `tcp_connect`, `http`, `tcp_template` and `udp_template`, and the
  `health_check_port`, may keep a stored custom check exactly as it is,
  on the address and the check port it was written for, and may move a
  backend from one to any of those kinds; it may not create one, change
  one or move one to another address or check port (`403`, preview
  included). The rule is
  `HEALTH_CHECK_PAYLOAD` in
  `lorica-automation-policy/src/protections.rs`; `docs/automation.md`
  and `docs/mcp.md` say how each surface applies it.
- **`send` is withheld below Operator.** A Viewer session, every
  automation answer and every MCP answer read `send` as
  `{"text": "[redacted]"}`, which still decodes as a payload. `expect`
  and template names are shown everywhere: they are what the backend
  answers, or bytes the release ships. On the management API and the
  automation API, a check sent back exactly as it was read, its `send`
  masked, keeps the stored payload; the mask with anything else changed
  (an `expect`, the timeout) is a `400`, so the mask is never stored.
  The MCP backend tools refuse a `send` or an `expect` key outright, so
  a model keeps a custom check by leaving `health_check` out of its
  patch.

**Never put a credential in a payload** (an `AUTH <password>` before a
`PING`, for one). The mask hides it from a Viewer and from tokens, but
the payload is stored in clear in the configuration database,
replicated to every follower the backend reaches, written by the
configuration export, and shown to every Operator and SuperAdmin. Use a
check that needs no credential: `redis_ping` treats `-NOAUTH` as
healthy for exactly that reason.

## What the backend sees

Every probe of a protocol kind is a connection that exchanges a few
bytes and closes, at each interval, and many servers log that. What the
e2e suite observed (the L4 phase's `12.7-iv1-redis-paused-marked-down`
and `12.7-x-smtp-banner-template` scenarios), each server at its default
logging:

- **Redis** (the official image, 7.4): logs nothing for a `redis_ping`
  probe. Its `total_connections_received` counter counts one connection
  per probe.
- **PostgreSQL** (the official image, 17): logs nothing for a
  `postgresql_ssl_request` probe. A server without TLS answers `N` and
  the probe closes.
- **SMTP** was checked against a standard-library banner server
  (`tests-e2e-docker/test-runner/l4/smtp_banner.py`), not against a real
  MTA, so what an MTA logs per probe was not observed. Postfix is
  commonly reported to log a lost connection after `CONNECT`. The banner
  server sees each probe end as a connection reset, not an orderly
  close: the probe reads only as many bytes as its longest expected
  answer (`220`) and closes with the rest of the greeting unread, and a
  socket closed with unread data is reset by the kernel. A server that
  logs resets differently from closes will log the probe that way.

A UDP probe is one datagram per interval, from a new ephemeral port of
the node each time; what a DNS server logs for a `dns` probe has not
been observed.

If the noise matters, raise the backend's `health_check_interval_s` or
filter the probe's source address in the backend's logging.

## Rolling back, and checks a binary does not know

Rolled back to 1.10.7, a node probes a backend with a template or a
custom check by TCP connect, and the check comes back on re-upgrade
unless a probe path was set meanwhile: `docs/hot-upgrade.md`,
"Rollback".

Rolled back to 1.11.x, a node does not probe a backend whose check it
cannot run correctly: one with a UDP kind, which it does not know, and
one with a `health_check_port`, which it never reads and would replace
by the traffic port. 1.12.0 stores such a check as disabled in the
column 1.11.x reads and enabled in one only 1.12.0 reads, so the
rolled-back node serves those backends with passive detection alone
instead of taking a healthy UDP or portless backend out of the pool.
The check runs again on re-upgrade, and an edit made under 1.11.x
wins, with one exception: a port-checked backend whose check was
switched off there, or on and then off again, comes back on, since
1.11.x already reads it off and that row is identical to one it never
touched. Mind that any save of a UDP-checked backend under 1.11.x,
whatever field it changes, is such an edit: it writes back the check
1.11.x shows, a disabled `tcp_connect` (or the HTTP check of a probe
path set there), so after re-upgrade the UDP check must be picked
again. And a backend such a check had marked down before the rollback
stays down under 1.11.x, which never probes it again.
`docs/hot-upgrade.md`, "From 1.12.0 back to 1.11.x", has the details.

Linking such a backend under 1.11.x does not rewrite it either, and
1.11.x, which reads its check as off, does not hold the link to the
check-kind rules: a UDP-checked backend moved from its UDP stream to a
route or a TCP stream, or a port-checked TCP backend linked to a UDP
stream, comes back on re-upgrade with an enabled check that does not
fit its links. 1.12.0 tolerates that row where it was not written
here: followers keep replicating (each logs the backend once per
round), and the health loop does not probe it, so it keeps its state
instead of being marked down by a probe of the wrong kind. A management
write to that backend, to a stream that links it or to its links is
still refused (`422`) until the check fits: give the backend a check of
the kind its links take, or send `health_check_enabled: false` with the
backend.

More generally, a stored check of a kind or a template this binary does
not know (written by a later release, then rolled back) reads by its
probe path, with a warning: `tcp_connect`, or the HTTP check of a path
set under the older binary (`HealthCheck::reconcile` in
`lorica-config/src/models/health_check.rs`). It is left in the database as it is:
the health loop never rewrites it. Editing that backend under the older
binary saves the check that binary shows.
