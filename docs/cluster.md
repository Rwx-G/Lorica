# Lorica Cluster Plane

**Author:** Romain G.
**Since:** v1.7.0

## Overview

A Lorica fleet has exactly one **control plane** node and any number of
**follower** nodes. The control plane owns the authoritative
configuration and the fleet's certificate authority; followers hold a
replicated copy and serve traffic with it.

Two properties shape the whole design:

- **Followers are outbound-only.** A follower dials the control plane
  over a long-lived, mutually authenticated TLS connection and never
  opens an inbound cluster port. A follower in a DMZ needs no new
  firewall opening.
- **The cluster plane is opt-in and separate from the management API.**
  The management API stays localhost-only (127.0.0.1:9443); fleet
  traffic never rides on it. A node that never passes
  `--cluster-listen` exposes no cluster surface at all.

## Quick Start

One node is the control plane; every other node is a follower that receives
its configuration and certificates from it and fans its logs, WAF events,
bans and audit trail back in. Followers are read-only (a mutation answers
`409`) until a SuperAdmin opens a bounded, audited break-glass window.

```bash
# On the control plane: generate the fleet CA (once, service stopped), then
# serve the cluster plane. On a packaged install the two flags go in the
# systemd drop-in (`sudo systemctl edit lorica`, see docs/installation.md).
lorica --data-dir /var/lib/lorica cluster init
lorica --data-dir /var/lib/lorica --cluster-listen 10.0.0.10:9444 --cluster-advertise cp.internal.example.org

# Mint a token bound to the node name the route selectors will use
# (or use the join dialog on the dashboard's Cluster page).
lorica cluster token --node-name edge-01 --password-file /root/.lorica-admin

# On the new node, service stopped: redeem it (the token never touches argv), then start.
lorica --data-dir /var/lib/lorica cluster join \
  --control-plane cp.internal.example.org:9444 --name edge-01 --token-file /root/join-token
systemctl start lorica

# Back on the control plane: approve it, from the Cluster page or the API.
# Nothing flows before activation.
curl -sk -b "__Host-lorica_session=$TOKEN" -X POST https://127.0.0.1:9443/api/v1/cluster/nodes/<node-id>/activate
```

`$TOKEN` is a management session, obtained as [api.md](api.md#a-first-backend-and-route)
shows.

Everything after enrollment is day-to-day dashboard work on the control
plane: routes, backends, certificates, WAF and settings are edited there as
on a single node and replicate to the fleet; the Cluster page holds the
roster, activation, revocation, drift, replication reports, fleet bans and
the break-glass switch. Only `join`, `leave`, `status` and `break-glass`
belong to the node's own CLI, because they must work with the control plane
unreachable.

What every node keeps as its own: listening addresses, data directory, log
sinks' endpoints, export zone and master key. Everything else replicates.
`--automation-listen` (v1.8.0) belongs on the control plane: a follower
refuses to start with it, since its configuration is replaced at the next
replication round. Upgrade followers before the control plane (a follower whose schema is behind
is refused at the handshake). The sections below cover the trust model (the
control plane's `encryption.key` is the fleet's identity root), replication,
key distribution, telemetry fan-in and its measured envelope, the audit
trail, failure modes and how to replace a control plane.

## Ports and Listeners

The control plane's cluster surface is bound via `--cluster-listen
<host:port>` (9444 by convention in the documentation and packaging
examples). The flag is strict on purpose:

- A bare port is refused; the bind must be an explicit `host:port`.
- `0.0.0.0` and `::` are refused unless the separate explicit
  opt-in flag for wildcard binds is also present.
- A bind equal to the management port is refused.
- The effective bind is logged at WARN so it is unmistakable in the
  journal.

Two distinct listeners live behind that surface:

- The **operational listener** carries all steady-state fleet traffic.
  Client authentication is mandatory at the TLS layer: the server is
  built with a rustls `WebPkiClientVerifier` that does NOT allow
  unauthenticated peers, and the only trust anchor is the fleet's own
  cluster CA. A peer without a valid node certificate never completes
  the handshake. Protocol version and schema negotiation happen after
  certificate verification.
- The **enrollment listener** exists so that a node with no certificate
  yet can join. It binds the same host as the operational listener on
  the next port (`--cluster-listen 192.0.2.1:9444` puts enrollment on
  9445). It is the only unauthenticated network surface in the
  product and is treated accordingly: it is closed unless at least one
  join token is live, auto-closes when the last unexpired token is
  burned or expires, and enforces pre-authentication budgets (handshake
  timeout, concurrent-handshake cap, a per-source cap keyed by IPv4
  address or IPv6 /64, in-flight enrollment cap, per-connection byte
  and time budgets) before any token verification runs. On the wire it
  answers refusals with an opaque code; the real diagnostic is logged
  locally only. The operational listener applies the same handshake,
  concurrency and per-source bounds to every connection before and
  during its TLS handshake, so a handful of silent sockets cannot lock
  legitimate followers out; past the handshake, an authenticated node
  may open at most ten sessions per minute (a reconnect loop is
  answered `RETRY_LATER` instead of costing a registry write each
  time). When the last token dies, the enrollment socket closes at
  once and the connections still in flight get five seconds to finish:
  the one that just burned that token is still writing its
  certificate, and everything else is refused by the post-handshake
  liveness check.

During a hot binary upgrade the operational socket is handed to the
new process so there is no rebind gap; established follower sessions
are closed by the outgoing process as soon as the new one is confirmed
and reconnect once, to the new process. Followers dial the control
plane by name and resolve it on every attempt, so a control plane that
moves to another address is followed by the fleet on its next
reconnect.

Telemetry and configuration will never share a queue: the transport is
one FIFO byte stream per endpoint by design, so telemetry (Story 9.6)
rides its own connection rather than competing with a large
configuration or certificate push and turning a delayed heartbeat into
a false liveness timeout. In v1.7.0 the operational connection carries
the handshake and heartbeats.

Two further flags shape the plane: `--cluster-enrollment-listen
host:port` overrides the derived enrollment bind (to put the
unauthenticated surface on an admin interface, for instance), and
`--cluster-advertise <host>` sets the name followers dial - it lands in
the control plane's certificate SAN, so it is required whenever
followers reach the control plane through DNS, NAT or a load balancer
rather than the bound IP itself. Both listeners refuse the management
and proxy ports, the derived enrollment port included.

## Trust Model

`lorica cluster init` generates the fleet's certificate authority on
the control plane. Node certificates are issued `clientAuth`-only and
the control-plane certificate `serverAuth`-only, so neither side can
impersonate the other even inside the fleet.

**Read this paragraph before clustering a production node.** The
cluster CA private key is stored in the control plane's database,
encrypted with AES-256-GCM under the node master key at
`<data_dir>/encryption.key`. That file is 32 raw bytes with mode 0600:
there is no KDF, no passphrase, and no machine binding. On a
single-node install it protects that node's certificate keys and
channel secrets; on a clustered control plane it is promoted to the
**identity root of the entire fleet**. An attacker holding that file
and the database can mint certificates that every follower trusts.
Protecting `encryption.key` is protecting the fleet: keep the
filesystem permissions and the packaged systemd sandbox intact, follow
the firewall guidance in `docs/security/hardening-guide.md`, and back
the file up like the root credential it is.

Key rotation covers the CA: `lorica rotate-key` re-encrypts every
secret listed in the store's encrypted-column registry, including the
cluster CA private key, and the registry is guarded by tests so a new
encrypted column cannot silently escape rotation.

## Enrollment

Joining a fleet is one short-lived token and one command. The design
is shaped by what a token must NOT become: a standing credential, a
CA-wide pass, or a certificate-signing request an attacker can enrich.

### Tokens

A SuperAdmin mints a join token on the control plane, from the
dashboard's join dialog (whose join command dials the address the
control plane advertises, `--cluster-advertise` and the operational
port, editable when a node reaches it by another name), from `POST /api/v1/cluster/tokens`, or with
`lorica cluster token --user <superadmin> --password-file <path>` (the
password also comes from `--password-stdin` or `LORICA_ADMIN_PASSWORD`;
`--password` on the command line is accepted with a warning, because it
would leak the credential that mints the tokens the next paragraph
keeps off argv). A token
is `<public_id>.<payload>`: the public half is the registry's lookup
key, the payload carries a 256-bit secret and the SHA-256 of the
control plane's current leaf public key. The registry stores only an
HMAC-SHA256 of the secret under a server-side key (itself encrypted at
rest and rotated with the master key); a stolen database yields no
usable token, and a redemption is exactly one lookup and one
constant-time verification whether or not the id exists, so the
enrollment path cannot be turned into a CPU or memory amplifier.

The Cluster page lists every token with its bound name, source, minter,
expiry and state (`GET /api/v1/cluster/tokens`), and a SuperAdmin
withdraws a live one there (`DELETE /api/v1/cluster/tokens/{public_id}`),
which closes the enrollment window once no live token is left.

Tokens live at most 24 hours (one hour by default). Every token is
bound at mint time to the node name it may be redeemed under, and may
additionally be bound to a source CIDR; both are enforced at
redemption, and a token carrying no name binding is refused rather
than treated as good for any name.

The name is mandatory because it is an authorization input, not a
label. A route's `node_selector` lists node names, and that list is
what decides which certificate private keys a node is entitled to
receive and, since per-recipient payloads, which routes it is sent at
all. If a joining node could choose its own name it could join
under a name a selector already lists and be handed those keys the
moment an operator activates it. Binding the name to the token moves
that choice back to the operator who mints it. The name must use the
same character set as a selector entry, so the two vocabularies
cannot drift apart, and when an operator reviews a pending node the
roster shows which hostnames that name is already selected for.

Minting opens the enrollment listener; the window closes
on its own when the last token is redeemed, withdrawn
(`DELETE /api/v1/cluster/tokens/{public_id}`) or expires.

**The token is shown once and never belongs on a command line.**
`lorica cluster join` reads it from `--token-file`, `--token-stdin` or
the `LORICA_JOIN_TOKEN` environment variable and refuses everything
else, because argv is readable through `/proc`, lands in shell
history, and is logged verbatim by CI and configuration-management
`command` modules.

### Joining

```bash
# On the control plane (or in the dashboard): mint a token, naming
# the node it is for. The name is mandatory and enforced at join.
lorica cluster token --user admin --password-file <path-to-0600-file> \
  --node-name edge-01

# On the new node, with the service stopped:
lorica cluster join --control-plane cp.example.com:9444 --token-stdin < token.txt
systemctl start lorica
```

The joiner authenticates the control plane before it holds any CA: it
pins the leaf public key carried by the token (not the CA - pinning
the CA would admit any certificate the cluster CA ever issued, i.e. a
compromised follower posing as the control plane), checks the SAN
against the `--control-plane` host (or `--server-name`), the validity
window and the `serverAuth` EKU. It then sends its bare public key,
never a CSR: the control plane assigns the subject, the `clientAuth`
EKU, `CA:FALSE`, the serial and the 90-day validity itself, and only
accepts Ed25519, P-256 and RSA keys of at least 2048 bits. The private
key never leaves the node. The token is burned by one conditional
database update before any certificate is signed, so three
simultaneous joiners with one token yield exactly one enrolled node.

A freshly enrolled node is **Pending**: it holds a certificate, can
open its session, and shows up in the roster, but receives no
configuration and no certificates until a SuperAdmin activates it
(`POST /api/v1/cluster/nodes/{id}/activate`). A control plane started
with `--cluster-auto-activate` skips that step; the flag is logged at
WARN because it turns a one-hour token into a fleet member without an
operator looking.

Activation takes effect on the node's open session at once: the next
replication round targets it, and its pulls and pushes are served from
the next request. It does not need to reconnect. It did, once, and the
roster and the dashboard said active while the node was refused
everything; the `cluster` e2e profile found it on its first run.

### Identity, renewal, revocation

A node's identity is the SHA-256 fingerprint of its certificate,
recorded at enrollment and matched on every session; nothing in any
payload can rename a session. A valid certificate with no registry
entry is dropped before a single byte is read, and audited.

Node certificates last 90 days and renew themselves at two thirds of
that lifetime over the established session (the exact lead is drawn
per node between 25 and 30 days before expiry, so a batch of nodes
enrolled together does not renew in the same minute): the node
generates a new key, sends the public half, and the control plane
issues the replacement only to an `Active` node whose certificate is
actually due, at most once an hour. The node then reconnects on the
new certificate at once; the previous one stays valid until that first
session, then goes on the revocation list as superseded, so a crash
between issuance and persistence cannot lock a node out: a node that
comes back on the superseded certificate is re-issued a grant on
request, without the "is it due" check, and leaves the grace window on
its own. A refused renewal is retried an hour later, not at the next
check.

Revocation (`DELETE /api/v1/cluster/nodes/{id}`, or the dashboard) is
enforced at the TLS handshake: the node's serials go on a CRL signed
by the cluster CA, the operational listener's configuration is rebuilt
with it and swapped without dropping the socket, and the node's live
session is ended synchronously rather than at its next heartbeat. The
registry row stays, marked revoked, for the audit trail.

Revocation cuts the node's ACCESS. It does not take back what the node
already holds, and the one thing worth holding is the certificate
private keys it was entitled to (see "Need to know" below): those live
on the node under its own master key, and only a cooperative `lorica
cluster leave` wipes them, which is exactly what a node you are
revoking will not run for you. So the revocation response, the
`cluster.node.revoke` audit row and the alert all name the certificates
the node was entitled to at that moment as `certificates_to_reissue`.
Re-issue each one (a new ACME order, or upload a new pair): until you
do, the revoked machine holds a valid private key for every hostname
its routes selected. The dashboard keeps the list on screen until it is
dismissed. On a retry of the same revocation the list is empty, because
a revoked node is entitled to nothing; the first call's audit row has
it. When the revocation list could not be rebuilt, the
first answer still carries the list and says
`revocation_list_refreshed: false`: the node is revoked, its session
ended and the roster refuses it, but retry until the flag is `true` so
the TLS layer refuses its certificate too.

### Leaving

`lorica cluster leave` wipes the node's fleet identity (its private
key and the CA bundle). It is authorised one of two ways: a SuperAdmin
credential on the local management API (`--user` with
`--password-file`, `--password-stdin` or `LORICA_ADMIN_PASSWORD`), in
which case the running instance tells the control plane over the live
session so it revokes, audits and alerts, then wipes and audits
locally; or, without credentials, proof that the control plane already
deregistered the node: it must answer the node's certificate with a
certificate-level TLS alert. A reset, a closed connection or an
unreachable control plane proves nothing and the command refuses, so a
disturbed network cannot be turned into an identity wipe. A node the
control plane still accepts cannot be dropped from a local shell
alone. Replicated certificate private keys arrive with
certificate distribution (Story 9.5) and are wiped by the same
command.

A leave through the running instance (the CLI with credentials, the
dashboard's **Leave the fleet**, or `POST /api/v1/cluster/leave`) makes
the node standalone at once, with no restart:

- `GET /api/v1/cluster/status` answers `standalone`;
- the follower read-only gate is lifted, so the node accepts
  configuration writes again and keeps the configuration it last
  applied as its own;
- the dialer and every task that worked for the fleet (heartbeat
  readings, certificate renewal, key reconciliation, telemetry drain)
  stop;
- the stream plane re-binds as a standalone node, which binds every
  enabled stream rather than only those whose selector names it;
- the duties a follower leaves to its control plane start on the node:
  ACME renewal and certificate expiry alerting, the
  superseded-certificate purge, and the automation environment reaper;
- the TLS identity is wiped, as above.

### Status

`lorica cluster status` prints the persisted role (control plane,
follower with its node id, or standalone) and, with management
credentials, the live connection state and the roster from
`GET /api/v1/cluster/status`.

### Firewalling the window

- An enrollment window opens when an operator mints a join token and
  closes on its own: the enrollment listener starts refusing
  connections as soon as the last unexpired token is burned or
  expires. There is no standing unauthenticated surface.
- While a window is open, mirror it at the firewall: allow the joining
  node's address for the duration of the window and remove the rule
  once the token is burned (examples in the hardening guide).

## Configuration Replication

The control plane owns the fleet's configuration. An operator changes a
route, a backend, a WAF rule or a fleet-policy setting once, on the
control plane, and every active node serves it.

### What replicates, and what never does

The payload is one canonical blob: a byte-stable JSON encoding of the
replicated tables, hashed with SHA-256. Node-local machine facts are
excluded **by construction**, not by a filter: the canonical settings
type simply has no field for the certificate-export directory, the
ownership and mode it writes with, the management port and its
certificate paths, the GeoIP and ASN database paths, the upgrade
signing key, the scrape token, the bot HMAC secret or the log-sink
endpoints. A compromised control plane therefore cannot turn
replication into an arbitrary-path file write on every edge. Users,
sessions and preferences are never touched either: operator accounts
stay node-local.

A backend's health state is node-local too, though the backend row
replicates: every node runs its own health checks, and a backend down
from the control plane's network may be up from a follower's. The blob
carries every backend at `unknown`; a follower applying it keeps the
state it probed itself, and lands a backend new to it at `unknown`
until its first probe. A probe flip therefore moves no fleet hash and
starts no replication round. A backend's drain (`lifecycle_state`
`closing`) does replicate: deleting a backend is the operator's
decision, and every node stops sending it new traffic.

The exact list of node-local settings is not kept in this page:
`GET /api/v1/settings/schema` answers it as `node_local_fields`, read
off the canonical settings type, and the dashboard labels each setting
from it. Every setting that list does not name replicates.

The client-address trust lists are node-local by the same decision:
`trusted_proxies` and, since 1.11.0, the PROXY protocol settings of the
HTTP and HTTPS listeners (`proxy_protocol_http`,
`proxy_protocol_https`, `proxy_protocol_trusted_cidrs`). A replicated
trust list would let one control-plane compromise make every edge
accept forged client addresses from a network of the attacker's
choosing, which would defeat every IP allowlist in the fleet at once.
The cost is that each node is configured on its own; on a follower that
means before enrollment, or inside a break-glass window (see
"Follower read-only, and break-glass"). A stream's own PROXY trust list
(`proxy_protocol_trusted_cidrs` on the stream) is the exception and
replicates with the stream: a stream is already a replicated perimeter
object, and a control plane that can write its trust list can as well
open its port. Since 1.12.0 a replicated stream may hairpin to each
node's own HTTPS listener with a PROXY v2 header, which that backend
always receives whatever the stream's `proxy_protocol_send`; whether the
listener reads it is still the node's own trust list, which each node
checks at bind and at every connect
([streams.md](streams.md#the-https-hairpin)).

Secret material is never in the blob. Certificate private keys,
notification-channel payloads and DNS-provider credentials are carried
as a `sha256:` digest, which moves when the secret changes (so drift
detection still covers it) and discloses nothing to a follower that
holds the blob.

Certificates replicate as **metadata only** in this story. A follower
keeps its local private key when the digest matches; a certificate
whose key it does not hold gets its row with an empty key, is skipped
by the TLS resolver with a warning, and the routes bound to it serve
under the default certificate until certificate distribution delivers
the key over its own need-to-know path.

Notification channels and DNS providers are in the blob, so the fleet
hash moves when one changes, but they are never applied: they are
control-plane concerns. They cost no drift. A follower reports the
hash of the blob it applied, checked against the blob's bytes before
the apply, and never a hash recomputed from its own tables, so the
channels and providers it does not hold never make it read as
diverging. A follower that needs its own channel or provider gets one
the way it gets its node-local settings (see "Follower read-only, and
break-glass").

### The two phases, and what the guarantee actually is

Every mutation increments a persisted generation, encodes the blob and
its hash, and fans out a Prepare to every connected active node under a
per-node ten-second deadline. A node that stages it answers prepared; a
node that refuses the blob **semantically** (an unknown field, a
version or hash mismatch, a malformed CIDR in a replicated setting, an
invalid `node_selector`, a stream that breaks its own rules or a backend
shared in a way the stream attachment rule forbids) aborts the round fleet-wide and raises an
alert on the follower that refused it. A value a write on the follower
would refuse but a control plane may have stored before the rule
existed is not such a refusal: since 1.11.2 a backend's `http` health
check path and the custom security preset names (a bad shape, a name
two presets share) are applied as sent, and since 1.12.0 so are a
backend whose enabled check does not fit its links (a UDP kind on a
route or a TCP stream, another kind on a UDP stream; the health loop
leaves it unprobed) and a backend without an enabled check under a
port-range stream that sets `close_on_backend_down`; the follower logs
each row at WARN, naming the backend or the preset, once per round
(`kept_outside_write_rules` in `lorica-config/src/store/replica.rs`). Refusing
them would stop every change from reaching the fleet over a value the
node can serve as it is; a write that changes it is held to the rule. A notification channel's auth header never reaches a
follower at all: channels ride the blob as digests and are not
applied. A node that fails Prepare on
**transport** is evicted from the commit set and the commit proceeds
without it: a wedged or hostile follower cannot veto every
configuration change in the fleet. Three consecutive evictions
quarantine a node, which then converges by pull instead of by push.
So do three consecutive refusals: each one aborts a round for every
node. A node quarantined for transport failures is addressed again as
soon as it reports the fleet's generation; one that refused sits out one
round first, then two, four and up to 32 each time it refuses again, and
starts from zero once it takes a Prepare.

The honest statement of the guarantee: **all-or-none holds on Prepare,
best-effort on Commit, eventually consistent after.** There is no
rollback once nodes have committed. A Commit that fails after others
succeeded leaves the fleet split; that is counted, reported on the
replication endpoint, and reconciled by the next heartbeat, not undone.

Pending nodes never receive a blob (a node awaiting activation gets no
configuration), and neither do quarantined nodes or nodes in a
break-glass window.

### Convergence

A follower reports what it runs in its session opener and in every
heartbeat; the control plane answers with its current version. A node
that is behind pulls the current generation and applies it, so a missed
commit converges within one heartbeat interval and a reconnect
converges at the handshake. When the follower already holds the current
hash the answer carries no blob at all.

What "converged" rests on: outside a commit round, the generation and
hash a node reports are the node's own claim. A commit acknowledgement
is checked against the generation that was pushed, but a heartbeat is
taken at its word and the registry row is refreshed from it, so a
follower that lies about what it applied looks in sync in the roster,
the dashboard and the metrics. There is no attestation of what a
follower runs; the out-of-band anchor for a node's real state is its
own audit stream, which records every apply on that node (see "The
Fleet's Audit Trail"). This is the same statement the audit chapter
makes about the aggregated copy, and it is the honest one.

Applying a replica is one transaction: the fleet-policy settings are
merged into the local settings (node-local fields untouched), the
replicated tables are brought to the blob's state, then the generation
and hash are recorded and the existing reload path swaps the running
configuration. A failure rolls the whole thing back; the node keeps
serving what it had.

### What may ride the heartbeat

The heartbeat also carries a node's current CPU, memory and disk usage,
for the dashboard's node drawer. That is a different class of payload
from the rest of the frame, which is fleet-protocol state, so the rule
that admitted it is written here rather than left as precedent:

**The heartbeat carries current values that are cheap to sample,
bounded in size, and meaningless as history. Anything with a series, a
cursor or a quota goes to the telemetry fan-in channel, and so does
anything whose size the node does not control.**

Two consequences follow, and both are the point. A gauge is replaced on
every beat, so it needs no cursor, no acknowledgement and no retention;
putting it on the fan-in channel would mean building all three for data
that is worthless a beat later. And the heartbeat's own latency is a
liveness input, so anything that rides it must stay cheap to produce:
a payload whose sampling can block is a payload that can turn a slow
disk into a false disconnect.

A reading is optional on the wire. A node whose runtime installs no
sampler omits it and the dashboard shows a dash; scalar fields would
report zero, which reads as an idle node rather than an unknown one.
It is session state on the control plane, never persisted: it is
re-learned within one interval after a reconnect, and a figure from
before a restart would look live while describing a process that no
longer runs.

Since 1.11.0 the heartbeat also carries the follower's reserved ports
(`ReservedPortsReport`, tag 6): its management, HTTP and HTTPS ports,
and its cluster, enrollment and automation ports when those listeners
are on. They pass the rule above on size and cost, but they are not a
gauge: the control plane checks every stream write against them,
including for a node that is offline at that moment and after a
control-plane restart. So they are a node fact, persisted like
`applied_config_generation`: the session keeps the last valid report,
and the periodic session-facts flush (every 30 seconds) writes it to
`cluster_nodes.reserved_ports_json`. A session that has sent no report
leaves the stored value as it was. A report holding a port of 0 or one
above 65535 is dropped whole, never clamped or kept in part, with one
WARN per session naming the node; the session stays up and the node
counts as not reported until a valid report arrives. The field is not
in the node's API view.

It also carries the follower's stream plane (`StreamPlaneReport`, tag
7): its fd limit and worker count, what its streams commit against its
fd budget, how many bindings it holds bound, and every binding that is
not bound (`pending`, or `failed` with its kind, OS error, port and
since), failures first, at most 256 with `truncated` past that. Bound
bindings are not listed, so the report does not grow with the stream
count. Unlike the reserved ports this is session state, like the
gauges: a bind state from before a reconnect would describe a process
that may no longer run. The bind states are read from the node's
registry at every beat; the committed totals need the store and are
recomputed off the heartbeat's task on the same interval. A malformed
report (a binding over its bounds, a control character in an OS error,
a port above 65535) is dropped whole with one WARN per session; the
session stays up and the node shows as not reported.

The control plane uses it twice. The cluster node view gains
`stream_plane` (Operator and above also see the fd limit and worker
count) and `stream_ports`, every enabled stream the node binds once
active, fleet-wide ones included: a targeted stream the node does not
list is bound while the node is in sync, and `unknown` while it drifts
or when its list was cut. On a pending node, `stream_ports` is the
enrollment preview: the ports approving it opens, and the activation's
`cluster.node.activate` row records them. And a stream write (create,
update, config import and its preview) is checked against the fd budget
of each targeted node with the figures its open session reported;
`GET /api/v1/streams/budget` lists those nodes after the control
plane's own. A targeted node with no report is not checked at the API:
the write names it in `warnings`, and the node refuses the stream at
bind with `fd_budget`.

Five kinds of payload cross the plane from a follower, and the rule
above sorts them. Written out so the next payload lands in a class
rather than as an exception:

| Class | Example | Channel | Progress marker | Bounded by | Loss semantics | Survives a restart |
|-------|---------|---------|-----------------|------------|----------------|--------------------|
| Gauge | CPU, memory, disk | heartbeat | none, replaced each beat | its own fixed shape | superseded within one beat | no, session state by design |
| Node fact | reserved ports | heartbeat | none, replaced each beat | its own fixed shape | the last valid report stands until a newer one | yes, persisted on the node's `cluster_nodes` row |
| Sheddable series | access rows, WAF events | fan-in, with cursors | rowid cursor, advanced per class on what was accepted | local retention, per-node quota, storage watermark | dropped and counted; the cursor holds | the cursor is persisted |
| Durable series | audit rows | fan-in, with a cursor | rowid cursor, all-or-nothing per batch | charged to the quota but exempt from its verdict; a per-session push rate; retention by arrival time; a per-node row ceiling | never shed on the way in; past the ceiling the oldest stored rows are cut, sealed; a short count means storage failed | the cursor is persisted |
| Live-state snapshot | bans | fan-in, no cursor | none, replaced wholesale | the storage watermark only | lossy by construction | no |

Bans are the case the first sentence alone would have sent to the
heartbeat: no cursor, no history, replaced each time. They ride the
fan-in channel because their size is the node's ban map, which in
worker mode lives in the worker processes and can be anything; that is
the "bounded in size" clause, and it is why the rule has it.

### Targeting a subset

A route carries a `node_selector`: a list of node names, empty meaning
fleet-wide. A follower whose name is absent does not serve that route.

**It scopes disclosure, not just serving.** The control plane cuts one
payload per recipient: the selector is resolved server-side, against the
`node_id` the recipient's certificate proves, using the roster read under
the same store lock as the configuration itself. A route selected for one
node is absent from every other node's payload on the wire, not filtered
on arrival. So a compromised edge does not hand over the fleet's routing
topology: other nodes' upstream addresses, IP allow and deny lists, mTLS
configuration and Basic-auth password hashes were never sent to it.

A selector entry is a name, and a name has to designate exactly one node
for that to mean anything. `cluster_nodes.name` is UNIQUE and bound to
the join token at mint time, so an entry normally resolves to one id. An
entry that resolves to no single node, because the name is unknown or
because a database predating that index still carries a collision,
targets NOBODY: the safe direction, since the alternative is handing a
route to whoever happens to answer to the name. The management API
refuses such an entry at write time on a control plane, and the
replicator logs it at WARN when it encounters one anyway.

What is cut per recipient: routes, route-to-backend links, streams,
stream-to-backend links, backends, and certificates. A backend travels
when a route or a stream the recipient keeps links it, so a node that
serves only a stream still receives that stream's backends. What every
payload still carries in full: global settings,
WAF custom rules and disabled rule ids, certificate export ACL patterns,
AI crawler entries, probe definitions, SLA targets, notification channels
and DNS providers. Fleet policy stays fleet-wide on purpose. A node that
cannot see the policy it is judged against cannot tell whether it is
behind, and none of it names another node.

**Streams are targeted like routes, and bound differently.** A stream
(`/api/v1/streams`, since 1.11.0) carries the same `node_selector`, with
the same rule: the management API refuses an entry that names no single
node on a control plane, the round's WARN covers streams too, and a
stream travels with its links only in the payloads of the nodes it
targets. A disabled stream is cut, sent and applied exactly like an
enabled one; `enabled` decides where it is bound, never where it is
replicated.

Where a stream is bound is decided by one function, `binds_here`
(`lorica-config/src/models/stream.rs`), and it deliberately differs from
where a route is served:

| Node | Routes it serves | Streams it binds |
|------|------------------|------------------|
| Standalone | every route it holds | every enabled stream |
| Follower | the routes its cut holds | the enabled streams its selector targets (an empty selector targets every node) |
| Control plane | every route it holds, whatever the selector | the enabled streams with an EMPTY selector only |

The control plane holds every stream, because it replicates them, and
has no roster name a selector could name. For a route that is harmless:
a route only answers the names clients send. A stream opens a port, so
holding a stream to replicate it must not open that port on the control
plane. The cost: a stream meant for the control plane itself needs an
empty selector, which also opens it on every follower.

The same function decides which nodes a stream's ports are checked on
before it is written. A stream create, update or import is checked
against the reserved listeners and the other streams of every active
node its selector targets, using the ports that node reported in its
heartbeat (see "What may ride the heartbeat"), and against this node's
own listeners and streams whenever `binds_here` would bind it here,
disabled streams included in both, since a disabled stream keeps its
ports. A conflict is a `409` with `error.code` `stream_port_conflict`
naming the node and what the port collides with. An active node that
has never reported its ports refuses every stream targeting it until it
connects once: accepting the stream would only defer the failure to
that node's bind.

**The hash is per node; the generation is not.** Two nodes correctly
converged on the same generation legitimately hold different bytes, so
there is no longer one hash the whole fleet reports. The generation stays
fleet-wide because it is a counter over configuration changes rather than
a digest, and that is what keeps "this node is behind" a meaningful
sentence. Every answer addressed to a node, the handshake ack, the
heartbeat ack and the up-to-date pull ack, advertises THAT node's
expected version: the fleet generation with the hash of its own payload.
Drift is judged the same way. `GET /api/v1/cluster/drift` still reports
the control plane's own generation and hash in its header, which is where
the fleet is, and judges each node against what that node was offered.

The expectation is derived, not stored. The control plane keeps the
accepted generation's source and recomputes a recipient's cut on demand;
canonical encoding is deterministic, so a restart rebuilds the same
source from the store and every node's expected hash comes out identical.
There is no second copy to fall out of step with the first, and a
control-plane restart raises no drift alerts.

**The roster is part of the fleet's identity, and that is what makes the
derivation safe.** A cut is a function of two sources, not one: the
configuration, and the roster that turns a `node_selector` name into a
node id. Deriving an expectation is only sound while neither can move
under a generation. So the hash the reload path compares, the one
`/cluster/drift` and `/cluster/replication` report as the fleet's, covers
the canonical blob AND the `(name, node_id)` rows the selectors resolve
against. A node enrolling under a name a route already selects changes
every cut without touching one byte of configuration; folding the roster
in makes that a configuration change, so the generation advances with it
and a round runs. Enrolment is the only runtime write that can do this:
activation and revocation flip a status column and leave the name and the
id alone, so they change no cut and run no round.

The control plane persists that identity hash beside the generation. At
boot it recomputes it and compares: equal means the generation still
describes what the store holds, and the seed publishes it unchanged, so a
restart raises no drift. Different means a change landed without a round
behind it, which a crash between a registry write and its round can
leave. The seed then advances the generation, publishes, and logs at WARN
that a round was owed, rather than telling every node it is in sync with
a cut this process no longer computes.

What a follower still learns: the routes it serves, the fleet-wide policy
above, the current generation, and that other generations exist. That is
the floor for a node that has to know when it is behind.

### Follower read-only, and break-glass

On a follower, a configuration mutation through the management API
answers `409 Conflict` naming the control plane. What stays reachable
is what is follower-local by design: every read, authentication,
operator accounts, the audit log, the cluster commands the node owns
(leave, status, break-glass), the validation and connectivity test
endpoints, configuration export and import preview, load-test start
and abort, and, since 1.11.0, lifting one of the node's own bans
(`DELETE /api/v1/bans/{ip}`): a ban is the node's in-memory state,
never replicated, so the follower's own dashboard is the only place to
lift one it holds.

`lorica cluster break-glass --duration <seconds>` (max 24 hours)
re-enables local mutations on a follower. It exists because an attacker
who takes the control plane down would otherwise freeze incident
response on every edge at once: no route disable, no ban, no
certificate replacement, no WAF change, anywhere. The window is audited
locally, bannered in `cluster status` and in the dashboard, reported to
the control plane in every heartbeat, and excludes the node from commit
sets while it is open. It is persisted, so a restart in the middle of
an incident does not silently reconcile the edits away, and
`cluster status` reads it from the local database so the banner is
legible with the management API down. When the window ends, the next
heartbeat tells the follower it is behind, and it pulls the current
generation and applies it wholesale: local edits to replicated
configuration (routes, backends, certificates, WAF rules, fleet
settings and the rest of the blob) are reconciled away. That is the
documented meaning of the control plane owning the configuration, and
the reason break-glass is a window and not a mode.

Edits to node-local data are not reconciled away, because an apply
never writes it: the node-local settings (`node_local_fields` in
`GET /api/v1/settings/schema`), notification channels and DNS
providers keep what the window set. On an enrolled follower a window
is the only way to edit them: outside one, `PUT /api/v1/settings` and
every notification-channel and DNS-provider write (their connectivity
tests aside) answer `409` like any other mutation. Configure them before enrollment where you can,
and open a window to change them afterwards.

The bit rides the heartbeat, so the control plane treats it as a claim
and not as proof. A follower opens its window through its own
management API, which means the only record the control plane can hold
is the `cluster.break_glass.open` audit row that follower fans in. When
a drifted node asserts break-glass and that row has arrived, the alert
says that the node reports break-glass and that its audit trail records
the opening. The row is written and sent by the node too: it is not
proof that an operator opened the window, so confirm it with whoever
did. When the row has not arrived, the alert says the node
*claims* break-glass and carries `break_glass_corroborated: false`: a
node that took itself out of every commit round without an operator
opening a window looks exactly like a compromised one, and it is not
the control plane's place to decide which it is. A window opened
seconds ago can legitimately read uncorroborated for one telemetry
drain (ten seconds).

### Watching it

`GET /api/v1/cluster/replication` returns the last round (prepared,
evicted, rejected, committed, split) and the generation in flight, so
the dashboard can show the fleet outcome of a mutation without the
mutation itself blocking on fleet latency. `GET /api/v1/cluster/drift`
lists nodes whose applied generation or hash differs, with the age of
the divergence. The Cluster page shows both to Operators and above, in
its **Replication and drift** panel, refreshed every ten seconds, and
flags a node that runs another build than the control plane (`skew`). Drift alerts are suppressed per node by an exponential
backoff, from one minute up to one hour, so a flapping node cannot
consume the notification budget that genuine certificate-expiry and
backend-down alerts share. Prometheus carries
`lorica_cluster_config_generation{node_id}`,
`lorica_cluster_config_apply_total{node_id, outcome}` and
`lorica_cluster_drift_nodes`.

## Certificate Issuance and Key Distribution

Certificates are issued once, on the control plane, and the resulting
key material is delivered to the nodes that need it. Three edges serving
the same hostname produce one certificate, not three, and burn one
issuance against the certificate authority's rate limit instead of
three.

### What runs where

On a follower, certificate issuance, automatic renewal and the
expiry notifier are all off. They are the control plane's job, and a
follower running them would renew certificates the control plane
already renewed and raise one duplicate fleet-wide expiry alert per
node.

Stapling is the exception, and deliberately so. The OCSP refresh loop
runs on every node, because stapling is a serving concern and the
followers are precisely the nodes terminating client TLS. Disabling it
on followers would strip stapling from the whole data plane with
nothing to replace it.

### Need to know

A follower receives the private key for a hostname only when it is
selected to serve a route bound to that certificate. An edge in a
low-trust network does not hold the key for a hostname it never
answers for.

The selection is resolved **on the control plane**, and this is the
part that matters. A route carries a list of node names; the control
plane resolves those names against its own registry into node ids, and
a node id is what the mutual-TLS certificate on the session actually
proves. The recipient is never asked to decide whether it is entitled
to a key. A follower may ask for a certificate by id, and that list is
treated as a hint about what it is missing, never as an authorization
input: an id it is not selected for is answered with silence, which
also means the answer does not reveal whether that certificate exists.

Node names are unique from this version on, and enrollment refuses a
name already taken. That is for the operator writing a route selector,
not for the security model, which does not rest on names.

**A stream that terminates TLS entitles its nodes too (1.11.0).** It
names its certificates explicitly, `tls_terminate.certificate_ids`,
and each one entitles the stream's `node_selector` exactly as a route's
`certificate_id` does: the push, the pull and the node drawer read the
same rule (`cert_key_recipients` and `certificates_entitling_node` in
`lorica-config/src/store/cluster_nodes.rs`), and a disabled stream still
entitles, as a disabled route does. Entitlement is not inferred from
the names a stream's rules match: that would hand a key to every node
of any stream whose rule happens to cover the name.

### What distribution actually means

Stated plainly, because it is a real trust decision and not an
implementation detail: the control plane holds every distributed
private key in usable form. It decrypts the key from its own store,
ships it over the mutually-authenticated TLS session, and the follower
writes it through the same path any local key takes, which encrypts it
at rest under that node's own master key.

So the mutual-TLS channel is the confidentiality boundary. There is no
envelope encryption to a per-node public key, because no such key
exists: enrollment presents a public key to prove possession during
issuance, and the control plane does not keep it. A compromised control
plane therefore yields the private keys of every hostname in the fleet.
That is inherent to central issuance, it is why the control plane is
the node to protect hardest, and it is why need-to-know exists at all:
it bounds what a compromised *follower* yields, which is the far more
likely event.

Each key travels with its digest, and the receiving node recomputes it
before writing anything; that catches a key damaged in transit. A
certificate whose key the follower's applied configuration announced,
and which it lacks, takes only the announced key, onto the row that
configuration carried outside a break-glass window, and with the chain
that configuration carried inside one ("Break-glass does not stop
keys"); any other key is refused. A key pushed before
the configuration that describes it, for a certificate the applied
configuration does not await, lands on the stored row with the
metadata derived from its chain, and the configuration reconciles the
row when it applies.

One window follows. When the control plane replaces a key again while
a follower still awaits the previous one, each push and pull of the
newer key is refused on that follower, with a warning and
`lorica_cluster_cert_push_total{outcome="refused"}`, until it applies
the configuration announcing the newer key; the pull after that apply
installs it. An alert on that counter can fire for the length of the
window.

### Two channels, on purpose

Key delivery does not ride the configuration commit. If it did, one
slow follower could hold up renewals for the entire fleet until
certificates expired, which is the same veto problem the configuration
path was designed to avoid, with a worse outcome.

The control plane pushes a key when it issues or renews one, and when
an operator replaces a certificate's PEM or key through Edit. That is
the fast path and it is best effort: a node that is down, unreachable
or not yet connected is simply not in that round, and nothing about the
issuance fails because of it.

The guarantee is the other direction. After a follower applies a
configuration it knows exactly which certificates it holds no key for,
because the apply just counted them, and it asks for those on the
session it already has open. That includes a certificate whose key it
still holds but the configuration announces as replaced: the apply
leaves that row on its previous pair, which keeps serving, and the
follower asks for the new key by its id. The installed row takes the
validity, issuer and fingerprint of the new leaf at once. This list is
held in memory, so a follower restarted between the apply and the pull
asks again only when the next generation names the certificate. A node that was offline through an
issuance therefore catches up at the first configuration it converges
on, before it is asked to serve that hostname.

A certificate whose key has not arrived yet is skipped by the TLS
resolver with a warning, and routes bound to it serve under the default
certificate until the key lands.

### Break-glass does not stop keys

Break-glass suspends configuration replication, but not key delivery.
A key delivered inside a window replaces the certificate's chain and
key, and what derives from the chain, and keeps the row's other
columns, so the edits the window exists to protect stay. The pair
itself is the exception: an operator who replaces, inside the window,
the pair of a certificate whose new key the follower still awaits gets
the announced pair back when that key arrives, which is the valid
renewed one. Freezing delivery for a window of up to a day could expire
a certificate in the middle of the incident the window was opened for.
This is the one control-plane-originated flow that a break-glass window
does not suspend.

### HTTP-01 across a fleet

The certificate authority chooses which node it validates against, so
an HTTP-01 token has to be present on every node that could answer for
that hostname before validation is requested. The control plane
distributes the token to those nodes and only then declares the
challenge ready.

Two kinds of failure are told apart, because they are not the same
situation. A node that is connected and refuses the token, or whose
exchange times out, aborts the order: it is up, the authority will
reach it, and it will answer 404. Aborting turns an opaque validation
failure into a specific one naming that node. A node that has no live
cluster session does NOT abort the order. It is answering nothing at
all, so an authority that resolves the hostname to it gets a
connection failure whether or not a token was published there;
refusing to attempt validation would prevent no failure while stopping
every renewal on a fleet-wide route for as long as one follower stays
down. The attempt proceeds, and the skipped nodes are named in a
warning.

That warning is worth acting on. If DNS still points at a node that is
down, validation will fail, and modern authorities validate from
several vantage points that each resolve the name independently. A
node that is out of the fleet for more than a moment should also be
out of the hostname's DNS.

Challenge entries carry their own deadline. Before that, an order that
crashed between publishing a token and cleaning it up left a node
serving that key authorization indefinitely, because cleanup was the
only thing that ever removed one.

DNS-01 is unchanged. The control plane holds the provider credentials
and completes the challenge itself; no follower is involved.

### The export zone

The filesystem export zone keeps working on every node. Its settings
are node-local and never replicate: the directory, whether export is on
at all, the ownership and the file modes belong to the machine. The
per-pattern access rules do replicate, because they are fleet policy.

On a follower the export runs when a key is installed, not when
configuration is applied. Exporting at apply time would write an empty
private-key file for every certificate whose key had not arrived yet.

## Telemetry Fan-In

Every node keeps its own logs. A follower additionally ships them to
the control plane, so one place can answer "what happened across the
fleet at 03:14" without three SSH sessions.

### What travels, and what stamps it

Access-log rows and WAF events travel; so do stream log rows (since
1.11.0, one per stream connection or UDP session, and the refusal rows
the stream limiter writes), a snapshot of the live bans, and since
1.12.2 the traffic history the Overview charts read. Nothing else.
Audit entries are Story 9.9's, and they need a different
mechanism because the audit chain cannot simply be copied.

Stream rows matter on a fleet in particular: a stream targeted at
followers by its `node_selector` carries its traffic there, so a stream
log the control plane could not show would be blind exactly where
streams run. They ride the same telemetry push under their own cursor,
are admitted as access rows are (charged to the per-node quota on the
traffic side, shed by the storage watermark, counted under the same
drop reasons), and land in `fleet_stream_logs` in
`cluster-telemetry.db`, under the same per-node retention.

The traffic history is counts per route and per minute, not log rows: no
client address, no URL. It is therefore never shed by the log quota, a
node sends it again until the control plane has it, and Viewers read
every node's figures, while the logs of other nodes stay reserved to
Operators. The control plane keeps it 60 days in `traffic-history.db`,
a node that left the cluster included, since its requests were served
(`docs/architecture/traffic-history.md`). A follower on 1.12.2 keeps its
rows until its control plane is on 1.12.2 too.

**No message carries a node identity.** The control plane stamps every
row it stores with the `node_id` that node's mutual-TLS session
proved. A node id in the payload would be a node-supplied identity,
and a compromised follower could then file rows under another node's
name, which is precisely the confusion an incident view must not
have. It is the same rule the node name follows at enrollment.

For the same reason the LOCAL tables on each node carry no `node_id`
column: in a per-node database that value is a constant, and paying
per-row storage on the request path to record a constant is waste.

### Where it lands

In `cluster-telemetry.db`, beside `lorica.db` and `access-log.db` in
the data directory, with its own connection.

Not in the control plane's own access-log database, and the reason is
arithmetic. That store is one connection behind one mutex shared by
every insert, every dashboard query, every retention pass and the
audit verify. Fan-in multiplies the write rate by the fleet size, and
the control plane serves its own traffic on top. Putting the fleet's
telemetry there would make the fleet's traffic volume a latency input
to the control plane's own dashboard and audit paths.

The one exception is deliberate: fanned-in AUDIT rows do land in
`access-log.db`, in the same table as the control plane's own chain,
because verify walks one table and a chain that lived elsewhere could
not be reported beside the local one. What keeps that from re-creating
the contention above is that audit rows are rare by nature, bounded per
batch and per session (a push rate cap), charged to the per-node quota,
aged by the time they ARRIVED rather than by the timestamp the origin
chose, and capped per node (see "Audit rows are never shed"). That file
is not the one the storage watermark measures, which is why the
per-node ceiling exists.

Whether the shared connection shows under a large fleet was measured
rather than asserted (backlog #75, `lorica-api/tests/audit_fan_in_contention.rs`,
which holds the scenarios and the numbers). At five followers pushing
on the same tick, the control plane's access-log writer kept the
latency it has with none, so the connection stays shared. What did show
was anything holding it for a whole chain: verify walking a 200,000-row
follower chain put the writer 25 seconds behind. Verify, the per-node
ceiling and day-based retention therefore work in fixed-size chunks
(`AUDIT_CHUNK` in `lorica-api/src/log_store.rs`), releasing the
connection between them.

### The drain never touches the request path

A follower's request path writes to its local log store exactly as a
standalone node does. A background task on the supervisor then walks
that store by row id and ships batches every ten seconds.

That store already is a bounded, drop-on-overflow buffer written off
the hot path, shared across worker processes, with its own drop
counter. Putting a second queue in front of it would have duplicated a
bound that already exists and still not solved worker mode, where the
ban map and the log writer live in the worker processes while the
cluster connection lives in the supervisor.

With the control plane unreachable the drain simply stops advancing
its cursor. Nothing is queued and nothing grows: the rows wait in the
local store, where local retention bounds them exactly as it does on a
standalone node. The cursor is persisted, so a restart does not
re-send everything retention still holds, and a node that has never
drained starts at the present rather than replaying its history.

The cursor advances only past what the control plane **accepted**, and
each class advances on its own: a batch whose WAF rows were shed still
moves the access cursor, and a class the control plane did not
acknowledge blocks only itself, which is what lets a follower one
release ahead keep shipping the classes an older control plane
understands.

One loss remains and is stated here rather than hidden: a partition
that outlasts the local retention window loses the rows retention
evicted before the drain sent them, to the fleet view only (the node
never had them for longer on its own). The follower counts them on
`lorica_cluster_telemetry_lost_to_retention_total{kind}` and logs each
retention pass that took some at WARN; see "What protects the control
plane" below.

### The ceiling, stated rather than discovered

SQLite is not a fleet log sink, and access-log fan-in is the part that
tests that. Write amplification is exactly N: every request is written
once on its own node and once on the control plane, which is also
serving its own traffic.

The supported envelope for access-log fan-in is **up to five nodes at
a sustained few hundred requests per second each**. This figure is
derived from the write ceiling the log-writer module documents for
SQLite with batched inserts, halved for the retention passes and
dashboard queries that contend for the same connection.

It has been measured once, on a development workstation rather than
production hardware, by the `cluster` e2e profile's load phase
(backlog #64): two followers, one of them in workers mode, each driven
at 300 requests a second for 60 seconds by its own load-test engine
(about 18 000 access rows per node). At the moment the load stopped
the control plane had already ingested 97 % of each node's rows, with
no row shed by the per-node quota; the remainder is the last drain
tick. That is one data point at the documented envelope's per-node
rate, not its ceiling; the phase prints its figures on a
`FAN_IN_MEASUREMENT` line so the next run on real hardware replaces
this paragraph with a number and the machine it came from.

The drain is not the binding constraint, though it was: it used to
ship one batch per ten-second tick, about fifty rows a second, so a
node at the envelope above would never have caught up and its backlog
would have grown until local retention silently dropped rows the
control plane had not yet seen. A tick now keeps shipping while
batches come back full, so the drain sustains roughly a thousand rows
a second per node and yields as soon as it is caught up or the
control plane asks it to back off.

Beyond that envelope, the supported topology is: **fan in WAF events,
bans and health, and send access logs to the Story 9.8 syslog or OTLP
sinks instead.** WAF events are orders of magnitude rarer than access
rows, so they fan in comfortably at any fleet size this product
targets. That split is a supported configuration, not a degraded one.

### Retention is per node

Each node gets its own row budget in the fan-in database, not a share
of a global one.

A global cap would make the fleet view shallower than each node's own
local log, and would let one noisy edge evict every quiet edge's rows
- exactly the incident-correlation case fan-in exists for. Retention
deletes in chunks and releases the database lock between them, so a
large reclaim does not stall ingest.

### What protects the control plane

The follower-side bound protects the follower. Two separate
mechanisms protect the control plane, because they answer different
questions.

A **per-node quota** bounds rows and bytes per minute for each node
independently. Bytes as well as rows, because rows are variable length
and a node sending maximum-length paths in every row costs far more
disk than the same count of ordinary ones. A node over its budget has
the excess dropped and counted; the others are unaffected. The text of
one stored row is held to 4 KiB in all, its longest fields losing their
end.

A **storage watermark** sheds every node at once when the fan-in
database reaches its cap, including a node well inside its quota. It
caps what that database holds, the room freed by deleted rows not
counted, rather than watching free disk: free
disk moves for reasons that have nothing to do with the fleet, so a
floor on it would shed telemetry because something else filled the
volume, and would keep accepting long after the database had become
unmanageable. Reaching the cap means retention is not keeping up, and
shedding is what stops the growth while an operator finds out why.

Telemetry is the first thing dropped and configuration and audit
writes are the last. A fleet that cannot record what happened is
inconvenient; a fleet that cannot be configured or audited is broken.

Both mechanisms are visible:
`lorica_cluster_telemetry_dropped_total{node_id, reason}` separates
one node over its budget (`node_quota`) from the watermark shedding
everyone (`storage_watermark`), and
`lorica_cluster_telemetry_ingested_total{node_id}` is the denominator
without which a drop count says nothing.

A third counter answers the question those two cannot. A follower cut
off from its control plane keeps serving and keeps logging, and its
OWN retention keeps trimming: rows the drain had not sent yet are
deleted locally and will never reach the fleet view. Nothing is
dropped at the control plane, so neither counter above moves, and a
quiet edge reads exactly like a truncated one.
`lorica_cluster_telemetry_lost_to_retention_total{kind}` (`access`,
`waf` or `stream`) is counted on the follower, where the delete happens, over
exactly the rows retention took from above the drain cursor. Only a
follower counts it: a standalone node or a control plane has no drain
cursor, so its retention never moves the counter. A
non-zero value means the fleet view has a hole for that node and the
node's own log is the only place that period still exists. The
retention pass also logs it at WARN.

### Reading it

```
GET /api/v1/cluster/logs?node=<node_id>&route=shop.example.com&status_class=5&from=...&to=...
GET /api/v1/cluster/waf-events?node=<node_id>
GET /api/v1/stream-logs?node=<node_id>&stream_id=<UUID>
```

All three are cursor-paginated and return no total. Pass the previous
page's `next_cursor` as `before_id`; a null `next_cursor` is the last
page. `status_class` (since 1.12.2) is the first digit of the status, `5`
for the 5xx. The absent total is deliberate: a `COUNT(*)` per page on an
aggregated table is a full scan under the store lock, so a dashboard
polling it would stall the ingest writer.

The stream log read is the local one with a node filter: without
`?node=` it answers this node's own rows, with their total; with it, on
a control plane, the rows that follower fanned in, with the local
read's filters, oldest first, the answer naming the node. Off a control
plane `?node=` is a `409`. The automation plane's stream log read takes
no `?node=`.

Every fleet read (the roster, the replication and drift reports, the
fan-in queries, the ban snapshot) sits at the **Operator** floor, and
the aggregated audit trail at **SuperAdmin** unless `node=` names this
node's own chain. On a single node these views show what that node
already showed its Viewers; on a control plane they show every node's
client addresses, paths, operators and key entitlements, which is
cross-node data a delegated fleet does not hand to its least-trusted
role. `GET /api/v1/cluster/status` stays Viewer, because the header
badge every role sees is built from it and it carries no row.

### SLA, one node at a time

SLA does not fan in, and the dashboard does not pretend it does. A
minute bucket is rewritten until its minute closes, which does not fit
the id-cursor drain the series use, and a fleet percentile is not a
function of per-node percentiles: p95 across two nodes is not
computable from each node's p95. So the SLA page on a control plane
shows **one node at a time**: `?node=<node_id>` on the SLA reads asks
that follower for its own figures over the cluster session the control
plane already holds (`SlaPull`, tag 42), and serves them unchanged.
Operator floor, like every fleet read; a node with no session answers
409 rather than an empty chart. Export and clear stay local to the
node you are on.

Streams have an SLA of their own since 1.11.0 (availability, and on
TCP the backend connect latency), and it follows the same rule.
`GET /api/v1/sla/streams`, `/api/v1/sla/streams/{id}` and its
`/buckets` take `?node=` and pull from that follower over the same
session, the pull naming the stream; the follower answers with the
same computation as its local read. A follower whose release reports no
stream SLA answers the pull without it, and the control plane says so
with a `409` rather than an empty chart. The **targets** are a
different matter: a stream's SLA target and connect-latency bound
replicate with the stream, cut per recipient like it, as route SLA
targets do, so every node that binds a stream judges it against the
same target. An edit of either target on the control plane signals the
configuration reload replication runs on, so it reaches the followers
on the next round; before 1.11.0 neither edit signalled it, and a target
changed on its own waited for the next unrelated change to travel.

### Log sinks in a fleet

The syslog and OTLP log sinks are **node-local**: each node ships its
own access logs, WAF events, stream log rows (since 1.11.0) and audit
entries to the collector it is configured with, stamped with its
`node_id` and `node_name` in the syslog structured-data element and the
OTLP resource attributes. The sink settings themselves are node-local
and do not replicate (every `syslog_*` and `otlp_*` field; the
canonical settings type has no field for them): collectors and their
credentials are per-node infrastructure, so each node is pointed at its
SIEM on its own. The delivery never crosses the cluster plane either: a
node's sink connection is its own, backs off on its own, and sheds on
its own (`lorica_log_sink_dropped_total{sink,kind}` per node, and
`lorica_log_sink_up{sink}` since 1.11.0 for whether it is connected).

This is the division of labour the fan-in ceiling above implies. Fan
in what the fleet view needs to correlate an incident (WAF events,
bans, health, the audit trail, and access rows within the envelope);
send the full access-log volume to the sinks, where a collector built
for it does the retention. A fleet past the envelope runs both: fan-in
for the dashboard, sinks for the record.

### Bans

Bans fan in for visibility, and an operator can ban across the fleet:

```
POST /api/v1/cluster/bans   {"client_ip": "192.0.2.10", "duration_s": 3600}
```

Know what it does not do before relying on it.

**A ban covers HTTP, not streams.** Like every ban, it refuses the
client's requests to routes. A layer-4 stream does not read the ban
list; refuse the address there with the stream's own access rules.

**Automatic per-node auto-ban is not replicated.** A WAF auto-ban or a
rate-limit auto-ban bans that client on every worker of the node that
saw it, and nowhere else. Replicating it would turn one node's view of one client into a
fleet-wide outage for that client, so a false positive on the least
trusted edge would become everyone's false positive. Fleet-wide
banning is an operator decision, taken deliberately.

**A ban is lifted on the node that holds it.** There is no fleet-wide
unban. `DELETE /api/v1/bans/{ip}` is follower-local: a follower lifts
its own bans from its dashboard without a break-glass window, because a
ban is in-memory state and not replicated configuration. The dashboard
offers the fleet-wide ban on the Security page, Bans tab, to a
SuperAdmin on the control plane.

**A fleet-wide ban is best effort and does not converge.** A node that
was down when the ban was issued does not receive it when it comes
back; the response names the nodes that did not answer. Unlike
configuration and certificate keys, a ban has no pull path, because
the ban map is in-memory state that a node rebuilds from nothing on
restart. For anything that must survive a restart, use a deny rule in
the configuration, which does replicate.

The same restart caveat applies to the fan-in view: it is a snapshot
of live state, so it is lossy across a node restart by construction.

## The Fleet's Audit Trail

Every node keeps its own audit log, and a control plane also holds a
copy of what its followers recorded. Both halves matter, and the second
one is weaker than the first in a way worth stating before anyone
leans on it.

### What the aggregated copy proves, and what it does not

The chain is an unkeyed SHA-256. Every row stores the previous row's
`chain_hash` and its own, computed over the row's content, so editing a
field or deleting a row breaks recomputation at the earliest affected
row. That makes the log tamper-EVIDENT, not tamper-proof: the algorithm
is public, so a principal with write access can recompute every hash
forward and produce a self-consistent forged history that verify
accepts.

Fan-in does not improve that, and against the attacker who matters here
it proves nothing at all. A compromised follower streams a
self-consistent forged chain and the control plane's verify reports it
clean. A principal with write access to the control plane can rewrite
one node's rows and recompute that node's chain forward. **The control
plane's aggregated copy is strictly weaker than each origin node's
own.**

What makes the copy worth keeping is the out-of-band anchor. Each node
emits its committed `chain_hash` on the `lorica::audit` tracing target;
shipped to a write-once sink (see the log sinks in the settings), that
stream is what a wholesale rewrite cannot survive, because the
persisted head can be compared against the externally captured one.
That is why the fan-in stores both hashes **verbatim** and recomputes
neither: an aggregated row that agreed with itself and with nothing the
node published would be worth exactly nothing.

Signed checkpoints, where each node signs its chain head with its
cluster key so a retroactive rewrite shows as a fork, are the real fix.
They are deliberately out of scope; this is the limitation documented
rather than hidden.

### One chain per node

The aggregated table holds N interleaved chains, so everything that
touches the chain is partitioned by node:

- A row carries `node_id` and `origin_id`. An empty `node_id` is this
  node's own row, on a standalone install and a clustered one alike, so
  the column does not change meaning the day a node joins a fleet.
  `origin_id` is the id the origin assigned, which reconstructs that
  node's own order and matches an aggregated row against its copy.
- Verification reports **per chain**. One verdict over the whole table
  would chain one node's row to another's and break at the first
  interleave. `GET /api/v1/audit/verify` returns one entry per node,
  and the top-level `verified` is the conjunction.
- Retention seals every chain, not just the local one. A truncation
  crosses every node's rows at once, so one seal would leave each
  fanned-in chain unverifiable from its new first surviving row.
- A node's own next entry chains off its own tail, never off a row
  that arrived from elsewhere.

### Audit rows are never shed

Telemetry has an ingest quota and a storage watermark, and both shed
under pressure. Audit rows are counted against the quota and exempt
from its verdict. Losing an access row costs a line of traffic; losing
an audit row costs the record of an operator action, on the one table
whose entire purpose is that the record exists. A compliance feature
that drops rows silently under load is worse than one that does not
exist, because it is believed.

Exempt from shedding is not unbounded: the batch is bounded on the
wire like every other kind, so a peer cannot make the control plane
allocate arbitrarily.

Nor is it unbounded at rest. Day-based retention ages a fanned-in row
by when it arrived, which bounds how long a row stays but not how many
a node can send inside the window, and the rows land in
`access-log.db`, which the fan-in storage watermark does not measure.
So each follower's chain also has a row ceiling
(`FANNED_IN_AUDIT_ROWS_PER_NODE` in `lorica-api/src/log_store.rs`, where
its sizing is argued), enforced by the same hourly pass as day-based
retention:

- It is sized so an honest node never reaches it. A node that does is
  one to look at: the pass logs it at WARN, and records every cut in
  the control plane's OWN chain as a `cluster.audit.cap_cut` row naming
  the node, the rows cut, their `origin_id` range and how many were
  kept in the backup or deleted. That chain is one no peer can cap or
  write, so the cut and the seal it moved stay on record whatever the
  follower does next.
- It cuts the node's OLDEST rows, as a prefix of that node's own order,
  and seals the chain exactly as day-based retention does, so verify
  still reports it whole. Nothing is cut out of the middle.
- The first rows ever cut from a node are not deleted but moved, in the
  cut's own transaction, into a per-node fan-in backup
  (`audit_log_fanned_in_backup`), up to the same ceiling over the
  node's lifetime; past that, cut rows are deleted. This answers the
  case the ceiling would otherwise hand an attacker: a compromised
  follower controls its own chain head and can push it past the
  ceiling in minutes, which without the backup would evict, within the
  hour and with a clean verify, everything it sent BEFORE the
  compromise. The backup keeps those oldest rows, is filled once and
  never overwritten (rows it ages out do not make room for later ones,
  and a run that does not chain onto its last row closes it), and so
  bounds one node at twice the ceiling in `access-log.db`.
- The backup is a contiguous run of the chain with every row's
  original hashes, and `GET /api/v1/audit/verify` checks it link by
  link from its own first row, reported as a `backup` verdict beside
  that node's chain verdict. The top-level `verified` covers it. It
  ages out with day-based retention, by arrival time, like the chain
  it came from.
- It is per node: one node over its ceiling loses its own oldest rows
  and nobody else's.
- It never applies to the control plane's own chain, which is bounded
  by the audit retention setting alone. The ceiling bounds what a peer
  can make this store hold, not the local record.
- Being enforced hourly, the bound actually held is twice the ceiling
  (chain and backup) plus what one node can push in an hour at its
  session's push cap.

Rows the ceiling deletes, once the backup is full, are gone from the
aggregated copy only: they are still on the origin node, still
verifiable there, and still in that node's `lorica::audit` stream. On
a compromised node only the last of those is out of the attacker's
reach, and only where an operator ships it to a write-once sink.

**Reading the backup.** No API lists its rows: verify establishes that
it is intact, and reading it is a forensic step taken after a
`cluster.audit.cap_cut` row, on the control plane host. Run verify
first, so what you read is known to be unaltered, then open the file
read-only as root or as the `lorica` user (the path assumes the default
data directory):

```bash
sudo sqlite3 -readonly /var/lib/lorica/access-log.db \
  "SELECT * FROM audit_log_fanned_in_backup
   WHERE node_id = '<node-id>' ORDER BY origin_id;"
```

`access-log.db` runs in WAL mode, so a reader does not block Lorica's
writer. Do not open it read-write: a row changed by hand is a break the
next verify reports.

A row a follower re-sends at or below the position of its chain's last
cut is acknowledged and not stored: it was held once, and stored again
it would sit before the seal and read as a break.

A node that joins an existing fleet ships what it records from then on,
not its whole pre-cluster history. Those rows are still on the node and
still verifiable there.

The claim is about the FAN-IN path: a row a node recorded is never
dropped on its way to the control plane. Recording it is a separate
step with its own limit. Both planes hand new rows to one bounded
queue that a single writer drains in arrival order, so a row is
durable within that drain rather than before the response, and a queue
that stays full drops rows rather than making a caller wait for
SQLite. `lorica_audit_rows_dropped_total` counts them, and it is the
only trace such a row leaves: the chain closes over what was written,
so a row that never reached it breaks nothing and shows as nothing.
Alert on that counter.

### What is recorded

Both sides of every cluster lifecycle operation, with the operator
identity, role and source address where there is an operator, and a
`cluster` / `node` identity where the actor is the plane itself:

| Operation | Action | Recorded on |
|---|---|---|
| Join-token mint, revoke | `cluster.token.mint`, `.revoke` | control plane |
| Enrolment, with its certificate | `cluster.node.enroll` | control plane |
| Activation, with the stream ports it opens | `cluster.node.activate` | control plane |
| Certificate renewal | `cluster.node.renew` | control plane |
| Revocation | `cluster.node.revoke` | control plane |
| Leaving the fleet | `cluster.node.leave` | both |
| Break-glass open, close | `cluster.break_glass.open`, `.close` | follower |
| Fleet-wide ban | `cluster.ban.fleet` | control plane |
| Configuration apply | `cluster.config.apply` | follower |
| Refused identity, protocol violation | `cluster.identity.refused`, `cluster.protocol.violation` | control plane |
| A follower's audit chain cut by the per-node ceiling | `cluster.audit.cap_cut` | control plane |
| A stream bound, released, or failing to bind | `stream.bind`, `stream.release`, `stream.bind_failed` | the node that binds it |

`cluster.config.apply` records BOTH outcomes. A refusal is the more
interesting one: it is the case where a node is knowingly serving
something other than what the fleet was told to serve, and a trail that
recorded only successful applies would show a converged fleet on a node
that never converged. Because it is the follower's own row, it fans
back up on the next drain, which is what links an operator's single
record of a fleet-wide mutation to each node's outcome.

The `stream.*` rows are written by each node's stream plane (actor
`stream-plane`) and fan in the same way, so every bind and release is in
the fleet's trail per node. A node that matches a stream's selector at
enrollment starts binding it when it is activated: the control plane's
`cluster.node.activate` row lists the streams it will bind, and the
node's own `stream.bind` rows follow on its next drain.

## Fleet Metrics

Per-node scrape or Prometheus federation, not a fleet-wide `/metrics`
on the control plane.

The reason is cardinality. Data-plane counters already carry route and
rule labels; `lorica_ai_bot_total{crawler, route_id, action}` alone is
roughly twenty thousand series on a node with twenty routes. Adding a
`node` label at fleet level multiplies that by the fleet size, and it
would invert the choice this product already made one level down,
where per-worker counters are aggregated into a single supervisor-side
counter with no `worker` label rather than being labelled per worker.
`/metrics` can also be left pass-through (`metrics_require_auth` off;
it is on by default since 1.7.0), which would put the whole fleet's
traffic profile on an unauthenticated endpoint.

Only the cluster-plane series carry `node_id`, and those are bounded
by fleet size.

Scrape each node directly where you can. Where the nodes are not
reachable from the monitoring network but the control plane is, federate:

```yaml
scrape_configs:
  - job_name: lorica-fleet
    honor_labels: true
    metrics_path: /federate
    params:
      "match[]":
        - '{__name__=~"lorica_cluster_.*"}'
        - '{__name__=~"lorica_waf_.*"}'
        - '{__name__=~"lorica_http_requests_.*"}'
    static_configs:
      - targets:
          - "prometheus-edge-01.internal.example.org:9090"
          - "prometheus-edge-02.internal.example.org:9090"
```

`honor_labels: true` matters: without it the federating Prometheus
overwrites the `instance` label and every node's series collapse into
one.

## Running a Mixed-Version Fleet

A fleet is upgraded one node at a time, so for a while the control
plane and its followers run different builds. Three things decide
whether they still talk, and only one of them is the protocol version.

**Protocol version** is negotiated as a range in the session opener:
each side advertises the versions it speaks and the session runs at
the highest both contain. Until that number moves, every shipped build
overlaps every other and this negotiation cannot fail; a session
refused for `INCOMPATIBLE_VERSION` is a future event, not one to look
for today. New request kinds degrade per method: a build that does not
know one answers `UNSUPPORTED_METHOD` and the caller carries on.

**Schema version** is the gate that actually binds, and it is
asymmetric. A follower whose database schema is BEHIND the control
plane's is refused at the handshake (`SCHEMA_TOO_OLD`), because the
configuration blob it would be handed describes tables it does not
have. A follower AHEAD of the control plane is admitted. Hence the
order: **upgrade followers first, the control plane last.** Done the
other way, a control plane that carries a migration disconnects every
follower at once, and from outside that is indistinguishable from a
control-plane outage. Already-configured traffic keeps flowing on the
refused followers; they simply stop receiving changes until they are
upgraded.

1.12.5 moves the schema version for a setting alone
(`ip_blocklist_extra_source_urls`), so the order applies to it too,
whether or not the setting is used.

Followers ahead are admitted, but a field the control plane's build
does not know reaches them as absent. A 1.11.3 follower under a control
plane rolled back to 1.11.2 reads every certificate as having no issuer
certificate, and each row it writes from those configurations loses the
one it stored: it staples OCSP for an AD CS certificate its root signs
directly only when the certificate names an `http` or `https`
caIssuers URL serving that root, until a 1.11.3 control plane sends it
a configuration again ([Hot upgrade](hot-upgrade.md), from 1.11.3 back
to 1.11.2).

The schema gate is only as good as the version a follower reports. A
follower rolled back to an older build, onto a database a newer build
migrated, is ahead on what its database records and behind on what it
can decode. Builds up to 1.11.2 report the recorded version, so such a
follower is admitted, then refuses every configuration on the fields it
does not know, and each refusal aborts the round for the whole fleet:
**one 1.11.2 follower rolled back under a 1.11.3 control plane stops
configuration replication to every node** until it runs 1.11.3 again
or leaves the fleet. From 1.11.3, a follower reports the lower of the
recorded version and the last one its build lists, so a follower rolled
back below its control plane is refused at the handshake
(`SCHEMA_TOO_OLD`) instead, and stalls alone. The control plane offers
the same capped version, so the gate compares the two builds: a control
plane rolled back onto a database a later build migrated, or left on
its build after an upgrade that ran its migrations and failed, still
admits every follower on its own build.

Per-recipient payloads do not change that order, because they change no
message. A 1.7.x follower under a 1.8.0 control plane receives its own
cut, applies it, and reports the hash of what it applied, which is
exactly what the control plane expects from it; its local
`node_selector` filter then finds nothing left to remove. A 1.8.0
follower under a 1.7.x control plane receives the fleet-wide blob and
filters it on arrival, as every build did before. The recipient-side
filter is kept for both reasons: it is what makes the old control plane
work, and it is the assertion that the new one cut correctly.

**Wire encoding** is pinned by a frozen corpus: one instance of every
message the v1.7.0 build puts on the wire, checked into
`lorica-cluster/tests/fixtures/`, that every later build must still
encode identically and decode back to the same value. A field added
under a new tag is compatible by construction (an older peer ignores
it, a newer one sees it absent); a field whose meaning changed is what
the corpus exists to make visible. The telemetry cursors advance per
class for the same reason: a class an older control plane does not
know blocks only itself.

**Canonical format version** does not decide whether they talk, but
whether configuration still replicates while they differ. The decoder is strict: a blob is accepted only at exactly the version
the receiving build stamps, and an unknown field is refused. A build
that moves `CANONICAL_FORMAT_VERSION` therefore refuses every blob of
the previous version, and a semantic refusal aborts the round
fleet-wide ("The two phases"). The protocol and the schema gate do not
see this: the sessions stay up, and only the rounds fail.

### From 1.10.x to 1.11.0

1.11.0 carries schema migrations 71 to 81 (streams and their backend
links and settings, the typed health check, the reserved ports on
`cluster_nodes`, the stream SLA tables, the subscription of
explicitly-listed notification channels to the new stream alert types,
and the route compression encodings and levels)
and moves the canonical format from version 2 to 3, once for the whole
release: the blob gains `streams`, `stream_backends` and
`stream_sla_configs`, and every backend gains `health_check`, all of
them unknown fields to a 1.10.x decoder. The order is the usual one, **followers first, the control
plane last**, because the schema gate refuses a follower behind the
control plane.

What is new is the window between the two. As long as the control plane
runs 1.10.x it stamps version 2, and every upgraded follower refuses
that blob by version. One refusal aborts the round for the whole fleet,
1.10.x followers included, and the pull a follower runs to catch up
gets the same blob and the same refusal. So **from the first follower's
upgrade to the control plane's, no configuration change reaches any
node.** Traffic is unaffected: every node keeps serving what it applied
last. The procedure:

1. Freeze configuration changes (dashboard, API, automation tokens,
   pipelines).
2. Upgrade the followers, one at a time.
3. Upgrade the control plane immediately after the last follower.
4. Resume changes. Each follower then pulls the version 3 blob of the
   current generation on its reconnect, and reports its reserved ports
   in its first heartbeat; a stream targeting a follower is refused
   until that report has been persisted (within 30 seconds, see "What
   may ride the heartbeat").

A change made during the window anyway is not lost: it is stored on the
control plane and reaches the fleet once the control plane runs 1.11.0.
It is the freeze that keeps the fleet from silently serving something
other than what the dashboard shows for the length of the rollout. The 1.8.0 upgrade (version 1 to 2)
had the same window.

**Telemetry in the window.** An upgraded follower keeps pushing its
access rows, WAF events and audit rows to the 1.10.x control plane as
before. On a first upgrade it has no stream rows to send, since a
1.10.x control plane holds no stream; it has some when the control
plane was rolled back to 1.10.7 after streams existed (below). Those
rows ride a field the old control plane ignores and never acknowledges,
and the per-class cursors keep the stream cursor where it is while the
others advance. **The rows wait in
the follower's own store** and reach the fleet view once the control
plane runs 1.11.0. Two things can still lose them for the fleet view,
never for the follower: local retention taking them first (counted on
`lorica_cluster_telemetry_lost_to_retention_total{kind="stream"}`), and
a follower restart inside the window, after which a stream cursor the
old control plane never let advance reads as "never drained" and is
seeded at the present. The cost while the window lasts is up to one
batch of stream rows re-sent per drain tick. Stream SLA reads with
`?node=` are not answered by a node that does not report stream SLA
(`409`); with followers upgraded first, a 1.11.0 control plane never
meets one.

Why the 1.11.0 decoder does not also accept version 2 as "no streams",
which would remove the window: a control plane rolled back to 1.10.x
would then push a configuration without streams to every 1.11.0
follower, and each would delete its streams. A rollback of one node
would remove listeners fleet-wide. Strict refusal keeps every follower
on the configuration it holds instead.

**Rolling the control plane alone back to 1.10.7** (a hot-upgrade
rollback, `docs/hot-upgrade.md`) is a documented state, not an outage.
1.10.7 opens the migrated database, keeps the stream rows it cannot
see, and admits the 1.11.0 followers, whose schema is ahead. Every round
then aborts on their version refusal, so configuration changes stop
replicating again until the control plane runs 1.11.0, while every node
keeps serving.

### From 1.11.x to 1.12.0

1.12.0 carries schema migrations from 86 on (Story 12.13's: the
`load_balancing_ext` column on routes and streams, and the stream's
`transparent` flag; Story 12.14's: the backend's `health_check_port`
and `health_check_enabled_ext`; Story 12.15's: the five `*_ext`
detection columns of migration 89 on streams; Story 12.16's: the
stream's `transfer_on_upgrade`, migration 90) and moves the canonical
format from version 3 to 4, once for the whole release: every Phase 2
shape change rides that one step, starting with the `p2c` algorithm,
which a 1.11.x decoder refuses as an unknown value, the stream's
`transparent` field, the UDP health check kinds, the backend's
`health_check_port`, the `detect` mode with its matcher kinds and
`silent_client_acknowledged`, the stream's `transfer_on_upgrade`, and
the two live-transfer settings, `stream_transfer_on_upgrade` and
`stream_transfer_timeout_ms`, which replicate as fleet policy like
`worker_drain_timeout_s` (each new field read at its shipped default
when absent). The blob carries a backend's one logical
`health_check_enabled`, not the two columns it is stored in, and a
`detect` stream as `detect`, not as the columns it is stored in. The
order is
the usual one, **followers first, the control plane last**: once the
control plane carries the 1.12.0 migrations, the schema gate refuses a
follower still on 1.11.x.

The window is the one of the 1.10.x to 1.11.0 step. As long as the
control plane runs 1.11.x it stamps version 3, every upgraded follower
refuses that blob by version, and one refusal aborts the round for the
whole fleet. So **from the first follower's upgrade to the control
plane's, no configuration change reaches any node**; traffic is
unaffected, every node serving what it applied last. The procedure is
the same: freeze configuration changes, upgrade the followers one at a
time, upgrade the control plane immediately after the last one, resume
changes. Each follower then pulls the version 4 blob of the current
generation on its reconnect. A change made in the window is stored on
the control plane and reaches the fleet once it runs 1.12.0.

**A port-range stream that carries `close_on_backend_down` over
backends without an enabled check replicates as it is.** 1.11.x
accepted the setting there, where it never fired; 1.12.0 refuses it on
a management write unless every backend the range stream links is
checked, but the follower's apply and the import do not run that rule,
so such a stream keeps the setting, keeps replicating, and stays as
inert as it was. The next management write to that stream or to one of
its backends is refused (`422`) until the setting is switched off or
each of those backends gets a check with a `health_check_port`.

Why the format moves this time, when 1.11.2 added fields to the blob
behind serde defaults and kept version 3: a control plane rolled back to
1.11.x would send a blob without `transparent`, and without the Phase 2
settings that follow it, and its 1.12.0 followers would read every
missing field at its default, silently turning transparency off on
every stream that had it. It would also send every `p2c` route and
stream as `least_conn`, the value 1.11.x reads from the database
(`docs/hot-upgrade.md`, "From 1.12.0 back to 1.11.x"). Refused by
version, that blob leaves every follower serving what it holds instead
(`CANONICAL_FORMAT_VERSION` in `lorica-config/src/canonical.rs` carries
the same reason).

**Rolling the control plane alone back to 1.11.x** is therefore the
documented state of the previous step: 1.11.x opens the migrated
database, serves its `p2c` routes and streams as `least_conn` and its
transparent streams from its own address, leaves its UDP-checked and
port-checked backends unprobed (passive detection only), ends every
connection of its `detect` streams `no_healthy_backend`, and admits the
1.12.0 followers, whose schema is ahead; every round then aborts on
their version refusal until the control plane runs 1.12.0 again, while
every node keeps serving.

**A `detect` stream also stops a fleet rolled back whole to 1.11.x
from replicating.** 1.11.x reads such a stream as one that reads nothing
before choosing (`tls_mode` `none`, no rule; `docs/hot-upgrade.md`,
"From 1.12.0 back to 1.11.x"), while its links still name its rules. A
1.11.x control plane sends it that way, and a 1.11.x follower's
`prepare_replica` runs the attachment rule on the whole blob and refuses
a rule link on a stream that reads no ClientHello (`RuleOnNonTlsStream`),
so every round aborts. (A 1.12.0 follower refuses that blob earlier, on
its format version, as above.) Every node keeps serving what it applied
last, and nothing is misrouted. The way out, in order of preference:
run 1.12.0 on the control plane again; or, under 1.11.x, delete the
`detect` stream, or send it an update with an empty `backend_ids`,
which removes its rule links and lets replication resume, at the cost of
relinking its rules once back on 1.12.0. A 1.12.0 control plane
replicates `detect` streams to 1.12.0 followers as any other stream.

**So does a UDP stream that sets `close_on_backend_down`.** 1.12.0
accepts the setting on UDP; 1.11.x reads and serves such a stream as
stored, but its `Stream::validate` requires the default on UDP, and a
1.11.x follower's `prepare_replica` runs that validation on every
stream of the blob, so every round aborts on the refusal, naming the
stream. Every node keeps serving what it applied last. The way out, in
order of preference: run 1.12.0 on the control plane again; or send the
stream an update with `close_on_backend_down: false`, under 1.12.0
before the rollback or through the 1.11.x API after it (the 1.11.x
dashboard hides the field on UDP, and any other save of the stream is
refused there for the same reason); or delete the stream under 1.11.x.
The setting is to be set again once back on 1.12.0
(`docs/hot-upgrade.md`, "From 1.12.0 back to 1.11.x").

**Transparent streams are per node.** Each node asks its own kernel, at
start, whether its processes may set `IP_TRANSPARENT`. A transparent
stream targeted at a node without the capability is failed there with
`transparent_capability`, which the fleet view's per-node bind state
shows, and served on the nodes that hold it. Target such a stream with
`node_selector` at the nodes given the hardening guide's drop-in.

**Live transfer is per node, its switches are fleet policy.** A hot
upgrade runs on one node, and so does the live transfer of its stream
connections ([hot-upgrade.md](hot-upgrade.md#live-transfer)). The two
settings that govern it and each stream's `transfer_on_upgrade`
replicate, so they are set on the control plane, and each node reads
what it last applied when its own upgrade reaches its drain. The first
upgrade of each node from 1.11.x to 1.12.0 drains every stream
connection whatever they say: the 1.11.x generation has no transfer.

## Failure Modes

What converges on its own, what needs an operator, and what is lost,
for the five things that go wrong:

| Event | Configuration and keys | Fan-in | Needs an operator | Lost |
|-------|------------------------|--------|-------------------|------|
| Control plane restarts | converge by themselves: the generation is persisted, followers reconnect with backoff and pull | resumes from each follower's persisted cursors | no | the replicator's quarantine set and its last report (process memory, backlog #58) |
| Follower restarts | converge at the handshake: the opener carries the applied generation and the control plane answers with the current one | resumes from the persisted cursors | no | the in-memory ban map (see "Bans") |
| Partition shorter than local retention | as above, on reconnect | nothing: the rows waited locally | no | nothing |
| Partition longer than local retention | as above | rows retention evicted before the drain sent them never reach the fleet view | no | those rows, counted on the follower by `lorica_cluster_telemetry_lost_to_retention_total{kind}` |
| Control plane machine lost | nothing converges: no changes, no renewals, no fleet actions until it is back; traffic keeps flowing | stops | **yes**, see below | see below |
| Node re-enrolled under a new id | the new id is a new node; the old row must be revoked first because names are unique | the old id's log rows are reclaimed by the hourly pass, its traffic figures stay until they age out; the new id starts at the present | yes: revoke the dead row before re-enrolling under the same name | nothing that was not already on the dead node |

### Replacing the control plane

The control plane's identity is two files together: `lorica.db` (the
cluster CA, the roster, the tokens, the generation counter) and
`encryption.key` (what decrypts the CA's private key). Restore BOTH to
the new machine, stop the old one for good, and start the new one with
the SAME `--cluster-advertise` name: that name is the control-plane
certificate's SAN and every follower pins it. Followers reconnect on
their own; no re-enrolment is needed.

Without `encryption.key` the cluster CA is unrecoverable and the fleet
has no identity root. The procedure is then: `lorica cluster init` on a
fresh control plane, revoke nothing (there is nothing to revoke
against), `lorica cluster leave` on every follower so it wipes its old
identity and keys, re-enrol each one with a new token, and treat every
private key that was distributed by the old control plane as
orphaned: re-issue every certificate. This is the cost the trust-model
paragraph above warns about, and it is why that file is backed up like
the root credential it is.

## Migrating a Standalone Node into a Fleet

An existing standalone install becomes the control plane without
reinstalling.

1. **Back up** `/var/lib/lorica/` while the service is stopped. The
   encryption key becomes the identity root of the fleet, so this
   backup is now more valuable than it was.
2. `lorica cluster init` on the node that will be the control plane.
   It generates the cluster CA from the existing master key.
3. Start it with `--cluster-listen`. Its own routes and certificates
   are untouched; it is now a control plane that also serves traffic.
4. On each new node, `lorica cluster token --node-name edge-01` on the
   control plane, then `lorica cluster join` on the node. The name is
   mandatory and is bound to the token.
5. Approve each node (`POST /api/v1/cluster/nodes/{id}/activate`, or
   the dashboard). Nothing flows to a node before activation.

The direction that does not work is merging two configured nodes: a
follower's local configuration is REPLACED by the control plane's on
its first apply. Bring a node in empty, or expect to lose what it had.

What each node keeps as its own: the listening addresses, the data
directory, the export zone's directory and file modes, the log sinks'
endpoints, and its master key. Everything else replicates.

