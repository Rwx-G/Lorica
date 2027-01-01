# Lorica Hardening Guide

**Author:** Romain G.
**Version:** 1.3
**Date:** 2026-12-19

## Overview

This guide covers security best practices for deploying Lorica in production. Lorica ships with secure defaults, but operators should review these settings for their specific environment.

## 1. Network Configuration

### Management API

The management API binds to **localhost only** (127.0.0.1:9443) by default. Never expose it to the network.

```bash
# CORRECT - default, localhost only
lorica --management-port 9443

# WRONG - do NOT put management behind a public reverse proxy
# The dashboard has no CSRF tokens for cross-origin requests
```

If remote access to the dashboard is needed, use an SSH tunnel:
```bash
ssh -L 9443:localhost:9443 user@lorica-host
```

**Check the certificate before accepting a browser warning.** The management
port is unprivileged, so a local user who binds it while Lorica is stopped or
restarting presents their own self-signed certificate, and it raises the same
warning in a browser as the node's own. The CLI pins the certificate the
listener recorded as served and sends nothing to anything else; a browser has
no such pin, and a password typed into the impostor's login form is theirs.
Before accepting the warning, compare the SHA-256 fingerprint the browser
shows with the one the node recorded:

```bash
sudo openssl x509 -in /var/lib/lorica/management/served-cert.pem -noout -fingerprint -sha256
```

A different fingerprint, or a warning appearing on a machine that already
accepted the node's certificate, means something else answered the port:
close the tab and find the process holding it (`sudo ss -ltnp 'sport = :9443'`).

### Proxy Ports

- **HTTP (8080)**: Use for redirect-to-HTTPS only, or for internal-only traffic
- **HTTPS (8443)**: Primary public-facing port with TLS termination
- **PROXY protocol (v1.11.0+)**: leave `proxy_protocol_http` and `proxy_protocol_https` at `off` unless a layer-4 balancer sits in front, and then list only that balancer's addresses in `proxy_protocol_trusted_cidrs`. Never put loopback there unless the 443 hairpin needs it: any local process could then present any client address. The settings are node-local, so set them on each node (`docs/security.md`, "Client address from a PROXY header").

### Stream Listeners (v1.11.0+)

A stream opens a TCP or UDP port on every node it targets, from the moment it is created. Treat each one as a firewall change, and review it as one: the PRD keeps stream writes on the management plane for that reason, and no automation token or MCP client can create one.

- **Restrict sources.** Give every stream that does not serve the whole Internet a `source_allow_cidrs`, and use `source_deny_cidrs` or the global connection filter for addresses you want off it. The WAF auto-ban list does not apply to streams.
- **UDP on an exposed address needs a reason.** A UDP stream on anything other than loopback, RFC 1918 or ULA is refused without a source allowlist or an explicit `udp.source_session_cap` at or below the documented maximum. Keep the response bounds on; `udp.unbounded_responses` is for stateful protocols (games, VoIP signalling) only, and lower `udp.response_bytes_ratio` for protocols that never need large answers (RADIUS, NTP).
- **Leave `allow_local_backend` off.** A stream that forwards to the node itself can expose the management API, the cluster plane or a loopback-only database. The flag is badged in the dashboard; audit every stream that carries it.
- **PROXY accept on a stream** trusts exactly the CIDRs you list; list the balancer and nothing else. A `/0` is refused in every trust list, and a peer outside the list that sends a PROXY header is disconnected before anything is forwarded.
- **A TLS stream has no default backend.** A ClientHello that matches no rule is closed. Serve clients that send no server name only through an explicit `no_sni` rule, which needs a source allowlist or `no_sni_acknowledged`; the rule is badged in the dashboard, so audit every stream that carries one.
- **A detect stream (v1.12.0) routes, it does not authenticate.** Protocol detection reads only the opening bytes of a connection, so a client that opens like SSH reaches the SSH backend and may send anything after. The `silent_client` rule admits clients that send nothing at all; like `no_sni` it needs a source allowlist or `silent_client_acknowledged` and is badged, so audit every stream that carries one.
- **Leave `transparent` off unless the backends must see the client as their TCP peer.** It needs the capability drop-in below on every node that binds the stream, and policy routing outside Lorica.
- **Set open rates on public streams.** `open_rate` and `source_open_rate` are off by default because the right value depends on the protocol; on a stream reachable from the Internet, set them from the traffic you expect.
- **Cap connections per source on exposed TCP streams.** `source_max_connections` is off by default, so one source can hold a TCP stream's whole `max_connections` on a node. It is off because one application host's connection pool to a database or a broker stream is the common case and no default fits every pool size; nginx (`limit_conn`) and HAProxy (`src_conn_cur`) leave it to the operator too. On a stream reachable from sources you do not run, set it above the largest pool a legitimate client opens.
- **A country allowlist is not an access control.** A stream's `geoip` allowlist admits every client on a node with no GeoIP database loaded, as a route's does. Watch `lorica_stream_geoip_unknown_total` on every node such a stream binds, and keep the addresses that must stay out in `source_allow_cidrs` or `source_deny_cidrs`.
- **Mirror streams in the firewall.** A host firewall that drops everything not listed must list each stream port, or the stream binds and serves nobody; a firewall that allows everything gives no second layer. Either way, the process-side source lists are the ones that still hold when a firewall rule is flushed by mistake.

### Cluster Plane (v1.7.0+, opt-in)

The cluster plane only exists when a control plane is started with `--cluster-listen <host:port>` (9444 in the examples below). Two listeners share that surface:

- **Operational listener**: mutual TLS is mandatory; only nodes holding a certificate issued by the fleet's cluster CA can complete the handshake. Still, do not expose it wider than needed: allow only the addresses of enrolled nodes.
- **Enrollment listener** (cluster port + 1 by default, so 9445 below; `--cluster-enrollment-listen host:port` moves it, for example onto an admin interface): the only unauthenticated surface in the product. It is closed unless a join token is live and auto-closes when the last token is burned or expires, but the firewall should mirror that lifecycle: open it only for the duration of an enrollment window, and only from admin-controlled source addresses.

Followers dial out to the control plane and expose no inbound cluster port; no follower-side firewall opening is needed.

Enrollment hygiene (Story 9.3):

- Mint join tokens with the shortest lifetime the operation allows (`ttl_seconds`, default one hour, cap 24 hours) and bind them to the expected node name and source CIDR whenever they are known.
- Hand the token to the joining node through a file with mode 0600, standard input, or `LORICA_JOIN_TOKEN`; never on a command line, never in a ticket. `lorica cluster join` refuses a token on argv.
- The same goes for the admin password every management CLI command needs (`unban`, `upgrade`, `cluster token`, `cluster leave`, `cluster status`): use `--password-file` (mode 0600), `--password-stdin` or `LORICA_ADMIN_PASSWORD`; `--password` on argv only prints a warning. An explicit source wins over the environment variable.
- Leave `--cluster-auto-activate` off in production: review each `pending` node in the roster and activate it deliberately.
- Revoke decommissioned nodes on the control plane before wiping them (`DELETE /api/v1/cluster/nodes/{id}`); `lorica cluster leave` on the node then proves the deregistration and wipes the fleet identity.
- Revocation cuts access, not possession: a revoked node keeps the certificate private keys it was entitled to. The revocation response and the `cluster.node.revoke` audit row list them as `certificates_to_reissue`; re-issue every one before considering the incident closed. A node you cannot run `leave` on is exactly the case this bullet is for.

### Automation Plane (v1.8.0+, opt-in)

The automation plane only exists when a node is started with
`--automation-listen <host:port>` (9446 in the examples below, the port
`docs/automation.md` uses). It is the only listener in the product a CI runner
is meant to reach, and unlike the management API it is expected to be remote,
so its controls sit in the process rather than in the firewall alone.

- **The source allowlist is mandatory and runs before the TLS handshake.**
  `automation_allowed_cidrs` names the runner networks; the listener refuses to
  open on an empty list, and an address outside it gets no handshake, no
  certificate and no byte read from it. Keep it as narrow as the runner fleet
  allows. It is a setting, not a flag, so narrowing it during an incident takes
  effect on the next connection with no restart.
- **Credentials are bearer-only.** A scoped token minted on the management
  plane, or a GitLab ID token from a registered issuer. There is no session, no
  cookie and no CSRF pairing on this plane, so a stolen dashboard session
  cannot be replayed against it.
- **The token's grant is the real boundary, not the listener.** Scopes, the
  hostname patterns it may bind and the backend CIDRs it may point at all
  travel with the token, and an empty backend CIDR list means deny-all, not
  allow-all. Mint one token per pipeline with the narrowest hostname pattern
  that works; revoke a decommissioned runner's token rather than reusing it.
- **Prefer OIDC to a static token** where the CI platform supports it. The job
  authenticates with its own short-lived ID token bound to project, ref and
  environment, which removes the shared secret from the CI variables
  altogether. On a self-hosted GitLab, pin the issuer's CA with `ca_pem` on the
  issuer entry so the JWKS fetch does not rest on the platform root store.
- **A follower refuses to open the listener at all.** The automation plane
  belongs on a standalone node or on the control plane; a follower's
  configuration is replaced at the next replication round, so a write there
  would be silently undone.

### The MCP Server Tiers (v1.9.0+, opt-in)

The management MCP server (`docs/mcp.md`) lets a language model drive the
automation plane, and exists only where that plane does. Its three tiers are
three token shapes: the **read tier** reads logs, WAF events, SLA, cluster
status and the configuration; the **config tier** changes routes, backends and
certificate bindings inside a hostname and backend grant; the **admin tier**
changes the operational settings on the plane's allowlist. A token whose
scopes span two tiers is refused: by the node over Streamable HTTP, and by the
`lorica-mcp` process the client launched over stdio, since the automation
plane itself knows scopes, not tiers (a stolen two-tier token calls every path
it holds on the plane directly). What neither can refuse is how tokens are
wired to models, and that is what this section is about:
the text the read tier returns was largely written by whoever is attacking
the node, and a model that reads it and holds a mutating tool can be steered
into using it (`docs/security/threat-model.md`, T9).

**Which tier for which task.**

- *Investigating, reporting, asking why a route fails*: the read tier. It is
  the only one to leave configured for day-to-day use, and it changes nothing.
- *One named change to a route, a backend, a certificate binding or a
  renewal*: the config tier, minted for that change and revoked after it. Read
  the logs with the read tier first if the change needs them, then hand the
  conclusion, not the rows, to the config session.
- *A bounded settings job*, such as keeping more access-log and WAF-event
  history ahead of an investigation or raising the certificate expiry warning
  before a renewal campaign: the admin tier, for that job only.
- *Anything the tiers have no tool for* (WAF rules, notification channels,
  users, tokens, the cluster), and content end users receive (`error_page_html`,
  response rewrites and headers, redirects): the dashboard, by a human.

**One token per tier, minted with `--tier`.** `lorica mcp token create --tier
read|config|admin` mints exactly one tier's scopes and prints what the token
can do next to it. A token minted with `lorica automation token create` and a
hand-picked scope list works when it stays inside one tier, and is refused by
the server when it does not; `--tier` is the way not to have to check.

**One client per tier where possible.** The isolation is per process, and a
client configured with a server of each tier is one model holding all of
them: it reads hostile text through one and holds route writes through the
other. Give each tier its own client, or at least its own client profile or
workspace, so that the conversation that reads logs is not the one that can
change the node. **Never give a read-tier client a config-tier token**: the
server is then a config server, refuses nothing, and the operator believes a
reader is configured.

**Configure the admin tier only for the task, and remove it afterwards.**
Mint its token with the shortest lifetime the task allows (`--tier admin`
defaults to the tier's own, the shortest of the three, and the node refuses a
`settings:write` token past `AUTOMATION_SETTINGS_WRITE_MAX_LIFETIME_DAYS`
whichever surface mints it), run it in its own `lorica-mcp` process that reads
no logs, and revoke the
token and drop the client entry once the task is done. On a cluster's control
plane every setting it reaches is fleet policy and replicates to every
follower, so a standing admin-tier token there is a standing path from a model
to the whole fleet's behaviour, not one node's. Every setting it can reach is
an editable field of the dashboard's settings form, so an operator puts any of
them back in the time it takes to describe it; the tier earns its place for a
bounded job, not as a permanent fixture. What it can reach, and how far, is
the table in `docs/mcp.md` ("The admin tier, and where it stops"), which a
test holds to the plane's allowlist; it never reaches identity, tokens, OIDC
issuers, the cluster's membership, the listeners, the connection allowlists
or the log level, whatever the token carries. That boundary is the node's;
the exposure window is the operator's to keep short. An OIDC issuer entry
cannot carry `settings:write`: it would be a standing grant to every matching
pipeline job.

**The shortest lifetime.** Without `--lifetime-days`, `lorica mcp token
create` mints each tier with its own default from the tier table, shorter the
further the tier reaches, and prints it with the blast radius. Pass a shorter
one whenever the task is shorter: a read-tier token for as long as the client
is meant to exist, a config-tier token for the change, an admin-tier token for
the task. A token minted any other way (`lorica automation token create`, the
dashboard, the API) with no lifetime lives the node's default, a year, except
one carrying `settings:write`, which the node refuses past its ceiling.

**Grants as narrow as the change.** A config-tier token's `--hostname` and
`--backend-cidr` are the real boundary on what a steered model can write:
name the hostnames and the address range the change touches, not the parent
zone and not the whole private range. Inside the grant, the node lets a token
strengthen a route's access control and an upstream's TLS but never weaken
either (the rule and its fields are in `docs/mcp.md`, "Protections move one
way"). A token that deletes a protected route leaves a route protection
record, and a route created again on its names is held to it, so the delete
is no way around the rule; review the records under Settings, Route
Protection Records, and clear one only when the protections it holds are
truly no longer wanted, since clearing it lets a token serve those names
bare. The grants also bound what a config-tier
session reads: its route, backend and certificate listings answer only the
rows inside them, so text another principal wrote elsewhere never reaches the
model. The read and admin tiers carry no grant at all, and the mint refuses
one.

**Prefer stdio on the Lorica host to a hosted client over Streamable HTTP.**
A local stdio server connects from loopback and needs nothing else in
`automation_allowed_cidrs`; a hosted client connects from its provider's
addresses, which the allowlist then has to name. Wherever the model runs, the
rows the read tier returns go there too: the automation plane withholds the
values that can carry a credential (a route's `proxy_headers` values, query
values in a path), and WAF events still carry the span a signature matched,
verbatim. Keep the token out of files that get committed and off any command
line: `lorica-mcp` refuses arguments, and `docker exec -e LORICA_MCP_TOKEN`
passes the variable without its value. Mint into a file under `umask 077`.

**When Lorica runs in a container, run `lorica-mcp` on the client's host.**
The `docker exec` route into the node's container needs the client's account
to reach the Docker daemon, which is root on the host, and runs the server as
the proxy's own user with the data directory readable. **A client with
Docker access, or any other root-equivalent right, and a shell or command tool
is outside the tier model**: a model steered through the read tier needs no
Lorica write scope to change the host. Give MCP clients an account without
those rights, and keep `docker exec` for an operator who has accepted that.

**Watch the audit rows.** Everything a model does that reaches the node lands
in the tamper-evident trail (`GET /api/v1/audit`, verified with
`GET /api/v1/audit/verify`), and MCP rows are easy to pick out: the target
`POST /automation/v1/mcp tool=...` on Streamable HTTP, and
`asserted[transport=mcp-stdio...]` over stdio, both under the token's
`public_id`, with a second row under the role `automation` for each change.
What reaches the node differs by binding, and so do the alerts.

Over **Streamable HTTP**, the node runs the server, so every refusal is a row.
Worth an alert:

- `automation.request.forbidden:spans_tiers`: somebody minted a token spanning
  two tiers and tried it.
- `automation.request.forbidden:<scope>` or `forbidden:unknown_tool` from an
  MCP token: a model reaching for a tool it was not given, which is what a
  steered model looks like.
- `automation.request.refused:rate_limited`: a model in a loop.

Over **stdio**, the server runs on the client's side and refuses those three
by itself, before anything reaches the node: a token spanning two tiers exits
at startup (code 78), and a tool of another tier or a spent invocation budget
is one line on the server's stderr. The node sees the startup `whoami` and the
calls the server forwarded, nothing else, so none of the three rows above can
appear. Keep the client's stderr where someone reads it, and on the node watch
for a `whoami` row asserting `transport=mcp-stdio` with no call following it:
a server that started and was refused, or that nobody used.

On **both** bindings:

- a `forbidden` row from an MCP token on a write: a hostname or a backend
  outside its grant, which a steered model reaching past its brief looks like;
- write 429s from an MCP token: a model in a loop, on the plane's own budget;
- any `settings.update` row under the role `automation`, and any change row
  from a config-tier token outside the window it was minted for;
- `last_used_at` moving on a token that should be idle, on the dashboard's
  Automation tokens page.

Revoke from the Automation tokens page or with
`DELETE /api/v1/automation/tokens/{public_id}`; nothing is cached, so the next
call fails.

### Firewall Rules

```bash
# Allow proxy traffic
iptables -A INPUT -p tcp --dport 8080 -j ACCEPT
iptables -A INPUT -p tcp --dport 8443 -j ACCEPT

# Block management from network (redundant with localhost binding, defense-in-depth)
iptables -A INPUT -p tcp --dport 9443 -j DROP

# Cluster plane (control plane only, when --cluster-listen is set):
# default-deny, then allow ONLY enrolled-node sources on the
# operational port. 192.0.2.10 / 192.0.2.11 stand in for your
# followers' addresses.
iptables -A INPUT -p tcp --dport 9444 -s 192.0.2.10 -j ACCEPT
iptables -A INPUT -p tcp --dport 9444 -s 192.0.2.11 -j ACCEPT
iptables -A INPUT -p tcp --dport 9444 -j DROP
# Enrollment listener (cluster port + 1): closed by default. During
# an enrollment window, insert a temporary allow for the joining
# node's address ahead of the drop, and remove it once the token is
# burned.
iptables -I INPUT -p tcp --dport 9445 -s 192.0.2.12 -j ACCEPT
iptables -A INPUT -p tcp --dport 9445 -j DROP

# Automation plane (when --automation-listen is set): default-deny,
# allow only the CI runner sources. 192.0.2.20 stands in for your
# runner network. This mirrors automation_allowed_cidrs rather than
# replacing it: the process-side list is the one that still holds
# when a firewall rule is flushed by mistake.
iptables -A INPUT -p tcp --dport 9446 -s 192.0.2.20 -j ACCEPT
iptables -A INPUT -p tcp --dport 9446 -j DROP
```

The same policy in nftables form:

```bash
nft add rule inet filter input tcp dport { 8080, 8443 } accept
nft add rule inet filter input tcp dport 9443 drop
nft add rule inet filter input ip saddr { 192.0.2.10, 192.0.2.11 } tcp dport 9444 accept
nft add rule inet filter input tcp dport 9444 drop
# Enrollment window only (remove after the token is burned):
nft add rule inet filter input ip saddr 192.0.2.12 tcp dport 9445 accept
nft add rule inet filter input tcp dport 9445 drop
# Automation plane (when --automation-listen is set):
nft add rule inet filter input ip saddr 192.0.2.20 tcp dport 9446 accept
nft add rule inet filter input tcp dport 9446 drop
```

## 2. TLS Configuration

### Certificate Management

- Use **ACME/Let's Encrypt** for automatic certificate provisioning when possible
- Use **DNS-01 challenge** if port 80 is not reachable from the Internet
- Set certificate **warning threshold** to 30 days and **critical threshold** to 7 days
- Enable **auto-renewal** for ACME certificates
- Self-signed certificates should only be used for testing

### TLS Backend

Lorica uses **rustls** exclusively (no OpenSSL). This provides:
- TLS 1.2 and 1.3 only (no SSLv3, TLS 1.0, 1.1)
- Strong cipher suites only (aws-lc-rs crypto provider)
- The post-quantum hybrid key exchange X25519MLKEM768 with any client
  that prefers it, a classical group with one that does not
- Certificate verification for upstream TLS backends

## 3. Authentication

### Admin Password

- Lorica generates a random password on first run - **change it immediately**. Since 1.11.0 the server holds a session to that change: until it is made, every call but the change itself (`PUT /api/v1/auth/password`), `/auth/me` and logout answers `403 password_change_required`. The same applies after an admin reset
- Every role changes its own password from the dashboard's sidebar (since 1.11.0)
- Minimum password length: 14 characters, with complexity classes enforced by default (`password_min_length` / `password_require_complexity`)
- The password is hashed with **Argon2** (memory-hard, resistant to GPU attacks)
- Failed login attempts are rate-limited (429 after threshold)

### Session Management

- Sessions use **HTTP-only** cookies (not accessible via JavaScript)
- Sessions are persisted in `lorica.db` and survive a restart. Since 1.11.1 the database holds the SHA-256 of each session id, never the id the cookie carries, so a backup or a copied database file opens no session
- Sessions end after 30 minutes without activity. Since 1.11.0 the dashboard's background polling does not count as activity (it marks those requests `X-Lorica-Background: 1`), so a tab left open signs out
- Since 1.11.1 every session also ends 12 hours after its login, however active it is

## 4. WAF Configuration

### Recommended Setup

1. **Enable WAF in Detection mode** first to observe traffic patterns
2. Review WAF events in the dashboard for false positives
3. **Switch to Blocking mode** once confident
4. Add **custom rules** for application-specific threats

### IP Blocklist

- Enable the IPv4 blocklist (known malicious IPs, from the Data-Shield feed by default)
- The list refreshes on its own, every six hours by default (`ip_blocklist_refresh_interval_s`)
- To serve it from a mirror of your own, set `ip_blocklist_source_url` on the Security page; every node fetches it, so every node must reach it (see `docs/security.md`, "IP blocklist source"). Prefer `https://`: over plain `http` anyone on the path can choose who is blocked. Do not put a key in the URL: Operators read it
- More lists can be fetched beside it ("More sources", `ip_blocklist_extra_source_urls`). An address is blocked as soon as one of them lists it, so every list added is one more party that decides who is refused: add only those you trust, and remove one that stops answering, since its last list stays enforced
- Declare the load balancers in front of the node in `trusted_proxies`: a listed address inside them is never blocked
- Outbound fetches carry `User-Agent: Lorica/<major>.<minor>` (`Lorica/1.11`, no patch number), so an egress proxy can allow them by name (see `docs/security.md`, "Outbound requests and their User-Agent")
- Manual reload available via dashboard or API

### Custom Rules

- Use the Security > Custom Rules tab to add application-specific patterns
- Severity 5 = critical, 4 = high, 3 = medium, 1-2 = low
- Test patterns in Detection mode before switching to Blocking

## 5. Process Isolation

### Worker Mode

For production deployments, use worker mode. The packaged unit runs `--workers auto` (one worker per CPU core); the binary's own default is single-process:
```bash
lorica --workers auto  # or a fixed count, e.g. --workers 4
```

This provides:
- Process-level isolation between workers
- Crash recovery with automatic restart and exponential backoff
- Independent memory spaces (one worker crash doesn't affect others)

### File Permissions

```bash
# Data directory: owned by lorica user
chown -R lorica:lorica /var/lib/lorica
chmod 700 /var/lib/lorica

# Database file: read-write for lorica only
chmod 600 /var/lib/lorica/lorica.db
```

### systemd Hardening

The packaged systemd unit (`lorica.service`) ships with a defense-in-depth stack so a future Lorica RCE has a much smaller blast radius. Settings below are grouped by what they deny ; all are active by default in the Debian / RPM package.

**Privilege + capability surface :**

- `NoNewPrivileges=yes`
- `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` (only capability the proxy needs ; operators who run the cert-export feature with a non-`lorica` owner should add `CAP_CHOWN` to both the bounding and ambient sets)
- `RestrictSUIDSGID=yes`
- `PrivateUsers=yes` is intentionally **not** set : incompatible with `CAP_NET_BIND_SERVICE` (a user-namespaced process cannot inherit that capability from its parent). Operators who do not need port 80 / 443 can flip it on manually for a stronger sandbox.

**Filesystem :**

- `ProtectSystem=strict` + `ReadWritePaths=/var/lib/lorica`
- `ProtectHome=yes`
- `PrivateTmp=yes`
- `PrivateDevices=yes` (no `/dev/*` raw access)
- `ProtectKernelTunables=yes` + `ProtectKernelModules=yes` + `ProtectControlGroups=yes`
- `ProtectClock=yes` (blocks `settimeofday` / `clock_adjtime`)
- `ProtectHostname=yes` (blocks `sethostname` / `setdomainname`)
- `ProtectProc=invisible` + `ProcSubset=pid` (hides other services' `/proc` entries and non-pid `/proc` leaks)
- `UMask=0077`

**Namespaces + memory :**

- `RestrictNamespaces=yes`
- `LockPersonality=yes`
- `MemoryDenyWriteExecute=yes`
- `RestrictRealtime=yes`
- `KeyringMode=private` (per-service kernel keyring)
- `RemoveIPC=yes` (cleanup POSIX shm / SysV IPC owned by the `lorica` user on service stop ; Lorica itself uses `memfd_create` so this is a no-op on the happy path)

**Syscall + socket family allowlist :**

- `SystemCallFilter=@system-service` (whitelist baseline)
- `SystemCallFilter=~@privileged @resources` (subtract `CAP_SYS_ADMIN`-class syscalls and `setrlimit` / `prlimit`)
- `SystemCallArchitectures=native` (no 32-bit syscall table on x86_64, prevents ABI-switching evasion)
- `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK` (everything else - `AF_PACKET`, `AF_CAN`, `AF_BLUETOOTH`, `AF_AX25` etc. - is denied)

An operator who wants to verify the sandbox is active :

```bash
systemctl show lorica | grep -E '(Protect|Restrict|Private|Capability|SystemCall)'
```

**Lorica's own seccomp filter (v1.12.0).** On top of the unit's filters, every invocation of the `lorica` binary installs a seccomp filter of its own first thing in `main`, right after its arguments are parsed and before any thread exists, under systemd or not, with or without any capability: the supervisor, the single-process mode, each worker after its `execv` and the CLI subcommands (`lorica-worker/src/seccomp.rs`). It refuses with `EPERM` raw IP sockets (`SOCK_RAW` in any family but `AF_NETLINK`), `SOCK_PACKET`, every `AF_PACKET` socket, the same types through `socketpair(2)`, `io_uring_setup(2)` (an `io_uring` socket operation would open a socket the filter could not inspect), `setsockopt(2)` of `SO_MARK`, `SO_BINDTODEVICE` or `SO_BINDTOIFINDEX` at the `SOL_SOCKET` level (options `CAP_NET_RAW` permits and Lorica never sets), any call by its x32 number on x86_64 and any system call made under another architecture's convention than the process's own; everything else is allowed. `AF_NETLINK` keeps `SOCK_RAW` because that is the ordinary routing socket `getifaddrs(3)` opens, which the stream engine reads the host's addresses through, and it needs no capability. It keeps it for the protocol `NETLINK_ROUTE` only: a netlink socket of any other protocol is refused with `EPERM`, so a process granted `CAP_NET_ADMIN` cannot open the netfilter family either, whose NFLOG and NFQUEUE would hand it other services' packets and their verdicts. It is installed with `prctl(PR_SET_SECCOMP)`, not `seccomp(2)`: the unit's `SystemCallFilter=@system-service` allows `prctl` and not `seccomp`, and kills a process making a call it does not allow. `prctl` filters the calling thread and the threads it starts afterwards, so the install refuses when a second thread already runs, and `main` makes it before anything starts one; every child inherits it. Booting the shipped unit on Debian 12 (systemd 252) was checked: the service is active, the API answers, and the supervisor and its workers show `Seccomp: 2` in `/proc/<pid>/status`. The filter is written for x86_64 and aarch64; on any other architecture the process logs a warning that it runs unfiltered, and so does a process whose kernel refuses the filter with `EINVAL` (a kernel built without seccomp filters, or a sandbox that does not offer them): `the kernel offers no seccomp filter (PR_SET_SECCOMP refused with EINVAL): the process runs unfiltered ...`. A process that cannot install it for any other reason exits with status 1 and one line on stderr (`lorica: refusing to start, the seccomp filter could not be installed: ...`) rather than run without it. The server processes log `seccomp filter installed: raw sockets, packet sockets, io_uring, SO_MARK and SO_BINDTODEVICE refused` with their role (`supervisor`, `single-process`, `worker`) and `stacked_filters`, the process's seccomp filter count (`Seccomp_filters` in `/proc/self/status`, absent on a kernel that does not report it), once logging is up.

**Stacked filters and hot upgrades.** A child inherits its parent's filters and installs Lorica's again, so each hot upgrade adds one to the successor's lineage. The kernel refuses a new filter once a process's filters total 32768 instructions (`MAX_INSNS_PER_PATH`, each filter counting its length plus four). The shipped unit's own filters take about 15300 of them, measured on Debian 12 (systemd 252) only; what is left holds 600 hot upgrades without a restart on x86_64, and at least as many on aarch64, whose filter has no x32 check (a test in the module holds that at least 600 fit on x86_64). The `stacked_filters` field of the install log line shows how far a lineage has gone: it grows by one per hot upgrade. Past it, the new generation cannot install its filter and exits at start: the running generation, which never stopped accepting, kills and reaps it, quarantines the staged binary as `lorica.failed.<unix_ts>`, counts `lorica_hot_upgrade_total{outcome="exec_failed"}` and keeps serving (`docs/hot-upgrade.md`). A restart clears the lineage.

**What the unit does not grant.** Streams need no capability beyond `CAP_NET_BIND_SERVICE`: the supervisor binds stream ports, privileged ones included, with the ambient capability the unit already gives. The one stream feature that needs more is transparent proxying (next section), which is off by default and whose drop-in is opt-in.

### Transparent streams: the capability drop-in

A stream with `transparent` (v1.12.0, TCP only) connects to its backend from the client's own address (`docs/streams.md`, "Transparent proxying"). The socket option that allows it, `IP_TRANSPARENT`, needs `CAP_NET_RAW` or `CAP_NET_ADMIN` in the process that connects, which is every worker. Without it, the stream is held failed with the bind failure kind `transparent_capability` and nothing else on the node is affected. `CAP_NET_RAW` is the one to grant: `CAP_NET_ADMIN` would also give routing, firewall and interface control. Linux accepts `CAP_NET_RAW` for this option since 3.2.

```ini
# /etc/systemd/system/lorica.service.d/transparent.conf
[Service]
CapabilityBoundingSet=CAP_NET_RAW
AmbientCapabilities=CAP_NET_RAW
```

Both settings add to the unit's own lines rather than replace them, so `CAP_NET_BIND_SERVICE` stays. Then `systemctl daemon-reload && systemctl restart lorica`. **A restart, not a hot upgrade:** a hot upgrade inherits the capabilities of the process it replaces, and the supervisor asks the kernel whether it may set the option only once, at start. Under Docker, the published image runs `lorica` as the unprivileged `lorica` user, so `cap_add: [NET_RAW]` alone does not reach the process: the capability must also be made ambient for that user, as the L4 e2e entrypoint does with `setpriv` (`tests-e2e-docker/entrypoint-streams.sh`). Policy routing, which returns the backends' replies to the node, is configured outside Lorica (`docs/streams.md`).

**What the capability costs, and what Lorica takes back.** The ambient set reaches every Lorica process, the supervisor and the management API included, not only the workers that connect. Unfiltered, `CAP_NET_RAW` opens raw IP sockets, which do more than spoof: an `AF_INET` raw socket receives a copy of every inbound IP datagram of its protocol addressed to the host, TCP and UDP included (`raw(7)`), so a compromised process could read other services' traffic on the host. The unit's `RestrictAddressFamilies` already denies `AF_PACKET`, the link-layer capture; it does not cover raw IP sockets, which are `AF_INET` and `AF_INET6`. Lorica's own seccomp filter (above) refuses those in every process, whether the capability is held or not, which removes the capture and the forged raw packets. The filter also refuses `SO_MARK` (permitted by the capability since Linux 5.17, which selects a policy route or a firewall verdict) and `SO_BINDTODEVICE` or its by-index form `SO_BINDTOIFINDEX` (a socket tied to one interface, bypassing the routing table's choice). What the filter cannot remove:

- **Binding an address the node does not own**, which is what the capability is granted for. `IP_TRANSPARENT` on an ordinary TCP or UDP socket lets a compromised process send UDP datagrams from any source address, and open TCP connections from any address whose replies the routing returns to the node. That is what a transparent stream does on purpose.
- **Marking one datagram at a time.** The kernel also takes `SO_MARK` as a control message of `sendmsg(2)`, under the same capability, and routes that datagram by it. The mark sits in memory a seccomp filter cannot read. If the host uses marks to choose routes or firewall verdicts, do not let a mark set by a local process decide one: clear or overwrite it in the `mangle` table's `OUTPUT` chain for the `lorica` account.

Grant it only on the nodes that bind a transparent stream. On a fleet, target those streams at those nodes with `node_selector`: a node without the drop-in holds the stream failed and says so in the fleet view.

### The drain on a stop

A stop drains established HTTP requests and stream connections for `worker_drain_timeout_s` (global setting, default 30 s, 1 to 3,600 s), and ends as soon as nothing is in flight; it waits the whole delay only when traffic stays open. A stream connection still open at the deadline is closed with the end reason `node_shutdown`.

- **Under systemd, no drop-in is needed for a longer drain.** From the moment a stop begins, the supervisor sends `EXTEND_TIMEOUT_USEC` to systemd every 10 s, each message asking for 30 s more, until the process exits. The unit's `TimeoutStopSec=90` stays and keeps its meaning for a stop that makes no progress: a supervisor that hangs stops renewing and is killed 30 s after its last extension or at `TimeoutStopSec`, whichever is later. This needs systemd 236 or later, which Debian 12, Ubuntu 22.04 and 24.04 and RHEL 9 ship. A hot upgrade involves no stop job and sends no extension.
- **Under Docker there is no notify socket**, so whatever stops the container bounds the drain: `docker stop` sends `SIGKILL` 10 s after `SIGTERM` by default. Set `stop_grace_period` (Compose) or `--time` (`docker stop`) above the drain: the supervisor waits up to `worker_drain_timeout_s` plus a 10 s kill margin for its workers, then up to 10 s more for its background work, so `worker_drain_timeout_s` + 20 s covers the worst case.
- **Pick the delay for the longest connection that must survive a stop or an upgrade**, not longer: a draining generation holds its descriptors and memory beside the live one for that long, and during a hot upgrade each generation counts a stream's caps on its own, so a stream may briefly hold up to twice its caps. Since v1.12.0 a stream connection or UDP session that the live transfer hands to the new generation keeps its place in the caps and does not wait on this delay; what drains is what did not transfer (`docs/hot-upgrade.md`, "Live transfer").
- The setting is fleet policy (replicated) and is not on the automation admin tier.

### Stream capacity: descriptors and source ports

Streams share the process's file-descriptor limit with HTTP, and never all of it. From the soft `RLIMIT_NOFILE` `L` (the unit sets `LimitNOFILE=65536`), a fixed base reserve of 1,024 and half of `L` are kept for the process and for HTTP; the rest is the stream budget of one process, 31,744 at the packaged limit. A TCP stream commits `max_connections` x 2 descriptors to it (1,024 x 2 by default), a UDP stream `udp.max_sessions` x 1 (4,096 by default), each stream also its listening sockets, and every UDP session holds one ephemeral source port of the host. `GET /api/v1/streams/budget` and the System page show each node's figures and what bound its UDP session ceiling; a stream that does not fit is refused with the constraint and the numbers. `docs/streams.md` has the formulas.

To raise it:

- **More descriptors: raise `LimitNOFILE` with a drop-in**, which grows the stream budget and the HTTP reserve together; the halving is a constant, not a setting. The limit is read once at start, so the change takes a restart (a hot upgrade inherits the old process's limit).

  ```ini
  # /etc/systemd/system/lorica.service.d/nofile.conf
  [Service]
  LimitNOFILE=262144
  ```

  then `systemctl daemon-reload && systemctl restart lorica`. Under Docker, set `ulimits: nofile` on the service.
- **More UDP source ports: widen `net.ipv4.ip_local_port_range`** (it also governs IPv6), or reserve fewer ports in `net.ipv4.ip_local_reserved_ports`. Lorica keeps 1,024 of the range for the host's own UDP clients and reads both files at every reconcile, so a sysctl change applies without a restart. The default range, 32768 to 60999, leaves 27,208 sessions per source address.

  ```ini
  # /etc/sysctl.d/90-lorica-streams.conf
  net.ipv4.ip_local_port_range = 10240 65000
  ```

  Keep the range clear of every port a service on the host listens on, Lorica's stream ports included.
- **More source addresses: set the stream's `source_addresses`** (nginx's `proxy_bind`, at most 16), each an address configured on the node. A UDP stream spreads its sessions evenly over them, and each address is a pool of its own.
- A sysctl narrowed under bound streams does not unbind them; the budget view flags the node `over_ceiling` and refuses any change that raises the demand until it fits again.
- `stream_listen_socket_cap` (global setting, default 2,048, 1 to 16,384) bounds the stream listening sockets one node holds, one per port of every stream bound on it. It is a sanity bound on configuration, not a capacity figure: the descriptor budget above refuses what the process cannot hold whatever the cap says.

## 6. Monitoring

### SLA Monitoring

- Configure **SLA targets** per route (default 99.9%)
- Enable **active probes** for critical routes to detect outages during low-traffic periods
- Set up **notification channels** (email/webhook) for SLA breach alerts

### Prometheus Metrics

- The `/metrics` endpoint requires authentication by default since v1.7.0
  (`metrics_require_auth`, default `true`). A scrape presents either a
  dashboard session cookie or `Authorization: Bearer <prometheus_scrape_token>`,
  and the token is best injected through `LORICA_PROMETHEUS_SCRAPE_TOKEN`
  rather than stored in the settings. Leave the setting on: the document
  exposes the full backend topology and the certificate inventory, which on a
  shared host any local user could otherwise read
- Keep network-level access control on top of it (firewall or the Prometheus
  scrape config), not instead of it
- Key metrics to alert on:
  - `lorica_http_requests_total` with high error rates
  - `lorica_backend_health` transitions to unhealthy
  - `lorica_certificate_expiry_days` below threshold

### Load Testing

- Use built-in load testing with **safe limits** (configurable in settings)
- The **CPU circuit breaker** (90% threshold) automatically aborts tests that threaten proxy performance
- Always test in staging before production

### Log Export and Capture Sinks (v1.7.0+)

Everything below leaves the node by an operator's decision, which makes each
one a boundary to scope deliberately.

- **Syslog export.** Prefer TCP with TLS, and mutual TLS where the collector
  supports it. Plain UDP is neither authenticated nor encrypted: on anything
  but a trusted management segment it publishes the access log, the WAF events
  and the audit trail to whoever is on the path.
- **OTLP log export.** Set the exporter's `Authorization` header when the
  collector expects one. The records carry the same content as the syslog lane.
- **Capture records (v1.8.0) are the most sensitive thing this proxy emits.**
  A record is a copy of a request and its response taken after TLS
  termination. Redaction covers credentials (`Authorization`, `Cookie`,
  `Set-Cookie`, the session and CSRF names, plus whatever the rule adds) and no
  rule can turn that off, but it does NOT cover bodies: a capture of a route
  carrying personal data is a file holding personal data. Point the sink where
  that is acceptable, and keep the rule's TTL as short as the investigation
  needs.
- **`output.dir` writes files, so treat it as a data store.** The directory
  must be absolute and must not be a symlink, checked on every write rather
  than once at configuration time; files land mode `0640` owned by the service
  user. Set `max_dir_bytes` so it prunes oldest-first, and keep it off shared
  or network storage.
- **A stalled sink never becomes a 5xx.** A full disk, a wedged collector or a
  read-only mount increments `lorica_captures_total{outcome="dropped_sink"}`
  and drops the record. Alert on that counter: silence there means captures are
  being lost, not that nothing matched.

## 7. Backup and Recovery

### Database Backup

```bash
# SQLite with WAL mode - safe to copy while running
cp /var/lib/lorica/lorica.db /backup/lorica-$(date +%Y%m%d).db
```

### Configuration Export

Use the dashboard Settings > Export to create a TOML backup of all configuration. This includes routes, backends, certificates, and settings but **excludes** private keys for security.

### Recovery

1. Install Lorica on new host
2. Copy the database file to `/var/lib/lorica/lorica.db` **together with** `/var/lib/lorica/encryption.key`: the stored private keys and secrets are encrypted under that key, and a database without it cannot decrypt them
3. Or: use Settings > Import with the TOML backup, then re-issue or re-upload the certificates, whose private keys the export leaves out

## 8. Audit Checklist

Run this checklist periodically:

- [ ] Admin password changed from default
- [ ] Management API not exposed to network
- [ ] TLS certificates not expired or expiring soon
- [ ] WAF enabled on all public-facing routes
- [ ] IP blocklist enabled and refreshing
- [ ] SLA monitoring active on critical routes
- [ ] Notification channels configured and tested
- [ ] Worker mode enabled for production
- [ ] File permissions correct on data directory
- [ ] Prometheus metrics collected by monitoring system
- [ ] `/metrics` authentication left on, scrape token injected out of band
- [ ] Config backup taken within last 7 days
- [ ] (Clustered) Cluster port reachable from enrolled-node sources only
- [ ] (Clustered) No enrollment window left open (no live join token, enrollment listener closed)
- [ ] (Automation) Listener reachable from CI runner sources only, and `automation_allowed_cidrs` no wider than the runner fleet
- [ ] (Automation) One token per pipeline, tokens of decommissioned runners revoked, OIDC used instead of a static secret where the platform allows it
- [ ] (MCP) One token per tier, minted with `--tier` and an explicit `--lifetime-days`; no client holding servers of two tiers, and no read-tier client holding a config-tier token
- [ ] (MCP) No `settings:write` token live beyond the task it was minted for, and no admin-tier client entry left configured
- [ ] (MCP) Config-tier grants no wider than the change; MCP audit rows (`spans_tiers`, `forbidden` from an MCP token, `rate_limited`, `settings.update` under `automation`) alerted on
- [ ] (Capture) No rule left armed past the investigation that justified it, and every `output.dir` sized, pruned and off shared storage
- [ ] (Capture) `lorica_captures_total{outcome="dropped_sink"}` alerted on
- [ ] (Streams) Every stream reviewed as a firewall change: a source allowlist where the service is not public, no `allow_local_backend` without a reason, no `udp.unbounded_responses` outside stateful UDP protocols, a `source_max_connections` on every exposed TCP stream
- [ ] (Streams) `lorica_stream_geoip_unknown_total` watched on every node that binds a stream with a country allowlist
- [ ] (Streams) Stream refusals (`lorica_stream_refused_total`) and the `stream_bind_failed` and `stream_udp_ceiling_reached` notifications watched
- [ ] (Streams) The transparent drop-in present only on nodes that bind a transparent stream, and every `silent_client` stream reviewed like a `no_sni` one
- [ ] (Seccomp) The supervisor and every worker log `seccomp filter installed` at start, and no node logs that it runs unfiltered
- [ ] (PROXY protocol) `proxy_protocol_trusted_cidrs` holds the balancer's addresses only, on each node; loopback absent unless the 443 hairpin is configured
- [ ] (Drain) `worker_drain_timeout_s` sized for the longest connection that must survive a stop or an upgrade; Docker `stop_grace_period` above it
