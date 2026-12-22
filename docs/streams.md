# Layer-4 streams (TCP and UDP)

A **stream** is a TCP or UDP listener that forwards the byte stream, or
the datagrams, to backends Lorica chooses. It is Lorica's counterpart of
nginx `stream {}` and HAProxy `mode tcp`, and it ships in 1.11.0: TCP and
UDP proxying, TLS passthrough with SNI and ALPN routing, TLS termination
with Lorica's own certificates, upstream TLS and mTLS, PROXY protocol both
ways, per-source and per-stream caps and rates, and per-node targeting in
a fleet.

This page is the operator's reference: how a stream maps to an nginx or
HAProxy configuration, what each field means, how a node budgets its file
descriptors, how TLS, UDP and the protections behave, what a connection
ends with, and what an upgrade or a configuration change does to it.

What a stream is not:

- **Not a forward proxy.** Lorica listens on a port and connects to a
  backend it chose. Outbound CONNECT or egress proxying is a different
  product and is not part of Lorica.
- **Not a route.** A route is matched on hostname, path and headers; a
  stream has none of those. There is no WAF, bot challenge or request
  capture on a stream: there is no request. HTTP that needs them uses a
  route.
- **Not writable by a token.** Streams are created, changed and deleted
  through the management API and the dashboard only (see
  [Management plane only](#management-plane-only)).

1.12.0 (PRD [Epic 12](prd/epic-12-v1.11.0.md), Phase 2) adds weighted
power of two choices (`p2c`, see [Balancing](#balancing)) and
transparent proxying from the client's address (`transparent`, see
[Transparent proxying](#transparent-proxying)), Story 12.13; and active
health checks for UDP backends, with a check port that also gives the
backends of a port range a check (see [Active health
checks](#active-health-checks)), Story 12.14; and protocol detection on
a shared TCP port (`tls_mode: detect`) with its "silent client" matcher,
and the **HTTPS hairpin** that lets a stream on 443 hand TLS to Lorica's
own HTTPS listener with the client's address (Story 12.15, see
[Protocol detection on a shared port](#protocol-detection-on-a-shared-port)
and [The HTTPS hairpin](#the-https-hairpin)); and the live transfer of
established TCP connections and UDP sessions to the new binary across a
hot upgrade (Story 12.16, see [A hot upgrade](#a-hot-upgrade)); and the
import of nginx `stream {}` blocks into streams and backends (Story
12.17, see [Importing an nginx stream
configuration](#importing-an-nginx-stream-configuration)), where 1.11.0
reported each stream `server` as not imported.

**How numbers are given here.** A range or a default is the value of a
named constant in the code, and the constant is the authority. Where a
table below quotes a 1.11.0 value next to its constant, it is for
comparison only. `lorica-api/openapi.yaml` publishes every stream field
with its range and default, and a contract test holds the published
ranges and defaults to the constants, so it is the place to read them.

---

## Concepts

- **Protocol.** `tcp` or `udp`, fixed per stream.
- **Listen address and ports.** One IP address per stream (IPv4 or IPv6,
  stored in RFC 5952 form) and one port or a range of ports
  (`port_first`, `port_last`), at most `STREAM_PORT_RANGE_MAX`
  (`lorica-config/src/models/stream.rs`). `::` binds dual-stack and takes
  every IPv4 and IPv6 address on its ports; any other IPv6 address binds
  IPv6 only, whatever `net.ipv6.bindv6only` says. `0.0.0.0` takes every
  IPv4 address. A hostname or an IPv4-mapped IPv6 address is refused.
- **Port ranges map port to port.** A range forwards listen port N to
  backend port N, so a range stream takes backends given without a port
  (a hostname, an IPv4 literal or a bracketed IPv6 literal). A portless
  backend serves range streams only.
- **Backends are shared with routes.** A stream links the same backend
  objects HTTP routes use, with one health state. Fields that only mean
  something to HTTP (`health_check_path`, `h2_upstream`, `tls_upstream`,
  `tls_sni`, `tls_skip_verify`) never apply to a stream; a stream's own
  upstream TLS lives on the stream.
- **UDP-only backends.** A backend linked by a UDP stream belongs to UDP
  streams only; attaching it to a route or a TCP stream is refused
  naming the stream. Since 1.12.0 its active check, when enabled, must
  be a UDP kind (`udp_template` or `udp_send_expect`), and a UDP kind is
  refused on a backend of a route or a TCP stream ([Active health
  checks](#active-health-checks)). Until an operator picks one, a UDP
  backend relies on passive failure detection, as in 1.11.x.
- **Backups.** A link is primary or backup; a backup is a candidate only
  when no primary is. A stream with links has at least one primary.
- **Targeting.** A stream replicates across the fleet like a route and
  honours `node_selector` the same way, with one difference: a stream
  opens a port, so a node binds it only where it is meant to run. A
  standalone node binds every enabled stream, a follower the streams its
  selector targets, and the **control plane only the streams with an
  empty selector** (`binds_here` in `lorica-config/src/models/stream.rs`).
- **Disabled.** A disabled stream is stored, replicated and
  conflict-checked, and bound on no node. Its ports stay reserved, so
  enabling it never fails on a conflict.
- **Port conflicts are checked per node.** A write is refused (`409`,
  `stream_port_conflict`) when a port overlaps a reserved listener of a
  node that would bind it (management, HTTP, HTTPS, cluster, enrollment,
  automation) or another stream of the same protocol there whose listen
  address overlaps this one (`::` overlaps every address, `0.0.0.0`
  every IPv4 address, any other address only itself), disabled ones
  included. Followers report their reserved ports in the heartbeat;
  a targeted follower that has not reported yet refuses the stream until
  it connects once. The node refuses at bind too.

---

## Coming from nginx or HAProxy

Every competitor value and directive below was read on 2026-11-18 from
the page linked beside it: the nginx documentation of the `stream`
modules as published that day, the HAProxy 3.4 configuration manual
(3.4.7), Envoy's `latest` reference (1.41.0-dev), Traefik 3.7 and the
caddy-l4 repository. A value the page does not state is written "not
documented"; nothing here is filled from memory. HAProxy's community
edition proxies TCP; general UDP load balancing is
[HAProxy Enterprise only][hx-udp] (the community edition listens on UDP
in `log-forward` sections only, still so in the 3.4.10 and 3.5.1
manuals read on 2026-12-19).

### Directive by directive

Each row also says what the [nginx import](#importing-an-nginx-stream-configuration)
makes of the directive: the Lorica fields it sets, or "not imported"
followed by the diagnostic the import shows, word for word. The table
is held to the importer's directive map (`NGINX_STREAM_DIRECTIVES` in
`lorica-dashboard/frontend/src/lib/nginx-stream-map.ts`) both ways by
`nginx-stream-map-docs.test.ts` beside it: every directive the import
knows has a row, every directive a row links is one the import knows,
and each row names the fields or carries the diagnostic of the
directives it links.

| nginx `stream` | HAProxy `mode tcp` | Lorica |
|---|---|---|
| [`server`][n-core-server] `{ }` | a `frontend` or `listen` section | one stream per `listen` line, each `name` generated from the upstream or map it proxies to and unique among the streams |
| [`listen`][n-listen] `<port>` | [`bind`][h-bind] `:<port>` | `listen_address`, `port_first` = `port_last`, one stream per `listen` line |
| [`listen`][n-listen] `<a>-<b>` (port ranges, 1.15.10) | [`bind`][h-bind] `:<a>-<b>` with a [`server`][h-server] given no port ("the same port the client connected to") | `port_first`..`port_last`, backends without a port |
| [`listen`][n-listen] `... udp` | Enterprise only | `protocol: udp` |
| [`listen`][n-listen] `... proxy_protocol` + [`set_real_ip_from`][n-realip] | [`accept-proxy`][h-accept-proxy] on `bind` | `proxy_protocol_accept` + `proxy_protocol_trusted_cidrs` (TCP only) |
| [`listen`][n-listen] `... ipv6only=` | [`v4v6`](https://docs.haproxy.org/3.4/configuration.html#5.1-v4v6), [`v6only`](https://docs.haproxy.org/3.4/configuration.html#5.1-v6only) on `bind` | not imported: Lorica binds `::` dual-stack. The IPv4 and IPv6 wildcards of one port become one stream on `::` |
| [`listen`][n-listen] `... default_server` | not compared | not imported: a Lorica stream owns its address and ports; no server is chosen by name |
| [`listen`][n-listen] `... backlog=`, `... rcvbuf=`, `... sndbuf=`, `... bind`, `... reuseport`, `... fastopen=`, `... so_keepalive=`, `... deferred`, `... setfib=`, `... accept_filter=`, `... multipath` | [`backlog`](https://docs.haproxy.org/3.4/configuration.html#5.1-backlog), [`tfo`](https://docs.haproxy.org/3.4/configuration.html#5.1-tfo), [`defer-accept`](https://docs.haproxy.org/3.4/configuration.html#5.1-defer-accept), [`interface`](https://docs.haproxy.org/3.4/configuration.html#5.1-interface) on `bind`; socket buffers for every frontend with [`tune.rcvbuf.client`](https://docs.haproxy.org/3.4/configuration.html#3.2-tune.rcvbuf.client) and [`tune.sndbuf.client`](https://docs.haproxy.org/3.4/configuration.html#3.2-tune.sndbuf.client); client keepalive with [`option clitcpka`](https://docs.haproxy.org/3.4/configuration.html#4.2-option%20clitcpka) | not imported: Lorica sets its listening sockets itself |
| [`server_name`][n-server-name] | [`req.ssl_sni`][h-ssl-sni] in `use_backend` rules, or [`ssl_fc_sni`](https://docs.haproxy.org/3.4/configuration.html#7.3.4-ssl_fc_sni) once TLS is terminated | not imported: route on the client name with a passthrough or terminate stream and its rules |
| [`proxy_protocol_timeout`][n-pp-timeout] | not documented: the manual lists a "Timeout while waiting for PROXY protocol header" error but names no setting for it | not imported: the PROXY header read has its own deadline in Lorica, `HEADER_READ_TIMEOUT` ([Defaults compared](#defaults-compared)) |
| [`proxy_pass`][n-pass] to an address, or to an [`upstream`][n-upstream] of [`server`][n-server] lines | [`default_backend`][h-default-backend], [`use_backend`][h-use-backend] | the stream's backend links, `backend_ids` (on a TLS stream, those of each of its `match_rules`), balanced as the upstream says in `load_balancing` |
| [`server`][n-server] `... weight=` | [`weight`][h-weight] | the backend's `weight`, brought within `BACKEND_WEIGHT_MIN` to `BACKEND_WEIGHT_MAX`; a reused backend keeps its own, and the import reports every list of backends whose shares of the connections then differ from nginx's |
| [`server`][n-server] `... backup` | [`backup`][h-backup] | `backup_backend_ids` |
| [`server`][n-server] `... max_conns=` | [`maxconn`][h-server-maxconn] on a `server` (excess is queued) | `backend_max_active` (excess is refused, `backend_cap`) |
| [`server`][n-server] `... max_fails=`, `... fail_timeout=` | [`observe layer4`][h-observe] | not imported: Lorica's circuit breaker opens a (stream, backend) pair after 5 failures in a row and lets one probe through 10 seconds later, the same for every backend, not per server ([Passive failure detection](#passive-failure-detection-and-retries)) |
| [`server`][n-server] `... resolve` + [`resolver`][n-resolver], [`resolver_timeout`][n-resolver-timeout] | [`resolvers`][h-resolvers] on a `server` | not imported: a backend given as a host name is resolved by the system resolver, again at its record's TTL clamped between 5 and 60 seconds ([DNS re-resolution](#dns-re-resolution)) |
| [`server`][n-server] `... down` | [`disabled`](https://docs.haproxy.org/3.4/configuration.html#5.2-disabled) on a `server` | not imported: a server marked down is left out; add it as a backend when it returns |
| [`server`][n-server] `... service=` | an SRV label as the address of a `server` or a [`server-template`](https://docs.haproxy.org/3.4/configuration.html#4.2-server-template) with [`resolvers`][h-resolvers] ([DNS resolution](https://docs.haproxy.org/3.4/configuration.html#5.3)) | not imported: Lorica does not read DNS SRV records; the server is left out |
| [`server`][n-server] `... slow_start=` (commercial subscription) | [`slowstart`](https://docs.haproxy.org/3.4/configuration.html#5.2-slowstart) on a `server`, in the community edition | not imported: Lorica has no slow start |
| [`zone`][n-zone] | not compared | not imported: Lorica shares backend state across its workers itself |
| [`state`][n-state] (commercial subscription) | [`server-state-file`](https://docs.haproxy.org/3.4/configuration.html#3.1-server-state-file) + [`load-server-state-from-file`](https://docs.haproxy.org/3.4/configuration.html#4.2-load-server-state-from-file) | not imported: the servers of a state file are not read |
| default (weighted round robin) | [`balance roundrobin`][h-balance] | `load_balancing: round_robin` |
| [`hash $remote_addr consistent`][n-hash] | [`balance source`][h-balance] + [`hash-type consistent`][h-hash-type] | `load_balancing: consistent_hash` (on the client address; a `hash` on any other key is not imported) |
| [`least_conn`][n-least-conn] | [`balance leastconn`][h-balance] | `load_balancing: least_conn` |
| [`random`][n-random] | [`balance random`][h-balance] | `load_balancing: random` |
| [`least_time connect`][n-least-time] | no equivalent | `load_balancing: peak_ewma` (connect latency; `first_byte` and `last_byte` are not imported) |
| [`random two`][n-random] | [`balance random(2)`][h-balance] | `load_balancing: p2c` (weighted, fewer open connections wins; since 1.12.0; `random two least_time=` is not imported) |
| [`health_check`][n-hc] (commercial subscription) | [`option tcp-check`][h-tcp-check], [`tcp-check send`][h-tcp-check-send], [`tcp-check expect`][h-tcp-check-expect] | the backend's `health_check` of kind `tcp_template` or `tcp_send_expect` ([health checks](health-checks.md)); not imported: give each backend its `health_check` (`tcp_template`, `tcp_send_expect`, `udp_template` or `udp_send_expect`) and `health_check_port` after import |
| [`health_check udp`][n-hc] (commercial subscription) | Enterprise only | the backend's `health_check` of kind `udp_template` or `udp_send_expect` (since 1.12.0); not imported, as above |
| [`health_check port=`][n-hc] (commercial subscription) | `port` on a [`server`][h-server] | the backend's `health_check_port` (since 1.12.0); not imported, as above |
| [`health_check_timeout`][n-hc-timeout], [`match`][n-match] (commercial subscription) | [`timeout check`](https://docs.haproxy.org/3.4/configuration.html#4.2-timeout%20check), [`tcp-check expect`][h-tcp-check-expect] | the backend's `health_check`; not imported: set on the backend's `health_check` after import |
| [`proxy_connect_timeout`][n-connect] | [`timeout connect`][h-t-connect] | `connect_timeout_ms` |
| [`proxy_timeout`][n-timeout] | [`timeout client`][h-t-client] and [`timeout server`][h-t-server] (or [`timeout tunnel`][h-t-tunnel]) | `idle_timeout_s`, rounded up to whole seconds |
| none | none | `total_timeout_s` |
| [`proxy_next_upstream`][n-next], [`proxy_next_upstream_tries`][n-tries] | [`retries`][h-retries], [`option redispatch`][h-redispatch] | `max_connect_attempts` (`proxy_next_upstream off` imports as 1) |
| [`proxy_next_upstream_timeout`][n-next-timeout] | not compared | not imported: Lorica bounds retries by `max_connect_attempts` and `connect_timeout_ms` |
| [`proxy_socket_keepalive`][n-ka] | [`option srvtcpka`][h-srvtcpka] | `backend_keepalive`; the delay before the first probe keeps Lorica's default |
| [`proxy_session_drop`][n-session-drop] (commercial subscription) | [`on-marked-down shutdown-sessions`][h-on-marked-down] | `close_on_backend_down`; not imported: set `close_on_backend_down` after import, which ends the connections of a backend its active check marks down |
| [`proxy_protocol`][n-pp] `on` / `v2` | [`send-proxy`][h-send-proxy] / [`send-proxy-v2`][h-send-proxy-v2] | `proxy_protocol_send` `v1` / `v2` (`v1` on TCP only) |
| [`proxy_bind`][n-bind] | [`source`][h-source] | `source_addresses` (a list) |
| [`proxy_bind $remote_addr transparent`][n-bind] | [`source ... usesrc client`][h-source] | `transparent` (TCP only; since 1.12.0) |
| [`proxy_bind_dynamic`][n-bind-dynamic] (commercial subscription) | not compared | not imported: Lorica binds the source address at each connection attempt |
| [`proxy_upload_rate`][n-up], [`proxy_download_rate`][n-down] | the [bandwidth limitation filters][h-bwlim] | `upload_rate_bps`, `download_rate_bps` |
| [`proxy_buffer_size`][n-buf] | [`tune.bufsize`][h-bufsize] | not imported: the forwarding buffer is a constant, `FORWARD_BUFFER_SIZE` |
| [`proxy_socket_rcvbuf`][n-rcvbuf], [`proxy_socket_sndbuf`][n-sndbuf] | [`tune.rcvbuf.server`](https://docs.haproxy.org/3.4/configuration.html#3.2-tune.rcvbuf.server), [`tune.sndbuf.server`](https://docs.haproxy.org/3.4/configuration.html#3.2-tune.sndbuf.server), for every backend | not imported: Lorica sets its backend sockets itself |
| [`proxy_half_close`][n-half] | [`timeout client-fin`][h-t-client-fin] | not imported: Lorica always forwards a half-close |
| [`tcp_nodelay`][n-tcp-nodelay] | not compared | not imported: Lorica sets `TCP_NODELAY` on both sides of every connection |
| [`ssl_preread on`][n-preread] + a [`map`][n-map] on `$ssl_preread_server_name` | [`tcp-request inspect-delay`][h-inspect-delay] + [`req.ssl_sni`][h-ssl-sni] in `use_backend` rules | `tls_mode: passthrough` + `match_rules`, one `tls` rule per target of the map holding every name mapped to it; a regular expression key is not imported |
| [`map`][n-map] `... hostnames` | [`req.ssl_sni`][h-ssl-sni] matched with `-m end` or `-m dom` ([string matching](https://docs.haproxy.org/3.4/configuration.html#7.1.3)) | wildcard server names of `match_rules`: a `*.example.com` key as itself, `.example.com` as `example.com` and `*.example.com` |
| [`map`][n-map] `... default` | [`default_backend`][h-default-backend] | not imported: Lorica has no default backend; a client naming no rule is closed ([Rules, and no default backend](#rules-and-no-default-backend)) |
| [`map`][n-map] `... volatile` | not compared | not imported: Lorica does not cache rule matches |
| `$ssl_preread_alpn_protocols` | [`req.ssl_alpn`][h-ssl-alpn] | `alpn` on a match rule |
| [`preread_timeout`][n-preread-timeout] | [`tcp-request inspect-delay`][h-inspect-delay] | `clienthello_timeout_ms` |
| [`preread_buffer_size`][n-preread-buf] | [`tune.bufsize`][h-bufsize] | not imported: the ClientHello read is bounded by a constant, `CLIENTHELLO_MAX_LEN` |
| a [`map`][n-map] on [`$ssl_preread_protocol`][n-preread-protocol] whose empty value goes to SSH, the module's "ssh and https on the same port" example (TLS or not, no other protocol named) | [`tcp-request inspect-delay`][h-inspect-delay] + `use_backend` on [`req.payload`][h-req-payload], [`req.proto_http`][h-req-proto-http], [`req.ssl_hello_type`][h-ssl-hello-type] | `tls_mode: detect` + `match_rules` of protocol kinds (see [Protocol detection](#protocol-detection-on-a-shared-port)); not imported: the import reads only a map on `$ssl_preread_server_name`, so this one is set up after import |
| [`listen`][n-listen] `... ssl` + [`ssl_certificate`][n-ssl-cert], [`ssl_certificate_key`][n-ssl-certificate-key] | [`ssl`][h-bind-ssl] + [`crt`][h-bind-crt] on `bind` | `tls_mode: terminate` + `tls_terminate.certificate_ids`, a stored certificate matched by the path, which the operator confirms in the preview; no file is read |
| [`ssl_handshake_timeout`][n-hs-timeout] | [`timeout client-hs`](https://docs.haproxy.org/3.4/configuration.html#4.2-timeout%20client-hs), [`timeout client`][h-t-client] when it is not set | `clienthello_timeout_ms`, which covers the handshake |
| [`ssl_verify_client`][n-verify-client] + [`ssl_client_certificate`][n-client-cert] | [`verify`][h-bind-verify] + [`ca-file`][h-bind-ca-file] on `bind` | `tls_terminate.client_auth` with a certificate required, and its `tls_terminate.client_auth.ca_cert_pem` pasted in the preview, which holds the stream back until it is given: the CA file is not read. nginx's `optional` admits a client that sends no certificate, which Lorica's optional mode cannot do without also admitting a certificate that does not chain, so the import requires one and reports it |
| [`ssl_crl`][n-ssl-crl], [`proxy_ssl_crl`][n-pssl-crl] | [`crl-file`](https://docs.haproxy.org/3.4/configuration.html#5.1-crl-file) on `bind`, [`crl-file`](https://docs.haproxy.org/3.4/configuration.html#5.2-crl-file) on a `server` | not imported: Lorica reads no certificate revocation list; a stream that verifies certificates waits in the preview until that is acknowledged |
| [`ssl_alpn`][n-ssl-alpn] | [`alpn`](https://docs.haproxy.org/3.4/configuration.html#5.1-alpn) on `bind` | `alpn` on a match rule; not imported: a terminating stream negotiates the `alpn` of its rules; set it on the rule after import |
| [`ssl_ech_file`][n-ssl-ech-file] | [`ech`](https://docs.haproxy.org/3.4/configuration.html#5.1-ech) on `bind`, experimental | not imported: Lorica does not decrypt Encrypted Client Hello; a stream routes on the outer name ([Reading the ClientHello](#reading-the-clienthello)) |
| [`ssl_protocols`][n-ssl-protocols], [`ssl_ciphers`][n-ssl-ciphers], [`ssl_prefer_server_ciphers`][n-ssl-prefer-server-ciphers], [`ssl_session_cache`][n-ssl-session-cache], [`ssl_session_timeout`][n-ssl-session-timeout], [`ssl_session_tickets`][n-ssl-session-tickets], [`ssl_session_ticket_key`][n-ssl-session-ticket-key], [`ssl_dhparam`][n-ssl-dhparam], [`ssl_ecdh_curve`][n-ssl-ecdh-curve], [`ssl_conf_command`][n-ssl-conf-command], [`ssl_password_file`][n-ssl-password-file], [`ssl_trusted_certificate`][n-ssl-trusted-certificate], [`ssl_verify_depth`][n-ssl-verify-depth], [`ssl_ocsp`][n-ssl-ocsp], [`ssl_ocsp_cache`][n-ssl-ocsp-cache], [`ssl_ocsp_responder`][n-ssl-ocsp-responder], [`ssl_stapling`][n-ssl-stapling], [`ssl_stapling_file`][n-ssl-stapling-file], [`ssl_stapling_responder`][n-ssl-stapling-responder], [`ssl_stapling_verify`][n-ssl-stapling-verify], [`ssl_reject_handshake`][n-ssl-reject-handshake], [`ssl_certificate_cache`][n-ssl-certificate-cache], [`ssl_certificate_compression`][n-ssl-certificate-compression], [`ssl_key_log`][n-ssl-key-log] | the SSL options of `bind` ([`ssl-min-ver`](https://docs.haproxy.org/3.4/configuration.html#5.1-ssl-min-ver), [`ciphers`](https://docs.haproxy.org/3.4/configuration.html#5.1-ciphers), [`curves`](https://docs.haproxy.org/3.4/configuration.html#5.1-curves), [`tls-ticket-keys`](https://docs.haproxy.org/3.4/configuration.html#5.1-tls-ticket-keys), ...) and their global defaults ([`ssl-default-bind-ciphers`](https://docs.haproxy.org/3.4/configuration.html#3.1-ssl-default-bind-ciphers), ...) | not imported: Lorica sets the protocol versions, ciphers, sessions and stapling of the TLS it terminates itself ([Termination](#termination)) |
| [`proxy_ssl`][n-pssl], [`proxy_ssl_verify`][n-pssl-verify] | [`ssl`][h-srv-ssl], [`verify`][h-srv-verify] on a `server` | `upstream_tls`, `upstream_tls.skip_verify`: `proxy_ssl_verify off`, nginx's default, imports as `skip_verify: true` with the "unverified upstream" badge; `on` keeps verification, and the preview holds the stream back until the CA is given |
| [`proxy_ssl_trusted_certificate`][n-pssl-trusted] | [`ca-file`][h-srv-ca-file] on a `server` | `upstream_tls.ca_cert_pem`, pasted in the preview, which asks for it whenever `proxy_ssl_verify` is on: the file is not read, and the public roots would trust more |
| [`proxy_ssl_server_name`][n-pssl-sn], [`proxy_ssl_name`][n-pssl-name] | [`sni`][h-srv-sni] on a `server` | `upstream_tls.server_name`, the name nginx verifies kept: `backend_address` when it is the host of `proxy_pass`, `fixed` for another name (an upstream's own name included), `client` for `$ssl_server_name`. Lorica sends the name it verifies, where nginx sends it only with `proxy_ssl_server_name on`; a name Lorica cannot hold holds a verifying stream back until the operator gives one |
| [`proxy_ssl_certificate`][n-pssl-cert], [`proxy_ssl_certificate_key`][n-pssl-certificate-key] | [`crt`][h-srv-crt] on a `server` | `upstream_tls.client_certificate_id`, a stored certificate matched by the path |
| [`proxy_ssl_alpn`][n-pssl-alpn] | [`alpn`](https://docs.haproxy.org/3.4/configuration.html#5.2-alpn) on a `server` | `upstream_tls.alpn`; not imported: set `upstream_tls.alpn` after import |
| [`proxy_ssl_protocols`][n-pssl-protocols], [`proxy_ssl_ciphers`][n-pssl-ciphers], [`proxy_ssl_session_reuse`][n-pssl-session-reuse], [`proxy_ssl_conf_command`][n-pssl-conf-command], [`proxy_ssl_password_file`][n-pssl-password-file], [`proxy_ssl_verify_depth`][n-pssl-verify-depth], [`proxy_ssl_key_log`][n-pssl-key-log], [`proxy_ssl_certificate_cache`][n-pssl-certificate-cache] | the SSL options of a `server` ([`ssl-min-ver`](https://docs.haproxy.org/3.4/configuration.html#5.2-ssl-min-ver), [`ciphers`](https://docs.haproxy.org/3.4/configuration.html#5.2-ciphers), [`no-ssl-reuse`](https://docs.haproxy.org/3.4/configuration.html#5.2-no-ssl-reuse), ...) | not imported: TLS towards backends follows Lorica's one outbound TLS policy |
| [`allow`][n-allow], [`deny`][n-deny] | [`tcp-request connection`][h-tcp-req-conn] `reject` on a `src` ACL | `source_allow_cidrs`, `source_deny_cidrs`; a deny entry always wins, and the import reports every rule nginx's first-match order decides differently. An entry Lorica refuses, whose loss would admit clients nginx refuses, holds the stream back until an allowlist, or a deny list covering what the deny entries named, is given; behind a `deny all` with no allow left, the stream is imported disabled |
| [`geoip_country`][n-geoip] | no GeoIP database in the community edition: a list of address ranges the operator supplies, read with the [`map_ip`](https://docs.haproxy.org/3.4/configuration.html#7.3.1-map) converter on `src` | `geoip`; not imported: set the stream `geoip` (mode and countries) after import; Lorica uses its own database |
| [`geoip_city`][n-geoip-city], [`geoip_org`][n-geoip-org] | as for `geoip_country`, a list the operator supplies read with `map_ip` | not imported: a stream `geoip` reads the country only |
| [`limit_conn`][n-limit-conn] + [`limit_conn_zone`][n-limit-conn-zone] on the client address | [`src_conn_cur`][h-src-conn-cur] tracked in a stick table | `source_max_connections`, `udp.source_session_cap`; a zone keyed on anything but `$remote_addr` or `$binary_remote_addr` is not imported |
| [`limit_conn_log_level`][n-limit-conn-log-level] | not compared | not imported: every refusal is counted and logged, rate-limited |
| [`limit_conn_dry_run`][n-limit-conn-dry-run] | not compared | not imported: Lorica has no dry run of a source cap |
| no new-connection rate limit in the stream modules ([index][n-index]) | [`rate-limit sessions`][h-rate-limit], [`src_conn_rate`][h-src-conn-rate] | `open_rate`, `source_open_rate` |
| none | [`maxconn`][h-fe-maxconn] on a frontend | `max_connections` (TCP), `udp.max_sessions` (UDP) |
| [`proxy_responses`][n-responses] | Enterprise only | `udp.responses_per_request` |
| [`proxy_requests`][n-requests] | Enterprise only | `udp.requests_per_session` (`proxy_requests 0`, no bound, is not imported) |
| [`access_log`][n-log], [`log_format`][n-log-format], [`open_log_file_cache`][n-open-log-file-cache], [`error_log`][n-error-log] | [`option tcplog`][h-tcplog] | not imported: the stream access log is always on, in its own format (see [Observability](#observability)) |
| [`variables_hash_bucket_size`][n-variables-hash-bucket-size], [`variables_hash_max_size`][n-variables-hash-max-size], [`map_hash_bucket_size`][n-map-hash-bucket-size], [`map_hash_max_size`][n-map-hash-max-size] | not compared | not imported: Lorica has no variables |
| [`server_names_hash_bucket_size`][n-server-names-hash-bucket-size], [`server_names_hash_max_size`][n-server-names-hash-max-size] | not compared | not imported: Lorica chooses no server by name |

The protocol detection row was read on 2026-12-12, from the same pages
(the HAProxy 3.4 manual's section 7.3.5). The rows added on 2026-12-19,
so that the table names every directive the import knows, were read
that day from the nginx pages linked and from the HAProxy 3.4 manual as
published that day (3.4.10), which also corrected the
`ssl_handshake_timeout` row. A HAProxy cell that still reads "not
compared" is a directive for which that manual names no counterpart;
absence from a manual proves nothing, so the cell is not written
"none". A statement inside `stream {}` that no row names (`js_*`, `geo`,
`split_clients`, `return`, ...) is reported by the import as a
directive it does not know, with its line.

What Lorica does not offer, on purpose: hashing on an arbitrary key
(`hash $variable`; layer 4 has no variables beyond the addresses Lorica
already hashes on), HAProxy's generic stick tables, agent checks,
payload inspection beyond the closed set of protocols a `detect` stream
knows (`tcp-request content` on arbitrary payload bytes), PROXY protocol
accept on UDP streams, and Unix domain sockets as backends (nginx's
`server unix:`). These are refused in writing in the PRD, not deferred.
Not offered either, and not refused: DNS SRV records (nginx's
`service=`, open source since 1.27.3, and HAProxy's SRV labels) and
slow start (HAProxy's `slowstart`, in its community edition).

### Importing an nginx stream configuration

**Import from Nginx**, on the Routes page, reads the `stream {}` blocks
of a pasted configuration beside its `http {}` ones (since 1.12.0). It
applies the table above: every statement inside `stream {}`, at its top
or in a `server`, an `upstream` or a `map`, becomes the Lorica fields
its row names, or is reported with its line. Nothing is dropped
silently. An `include` anywhere in `stream {}` (at its top, in a
`server`, an `upstream` or a `map`) is asked for as an HTTP one is, on
the analysis step, and the configuration parsed again once it is
pasted; until then it holds back, in the preview, only the streams that
read it, not the whole import. The analysis step annotates each stream line, the preview
lists every stream and backend the import would create before anything
is applied, and the HTTP side of the import is unchanged.

What it makes:

- **One stream per `listen` line.** A `server` with several `listen`
  lines becomes several streams, shown as such, except the IPv4 and IPv6
  wildcards of one port (`listen 80; listen [::]:80;`), which become one
  stream on `::`, which Lorica binds dual-stack; an information line
  says so. Two such wildcards that differ in `ssl` or `proxy_protocol`,
  or sit in two `server` blocks, stay two streams and are reported: they
  would share one socket, so the preview holds the second back until
  one of them is left out. A stream is named from its upstream or map
  (`stream` when it proxies to an address) and its ports
  (`pg-5432`, `dns-53-udp`), in the stream name alphabet and unique
  against the streams that exist.
- **Backends from each `upstream`**, one per `server` line, with its
  weight when any server of the upstream sets one, its backup and
  `max_conns` links, and the upstream's balancing. An upstream server
  given without a port is reached on the listen port of a single-port
  stream, as nginx does, and becomes a portless backend of a port-range
  stream; a server with a port is not linked to a range stream. The
  backends of a UDP stream are never shared with a TCP stream, and they
  and every portless backend are created with their active check off:
  nginx's own checks are passive, and a check is chosen per backend after
  import ([Active health checks](#active-health-checks)).
- **Existing backends.** One at the same address (the same host and
  port: an IP literal compared in its canonical form, so
  `[2001:db8::1]:80` and `[2001:0db8:0:0::1]:80` are one address, and
  the port as a number) is reused only when
  the attachment rule allows every link the import would give it,
  beside the routes and streams it already serves (a UDP stream's
  backends, the check kind, ported against portless, a backend an
  automation environment manages); otherwise a new backend is created at
  the same address and the preview says why. The rule is the server's
  `check_backend_attachments`, replayed from vectors it renders
  (`STREAM_ATTACHMENT_VECTORS` in `stream-vocabulary.generated.ts`),
  never copied. When the stored streams or routes cannot be read, the
  rule cannot be judged against a stored backend: no stored backend is
  reused, and each stream that links one at an address where a backend
  exists is blocked until the import is reloaded with the lists readable
  (or the stream is left out). The preview says so on the stream. At an
  address where no backend is stored, a backend the HTTP side of the
  import creates is still judged, against what the import holds. A weight that differs from a reused backend's is reported and
  the existing weight stays: the weight belongs to the backend, which
  routes and other streams share.
- **One address, both sides of the import.** A backend the HTTP side of
  the same import creates is a candidate too, after the stored ones, so
  an address both sides use is created once. The same rule decides,
  counting the links the imported routes will give it and those they
  give a stored backend: a UDP stream's backend still never serves a
  route, and an HTTP backend is created with its active check on, which
  a UDP stream refuses. Unticking "Will be created" for a backend on the
  analysis step plans the streams again: the stream side then creates
  its own.
- **TLS rules.** `ssl_preread on` with a `map` on
  `$ssl_preread_server_name` makes a passthrough stream with one `tls`
  rule per target of the map, holding every name mapped to it, since a
  backend serves one rule of a stream. `listen ... ssl` makes a
  terminating stream with one `tls` rule for the names its certificates
  serve: a client naming another, or sending no name, is closed. A map
  key the server would refuse in a rule is reported and left out: an
  address, the empty key (clients sending no name), or a name another
  value of the map already claims (the first is kept). A rule holding
  more names than one rule takes holds the stream back.
- **Certificates, by path.** The domain and file name in an
  `ssl_certificate` or `proxy_ssl_certificate` path are compared with
  the domain and SANs of each stored certificate
  (`/etc/letsencrypt/live/example.com/fullchain.pem` names
  `example.com`). A single match is preselected; the operator confirms
  it or picks another in the preview. No file is read, so a certificate
  Lorica does not hold yet is added before the import.
- **Upstream TLS, as nginx had it.** `proxy_ssl_verify off`, nginx's
  default, becomes `upstream_tls.skip_verify: true`, shown with the
  "unverified upstream" badge. `proxy_ssl_verify on` keeps verification,
  and the stream waits in the preview for the CA of
  `proxy_ssl_trusted_certificate` (the file is not read, and the public
  roots would trust more). The name verified is the one nginx verifies
  (`proxy_ssl_name`, or the host of `proxy_pass`), and a stream whose
  name Lorica cannot hold waits for the operator's. A client
  certificate presented to a backend not verified is refused by the
  server, so that stream waits for the backends' CA, or for the client
  certificate to be dropped.
- **Client certificates.** `ssl_verify_client on` or `optional` makes
  the terminating stream require a client certificate, and the stream
  waits in the preview for the CA of `ssl_client_certificate`. An
  `ssl_crl` or `proxy_ssl_crl` beside a verification holds the stream
  back until the operator acknowledges that Lorica reads no revocation
  list.
- **Local backends.** A backend on a loopback, unspecified or
  link-local address, a `localhost` name or a cloud instance metadata
  address needs the stream's `allow_local_backend`, which the operator
  acknowledges in the preview (below); the addresses are judged by the
  server's rule, replayed from `STREAM_LOCAL_BACKEND_HOST_VECTORS`.
- **Access rules.** nginx takes the first `allow` or `deny` that matches
  and admits a client none matches; Lorica refuses a denied source
  whatever its allowlist says, and a non-empty allowlist admits only
  itself. The import reads the rules up to the first `allow all` or
  `deny all` and reports every case the two orders decide differently:
  `allow` rules with no `deny all` after them (imported as the
  allowlist), a `deny` an earlier `allow` overlaps, a rule after `all`.
  An entry the server would refuse is reported on its line and not
  imported: a `/0`, an IPv4-mapped IPv6 network, and a spelling nginx
  reads but Lorica does not, such as an IPv4 octet with a leading zero.
  A `unix:` entry names the clients of a Unix socket listener, which a
  stream never has, and is dropped with a note. `deny all` with no
  `allow` before it that the import carries imports the stream
  disabled, refused `allow` entries included: never open where nginx
  is closed. Where losing an entry would admit clients nginx refuses (a
  `deny` entry) or refuse clients it admits (an `allow` beside one that
  is carried, before a `deny all`), the stream waits in the preview for
  a source allowlist. A refused `deny` entry naming a network is also
  settled by a deny list covering that network, as a client is judged
  in it (an IPv4-mapped network is its IPv4 one), and every deny entry
  imported beside it; an empty or partial deny list settles nothing.
  Which entries those are is replayed from vectors the server's own
  parsing and validation render (`STREAM_CIDR_VECTORS` in
  `stream-vocabulary.generated.ts`), never copied; the same goes for each
  `set_real_ip_from` entry, against the PROXY trust list's rule.
- **Caps.** `limit_conn` on a zone keyed by the client address
  (`$remote_addr`, `$binary_remote_addr`) becomes
  `source_max_connections` on TCP and `udp.source_session_cap` on UDP,
  the smallest when several apply.
- **PROXY protocol.** `listen ... proxy_protocol` becomes
  `proxy_protocol_accept`, trusting the `set_real_ip_from` addresses;
  `proxy_protocol on` sends v1 and `proxy_protocol v2` sends v2, and v1
  on a UDP stream is reported, since Lorica sends v1 over TCP only.

The preview holds back a stream, and asks for what it lacks, when it
is:

- a UDP stream on an exposed address with neither a source allowlist
  nor a per-source session cap at most
  `UDP_EXPOSED_SOURCE_SESSION_CAP_MAX` ([The listen-address
  rule](#the-listen-address-rule)). Which addresses are exposed is
  replayed from vectors the server's rule renders
  (`STREAM_UDP_LISTEN_ADDRESS_VECTORS` in
  `stream-vocabulary.generated.ts`), never copied;
- a terminating stream with no certificate chosen;
- a stream accepting PROXY headers with no trusted peer;
- a stream reaching a local backend, until the operator acknowledges it,
  which sets `allow_local_backend`;
- a stream that verifies client certificates or its backends, until the
  CA is pasted, and one beside a revocation list, until that is
  acknowledged;
- a stream whose access rules lost an entry Lorica refuses, as above;
- a stream that reads an `include` not pasted yet (the HTTP side is not
  held back by it);
- a stream the server would refuse as it stands: a TLS mode with no
  rule, more server names than a rule or a stream takes, a client
  certificate presented to an unverified backend, or a listener a
  stored stream, or one before it in the import, already binds;
- any stream, while the stored streams could not be read, and a stream
  linking a backend, while the stored backends, or the streams or
  routes beside a backend at its address, could not be read.

An answer the server would refuse (a CIDR, a session cap outside its
range, a PEM bundle with no certificate) is not applied, and the stream
stays held back with the reason.

Each stream of the preview is a card: its listen address and ports, the
settings the import sets, its backends (per rule on a TLS stream),
each marked as reused or created, and the answer each blocker asks
for, given there. A stream can also be left out, with the backends only
it links. The import is applied once no stream kept is blocked. A link
the attachment rule would still refuse (a backup with no primary, a
backend of the other address family than `proxy_bind`) is shown on the
card; that stream fails when applied, with the server's message.

An import never creates a default backend, never allows `/0` and never
lifts a UDP bound (`proxy_requests 0` keeps the server's default, and is
reported). A value outside a field's range is brought to the nearest
bound and reported, the ranges rendered from the server's constants
(`STREAM_FIELD_RANGES`). Applying runs the HTTP side first (its
backends, security presets, certificates and routes), then creates the
backends of the streams kept that reuse none, stored or created by the
HTTP side, then the streams, and reports each item: a stream the server
refuses fails alone, and the others are applied; a stream one of whose
backends could not be created, on either side, is not sent. A backend
the stream side created that no stream created links (each stream
linking it failed or was not sent) is deleted again, and the results
say so; a backend reused, or created by the HTTP side, is never
deleted.

### Defaults compared

Lorica's value is the constant's in 1.12.0, unchanged since 1.11.0
(the constant is the authority); every other value is the documented default, with the page
it was read from.

| Setting | Lorica | nginx `stream` | HAProxy `mode tcp` | Envoy | Traefik |
|---|---|---|---|---|---|
| Connect, per attempt | 5 s (`DEFAULT_CONNECT_TIMEOUT_MS`) | 60 s ([source][n-connect]) | none, infinite, with a startup warning ([source][h-t-connect]) | 5 s, cluster `connect_timeout` ([source][e-connect]) | 30 s, `dialTimeout` ([source][t-dial]) |
| Idle, TCP | 600 s (`DEFAULT_TCP_IDLE_TIMEOUT_S`) | 10 min ([source][n-timeout]) | none, infinite, with a startup warning ([source][h-t-client]) | 1 h ([source][e-idle]) | not documented for TCP routers ([source][t-entry]) |
| Total duration | none | none | none | none ([source][e-duration]) | not documented |
| Connect attempts | 3, the first included (`DEFAULT_MAX_CONNECT_ATTEMPTS`) | every server (`proxy_next_upstream_tries 0`, no limit) ([source][n-tries]) | not documented in the `retries` section ([source][h-retries]) | 1 ([source][e-attempts]) | not documented |
| Backend TCP keepalive | on, first probe after 60 s (`DEFAULT_BACKEND_KEEPALIVE`, `DEFAULT_BACKEND_KEEPALIVE_IDLE_S`) | off ([source][n-ka]) | not documented ([source][h-srvtcpka]) | not documented | 15 s, `dialKeepAlive` ([source][t-keepalive]) |
| ClientHello wait | 5 s (`DEFAULT_CLIENTHELLO_TIMEOUT_MS`) | 30 s, `preread_timeout` ([source][n-preread-timeout]) | no wait unless `inspect-delay` is set ([source][h-inspect-delay]) | 15 s, `listener_filters_timeout` ([source][e-lf-timeout]) | not documented |
| ClientHello size | 16 KiB (`CLIENTHELLO_MAX_LEN`) | 16k, `preread_buffer_size` ([source][n-preread-buf]) | 16384, `tune.bufsize` ([source][h-bufsize]) | 64 KiB, `tls_inspector` ([source][e-tls-inspector]) | not documented |
| PROXY header wait (accept) | 5 s (`HEADER_READ_TIMEOUT`) | 30 s, `proxy_protocol_timeout` ([source][n-pp-timeout]) | not documented | not documented | not documented |
| Forwarding buffer | 16 KiB per direction (`FORWARD_BUFFER_SIZE`) | 16k ([source][n-buf]) | 16384 ([source][h-bufsize]) | not documented | not documented |
| Idle, UDP | 10 s (`DEFAULT_UDP_IDLE_TIMEOUT_S`) | 10 min, `proxy_timeout` ([source][n-timeout]) | Enterprise only: 10 s on the client side, `timeout client` of a `udp-lb` section; no default stated for `timeout server` ([source][hx-udp-ref]) | 1 min ([source][e-udp-idle]) | 3 s ([source][t-udp]) |
| UDP responses per request | 1 (`DEFAULT_RESPONSES_PER_REQUEST`) | unlimited unless set ([source][n-responses]) | not documented | not documented | not documented |
| UDP requests per session | 64 (`DEFAULT_REQUESTS_PER_SESSION`) | 0, no limit ([source][n-requests]) | not documented | not documented | not documented |
| TCP connections per source | none, `source_max_connections` off | none, `limit_conn` applies only where it is configured ([source][n-limit-conn]) | none, `src_conn_cur` counts only in a stick table a rule tracks ([source][h-src-conn-cur]) | not documented | not documented |

caddy-l4, for UDP: 30 s idle ([source][c-servers]). nginx's `least_time`
page states it is open source since 1.31.0 while its `random` section
still calls it commercial ([source][n-least-time]); the table above does
not rely on it.

**Where Lorica differs on purpose:**

- **Connect 5 s, in milliseconds.** A failover costs at most `attempts x
  connect timeout`; nginx's 60 s would hold a client three minutes
  before `connect_failed`. Milliseconds, because a LAN backend answers a
  SYN well under a second.
- **Backend keepalive is on**, where nginx and HAProxy leave it off: a
  stream may idle for 600 s through a cloud NAT gateway or a stateful
  firewall that forgets the mapping, and a backend host that died
  without a FIN is otherwise noticed only at the idle timeout. The cost
  is a probe every `BACKEND_KEEPALIVE_INTERVAL` on each idle backend
  connection past the idle time. Client-side keepalive is not set.
- **Idle 600 s on TCP** is nginx's value, so a migration keeps its
  behaviour. It is not unlimited: an idle connection holds two fds and
  a cap slot.
- **UDP idle 10 s, one response per request, 64 requests per session**:
  the bounds of D6 (see [UDP streams](#udp-streams)). nginx bounds
  neither by default.
- **ClientHello 5 s**: a client's first flight, sent the moment TCP
  completes; 5 s allows several retransmissions, and every pending
  second is a slot of the pending cap an attacker would hold. The range
  (`CLIENTHELLO_TIMEOUT_MS_RANGE`) keeps a client on a lossy link able to
  retransmit, and bounds how long a pending connection holds its fd and
  its read buffer.

[n-listen]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html#listen
[n-preread-timeout]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html#preread_timeout
[n-preread-buf]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html#preread_buffer_size
[n-pp-timeout]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html#proxy_protocol_timeout
[n-realip]: https://nginx.org/en/docs/stream/ngx_stream_realip_module.html#set_real_ip_from
[n-pass]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_pass
[n-connect]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_connect_timeout
[n-timeout]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_timeout
[n-next]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_next_upstream
[n-tries]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_next_upstream_tries
[n-ka]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_socket_keepalive
[n-pp]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_protocol
[n-bind]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_bind
[n-up]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_upload_rate
[n-down]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_download_rate
[n-buf]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_buffer_size
[n-half]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_half_close
[n-responses]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_responses
[n-requests]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_requests
[n-pssl]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl
[n-pssl-verify]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_verify
[n-pssl-trusted]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_trusted_certificate
[n-pssl-sn]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_server_name
[n-pssl-name]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_name
[n-pssl-cert]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_certificate
[n-server]: https://nginx.org/en/docs/stream/ngx_stream_upstream_module.html#server
[n-core-server]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html#server
[n-hash]: https://nginx.org/en/docs/stream/ngx_stream_upstream_module.html#hash
[n-least-conn]: https://nginx.org/en/docs/stream/ngx_stream_upstream_module.html#least_conn
[n-random]: https://nginx.org/en/docs/stream/ngx_stream_upstream_module.html#random
[n-least-time]: https://nginx.org/en/docs/stream/ngx_stream_upstream_module.html#least_time
[n-resolver]: https://nginx.org/en/docs/stream/ngx_stream_upstream_module.html#resolver
[n-hc]: https://nginx.org/en/docs/stream/ngx_stream_upstream_hc_module.html#health_check
[n-preread]: https://nginx.org/en/docs/stream/ngx_stream_ssl_preread_module.html#ssl_preread
[n-preread-protocol]: https://nginx.org/en/docs/stream/ngx_stream_ssl_preread_module.html#var_ssl_preread_protocol
[n-map]: https://nginx.org/en/docs/stream/ngx_stream_map_module.html#map
[n-ssl-cert]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_certificate
[n-hs-timeout]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_handshake_timeout
[n-verify-client]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_verify_client
[n-client-cert]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_client_certificate
[n-allow]: https://nginx.org/en/docs/stream/ngx_stream_access_module.html#allow
[n-deny]: https://nginx.org/en/docs/stream/ngx_stream_access_module.html#deny
[n-geoip]: https://nginx.org/en/docs/stream/ngx_stream_geoip_module.html#geoip_country
[n-limit-conn]: https://nginx.org/en/docs/stream/ngx_stream_limit_conn_module.html#limit_conn
[n-log]: https://nginx.org/en/docs/stream/ngx_stream_log_module.html#access_log
[n-index]: https://nginx.org/en/docs/
[n-server-name]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html#server_name
[n-tcp-nodelay]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html#tcp_nodelay
[n-variables-hash-bucket-size]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html#variables_hash_bucket_size
[n-variables-hash-max-size]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html#variables_hash_max_size
[n-server-names-hash-bucket-size]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html#server_names_hash_bucket_size
[n-server-names-hash-max-size]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html#server_names_hash_max_size
[n-next-timeout]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_next_upstream_timeout
[n-bind-dynamic]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_bind_dynamic
[n-session-drop]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_session_drop
[n-rcvbuf]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_socket_rcvbuf
[n-sndbuf]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_socket_sndbuf
[n-pssl-certificate-key]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_certificate_key
[n-pssl-alpn]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_alpn
[n-pssl-protocols]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_protocols
[n-pssl-ciphers]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_ciphers
[n-pssl-session-reuse]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_session_reuse
[n-pssl-conf-command]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_conf_command
[n-pssl-crl]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_crl
[n-pssl-password-file]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_password_file
[n-pssl-verify-depth]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_verify_depth
[n-pssl-key-log]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_key_log
[n-pssl-certificate-cache]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_certificate_cache
[n-upstream]: https://nginx.org/en/docs/stream/ngx_stream_upstream_module.html#upstream
[n-zone]: https://nginx.org/en/docs/stream/ngx_stream_upstream_module.html#zone
[n-state]: https://nginx.org/en/docs/stream/ngx_stream_upstream_module.html#state
[n-resolver-timeout]: https://nginx.org/en/docs/stream/ngx_stream_upstream_module.html#resolver_timeout
[n-hc-timeout]: https://nginx.org/en/docs/stream/ngx_stream_upstream_hc_module.html#health_check_timeout
[n-match]: https://nginx.org/en/docs/stream/ngx_stream_upstream_hc_module.html#match
[n-ssl-certificate-key]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_certificate_key
[n-ssl-alpn]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_alpn
[n-ssl-ech-file]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_ech_file
[n-ssl-protocols]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_protocols
[n-ssl-ciphers]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_ciphers
[n-ssl-prefer-server-ciphers]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_prefer_server_ciphers
[n-ssl-session-cache]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_session_cache
[n-ssl-session-timeout]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_session_timeout
[n-ssl-session-tickets]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_session_tickets
[n-ssl-session-ticket-key]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_session_ticket_key
[n-ssl-dhparam]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_dhparam
[n-ssl-ecdh-curve]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_ecdh_curve
[n-ssl-conf-command]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_conf_command
[n-ssl-password-file]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_password_file
[n-ssl-crl]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_crl
[n-ssl-trusted-certificate]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_trusted_certificate
[n-ssl-verify-depth]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_verify_depth
[n-ssl-ocsp]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_ocsp
[n-ssl-ocsp-cache]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_ocsp_cache
[n-ssl-ocsp-responder]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_ocsp_responder
[n-ssl-stapling]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_stapling
[n-ssl-stapling-file]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_stapling_file
[n-ssl-stapling-responder]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_stapling_responder
[n-ssl-stapling-verify]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_stapling_verify
[n-ssl-reject-handshake]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_reject_handshake
[n-ssl-certificate-cache]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_certificate_cache
[n-ssl-certificate-compression]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_certificate_compression
[n-ssl-key-log]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html#ssl_key_log
[n-geoip-city]: https://nginx.org/en/docs/stream/ngx_stream_geoip_module.html#geoip_city
[n-geoip-org]: https://nginx.org/en/docs/stream/ngx_stream_geoip_module.html#geoip_org
[n-limit-conn-zone]: https://nginx.org/en/docs/stream/ngx_stream_limit_conn_module.html#limit_conn_zone
[n-limit-conn-log-level]: https://nginx.org/en/docs/stream/ngx_stream_limit_conn_module.html#limit_conn_log_level
[n-limit-conn-dry-run]: https://nginx.org/en/docs/stream/ngx_stream_limit_conn_module.html#limit_conn_dry_run
[n-log-format]: https://nginx.org/en/docs/stream/ngx_stream_log_module.html#log_format
[n-open-log-file-cache]: https://nginx.org/en/docs/stream/ngx_stream_log_module.html#open_log_file_cache
[n-map-hash-bucket-size]: https://nginx.org/en/docs/stream/ngx_stream_map_module.html#map_hash_bucket_size
[n-map-hash-max-size]: https://nginx.org/en/docs/stream/ngx_stream_map_module.html#map_hash_max_size
[n-error-log]: https://nginx.org/en/docs/ngx_core_module.html#error_log
[h-bind]: https://docs.haproxy.org/3.4/configuration.html#4.2-bind
[h-server]: https://docs.haproxy.org/3.4/configuration.html#4.2-server
[h-accept-proxy]: https://docs.haproxy.org/3.4/configuration.html#5.1-accept-proxy
[h-default-backend]: https://docs.haproxy.org/3.4/configuration.html#4.2-default_backend
[h-use-backend]: https://docs.haproxy.org/3.4/configuration.html#4.2-use_backend
[h-weight]: https://docs.haproxy.org/3.4/configuration.html#5.2-weight
[h-backup]: https://docs.haproxy.org/3.4/configuration.html#5.2-backup
[h-server-maxconn]: https://docs.haproxy.org/3.4/configuration.html#5.2-maxconn
[h-fe-maxconn]: https://docs.haproxy.org/3.4/configuration.html#4.2-maxconn
[h-observe]: https://docs.haproxy.org/3.4/configuration.html#5.2-observe
[h-resolvers]: https://docs.haproxy.org/3.4/configuration.html#5.2-resolvers
[h-balance]: https://docs.haproxy.org/3.4/configuration.html#4.2-balance
[h-hash-type]: https://docs.haproxy.org/3.4/configuration.html#4.2-hash-type
[h-tcp-check]: https://docs.haproxy.org/3.4/configuration.html#4.2-option%20tcp-check
[h-tcp-check-send]: https://docs.haproxy.org/3.4/configuration.html#4.2-tcp-check%20send
[h-tcp-check-expect]: https://docs.haproxy.org/3.4/configuration.html#4.2-tcp-check%20expect
[h-t-connect]: https://docs.haproxy.org/3.4/configuration.html#4.2-timeout%20connect
[h-t-client]: https://docs.haproxy.org/3.4/configuration.html#4.2-timeout%20client
[h-t-server]: https://docs.haproxy.org/3.4/configuration.html#4.2-timeout%20server
[h-t-tunnel]: https://docs.haproxy.org/3.4/configuration.html#4.2-timeout%20tunnel
[h-t-client-fin]: https://docs.haproxy.org/3.4/configuration.html#4.2-timeout%20client-fin
[h-retries]: https://docs.haproxy.org/3.4/configuration.html#4.2-retries
[h-redispatch]: https://docs.haproxy.org/3.4/configuration.html#4.2-option%20redispatch
[h-srvtcpka]: https://docs.haproxy.org/3.4/configuration.html#4.2-option%20srvtcpka
[h-on-marked-down]: https://docs.haproxy.org/3.4/configuration.html#5.2-on-marked-down
[h-send-proxy]: https://docs.haproxy.org/3.4/configuration.html#5.2-send-proxy
[h-send-proxy-v2]: https://docs.haproxy.org/3.4/configuration.html#5.2-send-proxy-v2
[h-source]: https://docs.haproxy.org/3.4/configuration.html#4.2-source
[h-bwlim]: https://docs.haproxy.org/3.4/configuration.html#9.7
[h-bufsize]: https://docs.haproxy.org/3.4/configuration.html#3.2-tune.bufsize
[h-inspect-delay]: https://docs.haproxy.org/3.4/configuration.html#4.2-tcp-request%20inspect-delay
[h-ssl-sni]: https://docs.haproxy.org/3.4/configuration.html#7.3.5-req.ssl_sni
[h-ssl-alpn]: https://docs.haproxy.org/3.4/configuration.html#7.3.5-req.ssl_alpn
[h-req-payload]: https://docs.haproxy.org/3.4/configuration.html#7.3.5-req.payload
[h-req-proto-http]: https://docs.haproxy.org/3.4/configuration.html#7.3.5-req.proto_http
[h-ssl-hello-type]: https://docs.haproxy.org/3.4/configuration.html#7.3.5-req.ssl_hello_type
[h-bind-ssl]: https://docs.haproxy.org/3.4/configuration.html#5.1-ssl
[h-bind-crt]: https://docs.haproxy.org/3.4/configuration.html#5.1-crt
[h-bind-verify]: https://docs.haproxy.org/3.4/configuration.html#5.1-verify
[h-bind-ca-file]: https://docs.haproxy.org/3.4/configuration.html#5.1-ca-file
[h-srv-ssl]: https://docs.haproxy.org/3.4/configuration.html#5.2-ssl
[h-srv-verify]: https://docs.haproxy.org/3.4/configuration.html#5.2-verify
[h-srv-ca-file]: https://docs.haproxy.org/3.4/configuration.html#5.2-ca-file
[h-srv-sni]: https://docs.haproxy.org/3.4/configuration.html#5.2-sni
[h-srv-crt]: https://docs.haproxy.org/3.4/configuration.html#5.2-crt
[h-tcp-req-conn]: https://docs.haproxy.org/3.4/configuration.html#4.2-tcp-request%20connection
[h-src-conn-cur]: https://docs.haproxy.org/3.4/configuration.html#7.3.3-src_conn_cur
[h-src-conn-rate]: https://docs.haproxy.org/3.4/configuration.html#7.3.3-src_conn_rate
[h-rate-limit]: https://docs.haproxy.org/3.4/configuration.html#4.2-rate-limit%20sessions
[h-tcplog]: https://docs.haproxy.org/3.4/configuration.html#4.2-option%20tcplog
[hx-udp]: https://www.haproxy.com/solutions/udp-load-balancing
[hx-udp-ref]: https://www.haproxy.com/documentation/haproxy-enterprise/enterprise-modules/udp-load-balancing/reference/
[e-connect]: https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/cluster/v3/cluster.proto#envoy-v3-api-field-config-cluster-v3-cluster-connect-timeout
[e-idle]: https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/tcp_proxy/v3/tcp_proxy.proto#envoy-v3-api-field-extensions-filters-network-tcp-proxy-v3-tcpproxy-idle-timeout
[e-attempts]: https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/tcp_proxy/v3/tcp_proxy.proto#envoy-v3-api-field-extensions-filters-network-tcp-proxy-v3-tcpproxy-max-connect-attempts
[e-duration]: https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/tcp_proxy/v3/tcp_proxy.proto#envoy-v3-api-field-extensions-filters-network-tcp-proxy-v3-tcpproxy-max-downstream-connection-duration
[e-lf-timeout]: https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/listener/v3/listener.proto#envoy-v3-api-field-config-listener-v3-listener-listener-filters-timeout
[e-tls-inspector]: https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/listener_filters/tls_inspector
[e-udp-idle]: https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/udp/udp_proxy/v3/udp_proxy.proto#envoy-v3-api-field-extensions-filters-udp-udp-proxy-v3-udpproxyconfig-idle-timeout
[t-dial]: https://doc.traefik.io/traefik/reference/routing-configuration/tcp/serverstransport/#opt-serverstransport-dialTimeout
[t-keepalive]: https://doc.traefik.io/traefik/reference/routing-configuration/tcp/serverstransport/#opt-serverstransport-dialKeepAlive
[t-entry]: https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/
[t-udp]: https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/#opt-udp-timeout
[c-servers]: https://github.com/mholt/caddy-l4/blob/master/docs/servers.md

---

## The fields, per protocol and TLS mode

Each field's type, range and default is in `lorica-api/openapi.yaml`
(`StreamResponse`, `StreamUdpSettings`, `StreamMatchRule`,
`StreamTlsTerminate`, `StreamUpstreamTls`); the constants are on `Stream`
and `UdpSettings`, or at module level, in `lorica-config/src/models/stream.rs`. Which protocol
takes which TCP-engine field, and why a UDP stream must leave the others
at their default, is decided in one place, `TCP_ENGINE_FIELDS` in the
same file: a UDP stream sending a non-default value of a TCP-only field
is refused with `422` naming the field and the reason.

"Per node" means counted across the node's workers: a stream placed on
three nodes admits up to the value on each. "Per worker" means each
worker process counts on its own.

### General

| Field | Applies to | Scope | Notes |
|---|---|---|---|
| `name` | both | fleet | Unique, the `node_selector` alphabet, up to `STREAM_NAME_MAX_LEN`. Logs, metrics and errors name the stream by it. |
| `group_name` | both | | Classification label, under the route rule: ASCII lowercase letters, digits, `-` and `_`, at most `GROUP_NAME_MAX_LEN` bytes (`lorica_config::validation::route`). |
| `protocol` | both | | `tcp` or `udp`. |
| `enabled` | both | | Disabled: replicated, bound nowhere, ports kept. |
| `listen_address`, `port_first`, `port_last` | both | per node | See [Concepts](#concepts). |
| `node_selector` | both | fleet | Empty is fleet-wide, the control plane included; a non-empty selector is never bound on the control plane. |
| `backend_ids`, `backup_backend_ids` | both | | Empty on a stream whose `tls_mode` is not `none`, whose links are per rule. |
| `backend_max_active` | both | per node | The cap of each capped link (nginx `max_conns`); HTTP routes sharing the backend do not count against it. Range `Stream::MAX_ACTIVE_RANGE`. |
| `transfer_on_upgrade` | both | | On by default (since 1.12.0). Off, a hot upgrade drains the stream's connections or sessions instead of handing them to the new binary ([A hot upgrade](#a-hot-upgrade)). Accepted on every stream; it changes nothing on one that drains on upgrade, nor while the node's `stream_transfer_on_upgrade` is off. |

### The engine (Story 12.3)

| Field | Applies to | Scope | Default and range |
|---|---|---|---|
| `load_balancing` | both (`peak_ewma` TCP only) | per worker for `least_conn`, `p2c`, `peak_ewma` | `round_robin` |
| `connect_timeout_ms` | TCP | per attempt | `DEFAULT_CONNECT_TIMEOUT_MS`, `CONNECT_TIMEOUT_MS_RANGE` |
| `idle_timeout_s` | both | per connection or session | TCP: `DEFAULT_TCP_IDLE_TIMEOUT_S`, `TCP_IDLE_TIMEOUT_S_RANGE`; UDP: `DEFAULT_UDP_IDLE_TIMEOUT_S`, `UDP_IDLE_TIMEOUT_S_RANGE` |
| `total_timeout_s` | both | per connection or session | off; `TOTAL_TIMEOUT_S_RANGE` |
| `max_connect_attempts` | TCP | per connection | `DEFAULT_MAX_CONNECT_ATTEMPTS`, `MAX_CONNECT_ATTEMPTS_RANGE` |
| `backend_keepalive`, `backend_keepalive_idle_s` | TCP | per backend socket | on; `DEFAULT_BACKEND_KEEPALIVE_IDLE_S`, `BACKEND_KEEPALIVE_IDLE_S_RANGE` |
| `close_on_backend_down` | both (UDP since 1.12.0) | | off; on a port range, every linked backend needs an enabled check (`422` otherwise) |
| `proxy_protocol_send` | both (`v1` TCP only) | | `off`; the [HTTPS hairpin](#the-https-hairpin) backend gets `v2` whatever it says |
| `proxy_protocol_accept`, `proxy_protocol_trusted_cidrs` | TCP only, for good | | off; at most `PROXY_PROTOCOL_TRUSTED_CIDRS_MAX` entries |
| `source_addresses` | both | per attempt (TCP), per session (UDP) | empty; at most `SOURCE_ADDRESSES_MAX` |
| `transparent` | TCP only | per connection | off; exclusive with `source_addresses` (`422`) |
| `allow_local_backend` | both | | off |
| `upload_rate_bps`, `download_rate_bps` | TCP | per connection | off; `RATE_BPS_RANGE` |
| `max_connections` | TCP | per node | `DEFAULT_MAX_CONNECTIONS`, `MAX_CONNECTIONS_RANGE` |
| `source_max_connections` | TCP | per node, per source | off (bounded by `max_connections`); `SOURCE_MAX_CONNECTIONS_RANGE` |
| `max_pending_connections` | TCP | per node | `DEFAULT_MAX_PENDING_CONNECTIONS`, `MAX_PENDING_CONNECTIONS_RANGE` |

### Source controls (Story 12.6), both protocols

| Field | Scope | Default and range |
|---|---|---|
| `source_allow_cidrs`, `source_deny_cidrs` | per stream | empty; at most `SOURCE_CIDRS_MAX` each, no `/0` |
| `geoip` | per stream | none |
| `source_open_rate`, `open_rate` | per node | off; `OPEN_RATE_RANGE`, one second of burst |

### UDP (Story 12.5), the `udp` object

Present on every UDP stream and `null` on every TCP stream. Defaults and
ranges are the `DEFAULT_*` and `*_RANGE` constants of `UdpSettings`.

| Field | Scope | What it bounds |
|---|---|---|
| `max_sessions` | per node, exact | The stream's share of the node's session ceiling. |
| `source_session_cap` | per node, per source key | `null` means `DEFAULT_SOURCE_SESSION_CAP`; see [the listen-address rule](#the-listen-address-rule). |
| `requests_per_session` | per session | Client datagrams before the session is retired; `null` for no bound. |
| `responses_per_request` | per session | Backend datagrams forwarded per client datagram; 0 for one-way protocols. |
| `response_bytes_ratio` | per session | Response bytes forwarded per request byte. |
| `unbounded_responses` | | Lifts the two response bounds; a permanent badge. |
| `source_datagram_rate`, `source_byte_rate` | per node, per source key | Client datagrams and bytes per second, one second of burst. |
| `max_datagram_bytes` | both directions | Larger datagrams are dropped and counted. |

### TLS (Story 12.4), TCP only

| Field | `none` | `passthrough` | `terminate` | `detect` (since 1.12.0) |
|---|---|---|---|---|
| `tls_mode` | default | | | |
| `match_rules` | refused | at least one, `tls` and `no_sni` kinds only | same | at least one, any kind, each protocol kind in one rule at most |
| `no_sni_acknowledged` | refused | required with a `no_sni` rule and no source allowlist, accepted with any `no_sni` rule, refused without one | same | same |
| `silent_client_acknowledged` | refused | refused | refused | required with a `silent_client` rule and no source allowlist, accepted with any `silent_client` rule, refused without one |
| `clienthello_timeout_ms` | refused | optional, `CLIENTHELLO_TIMEOUT_MS_RANGE`, default `DEFAULT_CLIENTHELLO_TIMEOUT_MS` | same | same, the one deadline of detection |
| `tls_terminate` | refused | refused | required | refused |
| `upstream_tls` | optional (origination) | refused | optional (re-encryption) | refused |
| `drains_on_upgrade` | read-only: true when `upstream_tls` is set | false | true | false |

A field the chosen mode does not take is refused with `422` naming the
field and the mode, never ignored, and so is a matcher kind the mode
does not take (`StreamTlsMode::accepts_matcher`). A UDP stream refuses
every TLS field, `detect` included: there is no DTLS, and no detection
on UDP.

---

## Listeners and binding

Creating or enabling a stream binds its ports on the nodes that hold it,
on the running process, without a restart; deleting or disabling it
releases them. The supervisor binds, so ports below 1024 work under the
packaged unit (its ambient `CAP_NET_BIND_SERVICE` is never dropped), and
hands the sockets to its workers over a per-worker control channel. A TCP
port is one socket shared by every worker; a UDP port is one socket per
worker in a `SO_REUSEPORT` group, so the kernel keeps a client on one
worker. The same holds in single-process mode.

A range binds all its ports or none: if one fails, the ports already
bound are closed and the failing port is reported.

**Bind states** (`StreamBindState` and, per node, `StreamNodeState` in `openapi.yaml`, `BindStateKind`
in `lorica-stream/src/state.rs`, per stream and per node):

| State | Meaning |
|---|---|
| `pending` | Wanted here, not bound yet. |
| `bound` | The node holds the sockets; `workers_serving` of `workers` acknowledged them. |
| `failed` | The last attempt failed, with `kind`, the OS error's text, the port and `since`. |
| `unknown` | Per-node views on a control plane only: the node has not reported, drifts from the control plane's configuration, or its list was cut. |

`bind` is `null` on a node that does not bind the stream.

The failure kinds are `StreamBindFailureKind` in `openapi.yaml`
(`BindFailureKind` in `lorica-worker/src/stream_sockets.rs`). A port
held by another process (`address_in_use`) or an address not on the node
(`address_not_available`) is retried every
`STREAM_BIND_RETRY_INTERVAL` (`lorica/src/startup/stream_plane/mod.rs`,
10 s in 1.12.0); every other kind waits for the next configuration
change (`retryable` in `lorica/src/startup/stream_plane/bind.rs`).
`transparent_capability` (since 1.12.0) is a `transparent` stream on a
node whose processes may not set `IP_TRANSPARENT`; only a restart with
the capability clears it (see
[Transparent proxying](#transparent-proxying)). `hairpin_untrusted`
(since 1.12.0) is a stream whose backend is this node's HTTPS listener
while that listener does not trust PROXY headers from loopback; the
next configuration change judges it again (see
[The HTTPS hairpin](#the-https-hairpin)). A failed bind is a
configuration error, not a crash: every other listener keeps serving. It
is reported on the stream in the API and the dashboard (a "failed bind"
badge naming each node), in the audit chain (`stream.bind_failed`, once
per entry into `failed`) and as a `stream_bind_failed` notification, once
per failure, never per retry. Every bind and release is audited per node
(`stream.bind`, `stream.release` with its cause), and the enrollment
preview lists the ports a node will open.

Where to read the state: `bind` on every stream read (this node), `GET
/api/v1/streams/status` (every stream; on a control plane, per active
node), the fleet view's `stream_plane`, and `lorica_stream_listener_up`.

---

## The fd budget

Every stream connection and session holds file descriptors, and a
process has a fixed number of them (`RLIMIT_NOFILE`, `LimitNOFILE=65536`
in the packaged unit). The stream plane works inside a budget that can
never eat into what HTTP needs. From the process's soft limit `L`
(`lorica-stream/src/budget.rs`):

- `B` = `BASE_RESERVE`: the process's own plumbing;
- `H` = `L / 2`: the **HTTP reserve**, never usable by streams;
- `S` = `L - B - H`: the stream budget of one process.

At the packaged limit, `S` is 31,744 (a test,
`packaged_limit_gives_the_documented_figures`, holds the figure).

These constraints hold for the streams a node binds:

1. Their listening sockets (one per port) stay within the
   `stream_listen_socket_cap` setting (per node; default and maximum are
   `GlobalSettings::DEFAULT_STREAM_LISTEN_SOCKET_CAP` and
   `STREAM_LISTEN_SOCKET_CAP_MAX`).
2. In **any one worker**, listening sockets plus what each stream may
   hold at its cap stay within `S`. Caps are per node, so the worst case
   puts every connection on one worker, and that is what is counted: a
   TCP connection holds two fds (`TCP_FDS_PER_CONNECTION`), a UDP
   session one (`UDP_FDS_PER_SESSION`, its connected upstream socket).
3. In the **supervisor**, which keeps one socket per TCP port, one per
   worker per UDP port and one shared-memory region per stream, TCP and
   UDP alike, `TCP ports + UDP ports x workers + streams` stays within
   `S`.
4. Per **source pool**, the UDP sessions leaving from it stay within
   `U`, the usable ephemeral ports of one source address (see below).
   TCP connections do not count here.

A stream write that would break one is refused with `422`,
`error.code` `stream_fd_budget`, the message naming the node and the
constraint (`listen_socket_cap`, `worker_fds`, `supervisor_fds`,
`source_ports`). On a control plane every targeted node is checked from
the fd limit, worker count and usable ports its heartbeat reported; a
targeted node that has not reported is named in the answer's `warnings`
and refuses at bind (`fd_budget` or `source_ports`) if the stream does not
fit. A write that only lowers the demand always passes, even on a node
already over its budget.

### The budget view

`GET /api/v1/streams/budget` (Operator and above; the dashboard's System
page shows it as the stream budget panel) answers, per node: `fd_limit`,
`base_reserve`, `http_reserve`, `stream_budget`, the worker count, the
listening sockets used against the cap, what one worker and the
supervisor commit, and each stream's share: its listening sockets, its
`ceiling` (`max_connections` or `udp.max_sessions`), the fds per unit and
the fds it commits. On a control plane it lists the control plane, then
every reporting enrolled node by name. This is where the contention
between streams shows before it shows as refused sessions.

### The UDP session ceiling, and several UDP streams on one node

Each UDP session holds one connected upstream socket, hence one fd and
one ephemeral source port. The node's **session ceiling** is the smaller
of what `S` leaves after every other commitment and `U` times the number
of source pools, reported as `session_ceiling` with
`session_ceiling_bound_by` (`fd_budget` or `source_ports`).

`U` is the size of `net.ipv4.ip_local_port_range` (which governs IPv6
too), less the ports of `net.ipv4.ip_local_reserved_ports` inside it,
less `EPHEMERAL_PORT_MARGIN` left to the host's own clients
(`usable_udp_source_ports` in `lorica-worker/src/stream_sockets.rs`). It
is read at every reconcile, so a sysctl change is seen without a
restart. At the kernel's default range, `U` is 27,208.

Several UDP streams share that ceiling. **Each stream's share is its own
`udp.max_sessions`**, never "an equal part": a share that moved when
another stream was added would change streams nobody edited. The shares
cannot add up past the ceiling, because constraints 2 and 4 refuse the
write that would. The budget view's `udp_sessions_committed`,
`source_pools` (the `default` pool for UDP streams without
`source_addresses`, then one per address, each with `committed` and
`usable`) and per-stream `ceiling` show the split.

**Six default UDP streams fit at the packaged `LimitNOFILE`; the seventh
is refused.** With the default `max_sessions`, six streams commit 24,576
sessions of the default pool's 27,208 ports; a seventh would need 28,672
and is refused on `source_ports`, although its fds alone would still fit
in `S`. The arithmetic is a test,
`six_default_udp_streams_fit_and_the_seventh_breaks_the_source_ports` in
`lorica-stream/src/budget.rs`. Giving the seventh two
`source_addresses` puts its sessions in two pools of their own and it
fits (`a_seventh_stream_with_two_source_addresses_fits_in_their_pools`).

A node whose range is narrowed or whose fd limit is lowered under bound
streams does not unbind them: the view flags it `over_ceiling`, and every
write that raises the demand is refused until it fits again.

### Raising capacity

For high session or connection counts there are three levers. The
drop-in and the sysctl file are in the hardening guide,
[Stream capacity: descriptors and source ports](security/hardening-guide.md#stream-capacity-descriptors-and-source-ports).

1. **Raise `LimitNOFILE`.** It grows `S` and the HTTP reserve together,
   since `H` is half the limit. The limit is read at start, so it takes
   a restart; a hot upgrade inherits the old process's limit.
2. **Widen `net.ipv4.ip_local_port_range`**, or reserve fewer ports in
   `ip_local_reserved_ports`. It grows `U` for every pool and applies
   without a restart.
3. **Add `source_addresses`** to the UDP streams that need more than one
   address's ports: each address is a pool of its own, and a stream's
   sessions spread evenly over its addresses. The addresses must be
   assigned to the node's interfaces.

Raising `max_connections` or `udp.max_sessions` past what these allow is
refused, with the constraint named, rather than failing later at accept.

---

## TCP streams

### The life of a connection

One task per accepted connection, in five phases
(`lorica-stream/src/tcp/engine.rs`):

1. **Admit.** The peer address is canonicalised (a dual-stack `::`
   listener reports IPv4 clients as IPv4-mapped), then judged by the
   filters, rates and caps of [Protecting a stream](#protecting-a-stream),
   before a byte is read.
2. **Pre-forwarding reads**, each bounded in bytes and time and counted
   from accept: a trusted peer's PROXY header, then on a TLS stream the
   ClientHello, or on a `detect` stream the client's first bytes. Bytes read past what a step needs are kept and replayed
   to the backend first, unchanged. On a terminating stream this phase
   ends with the TLS handshake, and the bytes it read go to the TLS
   layer, not to the backend.
3. **Connect.** The candidates are resolved, one is chosen, then
   checked (local address, source family, circuit breaker), the source
   address bound, then connected within `connect_timeout_ms`. Then `TCP_NODELAY` and keepalive
   are set, the PROXY header is written to the backend, then upstream TLS
   when set, then the replayed bytes.
4. **Forward** until both directions are closed, a timer fires, or a
   drain closes the connection.
5. **End.** One end reason, one access-log row, the counters.

A drain (`config_removed`, `node_shutdown`, `drained_by_upgrade`) can end
a connection in any of phases 2 to 4. Lorica closes with a FIN on both
sides (`shutdown`), never a reset.

### Balancing

`load_balancing` takes the algorithms routes use, as they behave for
routes:

- `round_robin` (weighted) and `consistent_hash` (weighted, on the
  client address, `lorica-ketama`) honour the backends' `weight`, as
  `p2c` does (below); `random`, `least_conn` and `peak_ewma` ignore
  it. A stream hashes over resolved `ip:port`, so a
  backend given as a host name takes part.
- `random` is uniform.
- `least_conn` counts open connections, and `peak_ewma` is fed backend
  connect latency; **both are counted per worker process**, not per
  node.
- `p2c` (weighted power of two choices, since 1.12.0, nginx's `random
  two least_conn`, HAProxy's `balance random(2)`) draws two distinct
  candidates, each with a probability proportional to its `weight`,
  and keeps the one with fewer open connections, the first draw on a
  tie; a single candidate is chosen as is. Like `least_conn` it reads
  the worker's own connection counts, so it too is **per worker
  process**. Both draws come from the one seed a selection carries
  (`power_of_two_choices` in `lorica/src/proxy_wiring/lb.rs`, shared
  with HTTP routes). `p2c` serves UDP streams too, a session counting
  as a connection.

A connection is counted from the moment its backend connect succeeds,
so connects still in flight are not counted by `least_conn` or `p2c`:
a burst of new connections arriving faster than backends accept them
is spread on the counts of the established ones.

A candidate is a linked backend whose health is not `down`, whose
lifecycle is `normal` (not `closing` or `closed`), whose name resolves, whose
address is not refused as local, and that this connection has not tried
yet; `degraded` and not-yet-probed backends are candidates. On a TLS
stream the choice is made among the matched rule's backends.

**Backups** are candidates only when no primary is.

### Passive failure detection and retries

The circuit breaker HTTP routes use (`CircuitBreaker`,
`lorica/src/proxy_wiring/lb.rs`) watches each (stream, backend) pair,
with the same thresholds, coordinated across workers. A refused,
unreachable, reset or timed-out connect counts against it; a refusal
Lorica makes itself (a local address, a name that does not resolve, a
source address that cannot be bound) does not. While the breaker is
open the backend is skipped (`lorica_stream_breaker_denied_total`).
Active health checks feed the same backend state as for routes
([Active health checks](#active-health-checks)); a confirmed health
change reaches every worker's table at once.

**No supervisor round trip on a connect, except to arbitrate a probe.**
With workers, the breaker's state machine lives in the supervisor, and
it publishes the state of every stream circuit in the shared memory
the workers map. A worker reads it at each connect attempt: a closed
circuit admits and an open one inside its cooldown refuses, the same
refusal as before, without asking the supervisor. Only an open circuit
past its cooldown, or a half-open one, is asked about, so the supervisor
still grants exactly one probe whichever worker asks first. A circuit
the supervisor opens is refused by every worker from the next attempt
on: the supervisor publishes before it answers the failing worker, and
the only window in which a worker can still admit is between the
supervisor's state change and its publish, both under one lock,
sub-microsecond. There is no cache to expire. A circuit a probe closes
is admitted locally again once that probe's success report reaches the
supervisor; success reports are sent without waiting for an answer, so
for that instant the circuit reads half-open and connects ask, as they
did. A worker sends at most one other success report per circuit every
100 ms (`STREAM_SUCCESS_REPORT_WINDOW`): the first at once, the rest of
the window as one report when it ends, or before a failure of the same
circuit, which then follows it. The registry reads a run of successes
as one, so each worker's outcomes count as before; what can move, by at
most the window, is where a held success falls among other workers'
reports. A held success is dropped once the circuit has left closed:
its connection was admitted before the circuit opened, and only a
probe's success, never held, closes an open circuit. HTTP routes still
ask the supervisor on every request; since 1.11.0 they coalesce their
success reports the same way, and no request waits for its report. A single
process has its breaker in-process and has nothing to publish
([worker shared state](architecture/worker-shared-state.md), § 7 WPAR-3).

**On a range stream, one breaker covers every port of a backend.** The
breaker is keyed by the stream and the backend as configured, and a
range stream's backends carry no port, so the failures of all its ports
count against one circuit, as a route's do across paths (HAProxy's
`observe layer4` also judges a server, not a port). The blast radius:
a backend whose service is down on one port of the range opens the
circuit for every port, so the healthy ports of that backend are
skipped too while it is open. A half-open probe then lands on whichever
port the next connection asks for; a healthy port closes the circuit
and the dead port opens it again, so the backend flaps for as long as
that port stays down. Keep the ports of a range served by the same
process on each backend, or split a port whose service can fail on its
own into a stream of its own. Keying per port would grow the
supervisor's breaker registry, which never prunes, by one entry per
port and backend (Story 12.3 D-g).

A failed connect moves to another backend at once, up to
`max_connect_attempts` attempts in all, each to a backend not yet tried.
A connection is **never retried once a byte has flowed**: the client's
first bytes wait in the kernel's receive buffer until a backend is
connected, which is what makes a retry safe. The connection ends
`no_healthy_backend` when no attempt could be made, `refused`
(`backend_cap`) when no attempt could be made and a link's
`max_active` cap was among the reasons, `connect_failed` when every
attempt failed. A client waits about `max_connect_attempts x
connect_timeout_ms` before that, plus the on-demand resolution of a
name never resolved before.

### Active health checks

A stream's backends carry the active checks of [health
checks](health-checks.md), with one health state per backend shared by
every route and stream that links it. The check's kind follows the
stream's protocol, and a write that mismatches them is refused (`422`,
naming the stream and the backend) while checks are enabled:

- a backend of a **TCP stream** takes any kind but the UDP ones,
  usually `tcp_connect`, a TCP template or a TCP send/expect check;
- a backend of a **UDP stream** (since 1.12.0) takes `udp_template` (a
  template of the release's UDP catalogue, such as `dns`) or
  `udp_send_expect` (a datagram of the operator's own and the answers
  that count, any datagram back when none is listed). Templates are
  offered, never applied: a UDP backend has no check until an operator
  picks one, and the dashboard suggests the template that matches a
  stream port it knows.

**How a UDP backend is found down.** A probe sends one datagram from a
connected UDP socket and waits for an answer within the check's
`timeout_ms`; `HEALTH_FLIP_THRESHOLD` (`lorica/src/health.rs`) failed
probes in a row, at the backend's `health_check_interval_s`, mark it
down. A failed UDP probe reports one of the reasons TCP probes use
(`ProbeFailure` in `lorica/src/health.rs`, whose doc comments say what
each means for a UDP check), which the metric
`lorica_backend_health_probe_failures_total` and the "backend marked
down by its health check" log line carry. The ones a UDP backend
causes:

- `connect_failed`: the backend's host answered with an ICMP port
  unreachable, which fails the probe at once, or the address resolved
  to nothing usable;
- `connect_timeout`: resolving the address did not complete before the
  deadline;
- `send_failed`: the kernel refused the datagram;
- `read_failed`: another ICMP error came back, a host or network
  unreachable;
- `response_timeout`: nothing came back before the deadline, the case of
  a paused or hung service that sends no ICMP, which the circuit breaker
  never sees ([Sessions](#sessions));
- `no_match`: datagrams came back and none matched what the check
  expects.

The log line names the address probed (`probed=`, since 1.12.0) beside
the backend's address, since the two differ when a check port is set.

**Probes run in the health loop, not in the stream engine.** They leave
the supervisor (or the single process) from the node's own address,
whatever the stream's `source_addresses` say; they send no PROXY header
whatever `proxy_protocol_send` says; and the engine's connect-time
check of [local backends](#local-backends) does not run on them. A
probe is not a stream connection: it counts against no cap and writes
no access-log row.

**The check port.** `health_check_port` on a backend (since 1.12.0)
moves every probe of it, whatever the kind, to the host of its address
on that port, while traffic keeps its own port. It is the only way to
check a **portless backend of a port-range stream**: Lorica never picks
a port for it, and a portless backend with checks enabled and no check
port is refused (`422`). The check then proves one port for the whole
range, as one circuit breaker covers every port of such a backend. On a
local backend, the check port is held to rule B like a traffic port
([Local backends](#local-backends)). A token with `backends:write` and
the MCP config tier may set it: a port is not a payload.

### Timeouts and keepalive

- `connect_timeout_ms` bounds each attempt (on a stream with upstream
  TLS, the TCP connect and the handshake together).
- `idle_timeout_s` closes a connection with no forwarded byte in either
  direction; it ends `idle_timeout`. One timer per connection is set to
  the last activity plus the timeout and set again when it finds the
  connection active since, so it fires at its value and an idle
  connection wakes once per idle window, with no timer set per read.
- `total_timeout_s`, off by default, runs from accept; it ends
  `total_timeout`.
- `backend_keepalive` sets TCP keepalive on the backend socket: the first
  probe after `backend_keepalive_idle_s` idle, then every
  `BACKEND_KEEPALIVE_INTERVAL`, `BACKEND_KEEPALIVE_PROBES` probes
  (`lorica-stream/src/tcp/connect.rs`). The reason it is on by default
  is under [Defaults compared](#defaults-compared).

**When a backend goes down**, it stops receiving new connections and
established ones are left alone, unless the stream sets
`close_on_backend_down` (HAProxy's `on-marked-down shutdown-sessions`):
then the connections it serves, or on a UDP stream its sessions, end at
once with `backend_down`. The setting is read from the snapshot each
connection was accepted with. "Goes down" means marked down by an
active health check, so the setting acts only on backends that have
one ([Active health checks](#active-health-checks)). Since 1.12.0 a UDP
stream accepts it, its backends being checkable. A port-range stream
accepts it only while every backend it links has an enabled check,
which on a portless backend means a `health_check_port`: otherwise the
write is refused (`422`, naming the stream and the backend), and so is
a later write that disables the check of a backend the stream links. A
range stream 1.11.x saved with the setting and unchecked backends keeps
it after the upgrade: the replica apply and the import do not run this
rule, so it replicates and imports, and stays as inert as it was. The
next management write to that stream or to one of its backends is
refused until the setting is switched off or those backends carry a
check ([cluster](cluster.md), "From 1.11.x to 1.12.0").

### Forwarding, buffers and half-close

Each connection forwards through two fixed buffers of
`FORWARD_BUFFER_SIZE` (one per direction), allocated once and never
grown; the upload one is as large as the replayed preamble when that is
larger (up to `CLIENTHELLO_BUFFER` on a passthrough or `detect` stream). A direction reads only into an empty buffer, so a slow reader on
one side stops Lorica reading the other: the kernel's receive buffer
fills and TCP flow control pushes back on the sender. Memory per
connection is the two buffers, whatever the peers do. `TCP_NODELAY` is
on both sides, so interactive protocols (SSH, database
request/response) do not wait on Nagle.

A FIN from one side is forwarded as a FIN to the other, and the
opposite direction keeps flowing (nginx keeps `proxy_half_close` off by
default). The natural end is `client_close` when the client side ended
first, `backend_close` otherwise.

There is **no `splice(2)` or zero-copy** path in 1.12.0: a splice
pipeline needs a pipe per direction, six fds per connection instead of
two, which would divide what the fd budget admits by three, and the
parity reference, nginx `stream`, copies through userspace buffers too.

### PROXY protocol towards the backend

`proxy_protocol_send` (`off`, `v1`, `v2`) writes a PROXY header to the
backend after connect, before anything else: before the replayed bytes
and, on a stream with upstream TLS, in plaintext before the handshake.
It carries the client address (the one a trusted PROXY header carried,
when one was accepted) and the address the client connected to. When
the two are not of the same family, `v1` sends `PROXY UNKNOWN` and `v2`
an `AF_UNSPEC` header. The header is not counted in the byte counters.
One backend ignores the setting: the
[HTTPS hairpin](#the-https-hairpin) always receives a `v2` header,
while the stream's other backends follow `proxy_protocol_send`.

### PROXY protocol from a load balancer

`proxy_protocol_accept` makes a stream **require** a PROXY header (v1 or
v2, detected) from the peers in `proxy_protocol_trusted_cidrs`, which
must not be empty and refuses `/0`:

- a trusted peer must send a complete header within `MAX_HEADER_LEN`
  bytes and `HEADER_READ_TIMEOUT` of accept
  (`lorica-core/src/protocols/proxy_protocol.rs`), or the connection
  ends `proxy_header_invalid` before a backend is chosen (on a TLS
  stream whose `clienthello_timeout_ms` falls first,
  `clienthello_timeout`, and `detection_timeout` on a `detect` stream);
- a peer outside the list is a direct client. It is not made to wait
  for a header, but if its first bytes are a PROXY signature the
  connection ends `proxy_header_invalid` before any of its bytes reach
  the backend, so a client cannot claim another address (on a stream
  whose `tls_mode` is `none`, which reads nothing first, and for a
  client a `detect` stream's `silent_client` rule routed before it sent
  a byte, the backend connection is already open by then);
- there is no `optional` mode on streams in 1.12.0: a trusted peer that
  sends no header is refused;
- the address the header carries is the client for every source control
  of [Protecting a stream](#protecting-a-stream), the access log and the
  PROXY header sent on.

Outcomes are counted in `lorica_stream_proxy_header_total{outcome}`.
**PROXY accept is refused on UDP streams, for good**: a UDP source
address is spoofable, so "a trusted peer" means nothing there.

The HTTP and HTTPS listeners accept PROXY headers too, with their own
settings (`proxy_protocol_http`, `proxy_protocol_https`,
`proxy_protocol_trusted_cidrs`); see
[Client address from a PROXY header](security.md#client-address-from-a-proxy-header-v1110).

### Source addresses

`source_addresses` is nginx's `proxy_bind` as a list: backend
connections leave from these local addresses, in turn per attempt,
among those of the backend address's family. The addresses must be
assigned to the node's interfaces; empty lets the kernel choose. A TCP
connection binds with `IP_BIND_ADDRESS_NO_PORT`, so the kernel picks
the source port at connect time and can reuse it towards different
destinations: a source address runs out of ports per destination, not
overall.

A backend with no address of a matching family is skipped for the
connection, and an address the kernel refuses (`EADDRNOTAVAIL`, not on
this node) fails the attempt; both are counted in
`lorica_stream_candidates_skipped_total{reason}` and neither counts
against the breaker. A list that shares no family with an IP-literal
backend is refused at validation.

### Transparent proxying

`transparent` (since 1.12.0, off by default) is nginx's `proxy_bind
$remote_addr transparent` and HAProxy's `source 0.0.0.0 usesrc
client`: backend connections leave from the **client's own address**,
so the backend sees the client as its TCP peer.

- **The address** is the connection's client: the address a trusted
  peer's PROXY header carried when `proxy_protocol_accept` supplied one,
  the socket peer otherwise, an IPv4-mapped IPv6 address taken as the
  IPv4 address it maps. A PROXY `LOCAL` header, or one carrying no TCP
  addresses (a load balancer's health check), carries no client, and an
  unspecified, loopback, multicast, IPv4 broadcast or IPv6 link-local
  client is no address a connection can leave from (a link-local one
  needs an interface the record does not carry). A connection to a
  loopback backend cannot leave from the client either: the backend's
  answer to that address would never come back through loopback. Such a
  connection leaves from the node's own address instead of being
  refused, and is counted on
  `lorica_stream_transparent_fallback_total{stream_id}`. Any other
  address a trusted peer carries is used as is: that peer chooses the
  source address of the connection, within unicast.
- **The connect.** The backend socket sets `IP_TRANSPARENT`
  (`IPV6_TRANSPARENT` for an IPv6 client) and binds `(client, 0)` with
  `IP_BIND_ADDRESS_NO_PORT`, so the source port is the kernel's choice
  per destination, never the client's own port. A backend of the other
  family than the client is passed over for that connection
  (`lorica_stream_candidates_skipped_total{reason="source_family_mismatch"}`);
  a socket the kernel will not let set the option, or will not bind, fails the attempt
  (`reason="source_bind_failed"`), which the breaker does not count.
- **TCP only, and not with `source_addresses`.** A UDP stream refuses
  it (`422` naming the field): one source address per client would
  break the source-port budget UDP sessions are sized on. A stream
  setting both `transparent` and `source_addresses` is refused (`422`):
  the source is the client's. Switching a stream to UDP on an edit
  resets `transparent` to off with the other TCP-only fields.
- **The capability.** Setting `IP_TRANSPARENT` needs `CAP_NET_RAW` or
  `CAP_NET_ADMIN` (Linux 3.2 and later accept `CAP_NET_RAW`), which the
  packaged unit does not grant. The process that binds streams (the
  supervisor, or the single process with `--workers 0`) asks the kernel
  once, at start, by setting the option on a throwaway socket
  (`probe_transparent_capability` in
  `lorica-worker/src/stream_sockets.rs`); workers are started by it and
  hold what it holds. On a node without it, a transparent stream is
  `failed` with the kind `transparent_capability` before any bind, with
  the `stream.bind_failed` audit row and the `stream_bind_failed`
  notification, and every other stream and HTTP keep serving. A stream
  already bound that an edit turns transparent is released (a
  `stream.release` row with the cause `rebind`) and failed the same way
  on the same configuration pass, since the edit does not change its
  bind key. A hot upgrade inherits the capabilities of the process it
  replaces, so only a restart after the drop-in changes the answer. The
  drop-in is in the [hardening
  guide](security/hardening-guide.md#transparent-streams-the-capability-drop-in),
  with what the capability costs and how Lorica takes back the part of
  it no stream needs.
- **Routing, outside Lorica.** The backend answers the client's address,
  so its replies must come back through the node, and the node must
  deliver them to its own socket instead of forwarding them. Lorica
  configures neither. One way, on Linux: on each backend a route for the
  clients' addresses via the node, and on the node a policy rule that
  looks the backends' replies up in a table with a `local` default
  route (`ip rule add from <backend> lookup 100`, `ip route add local
  0.0.0.0/0 dev lo table 100`), which is what the L4 e2e scenario sets
  up. A backend that answers the client by another path breaks the
  connection.
- **What it widens.** The stream carries an orange "transparent"
  badge. Like every other stream field it is written from the management
  plane only; the automation and MCP reads return it.

### Local backends

A backend is **local** when it is a loopback, unspecified or link-local
address (in either family, IPv4-mapped included), `localhost` or a name
under `.localhost`, or, at connect time, an address of one of the
node's own interfaces (read again every `INTERFACE_REFRESH_INTERVAL`).
Two rules hold, at validation and again at every connect:

- **Rule A:** a local backend needs `allow_local_backend` on the stream
  (`422` otherwise). The flag carries a permanent "local backend" badge
  and no automation or MCP surface can set it. The same flag is needed
  for a cloud instance metadata address that link-local does not cover
  (`INSTANCE_METADATA_ADDRESSES` in `lorica-config/src/local_address.rs`:
  AWS's and Google Cloud's IPv6 services and Alibaba Cloud's
  `100.100.100.200`), at validation for a literal and at connect for a
  resolved name. These are exact addresses: the carrier-grade NAT and
  ULA ranges around them stay ordinary backends. The IPv4 service most
  clouds answer on, `169.254.169.254`, is link-local and so local
  already.
- **Rule B:** a local backend may never reach a reserved port of a node
  that binds the stream (management, HTTP, HTTPS, cluster, enrollment,
  automation) or a listen port of any stream that node binds, this one
  included, **flag or not** (`409`, `stream_local_backend`). This is
  also what keeps a stream from forwarding to itself. Since 1.12.0 the
  rule covers the backend's `health_check_port` too, when its checks
  are on, since every probe then reaches it on the same host; it is checked at validation only, since
  probes run in the health loop and not through the connect-time check.
  Since 1.12.0 one shape is let through: the HTTPS hairpin, below.

What validation cannot see, and the connect-time check catches: a host
name is not resolved at validation, and a control plane does not know a
follower's interface addresses. At connect, a destination the rules
refuse is never connected. A backend whose addresses are all refused is
skipped and counted
(`lorica_stream_candidates_skipped_total{reason="local_destination"}`).
**A host name that re-resolves to a local address** is excluded from
that stream only, never marked down in the backend's shared health
(routes keep using it); the move into that state logs one warning and
counts once in `lorica_stream_backend_dns_local_excluded_total`, and
re-arms once an allowed address appears. The exclusion is held per
stream and backend, but the counter's only label is `backend_id`: a
backend excluded from two streams counts two, under one series. A name
whose addresses are partly local keeps its other addresses, and the
refused ones are dropped without a count.

Forwarding loops through another node are not detected; they are
bounded by the caps of each stream.

### The HTTPS hairpin

Since 1.12.0 a TCP stream may forward to the node's own HTTPS listener,
so one port (443, typically) serves both a stream and Lorica's HTTPS
routes: the stream reads the client's first bytes, sends TLS clients to
the HTTPS listener over loopback with a PROXY v2 header, and the HTTPS
routes see the client's real address in it (their access log, WAF, rate
limits and bans). It is the one carve-out of rule B, and it holds only
in this shape (`is_https_hairpin` in `lorica-config/src/listen_ports.rs`):

- the stream is TCP and leaves from the node's own loopback: no
  `source_addresses`, not `transparent`. The connection must arrive from
  the loopback address the HTTPS listener is asked to trust, and a
  connection to `127.0.0.1` cannot leave from a client's or another
  interface's address;
- the backend's host is a loopback IP literal (`127.0.0.0/8`, `::1`,
  or the IPv4-mapped form). `localhost` is not the hairpin: what a name
  resolves to is the node's business, so it stays under rule B;
- the backend's port is the node's HTTPS listener port, and no other
  reserved port.

**The hairpin backend always receives a PROXY v2 header, whatever the
stream's `proxy_protocol_send`.** That setting keeps deciding for the
stream's other backends: with it `off`, a stock `sshd` beside the
hairpin on 443 receives no header, while the HTTPS listener still learns
the client's address. No connection reaches the HTTPS port without a
PROXY v2 header.

Rule A still applies: the stream needs `allow_local_backend`, as for any
loopback backend (`422` otherwise). A loopback backend on the HTTPS port
of a stream with `source_addresses` or `transparent` is no hairpin and
stays refused (`409`, `stream_local_backend`). **Health checks** carry
no PROXY header, so they never reach the HTTPS port: a hairpin backend
whose checks are on is probed on its `health_check_port` or, without
one, on its own port, and when that is the HTTPS port the backend is no
hairpin (`409`, `stream_local_backend`). Turn the backend's checks off
(the target is Lorica's own listener, whose health is the node's), or
point `health_check_port` at another port rule B permits. A stream
listening on the HTTPS port is still a port conflict. The hairpin works
on any TCP stream, but it is what
[protocol detection](#protocol-detection-on-a-shared-port) is for: a
`detect` stream with a `tls` rule to the hairpin and rules for the other
protocols that share the port.

**Step by step**, on every node that binds the stream:

1. **Move the HTTPS listener off the shared port.** It is the
   `--https-port` option (default `DEFAULT_HTTPS_PORT` in
   `lorica/src/cli.rs`), set in the unit's drop-in
   ([installation](installation.md)), and takes a restart. The check
   reads each node's own HTTPS port, so a node whose HTTPS listener is
   on another port than the one the backend names sees no hairpin there:
   keep the port the same on every node the stream targets.
2. **Make the HTTPS listener read PROXY headers from loopback.** In
   Settings, `proxy_protocol_https` to `optional` (or `required`) and the
   loopback address in `proxy_protocol_trusted_cidrs`. These settings are
   node-local and never replicated, so set them on each node. The address
   to trust is the one the connection arrives from, the loopback address
   of the backend's family whatever literal it names (`hairpin_source` in
   `lorica-stream/src/local.rs`): `127.0.0.1` for an IPv4 backend,
   `127.0.0.2` included, and `::1` for `[::1]`. What trusting loopback
   costs is in [security.md](security.md#client-address-from-a-proxy-header-v1110):
   any local process may then present any client address to that
   listener, so `optional` keeps local tools that send no header working
   as the loopback client they are.
3. **Create the stream** on the shared port, `tls_mode: detect`,
   `allow_local_backend: true`, no `source_addresses` and `transparent`
   off, with a backend `127.0.0.1:<HTTPS port>`, its health checks off,
   serving a `tls` rule that names the HTTPS hostnames (or a `no_sni`
   rule), and the other protocols' rules beside it. Leave
   `proxy_protocol_send` `off` unless those other backends read PROXY
   headers: the hairpin backend gets its v2 header either way.

**Each node checks the trust itself**, since the PROXY settings are its
own. At every bind pass, a stream linking a hairpin backend that this
node's HTTPS listener does not trust (its PROXY mode `off`, or the
loopback source outside its trust list,
`ProxyProtocolGate::trusts`) is held `failed` with the kind
`hairpin_untrusted` before any bind, its detail naming the backend and
the address to trust, with the `stream.bind_failed` audit row and the
`stream_bind_failed` notification; every other stream binds. The retry
tick does not clear it: the next configuration change, saving the PROXY
settings included, judges it again. A stream already bound when the
trust goes away keeps its port, and **every connect checks again**: the
hairpin destination is refused when this node's HTTPS listener does not
trust its source, the backend is excluded from that stream with one
warning naming the rule `hairpin_untrusted` (counted in
`lorica_stream_candidates_skipped_total{reason="local_destination"}`,
and once per exclusion in
`lorica_stream_backend_dns_local_excluded_total`), and a connection
with no other candidate ends `no_healthy_backend`. So no PROXY header is
sent to a listener that would not read it.

### DNS re-resolution

A backend given as a host name is resolved by each process, through
`/etc/resolv.conf` and the hosts file (`lorica-stream/src/resolver.rs`).
Other NSS sources (LDAP, mDNS, `systemd-resolved`'s own API) are not
consulted. A name is resolved again at its record's TTL, clamped between
`DNS_MIN_INTERVAL` and `DNS_MAX_INTERVAL`; a resolution is bounded by
`DNS_RESOLVE_TIMEOUT` when scheduled, and by the attempt's remaining
connect timeout when a connection resolves a name on demand. A failed
or empty answer keeps the last good
addresses and retries at the floor; the first failure and the recovery
each log one warning per backend, and every failure counts in
`lorica_stream_backend_dns_failures_total`. No notification is raised
for a DNS failure. An IP literal is never resolved.

### Bandwidth

`upload_rate_bps` (client to backend) and `download_rate_bps` (backend to
client) cap one connection's throughput in bytes per second, nginx's
`proxy_upload_rate` and `proxy_download_rate`. The PROXY header and the
replayed pre-forwarding bytes are not charged.

### The connection cap

`max_connections` is the most concurrent connections of the stream on
one node, counted across its workers; the next one is refused
(`connection_cap`). In the fd budget each one counts two fds in one
worker, since one worker may hold them all: at the packaged limit,
fifteen streams at the default `max_connections` fit a node and a
sixteenth is refused on `worker_fds`
(`the_default_cap_admits_fifteen_tcp_streams_at_the_packaged_limit` in
`lorica-api/src/stream_budget.rs`).

---

## TLS at layer 4

A TCP stream treats TLS by its `tls_mode`, and since
1.12.0 the mode `detect` routes TLS clients as `passthrough` does
beside other protocols (see
[Protocol detection on a shared port](#protocol-detection-on-a-shared-port)):

- **`none`**: bytes are forwarded as they come; nothing is read first.
  With `upstream_tls`, Lorica opens TLS towards the backend
  (origination).
- **`passthrough`**: Lorica reads the ClientHello to choose a rule, then
  forwards the ClientHello and everything after it, unchanged, to a
  backend that terminates TLS itself. Lorica holds no key.
- **`terminate`**: Lorica reads the ClientHello the same way, completes
  the handshake with a certificate of its own, and forwards plaintext,
  or re-encrypted with `upstream_tls`.

Which fields each mode takes is the table under
[The fields](#tls-story-124-tcp-only).

### Rules, and no default backend

A TLS stream routes by `match_rules`, each a name, a matcher, and the
backends serving it (`backend_ids`, `backup_backend_ids`,
`backend_max_active` per rule; a backend serves at most one rule of a
stream). The matchers below read a ClientHello, and they are the only kinds a
`passthrough` or `terminate` stream takes (the protocol kinds of a
`detect` stream are refused there with `422`):

- **`tls`**: a ClientHello naming one of `server_names`, exact or
  wildcard, optionally restricted to `alpn` protocols;
- **`no_sni`**: a ClientHello naming no server (see below).

For a ClientHello that names a server, the rules naming it exactly are
tried first, then the wildcard rules covering it, most specific first.
Within a level, a rule with `alpn` holds when the client offered one of
its protocols, the client's most preferred one winning, before a rule
with empty `alpn`; a level where no rule holds falls through to the next.
A ClientHello naming no server reaches only a `no_sni` rule. **When no
rule matches, the connection is closed before any byte is forwarded or
any handshake made** (`refused`, `no_match`): there is no default
backend, because a default backend is an allowlist bypass (D7). Two
rules a ClientHello could match alike are refused at write, so the
order of the rules never decides anything. A rule with no backend is
accepted; its clients end `no_healthy_backend`.

**Server names** are stored and matched in the canonical form routes use
(ASCII lowercase, no trailing dot), and the client's SNI is reduced to
it before matching. A wildcard `*.example.com` covers names at every
depth (`a.example.com`, `a.b.example.com`), as a route's does. An IP
address is refused as a server name: an SNI never carries one, and a
ClientHello whose SNI is an IPv4 literal is read as naming none; an
IPv6 literal is not a valid SNI and is refused `invalid_client_hello`.

### The "no SNI" matcher

Some TLS clients send no server name (a client dialling an IP address,
some embedded devices). Matching them would otherwise need a default
backend, so the PRD's D7 gives them an explicit matcher instead:

- a `no_sni` rule is set on purpose, carries a permanent "no SNI" badge,
  and every client it admits is counted
  (`lorica_stream_no_sni_matched_total`);
- a stream with a `no_sni` rule needs a source allowlist
  (`source_allow_cidrs`) or `no_sni_acknowledged: true`. A stream without
  such a rule refuses the acknowledgement;
- on a terminating stream, such a client is served the certificate whose
  IP address SAN is the address it dialled, as the HTTPS listener does
  since 1.10.5, so one of the stream's certificates must carry an IP
  address SAN (the listen address, when the stream listens on a
  specific one).

### Reading the ClientHello

The ClientHello is read by Lorica's own bounded parser
(`lorica-stream/src/tls/client_hello.rs`), not by a TLS stack, so a
passthrough stream imposes no TLS policy on traffic it does not
terminate, and the bytes reach the backend exactly as read. It reads the
server name, the offered ALPN protocols in the client's order, and
whether an Encrypted Client Hello extension is present; it reassembles a
ClientHello spread over several records.

- **Size:** at most `CLIENTHELLO_MAX_LEN` bytes of handshake message over
  at most `CLIENTHELLO_MAX_RECORDS` records, read into a fixed buffer of
  `CLIENTHELLO_BUFFER` bytes per pending connection. Anything malformed,
  oversized, not TLS, or with a duplicated extension is refused as soon
  as the bytes show it (`refused`, `invalid_client_hello`).
- **Time:** the ClientHello must be complete by
  `clienthello_timeout_ms` after accept (a trusted PROXY header read
  before it included), or the connection ends `clienthello_timeout`. On a
  terminating stream the handshake must complete by the same deadline
  (`refused`, `tls_handshake` otherwise).
- **Pending connections are capped**: a connection still reading its
  ClientHello counts against `max_pending_connections` and its source's
  share of it (see [Protecting a stream](#protecting-a-stream)), so slow
  or silent clients cannot hold the stream's slots.

**Server-first protocols** (SMTP, FTP, MySQL, an SSH server waiting for
the client) cannot share a TLS stream: Lorica waits for a ClientHello
that never comes, and the connection ends `clienthello_timeout`.
**STARTTLS-style openings are not TLS here**: a PostgreSQL client with
`sslmode=require` opens with an 8-byte SSLRequest, which is not a TLS
record, and is refused `invalid_client_hello`. PostgreSQL 17's direct
TLS (`sslnegotiation=direct`) sends a real ClientHello with ALPN
`postgresql` and is served by a rule. A `detect` stream serves both
cases: its `postgresql` matcher reads the SSLRequest, and its
`silent_client` matcher sends one server-first protocol to its backend
(see [Protocol detection on a shared port](#protocol-detection-on-a-shared-port)).

**Encrypted Client Hello (ECH).** With ECH the real server name is
encrypted, and the ClientHello Lorica reads carries the outer, public
name of the client-facing server. A stream routes on that outer name, in
passthrough as in termination; Lorica does not decrypt ECH. A
ClientHello carrying the extension is counted in
`lorica_stream_ech_offered_total`. A client that sends a "GREASE" ECH
extension still puts its real name in the outer SNI and routes normally.

### Termination

A terminating stream serves certificates Lorica already manages,
including ACME and AD CS ones:

- `tls_terminate.certificate_ids` lists the stored certificates the
  stream serves. They decide which private keys reach the stream's nodes
  (in a fleet, a stream entitles exactly the nodes it targets to those
  keys, as a route does for its certificate). The write is refused
  unless every exact server name of the stream's `tls` rules is served
  by one of them, and every wildcard name by a certificate carrying that
  wildcard; a certificate a stream names cannot be deleted (`409`).
- The handshake answers from the node's certificate resolver, so a
  renewal is served on the next handshake, with no stream change.
- A certificate serves one label under its wildcard, so a rule
  `*.example.com` routes `a.b.example.com` while no `*.example.com`
  certificate can serve it: that handshake fails (`refused`,
  `no_certificate`), and the write answers a warning.
- TLS 1.2 and 1.3, no 0-RTT (a replayable first flight to a backend
  that cannot know it was replayed), and the HTTPS listener's resumption:
  stateful, from rustls' in-process session cache, with no stateless
  tickets (a TLS 1.3 client receives tickets that only name an entry of
  that cache, which a restart empties). A resumed session keeps the
  client certificate verified at its first handshake, as on the HTTPS
  listener. A rule's `alpn` is also what the handshake negotiates, in
  the rule's order.
- The server name rustls reads must be the one the rule was chosen by;
  a disagreement between the two parsers is refused
  (`invalid_client_hello`) and counted in `lorica_stream_sni_mismatch_total`.

**Client certificates.** `tls_terminate.client_auth` verifies clients
against the stream's own CA bundle, in the shape of a route's `mtls`,
with the same bundle checks and the same warning for a bundle that
trusts more than the CAs it lists. Two streams never share a listening
socket, so each handshake verifies against its own stream's bundle
only. `required: true` refuses a client presenting no certificate;
`required: false` lets it through as anonymous. **One difference from
routes:** on a stream, a certificate that does not chain to the bundle
fails the handshake whether or not `required` is set. An
`allowed_organizations` miss refuses the connection (`refused`,
`client_certificate`). The access log records whether a certificate was
verified, never its subject.

### Upstream TLS

`upstream_tls` opens TLS from Lorica to the backends, on a `none` stream
(origination) or a terminating one (re-encryption); a passthrough or
`detect` stream refuses it. The backend's own `tls_upstream`, `tls_sni` and
`tls_skip_verify` are HTTP-route fields and never apply.

- The backend certificate is **verified by default**, against the public
  roots or the `ca_cert_pem` bundle that replaces them.
- `server_name` decides the name sent as SNI and verified:
  `backend_address` (the default: the backend's host; an IP literal
  sends no SNI and is verified against an IP address SAN), `client` (on
  a terminating stream, the name the client sent; the backend's host
  for a client that sent none), or `fixed` with a `name`.
- `client_certificate_id` presents a stored certificate to the backend
  (mTLS); its key reaches the stream's nodes like a terminated stream's,
  and a renewal is presented on the next connection.
- `skip_verify` accepts any backend certificate; it is refused beside
  `ca_cert_pem` or a client certificate, and carries a permanent
  "unverified upstream" badge.
- `alpn` is offered to the backend in order; empty offers none.
- Order on the wire: TCP connect, the PROXY header in plaintext when
  `proxy_protocol_send` is set, the TLS handshake, then the client's
  bytes. `connect_timeout_ms` covers the TCP connect and the handshake.
- Every failure is counted in
  `lorica_stream_backend_upstream_tls_failures_total{kind}`
  (`UpstreamTlsFailure` in `lorica-stream/src/counters.rs`). A failed
  or timed-out handshake counts against the breaker; a certificate that
  does not verify does not, since the configuration and the backend
  disagree rather than the backend being down. With `server_name =
  client`, a handshake the backend refuses (an alert or a reset) does
  not count either, when the name sent was the client's SNI: a backend
  that refuses names it does not serve (nginx `ssl_reject_handshake`,
  HAProxy `strict-sni`) would otherwise let a client pick names under a
  wildcard rule and open the circuit for everyone. A timed-out handshake
  still counts. A failure the breaker does not count answers a
  half-open probe as a success, since the backend did answer. A node
  that cannot build the stream's upstream TLS (its CA bundle or client
  key not held there) opens no connection and the client ends
  `connect_failed`.

### What the byte counters count

In passthrough, the bytes forwarded: TLS records, ciphertext. Where
Lorica terminates or originates TLS, the plaintext it forwards between
the two sides. The PROXY header sent to a backend is never counted.

### Upgrades

A TLS session Lorica terminates or originates holds keys no other
process can take over, so these streams carry `drains_on_upgrade: true`
and a "drains on upgrade" badge: a hot upgrade drains their connections
whatever the transfer settings say, while, with those settings on and
in workers mode, it hands those of a passthrough, `detect` or plain
stream to the new binary (see
[A hot upgrade](#a-hot-upgrade) and
[Live transfer](hot-upgrade.md#live-transfer)). A passthrough stream's
connections cross once their ClientHello is read and their backend
connected; one still reading its ClientHello drains.

---

## Protocol detection on a shared port

Since 1.12.0 a TCP stream with `tls_mode: detect` serves several
protocols on one port: it reads the client's first bytes, recognises
the protocol they open, routes the connection by the rule of that
protocol, and forwards the bytes it read unchanged before splicing the
rest. It is sslh's job, and HAProxy's payload ACLs', with a closed set
of protocols and no default backend. Nothing is terminated: a TLS
client is routed by its ClientHello exactly as on a `passthrough`
stream, and HTTP detected on a stream is forwarded as bytes, with none
of a route's WAF, bot challenge or headers. Which fields the mode takes
is the table under [The fields](#tls-story-124-tcp-only).

### The matchers

A rule of a `detect` stream carries one matcher of `StreamMatcherKind`
(`lorica-config/src/models/stream.rs`), the closed set every surface
derives its list from; the signatures are in
`lorica-stream/src/detect.rs`, each with its byte vectors in the unit
tests beside it. The TLS kinds (`StreamMatcherKind::reads_tls`) behave as on a passthrough stream,
with their ambiguity rule; every other kind appears in at most one rule
of a stream (`422` for a second), and no signature is configurable.

| Kind | What the client's first bytes must be |
|---|---|
| `tls`, `no_sni` | A TLS ClientHello, read by the passthrough reader (`tls::client_hello::parse`) and matched by its server name and ALPN as on a passthrough stream (`tls::matcher::select`). A ClientHello no TLS rule matches is refused. PostgreSQL 17's direct TLS (`sslnegotiation=direct`) is a ClientHello with ALPN `postgresql`, so a `tls` rule naming the server and that ALPN serves it; a client connecting by IP address sends no SNI and reaches only a `no_sni` rule. |
| `http1` | A request line: one of the methods of `HTTP1_METHODS`, upper case as sent, followed by one space, as the very first bytes. A method outside that set (WebDAV's `PROPFIND` or `MKCOL`, any extension method) and a request preceded by an empty line, which RFC 9112 lets a server skip, are refused `no_match`. |
| `http2` | The whole HTTP/2 client connection preface, `HTTP2_PREFACE` (RFC 9113 section 3.4): cleartext HTTP/2 with prior knowledge. HTTP/2 over TLS is a ClientHello with ALPN `h2`, for a `tls` rule. |
| `ssh` | `SSH_PREFIX`, the opening of the identification string a client sends (RFC 4253 section 4.2). |
| `postgresql` | An 8-byte header, a big-endian length then a code: an SSLRequest (`POSTGRESQL_SSL_REQUEST`) or a GSSENCRequest (`POSTGRESQL_GSSENC_REQUEST`) of length `POSTGRESQL_REQUEST_LEN`, a CancelRequest (`POSTGRESQL_CANCEL_REQUEST`) of length `POSTGRESQL_CANCEL_MIN_LEN` (protocol 3.0) to `POSTGRESQL_CANCEL_MAX_LEN` (protocol 3.2 of PostgreSQL 18, whose secret key is longer), or a StartupMessage whose protocol major version is `POSTGRESQL_PROTOCOL_MAJOR` (any minor) and whose length is above `POSTGRESQL_REQUEST_LEN` and at most `POSTGRESQL_MAX_STARTUP_LEN`, the server's own limit. The header decides; the rest of the message is forwarded, not read. |
| `rdp` | A TPKT header (version `TPKT_VERSION`, a zero reserved byte, a length from `RDP_MIN_TPKT_LEN` to `RDP_MAX_TPKT_LEN`, the most a one-byte X.224 length indicator allows) whose X.224 length indicator is at least a Connection Request's fixed part and fits within the TPKT length, and whose TPDU code is a Connection Request (`X224_CONNECTION_REQUEST`). |
| `openvpn` | A 2-byte length from `OPENVPN_MIN_RESET_LEN` to `OPENVPN_MAX_RESET_LEN`, below any length two printable ASCII bytes spell, so no text line reads as one, then the opcode byte of a client hard reset (`OPENVPN_HARD_RESET_CLIENT_V2` or `OPENVPN_HARD_RESET_CLIENT_V3`) on key id 0, which is how an OpenVPN-over-TCP client opens its session. A server's reset does not match. |
| `silent_client` | No byte at all: see [The silent client](#the-silent-client). |

**The signatures are disjoint, so the order of the rules never decides
anything.** TLS opens with a handshake record, RDP with its TPKT version,
PostgreSQL with a length whose two high bytes are zero, OpenVPN with a
length below any printable pair and an opcode no other signature has
third (RDP's third byte, the high byte of a length at most
`RDP_MAX_TPKT_LEN`, is never one), SSH with
`SSH_PREFIX`, HTTP/2 with `HTTP2_PREFACE`, whose first word is no method
of `HTTP1_METHODS`, and HTTP/1.x with one of those methods. The bounds
that keep RDP, OpenVPN and text apart are compile-time assertions in
`lorica-stream/src/detect.rs`, and a unit test holds every matcher's
positive vectors against every other matcher
(`no_vector_of_one_kind_matches_another_kind`).

### How detection reads, and how it ends

A connection to a `detect` stream is pending from accept, like one that
reads a ClientHello, and holds one of the stream's pending slots and a
read buffer of `CLIENTHELLO_BUFFER` bytes until a backend is being
chosen (see [Pending connections](#pending-connections)). Everything
below happens before any backend connection is opened, and before any
byte is forwarded:

1. **A trusted peer's PROXY header first**, when the stream accepts
   them, by the detection deadline or `HEADER_READ_TIMEOUT` after
   accept, whichever comes first (`proxy_header_invalid` when the
   latter does). A peer outside the trust
   list whose first bytes are a PROXY signature ends
   `proxy_header_invalid`, as on every stream.
2. **Then the client's first bytes**, from the same buffer (bytes read
   past the PROXY header count). After each read, the bytes are put to
   the signatures of the kinds the stream has rules for, the ClientHello
   reader first when it has a TLS rule. Detection ends with the first of:
   - **a match**: the connection is routed by that rule's links, the
     bytes read are replayed to the backend unchanged (after the PROXY
     header the stream sends, if any), the access-log row's
     `detected_protocol` holds the matcher's kind word, and the rule's
     match is counted (`lorica_stream_rule_matched_total{stream_id,
     rule}`, which on a detect stream counts TLS, detected and silent
     matches alike). A TLS client also gets its SNI and ALPN in the
     row, counts as a parsed ClientHello
     (`lorica_stream_clienthello_total{outcome="parsed"}`), an ECH offer
     on `lorica_stream_ech_offered_total`, and, without SNI, on
     `lorica_stream_no_sni_matched_total`. `parsed` is the only
     ClientHello outcome a detect stream counts: bytes that are not a
     valid ClientHello are judged by the other signatures and end
     `no_match`, not `invalid_client_hello`;
   - **no rule of the stream can match any more**: `refused` with
     `no_match`, counted on `lorica_stream_refused_total`, as soon as the
     bytes read rule out every rule, with no default backend (D7). Only
     the kinds the stream has rules for are read, so a protocol it has
     no rule for is refused like random bytes;
   - **the buffer full while some rule could still match**: `refused`
     with `no_match` too, so a client cannot hold the read open with a
     prefix that never resolves;
   - **the read deadline**: `clienthello_timeout_ms` after accept (the
     one deadline of the stream, PROXY header included, default
     `DEFAULT_CLIENTHELLO_TIMEOUT_MS`), then `detection_timeout`;
   - **the client closing or resetting first**: `client_close`.

`refused(no_match)` and `detection_timeout` rows go through the refusal
log limiter like every pre-forwarding end
([Refusals are counted](#refusals-are-counted-and-their-log-rows-are-rate-limited)).

### The silent client

Some protocols wait for the server to speak first (SMTP, FTP, MySQL): a
client sends nothing until it reads the banner. A `silent_client {
after_ms }` rule is the D7 way to serve one of them on a shared port,
as `no_sni` is for TLS clients without SNI:

- it routes a client that has sent **no byte at all** for `after_ms` to
  its rule's backend, which then speaks first; a client that sent any
  byte is judged by the other rules. The wait starts when detection
  begins reading the client's bytes, past any trusted peer's PROXY
  header, so a balancer slow to send its header never makes a client
  look silent; the read deadline still runs from accept and bounds the
  wait, ending the connection `detection_timeout` if it comes first. A stream without such a rule
  ends a silent client `detection_timeout`;
- `after_ms` is at least `Stream::SILENT_CLIENT_AFTER_MS_MIN` and below
  the stream's read deadline (`422` otherwise), default
  `Stream::DEFAULT_SILENT_CLIENT_AFTER_MS`, so a slow TLS or PostgreSQL
  client still has time to send its opening;
- its rule is served by **exactly one primary backend and no backup**
  (`422` for a second backend or a backup link). A rule with no link is
  accepted, as any rule is, and its clients end `no_healthy_backend`;
- it is refused beside a kind whose clients may wait before sending
  (the kinds for which `StreamMatcherKind::clients_may_wait` holds, in
  `lorica-config/src/models/stream.rs`), whose clients it would take for
  silent ones (`422`);
- it needs a source allowlist (`source_allow_cidrs`) or
  `silent_client_acknowledged: true`, and the acknowledgement is refused
  without the rule;
- it carries a permanent orange "silent client" badge (with
  "allowlisted" or "acknowledged"), every client it routes is counted on
  `lorica_stream_silent_client_matched_total{stream_id}`, its rows carry
  `detected_protocol` `silent_client`, and the MCP and automation stream
  reads name it among the flags to read.

A silent client holds its pending slot for `after_ms`; the pending caps
bound how many may wait at once.

### Upgrades and rollbacks

A `detect` stream terminates no TLS, so `drains_on_upgrade` is false: a
hot upgrade hands its connections to the new binary once detection has
chosen their backend and they forward, with the protocol it recognised
(`detected_protocol`); a connection still being detected drains
([Live transfer](hot-upgrade.md#live-transfer)). A connection to the
HTTPS hairpin backend drains too, with the HTTP connection it feeds.
A node rolled
back to 1.11.x does not know the
mode: the stream binds there and ends every connection
`no_healthy_backend` ([hot upgrade](hot-upgrade.md), "From 1.12.0 back
to 1.11.x", has what a 1.11.x edit does to it, and
[cluster](cluster.md), "From 1.11.x to 1.12.0", what it does to
replication).

---

## UDP streams

A UDP listener is a potential amplifier, and a UDP source address is
spoofable. So a UDP stream is **bounded by default** (the PRD's D6): it
bounds the reflection itself, not only each source, and treats every
per-source control as a courtesy to honest clients rather than a
defence.

### Sessions

Datagrams are grouped into **sessions**, one per client address and port
(and the local address it targeted), each bound to one backend and one
worker. A session holds one connected upstream socket, so the backend
sees one stable source port per client session; there is no client-side
socket, and receive buffers are shared per worker, never allocated per
session. The backend must answer from the address it was sent to. A
session lives in its worker: if the worker dies, its sessions are lost
with no access-log row.

The algorithms are those of TCP except `peak_ewma` (a session has no
connect latency); `least_conn` and `p2c` count sessions. Backups, the circuit
breaker, `total_timeout_s`, `source_addresses` and
`allow_local_backend` apply per session, with the same meaning, and so
does `close_on_backend_down` since 1.12.0: a backend its UDP check marks
down ends its tracked sessions with `backend_down`.
**The breaker judges a UDP backend by ICMP errors only** (port, host or
network unreachable before any response). A session that receives
nothing before its idle timeout, while it was owed a response, counts as
`no_response` on its link
(`lorica_stream_backend_connect_failures_total{kind="no_response"}`) and
as a failure in the stream SLA, but never against the breaker: whether a
datagram is answered is chosen by whoever sends it, and many protocols
drop bad input without a word by specification (RADIUS, SNMP, WireGuard,
a DNS server rate-limiting its answers), so counting silence would let
five spoofed datagrams open the circuit for every client. An unanswered
half-open probe closes the circuit, since it drew no ICMP error. A
backend that goes silent without sending ICMP is therefore not detected
passively; a UDP active check is what detects it, as `response_timeout`
([Active health checks](#active-health-checks)), and a UDP backend
without one stays in the pool while silent.

### How a session ends

With `R` = `requests_per_session`, `K` = `responses_per_request` and the
`response_bytes_ratio`:

- each client datagram is forwarded and counted; at the `R`-th the
  session is **retired**: it takes no more requests and waits for the
  responses it is owed, and the client's next datagram opens a new
  session (nginx's `proxy_requests`);
- a backend datagram is forwarded only while the session has had fewer
  than `K` responses per request and the response bytes stay within the
  ratio times the request bytes; past either it is dropped and counted
  (`response_count_bound`, `response_byte_bound`);
- the session **ends as soon as every response it is owed has arrived**:
  `request_bound_reached` when it was retired, `response_bound_reached`
  otherwise, so a DNS query (`K` = 1) closes on its answer and frees its
  socket at once. A response dropped for the byte bound also ends it
  (`response_bound_reached`);
- with `K` = 0 (one-way protocols such as syslog or NetFlow) a session
  lives for `R` datagrams, then ends `request_bound_reached`, rather than
  writing one access-log row per message;
- otherwise it ends at `idle_timeout_s` with no datagram either way
  (`idle_timeout`), at `total_timeout_s` from its first datagram, or on
  an ICMP error from the backend (`connect_failed` before any response,
  `backend_close` after). A path MTU report (ICMP "fragmentation
  needed", which Linux leaves on the socket as `EMSGSIZE`) ends nothing:
  the datagram too large for the path is lost, counted on
  `lorica_stream_datagrams_dropped_total{reason="send_failed"}`, and the
  session goes on.

**`unbounded_responses`** lifts both response bounds, for protocols
whose backend speaks without being asked (games, VoIP signalling): the
session then ends only on `R` (when set), idle, total time, an ICMP error
or a drain. `responses_per_request` and `response_bytes_ratio` keep their
stored values, unapplied, and apply again when the flag is cleared. The
stream carries a permanent "unbounded responses" badge, and the flag is
in every API and MCP listing. There is no confirmation dialog: a badge
that stays visible is read, a dialog on every save is clicked through.

`requests_per_session: null` (no bound) needs no badge: the request
bound shortens a session's life, it bounds no reflection.

### The defaults, and why

The defaults, ranges and survey notes are on `UdpSettings`
(`lorica-config/src/models/stream.rs`); the values that have a
counterpart elsewhere are compared under
[Defaults compared](#defaults-compared). By default no surveyed product
bounds the response bytes a backend may return or rates new sessions per
source address. The session count is capped by default per listener in
caddy-l4 (its flow table) and Sozu 2.3.8 (`max_flows`, derived from the
file-descriptor limit), and only indirectly elsewhere: per upstream
cluster in Envoy (its connection circuit breaker), per worker process in
nginx (`worker_connections`, shared with every other connection), and
not at all in Traefik; HAProxy Enterprise documents a `udp-lb` `maxconn`
without stating its default (checked on 2026-12-19).

- **`response_bytes_ratio` and DNS.** A DNSSEC or large TXT answer (DKIM
  keys) to a query of about 50 bytes, inside the 1,232-byte EDNS buffer
  the 2020 DNS flag day recommends, is about 25 times the query. The
  default ratio serves it, so a validating resolver or a mail server
  works on the first day. What it gives up: a default UDP stream may
  amplify that much in bytes for one response. A stream that never needs
  large answers (RADIUS, NTP) lowers it.
- **`responses_per_request: 0`** is the setting for one-way protocols;
  **`unbounded_responses`** for stateful ones.
- **Idle 10 s** sits between the survey's 3 s (Traefik) and 1 min
  (Envoy): an idle session holds an upstream socket and an ephemeral
  port, which is also why the UDP range of `idle_timeout_s` stops far
  below the TCP one.

### The reflection bound

Towards one **source key** (an IPv4 address, or the /64 of an IPv6 one),
per node and per second, Lorica forwards at most

```
B = min(source_byte_rate x response_bytes_ratio,
        source_datagram_rate x responses_per_request x max_datagram_bytes)
```

response bytes, plus one second's worth again as burst
(`UdpSettings::reflection_bound`). With the 1.11.0 defaults this is
`min(524,288 x 32, 1,000 x 1 x 8,192)` = **8,192,000 bytes per second**
(about 65.5 Mbit/s), at most 16,384,000 bytes in any one second with the
burst. `B` is the worst case over request sizes: small requests reflect
at most `response_bytes_ratio` times their own bytes, which the
per-session ratio enforces whatever the rates. With
`unbounded_responses` there is no bound.

The bound is per source key and **per node that binds the stream**,
never per victim network: a spoofing attacker spreading across many
source keys, or a stream placed on many nodes, multiplies it. That is
why the listen-address rule below exists, and why the threat model
([T12](security/threat-model.md#t12-stream-listeners-and-proxy-protocol-v1110)) treats per-source controls as a
courtesy.

### The listen-address rule

A UDP stream listening on any address other than loopback, RFC 1918 or
ULA (`fc00::/7`) is **exposed** (`0.0.0.0` and `::` included, since they
bind every address of the host, and so are link-local and shared address
space). An exposed UDP stream is refused (`422`) unless it has a source
allowlist (`source_allow_cidrs`) or an **explicit**
`udp.source_session_cap` at or below
`UDP_EXPOSED_SOURCE_SESSION_CAP_MAX` (`udp_exposure_check` in
`lorica-config/src/models/stream.rs`). The default cap does not count:
the rule makes the operator choose a number. Removing the allowlist from
a stream that relies on it is refused too.

### Per-source caps across workers

Session totals per stream are exact on a node. The per-source cap is
shared by the workers through a memory region of their own, and workers
admitting one source at the same instant can pass it by at most the
worker count minus one: a source holds at most `source_session_cap +
(W - 1)` sessions per node, exactly `source_session_cap` with one
worker.

The region (`lorica-shmem/src/stream_caps.rs`, one per stream) is sized
from the stream: at the UDP default on eight workers, about 1 MiB of
rate cells and 2 MiB of per-worker source cells, growing with
`max_sessions` and the worker count (`layout_with_links`). Its pages are
backed only once touched.

### Capacity

The node's **session ceiling** and how several UDP streams share it are
under [The fd budget](#the-udp-session-ceiling-and-several-udp-streams-on-one-node).
For a protocol whose backend never answers, a stream sustains at most

```
max_sessions / idle_timeout_s   new sessions per second
```

since each session holds its slot until it idles out: 4,096 / 10, about
410 per second, at the defaults. Request/response traffic goes well past
that, because a session that receives the response it is owed ends at
once and frees its slot: a DNS stream is bounded by its backends, not by
this formula. Past the cap, new sessions are refused (`session_cap`)
and counted; existing ones are unaffected.

A stream that reaches its share of the ceiling is counted
(`lorica_stream_ceiling_reached_total`) and raises one
`stream_udp_ceiling_reached` notification per node per incident, re-armed
once its sessions fall below `CEILING_REARM_PERCENT` of that share, its
`udp.max_sessions`.

### Datagram size

`max_datagram_bytes` bounds the payload in both directions; a larger
datagram is dropped and counted (`request_oversize`,
`response_oversize`). A datagram whose PROXY v2 header would push it past
the largest UDP payload is dropped as `request_oversize`.

### PROXY protocol v2 over UDP

With `proxy_protocol_send: v2`, **every** datagram sent to the backend
carries a complete PROXY v2 header (`DGRAM` transport, the client's
address and port as source, the address the client targeted as
destination, no TLV); responses carry none. There is no session-level
header: this is the per-datagram convention receivers that accept PROXY
over UDP expect. `v1` is refused on UDP: its text format has no UDP
transport.

Receivers whose own documentation, read on 2026-11-18, states PROXY v2
over UDP: **Unbound** (`proxy-protocol-port`, "PROXYv2 is supported for
UDP and TCP/TLS listening interfaces",
<https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html>)
and **PowerDNS Recursor** (`proxy-protocol-from`, "a Proxy Protocol
version 2 header in front of UDP and TCP queries",
<https://doc.powerdns.com/recursor/settings.html#proxy-protocol-from>).
Neither has been run against Lorica in a test; check your receiver's
version.

### Replies on a wildcard address

A UDP stream on `0.0.0.0` or `::` receives on every local address of the
host. Lorica sends each reply from the address the client targeted, so a
client on a multi-homed host does not drop a reply that left from
another address. A stream on a specific address needs nothing.

### Draining a UDP stream

When a UDP stream is deleted, disabled, moved to another address or no
longer targeted at a node, its sockets stay open while it drains:
datagrams of existing sessions are still forwarded both ways, a datagram
that would open a session is dropped (`binding_draining`), and each
worker closes its socket at its last session or at the drain deadline.
**Cost:** an edit that rebinds a UDP stream on the same port (a new
listen address, same port) leaves it unserved for new clients for up to
`worker_drain_timeout_s` plus one bind retry interval
(`STREAM_BIND_RETRY_INTERVAL`, see [Listeners and
binding](#listeners-and-binding)), and the stream shows
`pending` meanwhile. Where UDP rebinds are common, keep the drain short.

A hot upgrade is not this drain: the stream's sockets are handed to the
new generation, which serves new clients at once, and its sessions are
handed over with them or drained by the upgrade's own rules
([A hot upgrade](#a-hot-upgrade)).

---

## Protecting a stream

Layer 4 has less to inspect than HTTP: there is no request. What
protects a stream is the source address, its country, and connection and
session budgets. Every one of them is **per node**: a stream placed on
three nodes admits up to its values on each. Nothing is synchronised
across the cluster per connection.

> **A filter change does not end connections already open: disable and
> re-enable the stream to cut them.** Stream CIDRs, GeoIP, the global
> connection filter, the blocklist and the rates judge connections and
> sessions admitted after the change, as the HTTP connection filter
> does. Adding an attacker's address to a deny list does not end the
> connection or UDP session it already holds; disabling the stream
> drains it (`config_removed`), or it ends at its idle or total timeout.

> **The WAF auto-ban list does not apply to streams: an address banned
> on the HTTP listeners can still connect to a stream; deny it on the
> stream or in the global connection filter.**

### The order of the checks

Every check runs before a byte is forwarded (TCP) or a session is
created (UDP), cheapest and table-free first, so a refused source never
takes a slot in a rate or cap table (`lorica-stream/src/admission.rs`):

| # | Check | Refusal word |
|---|---|---|
| 1 | The stream's shared caps region is present in this worker | `caps_unavailable` |
| 2 | The global connection filter (Settings, the HTTP listeners' CIDR allow and deny lists) | `connection_filter` |
| 3 | The global IP blocklist, unless the global WAF whitelist holds the client | `ip_blocklist` |
| 4 | The stream's `source_deny_cidrs`, then `source_allow_cidrs` | `source_denied` |
| 5 | The stream's `geoip` | `geoip` |
| 6 | The stream's `open_rate`, then the source's `source_open_rate` | `open_rate`, `source_open_rate` |
| 7 | TCP: the stream cap, the pending cap, the source cap, the source's pending share. UDP: the stream's and the source's session caps | `connection_cap`, `pending_cap`, `source_connection_cap`, `source_pending_cap`; `session_cap`, `source_session_cap` |

A full rate or cap table refuses with `connection_table_full` (TCP) or
`session_table_full` (UDP), on this stream only. On UDP, the datagram and
byte rates per source are charged with the session's opening and drop
datagrams rather than refuse sessions. A datagram of a live session is
never judged again: it was admitted with its session. The open rate is
charged before the caps, so an opening a cap then refuses has spent its
token (charging after would let a source at its cap probe for free).

### Which address is judged

- **No PROXY accept, or a peer outside the trusted list:** the socket
  peer, at accept.
- **A trusted PROXY peer** (a load balancer funnelling many clients):
  only the per-stream checks run at accept (the region, the stream rate,
  the stream and pending caps); once the header is read, checks 2 to 5
  and the per-source rate and caps run on **the client the header
  carries**, still before any byte is forwarded. A `LOCAL` or
  `UNKNOWN` header carries no client, and the source checks run on the
  socket peer.

A source is an IPv4 address or the /64 of an IPv6 one.

### Allow and deny lists

`source_deny_cidrs` and `source_allow_cidrs` take CIDRs or bare
addresses. A deny entry always wins; a non-empty allow list refuses
every client outside it. `/0` is refused in both (to refuse everyone,
disable the stream), as are blank entries and IPv4-mapped networks.

**What counts as a source allowlist** (for the UDP listen-address rule
and the `no_sni` and `silent_client` acknowledgements): any non-empty `source_allow_cidrs`,
however wide. A GeoIP allowlist does not count (a country is not an
address range, and an unknown country passes), nor does the PROXY trust
list (it names who may speak for a client, not which clients may
connect).

### GeoIP

`geoip` is a route's country allow or deny list, read through the node's
GeoIP database. A client whose country is unknown (no database on the
node, or an address it does not cover) **passes**, and is counted
(`lorica_stream_geoip_unknown_total`).

**GeoIP is not an access control.** A country allowlist on a node with
no GeoIP database loaded admits every client, as a route's does: one
rule for both planes (Story 12.6 D-d). Nothing refuses the stream and
nothing alerts; the one signal is `lorica_stream_geoip_unknown_total`
for that stream climbing with its connections or sessions. Watch it on
every node a stream with a country allowlist binds, and put the
addresses that must be kept out in `source_allow_cidrs` or
`source_deny_cidrs`, which do not depend on a database.

### The global filter and the blocklist

The global connection filter and the global IP blocklist apply to every
stream, through the same instances as the HTTP listeners, so a reload
reaches the next accept. The per-IP connection cap of the HTTP listeners
(Settings, `connection_limits_per_ip`) does **not** apply to streams: a
stream's own `source_max_connections` and `udp.source_session_cap` do
that job, per node where the HTTP cap is per process.

### Caps

- `max_connections` (TCP) and `udp.max_sessions` (UDP): the stream's
  total on the node, exact across workers.
- `source_max_connections` (TCP) and `udp.source_session_cap` (UDP): per
  source on the node. Workers admitting one source at the same instant
  can pass it by the worker count minus one.
- **`source_max_connections` is off by default: one source can hold the
  whole `max_connections` of a TCP stream.** Set it on every TCP stream
  reachable from untrusted sources. It stays off because the most common
  TCP stream is a database or a message broker behind one application
  host, whose connection pool opens many connections from one address,
  and no default fits every pool; a default cap would refuse that pool
  the day it grows. nginx (`limit_conn`) and HAProxy (`src_conn_cur`)
  leave the same cap to the operator ([Defaults
  compared](#defaults-compared)). A UDP stream does apply a per-source
  session cap by default (`DEFAULT_SOURCE_SESSION_CAP`), one of the
  bounds of [UDP streams](#udp-streams).
- `backend_max_active`, per link: the stream's connections or sessions
  to one backend on the node, nginx's `max_conns`. HTTP routes sharing
  the backend do not count against it. A backend at its cap is no
  candidate; with every candidate at its cap the connection is refused
  (`backend_cap`).

### Pending connections

A TCP connection is **pending** from accept while it still has a
pre-forwarding read to finish (a trusted peer's PROXY header, a
ClientHello, or on a `detect` stream the bytes detection reads, a
silent client's wait included), and gives its pending slot back once a
backend is being chosen. A plain TCP stream with none of these reads nothing first and never
holds one. The stream holds at most `min(max_pending_connections,
max_connections)` pending connections on a node, and one source at most
that over `PENDING_SOURCE_SHARE_DIVISOR` (at least one), so filling the
pending slots takes that many sources. Pending connections count within
`max_connections`, so the setting adds nothing to the fd budget; it
bounds the read buffers that wait on slow clients. At the defaults, a
stream's pending ClientHello buffers take about 4.3 MiB per node at
most (`CLIENTHELLO_BUFFER` each); a detection buffer is the same size.

### Rates

`open_rate` and `source_open_rate` bound new connections (TCP) or new
sessions (UDP) per second, per stream and per source, per node, each
with one second of burst. Both are **off by default**: a sensible rate
depends on the protocol (a connection pool opens a handful of
connections, a DNS client a session per query), and a wrong default
would refuse legitimate traffic. Set them on any stream exposed to the
internet; they are also what bounds the handshake CPU an attacker can
spend on a terminating stream. nginx's `stream` modules have no
counterpart.

### Refusals are counted, and their log rows are rate-limited

Every refusal increments `lorica_stream_refused_total{stream_id,reason}`.
The access-log rows of refusals, and of the ends before forwarding
(`clienthello_timeout`, `proxy_header_invalid`, `detection_timeout`), are limited per stream
and word to one row per process (each worker, or the single process)
every `REFUSAL_LOG_WINDOW` (`lorica-stream/src/refusal_log.rs`),
then one `refusals_suppressed` row carrying the count, so an attacker
cannot choose the write rate of the log sinks. The counters always count
everything.

---

## Management plane only

Opening a port is a perimeter change, and an automation token has no
axis that could confine a listen address or a port. So:

- streams are created, changed and deleted only through the management
  API (`/api/v1/streams`), from the dashboard or an operator session.
  Reads need Viewer, writes Operator, as for routes; every write is
  audited (`stream.create`, `stream.update`, `stream.delete`);
- the automation API has `streams:read` only (`GET
  /automation/v1/streams`, `GET /automation/v1/streams/status`), and the
  MCP server has stream tools in the read tier only (`lorica_streams`,
  `lorica_stream_status`, `lorica_stream_logs`). No scope and no tier
  writes a stream ([automation API](automation.md), [MCP](mcp.md));
- the settings that open a hole are refused on every automation and MCP
  surface: lifting the UDP response bounds, PROXY accept and its trusted
  CIDRs, local backends, and custom health-check payloads (a token with
  `backends:write` may pick a named template, TCP or UDP, and set a
  `health_check_port`, never write a payload; see [health
  checks](health-checks.md));
- a token may not change the address of a backend any stream links
  (`403`), whether or not the stream sets `allow_local_backend`, and may
  not delete one (`409`); both refusals name the streams only to a token
  that holds `streams:read`.

Read-tier tokens minted before 1.11.0 do not carry `streams:read`; mint
a new one to see the stream reads and tools.

---

## How a connection ends, and why it was refused

Every stream connection and UDP session ends with exactly one **end
reason**, and every refusal and every dropped datagram is counted under a
reason of its own. The word lists are closed enums, and every surface
(log rows, metrics, the API's filters) derives its words from them:

| List | Source | Published in `openapi.yaml` |
|---|---|---|
| End reasons | `StreamEndKind` (`lorica-config/src/models/stream.rs`) | not enumerated; an unknown `end_reason` filter of `/api/v1/stream-logs` is a `400` listing the accepted words |
| Refusal reasons | `StreamRefusal`, same file | `StreamRefusal` |
| Datagram drop reasons | `DatagramDropReason`, same file | `StreamDatagramDropReason` |
| Bind failure kinds | `BindFailureKind` (`lorica-worker/src/stream_sockets.rs`, re-exported by `lorica_stream::state`) | `StreamBindFailureKind` |

Each variant's doc comment says when it is used. The families, briefly:

- **Natural ends**: the client or the backend closed, the idle or total
  timeout fired, no backend could be connected (`connect_failed`) or none
  was a candidate (`no_healthy_backend`).
- **Refused before any byte was forwarded**: `refused`, with the
  `StreamRefusal` word: no matching rule (`no_match`, the D7 rule of
  [Rules, and no default backend](#rules-and-no-default-backend), and on
  a `detect` stream bytes no rule recognises), a cap, a rate, a source
  filter, a TLS handshake that failed.
- **Pre-forwarding reads that did not complete**: `clienthello_timeout`,
  `proxy_header_invalid`, and `detection_timeout` (since 1.12.0, a
  `detect` stream whose read deadline passed before its rules decided).
- **UDP session bounds**: `request_bound_reached`,
  `response_bound_reached` (see [UDP streams](#udp-streams)).
- **Closed by Lorica**: `backend_down` (with `close_on_backend_down`),
  `config_removed` (the stream, the backend or the link went away),
  `drained_by_upgrade`, `node_shutdown`.

A connection that ends on its own while draining keeps its natural
reason; one closed at the drain deadline gets the drain's reason.

---

## Observability

### The stream access log

Every TCP connection and every UDP session writes **one row when it
ends**, and so does every refusal or end before forwarding (within the
limit above). The row
(`StreamLogEntry` in `lorica-api/src/stream_logs.rs`) carries the
stream, the protocol, the local port (which tells the ports of a range
apart), the client address and port (the one a trusted PROXY header
carried, with the socket peer in `proxied_from`), the backend and the
address actually connected, the connect attempts, bytes each way (and
datagrams each way on UDP), the duration and the time to connect, the
TLS mode, SNI and ALPN, whether a client certificate was verified (never
its subject), the end reason and, for a refusal, the refusal word.
`detected_protocol` (since 1.12.0) is the kind word of the matcher that
chose the rule on a `detect` stream (for example `ssh`, `no_sni` or
`silent_client`),
Lorica's own word rather than anything the client sent, and null on
every other stream and on a connection detection refused. `entry` says
what the row records (`StreamLogEntryKind`, same file): an end, the
`refusals_suppressed` count of the limit above, or, since 1.12.0, a
`transferred` handover at a hot upgrade, which carries no end reason
([A hot upgrade](#a-hot-upgrade)).

- **Stored** in its own table of the access-log database, kept to
  `stream_access_log_retention` rows (`0` for no limit; default
  `GlobalSettings::DEFAULT_STREAM_ACCESS_LOG_RETENTION`), pruned hourly.
  A full writer queue drops rows and counts them
  (`lorica_log_write_dropped_total{kind="stream"}`).
- **Read** with `GET /api/v1/stream-logs` (filters: `stream_id`,
  `end_reason`, `refusal_reason`, `client_ip`, a time window, paging; an
  unknown word is a `400`), exported with `/api/v1/stream-logs/export`
  (CSV or JSON), cleared with `DELETE` (audited). The dashboard's Logs
  page has an HTTP / Streams switch. On a control plane, `?node=<id>`
  reads a follower's rows, which the cluster fans in like access logs.
- **Exported** to the log sinks as the `stream` kind: syslog (MSGID
  `stream`, the access-log severity) and OTLP logs (`lorica.kind =
  stream`), each with its own toggle, `syslog_stream_enabled` and
  `otlp_logs_stream_enabled`, on by default and node-local.
- **Read by tokens** with `GET /automation/v1/stream-logs` and the MCP
  read tool `lorica_stream_logs`, which need both `streams:read` and
  `logs:read`.

### Metrics

The stream families are under the `lorica` namespace, rendered on
`/metrics` from the workers' counters. Their names, types and labels are
`StreamFamily` in `lorica-api/src/stream_metrics.rs`, the one place they
are defined. They cover, per stream: listener up, active and pending
connections or sessions, accepted, ended by end reason, refused by
refusal word, datagrams dropped by reason, bytes and datagrams each way,
connect attempts, retries, breaker denials and skipped candidates; the
PROXY header, ClientHello and handshake outcomes, the `no_sni`, silent
client (since 1.12.0), ECH and SNI-mismatch counts and the matches per
rule (TLS and detected alike), UDP ceiling hits, the UDP slot socket
receive buffer in force (since 1.12.0, see [A hot
upgrade](#a-hot-upgrade)), unknown GeoIP lookups and transparent
fallbacks; and per (stream, backend):
active connections, connects, bytes, connect failures by kind, connect
latency as a histogram, upstream TLS failures; per backend, DNS failures
and local exclusions. Examples:

```
lorica_stream_active{stream_id="<UUID>"}
lorica_stream_ended_total{stream_id="<UUID>",reason="idle_timeout"}
lorica_stream_refused_total{stream_id="<UUID>",reason="source_open_rate"}
lorica_stream_backend_connect_seconds_bucket{stream_id="<UUID>",backend_id="<UUID>",le="0.01"}
```

Labels carry ids, never a client address. `lorica_stream_info{stream_id,
stream_name, protocol}` joins an id to its name. Counters are summed
across workers and never go backwards when a worker is replaced; a UDP
stream's active sessions come from the node's exact count. A deleted
stream's series disappear with it.

Two families sit beside the stream ones:
`lorica_stream_sla_breach_total{stream_id, threshold_kind}`, and
`lorica_log_sink_up{sink}` (`syslog`, `otlp`), which is 1 when the sink
consumer is connected (syslog) or its last export succeeded (OTLP). It
reports the **lowest** value of any process, the workers and the
supervisor (which ships the audit rows), so one process that lost its
sink shows as 0. A syslog sink over UDP is "up" when its
socket is open, which proves no delivery.

### SLA per stream

Each stream has a passive SLA, as routes do, with a target and a
connect latency bound (`max_connect_latency_ms`), whose defaults are
`StreamSlaConfig::DEFAULT_TARGET_PCT` and
`DEFAULT_MAX_CONNECT_LATENCY_MS` (`lorica-config/src/models/sla.rs`),
configured with `PUT /api/v1/sla/streams/{id}/config` and read with
`GET /api/v1/sla/streams` and `/api/v1/sla/streams/{id}` (its buckets,
export and data clear beside it). `sla:read` covers the automation reads
(`/automation/v1/sla/streams`) and the MCP tools (`lorica_sla_stream`,
`lorica_sla_streams`). On a control plane `?node=<id>` reads a
follower's figures.

- **TCP:** a connection that reached a backend is a success when its
  connect latency (from the start of the connect phase) is within the
  bound, and a latency sample either way; one that reached none
  (`connect_failed`, `no_healthy_backend`) is a failure.
- **UDP, owed responses:** a session answered by its backend is a
  success; one ended by an ICMP error, that idled out unanswered, or
  that reached no backend (`connect_failed`, `no_healthy_backend`) is a
  failure. **UDP availability carries no latency.**
- **UDP, owed none** (one-way or `unbounded_responses`): a session is
  judged at its end, a success unless it ended `connect_failed` (an ICMP
  error, or a socket or source-bind failure) or `no_healthy_backend`.

A breach or a recovery raises the existing `sla_breached` /
`sla_recovered` notifications with `target = stream`.

### Notifications

- `stream_bind_failed`: a node failed to bind a stream, once per
  failure, never per retry.
- `stream_backend_down`: a stream's circuit breaker opened on a backend,
  at most once per (stream, backend) every five minutes. The existing
  `backend_down` alert names the streams a backend serves.
- `stream_udp_ceiling_reached`: a UDP stream reached its share of the
  node's session ceiling, once per incident, with what bound the
  ceiling.

There is no notification for a DNS resolution failure: a failing name
keeps its last addresses, and the failure shows as a warning and in
`lorica_stream_backend_dns_failures_total`.

### In a fleet

Followers send their stream rows to the control plane with the rest of
their telemetry. The stream SLA is not sent: on a control plane,
`?node=<node_id>` on the stream SLA reads pulls it from that follower
when asked, and a follower that does not report stream SLA answers it
with a `409` ([cluster.md](cluster.md#sla-one-node-at-a-time)). While the control plane runs a release
older than its followers' (the mixed-version window of an upgrade), the
rows **wait** on the follower and are sent once the control plane is
upgraded; they are lost only if the follower's own retention removes
them first or it restarts in the window. See
[Running a Mixed-Version Fleet](cluster.md#running-a-mixed-version-fleet).

---

## Managing streams in the dashboard

The **Streams** page (after Routes in the sidebar) lists every stream
with its protocol, listen address and ports, backends, bind state, badges
and live counters, with search, a group filter and links to the stream's
logs and SLA. Enable and Disable act on `enabled` alone. Deleting a
stream says how long its connections will drain (`worker_drain_timeout_s`)
and that they end with `config_removed`.

**The form** is a drawer whose tabs follow the stream's protocol and
TLS mode, showing only those the shape takes (`STREAM_TABS` and
`tabsFor` in
`lorica-dashboard/frontend/src/lib/stream-form.ts`). The form copies no
range: the server validates, and an error is shown on the tab holding
the field, or on General when the stream's shape does not show that
tab. Switching the protocol or the TLS mode on an edit sends the new
shape's fields only: the server resets what the old shape held and the
new one does not take before it applies them (see `PUT
/api/v1/streams/{id}` in the OpenAPI document). Every cap is labelled "per node". A Viewer gets the drawer
read-only.

**Badges** mark a setting that widens what a stream exposes, or a state
that needs attention. They are defined, with their tooltips, in
`STREAM_BADGES` (`lorica-dashboard/frontend/src/lib/streams.ts`), and
each corresponds to a setting or a state described on this page (a
failed bind's tooltip names each failing node, its kind, port, OS error
and since when; the unbounded-responses and `no_sni` badges say
"allowlisted" when the stream has a source allowlist, and the `no_sni`
one "acknowledged" otherwise when `no_sni_acknowledged` is set). A
`transparent_capability` failure's tooltip also says what to do: grant
the capability with the hardening guide's drop-in and restart, and a
`hairpin_untrusted` one, since the hairpin always sends PROXY v2, to
trust loopback for PROXY on that node's HTTPS listener in Settings
(`proxy_protocol_https` and `proxy_protocol_trusted_cidrs`); the
remedies are `BIND_FAILURE_REMEDY` in the same file. The silent-client
badge (since 1.12.0) says "allowlisted" or "acknowledged" as the
`no_sni` one does, and a `detect` stream's mode shows as "Detect" beside
its protocol.

**Live counters are this node's.** The page polls `GET
/api/v1/streams/status`, whose counters are the answering node's own
(the values its `/metrics` renders); on a control plane, the page says
so and links the SLA page, where the other nodes' traffic is. Rates are
computed in the browser between two polls. The bind state, by contrast,
is per node: on a control plane the status lists each active node that
should bind the stream as `bound`, `pending`, `failed` or `unknown` (a
node that drifted from the configuration or has not reported).

Elsewhere in the dashboard: the **Backends** page shows which routes and
streams use each backend, and its delete confirmation says that the
streams' connections drain; the **System** page shows the stream fd
budget and the UDP session ceiling; the **Cluster** page's node drawer
lists the bindings of the node that are not bound, by stream name; the
**Logs** and **SLA** pages have their stream views; Settings holds
`worker_drain_timeout_s`, `stream_listen_socket_cap`, the stream log
retention and the sink toggles.

---

## Configuration changes, stops and upgrades

One setting decides how long established stream connections and
sessions are given before Lorica closes them: **`worker_drain_timeout_s`**
(Settings, replicated across the fleet; default
`GlobalSettings::DEFAULT_WORKER_DRAIN_TIMEOUT_S`, at most
`WORKER_DRAIN_TIMEOUT_MAX_S`, never 0). A drain ends as soon as the
traffic is gone; the setting is its deadline, not its length. It is read
when a drain starts, so a change applies to the next drain without a
restart.

### A configuration change

An established connection or session keeps the settings it was accepted
with; **an edit applies to new connections only**. Changing a timeout, a
cap or a rule cuts nothing.

What does end connections, after a drain of `worker_drain_timeout_s`,
with `config_removed`:

- deleting or disabling the stream, or a node selector change that takes
  it off a node;
- removing a backend from the stream, or deleting the backend: the
  connections to that backend drain;
- changing the stream's listen address, protocol or ports: the stream is
  bound again, and connections on the old sockets drain.

A TCP stream's old listening socket is closed at once; a UDP stream's
stays open while it drains (see
[Draining a UDP stream](#draining-a-udp-stream)). A connection that
ends on its own during the drain keeps its own end reason.

**Every configuration change reloads both planes.** A stream edit runs
the HTTP workers' two-phase reload as any configuration change does,
and a route or backend edit makes every worker reload its stream table
(so does a backend's health change, without the HTTP reload). This is
kept on purpose: the two-phase reload is the tested path and is
hitless, so an HTTP request in flight is not affected by a stream edit,
and a stream connection already open keeps the settings it was accepted
with.

### A stop

On a stop (`systemctl stop`, `restart`), every stream stops accepting
and its connections drain for `worker_drain_timeout_s`, then those left
end with `node_shutdown`; in-flight HTTP requests get the same delay,
in worker and in single-process mode. While it drains, Lorica extends
systemd's stop timeout through `sd_notify` (`EXTEND_TIMEOUT_USEC`), so
the unit's `TimeoutStopSec` never cuts a drain short and no drop-in is
needed for a long drain (systemd 236 or later). Without systemd (a
container), nothing extends the runtime's own stop grace: set Docker's
`stop_grace_period` above the drain. `docs/installation.md` and the
hardening guide's [The drain on a stop](security/hardening-guide.md#the-drain-on-a-stop)
cover both.

### A hot upgrade

The old generation stops accepting at the handoff, while the new one
listens on the same ports (a TCP listener is passed to it; a UDP
stream's sockets are handed over socket by socket, so the kernel keeps
each client on the same slot). Since 1.12.0, in workers mode, the old
generation then **hands its established connections and sessions to
the new binary** wherever it can (live transfer): a TCP connection in
its forwarding loop moves with both its sockets and the bytes its
buffers held, a UDP session with its upstream socket, so the backend
sees the same source port, and neither side sees a reconnect. What
does not move, the old generation serves for `worker_drain_timeout_s`,
read at the handoff, then closes with `drained_by_upgrade`. HTTP gets
the same delay. [Live transfer](hot-upgrade.md#live-transfer) has what
moves and what drains, why, the protocol and its fallbacks. On a
`proxy_protocol_accept` stream whose `tls_mode` is `none`, a direct
client whose first bytes are still being checked against a PROXY
signature crosses too, and the new generation finishes the check, as
does one a `detect` stream's `silent_client` rule routed before it sent
a byte; on a stream that reads before choosing, that check is otherwise
part of the first reads, which drain.

Live transfer needs both binaries to have it: **an upgrade from 1.11.x
to 1.12.0, and a hot rollback from 1.12.0 to 1.11.x, drain every
stream** as 1.11.x did. It also needs the same worker count on both
sides, the node's `stream_transfer_on_upgrade` (Settings, on by
default) and the stream's own `transfer_on_upgrade` (on by default), and
a stream that neither terminates nor originates TLS.

What happens to a stream's connections is `Stream::upgrade_policy`
(`lorica-config/src/models/stream.rs`), shown per stream in the preview
as `on_upgrade`:

| Stream | `on_upgrade` | What the old generation does |
|---|---|---|
| TCP or UDP that transfers: no TLS terminated or originated, `transfer_on_upgrade` and the node's switch on | `transfer` | Hands each connection in its forwarding loop, and each open UDP session, to the new generation. What cannot cross (a connection still in its first reads, an item the new generation refuses) drains as the rows below say for its protocol; a UDP session the old generation keeps goes on receiving its client's datagrams through the new one until it ends, and the new one never opens a second backend session for that client. |
| TCP that does not transfer | `drain` | Keeps forwarding each connection until it ends or the deadline closes it (`drained_by_upgrade`). |
| UDP that does not transfer, owed responses (bounded, at least one response per request) | `relay_in_flight` | Takes no new request, relays the responses its sessions are still owed; a session ends on its bound with its own reason, or at the earlier of its idle timeout and the deadline with `drained_by_upgrade`. The client's next request reaches the new generation. |
| UDP that does not transfer, owed none (one-way, or `unbounded_responses`) | `close` | Ends every session at once with `drained_by_upgrade`: none is owed a response, and the client's next datagram reaches the new generation. |

**Why a UDP stream that does not transfer is not drained like TCP.** A
stream's UDP sockets are handed to the new generation, which reads
every datagram from its start on; the group keeps its size, so no
client is moved to another worker and no datagram meets an unbound
port. The old generation stops reading and keeps each session's socket
only to send back what that session is still owed. A UDP session with
nothing owed (one-way, or unbounded responses, where a backend speaks
unasked) would otherwise answer a client whose next datagrams already
open a session in the new generation: one client flow served by two
generations. So it closes at once. Each client datagram is read by
exactly one generation, and its responses come back through that one.
During the overlap the two generations count in their own caps, so a
stream may hold up to twice `udp.max_sessions` on the node for the
drain, and ephemeral ports can run short, which shows as
`connect_failed`.

**A UDP stream that transfers has no overlap.** A datagram the new
generation read before its client's session crossed would open a second
session on the backend, so the new workers hold their reads of the
stream's sockets until their transfer is over, and the old workers stop
reading them before they hand their sessions over. Datagrams that
arrive meanwhile wait in the socket's receive queue, sized by
`SO_RCVBUF` and capped by the host's `net.core.rmem_max` (the size in
force is `lorica_stream_udp_slot_rcvbuf_bytes`); what the kernel drops
on a full queue is counted `slot_overflow` on
`lorica_stream_datagrams_dropped_total`, by one generation at a time
when the transfer reaches the park.
[Live transfer](hot-upgrade.md#udp-slot-reads-overflow-and-kept-sessions)
says when to raise `net.core.rmem_max`, and how a session the old
generation keeps goes on being served.

**Before upgrading,** `GET /api/v1/system/upgrade/preview` (SuperAdmin)
answers, for the node it is asked on: the drain delay that will apply,
whether the upload starts a live handoff (not in single-process mode),
whether an earlier generation is still draining, and per bound stream
its established connections or sessions split into those a transfer
would hand over now (`transfer_eligible`) and those the old generation
would drain (`draining`), its `on_upgrade`, the switch that decided
whether it transfers (`transfer`) and its `drains_on_upgrade`.
`lorica upgrade` prints it before uploading (`--preview` prints it,
then the last upgrade's report, and exits), and the dashboard's binary
upgrade confirmation shows it.

**After the upgrade,** the new generation reports per stream how many
connections were handed to it, how many the old one closed at the
deadline and how many finished on their own, in
`lorica_hot_upgrade_stream_connections_total{stream_id, outcome}`
(`transferred`, `drained`, `finished`), and the datagrams the replaced
generation dropped on a UDP stream's full slot sockets in
`lorica_hot_upgrade_stream_slot_overflow_total{stream_id}`, beside the
unchanged `lorica_hot_upgrade_total`, and serves the whole report, with whether
the transfer ran, at `GET /api/v1/system/upgrade/report`. Each
connection or session that crossed has a `transferred` row in the
stream log, written at the handover by the old generation: an event,
not an end, with an empty end reason, so no end-reason filter, SLA
window or end counter takes it in. Its one `ended` row comes from the
generation that ends it, with the counts since accept.
[Hot binary upgrade](hot-upgrade.md#the-drain-report) describes the
whole sequence, the report and chained upgrades.

`drains_on_upgrade` and its badge name the streams whose connections
always drain on a hot upgrade: those whose TLS Lorica terminates or
originates. The same badge, suffixed "opted out", marks a stream that
could transfer but has `transfer_on_upgrade` off.

### A crash of the stream runtime

A process's streams run on their own thread, `lorica-stream`, beside
HTTP. If that thread panics, or a TCP accept loop or a UDP receive loop
panics or ends without having been told to stop, **the process exits**
rather than keep serving HTTP with a stream that no longer reads its
socket. A UDP loop that died silently would otherwise leave its slot in
the port's `SO_REUSEPORT` group, and the kernel would keep handing it a
share of the clients whose datagrams nobody reads.

- In worker mode the worker logs the cause once at error level
  (`the stream runtime died; exiting so the process restarts with its
  streams`, with the stream, protocol and panic message) and exits with
  status 70. The supervisor logs `worker exited` with that status,
  respawns the worker after its usual backoff and replays every live
  stream binding to it, as for any worker crash. The other workers keep
  serving throughout.
- In single-process mode the process logs the same line and exits with
  status 70; systemd restarts it (`Restart=on-failure` in the packaged
  unit). Without systemd, the container's restart policy decides.

What the exit costs: the HTTP requests and stream connections of that
process are cut, and its connections write no access-log row. A panic
inside one connection's or one session's own task is different: it ends
that connection only, the process keeps running, and that connection's
access-log row is lost.

### Which end reason, when

| What happened | End reason of the connections it closes |
|---|---|
| The stream, its backend or the link was removed or moved | `config_removed` |
| The node stopped or restarted | `node_shutdown` |
| A hot upgrade's drain deadline | `drained_by_upgrade` |
| A backend went down, with `close_on_backend_down` | `backend_down` |

A connection already draining keeps the reason of the first drain that
reached it.

---

## Parity verification

"On a par with nginx `stream` and HAProxy `mode tcp`" is checked two
ways before 1.11.0 ships (Story 12.12 of the [PRD](prd/epic-12-v1.11.0.md)):
every Phase 1 row of the PRD's coverage matrix is proved by a named test,
and the performance of streams is measured against nginx on the same
machine.

### The matrix and its scenarios

The rows are the PRD's own: every Feature of the [coverage
matrix](prd/epic-12-v1.11.0.md#coverage-matrix-and-loricas-commitment)
whose Lorica column says P1. What proves each row is written in one
place, the `matrix` column of the scenario registry,
`tests-e2e-docker/l4/scenarios.tsv`, and nowhere else: the report
(`tests-e2e-docker/test-runner/l4/report.py`) reads the P1 rows from the
PRD itself at every run and fails the run when a P1 row has no scenario
proving it, or when a registry row names a row the matrix does not have.
When a matrix row is added, renamed or dropped in the PRD, the next run
names the row that no scenario proves, or the registry entry that no
longer matches a row.

Each registry row is one scenario:

- **Its name** is `<story>-<kind>-<slug>`: the kind is `iv<n>` for an
  Integration Verification of the PRD, `ac<n>` for an acceptance
  criterion a story's e2e plan checked, `matrix` for a matrix row no
  Integration Verification covers, and `x` for another named check a
  story planned.
- **Its profiles** are where it runs. Most run in the L4 phase's own
  profiles, `streams` (worker mode) and `streams-single` (single
  process); the rest run as sections appended to the e2e profiles that
  already build the topology they need, such as the three-node fleet,
  the ACME server, the hot upgrade or the MCP endpoint. The backends are
  real servers where the proof needs one (PostgreSQL, CoreDNS, Redis,
  OpenSSH) and standard-library test servers where a scenario must see
  what the proxy sent, such as the raw ClientHello.
- **Its level**: `full` must pass as written; `partial` may pass with a
  `PARTIAL` line naming the part no test automates (a browser click, the
  real systemd unit), which the release run's notes list; `not-e2e` is a
  matrix row proved by the unit or integration test the row cites
  instead.

Every scenario prints one line, `L4-SCENARIO <name> <PASS|FAIL|PARTIAL>
<detail>`, and the report holds the run to the registry: a scenario that
did not print exactly one line for each of its profiles that ran fails
the run, as does a `FAIL` or a `PARTIAL` from a `full` row. A scenario
that silently did not run is a failure, not a pass. On the release run
every row must report, whatever ran.

Each run writes the scenario table and the parity matrix, every P1 row
with the scenarios that prove it and their results, to
`tests-e2e-docker/results/l4-summary.md`. To produce it locally, with
the machine to itself as the e2e suite requires:

```bash
cd tests-e2e-docker
./run.sh --only-l4 --build   # the L4 phase alone
./run.sh --build             # the release run: every phase, every row
```

In CI, the E2E (L4) job and the pre-existing profiles' job each publish
the rows they ran in their job summary, and the E2E scenario report job
publishes the whole matrix from both jobs' logs together.

### Performance against nginx

The performance phase runs Lorica and nginx `stream` in one compose,
alternately, on the same backends and the same cores, and gates on
ratios only: TCP throughput and proxy CPU per GiB each way, the p99 from
accept to backend connect, and a UDP hold at 80 % of Lorica's session
ceiling with no loss and no eviction, with Lorica's memory per 1,000
sessions reported beside nginx's. The same phase holds HTTP throughput
and p99 against the latest release (NFR1), with and without a stream
configured. The thresholds are Story 12.12's acceptance criteria. The
method, the statistics that decide a verdict and how to run it are in
[Layer-4 parity harness](benchmarks.md#layer-4-parity-harness); in CI
the phase is advisory, and the local release run on the release machine
is the gate.

### 1.11.0 results (2026-12-02)

The release run on a 24-CPU Docker Desktop machine (WSL2, 46.7 GiB),
the machine alone. The scenario matrix comes from the full run on
commit `0b324829`: every pre-existing profile passed, and the L4 report
under `--strict` read 55 PASS, 4 PARTIAL, 3 NOT-E2E. The L4 phase passed
again on `aeb764f3`, which adds an fd budget fix, and the performance
phase of record ran on `6e1cf980`.

| P1 capability | Result |
|---|---|
| TCP proxying | PASS |
| UDP proxying with idle timeout | PASS |
| UDP request/response bounds | PASS |
| TLS passthrough, SNI routing | PASS |
| ALPN routing | PASS |
| TLS termination at L4 | PASS |
| Upstream TLS / mTLS | PASS |
| PROXY protocol v1/v2 send | PASS |
| PROXY protocol v1/v2 accept on streams | PASS |
| PROXY protocol accept on the HTTP listeners | PASS |
| Round robin, least conn | PASS |
| Hash / consistent hash on source | PASS |
| Random / power of two | PASS |
| Latency-aware selection | NOT-E2E, covered by the engine's tests |
| Backup backends | PASS |
| Passive failure detection | PASS |
| Active health: TCP connect | PASS |
| Active health: send/expect | PASS |
| Connection limit per source IP | PASS |
| Connection limit per listener / backend | PASS |
| New-connection rate limit | PASS |
| Bandwidth limit | PASS |
| IP allow/deny | PASS |
| GeoIP | PASS |
| Chosen source address (`proxy_bind`) | PASS |
| Backend TCP keepalive | NOT-E2E, covered by the engine's tests |
| Port ranges | PASS |
| Dynamic reconfiguration | PASS |
| Connection draining | PASS |
| Hot binary upgrade | PASS |
| L4 access log | PARTIAL: rows asserted in the API and in syslog; the dashboard's rendering of them needs a browser |
| L4 metrics | PASS |
| Timeouts connect / idle / total | PASS |
| Upstream DNS re-resolution | PASS |
| IPv6 | PASS |
| Session persistence | PASS |
| Import from an nginx config | NOT-E2E, covered by the dashboard's unit tests |

The other three PARTIALs are outside the matrix and planned so: binding
port 853 with the capability the systemd unit grants (the unit is not
booted in e2e), the pre-existing suite unchanged with PROXY accept off
(at 1.11.0, the review of the test diff since 1.10.7; since 1.12.0 a
mechanical check against the 1.11.2 harness, in which a difference
passes only on a reviewed entry, so the row is full), and the
dashboard's stream form (its request body, not a click).

Against nginx `stream`, on the larger layout (proxy on 2 CPUs with 2
workers):

| Measurement | Lorica / nginx | Threshold |
|---|---|---|
| TCP upload throughput | 0.973 | >= 0.9 |
| TCP upload proxy CPU per GiB | 1.03 | <= 1.15 |
| TCP download throughput | 0.985 | >= 0.9 |
| TCP download proxy CPU per GiB | 1.02 | <= 1.15 |
| Accept to backend connect p99 | 1.07 [0.925, 1.220] | <= 1.5 |
| UDP hold, 21,766 sessions | every run held, no loss, no eviction | every run holds |
| PSS per 1,000 UDP sessions, first fill | 3,493 KiB against 10,070 KiB | reported |

HTTP against 1.10.10 (NFR1), with no stream and with an idle one:
requests per second 1.32 and 1.33 (at least 0.95), p99 at a fixed rate
0.854 [0.797, 0.920] and 0.850 [0.792, 0.912] (at most 1.05). Every
gated check passed. The values behind the ratios are in [Layer-4 parity
harness](benchmarks.md#1110-results-2026-12-02).
