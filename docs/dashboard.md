# Dashboard

The dashboard ships inside the binary and is served on the management port (default 9443). No separate frontend server, no npm, no build step - just open your browser. On a remote host, reach it as
[installation.md](installation.md#reaching-the-dashboard) explains.

<p align="center">
  <img src="screenshots/overview-guide.png" alt="Overview - Getting Started Guide" width="100%">
  <br><em>Getting started guide with interactive setup checklist</em>
</p>

<p align="center">
  <img src="screenshots/overview.png" alt="Overview Dashboard" width="100%">
  <br><em>Overview with the Needs attention block, then traffic, routes, streams and backends, certificates, and security at a glance</em>
</p>

<p align="center">
  <img src="screenshots/routes.png" alt="Routes Management" width="100%">
  <br><em>Routes table with hostname, backends, WAF mode, health status, and TLS</em>
</p>

<p align="center">
  <img src="screenshots/routesDrawer.png" alt="Route Configuration Drawer" width="100%">
  <br><em>Route editor with its settings across seven tabs (General, Routing, Transform, Cache, Security, Protection, Upstream)</em>
</p>

<p align="center">
  <img src="screenshots/security.png" alt="Security - WAF Events" width="100%">
  <br><em>WAF counters by category and the event table, with the rules, blocklist, bans, and audit log one tab away</em>
</p>

<p align="center">
  <img src="screenshots/system.png" alt="System - Workers" width="100%">
  <br><em>System page with worker health, heartbeat latency, CPU/memory gauges, and process metrics</em>
</p>

## Pages

- **Overview** (reworked in 1.11.2) - a header line (version, uptime, CPU, memory, disk), then a **Needs attention** block that lists only what calls for action, red lines before orange ones, each a link to the page where it is dealt with, and one "Nothing to report" line when there is none. Below it one section per domain, every card a link to its page: traffic (HTTP requests in flight, stream connections with rates measured between two refreshes, route and stream SLA over the last hour, latency, the cache once it served a lookup), routes, streams and backends (backend health with the unknown and draining ones, split by what the backends serve once a stream uses one), certificates by source and expiry tier on the settings' thresholds, security (WAF events of the last hour and their top category, bans, the blocklist and when it last refreshed, bot challenges, AI crawler denials and GeoIP blocks with the database's age), the fleet in a cluster only, and operations (workers, probes with the failing ones, alert channels with the failing ones, captures, automation tokens). A line or a card fed by a read the role may not make (pending manual DNS-01 orders, captures, the stream budget and the fleet's drift for an Operator, automation tokens for a SuperAdmin) is neither read nor shown below that role, and a feature that is off takes no space, except "no alert channel enabled", which is itself a risk. Traffic, health and usage figures are this node's; on a control plane a note says which counts are the fleet's. The getting-started guide is shown to Operators and above on a node that is not a follower
- **Routes** - create/edit routes with host matching, path prefixes, load balancing, WAF mode, rate limits, caching, compression (the codings, their order and their levels, since 1.11.0), timeouts, security headers, CORS and the other per-route settings; since 1.11.0 a per-route node selector on a cluster, a per-route cache purge, and a read-only route view for Viewers and on a follower; a route the automation API owns carries an `automation` badge naming its environment and opens read-only, with a hint to update it through the pipeline
- **Streams** (v1.11.0) - the layer-4 TCP and UDP listeners: every stream with its bind state per node, its badges (a failed bind, unbounded UDP responses, a `no_sni` rule, a local backend, an unverified upstream, draining on upgrade), live counters and its refusal, end and dropped-datagram totals; a drawer edits every field in tabs that follow the protocol and the TLS mode (General, Backends, TLS, Connection, UDP, Protection). See [streams.md](streams.md)
- **Backends** - manage backend addresses, weights, the active health check (HTTP path, TCP connect, and since 1.11.0 a named protocol template or a custom send/expect exchange, see [health-checks.md](health-checks.md)), TLS upstream, active connections, and which routes and streams use each backend; on a create the check interval starts empty and takes the Settings default; automation-owned backends carry the same badge
- **Certificates** - upload PEM certificates, view expiry dates, provision via ACME/Let's Encrypt (HTTP-01, DNS-01; the manual DNS-01 flow checks the TXT record's propagation before confirming) or through an AD CS authority
- **Security** - WAF counters for the last hour, the last 24 hours and the events held (the retained table, bounded by `waf_event_retention`, or without a log store the in-memory events since start, labelled as such), refreshed periodically; WAF event table with category filtering, 49 rule toggles, IP ban list with unban button, admin audit log with chain verification (hidden below Operator); on a control plane the events and bans open on this node's own and a node filter switches them to every follower or one, a client can be banned on every node at once (SuperAdmin; the answer names the nodes it could not reach), and the audit tab filters the chains by node
- **SLA** - per-route passive/active SLA side-by-side, latency percentile tables, config editor, CSV/JSON export, and since 1.11.0 a section for each stream's passive SLA (availability, and connect latency on TCP); on a control plane a node picker shows one follower's own figures (never a fleet aggregate: a fleet percentile is not a function of per-node percentiles)
- **Load Test** - test config management with clone, one-click execution, real-time WebSocket progress panel, historical results
- **Probes** - CRUD for synthetic health probes with route selection, HTTP method/path/status/interval/timeout
- **Logs** - the access log: scrollable real-time log stream via WebSocket with green pulsing indicator, and an export that applies the on-screen filters; on a control plane it opens on this node's own log, live, and a node filter switches it to every follower's or one follower's logs, with a node column. A Streams view (since 1.11.0) shows the stream access log, one row per TCP connection, UDP session or refusal, its node filter reading one follower at a time
- **Capture** (v1.8.0) - the rule list with live counters, remaining budget and time to expiry, Disable for Operators, Create / Edit / Delete for SuperAdmins (the form refuses a rule that would record every request on a route unless the operator says so, and shows the expiry the TTL produces as they type), and a "Recent captures" panel over the last 50 records this process emitted, with a whole-record download
- **Cluster** (v1.7.0) - the fleet roster with live sessions, applied configuration generation, resource gauges, per-node certificate entitlement, the node's stream bindings that are not bound, and recent WAF events; since 1.11.0 a flag on a node whose version differs from the control plane's, replication and drift per node, and the join tokens still valid with a withdraw action (SuperAdmin); join-token dialog with the ready-to-paste `cluster join` command, activation and revocation (which names the keys to re-issue); on a follower, the read-only banner with break-glass and leave (since 1.11.0 the node is standalone as soon as the leave answers, without a restart)
- **System** - worker table with PID, health, heartbeat latency; CPU/memory/disk gauges; Lorica's process figures summed over the supervisor and every worker; since 1.11.0 the stream fd budget (each node's descriptor limit, the HTTP and process reserves and each stream's share, on a control plane for every reporting node)
- **Settings** - since 1.11.0 a save sends only the sections that changed, and on a node in a fleet every field is labelled node-local or fleet-wide; appearance (the light/dark theme, saved per user on the server since 1.11.0), notification channels and their history, security header presets, DNS providers (Cloudflare / Route53 / OVH / Alibaba Cloud DNS), ban rules, network allow / deny lists and the automation listener's allowed CIDRs, PROXY protocol on the HTTP and HTTPS listeners and its trusted peers (since 1.11.0), observability (the OpenTelemetry exporter, and since 1.11.0 `metrics_require_auth` and the write-only Prometheus scrape token), log export (syslog and OTLP logs, one switch per event kind on each sink, per-sink test), GeoIP / ASN databases, AI crawler policy (since 1.11.0 also the spoofing fallback and the injected headers), the AD CS authority, team (users and roles, and since 1.11.0 the password policy), automation tokens (scopes, lifetimes, and hostname patterns and backend CIDRs asked for only once a scope they bound is ticked; the form names the MCP tier a scope set makes and warns when it spans two; the token is shown once, revocation keeps the row), route protection records (v1.10.2, Operator: what a protected route an automation token deleted or moved off a name held, with a confirmed clear), global configuration (since v1.9.0 also the active-probe cap, the load-test ceilings, the strict flood rate, the header timeout and the idle connection timeout; since 1.11.0 the management certificate and key paths, the stream access log retention, the drain timeout `worker_drain_timeout_s` and the stream listening socket cap), preference memory, binary upgrade (the upgrade signing key path, and a confirmation that shows the upgrade preview, see [hot-upgrade.md](hot-upgrade.md)), certificate filesystem export zone + ACL editor, config export / import with diff preview
- **Sidebar** - the version this node runs, the signed-in user, a password change open to every role (since 1.11.0), and sign out. Background polling does not renew a session, so a tab left alone signs out after 30 minutes, and since 1.11.1 every session ends 12 hours after sign-in
