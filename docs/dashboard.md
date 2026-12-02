# Dashboard

The dashboard ships inside the binary and is served on the management port (default 9443). No separate frontend server, no npm, no build step - just open your browser. On a remote host, reach it as
[installation.md](installation.md#reaching-the-dashboard) explains.

<p align="center">
  <img src="screenshots/overview-guide.png" alt="Overview - Getting Started Guide" width="100%">
  <br><em>Getting started guide with interactive setup checklist</em>
</p>

<p align="center">
  <img src="screenshots/overview.png" alt="Overview Dashboard" width="100%">
  <br><em>Overview cockpit with system health, routes, security, and performance at a glance</em>
</p>

<p align="center">
  <img src="screenshots/routes.png" alt="Routes Management" width="100%">
  <br><em>Routes table with hostname, backends, WAF mode, health status, and TLS</em>
</p>

<p align="center">
  <img src="screenshots/routesDrawer.png" alt="Route Configuration Drawer" width="100%">
  <br><em>Route editor with 50+ settings across 7 tabs (General, Routing, Transform, Protection, Security, Cache, Upstream)</em>
</p>

<p align="center">
  <img src="screenshots/security.png" alt="Security - WAF Rules" width="100%">
  <br><em>49 WAF rules with per-rule toggle, covering SQLi, XSS, SSRF, Log4Shell, XXE, and more</em>
</p>

<p align="center">
  <img src="screenshots/system.png" alt="System - Workers" width="100%">
  <br><em>System page with worker health, heartbeat latency, CPU/memory gauges, and process metrics</em>
</p>

## Pages

- **Overview** - cockpit dashboard with section helpers, setup checklist, system/route/security/performance cards; the WAF card and its top category count the rolling last hour
- **Routes** - create/edit routes with host matching, path prefixes, load balancing, WAF mode, rate limits, caching, timeouts, security headers, CORS, and 25 other per-route settings; a route the automation API owns carries an `automation` badge naming its environment and opens read-only, with a hint to update it through the pipeline
- **Backends** - manage backend addresses, weights, health check type (TCP/HTTP), TLS upstream, active connections; automation-owned backends carry the same badge
- **Certificates** - upload PEM certificates, view expiry dates, provision via ACME/Let's Encrypt (HTTP-01, DNS-01)
- **Security** - WAF counters for the last hour, the last 24 hours and the events held (the retained table, bounded by `waf_event_retention`, or without a log store the in-memory events since start, labelled as such), refreshed periodically; WAF event table with category filtering, 49 rule toggles, IP ban list with unban button, admin audit log with chain verification; on a control plane the events and bans open on this node's own and a node filter switches them to every follower or one, and the audit tab filters the chains by node
- **SLA** - per-route passive/active SLA side-by-side, latency percentile tables, config editor, CSV/JSON export; on a control plane a node picker shows one follower's own figures (never a fleet aggregate: a fleet percentile is not a function of per-node percentiles)
- **Load Tests** - test config management with clone, one-click execution, real-time WebSocket progress panel, historical results
- **Active Probes** - CRUD for synthetic health probes with route selection, HTTP method/path/status/interval/timeout
- **Access Logs** - scrollable real-time log stream via WebSocket with green pulsing indicator; on a control plane it opens on this node's own log, live, and a node filter switches it to every follower's or one follower's logs, with a node column
- **Capture** (v1.8.0) - the rule list with live counters, remaining budget and time to expiry, Disable for Operators, Create / Edit / Delete for SuperAdmins (the form refuses a rule that would record every request on a route unless the operator says so, and shows the expiry the TTL produces as they type), and a "Recent captures" panel over the last 50 records this process emitted, with a whole-record download
- **Cluster** (v1.7.0) - the fleet roster with live sessions, applied configuration generation, resource gauges, per-node certificate entitlement and recent WAF events, join-token dialog with the ready-to-paste `cluster join` command, activation and revocation (which names the keys to re-issue); on a follower, the read-only banner with break-glass and leave
- **System** - worker table with PID, health, heartbeat latency; CPU/memory/disk gauges
- **Settings** - notification channels, security header presets, DNS providers (Cloudflare / Route53 / OVH), ban rules, network allow / deny lists and the automation listener's allowed CIDRs, OpenTelemetry exporter, log export (syslog and OTLP logs, one switch per event kind on each sink, per-sink test), GeoIP / ASN databases, AI crawler policy, team (users and roles), automation tokens (scopes, lifetimes, and hostname patterns and backend CIDRs asked for only once a scope they bound is ticked; the form names the MCP tier a scope set makes and warns when it spans two; the token is shown once, revocation keeps the row), route protection records (v1.10.2, Operator: what a protected route an automation token deleted or moved off a name held, with a confirmed clear), global configuration (since v1.9.0 also the active-probe cap, the load-test ceilings, the strict flood rate, the header timeout and the idle connection timeout), binary upgrade, certificate filesystem export zone + ACL editor, config export / import with diff preview
- **Theme** - light/dark mode toggle
