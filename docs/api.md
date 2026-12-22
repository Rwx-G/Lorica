# Management REST API

The dashboard and the `lorica` commands that take the admin password go
through this API, and so can any script. It offers full CRUD for all
entities, session-based auth, rate-limited login and a single fail-closed
authorization middleware.

All endpoints are served on the management port (default `9443`) over HTTPS
(a self-signed certificate generated on first boot; loopback only, so
`curl -k` accepts it). Protected endpoints require a session cookie obtained
via `/api/v1/auth/login`. Reaching the port from another machine is covered
in [installation.md](installation.md#reaching-the-dashboard).

## The endpoint reference

[`lorica-api/openapi.yaml`](../lorica-api/openapi.yaml) is the endpoint
list: every path, method, parameter, request and response schema, and the
role or condition each one answers to. This page does not repeat it. A
second copy of the list is what this page used to carry, and it fell behind
the document without anything noticing; the document cannot, because
`lorica-api/tests/openapi_contract.rs` fails the build whenever the routes
mounted in `lorica-api/src/server.rs` and the paths in `openapi.yaml`
differ.

The API does not serve the document. Read it in the repository, or load it
into any OpenAPI 3 viewer or client generator.

The automation plane has its own document,
[`lorica-api/openapi-automation.yaml`](../lorica-api/openapi-automation.yaml),
because it is a different socket with a different credential; see
[The automation plane](#the-automation-plane) below.

## Authentication

**Login.** `POST /api/v1/auth/login` with `{"username": ..., "password": ...}`
answers with the session cookie `__Host-lorica_session`, set
`HttpOnly; Secure; SameSite=Strict; Path=/`. The `__Host-` prefix makes a
browser refuse the cookie unless it is `Secure`, has `Path=/` and no
`Domain`, so no other host of the site can set or overwrite it; the
management listener speaks TLS only, which the `Secure` attribute needs.
Before 1.11.1 the cookie was `lorica_session` with `Path=/api`; login and
logout also answer with a `Set-Cookie` that expires it, so a browser that
still holds it stops sending it. Login is
limited to 5 attempts per minute per client address; past that it answers `429` with
`Retry-After`.

**Session lifetime.** A session expires after 30 minutes without a request
the user made. Every authenticated request slides that window, except one
sent with `X-Lorica-Background: 1`, which is checked and does not renew it:
the dashboard sets it on its polls, so a tab left open lets its session
expire. Whatever its activity, a session ends 12 hours after its login
(since 1.11.1): a renewal never moves its expiry past that point, so
`session_expires_at` never reads later than it.
`POST /api/v1/auth/logout` ends it at once.

**First login and password resets.** On first run, and after an admin resets
a password, the account must change its password before anything else.
Until it does, the session may only change the password
(`PUT /api/v1/auth/password`), read `GET /api/v1/auth/me` and log out; every
other call answers `403 password_change_required`.

**Changing a password.** Every role may change its own password with
`PUT /api/v1/auth/password` (the dashboard offers it from the sidebar). The
new password must meet the configured policy (`password_min_length`,
`password_require_complexity`, returned by `GET /api/v1/auth/me`). A wrong
current password answers `400`, not `401`, so the session survives a typo.
A successful change ends every session of the account and answers with a
fresh cookie.

**No CSRF token.** The management plane uses no CSRF token: the session
cookie is `SameSite=Strict`, so a browser does not attach it to a request
another site starts.

**Tokens.** The management API authenticates sessions only. Two bearer
credentials exist elsewhere, and neither opens it:

- the `/metrics` scrape token (`prometheus_scrape_token`, or
  `LORICA_PROMETHEUS_SCRAPE_TOKEN`), which only `/metrics` accepts; see
  [security.md](security.md#management-plane-authentication-v160);
- automation tokens, which only the automation listener accepts. They are
  minted on the management plane by a SuperAdmin, from Settings, from
  `/api/v1/automation/tokens` or with `lorica automation token create`
  ([cli.md](cli.md)).

**Roles.** Three roles: `super_admin` (users, settings, DNS providers,
notification channels, config import, upgrades, fleet mutations),
`operator` (full CRUD on routes, streams, backends, certificates, WAF, SLA,
probes, load tests, cache, bans; fleet reads) and
`viewer` (read-only, secrets masked, fleet views hidden). Any role change,
disable or password reset ends the target's sessions at once. The full
model, including the fail-closed default that makes any state-mutating
method Operator minimum, is in
[security.md](security.md#access-control-rbac-v160).

## Conventions

- **Envelope.** A JSON response carries its payload as `{"data": ...}`. An
  error carries `{"error": {"code": ..., "message": ...}}`; branch on `code`.
- **400 and 422.** `400` means the request could not be understood (a
  malformed parameter, a body that does not parse); `422` means it was
  understood and refused on its merits (a value over its cap, a reference to
  no row). Handlers written before that split answer `400` for both,
  except the settings: since 1.12.0 every ranged setting refuses a value
  past its bound with `422`, and two settings left inconsistent with
  each other still answer `400`.
- **A request the API cannot read.** An endpoint refuses a request it
  cannot read before the handler runs, with the same error envelope.
  For a JSON body: `422 unprocessable_entity` for a body that parses
  but does not fit (an unknown field on an endpoint that refuses them,
  as the streams, capture and AD CS bodies do, while the route and
  backend bodies ignore one; a wrong type, a missing field;
  the message names it), `400 bad_request` for a body that is not JSON,
  `415 unsupported_media_type` without `Content-Type: application/json`,
  and `413 payload_too_large` over the endpoint's size limit. A path or
  query parameter that does not parse as its type, a missing required
  query parameter, or an unknown query key where the endpoint refuses
  them (the automation API's `?dry_run=`), is `400 bad_request` naming
  it; so is an upload that is not `multipart/form-data`, and a part
  over the upload's limit is `413 payload_too_large`. Since 1.12.0;
  before, these answered a plain-text body. The automation API answers
  them the same way.
- **429.** Login and the state-mutating endpoints carry per-endpoint
  rate limits, keyed by client address (with the user, for some); a
  refusal answers `429` with `Retry-After`.
- **409 on a follower.** On a fleet follower, a configuration mutation
  answers `409` naming the control plane, unless a break-glass window is
  open ([cluster.md](cluster.md#follower-read-only-and-break-glass)).
- **Pagination.** The log-shaped lists (access logs, audit, the fleet's
  logs) walk back with a keyset cursor on the row id (`before_id`, and
  `next_cursor` where the answer carries one). Each operation in
  `openapi.yaml` documents its own.
- **503 under `--workers`.** A few reads and actions whose data lives in
  each worker rather than in the supervisor that serves this API (the
  response cache purge, the recent-captures ring, the AI-crawler 5-minute
  statistics) answer `503` in worker mode, naming where to read the data
  instead, rather than an empty answer. The operation's entry in
  `openapi.yaml` says when it does.
- **Node filter.** On a control plane, the SLA reads, the audit log, the
  stream access log and the fleet views take `?node=` to read one
  follower's figures.
- **ACME staging by default.** The three ACME issuance endpoints
  (`/api/v1/acme/provision`, `/api/v1/acme/provision-dns` and
  `/api/v1/acme/provision-dns-manual`) order from the Let's Encrypt staging
  directory unless the body sets `"staging": false`. A script that leaves the
  field out gets a certificate browsers do not trust, on purpose: a retry
  loop against production would spend the CA's rate limit for the domain.
  The dashboard always sends the field, unticked for a new certificate.
- **WebSockets.** The access-log stream (`/api/v1/logs/ws`) and the load-test
  progress (`/api/v1/loadtest/ws`) are WebSocket upgrades.

## Areas

`openapi.yaml` groups operations by tag, one per area: authentication and
users, settings, routes, backends, streams, certificates and their issuance
(ACME, DNS providers, AD CS, filesystem export), WAF, AI crawlers, cache and
bans, SLA and probes, load tests, logs, metrics and system status,
notifications, preferences, configuration export and import, audit,
cluster, capture and automation administration. The per-operation detail is
in the document.

Outside the session gate sit only login, logout, the ACME HTTP-01 challenge
path and `/metrics`. `/metrics` is authenticated by default since 1.7.0: the
bearer token in `prometheus_scrape_token` (or
`LORICA_PROMETHEUS_SCRAPE_TOKEN`), or a session cookie (a signed-in browser
sends it, an API client sends it as a header);
`metrics_require_auth = false` restores the open endpoint.
`GET /api/v1/metrics` serves the same document behind the dashboard session,
for a browser.

The role defaults above hold everywhere except where an area states its
own:

| Area | Who |
|------|-----|
| Audit log | Operator+ to list; on a control plane the fleet's trail needs SuperAdmin unless `?node=` names this node's own chain. Verifying the hash chains, one verdict per node, is SuperAdmin |
| AD CS authority | Configuring it is SuperAdmin, using it Operator; see [adcs.md](adcs.md#who-may-do-what) |
| Certificates | Downloading one is Operator+, since a download can carry the private key |
| Cluster (v1.7.0) | Fleet reads Operator+, fleet mutations SuperAdmin; both answer `409` on a node that is not a control plane. `GET /api/v1/cluster/status` is Viewer+. Leaving the fleet and break-glass are SuperAdmin, on the follower. See [cluster.md](cluster.md) |
| Streams (v1.11.0) | Reads Viewer+, writes Operator, as for routes; the fd budget view (`/api/v1/streams/budget`) is Operator+. A named node on the stream access log (`?node=`) needs Operator+. No automation scope and no MCP tier writes a stream, the 1.12.0 fields (`transparent`, `tls_mode: detect` and its rules, `transfer_on_upgrade`) included. See [streams.md](streams.md#management-plane-only) |
| System upgrade | Uploading a binary, its preview (`/api/v1/system/upgrade/preview`, v1.11.0) and the last upgrade's report (`/api/v1/system/upgrade/report`, v1.12.0) are SuperAdmin. See [hot-upgrade.md](hot-upgrade.md#the-upgrade-preview) |
| Notifications | Every write is SuperAdmin except acknowledging the problem alerts of this node's history (`POST /api/v1/notifications/history/acknowledge`, v1.12.0), which is Operator+ and, the history being the node's own, accepted on a follower outside break-glass |
| Capture (v1.8.0) | Arming, editing, reading back and deleting a rule is SuperAdmin (the stored rule spells out what a node records); listing rules, stopping one and reading recent records is Operator+. See [capture.md](capture.md) |
| Automation administration (v1.8.0, v1.9.0) | Tokens and OIDC issuers: SuperAdmin, audited. Route protection records (v1.10.2): Operator. The automation listener serves none of it, so a token can never mint a token |

## The automation plane

The automation routes answer on `--automation-listen`, authenticate with
`Authorization: Bearer <token>` only (no cookie, no session), and are gated
by scope rather than role. A path with no declared scope is reachable by no
token. [automation.md](automation.md) lists every path with its scope, and
[mcp.md](mcp.md) the MCP server built on them; the schemas are in
`openapi-automation.yaml`.

## A first backend and route

Create a route via the REST API:

```bash
# Authenticate
TOKEN=$(curl -sk https://127.0.0.1:9443/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"your-admin-password"}' \
  -c - | grep __Host-lorica_session | awk '{print $NF}')

# Create a backend
curl -sk https://127.0.0.1:9443/api/v1/backends \
  -b "__Host-lorica_session=$TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "address": "127.0.0.1:8080",
    "health_check_interval_s": 10,
    "health_check": {"kind": "http", "path": "/healthz"}
  }'

# Create a route (ids are server-assigned UUIDs returned by the creates above)
curl -sk https://127.0.0.1:9443/api/v1/routes \
  -b "__Host-lorica_session=$TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "hostname": "app.example.com",
    "path_prefix": "/",
    "backend_ids": ["<backend-uuid>"],
    "load_balancing": "peak_ewma",
    "certificate_id": "<certificate-uuid>",
    "waf_enabled": true,
    "waf_mode": "blocking",
    "rate_limit": {"capacity": 50, "refill_per_sec": 100},
    "cache_enabled": true,
    "cache_ttl_s": 300,
    "force_https": true,
    "security_headers": "strict"
  }'
```

The first login with the initial admin password must change it
(`PUT /api/v1/auth/password`) before the creates are accepted.

Or just use the dashboard - it covers all the same operations with zero curl.
