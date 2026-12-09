# API Design and Integration

> **Baseline note.** The endpoint list below is the v1.0 planning subset
> and predates the RBAC, ACME, AI-crawler, audit-log, hot-upgrade,
> cluster, and automation routes. There are now **two** authoritative,
> always-current contracts, and both are enforced against the axum
> route tables by `lorica-api/tests/openapi_contract.rs`:
>
> - `lorica-api/openapi.yaml` - the management plane, scanned against
>   `src/server.rs`.
> - `lorica-api/openapi-automation.yaml` - the automation plane, held
>   against `route_table()` in `src/automation/router.rs`, the declared
>   table both automation routers are built from. The test additionally
>   checks that the scope each operation documents is the scope the gate
>   applies.
>
> Automation paths never appear in `openapi.yaml`: that document declares
> one server and one security scheme (the session cookie), which is false
> of the automation plane. A reader who checks only the first misses the
> entire automation surface. [docs/api.md](../api.md) is the
> human-readable summary of the management plane: authentication,
> conventions and areas, with the endpoint list left to `openapi.yaml`.

## API Integration Strategy

**API Integration Strategy:** Two independent REST surfaces over HTTPS, on two separate listeners.

- **Management plane** (`--management-port`, loopback, always on). JSON request/response bodies, path prefix `/api/v1/`. All state mutations for a human operator go through it; the embedded dashboard and the `lorica` CLI subcommands are pure consumers.
- **Automation plane** (`--automation-listen`, opt-in, off when the flag is absent). Its own socket, its own accept loop, its own contract. Unlike the management listener it is not loopback by construction, because an automation usually runs on another host.

The two planes deliberately share no credential and no socket. A request arriving on the automation listener with a valid `__Host-lorica_session` cookie and no `Authorization` header is a 401, and the cookie is never read: there is no cookie layer, no CSRF layer and no session store in the automation router.

**Authentication (management plane):** Session-based. Login returns an HTTP-only secure cookie (`__Host-lorica_session`, `Secure`, `SameSite=Strict`, `Path=/`, no `Domain`, as the `__Host-` prefix requires; `lorica_session` with `Path=/api` before 1.11.1). Sessions are **persisted**: the `sessions` table in SQLite is the source of truth, and the in-memory `HashMap` in front of it is a cache rebuilt from the table at startup, both keyed by the SHA-256 of the session id rather than the id the cookie carries (since 1.11.1), so sessions survive a restart rather than being dropped with the process. A lookup that misses the cache falls back to the table. Expiry is a 30-minute sliding window refreshed on use and capped 12 hours after the login (since 1.11.1), and a GC tick purges both the cache and the rows past `expires_at`. In worker mode the supervisor owns the only session store; workers never read or write sessions. Rate limiting on the login endpoint (5 attempts per minute, keyed by client IP).

**Authentication (automation plane):** Never a session. The bearer value is either a static scoped token (`<public_id>.<secret>`, minted by `lorica automation token create`) or a GitLab OIDC ID token; the mode is chosen by the shape of the value, never by anything the caller can set separately, and both refusal paths answer the same 401 body so a caller cannot learn which mode was tried. The precise reason goes to the audit row alone.

**Authorization (automation plane):** By scope, never by RBAC role. The vocabulary is a closed enum, `AutomationScope` in `lorica-automation-policy/src/scope.rs` (re-exported by `lorica-config`'s token model), whose `ALL` is the one list every restatement is checked against; it covers the environment resource (read and write), one read grant per family the plane exposes, the route, backend and certificate writes the MCP config tier is built on, and `settings:write` for the admin tier's one path. Each path declares the scope it requires, in `required_scope`, for its verb; a path declaring none is reachable by no token at all, including one carrying every scope, so a newly added path cannot silently inherit the widest grant. Two paths declare the third state, "any live token": `GET /automation/v1/whoami`, which reports the presented credential back to its own holder and discloses nothing the caller did not present, and `/automation/v1/mcp`, whose gate is inside the request, since an MCP message names its own tool and every tool call is authorized against the presented token's scopes in the same matrix. A token additionally carries the hostname patterns it may claim and the backend CIDRs it may point them at, when it carries a scope those grants bound.

**Read surface (automation plane):** The read paths added in v1.9.0 are wrappers over the management handlers, calling the same functions and re-wrapping the rows rather than recomputing them: two surfaces that answer one question independently drift, and on a read surface the drift is a field one of them stopped stripping. Every collection there is paginated with a server-side row cap the caller cannot raise, because the consumer is a language model reading on an operator's behalf.

**Write surface (automation plane):** The route, backend, certificate-binding, renewal and settings writes added in v1.9.0 run the management handler's own body (the `_as` split in `routes/crud.rs`, `backends.rs`, `acme/renewal.rs` and `settings.rs`) with the token as the actor. What the plane adds is authorization: the token's grants on what a write claims and on the row it targets, checked by a guard (`lorica-api/src/target.rs`) inside the store closure that writes; the withheld route fields; the controls that may only be strengthened; the settings allowlist with its bounds; and `?dry_run=true`, the preview (`lorica-api/src/preview.rs`), which runs the same body and stops before the store. The rules are data in `lorica-automation-policy` (the settings allowlist, the withheld fields, the one-way protections), which `lorica-mcp` reads too; the handlers live in `lorica-api/src/automation/write.rs` and the predicates that weigh a row in `lorica-api/src/automation/protections.rs`.

**Network gate (automation plane):** The listener refuses to start while `automation_allowed_cidrs` is empty. A source outside the allowlist is dropped at TCP accept, before the TLS handshake, so it never sees a 401 or a 403. Behind that sit the same pre-authentication budgets the cluster enrollment listener uses (a global handshake permit, a per-source concurrency slot, a per-source attempt window), with values sized for pipeline traffic. The allowlist is re-read on each accept, so narrowing it takes effect without a restart.

**Audit:** Every automation request is recorded by the outermost layer of the automation router, whatever the outcome.

**Request units (both planes, v1.9.0):** A store write commits on the blocking pool whether or not its request is still awaited, and hyper drops the request future when the client goes away, so a reload signal and an audit row awaited after the commit could be lost with the client. Each plane therefore runs a request that may write as one task the request awaits but does not own (`lorica-api/src/db.rs`): on the management plane every request that is not a read, through one router layer (`detach_mutations`) rather than a call per handler, and on the automation plane every request, its audit row included. A unit outlives its connection, so the connection budgets no longer bound it: each plane has its own semaphore, taken before the task starts, so a client that leaves while waiting for a slot starts nothing, and an abandoned unit keeps its slot until it ends. Units run on the process's task tracker, which a shutdown closes and waits on for up to 10 seconds, so a unit between its commit and its row is finished rather than cut. `lorica_detached_request_units{plane}` is the number in flight. Reads stay on their connection, where a disconnect cancelling them is the right behaviour.

**Versioning:** Management API path prefix `/api/v1/`. Version bump only on breaking changes. Non-breaking additions (new fields, new endpoints) don't require version bump.

## API Endpoints

Everything below is the v1.0 planning subset of the **management plane**.
The automation plane is a separate surface under `/automation/v1/`, and
its live shape is `lorica-api/openapi-automation.yaml`:

- `GET /automation/v1/whoami` (no scope; any live token) - what the presented credential is. Reaches nothing else, so it is the call an automation makes to check that its credential is still live and still carries the scopes it expects, and the call the MCP server makes at startup to discover its own tier.
- `GET /automation/v1/environments` (`environments:read`) - list the environments this token owns.
- `GET /automation/v1/environments/{name}` (`environments:read`)
- `PUT /automation/v1/environments/{name}` (`environments:write`) - one idempotent create-or-replace covering a route, its backends, a certificate binding and a lifetime, applied in a single transaction.
- `DELETE /automation/v1/environments/{name}` (`environments:write`) - also done by the reaper once `expires_at` has passed.
- The read surface (`logs:read`, `waf:read`, `sla:read`, `cluster:read`, `backends:read`, `routes:read`, `certificates:read`), the write surface (`routes:write`, `backends:write`, `certificates:write`), `PUT /automation/v1/settings` (`settings:write`) and `POST /automation/v1/mcp` (any live token) - v1.9.0, listed with their scopes in `openapi-automation.yaml`.
- `GET /automation/v1/streams` and `GET /automation/v1/streams/status` (`streams:read`), and `GET /automation/v1/stream-logs` (`streams:read` and `logs:read`) - v1.11.0, in the read tier and behind the MCP read tools `lorica_streams`, `lorica_stream_status` and `lorica_stream_logs`. Streams are read on this plane and never written: there is no stream write scope, and only `GET` is declared on these paths (`docs/automation.md`).

### Authentication

**POST /api/v1/auth/login**
- **Purpose:** Authenticate admin and create session
- **Request:**
```json
{
  "username": "admin",
  "password": "string"
}
```
- **Response:**
```json
{
  "must_change_password": false,
  "session_expires_at": "2026-03-28T22:00:00Z"
}
```

**PUT /api/v1/auth/password**
- **Purpose:** Change the signed-in user's own password (any role). Required on first login and after an admin reset; since v1.11.0 the server refuses every other call of such a session with `403 password_change_required`
- **Request:**
```json
{
  "current_password": "string",
  "new_password": "string"
}
```
- **Response:**
```json
{
  "message": "Password updated"
}
```

### Routes

**GET /api/v1/routes**
- **Purpose:** List all configured routes
- **Response:**
```json
{
  "routes": [
    {
      "id": "uuid",
      "hostname": "example.com",
      "path_prefix": "/",
      "backends": ["uuid1", "uuid2"],
      "certificate_id": "uuid",
      "load_balancing": "round_robin",
      "waf_enabled": false,
      "enabled": true,
      "health_summary": {"healthy": 2, "degraded": 0, "down": 0}
    }
  ]
}
```

**POST /api/v1/routes**
- **Purpose:** Create a new route
- **Request:**
```json
{
  "hostname": "example.com",
  "path_prefix": "/",
  "backend_ids": ["uuid1"],
  "certificate_id": "uuid",
  "load_balancing": "round_robin"
}
```
- **Response:** Created route object (201)

**GET /api/v1/routes/:id**
- **Purpose:** Get route details with full backend and cert info

**PUT /api/v1/routes/:id**
- **Purpose:** Update route configuration

**DELETE /api/v1/routes/:id**
- **Purpose:** Delete route (with confirmation token to prevent accidental deletion)

### Backends

**GET /api/v1/backends**
- **Purpose:** List all backends with health status

**POST /api/v1/backends**
- **Purpose:** Add a new backend
- **Request:**
```json
{
  "address": "192.168.1.10:8080",
  "weight": 100,
  "health_check_enabled": true,
  "health_check_interval_s": 10,
  "tls_upstream": false
}
```

**GET /api/v1/backends/:id**
- **Purpose:** Get backend details including metrics

**PUT /api/v1/backends/:id**
- **Purpose:** Update backend configuration

**DELETE /api/v1/backends/:id**
- **Purpose:** Remove backend (triggers graceful drain if active connections exist)

### Certificates

**GET /api/v1/certificates**
- **Purpose:** List all certificates with expiry status

**POST /api/v1/certificates**
- **Purpose:** Upload a certificate (multipart: cert PEM + key PEM)

**GET /api/v1/certificates/:id**
- **Purpose:** Get certificate details (chain, domains, expiry)

**DELETE /api/v1/certificates/:id**
- **Purpose:** Delete certificate (blocked if routes still reference it)

### Status & System

**GET /api/v1/status**
- **Purpose:** Overall proxy status (routes count, backends health, certs expiry, uptime)

**GET /api/v1/system**
- **Purpose:** Host system metrics (CPU, RAM, disk, process metrics)

**GET /api/v1/logs**
- **Purpose:** Query access logs (params: route_id, status_code, time_from, time_to, search, limit, offset)

**GET /api/v1/metrics**
- **Purpose:** Prometheus-formatted metrics endpoint

### Configuration

**POST /api/v1/config/export**
- **Purpose:** Export full configuration as TOML
- **Response:** TOML file download

**POST /api/v1/config/import**
- **Purpose:** Import configuration from TOML (multipart upload)
- **Request:** TOML file upload
- **Response:** Preview of changes (added, modified, removed) - requires subsequent confirmation

**POST /api/v1/config/import/confirm**
- **Purpose:** Confirm and apply a previewed import
