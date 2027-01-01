# Data Models and Schema Changes

> **Status: the per-table sections below are HISTORICAL. They are the
> v1.0 design round (7 tables, 4 indexes) and are not maintained.**
>
> Read them for the reasoning behind the original shape. Do not read
> them as a description of the running database: the column lists are
> v1.0 columns. Audit M-24 (v1.5.2) prepended the first version of this
> banner ; it was refreshed during the v1.8.0 cycle.
>
> **What is true today.** The configuration database's schema version
> is `SCHEMA_HEAD`, the last entry of `REPLAYED` (below); this banner
> no longer quotes it or a table count, which it used to do and which
> drifted with every cycle that added a migration. Captured traffic is not in
> it: a capture rule is a row, the captured bodies are files on disk.
>
> ## Where the migrations actually live
>
> The authoritative history is two constants in
> `lorica-config/src/store/mod.rs`, read in order: `MIGRATIONS`, a slice
> of `(version, fn)` pairs from 1 in ascending order up to
> `REPLAYED_AFTER`, followed by `REPLAYED`, the versions above it as
> `Replayed` steps. `ConfigStore::run_migrations` applies both, and the
> test helper `every_migration()` iterates both, in that order. Start
> there. Together they are the only place that enumerates the whole
> history; `MIGRATIONS` alone stops at the floor.
>
> **`lorica-config/src/migrations/` is not that list.** The directory
> holds `.sql` batch files for some of the earliest versions only. Every
> other version is a Rust function in `store/mod.rs` or a `Replayed`
> step, carrying its DDL inline. A reader who follows the directory
> alone misses every table added since v1.6.0. The filenames also
> drift from the version numbers past 16: `017_acme_method.sql` is version 19 and
> `019_sessions.sql` is version 21, and no `018_*.sql` exists.
>
> ## How the runner applies them
>
> Each version applied is recorded in a row of its own in
> `schema_migrations`, a fresh database included. The runner then
> follows two rules, either side of the `REPLAYED_AFTER` constant, the
> last migration v1.11.0 shipped:
>
> - Up to it (`MIGRATIONS`, a list of functions), a version is applied
>   when it is above the highest one recorded, the rule every release
>   has used.
> - Above it (`REPLAYED`), every migration runs on every open, whatever
>   is recorded,
>   and a version not recorded yet is recorded. From v1.11.0 on, a patch
>   line and the next minor add migrations at the same time, and the
>   minor renumbers its own after each patch it takes in, so a recorded
>   number no longer proves that this build's body ran: a database opened
>   by a pre-merge build of the minor records the minor's migration under
>   the number the patch's now holds, and a pre-merge build of the minor
>   opening a patch's database skips its own migration of that number
>   the same way. Running the whole tail heals either database the first
>   time a build carrying this runner opens it.
>
> So a migration above the floor runs on its own output at every start,
> and must never write data: a backfill or a default written there would
> rewrite operator data at every start, undoing every edit made since.
> That is enforced by the type, not by review. A migration above the
> floor is not a function but a `Replayed` step, data the runner turns
> into DDL, one statement at a time: `AddColumn` (a column added when
> absent), `AddColumns` (several columns of one table, each added when
> absent), `AddColumnToTables` (one column added to each of several
> tables where absent) or `CreateTable` (`CREATE TABLE IF NOT EXISTS`).
> A migration keeps one version whatever it adds, so the minor's numbers
> move only by the patch's count at merge-back. No step can hold an
> `UPDATE`, `INSERT` or `DELETE`, and a field that tries to append a
> further statement is refused when the step runs
> (`a_replayed_step_cannot_carry_a_second_statement`). A compile-time
> assertion holds the two lists to meeting at the floor. The
> `every_migration_above_the_floor_is_a_no_op_on_its_own_output` test
> replays every step on a store holding rows and compares the schema and
> every row of every table before and after. A new kind of DDL (an
> index, say) is a new `Replayed` variant, idempotent by construction.
>
> Data a new column needs is written by application code, and code that
> runs at every start must be idempotent by nature, as the AD CS issuer
> backfill for `issuer_cert_pem` is. A data step that must run exactly
> once (a rewrite of stored values like migrations 68 and 70, a
> subscription to a new alert type like 74 and 80, a table rebuilt like
> 55) has no migration number to hang on above the floor, because those
> numbers are not identities there. It gets a table of its own that
> records each step done under a stable name, a text key chosen once and
> never reused, and runs when its name is absent, so renumbering at
> merge-back cannot make it run twice or never. No such step exists
> yet; the first one to need it adds that table, beside `REPLAYED`.
>
> `schema_version` still reports the highest version recorded. Both
> sides of the cluster handshake offer `handshake_schema_version`
> instead, the recorded version capped at the last one their build
> lists, so the gate compares two builds: a follower rolled back onto a
> database a newer build migrated is refused under a control plane whose
> build is ahead of it, and a control plane rolled back the same way
> still admits the followers on its own build (see `docs/cluster.md`,
> running a mixed-version fleet).
>
> ## The rest of the current sources
>
> - `lorica-config/src/store/mod.rs` - besides `MIGRATIONS`, the
>   `column_exists` / `add_column_if_absent` helpers that make the
>   post-22 migrations idempotent for databases upgraded from the
>   pre-tracked runner, which already carry those columns.
> - `lorica-config/src/store/*.rs` - roughly one module per table
>   (`routes.rs`, `backends.rs`, `certs.rs`, `capture.rs`,
>   `automation_token.rs`, `oidc_issuer.rs`, `cluster_*.rs`, ...), each
>   holding the SELECT / INSERT / UPDATE queries against the current
>   column set.
> - `lorica-config/src/models/` - the Rust struct shape that round-
>   trips through serde for the API. Field names match the column
>   names ; field doc-comments explain when each was added.
> - `lorica-config/src/canonical.rs` - the cluster replication blob.
>   `CANONICAL_FORMAT_VERSION` is `4`; it moved from 1 to 2 during the
>   v1.8.0 cycle, to 3 in v1.11.0 (streams, their backend links and
>   the typed backend health check) and to 4 in v1.12.0 (the Phase 2
>   stream and balancing shapes). The number moves once per release,
>   not once per field, guarded by a shape digest rather than by the
>   integer alone.
>
> Further SQLite databases exist outside `lorica-config` and are
> not migrated by `MIGRATIONS`. They create their tables with
> `CREATE TABLE IF NOT EXISTS` at open time:
>
> - `access-log.db` via `lorica-api/src/log_store.rs`: `access_logs`,
>   `waf_events`, `notification_history`, `audit_log`, `audit_log_meta`,
>   `audit_log_fanned_in_backup`, since v1.11.0
>   `stream_access_logs` (created by `lorica-api/src/stream_logs.rs`),
>   and since v1.12.0 `notification_acknowledgement`, the node's "seen
>   up to" mark over its problem alerts, never replicated.
> - `cluster-telemetry.db` via `lorica-fleet/src/telemetry_store.rs`
>   on a control-plane node: `fleet_access_logs`, `fleet_waf_events`,
>   `fleet_bans`, and since v1.11.0 `fleet_stream_logs`.
> - `traffic-history.db` via `lorica-api/src/traffic_history/store.rs`,
>   since v1.12.2: `traffic`, counts per route, node and time span, and
>   on a control plane its followers' too
>   ([Traffic History](./traffic-history.md)).
>
> ## Notable additions since v1.0, by cycle
>
> - Through v1.5.x: `sessions`, `bot_pending_challenges`,
>   `cert_export_acls`, `dns_providers`, `probe_configs`,
>   `probe_results`, `sla_buckets`, `sla_configs`, `load_test_configs`,
>   `load_test_results`, `waf_custom_rules`, `ai_crawlers_custom`.
> - v1.6.0 (migrations up to 46): `users` replaced `admin_users`
>   (migration 22, RBAC backfill, `admin_users` dropped), and sessions
>   gained a role column.
> - v1.7.0 (migrations 47-54, cluster): `acme_challenges`,
>   `cluster_state`, `cluster_ca`, `cluster_nodes`,
>   `cluster_join_tokens`, `cluster_revoked_serials`,
>   `cluster_identity`, `cluster_secrets`, `cluster_replica`.
> - v1.8.0 (migrations 56-61, capture and CI automation):
>   `capture_rules`, `api_tokens`, `automation_environments`,
>   `oidc_issuers` (plus its `ca_pem` column at 60). Routes and
>   backends gained `managed_by`, routes `waf_body_scan_max_bytes`
>   (61), and `CANONICAL_FORMAT_VERSION` became 2.
> - v1.9.0 (migration 62): no table, no column, no row. It exists for
>   the schema version alone: `downstream_idle_timeout_s` joined the
>   replicated settings blob,
>   and a follower behind on schema is refused at the handshake rather
>   than handed a field it cannot decode. `CANONICAL_FORMAT_VERSION`
>   stays 2 (the reason is on `CANONICAL_SHAPE_DIGEST`).
> - v1.9.2 (migration 63): no table; notification channels saved with
>   an explicit alert-type list are subscribed to the log-store alerts.
> - v1.10.0 (migrations 64-66, AD CS): `adcs_authority` and the
>   certificate columns that reference it, the matching alert
>   subscription (65), and the authority's allowed-template list (66).
>   The authority never replicates.
> - v1.10.2 (migrations 67-68): `route_protection_records` and
>   `route_protection_record_names` (67), node-local, never replicated
>   or exported; 68 adds nothing and rewrites every stored route name
>   and record name to the canonical form
>   (`route_selection::canonical_hostname`).
> - v1.10.3 (migration 69): `routes.case_insensitive_paths`, default 0,
>   replicated with the route.
> - v1.10.5 (migration 70): no table, no column. It runs 68's rewrite
>   again, now that the canonical form writes a bracketed IPv6 literal
>   in its RFC 5952 spelling, with 68's policy for two routes holding
>   spellings of one address.
> - v1.11.0 (migrations 71-81, layer-4 streams): `streams` and
>   `stream_backends` (71), the link table to the backends routes use,
>   both cascading; `backends.health_check_json` (72), the typed health
>   check beside the legacy `health_check_path`, which 1.11.0 keeps
>   writing for a rollback; `cluster_nodes.reserved_ports_json` (73),
>   the listener ports a follower last reported in its heartbeat; the
>   stream engine (75), UDP (76), TLS (77) and protection (78) settings
>   as columns of `streams`, with `stream_backends.backup`, `rule` and
>   `max_active`; `stream_sla_configs` and `stream_sla_buckets` (79);
>   the stream alert subscriptions for channels saved with an explicit
>   type list (74, 80); and `routes.compression_encodings` (a JSON list,
>   default every coding, gzip first) with
>   `routes.compression_gzip_level`, `compression_brotli_level` and
>   `compression_zstd_level` (81, default 6), replicated with the
>   route. Every one is additive, so 1.10.7 still opens the database
>   after a rollback (`docs/hot-upgrade.md`, "Rollback"). The column
>   sets are the `STREAM_*_COLUMNS` constants beside the migrations.
> - v1.11.2 (migrations 82-84), the first above the floor:
>   `certificates.acme_contact_email` (82), the contact an ACME
>   certificate renews with; `certificate_renewals` (83) and its
>   `leaf_fingerprint` (84), each certificate's last renewal attempt,
>   the issuing node's own state, not replicated.
> - v1.11.3 (migration 85): `certificates.issuer_cert_pem`, the
>   certificate that issued a leaf when the served bundle stops before
>   it, replicated with the certificate so every node can staple.
> - v1.12.0 (migrations from 86, Epic 12 Phase 2, numbered from 85
>   until 1.11.3's migration 85 was taken in): `load_balancing_ext`
>   on `routes` and `streams` (86), nullable, where an algorithm 1.11.x
>   does not know (`p2c`) is stored so that `load_balancing` holds only
>   values a rolled-back 1.11.x reads; and `streams.transparent` (87),
>   default 0. Both replicate with their row. Migration 88 (Story 12.14)
>   adds `backends.health_check_port` and
>   `backends.health_check_enabled_ext`, both nullable with no default:
>   the port every probe targets instead of the traffic port, and where
>   an enabled check a 1.11.x binary cannot run (a UDP kind, or any kind
>   with a check port) records that it is enabled and why, while
>   `health_check_enabled` holds 0 for it so a rolled-back node does not
>   probe it. The port replicates with the backend; the canonical blob
>   carries one logical `health_check_enabled`, not the two columns.
>   Migration 89 (Story 12.15) adds five nullable columns to `streams`
>   with no default, `STREAM_DETECT_COLUMNS` beside the migrations:
>   `tls_mode_ext` and `match_rules_ext` (TEXT, the mode and the JSON
>   rules), `no_sni_acknowledged_ext`, `clienthello_timeout_ms_ext` and
>   `silent_client_acknowledged_ext` (INTEGER). Only a `detect` stream
>   fills them; its `tls_mode`, `match_rules`, `no_sni_acknowledged` and
>   `clienthello_timeout_ms` then hold `none`, `[]`, 0 and NULL, values a
>   rolled-back 1.11.x parses, and its links keep their rules. The
>   reader honours them only while `tls_mode` still holds `none`, and
>   reads an unknown mode or rule there as the 1.11 columns say, with a
>   warning (`tls_to_columns` and `tls_from_columns` in
>   `lorica-config/src/store/streams.rs`). The canonical blob carries the
>   one logical `tls_mode`, `detect` included, not the columns.
>   Migration 91 (issue #88) runs no statement: the setting it stands
>   for, `ip_blocklist_extra_source_urls`, is a key of the
>   `global_settings` key-value table. It replicates, and a follower
>   refuses a setting it does not know, so the version moves for the
>   handshake to turn an older follower away first.
>   Migration 90 (Story 12.16) adds `streams.transfer_on_upgrade`,
>   `INTEGER NOT NULL DEFAULT 1`: whether a hot upgrade hands the
>   stream's connections to the new generation, on for every existing
>   row. A rolled-back 1.11.x binary never names it, so its inserts take
>   the default. It replicates with the stream, in the canonical blob's
>   format 4 behind a serde default of true. The same story adds two
>   keys to the `global_settings` key-value table, no migration needed:
>   `stream_transfer_on_upgrade` (`true` by default) and
>   `stream_transfer_timeout_ms` (1000 by default, 100 to 10000), both
>   replicated fleet policy in `CanonicalGlobalSettings` with serde
>   defaults, both ignored by a 1.11.x settings reader, which skips keys
>   it does not know.
>   All of them are additive for 1.11.2 and 1.11.3
>   (`migrations_after_1_11_2_and_1_11_3_are_additive`; `docs/hot-upgrade.md`,
>   "From 1.12.0 back to 1.11.x").
>
> The `Route` table grew from 9 columns to 30+ (basic-auth,
> stale-while-revalidate, rate-limit struct, geoip, mTLS, forward-auth,
> mirror, response-rewrite, header-rules, traffic-splits,
> bot-protection, group-name, `managed_by`, ...). The
> `NotificationChannel` enum gained `Slack` (v1.4.0) ;
> `UserPreference.value` gained additional variants.
>
> A full rewrite is `feat`-shaped and not scheduled (no `docs/backlog.md` row carries it) ;
> for now, treat the sections below as the v1.0 reference baseline and
> the pointers above as current.

## New Data Models

### Route

**Purpose:** Defines a proxy route mapping incoming requests to backend servers.
**Integration:** Read by the `ProxyHttp` implementation to make routing decisions. Stored in SQLite, loaded into memory at startup and updated via command channel.

**Key Attributes:**
- `id`: TEXT (UUID) - Primary key
- `hostname`: TEXT - Incoming hostname to match (e.g., `example.com`)
- `path_prefix`: TEXT - Path prefix to match (default: `/`)
- `certificate_id`: TEXT (nullable, FK) - Associated TLS certificate
- `load_balancing`: TEXT - The balancing algorithm, a `LoadBalancing` variant (`lorica-config/src/models/enums.rs`, the one list). Since 1.12.0 it holds only an algorithm 1.11.x can read: `p2c` is stored as `least_conn` here
- `load_balancing_ext`: TEXT (nullable, since 1.12.0) - The algorithm a 1.11.x binary does not know (`p2c`), read only while `load_balancing` still holds `least_conn` (`load_balancing_to_columns` and `load_balancing_from_columns` in `lorica-config/src/store/row_helpers.rs`)
- `waf_enabled`: BOOLEAN - Whether WAF is active for this route
- `waf_mode`: TEXT - `detection` or `blocking` (when WAF enabled)
- `enabled`: BOOLEAN - Whether the route is active
- `created_at`: TIMESTAMP
- `updated_at`: TIMESTAMP

**Relationships:**
- Has many Backends (via route_backends join)
- Belongs to one Certificate (optional)

### Backend

**Purpose:** Represents an upstream server that receives proxied traffic.
**Integration:** Mapped to Pingora's `HttpPeer` for connection establishment. Health status tracked and reflected in load balancing decisions.

**Key Attributes:**
- `id`: TEXT (UUID) - Primary key
- `address`: TEXT - Backend address (e.g., `192.168.1.10:8080`)
- `weight`: INTEGER - Load balancing weight (default: 100)
- `health_status`: TEXT - `healthy`, `degraded`, `down`
- `health_check_enabled`: BOOLEAN - Whether active health checks run. Since 1.12.0 it holds 0 for an enabled check a 1.11.x binary cannot run, which `health_check_enabled_ext` then records
- `health_check_enabled_ext`: INTEGER (nullable, since 1.12.0) - Why an enabled check is hidden from 1.11.x: 2 for a UDP kind, with or without a `health_check_port`, 1 for a `health_check_port` on another kind. Read only while `health_check_enabled` is 0 and that reason still holds (2: the stored check is still a UDP kind; 1: a check port is still set) (`health_check_enabled_to_columns` and `health_check_enabled_from_columns` in `lorica-config/src/store/row_helpers.rs`)
- `health_check_port`: INTEGER (nullable, since 1.12.0) - The port every probe targets instead of the traffic port, NULL for the traffic port
- `health_check_interval_s`: INTEGER - Seconds between checks (default: 10)
- `lifecycle_state`: TEXT - `normal`, `closing`, `closed`
- `active_connections`: INTEGER - Current connection count
- `tls_upstream`: BOOLEAN - Whether to use TLS to connect to backend
- `created_at`: TIMESTAMP
- `updated_at`: TIMESTAMP

**Relationships:**
- Belongs to many Routes (via route_backends join)

### Certificate

**Purpose:** Stores TLS certificates for termination.
**Integration:** Loaded into rustls `CertifiedKey` structures. Indexed by SNI trie for fast lookup during TLS handshake.

**Key Attributes:**
- `id`: TEXT (UUID) - Primary key
- `domain`: TEXT - Primary domain (e.g., `example.com`)
- `san_domains`: TEXT (JSON array) - Subject Alternative Names
- `fingerprint`: TEXT - SHA256 fingerprint
- `cert_pem`: BLOB - Certificate chain PEM
- `key_pem`: BLOB (encrypted at rest) - Private key PEM
- `issuer`: TEXT - Certificate issuer
- `not_before`: TIMESTAMP - Validity start
- `not_after`: TIMESTAMP - Validity end
- `is_acme`: BOOLEAN - Whether managed by ACME
- `acme_auto_renew`: BOOLEAN - Whether to auto-renew
- `created_at`: TIMESTAMP

**Relationships:**
- Has many Routes

### NotificationConfig

**Purpose:** Configures notification channels and alert preferences.
**Integration:** Checked by the notification system when events occur.

**Key Attributes:**
- `id`: TEXT (UUID) - Primary key
- `channel`: TEXT - `email` or `webhook`
- `enabled`: BOOLEAN
- `config`: TEXT (JSON) - Channel-specific config (SMTP settings, webhook URL)
- `alert_types`: TEXT (JSON array) - Which event types trigger this channel

### UserPreference

**Purpose:** Stores consent-driven preferences (never/always/once decisions).
**Integration:** Checked before any automated action to determine if consent is needed.

**Key Attributes:**
- `id`: TEXT (UUID) - Primary key
- `preference_key`: TEXT - Unique identifier (e.g., `self_signed_cert`, `acme_renewal`)
- `value`: TEXT - `never`, `always`, `once`
- `created_at`: TIMESTAMP
- `updated_at`: TIMESTAMP

### User

**Purpose:** Dashboard / API user account with RBAC role (Story 8.3, v1.6.0; replaced the single-admin `AdminUser` / `admin_users` table via schema migration 22).
**Integration:** Used by API authentication middleware and per-route authorization; the session carries the role.

**Key Attributes:**
- `id`: TEXT (UUID) - Primary key
- `username`: TEXT - Unique username (bootstrap account: `admin`)
- `password_hash`: TEXT - Argon2id hash
- `role`: TEXT - `super_admin`, `operator`, or `viewer`
- `must_change_password`: BOOLEAN - True on first run / after admin reset
- `created_at`: TIMESTAMP
- `last_login_at`: TIMESTAMP (nullable)
- `disabled_at`: TIMESTAMP (nullable) - Set when the account is disabled; login rejected
- `created_by`: TEXT (nullable) - `users.id` of the creating account

## Schema Integration Strategy

**Database Changes Required:**
- **New Tables:** `routes`, `backends`, `route_backends` (join), `certificates`, `notification_configs`, `user_preferences`, `users`, `schema_migrations`
- **Modified Tables:** None (new database)
- **New Indexes:** `idx_routes_hostname`, `idx_backends_health_status`, `idx_certificates_domain`, `idx_certificates_not_after`
- **Migration Strategy:** Embedded migrations using a simple version table (`schema_migrations`). Migrations run automatically on startup. Each migration was a SQL file compiled into the binary at v1.0; today only versions 1-16, 19 and 21 still are, and every other version is a Rust function in the `MIGRATIONS` slice (see the banner).

**Backward Compatibility:**
- TOML export format is versioned (field `version` in export file)
- Lorica can import any prior TOML format version (forward-compatible reader)
- Database schema changes between versions are handled by auto-migrations
