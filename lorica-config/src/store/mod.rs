//! SQLite-backed configuration store.
//!
//! **Validation split:** type-shape validation (enum parsing, range
//! checks, regex compilability, `host:port` format) happens at the API
//! boundary in `lorica-api::routes`. This module owns *business-rule*
//! validation: hostname uniqueness across routes, invariants that
//! need a DB read to evaluate, and any rule that must stay consistent
//! with the existing persisted state. JSON (de)serialization of the
//! column-typed fields lives here too (see `serialize_field` below).
//!
//! The store is split into per-entity submodules (routes, backends,
//! certs, sessions, sla, ...). Each submodule defines additional
//! methods on `ConfigStore` via `impl ConfigStore { ... }`. This file
//! hosts the struct, the lifecycle entry points (`open`,
//! `open_in_memory`), the migration runner and the encryption helpers
//! shared by every submodule.

use std::collections::HashSet;
use std::path::Path;

use base64::Engine;
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::crypto::EncryptionKey;
use crate::error::{ConfigError, Result};

mod acme_challenges;
mod adcs_authority;
mod ai_crawlers;
mod automation_environment;
mod automation_token;
mod backends;
pub use backends::BackendDelete;
pub mod bot_stash;
mod capture;
mod cert_export_acls;
mod certificate_renewals;
mod certs;
mod cluster_ca;
mod cluster_identity;
mod cluster_nodes;
mod cluster_replica;
mod cluster_tokens;
pub use cluster_nodes::LiveNodeFacts;
mod dns_providers;
mod import_apply;
pub(crate) use import_apply::ImportRows;
mod loadtest;
mod notifications;
mod oidc_issuer;
mod preferences;
mod probes;
mod replica;
pub use replica::{key_matches_digest, ReplicaError, ReplicaOutcome};
mod route_protection_records;
mod routes;
pub use routes::HostnameClaim;
mod row_helpers;
mod sessions;
mod settings;
mod sla;
mod streams;
mod users;
mod waf;

/// Serialize a route/config field to JSON, mapping any error to a
/// `ConfigError::Validation` that names the offending field. Used by
/// `create_route` / `update_route` to dedupe ~60 lines of repeated
/// `map_err` closures and to give operators a clear "which field"
/// rather than a generic serde error.
pub(super) fn serialize_field<T: serde::Serialize + ?Sized>(name: &str, val: &T) -> Result<String> {
    serde_json::to_string(val).map_err(|e| ConfigError::Validation(format!("invalid {name}: {e}")))
}

/// Optional variant: `None` passes through unchanged, `Some(_)` is
/// serialized via `serialize_field`.
pub(super) fn serialize_optional_field<T: serde::Serialize>(
    name: &str,
    val: Option<&T>,
) -> Result<Option<String>> {
    match val {
        Some(v) => serialize_field(name, v).map(Some),
        None => Ok(None),
    }
}

const MIGRATION_V1: &str = include_str!("../migrations/001_initial.sql");
const MIGRATION_V2: &str = include_str!("../migrations/002_add_health_check_path.sql");
const MIGRATION_V3: &str = include_str!("../migrations/003_sla_metrics.sql");
const MIGRATION_V4: &str = include_str!("../migrations/004_probe_configs.sql");
const MIGRATION_V5: &str = include_str!("../migrations/005_load_tests.sql");
const MIGRATION_V6: &str = include_str!("../migrations/006_sla_bucket_config_snapshot.sql");
const MIGRATION_V7: &str = include_str!("../migrations/007_route_config.sql");
const MIGRATION_V8: &str = include_str!("../migrations/008_backend_name_group.sql");
const MIGRATION_V9: &str = include_str!("../migrations/009_cache_and_protection.sql");
const MIGRATION_V10: &str = include_str!("../migrations/010_sla_default_range.sql");
const MIGRATION_V11: &str = include_str!("../migrations/011_backend_h2_upstream.sql");
const MIGRATION_V12: &str = include_str!("../migrations/012_route_regex_rewrite.sql");
const MIGRATION_V13: &str = include_str!("../migrations/013_waf_persistence.sql");
const MIGRATION_V14: &str = include_str!("../migrations/014_backend_tls_sni.sql");
const MIGRATION_V15: &str = include_str!("../migrations/015_probe_results.sql");
const MIGRATION_V16: &str = include_str!("../migrations/016_backend_tls_skip_verify.sql");
const MIGRATION_V17: &str = include_str!("../migrations/017_acme_method.sql");
const MIGRATION_V19: &str = include_str!("../migrations/019_sessions.sql");

/// A single tracked schema migration: its version and the function
/// that applies it. Entries live in [`MIGRATIONS`], ascending.
type Migration = (i64, fn(&Connection) -> rusqlite::Result<()>);

/// Every schema migration up to [`REPLAYED_AFTER`], in ascending version
/// order. [`ConfigStore::run_migrations`] applies each entry whose
/// version is greater than the highest recorded in `schema_migrations`,
/// then records that version. The migrations after it are
/// [`REPLAYED`], which takes no function.
///
/// Versions 1-22 map to the historical gates: the numbered `.sql`
/// batches, a few inline column additions, and the RBAC backfill at
/// 22. Versions 23+ were previously *unconditional* idempotent
/// `ALTER TABLE ... ADD COLUMN` statements re-run on every open. They
/// now each carry a distinct version and an idempotent body.
///
/// This split matters for databases already deployed in the field. An
/// installation that ran the old code sits at recorded version 22 yet
/// already has every post-22 column, because those unconditional
/// ALTERs added them on every startup regardless of the recorded
/// version. Re-issuing a bare `ALTER TABLE ADD COLUMN` for such a
/// column raises "duplicate column name" and aborts the upgrade;
/// [`add_column_if_absent`] makes each body skip the column it already
/// finds and merely advance the version. The `.sql` batch migrations
/// (1-16, 19, 21) keep their exact original version gating: the
/// columns they add were only ever created by that gated path, so a
/// database below their version never has the column and the bare DDL
/// inside them stays safe.
const MIGRATIONS: &[Migration] = &[
    (1, migrate_initial),
    (2, migrate_health_check_path),
    (3, migrate_sla_metrics),
    (4, migrate_probe_configs),
    (5, migrate_load_tests),
    (6, migrate_sla_bucket_snapshot),
    (7, migrate_route_config),
    (8, migrate_backend_name_group),
    (9, migrate_cache_and_protection),
    (10, migrate_sla_default_range),
    (11, migrate_backend_h2_upstream),
    (12, migrate_route_regex_rewrite),
    (13, migrate_waf_persistence),
    (14, migrate_backend_tls_sni),
    (15, migrate_probe_results),
    (16, migrate_backend_tls_skip_verify),
    (17, migrate_route_redirect_to),
    (18, migrate_route_path_rules),
    (19, migrate_acme_method),
    (20, migrate_dns_providers),
    (21, migrate_sessions),
    (22, migrate_users_rbac),
    (23, migrate_route_sticky_session),
    (24, migrate_route_basic_auth),
    (25, migrate_route_stale_cache),
    (26, migrate_route_retry_on_methods),
    (27, migrate_route_maintenance),
    (28, migrate_route_cache_vary_headers),
    (29, migrate_route_header_rules),
    (30, migrate_route_traffic_splits),
    (31, migrate_route_forward_auth),
    (32, migrate_route_mirror),
    (33, migrate_route_response_rewrite),
    (34, migrate_route_mtls),
    (35, migrate_session_indexes),
    (36, migrate_route_rate_limit),
    (37, migrate_route_geoip),
    (38, migrate_route_bot_protection),
    (39, migrate_bot_pending_challenges),
    (40, migrate_route_group_name),
    (41, migrate_cert_export_acls),
    (42, migrate_route_ai_bot_policy),
    (43, migrate_ai_crawlers_custom),
    (44, migrate_route_serve_robots_txt),
    (45, migrate_bot_pending_prefix_index),
    (46, migrate_session_role),
    (47, migrate_acme_challenges),
    (48, migrate_cluster_state),
    (49, migrate_cluster_ca),
    (50, migrate_cluster_registry),
    (51, migrate_cluster_revoked_serial_expiry),
    (52, migrate_cluster_replication),
    (53, migrate_cluster_node_name_unique),
    (54, migrate_acme_challenge_expiry),
    (55, migrate_sla_buckets_drop_route_cascade),
    (56, migrate_capture_rules),
    (57, migrate_api_tokens),
    (58, migrate_automation_environments),
    (59, migrate_oidc_issuers),
    (60, migrate_oidc_issuer_ca_pem),
    (61, migrate_route_waf_body_scan_cap),
    (62, migrate_downstream_idle_timeout),
    (63, migrate_subscribe_log_store_alerts),
    (64, migrate_adcs_authority),
    (65, migrate_subscribe_adcs_alerts),
    (66, migrate_adcs_allowed_templates),
    (67, migrate_route_protection_records),
    (68, migrate_canonical_route_names),
    (69, migrate_route_case_insensitive_paths),
    (70, migrate_address_spellings),
    (71, migrate_streams),
    (72, migrate_backend_health_check),
    (73, migrate_cluster_node_reserved_ports),
    (74, migrate_subscribe_stream_alerts),
    (75, migrate_stream_engine_settings),
    (76, migrate_stream_udp_settings),
    (77, migrate_stream_tls),
    (78, migrate_stream_protection),
    (79, migrate_stream_sla),
    (80, migrate_subscribe_stream_observability_alerts),
    (81, migrate_route_compression_settings),
];

/// The last migration `v1.11.0` shipped, after which the migration
/// numbers stop being identities.
///
/// From there on two release lines add migrations at once: the patch
/// line of the released minor, and the next minor, which takes each
/// patch in at merge-back and renumbers its own migrations after the
/// patch's. A version recorded in `schema_migrations` then says only
/// that the build which wrote it ran the body it had under that number.
/// A database opened by a pre-merge build of the next minor records the
/// minor's own migration under the number the patch's took, and the
/// reverse: neither "above the highest recorded" nor "not recorded yet"
/// tells the runner that the other body never ran.
///
/// So [`ConfigStore::run_migrations`] runs every migration above this
/// version on every open, whatever is recorded, and records each such
/// version it does not find. A migration that runs at every start must
/// never write data: a backfill or a default written there would rewrite
/// operator data at every start. That is why the migrations above this
/// version are not functions but [`Replayed`] steps, listed in
/// [`REPLAYED`]: each is DDL the runner builds from the step's fields,
/// columns added when absent or a table created when absent, one
/// statement at a time, so none can hold an `UPDATE`, `INSERT` or
/// `DELETE`.
///
/// Data a new column needs is written by application code, as the AD CS
/// issuer backfill does for `issuer_cert_pem`, and code that runs at
/// every start must be idempotent by nature, as that one is. A data step
/// that must run exactly once (a rewrite of stored values, a
/// subscription to a new alert type, a table rebuilt) cannot be keyed by
/// a migration number above this version, because those numbers are not
/// identities. It gets a table of its own recording each step done under
/// a stable name, a text key chosen once and never reused, and runs when
/// its name is absent. No such step exists yet; the first one to need it
/// adds that table.
const REPLAYED_AFTER: i64 = 81;

/// One migration above [`REPLAYED_AFTER`], as data: the runner builds
/// its DDL from it, one statement per column or table, and it is a no-op
/// on a schema that already holds what it adds.
#[derive(Debug, Clone, Copy)]
enum Replayed {
    /// `ALTER TABLE {table} ADD COLUMN {column} {definition}`, when the
    /// column is absent ([`add_column_if_absent`]).
    AddColumn {
        table: &'static str,
        column: &'static str,
        definition: &'static str,
    },
    /// [`Replayed::AddColumn`] for each `(column, definition)` in turn,
    /// on one table: a migration that adds several columns keeps one
    /// version, so the numbers after it do not move.
    AddColumns {
        table: &'static str,
        columns: &'static [(&'static str, &'static str)],
    },
    /// [`Replayed::AddColumn`] of one column on each table in turn: a
    /// migration that adds the same column to several tables keeps one
    /// version.
    AddColumnToTables {
        tables: &'static [&'static str],
        column: &'static str,
        definition: &'static str,
    },
    /// `CREATE TABLE IF NOT EXISTS {table} ({columns})`.
    CreateTable {
        table: &'static str,
        columns: &'static str,
    },
    /// No statement: a version that says the replicated configuration
    /// gained a field whose storage needs no DDL (a `global_settings`
    /// key). A follower's decoder refuses a field it does not know, so
    /// the handshake has to see that a build is behind before one
    /// reaches it ([`ConfigStore::handshake_schema_version`]).
    SettingsOnly,
}

impl Replayed {
    /// Run the step's statements on `conn`, each built from the fields
    /// and prepared alone. A field that tries to append a further
    /// statement is refused: rusqlite prepares one statement and fails on
    /// anything after it.
    fn apply(self, conn: &Connection) -> rusqlite::Result<()> {
        match self {
            Replayed::AddColumn {
                table,
                column,
                definition,
            } => add_column_if_absent(conn, table, column, definition),
            Replayed::AddColumns { table, columns } => {
                columns.iter().try_for_each(|&(column, definition)| {
                    add_column_if_absent(conn, table, column, definition)
                })
            }
            Replayed::AddColumnToTables {
                tables,
                column,
                definition,
            } => tables
                .iter()
                .try_for_each(|&table| add_column_if_absent(conn, table, column, definition)),
            Replayed::CreateTable { table, columns } => conn
                .execute(
                    &format!("CREATE TABLE IF NOT EXISTS {table} ({columns})"),
                    [],
                )
                .map(drop),
            Replayed::SettingsOnly => Ok(()),
        }
    }
}

/// The migrations above [`REPLAYED_AFTER`], in ascending version order,
/// which [`ConfigStore::run_migrations`] runs on every open.
const REPLAYED: &[(i64, Replayed)] = &[
    // The ACME account contact a certificate was issued with, so its
    // renewals order with the same one: every order creates a fresh
    // account, and the address the operator typed was kept nowhere. NULL
    // for every existing row, which is what each of them renewed with,
    // and for every certificate ACME does not issue.
    (
        82,
        Replayed::AddColumn {
            table: "certificates",
            column: "acme_contact_email",
            definition: "TEXT DEFAULT NULL",
        },
    ),
    // The last renewal attempt of each certificate: when, what it came
    // to, and for a failure the closed word of what failed. A table of
    // its own rather than columns on `certificates`: that row is
    // replicated to every follower and compared for drift, while an
    // attempt is the issuing node's own state, written on every attempt.
    // A certificate's row goes with it when it is deleted, whichever
    // binary deletes it. The column text is the one this table was first
    // created with, which `sqlite_master` keeps.
    (
        83,
        Replayed::CreateTable {
            table: "certificate_renewals",
            columns: "\n            certificate_id TEXT PRIMARY KEY\n                \
                      REFERENCES certificates(id) ON DELETE CASCADE,\n            \
                      attempted_at TEXT NOT NULL,\n            \
                      outcome TEXT NOT NULL,\n            \
                      error_class TEXT\n        ",
        },
    ),
    // The fingerprint of the leaf each renewal attempt was made on, so a
    // failure stops describing a certificate as soon as it serves another
    // leaf, however that leaf arrived: a renewal, an upload, an import,
    // or a release that kept no record. Comparing the attempt's time with
    // the new leaf's `notBefore` did not hold: a CA that backdates
    // `notBefore` (Let's Encrypt sets it an hour early) made a failure
    // recorded just before a successful renewal look newer than the leaf
    // it preceded. NULL for an attempt recorded before it, which is then
    // never shown as a failure.
    (
        84,
        Replayed::AddColumn {
            table: "certificate_renewals",
            column: "leaf_fingerprint",
            definition: "TEXT DEFAULT NULL",
        },
    ),
    // The certificate that issued a certificate's leaf, kept beside the
    // row when the served bundle stops before it: a root that signs
    // leaves directly is never part of what a server sends, and OCSP
    // stapling cannot build a request without it. A column of
    // `certificates` rather than a table of its own, because it must
    // reach every follower with the certificate it belongs to. NULL for
    // every existing row.
    (
        85,
        Replayed::AddColumn {
            table: "certificates",
            column: "issuer_cert_pem",
            definition: "TEXT DEFAULT NULL",
        },
    ),
    // `load_balancing_ext` on `routes` and `streams` (Story 12.13): where
    // an algorithm 1.11.x does not know is stored, so `load_balancing`
    // holds only values a rolled-back 1.11.x parses
    // (`row_helpers::load_balancing_to_columns`). Nullable, no default:
    // NULL on every row written before it and on every row whose
    // algorithm 1.11.x knows. A 1.11.x binary writes both tables with
    // explicit column lists and never names it.
    (
        86,
        Replayed::AddColumnToTables {
            tables: &["routes", "streams"],
            column: "load_balancing_ext",
            definition: "TEXT",
        },
    ),
    // `streams.transparent` (Story 12.13): whether backend connections
    // leave from the client's address. Off on every existing row, which
    // is what each of them did. A 1.11.x binary rolled back onto this
    // database never names the column, so its own inserts take the
    // default and a transparent stream serves from the node's own address
    // there.
    (
        87,
        Replayed::AddColumn {
            table: "streams",
            column: "transparent",
            definition: "INTEGER NOT NULL DEFAULT 0",
        },
    ),
    // `backends.health_check_port` and `backends.health_check_enabled_ext`
    // (Story 12.14). The port a probe targets instead of the traffic
    // port, NULL for the traffic port; and where an enabled check a
    // 1.11.x binary cannot run is recorded, so `health_check_enabled`
    // holds 0 for it and a rolled-back node does not probe it
    // (`row_helpers::health_check_enabled_to_columns`). Both nullable, no
    // default: NULL on every row written before them, which is what each
    // of those rows meant. A 1.11.x binary writes the table with explicit
    // column lists and names neither.
    (
        88,
        Replayed::AddColumns {
            table: "backends",
            columns: &[
                ("health_check_port", "INTEGER"),
                ("health_check_enabled_ext", "INTEGER"),
            ],
        },
    ),
    // Where a detect stream (Story 12.15) keeps its detection state, so
    // its 1.11-read columns hold only values a rolled-back 1.11.x binary
    // parses and accepts (`streams::tls_to_columns`). 1.11.x fails its
    // whole stream list on a `tls_mode` or a matcher kind it does not
    // know, so a detect stream stores `tls_mode 'none'`, `match_rules
    // '[]'`, no acknowledgement and no read deadline there, and its mode,
    // rules, acknowledgements and deadline here. All nullable, no
    // default: NULL on every row written before them and on every stream
    // that is not a detect one. A 1.11.x binary writes the table with
    // explicit column lists and names none of them.
    (
        89,
        Replayed::AddColumns {
            table: "streams",
            columns: &STREAM_DETECT_COLUMNS,
        },
    ),
    // `streams.transfer_on_upgrade` (Story 12.16): whether a hot upgrade
    // hands the stream's connections to the new generation. On for every
    // existing row, the shipped default. A 1.11.x binary rolled back onto
    // this database never names the column, so its own inserts take the
    // default, and it has no live transfer to apply it to.
    (
        90,
        Replayed::AddColumn {
            table: "streams",
            column: "transfer_on_upgrade",
            definition: "INTEGER NOT NULL DEFAULT 1",
        },
    ),
    // `ip_blocklist_extra_source_urls` (issue #88), a `global_settings`
    // key that replicates. A 1.12.4 binary rolled back onto this database
    // leaves the key unread and fetches the main source alone.
    (91, Replayed::SettingsOnly),
];

/// The `streams` columns migration 89 adds, with their DDL. Frozen here
/// on purpose, as migration 77's are.
const STREAM_DETECT_COLUMNS: [(&str, &str); 5] = [
    ("tls_mode_ext", "TEXT"),
    ("match_rules_ext", "TEXT"),
    ("no_sni_acknowledged_ext", "INTEGER"),
    ("clienthello_timeout_ms_ext", "INTEGER"),
    ("silent_client_acknowledged_ext", "INTEGER"),
];

/// The newest schema version this build knows, the last entry of
/// [`REPLAYED`].
pub(crate) const SCHEMA_HEAD: i64 = REPLAYED[REPLAYED.len() - 1].0;

// The two lists meet at the floor: a function listed above it would run
// at every start, and a step listed at or below it would be skipped by
// the databases that recorded its number.
const _: () = assert!(
    MIGRATIONS[MIGRATIONS.len() - 1].0 == REPLAYED_AFTER && REPLAYED[0].0 == REPLAYED_AFTER + 1
);

/// Every migration this build lists, the functions up to the floor then
/// the replayed steps, each as something that runs on a connection.
#[cfg(test)]
#[allow(clippy::type_complexity)] // a test helper: the boxed closure is its whole point
fn every_migration() -> Vec<(i64, Box<dyn Fn(&Connection) -> rusqlite::Result<()>>)> {
    MIGRATIONS
        .iter()
        .map(|&(version, migrate)| {
            (
                version,
                Box::new(migrate) as Box<dyn Fn(&Connection) -> rusqlite::Result<()>>,
            )
        })
        .chain(REPLAYED.iter().map(|&(version, step)| {
            (
                version,
                Box::new(move |conn: &Connection| step.apply(conn))
                    as Box<dyn Fn(&Connection) -> rusqlite::Result<()>>,
            )
        }))
        .collect()
}

/// Which telemetry fan-in cursor a follower is reading or advancing
/// (Story 9.6 AC #5).
///
/// An enum rather than a string because the value is a key in
/// `cluster_state`: a typo in a caller-supplied key would silently
/// create a second cursor that always reads 0, and the node would
/// re-send its whole retained log on every drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryCursor {
    /// Progress through the local `access_logs` table.
    Access,
    /// Progress through the local `waf_events` table.
    Waf,
    /// Progress through this node's OWN `audit_log` rows
    /// (Story 9.9 AC #2).
    Audit,
    /// Progress through the local `stream_access_logs` table
    /// (Story 12.9 D-i).
    Stream,
    /// Progress through the writes of this node's traffic history.
    Traffic,
}

impl TelemetryCursor {
    /// Every cursor, for the passes that reset or seed them all.
    pub const ALL: [TelemetryCursor; 5] = [
        Self::Access,
        Self::Waf,
        Self::Audit,
        Self::Stream,
        Self::Traffic,
    ];

    /// The `cluster_state` key, a compile-time constant of this module.
    pub fn as_key(self) -> &'static str {
        match self {
            Self::Access => "telemetry_access_cursor",
            Self::Waf => "telemetry_waf_cursor",
            Self::Audit => "telemetry_audit_cursor",
            Self::Stream => "telemetry_stream_cursor",
            Self::Traffic => "telemetry_traffic_cursor",
        }
    }
}

/// Whether `column` already exists on `table`, via `pragma_table_info`.
/// Returns `false` when the table itself is absent (the pragma yields
/// no rows), matching the pre-refactor behaviour of the inline guards.
fn column_exists(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
        params![table, column],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

/// Add `column` to `table` with the given column definition, but only
/// when it is absent. Field databases upgraded from the pre-tracked
/// runner already carry these columns (the old code added them
/// unconditionally on every open), so a bare `ALTER TABLE ADD COLUMN`
/// would fail with "duplicate column name". Guarding on
/// `pragma_table_info` keeps each migration idempotent. `table` and
/// `column` are compile-time constants from this module, never
/// caller-supplied, so interpolating them into the DDL is safe.
fn add_column_if_absent(
    conn: &Connection,
    table: &str,
    column: &str,
    coldef_ddl: &str,
) -> rusqlite::Result<()> {
    if !column_exists(conn, table, column)? {
        conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {coldef_ddl}"),
            [],
        )?;
    }
    Ok(())
}

fn migrate_initial(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V1)
}

fn migrate_health_check_path(conn: &Connection) -> rusqlite::Result<()> {
    if !column_exists(conn, "backends", "health_check_path")? {
        conn.execute_batch(MIGRATION_V2)?;
    }
    Ok(())
}

fn migrate_sla_metrics(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V3)
}

fn migrate_probe_configs(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V4)
}

fn migrate_load_tests(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V5)
}

fn migrate_sla_bucket_snapshot(conn: &Connection) -> rusqlite::Result<()> {
    if !column_exists(conn, "sla_buckets", "cfg_max_latency_ms")? {
        conn.execute_batch(MIGRATION_V6)?;
    }
    Ok(())
}

fn migrate_route_config(conn: &Connection) -> rusqlite::Result<()> {
    if !column_exists(conn, "routes", "force_https")? {
        conn.execute_batch(MIGRATION_V7)?;
    }
    Ok(())
}

fn migrate_backend_name_group(conn: &Connection) -> rusqlite::Result<()> {
    if !column_exists(conn, "backends", "name")? {
        conn.execute_batch(MIGRATION_V8)?;
    }
    Ok(())
}

fn migrate_cache_and_protection(conn: &Connection) -> rusqlite::Result<()> {
    if !column_exists(conn, "routes", "cache_enabled")? {
        conn.execute_batch(MIGRATION_V9)?;
    }
    Ok(())
}

fn migrate_sla_default_range(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V10)
}

fn migrate_backend_h2_upstream(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V11)
}

fn migrate_route_regex_rewrite(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V12)
}

fn migrate_waf_persistence(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V13)
}

fn migrate_backend_tls_sni(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V14)
}

fn migrate_probe_results(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V15)
}

fn migrate_backend_tls_skip_verify(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V16)
}

fn migrate_route_redirect_to(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "redirect_to", "TEXT DEFAULT NULL")
}

/// Version 18: the `path_rules` / `return_status` columns were
/// historically added inline (no `.sql` file numbered 018 exists);
/// they are slotted here as a tracked, idempotent entry so the version
/// sequence has no gap.
fn migrate_route_path_rules(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "path_rules", "TEXT DEFAULT '[]'")?;
    add_column_if_absent(conn, "routes", "return_status", "INTEGER DEFAULT NULL")
}

fn migrate_acme_method(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V17)
}

fn migrate_dns_providers(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS dns_providers (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            provider_type TEXT NOT NULL,
            config TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );",
    )?;
    add_column_if_absent(
        conn,
        "certificates",
        "acme_dns_provider_id",
        "TEXT DEFAULT NULL",
    )
}

fn migrate_sessions(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MIGRATION_V19)
}

/// Version 22: the `users` table replaces `admin_users` (Story 8.3
/// RBAC). This carries a one-time data backfill (the single pre-RBAC
/// admin row migrates as role `super_admin`), which is why it cannot
/// be an idempotent ALTER: the backfill must run exactly once. The
/// backfill and drop only run while `admin_users` still exists, so a
/// process that loses the concurrent-open race skips them cleanly.
fn migrate_users_rbac(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'super_admin',
            must_change_password INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            last_login_at TEXT,
            disabled_at TEXT,
            created_by TEXT
        );",
    )?;
    let has_admin_users: bool = conn
        .prepare("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='admin_users'")?
        .query_row([], |row| row.get::<_, i64>(0))
        .map(|c| c > 0)?;
    if has_admin_users {
        conn.execute_batch(
            "INSERT OR IGNORE INTO users
                (id, username, password_hash, role, must_change_password,
                 created_at, last_login_at)
             SELECT id, username, password_hash, 'super_admin',
                    must_change_password, created_at, last_login
             FROM admin_users;
             DROP TABLE admin_users;",
        )?;
    }
    Ok(())
}

fn migrate_route_sticky_session(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "routes",
        "sticky_session",
        "INTEGER NOT NULL DEFAULT 0",
    )
}

fn migrate_route_basic_auth(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "basic_auth_username", "TEXT DEFAULT NULL")?;
    add_column_if_absent(
        conn,
        "routes",
        "basic_auth_password_hash",
        "TEXT DEFAULT NULL",
    )
}

fn migrate_route_stale_cache(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "routes",
        "stale_while_revalidate_s",
        "INTEGER NOT NULL DEFAULT 10",
    )?;
    add_column_if_absent(
        conn,
        "routes",
        "stale_if_error_s",
        "INTEGER NOT NULL DEFAULT 60",
    )
}

fn migrate_route_retry_on_methods(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "routes",
        "retry_on_methods",
        "TEXT NOT NULL DEFAULT '[]'",
    )
}

fn migrate_route_maintenance(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "routes",
        "maintenance_mode",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    add_column_if_absent(conn, "routes", "error_page_html", "TEXT DEFAULT NULL")
}

fn migrate_route_cache_vary_headers(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "routes",
        "cache_vary_headers",
        "TEXT NOT NULL DEFAULT '[]'",
    )
}

fn migrate_route_header_rules(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "header_rules", "TEXT NOT NULL DEFAULT '[]'")
}

fn migrate_route_traffic_splits(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "routes",
        "traffic_splits",
        "TEXT NOT NULL DEFAULT '[]'",
    )
}

fn migrate_route_forward_auth(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "forward_auth", "TEXT DEFAULT NULL")
}

fn migrate_route_mirror(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "mirror", "TEXT DEFAULT NULL")
}

fn migrate_route_response_rewrite(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "response_rewrite", "TEXT DEFAULT NULL")
}

fn migrate_route_mtls(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "mtls", "TEXT DEFAULT NULL")
}

fn migrate_session_indexes(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
         CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);",
    )
}

fn migrate_route_rate_limit(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "rate_limit", "TEXT DEFAULT NULL")
}

fn migrate_route_geoip(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "geoip", "TEXT DEFAULT NULL")
}

fn migrate_route_bot_protection(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "bot_protection", "TEXT DEFAULT NULL")
}

fn migrate_bot_pending_challenges(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS bot_pending_challenges (
            nonce TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            payload TEXT NOT NULL,
            mode INTEGER NOT NULL,
            route_id TEXT NOT NULL,
            ip_prefix_disc INTEGER NOT NULL,
            ip_prefix_bytes BLOB NOT NULL,
            return_url TEXT NOT NULL,
            cookie_ttl_s INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            png_bytes BLOB
        );
         CREATE INDEX IF NOT EXISTS idx_bot_pending_expires_at
            ON bot_pending_challenges(expires_at);",
    )
}

fn migrate_route_group_name(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "group_name", "TEXT NOT NULL DEFAULT ''")
}

fn migrate_cert_export_acls(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cert_export_acls (
            id TEXT PRIMARY KEY,
            hostname_pattern TEXT NOT NULL,
            allowed_uid INTEGER,
            allowed_gid INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );",
    )
}

fn migrate_route_ai_bot_policy(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "ai_bot_policy", "TEXT DEFAULT NULL")?;
    add_column_if_absent(
        conn,
        "routes",
        "ai_bot_spoofed_fallback",
        "TEXT DEFAULT NULL",
    )
}

fn migrate_ai_crawlers_custom(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS ai_crawlers_custom (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            user_agent_pattern TEXT NOT NULL,
            verification_kind TEXT NOT NULL,
            verification_data TEXT,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );",
    )
}

fn migrate_route_serve_robots_txt(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "routes",
        "serve_robots_txt",
        "INTEGER NOT NULL DEFAULT 0",
    )
}

fn migrate_bot_pending_prefix_index(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_bot_pending_prefix
         ON bot_pending_challenges(ip_prefix_disc, ip_prefix_bytes);",
    )
}

fn migrate_session_role(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "sessions",
        "role",
        "TEXT NOT NULL DEFAULT 'super_admin'",
    )
}

fn migrate_acme_challenges(conn: &Connection) -> rusqlite::Result<()> {
    // Story 9.1 AC #10: schema ownership of `acme_challenges` moves
    // here from the ad-hoc CREATE in lorica-api's AcmeChallengeStore
    // (which opened a second connection on the same file and issued
    // its own DDL). IF NOT EXISTS because every deployed database
    // already carries the table from that ad-hoc path; from now on
    // any schema change to it (Story 9.5 adds a network writer)
    // flows through MIGRATIONS.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS acme_challenges (
            token TEXT PRIMARY KEY,
            key_auth TEXT NOT NULL
        );",
    )
}

fn migrate_cluster_state(conn: &Connection) -> rusqlite::Result<()> {
    // Story 9.1 AC #6: the persisted cluster configuration generation,
    // distinct from the supervisor's in-memory `reload_generation`
    // (which resets to 0 on every start). Without persistence a
    // control-plane restart would put the whole fleet in permanent
    // false drift and every follower GenerationGate would reject the
    // first post-restart Prepare.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cluster_state (
            key TEXT PRIMARY KEY,
            value INTEGER NOT NULL
        );
        INSERT OR IGNORE INTO cluster_state (key, value) VALUES ('config_generation', 0);
        INSERT OR IGNORE INTO cluster_state (key, value) VALUES ('takeover_epoch', 0);",
    )
}

fn migrate_cluster_ca(conn: &Connection) -> rusqlite::Result<()> {
    // Story 9.2 AC #8: the cluster CA generated by `lorica cluster
    // init`. Single row (id = 'ca'); `key_pem` is AES-256-GCM
    // ciphertext under the node's master key (the CA thereby inherits
    // the master-key trust model - docs/cluster.md spells out that
    // this file is now the identity root of the fleet).
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cluster_ca (
            id TEXT PRIMARY KEY,
            cert_pem TEXT NOT NULL,
            key_pem BLOB NOT NULL,
            created_at TEXT NOT NULL
        );",
    )
}

fn migrate_cluster_registry(conn: &Connection) -> rusqlite::Result<()> {
    // Story 9.3: the control plane's node registry (AC #9), join
    // tokens (AC #1/#4, only the HMAC of the secret is stored), the
    // revocation list source (AC #7), a follower's own identity
    // (leaf key encrypted at rest) and the control plane's token HMAC
    // key (encrypted at rest). Both encrypted columns are registered
    // in ENCRYPTED_COLUMNS so key rotation covers them.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cluster_nodes (
            node_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            cert_fingerprint TEXT NOT NULL UNIQUE,
            cert_serial TEXT NOT NULL,
            prev_cert_fingerprint TEXT,
            prev_cert_serial TEXT,
            address TEXT NOT NULL DEFAULT '',
            version TEXT NOT NULL DEFAULT '',
            schema_version INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            enrolled_at TEXT NOT NULL,
            last_seen_at TEXT,
            applied_config_generation INTEGER NOT NULL DEFAULT 0,
            applied_config_hash TEXT NOT NULL DEFAULT '',
            cert_not_after TEXT NOT NULL,
            revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_cluster_nodes_prev_fp
            ON cluster_nodes(prev_cert_fingerprint);
        CREATE TABLE IF NOT EXISTS cluster_join_tokens (
            public_id TEXT PRIMARY KEY,
            secret_hmac TEXT NOT NULL,
            state TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            created_by TEXT NOT NULL,
            bound_node_name TEXT,
            bound_source_cidr TEXT,
            burned_at TEXT,
            burned_by_node_id TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_cluster_join_tokens_live
            ON cluster_join_tokens(state, expires_at);
        CREATE TABLE IF NOT EXISTS cluster_revoked_serials (
            serial TEXT PRIMARY KEY,
            revoked_at TEXT NOT NULL,
            reason TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS cluster_identity (
            id TEXT PRIMARY KEY,
            node_id TEXT NOT NULL,
            node_name TEXT NOT NULL,
            cert_pem TEXT NOT NULL,
            key_pem BLOB NOT NULL,
            ca_pem TEXT NOT NULL,
            control_plane TEXT NOT NULL,
            server_name TEXT NOT NULL,
            enrolled_at TEXT NOT NULL,
            cert_not_after TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS cluster_secrets (
            id TEXT PRIMARY KEY,
            value BLOB NOT NULL,
            created_at TEXT NOT NULL
        );",
    )
}

fn migrate_cluster_revoked_serial_expiry(conn: &Connection) -> rusqlite::Result<()> {
    // Story 9.3 QA: a revoked serial carries its certificate's expiry
    // so the CRL stays bounded by the live certificates (expired ones
    // are pruned). Its own migration, not a column slipped into
    // migration 50: databases created earlier in the v1.7.0 cycle are
    // already at 50 and would never see the column otherwise. The
    // epoch default only ever applies to rows written before this
    // migration on such a database; they are pruned at the next flush,
    // which is the right outcome for serials whose expiry is unknown.
    add_column_if_absent(
        conn,
        "cluster_revoked_serials",
        "expires_at",
        "TEXT NOT NULL DEFAULT '1970-01-01T00:00:00+00:00'",
    )?;
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_cluster_revoked_serials_expiry
            ON cluster_revoked_serials(expires_at);",
    )
}

fn migrate_cluster_replication(conn: &Connection) -> rusqlite::Result<()> {
    // Story 9.4: the follower's applied-replica state and the
    // break-glass window, plus the route-level `node_selector`
    // (D11 / AC #13).
    //
    // Its own migration rather than an edit of 50 or 51: a database
    // created earlier in the v1.7.0 cycle already records 50 and 51 and
    // would never re-run them, so a column or a row added there would
    // silently never appear on those installations.
    //
    // The state does NOT live in `cluster_state`: migration 48 typed
    // that table's `value` column as INTEGER, and the applied hash and
    // the break-glass deadline are text. `cluster_replica` is the text
    // sibling; both are single-row-per-key and read through
    // `store/cluster_replica.rs`.
    add_column_if_absent(
        conn,
        "routes",
        "node_selector",
        "TEXT NOT NULL DEFAULT '[]'",
    )?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cluster_replica (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        INSERT OR IGNORE INTO cluster_replica (key, value) VALUES ('applied_config_generation', '0');
        INSERT OR IGNORE INTO cluster_replica (key, value) VALUES ('applied_config_hash', '');
        INSERT OR IGNORE INTO cluster_replica (key, value) VALUES ('break_glass_until', '');",
    )
}

/// `base` truncated so that `base` followed by `suffix` still fits the
/// 64-character node-name rule enforced by
/// [`crate::models::validate_node_selector_names`], so a renamed node
/// stays nameable in a selector. Truncation counts characters, never
/// bytes: a name written before any validation existed is not
/// guaranteed to be ASCII.
fn name_with_suffix(base: &str, suffix: &str) -> String {
    const MAX_NAME_CHARS: usize = 64;
    let keep = MAX_NAME_CHARS.saturating_sub(suffix.chars().count());
    let mut out: String = base.chars().take(keep).collect();
    out.push_str(suffix);
    out
}

/// Give every `cluster_nodes.name` a distinct value, so migration 53
/// can put a UNIQUE index on the column.
///
/// The name has been proposed by the joining node since Story 9.3 with
/// no constraint at all, so a fleet already in the field can hold
/// duplicates. Creating the index on such a database would abort the
/// migration and take the control plane's boot down with it, which is a
/// far worse outcome than a renamed node.
///
/// The oldest enrollment keeps the name; ties break on `node_id` so the
/// outcome does not depend on SQLite's row order. Every later holder
/// becomes `<name>-<first 8 of node_id>`, with a numeric disambiguator
/// on the vanishingly unlikely event that the result is itself taken.
///
/// Each rename is logged at WARN because it is operator-visible: a
/// route's `node_selector` matches on the name, so a renamed node stops
/// serving its selected routes until one side or the other is fixed.
fn rename_duplicate_cluster_node_names(conn: &Connection) -> rusqlite::Result<()> {
    let mut nodes: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT node_id, name FROM cluster_nodes ORDER BY name, enrolled_at, node_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            nodes.push(row?);
        }
    }

    let mut taken: HashSet<String> = nodes.iter().map(|(_, name)| name.clone()).collect();
    let mut previous_name: Option<String> = None;
    let mut renamed: Vec<String> = Vec::new();
    for (node_id, name) in &nodes {
        if previous_name.as_ref() != Some(name) {
            previous_name = Some(name.clone());
            continue;
        }
        let short_id: String = node_id.chars().take(8).collect();
        let mut candidate = name_with_suffix(name, &format!("-{short_id}"));
        let mut disambiguator: u32 = 1;
        while taken.contains(&candidate) {
            candidate = name_with_suffix(name, &format!("-{short_id}-{disambiguator}"));
            disambiguator += 1;
        }
        conn.execute(
            "UPDATE cluster_nodes SET name = ?2 WHERE node_id = ?1",
            params![node_id, candidate],
        )?;
        tracing::warn!(
            node_id = %node_id,
            previous_name = %name,
            new_name = %candidate,
            "duplicate cluster node name renamed by migration 53; \
             update any route node_selector that named it"
        );
        renamed.push(candidate.clone());
        taken.insert(candidate);
    }
    // One summary at ERROR beside the per-node warnings. A rename here
    // silently changes what a route `node_selector` matches, which
    // changes which node is entitled to which private key: the
    // operator has to reconcile the selectors by hand, and a line
    // buried among per-node warnings at boot is not how they will find
    // out.
    if !renamed.is_empty() {
        tracing::error!(
            renamed = renamed.len(),
            names = ?renamed,
            "migration 53 renamed cluster nodes that shared a name; every route \
             node_selector naming one of them now selects a DIFFERENT set of \
             nodes, which changes certificate key entitlement. Review the \
             selectors before trusting the fleet's key distribution."
        );
    }
    Ok(())
}

fn migrate_cluster_node_name_unique(conn: &Connection) -> rusqlite::Result<()> {
    // Story 9.5 D3: certificate recipients are resolved by matching a
    // route's `node_selector` against `cluster_nodes.name`, then
    // translating the name to the `node_id` the mutual-TLS certificate
    // proves. Two nodes sharing a name would each be entitled to the
    // other's private keys, so the name must designate exactly one
    // node. The index also lets enrollment refuse a taken name instead
    // of silently creating the ambiguity.
    //
    // Duplicates are renamed first: without that pass, a database
    // enrolled before this migration fails the CREATE UNIQUE INDEX and
    // the control plane never boots.
    rename_duplicate_cluster_node_names(conn)?;
    conn.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_cluster_nodes_name ON cluster_nodes(name);",
    )
}

/// Rebuild `sla_buckets` without the foreign key on `routes(id)`.
///
/// The column was `REFERENCES routes(id) ON DELETE CASCADE` and
/// `PRAGMA foreign_keys=ON` is set on every connection, so every path
/// that removes a route destroyed that route's whole SLA history. On a
/// standalone node that is an operator deleting their own route, which
/// is defensible. On a follower it is not: `apply_replica_routes`
/// deletes every local route the blob no longer carries or a
/// `node_selector` no longer selects, so narrowing a selector on the
/// control plane silently erased up to `sla_purge_retention_days` of
/// another machine's measurements, outside the replica outcome counters
/// and unrecoverable by re-selecting the node (backlog #67).
///
/// SLA history is now retained by time only, through
/// [`ConfigStore::prune_sla_buckets`], which is the same rule
/// `probe_results` has always followed (it never had a foreign key).
/// Rows for a route that no longer exists stay until the retention pass
/// takes them; nothing reads them, because every query names a route.
///
/// SQLite cannot drop a constraint in place, so the table is rebuilt.
/// `sla_configs` keeps its cascade on purpose: it is configuration for a
/// route, not a record of what that route served.
fn migrate_sla_buckets_drop_route_cascade(conn: &Connection) -> rusqlite::Result<()> {
    let has_fk: bool = conn
        .prepare("PRAGMA foreign_key_list(sla_buckets)")?
        .query_map([], |_| Ok(()))?
        .next()
        .is_some();
    if !has_fk {
        return Ok(());
    }
    // Nothing references `sla_buckets`, so the rebuild needs no
    // foreign-key pragma dance: dropping a child table cascades nothing.
    conn.execute_batch(
        "CREATE TABLE sla_buckets_rebuilt (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            route_id TEXT NOT NULL,
            bucket_start TEXT NOT NULL,
            request_count INTEGER NOT NULL DEFAULT 0,
            success_count INTEGER NOT NULL DEFAULT 0,
            error_count INTEGER NOT NULL DEFAULT 0,
            latency_sum_ms INTEGER NOT NULL DEFAULT 0,
            latency_min_ms INTEGER NOT NULL DEFAULT 0,
            latency_max_ms INTEGER NOT NULL DEFAULT 0,
            latency_p50_ms INTEGER NOT NULL DEFAULT 0,
            latency_p95_ms INTEGER NOT NULL DEFAULT 0,
            latency_p99_ms INTEGER NOT NULL DEFAULT 0,
            source TEXT NOT NULL DEFAULT 'passive',
            cfg_max_latency_ms INTEGER NOT NULL DEFAULT 500,
            cfg_status_min INTEGER NOT NULL DEFAULT 200,
            cfg_status_max INTEGER NOT NULL DEFAULT 399,
            cfg_target_pct REAL NOT NULL DEFAULT 99.9,
            UNIQUE(route_id, bucket_start, source)
        );
        INSERT INTO sla_buckets_rebuilt
            (id, route_id, bucket_start, request_count, success_count, error_count,
             latency_sum_ms, latency_min_ms, latency_max_ms,
             latency_p50_ms, latency_p95_ms, latency_p99_ms, source,
             cfg_max_latency_ms, cfg_status_min, cfg_status_max, cfg_target_pct)
            SELECT id, route_id, bucket_start, request_count, success_count, error_count,
                   latency_sum_ms, latency_min_ms, latency_max_ms,
                   latency_p50_ms, latency_p95_ms, latency_p99_ms, source,
                   cfg_max_latency_ms, cfg_status_min, cfg_status_max, cfg_target_pct
            FROM sla_buckets;
        DROP TABLE sla_buckets;
        ALTER TABLE sla_buckets_rebuilt RENAME TO sla_buckets;
        CREATE INDEX IF NOT EXISTS idx_sla_buckets_route_time
            ON sla_buckets(route_id, bucket_start);
        CREATE INDEX IF NOT EXISTS idx_sla_buckets_time
            ON sla_buckets(bucket_start);",
    )
}

/// Story 10.1: traffic-capture rules.
///
/// `route_id` is `ON DELETE CASCADE` because a capture rule describes
/// what to record on one route: a rule outliving its route is a
/// recorder pointed at nothing, and the operator who deleted the route
/// has already said what should happen to it. This is the `sla_configs`
/// stance, not the `sla_buckets` one (migration 55): configuration for
/// a route cascades, a record of what that route served does not.
///
/// The nested blocks are JSON columns, matching how `routes` stores
/// `path_rules` and `header_rules`. The two counters are plain integer
/// columns because they are the one part of the row a hot path writes.
fn migrate_capture_rules(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS capture_rules (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            route_id TEXT NOT NULL REFERENCES routes(id) ON DELETE CASCADE,
            enabled INTEGER NOT NULL DEFAULT 1,
            match_json TEXT NOT NULL,
            emit_json TEXT NOT NULL,
            capture_json TEXT NOT NULL,
            limits_json TEXT NOT NULL,
            output_json TEXT NOT NULL,
            redact_json TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            captures_emitted INTEGER NOT NULL DEFAULT 0,
            captures_dropped INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_capture_rules_route
            ON capture_rules(route_id);
        CREATE INDEX IF NOT EXISTS idx_capture_rules_expires_at
            ON capture_rules(expires_at);",
    )
}

/// Story 10.3: scoped automation tokens.
///
/// No foreign key and no cascade: a token is a credential held by
/// something outside this node, not configuration attached to a route,
/// so nothing here should be able to delete one as a side effect.
///
/// The lists are JSON columns because nothing queries inside them:
/// every read is by `public_id` (one presentation, one lookup) or is
/// the operator's full listing. The index carries the "which tokens can
/// still be used" question, which is the only filtered read.
///
/// `revoked_at` is a timestamp rather than a boolean so the listing can
/// say when a credential was withdrawn, and the row outlives the
/// revocation for exactly that reason.
fn migrate_api_tokens(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS api_tokens (
            public_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            secret_hmac TEXT NOT NULL,
            scopes_json TEXT NOT NULL,
            allowed_hostnames_json TEXT NOT NULL,
            allowed_backend_cidrs_json TEXT NOT NULL,
            max_ttl_seconds INTEGER NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            last_used_at TEXT,
            revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_api_tokens_live
            ON api_tokens(revoked_at, expires_at);",
    )
}

/// Story 10.4: the environment resource and its ownership marks.
///
/// `managed_by` is a nullable JSON column on both `routes` and
/// `backends`. NULL means operator-managed, which is what every row
/// written before this migration is, so no backfill: the absence of a
/// mark IS the operator's mark. JSON rather than a bare string because
/// the mark carries the environment name today and is an enum on the
/// model, so the next manager is a variant and not a third column.
///
/// `automation_environments.route_id` is `ON DELETE CASCADE` for the
/// same reason `capture_rules` is (migration 56): the row is
/// configuration attached to one route, and an environment whose route
/// is gone has nothing left to describe. It is also UNIQUE, because one
/// route is owned by at most one environment; two environments claiming
/// one route would each believe the other's `PUT` was theirs.
///
/// The owner, the certificate mode and the labels are JSON columns:
/// nothing queries inside them. The only filtered reads are by name
/// and by expiry, which the index carries for the reaper.
fn migrate_automation_environments(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "routes", "managed_by", "TEXT DEFAULT NULL")?;
    add_column_if_absent(conn, "backends", "managed_by", "TEXT DEFAULT NULL")?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS automation_environments (
            name TEXT PRIMARY KEY,
            route_id TEXT NOT NULL REFERENCES routes(id) ON DELETE CASCADE,
            owner_json TEXT NOT NULL,
            certificate_mode_json TEXT NOT NULL,
            labels_json TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_pipeline TEXT
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_automation_environments_route
            ON automation_environments(route_id);
        CREATE INDEX IF NOT EXISTS idx_automation_environments_expires_at
            ON automation_environments(expires_at);",
    )
}

/// Story 10.5: OIDC issuer entries, and the CI job identity an
/// environment row records.
///
/// `oidc_issuers` has no foreign key and no cascade for the same
/// reason `api_tokens` has none: an entry is a trust decision about
/// something outside this node, and nothing here should delete one as
/// a side effect. The bound claims and the three grant lists are JSON
/// columns because nothing queries inside them; the one filtered read
/// is by `audience`, which is what a presented token names first, and
/// the index carries it.
///
/// `automation_environments.pipeline_json` is nullable: a row written
/// by a static token has no job behind it, and every row written before
/// this migration is such a row, so there is no backfill.
fn migrate_oidc_issuers(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "automation_environments",
        "pipeline_json",
        "TEXT DEFAULT NULL",
    )?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS oidc_issuers (
            id TEXT PRIMARY KEY,
            issuer TEXT NOT NULL,
            audience TEXT NOT NULL,
            jwks_url TEXT NOT NULL,
            bound_claims_json TEXT NOT NULL,
            scopes_json TEXT NOT NULL,
            allowed_hostnames_json TEXT NOT NULL,
            allowed_backend_cidrs_json TEXT NOT NULL,
            max_ttl_seconds INTEGER NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_oidc_issuers_audience
            ON oidc_issuers(audience);",
    )
}

/// Story 10.5 follow-up: the CA an issuer entry pins for its own JWKS
/// fetch.
///
/// Nullable with no backfill, and that is the meaning of the column
/// rather than an accident of ordering: `NULL` says "fetch on the
/// node's trust roots", which is what every row written before this
/// migration did and what a public GitLab wants. A value says "this CA
/// and nothing else signs that endpoint".
///
/// Its own migration rather than an edit of 59: a database created
/// earlier in the v1.8.0 cycle already carries the table at version 59,
/// and `CREATE TABLE IF NOT EXISTS` would leave it without the column.
fn migrate_oidc_issuer_ca_pem(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "oidc_issuers", "ca_pem", "TEXT DEFAULT NULL")
}

/// Story 10.6 AC #5: the per-route ceiling on how much of an
/// inspectable request body the WAF buffers.
///
/// Nullable with no backfill, and `NULL` is a value rather than a gap:
/// it says "use the crate default", which is exactly what every route
/// written before this migration did under the compiled-in constant.
/// Writing the current default into every row instead would freeze
/// today's number into the database and silently ignore a later change
/// to it.
///
/// Appended at the end of the table on purpose. `row_to_route` reads
/// the `routes` columns positionally, so inserting anywhere else would
/// shift every index after it.
///
/// AC #7's `waf_body_scan_max_inflight_bytes` needs no DDL here: global
/// settings live in the `global_settings` key-value table, and
/// `get_global_settings` fills a missing key from
/// `GlobalSettings::default`.
fn migrate_route_waf_body_scan_cap(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "routes",
        "waf_body_scan_max_bytes",
        "INTEGER DEFAULT NULL",
    )
}

fn migrate_downstream_idle_timeout(_conn: &Connection) -> rusqlite::Result<()> {
    // Backlog #82. Deliberately no DDL and no row: the settings table is
    // key/value and reads an absent `downstream_idle_timeout_s` as its
    // default. What this version is for is the schema number itself.
    // The setting joined the replicated settings blob, and a follower
    // whose schema is behind the control plane's is refused at the
    // handshake instead of being handed a blob carrying a field it
    // cannot decode (`docs/cluster.md`, "Running a Mixed-Version Fleet").
    Ok(())
}

/// The alert types 1.9.2 introduced, as this migration subscribes
/// existing channels to them. Frozen here on purpose: the migration
/// records what that release decided, and a type added later gets its
/// own migration if it gets one at all.
const LOG_STORE_ALERT_TYPES: [&str; 2] = ["log_store_unavailable", "log_store_recovered"];

/// Subscribe every notification channel saved with an explicit
/// alert-type list to the log-store alerts.
///
/// A channel whose list is empty or holds `*` already receives every
/// type. One with an explicit list was saved before these types
/// existed, so its operator never had the box to tick, and a node that
/// stops persisting its audit trail would page nobody. Subscribed by
/// default, they can untick it. A row whose list does not parse is left
/// for `row_to_notification_config` to report, as every read does.
fn migrate_subscribe_log_store_alerts(conn: &Connection) -> rusqlite::Result<()> {
    subscribe_explicit_channels(conn, &LOG_STORE_ALERT_TYPES)
}

/// The alert types Story 13.2 introduced, as migration 65 subscribes
/// existing channels to them. Frozen for the reason given on
/// `LOG_STORE_ALERT_TYPES`.
const ADCS_ALERT_TYPES: [&str; 2] = ["adcs_authority_failed", "cert_issuance_failed"];

/// Subscribe every notification channel saved with an explicit
/// alert-type list to the AD CS alerts, for the reason migration 63
/// gave: a channel saved before these types existed never had the box
/// to tick, and an authority whose account is locked out, or a
/// certificate that silently failed to renew, would page nobody.
fn migrate_subscribe_adcs_alerts(conn: &Connection) -> rusqlite::Result<()> {
    subscribe_explicit_channels(conn, &ADCS_ALERT_TYPES)
}

/// The alert type Story 12.2 introduced, as migration 74 subscribes
/// existing channels to it. Frozen for the reason given on
/// `LOG_STORE_ALERT_TYPES`.
const STREAM_ALERT_TYPES: [&str; 1] = ["stream_bind_failed"];

/// Subscribe every notification channel saved with an explicit
/// alert-type list to the stream bind-failure alert, for the reason
/// migration 63 gave: a channel saved before the type existed never had
/// the box to tick, and a stream whose port never opened would page
/// nobody.
fn migrate_subscribe_stream_alerts(conn: &Connection) -> rusqlite::Result<()> {
    subscribe_explicit_channels(conn, &STREAM_ALERT_TYPES)
}

/// Append `new_types` to every channel whose stored list is explicit.
/// An empty list or one holding `*` already receives every type, and a
/// row whose list does not parse is left for
/// `row_to_notification_config` to report.
fn subscribe_explicit_channels(conn: &Connection, new_types: &[&str]) -> rusqlite::Result<()> {
    // Absent only from the partial schemas some tests build; with no
    // table there is no channel to subscribe.
    if !column_exists(conn, "notification_configs", "alert_types")? {
        return Ok(());
    }
    let rows: Vec<(String, String)> = conn
        .prepare("SELECT id, alert_types FROM notification_configs")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, alert_types) in rows {
        let Ok(mut types) = serde_json::from_str::<Vec<String>>(&alert_types) else {
            continue;
        };
        if types.is_empty() || types.iter().any(|t| t == "*") {
            continue;
        }
        let before = types.len();
        for &new_type in new_types {
            if !types.iter().any(|t| t == new_type) {
                types.push(new_type.to_string());
            }
        }
        if types.len() == before {
            continue;
        }
        let updated = serde_json::to_string(&types)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        conn.execute(
            "UPDATE notification_configs SET alert_types = ?2 WHERE id = ?1",
            params![id, updated],
        )?;
    }
    Ok(())
}

/// Story 13.2: the AD CS authority and the certificate columns that
/// reference it (Epic 13 PRD D10, D14, D15).
///
/// One table with a stable `id` rather than `global_settings` rows: a
/// suffix list, two PEM bundles and a subject do not fit scalar
/// key/value rows, and the table never replicates (D13), which
/// `global_settings` routing would have to be taught. At most one row
/// is a rule of the store's upsert, not of the schema, so a later
/// release supporting several authorities needs no migration.
///
/// `password_enc` is nullable and base64 ciphertext, registered in
/// `ENCRYPTED_COLUMNS` as a Text column; NULL means "no password set".
/// The failed-state columns are the D15 breaker, persisted so a restart
/// does not spend another pre-authentication against a locked account.
///
/// `certificates.adcs_authority_id` carries no `REFERENCES`: followers
/// hold AD CS certificates without the authority row, and under
/// `PRAGMA foreign_keys=ON` a constraint would fail every replica
/// apply. The delete guard in `store/adcs_authority.rs` keeps the
/// reference honest on the control plane. Every column is nullable with
/// no backfill, so every existing certificate stays manual (D9).
fn migrate_adcs_authority(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS adcs_authority (
            id TEXT PRIMARY KEY,
            endpoint TEXT NOT NULL,
            realm TEXT NOT NULL,
            kdcs_json TEXT NOT NULL DEFAULT '[]',
            principal TEXT NOT NULL,
            password_enc TEXT DEFAULT NULL,
            endpoint_ca_pem TEXT DEFAULT NULL,
            issuing_ca_pem TEXT DEFAULT NULL,
            default_template TEXT NOT NULL,
            default_key_type TEXT NOT NULL DEFAULT 'rsa2048',
            subject_country TEXT DEFAULT NULL,
            subject_state TEXT DEFAULT NULL,
            subject_locality TEXT DEFAULT NULL,
            subject_organization TEXT DEFAULT NULL,
            subject_organizational_unit TEXT DEFAULT NULL,
            subject_email TEXT DEFAULT NULL,
            allowed_suffixes_json TEXT NOT NULL,
            auto_renew_default INTEGER NOT NULL DEFAULT 1,
            failed_since TEXT DEFAULT NULL,
            failed_step TEXT DEFAULT NULL,
            failed_kdc_code INTEGER DEFAULT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );",
    )?;
    add_column_if_absent(
        conn,
        "certificates",
        "adcs_authority_id",
        "TEXT DEFAULT NULL",
    )?;
    add_column_if_absent(conn, "certificates", "adcs_template", "TEXT DEFAULT NULL")?;
    add_column_if_absent(
        conn,
        "certificates",
        "adcs_template_oid",
        "TEXT DEFAULT NULL",
    )?;
    add_column_if_absent(conn, "certificates", "adcs_request_id", "TEXT DEFAULT NULL")
}

/// Epic 13 D17: the templates an issuance may request become a list on
/// the authority. An authority saved before the list existed gets its
/// default template as the whole list, which is exactly what it
/// permitted in practice once the override is bounded; anything wider is
/// a SuperAdmin's decision to make afterwards, not the migration's.
fn migrate_adcs_allowed_templates(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "adcs_authority",
        "allowed_templates_json",
        "TEXT NOT NULL DEFAULT '[]'",
    )?;
    let unlisted: Vec<(String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT id, default_template FROM adcs_authority              WHERE allowed_templates_json = '[]'",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<(String, String)>>>()?
    };
    for (id, default_template) in unlisted {
        let list: String = serde_json::to_string(&[default_template])
            .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
        conn.execute(
            "UPDATE adcs_authority SET allowed_templates_json = ?1 WHERE id = ?2",
            params![list, id],
        )?;
    }
    Ok(())
}

/// Backlog #93: what a route the automation plane deleted, or moved off
/// a name, served, kept after the route stopped serving it.
///
/// No foreign key to `routes`: the row exists because its route no
/// longer serves those names, or no longer exists. The names it holds
/// are rows of `route_protection_record_names`, indexed by name, so a
/// write reads only the records naming a host it could serve and
/// decodes no other snapshot; they go with their record
/// (`ON DELETE CASCADE`, `PRAGMA foreign_keys` being on for every
/// connection). The path prefix is a column of its own for the same
/// reason: the dashboard lists a record, and an operator clears it,
/// without reading the snapshot.
///
/// New tables and nothing else, so every database reaches them the same
/// way whatever it was born as: `CREATE TABLE IF NOT EXISTS` touches no
/// existing row and no existing column. They never replicate and the
/// configuration export does not carry them (`store/route_protection_records.rs`
/// says why). Unreleased when it was last changed: no node ran an
/// earlier shape of this migration outside a development tree.
fn migrate_route_protection_records(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS route_protection_records (
            id TEXT PRIMARY KEY,
            route_id TEXT NOT NULL,
            path_prefix TEXT NOT NULL,
            route_json TEXT NOT NULL,
            deleted_by TEXT NOT NULL,
            deleted_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS route_protection_record_names (
            record_id TEXT NOT NULL
                REFERENCES route_protection_records(id) ON DELETE CASCADE,
            position INTEGER NOT NULL,
            name TEXT NOT NULL,
            PRIMARY KEY (record_id, position)
        );
        CREATE INDEX IF NOT EXISTS idx_route_protection_record_names_name
            ON route_protection_record_names(name, record_id);",
    )
}

/// Rewrite every stored route name, and every route protection record
/// name, to the form the store now keeps and the proxy looks a request
/// up by (`route_selection::canonical_hostname`).
///
/// Before it, a name was stored as its client sent it, so `App.Example.com`
/// or `app.example.com.` could sit beside a protected `app.example.com`
/// as a second name no guard weighed. A name two routes hold under two
/// spellings is rewritten on the route the selection serves it from and
/// kept as stored on the other (`route_selection::canonicalise_route_names`):
/// nothing is deleted or switched off, and the proxy reports the pair on
/// every reload. A row whose alias list does not parse keeps it as it is,
/// and its hostname still takes part; so does a table without the
/// column, which only a hand-built test schema is.
///
/// Its own version rather than part of 67, which only adds the record
/// tables: this one rewrites rows, and a test rewinds it alone.
fn migrate_canonical_route_names(conn: &Connection) -> rusqlite::Result<()> {
    rewrite_canonical_route_names(conn, 68, |_| true)
}

/// The body of every migration that rewrites stored route and record
/// names to `route_selection::canonical_hostname` form (68, 70): it runs
/// the function as this binary has it, so each such migration exists
/// because that function changed, and a change to it needs one more.
///
/// `migration` tags every line it logs. `reports` picks the collisions
/// worth a warning: a re-run reports only those its own change can have
/// created, not the ones an earlier run already reported.
fn rewrite_canonical_route_names(
    conn: &Connection,
    migration: i64,
    reports: impl Fn(&crate::route_selection::NameCollision) -> bool,
) -> rusqlite::Result<()> {
    use crate::route_selection::{canonical_names, canonicalise_route_names, RouteNames};

    let mut routes: Vec<RouteNames> = Vec::new();
    let mut aliases_unreadable: HashSet<String> = HashSet::new();
    {
        let select = if column_exists(conn, "routes", "hostname_aliases")? {
            "SELECT id, hostname, hostname_aliases FROM routes ORDER BY id"
        } else {
            "SELECT id, hostname, NULL FROM routes ORDER BY id"
        };
        let mut stmt = conn.prepare(select)?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?;
        for row in rows {
            let (route_id, hostname, aliases_json) = row?;
            let parsed = aliases_json.map(|json| serde_json::from_str::<Vec<String>>(&json));
            let aliases = match parsed {
                Some(Ok(aliases)) => aliases,
                _ => {
                    aliases_unreadable.insert(route_id.clone());
                    Vec::new()
                }
            };
            routes.push(RouteNames {
                route_id,
                hostname,
                aliases,
            });
        }
    }
    let stored = routes.clone();
    for collision in canonicalise_route_names(&mut routes)
        .into_iter()
        .filter(|collision| reports(collision))
    {
        tracing::warn!(
            migration,
            name = %collision.name,
            served_route_id = %collision.served_route_id,
            shadowed_route_id = %collision.shadowed_route_id,
            shadowed_spelling = %collision.shadowed_spelling,
            "two routes answer to one hostname under two spellings; it stays with the first, \
             the second keeps its spelling and serves nothing on it until renamed"
        );
    }
    for (before, after) in stored.iter().zip(&routes) {
        if before == after {
            continue;
        }
        if aliases_unreadable.contains(&after.route_id) {
            conn.execute(
                "UPDATE routes SET hostname = ?1 WHERE id = ?2",
                params![after.hostname, after.route_id],
            )?;
            continue;
        }
        let aliases_json = serde_json::to_string(&after.aliases)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        conn.execute(
            "UPDATE routes SET hostname = ?1, hostname_aliases = ?2 WHERE id = ?3",
            params![after.hostname, aliases_json, after.route_id],
        )?;
    }

    let mut records: Vec<(String, Vec<String>)> = Vec::new();
    if column_exists(conn, "route_protection_record_names", "name")? {
        let mut stmt = conn.prepare(
            "SELECT record_id, name FROM route_protection_record_names \
             ORDER BY record_id, position",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (record_id, name) = row?;
            match records.last_mut() {
                Some((held, names)) if *held == record_id => names.push(name),
                _ => records.push((record_id, vec![name])),
            }
        }
    }
    for (record_id, names) in records {
        let canonical = canonical_names(names.iter().map(String::as_str));
        if canonical == names {
            continue;
        }
        conn.execute(
            "DELETE FROM route_protection_record_names WHERE record_id = ?1",
            params![record_id],
        )?;
        for (position, name) in canonical.iter().enumerate() {
            conn.execute(
                "INSERT INTO route_protection_record_names (record_id, position, name) \
                 VALUES (?1, ?2, ?3)",
                params![record_id, position as i64, name],
            )?;
        }
    }
    Ok(())
}

/// `routes.case_insensitive_paths`: whether the route's backend treats
/// paths case-insensitively, so its prefix and path rules match with
/// ASCII case folded. 0 for every existing row, which is how each was
/// matched before. Appended at the end of the table, as
/// `migrate_route_waf_body_scan_cap` explains, because `row_to_route`
/// reads the columns positionally.
fn migrate_route_case_insensitive_paths(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "routes",
        "case_insensitive_paths",
        "INTEGER NOT NULL DEFAULT 0",
    )
}

/// The two 1.10.5 rules about addresses, applied to what is stored.
///
/// Migration 68's rewrite run again, now that
/// `route_selection::canonical_hostname` also writes a bracketed IPv6
/// literal in its RFC 5952 spelling: a route or record name stored as
/// `[2001:DB8:0:0::1]` becomes `[2001:db8::1]`, the form a request is
/// looked up in and a record lookup binds. The same body, so the same
/// policy: a name two routes hold under two spellings of one address is
/// rewritten on the route the selection serves it from and kept as
/// stored on the other, nothing deleted or switched off. Every name 68
/// already rewrote is canonical and stays as it is, and so does every
/// twin it kept. Only collisions on IPv6 literal names are reported,
/// the only names whose form this run changed; a pair 68 already
/// reported on a DNS name is not reported twice.
///
/// Then each AD CS allowed suffix that names an IP address or its tail
/// (`crate::host_shape::names_an_address`) is removed from the stored
/// allowlist, with one warning per entry: such a suffix names no DNS
/// zone, and `AllowedSuffix::new` refuses it from 1.10.5 on. A list left
/// empty permits nothing, and the store still saves it as it stands
/// (`ConfigStore::upsert_adcs_authority`).
///
/// Last, every stored wildcard whose last label is a number is named in
/// one warning ([`wildcards_over_addresses`]): from 1.10.5 on it covers
/// no address, so a host or certificate it used to take falls to the
/// next rule. Those rows are left as they are.
///
/// Unreleased when it was last changed: no node ran an earlier shape of
/// this migration outside a development tree.
fn migrate_address_spellings(conn: &Connection) -> rusqlite::Result<()> {
    rewrite_canonical_route_names(conn, 70, |collision| collision.name.starts_with('['))?;
    drop_address_suffixes_from_adcs_allowlist(conn, 70)?;
    for row in wildcards_over_addresses(conn)? {
        tracing::warn!(
            migration = 70,
            table = row.table,
            row_id = %row.row_id,
            pattern = %row.pattern,
            "a wildcard whose last label is a number covers no IP address since 1.10.5: {}; \
             the row is kept as it is",
            row.now
        );
    }
    Ok(())
}

/// `streams` and `stream_backends` (Story 12.1, D-1): the layer-4
/// listener and its links to the backends it shares with HTTP routes.
///
/// Ports are two integers, a single port being `port_first =
/// port_last`, so the overlap check is an interval comparison the
/// `(protocol, port_first, port_last)` index serves. The `CHECK`s hold
/// only what no setting can change, 1..=65535 and `first <= last`; the
/// range cap is `STREAM_PORT_RANGE_MAX`, enforced by `Stream::validate`.
/// Both foreign keys cascade, like `route_backends`, so deleting a
/// stream or a backend needs no ordering. The store
/// reads `streams` through `STREAM_COLUMNS`, never `SELECT *`, so a
/// later story adds a column with its own migration.
///
/// New tables only, the `UNIQUE` name index on the new table: 1.10.6
/// opening this database after a rollback never names either table,
/// and its `clear_all` deleting `backends` cascades into
/// `stream_backends`, leaving streams with no backends rather than a
/// constraint failure.
fn migrate_streams(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS streams (
            id             TEXT PRIMARY KEY,
            name           TEXT NOT NULL,
            group_name     TEXT NOT NULL DEFAULT '',
            protocol       TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp')),
            enabled        INTEGER NOT NULL DEFAULT 1,
            listen_address TEXT NOT NULL,
            port_first     INTEGER NOT NULL CHECK (port_first BETWEEN 1 AND 65535),
            port_last      INTEGER NOT NULL CHECK (port_last BETWEEN port_first AND 65535),
            node_selector  TEXT NOT NULL DEFAULT '[]',
            created_at     TEXT NOT NULL,
            updated_at     TEXT NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_streams_name ON streams(name);
        CREATE INDEX IF NOT EXISTS idx_streams_protocol_ports
            ON streams(protocol, port_first, port_last);
        CREATE TABLE IF NOT EXISTS stream_backends (
            stream_id  TEXT NOT NULL REFERENCES streams(id) ON DELETE CASCADE,
            backend_id TEXT NOT NULL REFERENCES backends(id) ON DELETE CASCADE,
            PRIMARY KEY (stream_id, backend_id)
        );
        CREATE INDEX IF NOT EXISTS idx_stream_backends_backend
            ON stream_backends(backend_id);",
    )
}

/// `backends.health_check_json`: the typed health check (Story 12.1,
/// D-2), JSON of `HealthCheck`, beside the legacy `health_check_path`.
///
/// Nullable, no default and no backfill: NULL means "no typed
/// definition stored", which is every row 1.10.6 or earlier wrote, and
/// `HealthCheck::reconcile` reads such a row by its path. A 1.11.0
/// write fills both columns.
///
/// 1.10.6 opening this database after a rollback reads `backends`
/// through its explicit column list and writes it with explicit column
/// lists, so it never sees the column: its inserts leave it NULL and its
/// updates leave it as it was, the case the reconciliation rule exists
/// for.
fn migrate_backend_health_check(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "backends", "health_check_json", "TEXT")
}

/// `cluster_nodes.reserved_ports_json`: the ports a follower's own
/// listeners hold, as it last reported them in its heartbeat (Story
/// 12.1, D-4), JSON of `listen_ports::ReservedPorts`. The control plane
/// refuses a stream on a node whose ports it overlaps, including while
/// that node is offline and after a control-plane restart, which is why
/// it is persisted rather than kept as session state.
///
/// Nullable, no default: NULL is a node that has not reported since the
/// control plane runs 1.11.0. 1.10.6 opening this database after a
/// rollback writes `cluster_nodes` with explicit column lists and never
/// names the column.
fn migrate_cluster_node_reserved_ports(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(conn, "cluster_nodes", "reserved_ports_json", "TEXT")
}

/// The `streams` columns migration 75 adds, with their DDL. Frozen here
/// on purpose: the migration records the defaults this release shipped,
/// and `a_stream_stored_before_migration_75_reads_with_the_model_defaults`
/// holds them equal to `Stream::new`.
const STREAM_ENGINE_COLUMNS: [(&str, &str); 16] = [
    ("load_balancing", "TEXT NOT NULL DEFAULT 'round_robin'"),
    ("connect_timeout_ms", "INTEGER NOT NULL DEFAULT 5000"),
    ("idle_timeout_s", "INTEGER NOT NULL DEFAULT 600"),
    ("total_timeout_s", "INTEGER"),
    ("max_connect_attempts", "INTEGER NOT NULL DEFAULT 3"),
    ("backend_keepalive", "INTEGER NOT NULL DEFAULT 1"),
    ("backend_keepalive_idle_s", "INTEGER NOT NULL DEFAULT 60"),
    ("close_on_backend_down", "INTEGER NOT NULL DEFAULT 0"),
    ("proxy_protocol_send", "TEXT NOT NULL DEFAULT 'off'"),
    ("proxy_protocol_accept", "INTEGER NOT NULL DEFAULT 0"),
    ("proxy_protocol_trusted_cidrs", "TEXT NOT NULL DEFAULT '[]'"),
    ("source_addresses", "TEXT NOT NULL DEFAULT '[]'"),
    ("allow_local_backend", "INTEGER NOT NULL DEFAULT 0"),
    ("upload_rate_bps", "INTEGER"),
    ("download_rate_bps", "INTEGER"),
    ("max_connections", "INTEGER NOT NULL DEFAULT 1024"),
];

/// The TCP engine settings of a stream (Story 12.3, D-q) as columns of
/// `streams`, and `stream_backends.backup` (D-f).
///
/// Each column carries the model's default, or is nullable where the
/// model's `None` means "no limit", so a row written before this
/// migration reads as the stream it was. No `CHECK` on the enumerated
/// text: `load_balancing` grows in Story 12.13 and validation lives in
/// `Stream::validate` (12.1 D-1). Idempotent through
/// `add_column_if_absent`.
///
/// 1.10.6 opening this database after a rollback never names `streams`
/// or `stream_backends` (12.1 D-2), so the new columns are invisible to
/// it.
fn migrate_stream_engine_settings(conn: &Connection) -> rusqlite::Result<()> {
    for (column, ddl) in STREAM_ENGINE_COLUMNS {
        add_column_if_absent(conn, "streams", column, ddl)?;
    }
    add_column_if_absent(
        conn,
        "stream_backends",
        "backup",
        "INTEGER NOT NULL DEFAULT 0",
    )
}

/// The `streams` columns migration 76 adds: the UDP settings (Story
/// 12.5 D-l), one column each, all nullable. NULL on every TCP row; on a
/// UDP row only `udp_source_session_cap` and `udp_requests_per_session`
/// may be NULL, meaning the default cap and no request bound.
const STREAM_UDP_COLUMNS: [&str; 9] = [
    "udp_max_sessions",
    "udp_source_session_cap",
    "udp_requests_per_session",
    "udp_responses_per_request",
    "udp_response_bytes_ratio",
    "udp_unbounded_responses",
    "udp_source_datagram_rate",
    "udp_source_byte_rate",
    "udp_max_datagram_bytes",
];

/// The UDP settings of a stream (Story 12.5 D-l) as columns of
/// `streams`, and the defaults on the UDP rows that exist when it runs.
///
/// A UDP row written before it held every Story 12.3 default, the TCP
/// idle timeout included (12.3's UDP rule required it), so such a row
/// gets the UDP settings' defaults and the UDP idle timeout where it
/// still holds the TCP one. The defaults are frozen here on purpose, as
/// migration 75's are: the migration records what this release shipped,
/// and `a_udp_stream_stored_before_migration_76_reads_with_the_udp_defaults`
/// holds them equal to `Stream::new`. Idempotent: the columns through
/// `add_column_if_absent`, the fill only on UDP rows it has not filled.
///
/// 1.10.6 opening this database after a rollback never names `streams`
/// (12.1 D-2), so the new columns are invisible to it.
fn migrate_stream_udp_settings(conn: &Connection) -> rusqlite::Result<()> {
    for column in STREAM_UDP_COLUMNS {
        add_column_if_absent(conn, "streams", column, "INTEGER")?;
    }
    conn.execute(
        "UPDATE streams SET udp_max_sessions = 4096, udp_requests_per_session = 64, \
         udp_responses_per_request = 1, udp_response_bytes_ratio = 32, \
         udp_unbounded_responses = 0, udp_source_datagram_rate = 1000, \
         udp_source_byte_rate = 524288, udp_max_datagram_bytes = 8192, \
         idle_timeout_s = CASE WHEN idle_timeout_s = 600 THEN 10 ELSE idle_timeout_s END \
         WHERE protocol = 'udp' AND udp_max_sessions IS NULL",
        [],
    )?;
    Ok(())
}

/// The `streams` columns migration 77 adds, with their DDL. Frozen here
/// on purpose, as migration 75's are:
/// `a_stream_stored_before_migration_77_reads_with_the_tls_defaults`
/// holds them equal to `Stream::new`.
const STREAM_TLS_COLUMNS: [(&str, &str); 6] = [
    ("tls_mode", "TEXT NOT NULL DEFAULT 'none'"),
    ("match_rules", "TEXT NOT NULL DEFAULT '[]'"),
    ("no_sni_acknowledged", "INTEGER NOT NULL DEFAULT 0"),
    ("clienthello_timeout_ms", "INTEGER"),
    ("tls_terminate", "TEXT"),
    ("upstream_tls", "TEXT"),
];

/// TLS at layer 4 (Story 12.4, D-k): the TLS mode, rules and settings of
/// a stream as columns of `streams`, and `stream_backends.rule`, the rule
/// a link serves.
///
/// Each `streams` column carries the model's default, or is nullable
/// where the model's `None` means "not set", so a row written before
/// this migration reads as the stream it was: no TLS. `match_rules`,
/// `tls_terminate` and `upstream_tls` hold JSON. `stream_backends.rule`
/// is nullable, NULL on every link of a stream that reads no
/// ClientHello. No `CHECK` on the enumerated text (12.1 D-1).
/// Idempotent through `add_column_if_absent`.
///
/// 1.10.6 opening this database after a rollback never names `streams`
/// or `stream_backends` (12.1 D-2), so the new columns are invisible to
/// it.
fn migrate_stream_tls(conn: &Connection) -> rusqlite::Result<()> {
    for (column, ddl) in STREAM_TLS_COLUMNS {
        add_column_if_absent(conn, "streams", column, ddl)?;
    }
    add_column_if_absent(conn, "stream_backends", "rule", "TEXT")
}

/// The `streams` columns migration 78 adds, with their DDL. Frozen here
/// on purpose, as migration 75's are:
/// `a_stream_stored_before_migration_78_reads_with_the_protection_defaults`
/// holds them equal to `Stream::new`.
const STREAM_PROTECTION_COLUMNS: [(&str, &str); 7] = [
    ("source_max_connections", "INTEGER"),
    ("max_pending_connections", "INTEGER NOT NULL DEFAULT 256"),
    ("source_allow_cidrs", "TEXT NOT NULL DEFAULT '[]'"),
    ("source_deny_cidrs", "TEXT NOT NULL DEFAULT '[]'"),
    ("geoip", "TEXT"),
    ("source_open_rate", "INTEGER"),
    ("open_rate", "INTEGER"),
];

/// Protecting stream listeners (Story 12.6, D-m): the source controls of
/// a stream as columns of `streams`, and `stream_backends.max_active`,
/// the cap of a link.
///
/// Each `streams` column carries the model's default, or is nullable
/// where the model's `None` means "not set", so a row written before
/// this migration reads as the stream it was: no source control, the
/// default pending cap. The two CIDR lists and `geoip` hold JSON.
/// `stream_backends.max_active` is nullable, NULL on an uncapped link.
/// Idempotent through `add_column_if_absent`.
///
/// 1.10.6 opening this database after a rollback never names `streams`
/// or `stream_backends` (12.1 D-2), so the new columns are invisible to
/// it.
fn migrate_stream_protection(conn: &Connection) -> rusqlite::Result<()> {
    for (column, ddl) in STREAM_PROTECTION_COLUMNS {
        add_column_if_absent(conn, "streams", column, ddl)?;
    }
    add_column_if_absent(conn, "stream_backends", "max_active", "INTEGER")
}

/// Story 12.9: the stream SLA target and its minute buckets, tables of
/// their own rather than new keys in `sla_configs` and `sla_buckets`,
/// so no route query has to tell a stream row from a route row.
///
/// `stream_sla_configs` cascades from `streams`, the `sla_configs`
/// stance: configuration for a stream goes with the stream.
/// `stream_sla_buckets` has no foreign key, for the reason migration 55
/// gives for `sla_buckets`: a replica apply deletes and rewrites every
/// stream, and a record of what a stream served must not go with it.
/// History leaves by time only, through `prune_sla_buckets`.
///
/// The latency columns are nullable: a UDP session has no connect, and a
/// minute in which nothing connected has no latency to report.
/// `connected_count` is their sample count, since a judged connection
/// that failed to connect has none. The merge is additive on
/// `(stream_id, bucket_start, source)`, as for routes.
///
/// New tables only: 1.10.6 opening this database after a rollback never
/// names them.
fn migrate_stream_sla(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS stream_sla_configs (
            stream_id              TEXT PRIMARY KEY REFERENCES streams(id) ON DELETE CASCADE,
            target_pct             REAL NOT NULL DEFAULT 99.9,
            max_connect_latency_ms INTEGER NOT NULL DEFAULT 500,
            created_at             TEXT NOT NULL,
            updated_at             TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS stream_sla_buckets (
            id                         INTEGER PRIMARY KEY AUTOINCREMENT,
            stream_id                  TEXT NOT NULL,
            bucket_start               TEXT NOT NULL,
            source                     TEXT NOT NULL DEFAULT 'passive',
            judged_count               INTEGER NOT NULL DEFAULT 0,
            success_count              INTEGER NOT NULL DEFAULT 0,
            failure_count              INTEGER NOT NULL DEFAULT 0,
            connected_count            INTEGER NOT NULL DEFAULT 0,
            connect_latency_sum_ms     INTEGER,
            connect_latency_min_ms     INTEGER,
            connect_latency_max_ms     INTEGER,
            connect_latency_p50_ms     INTEGER,
            connect_latency_p95_ms     INTEGER,
            connect_latency_p99_ms     INTEGER,
            cfg_target_pct             REAL NOT NULL DEFAULT 99.9,
            cfg_max_connect_latency_ms INTEGER NOT NULL DEFAULT 500,
            UNIQUE(stream_id, bucket_start, source)
        );
        CREATE INDEX IF NOT EXISTS idx_stream_sla_buckets_stream_time
            ON stream_sla_buckets(stream_id, bucket_start);
        CREATE INDEX IF NOT EXISTS idx_stream_sla_buckets_time
            ON stream_sla_buckets(bucket_start);",
    )
}

/// The alert types Story 12.9 introduced, as migration 80 subscribes
/// existing channels to them. Frozen for the reason given on
/// `LOG_STORE_ALERT_TYPES`.
const STREAM_OBSERVABILITY_ALERT_TYPES: [&str; 2] =
    ["stream_backend_down", "stream_udp_ceiling_reached"];

/// Subscribe every notification channel saved with an explicit
/// alert-type list to the stream backend-down and UDP ceiling alerts,
/// for the reason migration 63 gave: a channel saved before the types
/// existed never had the box to tick, and a stream whose backend stopped
/// answering would page nobody.
fn migrate_subscribe_stream_observability_alerts(conn: &Connection) -> rusqlite::Result<()> {
    subscribe_explicit_channels(conn, &STREAM_OBSERVABILITY_ALERT_TYPES)
}

/// The route compression settings (backlog #98): the encodings a route
/// may answer with, most preferred first, and a level per encoding.
/// Every existing row takes what the proxy did before they were
/// settings: gzip, then Brotli, then zstd, each at level 6. The values
/// are written out rather than read from the model's defaults, so the
/// migration stays what it was if a default moves; a test holds the two
/// equal until then. Appended at the end of the table, as
/// `migrate_route_waf_body_scan_cap` explains, because `row_to_route`
/// reads the columns positionally.
fn migrate_route_compression_settings(conn: &Connection) -> rusqlite::Result<()> {
    add_column_if_absent(
        conn,
        "routes",
        "compression_encodings",
        r#"TEXT NOT NULL DEFAULT '["gzip","br","zstd"]'"#,
    )?;
    for column in [
        "compression_gzip_level",
        "compression_brotli_level",
        "compression_zstd_level",
    ] {
        add_column_if_absent(conn, "routes", column, "INTEGER NOT NULL DEFAULT 6")?;
    }
    Ok(())
}

/// A stored wildcard pattern whose body names an address (`*.0.2.10`),
/// which the matchers no longer let cover one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WildcardOverAddresses {
    /// The table that holds it.
    table: &'static str,
    /// The row's key in that table.
    row_id: String,
    /// The pattern as stored.
    pattern: String,
    /// What a host or certificate it used to take falls to now.
    now: &'static str,
}

/// Every stored wildcard whose body names an address
/// (`crate::host_shape::names_an_address`): route hostnames and aliases,
/// token and OIDC issuer hostname grants, and certificate export ACL
/// patterns. Read only. A table or column absent from a hand-built test
/// schema, and a JSON list that does not parse, are skipped.
fn wildcards_over_addresses(conn: &Connection) -> rusqlite::Result<Vec<WildcardOverAddresses>> {
    const ROUTE: &str = "a request naming such an address is served by an exact route or \
                         the catch-all route, under that route's controls";
    const GRANT: &str = "the grant no longer covers a route named by such an address";
    const ACL: &str = "a certificate named by such an address takes the next matching \
                       export ACL (a `*` one, if any) or the global default owner";
    let over_an_address = |pattern: &str| {
        crate::route_selection::canonical_hostname(pattern)
            .strip_prefix("*.")
            .is_some_and(crate::host_shape::names_an_address)
    };
    let mut found: Vec<WildcardOverAddresses> = Vec::new();
    let mut scan = |table: &'static str,
                    select: &str,
                    is_list: bool,
                    now: &'static str|
     -> rusqlite::Result<()> {
        let mut stmt = conn.prepare(select)?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })?;
        for row in rows {
            let (row_id, value) = row?;
            let Some(value) = value else { continue };
            let patterns: Vec<String> = if is_list {
                serde_json::from_str(&value).unwrap_or_default()
            } else {
                vec![value]
            };
            for pattern in patterns.into_iter().filter(|p| over_an_address(p)) {
                found.push(WildcardOverAddresses {
                    table,
                    row_id: row_id.clone(),
                    pattern,
                    now,
                });
            }
        }
        Ok(())
    };
    if column_exists(conn, "routes", "hostname")? {
        scan(
            "routes",
            "SELECT id, hostname FROM routes ORDER BY id",
            false,
            ROUTE,
        )?;
    }
    if column_exists(conn, "routes", "hostname_aliases")? {
        scan(
            "routes",
            "SELECT id, hostname_aliases FROM routes ORDER BY id",
            true,
            ROUTE,
        )?;
    }
    if column_exists(conn, "api_tokens", "allowed_hostnames_json")? {
        scan(
            "api_tokens",
            "SELECT public_id, allowed_hostnames_json FROM api_tokens ORDER BY public_id",
            true,
            GRANT,
        )?;
    }
    if column_exists(conn, "oidc_issuers", "allowed_hostnames_json")? {
        scan(
            "oidc_issuers",
            "SELECT id, allowed_hostnames_json FROM oidc_issuers ORDER BY id",
            true,
            GRANT,
        )?;
    }
    if column_exists(conn, "cert_export_acls", "hostname_pattern")? {
        scan(
            "cert_export_acls",
            "SELECT id, hostname_pattern FROM cert_export_acls ORDER BY id",
            false,
            ACL,
        )?;
    }
    Ok(found)
}

/// Remove every allowed suffix that names an address from the stored AD
/// CS authority, logging each one. A column that does not parse is left
/// for the read to report as corrupt; a table without the column is a
/// hand-built test schema.
fn drop_address_suffixes_from_adcs_allowlist(
    conn: &Connection,
    migration: i64,
) -> rusqlite::Result<()> {
    if !column_exists(conn, "adcs_authority", "allowed_suffixes_json")? {
        return Ok(());
    }
    let rows: Vec<(String, String)> = {
        let mut stmt = conn.prepare("SELECT id, allowed_suffixes_json FROM adcs_authority")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<(String, String)>>>()?
    };
    for (authority_id, json) in rows {
        let Ok(stored) = serde_json::from_str::<Vec<String>>(&json) else {
            continue;
        };
        let (dropped, kept): (Vec<String>, Vec<String>) = stored
            .into_iter()
            .partition(|suffix: &String| crate::host_shape::names_an_address(suffix));
        if dropped.is_empty() {
            continue;
        }
        for suffix in &dropped {
            tracing::warn!(
                migration,
                authority_id = %authority_id,
                suffix = %suffix,
                "AD CS allowed suffix names an IP address, not a DNS zone, and was removed \
                 from the allowlist; AD CS issuance requests DNS names only"
            );
        }
        if kept.is_empty() {
            tracing::warn!(
                migration,
                authority_id = %authority_id,
                "the AD CS allowlist is now empty: the authority issues and renews nothing \
                 until a DNS suffix is added under Settings"
            );
        }
        let kept_json = serde_json::to_string(&kept)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        conn.execute(
            "UPDATE adcs_authority SET allowed_suffixes_json = ?1 WHERE id = ?2",
            params![kept_json, authority_id],
        )?;
    }
    Ok(())
}

fn migrate_acme_challenge_expiry(conn: &Connection) -> rusqlite::Result<()> {
    // Story 9.5 AC #6 / D11: `acme_challenges` carried no timestamp, no
    // index and no purge, so an order that died between the write and
    // the driver's cleanup left the node serving a key authorization
    // forever (lorica-api's store already warns about that case on a
    // failed DELETE). The column turns expiry into a read-time
    // predicate instead of a hope, and the index keeps the purge from
    // scanning the table.
    //
    // The epoch default deliberately expires every row a pre-migration
    // database still holds. A challenge is valid for minutes, so a row
    // that survived the upgrade is a leaked token by definition:
    // nothing legitimate is lost by refusing to serve it.
    add_column_if_absent(
        conn,
        "acme_challenges",
        "expires_at",
        "TEXT NOT NULL DEFAULT '1970-01-01T00:00:00+00:00'",
    )?;
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_acme_challenges_expiry
            ON acme_challenges(expires_at);",
    )
}

/// One encrypted-at-rest storage location the key rotation walks
/// (Story 9.1 AC #8). Adding at-rest encryption anywhere in the store
/// REQUIRES a matching entry here; the source-scan test
/// `rotation_registry_covers_every_encrypting_store_module` fails the
/// build's test run when a store module encrypts into a table this
/// registry does not name.
#[derive(Debug, Clone, Copy)]
enum EncryptedColumn {
    /// A BLOB column holding raw AES-256-GCM ciphertext.
    Blob {
        table: &'static str,
        id_col: &'static str,
        col: &'static str,
    },
    /// A TEXT column holding base64-wrapped ciphertext. NULL means
    /// "no secret set" and is skipped by the rotation.
    Text {
        table: &'static str,
        id_col: &'static str,
        col: &'static str,
    },
    /// One row of a key-value table (TEXT, base64-wrapped
    /// ciphertext; the empty string means "absent").
    KvText {
        table: &'static str,
        key_col: &'static str,
        val_col: &'static str,
        row_key: &'static str,
    },
}

/// Every encrypted-at-rest storage location, the single registry the
/// rotation iterates.
const ENCRYPTED_COLUMNS: &[EncryptedColumn] = &[
    EncryptedColumn::Blob {
        table: "certificates",
        id_col: "id",
        col: "key_pem",
    },
    // The fleet identity root (Story 9.2 AC #8): losing rotation
    // coverage here would brick every cluster session at the next
    // key rotation.
    EncryptedColumn::Blob {
        table: "cluster_ca",
        id_col: "id",
        col: "key_pem",
    },
    // A follower's own fleet identity key (Story 9.3).
    EncryptedColumn::Blob {
        table: "cluster_identity",
        id_col: "id",
        col: "key_pem",
    },
    // The control plane's join-token HMAC key (Story 9.3): rotating
    // the master key rotates it, invalidating outstanding tokens.
    EncryptedColumn::Blob {
        table: "cluster_secrets",
        id_col: "id",
        col: "value",
    },
    EncryptedColumn::Text {
        table: "notification_configs",
        id_col: "id",
        col: "config",
    },
    // Missing from the pre-9.1 hardcoded loop: a key rotation left
    // every DNS provider credential undecryptable while reporting
    // success (Story 9.1 AC #8's motivating bug class, found live).
    EncryptedColumn::Text {
        table: "dns_providers",
        id_col: "id",
        col: "config",
    },
    // The AD CS service account password (Story 13.2, PRD D3).
    // Nullable: a row with no password set has nothing to rotate.
    EncryptedColumn::Text {
        table: "adcs_authority",
        id_col: "id",
        col: "password_enc",
    },
    // Log-export sink secrets (Story 9.8).
    EncryptedColumn::KvText {
        table: "global_settings",
        key_col: "key",
        val_col: "value",
        row_key: "syslog_tls_client_key_pem",
    },
    EncryptedColumn::KvText {
        table: "global_settings",
        key_col: "key",
        val_col: "value",
        row_key: "otlp_logs_auth_header",
    },
];

/// Table names covered by [`ENCRYPTED_COLUMNS`], for the coverage
/// test in `tests.rs`.
#[cfg(test)]
pub(crate) fn rotation_covered_tables() -> Vec<&'static str> {
    ENCRYPTED_COLUMNS
        .iter()
        .map(|c| match c {
            EncryptedColumn::Blob { table, .. }
            | EncryptedColumn::Text { table, .. }
            | EncryptedColumn::KvText { table, .. } => *table,
        })
        .collect()
}

/// Row keys of the [`EncryptedColumn::KvText`] entries, for the
/// coverage test in `tests.rs`: table-level coverage is too coarse
/// for a key/value table where dozens of plaintext settings and a
/// few encrypted secrets share the same INSERT.
#[cfg(test)]
pub(crate) fn rotation_covered_kv_row_keys() -> Vec<&'static str> {
    ENCRYPTED_COLUMNS
        .iter()
        .filter_map(|c| match c {
            EncryptedColumn::KvText { row_key, .. } => Some(*row_key),
            _ => None,
        })
        .collect()
}

/// Sole database access point for all Lorica configuration.
pub struct ConfigStore {
    pub(crate) conn: Connection,
    encryption_key: Option<EncryptionKey>,
}

impl ConfigStore {
    /// Open (or create) the configuration database at the given path.
    /// Enables WAL mode and runs pending migrations automatically.
    /// If `encryption_key` is provided, certificate private keys are encrypted at rest.
    pub fn open(path: &Path, encryption_key: Option<EncryptionKey>) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL;")?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        conn.execute_batch("PRAGMA busy_timeout=5000;")?;
        // synchronous=NORMAL paired with WAL is the documented SQLite
        // recommendation: durable against power loss, ~10x faster
        // commits than the default FULL on spinning disk and noticeably
        // faster on SSD under write bursts (imports, ACME renewals,
        // bulk edits). The narrow uncommitted window between fsyncs is
        // acceptable for config state given the export/backup story.
        conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
        let store = Self {
            conn,
            encryption_key,
        };
        store.run_migrations()?;
        Ok(store)
    }

    /// Open an in-memory database (for testing).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        let store = Self {
            conn,
            encryption_key: None,
        };
        store.run_migrations()?;
        Ok(store)
    }

    /// Open an in-memory database with an encryption key (for testing encryption).
    pub fn open_in_memory_with_key(encryption_key: EncryptionKey) -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        let store = Self {
            conn,
            encryption_key: Some(encryption_key),
        };
        store.run_migrations()?;
        Ok(store)
    }

    /// Whether this store encrypts at rest.
    ///
    /// The `encrypt_*` helpers pass plaintext through when no key is
    /// loaded, which is right for a test store and wrong for a secret
    /// that must never sit on disk in clear, such as the AD CS
    /// password (PRD D3). Writers of such a secret refuse when this is
    /// false rather than trusting that every production path opens the
    /// store with a key.
    pub fn has_encryption_key(&self) -> bool {
        self.encryption_key.is_some()
    }

    pub(super) fn encrypt_key_pem(&self, key_pem: &str) -> Result<Vec<u8>> {
        match &self.encryption_key {
            Some(key) => key.encrypt(key_pem.as_bytes()),
            None => Ok(key_pem.as_bytes().to_vec()),
        }
    }

    pub(super) fn decrypt_key_pem(&self, data: &[u8]) -> Result<String> {
        match &self.encryption_key {
            Some(key) => {
                let plaintext = key.decrypt(data)?;
                String::from_utf8(plaintext).map_err(|e| {
                    ConfigError::Corrupt(format!("decrypted key_pem is not UTF-8: {e}"))
                })
            }
            None => String::from_utf8(data.to_vec())
                .map_err(|e| ConfigError::Corrupt(format!("stored key_pem is not UTF-8: {e}"))),
        }
    }

    /// Encrypt raw bytes for a BLOB column (no UTF-8 assumption).
    pub(super) fn encrypt_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        match &self.encryption_key {
            Some(key) => key.encrypt(plaintext),
            None => Ok(plaintext.to_vec()),
        }
    }

    /// Decrypt raw bytes from a BLOB column.
    pub(super) fn decrypt_bytes(&self, data: &[u8]) -> Result<Vec<u8>> {
        match &self.encryption_key {
            Some(key) => key.decrypt(data),
            None => Ok(data.to_vec()),
        }
    }

    pub(super) fn encrypt_config(&self, config: &str) -> Result<String> {
        match &self.encryption_key {
            Some(key) => {
                let encrypted = key.encrypt(config.as_bytes())?;
                Ok(base64::engine::general_purpose::STANDARD.encode(&encrypted))
            }
            None => Ok(config.to_string()),
        }
    }

    pub(super) fn decrypt_config(&self, stored: &str) -> Result<String> {
        match &self.encryption_key {
            Some(key) => {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(stored)
                    .map_err(|e| {
                        ConfigError::Corrupt(format!("stored config is not valid base64: {e}"))
                    })?;
                let plaintext = key.decrypt(&decoded)?;
                String::from_utf8(plaintext).map_err(|e| {
                    ConfigError::Corrupt(format!("decrypted config is not UTF-8: {e}"))
                })
            }
            None => Ok(stored.to_string()),
        }
    }

    /// Bring the schema to the head of [`REPLAYED`], recording each
    /// version applied in its own `schema_migrations` row, a fresh
    /// database included.
    ///
    /// Two rules, either side of [`REPLAYED_AFTER`]. Up to it
    /// ([`MIGRATIONS`]), a version is applied when it is above the highest
    /// recorded, the rule every release has used. Above it ([`REPLAYED`]),
    /// every step runs on every open and a version not recorded is
    /// recorded: a recorded number does not prove that this build's step
    /// ran (see [`REPLAYED_AFTER`]), and every step there is DDL that
    /// adds only what is absent.
    fn run_migrations(&self) -> Result<()> {
        // Ensure schema_migrations table exists before querying it.
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL DEFAULT (datetime('now'))
            );",
        )?;

        let current_version: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?;

        for &(version, migrate) in MIGRATIONS {
            if version > current_version {
                self.apply_migration(version, migrate)?;
            }
        }
        self.replay_migrations_after_the_floor()
    }

    /// Run every step of [`REPLAYED`] and record each of their versions
    /// not recorded yet, in one IMMEDIATE transaction, for the reason
    /// [`ConfigStore::apply_migration`] gives.
    fn replay_migrations_after_the_floor(&self) -> Result<()> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        for &(version, step) in REPLAYED {
            let recorded: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = ?1)",
                params![version],
                |row| row.get(0),
            )?;
            if !recorded {
                tracing::info!("applying schema migration v{version}");
            }
            step.apply(&tx)?;
            if !recorded {
                tx.execute(
                    "INSERT INTO schema_migrations (version) VALUES (?1)",
                    params![version],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Apply one migration and record its version as a single unit.
    ///
    /// Many bodies are more than one statement. Run statement by
    /// statement, a crash or a failing statement midway left the leading
    /// statements applied and the version unrecorded. A batch gated on
    /// its first column (6 to 9) was then skipped whole by the next
    /// open, which recorded the version over a table missing the tail
    /// of it; an ungated one (12) replayed its first `ALTER TABLE` and
    /// failed every open after on the duplicate column. In one
    /// transaction the body lands whole with its version or not at all.
    ///
    /// IMMEDIATE, and the version read again inside it, because the CLI
    /// can open this file while the daemon is migrating it: the second
    /// process waits on the write lock, then finds the version recorded
    /// and applies nothing, where it used to replay a bare
    /// `ALTER TABLE ADD COLUMN` and fail on the duplicate column.
    fn apply_migration(
        &self,
        version: i64,
        migrate: fn(&Connection) -> rusqlite::Result<()>,
    ) -> Result<()> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let recorded: i64 = tx.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?;
        if recorded >= version {
            return Ok(());
        }
        tracing::info!("applying schema migration v{version}");
        migrate(&tx)?;
        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations (version) VALUES (?1)",
            params![version],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Return the current schema version.
    pub fn schema_version(&self) -> Result<i64> {
        let v = self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?;
        Ok(v)
    }

    /// The schema version this node offers at the cluster handshake,
    /// whichever side of it the node is on: the highest version
    /// recorded, but never above the last one this build lists.
    ///
    /// A binary rolled back onto a database a newer build migrated
    /// records versions it does not know. On a follower, its decoder
    /// refuses the fields they added: reporting what the build
    /// understands lets a control plane ahead of it refuse it at the
    /// handshake, which stalls that node alone, rather than admit it to
    /// refuse every round. On a control plane, it still encodes
    /// configurations in its own build's format: reporting what the
    /// build understands keeps it admitting the followers on that build,
    /// where the recorded version would refuse every one of them.
    ///
    /// # Errors
    ///
    /// The database's error reading `schema_migrations`.
    pub fn handshake_schema_version(&self) -> Result<i64> {
        Ok(self.schema_version()?.min(SCHEMA_HEAD))
    }

    // ---- Key Rotation ----

    /// Re-encrypt every encrypted-at-rest value from the current
    /// encryption key to a new one, in a single transaction, driven
    /// by [`ENCRYPTED_COLUMNS`] (Story 9.1 AC #8).
    ///
    /// The rotation used to be a hardcoded two-table loop, which
    /// silently skipped `dns_providers.config` - a real bug this
    /// rework fixes: rotating the key left every DNS provider
    /// credential encrypted under the retired key, breaking DNS-01
    /// issuance at the next renewal while rotation reported success.
    /// A registry entry is now the ONLY way a column takes part, and
    /// the source-scan test in `tests.rs` fails when a store module
    /// encrypts into a table the registry does not name.
    pub fn rotate_encryption_key(&self, new_key: &EncryptionKey) -> Result<u32> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| ConfigError::Validation(format!("failed to begin transaction: {e}")))?;

        let mut count = 0u32;

        for column in ENCRYPTED_COLUMNS {
            match column {
                EncryptedColumn::Blob { table, id_col, col } => {
                    let mut stmt = tx.prepare(&format!("SELECT {id_col}, {col} FROM {table}"))?;
                    // A row that fails to read aborts the whole
                    // rotation: silently skipping it would leave that
                    // secret under the retired key while the rotation
                    // reports success - the exact failure AC #8 exists
                    // to eliminate.
                    let rows: Vec<(String, Vec<u8>)> = stmt
                        .query_map([], |row| {
                            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                        })?
                        .collect::<rusqlite::Result<Vec<(String, Vec<u8>)>>>()?;
                    drop(stmt);
                    let mut update = tx.prepare(&format!(
                        "UPDATE {table} SET {col} = ?1 WHERE {id_col} = ?2"
                    ))?;
                    for (id, stored) in &rows {
                        // Raw bytes: BLOB columns hold PEM text AND raw
                        // keys (the token HMAC key), so no UTF-8
                        // assumption belongs here.
                        let plaintext = self.decrypt_bytes(stored)?;
                        let re_encrypted = Self::reencrypt_verified(new_key, &plaintext)?;
                        update.execute(params![re_encrypted, id])?;
                        count += 1;
                    }
                }
                EncryptedColumn::Text { table, id_col, col } => {
                    let mut stmt = tx.prepare(&format!("SELECT {id_col}, {col} FROM {table}"))?;
                    // NULL is an unset secret (the AD CS password before
                    // anyone enters it): no ciphertext, nothing to
                    // re-encrypt. Reading it as `String` would fail the
                    // whole rotation on a perfectly healthy row.
                    let rows: Vec<(String, String)> = stmt
                        .query_map([], |row| {
                            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
                        })?
                        .filter_map(|row| match row {
                            Ok((id, Some(stored))) => Some(Ok((id, stored))),
                            Ok((_, None)) => None,
                            Err(e) => Some(Err(e)),
                        })
                        .collect::<rusqlite::Result<Vec<(String, String)>>>()?;
                    drop(stmt);
                    let mut update = tx.prepare(&format!(
                        "UPDATE {table} SET {col} = ?1 WHERE {id_col} = ?2"
                    ))?;
                    for (id, stored) in &rows {
                        let plaintext = self.decrypt_config(stored)?;
                        let re_encrypted = Self::reencrypt_verified(new_key, plaintext.as_bytes())?;
                        let re_encoded =
                            base64::engine::general_purpose::STANDARD.encode(&re_encrypted);
                        update.execute(params![re_encoded, id])?;
                        count += 1;
                    }
                }
                EncryptedColumn::KvText {
                    table,
                    key_col,
                    val_col,
                    row_key,
                } => {
                    let stored: Option<String> = tx
                        .query_row(
                            &format!("SELECT {val_col} FROM {table} WHERE {key_col} = ?1"),
                            params![row_key],
                            |row| row.get(0),
                        )
                        .optional()?;
                    if let Some(stored) = stored.filter(|s| !s.is_empty()) {
                        let plaintext = self.decrypt_config(&stored)?;
                        let re_encrypted = Self::reencrypt_verified(new_key, plaintext.as_bytes())?;
                        let re_encoded =
                            base64::engine::general_purpose::STANDARD.encode(&re_encrypted);
                        tx.execute(
                            &format!("UPDATE {table} SET {val_col} = ?1 WHERE {key_col} = ?2"),
                            params![re_encoded, row_key],
                        )?;
                        count += 1;
                    }
                }
            }
        }

        tx.commit()
            .map_err(|e| ConfigError::Validation(format!("failed to commit transaction: {e}")))?;

        Ok(count)
    }

    /// Encrypt `plaintext` under `new_key` and prove the ciphertext
    /// decrypts back to the same bytes before it is written. Rotation
    /// is a one-way door - the old ciphertext is overwritten inside
    /// the transaction and the plaintext exists nowhere else - so an
    /// unreadable re-encryption must abort, not commit.
    fn reencrypt_verified(new_key: &EncryptionKey, plaintext: &[u8]) -> Result<Vec<u8>> {
        let re_encrypted = new_key.encrypt(plaintext)?;
        let check = new_key.decrypt(&re_encrypted)?;
        if check != plaintext {
            return Err(ConfigError::Validation(
                "post-rotation verification failed: re-encrypted value does not decrypt back"
                    .to_string(),
            ));
        }
        Ok(re_encrypted)
    }

    /// Read the persisted cluster configuration generation (Story 9.1
    /// AC #6). Returns 0 on a store that has never taken a cluster
    /// mutation.
    pub fn cluster_config_generation(&self) -> Result<u64> {
        let value: i64 = self.conn.query_row(
            "SELECT value FROM cluster_state WHERE key = 'config_generation'",
            [],
            |row| row.get(0),
        )?;
        Ok(value.max(0) as u64)
    }

    /// Atomically increment and return the persisted cluster
    /// configuration generation. Every cluster-replicated mutation
    /// calls this (Story 9.4); the returned value survives restarts,
    /// unlike the supervisor's in-memory `reload_generation`.
    pub fn increment_cluster_config_generation(&self) -> Result<u64> {
        // Single-statement RETURNING (as bot_stash.rs already does):
        // an UPDATE followed by a separate SELECT would let two
        // concurrent mutators read the same post-increment value and
        // stamp two distinct configs with one generation.
        let value: i64 = self.conn.query_row(
            "UPDATE cluster_state SET value = value + 1 WHERE key = 'config_generation' \
             RETURNING value",
            [],
            |row| row.get(0),
        )?;
        Ok(value.max(0) as u64)
    }

    /// Read a follower's telemetry fan-in cursor (Story 9.6 AC #5).
    ///
    /// The highest local rowid this node has already delivered to its
    /// control plane, per kind. Persisted rather than in-memory
    /// because a restart would otherwise re-send everything the local
    /// retention still holds, which is up to 100 000 rows per kind
    /// arriving in one burst at exactly the moment a node is least
    /// able to absorb it.
    ///
    /// Returns 0 on a node that has never pushed, which correctly
    /// means "start from the oldest row still retained".
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Database`] on a read failure.
    pub fn telemetry_cursor(&self, kind: TelemetryCursor) -> Result<u64> {
        let value: Option<i64> = self
            .conn
            .query_row(
                "SELECT value FROM cluster_state WHERE key = ?1",
                params![kind.as_key()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value.unwrap_or(0).max(0) as u64)
    }

    /// Advance a telemetry cursor, never backwards.
    ///
    /// `MAX` rather than a plain write: two drains racing, or an
    /// out-of-order acknowledgement, must not rewind the cursor and
    /// re-send rows the control plane already stored.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Database`] on a write failure.
    pub fn advance_telemetry_cursor(&self, kind: TelemetryCursor, to: u64) -> Result<()> {
        let to = i64::try_from(to).unwrap_or(i64::MAX);
        self.conn.execute(
            "INSERT INTO cluster_state (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = MAX(value, excluded.value)",
            params![kind.as_key(), to],
        )?;
        Ok(())
    }

    /// Read the persisted supervisor takeover epoch (Story 9.1 AC #7).
    pub fn cluster_takeover_epoch(&self) -> Result<u64> {
        let value: i64 = self.conn.query_row(
            "SELECT value FROM cluster_state WHERE key = 'takeover_epoch'",
            [],
            |row| row.get(0),
        )?;
        Ok(value.max(0) as u64)
    }

    /// Atomically increment and return the supervisor takeover epoch.
    ///
    /// The hot-upgrade double-session interlock (Story 9.1 AC #7): a
    /// NEW supervisor taking over via `--hot-upgrade` bumps this
    /// before serving the cluster plane. Cluster sessions (Story 9.2)
    /// tag themselves with the epoch they were accepted under, and
    /// the session registry terminates any session from an older
    /// epoch, so during the old/new supervisor overlap a follower can
    /// never hold two live sessions for one `node_id` - the old
    /// supervisor's sessions are fenced the moment the new one takes
    /// the epoch.
    pub fn increment_cluster_takeover_epoch(&self) -> Result<u64> {
        let value: i64 = self.conn.query_row(
            "UPDATE cluster_state SET value = value + 1 WHERE key = 'takeover_epoch' \
             RETURNING value",
            [],
            |row| row.get(0),
        )?;
        Ok(value.max(0) as u64)
    }

    /// Run `f` inside ONE SQLite transaction: every store call it makes
    /// commits together, or none of them does.
    ///
    /// Story 10.4 AC #2 is the caller this exists for: an environment
    /// `PUT` touches four tables, and a failure after the backends are
    /// staged must leave nothing. Every `ConfigStore` method writes
    /// through the same connection the transaction is opened on, so a
    /// caller composes the existing methods and gets atomicity without
    /// this crate growing a second, transactional copy of each.
    ///
    /// The error type is the caller's: a handler keeps its own 4xx
    /// refusals and still rolls back on them, because returning `Err`
    /// drops the transaction before `commit`. Nesting is not supported;
    /// SQLite refuses a `BEGIN` inside a `BEGIN`, so `f` must not call
    /// this method again.
    ///
    /// # Errors
    ///
    /// Whatever `f` returns, plus a database error when the
    /// transaction cannot begin or commit.
    pub fn in_transaction<T, E, F>(&self, f: F) -> std::result::Result<T, E>
    where
        E: From<ConfigError>,
        F: FnOnce(&ConfigStore) -> std::result::Result<T, E>,
    {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(ConfigError::from)?;
        let out = f(self)?;
        tx.commit().map_err(ConfigError::from)?;
        Ok(out)
    }

    /// Run `f` inside a SQLite savepoint: every store call it makes is
    /// kept when it returns `Ok` and undone when it returns `Err`, inside
    /// a transaction the caller holds or on its own.
    ///
    /// A savepoint rather than a transaction because SQLite refuses a
    /// `BEGIN` inside a `BEGIN` but nests savepoints: a write that must
    /// leave nothing behind when it fails, while the caller's transaction
    /// keeps whatever else it did, runs here. The error type is the
    /// caller's, as in [`ConfigStore::in_transaction`].
    ///
    /// The savepoint is rolled back and released on every way out but a
    /// successful release, a panic in `f` included, so the connection is
    /// never left inside it.
    ///
    /// # Errors
    ///
    /// Whatever `f` returns, plus a database error when the savepoint
    /// cannot be opened or released.
    ///
    /// ```
    /// use lorica_config::{ConfigError, ConfigStore};
    ///
    /// let store = ConfigStore::open_in_memory()?;
    /// let failed: Result<(), ConfigError> =
    ///     store.in_savepoint(|store| store.set_certificate_issuer("absent", None));
    /// assert!(failed.is_err());
    /// # Ok::<(), ConfigError>(())
    /// ```
    pub fn in_savepoint<T, E, F>(&self, f: F) -> std::result::Result<T, E>
    where
        E: From<ConfigError>,
        F: FnOnce(&ConfigStore) -> std::result::Result<T, E>,
    {
        self.conn
            .execute_batch("SAVEPOINT lorica_savepoint")
            .map_err(ConfigError::from)?;
        let mut open = OpenSavepoint {
            conn: &self.conn,
            released: false,
        };
        let value: T = f(self)?;
        self.conn
            .execute_batch("RELEASE SAVEPOINT lorica_savepoint")
            .map_err(ConfigError::from)?;
        open.released = true;
        Ok(value)
    }

    /// [`ConfigStore::in_savepoint`] for a write of this crate: a checked
    /// write (one that writes, then verifies a rule over the resulting
    /// rows) is also called from inside [`ConfigStore::in_transaction`].
    pub(crate) fn within_savepoint<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        self.in_savepoint(|_| f())
    }
}

/// The savepoint [`ConfigStore::in_savepoint`] opened, rolled back and
/// released when dropped before it was released: on an error, a failed
/// release, or a panic unwinding through the closure.
struct OpenSavepoint<'a> {
    conn: &'a Connection,
    released: bool,
}

impl Drop for OpenSavepoint<'_> {
    fn drop(&mut self) {
        if !self.released {
            // Nothing to report it to: the caller sees the error or the
            // panic that brought it here, and the release runs either way.
            let _ = self.conn.execute_batch(
                "ROLLBACK TO SAVEPOINT lorica_savepoint; \
                 RELEASE SAVEPOINT lorica_savepoint",
            );
        }
    }
}

/// Generate a new UUID v4 string.
pub fn new_id() -> String {
    Uuid::new_v4().to_string()
}

#[cfg(test)]
mod migration_tests {
    use super::*;

    /// Late `routes` columns that historically only ever arrived via
    /// the previously unconditional post-v22 ALTER blocks. Their
    /// presence proves the tracked runner applied the full tail.
    const LATE_ROUTE_COLUMNS: &[&str] = &[
        "sticky_session",
        "bot_protection",
        "mtls",
        "rate_limit",
        "header_rules",
        "geoip",
        "serve_robots_txt",
        "group_name",
        "node_selector",
        "managed_by",
    ];

    fn max_migration_version() -> i64 {
        every_migration()
            .iter()
            .map(|(version, _)| *version)
            .max()
            .expect("migrations are listed")
    }

    fn column_count(conn: &Connection, table: &str, column: &str) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
            params![table, column],
            |row| row.get(0),
        )
        .expect("pragma_table_info query")
    }

    #[test]
    fn migration_versions_are_contiguous_and_ascending() {
        // A gap or a duplicate would let an entry silently never run
        // (or run twice) on some databases; assert the invariant the
        // whole runner leans on.
        for (index, (version, _)) in every_migration().iter().enumerate() {
            assert_eq!(
                *version,
                index as i64 + 1,
                "migration {index} must have version {}",
                index + 1
            );
        }
    }

    /// The schema version a node offers is what its build lists, not a
    /// version a newer build recorded in its database.
    #[test]
    fn the_handshake_offers_no_version_this_build_does_not_list() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        assert_eq!(
            store.handshake_schema_version().expect("reads"),
            SCHEMA_HEAD
        );
        store
            .conn
            .execute(
                "INSERT INTO schema_migrations (version) VALUES (?1)",
                params![SCHEMA_HEAD + 1],
            )
            .expect("test setup: a newer build migrated this database");
        assert_eq!(store.schema_version().expect("reads"), SCHEMA_HEAD + 1);
        assert_eq!(
            store.handshake_schema_version().expect("reads"),
            SCHEMA_HEAD
        );
    }

    /// A replayed step runs one statement: a field that appends a second
    /// one, a data write, is refused and writes nothing.
    #[test]
    fn a_replayed_step_cannot_carry_a_second_statement() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        store
            .create_certificate(&a_certificate())
            .expect("test setup: a certificate");
        let before = content_of(&store.conn);
        for step in [
            Replayed::CreateTable {
                table: "smuggled",
                columns: "id TEXT); UPDATE certificates SET domain = 'rewritten'; --",
            },
            Replayed::AddColumn {
                table: "certificates",
                column: "smuggled",
                definition: "TEXT; DELETE FROM certificates",
            },
            Replayed::AddColumns {
                table: "certificates",
                columns: &[("smuggled", "TEXT; DELETE FROM certificates")],
            },
            Replayed::AddColumnToTables {
                tables: &["certificates"],
                column: "smuggled",
                definition: "TEXT; DELETE FROM certificates",
            },
        ] {
            assert!(step.apply(&store.conn).is_err(), "{step:?}");
            assert_eq!(content_of(&store.conn), before, "{step:?}");
        }
    }

    #[test]
    fn fresh_db_reaches_latest_version_with_all_late_columns() {
        let store = ConfigStore::open_in_memory().expect("fresh in-memory open");

        assert_eq!(
            store.schema_version().expect("schema_version read"),
            max_migration_version(),
            "a fresh DB must land on the highest tracked migration version"
        );

        for column in LATE_ROUTE_COLUMNS {
            assert_eq!(
                column_count(&store.conn, "routes", column),
                1,
                "routes.{column} must exist after a fresh migration run"
            );
        }
        // A late non-routes column too (added by the last migration).
        assert_eq!(
            column_count(&store.conn, "sessions", "role"),
            1,
            "sessions.role must exist after a fresh migration run"
        );
        assert_eq!(
            column_count(&store.conn, "backends", "managed_by"),
            1,
            "backends.managed_by must exist after a fresh migration run"
        );
    }

    #[test]
    fn old_field_db_with_preexisting_columns_upgrades_cleanly() {
        // Reproduce the exact field state the tracked runner must
        // survive: a database whose recorded version predates the
        // post-v22 tail, yet which already carries several of those
        // "late" columns because the historical code added them via
        // unconditional `ALTER TABLE ADD COLUMN` on every open without
        // ever advancing the version. A naive `version > current` gate
        // re-issuing a bare ALTER here would abort on
        // "duplicate column name".
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("field.db");
        {
            let conn = Connection::open(&db_path).expect("raw open");
            // Base schema (001 creates schema_migrations + routes +
            // admin_users; 019 creates sessions), version pinned at 21
            // (pre-RBAC).
            conn.execute_batch(MIGRATION_V1).expect("001 initial");
            conn.execute_batch(MIGRATION_V19).expect("019 sessions");
            conn.execute_batch("INSERT INTO schema_migrations (version) VALUES (21);")
                .expect("pin version 21");
            // Field drift: several late columns already present with no
            // corresponding version bump.
            conn.execute_batch(
                "ALTER TABLE routes ADD COLUMN sticky_session INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE routes ADD COLUMN mtls TEXT DEFAULT NULL;
                 ALTER TABLE routes ADD COLUMN rate_limit TEXT DEFAULT NULL;
                 ALTER TABLE sessions ADD COLUMN role TEXT NOT NULL DEFAULT 'super_admin';",
            )
            .expect("simulate unconditional field ALTERs");
        }

        // The upgrade must not error despite the pre-existing columns.
        let store = ConfigStore::open(&db_path, None)
            .expect("migration runner must tolerate pre-existing late columns");

        assert_eq!(
            store.schema_version().expect("schema_version read"),
            max_migration_version(),
            "upgrade must reach the highest tracked version"
        );

        // Every pre-existing late column is present exactly once: the
        // idempotent guard skipped the duplicate ALTER instead of
        // erroring or adding a second column.
        for column in ["sticky_session", "mtls", "rate_limit"] {
            assert_eq!(
                column_count(&store.conn, "routes", column),
                1,
                "routes.{column} must exist exactly once after upgrade"
            );
        }
        assert_eq!(
            column_count(&store.conn, "sessions", "role"),
            1,
            "sessions.role must exist exactly once after upgrade"
        );

        // Columns that were NOT pre-added must now exist too: the tail
        // ran to completion rather than aborting on the first
        // duplicate.
        for column in [
            "bot_protection",
            "header_rules",
            "serve_robots_txt",
            "group_name",
        ] {
            assert_eq!(
                column_count(&store.conn, "routes", column),
                1,
                "routes.{column} must be added by the upgrade"
            );
        }
    }

    #[test]
    fn migrations_are_idempotent_on_second_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("idem.db");

        let first = ConfigStore::open(&db_path, None).expect("first open runs migrations");
        let version_after_first = first.schema_version().expect("version read");
        assert_eq!(version_after_first, max_migration_version());
        drop(first);

        // Re-opening runs run_migrations again: every version is already
        // recorded, so only the bodies above the floor run, on their own
        // output, and nothing changes.
        let second = ConfigStore::open(&db_path, None).expect("second open is a no-op");
        assert_eq!(
            second.schema_version().expect("version read"),
            version_after_first,
            "a second run must not advance or regress the version"
        );
    }

    /// Every table, index and trigger, with its DDL.
    fn schema_of(conn: &Connection) -> Vec<(String, String)> {
        let mut stmt = conn
            .prepare(
                "SELECT name, COALESCE(sql, '') FROM sqlite_master \
                 WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .expect("sqlite_master query");
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("sqlite_master rows")
            .collect::<rusqlite::Result<_>>()
            .expect("sqlite_master read")
    }

    /// Every version `schema_migrations` records, in order.
    fn recorded_versions(conn: &Connection) -> Vec<i64> {
        let mut stmt = conn
            .prepare("SELECT version FROM schema_migrations ORDER BY version")
            .expect("schema_migrations query");
        stmt.query_map([], |row| row.get(0))
            .expect("schema_migrations rows")
            .collect::<rusqlite::Result<_>>()
            .expect("schema_migrations read")
    }

    fn listed_versions() -> Vec<i64> {
        every_migration()
            .iter()
            .map(|(version, _)| *version)
            .collect()
    }

    /// Run the replayed step listed as `version` on `conn`.
    fn replay(conn: &Connection, version: i64) {
        let (_, step) = REPLAYED
            .iter()
            .find(|(listed, _)| *listed == version)
            .unwrap_or_else(|| panic!("migration {version} is replayed"));
        step.apply(conn)
            .unwrap_or_else(|e| panic!("migration {version} runs: {e}"));
    }

    /// Every row of every table, each value in its debug form and the
    /// rows of a table sorted: what a migration must not move.
    fn content_of(conn: &Connection) -> Vec<(String, Vec<String>)> {
        let tables: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT name FROM sqlite_master \
                     WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
                )
                .expect("sqlite_master query");
            stmt.query_map([], |row| row.get(0))
                .expect("sqlite_master rows")
                .collect::<rusqlite::Result<_>>()
                .expect("sqlite_master read")
        };
        tables
            .into_iter()
            .map(|table: String| {
                let mut stmt = conn
                    .prepare(&format!("SELECT * FROM \"{}\"", table.replace('"', "\"\"")))
                    .expect("table query");
                let columns: usize = stmt.column_count();
                let mut rows: Vec<String> = stmt
                    .query_map([], |row| {
                        (0..columns)
                            .map(|i| row.get::<_, rusqlite::types::Value>(i))
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .map(|values| format!("{values:?}"))
                    })
                    .expect("table rows")
                    .collect::<rusqlite::Result<_>>()
                    .expect("table read");
                rows.sort();
                (table, rows)
            })
            .collect()
    }

    /// A certificate whose columns added above the floor hold values
    /// other than their defaults.
    fn a_certificate() -> crate::models::Certificate {
        crate::models::Certificate {
            id: "c-1".to_string(),
            domain: "web.example.com".to_string(),
            san_domains: vec!["web.example.com".to_string()],
            fingerprint: "fp".to_string(),
            cert_pem: "pem".to_string(),
            key_pem: "key".to_string(),
            issuer: "Test Root".to_string(),
            not_before: chrono::Utc::now(),
            not_after: chrono::Utc::now(),
            is_acme: false,
            acme_auto_renew: false,
            created_at: chrono::Utc::now(),
            acme_method: None,
            acme_dns_provider_id: None,
            adcs_authority_id: None,
            adcs_template: None,
            adcs_template_oid: None,
            adcs_request_id: None,
            acme_contact_email: Some("admin@example.com".to_string()),
            issuer_cert_pem: Some(
                "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n".to_string(),
            ),
        }
    }

    /// The steps above the floor run on every open, so each must leave
    /// its own output as it found it: the schema, and every row of every
    /// table. A step cannot hold a data write
    /// (`a_replayed_step_cannot_carry_a_second_statement`); this holds
    /// what each one builds to adding only what is absent.
    #[test]
    fn every_migration_above_the_floor_is_a_no_op_on_its_own_output() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        store
            .create_certificate(&a_certificate())
            .expect("test setup: a certificate");
        store
            .conn
            .execute(
                "INSERT INTO certificate_renewals \
                     (certificate_id, attempted_at, outcome, error_class, leaf_fingerprint) \
                 VALUES ('c-1', '2026-12-01T00:00:00+00:00', 'failed', 'network', 'fp')",
                [],
            )
            .expect("test setup: a renewal attempt");
        let before = schema_of(&store.conn);
        let rows_before = content_of(&store.conn);
        assert!(!REPLAYED.is_empty(), "the floor is below the head");
        for &(version, step) in REPLAYED {
            step.apply(&store.conn)
                .unwrap_or_else(|e| panic!("migration {version} on its own output: {e}"));
            assert_eq!(
                schema_of(&store.conn),
                before,
                "migration {version} changed the schema on a second run"
            );
            assert_eq!(
                content_of(&store.conn),
                rows_before,
                "migration {version} changed stored rows on a second run"
            );
        }
    }

    /// A fresh database records each listed version in a row of its own,
    /// and opening it again leaves its shape and its records as they are.
    #[test]
    fn a_fresh_database_records_every_version_and_a_reopen_changes_nothing() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        assert_at_head(&store);
        let shape = schema_of(&store.conn);

        store.run_migrations().expect("a second run");
        assert_eq!(schema_of(&store.conn), shape);
        assert_at_head(&store);
    }

    /// The merge-back case: above the floor, a version recorded for
    /// another body (here the issuer column's number, with the column
    /// absent) and a version not recorded at all both end with their own
    /// body's effect, and the rows already stored stay as they were.
    #[test]
    fn a_version_above_the_floor_runs_whether_or_not_its_number_is_recorded() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        store
            .create_certificate(&crate::models::Certificate {
                issuer_cert_pem: None,
                ..a_certificate()
            })
            .expect("test setup: a certificate");
        store
            .conn
            .execute_batch(
                "INSERT INTO certificate_renewals (certificate_id, attempted_at, outcome)
                     VALUES ('c-1', '2026-12-01T00:00:00+00:00', 'renewed');
                 ALTER TABLE certificates DROP COLUMN issuer_cert_pem;
                 DELETE FROM schema_migrations WHERE version = 83;",
            )
            .expect("test setup: 85 recorded for another body, 83 not recorded");
        assert!(
            listed_versions().contains(&83)
                && listed_versions().contains(&85)
                && REPLAYED_AFTER < 83,
            "test setup: both versions are above the floor"
        );

        store.run_migrations().expect("migrations run");

        assert!(column_exists(&store.conn, "certificates", "issuer_cert_pem").expect("pragma"));
        assert_eq!(recorded_versions(&store.conn), listed_versions());
        let cert = store.get_certificate("c-1").expect("reads").expect("kept");
        assert_eq!(
            cert.acme_contact_email.as_deref(),
            Some("admin@example.com")
        );
        assert_eq!(cert.issuer_cert_pem, None);
        let renewals: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM certificate_renewals", [], |row| {
                row.get(0)
            })
            .expect("renewals count");
        assert_eq!(renewals, 1, "re-running 83 kept the table's rows");
    }

    /// The columns of `table`, in their order.
    fn column_names(conn: &Connection, table: &str) -> Vec<String> {
        let mut stmt = conn
            .prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")
            .expect("pragma_table_info query");
        stmt.query_map(params![table], |row| row.get(0))
            .expect("pragma_table_info rows")
            .collect::<rusqlite::Result<_>>()
            .expect("pragma_table_info read")
    }

    /// `AddColumns` adds each listed column the table lacks, in the
    /// listed order, and leaves the one it already holds as it was,
    /// whatever definition the step gives it. Run again, it changes
    /// nothing.
    #[test]
    fn add_columns_adds_each_absent_column_and_is_a_no_op_the_second_time() {
        let conn = Connection::open_in_memory().expect("raw connection");
        conn.execute_batch(
            "CREATE TABLE t (id TEXT PRIMARY KEY, present TEXT);
             INSERT INTO t (id, present) VALUES ('r-1', 'kept');",
        )
        .expect("test setup: a table that holds one of the columns");
        let step = Replayed::AddColumns {
            table: "t",
            columns: &[
                ("first", "TEXT"),
                ("present", "INTEGER NOT NULL DEFAULT 0"),
                ("last", "INTEGER NOT NULL DEFAULT 1"),
            ],
        };
        step.apply(&conn).expect("the first run");
        let shape = schema_of(&conn);
        let rows = content_of(&conn);
        assert_eq!(column_names(&conn, "t"), ["id", "present", "first", "last"]);
        assert_eq!(
            columns(&conn)[&("t".to_string(), "present".to_string())].0,
            "TEXT",
            "the column already there keeps its definition"
        );
        let stored: (String, Option<String>, i64) = conn
            .query_row("SELECT present, first, last FROM t", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .expect("the row reads");
        assert_eq!(stored, ("kept".to_string(), None, 1));

        step.apply(&conn).expect("the second run");
        assert_eq!(schema_of(&conn), shape);
        assert_eq!(content_of(&conn), rows);
    }

    /// `AddColumnToTables` adds the column to each table that lacks it
    /// and leaves the table that already holds it as it was. Run again,
    /// it changes nothing.
    #[test]
    fn add_column_to_tables_adds_the_column_where_it_is_absent_and_is_a_no_op_the_second_time() {
        let conn = Connection::open_in_memory().expect("raw connection");
        conn.execute_batch(
            "CREATE TABLE a (id TEXT PRIMARY KEY, ext TEXT);
             CREATE TABLE b (id TEXT PRIMARY KEY);
             INSERT INTO a (id, ext) VALUES ('a-1', 'kept');
             INSERT INTO b (id) VALUES ('b-1');",
        )
        .expect("test setup: one table holds the column, one does not");
        let step = Replayed::AddColumnToTables {
            tables: &["a", "b"],
            column: "ext",
            definition: "INTEGER NOT NULL DEFAULT 3",
        };
        step.apply(&conn).expect("the first run");
        let shape = schema_of(&conn);
        let rows = content_of(&conn);
        for table in ["a", "b"] {
            assert_eq!(column_names(&conn, table), ["id", "ext"], "{table}");
        }
        assert_eq!(
            columns(&conn)[&("a".to_string(), "ext".to_string())].0,
            "TEXT",
            "the column already there keeps its definition"
        );
        let stored: (String, i64) = conn
            .query_row(
                "SELECT a.ext, b.ext FROM a, b WHERE a.id = 'a-1' AND b.id = 'b-1'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("the rows read");
        assert_eq!(stored, ("kept".to_string(), 3));

        step.apply(&conn).expect("the second run");
        assert_eq!(schema_of(&conn), shape);
        assert_eq!(content_of(&conn), rows);
    }

    /// What `step` adds is in place on `conn`: each column it adds, or
    /// the table it creates.
    fn step_is_in_place(conn: &Connection, step: Replayed) -> bool {
        let has = |table: &str, column: &str| column_exists(conn, table, column).expect("pragma");
        match step {
            Replayed::AddColumn { table, column, .. } => has(table, column),
            Replayed::AddColumns { table, columns } => {
                columns.iter().all(|&(column, _)| has(table, column))
            }
            Replayed::AddColumnToTables { tables, column, .. } => {
                tables.iter().all(|&table| has(table, column))
            }
            Replayed::CreateTable { table, .. } => conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM sqlite_master \
                     WHERE type = 'table' AND name = ?1)",
                    params![table],
                    |row| row.get(0),
                )
                .expect("sqlite_master read"),
            Replayed::SettingsOnly => true,
        }
    }

    /// `store` is at this build's head: every listed version recorded, up
    /// to [`SCHEMA_HEAD`], what every replayed step adds in place, and
    /// the schema a fresh database has, column order included.
    /// `schema_migrations` is left out of that comparison: its DDL text
    /// is whichever creator ran first, the runner or migration 1, and
    /// what it holds is compared on its own.
    fn assert_at_head(store: &ConfigStore) {
        assert_eq!(recorded_versions(&store.conn), listed_versions());
        assert_eq!(store.schema_version().expect("reads"), SCHEMA_HEAD);
        for &(version, step) in REPLAYED {
            assert!(
                step_is_in_place(&store.conn, step),
                "what migration {version} adds is missing"
            );
        }
        let fresh = ConfigStore::open_in_memory().expect("fresh store at head");
        let migrated_shape = |conn: &Connection| -> Vec<(String, String)> {
            schema_of(conn)
                .into_iter()
                .filter(|(name, _)| name != "schema_migrations")
                .collect()
        };
        assert_eq!(migrated_shape(&store.conn), migrated_shape(&fresh.conn));
    }

    /// A database file as a build left it: each migration `ran` lets
    /// through, in order, on a raw connection, then each version of
    /// `recorded` written to `schema_migrations`, as that build's runner
    /// recorded it.
    fn database_left_by(
        path: &Path,
        ran: impl Fn(i64) -> bool,
        recorded: std::ops::RangeInclusive<i64>,
    ) -> Connection {
        let conn = Connection::open(path).expect("raw open");
        conn.execute_batch("PRAGMA foreign_keys=ON;")
            .expect("foreign keys");
        for (version, migrate) in every_migration() {
            if ran(version) {
                migrate(&conn).unwrap_or_else(|e| panic!("migration {version}: {e}"));
            }
        }
        for version in recorded {
            conn.execute(
                "INSERT INTO schema_migrations (version) VALUES (?1)",
                params![version],
            )
            .expect("test setup: a recorded version");
        }
        conn
    }

    /// The last migration 1.11.2 shipped.
    const LAST_1_11_2_MIGRATION: i64 = 84;

    /// The last migration 1.11.3 shipped, its only one: the
    /// `issuer_cert_pem` column.
    const LAST_1_11_3_MIGRATION: i64 = 85;

    /// The head of a 1.12.0 build from before 1.11.3 was taken in, whose
    /// own migrations were numbered from 85.
    const PRE_MERGE_1_12_0_HEAD: i64 = 89;

    /// The 1.11.3 upgrade: a database 1.11.3 left at schema 85 opens at
    /// head, and its rows read back as 1.11.3 stored them, with what
    /// 1.12.0 adds at its defaults.
    #[test]
    fn a_1_11_3_database_at_schema_85_opens_at_head() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("1.11.3.db");
        let id = crate::models::sample_stream_id("s-1");
        database_left_by(
            &path,
            |version| version <= LAST_1_11_3_MIGRATION,
            1..=LAST_1_11_3_MIGRATION,
        )
        .execute_batch(&format!(
            "INSERT INTO certificates (id, domain, san_domains, fingerprint, cert_pem, key_pem,
                 issuer, not_before, not_after, is_acme, acme_auto_renew, created_at,
                 adcs_authority_id, issuer_cert_pem)
             VALUES ('c-1', 'web.example.com', '[\"web.example.com\"]', 'fp', 'pem',
                 CAST('key' AS BLOB), 'CN=Example Root', '2026-11-01T00:00:00+00:00',
                 '2027-11-01T00:00:00+00:00', 0, 1, '2026-11-01T00:00:00+00:00', 'adcs-1',
                 'root');
             INSERT INTO streams (id, name, group_name, protocol, enabled, listen_address,
                 port_first, port_last, node_selector, created_at, updated_at)
             VALUES ('{id}', 'pg', '', 'tcp', 1, '0.0.0.0', 5432, 5432, '[]',
                 '2026-11-14T00:00:00+00:00', '2026-11-14T00:00:00+00:00');"
        ))
        .expect("test setup: 1.11.3 rows");

        let store = ConfigStore::open(&path, None).expect("a 1.11.3 database opens");

        assert_at_head(&store);
        let cert = store.get_certificate("c-1").expect("reads").expect("kept");
        assert_eq!(cert.issuer_cert_pem.as_deref(), Some("root"));
        assert_eq!(
            store.get_stream(&id).expect("reads").expect("kept"),
            crate::models::sample_stream("s-1", "pg", crate::models::StreamProtocol::Tcp, 5432)
        );
    }

    /// A database a 1.12.0 build from before 1.11.3 was taken in opened:
    /// it records 85 to 89 for that build's own migrations, 85 for
    /// `load_balancing_ext` up to 89 for `transfer_on_upgrade`, and has
    /// no `issuer_cert_pem`. It opens at head, the column 1.11.3 added
    /// in place, and its rows read back as that build stored them.
    #[test]
    fn a_database_a_pre_merge_1_12_0_build_opened_reaches_head() {
        assert!(
            matches!(
                REPLAYED
                    .iter()
                    .find(|(version, _)| *version == LAST_1_11_3_MIGRATION),
                Some((
                    _,
                    Replayed::AddColumn {
                        table: "certificates",
                        column: "issuer_cert_pem",
                        ..
                    }
                ))
            ),
            "test setup: the 1.11.3 migration is the issuer column"
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pre-merge-1.12.0.db");
        let id = crate::models::sample_stream_id("s-1");
        {
            let conn = database_left_by(
                &path,
                |version| version != LAST_1_11_3_MIGRATION,
                1..=PRE_MERGE_1_12_0_HEAD,
            );
            assert!(
                !column_exists(&conn, "certificates", "issuer_cert_pem").expect("pragma"),
                "test setup: that build never added the issuer column"
            );
            conn.execute_batch(&format!(
                "INSERT INTO certificates (id, domain, san_domains, fingerprint, cert_pem, key_pem,
                     issuer, not_before, not_after, is_acme, acme_auto_renew, created_at,
                     acme_method, acme_contact_email)
                 VALUES ('c-1', 'shop.example.com', '[\"shop.example.com\"]', 'fp', 'pem',
                     CAST('key' AS BLOB), 'CN=R11', '2026-11-01T00:00:00+00:00',
                     '2027-01-30T00:00:00+00:00', 1, 1, '2026-11-01T00:00:00+00:00', 'http01',
                     'admin@example.com');
                 INSERT INTO streams (id, name, group_name, protocol, enabled, listen_address,
                     port_first, port_last, node_selector, created_at, updated_at,
                     transfer_on_upgrade)
                 VALUES ('{id}', 'pg', '', 'tcp', 1, '0.0.0.0', 5432, 5432, '[]',
                     '2026-11-14T00:00:00+00:00', '2026-11-14T00:00:00+00:00', 0);"
            ))
            .expect("test setup: rows that build stored");
        }

        let store = ConfigStore::open(&path, None).expect("a pre-merge 1.12.0 database opens");

        assert_at_head(&store);
        let cert = store.get_certificate("c-1").expect("reads").expect("kept");
        assert_eq!(cert.issuer_cert_pem, None);
        assert_eq!(
            cert.acme_contact_email.as_deref(),
            Some("admin@example.com")
        );
        let mut expected =
            crate::models::sample_stream("s-1", "pg", crate::models::StreamProtocol::Tcp, 5432);
        expected.transfer_on_upgrade = false;
        assert_eq!(
            store.get_stream(&id).expect("reads").expect("kept"),
            expected
        );
    }

    // ---- 1.11.0: migrations 71 to 74 ----

    /// The last migration the `v1.10.6` tag carries
    /// (`git show v1.10.6:lorica-config/src/store/mod.rs`, whose
    /// migrations 1 to 70 are unchanged since). A 1.10.6 binary rolled
    /// back onto a database this release migrated must still open it.
    const LAST_1_10_6_MIGRATION: i64 = 70;

    #[test]
    fn each_1_11_0_migration_is_a_no_op_the_second_time() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        let schema = |conn: &Connection| -> Vec<(String, String)> {
            let mut stmt = conn
                .prepare(
                    "SELECT name, COALESCE(sql, '') FROM sqlite_master \
                     WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
                )
                .expect("sqlite_master query");
            stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .expect("sqlite_master rows")
                .collect::<rusqlite::Result<_>>()
                .expect("sqlite_master read")
        };
        let before = schema(&store.conn);
        for (version, migrate) in every_migration() {
            if version > LAST_1_10_6_MIGRATION {
                migrate(&store.conn)
                    .unwrap_or_else(|e| panic!("migration {version} on its own output: {e}"));
                assert_eq!(
                    schema(&store.conn),
                    before,
                    "migration {version} changed the schema on a second run"
                );
            }
        }
    }

    /// Migration 74 subscribes explicit channels to `stream_bind_failed`
    /// once: a second run adds nothing, and the channels that already
    /// receive every type are left alone.
    #[test]
    fn the_stream_alert_subscription_is_idempotent() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        store
            .conn
            .execute_batch(
                r#"
                INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
                VALUES ('explicit', 'webhook', 1, '{"url":"https://hooks.example.com/a"}',
                        '["backend_down"]');
                INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
                VALUES ('everything', 'webhook', 1, '{"url":"https://hooks.example.com/b"}', '[]');
                INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
                VALUES ('wildcard', 'slack', 1, '{"url":"https://hooks.example.com/c"}', '["*"]');
                "#,
            )
            .expect("test setup: channels");
        let stored = |id: &str| -> String {
            store
                .conn
                .query_row(
                    "SELECT alert_types FROM notification_configs WHERE id = ?1",
                    params![id],
                    |row| row.get(0),
                )
                .expect("test setup: alert_types reads")
        };
        for _ in 0..2 {
            migrate_subscribe_stream_alerts(&store.conn).expect("migration 74 runs");
            assert_eq!(
                stored("explicit"),
                r#"["backend_down","stream_bind_failed"]"#
            );
            assert_eq!(stored("everything"), "[]");
            assert_eq!(stored("wildcard"), r#"["*"]"#);
        }
    }

    /// Migration 80 subscribes an explicit channel to the Story 12.9
    /// types once, after what it already holds.
    #[test]
    fn the_stream_observability_alert_subscription_is_idempotent() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        store
            .conn
            .execute_batch(
                r#"
                INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
                VALUES ('explicit', 'webhook', 1, '{"url":"https://hooks.example.com/a"}',
                        '["stream_bind_failed"]');
                "#,
            )
            .expect("test setup: channel");
        for _ in 0..2 {
            migrate_subscribe_stream_observability_alerts(&store.conn).expect("migration 80 runs");
            let stored: String = store
                .conn
                .query_row(
                    "SELECT alert_types FROM notification_configs WHERE id = 'explicit'",
                    [],
                    |row| row.get(0),
                )
                .expect("test setup: alert_types reads");
            let expected: Vec<&str> = std::iter::once("stream_bind_failed")
                .chain(STREAM_OBSERVABILITY_ALERT_TYPES)
                .collect();
            assert_eq!(
                serde_json::from_str::<Vec<String>>(&stored).expect("a JSON list"),
                expected
            );
        }
    }

    /// A certificate stored by 1.11.1, before migration 82, reads back
    /// once it has run (twice) with no contact, which is what it renewed
    /// with; the column then takes one.
    #[test]
    fn a_certificate_stored_before_migration_82_reads_with_no_contact() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        store
            .conn
            .execute(
                "ALTER TABLE certificates DROP COLUMN acme_contact_email",
                [],
            )
            .expect("test setup: back to the 1.11.1 shape");
        store
            .conn
            .execute_batch(
                "INSERT INTO certificates (id, domain, san_domains, fingerprint, cert_pem, key_pem,
                     issuer, not_before, not_after, is_acme, acme_auto_renew, created_at,
                     acme_method)
                 VALUES ('c-1', 'shop.example.com', '[\"shop.example.com\"]', 'fp', 'pem',
                     CAST('key' AS BLOB), 'CN=R11', '2026-11-01T00:00:00+00:00',
                     '2027-01-30T00:00:00+00:00', 1, 1, '2026-11-01T00:00:00+00:00', 'http01');",
            )
            .expect("test setup: a 1.11.1 row");
        for _ in 0..2 {
            replay(&store.conn, 82);
        }
        let mut read = store.get_certificate("c-1").expect("reads").expect("kept");
        assert_eq!(read.acme_contact_email, None);
        assert_eq!(read.acme_method.as_deref(), Some("http01"));

        read.acme_contact_email = Some("admin@example.com".to_string());
        store
            .update_certificate(&read)
            .expect("the column takes a contact");
        let read = store.get_certificate("c-1").expect("reads").expect("kept");
        assert_eq!(
            read.acme_contact_email.as_deref(),
            Some("admin@example.com")
        );
    }

    /// A route and a stream stored by 1.11.2, before migrations 86 and
    /// 87, read back once they have run (twice) with the algorithm they
    /// stored and the stream not transparent.
    #[test]
    fn rows_stored_before_migrations_86_and_87_keep_their_algorithm_and_are_not_transparent() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        for (table, column) in [
            ("routes", "load_balancing_ext"),
            ("streams", "load_balancing_ext"),
            ("streams", "transparent"),
        ] {
            store
                .conn
                .execute(&format!("ALTER TABLE {table} DROP COLUMN {column}"), [])
                .expect("test setup: back to the 1.11.2 shape");
        }
        let id = crate::models::sample_stream_id("s-1");
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO routes (id, hostname, load_balancing, created_at, updated_at)
                 VALUES ('r-1', 'app.example.com', 'least_conn', '2026-12-01T00:00:00Z',
                     '2026-12-01T00:00:00Z');
                 INSERT INTO streams (id, name, group_name, protocol, enabled, listen_address,
                     port_first, port_last, node_selector, created_at, updated_at,
                     load_balancing)
                 VALUES ('{id}', 'pg', '', 'tcp', 1, '0.0.0.0', 5432, 5432, '[]',
                     '2026-11-14T00:00:00+00:00', '2026-11-14T00:00:00+00:00', 'least_conn');"
            ))
            .expect("test setup: 1.11.2 rows");
        for _ in 0..2 {
            replay(&store.conn, 86);
            replay(&store.conn, 87);
        }
        let route = store.get_route("r-1").expect("reads").expect("kept");
        assert_eq!(
            route.load_balancing,
            crate::models::LoadBalancing::LeastConn
        );
        let mut expected =
            crate::models::sample_stream("s-1", "pg", crate::models::StreamProtocol::Tcp, 5432);
        expected.load_balancing = crate::models::LoadBalancing::LeastConn;
        assert_eq!(
            store.get_stream(&id).expect("reads").expect("kept"),
            expected
        );
    }

    /// A backend stored by 1.11.2, before migration 88, reads back once
    /// it has run (twice) with no check port and its flag as stored.
    #[test]
    fn a_backend_stored_before_migration_88_keeps_its_flag_and_has_no_check_port() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        for column in ["health_check_port", "health_check_enabled_ext"] {
            store
                .conn
                .execute(&format!("ALTER TABLE backends DROP COLUMN {column}"), [])
                .expect("test setup: back to the 1.11.2 shape");
        }
        store
            .conn
            .execute_batch(
                "INSERT INTO backends (id, address, health_check_enabled, health_check_json,
                     created_at, updated_at)
                 VALUES ('b-on', '192.0.2.10:5432', 1, '{\"kind\":\"tcp_connect\"}',
                     '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
                     ('b-off', '192.0.2.11:5432', 0, '{\"kind\":\"tcp_connect\"}',
                     '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');",
            )
            .expect("test setup: 1.11.2 rows");
        for _ in 0..2 {
            replay(&store.conn, 88);
        }
        for (id, enabled) in [("b-on", true), ("b-off", false)] {
            let backend = store.get_backend(id).expect("reads").expect("kept");
            assert_eq!(backend.health_check_enabled, enabled, "{id}");
            assert_eq!(backend.health_check_port, None, "{id}");
        }
    }

    /// TLS streams stored by 1.11.2, before migration 89, read back once
    /// it has run (twice) with the mode, rules and settings they stored.
    #[test]
    fn streams_stored_before_migration_89_keep_their_tls_mode() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        for (column, _) in STREAM_DETECT_COLUMNS {
            store
                .conn
                .execute(&format!("ALTER TABLE streams DROP COLUMN {column}"), [])
                .expect("test setup: back to the 1.11.2 shape");
        }
        let tls = crate::models::sample_tls_stream("s-tls", "tls", 443);
        let mut passthrough = tls.clone();
        passthrough.id = crate::models::sample_stream_id("s-pass");
        passthrough.name = "pass".to_string();
        passthrough.port_first = 8443;
        passthrough.port_last = 8443;
        passthrough.tls_mode = crate::models::StreamTlsMode::Passthrough;
        passthrough.tls_terminate = None;
        passthrough.upstream_tls = None;
        for s in [&tls, &passthrough] {
            store
                .conn
                .execute(
                    "INSERT INTO streams (id, name, group_name, protocol, enabled, \
                     listen_address, port_first, port_last, node_selector, created_at, \
                     updated_at, tls_mode, match_rules, no_sni_acknowledged, \
                     clienthello_timeout_ms, tls_terminate, upstream_tls) \
                     VALUES (?1, ?2, '', 'tcp', 1, '0.0.0.0', ?3, ?3, '[]', ?4, ?4, ?5, ?6, ?7, \
                     ?8, ?9, ?10)",
                    params![
                        s.id,
                        s.name,
                        s.port_first,
                        s.created_at.to_rfc3339(),
                        s.tls_mode.as_str(),
                        serde_json::to_string(&s.match_rules).expect("test setup: rules"),
                        s.no_sni_acknowledged,
                        s.clienthello_timeout_ms,
                        s.tls_terminate
                            .as_ref()
                            .map(|t| serde_json::to_string(t).expect("test setup: terminate")),
                        s.upstream_tls
                            .as_ref()
                            .map(|u| serde_json::to_string(u).expect("test setup: upstream")),
                    ],
                )
                .expect("test setup: a 1.11.2 row");
        }
        for _ in 0..2 {
            replay(&store.conn, 89);
        }
        for s in [tls, passthrough] {
            assert_eq!(store.get_stream(&s.id).expect("reads").expect("kept"), s);
        }
    }

    /// A stream written as 1.11.2 writes it, which never names
    /// `transfer_on_upgrade`, reads back transferring: one stored before
    /// migration 90 once it has run (twice), and one a rolled-back 1.11.2
    /// inserts after it, which takes the column's default.
    #[test]
    fn streams_written_as_1_11_2_writes_them_transfer_on_upgrade() {
        const AS_1_11_2_INSERTS: &str = "INSERT INTO streams (id, name, group_name, protocol, \
             enabled, listen_address, port_first, port_last, node_selector, created_at, \
             updated_at) VALUES (?1, ?2, '', 'tcp', 1, '0.0.0.0', ?3, ?3, '[]', \
             '2026-11-14T00:00:00+00:00', '2026-11-14T00:00:00+00:00')";
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        store
            .conn
            .execute("ALTER TABLE streams DROP COLUMN transfer_on_upgrade", [])
            .expect("test setup: back to the 1.11.2 shape");
        let before = crate::models::sample_stream_id("s-before");
        store
            .conn
            .execute(AS_1_11_2_INSERTS, params![before, "before", 5432])
            .expect("test setup: a 1.11.2 row");
        for _ in 0..2 {
            replay(&store.conn, 90);
        }
        let after = crate::models::sample_stream_id("s-after");
        store
            .conn
            .execute(AS_1_11_2_INSERTS, params![after, "after", 5433])
            .expect("test setup: a row a rolled-back 1.11.2 inserts");
        for (label, name, port) in [("s-before", "before", 5432), ("s-after", "after", 5433)] {
            let expected =
                crate::models::sample_stream(label, name, crate::models::StreamProtocol::Tcp, port);
            assert!(expected.transfer_on_upgrade);
            assert_eq!(
                store
                    .get_stream(&expected.id)
                    .expect("reads")
                    .expect("kept"),
                expected
            );
        }
    }

    /// The two stored columns of `id`: `health_check_enabled` as a
    /// 1.11.x binary reads it, and `health_check_enabled_ext`.
    fn stored_check_flags(store: &ConfigStore, id: &str) -> (bool, Option<i64>) {
        store
            .conn
            .query_row(
                "SELECT health_check_enabled, health_check_enabled_ext FROM backends WHERE id = ?1",
                params![id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("test setup: the row is there")
    }

    fn dns_check() -> crate::models::HealthCheck {
        crate::models::HealthCheck::UdpTemplate {
            template: crate::models::UdpCheckTemplateName::new("dns")
                .expect("test setup: the DNS template"),
            timeout_ms: crate::models::PROBE_TIMEOUT_MS_DEFAULT,
        }
    }

    /// Story 12.14 AC #4, on the stored columns: a check a 1.11.x binary
    /// cannot run (a UDP kind, or any kind aimed at a check port) leaves
    /// `health_check_enabled` at 0, which is the column 1.11.2 probes
    /// by, while every other check stores its flag as 1.11.2 did. This
    /// release reads each back as it was written.
    #[test]
    fn a_check_1_11_cannot_run_is_stored_off_for_it_and_read_back_on() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let backend = |id: &str, address: &str, enabled: bool| {
            let mut b = crate::models::sample_stream_backend(id, address);
            b.health_check_enabled = enabled;
            b
        };
        let mut udp = backend("b-udp", "192.0.2.53:53", true);
        udp.set_health_check(dns_check());
        let mut port = backend("b-port", "192.0.2.10:5432", true);
        port.health_check_port = Some(9187);
        let mut portless = backend("b-range", "backend.example.com", true);
        portless.set_health_check(dns_check());
        portless.health_check_port = Some(53);
        let plain = backend("b-plain", "192.0.2.20:5432", true);
        let mut udp_off = backend("b-udp-off", "192.0.2.54:53", false);
        udp_off.set_health_check(dns_check());
        let mut port_off = backend("b-port-off", "192.0.2.11:5432", false);
        port_off.health_check_port = Some(9187);
        for (b, stored, read_on) in [
            (&udp, (false, Some(2)), true),
            (&port, (false, Some(1)), true),
            (&portless, (false, Some(2)), true),
            (&plain, (true, None), true),
            (&udp_off, (false, None), false),
            (&port_off, (false, None), false),
        ] {
            store.create_backend(b).expect("test setup: backend");
            assert_eq!(stored_check_flags(&store, &b.id), stored, "{}", b.id);
            let read = store.get_backend(&b.id).expect("reads").expect("kept");
            assert_eq!(read.health_check_enabled, read_on, "{}", b.id);
            assert_eq!(read.health_check, b.health_check, "{}", b.id);
            assert_eq!(read.health_check_port, b.health_check_port, "{}", b.id);
        }

        // An update goes through the same writer, both ways.
        let mut toggled = plain.clone();
        toggled.health_check_port = Some(9187);
        store.update_backend(&toggled).expect("a port added");
        assert_eq!(stored_check_flags(&store, "b-plain"), (false, Some(1)));
        toggled.health_check_port = None;
        store.update_backend(&toggled).expect("the port removed");
        assert_eq!(stored_check_flags(&store, "b-plain"), (true, None));
    }

    /// What a node rolled back to 1.11.2 does to those rows, and what
    /// this release reads after the roll-forward: 1.11.2 writes
    /// `health_check_enabled`, `health_check_json` (its own reading of
    /// the check) and `health_check_path`, never the port nor `ext`.
    /// Its edit is what the row means afterwards.
    #[test]
    fn an_edit_made_while_rolled_back_survives_the_roll_forward() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let create = |id: &str, address: &str, udp: bool, port: Option<u16>| {
            let mut b = crate::models::sample_stream_backend(id, address);
            b.health_check_enabled = true;
            if udp {
                b.set_health_check(dns_check());
            }
            b.health_check_port = port;
            store.create_backend(&b).expect("test setup: backend");
        };
        let rolled_back_edit = |id: &str, sql: &str| {
            store
                .conn
                .execute(
                    &format!("UPDATE backends SET {sql} WHERE id = ?1"),
                    params![id],
                )
                .expect("test setup: a 1.11.2 edit");
            store.get_backend(id).expect("reads").expect("kept")
        };

        // 1.11.2 switched the UDP-checked backend's check on: on it is.
        create("b-on", "192.0.2.53:53", true, None);
        let read = rolled_back_edit("b-on", "health_check_enabled = 1");
        assert!(read.health_check_enabled);

        // 1.11.2 edited a UDP-checked backend: it read the check as a TCP
        // connect and wrote that back. Without a check port, what it left
        // is a TCP connect switched off.
        create("b-udp", "192.0.2.54:53", true, None);
        let read = rolled_back_edit(
            "b-udp",
            "health_check_json = '{\"kind\":\"tcp_connect\"}', weight = 7",
        );
        assert_eq!(read.health_check, crate::models::HealthCheck::TcpConnect);
        assert!(!read.health_check_enabled);

        // 1.11.2 set a path on it: an HTTP check, off, as it left it.
        create("b-path", "192.0.2.55:53", true, None);
        let read = rolled_back_edit("b-path", "health_check_path = '/healthz'");
        assert_eq!(
            read.health_check,
            crate::models::HealthCheck::Http {
                path: "/healthz".to_string()
            }
        );
        assert!(!read.health_check_enabled);

        // 1.11.2 edited a port-checked backend: the port it never saw is
        // still there, so the check is still one 1.11.2 cannot run, and
        // it is on again.
        create("b-port", "192.0.2.10:5432", false, Some(9187));
        let read = rolled_back_edit(
            "b-port",
            "health_check_json = '{\"kind\":\"tcp_connect\"}', weight = 7",
        );
        assert_eq!(read.health_check_port, Some(9187));
        assert!(read.health_check_enabled);
        assert_eq!(read.weight, 7);
    }

    /// Story 12.14 review, triage row 1: a backend with a UDP check and a
    /// check port, saved by a node rolled back to 1.11.2. It wrote the
    /// check back as a TCP connect and left the legacy flag at 0, `ext`
    /// and the port untouched. `ext` named the UDP kind, which is gone,
    /// so the check reads back off, as 1.11.2 left it, rather than as an
    /// enabled TCP connect aimed at a UDP port.
    #[test]
    fn a_udp_check_with_a_check_port_rewritten_by_1_11_reads_back_off() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let mut backend = crate::models::sample_stream_backend("b-udp-port", "192.0.2.53:53");
        backend.health_check_enabled = true;
        backend.set_health_check(dns_check());
        backend.health_check_port = Some(5353);
        store.create_backend(&backend).expect("test setup: backend");
        assert_eq!(stored_check_flags(&store, "b-udp-port"), (false, Some(2)));

        store
            .conn
            .execute(
                "UPDATE backends SET health_check_json = '{\"kind\":\"tcp_connect\"}', \
                 health_check_enabled = 0, weight = 7 WHERE id = 'b-udp-port'",
                [],
            )
            .expect("test setup: a 1.11.2 edit");
        assert_eq!(stored_check_flags(&store, "b-udp-port"), (false, Some(2)));
        let read = store
            .get_backend("b-udp-port")
            .expect("reads")
            .expect("kept");
        assert_eq!(read.health_check, crate::models::HealthCheck::TcpConnect);
        assert_eq!(read.health_check_port, Some(5353));
        assert!(!read.health_check_enabled);
        assert_eq!(read.weight, 7);
    }

    /// A certificate stored by 1.11.2, before migration 85, reads back
    /// once that step has run (twice) with no issuer certificate, and the
    /// column then takes one. That the runner records the version is
    /// `a_version_above_the_floor_runs_whether_or_not_its_number_is_recorded`.
    #[test]
    fn a_certificate_stored_before_migration_85_reads_with_no_issuer() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        store
            .conn
            .execute("ALTER TABLE certificates DROP COLUMN issuer_cert_pem", [])
            .expect("test setup: back to the 1.11.2 shape");
        store
            .conn
            .execute_batch(
                "INSERT INTO certificates (id, domain, san_domains, fingerprint, cert_pem, key_pem,
                     issuer, not_before, not_after, is_acme, acme_auto_renew, created_at,
                     adcs_authority_id)
                 VALUES ('c-1', 'web.example.com', '[\"web.example.com\"]', 'fp', 'pem',
                     CAST('key' AS BLOB), 'CN=Example Root', '2026-11-01T00:00:00+00:00',
                     '2027-11-01T00:00:00+00:00', 0, 1, '2026-11-01T00:00:00+00:00', 'adcs-1');",
            )
            .expect("test setup: a 1.11.2 row");
        for _ in 0..2 {
            replay(&store.conn, 85);
        }
        assert!(column_exists(&store.conn, "certificates", "issuer_cert_pem").expect("pragma"));

        let mut read = store.get_certificate("c-1").expect("reads").expect("kept");
        assert_eq!(read.issuer_cert_pem, None);
        assert_eq!(read.adcs_authority_id.as_deref(), Some("adcs-1"));

        let root = "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n";
        read.issuer_cert_pem = Some(root.to_string());
        store
            .update_certificate(&read)
            .expect("the column takes an issuer");
        let read = store.get_certificate("c-1").expect("reads").expect("kept");
        assert_eq!(read.issuer_cert_pem.as_deref(), Some(root));
        let listed = store
            .list_certificates_without_private_keys()
            .expect("lists");
        assert_eq!(listed[0].issuer_cert_pem.as_deref(), Some(root));
    }

    /// A stream and a link written with the 12.1 columns only read back,
    /// once migration 75 has run (twice), as `Stream::new` builds them:
    /// the column defaults are the model's.
    #[test]
    fn a_stream_stored_before_migration_75_reads_with_the_model_defaults() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        for (column, _) in STREAM_ENGINE_COLUMNS {
            store
                .conn
                .execute(&format!("ALTER TABLE streams DROP COLUMN {column}"), [])
                .expect("test setup: back to the 12.1 shape");
        }
        store
            .conn
            .execute("ALTER TABLE stream_backends DROP COLUMN backup", [])
            .expect("test setup: back to the 12.1 shape");
        let id = crate::models::sample_stream_id("s-1");
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO backends (id, address, created_at, updated_at)
                 VALUES ('b-1', '192.0.2.10:25', '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z');
                 INSERT INTO streams (id, name, group_name, protocol, enabled, listen_address,
                     port_first, port_last, node_selector, created_at, updated_at)
                 VALUES ('{id}', 'smtp', '', 'tcp', 1, '0.0.0.0', 25, 25, '[]',
                     '2026-11-14T00:00:00+00:00', '2026-11-14T00:00:00+00:00');
                 INSERT INTO stream_backends (stream_id, backend_id) VALUES ('{id}', 'b-1');"
            ))
            .expect("test setup: a 12.1 row");
        for _ in 0..2 {
            migrate_stream_engine_settings(&store.conn).expect("migration 75 runs");
        }
        let read = store.get_stream(&id).expect("reads").expect("kept");
        assert_eq!(
            read,
            crate::models::sample_stream("s-1", "smtp", crate::models::StreamProtocol::Tcp, 25)
        );
        let links = store.list_stream_backends().expect("links read");
        assert_eq!(links.len(), 1);
        assert!(!links[0].backup);
    }

    /// A stream and a link written before migration 77 read back, once
    /// it has run (twice), as `Stream::new` builds them: no TLS, and a
    /// link serving no rule.
    #[test]
    fn a_stream_stored_before_migration_77_reads_with_the_tls_defaults() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        for (column, _) in STREAM_TLS_COLUMNS {
            store
                .conn
                .execute(&format!("ALTER TABLE streams DROP COLUMN {column}"), [])
                .expect("test setup: back to the 12.5 shape");
        }
        store
            .conn
            .execute("ALTER TABLE stream_backends DROP COLUMN rule", [])
            .expect("test setup: back to the 12.5 shape");
        let id = crate::models::sample_stream_id("s-1");
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO backends (id, address, created_at, updated_at)
                 VALUES ('b-1', '192.0.2.10:443', '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z');
                 INSERT INTO streams (id, name, group_name, protocol, enabled, listen_address,
                     port_first, port_last, node_selector, created_at, updated_at)
                 VALUES ('{id}', 'tls', '', 'tcp', 1, '0.0.0.0', 443, 443, '[]',
                     '2026-11-14T00:00:00+00:00', '2026-11-14T00:00:00+00:00');
                 INSERT INTO stream_backends (stream_id, backend_id, backup)
                 VALUES ('{id}', 'b-1', 1);"
            ))
            .expect("test setup: a 12.5 row");
        for _ in 0..2 {
            migrate_stream_tls(&store.conn).expect("migration 77 runs");
        }
        let read = store.get_stream(&id).expect("reads").expect("kept");
        assert_eq!(
            read,
            crate::models::sample_stream("s-1", "tls", crate::models::StreamProtocol::Tcp, 443)
        );
        assert!(!read.drains_on_upgrade());
        let links = store.list_stream_backends().expect("links read");
        assert_eq!(links.len(), 1);
        assert!(links[0].backup, "the 12.3 column is kept");
        assert_eq!(links[0].rule, None);
    }

    /// A stream and a link written before migration 78 read back, once
    /// it has run (twice), as `Stream::new` builds them: no source
    /// control, the default pending cap, and an uncapped link.
    #[test]
    fn a_stream_stored_before_migration_78_reads_with_the_protection_defaults() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        for (column, _) in STREAM_PROTECTION_COLUMNS {
            store
                .conn
                .execute(&format!("ALTER TABLE streams DROP COLUMN {column}"), [])
                .expect("test setup: back to the 12.4 shape");
        }
        store
            .conn
            .execute("ALTER TABLE stream_backends DROP COLUMN max_active", [])
            .expect("test setup: back to the 12.4 shape");
        let id = crate::models::sample_stream_id("s-1");
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO backends (id, address, created_at, updated_at)
                 VALUES ('b-1', '192.0.2.10:5432', '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z');
                 INSERT INTO streams (id, name, group_name, protocol, enabled, listen_address,
                     port_first, port_last, node_selector, created_at, updated_at)
                 VALUES ('{id}', 'pg', '', 'tcp', 1, '0.0.0.0', 5432, 5432, '[]',
                     '2026-11-14T00:00:00+00:00', '2026-11-14T00:00:00+00:00');
                 INSERT INTO stream_backends (stream_id, backend_id, backup)
                 VALUES ('{id}', 'b-1', 1);"
            ))
            .expect("test setup: a 12.4 row");
        for _ in 0..2 {
            migrate_stream_protection(&store.conn).expect("migration 78 runs");
        }
        let read = store.get_stream(&id).expect("reads").expect("kept");
        assert_eq!(
            read,
            crate::models::sample_stream("s-1", "pg", crate::models::StreamProtocol::Tcp, 5432)
        );
        assert!(!read.has_source_allowlist());
        let links = store.list_stream_backends().expect("links read");
        assert_eq!(links.len(), 1);
        assert!(links[0].backup, "the 12.3 column is kept");
        assert_eq!(links[0].max_active, None);
    }

    /// A UDP stream written before migration 76, with every Story 12.3
    /// default (the TCP idle timeout included, which 12.3 required of a
    /// UDP stream), reads back once 76 has run (twice) as `Stream::new`
    /// builds a UDP stream; a TCP row keeps no UDP setting.
    #[test]
    fn a_udp_stream_stored_before_migration_76_reads_with_the_udp_defaults() {
        let store = ConfigStore::open_in_memory().expect("fresh store at head");
        for column in STREAM_UDP_COLUMNS {
            store
                .conn
                .execute(&format!("ALTER TABLE streams DROP COLUMN {column}"), [])
                .expect("test setup: back to the 12.3 shape");
        }
        let udp_id = crate::models::sample_stream_id("s-1");
        let tcp_id = crate::models::sample_stream_id("s-2");
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO streams (id, name, group_name, protocol, enabled, listen_address,
                     port_first, port_last, node_selector, created_at, updated_at)
                 VALUES ('{udp_id}', 'dns', '', 'udp', 1, '10.0.0.53', 53, 53, '[]',
                     '2026-11-14T00:00:00+00:00', '2026-11-14T00:00:00+00:00');
                 INSERT INTO streams (id, name, group_name, protocol, enabled, listen_address,
                     port_first, port_last, node_selector, created_at, updated_at)
                 VALUES ('{tcp_id}', 'smtp', '', 'tcp', 1, '0.0.0.0', 25, 25, '[]',
                     '2026-11-14T00:00:00+00:00', '2026-11-14T00:00:00+00:00');"
            ))
            .expect("test setup: 12.3 rows");
        for _ in 0..2 {
            migrate_stream_udp_settings(&store.conn).expect("migration 76 runs");
        }
        let mut expected =
            crate::models::sample_stream("s-1", "dns", crate::models::StreamProtocol::Udp, 53);
        expected.listen_address = "10.0.0.53".parse().expect("test setup: address");
        expected.udp = crate::models::Stream::default_udp_settings(expected.protocol);
        let read = store.get_stream(&udp_id).expect("reads").expect("kept");
        assert_eq!(read, expected);
        assert_eq!(read.idle_timeout_s, 10);
        assert_eq!(
            store.get_stream(&tcp_id).expect("reads").expect("kept"),
            crate::models::sample_stream("s-2", "smtp", crate::models::StreamProtocol::Tcp, 25)
        );

        // A UDP row whose idle timeout an operator moved off the TCP
        // default keeps it.
        store
            .conn
            .execute(
                "UPDATE streams SET udp_max_sessions = NULL, idle_timeout_s = 45 WHERE id = ?1",
                params![udp_id],
            )
            .expect("test setup: unfilled again");
        migrate_stream_udp_settings(&store.conn).expect("migration 76 runs");
        assert_eq!(
            store
                .get_stream(&udp_id)
                .expect("reads")
                .expect("kept")
                .idle_timeout_s,
            45
        );
    }

    /// One column as `pragma_table_info` reports it: (type, notnull,
    /// default, pk).
    type ColumnShape = (String, i64, Option<String>, i64);

    /// Every column of every table, by (table, column).
    fn columns(conn: &Connection) -> std::collections::BTreeMap<(String, String), ColumnShape> {
        let mut out = std::collections::BTreeMap::new();
        let tables: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT name FROM sqlite_master WHERE type = 'table' \
                     AND name NOT LIKE 'sqlite_%' ORDER BY name",
                )
                .expect("tables query");
            stmt.query_map([], |row| row.get(0))
                .expect("tables rows")
                .collect::<rusqlite::Result<_>>()
                .expect("tables read")
        };
        for table in tables {
            let mut stmt = conn
                .prepare(
                    "SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info(?1)",
                )
                .expect("pragma_table_info query");
            let rows = stmt
                .query_map(params![table], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        (
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, Option<String>>(3)?,
                            row.get::<_, i64>(4)?,
                        ),
                    ))
                })
                .expect("pragma_table_info rows");
            for row in rows {
                let (column, shape) = row.expect("pragma_table_info read");
                out.insert((table.clone(), column), shape);
            }
        }
        out
    }

    /// Every `UNIQUE` index and trigger, by (table, name).
    fn unique_indexes_and_triggers(
        conn: &Connection,
    ) -> std::collections::BTreeSet<(String, String)> {
        let mut out = std::collections::BTreeSet::new();
        let mut stmt = conn
            .prepare(
                "SELECT m.name, il.name FROM sqlite_master m, pragma_index_list(m.name) il \
                 WHERE m.type = 'table' AND il.\"unique\" = 1",
            )
            .expect("index list query");
        for row in stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .expect("index list rows")
        {
            out.insert(row.expect("index list read"));
        }
        let mut stmt = conn
            .prepare("SELECT tbl_name, name FROM sqlite_master WHERE type = 'trigger'")
            .expect("trigger query");
        for row in stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .expect("trigger rows")
        {
            out.insert(row.expect("trigger read"));
        }
        out
    }

    /// Migrate a fresh database to `last_released` (the last migration of
    /// `release`), then to head, and hold that every later migration is
    /// additive for a `release` binary rolled back onto the result: no
    /// column it knows changed, no column added to one of its tables that
    /// its inserts would fail on, no `UNIQUE` index or trigger its writes
    /// could trip on. Returns every column at head.
    fn assert_additive_after(
        last_released: i64,
        release: &str,
    ) -> std::collections::BTreeMap<(String, String), ColumnShape> {
        let conn = Connection::open_in_memory().expect("raw connection");
        conn.execute_batch("PRAGMA foreign_keys=ON;")
            .expect("foreign keys");
        for (version, migrate) in every_migration() {
            if version <= last_released {
                migrate(&conn).unwrap_or_else(|e| panic!("migration {version}: {e}"));
            }
        }
        let old_columns = columns(&conn);
        let old_tables: std::collections::BTreeSet<String> =
            old_columns.keys().map(|(table, _)| table.clone()).collect();
        let old_constraints = unique_indexes_and_triggers(&conn);

        for (version, migrate) in every_migration() {
            if version > last_released {
                migrate(&conn).unwrap_or_else(|e| panic!("migration {version}: {e}"));
            }
        }
        let new_columns = columns(&conn);

        for (key, shape) in &old_columns {
            assert_eq!(
                new_columns.get(key),
                Some(shape),
                "{release} column {}.{} changed or disappeared",
                key.0,
                key.1
            );
        }
        for (key @ (table, column), (_, notnull, default, _)) in &new_columns {
            if old_tables.contains(table) && !old_columns.contains_key(key) {
                assert!(
                    *notnull == 0 || default.is_some(),
                    "{table}.{column} was added to a {release} table as NOT NULL without a \
                     default; a {release} insert would fail on it"
                );
            }
        }
        for added in unique_indexes_and_triggers(&conn).difference(&old_constraints) {
            assert!(
                !old_tables.contains(&added.0),
                "{} on {release} table {} is a UNIQUE index or a trigger a {release} write \
                 could trip on",
                added.1,
                added.0
            );
        }
        new_columns
    }

    #[test]
    fn migrations_after_1_10_6_are_additive() {
        let new_columns = assert_additive_after(LAST_1_10_6_MIGRATION, "1.10.6");
        // The guard saw the 1.11.0 additions, so it is not vacuous.
        assert!(
            new_columns.contains_key(&("backends".to_string(), "health_check_json".to_string()))
        );
        assert!(new_columns.contains_key(&("streams".to_string(), "port_first".to_string())));
    }

    /// The 1.11 patches a 1.12.0 rollback returns to, each with the last
    /// migration it shipped: 1.11.3, the last patch, and 1.11.2, the one
    /// before its migration.
    const ROLLBACK_TARGETS: [(i64, &str); 2] = [
        (LAST_1_11_2_MIGRATION, "1.11.2"),
        (LAST_1_11_3_MIGRATION, "1.11.3"),
    ];

    #[test]
    fn migrations_after_1_11_2_and_1_11_3_are_additive() {
        for (last_released, release) in ROLLBACK_TARGETS {
            let new_columns = assert_additive_after(last_released, release);
            // The guard saw the 1.12.0 additions to the release's own
            // tables, so it is not vacuous.
            for (table, column) in [
                ("routes", "load_balancing_ext"),
                ("streams", "load_balancing_ext"),
                ("streams", "transparent"),
                ("backends", "health_check_port"),
                ("backends", "health_check_enabled_ext"),
                ("streams", "transfer_on_upgrade"),
            ]
            .into_iter()
            .chain(STREAM_DETECT_COLUMNS.map(|(column, _)| ("streams", column)))
            {
                assert!(
                    new_columns.contains_key(&(table.to_string(), column.to_string())),
                    "{release}: {table}.{column}"
                );
            }
        }
    }

    // ---- Migration 53: unique cluster node names ----

    /// Enrol a node with only the columns `cluster_nodes` has no
    /// default for. The rename pass reads three of them and nothing
    /// else, so a full `ClusterNode` would only obscure what the test
    /// is about.
    fn enrol(conn: &Connection, node_id: &str, name: &str, enrolled_at: &str) {
        conn.execute(
            "INSERT INTO cluster_nodes \
             (node_id, name, cert_fingerprint, cert_serial, status, enrolled_at, cert_not_after) \
             VALUES (?1, ?2, ?1, ?1, 'active', ?3, '2027-01-01T00:00:00+00:00')",
            params![node_id, name, enrolled_at],
        )
        .expect("test setup: node inserts");
    }

    fn name_of(conn: &Connection, node_id: &str) -> String {
        conn.query_row(
            "SELECT name FROM cluster_nodes WHERE node_id = ?1",
            params![node_id],
            |row| row.get(0),
        )
        .expect("test setup: name reads")
    }

    /// A store at the current head with the migration-53 index removed,
    /// which is the shape of a fleet enrolled before that migration
    /// existed: names are free to collide.
    fn store_without_the_name_index() -> ConfigStore {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        store
            .conn
            .execute_batch("DROP INDEX IF EXISTS idx_cluster_nodes_name;")
            .expect("test setup: index drops");
        store
    }

    #[test]
    fn migration_53_renames_duplicate_names_keeping_the_oldest_enrollment() {
        let store = store_without_the_name_index();
        // Inserted out of enrollment order on purpose: the winner is
        // the oldest `enrolled_at`, not the first row SQLite hands back.
        enrol(
            &store.conn,
            "33333333-new",
            "edge",
            "2026-03-01T00:00:00+00:00",
        );
        enrol(
            &store.conn,
            "11111111-old",
            "edge",
            "2026-01-01T00:00:00+00:00",
        );
        enrol(
            &store.conn,
            "22222222-mid",
            "edge",
            "2026-02-01T00:00:00+00:00",
        );
        enrol(
            &store.conn,
            "44444444-solo",
            "edge-solo",
            "2026-01-15T00:00:00+00:00",
        );

        migrate_cluster_node_name_unique(&store.conn)
            .expect("a fleet with duplicate names must still boot");

        assert_eq!(name_of(&store.conn, "11111111-old"), "edge");
        assert_eq!(name_of(&store.conn, "22222222-mid"), "edge-22222222");
        assert_eq!(name_of(&store.conn, "33333333-new"), "edge-33333333");
        assert_eq!(
            name_of(&store.conn, "44444444-solo"),
            "edge-solo",
            "a name held by one node is never touched"
        );

        // The index the whole migration exists for is now in place and
        // enforcing.
        let duplicate = store.conn.execute(
            "INSERT INTO cluster_nodes \
             (node_id, name, cert_fingerprint, cert_serial, status, enrolled_at, cert_not_after) \
             VALUES ('55555555-late', 'edge', 'fp', 'sn', 'pending', \
             '2026-04-01T00:00:00+00:00', '2027-01-01T00:00:00+00:00')",
            [],
        );
        assert!(
            duplicate.is_err(),
            "the UNIQUE index must refuse a second node called edge"
        );
    }

    #[test]
    fn migration_53_is_idempotent_on_a_second_run() {
        let store = store_without_the_name_index();
        enrol(
            &store.conn,
            "11111111-old",
            "edge",
            "2026-01-01T00:00:00+00:00",
        );
        enrol(
            &store.conn,
            "22222222-mid",
            "edge",
            "2026-02-01T00:00:00+00:00",
        );

        migrate_cluster_node_name_unique(&store.conn).expect("first run renames");
        let after_first = name_of(&store.conn, "22222222-mid");
        migrate_cluster_node_name_unique(&store.conn).expect("second run is a no-op");

        assert_eq!(name_of(&store.conn, "11111111-old"), "edge");
        assert_eq!(
            name_of(&store.conn, "22222222-mid"),
            after_first,
            "a second pass must not suffix an already unique name again"
        );
    }

    #[test]
    fn migration_53_disambiguates_when_the_suffixed_name_is_itself_taken() {
        let store = store_without_the_name_index();
        enrol(
            &store.conn,
            "11111111-old",
            "edge",
            "2026-01-01T00:00:00+00:00",
        );
        enrol(
            &store.conn,
            "22222222-mid",
            "edge",
            "2026-02-01T00:00:00+00:00",
        );
        // An operator who already named a node exactly what the rename
        // would produce. Colliding again would fail the index and take
        // the boot down, which is the one outcome the pass must avoid.
        enrol(
            &store.conn,
            "99999999-squat",
            "edge-22222222",
            "2026-01-05T00:00:00+00:00",
        );

        migrate_cluster_node_name_unique(&store.conn)
            .expect("a squatted rename target must not fail the boot");

        assert_eq!(name_of(&store.conn, "11111111-old"), "edge");
        assert_eq!(name_of(&store.conn, "99999999-squat"), "edge-22222222");
        assert_eq!(name_of(&store.conn, "22222222-mid"), "edge-22222222-1");
    }

    #[test]
    fn a_renamed_node_still_fits_the_node_name_length_rule() {
        // A selector entry is capped at 64 characters, so a rename that
        // overflowed would produce a node no route could ever name.
        let long_name = "e".repeat(64);
        let store = store_without_the_name_index();
        enrol(
            &store.conn,
            "11111111-old",
            &long_name,
            "2026-01-01T00:00:00+00:00",
        );
        enrol(
            &store.conn,
            "22222222-mid",
            &long_name,
            "2026-02-01T00:00:00+00:00",
        );

        migrate_cluster_node_name_unique(&store.conn).expect("rename succeeds");

        let renamed = name_of(&store.conn, "22222222-mid");
        assert_eq!(renamed.chars().count(), 64);
        assert!(renamed.ends_with("-22222222"), "renamed to {renamed}");
        assert!(crate::models::validate_node_selector_names(&[renamed]).is_ok());
    }

    // ---- Migration 54: ACME challenge expiry ----

    #[test]
    fn migration_54_gives_acme_challenges_an_expiry_and_an_index() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        assert_eq!(
            column_count(&store.conn, "acme_challenges", "expires_at"),
            1,
            "acme_challenges.expires_at must exist exactly once"
        );
        let index_count: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' \
                 AND name = 'idx_acme_challenges_expiry'",
                [],
                |row| row.get(0),
            )
            .expect("test setup: sqlite_master query");
        assert_eq!(index_count, 1, "the purge must not table-scan");
    }

    #[test]
    fn migration_54_expires_rows_written_before_it_existed() {
        // A row a pre-migration database still holds is a leaked token:
        // challenges live for minutes, so the epoch default is the
        // right answer, not a lossy one.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        store
            .conn
            .execute(
                "INSERT INTO acme_challenges (token, key_auth) VALUES ('legacy', 'auth')",
                [],
            )
            .expect("test setup: legacy row inserts");

        let now = chrono::Utc::now();
        assert_eq!(
            store
                .get_acme_challenge("legacy", now)
                .expect("read succeeds"),
            None,
            "a token that survived the upgrade must not be served"
        );
        assert_eq!(
            store
                .purge_expired_acme_challenges(now)
                .expect("purge succeeds"),
            1
        );
    }

    /// Spellings of every class of name `canonical_hostname` handles:
    /// case, root dots, wildcards, the catch-all, IPv4 and its other
    /// spellings, IPv6 under several spellings, mapped, zoned or not an
    /// address at all, and text outside ASCII.
    const CANONICAL_FORM_PROBES: &[&str] = &[
        "",
        ".",
        "_",
        "app.example.com",
        "App.Example.COM",
        "app.example.com.",
        "app.example.com..",
        "*.Example.com.",
        "Bücher.Example",
        "192.0.2.10",
        "192.0.2.10.",
        "010.0.0.1",
        "0XC0.0.2.10",
        "[2001:db8::1]",
        "[2001:DB8:0:0::0001]",
        "[2001:db8::1].",
        "[0:0:0:0:0:0:0:1]",
        "[::FFFF:C000:20A]",
        "[::ffff:192.0.2.10]",
        "[FE80::1%25ETH0]",
        "[Not-An-Address]",
        "2001:DB8::1",
        "[2001:db8::1]:443",
    ];

    /// The migration that last rewrote the stored names, and the digest
    /// of what `canonical_hostname` answered for
    /// [`CANONICAL_FORM_PROBES`] when it did.
    const CANONICAL_FORM_PIN: (i64, u64) = (70, 0x1f23_fb53_d398_7d28);

    /// FNV-1a over each probe and its canonical form: a fixed function
    /// of the answers, the same on every platform and toolchain.
    fn canonical_form_digest() -> u64 {
        const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
        let mut digest = FNV_OFFSET;
        for probe in CANONICAL_FORM_PROBES {
            let canonical = crate::route_selection::canonical_hostname(probe);
            for byte in probe
                .bytes()
                .chain([0])
                .chain(canonical.bytes())
                .chain(*b"\n")
            {
                digest ^= u64::from(byte);
                digest = digest.wrapping_mul(FNV_PRIME);
            }
        }
        digest
    }

    /// Stored names are in `canonical_hostname` form, and the proxy
    /// looks a request up in it: the function cannot change what it
    /// answers unless a migration rewrites the stored names under the
    /// new answers.
    #[test]
    fn canonical_hostname_changes_only_with_a_migration_that_rewrites_stored_names() {
        let (migration, pinned) = CANONICAL_FORM_PIN;
        let digest = canonical_form_digest();
        assert_eq!(
            digest, pinned,
            "\n`route_selection::canonical_hostname` answers differently than when migration \
             {migration} last rewrote the stored route and record names, so names stored \
             under the old form no longer match the requests that name them. Add a \
             migration that calls `rewrite_canonical_route_names`, then pin it here as \
             ({{its version}}, {digest:#x}).\n"
        );
        assert!(
            migration <= SCHEMA_HEAD,
            "the pinned migration {migration} is not in MIGRATIONS"
        );
    }

    /// The pinned migration is one that rewrites stored names: run on
    /// rows spelled otherwise, it leaves each canonical.
    #[test]
    fn the_pinned_migration_rewrites_stored_names_to_the_canonical_form() {
        let (migration, _) = CANONICAL_FORM_PIN;
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        store
            .conn
            .execute_batch(
                "INSERT INTO routes (id, hostname, hostname_aliases, created_at, updated_at)
                 VALUES ('r-1', 'App.Example.COM.', '[\"WWW.Example.com\"]',
                     '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'),
                 ('r-2', '[2001:DB8:0:0::0001]', '[]',
                     '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');",
            )
            .expect("test setup: names as written");
        let (_, rewrite) = MIGRATIONS
            .iter()
            .find(|(version, _)| *version == migration)
            .expect("the pinned migration is in MIGRATIONS");
        rewrite(&store.conn).expect("the migration runs");
        for (id, hostname, aliases) in [
            ("r-1", "app.example.com", "[\"www.example.com\"]"),
            ("r-2", "[2001:db8::1]", "[]"),
        ] {
            let stored: (String, String) = store
                .conn
                .query_row(
                    "SELECT hostname, hostname_aliases FROM routes WHERE id = ?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .expect("the row reads");
            assert_eq!(stored, (hostname.to_string(), aliases.to_string()), "{id}");
        }
    }

    /// The fields of every event logged while it is the default
    /// subscriber, each as text.
    #[derive(Clone, Default)]
    struct CapturedEvents(
        std::sync::Arc<std::sync::Mutex<Vec<std::collections::BTreeMap<String, String>>>>,
    );

    struct FieldsAsText<'a>(&'a mut std::collections::BTreeMap<String, String>);

    impl tracing::field::Visit for FieldsAsText<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
    }

    impl tracing::Subscriber for CapturedEvents {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut fields = std::collections::BTreeMap::new();
            event.record(&mut FieldsAsText(&mut fields));
            self.0.lock().expect("not poisoned").push(fields);
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Migration 70 names each stored wildcard over an address in one
    /// warning (table, row, pattern), and leaves every row as it was.
    #[test]
    fn migration_70_warns_about_each_wildcard_over_addresses_and_changes_nothing() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        store
            .conn
            .execute_batch(
                "INSERT INTO routes (id, hostname, hostname_aliases, created_at, updated_at)
                 VALUES ('r-wild', '*.0.2.10', '[]',
                     '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'),
                 ('r-alias', 'app.example.com', '[\"*.2.10\",\"*.example.com\"]',
                     '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'),
                 ('r-dns', '*.example.org', '[]',
                     '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');
                 INSERT INTO api_tokens (public_id, name, secret_hmac, scopes_json,
                     allowed_hostnames_json, allowed_backend_cidrs_json, max_ttl_seconds,
                     created_by, created_at, expires_at)
                 VALUES ('tok-1', 'ci', '00', '[]', '[\"*.0.2.0xa\",\"*.preview.example.com\"]',
                     '[]', 3600, 'admin', '2026-01-01T00:00:00+00:00',
                     '2027-01-01T00:00:00+00:00');
                 INSERT INTO oidc_issuers (id, issuer, audience, jwks_url, bound_claims_json,
                     scopes_json, allowed_hostnames_json, allowed_backend_cidrs_json,
                     max_ttl_seconds, created_by, created_at)
                 VALUES ('iss-1', 'https://issuer.example.com', 'lorica',
                     'https://issuer.example.com/jwks', '{}', '[]', '[\"*.10\"]', '[]', 3600,
                     'admin', '2026-01-01T00:00:00+00:00');
                 INSERT INTO cert_export_acls (id, hostname_pattern)
                 VALUES ('acl-1', '*.0.2.10'), ('acl-2', '*'), ('acl-3', '*.example.com');",
            )
            .expect("test setup: rows stored before 1.10.5");
        let snapshot = || -> Vec<String> {
            let mut rows: Vec<String> = Vec::new();
            for select in [
                "SELECT id || hostname || hostname_aliases FROM routes ORDER BY id",
                "SELECT public_id || allowed_hostnames_json FROM api_tokens",
                "SELECT id || allowed_hostnames_json FROM oidc_issuers",
                "SELECT id || hostname_pattern FROM cert_export_acls ORDER BY id",
            ] {
                let mut stmt = store.conn.prepare(select).expect("test setup: select");
                let read = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .expect("test setup: rows")
                    .collect::<rusqlite::Result<Vec<String>>>()
                    .expect("test setup: rows read");
                rows.extend(read);
            }
            rows
        };
        let before = snapshot();

        let captured = CapturedEvents::default();
        tracing::subscriber::with_default(captured.clone(), || {
            migrate_address_spellings(&store.conn).expect("the migration runs")
        });

        assert_eq!(snapshot(), before, "no row is rewritten or deleted");
        let mut warned: Vec<(String, String, String)> = captured
            .0
            .lock()
            .expect("not poisoned")
            .iter()
            .filter(|fields| fields.get("migration").map(String::as_str) == Some("70"))
            .filter_map(|fields| {
                Some((
                    fields.get("table")?.clone(),
                    fields.get("row_id")?.clone(),
                    fields.get("pattern")?.clone(),
                ))
            })
            .collect();
        warned.sort();
        let expected: Vec<(String, String, String)> = [
            ("api_tokens", "tok-1", "*.0.2.0xa"),
            ("cert_export_acls", "acl-1", "*.0.2.10"),
            ("oidc_issuers", "iss-1", "*.10"),
            ("routes", "r-alias", "*.2.10"),
            ("routes", "r-wild", "*.0.2.10"),
        ]
        .iter()
        .map(|(table, id, pattern)| (table.to_string(), id.to_string(), pattern.to_string()))
        .collect();
        assert_eq!(warned, expected);
    }
}
