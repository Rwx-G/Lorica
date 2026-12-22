//! Upgrade of a `lorica.db` written by a released version.
//!
//! Each fixture under `tests/fixtures/` is the file a released
//! `ConfigStore::open` left, dumped from that tag's own code: v1.0.0, the
//! oldest release, and v1.5.13, the last one before the tracked runner,
//! whose unconditional `ALTER TABLE`s left many columns on disk under a
//! recorded version of 21. Rows are written into it the way that release
//! wrote them, then the current code opens the file and reads them back.

use std::path::Path;

use chrono::{TimeZone, Utc};
use lorica_config::models::{
    default_compression_encodings, CompressionEncoding, Expectation, HealthCheck, HealthStatus,
    MatchAnchor, Payload, Role, RouteProtectionRecord, TcpCheckTemplateName,
    DEFAULT_COMPRESSION_LEVEL,
};
use lorica_config::ConfigStore;
use rusqlite::Connection;

const LORICA_DB_V1_0_0: &str = include_str!("fixtures/lorica_db_v1_0_0.sql");
const LORICA_DB_V1_5_13: &str = include_str!("fixtures/lorica_db_v1_5_13.sql");

/// Rows a node of that era held, written with the columns both fixtures
/// share and the RFC 3339 timestamps those releases stored.
const RELEASED_ROWS: &str = "
    INSERT INTO certificates (id, domain, fingerprint, cert_pem, key_pem, issuer,
        not_before, not_after, created_at)
    VALUES ('cert-1', 'app.example.com', 'ab:cd', 'CERT', CAST('KEY' AS BLOB), 'Example CA', '2026-01-01T00:00:00+00:00',
        '2027-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');
    INSERT INTO routes (id, hostname, certificate_id, created_at, updated_at)
    VALUES ('route-1', 'app.example.com', 'cert-1', '2026-01-01T00:00:00+00:00',
        '2026-01-01T00:00:00+00:00');
    INSERT INTO backends (id, address, created_at, updated_at)
    VALUES ('backend-1', '192.0.2.10:8080', '2026-01-01T00:00:00+00:00',
        '2026-01-01T00:00:00+00:00');
    INSERT INTO route_backends (route_id, backend_id) VALUES ('route-1', 'backend-1');
    INSERT INTO sla_buckets (route_id, bucket_start, request_count, success_count)
    VALUES ('route-1', '2026-01-01T00:00:00+00:00', 10, 9);
    INSERT INTO admin_users (id, username, password_hash, must_change_password, created_at)
    VALUES ('admin-1', 'admin', 'hash', 0, '2026-01-01T00:00:00+00:00');
    UPDATE global_settings SET value = '9444' WHERE key = 'management_port';
";

fn write_released_file(path: &Path, fixture: &str) {
    let conn = Connection::open(path).expect("test setup: raw open");
    conn.execute_batch(fixture)
        .expect("test setup: released schema");
    conn.execute_batch(RELEASED_ROWS)
        .expect("test setup: released rows");
}

fn assert_upgrades(fixture: &str) {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    write_released_file(&path, fixture);

    let store = ConfigStore::open(&path, None).expect("a released lorica.db must open");

    let head = ConfigStore::open_in_memory()
        .expect("fresh store")
        .schema_version()
        .expect("fresh version");
    assert_eq!(store.schema_version().expect("version"), head);

    let route = store
        .get_route("route-1")
        .expect("route reads")
        .expect("route kept");
    assert_eq!(route.hostname, "app.example.com");
    assert_eq!(route.certificate_id.as_deref(), Some("cert-1"));
    assert!(
        !route.case_insensitive_paths,
        "a released route is matched as it was, case-sensitively"
    );
    assert_eq!(
        store.list_backends_for_route("route-1").expect("links"),
        vec!["backend-1".to_string()]
    );
    let backends = store.list_backends().expect("backends read");
    assert_eq!(backends.len(), 1);
    assert_eq!(backends[0].address, "192.0.2.10:8080");

    let cert = store
        .get_certificate("cert-1")
        .expect("certificate reads")
        .expect("certificate kept");
    assert_eq!(cert.domain, "app.example.com");
    assert_eq!(cert.key_pem, "KEY");

    // Migration 22 moved the pre-RBAC admin into `users` as the one
    // super admin, and migration 55 rebuilt `sla_buckets` with its rows.
    let admin = store
        .get_user("admin-1")
        .expect("user reads")
        .expect("admin migrated");
    assert_eq!(admin.username, "admin");
    assert_eq!(admin.role, Role::SuperAdmin);
    let from = Utc.with_ymd_and_hms(2025, 12, 31, 0, 0, 0).unwrap();
    let to = Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap();
    let buckets = store
        .query_sla_buckets("route-1", &from, &to, "passive")
        .expect("buckets read");
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0].request_count, 10);

    assert_eq!(
        store
            .get_global_settings()
            .expect("settings read")
            .management_port,
        9444
    );

    // Migration 67: an upgraded node records a protected route a token
    // deletes, and keeps the record across a restart.
    assert!(store
        .list_route_protection_records()
        .expect("the records table reads")
        .is_empty());
    let record =
        RouteProtectionRecord::of_deleted(&route, "ci (0123456789abcdef01234567)", Utc::now())
            .expect("a record of the released route");
    store
        .create_route_protection_record(&record)
        .expect("a record lands on an upgraded file");

    drop(store);
    let reopened = ConfigStore::open(&path, None).expect("an upgraded file reopens");
    assert_eq!(reopened.schema_version().expect("version"), head);
    let kept = reopened
        .list_route_protection_records()
        .expect("the records table reads after a restart");
    assert_eq!(kept, vec![record]);
    assert_eq!(
        kept[0].route().expect("the snapshot reads").hostname,
        "app.example.com"
    );
}

#[test]
fn lorica_db_from_v1_0_0_upgrades_with_its_rows() {
    assert_upgrades(LORICA_DB_V1_0_0);
}

#[test]
fn lorica_db_from_v1_5_13_upgrades_with_its_rows() {
    assert_upgrades(LORICA_DB_V1_5_13);
}

/// A migration whose body fails partway leaves nothing behind: neither
/// the statements before the failure nor its version. Migration 12 adds
/// two columns; with the second already present the first is added and
/// the second fails, and the first must be rolled back with it.
/// Committed statement by statement, the first column stayed and the
/// next open replayed it into a duplicate-column error, on every start.
#[test]
fn a_migration_that_fails_midway_leaves_no_partial_schema() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    {
        let conn = Connection::open(&path).expect("test setup: raw open");
        conn.execute_batch(
            "CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            INSERT INTO schema_migrations (version) VALUES (11);
            CREATE TABLE routes (
                id TEXT PRIMARY KEY,
                path_rewrite_replacement TEXT
            );",
        )
        .expect("test setup: schema at version 11");
    }

    let err = ConfigStore::open(&path, None)
        .err()
        .expect("migration 12 must fail on the duplicate column");
    assert!(
        err.to_string().contains("duplicate column name"),
        "unexpected error: {err}"
    );

    let conn = Connection::open(&path).expect("raw reopen");
    let pattern_columns: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('routes') WHERE name = 'path_rewrite_pattern'",
            [],
            |row| row.get(0),
        )
        .expect("table info");
    assert_eq!(pattern_columns, 0, "the half-applied migration was kept");
    let version: i64 = conn
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .expect("version");
    assert_eq!(version, 11);
}

/// Channels as 1.9.1 saved them: one with an explicit list, one with an
/// empty list (every type), one with the wildcard, one that already
/// ticked one of the log-store types.
const RELEASED_CHANNELS: &str = r#"
    INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
    VALUES ('explicit', 'webhook', 1, '{"url":"https://hooks.example.com/a"}',
            '["backend_down","waf_alert"]');
    INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
    VALUES ('everything', 'webhook', 1, '{"url":"https://hooks.example.com/b"}', '[]');
    INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
    VALUES ('wildcard', 'slack', 1, '{"url":"https://hooks.example.com/c"}', '["*"]');
    INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
    VALUES ('partial', 'webhook', 0, '{"url":"https://hooks.example.com/d"}',
            '["log_store_recovered"]');
"#;

fn alert_types_of(store: &ConfigStore, id: &str) -> Vec<String> {
    store
        .get_notification_config(id)
        .expect("channel reads")
        .expect("channel kept")
        .alert_types
}

/// A channel saved before 1.9.2 with an explicit alert-type list had no
/// box to tick for the log-store alerts; the upgrade subscribes it, and
/// leaves alone the channels that already receive every type.
#[test]
fn an_upgrade_subscribes_explicit_channels_to_the_log_store_alerts() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    write_released_file(&path, LORICA_DB_V1_5_13);
    Connection::open(&path)
        .expect("test setup: raw open")
        .execute_batch(RELEASED_CHANNELS)
        .expect("test setup: released channels");

    let store = ConfigStore::open(&path, None).expect("a released lorica.db must open");
    assert_eq!(
        alert_types_of(&store, "explicit"),
        [
            "backend_down",
            "waf_alert",
            "log_store_unavailable",
            "log_store_recovered",
            "adcs_authority_failed",
            "cert_issuance_failed",
            "stream_bind_failed",
            "stream_backend_down",
            "stream_udp_ceiling_reached"
        ]
    );
    assert!(alert_types_of(&store, "everything").is_empty());
    assert_eq!(alert_types_of(&store, "wildcard"), ["*"]);
    assert_eq!(
        alert_types_of(&store, "partial"),
        [
            "log_store_recovered",
            "log_store_unavailable",
            "adcs_authority_failed",
            "cert_issuance_failed",
            "stream_bind_failed",
            "stream_backend_down",
            "stream_udp_ceiling_reached"
        ],
        "a type already ticked is not added twice"
    );

    // An operator who unticks them afterwards is not overridden.
    let mut explicit = store
        .get_notification_config("explicit")
        .expect("channel reads")
        .expect("channel kept");
    explicit.alert_types = vec!["backend_down".to_string()];
    store
        .update_notification_config(&explicit)
        .expect("operator edit");
    drop(store);
    let reopened = ConfigStore::open(&path, None).expect("an upgraded file reopens");
    assert_eq!(alert_types_of(&reopened, "explicit"), ["backend_down"]);
}

/// Migration 65 does for the AD CS alerts what migration 63 did for the
/// log-store ones. The file is rewound to version 64 so the channels are
/// written as a 1.9.x node would have them, then reopened.
#[test]
fn an_upgrade_subscribes_explicit_channels_to_the_adcs_alerts() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    drop(ConfigStore::open(&path, None).expect("test setup: fresh store"));
    Connection::open(&path)
        .expect("test setup: raw open")
        .execute_batch(
            r#"
            DELETE FROM schema_migrations WHERE version >= 65;
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('explicit', 'webhook', 1, '{"url":"https://hooks.example.com/a"}',
                    '["backend_down","log_store_unavailable"]');
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('everything', 'webhook', 1, '{"url":"https://hooks.example.com/b"}', '[]');
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('wildcard', 'slack', 1, '{"url":"https://hooks.example.com/c"}', '["*"]');
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('partial', 'webhook', 0, '{"url":"https://hooks.example.com/d"}',
                    '["cert_issuance_failed"]');
            "#,
        )
        .expect("test setup: channels saved at version 64");

    let store = ConfigStore::open(&path, None).expect("a version 64 lorica.db must open");
    assert_eq!(
        alert_types_of(&store, "explicit"),
        [
            "backend_down",
            "log_store_unavailable",
            "adcs_authority_failed",
            "cert_issuance_failed",
            "stream_bind_failed",
            "stream_backend_down",
            "stream_udp_ceiling_reached"
        ]
    );
    assert!(alert_types_of(&store, "everything").is_empty());
    assert_eq!(alert_types_of(&store, "wildcard"), ["*"]);
    assert_eq!(
        alert_types_of(&store, "partial"),
        [
            "cert_issuance_failed",
            "adcs_authority_failed",
            "stream_bind_failed",
            "stream_backend_down",
            "stream_udp_ceiling_reached"
        ],
        "a type already ticked is not added twice"
    );

    let mut explicit = store
        .get_notification_config("explicit")
        .expect("channel reads")
        .expect("channel kept");
    explicit.alert_types = vec!["backend_down".to_string()];
    store
        .update_notification_config(&explicit)
        .expect("operator edit");
    drop(store);
    let reopened = ConfigStore::open(&path, None).expect("an upgraded file reopens");
    assert_eq!(alert_types_of(&reopened, "explicit"), ["backend_down"]);
}

/// Migration 74 does for the stream bind-failure alert what migration
/// 63 did for the log-store ones. The file is rewound to version 73 so
/// the channels are written as a node before it would have them.
#[test]
fn an_upgrade_subscribes_explicit_channels_to_the_stream_alert() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    drop(ConfigStore::open(&path, None).expect("test setup: fresh store"));
    Connection::open(&path)
        .expect("test setup: raw open")
        .execute_batch(
            r#"
            DELETE FROM schema_migrations WHERE version >= 74;
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('explicit', 'webhook', 1, '{"url":"https://hooks.example.com/a"}',
                    '["backend_down"]');
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('everything', 'webhook', 1, '{"url":"https://hooks.example.com/b"}', '[]');
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('wildcard', 'slack', 1, '{"url":"https://hooks.example.com/c"}', '["*"]');
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('partial', 'webhook', 0, '{"url":"https://hooks.example.com/d"}',
                    '["stream_bind_failed"]');
            "#,
        )
        .expect("test setup: channels saved at version 73");

    let store = ConfigStore::open(&path, None).expect("a version 73 lorica.db must open");
    assert_eq!(
        alert_types_of(&store, "explicit"),
        [
            "backend_down",
            "stream_bind_failed",
            "stream_backend_down",
            "stream_udp_ceiling_reached"
        ]
    );
    assert!(alert_types_of(&store, "everything").is_empty());
    assert_eq!(alert_types_of(&store, "wildcard"), ["*"]);
    assert_eq!(
        alert_types_of(&store, "partial"),
        [
            "stream_bind_failed",
            "stream_backend_down",
            "stream_udp_ceiling_reached"
        ],
        "a type already ticked is not added twice"
    );

    let mut explicit = store
        .get_notification_config("explicit")
        .expect("channel reads")
        .expect("channel kept");
    explicit.alert_types = vec!["backend_down".to_string()];
    store
        .update_notification_config(&explicit)
        .expect("operator edit");
    drop(store);
    let reopened = ConfigStore::open(&path, None).expect("an upgraded file reopens");
    assert_eq!(alert_types_of(&reopened, "explicit"), ["backend_down"]);
}

/// Migration 80 does for the stream backend-down and UDP ceiling alerts
/// (Story 12.9) what migration 74 did for the bind failure. The file is
/// rewound to version 78, before both of Story 12.9's migrations, with
/// the SLA tables gone as such a node holds it.
#[test]
fn an_upgrade_from_version_78_adds_the_stream_sla_tables_and_subscribes_explicit_channels() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    drop(ConfigStore::open(&path, None).expect("test setup: fresh store"));
    Connection::open(&path)
        .expect("test setup: raw open")
        .execute_batch(
            r#"
            DELETE FROM schema_migrations WHERE version >= 79;
            DROP TABLE stream_sla_configs;
            DROP TABLE stream_sla_buckets;
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('explicit', 'webhook', 1, '{"url":"https://hooks.example.com/a"}',
                    '["backend_down","stream_bind_failed"]');
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('everything', 'webhook', 1, '{"url":"https://hooks.example.com/b"}', '[]');
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('wildcard', 'slack', 1, '{"url":"https://hooks.example.com/c"}', '["*"]');
            INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
            VALUES ('partial', 'webhook', 0, '{"url":"https://hooks.example.com/d"}',
                    '["stream_udp_ceiling_reached"]');
            "#,
        )
        .expect("test setup: a node at version 78");

    let store = ConfigStore::open(&path, None).expect("a version 78 lorica.db must open");
    assert_eq!(
        alert_types_of(&store, "explicit"),
        [
            "backend_down",
            "stream_bind_failed",
            "stream_backend_down",
            "stream_udp_ceiling_reached"
        ]
    );
    assert!(alert_types_of(&store, "everything").is_empty());
    assert_eq!(alert_types_of(&store, "wildcard"), ["*"]);
    assert_eq!(
        alert_types_of(&store, "partial"),
        ["stream_udp_ceiling_reached", "stream_backend_down"],
        "a type already ticked is not added twice"
    );
    assert!(store
        .list_stream_sla_configs()
        .expect("the stream SLA targets read")
        .is_empty());

    let mut explicit = store
        .get_notification_config("explicit")
        .expect("channel reads")
        .expect("channel kept");
    explicit.alert_types = vec!["backend_down".to_string()];
    store
        .update_notification_config(&explicit)
        .expect("operator edit");
    drop(store);
    let reopened = ConfigStore::open(&path, None).expect("an upgraded file reopens");
    assert_eq!(alert_types_of(&reopened, "explicit"), ["backend_down"]);
}

/// Migration 67 on a node that ran 1.10.1: the file is rewound to
/// version 66 with the record tables gone, as such a node holds it,
/// beside the released route, which must come through untouched.
#[test]
fn an_upgrade_from_version_66_adds_the_record_tables_and_touches_nothing_else() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    write_released_file(&path, LORICA_DB_V1_5_13);
    drop(ConfigStore::open(&path, None).expect("test setup: upgraded to the head"));
    Connection::open(&path)
        .expect("test setup: raw open")
        .execute_batch(
            "DROP TABLE route_protection_record_names;
             DROP TABLE route_protection_records;
             DELETE FROM schema_migrations WHERE version >= 67;",
        )
        .expect("test setup: a file at version 66");
    let before = ConfigStore::open_in_memory()
        .expect("fresh store")
        .schema_version()
        .expect("fresh version");

    let store = ConfigStore::open(&path, None).expect("a version 66 lorica.db must open");
    assert_eq!(store.schema_version().expect("version"), before);
    let route = store
        .get_route("route-1")
        .expect("route reads")
        .expect("route kept");
    assert_eq!(route.hostname, "app.example.com");
    assert!(store
        .list_route_protection_records()
        .expect("the table is back")
        .is_empty());
    let record = RouteProtectionRecord::of_deleted(&route, "admin", Utc::now()).expect("record");
    store
        .create_route_protection_record(&record)
        .expect("the table takes a row");

    drop(store);
    let reopened = ConfigStore::open(&path, None).expect("reopens");
    assert_eq!(
        reopened.list_route_protection_records().expect("reads"),
        vec![record]
    );
}

/// Migration 69 on a node that ran 1.10.2: the file is rewound to
/// version 68, without the column, as such a node holds it. Its route
/// comes through matched as it was, case-sensitively, and takes the
/// flag once the column is there.
#[test]
fn an_upgrade_from_version_68_adds_case_insensitive_paths_switched_off() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    write_released_file(&path, LORICA_DB_V1_5_13);
    drop(ConfigStore::open(&path, None).expect("test setup: upgraded to the head"));
    Connection::open(&path)
        .expect("test setup: raw open")
        .execute_batch(
            "ALTER TABLE routes DROP COLUMN case_insensitive_paths;
             DELETE FROM schema_migrations WHERE version >= 69;",
        )
        .expect("test setup: a file at version 68");
    let head = ConfigStore::open_in_memory()
        .expect("fresh store")
        .schema_version()
        .expect("fresh version");

    let store = ConfigStore::open(&path, None).expect("a version 68 lorica.db must open");
    assert_eq!(store.schema_version().expect("version"), head);
    let mut route = store
        .get_route("route-1")
        .expect("route reads")
        .expect("route kept");
    assert_eq!(route.hostname, "app.example.com");
    assert!(!route.case_insensitive_paths);

    route.case_insensitive_paths = true;
    store.update_route(&route).expect("the flag is written");
    drop(store);
    let reopened = ConfigStore::open(&path, None).expect("reopens");
    assert!(
        reopened
            .get_route("route-1")
            .expect("route reads")
            .expect("route kept")
            .case_insensitive_paths
    );
}

/// Migration 81 on a node that ran an earlier 1.11.0 build: the file is
/// rewound to version 80, without the compression columns. Its route
/// comes through with the settings a route created today starts with,
/// which are what the proxy did before they existed, and keeps a
/// setting written once the columns are there.
#[test]
fn an_upgrade_from_version_80_gives_routes_the_default_compression_settings() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    write_released_file(&path, LORICA_DB_V1_5_13);
    drop(ConfigStore::open(&path, None).expect("test setup: upgraded to the head"));
    Connection::open(&path)
        .expect("test setup: raw open")
        .execute_batch(
            "ALTER TABLE routes DROP COLUMN compression_encodings;
             ALTER TABLE routes DROP COLUMN compression_gzip_level;
             ALTER TABLE routes DROP COLUMN compression_brotli_level;
             ALTER TABLE routes DROP COLUMN compression_zstd_level;
             DELETE FROM schema_migrations WHERE version >= 81;",
        )
        .expect("test setup: a file at version 80");

    let store = ConfigStore::open(&path, None).expect("a version 80 lorica.db must open");
    let mut route = store
        .get_route("route-1")
        .expect("route reads")
        .expect("route kept");
    assert_eq!(route.compression_encodings, default_compression_encodings());
    for encoding in CompressionEncoding::ALL {
        assert_eq!(route.compression_level(encoding), DEFAULT_COMPRESSION_LEVEL);
    }
    route
        .validate_compression()
        .expect("the migrated settings pass the write rule");

    route.compression_encodings = vec![CompressionEncoding::Zstd, CompressionEncoding::Gzip];
    route.compression_zstd_level = 19;
    store
        .update_route(&route)
        .expect("the settings are written");
    drop(store);
    let reread = ConfigStore::open(&path, None)
        .expect("reopens")
        .get_route("route-1")
        .expect("route reads")
        .expect("route kept");
    assert_eq!(
        reread.compression_encodings,
        vec![CompressionEncoding::Zstd, CompressionEncoding::Gzip]
    );
    assert_eq!(reread.compression_zstd_level, 19);
}

/// Names as a node before 1.10.2 could store them: each spelled as the
/// client sent it. `r-canonical` and `r-twin` are one name to a client,
/// as are `r-b1` and `r-b2`, neither of which spells it canonically.
const SPELLED_AS_SENT: &str = r#"
    INSERT INTO routes (id, hostname, hostname_aliases, created_at, updated_at) VALUES
        ('r-canonical', 'app.example.com', '[]', '2026-01-01T00:00:00+00:00',
            '2026-01-01T00:00:00+00:00'),
        ('r-twin', 'App.Example.com', '["Twin-Only.Example.com"]', '2026-01-01T00:00:00+00:00',
            '2026-01-01T00:00:00+00:00'),
        ('r-mixed', 'Shop.Example.COM.', '["WWW.Shop.Example.com","www.shop.example.com."]',
            '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'),
        ('r-b1', 'B.example.com', '[]', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'),
        ('r-b2', 'b.EXAMPLE.com', '[]', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');
    INSERT INTO route_protection_records (id, route_id, path_prefix, route_json, deleted_by,
        deleted_at)
    VALUES ('rec-1', 'r-gone', '/', '{}', 'ci (0123)', '2026-01-02T00:00:00+00:00');
    INSERT INTO route_protection_record_names (record_id, position, name) VALUES
        ('rec-1', 0, 'Gone.Example.com.'),
        ('rec-1', 1, 'gone.example.com'),
        ('rec-1', 2, 'WWW.Gone.Example.com');
"#;

fn names_of(store: &ConfigStore, id: &str) -> (String, Vec<String>) {
    let route = store
        .get_route(id)
        .expect("route reads")
        .expect("route kept");
    (route.hostname, route.hostname_aliases)
}

/// The upgrade rewrites every stored name to the form the proxy looks a
/// request up by. A name two routes held under two spellings stays with
/// the route that already spelled it canonically, else with the smaller
/// id: the other row keeps that spelling, and is neither deleted nor
/// disabled.
#[test]
fn an_upgrade_canonicalises_route_and_record_names_and_keeps_a_colliding_twin_as_stored() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    drop(ConfigStore::open(&path, None).expect("test setup: fresh store"));
    let conn = Connection::open(&path).expect("test setup: raw open");
    let head: i64 = conn
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .expect("test setup: version");
    conn.execute_batch("DELETE FROM schema_migrations WHERE version >= 68;")
        .expect("test setup: rewound before the canonical names");
    conn.execute_batch(SPELLED_AS_SENT)
        .expect("test setup: names as sent");
    drop(conn);

    let store = ConfigStore::open(&path, None).expect("the file opens");
    assert_eq!(store.schema_version().expect("version"), head);
    assert_eq!(
        names_of(&store, "r-canonical"),
        ("app.example.com".to_string(), vec![])
    );
    assert_eq!(
        names_of(&store, "r-twin"),
        (
            "App.Example.com".to_string(),
            vec!["twin-only.example.com".to_string()]
        ),
        "the colliding name is kept as stored, the free one is canonical"
    );
    assert_eq!(
        names_of(&store, "r-mixed"),
        (
            "shop.example.com".to_string(),
            vec!["www.shop.example.com".to_string()]
        )
    );
    assert_eq!(names_of(&store, "r-b1").0, "b.example.com");
    assert_eq!(names_of(&store, "r-b2").0, "b.EXAMPLE.com");
    for id in ["r-twin", "r-b2"] {
        assert!(
            store.get_route(id).expect("reads").expect("kept").enabled,
            "{id}"
        );
    }

    let records = store.list_route_protection_records().expect("records read");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].hostname, "gone.example.com");
    assert_eq!(
        records[0].hostname_aliases,
        vec!["www.gone.example.com".to_string()]
    );

    // The route that keeps the name is still edited freely. The twin is
    // switched off and edited under its own spelling, short of a rename;
    // switched on, or left on, while it still answers to the name, it is
    // refused, naming the route that holds it.
    let mut canonical = store
        .get_route("r-canonical")
        .expect("reads")
        .expect("kept");
    canonical.path_prefix = "/v2".into();
    store
        .update_route(&canonical)
        .expect("the route keeping the name updates");
    let mut twin = store.get_route("r-twin").expect("reads").expect("kept");
    twin.connect_timeout_s = 9;
    let refused_on = |twin: &lorica_config::models::Route| {
        let err = store
            .update_route(twin)
            .expect_err("the twin's name is held by r-canonical")
            .to_string();
        assert!(
            err.contains("already used") && err.contains("r-canonical"),
            "{err}"
        );
    };
    refused_on(&twin);

    twin.enabled = false;
    store.update_route(&twin).expect("the twin is switched off");
    twin.read_timeout_s = 7;
    store
        .update_route(&twin)
        .expect("the switched-off twin is edited short of its names");
    let stored = store.get_route("r-twin").expect("reads").expect("kept");
    assert!(!stored.enabled);
    assert_eq!(
        (stored.hostname.as_str(), stored.read_timeout_s),
        ("App.Example.com", 7)
    );

    twin.enabled = true;
    refused_on(&twin);
    twin.enabled = false;
    twin.hostname_aliases = vec!["other.example.com".into()];
    refused_on(&twin);

    twin.hostname = "renamed.example.com".into();
    twin.enabled = true;
    store.update_route(&twin).expect("a renamed twin updates");
    assert_eq!(
        names_of(&store, "r-twin").0,
        "renamed.example.com",
        "and is canonical from then on"
    );
    store
        .delete_route("r-b2")
        .expect("a twin is deleted as any route");
}

/// IPv6 literals as a node before 1.10.5 could store them: lowercased
/// and without a root dot, which was all 68 did, but each address in the
/// spelling it was written in. `r-v6-long` and `r-v6-short` are one
/// address, the second already spelled as RFC 5952 writes it.
const IPV6_SPELLED_AS_WRITTEN: &str = r#"
    INSERT INTO routes (id, hostname, hostname_aliases, created_at, updated_at) VALUES
        ('r-v6-only', '[2001:db8:0:0::0010]', '[]', '2026-01-01T00:00:00+00:00',
            '2026-01-01T00:00:00+00:00'),
        ('r-v6-long', '[2001:db8:0:0:0:0:0:1]', '[]', '2026-01-01T00:00:00+00:00',
            '2026-01-01T00:00:00+00:00'),
        ('r-v6-short', '[2001:db8::1]', '[]', '2026-01-01T00:00:00+00:00',
            '2026-01-01T00:00:00+00:00');
    INSERT INTO route_protection_records (id, route_id, path_prefix, route_json, deleted_by,
        deleted_at)
    VALUES ('rec-v6', 'r-gone', '/', '{}', 'ci (0123)', '2026-01-02T00:00:00+00:00');
    INSERT INTO route_protection_record_names (record_id, position, name) VALUES
        ('rec-v6', 0, '[2001:db8:0:0::0020]');
"#;

/// Migration 70 on a node that ran 1.10.4: the file is rewound to
/// version 69 and holds IPv6 route and record names in non-canonical
/// spellings. Each is rewritten to the spelling a request is looked up
/// in, the record is found by it, and a pair of routes on one address
/// is settled as 68 settles two spellings of one DNS name.
#[test]
fn an_upgrade_from_version_69_writes_ipv6_names_in_their_canonical_spelling() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    drop(ConfigStore::open(&path, None).expect("test setup: fresh store"));
    let conn = Connection::open(&path).expect("test setup: raw open");
    let head: i64 = conn
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .expect("test setup: version");
    conn.execute_batch("DELETE FROM schema_migrations WHERE version >= 70;")
        .expect("test setup: rewound to version 69");
    conn.execute_batch(IPV6_SPELLED_AS_WRITTEN)
        .expect("test setup: names as written");
    drop(conn);

    let store = ConfigStore::open(&path, None).expect("the file opens");
    assert_eq!(store.schema_version().expect("version"), head);
    assert_eq!(names_of(&store, "r-v6-only").0, "[2001:db8::10]");
    assert_eq!(names_of(&store, "r-v6-short").0, "[2001:db8::1]");
    assert_eq!(
        names_of(&store, "r-v6-long").0,
        "[2001:db8:0:0:0:0:0:1]",
        "the twin of a canonically spelled name is kept as stored"
    );
    assert!(
        store
            .get_route("r-v6-long")
            .expect("reads")
            .expect("kept")
            .enabled
    );

    let records = store
        .route_protection_records_naming(&["[2001:db8::20]"])
        .expect("records read");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].hostname, "[2001:db8::20]");
}

// ---- A 1.10.6 binary on a 1.11.0 database (Story 12.1, D-2) ----
//
// The three statements below are a frozen released artefact, copied
// from `git show v1.10.6:lorica-config/src/store/backends.rs`
// (`BACKEND_COLUMNS`, `create_backend`, `update_backend`). They are what
// a 1.10.6 binary rolled back onto a database this release migrated
// runs against `backends`; they must keep working there, and what they
// write must read back by the D-2 matrix. Never edit them to follow the
// current code.

const V1_10_6_BACKEND_COLUMNS: &str = "id, address, name, group_name, weight, health_status, \
     health_check_enabled, health_check_interval_s, health_check_path, \
     lifecycle_state, active_connections, tls_upstream, created_at, updated_at, h2_upstream, \
     tls_sni, tls_skip_verify, managed_by";

const V1_10_6_INSERT_BACKEND: &str = "INSERT INTO backends (id, address, name, group_name, weight, health_status,
             health_check_enabled, health_check_interval_s, health_check_path,
             lifecycle_state, active_connections, tls_upstream, h2_upstream, created_at, updated_at, tls_sni, tls_skip_verify,
             managed_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)";

const V1_10_6_UPDATE_BACKEND: &str =
    "UPDATE backends SET address=?2, name=?3, group_name=?4, weight=?5,
             health_status=?6, health_check_enabled=?7, health_check_interval_s=?8,
             health_check_path=?9, lifecycle_state=?10, active_connections=?11,
             tls_upstream=?12, h2_upstream=?13, updated_at=?14, tls_sni=?15, tls_skip_verify=?16,
             managed_by=?17 WHERE id=?1";

fn v1_10_6_insert(conn: &Connection, id: &str, path: Option<&str>) {
    conn.execute(
        V1_10_6_INSERT_BACKEND,
        rusqlite::params![
            id,
            "192.0.2.10:8080",
            "",
            "",
            100,
            "unknown",
            true,
            10,
            path,
            "normal",
            0,
            false,
            false,
            "2026-01-01T00:00:00+00:00",
            "2026-01-01T00:00:00+00:00",
            "",
            false,
            Option::<String>::None,
        ],
    )
    .expect("the 1.10.6 insert runs on a 1.11.0 database");
}

fn v1_10_6_set_path(conn: &Connection, id: &str, path: Option<&str>) {
    let changed = conn
        .execute(
            V1_10_6_UPDATE_BACKEND,
            rusqlite::params![
                id,
                "192.0.2.10:8080",
                "",
                "",
                100,
                "unknown",
                true,
                10,
                path,
                "normal",
                0,
                false,
                false,
                "2026-01-02T00:00:00+00:00",
                "",
                false,
                Option::<String>::None,
            ],
        )
        .expect("the 1.10.6 update runs on a 1.11.0 database");
    assert_eq!(changed, 1);
}

fn read_check(store: &ConfigStore, id: &str) -> (HealthCheck, Option<String>) {
    let backend = store
        .get_backend(id)
        .expect("backend reads")
        .expect("backend kept");
    (backend.health_check, backend.health_check_path)
}

fn http(path: &str) -> HealthCheck {
    HealthCheck::Http {
        path: path.to_string(),
    }
}

#[test]
fn a_1_10_6_binary_reads_and_writes_backends_on_a_1_11_0_database() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    let store = ConfigStore::open(&path, None).expect("test setup: a database at head");

    // 1.11.0 writes two backends, one per kind it knows today.
    let template = {
        let raw = Connection::open(&path).expect("test setup: raw open");
        v1_10_6_insert(&raw, "template", None);
        store.get_backend("template").expect("reads").expect("kept")
    };
    let mut typed_http = template.clone();
    typed_http.id = "typed-http".to_string();
    typed_http.set_health_check(http("/h"));
    store
        .create_backend(&typed_http)
        .expect("1.11.0 writes http");
    let mut typed_tcp = template.clone();
    typed_tcp.id = "typed-tcp".to_string();
    typed_tcp.set_health_check(HealthCheck::TcpConnect);
    store.create_backend(&typed_tcp).expect("1.11.0 writes tcp");
    let mut cleared = typed_http.clone();
    cleared.id = "cleared".to_string();
    store.create_backend(&cleared).expect("1.11.0 writes http");

    // The rollback: 1.10.6 reads every row through its column list and
    // writes with its own statements.
    let raw = Connection::open(&path).expect("raw open");
    let read_by_1_10_6: Vec<(String, Option<String>)> = raw
        .prepare(&format!(
            "SELECT {V1_10_6_BACKEND_COLUMNS} FROM backends ORDER BY address, id"
        ))
        .expect("the 1.10.6 select prepares on a 1.11.0 database")
        .query_map([], |row| Ok((row.get(0)?, row.get(8)?)))
        .expect("the 1.10.6 select runs")
        .collect::<rusqlite::Result<_>>()
        .expect("the 1.10.6 select reads every row");
    assert!(read_by_1_10_6.contains(&("typed-http".to_string(), Some("/h".to_string()))));
    assert!(read_by_1_10_6.contains(&("typed-tcp".to_string(), None)));

    v1_10_6_insert(&raw, "legacy-none", None);
    v1_10_6_insert(&raw, "legacy-path", Some("/h"));
    v1_10_6_set_path(&raw, "typed-http", Some("/x"));
    v1_10_6_set_path(&raw, "cleared", None);
    v1_10_6_set_path(&raw, "typed-tcp", Some("/x"));
    drop(raw);

    // The re-upgrade reads each row by the D-2 matrix.
    let expected: [(&str, HealthCheck, Option<&str>); 5] = [
        ("legacy-none", HealthCheck::TcpConnect, None),
        ("legacy-path", http("/h"), Some("/h")),
        ("typed-http", http("/x"), Some("/x")),
        ("cleared", HealthCheck::TcpConnect, None),
        ("typed-tcp", http("/x"), Some("/x")),
    ];
    drop(store);
    let store = ConfigStore::open(&path, None).expect("the re-upgrade opens");
    for (id, check, path) in expected {
        assert_eq!(
            read_check(&store, id),
            (check, path.map(str::to_string)),
            "{id}"
        );
    }

    // And a 1.11.0 write of what it read puts both columns back in step.
    let mut edited = store
        .get_backend("typed-http")
        .expect("reads")
        .expect("kept");
    edited.weight = 50;
    store
        .update_backend(&edited)
        .expect("1.11.0 rewrites the row");
    assert_eq!(
        read_check(&store, "typed-http"),
        (http("/x"), Some("/x".to_string()))
    );
}

// ---- The send/expect kinds across a 1.10.6 rollback (Story 12.7, D-5) ----

fn redis_ping() -> HealthCheck {
    HealthCheck::TcpTemplate {
        template: TcpCheckTemplateName::new("redis_ping").expect("a catalogue template"),
        timeout_ms: 1_000,
    }
}

fn custom_banner() -> HealthCheck {
    HealthCheck::TcpSendExpect {
        send: None,
        expect: vec![Expectation {
            anchor: MatchAnchor::Prefix,
            bytes: Payload::Text("220".to_string()),
        }],
        timeout_ms: 2_000,
    }
}

/// A 1.10.6 binary sees no path on a backend checked by a template or
/// a custom exchange, so it probes it by TCP connect: weaker, never a
/// false Down. Its writes leave the typed definition alone, which the
/// re-upgrade restores unless a path was set meanwhile. A kind or a
/// template this release does not know reads as absent, so the path
/// decides, and the status writes of this release's health loop keep it.
#[test]
fn a_1_10_6_rollback_probes_send_expect_backends_by_tcp_connect_and_keeps_their_check() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    let store = ConfigStore::open(&path, None).expect("test setup: a database at head");

    let template = {
        let raw = Connection::open(&path).expect("test setup: raw open");
        v1_10_6_insert(&raw, "template", None);
        store.get_backend("template").expect("reads").expect("kept")
    };
    for (id, check) in [
        ("redis", redis_ping()),
        ("banner", custom_banner()),
        ("redis-then-path", redis_ping()),
        ("banner-then-path", custom_banner()),
    ] {
        let mut backend = template.clone();
        backend.id = id.to_string();
        backend.set_health_check(check);
        store
            .create_backend(&backend)
            .expect("1.11.0 writes the check");
    }

    // The rollback: 1.10.6 reads no path, so it probes by TCP connect,
    // and writes the rows back with its own statements.
    let raw = Connection::open(&path).expect("raw open");
    let read_by_1_10_6: Vec<(String, Option<String>)> = raw
        .prepare(&format!(
            "SELECT {V1_10_6_BACKEND_COLUMNS} FROM backends ORDER BY address, id"
        ))
        .expect("the 1.10.6 select prepares on a 1.11.0 database")
        .query_map([], |row| Ok((row.get(0)?, row.get(8)?)))
        .expect("the 1.10.6 select runs")
        .collect::<rusqlite::Result<_>>()
        .expect("the 1.10.6 select reads every row");
    for id in ["redis", "banner", "redis-then-path", "banner-then-path"] {
        assert!(
            read_by_1_10_6.contains(&(id.to_string(), None)),
            "{id}: 1.10.6 reads no path"
        );
    }
    v1_10_6_set_path(&raw, "redis", None);
    v1_10_6_set_path(&raw, "banner", None);
    v1_10_6_set_path(&raw, "redis-then-path", Some("/x"));
    v1_10_6_set_path(&raw, "banner-then-path", Some("/x"));

    // A later release's kind, then a rollback to this one.
    raw.execute(
        "UPDATE backends SET health_check_json = ?1, health_check_path = NULL WHERE id = ?2",
        rusqlite::params![
            r#"{"kind":"tcp_template","template":"memcached_stats","timeout_ms":500}"#,
            "template"
        ],
    )
    .expect("test setup: a later release's definition");
    drop(raw);

    drop(store);
    let store = ConfigStore::open(&path, None).expect("the re-upgrade opens");
    for (id, check, path) in [
        ("redis", redis_ping(), None),
        ("banner", custom_banner(), None),
        ("redis-then-path", http("/x"), Some("/x")),
        ("banner-then-path", http("/x"), Some("/x")),
        ("template", HealthCheck::TcpConnect, None),
    ] {
        assert_eq!(
            read_check(&store, id),
            (check, path.map(str::to_string)),
            "{id}"
        );
    }

    store
        .set_backend_health_status("template", &HealthStatus::Down)
        .expect("the health loop stores a flip");
    let raw = Connection::open(&path).expect("raw open");
    let kept: String = raw
        .query_row(
            "SELECT health_check_json FROM backends WHERE id = 'template'",
            [],
            |row| row.get(0),
        )
        .expect("column read");
    assert_eq!(
        kept, r#"{"kind":"tcp_template","template":"memcached_stats","timeout_ms":500}"#,
        "a flip does not write the definition this binary could not read"
    );
}

// ---- The stream SLA tables across a 1.10.6 rollback (Story 12.9, D-g) ----
//
// Frozen released artefacts, copied from
// `git show v1.10.6:lorica-config/src/store/sla.rs` (`merge_sla_bucket`,
// `prune_sla_buckets`) and `.../row_helpers.rs` (the `alert_types` read).
// Never edit them to follow the current code.

const V1_10_6_MERGE_SLA_BUCKET: &str = "INSERT INTO sla_buckets
             (route_id, bucket_start, request_count, success_count, error_count,
              latency_sum_ms, latency_min_ms, latency_max_ms,
              latency_p50_ms, latency_p95_ms, latency_p99_ms, source,
              cfg_max_latency_ms, cfg_status_min, cfg_status_max, cfg_target_pct)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
             ON CONFLICT(route_id, bucket_start, source) DO UPDATE SET
              request_count  = sla_buckets.request_count  + excluded.request_count,
              success_count  = sla_buckets.success_count  + excluded.success_count,
              error_count    = sla_buckets.error_count    + excluded.error_count,
              latency_sum_ms = sla_buckets.latency_sum_ms + excluded.latency_sum_ms,
              latency_min_ms = MIN(sla_buckets.latency_min_ms, excluded.latency_min_ms),
              latency_max_ms = MAX(sla_buckets.latency_max_ms, excluded.latency_max_ms),
              latency_p50_ms = MAX(sla_buckets.latency_p50_ms, excluded.latency_p50_ms),
              latency_p95_ms = MAX(sla_buckets.latency_p95_ms, excluded.latency_p95_ms),
              latency_p99_ms = MAX(sla_buckets.latency_p99_ms, excluded.latency_p99_ms),
              cfg_max_latency_ms = excluded.cfg_max_latency_ms,
              cfg_status_min     = excluded.cfg_status_min,
              cfg_status_max     = excluded.cfg_status_max,
              cfg_target_pct     = excluded.cfg_target_pct";

const V1_10_6_PRUNE_SLA_BUCKETS: &str = "DELETE FROM sla_buckets WHERE bucket_start < ?1";

/// A 1.10.6 binary rolled back onto a database Story 12.9 migrated keeps
/// writing and pruning its route SLA buckets, reads every channel's
/// alert list (which now names types it does not know) as the plain
/// string list it always parsed, and never touches the stream SLA rows,
/// which the re-upgrade finds as they were.
#[test]
fn a_1_10_6_binary_keeps_its_route_sla_on_a_database_holding_stream_sla() {
    use lorica_config::models::{Stream, StreamProtocol, StreamSlaBucket, StreamSlaConfig};

    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    let store = ConfigStore::open(&path, None).expect("test setup: a database at head");
    let minute = Utc.with_ymd_and_hms(2026, 11, 1, 12, 0, 0).unwrap();
    let stream = Stream::new(
        "5a5a5a5a-0000-4000-8000-000000000001".to_string(),
        "postgres".to_string(),
        StreamProtocol::Tcp,
        "0.0.0.0".parse().expect("test setup: address"),
        5432,
        5432,
        minute,
    );
    store.create_stream(&stream).expect("test setup: stream");
    let mut target = StreamSlaConfig::default_for_stream(&stream.id);
    target.created_at = minute;
    target.updated_at = minute;
    store
        .upsert_stream_sla_config(&target)
        .expect("test setup: stream SLA target");
    let mut bucket = StreamSlaBucket::empty(&target, minute, "passive");
    bucket.judged_count = 3;
    bucket.success_count = 3;
    store
        .merge_stream_sla_bucket(&bucket)
        .expect("test setup: stream SLA bucket");
    let raw = Connection::open(&path).expect("test setup: raw open");
    raw.execute(
        "INSERT INTO notification_configs (id, channel, enabled, config, alert_types)
         VALUES ('explicit', 'webhook', 1, '{}', ?1)",
        rusqlite::params![r#"["backend_down","stream_backend_down","stream_udp_ceiling_reached"]"#],
    )
    .expect("test setup: a channel subscribed to the new types");
    drop(store);

    // The rollback: 1.10.6's own statements on the 1.11.0 file.
    for slice in [10, 5] {
        raw.execute(
            V1_10_6_MERGE_SLA_BUCKET,
            rusqlite::params![
                "route-1",
                minute.to_rfc3339(),
                slice,
                slice,
                0,
                slice * 20,
                20,
                20,
                20,
                20,
                20,
                "passive",
                500,
                200,
                399,
                99.9
            ],
        )
        .expect("the 1.10.6 SLA merge runs on a 1.11.0 database");
    }
    let alert_json: String = raw
        .query_row(
            "SELECT alert_types FROM notification_configs WHERE id = 'explicit'",
            [],
            |row| row.get(0),
        )
        .expect("the 1.10.6 channel read runs");
    let alert_types: Vec<String> =
        serde_json::from_str(&alert_json).expect("1.10.6 parses the list it always parsed");
    assert_eq!(alert_types.len(), 3);
    let pruned = raw
        .execute(
            V1_10_6_PRUNE_SLA_BUCKETS,
            rusqlite::params![(minute - chrono::Duration::days(1)).to_rfc3339()],
        )
        .expect("the 1.10.6 prune runs");
    assert_eq!(pruned, 0);
    drop(raw);

    let store = ConfigStore::open(&path, None).expect("the re-upgrade opens");
    let from = minute - chrono::Duration::minutes(1);
    let to = minute + chrono::Duration::minutes(1);
    let routes = store
        .query_sla_buckets("route-1", &from, &to, "passive")
        .expect("route buckets read");
    assert_eq!(routes[0].request_count, 15, "1.10.6's slices summed");
    assert_eq!(
        store
            .get_stream_sla_config(&stream.id)
            .expect("target reads"),
        target
    );
    let streams = store
        .query_stream_sla_buckets(&stream.id, &from, &to, "passive")
        .expect("stream buckets read");
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0].judged_count, 3);
}

// ---- P2C and transparent across a 1.11.2 rollback (Story 12.13) ----
//
// Frozen released artefacts, copied from `git show v1.11.2:...`. Never
// edit them to follow the current code: they are what a 1.11.2 binary
// rolled back onto a database this release migrated runs against it.

/// Every value 1.11.2's `LoadBalancing::from_str` accepts
/// (`lorica-config/src/models/enums.rs`). Anything else in the column is
/// `ConfigError::Corrupt` there, and `list_routes` and `list_streams`
/// fail whole on one such row.
const V1_11_2_LOAD_BALANCING: [&str; 5] = [
    "round_robin",
    "consistent_hash",
    "random",
    "peak_ewma",
    "least_conn",
];

/// 1.11.2's `STREAM_COLUMNS` (`lorica-config/src/store/streams.rs`), what
/// its every stream read binds.
const V1_11_2_STREAM_COLUMNS: &str = "id, name, group_name, protocol, enabled, listen_address, \
     port_first, port_last, node_selector, created_at, updated_at, \
     load_balancing, connect_timeout_ms, idle_timeout_s, total_timeout_s, \
     max_connect_attempts, backend_keepalive, backend_keepalive_idle_s, \
     close_on_backend_down, proxy_protocol_send, proxy_protocol_accept, \
     proxy_protocol_trusted_cidrs, source_addresses, allow_local_backend, \
     upload_rate_bps, download_rate_bps, max_connections, \
     udp_max_sessions, udp_source_session_cap, udp_requests_per_session, \
     udp_responses_per_request, udp_response_bytes_ratio, udp_unbounded_responses, \
     udp_source_datagram_rate, udp_source_byte_rate, udp_max_datagram_bytes, \
     tls_mode, match_rules, no_sni_acknowledged, clienthello_timeout_ms, tls_terminate, \
     upstream_tls, source_max_connections, max_pending_connections, source_allow_cidrs, \
     source_deny_cidrs, geoip, source_open_rate, open_rate";

const P2C_STREAM_ID: &str = "5a5a5a5a-0000-4000-8000-000000001213";

/// A database at head holding `route-1` and a TCP stream, both on
/// `algorithm`, written by this release.
fn store_on(path: &Path, algorithm: &lorica_config::models::LoadBalancing) -> ConfigStore {
    use lorica_config::models::{Stream, StreamProtocol};

    let store = ConfigStore::open(path, None).expect("test setup: a database at head");
    let raw = Connection::open(path).expect("test setup: raw open");
    raw.execute_batch(
        "INSERT INTO routes (id, hostname, created_at, updated_at)
         VALUES ('route-1', 'app.example.com', '2026-12-01T00:00:00+00:00',
             '2026-12-01T00:00:00+00:00');",
    )
    .expect("test setup: route");
    let mut route = store
        .get_route("route-1")
        .expect("test setup: route reads")
        .expect("test setup: route kept");
    route.load_balancing = algorithm.clone();
    store
        .update_route(&route)
        .expect("test setup: route update");
    let mut stream = Stream::new(
        P2C_STREAM_ID.to_string(),
        "postgres".to_string(),
        StreamProtocol::Tcp,
        "0.0.0.0".parse().expect("test setup: address"),
        5432,
        5432,
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
    );
    stream.load_balancing = algorithm.clone();
    store.create_stream(&stream).expect("test setup: stream");
    store
}

/// The `load_balancing` column of `route-1` and of the stream, as a
/// 1.11.2 binary reads it.
fn stored_algorithms(raw: &Connection) -> (String, String) {
    let route: String = raw
        .query_row(
            "SELECT load_balancing FROM routes WHERE id = 'route-1'",
            [],
            |row| row.get(0),
        )
        .expect("the route column reads");
    let stream: String = raw
        .query_row(
            &format!("SELECT {V1_11_2_STREAM_COLUMNS} FROM streams WHERE id = ?1"),
            rusqlite::params![P2C_STREAM_ID],
            |row| row.get(11),
        )
        .expect("the 1.11.2 stream select runs on a 1.12.0 database");
    (route, stream)
}

/// Every algorithm this release knows is stored in a `load_balancing`
/// column 1.11.2 parses, on a create and on an update, and reads back
/// as itself here: a rolled-back node starts and serves each row.
#[test]
fn every_algorithm_is_stored_where_a_1_11_2_binary_parses_it() {
    use lorica_config::models::LoadBalancing;
    use strum::VariantArray;

    for algorithm in LoadBalancing::VARIANTS {
        let dir = tempfile::tempdir().expect("test setup: tempdir");
        let path = dir.path().join("lorica.db");
        let store = store_on(&path, algorithm);
        let raw = Connection::open(&path).expect("test setup: raw open");
        let (route, stream) = stored_algorithms(&raw);
        for (row, stored) in [("route", &route), ("stream", &stream)] {
            assert!(
                V1_11_2_LOAD_BALANCING.contains(&stored.as_str()),
                "{algorithm:?}: the {row} stores {stored}, which 1.11.2 refuses as corrupt"
            );
        }
        let read = store
            .get_route("route-1")
            .expect("reads")
            .expect("kept")
            .load_balancing;
        assert_eq!(&read, algorithm);
        let read = store
            .get_stream(P2C_STREAM_ID)
            .expect("reads")
            .expect("kept")
            .load_balancing;
        assert_eq!(&read, algorithm);
        assert_eq!(store.list_routes().expect("list").len(), 1);
        assert_eq!(store.list_streams().expect("list").len(), 1);
    }
}

/// A `p2c` route and stream are served as `least_conn` by a rolled-back
/// 1.11.2 node. An algorithm that node then sets wins on the
/// roll-forward, since it never names `load_balancing_ext`; a write of
/// `least_conn` there (an edit of another field of the row) leaves `p2c`
/// standing. The next write here clears the stale column.
#[test]
fn a_p2c_row_reads_as_least_conn_on_1_11_2_and_its_edits_there_survive() {
    use lorica_config::models::LoadBalancing;

    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    drop(store_on(&path, &LoadBalancing::P2c));

    // The rollback: what 1.11.2 reads, then its `update_route` and
    // `update_stream` writing one row each, projected on the column at
    // stake.
    let raw = Connection::open(&path).expect("raw open");
    assert_eq!(
        stored_algorithms(&raw),
        ("least_conn".to_string(), "least_conn".to_string())
    );
    raw.execute(
        "UPDATE routes SET load_balancing = 'random' WHERE id = 'route-1'",
        [],
    )
    .expect("the 1.11.2 route update runs");
    raw.execute(
        "UPDATE streams SET load_balancing = 'least_conn' WHERE id = ?1",
        rusqlite::params![P2C_STREAM_ID],
    )
    .expect("the 1.11.2 stream update runs");
    drop(raw);

    // The roll-forward.
    let store = ConfigStore::open(&path, None).expect("the re-upgrade opens");
    let mut route = store.get_route("route-1").expect("reads").expect("kept");
    assert_eq!(route.load_balancing, LoadBalancing::Random);
    let stream = store
        .get_stream(P2C_STREAM_ID)
        .expect("reads")
        .expect("kept");
    assert_eq!(stream.load_balancing, LoadBalancing::P2c);

    let ext = |raw: &Connection, table: &str, id: &str| -> Option<String> {
        raw.query_row(
            &format!("SELECT load_balancing_ext FROM {table} WHERE id = ?1"),
            rusqlite::params![id],
            |row| row.get(0),
        )
        .expect("the ext column reads")
    };
    let raw = Connection::open(&path).expect("raw open");
    assert_eq!(ext(&raw, "routes", "route-1"), Some("p2c".to_string()));
    route.group_name = "edge".to_string();
    store.update_route(&route).expect("a 1.12.0 write");
    assert_eq!(ext(&raw, "routes", "route-1"), None);
    assert_eq!(
        store
            .get_route("route-1")
            .expect("reads")
            .expect("kept")
            .load_balancing,
        LoadBalancing::Random
    );
}

/// A `load_balancing_ext` this binary does not know (a newer release
/// rolled back to this one) reads as the `load_balancing` beside it,
/// rather than failing the whole load; an unknown `load_balancing` stays
/// corrupt, as it always was.
#[test]
fn an_unknown_ext_reads_as_its_load_balancing_and_an_unknown_base_stays_corrupt() {
    use lorica_config::models::LoadBalancing;

    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    let store = store_on(&path, &LoadBalancing::LeastConn);
    let raw = Connection::open(&path).expect("raw open");
    raw.execute_batch(&format!(
        "UPDATE routes SET load_balancing_ext = 'from_a_later_release' WHERE id = 'route-1';
         UPDATE streams SET load_balancing_ext = 'from_a_later_release'
             WHERE id = '{P2C_STREAM_ID}';"
    ))
    .expect("test setup: a later release wrote the rows");
    assert_eq!(
        store.list_routes().expect("the load holds")[0].load_balancing,
        LoadBalancing::LeastConn
    );
    assert_eq!(
        store.list_streams().expect("the load holds")[0].load_balancing,
        LoadBalancing::LeastConn
    );

    raw.execute(
        "UPDATE routes SET load_balancing = 'nonsense' WHERE id = 'route-1'",
        [],
    )
    .expect("test setup: a damaged row");
    assert!(matches!(
        store.list_routes(),
        Err(lorica_config::ConfigError::Corrupt(_))
    ));
}

/// A transparent stream is invisible as such to a rolled-back 1.11.2
/// node, whose reads never name the column and whose writes leave it as
/// it was, so the roll-forward finds it transparent again; a stream that
/// node creates is not.
#[test]
fn a_transparent_stream_keeps_its_flag_across_a_1_11_2_rollback() {
    use lorica_config::models::LoadBalancing;

    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    let store = store_on(&path, &LoadBalancing::RoundRobin);
    let mut stream = store
        .get_stream(P2C_STREAM_ID)
        .expect("reads")
        .expect("kept");
    stream.transparent = true;
    store.update_stream(&stream).expect("transparent on");
    drop(store);

    let raw = Connection::open(&path).expect("raw open");
    assert_eq!(stored_algorithms(&raw).1, "round_robin");
    raw.execute(
        "UPDATE streams SET idle_timeout_s = 30 WHERE id = ?1",
        rusqlite::params![P2C_STREAM_ID],
    )
    .expect("the 1.11.2 stream update runs");
    let created_by_1_11_2 = "5a5a5a5a-0000-4000-8000-000000000112";
    raw.execute(
        "INSERT INTO streams (id, name, group_name, protocol, enabled, listen_address,
             port_first, port_last, node_selector, created_at, updated_at)
         VALUES (?1, 'smtp', '', 'tcp', 1, '0.0.0.0', 25, 25, '[]',
             '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00')",
        rusqlite::params![created_by_1_11_2],
    )
    .expect("a 1.11.2 insert, which never names the column, runs");
    drop(raw);

    let store = ConfigStore::open(&path, None).expect("the re-upgrade opens");
    let kept = store
        .get_stream(P2C_STREAM_ID)
        .expect("reads")
        .expect("kept");
    assert!(kept.transparent);
    assert_eq!(kept.idle_timeout_s, 30);
    let new = store
        .get_stream(created_by_1_11_2)
        .expect("reads")
        .expect("kept");
    assert!(!new.transparent);
    assert_eq!(new.load_balancing, LoadBalancing::RoundRobin);
}

/// A transparent stream a rolled-back 1.11.2 node switched to UDP, or
/// gave a source list, keeps `transparent = 1` on disk, since that node
/// never names the column. The roll-forward reads it as not transparent,
/// the newer intent, so the stream validates, a snapshot of it would
/// replicate, and the next write here stores the cleared flag.
#[test]
fn a_1_11_2_edit_to_udp_or_a_source_list_clears_transparent_on_the_roll_forward() {
    use lorica_config::models::{
        LoadBalancing, StreamProtocol, UdpSettings, UDP_EXPOSED_SOURCE_SESSION_CAP_MAX,
    };

    let udp = UdpSettings::default();
    let edits = [
        (
            "switched to UDP",
            format!(
                "UPDATE streams SET protocol = 'udp', udp_max_sessions = {},
                     udp_source_session_cap = {UDP_EXPOSED_SOURCE_SESSION_CAP_MAX},
                     udp_requests_per_session = NULL, udp_responses_per_request = {},
                     udp_response_bytes_ratio = {}, udp_unbounded_responses = 0,
                     udp_source_datagram_rate = {}, udp_source_byte_rate = {},
                     udp_max_datagram_bytes = {}
                 WHERE id = ?1",
                udp.max_sessions,
                udp.responses_per_request,
                udp.response_bytes_ratio,
                udp.source_datagram_rate,
                udp.source_byte_rate,
                udp.max_datagram_bytes,
            ),
            StreamProtocol::Udp,
        ),
        (
            "given a source list",
            "UPDATE streams SET source_addresses = '[\"192.0.2.10\"]' WHERE id = ?1".to_string(),
            StreamProtocol::Tcp,
        ),
    ];
    for (edit, sql, protocol) in edits {
        let dir = tempfile::tempdir().expect("test setup: tempdir");
        let path = dir.path().join("lorica.db");
        let store = store_on(&path, &LoadBalancing::RoundRobin);
        let mut stream = store
            .get_stream(P2C_STREAM_ID)
            .expect("reads")
            .expect("kept");
        stream.transparent = true;
        store.update_stream(&stream).expect("transparent on");
        drop(store);

        let raw = Connection::open(&path).expect("raw open");
        raw.execute(&sql, rusqlite::params![P2C_STREAM_ID])
            .expect("the 1.11.2 stream update runs");
        let stored_flag = |raw: &Connection| -> bool {
            raw.query_row(
                "SELECT transparent FROM streams WHERE id = ?1",
                rusqlite::params![P2C_STREAM_ID],
                |row| row.get(0),
            )
            .expect("the column reads")
        };
        assert!(
            stored_flag(&raw),
            "{edit}: 1.11.2 left the column as it was"
        );

        let store = ConfigStore::open(&path, None).expect("the re-upgrade opens");
        let read = store
            .get_stream(P2C_STREAM_ID)
            .expect("reads")
            .expect("kept");
        assert_eq!(read.protocol, protocol, "{edit}");
        assert!(!read.transparent, "{edit}: the 1.11.2 edit wins");
        read.validate()
            .unwrap_or_else(|e| panic!("{edit}: the read stream validates: {e}"));
        assert!(
            store
                .list_streams()
                .expect("the load holds")
                .iter()
                .all(|s| !s.transparent),
            "{edit}: the list read, which the replication snapshot takes, agrees"
        );
        let blob = lorica_config::canonical_bytes(&store).expect("the snapshot encodes");
        let hash = lorica_config::canonical_hash(&store).expect("the snapshot hashes");
        let replicated =
            ConfigStore::prepare_replica(&blob, &hash).expect("a replica accepts the snapshot");
        assert!(replicated.streams.iter().all(|s| !s.transparent), "{edit}");
        store.update_stream(&read).expect("an API edit is accepted");
        assert!(
            !stored_flag(&raw),
            "{edit}: the next write stores the cleared flag"
        );
    }
}

// ---- Protocol detection across a 1.11.2 rollback (Story 12.15) ----
//
// Frozen released artefacts, as above: what a 1.11.2 binary accepts in
// the columns it reads. Never edit them to follow the current code.

/// Every value 1.11.2's `StreamTlsMode::from_str` accepts
/// (`lorica-config/src/models/stream.rs`). Anything else in `tls_mode` is
/// `ConfigError::Corrupt` there, and `list_streams` fails whole on it.
const V1_11_2_TLS_MODES: [&str; 3] = ["none", "passthrough", "terminate"];

/// Every `kind` 1.11.2's `StreamMatcher` decodes. A `match_rules` entry
/// of any other kind is `ConfigError::Corrupt` there.
const V1_11_2_MATCHER_KINDS: [&str; 2] = ["tls", "no_sni"];

const DETECT_STREAM_ID: &str = "5a5a5a5a-0000-4000-8000-000000001215";

/// A detect stream with a rule of every kind that may share a stream
/// with the others, the silent client excluded (an SSH rule is there),
/// its `no_sni` rule acknowledged, and a read deadline.
fn detect_stream() -> lorica_config::models::Stream {
    use lorica_config::models::{
        Stream, StreamMatchRule, StreamMatcher, StreamMatcherKind, StreamProtocol, StreamTlsMode,
    };
    use strum::VariantArray;

    let mut stream = Stream::new(
        DETECT_STREAM_ID.to_string(),
        "shared".to_string(),
        StreamProtocol::Tcp,
        "0.0.0.0".parse().expect("test setup: address"),
        443,
        443,
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
    );
    stream.tls_mode = StreamTlsMode::Detect;
    stream.match_rules = StreamMatcherKind::VARIANTS
        .iter()
        .filter(|kind| **kind != StreamMatcherKind::SilentClient)
        .map(|&kind| StreamMatchRule {
            name: kind.as_str().to_string(),
            matcher: match kind {
                StreamMatcherKind::Tls => StreamMatcher::Tls {
                    server_names: vec!["app.example.com".to_string()],
                    alpn: Vec::new(),
                },
                other => StreamMatcher::of_kind(other),
            },
        })
        .collect();
    stream.no_sni_acknowledged = true;
    stream.clienthello_timeout_ms = Some(4_000);
    stream
}

/// The 1.11 TLS columns of `id` as a 1.11.2 binary reads them: its own
/// stream select, `tls_mode` (36), `match_rules` (37),
/// `no_sni_acknowledged` (38) and `clienthello_timeout_ms` (39).
fn read_by_1_11_2(raw: &Connection, id: &str) -> (String, String, bool, Option<u32>) {
    raw.query_row(
        &format!("SELECT {V1_11_2_STREAM_COLUMNS} FROM streams WHERE id = ?1"),
        rusqlite::params![id],
        |row| Ok((row.get(36)?, row.get(37)?, row.get(38)?, row.get(39)?)),
    )
    .expect("the 1.11.2 stream select runs on a 1.12.0 database")
}

/// Story 12.15, rollback safety: a detect stream stores, where 1.11.2
/// reads, a stream that reads nothing and has no rule, which 1.11.2
/// parses and its own validation accepts; its links keep naming its
/// rules, so 1.11.2 binds it and ends its connections
/// `no_healthy_backend`. A passthrough stream beside it is stored as
/// 1.11.2 stores it. This binary reads both back whole.
#[test]
fn a_detect_stream_is_stored_where_a_1_11_2_binary_reads_a_stream_without_rules() {
    use lorica_config::models::{StreamBackend, StreamTlsMode};

    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    let store = ConfigStore::open(&path, None).expect("test setup: a database at head");
    let raw = Connection::open(&path).expect("test setup: raw open");
    raw.execute_batch(
        "INSERT INTO backends (id, address, created_at, updated_at)
         VALUES ('b-ssh', '192.0.2.10:22', '2026-12-01T00:00:00+00:00',
             '2026-12-01T00:00:00+00:00'),
             ('b-web', '192.0.2.11:443', '2026-12-01T00:00:00+00:00',
             '2026-12-01T00:00:00+00:00');",
    )
    .expect("test setup: backends");
    let detect = detect_stream();
    store.create_stream(&detect).expect("a detect stream");
    let links = [
        StreamBackend {
            rule: Some("ssh".to_string()),
            ..StreamBackend::primary(DETECT_STREAM_ID, "b-ssh")
        },
        StreamBackend {
            rule: Some("tls".to_string()),
            ..StreamBackend::primary(DETECT_STREAM_ID, "b-web")
        },
    ];
    store
        .set_stream_links(DETECT_STREAM_ID, &links)
        .expect("its links");
    let mut passthrough = detect_stream();
    passthrough.id = P2C_STREAM_ID.to_string();
    passthrough.name = "tls".to_string();
    passthrough.port_first = 8443;
    passthrough.port_last = 8443;
    passthrough.tls_mode = StreamTlsMode::Passthrough;
    passthrough
        .match_rules
        .retain(|rule| rule.matcher.kind().reads_tls());
    store
        .create_stream(&passthrough)
        .expect("a passthrough stream");

    let (mode, rules, acknowledged, deadline) = read_by_1_11_2(&raw, DETECT_STREAM_ID);
    assert!(V1_11_2_TLS_MODES.contains(&mode.as_str()), "{mode}");
    assert_eq!(
        (mode.as_str(), rules.as_str(), acknowledged, deadline),
        ("none", "[]", false, None),
        "1.11.2 refuses rules, an acknowledgement or a deadline on a stream of mode none"
    );
    let (mode, rules, acknowledged, deadline) = read_by_1_11_2(&raw, P2C_STREAM_ID);
    assert_eq!(mode, "passthrough");
    assert!(acknowledged);
    assert_eq!(deadline, Some(4_000));
    let rules: Vec<serde_json::Value> =
        serde_json::from_str(&rules).expect("the passthrough rules are JSON");
    assert_eq!(rules.len(), passthrough.match_rules.len());
    for rule in &rules {
        let kind = rule["matcher"]["kind"].as_str().expect("a kind");
        assert!(V1_11_2_MATCHER_KINDS.contains(&kind), "{kind}");
    }
    let linked: Vec<Option<String>> = raw
        .prepare("SELECT rule FROM stream_backends WHERE stream_id = ?1 ORDER BY backend_id")
        .expect("the link select prepares")
        .query_map(rusqlite::params![DETECT_STREAM_ID], |row| row.get(0))
        .expect("the link select runs")
        .collect::<Result<_, _>>()
        .expect("the links read");
    assert_eq!(
        linked,
        vec![Some("ssh".to_string()), Some("tls".to_string())],
        "the links name rules 1.11.2 finds on no stream of mode none"
    );

    assert_eq!(
        store.get_stream(DETECT_STREAM_ID).expect("reads"),
        Some(detect)
    );
    assert_eq!(
        store.get_stream(P2C_STREAM_ID).expect("reads"),
        Some(passthrough)
    );
    assert_eq!(store.list_streams().expect("the list holds").len(), 2);
}

/// A detect stream edited by a rolled-back 1.11.2 node, on a column of
/// its own, is still a detect stream once this release reopens the
/// database; one that node switched to passthrough is a passthrough
/// stream.
#[test]
fn a_detect_stream_survives_a_1_11_2_edit_and_yields_to_its_mode_switch() {
    use lorica_config::models::StreamTlsMode;

    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let path = dir.path().join("lorica.db");
    let store = ConfigStore::open(&path, None).expect("test setup: a database at head");
    store
        .create_stream(&detect_stream())
        .expect("a detect stream");
    drop(store);

    let raw = Connection::open(&path).expect("raw open");
    raw.execute(
        "UPDATE streams SET idle_timeout_s = 30 WHERE id = ?1",
        rusqlite::params![DETECT_STREAM_ID],
    )
    .expect("the 1.11.2 stream update runs");
    drop(raw);
    let store = ConfigStore::open(&path, None).expect("the re-upgrade opens");
    let read = store
        .get_stream(DETECT_STREAM_ID)
        .expect("reads")
        .expect("kept");
    assert_eq!(read.tls_mode, StreamTlsMode::Detect);
    assert_eq!(read.idle_timeout_s, 30);
    assert_eq!(read.match_rules, detect_stream().match_rules);
    drop(store);

    let raw = Connection::open(&path).expect("raw open");
    raw.execute(
        "UPDATE streams SET tls_mode = 'passthrough',
             match_rules = '[{\"name\":\"tls\",\"matcher\":{\"kind\":\"tls\",
                 \"server_names\":[\"app.example.com\"],\"alpn\":[]}}]'
         WHERE id = ?1",
        rusqlite::params![DETECT_STREAM_ID],
    )
    .expect("the 1.11.2 switch to passthrough runs");
    drop(raw);
    let store = ConfigStore::open(&path, None).expect("the re-upgrade opens");
    let read = store
        .get_stream(DETECT_STREAM_ID)
        .expect("reads")
        .expect("kept");
    assert_eq!(read.tls_mode, StreamTlsMode::Passthrough);
    assert_eq!(read.match_rules.len(), 1);
    read.validate().expect("the 1.11.2 edit is a valid stream");
}
