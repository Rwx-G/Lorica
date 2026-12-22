//! Row-to-struct conversion helpers shared across the `store`
//! submodules. These free functions translate a `rusqlite::Row` into a
//! typed domain model, performing enum parsing, JSON decoding of
//! column-typed fields, and datetime parsing. They are `pub(super)` so
//! every sibling file under `store/` can re-use them without leaking
//! implementation details to the rest of the crate.

use std::str::FromStr;

use chrono::{DateTime, NaiveDateTime, Utc};

use crate::error::{ConfigError, Result};
use crate::models::*;

/// Parse a datetime string from SQLite into a UTC `DateTime`.
///
/// Accepts two formats:
///
/// 1. **RFC3339** (canonical, e.g. `2026-04-17T19:13:17Z` or
///    `2026-04-17T19:13:17+00:00`). This is what every Rust writer in
///    the codebase emits via `DateTime::to_rfc3339()`.
///
/// 2. **SQLite SQL-plain** (`2026-04-17 19:13:17`, space separator, no
///    timezone). SQLite's `datetime('now')` - used as the `DEFAULT`
///    on several schema columns and as a raw SQL fragment in older
///    paths - produces this format. Interpreted as UTC. A historical
///    ACME renewal path (`certs.rs::reassign_certificate`) wrote this
///    format and caused every worker to crash-loop on the next
///    config reload; the write side was fixed to emit RFC3339 but
///    legacy rows may still carry the old format, hence the fallback
///    here to keep future loads crash-safe.
pub(super) fn parse_datetime(s: &str) -> Result<DateTime<Utc>> {
    // Canonical path: RFC3339 with explicit timezone.
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.with_timezone(&Utc));
    }
    // Fallback: SQLite SQL-plain. Parse as naive, assume UTC - matches
    // SQLite's documented convention for `datetime('now')`.
    if let Ok(naive) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
        return Ok(naive.and_utc());
    }
    // Some SQLite builds emit fractional seconds. Try that shape too.
    if let Ok(naive) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f") {
        return Ok(naive.and_utc());
    }
    Err(ConfigError::Corrupt(format!(
        "stored datetime '{s}' is neither RFC3339 (2026-04-17T19:13:17Z) nor SQLite format (2026-04-17 19:13:17)"
    )))
}

/// Parse an optional RFC3339 datetime string.
pub(super) fn parse_optional_datetime(s: Option<String>) -> Result<Option<DateTime<Utc>>> {
    match s {
        Some(s) => Ok(Some(parse_datetime(&s)?)),
        None => Ok(None),
    }
}

/// Decode an optional JSON-encoded column into a typed value.
///
/// `None` (SQL NULL, or a column absent on a pre-migration bisect
/// build) yields `Ok(None)`. A present-but-malformed blob yields an
/// error rather than silently degrading to `None`. The distinction
/// matters for security-bearing fields (mTLS, rate limit, geoip,
/// bot protection): a silent downgrade to `None` would disable the
/// protection on a route meant to enforce it. A load error is caught
/// by the two-phase config reload, which keeps the previously
/// committed config active instead of serving the route unprotected.
///
/// The error is [`ConfigError::Corrupt`], not `Validation`: this code
/// wrote the blob, so a blob that will not decode says the database is
/// damaged or was written by a newer schema. The API turns that into a
/// 500, which is the honest answer; as a 422 it told an operator their
/// request was wrong when nothing about the request was.
pub(super) fn parse_optional_json_field<T: serde::de::DeserializeOwned>(
    raw: Option<String>,
    field: &str,
) -> Result<Option<T>> {
    match raw {
        Some(s) => serde_json::from_str(&s)
            .map(Some)
            .map_err(|e| ConfigError::Corrupt(format!("invalid {field} JSON: {e}"))),
        None => Ok(None),
    }
}

/// Decode one NOT NULL JSON column of a row into a typed value.
///
/// `entity` names the table's subject and `field` the column, so the
/// error reads the way the four call sites used to spell it by hand
/// ("invalid capture emit JSON", "invalid oidc issuer scopes JSON").
///
/// A malformed column is an error rather than a default everywhere this
/// is used, and for one reason in every case: these columns carry the
/// authority or the ceiling of the row they belong to (a rule's
/// redaction list and size caps, a token's scopes and CIDRs, an issuer's
/// bound claims, an environment's owner). Degrading one to "empty"
/// either strands the row or widens what it reaches, and neither is a
/// safe reading of a corrupted blob. Same stance as
/// [`parse_optional_json_field`], which draws the NULL / malformed line
/// for the nullable columns, and the same [`ConfigError::Corrupt`] for
/// the same reason: both failures here, the column that will not read
/// and the blob that will not decode, are facts about the database and
/// not about the request that happened to touch the row.
pub(super) fn json_column<T: serde::de::DeserializeOwned>(
    row: &rusqlite::Row<'_>,
    index: usize,
    entity: &str,
    field: &str,
) -> Result<T> {
    let raw: String = row
        .get(index)
        .map_err(|e| ConfigError::Corrupt(format!("{entity} {field} unreadable: {e}")))?;
    serde_json::from_str(&raw)
        .map_err(|e| ConfigError::Corrupt(format!("invalid {entity} {field} JSON: {e}")))
}

/// The `load_balancing` and `load_balancing_ext` columns `algorithm` is
/// written to, on routes and on streams alike (Story 12.13).
///
/// A 1.11.x binary reads `load_balancing` with `LoadBalancing::from_str`
/// and takes a value it does not know as [`ConfigError::Corrupt`], which
/// fails `list_routes` and `list_streams` whole: one such row would keep
/// a rolled-back node from starting, or unbind every stream on it. So
/// `load_balancing` only ever holds an algorithm 1.11.x knows, and one it
/// does not goes to `load_balancing_ext`, beside the 1.11.x algorithm a
/// rolled-back node serves in its place. No wildcard arm: a new variant
/// decides here which column a 1.11.x binary would read it from.
pub(super) fn load_balancing_to_columns(
    algorithm: &LoadBalancing,
) -> (&'static str, Option<&'static str>) {
    match algorithm {
        LoadBalancing::RoundRobin
        | LoadBalancing::ConsistentHash
        | LoadBalancing::Random
        | LoadBalancing::PeakEwma
        | LoadBalancing::LeastConn => (algorithm.as_str(), None),
        LoadBalancing::P2c => (LoadBalancing::LeastConn.as_str(), Some(algorithm.as_str())),
    }
}

/// The algorithm a row stores, read back from the two columns
/// [`load_balancing_to_columns`] writes. `what` names the column in an
/// error ("load_balancing", "stream load_balancing"), `id` the row in a
/// warning.
///
/// `load_balancing_ext` is honoured only when it names an algorithm this
/// binary knows and `load_balancing` still holds the value the writer
/// pairs it with. A 1.11.x binary edits `load_balancing` and never names
/// `load_balancing_ext`, so a row it changed after a rollback carries a
/// stale `ext` beside a different `load_balancing`: that edit is what
/// the row now means, and it survives the roll-forward. A value a newer
/// release wrote is read as the `load_balancing` beside it, as a 1.11.x
/// binary reads this release's.
pub(super) fn load_balancing_from_columns(
    stored: &str,
    ext: Option<&str>,
    what: &str,
    id: &str,
) -> Result<LoadBalancing> {
    let base = LoadBalancing::from_str(stored)
        .map_err(|e| ConfigError::Corrupt(format!("stored {what} is invalid: {e}")))?;
    let Some(raw) = ext else {
        return Ok(base);
    };
    match LoadBalancing::from_str(raw) {
        Ok(extended) if load_balancing_to_columns(&extended).0 == stored => Ok(extended),
        Ok(_) => Ok(base),
        Err(_) => {
            tracing::warn!(
                id,
                stored,
                ext = raw,
                "stored {what}_ext is not an algorithm this version knows; \
                 serving the row by its {what}"
            );
            Ok(base)
        }
    }
}

pub(super) fn row_to_route(row: &rusqlite::Row<'_>) -> Result<Route> {
    let hostname_aliases_json: String = row.get(11)?;
    let hostname_aliases: Vec<String> = serde_json::from_str(&hostname_aliases_json)
        .map_err(|e| ConfigError::Corrupt(format!("invalid hostname_aliases JSON: {e}")))?;

    let proxy_headers_json: String = row.get(12)?;
    let proxy_headers: std::collections::HashMap<String, String> =
        serde_json::from_str(&proxy_headers_json)
            .map_err(|e| ConfigError::Corrupt(format!("invalid proxy_headers JSON: {e}")))?;

    let response_headers_json: String = row.get(13)?;
    let response_headers: std::collections::HashMap<String, String> =
        serde_json::from_str(&response_headers_json)
            .map_err(|e| ConfigError::Corrupt(format!("invalid response_headers JSON: {e}")))?;

    let proxy_headers_remove_json: String = row.get(23)?;
    let proxy_headers_remove: Vec<String> = serde_json::from_str(&proxy_headers_remove_json)
        .map_err(|e| ConfigError::Corrupt(format!("invalid proxy_headers_remove JSON: {e}")))?;

    let response_headers_remove_json: String = row.get(24)?;
    let response_headers_remove: Vec<String> = serde_json::from_str(&response_headers_remove_json)
        .map_err(|e| ConfigError::Corrupt(format!("invalid response_headers_remove JSON: {e}")))?;

    let ip_allowlist_json: String = row.get(29)?;
    let ip_allowlist: Vec<String> = serde_json::from_str(&ip_allowlist_json)
        .map_err(|e| ConfigError::Corrupt(format!("invalid ip_allowlist JSON: {e}")))?;

    let ip_denylist_json: String = row.get(30)?;
    let ip_denylist: Vec<String> = serde_json::from_str(&ip_denylist_json)
        .map_err(|e| ConfigError::Corrupt(format!("invalid ip_denylist JSON: {e}")))?;

    let cors_allowed_origins_json: String = row.get(31)?;
    let cors_allowed_origins: Vec<String> = serde_json::from_str(&cors_allowed_origins_json)
        .map_err(|e| ConfigError::Corrupt(format!("invalid cors_allowed_origins JSON: {e}")))?;

    let cors_allowed_methods_json: String = row.get(32)?;
    let cors_allowed_methods: Vec<String> = serde_json::from_str(&cors_allowed_methods_json)
        .map_err(|e| ConfigError::Corrupt(format!("invalid cors_allowed_methods JSON: {e}")))?;

    let path_rules_json: String = row.get(45)?;
    let path_rules: Vec<PathRule> = serde_json::from_str(&path_rules_json)
        .map_err(|e| ConfigError::Corrupt(format!("invalid path_rules JSON: {e}")))?;
    let return_status: Option<u16> = row.get::<_, Option<i32>>(46)?.map(|v| v as u16);
    let id: String = row.get(0)?;
    // Column index 77 (Story 12.13 migration V86), read with column 4.
    let load_balancing = load_balancing_from_columns(
        &row.get::<_, String>(4)?,
        row.get::<_, Option<String>>(77)?.as_deref(),
        "load_balancing",
        &id,
    )?;

    Ok(Route {
        id,
        hostname: row.get(1)?,
        path_prefix: row.get(2)?,
        certificate_id: row.get(3)?,
        load_balancing,
        waf_enabled: row.get(5)?,
        waf_mode: WafMode::from_str(&row.get::<_, String>(6)?)
            .map_err(|e| ConfigError::Corrupt(format!("stored waf_mode is invalid: {e}")))?,
        enabled: row.get(7)?,
        force_https: row.get(8)?,
        redirect_hostname: row.get(9)?,
        redirect_to: row.get(10)?,
        hostname_aliases,
        proxy_headers,
        response_headers,
        security_headers: row.get(14)?,
        connect_timeout_s: row.get(15)?,
        read_timeout_s: row.get(16)?,
        send_timeout_s: row.get(17)?,
        strip_path_prefix: row.get(18)?,
        add_path_prefix: row.get(19)?,
        path_rewrite_pattern: row.get(20)?,
        path_rewrite_replacement: row.get(21)?,
        access_log_enabled: row.get(22)?,
        proxy_headers_remove,
        response_headers_remove,
        max_request_body_bytes: row.get::<_, Option<i64>>(25)?.map(|v| v as u64),
        websocket_enabled: row.get(26)?,
        rate_limit_rps: row.get::<_, Option<i32>>(27)?.map(|v| v as u32),
        rate_limit_burst: row.get::<_, Option<i32>>(28)?.map(|v| v as u32),
        ip_allowlist,
        ip_denylist,
        cors_allowed_origins,
        cors_allowed_methods,
        cors_max_age_s: row.get(33)?,
        compression_enabled: row.get(34)?,
        retry_attempts: row.get::<_, Option<i32>>(35)?.map(|v| v as u32),
        cache_enabled: row.get(36)?,
        cache_ttl_s: row.get(37)?,
        cache_max_bytes: row.get(38)?,
        max_connections: row.get::<_, Option<i32>>(39)?.map(|v| v as u32),
        slowloris_threshold_ms: row.get(40)?,
        auto_ban_threshold: row.get::<_, Option<i32>>(41)?.map(|v| v as u32),
        auto_ban_duration_s: row.get(42)?,
        path_rules,
        return_status,
        sticky_session: row.get::<_, bool>(47).unwrap_or(false),
        basic_auth_username: row.get::<_, Option<String>>(48).unwrap_or(None),
        basic_auth_password_hash: row.get::<_, Option<String>>(49).unwrap_or(None),
        stale_while_revalidate_s: row.get::<_, i32>(50).unwrap_or(10),
        stale_if_error_s: row.get::<_, i32>(51).unwrap_or(60),
        retry_on_methods: {
            let json: String = row
                .get::<_, String>(52)
                .unwrap_or_else(|_| "[]".to_string());
            serde_json::from_str(&json).unwrap_or_default()
        },
        maintenance_mode: row.get::<_, bool>(53).unwrap_or(false),
        error_page_html: row.get::<_, Option<String>>(54).unwrap_or(None),
        cache_vary_headers: {
            let json: String = row
                .get::<_, String>(55)
                .unwrap_or_else(|_| "[]".to_string());
            serde_json::from_str(&json).unwrap_or_default()
        },
        header_rules: {
            let json: String = row
                .get::<_, String>(56)
                .unwrap_or_else(|_| "[]".to_string());
            serde_json::from_str(&json).unwrap_or_default()
        },
        traffic_splits: {
            let json: String = row
                .get::<_, String>(57)
                .unwrap_or_else(|_| "[]".to_string());
            serde_json::from_str(&json).unwrap_or_default()
        },
        // Columns 58-64 are optional JSON blobs added by later
        // migrations. `row.get(...).unwrap_or(None)` tolerates the
        // column being absent on a pre-migration bisect build, but a
        // present-but-corrupt blob is a hard error (see
        // `parse_optional_json_field`): a silent downgrade to `None`
        // would disable a security feature on a route meant to enforce
        // it. The two-phase reload keeps the prior config on error.
        forward_auth: parse_optional_json_field(
            row.get::<_, Option<String>>(58).unwrap_or(None),
            "forward_auth",
        )?,
        mirror: parse_optional_json_field(
            row.get::<_, Option<String>>(59).unwrap_or(None),
            "mirror",
        )?,
        response_rewrite: parse_optional_json_field(
            row.get::<_, Option<String>>(60).unwrap_or(None),
            "response_rewrite",
        )?,
        mtls: parse_optional_json_field(row.get::<_, Option<String>>(61).unwrap_or(None), "mtls")?,
        rate_limit: parse_optional_json_field(
            row.get::<_, Option<String>>(62).unwrap_or(None),
            "rate_limit",
        )?,
        geoip: parse_optional_json_field(
            row.get::<_, Option<String>>(63).unwrap_or(None),
            "geoip",
        )?,
        bot_protection: parse_optional_json_field(
            row.get::<_, Option<String>>(64).unwrap_or(None),
            "bot_protection",
        )?,
        group_name: {
            // Column index 65 (v1.4.1 migration V37). Free-form
            // operator-supplied classification string, empty = ungrouped.
            // `unwrap_or_default` covers rows that pre-date the V37
            // migration on a bisect build.
            row.get::<_, String>(65).unwrap_or_default()
        },
        ai_bot_policy: {
            // Column index 66 (Story 8.2 migration V39). Stored as
            // lowercase enum string ("off" / "deny" / "log") or NULL.
            // `unwrap_or(None)` covers pre-V39 rows on a bisect build.
            row.get::<_, Option<String>>(66)
                .unwrap_or(None)
                .and_then(|s| match s.as_str() {
                    "off" => Some(AiBotPolicy::Off),
                    "deny" => Some(AiBotPolicy::Deny),
                    "log" => Some(AiBotPolicy::Log),
                    _ => None,
                })
        },
        ai_bot_spoofed_fallback: {
            // Column index 67 (Story 8.2 migration V39).
            row.get::<_, Option<String>>(67)
                .unwrap_or(None)
                .and_then(|s| match s.as_str() {
                    "deny" => Some(SpoofedFallback::Deny),
                    "log" => Some(SpoofedFallback::Log),
                    "allow" => Some(SpoofedFallback::Allow),
                    _ => None,
                })
        },
        serve_robots_txt: {
            // Column index 68 (Story 8.2 migration V41). 0 = false
            // (default, passthrough to backend), 1 = true (Lorica
            // intercepts and serves a registry-driven body).
            row.get::<_, i32>(68).unwrap_or(0) != 0
        },
        node_selector: {
            // Column index 69 (Story 9.4 migration V52). JSON array of
            // node names, `[]` = fleet-wide. Same tolerance as
            // `group_name`: a pre-V52 row on a bisect build reads as
            // fleet-wide, which is the pre-9.4 behaviour.
            let json: String = row
                .get::<_, String>(69)
                .unwrap_or_else(|_| "[]".to_string());
            serde_json::from_str(&json).unwrap_or_default()
        },
        // Column index 70 (Story 10.4 migration V58). NULL is
        // operator-managed. A present-but-corrupt mark is a hard error
        // like the security blobs above: silently reading it as `None`
        // would let the dashboard edit a row the next pipeline `PUT`
        // will overwrite.
        managed_by: parse_optional_json_field(
            row.get::<_, Option<String>>(70).unwrap_or(None),
            "managed_by",
        )?,
        // Column index 71 (Story 10.6 migration V61). `None` means
        // "use the crate default", which is also what a pre-V61 row on
        // a bisect build reads as, so `unwrap_or(None)` loses nothing.
        waf_body_scan_max_bytes: row
            .get::<_, Option<i64>>(71)
            .unwrap_or(None)
            .map(|v| v as u64),
        // Column index 72 (migration V69, NOT NULL DEFAULT 0). 0 =
        // case-sensitive, what every route written before it was
        // matched as. A read error is a hard error, as `managed_by` is:
        // read as `false`, it would narrow what the route's prefix and
        // rules hold without a word.
        case_insensitive_paths: row.get::<_, i32>(72)? != 0,
        // Columns 73 to 76 (migration V81, NOT NULL with defaults:
        // every encoding in the order the proxy picked them before,
        // and level 6, what it compressed at). A read error is a hard
        // error, so a corrupt list never silently changes the codings
        // a route answers with.
        compression_encodings: {
            let json: String = row.get(73)?;
            serde_json::from_str(&json).map_err(|e| {
                ConfigError::Corrupt(format!("invalid compression_encodings JSON: {e}"))
            })?
        },
        compression_gzip_level: row.get(74)?,
        compression_brotli_level: row.get(75)?,
        compression_zstd_level: row.get(76)?,
        created_at: parse_datetime(&row.get::<_, String>(43)?)?,
        updated_at: parse_datetime(&row.get::<_, String>(44)?)?,
    })
}

/// `health_check_enabled_ext` for a check aimed at a `health_check_port`
/// on a kind 1.11.x knows: it never reads the column, so it would probe
/// the traffic port instead.
const EXT_CHECK_PORT: i64 = 1;
/// `health_check_enabled_ext` for a UDP check, with or without a check
/// port: 1.11.x reads the kind as one it does not know, and so as a TCP
/// connect.
const EXT_UDP_KIND: i64 = 2;

/// Why a 1.11.x binary would probe a backend wrongly if it probed it at
/// all (Story 12.14), as the `health_check_enabled_ext` value naming it,
/// or `None` when it would probe it right. A wrong probe marks a
/// healthy UDP or portless backend down and takes it out of the pool.
fn hidden_from_1_11_because(check: &HealthCheck, port: Option<u16>) -> Option<i64> {
    if check.probes_over_udp() {
        Some(EXT_UDP_KIND)
    } else if port.is_some() {
        Some(EXT_CHECK_PORT)
    } else {
        None
    }
}

/// The `health_check_enabled` and `health_check_enabled_ext` columns a
/// backend's one logical `health_check_enabled` is written to (Story
/// 12.14).
///
/// A 1.11.x binary probes every backend whose `health_check_enabled`
/// column is set. So an enabled check it cannot run correctly is stored
/// as `health_check_enabled = 0` with `health_check_enabled_ext` naming
/// why ([`EXT_UDP_KIND`] or [`EXT_CHECK_PORT`]), and a rolled-back node
/// serves that backend with passive detection only. Any other backend
/// stores its flag as before and `ext` NULL.
pub(super) fn health_check_enabled_to_columns(backend: &Backend) -> (bool, Option<i64>) {
    match hidden_from_1_11_because(&backend.health_check, backend.health_check_port) {
        Some(reason) if backend.health_check_enabled => (false, Some(reason)),
        _ => (backend.health_check_enabled, None),
    }
}

/// The logical `health_check_enabled` a row stores, read back from the
/// two columns [`health_check_enabled_to_columns`] writes, beside the
/// check and the check port the row is read as.
///
/// `ext` is honoured only while the legacy column is 0 and the reason it
/// names still holds: [`EXT_UDP_KIND`] while the stored check is still a
/// UDP kind, [`EXT_CHECK_PORT`] while a check port is still set. A 1.11.x
/// binary edits `health_check_enabled` and the check, never `ext` nor
/// the port: a row it switched on reads as on, and a row whose UDP check
/// it replaced (with `tcp_connect`, or its path written over the typed
/// check, see [`HealthCheck::reconcile`]) reads as it left it, off,
/// whether or not a check port is set.
///
/// One edit does not survive: a 1.11.x node that switches a port-checked
/// backend on and then off again leaves a row identical to one it never
/// touched (legacy 0, `ext` and the port as written), so it reads back
/// as on.
pub(super) fn health_check_enabled_from_columns(
    legacy: bool,
    ext: Option<i64>,
    check: &HealthCheck,
    port: Option<u16>,
) -> bool {
    legacy
        || match ext {
            Some(EXT_UDP_KIND) => check.probes_over_udp(),
            Some(EXT_CHECK_PORT) => port.is_some(),
            _ => false,
        }
}

pub(super) fn row_to_backend(row: &rusqlite::Row<'_>) -> Result<Backend> {
    let health_check_path: Option<String> = row.get(8)?;
    // Column index 18 (Story 12.1 migration V72): NULL on every row a
    // 1.10.6 or earlier binary wrote. Reconciled against the path here,
    // once, so every reader sees one consistent pair (D-2).
    //
    // A definition this binary cannot parse reads as absent, so the
    // legacy path decides, rather than failing every backend read: it is
    // a kind a newer release added (a rollback, the same case the path
    // column exists for), and a probe is not an authority whose
    // corruption must fail closed.
    let raw_check = row.get::<_, Option<String>>(18).unwrap_or(None);
    let stored_check: Option<HealthCheck> =
        match parse_optional_json_field(raw_check, "health_check_json") {
            Ok(check) => check,
            Err(e) => {
                tracing::warn!(
                    backend_id = %row.get::<_, String>(0).unwrap_or_default(),
                    error = %e,
                    "stored health check definition is not one this version knows; \
                     reading the backend by its health_check_path"
                );
                None
            }
        };
    let health_check = HealthCheck::reconcile(stored_check, health_check_path.as_deref());
    // Columns 19 and 20 (Story 12.14 migration V88): NULL on every row
    // written before them and on every row a 1.11.x binary inserted.
    // A port outside 1..=65535 is no row any writer stored: a damaged
    // database, refused as one.
    let health_check_port = match row.get::<_, Option<i64>>(19)? {
        None => None,
        Some(port) => Some(
            u16::try_from(port)
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| {
                    ConfigError::Corrupt(format!("stored health_check_port {port} is not a port"))
                })?,
        ),
    };
    let health_check_enabled = health_check_enabled_from_columns(
        row.get(6)?,
        row.get::<_, Option<i64>>(20)?,
        &health_check,
        health_check_port,
    );
    Ok(Backend {
        id: row.get(0)?,
        address: row.get(1)?,
        name: row.get(2)?,
        group_name: row.get(3)?,
        weight: row.get(4)?,
        health_status: HealthStatus::from_str(&row.get::<_, String>(5)?)
            .map_err(|e| ConfigError::Corrupt(format!("stored health_status is invalid: {e}")))?,
        health_check_enabled,
        health_check_interval_s: row.get(7)?,
        health_check_port,
        health_check_path,
        health_check,
        lifecycle_state: LifecycleState::from_str(&row.get::<_, String>(9)?)
            .map_err(|e| ConfigError::Corrupt(format!("stored lifecycle_state is invalid: {e}")))?,
        active_connections: row.get(10)?,
        tls_upstream: row.get(11)?,
        created_at: parse_datetime(&row.get::<_, String>(12)?)?,
        updated_at: parse_datetime(&row.get::<_, String>(13)?)?,
        h2_upstream: row.get(14)?,
        tls_sni: {
            let s: String = row.get(15)?;
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        },
        tls_skip_verify: row.get::<_, bool>(16).unwrap_or(false),
        // Column index 17 (Story 10.4 migration V58); same contract as
        // the route column.
        managed_by: parse_optional_json_field(
            row.get::<_, Option<String>>(17).unwrap_or(None),
            "managed_by",
        )?,
    })
}

pub(super) fn row_to_notification_config(row: &rusqlite::Row<'_>) -> Result<NotificationConfig> {
    let alert_json: String = row.get(4)?;
    let alert_types: Vec<String> = serde_json::from_str(&alert_json)
        .map_err(|e| ConfigError::Corrupt(format!("invalid alert_types JSON: {e}")))?;
    Ok(NotificationConfig {
        id: row.get(0)?,
        channel: NotificationChannel::from_str(&row.get::<_, String>(1)?)
            .map_err(|e| ConfigError::Corrupt(format!("stored channel is invalid: {e}")))?,
        enabled: row.get(2)?,
        config: row.get(3)?,
        alert_types,
    })
}

pub(super) fn row_to_user_preference(row: &rusqlite::Row<'_>) -> Result<UserPreference> {
    Ok(UserPreference {
        id: row.get(0)?,
        preference_key: row.get(1)?,
        value: PreferenceValue::from_str(&row.get::<_, String>(2)?)
            .map_err(|e| ConfigError::Corrupt(format!("stored preference value invalid: {e}")))?,
        created_at: parse_datetime(&row.get::<_, String>(3)?)?,
        updated_at: parse_datetime(&row.get::<_, String>(4)?)?,
    })
}

/// Column order matches `USER_COLUMNS` in `store/users.rs`:
/// id, username, password_hash, role, must_change_password,
/// created_at, last_login_at, disabled_at, created_by.
pub(super) fn row_to_user(row: &rusqlite::Row<'_>) -> Result<User> {
    use std::str::FromStr;
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        role: Role::from_str(&row.get::<_, String>(3)?)
            .map_err(|e| ConfigError::Corrupt(format!("stored user role is invalid: {e}")))?,
        must_change_password: row.get(4)?,
        created_at: parse_datetime(&row.get::<_, String>(5)?)?,
        last_login_at: parse_optional_datetime(row.get(6)?)?,
        disabled_at: parse_optional_datetime(row.get(7)?)?,
        created_by: row.get(8)?,
    })
}

pub(super) fn row_to_load_test_config(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<LoadTestConfig>> {
    let headers_json: String = row.get(4)?;
    let headers: std::collections::HashMap<String, String> =
        match serde_json::from_str(&headers_json) {
            Ok(h) => h,
            Err(e) => {
                return Ok(Err(ConfigError::Corrupt(format!(
                    "invalid headers JSON: {e}"
                ))))
            }
        };
    Ok(Ok(LoadTestConfig {
        id: row.get(0)?,
        name: row.get(1)?,
        target_url: row.get(2)?,
        method: row.get(3)?,
        headers,
        body: row.get(5)?,
        concurrency: row.get(6)?,
        requests_per_second: row.get(7)?,
        duration_s: row.get(8)?,
        error_threshold_pct: row.get(9)?,
        schedule_cron: row.get(10)?,
        enabled: row.get(11)?,
        created_at: match parse_datetime(&row.get::<_, String>(12)?) {
            Ok(dt) => dt,
            Err(e) => return Ok(Err(e)),
        },
        updated_at: match parse_datetime(&row.get::<_, String>(13)?) {
            Ok(dt) => dt,
            Err(e) => return Ok(Err(e)),
        },
    }))
}

pub(super) fn row_to_load_test_result(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<LoadTestResult>> {
    Ok(Ok(LoadTestResult {
        id: row.get(0)?,
        config_id: row.get(1)?,
        started_at: match parse_datetime(&row.get::<_, String>(2)?) {
            Ok(dt) => dt,
            Err(e) => return Ok(Err(e)),
        },
        finished_at: match parse_datetime(&row.get::<_, String>(3)?) {
            Ok(dt) => dt,
            Err(e) => return Ok(Err(e)),
        },
        total_requests: row.get(4)?,
        successful_requests: row.get(5)?,
        failed_requests: row.get(6)?,
        avg_latency_ms: row.get(7)?,
        p50_latency_ms: row.get(8)?,
        p95_latency_ms: row.get(9)?,
        p99_latency_ms: row.get(10)?,
        min_latency_ms: row.get(11)?,
        max_latency_ms: row.get(12)?,
        throughput_rps: row.get(13)?,
        aborted: row.get(14)?,
        abort_reason: row.get(15)?,
    }))
}

pub(super) fn row_to_probe_config(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<ProbeConfig>> {
    Ok(Ok(ProbeConfig {
        id: row.get(0)?,
        route_id: row.get(1)?,
        method: row.get(2)?,
        path: row.get(3)?,
        expected_status: row.get(4)?,
        interval_s: row.get(5)?,
        timeout_ms: row.get(6)?,
        enabled: row.get(7)?,
        created_at: match parse_datetime(&row.get::<_, String>(8)?) {
            Ok(dt) => dt,
            Err(e) => return Ok(Err(e)),
        },
        updated_at: match parse_datetime(&row.get::<_, String>(9)?) {
            Ok(dt) => dt,
            Err(e) => return Ok(Err(e)),
        },
    }))
}

pub(super) fn row_to_sla_bucket(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<SlaBucket>> {
    Ok(Ok(SlaBucket {
        id: row.get(0)?,
        route_id: row.get(1)?,
        bucket_start: match parse_datetime(&row.get::<_, String>(2)?) {
            Ok(dt) => dt,
            Err(e) => return Ok(Err(e)),
        },
        request_count: row.get(3)?,
        success_count: row.get(4)?,
        error_count: row.get(5)?,
        latency_sum_ms: row.get(6)?,
        latency_min_ms: row.get(7)?,
        latency_max_ms: row.get(8)?,
        latency_p50_ms: row.get(9)?,
        latency_p95_ms: row.get(10)?,
        latency_p99_ms: row.get(11)?,
        source: row.get(12)?,
        cfg_max_latency_ms: row.get(13)?,
        cfg_status_min: row.get(14)?,
        cfg_status_max: row.get(15)?,
        cfg_target_pct: row.get(16)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_optional_json_field_absent_is_none() {
        let parsed: Option<Vec<String>> =
            parse_optional_json_field(None, "field").expect("absent is a valid state");
        assert_eq!(parsed, None);
    }

    #[test]
    fn parse_optional_json_field_valid_parses() {
        let parsed: Option<Vec<String>> =
            parse_optional_json_field(Some(r#"["a","b"]"#.to_string()), "field")
                .expect("valid JSON parses");
        assert_eq!(parsed, Some(vec!["a".to_string(), "b".to_string()]));
    }

    #[test]
    fn parse_optional_json_field_corrupt_fails_closed() {
        let parsed: Result<Option<Vec<String>>> =
            parse_optional_json_field(Some("{not valid json".to_string()), "mtls");
        assert!(
            parsed.is_err(),
            "a corrupt security blob must fail closed, not silently degrade to None"
        );
    }

    #[test]
    fn parse_datetime_rfc3339_z() {
        let dt = parse_datetime("2026-04-17T19:13:17Z").expect("rfc3339 with Z");
        assert_eq!(dt.to_rfc3339(), "2026-04-17T19:13:17+00:00");
    }

    #[test]
    fn parse_datetime_rfc3339_offset() {
        let dt = parse_datetime("2026-04-17T21:13:17+02:00").expect("rfc3339 with offset");
        assert_eq!(dt.to_rfc3339(), "2026-04-17T19:13:17+00:00");
    }

    #[test]
    fn parse_datetime_sqlite_plain() {
        // SQLite's datetime('now') emits this exact shape. A historical
        // ACME renewal path wrote it to routes.updated_at and every
        // worker crash-looped on the next reload. The fallback here
        // keeps the load crash-safe if any row still carries the
        // legacy format.
        let dt = parse_datetime("2026-04-17 19:13:17").expect("sqlite plain");
        assert_eq!(dt.to_rfc3339(), "2026-04-17T19:13:17+00:00");
    }

    #[test]
    fn parse_datetime_sqlite_plain_fractional() {
        let dt = parse_datetime("2026-04-17 19:13:17.123").expect("sqlite plain + ms");
        assert_eq!(dt.to_rfc3339(), "2026-04-17T19:13:17.123+00:00");
    }

    #[test]
    fn parse_datetime_garbage_rejected() {
        let err = parse_datetime("not a datetime").expect_err("garbage should reject");
        // A timestamp column this process wrote and can no longer read is a
        // damaged row, not a caller mistake, so the API must answer 500.
        assert!(
            matches!(err, ConfigError::Corrupt(ref msg) if msg.contains("stored datetime")),
            "{err:?}"
        );
    }

    #[test]
    fn parse_datetime_empty_rejected() {
        assert!(parse_datetime("").is_err());
    }

    #[test]
    fn parse_optional_datetime_none() {
        let got = parse_optional_datetime(None).expect("None ok");
        assert!(got.is_none());
    }

    #[test]
    fn parse_optional_datetime_some_sqlite_plain() {
        let got = parse_optional_datetime(Some("2026-04-17 19:13:17".to_string()))
            .expect("Some sqlite plain ok");
        assert!(got.is_some());
    }
}
