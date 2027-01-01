//! Global settings, notification channels, and per-user UI preferences endpoints.

use axum::extract::Extension;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::db::{db_blocking, log_db_blocking};
use crate::error::{json_data, json_data_with_status, ApiError};
use crate::extract::{JsonBody, PathParams};
use crate::middleware::auth::Session;
use crate::server::AppState;

// ---- Settings field bounds (single source of truth) ----
//
// Story 8.10 AC #7. The numeric ranges and enum choice sets of the
// operator-tunable settings live in
// `lorica_config::validation::settings::bounds`, read by
// `update_settings` (the validator), by `settings_schema` (the
// `GET /api/v1/settings/schema` payload) and by the TOML import, which
// holds a whole settings document to them. Defaults are read from
// `GlobalSettings::default()`.
use lorica_config::validation::settings::bounds::*;
use lorica_config::validation::settings::{SettingBound, SETTING_BOUNDS};

/// Build the machine-readable settings schema (Story 8.10 AC #7).
///
/// Returns a JSON object keyed by field name; each value carries a
/// `type` (`"integer"` / `"number"` / `"boolean"` / `"string"` /
/// `"enum"`), optional numeric `min` / `max`, a `default`, and, for
/// enum fields, the `choices` array. Every integer field and its bounds
/// come from
/// [`SETTING_BOUNDS`](lorica_config::validation::settings::SETTING_BOUNDS),
/// the list `update_settings` and the import are held to; the other
/// bounds from the shared constants; defaults from
/// [`GlobalSettings::default`].
///
/// `ip_blocklist_source_url` is published as a `string` whose
/// `default` is the source an unset value fetches, with its
/// `max_length` and the `schemes` it may use, and
/// `ip_blocklist_extra_source_urls` as a `list` of the same with its
/// `max_items`; `otlp_service_name` as a
/// `string` with its `default` and its `max_length` in bytes.
///
/// Two more keys describe the document rather than a field:
/// [`BUILTIN_SECURITY_PRESETS_KEY`], the built-in presets with their
/// headers, and [`NODE_LOCAL_FIELDS_KEY`], the settings that never
/// replicate.
///
/// # Examples
///
/// ```
/// let schema = lorica_api::settings::settings_schema();
/// assert_eq!(
///     schema["header_timeout_s"]["max"],
///     lorica_config::validation::settings::bounds::HEADER_TIMEOUT_S_MAX
/// );
/// ```
pub fn settings_schema() -> serde_json::Value {
    let d: lorica_config::models::GlobalSettings = lorica_config::models::GlobalSettings::default();
    let defaults: serde_json::Value = serde_json::to_value(&d).unwrap_or_default();
    let mut schema: serde_json::Value = serde_json::json!({
        "log_level": {
            "type": "enum",
            "choices": LOG_LEVEL_CHOICES,
            "default": d.log_level,
        },
        "sla_purge_enabled": {
            "type": "boolean",
            "default": d.sla_purge_enabled,
        },
        "password_require_complexity": {
            "type": "boolean",
            "default": d.password_require_complexity,
        },
        "stream_transfer_on_upgrade": {
            "type": "boolean",
            "default": d.stream_transfer_on_upgrade,
        },
        "otlp_protocol": {
            "type": "enum",
            "choices": OTLP_PROTOCOL_CHOICES,
            "default": d.otlp_protocol,
        },
        "otlp_sampling_ratio": {
            "type": "number",
            "min": OTLP_SAMPLING_RATIO_MIN,
            "max": OTLP_SAMPLING_RATIO_MAX,
            "default": d.otlp_sampling_ratio,
        },
        "ai_bot_treat_spoofed_as": {
            "type": "enum",
            "choices": SPOOFED_FALLBACK_CHOICES,
            "default": d.ai_bot_treat_spoofed_as,
        },
        "syslog_transport": {
            "type": "enum",
            "choices": SYSLOG_TRANSPORT_CHOICES,
            "default": d.syslog_transport,
        },
        "ip_blocklist_source_url": {
            "type": "string",
            "default": d.ip_blocklist_source(),
            "max_length": IP_BLOCKLIST_SOURCE_URL_MAX_LEN,
            "schemes": IP_BLOCKLIST_SOURCE_SCHEMES,
        },
        "ip_blocklist_extra_source_urls": {
            "type": "list",
            "default": d.ip_blocklist_extra_source_urls,
            "max_items": IP_BLOCKLIST_EXTRA_SOURCES_MAX,
            "max_length": IP_BLOCKLIST_SOURCE_URL_MAX_LEN,
            "schemes": IP_BLOCKLIST_SOURCE_SCHEMES,
        },
        "otlp_service_name": {
            "type": "string",
            "default": d.otlp_service_name,
            "max_length": OTLP_SERVICE_NAME_MAX_LEN,
        },
    });
    if let Some(fields) = schema.as_object_mut() {
        for SettingBound { key, min, max } in SETTING_BOUNDS {
            fields.insert(
                (*key).to_string(),
                serde_json::json!({
                    "type": "integer",
                    "min": min,
                    "max": max,
                    "default": defaults[*key],
                }),
            );
        }
        // The write spells the per-IP cap's "none" as 0 (a JSON `null`
        // reads as an absent field), so that is the default a form
        // starts from.
        fields["connection_limits_per_ip"]["default"] =
            serde_json::json!(d.connection_limits_per_ip.unwrap_or(0));
        // Two keys that describe the document rather than one field of
        // it. No setting carries either name, which a test holds.
        fields.insert(
            BUILTIN_SECURITY_PRESETS_KEY.to_string(),
            serde_json::to_value(lorica_config::models::builtin_security_presets())
                .unwrap_or_default(),
        );
        fields.insert(
            NODE_LOCAL_FIELDS_KEY.to_string(),
            serde_json::json!(lorica_config::canonical::node_local_setting_fields()),
        );
    }
    schema
}

/// The schema key carrying the built-in security header presets, each
/// as `{ name, headers }` with the headers it emits (review B13): read
/// from the presets the proxy applies, so a label cannot describe a
/// header set the proxy does not send.
pub const BUILTIN_SECURITY_PRESETS_KEY: &str = "builtin_security_presets";

/// The schema key carrying the settings that never replicate, from
/// [`lorica_config::canonical::node_local_setting_fields`] (review I3).
/// Every other setting is fleet-wide.
pub const NODE_LOCAL_FIELDS_KEY: &str = "node_local_fields";

/// GET /api/v1/settings/schema - return the operator-tunable global
/// settings field bounds (Story 8.10 AC #7).
///
/// Read-only metadata; no store access. Gated like `GET /settings`
/// (Viewer+) by the authorize middleware since the path falls under
/// the GET/HEAD Viewer default before the settings-write SuperAdmin
/// overlay. The dashboard consumes this to render input constraints
/// instead of hardcoding them.
pub async fn get_settings_schema() -> Json<serde_json::Value> {
    json_data(settings_schema())
}

// ---- Global Settings ----

/// GET /api/v1/settings - return the global settings document.
///
/// `bot_hmac_secret_hex` is scrubbed before serialisation (v1.5.1
/// audit H-1). The field's own doc on `GlobalSettings` claims this
/// scrub was already in place ; it was not. A leaked hex secret is
/// equivalent to a forgeable bot-protection cookie for every IP
/// across every route until the next certificate renewal rotates it.
///
/// Three-state output (H-1 followup) so a consumer can tell apart
/// "secret never initialised" from "secret in place but masked" :
///
/// - `""` (empty string) - secret has not been generated yet
///   (fresh boot, or import of a historical export with the field
///   already empty). The next reload will populate it.
/// - `"**REDACTED**"` (the same sentinel the TOML exporter uses)
///   - secret is set in the store but withheld from the response.
///
/// The actual hex value is never returned by this endpoint and
/// `UpdateSettingsRequest` does not expose a write path either,
/// so the secret stays inside the store + cookie-signing code.
pub async fn get_settings(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut settings = db_blocking(&state.store, move |store| store.get_global_settings()).await?;
    mask_settings_secrets(&mut settings);
    if session.role < lorica_config::models::Role::Operator {
        withhold_sink_topology(&mut settings);
        withhold_blocklist_source(&mut settings);
    }
    Ok(json_data(settings))
}

/// Blank the configured IP blocklist source for a Viewer, as
/// `GET /waf/blocklist` does: an internal mirror's address, or a feed
/// whose query string its owner treats as a key, is shown to the roles
/// that act on the blocklist, not to the least-trusted one. A Viewer
/// reads `null`, as for the built-in feed.
fn withhold_blocklist_source(settings: &mut lorica_config::models::GlobalSettings) {
    settings.ip_blocklist_source_url = None;
    settings.ip_blocklist_extra_source_urls.clear();
}

/// Blank the log pipeline's topology for a Viewer (Epic 9 close,
/// backlog #54 decided): where the SIEM and the OTLP collector are,
/// the CA and client certificate the syslog sink presents, and the
/// static structured-data parameters, which name environments and
/// sites. None of it is a secret in the credential sense, all of it is
/// reconnaissance for the least-trusted role, and a Viewer edits
/// nothing here. The floor of `GET /settings` itself stays Viewer:
/// the dashboard reads it for every role.
fn withhold_sink_topology(settings: &mut lorica_config::models::GlobalSettings) {
    settings.syslog_endpoint = None;
    settings.syslog_tls_ca_pem = None;
    settings.syslog_tls_client_cert_pem = None;
    settings.syslog_extra_sd = None;
    settings.otlp_endpoint = None;
}

/// Replace every secret field of a settings row with the
/// `**REDACTED**` sentinel before serialisation. Applied by BOTH the
/// GET and the PUT response paths: the PUT handler used to return the
/// merged row unmasked, handing the raw bot HMAC secret / scrape
/// token / syslog client key / OTLP auth header back to the caller on
/// every save (QA finding, CWE-200). The write path treats the
/// sentinel as "leave unchanged", so a masked value round-trips
/// safely.
///
/// `bot_hmac_secret_hex` keeps its three-state contract (v1.5.1 audit
/// H-1): empty = never initialised, sentinel = set but withheld.
pub(crate) fn mask_settings_secrets(settings: &mut lorica_config::models::GlobalSettings) {
    settings.bot_hmac_secret_hex = if settings.bot_hmac_secret_hex.is_empty() {
        String::new()
    } else {
        "**REDACTED**".to_string()
    };
    // Story 8.8 AC #4: a leaked scrape token grants unauthenticated
    // /metrics access when metrics_require_auth is on. `None` stays
    // `None`, a configured value becomes the sentinel.
    settings.prometheus_scrape_token = settings
        .prometheus_scrape_token
        .as_ref()
        .map(|_| "**REDACTED**".to_string());
    // Story 9.8 AC #8: log-sink secrets get the same treatment.
    settings.syslog_tls_client_key_pem = settings
        .syslog_tls_client_key_pem
        .as_ref()
        .map(|_| "**REDACTED**".to_string());
    settings.otlp_logs_auth_header = settings
        .otlp_logs_auth_header
        .as_ref()
        .map(|_| "**REDACTED**".to_string());
}

/// JSON body for `PUT /api/v1/settings`. Only the supplied fields are
/// mutated ; each field mirrors the matching
/// [`lorica_config::models::GlobalSettings`] key.
///
/// `Serialize` exists solely for the audit-log payload hash (Story
/// 8.9): the request body carries no secret (there is no write path
/// for `bot_hmac_secret_hex`), unlike the full `GlobalSettings` row.
#[derive(Deserialize, Serialize)]
pub struct UpdateSettingsRequest {
    /// Management API TCP port.
    pub management_port: Option<u16>,
    /// `tracing` subscriber filter.
    pub log_level: Option<String>,
    /// Default health-check interval (s) for new backends.
    pub default_health_check_interval_s: Option<i32>,
    /// Cap on concurrent backend health-check probes.
    pub health_max_concurrent_probes: Option<i32>,
    /// Cert expiry warning threshold (days).
    pub cert_warning_days: Option<i32>,
    /// Cert expiry critical threshold (days).
    pub cert_critical_days: Option<i32>,
    /// Hard cap on global concurrent connections (0 = unlimited).
    pub max_global_connections: Option<i32>,
    /// Proxy-wide flood threshold (RPS).
    pub flood_threshold_rps: Option<i32>,
    /// Per-IP admission rate enforced during flood mode (Story 8.10
    /// AC #2). `0` = auto (`flood_threshold_rps / 2`).
    pub flood_strict_rps: Option<u32>,
    /// Global header-phase read timeout in seconds (Story 8.10 AC #1).
    pub header_timeout_s: Option<u32>,
    /// Downstream idle timeout in seconds, HTTP/1.1 keepalive and
    /// HTTP/2 (backlog #82).
    pub downstream_idle_timeout_s: Option<u32>,
    /// Deadline (s) of a stream connection drain (Story 12.2).
    pub worker_drain_timeout_s: Option<u32>,
    /// Stream listening sockets allowed per node (Story 12.2).
    pub stream_listen_socket_cap: Option<u32>,
    /// Whether a hot upgrade transfers established stream connections
    /// and sessions to the new generation (Story 12.16).
    pub stream_transfer_on_upgrade: Option<bool>,
    /// Bound (ms) on each step of a live transfer's outgoing side (Story
    /// 12.16).
    pub stream_transfer_timeout_ms: Option<u32>,
    /// Cap on concurrent synthetic probes (backlog #89).
    pub max_active_probes: Option<i32>,
    /// Load-test concurrency above which a run asks for confirmation
    /// (backlog #89).
    pub loadtest_max_concurrency: Option<i32>,
    /// Load-test duration (s) above which a run asks for confirmation
    /// (backlog #89).
    pub loadtest_max_duration_s: Option<i32>,
    /// Load-test request rate above which a run asks for confirmation
    /// (backlog #89).
    pub loadtest_max_rps: Option<i32>,
    /// Days of audit-log history kept (Story 8.9 AC #9). `0` keeps it
    /// forever.
    pub audit_log_retention_days: Option<u32>,
    /// Simultaneous connections allowed from one source IP, per worker
    /// (Story 8.9 AC #5). `0` lifts the cap; absent leaves it as stored.
    pub connection_limits_per_ip: Option<u32>,
    /// Global cap on pending bot challenges (Story 8.9 AC #6).
    pub bot_stash_max_entries: Option<u32>,
    /// Per-prefix cap on pending bot challenges (Story 8.9 AC #6).
    pub bot_stash_per_prefix_max: Option<u32>,
    /// Per-route cap on in-flight mirror sub-requests (Story 8.9 AC #7).
    pub mirror_max_concurrent_per_route: Option<u32>,
    /// Global cap on in-flight mirror sub-requests (Story 8.9 AC #7).
    pub mirror_max_concurrent_global: Option<u32>,
    /// Number of WAF blocks before auto-ban.
    pub waf_ban_threshold: Option<i32>,
    /// WAF auto-ban duration (s).
    pub waf_ban_duration_s: Option<i32>,
    /// Retention cap on the persistent access-log buffer.
    pub access_log_retention: Option<i64>,
    /// Retention cap on the persistent WAF-event buffer.
    pub waf_event_retention: Option<i64>,
    /// Retention cap on the stream access log (Story 12.9), `0`
    /// unlimited. Its own setting so a chatty UDP stream cannot evict
    /// HTTP rows, nor the reverse.
    pub stream_access_log_retention: Option<i64>,
    /// Toggle the periodic SLA bucket purge.
    pub sla_purge_enabled: Option<bool>,
    /// SLA bucket retention window (days).
    pub sla_purge_retention_days: Option<i32>,
    /// Purge schedule (`"first_of_month"`, `"daily"`, or day number).
    pub sla_purge_schedule: Option<String>,
    /// Operator-defined security-header presets.
    pub custom_security_presets: Option<Vec<lorica_config::models::SecurityHeaderPreset>>,
    /// CIDRs of trusted reverse proxies (XFF parsing gate).
    pub trusted_proxies: Option<Vec<String>>,
    /// Story 12.8. PROXY protocol mode of the HTTP listener (`off`,
    /// `required`, `optional`). Node-local; applies to connections
    /// accepted after the save.
    pub proxy_protocol_http: Option<lorica_config::models::ProxyProtocolMode>,
    /// Story 12.8. PROXY protocol mode of the HTTPS listener.
    pub proxy_protocol_https: Option<lorica_config::models::ProxyProtocolMode>,
    /// Story 12.8. Peers allowed to send a PROXY header. Never `/0`, and
    /// not empty while either mode is on (checked on the merged result).
    pub proxy_protocol_trusted_cidrs: Option<Vec<String>>,
    /// IPs / CIDRs that bypass WAF + rate-limit + auto-ban.
    pub waf_whitelist_ips: Option<Vec<String>>,
    /// CIDRs denied at TCP accept time.
    pub connection_deny_cidrs: Option<Vec<String>>,
    /// CIDRs allowed at TCP accept time (default-deny when non-empty).
    pub connection_allow_cidrs: Option<Vec<String>>,
    /// Source networks allowed to reach the automation API listener
    /// (`--automation-listen`). Always default-deny: the listener
    /// refuses to open while this is empty.
    ///
    /// Applied live. A narrower list bites on the next accepted
    /// connection, with no restart, which is what an incident needs.
    /// Emptying it does NOT close the socket: an empty allow list
    /// reads as default-allow, so the listener keeps the previous list
    /// and logs at ERROR rather than widening itself to every source.
    /// Stopping the plane means dropping `--automation-listen`.
    pub automation_allowed_cidrs: Option<Vec<String>>,
    /// OTLP collector endpoint URL.
    pub otlp_endpoint: Option<String>,
    /// OTLP transport protocol (`grpc` / `http-proto` / `http-json`).
    pub otlp_protocol: Option<String>,
    /// OTel `service.name` attribute.
    pub otlp_service_name: Option<String>,
    /// Head sampler ratio (0.0..=1.0).
    pub otlp_sampling_ratio: Option<f64>,
    /// Filesystem path to the GeoIP `.mmdb`.
    pub geoip_db_path: Option<String>,
    /// Whether Lorica auto-updates the GeoIP DB.
    pub geoip_auto_update_enabled: Option<bool>,
    /// Filesystem path to the ASN `.mmdb`.
    pub asn_db_path: Option<String>,
    /// Whether Lorica auto-updates the ASN DB.
    pub asn_auto_update_enabled: Option<bool>,
    /// Toggle filesystem cert export.
    pub cert_export_enabled: Option<bool>,
    /// Absolute path of the export directory.
    pub cert_export_dir: Option<String>,
    /// Owner uid applied to exported files. Absent keeps the stored
    /// value; `null` clears it, so the export keeps the process uid.
    #[serde(
        default,
        deserialize_with = "absent_or_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub cert_export_owner_uid: Option<Option<u32>>,
    /// Group gid applied to exported files. Absent keeps the stored
    /// value; `null` clears it, so the export keeps the process gid.
    #[serde(
        default,
        deserialize_with = "absent_or_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub cert_export_group_gid: Option<Option<u32>>,
    /// Octal file mode for exported `.pem` files.
    pub cert_export_file_mode: Option<u32>,
    /// Octal directory mode for the export root + per-hostname dirs.
    pub cert_export_dir_mode: Option<u32>,
    /// Story 8.2 AC #3. Default applied when an AI-bot crawler's
    /// verification (Rdns / IpRanges) fails. Per-route override
    /// available via `Route.ai_bot_spoofed_fallback`.
    pub ai_bot_treat_spoofed_as: Option<lorica_config::models::SpoofedFallback>,
    /// Story 8.2 AC #11. Inject `X-Lorica-Verified-Bot` +
    /// `X-Lorica-Bot-Verification` headers upstream on
    /// verification-confirmed AI-bot requests.
    pub ai_bot_inject_headers: Option<bool>,
    /// Story 8.4. Absolute path to the Ed25519 public key the
    /// hot-upgrade endpoint verifies uploaded binaries against. An
    /// empty (after trim) value clears it, disabling hot binary
    /// upgrade. Without this write path the operator could never
    /// configure a signing key and every upload returned 400.
    pub upgrade_signing_pubkey_path: Option<String>,
    /// Story 8.8 AC #4. Require auth on `/metrics`.
    pub metrics_require_auth: Option<bool>,
    /// Story 8.3 AC #8, review B11. Minimum length of a password set
    /// from now on; stored hashes are never re-checked. Bounds: the
    /// schema's `password_min_length`.
    pub password_min_length: Option<u32>,
    /// Story 8.3 AC #8, review B11. Require an upper-case letter, a
    /// lower-case letter, a digit and a symbol in a password set from
    /// now on.
    pub password_require_complexity: Option<bool>,
    /// Story 8.8 AC #4. Static bearer token accepted on `/metrics`.
    /// An empty (after trim) value clears the token. The masking
    /// sentinel `**REDACTED**` returned by `GET /settings` is treated
    /// as "leave unchanged" so a dashboard round-trip never clobbers
    /// the stored token.
    pub prometheus_scrape_token: Option<String>,
    /// Story 8.8 AC #2. Absolute path to the operator management-TLS
    /// certificate chain (PEM). Empty clears it.
    pub management_cert_pem_path: Option<String>,
    /// Story 8.8 AC #2. Absolute path to the operator management-TLS
    /// private key (PEM). Empty clears it.
    pub management_key_pem_path: Option<String>,
    /// Story 9.8 AC #1. Syslog collector `host:port`. Empty clears it
    /// (sink disabled).
    pub syslog_endpoint: Option<String>,
    /// Story 9.8 AC #1. Syslog transport (`udp` / `tcp` / `tcp-tls`).
    pub syslog_transport: Option<String>,
    /// Story 9.8 AC #1. RFC 5424 facility code (0-23).
    pub syslog_facility: Option<u32>,
    /// Story 9.8 AC #1. Severity for access-log messages (0-7).
    pub syslog_severity_access: Option<u32>,
    /// Story 9.8 AC #1. Severity for WAF-event messages (0-7).
    pub syslog_severity_waf: Option<u32>,
    /// Story 9.8 AC #1. Severity for audit messages (0-7).
    pub syslog_severity_audit: Option<u32>,
    /// Story 9.8 AC #1. Ship access logs to syslog.
    pub syslog_access_enabled: Option<bool>,
    /// Story 9.8 AC #1. Ship WAF events to syslog.
    pub syslog_waf_enabled: Option<bool>,
    /// Story 9.8 AC #1. Ship audit entries to syslog.
    pub syslog_audit_enabled: Option<bool>,
    /// Backlog #50. Ship traffic capture records to syslog.
    pub syslog_capture_enabled: Option<bool>,
    /// Story 12.9 D-d. Ship stream access-log rows to syslog.
    pub syslog_stream_enabled: Option<bool>,
    /// Story 9.8 AC #1. PEM CA bundle trusted for `tcp-tls`. Empty
    /// clears it (platform trust store).
    pub syslog_tls_ca_pem: Option<String>,
    /// Story 9.8 AC #1. PEM client certificate chain for collector
    /// mTLS. Empty clears it.
    pub syslog_tls_client_cert_pem: Option<String>,
    /// Story 9.8 AC #8. PEM client key paired with the client
    /// certificate. Secret: empty clears, the `**REDACTED**` sentinel
    /// leaves the stored value unchanged.
    pub syslog_tls_client_key_pem: Option<String>,
    /// Story 9.8 AC #1. Extra static structured-data parameters as
    /// comma-separated `key=value` pairs. Empty clears.
    pub syslog_extra_sd: Option<String>,
    /// Story 9.8 AC #2. Export logs as OTLP log records to the
    /// `otlp_endpoint` collector (needs a binary built with
    /// `--features otel`).
    pub otlp_logs_enabled: Option<bool>,
    /// Story 9.8 AC #8. `Authorization` header for the OTLP logs
    /// exporter. Secret: empty clears, `**REDACTED**` leaves
    /// unchanged.
    pub otlp_logs_auth_header: Option<String>,
    /// Backlog #50. Ship access-log rows on the OTLP logs lane.
    pub otlp_logs_access_enabled: Option<bool>,
    /// Backlog #50. Ship WAF events on the OTLP logs lane.
    pub otlp_logs_waf_enabled: Option<bool>,
    /// Backlog #50. Ship audit entries on the OTLP logs lane.
    pub otlp_logs_audit_enabled: Option<bool>,
    /// Backlog #50. Ship traffic capture records on the OTLP logs
    /// lane.
    pub otlp_logs_capture_enabled: Option<bool>,
    /// Story 12.9 D-d. Ship stream access-log rows on the OTLP logs
    /// lane.
    pub otlp_logs_stream_enabled: Option<bool>,
    /// Story 10.6 AC #7. Process-wide ceiling, in bytes, on every
    /// in-flight WAF body-scan buffer taken together. A request that
    /// would push the total past it is forwarded UNSCANNED rather than
    /// refused, so lowering this trades inspection coverage for memory,
    /// never availability. Per process: under `--workers N` the
    /// effective fleet ceiling is N times this value.
    pub waf_body_scan_max_inflight_bytes: Option<u64>,
    /// Issue #74. Where the IP blocklist is fetched from: `http` or
    /// `https`, a host, no credentials. Empty (after trim) returns to the
    /// built-in feed. Any other scheme, a URL carrying credentials or one
    /// past the schema's `max_length` is a 400; a plaintext `http` URL is
    /// accepted and logged. A change makes every node fetch the list from
    /// it on the reload it signals, when the blocklist is on. Shown to
    /// Operators and above, withheld from a Viewer.
    pub ip_blocklist_source_url: Option<String>,
    /// Issue #88. More sources fetched beside `ip_blocklist_source_url`,
    /// each under its rule, at most the schema's `max_items`; the node
    /// enforces the union. The list given replaces the stored one, `[]`
    /// clears it. Blank entries and repeats are dropped.
    pub ip_blocklist_extra_source_urls: Option<Vec<String>>,
    /// Issue #74. Seconds between two blocklist fetches by one node.
    /// Bounds: the schema's `ip_blocklist_refresh_interval_s`. Applied on
    /// the reload the write signals, without a restart.
    pub ip_blocklist_refresh_interval_s: Option<u32>,
}

/// Read a field that tells an absent key from a JSON `null`: with
/// `#[serde(default)]` an absent key stays `None`, and this makes a
/// present key `Some`, `null` included (`Some(None)`).
///
/// Plain `Option<T>` cannot do it: serde reads `null` as `None`, the
/// same as absent, which is why a stored owner uid could never be
/// cleared.
fn absent_or_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// PUT /api/v1/settings - patch the global settings document and trigger a proxy reload.
///
/// The whole of the write is [`update_settings_as`], with the session
/// as the actor; this wrapper answers the stored row with its secrets
/// masked.
pub async fn update_settings(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<UpdateSettingsRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // The management router runs this request as one unit a hung-up
    // client cannot split (`db::detach_mutations`), so the commit, the
    // reload signal and the audit row land together.
    let change = update_settings_as(
        &state,
        &audit_ctx,
        body,
        crate::preview::WriteMode::Apply,
        SettingsAuditTarget::ChangedKeys,
        |_, _| Ok(()),
    )
    .await?;
    let mut settings = change.after;
    mask_settings_secrets(&mut settings);
    Ok(json_data(settings))
}

/// The settings document before a write and after it, unmasked: each
/// caller decides what of it to answer. After a preview, `after` is
/// the document as the write would have stored it.
pub(crate) struct SettingsChange {
    /// The document as it was read under the store lock.
    pub(crate) before: lorica_config::models::GlobalSettings,
    /// The document with the patch applied and validated.
    pub(crate) after: lorica_config::models::GlobalSettings,
}

/// What the `settings.update` audit row names as its target id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsAuditTarget {
    /// The keys whose stored value the write changed, sorted and
    /// comma-separated, names only: the payload itself is only ever
    /// hashed, and the dashboard's write reaches secrets, so a value
    /// never reaches the row.
    ChangedKeys,
    /// `key:old->new` for each key whose stored value the write
    /// changed, sorted and comma-separated (Story 11.3). Only for a
    /// caller that can change nothing but non-secret scalars, which the
    /// admin tier's allowlist guarantees: without the values the row
    /// says a retention moved and not whether it moved to 1 or to ten
    /// million.
    ChangedValues,
}

/// The whole of [`update_settings`] as `actor`, split out so the
/// automation plane's admin tier (Story 11.3) runs the dashboard's own
/// validators, reload signal and audit row rather than a second copy of
/// them, the way the route and backend writes were split in Story 11.2.
///
/// Field application order matters: it matches the historical inline
/// sequence so any future cross-field validation keeps seeing earlier
/// assignments. Bound inconsistencies inherited from that inline era
/// are kept on purpose (normalising them is a behaviour change) and
/// flagged with `// NOTE: bound drift` comments for the next audit.
///
/// `caller_bounds` sees the stored document and the patched one, under
/// the store lock, before the cross-field checks: a caller narrower
/// than the dashboard (the admin tier) refuses there what it may not
/// set, on the document it is about to write, so nothing can move
/// between its check and the write. The dashboard passes a check that
/// accepts everything.
///
/// The syslog TLS connector is built only when the patch names a
/// `syslog_*` field. A write that touches none leaves the sink as
/// stored, so it is not refused over sink material it did not send,
/// and the refusal does not describe that material to it.
///
/// A write that changes no stored value writes nothing: no store
/// write, no reload signal, no audit row, and the document answered
/// as it stands.
///
/// In [`crate::preview::WriteMode::Preview`] every validator runs,
/// the caller's bounds, the cross-field checks and the syslog TLS build
/// included, and the function stops before the store, the reload
/// signal, the cleartext warning and the audit row.
pub(crate) async fn update_settings_as(
    state: &AppState,
    actor: &crate::audit::AuditContext,
    body: UpdateSettingsRequest,
    mode: crate::preview::WriteMode,
    audit_target: SettingsAuditTarget,
    caller_bounds: impl FnOnce(
            &lorica_config::models::GlobalSettings,
            &lorica_config::models::GlobalSettings,
        ) -> Result<(), ApiError>
        + Send
        + 'static,
) -> Result<SettingsChange, ApiError> {
    // Audit payload = the PATCH body (secret-free by construction),
    // never the resulting GlobalSettings row (carries
    // `bot_hmac_secret_hex`). Serialized before the closure consumes
    // the body; recorded only after the mutation succeeds.
    let audit_after = serde_json::to_value(&body).ok();
    let touches_syslog = audit_after
        .as_ref()
        .and_then(serde_json::Value::as_object)
        .is_some_and(|patch| {
            patch
                .iter()
                .any(|(key, value)| key.starts_with("syslog_") && !value.is_null())
        });
    // The whole get -> validate/assign -> update sequence is sync and
    // runs in one closure on the blocking pool; the store mutex hold
    // window is unchanged.
    let (before, settings, changed) = db_blocking(&state.store, move |store| {
        let mut settings = store.get_global_settings()?;
        let before = settings.clone();

        // NOTE: bound drift - no validation; port 0 is accepted.
        apply_plain(body.management_port, &mut settings.management_port);
        apply_string_choice(
            body.log_level,
            &mut settings.log_level,
            &LOG_LEVEL_CHOICES,
            "log_level",
        )?;
        apply_ranged_i32(
            body.default_health_check_interval_s,
            &mut settings.default_health_check_interval_s,
            DEFAULT_HEALTH_CHECK_INTERVAL_S_MIN..=DEFAULT_HEALTH_CHECK_INTERVAL_S_MAX,
            &format!(
                "default_health_check_interval_s must be in {DEFAULT_HEALTH_CHECK_INTERVAL_S_MIN}..={DEFAULT_HEALTH_CHECK_INTERVAL_S_MAX}"
            ),
        )?;
        apply_ranged_i32(
            body.health_max_concurrent_probes,
            &mut settings.health_max_concurrent_probes,
            HEALTH_MAX_CONCURRENT_PROBES_MIN..=HEALTH_MAX_CONCURRENT_PROBES_MAX,
            &format!(
                "health_max_concurrent_probes must be in {HEALTH_MAX_CONCURRENT_PROBES_MIN}..={HEALTH_MAX_CONCURRENT_PROBES_MAX}"
            ),
        )?;
        // The warning > critical rule is `validate_cross_fields`'.
        apply_ranged_i32(
            body.cert_warning_days,
            &mut settings.cert_warning_days,
            CERT_WARNING_DAYS_MIN..=CERT_WARNING_DAYS_MAX,
            &format!("cert_warning_days must be in {CERT_WARNING_DAYS_MIN}..={CERT_WARNING_DAYS_MAX}"),
        )?;
        apply_ranged_i32(
            body.cert_critical_days,
            &mut settings.cert_critical_days,
            CERT_CRITICAL_DAYS_MIN..=CERT_CRITICAL_DAYS_MAX,
            &format!("cert_critical_days must be in {CERT_CRITICAL_DAYS_MIN}..={CERT_CRITICAL_DAYS_MAX}"),
        )?;
        apply_ranged_i32(
            body.max_global_connections,
            &mut settings.max_global_connections,
            MAX_GLOBAL_CONNECTIONS_MIN..=MAX_GLOBAL_CONNECTIONS_MAX,
            &format!("max_global_connections must be in {MAX_GLOBAL_CONNECTIONS_MIN}..={MAX_GLOBAL_CONNECTIONS_MAX}"),
        )?;
        apply_ranged_i32(
            body.flood_threshold_rps,
            &mut settings.flood_threshold_rps,
            FLOOD_THRESHOLD_RPS_MIN..=FLOOD_THRESHOLD_RPS_MAX,
            &format!("flood_threshold_rps must be in {FLOOD_THRESHOLD_RPS_MIN}..={FLOOD_THRESHOLD_RPS_MAX}"),
        )?;
        // Story 8.10 AC #2. `0` is accepted and means "auto"
        // (`flood_threshold_rps / 2`), resolved at enforcement time.
        apply_ranged_u32(
            body.flood_strict_rps,
            &mut settings.flood_strict_rps,
            FLOOD_STRICT_RPS_MIN..=FLOOD_STRICT_RPS_MAX,
            &format!("flood_strict_rps must be in {FLOOD_STRICT_RPS_MIN}..={FLOOD_STRICT_RPS_MAX}"),
        )?;
        // Story 8.10 AC #1.
        apply_ranged_u32(
            body.header_timeout_s,
            &mut settings.header_timeout_s,
            HEADER_TIMEOUT_S_MIN..=HEADER_TIMEOUT_S_MAX,
            &format!("header_timeout_s must be in {HEADER_TIMEOUT_S_MIN}..={HEADER_TIMEOUT_S_MAX}"),
        )?;
        apply_ranged(
            body.downstream_idle_timeout_s,
            &mut settings.downstream_idle_timeout_s,
            DOWNSTREAM_IDLE_TIMEOUT_S_MIN..=DOWNSTREAM_IDLE_TIMEOUT_S_MAX,
            "downstream_idle_timeout_s",
        )?;
        apply_ranged(
            body.worker_drain_timeout_s,
            &mut settings.worker_drain_timeout_s,
            WORKER_DRAIN_TIMEOUT_S_MIN..=WORKER_DRAIN_TIMEOUT_S_MAX,
            "worker_drain_timeout_s",
        )?;
        apply_ranged(
            body.stream_listen_socket_cap,
            &mut settings.stream_listen_socket_cap,
            STREAM_LISTEN_SOCKET_CAP_MIN..=STREAM_LISTEN_SOCKET_CAP_MAX,
            "stream_listen_socket_cap",
        )?;
        apply_plain(
            body.stream_transfer_on_upgrade,
            &mut settings.stream_transfer_on_upgrade,
        );
        apply_ranged(
            body.stream_transfer_timeout_ms,
            &mut settings.stream_transfer_timeout_ms,
            STREAM_TRANSFER_TIMEOUT_MS_MIN..=STREAM_TRANSFER_TIMEOUT_MS_MAX,
            "stream_transfer_timeout_ms",
        )?;
        apply_ranged(
            body.max_active_probes,
            &mut settings.max_active_probes,
            MAX_ACTIVE_PROBES_MIN..=MAX_ACTIVE_PROBES_MAX,
            "max_active_probes",
        )?;
        apply_ranged(
            body.loadtest_max_concurrency,
            &mut settings.loadtest_max_concurrency,
            LOADTEST_MAX_CONCURRENCY_MIN..=LOADTEST_MAX_CONCURRENCY_MAX,
            "loadtest_max_concurrency",
        )?;
        apply_ranged(
            body.loadtest_max_duration_s,
            &mut settings.loadtest_max_duration_s,
            LOADTEST_MAX_DURATION_S_MIN..=LOADTEST_MAX_DURATION_S_MAX,
            "loadtest_max_duration_s",
        )?;
        apply_ranged(
            body.loadtest_max_rps,
            &mut settings.loadtest_max_rps,
            LOADTEST_MAX_RPS_MIN..=LOADTEST_MAX_RPS_MAX,
            "loadtest_max_rps",
        )?;
        apply_ranged(
            body.audit_log_retention_days,
            &mut settings.audit_log_retention_days,
            AUDIT_LOG_RETENTION_DAYS_MIN..=AUDIT_LOG_RETENTION_DAYS_MAX,
            "audit_log_retention_days",
        )?;
        // The stored form of "no cap" is `None`; the request spells it
        // `0`, because a JSON `null` reads as an absent field.
        let mut per_ip_limit: u32 = settings.connection_limits_per_ip.unwrap_or(0);
        apply_ranged(
            body.connection_limits_per_ip,
            &mut per_ip_limit,
            CONNECTION_LIMITS_PER_IP_MIN..=CONNECTION_LIMITS_PER_IP_MAX,
            "connection_limits_per_ip",
        )?;
        settings.connection_limits_per_ip = (per_ip_limit > 0).then_some(per_ip_limit);
        apply_ranged(
            body.bot_stash_max_entries,
            &mut settings.bot_stash_max_entries,
            BOT_STASH_MAX_ENTRIES_MIN..=BOT_STASH_MAX_ENTRIES_MAX,
            "bot_stash_max_entries",
        )?;
        apply_ranged(
            body.bot_stash_per_prefix_max,
            &mut settings.bot_stash_per_prefix_max,
            BOT_STASH_PER_PREFIX_MAX_MIN..=BOT_STASH_PER_PREFIX_MAX_MAX,
            "bot_stash_per_prefix_max",
        )?;
        apply_ranged(
            body.mirror_max_concurrent_per_route,
            &mut settings.mirror_max_concurrent_per_route,
            MIRROR_MAX_CONCURRENT_MIN..=MIRROR_MAX_CONCURRENT_MAX,
            "mirror_max_concurrent_per_route",
        )?;
        apply_ranged(
            body.mirror_max_concurrent_global,
            &mut settings.mirror_max_concurrent_global,
            MIRROR_MAX_CONCURRENT_MIN..=MIRROR_MAX_CONCURRENT_MAX,
            "mirror_max_concurrent_global",
        )?;
        apply_ranged_i32(
            body.waf_ban_threshold,
            &mut settings.waf_ban_threshold,
            WAF_BAN_THRESHOLD_MIN..=WAF_BAN_THRESHOLD_MAX,
            &format!("waf_ban_threshold must be in {WAF_BAN_THRESHOLD_MIN}..={WAF_BAN_THRESHOLD_MAX}"),
        )?;
        // NOTE: bound drift - 0 accepted (zero-duration ban), while the
        // interval fields above require >= 1.
        apply_ranged_i32(
            body.waf_ban_duration_s,
            &mut settings.waf_ban_duration_s,
            WAF_BAN_DURATION_S_MIN..=WAF_BAN_DURATION_S_MAX,
            &format!(
                "waf_ban_duration_s must be in {WAF_BAN_DURATION_S_MIN}..={WAF_BAN_DURATION_S_MAX} (30 days)"
            ),
        )?;
        apply_ranged_i64(
            body.access_log_retention,
            &mut settings.access_log_retention,
            ACCESS_LOG_RETENTION_MIN..=ACCESS_LOG_RETENTION_MAX,
            &format!("access_log_retention must be in {ACCESS_LOG_RETENTION_MIN}..={ACCESS_LOG_RETENTION_MAX}"),
        )?;
        apply_ranged_i64(
            body.waf_event_retention,
            &mut settings.waf_event_retention,
            WAF_EVENT_RETENTION_MIN..=WAF_EVENT_RETENTION_MAX,
            &format!("waf_event_retention must be in {WAF_EVENT_RETENTION_MIN}..={WAF_EVENT_RETENTION_MAX}"),
        )?;
        apply_ranged_i64(
            body.stream_access_log_retention,
            &mut settings.stream_access_log_retention,
            STREAM_ACCESS_LOG_RETENTION_MIN..=STREAM_ACCESS_LOG_RETENTION_MAX,
            &format!("stream_access_log_retention must be in {STREAM_ACCESS_LOG_RETENTION_MIN}..={STREAM_ACCESS_LOG_RETENTION_MAX}"),
        )?;
        // Story 10.6 AC #7. Not a secret and not masked: the budget is
        // a capacity figure an operator has to be able to read back to
        // reason about the `skipped_budget` scan outcome.
        apply_ranged(
            body.waf_body_scan_max_inflight_bytes,
            &mut settings.waf_body_scan_max_inflight_bytes,
            WAF_BODY_SCAN_MAX_INFLIGHT_BYTES_MIN..=WAF_BODY_SCAN_MAX_INFLIGHT_BYTES_MAX,
            "waf_body_scan_max_inflight_bytes",
        )?;
        apply_plain(body.sla_purge_enabled, &mut settings.sla_purge_enabled);
        apply_ranged_i32(
            body.sla_purge_retention_days,
            &mut settings.sla_purge_retention_days,
            SLA_PURGE_RETENTION_DAYS_MIN..=SLA_PURGE_RETENTION_DAYS_MAX,
            &format!(
                "sla_purge_retention_days must be in {SLA_PURGE_RETENTION_DAYS_MIN}..={SLA_PURGE_RETENTION_DAYS_MAX} (10 years)"
            ),
        )?;
        apply_sla_purge_schedule(body.sla_purge_schedule, &mut settings.sla_purge_schedule)?;
        apply_security_presets(
            body.custom_security_presets,
            &mut settings.custom_security_presets,
        )?;
        apply_cidr_list(
            body.trusted_proxies,
            &mut settings.trusted_proxies,
            "trusted_proxies",
        )?;
        // Story 12.8. Serde already refused a mode outside the enum; the
        // `/0` and "on with nobody trusted" rules are checked on the
        // merged result below.
        apply_plain(body.proxy_protocol_http, &mut settings.proxy_protocol_http);
        apply_plain(body.proxy_protocol_https, &mut settings.proxy_protocol_https);
        apply_cidr_list(
            body.proxy_protocol_trusted_cidrs,
            &mut settings.proxy_protocol_trusted_cidrs,
            "proxy_protocol_trusted_cidrs",
        )?;
        apply_cidr_list(
            body.waf_whitelist_ips,
            &mut settings.waf_whitelist_ips,
            "waf_whitelist_ips",
        )?;
        apply_cidr_list(
            body.connection_deny_cidrs,
            &mut settings.connection_deny_cidrs,
            "connection_deny_cidrs",
        )?;
        apply_cidr_list(
            body.connection_allow_cidrs,
            &mut settings.connection_allow_cidrs,
            "connection_allow_cidrs",
        )?;
        apply_cidr_list(
            body.automation_allowed_cidrs,
            &mut settings.automation_allowed_cidrs,
            "automation_allowed_cidrs",
        )?;
        apply_otlp_endpoint(body.otlp_endpoint, &mut settings.otlp_endpoint)?;
        apply_string_choice(
            body.otlp_protocol,
            &mut settings.otlp_protocol,
            &OTLP_PROTOCOL_CHOICES,
            "otlp_protocol",
        )?;
        apply_otlp_service_name(body.otlp_service_name, &mut settings.otlp_service_name)?;
        apply_otlp_sampling_ratio(body.otlp_sampling_ratio, &mut settings.otlp_sampling_ratio)?;
        apply_optional_abs_path(body.geoip_db_path, &mut settings.geoip_db_path, "geoip_db_path")?;
        apply_plain(
            body.geoip_auto_update_enabled,
            &mut settings.geoip_auto_update_enabled,
        );
        apply_optional_abs_path(body.asn_db_path, &mut settings.asn_db_path, "asn_db_path")?;
        apply_plain(
            body.asn_auto_update_enabled,
            &mut settings.asn_auto_update_enabled,
        );
        apply_plain(body.cert_export_enabled, &mut settings.cert_export_enabled);
        apply_optional_abs_path(
            body.cert_export_dir,
            &mut settings.cert_export_dir,
            "cert_export_dir",
        )?;
        // NOTE: bound drift - uid/gid persisted without any range or
        // existence check.
        apply_plain(
            body.cert_export_owner_uid,
            &mut settings.cert_export_owner_uid,
        );
        apply_plain(
            body.cert_export_group_gid,
            &mut settings.cert_export_group_gid,
        );
        apply_mode_u32(
            body.cert_export_file_mode,
            &mut settings.cert_export_file_mode,
            "cert_export_file_mode",
        )?;
        apply_mode_u32(
            body.cert_export_dir_mode,
            &mut settings.cert_export_dir_mode,
            "cert_export_dir_mode",
        )?;
        // Story 8.2 AC #3 + AC #11. Serde-derive parsing on
        // `body.ai_bot_treat_spoofed_as` already validates the enum
        // tag ("deny" | "log" | "allow"), so both are passthrough.
        apply_plain(
            body.ai_bot_treat_spoofed_as,
            &mut settings.ai_bot_treat_spoofed_as,
        );
        apply_plain(body.ai_bot_inject_headers, &mut settings.ai_bot_inject_headers);
        // Story 8.4. Mirrors `geoip_db_path` plumbing: absolute-path
        // validation, empty string clears to None.
        apply_optional_abs_path(
            body.upgrade_signing_pubkey_path,
            &mut settings.upgrade_signing_pubkey_path,
            "upgrade_signing_pubkey_path",
        )?;
        // Story 8.8 AC #4 + AC #2.
        apply_plain(body.metrics_require_auth, &mut settings.metrics_require_auth);
        // Review B11. The audit row's changed keys name either field,
        // like every other security setting this write reaches.
        apply_ranged(
            body.password_min_length,
            &mut settings.password_min_length,
            PASSWORD_MIN_LENGTH_MIN..=PASSWORD_MIN_LENGTH_MAX,
            "password_min_length",
        )?;
        apply_plain(
            body.password_require_complexity,
            &mut settings.password_require_complexity,
        );
        apply_secret_token(
            body.prometheus_scrape_token,
            &mut settings.prometheus_scrape_token,
        );
        apply_optional_abs_path(
            body.management_cert_pem_path,
            &mut settings.management_cert_pem_path,
            "management_cert_pem_path",
        )?;
        apply_optional_abs_path(
            body.management_key_pem_path,
            &mut settings.management_key_pem_path,
            "management_key_pem_path",
        )?;
        // Story 9.8: log-export sinks.
        apply_syslog_endpoint(body.syslog_endpoint, &mut settings.syslog_endpoint)?;
        apply_string_choice(
            body.syslog_transport,
            &mut settings.syslog_transport,
            &SYSLOG_TRANSPORT_CHOICES,
            "syslog_transport",
        )?;
        apply_ranged_u32(
            body.syslog_facility,
            &mut settings.syslog_facility,
            0..=SYSLOG_FACILITY_MAX,
            &format!("syslog_facility must be in 0..={SYSLOG_FACILITY_MAX}"),
        )?;
        apply_ranged_u32(
            body.syslog_severity_access,
            &mut settings.syslog_severity_access,
            0..=SYSLOG_SEVERITY_MAX,
            &format!("syslog_severity_access must be in 0..={SYSLOG_SEVERITY_MAX}"),
        )?;
        apply_ranged_u32(
            body.syslog_severity_waf,
            &mut settings.syslog_severity_waf,
            0..=SYSLOG_SEVERITY_MAX,
            &format!("syslog_severity_waf must be in 0..={SYSLOG_SEVERITY_MAX}"),
        )?;
        apply_ranged_u32(
            body.syslog_severity_audit,
            &mut settings.syslog_severity_audit,
            0..=SYSLOG_SEVERITY_MAX,
            &format!("syslog_severity_audit must be in 0..={SYSLOG_SEVERITY_MAX}"),
        )?;
        apply_plain(body.syslog_access_enabled, &mut settings.syslog_access_enabled);
        apply_plain(body.syslog_waf_enabled, &mut settings.syslog_waf_enabled);
        apply_plain(body.syslog_audit_enabled, &mut settings.syslog_audit_enabled);
        apply_plain(
            body.syslog_capture_enabled,
            &mut settings.syslog_capture_enabled,
        );
        apply_plain(
            body.syslog_stream_enabled,
            &mut settings.syslog_stream_enabled,
        );
        apply_optional_pem(
            body.syslog_tls_ca_pem,
            &mut settings.syslog_tls_ca_pem,
            "CERTIFICATE",
            "syslog_tls_ca_pem",
        )?;
        apply_optional_pem(
            body.syslog_tls_client_cert_pem,
            &mut settings.syslog_tls_client_cert_pem,
            "CERTIFICATE",
            "syslog_tls_client_cert_pem",
        )?;
        // Secret semantics (empty clears, sentinel leaves unchanged);
        // PEM shape is checked by the sink when it builds the TLS
        // connector, mirroring how the scrape token skips validation.
        apply_secret_token(
            body.syslog_tls_client_key_pem,
            &mut settings.syslog_tls_client_key_pem,
        );
        apply_syslog_extra_sd(body.syslog_extra_sd, &mut settings.syslog_extra_sd)?;
        apply_plain(body.otlp_logs_enabled, &mut settings.otlp_logs_enabled);
        let otlp_header_sent = body.otlp_logs_auth_header.as_deref().is_some_and(is_new_secret);
        apply_secret_token(body.otlp_logs_auth_header, &mut settings.otlp_logs_auth_header);
        ensure_otlp_header_not_moved(&before, &settings, otlp_header_sent)?;
        apply_plain(
            body.otlp_logs_access_enabled,
            &mut settings.otlp_logs_access_enabled,
        );
        apply_plain(
            body.otlp_logs_waf_enabled,
            &mut settings.otlp_logs_waf_enabled,
        );
        apply_plain(
            body.otlp_logs_audit_enabled,
            &mut settings.otlp_logs_audit_enabled,
        );
        apply_plain(
            body.otlp_logs_capture_enabled,
            &mut settings.otlp_logs_capture_enabled,
        );
        apply_plain(
            body.otlp_logs_stream_enabled,
            &mut settings.otlp_logs_stream_enabled,
        );
        apply_ip_blocklist_source_url(
            body.ip_blocklist_source_url,
            &mut settings.ip_blocklist_source_url,
        )?;
        apply_ip_blocklist_extra_source_urls(
            body.ip_blocklist_extra_source_urls,
            &mut settings.ip_blocklist_extra_source_urls,
        )?;
        apply_ranged(
            body.ip_blocklist_refresh_interval_s,
            &mut settings.ip_blocklist_refresh_interval_s,
            IP_BLOCKLIST_REFRESH_INTERVAL_S_MIN..=IP_BLOCKLIST_REFRESH_INTERVAL_S_MAX,
            "ip_blocklist_refresh_interval_s",
        )?;

        caller_bounds(&before, &settings)?;
        // Cross-field invariants (backlog #48). Per-field bounds are applied
        // above; these reject a partial update that inverts a related pair
        // (e.g. cert warning <= critical) on the merged result.
        settings
            .validate_cross_fields()
            .map_err(ApiError::BadRequest)?;
        // Story 12.8, the shared validator import runs too.
        settings
            .validate_proxy_protocol()
            .map_err(ApiError::BadRequest)?;
        // Refused whether or not log export is on, so a stored config
        // cannot hold a combination that breaks the day it is enabled.
        lorica_config::validation::settings::validate_otlp_logs_transport(&settings).map_err(ApiError::BadRequest)?;
        // A custom preset removed or renamed while a route still names
        // it would strip that route's security headers without a word.
        if settings.custom_security_presets != before.custom_security_presets {
            let routes = store.list_routes()?;
            let stranded = lorica_config::validation::route::routes_losing_their_preset(
                &routes,
                &before.custom_security_presets,
                &settings.custom_security_presets,
            );
            if let Some(route) = stranded.first() {
                return Err(ApiError::Conflict(format!(
                    "custom_security_presets: route {} ({}) uses the security header preset \
                     `{}`; point it at another preset first",
                    route.hostname, route.id, route.security_headers
                )));
            }
        }
        // Only on a write that touches the sink, so a stored sink that
        // stopped loading does not block an unrelated setting.
        if touches_syslog {
            validate_syslog_tls(&settings)?;
        }
        let changed = changed_keys(&before, &settings);
        if !mode.previews() && !changed.is_empty() {
            store.update_global_settings(&settings)?;
        }
        Ok::<_, ApiError>((before, settings, changed))
    })
    .await?;
    if mode.previews() || changed.is_empty() {
        return Ok(SettingsChange {
            before,
            after: settings,
        });
    }
    state.notify_config_changed();

    // Story 9.8 QA (CWE-319 advisory): the exported records carry the
    // audit trail, client IPs and WAF match excerpts; say so loudly
    // when they ride a cleartext transport. Mirrors the plaintext
    // `http://` warning on the OTLP endpoint.
    if settings.syslog_endpoint.is_some() && settings.syslog_transport != "tcp-tls" {
        tracing::warn!(
            transport = %settings.syslog_transport,
            "syslog export configured over a cleartext transport; \
             exported audit/access/WAF records are readable and \
             forgeable on-path - prefer tcp-tls"
        );
    }

    let target_id = match audit_target {
        SettingsAuditTarget::ChangedKeys => changed.join(","),
        SettingsAuditTarget::ChangedValues => changed_values(&before, &settings, &changed),
    };
    crate::audit::record(
        state,
        actor,
        "settings.update",
        ("settings", &target_id),
        None,
        audit_after.as_ref(),
    )
    .await;

    Ok(SettingsChange {
        before,
        after: settings,
    })
}

/// The top-level keys whose value differs between two settings
/// documents, sorted. Names only: a value never reaches a row.
pub(crate) fn changed_keys(
    before: &lorica_config::models::GlobalSettings,
    after: &lorica_config::models::GlobalSettings,
) -> Vec<String> {
    let before = serde_json::to_value(before).unwrap_or_default();
    let after = serde_json::to_value(after).unwrap_or_default();
    let mut keys: Vec<String> = crate::preview::changes_between(&before, &after)
        .as_object()
        .map(|changes| changes.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort_unstable();
    keys
}

/// `key:old->new` for each of `keys`, comma-separated, each value as
/// the document serialises it.
fn changed_values(
    before: &lorica_config::models::GlobalSettings,
    after: &lorica_config::models::GlobalSettings,
    keys: &[String],
) -> String {
    let before = serde_json::to_value(before).unwrap_or_default();
    let after = serde_json::to_value(after).unwrap_or_default();
    keys.iter()
        .map(|key| format!("{key}:{}->{}", before[key], after[key]))
        .collect::<Vec<String>>()
        .join(",")
}

// ---- update_settings field-application helpers ----
//
// Each helper implements one shape of the historical inline
// `if let Some(x) = body.x { <check>; settings.x = x; }` blocks.
// `None` always means "field absent from the PATCH body, leave the
// stored value untouched". Error messages are byte-identical to the
// pre-refactor inline strings; several are pinned by integration
// tests in `tests.rs`.

/// Assign `value` to `target` when present. No validation.
fn apply_plain<T>(value: Option<T>, target: &mut T) {
    if let Some(v) = value {
        *target = v;
    }
}

/// `i64` variant of [`apply_ranged_i32`]. Used by the row-count
/// retentions, which are `i64` on `GlobalSettings`.
fn apply_ranged_i64(
    value: Option<i64>,
    target: &mut i64,
    range: std::ops::RangeInclusive<i64>,
    error_msg: &str,
) -> Result<(), ApiError> {
    if let Some(v) = value {
        if !range.contains(&v) {
            return Err(ApiError::Unprocessable(error_msg.to_string()));
        }
        *target = v;
    }
    Ok(())
}

/// Assign an `i32` field when present, rejecting values outside
/// `range` with `422` and the caller-supplied `error_msg`. The full
/// message is passed in (rather than built from a label) because the
/// historical strings carry field-specific suffixes, e.g.
/// `"(10 years)"`.
fn apply_ranged_i32(
    value: Option<i32>,
    target: &mut i32,
    range: std::ops::RangeInclusive<i32>,
    error_msg: &str,
) -> Result<(), ApiError> {
    if let Some(v) = value {
        if !range.contains(&v) {
            return Err(ApiError::Unprocessable(error_msg.to_string()));
        }
        *target = v;
    }
    Ok(())
}

/// `u32` variant of [`apply_ranged_i32`]. Used by the Story 8.10
/// settings (`flood_strict_rps`, `header_timeout_s`) which are `u32`
/// on `GlobalSettings`.
fn apply_ranged_u32(
    value: Option<u32>,
    target: &mut u32,
    range: std::ops::RangeInclusive<u32>,
    error_msg: &str,
) -> Result<(), ApiError> {
    if let Some(v) = value {
        if !range.contains(&v) {
            return Err(ApiError::Unprocessable(error_msg.to_string()));
        }
        *target = v;
    }
    Ok(())
}

/// Assign a numeric field when present, refusing a value outside
/// `range` with `422 "<label> must be in <min>..=<max>"`, the status
/// every ranged setter answers: the rule on [`ApiError::Unprocessable`]
/// makes a value past its documented bound a request the server
/// understood and refuses on its merits. [`apply_ranged_i32`] and its
/// siblings differ only in taking the whole message.
fn apply_ranged<T: PartialOrd + Copy + std::fmt::Display>(
    value: Option<T>,
    target: &mut T,
    range: std::ops::RangeInclusive<T>,
    label: &str,
) -> Result<(), ApiError> {
    if let Some(v) = value {
        if !range.contains(&v) {
            return Err(ApiError::Unprocessable(format!(
                "{label} must be in {}..={}",
                range.start(),
                range.end()
            )));
        }
        *target = v;
    }
    Ok(())
}

/// Assign a string field when present, rejecting values not in
/// `valid` with `400 "invalid <label>: <value>. Must be one of:
/// <valid:?>"`.
fn apply_string_choice(
    value: Option<String>,
    target: &mut String,
    valid: &[&str],
    label: &str,
) -> Result<(), ApiError> {
    if let Some(v) = value {
        lorica_config::validation::settings::validate_choice(&v, valid, label)
            .map_err(ApiError::BadRequest)?;
        *target = v;
    }
    Ok(())
}

/// Assign the custom security header presets when present, each
/// checked by [`validate_security_presets`] against the stored list
/// they replace.
fn apply_security_presets(
    value: Option<Vec<lorica_config::models::SecurityHeaderPreset>>,
    target: &mut Vec<lorica_config::models::SecurityHeaderPreset>,
) -> Result<(), ApiError> {
    if let Some(presets) = value {
        validate_security_presets(&presets, target)?;
        *target = presets;
    }
    Ok(())
}

/// Refuse custom security header presets the proxy could not send.
/// Their names answer to the name rules, a name two presets share
/// included
/// ([`lorica_config::validation::settings::validate_security_preset_names`]),
/// except what `stored`, the list the write replaces, already holds: a
/// list saved before those rules keeps taking an edit of another
/// preset. The config import passes an empty list. Each preset's
/// headers answer to the rule a route's headers do: a name or value the
/// proxy cannot send would be saved, then skipped on every response
/// without a word. The first refusal names the preset and the header.
/// Shared by `PUT /settings` and the config import.
pub(crate) fn validate_security_presets(
    presets: &[lorica_config::models::SecurityHeaderPreset],
    stored: &[lorica_config::models::SecurityHeaderPreset],
) -> Result<(), ApiError> {
    lorica_config::validation::settings::validate_security_preset_names(presets, stored)
        .map_err(ApiError::BadRequest)?;
    for preset in presets {
        crate::routes::crud::validate_http_headers_map(
            &preset.headers,
            &format!("custom_security_presets[{}]", preset.name),
        )?;
    }
    Ok(())
}

/// Assign a CIDR/IP list field when present. Every non-empty entry
/// must parse as a bare IP (1.2.3.4) or CIDR (1.2.3.0/24) per
/// `lorica_config::connection_filter`; the first invalid entry yields
/// `400` naming the field and the entry.
fn apply_cidr_list(
    value: Option<Vec<String>>,
    target: &mut Vec<String>,
    label: &str,
) -> Result<(), ApiError> {
    if let Some(cidrs) = value {
        validate_cidr_list(&cidrs, label)?;
        *target = cidrs;
    }
    Ok(())
}

/// Whether `value`, sent for a secret field, is a value of the caller's
/// own rather than a mask: the one the settings answer, or the one the
/// notification channels do, which is no secret here either.
fn is_new_secret(value: &str) -> bool {
    let value = value.trim();
    value != "**REDACTED**" && value != lorica_config::models::NotificationConfig::MASKED_SECRET
}

/// Assign an optional secret string field (Story 8.8 AC #4 scrape
/// token). `None` leaves the stored value untouched. An empty (after
/// trim) value clears the secret to `None`. The masking sentinel the
/// `GET /settings` handler returns (`**REDACTED**`) is treated as
/// "leave unchanged" so a dashboard PUT that echoes the masked value
/// never overwrites the real token. Any other value is stored verbatim.
fn apply_secret_token(value: Option<String>, target: &mut Option<String>) {
    let Some(v) = value else {
        return;
    };
    if !is_new_secret(&v) {
        return;
    }
    let trimmed = v.trim();
    *target = if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    };
}

/// The scheme, host and port `url` sends a request to; `None` for a text
/// that names none.
fn destination_of(url: &str) -> Option<(String, String, Option<u16>)> {
    let uri: http::Uri = url.trim().parse().ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let port = uri.port_u16().or(match scheme.as_str() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    });
    Some((scheme, uri.host()?.to_ascii_lowercase(), port))
}

/// Refuse a settings write that would send the stored
/// `otlp_logs_auth_header` to a collector it was not entered for: the
/// endpoint moves and the write neither sends the header again nor
/// clears it. An endpoint set where there was none counts as moved, or
/// clearing it first would step around the rule.
fn ensure_otlp_header_not_moved(
    before: &lorica_config::models::GlobalSettings,
    after: &lorica_config::models::GlobalSettings,
    header_sent: bool,
) -> Result<(), ApiError> {
    let Some(endpoint) = &after.otlp_endpoint else {
        return Ok(());
    };
    let kept = before.otlp_logs_auth_header.is_some() && after.otlp_logs_auth_header.is_some();
    let stored = before.otlp_endpoint.as_deref();
    let moved =
        stored != Some(endpoint) && stored.and_then(destination_of) != destination_of(endpoint);
    if kept && !header_sent && moved {
        return Err(ApiError::BadRequest(
            "otlp_endpoint: the stored otlp_logs_auth_header would be sent to another scheme, \
             host or port; send otlp_logs_auth_header again in the same request, or clear it"
                .into(),
        ));
    }
    Ok(())
}

/// Assign the syslog collector endpoint (Story 9.8 AC #1). `None`
/// leaves the stored value untouched; empty (after trim) clears the
/// endpoint, disabling the sink. A non-empty value must be
/// `host:port` (bracketed IPv6 accepted).
fn apply_syslog_endpoint(
    value: Option<String>,
    target: &mut Option<String>,
) -> Result<(), ApiError> {
    let Some(v) = value else {
        return Ok(());
    };
    let trimmed = v.trim();
    if trimmed.is_empty() {
        *target = None;
        return Ok(());
    }
    validate_syslog_endpoint(trimmed)?;
    *target = Some(trimmed.to_string());
    Ok(())
}

/// Longest `syslog_endpoint`.
pub(crate) const SYSLOG_ENDPOINT_MAX_LEN: usize = 512;

/// Refuse a syslog endpoint the sink cannot dial: not `host:port`
/// (bracketed IPv6 accepted), by the sink's own parser, or longer than
/// [`SYSLOG_ENDPOINT_MAX_LEN`].
fn validate_syslog_endpoint(endpoint: &str) -> Result<(), ApiError> {
    if crate::log_sinks::syslog::split_host_port(endpoint).is_none() {
        return Err(ApiError::BadRequest(format!(
            "syslog_endpoint must be host:port (got {endpoint:?})"
        )));
    }
    if endpoint.len() > SYSLOG_ENDPOINT_MAX_LEN {
        return Err(ApiError::BadRequest(format!(
            "syslog_endpoint too long (max {SYSLOG_ENDPOINT_MAX_LEN} chars)"
        )));
    }
    Ok(())
}

/// Refuse syslog TLS material the sink could not load, by building the
/// exact connector the sink will use, so a bad pasted PEM is a 400
/// instead of a permanently dead sink discovered one warn-line later
/// (Story 9.8 QA). A settings document whose sink is off, or not on
/// TLS, passes.
fn validate_syslog_tls(settings: &lorica_config::models::GlobalSettings) -> Result<(), ApiError> {
    let sinks = crate::log_sinks::LogSinksConfig::from_settings(settings, false);
    if let Some(syslog) = &sinks.syslog {
        crate::log_sinks::syslog::validate_tls_config(syslog).map_err(ApiError::BadRequest)?;
    }
    Ok(())
}

/// Refuse a whole settings document whose syslog sink breaks a rule
/// `PUT /api/v1/settings` applies with the sink's own parsers, which
/// `lorica_config::validation::settings::validate_settings` cannot run:
/// the endpoint shape and the TLS material. The TOML import's check.
pub(crate) fn validate_syslog_sink(
    settings: &lorica_config::models::GlobalSettings,
) -> Result<(), ApiError> {
    if let Some(endpoint) = &settings.syslog_endpoint {
        validate_syslog_endpoint(endpoint)?;
    }
    validate_syslog_tls(settings)
}

/// Assign an optional PEM field (Story 9.8 syslog TLS material).
/// `None` leaves the stored value untouched; empty (after trim)
/// clears it. A non-empty value must contain at least one
/// `-----BEGIN <block>-----` marker; deep parsing is left to the sink
/// when it builds the TLS connector (same loader the connection will
/// actually use, so no parser drift).
fn apply_optional_pem(
    value: Option<String>,
    target: &mut Option<String>,
    block: &str,
    label: &str,
) -> Result<(), ApiError> {
    let Some(v) = value else {
        return Ok(());
    };
    let trimmed = v.trim();
    if trimmed.is_empty() {
        *target = None;
        return Ok(());
    }
    lorica_config::validation::settings::validate_pem_marker(trimmed, block, label)
        .map_err(ApiError::BadRequest)?;
    *target = Some(trimmed.to_string());
    Ok(())
}

/// Assign the syslog extra structured-data field (Story 9.8 AC #1).
/// `None` leaves untouched; empty clears. A non-empty value must be
/// comma-separated `key=value` pairs whose keys are printable
/// US-ASCII without `=`, `]`, `"` or spaces (RFC 5424 SD-NAME).
fn apply_syslog_extra_sd(
    value: Option<String>,
    target: &mut Option<String>,
) -> Result<(), ApiError> {
    let Some(v) = value else {
        return Ok(());
    };
    let trimmed = v.trim();
    if trimmed.is_empty() {
        *target = None;
        return Ok(());
    }
    lorica_config::validation::settings::validate_syslog_extra_sd(trimmed)
        .map_err(ApiError::BadRequest)?;
    *target = Some(trimmed.to_string());
    Ok(())
}

/// Assign a Unix permission mode field when present, rejecting values
/// above `0o777` with `422 "<label> must fit in 9 permission bits
/// (<= 0o777)"`, as every ranged setter does.
fn apply_mode_u32(value: Option<u32>, target: &mut u32, label: &str) -> Result<(), ApiError> {
    if let Some(mode) = value {
        lorica_config::validation::settings::validate_mode(mode, label)
            .map_err(ApiError::Unprocessable)?;
        *target = mode;
    }
    Ok(())
}

/// Assign an optional absolute-filesystem-path field when present.
/// An empty (after trim) value clears the field to `None`; otherwise
/// the path must start with `/`, be at most
/// `validation::settings::ABSOLUTE_PATH_MAX_LEN` bytes, and contain no
/// `..` traversal component.
fn apply_optional_abs_path(
    value: Option<String>,
    target: &mut Option<String>,
    label: &str,
) -> Result<(), ApiError> {
    let Some(path) = value else {
        return Ok(());
    };
    let trimmed = path.trim();
    if trimmed.is_empty() {
        *target = None;
        return Ok(());
    }
    lorica_config::validation::settings::validate_abs_path(trimmed, label)
        .map_err(ApiError::BadRequest)?;
    *target = Some(trimmed.to_string());
    Ok(())
}

/// Assign `sla_purge_schedule` when present. Accepts
/// `"first_of_month"`, `"daily"`, or a day number `1..=28`.
fn apply_sla_purge_schedule(value: Option<String>, target: &mut String) -> Result<(), ApiError> {
    let Some(schedule) = value else {
        return Ok(());
    };
    lorica_config::validation::settings::validate_sla_purge_schedule(&schedule)
        .map_err(ApiError::BadRequest)?;
    *target = schedule;
    Ok(())
}

/// Assign `otlp_endpoint` when present. An empty (after trim) value
/// clears the field to `None`; otherwise the URL must carry an
/// `http://` / `https://` scheme, a hostname, and at most 2048
/// chars. A plaintext `http://` endpoint is accepted but logged at
/// `warn` level (side effect kept from the inline block).
fn apply_otlp_endpoint(value: Option<String>, target: &mut Option<String>) -> Result<(), ApiError> {
    let Some(endpoint) = value else {
        return Ok(());
    };
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        *target = None;
        return Ok(());
    }
    // RFC-1918 and loopback targets are not blocked: internal collectors
    // (docker-compose, a k8s sidecar) are the primary deployment pattern
    // and the API is auth-gated.
    lorica_config::validation::settings::validate_otlp_endpoint(trimmed)
        .map_err(ApiError::BadRequest)?;
    if trimmed.starts_with("http://") {
        tracing::warn!(
            endpoint = %trimmed,
            "OTLP endpoint uses plaintext HTTP; trace data \
             (URLs, IPs, error messages) will transit in cleartext. \
             Use https:// in production."
        );
    }
    *target = Some(trimmed.to_string());
    Ok(())
}

/// Assign `ip_blocklist_source_url` when present (issue #74). An empty
/// (after trim) value clears it, which is the built-in feed; otherwise
/// it must pass
/// [`validate_ip_blocklist_source_url`](lorica_config::validation::settings::validate_ip_blocklist_source_url),
/// the rule the import and a follower's blob check are held to, or the
/// write is a 400. A plaintext `http://` source is accepted but logged at
/// `warn` level, without the URL, which may carry a key.
fn apply_ip_blocklist_source_url(
    value: Option<String>,
    target: &mut Option<String>,
) -> Result<(), ApiError> {
    let Some(source) = value else {
        return Ok(());
    };
    let trimmed = source.trim();
    if trimmed.is_empty() {
        *target = None;
        return Ok(());
    }
    lorica_config::validation::settings::validate_ip_blocklist_source_url(trimmed)
        .map_err(ApiError::BadRequest)?;
    warn_on_plaintext_blocklist_source(trimmed);
    *target = Some(trimmed.to_string());
    Ok(())
}

fn warn_on_plaintext_blocklist_source(url: &str) {
    if lorica_config::validation::settings::ip_blocklist_source_is_plaintext(url) {
        tracing::warn!(
            "IP blocklist source uses plaintext HTTP; anyone on the path can rewrite \
             the list and choose who this fleet blocks. Use https:// in production."
        );
    }
}

/// Assign `ip_blocklist_extra_source_urls` when present (issue #88):
/// trimmed, blanks and repeats dropped, then held to
/// [`validate_ip_blocklist_extra_source_urls`](lorica_config::validation::settings::validate_ip_blocklist_extra_source_urls)
/// or the write is a 400.
fn apply_ip_blocklist_extra_source_urls(
    value: Option<Vec<String>>,
    target: &mut Vec<String>,
) -> Result<(), ApiError> {
    let Some(urls) = value else {
        return Ok(());
    };
    let mut kept: Vec<String> = Vec::with_capacity(urls.len());
    for url in urls.iter().map(|url| url.trim()) {
        if !url.is_empty() && !kept.iter().any(|seen| seen == url) {
            kept.push(url.to_string());
        }
    }
    lorica_config::validation::settings::validate_ip_blocklist_extra_source_urls(&kept)
        .map_err(ApiError::BadRequest)?;
    for url in &kept {
        warn_on_plaintext_blocklist_source(url);
    }
    *target = kept;
    Ok(())
}

/// Assign `otlp_service_name` when present. The trimmed value must pass
/// `lorica_config::validation::settings::validate_otlp_service_name`.
fn apply_otlp_service_name(value: Option<String>, target: &mut String) -> Result<(), ApiError> {
    let Some(name) = value else {
        return Ok(());
    };
    let trimmed = name.trim();
    lorica_config::validation::settings::validate_otlp_service_name(trimmed)
        .map_err(ApiError::BadRequest)?;
    *target = trimmed.to_string();
    Ok(())
}

/// Assign `otlp_sampling_ratio` when present. The value must be a
/// finite number in `0.0..=1.0` (NaN and infinities rejected).
fn apply_otlp_sampling_ratio(value: Option<f64>, target: &mut f64) -> Result<(), ApiError> {
    let Some(ratio) = value else {
        return Ok(());
    };
    lorica_config::validation::settings::validate_otlp_sampling_ratio(ratio)
        .map_err(ApiError::BadRequest)?;
    *target = ratio;
    Ok(())
}

/// POST /api/v1/settings/otel/test - probe the currently-persisted
/// OTLP endpoint for reachability. Used by the dashboard's
/// "Test connection" button. Does NOT mutate state; does NOT
/// re-init the OTel provider. Just opens a plain HTTP(S)
/// connection to the endpoint's `/v1/traces` path (for http-proto
/// / http-json) or to the base URL (grpc: we cannot speak the
/// HTTP/2 gRPC preamble from reqwest so "TCP open" is all we
/// assert) and reports status + round-trip latency.
///
/// Any HTTP status code (including 4xx and 5xx) counts as
/// "reachable" - the collector is answering, even if it does not
/// like our empty request. Connection refused, DNS failure or
/// timeout count as "unreachable".
pub async fn test_otel_connection(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let settings = db_blocking(&state.store, move |store| store.get_global_settings()).await?;

    let endpoint = settings
        .otlp_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(endpoint) = endpoint else {
        return Ok(json_data(serde_json::json!({
            "ok": false,
            "message": "otlp_endpoint is not set; save a collector URL first.",
        })));
    };

    Ok(json_data(
        probe_otlp_endpoint(endpoint, &settings.otlp_protocol, "/v1/traces", None).await,
    ))
}

/// Shared OTLP reachability probe behind the trace and logs test
/// endpoints (QA finding: the two handlers were ~80 near-identical
/// lines). For HTTP transports the collector canonically exposes the
/// signal under `signal_path`; for gRPC we hit the base URL - the
/// plain HTTP client gets a protocol error from the gRPC listener,
/// which still means "TCP is open". A minimal empty POST is the most
/// representative probe: real traffic is also POST, and a 400 / 415
/// rejection still proves reachability.
/// The OTLP/HTTP URL for one signal: the collector base with the
/// signal path (`/v1/traces`, `/v1/logs`) appended unless the operator
/// already wrote it. The opentelemetry-otlp builders use the endpoint
/// as-is, and the collector, Tempo and Jaeger all expose the signal
/// endpoints under one base, so this is the convention every HTTP
/// exporter and probe in the tree follows (backlog #55 c: it used to
/// be four copies of the same closure).
pub fn otlp_signal_url(endpoint: &str, signal_path: &str) -> String {
    let trimmed = endpoint.trim_end_matches('/');
    if trimmed.ends_with(signal_path) {
        trimmed.to_string()
    } else {
        format!("{trimmed}{signal_path}")
    }
}

async fn probe_otlp_endpoint(
    endpoint: &str,
    protocol: &str,
    signal_path: &str,
    auth_header: Option<&str>,
) -> serde_json::Value {
    use std::time::{Duration, Instant};

    let probe_url = match protocol {
        "http-proto" | "http-json" => otlp_signal_url(endpoint, signal_path),
        _ => endpoint.to_string(),
    };

    let tls = match lorica_tls::http_client::public() {
        Ok(tls) => tls,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "message": format!("trust roots failed to load: {e}"),
            });
        }
    };
    // A redirect would send the authorization header, and this process,
    // to a host the settings do not name.
    let client = match lorica_tls::http_client::client_builder(tls)
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "message": format!("reqwest client build failed: {e}"),
            });
        }
    };

    let start = Instant::now();
    let mut request = client
        .post(&probe_url)
        .header("Content-Type", "application/x-protobuf")
        .body(Vec::<u8>::new());
    if let Some(auth) = auth_header.filter(|a| !a.trim().is_empty()) {
        request = request.header("Authorization", auth);
    }
    let result = request.send().await;
    let latency_ms = start.elapsed().as_millis() as u64;

    match result {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let detail = if status >= 400 {
                format!(
                    "collector responded (HTTP {status}); \
                     endpoint is reachable but rejected the probe - \
                     check authentication or content-type settings"
                )
            } else if status >= 300 {
                format!(
                    "collector answered a redirect (HTTP {status}), which is not followed; \
                     set otlp_endpoint to the address it redirects to"
                )
            } else {
                format!("reachable (HTTP {status})")
            };
            serde_json::json!({
                "ok": true,
                "message": detail,
                "latency_ms": latency_ms,
            })
        }
        Err(e) => serde_json::json!({
            "ok": false,
            "message": format!("unreachable: {e}"),
            "latency_ms": latency_ms,
        }),
    }
}

/// POST /api/v1/settings/syslog/test - send one synthetic RFC 5424
/// test message over the currently-persisted syslog configuration
/// (Story 9.8 AC #6). Same contract as the OTel test: always 200,
/// outcome in the body (`ok` / `message` / `latency_ms`). For UDP a
/// successful send proves resolution and a writable socket, not
/// collector receipt; the message says so.
pub async fn test_syslog_connection(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    use std::time::Instant;

    let settings = db_blocking(&state.store, move |store| store.get_global_settings()).await?;
    let sinks = crate::log_sinks::LogSinksConfig::from_settings(&settings, false);
    let Some(syslog_cfg) = sinks.syslog else {
        return Ok(json_data(serde_json::json!({
            "ok": false,
            "message": "syslog_endpoint is not set; save a collector address first.",
        })));
    };

    let start = Instant::now();
    let result =
        crate::log_sinks::syslog::send_test_message(&syslog_cfg, &sinks.node_id, &sinks.node_name)
            .await;
    let latency_ms = start.elapsed().as_millis() as u64;

    // The test opens a socket to an operator-configured host and
    // writes a real frame: an unrecorded network side effect would be
    // a gap in the tamper-evident trail (QA finding).
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "log_sink.test",
        ("settings", "syslog"),
        None,
        None,
    )
    .await;

    let payload = match result {
        Ok(()) => {
            let caveat = if syslog_cfg.transport == crate::log_sinks::SyslogTransport::Udp {
                " (UDP is fire-and-forget; delivery is not confirmed)"
            } else {
                ""
            };
            serde_json::json!({
                "ok": true,
                "message": format!(
                    "test message sent over {}{caveat}",
                    settings.syslog_transport
                ),
                "latency_ms": latency_ms,
            })
        }
        Err(e) => serde_json::json!({
            "ok": false,
            "message": e,
            "latency_ms": latency_ms,
        }),
    };
    Ok(json_data(payload))
}

/// POST /api/v1/settings/otlp-logs/test - probe the persisted OTLP
/// endpoint's `/v1/logs` path for reachability (Story 9.8 AC #6).
/// Mirrors [`test_otel_connection`], with the logs signal path and
/// the `otlp_logs_auth_header` attached when configured, so an
/// authenticated collector answers 2xx instead of 401.
pub async fn test_otlp_logs_connection(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let settings = db_blocking(&state.store, move |store| store.get_global_settings()).await?;

    let endpoint = settings
        .otlp_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(endpoint) = endpoint else {
        return Ok(json_data(serde_json::json!({
            "ok": false,
            "message": "otlp_endpoint is not set; save a collector URL first.",
        })));
    };

    let payload = probe_otlp_endpoint(
        endpoint,
        &settings.otlp_protocol,
        "/v1/logs",
        settings.otlp_logs_auth_header.as_deref(),
    )
    .await;

    // The probe transmits the stored bearer credential to the stored
    // URL: record who triggered it (QA finding).
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "log_sink.test",
        ("settings", "otlp_logs"),
        None,
        None,
    )
    .await;

    Ok(json_data(payload))
}

fn validate_cidr_list(entries: &[String], field: &str) -> Result<(), ApiError> {
    // The store-side definition, so the API and every other writer
    // (import, replica apply) cannot drift on what an address is. The
    // API refuses a bad entry; the data plane skips it. They disagree
    // on the disposition on purpose, never on the verdict.
    lorica_config::connection_filter::validate_cidr_list(entries, field)
        .map_err(ApiError::BadRequest)
}

// ---- Notification Configs ----

/// GET /api/v1/notifications - list notification channels with secrets masked.
pub async fn list_notifications(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let configs = db_blocking(&state.store, move |store| {
        let mut configs = store.list_notification_configs()?;
        for nc in &mut configs {
            nc.config = mask_sensitive_config(&nc.channel, &nc.config);
        }
        Ok::<_, ApiError>(configs)
    })
    .await?;
    Ok(json_data(serde_json::json!({ "notifications": configs })))
}

/// JSON body for creating or updating a notification channel.
#[derive(Deserialize)]
pub struct CreateNotificationRequest {
    /// Channel type (`"email"`, `"webhook"`, `"slack"`).
    pub channel: String,
    /// Whether this channel is dispatched.
    pub enabled: Option<bool>,
    /// Channel-specific JSON config payload (encrypted at rest).
    pub config: String,
    /// Alert types this destination subscribes to.
    pub alert_types: Vec<String>,
}

/// POST /api/v1/notifications - register a new notification channel.
pub async fn create_notification(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<CreateNotificationRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let channel: lorica_config::models::NotificationChannel = body
        .channel
        .parse()
        .map_err(|e: strum::ParseError| ApiError::BadRequest(e.to_string()))?;

    validate_notification_config(&channel, &body.config, &body.alert_types, None)?;

    let nc = lorica_config::models::NotificationConfig {
        id: lorica_config::store::new_id(),
        channel,
        enabled: body.enabled.unwrap_or(true),
        config: body.config,
        alert_types: body.alert_types,
    };

    let masked = db_blocking(&state.store, move |store| {
        store.create_notification_config(&nc)?;
        let mut masked = nc;
        masked.config = mask_sensitive_config(&masked.channel, &masked.config);
        Ok::<_, ApiError>(masked)
    })
    .await?;
    // The dispatcher is rebuilt from the store on a reload, and a new
    // channel received no alert until something else triggered one.
    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // body carries credentials: not even a hash
    crate::audit::record(
        &state,
        &audit_ctx,
        "notification.create",
        ("notification", &masked.id),
        None,
        None,
    )
    .await;

    Ok(json_data_with_status(StatusCode::CREATED, masked))
}

/// POST /api/v1/notifications/:id/test - send a real test alert through the configured channel.
pub async fn test_notification(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let notification_id = id.clone();
    let nc = db_blocking(&state.store, move |store| {
        store
            .get_notification_config(&id)?
            .ok_or_else(|| ApiError::NotFound(format!("notification_config {id}")))
    })
    .await?;

    let test_event = lorica_notify::events::AlertEvent::new(
        lorica_notify::events::AlertType::ConfigChanged,
        "Lorica test notification - if you receive this, your channel is working!",
    );

    // Audit L-4 : the v1.5.1 M-12 work sanitised `ApiError::Internal`
    // bodies but the BadRequest path still echoed verbatim
    // `serde_json::Error` Display, which can include input bytes from
    // the malformed JSON ("expected value at line 1 column 23"). On
    // a dashboard toast that's surfaced to the operator's screen.
    // Log the full inner detail at `tracing::warn!` (operator
    // forensics trail preserved) and return a fixed user-facing
    // string keyed to the channel kind.
    match nc.channel {
        lorica_config::models::NotificationChannel::Email => {
            let config: lorica_notify::channels::EmailConfig = serde_json::from_str(&nc.config)
                .map_err(|e| {
                    tracing::warn!(channel = "email", error = %e, "stored notification config failed JSON deserialisation");
                    ApiError::BadRequest("stored email notification config is malformed".into())
                })?;
            lorica_notify::channels::send_recorded(
                &nc.id,
                lorica_notify::channels::ChannelConfig::Email(&config),
                &test_event,
            )
            .await
            .map_err(|e| ApiError::Internal(format!("email send failed: {e}")))?;
        }
        lorica_config::models::NotificationChannel::Webhook => {
            let config: lorica_notify::channels::WebhookConfig =
                serde_json::from_str(&nc.config).map_err(|e| {
                    tracing::warn!(channel = "webhook", error = %e, "stored notification config failed JSON deserialisation");
                    ApiError::BadRequest("stored webhook notification config is malformed".into())
                })?;
            lorica_notify::channels::send_recorded(
                &nc.id,
                lorica_notify::channels::ChannelConfig::Webhook(&config),
                &test_event,
            )
            .await
            .map_err(|e| ApiError::Internal(format!("webhook send failed: {e}")))?;
        }
        lorica_config::models::NotificationChannel::Slack => {
            let config: lorica_notify::channels::WebhookConfig =
                serde_json::from_str(&nc.config).map_err(|e| {
                    tracing::warn!(channel = "slack", error = %e, "stored notification config failed JSON deserialisation");
                    ApiError::BadRequest("stored slack notification config is malformed".into())
                })?;
            lorica_notify::channels::send_recorded(
                &nc.id,
                lorica_notify::channels::ChannelConfig::Slack(&config),
                &test_event,
            )
            .await
            .map_err(|e| ApiError::Internal(format!("slack send failed: {e}")))?;
        }
    }

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "notification.test",
        ("notification", &notification_id),
        None,
        None,
    )
    .await;

    Ok(json_data(serde_json::json!({
        "message": "test notification sent successfully",
        "channel": nc.channel.as_str(),
    })))
}

/// `events` as a session of `role` may read them; see
/// [`notification_history`].
fn events_as_read_by(
    mut events: Vec<lorica_notify::AlertEvent>,
    role: lorica_config::models::Role,
) -> Vec<lorica_notify::AlertEvent> {
    use crate::automation::redact::urls_in;
    if role < lorica_config::models::Role::Operator {
        for event in &mut events {
            event.summary = urls_in(&event.summary);
            for value in event.details.values_mut() {
                *value = urls_in(value);
            }
        }
    }
    events
}

/// GET /api/v1/notifications/history - return the recent notification dispatch history.
///
/// `events` is a page (most recent 200 rows) ; `total` is the
/// real row count from a `SELECT COUNT(*)` so it is not capped
/// at the page size. Same class of fix as `get_waf_stats` - the
/// previous implementation returned `events.len()` as the total
/// and would have silently plateaued at 200 once the history
/// table filled up.
///
/// `acknowledgement` is the mark of
/// [`crate::notification_acknowledgement`], `null` before the first or
/// without a log store, and each event says whether the mark covers it.
/// Below Operator the mark is read without who moved it
/// ([`crate::notification_acknowledgement::acknowledgement_as`]), and the
/// events with the credentials of any URL they quote withheld
/// ([`crate::automation::redact::urls_in`]): a failed probe's alert
/// quotes the URL it called.
pub async fn notification_history(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    use crate::notification_acknowledgement::{acknowledgement_as, history_entries};

    // Read from persistent log store (survives restarts).
    // Off the tokio worker (audit M-7 / backlog #23) - the calls
    // hit the SQLite WAL via `Mutex<Connection>` and an unrelated
    // proxy-side write would otherwise stall the reactor.
    if let Some(ref log_store) = state.log_store {
        let role = session.role;
        let (events, total, acknowledgement) = log_db_blocking(log_store, move |store| {
            let events = events_as_read_by(store.list_notification_history(200)?, role);
            let total = store.notification_history_count()?;
            let acknowledgement = store.notification_acknowledgement()?;
            Ok((events, total, acknowledgement))
        })
        .await?;
        return Ok(json_data(serde_json::json!({
            "events": history_entries(events, acknowledgement.as_ref()),
            "total": total,
            "acknowledgement": acknowledgement_as(acknowledgement.as_ref(), session.role),
        })));
    }
    // Fallback to in-memory history. The in-memory ring buffer
    // is bounded so `events.len()` IS the real total here.
    let events = if let Some(ref history) = state.notification_history {
        let h = history.lock();
        events_as_read_by(h.iter().rev().cloned().collect(), session.role)
    } else {
        vec![]
    };
    let total = events.len();
    Ok(json_data(serde_json::json!({
        "events": history_entries(events, None),
        "total": total,
        "acknowledgement": null,
    })))
}

fn mask_sensitive_config(
    channel: &lorica_config::models::NotificationChannel,
    config: &str,
) -> String {
    use lorica_config::models::NotificationConfig;

    let mut val = match serde_json::from_str::<serde_json::Value>(config) {
        Ok(v) => v,
        Err(_) => return config.to_string(),
    };

    // The secrets the TOML export scrubs (v1.5.1 audit L-5), with the
    // sentinel an update reads back as "keep" (v1.5.2 audit M-1): the
    // JSON GET path was leaking them verbatim.
    for field in channel.secret_fields() {
        if val
            .get(field)
            .is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        {
            val[*field] = serde_json::json!(NotificationConfig::MASKED_SECRET);
        }
    }
    serde_json::to_string(&val).unwrap_or_else(|_| config.to_string())
}

/// Refuse a notification channel the dispatcher could not register or
/// would never fire: a `config` that does not deserialise into the
/// channel's `lorica_notify` config type (Slack is a webhook), a
/// required address left blank, an `auth_header` the sender could not
/// put on its request (the rule of a route's header values,
/// `crate::routes::crud::validate_http_header_value`, bound included),
/// or an alert type that is neither one
/// of [`AlertType::ALL`](lorica_notify::events::AlertType::ALL) nor the
/// `"*"` wildcard. Run on the merged config of an update, so a masked
/// secret the update restores is checked as it will be stored, and on
/// every channel of an import.
///
/// `kept_auth_header` is the header the updated row already stores: an
/// `auth_header` equal to it is not held to the header rule, so a
/// channel saved before that rule (1.11.2) keeps taking every other
/// edit, the dashboard sending the masked header back. A create and an
/// import pass `None`.
pub(crate) fn validate_notification_config(
    channel: &lorica_config::models::NotificationChannel,
    config: &str,
    alert_types: &[String],
    kept_auth_header: Option<&str>,
) -> Result<(), ApiError> {
    use lorica_config::models::NotificationChannel;
    use lorica_notify::channels::{EmailConfig, WebhookConfig};

    let name: &'static str = channel.into();
    let refused = |reason: String| ApiError::BadRequest(format!("{name} config: {reason}"));
    let blank = |field: &str, value: &str| {
        if value.trim().is_empty() {
            Err(refused(format!("{field} must not be empty")))
        } else {
            Ok(())
        }
    };
    match channel {
        NotificationChannel::Email => {
            let email: EmailConfig =
                serde_json::from_str(config).map_err(|e| refused(e.to_string()))?;
            blank("smtp_host", &email.smtp_host)?;
            blank("from_address", &email.from_address)?;
            blank("to_address", &email.to_address)?;
        }
        NotificationChannel::Webhook | NotificationChannel::Slack => {
            let webhook: WebhookConfig =
                serde_json::from_str(config).map_err(|e| refused(e.to_string()))?;
            blank("url", &webhook.url)?;
            if let Some(auth_header) = webhook
                .auth_header
                .as_deref()
                .filter(|header| Some(*header) != kept_auth_header)
            {
                crate::routes::crud::validate_http_header_value(
                    auth_header,
                    &format!("{name} config: auth_header"),
                )?;
            }
        }
    }
    let known = |alert: &str| {
        alert == "*"
            || lorica_notify::events::AlertType::ALL
                .iter()
                .any(|known| known.as_str() == alert)
    };
    if let Some(unknown) = alert_types.iter().find(|alert| !known(alert)) {
        return Err(ApiError::BadRequest(format!(
            "alert_types: unknown alert type `{unknown}`"
        )));
    }
    Ok(())
}

/// The secret of a channel that authenticates to its endpoint, and where
/// `config` sends it: the mail server with its port and encryption, or
/// the scheme, host and port of a webhook. The destination is `None` when
/// `config` names none.
fn channel_secret_destination(
    channel: &lorica_config::models::NotificationChannel,
    config: &str,
) -> (&'static str, Option<serde_json::Value>) {
    use lorica_config::models::NotificationChannel;
    use lorica_notify::channels::{EmailConfig, WebhookConfig};

    match channel {
        NotificationChannel::Email => (
            "smtp_password",
            serde_json::from_str::<EmailConfig>(config)
                .ok()
                .map(|email| {
                    serde_json::json!([
                        email.smtp_host.trim().to_ascii_lowercase(),
                        email.smtp_port,
                        email.smtp_encryption
                    ])
                }),
        ),
        NotificationChannel::Webhook | NotificationChannel::Slack => (
            "auth_header",
            serde_json::from_str::<WebhookConfig>(config)
                .ok()
                .and_then(|webhook| destination_of(&webhook.url))
                .map(|destination| serde_json::json!(destination)),
        ),
    }
}

/// PUT /api/v1/notifications/:id - update channel config; a secret sent
/// back as [`NotificationConfig::MASKED_SECRET`](lorica_config::models::NotificationConfig::MASKED_SECRET)
/// keeps its stored value.
///
/// A write that moves the channel's endpoint must send the secret it
/// authenticates with again (400): kept, the stored one would go to a
/// host it was not entered for.
pub async fn update_notification(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
    JsonBody(body): JsonBody<CreateNotificationRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let channel: lorica_config::models::NotificationChannel = body
        .channel
        .parse()
        .map_err(|e: strum::ParseError| ApiError::BadRequest(e.to_string()))?;

    if body.config.is_empty() {
        return Err(ApiError::BadRequest("config must not be empty".into()));
    }

    let lookup_id = id.clone();
    let existing = db_blocking(&state.store, move |store| {
        store.get_notification_config(&lookup_id)
    })
    .await?;

    // If the submitted config carries the masking sentinel for any of
    // the channel's secret fields, restore the previously stored value
    // for that field. Any failure in the restore path must surface as
    // an error - silently falling through would persist the literal
    // mask string and erase the real secret.
    let masked = lorica_config::models::NotificationConfig::MASKED_SECRET;
    let restore_fields = channel.secret_fields();
    let mut config = body.config.clone();
    let mut kept: Vec<&str> = Vec::new();
    if !restore_fields.is_empty() {
        if let Ok(mut new_val) = serde_json::from_str::<serde_json::Value>(&config) {
            let needs_restore = restore_fields
                .iter()
                .any(|f| new_val.get(*f).is_some_and(|v| v.as_str() == Some(masked)));
            if needs_restore {
                let existing = existing.as_ref().ok_or_else(|| {
                    ApiError::BadRequest(
                        "cannot restore masked secret: no existing config for this channel".into(),
                    )
                })?;
                let existing_val: serde_json::Value = serde_json::from_str(&existing.config)
                    .map_err(|e| {
                        ApiError::BadRequest(format!(
                            "existing notification config is corrupt; cannot restore secrets: {e}"
                        ))
                    })?;
                for field in restore_fields {
                    if new_val
                        .get(*field)
                        .is_some_and(|v| v.as_str() == Some(masked))
                    {
                        let v = existing_val.get(*field).ok_or_else(|| {
                            ApiError::BadRequest(format!(
                                "existing config has no `{field}` to restore"
                            ))
                        })?;
                        new_val[*field] = v.clone();
                        if v.as_str().is_some_and(|secret| !secret.is_empty()) {
                            kept.push(field);
                        }
                    }
                }
                config = serde_json::to_string(&new_val).map_err(|e| {
                    ApiError::BadRequest(format!("failed to re-serialize notification config: {e}"))
                })?;
            }
        }
    }

    let kept_auth_header: Option<String> = existing
        .as_ref()
        .and_then(|existing| serde_json::from_str::<serde_json::Value>(&existing.config).ok())
        .and_then(|stored| stored.get("auth_header")?.as_str().map(str::to_string));
    validate_notification_config(
        &channel,
        &config,
        &body.alert_types,
        kept_auth_header.as_deref(),
    )?;
    let (secret, destination) = channel_secret_destination(&channel, &config);
    let stored_destination = existing
        .as_ref()
        .and_then(|stored| channel_secret_destination(&stored.channel, &stored.config).1);
    if kept.contains(&secret) && destination != stored_destination {
        return Err(ApiError::BadRequest(format!(
            "{secret}: the stored value would be sent to another host, port or scheme; send it \
             again in the same request, or leave it out"
        )));
    }

    let nc = lorica_config::models::NotificationConfig {
        id,
        channel,
        enabled: body.enabled.unwrap_or(true),
        config,
        alert_types: body.alert_types,
    };

    let masked = db_blocking(&state.store, move |store| {
        store.update_notification_config(&nc)?;
        let mut masked = nc;
        masked.config = mask_sensitive_config(&masked.channel, &masked.config);
        Ok::<_, ApiError>(masked)
    })
    .await?;
    // The reload applies the channel to the dispatcher and, when its
    // endpoint changed, forgets what the previous one achieved.
    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // body carries credentials: not even a hash
    crate::audit::record(
        &state,
        &audit_ctx,
        "notification.update",
        ("notification", &masked.id),
        None,
        None,
    )
    .await;

    Ok(json_data(masked))
}

/// DELETE /api/v1/notifications/:id - remove a notification channel.
pub async fn delete_notification(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let notification_id = id.clone();
    db_blocking(&state.store, move |store| {
        store.delete_notification_config(&id)
    })
    .await?;
    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "notification.delete",
        ("notification", &notification_id),
        None,
        None,
    )
    .await;

    Ok(json_data(
        serde_json::json!({"message": "notification config deleted"}),
    ))
}

// ---- User Preferences ----

/// GET /api/v1/preferences - list every per-user UI preference key/value.
pub async fn list_preferences(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let prefs = db_blocking(&state.store, move |store| store.list_user_preferences()).await?;
    Ok(json_data(serde_json::json!({ "preferences": prefs })))
}

/// JSON body for `PUT /api/v1/preferences/:id`.
#[derive(Deserialize)]
pub struct UpdatePreferenceRequest {
    /// New value to store for the preference (`"never"` / `"always"`
    /// / `"once"`).
    pub value: String,
}

/// PUT /api/v1/preferences/:id - set one user preference value,
/// creating the row when it does not exist yet.
///
/// `id` names the row by its id or by its `preference_key`, the id
/// first. With neither stored, a key in
/// [`lorica_config::models::CREATABLE_PREFERENCE_KEYS`] creates the row
/// (a fresh id, both timestamps now, the import's row shape) and
/// answers `201`; anything else is a `404`. An update answers `200`.
/// The audit row says which happened (`preference.create` or
/// `preference.update`) and names the row's id either way.
pub async fn update_preference(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
    JsonBody(body): JsonBody<UpdatePreferenceRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let value: lorica_config::models::PreferenceValue = body
        .value
        .parse()
        .map_err(|e: strum::ParseError| ApiError::BadRequest(e.to_string()))?;

    let (before_pref, written) = db_blocking(&state.store, move |store| {
        let existing = match store.get_user_preference(&id)? {
            found @ Some(_) => found,
            None => store.get_user_preference_by_key(&id)?,
        };
        let now = chrono::Utc::now();
        let Some(existing) = existing else {
            if !lorica_config::models::CREATABLE_PREFERENCE_KEYS.contains(&id.as_str()) {
                return Err(ApiError::NotFound(format!("preference {id}")));
            }
            let created = lorica_config::models::UserPreference {
                id: lorica_config::store::new_id(),
                preference_key: id,
                value,
                created_at: now,
                updated_at: now,
            };
            store.create_user_preference(&created)?;
            return Ok::<_, ApiError>((None, created));
        };
        let updated = lorica_config::models::UserPreference {
            value,
            updated_at: now,
            ..existing.clone()
        };
        store.update_user_preference(&updated)?;
        Ok((Some(existing), updated))
    })
    .await?;

    let (action, status) = if before_pref.is_some() {
        ("preference.update", StatusCode::OK)
    } else {
        ("preference.create", StatusCode::CREATED)
    };
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let before = before_pref
        .as_ref()
        .and_then(|pref| serde_json::to_value(pref).ok());
    let after = serde_json::to_value(&written).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        action,
        ("preference", &written.id),
        before.as_ref(),
        after.as_ref(),
    )
    .await;

    Ok(json_data_with_status(status, written))
}

/// DELETE /api/v1/preferences/:id - remove a user preference.
pub async fn delete_preference(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let preference_id = id.clone();
    db_blocking(&state.store, move |store| store.delete_user_preference(&id)).await?;

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "preference.delete",
        ("preference", &preference_id),
        None,
        None,
    )
    .await;

    Ok(json_data(
        serde_json::json!({"message": "preference deleted"}),
    ))
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use crate::tests::{parse_data, send, setup_admin_and_login, test_state};

    /// Settings `GlobalSettings::validate_cross_fields` holds against
    /// another one: written alone, or all at their maximum, the pair
    /// breaks that rule (the certificate warning above the critical
    /// threshold, strict flood mode below the plain one) before any
    /// bound is reached, so the sweeps below leave them out.
    const SWEPT_APART: [&str; 4] = [
        "cert_warning_days",
        "cert_critical_days",
        "flood_threshold_rps",
        "flood_strict_rps",
    ];

    /// Every setting the schema publishes an integer `min` and `max` for,
    /// [`SWEPT_APART`] aside: the set the bound and write-back tests
    /// below sweep.
    fn ranged_settings() -> Vec<String> {
        let schema = super::settings_schema();
        let entries = schema.as_object().expect("the schema is an object");
        let ranged_in_schema = |entry: &serde_json::Value| {
            entry.get("min").is_some_and(serde_json::Value::is_i64)
                && entry.get("max").is_some_and(serde_json::Value::is_i64)
        };
        for apart in SWEPT_APART {
            assert!(
                entries.get(apart).is_some_and(ranged_in_schema),
                "{apart} is left out of the sweep but is no ranged setting of the schema"
            );
        }
        let ranged: Vec<String> = entries
            .iter()
            .filter(|(field, entry)| {
                ranged_in_schema(entry) && !SWEPT_APART.contains(&field.as_str())
            })
            .map(|(field, _)| field.clone())
            .collect();
        assert!(!ranged.is_empty(), "the schema publishes no ranged setting");
        ranged
    }

    #[tokio::test]
    async fn each_setting_is_written_inside_the_bounds_the_schema_publishes_and_refused_past_them()
    {
        let schema = super::settings_schema();
        for field in ranged_settings().iter().map(String::as_str) {
            // A node per field: the settings writes of one session share
            // a rate budget the whole sweep would exhaust.
            let (state, sessions, limiter) = test_state().await;
            let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
            let min = schema[field]["min"].as_i64().expect("a published min");
            let max = schema[field]["max"].as_i64().expect("a published max");
            assert!(min < max, "{field}");
            for value in [min, max, min + 1] {
                let body = serde_json::json!({ field: value });
                let answer = send(
                    &state,
                    &sessions,
                    &limiter,
                    "PUT",
                    "/api/v1/settings",
                    &admin,
                    Some(body),
                )
                .await;
                assert_eq!(answer.status(), StatusCode::OK, "{field}={value}");
                let stored = parse_data(answer).await[field].clone();
                let expected = if field == "connection_limits_per_ip" && value == 0 {
                    serde_json::Value::Null
                } else {
                    serde_json::json!(value)
                };
                assert_eq!(stored, expected, "{field}={value}");
            }
            let mut refused = vec![max + 1];
            if min > 0 {
                refused.push(min - 1);
            }
            for value in refused {
                let answer = send(
                    &state,
                    &sessions,
                    &limiter,
                    "PUT",
                    "/api/v1/settings",
                    &admin,
                    Some(serde_json::json!({ field: value })),
                )
                .await;
                assert_eq!(
                    answer.status(),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "{field}={value}"
                );
                let message = String::from_utf8(
                    axum::body::to_bytes(answer.into_body(), usize::MAX)
                        .await
                        .expect("body")
                        .to_vec(),
                )
                .expect("utf-8");
                assert!(message.contains(field), "{message}");
            }
        }
    }

    #[tokio::test]
    async fn the_per_ip_connection_cap_is_lifted_by_zero_and_left_alone_when_absent() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let put = |body: serde_json::Value| {
            send(
                &state,
                &sessions,
                &limiter,
                "PUT",
                "/api/v1/settings",
                &admin,
                Some(body),
            )
        };
        let set =
            parse_data(put(serde_json::json!({ "connection_limits_per_ip": 25 })).await).await;
        assert_eq!(set["connection_limits_per_ip"], 25);
        // A save that does not name it, and one that sends `null`, keep it.
        let other = parse_data(put(serde_json::json!({ "max_active_probes": 7 })).await).await;
        assert_eq!(other["connection_limits_per_ip"], 25);
        let null =
            parse_data(put(serde_json::json!({ "connection_limits_per_ip": null })).await).await;
        assert_eq!(null["connection_limits_per_ip"], 25);
        let lifted =
            parse_data(put(serde_json::json!({ "connection_limits_per_ip": 0 })).await).await;
        assert!(lifted["connection_limits_per_ip"].is_null(), "{lifted}");
    }

    #[tokio::test]
    async fn a_custom_preset_header_the_proxy_cannot_send_is_refused_naming_it() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let put = |name: &str, value: &str| {
            let body = serde_json::json!({
                "custom_security_presets": [
                    { "name": "p1", "headers": { name: value } }
                ]
            });
            send(
                &state,
                &sessions,
                &limiter,
                "PUT",
                "/api/v1/settings",
                &admin,
                Some(body),
            )
        };
        for (name, value, named) in [
            ("X-Note", "a\u{1}b", "custom_security_presets[p1][X-Note]"),
            (
                "X-Note",
                "a\r\nX-Admin: yes",
                "custom_security_presets[p1][X-Note]",
            ),
            ("X Bad", "ok", "custom_security_presets[p1]"),
        ] {
            let answer = put(name, value).await;
            assert_eq!(
                answer.status(),
                StatusCode::BAD_REQUEST,
                "{name:?}: {value:?}"
            );
            let message = String::from_utf8(
                axum::body::to_bytes(answer.into_body(), usize::MAX)
                    .await
                    .expect("body")
                    .to_vec(),
            )
            .expect("utf-8");
            assert!(message.contains(named), "{message}");
        }
        let stored = parse_data(put("X-Note", "café\tau lait").await).await;
        assert_eq!(
            stored["custom_security_presets"][0]["headers"]["X-Note"],
            "café\tau lait"
        );
    }

    #[tokio::test]
    async fn the_cert_export_owner_and_group_are_cleared_by_null_and_kept_when_absent() {
        // Review B10: `null` used to read as absent, so a stored uid or
        // gid could be changed and never removed.
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let put = |body: serde_json::Value| {
            send(
                &state,
                &sessions,
                &limiter,
                "PUT",
                "/api/v1/settings",
                &admin,
                Some(body),
            )
        };
        let set = parse_data(
            put(serde_json::json!({
                "cert_export_owner_uid": 1001,
                "cert_export_group_gid": 2001,
            }))
            .await,
        )
        .await;
        assert_eq!(set["cert_export_owner_uid"], 1001);
        assert_eq!(set["cert_export_group_gid"], 2001);

        let other = parse_data(put(serde_json::json!({ "max_active_probes": 7 })).await).await;
        assert_eq!(other["cert_export_owner_uid"], 1001, "absent keeps");
        assert_eq!(other["cert_export_group_gid"], 2001, "absent keeps");

        let uid_cleared =
            parse_data(put(serde_json::json!({ "cert_export_owner_uid": null })).await).await;
        assert!(
            uid_cleared["cert_export_owner_uid"].is_null(),
            "{uid_cleared}"
        );
        assert_eq!(
            uid_cleared["cert_export_group_gid"], 2001,
            "only the named one"
        );

        let gid_cleared =
            parse_data(put(serde_json::json!({ "cert_export_group_gid": null })).await).await;
        assert!(
            gid_cleared["cert_export_group_gid"].is_null(),
            "{gid_cleared}"
        );
        let stored = {
            let store = state.store.lock().await;
            store.get_global_settings().expect("settings read")
        };
        assert_eq!(stored.cert_export_owner_uid, None);
        assert_eq!(stored.cert_export_group_gid, None);
    }

    #[tokio::test]
    async fn the_password_policy_is_written_inside_its_published_bounds_and_audited() {
        // Review B11: the policy had no write path at all.
        let (state, sessions, limiter, _dir) = audited_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let put = |body: serde_json::Value| {
            send(
                &state,
                &sessions,
                &limiter,
                "PUT",
                "/api/v1/settings",
                &admin,
                Some(body),
            )
        };
        let schema = super::settings_schema();
        let min = schema["password_min_length"]["min"]
            .as_i64()
            .expect("a published min");
        let max = schema["password_min_length"]["max"]
            .as_i64()
            .expect("a published max");
        assert_eq!(schema["password_require_complexity"]["type"], "boolean");
        for value in [min, max] {
            let answer = put(serde_json::json!({ "password_min_length": value })).await;
            assert_eq!(answer.status(), StatusCode::OK, "{value}");
            assert_eq!(parse_data(answer).await["password_min_length"], value);
        }
        for value in [min - 1, max + 1] {
            let answer = put(serde_json::json!({ "password_min_length": value })).await;
            assert_eq!(answer.status(), StatusCode::UNPROCESSABLE_ENTITY, "{value}");
        }
        let defaults = lorica_config::models::GlobalSettings::default();
        let flipped = !defaults.password_require_complexity;
        let answer = put(serde_json::json!({ "password_require_complexity": flipped })).await;
        assert_eq!(answer.status(), StatusCode::OK);
        assert_eq!(
            parse_data(answer).await["password_require_complexity"],
            flipped
        );

        let rows =
            crate::automation::test_support::audit_rows_under(&state, "settings.update").await;
        let named: Vec<&str> = rows.iter().map(|row| row.target_id.as_str()).collect();
        assert!(named.contains(&"password_min_length"), "{named:?}");
        assert!(named.contains(&"password_require_complexity"), "{named:?}");

        // The read the dashboard renders the policy from answers both.
        let read = parse_data(
            send(
                &state,
                &sessions,
                &limiter,
                "GET",
                "/api/v1/settings",
                &admin,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(read["password_min_length"], max);
        assert_eq!(read["password_require_complexity"], flipped);
    }

    #[tokio::test]
    async fn a_password_set_after_a_policy_write_is_held_to_the_new_policy() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let create_user = |username: &'static str, password: String| {
            send(
                &state,
                &sessions,
                &limiter,
                "POST",
                "/api/v1/users",
                &admin,
                Some(serde_json::json!({
                    "username": username,
                    "password": password,
                    "role": "viewer",
                })),
            )
        };
        let stricter = 20_usize;
        let answer = send(
            &state,
            &sessions,
            &limiter,
            "PUT",
            "/api/v1/settings",
            &admin,
            Some(serde_json::json!({
                "password_min_length": stricter,
                "password_require_complexity": true,
            })),
        )
        .await;
        assert_eq!(answer.status(), StatusCode::OK);

        let complex = |len: usize| format!("Aa1!{}", "x".repeat(len - 4));
        let short = create_user("short01", complex(stricter - 1)).await;
        assert_eq!(short.status(), StatusCode::BAD_REQUEST);
        let long_enough = create_user("long01", complex(stricter)).await;
        assert_eq!(long_enough.status(), StatusCode::CREATED);

        let floor = lorica_config::models::GlobalSettings::PASSWORD_MIN_LENGTH_FLOOR as usize;
        let answer = send(
            &state,
            &sessions,
            &limiter,
            "PUT",
            "/api/v1/settings",
            &admin,
            Some(serde_json::json!({
                "password_min_length": floor,
                "password_require_complexity": false,
            })),
        )
        .await;
        assert_eq!(answer.status(), StatusCode::OK);
        let plain = create_user("plain01", "a".repeat(floor)).await;
        assert_eq!(plain.status(), StatusCode::CREATED);
        let too_short = create_user("plain02", "a".repeat(floor - 1)).await;
        assert_eq!(too_short.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn the_settings_audit_payload_tells_a_cleared_uid_from_an_absent_one() {
        // The request is hashed into the audit row; a clear and a write
        // that never named the field must not hash alike.
        let absent: super::UpdateSettingsRequest =
            serde_json::from_value(serde_json::json!({})).expect("parses");
        let cleared: super::UpdateSettingsRequest =
            serde_json::from_value(serde_json::json!({ "cert_export_owner_uid": null }))
                .expect("parses");
        let absent = serde_json::to_value(&absent).expect("serialises");
        let cleared = serde_json::to_value(&cleared).expect("serialises");
        assert!(absent.get("cert_export_owner_uid").is_none(), "{absent}");
        assert_eq!(cleared["cert_export_owner_uid"], serde_json::Value::Null);
        assert!(cleared.get("cert_export_owner_uid").is_some(), "{cleared}");
    }

    #[tokio::test]
    async fn the_stream_log_settings_are_written_and_a_negative_retention_is_refused() {
        // Story 12.9 Lot C1: the retention and the two sink toggles.
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let put = |body: serde_json::Value| {
            send(
                &state,
                &sessions,
                &limiter,
                "PUT",
                "/api/v1/settings",
                &admin,
                Some(body),
            )
        };
        let defaults = lorica_config::models::GlobalSettings::default();
        let flipped = serde_json::json!({
            "stream_access_log_retention": 0,
            "syslog_stream_enabled": !defaults.syslog_stream_enabled,
            "otlp_logs_stream_enabled": !defaults.otlp_logs_stream_enabled,
        });
        let answer = put(flipped.clone()).await;
        assert_eq!(answer.status(), StatusCode::OK);
        let stored = parse_data(answer).await;
        for (field, value) in flipped.as_object().expect("an object") {
            assert_eq!(&stored[field], value, "{field}");
        }
        let schema = super::settings_schema();
        let min = schema["stream_access_log_retention"]["min"]
            .as_i64()
            .expect("a published min");
        let refused = put(serde_json::json!({ "stream_access_log_retention": min - 1 })).await;
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let message = String::from_utf8(
            axum::body::to_bytes(refused.into_body(), usize::MAX)
                .await
                .expect("body")
                .to_vec(),
        )
        .expect("utf-8");
        assert!(message.contains("stream_access_log_retention"), "{message}");
    }

    #[tokio::test]
    async fn the_live_transfer_switch_is_published_with_its_default_and_written_both_ways() {
        // Story 12.16: the node-wide kill switch beside its bound.
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let defaults = lorica_config::models::GlobalSettings::default();
        let schema = super::settings_schema();
        assert_eq!(schema["stream_transfer_on_upgrade"]["type"], "boolean");
        assert_eq!(
            schema["stream_transfer_on_upgrade"]["default"],
            defaults.stream_transfer_on_upgrade
        );
        assert_eq!(
            schema["stream_transfer_timeout_ms"]["default"],
            defaults.stream_transfer_timeout_ms
        );
        for value in [
            !defaults.stream_transfer_on_upgrade,
            defaults.stream_transfer_on_upgrade,
        ] {
            let answer = send(
                &state,
                &sessions,
                &limiter,
                "PUT",
                "/api/v1/settings",
                &admin,
                Some(serde_json::json!({ "stream_transfer_on_upgrade": value })),
            )
            .await;
            assert_eq!(answer.status(), StatusCode::OK, "{value}");
            assert_eq!(
                parse_data(answer).await["stream_transfer_on_upgrade"],
                value,
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn the_document_the_dashboard_reads_is_written_back_with_its_changes() {
        // The dashboard sends back the whole document it read, edited.
        // Every one of these settings must take the edit rather than be
        // dropped as an unknown key, which is what the Network tab's
        // fields were from 1.6.0 to 1.9.0.
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let read = send(
            &state,
            &sessions,
            &limiter,
            "GET",
            "/api/v1/settings",
            &admin,
            None,
        )
        .await;
        let mut document = parse_data(read).await;
        let schema = super::settings_schema();
        for field in ranged_settings().iter().map(String::as_str) {
            document[field] = schema[field]["max"].clone();
        }
        let written = send(
            &state,
            &sessions,
            &limiter,
            "PUT",
            "/api/v1/settings",
            &admin,
            Some(document),
        )
        .await;
        assert_eq!(written.status(), StatusCode::OK);
        let stored = parse_data(written).await;
        for field in ranged_settings().iter().map(String::as_str) {
            assert_eq!(stored[field], schema[field]["max"], "{field}");
        }
    }

    #[tokio::test]
    async fn the_schema_publishes_the_builtin_presets_and_the_node_local_fields_as_the_code_holds_them(
    ) {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let schema = parse_data(
            send(
                &state,
                &sessions,
                &limiter,
                "GET",
                "/api/v1/settings/schema",
                &admin,
                None,
            )
            .await,
        )
        .await;

        let published: Vec<lorica_config::models::SecurityHeaderPreset> =
            serde_json::from_value(schema[super::BUILTIN_SECURITY_PRESETS_KEY].clone())
                .expect("the presets read back as the model");
        assert_eq!(published, lorica_config::models::builtin_security_presets());

        let node_local: Vec<String> =
            serde_json::from_value(schema[super::NODE_LOCAL_FIELDS_KEY].clone())
                .expect("a list of names");
        assert_eq!(
            node_local,
            lorica_config::canonical::node_local_setting_fields()
        );
        let document = serde_json::to_value(lorica_config::models::GlobalSettings::default())
            .expect("settings serialise");
        for field in &node_local {
            assert!(document.get(field).is_some(), "`{field}` is not a setting");
        }

        // Neither key can be mistaken for a setting's bounds.
        for key in [
            super::BUILTIN_SECURITY_PRESETS_KEY,
            super::NODE_LOCAL_FIELDS_KEY,
        ] {
            assert!(document.get(key).is_none(), "`{key}` names a setting");
        }
    }

    /// A node whose audit rows can be read back, and the directory
    /// holding its log store, which must outlive the test.
    async fn audited_state() -> (
        crate::server::AppState,
        crate::middleware::auth::SessionStore,
        crate::middleware::rate_limit::RateLimiter,
        tempfile::TempDir,
    ) {
        let (mut state, sessions, limiter) = test_state().await;
        let dir: tempfile::TempDir = tempfile::tempdir().expect("test setup: tempdir");
        state.log_store = Some(std::sync::Arc::new(
            crate::log_store::LogStore::open(dir.path()).expect("test setup: log store"),
        ));
        (state, sessions, limiter, dir)
    }

    /// `PUT /api/v1/preferences/{target}` with `value`, as `cookie`.
    async fn put_preference(
        state: &crate::server::AppState,
        sessions: &crate::middleware::auth::SessionStore,
        limiter: &crate::middleware::rate_limit::RateLimiter,
        cookie: &str,
        target: &str,
        value: &str,
    ) -> axum::response::Response {
        send(
            state,
            sessions,
            limiter,
            "PUT",
            &format!("/api/v1/preferences/{target}"),
            cookie,
            Some(serde_json::json!({ "value": value })),
        )
        .await
    }

    #[tokio::test]
    async fn the_theme_preference_is_created_by_its_first_write_and_updated_by_the_next() {
        // The dashboard's theme toggle writes `theme` by key, and no
        // backend path creates the row (review B8): the first write has
        // to.
        assert!(lorica_config::models::CREATABLE_PREFERENCE_KEYS.contains(&"theme"));
        let (state, sessions, limiter, _dir) = audited_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let put = |target: String, value: &'static str| {
            let (state, sessions, limiter, admin) = (&state, &sessions, &limiter, &admin);
            async move { put_preference(state, sessions, limiter, admin, &target, value).await }
        };

        let created = put("theme".into(), "always").await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let created = parse_data(created).await;
        assert_eq!(created["preference_key"], "theme");
        assert_eq!(created["value"], "always");
        let id = created["id"].as_str().expect("an id").to_string();
        assert_ne!(id, "theme", "the row gets an id of its own");
        assert_eq!(created["created_at"], created["updated_at"]);

        let listed = parse_data(
            send(
                &state,
                &sessions,
                &limiter,
                "GET",
                "/api/v1/preferences",
                &admin,
                None,
            )
            .await,
        )
        .await;
        let rows = listed["preferences"].as_array().expect("a list");
        assert_eq!(rows.len(), 1, "{listed}");
        assert_eq!(rows[0]["id"], id.as_str());
        assert_eq!(rows[0]["value"], "always");

        // Once it exists, the key and the id both reach the same row.
        let by_key = put("theme".into(), "never").await;
        assert_eq!(by_key.status(), StatusCode::OK);
        let by_key = parse_data(by_key).await;
        assert_eq!(by_key["id"], id.as_str());
        assert_eq!(by_key["value"], "never");
        let by_id = put(id.clone(), "always").await;
        assert_eq!(by_id.status(), StatusCode::OK);
        assert_eq!(parse_data(by_id).await["value"], "always");

        let created_rows =
            crate::automation::test_support::audit_rows_under(&state, "preference.create").await;
        assert_eq!(created_rows.len(), 1);
        assert_eq!(created_rows[0].target_id, id);
        assert!(created_rows[0].before_payload_hash.is_empty());
        let updated_rows =
            crate::automation::test_support::audit_rows_under(&state, "preference.update").await;
        assert_eq!(updated_rows.len(), 2);
        assert!(updated_rows.iter().all(|row| row.target_id == id));
    }

    #[tokio::test]
    async fn a_preference_write_naming_no_row_and_no_creatable_key_is_a_404() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let target = "dashboard_never_wrote_this";
        assert!(!lorica_config::models::CREATABLE_PREFERENCE_KEYS.contains(&target));
        let answer = put_preference(&state, &sessions, &limiter, &admin, target, "always").await;
        assert_eq!(answer.status(), StatusCode::NOT_FOUND);
        let listed = parse_data(
            send(
                &state,
                &sessions,
                &limiter,
                "GET",
                "/api/v1/preferences",
                &admin,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(listed["preferences"], serde_json::json!([]));
    }

    /// `exported` with the setting `key` written as `value` in its
    /// `[global_settings]` table, and without the `[[users]]` tables,
    /// whose redacted hashes the import refuses (a file listing no user
    /// leaves the accounts as they are).
    fn with_setting(exported: &str, key: &str, value: i64) -> String {
        with_setting_raw(exported, key, &value.to_string())
    }

    /// [`with_setting`] with the value written as `raw` TOML.
    fn with_setting_raw(exported: &str, key: &str, raw: &str) -> String {
        let mut file = String::new();
        let mut section = String::new();
        for line in exported.lines() {
            if line.starts_with('[') {
                section = line.trim_matches(|c| c == '[' || c == ']').to_string();
            }
            let replaced = section == "global_settings" && line.starts_with(&format!("{key} = "));
            if section != "users" && !replaced {
                file.push_str(line);
                file.push('\n');
            }
            if line == "[global_settings]" {
                file.push_str(&format!("{key} = {raw}\n"));
            }
        }
        file
    }

    #[tokio::test]
    async fn the_schema_the_api_and_the_import_hold_every_setting_to_the_same_bounds() {
        use crate::middleware::rate_limit::RateLimiter;
        use lorica_config::validation::settings::{SettingBound, SETTING_BOUNDS};

        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let exported =
            lorica_config::export::export_to_toml(&*state.store.lock().await).expect("export");
        let accepted = send(
            &state,
            &sessions,
            &RateLimiter::new(),
            "POST",
            "/api/v1/config/import",
            &admin,
            Some(serde_json::json!({
                "toml_content": with_setting(&exported, SETTING_BOUNDS[0].key, SETTING_BOUNDS[0].min),
            })),
        )
        .await;
        assert_eq!(
            accepted.status(),
            StatusCode::OK,
            "the file as exported imports"
        );
        let schema = super::settings_schema();
        for SettingBound { key, min, max } in SETTING_BOUNDS {
            assert_eq!(schema[key]["type"], "integer", "{key}");
            assert_eq!(schema[key]["min"].as_i64(), Some(*min), "{key}");
            assert_eq!(schema[key]["max"].as_i64(), Some(*max), "{key}");

            for value in [*min, *max] {
                // A cross-field rule ties a few bounded settings to a
                // partner: at an extreme the pair, not the bound, may
                // refuse, and the stored document says which.
                let pair_refusal = {
                    let store = state.store.lock().await;
                    let mut document =
                        serde_json::to_value(store.get_global_settings().expect("settings read"))
                            .expect("settings serialise");
                    document[*key] = serde_json::json!(value);
                    serde_json::from_value::<lorica_config::models::GlobalSettings>(document)
                        .expect("a value inside the bounds fits the type")
                        .validate_cross_fields()
                        .err()
                };
                let written = send(
                    &state,
                    &sessions,
                    &RateLimiter::new(),
                    "PUT",
                    "/api/v1/settings",
                    &admin,
                    Some(serde_json::json!({ *key: value })),
                )
                .await;
                match pair_refusal {
                    None => {
                        assert_eq!(written.status(), StatusCode::OK, "PUT {key}={value}");
                        let stored = parse_data(written).await[*key].clone();
                        // The per-IP cap stores its "none" as `null`.
                        assert!(
                            stored == serde_json::json!(value) || (value == 0 && stored.is_null()),
                            "PUT {key}={value} stored {stored}"
                        );
                    }
                    Some(reason) => {
                        assert_eq!(
                            written.status(),
                            StatusCode::BAD_REQUEST,
                            "PUT {key}={value}"
                        );
                        let message = String::from_utf8(
                            axum::body::to_bytes(written.into_body(), usize::MAX)
                                .await
                                .expect("body")
                                .to_vec(),
                        )
                        .expect("utf-8");
                        assert!(message.contains(&reason), "PUT {key}={value}: {message}");
                    }
                }
            }

            let mut refused = vec![max + 1];
            if *min > 0 {
                refused.push(min - 1);
            }
            for value in refused {
                // Each write on a budget of its own: the sweep would
                // exhaust the settings and import rate limits.
                let written = send(
                    &state,
                    &sessions,
                    &RateLimiter::new(),
                    "PUT",
                    "/api/v1/settings",
                    &admin,
                    Some(serde_json::json!({ *key: value })),
                )
                .await;
                assert!(written.status().is_client_error(), "PUT {key}={value}");
                let imported = send(
                    &state,
                    &sessions,
                    &RateLimiter::new(),
                    "POST",
                    "/api/v1/config/import",
                    &admin,
                    Some(serde_json::json!({
                        "toml_content": with_setting(&exported, key, value),
                    })),
                )
                .await;
                assert_eq!(
                    imported.status(),
                    StatusCode::BAD_REQUEST,
                    "import {key}={value}"
                );
            }
        }
    }

    /// Write `ip_blocklist_source_url` as `value` on a rate budget of its
    /// own.
    async fn put_blocklist_source(
        state: &crate::server::AppState,
        sessions: &crate::middleware::auth::SessionStore,
        admin: &str,
        value: &str,
    ) -> axum::response::Response {
        send(
            state,
            sessions,
            &crate::middleware::rate_limit::RateLimiter::new(),
            "PUT",
            "/api/v1/settings",
            admin,
            Some(serde_json::json!({ "ip_blocklist_source_url": value })),
        )
        .await
    }

    /// Issue #74: a blocklist source is `http` or `https`, names a host,
    /// carries no credentials and stays inside its length; anything else
    /// is a 400 on the dashboard's write and on the import alike, and
    /// nothing is stored. Empty returns to the built-in feed.
    #[tokio::test]
    async fn the_blocklist_source_is_refused_off_http_or_with_credentials_by_put_and_import() {
        use lorica_config::validation::settings::bounds::{
            IP_BLOCKLIST_SOURCE_SCHEMES, IP_BLOCKLIST_SOURCE_URL_MAX_LEN,
        };
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let stored_source = |state: &crate::server::AppState| {
            let state = state.clone();
            async move {
                state
                    .store
                    .lock()
                    .await
                    .get_global_settings()
                    .expect("settings")
                    .ip_blocklist_source_url
            }
        };

        for scheme in IP_BLOCKLIST_SOURCE_SCHEMES {
            let url = format!("{scheme}://mirror.example.com/v4.txt");
            let answer = put_blocklist_source(&state, &sessions, &admin, &format!(" {url} ")).await;
            assert_eq!(answer.status(), StatusCode::OK, "{url}");
            assert_eq!(parse_data(answer).await["ip_blocklist_source_url"], url);
            assert_eq!(stored_source(&state).await.as_deref(), Some(url.as_str()));
        }
        let kept = stored_source(&state).await;

        let too_long = format!(
            "https://mirror.example.com/{}",
            "a".repeat(IP_BLOCKLIST_SOURCE_URL_MAX_LEN)
        );
        for refused in [
            "ftp://mirror.example.com/v4.txt",
            "gopher://mirror.example.com/",
            "mirror.example.com/v4.txt",
            "https://user:hunter2@mirror.example.com/v4.txt",
            "https://user@mirror.example.com/v4.txt",
            too_long.as_str(),
        ] {
            let answer = put_blocklist_source(&state, &sessions, &admin, refused).await;
            assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{refused}");
            let message = String::from_utf8(
                axum::body::to_bytes(answer.into_body(), usize::MAX)
                    .await
                    .expect("body")
                    .to_vec(),
            )
            .expect("utf-8");
            assert!(message.contains("ip_blocklist_source_url"), "{message}");
            assert!(
                !message.contains("hunter2"),
                "the refusal echoes a credential"
            );
            assert_eq!(stored_source(&state).await, kept, "{refused} was stored");
        }

        let exported =
            lorica_config::export::export_to_toml(&*state.store.lock().await).expect("export");
        let imported = send(
            &state,
            &sessions,
            &crate::middleware::rate_limit::RateLimiter::new(),
            "POST",
            "/api/v1/config/import",
            &admin,
            Some(serde_json::json!({
                "toml_content": with_setting_raw(
                    &exported,
                    "ip_blocklist_source_url",
                    "\"ftp://mirror.example.com/v4.txt\"",
                ),
            })),
        )
        .await;
        assert_eq!(imported.status(), StatusCode::BAD_REQUEST, "import ftp");
        assert_eq!(stored_source(&state).await, kept, "the import stored it");

        let answer = put_blocklist_source(&state, &sessions, &admin, "  ").await;
        assert_eq!(answer.status(), StatusCode::OK);
        assert!(parse_data(answer).await["ip_blocklist_source_url"].is_null());
        assert_eq!(
            stored_source(&state).await,
            None,
            "empty is the built-in feed"
        );
    }

    /// Issue #88: the extra sources are replaced as a list, cleaned of
    /// blanks and repeats, and refused whole when one breaks the rule.
    #[tokio::test]
    async fn the_extra_blocklist_sources_are_cleaned_replaced_and_refused_whole() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let put = |urls: serde_json::Value| {
            let (state, sessions, admin) = (state.clone(), sessions.clone(), admin.clone());
            async move {
                send(
                    &state,
                    &sessions,
                    &crate::middleware::rate_limit::RateLimiter::new(),
                    "PUT",
                    "/api/v1/settings",
                    &admin,
                    Some(serde_json::json!({ "ip_blocklist_extra_source_urls": urls })),
                )
                .await
            }
        };
        let one = "https://lists.example.com/v4.txt";
        let answer = put(serde_json::json!([format!(" {one} "), "", one])).await;
        assert_eq!(answer.status(), StatusCode::OK);
        assert_eq!(
            parse_data(answer).await["ip_blocklist_extra_source_urls"],
            serde_json::json!([one])
        );
        let max = super::settings_schema()["ip_blocklist_extra_source_urls"]["max_items"]
            .as_u64()
            .expect("the schema publishes the count");
        let too_many: Vec<String> = (0..=max)
            .map(|n| format!("https://lists.example.com/{n}.txt"))
            .collect();
        for refused in [
            serde_json::json!([one, "ftp://lists.example.com/v4.txt"]),
            serde_json::json!(too_many),
        ] {
            let answer = put(refused.clone()).await;
            assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{refused}");
            let stored = state.store.lock().await.get_global_settings();
            assert_eq!(
                stored.expect("settings").ip_blocklist_extra_source_urls,
                [one]
            );
        }
        let cleared = put(serde_json::json!([])).await;
        assert_eq!(
            parse_data(cleared).await["ip_blocklist_extra_source_urls"],
            serde_json::json!([])
        );
    }

    #[tokio::test]
    async fn the_schema_publishes_the_blocklist_source_s_default_length_and_schemes() {
        use lorica_config::validation::settings::bounds::{
            IP_BLOCKLIST_SOURCE_SCHEMES, IP_BLOCKLIST_SOURCE_URL_MAX_LEN,
        };
        let schema = super::settings_schema();
        let source = &schema["ip_blocklist_source_url"];
        assert_eq!(source["type"], "string");
        assert_eq!(
            source["default"],
            lorica_config::models::GlobalSettings::DEFAULT_IP_BLOCKLIST_SOURCE_URL
        );
        assert_eq!(
            source["max_length"].as_u64(),
            Some(IP_BLOCKLIST_SOURCE_URL_MAX_LEN as u64)
        );
        assert_eq!(
            source["schemes"],
            serde_json::json!(IP_BLOCKLIST_SOURCE_SCHEMES)
        );
    }

    #[tokio::test]
    async fn the_schema_publishes_the_otlp_service_name_s_default_and_length() {
        use lorica_config::validation::settings::bounds::OTLP_SERVICE_NAME_MAX_LEN;
        let schema = super::settings_schema();
        let name = &schema["otlp_service_name"];
        assert_eq!(name["type"], "string");
        assert_eq!(
            name["default"],
            lorica_config::models::GlobalSettings::default().otlp_service_name
        );
        assert_eq!(
            name["max_length"].as_u64(),
            Some(OTLP_SERVICE_NAME_MAX_LEN as u64)
        );
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let put = |value: String| {
            let (state, sessions, limiter, admin) = (&state, &sessions, &limiter, &admin);
            async move {
                send(
                    state,
                    sessions,
                    limiter,
                    "PUT",
                    "/api/v1/settings",
                    admin,
                    Some(serde_json::json!({ "otlp_service_name": value })),
                )
                .await
                .status()
            }
        };
        assert_eq!(
            put("a".repeat(OTLP_SERVICE_NAME_MAX_LEN)).await,
            StatusCode::OK
        );
        assert_eq!(
            put("a".repeat(OTLP_SERVICE_NAME_MAX_LEN + 1)).await,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn a_custom_preset_name_the_dashboard_would_refuse_is_refused() {
        use lorica_config::validation::settings::bounds::SECURITY_PRESET_NAME_MAX_LEN;
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let put = |name: String| {
            let (state, sessions, limiter, admin) = (&state, &sessions, &limiter, &admin);
            async move {
                send(
                    state,
                    sessions,
                    limiter,
                    "PUT",
                    "/api/v1/settings",
                    admin,
                    Some(serde_json::json!({
                        "custom_security_presets": [{ "name": name, "headers": { "X-House": "1" } }],
                    })),
                )
                .await
                .status()
            }
        };
        for refused in [
            String::new(),
            "my preset".to_string(),
            "a".repeat(SECURITY_PRESET_NAME_MAX_LEN + 1),
        ] {
            assert_eq!(
                put(refused.clone()).await,
                StatusCode::BAD_REQUEST,
                "{refused:?}"
            );
        }
        assert_eq!(
            put("a".repeat(SECURITY_PRESET_NAME_MAX_LEN)).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn an_otlp_logs_header_over_grpc_is_refused_whether_or_not_export_is_on() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        for enabled in [false, true] {
            let answer = send(
                &state,
                &sessions,
                &limiter,
                "PUT",
                "/api/v1/settings",
                &admin,
                Some(serde_json::json!({
                    "otlp_protocol": "grpc",
                    "otlp_logs_auth_header": "Bearer t",
                    "otlp_logs_enabled": enabled,
                })),
            )
            .await;
            assert_eq!(
                answer.status(),
                StatusCode::BAD_REQUEST,
                "enabled={enabled}"
            );
        }
        let answer = send(
            &state,
            &sessions,
            &limiter,
            "PUT",
            "/api/v1/settings",
            &admin,
            Some(serde_json::json!({
                "otlp_protocol": "http-proto",
                "otlp_logs_auth_header": "Bearer t",
            })),
        )
        .await;
        assert_eq!(answer.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_custom_preset_a_route_uses_cannot_be_removed_or_renamed() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let presets = |name: &str| {
            serde_json::json!({
                "custom_security_presets": [{ "name": name, "headers": { "X-House": "1" } }],
            })
        };
        let put = |body: serde_json::Value| {
            let (state, sessions, limiter, admin) = (&state, &sessions, &limiter, &admin);
            async move {
                send(
                    state,
                    sessions,
                    limiter,
                    "PUT",
                    "/api/v1/settings",
                    admin,
                    Some(body),
                )
                .await
                .status()
            }
        };
        assert_eq!(put(presets("house")).await, StatusCode::OK);
        let created = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            "/api/v1/routes",
            &admin,
            Some(serde_json::json!({
                "hostname": "app.example.com",
                "security_headers": "house",
            })),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);

        assert_eq!(put(presets("renamed")).await, StatusCode::CONFLICT);
        assert_eq!(
            put(serde_json::json!({ "custom_security_presets": [] })).await,
            StatusCode::CONFLICT
        );
        // Editing the headers of the preset a route uses is not a removal.
        let edited = serde_json::json!({
            "custom_security_presets": [{ "name": "house", "headers": { "X-House": "2" } }],
        });
        assert_eq!(put(edited).await, StatusCode::OK);
    }

    /// A body for `POST /api/v1/notifications`.
    fn channel(
        channel: &str,
        config: serde_json::Value,
        alert_types: &[&str],
    ) -> serde_json::Value {
        serde_json::json!({
            "channel": channel,
            "config": config.to_string(),
            "alert_types": alert_types,
        })
    }

    fn email() -> serde_json::Value {
        serde_json::json!({
            "smtp_host": "smtp.example.com",
            "from_address": "lorica@example.com",
            "to_address": "ops@example.com",
        })
    }

    #[tokio::test]
    async fn a_notification_channel_the_dispatcher_could_not_use_is_refused() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let every_alert: Vec<&str> = lorica_notify::events::AlertType::ALL
            .iter()
            .map(|alert| alert.as_str())
            .chain(std::iter::once("*"))
            .collect();
        let webhook = serde_json::json!({ "url": "https://hooks.example.com/x" });
        let with_auth_header = |auth_header: String| serde_json::json!({ "url": "https://hooks.example.com/x", "auth_header": auth_header });
        let bound = lorica_config::validation::route::HEADER_VALUE_MAX_BYTES;
        let accepted = [
            channel("email", email(), &every_alert),
            channel("webhook", webhook.clone(), &[]),
            channel("slack", webhook.clone(), &["*"]),
            channel("webhook", with_auth_header("a".repeat(bound)), &[]),
        ];
        let mut without_recipient = email();
        without_recipient["to_address"] = serde_json::json!(" ");
        let refused = [
            channel(
                "email",
                serde_json::json!({ "smtp_host": "smtp.example.com" }),
                &[],
            ),
            channel("email", without_recipient, &[]),
            channel("webhook", serde_json::json!({ "method": "POST" }), &[]),
            channel("slack", serde_json::json!({ "url": "" }), &[]),
            channel("webhook", webhook, &["no_such_alert"]),
            channel("webhook", with_auth_header("a".repeat(bound + 1)), &[]),
            channel(
                "webhook",
                with_auth_header("Bearer t\r\nX-Injected: 1".into()),
                &[],
            ),
            channel("slack", with_auth_header("Bearer \u{0}".into()), &[]),
        ];
        let create = |body: serde_json::Value| {
            let (state, sessions, admin) = (&state, &sessions, &admin);
            async move {
                send(
                    state,
                    sessions,
                    &crate::middleware::rate_limit::RateLimiter::new(),
                    "POST",
                    "/api/v1/notifications",
                    admin,
                    Some(body),
                )
                .await
                .status()
            }
        };
        for body in accepted {
            assert_eq!(create(body.clone()).await, StatusCode::CREATED, "{body}");
        }
        for body in refused {
            assert_eq!(
                create(body.clone()).await,
                StatusCode::BAD_REQUEST,
                "{body}"
            );
        }
    }

    #[tokio::test]
    async fn an_update_is_checked_after_its_masked_secrets_are_restored() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let created = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            "/api/v1/notifications",
            &admin,
            Some(channel(
                "webhook",
                serde_json::json!({ "url": "https://hooks.example.com/x" }),
                &["backend_down"],
            )),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let id = parse_data(created).await["id"]
            .as_str()
            .expect("an id")
            .to_string();
        let update = |config: serde_json::Value, alert_types: &[&str]| {
            channel("webhook", config, alert_types)
        };
        let uri = format!("/api/v1/notifications/{id}");
        let masked = serde_json::json!({
            "url": lorica_config::models::NotificationConfig::MASKED_SECRET,
        });
        let answer = send(
            &state,
            &sessions,
            &limiter,
            "PUT",
            &uri,
            &admin,
            Some(update(masked.clone(), &["backend_down"])),
        )
        .await;
        assert_eq!(answer.status(), StatusCode::OK, "the stored url is kept");
        let answer = send(
            &state,
            &sessions,
            &limiter,
            "PUT",
            &uri,
            &admin,
            Some(update(masked, &["no_such_alert"])),
        )
        .await;
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
        let answer = send(
            &state,
            &sessions,
            &limiter,
            "PUT",
            &uri,
            &admin,
            Some(update(serde_json::json!({ "url": "" }), &[])),
        )
        .await;
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
    }

    /// Creating, changing or deleting a channel reloads the dispatcher,
    /// which applies it: before, a channel saved on the Settings page
    /// received nothing until another change triggered a reload.
    #[tokio::test]
    async fn every_channel_write_reloads_the_dispatcher() {
        let (mut state, sessions, limiter) = test_state().await;
        let (reload_tx, reload_rx) = tokio::sync::watch::channel(0u64);
        state.config_reload_tx = Some(reload_tx);
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let at_start = *reload_rx.borrow();
        let body = channel(
            "webhook",
            serde_json::json!({ "url": "https://hooks.example.com/x" }),
            &["backend_down"],
        );
        let created = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            "/api/v1/notifications",
            &admin,
            Some(body.clone()),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        assert_eq!(*reload_rx.borrow(), at_start + 1, "create");
        let id = parse_data(created).await["id"]
            .as_str()
            .expect("an id")
            .to_string();
        let uri = format!("/api/v1/notifications/{id}");
        let updated = send(&state, &sessions, &limiter, "PUT", &uri, &admin, Some(body)).await;
        assert_eq!(updated.status(), StatusCode::OK);
        assert_eq!(*reload_rx.borrow(), at_start + 2, "update");
        let deleted = send(&state, &sessions, &limiter, "DELETE", &uri, &admin, None).await;
        assert_eq!(deleted.status(), StatusCode::OK);
        assert_eq!(*reload_rx.borrow(), at_start + 3, "delete");
    }
}
