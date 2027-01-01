//! The rules the global settings are held to, whoever writes them.
//!
//! `PUT /api/v1/settings` checks each field it is sent with the
//! per-field functions here, and [`validate_settings`] checks a whole
//! settings document with the same functions and the same bounds, which
//! is how the TOML import is held to the API's rules. The bounds are
//! also what `GET /api/v1/settings/schema` publishes, so the dashboard,
//! the API and the import cannot disagree on a range.

use crate::models::GlobalSettings;

/// The numeric bounds and enum choice sets of the operator-tunable
/// settings. One constant per bound, read by the API's validator, its
/// schema and [`SETTING_BOUNDS`].
pub mod bounds {
    use crate::models::GlobalSettings;

    /// Lowest `health_max_concurrent_probes`.
    pub const HEALTH_MAX_CONCURRENT_PROBES_MIN: i32 = 1;
    /// Highest `health_max_concurrent_probes`.
    pub const HEALTH_MAX_CONCURRENT_PROBES_MAX: i32 = 512;
    /// Lowest `default_health_check_interval_s`.
    pub const DEFAULT_HEALTH_CHECK_INTERVAL_S_MIN: i32 = 1;
    /// Highest `default_health_check_interval_s`: the dashboard's own
    /// form cap. Above it a stored value slept the health loop, which
    /// also completes drains, for as long as it said.
    pub const DEFAULT_HEALTH_CHECK_INTERVAL_S_MAX: i32 = 3600;
    /// Lowest `cert_warning_days`.
    pub const CERT_WARNING_DAYS_MIN: i32 = 1;
    /// Highest `cert_warning_days`: ten years, past any certificate
    /// lifetime a CA issues, so a larger value only means "always
    /// warn".
    pub const CERT_WARNING_DAYS_MAX: i32 = 3650;
    /// Lowest `cert_critical_days`.
    pub const CERT_CRITICAL_DAYS_MIN: i32 = 1;
    /// Highest `cert_critical_days`, for the reason of
    /// [`CERT_WARNING_DAYS_MAX`].
    pub const CERT_CRITICAL_DAYS_MAX: i32 = 3650;
    /// Lowest `max_global_connections`; 0 is "unlimited".
    pub const MAX_GLOBAL_CONNECTIONS_MIN: i32 = 0;
    /// Highest `max_global_connections`, past what one process can
    /// hold open.
    pub const MAX_GLOBAL_CONNECTIONS_MAX: i32 = 10_000_000;
    /// Lowest `flood_threshold_rps`; 0 disables flood detection.
    pub const FLOOD_THRESHOLD_RPS_MIN: i32 = 0;
    /// Highest `flood_threshold_rps`, the ceiling of
    /// [`FLOOD_STRICT_RPS_MAX`], which must stay below it.
    pub const FLOOD_THRESHOLD_RPS_MAX: i32 = 10_000_000;
    /// Lowest `flood_strict_rps`; 0 is "auto", half the threshold.
    pub const FLOOD_STRICT_RPS_MIN: u32 = 0;
    /// Highest `flood_strict_rps`.
    pub const FLOOD_STRICT_RPS_MAX: u32 = 10_000_000;
    /// Lowest `header_timeout_s`. No 0: with the global bound off, a
    /// client trickling its header is cut by nothing, since the
    /// per-route threshold is judged only once the header is complete.
    pub const HEADER_TIMEOUT_S_MIN: u32 = 1;
    /// Highest `header_timeout_s`.
    pub const HEADER_TIMEOUT_S_MAX: u32 = crate::models::MAX_HEADER_TIMEOUT_S;
    /// Lowest `downstream_idle_timeout_s`. No 0: an idle connection the
    /// proxy never closes is the defect the setting exists to remove.
    pub const DOWNSTREAM_IDLE_TIMEOUT_S_MIN: u32 = 1;
    /// Highest `downstream_idle_timeout_s`: past an hour an idle
    /// keepalive saves no handshake anyone notices.
    pub const DOWNSTREAM_IDLE_TIMEOUT_S_MAX: u32 = 3600;
    /// Lowest `worker_drain_timeout_s`: a drain of 0 cuts every
    /// connection at once.
    pub const WORKER_DRAIN_TIMEOUT_S_MIN: u32 = 1;
    /// Highest `worker_drain_timeout_s`.
    pub const WORKER_DRAIN_TIMEOUT_S_MAX: u32 = GlobalSettings::WORKER_DRAIN_TIMEOUT_MAX_S;
    /// Lowest `stream_listen_socket_cap`: a cap of 0 refuses every
    /// stream on every node, which a node selector says better.
    pub const STREAM_LISTEN_SOCKET_CAP_MIN: u32 = 1;
    /// Highest `stream_listen_socket_cap`.
    pub const STREAM_LISTEN_SOCKET_CAP_MAX: u32 = GlobalSettings::STREAM_LISTEN_SOCKET_CAP_MAX;
    /// Lowest `stream_transfer_timeout_ms`.
    pub const STREAM_TRANSFER_TIMEOUT_MS_MIN: u32 = GlobalSettings::STREAM_TRANSFER_TIMEOUT_MS_MIN;
    /// Highest `stream_transfer_timeout_ms`.
    pub const STREAM_TRANSFER_TIMEOUT_MS_MAX: u32 = GlobalSettings::STREAM_TRANSFER_TIMEOUT_MS_MAX;
    /// Lowest `waf_ban_threshold`; 0 disables the auto-ban.
    pub const WAF_BAN_THRESHOLD_MIN: i32 = 0;
    /// Highest `waf_ban_threshold`: the route-level
    /// `auto_ban_threshold` ceiling,
    /// [`AUTO_BAN_THRESHOLD_MAX`](crate::validation::route::AUTO_BAN_THRESHOLD_MAX).
    pub const WAF_BAN_THRESHOLD_MAX: i32 = crate::validation::route::AUTO_BAN_THRESHOLD_MAX as i32;
    /// Lowest `waf_ban_duration_s`.
    pub const WAF_BAN_DURATION_S_MIN: i32 = 0;
    /// Highest `waf_ban_duration_s`: thirty days. Each ban copies the
    /// duration when it is issued, so without a ceiling one WAF false
    /// positive banned an address for decades.
    pub const WAF_BAN_DURATION_S_MAX: i32 = 2_592_000;
    /// Lowest `access_log_retention`; 0 keeps every row.
    pub const ACCESS_LOG_RETENTION_MIN: i64 = 0;
    /// Highest `access_log_retention` in rows: past it the store, not
    /// the setting, is the limit.
    pub const ACCESS_LOG_RETENTION_MAX: i64 = 1_000_000_000;
    /// Lowest `stream_access_log_retention`; 0 keeps every row.
    pub const STREAM_ACCESS_LOG_RETENTION_MIN: i64 = 0;
    /// Highest `stream_access_log_retention`, as
    /// [`ACCESS_LOG_RETENTION_MAX`].
    pub const STREAM_ACCESS_LOG_RETENTION_MAX: i64 = 1_000_000_000;
    /// Lowest `waf_event_retention`; 0 keeps every row.
    pub const WAF_EVENT_RETENTION_MIN: i64 = 0;
    /// Highest `waf_event_retention`, as [`ACCESS_LOG_RETENTION_MAX`].
    pub const WAF_EVENT_RETENTION_MAX: i64 = 1_000_000_000;
    /// Lowest `waf_body_scan_max_inflight_bytes`: the 1 MiB default
    /// scan window. Below it no default-configured route could buffer a
    /// body, which would disable WAF body inspection rather than bound
    /// it.
    pub const WAF_BODY_SCAN_MAX_INFLIGHT_BYTES_MIN: u64 = 1_048_576;
    /// Highest `waf_body_scan_max_inflight_bytes`: 16 GiB, far below
    /// where the running total could overflow its `u64` accounting.
    pub const WAF_BODY_SCAN_MAX_INFLIGHT_BYTES_MAX: u64 = 17_179_869_184;
    /// Lowest `sla_purge_retention_days`.
    pub const SLA_PURGE_RETENTION_DAYS_MIN: i32 = 1;
    /// Highest `sla_purge_retention_days` (10 years).
    pub const SLA_PURGE_RETENTION_DAYS_MAX: i32 = 3650;
    /// Lowest `max_active_probes`: below 1 every probe would stop.
    pub const MAX_ACTIVE_PROBES_MIN: i32 = 1;
    /// Highest `max_active_probes`.
    pub const MAX_ACTIVE_PROBES_MAX: i32 = 10_000;
    /// Lowest `loadtest_max_concurrency`.
    pub const LOADTEST_MAX_CONCURRENCY_MIN: i32 = 1;
    /// Highest `loadtest_max_concurrency`. Not a hard limit: a run
    /// above it asks for confirmation.
    pub const LOADTEST_MAX_CONCURRENCY_MAX: i32 = 10_000;
    /// Lowest `loadtest_max_duration_s`.
    pub const LOADTEST_MAX_DURATION_S_MIN: i32 = 1;
    /// Highest `loadtest_max_duration_s`: a day-long run.
    pub const LOADTEST_MAX_DURATION_S_MAX: i32 = 86_400;
    /// Lowest `loadtest_max_rps`.
    pub const LOADTEST_MAX_RPS_MIN: i32 = 1;
    /// Highest `loadtest_max_rps`.
    pub const LOADTEST_MAX_RPS_MAX: i32 = 1_000_000;
    /// Lowest `audit_log_retention_days`; 0 keeps the audit trail
    /// forever.
    pub const AUDIT_LOG_RETENTION_DAYS_MIN: u32 = 0;
    /// Highest `audit_log_retention_days` (10 years).
    pub const AUDIT_LOG_RETENTION_DAYS_MAX: u32 = 3650;
    /// Lowest `connection_limits_per_ip`; 0 lifts the cap.
    pub const CONNECTION_LIMITS_PER_IP_MIN: u32 = 0;
    /// Highest `connection_limits_per_ip`.
    pub const CONNECTION_LIMITS_PER_IP_MAX: u32 = 1_000_000;
    /// Lowest `bot_stash_max_entries`; the stash has no "off".
    pub const BOT_STASH_MAX_ENTRIES_MIN: u32 = 1;
    /// Highest `bot_stash_max_entries`.
    pub const BOT_STASH_MAX_ENTRIES_MAX: u32 = 10_000_000;
    /// Lowest `bot_stash_per_prefix_max`.
    pub const BOT_STASH_PER_PREFIX_MAX_MIN: u32 = 1;
    /// Highest `bot_stash_per_prefix_max`.
    pub const BOT_STASH_PER_PREFIX_MAX_MAX: u32 = 1_000_000;
    /// Lowest mirror concurrency cap; mirroring has no "off" here.
    pub const MIRROR_MAX_CONCURRENT_MIN: u32 = 1;
    /// Highest mirror concurrency cap.
    pub const MIRROR_MAX_CONCURRENT_MAX: u32 = 1_000_000;
    /// Lowest `password_min_length`.
    pub const PASSWORD_MIN_LENGTH_MIN: u32 = GlobalSettings::PASSWORD_MIN_LENGTH_FLOOR;
    /// Highest `password_min_length`.
    pub const PASSWORD_MIN_LENGTH_MAX: u32 = GlobalSettings::PASSWORD_MAX_LENGTH;
    /// Lowest `otlp_sampling_ratio`.
    pub const OTLP_SAMPLING_RATIO_MIN: f64 = 0.0;
    /// Highest `otlp_sampling_ratio`.
    pub const OTLP_SAMPLING_RATIO_MAX: f64 = 1.0;
    /// Highest certificate export file or directory mode: the nine
    /// permission bits.
    pub const CERT_EXPORT_MODE_MAX: u32 = 0o777;
    /// Highest management port.
    pub const MANAGEMENT_PORT_MAX: u16 = u16::MAX;
    /// Highest syslog facility code (RFC 5424).
    pub const SYSLOG_FACILITY_MAX: u32 = 23;
    /// Highest syslog severity code (RFC 5424).
    pub const SYSLOG_SEVERITY_MAX: u32 = 7;
    /// Lowest `ip_blocklist_refresh_interval_s`: a quarter of an hour.
    /// Every node fetches its own copy, so the source answers one
    /// request per node per interval; an internal mirror may update
    /// faster than the six-hourly public feed, but a reputation list
    /// that moves faster than this is not one a fleet should poll for.
    pub const IP_BLOCKLIST_REFRESH_INTERVAL_S_MIN: u32 = 900;
    /// Highest `ip_blocklist_refresh_interval_s`: a week. Past it the
    /// list enforced is older than any reputation feed stays accurate
    /// for, which is turning the blocklist off without saying so.
    pub const IP_BLOCKLIST_REFRESH_INTERVAL_S_MAX: u32 = 604_800;
    /// Longest `ip_blocklist_source_url`, the bound the OTLP endpoint
    /// uses.
    pub const IP_BLOCKLIST_SOURCE_URL_MAX_LEN: usize = 2048;
    /// The most `ip_blocklist_extra_source_urls` a node fetches beside
    /// its main source. Each is a download and a list kept in memory on
    /// every node, and past a handful the merge belongs on a host that
    /// serves one file.
    pub const IP_BLOCKLIST_EXTRA_SOURCES_MAX: usize = 4;
    /// The schemes an `ip_blocklist_source_url` may use.
    pub const IP_BLOCKLIST_SOURCE_SCHEMES: [&str; 2] = ["http", "https"];
    /// Longest `otlp_service_name`, in bytes.
    pub const OTLP_SERVICE_NAME_MAX_LEN: usize = 256;
    /// Longest `name` of a custom security header preset.
    /// [`SECURITY_PRESET_NAME_PATTERN`] accepts ASCII only, so bytes and
    /// characters agree.
    pub const SECURITY_PRESET_NAME_MAX_LEN: usize = 64;
    /// The regular expression a whole custom security header preset
    /// `name` matches. The dashboard compiles the same text as a
    /// browser reads an input's `pattern` (the `v` flag, which wants
    /// `-` escaped in a class), so it is written in what both dialects
    /// read alike.
    pub const SECURITY_PRESET_NAME_PATTERN: &str = "[A-Za-z0-9_\\-]+";

    /// Accepted `log_level` values.
    pub const LOG_LEVEL_CHOICES: [&str; 5] = ["trace", "debug", "info", "warn", "error"];
    /// Accepted `otlp_protocol` values.
    pub const OTLP_PROTOCOL_CHOICES: [&str; 3] = ["grpc", "http-proto", "http-json"];
    /// Accepted `ai_bot_treat_spoofed_as` values.
    pub const SPOOFED_FALLBACK_CHOICES: [&str; 3] = ["deny", "log", "allow"];
    /// Accepted `syslog_transport` values.
    pub const SYSLOG_TRANSPORT_CHOICES: [&str; 3] = ["udp", "tcp", "tcp-tls"];
}

use bounds::*;

/// One integer setting and the range it must stay in, both ends
/// inclusive.
#[derive(Debug, Clone, Copy)]
pub struct SettingBound {
    /// The setting's serialised name.
    pub key: &'static str,
    /// The lowest accepted value.
    pub min: i64,
    /// The highest accepted value.
    pub max: i64,
}

const fn bound(key: &'static str, min: i64, max: i64) -> SettingBound {
    SettingBound { key, min, max }
}

/// Every integer setting with a range. The API refuses a value past
/// one on a write, publishes each in its schema, and
/// [`validate_settings`] refuses a document holding one, which is the
/// import's check. A test holds the three together.
pub const SETTING_BOUNDS: &[SettingBound] = &[
    bound(
        "default_health_check_interval_s",
        DEFAULT_HEALTH_CHECK_INTERVAL_S_MIN as i64,
        DEFAULT_HEALTH_CHECK_INTERVAL_S_MAX as i64,
    ),
    bound(
        "health_max_concurrent_probes",
        HEALTH_MAX_CONCURRENT_PROBES_MIN as i64,
        HEALTH_MAX_CONCURRENT_PROBES_MAX as i64,
    ),
    bound(
        "cert_warning_days",
        CERT_WARNING_DAYS_MIN as i64,
        CERT_WARNING_DAYS_MAX as i64,
    ),
    bound(
        "cert_critical_days",
        CERT_CRITICAL_DAYS_MIN as i64,
        CERT_CRITICAL_DAYS_MAX as i64,
    ),
    bound(
        "max_global_connections",
        MAX_GLOBAL_CONNECTIONS_MIN as i64,
        MAX_GLOBAL_CONNECTIONS_MAX as i64,
    ),
    bound(
        "flood_threshold_rps",
        FLOOD_THRESHOLD_RPS_MIN as i64,
        FLOOD_THRESHOLD_RPS_MAX as i64,
    ),
    bound(
        "flood_strict_rps",
        FLOOD_STRICT_RPS_MIN as i64,
        FLOOD_STRICT_RPS_MAX as i64,
    ),
    bound(
        "header_timeout_s",
        HEADER_TIMEOUT_S_MIN as i64,
        HEADER_TIMEOUT_S_MAX as i64,
    ),
    bound(
        "downstream_idle_timeout_s",
        DOWNSTREAM_IDLE_TIMEOUT_S_MIN as i64,
        DOWNSTREAM_IDLE_TIMEOUT_S_MAX as i64,
    ),
    bound(
        "worker_drain_timeout_s",
        WORKER_DRAIN_TIMEOUT_S_MIN as i64,
        WORKER_DRAIN_TIMEOUT_S_MAX as i64,
    ),
    bound(
        "stream_listen_socket_cap",
        STREAM_LISTEN_SOCKET_CAP_MIN as i64,
        STREAM_LISTEN_SOCKET_CAP_MAX as i64,
    ),
    bound(
        "stream_transfer_timeout_ms",
        STREAM_TRANSFER_TIMEOUT_MS_MIN as i64,
        STREAM_TRANSFER_TIMEOUT_MS_MAX as i64,
    ),
    bound(
        "max_active_probes",
        MAX_ACTIVE_PROBES_MIN as i64,
        MAX_ACTIVE_PROBES_MAX as i64,
    ),
    bound(
        "loadtest_max_concurrency",
        LOADTEST_MAX_CONCURRENCY_MIN as i64,
        LOADTEST_MAX_CONCURRENCY_MAX as i64,
    ),
    bound(
        "loadtest_max_duration_s",
        LOADTEST_MAX_DURATION_S_MIN as i64,
        LOADTEST_MAX_DURATION_S_MAX as i64,
    ),
    bound(
        "loadtest_max_rps",
        LOADTEST_MAX_RPS_MIN as i64,
        LOADTEST_MAX_RPS_MAX as i64,
    ),
    bound(
        "audit_log_retention_days",
        AUDIT_LOG_RETENTION_DAYS_MIN as i64,
        AUDIT_LOG_RETENTION_DAYS_MAX as i64,
    ),
    bound(
        "connection_limits_per_ip",
        CONNECTION_LIMITS_PER_IP_MIN as i64,
        CONNECTION_LIMITS_PER_IP_MAX as i64,
    ),
    bound(
        "bot_stash_max_entries",
        BOT_STASH_MAX_ENTRIES_MIN as i64,
        BOT_STASH_MAX_ENTRIES_MAX as i64,
    ),
    bound(
        "bot_stash_per_prefix_max",
        BOT_STASH_PER_PREFIX_MAX_MIN as i64,
        BOT_STASH_PER_PREFIX_MAX_MAX as i64,
    ),
    bound(
        "mirror_max_concurrent_per_route",
        MIRROR_MAX_CONCURRENT_MIN as i64,
        MIRROR_MAX_CONCURRENT_MAX as i64,
    ),
    bound(
        "mirror_max_concurrent_global",
        MIRROR_MAX_CONCURRENT_MIN as i64,
        MIRROR_MAX_CONCURRENT_MAX as i64,
    ),
    bound(
        "waf_ban_threshold",
        WAF_BAN_THRESHOLD_MIN as i64,
        WAF_BAN_THRESHOLD_MAX as i64,
    ),
    bound(
        "waf_ban_duration_s",
        WAF_BAN_DURATION_S_MIN as i64,
        WAF_BAN_DURATION_S_MAX as i64,
    ),
    bound(
        "access_log_retention",
        ACCESS_LOG_RETENTION_MIN,
        ACCESS_LOG_RETENTION_MAX,
    ),
    bound(
        "waf_event_retention",
        WAF_EVENT_RETENTION_MIN,
        WAF_EVENT_RETENTION_MAX,
    ),
    bound(
        "stream_access_log_retention",
        STREAM_ACCESS_LOG_RETENTION_MIN,
        STREAM_ACCESS_LOG_RETENTION_MAX,
    ),
    bound(
        "waf_body_scan_max_inflight_bytes",
        WAF_BODY_SCAN_MAX_INFLIGHT_BYTES_MIN as i64,
        WAF_BODY_SCAN_MAX_INFLIGHT_BYTES_MAX as i64,
    ),
    bound(
        "sla_purge_retention_days",
        SLA_PURGE_RETENTION_DAYS_MIN as i64,
        SLA_PURGE_RETENTION_DAYS_MAX as i64,
    ),
    bound(
        "password_min_length",
        PASSWORD_MIN_LENGTH_MIN as i64,
        PASSWORD_MIN_LENGTH_MAX as i64,
    ),
    bound("cert_export_file_mode", 0, CERT_EXPORT_MODE_MAX as i64),
    bound("cert_export_dir_mode", 0, CERT_EXPORT_MODE_MAX as i64),
    bound("syslog_facility", 0, SYSLOG_FACILITY_MAX as i64),
    bound("syslog_severity_access", 0, SYSLOG_SEVERITY_MAX as i64),
    bound("syslog_severity_waf", 0, SYSLOG_SEVERITY_MAX as i64),
    bound("syslog_severity_audit", 0, SYSLOG_SEVERITY_MAX as i64),
    bound("management_port", 0, MANAGEMENT_PORT_MAX as i64),
    bound(
        "ip_blocklist_refresh_interval_s",
        IP_BLOCKLIST_REFRESH_INTERVAL_S_MIN as i64,
        IP_BLOCKLIST_REFRESH_INTERVAL_S_MAX as i64,
    ),
];

/// Refuse `value` when it is not one of `choices`.
///
/// # Errors
///
/// `"invalid <label>: <value>. Must be one of: <choices>"`.
pub fn validate_choice(value: &str, choices: &[&str], label: &str) -> Result<(), String> {
    if choices.contains(&value) {
        return Ok(());
    }
    Err(format!(
        "invalid {label}: {value}. Must be one of: {choices:?}"
    ))
}

/// Refuse a permission mode past the nine permission bits.
///
/// # Errors
///
/// The bound, naming `label`.
pub fn validate_mode(mode: u32, label: &str) -> Result<(), String> {
    if mode > CERT_EXPORT_MODE_MAX {
        return Err(format!("{label} must fit in 9 permission bits (<= 0o777)"));
    }
    Ok(())
}

/// Longest filesystem path a setting takes, in bytes: Linux's `PATH_MAX`.
pub const ABSOLUTE_PATH_MAX_LEN: usize = 4096;

/// Refuse a filesystem path that is not absolute, is longer than
/// [`ABSOLUTE_PATH_MAX_LEN`] bytes, or holds a `..` component. `path` is already trimmed and
/// not empty.
///
/// # Errors
///
/// The rule broken, naming `label`.
pub fn validate_abs_path(path: &str, label: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err(format!(
            "{label} must be an absolute path (starting with '/')"
        ));
    }
    if path.len() > ABSOLUTE_PATH_MAX_LEN {
        return Err(format!(
            "{label} too long (> {ABSOLUTE_PATH_MAX_LEN} chars)"
        ));
    }
    // The path is operator-supplied through an authenticated surface,
    // but refusing traversal keeps a typo from writing outside the
    // directory it reads as.
    if path.contains("/../") || path.ends_with("/..") {
        return Err(format!("{label} must not contain path traversal (../)"));
    }
    Ok(())
}

/// Refuse an `sla_purge_schedule` other than `first_of_month`, `daily`
/// or a day number 1 to 28.
///
/// # Errors
///
/// The accepted forms.
pub fn validate_sla_purge_schedule(schedule: &str) -> Result<(), String> {
    let valid = matches!(schedule, "first_of_month" | "daily")
        || schedule.parse::<i32>().is_ok_and(|d| (1..=28).contains(&d));
    if !valid {
        return Err(
            "sla_purge_schedule must be 'first_of_month', 'daily', or a day number (1-28)".into(),
        );
    }
    Ok(())
}

/// Refuse an `otlp_endpoint` without an `http://` or `https://` scheme,
/// without a host, or longer than 2048 characters. `endpoint` is already
/// trimmed and not empty.
///
/// # Errors
///
/// The rule broken.
pub fn validate_otlp_endpoint(endpoint: &str) -> Result<(), String> {
    let Some(after_scheme) = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
    else {
        return Err("otlp_endpoint must start with http:// or https://".into());
    };
    if after_scheme.is_empty() || after_scheme.starts_with('/') || after_scheme.starts_with(':') {
        return Err("otlp_endpoint must contain a hostname after the scheme".into());
    }
    if endpoint.len() > 2048 {
        return Err("otlp_endpoint too long (> 2048 chars)".into());
    }
    Ok(())
}

/// Refuse an `ip_blocklist_source_url` that is longer than
/// [`IP_BLOCKLIST_SOURCE_URL_MAX_LEN`], does not parse as a URL, uses a
/// scheme outside [`IP_BLOCKLIST_SOURCE_SCHEMES`], names no host, or
/// carries credentials (`user:password@`). `url` is already trimmed and
/// not empty.
///
/// The URL is parsed by the parser the fetch resolves it with, so what
/// passes here is what is fetched. Credentials are refused because the
/// URL is not a secret: the settings document, the export, the
/// replicated blob and the blocklist status all carry it in the clear.
///
/// # Errors
///
/// The rule broken. The URL itself is not repeated back.
///
/// # Examples
///
/// ```
/// use lorica_config::validation::settings::validate_ip_blocklist_source_url;
/// assert!(validate_ip_blocklist_source_url("https://mirror.example.com/list.txt").is_ok());
/// assert!(validate_ip_blocklist_source_url("file:///etc/passwd").is_err());
/// assert!(validate_ip_blocklist_source_url("https://user:pw@example.com/list.txt").is_err());
/// ```
pub fn validate_ip_blocklist_source_url(url: &str) -> Result<(), String> {
    validate_blocklist_url(url, "ip_blocklist_source_url")
}

/// Refuse `ip_blocklist_extra_source_urls` when there are more than
/// [`IP_BLOCKLIST_EXTRA_SOURCES_MAX`], or when one breaks the rule of
/// [`validate_ip_blocklist_source_url`]. Each is already trimmed; an
/// empty one is refused, since only the main source has a built-in feed
/// to fall back to.
///
/// # Errors
///
/// The rule broken. No URL is repeated back.
///
/// # Examples
///
/// ```
/// use lorica_config::validation::settings::validate_ip_blocklist_extra_source_urls;
/// let one = ["https://lists.example.com/v4.txt".to_string()];
/// assert!(validate_ip_blocklist_extra_source_urls(&one).is_ok());
/// assert!(validate_ip_blocklist_extra_source_urls(&[String::new()]).is_err());
/// ```
pub fn validate_ip_blocklist_extra_source_urls(urls: &[String]) -> Result<(), String> {
    if urls.len() > IP_BLOCKLIST_EXTRA_SOURCES_MAX {
        return Err(format!(
            "ip_blocklist_extra_source_urls holds more than {IP_BLOCKLIST_EXTRA_SOURCES_MAX} \
             sources; merge lists on a host of yours to go further"
        ));
    }
    urls.iter()
        .try_for_each(|url| validate_blocklist_url(url, "ip_blocklist_extra_source_urls"))
}

fn validate_blocklist_url(url: &str, field: &str) -> Result<(), String> {
    if url.len() > IP_BLOCKLIST_SOURCE_URL_MAX_LEN {
        return Err(format!(
            "{field} too long (> {IP_BLOCKLIST_SOURCE_URL_MAX_LEN} chars)"
        ));
    }
    let parsed =
        url::Url::parse(url).map_err(|refused| format!("{field} is not a URL: {refused}"))?;
    if !IP_BLOCKLIST_SOURCE_SCHEMES.contains(&parsed.scheme()) {
        return Err(format!(
            "{field} must use one of {IP_BLOCKLIST_SOURCE_SCHEMES:?}, not {:?}",
            parsed.scheme()
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(format!("{field} must name a host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "{field} must not carry credentials (user:password@); serve the list from a URL \
             that needs none"
        ));
    }
    Ok(())
}

/// Whether the blocklist source `url` is fetched over plaintext `http`,
/// read by the parser the fetch resolves it with: anyone on the path can
/// then rewrite the list, and so choose who the node blocks.
///
/// # Examples
///
/// ```
/// use lorica_config::validation::settings::ip_blocklist_source_is_plaintext;
/// assert!(ip_blocklist_source_is_plaintext("HTTP://mirror.example.com/list.txt"));
/// assert!(!ip_blocklist_source_is_plaintext("https://mirror.example.com/list.txt"));
/// ```
pub fn ip_blocklist_source_is_plaintext(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|parsed| parsed.scheme() == "http")
}

/// Refuse an `otlp_service_name` that is empty, longer than
/// [`OTLP_SERVICE_NAME_MAX_LEN`] bytes, or holds a control character.
/// `name` is already trimmed.
///
/// # Errors
///
/// The rule broken.
pub fn validate_otlp_service_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > OTLP_SERVICE_NAME_MAX_LEN {
        return Err(format!(
            "otlp_service_name must be 1 to {OTLP_SERVICE_NAME_MAX_LEN} bytes"
        ));
    }
    if name.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Err("otlp_service_name must not contain control characters".into());
    }
    Ok(())
}

/// Refuse a custom security header preset `name` that is empty, does not
/// match [`SECURITY_PRESET_NAME_PATTERN`] (ASCII letters, digits, `-` and
/// `_`), or is longer than [`SECURITY_PRESET_NAME_MAX_LEN`]. A route
/// names its preset by this string in `security_headers`.
///
/// # Errors
///
/// The rule broken, naming the preset.
///
/// # Examples
///
/// ```
/// use lorica_config::validation::settings::validate_security_preset_name;
/// assert!(validate_security_preset_name("api-strict").is_ok());
/// assert!(validate_security_preset_name("my preset").is_err());
/// ```
pub fn validate_security_preset_name(name: &str) -> Result<(), String> {
    static WHOLE_NAME: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(&format!("^(?:{SECURITY_PRESET_NAME_PATTERN})$"))
            .expect("SECURITY_PRESET_NAME_PATTERN compiles")
    });
    if name.is_empty() {
        return Err("custom_security_presets: a preset name must not be empty".into());
    }
    if !WHOLE_NAME.is_match(name) {
        return Err(format!(
            "custom_security_presets[{name}]: a preset name may only contain ASCII letters, \
             digits, `-` and `_`"
        ));
    }
    if name.len() > SECURITY_PRESET_NAME_MAX_LEN {
        return Err(format!(
            "custom_security_presets[{name}]: a preset name must be <= \
             {SECURITY_PRESET_NAME_MAX_LEN} characters"
        ));
    }
    Ok(())
}

/// Every refusal of the custom security header preset names a write
/// sets, in list order: a name breaking [`validate_security_preset_name`],
/// and a name two presets share (compared as written, case included,
/// which is how a route's `security_headers` finds its preset).
///
/// `stored` is the list the write replaces. A name it holds is not
/// refused for its shape, and a name it holds `n` times may still be
/// sent `n` times: a list saved before these rules (1.11.2) keeps taking
/// an edit of another preset, and loses a twin only when the operator
/// renames or removes it. A write with nothing stored behind it, a file
/// import, passes an empty list.
pub fn security_preset_name_refusals(
    presets: &[crate::models::SecurityHeaderPreset],
    stored: &[crate::models::SecurityHeaderPreset],
) -> Vec<String> {
    let count = |list: &[crate::models::SecurityHeaderPreset], name: &str| {
        list.iter().filter(|preset| preset.name == name).count()
    };
    let mut refusals = Vec::new();
    let mut reported_twins = std::collections::HashSet::new();
    for preset in presets {
        let name = preset.name.as_str();
        let kept = count(stored, name);
        if kept == 0 {
            if let Err(reason) = validate_security_preset_name(name) {
                refusals.push(reason);
                continue;
            }
        }
        let sent = count(presets, name);
        if sent > 1 && sent > kept && reported_twins.insert(name) {
            refusals.push(format!(
                "custom_security_presets[{name}]: {sent} presets are named {name}; a route \
                 names its preset, so a name may be used once"
            ));
        }
    }
    refusals
}

/// Refuse custom security header preset names a write sets, with the
/// first of [`security_preset_name_refusals`].
///
/// # Errors
///
/// The first rule broken, naming the preset.
///
/// # Examples
///
/// ```
/// use lorica_config::models::SecurityHeaderPreset;
/// use lorica_config::validation::settings::validate_security_preset_names;
/// let preset = |name: &str| SecurityHeaderPreset {
///     name: name.to_string(),
///     headers: Default::default(),
/// };
/// assert!(validate_security_preset_names(&[preset("a"), preset("b")], &[]).is_ok());
/// assert!(validate_security_preset_names(&[preset("a"), preset("a")], &[]).is_err());
/// ```
pub fn validate_security_preset_names(
    presets: &[crate::models::SecurityHeaderPreset],
    stored: &[crate::models::SecurityHeaderPreset],
) -> Result<(), String> {
    match security_preset_name_refusals(presets, stored)
        .into_iter()
        .next()
    {
        Some(refusal) => Err(refusal),
        None => Ok(()),
    }
}

/// Refuse an `otlp_sampling_ratio` outside `0.0..=1.0`, NaN and the
/// infinities included.
///
/// # Errors
///
/// The accepted range.
pub fn validate_otlp_sampling_ratio(ratio: f64) -> Result<(), String> {
    if !(OTLP_SAMPLING_RATIO_MIN..=OTLP_SAMPLING_RATIO_MAX).contains(&ratio) || !ratio.is_finite() {
        return Err("otlp_sampling_ratio must be a finite number in 0.0..=1.0".into());
    }
    Ok(())
}

/// Refuse a PEM field holding no `-----BEGIN <block>` marker. Deep
/// parsing is left to the sink, which builds its TLS connector with the
/// loader the connection uses.
///
/// # Errors
///
/// The block expected, naming `label`.
pub fn validate_pem_marker(pem: &str, block: &str, label: &str) -> Result<(), String> {
    if !pem.contains(&format!("-----BEGIN {block}")) {
        return Err(format!("{label} must be PEM ({block} block)"));
    }
    Ok(())
}

/// Refuse a `syslog_extra_sd` that is not comma-separated `key=value`
/// pairs, whose keys are printable ASCII without `=`, `]` or `"`
/// (RFC 5424 SD-NAME) and whose values hold no control character, or
/// that is longer than 512 characters. `extra` is already trimmed and
/// not empty.
///
/// # Errors
///
/// The pair and the rule it breaks.
pub fn validate_syslog_extra_sd(extra: &str) -> Result<(), String> {
    if extra.len() > 512 {
        return Err("syslog_extra_sd too long (max 512 chars)".to_string());
    }
    for pair in extra.split(',') {
        let Some((key, val)) = pair.split_once('=') else {
            return Err(format!(
                "syslog_extra_sd entries must be key=value (got {pair:?})"
            ));
        };
        let key = key.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_graphic() && c != '=' && c != ']' && c != '"')
        {
            return Err(format!(
                "syslog_extra_sd key {key:?} must be printable ASCII without '=', ']' or '\"'"
            ));
        }
        // A control character in a value would split the message on an
        // LF-framed collector; the encoder sanitises it too, refusing it
        // here shows the operator the mistake.
        if val.chars().any(char::is_control) {
            return Err(format!(
                "syslog_extra_sd value for key {key:?} must not contain control characters"
            ));
        }
    }
    Ok(())
}

/// Refuse an OTLP logs `Authorization` header over the gRPC transport,
/// which builds its exporter without it: the collector would see every
/// batch unauthenticated while the operator believes the header is
/// sent. Refused whether or not log export is enabled, as the dashboard
/// does, so a stored config cannot hold a combination that breaks the
/// day export is switched on.
///
/// # Errors
///
/// The transports that carry the header.
pub fn validate_otlp_logs_transport(settings: &GlobalSettings) -> Result<(), String> {
    let carries_header = settings
        .otlp_logs_auth_header
        .as_deref()
        .is_some_and(|header| !header.trim().is_empty());
    if carries_header && settings.otlp_protocol == "grpc" {
        return Err(
            "otlp_logs_auth_header is not sent over the grpc transport; set otlp_protocol to \
             http-proto or http-json, or clear the header"
                .into(),
        );
    }
    Ok(())
}

/// Refuse a whole settings document that breaks a rule
/// `PUT /api/v1/settings` applies, which is the import's check. What it
/// does not cover: the custom security presets' header names and values
/// (checked where the `http` crate is, by the API), and the syslog
/// endpoint's `host:port` shape and TLS material, which the API checks
/// with the sink's own parser.
///
/// # Errors
///
/// The first rule broken, naming the setting.
pub fn validate_settings(settings: &GlobalSettings) -> Result<(), String> {
    let document = serde_json::to_value(settings).map_err(|e| e.to_string())?;
    for SettingBound { key, min, max } in SETTING_BOUNDS {
        // A `null` is an optional setting left unset, which every
        // optional bounded setting accepts.
        let Some(value) = document.get(key).filter(|v| !v.is_null()) else {
            continue;
        };
        let in_range = value.as_i64().is_some_and(|v| (*min..=*max).contains(&v));
        if !in_range {
            return Err(format!("{key} must be in {min}..={max}"));
        }
    }
    validate_choice(&settings.log_level, &LOG_LEVEL_CHOICES, "log_level")?;
    validate_choice(
        &settings.otlp_protocol,
        &OTLP_PROTOCOL_CHOICES,
        "otlp_protocol",
    )?;
    validate_choice(
        &settings.syslog_transport,
        &SYSLOG_TRANSPORT_CHOICES,
        "syslog_transport",
    )?;
    validate_sla_purge_schedule(&settings.sla_purge_schedule)?;
    if let Some(endpoint) = &settings.otlp_endpoint {
        validate_otlp_endpoint(endpoint)?;
    }
    validate_otlp_service_name(&settings.otlp_service_name)?;
    validate_otlp_sampling_ratio(settings.otlp_sampling_ratio)?;
    validate_security_preset_names(&settings.custom_security_presets, &[])?;
    // An empty source is stored as no source, the built-in feed, which
    // is what the API makes of one too.
    if let Some(source) = settings
        .ip_blocklist_source_url
        .as_deref()
        .map(str::trim)
        .filter(|source| !source.is_empty())
    {
        validate_ip_blocklist_source_url(source)?;
    }
    validate_ip_blocklist_extra_source_urls(&settings.ip_blocklist_extra_source_urls)?;
    for (path, label) in [
        (&settings.geoip_db_path, "geoip_db_path"),
        (&settings.asn_db_path, "asn_db_path"),
        (&settings.cert_export_dir, "cert_export_dir"),
        (
            &settings.upgrade_signing_pubkey_path,
            "upgrade_signing_pubkey_path",
        ),
        (
            &settings.management_cert_pem_path,
            "management_cert_pem_path",
        ),
        (&settings.management_key_pem_path, "management_key_pem_path"),
    ] {
        if let Some(path) = path {
            validate_abs_path(path, label)?;
        }
    }
    for (pem, label) in [
        (&settings.syslog_tls_ca_pem, "syslog_tls_ca_pem"),
        (
            &settings.syslog_tls_client_cert_pem,
            "syslog_tls_client_cert_pem",
        ),
    ] {
        if let Some(pem) = pem {
            validate_pem_marker(pem, "CERTIFICATE", label)?;
        }
    }
    if let Some(extra) = &settings.syslog_extra_sd {
        validate_syslog_extra_sd(extra)?;
    }
    validate_otlp_logs_transport(settings)?;
    settings.validate_cross_fields()?;
    settings.validate_cidr_lists()?;
    settings.validate_proxy_protocol()?;
    settings.validate_password_policy()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_settings_pass() {
        validate_settings(&GlobalSettings::default()).expect("the defaults are valid");
    }

    /// The dashboard held a preset name to this shape; an import or a
    /// direct API call stored any string, which a route then named.
    #[test]
    fn a_custom_preset_name_is_held_to_its_shape_and_bound() {
        let with_preset = |name: &str| GlobalSettings {
            custom_security_presets: vec![crate::models::SecurityHeaderPreset {
                name: name.to_string(),
                headers: std::collections::HashMap::new(),
            }],
            ..GlobalSettings::default()
        };
        let longest = "a".repeat(SECURITY_PRESET_NAME_MAX_LEN);
        for accepted in ["api-strict", "A_1", longest.as_str()] {
            validate_settings(&with_preset(accepted)).expect(accepted);
        }
        let too_long = format!("{longest}a");
        for refused in ["", "my preset", " api", "caf\u{e9}", too_long.as_str()] {
            let reason = validate_settings(&with_preset(refused)).expect_err(refused);
            assert!(reason.starts_with("custom_security_presets"), "{reason}");
        }
    }

    fn presets(names: &[&str]) -> Vec<crate::models::SecurityHeaderPreset> {
        names
            .iter()
            .map(|name| crate::models::SecurityHeaderPreset {
                name: (*name).to_string(),
                headers: std::collections::HashMap::new(),
            })
            .collect()
    }

    /// Two presets of one name are one too many, a route naming its
    /// preset by it; the dashboard compares names as written, and so
    /// does this.
    #[test]
    fn a_name_two_presets_share_is_refused_naming_it() {
        let reason = validate_security_preset_names(&presets(&["api", "web", "api"]), &[])
            .expect_err("a twin");
        assert!(
            reason.starts_with("custom_security_presets[api]"),
            "{reason}"
        );
        assert_eq!(
            validate_security_preset_names(&presets(&["api", "API"]), &[]),
            Ok(())
        );
        let twins = GlobalSettings {
            custom_security_presets: presets(&["api", "api"]),
            ..GlobalSettings::default()
        };
        assert!(validate_settings(&twins).is_err(), "the import's check");
    }

    /// A list saved before the rules keeps saving: what it already holds
    /// is not refused, what a write adds is.
    #[test]
    fn a_stored_name_or_twin_is_not_refused_and_a_new_one_is() {
        let stored = presets(&["my preset", "dup", "dup"]);
        let kept = presets(&["my preset", "dup", "dup", "added"]);
        assert_eq!(validate_security_preset_names(&kept, &stored), Ok(()));
        for refused in [
            presets(&["my preset", "dup", "dup", "other preset"]),
            presets(&["my preset", "dup", "dup", "dup"]),
            presets(&["my preset", "dup", "dup", "x", "x"]),
        ] {
            assert!(
                validate_security_preset_names(&refused, &stored).is_err(),
                "{refused:?}"
            );
        }
    }

    /// Every refusal is listed, a twin once, so a replica apply can log
    /// each preset it keeps.
    #[test]
    fn every_refusal_is_listed_and_a_twin_once() {
        let refusals = security_preset_name_refusals(&presets(&["a b", "x", "x", "x"]), &[]);
        assert_eq!(refusals.len(), 2, "{refusals:?}");
        assert!(refusals[0].starts_with("custom_security_presets[a b]"));
        assert!(refusals[1].starts_with("custom_security_presets[x]: 3 presets"));
    }

    #[test]
    fn the_otlp_service_name_bound_counts_bytes() {
        let longest = "a".repeat(OTLP_SERVICE_NAME_MAX_LEN);
        assert_eq!(validate_otlp_service_name(&longest), Ok(()));
        let reason = validate_otlp_service_name(&format!("{longest}a")).expect_err("past it");
        assert!(
            reason.contains(&OTLP_SERVICE_NAME_MAX_LEN.to_string()),
            "{reason}"
        );
        let two_byte = "\u{e9}".repeat(OTLP_SERVICE_NAME_MAX_LEN / 2 + 1);
        assert!(validate_otlp_service_name(&two_byte).is_err());
    }

    #[test]
    fn every_bound_names_a_serialised_integer_setting_and_holds_its_default() {
        let document = serde_json::to_value(GlobalSettings::default()).expect("serialises");
        for SettingBound { key, min, max } in SETTING_BOUNDS {
            let value = document.get(key).unwrap_or_else(|| panic!("{key} exists"));
            if let Some(default) = value.as_i64() {
                assert!((*min..=*max).contains(&default), "{key}={default}");
            } else {
                assert!(value.is_null(), "{key} is an integer or unset");
            }
            assert!(min < max, "{key}");
        }
    }

    /// The integer settings no entry of [`SETTING_BOUNDS`] names, each
    /// with the reason it needs none.
    const UNBOUNDED_INTEGER_SETTINGS: [(&str, &str); 2] = [
        (
            "cert_export_owner_uid",
            "any uid is one; whether it exists is the export's to find out",
        ),
        (
            "cert_export_group_gid",
            "any gid is one; whether it exists is the export's to find out",
        ),
    ];

    #[test]
    fn every_integer_setting_has_a_bound_or_a_reason_to_have_none() {
        let document = serde_json::to_value(GlobalSettings::default()).expect("serialises");
        let fields = document.as_object().expect("settings are an object");
        for (key, value) in fields {
            // A setting unset by default is an integer when its type
            // takes one.
            let integer = value.is_i64()
                || value.is_u64()
                || (value.is_null()
                    && serde_json::from_value::<GlobalSettings>({
                        let mut probe = document.clone();
                        probe[key] = serde_json::json!(0);
                        probe
                    })
                    .is_ok());
            if !integer {
                continue;
            }
            let bounded = SETTING_BOUNDS.iter().any(|bound| bound.key == key);
            let exempt = UNBOUNDED_INTEGER_SETTINGS
                .iter()
                .any(|(name, _)| name == key);
            assert!(
                bounded != exempt,
                "`{key}` is an integer setting: give it a bound in SETTING_BOUNDS or a \
                 reason in UNBOUNDED_INTEGER_SETTINGS, not both"
            );
        }
        for (name, _) in UNBOUNDED_INTEGER_SETTINGS {
            assert!(fields.contains_key(name), "`{name}` names no setting");
        }
    }

    /// `settings` with `key` set to `value` through its serialised form.
    fn with(key: &str, value: serde_json::Value) -> GlobalSettings {
        let mut document = serde_json::to_value(GlobalSettings::default()).expect("serialises");
        document[key] = value;
        serde_json::from_value(document).expect("deserialises")
    }

    #[test]
    fn each_bound_is_refused_past_either_end_and_accepted_at_both() {
        for SettingBound { key, min, max } in SETTING_BOUNDS {
            // A setting typed unsigned cannot even hold `min - 1`.
            let below = min.checked_sub(1).filter(|_| *min > 0);
            for refused in below.into_iter().chain([max + 1]) {
                let Ok(settings) = serde_json::from_value::<GlobalSettings>({
                    let mut document =
                        serde_json::to_value(GlobalSettings::default()).expect("serialises");
                    document[*key] = serde_json::json!(refused);
                    document
                }) else {
                    // The type itself refuses the value, which is a
                    // refusal too.
                    continue;
                };
                let reason = validate_settings(&settings).expect_err(key);
                assert!(reason.contains(key), "{key}={refused}: {reason}");
            }
            for accepted in [*min, *max] {
                let settings = with(key, serde_json::json!(accepted));
                match validate_settings(&settings) {
                    Ok(()) => {}
                    // The cross-field rules tie a few bounded settings
                    // together; at an extreme the pair, not the bound,
                    // refuses.
                    Err(reason) => assert!(!reason.contains("must be in"), "{key}: {reason}"),
                }
            }
        }
    }

    /// A URL of exactly `len` bytes on an allowed scheme.
    fn source_url_of_len(len: usize) -> String {
        let prefix = "https://mirror.example.com/";
        format!("{prefix}{}", "a".repeat(len - prefix.len()))
    }

    #[test]
    fn a_blocklist_source_is_http_or_https_with_a_host_no_credentials_and_bounded() {
        for scheme in IP_BLOCKLIST_SOURCE_SCHEMES {
            let url = format!("{scheme}://mirror.example.com:8080/lists/v4.txt?fmt=plain");
            validate_ip_blocklist_source_url(&url).unwrap_or_else(|e| panic!("{url}: {e}"));
        }
        validate_ip_blocklist_source_url("http://192.0.2.10/list.txt").expect("an address host");
        validate_ip_blocklist_source_url("http://[2001:db8::1]/list.txt").expect("a v6 host");

        for refused in [
            "ftp://mirror.example.com/list.txt",
            "file:///etc/passwd",
            "gopher://mirror.example.com/",
            "data:text/plain,192.0.2.1",
            "ws://mirror.example.com/list.txt",
            "mirror.example.com/list.txt",
            "not a url",
            "http://",
        ] {
            let reason = validate_ip_blocklist_source_url(refused).expect_err(refused);
            assert!(
                reason.contains("ip_blocklist_source_url"),
                "{refused}: {reason}"
            );
        }
        for with_credentials in [
            "https://user@mirror.example.com/list.txt",
            "https://user:secret@mirror.example.com/list.txt",
            "https://:secret@mirror.example.com/list.txt",
            "http://user:secret@192.0.2.10/list.txt",
        ] {
            let reason =
                validate_ip_blocklist_source_url(with_credentials).expect_err(with_credentials);
            assert!(reason.contains("credentials"), "{reason}");
            assert!(
                !reason.contains("secret"),
                "the refusal echoes the URL: {reason}"
            );
        }

        validate_ip_blocklist_source_url(&source_url_of_len(IP_BLOCKLIST_SOURCE_URL_MAX_LEN))
            .expect("at the bound");
        let reason = validate_ip_blocklist_source_url(&source_url_of_len(
            IP_BLOCKLIST_SOURCE_URL_MAX_LEN + 1,
        ))
        .expect_err("past the bound");
        assert!(reason.contains("too long"), "{reason}");
    }

    #[test]
    fn a_settings_document_is_held_to_the_blocklist_source_rule_and_an_empty_one_is_the_default() {
        let with_source = |source: &str| GlobalSettings {
            ip_blocklist_source_url: Some(source.to_string()),
            ..GlobalSettings::default()
        };
        let reason = validate_settings(&with_source("ftp://mirror.example.com/list.txt"))
            .expect_err("an import may not hold another scheme");
        assert!(reason.contains("ip_blocklist_source_url"), "{reason}");
        validate_settings(&with_source("https://mirror.example.com/list.txt")).expect("https");
        validate_settings(&with_source("  ")).expect("empty is the built-in feed");
        validate_ip_blocklist_source_url(GlobalSettings::DEFAULT_IP_BLOCKLIST_SOURCE_URL)
            .expect("the built-in feed passes its own rule");
    }

    #[test]
    fn the_extra_blocklist_sources_are_counted_and_each_held_to_the_source_rule() {
        let with_extra = |urls: Vec<String>| GlobalSettings {
            ip_blocklist_extra_source_urls: urls,
            ..GlobalSettings::default()
        };
        let numbered = |count: usize| -> Vec<String> {
            (0..count)
                .map(|n| format!("https://lists.example.com/{n}.txt"))
                .collect()
        };
        validate_settings(&with_extra(numbered(IP_BLOCKLIST_EXTRA_SOURCES_MAX)))
            .expect("at the bound");
        let mut refused = vec![numbered(IP_BLOCKLIST_EXTRA_SOURCES_MAX + 1)];
        for url in [
            "",
            "ftp://lists.example.com/v4.txt",
            "https://user:secret@lists.example.com/v4.txt",
        ] {
            refused.push(vec![numbered(1).remove(0), url.to_string()]);
        }
        for urls in refused {
            let reason = validate_settings(&with_extra(urls.clone())).expect_err("refused");
            assert!(
                reason.contains("ip_blocklist_extra_source_urls"),
                "{urls:?}: {reason}"
            );
            assert!(!reason.contains("secret"), "{reason}");
        }
    }

    #[test]
    fn an_otlp_logs_header_over_grpc_is_refused_and_over_http_accepted() {
        let mut settings = GlobalSettings {
            otlp_logs_auth_header: Some("Bearer t".into()),
            otlp_protocol: "grpc".into(),
            ..GlobalSettings::default()
        };
        let reason = validate_settings(&settings).expect_err("grpc drops the header");
        assert!(reason.contains("otlp_logs_auth_header"), "{reason}");
        settings.otlp_protocol = "http-proto".into();
        validate_settings(&settings).expect("http carries the header");
        settings.otlp_protocol = "grpc".into();
        settings.otlp_logs_auth_header = None;
        validate_settings(&settings).expect("no header, nothing dropped");
    }
}
