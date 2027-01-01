use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::enums::ProxyProtocolMode;
use super::route::SpoofedFallback;

// --- Security Header Presets ---

/// A named collection of HTTP security headers that can be applied to routes.
///
/// Routes reference a preset by name via `security_headers`. The proxy engine
/// resolves the name against builtin presets first, then custom presets from
/// `GlobalSettings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityHeaderPreset {
    /// Preset identifier (matches `Route.security_headers`).
    pub name: String,
    /// Name → value map of HTTP response headers the preset emits.
    pub headers: HashMap<String, String>,
}

/// Return the three builtin security header presets: "strict", "moderate", and "none".
///
/// These match the original hardcoded header sets that were previously inlined
/// in the proxy `response_filter`.
pub fn builtin_security_presets() -> Vec<SecurityHeaderPreset> {
    vec![
        SecurityHeaderPreset {
            name: "strict".to_string(),
            headers: HashMap::from([
                (
                    "Strict-Transport-Security".to_string(),
                    "max-age=63072000; includeSubDomains; preload".to_string(),
                ),
                ("X-Frame-Options".to_string(), "DENY".to_string()),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ("Referrer-Policy".to_string(), "no-referrer".to_string()),
                (
                    "Content-Security-Policy".to_string(),
                    "default-src 'self'".to_string(),
                ),
                (
                    "Permissions-Policy".to_string(),
                    "geolocation=(), camera=(), microphone=()".to_string(),
                ),
                ("X-XSS-Protection".to_string(), "1; mode=block".to_string()),
            ]),
        },
        SecurityHeaderPreset {
            name: "moderate".to_string(),
            headers: HashMap::from([
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ("X-Frame-Options".to_string(), "SAMEORIGIN".to_string()),
                ("X-XSS-Protection".to_string(), "1; mode=block".to_string()),
                (
                    "Strict-Transport-Security".to_string(),
                    "max-age=31536000; includeSubDomains".to_string(),
                ),
                (
                    "Referrer-Policy".to_string(),
                    "strict-origin-when-cross-origin".to_string(),
                ),
            ]),
        },
        SecurityHeaderPreset {
            name: "none".to_string(),
            headers: HashMap::new(),
        },
    ]
}

/// Find the preset named `name` in `custom_presets`, and only there: a
/// caller that also accepts the builtin presets checks
/// [`builtin_security_presets`] itself. Returns `None` when no preset of
/// the slice has that name (the caller should skip header injection in
/// that case, matching the previous "none or anything else" fallback).
pub fn resolve_security_preset<'a>(
    name: &str,
    custom_presets: &'a [SecurityHeaderPreset],
) -> Option<&'a SecurityHeaderPreset> {
    custom_presets.iter().find(|p| p.name == name)
}

/// Process-wide tunables persisted in the `global_settings` key-value
/// table. Read with `ConfigStore::get_global_settings` (which fills in
/// defaults from [`GlobalSettings::default`] for any missing keys) and
/// rewritten in full by `update_global_settings`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalSettings {
    /// TCP port the management HTTP / WS API listens on (loopback
    /// by default). 9443 out-of-box.
    pub management_port: u16,
    /// `tracing` subscriber filter, e.g. `"info"`, `"debug"`,
    /// `"lorica=debug,hyper=warn"`.
    pub log_level: String,
    /// Default health-check interval (s) for new backends: what a
    /// backend created without an interval of its own stores. Read at
    /// create only; a stored backend keeps its own interval, which is
    /// what the health loop probes it at.
    pub default_health_check_interval_s: i32,
    /// Days-to-expiry at which the cert expiry task emits a WARN
    /// alert.
    #[serde(default = "default_cert_warning_days")]
    pub cert_warning_days: i32,
    /// Days-to-expiry at which the cert expiry task escalates to a
    /// CRITICAL alert.
    #[serde(default = "default_cert_critical_days")]
    pub cert_critical_days: i32,
    /// Cap on concurrent synthetic probes running at once.
    #[serde(default = "default_max_active_probes")]
    pub max_active_probes: i32,
    /// Cap on concurrent backend health-check probes running at once.
    #[serde(default = "default_health_max_concurrent_probes")]
    pub health_max_concurrent_probes: i32,
    /// Load-test : max concurrent virtual users per run.
    #[serde(default = "default_loadtest_max_concurrency")]
    pub loadtest_max_concurrency: i32,
    /// Load-test : max run duration in seconds.
    #[serde(default = "default_loadtest_max_duration_s")]
    pub loadtest_max_duration_s: i32,
    /// Load-test : max steady-state RPS per run.
    #[serde(default = "default_loadtest_max_rps")]
    pub loadtest_max_rps: i32,
    /// Maximum total proxy connections across all routes.
    /// New requests receive 503 when this limit is reached. 0 = unlimited (default).
    #[serde(default)]
    pub max_global_connections: i32,
    /// Whether the IP blocklist is enabled. Persisted so it survives restarts.
    #[serde(default)]
    pub ip_blocklist_enabled: bool,
    /// Where the IP blocklist is fetched from: a plain-text list, one
    /// address per line, over `http` or `https`, with no credentials in
    /// the URL. `None` is the built-in feed,
    /// [`Self::DEFAULT_IP_BLOCKLIST_SOURCE_URL`], so a node that never
    /// set it follows the feed a later release ships rather than the one
    /// stored on its first settings save. Every process of every node
    /// fetches its own copy, blind: what it reports is a count and an
    /// error class, never the body. Replicated fleet policy, beside
    /// `ip_blocklist_enabled`, and outside what an automation token may
    /// write (issue #74).
    #[serde(default)]
    pub ip_blocklist_source_url: Option<String>,
    /// More sources of the IP blocklist, fetched beside
    /// [`Self::ip_blocklist_source_url`] under the same rule and the same
    /// bounds: what a node enforces is the union of every source, at most
    /// `validation::settings::bounds::IP_BLOCKLIST_EXTRA_SOURCES_MAX`
    /// more. Empty by default: which reputation lists to trust beyond the
    /// built-in one is the operator's choice. Replicated fleet policy, and
    /// outside what an automation token may write (issue #88).
    #[serde(default)]
    pub ip_blocklist_extra_source_urls: Vec<String>,
    /// Seconds between two fetches of the IP blocklist by one process.
    /// Default [`Self::DEFAULT_IP_BLOCKLIST_REFRESH_INTERVAL_S`], bounded
    /// by `validation::settings::bounds::IP_BLOCKLIST_REFRESH_INTERVAL_S_MIN`
    /// and `_MAX`. A change applies on the next configuration reload,
    /// without a restart. Replicated fleet policy.
    #[serde(default = "default_ip_blocklist_refresh_interval_s")]
    pub ip_blocklist_refresh_interval_s: u32,
    /// Global flood detection threshold (requests per second).
    /// When the proxy-wide RPS exceeds this value, per-IP rate limits are
    /// tightened to provide stricter protection. 0 = disabled (default).
    #[serde(default)]
    pub flood_threshold_rps: i32,
    /// Per-IP admission rate (requests per second) enforced while the
    /// proxy is in flood mode (proxy-wide RPS above `flood_threshold_rps`).
    /// It is the tunable form of the historical hard-coded "halve the
    /// limit" factor: the effective per-IP token cost is scaled by
    /// `flood_threshold_rps / flood_strict_rps`, so the default of
    /// `flood_threshold_rps / 2` reproduces the original 0.5x behaviour.
    /// `0` means "auto" and resolves to `flood_threshold_rps / 2` at
    /// enforcement time. Only consulted when `flood_threshold_rps > 0`.
    #[serde(default)]
    pub flood_strict_rps: u32,
    /// Maximum time (seconds) an HTTP/1.1 client may take to send a whole
    /// request header, from its first byte to the end of the header
    /// block. Enforced while the header is read: past it the client is
    /// answered 408 and the connection is closed, on every route, as a
    /// floor under the per-route `slowloris_threshold_ms`. The wait before
    /// the first byte is bounded by `downstream_idle_timeout_s`, not by
    /// this. Default 10, bounded 1 to [`MAX_HEADER_TIMEOUT_S`]. Never 0:
    /// there is no "off" value, because the per-route
    /// `slowloris_threshold_ms` is judged only once a header is complete
    /// and cannot cut one that is still arriving.
    #[serde(default = "default_header_timeout_s")]
    pub header_timeout_s: u32,
    /// How long (seconds) a downstream connection may sit idle before
    /// the proxy closes it: an HTTP/1.1 keepalive connection waiting
    /// for its next request, or an HTTP/2 connection with no stream in
    /// flight. Bounds the sockets and tasks idle clients can hold.
    /// Default 75, nginx's `keepalive_timeout`. Never 0: there is no
    /// "no limit" value. A response in progress (long poll, event
    /// stream) and an upgraded connection (WebSocket) are not idle and
    /// are not cut by it.
    #[serde(default = "default_downstream_idle_timeout_s")]
    pub downstream_idle_timeout_s: u32,
    /// Number of WAF blocks before an IP is auto-banned. 0 = disabled.
    /// Default: `default_waf_ban_threshold`.
    #[serde(default = "default_waf_ban_threshold")]
    pub waf_ban_threshold: i32,
    /// Duration in seconds for WAF-triggered IP bans. Default 3600 (1h).
    #[serde(default = "default_waf_ban_duration_s")]
    pub waf_ban_duration_s: i32,
    /// User-defined security header presets, stored as JSON.
    /// These extend the builtin presets ("strict", "moderate", "none").
    /// If a custom preset shares a name with a builtin, the custom one wins.
    #[serde(default)]
    pub custom_security_presets: Vec<SecurityHeaderPreset>,
    /// Maximum number of access log entries to retain in the persistent store.
    /// Older entries are purged periodically. 0 = unlimited. Default: 100000.
    #[serde(default = "default_access_log_retention")]
    pub access_log_retention: i64,
    /// Maximum number of stream access-log rows (Story 12.9) to retain
    /// in the persistent store, one row per TCP connection or UDP
    /// session. Its own cap rather than a share of
    /// `access_log_retention`, so a chatty UDP stream cannot evict HTTP
    /// rows, nor the reverse. Older rows are purged periodically.
    /// 0 = unlimited. Default [`Self::DEFAULT_STREAM_ACCESS_LOG_RETENTION`].
    /// Replicated fleet policy, like `access_log_retention`.
    #[serde(default = "default_stream_access_log_retention")]
    pub stream_access_log_retention: i64,
    /// Maximum number of WAF event entries to retain in the persistent store.
    /// Older entries are purged periodically. 0 = unlimited. Default: 100000.
    #[serde(default = "default_waf_event_retention")]
    pub waf_event_retention: i64,
    /// Whether automatic SLA data purge is enabled. Default: true
    /// (bounded disk usage out of the box; operators who need full
    /// history can opt out via the dashboard Settings tab).
    #[serde(default = "default_sla_purge_enabled")]
    pub sla_purge_enabled: bool,
    /// Number of days to retain SLA buckets. Buckets older than this are deleted.
    /// Default: 90 days.
    #[serde(default = "default_sla_purge_retention_days")]
    pub sla_purge_retention_days: i32,
    /// Purge schedule: "first_of_month", "daily", or a day number (1-28).
    /// Default: "first_of_month".
    #[serde(default = "default_sla_purge_schedule")]
    pub sla_purge_schedule: String,
    /// CIDR ranges of trusted reverse proxies. Only when the direct TCP client
    /// IP falls within one of these ranges will X-Forwarded-For be used to
    /// determine the real client IP, reading the header from the right: the
    /// client is the first entry that is not itself a trusted proxy. The
    /// same peers are the only ones whose X-Forwarded-Proto is believed.
    /// Empty list = trust neither header (secure default).
    /// Examples: `["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]`.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Whether the HTTP listener reads a PROXY protocol header from the
    /// peers in `proxy_protocol_trusted_cidrs` (Story 12.8). Node-local,
    /// like `trusted_proxies`. Default: off.
    #[serde(default)]
    pub proxy_protocol_http: ProxyProtocolMode,
    /// The same for the HTTPS listener. Default: off.
    #[serde(default)]
    pub proxy_protocol_https: ProxyProtocolMode,
    /// The peers allowed to send a PROXY protocol header, typically the
    /// load balancers in front of the node. Separate from
    /// `trusted_proxies`: a connection whose client address came from a
    /// header never has its `X-Forwarded-For` read. Node-local; never
    /// `/0`, and not empty while either listener's mode is on.
    #[serde(default)]
    pub proxy_protocol_trusted_cidrs: Vec<String>,
    /// IP addresses or CIDR ranges that bypass WAF evaluation, rate limiting,
    /// and auto-ban entirely. Use for admin/operator IPs to prevent self-blocking.
    /// Examples: `["203.0.113.50", "10.0.0.0/8"]`.
    #[serde(default)]
    pub waf_whitelist_ips: Vec<String>,
    /// IP addresses or CIDR ranges denied at TCP accept time, before TLS
    /// handshake. Matching connections are dropped immediately. Evaluated
    /// after `connection_allow_cidrs` so a deny entry always wins.
    /// Examples: `["198.51.100.0/24"]`.
    #[serde(default)]
    pub connection_deny_cidrs: Vec<String>,
    /// IP addresses or CIDR ranges allowed at TCP accept time. When non-empty,
    /// this switches the pre-filter to default-deny: only listed IPs are
    /// accepted, all other connections are dropped before TLS handshake.
    /// Leave empty for default-allow (only `connection_deny_cidrs` applies).
    /// Examples: `["10.0.0.0/8", "192.168.0.0/16"]`.
    #[serde(default)]
    pub connection_allow_cidrs: Vec<String>,
    /// Source networks allowed to reach the automation API listener
    /// (`--automation-listen`). Mandatory and non-empty when that flag
    /// is passed: the listener refuses to open without one, because a
    /// network-reachable configuration API with no source allowlist is
    /// not a default anyone should get by omission. Bare addresses are
    /// accepted and promoted to single-host networks, as in
    /// `connection_allow_cidrs`.
    /// Examples: `["10.0.0.0/8", "192.0.2.10"]`.
    #[serde(default)]
    pub automation_allowed_cidrs: Vec<String>,
    /// Maximum simultaneous TCP connections per source IP, refused at
    /// accept() before the TLS handshake (Story 8.9 AC #5). `None` =
    /// no cap. The cap is per worker process: in multi-worker mode
    /// the effective ceiling is `value x workers`.
    #[serde(default)]
    pub connection_limits_per_ip: Option<u32>,
    /// OTLP collector endpoint (e.g. `http://localhost:4317` for gRPC,
    /// `http://localhost:4318` for HTTP). Empty / None = OTel tracing
    /// disabled at runtime, even when the binary was built with
    /// `--features otel`. Changes take effect on the next config reload.
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    /// OTLP transport protocol: `grpc`, `http-proto`, or `http-json`.
    /// Default `http-proto` since every major collector (Tempo, Jaeger v2,
    /// Datadog agent) accepts it and it is cheaper than gRPC when the
    /// collector sits behind an L7 load balancer.
    #[serde(default = "default_otlp_protocol")]
    pub otlp_protocol: String,
    /// Service name reported to the tracing backend
    /// (`service.name` OTel attribute). Defaults to `lorica`. Set to a
    /// per-deployment value like `lorica-prod-eu-west-1` when multiple
    /// instances share a collector.
    #[serde(default = "default_otlp_service_name")]
    pub otlp_service_name: String,
    /// Head sampler ratio in 0.0..=1.0. 0.0 disables tracing even when
    /// the endpoint is set; 1.0 samples every request. Default 0.1
    /// (matches Tempo / Grafana guidance for steady-state overhead
    /// under ~2 %). Child spans inherit the root-span decision so there
    /// are no partial traces.
    #[serde(default = "default_otlp_sampling_ratio")]
    pub otlp_sampling_ratio: f64,
    /// Filesystem path to the `.mmdb` GeoIP database. `None` = GeoIP
    /// disabled at runtime even when per-route `GeoIpConfig` is set
    /// (the request_filter check becomes a no-op). Default data source
    /// is DB-IP Lite Country (CC-BY 4.0, no account required). The
    /// `.mmdb` format is identical to MaxMind's GeoLite2, so operators
    /// with a MaxMind license can just swap this path with no other
    /// changes.
    #[serde(default)]
    pub geoip_db_path: Option<String>,
    /// Whether Lorica should periodically download a fresh DB-IP
    /// Lite Country snapshot and hot-swap the in-memory reader.
    /// Default `false` - operators opt in via the dashboard after
    /// they have read the CC-BY 4.0 attribution requirement. When
    /// `true`, the supervisor runs a weekly refresh task inside its
    /// tokio runtime; failures fall back to serving the previously
    /// loaded DB so a transient network blip never blocks requests.
    #[serde(default)]
    pub geoip_auto_update_enabled: bool,
    /// Filesystem path to the ASN `.mmdb` (v1.4.0 Epic 3 follow-up
    /// that closes `bot_protection.bypass.asns`). Same format as
    /// `geoip_db_path`; DB-IP ASN Lite (CC-BY 4.0) is the default
    /// source. `None` = ASN resolver disabled at runtime.
    #[serde(default)]
    pub asn_db_path: Option<String>,
    /// Whether Lorica should periodically download a fresh DB-IP ASN
    /// Lite snapshot and hot-swap the in-memory reader. Same cadence
    /// and opt-in semantics as `geoip_auto_update_enabled`. Default
    /// `false` so operators explicitly opt in after reading the
    /// CC-BY 4.0 attribution note.
    #[serde(default)]
    pub asn_auto_update_enabled: bool,
    /// Enable the filesystem certificate export (v1.4.1). When true,
    /// every time a certificate is stored (ACME or AD CS issuance and
    /// renewal, an upload or update by hand, a cluster follower
    /// installing one) Lorica writes the PEM + key under
    /// `cert_export_dir/<hostname>/`. Nothing is written at startup:
    /// certificates stored before the export was enabled are written by
    /// `POST /api/v1/cert-export/reapply`. External tools (Ansible, a
    /// HAProxy sidecar, a backup job) can read the live bundle
    /// directly from disk. Requires `cert_export_dir` to be set; the
    /// dashboard surfaces a warning banner before the operator turns
    /// this on because the key is written in plain text.
    #[serde(default)]
    pub cert_export_enabled: bool,
    /// Absolute path of the directory that receives exported certs.
    /// Each cert lands under `<dir>/<sanitised-hostname>/{cert,chain,
    /// fullchain,privkey}.pem`. `None` = feature off.
    #[serde(default)]
    pub cert_export_dir: Option<String>,
    /// Numeric UID set on every exported file / directory (ownership).
    /// `None` = keep the default (same as the Lorica process user).
    /// Required when Ansible or another external process needs to
    /// read the bundle.
    #[serde(default)]
    pub cert_export_owner_uid: Option<u32>,
    /// Numeric GID set on every exported file / directory. Same
    /// semantics as `cert_export_owner_uid`. Typical setup is a
    /// dedicated Unix group (`lorica-certs`) that the external
    /// process's user is a member of.
    #[serde(default)]
    pub cert_export_group_gid: Option<u32>,
    /// Octal mode (file permission bits) applied to each `.pem`
    /// file. Default `0o640` (owner rw, group r, world nothing).
    /// Stored as decimal so the existing key-value `global_settings`
    /// table does not need a special type - the dashboard input
    /// surfaces octal notation.
    #[serde(default = "default_cert_export_file_mode")]
    pub cert_export_file_mode: u32,
    /// Octal mode (directory permission bits) applied to the export
    /// dir and its per-hostname subdirectories. Default `0o750`.
    #[serde(default = "default_cert_export_dir_mode")]
    pub cert_export_dir_mode: u32,
    /// HMAC secret used to sign the bot-protection verdict cookie
    /// (v1.4.0 Epic 3). 32 raw bytes, stored as a hex string so the
    /// existing key-value `global_settings` table does not need a
    /// BLOB column. Generated on first boot if absent; rotated on
    /// every certificate renewal so cookie lifetime is capped at
    /// the cert TTL. Never serialised over the API (the field is
    /// scrubbed from `GET /api/v1/settings` responses at the API
    /// layer - a leaked hex secret is equivalent to a forgeable
    /// cookie for the full cookie TTL across every route). Empty
    /// string = "not yet initialised"; the first reload after
    /// startup populates it via `secret::generate` + persist.
    #[serde(default)]
    pub bot_hmac_secret_hex: String,

    /// Global default applied when an AI-bot crawler's verification
    /// (`Verification::Rdns` or `Verification::IpRanges`) fails on
    /// a request. Per-route `Route.ai_bot_spoofed_fallback` overrides
    /// this value when set. Default `Deny` reflects the typical
    /// operator stance ("a request claiming to be GPTBot from outside
    /// OpenAI's CIDRs is a malicious spoofer"). Story 8.2 AC #3.
    #[serde(default)]
    pub ai_bot_treat_spoofed_as: SpoofedFallback,

    /// Inject `X-Lorica-Verified-Bot` + `X-Lorica-Bot-Verification`
    /// headers upstream when an AI-bot crawler's verification
    /// confirms (Cloudflare-style verified-bot signaling).
    /// Default `true` lets backends consume the verification level
    /// (rate-limit differential, audit-log enrichment, bot-only
    /// response cache). Story 8.2 AC #11.
    #[serde(default = "default_ai_bot_inject_headers")]
    pub ai_bot_inject_headers: bool,

    /// Minimum length enforced when a user sets or changes a
    /// password (Story 8.3 AC #8). Applies to the change-password
    /// flow and user CRUD, never to login verification. The upper
    /// bound stays a fixed 128 (argon2 DoS guard).
    #[serde(default = "default_password_min_length")]
    pub password_min_length: u32,

    /// Days of admin audit-log history kept before chain-safe
    /// truncation (Story 8.9 AC #9). `0` disables retention (rows
    /// kept forever). Default 90.
    #[serde(default = "default_audit_log_retention_days")]
    pub audit_log_retention_days: u32,

    /// Global cap on pending bot challenges in the stash (Story 8.9
    /// AC #6). Over-cap issuance answers `503 Retry-After: 30`
    /// instead of evicting legitimate pending entries. Default 10000.
    #[serde(default = "default_bot_stash_max_entries")]
    pub bot_stash_max_entries: u32,

    /// Per-IP-prefix (/24 IPv4, /48 IPv6) cap on pending bot
    /// challenges (Story 8.9 AC #6). Default 100.
    #[serde(default = "default_bot_stash_per_prefix_max")]
    pub bot_stash_per_prefix_max: u32,

    /// Per-route cap on concurrent mirror sub-requests (Story 8.9
    /// AC #7): one slow shadow target cannot starve other routes'
    /// mirrors. Default 32.
    #[serde(default = "default_mirror_max_concurrent_per_route")]
    pub mirror_max_concurrent_per_route: u32,

    /// Coarse global safety net across all routes' mirror
    /// sub-requests (Story 8.9 AC #7). Default 4096.
    #[serde(default = "default_mirror_max_concurrent_global")]
    pub mirror_max_concurrent_global: u32,

    /// Require at least one of each [upper, lower, digit, symbol]
    /// class in new passwords (Story 8.3 AC #8). Default `true`.
    #[serde(default = "default_password_require_complexity")]
    pub password_require_complexity: bool,

    /// Filesystem path to the Ed25519 public key that
    /// `POST /api/v1/system/upgrade` verifies uploaded binaries
    /// against (Story 8.4). The file holds the 32-byte verifying key
    /// hex-encoded as a single 64-character line (trailing whitespace
    /// tolerated). `None` = hot binary upgrade disabled: the endpoint
    /// rejects every upload with 400 rather than trusting an
    /// unsigned binary. No key is compiled into the binary on purpose
    /// so a dev key can never be trusted in production; the operator
    /// manages this key file out of band.
    #[serde(default)]
    pub upgrade_signing_pubkey_path: Option<String>,

    /// Require authentication on the `/metrics` endpoint (Story 8.8
    /// AC #4). When `true`, `/metrics` demands either a valid dashboard
    /// session cookie OR the static bearer token in
    /// `prometheus_scrape_token`.
    ///
    /// Default `true` since v1.7.0, the flip v1.6.0's field doc
    /// promised. v1.6.0 shipped `false` for back-compat and said so in
    /// its release note. An install that never wrote this key takes the
    /// new default on upgrade, so its unauthenticated scrapes answer
    /// 401 from the first boot; the v1.7.0 release note and
    /// `docs/security.md` carry the migration paragraph. A stored value
    /// always wins over the default, so an install that had set it
    /// either way is unaffected.
    ///
    /// One default function serves both the serde attribute and
    /// `Default`, so a TOML import omitting the field and a fresh
    /// store cannot disagree.
    #[serde(default = "default_metrics_require_auth")]
    pub metrics_require_auth: bool,

    /// Static bearer token accepted on `/metrics` when
    /// `metrics_require_auth` is `true` (Story 8.8 AC #4). `None` =
    /// no token configured (only a session cookie authenticates). The
    /// environment variable `LORICA_PROMETHEUS_SCRAPE_TOKEN` overrides
    /// this value at request time so operators can inject the token
    /// out of band without persisting it in the database. Compared in
    /// constant time (AC #5). Never serialised back in the clear: the
    /// `GET /api/v1/settings` handler masks it like the bot HMAC
    /// secret, and the TOML export redacts it (import rejects the
    /// placeholder).
    #[serde(default)]
    pub prometheus_scrape_token: Option<String>,

    /// Operator-supplied PEM certificate chain for the management-API
    /// TLS listener (Story 8.8 AC #2). When both this and
    /// `management_key_pem_path` are set, Lorica serves the management
    /// port with the operator certificate and ignores the
    /// auto-generated self-signed cert. `None` = use the self-signed
    /// cert persisted under `<data_dir>/management/`.
    #[serde(default)]
    pub management_cert_pem_path: Option<String>,

    /// Operator-supplied PEM private key paired with
    /// `management_cert_pem_path` (Story 8.8 AC #2). Both must be set
    /// for the operator override to take effect.
    #[serde(default)]
    pub management_key_pem_path: Option<String>,

    /// Syslog export collector as `host:port` (Story 9.8 AC #1).
    /// `None` = syslog sink disabled. The transport is selected by
    /// `syslog_transport`; delivery is fire-and-forget with a bounded
    /// queue, so an unreachable collector never affects request
    /// serving.
    #[serde(default)]
    pub syslog_endpoint: Option<String>,
    /// Syslog transport: `udp`, `tcp`, or `tcp-tls`. Default `udp`
    /// (RFC 5426); `tcp` / `tcp-tls` use RFC 6587 octet-counting
    /// framing.
    #[serde(default = "default_syslog_transport")]
    pub syslog_transport: String,
    /// RFC 5424 facility code (0-23) stamped on every exported
    /// message. Default 16 (`local0`).
    #[serde(default = "default_syslog_facility")]
    pub syslog_facility: u32,
    /// RFC 5424 severity (0-7) for access-log messages. Default 6
    /// (informational).
    #[serde(default = "default_syslog_severity_access")]
    pub syslog_severity_access: u32,
    /// RFC 5424 severity (0-7) for WAF-event messages. Default 4
    /// (warning).
    #[serde(default = "default_syslog_severity_waf")]
    pub syslog_severity_waf: u32,
    /// RFC 5424 severity (0-7) for audit-entry messages. Default 5
    /// (notice).
    #[serde(default = "default_syslog_severity_audit")]
    pub syslog_severity_audit: u32,
    /// Export access-log rows to the syslog sink. Default `true`
    /// (only meaningful once `syslog_endpoint` is set).
    #[serde(default = "default_true")]
    pub syslog_access_enabled: bool,
    /// Export WAF events to the syslog sink. Default `true`.
    #[serde(default = "default_true")]
    pub syslog_waf_enabled: bool,
    /// Export audit entries to the syslog sink. Default `true`.
    #[serde(default = "default_true")]
    pub syslog_audit_enabled: bool,
    /// Export traffic capture records (Story 10.2) to the syslog
    /// sink. Default `true`: a toggle that defaulted to off would
    /// silently stop shipping records an operator relied on the day
    /// the setting appeared (backlog #50).
    #[serde(default = "default_true")]
    pub syslog_capture_enabled: bool,
    /// Export stream access-log rows (Story 12.9) to the syslog sink.
    /// Default `true` like every kind: a node only has such rows once
    /// it serves a stream.
    #[serde(default = "default_true")]
    pub syslog_stream_enabled: bool,
    /// PEM CA bundle trusted when `syslog_transport` is `tcp-tls`.
    /// `None` = platform trust store. Not a secret (public
    /// certificates only).
    #[serde(default)]
    pub syslog_tls_ca_pem: Option<String>,
    /// Optional PEM client certificate chain presented to the
    /// collector when it requires mutual TLS. Public half; the key
    /// lives in `syslog_tls_client_key_pem`.
    #[serde(default)]
    pub syslog_tls_client_cert_pem: Option<String>,
    /// PEM private key paired with `syslog_tls_client_cert_pem`.
    /// Secret: scrubbed from `GET /api/v1/settings` responses and
    /// from TOML export like the bot HMAC secret (Story 9.8 AC #8).
    #[serde(default)]
    pub syslog_tls_client_key_pem: Option<String>,
    /// Extra static structured-data parameters appended to the
    /// `[lorica@32473 ...]` SD element on every message, as
    /// comma-separated `key=value` pairs (e.g. `env=prod,dc=eu-west`).
    /// `None` = no extra parameters.
    #[serde(default)]
    pub syslog_extra_sd: Option<String>,
    /// Export access logs, WAF events and audit entries as OTLP log
    /// records to the collector configured in `otlp_endpoint`
    /// (Story 9.8 AC #2). Requires a binary built with
    /// `--features otel`; default `false`.
    #[serde(default)]
    pub otlp_logs_enabled: bool,
    /// Optional `Authorization` header value sent by the OTLP logs
    /// exporter (e.g. `Bearer <token>`). Secret: scrubbed from JSON
    /// responses and TOML export (Story 9.8 AC #8).
    #[serde(default)]
    pub otlp_logs_auth_header: Option<String>,
    /// Ship access-log rows on the OTLP logs lane. Default `true`;
    /// only meaningful while `otlp_logs_enabled` is set (backlog #50).
    #[serde(default = "default_true")]
    pub otlp_logs_access_enabled: bool,
    /// Ship WAF events on the OTLP logs lane. Default `true`.
    #[serde(default = "default_true")]
    pub otlp_logs_waf_enabled: bool,
    /// Ship audit entries on the OTLP logs lane. Default `true`.
    #[serde(default = "default_true")]
    pub otlp_logs_audit_enabled: bool,
    /// Ship traffic capture records on the OTLP logs lane. Default
    /// `true`.
    #[serde(default = "default_true")]
    pub otlp_logs_capture_enabled: bool,
    /// Ship stream access-log rows (Story 12.9) on the OTLP logs lane.
    /// Default `true`.
    #[serde(default = "default_true")]
    pub otlp_logs_stream_enabled: bool,
    /// Ceiling on the bytes every in-flight WAF body buffer may hold
    /// at once, summed across all routes. Default 268_435_456
    /// (256 MiB).
    ///
    /// The per-route `waf_body_scan_max_bytes` shapes one request; it
    /// guarantees nothing about the total, which is that value times
    /// the concurrency an attacker chooses. This is the number that
    /// actually bounds proxy memory. Like `connection_limits_per_ip`
    /// the accounting is per process, so multi-worker mode multiplies
    /// the effective ceiling by the worker count.
    #[serde(default = "default_waf_body_scan_max_inflight_bytes")]
    pub waf_body_scan_max_inflight_bytes: u64,
    /// How long (seconds) established stream connections and sessions
    /// are drained before they are closed: on a plain stop, when a
    /// stream, a stream backend or a listen address is removed or
    /// changed, and when a worker generation is replaced. A drain ends
    /// as soon as the traffic is gone; this is its deadline, not its
    /// length. Read at the moment a drain starts, so an edit applies
    /// to the next drain without restarting workers.
    ///
    /// Default [`Self::DEFAULT_WORKER_DRAIN_TIMEOUT_S`], bounded 1 to
    /// [`Self::WORKER_DRAIN_TIMEOUT_MAX_S`]. Never 0: a drain that closes
    /// everything at once is a cut, which is what the setting exists
    /// to avoid. Replicated fleet policy.
    #[serde(default = "default_worker_drain_timeout_s")]
    pub worker_drain_timeout_s: u32,
    /// Ceiling on the stream listening sockets one node holds, summed
    /// over every stream bound on it (Story 12.2's fd budget counts
    /// them). A stream create or update that would take a node past it
    /// is refused. Default [`Self::DEFAULT_STREAM_LISTEN_SOCKET_CAP`],
    /// bounded 1 to [`Self::STREAM_LISTEN_SOCKET_CAP_MAX`]. Never 0: a node
    /// that may hold no stream socket is expressed by its node
    /// selector, not by a cap that refuses every stream. Replicated
    /// fleet policy.
    #[serde(default = "default_stream_listen_socket_cap")]
    pub stream_listen_socket_cap: u32,
    /// Whether a hot upgrade hands established stream connections and
    /// sessions to the new worker generation instead of draining them
    /// (Story 12.16): the node-wide kill switch. A stream transfers only
    /// when this is on, its own `transfer_on_upgrade` is on and it does
    /// not drain on upgrade anyway (TLS it terminates or originates).
    /// Off, every upgrade drains as 1.11 did. Replicated fleet policy.
    #[serde(default = "default_true")]
    pub stream_transfer_on_upgrade: bool,
    /// The bound (milliseconds) on each step of an outgoing worker's
    /// live transfer ([`Self::STREAM_TRANSFER_STEPS`]). A worker that
    /// reaches it on any step takes everything back and drains it.
    /// Default [`Self::DEFAULT_STREAM_TRANSFER_TIMEOUT_MS`],
    /// bounded [`Self::STREAM_TRANSFER_TIMEOUT_MS_MIN`] to
    /// [`Self::STREAM_TRANSFER_TIMEOUT_MS_MAX`]. Replicated fleet policy.
    #[serde(default = "default_stream_transfer_timeout_ms")]
    pub stream_transfer_timeout_ms: u32,
}

// The stream settings' bounds are associated constants rather than
// free ones so they reach other crates through `GlobalSettings`, which
// `models` already re-exports.
impl GlobalSettings {
    /// The shipped [`GlobalSettings::worker_drain_timeout_s`], in seconds.
    pub const DEFAULT_WORKER_DRAIN_TIMEOUT_S: u32 = 30;

    /// The largest [`GlobalSettings::worker_drain_timeout_s`] the API
    /// accepts, in seconds (one hour).
    ///
    /// A hard maximum because a draining generation holds its file
    /// descriptors and memory next to the live one for as long as it
    /// drains. A stop or an upgrade that needs longer is a
    /// session-transfer problem, not a drain problem. One hour is also
    /// the ceiling [`MAX_HEADER_TIMEOUT_S`] and the downstream idle
    /// timeout already use. It is the bound the worker's own shutdown
    /// grace is built from, since that grace is fixed at worker start
    /// while the setting changes at runtime.
    pub const WORKER_DRAIN_TIMEOUT_MAX_S: u32 = 3600;

    /// The shipped [`GlobalSettings::stream_listen_socket_cap`], in
    /// listening sockets per node.
    pub const DEFAULT_STREAM_LISTEN_SOCKET_CAP: u32 = 2048;

    /// The largest [`GlobalSettings::stream_listen_socket_cap`] the API
    /// accepts, in listening sockets per node.
    ///
    /// A sanity bound on an operator input, not a capacity figure: what
    /// a node can actually hold is decided by its file-descriptor
    /// budget, which refuses a binding the process limit cannot honour
    /// whatever the cap says. The ceiling keeps a mistyped value from
    /// turning the per-node limit into one nobody chose.
    pub const STREAM_LISTEN_SOCKET_CAP_MAX: u32 = 16_384;

    /// The shipped [`GlobalSettings::stream_transfer_timeout_ms`]: one
    /// second, well above the time a successor takes to adopt what a
    /// worker hands it, and short enough that an upgrade whose successor
    /// never answers starts draining almost at once.
    pub const DEFAULT_STREAM_TRANSFER_TIMEOUT_MS: u32 = 1000;

    /// The smallest [`GlobalSettings::stream_transfer_timeout_ms`] the API
    /// accepts. Below it a loaded successor would miss the bound and
    /// every upgrade would drain.
    pub const STREAM_TRANSFER_TIMEOUT_MS_MIN: u32 = 100;

    /// The largest [`GlobalSettings::stream_transfer_timeout_ms`] the API
    /// accepts. The connections a worker parks forward nothing while it
    /// waits, so the bound is a pause every client of the stream sees.
    pub const STREAM_TRANSFER_TIMEOUT_MS_MAX: u32 = 10_000;

    /// The steps of an outgoing worker's live transfer that
    /// [`GlobalSettings::stream_transfer_timeout_ms`] bounds one by one:
    /// the wait for its successor's hello, the park, the hand-over up to
    /// the successor's ready, the commit (or the abort), and the wait for
    /// the successor's commit. A transfer takes at most this many times
    /// the setting, and what it parks forwards nothing for at most one
    /// step less, the park being the second step.
    pub const STREAM_TRANSFER_STEPS: u32 = 5;

    /// The shipped [`GlobalSettings::stream_access_log_retention`], in
    /// rows: the HTTP access log's default.
    pub const DEFAULT_STREAM_ACCESS_LOG_RETENTION: i64 = 100_000;

    /// The IP blocklist source a node uses while
    /// [`GlobalSettings::ip_blocklist_source_url`] is unset: the
    /// [Data-Shield IPv4 Blocklist](https://github.com/duggytuxy/Data-Shield_IPv4_Blocklist).
    pub const DEFAULT_IP_BLOCKLIST_SOURCE_URL: &'static str =
        "https://raw.githubusercontent.com/duggytuxy/Data-Shield_IPv4_Blocklist/refs/heads/main/prod_data-shield_ipv4_blocklist.txt";

    /// The shipped [`GlobalSettings::ip_blocklist_refresh_interval_s`]:
    /// six hours, the cadence the default feed is updated at.
    pub const DEFAULT_IP_BLOCKLIST_REFRESH_INTERVAL_S: u32 = 21_600;

    /// The URL the IP blocklist is fetched from: the stored source, or
    /// [`Self::DEFAULT_IP_BLOCKLIST_SOURCE_URL`] when none is stored.
    ///
    /// ```
    /// use lorica_config::models::GlobalSettings;
    /// let mut settings = GlobalSettings::default();
    /// assert_eq!(
    ///     settings.ip_blocklist_source(),
    ///     GlobalSettings::DEFAULT_IP_BLOCKLIST_SOURCE_URL
    /// );
    /// settings.ip_blocklist_source_url = Some("https://mirror.example.com/list.txt".into());
    /// assert_eq!(settings.ip_blocklist_source(), "https://mirror.example.com/list.txt");
    /// ```
    pub fn ip_blocklist_source(&self) -> &str {
        self.ip_blocklist_source_url
            .as_deref()
            .unwrap_or(Self::DEFAULT_IP_BLOCKLIST_SOURCE_URL)
    }

    /// Every URL the IP blocklist is fetched from, in order:
    /// [`Self::ip_blocklist_source`], then the extra ones, each named
    /// once.
    ///
    /// ```
    /// use lorica_config::models::GlobalSettings;
    /// let more = "https://lists.example.com/v4.txt".to_string();
    /// let settings = GlobalSettings {
    ///     ip_blocklist_extra_source_urls: vec![more.clone(), more.clone()],
    ///     ..GlobalSettings::default()
    /// };
    /// assert_eq!(
    ///     settings.ip_blocklist_sources(),
    ///     [GlobalSettings::DEFAULT_IP_BLOCKLIST_SOURCE_URL, more.as_str()]
    /// );
    /// ```
    pub fn ip_blocklist_sources(&self) -> Vec<&str> {
        let mut sources = vec![self.ip_blocklist_source()];
        for extra in &self.ip_blocklist_extra_source_urls {
            if !sources.contains(&extra.as_str()) {
                sources.push(extra);
            }
        }
        sources
    }

    /// The smallest [`GlobalSettings::password_min_length`] the API and an
    /// import accept: the NIST SP 800-63B floor for a memorised secret.
    /// Below it the policy stops being one, and an administrator
    /// lowering it by mistake would not be told.
    pub const PASSWORD_MIN_LENGTH_FLOOR: u32 = 8;

    /// The longest password Lorica accepts, in bytes, whatever the
    /// policy, and so the largest [`GlobalSettings::password_min_length`]
    /// that leaves a password anyone can set. The cap guards the Argon2
    /// hasher against DoS-sized inputs.
    pub const PASSWORD_MAX_LENGTH: u32 = 128;

    /// The fields that carry a credential. The export writes a
    /// placeholder in their place and the import preview never renders
    /// their values; a test holds the export to this list.
    pub const SECRET_FIELDS: [&'static str; 4] = [
        "bot_hmac_secret_hex",
        "prometheus_scrape_token",
        "syslog_tls_client_key_pem",
        "otlp_logs_auth_header",
    ];

    /// Refuse a password policy no account could satisfy, or one that
    /// is no policy at all.
    ///
    /// # Errors
    ///
    /// Returns the operator-facing reason, naming the setting.
    pub fn validate_password_policy(&self) -> Result<(), String> {
        let accepted = Self::PASSWORD_MIN_LENGTH_FLOOR..=Self::PASSWORD_MAX_LENGTH;
        if !accepted.contains(&self.password_min_length) {
            return Err(format!(
                "password_min_length must be in {}..={}",
                accepted.start(),
                accepted.end()
            ));
        }
        Ok(())
    }
}

fn default_worker_drain_timeout_s() -> u32 {
    GlobalSettings::DEFAULT_WORKER_DRAIN_TIMEOUT_S
}

fn default_stream_listen_socket_cap() -> u32 {
    GlobalSettings::DEFAULT_STREAM_LISTEN_SOCKET_CAP
}

fn default_stream_transfer_timeout_ms() -> u32 {
    GlobalSettings::DEFAULT_STREAM_TRANSFER_TIMEOUT_MS
}

fn default_stream_access_log_retention() -> i64 {
    GlobalSettings::DEFAULT_STREAM_ACCESS_LOG_RETENTION
}

fn default_ip_blocklist_refresh_interval_s() -> u32 {
    GlobalSettings::DEFAULT_IP_BLOCKLIST_REFRESH_INTERVAL_S
}

/// `true` since v1.7.0. See the field doc on
/// [`GlobalSettings::metrics_require_auth`] for the migration.
fn default_metrics_require_auth() -> bool {
    true
}

/// The shipped [`GlobalSettings::header_timeout_s`]. Also what the proxy
/// falls back to when a stored value of 0 arrives by a path the API
/// validator does not guard (an import, a replicated blob), so 0 never
/// reads as "no bound".
pub const DEFAULT_HEADER_TIMEOUT_S: u32 = 10;

/// The largest [`GlobalSettings::header_timeout_s`] the API accepts, and
/// the value a larger one from an import or a replicated blob is read as.
pub const MAX_HEADER_TIMEOUT_S: u32 = 3600;

fn default_header_timeout_s() -> u32 {
    DEFAULT_HEADER_TIMEOUT_S
}

/// The shipped [`GlobalSettings::downstream_idle_timeout_s`], nginx's
/// `keepalive_timeout`. Also what the proxy falls back to when a stored
/// value of 0 arrives by a path the API validator does not guard (an
/// import, a replicated blob), so 0 never reads as "no limit".
pub const DEFAULT_DOWNSTREAM_IDLE_TIMEOUT_S: u32 = 75;

fn default_downstream_idle_timeout_s() -> u32 {
    DEFAULT_DOWNSTREAM_IDLE_TIMEOUT_S
}

fn default_waf_ban_threshold() -> i32 {
    3
}

fn default_waf_ban_duration_s() -> i32 {
    3600
}

fn default_cert_warning_days() -> i32 {
    30
}

fn default_cert_critical_days() -> i32 {
    7
}

fn default_max_active_probes() -> i32 {
    50
}

fn default_health_max_concurrent_probes() -> i32 {
    32
}

fn default_loadtest_max_concurrency() -> i32 {
    100
}

fn default_loadtest_max_duration_s() -> i32 {
    60
}

fn default_loadtest_max_rps() -> i32 {
    1000
}

fn default_access_log_retention() -> i64 {
    100_000
}

/// 256 MiB: 256 concurrent bodies at the 1 MiB crate default, or 4 at
/// the 64 MiB per-route ceiling. Large enough that a normally loaded
/// proxy never reaches it, small enough to stay a rounding error next
/// to the machine's RAM when it does.
fn default_waf_body_scan_max_inflight_bytes() -> u64 {
    268_435_456
}

fn default_waf_event_retention() -> i64 {
    100_000
}

fn default_sla_purge_enabled() -> bool {
    true
}

fn default_sla_purge_retention_days() -> i32 {
    90
}

fn default_sla_purge_schedule() -> String {
    "first_of_month".to_string()
}

fn default_otlp_protocol() -> String {
    "http-proto".to_string()
}

fn default_otlp_service_name() -> String {
    "lorica".to_string()
}

fn default_otlp_sampling_ratio() -> f64 {
    0.1
}

fn default_cert_export_file_mode() -> u32 {
    0o640
}

fn default_cert_export_dir_mode() -> u32 {
    0o750
}

fn default_ai_bot_inject_headers() -> bool {
    true
}

fn default_syslog_transport() -> String {
    "udp".to_string()
}

fn default_syslog_facility() -> u32 {
    16
}

fn default_syslog_severity_access() -> u32 {
    6
}

fn default_syslog_severity_waf() -> u32 {
    4
}

fn default_syslog_severity_audit() -> u32 {
    5
}

fn default_true() -> bool {
    true
}

impl GlobalSettings {
    /// Validate the invariants that span more than one field.
    ///
    /// Per-field bounds (non-negative, absolute paths, enum tags) are enforced
    /// field-by-field at the API boundary. The relationships below only make
    /// sense between two fields, so they are checked on the merged result of a
    /// settings update (backlog #48). Returns a human-readable message suitable
    /// for a `400 Bad Request` body.
    ///
    /// # Errors
    ///
    /// Returns `Err` with a description of the first violated invariant.
    pub fn validate_cross_fields(&self) -> Result<(), String> {
        if self.cert_warning_days <= self.cert_critical_days {
            return Err(format!(
                "cert_warning_days ({}) must be greater than cert_critical_days ({}): \
                 the warning threshold has to fire before the critical one",
                self.cert_warning_days, self.cert_critical_days
            ));
        }
        // Strict flood mode charges request tokens by the ratio
        // `flood_threshold_rps / flood_strict_rps`, so strict must be a tighter
        // cap than the plain threshold. A strict value of `0` means "auto"
        // (half the threshold) and is exempt from the comparison.
        if self.flood_threshold_rps > 0
            && self.flood_strict_rps > 0
            && i64::from(self.flood_strict_rps) >= i64::from(self.flood_threshold_rps)
        {
            return Err(format!(
                "flood_strict_rps ({}) must be less than flood_threshold_rps ({}) \
                 when both are set (0 = auto = half the threshold)",
                self.flood_strict_rps, self.flood_threshold_rps
            ));
        }
        Ok(())
    }

    /// Every operator-supplied address list on this struct, each paired
    /// with its field name.
    ///
    /// The one place that answers "which settings hold CIDRs". Every
    /// writer validates through it rather than naming the lists it
    /// happens to remember, which is how
    /// `connection_allow_cidrs` could be checked at the API and nowhere
    /// else (backlog #88). The
    /// `every_cidr_bearing_setting_is_enumerated` test fails when a new
    /// list-shaped setting is added without a decision here.
    pub fn cidr_lists(&self) -> [(&'static str, &[String]); 6] {
        [
            ("trusted_proxies", &self.trusted_proxies),
            (
                "proxy_protocol_trusted_cidrs",
                &self.proxy_protocol_trusted_cidrs,
            ),
            ("waf_whitelist_ips", &self.waf_whitelist_ips),
            ("connection_deny_cidrs", &self.connection_deny_cidrs),
            ("connection_allow_cidrs", &self.connection_allow_cidrs),
            ("automation_allowed_cidrs", &self.automation_allowed_cidrs),
        ]
    }

    /// Refuse the first malformed entry in any address list.
    ///
    /// # Errors
    ///
    /// Returns the operator-facing reason, naming the setting.
    pub fn validate_cidr_lists(&self) -> Result<(), String> {
        for (field, entries) in self.cidr_lists() {
            crate::connection_filter::validate_cidr_list(entries, field)?;
        }
        Ok(())
    }

    /// Refuse a PROXY protocol configuration that trusts every address
    /// or turns a listener on with no peer allowed to send a header
    /// (Story 12.8). Checked on the merged result of a write, so a
    /// partial update that leaves the pair inconsistent is refused.
    ///
    /// # Errors
    ///
    /// Returns the operator-facing reason, naming the settings.
    pub fn validate_proxy_protocol(&self) -> Result<(), String> {
        crate::connection_filter::validate_proxy_protocol(
            self.proxy_protocol_http,
            self.proxy_protocol_https,
            &self.proxy_protocol_trusted_cidrs,
        )
    }
}

impl Default for GlobalSettings {
    fn default() -> Self {
        Self {
            management_port: 9443,
            log_level: "info".to_string(),
            default_health_check_interval_s: 10,
            cert_warning_days: 30,
            cert_critical_days: 7,
            max_active_probes: 50,
            health_max_concurrent_probes: 32,
            loadtest_max_concurrency: 100,
            loadtest_max_duration_s: 60,
            loadtest_max_rps: 1000,
            ip_blocklist_enabled: false,
            ip_blocklist_source_url: None,
            ip_blocklist_extra_source_urls: Vec::new(),
            ip_blocklist_refresh_interval_s: default_ip_blocklist_refresh_interval_s(),
            max_global_connections: 0,
            flood_threshold_rps: 0,
            flood_strict_rps: 0,
            header_timeout_s: default_header_timeout_s(),
            downstream_idle_timeout_s: default_downstream_idle_timeout_s(),
            waf_ban_threshold: default_waf_ban_threshold(),
            waf_ban_duration_s: default_waf_ban_duration_s(),
            custom_security_presets: Vec::new(),
            access_log_retention: default_access_log_retention(),
            stream_access_log_retention: default_stream_access_log_retention(),
            waf_event_retention: default_waf_event_retention(),
            sla_purge_enabled: default_sla_purge_enabled(),
            sla_purge_retention_days: default_sla_purge_retention_days(),
            sla_purge_schedule: default_sla_purge_schedule(),
            trusted_proxies: Vec::new(),
            proxy_protocol_http: ProxyProtocolMode::default(),
            proxy_protocol_https: ProxyProtocolMode::default(),
            proxy_protocol_trusted_cidrs: Vec::new(),
            waf_whitelist_ips: Vec::new(),
            connection_deny_cidrs: Vec::new(),
            connection_allow_cidrs: Vec::new(),
            automation_allowed_cidrs: Vec::new(),
            connection_limits_per_ip: None,
            otlp_endpoint: None,
            otlp_protocol: default_otlp_protocol(),
            otlp_service_name: default_otlp_service_name(),
            otlp_sampling_ratio: default_otlp_sampling_ratio(),
            geoip_db_path: None,
            geoip_auto_update_enabled: false,
            asn_db_path: None,
            asn_auto_update_enabled: false,
            bot_hmac_secret_hex: String::new(),
            cert_export_enabled: false,
            cert_export_dir: None,
            cert_export_owner_uid: None,
            cert_export_group_gid: None,
            cert_export_file_mode: default_cert_export_file_mode(),
            cert_export_dir_mode: default_cert_export_dir_mode(),
            ai_bot_treat_spoofed_as: SpoofedFallback::default(),
            ai_bot_inject_headers: default_ai_bot_inject_headers(),
            upgrade_signing_pubkey_path: None,
            metrics_require_auth: default_metrics_require_auth(),
            prometheus_scrape_token: None,
            management_cert_pem_path: None,
            management_key_pem_path: None,
            password_min_length: default_password_min_length(),
            password_require_complexity: default_password_require_complexity(),
            audit_log_retention_days: default_audit_log_retention_days(),
            bot_stash_max_entries: default_bot_stash_max_entries(),
            bot_stash_per_prefix_max: default_bot_stash_per_prefix_max(),
            mirror_max_concurrent_per_route: default_mirror_max_concurrent_per_route(),
            mirror_max_concurrent_global: default_mirror_max_concurrent_global(),
            syslog_endpoint: None,
            syslog_transport: default_syslog_transport(),
            syslog_facility: default_syslog_facility(),
            syslog_severity_access: default_syslog_severity_access(),
            syslog_severity_waf: default_syslog_severity_waf(),
            syslog_severity_audit: default_syslog_severity_audit(),
            syslog_access_enabled: true,
            syslog_waf_enabled: true,
            syslog_audit_enabled: true,
            syslog_capture_enabled: true,
            syslog_stream_enabled: true,
            syslog_tls_ca_pem: None,
            syslog_tls_client_cert_pem: None,
            syslog_tls_client_key_pem: None,
            syslog_extra_sd: None,
            otlp_logs_enabled: false,
            otlp_logs_auth_header: None,
            otlp_logs_access_enabled: true,
            otlp_logs_waf_enabled: true,
            otlp_logs_audit_enabled: true,
            otlp_logs_capture_enabled: true,
            otlp_logs_stream_enabled: true,
            waf_body_scan_max_inflight_bytes: default_waf_body_scan_max_inflight_bytes(),
            worker_drain_timeout_s: default_worker_drain_timeout_s(),
            stream_listen_socket_cap: default_stream_listen_socket_cap(),
            stream_transfer_on_upgrade: true,
            stream_transfer_timeout_ms: default_stream_transfer_timeout_ms(),
        }
    }
}

fn default_bot_stash_max_entries() -> u32 {
    10_000
}

fn default_bot_stash_per_prefix_max() -> u32 {
    100
}

fn default_mirror_max_concurrent_per_route() -> u32 {
    32
}

fn default_mirror_max_concurrent_global() -> u32 {
    4096
}

fn default_password_min_length() -> u32 {
    14
}

fn default_audit_log_retention_days() -> u32 {
    90
}

fn default_password_require_complexity() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::GlobalSettings;
    use crate::connection_filter::CIDR_CORPUS;

    /// List-shaped settings that hold something other than addresses.
    /// Every OTHER list-shaped setting must be enumerated by
    /// [`GlobalSettings::cidr_lists`], which is what
    /// `every_cidr_bearing_setting_is_enumerated` enforces.
    const NOT_ADDRESS_LISTS: &[&str] =
        &["custom_security_presets", "ip_blocklist_extra_source_urls"];

    /// A `GlobalSettings` whose `field` holds one malformed entry, set
    /// by name so a test can walk every enumerated list without a
    /// match arm per field.
    fn with_bad_entry(field: &str) -> GlobalSettings {
        let mut value =
            serde_json::to_value(GlobalSettings::default()).expect("settings serialise");
        value
            .as_object_mut()
            .expect("settings are a JSON object")
            .insert(field.to_string(), serde_json::json!(["10.0.0.0/33"]));
        serde_json::from_value(value).expect("settings deserialise")
    }

    #[test]
    fn every_cidr_bearing_setting_is_enumerated() {
        let settings = GlobalSettings::default();
        let covered: Vec<&str> = settings.cidr_lists().iter().map(|(f, _)| *f).collect();
        let value = serde_json::to_value(&settings).expect("settings serialise");
        let object = value.as_object().expect("settings are a JSON object");

        for (name, field) in object {
            // Address settings have always been list-shaped, and a name
            // carrying `cidr` / `_ips` announces one whatever its type.
            let candidate = field.is_array()
                || name.contains("cidr")
                || name.ends_with("_ips")
                || name.contains("allowlist");
            if !candidate {
                continue;
            }
            assert!(
                covered.contains(&name.as_str()) || NOT_ADDRESS_LISTS.contains(&name.as_str()),
                "`{name}` looks like an address list but `GlobalSettings::cidr_lists` does not \
                 name it and `NOT_ADDRESS_LISTS` does not exempt it: classify it, or a malformed \
                 entry in it reaches the store unvalidated"
            );
        }

        for field in covered {
            assert!(
                object.contains_key(field),
                "`{field}` is enumerated but is not a setting any more"
            );
        }
    }

    #[test]
    fn a_malformed_entry_is_refused_in_every_enumerated_list() {
        for (field, _) in GlobalSettings::default().cidr_lists() {
            let err: String = with_bad_entry(field)
                .validate_cidr_lists()
                .expect_err("a /33 is not a v4 network");
            assert!(
                err.contains(field),
                "the refusal does not name {field}: {err}"
            );
        }
    }

    #[test]
    fn settings_validation_matches_the_shared_parser() {
        for (entry, valid) in CIDR_CORPUS {
            let settings = GlobalSettings {
                connection_allow_cidrs: vec![(*entry).to_string()],
                ..GlobalSettings::default()
            };
            // A blank entry is the one documented tolerance of the
            // list-level validator: it carries no policy, so it is
            // skipped rather than refused.
            let expected = *valid || entry.trim().is_empty();
            assert_eq!(
                settings.validate_cidr_lists().is_ok(),
                expected,
                "settings validation disagrees with the parser on {entry:?}"
            );
        }
    }

    fn settings(
        cert_warning_days: i32,
        cert_critical_days: i32,
        flood_threshold_rps: i32,
        flood_strict_rps: u32,
    ) -> GlobalSettings {
        GlobalSettings {
            cert_warning_days,
            cert_critical_days,
            flood_threshold_rps,
            flood_strict_rps,
            ..GlobalSettings::default()
        }
    }

    #[test]
    fn the_password_policy_is_held_to_its_floor_and_the_password_cap() {
        let with_min = |password_min_length: u32| GlobalSettings {
            password_min_length,
            ..GlobalSettings::default()
        };
        assert!(GlobalSettings::default().validate_password_policy().is_ok());
        for accepted in [
            GlobalSettings::PASSWORD_MIN_LENGTH_FLOOR,
            GlobalSettings::PASSWORD_MAX_LENGTH,
        ] {
            assert!(with_min(accepted).validate_password_policy().is_ok());
        }
        for refused in [
            GlobalSettings::PASSWORD_MIN_LENGTH_FLOOR - 1,
            GlobalSettings::PASSWORD_MAX_LENGTH + 1,
        ] {
            let reason = with_min(refused)
                .validate_password_policy()
                .expect_err("out of bounds");
            assert!(reason.contains("password_min_length"), "{reason}");
        }
    }

    #[test]
    fn default_settings_pass_cross_field_validation() {
        assert!(GlobalSettings::default().validate_cross_fields().is_ok());
    }

    #[test]
    fn cert_warning_must_exceed_critical() {
        assert!(settings(7, 7, 0, 0).validate_cross_fields().is_err());
        assert!(settings(3, 7, 0, 0).validate_cross_fields().is_err());
        assert!(settings(14, 7, 0, 0).validate_cross_fields().is_ok());
    }

    #[test]
    fn flood_strict_must_be_tighter_than_threshold_when_set() {
        assert!(settings(30, 7, 100, 100).validate_cross_fields().is_err());
        assert!(settings(30, 7, 100, 150).validate_cross_fields().is_err());
        assert!(settings(30, 7, 100, 50).validate_cross_fields().is_ok());
    }

    #[test]
    fn flood_strict_zero_is_auto_and_exempt() {
        assert!(settings(30, 7, 100, 0).validate_cross_fields().is_ok());
    }

    #[test]
    fn flood_check_skipped_when_threshold_disabled() {
        assert!(settings(30, 7, 0, 500).validate_cross_fields().is_ok());
    }
}
