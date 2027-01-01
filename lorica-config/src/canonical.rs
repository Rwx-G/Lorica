//! Canonical configuration encoder (Story 9.1 AC #5) and its strict
//! decode path (AC #12).
//!
//! Produces byte-stable output for a given logical configuration so
//! two nodes - or one node across a restart - hash the same config to
//! the same value. This is the drift-detection and replication
//! payload for the Epic 9 cluster plane; it is deliberately NOT the
//! TOML export path, which redacts `key_pem` and every channel secret
//! and whose import rejects those placeholders.
//!
//! # Determinism argument
//!
//! Three instability sources exist, and each is closed:
//!
//! 1. **`HashMap` iteration order** (`Route.proxy_headers` /
//!    `response_headers`, `PathRule.response_headers`,
//!    `SecurityHeaderPreset.headers`) is `RandomState`-seeded per
//!    instance, and serde serialises a `HashMap` in iteration order.
//!    The encoder therefore converts the whole snapshot to
//!    `serde_json::Value` and recursively rewrites every object with
//!    its keys sorted (`sort_object_keys`), which is deterministic
//!    regardless of the map seed AND of whether any crate in the
//!    workspace turns on serde_json's `preserve_order` feature.
//! 2. **SQL row ordering** with tie-prone keys (`certificates ORDER BY
//!    domain`, `notification_configs ORDER BY channel` - neither is a
//!    unique key). Every top-level entity set is explicitly re-sorted
//!    by the serialised-JSON representation of each element, which is
//!    a total order even when natural keys collide.
//! 3. **Inner arrays** (`path_rules`, `header_rules`,
//!    `traffic_splits`, rewrite rules, backend id lists) are NOT
//!    sorted: their declaration order is semantic (first match wins)
//!    and already stable - they round-trip through JSON columns and
//!    the replica apply verbatim. Sorting them would silently change
//!    routing behaviour on the follower.
//!
//! Timestamps are bound from the model on insert (not
//! `datetime('now')`), so a follower that re-encodes its applied
//! replica reproduces the control plane's bytes.
//!
//! # Secrets and node-local fields
//!
//! Secret MATERIAL is never embedded. The blob has two jobs with
//! opposite requirements - fleet drift-hash input (must cover every
//! secret so a changed credential is detectable) and Story 9.4's
//! replication payload (must be need-to-know) - so secret-bearing
//! fields carry a `sha256:<hex>` digest of the secret instead of the
//! secret itself. The digest is byte-stable and moves when the secret
//! changes, which is all drift detection needs, and a compromised
//! follower holding the blob learns no private key or DNS-zone
//! credential. Actual key/credential transfer is the node-scoped
//! distribution path Story 9.5 AC #7 mandates, never this blob.
//! Digested fields: `Certificate::key_pem`,
//! `NotificationConfig::config`, `DnsProvider::config` (the latter
//! two are opaque secret-bearing JSON payloads and are digested
//! whole).
//!
//! Node-local machine facts are excluded BY CONSTRUCTION:
//! [`CanonicalGlobalSettings`] simply has no field for them, so a
//! control-plane compromise cannot turn replication into an
//! arbitrary-path file-write primitive on the fleet (Story 9.4
//! AC #1). The `every_global_setting_is_explicitly_routed` test
//! forces every future `GlobalSettings` field through an explicit
//! replicate-or-node-local decision at compile time.
//!
//! A backend's `health_status` is a node-local observation, not
//! configuration: every node runs its own health loop against the
//! backends it reaches, and a backend down from the control plane may
//! be up from a follower in another network. The blob keeps the field,
//! so a decoder of any 1.11.0 build reads it, but always carries
//! [`REPLICATED_HEALTH_STATUS`]; a follower's apply keeps the status it
//! probed ([`crate::store::ConfigStore::apply_replica`]). The health
//! loop's flips therefore move no fleet hash and start no replication
//! round. `lifecycle_state` does replicate: a drain is the operator's
//! decision, and every node must stop sending the backend new traffic.

use serde::{Deserialize, Serialize};

use crate::error::{ConfigError, Result};
use crate::models::{
    AutomationEnvironment, Backend, CaptureEmit, CaptureLimits, CaptureMatch, CaptureOutput,
    CaptureRedaction, CaptureRule, CaptureScope, CertExportAcl, Certificate, CustomCrawler,
    DnsProvider, GlobalSettings, NotificationConfig, ProbeConfig, Route, RouteBackend,
    SecurityHeaderPreset, SlaConfig, SpoofedFallback, Stream, StreamBackend, StreamSlaConfig,
};
use crate::store::ConfigStore;

/// The `health_status` every backend carries in the blob: the value a
/// backend nobody has probed yet holds (see the module doc).
pub const REPLICATED_HEALTH_STATUS: crate::models::HealthStatus =
    crate::models::HealthStatus::Unknown;

/// Version stamped into every canonical blob so a future shape change
/// is detectable instead of silently mis-decoded.
///
/// Raised to 2 by Story 10.1, which adds `capture_rules` to
/// [`CanonicalConfig`]. The struct is `deny_unknown_fields`, so a node
/// still on 1 must refuse a version-2 blob BY VERSION rather than by
/// whichever unknown field its decoder happens to reach first; the
/// tolerant peek in [`decode_canonical`] is what makes that the
/// reported reason.
///
/// Raised to 3 by Story 12.1 (1.11.0, decision D-3), which adds
/// `streams` and `stream_backends` to [`CanonicalConfig`] and
/// `health_check` to [`Backend`]. All three are unknown fields to a
/// 1.10.x decoder, so a 1.10.x node must refuse a 1.11.0 blob by
/// version. The number moves once per release, not once per field:
/// every later 1.11.0 stream field rode 3.
///
/// Raised to 4 by Story 12.13 (1.12.0, owner decision), once for the
/// release: format 4 carries every Phase 2 shape change, the `p2c`
/// variant of `LoadBalancing` first, then the stream fields of Stories
/// 12.13 to 12.15, and `every_1_12_0_shape_rides_format_version_four`
/// records it. Unlike 1.11.2's additions, those fields cannot ride 3
/// behind serde defaults and the schema gate: a control plane rolled
/// back to 1.11.x would send a blob without `transparent` and without
/// the detection read mode, and its 1.12.0 followers would default both
/// and silently switch transparency and detection off. Refused by
/// version, that blob leaves every follower serving what it holds until
/// the control plane is upgraded again.
///
/// What the strict equality costs during a rollout, upgraded followers
/// first and the control plane last: between the first follower's
/// upgrade and the control plane's, the control plane still stamps 2,
/// each upgraded follower refuses that blob semantically, and a
/// semantic refusal aborts the round fleet-wide. Configuration changes
/// therefore do not replicate during that window, while every node keeps
/// serving what it holds. Accepting 2 as "no streams" would remove the
/// window, but a control plane rolled back to 1.10.x would then push
/// "no streams" to every 1.11.0 follower and unbind their listeners
/// fleet-wide; refusing keeps them serving until it is upgraded again.
///
/// This integer names a SHAPE, and nothing about the integer enforces
/// that. Four migrations (56 to 59) changed [`CanonicalConfig`] under
/// this one number, and a test that pins the number would have passed
/// on every one of them. What ties the two together is
/// `the_canonical_shape_digest_matches_the_blob_s_field_set` below:
/// it digests the field-name set of the blob's whole type inventory,
/// so a shape change that leaves this number alone fails there and the
/// decision has to be taken deliberately.
pub const CANONICAL_FORMAT_VERSION: u32 = 4;

fn default_downstream_idle_timeout_s() -> u32 {
    crate::models::DEFAULT_DOWNSTREAM_IDLE_TIMEOUT_S
}

fn default_worker_drain_timeout_s() -> u32 {
    GlobalSettings::DEFAULT_WORKER_DRAIN_TIMEOUT_S
}

fn default_stream_listen_socket_cap() -> u32 {
    GlobalSettings::DEFAULT_STREAM_LISTEN_SOCKET_CAP
}

fn default_stream_transfer_on_upgrade() -> bool {
    GlobalSettings::default().stream_transfer_on_upgrade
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

/// One WAF custom rule in canonical form. The store keeps these as
/// bare tuples; the blob needs a named, strict shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalWafRule {
    /// Operator-chosen rule id (also the primary key).
    pub id: u32,
    /// Human-readable description.
    pub description: String,
    /// Rule category label.
    pub category: String,
    /// Match pattern source.
    pub pattern: String,
    /// Severity 1-5.
    pub severity: u8,
    /// Whether the rule is active.
    pub enabled: bool,
}

/// One traffic-capture rule in canonical form: every field of
/// [`CaptureRule`] EXCEPT `captures_emitted` and `captures_dropped`.
///
/// Those two counters are per process and per node. They say how many
/// captures THIS node has written and dropped, which is exactly the
/// kind of local observation that must not travel: replicating them
/// would have the control plane's own traffic overwrite each
/// follower's counts on every round, and every node in the fleet would
/// report the control plane's numbers back as its own. Leaving them out
/// of the projection means they cannot be reached from the blob at all,
/// the same by-construction argument [`CanonicalGlobalSettings`] makes
/// for node-local settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalCaptureRule {
    /// Stable UUID; primary key of the `capture_rules` table.
    pub id: String,
    /// Operator-facing label.
    pub name: String,
    /// `Route.id` this rule records.
    pub route_id: String,
    /// Whether the rule is currently recording.
    pub enabled: bool,
    /// Which requests the rule considers.
    #[serde(rename = "match")]
    pub match_: CaptureMatch,
    /// Which of those are written out.
    pub emit: CaptureEmit,
    /// How much of each exchange is kept.
    pub capture: CaptureScope,
    /// What stops the rule.
    pub limits: CaptureLimits,
    /// Where captures land.
    pub output: CaptureOutput,
    /// Names redacted on top of the always-redacted set.
    pub redact: CaptureRedaction,
    /// Username of the operator who created the rule.
    pub created_by: String,
    /// Insert timestamp.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Absolute UTC instant after which the rule records nothing.
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

impl From<&CaptureRule> for CanonicalCaptureRule {
    fn from(rule: &CaptureRule) -> Self {
        Self {
            id: rule.id.clone(),
            name: rule.name.clone(),
            route_id: rule.route_id.clone(),
            enabled: rule.enabled,
            match_: rule.match_.clone(),
            emit: rule.emit.clone(),
            capture: rule.capture.clone(),
            limits: rule.limits.clone(),
            output: rule.output.clone(),
            redact: rule.redact.clone(),
            created_by: rule.created_by.clone(),
            created_at: rule.created_at,
            expires_at: rule.expires_at,
        }
    }
}

impl CanonicalCaptureRule {
    /// The storable rule this projection describes, with both counters
    /// at zero.
    ///
    /// Zero is the value for a rule this node has never seen. For one it
    /// already holds, the recipient must keep its own counts, which is
    /// why `ConfigStore::update_capture_rule` does not write them at
    /// all.
    pub fn to_rule(&self) -> CaptureRule {
        CaptureRule {
            id: self.id.clone(),
            name: self.name.clone(),
            route_id: self.route_id.clone(),
            enabled: self.enabled,
            match_: self.match_.clone(),
            emit: self.emit.clone(),
            capture: self.capture.clone(),
            limits: self.limits.clone(),
            output: self.output.clone(),
            redact: self.redact.clone(),
            created_by: self.created_by.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            captures_emitted: 0,
            captures_dropped: 0,
        }
    }
}

/// The fleet-policy subset of [`GlobalSettings`]. Node-local fields
/// (filesystem paths, uids/gids/modes, listener ports, machine
/// secrets) have no field here, so they cannot replicate.
///
/// Node-local by the Epic 9 PRD (Story 9.4 AC #1): every
/// `cert_export_*` field, `management_port` /
/// `management_cert_pem_path` / `management_key_pem_path`,
/// `geoip_db_path` / `asn_db_path` and their auto-update toggles,
/// `upgrade_signing_pubkey_path`, `prometheus_scrape_token`,
/// `bot_hmac_secret_hex`, `trusted_proxies`, `metrics_require_auth`,
/// `log_level`. Additionally, every Story 9.8 `syslog_*` / `otlp_*`
/// log-sink and exporter field is treated as node-local here:
/// collectors and their credentials are per-node infrastructure the
/// PRD predates - Story 9.4 revisits that split if fleet-wide sink
/// policy is wanted. Story 12.8's `proxy_protocol_http`,
/// `proxy_protocol_https` and `proxy_protocol_trusted_cidrs` are
/// node-local for the reason `trusted_proxies` is: a replicated PROXY
/// trust list would let one control-plane compromise make every edge
/// accept forged client addresses. The routing destructure of
/// [`GlobalSettings`] in this module is what enforces the split; this paragraph
/// says why.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalGlobalSettings {
    /// Default health-check interval (s) for new backends.
    pub default_health_check_interval_s: i32,
    /// Certificate expiry warning threshold (days).
    pub cert_warning_days: i32,
    /// Certificate expiry critical threshold (days).
    pub cert_critical_days: i32,
    /// Cap on concurrently configured active probes.
    pub max_active_probes: i32,
    /// Cap on concurrent backend health-check probes.
    pub health_max_concurrent_probes: i32,
    /// Load-test guard: max concurrency.
    pub loadtest_max_concurrency: i32,
    /// Load-test guard: max duration (s).
    pub loadtest_max_duration_s: i32,
    /// Load-test guard: max requests per second.
    pub loadtest_max_rps: i32,
    /// Whether the global IP blocklist is enforced.
    pub ip_blocklist_enabled: bool,
    /// Where the IP blocklist is fetched from, `None` for the built-in
    /// feed (issue #74, 1.11.2).
    ///
    /// Replicated with the enable flag rather than kept per node: the
    /// flag already decides fleet-wide that the list is enforced, and
    /// nodes behind one load balancer must refuse the same addresses, or
    /// a client blocked on one is served by the next. It adds no reach
    /// to the blob: a control plane already makes every follower connect
    /// where it says through the backends, health checks and forward-auth
    /// URLs it replicates, and a follower checks the URL with the API's
    /// rule before applying it ([`Self::validate_ip_blocklist_source`]).
    /// A site whose egress differs serves the list from a mirror every
    /// node reaches. The serde default keeps a 1.11.1 control plane's
    /// blob, which lacks the field, decodable to the built-in feed.
    #[serde(default)]
    pub ip_blocklist_source_url: Option<String>,
    /// The sources fetched beside it (issue #88, 1.12.5). Replicated and
    /// checked on its reasoning. The serde default keeps a 1.12.4 control
    /// plane's blob decodable, to the one source it fetches.
    #[serde(default)]
    pub ip_blocklist_extra_source_urls: Vec<String>,
    /// Seconds between two blocklist fetches by one process (issue #74,
    /// 1.11.2). Replicated and defaulted on the source's reasoning.
    #[serde(default = "default_ip_blocklist_refresh_interval_s")]
    pub ip_blocklist_refresh_interval_s: u32,
    /// Global concurrent-connection cap (0 = unlimited).
    pub max_global_connections: i32,
    /// Adaptive flood-defence trigger (proxy-wide rps, 0 = off).
    pub flood_threshold_rps: i32,
    /// Flood strict admission rate (0 = auto).
    pub flood_strict_rps: u32,
    /// Global slowloris header-read floor (s).
    pub header_timeout_s: u32,
    /// Downstream idle timeout (s), HTTP/1.1 keepalive and HTTP/2.
    ///
    /// The first field of this struct with a serde default, and on
    /// purpose: it joined the blob in 1.9.0 under format version 2,
    /// which 1.8.0 already shipped. Followers are upgraded first, so a
    /// 1.9.0 follower decodes a 1.8.0 control plane's blob, which lacks
    /// the field, and takes the shipped default. The other direction, a
    /// 1.8.0 follower handed this blob, is refused at the handshake by
    /// schema version (migration 62) before any blob is sent. Bumping
    /// the format version instead would have made the 1.9.0 follower
    /// refuse the 1.8.0 blob, which is the order the upgrade runs in.
    #[serde(default = "default_downstream_idle_timeout_s")]
    pub downstream_idle_timeout_s: u32,
    /// WAF auto-ban threshold.
    pub waf_ban_threshold: i32,
    /// WAF auto-ban duration (s).
    pub waf_ban_duration_s: i32,
    /// Operator-defined security-header presets (sorted by name).
    pub custom_security_presets: Vec<SecurityHeaderPreset>,
    /// Access-log retention row cap.
    pub access_log_retention: i64,
    /// Stream access-log retention row cap, Story 12.9. Replicated like
    /// `access_log_retention`, and defaulted on the reasoning
    /// `worker_drain_timeout_s` gives.
    #[serde(default = "default_stream_access_log_retention")]
    pub stream_access_log_retention: i64,
    /// WAF-event retention row cap.
    pub waf_event_retention: i64,
    /// Whether SLA bucket purging runs.
    pub sla_purge_enabled: bool,
    /// SLA bucket retention window (days).
    pub sla_purge_retention_days: i32,
    /// SLA purge schedule label.
    pub sla_purge_schedule: String,
    /// IPs / CIDRs bypassing WAF + rate-limit + auto-ban.
    pub waf_whitelist_ips: Vec<String>,
    /// CIDRs denied at TCP accept time.
    pub connection_deny_cidrs: Vec<String>,
    /// CIDRs allowed at TCP accept time (default-deny when set).
    pub connection_allow_cidrs: Vec<String>,
    /// Per-source-IP TCP connection cap.
    pub connection_limits_per_ip: Option<u32>,
    /// Process-wide ceiling on concurrent WAF body-scan buffers.
    pub waf_body_scan_max_inflight_bytes: u64,
    /// Global spoofed-AI-bot fallback policy.
    pub ai_bot_treat_spoofed_as: SpoofedFallback,
    /// Whether verified-bot headers are injected upstream.
    pub ai_bot_inject_headers: bool,
    /// Password minimum length policy.
    pub password_min_length: u32,
    /// Password complexity-classes policy.
    pub password_require_complexity: bool,
    /// Audit-log retention (days).
    pub audit_log_retention_days: u32,
    /// Global cap on pending bot challenges.
    pub bot_stash_max_entries: u32,
    /// Per-IP-prefix cap on pending bot challenges.
    pub bot_stash_per_prefix_max: u32,
    /// Per-route mirror concurrency cap.
    pub mirror_max_concurrent_per_route: u32,
    /// Global mirror concurrency cap.
    pub mirror_max_concurrent_global: u32,
    /// How long a configuration change or a stop drains established
    /// stream connections and in-flight requests (s), Story 12.2.
    ///
    /// Replicated because it decides when a fleet-wide edit cuts
    /// connections, which must not differ between the nodes serving
    /// it. The serde default is not a version argument (the field joined
    /// in format 3, 1.11.0's version step, no released blob lacks it,
    /// and a node accepts only blobs of its own format): it keeps a blob
    /// shaped before the field existed decodable to the shipped default
    /// rather than to 0, which the API refuses.
    #[serde(default = "default_worker_drain_timeout_s")]
    pub worker_drain_timeout_s: u32,
    /// Per-node cap on stream listening sockets, Story 12.2. Replicated
    /// and defaulted on the same reasoning as `worker_drain_timeout_s`.
    #[serde(default = "default_stream_listen_socket_cap")]
    pub stream_listen_socket_cap: u32,
    /// The node-wide live transfer switch, Story 12.16. Replicated
    /// because whether an upgrade cuts or keeps a stream's connections
    /// must not depend on which node serves them; defaulted on the same
    /// reasoning as `worker_drain_timeout_s`, to the shipped value.
    #[serde(default = "default_stream_transfer_on_upgrade")]
    pub stream_transfer_on_upgrade: bool,
    /// The bound on a transfer's READY (ms), Story 12.16, beside the
    /// switch it qualifies.
    #[serde(default = "default_stream_transfer_timeout_ms")]
    pub stream_transfer_timeout_ms: u32,
}

impl From<&GlobalSettings> for CanonicalGlobalSettings {
    fn from(s: &GlobalSettings) -> Self {
        Self {
            default_health_check_interval_s: s.default_health_check_interval_s,
            cert_warning_days: s.cert_warning_days,
            cert_critical_days: s.cert_critical_days,
            max_active_probes: s.max_active_probes,
            health_max_concurrent_probes: s.health_max_concurrent_probes,
            loadtest_max_concurrency: s.loadtest_max_concurrency,
            loadtest_max_duration_s: s.loadtest_max_duration_s,
            loadtest_max_rps: s.loadtest_max_rps,
            ip_blocklist_enabled: s.ip_blocklist_enabled,
            ip_blocklist_source_url: s.ip_blocklist_source_url.clone(),
            ip_blocklist_extra_source_urls: s.ip_blocklist_extra_source_urls.clone(),
            ip_blocklist_refresh_interval_s: s.ip_blocklist_refresh_interval_s,
            max_global_connections: s.max_global_connections,
            flood_threshold_rps: s.flood_threshold_rps,
            flood_strict_rps: s.flood_strict_rps,
            header_timeout_s: s.header_timeout_s,
            downstream_idle_timeout_s: s.downstream_idle_timeout_s,
            waf_ban_threshold: s.waf_ban_threshold,
            waf_ban_duration_s: s.waf_ban_duration_s,
            custom_security_presets: s.custom_security_presets.clone(),
            access_log_retention: s.access_log_retention,
            stream_access_log_retention: s.stream_access_log_retention,
            waf_event_retention: s.waf_event_retention,
            sla_purge_enabled: s.sla_purge_enabled,
            sla_purge_retention_days: s.sla_purge_retention_days,
            sla_purge_schedule: s.sla_purge_schedule.clone(),
            waf_whitelist_ips: s.waf_whitelist_ips.clone(),
            connection_deny_cidrs: s.connection_deny_cidrs.clone(),
            connection_allow_cidrs: s.connection_allow_cidrs.clone(),
            connection_limits_per_ip: s.connection_limits_per_ip,
            waf_body_scan_max_inflight_bytes: s.waf_body_scan_max_inflight_bytes,
            ai_bot_treat_spoofed_as: s.ai_bot_treat_spoofed_as,
            ai_bot_inject_headers: s.ai_bot_inject_headers,
            password_min_length: s.password_min_length,
            password_require_complexity: s.password_require_complexity,
            audit_log_retention_days: s.audit_log_retention_days,
            bot_stash_max_entries: s.bot_stash_max_entries,
            bot_stash_per_prefix_max: s.bot_stash_per_prefix_max,
            mirror_max_concurrent_per_route: s.mirror_max_concurrent_per_route,
            mirror_max_concurrent_global: s.mirror_max_concurrent_global,
            worker_drain_timeout_s: s.worker_drain_timeout_s,
            stream_listen_socket_cap: s.stream_listen_socket_cap,
            stream_transfer_on_upgrade: s.stream_transfer_on_upgrade,
            stream_transfer_timeout_ms: s.stream_transfer_timeout_ms,
        }
    }
}

impl CanonicalGlobalSettings {
    /// Copy the fleet-policy fields onto a live [`GlobalSettings`],
    /// leaving every node-local field untouched (Story 9.4 AC #1).
    ///
    /// The exact inverse of `From<&GlobalSettings>` above: a field
    /// added to one and forgotten in the other fails to compile there,
    /// and the `every_global_setting_is_explicitly_routed` test keeps
    /// the split itself honest. Returns whether anything changed, which
    /// is what [`crate::store::ReplicaOutcome::global_fields_changed`]
    /// reports.
    pub fn apply_to(&self, settings: &mut GlobalSettings) -> bool {
        let before = CanonicalGlobalSettings::from(&*settings);
        settings.default_health_check_interval_s = self.default_health_check_interval_s;
        settings.cert_warning_days = self.cert_warning_days;
        settings.cert_critical_days = self.cert_critical_days;
        settings.max_active_probes = self.max_active_probes;
        settings.health_max_concurrent_probes = self.health_max_concurrent_probes;
        settings.loadtest_max_concurrency = self.loadtest_max_concurrency;
        settings.loadtest_max_duration_s = self.loadtest_max_duration_s;
        settings.loadtest_max_rps = self.loadtest_max_rps;
        settings.ip_blocklist_enabled = self.ip_blocklist_enabled;
        settings.ip_blocklist_source_url = self.ip_blocklist_source_url.clone();
        settings.ip_blocklist_extra_source_urls = self.ip_blocklist_extra_source_urls.clone();
        settings.ip_blocklist_refresh_interval_s = self.ip_blocklist_refresh_interval_s;
        settings.max_global_connections = self.max_global_connections;
        settings.flood_threshold_rps = self.flood_threshold_rps;
        settings.flood_strict_rps = self.flood_strict_rps;
        settings.header_timeout_s = self.header_timeout_s;
        settings.downstream_idle_timeout_s = self.downstream_idle_timeout_s;
        settings.waf_ban_threshold = self.waf_ban_threshold;
        settings.waf_ban_duration_s = self.waf_ban_duration_s;
        settings.custom_security_presets = self.custom_security_presets.clone();
        settings.access_log_retention = self.access_log_retention;
        settings.stream_access_log_retention = self.stream_access_log_retention;
        settings.waf_event_retention = self.waf_event_retention;
        settings.sla_purge_enabled = self.sla_purge_enabled;
        settings.sla_purge_retention_days = self.sla_purge_retention_days;
        settings.sla_purge_schedule = self.sla_purge_schedule.clone();
        settings.waf_whitelist_ips = self.waf_whitelist_ips.clone();
        settings.connection_deny_cidrs = self.connection_deny_cidrs.clone();
        settings.connection_allow_cidrs = self.connection_allow_cidrs.clone();
        settings.connection_limits_per_ip = self.connection_limits_per_ip;
        settings.waf_body_scan_max_inflight_bytes = self.waf_body_scan_max_inflight_bytes;
        settings.ai_bot_treat_spoofed_as = self.ai_bot_treat_spoofed_as;
        settings.ai_bot_inject_headers = self.ai_bot_inject_headers;
        settings.password_min_length = self.password_min_length;
        settings.password_require_complexity = self.password_require_complexity;
        settings.audit_log_retention_days = self.audit_log_retention_days;
        settings.bot_stash_max_entries = self.bot_stash_max_entries;
        settings.bot_stash_per_prefix_max = self.bot_stash_per_prefix_max;
        settings.mirror_max_concurrent_per_route = self.mirror_max_concurrent_per_route;
        settings.mirror_max_concurrent_global = self.mirror_max_concurrent_global;
        settings.worker_drain_timeout_s = self.worker_drain_timeout_s;
        settings.stream_listen_socket_cap = self.stream_listen_socket_cap;
        settings.stream_transfer_on_upgrade = self.stream_transfer_on_upgrade;
        settings.stream_transfer_timeout_ms = self.stream_transfer_timeout_ms;
        before != *self
    }

    /// Every address list this projection carries, each paired with its
    /// field name: the replicated subset of
    /// [`GlobalSettings::cidr_lists`].
    ///
    /// `ConfigStore::prepare_replica` refuses a blob whose lists do not
    /// validate, so this is the list of settings a control plane cannot
    /// widen by shipping something the parser will silently drop
    /// (backlog #88). The `every_replicated_cidr_setting_is_validated`
    /// test ties it to `GlobalSettings::cidr_lists`, so a new address
    /// setting that reaches the blob cannot skip the refusal.
    pub fn cidr_lists(&self) -> [(&'static str, &[String]); 3] {
        [
            ("waf_whitelist_ips", &self.waf_whitelist_ips),
            ("connection_deny_cidrs", &self.connection_deny_cidrs),
            ("connection_allow_cidrs", &self.connection_allow_cidrs),
        ]
    }

    /// Refuse the first malformed entry in any replicated address list.
    ///
    /// # Errors
    ///
    /// Returns the operator-facing reason, naming the setting.
    pub fn validate_cidr_lists(&self) -> std::result::Result<(), String> {
        for (field, entries) in self.cidr_lists() {
            crate::connection_filter::validate_cidr_list(entries, field)?;
        }
        Ok(())
    }

    /// Refuse an IP blocklist source or refresh interval the management
    /// API would refuse: every follower fetches the source, so a blob is
    /// held to the rule a dashboard write is, not trusted to have been
    /// written through one.
    ///
    /// # Errors
    ///
    /// Returns the operator-facing reason, naming the setting.
    pub fn validate_ip_blocklist_source(&self) -> std::result::Result<(), String> {
        use crate::validation::settings::bounds::{
            IP_BLOCKLIST_REFRESH_INTERVAL_S_MAX, IP_BLOCKLIST_REFRESH_INTERVAL_S_MIN,
        };
        if let Some(source) = self
            .ip_blocklist_source_url
            .as_deref()
            .map(str::trim)
            .filter(|source| !source.is_empty())
        {
            crate::validation::settings::validate_ip_blocklist_source_url(source)?;
        }
        crate::validation::settings::validate_ip_blocklist_extra_source_urls(
            &self.ip_blocklist_extra_source_urls,
        )?;
        let interval = IP_BLOCKLIST_REFRESH_INTERVAL_S_MIN..=IP_BLOCKLIST_REFRESH_INTERVAL_S_MAX;
        if !interval.contains(&self.ip_blocklist_refresh_interval_s) {
            return Err(format!(
                "ip_blocklist_refresh_interval_s must be in {}..={}",
                interval.start(),
                interval.end()
            ));
        }
        Ok(())
    }
}

/// The [`GlobalSettings`] fields that never replicate, by the name the
/// settings document gives them, sorted: every key of that document
/// [`CanonicalGlobalSettings`] does not carry.
///
/// Read off the two serialised shapes rather than listed, so the
/// answer is the split the replication actually applies. A field moved
/// to either side moves here with it, and a list a caller publishes
/// from this cannot fall behind the blob.
///
/// # Examples
///
/// ```
/// let node_local = lorica_config::canonical::node_local_setting_fields();
/// assert!(node_local.iter().any(|field| field == "log_level"));
/// assert!(!node_local.iter().any(|field| field == "waf_ban_threshold"));
/// ```
pub fn node_local_setting_fields() -> Vec<String> {
    let settings = GlobalSettings::default();
    let replicated = serialised_field_names(&CanonicalGlobalSettings::from(&settings));
    let mut node_local: Vec<String> = serialised_field_names(&settings)
        .into_iter()
        .filter(|field| !replicated.contains(field))
        .collect();
    node_local.sort_unstable();
    node_local
}

/// The top-level keys `value` serialises to, or none for a value that
/// is not a JSON object.
fn serialised_field_names<T: Serialize>(value: &T) -> Vec<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::Object(fields)) => fields.into_iter().map(|(name, _)| name).collect(),
        _ => Vec::new(),
    }
}

/// The canonical, byte-stable snapshot of everything the cluster
/// replicates. Users and user preferences are deliberately absent
/// (follower-local per the Epic 9 PRD), as are load tests, sessions,
/// and all telemetry tables.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalConfig {
    /// [`CANONICAL_FORMAT_VERSION`] at encode time.
    pub version: u32,
    /// Fleet-policy settings subset.
    pub global: CanonicalGlobalSettings,
    /// Routes, sorted canonically.
    pub routes: Vec<Route>,
    /// Backends, sorted canonically.
    pub backends: Vec<Backend>,
    /// Route-to-backend links, sorted canonically.
    pub route_backends: Vec<RouteBackend>,
    /// Certificates; `key_pem` carries the private key's
    /// `sha256:<hex>` digest, never the key (see module doc).
    pub certificates: Vec<Certificate>,
    /// Notification channels; `config` carries the payload's
    /// `sha256:<hex>` digest, never the secret-bearing JSON.
    pub notification_configs: Vec<NotificationConfig>,
    /// DNS providers; `config` carries the payload's `sha256:<hex>`
    /// digest, never the zone-credential JSON.
    pub dns_providers: Vec<DnsProvider>,
    /// Operator WAF custom rules.
    pub waf_custom_rules: Vec<CanonicalWafRule>,
    /// Disabled built-in WAF rule ids, ascending.
    pub waf_disabled_rules: Vec<u32>,
    /// Certificate filesystem-export ACL patterns. The export
    /// DIRECTORY and ownership stay node-local; the pattern policy of
    /// which hostnames may be exported is fleet policy.
    pub cert_export_acls: Vec<CertExportAcl>,
    /// Operator-defined AI crawler entries (keyed on unique `name`).
    pub ai_crawlers_custom: Vec<CustomCrawler>,
    /// Active-probe definitions.
    pub probe_configs: Vec<ProbeConfig>,
    /// SLA target definitions.
    pub sla_configs: Vec<SlaConfig>,
    /// Traffic-capture rules, without their per-node counters.
    pub capture_rules: Vec<CanonicalCaptureRule>,
    /// Automation environments (Story 10.4), cut per recipient with
    /// the route each one owns. A follower serving that route needs
    /// the row so its dashboard shows the badge with the environment
    /// name and the expiry, and refuses the in-place edit the next
    /// pipeline `PUT` would overwrite.
    pub automation_environments: Vec<AutomationEnvironment>,
    /// Layer-4 streams (Story 12.1), cut per recipient by their
    /// `node_selector` whatever their `enabled` value: a disabled
    /// stream is held and bound nowhere, and enabling it must not need
    /// the payload to change shape.
    pub streams: Vec<Stream>,
    /// Stream-to-backend links, cut with their stream.
    pub stream_backends: Vec<StreamBackend>,
    /// Stream SLA targets (Story 12.9), cut with their stream: a
    /// follower judges the streams it serves against the target the
    /// control plane holds, and a row for a stream it does not hold
    /// would have nothing to cascade from. Defaulted to none, so a
    /// 1.11.0 blob encoded before the field existed still decodes.
    #[serde(default)]
    pub stream_sla_configs: Vec<StreamSlaConfig>,
}

/// Recursively rewrite every JSON object with its keys in sorted
/// order. Rebuilding entry-by-entry (instead of relying on the
/// backing map type) stays deterministic whether `serde_json::Map` is
/// the default `BTreeMap` or the `preserve_order` `IndexMap`.
fn sort_object_keys(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(String, serde_json::Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut sorted = serde_json::Map::new();
            for (key, inner) in entries {
                sorted.insert(key, sort_object_keys(inner));
            }
            serde_json::Value::Object(sorted)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(sort_object_keys).collect())
        }
        other => other,
    }
}

/// Lowercase-hex SHA-256 of `bytes`. Shared with the replica apply so
/// the blob-integrity check and the encoder cannot drift apart.
///
/// Public so a caller that already holds the output of
/// [`canonical_bytes`] can hash it directly: [`canonical_hash`] re-runs
/// the whole encoder, which walks every replicated table and serialises
/// it a second time.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    digest
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

/// `sha256:<hex>` stand-in for a secret in the canonical blob:
/// byte-stable, moves when the secret changes, discloses nothing.
/// The replica apply re-computes it over the key it already holds to
/// decide whether the blob describes that same key (Story 9.4 D3).
///
/// Public because it is the format the CONFIGURATION channel and the
/// certificate-distribution channel must agree on byte for byte. Four
/// hand-rolled copies of it across three crates would mean a silent
/// drift refusing every key with a message that looks like a transport
/// fault.
pub fn secret_digest(secret: &str) -> String {
    format!("sha256:{}", sha256_hex(secret.as_bytes()))
}

/// Digest a private key by its MATERIAL rather than by its PEM text.
///
/// [`secret_digest`] hashes the string it is given, which is right for an
/// opaque secret that travels with its own digest. It is wrong for a key
/// two different writers hold: the control plane announces a digest over
/// its copy of the PEM and a follower compares it against the copy the key
/// channel wrote, so a trailing newline or a CRLF line ending on either
/// side made the same key look like a different one and the replica apply
/// dropped a working private key (backlog #60).
///
/// Every PEM block in the input is base64-decoded and the DER bytes are
/// digested in order, so line wrapping, line endings and surrounding text
/// stop mattering. Anything that does not parse as PEM (an empty string, a
/// value already replaced by a digest) falls back to [`secret_digest`], so
/// no caller has to special-case it.
pub fn key_material_digest(key_pem: &str) -> String {
    match pem_blocks_der(key_pem) {
        Some(der) => format!("sha256:{}", sha256_hex(&der)),
        None => secret_digest(key_pem),
    }
}

/// The DER bytes of every PEM block in `text`, concatenated in order, or
/// `None` when the text holds no decodable block.
fn pem_blocks_der(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;

    let mut der = Vec::new();
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN ") {
        let after_begin = begin
            + rest[begin..]
                .find("-----\n")
                .or_else(|| rest[begin..].find("-----\r\n"))?
            + "-----".len();
        let end = rest[after_begin..].find("-----END ")? + after_begin;
        let body: String = rest[after_begin..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(body)
            .ok()?;
        der.extend_from_slice(&decoded);
        let close = rest[end..]
            .find("-----\n")
            .map(|o| end + o + "-----\n".len());
        rest = match close {
            Some(next) => &rest[next..],
            None => "",
        };
    }
    if der.is_empty() {
        None
    } else {
        Some(der)
    }
}

/// Sort a collection by the canonical (key-sorted) JSON form of each
/// element - a total order that needs no per-type key knowledge and
/// cannot tie two logically distinct elements. The key must be the
/// canonical form, not the raw serialisation: a raw `HashMap` field
/// would make the same entity produce different sort keys per
/// process. Serialisation of these plain data models cannot fail (no
/// non-string map keys, no NaN floats); the empty-string fallback
/// keeps the sort total even if it ever did, at the cost of grouping
/// unencodable elements first.
fn sort_by_canonical_repr<T: Serialize>(items: &mut [T]) {
    items.sort_by_cached_key(|item| {
        serde_json::to_value(item)
            .map(|v| sort_object_keys(v).to_string())
            .unwrap_or_default()
    });
}

/// Assemble the canonical snapshot from a store, sorted and ready to
/// encode.
pub fn canonical_config(store: &ConfigStore) -> Result<CanonicalConfig> {
    let settings = store.get_global_settings()?;
    let mut global = CanonicalGlobalSettings::from(&settings);
    sort_by_canonical_repr(&mut global.custom_security_presets);

    let mut cfg = CanonicalConfig {
        version: CANONICAL_FORMAT_VERSION,
        global,
        routes: store.list_routes()?,
        backends: store.list_backends()?,
        route_backends: store.list_route_backends()?,
        certificates: store.list_certificates()?,
        notification_configs: store.list_notification_configs()?,
        dns_providers: store.list_dns_providers()?,
        waf_custom_rules: store
            .load_waf_custom_rules()?
            .into_iter()
            .map(
                |(id, description, category, pattern, severity, enabled)| CanonicalWafRule {
                    id,
                    description,
                    category,
                    pattern,
                    severity,
                    enabled,
                },
            )
            .collect(),
        waf_disabled_rules: store.load_waf_disabled_rules()?,
        cert_export_acls: store.list_cert_export_acls()?,
        ai_crawlers_custom: store.list_custom_crawlers()?,
        probe_configs: store.list_probe_configs()?,
        sla_configs: store.list_sla_configs()?,
        capture_rules: store
            .list_capture_rules()?
            .iter()
            .map(CanonicalCaptureRule::from)
            .collect(),
        automation_environments: store.list_automation_environments()?,
        streams: store.list_streams()?,
        stream_backends: store.list_stream_backends()?,
        stream_sla_configs: store.list_stream_sla_configs()?,
    };

    // Replace secret material with digests BEFORE sorting so the
    // sort keys are computed on the bytes actually encoded.
    for cert in &mut cfg.certificates {
        // By material, not by text: the follower comparing this digest
        // holds a copy written by the key channel, not this byte string
        // (backlog #60).
        cert.key_pem = key_material_digest(&cert.key_pem);
    }
    for notification in &mut cfg.notification_configs {
        notification.config = secret_digest(&notification.config);
    }
    for provider in &mut cfg.dns_providers {
        provider.config = secret_digest(&provider.config);
    }
    for backend in &mut cfg.backends {
        backend.health_status = REPLICATED_HEALTH_STATUS;
    }

    sort_by_canonical_repr(&mut cfg.routes);
    sort_by_canonical_repr(&mut cfg.backends);
    sort_by_canonical_repr(&mut cfg.route_backends);
    sort_by_canonical_repr(&mut cfg.certificates);
    sort_by_canonical_repr(&mut cfg.notification_configs);
    sort_by_canonical_repr(&mut cfg.dns_providers);
    sort_by_canonical_repr(&mut cfg.waf_custom_rules);
    cfg.waf_disabled_rules.sort_unstable();
    sort_by_canonical_repr(&mut cfg.cert_export_acls);
    sort_by_canonical_repr(&mut cfg.ai_crawlers_custom);
    sort_by_canonical_repr(&mut cfg.probe_configs);
    sort_by_canonical_repr(&mut cfg.sla_configs);
    sort_by_canonical_repr(&mut cfg.capture_rules);
    sort_by_canonical_repr(&mut cfg.automation_environments);
    sort_by_canonical_repr(&mut cfg.streams);
    sort_by_canonical_repr(&mut cfg.stream_backends);
    sort_by_canonical_repr(&mut cfg.stream_sla_configs);

    Ok(cfg)
}

/// Encode the store's current configuration to canonical bytes.
pub fn canonical_bytes(store: &ConfigStore) -> Result<Vec<u8>> {
    encode_canonical(&canonical_config(store)?)
}

/// Encode a configuration that is already in hand.
///
/// Split out of [`canonical_bytes`] because a control plane building
/// one payload per recipient reads the store once and encodes N times
/// (Story 10.0).
pub fn encode_canonical(cfg: &CanonicalConfig) -> Result<Vec<u8>> {
    let value = serde_json::to_value(cfg)
        .map_err(|e| ConfigError::Validation(format!("canonical encode failed: {e}")))?;
    serde_json::to_vec(&sort_object_keys(value))
        .map_err(|e| ConfigError::Validation(format!("canonical encode failed: {e}")))
}

/// Which node id each `node_selector` name resolves to, resolved once
/// per round against `cluster_nodes`.
///
/// A name is not an identity: `cluster_nodes.name` is chosen by the
/// joining node and carries no UNIQUE constraint, so a name matching no
/// row or more than one resolves to nothing and targets nobody. Story
/// 9.5 decision D3 reached the same conclusion for certificate
/// distribution; Story 10.0 applies it to the configuration payload.
#[derive(Debug, Default, Clone)]
pub struct SelectorResolution {
    by_name: std::collections::HashMap<String, Option<String>>,
}

impl SelectorResolution {
    /// Build from `(name, node_id)` rows. A name seen twice resolves to
    /// `None` for both.
    pub fn from_rows<I>(rows: I) -> Self
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut by_name: std::collections::HashMap<String, Option<String>> =
            std::collections::HashMap::new();
        for (name, node_id) in rows {
            by_name
                .entry(name)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(node_id));
        }
        Self { by_name }
    }

    /// Whether a route carrying `selector` is served by `node_id`.
    /// An empty selector is fleet-wide.
    pub fn targets(&self, selector: &[String], node_id: &str) -> bool {
        if selector.is_empty() {
            return true;
        }
        selector
            .iter()
            .any(|name| self.by_name.get(name).and_then(|id| id.as_deref()) == Some(node_id))
    }

    /// Selector entries that name nobody, for the caller to log or
    /// refuse. An entry here is either a typo or a name shared by two
    /// rows, and both are configuration errors rather than a silent
    /// omission at replication time (Story 10.0 AC #2).
    pub fn unresolvable<'a>(&self, selector: &'a [String]) -> Vec<&'a str> {
        selector
            .iter()
            .filter(|name| self.by_name.get(*name).and_then(|id| id.as_ref()).is_none())
            .map(String::as_str)
            .collect()
    }
}

/// The subset of `cfg` that `node_id` is entitled to receive.
///
/// The recipient used to be handed the whole fleet's configuration and
/// filter it on arrival, which scoped serving and not disclosure: a
/// compromised edge held every other node's upstream addresses, IP
/// lists, mTLS configuration and Basic-auth hashes. This does the
/// filtering on the control plane instead (Story 10.0, backlog #56).
///
/// Restricted: routes the node serves, the links of those routes, the
/// backends those links reference, the certificates those routes bind
/// (and those its streams name, below), and the capture rules attached
/// to those routes. Left fleet-wide:
/// global policy, WAF rules and disabled ids, export ACL patterns, AI
/// crawler entries, probe and SLA definitions, notification channels
/// and DNS providers. Those are fleet policy or carry digests only, and
/// a node that cannot see them cannot tell whether it is behind.
///
/// Capture rules are cut WITH their route (Story 10.1). A rule names a
/// route id and carries its match predicates: source CIDRs, paths,
/// header names and values. Sending every node the fleet's rules would
/// reopen exactly the disclosure Story 10.0 closed, one story after
/// closing it.
///
/// Automation environments are cut the same way (Story 10.4): the row
/// names its route and carries the owner principal and the labels,
/// which a node not serving the route has no reason to hold.
///
/// Streams are cut by their own `node_selector` with the route
/// predicate, enabled or not (Story 12.1, D-8: only the bind reads
/// `enabled`), their links and their SLA targets (Story 12.9) travel
/// with them, and the backends are the
/// union of what the kept routes and the kept streams reference: a
/// route's links and every backend its rules, splits and mirror name
/// (`Route::backend_references`). A node serving only a stream would
/// otherwise receive the stream and none of its backends, and a node
/// serving a canary route none of its canary pool; the apply would
/// delete them. The
/// certificates are likewise the union of the kept routes' and the
/// certificates the kept streams name (`Stream::certificate_references`,
/// the same list that entitles a node to their keys, Story 12.4
/// Resolved 2): without their rows a terminating stream binds and
/// refuses every handshake.
pub fn restrict_for_recipient(
    cfg: &CanonicalConfig,
    node_id: &str,
    resolution: &SelectorResolution,
) -> CanonicalConfig {
    let routes: Vec<Route> = cfg
        .routes
        .iter()
        .filter(|r| resolution.targets(&r.node_selector, node_id))
        .cloned()
        .collect();
    let kept: std::collections::HashSet<&str> = routes.iter().map(|r| r.id.as_str()).collect();

    let route_backends: Vec<RouteBackend> = cfg
        .route_backends
        .iter()
        .filter(|rb| kept.contains(rb.route_id.as_str()))
        .cloned()
        .collect();
    let streams: Vec<Stream> = cfg
        .streams
        .iter()
        .filter(|s| resolution.targets(&s.node_selector, node_id))
        .cloned()
        .collect();
    let kept_streams: std::collections::HashSet<&str> =
        streams.iter().map(|s| s.id.as_str()).collect();
    let stream_backends: Vec<StreamBackend> = cfg
        .stream_backends
        .iter()
        .filter(|sb| kept_streams.contains(sb.stream_id.as_str()))
        .cloned()
        .collect();
    let stream_sla_configs: Vec<StreamSlaConfig> = cfg
        .stream_sla_configs
        .iter()
        .filter(|sla| kept_streams.contains(sla.stream_id.as_str()))
        .cloned()
        .collect();

    let backend_ids: std::collections::HashSet<&str> = route_backends
        .iter()
        .map(|rb| rb.backend_id.as_str())
        .chain(routes.iter().flat_map(Route::backend_references))
        .chain(stream_backends.iter().map(|sb| sb.backend_id.as_str()))
        .collect();
    let backends: Vec<Backend> = cfg
        .backends
        .iter()
        .filter(|b| backend_ids.contains(b.id.as_str()))
        .cloned()
        .collect();
    let cert_ids: std::collections::HashSet<&str> = routes
        .iter()
        .filter_map(|r| r.certificate_id.as_deref())
        .chain(streams.iter().flat_map(Stream::certificate_references))
        .collect();
    let certificates: Vec<Certificate> = cfg
        .certificates
        .iter()
        .filter(|c| cert_ids.contains(c.id.as_str()))
        .cloned()
        .collect();

    let capture_rules: Vec<CanonicalCaptureRule> = cfg
        .capture_rules
        .iter()
        .filter(|rule| kept.contains(rule.route_id.as_str()))
        .cloned()
        .collect();
    let automation_environments: Vec<AutomationEnvironment> = cfg
        .automation_environments
        .iter()
        .filter(|environment| kept.contains(environment.route_id.as_str()))
        .cloned()
        .collect();

    // Every fleet-wide field is listed rather than filled from
    // `..cfg.clone()`: the struct update syntax clones the WHOLE
    // source first, every large table included, and then drops the ones
    // the literal above already replaced. At 50 nodes that is 50
    // pointless deep clones of the fleet's routes, backends, links,
    // certificates, capture rules, environments and streams per round. The cost
    // of spelling the fleet-wide half out is that a new field must be
    // added here; that is the right place to be asked "is this one
    // fleet-wide or is it cut with the route?".
    CanonicalConfig {
        version: cfg.version,
        global: cfg.global.clone(),
        routes,
        backends,
        route_backends,
        certificates,
        notification_configs: cfg.notification_configs.clone(),
        dns_providers: cfg.dns_providers.clone(),
        waf_custom_rules: cfg.waf_custom_rules.clone(),
        waf_disabled_rules: cfg.waf_disabled_rules.clone(),
        cert_export_acls: cfg.cert_export_acls.clone(),
        ai_crawlers_custom: cfg.ai_crawlers_custom.clone(),
        probe_configs: cfg.probe_configs.clone(),
        sla_configs: cfg.sla_configs.clone(),
        capture_rules,
        automation_environments,
        streams,
        stream_backends,
        stream_sla_configs,
    }
}

/// The identity of what the fleet replicates: the canonical blob's
/// hash folded together with the `(name, node_id)` roster rows the
/// per-recipient cuts are resolved against.
///
/// # Why the roster is part of the fleet's identity
///
/// Since Story 10.0 a recipient's payload is a function of two
/// sources, not one: the canonical configuration AND the roster that
/// turns a `node_selector` name into a node id. The generation is a
/// counter over changes to the first. Left at that, a roster change
/// (a node enrolling under a name a route already selects) would move
/// every cut without moving the generation, and two processes reading
/// the store at different moments would compute two different payloads
/// for one generation: the node holds the cut it was sent, a restarted
/// control plane expects the cut it recomputes. That is a drift alert
/// for a fleet that never drifted.
///
/// Folding the roster into the hash the reload path compares makes a
/// roster change a configuration change, so the generation advances
/// with it and the source can no longer move underneath one.
///
/// The rows are sorted before hashing, so the value does not depend on
/// the order the store happened to return them in.
pub fn fleet_identity_hash(blob_hash: &str, node_rows: &[(String, String)]) -> String {
    let mut rows: Vec<&(String, String)> = node_rows.iter().collect();
    rows.sort();
    let mut material = String::with_capacity(blob_hash.len() + rows.len() * 64);
    material.push_str(blob_hash);
    for (name, node_id) in rows {
        // A separator that cannot occur in either half, so
        // ("ab", "c") and ("a", "bc") cannot hash alike.
        material.push('\u{1f}');
        material.push_str(name);
        material.push('\u{1e}');
        material.push_str(node_id);
    }
    sha256_hex(material.as_bytes())
}

/// SHA-256 of [`canonical_bytes`], lowercase hex. The value compared
/// for drift detection across the fleet.
pub fn canonical_hash(store: &ConfigStore) -> Result<String> {
    let bytes = canonical_bytes(store)?;
    Ok(sha256_hex(&bytes))
}

/// Tolerant single-field peek so a version mismatch is reported AS a
/// version mismatch, not as whichever unknown field the strict
/// decoder trips on first.
#[derive(Deserialize)]
struct VersionPeek {
    #[serde(default)]
    version: u32,
}

/// Strict decode of a replicated blob (Story 9.1 AC #12). A follower
/// on schema N-1 receiving a blob from schema N fails loudly here
/// instead of silently discarding unknown fields and reporting
/// "applied ok" - including for a new security-relevant setting.
///
/// The version is checked FIRST via a tolerant peek: under
/// `deny_unknown_fields` a newer blob would otherwise fail on its
/// first unknown field and the version stamp could never act as the
/// gate it exists to be. Decode errors report position only (line /
/// column), never the offending value: serde's `invalid type`
/// rendering embeds the raw value, and mis-typed fields in this blob
/// can neighbour secret digests and PEM bodies.
pub fn decode_canonical(bytes: &[u8]) -> Result<CanonicalConfig> {
    let peek: VersionPeek = serde_json::from_slice(bytes).map_err(|e| {
        ConfigError::Validation(format!(
            "canonical decode failed: not a JSON object (line {} column {})",
            e.line(),
            e.column()
        ))
    })?;
    if peek.version != CANONICAL_FORMAT_VERSION {
        return Err(ConfigError::Validation(format!(
            "canonical format version {} is not supported (this node supports {})",
            peek.version, CANONICAL_FORMAT_VERSION
        )));
    }
    let mut config: CanonicalConfig = serde_json::from_slice(bytes).map_err(|e| {
        ConfigError::Validation(format!(
            "canonical decode failed at line {} column {}",
            e.line(),
            e.column()
        ))
    })?;
    // A blob without `udp` on a UDP stream reads the UDP defaults, as an
    // import does; one carrying them is untouched.
    for stream in &mut config.streams {
        stream.fill_protocol_defaults();
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use chrono::{DateTime, Utc};

    use super::*;
    use crate::models::{
        CaptureEmit, CaptureLimits, CaptureMatch, CaptureOutput, CaptureRedaction, CaptureScope,
        CertificateMode, EnvironmentOwner, HealthStatus, LifecycleState, LoadBalancing, ManagedBy,
        NotificationChannel, OwnerKind, PathRule, StatusMatch, WafMode,
    };

    /// Fixed timestamp so the same logical entity inserted into two
    /// stores serialises to identical bytes.
    fn fixed_now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .expect("test setup: valid timestamp")
            .with_timezone(&Utc)
    }

    fn make_route(id: &str, hostname: &str) -> Route {
        let now = fixed_now();
        let mut proxy_headers = HashMap::new();
        proxy_headers.insert("X-Alpha".to_string(), "1".to_string());
        proxy_headers.insert("X-Beta".to_string(), "2".to_string());
        proxy_headers.insert("X-Gamma".to_string(), "3".to_string());
        let mut response_headers = HashMap::new();
        response_headers.insert("X-Frame-Options".to_string(), "DENY".to_string());
        response_headers.insert("X-Zulu".to_string(), "z".to_string());
        let mut rule_headers = HashMap::new();
        rule_headers.insert("Cache-Control".to_string(), "no-store".to_string());
        rule_headers.insert("X-Rule".to_string(), "on".to_string());
        Route {
            id: id.to_string(),
            hostname: hostname.to_string(),
            path_prefix: "/".into(),
            certificate_id: None,
            load_balancing: LoadBalancing::RoundRobin,
            waf_enabled: false,
            waf_mode: WafMode::Detection,
            enabled: true,
            force_https: false,
            redirect_hostname: None,
            redirect_to: None,
            hostname_aliases: Vec::new(),
            proxy_headers,
            response_headers,
            security_headers: "moderate".to_string(),
            connect_timeout_s: 5,
            read_timeout_s: 60,
            send_timeout_s: 60,
            strip_path_prefix: None,
            add_path_prefix: None,
            path_rewrite_pattern: None,
            path_rewrite_replacement: None,
            access_log_enabled: true,
            proxy_headers_remove: Vec::new(),
            response_headers_remove: Vec::new(),
            max_request_body_bytes: None,
            waf_body_scan_max_bytes: None,
            websocket_enabled: true,
            rate_limit_rps: None,
            rate_limit_burst: None,
            ip_allowlist: Vec::new(),
            ip_denylist: Vec::new(),
            cors_allowed_origins: Vec::new(),
            cors_allowed_methods: Vec::new(),
            cors_max_age_s: None,
            compression_enabled: false,
            compression_encodings: crate::models::default_compression_encodings(),
            compression_gzip_level: crate::models::DEFAULT_COMPRESSION_LEVEL,
            compression_brotli_level: crate::models::DEFAULT_COMPRESSION_LEVEL,
            compression_zstd_level: crate::models::DEFAULT_COMPRESSION_LEVEL,
            retry_attempts: None,
            cache_enabled: false,
            cache_ttl_s: 300,
            cache_max_bytes: 52_428_800,
            max_connections: None,
            slowloris_threshold_ms: 5000,
            auto_ban_threshold: None,
            auto_ban_duration_s: 3600,
            path_rules: vec![PathRule {
                path: "/api".into(),
                response_headers: Some(rule_headers),
                ..PathRule::default()
            }],
            return_status: None,
            sticky_session: false,
            basic_auth_username: None,
            basic_auth_password_hash: None,
            stale_while_revalidate_s: 10,
            stale_if_error_s: 60,
            retry_on_methods: vec![],
            maintenance_mode: false,
            error_page_html: None,
            cache_vary_headers: vec![],
            header_rules: vec![],
            traffic_splits: vec![],
            forward_auth: None,
            mirror: None,
            response_rewrite: None,
            mtls: None,
            rate_limit: None,
            geoip: None,
            bot_protection: None,
            group_name: String::new(),
            node_selector: Vec::new(),
            ai_bot_policy: None,
            ai_bot_spoofed_fallback: None,
            serve_robots_txt: false,
            case_insensitive_paths: false,
            managed_by: None,
            created_at: now,
            updated_at: now,
        }
    }

    // -----------------------------------------------------------------
    // Story 10.0: per-recipient payloads
    // -----------------------------------------------------------------

    fn resolution() -> SelectorResolution {
        SelectorResolution::from_rows([
            ("edge-a".to_string(), "id-a".to_string()),
            ("edge-b".to_string(), "id-b".to_string()),
            // Two rows have carried this name. A name is not an
            // identity: it is chosen by the joining node and carries no
            // UNIQUE constraint.
            ("twin".to_string(), "id-c".to_string()),
            ("twin".to_string(), "id-d".to_string()),
        ])
    }

    #[test]
    fn an_empty_selector_is_fleet_wide() {
        let r = resolution();
        assert!(r.targets(&[], "id-a"));
        assert!(r.targets(&[], "a-node-that-just-joined"));
    }

    #[test]
    fn a_selector_targets_the_id_its_name_resolves_to() {
        let r = resolution();
        let sel = vec!["edge-a".to_string()];
        assert!(r.targets(&sel, "id-a"));
        assert!(!r.targets(&sel, "id-b"));
    }

    #[test]
    fn a_name_two_rows_share_targets_neither_and_is_reported() {
        // Without this rule, a node joining under a name some selector
        // already lists would be entitled to those routes.
        let r = resolution();
        let sel = vec!["twin".to_string()];
        assert!(!r.targets(&sel, "id-c"));
        assert!(!r.targets(&sel, "id-d"));
        assert_eq!(r.unresolvable(&sel), vec!["twin"]);
    }

    #[test]
    fn a_name_no_row_carries_targets_nobody_and_is_reported() {
        let r = resolution();
        let sel = vec!["typo".to_string()];
        assert!(!r.targets(&sel, "id-a"));
        assert_eq!(r.unresolvable(&sel), vec!["typo"]);
    }

    /// A capture rule whose predicates name a real source range and a
    /// real path: the disclosure the per-recipient cut has to prevent.
    fn make_capture_rule(id: &str, route_id: &str) -> CanonicalCaptureRule {
        CanonicalCaptureRule {
            id: id.to_string(),
            name: format!("rule {id}"),
            route_id: route_id.to_string(),
            enabled: true,
            match_: CaptureMatch {
                source_cidrs: vec!["10.0.0.0/8".to_string()],
                methods: vec!["POST".to_string()],
                path_prefix: Some("/internal/admin".to_string()),
                path_regex: None,
                headers: Vec::new(),
            },
            emit: CaptureEmit {
                always: false,
                status: vec![StatusMatch::ServerError],
                min_latency_ms: None,
                upstream_error: false,
            },
            capture: CaptureScope::default(),
            limits: CaptureLimits::default(),
            output: CaptureOutput::default(),
            redact: CaptureRedaction::default(),
            created_by: "admin".to_string(),
            created_at: fixed_now(),
            expires_at: fixed_now(),
        }
    }

    /// An environment owning `route_id`, with the owner principal and
    /// the labels the per-recipient cut has to keep off other nodes.
    fn make_environment(name: &str, route_id: &str) -> AutomationEnvironment {
        let mut labels = std::collections::BTreeMap::new();
        labels.insert("team".to_string(), "acme".to_string());
        AutomationEnvironment {
            name: name.to_string(),
            route_id: route_id.to_string(),
            owner: EnvironmentOwner {
                kind: OwnerKind::StaticToken,
                principal: "acme-ci".to_string(),
            },
            certificate_mode: CertificateMode::Auto,
            labels,
            expires_at: fixed_now(),
            created_at: fixed_now(),
            updated_at: fixed_now(),
            last_pipeline: Some("pipeline-7".to_string()),
            pipeline: None,
        }
    }

    /// A disabled TCP stream pinned to `edge-b` and its one backend,
    /// which no route references.
    fn edge_b_stream() -> (Stream, Backend, StreamBackend) {
        let mut stream = crate::models::sample_stream(
            "s-b",
            "edge-b-postgres",
            crate::models::StreamProtocol::Tcp,
            5432,
        );
        stream.node_selector = vec!["edge-b".to_string()];
        stream.enabled = false;
        let backend = make_backend("b-s", "192.0.2.40:5432");
        let link = StreamBackend::primary(&stream.id, &backend.id);
        (stream, backend, link)
    }

    /// Three routes: one fleet-wide, one for each edge, each with its
    /// own backend and certificate. The two edge routes and their
    /// backends are automation-managed, each by its own environment.
    /// One disabled stream, pinned to `edge-b`, reaches a backend of its
    /// own ([`edge_b_stream`]).
    fn fleet_config() -> CanonicalConfig {
        let mut fleet = make_route("r-fleet", "fleet.example");
        fleet.node_selector = Vec::new();
        fleet.certificate_id = None;
        let mut a = make_route("r-a", "a.example");
        a.node_selector = vec!["edge-a".to_string()];
        a.certificate_id = Some("cert-a".to_string());
        a.managed_by = Some(ManagedBy::Automation {
            environment: "env-a".to_string(),
        });
        let mut b = make_route("r-b", "b.example");
        b.node_selector = vec!["edge-b".to_string()];
        b.certificate_id = Some("cert-b".to_string());
        b.managed_by = Some(ManagedBy::Automation {
            environment: "env-b".to_string(),
        });
        let mut backend_a = make_backend("b-a", "10.0.0.10:8080");
        backend_a.managed_by = Some(ManagedBy::Automation {
            environment: "env-a".to_string(),
        });
        let mut backend_b = make_backend("b-b", "10.0.0.11:8080");
        backend_b.managed_by = Some(ManagedBy::Automation {
            environment: "env-b".to_string(),
        });
        let (stream, stream_backend, stream_link) = edge_b_stream();
        let stream_sla = edge_b_stream_sla(&stream);

        CanonicalConfig {
            version: CANONICAL_FORMAT_VERSION,
            global: CanonicalGlobalSettings::from(&GlobalSettings::default()),
            routes: vec![fleet, a, b],
            backends: vec![backend_a, backend_b, stream_backend],
            route_backends: vec![
                RouteBackend {
                    route_id: "r-a".to_string(),
                    backend_id: "b-a".to_string(),
                },
                RouteBackend {
                    route_id: "r-b".to_string(),
                    backend_id: "b-b".to_string(),
                },
            ],
            certificates: vec![
                make_certificate("cert-a", "aa:bb"),
                make_certificate("cert-b", "cc:dd"),
            ],
            notification_configs: Vec::new(),
            dns_providers: Vec::new(),
            waf_custom_rules: Vec::new(),
            waf_disabled_rules: vec![1, 2],
            cert_export_acls: Vec::new(),
            ai_crawlers_custom: Vec::new(),
            probe_configs: Vec::new(),
            sla_configs: Vec::new(),
            capture_rules: vec![
                make_capture_rule("cap-a", "r-a"),
                make_capture_rule("cap-b", "r-b"),
            ],
            automation_environments: vec![
                make_environment("env-a", "r-a"),
                make_environment("env-b", "r-b"),
            ],
            streams: vec![stream],
            stream_backends: vec![stream_link],
            stream_sla_configs: vec![stream_sla],
        }
    }

    /// Point every sub-resource of `route` that selects backends at a
    /// backend of its own, and nothing else at any backend.
    fn select_through_every_sub_resource(route: &mut Route) {
        route.path_rules = vec![PathRule {
            path: "/api".to_string(),
            backend_ids: Some(vec!["b-path-rule".to_string()]),
            ..PathRule::default()
        }];
        route.header_rules = vec![crate::models::HeaderRule {
            header_name: "X-Tenant".to_string(),
            backend_ids: vec!["b-header-rule".to_string()],
            ..crate::models::HeaderRule::default()
        }];
        route.traffic_splits = vec![crate::models::TrafficSplit {
            weight_percent: 10,
            backend_ids: vec!["b-traffic-split".to_string()],
            ..crate::models::TrafficSplit::default()
        }];
        route.mirror = Some(
            serde_json::from_value(serde_json::json!({ "backend_ids": ["b-mirror"] }))
                .expect("test setup: a mirror block"),
        );
    }

    /// Every id the serialised value carries under a `backend_ids` key,
    /// at any depth.
    fn backend_ids_in(value: &serde_json::Value, found: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, inner) in map {
                    if key == "backend_ids" {
                        found.extend(
                            inner
                                .as_array()
                                .into_iter()
                                .flatten()
                                .filter_map(|id| id.as_str().map(str::to_string)),
                        );
                    }
                    backend_ids_in(inner, found);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    backend_ids_in(item, found);
                }
            }
            _ => {}
        }
    }

    /// The list is read off the route's serialised form, so a
    /// sub-resource that gains backend ids and is left out of
    /// `backend_references` fails here once the fixture fills it.
    #[test]
    fn a_route_references_every_backend_id_it_carries() {
        let mut route = make_route("r-b", "b.example");
        select_through_every_sub_resource(&mut route);
        let mut carried = Vec::new();
        backend_ids_in(
            &serde_json::to_value(&route).expect("serialises"),
            &mut carried,
        );
        carried.sort();
        let mut referenced: Vec<String> = route
            .backend_references()
            .into_iter()
            .map(str::to_string)
            .collect();
        referenced.sort();
        assert!(!carried.is_empty());
        assert_eq!(referenced, carried);
    }

    /// Where a route carries backend ids, as `(route field, field of the
    /// sub-resource it holds)`: what `Route::backend_references` reads
    /// and [`select_through_every_sub_resource`] fills.
    const ROUTE_BACKEND_FIELDS: &[(&str, &str)] = &[
        ("header_rules", "backend_ids"),
        ("mirror", "backend_ids"),
        ("path_rules", "backend_ids"),
        ("traffic_splits", "backend_ids"),
    ];

    /// The fields of the struct a field of `Route` holds, alone, in a
    /// list or as an option, read the way [`field_names`] reads a type:
    /// sent an unknown key, a struct carrying `deny_unknown_fields`
    /// answers with the ones it expects. Empty for a field that holds no
    /// such struct.
    fn sub_resource_field_names(route_field: &str) -> Vec<String> {
        let probe = serde_json::json!({ SHAPE_PROBE: null });
        for value in [probe.clone(), serde_json::json!([probe])] {
            let Err(error) =
                serde_json::from_value::<Route>(serde_json::json!({ route_field: value }))
            else {
                continue;
            };
            let message = error.to_string();
            let mut quoted = message.split('`').skip(1).step_by(2);
            if message.starts_with("unknown field") && quoted.next() == Some(SHAPE_PROBE) {
                return quoted.map(str::to_string).collect();
            }
        }
        Vec::new()
    }

    /// A backend id the route row carries outside the list above would
    /// be missed by the backend delete guard, the fleet cut and the
    /// import's reference check, all of which read
    /// `Route::backend_references`. Every field naming a backend, on the
    /// route or on any struct a field of it holds, is read from the
    /// types, so a new one turns this red.
    #[test]
    fn every_backend_field_a_route_carries_is_read_by_backend_references() {
        let mut found: Vec<(String, String)> = Vec::new();
        for route_field in field_names::<Route>("Route") {
            if route_field.contains("backend") {
                found.push((route_field.clone(), String::new()));
            }
            for sub_field in sub_resource_field_names(&route_field) {
                if sub_field.contains("backend") {
                    found.push((route_field.clone(), sub_field));
                }
            }
        }
        found.sort();
        let listed: Vec<(String, String)> = ROUTE_BACKEND_FIELDS
            .iter()
            .map(|(route_field, sub_field)| (route_field.to_string(), sub_field.to_string()))
            .collect();
        assert_eq!(
            found, listed,
            "a field of Route, or of a sub-resource it holds, names backends: update \
             Route::backend_references to read it, then ROUTE_BACKEND_FIELDS and \
             select_through_every_sub_resource"
        );

        // The list is the one the fixture fills, and the fixture is what
        // `a_route_references_every_backend_id_it_carries` holds
        // `backend_references` to.
        let mut route = make_route("r-b", "b.example");
        select_through_every_sub_resource(&mut route);
        let serialised = serde_json::to_value(&route).expect("serialises");
        let mut filled: Vec<&str> = Vec::new();
        for (route_field, _) in ROUTE_BACKEND_FIELDS {
            let mut carried = Vec::new();
            backend_ids_in(&serialised[*route_field], &mut carried);
            if !carried.is_empty() {
                filled.push(route_field);
            }
        }
        assert_eq!(
            filled.len(),
            ROUTE_BACKEND_FIELDS.len(),
            "the fixture fills {filled:?}"
        );
    }

    /// A follower deleted the backends a route selects through its
    /// rules, splits or mirror: the cut sent only those linked as the
    /// default pool. Each backend here is named by one sub-resource and
    /// linked nowhere else.
    #[test]
    fn a_backend_a_route_names_only_in_a_sub_resource_reaches_its_node() {
        let mut cfg = fleet_config();
        let route = cfg
            .routes
            .iter_mut()
            .find(|r| r.id == "r-b")
            .expect("test setup: r-b");
        select_through_every_sub_resource(route);
        let named: Vec<String> = route
            .backend_references()
            .into_iter()
            .map(str::to_string)
            .collect();
        for id in &named {
            assert!(cfg.route_backends.iter().all(|rb| &rb.backend_id != id));
            cfg.backends.push(make_backend(id, "10.0.0.20:8080"));
        }

        let cut = restrict_for_recipient(&cfg, "id-b", &resolution());
        let sent: Vec<&str> = cut.backends.iter().map(|b| b.id.as_str()).collect();
        for id in &named {
            assert!(
                sent.contains(&id.as_str()),
                "{id} reaches r-b's node: {sent:?}"
            );
        }
        let other = restrict_for_recipient(&cfg, "id-a", &resolution());
        for id in &named {
            assert!(
                other.backends.iter().all(|b| &b.id != id),
                "{id} stays off a node r-b does not target"
            );
        }
    }

    /// The SLA target of [`edge_b_stream`], off the shipped defaults so
    /// a test can tell it travelled.
    fn edge_b_stream_sla(stream: &Stream) -> StreamSlaConfig {
        let mut sla = StreamSlaConfig::default_for_stream(&stream.id);
        sla.target_pct = 99.5;
        sla.max_connect_latency_ms = 250;
        sla.created_at = fixed_now();
        sla.updated_at = fixed_now();
        sla
    }

    #[test]
    fn a_stream_sla_target_is_cut_with_its_stream() {
        let fleet = fleet_config();
        let cut = restrict_for_recipient(&fleet, "id-b", &resolution());
        assert_eq!(cut.stream_sla_configs, fleet.stream_sla_configs);
        let elsewhere = restrict_for_recipient(&fleet, "id-a", &resolution());
        assert!(
            elsewhere.streams.is_empty() && elsewhere.stream_sla_configs.is_empty(),
            "a node not serving the stream receives neither it nor its target"
        );
        let bytes = encode_canonical(&cut).expect("encode");
        let decoded = decode_canonical(&bytes).expect("decodes");
        assert_eq!(decoded.stream_sla_configs, cut.stream_sla_configs);
    }

    /// A blob shaped before Story 12.9 carries neither the
    /// stream SLA targets nor the stream access-log retention; it decodes
    /// to no target and the shipped retention.
    #[test]
    fn a_blob_without_the_stream_observability_fields_decodes_to_their_defaults() {
        let mut cfg = fleet_config();
        cfg.global.stream_access_log_retention = 7;
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        let top = root
            .as_object_mut()
            .expect("test setup: the blob is an object");
        assert!(top.remove("stream_sla_configs").is_some());
        let global = top["global"]
            .as_object_mut()
            .expect("test setup: global is an object");
        assert!(global.remove("stream_access_log_retention").is_some());
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a blob without them still decodes");
        assert!(decoded.stream_sla_configs.is_empty());
        assert_eq!(
            decoded.global.stream_access_log_retention,
            GlobalSettings::DEFAULT_STREAM_ACCESS_LOG_RETENTION
        );
    }

    #[test]
    fn the_stream_access_log_retention_replicates_and_the_stream_sink_toggles_do_not() {
        let source = GlobalSettings {
            stream_access_log_retention: 0,
            syslog_stream_enabled: false,
            otlp_logs_stream_enabled: false,
            ..GlobalSettings::default()
        };
        let canonical = CanonicalGlobalSettings::from(&source);
        let mut target = GlobalSettings::default();
        assert!(canonical.apply_to(&mut target), "the retention changed");
        assert_eq!(target.stream_access_log_retention, 0);
        assert!(target.syslog_stream_enabled, "node-local, left alone");
        assert!(target.otlp_logs_stream_enabled, "node-local, left alone");
        let wire = serde_json::to_value(&canonical).expect("encode");
        for node_local in ["syslog_stream_enabled", "otlp_logs_stream_enabled"] {
            assert!(
                wire.get(node_local).is_none(),
                "{node_local} is not on the wire"
            );
        }
    }

    #[test]
    fn a_stream_is_cut_by_its_selector_with_its_links_and_its_backends() {
        let cut = restrict_for_recipient(&fleet_config(), "id-b", &resolution());
        let streams: Vec<&str> = cut.streams.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(streams, vec![crate::models::sample_stream_id("s-b")]);
        assert!(
            !cut.streams[0].enabled,
            "a disabled stream is cut like an enabled one"
        );
        assert_eq!(cut.stream_backends, fleet_config().stream_backends);
        assert!(
            cut.backends.iter().any(|b| b.id == "b-s"),
            "a backend only a stream references still reaches the node serving the stream"
        );
        assert!(
            cut.backends.iter().any(|b| b.id == "b-b"),
            "and the route backends are kept beside it"
        );

        let other = restrict_for_recipient(&fleet_config(), "id-a", &resolution());
        assert!(other.streams.is_empty(), "edge-a is not targeted");
        assert!(other.stream_backends.is_empty());
        assert!(
            !other.backends.iter().any(|b| b.id == "b-s"),
            "another node's stream upstream address"
        );
    }

    /// Story 12.4 Resolved 2: the certificates a stream names (the ones
    /// it terminates with, the client identity it presents upstream)
    /// travel with the stream to the nodes it targets, as a route's
    /// certificate does. The cut used to keep route certificates only,
    /// so a follower bound a terminating stream with no certificate row
    /// to serve and refused every handshake.
    #[test]
    fn a_streams_certificates_are_cut_with_the_stream() {
        let mut cfg = fleet_config();
        cfg.streams[0].tls_terminate = Some(
            serde_json::from_value(serde_json::json!({ "certificate_ids": ["cert-s-served"] }))
                .expect("test setup: a terminate block"),
        );
        cfg.streams[0].upstream_tls = Some(crate::models::StreamUpstreamTls {
            client_certificate_id: Some("cert-s-client".to_string()),
            ..crate::models::StreamUpstreamTls::default()
        });
        cfg.certificates
            .push(make_certificate("cert-s-served", "ee:ff"));
        cfg.certificates
            .push(make_certificate("cert-s-client", "11:22"));

        let cut = restrict_for_recipient(&cfg, "id-b", &resolution());
        let ids: Vec<&str> = cut.certificates.iter().map(|c| c.id.as_str()).collect();
        for id in ["cert-b", "cert-s-served", "cert-s-client"] {
            assert!(
                ids.contains(&id),
                "{id} reaches the node the stream targets: {ids:?}"
            );
        }

        let other = restrict_for_recipient(&cfg, "id-a", &resolution());
        assert!(
            !other
                .certificates
                .iter()
                .any(|c| c.id == "cert-s-served" || c.id == "cert-s-client"),
            "a node the stream does not target receives none of its certificates"
        );
    }

    #[test]
    fn a_fleet_wide_stream_reaches_every_recipient() {
        let mut cfg = fleet_config();
        cfg.streams[0].node_selector.clear();
        for node_id in ["id-a", "id-b", "a-node-that-just-joined"] {
            let cut = restrict_for_recipient(&cfg, node_id, &resolution());
            assert_eq!(cut.streams.len(), 1, "{node_id}");
            assert_eq!(cut.stream_backends.len(), 1, "{node_id}");
            assert!(cut.backends.iter().any(|b| b.id == "b-s"), "{node_id}");
        }
    }

    #[test]
    fn a_stream_survives_an_encode_decode_round_trip_byte_identically() {
        let cfg = restrict_for_recipient(&fleet_config(), "id-b", &resolution());
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let decoded = decode_canonical(&bytes).expect("test setup: decode");
        assert_eq!(decoded.streams, cfg.streams);
        assert_eq!(decoded.stream_backends, cfg.stream_backends);
        let again = encode_canonical(&decoded).expect("test setup: re-encode");
        assert_eq!(bytes, again);
    }

    #[test]
    fn a_recipient_receives_its_own_routes_and_the_fleet_wide_ones() {
        let cut = restrict_for_recipient(&fleet_config(), "id-a", &resolution());
        let ids: Vec<&str> = cut.routes.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["r-fleet", "r-a"]);
    }

    #[test]
    fn what_a_recipient_does_not_serve_is_not_on_the_wire() {
        // Backlog #56: this used to travel to every node and be
        // filtered on arrival, which scoped serving and not disclosure.
        let cut = restrict_for_recipient(&fleet_config(), "id-a", &resolution());
        assert!(!cut.routes.iter().any(|r| r.id == "r-b"));
        assert!(
            !cut.backends.iter().any(|b| b.id == "b-b"),
            "another node's upstream address"
        );
        assert!(!cut.route_backends.iter().any(|rb| rb.route_id == "r-b"));
        assert!(
            !cut.certificates.iter().any(|c| c.id == "cert-b"),
            "another node's certificate metadata, SANs included"
        );
    }

    #[test]
    fn a_capture_rule_on_another_nodes_route_is_not_on_the_wire() {
        // Story 10.1: a rule names a route id and carries its match
        // predicates, so it is cut with its route or it reopens the
        // disclosure Story 10.0 just closed.
        let cut = restrict_for_recipient(&fleet_config(), "id-a", &resolution());
        let ids: Vec<&str> = cut.capture_rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["cap-a"]);

        let other = restrict_for_recipient(&fleet_config(), "id-b", &resolution());
        assert!(
            !other.capture_rules.iter().any(|r| r.id == "cap-a"),
            "edge-b must not see the rule on edge-a's route"
        );
    }

    #[test]
    fn a_capture_rule_survives_an_encode_decode_round_trip_byte_identically() {
        let cfg = restrict_for_recipient(&fleet_config(), "id-a", &resolution());
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let decoded = decode_canonical(&bytes).expect("test setup: decode");
        assert_eq!(decoded.capture_rules, cfg.capture_rules);
        let again = encode_canonical(&decoded).expect("test setup: re-encode");
        assert_eq!(bytes, again);
    }

    #[test]
    fn the_waf_body_scan_caps_survive_an_encode_decode_round_trip() {
        // Story 10.6: a follower that decodes either cap as its own
        // default computes a different config hash from the control
        // plane's and the pair loops on replication.
        let mut cfg = fleet_config();
        cfg.global.waf_body_scan_max_inflight_bytes = 33_554_432;
        cfg.routes[1].waf_body_scan_max_bytes = Some(8_388_608);

        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let decoded = decode_canonical(&bytes).expect("test setup: decode");

        assert_eq!(decoded.global.waf_body_scan_max_inflight_bytes, 33_554_432);
        assert_eq!(decoded.routes[1].waf_body_scan_max_bytes, Some(8_388_608));
        assert!(decoded.routes[0].waf_body_scan_max_bytes.is_none());

        let mut settings = GlobalSettings::default();
        assert!(decoded.global.apply_to(&mut settings));
        assert_eq!(settings.waf_body_scan_max_inflight_bytes, 33_554_432);
    }

    #[test]
    fn the_per_node_capture_counters_are_absent_from_the_encoded_blob() {
        // Replicating them would have the control plane's own traffic
        // overwrite every follower's counts on each round.
        let bytes = encode_canonical(&fleet_config()).expect("test setup: encode");
        let text = String::from_utf8(bytes).expect("test setup: the blob is UTF-8 JSON");
        assert!(!text.contains("captures_emitted"), "{text}");
        assert!(!text.contains("captures_dropped"), "{text}");
    }

    #[test]
    fn a_1_8_0_blob_without_the_idle_timeout_decodes_to_the_default() {
        let mut cfg = fleet_config();
        cfg.global.downstream_idle_timeout_s = 30;
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        let removed = root["global"]
            .as_object_mut()
            .expect("test setup: global is an object")
            .remove("downstream_idle_timeout_s");
        assert_eq!(
            removed,
            Some(serde_json::json!(30)),
            "the field is on the wire"
        );
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a 1.8.0-shaped blob still decodes");
        assert_eq!(
            decoded.global.downstream_idle_timeout_s,
            crate::models::DEFAULT_DOWNSTREAM_IDLE_TIMEOUT_S
        );
    }

    #[test]
    fn a_1_9_blob_without_the_adcs_certificate_fields_decodes_to_manual_certificates() {
        // Story 13.2: the four `adcs_*` certificate fields joined the
        // blob under version 2. A 1.10.0 follower is upgraded before its
        // control plane, so it must accept the blob a 1.9.x control
        // plane still sends, which has none of them.
        const ADCS_FIELDS: [&str; 4] = [
            "adcs_authority_id",
            "adcs_template",
            "adcs_template_oid",
            "adcs_request_id",
        ];
        let mut cfg = fleet_config();
        cfg.certificates[0].adcs_authority_id = Some("adcs-1".to_string());
        cfg.certificates[0].adcs_template = Some("LoricaWebServer".to_string());
        cfg.certificates[0].adcs_template_oid = Some("1.3.6.1.4.1.311.21.8.1.2".to_string());
        cfg.certificates[0].adcs_request_id = Some("4242".to_string());
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        for cert in root["certificates"]
            .as_array_mut()
            .expect("test setup: certificates is an array")
        {
            let object = cert
                .as_object_mut()
                .expect("test setup: a certificate is an object");
            for field in ADCS_FIELDS {
                assert!(object.remove(field).is_some(), "{field} is on the wire");
            }
        }
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a 1.9-shaped blob still decodes");
        assert_eq!(decoded.certificates.len(), cfg.certificates.len());
        for cert in &decoded.certificates {
            assert_eq!(cert.source(), crate::models::CertificateSource::Manual);
            assert!(cert.adcs_template.is_none());
            assert!(cert.adcs_template_oid.is_none());
            assert!(cert.adcs_request_id.is_none());
        }
    }

    /// The contact rides the blob, and a blob a 1.11.1 control plane
    /// sends, which has no such field, decodes to no contact.
    #[test]
    fn a_1_11_1_blob_without_the_acme_contact_decodes_to_no_contact() {
        let mut cfg = fleet_config();
        cfg.certificates[0].acme_contact_email = Some("admin@example.com".to_string());
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let carried = decode_canonical(&bytes).expect("the current blob decodes");
        assert_eq!(
            carried.certificates[0].acme_contact_email.as_deref(),
            Some("admin@example.com")
        );

        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        for cert in root["certificates"]
            .as_array_mut()
            .expect("test setup: certificates is an array")
        {
            let object = cert
                .as_object_mut()
                .expect("test setup: a certificate is an object");
            assert!(
                object.remove("acme_contact_email").is_some(),
                "the contact is on the wire"
            );
        }
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a 1.11.1-shaped blob still decodes");
        assert!(decoded
            .certificates
            .iter()
            .all(|cert| cert.acme_contact_email.is_none()));
    }

    /// The issuer certificate rides the blob, and a blob a 1.11.2
    /// control plane sends, which has no such field, decodes to none:
    /// what 1.11.2 stapled with.
    #[test]
    fn a_1_11_2_blob_without_the_issuer_certificate_decodes_to_none() {
        let root_pem = "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n";
        let mut cfg = fleet_config();
        cfg.certificates[0].issuer_cert_pem = Some(root_pem.to_string());
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let carried = decode_canonical(&bytes).expect("the current blob decodes");
        assert_eq!(
            carried.certificates[0].issuer_cert_pem.as_deref(),
            Some(root_pem)
        );

        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        for cert in root["certificates"]
            .as_array_mut()
            .expect("test setup: certificates is an array")
        {
            let object = cert
                .as_object_mut()
                .expect("test setup: a certificate is an object");
            assert!(
                object.remove("issuer_cert_pem").is_some(),
                "the issuer is on the wire"
            );
        }
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a 1.11.2-shaped blob still decodes");
        assert!(decoded
            .certificates
            .iter()
            .all(|cert| cert.issuer_cert_pem.is_none()));
    }

    /// A follower whose row lacks the issuer the control plane stored, or
    /// holds another one, has drifted.
    #[test]
    fn a_changed_issuer_certificate_moves_the_fleet_hash() {
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        populate(&store, false);
        let baseline = canonical_hash(&store).expect("hash");
        let mut certs = store.list_certificates().expect("certs");
        certs.sort_by(|a, b| a.id.cmp(&b.id));
        let mut filled = certs[0].clone();
        filled.issuer_cert_pem =
            Some("-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n".into());
        store.update_certificate(&filled).expect("issuer stored");
        assert_ne!(baseline, canonical_hash(&store).expect("hash"));
    }

    /// The source and its interval ride the blob, and a blob a 1.11.1
    /// control plane sends, which has neither, decodes to the built-in
    /// feed every six hours, what 1.11.1 fetched.
    #[test]
    fn a_1_11_1_blob_without_the_blocklist_source_decodes_to_the_built_in_feed() {
        let mut cfg = fleet_config();
        cfg.global.ip_blocklist_source_url = Some("https://mirror.example.com/v4.txt".into());
        cfg.global.ip_blocklist_refresh_interval_s = 3600;
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let carried = decode_canonical(&bytes).expect("the current blob decodes");
        assert_eq!(
            carried.global.ip_blocklist_source_url.as_deref(),
            Some("https://mirror.example.com/v4.txt")
        );
        assert_eq!(carried.global.ip_blocklist_refresh_interval_s, 3600);

        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        let global = root["global"]
            .as_object_mut()
            .expect("test setup: global is an object");
        for field in ["ip_blocklist_source_url", "ip_blocklist_refresh_interval_s"] {
            assert!(global.remove(field).is_some(), "{field} is on the wire");
        }
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a 1.11.1-shaped blob still decodes");
        let mut applied = GlobalSettings::default();
        decoded.global.apply_to(&mut applied);
        assert_eq!(applied.ip_blocklist_source_url, None);
        assert_eq!(
            applied.ip_blocklist_refresh_interval_s,
            GlobalSettings::DEFAULT_IP_BLOCKLIST_REFRESH_INTERVAL_S
        );
    }

    #[test]
    fn a_1_12_4_blob_without_the_extra_blocklist_sources_decodes_to_none() {
        let extra = vec!["https://lists.example.com/v4.txt".to_string()];
        let mut cfg = fleet_config();
        cfg.global.ip_blocklist_extra_source_urls = extra.clone();
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let carried = decode_canonical(&bytes).expect("the current blob decodes");
        let mut applied = GlobalSettings::default();
        carried.global.apply_to(&mut applied);
        assert_eq!(applied.ip_blocklist_extra_source_urls, extra);

        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        root["global"]
            .as_object_mut()
            .expect("test setup: global is an object")
            .remove("ip_blocklist_extra_source_urls")
            .expect("the field is on the wire");
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a 1.12.4-shaped blob still decodes");
        decoded.global.apply_to(&mut applied);
        assert!(applied.ip_blocklist_extra_source_urls.is_empty());
    }

    #[test]
    fn a_1_10_2_blob_without_case_insensitive_paths_decodes_to_case_sensitive_routes() {
        let mut cfg = fleet_config();
        for route in &mut cfg.routes {
            route.case_insensitive_paths = true;
        }
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        for route in root["routes"]
            .as_array_mut()
            .expect("test setup: routes is an array")
        {
            let removed = route
                .as_object_mut()
                .expect("test setup: a route is an object")
                .remove("case_insensitive_paths");
            assert_eq!(removed, Some(serde_json::json!(true)), "on the wire");
        }
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a 1.10.2-shaped blob still decodes");
        assert!(!decoded.routes.is_empty());
        assert!(decoded.routes.iter().all(|r| !r.case_insensitive_paths));
    }

    #[test]
    fn route_compression_settings_ride_the_blob_and_decode_to_their_defaults_when_absent() {
        use crate::models::{
            default_compression_encodings, CompressionEncoding, DEFAULT_COMPRESSION_LEVEL,
        };
        const COMPRESSION_SETTINGS: [&str; 4] = [
            "compression_encodings",
            "compression_gzip_level",
            "compression_brotli_level",
            "compression_zstd_level",
        ];
        let mut cfg = fleet_config();
        for route in &mut cfg.routes {
            route.compression_encodings = vec![CompressionEncoding::Zstd];
            route.compression_gzip_level = 9;
            route.compression_brotli_level = 4;
            route.compression_zstd_level = 3;
        }
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let decoded = decode_canonical(&bytes).expect("the blob decodes");
        for route in &decoded.routes {
            assert_eq!(route.compression_encodings, vec![CompressionEncoding::Zstd]);
            assert_eq!(route.compression_gzip_level, 9);
            assert_eq!(route.compression_brotli_level, 4);
            assert_eq!(route.compression_zstd_level, 3);
        }

        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        for route in root["routes"]
            .as_array_mut()
            .expect("test setup: routes is an array")
        {
            let route = route
                .as_object_mut()
                .expect("test setup: a route is an object");
            for field in COMPRESSION_SETTINGS {
                assert!(route.remove(field).is_some(), "{field} is on the wire");
            }
        }
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a blob without them still decodes");
        assert!(!decoded.routes.is_empty());
        for route in &decoded.routes {
            assert_eq!(route.compression_encodings, default_compression_encodings());
            for encoding in CompressionEncoding::ALL {
                assert_eq!(route.compression_level(encoding), DEFAULT_COMPRESSION_LEVEL);
            }
        }
    }

    #[test]
    fn a_blob_without_the_stream_plane_settings_decodes_to_their_defaults() {
        const STREAM_PLANE_SETTINGS: [&str; 4] = [
            "worker_drain_timeout_s",
            "stream_listen_socket_cap",
            "stream_transfer_on_upgrade",
            "stream_transfer_timeout_ms",
        ];
        let mut cfg = fleet_config();
        cfg.global.worker_drain_timeout_s = 120;
        cfg.global.stream_listen_socket_cap = 64;
        cfg.global.stream_transfer_on_upgrade = false;
        cfg.global.stream_transfer_timeout_ms = 5000;
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        let global = root["global"]
            .as_object_mut()
            .expect("test setup: global is an object");
        for field in STREAM_PLANE_SETTINGS {
            assert!(global.remove(field).is_some(), "{field} is on the wire");
        }
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a blob without them still decodes");
        assert_eq!(
            decoded.global.worker_drain_timeout_s,
            GlobalSettings::DEFAULT_WORKER_DRAIN_TIMEOUT_S
        );
        assert_eq!(
            decoded.global.stream_listen_socket_cap,
            GlobalSettings::DEFAULT_STREAM_LISTEN_SOCKET_CAP
        );
        assert!(decoded.global.stream_transfer_on_upgrade);
        assert_eq!(
            decoded.global.stream_transfer_timeout_ms,
            GlobalSettings::DEFAULT_STREAM_TRANSFER_TIMEOUT_MS
        );
    }

    /// A blob shaped before Story 12.3 carries none of the
    /// stream engine settings nor the backup flag; it decodes to their
    /// defaults, as a stream built by `Stream::new` holds them.
    #[test]
    fn a_blob_without_the_stream_engine_settings_decodes_to_their_defaults() {
        let cfg = fleet_config();
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        let stream = root["streams"][0]
            .as_object_mut()
            .expect("test setup: a stream is an object");
        for field in crate::models::TCP_ENGINE_FIELDS {
            assert!(
                stream.remove(field.name).is_some(),
                "{} on the wire",
                field.name
            );
        }
        let link = root["stream_backends"][0]
            .as_object_mut()
            .expect("test setup: a link is an object");
        assert!(link.remove("backup").is_some(), "backup on the wire");
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a 12.2-shaped blob still decodes");
        assert_eq!(decoded.streams, cfg.streams);
        assert_eq!(decoded.stream_backends, cfg.stream_backends);
    }

    /// A blob shaped before Story 12.5 carries no `udp`
    /// object: a TCP stream decodes as it was, a UDP one with the UDP
    /// defaults, and a blob carrying them decodes them unchanged.
    #[test]
    fn a_blob_without_the_udp_settings_decodes_to_their_defaults() {
        let mut cfg = fleet_config();
        let mut dns =
            crate::models::sample_stream("s-dns", "dns", crate::models::StreamProtocol::Udp, 53);
        dns.listen_address = "10.0.0.53".parse().expect("test setup: address");
        dns.udp = crate::models::Stream::default_udp_settings(dns.protocol);
        cfg.streams.push(dns);
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        assert_eq!(
            decode_canonical(&bytes).expect("decodes").streams,
            cfg.streams
        );
        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        for stream in root["streams"].as_array_mut().expect("test setup: streams") {
            let object = stream.as_object_mut().expect("test setup: an object");
            assert!(object.remove("udp").is_some(), "udp on the wire");
        }
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a 12.3-shaped blob still decodes");
        assert_eq!(decoded.streams, cfg.streams);
    }

    /// A terminating stream with every TLS field set, and a passthrough
    /// stream with a `no_sni` rule, each with a link serving a rule.
    fn tls_streams() -> (Vec<Stream>, Vec<StreamBackend>) {
        use crate::models::{
            MtlsConfig, StreamMatchRule, StreamMatcher, StreamTlsMode, StreamTlsTerminate,
            StreamUpstreamTls, UpstreamServerName,
        };
        let mut terminate =
            crate::models::sample_stream("s-tls", "tls", crate::models::StreamProtocol::Tcp, 443);
        terminate.tls_mode = StreamTlsMode::Terminate;
        terminate.match_rules = vec![StreamMatchRule {
            name: "web".to_string(),
            matcher: StreamMatcher::Tls {
                server_names: vec!["app.example.com".to_string(), "*.example.com".to_string()],
                alpn: vec!["h2".to_string()],
            },
        }];
        terminate.clienthello_timeout_ms = Some(2_000);
        terminate.tls_terminate = Some(StreamTlsTerminate {
            certificate_ids: vec!["cert-1".to_string()],
            client_auth: Some(MtlsConfig {
                ca_cert_pem: "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
                    .to_string(),
                required: true,
                allowed_organizations: vec!["Acme".to_string()],
            }),
        });
        terminate.upstream_tls = Some(StreamUpstreamTls {
            server_name: UpstreamServerName::Fixed {
                name: "origin.internal.example.org".to_string(),
            },
            client_certificate_id: Some("cert-2".to_string()),
            alpn: vec!["postgresql".to_string()],
            ..StreamUpstreamTls::default()
        });
        let mut passthrough = crate::models::sample_stream(
            "s-pass",
            "pass",
            crate::models::StreamProtocol::Tcp,
            8443,
        );
        passthrough.tls_mode = StreamTlsMode::Passthrough;
        passthrough.match_rules = vec![StreamMatchRule {
            name: "bare".to_string(),
            matcher: StreamMatcher::NoSni { alpn: Vec::new() },
        }];
        passthrough.no_sni_acknowledged = true;
        let links = vec![
            StreamBackend {
                rule: Some("web".to_string()),
                ..StreamBackend::primary(&terminate.id, "b-1")
            },
            StreamBackend {
                rule: Some("bare".to_string()),
                ..StreamBackend::primary(&passthrough.id, "b-1")
            },
        ];
        (vec![terminate, passthrough], links)
    }

    #[test]
    fn tls_streams_and_their_rule_links_round_trip_through_the_blob() {
        let (streams, links) = tls_streams();
        for stream in &streams {
            stream.validate().expect("test setup: a valid stream");
        }
        let mut cfg = fleet_config();
        cfg.streams.extend(streams);
        cfg.stream_backends.extend(links);
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let decoded = decode_canonical(&bytes).expect("decodes");
        assert_eq!(decoded.streams, cfg.streams);
        assert_eq!(decoded.stream_backends, cfg.stream_backends);
    }

    #[test]
    fn a_blob_without_the_tls_fields_decodes_to_their_defaults() {
        let cfg = fleet_config();
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        for stream in root["streams"].as_array_mut().expect("test setup: streams") {
            let object = stream.as_object_mut().expect("test setup: an object");
            for field in [
                "tls_mode",
                "match_rules",
                "no_sni_acknowledged",
                "clienthello_timeout_ms",
                "tls_terminate",
                "upstream_tls",
            ] {
                object.remove(field);
            }
        }
        for link in root["stream_backends"]
            .as_array_mut()
            .expect("test setup: links")
        {
            link.as_object_mut()
                .expect("test setup: an object")
                .remove("rule");
        }
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a 12.5-shaped blob still decodes");
        assert_eq!(decoded.streams, cfg.streams);
        assert_eq!(decoded.stream_backends, cfg.stream_backends);
        assert!(decoded
            .streams
            .iter()
            .all(|s| s.tls_mode == crate::models::StreamTlsMode::None));
    }

    /// A blob shaped before Story 12.6 carries none of the
    /// stream source controls nor the link's `max_active`; it decodes to
    /// their defaults, and a blob carrying them decodes them unchanged.
    #[test]
    fn a_blob_without_the_stream_protection_fields_decodes_to_their_defaults() {
        let mut cfg = fleet_config();
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        for stream in root["streams"].as_array_mut().expect("test setup: streams") {
            let object = stream.as_object_mut().expect("test setup: an object");
            for field in crate::models::Stream::protection_field_names() {
                assert!(object.remove(field).is_some(), "{field} on the wire");
            }
        }
        for link in root["stream_backends"]
            .as_array_mut()
            .expect("test setup: links")
        {
            let object = link.as_object_mut().expect("test setup: an object");
            assert!(
                object.remove("max_active").is_some(),
                "max_active on the wire"
            );
        }
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let decoded = decode_canonical(&older).expect("a 12.4-shaped blob still decodes");
        assert_eq!(decoded.streams, cfg.streams);
        assert_eq!(decoded.stream_backends, cfg.stream_backends);

        let stream = &mut cfg.streams[0];
        stream.source_allow_cidrs = vec!["192.0.2.0/24".to_string()];
        stream.source_deny_cidrs = vec!["192.0.2.66".to_string()];
        stream.geoip = Some(crate::models::GeoIpConfig {
            mode: crate::models::GeoIpMode::Denylist,
            countries: vec!["US".to_string()],
        });
        stream.source_max_connections = Some(16);
        stream.max_pending_connections = 32;
        stream.source_open_rate = Some(5);
        stream.open_rate = Some(500);
        stream.validate().expect("test setup: a valid stream");
        cfg.stream_backends[0].max_active = Some(100);
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let decoded = decode_canonical(&bytes).expect("decodes");
        assert_eq!(decoded.streams, cfg.streams);
        assert_eq!(decoded.stream_backends, cfg.stream_backends);
    }

    #[test]
    fn the_stream_plane_settings_replicate_through_apply_to() {
        let source = GlobalSettings {
            worker_drain_timeout_s: 600,
            stream_listen_socket_cap: 256,
            stream_transfer_on_upgrade: false,
            stream_transfer_timeout_ms: 2500,
            ..GlobalSettings::default()
        };
        let canonical = CanonicalGlobalSettings::from(&source);
        let mut target = GlobalSettings::default();
        assert!(canonical.apply_to(&mut target), "the fields changed");
        assert_eq!(target.worker_drain_timeout_s, 600);
        assert_eq!(target.stream_listen_socket_cap, 256);
        assert!(!target.stream_transfer_on_upgrade);
        assert_eq!(target.stream_transfer_timeout_ms, 2500);
        assert!(
            !canonical.apply_to(&mut target),
            "a second apply is no change"
        );
    }

    #[test]
    fn the_canonical_format_version_is_four() {
        let bytes = encode_canonical(&fleet_config()).expect("test setup: encode");
        let peek: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        assert_eq!(peek["version"], 4);
        assert_eq!(CANONICAL_FORMAT_VERSION, 4);
    }

    /// The field-name set of every type the canonical blob carries,
    /// digested. Update it ONLY together with a deliberate answer to
    /// the question the failure message asks.
    ///
    /// Story 10.6 moved it: `Route.waf_body_scan_max_bytes` and
    /// `CanonicalGlobalSettings.waf_body_scan_max_inflight_bytes`
    /// joined the blob. The digest is updated and
    /// `CANONICAL_FORMAT_VERSION` stays at 2, because version 2 has
    /// never been released. v1.7.4 ships version 1; the 1 to 2 move
    /// happened earlier in this same unreleased v1.8.0 cycle. The
    /// project bumps the format version once per release, not once per
    /// field, and no peer anywhere holds a version 2 blob of the older
    /// shape, so a second bump would protect nothing.
    ///
    /// Backlog #82 (1.9.0) moved it again, and this time version 2 HAS
    /// shipped: `CanonicalGlobalSettings.downstream_idle_timeout_s`
    /// joined the blob. The version still stays at 2. The new field
    /// carries a serde default, so a 1.9.0 follower accepts the 1.8.0
    /// blob it is handed while its control plane waits to be upgraded
    /// last; a 1.8.0 follower never decodes the new shape, because
    /// migration 62 puts it behind on schema and the handshake refuses
    /// it first. A version bump would break the first case and protect
    /// nothing in the second. Pinned by
    /// `a_1_8_0_blob_without_the_idle_timeout_decodes_to_the_default`.
    ///
    /// Story 13.2 (1.10.0) moved it again, on the same argument:
    /// `Certificate` gained `adcs_authority_id`, `adcs_template`,
    /// `adcs_template_oid` and `adcs_request_id`, each `Option` with a
    /// serde default. A 1.10.0 follower decodes the 1.9.x blob its
    /// control plane sends until that control plane is upgraded last
    /// (`docs/cluster.md`); a 1.9.x follower never receives the new
    /// shape, because migration 64 puts it behind on schema and the
    /// handshake refuses it first. The version stays at 2. Pinned by
    /// `a_1_9_blob_without_the_adcs_certificate_fields_decodes_to_manual_certificates`.
    /// The AD CS authority itself is not in the blob at all (PRD D13).
    ///
    /// 1.10.3 moved it again, on the same argument: `Route` gained
    /// `case_insensitive_paths`, a `bool` with a serde default of
    /// `false`. A 1.10.3 follower decodes the 1.10.2 blob its control
    /// plane sends until that control plane is upgraded last, and reads
    /// every route as case-sensitive, which is how 1.10.2 matched it; a
    /// 1.10.2 follower never receives the new shape, because migration
    /// 69 puts it behind on schema and the handshake refuses it first.
    /// The version stays at 2. Pinned by
    /// `a_1_10_2_blob_without_case_insensitive_paths_decodes_to_case_sensitive_routes`.
    ///
    /// Story 12.1 (1.11.0) moved it twice inside one unreleased cycle:
    /// `Backend` gained `health_check` (D-2), then `CanonicalConfig`
    /// gained `streams` and `stream_backends` with `Stream` and
    /// `StreamBackend` joining the inventory. This time
    /// `CANONICAL_FORMAT_VERSION` moves, from 2 to 3 (D-3): none of the
    /// three new fields can be defaulted into meaning, because a 1.11.0
    /// follower reading a blob without `streams` as "no streams" would
    /// delete its listeners the moment a control plane rolls back to
    /// 1.10.x. Every later 1.11.0 stream field updates this digest and
    /// rides 3. The serde-default tests above (`a_1_8_0_blob_...`,
    /// `a_1_9_blob_...`, `a_1_10_2_blob_...`) now pin only those
    /// defaults: the blobs they are named after are stamped 2 and are
    /// refused by version before any field is read.
    ///
    /// Story 12.2 (1.11.0) moved it again inside the same cycle:
    /// `CanonicalGlobalSettings` gained `worker_drain_timeout_s` and
    /// `stream_listen_socket_cap`, each with a serde default to its
    /// shipped value. No further version step: Story 12.1 already moved
    /// the version to 3 in this unreleased release, no released blob is
    /// stamped 3, and a 1.10.x peer is refused by version and by schema
    /// before it could meet the new fields. Pinned by
    /// `a_blob_without_the_stream_plane_settings_decodes_to_their_defaults`
    /// and by the 1.11.0 guard on format 3, which
    /// `every_1_12_0_shape_rides_format_version_four` replaced.
    ///
    /// Story 12.3 (1.11.0) moved it again inside the same cycle: `Stream`
    /// gained the TCP engine settings (D-q) and `StreamBackend` the
    /// `backup` flag (D-f), each with a serde default equal to the
    /// model's. No version step, for Story 12.2's reasons: no released
    /// blob is stamped 3, a 1.10.x peer is refused by version and by
    /// schema before it meets them, and a 1.11.0 build from before them
    /// is refused by schema (migration 75) at the handshake. Pinned by
    /// `a_blob_without_the_stream_engine_settings_decodes_to_their_defaults`.
    ///
    /// Story 12.5 (1.11.0) moved it again inside the same cycle: `Stream`
    /// gained `udp`, an `Option<UdpSettings>` with a serde default, and
    /// `UdpSettings` joined the inventory, each of its fields with a serde
    /// default (`requests_per_session` reads an absent key as no bound,
    /// as TOML forces). No version step, for Story 12.3's
    /// reasons: no released blob is stamped 3, a 1.10.x peer is refused by
    /// version and by schema before it meets the field, and a 1.11.0 build
    /// from before it is refused by schema (migration 76) at the
    /// handshake. A blob without `udp` still decodes, a UDP stream in it
    /// with the UDP defaults. Pinned by
    /// `a_blob_without_the_udp_settings_decodes_to_their_defaults`.
    ///
    /// Story 12.7 (1.11.0) moved it again inside the same cycle, and
    /// widened what it watches: `HealthCheck` gained `tcp_template` and
    /// `tcp_send_expect`, and the guard now reads the health check's
    /// kinds, each kind's fields, `Payload`, `Expectation`,
    /// `MatchAnchor` and the template names
    /// (`health_check_shape_lines`), which an enum's shape never put in
    /// the inventory before. The lines it already had hash to the
    /// previous digest unchanged. No version step, for Story 12.3's
    /// reasons: no released blob is stamped 3, a 1.10.x peer is refused
    /// by version and by schema before it meets the new kinds. A 1.11.0
    /// build from before them shares this schema; it would refuse a
    /// blob carrying a new kind or template by its strict decode, which
    /// is the refusal this guard exists to make deliberate. From here a
    /// new kind or template name moves this digest
    /// (`a_template_name_more_moves_the_shape_digest`).
    ///
    /// Story 12.4 (1.11.0) moved it again inside the same cycle: `Stream`
    /// gained the TLS fields (`tls_mode`, `match_rules`,
    /// `no_sni_acknowledged`, `clienthello_timeout_ms`, `tls_terminate`,
    /// `upstream_tls`) and `StreamBackend` the `rule` it serves, each
    /// with a serde default; `StreamMatchRule`, `StreamTlsTerminate`,
    /// `StreamUpstreamTls` and `MtlsConfig` (reached through a route
    /// before, through a stream now) joined the inventory, and
    /// `stream_tls_shape_lines` reads the TLS modes, the matcher kinds
    /// and the upstream name modes. No version step, for Story 12.3's
    /// reasons: no released blob is stamped 3, a 1.10.x peer is refused
    /// by version and by schema before it meets the fields, and a 1.11.0
    /// build from before them is refused by schema (migration 77) at the
    /// handshake. A blob without them decodes to streams without TLS.
    /// Pinned by `a_blob_without_the_tls_fields_decodes_to_their_defaults`.
    ///
    /// Story 12.6 (1.11.0) moved it again inside the same cycle: `Stream`
    /// gained the source controls (`source_allow_cidrs`,
    /// `source_deny_cidrs`, `geoip`, `source_max_connections`,
    /// `max_pending_connections`, `source_open_rate`, `open_rate`) and
    /// `StreamBackend` the link's `max_active`, each with a serde default
    /// equal to the model's; `GeoIpConfig` (reached through a route
    /// before, through a stream now) joined the inventory and
    /// `geoip_shape_lines` reads its modes. No version step, for Story
    /// 12.3's reasons: no released blob is stamped 3, a 1.10.x peer is
    /// refused by version and by schema before it meets the fields, and a
    /// 1.11.0 build from before them is refused by schema (migration 78)
    /// at the handshake. A blob without them decodes to streams with no
    /// source control and uncapped links. Pinned by
    /// `a_blob_without_the_stream_protection_fields_decodes_to_their_defaults`.
    ///
    /// Story 12.9 (1.11.0) moved it again inside the same cycle:
    /// `CanonicalGlobalSettings` gained `stream_access_log_retention` and
    /// `CanonicalConfig` gained `stream_sla_configs`, `StreamSlaConfig`
    /// joining the inventory, each with a serde default (the shipped
    /// retention, no target). No version step, for Story 12.3's reasons:
    /// no released blob is stamped 3, a 1.10.x peer is refused by
    /// version and by schema before it meets them, and a 1.11.0 build
    /// from before them is refused by schema (migration 79) at the
    /// handshake. Pinned by
    /// `a_blob_without_the_stream_observability_fields_decodes_to_their_defaults`.
    ///
    /// The Phase 1 audit of 1.11.0 (finding C6) moved it without moving
    /// the shape: no field, type or variant changed, only what the guard
    /// reads. It used to watch the variants of the enums someone had
    /// listed, so `LoadBalancing`, `StreamProtocol`, `StreamProxyProtocol`
    /// and every other enum held by a field went unwatched, and a variant
    /// added to one (Story 12.13 adds one to `LoadBalancing`) would have
    /// met an older peer's positional decode error with no red gate. The
    /// variant lines are now derived from every field of the inventory
    /// (`enum_field_lines`), which replaced the hand-listed `GeoIpMode`
    /// and `StreamTlsMode` lines. No version step: the blob decodes as
    /// before on every peer.
    ///
    /// Backlog #98 (1.11.0) moved it again inside the same cycle: `Route`
    /// gained `compression_encodings`, a list of `CompressionEncoding`
    /// whose variants the guard now reads, and a level per encoding,
    /// each with a serde default equal to what the proxy did before
    /// (every encoding, gzip first, level 6). No version step, for Story
    /// 12.3's reasons: no released blob is stamped 3, a 1.10.x peer is
    /// refused by version and by schema before it meets the fields, and
    /// a 1.11.0 build from before them is refused by schema (migration
    /// 81) at the handshake. A blob without them decodes to routes
    /// compressing as before. Pinned by
    /// `route_compression_settings_ride_the_blob_and_decode_to_their_defaults_when_absent`.
    ///
    /// 1.11.2 moved it, on the 1.10.3 argument: `Certificate` gained
    /// `acme_contact_email`, an `Option` with a serde default. Version 3
    /// has shipped (1.11.0, 1.11.1) and stays: a 1.11.2 follower decodes
    /// the 1.11.1 blob its control plane sends until that control plane
    /// is upgraded last, and reads every certificate as having no
    /// contact, which is what 1.11.1 renewed with; a 1.11.1 follower
    /// never receives the new shape, because migration 82 puts it behind
    /// on schema and the handshake refuses it first. Pinned by
    /// `a_1_11_1_blob_without_the_acme_contact_decodes_to_no_contact`.
    ///
    /// 1.11.2 moved it again, on the same argument: `CanonicalGlobalSettings`
    /// gained `ip_blocklist_source_url` and `ip_blocklist_refresh_interval_s`
    /// (issue #74), each with a serde default equal to what 1.11.1 did (the
    /// built-in feed, six hours). A 1.11.2 follower decodes its 1.11.1
    /// control plane's blob to those defaults; a 1.11.1 follower is behind
    /// on schema and refused at the handshake before it meets the fields.
    /// Pinned by `a_1_11_1_blob_without_the_blocklist_source_decodes_to_the_built_in_feed`.
    ///
    /// 1.11.3 moved it, on the same argument: `Certificate` gained
    /// `issuer_cert_pem`, an `Option` with a serde default. A 1.11.3
    /// follower decodes its 1.11.2 control plane's blob to no issuer
    /// certificate, which is what 1.11.2 stapled with. A 1.11.2 follower
    /// whose database 1.11.3 never opened is behind on schema (migration
    /// 85) and refused at the handshake before it meets the field. One
    /// rolled back from 1.11.3 is not: 1.11.2 reports the version its
    /// database records, 85, so it is admitted, refuses every blob on the
    /// field it does not know, and each refusal aborts the round for the
    /// whole fleet until it runs 1.11.3 again or leaves. From 1.11.3 a
    /// follower reports the version its build understands
    /// (`ConfigStore::handshake_schema_version`), so a later rollback is
    /// refused at the handshake and stalls that node alone. Pinned by
    /// `a_1_11_2_blob_without_the_issuer_certificate_decodes_to_none`.
    ///
    /// Story 12.13 (1.12.0) moved it and, this time, the version, from 3
    /// to 4 once for the release (see `CANONICAL_FORMAT_VERSION` for
    /// why the Phase 2 fields cannot ride 3): `LoadBalancing` gained
    /// `p2c`, which a 1.11.x decoder refuses as an unknown variant.
    /// Stories 12.13 to 12.15 add their fields inside version 4 and
    /// update this digest: Story 12.13's `Stream.transparent` first, a
    /// field a 1.11.x control plane's blob would leave at off on every
    /// follower, which is why it rides 4 and not 3. Story 12.14 added the
    /// `udp_template` and `udp_send_expect` kinds, the UDP template
    /// catalogue and `Backend.health_check_port`, inside 4 too: the blob
    /// carries the one logical `health_check_enabled`, never the stored
    /// pair a 1.11.x rollback reads. Story 12.15 added the `detect` read
    /// mode, the protocol matcher kinds and `Stream.silent_client_acknowledged`,
    /// inside 4 as well: the blob carries the logical mode and rules, never
    /// the stored columns a 1.11.x rollback reads. Story 12.16 added
    /// `Stream.transfer_on_upgrade` and the global
    /// `stream_transfer_on_upgrade` and `stream_transfer_timeout_ms`,
    /// inside 4 with serde defaults equal to the shipped values (on, on,
    /// one second), so a blob shaped before them decodes to a fleet that
    /// transfers. Every 1.11.x blob is stamped 3 and refused by
    /// version before any field is read, so the serde-default tests
    /// named after a 1.11.1 blob or a blob shaped before a 1.11.0 story
    /// now pin only those defaults. Pinned by
    /// `a_blob_stamped_version_three_is_refused_by_version` and
    /// `every_1_12_0_shape_rides_format_version_four`.
    ///
    /// Taking 1.11.3 into 1.12.0 moved it to the union of both field
    /// sets: `issuer_cert_pem` rides version 4 as it rode 3, with the
    /// same serde default. It does not open a path from 1.11.3 to a
    /// 1.12.0 follower: a 1.11.3 control plane stamps its blob 3, and a
    /// 1.12.0 decoder refuses it by version before reading any field, the
    /// issuer included, as it refuses every 1.11.x blob. Pinned by
    /// `a_1_11_3_blob_is_refused_by_version_and_its_issuer_rides_four`.
    ///
    /// 1.12.5 moved it, on the 1.11.2 argument: `CanonicalGlobalSettings`
    /// gained `ip_blocklist_extra_source_urls` (issue #88), whose serde
    /// default, none, is what 1.12.4 fetches. Version 4 has shipped and
    /// stays: a 1.12.5 follower decodes its 1.12.4 control plane's blob
    /// until that control plane is upgraded last, and a 1.12.4 follower
    /// never receives the new shape, because migration 91 puts it behind
    /// on schema and the handshake refuses it first. Pinned by
    /// `a_1_12_4_blob_without_the_extra_blocklist_sources_decodes_to_none`.
    const CANONICAL_SHAPE_DIGEST: &str =
        "ef2e79bf3dcaa60056b347c8a15e999eaab9fc26637b5aec904c652bacf319c6";

    /// Every field name `T` accepts, read from the type itself rather
    /// than from the JSON of some fixture.
    ///
    /// A struct carrying `deny_unknown_fields` answers an unknown key
    /// with the list of the ones it expects, so what comes back is the
    /// DESERIALIZE shape: a field with `skip_serializing_if`, and an
    /// `Option` a fixture happens to leave `None`, are both in it,
    /// where the JSON of one particular value would carry neither.
    fn field_names<T: serde::de::DeserializeOwned>(type_name: &str) -> Vec<String> {
        let names = names_refused_with::<T>(
            type_name,
            serde_json::json!({ SHAPE_PROBE: null }),
            "unknown field",
        );
        assert!(!names.is_empty(), "{type_name}: no field names came back");
        names
    }

    const SHAPE_PROBE: &str = "__lorica_shape_probe__";

    /// The names serde lists when `T` refuses `probe` with an error
    /// starting with `refusal` ("unknown field `X`, expected one of `a`,
    /// `b` at line .."), sorted: every odd-indexed split on a backtick is
    /// a quoted name, and the first of them is [`SHAPE_PROBE`]. Empty
    /// when serde says the shape has none ("there are no fields").
    fn names_refused_with<T: serde::de::DeserializeOwned>(
        type_name: &str,
        probe: serde_json::Value,
        refusal: &str,
    ) -> Vec<String> {
        let Err(error) = serde_json::from_value::<T>(probe.clone()) else {
            panic!(
                "{type_name} accepted {probe}, so it carries no #[serde(deny_unknown_fields)] \
                 and the shape guard cannot read it. Add the attribute (the blob's strict \
                 decode wants it anyway) or drop the type from the inventory and say why"
            );
        };
        let message = error.to_string();
        assert!(
            message.starts_with(refusal),
            "{type_name}: serde did not answer {probe} with \"{refusal}\": {message}"
        );
        let mut names: Vec<String> = message
            .split('`')
            .skip(1)
            .step_by(2)
            .map(str::to_string)
            .collect();
        assert_eq!(
            names.first().map(String::as_str),
            Some(SHAPE_PROBE),
            "{type_name}: {message}"
        );
        names.remove(0);
        names.sort();
        names
    }

    /// The variant lines of every field of `T` that holds an enum, read
    /// from the type: each field [`field_names`] returns is sent
    /// [`SHAPE_PROBE`] alone, as a scalar, then as the one element of a
    /// list and as the one key and value of a map, and the first form
    /// answered with "unknown variant" yields
    /// `Type.field(variant,variant,...)`, with `[]` or `{}` after the
    /// field name for the list and map forms.
    ///
    /// The scalar form reaches a unit enum. The list form reaches a list
    /// of them, and also a struct or an internally tagged enum, which
    /// serde reads from a sequence too, first element first: a struct
    /// whose first field is an enum, and a tagged enum's tags, answer
    /// there (`Backend.health_check[]`, `Backend.managed_by[]`). The map
    /// form reaches a map's values and an externally tagged enum. A field
    /// whose every form answers otherwise yields nothing; the structs it
    /// reaches have their own lines, and the fields of each variant of
    /// the tagged enums that carry data come from their own helpers
    /// ([`health_check_shape_lines`], [`stream_tls_shape_lines`]).
    ///
    /// Derived rather than listed (audit finding C6): a unit enum field
    /// added to an inventoried type, or a variant added to its enum, moves
    /// the digest with nothing to remember.
    fn enum_field_lines<T: serde::de::DeserializeOwned>(type_name: &str) -> Vec<String> {
        let mut lines = Vec::new();
        for field in field_names::<T>(type_name) {
            let forms = [
                ("", serde_json::json!(SHAPE_PROBE)),
                ("[]", serde_json::json!([SHAPE_PROBE])),
                ("{}", serde_json::json!({ SHAPE_PROBE: SHAPE_PROBE })),
            ];
            for (form, value) in forms {
                let probe = serde_json::json!({ field.as_str(): value });
                let Err(error) = serde_json::from_value::<T>(probe) else {
                    continue;
                };
                let message = error.to_string();
                if !message.starts_with("unknown variant") {
                    continue;
                }
                let mut quoted = message.split('`').skip(1).step_by(2);
                assert_eq!(
                    quoted.next(),
                    Some(SHAPE_PROBE),
                    "{type_name}.{field}: {message}"
                );
                let mut variants: Vec<&str> = quoted.collect();
                variants.sort_unstable();
                lines.push(format!("{type_name}.{field}{form}({})", variants.join(",")));
                break;
            }
        }
        lines
    }

    /// The shape lines of a backend's health check (Story 12.7, D-4),
    /// with `catalogues` as the TCP and UDP template names (Story
    /// 12.14): the accepted kinds, each kind's fields, the payload
    /// spellings, the expectation's fields and anchors, and the template
    /// names. A kind or a template name a peer does not know makes it
    /// refuse the blob, so each moves the digest; a template's bytes do
    /// not, since they change nothing that decodes.
    fn health_check_shape_lines(catalogues: &TemplateNames<'_>) -> Vec<String> {
        use crate::models::{Expectation, HealthCheck, MatchAnchor, Payload};
        let kinds = names_refused_with::<HealthCheck>(
            "HealthCheck",
            serde_json::json!({ "kind": SHAPE_PROBE }),
            "unknown variant",
        );
        let mut lines = vec![format!("HealthCheck({})", kinds.join(","))];
        for kind in &kinds {
            let fields = names_refused_with::<HealthCheck>(
                kind,
                serde_json::json!({ "kind": kind, SHAPE_PROBE: null }),
                "unknown field",
            );
            lines.push(format!("HealthCheck::{kind}({})", fields.join(",")));
        }
        let forms = names_refused_with::<Payload>(
            "Payload",
            serde_json::json!({ SHAPE_PROBE: "" }),
            "unknown variant",
        );
        lines.push(format!("Payload({})", forms.join(",")));
        lines.push(format!(
            "Expectation({})",
            field_names::<Expectation>("Expectation").join(",")
        ));
        let anchors = names_refused_with::<MatchAnchor>(
            "MatchAnchor",
            serde_json::json!(SHAPE_PROBE),
            "unknown variant",
        );
        lines.push(format!("MatchAnchor({})", anchors.join(",")));
        for (catalogue, names) in [
            ("TcpCheckTemplate", catalogues.tcp),
            ("UdpCheckTemplate", catalogues.udp),
        ] {
            let mut names = names.to_vec();
            names.sort_unstable();
            lines.push(format!("{catalogue}({})", names.join(",")));
        }
        lines
    }

    /// The template names of each catalogue the digest reads.
    struct TemplateNames<'a> {
        tcp: &'a [&'a str],
        udp: &'a [&'a str],
    }

    /// The shape lines of a stream's internally tagged TLS enums (Story
    /// 12.4): the matcher kinds and each kind's fields, the upstream name
    /// modes and each mode's fields. A kind or mode a peer does not know
    /// makes it refuse the blob, so each moves the digest. The TLS modes,
    /// a unit enum, are read through `Stream.tls_mode`
    /// ([`enum_field_lines`]).
    fn stream_tls_shape_lines() -> Vec<String> {
        use crate::models::{StreamMatcher, UpstreamServerName};
        let mut lines = Vec::new();
        fn tagged<T: serde::de::DeserializeOwned>(
            lines: &mut Vec<String>,
            type_name: &str,
            tag: &str,
        ) {
            let variants = names_refused_with::<T>(
                type_name,
                serde_json::json!({ tag: SHAPE_PROBE }),
                "unknown variant",
            );
            lines.push(format!("{type_name}({})", variants.join(",")));
            for variant in &variants {
                let fields = names_refused_with::<T>(
                    variant,
                    serde_json::json!({ tag: variant, SHAPE_PROBE: null }),
                    "unknown field",
                );
                lines.push(format!("{type_name}::{variant}({})", fields.join(",")));
            }
        }
        tagged::<StreamMatcher>(&mut lines, "StreamMatcher", "kind");
        tagged::<UpstreamServerName>(&mut lines, "UpstreamServerName", "mode");
        lines
    }

    fn catalogue_template_names(
        catalogue: &[lorica_automation_policy::CheckTemplate],
    ) -> Vec<&'static str> {
        catalogue.iter().map(|template| template.name).collect()
    }

    /// One line per type, `Type(field,field,...)`, and one per unit
    /// enum field of a type, sorted twice so the digest depends on the
    /// shape and on nothing else.
    fn shape_lines() -> Vec<String> {
        shape_lines_with(&TemplateNames {
            tcp: &catalogue_template_names(lorica_automation_policy::TCP_CHECK_TEMPLATES),
            udp: &catalogue_template_names(lorica_automation_policy::UDP_CHECK_TEMPLATES),
        })
    }

    /// One type of the blob's inventory, with the readers the guard runs
    /// on it.
    struct Inventoried {
        name: &'static str,
        fields: fn(&str) -> Vec<String>,
        enum_fields: fn(&str) -> Vec<String>,
    }

    /// The blob's type inventory: `CanonicalConfig` and every struct
    /// reachable from its fields. A canonical type absent from this list
    /// is a type the guard does not watch, so adding one is part of
    /// adding a replicated table. An enum reached through a field is read
    /// through that field ([`enum_field_lines`]) and needs no entry; the
    /// fields of each variant of `HealthCheck`, `StreamMatcher` and
    /// `UpstreamServerName` come from [`health_check_shape_lines`] and
    /// [`stream_tls_shape_lines`].
    fn inventory() -> Vec<Inventoried> {
        macro_rules! inventory {
            ($($t:ty),+ $(,)?) => {
                vec![$(Inventoried {
                    name: stringify!($t),
                    fields: field_names::<$t>,
                    enum_fields: enum_field_lines::<$t>,
                }),+]
            };
        }
        inventory![
            CanonicalConfig,
            CanonicalGlobalSettings,
            CanonicalWafRule,
            CanonicalCaptureRule,
            crate::models::Route,
            crate::models::PathRule,
            crate::models::Backend,
            crate::models::RouteBackend,
            crate::models::Certificate,
            crate::models::NotificationConfig,
            crate::models::DnsProvider,
            crate::models::CertExportAcl,
            crate::models::CustomCrawler,
            crate::models::ProbeConfig,
            crate::models::SlaConfig,
            crate::models::AutomationEnvironment,
            crate::models::EnvironmentOwner,
            crate::models::SecurityHeaderPreset,
            crate::models::CaptureMatch,
            crate::models::CaptureEmit,
            crate::models::CaptureScope,
            crate::models::CaptureLimits,
            crate::models::CaptureOutput,
            crate::models::CaptureRedaction,
            crate::models::Stream,
            crate::models::StreamBackend,
            crate::models::UdpSettings,
            crate::models::StreamMatchRule,
            crate::models::StreamTlsTerminate,
            crate::models::StreamUpstreamTls,
            crate::models::MtlsConfig,
            crate::models::GeoIpConfig,
            crate::models::StreamSlaConfig,
        ]
    }

    /// [`shape_lines`] with `catalogues` as the template catalogues.
    fn shape_lines_with(catalogues: &TemplateNames<'_>) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        for t in inventory() {
            lines.push(format!("{}({})", t.name, (t.fields)(t.name).join(",")));
            lines.extend((t.enum_fields)(t.name));
        }
        lines.extend(health_check_shape_lines(catalogues));
        lines.extend(stream_tls_shape_lines());
        lines.sort();
        lines
    }

    /// Every unit enum a field of the inventory holds has its variants
    /// in the digest (audit finding C6): before, only the enums someone
    /// had listed by hand did, and a variant added to `LoadBalancing` or
    /// `StreamProtocol` would have met a 1.11.x peer's positional decode
    /// error with no red gate.
    #[test]
    fn every_enum_field_of_the_inventory_has_a_variant_line() {
        let lines = shape_lines();
        let derived: Vec<String> = inventory()
            .iter()
            .flat_map(|t| (t.enum_fields)(t.name))
            .collect();
        let missing: Vec<&String> = derived.iter().filter(|l| !lines.contains(*l)).collect();
        assert!(
            missing.is_empty(),
            "enum fields whose variants the digest does not watch: {missing:#?}"
        );
        // The probe reads what it is meant to: fields the audit found
        // unwatched, on a route and on a stream, each a scalar enum.
        for field in [
            "crate::models::Route.load_balancing(",
            "crate::models::Stream.load_balancing(",
            "crate::models::Stream.protocol(",
            "crate::models::Stream.proxy_protocol_send(",
            "crate::models::Stream.tls_mode(",
            "crate::models::GeoIpConfig.mode(",
        ] {
            assert!(
                lines.iter().any(|line| line.starts_with(field)),
                "{field} not read: {derived:#?}"
            );
        }
    }

    /// The guard `CANONICAL_FORMAT_VERSION` cannot be on its own.
    ///
    /// Migrations 56 to 59 each changed the blob's shape under version
    /// 2, and a test that pins the integer passes on every one of
    /// them. The window that opens is narrow and nasty: a dev build
    /// stamps 2 on a blob missing a field, a later build is
    /// schema-ahead of it and still admitted by the version gate, and
    /// the failure surfaces as the confusing per-field decode error
    /// AC #10 exists to prevent.
    #[test]
    fn the_canonical_shape_digest_matches_the_blob_s_field_set() {
        let digest = sha256_hex(shape_lines().join("\n").as_bytes());
        assert_eq!(
            digest,
            CANONICAL_SHAPE_DIGEST,
            "the canonical blob's shape moved. Either bump CANONICAL_FORMAT_VERSION because a \
             peer on the old shape must refuse this blob, or update CANONICAL_SHAPE_DIGEST to \
             {digest} and say in the commit message why the old shape is still compatible.\n\
             Current inventory:\n{}",
            shape_lines().join("\n")
        );
    }

    /// The guard really watches template names: one more name in
    /// either catalogue is one more name a peer that lacks it would
    /// refuse.
    #[test]
    fn a_template_name_more_moves_the_shape_digest() {
        let tcp = catalogue_template_names(lorica_automation_policy::TCP_CHECK_TEMPLATES);
        let udp = catalogue_template_names(lorica_automation_policy::UDP_CHECK_TEMPLATES);
        let digest = |tcp: &[&str], udp: &[&str]| {
            sha256_hex(
                shape_lines_with(&TemplateNames { tcp, udp })
                    .join("\n")
                    .as_bytes(),
            )
        };
        let shipped = digest(&tcp, &udp);
        let mut more_tcp = tcp.clone();
        more_tcp.push("test_only_extra_template");
        assert_ne!(digest(&more_tcp, &udp), shipped);
        let mut more_udp = udp.clone();
        more_udp.push("test_only_extra_template");
        assert_ne!(digest(&tcp, &more_udp), shipped);
        assert_ne!(
            digest(&more_tcp, &udp),
            digest(&tcp, &more_udp),
            "a name is watched in its own catalogue"
        );
    }

    #[test]
    fn the_fleet_identity_hash_moves_with_the_roster_and_not_with_its_order() {
        let blob = "abcd";
        let rows = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(n, i)| ((*n).to_string(), (*i).to_string()))
                .collect()
        };
        let two = rows(&[("edge-a", "id-a"), ("edge-b", "id-b")]);
        let reversed = rows(&[("edge-b", "id-b"), ("edge-a", "id-a")]);
        assert_eq!(
            fleet_identity_hash(blob, &two),
            fleet_identity_hash(blob, &reversed),
            "the store's row order must not change the fleet's identity"
        );
        let three = rows(&[("edge-a", "id-a"), ("edge-b", "id-b"), ("edge-c", "id-c")]);
        assert_ne!(
            fleet_identity_hash(blob, &two),
            fleet_identity_hash(blob, &three),
            "a node enrolling changes what every cut can resolve to"
        );
        assert_ne!(
            fleet_identity_hash(blob, &two),
            fleet_identity_hash("dcba", &two),
            "and so does the configuration itself"
        );
        // A name and an id that are two rows must not hash like the
        // one row whose halves concatenate to the same text.
        assert_ne!(
            fleet_identity_hash(blob, &rows(&[("ab", "c")])),
            fleet_identity_hash(blob, &rows(&[("a", "bc")])),
        );
    }

    // -----------------------------------------------------------------
    // Story 10.4: ownership marks and the environment row
    // -----------------------------------------------------------------

    /// A GUARD, not an accident: Story 12.13 takes the one version step
    /// of 1.12.0, and every 1.12.0 shape rides it. Stories 12.13 to
    /// 12.16 add their fields inside version 4 and update
    /// `CANONICAL_SHAPE_DIGEST`; a second bump inside one release would
    /// tell a mixed-version fleet that two incompatible things happened
    /// when only one did. A change that moves this number must be
    /// deliberate about it; this test is where that deliberation gets
    /// recorded. It replaces the 1.11.0 guard of the same kind (Stories
    /// 12.2 to 12.11 rode version 3 beside Story 12.1), and still checks
    /// what that guard did: the 1.11.0 shapes travel in a 1.12.0 blob.
    #[test]
    fn every_1_12_0_shape_rides_format_version_four() {
        assert_eq!(CANONICAL_FORMAT_VERSION, 4);
        let mut cfg = fleet_config();
        cfg.backends[0].health_check = crate::models::HealthCheck::Http {
            path: "/healthz".to_string(),
        };
        cfg.backends[0].health_check_path = Some("/healthz".to_string());
        cfg.backends[0].health_check_port = Some(9187);
        let udp_backend = cfg.backends.len() - 1;
        cfg.backends[udp_backend].set_health_check(crate::models::HealthCheck::UdpTemplate {
            template: crate::models::UdpCheckTemplateName::new("dns")
                .expect("test setup: the DNS template"),
            timeout_ms: crate::models::PROBE_TIMEOUT_MS_DEFAULT,
        });
        cfg.backends[udp_backend].health_check_enabled = true;
        assert!(!cfg.streams.is_empty(), "the fixture carries a stream");
        assert!(
            !cfg.stream_backends.is_empty(),
            "the fixture carries a stream link"
        );
        assert!(!cfg.routes.is_empty(), "the fixture carries a route");
        for route in &mut cfg.routes {
            route.load_balancing = LoadBalancing::P2c;
        }
        for stream in &mut cfg.streams {
            stream.load_balancing = LoadBalancing::P2c;
            stream.transparent = stream.protocol == crate::models::StreamProtocol::Tcp;
        }
        assert!(
            cfg.streams.iter().any(|s| s.transparent),
            "the fixture carries a TCP stream"
        );
        // Story 12.15: two detect streams carry every matcher kind
        // between them, since the silent client never shares a stream
        // with a kind whose clients may wait.
        cfg.streams.extend([
            crate::models::sample_detect_stream("s-detect-1", "detect-1", 4431, false),
            crate::models::sample_detect_stream("s-detect-2", "detect-2", 4432, true),
        ]);
        // Story 12.16: one stream opted out of live transfer, and the
        // node switch off with a bound off its default.
        cfg.streams[0].transfer_on_upgrade = false;
        cfg.global.stream_transfer_on_upgrade = false;
        cfg.global.stream_transfer_timeout_ms = 2500;
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let peek: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        assert_eq!(peek["version"], 4, "a 1.12.0 blob is a version-4 blob");
        for field in ["streams", "stream_backends"] {
            assert!(peek.get(field).is_some(), "{field} is on the wire");
        }
        assert_eq!(peek["backends"][0]["health_check"]["kind"], "http");
        assert_eq!(peek["backends"][0]["health_check_port"], 9187);
        assert_eq!(
            peek["backends"][udp_backend]["health_check"]["kind"],
            "udp_template"
        );
        assert_eq!(
            peek["backends"][udp_backend]["health_check_enabled"], true,
            "the blob carries the one logical flag, not the stored pair"
        );
        assert_eq!(peek["routes"][0]["load_balancing"], "p2c");
        assert_eq!(peek["streams"][0]["load_balancing"], "p2c");
        let on_the_wire = peek["streams"]
            .as_array()
            .expect("test setup: streams is a list")
            .iter()
            .filter(|s| s["transparent"] == true)
            .count();
        assert_eq!(
            on_the_wire,
            cfg.streams.iter().filter(|s| s.transparent).count(),
            "transparent is on the wire"
        );
        let detect_on_the_wire: Vec<&serde_json::Value> = peek["streams"]
            .as_array()
            .expect("test setup: streams is a list")
            .iter()
            .filter(|s| s["tls_mode"] == "detect")
            .collect();
        assert_eq!(
            detect_on_the_wire.len(),
            2,
            "the detect mode is on the wire"
        );
        assert!(
            detect_on_the_wire
                .iter()
                .any(|s| s["silent_client_acknowledged"] == true),
            "the silent acknowledgement is on the wire"
        );
        let kinds_on_the_wire: std::collections::BTreeSet<&str> = detect_on_the_wire
            .iter()
            .flat_map(|s| s["match_rules"].as_array().expect("a rule list"))
            .filter_map(|rule| rule["matcher"]["kind"].as_str())
            .collect();
        let every_kind: std::collections::BTreeSet<&str> =
            <crate::models::StreamMatcherKind as strum::VariantArray>::VARIANTS
                .iter()
                .map(|kind| kind.as_str())
                .collect();
        assert_eq!(kinds_on_the_wire, every_kind, "every matcher kind rides 4");
        assert_eq!(peek["streams"][0]["transfer_on_upgrade"], false);
        assert_eq!(peek["global"]["stream_transfer_on_upgrade"], false);
        assert_eq!(peek["global"]["stream_transfer_timeout_ms"], 2500);
        let decoded = decode_canonical(&bytes).expect("a version-4 decoder accepts it");
        assert_eq!(decoded.streams, cfg.streams);
        assert!(!decoded.global.stream_transfer_on_upgrade);
        assert_eq!(decoded.global.stream_transfer_timeout_ms, 2500);
        assert!(decoded
            .routes
            .iter()
            .all(|route| route.load_balancing == LoadBalancing::P2c));
        for (decoded, sent) in decoded.backends.iter().zip(&cfg.backends) {
            assert_eq!(decoded.health_check, sent.health_check);
            assert_eq!(decoded.health_check_port, sent.health_check_port);
            assert_eq!(decoded.health_check_enabled, sent.health_check_enabled);
        }
    }

    #[test]
    fn an_environment_on_another_nodes_route_is_not_on_the_wire() {
        // The row names its route and carries the owner principal and
        // the labels, so it is cut with the route.
        let cut = restrict_for_recipient(&fleet_config(), "id-a", &resolution());
        let names: Vec<&str> = cut
            .automation_environments
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(names, vec!["env-a"]);

        let other = restrict_for_recipient(&fleet_config(), "id-b", &resolution());
        assert!(
            !other
                .automation_environments
                .iter()
                .any(|e| e.name == "env-a"),
            "edge-b must not see the environment on edge-a's route"
        );
    }

    #[test]
    fn an_environment_survives_an_encode_decode_round_trip_byte_identically() {
        let cfg = restrict_for_recipient(&fleet_config(), "id-a", &resolution());
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let decoded = decode_canonical(&bytes).expect("test setup: decode");
        assert_eq!(decoded.automation_environments, cfg.automation_environments);
        let again = encode_canonical(&decoded).expect("test setup: re-encode");
        assert_eq!(bytes, again);
    }

    #[test]
    fn managed_by_survives_the_canonical_round_trip_byte_identically() {
        // A follower must know a route is automation-managed so its own
        // dashboard shows the badge and refuses in-place edits.
        let cfg = restrict_for_recipient(&fleet_config(), "id-a", &resolution());
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let decoded = decode_canonical(&bytes).expect("test setup: decode");

        let route = decoded
            .routes
            .iter()
            .find(|r| r.id == "r-a")
            .expect("edge-a's route is on the wire");
        assert_eq!(
            route.managed_by,
            Some(ManagedBy::Automation {
                environment: "env-a".to_string()
            })
        );
        let backend = decoded
            .backends
            .iter()
            .find(|b| b.id == "b-a")
            .expect("edge-a's backend is on the wire");
        assert_eq!(
            backend.managed_by,
            Some(ManagedBy::Automation {
                environment: "env-a".to_string()
            })
        );
        let fleet = decoded
            .routes
            .iter()
            .find(|r| r.id == "r-fleet")
            .expect("the fleet route is on the wire");
        assert_eq!(fleet.managed_by, None, "an operator route stays unmarked");

        let again = encode_canonical(&decoded).expect("test setup: re-encode");
        assert_eq!(bytes, again);
    }

    #[test]
    fn an_operator_managed_row_encodes_without_a_managed_by_key() {
        // `None` is the operator's mark and is elided, so a fleet with
        // no automation encodes exactly as it did before Story 10.4.
        let mut cfg = fleet_config();
        cfg.routes.retain(|r| r.id == "r-fleet");
        cfg.backends.clear();
        cfg.automation_environments.clear();
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let text = String::from_utf8(bytes).expect("test setup: the blob is UTF-8 JSON");
        assert!(!text.contains("managed_by"), "{text}");
    }

    #[test]
    fn a_blob_stamped_version_three_is_refused_by_version() {
        // A 1.11.x control plane encodes version 3, without the Phase 2
        // fields. Read with their defaults, it would silently switch
        // transparency and detection off on every 1.12.0 follower, so it
        // is refused, and by version rather than by whichever field the
        // strict decoder would otherwise reach first.
        let bytes = encode_canonical(&fleet_config()).expect("test setup: encode");
        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        root.as_object_mut()
            .expect("test setup: the blob is an object")
            .insert("version".to_string(), serde_json::json!(3));
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let err = decode_canonical(&older).expect_err("a version 3 blob is refused");
        let message = err.to_string();
        assert!(message.contains("format version 3"), "{message}");
        assert!(message.contains("supports 4"), "{message}");
    }

    /// What a 1.12.0 follower does with the blob a 1.11.3 control plane
    /// sends during a followers-first upgrade: 1.11.3 stamps format 3 and
    /// carries `issuer_cert_pem`, and the follower refuses the blob by
    /// version, not on the field, so its replication waits for the
    /// control plane's upgrade as it does after every 1.11.x one. The
    /// same certificate in a format-4 blob keeps its issuer.
    #[test]
    fn a_1_11_3_blob_is_refused_by_version_and_its_issuer_rides_four() {
        let root_pem = "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n";
        let mut cfg = fleet_config();
        cfg.certificates[0].issuer_cert_pem = Some(root_pem.to_string());
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let decoded = decode_canonical(&bytes).expect("a format-4 blob decodes");
        assert_eq!(
            decoded.certificates[0].issuer_cert_pem.as_deref(),
            Some(root_pem)
        );

        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        root["version"] = serde_json::json!(3);
        assert_eq!(
            root["certificates"][0]["issuer_cert_pem"], root_pem,
            "test setup: the issuer is on the wire, as 1.11.3 sends it"
        );
        let as_1_11_3_sends_it = serde_json::to_vec(&root).expect("test setup: re-encode");
        let message = decode_canonical(&as_1_11_3_sends_it)
            .expect_err("a format-3 blob is refused")
            .to_string();
        assert!(message.contains("format version 3"), "{message}");
        assert!(message.contains("supports 4"), "{message}");
        assert!(!message.contains("issuer_cert_pem"), "{message}");
    }

    #[test]
    fn a_blob_stamped_version_two_is_refused_by_version() {
        // A 1.10.x control plane encodes version 2, without `streams`,
        // `stream_backends` or `Backend.health_check`. The refusal must
        // name the version, not whichever missing or unknown field the
        // strict decoder would otherwise reach first, and it must be a
        // refusal: read as "no streams", it would unbind every stream
        // of an upgraded follower (D-3).
        let bytes = encode_canonical(&fleet_config()).expect("test setup: encode");
        let mut root: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test setup: the blob is JSON");
        let object = root
            .as_object_mut()
            .expect("test setup: the blob is an object");
        object.insert("version".to_string(), serde_json::json!(2));
        object.remove("streams");
        object.remove("stream_backends");
        for backend in object["backends"]
            .as_array_mut()
            .expect("test setup: backends is an array")
        {
            backend
                .as_object_mut()
                .expect("test setup: a backend is an object")
                .remove("health_check");
        }
        let older = serde_json::to_vec(&root).expect("test setup: re-encode");
        let err = decode_canonical(&older).expect_err("a version 2 blob is refused");
        let message = err.to_string();
        assert!(message.contains("format version 2"), "{message}");
        assert!(message.contains("supports 4"), "{message}");
    }

    #[test]
    fn a_blob_stamped_version_one_is_refused_by_version() {
        // A 1.7.x node encodes version 1.
        let mut cfg = fleet_config();
        cfg.version = 1;
        let bytes = encode_canonical(&cfg).expect("test setup: encode");
        let err = decode_canonical(&bytes).expect_err("a version 1 blob is refused");
        let message = err.to_string();
        assert!(message.contains("format version 1"), "{message}");
        assert!(message.contains("supports 4"), "{message}");
    }

    #[test]
    fn fleet_policy_stays_fleet_wide() {
        // A node that cannot see the policy it is judged against
        // cannot tell whether it is behind.
        let cfg = fleet_config();
        let cut = restrict_for_recipient(&cfg, "id-a", &resolution());
        assert_eq!(cut.version, cfg.version);
        assert_eq!(cut.waf_disabled_rules, cfg.waf_disabled_rules);
    }

    #[test]
    fn two_recipients_at_one_generation_hold_different_bytes() {
        // The consequence that makes this a story rather than a filter
        // moved by one hop: the single fleet-wide hash is over.
        let cfg = fleet_config();
        let r = resolution();
        let a = encode_canonical(&restrict_for_recipient(&cfg, "id-a", &r)).unwrap();
        let b = encode_canonical(&restrict_for_recipient(&cfg, "id-b", &r)).unwrap();
        assert_ne!(sha256_hex(&a), sha256_hex(&b));
    }

    #[test]
    fn the_same_recipient_encodes_identically_twice() {
        let cfg = fleet_config();
        let r = resolution();
        let once = encode_canonical(&restrict_for_recipient(&cfg, "id-a", &r)).unwrap();
        let twice = encode_canonical(&restrict_for_recipient(&cfg, "id-a", &r)).unwrap();
        assert_eq!(sha256_hex(&once), sha256_hex(&twice));
    }

    /// Story 10.0 turned one fleet-wide encode per replication round
    /// into one encode per recipient. This prints what that costs at
    /// three fleet sizes.
    ///
    /// Ignored because it is a measurement and not a gate: a shared
    /// CI runner under load would make any time-based assertion flap,
    /// so it asserts none. Run it deliberately:
    ///
    /// ```text
    /// cargo test --release -p lorica-config \
    ///     per_recipient_encoding_cost_at_fleet_scale -- --ignored --nocapture
    /// ```
    ///
    /// A debug build measures the unoptimised serde path, so only the
    /// `--release` numbers describe production cost.
    #[test]
    #[ignore = "measurement, not a gate: timing-sensitive, prints a cost table"]
    fn per_recipient_encoding_cost_at_fleet_scale() {
        use std::time::Instant;

        /// Routes pinned to one node by `node_selector`.
        const PINNED_PER_NODE: usize = 20;
        /// Routes with an empty selector, which every recipient keeps.
        const FLEET_WIDE_ROUTES: usize = 10;

        for fleet_size in [2usize, 10, 50] {
            let mut rows: Vec<(String, String)> = Vec::with_capacity(fleet_size);
            let mut routes: Vec<Route> = Vec::new();
            let mut backends: Vec<Backend> = Vec::new();
            let mut route_backends: Vec<RouteBackend> = Vec::new();
            let mut certificates: Vec<Certificate> = Vec::new();

            for node in 0..fleet_size {
                let name = format!("edge-{node}");
                let node_id = format!("id-{node}");
                for slot in 0..PINNED_PER_NODE {
                    let route_id = format!("r-{node}-{slot}");
                    let backend_id = format!("b-{node}-{slot}");
                    let cert_id = format!("cert-{node}-{slot}");
                    let mut route = make_route(&route_id, &format!("h{slot}.node{node}.example"));
                    route.node_selector = vec![name.clone()];
                    route.certificate_id = Some(cert_id.clone());
                    routes.push(route);
                    backends.push(make_backend(
                        &backend_id,
                        &format!("10.0.{node}.{slot}:8080"),
                    ));
                    route_backends.push(RouteBackend {
                        route_id,
                        backend_id,
                    });
                    certificates.push(make_certificate(&cert_id, &format!("sha256:{node}-{slot}")));
                }
                rows.push((name, node_id));
            }
            for slot in 0..FLEET_WIDE_ROUTES {
                let mut route =
                    make_route(&format!("r-fleet-{slot}"), &format!("fleet{slot}.example"));
                route.node_selector = Vec::new();
                route.certificate_id = None;
                routes.push(route);
            }

            let cfg = CanonicalConfig {
                version: CANONICAL_FORMAT_VERSION,
                global: CanonicalGlobalSettings::from(&GlobalSettings::default()),
                routes,
                backends,
                route_backends,
                certificates,
                notification_configs: Vec::new(),
                dns_providers: Vec::new(),
                waf_custom_rules: Vec::new(),
                waf_disabled_rules: vec![1, 2, 3, 4, 5],
                cert_export_acls: Vec::new(),
                ai_crawlers_custom: Vec::new(),
                probe_configs: Vec::new(),
                sla_configs: Vec::new(),
                capture_rules: Vec::new(),
                automation_environments: Vec::new(),
                streams: Vec::new(),
                stream_backends: Vec::new(),
                stream_sla_configs: Vec::new(),
            };
            let resolution = SelectorResolution::from_rows(rows.clone());

            // What the old design paid per round: one encode, one hash.
            let started = Instant::now();
            let fleet_blob = encode_canonical(&cfg).expect("fleet-wide encode");
            let fleet_hash = sha256_hex(&fleet_blob);
            let fleet_encode = started.elapsed();

            // What the new design pays per round: one cut, encode and
            // hash per recipient.
            let started = Instant::now();
            let mut total_bytes = 0usize;
            let mut hashes: Vec<String> = Vec::with_capacity(fleet_size);
            for (_, node_id) in &rows {
                let cut = restrict_for_recipient(&cfg, node_id, &resolution);
                let blob = encode_canonical(&cut).expect("per-recipient encode");
                total_bytes += blob.len();
                hashes.push(sha256_hex(&blob));
            }
            let per_recipient_total = started.elapsed();

            let divisor = u32::try_from(fleet_size).expect("fleet size fits a u32");
            let per_recipient_mean = per_recipient_total / divisor;
            let mean_bytes = total_bytes / fleet_size;

            println!(
                "N={fleet_size} routes={routes} fleet_encode={fleet_encode:?} \
per_recipient_total={per_recipient_total:?} per_recipient_mean={per_recipient_mean:?} \
fleet_bytes={fleet_bytes} per_recipient_mean_bytes={mean_bytes}",
                routes = cfg.routes.len(),
                fleet_bytes = fleet_blob.len(),
            );

            assert_eq!(fleet_hash.len(), 64);
            assert_eq!(hashes.len(), fleet_size);
            assert!(
                mean_bytes < fleet_blob.len(),
                "a recipient holds a strict subset of the fleet blob"
            );
        }
    }

    fn make_backend(id: &str, address: &str) -> Backend {
        let now = fixed_now();
        Backend {
            id: id.to_string(),
            address: address.to_string(),
            name: String::new(),
            group_name: String::new(),
            weight: 100,
            health_status: HealthStatus::Healthy,
            health_check_enabled: true,
            health_check_interval_s: 10,
            health_check_port: None,
            health_check_path: None,
            health_check: crate::models::HealthCheck::TcpConnect,
            lifecycle_state: LifecycleState::Normal,
            active_connections: 0,
            tls_upstream: false,
            tls_skip_verify: false,
            tls_sni: None,
            h2_upstream: false,
            managed_by: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Both certs share `domain` on purpose: `list_certificates`'
    /// `ORDER BY domain` is not a total order, so this exercises the
    /// canonical re-sort on tied keys.
    fn make_certificate(id: &str, fingerprint: &str) -> Certificate {
        let now = fixed_now();
        Certificate {
            id: id.to_string(),
            domain: "tls.example.com".into(),
            san_domains: vec!["www.example.com".into()],
            fingerprint: fingerprint.to_string(),
            cert_pem: "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----".into(),
            key_pem: "-----BEGIN PRIVATE KEY-----\ncanonical-secret-key-material\n-----END PRIVATE KEY-----".into(),
            issuer: "Test CA".into(),
            not_before: now,
            not_after: now,
            is_acme: false,
            acme_auto_renew: false,
            created_at: now,
            acme_method: None,
            acme_dns_provider_id: None,
            adcs_authority_id: None,
            adcs_template: None,
            adcs_template_oid: None,
            adcs_request_id: None,
            acme_contact_email: None,
            issuer_cert_pem: None,
        }
    }

    fn make_notification(id: &str) -> NotificationConfig {
        NotificationConfig {
            id: id.to_string(),
            channel: NotificationChannel::Email,
            enabled: true,
            config: r#"{"smtp_host":"mail.example.com","smtp_password":"canonical-smtp-secret"}"#
                .into(),
            alert_types: vec!["cert_expiry".into(), "backend_down".into()],
        }
    }

    fn preset(name: &str) -> SecurityHeaderPreset {
        let mut headers = HashMap::new();
        headers.insert("X-Content-Type-Options".to_string(), "nosniff".to_string());
        headers.insert("Referrer-Policy".to_string(), "no-referrer".to_string());
        headers.insert("X-Frame-Options".to_string(), "DENY".to_string());
        SecurityHeaderPreset {
            name: name.to_string(),
            headers,
        }
    }

    /// Populate a store with a fixed logical config; `reversed` flips
    /// every insertion order so SQL rowids differ between the two
    /// stores of the determinism test. Entity ids are fixed (not
    /// `new_id()`) so both stores hold identical logical entities.
    fn populate(store: &ConfigStore, reversed: bool) {
        let mut routes = vec![
            make_route("r1-fixed", "a.example.com"),
            make_route("r2-fixed", "b.example.com"),
        ];
        let mut backends = vec![
            make_backend("b1-fixed", "10.0.0.10:8080"),
            make_backend("b2-fixed", "10.0.0.11:8080"),
        ];
        let mut certs = vec![
            make_certificate("c1-fixed", "sha256:aaa"),
            make_certificate("c2-fixed", "sha256:bbb"),
        ];
        let mut presets = vec![preset("team-a"), preset("team-b")];
        if reversed {
            routes.reverse();
            backends.reverse();
            certs.reverse();
            presets.reverse();
        }
        for r in &routes {
            store.create_route(r).expect("test setup: route inserts");
        }
        for b in &backends {
            store
                .create_backend(b)
                .expect("test setup: backend inserts");
        }
        let mut links: Vec<(&str, &str)> = routes
            .iter()
            .flat_map(|r| backends.iter().map(move |b| (r.id.as_str(), b.id.as_str())))
            .collect();
        if reversed {
            links.reverse();
        }
        for (rid, bid) in links {
            store
                .link_route_backend(rid, bid)
                .expect("test setup: link inserts");
        }
        let mut streams = vec![
            crate::models::sample_stream(
                "s1-fixed",
                "ldap",
                crate::models::StreamProtocol::Tcp,
                389,
            ),
            crate::models::sample_stream(
                "s2-fixed",
                "ldaps",
                crate::models::StreamProtocol::Tcp,
                636,
            ),
        ];
        let mut stream_links: Vec<String> = backends.iter().map(|b| b.id.clone()).collect();
        if reversed {
            streams.reverse();
            stream_links.reverse();
        }
        for s in &streams {
            store.create_stream(s).expect("test setup: stream inserts");
            store
                .set_stream_backends(&s.id, &stream_links)
                .expect("test setup: stream links insert");
        }
        for c in &certs {
            store
                .create_certificate(c)
                .expect("test setup: certificate inserts");
        }
        store
            .create_notification_config(&make_notification("n1-fixed"))
            .expect("test setup: notification inserts");
        let mut settings = store
            .get_global_settings()
            .expect("test setup: settings read");
        settings.custom_security_presets = presets;
        settings.waf_ban_threshold = 7;
        store
            .update_global_settings(&settings)
            .expect("test setup: settings write");
    }

    #[test]
    fn canonical_bytes_are_identical_across_insertion_orders() {
        let store_a = ConfigStore::open_in_memory().expect("test setup: store opens");
        let store_b = ConfigStore::open_in_memory().expect("test setup: store opens");
        populate(&store_a, false);
        populate(&store_b, true);

        let bytes_a = canonical_bytes(&store_a).expect("encode a");
        let bytes_b = canonical_bytes(&store_b).expect("encode b");
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(
            canonical_hash(&store_a).expect("hash a"),
            canonical_hash(&store_b).expect("hash b")
        );
    }

    #[test]
    fn secret_material_is_digested_not_embedded() {
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        populate(&store, false);

        let text = String::from_utf8(canonical_bytes(&store).expect("encode")).expect("utf8");
        // The material itself never appears...
        assert!(!text.contains("canonical-secret-key-material"));
        assert!(!text.contains("canonical-smtp-secret"));
        // ...but its digest does, so drift detection still covers it.
        assert!(text.contains("sha256:"));

        let baseline = canonical_hash(&store).expect("hash");
        let mut certs = store.list_certificates().expect("certs");
        certs.sort_by(|a, b| a.id.cmp(&b.id));
        let mut rotated = certs[0].clone();
        rotated.key_pem =
            "-----BEGIN PRIVATE KEY-----\nrotated-material\n-----END PRIVATE KEY-----".into();
        store
            .update_certificate(&rotated)
            .expect("cert key rotation");
        assert_ne!(
            baseline,
            canonical_hash(&store).expect("hash"),
            "a changed secret must move the fleet hash even though only its digest is encoded"
        );
    }

    #[test]
    fn decode_reports_version_mismatch_before_unknown_fields() {
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        populate(&store, false);
        let bytes = canonical_bytes(&store).expect("encode");

        // A "v2" blob: bumped version AND an unknown field. The error
        // must name the version, not the unknown field.
        let mut root: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        root["version"] = serde_json::json!(CANONICAL_FORMAT_VERSION + 1);
        root.as_object_mut()
            .expect("object")
            .insert("added_in_v2".into(), serde_json::Value::Bool(true));
        let newer = serde_json::to_vec(&root).expect("re-encode");
        let err = decode_canonical(&newer).expect_err("newer version must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("version"), "unexpected error: {msg}");

        // Malformed field on a matching version: the error carries a
        // position, never the offending value.
        let mut root: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        root["global"]["waf_ban_threshold"] = serde_json::json!("not-a-number-sentinel");
        let malformed = serde_json::to_vec(&root).expect("re-encode");
        let err = decode_canonical(&malformed).expect_err("type mismatch must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("line"), "unexpected error: {msg}");
        assert!(
            !msg.contains("not-a-number-sentinel"),
            "decode errors must not embed field values: {msg}"
        );
    }

    /// Compile-time drift gate (Story 9.1 QA): every `GlobalSettings`
    /// field must be explicitly routed - either replicated through
    /// [`CanonicalGlobalSettings`] or deliberately node-local. Adding
    /// a field to `GlobalSettings` fails this destructuring (no `..`)
    /// until the author decides which side it belongs to.
    #[test]
    fn every_global_setting_is_explicitly_routed() {
        let GlobalSettings {
            // Replicated fleet policy (mirrored in CanonicalGlobalSettings).
            default_health_check_interval_s: _,
            cert_warning_days: _,
            cert_critical_days: _,
            max_active_probes: _,
            health_max_concurrent_probes: _,
            loadtest_max_concurrency: _,
            loadtest_max_duration_s: _,
            loadtest_max_rps: _,
            max_global_connections: _,
            ip_blocklist_enabled: _,
            ip_blocklist_source_url: _,
            ip_blocklist_extra_source_urls: _,
            ip_blocklist_refresh_interval_s: _,
            flood_threshold_rps: _,
            flood_strict_rps: _,
            header_timeout_s: _,
            downstream_idle_timeout_s: _,
            waf_ban_threshold: _,
            waf_ban_duration_s: _,
            custom_security_presets: _,
            access_log_retention: _,
            stream_access_log_retention: _,
            waf_event_retention: _,
            sla_purge_enabled: _,
            sla_purge_retention_days: _,
            sla_purge_schedule: _,
            waf_whitelist_ips: _,
            connection_deny_cidrs: _,
            connection_allow_cidrs: _,
            connection_limits_per_ip: _,
            waf_body_scan_max_inflight_bytes: _,
            ai_bot_treat_spoofed_as: _,
            ai_bot_inject_headers: _,
            password_min_length: _,
            password_require_complexity: _,
            audit_log_retention_days: _,
            bot_stash_max_entries: _,
            bot_stash_per_prefix_max: _,
            mirror_max_concurrent_per_route: _,
            mirror_max_concurrent_global: _,
            worker_drain_timeout_s: _,
            stream_listen_socket_cap: _,
            stream_transfer_on_upgrade: _,
            stream_transfer_timeout_ms: _,
            // Node-local by decision (module doc lists the rationale).
            management_port: _,
            log_level: _,
            trusted_proxies: _,
            proxy_protocol_http: _,
            proxy_protocol_https: _,
            proxy_protocol_trusted_cidrs: _,
            otlp_endpoint: _,
            otlp_protocol: _,
            otlp_service_name: _,
            otlp_sampling_ratio: _,
            geoip_db_path: _,
            geoip_auto_update_enabled: _,
            asn_db_path: _,
            asn_auto_update_enabled: _,
            cert_export_enabled: _,
            cert_export_dir: _,
            cert_export_owner_uid: _,
            cert_export_group_gid: _,
            cert_export_file_mode: _,
            cert_export_dir_mode: _,
            bot_hmac_secret_hex: _,
            upgrade_signing_pubkey_path: _,
            metrics_require_auth: _,
            prometheus_scrape_token: _,
            management_cert_pem_path: _,
            management_key_pem_path: _,
            syslog_endpoint: _,
            syslog_transport: _,
            syslog_facility: _,
            syslog_severity_access: _,
            syslog_severity_waf: _,
            syslog_severity_audit: _,
            syslog_access_enabled: _,
            syslog_waf_enabled: _,
            syslog_audit_enabled: _,
            syslog_capture_enabled: _,
            syslog_stream_enabled: _,
            syslog_tls_ca_pem: _,
            syslog_tls_client_cert_pem: _,
            syslog_tls_client_key_pem: _,
            syslog_extra_sd: _,
            otlp_logs_enabled: _,
            otlp_logs_auth_header: _,
            otlp_logs_access_enabled: _,
            otlp_logs_waf_enabled: _,
            otlp_logs_audit_enabled: _,
            otlp_logs_capture_enabled: _,
            otlp_logs_stream_enabled: _,
            // The automation listener only ever runs on a control
            // plane (a follower refuses to start it), and the set of
            // machines allowed to reach THIS node's socket is a
            // property of where the node sits, not of fleet policy.
            automation_allowed_cidrs: _,
        } = GlobalSettings::default();
    }

    #[test]
    fn the_node_local_list_and_the_blob_split_the_settings_document_exactly() {
        // The list the API publishes and the fields the blob carries
        // must partition the document: a field on neither side would be
        // one the dashboard labels fleet-wide while no node receives it.
        let settings = GlobalSettings::default();
        let document = serialised_field_names(&settings);
        let replicated = serialised_field_names(&CanonicalGlobalSettings::from(&settings));
        let node_local = node_local_setting_fields();
        assert!(
            !node_local.is_empty() && !replicated.is_empty(),
            "a side came back empty; the serialisation went blind"
        );
        for field in &replicated {
            assert!(
                document.contains(field),
                "the blob carries `{field}`, which the settings document does not name: \
                 a rename on one side splits the document wrongly"
            );
            assert!(!node_local.contains(field), "`{field}` is on both sides");
        }
        for field in &document {
            assert!(
                replicated.contains(field) != node_local.contains(field),
                "`{field}` is on neither side or on both"
            );
        }

        // And the split is the one replication applies, run on every
        // toggle: flipping a node-local one leaves the projection as it
        // was, flipping a replicated one moves it.
        let baseline = CanonicalGlobalSettings::from(&settings);
        let document_value = serde_json::to_value(&settings).expect("settings serialise");
        let mut toggles = 0;
        for (field, value) in document_value.as_object().expect("an object") {
            let Some(flag) = value.as_bool() else {
                continue;
            };
            toggles += 1;
            let mut flipped = document_value.clone();
            flipped[field] = serde_json::json!(!flag);
            let flipped: GlobalSettings =
                serde_json::from_value(flipped).expect("settings deserialise");
            let moved = CanonicalGlobalSettings::from(&flipped) != baseline;
            assert_eq!(
                moved,
                replicated.contains(field),
                "`{field}`: the projection and the node-local list disagree"
            );
        }
        assert!(toggles > 0, "no boolean setting found; the walk went blind");
    }

    #[test]
    fn every_replicated_cidr_setting_is_validated() {
        let settings = GlobalSettings::default();
        let canonical = CanonicalGlobalSettings::from(&settings);
        let covered: Vec<&str> = canonical.cidr_lists().iter().map(|(f, _)| *f).collect();
        let value = serde_json::to_value(&canonical).expect("canonical settings serialise");
        let object = value.as_object().expect("canonical settings are an object");

        // Whatever `GlobalSettings` calls an address list and the blob
        // carries, `prepare_replica` must be able to refuse. The two
        // enumerations are tied here rather than by memory.
        for (field, _) in settings.cidr_lists() {
            if object.contains_key(field) {
                assert!(
                    covered.contains(&field),
                    "`{field}` rides the canonical blob but \
                     `CanonicalGlobalSettings::cidr_lists` does not name it, so a malformed \
                     entry replicates unchecked"
                );
            }
        }

        for field in covered {
            assert!(
                object.contains_key(field),
                "`{field}` is enumerated but the blob does not carry it any more"
            );
        }
    }

    #[test]
    fn node_local_fields_are_absent_from_canonical_bytes() {
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        populate(&store, false);
        let mut settings = store.get_global_settings().expect("settings read");
        settings.bot_hmac_secret_hex = "feedfacefeedfacefeedfacefeedface".into();
        settings.cert_export_dir = Some("/var/lib/lorica-export-nodelocal".into());
        settings.syslog_endpoint = Some("collector.internal.example.org:6514".into());
        store
            .update_global_settings(&settings)
            .expect("settings write");

        let text = String::from_utf8(canonical_bytes(&store).expect("encode")).expect("utf8");
        assert!(!text.contains("feedfacefeedfacefeedfacefeedface"));
        assert!(!text.contains("lorica-export-nodelocal"));
        assert!(!text.contains("collector.internal.example.org"));
        // Field names are excluded too, not just the values.
        assert!(!text.contains("bot_hmac_secret_hex"));
        assert!(!text.contains("cert_export_dir"));
        assert!(!text.contains("syslog_endpoint"));
    }

    #[test]
    fn decode_rejects_unknown_fields() {
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        populate(&store, false);
        let bytes = canonical_bytes(&store).expect("encode");
        assert!(decode_canonical(&bytes).is_ok());

        // Unknown field at the blob root.
        let mut root: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        root.as_object_mut().expect("object").insert(
            "added_in_a_newer_schema".into(),
            serde_json::Value::Bool(true),
        );
        let tampered = serde_json::to_vec(&root).expect("re-encode");
        assert!(decode_canonical(&tampered).is_err());

        // Unknown field nested inside an embedded model struct.
        let mut root: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        root["routes"][0]
            .as_object_mut()
            .expect("route object")
            .insert("new_security_toggle".into(), serde_json::Value::Bool(true));
        let tampered = serde_json::to_vec(&root).expect("re-encode");
        assert!(decode_canonical(&tampered).is_err());
    }

    #[test]
    fn hash_tracks_replicated_changes_and_ignores_node_local_ones() {
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        populate(&store, false);
        let baseline = canonical_hash(&store).expect("hash");

        // Node-local change: no hash movement.
        let mut settings = store.get_global_settings().expect("settings read");
        settings.log_level = "debug".into();
        store
            .update_global_settings(&settings)
            .expect("settings write");
        assert_eq!(baseline, canonical_hash(&store).expect("hash"));

        // Replicated change: hash moves.
        let mut settings = store.get_global_settings().expect("settings read");
        settings.waf_ban_threshold += 1;
        store
            .update_global_settings(&settings)
            .expect("settings write");
        assert_ne!(baseline, canonical_hash(&store).expect("hash"));
    }
}
