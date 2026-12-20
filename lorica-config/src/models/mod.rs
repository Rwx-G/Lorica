//! Domain models shared across the `lorica-config` crate and its
//! consumers. Grouped into per-entity submodules and re-exported here
//! so that `lorica_config::models::<Type>` paths keep working.

mod adcs_authority;
mod ai_crawler;
mod automation_environment;
mod automation_token;
mod backend;
mod capture;
mod cert_export_acl;
mod certificate;
mod cluster;
mod compression;
mod enums;
mod health_check;
mod hostname_pattern;
mod loadtest;
mod notification;
mod oidc_issuer;
mod preferences;
mod probes;
mod route;
mod route_protection_record;
mod settings;
mod sla;
mod stream;

#[cfg(test)]
mod tests;

pub use adcs_authority::{
    canonical_dns_name, validate_template_name, AdcsAuthority, AdcsKeyType, AdcsSubjectDefaults,
    AllowedSuffix, ADCS_ALLOWED_TEMPLATES_MAX, ADCS_TEMPLATE_NAME_MAX_LEN,
};
#[cfg(test)]
pub(crate) use adcs_authority::{sample_adcs_authority, ADCS_FIXTURE_SENTINEL};
pub use ai_crawler::{
    CustomCrawler, CustomVerification, CUSTOM_CRAWLER_MAX_CIDRS, CUSTOM_CRAWLER_MAX_COUNT,
};
pub use automation_environment::{
    may_access, validate_environment_name, AutomationEnvironment, CertificateMode,
    EnvironmentOwner, ManagedBy, OwnerKind, PipelineIdentity, AUTOMATION_ENVIRONMENT_LABEL_MAX_LEN,
    AUTOMATION_ENVIRONMENT_MAX_LABELS, AUTOMATION_ENVIRONMENT_NAME_MAX_LEN,
    AUTOMATION_ENVIRONMENT_SHARED_LABEL, AUTOMATION_ENVIRONMENT_SHARED_VALUE,
    AUTOMATION_MAX_BACKENDS_PER_ENVIRONMENT, AUTOMATION_MAX_ENVIRONMENTS_PER_PRINCIPAL,
};
pub use automation_token::{
    automation_public_id_is_valid, automation_secret_hmac_hex, dummy_automation_secret_hmac_hex,
    mint_automation_token, parse_automation_token, validate_automation_grants,
    verify_automation_secret, AutomationMintError, AutomationScope, AutomationToken,
    AutomationTokenFormatError, MintedAutomationToken, ParsedAutomationToken,
    AUTOMATION_SETTINGS_WRITE_MAX_LIFETIME_DAYS, AUTOMATION_TOKEN_DEFAULT_LIFETIME_DAYS,
    AUTOMATION_TOKEN_DEFAULT_MAX_TTL_SECONDS, AUTOMATION_TOKEN_HMAC_KEY_LEN,
    AUTOMATION_TOKEN_MAX_TTL_SECONDS_CAP, AUTOMATION_TOKEN_PUBLIC_ID_LEN,
    AUTOMATION_TOKEN_SECRET_LEN, AUTOMATION_TOKEN_SUBJECT,
};
pub use backend::{
    backend_address_host, backend_address_port, Backend, RouteBackend,
    BACKEND_HEALTH_CHECK_INTERVAL_S_MAX, BACKEND_HEALTH_CHECK_INTERVAL_S_MIN, BACKEND_WEIGHT_MAX,
    BACKEND_WEIGHT_MIN, CIRCUIT_BREAKER_COOLDOWN_S, CIRCUIT_BREAKER_FAILURE_THRESHOLD,
};
pub use capture::{
    CaptureEmit, CaptureLimits, CaptureMatch, CaptureOutput, CaptureRedaction, CaptureRule,
    CaptureScope, HeaderMatch, StatusMatch, CAPTURE_BODY_MAX_BYTES_CAP,
    CAPTURE_DEFAULT_BODY_MAX_BYTES, CAPTURE_DEFAULT_MAX_CAPTURES, CAPTURE_DEFAULT_RATE_PER_MINUTE,
    CAPTURE_DEFAULT_TTL_SECONDS, CAPTURE_MAX_CAPTURES_CAP, CAPTURE_PATTERN_MAX_LEN,
    CAPTURE_TTL_SECONDS_CAP,
};
pub use cert_export_acl::{resolve as resolve_cert_export_acl, CertExportAcl};
pub use certificate::{
    resolve_certificate_for_hostname, wildcard_patterns_an_operator_could_provision, Certificate,
    CertificateRenewal, CertificateSource, DnsProvider, RenewalOutcome,
};
pub use cluster::{ClusterIdentity, ClusterNode, JoinToken, NodeStatus, RevokedSerial, TokenState};
pub use compression::{
    default_compression_encodings, default_compression_level, validate_compression_settings,
    CompressionEncoding, DEFAULT_COMPRESSION_LEVEL,
};
pub use enums::{
    HeaderMatchType, HealthStatus, LifecycleState, LoadBalancing, NotificationChannel,
    PathMatchType, PreferenceValue, ProxyProtocolMode, Role, WafMode,
};
pub use health_check::{
    default_probe_timeout_ms, Exchange, Expectation, HealthCheck, MatchAnchor, Payload,
    TcpCheckTemplateName, UdpCheckTemplateName, EXPECT_MAX_ALTERNATIVES, EXPECT_MAX_BYTES,
    PROBE_READ_MAX_BYTES, PROBE_TIMEOUT_MS_DEFAULT, PROBE_TIMEOUT_MS_MAX, PROBE_TIMEOUT_MS_MIN,
    SEND_MAX_BYTES,
};
pub use hostname_pattern::{matches_any_depth, matches_one_label, specificity};
pub use loadtest::{
    LoadTestComparison, LoadTestConfig, LoadTestResult, LOAD_TEST_CONCURRENCY_MAX,
    LOAD_TEST_CONCURRENCY_MIN, LOAD_TEST_DURATION_S_MAX, LOAD_TEST_DURATION_S_MIN,
    LOAD_TEST_ERROR_THRESHOLD_PCT_MAX, LOAD_TEST_ERROR_THRESHOLD_PCT_MIN, LOAD_TEST_METHODS,
    LOAD_TEST_RPS_MAX, LOAD_TEST_RPS_MIN, SAFE_LIMIT_CONCURRENCY, SAFE_LIMIT_DURATION_S,
    SAFE_LIMIT_RPS,
};
pub use notification::NotificationConfig;
pub use oidc_issuer::{
    bound_claim_matches, OidcIssuer, OIDC_AUDIENCE_MAX_LEN, OIDC_BOOLEAN_BOUND_CLAIMS,
    OIDC_BOUND_CLAIM_NAMES, OIDC_BOUND_CLAIM_VALUE_MAX_LEN, OIDC_BOUND_CLAIM_WITH_GLOB,
    OIDC_ISSUER_DEFAULT_JWKS_PATH, OIDC_ISSUER_URL_MAX_LEN, OIDC_OWNERSHIP_BOUND_CLAIMS,
};
pub use preferences::{User, UserPreference, CREATABLE_PREFERENCE_KEYS};
pub use probes::{
    ProbeConfig, ProbeResultRow, PROBE_EXPECTED_STATUS_MAX, PROBE_EXPECTED_STATUS_MIN,
    PROBE_INTERVAL_S_MAX, PROBE_INTERVAL_S_MIN, PROBE_METHODS, PROBE_PATH_MAX_BYTES,
    PROBE_REQUEST_TIMEOUT_MS_MAX, PROBE_REQUEST_TIMEOUT_MS_MIN,
};
pub use route::{
    organizations_admitted, validate_node_selector_names, AiBotPolicy, BotBypassRules,
    BotProtectionConfig, BotProtectionMode, ForwardAuthConfig, GeoIpConfig, GeoIpMode, HeaderRule,
    MirrorConfig, MtlsConfig, NamedDefault, PathRule, RateLimit, RateLimitScope,
    ResponseRewriteConfig, ResponseRewriteRule, Route, SpoofedFallback, TrafficSplit,
    ACCESS_LOG_ENABLED_DEFAULT, AUTO_BAN_DURATION_S_DEFAULT, BOT_CAPTCHA_ALPHABET_DEFAULT,
    BOT_COOKIE_TTL_S_DEFAULT, BOT_POW_DIFFICULTY_DEFAULT, CACHE_ENABLED_DEFAULT,
    CACHE_MAX_BYTES_DEFAULT, CACHE_TTL_S_DEFAULT, CASE_INSENSITIVE_PATHS_DEFAULT,
    COMPRESSION_ENABLED_DEFAULT, CONNECT_TIMEOUT_S_DEFAULT, FORCE_HTTPS_DEFAULT,
    FORWARD_AUTH_TIMEOUT_MS_DEFAULT, FORWARD_AUTH_VERDICT_CACHE_TTL_MS_DEFAULT,
    MIRROR_MAX_BODY_BYTES_DEFAULT, MIRROR_SAMPLE_PERCENT_DEFAULT, MIRROR_TIMEOUT_MS_DEFAULT,
    MTLS_REQUIRED_DEFAULT, NODE_SELECTOR_MAX_ENTRIES, PATH_PREFIX_DEFAULT, READ_TIMEOUT_S_DEFAULT,
    RESPONSE_REWRITE_CONTENT_TYPE_PREFIX_DEFAULT, RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT,
    ROUTE_FLAG_DEFAULTS, ROUTE_NUMERIC_DEFAULTS, ROUTE_TEXT_DEFAULTS, SECURITY_HEADERS_DEFAULT,
    SEND_TIMEOUT_S_DEFAULT, SERVE_ROBOTS_TXT_DEFAULT, SLOWLORIS_THRESHOLD_MS_DEFAULT,
    STALE_IF_ERROR_S_DEFAULT, STALE_WHILE_REVALIDATE_S_DEFAULT, STICKY_SESSION_DEFAULT,
    WAF_BODY_SCAN_MAX_BYTES_DEFAULT, WAF_ENABLED_DEFAULT, WEBSOCKET_ENABLED_DEFAULT,
};
pub use route_protection_record::RouteProtectionRecord;
pub use settings::{
    builtin_security_presets, resolve_security_preset, GlobalSettings, SecurityHeaderPreset,
    DEFAULT_DOWNSTREAM_IDLE_TIMEOUT_S, DEFAULT_HEADER_TIMEOUT_S, MAX_HEADER_TIMEOUT_S,
};
pub use sla::{
    SlaBucket, SlaConfig, SlaSummary, StreamSlaBucket, StreamSlaConfig, StreamSlaSummary,
};
#[cfg(test)]
pub(crate) use stream::tests::{
    backend as sample_stream_backend,
    every_engine_setting_off_default as sample_stream_off_default, stream as sample_stream,
    stream_id as sample_stream_id,
};
pub use stream::{
    binds_here, binds_here_when_enabled, canonical_server_name, check_backend_attachments,
    check_backend_attachments_tolerating_check_fit, check_range_close_backends,
    health_check_misfits, is_canonical_stream_id, is_unexposed_udp_listen_address,
    udp_exposure_check, AttachmentConflict, AttachmentRule, AttachmentSnapshot, DatagramDropReason,
    NodeRole, OnUdp, Stream, StreamBackend, StreamEndKind, StreamEndReason, StreamMatchRule,
    StreamMatcher, StreamMatcherKind, StreamProtocol, StreamProxyProtocol, StreamRefusal,
    StreamTlsMode, StreamTlsTerminate, StreamUpstreamTls, TcpEngineField, UdpSettings,
    UpgradePolicy, UpstreamServerName, STREAM_ID_LEN, STREAM_NAME_MAX_LEN, STREAM_PORT_RANGE_MAX,
    TCP_ENGINE_FIELDS, UDP_EXPOSED_SOURCE_SESSION_CAP_MAX,
};
#[cfg(test)]
pub(crate) use stream::{sample_detect_rule, sample_detect_stream, sample_tls_stream};
