use std::collections::HashMap;

use super::*;

// ---- LoadBalancing ----

#[test]
fn test_load_balancing_round_trip() {
    use strum::VariantArray as _;
    for variant in LoadBalancing::VARIANTS {
        let spelled = variant.as_str();
        assert_eq!(
            spelled
                .parse::<LoadBalancing>()
                .expect("test setup: parses"),
            *variant
        );
        assert_eq!(
            serde_json::to_value(variant).expect("serialises"),
            serde_json::json!(spelled),
            "serde and strum spell {variant:?} alike"
        );
        assert_eq!(
            serde_json::from_value::<LoadBalancing>(serde_json::json!(spelled))
                .expect("deserialises"),
            *variant
        );
    }
    // The stored and wire spelling of the variant Story 12.13 added.
    assert_eq!(LoadBalancing::P2c.as_str(), "p2c");
}

#[test]
fn test_load_balancing_unknown() {
    assert!("unknown".parse::<LoadBalancing>().is_err());
}

// ---- WafMode ----

#[test]
fn test_waf_mode_round_trip() {
    for (s, variant) in [
        ("detection", WafMode::Detection),
        ("blocking", WafMode::Blocking),
    ] {
        assert_eq!(s.parse::<WafMode>().expect("test setup: parses"), variant);
        assert_eq!(variant.as_str(), s);
    }
}

#[test]
fn test_waf_mode_unknown() {
    assert!("permissive".parse::<WafMode>().is_err());
}

// ---- HealthStatus ----

#[test]
fn test_health_status_round_trip() {
    for (s, variant) in [
        ("healthy", HealthStatus::Healthy),
        ("degraded", HealthStatus::Degraded),
        ("down", HealthStatus::Down),
        ("unknown", HealthStatus::Unknown),
    ] {
        assert_eq!(
            s.parse::<HealthStatus>().expect("test setup: parses"),
            variant
        );
        assert_eq!(variant.as_str(), s);
    }
}

#[test]
fn test_health_status_unknown() {
    assert_eq!(
        "unknown"
            .parse::<HealthStatus>()
            .expect("test setup: parses"),
        HealthStatus::Unknown
    );
    assert!("invalid_status".parse::<HealthStatus>().is_err());
}

// ---- LifecycleState ----

#[test]
fn test_lifecycle_state_round_trip() {
    for (s, variant) in [
        ("normal", LifecycleState::Normal),
        ("closing", LifecycleState::Closing),
        ("closed", LifecycleState::Closed),
    ] {
        assert_eq!(
            s.parse::<LifecycleState>().expect("test setup: parses"),
            variant
        );
        assert_eq!(variant.as_str(), s);
    }
}

#[test]
fn test_lifecycle_state_unknown() {
    assert!("draining".parse::<LifecycleState>().is_err());
}

// ---- NotificationChannel ----

#[test]
fn test_notification_channel_round_trip() {
    for (s, variant) in [
        ("email", NotificationChannel::Email),
        ("webhook", NotificationChannel::Webhook),
        ("slack", NotificationChannel::Slack),
    ] {
        assert_eq!(
            s.parse::<NotificationChannel>()
                .expect("test setup: parses"),
            variant
        );
        assert_eq!(variant.as_str(), s);
    }
}

#[test]
fn test_notification_channel_unknown() {
    assert!("sms".parse::<NotificationChannel>().is_err());
}

// ---- PreferenceValue ----

#[test]
fn test_preference_value_round_trip() {
    for (s, variant) in [
        ("never", PreferenceValue::Never),
        ("always", PreferenceValue::Always),
        ("once", PreferenceValue::Once),
    ] {
        assert_eq!(
            s.parse::<PreferenceValue>().expect("test setup: parses"),
            variant
        );
        assert_eq!(variant.as_str(), s);
    }
}

#[test]
fn test_preference_value_unknown() {
    assert!("sometimes".parse::<PreferenceValue>().is_err());
}

// ---- GlobalSettings ----

#[test]
fn test_global_settings_defaults() {
    let settings = GlobalSettings::default();
    assert_eq!(settings.management_port, 9443);
    assert_eq!(settings.log_level, "info");
    assert_eq!(settings.default_health_check_interval_s, 10);
    assert_eq!(settings.cert_warning_days, 30);
    assert_eq!(settings.cert_critical_days, 7);
}

#[test]
fn test_global_settings_serde_round_trip() {
    let settings = GlobalSettings::default();
    let json = serde_json::to_string(&settings).expect("test setup: serializes to string");
    let deserialized: GlobalSettings =
        serde_json::from_str(&json).expect("test setup: deserializes from str");
    assert_eq!(deserialized.management_port, settings.management_port);
    assert_eq!(deserialized.log_level, settings.log_level);
}

#[test]
fn test_global_settings_cert_day_defaults_on_missing() {
    let json =
        r#"{"management_port":9443,"log_level":"info","default_health_check_interval_s":10}"#;
    let settings: GlobalSettings =
        serde_json::from_str(json).expect("test setup: deserializes from str");
    assert_eq!(settings.cert_warning_days, 30);
    assert_eq!(settings.cert_critical_days, 7);
}

#[test]
fn test_global_settings_custom_presets_default_empty() {
    let settings = GlobalSettings::default();
    assert!(settings.custom_security_presets.is_empty());
}

#[test]
fn test_global_settings_custom_presets_deserialized_on_missing() {
    let json =
        r#"{"management_port":9443,"log_level":"info","default_health_check_interval_s":10}"#;
    let settings: GlobalSettings =
        serde_json::from_str(json).expect("test setup: deserializes from str");
    assert!(settings.custom_security_presets.is_empty());
}

// ---- SecurityHeaderPreset ----

#[test]
fn test_builtin_security_presets_names() {
    let presets = builtin_security_presets();
    let names: Vec<&str> = presets.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["strict", "moderate", "none"]);
}

#[test]
fn test_builtin_strict_preset_has_expected_headers() {
    let presets = builtin_security_presets();
    let strict = presets
        .iter()
        .find(|p| p.name == "strict")
        .expect("test setup: find yields element");
    assert!(strict.headers.contains_key("Strict-Transport-Security"));
    assert!(strict.headers.contains_key("X-Frame-Options"));
    assert!(strict.headers.contains_key("Content-Security-Policy"));
    assert!(strict.headers.contains_key("Permissions-Policy"));
    assert_eq!(strict.headers["X-Frame-Options"], "DENY");
}

#[test]
fn test_builtin_moderate_preset_has_expected_headers() {
    let presets = builtin_security_presets();
    let moderate = presets
        .iter()
        .find(|p| p.name == "moderate")
        .expect("test setup: find yields element");
    assert!(moderate.headers.contains_key("X-Content-Type-Options"));
    assert!(moderate.headers.contains_key("Strict-Transport-Security"));
    assert_eq!(moderate.headers["X-Frame-Options"], "SAMEORIGIN");
}

#[test]
fn test_builtin_none_preset_is_empty() {
    let presets = builtin_security_presets();
    let none = presets
        .iter()
        .find(|p| p.name == "none")
        .expect("test setup: find yields element");
    assert!(none.headers.is_empty());
}

#[test]
fn test_resolve_security_preset_finds_by_name() {
    let presets = builtin_security_presets();
    let found = resolve_security_preset("strict", &presets);
    assert!(found.is_some());
    assert_eq!(found.expect("test setup: value present").name, "strict");
}

#[test]
fn test_resolve_security_preset_returns_none_for_unknown() {
    let presets = builtin_security_presets();
    assert!(resolve_security_preset("nonexistent", &presets).is_none());
}

// ---- SlaConfig ----

#[test]
fn test_sla_config_default_for_route() {
    let config = SlaConfig::default_for_route("route-1");
    assert_eq!(config.route_id, "route-1");
    assert!((config.target_pct - 99.9).abs() < f64::EPSILON);
    assert_eq!(config.max_latency_ms, 500);
    assert_eq!(config.success_status_min, 200);
    assert_eq!(config.success_status_max, 499);
}

#[test]
fn test_sla_config_is_success_within_bounds() {
    let config = SlaConfig::default_for_route("r1");
    assert!(config.is_success(200, 100));
    assert!(config.is_success(301, 400));
    assert!(config.is_success(399, 500)); // exactly at max latency
}

#[test]
fn test_sla_config_is_success_status_out_of_range() {
    let config = SlaConfig::default_for_route("r1");
    assert!(config.is_success(400, 100)); // 400 is within 200-499
    assert!(config.is_success(404, 100)); // 404 is a client error, not backend failure
    assert!(!config.is_success(500, 100)); // 500 is a server error
    assert!(!config.is_success(199, 100)); // 199 < 200
}

#[test]
fn test_sla_config_is_success_latency_exceeded() {
    let config = SlaConfig::default_for_route("r1");
    assert!(!config.is_success(200, 501)); // 501 > 500
    assert!(!config.is_success(200, 10000));
}

#[test]
fn test_sla_config_is_success_both_fail() {
    let config = SlaConfig::default_for_route("r1");
    assert!(!config.is_success(500, 1000));
}

// ---- Route defaults via serde ----

#[test]
fn test_route_serde_defaults_applied() {
    // Minimal JSON that omits all defaulted fields
    let json = r#"{
        "id": "r1",
        "hostname": "test.com",
        "path_prefix": "/",
        "certificate_id": null,
        "load_balancing": "round_robin",
        "waf_enabled": false,
        "waf_mode": "detection",
        "enabled": true,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z"
    }"#;
    let route: Route = serde_json::from_str(json).expect("test setup: deserializes from str");
    assert_eq!(route.security_headers, "moderate");
    assert_eq!(route.connect_timeout_s, 5);
    assert_eq!(route.read_timeout_s, 60);
    assert_eq!(route.send_timeout_s, 60);
    assert!(route.access_log_enabled);
    assert!(route.websocket_enabled);
    assert!(!route.compression_enabled);
    assert!(!route.cache_enabled);
    assert_eq!(route.cache_ttl_s, 300);
    assert_eq!(route.cache_max_bytes, 52428800);
    assert_eq!(route.slowloris_threshold_ms, 5000);
    assert_eq!(route.auto_ban_duration_s, 3600);
    assert!(!route.force_https);
    assert!(route.hostname_aliases.is_empty());
    assert!(route.rate_limit_rps.is_none());
    assert!(route.auto_ban_threshold.is_none());
}

// ---- GlobalSettings defaults via serde ----

#[test]
fn test_global_settings_loadtest_defaults_on_missing() {
    let json =
        r#"{"management_port":9443,"log_level":"info","default_health_check_interval_s":10}"#;
    let settings: GlobalSettings =
        serde_json::from_str(json).expect("test setup: deserializes from str");
    assert_eq!(settings.max_active_probes, 50);
    assert_eq!(settings.loadtest_max_concurrency, 100);
    assert_eq!(settings.loadtest_max_duration_s, 60);
    assert_eq!(settings.loadtest_max_rps, 1000);
}

#[test]
fn test_security_header_preset_serde_round_trip() {
    let preset = SecurityHeaderPreset {
        name: "custom".to_string(),
        headers: HashMap::from([("X-Custom".to_string(), "value".to_string())]),
    };
    let json = serde_json::to_string(&preset).expect("test setup: serializes to string");
    let deserialized: SecurityHeaderPreset =
        serde_json::from_str(&json).expect("test setup: deserializes from str");
    assert_eq!(deserialized.name, "custom");
    assert_eq!(deserialized.headers["X-Custom"], "value");
}

// ---- PathMatchType ----

#[test]
fn test_path_match_type_round_trip() {
    for (s, variant) in [
        ("prefix", PathMatchType::Prefix),
        ("exact", PathMatchType::Exact),
    ] {
        assert_eq!(
            s.parse::<PathMatchType>().expect("test setup: parses"),
            variant
        );
        assert_eq!(variant.as_str(), s);
    }
}

#[test]
fn test_path_match_type_unknown() {
    assert!("regex".parse::<PathMatchType>().is_err());
}

// ---- PathRule ----

#[test]
fn test_path_rule_matches_prefix() {
    let rule = PathRule {
        path: "/api/".to_string(),
        match_type: PathMatchType::Prefix,
        ..Default::default()
    };
    assert!(rule.matches("/api/users", false));
    assert!(rule.matches("/api/", false));
    assert!(!rule.matches("/other", false));
    assert!(!rule.matches("/API/users", false));
    assert!(rule.matches("/API/users", true));
    assert!(rule.matches("/Api/", true));
    assert!(!rule.matches("/api", true));
}

#[test]
fn test_path_rule_matches_exact() {
    let rule = PathRule {
        path: "/health".to_string(),
        match_type: PathMatchType::Exact,
        ..Default::default()
    };
    assert!(rule.matches("/health", false));
    assert!(!rule.matches("/health/check", false));
    assert!(!rule.matches("/healthz", false));
    assert!(!rule.matches("/HEALTH", false));
    assert!(rule.matches("/HEALTH", true));
    assert!(!rule.matches("/HEALTH/check", true));
}

#[test]
fn test_path_rule_reads_encoded_octets_in_either_hex_case() {
    for match_type in [PathMatchType::Exact, PathMatchType::Prefix] {
        let rule = PathRule {
            path: "/caf%C3%A9".to_string(),
            match_type: match_type.clone(),
            ..Default::default()
        };
        for sent in ["/caf%C3%A9", "/caf%c3%a9", "/caf%c3%A9"] {
            assert!(rule.matches(sent, false), "{match_type:?} {sent}");
        }
        // Only the escape's digits fold: the letters around it do not,
        // and `%C3` is not the unencoded text `C3`.
        assert!(!rule.matches("/CAF%c3%a9", false), "{match_type:?}");
        assert!(rule.matches("/CAF%c3%a9", true), "{match_type:?}");
        assert!(!rule.matches("/caf%C3A9", false), "{match_type:?}");
    }
}

// ---- Route::with_path_rule_overrides ----

#[test]
fn test_route_with_path_rule_overrides_applies_some_fields() {
    let now = chrono::Utc::now();
    let route = Route {
        id: "r1".to_string(),
        hostname: "example.com".to_string(),
        path_prefix: "/".to_string(),
        certificate_id: None,
        load_balancing: LoadBalancing::RoundRobin,
        waf_enabled: false,
        waf_mode: WafMode::Detection,
        enabled: true,
        force_https: false,
        redirect_hostname: None,
        redirect_to: None,
        hostname_aliases: vec![],
        proxy_headers: HashMap::new(),
        response_headers: HashMap::new(),
        security_headers: "moderate".to_string(),
        connect_timeout_s: 5,
        read_timeout_s: 60,
        send_timeout_s: 60,
        strip_path_prefix: None,
        add_path_prefix: None,
        path_rewrite_pattern: None,
        path_rewrite_replacement: None,
        access_log_enabled: true,
        proxy_headers_remove: vec![],
        response_headers_remove: vec![],
        max_request_body_bytes: None,
        waf_body_scan_max_bytes: None,
        websocket_enabled: true,
        rate_limit_rps: None,
        rate_limit_burst: None,
        ip_allowlist: vec![],
        ip_denylist: vec![],
        cors_allowed_origins: vec![],
        cors_allowed_methods: vec![],
        cors_max_age_s: None,
        compression_enabled: false,
        compression_encodings: crate::models::default_compression_encodings(),
        compression_gzip_level: crate::models::DEFAULT_COMPRESSION_LEVEL,
        compression_brotli_level: crate::models::DEFAULT_COMPRESSION_LEVEL,
        compression_zstd_level: crate::models::DEFAULT_COMPRESSION_LEVEL,
        retry_attempts: None,
        cache_enabled: false,
        cache_ttl_s: 300,
        cache_max_bytes: 52428800,
        max_connections: None,
        slowloris_threshold_ms: 5000,
        auto_ban_threshold: None,
        auto_ban_duration_s: 3600,
        path_rules: vec![],
        return_status: None,
        sticky_session: false,
        basic_auth_username: None,
        basic_auth_password_hash: None,
        stale_while_revalidate_s: 10,
        stale_if_error_s: 60,
        retry_on_methods: vec![],
        maintenance_mode: false,
        error_page_html: None,
        cache_vary_headers: Vec::new(),
        header_rules: Vec::new(),
        traffic_splits: Vec::new(),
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
    };

    let rule = PathRule {
        path: "/api/".to_string(),
        match_type: PathMatchType::Prefix,
        cache_enabled: Some(true),
        cache_ttl_s: Some(60),
        rate_limit_rps: Some(100),
        return_status: Some(503),
        ..Default::default()
    };

    let overridden = route.with_path_rule_overrides(&rule);
    assert!(overridden.cache_enabled);
    assert_eq!(overridden.cache_ttl_s, 60);
    assert_eq!(overridden.rate_limit_rps, Some(100));
    assert_eq!(overridden.return_status, Some(503));
    // Fields not in the rule remain unchanged
    assert_eq!(overridden.hostname, "example.com");
    assert!(!overridden.force_https);
}

// ---- Story 8.10: legacy -> unified rate-limit shim ----

#[test]
fn from_legacy_follows_ac_capacity_formula() {
    use crate::models::{RateLimit, RateLimitScope};
    // AC #3 formula: capacity = burst.unwrap_or(rps), refill = rps, PerIp.
    let with_burst: RateLimit = RateLimit::from_legacy(10, Some(25));
    assert_eq!(with_burst.capacity, 25);
    assert_eq!(with_burst.refill_per_sec, 10);
    assert_eq!(with_burst.scope, RateLimitScope::PerIp);

    let no_burst: RateLimit = RateLimit::from_legacy(10, None);
    assert_eq!(no_burst.capacity, 10);
    assert_eq!(no_burst.refill_per_sec, 10);
}

#[test]
fn from_legacy_guards_degenerate_zero_burst() {
    use crate::models::RateLimit;
    // A `Some(0)` burst must not collapse the bucket to zero tokens
    // (which would reject every request); it falls back to `rps`.
    let rl: RateLimit = RateLimit::from_legacy(7, Some(0));
    assert_eq!(rl.capacity, 7);
    assert_eq!(rl.refill_per_sec, 7);
}

#[test]
fn effective_rate_limit_synthesises_from_legacy_rps() {
    use crate::models::RateLimitScope;
    // IV1 setup: a route with only `rate_limit_rps=10` enforces the same
    // 10 rps cap through the unified path.
    let mut route = example_route_for_serde();
    route.rate_limit_rps = Some(10);
    route.rate_limit_burst = None;
    let effective = route
        .effective_rate_limit()
        .expect("legacy rps synthesises");
    assert_eq!(effective.capacity, 10);
    assert_eq!(effective.refill_per_sec, 10);
    assert_eq!(effective.scope, RateLimitScope::PerIp);
}

#[test]
fn effective_rate_limit_prefers_structured_over_legacy() {
    use crate::models::{RateLimit, RateLimitScope};
    let mut route = example_route_for_serde();
    route.rate_limit_rps = Some(999);
    route.rate_limit = Some(RateLimit {
        capacity: 5,
        refill_per_sec: 5,
        scope: RateLimitScope::PerRoute,
    });
    let effective = route
        .effective_rate_limit()
        .expect("structured limit present");
    assert_eq!(effective.capacity, 5);
    assert_eq!(effective.refill_per_sec, 5);
    assert_eq!(effective.scope, RateLimitScope::PerRoute);
}

#[test]
fn effective_rate_limit_none_when_disabled() {
    let mut route = example_route_for_serde();
    route.rate_limit_rps = None;
    route.rate_limit = None;
    assert!(route.effective_rate_limit().is_none());
    // `rate_limit_rps = 0` means "no limit", not "reject everything".
    route.rate_limit_rps = Some(0);
    assert!(route.effective_rate_limit().is_none());
}

#[test]
fn path_rule_override_reaches_unified_path() {
    use crate::models::{PathMatchType, PathRule, RateLimit, RateLimitScope};
    // IV2: a route carrying a `rate_limit` struct plus a path rule that
    // overrides `rate_limit_rps=100` must apply the 100 rps cap on the
    // matched path (previously the struct silently won).
    let mut route = example_route_for_serde();
    route.rate_limit = Some(RateLimit {
        capacity: 10,
        refill_per_sec: 10,
        scope: RateLimitScope::PerIp,
    });
    let rule = PathRule {
        path: "/api/".to_string(),
        match_type: PathMatchType::Prefix,
        rate_limit_rps: Some(100),
        ..Default::default()
    };
    let overridden = route.with_path_rule_overrides(&rule);
    let effective = overridden
        .effective_rate_limit()
        .expect("override synthesises a limit");
    assert_eq!(effective.refill_per_sec, 100);
    assert_eq!(effective.capacity, 100);
}

#[test]
fn effective_rate_limit_with_rule_matches_the_overridden_route() {
    use crate::models::{PathRule, RateLimit, RateLimitScope};
    // The limiter resolves a path rule's limit without cloning the
    // route; the route snapshot later stages read is the clone. Every
    // combination of route-level and rule-level fields must give both
    // the same answer.
    let structured_options = [
        None,
        Some(RateLimit {
            capacity: 7,
            refill_per_sec: 3,
            scope: RateLimitScope::PerRoute,
        }),
    ];
    let field_options = [None, Some(0), Some(4), Some(40)];
    for structured in &structured_options {
        for route_rps in field_options {
            for route_burst in field_options {
                for rule_rps in field_options {
                    for rule_burst in field_options {
                        let mut route = example_route_for_serde();
                        route.rate_limit = structured.clone();
                        route.rate_limit_rps = route_rps;
                        route.rate_limit_burst = route_burst;
                        let rule = PathRule {
                            path: "/p".to_string(),
                            rate_limit_rps: rule_rps,
                            rate_limit_burst: rule_burst,
                            ..Default::default()
                        };
                        assert_eq!(
                            route.effective_rate_limit_with(&rule),
                            route.with_path_rule_overrides(&rule).effective_rate_limit(),
                            "route ({structured:?}, {route_rps:?}, {route_burst:?}) \
                             rule ({rule_rps:?}, {rule_burst:?})"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn effective_rate_limit_with_rule_overrides_legacy_route() {
    use crate::models::{PathRule, RateLimit, RateLimitScope};
    let mut route = example_route_for_serde();
    route.rate_limit_rps = Some(20);
    route.rate_limit_burst = Some(5);
    let rule = PathRule {
        path: "/login".to_string(),
        rate_limit_rps: Some(2),
        rate_limit_burst: Some(3),
        ..Default::default()
    };
    assert_eq!(
        route.effective_rate_limit_with(&rule),
        Some(RateLimit {
            capacity: 3,
            refill_per_sec: 2,
            scope: RateLimitScope::PerIp,
        })
    );
    // An `rps` of 0 on the rule lifts the limit for that path.
    let unlimited = PathRule {
        path: "/health".to_string(),
        rate_limit_rps: Some(0),
        ..Default::default()
    };
    assert_eq!(route.effective_rate_limit_with(&unlimited), None);
}

#[test]
fn matching_path_rule_returns_first_match_with_its_index() {
    use crate::models::{PathMatchType, PathRule};
    let mut route = example_route_for_serde();
    route.path_rules = vec![
        PathRule {
            path: "/api/v2".to_string(),
            match_type: PathMatchType::Exact,
            ..Default::default()
        },
        PathRule {
            path: "/api/".to_string(),
            match_type: PathMatchType::Prefix,
            rate_limit_rps: Some(1),
            ..Default::default()
        },
        PathRule {
            path: "/api/v2/".to_string(),
            match_type: PathMatchType::Prefix,
            ..Default::default()
        },
    ];
    let (index, rule) = route
        .matching_path_rule("/api/v2/users")
        .expect("prefix rule matches");
    assert_eq!(index, 1, "first match wins, even over a longer prefix");
    assert!(rule.overrides_rate_limit());
    assert_eq!(route.matching_path_rule("/api/v2").map(|(i, _)| i), Some(0));
    assert!(route.matching_path_rule("/static").is_none());
    assert!(!route.path_rules[0].overrides_rate_limit());
}

#[test]
fn legacy_route_keeps_auto_ban_config_for_unified_path() {
    // AC #4: auto-ban escalation reads the route-level
    // `auto_ban_threshold` / `auto_ban_duration_s` directly, so a legacy
    // route routed through the shim keeps those settings and still
    // escalates repeat offenders on the unified path.
    let mut route = example_route_for_serde();
    route.rate_limit_rps = Some(1);
    route.auto_ban_threshold = Some(3);
    route.auto_ban_duration_s = 120;
    assert!(route.effective_rate_limit().is_some());
    assert_eq!(route.auto_ban_threshold, Some(3));
    assert_eq!(route.auto_ban_duration_s, 120);
}

// ---------------------------------------------------------------------------
// RateLimit (WPAR-1 Phase 3) serde + default coverage.
// ---------------------------------------------------------------------------

#[test]
fn rate_limit_scope_serde_snake_case() {
    use crate::models::RateLimitScope;
    assert_eq!(
        serde_json::to_string(&RateLimitScope::PerIp).unwrap(),
        "\"per_ip\""
    );
    assert_eq!(
        serde_json::to_string(&RateLimitScope::PerRoute).unwrap(),
        "\"per_route\""
    );
    let parsed: RateLimitScope = serde_json::from_str("\"per_ip\"").unwrap();
    assert_eq!(parsed, RateLimitScope::PerIp);
    let parsed: RateLimitScope = serde_json::from_str("\"per_route\"").unwrap();
    assert_eq!(parsed, RateLimitScope::PerRoute);
}

#[test]
fn rate_limit_scope_default_is_per_ip() {
    use crate::models::RateLimitScope;
    assert_eq!(RateLimitScope::default(), RateLimitScope::PerIp);
}

#[test]
fn rate_limit_struct_roundtrips() {
    use crate::models::{RateLimit, RateLimitScope};
    let rl = RateLimit {
        capacity: 100,
        refill_per_sec: 10,
        scope: RateLimitScope::PerRoute,
    };
    let json = serde_json::to_string(&rl).unwrap();
    assert!(json.contains("\"per_route\""));
    let back: RateLimit = serde_json::from_str(&json).unwrap();
    assert_eq!(back.capacity, 100);
    assert_eq!(back.refill_per_sec, 10);
    assert_eq!(back.scope, RateLimitScope::PerRoute);
}

#[test]
fn rate_limit_scope_defaults_when_missing() {
    use crate::models::{RateLimit, RateLimitScope};
    // Operator-friendly: scope can be omitted and falls back to per_ip.
    let json = r#"{"capacity":50,"refill_per_sec":5}"#;
    let rl: RateLimit = serde_json::from_str(json).unwrap();
    assert_eq!(rl.capacity, 50);
    assert_eq!(rl.refill_per_sec, 5);
    assert_eq!(rl.scope, RateLimitScope::PerIp);
}

fn example_route_for_serde() -> Route {
    let now = chrono::Utc::now();
    Route {
        id: "r1".to_string(),
        hostname: "example.com".to_string(),
        path_prefix: "/".to_string(),
        certificate_id: None,
        load_balancing: LoadBalancing::RoundRobin,
        waf_enabled: false,
        waf_mode: WafMode::Detection,
        enabled: true,
        force_https: false,
        redirect_hostname: None,
        redirect_to: None,
        hostname_aliases: vec![],
        proxy_headers: HashMap::new(),
        response_headers: HashMap::new(),
        security_headers: "moderate".to_string(),
        connect_timeout_s: 5,
        read_timeout_s: 60,
        send_timeout_s: 60,
        strip_path_prefix: None,
        add_path_prefix: None,
        path_rewrite_pattern: None,
        path_rewrite_replacement: None,
        access_log_enabled: true,
        proxy_headers_remove: vec![],
        response_headers_remove: vec![],
        max_request_body_bytes: None,
        waf_body_scan_max_bytes: None,
        websocket_enabled: true,
        rate_limit_rps: None,
        rate_limit_burst: None,
        ip_allowlist: vec![],
        ip_denylist: vec![],
        cors_allowed_origins: vec![],
        cors_allowed_methods: vec![],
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
        slowloris_threshold_ms: 5_000,
        auto_ban_threshold: None,
        auto_ban_duration_s: 3_600,
        path_rules: vec![],
        return_status: None,
        sticky_session: false,
        basic_auth_username: None,
        basic_auth_password_hash: None,
        stale_while_revalidate_s: 0,
        stale_if_error_s: 0,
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

#[test]
fn route_rate_limit_is_skipped_when_none() {
    // The `skip_serializing_if = "Option::is_none"` keeps older tooling
    // and dashboards happy - a route without rate_limit does not leak
    // a `"rate_limit": null` field.
    let route = example_route_for_serde();
    assert!(route.rate_limit.is_none());
    let json = serde_json::to_string(&route).unwrap();
    assert!(
        !json.contains("\"rate_limit\""),
        "rate_limit should be omitted when None, got: {json}"
    );
}

#[test]
fn route_rate_limit_roundtrips_via_json() {
    use crate::models::{RateLimit, RateLimitScope};
    let mut route = example_route_for_serde();
    route.rate_limit = Some(RateLimit {
        capacity: 200,
        refill_per_sec: 20,
        scope: RateLimitScope::PerIp,
    });
    let json = serde_json::to_string(&route).unwrap();
    let back: Route = serde_json::from_str(&json).unwrap();
    assert_eq!(back.rate_limit.as_ref().map(|r| r.capacity), Some(200));
    assert_eq!(back.rate_limit.as_ref().map(|r| r.refill_per_sec), Some(20));
    assert_eq!(
        back.rate_limit.as_ref().map(|r| r.scope),
        Some(RateLimitScope::PerIp)
    );
}

#[test]
fn a_route_display_name_is_its_host_and_any_path_prefix() {
    let mut route = example_route_for_serde();
    route.hostname = "app.example.com".to_string();
    for (prefix, name) in [
        ("/", "app.example.com"),
        ("", "app.example.com"),
        ("/api", "app.example.com/api"),
    ] {
        route.path_prefix = prefix.to_string();
        assert_eq!(route.display_name(), name, "{prefix:?}");
    }
}
