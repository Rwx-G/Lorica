#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use std::str::FromStr;

    use chrono::{Timelike, Utc};
    use tempfile::NamedTempFile;

    use crate::export::export_to_toml;
    use crate::import::{import_to_store, parse_toml};
    use crate::models::*;
    use crate::store::{new_id, ConfigStore};

    fn make_route() -> Route {
        let now = Utc::now();
        Route {
            id: new_id(),
            hostname: "example.com".into(),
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
            created_at: now,
            updated_at: now,
        }
    }

    fn make_backend() -> Backend {
        let now = Utc::now();
        Backend {
            id: new_id(),
            address: "192.168.1.10:8080".into(),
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
            managed_by: None,
            tls_sni: None,
            h2_upstream: false,
            created_at: now,
            updated_at: now,
        }
    }

    fn make_certificate() -> Certificate {
        let now = Utc::now();
        Certificate {
            id: new_id(),
            domain: "example.com".into(),
            san_domains: vec!["www.example.com".into()],
            fingerprint: "sha256:abc123".into(),
            cert_pem: "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----".into(),
            key_pem: "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----".into(),
            issuer: "Let's Encrypt".into(),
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

    fn make_dns_provider() -> DnsProvider {
        DnsProvider {
            id: new_id(),
            name: "Test OVH Provider".into(),
            provider_type: "ovh".into(),
            config:
                r#"{"provider":"ovh","api_token":"ak","api_secret":"as","ovh_consumer_key":"ck"}"#
                    .into(),
            created_at: Utc::now(),
        }
    }

    fn make_notification_config() -> NotificationConfig {
        NotificationConfig {
            id: new_id(),
            channel: NotificationChannel::Email,
            enabled: true,
            config: r#"{"smtp_host":"mail.example.com"}"#.into(),
            alert_types: vec!["cert_expiry".into(), "backend_down".into()],
        }
    }

    fn make_user_preference() -> UserPreference {
        let now = Utc::now();
        UserPreference {
            id: new_id(),
            preference_key: "self_signed_cert".into(),
            value: PreferenceValue::Never,
            created_at: now,
            updated_at: now,
        }
    }

    fn make_user() -> User {
        User {
            id: new_id(),
            username: "admin".into(),
            password_hash: "$argon2id$v=19$m=65536,t=3,p=4$fakehash".into(),
            role: Role::SuperAdmin,
            must_change_password: true,
            created_at: Utc::now(),
            last_login_at: None,
            disabled_at: None,
            created_by: None,
        }
    }

    fn make_load_test_config() -> LoadTestConfig {
        let now = Utc::now();
        LoadTestConfig {
            id: new_id(),
            name: "Test Load Config".into(),
            target_url: "http://localhost:8080/".into(),
            method: "GET".into(),
            headers: std::collections::HashMap::new(),
            body: None,
            concurrency: 10,
            requests_per_second: 100,
            duration_s: 30,
            error_threshold_pct: 5.0,
            schedule_cron: Some("0 * * * *".into()),
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    // ---- LoadTestConfig Clone ----

    #[test]
    fn test_clone_load_test_config() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let config = make_load_test_config();
        store
            .create_load_test_config(&config)
            .expect("test setup: load test config inserts");

        let cloned = store
            .clone_load_test_config(&config.id, "Cloned Test")
            .expect("test setup: value present");
        assert_ne!(cloned.id, config.id);
        assert_eq!(cloned.name, "Cloned Test");
        assert_eq!(cloned.target_url, config.target_url);
        assert_eq!(cloned.concurrency, config.concurrency);
        assert!(cloned.schedule_cron.is_none()); // schedule not copied
    }

    // ---- Route CRUD ----

    #[test]
    fn test_route_crud() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();

        // Create
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        // Read
        let fetched = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.hostname, "example.com");
        assert_eq!(fetched.path_prefix, "/");

        // List
        let routes = store.list_routes().expect("test setup: routes listed");
        assert_eq!(routes.len(), 1);

        // Update
        route.hostname = "updated.com".into();
        route.updated_at = Utc::now();
        store
            .update_route(&route)
            .expect("test setup: route updates");
        let fetched = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.hostname, "updated.com");

        // Delete
        store
            .delete_route(&route.id)
            .expect("test setup: route deletes");
        assert!(store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .is_none());
    }

    #[test]
    fn a_case_insensitive_paths_value_that_does_not_read_fails_the_route_read() {
        // The flag widens what the route's controls hold; read as `false`
        // on a column that does not decode, it would silently narrow them.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.case_insensitive_paths = true;
        store
            .create_route(&route)
            .expect("test setup: route inserts");
        assert!(
            store
                .get_route(&route.id)
                .expect("test setup: route fetch")
                .expect("test setup: value present")
                .case_insensitive_paths
        );
        store
            .conn
            .execute(
                "UPDATE routes SET case_insensitive_paths = 'yes' WHERE id = ?1",
                [&route.id],
            )
            .expect("test setup: column overwritten");
        assert!(store.get_route(&route.id).is_err());
    }

    #[test]
    fn test_route_group_name_round_trips_through_store() {
        // v1.4.1: group_name is a new column; make sure INSERT, UPDATE
        // and SELECT all carry it end-to-end. Uses two routes to also
        // exercise ordering in list_routes.
        let store = ConfigStore::open_in_memory().expect("test setup");
        let mut r1 = make_route();
        r1.id = "r1".into();
        r1.hostname = "a.example.com".into();
        r1.group_name = "prod".into();
        let mut r2 = make_route();
        r2.id = "r2".into();
        r2.hostname = "b.example.com".into();
        r2.group_name = "staging".into();

        store.create_route(&r1).expect("test setup");
        store.create_route(&r2).expect("test setup");

        // get_route
        let got = store
            .get_route("r1")
            .expect("test setup")
            .expect("test setup");
        assert_eq!(got.group_name, "prod");

        // list_routes preserves group_name
        let list = store.list_routes().expect("test setup");
        let groups: Vec<_> = list.iter().map(|r| r.group_name.clone()).collect();
        assert!(groups.contains(&"prod".to_string()));
        assert!(groups.contains(&"staging".to_string()));

        // update_route changes only group_name
        let mut r1_updated = r1.clone();
        r1_updated.group_name = "retired".into();
        r1_updated.updated_at = Utc::now();
        store.update_route(&r1_updated).expect("test setup");
        let got = store
            .get_route("r1")
            .expect("test setup")
            .expect("test setup");
        assert_eq!(got.group_name, "retired");
    }

    #[test]
    fn test_route_node_selector_round_trips_and_scopes_the_route() {
        // Story 9.4 D11 / AC #13: the selector is a new column, so
        // INSERT, UPDATE, SELECT and the canonical blob must all carry
        // it end to end.
        let store = ConfigStore::open_in_memory().expect("test setup");
        let mut route = make_route();
        route.id = "r-selector".into();
        route.node_selector = vec!["edge-1".into(), "edge-2".into()];
        store.create_route(&route).expect("test setup");

        let got = store
            .get_route("r-selector")
            .expect("test setup")
            .expect("test setup");
        assert_eq!(
            got.node_selector,
            vec!["edge-1".to_string(), "edge-2".to_string()]
        );
        let listed = store.list_routes().expect("test setup");
        assert_eq!(listed[0].node_selector, got.node_selector);

        assert!(got.applies_to_node("edge-1"));
        assert!(got.applies_to_node("edge-2"));
        assert!(!got.applies_to_node("edge-3"));

        // An empty selector is fleet-wide.
        let mut fleet_wide = got.clone();
        fleet_wide.node_selector.clear();
        store.update_route(&fleet_wide).expect("test setup");
        let got = store
            .get_route("r-selector")
            .expect("test setup")
            .expect("test setup");
        assert!(got.node_selector.is_empty());
        assert!(got.applies_to_node("any-node"));

        // The selector rides the replication payload.
        store.update_route(&route).expect("test setup");
        let blob = crate::canonical::canonical_bytes(&store).expect("encode");
        let text = String::from_utf8(blob).expect("utf8");
        assert!(text.contains("node_selector"));
        assert!(text.contains("edge-1"));
    }

    #[test]
    fn test_route_node_selector_validation_matches_the_group_name_alphabet() {
        let mut route = make_route();
        route.node_selector = vec!["edge-1".into(), "edge_2".into()];
        assert!(route.validate_node_selector().is_ok());

        route.node_selector = vec!["Edge 1".into()];
        assert!(route.validate_node_selector().is_err());

        route.node_selector = vec![String::new()];
        assert!(route.validate_node_selector().is_err());

        route.node_selector = (0..=NODE_SELECTOR_MAX_ENTRIES)
            .map(|i| format!("edge-{i}"))
            .collect();
        assert!(route.validate_node_selector().is_err());
    }

    #[test]
    fn test_cluster_applied_config_and_break_glass_round_trip() {
        // Story 9.4 AC #7 / AC #11: both live in `cluster_replica`
        // (migration 52) because `cluster_state.value` is INTEGER.
        let store = ConfigStore::open_in_memory().expect("test setup");
        assert_eq!(
            store.cluster_applied_config().expect("read"),
            (0, String::new()),
            "a node that has never applied a replica reports generation 0"
        );
        assert!(store.cluster_break_glass_until().expect("read").is_none());

        store
            .set_cluster_applied_config(42, "abc123")
            .expect("write applied config");
        assert_eq!(
            store.cluster_applied_config().expect("read"),
            (42, "abc123".to_string())
        );

        let until = Utc::now() + chrono::Duration::minutes(30);
        store
            .set_cluster_break_glass_until(Some(until))
            .expect("arm break-glass");
        let read = store
            .cluster_break_glass_until()
            .expect("read")
            .expect("armed");
        assert_eq!(read.to_rfc3339(), until.to_rfc3339());

        store
            .set_cluster_break_glass_until(None)
            .expect("disarm break-glass");
        assert!(store.cluster_break_glass_until().expect("read").is_none());
    }

    #[test]
    fn test_route_group_name_defaults_to_empty() {
        // A route created without touching the field should round-trip
        // as empty string. `make_route` does not set group_name so the
        // default Vec<String>::new() applies.
        let store = ConfigStore::open_in_memory().expect("test setup");
        let route = make_route();
        assert_eq!(route.group_name, "");
        store.create_route(&route).expect("test setup");
        let got = store
            .get_route(&route.id)
            .expect("test setup")
            .expect("test setup");
        assert_eq!(got.group_name, "");
    }

    #[test]
    fn test_route_ai_bot_fields_round_trip_through_get_route() {
        // Story 8.2 audit fix: the `get_route` single-row SELECT must
        // carry ai_bot_policy / ai_bot_spoofed_fallback /
        // serve_robots_txt, not just `list_routes`. A dashboard edit
        // loaded via get_route previously dropped these to defaults
        // and persisted them back on save, silently disabling the
        // operator's AI-bot policy.
        let store = ConfigStore::open_in_memory().expect("test setup");
        let mut route = make_route();
        route.id = "ai-bot-route".into();
        route.ai_bot_policy = Some(AiBotPolicy::Deny);
        route.ai_bot_spoofed_fallback = Some(SpoofedFallback::Log);
        route.serve_robots_txt = true;
        store.create_route(&route).expect("test setup");

        let got = store
            .get_route("ai-bot-route")
            .expect("test setup")
            .expect("route present");
        assert_eq!(got.ai_bot_policy, Some(AiBotPolicy::Deny));
        assert_eq!(got.ai_bot_spoofed_fallback, Some(SpoofedFallback::Log));
        assert!(got.serve_robots_txt);

        // list_routes must agree with get_route.
        let listed = store
            .list_routes()
            .expect("test setup")
            .into_iter()
            .find(|r| r.id == "ai-bot-route")
            .expect("route present in list");
        assert_eq!(listed.ai_bot_policy, got.ai_bot_policy);
        assert_eq!(listed.ai_bot_spoofed_fallback, got.ai_bot_spoofed_fallback);
        assert_eq!(listed.serve_robots_txt, got.serve_robots_txt);
    }

    #[test]
    fn test_route_not_found() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.id = "nonexistent".into();
        assert!(store.update_route(&route).is_err());
        assert!(store.delete_route("nonexistent").is_err());
    }

    // ---- Backend CRUD ----

    #[test]
    fn test_backend_crud() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();

        store
            .create_backend(&backend)
            .expect("test setup: backend inserts");

        let fetched = store
            .get_backend(&backend.id)
            .expect("test setup: backend fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.address, "192.168.1.10:8080");
        assert_eq!(fetched.weight, 100);

        let backends = store.list_backends().expect("test setup: backends listed");
        assert_eq!(backends.len(), 1);

        backend.address = "10.0.0.1:9090".into();
        backend.updated_at = Utc::now();
        store
            .update_backend(&backend)
            .expect("test setup: backend updates");
        let fetched = store
            .get_backend(&backend.id)
            .expect("test setup: backend fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.address, "10.0.0.1:9090");

        store
            .delete_backend(&backend.id)
            .expect("test setup: backend deletes");
        assert!(store
            .get_backend(&backend.id)
            .expect("test setup: backend fetch")
            .is_none());
    }

    /// Every stored column of the backend `id`, by name, as SQLite holds it.
    fn stored_backend_columns(
        store: &ConfigStore,
        id: &str,
    ) -> std::collections::BTreeMap<String, rusqlite::types::Value> {
        let mut stmt = store
            .conn
            .prepare("SELECT * FROM backends WHERE id = ?1")
            .expect("test setup: statement prepares");
        let names: Vec<String> = stmt.column_names().map(str::to_string).collect();
        stmt.query_row([id], |row| {
            names
                .iter()
                .enumerate()
                .map(|(index, name)| Ok((name.clone(), row.get(index)?)))
                .collect()
        })
        .expect("test setup: backend row read")
    }

    fn assert_only_columns_changed(
        before: &std::collections::BTreeMap<String, rusqlite::types::Value>,
        after: &std::collections::BTreeMap<String, rusqlite::types::Value>,
        written: &[&str],
    ) {
        assert_eq!(
            before.keys().collect::<Vec<_>>(),
            after.keys().collect::<Vec<_>>()
        );
        for (column, value) in before {
            if written.contains(&column.as_str()) {
                assert_ne!(&after[column], value, "{column} was written");
            } else {
                assert_eq!(&after[column], value, "{column} left as it was");
            }
        }
    }

    #[test]
    fn set_backend_health_status_writes_the_status_and_nothing_else() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();
        backend.health_check_path = Some("/healthz".into());
        backend.health_check = HealthCheck::Http {
            path: "/healthz".into(),
        };
        store
            .create_backend(&backend)
            .expect("test setup: backend inserts");
        let before = stored_backend_columns(&store, &backend.id);

        store
            .set_backend_health_status(&backend.id, &HealthStatus::Down)
            .expect("status stored");

        let after = stored_backend_columns(&store, &backend.id);
        assert_only_columns_changed(&before, &after, &["health_status"]);
        let fetched = store
            .get_backend(&backend.id)
            .expect("test setup: backend fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.health_status, HealthStatus::Down);
    }

    #[test]
    fn set_backend_lifecycle_state_writes_the_state_and_its_timestamp_and_nothing_else() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();
        backend.lifecycle_state = LifecycleState::Closing;
        backend.updated_at = Utc::now() - chrono::Duration::hours(1);
        store
            .create_backend(&backend)
            .expect("test setup: backend inserts");
        let before = stored_backend_columns(&store, &backend.id);
        let closed_at = Utc::now();

        store
            .set_backend_lifecycle_state(&backend.id, &LifecycleState::Closed, closed_at)
            .expect("lifecycle state stored");

        let after = stored_backend_columns(&store, &backend.id);
        assert_only_columns_changed(&before, &after, &["lifecycle_state", "updated_at"]);
        let fetched = store
            .get_backend(&backend.id)
            .expect("test setup: backend fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.lifecycle_state, LifecycleState::Closed);
        assert_eq!(fetched.updated_at.timestamp(), closed_at.timestamp());
    }

    #[test]
    fn the_health_loop_writers_refuse_an_unknown_backend() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        assert!(matches!(
            store.set_backend_health_status("missing", &HealthStatus::Down),
            Err(crate::error::ConfigError::NotFound(_))
        ));
        assert!(matches!(
            store.set_backend_lifecycle_state("missing", &LifecycleState::Closed, Utc::now()),
            Err(crate::error::ConfigError::NotFound(_))
        ));
    }

    // ---- Send/expect health checks (Story 12.7) ----

    /// A custom check sending `send` and expecting `+` as a prefix.
    fn custom_check(send: &str) -> HealthCheck {
        HealthCheck::TcpSendExpect {
            send: Some(Payload::Text(send.to_string())),
            expect: vec![Expectation {
                anchor: MatchAnchor::Prefix,
                bytes: Payload::Text("+".to_string()),
            }],
            timeout_ms: PROBE_TIMEOUT_MS_DEFAULT,
        }
    }

    fn oversized_check() -> HealthCheck {
        custom_check(&"a".repeat(SEND_MAX_BYTES + 1))
    }

    fn assert_refused_naming(result: crate::error::Result<()>, field: &str) {
        match result {
            Err(crate::error::ConfigError::Validation(reason)) => {
                assert!(reason.contains(field), "{reason}");
            }
            other => panic!("expected a validation refusal naming {field}, got {other:?}"),
        }
    }

    #[test]
    fn both_store_writers_refuse_an_invalid_health_check() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();
        backend.set_health_check(oversized_check());
        assert_refused_naming(store.create_backend(&backend), "health_check.send");
        assert!(store
            .get_backend(&backend.id)
            .expect("test setup: backend read")
            .is_none());

        backend.set_health_check(custom_check("PING\r\n"));
        store
            .create_backend(&backend)
            .expect("a valid custom check is stored");
        let mut edited = backend.clone();
        edited.set_health_check(oversized_check());
        assert_refused_naming(store.update_backend(&edited), "health_check.send");

        let mut tls = backend.clone();
        tls.tls_upstream = true;
        assert_refused_naming(store.update_backend(&tls), "tls_upstream");

        let stored = store
            .get_backend(&backend.id)
            .expect("test setup: backend read")
            .expect("test setup: backend kept");
        assert_eq!(stored.health_check, custom_check("PING\r\n"));
        assert!(!stored.tls_upstream);
    }

    /// The rollback rule of Story 12.7 D-5: a definition this binary
    /// cannot parse (a later release's kind or template) is probed by
    /// the legacy path and survives the health loop's writes untouched,
    /// so a rollback does not destroy it within a few cycles.
    #[test]
    fn a_status_flip_keeps_a_definition_this_binary_cannot_parse_byte_for_byte() {
        const LATER_RELEASE: &str =
            r#"{"kind":"tcp_template","template":"memcached_stats","timeout_ms":500}"#;
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let backend = make_backend();
        store
            .create_backend(&backend)
            .expect("test setup: backend inserts");
        store
            .conn
            .execute(
                "UPDATE backends SET health_check_json = ?1 WHERE id = ?2",
                rusqlite::params![LATER_RELEASE, backend.id],
            )
            .expect("test setup: a later release's definition");
        assert_eq!(
            store
                .get_backend(&backend.id)
                .expect("an unknown definition is not a corrupt row")
                .expect("test setup: backend kept")
                .health_check,
            HealthCheck::TcpConnect,
            "read by the legacy path"
        );

        store
            .set_backend_health_status(&backend.id, &HealthStatus::Down)
            .expect("status stored");
        store
            .set_backend_lifecycle_state(&backend.id, &LifecycleState::Closing, Utc::now())
            .expect("lifecycle stored");

        let kept: String = store
            .conn
            .query_row(
                "SELECT health_check_json FROM backends WHERE id = ?1",
                rusqlite::params![backend.id],
                |row| row.get(0),
            )
            .expect("test setup: column read");
        assert_eq!(kept, LATER_RELEASE);
    }

    #[test]
    fn a_replica_with_an_oversized_payload_is_refused_naming_the_backend() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();
        backend.set_health_check(custom_check("PING\r\n"));
        store
            .create_backend(&backend)
            .expect("test setup: backend inserts");
        let mut cfg = crate::canonical::canonical_config(&store).expect("test setup: snapshot");
        let blob = crate::canonical::encode_canonical(&cfg).expect("test setup: encode");
        ConfigStore::prepare_replica(&blob, &crate::canonical::sha256_hex(&blob))
            .expect("a valid custom check replicates");

        cfg.backends[0].set_health_check(oversized_check());
        let blob = crate::canonical::encode_canonical(&cfg).expect("test setup: encode");
        match ConfigStore::prepare_replica(&blob, &crate::canonical::sha256_hex(&blob)) {
            Err(crate::ReplicaError::Refused(reason)) => {
                assert!(
                    reason.contains(&format!("backend {}", backend.id))
                        && reason.contains("health_check.send"),
                    "{reason}"
                );
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// A health check path and custom preset names stored before their
    /// rules (1.11.2): the node reopens over them, an edit that leaves
    /// the path as it is goes through, a write that sets one is held to
    /// the rule, and an import of the node's own export is refused naming
    /// the row and saying what to change in the file, as a certificate
    /// domain from before its rule is.
    #[test]
    fn values_stored_before_their_write_rules_load_and_an_import_of_them_is_refused() {
        let file = NamedTempFile::new().expect("test setup: database file");
        let mut backend = make_backend();
        backend.set_health_check(HealthCheck::Http {
            path: "/healthz".into(),
        });
        {
            let store = ConfigStore::open(file.path(), None).expect("test setup: opens");
            store.create_backend(&backend).expect("test setup: backend");
            store
                .conn
                .execute(
                    "UPDATE backends SET health_check_path = '/a b', \
                     health_check_json = '{\"kind\":\"http\",\"path\":\"/a b\"}' WHERE id = ?1",
                    rusqlite::params![backend.id],
                )
                .expect("test setup: a path from before the rule");
            let mut settings = store.get_global_settings().expect("test setup: settings");
            settings.custom_security_presets = ["my preset", "dup", "dup"]
                .iter()
                .map(|name| SecurityHeaderPreset {
                    name: (*name).to_string(),
                    headers: std::collections::HashMap::new(),
                })
                .collect();
            store
                .update_global_settings(&settings)
                .expect("the store holds no name rule");
        }

        let store = ConfigStore::open(file.path(), None).expect("the node reopens over them");
        assert_eq!(
            store
                .get_global_settings()
                .expect("the settings load")
                .custom_security_presets
                .len(),
            3
        );
        let mut stored = store
            .list_backends()
            .expect("the backends load")
            .pop()
            .expect("stored");
        assert_eq!(stored.health_check_path.as_deref(), Some("/a b"));

        stored.weight = 50;
        stored.lifecycle_state = LifecycleState::Closing;
        store
            .update_backend(&stored)
            .expect("an edit leaving the path as it is");
        let mut moved = stored.clone();
        moved.set_health_check(HealthCheck::Http {
            path: "/a c".into(),
        });
        let refused = store
            .update_backend(&moved)
            .expect_err("a path a write sets");
        assert!(
            refused.to_string().contains("health_check.path"),
            "{refused}"
        );
        let mut fresh = make_backend();
        fresh.set_health_check(HealthCheck::Http {
            path: "/a b".into(),
        });
        assert!(
            store.create_backend(&fresh).is_err(),
            "a create sets its path"
        );

        let exported = export_to_toml(&store).expect("the node exports");
        let refused = parse_toml(&exported).expect_err("an import sets every value");
        let message = refused.to_string();
        assert!(
            message.contains("custom_security_presets[my preset]") && message.contains("1.11.2"),
            "{message}"
        );
        let mut settings = store.get_global_settings().expect("settings");
        settings.custom_security_presets.remove(0);
        store
            .update_global_settings(&settings)
            .expect("the twins left");
        let refused = parse_toml(&export_to_toml(&store).expect("exports"))
            .expect_err("the twins are still there");
        assert!(
            refused.to_string().contains("custom_security_presets[dup]"),
            "{refused}"
        );
        settings.custom_security_presets.clear();
        store
            .update_global_settings(&settings)
            .expect("presets cleared");
        let refused = parse_toml(&export_to_toml(&store).expect("exports"))
            .expect_err("the path is still there");
        let message = refused.to_string();
        assert!(
            message.contains(&format!("backend '{}'", stored.id))
                && message.contains("health_check.path")
                && message.contains("1.11.2"),
            "{message}"
        );
    }

    #[test]
    fn an_import_with_an_oversized_payload_is_refused_naming_the_backend() {
        const MARKER: &str = "send-expect-marker";
        let source = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();
        backend.set_health_check(HealthCheck::TcpSendExpect {
            send: Some(Payload::Text(MARKER.to_string())),
            expect: vec![
                Expectation {
                    anchor: MatchAnchor::Prefix,
                    bytes: Payload::Hex("2b".to_string()),
                },
                Expectation {
                    anchor: MatchAnchor::Contains,
                    bytes: Payload::Text("PONG".to_string()),
                },
            ],
            timeout_ms: 2_000,
        });
        source
            .create_backend(&backend)
            .expect("test setup: backend inserts");
        let exported = export_to_toml(&source).expect("test setup: export");
        let data = parse_toml(&exported).expect("a custom check exports and imports");
        assert_eq!(data.backends[0].health_check, backend.health_check);

        let target = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let resident = make_backend();
        target
            .create_backend(&resident)
            .expect("test setup: the target's own backend");

        let oversized = exported.replace(MARKER, &"a".repeat(SEND_MAX_BYTES + 1));
        let reason = parse_toml(&oversized)
            .expect_err("an oversized payload is refused")
            .to_string();
        assert!(
            reason.contains(&format!("backend '{}'", backend.id))
                && reason.contains("health_check.send"),
            "{reason}"
        );

        let mut built_elsewhere = data;
        built_elsewhere.backends[0].set_health_check(oversized_check());
        assert_refused_naming(
            import_to_store(&target, &built_elsewhere).map(|_| ()),
            &format!("backend '{}'", backend.id),
        );
        assert!(
            target
                .get_backend(&resident.id)
                .expect("test setup: backend read")
                .is_some(),
            "the refusal came before the store was cleared"
        );
    }

    // ---- Route-Backend links ----

    #[test]
    fn test_route_backend_links() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        let backend = make_backend();

        store
            .create_route(&route)
            .expect("test setup: route inserts");
        store
            .create_backend(&backend)
            .expect("test setup: backend inserts");
        store
            .link_route_backend(&route.id, &backend.id)
            .expect("test setup: route/backend link");

        let backends = store
            .list_backends_for_route(&route.id)
            .expect("test setup: backends for route listed");
        assert_eq!(backends, vec![backend.id.clone()]);

        let routes = store
            .list_routes_for_backend(&backend.id)
            .expect("test setup: routes for backend listed");
        assert_eq!(routes, vec![route.id.clone()]);

        store
            .unlink_route_backend(&route.id, &backend.id)
            .expect("test setup: route/backend unlink");
        let backends = store
            .list_backends_for_route(&route.id)
            .expect("test setup: backends for route listed");
        assert!(backends.is_empty());
    }

    // ---- Certificate CRUD ----

    #[test]
    fn test_certificate_crud() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut cert = make_certificate();

        store
            .create_certificate(&cert)
            .expect("test setup: certificate inserts");

        let fetched = store
            .get_certificate(&cert.id)
            .expect("test setup: certificate fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.domain, "example.com");
        assert_eq!(fetched.san_domains, vec!["www.example.com"]);

        let certs = store
            .list_certificates()
            .expect("test setup: certificates listed");
        assert_eq!(certs.len(), 1);

        cert.domain = "updated.com".into();
        store
            .update_certificate(&cert)
            .expect("test setup: certificate updates");
        let fetched = store
            .get_certificate(&cert.id)
            .expect("test setup: certificate fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.domain, "updated.com");

        store
            .delete_certificate(&cert.id)
            .expect("test setup: certificate deletes");
        assert!(store
            .get_certificate(&cert.id)
            .expect("test setup: certificate fetch")
            .is_none());
    }

    // ---- In-place ACME renewal (fix 1.5.12) ----

    #[test]
    fn test_acme_renewal_in_place_keeps_id_and_route_binding() {
        // Models the renewal-store mutation: an ACME cert bound to a
        // route is renewed in place via `update_certificate` (same id,
        // new leaf + validity). The id must survive, the route must
        // still reference it, the cert count must not grow, and
        // `created_at` must be preserved.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        let mut cert = make_certificate();
        cert.is_acme = true;
        cert.acme_auto_renew = true;
        cert.acme_method = Some("http01".into());
        let original_id = cert.id.clone();
        let original_created_at = cert.created_at;
        store
            .create_certificate(&cert)
            .expect("test setup: certificate inserts");

        let mut route = make_route();
        route.certificate_id = Some(original_id.clone());
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        // Renew in place: same id, fresh leaf and a later not_after.
        let renewed = Certificate {
            cert_pem: "-----BEGIN CERTIFICATE-----\nrenewed\n-----END CERTIFICATE-----".into(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nrenewed\n-----END PRIVATE KEY-----".into(),
            not_after: cert.not_after + chrono::Duration::days(90),
            // A renewal call would carry a fresh `created_at`, but
            // `update_certificate` does not write that column.
            created_at: Utc::now() + chrono::Duration::days(1),
            ..cert.clone()
        };
        store
            .update_certificate(&renewed)
            .expect("test setup: certificate updates in place");

        // Cert count did not grow (no orphan row).
        let certs = store
            .list_certificates()
            .expect("test setup: certificates listed");
        assert_eq!(certs.len(), 1, "in-place renewal must not insert a new row");

        let fetched = store
            .get_certificate(&original_id)
            .expect("test setup: certificate fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.id, original_id, "renewal must keep the same id");
        assert!(
            fetched.cert_pem.contains("renewed"),
            "renewal must persist the new leaf"
        );
        assert_eq!(
            fetched.created_at, original_created_at,
            "update_certificate must preserve created_at"
        );

        // The route still points at the same cert id.
        let fetched_route = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(
            fetched_route.certificate_id,
            Some(original_id),
            "route binding must survive an in-place renewal"
        );
    }

    // ---- NotificationConfig CRUD ----

    #[test]
    fn test_notification_config_crud() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut nc = make_notification_config();

        store
            .create_notification_config(&nc)
            .expect("test setup: notification config inserts");

        let fetched = store
            .get_notification_config(&nc.id)
            .expect("test setup: notification config fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.channel, NotificationChannel::Email);
        assert_eq!(fetched.alert_types.len(), 2);

        let configs = store
            .list_notification_configs()
            .expect("test setup: notification configs listed");
        assert_eq!(configs.len(), 1);

        nc.enabled = false;
        store
            .update_notification_config(&nc)
            .expect("test setup: notification config updates");
        let fetched = store
            .get_notification_config(&nc.id)
            .expect("test setup: notification config fetch")
            .expect("test setup: value present");
        assert!(!fetched.enabled);

        store
            .delete_notification_config(&nc.id)
            .expect("test setup: notification config deletes");
        assert!(store
            .get_notification_config(&nc.id)
            .expect("test setup: notification config fetch")
            .is_none());
    }

    // ---- DnsProvider CRUD ----

    #[test]
    fn test_dns_provider_crud() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut provider = make_dns_provider();

        store
            .create_dns_provider(&provider)
            .expect("test setup: dns provider inserts");

        let fetched = store
            .get_dns_provider(&provider.id)
            .expect("test setup: dns provider fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.name, "Test OVH Provider");
        assert_eq!(fetched.provider_type, "ovh");
        assert!(fetched.config.contains("api_token"));

        let providers = store
            .list_dns_providers()
            .expect("test setup: dns providers listed");
        assert_eq!(providers.len(), 1);

        provider.name = "Updated Provider".into();
        store
            .update_dns_provider(&provider)
            .expect("test setup: dns provider updates");
        let fetched = store
            .get_dns_provider(&provider.id)
            .expect("test setup: dns provider fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.name, "Updated Provider");

        // Not in use
        assert!(!store
            .dns_provider_in_use(&provider.id)
            .expect("test setup: dns provider in-use check"));

        store
            .delete_dns_provider(&provider.id)
            .expect("test setup: dns provider deletes");
        assert!(store
            .get_dns_provider(&provider.id)
            .expect("test setup: dns provider fetch")
            .is_none());
    }

    #[test]
    fn test_dns_provider_unique_name() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let p1 = make_dns_provider();
        store
            .create_dns_provider(&p1)
            .expect("test setup: dns provider inserts");

        let mut p2 = make_dns_provider();
        p2.name = p1.name.clone(); // same name, different id
        let result = store.create_dns_provider(&p2);
        assert!(result.is_err(), "duplicate name should fail");
    }

    #[test]
    fn test_dns_provider_in_use() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let provider = make_dns_provider();
        store
            .create_dns_provider(&provider)
            .expect("test setup: dns provider inserts");

        let mut cert = make_certificate();
        cert.acme_dns_provider_id = Some(provider.id.clone());
        store
            .create_certificate(&cert)
            .expect("test setup: certificate inserts");

        assert!(store
            .dns_provider_in_use(&provider.id)
            .expect("test setup: dns provider in-use check"));

        store
            .delete_certificate(&cert.id)
            .expect("test setup: certificate deletes");
        assert!(!store
            .dns_provider_in_use(&provider.id)
            .expect("test setup: dns provider in-use check"));
    }

    // ---- UserPreference CRUD ----

    #[test]
    fn test_user_preference_crud() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut pref = make_user_preference();

        store
            .create_user_preference(&pref)
            .expect("test setup: user preference inserts");

        let fetched = store
            .get_user_preference(&pref.id)
            .expect("test setup: user preference fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.preference_key, "self_signed_cert");
        assert_eq!(fetched.value, PreferenceValue::Never);

        let by_key = store
            .get_user_preference_by_key("self_signed_cert")
            .expect("test setup: value present")
            .expect("test setup: value present");
        assert_eq!(by_key.id, pref.id);

        let prefs = store
            .list_user_preferences()
            .expect("test setup: user preferences listed");
        assert_eq!(prefs.len(), 1);

        pref.value = PreferenceValue::Always;
        pref.updated_at = Utc::now();
        store
            .update_user_preference(&pref)
            .expect("test setup: user preference updates");
        let fetched = store
            .get_user_preference(&pref.id)
            .expect("test setup: user preference fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.value, PreferenceValue::Always);

        store
            .delete_user_preference(&pref.id)
            .expect("test setup: user preference deletes");
        assert!(store
            .get_user_preference(&pref.id)
            .expect("test setup: user preference fetch")
            .is_none());
    }

    // ---- User CRUD ----

    #[test]
    fn test_user_crud() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut user = make_user();

        store
            .create_user(&user)
            .expect("test setup: admin user inserts");

        let fetched = store
            .get_user(&user.id)
            .expect("test setup: admin user fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.username, "admin");
        assert!(fetched.must_change_password);

        let by_name = store
            .get_user_by_username("admin")
            .expect("test setup: admin user by username")
            .expect("test setup: value present");
        assert_eq!(by_name.id, user.id);

        let users = store.list_users().expect("test setup: admin users listed");
        assert_eq!(users.len(), 1);

        user.must_change_password = false;
        user.last_login_at = Some(Utc::now());
        store
            .update_user(&user)
            .expect("test setup: admin user updates");
        let fetched = store
            .get_user(&user.id)
            .expect("test setup: admin user fetch")
            .expect("test setup: value present");
        assert!(!fetched.must_change_password);
        assert!(fetched.last_login_at.is_some());

        store
            .delete_user(&user.id)
            .expect("test setup: admin user deletes");
        assert!(store
            .get_user(&user.id)
            .expect("test setup: admin user fetch")
            .is_none());
    }

    #[test]
    fn test_user_role_and_disabled_round_trip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut user = make_user();
        user.username = "viewer1".into();
        user.role = Role::Viewer;
        user.created_by = Some("creator-id".into());
        store.create_user(&user).expect("test setup: user inserts");

        let fetched = store
            .get_user(&user.id)
            .expect("test setup: user fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.role, Role::Viewer);
        assert_eq!(fetched.created_by.as_deref(), Some("creator-id"));
        assert!(fetched.disabled_at.is_none());

        user.role = Role::Operator;
        user.disabled_at = Some(Utc::now());
        store.update_user(&user).expect("test setup: user updates");
        let fetched = store
            .get_user(&user.id)
            .expect("test setup: user fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.role, Role::Operator);
        assert!(fetched.disabled_at.is_some());
    }

    #[test]
    fn test_count_active_super_admins() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let admin = make_user();
        store.create_user(&admin).expect("test setup: user inserts");

        let mut operator = make_user();
        operator.id = new_id();
        operator.username = "op1".into();
        operator.role = Role::Operator;
        store
            .create_user(&operator)
            .expect("test setup: user inserts");

        let mut disabled_admin = make_user();
        disabled_admin.id = new_id();
        disabled_admin.username = "admin2".into();
        disabled_admin.disabled_at = Some(Utc::now());
        store
            .create_user(&disabled_admin)
            .expect("test setup: user inserts");

        // Only the enabled SuperAdmin counts: the Operator has the
        // wrong role, admin2 is disabled.
        assert_eq!(
            store
                .count_active_super_admins()
                .expect("test setup: count reads"),
            1
        );
    }

    #[test]
    fn test_migration_v22_backfills_admin_users() {
        // Build a pre-v22 database by hand: schema_migrations pinned
        // at 21 with a populated admin_users table, then reopen via
        // ConfigStore::open so run_migrations executes the V22
        // backfill against realistic on-disk state.
        let dir = tempfile::tempdir().expect("test setup: tempdir");
        let db_path = dir.path().join("legacy.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("test setup: raw open");
            // A real pre-v22 database also has the `routes`, `backends`,
            // `certificates` and `sessions` tables (created at v1 / v1 /
            // v1 / v21); the v22+ tail adds columns to them. The old runner swallowed
            // the ALTER errors when they were missing, the tracked
            // runner does not, so the synthetic fixture must include
            // them.
            conn.execute_batch(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL DEFAULT (datetime('now'))
                );
                 INSERT INTO schema_migrations (version) VALUES (21);
                 CREATE TABLE routes (
                    id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL DEFAULT ''
                 );
                 CREATE TABLE backends (
                    id TEXT PRIMARY KEY,
                    address TEXT NOT NULL DEFAULT ''
                 );
                 CREATE TABLE certificates (
                    id TEXT PRIMARY KEY
                 );
                 CREATE TABLE sessions (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                 );
                 CREATE TABLE admin_users (
                    id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    must_change_password INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    last_login TEXT
                 );
                 INSERT INTO admin_users VALUES
                    ('legacy-id', 'admin', 'hash', 1, '2026-01-01T00:00:00Z', NULL);",
            )
            .expect("test setup: legacy schema");
        }

        let store = ConfigStore::open(&db_path, None).expect("test setup: migrated open");
        // Migration gates below 21 re-ran against this synthetic DB
        // (missing tables get created); what matters here is the V22
        // outcome: the admin row landed in `users` as super_admin and
        // admin_users is gone.
        let migrated = store
            .get_user("legacy-id")
            .expect("test setup: user fetch")
            .expect("backfilled row present");
        assert_eq!(migrated.username, "admin");
        assert_eq!(migrated.role, Role::SuperAdmin);
        assert!(migrated.must_change_password);
        assert!(migrated.disabled_at.is_none());

        let table_gone: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='admin_users'",
                [],
                |row| row.get(0),
            )
            .expect("test setup: sqlite_master read");
        assert_eq!(table_gone, 0, "admin_users must be dropped");
        assert!(store.schema_version().expect("test setup: version") >= 22);
    }

    #[test]
    fn test_import_accepts_legacy_admin_users_alias() {
        // Pre-1.6.0 TOML exports carry [[admin_users]] rows with a
        // `last_login` key and no role; they must import as
        // super_admin `users` rows.
        let toml_str = r#"
version = 1

[global_settings]
management_port = 9443
log_level = "info"
default_health_check_interval_s = 30
cert_warning_days = 30
cert_critical_days = 7

[[admin_users]]
id = "legacy-import-id"
username = "admin"
password_hash = "$argon2id$v=19$m=65536,t=3,p=4$realhash"
must_change_password = false
created_at = "2026-01-01T00:00:00Z"
"#;
        let data = crate::import::parse_toml(toml_str).expect("legacy TOML parses");
        assert_eq!(data.users.len(), 1);
        assert_eq!(data.users[0].role, Role::SuperAdmin);
        assert_eq!(data.users[0].id, "legacy-import-id");
    }

    // ---- GlobalSettings ----

    #[test]
    fn test_global_settings() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        // Defaults from migration
        let settings = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert_eq!(settings.management_port, 9443);
        assert_eq!(settings.log_level, "info");
        assert_eq!(settings.default_health_check_interval_s, 10);

        // Update
        let new_settings = GlobalSettings {
            management_port: 8443,
            log_level: "debug".into(),
            default_health_check_interval_s: 30,
            cert_warning_days: 14,
            cert_critical_days: 3,

            ..GlobalSettings::default()
        };
        store
            .update_global_settings(&new_settings)
            .expect("test setup: global settings update");
        let fetched = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert_eq!(fetched.management_port, 8443);
        assert_eq!(fetched.log_level, "debug");
        assert_eq!(fetched.default_health_check_interval_s, 30);
    }

    /// A key refused half way leaves every stored key as it was.
    #[test]
    fn a_settings_write_that_fails_half_way_writes_nothing() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER refuse_one_key BEFORE INSERT ON global_settings
                 WHEN NEW.key = 'cert_critical_days'
                 BEGIN SELECT RAISE(ABORT, 'refused'); END",
            )
            .expect("test setup: trigger");
        let settings = GlobalSettings {
            management_port: 8443,
            log_level: "debug".into(),
            ..GlobalSettings::default()
        };
        assert!(store.update_global_settings(&settings).is_err());
        let stored = store.get_global_settings().expect("read");
        assert_eq!(stored.management_port, 9443);
        assert_eq!(stored.log_level, "info");
    }

    #[test]
    fn test_global_settings_custom_security_presets_round_trip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        // Initially empty
        let settings = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert!(settings.custom_security_presets.is_empty());

        // Store custom presets
        let custom = SecurityHeaderPreset {
            name: "api-only".to_string(),
            headers: std::collections::HashMap::from([
                ("X-API-Version".to_string(), "2".to_string()),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ]),
        };
        let mut updated = settings;
        updated.custom_security_presets = vec![custom];
        store
            .update_global_settings(&updated)
            .expect("test setup: global settings update");

        // Read back
        let fetched = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert_eq!(fetched.custom_security_presets.len(), 1);
        assert_eq!(fetched.custom_security_presets[0].name, "api-only");
        assert_eq!(
            fetched.custom_security_presets[0].headers["X-API-Version"],
            "2"
        );
    }

    #[test]
    fn test_global_settings_trusted_proxies_round_trip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        // Initially empty
        let settings = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert!(settings.trusted_proxies.is_empty());

        // Store trusted proxies
        let mut updated = settings;
        updated.trusted_proxies = vec!["192.168.0.0/16".to_string(), "10.0.0.1".to_string()];
        store
            .update_global_settings(&updated)
            .expect("test setup: global settings update");

        // Read back
        let fetched = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert_eq!(fetched.trusted_proxies.len(), 2);
        assert_eq!(fetched.trusted_proxies[0], "192.168.0.0/16");
        assert_eq!(fetched.trusted_proxies[1], "10.0.0.1");
    }

    // ---- PROXY protocol settings (Story 12.8) ----

    const PROXY_PROTOCOL_MODES: [ProxyProtocolMode; 3] = [
        ProxyProtocolMode::Off,
        ProxyProtocolMode::Required,
        ProxyProtocolMode::Optional,
    ];

    #[test]
    fn test_proxy_protocol_settings_default_off_and_empty() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let settings = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert_eq!(settings.proxy_protocol_http, ProxyProtocolMode::Off);
        assert_eq!(settings.proxy_protocol_https, ProxyProtocolMode::Off);
        assert!(settings.proxy_protocol_trusted_cidrs.is_empty());
        assert!(settings.validate_proxy_protocol().is_ok());
    }

    #[test]
    fn test_proxy_protocol_settings_round_trip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        for http in PROXY_PROTOCOL_MODES {
            for https in PROXY_PROTOCOL_MODES {
                let settings = GlobalSettings {
                    proxy_protocol_http: http,
                    proxy_protocol_https: https,
                    proxy_protocol_trusted_cidrs: vec![
                        "10.0.0.0/24".to_string(),
                        "2001:db8::1".to_string(),
                    ],
                    ..GlobalSettings::default()
                };
                store
                    .update_global_settings(&settings)
                    .expect("test setup: global settings update");
                let fetched = store
                    .get_global_settings()
                    .expect("test setup: global settings fetch");
                assert_eq!(fetched.proxy_protocol_http, http);
                assert_eq!(fetched.proxy_protocol_https, https);
                assert_eq!(
                    fetched.proxy_protocol_trusted_cidrs,
                    settings.proxy_protocol_trusted_cidrs
                );
            }
        }
    }

    #[test]
    fn test_an_unknown_stored_proxy_protocol_mode_is_corrupt() {
        for key in ["proxy_protocol_http", "proxy_protocol_https"] {
            let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
            store
                .conn
                .execute(
                    "INSERT OR REPLACE INTO global_settings (key, value) VALUES (?1, 'sometimes')",
                    rusqlite::params![key],
                )
                .expect("test setup: raw row");
            let err = store
                .get_global_settings()
                .expect_err("an unknown mode is not read as off");
            assert!(
                matches!(err, crate::error::ConfigError::Corrupt(_)),
                "{err:?}"
            );
            assert!(err.to_string().contains(key), "{err}");
        }
    }

    #[test]
    fn test_proxy_protocol_settings_survive_export_and_import() {
        let store1 = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let settings = GlobalSettings {
            proxy_protocol_http: ProxyProtocolMode::Optional,
            proxy_protocol_https: ProxyProtocolMode::Required,
            proxy_protocol_trusted_cidrs: vec!["192.0.2.0/28".to_string()],
            ..GlobalSettings::default()
        };
        store1
            .update_global_settings(&settings)
            .expect("test setup: global settings update");
        let toml_str = export_to_toml(&store1).expect("test setup: toml export succeeds");

        let store2 = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let data = parse_toml(&toml_str).expect("the export imports");
        import_to_store(&store2, &data).expect("test setup: import succeeds");
        let fetched = store2
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert_eq!(fetched.proxy_protocol_http, ProxyProtocolMode::Optional);
        assert_eq!(fetched.proxy_protocol_https, ProxyProtocolMode::Required);
        assert_eq!(fetched.proxy_protocol_trusted_cidrs, ["192.0.2.0/28"]);
    }

    /// A certificate's ACME contact survives an export and an import,
    /// and an export written before the field existed imports with no
    /// contact.
    #[test]
    fn test_a_certificate_s_acme_contact_survives_export_and_import() {
        let store1 = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut cert = make_certificate();
        cert.is_acme = true;
        cert.acme_method = Some("http01".into());
        cert.acme_contact_email = Some("admin@example.com".into());
        store1
            .create_certificate(&cert)
            .expect("test setup: certificate");
        // The export redacts the key; the operator puts it back.
        let toml_str = export_to_toml(&store1)
            .expect("test setup: toml export succeeds")
            .replace("**REDACTED**", &cert.key_pem.replace('\n', "\\n"));

        let data = parse_toml(&toml_str).expect("the export parses");
        let store2 = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        import_to_store(&store2, &data).expect("test setup: import succeeds");
        let imported = store2
            .get_certificate(&cert.id)
            .expect("reads")
            .expect("imported");
        assert_eq!(
            imported.acme_contact_email.as_deref(),
            Some("admin@example.com")
        );

        let older: String = toml_str
            .lines()
            .filter(|line| !line.starts_with("acme_contact_email"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_ne!(older, toml_str, "test setup: the field was in the export");
        let data = parse_toml(&older).expect("an export without the field parses");
        assert_eq!(data.certificates[0].acme_contact_email, None);
    }

    /// A certificate's issuer certificate survives an export and an
    /// import, and an export written before the field existed imports
    /// with none.
    #[test]
    fn test_a_certificate_s_issuer_survives_export_and_import() {
        let store1 = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut cert = make_certificate();
        let root = "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n";
        cert.issuer_cert_pem = Some(root.into());
        store1
            .create_certificate(&cert)
            .expect("test setup: certificate");
        let toml_str = export_to_toml(&store1)
            .expect("test setup: toml export succeeds")
            .replace("**REDACTED**", &cert.key_pem.replace('\n', "\\n"));

        let data = parse_toml(&toml_str).expect("the export parses");
        let store2 = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        import_to_store(&store2, &data).expect("test setup: import succeeds");
        let imported = store2
            .get_certificate(&cert.id)
            .expect("reads")
            .expect("imported");
        assert_eq!(imported.issuer_cert_pem.as_deref(), Some(root));

        // The PEM spans lines, so the field is removed from the parsed
        // document rather than line by line.
        let mut older: toml::Table = toml::from_str(&toml_str).expect("test setup: TOML");
        let removed = older["certificates"]
            .as_array_mut()
            .expect("test setup: certificates is an array")
            .iter_mut()
            .filter_map(|cert| cert.as_table_mut()?.remove("issuer_cert_pem"))
            .count();
        assert_eq!(removed, 1, "test setup: the field was in the export");
        let older = toml::to_string_pretty(&older).expect("test setup: re-encode");
        let data = parse_toml(&older).expect("an export without the field parses");
        assert_eq!(data.certificates[0].issuer_cert_pem, None);
    }

    /// A certificate domain the API refuses is refused in a file too,
    /// naming the certificate, before anything is written.
    #[test]
    fn test_import_refuses_a_certificate_domain_the_api_refuses() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let cert = make_certificate();
        store
            .create_certificate(&cert)
            .expect("test setup: certificate");
        let toml_str = export_to_toml(&store)
            .expect("test setup: toml export succeeds")
            .replace("**REDACTED**", &cert.key_pem.replace('\n', "\\n"));
        let mut data = parse_toml(&toml_str).expect("the export parses");
        data.certificates[0].domain = "victim.example!".into();
        let err = import_to_store(&store, &data).expect_err("a domain outside the charset");
        assert!(err.to_string().contains(&cert.id), "{err}");
        assert!(err.to_string().contains("domain"), "{err}");
        assert_eq!(
            store
                .get_certificate(&cert.id)
                .expect("reads")
                .expect("kept")
                .domain,
            cert.domain
        );
    }

    #[test]
    fn test_an_export_without_proxy_protocol_settings_imports_with_it_off() {
        let toml_str = "version = 1\n\n\
                        [global_settings]\n\
                        management_port = 9443\n\
                        log_level = \"info\"\n\
                        default_health_check_interval_s = 10\n";
        let data = parse_toml(toml_str).expect("an older export imports");
        assert_eq!(
            data.global_settings.proxy_protocol_http,
            ProxyProtocolMode::Off
        );
        assert_eq!(
            data.global_settings.proxy_protocol_https,
            ProxyProtocolMode::Off
        );
        assert!(data.global_settings.proxy_protocol_trusted_cidrs.is_empty());
    }

    #[test]
    fn test_import_refuses_an_unusable_proxy_protocol_configuration() {
        for (extra, reason) in [
            ("proxy_protocol_trusted_cidrs = [\"0.0.0.0/0\"]", "a v4 /0"),
            ("proxy_protocol_trusted_cidrs = [\"::/0\"]", "a v6 /0"),
            (
                "proxy_protocol_https = \"required\"",
                "a mode on with no peer",
            ),
            (
                "proxy_protocol_http = \"optional\"",
                "a mode on with no peer",
            ),
        ] {
            let toml_str = format!(
                "version = 1\n\n\
                 [global_settings]\n\
                 management_port = 9443\n\
                 log_level = \"info\"\n\
                 default_health_check_interval_s = 10\n\
                 {extra}\n"
            );
            let err = parse_toml(&toml_str).expect_err(reason).to_string();
            assert!(err.contains("proxy_protocol_trusted_cidrs"), "{err}");
        }
    }

    /// The export of `route` as a TOML document to edit.
    fn exported_with(route: &Route) -> toml::Value {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        store.create_route(route).expect("test setup: route");
        toml::from_str(&export_to_toml(&store).expect("test setup: export"))
            .expect("test setup: the export is TOML")
    }

    #[test]
    fn test_route_compression_settings_survive_export_and_import() {
        let mut route = make_route();
        route.compression_enabled = true;
        route.compression_encodings = vec![CompressionEncoding::Brotli, CompressionEncoding::Gzip];
        route.compression_gzip_level = 1;
        route.compression_brotli_level = 11;
        route.compression_zstd_level = 19;
        let toml_str = toml::to_string(&exported_with(&route)).expect("re-encode");

        let target = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let data = parse_toml(&toml_str).expect("the export imports");
        import_to_store(&target, &data).expect("test setup: import succeeds");
        let imported = target
            .get_route(&route.id)
            .expect("route reads")
            .expect("route imported");
        assert_eq!(imported.compression_encodings, route.compression_encodings);
        assert_eq!(imported.compression_gzip_level, 1);
        assert_eq!(imported.compression_brotli_level, 11);
        assert_eq!(imported.compression_zstd_level, 19);
    }

    #[test]
    fn test_a_route_exported_before_the_compression_settings_imports_with_the_defaults() {
        let mut document = exported_with(&make_route());
        let route = document
            .get_mut("routes")
            .and_then(|routes| routes.as_array_mut())
            .and_then(|routes| routes.first_mut())
            .and_then(|route| route.as_table_mut())
            .expect("test setup: the export carries the route");
        for field in [
            "compression_encodings",
            "compression_gzip_level",
            "compression_brotli_level",
            "compression_zstd_level",
        ] {
            assert!(
                route.remove(field).is_some(),
                "test setup: {field} exported"
            );
        }
        let data = parse_toml(&toml::to_string(&document).expect("re-encode"))
            .expect("an older export imports");
        let imported = &data.routes[0];
        assert_eq!(
            imported.compression_encodings,
            default_compression_encodings()
        );
        for encoding in CompressionEncoding::ALL {
            assert_eq!(
                imported.compression_level(encoding),
                DEFAULT_COMPRESSION_LEVEL
            );
        }
    }

    #[test]
    fn test_an_import_preview_reports_a_changed_compression_setting() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store.create_route(&route).expect("test setup: route");
        let toml_str = export_to_toml(&store).expect("test setup: export");
        let unchanged = crate::import::parse_toml_for_preview(&toml_str).expect("preview");
        assert!(crate::diff::compute_diff(&store, &unchanged)
            .expect("diff")
            .routes
            .is_empty());

        let edits: [fn(&mut Route); 5] = [
            |r| r.compression_enabled = !r.compression_enabled,
            |r| r.compression_encodings = vec![CompressionEncoding::Zstd],
            |r| r.compression_gzip_level = 1,
            |r| r.compression_brotli_level = 11,
            |r| r.compression_zstd_level = 19,
        ];
        for edit in edits {
            let mut incoming = crate::import::parse_toml_for_preview(&toml_str).expect("preview");
            edit(&mut incoming.routes[0]);
            let diff = crate::diff::compute_diff(&store, &incoming).expect("diff");
            assert_eq!(diff.routes.modified.len(), 1, "{:?}", diff.routes);
        }
    }

    #[test]
    fn test_import_refuses_compression_settings_the_api_refuses() {
        for (field, value) in [
            ("compression_gzip_level", toml::Value::Integer(10)),
            ("compression_brotli_level", toml::Value::Integer(0)),
            ("compression_zstd_level", toml::Value::Integer(22)),
            ("compression_encodings", toml::Value::Array(Vec::new())),
        ] {
            let mut document = exported_with(&make_route());
            document
                .get_mut("routes")
                .and_then(|routes| routes.as_array_mut())
                .and_then(|routes| routes.first_mut())
                .and_then(|route| route.as_table_mut())
                .expect("test setup: the export carries the route")
                .insert(field.to_string(), value);
            let err = parse_toml(&toml::to_string(&document).expect("re-encode"))
                .expect_err(field)
                .to_string();
            assert!(err.contains(field), "{field}: {err}");
        }
    }

    #[test]
    fn test_global_settings_otlp_round_trip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        // Defaults: endpoint None (OTel disabled), protocol http-proto,
        // service name "lorica", sampling 0.1.
        let settings = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert!(settings.otlp_endpoint.is_none());
        assert_eq!(settings.otlp_protocol, "http-proto");
        assert_eq!(settings.otlp_service_name, "lorica");
        assert!((settings.otlp_sampling_ratio - 0.1).abs() < f64::EPSILON);

        // Round-trip non-default values.
        let mut updated = settings;
        updated.otlp_endpoint = Some("http://tempo:4318".to_string());
        updated.otlp_protocol = "grpc".to_string();
        updated.otlp_service_name = "lorica-prod".to_string();
        updated.otlp_sampling_ratio = 0.25;
        store
            .update_global_settings(&updated)
            .expect("test setup: global settings update");

        let fetched = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert_eq!(fetched.otlp_endpoint.as_deref(), Some("http://tempo:4318"));
        assert_eq!(fetched.otlp_protocol, "grpc");
        assert_eq!(fetched.otlp_service_name, "lorica-prod");
        assert!((fetched.otlp_sampling_ratio - 0.25).abs() < f64::EPSILON);

        // Clearing the endpoint (empty string) deserialises back to None
        // so operators can turn OTel off via the dashboard without
        // dropping the row.
        let mut cleared = fetched;
        cleared.otlp_endpoint = None;
        store
            .update_global_settings(&cleared)
            .expect("test setup: global settings update");
        let fetched = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert!(fetched.otlp_endpoint.is_none());
    }

    #[test]
    fn test_global_settings_log_sinks_round_trip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        // Defaults: syslog disabled (no endpoint), udp transport,
        // local0 facility, per-kind severities info/warning/notice,
        // all three kinds enabled, OTLP logs off.
        let settings = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert!(settings.syslog_endpoint.is_none());
        assert_eq!(settings.syslog_transport, "udp");
        assert_eq!(settings.syslog_facility, 16);
        assert_eq!(settings.syslog_severity_access, 6);
        assert_eq!(settings.syslog_severity_waf, 4);
        assert_eq!(settings.syslog_severity_audit, 5);
        assert!(settings.syslog_access_enabled);
        assert!(settings.syslog_waf_enabled);
        assert!(settings.syslog_audit_enabled);
        assert!(settings.syslog_capture_enabled);
        assert!(settings.syslog_tls_ca_pem.is_none());
        assert!(settings.syslog_extra_sd.is_none());
        assert!(!settings.otlp_logs_enabled);
        assert!(settings.otlp_logs_auth_header.is_none());
        // Per-kind OTLP toggles default on (backlog #50): a toggle that
        // appeared as "off" would silently stop an export in flight.
        assert!(settings.otlp_logs_access_enabled);
        assert!(settings.otlp_logs_waf_enabled);
        assert!(settings.otlp_logs_audit_enabled);
        assert!(settings.otlp_logs_capture_enabled);

        // Round-trip non-default values.
        let mut updated = settings;
        updated.syslog_endpoint = Some("siem.internal.example.org:6514".to_string());
        updated.syslog_transport = "tcp-tls".to_string();
        updated.syslog_facility = 17;
        updated.syslog_severity_access = 7;
        updated.syslog_severity_waf = 3;
        updated.syslog_severity_audit = 2;
        updated.syslog_access_enabled = false;
        updated.syslog_waf_enabled = true;
        updated.syslog_audit_enabled = false;
        updated.syslog_capture_enabled = false;
        updated.syslog_tls_ca_pem = Some("-----BEGIN CERTIFICATE-----".to_string());
        updated.syslog_tls_client_cert_pem = Some("-----BEGIN CERTIFICATE-----".to_string());
        updated.syslog_tls_client_key_pem = Some("-----BEGIN PRIVATE KEY-----".to_string());
        updated.syslog_extra_sd = Some("env=prod,dc=eu-west".to_string());
        updated.otlp_logs_enabled = true;
        updated.otlp_logs_auth_header = Some("Bearer token123".to_string());
        updated.otlp_logs_access_enabled = false;
        updated.otlp_logs_waf_enabled = true;
        updated.otlp_logs_audit_enabled = false;
        updated.otlp_logs_capture_enabled = false;
        store
            .update_global_settings(&updated)
            .expect("test setup: global settings update");

        let fetched = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert_eq!(
            fetched.syslog_endpoint.as_deref(),
            Some("siem.internal.example.org:6514")
        );
        assert_eq!(fetched.syslog_transport, "tcp-tls");
        assert_eq!(fetched.syslog_facility, 17);
        assert_eq!(fetched.syslog_severity_access, 7);
        assert_eq!(fetched.syslog_severity_waf, 3);
        assert_eq!(fetched.syslog_severity_audit, 2);
        assert!(!fetched.syslog_access_enabled);
        assert!(fetched.syslog_waf_enabled);
        assert!(!fetched.syslog_audit_enabled);
        assert!(!fetched.syslog_capture_enabled);
        assert_eq!(
            fetched.syslog_tls_client_key_pem.as_deref(),
            Some("-----BEGIN PRIVATE KEY-----")
        );
        assert_eq!(
            fetched.syslog_extra_sd.as_deref(),
            Some("env=prod,dc=eu-west")
        );
        assert!(fetched.otlp_logs_enabled);
        assert_eq!(
            fetched.otlp_logs_auth_header.as_deref(),
            Some("Bearer token123")
        );
        assert!(!fetched.otlp_logs_access_enabled);
        assert!(fetched.otlp_logs_waf_enabled);
        assert!(!fetched.otlp_logs_audit_enabled);
        assert!(!fetched.otlp_logs_capture_enabled);

        // Clearing an optional field (empty string in the KV table)
        // deserialises back to None.
        let mut cleared = fetched;
        cleared.syslog_endpoint = None;
        cleared.otlp_logs_auth_header = None;
        store
            .update_global_settings(&cleared)
            .expect("test setup: global settings update");
        let fetched = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert!(fetched.syslog_endpoint.is_none());
        assert!(fetched.otlp_logs_auth_header.is_none());
    }

    // ---- Migration ----

    #[test]
    fn test_migration_version() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        assert_eq!(
            store
                .schema_version()
                .expect("test setup: schema version reads"),
            crate::store::SCHEMA_HEAD
        );
    }

    #[test]
    fn test_migration_idempotent() {
        // Opening twice should not fail - migrations should be idempotent
        let tmp = NamedTempFile::new().expect("test setup: new() succeeds");
        let path = tmp.path();
        {
            let _store = ConfigStore::open(path, None).expect("test setup: store opens");
        }
        {
            let store = ConfigStore::open(path, None).expect("test setup: store opens");
            assert_eq!(
                store
                    .schema_version()
                    .expect("test setup: schema version reads"),
                crate::store::SCHEMA_HEAD
            );
        }
    }

    #[test]
    fn test_acme_challenges_owned_by_migrations() {
        // Story 9.1 AC #10: the table is created by migration v47, not
        // by lorica-api's ad-hoc DDL, so schema changes to it flow
        // through MIGRATIONS.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let count: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='acme_challenges'",
                [],
                |row| row.get(0),
            )
            .expect("test setup: sqlite_master query");
        assert_eq!(count, 1, "acme_challenges must exist after migrations");

        // Shape, not just existence: `IF NOT EXISTS` makes migration
        // v47 a no-op on databases where the retired ad-hoc DDL
        // already created the table, so the columns the Story 9.5
        // network writer binds must be asserted explicitly.
        // `expires_at` joined them in migration v54 (Story 9.5 AC #6),
        // which is what stops a crashed order from leaving a key
        // authorization served forever.
        let mut stmt = store
            .conn
            .prepare("SELECT name, type FROM pragma_table_info('acme_challenges') ORDER BY name")
            .expect("test setup: pragma prepares");
        let columns: Vec<(String, String)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("test setup: pragma queries")
            .collect::<rusqlite::Result<Vec<(String, String)>>>()
            .expect("test setup: pragma rows read");
        assert_eq!(
            columns,
            vec![
                ("expires_at".to_string(), "TEXT".to_string()),
                ("key_auth".to_string(), "TEXT".to_string()),
                ("token".to_string(), "TEXT".to_string()),
            ],
            "acme_challenges columns must match the migration-owned shape"
        );
    }

    #[test]
    fn test_cluster_config_generation_persists_and_increments() {
        // Story 9.1 AC #6: the counter is persisted (survives a store
        // reopen), unlike the supervisor's in-memory reload
        // generation.
        let tmp = NamedTempFile::new().expect("test setup: new() succeeds");
        let path = tmp.path();
        {
            let store = ConfigStore::open(path, None).expect("test setup: store opens");
            assert_eq!(
                store
                    .cluster_config_generation()
                    .expect("test setup: generation reads"),
                0
            );
            assert_eq!(
                store
                    .increment_cluster_config_generation()
                    .expect("test setup: increment"),
                1
            );
            assert_eq!(
                store
                    .increment_cluster_config_generation()
                    .expect("test setup: increment"),
                2
            );
        }
        {
            let store = ConfigStore::open(path, None).expect("test setup: store reopens");
            assert_eq!(
                store
                    .cluster_config_generation()
                    .expect("test setup: generation reads"),
                2,
                "generation must survive a restart"
            );
            // Story 9.1 AC #7: the takeover epoch is an independent
            // persisted counter (the hot-upgrade double-session
            // interlock primitive).
            assert_eq!(
                store
                    .cluster_takeover_epoch()
                    .expect("test setup: epoch reads"),
                0
            );
            assert_eq!(
                store
                    .increment_cluster_takeover_epoch()
                    .expect("test setup: epoch increments"),
                1
            );
            assert_eq!(
                store
                    .cluster_config_generation()
                    .expect("test setup: generation reads"),
                2,
                "epoch and generation must not share a counter"
            );
        }
    }

    #[test]
    fn test_cluster_ca_round_trips_and_rotates() {
        // Story 9.2 AC #8: the cluster CA persists encrypted and is
        // covered by table-driven key rotation from day one (the
        // fleet identity root must never repeat the dns_providers
        // rotation gap).
        use crate::crypto::EncryptionKey;

        let key1 = EncryptionKey::generate().expect("test setup: key generates");
        let key2 = EncryptionKey::generate().expect("test setup: key generates");
        let store = ConfigStore::open_in_memory_with_key(key1)
            .expect("test setup: in-memory store opens with key");

        assert!(
            store.get_cluster_ca().expect("read").is_none(),
            "no CA before cluster init"
        );
        store
            .set_cluster_ca(
                "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----",
                "-----BEGIN PRIVATE KEY-----\ncluster-ca-secret\n-----END PRIVATE KEY-----",
            )
            .expect("test setup: CA persists");
        let (cert, key) = store.get_cluster_ca().expect("read").expect("CA present");
        assert!(cert.contains("BEGIN CERTIFICATE"));
        assert!(key.contains("cluster-ca-secret"));

        let count = store
            .rotate_encryption_key(&key2)
            .expect("test setup: rotation succeeds");
        assert_eq!(count, 1, "the cluster CA key must rotate");
        assert!(
            store.get_cluster_ca().is_err(),
            "post-rotation read under the old key must fail to decrypt"
        );
    }

    #[test]
    fn test_rotation_covers_dns_provider_credentials() {
        // Story 9.1 AC #8's motivating bug, found live: the pre-9.1
        // hardcoded rotation loop skipped `dns_providers.config`, so a
        // key rotation left DNS credentials undecryptable while
        // reporting success. The table-driven registry must include it.
        use crate::crypto::EncryptionKey;

        let key1 = EncryptionKey::generate().expect("test setup: key generates");
        let key2 = EncryptionKey::generate().expect("test setup: key generates");
        let store = ConfigStore::open_in_memory_with_key(key1)
            .expect("test setup: in-memory store opens with key");

        let provider = make_dns_provider();
        store
            .create_dns_provider(&provider)
            .expect("test setup: dns provider inserts");

        let count = store
            .rotate_encryption_key(&key2)
            .expect("test setup: rotation succeeds");
        assert_eq!(count, 1, "the dns provider credential must rotate");

        // The store still holds key1 in memory, so a read now fails to
        // decrypt - proof the stored bytes were re-encrypted under
        // key2 (production rotation restarts with the new key file).
        assert!(
            store.get_dns_provider(&provider.id).is_err(),
            "post-rotation read under the old key must fail to decrypt"
        );
    }

    #[test]
    fn rotation_registry_covers_every_encrypting_store_module() {
        // Story 9.1 AC #8 drift gate: recursively scan every store
        // module at test time. A module that encrypts at rest may only
        // write into tables that ENCRYPTED_COLUMNS names (or tables
        // explicitly listed below as non-encrypted write targets), so
        // a new module encrypting into an unregistered table fails
        // here instead of silently bricking that secret at the next
        // key rotation. `mod.rs` is exempt: it hosts the registry and
        // the table-driven rotation itself, whose SQL is format!-built
        // from the registry.
        use std::collections::HashSet;

        // Tables an encrypting module writes WITHOUT encrypted
        // content. Every entry is a reviewed decision.
        const NON_ENCRYPTED_WRITE_TARGETS: &[(&str, &str)] = &[
            // delete_certificate clears routes.certificate_id.
            ("certs.rs", "routes"),
        ];

        // Normalise before scanning so the gate does not depend on
        // the author's SQL formatting habits: collapse all whitespace
        // (multi-line statements) and match keywords
        // ASCII-case-insensitively (per-char uppercase, so byte
        // offsets stay aligned with the normalised source).
        fn extract_write_tables(src: &str) -> HashSet<String> {
            let normalized: String = src.split_whitespace().collect::<Vec<_>>().join(" ");
            let upper: String = normalized.chars().map(|c| c.to_ascii_uppercase()).collect();
            let mut tables = HashSet::new();
            for (marker, is_update) in [
                ("INSERT INTO ", false),
                ("INSERT OR REPLACE INTO ", false),
                ("UPDATE ", true),
            ] {
                for (idx, _) in upper.match_indices(marker) {
                    let rest = &normalized[idx + marker.len()..];
                    let table: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_lowercase() || *c == '_')
                        .collect();
                    if table.is_empty() {
                        continue;
                    }
                    // Only count actual SQL statements: the keyword
                    // also appears in prose ("Update an existing
                    // certificate"), so require the table to be
                    // followed by the statement's next clause.
                    let after = rest[table.len()..].trim_start();
                    let after_upper: String = after
                        .chars()
                        .take(8)
                        .map(|c| c.to_ascii_uppercase())
                        .collect();
                    let is_sql = if is_update {
                        after_upper.starts_with("SET ")
                    } else {
                        after.starts_with('(') || after_upper.starts_with("VALUES")
                    };
                    if is_sql {
                        tables.insert(table);
                    }
                }
            }
            tables
        }

        // Table-level coverage is too coarse for the key/value
        // `global_settings` table: dozens of plaintext settings and a
        // few encrypted secrets share the same INSERT, so a new
        // encrypted row could hide behind the already-registered
        // table. For every `encrypt_config(` call whose following
        // INSERT targets `global_settings`, extract the literal row
        // key and require a matching `EncryptedColumn::KvText` entry.
        fn extract_encrypted_kv_row_keys(src: &str, path: &std::path::Path) -> HashSet<String> {
            let normalized: String = src.split_whitespace().collect::<Vec<_>>().join(" ");
            let mut keys = HashSet::new();
            for (idx, _) in normalized.match_indices("encrypt_config(") {
                let mut window_end = std::cmp::min(idx + 800, normalized.len());
                while !normalized.is_char_boundary(window_end) {
                    window_end -= 1;
                }
                let window = &normalized[idx..window_end];
                let Some(into_at) = window.find("INTO global_settings") else {
                    continue;
                };
                let after_into = &window[into_at..];
                let key = after_into
                    .find("VALUES ('")
                    .map(|v| &after_into[v + "VALUES ('".len()..])
                    .and_then(|rest| rest.split('\'').next())
                    .filter(|k| !k.is_empty());
                match key {
                    Some(k) => {
                        keys.insert(k.to_string());
                    }
                    None => panic!(
                        "{}: encrypt_config() write into global_settings without an \
                         extractable literal row key; the KV coverage gate needs updating \
                         for the new write shape",
                        path.display()
                    ),
                }
            }
            keys
        }

        fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("test setup: store dir lists") {
                let path = entry.expect("test setup: dir entry").path();
                if path.is_dir() {
                    rs_files(&path, out);
                } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                    out.push(path);
                }
            }
        }

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/store");
        let registry: HashSet<&str> = crate::store::rotation_covered_tables()
            .into_iter()
            .collect();
        let kv_registry: HashSet<&str> = crate::store::rotation_covered_kv_row_keys()
            .into_iter()
            .collect();
        let mut files = Vec::new();
        rs_files(&dir, &mut files);
        let mut scanned = 0usize;
        let mut kv_keys_seen = 0usize;
        for path in files {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .expect("test setup: file name")
                .to_string();
            if file_name == "mod.rs" {
                continue;
            }
            let src = std::fs::read_to_string(&path).expect("test setup: source reads");
            if !(src.contains("encrypt_config(") || src.contains("encrypt_key_pem")) {
                continue;
            }
            scanned += 1;
            let tables = extract_write_tables(&src);
            assert!(
                !tables.is_empty(),
                "{} encrypts at rest but the scan found no INSERT/UPDATE target; \
                 the gate's SQL extraction needs updating",
                path.display()
            );
            for table in &tables {
                let exempt = NON_ENCRYPTED_WRITE_TARGETS
                    .iter()
                    .any(|(file, t)| *file == file_name && t == table);
                assert!(
                    registry.contains(table.as_str()) || exempt,
                    "{} encrypts at rest and writes into `{table}`, which is neither in \
                     ENCRYPTED_COLUMNS nor listed as a reviewed non-encrypted write target; \
                     register the column in store/mod.rs (or record the exemption here)",
                    path.display()
                );
            }
            for row_key in extract_encrypted_kv_row_keys(&src, &path) {
                kv_keys_seen += 1;
                assert!(
                    kv_registry.contains(row_key.as_str()),
                    "{} encrypts the global_settings row `{row_key}` but no \
                     EncryptedColumn::KvText entry covers it; a key rotation would \
                     silently skip this secret - register it in store/mod.rs",
                    path.display()
                );
            }
        }
        // Same floor logic as `scanned`: the KV extraction must keep
        // finding the two Story 9.8 sink secrets or it has gone blind.
        assert!(
            kv_keys_seen >= 2,
            "expected at least 2 encrypted global_settings row keys, found {kv_keys_seen}"
        );
        // Sanity floor so a scan breakage fails loudly instead of
        // passing on an empty set (same pattern as the openapi gate).
        assert!(
            scanned >= 4,
            "expected at least 4 encrypting store modules, scanned {scanned}"
        );
    }

    // ---- Export/Import round-trip ----

    #[test]
    fn test_export_import_round_trip() {
        let store1 = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        // Populate with test data
        let cert = make_certificate();
        store1
            .create_certificate(&cert)
            .expect("test setup: certificate inserts");

        let mut route = make_route();
        route.certificate_id = Some(cert.id.clone());
        store1
            .create_route(&route)
            .expect("test setup: route inserts");

        let backend = make_backend();
        store1
            .create_backend(&backend)
            .expect("test setup: backend inserts");
        store1
            .link_route_backend(&route.id, &backend.id)
            .expect("test setup: route/backend link");

        let nc = make_notification_config();
        store1
            .create_notification_config(&nc)
            .expect("test setup: notification config inserts");

        let pref = make_user_preference();
        store1
            .create_user_preference(&pref)
            .expect("test setup: user preference inserts");

        let user = make_user();
        store1
            .create_user(&user)
            .expect("test setup: admin user inserts");

        let settings = GlobalSettings {
            management_port: 8443,
            log_level: "debug".into(),
            default_health_check_interval_s: 30,
            cert_warning_days: 14,
            cert_critical_days: 3,

            ..GlobalSettings::default()
        };
        store1
            .update_global_settings(&settings)
            .expect("test setup: global settings update");

        // Export
        let toml_str = export_to_toml(&store1).expect("test setup: toml export succeeds");

        // Verify password hash is redacted in export
        assert!(toml_str.contains("**REDACTED**"));
        assert!(!toml_str.contains(&user.password_hash));

        // Import into a fresh store - restore real hash since export redacts it
        let store2 = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let toml_for_import = toml_str.replace("**REDACTED**", &user.password_hash);
        let data = parse_toml(&toml_for_import).expect("test setup: toml parses");
        import_to_store(&store2, &data).expect("test setup: import succeeds");

        // Verify all data matches
        let routes2 = store2.list_routes().expect("test setup: routes listed");
        assert_eq!(routes2.len(), 1);
        assert_eq!(routes2[0].hostname, route.hostname);
        assert_eq!(routes2[0].certificate_id, Some(cert.id.clone()));

        let backends2 = store2.list_backends().expect("test setup: backends listed");
        assert_eq!(backends2.len(), 1);
        assert_eq!(backends2[0].address, backend.address);

        let links = store2
            .list_backends_for_route(&route.id)
            .expect("test setup: backends for route listed");
        assert_eq!(links, vec![backend.id.clone()]);

        let certs2 = store2
            .list_certificates()
            .expect("test setup: certificates listed");
        assert_eq!(certs2.len(), 1);
        assert_eq!(certs2[0].domain, cert.domain);

        let ncs2 = store2
            .list_notification_configs()
            .expect("test setup: notification configs listed");
        assert_eq!(ncs2.len(), 1);

        let prefs2 = store2
            .list_user_preferences()
            .expect("test setup: user preferences listed");
        assert_eq!(prefs2.len(), 1);
        assert_eq!(prefs2[0].preference_key, pref.preference_key);

        let users2 = store2.list_users().expect("test setup: admin users listed");
        assert_eq!(users2.len(), 1);
        assert_eq!(users2[0].username, user.username);

        let settings2 = store2
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert_eq!(settings2.management_port, 8443);
        assert_eq!(settings2.log_level, "debug");
    }

    // ---- WAL mode / crash safety ----

    #[test]
    fn test_wal_mode_enabled() {
        let tmp = NamedTempFile::new().expect("test setup: new() succeeds");
        let store = ConfigStore::open(tmp.path(), None).expect("test setup: store opens");

        // Verify WAL mode by writing and reading back
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        // Data survives re-open (simulates crash recovery)
        drop(store);
        let store2 = ConfigStore::open(tmp.path(), None).expect("test setup: store opens");
        let fetched = store2
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.hostname, "example.com");
    }

    // ---- Import validation ----

    #[test]
    fn test_import_validates_references() {
        let toml_str = r#"
version = 1

[global_settings]
management_port = 9443
log_level = "info"
default_health_check_interval_s = 10

[[routes]]
id = "route-1"
hostname = "test.com"
path_prefix = "/"
certificate_id = "nonexistent-cert"
load_balancing = "round_robin"
waf_enabled = false
waf_mode = "detection"

enabled = true
created_at = "2026-01-01T00:00:00Z"
updated_at = "2026-01-01T00:00:00Z"
"#;
        let result = parse_toml(toml_str);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("unknown certificate_id"));
    }

    #[test]
    fn test_import_validates_route_backend_refs() {
        let toml_str = r#"
version = 1

[global_settings]
management_port = 9443
log_level = "info"
default_health_check_interval_s = 10

[[route_backends]]
route_id = "nonexistent"
backend_id = "also-nonexistent"
"#;
        let result = parse_toml(toml_str);
        assert!(result.is_err());
    }

    /// A minimal import TOML whose `connection_allow_cidrs` holds
    /// exactly `entry`.
    fn toml_with_allow_cidr(entry: &str) -> String {
        format!(
            "version = 1\n\n\
             [global_settings]\n\
             management_port = 9443\n\
             log_level = \"info\"\n\
             default_health_check_interval_s = 10\n\
             connection_allow_cidrs = [\"{entry}\"]\n"
        )
    }

    #[test]
    fn test_import_refuses_a_malformed_cidr_naming_the_field() {
        let err = parse_toml(&toml_with_allow_cidr("10.0.0.0/33"))
            .expect_err("a /33 is not a v4 network")
            .to_string();
        assert!(err.contains("connection_allow_cidrs"), "{err}");
        assert!(err.contains("10.0.0.0/33"), "{err}");
    }

    #[test]
    fn test_import_accepts_a_well_formed_cidr() {
        let data = parse_toml(&toml_with_allow_cidr("10.0.0.0/8")).expect("a /8 is a v4 network");
        assert_eq!(data.global_settings.connection_allow_cidrs, ["10.0.0.0/8"]);
    }

    #[test]
    fn test_import_refuses_a_malformed_entry_in_every_cidr_setting() {
        for (field, _) in GlobalSettings::default().cidr_lists() {
            let toml_str = format!(
                "version = 1\n\n\
                 [global_settings]\n\
                 management_port = 9443\n\
                 log_level = \"info\"\n\
                 default_health_check_interval_s = 10\n\
                 {field} = [\"10.0.0.0/33\"]\n"
            );
            let err = parse_toml(&toml_str)
                .expect_err("a /33 is not a v4 network")
                .to_string();
            assert!(
                err.contains(field),
                "the refusal does not name {field}: {err}"
            );
        }
    }

    // ---- File-based export/import ----

    #[test]
    fn test_file_export_import() {
        let store1 = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store1
            .create_route(&route)
            .expect("test setup: route inserts");

        let tmp = NamedTempFile::new().expect("test setup: new() succeeds");
        crate::export::export_to_file(&store1, tmp.path()).expect("test setup: value present");

        let store2 = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let content = std::fs::read_to_string(tmp.path()).expect("test setup: file reads");
        import_to_store(&store2, &parse_toml(&content).expect("parses")).expect("imports");

        let routes = store2.list_routes().expect("test setup: routes listed");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].hostname, route.hostname);
    }

    // ---- Encryption at rest ----

    #[test]
    fn test_key_pem_encrypted_at_rest() {
        use crate::crypto::EncryptionKey;

        let key = EncryptionKey::generate().expect("test setup: key generates");
        let store = ConfigStore::open_in_memory_with_key(key)
            .expect("test setup: in-memory store opens with key");
        let cert = make_certificate();
        let original_key_pem = cert.key_pem.clone();

        store
            .create_certificate(&cert)
            .expect("test setup: certificate inserts");

        // Verify we can read back the decrypted key_pem
        let fetched = store
            .get_certificate(&cert.id)
            .expect("test setup: certificate fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.key_pem, original_key_pem);

        // Verify it's stored encrypted in the DB (raw query)
        let raw: Vec<u8> = store
            .conn
            .query_row(
                "SELECT key_pem FROM certificates WHERE id=?1",
                rusqlite::params![cert.id],
                |row| row.get(0),
            )
            .expect("test setup: value present");
        // Encrypted data should differ from plaintext
        assert_ne!(raw, original_key_pem.as_bytes());
        // Encrypted data should be larger (nonce + tag overhead)
        assert!(raw.len() > original_key_pem.len());
    }

    #[test]
    fn test_key_pem_round_trip_with_encryption() {
        use crate::crypto::EncryptionKey;

        let key = EncryptionKey::generate().expect("test setup: key generates");
        let store = ConfigStore::open_in_memory_with_key(key)
            .expect("test setup: in-memory store opens with key");

        let cert = make_certificate();
        store
            .create_certificate(&cert)
            .expect("test setup: certificate inserts");

        // List also decrypts
        let certs = store
            .list_certificates()
            .expect("test setup: certificates listed");
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].key_pem, cert.key_pem);

        // Update also encrypts
        let mut updated = cert.clone();
        updated.key_pem = "-----BEGIN PRIVATE KEY-----\nnew key\n-----END PRIVATE KEY-----".into();
        store
            .update_certificate(&updated)
            .expect("test setup: certificate updates");

        let fetched = store
            .get_certificate(&updated.id)
            .expect("test setup: certificate fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.key_pem, updated.key_pem);
    }

    #[test]
    fn the_listing_without_private_keys_is_the_listing_less_its_keys_and_decrypts_none() {
        use crate::crypto::EncryptionKey;

        let key = EncryptionKey::generate().expect("test setup: key generates");
        let store = ConfigStore::open_in_memory_with_key(key)
            .expect("test setup: in-memory store opens with key");
        let mut second = make_certificate();
        second.domain = "a.example.com".into();
        second.is_acme = true;
        second.acme_method = Some("http01".into());
        for cert in [make_certificate(), second] {
            store
                .create_certificate(&cert)
                .expect("test setup: certificate inserts");
        }

        let with_keys = store
            .list_certificates()
            .expect("test setup: certificates listed");
        let without = store
            .list_certificates_without_private_keys()
            .expect("the listing without keys");
        assert!(without.iter().all(|cert| cert.key_pem.is_empty()));
        let blanked: Vec<serde_json::Value> = with_keys
            .into_iter()
            .map(|mut cert| {
                cert.key_pem = String::new();
                serde_json::to_value(cert).expect("a certificate serialises")
            })
            .collect();
        let listed: Vec<serde_json::Value> = without
            .into_iter()
            .map(|cert| serde_json::to_value(cert).expect("a certificate serialises"))
            .collect();
        assert_eq!(listed, blanked, "same rows, same order, same fields");

        // A key blob that no longer decrypts fails the full listing and
        // not this one, which is what shows it never decrypts a key.
        store
            .conn
            .execute("UPDATE certificates SET key_pem = X'00'", [])
            .expect("test setup: key blobs overwritten");
        assert!(store.list_certificates().is_err());
        assert_eq!(
            store
                .list_certificates_without_private_keys()
                .expect("the listing without keys reads no key")
                .len(),
            2
        );
    }

    // ---- ConfigDiff tests ----

    #[test]
    fn test_diff_empty_to_empty() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");
        let import_data = parse_toml(&toml_str).expect("test setup: toml parses");
        let diff =
            crate::diff::compute_diff(&store, &import_data).expect("test setup: diff computes");
        assert!(diff.is_empty());
    }

    #[test]
    fn test_diff_detects_added_route() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();

        // Build import data with one route, current store is empty
        let toml_str = {
            let temp = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
            temp.create_route(&route)
                .expect("test setup: route inserts");
            export_to_toml(&temp).expect("test setup: toml export succeeds")
        };
        let import_data = parse_toml(&toml_str).expect("test setup: toml parses");
        let diff =
            crate::diff::compute_diff(&store, &import_data).expect("test setup: diff computes");

        assert_eq!(diff.routes.added.len(), 1);
        assert!(diff.routes.removed.is_empty());
        assert!(diff.routes.modified.is_empty());
    }

    #[test]
    fn test_diff_detects_removed_backend() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let backend = make_backend();
        store
            .create_backend(&backend)
            .expect("test setup: backend inserts");

        // Import data with no backends
        let toml_str = {
            let temp = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
            export_to_toml(&temp).expect("test setup: toml export succeeds")
        };
        let import_data = parse_toml(&toml_str).expect("test setup: toml parses");
        let diff =
            crate::diff::compute_diff(&store, &import_data).expect("test setup: diff computes");

        assert!(diff.backends.added.is_empty());
        assert_eq!(diff.backends.removed.len(), 1);
    }

    #[test]
    fn test_diff_detects_modified_route() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        // Modify hostname in import data
        let mut modified = route.clone();
        modified.hostname = "modified.com".into();
        let toml_str = {
            let temp = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
            temp.create_route(&modified)
                .expect("test setup: route inserts");
            export_to_toml(&temp).expect("test setup: toml export succeeds")
        };
        let import_data = parse_toml(&toml_str).expect("test setup: toml parses");
        let diff =
            crate::diff::compute_diff(&store, &import_data).expect("test setup: diff computes");

        assert!(diff.routes.added.is_empty());
        assert!(diff.routes.removed.is_empty());
        assert_eq!(diff.routes.modified.len(), 1);
    }

    #[test]
    fn test_diff_detects_group_name_change() {
        // v1.4.1: changing only group_name must surface in compute_diff
        // so an import preview shows the classification drift. The
        // proxy does not reload on this field alone, but an import
        // diff is a user-facing view of "what will change".
        let store = ConfigStore::open_in_memory().expect("test setup");
        let mut route = make_route();
        route.group_name = "staging".into();
        store.create_route(&route).expect("test setup");

        let mut modified = route.clone();
        modified.group_name = "prod".into();
        let toml_str = {
            let temp = ConfigStore::open_in_memory().expect("test setup");
            temp.create_route(&modified).expect("test setup");
            export_to_toml(&temp).expect("test setup")
        };
        let import_data = parse_toml(&toml_str).expect("test setup");
        let diff = crate::diff::compute_diff(&store, &import_data).expect("test setup");

        assert_eq!(diff.routes.modified.len(), 1);
    }

    #[test]
    fn test_diff_detects_settings_change() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        let toml_str = r#"
version = 1

[global_settings]
management_port = 9443
log_level = "debug"
default_health_check_interval_s = 30
"#;
        let import_data = parse_toml(toml_str).expect("test setup: toml parses");
        let diff =
            crate::diff::compute_diff(&store, &import_data).expect("test setup: diff computes");

        assert_eq!(diff.global_settings.changes.len(), 2);
        assert!(!diff.is_empty());
    }

    // ---- Import validation edge cases ----

    #[test]
    fn test_import_version_zero_rejected() {
        let toml_str = r#"
version = 0

[global_settings]
management_port = 9443
log_level = "info"
default_health_check_interval_s = 10
"#;
        let result = parse_toml(toml_str);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("version must be >= 1"));
    }

    #[test]
    fn test_import_empty_string_fails() {
        let result = parse_toml("");
        assert!(result.is_err());
    }

    #[test]
    fn test_import_malformed_toml_syntax_fails() {
        let result = parse_toml("this is {{ not valid toml");
        assert!(result.is_err());
    }

    #[test]
    fn test_import_missing_global_settings_fails() {
        let toml_str = r#"
version = 1
"#;
        let result = parse_toml(toml_str);
        assert!(result.is_err());
    }

    #[test]
    fn test_import_route_backend_unknown_route_ref() {
        let toml_str = r#"
version = 1

[global_settings]
management_port = 9443
log_level = "info"
default_health_check_interval_s = 10

[[backends]]
id = "b1"
address = "10.0.0.1:8080"
weight = 100
health_status = "healthy"
health_check_enabled = true
health_check_interval_s = 10
lifecycle_state = "normal"
active_connections = 0
tls_upstream = false
created_at = "2026-01-01T00:00:00Z"
updated_at = "2026-01-01T00:00:00Z"

[[route_backends]]
route_id = "nonexistent-route"
backend_id = "b1"
"#;
        let result = parse_toml(toml_str);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("unknown route_id"));
    }

    #[test]
    fn test_import_route_backend_unknown_backend_ref() {
        let toml_str = r#"
version = 1

[global_settings]
management_port = 9443
log_level = "info"
default_health_check_interval_s = 10

[[routes]]
id = "r1"
hostname = "test.com"
path_prefix = "/"
load_balancing = "round_robin"
waf_enabled = false
waf_mode = "detection"

enabled = true
created_at = "2026-01-01T00:00:00Z"
updated_at = "2026-01-01T00:00:00Z"

[[route_backends]]
route_id = "r1"
backend_id = "nonexistent-backend"
"#;
        let result = parse_toml(toml_str);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("unknown backend_id"));
    }

    #[test]
    fn test_import_valid_minimal() {
        let toml_str = r#"
version = 1

[global_settings]
management_port = 9443
log_level = "info"
default_health_check_interval_s = 10
"#;
        let data = parse_toml(toml_str).expect("test setup: toml parses");
        assert_eq!(data.version, 1);
        assert!(data.routes.is_empty());
        assert!(data.backends.is_empty());
    }

    #[test]
    fn test_import_replaces_all_data() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        // Pre-populate
        store
            .create_route(&make_route())
            .expect("test setup: route inserts");
        store
            .create_backend(&make_backend())
            .expect("test setup: backend inserts");
        assert_eq!(
            store
                .list_routes()
                .expect("test setup: routes listed")
                .len(),
            1
        );
        assert_eq!(
            store
                .list_backends()
                .expect("test setup: backends listed")
                .len(),
            1
        );

        // Import empty config
        let toml_str = r#"
version = 1

[global_settings]
management_port = 9443
log_level = "info"
default_health_check_interval_s = 10
"#;
        let data = parse_toml(toml_str).expect("test setup: toml parses");
        import_to_store(&store, &data).expect("test setup: import succeeds");

        // Everything should be cleared
        assert!(store
            .list_routes()
            .expect("test setup: routes listed")
            .is_empty());
        assert!(store
            .list_backends()
            .expect("test setup: backends listed")
            .is_empty());
    }

    // ---- ConfigDiff edge cases ----

    #[test]
    fn test_diff_route_backends_added_and_removed() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        let backend1 = make_backend();
        store
            .create_route(&route)
            .expect("test setup: route inserts");
        store
            .create_backend(&backend1)
            .expect("test setup: backend inserts");
        store
            .link_route_backend(&route.id, &backend1.id)
            .expect("test setup: route/backend link");

        // Import data with a different backend link
        let mut backend2 = make_backend();
        backend2.id = "backend-new".into();
        let temp = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        temp.create_route(&route)
            .expect("test setup: route inserts");
        temp.create_backend(&backend2)
            .expect("test setup: backend inserts");
        temp.link_route_backend(&route.id, &backend2.id)
            .expect("test setup: route/backend link");
        let toml_str = export_to_toml(&temp).expect("test setup: toml export succeeds");

        let import_data = parse_toml(&toml_str).expect("test setup: toml parses");
        let diff =
            crate::diff::compute_diff(&store, &import_data).expect("test setup: diff computes");

        assert!(!diff.route_backends.added.is_empty());
        assert!(!diff.route_backends.removed.is_empty());
    }

    #[test]
    fn test_diff_notification_config_changes() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let nc = make_notification_config();
        store
            .create_notification_config(&nc)
            .expect("test setup: notification config inserts");

        // Import with modified notification
        let mut modified = nc.clone();
        modified.enabled = false;
        let temp = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        temp.create_notification_config(&modified)
            .expect("test setup: notification config inserts");
        let toml_str = export_to_toml(&temp).expect("test setup: toml export succeeds");

        let import_data = parse_toml(&toml_str).expect("test setup: toml parses");
        let diff =
            crate::diff::compute_diff(&store, &import_data).expect("test setup: diff computes");

        assert_eq!(diff.notification_configs.modified.len(), 1);
    }

    #[test]
    fn test_diff_user_changes() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let user = make_user();
        store
            .create_user(&user)
            .expect("test setup: admin user inserts");

        // Import with modified username
        let mut modified = user.clone();
        modified.username = "superadmin".into();
        let temp = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        temp.create_user(&modified)
            .expect("test setup: admin user inserts");
        let toml_str = export_to_toml(&temp).expect("test setup: toml export succeeds");

        // Restore real hash since export redacts it
        let toml_str = toml_str.replace("**REDACTED**", &modified.password_hash);
        let import_data = parse_toml(&toml_str).expect("test setup: toml parses");
        let diff =
            crate::diff::compute_diff(&store, &import_data).expect("test setup: diff computes");

        assert_eq!(diff.users.modified.len(), 1);
    }

    #[test]
    fn test_diff_user_preference_changes() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let pref = make_user_preference();
        store
            .create_user_preference(&pref)
            .expect("test setup: user preference inserts");

        let mut modified = pref.clone();
        modified.value = PreferenceValue::Always;
        let temp = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        temp.create_user_preference(&modified)
            .expect("test setup: user preference inserts");
        let toml_str = export_to_toml(&temp).expect("test setup: toml export succeeds");

        let import_data = parse_toml(&toml_str).expect("test setup: toml parses");
        let diff =
            crate::diff::compute_diff(&store, &import_data).expect("test setup: diff computes");

        assert_eq!(diff.user_preferences.modified.len(), 1);
    }

    #[test]
    fn test_diff_all_settings_fields() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        let toml_str = r#"
version = 1

[global_settings]
management_port = 8443
log_level = "debug"
default_health_check_interval_s = 30
cert_warning_days = 14
cert_critical_days = 3
"#;
        let import_data = parse_toml(toml_str).expect("test setup: toml parses");
        let diff =
            crate::diff::compute_diff(&store, &import_data).expect("test setup: diff computes");

        // All 5 settings should differ from defaults
        assert_eq!(diff.global_settings.changes.len(), 5);
    }

    #[test]
    fn test_diff_certificate_changes() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let cert = make_certificate();
        store
            .create_certificate(&cert)
            .expect("test setup: certificate inserts");

        let mut modified = cert.clone();
        modified.domain = "new-domain.com".into();
        let temp = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        temp.create_certificate(&modified)
            .expect("test setup: certificate inserts");
        let toml_str = export_to_toml(&temp).expect("test setup: toml export succeeds");

        let import_data =
            crate::import::parse_toml_for_preview(&toml_str).expect("test setup: value present");
        let diff =
            crate::diff::compute_diff(&store, &import_data).expect("test setup: diff computes");

        assert_eq!(diff.certificates.modified.len(), 1);
    }

    // ---- Export tests ----

    #[test]
    fn test_export_empty_store_produces_valid_toml() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");
        assert!(toml_str.contains("version = 1"));
        assert!(toml_str.contains("[global_settings]"));
        // Should be re-importable
        let data = parse_toml(&toml_str).expect("test setup: toml parses");
        assert_eq!(data.version, 1);
    }

    #[test]
    fn test_export_redacts_webhook_url() {
        // v1.5.1 audit L-5 : a Slack incoming-webhook URL is itself
        // a bearer-style credential (anyone with the URL can post
        // to the channel). The exporter must replace it with the
        // REDACTED placeholder so the URL does not leak through
        // every TOML export an operator ships to CI / git / S3.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let nc = NotificationConfig {
            id: new_id(),
            channel: NotificationChannel::Slack,
            enabled: true,
            config: r#"{"url":"https://hooks.slack.com/services/T0/B0/SECRET-TOKEN"}"#.into(),
            alert_types: vec!["cert_expiry".into()],
        };
        store
            .create_notification_config(&nc)
            .expect("test setup: notification config inserts");

        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");
        assert!(
            !toml_str.contains("SECRET-TOKEN"),
            "raw webhook URL must not appear in the export"
        );
        assert!(
            !toml_str.contains("hooks.slack.com/services/T0/B0"),
            "even the prefix path must not leak"
        );
        assert!(
            toml_str.contains("**REDACTED**"),
            "REDACTED placeholder must appear (in the scrubbed URL field)"
        );
    }

    #[test]
    fn test_export_redacts_webhook_auth_header() {
        // Generic webhook with Bearer auth_header - the token must
        // never reach a TOML export.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let nc = NotificationConfig {
            id: new_id(),
            channel: NotificationChannel::Webhook,
            enabled: true,
            config: r#"{"url":"https://alerts.example.com/in","auth_header":"Bearer abc123-secret-token"}"#.into(),
            alert_types: vec!["waf_alert".into()],
        };
        store
            .create_notification_config(&nc)
            .expect("test setup: notification config inserts");

        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");
        assert!(
            !toml_str.contains("abc123-secret-token"),
            "raw bearer token must not appear in the export"
        );
        assert!(
            !toml_str.contains("alerts.example.com/in"),
            "raw webhook URL must not appear in the export"
        );
    }

    #[test]
    fn test_export_preserves_empty_webhook_fields() {
        // A webhook config that has no URL / auth_header set yet
        // (operator opened the dialog but did not save) must
        // round-trip cleanly without inheriting a REDACTED
        // placeholder that would later trip the import validator.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let nc = NotificationConfig {
            id: new_id(),
            channel: NotificationChannel::Webhook,
            enabled: false,
            config: r#"{"url":"","auth_header":""}"#.into(),
            alert_types: vec![],
        };
        store
            .create_notification_config(&nc)
            .expect("test setup: notification config inserts");

        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");
        // The webhook entry must NOT contribute a REDACTED token
        // (user password_hash will, so we cannot grep the
        // whole document - check the notification block only).
        let nc_block = toml_str
            .split("[[notification_configs]]")
            .nth(1)
            .expect("notification block present");
        // Stop at the next top-level section so we don't read into
        // users / certificates / ...
        let nc_block = nc_block.split("\n[[").next().unwrap_or(nc_block);
        assert!(
            !nc_block.contains("**REDACTED**"),
            "empty webhook fields must not be replaced by REDACTED, got block: {nc_block}"
        );
    }

    #[test]
    fn test_import_rejects_redacted_webhook_url() {
        // v1.5.1 audit L-5 : the import validator must reject the
        // REDACTED placeholder on Webhook / Slack channels (was
        // previously Email-only) so an old TOML cannot silently
        // swap a live webhook URL for the placeholder, breaking
        // alert delivery without trace.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let nc = NotificationConfig {
            id: new_id(),
            channel: NotificationChannel::Slack,
            enabled: true,
            config: r#"{"url":"https://hooks.slack.com/services/T0/B0/SECRET"}"#.into(),
            alert_types: vec!["cert_expiry".into()],
        };
        store
            .create_notification_config(&nc)
            .expect("test setup: notification config inserts");

        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");
        // parse_toml runs validate() inline (paired with the
        // existing redacted-secret rejections), so a round-tripped
        // export with the REDACTED placeholder fails at parse time.
        let err = parse_toml(&toml_str).expect_err("parse must reject the REDACTED placeholder");
        let msg = err.to_string();
        assert!(
            msg.contains("redacted"),
            "error message must mention the redacted state, got: {msg}"
        );
        assert!(
            msg.contains(NotificationChannel::Slack.as_str()),
            "error message must name the channel kind, got: {msg}"
        );
    }

    #[test]
    fn test_export_redacts_bot_hmac_secret_hex() {
        // v1.5.1 audit H-1 : `bot_hmac_secret_hex` must be replaced
        // with the REDACTED placeholder on TOML export so a config
        // file shipped to CI / git / S3 does not leak a forgeable
        // bot-protection cookie key. An empty / never-initialised
        // secret is exported as-is (nothing to leak).
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let secret_hex = "a".repeat(64);
        let mut s = store.get_global_settings().expect("test setup");
        s.bot_hmac_secret_hex = secret_hex.clone();
        store
            .update_global_settings(&s)
            .expect("test setup: settings update");

        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");

        assert!(
            toml_str.contains("bot_hmac_secret_hex = \"**REDACTED**\""),
            "non-empty secret must be replaced with the REDACTED placeholder"
        );
        assert!(
            !toml_str.contains(&secret_hex),
            "raw hex must not appear anywhere in the export"
        );
    }

    #[test]
    fn test_export_preserves_empty_bot_hmac_secret_hex() {
        // Empty secret (never-initialised) is exported as-is (no
        // placeholder, no `REDACTED`) so a fresh store round-trips
        // cleanly and regenerates the secret on first reload after
        // import.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");
        assert!(
            toml_str.contains("bot_hmac_secret_hex = \"\""),
            "empty secret stays empty in export"
        );
        assert!(
            !toml_str.contains("bot_hmac_secret_hex = \"**REDACTED**\""),
            "empty secret must not surface as REDACTED"
        );
    }

    #[test]
    fn test_import_rejects_redacted_bot_hmac_secret_hex() {
        // v1.5.1 audit H-1 : importing a TOML with the `**REDACTED**`
        // placeholder must fail loudly so an old export cannot
        // silently rotate a live HMAC secret and invalidate every
        // outstanding bot-protection cookie. Operator must either
        // provide the real hex or clear the field.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut s = store.get_global_settings().expect("test setup");
        s.bot_hmac_secret_hex = "a".repeat(64);
        store
            .update_global_settings(&s)
            .expect("test setup: settings update");

        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");

        // `parse_toml` runs `validate()` inline (paired with the
        // existing `password_hash` / `key_pem` / SMTP-password
        // rejections), so the REDACTED bot HMAC secret is caught
        // at parse time - even earlier than `import_to_store`.
        let err = parse_toml(&toml_str).expect_err("parse must reject the REDACTED placeholder");
        let msg = err.to_string();
        assert!(
            msg.contains("bot_hmac_secret_hex"),
            "error message must name the field, got: {msg}"
        );
        assert!(
            msg.contains("redacted"),
            "error message must mention the redacted state, got: {msg}"
        );
    }

    #[test]
    fn test_export_redacts_log_sink_secrets() {
        // Story 9.8 AC #8: the syslog mTLS client key and the OTLP
        // logs Authorization header are credentials for the operator's
        // log pipeline and must never leave the node in a TOML export.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut s = store.get_global_settings().expect("test setup");
        s.syslog_tls_client_key_pem = Some("-----BEGIN PRIVATE KEY-----\nsecret".to_string());
        s.otlp_logs_auth_header = Some("Bearer sink-token-42".to_string());
        store
            .update_global_settings(&s)
            .expect("test setup: settings update");

        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");

        assert!(
            toml_str.contains("syslog_tls_client_key_pem = \"**REDACTED**\""),
            "client key must be replaced with the REDACTED placeholder"
        );
        assert!(
            toml_str.contains("otlp_logs_auth_header = \"**REDACTED**\""),
            "auth header must be replaced with the REDACTED placeholder"
        );
        assert!(
            !toml_str.contains("sink-token-42") && !toml_str.contains("BEGIN PRIVATE KEY"),
            "raw secret material must not appear anywhere in the export"
        );
    }

    #[test]
    fn test_export_redacts_the_scrape_token_and_import_rejects_it() {
        // The `/metrics` bearer token is the endpoint's only
        // authentication since v1.7.0, and the export is served on
        // every follower at the Operator floor.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut s = store.get_global_settings().expect("test setup");
        s.prometheus_scrape_token = Some("scrape-token-42".to_string());
        store
            .update_global_settings(&s)
            .expect("test setup: settings update");

        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");
        assert!(
            toml_str.contains("prometheus_scrape_token = \"**REDACTED**\""),
            "the scrape token must be replaced with the REDACTED placeholder"
        );
        assert!(
            !toml_str.contains("scrape-token-42"),
            "the raw token must not appear anywhere in the export"
        );
        let err = parse_toml(&toml_str).expect_err("parse must reject the REDACTED placeholder");
        assert!(
            err.to_string().contains("prometheus_scrape_token"),
            "error message must name the field, got: {err}"
        );
    }

    #[test]
    fn test_import_rejects_redacted_log_sink_secrets() {
        // Story 9.8 AC #8: a round-trip of an export holding redacted
        // sink secrets must fail loudly instead of silently clearing
        // live credentials.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut s = store.get_global_settings().expect("test setup");
        s.syslog_tls_client_key_pem = Some("-----BEGIN PRIVATE KEY-----\nsecret".to_string());
        store
            .update_global_settings(&s)
            .expect("test setup: settings update");

        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");
        let err = parse_toml(&toml_str).expect_err("parse must reject the REDACTED placeholder");
        let msg = err.to_string();
        assert!(
            msg.contains("syslog_tls_client_key_pem"),
            "error message must name the field, got: {msg}"
        );

        // Same for the OTLP logs auth header on its own.
        let store2 = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut s2 = store2.get_global_settings().expect("test setup");
        s2.otlp_logs_auth_header = Some("Bearer sink-token-42".to_string());
        store2
            .update_global_settings(&s2)
            .expect("test setup: settings update");
        let toml_str2 = export_to_toml(&store2).expect("test setup: toml export succeeds");
        let err2 = parse_toml(&toml_str2).expect_err("parse must reject the REDACTED placeholder");
        assert!(
            err2.to_string().contains("otlp_logs_auth_header"),
            "error message must name the field, got: {err2}"
        );
    }

    #[test]
    fn test_export_preserves_all_entity_types() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        let cert = make_certificate();
        store
            .create_certificate(&cert)
            .expect("test setup: certificate inserts");

        let mut route = make_route();
        route.certificate_id = Some(cert.id.clone());
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let backend = make_backend();
        store
            .create_backend(&backend)
            .expect("test setup: backend inserts");
        store
            .link_route_backend(&route.id, &backend.id)
            .expect("test setup: route/backend link");

        let nc = make_notification_config();
        store
            .create_notification_config(&nc)
            .expect("test setup: notification config inserts");

        let pref = make_user_preference();
        store
            .create_user_preference(&pref)
            .expect("test setup: user preference inserts");

        let user = make_user();
        store
            .create_user(&user)
            .expect("test setup: admin user inserts");

        let toml_str = export_to_toml(&store).expect("test setup: toml export succeeds");

        // All sections should appear
        assert!(toml_str.contains("[[routes]]"));
        assert!(toml_str.contains("[[backends]]"));
        assert!(toml_str.contains("[[certificates]]"));
        assert!(toml_str.contains("[[route_backends]]"));
        assert!(toml_str.contains("[[notification_configs]]"));
        assert!(toml_str.contains("[[user_preferences]]"));
        assert!(toml_str.contains("[[users]]"));
    }

    // ---- Error type tests ----

    #[test]
    fn test_config_error_display() {
        let err = crate::error::ConfigError::NotFound("route 1".into());
        assert_eq!(err.to_string(), "not found: route 1");

        let err = crate::error::ConfigError::Validation("bad ref".into());
        assert_eq!(err.to_string(), "validation error: bad ref");

        let err = crate::error::ConfigError::Serialization("toml fail".into());
        assert_eq!(err.to_string(), "serialization error: toml fail");
    }

    // ---- Backend address validation ----

    #[test]
    fn test_backend_address_without_port_needs_checks_off() {
        // Since Story 12.1 (D-6) a portless address is a backend for
        // port-range streams, which supply the port. It has nothing to
        // probe, so it is refused while active checks are on.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();
        backend.address = "192.168.1.10".into(); // no port
        backend.health_check_enabled = true;
        let err = store
            .create_backend(&backend)
            .expect_err("a portless backend with checks on is refused")
            .to_string();
        assert!(err.contains("no port to probe"), "{err}");
        backend.health_check_enabled = false;
        store
            .create_backend(&backend)
            .expect("a portless backend with checks off is stored");
    }

    #[test]
    fn test_backend_address_trailing_colon_rejected() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();
        backend.address = "192.168.1.10:".into();
        let result = store.create_backend(&backend);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("ip:port"));
    }

    #[test]
    fn test_backend_address_invalid_port_rejected() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();
        backend.address = "192.168.1.10:notaport".into();
        let result = store.create_backend(&backend);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("invalid port"));
    }

    #[test]
    fn test_backend_address_port_out_of_range_rejected() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();
        backend.address = "192.168.1.10:99999".into(); // > u16::MAX
        let result = store.create_backend(&backend);
        assert!(result.is_err());
    }

    #[test]
    fn test_backend_address_valid_formats() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");

        // IPv4 with port
        let mut b1 = make_backend();
        b1.address = "10.0.0.1:443".into();
        assert!(store.create_backend(&b1).is_ok());

        // hostname:port
        let mut b2 = make_backend();
        b2.address = "backend.internal:8080".into();
        assert!(store.create_backend(&b2).is_ok());
    }

    #[test]
    fn test_backend_update_also_validates_address() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();
        store
            .create_backend(&backend)
            .expect("test setup: backend inserts");

        backend.address = "no-port-here".into();
        let result = store.update_backend(&backend);
        assert!(result.is_err());
    }

    // ---- Hostname uniqueness ----

    #[test]
    fn test_hostname_uniqueness_rejects_duplicate_primary() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route1 = make_route();
        store
            .create_route(&route1)
            .expect("test setup: route inserts");

        let mut route2 = make_route();
        route2.hostname = "example.com".into(); // same hostname as route1
        let result = store.create_route(&route2);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("already used"));
    }

    #[test]
    fn test_hostname_uniqueness_rejects_alias_conflict_with_primary() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route1 = make_route();
        store
            .create_route(&route1)
            .expect("test setup: route inserts");

        let mut route2 = make_route();
        route2.hostname = "other.com".into();
        route2.hostname_aliases = vec!["example.com".into()]; // alias conflicts with route1 primary
        let result = store.create_route(&route2);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("already used"));
    }

    #[test]
    fn test_hostname_uniqueness_rejects_primary_conflict_with_alias() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route1 = make_route();
        route1.hostname_aliases = vec!["alias.example.com".into()];
        store
            .create_route(&route1)
            .expect("test setup: route inserts");

        let mut route2 = make_route();
        route2.hostname = "alias.example.com".into(); // primary conflicts with route1 alias
        let result = store.create_route(&route2);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("already used as alias"));
    }

    #[test]
    fn test_hostname_and_aliases_are_stored_canonical() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.hostname = "Shop.Example.COM.".into();
        route.hostname_aliases = vec![
            "WWW.Example.com.".into(),
            "www.example.com".into(),
            "shop.example.com".into(),
        ];
        store
            .create_route(&route)
            .expect("a mixed-case route lands");
        let stored = store
            .get_route(&route.id)
            .expect("route reads")
            .expect("route kept");
        assert_eq!(stored.hostname, "shop.example.com");
        assert_eq!(stored.hostname_aliases, vec!["www.example.com".to_string()]);

        route.hostname = "Other.Example.com".into();
        route.hostname_aliases = vec!["*.Example.COM.".into()];
        store.update_route(&route).expect("an update lands");
        let stored = store
            .get_route(&route.id)
            .expect("route reads")
            .expect("route kept");
        assert_eq!(stored.hostname, "other.example.com");
        assert_eq!(stored.hostname_aliases, vec!["*.example.com".to_string()]);

        route.hostname = "[2001:DB8:0:0::0001]".into();
        route.hostname_aliases = vec![];
        store.update_route(&route).expect("an IPv6 literal lands");
        let stored = store
            .get_route(&route.id)
            .expect("route reads")
            .expect("route kept");
        assert_eq!(stored.hostname, "[2001:db8::1]");

        let mut twin = make_route();
        twin.hostname = "[2001:db8:0::1]".into();
        let err = store
            .create_route(&twin)
            .expect_err("another spelling of the same address")
            .to_string();
        assert!(err.contains("already used"), "{err}");
    }

    #[test]
    fn test_hostname_uniqueness_refuses_a_case_or_root_dot_twin() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut held = make_route();
        held.hostname_aliases = vec!["alias.example.com".into()];
        store
            .create_route(&held)
            .expect("test setup: route inserts");

        for twin in [
            "EXAMPLE.com",
            "example.com.",
            "Alias.Example.com.",
            "ALIAS.example.com",
        ] {
            let mut as_hostname = make_route();
            as_hostname.hostname = twin.into();
            let err = store
                .create_route(&as_hostname)
                .expect_err(twin)
                .to_string();
            assert!(err.contains("already used"), "{twin}: {err}");

            let mut as_alias = make_route();
            as_alias.hostname = "free.example.org".into();
            as_alias.hostname_aliases = vec![twin.into()];
            let err = store.create_route(&as_alias).expect_err(twin).to_string();
            assert!(err.contains("already used"), "{twin}: {err}");
        }
    }

    #[test]
    fn test_import_stores_canonical_hostnames_and_refuses_a_twin() {
        let source = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut first = make_route();
        first.hostname = "a.example.com".into();
        first.hostname_aliases = vec!["www.a.example.com".into()];
        source.create_route(&first).expect("test setup: route");
        let mut second = make_route();
        second.hostname = "b.example.com".into();
        source.create_route(&second).expect("test setup: route");
        let exported = export_to_toml(&source).expect("test setup: export");

        let mixed = exported
            .replace("\"a.example.com\"", "\"A.Example.COM.\"")
            .replace("\"www.a.example.com\"", "\"WWW.a.example.com.\"");
        assert_ne!(mixed, exported, "test setup: the export names both");
        let target = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        import_to_store(&target, &parse_toml(&mixed).expect("parses")).expect("imports");
        let imported = target
            .get_route(&first.id)
            .expect("route reads")
            .expect("route imported");
        assert_eq!(imported.hostname, "a.example.com");
        assert_eq!(
            imported.hostname_aliases,
            vec!["www.a.example.com".to_string()]
        );

        let malformed = exported.replace("\"b.example.com\"", "\"b.example.com:8443\"");
        let err = parse_toml(&malformed)
            .expect_err("a primary hostname is checked on import")
            .to_string();
        assert!(err.contains("hostname contains a character"), "{err}");

        let twin = exported.replace("\"b.example.com\"", "\"A.example.com\"");
        let err = parse_toml(&twin)
            .expect_err("two spellings of one name are one name, refused before any write")
            .to_string();
        assert!(err.contains("already used"), "{err}");
    }

    /// An address a browser would rewrite, or a wildcard over an
    /// address tail, is refused on import as on every route write, on a
    /// primary hostname and on an alias alike.
    #[test]
    fn test_import_refuses_an_address_spelled_otherwise_or_under_a_wildcard() {
        let source = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.hostname = "a.example.com".into();
        route.hostname_aliases = vec!["www.a.example.com".into()];
        source.create_route(&route).expect("test setup: route");
        let exported = export_to_toml(&source).expect("test setup: export");
        for (field, spelled) in [
            ("a.example.com", "010.0.0.1"),
            ("a.example.com", "*.0.2.10"),
            ("www.a.example.com", "0xc0.0.2.10"),
            ("www.a.example.com", "*.2.10"),
        ] {
            let edited = exported.replace(&format!("\"{field}\""), &format!("\"{spelled}\""));
            assert_ne!(edited, exported, "test setup: the export names {field}");
            let err = parse_toml(&edited).expect_err(spelled).to_string();
            assert!(err.contains(&format!("route '{}'", route.id)), "{err}");
        }
        let address = exported.replace("\"www.a.example.com\"", "\"192.0.2.10\"");
        parse_toml(&address).expect("an address alias in the dotted spelling imports");
    }

    /// The redirect host is checked on import as the route API checks
    /// it: `0x7f.1` would send browsers to 127.0.0.1.
    #[test]
    fn test_import_checks_the_redirect_host_as_the_api_does() {
        let source = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.hostname = "a.example.com".into();
        route.redirect_hostname = Some("www.example.com".into());
        source.create_route(&route).expect("test setup: route");
        let exported = export_to_toml(&source).expect("test setup: export");
        parse_toml(&exported).expect("a DNS redirect host imports");
        for target in [
            "0x7f.1",
            "010.0.0.1",
            "evil.example/x",
            "evil.example:8443",
            "*.example.com",
            "[2001:db8::1]",
        ] {
            let edited = exported.replace("\"www.example.com\"", &format!("\"{target}\""));
            assert_ne!(edited, exported, "test setup: the export names the target");
            let err = parse_toml(&edited).expect_err(target).to_string();
            assert!(err.contains("redirect_hostname"), "{target}: {err}");
        }
        for target in ["192.0.2.10", ""] {
            let edited = exported.replace("\"www.example.com\"", &format!("\"{target}\""));
            parse_toml(&edited).expect(target);
        }
    }

    #[test]
    fn test_hostname_uniqueness_allows_update_own_hostname() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        // Updating route with same hostname should succeed
        route.path_prefix = "/api".into();
        route.updated_at = Utc::now();
        assert!(store.update_route(&route).is_ok());
    }

    // ---- Route with Epic 6/7 fields round-trip ----

    #[test]
    fn test_route_cache_and_protection_fields_round_trip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.cache_enabled = true;
        route.cache_ttl_s = 600;
        route.cache_max_bytes = 104857600;
        route.rate_limit_rps = Some(500);
        route.rate_limit_burst = Some(100);
        route.auto_ban_threshold = Some(50);
        route.auto_ban_duration_s = 7200;
        route.max_connections = Some(1000);
        route.slowloris_threshold_ms = 10000;
        route.ip_allowlist = vec!["10.0.0.0/8".into()];
        route.ip_denylist = vec!["192.168.1.100".into()];
        route.cors_allowed_origins = vec!["https://example.com".into()];
        route.cors_allowed_methods = vec!["GET".into(), "POST".into()];
        route.cors_max_age_s = Some(3600);
        route.compression_enabled = true;
        route.retry_attempts = Some(3);
        route.max_request_body_bytes = Some(10485760);

        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let fetched = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");

        assert!(fetched.cache_enabled);
        assert_eq!(fetched.cache_ttl_s, 600);
        assert_eq!(fetched.cache_max_bytes, 104857600);
        assert_eq!(fetched.rate_limit_rps, Some(500));
        assert_eq!(fetched.rate_limit_burst, Some(100));
        assert_eq!(fetched.auto_ban_threshold, Some(50));
        assert_eq!(fetched.auto_ban_duration_s, 7200);
        assert_eq!(fetched.max_connections, Some(1000));
        assert_eq!(fetched.slowloris_threshold_ms, 10000);
        assert_eq!(fetched.ip_allowlist, vec!["10.0.0.0/8"]);
        assert_eq!(fetched.ip_denylist, vec!["192.168.1.100"]);
        assert_eq!(fetched.cors_allowed_origins, vec!["https://example.com"]);
        assert_eq!(fetched.cors_allowed_methods, vec!["GET", "POST"]);
        assert_eq!(fetched.cors_max_age_s, Some(3600));
        assert!(fetched.compression_enabled);
        assert_eq!(fetched.retry_attempts, Some(3));
        assert_eq!(fetched.max_request_body_bytes, Some(10485760));
    }

    #[test]
    fn test_route_optional_fields_none_round_trip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        // All optional fields are None/empty by default from make_route()

        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let fetched = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");

        assert!(!fetched.cache_enabled);
        assert!(fetched.rate_limit_rps.is_none());
        assert!(fetched.rate_limit_burst.is_none());
        assert!(fetched.auto_ban_threshold.is_none());
        assert!(fetched.max_connections.is_none());
        assert!(fetched.retry_attempts.is_none());
        assert!(fetched.max_request_body_bytes.is_none());
        assert!(fetched.waf_body_scan_max_bytes.is_none());
        assert!(fetched.cors_max_age_s.is_none());
        assert!(fetched.ip_allowlist.is_empty());
        assert!(fetched.ip_denylist.is_empty());
    }

    #[test]
    fn test_route_waf_body_scan_max_bytes_round_trip() {
        // Story 10.6 AC #5. The column is the last one on `routes` and
        // `row_to_route` reads positionally, so a SELECT list that
        // forgot it would decode as `None` rather than fail loudly.
        // Insert, update and clear all have to be exercised.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.waf_body_scan_max_bytes = Some(8_388_608);

        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let fetched = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.waf_body_scan_max_bytes, Some(8_388_608));

        // The list path uses its own SELECT and must agree.
        let listed = store.list_routes().expect("test setup: route list");
        assert_eq!(listed[0].waf_body_scan_max_bytes, Some(8_388_608));

        route.waf_body_scan_max_bytes = Some(4_096);
        store
            .update_route(&route)
            .expect("test setup: route updates");
        let fetched = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(fetched.waf_body_scan_max_bytes, Some(4_096));

        // Back to the crate default: the store persists `None` rather
        // than leaving the previous value in place.
        route.waf_body_scan_max_bytes = None;
        store
            .update_route(&route)
            .expect("test setup: route updates");
        let fetched = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(fetched.waf_body_scan_max_bytes.is_none());
    }

    #[test]
    fn test_route_case_insensitive_paths_round_trip() {
        // The last column on `routes`, read positionally: insert, both
        // SELECTs and the update each carry it or it reads as false.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        assert!(!route.case_insensitive_paths);
        route.case_insensitive_paths = true;
        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let fetched = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(fetched.case_insensitive_paths);
        assert!(store.list_routes().expect("test setup: route list")[0].case_insensitive_paths);

        route.case_insensitive_paths = false;
        store
            .update_route(&route)
            .expect("test setup: route updates");
        let fetched = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(!fetched.case_insensitive_paths);
    }

    #[test]
    fn test_case_insensitive_paths_survives_export_and_import() {
        let source = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.case_insensitive_paths = true;
        source
            .create_route(&route)
            .expect("test setup: route inserts");
        let toml_str = export_to_toml(&source).expect("export succeeds");
        assert!(
            toml_str.contains("case_insensitive_paths = true"),
            "{toml_str}"
        );

        let target = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        import_to_store(&target, &parse_toml(&toml_str).expect("parses")).expect("imports");
        let imported = target
            .get_route(&route.id)
            .expect("route reads")
            .expect("route imported");
        assert!(imported.case_insensitive_paths);

        // A file exported before the field existed imports as it was
        // matched then: case-sensitive.
        let older = toml_str.replace("case_insensitive_paths = true\n", "");
        assert!(!older.contains("case_insensitive_paths"));
        let target = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        import_to_store(&target, &parse_toml(&older).expect("parses")).expect("imports");
        assert!(
            !target
                .get_route(&route.id)
                .expect("route reads")
                .expect("route imported")
                .case_insensitive_paths
        );
    }

    #[test]
    fn test_route_waf_body_scan_max_bytes_is_independent_of_max_request_body_bytes() {
        // The dashboard puts the two in different sections on purpose:
        // one caps what the WAF buffers, the other caps what the route
        // accepts at all. A store that confused them would be invisible
        // until a route set one and got the other.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.max_request_body_bytes = Some(2_147_483_648);
        route.waf_body_scan_max_bytes = Some(1_048_576);

        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let fetched = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");

        assert_eq!(fetched.max_request_body_bytes, Some(2_147_483_648));
        assert_eq!(fetched.waf_body_scan_max_bytes, Some(1_048_576));
    }

    #[test]
    fn test_global_settings_waf_body_scan_budget_round_trip() {
        // Story 10.6 AC #7. The default is load-bearing: the budget is
        // consulted before every body scan, so a settings read that
        // produced 0 would read as "exhausted" and silently stop the
        // WAF from inspecting anything.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let settings = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert_eq!(settings.waf_body_scan_max_inflight_bytes, 268_435_456);

        let mut updated = settings;
        updated.waf_body_scan_max_inflight_bytes = 33_554_432;
        store
            .update_global_settings(&updated)
            .expect("test setup: global settings update");

        let fetched = store
            .get_global_settings()
            .expect("test setup: global settings fetch");
        assert_eq!(fetched.waf_body_scan_max_inflight_bytes, 33_554_432);
    }

    #[test]
    fn test_route_advanced_config_fields_round_trip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.force_https = true;
        route.redirect_hostname = Some("www.example.com".into());
        route.strip_path_prefix = Some("/api".into());
        route.add_path_prefix = Some("/v2".into());
        route.access_log_enabled = false;
        route.websocket_enabled = false;
        route.security_headers = "strict".into();
        route.connect_timeout_s = 10;
        route.read_timeout_s = 120;
        route.send_timeout_s = 120;
        route.proxy_headers =
            std::collections::HashMap::from([("X-Forwarded-For".into(), "$remote_addr".into())]);
        route.response_headers =
            std::collections::HashMap::from([("X-Powered-By".into(), "Lorica".into())]);
        route.proxy_headers_remove = vec!["X-Debug".into()];
        route.response_headers_remove = vec!["Server".into()];

        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let fetched = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");

        assert!(fetched.force_https);
        assert_eq!(
            fetched.redirect_hostname.as_deref(),
            Some("www.example.com")
        );
        assert_eq!(fetched.strip_path_prefix.as_deref(), Some("/api"));
        assert_eq!(fetched.add_path_prefix.as_deref(), Some("/v2"));
        assert!(!fetched.access_log_enabled);
        assert!(!fetched.websocket_enabled);
        assert_eq!(fetched.security_headers, "strict");
        assert_eq!(fetched.connect_timeout_s, 10);
        assert_eq!(fetched.read_timeout_s, 120);
        assert_eq!(fetched.send_timeout_s, 120);
        assert_eq!(fetched.proxy_headers["X-Forwarded-For"], "$remote_addr");
        assert_eq!(fetched.response_headers["X-Powered-By"], "Lorica");
        assert_eq!(fetched.proxy_headers_remove, vec!["X-Debug"]);
        assert_eq!(fetched.response_headers_remove, vec!["Server"]);
    }

    // ---- Backend name and group fields ----

    #[test]
    fn test_backend_name_group_round_trip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut backend = make_backend();
        backend.name = "web-server-1".into();
        backend.group_name = "web-pool".into();
        backend.health_check_path = Some("/healthz".into());

        store
            .create_backend(&backend)
            .expect("test setup: backend inserts");
        let fetched = store
            .get_backend(&backend.id)
            .expect("test setup: backend fetch")
            .expect("test setup: value present");

        assert_eq!(fetched.name, "web-server-1");
        assert_eq!(fetched.group_name, "web-pool");
        assert_eq!(fetched.health_check_path.as_deref(), Some("/healthz"));
    }

    #[test]
    fn test_export_import_with_encryption() {
        use crate::crypto::EncryptionKey;

        let key = EncryptionKey::generate().expect("test setup: key generates");
        let store1 = ConfigStore::open_in_memory_with_key(key.clone())
            .expect("test setup: in-memory store opens with key");

        let cert = make_certificate();
        store1
            .create_certificate(&cert)
            .expect("test setup: certificate inserts");

        // Export redacts key_pem
        let toml_str = export_to_toml(&store1).expect("test setup: toml export succeeds");
        assert!(toml_str.contains("**REDACTED**"));
        assert!(!toml_str.contains(&cert.key_pem));
    }

    #[test]
    fn test_encryption_key_rotation() {
        use crate::crypto::EncryptionKey;

        let key1 = EncryptionKey::generate().expect("test setup: key generates");
        let key2 = EncryptionKey::generate().expect("test setup: key generates");

        let store = ConfigStore::open_in_memory_with_key(key1)
            .expect("test setup: in-memory store opens with key");

        let cert = make_certificate();
        store
            .create_certificate(&cert)
            .expect("test setup: certificate inserts");

        let nc = make_notification_config();
        store
            .create_notification_config(&nc)
            .expect("test setup: notification config inserts");

        let count = store
            .rotate_encryption_key(&key2)
            .expect("test setup: value present");
        assert_eq!(count, 2);
    }

    #[test]
    fn test_log_sink_secrets_participate_in_key_rotation() {
        // Story 9.8 QA: the syslog mTLS client key and the OTLP logs
        // auth header are encrypted at rest and must be re-encrypted
        // by a key rotation like their notification / certificate
        // peers. The count doubles as coverage proof: with only the
        // two sink secrets set, rotation must touch exactly two rows.
        use crate::crypto::EncryptionKey;

        let key1 = EncryptionKey::generate().expect("test setup: key generates");
        let key2 = EncryptionKey::generate().expect("test setup: key generates");
        let store = ConfigStore::open_in_memory_with_key(key1)
            .expect("test setup: in-memory store opens with key");

        let mut s = store.get_global_settings().expect("test setup");
        s.syslog_tls_client_key_pem = Some("-----BEGIN PRIVATE KEY-----\nsink".to_string());
        s.otlp_logs_auth_header = Some("Bearer sink-token".to_string());
        store
            .update_global_settings(&s)
            .expect("test setup: settings update");

        let count = store
            .rotate_encryption_key(&key2)
            .expect("test setup: rotation succeeds");
        assert_eq!(count, 2, "both sink secrets must be re-encrypted");
    }

    #[test]
    fn test_sticky_session_persistence() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.sticky_session = true;
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(
            loaded.sticky_session,
            "sticky_session should persist as true"
        );

        // Toggle off
        let mut updated = loaded;
        updated.sticky_session = false;
        store
            .update_route(&updated)
            .expect("test setup: route updates");

        let reloaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(
            !reloaded.sticky_session,
            "sticky_session should persist as false"
        );
    }

    #[test]
    fn test_sticky_session_default_false() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(
            !loaded.sticky_session,
            "sticky_session should default to false"
        );
    }

    #[test]
    fn test_load_balancing_least_conn_roundtrip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.load_balancing = LoadBalancing::LeastConn;
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(loaded.load_balancing, LoadBalancing::LeastConn);
    }

    #[test]
    fn test_load_balancing_from_str() {
        assert_eq!(
            LoadBalancing::from_str("least_conn").expect("test setup: deserializes from str"),
            LoadBalancing::LeastConn
        );
        assert_eq!(
            LoadBalancing::from_str("round_robin").expect("test setup: deserializes from str"),
            LoadBalancing::RoundRobin
        );
        assert!(LoadBalancing::from_str("invalid").is_err());
    }

    #[test]
    fn test_load_balancing_as_str() {
        assert_eq!(LoadBalancing::LeastConn.as_str(), "least_conn");
        assert_eq!(LoadBalancing::PeakEwma.as_str(), "peak_ewma");
    }

    #[test]
    fn test_basic_auth_roundtrip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.basic_auth_username = Some("admin".to_string());
        route.basic_auth_password_hash =
            Some("$argon2id$v=19$m=19456,t=2,p=1$salt$hash".to_string());
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(loaded.basic_auth_username.as_deref(), Some("admin"));
        assert_eq!(
            loaded.basic_auth_password_hash.as_deref(),
            Some("$argon2id$v=19$m=19456,t=2,p=1$salt$hash")
        );
    }

    #[test]
    fn test_basic_auth_default_none() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(loaded.basic_auth_username.is_none());
        assert!(loaded.basic_auth_password_hash.is_none());
    }

    #[test]
    fn test_maintenance_mode_roundtrip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.maintenance_mode = true;
        route.error_page_html = Some("<h1>Down for maintenance</h1>".to_string());
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(loaded.maintenance_mode);
        assert_eq!(
            loaded.error_page_html.as_deref(),
            Some("<h1>Down for maintenance</h1>")
        );
    }

    #[test]
    fn test_maintenance_mode_default_false() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(!loaded.maintenance_mode);
        assert!(loaded.error_page_html.is_none());
    }

    #[test]
    fn test_stale_config_roundtrip() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.stale_while_revalidate_s = 30;
        route.stale_if_error_s = 120;
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(loaded.stale_while_revalidate_s, 30);
        assert_eq!(loaded.stale_if_error_s, 120);
    }

    #[test]
    fn test_stale_config_default_values() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(
            loaded.stale_while_revalidate_s, 10,
            "default stale-while-revalidate should be 10s"
        );
        assert_eq!(
            loaded.stale_if_error_s, 60,
            "default stale-if-error should be 60s"
        );
    }

    #[test]
    fn test_basic_auth_clear() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.basic_auth_username = Some("user".to_string());
        route.basic_auth_password_hash = Some("hash".to_string());
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let mut updated = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        updated.basic_auth_username = None;
        updated.basic_auth_password_hash = None;
        store
            .update_route(&updated)
            .expect("test setup: route updates");

        let reloaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(reloaded.basic_auth_username.is_none());
        assert!(reloaded.basic_auth_password_hash.is_none());
    }

    #[test]
    fn test_cache_vary_headers_roundtrip() {
        // Regression guard: Phase 1.3 added cache_vary_headers via a
        // replace_all edit that skipped the get_route SELECT due to
        // differing indentation. The list_routes path happened to work;
        // get_route returned empty. This test exercises get_route
        // specifically so the two SELECTs can't drift again.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.cache_vary_headers = vec!["Accept-Encoding".into(), "Accept-Language".into()];
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let via_get = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(
            via_get.cache_vary_headers,
            vec!["Accept-Encoding".to_string(), "Accept-Language".to_string()]
        );

        let via_list: Vec<_> = store
            .list_routes()
            .expect("test setup: value present")
            .into_iter()
            .filter(|r| r.id == route.id)
            .collect();
        assert_eq!(via_list.len(), 1);
        assert_eq!(via_list[0].cache_vary_headers, via_get.cache_vary_headers);
    }

    #[test]
    fn test_header_rules_roundtrip() {
        // Schema V26: header_rules persists as a JSON array. Confirms the
        // migration is applied on a fresh DB and that the SELECT column
        // index (currently row index 56) stays in sync with create/update.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.header_rules = vec![
            HeaderRule {
                header_name: "X-Tenant".into(),
                match_type: HeaderMatchType::Exact,
                value: "acme".into(),
                backend_ids: vec!["b1".into()],
            },
            HeaderRule {
                header_name: "User-Agent".into(),
                match_type: HeaderMatchType::Regex,
                value: "^Mobile".into(),
                backend_ids: vec![],
            },
        ];
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(loaded.header_rules.len(), 2);
        assert_eq!(loaded.header_rules[0].header_name, "X-Tenant");
        assert!(matches!(
            loaded.header_rules[0].match_type,
            HeaderMatchType::Exact
        ));
        assert_eq!(loaded.header_rules[0].backend_ids, vec!["b1".to_string()]);
        assert!(matches!(
            loaded.header_rules[1].match_type,
            HeaderMatchType::Regex
        ));
        assert!(loaded.header_rules[1].backend_ids.is_empty());

        // Update clears the rules.
        let mut cleared = loaded.clone();
        cleared.header_rules.clear();
        store
            .update_route(&cleared)
            .expect("test setup: route updates");
        let after_update = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(after_update.header_rules.is_empty());
    }

    #[test]
    fn test_traffic_splits_roundtrip() {
        // Schema V27: traffic_splits persists as a JSON array. The column
        // index for reads is 57 - this test pins both create/get paths
        // and guards against a regression like the V25 cache_vary_headers
        // one (SELECT drift between get_route and list_routes).
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.traffic_splits = vec![
            TrafficSplit {
                name: "v2-canary".into(),
                weight_percent: 5,
                backend_ids: vec!["b-v2".into()],
            },
            TrafficSplit {
                name: String::new(),
                weight_percent: 0,
                backend_ids: vec!["b-v3".into()],
            },
        ];
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let via_get = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert_eq!(via_get.traffic_splits.len(), 2);
        assert_eq!(via_get.traffic_splits[0].name, "v2-canary");
        assert_eq!(via_get.traffic_splits[0].weight_percent, 5);
        assert_eq!(
            via_get.traffic_splits[0].backend_ids,
            vec!["b-v2".to_string()]
        );
        assert_eq!(via_get.traffic_splits[1].weight_percent, 0);

        let via_list: Vec<_> = store
            .list_routes()
            .expect("test setup: value present")
            .into_iter()
            .filter(|r| r.id == route.id)
            .collect();
        assert_eq!(via_list.len(), 1);
        assert_eq!(via_list[0].traffic_splits.len(), 2);

        // Clear via update.
        let mut cleared = via_get.clone();
        cleared.traffic_splits.clear();
        store
            .update_route(&cleared)
            .expect("test setup: route updates");
        let after = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(after.traffic_splits.is_empty());
    }

    #[test]
    fn test_forward_auth_roundtrip() {
        // Schema V28: forward_auth stored as nullable JSON at column 58.
        // Confirms create/get/list/update stay in sync and that the NULL
        // path (feature off by default) round-trips too.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.forward_auth = Some(ForwardAuthConfig {
            address: "http://authelia.internal/api/verify".into(),
            timeout_ms: 2_500,
            response_headers: vec!["Remote-User".into(), "Remote-Groups".into()],
            verdict_cache_ttl_ms: 15_000,
        });
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let via_get = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        let fa = via_get
            .forward_auth
            .as_ref()
            .expect("test setup: option has value");
        assert_eq!(fa.address, "http://authelia.internal/api/verify");
        assert_eq!(fa.timeout_ms, 2_500);
        assert_eq!(
            fa.response_headers,
            vec!["Remote-User".to_string(), "Remote-Groups".to_string()]
        );
        assert_eq!(
            fa.verdict_cache_ttl_ms, 15_000,
            "verdict_cache_ttl_ms must round-trip through the JSON column"
        );

        let via_list: Vec<_> = store
            .list_routes()
            .expect("test setup: value present")
            .into_iter()
            .filter(|r| r.id == route.id)
            .collect();
        assert_eq!(via_list.len(), 1);
        assert!(via_list[0].forward_auth.is_some());

        // Clear via update: disable the feature on an existing route.
        let mut cleared = via_get.clone();
        cleared.forward_auth = None;
        store
            .update_route(&cleared)
            .expect("test setup: route updates");
        let after = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(after.forward_auth.is_none());
    }

    #[test]
    fn test_mirror_roundtrip() {
        // Schema V29: mirror stored as nullable JSON at column 59.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.mirror = Some(MirrorConfig {
            backend_ids: vec!["shadow-a".into(), "shadow-b".into()],
            sample_percent: 10,
            timeout_ms: 3_000,
            max_body_bytes: 524_288,
        });
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let via_get = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        let m = via_get
            .mirror
            .as_ref()
            .expect("test setup: option has value");
        assert_eq!(
            m.backend_ids,
            vec!["shadow-a".to_string(), "shadow-b".to_string()]
        );
        assert_eq!(m.sample_percent, 10);
        assert_eq!(m.timeout_ms, 3_000);
        assert_eq!(m.max_body_bytes, 524_288);

        let via_list: Vec<_> = store
            .list_routes()
            .expect("test setup: value present")
            .into_iter()
            .filter(|r| r.id == route.id)
            .collect();
        assert_eq!(via_list.len(), 1);
        assert!(via_list[0].mirror.is_some());

        // Clear via update.
        let mut cleared = via_get.clone();
        cleared.mirror = None;
        store
            .update_route(&cleared)
            .expect("test setup: route updates");
        let after = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(after.mirror.is_none());
    }

    #[test]
    fn test_response_rewrite_roundtrip() {
        // Schema V30: response_rewrite stored as nullable JSON at column
        // 60. Regression guard against SELECT / UPDATE drift across the
        // 60 columns the row now carries.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.response_rewrite = Some(ResponseRewriteConfig {
            rules: vec![
                ResponseRewriteRule {
                    pattern: "internal.local".into(),
                    replacement: "api.example.com".into(),
                    is_regex: false,
                    max_replacements: None,
                },
                ResponseRewriteRule {
                    pattern: r"\d+".into(),
                    replacement: "***".into(),
                    is_regex: true,
                    max_replacements: Some(5),
                },
            ],
            max_body_bytes: 524_288,
            content_type_prefixes: vec!["text/".into(), "application/json".into()],
        });
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let via_get = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        let rr = via_get
            .response_rewrite
            .as_ref()
            .expect("test setup: option has value");
        assert_eq!(rr.rules.len(), 2);
        assert_eq!(rr.rules[0].pattern, "internal.local");
        assert!(rr.rules[1].is_regex);
        assert_eq!(rr.rules[1].max_replacements, Some(5));
        assert_eq!(rr.max_body_bytes, 524_288);
        assert_eq!(rr.content_type_prefixes.len(), 2);

        let via_list: Vec<_> = store
            .list_routes()
            .expect("test setup: value present")
            .into_iter()
            .filter(|r| r.id == route.id)
            .collect();
        assert_eq!(via_list.len(), 1);
        assert!(via_list[0].response_rewrite.is_some());

        let mut cleared = via_get.clone();
        cleared.response_rewrite = None;
        store
            .update_route(&cleared)
            .expect("test setup: route updates");
        let after = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(after.response_rewrite.is_none());
    }

    #[test]
    fn test_response_rewrite_default_none() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(loaded.response_rewrite.is_none());
    }

    #[test]
    fn test_mtls_roundtrip() {
        // Schema V31: mtls stored as nullable JSON at column 61.
        // Regression guard against SELECT / UPDATE drift now that the
        // row carries 61 columns.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let mut route = make_route();
        route.mtls = Some(MtlsConfig {
            ca_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIBdummy\n-----END CERTIFICATE-----\n"
                .into(),
            required: true,
            allowed_organizations: vec!["Acme Corp".into(), "Beta Inc".into()],
        });
        store
            .create_route(&route)
            .expect("test setup: route inserts");

        let via_get = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        let m = via_get.mtls.as_ref().expect("test setup: option has value");
        assert!(m.ca_cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(m.required);
        assert_eq!(m.allowed_organizations, vec!["Acme Corp", "Beta Inc"]);

        let via_list: Vec<_> = store
            .list_routes()
            .expect("test setup: value present")
            .into_iter()
            .filter(|r| r.id == route.id)
            .collect();
        assert_eq!(via_list.len(), 1);
        assert!(via_list[0].mtls.is_some());

        let mut cleared = via_get.clone();
        cleared.mtls = None;
        store
            .update_route(&cleared)
            .expect("test setup: route updates");
        let after = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(after.mtls.is_none());
    }

    #[test]
    fn test_mtls_default_none() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(loaded.mtls.is_none());
    }

    #[test]
    fn test_mirror_default_none() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(loaded.mirror.is_none());
    }

    #[test]
    fn test_forward_auth_default_none() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(loaded.forward_auth.is_none());
    }

    #[test]
    fn test_traffic_splits_default_empty() {
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(loaded.traffic_splits.is_empty());
    }

    #[test]
    fn test_header_rules_default_empty() {
        // Default Route ctor: no header_rules persisted or loaded.
        let store = ConfigStore::open_in_memory().expect("test setup: in-memory store opens");
        let route = make_route();
        store
            .create_route(&route)
            .expect("test setup: route inserts");
        let loaded = store
            .get_route(&route.id)
            .expect("test setup: route fetch")
            .expect("test setup: value present");
        assert!(loaded.header_rules.is_empty());
    }

    // ---- Story 9.3: cluster registry, tokens, identity ----

    fn sample_node(id: &str, fp: &str, serial: &str) -> crate::models::ClusterNode {
        let now = chrono::Utc::now();
        crate::models::ClusterNode {
            node_id: id.to_string(),
            name: format!("edge-{id}"),
            cert_fingerprint: fp.to_string(),
            cert_serial: serial.to_string(),
            prev_cert_fingerprint: None,
            prev_cert_serial: None,
            address: String::new(),
            version: String::new(),
            schema_version: 0,
            status: crate::models::NodeStatus::Pending,
            enrolled_at: now,
            last_seen_at: None,
            applied_config_generation: 0,
            applied_config_hash: String::new(),
            cert_not_after: now + chrono::Duration::days(90),
            revoked_at: None,
            reserved_ports: None,
        }
    }

    fn sample_token(public_id: &str, ttl: chrono::Duration) -> crate::models::JoinToken {
        let now = chrono::Utc::now();
        crate::models::JoinToken {
            public_id: public_id.to_string(),
            secret_hmac: "ab".repeat(32),
            state: crate::models::TokenState::Unused,
            created_at: now,
            expires_at: now + ttl,
            created_by: "admin".to_string(),
            bound_node_name: None,
            bound_source_cidr: None,
            burned_at: None,
            burned_by_node_id: None,
        }
    }

    #[test]
    fn test_join_token_burn_is_single_use_and_expiry_aware() {
        // Story 9.3 AC #4: the burn is one conditional UPDATE; a
        // second burn, a burn of an expired token and a burn of a
        // revoked token all report zero rows.
        let store = ConfigStore::open_in_memory().expect("test setup");
        let now = chrono::Utc::now();
        store
            .create_join_token(&sample_token("live", chrono::Duration::hours(1)))
            .expect("mint");
        store
            .create_join_token(&sample_token("stale", chrono::Duration::seconds(-1)))
            .expect("mint");
        store
            .create_join_token(&sample_token("pulled", chrono::Duration::hours(1)))
            .expect("mint");
        assert_eq!(store.count_live_join_tokens(now).expect("count"), 2);
        assert!(store.revoke_join_token("pulled").expect("revoke"));
        assert!(!store.revoke_join_token("pulled").expect("revoke twice"));
        assert_eq!(store.count_live_join_tokens(now).expect("count"), 1);
        assert!(store.next_join_token_expiry(now).expect("expiry").is_some());

        assert!(store.burn_join_token("live", "node-1", now).expect("burn"));
        assert!(!store
            .burn_join_token("live", "node-2", now)
            .expect("second burn"));
        assert!(!store
            .burn_join_token("stale", "node-3", now)
            .expect("expired burn"));
        assert!(!store
            .burn_join_token("pulled", "node-4", now)
            .expect("revoked burn"));
        assert!(!store
            .burn_join_token("ghost", "node-5", now)
            .expect("unknown burn"));
        assert_eq!(store.count_live_join_tokens(now).expect("count"), 0);
        assert!(store.next_join_token_expiry(now).expect("expiry").is_none());

        let burned = store.get_join_token("live").expect("read").expect("row");
        assert_eq!(burned.state, crate::models::TokenState::Burned);
        assert_eq!(burned.burned_by_node_id.as_deref(), Some("node-1"));
        assert_eq!(store.list_join_tokens().expect("list").len(), 3);
    }

    #[test]
    fn test_cluster_node_lifecycle_and_revocation_list() {
        // Story 9.3 AC #5/#7/#12: pending -> active once, revocation
        // records every serial, renewal keeps the previous certificate
        // resolvable until retired.
        let store = ConfigStore::open_in_memory().expect("test setup");
        let now = chrono::Utc::now();
        store
            .create_cluster_node(&sample_node("n1", "fp1", "01AA"))
            .expect("enroll");
        assert!(store.activate_cluster_node("n1").expect("activate"));
        assert!(!store.activate_cluster_node("n1").expect("activate twice"));
        assert!(!store
            .activate_cluster_node("nope")
            .expect("activate absent"));
        assert_eq!(
            store
                .count_cluster_nodes_with_status(crate::models::NodeStatus::Active)
                .expect("count"),
            1
        );

        store
            .touch_cluster_node(&crate::store::LiveNodeFacts {
                node_id: "n1".to_string(),
                address: "192.0.2.10:5000".to_string(),
                version: "1.7.0".to_string(),
                schema_version: 50,
                last_seen_at: now,
                applied_config_generation: 7,
                applied_config_hash: "cafebabe".to_string(),
                reserved_ports: None,
            })
            .expect("touch");
        let node = store.get_cluster_node("n1").expect("read").expect("row");
        assert_eq!(node.address, "192.0.2.10:5000");
        assert_eq!(node.schema_version, 50);
        assert!(node.last_seen_at.is_some());
        assert_eq!(node.applied_config_generation, 7);
        assert_eq!(node.applied_config_hash, "cafebabe");

        // A pending node cannot renew (AC #5); an active one can:
        // fp2 becomes current, fp1 stays resolvable.
        store
            .create_cluster_node(&sample_node("pending", "fpp", "0FFF"))
            .expect("enroll");
        assert!(!store
            .record_cluster_node_renewal("pending", "fpq", "0FFE", now, now)
            .expect("pending renewal refused"));
        assert!(store
            .record_cluster_node_renewal("n1", "fp2", "02BB", now + chrono::Duration::days(90), now)
            .expect("renew"));
        let by_old = store
            .get_cluster_node_by_fingerprint("fp1")
            .expect("read")
            .expect("old fingerprint still resolves");
        assert_eq!(by_old.node_id, "n1");
        assert_eq!(by_old.cert_fingerprint, "fp2");
        assert_eq!(by_old.prev_cert_serial.as_deref(), Some("01AA"));
        assert!(store
            .list_cluster_revoked_serials(now)
            .expect("crl")
            .is_empty());

        // First session on the new certificate retires the old one.
        assert_eq!(
            store
                .retire_previous_cluster_certificate("n1", now)
                .expect("retire"),
            Some("01AA".to_string())
        );
        assert!(store
            .retire_previous_cluster_certificate("n1", now)
            .expect("retire twice")
            .is_none());
        assert!(store
            .get_cluster_node_by_fingerprint("fp1")
            .expect("read")
            .is_none());
        let crl = store.list_cluster_revoked_serials(now).expect("crl");
        assert_eq!(crl.len(), 1);
        assert_eq!(crl[0].reason, "superseded");
        assert!(crl[0].expires_at > now);
        // Past the certificate's expiry the serial leaves the CRL and
        // is pruned.
        let later = now + chrono::Duration::days(91);
        assert!(store
            .list_cluster_revoked_serials(later)
            .expect("crl")
            .is_empty());
        assert_eq!(
            store.prune_cluster_revoked_serials(later).expect("prune"),
            1
        );
        assert_eq!(
            store
                .prune_cluster_revoked_serials(later)
                .expect("prune twice"),
            0
        );

        // Revocation records the current serial and is idempotent.
        let revoked = store
            .revoke_cluster_node("n1", now)
            .expect("revoke")
            .expect("row returned");
        assert_eq!(revoked.status, crate::models::NodeStatus::Active);
        assert!(store
            .revoke_cluster_node("n1", now)
            .expect("revoke twice")
            .is_none());
        let node = store.get_cluster_node("n1").expect("read").expect("row");
        assert_eq!(node.status, crate::models::NodeStatus::Revoked);
        assert!(node.revoked_at.is_some());
        let serials: Vec<String> = store
            .list_cluster_revoked_serials(now)
            .expect("crl")
            .into_iter()
            .map(|r| r.serial)
            .collect();
        assert_eq!(serials, vec!["02BB".to_string()], "01AA was pruned above");
        assert_eq!(store.list_cluster_nodes().expect("list").len(), 2);
        // The batched touch persists a whole snapshot in one go.
        store
            .touch_cluster_nodes(&[
                crate::store::LiveNodeFacts {
                    node_id: "n1".to_string(),
                    address: "192.0.2.10:5001".to_string(),
                    version: "1.7.1".to_string(),
                    schema_version: 52,
                    last_seen_at: now,
                    applied_config_generation: 9,
                    applied_config_hash: "deadbeef".to_string(),
                    reserved_ports: None,
                },
                crate::store::LiveNodeFacts {
                    node_id: "ghost".to_string(),
                    address: String::new(),
                    version: String::new(),
                    schema_version: 0,
                    last_seen_at: now,
                    applied_config_generation: 0,
                    applied_config_hash: String::new(),
                    reserved_ports: None,
                },
            ])
            .expect("batch touch");
        let node = store.get_cluster_node("n1").expect("read").expect("row");
        assert_eq!(node.address, "192.0.2.10:5001");
        assert_eq!(node.version, "1.7.1");
        assert_eq!(node.applied_config_generation, 9);
        assert_eq!(node.applied_config_hash, "deadbeef");
    }

    #[test]
    fn test_cluster_identity_and_token_key_round_trip_and_rotate() {
        // Story 9.3: the follower identity key and the token HMAC key
        // are encrypted at rest and covered by rotation.
        use crate::crypto::EncryptionKey;
        let key1 = EncryptionKey::generate().expect("key");
        let key2 = EncryptionKey::generate().expect("key");
        let store = ConfigStore::open_in_memory_with_key(key1).expect("store");
        assert!(store.get_cluster_identity().expect("read").is_none());

        let now = chrono::Utc::now();
        store
            .set_cluster_identity(&crate::models::ClusterIdentity {
                node_id: "n1".to_string(),
                node_name: "edge-1".to_string(),
                cert_pem: "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----"
                    .to_string(),
                key_pem: "-----BEGIN PRIVATE KEY-----\nnode-secret\n-----END PRIVATE KEY-----"
                    .to_string(),
                ca_pem: "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----".to_string(),
                control_plane: "cp.example.com:9444".to_string(),
                server_name: "cp.example.com".to_string(),
                enrolled_at: now,
                cert_not_after: now + chrono::Duration::days(90),
            })
            .expect("persist identity");
        let identity = store.get_cluster_identity().expect("read").expect("row");
        assert_eq!(identity.node_id, "n1");
        assert!(identity.key_pem.contains("node-secret"));

        let token_key = store.token_hmac_key().expect("token key");
        assert_eq!(token_key, store.token_hmac_key().expect("stable"));
        assert_ne!(token_key, [0u8; 32]);

        // Rotation covers both blobs (plus nothing else in this store).
        let count = store.rotate_encryption_key(&key2).expect("rotate");
        assert_eq!(count, 2);
        assert!(store.get_cluster_identity().is_err());
        assert!(store.token_hmac_key().is_err());

        // Leaving wipes the identity.
        let store = ConfigStore::open_in_memory().expect("store");
        assert!(!store.delete_cluster_identity().expect("delete absent"));
    }

    #[test]
    fn leaving_the_fleet_resets_every_telemetry_cursor() {
        let store = ConfigStore::open_in_memory().expect("store");
        for (position, cursor) in crate::TelemetryCursor::ALL.into_iter().enumerate() {
            store
                .advance_telemetry_cursor(cursor, position as u64 + 10)
                .expect("advance");
        }
        let keys: std::collections::BTreeSet<&str> = crate::TelemetryCursor::ALL
            .iter()
            .map(|cursor| cursor.as_key())
            .collect();
        assert_eq!(
            keys.len(),
            crate::TelemetryCursor::ALL.len(),
            "one key per cursor"
        );
        store.delete_cluster_identity().expect("leave");
        for cursor in crate::TelemetryCursor::ALL {
            assert_eq!(
                store.telemetry_cursor(cursor).expect("read"),
                0,
                "{cursor:?}"
            );
        }
    }
    /// One writer's slice of a minute, for `merge_sla_bucket` tests.
    fn sla_slice(
        route_id: &str,
        source: &str,
        bucket_start: chrono::DateTime<Utc>,
        requests: i64,
        successes: i64,
        latency: i64,
    ) -> SlaBucket {
        SlaBucket {
            id: None,
            route_id: route_id.to_string(),
            bucket_start,
            request_count: requests,
            success_count: successes,
            error_count: requests - successes,
            latency_sum_ms: latency * requests,
            latency_min_ms: latency,
            latency_max_ms: latency,
            latency_p50_ms: latency,
            latency_p95_ms: latency,
            latency_p99_ms: latency,
            source: source.to_string(),
            cfg_max_latency_ms: 500,
            cfg_status_min: 200,
            cfg_status_max: 399,
            cfg_target_pct: 99.9,
        }
    }

    #[test]
    fn sla_slices_of_one_minute_add_up_instead_of_overwriting() {
        // Backlog #68: every forked worker flushes its own slice of the same
        // minute into this one database, and an active probe writes the open
        // minute once per probe. The row used to be whichever writer wrote
        // last, so an N-worker node under-reported its volume by roughly N.
        let store = ConfigStore::open_in_memory().expect("test setup");
        let mut route = make_route();
        route.id = "r-sla-merge".into();
        store.create_route(&route).expect("test setup");
        let minute = Utc::now()
            .with_timezone(&Utc)
            .with_nanosecond(0)
            .expect("test setup")
            .with_second(0)
            .expect("test setup");

        store
            .merge_sla_bucket(&sla_slice("r-sla-merge", "passive", minute, 10, 9, 40))
            .expect("first slice");
        store
            .merge_sla_bucket(&sla_slice("r-sla-merge", "passive", minute, 20, 20, 90))
            .expect("second slice");
        store
            .merge_sla_bucket(&sla_slice("r-sla-merge", "passive", minute, 5, 4, 10))
            .expect("third slice");

        let buckets = store
            .query_sla_buckets(
                "r-sla-merge",
                &(minute - chrono::Duration::minutes(1)),
                &(minute + chrono::Duration::minutes(1)),
                "passive",
            )
            .expect("query");
        assert_eq!(buckets.len(), 1, "one row per minute and source");
        let b = &buckets[0];
        assert_eq!(b.request_count, 35);
        assert_eq!(b.success_count, 33);
        assert_eq!(b.error_count, 2);
        assert_eq!(b.latency_sum_ms, 10 * 40 + 20 * 90 + 5 * 10);
        assert_eq!(b.latency_min_ms, 10, "the lowest slice minimum");
        assert_eq!(b.latency_max_ms, 90, "the highest slice maximum");
        // A percentile cannot be rebuilt from per-slice percentiles, so the
        // merge keeps the highest rather than diluting a bad worker's tail.
        assert_eq!(b.latency_p50_ms, 90);
        assert_eq!(b.latency_p95_ms, 90);
        assert_eq!(b.latency_p99_ms, 90);

        // The summary reads the merged figures, not one writer's slice.
        let summary = store
            .compute_sla_summary(
                "r-sla-merge",
                &(minute - chrono::Duration::minutes(1)),
                &(minute + chrono::Duration::minutes(1)),
                "1h",
                "passive",
            )
            .expect("summary");
        assert_eq!(summary.total_requests, 35);
        assert_eq!(summary.successful_requests, 33);
    }

    #[test]
    fn sla_slices_stay_separate_per_minute_and_per_source() {
        // The merge is keyed: a different minute or a different source is a
        // different row, so active probes never inflate passive traffic.
        let store = ConfigStore::open_in_memory().expect("test setup");
        let mut route = make_route();
        route.id = "r-sla-keys".into();
        store.create_route(&route).expect("test setup");
        let minute = Utc::now()
            .with_nanosecond(0)
            .expect("test setup")
            .with_second(0)
            .expect("test setup");
        let previous = minute - chrono::Duration::minutes(1);

        store
            .merge_sla_bucket(&sla_slice("r-sla-keys", "passive", minute, 4, 4, 20))
            .expect("passive now");
        store
            .merge_sla_bucket(&sla_slice("r-sla-keys", "passive", previous, 7, 7, 20))
            .expect("passive previous");
        store
            .merge_sla_bucket(&sla_slice("r-sla-keys", "active", minute, 3, 3, 20))
            .expect("active now");

        let from = previous - chrono::Duration::minutes(1);
        let to = minute + chrono::Duration::minutes(1);
        let passive = store
            .query_sla_buckets("r-sla-keys", &from, &to, "passive")
            .expect("query passive");
        assert_eq!(passive.len(), 2);
        assert_eq!(passive[0].request_count, 7, "oldest minute first");
        assert_eq!(passive[1].request_count, 4);
        let active = store
            .query_sla_buckets("r-sla-keys", &from, &to, "active")
            .expect("query active");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].request_count, 3);
    }

    #[test]
    fn deleting_a_route_leaves_its_sla_history_for_the_retention_pass() {
        // Backlog #67: `sla_buckets.route_id` was REFERENCES routes(id) ON
        // DELETE CASCADE with foreign keys enforced, so a control-plane edit
        // that narrowed a `node_selector` made the follower's replica apply
        // destroy that node's SLA history. Migration 55 rebuilds the table
        // without the constraint; history is pruned by time only.
        let store = ConfigStore::open_in_memory().expect("test setup");
        let mut route = make_route();
        route.id = "r-sla-history".into();
        store.create_route(&route).expect("test setup");
        let minute = Utc::now()
            .with_nanosecond(0)
            .expect("test setup")
            .with_second(0)
            .expect("test setup");
        store
            .merge_sla_bucket(&sla_slice("r-sla-history", "passive", minute, 12, 12, 30))
            .expect("bucket");

        store.delete_route("r-sla-history").expect("delete route");
        assert!(store
            .get_route("r-sla-history")
            .expect("get route")
            .is_none());

        let from = minute - chrono::Duration::minutes(1);
        let to = minute + chrono::Duration::minutes(1);
        let buckets = store
            .query_sla_buckets("r-sla-history", &from, &to, "passive")
            .expect("query");
        assert_eq!(buckets.len(), 1, "the history outlives the route");
        assert_eq!(buckets[0].request_count, 12);

        // Retention is the one control that removes it.
        let pruned = store
            .prune_sla_buckets(&(minute + chrono::Duration::minutes(1)))
            .expect("prune");
        assert_eq!(pruned, 1);
        assert!(store
            .query_sla_buckets("r-sla-history", &from, &to, "passive")
            .expect("query")
            .is_empty());
    }

    // ---- Story 12.9: stream SLA ----

    /// A stored TCP stream for the stream SLA tests, and its id.
    fn stored_stream(store: &ConfigStore, label: &str) -> String {
        let stream = crate::models::sample_stream(label, label, StreamProtocol::Tcp, 5432);
        store.create_stream(&stream).expect("test setup: stream");
        stream.id
    }

    fn this_minute() -> chrono::DateTime<Utc> {
        Utc::now()
            .with_nanosecond(0)
            .expect("test setup")
            .with_second(0)
            .expect("test setup")
    }

    /// One writer's slice of a minute: `judged` connections, `failed` of
    /// them failed, and every connected one at `latency_ms`, or nothing
    /// connected when `latency_ms` is `None` (a UDP slice).
    fn stream_sla_slice(
        stream_id: &str,
        minute: chrono::DateTime<Utc>,
        judged: i64,
        failed: i64,
        latency_ms: Option<i64>,
    ) -> StreamSlaBucket {
        let config = StreamSlaConfig::default_for_stream(stream_id);
        let mut bucket = StreamSlaBucket::empty(&config, minute, "passive");
        bucket.judged_count = judged;
        bucket.success_count = judged - failed;
        bucket.failure_count = failed;
        if let Some(latency) = latency_ms {
            let connected = judged - failed;
            bucket.connected_count = connected;
            bucket.connect_latency_sum_ms = Some(latency * connected);
            bucket.connect_latency_min_ms = Some(latency);
            bucket.connect_latency_max_ms = Some(latency);
            bucket.connect_latency_p50_ms = Some(latency);
            bucket.connect_latency_p95_ms = Some(latency);
            bucket.connect_latency_p99_ms = Some(latency);
        }
        bucket
    }

    #[test]
    fn a_stream_without_a_stored_sla_target_reads_the_shipped_default() {
        let store = ConfigStore::open_in_memory().expect("test setup");
        let id = stored_stream(&store, "sla-default");
        let config = store.get_stream_sla_config(&id).expect("read");
        assert_eq!(config.target_pct, StreamSlaConfig::DEFAULT_TARGET_PCT);
        assert_eq!(
            config.max_connect_latency_ms,
            StreamSlaConfig::DEFAULT_MAX_CONNECT_LATENCY_MS
        );
        assert!(store.list_stream_sla_configs().expect("list").is_empty());
        assert!(config.connect_within_bound(500));
        assert!(!config.connect_within_bound(501));
        assert!(!config.connect_within_bound(u64::MAX));
    }

    #[test]
    fn a_stream_sla_target_round_trips_and_keeps_its_creation_time() {
        let store = ConfigStore::open_in_memory().expect("test setup");
        let id = stored_stream(&store, "sla-upsert");
        let mut config = StreamSlaConfig::default_for_stream(&id);
        config.target_pct = 99.0;
        config.max_connect_latency_ms = 50;
        store.upsert_stream_sla_config(&config).expect("insert");
        let stored = store.get_stream_sla_config(&id).expect("read");
        assert_eq!(stored.target_pct, 99.0);
        assert_eq!(stored.max_connect_latency_ms, 50);

        let mut edited = stored.clone();
        edited.target_pct = 95.0;
        edited.created_at = stored.created_at + chrono::Duration::days(1);
        store.upsert_stream_sla_config(&edited).expect("update");
        let reread = store.get_stream_sla_config(&id).expect("read");
        assert_eq!(reread.target_pct, 95.0);
        assert_eq!(
            reread.created_at, stored.created_at,
            "an edit is not a create"
        );
        assert_eq!(store.list_stream_sla_configs().expect("list"), vec![reread]);
    }

    #[test]
    fn a_stream_sla_target_for_an_unknown_stream_is_refused() {
        let store = ConfigStore::open_in_memory().expect("test setup");
        let config =
            StreamSlaConfig::default_for_stream(&crate::models::sample_stream_id("no-stream"));
        assert!(store.upsert_stream_sla_config(&config).is_err());
    }

    #[test]
    fn deleting_a_stream_removes_its_sla_target_and_leaves_its_history() {
        let store = ConfigStore::open_in_memory().expect("test setup");
        let id = stored_stream(&store, "sla-cascade");
        let kept = stored_stream(&store, "sla-kept");
        for stream_id in [&id, &kept] {
            store
                .upsert_stream_sla_config(&StreamSlaConfig::default_for_stream(stream_id))
                .expect("target");
        }
        let minute = this_minute();
        store
            .merge_stream_sla_bucket(&stream_sla_slice(&id, minute, 4, 0, Some(10)))
            .expect("bucket");

        store.delete_stream(&id).expect("delete stream");
        let held: Vec<String> = store
            .list_stream_sla_configs()
            .expect("list")
            .into_iter()
            .map(|c| c.stream_id)
            .collect();
        assert_eq!(held, vec![kept], "the target goes with its stream");

        let from = minute - chrono::Duration::minutes(1);
        let to = minute + chrono::Duration::minutes(1);
        assert_eq!(
            store
                .query_stream_sla_buckets(&id, &from, &to, "passive")
                .expect("query")
                .len(),
            1,
            "the history outlives the stream, as a route's does"
        );
        assert_eq!(store.prune_sla_buckets(&to).expect("prune"), 1);
        assert!(store
            .query_stream_sla_buckets(&id, &from, &to, "passive")
            .expect("query")
            .is_empty());
    }

    #[test]
    fn the_streams_with_sla_buckets_are_listed_per_source_held_or_not() {
        let store = ConfigStore::open_in_memory().expect("test setup");
        let recorded = stored_stream(&store, "sla-recorded");
        let gone = stored_stream(&store, "sla-gone");
        let quiet = stored_stream(&store, "sla-quiet");
        store
            .upsert_stream_sla_config(&StreamSlaConfig::default_for_stream(&quiet))
            .expect("a target and no data");
        let minute = this_minute();
        for (stream_id, earlier) in [(&recorded, 0), (&recorded, 1), (&gone, 0)] {
            store
                .merge_stream_sla_bucket(&stream_sla_slice(
                    stream_id,
                    minute - chrono::Duration::minutes(earlier),
                    1,
                    0,
                    None,
                ))
                .expect("bucket");
        }
        store.delete_stream(&gone).expect("delete stream");

        let listed = store
            .list_stream_ids_with_sla_buckets("passive")
            .expect("list");
        assert_eq!(listed, [recorded, gone].into_iter().collect());
        assert!(store
            .list_stream_ids_with_sla_buckets("active")
            .expect("list")
            .is_empty());
    }

    #[test]
    fn stream_sla_slices_of_one_minute_add_up() {
        let store = ConfigStore::open_in_memory().expect("test setup");
        let id = stored_stream(&store, "sla-merge");
        let minute = this_minute();
        // Two workers' slices of one minute, and a third with nothing
        // connected: its NULL latencies must not erase the others'.
        store
            .merge_stream_sla_bucket(&stream_sla_slice(&id, minute, 10, 1, Some(40)))
            .expect("first worker");
        store
            .merge_stream_sla_bucket(&stream_sla_slice(&id, minute, 20, 0, Some(90)))
            .expect("second worker");
        store
            .merge_stream_sla_bucket(&stream_sla_slice(&id, minute, 3, 3, None))
            .expect("a slice where nothing connected");

        let from = minute - chrono::Duration::minutes(1);
        let to = minute + chrono::Duration::minutes(1);
        let buckets = store
            .query_stream_sla_buckets(&id, &from, &to, "passive")
            .expect("query");
        assert_eq!(buckets.len(), 1, "one row per minute and source");
        let b = &buckets[0];
        assert_eq!(b.judged_count, 33);
        assert_eq!(b.success_count, 29);
        assert_eq!(b.failure_count, 4);
        assert_eq!(b.connected_count, 29);
        assert_eq!(b.connect_latency_sum_ms, Some(9 * 40 + 20 * 90));
        assert_eq!(b.connect_latency_min_ms, Some(40));
        assert_eq!(b.connect_latency_max_ms, Some(90));
        assert_eq!(b.connect_latency_p50_ms, Some(90));
        assert_eq!(b.connect_latency_p99_ms, Some(90));

        let summary = store
            .compute_stream_sla_summary(&id, &from, &to, "1h", "passive")
            .expect("summary");
        assert_eq!(summary.judged_count, 33);
        assert_eq!(summary.success_count, 29);
        assert_eq!(summary.failure_count, 4);
        assert_eq!(
            summary.avg_connect_latency_ms,
            Some((9.0 * 40.0 + 20.0 * 90.0) / 29.0),
            "the mean divides by what connected, not by what was judged"
        );
        assert_eq!(summary.p95_connect_latency_ms, Some(90));
        assert_eq!(summary.target_pct, StreamSlaConfig::DEFAULT_TARGET_PCT);
        assert!(!summary.meets_target);
    }

    #[test]
    fn a_udp_stream_sla_reports_availability_without_latency() {
        let store = ConfigStore::open_in_memory().expect("test setup");
        let id = stored_stream(&store, "sla-udp");
        let minute = this_minute();
        for _ in 0..2 {
            store
                .merge_stream_sla_bucket(&stream_sla_slice(&id, minute, 50, 0, None))
                .expect("a UDP slice");
        }
        let from = minute - chrono::Duration::minutes(1);
        let to = minute + chrono::Duration::minutes(1);
        let bucket = &store
            .query_stream_sla_buckets(&id, &from, &to, "passive")
            .expect("query")[0];
        assert_eq!(bucket.judged_count, 100);
        assert_eq!(bucket.connected_count, 0);
        assert_eq!(bucket.connect_latency_sum_ms, None);
        assert_eq!(bucket.connect_latency_min_ms, None);
        let summary = store
            .compute_stream_sla_summary(&id, &from, &to, "1h", "passive")
            .expect("summary");
        assert_eq!(summary.sla_pct, 100.0);
        assert!(summary.meets_target);
        assert_eq!(summary.avg_connect_latency_ms, None);
        assert_eq!(summary.p50_connect_latency_ms, None);
    }

    #[test]
    fn an_empty_stream_sla_window_reads_the_live_target() {
        let store = ConfigStore::open_in_memory().expect("test setup");
        let id = stored_stream(&store, "sla-empty");
        let mut config = StreamSlaConfig::default_for_stream(&id);
        config.target_pct = 90.0;
        store.upsert_stream_sla_config(&config).expect("target");
        let minute = this_minute();
        let summary = store
            .compute_stream_sla_summary(
                &id,
                &(minute - chrono::Duration::hours(1)),
                &minute,
                "1h",
                "passive",
            )
            .expect("summary");
        assert_eq!(summary.judged_count, 0);
        assert_eq!(summary.target_pct, 90.0);
        assert_eq!(summary.avg_connect_latency_ms, None);
        let export = store
            .export_stream_sla_data(&id, &(minute - chrono::Duration::hours(1)), &minute)
            .expect("export");
        assert_eq!(export["stream_id"], id.as_str());
        assert_eq!(export["config"]["target_pct"], 90.0);
        assert_eq!(store.delete_stream_sla_buckets(&id).expect("delete"), 0);
    }

    /// The migration's column defaults are the model's: a row written
    /// with none of the snapshot columns reads as the shipped target.
    #[test]
    fn the_stream_sla_column_defaults_are_the_model_defaults() {
        let store = ConfigStore::open_in_memory().expect("test setup");
        let id = stored_stream(&store, "sla-columns");
        let minute = this_minute();
        store
            .conn
            .execute(
                "INSERT INTO stream_sla_buckets (stream_id, bucket_start) VALUES (?1, ?2)",
                rusqlite::params![id, minute.to_rfc3339()],
            )
            .expect("bare bucket");
        store
            .conn
            .execute(
                "INSERT INTO stream_sla_configs (stream_id, created_at, updated_at) \
                 VALUES (?1, ?2, ?2)",
                rusqlite::params![id, minute.to_rfc3339()],
            )
            .expect("bare target");
        let bucket = &store
            .query_stream_sla_buckets(
                &id,
                &(minute - chrono::Duration::minutes(1)),
                &(minute + chrono::Duration::minutes(1)),
                "passive",
            )
            .expect("query")[0];
        let shipped =
            StreamSlaBucket::empty(&StreamSlaConfig::default_for_stream(&id), minute, "passive");
        assert_eq!(
            StreamSlaBucket {
                id: None,
                ..bucket.clone()
            },
            shipped
        );
        let config = store.get_stream_sla_config(&id).expect("read");
        assert_eq!(config.target_pct, StreamSlaConfig::DEFAULT_TARGET_PCT);
        assert_eq!(
            config.max_connect_latency_ms,
            StreamSlaConfig::DEFAULT_MAX_CONNECT_LATENCY_MS
        );
    }

    #[test]
    fn a_key_digest_follows_the_material_not_the_pem_formatting() {
        // Backlog #60: the control plane announces a digest over its copy of
        // a private key and a follower compares it against the copy the key
        // channel wrote. Byte-exact PEM equality made a trailing newline or
        // a CRLF line ending read as a different key, and the replica apply
        // dropped a working key on a path that runs on every config change.
        use crate::canonical::{key_material_digest, secret_digest};

        let base =
            "-----BEGIN PRIVATE KEY-----\nTUlJQ2R3SUJBREFOQmdrcQ==\n-----END PRIVATE KEY-----\n";
        let crlf = base.replace('\n', "\r\n");
        let no_trailing_newline = base.trim_end().to_string();
        let rewrapped =
            "-----BEGIN PRIVATE KEY-----\nTUlJQ2R3SU\nJBREFOQmdrcQ==\n-----END PRIVATE KEY-----\n";

        let want = key_material_digest(base);
        assert!(want.starts_with("sha256:"));
        for (label, variant) in [
            ("CRLF line endings", crlf.as_str()),
            ("no trailing newline", no_trailing_newline.as_str()),
            ("different line wrapping", rewrapped),
        ] {
            assert_eq!(
                key_material_digest(variant),
                want,
                "{label} must not read as a different key"
            );
            // The old rule is what made this a defect.
            assert_ne!(secret_digest(variant), secret_digest(base), "{label}");
        }

        // A different key is still a different digest.
        let other =
            "-----BEGIN PRIVATE KEY-----\nQkJCQkJCQkJCQkJCQkJCQg==\n-----END PRIVATE KEY-----\n";
        assert_ne!(key_material_digest(other), want);

        // Anything that is not PEM falls back to the text digest, so a value
        // already replaced by a digest keeps comparing as it always did.
        let already_a_digest = secret_digest("");
        assert_eq!(
            key_material_digest(&already_a_digest),
            secret_digest(&already_a_digest)
        );
        assert_eq!(key_material_digest(""), secret_digest(""));
    }
}
