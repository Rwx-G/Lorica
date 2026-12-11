//! A TOML import replaces what the file carries, and only that.
//!
//! Each case builds a store, exports it, edits the file as an operator
//! would, imports it back and reads what survived: the rows that hang
//! off a route or a stream the file keeps, the state the export format
//! does not carry, and the whole store when the import is refused half
//! way.

use chrono::Utc;
use lorica_config::export::export_to_toml;
use lorica_config::import::{import_to_store, parse_toml, ImportData};
use lorica_config::models::{
    AutomationEnvironment, CaptureRule, DnsProvider, ProbeConfig, Route, SlaConfig, Stream,
    StreamProtocol, StreamSlaConfig, User,
};
use lorica_config::store::new_id;
use lorica_config::ConfigStore;
use serde_json::json;

/// A route with every field at its serde default but its id and name.
fn route(id: &str, hostname: &str) -> Route {
    serde_json::from_value(json!({
        "id": id,
        "hostname": hostname,
        "path_prefix": "/",
        "certificate_id": null,
        "load_balancing": "round_robin",
        "waf_enabled": false,
        "waf_mode": "detection",
        "enabled": true,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    }))
    .expect("test setup: a minimal route decodes")
}

fn probe(id: &str, route_id: &str) -> ProbeConfig {
    serde_json::from_value(json!({
        "id": id, "route_id": route_id, "method": "GET", "path": "/healthz",
        "expected_status": 200, "interval_s": 30, "timeout_ms": 5000,
        "enabled": true, "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    }))
    .expect("test setup: a probe decodes")
}

fn capture_rule(id: &str, route_id: &str) -> CaptureRule {
    serde_json::from_value(json!({
        "id": id, "name": "errors", "route_id": route_id, "enabled": true,
        "match": {}, "emit": { "always": true }, "capture": {}, "limits": {},
        "output": {}, "redact": {}, "created_by": "admin",
        "created_at": Utc::now(), "expires_at": Utc::now() + chrono::Duration::hours(1),
        "captures_emitted": 0, "captures_dropped": 0,
    }))
    .expect("test setup: a capture rule decodes")
}

fn environment(name: &str, route_id: &str) -> AutomationEnvironment {
    serde_json::from_value(json!({
        "name": name, "route_id": route_id,
        "owner": { "kind": "static_token", "principal": "ci" },
        "certificate_mode": { "mode": "auto" }, "labels": {},
        "expires_at": Utc::now() + chrono::Duration::hours(1),
        "created_at": Utc::now(), "updated_at": Utc::now(), "last_pipeline": null,
    }))
    .expect("test setup: an environment decodes")
}

/// A store holding two routes, each with every row that cascades from
/// a route, and a TCP stream with its SLA target.
fn seeded() -> (ConfigStore, String) {
    let store = ConfigStore::open_in_memory().expect("test setup: store");
    for (id, host) in [
        ("r-kept", "kept.example.com"),
        ("r-gone", "gone.example.com"),
    ] {
        store
            .create_route(&route(id, host))
            .expect("test setup: route");
        store
            .create_probe_config(&probe(&format!("p-{id}"), id))
            .expect("test setup: probe");
        store
            .upsert_sla_config(&SlaConfig::default_for_route(id))
            .expect("test setup: SLA target");
        store
            .create_capture_rule(&capture_rule(&format!("c-{id}"), id))
            .expect("test setup: capture rule");
        store
            .upsert_automation_environment(&environment(&format!("env-{id}"), id))
            .expect("test setup: environment");
    }
    let stream_id = new_id();
    store
        .create_stream(&Stream::new(
            stream_id.clone(),
            "smtp".into(),
            StreamProtocol::Tcp,
            "192.0.2.1".parse().expect("test setup: address"),
            25,
            25,
            Utc::now(),
        ))
        .expect("test setup: stream");
    store
        .upsert_stream_sla_config(&StreamSlaConfig::default_for_stream(&stream_id))
        .expect("test setup: stream SLA target");
    (store, stream_id)
}

fn exported(store: &ConfigStore) -> ImportData {
    parse_toml(&export_to_toml(store).expect("export")).expect("the export parses")
}

#[test]
fn rows_hanging_off_a_kept_route_or_stream_survive_and_a_dropped_route_takes_its_own() {
    let (store, stream_id) = seeded();
    let mut data = exported(&store);
    data.routes.retain(|r| r.id != "r-gone");
    let kept = data
        .routes
        .iter_mut()
        .find(|r| r.id == "r-kept")
        .expect("test setup: the kept route");
    kept.read_timeout_s = 90;

    import_to_store(&store, &data).expect("imports");

    assert_eq!(
        store
            .get_route("r-kept")
            .expect("read")
            .expect("kept")
            .read_timeout_s,
        90,
        "the file's values land"
    );
    assert!(store.get_route("r-gone").expect("read").is_none());
    assert_eq!(
        store
            .list_probe_configs()
            .expect("probes")
            .into_iter()
            .map(|p| p.route_id)
            .collect::<Vec<_>>(),
        vec!["r-kept".to_string()]
    );
    assert_eq!(
        store
            .list_sla_configs()
            .expect("sla")
            .into_iter()
            .map(|s| s.route_id)
            .collect::<Vec<_>>(),
        vec!["r-kept".to_string()]
    );
    assert_eq!(
        store
            .list_capture_rules()
            .expect("capture")
            .into_iter()
            .map(|c| c.route_id)
            .collect::<Vec<_>>(),
        vec!["r-kept".to_string()]
    );
    assert_eq!(
        store
            .list_automation_environments()
            .expect("environments")
            .into_iter()
            .map(|e| e.route_id)
            .collect::<Vec<_>>(),
        vec!["r-kept".to_string()]
    );
    assert_eq!(
        store
            .list_stream_sla_configs()
            .expect("stream SLA")
            .into_iter()
            .map(|s| s.stream_id)
            .collect::<Vec<_>>(),
        vec![stream_id]
    );
}

#[test]
fn what_the_export_format_does_not_carry_is_left_as_it_is() {
    let (store, _) = seeded();
    let provider = DnsProvider {
        id: "dns-1".into(),
        name: "route53".into(),
        provider_type: "route53".into(),
        config: "{}".into(),
        created_at: Utc::now(),
    };
    store
        .create_dns_provider(&provider)
        .expect("test setup: provider");
    store
        .save_waf_disabled_rules(&[942_100, 941_100])
        .expect("test setup: disabled rules");
    store
        .save_waf_custom_rule(9_000_001, "custom", "sqli", "union select", 3, true)
        .expect("test setup: custom rule");

    import_to_store(&store, &exported(&store)).expect("imports");

    assert_eq!(
        store.list_dns_providers().expect("providers").len(),
        1,
        "DNS providers are not in the export and stay"
    );
    assert_eq!(
        store.load_waf_disabled_rules().expect("disabled rules"),
        vec![942_100, 941_100]
    );
    assert_eq!(
        store.load_waf_custom_rules().expect("custom rules").len(),
        1
    );
}

#[test]
fn a_certificate_naming_a_dns_provider_this_node_lacks_imports_with_a_warning() {
    let source = ConfigStore::open_in_memory().expect("test setup: store");
    let target = ConfigStore::open_in_memory().expect("test setup: store");
    let mut data = exported(&source);
    let mut cert: lorica_config::models::Certificate = serde_json::from_value(json!({
        "id": "cert-1", "domain": "app.example.com", "san_domains": [],
        "fingerprint": "ab", "cert_pem": "CERT", "key_pem": "KEY", "issuer": "Example CA",
        "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
        "is_acme": true, "acme_auto_renew": true, "created_at": "2026-01-01T00:00:00Z",
    }))
    .expect("test setup: a certificate decodes");
    cert.acme_dns_provider_id = Some("dns-absent".into());
    data.certificates.push(cert);

    let warnings = import_to_store(&target, &data).expect("imports");
    assert!(
        warnings.iter().any(|w| w.contains("dns-absent")),
        "{warnings:?}"
    );
}

#[test]
fn a_refusal_half_way_leaves_the_store_as_it_was() {
    let (store, _) = seeded();
    let before = export_to_toml(&store).expect("export");
    let mut data = exported(&store);
    data.global_settings.default_health_check_interval_s += 1;
    data.routes.retain(|r| r.id != "r-gone");
    // An address only the store's writer reads: refused once the
    // settings are written and the dropped route deleted.
    data.backends.push(
        serde_json::from_value(json!({
            "id": "b-bad", "address": "192.0.2.10:not-a-port", "weight": 1,
            "health_status": "unknown", "health_check_enabled": false,
            "health_check_interval_s": 10, "lifecycle_state": "normal",
            "active_connections": 0, "tls_upstream": false,
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
        }))
        .expect("test setup: a backend decodes"),
    );

    let err = import_to_store(&store, &data).expect_err("the address is refused");
    assert!(err.to_string().contains("not-a-port"), "{err}");
    assert_eq!(export_to_toml(&store).expect("export"), before);
    assert_eq!(store.list_probe_configs().expect("probes").len(), 2);
}

#[test]
fn a_file_whose_routes_share_a_name_is_refused_before_any_write() {
    let (store, _) = seeded();
    let before = export_to_toml(&store).expect("export");
    let mut data = exported(&store);
    data.routes
        .iter_mut()
        .find(|r| r.id == "r-gone")
        .expect("test setup: the other route")
        .hostname = "KEPT.example.com".into();

    let err = import_to_store(&store, &data).expect_err("a twin is refused");
    assert!(err.to_string().contains("already used"), "{err}");
    assert_eq!(export_to_toml(&store).expect("export"), before);
}

#[test]
fn a_file_swapping_two_unique_names_imports() {
    let (store, _) = seeded();
    let mut data = exported(&store);
    for route in &mut data.routes {
        route.hostname = if route.id == "r-kept" {
            "gone.example.com".into()
        } else {
            "kept.example.com".into()
        };
    }
    import_to_store(&store, &data).expect("a swap is one consistent file");
    assert_eq!(
        store
            .get_route("r-kept")
            .expect("read")
            .expect("kept")
            .hostname,
        "gone.example.com"
    );
}

fn user(id: &str, role: &str) -> User {
    serde_json::from_value(json!({
        "id": id, "username": id, "password_hash": format!("$argon2id$hash-of-{id}"),
        "role": role, "must_change_password": false, "created_at": "2026-01-01T00:00:00Z",
    }))
    .expect("test setup: a user decodes")
}

#[test]
fn a_file_listing_no_user_leaves_the_accounts_and_one_without_an_admin_is_refused() {
    let (store, _) = seeded();
    let no_users = exported(&store);
    let mut no_admin = exported(&store);
    no_admin.users = vec![user("operator", "operator")];
    store
        .create_user(&user("admin", "super_admin"))
        .expect("test setup: admin");

    import_to_store(&store, &no_users).expect("imports");
    assert_eq!(store.list_users().expect("users").len(), 1);

    let err = import_to_store(&store, &no_admin).expect_err("nobody could administer");
    assert!(err.to_string().contains("super_admin"), "{err}");
    assert_eq!(store.list_users().expect("users")[0].id, "admin");
}
