// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Test suite for the management-plane side of the `acme` module: the
//! SQLite challenge store, the pending manual DNS-01 state, the expiry
//! alerting task, and the pure renewal predicates. The pure ACME core
//! (config, DNS challengers, protocol driver) is tested in `lorica-acme`.

use std::sync::Arc;
use std::time::Instant;

use dashmap::DashMap;

use super::dns01_manual::PENDING_DNS_MAX_AGE;
use super::expiry::check_cert_expiry;
use super::store::AcmeChallengeStore;
use super::types::{PendingDnsChallenge, PendingDnsChallenges};

fn temp_challenge_store() -> AcmeChallengeStore {
    let dir = tempfile::tempdir().expect("tempdir available for test");
    let db_path = dir.keep().join("test-acme.db");
    // Since Story 9.1 AC #10 the `acme_challenges` table is owned by
    // lorica-config migration v47; mirror production, where
    // ConfigStore::open runs migrations on the shared file before the
    // challenge store attaches to it.
    drop(lorica_config::ConfigStore::open(&db_path, None).expect("config store migrates the db"));
    AcmeChallengeStore::with_db_path(db_path)
}

#[tokio::test]
async fn test_challenge_store_set_get_remove() {
    let store = temp_challenge_store();
    store
        .set("token1".into(), "auth1".into())
        .await
        .expect("challenge persists");
    assert_eq!(store.get("token1").await, Some("auth1".to_string()));
    store.remove("token1").await;
    assert_eq!(store.get("token1").await, None);
}

#[tokio::test]
async fn test_challenge_store_get_nonexistent() {
    let store = temp_challenge_store();
    assert_eq!(store.get("nonexistent").await, None);
}

#[test]
fn test_pending_dns_challenges_store_and_retrieve() {
    let store: PendingDnsChallenges = Arc::new(DashMap::new());
    store.insert(
        "example.com".to_string(),
        PendingDnsChallenge {
            order_url: "https://acme.example/order/1".into(),
            challenge_urls: vec!["https://acme.example/chall/1".into()],
            txt_records: vec![(
                "_acme-challenge.example.com".into(),
                "abc123".into(),
                "example.com".into(),
            )],
            domains: vec!["example.com".into()],
            account_credentials_json: "{}".into(),
            staging: true,
            contact_email: Some("test@example.com".into()),
            created_at: Instant::now(),
            certificate_id: None,
        },
    );

    assert!(store.contains_key("example.com"));
    assert!(!store.contains_key("other.com"));

    let (_, pending) = store
        .remove("example.com")
        .expect("challenge was just inserted for example.com");
    assert_eq!(pending.txt_records[0].1, "abc123");
    assert_eq!(pending.challenge_urls[0], "https://acme.example/chall/1");
    assert!(pending.staging);
    assert!(!store.contains_key("example.com"));
}

#[test]
fn test_pending_dns_challenges_multi_domain() {
    let store: PendingDnsChallenges = Arc::new(DashMap::new());
    store.insert(
        "example.com".to_string(),
        PendingDnsChallenge {
            order_url: "https://acme.example/order/2".into(),
            challenge_urls: vec![
                "https://acme.example/chall/1".into(),
                "https://acme.example/chall/2".into(),
            ],
            txt_records: vec![
                (
                    "_acme-challenge.example.com".into(),
                    "val1".into(),
                    "example.com".into(),
                ),
                (
                    "_acme-challenge.example.com".into(),
                    "val2".into(),
                    "*.example.com".into(),
                ),
            ],
            domains: vec!["example.com".into(), "*.example.com".into()],
            account_credentials_json: "{}".into(),
            staging: false,
            contact_email: None,
            created_at: Instant::now(),
            certificate_id: None,
        },
    );

    let (_, pending) = store
        .remove("example.com")
        .expect("multi-domain challenge was inserted for example.com");
    assert_eq!(pending.domains.len(), 2);
    assert_eq!(pending.challenge_urls.len(), 2);
    assert_eq!(pending.txt_records.len(), 2);
    // Both TXT records should target the same _acme-challenge name
    assert_eq!(pending.txt_records[0].0, pending.txt_records[1].0);
}

#[test]
fn test_pending_dns_challenge_expiry_check() {
    let pending = PendingDnsChallenge {
        order_url: String::new(),
        challenge_urls: vec![],
        txt_records: vec![],
        domains: vec![],
        account_credentials_json: String::new(),
        staging: false,
        contact_email: None,
        created_at: Instant::now() - std::time::Duration::from_secs(700),
        certificate_id: None,
    };
    assert!(pending.created_at.elapsed() > PENDING_DNS_MAX_AGE);
}

#[test]
fn test_pending_dns_challenge_not_expired() {
    let pending = PendingDnsChallenge {
        order_url: String::new(),
        challenge_urls: vec![],
        txt_records: vec![],
        domains: vec![],
        account_credentials_json: String::new(),
        staging: false,
        contact_email: None,
        created_at: Instant::now(),
        certificate_id: None,
    };
    assert!(pending.created_at.elapsed() < PENDING_DNS_MAX_AGE);
}

#[tokio::test]
async fn test_check_cert_expiry_dispatches_alerts() {
    use lorica_config::models::{Certificate, GlobalSettings};
    use tokio::sync::Mutex;

    let store =
        lorica_config::ConfigStore::open_in_memory().expect("in-memory ConfigStore should open");

    // Set warning=14, critical=3
    let settings = GlobalSettings {
        cert_warning_days: 14,
        cert_critical_days: 3,
        ..GlobalSettings::default()
    };
    store
        .update_global_settings(&settings)
        .expect("update_global_settings should succeed on fresh store");

    let now = chrono::Utc::now();

    // Cert expiring in 10 days (warning level)
    let warning_cert = Certificate {
        id: "cert-warn".into(),
        domain: "warn.example.com".into(),
        san_domains: vec![],
        fingerprint: "aaa".into(),
        cert_pem: "---CERT---".into(),
        key_pem: "---KEY---".into(),
        issuer: "manual".into(),
        not_before: now - chrono::Duration::days(80),
        not_after: now + chrono::Duration::days(10),
        is_acme: false,
        acme_auto_renew: false,
        created_at: now - chrono::Duration::days(80),
        acme_method: None,

        acme_dns_provider_id: None,
        adcs_authority_id: None,
        adcs_template: None,
        adcs_template_oid: None,
        adcs_request_id: None,
        acme_contact_email: None,
        issuer_cert_pem: None,
    };

    // Cert expiring in 2 days (critical level)
    let critical_cert = Certificate {
        id: "cert-crit".into(),
        domain: "crit.example.com".into(),
        san_domains: vec![],
        fingerprint: "bbb".into(),
        cert_pem: "---CERT---".into(),
        key_pem: "---KEY---".into(),
        issuer: "manual".into(),
        not_before: now - chrono::Duration::days(88),
        not_after: now + chrono::Duration::days(2),
        is_acme: false,
        acme_auto_renew: false,
        created_at: now - chrono::Duration::days(88),
        acme_method: None,

        acme_dns_provider_id: None,
        adcs_authority_id: None,
        adcs_template: None,
        adcs_template_oid: None,
        adcs_request_id: None,
        acme_contact_email: None,
        issuer_cert_pem: None,
    };

    // Cert expiring in 30 days (no alert)
    let safe_cert = Certificate {
        id: "cert-safe".into(),
        domain: "safe.example.com".into(),
        san_domains: vec![],
        fingerprint: "ccc".into(),
        cert_pem: "---CERT---".into(),
        key_pem: "---KEY---".into(),
        issuer: "Let's Encrypt".into(),
        not_before: now - chrono::Duration::days(60),
        not_after: now + chrono::Duration::days(30),
        is_acme: true,
        acme_auto_renew: true,
        created_at: now - chrono::Duration::days(60),
        acme_method: Some("http01".into()),

        acme_dns_provider_id: None,
        adcs_authority_id: None,
        adcs_template: None,
        adcs_template_oid: None,
        adcs_request_id: None,
        acme_contact_email: None,
        issuer_cert_pem: None,
    };

    store
        .create_certificate(&warning_cert)
        .expect("create warning_cert should succeed");
    store
        .create_certificate(&critical_cert)
        .expect("create critical_cert should succeed");
    store
        .create_certificate(&safe_cert)
        .expect("create safe_cert should succeed");

    let alert_sender = lorica_notify::AlertSender::new(64);
    let mut rx = alert_sender.subscribe();
    let state = crate::server::AppState {
        store: Arc::new(Mutex::new(store)),
        log_buffer: Arc::new(crate::logs::LogBuffer::new(100)),
        system_cache: Arc::new(Mutex::new(crate::system::SystemCache::new())),
        active_connections: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        started_at: Instant::now(),
        data_dir: std::path::PathBuf::from("/var/lib/lorica"),
        http_port: 8080,
        https_port: 8443,
        reserved_ports: lorica_config::listen_ports::ReservedPorts {
            management: 9443,
            http: 8080,
            https: 8443,
            cluster: None,
            enrollment: None,
            automation: None,
        },
        config_reload_tx: None,
        mode: crate::server::Mode::Test,
        waf_event_buffer: None,
        waf_engine: None,
        waf_rule_count: None,
        acme_challenge_store: None,
        pending_dns_challenges: Arc::new(DashMap::new()),
        sla_collector: None,
        stream_sla_collector: None,
        load_test_engine: None,
        notification_history: None,
        log_store: None,
        log_writer: None,
        task_tracker: tokio_util::task::TaskTracker::new(),
        cluster: crate::cluster::ClusterRuntime::Standalone,
        oidc: crate::automation::oidc::test_support::verifier_without_issuer(),
        mcp_invocations: Arc::new(crate::automation::InvocationLimiter::new()),
        renewals: Arc::new(crate::acme::RenewalLedger::new()),
        automation_writes: crate::middleware::rate_limit::RateLimiter::new(),
        alerts: Some(alert_sender),
        adcs: crate::adcs::AdcsRuntime::new(),
        stream_plane: crate::stream_budget::StreamPlaneState::unbound_at_packaged_limit(),
        traffic_history: Default::default(),
    };

    check_cert_expiry(&state).await;

    // Collect all alerts
    let mut alerts = Vec::new();
    while let Ok(event) = rx.try_recv() {
        alerts.push(event);
    }

    // Should have exactly 2 alerts (warning + critical), not 3 (safe cert is >14 days)
    assert_eq!(alerts.len(), 2, "expected 2 alerts, got {}", alerts.len());

    // Find the critical alert
    let crit = alerts
        .iter()
        .find(|a| a.summary.contains("CRITICAL"))
        .expect("should have a CRITICAL alert");
    assert!(crit.summary.contains("crit.example.com"));
    assert_eq!(
        crit.details
            .get("cert_id")
            .expect("test setup: cert_id detail present"),
        "cert-crit"
    );

    // Find the warning alert
    let warn = alerts
        .iter()
        .find(|a| !a.summary.contains("CRITICAL"))
        .expect("should have a warning alert");
    assert!(warn.summary.contains("warn.example.com"));
    assert_eq!(
        warn.details
            .get("cert_id")
            .expect("test setup: cert_id detail present"),
        "cert-warn"
    );
}

/// A pending manual DNS-01 order for `domain` and its wildcard, `age`
/// old.
fn pending_order(domain: &str, age: std::time::Duration) -> PendingDnsChallenge {
    PendingDnsChallenge {
        order_url: "https://acme.example/order/1".into(),
        challenge_urls: vec!["https://acme.example/chall/1".into()],
        txt_records: vec![
            (
                format!("_acme-challenge.{domain}"),
                "value-1".into(),
                domain.into(),
            ),
            (
                format!("_acme-challenge.{domain}"),
                "value-2".into(),
                format!("*.{domain}"),
            ),
        ],
        domains: vec![domain.into(), format!("*.{domain}")],
        account_credentials_json: "{}".into(),
        staging: false,
        contact_email: None,
        created_at: Instant::now() - age,
        certificate_id: Some("cert-1".into()),
    }
}

/// The pending manual DNS-01 orders, soonest to expire first, without
/// an expired one (its confirm is refused) and without the TXT values
/// or the order's account; a Viewer is refused by the role matrix, as
/// by the flow's other steps.
#[tokio::test]
async fn the_pending_manual_dns_orders_are_listed_to_operators() {
    use axum::http::StatusCode;
    use lorica_config::models::Role;

    use crate::tests::{body_json, create_user_and_login, send, setup_admin_and_login};

    let (state, sessions, limiter) = crate::tests::test_state().await;
    let minute = std::time::Duration::from_secs(60);
    for (domain, age) in [
        ("young.example.com", minute),
        ("old.example.com", 8 * minute),
        ("dead.example.com", PENDING_DNS_MAX_AGE + minute),
    ] {
        state
            .pending_dns_challenges
            .insert(domain.to_string(), pending_order(domain, age));
    }
    let path = "/api/v1/acme/provision-dns-manual/pending";
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;

    let viewer =
        create_user_and_login(&state, &sessions, &limiter, "viewer-dns", Role::Viewer).await;
    let refused = send(&state, &sessions, &limiter, "GET", path, &viewer, None).await;
    assert_eq!(
        refused.status(),
        StatusCode::FORBIDDEN,
        "a Viewer is refused"
    );

    let operator =
        create_user_and_login(&state, &sessions, &limiter, "operator-dns", Role::Operator).await;
    for (role, cookie) in [(Role::Operator, &operator), (Role::SuperAdmin, &admin)] {
        let response = send(&state, &sessions, &limiter, "GET", path, cookie, None).await;
        assert_eq!(response.status(), StatusCode::OK, "{role:?}");
        let body = body_json(response).await;
        let pending = body["data"]["pending"].as_array().expect("a list");
        let domains: Vec<&str> = pending
            .iter()
            .map(|p| p["domain"].as_str().expect("domain"))
            .collect();
        assert_eq!(
            domains,
            ["old.example.com", "young.example.com"],
            "{role:?}"
        );
        let old = &pending[0];
        assert_eq!(
            old["record_names"],
            serde_json::json!([
                "_acme-challenge.old.example.com",
                "_acme-challenge.old.example.com"
            ])
        );
        assert_eq!(old["certificate_id"], "cert-1");
        let created = chrono::DateTime::parse_from_rfc3339(old["created_at"].as_str().expect("at"))
            .expect("RFC 3339");
        let expires = chrono::DateTime::parse_from_rfc3339(old["expires_at"].as_str().expect("at"))
            .expect("RFC 3339");
        assert_eq!(
            (expires - created).to_std().expect("positive"),
            PENDING_DNS_MAX_AGE
        );
        assert!(!body.to_string().contains("value-1"), "no TXT value");
        assert!(!body.to_string().contains("acme.example/order"), "no order");
    }
}

/// A certificate with `left` before it expires, as an ACME issuance
/// stores it.
fn certificate_expiring_in(id: &str, left: chrono::Duration) -> lorica_config::models::Certificate {
    lorica_config::models::Certificate {
        not_after: chrono::Utc::now() + left,
        ..super::issued_certificate(
            id.to_string(),
            &[format!("{id}.example.com")],
            "---CERT---".to_string(),
            "---KEY---".to_string(),
            "http01",
            None,
            true,
        )
    }
}

/// A state whose store holds one certificate per entry of `due_in_days`
/// (`due-<n>`, expiring that many days from now, inside the warning
/// window) and one far from it, alerting on a sender the caller listens
/// to.
async fn sweep_fixture(
    due_in_days: &[i64],
) -> (
    crate::server::AppState,
    tokio::sync::broadcast::Receiver<lorica_notify::AlertEvent>,
) {
    let (mut state, _, _) = crate::tests::test_state().await;
    {
        let store = state.store.lock().await;
        for (n, days) in due_in_days.iter().enumerate() {
            store
                .create_certificate(&certificate_expiring_in(
                    &format!("due-{n}"),
                    chrono::Duration::days(*days),
                ))
                .expect("certificate stored");
        }
        store
            .create_certificate(&certificate_expiring_in("far", chrono::Duration::days(365)))
            .expect("certificate stored");
    }
    let alert_sender = lorica_notify::AlertSender::new(due_in_days.len() * 2 + 1);
    let rx = alert_sender.subscribe();
    state.alerts = Some(alert_sender);
    (state, rx)
}

/// What a sweep's sender sends at once, then, one window later, the
/// digests it owes: everything that reaches the dispatcher for this
/// sweep, in two parts.
async fn sweep_outcome(
    state: &crate::server::AppState,
    rx: &mut tokio::sync::broadcast::Receiver<lorica_notify::AlertEvent>,
) -> (
    Vec<lorica_notify::AlertEvent>,
    Vec<lorica_notify::AlertEvent>,
) {
    check_cert_expiry(state).await;
    let sender = state.alerts.as_ref().expect("the fixture alerts");
    let mut at_once = Vec::new();
    while let Ok(event) = rx.try_recv() {
        at_once.push(event);
    }
    let window = sender.digest_rate_limit().window;
    let digests = sender.ledger().due_summaries_at(Instant::now() + window);
    (at_once, digests)
}

fn cert_id(event: &lorica_notify::AlertEvent) -> &str {
    event.details.get("cert_id").expect("cert_id")
}

/// A sweep with no more certificates due than leave at once reminds
/// each one on its own, before any digest is due, the far certificate
/// not at all.
#[tokio::test]
async fn a_sweep_within_what_leaves_at_once_reminds_each_certificate_at_once() {
    let due = lorica_notify::digest::at_once_per_window(&lorica_notify::RateLimitConfig::default());
    let (state, mut rx) = sweep_fixture(&vec![5; due]).await;
    let (at_once, digests) = sweep_outcome(&state, &mut rx).await;
    let ids: std::collections::BTreeSet<&str> = at_once.iter().map(cert_id).collect();
    let expected: Vec<String> = (0..due).map(|n| format!("due-{n}")).collect();
    assert_eq!(
        ids,
        expected.iter().map(String::as_str).collect(),
        "each certificate at once"
    );
    assert_eq!(at_once.len(), due);
    assert!(digests.is_empty(), "nothing was held");
}

/// A sweep with more certificates due than one channel may send
/// reminders for in a window: exactly what leaves at once reaches the
/// dispatcher before the window passes, one digest after it counts the
/// rest, so its limiter refuses none and every certificate is either
/// reminded on its own or counted. A sweep used to send them in a
/// burst, and the dispatcher dropped every one past its budget.
#[tokio::test]
async fn a_sweep_past_the_share_counts_the_rest_in_one_digest() {
    let rate = lorica_notify::RateLimitConfig::default();
    let due = rate.max_per_window * 10;
    let (state, mut rx) = sweep_fixture(&vec![5; due]).await;
    let (at_once, digests) = sweep_outcome(&state, &mut rx).await;
    let leave_at_once = lorica_notify::digest::at_once_per_window(&rate);
    assert_eq!(at_once.len(), leave_at_once);
    assert_eq!(digests.len(), 1);
    assert_eq!(
        lorica_notify::digest::events_in(&digests[0]),
        (due - leave_at_once) as u64,
        "no certificate is lost"
    );
    assert!(at_once.iter().all(|event| cert_id(event) != "far"));
}

/// The certificates that expire soonest are reminded at once, and the
/// next soonest named first in the digest, whatever order the store
/// lists them in: the expired one first, then by days left.
#[tokio::test]
async fn a_sweep_reminds_the_soonest_expiries_first() {
    let rate = lorica_notify::RateLimitConfig::default();
    let leave_at_once = lorica_notify::digest::at_once_per_window(&rate);
    let mut days: Vec<i64> = vec![25; rate.max_per_window * 3];
    let urgent: Vec<i64> = (0..leave_at_once + 2).map(|n| n as i64 - 1).collect();
    days.extend(urgent.iter().rev());
    let (state, mut rx) = sweep_fixture(&days).await;
    let (at_once, digests) = sweep_outcome(&state, &mut rx).await;

    let id_of = |left: i64| {
        let n = days.iter().position(|d| *d == left).expect("a certificate");
        format!("due-{n}")
    };
    let sent: Vec<&str> = at_once.iter().map(cert_id).collect();
    let expected: Vec<String> = urgent[..leave_at_once].iter().map(|d| id_of(*d)).collect();
    assert_eq!(sent, expected, "the expired one, then the fewest days left");
    let named = digests[0]
        .details
        .get(lorica_notify::digest::DIGEST_CERT_IDS_DETAIL)
        .expect("cert_ids");
    let next: Vec<String> = urgent[leave_at_once..].iter().map(|d| id_of(*d)).collect();
    assert!(named.starts_with(&next.join(",")), "{named}");
}

// --- is_valid_dns_server ---
//
/// An expired certificate is said to have expired so many days ago,
/// never to expire in a negative count; the singular and the last day
/// read as words.
#[test]
fn an_expiry_reminder_says_expired_for_an_expired_certificate() {
    use super::expiry::reminder_summary;
    use super::ExpiryTier;

    let now = chrono::Utc::now();
    let hours = |n: i64| chrono::Duration::hours(n);
    let cases = [
        (
            ExpiryTier::Expired,
            now - hours(3 * 24 + 1),
            "CRITICAL: Certificate for example.com expired 3 days ago",
        ),
        (
            ExpiryTier::Expired,
            now - hours(25),
            "CRITICAL: Certificate for example.com expired 1 day ago",
        ),
        (
            ExpiryTier::Expired,
            now - hours(1),
            "CRITICAL: Certificate for example.com expired less than a day ago",
        ),
        (
            ExpiryTier::Critical,
            now + hours(1),
            "CRITICAL: Certificate for example.com expires in less than a day",
        ),
        (
            ExpiryTier::Critical,
            now + hours(2 * 24 + 1),
            "CRITICAL: Certificate for example.com expires in 2 days",
        ),
        (
            ExpiryTier::Warning,
            now + hours(20 * 24 + 1),
            "Certificate for example.com expires in 20 days",
        ),
    ];
    for (tier, not_after, expected) in cases {
        assert_eq!(
            reminder_summary("example.com", tier, not_after, now),
            expected
        );
    }
}

// The predicate guards the DNS server an operator names for the
// propagation check. It was first written for a `dig` argument, where
// a lax whitelist was a shell-injection pivot; the lookup is in
// process now, and the filter still refuses anything that is not
// written like an address or a hostname. Tests are split per intent
// so a regression pinpoints the exact bypass.

use super::dns01_manual::is_valid_dns_server;

#[test]
fn is_valid_dns_server_accepts_ipv4() {
    assert!(is_valid_dns_server("8.8.8.8"));
    assert!(is_valid_dns_server("1.1.1.1"));
    assert!(is_valid_dns_server("192.168.1.1"));
}

#[test]
fn is_valid_dns_server_accepts_ipv6_with_brackets() {
    assert!(is_valid_dns_server("[2001:4860:4860::8888]"));
    assert!(is_valid_dns_server("[::1]"));
}

#[test]
fn is_valid_dns_server_accepts_hostname() {
    assert!(is_valid_dns_server("ns1.example.com"));
    assert!(is_valid_dns_server("dns-02.cloudflare.com"));
}

#[test]
fn is_valid_dns_server_rejects_empty() {
    assert!(!is_valid_dns_server(""));
}

#[test]
fn is_valid_dns_server_rejects_too_long() {
    let too_long = "a".repeat(254);
    assert!(!is_valid_dns_server(&too_long));
}

#[test]
fn is_valid_dns_server_rejects_shell_metacharacters() {
    assert!(!is_valid_dns_server("8.8.8.8; rm -rf /"));
    assert!(!is_valid_dns_server("`whoami`"));
    assert!(!is_valid_dns_server("$(id)"));
    assert!(!is_valid_dns_server("8.8.8.8 && echo pwned"));
    assert!(!is_valid_dns_server("8.8.8.8|nc attacker 1337"));
}

#[test]
fn is_valid_dns_server_rejects_whitespace() {
    assert!(!is_valid_dns_server("8.8.8.8 "));
    assert!(!is_valid_dns_server(" 8.8.8.8"));
    assert!(!is_valid_dns_server("8.8\t8.8"));
}

#[test]
fn is_valid_dns_server_rejects_quotes_and_slashes() {
    assert!(!is_valid_dns_server("'8.8.8.8'"));
    assert!(!is_valid_dns_server("\"8.8.8.8\""));
    assert!(!is_valid_dns_server("8.8.8.8/24"));
    assert!(!is_valid_dns_server("8.8.8.8\\n"));
}

// --- txt_answer_holds (C-10) ---
//
// The propagation check's reading of a TXT answer. A missing record is
// "not yet"; a failed lookup is an error, never "not yet": `dig`
// failing to start used to read as a record that never propagated.

use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::{DnsError, NetError, NoRecords};
use hickory_resolver::proto::op::{Query, ResponseCode};
use hickory_resolver::proto::rr::rdata::TXT;
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};

use super::dns01_manual::txt_answer_holds;

const CHALLENGE_NAME: &str = "_acme-challenge.shop.example.com.";

fn txt_query() -> Query {
    Query::query(
        Name::from_ascii(CHALLENGE_NAME).expect("test setup: name"),
        RecordType::TXT,
    )
}

/// An answer holding one TXT record per entry, each made of the given
/// character-strings.
fn txt_answer(records: &[&[&str]]) -> Result<Lookup, NetError> {
    let name = Name::from_ascii(CHALLENGE_NAME).expect("test setup: name");
    let records = records.iter().map(|strings| {
        let txt =
            TXT::try_new(strings.iter().map(|s| s.as_bytes().to_vec())).expect("test setup: txt");
        Record::from_rdata(name.clone(), 60, RData::TXT(txt))
    });
    Ok(Lookup::new_with_max_ttl(txt_query(), records))
}

fn no_records(code: ResponseCode) -> Result<Lookup, NetError> {
    Err(NetError::Dns(DnsError::NoRecordsFound(NoRecords::new(
        txt_query(),
        code,
    ))))
}

#[test]
fn a_published_value_is_found_among_other_txt_records() {
    let answer = txt_answer(&[&["v=spf1 -all"], &["expected-token"]]);
    assert!(txt_answer_holds(answer, "expected-token").expect("an answer"));
}

#[test]
fn a_value_split_into_character_strings_is_read_whole() {
    let answer = txt_answer(&[&["expected-", "token"]]);
    assert!(txt_answer_holds(answer, "expected-token").expect("an answer"));
}

#[test]
fn another_value_is_not_the_published_one() {
    let answer = txt_answer(&[&["stale-token"]]);
    assert!(!txt_answer_holds(answer, "expected-token").expect("an answer"));
}

#[test]
fn no_record_yet_is_not_found_rather_than_an_error() {
    for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
        let found = txt_answer_holds(no_records(code), "expected-token");
        assert!(!found.expect("no record is an answer"), "{code:?}");
    }
}

#[test]
fn a_failed_lookup_is_an_error_not_a_missing_record() {
    for failure in [
        NetError::Timeout,
        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)),
        NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)),
    ] {
        let label = failure.to_string();
        assert!(
            txt_answer_holds(Err(failure), "expected-token").is_err(),
            "{label}"
        );
    }
}

// --- should_auto_renew ---
//
// Pure predicate extracted from the renewal loop so the filtering
// logic can be tested without spinning a background task or
// touching the network. Each test pins one of the four rules so
// a regression says exactly which branch changed.

use super::renewal::should_auto_renew;

fn renewal_cert_fixture(
    now: chrono::DateTime<chrono::Utc>,
    days_until_expiry: i64,
    is_acme: bool,
    auto_renew: bool,
    acme_method: Option<&str>,
) -> lorica_config::models::Certificate {
    lorica_config::models::Certificate {
        id: "cert-fixture".into(),
        domain: "example.com".into(),
        san_domains: vec![],
        fingerprint: "deadbeef".into(),
        cert_pem: "---CERT---".into(),
        key_pem: "---KEY---".into(),
        issuer: "Let's Encrypt".into(),
        not_before: now - chrono::Duration::days(60),
        not_after: now + chrono::Duration::days(days_until_expiry),
        is_acme,
        acme_auto_renew: auto_renew,
        created_at: now - chrono::Duration::days(60),
        acme_method: acme_method.map(String::from),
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
fn should_auto_renew_rejects_non_acme() {
    let now = chrono::Utc::now();
    let cert = renewal_cert_fixture(now, 5, false, true, None);
    assert!(!should_auto_renew(&cert, now, 30));
}

#[test]
fn should_auto_renew_rejects_opted_out() {
    let now = chrono::Utc::now();
    let cert = renewal_cert_fixture(now, 5, true, false, Some("http01"));
    assert!(!should_auto_renew(&cert, now, 30));
}

#[test]
fn should_auto_renew_rejects_dns01_manual() {
    let now = chrono::Utc::now();
    let cert = renewal_cert_fixture(now, 5, true, true, Some("dns01-manual"));
    assert!(
        !should_auto_renew(&cert, now, 30),
        "dns01-manual certs must never be auto-renewed, the operator has to confirm the TXT record"
    );
}

#[test]
fn should_auto_renew_accepts_http01_inside_window() {
    let now = chrono::Utc::now();
    let cert = renewal_cert_fixture(now, 10, true, true, Some("http01"));
    assert!(should_auto_renew(&cert, now, 30));
}

#[test]
fn should_auto_renew_accepts_dns01_cloudflare_inside_window() {
    let now = chrono::Utc::now();
    let cert = renewal_cert_fixture(now, 10, true, true, Some("dns01-cloudflare"));
    assert!(should_auto_renew(&cert, now, 30));
}

#[test]
fn should_auto_renew_accepts_exactly_at_threshold() {
    let now = chrono::Utc::now();
    // The cert expires in exactly `threshold_days + 1` hours so
    // `(not_after - now).num_days()` rounds down to `threshold`.
    let not_after = now + chrono::Duration::days(30) + chrono::Duration::hours(1);
    let cert = lorica_config::models::Certificate {
        id: "cert-edge".into(),
        domain: "edge.example.com".into(),
        san_domains: vec![],
        fingerprint: "ff".into(),
        cert_pem: "---CERT---".into(),
        key_pem: "---KEY---".into(),
        issuer: "Let's Encrypt".into(),
        not_before: now - chrono::Duration::days(60),
        not_after,
        is_acme: true,
        acme_auto_renew: true,
        created_at: now - chrono::Duration::days(60),
        acme_method: Some("http01".into()),
        acme_dns_provider_id: None,
        adcs_authority_id: None,
        adcs_template: None,
        adcs_template_oid: None,
        adcs_request_id: None,
        acme_contact_email: None,
        issuer_cert_pem: None,
    };
    assert!(
        should_auto_renew(&cert, now, 30),
        "cert at exactly the threshold must qualify (predicate is <=, not <)"
    );
}

#[test]
fn should_auto_renew_rejects_outside_window() {
    let now = chrono::Utc::now();
    let cert = renewal_cert_fixture(now, 60, true, true, Some("http01"));
    assert!(!should_auto_renew(&cert, now, 30));
}

#[test]
fn should_auto_renew_accepts_already_expired() {
    let now = chrono::Utc::now();
    // Negative remaining days must still trigger renewal : an
    // expired cert is the most urgent renewal case, not a no-op.
    let cert = renewal_cert_fixture(now, -1, true, true, Some("http01"));
    assert!(should_auto_renew(&cert, now, 30));
}

// --- is_bound (AC2) ---
//
// The renewal loop renews only route-bound certs. The pure
// predicate pins that an unbound cert is skipped regardless of its
// expiry, which is the 2026-06-16 incident root cause.

use std::collections::HashSet;

use super::renewal::is_bound;

#[test]
fn is_bound_true_when_referenced_by_a_route() {
    let bound: HashSet<String> = ["cert-a".to_string(), "cert-b".to_string()]
        .into_iter()
        .collect();
    assert!(is_bound("cert-a", &bound));
}

#[test]
fn is_bound_false_when_not_referenced() {
    let bound: HashSet<String> = ["cert-a".to_string()].into_iter().collect();
    assert!(
        !is_bound("cert-orphan", &bound),
        "an unbound cert must never be picked up by the renewal loop"
    );
}

#[test]
fn is_bound_false_for_empty_set() {
    let bound: HashSet<String> = HashSet::new();
    assert!(!is_bound("cert-a", &bound));
}

// --- retried_by_the_loop ---

use super::renewal::retried_by_the_loop;

#[test]
fn only_a_bound_auto_renewed_issued_certificate_is_retried() {
    let cert = certificate_expiring_in("cert-a", chrono::Duration::days(10));
    let bound: HashSet<String> = [cert.id.clone()].into_iter().collect();
    assert!(retried_by_the_loop(&cert, &bound));
    assert!(!retried_by_the_loop(&cert, &HashSet::new()), "unbound");
    let off = lorica_config::models::Certificate {
        acme_auto_renew: false,
        ..cert.clone()
    };
    assert!(!retried_by_the_loop(&off, &bound), "auto-renew off");
    let by_hand = lorica_config::models::Certificate {
        acme_method: Some("dns01-manual".into()),
        ..cert.clone()
    };
    assert!(!retried_by_the_loop(&by_hand, &bound), "manual DNS-01");
    let manual = lorica_config::models::Certificate {
        is_acme: false,
        ..cert
    };
    assert!(
        !retried_by_the_loop(&manual, &bound),
        "a manual certificate"
    );
}

/// A renewal tick, and the renewal task as it starts, forget the failed
/// attempt of a certificate nothing retries, here one no route or stream
/// uses, which kept its red "Renewal failed" line for good. The start
/// matters: the first tick runs a whole interval after it.
#[tokio::test]
async fn a_tick_and_the_start_forget_the_failure_of_a_certificate_nothing_retries() {
    use lorica_config::models::{CertificateRenewal, RenewalOutcome};
    for at_start in [false, true] {
        let (state, _, _) = crate::tests::test_state().await;
        let cert = certificate_expiring_in("unbound", chrono::Duration::days(365));
        {
            let store = state.store.lock().await;
            store.create_certificate(&cert).expect("test setup: stored");
            store
                .record_certificate_renewal(&CertificateRenewal {
                    certificate_id: cert.id.clone(),
                    attempted_at: chrono::Utc::now(),
                    outcome: RenewalOutcome::Failed,
                    error_class: Some("order".into()),
                })
                .expect("test setup: recorded");
        }
        if at_start {
            super::renewal::forget_failures_not_retried_at_start(&state).await;
        } else {
            super::renewal_tick(&state, 30).await;
        }
        let kept = state
            .store
            .lock()
            .await
            .get_certificate_renewal(&cert.id)
            .expect("read");
        assert_eq!(kept, None, "at start: {at_start}");
    }
}

// --- cooldown_from_error (AC3) ---
//
// Classifies a Let's Encrypt rate-limit error and extracts the
// retry-after instant so the loop stops re-attempting before the
// quota window reopens. Non-rate-limit errors return None.

use super::renewal::cooldown_from_error;

#[test]
fn cooldown_from_error_parses_real_rate_limit_message() {
    let now = chrono::Utc::now();
    let msg = "too many certificates (5) already issued for this exact set of identifiers \
               in the last 168h0m0s, retry after 2026-06-11 06:19:40 UTC: see \
               https://letsencrypt.org/docs/rate-limits/ \
               (urn:ietf:params:acme:error:rateLimited)";
    let cooldown = cooldown_from_error(msg, now).expect("rate-limit error must yield a cooldown");
    let expected = chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(
        chrono::NaiveDateTime::parse_from_str("2026-06-11 06:19:40", "%Y-%m-%d %H:%M:%S")
            .expect("test stamp parses"),
        chrono::Utc,
    );
    assert_eq!(cooldown, expected);
}

#[test]
fn cooldown_from_error_falls_back_to_24h_without_stamp() {
    let now = chrono::Utc::now();
    // Rate-limit URN present but no parseable retry-after stamp.
    let msg = "rateLimited: too many certificates already issued";
    let cooldown = cooldown_from_error(msg, now).expect("rate-limit error must yield a cooldown");
    assert_eq!(cooldown, now + chrono::Duration::hours(24));
}

#[test]
fn cooldown_from_error_returns_none_for_non_rate_limit_error() {
    let now = chrono::Utc::now();
    let msg = "certificate poll failed: connection reset by peer";
    assert!(
        cooldown_from_error(msg, now).is_none(),
        "a non-rate-limit error must not record a cooldown"
    );
}

#[test]
fn cooldown_from_error_clamps_far_future_stamp_to_seven_days() {
    let now = chrono::Utc::now();
    // A hostile or buggy ACME endpoint returns a retry-after years out;
    // the cooldown must be clamped to the 7 day quota window so it
    // cannot suspend auto-renewal long enough to let the cert expire.
    let msg = "too many certificates, retry after 2099-01-01 00:00:00 UTC: \
               (urn:ietf:params:acme:error:rateLimited)";
    let cooldown = cooldown_from_error(msg, now).expect("rate-limit error must yield a cooldown");
    assert_eq!(cooldown, now + chrono::Duration::days(7));
}

#[test]
fn cooldown_from_error_falls_back_when_stamp_is_garbage() {
    let now = chrono::Utc::now();
    // `retry after` is present but the stamp does not parse; the safe
    // 24h default applies rather than silently dropping the cooldown.
    let msg = "rateLimited: too many certificates, retry after soon: see docs";
    let cooldown = cooldown_from_error(msg, now).expect("rate-limit error must yield a cooldown");
    assert_eq!(cooldown, now + chrono::Duration::hours(24));
}

// --- in_cooldown (AC3) ---
//
// The loop skips a cert whose cooldown is still in the future. The
// pure predicate pins future -> skip, past -> attempt, absent ->
// attempt, the integrated rate-limit-respect behavior the loop relies
// on (the loop sweeps expired entries before calling this).

use std::collections::HashMap;

use super::renewal::in_cooldown;

#[test]
fn in_cooldown_true_for_future_entry() {
    let now = chrono::Utc::now();
    let mut map: HashMap<String, chrono::DateTime<chrono::Utc>> = HashMap::new();
    map.insert("cert-a".into(), now + chrono::Duration::hours(1));
    assert!(in_cooldown(&map, "cert-a", now));
}

#[test]
fn in_cooldown_false_for_expired_entry() {
    let now = chrono::Utc::now();
    let mut map: HashMap<String, chrono::DateTime<chrono::Utc>> = HashMap::new();
    map.insert("cert-a".into(), now - chrono::Duration::hours(1));
    assert!(
        !in_cooldown(&map, "cert-a", now),
        "an expired cooldown must not suppress a renewal attempt"
    );
}

#[test]
fn in_cooldown_false_when_absent() {
    let now = chrono::Utc::now();
    let map: HashMap<String, chrono::DateTime<chrono::Utc>> = HashMap::new();
    assert!(!in_cooldown(&map, "cert-a", now));
}

// --- superseded_orphans (AC4) ---
//
// Selects ACME certs that are both unbound and superseded by a
// newer sibling for the same identifier set. Unique unbound certs
// and the newest of a duplicate group are kept.

use super::superseded_orphans;

fn orphan_cert_fixture(
    id: &str,
    domain: &str,
    sans: &[&str],
    not_after_days: i64,
) -> lorica_config::models::Certificate {
    let now = chrono::Utc::now();
    lorica_config::models::Certificate {
        id: id.into(),
        domain: domain.into(),
        san_domains: sans.iter().map(|s| (*s).to_string()).collect(),
        fingerprint: "fp".into(),
        cert_pem: "---CERT---".into(),
        key_pem: "---KEY---".into(),
        issuer: "Let's Encrypt".into(),
        not_before: now - chrono::Duration::days(1),
        not_after: now + chrono::Duration::days(not_after_days),
        is_acme: true,
        acme_auto_renew: true,
        created_at: now - chrono::Duration::days(1),
        acme_method: Some("http01".into()),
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
fn superseded_orphans_purges_older_unbound_duplicate() {
    // Two unbound certs for the same identity ; only the strictly
    // older one is superseded and must be purged.
    let old = orphan_cert_fixture("cert-old", "mail.example.com", &["mail.example.com"], 10);
    let new = orphan_cert_fixture("cert-new", "mail.example.com", &["mail.example.com"], 80);
    let bound: HashSet<String> = HashSet::new();

    let purge = superseded_orphans(&[old, new], &bound);
    assert_eq!(purge, vec!["cert-old".to_string()]);
}

#[test]
fn superseded_orphans_keeps_bound_cert_even_if_superseded() {
    // The older cert is bound to a route, so it must be kept even
    // though a newer sibling exists.
    let old = orphan_cert_fixture("cert-old", "mail.example.com", &["mail.example.com"], 10);
    let new = orphan_cert_fixture("cert-new", "mail.example.com", &["mail.example.com"], 80);
    let bound: HashSet<String> = ["cert-old".to_string()].into_iter().collect();

    let purge = superseded_orphans(&[old, new], &bound);
    assert!(
        purge.is_empty(),
        "a route-bound cert must never be purged, even when superseded"
    );
}

#[test]
fn superseded_orphans_keeps_unique_unbound_cert() {
    // A lone unbound cert has no newer sibling, so an operator may
    // still bind it ; it must be kept.
    let lone = orphan_cert_fixture("cert-lone", "solo.example.com", &["solo.example.com"], 10);
    let bound: HashSet<String> = HashSet::new();

    let purge = superseded_orphans(&[lone], &bound);
    assert!(purge.is_empty());
}

#[test]
fn superseded_orphans_keeps_newest_of_duplicate_group() {
    // Nothing supersedes the newest cert, so it is not an orphan.
    let old = orphan_cert_fixture("cert-old", "mail.example.com", &["mail.example.com"], 10);
    let new = orphan_cert_fixture("cert-new", "mail.example.com", &["mail.example.com"], 80);
    let bound: HashSet<String> = HashSet::new();

    let purge = superseded_orphans(&[old, new], &bound);
    assert!(!purge.contains(&"cert-new".to_string()));
}

#[test]
fn superseded_orphans_matches_identity_ignoring_san_order() {
    // Same identifier set in a different SAN order must still match,
    // so the older dup is purged.
    let old = orphan_cert_fixture(
        "cert-old",
        "example.com",
        &["www.example.com", "example.com"],
        10,
    );
    let new = orphan_cert_fixture(
        "cert-new",
        "example.com",
        &["example.com", "www.example.com"],
        80,
    );
    let bound: HashSet<String> = HashSet::new();

    let purge = superseded_orphans(&[old, new], &bound);
    assert_eq!(purge, vec!["cert-old".to_string()]);
}

#[test]
fn superseded_orphans_matches_when_primary_absent_from_san_list() {
    // An ACME cert lists the primary inside its SAN set; an uploaded
    // twin omits the primary from its SANs. Both cover the same names,
    // so the union-based identity must match and the older one purge.
    let acme = orphan_cert_fixture(
        "cert-acme",
        "mail.example.com",
        &["mail.example.com", "autodiscover.example.com"],
        10,
    );
    let uploaded = orphan_cert_fixture(
        "cert-uploaded",
        "mail.example.com",
        &["autodiscover.example.com"],
        80,
    );
    let bound: HashSet<String> = HashSet::new();

    let purge = superseded_orphans(&[acme, uploaded], &bound);
    assert_eq!(purge, vec!["cert-acme".to_string()]);
}

#[test]
fn superseded_orphans_keeps_both_on_not_after_tie() {
    // Two unbound certs for the same identity with the EXACT same
    // not_after supersede neither (strict comparison), so both stay.
    let mut a = orphan_cert_fixture("cert-a", "mail.example.com", &["mail.example.com"], 30);
    let mut b = orphan_cert_fixture("cert-b", "mail.example.com", &["mail.example.com"], 30);
    // The fixtures capture `now` independently, so force an exact tie.
    let shared = chrono::Utc::now() + chrono::Duration::days(30);
    a.not_after = shared;
    b.not_after = shared;
    let bound: HashSet<String> = HashSet::new();

    let purge = superseded_orphans(&[a, b], &bound);
    assert!(
        purge.is_empty(),
        "certs tied on not_after supersede neither, so both are kept"
    );
}

/// Story 9.5 AC #5 drift gate: DNS-01 stays a control-plane-only
/// affair.
///
/// AC #5 says DNS-01 is unchanged by clustering: the control plane
/// holds the DNS provider account and completes the challenge itself,
/// and no follower is involved. That is a claim about what the DNS-01
/// path is allowed to touch, so it is checked as one. The day someone
/// fans a TXT record out to the fleet the way HTTP-01 fans out its
/// token, this fails and the AC gets revisited deliberately.
///
/// A source scan rather than a behavioural test on purpose: the
/// property is "these modules never reach the cluster", and the only
/// way to assert that behaviourally would be to stand up a control
/// plane and prove a negative about traffic it did not send.
#[test]
fn the_dns01_path_never_reaches_the_cluster() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/acme");
    for file in ["dns01.rs", "dns01_manual.rs"] {
        let src = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|e| panic!("test setup: {file} reads: {e}"));
        for (index, line) in src.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for forbidden in [
                "ClusterRuntime",
                "publish_challenge",
                "retract_challenge",
                "FleetHttp01Solver",
                "challenge_recipients",
            ] {
                assert!(
                    !code.contains(forbidden),
                    "{file}:{}: DNS-01 must not reach the cluster (Story 9.5 AC #5): found \
                     `{forbidden}`. The control plane owns the DNS provider account and \
                     completes the challenge itself; if that is changing, AC #5 changes too",
                    index + 1
                );
            }
        }
    }
}

// --- Issued certificate rows (L2) and inline DNS credentials (M2) ---

/// An issued row states what the leaf states. The validity used to be
/// invented as now + 90 days, and the expiry alerts and the renewal
/// window ran on it.
#[test]
fn an_issued_row_carries_the_leaf_metadata() {
    let mut params = rcgen::CertificateParams::new(vec!["shop.example.com".to_string()])
        .expect("test setup: params");
    params.not_after = rcgen::date_time_ymd(2031, 1, 2);
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
    let pem = params.self_signed(&key).expect("test setup: cert").pem();

    let row = super::issued_certificate(
        "c1".into(),
        &["shop.example.com".to_string()],
        pem,
        key.serialize_pem(),
        "http01",
        None,
        true,
    );
    assert_eq!(row.not_after.format("%Y-%m-%d").to_string(), "2031-01-02");
    assert!(!row.fingerprint.starts_with("acme:"), "{}", row.fingerprint);
    assert_ne!(row.issuer, "Let's Encrypt");
    assert_eq!(row.san_domains, vec!["shop.example.com".to_string()]);
    assert!(row.is_acme && row.acme_auto_renew);
}

/// A renewal keeps the operator's auto-renew setting and the row's
/// creation time; a first issuance stores what the issuance path asks.
/// A manual Renew used to store `true` over an opt-out (C-1).
#[test]
fn a_renewal_keeps_the_stored_auto_renew_setting() {
    let store = lorica_config::ConfigStore::open_in_memory().expect("test setup: store");
    let now = chrono::Utc::now();
    for stored_flag in [false, true] {
        let mut row = renewal_cert_fixture(now, 5, true, stored_flag, Some("http01"));
        row.id = format!("cert-{stored_flag}");
        store.create_certificate(&row).expect("test setup: row");

        let mut renewed = renewal_cert_fixture(now, 90, true, true, Some("http01"));
        renewed.id = row.id.clone();
        renewed.created_at = now;
        super::store_issued_certificate(&store, &mut renewed, true).expect("renewal stored");

        let stored = store.get_certificate(&row.id).expect("read").expect("row");
        assert_eq!(stored.acme_auto_renew, stored_flag, "the setting is kept");
        assert_eq!(
            renewed.acme_auto_renew, stored_flag,
            "the export sees it too"
        );
        assert_eq!(stored.created_at, row.created_at);
        assert_eq!(
            stored.not_after, renewed.not_after,
            "the new leaf is stored"
        );
    }

    let mut issued = renewal_cert_fixture(now, 90, true, true, Some("http01"));
    issued.id = "cert-new".into();
    super::store_issued_certificate(&store, &mut issued, false).expect("issuance stored");
    let stored = store
        .get_certificate("cert-new")
        .expect("read")
        .expect("row");
    assert!(stored.acme_auto_renew, "a first issuance keeps its default");

    let mut gone = renewal_cert_fixture(now, 90, true, true, Some("http01"));
    gone.id = "cert-gone".into();
    let refused = super::store_issued_certificate(&store, &mut gone, true);
    assert!(
        matches!(refused, Err(crate::error::ApiError::NotFound(_))),
        "{refused:?}"
    );
}

/// Both renewal paths order from the directory the certificate came
/// from, read off its issuer the one way. The loop and the manual path
/// used to carry two copies of the predicate that had drifted (C-6).
#[test]
fn a_renewal_orders_from_the_directory_the_certificate_came_from() {
    let now = chrono::Utc::now();
    let mut cert = renewal_cert_fixture(now, 5, true, true, Some("http01"));
    for (issuer, staging) in [
        (
            "CN=(STAGING) Pretend Pear X1,O=(STAGING) Internet Security Research Group",
            true,
        ),
        ("CN=(staging) Private CA", true),
        ("CN=R11,O=Let's Encrypt,C=US", false),
    ] {
        cert.issuer = issuer.into();
        let config = super::renewal::renewal_acme_config(&cert);
        assert_eq!(config.staging, staging, "{issuer}");
        assert_eq!(config.contact_email, None, "{issuer}");
    }
}

/// The dashboard's renewal form starts its staging checkbox from the
/// certificate's issuer, in TypeScript, where [`renewal_acme_config`]
/// cannot be asked. So the two share a vector set: this test renders
/// what the API reads off each issuer into `acme-staging.generated.ts`
/// and compares the committed bytes, and the dashboard's Vitest suite
/// replays every vector against its predicate. The issuers include the
/// non-ASCII letters a Unicode case fold turns into `S` or `I`, which
/// the API's ASCII fold does not.
///
/// Nothing writes the file: a generator someone has to remember to rerun
/// is a delayed transcription, not a guard.
///
/// [`renewal_acme_config`]: super::renewal::renewal_acme_config
#[test]
fn the_dashboard_staging_vectors_are_what_a_renewal_reads() {
    const GENERATED: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../lorica-dashboard/frontend/src/components/certificates/acme-staging.generated.ts"
    ));
    const HEADER: &str = "\
/**
 * Certificate issuers, each with whether the API reads it as the ACME
 * staging directory's, which a renewal of the certificate orders from.
 *
 * Rendered by `the_dashboard_staging_vectors_are_what_a_renewal_reads`
 * in `lorica-api/src/acme/tests.rs` from `renewal_acme_config` and
 * compared byte for byte on every `cargo test` run. Nothing writes it
 * automatically: when that test goes red, replace this file with the one
 * it prints. `acme-staging.test.ts` replays every vector against
 * `isStagingIssuer`.
 */
export const ACME_STAGING_ISSUER_VECTORS: readonly (readonly [string, boolean])[] = [
";
    let mut cert = renewal_cert_fixture(chrono::Utc::now(), 5, true, true, Some("http01"));
    let mut expected = HEADER.to_string();
    for issuer in [
        "CN=(STAGING) Pretend Pear X1,O=(STAGING) Internet Security Research Group",
        "CN=(staging) Private CA",
        "CN=Staging Root",
        "CN=R11,O=Let's Encrypt,C=US",
        "CN=(\u{17f}taging) Long S",
        "CN=(STAG\u{131}NG) Dotless I",
        "",
    ] {
        cert.issuer = issuer.into();
        let staging = super::renewal::renewal_acme_config(&cert).staging;
        let literal = serde_json::to_string(issuer).expect("a string serialises");
        expected.push_str(&format!("  [{literal}, {staging}],\n"));
    }
    expected.push_str("];\n");
    let committed = GENERATED.replace("\r\n", "\n");
    assert!(
        committed == expected,
        "\nacme-staging.generated.ts is not what a renewal reads off each issuer.\n\
         Replace its content with exactly:\n\n{expected}"
    );
}

/// An issuance stores its contact, a renewal orders with it,
/// and storing the renewed leaf keeps it: an order that carried none
/// does not erase it, one that carried another replaces it.
#[test]
fn a_renewal_orders_with_and_keeps_the_stored_acme_contact() {
    let store = lorica_config::ConfigStore::open_in_memory().expect("test setup: store");
    let now = chrono::Utc::now();
    let mut row = renewal_cert_fixture(now, 5, true, true, Some("http01"));
    row.acme_contact_email = Some("admin@example.com".into());
    super::store_issued_certificate(&store, &mut row, false).expect("issuance stored");
    let issued = store.get_certificate(&row.id).expect("read").expect("row");
    assert_eq!(
        issued.acme_contact_email.as_deref(),
        Some("admin@example.com"),
        "an issuance stores its contact"
    );

    let config = super::renewal::renewal_acme_config(&row);
    assert_eq!(config.contact_email.as_deref(), Some("admin@example.com"));

    let mut renewed = renewal_cert_fixture(now, 90, true, true, Some("http01"));
    renewed.id = row.id.clone();
    super::store_issued_certificate(&store, &mut renewed, true).expect("renewal stored");
    let stored = store.get_certificate(&row.id).expect("read").expect("row");
    assert_eq!(
        stored.acme_contact_email.as_deref(),
        Some("admin@example.com"),
        "an order without a contact keeps the stored one"
    );
    assert_eq!(renewed.acme_contact_email, stored.acme_contact_email);

    let mut renewed = renewal_cert_fixture(now, 90, true, true, Some("http01"));
    renewed.id = row.id.clone();
    renewed.acme_contact_email = Some("ops@example.com".into());
    super::store_issued_certificate(&store, &mut renewed, true).expect("renewal stored");
    let stored = store.get_certificate(&row.id).expect("read").expect("row");
    assert_eq!(
        stored.acme_contact_email.as_deref(),
        Some("ops@example.com")
    );
}

/// The contact an issuance orders with is one address or none, the
/// value a `mailto:` contact reads back as.
#[test]
fn an_acme_contact_is_one_address_or_none() {
    for (raw, kept) in [
        (None, None),
        (Some(""), None),
        (Some("   "), None),
        (Some(" admin@example.com "), Some("admin@example.com")),
        (
            Some("first.last+tag@sub.example.org"),
            Some("first.last+tag@sub.example.org"),
        ),
    ] {
        assert_eq!(
            super::acme_contact(raw, "contact_email")
                .expect("accepted")
                .as_deref(),
            kept,
            "{raw:?}"
        );
    }
    for raw in [
        "admin",
        "@example.com",
        "admin@",
        "admin@example",
        "admin@.com",
        "admin@example.",
        "admin@a@example.com",
        "admin @example.com",
        "admin@example.com,other@example.com",
        "admin@example.com?subject=x",
        "admin@example.com\nBcc:x@example.com",
    ] {
        let refused = super::acme_contact(Some(raw), "contact_email");
        assert!(
            matches!(&refused, Err(crate::error::ApiError::BadRequest(m)) if m.contains("contact_email")),
            "{raw:?}: {refused:?}"
        );
    }
}

/// The cap is on the address as stored, so the padding a contact is
/// trimmed of does not count against it.
#[test]
fn an_acme_contact_is_at_most_the_rfc_5321_path_length() {
    let domain = "@example.com";
    let longest = format!(
        "{}{domain}",
        "a".repeat(super::ACME_CONTACT_MAX_LEN - domain.len())
    );
    assert_eq!(
        super::acme_contact(Some(&format!("  {longest}  ")), "contact_email")
            .expect("the longest address")
            .as_deref(),
        Some(longest.as_str())
    );
    let refused = super::acme_contact(Some(&format!("a{longest}")), "contact_email");
    assert!(
        matches!(&refused, Err(crate::error::ApiError::BadRequest(m))
            if m.contains(&super::ACME_CONTACT_MAX_LEN.to_string())),
        "{refused:?}"
    );
}

/// Inline DNS-01 credentials become a provider renewal can use: the
/// certificate that names it plans a DNS-01 renewal instead of failing
/// for want of a provider while its badge said it would renew.
#[test]
fn inline_credentials_are_saved_as_a_provider_renewal_can_use() {
    let dns = lorica_acme::DnsChallengeConfig {
        provider: "cloudflare".into(),
        zone_id: "zone".into(),
        api_token: "token".into(),
        api_secret: None,
        ovh_endpoint: None,
        ovh_consumer_key: None,
    };
    let provider =
        super::dns01::inline_dns_provider(&dns, "shop.example.com").expect("provider row");
    assert_eq!(provider.provider_type, "cloudflare");
    assert!(provider.name.contains("shop.example.com"));

    let mut cert = super::issued_certificate(
        "c1".into(),
        &["shop.example.com".to_string()],
        String::new(),
        String::new(),
        "dns01-cloudflare",
        Some(provider.id.clone()),
        true,
    );
    cert.acme_dns_provider_id = Some(provider.id.clone());
    let plan = super::renewal::plan_renewal(&cert, Some(&provider)).expect("renewable");
    assert!(matches!(plan, super::renewal::RenewalPlan::Dns01 { .. }));
}

/// An ACME failure is a 502 `acme_failed` that carries the CA's words
/// and the failing step, not a masked "internal error" (B7). The two
/// failures that are this process's own stay internal.
#[test]
fn acme_failures_reach_the_operator_with_the_ca_detail() {
    use axum::response::IntoResponse;
    let refused: crate::error::ApiError = lorica_acme::AcmeError::Order(
        "urn:ietf:params:acme:error:rateLimited: too many certificates".into(),
    )
    .into();
    let crate::error::ApiError::Coded {
        status,
        code,
        message,
        step,
    } = &refused
    else {
        panic!("expected a coded error, got {refused:?}");
    };
    assert_eq!(*status, axum::http::StatusCode::BAD_GATEWAY);
    assert_eq!(*code, crate::error::ACME_FAILED);
    assert!(message.contains("rateLimited"));
    assert_eq!(step.as_deref(), Some("order"));

    let own: crate::error::ApiError = lorica_acme::AcmeError::Csr("bad key".into()).into();
    assert_eq!(
        own.into_response().status(),
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    );
}
