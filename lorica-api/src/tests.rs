use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tokio::sync::Mutex;
use tower::ServiceExt;

use crate::auth::{ensure_admin_user, hash_password, verify_password};
use crate::logs::LogBuffer;
use crate::middleware::auth::{SessionStore, SESSION_COOKIE_NAME};
use crate::middleware::rate_limit::RateLimiter;
use crate::server::{build_router, AppState, Mode};
use crate::system::SystemCache;
use crate::workers::WorkerMetrics;

// Real PEM fixtures shared with `lorica-tls`. Since v1.5.3 every
// cert-storing endpoint validates `cert_pem`/`key_pem` with the same
// loader the worker uses (`lorica_tls::validate_certificate_bundle`),
// so dummy `BEGIN CERTIFICATE\ntest\nEND CERTIFICATE` strings are now
// rejected at the boundary. We point at the existing fixtures rather
// than duplicate them : keypair A (RSA) and keypair B (EC SEC1) give
// us two SPKI-valid bundles, which is enough to also exercise the
// PUT path that swaps both fields atomically and expects the
// fingerprint to change.
pub(crate) const TEST_CERT_RSA_PEM: &str = include_str!("../../lorica-tls/tests/test-cert-rsa.pem");
pub(crate) const TEST_KEY_RSA_PEM: &str =
    include_str!("../../lorica-tls/tests/test-key-rsa-pkcs1.pem");
const TEST_CERT_EC_PEM: &str = include_str!("../../lorica-tls/tests/test-cert.pem");
const TEST_KEY_EC_PEM: &str = include_str!("../../lorica-tls/tests/test-key.pem");

pub(crate) async fn test_state() -> (AppState, SessionStore, RateLimiter) {
    let store = lorica_config::ConfigStore::open_in_memory().expect("test setup");
    let store = Arc::new(Mutex::new(store));
    let state = AppState {
        store: Arc::clone(&store),
        log_buffer: Arc::new(LogBuffer::new(1000)),
        system_cache: Arc::new(Mutex::new(SystemCache::new())),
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
        mode: Mode::Test,
        waf_event_buffer: None,
        waf_engine: None,
        waf_rule_count: None,
        acme_challenge_store: None,
        pending_dns_challenges: std::sync::Arc::new(dashmap::DashMap::new()),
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
        alerts: None,
        adcs: crate::adcs::AdcsRuntime::new(),
        stream_plane: crate::stream_budget::StreamPlaneState::unbound_at_packaged_limit(),
        traffic_history: Default::default(),
    };
    let session_store = SessionStore::new(store).await;
    let rate_limiter = RateLimiter::new();
    (state, session_store, rate_limiter)
}

fn app(state: AppState, session_store: SessionStore, rate_limiter: RateLimiter) -> axum::Router {
    build_router(state, session_store, rate_limiter)
}

/// Helper to extract Set-Cookie header value.
fn extract_session_cookie(response: &http::Response<Body>) -> Option<String> {
    let cookie = response
        .headers()
        .get(http::header::SET_COOKIE)?
        .to_str()
        .ok()?;
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(value) = part
            .strip_prefix(SESSION_COOKIE_NAME)
            .and_then(|rest| rest.strip_prefix('='))
        {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// The first-run admin, with the forced password change already made,
/// as an operator leaves the account after the first sign-in. Returns
/// its password.
///
/// A first-run session may do nothing but change its password (the
/// authorize layer's `password_change_admits`), and the tests that use
/// this exercise everything else. The tests of the first-run path call
/// `ensure_admin_user` themselves.
pub(crate) fn bootstrap_admin(store: &lorica_config::ConfigStore) -> String {
    let password = ensure_admin_user(store)
        .expect("test setup: admin bootstrap")
        .expect("test setup: a fresh store has no admin yet");
    let mut admin = store
        .get_user_by_username("admin")
        .expect("test setup: admin read")
        .expect("test setup: admin exists");
    admin.must_change_password = false;
    store.update_user(&admin).expect("test setup: admin update");
    password
}

/// Helper: create admin user and login, returning session cookie string.
pub(crate) async fn setup_admin_and_login(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
) -> String {
    let password = {
        let store = state.store.lock().await;
        bootstrap_admin(&store)
    };

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "username": "admin",
        "password": password
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let session_id = extract_session_cookie(&response).expect("test setup");
    format!("{SESSION_COOKIE_NAME}={session_id}")
}

// ---- Auth Tests ----

#[tokio::test]
async fn test_login_success() {
    let (state, session_store, rate_limiter) = test_state().await;

    let password = {
        let store = state.store.lock().await;
        ensure_admin_user(&store)
            .expect("test setup")
            .expect("test setup")
    };

    let router = app(state, session_store, rate_limiter);

    let body = serde_json::json!({
        "username": "admin",
        "password": password
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(http::header::SET_COOKIE));

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert!(json["data"]["must_change_password"]
        .as_bool()
        .expect("test setup"));
}

#[tokio::test]
async fn test_login_invalid_credentials() {
    let (state, session_store, rate_limiter) = test_state().await;

    {
        let store = state.store.lock().await;
        ensure_admin_user(&store).expect("test setup");
    }

    let router = app(state, session_store, rate_limiter);

    let body = serde_json::json!({
        "username": "admin",
        "password": "wrongpassword"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["error"]["code"], "unauthorized");
}

/// A login from the TCP peer `peer`, carrying `X-Forwarded-For: xff`.
fn login_from(peer: &str, xff: &str, password: &str) -> Request<Body> {
    let body = serde_json::json!({ "username": "admin", "password": password });
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .header("X-Forwarded-For", xff)
        .body(Body::from(body.to_string()))
        .expect("test setup");
    let peer: std::net::SocketAddr = format!("{peer}:40000").parse().expect("test setup");
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    request
}

/// Create the admin account and trust the loopback proxies, as behind the
/// self-proxied dashboard. Returns the admin's password.
async fn behind_a_loopback_proxy(state: &AppState) -> String {
    let store = state.store.lock().await;
    let password = ensure_admin_user(&store)
        .expect("test setup")
        .expect("test setup");
    let mut settings = store.get_global_settings().expect("test setup");
    settings.trusted_proxies = vec!["127.0.0.0/8".to_string()];
    store.update_global_settings(&settings).expect("test setup");
    password
}

/// Issue #82: the audit row of a login names the client behind the
/// self-proxied dashboard, and the TCP peer for whoever is no trusted
/// proxy, whatever the header claims.
#[tokio::test]
async fn a_login_is_audited_under_the_client_a_trusted_proxy_names() {
    for (peer, xff, audited) in [
        ("127.0.0.1", "203.0.113.7", "203.0.113.7"),
        ("127.0.0.1", "192.0.2.66, 203.0.113.7", "203.0.113.7"),
        ("127.0.0.1", "unknown", "127.0.0.1"),
        ("198.51.100.9", "203.0.113.7", "198.51.100.9"),
    ] {
        let (mut state, session_store, rate_limiter) = test_state().await;
        let password = behind_a_loopback_proxy(&state).await;
        let dir = tempfile::tempdir().expect("test setup");
        let log_store = Arc::new(crate::log_store::LogStore::open(dir.path()).expect("test setup"));
        state.log_store = Some(Arc::clone(&log_store));

        let response = app(state, session_store, rate_limiter)
            .oneshot(login_from(peer, xff, &password))
            .await
            .expect("test setup");
        assert_eq!(response.status(), StatusCode::OK);

        log_store.flush_audit().await.expect("test setup");
        let (rows, _) = log_store
            .query_audit(&crate::audit::AuditQuery {
                operator: None,
                action_prefix: Some("auth.login".to_string()),
                from: None,
                to: None,
                limit: 10,
                before_id: None,
                node_id: None,
            })
            .expect("test setup");
        assert_eq!(rows[0].ip, audited, "peer {peer}, X-Forwarded-For {xff}");
    }
}

/// Issue #82: operators behind the same proxy do not spend each other's
/// login attempts, and a direct client gains none by varying the header.
#[tokio::test]
async fn login_attempts_are_counted_per_client_behind_a_trusted_proxy() {
    let (state, session_store, rate_limiter) = test_state().await;
    behind_a_loopback_proxy(&state).await;
    let router = app(state, session_store, rate_limiter);
    let attempt = |peer: &'static str, xff: String| {
        let router = router.clone();
        async move {
            let request = login_from(peer, &xff, "wrongpassword");
            router.oneshot(request).await.expect("test setup").status()
        }
    };

    for _ in 0..crate::middleware::rate_limit::LOGIN_MAX {
        let status = attempt("127.0.0.1", "203.0.113.7".into()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let status = attempt("127.0.0.1", "203.0.113.7".into()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let status = attempt("127.0.0.1", "203.0.113.8".into()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    for host in 1..=crate::middleware::rate_limit::LOGIN_MAX {
        attempt("198.51.100.9", format!("203.0.113.{}", 100 + host)).await;
    }
    let status = attempt("198.51.100.9", "203.0.113.200".into()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn test_unauthenticated_request_returns_401() {
    let (state, session_store, rate_limiter) = test_state().await;
    let router = app(state, session_store, rate_limiter);

    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/routes")
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_change_password() {
    let (state, session_store, rate_limiter) = test_state().await;
    let _cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let known_password = "test_password_123";
    {
        let store = state.store.lock().await;
        let mut user = store
            .get_user_by_username("admin")
            .expect("test setup")
            .expect("test setup");
        user.password_hash = hash_password(known_password).expect("test setup");
        store.update_user(&user).expect("test setup");
    }

    // Login again with known password
    let router2 = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let login_body = serde_json::json!({
        "username": "admin",
        "password": known_password
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&login_body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router2.oneshot(req).await.expect("test setup");
    let cookie2 = format!(
        "{SESSION_COOKIE_NAME}={}",
        extract_session_cookie(&response).expect("test setup")
    );

    // Change password
    let router3 = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "current_password": known_password,
        "new_password": "New_secure_password_456"
    });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/auth/password")
        .header("Content-Type", "application/json")
        .header("Cookie", cookie2)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router3.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_change_password_rotates_session_cookie() {
    // Password change must rotate the session cookie (v1.5.0 A.5).
    // The old cookie becomes invalid immediately ; the response
    // carries a new Set-Cookie that the browser picks up. A
    // stolen-cookie attacker holding the old value gets a 401 on
    // the next call.
    let (state, session_store, rate_limiter) = test_state().await;
    let _cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let known_password = "test_password_123";
    {
        let store = state.store.lock().await;
        let mut user = store
            .get_user_by_username("admin")
            .expect("test setup")
            .expect("test setup");
        user.password_hash = hash_password(known_password).expect("test setup");
        store.update_user(&user).expect("test setup");
    }

    // Login, capture cookie_A.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let login_body = serde_json::json!({
        "username": "admin",
        "password": known_password,
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&login_body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    let cookie_a_value = extract_session_cookie(&response).expect("test setup");
    let cookie_a = format!("{SESSION_COOKIE_NAME}={cookie_a_value}");

    // Change password - the response carries a fresh Set-Cookie
    // whose session id differs from cookie_A.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "current_password": known_password,
        "new_password": "New_secure_password_456",
    });
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/auth/password")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie_a)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let cookie_b_value = extract_session_cookie(&response)
        .expect("password change response must carry a Set-Cookie for the new session");
    let cookie_b = format!("{SESSION_COOKIE_NAME}={cookie_b_value}");
    assert_ne!(
        cookie_a_value, cookie_b_value,
        "new session id must differ from old"
    );

    // cookie_A must now be rejected by any protected endpoint.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .header("Cookie", &cookie_a)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "old session cookie must no longer authenticate after password rotation"
    );

    // cookie_B authenticates normally.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .header("Cookie", &cookie_b)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_rate_limiting() {
    let (state, session_store, rate_limiter) = test_state().await;

    {
        let store = state.store.lock().await;
        ensure_admin_user(&store).expect("test setup");
    }

    let body = serde_json::json!({
        "username": "admin",
        "password": "wrongpassword"
    });

    // Make 6 requests (limit is 5/min)
    for i in 0..6 {
        let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("Content-Type", "application/json")
            .body(Body::from(
                serde_json::to_string(&body).expect("test setup"),
            ))
            .expect("test setup");

        let response = router.oneshot(req).await.expect("test setup");
        if i < 5 {
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }
}

/// Behind a tunnel or a proxy every operator has the listener's one
/// address: wrong passwords on one name leave the others' login open.
#[tokio::test]
async fn wrong_passwords_on_one_username_leave_another_ones_login_open() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin_password = {
        let store = state.store.lock().await;
        ensure_admin_user(&store)
            .expect("test setup")
            .expect("test setup")
    };
    let login = |username: &str, password: &str| {
        let body = serde_json::json!({ "username": username, "password": password });
        send(
            &state,
            &session_store,
            &rate_limiter,
            "POST",
            "/api/v1/auth/login",
            "",
            Some(body),
        )
    };
    for _ in 0..crate::middleware::rate_limit::LOGIN_MAX {
        let refused = login("mallory", "wrong").await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    }
    let held = login("mallory", "wrong").await;
    assert_eq!(held.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(held.headers().contains_key("retry-after"));
    assert_eq!(
        login("admin", &admin_password).await.status(),
        StatusCode::OK
    );
}

/// A named bucket belongs to the account, not to the address every
/// operator shares.
#[tokio::test]
async fn one_operators_budget_is_not_anothers() {
    let (state, session_store, rate_limiter) = test_state().await;
    let mut cookies = Vec::new();
    for name in ["operator-a", "operator-b"] {
        cookies.push(
            create_user_and_login(
                &state,
                &session_store,
                &rate_limiter,
                name,
                lorica_config::models::Role::Operator,
            )
            .await,
        );
    }
    let mut answers = Vec::new();
    for cookie in [&cookies[0], &cookies[1]] {
        for _ in 0..=crate::server::RL_PASSWORD_CHANGE {
            let resp = send(
                &state,
                &session_store,
                &rate_limiter,
                "PUT",
                "/api/v1/auth/password",
                cookie,
                Some(serde_json::json!({ "current_password": "no", "new_password": "no" })),
            )
            .await;
            answers.push(resp.status());
        }
    }
    let (first, second) = answers.split_at(answers.len() / 2);
    assert_eq!(first, second);
    assert_eq!(first.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
    assert_eq!(first.first(), Some(&StatusCode::BAD_REQUEST));
}

/// A password change that arrives after the account was disabled or
/// demoted, and before its sessions were ended, reads the account again:
/// it opens no session on the first and one with the new role on the
/// second.
#[tokio::test]
async fn a_password_change_opens_a_session_on_the_account_as_it_is_now() {
    use lorica_config::models::{Role, User};
    let (state, session_store, rate_limiter) = test_state().await;
    let password = "Rbac-test-pass-42!";
    let edit = |name: &'static str, change: fn(&mut User)| {
        let store = state.store.clone();
        async move {
            let store = store.lock().await;
            let mut user = store
                .get_user_by_username(name)
                .expect("store read")
                .expect("the account");
            change(&mut user);
            store.update_user(&user).expect("test setup");
        }
    };
    let change = |cookie: String| {
        let (state, sessions, limiter) = (&state, &session_store, &rate_limiter);
        async move {
            let body = serde_json::json!({
                "current_password": password, "new_password": "New_secure_password_456",
            });
            let uri = "/api/v1/auth/password";
            send(state, sessions, limiter, "PUT", uri, &cookie, Some(body)).await
        }
    };

    let disabled = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "left",
        Role::Operator,
    )
    .await;
    edit("left", |user| user.disabled_at = Some(chrono::Utc::now())).await;
    let resp = change(disabled).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(extract_session_cookie(&resp).is_none());
    let kept = state
        .store
        .lock()
        .await
        .get_user_by_username("left")
        .expect("store read")
        .expect("the account");
    assert!(verify_password(password, &kept.password_hash).is_ok());

    let demoted = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "moved",
        Role::Operator,
    )
    .await;
    edit("moved", |user| user.role = Role::Viewer).await;
    let resp = change(demoted.clone()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let sid = extract_session_cookie(&resp).expect("a new session");
    let session = session_store.get(&sid).await.expect("live");
    assert_eq!(session.role, Role::Viewer);
    let resp = change(demoted).await;
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "the old cookie ended"
    );
}

#[tokio::test]
async fn test_login_legacy_body_without_username_routes_to_admin() {
    // Pre-RBAC clients send `{password}` only; the shim routes the
    // login to the migrated `admin` account (Story 8.3 AC #3).
    let (state, session_store, rate_limiter) = test_state().await;
    let password = {
        let store = state.store.lock().await;
        ensure_admin_user(&store)
            .expect("test setup")
            .expect("test setup")
    };

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "password": password });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["username"], "admin");
    assert_eq!(json["data"]["role"], "super_admin");
}

#[tokio::test]
async fn test_login_disabled_account_returns_401() {
    let (state, session_store, rate_limiter) = test_state().await;
    let password = {
        let store = state.store.lock().await;
        let password = ensure_admin_user(&store)
            .expect("test setup")
            .expect("test setup");
        let mut user = store
            .get_user_by_username("admin")
            .expect("test setup")
            .expect("test setup");
        user.disabled_at = Some(chrono::Utc::now());
        store.update_user(&user).expect("test setup");
        password
    };

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "username": "admin", "password": password });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // Same generic message as a wrong password: no account-state
    // enumeration.
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(
        json["error"]["message"],
        "unauthorized: invalid credentials"
    );
}

#[tokio::test]
async fn test_auth_me_returns_identity_and_role() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/auth/me")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["username"], "admin");
    assert_eq!(json["data"]["role"], "super_admin");
    assert!(json["data"]["session_expires_at"].is_string());
}

#[tokio::test]
async fn test_a_first_run_session_may_only_change_its_password() {
    let (state, session_store, rate_limiter) = test_state().await;
    let password = {
        let store = state.store.lock().await;
        ensure_admin_user(&store)
            .expect("test setup")
            .expect("test setup")
    };
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::json!({"username": "admin", "password": password}).to_string(),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        extract_session_cookie(&response).expect("test setup")
    );

    // Anything but the change and `me` is refused, reads included, with
    // a code of its own: a client that skips the change screen (or a
    // page refresh that used to) gets nothing.
    for (method, path) in [
        ("GET", "/api/v1/routes"),
        ("GET", "/api/v1/settings"),
        ("POST", "/api/v1/backends"),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            method,
            path,
            &cookie,
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(
            body_json(resp).await["error"]["code"],
            crate::middleware::authorize::PASSWORD_CHANGE_REQUIRED,
            "{method} {path}"
        );
    }

    // `me` says so, and carries the policy the change must meet.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/auth/me",
        &cookie,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let me = body_json(resp).await;
    assert_eq!(me["data"]["must_change_password"], true);
    let defaults = lorica_config::models::GlobalSettings::default();
    assert_eq!(
        me["data"]["password_policy"]["min_length"],
        defaults.password_min_length
    );
    assert_eq!(
        me["data"]["password_policy"]["require_complexity"],
        defaults.password_require_complexity
    );
    assert_eq!(
        me["data"]["password_policy"]["max_length_bytes"],
        lorica_config::models::GlobalSettings::PASSWORD_MAX_LENGTH
    );

    // The same session changes the password, and the session it gets
    // back reaches everything its role allows.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/auth/password")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::json!({
                "current_password": password,
                "new_password": "Rotated-first-run-42!"
            })
            .to_string(),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let rotated = format!(
        "{SESSION_COOKIE_NAME}={}",
        extract_session_cookie(&response).expect("a fresh session")
    );
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/routes",
        &rotated,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/auth/me",
        &rotated,
        None,
    )
    .await;
    assert_eq!(body_json(resp).await["data"]["must_change_password"], false);
}

#[tokio::test]
async fn test_auth_me_unauthenticated_returns_401() {
    let (state, session_store, rate_limiter) = test_state().await;
    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/auth/me")
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_change_password_missing_complexity_returns_400() {
    // Long enough (>= 14) but single character class: rejected by
    // the complexity rule (Story 8.3 AC #8).
    let (state, session_store, rate_limiter) = test_state().await;
    let known_password = "test_password_123";
    {
        let store = state.store.lock().await;
        ensure_admin_user(&store).expect("test setup");
        let mut user = store
            .get_user_by_username("admin")
            .expect("test setup")
            .expect("test setup");
        user.password_hash = hash_password(known_password).expect("test setup");
        store.update_user(&user).expect("test setup");
    }

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let login_body = serde_json::json!({ "username": "admin", "password": known_password });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&login_body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        extract_session_cookie(&response).expect("test setup")
    );

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "current_password": known_password,
        "new_password": "aaaaaaaaaaaaaaaaaa"
    });
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/auth/password")
        .header("Content-Type", "application/json")
        .header("Cookie", cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// The pre-flight check calls a host of the caller's choosing, so it has
/// a budget of its own. A refused address spends it as any other.
#[tokio::test]
async fn the_forward_auth_check_is_rate_limited() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let mut last = StatusCode::OK;
    for _ in 0..=crate::server::RL_VALIDATE_FORWARD_AUTH {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "POST",
            "/api/v1/validate/forward-auth",
            &cookie,
            Some(serde_json::json!({ "address": "not a url" })),
        )
        .await;
        assert_ne!(last, StatusCode::TOO_MANY_REQUESTS);
        last = resp.status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

// ---- RBAC authorization tests (Story 8.3) ----

/// Create a user with the given role directly in the store, then
/// log in through the endpoint and return the session cookie.
pub(crate) async fn create_user_and_login(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
    username: &str,
    role: lorica_config::models::Role,
) -> String {
    let password = "Rbac-test-pass-42!";
    {
        let store = state.store.lock().await;
        let user = lorica_config::models::User {
            id: uuid::Uuid::new_v4().to_string(),
            username: username.to_string(),
            password_hash: hash_password(password).expect("test setup"),
            role,
            must_change_password: false,
            created_at: chrono::Utc::now(),
            last_login_at: None,
            disabled_at: None,
            created_by: None,
        };
        store.create_user(&user).expect("test setup");
    }

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "username": username, "password": password });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    format!(
        "{SESSION_COOKIE_NAME}={}",
        extract_session_cookie(&response).expect("test setup")
    )
}

/// A self-signed root named `name`: its PEM and its signer.
pub(crate) fn test_root(name: &str) -> (String, rcgen::Issuer<'static, rcgen::KeyPair>) {
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("test setup: params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
    let pem = params.self_signed(&key).expect("test setup: root").pem();
    (pem, rcgen::Issuer::new(params, key))
}

/// A leaf for `web.example.com` and `key`, signed by `issuer`.
pub(crate) fn test_leaf(
    issuer: &rcgen::Issuer<'_, rcgen::KeyPair>,
    key: &rcgen::KeyPair,
) -> String {
    rcgen::CertificateParams::new(vec!["web.example.com".to_string()])
        .expect("test setup: params")
        .signed_by(key, issuer)
        .expect("test setup: leaf")
        .pem()
}

/// `PUT /certificates/{id}` keeps the stored issuer certificate when the
/// new PEM's leaf was issued by it, and drops it otherwise, so a manual
/// certificate that used to be AD CS never staples with the previous
/// leaf's issuer.
#[tokio::test]
async fn a_replaced_pem_keeps_the_issuer_only_while_it_issued_the_leaf() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let (root_pem, root) = test_root("Example Root CA");
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
    let id = {
        let store = state.store.lock().await;
        let now = chrono::Utc::now();
        let cert = lorica_config::models::Certificate {
            id: "c-1".to_string(),
            domain: "web.example.com".to_string(),
            san_domains: vec!["web.example.com".to_string()],
            fingerprint: "fp".to_string(),
            cert_pem: test_leaf(&root, &key),
            key_pem: key.serialize_pem(),
            issuer: "Example Root CA".to_string(),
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
            issuer_cert_pem: Some(root_pem.clone()),
        };
        store.create_certificate(&cert).expect("test setup: row");
        cert.id
    };
    let stored_issuer = |state: &AppState| {
        let store = Arc::clone(&state.store);
        async move {
            store
                .lock()
                .await
                .get_certificate("c-1")
                .expect("read")
                .expect("row")
                .issuer_cert_pem
        }
    };
    let put = |cert_pem: String| {
        send(
            &state,
            &session_store,
            &rate_limiter,
            "PUT",
            "/api/v1/certificates/c-1",
            &cookie,
            Some(serde_json::json!({ "cert_pem": cert_pem })),
        )
    };

    assert_eq!(put(test_leaf(&root, &key)).await.status(), StatusCode::OK);
    assert_eq!(
        stored_issuer(&state).await.as_deref(),
        Some(root_pem.as_str()),
        "a leaf the same root issued keeps it"
    );

    let self_signed = rcgen::CertificateParams::new(vec!["web.example.com".to_string()])
        .expect("test setup: params")
        .self_signed(&key)
        .expect("test setup: self-signed")
        .pem();
    assert_eq!(put(self_signed).await.status(), StatusCode::OK);
    assert_eq!(stored_issuer(&state).await, None, "{id}: another issuer");
}

pub(crate) async fn send(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
    method: &str,
    uri: &str,
    cookie: &str,
    body: Option<serde_json::Value>,
) -> axum::response::Response {
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("Cookie", cookie);
    let body = match body {
        Some(json) => {
            builder = builder.header("Content-Type", "application/json");
            Body::from(serde_json::to_string(&json).expect("test setup"))
        }
        None => Body::empty(),
    };
    router
        .oneshot(builder.body(body).expect("test setup"))
        .await
        .expect("test setup")
}

#[tokio::test]
async fn test_viewer_reads_settings_without_the_log_pipeline_topology() {
    // Backlog #54, decided at the Epic 9 close: where the SIEM and the
    // collector are is reconnaissance for the least-trusted role.
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    {
        let store = state.store.lock().await;
        let mut s = store.get_global_settings().expect("test setup");
        s.syslog_endpoint = Some("siem.internal.example.org:6514".to_string());
        s.syslog_extra_sd = Some("env=prod,dc=eu-west".to_string());
        s.otlp_endpoint = Some("http://otel.internal.example.org:4318".to_string());
        store.update_global_settings(&s).expect("test setup");
    }
    let viewer = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "viewer-topo",
        lorica_config::models::Role::Viewer,
    )
    .await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/settings",
        &viewer,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "the floor stays Viewer");
    let body = body_json(resp).await;
    assert!(body["data"]["syslog_endpoint"].is_null());
    assert!(body["data"]["syslog_extra_sd"].is_null());
    assert!(body["data"]["otlp_endpoint"].is_null());

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/settings",
        &admin,
        None,
    )
    .await;
    let body = body_json(resp).await;
    assert_eq!(
        body["data"]["syslog_endpoint"],
        "siem.internal.example.org:6514"
    );
}

#[tokio::test]
async fn test_fleet_audit_trail_is_super_admin_and_the_local_chain_stays_operator() {
    // Backlog #73, decided at the Epic 9 close, the narrow option.
    let (mut state, session_store, rate_limiter) = test_state().await;
    let (control, _liveness) = test_control_plane();
    state.cluster = crate::cluster::ClusterRuntime::ControlPlane(std::sync::Arc::clone(&control));
    let _admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let operator = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "op-audit",
        lorica_config::models::Role::Operator,
    )
    .await;

    for (uri, expected) in [
        ("/api/v1/audit", StatusCode::FORBIDDEN),
        ("/api/v1/audit?node=some-other-node", StatusCode::FORBIDDEN),
        ("/api/v1/audit?node=", StatusCode::OK),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "GET",
            uri,
            &operator,
            None,
        )
        .await;
        assert_eq!(resp.status(), expected, "{uri}");
    }
}

#[tokio::test]
async fn test_viewer_can_read_but_not_mutate() {
    let (state, session_store, rate_limiter) = test_state().await;
    let _admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let viewer = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "viewer1",
        lorica_config::models::Role::Viewer,
    )
    .await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/routes",
        &viewer,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &viewer,
        Some(serde_json::json!({
            "hostname": "viewer-denied.example.com",
            "path_prefix": "/",
            "load_balancing": "round_robin"
        })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

/// L-8, decided as intended: a Viewer reads the notification channels
/// and the cert export ACLs (every GET is Viewer, `authorize.rs`), with
/// every channel secret masked, and writes neither. The secrets are
/// planted values asserted absent from the whole body, so the test does
/// not restate which fields the mask covers.
#[tokio::test]
async fn test_viewer_reads_notification_channels_and_export_acls_without_secrets() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let smtp_secret = "planted-smtp-secret-1";
    let url_secret = "planted-url-token-2";
    let header_secret = "planted-auth-header-3";
    let channels = [
        serde_json::json!({
            "channel": "email",
            "config": serde_json::json!({
                "smtp_host": "mail.example.com",
                "smtp_username": "lorica",
                "smtp_password": smtp_secret,
                "from_address": "lorica@example.com",
                "to_address": "ops@example.com",
            })
            .to_string(),
            "alert_types": ["backend_down"],
        }),
        serde_json::json!({
            "channel": "webhook",
            "config": serde_json::json!({
                "url": format!("https://hooks.example.com/{url_secret}"),
                "auth_header": format!("Bearer {header_secret}"),
            })
            .to_string(),
            "alert_types": ["backend_down"],
        }),
    ];
    for channel in channels {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "POST",
            "/api/v1/notifications",
            &admin,
            Some(channel),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
    }
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/cert-export/acls",
        &admin,
        Some(serde_json::json!({ "hostname_pattern": "*.prod.example.com", "allowed_gid": 4100 })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let viewer = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "viewer-l8",
        lorica_config::models::Role::Viewer,
    )
    .await;
    let get = |uri: &'static str| {
        send(
            &state,
            &session_store,
            &rate_limiter,
            "GET",
            uri,
            &viewer,
            None,
        )
    };

    let resp = get("/api/v1/notifications").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    let channels = body["data"]["notifications"].as_array().expect("channels");
    assert_eq!(channels.len(), 2, "the viewer sees every channel");
    let text = body.to_string();
    for secret in [smtp_secret, url_secret, header_secret] {
        assert!(!text.contains(secret), "{secret} reached a viewer: {text}");
    }
    assert!(
        text.contains("mail.example.com"),
        "the metadata is readable"
    );

    let resp = get("/api/v1/cert-export/acls").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(
        body["data"]["acls"][0]["hostname_pattern"],
        "*.prod.example.com"
    );
    assert_eq!(
        get("/api/v1/cert-export/orphans").await.status(),
        StatusCode::OK
    );

    for (method, uri, payload) in [
        (
            "POST",
            "/api/v1/notifications",
            serde_json::json!({ "channel": "webhook", "config": "{}", "alert_types": [] }),
        ),
        (
            "POST",
            "/api/v1/cert-export/acls",
            serde_json::json!({ "hostname_pattern": "*.viewer.example.com" }),
        ),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            method,
            uri,
            &viewer,
            Some(payload),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }
}

/// Every place a Viewer-level read answers a value that can hold a
/// credential, each planted with its own: absent from the whole body of
/// every read for a Viewer, present for an Operator.
#[tokio::test]
async fn a_viewer_reads_no_credential_an_operator_stored_in_the_configuration() {
    use serde_json::Value;
    let (mut state, session_store, rate_limiter) = test_state().await;
    let failed_probe = lorica_notify::AlertEvent::new(
        lorica_notify::events::AlertType::BackendDown,
        "error sending request for url (http://10.0.0.10/health?key=planted-alert)",
    )
    .with_detail("error", "url (http://u:planted-detail@10.0.0.10/)");
    state.notification_history = Some(Arc::new(parking_lot::Mutex::new(
        std::collections::VecDeque::from([failed_probe]),
    )));
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let call = |cookie: String, method: &'static str, uri: String, body: Option<Value>| {
        let (state, sessions, limiter) = (&state, &session_store, &rate_limiter);
        async move {
            let resp = send(state, sessions, limiter, method, &uri, &cookie, body).await;
            let status = resp.status();
            (status, body_json(resp).await)
        }
    };
    let create = |uri: &'static str, body: Value| {
        let created = call(admin.clone(), "POST", uri.to_string(), Some(body));
        async move {
            let (status, answer) = created.await;
            assert_eq!(status, StatusCode::CREATED, "{uri}: {answer}");
            answer["data"]["id"].as_str().expect("an id").to_string()
        }
    };

    let backend = create(
        "/api/v1/backends",
        serde_json::json!({
            "address": "192.0.2.10:8080",
            "health_check": { "kind": "http", "path": "/health?key=planted-check" },
        }),
    )
    .await;
    let route = create(
        "/api/v1/routes",
        serde_json::json!({
            "hostname": "masked.example.com",
            "backend_ids": [backend],
            "proxy_headers": { "Authorization": "Bearer planted-header" },
            "header_rules": [{
                "header_name": "X-Canary", "match_type": "exact", "value": "planted-rule",
            }],
            "forward_auth": { "address": "https://u:planted-user@auth.example.com/v?k=planted-query" },
        }),
    )
    .await;
    let probe = create(
        "/api/v1/probes",
        serde_json::json!({ "route_id": route, "path": "/health?key=planted-probe" }),
    )
    .await;
    state
        .store
        .lock()
        .await
        .insert_probe_result(
            &probe,
            &route,
            0,
            5000,
            false,
            Some("error sending request for url (http://192.0.2.10/health?key=planted-error)"),
        )
        .expect("test setup: a failed run");
    create(
        "/api/v1/loadtest/configs",
        serde_json::json!({
            "name": "Smoke",
            "target_url": "http://127.0.0.1:8080/?key=planted-target",
            "method": "POST",
            "headers": { "Authorization": "Bearer planted-load" },
            "body": "password=planted-body",
        }),
    )
    .await;

    let mut readers = Vec::new();
    for (name, role) in [
        ("viewer-m1", lorica_config::models::Role::Viewer),
        ("operator-m1", lorica_config::models::Role::Operator),
    ] {
        let cookie = create_user_and_login(&state, &session_store, &rate_limiter, name, role).await;
        readers.push((role, cookie));
    }
    for (uri, planted) in [
        (
            "/api/v1/routes".to_string(),
            &[
                "planted-header",
                "planted-rule",
                "planted-user",
                "planted-query",
            ][..],
        ),
        (
            format!("/api/v1/routes/{route}"),
            &[
                "planted-header",
                "planted-rule",
                "planted-user",
                "planted-query",
            ][..],
        ),
        ("/api/v1/backends".to_string(), &["planted-check"][..]),
        (
            format!("/api/v1/backends/{backend}"),
            &["planted-check"][..],
        ),
        (
            "/api/v1/probes".to_string(),
            &["planted-probe", "planted-error"][..],
        ),
        (
            format!("/api/v1/probes/route/{route}"),
            &["planted-probe", "planted-error"][..],
        ),
        (
            format!("/api/v1/probes/{probe}/history"),
            &["planted-error"][..],
        ),
        (
            "/api/v1/loadtest/configs".to_string(),
            &["planted-target", "planted-load", "planted-body"][..],
        ),
        (
            "/api/v1/notifications/history".to_string(),
            &["planted-alert", "planted-detail"][..],
        ),
    ] {
        for (role, cookie) in &readers {
            let (status, body) = call(cookie.clone(), "GET", uri.clone(), None).await;
            assert_eq!(status, StatusCode::OK, "{role:?} {uri}");
            let text = body.to_string();
            if *role == lorica_config::models::Role::Viewer {
                assert!(!text.contains("planted-"), "{uri}: {text}");
            } else {
                for value in planted {
                    assert!(text.contains(value), "{uri} lost {value}: {text}");
                }
            }
        }
    }
}

/// The mask a Viewer reads, sent back on a write, is refused and never
/// stored; what a write does not name keeps its stored value.
#[tokio::test]
async fn the_mask_sent_back_on_a_management_write_is_refused() {
    use crate::automation::redact::REDACTED;
    use serde_json::Value;
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let call = |method: &'static str, uri: String, body: Value| {
        let (state, sessions, limiter, admin) = (&state, &session_store, &rate_limiter, &admin);
        async move {
            let resp = send(state, sessions, limiter, method, &uri, admin, Some(body)).await;
            let status = resp.status();
            (status, body_json(resp).await)
        }
    };
    let id_of = |answer: &Value| answer["data"]["id"].as_str().expect("an id").to_string();

    let (_, answer) = call(
        "POST",
        "/api/v1/routes".to_string(),
        serde_json::json!({
            "hostname": "kept.example.com",
            "proxy_headers": { "Authorization": "Bearer kept" },
        }),
    )
    .await;
    let route = id_of(&answer);
    for (field, body) in [
        (
            "proxy_headers.Authorization",
            serde_json::json!({ "proxy_headers": { "Authorization": REDACTED } }),
        ),
        (
            "header_rules[0].value",
            serde_json::json!({ "header_rules": [{ "header_name": "X-Canary", "value": REDACTED }] }),
        ),
        (
            "forward_auth.address",
            serde_json::json!({
                "forward_auth": { "address": format!("https://auth.example.com/v?k={REDACTED}") },
            }),
        ),
    ] {
        let mut create = body.clone();
        create["hostname"] = serde_json::json!("new.example.com");
        for (method, uri, body) in [
            ("PUT", format!("/api/v1/routes/{route}"), body),
            ("POST", "/api/v1/routes".to_string(), create),
        ] {
            let (status, answer) = call(method, uri, body).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{method} {field}: {answer}"
            );
            let message = answer["error"]["message"].as_str().expect("a message");
            assert!(
                message.contains(field) && message.contains("never stored"),
                "{method} {field}: {message}"
            );
        }
    }
    let (status, answer) = call(
        "PUT",
        format!("/api/v1/routes/{route}"),
        serde_json::json!({ "group_name": "prod" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["data"]["proxy_headers"]["Authorization"],
        "Bearer kept"
    );

    let load_test = serde_json::json!({
        "name": "Smoke",
        "target_url": "http://127.0.0.1:8080/",
        "headers": { "Authorization": "Bearer kept" },
    });
    let (_, answer) = call(
        "POST",
        "/api/v1/loadtest/configs".to_string(),
        load_test.clone(),
    )
    .await;
    let config = id_of(&answer);
    for (field, value) in [
        ("headers", serde_json::json!({ "Authorization": REDACTED })),
        ("body", serde_json::json!(REDACTED)),
        (
            "target_url",
            serde_json::json!(format!("http://127.0.0.1:8080/?k={REDACTED}")),
        ),
    ] {
        let mut create = load_test.clone();
        create[field] = value.clone();
        for (method, uri, body) in [
            (
                "PUT",
                format!("/api/v1/loadtest/configs/{config}"),
                serde_json::json!({ field: value }),
            ),
            ("POST", "/api/v1/loadtest/configs".to_string(), create),
        ] {
            let (status, answer) = call(method, uri, body).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{method} {field}: {answer}"
            );
            assert!(
                answer["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(field)),
                "{method} {field}: {answer}"
            );
        }
    }

    let (status, answer) = call(
        "POST",
        "/api/v1/probes".to_string(),
        serde_json::json!({ "route_id": route, "path": format!("/health?k={REDACTED}") }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    let store = state.store.lock().await;
    assert_eq!(
        store
            .get_load_test_config(&config)
            .expect("store read")
            .expect("stored")
            .headers["Authorization"],
        "Bearer kept"
    );
    assert_eq!(store.list_routes().expect("store read").len(), 1);
}

#[tokio::test]
async fn test_operator_can_mutate_but_not_touch_settings_or_users() {
    let (state, session_store, rate_limiter) = test_state().await;
    let _admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let operator = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "operator1",
        lorica_config::models::Role::Operator,
    )
    .await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &operator,
        Some(serde_json::json!({
            "hostname": "operator-ok.example.com",
            "path_prefix": "/",
            "load_balancing": "round_robin"
        })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        "/api/v1/settings",
        &operator,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Even LISTING users is user management (AC #5).
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/users",
        &operator,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_users_crud_super_admin_flow() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create an operator through the endpoint.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/users",
        &admin,
        Some(serde_json::json!({
            "username": "ops1",
            "password": "Ops1-initial-pass!",
            "role": "operator"
        })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let created: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let ops_id = created["data"]["id"]
        .as_str()
        .expect("test setup")
        .to_string();
    assert_eq!(created["data"]["role"], "operator");
    assert!(created["data"].get("password_hash").is_none());

    // Duplicate username -> 409.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/users",
        &admin,
        Some(serde_json::json!({
            "username": "ops1",
            "password": "Ops1-initial-pass!",
            "role": "viewer"
        })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // The new operator logs in, then gets demoted: their session
    // must die immediately.
    let ops_cookie = {
        let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
        let body = serde_json::json!({ "username": "ops1", "password": "Ops1-initial-pass!" });
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("Content-Type", "application/json")
            .body(Body::from(
                serde_json::to_string(&body).expect("test setup"),
            ))
            .expect("test setup");
        let response = router.oneshot(req).await.expect("test setup");
        assert_eq!(response.status(), StatusCode::OK);
        format!(
            "{SESSION_COOKIE_NAME}={}",
            extract_session_cookie(&response).expect("test setup")
        )
    };
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        &format!("/api/v1/users/{ops_id}"),
        &admin,
        Some(serde_json::json!({ "role": "viewer" })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/routes",
        &ops_cookie,
        None,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "role change must invalidate the target's sessions"
    );

    // Delete works; the row is gone.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        &format!("/api/v1/users/{ops_id}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        &format!("/api/v1/users/{ops_id}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_users_guards_last_super_admin_and_self_delete() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let admin_id = {
        let store = state.store.lock().await;
        store
            .get_user_by_username("admin")
            .expect("test setup")
            .expect("test setup")
            .id
    };

    // Demoting the only enabled super admin -> 400.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        &format!("/api/v1/users/{admin_id}"),
        &admin,
        Some(serde_json::json!({ "role": "operator" })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Disabling them -> 400.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        &format!("/api/v1/users/{admin_id}"),
        &admin,
        Some(serde_json::json!({ "disabled": true })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Deleting yourself -> 400 (also the last-super-admin case).
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        &format!("/api/v1/users/{admin_id}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_viewer_blocked_from_certificate_download() {
    let (state, session_store, rate_limiter) = test_state().await;
    let _admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let viewer = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "viewer2",
        lorica_config::models::Role::Viewer,
    )
    .await;

    // The id does not need to exist: the 403 must fire before any
    // lookup, proving the policy gates the whole download surface.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/certificates/some-id/download?format=key",
        &viewer,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

// ---- Routes CRUD Tests ----

#[tokio::test]
async fn test_routes_crud() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create route
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "hostname": "example.com",
        "path_prefix": "/api",
        "load_balancing": "round_robin"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let route_id = json["data"]["id"].as_str().expect("test setup").to_string();
    assert_eq!(json["data"]["hostname"], "example.com");

    // List routes
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/routes")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(
        json["data"]["routes"].as_array().expect("test setup").len(),
        1
    );

    // Get route by ID
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    // Update route
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "hostname": "updated.com",
        "enabled": false
    });

    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["hostname"], "updated.com");
    assert!(!json["data"]["enabled"].as_bool().expect("test setup"));

    // Delete route
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    // Verify deleted
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// ---- Backends CRUD Tests ----

#[tokio::test]
async fn test_backends_crud() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create backend
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "address": "192.168.1.10:8080",
        "weight": 100,
        "health_check_enabled": true,
        "health_check_interval_s": 10,
        "tls_upstream": false
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/backends")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let backend_id = json["data"]["id"].as_str().expect("test setup").to_string();
    assert_eq!(json["data"]["address"], "192.168.1.10:8080");

    // List backends
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/backends")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    // Update backend
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "address": "10.0.0.1:9090",
        "weight": 50
    });

    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/backends/{backend_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["address"], "10.0.0.1:9090");
    assert_eq!(json["data"]["weight"], 50);

    // Delete backend
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/backends/{backend_id}"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
}

// ---- Automation-managed rows (Story 10.4 AC #8, server side) ----
//
// The dashboard disables Edit on a managed row; the API is the guard.
// Each refused verb is tried on a managed row and on a plain one in
// the same test, so a guard that refuses everything cannot pass.

fn automation_mark(environment: &str) -> lorica_config::models::ManagedBy {
    lorica_config::models::ManagedBy::Automation {
        environment: environment.to_string(),
    }
}

async fn create_plain_route(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
    cookie: &str,
    hostname: &str,
) -> String {
    let response = send(
        state,
        session_store,
        rate_limiter,
        "POST",
        "/api/v1/routes",
        cookie,
        Some(serde_json::json!({ "hostname": hostname })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    parse_data(response).await["id"]
        .as_str()
        .expect("route id")
        .to_string()
}

async fn create_plain_backend(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
    cookie: &str,
    address: &str,
) -> String {
    let response = send(
        state,
        session_store,
        rate_limiter,
        "POST",
        "/api/v1/backends",
        cookie,
        Some(serde_json::json!({ "address": address })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    parse_data(response).await["id"]
        .as_str()
        .expect("backend id")
        .to_string()
}

/// A route the automation API owns, as its `PUT` leaves it: the mark
/// on the row and the `automation_environments` row the route delete
/// must cascade away.
async fn seed_managed_route(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
    cookie: &str,
    environment: &str,
) -> String {
    let route_id = create_plain_route(
        state,
        session_store,
        rate_limiter,
        cookie,
        &format!("{environment}.review.example.com"),
    )
    .await;
    let now = chrono::Utc::now();
    let store = state.store.lock().await;
    let mut route = store
        .get_route(&route_id)
        .expect("route read")
        .expect("the route exists");
    route.managed_by = Some(automation_mark(environment));
    store.update_route(&route).expect("mark written");
    store
        .upsert_automation_environment(&lorica_config::models::AutomationEnvironment {
            name: environment.to_string(),
            route_id: route_id.clone(),
            owner: lorica_config::models::EnvironmentOwner {
                kind: lorica_config::models::OwnerKind::StaticToken,
                principal: "acme-ci".to_string(),
            },
            certificate_mode: lorica_config::models::CertificateMode::Auto,
            labels: std::collections::BTreeMap::new(),
            expires_at: now + chrono::Duration::hours(1),
            created_at: now,
            updated_at: now,
            last_pipeline: None,
            pipeline: None,
        })
        .expect("environment row written");
    route_id
}

/// A backend the automation API owns.
async fn seed_managed_backend(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
    cookie: &str,
    environment: &str,
) -> String {
    let backend_id = create_plain_backend(
        state,
        session_store,
        rate_limiter,
        cookie,
        "10.0.12.34:8080",
    )
    .await;
    let store = state.store.lock().await;
    let mut backend = store
        .get_backend(&backend_id)
        .expect("backend read")
        .expect("the backend exists");
    backend.managed_by = Some(automation_mark(environment));
    store.update_backend(&backend).expect("mark written");
    backend_id
}

async fn error_envelope(response: axum::response::Response) -> (String, String) {
    let json = body_json(response).await;
    (
        json["error"]["code"]
            .as_str()
            .expect("an error code")
            .to_string(),
        json["error"]["message"]
            .as_str()
            .expect("an error message")
            .to_string(),
    )
}

#[tokio::test]
async fn test_put_on_a_managed_route_is_409_naming_the_environment() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let managed = seed_managed_route(&state, &session_store, &rate_limiter, &cookie, "pr-42").await;
    let plain = create_plain_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "shop.example.com",
    )
    .await;

    // The maintenance toggle is a PUT like any other field.
    let patch = serde_json::json!({ "maintenance_mode": true });
    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        &format!("/api/v1/routes/{managed}"),
        &cookie,
        Some(patch.clone()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let (code, message) = error_envelope(response).await;
    assert_eq!(code, "conflict");
    assert!(
        message.contains("`pr-42`"),
        "names the environment: {message}"
    );
    assert!(
        message.contains("pipeline"),
        "points at the pipeline: {message}"
    );
    {
        let store = state.store.lock().await;
        let route = store
            .get_route(&managed)
            .expect("route read")
            .expect("the route is still there");
        assert!(!route.maintenance_mode, "the refused patch wrote nothing");
    }

    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        &format!("/api/v1/routes/{plain}"),
        &cookie,
        Some(patch),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(parse_data(response).await["maintenance_mode"], true);

    // The listing carries the mark the dashboard reads, and only there.
    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        &format!("/api/v1/routes/{managed}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(
        parse_data(response).await["managed_by"],
        serde_json::json!({ "kind": "automation", "environment": "pr-42" })
    );
    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        &format!("/api/v1/routes/{plain}"),
        &cookie,
        None,
    )
    .await;
    assert!(parse_data(response).await.get("managed_by").is_none());
}

#[tokio::test]
async fn test_put_on_a_managed_backend_is_409_naming_the_environment() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let managed =
        seed_managed_backend(&state, &session_store, &rate_limiter, &cookie, "pr-42").await;
    let plain = create_plain_backend(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "10.0.0.7:8080",
    )
    .await;

    let patch = serde_json::json!({ "weight": 7 });
    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        &format!("/api/v1/backends/{managed}"),
        &cookie,
        Some(patch.clone()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let (code, message) = error_envelope(response).await;
    assert_eq!(code, "conflict");
    assert!(
        message.contains("`pr-42`"),
        "names the environment: {message}"
    );
    assert!(
        message.contains("pipeline"),
        "points at the pipeline: {message}"
    );
    {
        let store = state.store.lock().await;
        let backend = store
            .get_backend(&managed)
            .expect("backend read")
            .expect("the backend is still there");
        assert_eq!(backend.weight, 100, "the refused patch wrote nothing");
    }

    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        &format!("/api/v1/backends/{plain}"),
        &cookie,
        Some(patch),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(parse_data(response).await["weight"], 7);

    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        &format!("/api/v1/backends/{managed}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(
        parse_data(response).await["managed_by"],
        serde_json::json!({ "kind": "automation", "environment": "pr-42" })
    );
}

#[tokio::test]
async fn test_delete_on_a_managed_backend_is_409_naming_the_environment() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let managed =
        seed_managed_backend(&state, &session_store, &rate_limiter, &cookie, "pr-42").await;
    let plain = create_plain_backend(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "10.0.0.7:8080",
    )
    .await;

    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        &format!("/api/v1/backends/{managed}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let (code, message) = error_envelope(response).await;
    assert_eq!(code, "conflict");
    assert!(
        message.contains("`pr-42`"),
        "names the environment: {message}"
    );
    assert!(
        message.contains("Delete the environment"),
        "points at the environment: {message}"
    );
    {
        let store = state.store.lock().await;
        let backend = store
            .get_backend(&managed)
            .expect("backend read")
            .expect("the backend is still there");
        assert_eq!(
            backend.lifecycle_state,
            lorica_config::models::LifecycleState::Normal,
            "no drain was started"
        );
    }

    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        &format!("/api/v1/backends/{plain}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_delete_on_a_managed_route_removes_the_environment_row() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let managed = seed_managed_route(&state, &session_store, &rate_limiter, &cookie, "pr-42").await;
    {
        let store = state.store.lock().await;
        assert!(store
            .get_automation_environment("pr-42")
            .expect("environment read")
            .is_some());
    }

    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        &format!("/api/v1/routes/{managed}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let store = state.store.lock().await;
    assert!(store.get_route(&managed).expect("route read").is_none());
    assert!(
        store
            .get_automation_environment("pr-42")
            .expect("environment read")
            .is_none(),
        "the environment row cascades away with its route"
    );
}

#[tokio::test]
async fn test_managed_by_on_input_is_refused() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route = create_plain_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "shop.example.com",
    )
    .await;
    let backend = create_plain_backend(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "10.0.0.7:8080",
    )
    .await;
    let mark = serde_json::json!({ "kind": "automation", "environment": "pr-42" });

    let attempts = [
        (
            "POST",
            "/api/v1/routes".to_string(),
            serde_json::json!({ "hostname": "forged.example.com", "managed_by": mark }),
        ),
        (
            "PUT",
            format!("/api/v1/routes/{route}"),
            serde_json::json!({ "managed_by": mark }),
        ),
        (
            "POST",
            "/api/v1/backends".to_string(),
            serde_json::json!({ "address": "10.0.0.8:8080", "managed_by": mark }),
        ),
        (
            "PUT",
            format!("/api/v1/backends/{backend}"),
            serde_json::json!({ "managed_by": mark }),
        ),
    ];
    for (method, uri, body) in attempts {
        let response = send(
            &state,
            &session_store,
            &rate_limiter,
            method,
            &uri,
            &cookie,
            Some(body),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{method} {uri}"
        );
        let (code, message) = error_envelope(response).await;
        assert_eq!(code, "unprocessable_entity", "{method} {uri}");
        assert!(message.contains("managed_by"), "{method} {uri}: {message}");
    }

    let store = state.store.lock().await;
    assert_eq!(store.list_routes().expect("routes read").len(), 1);
    assert_eq!(store.list_backends().expect("backends read").len(), 1);
    assert!(store
        .get_route(&route)
        .expect("route read")
        .expect("the route exists")
        .managed_by
        .is_none());
    assert!(store
        .get_backend(&backend)
        .expect("backend read")
        .expect("the backend exists")
        .managed_by
        .is_none());
}

// ---- Certificates Tests ----

#[tokio::test]
async fn test_certificates_crud() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create certificate
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "domain": "example.com",
        "cert_pem": TEST_CERT_RSA_PEM,
        "key_pem": TEST_KEY_RSA_PEM
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/certificates")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let cert_id = json["data"]["id"].as_str().expect("test setup").to_string();
    assert_eq!(json["data"]["domain"], "example.com");

    // List certificates
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/certificates")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    // Get certificate detail
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/certificates/{cert_id}"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert!(json["data"]["cert_pem"].is_string());
    assert!(json["data"]["associated_routes"]
        .as_array()
        .expect("test setup")
        .is_empty());

    // Delete certificate
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/certificates/{cert_id}"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
}

/// `PUT /certificates/{id}` refuses what renewal could not use (G4): an
/// empty domain, ACME settings on a non-ACME certificate, an unknown
/// method, a DNS-01 method without a provider of its type. And an
/// auto-renew toggle leaves the bot cookie secret alone: only a new
/// pair rotates it.
#[tokio::test]
async fn test_certificate_update_validates_and_rotates_only_on_a_new_pair() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let router = app(state.clone(), session_store, rate_limiter);

    let (status, created) = json_call(
        router.clone(),
        "POST",
        "/api/v1/certificates",
        &cookie,
        Some(serde_json::json!({
            "domain": "  example.com  ",
            "cert_pem": TEST_CERT_RSA_PEM,
            "key_pem": TEST_KEY_RSA_PEM,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        created["data"]["domain"], "example.com",
        "the domain is trimmed"
    );
    let manual_id = created["data"]["id"].as_str().expect("id").to_string();

    let put = |id: &str, body: serde_json::Value| {
        let uri = format!("/api/v1/certificates/{id}");
        let router = router.clone();
        let cookie = cookie.clone();
        async move { json_call(router, "PUT", &uri, &cookie, Some(body)).await }
    };
    let (status, _) = put(&manual_id, serde_json::json!({"domain": "   "})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for acme_setting in [
        serde_json::json!({"acme_method": "http01"}),
        serde_json::json!({"acme_contact_email": "admin@example.com"}),
    ] {
        let (status, _) = put(&manual_id, acme_setting.clone()).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "ACME settings on a manual cert: {acme_setting}"
        );
    }

    let acme_id = {
        let store = state.store.lock().await;
        let mut acme = store
            .get_certificate(&manual_id)
            .expect("read")
            .expect("row");
        acme.id = "acme-cert".into();
        acme.is_acme = true;
        acme.acme_method = Some("http01".into());
        store
            .create_certificate(&acme)
            .expect("test setup: ACME row");
        store
            .create_dns_provider(&lorica_config::models::DnsProvider {
                id: "dns-ovh".into(),
                name: "ovh".into(),
                provider_type: "ovh".into(),
                config: "{}".into(),
                created_at: chrono::Utc::now(),
            })
            .expect("test setup: provider");
        acme.id
    };
    for refused in [
        serde_json::json!({"acme_method": "carrier-pigeon"}),
        serde_json::json!({"acme_method": "dns01-cloudflare"}),
        serde_json::json!({"acme_method": "dns01-cloudflare", "acme_dns_provider_id": "dns-ovh"}),
        serde_json::json!({"acme_method": "dns01-ovh", "acme_dns_provider_id": "missing"}),
    ] {
        let (status, _) = put(&acme_id, refused.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    }
    let (status, _) = put(
        &acme_id,
        serde_json::json!({"acme_method": "dns01-ovh", "acme_dns_provider_id": "dns-ovh"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The ACME contact is one address, shown back, and cleared by "".
    let (status, _) = put(
        &acme_id,
        serde_json::json!({"acme_contact_email": "a@example.com,b@example.com"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "two addresses");
    let (status, updated) = put(
        &acme_id,
        serde_json::json!({"acme_contact_email": " admin@example.com "}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["data"]["acme_contact_email"], "admin@example.com");
    let (status, updated) = put(&acme_id, serde_json::json!({"acme_auto_renew": true})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        updated["data"]["acme_contact_email"], "admin@example.com",
        "a request without the field keeps it"
    );
    let (status, updated) = put(&acme_id, serde_json::json!({"acme_contact_email": ""})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(updated["data"].get("acme_contact_email").is_none());

    let secret = |state: &AppState| {
        let store = Arc::clone(&state.store);
        async move {
            store
                .lock()
                .await
                .get_global_settings()
                .expect("settings")
                .bot_hmac_secret_hex
        }
    };
    let before = secret(&state).await;
    let (status, _) = put(&acme_id, serde_json::json!({"acme_auto_renew": false})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        secret(&state).await,
        before,
        "a toggle keeps every bot cookie valid"
    );
}

/// The manual DNS-01 flow renews a manual DNS-01 certificate in place
/// when given its id, and refuses any other certificate before an order
/// is placed (L5).
#[tokio::test]
async fn test_manual_dns01_renewal_names_a_manual_certificate() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let router = app(state.clone(), session_store, rate_limiter);
    let (status, created) = json_call(
        router.clone(),
        "POST",
        "/api/v1/certificates",
        &cookie,
        Some(serde_json::json!({
            "domain": "example.com",
            "cert_pem": TEST_CERT_RSA_PEM,
            "key_pem": TEST_KEY_RSA_PEM,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let manual_id = created["data"]["id"].as_str().expect("id").to_string();

    for (certificate_id, expected) in [
        (manual_id.as_str(), StatusCode::BAD_REQUEST),
        ("no-such-certificate", StatusCode::NOT_FOUND),
    ] {
        let (status, body) = json_call(
            router.clone(),
            "POST",
            "/api/v1/acme/provision-dns-manual",
            &cookie,
            Some(serde_json::json!({
                "domain": "example.com",
                "certificate_id": certificate_id,
            })),
        )
        .await;
        assert_eq!(status, expected, "{certificate_id}: {body}");
    }
}

#[tokio::test]
async fn test_certificate_delete_blocked_by_route() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create certificate
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "domain": "example.com",
        "cert_pem": TEST_CERT_RSA_PEM,
        "key_pem": TEST_KEY_RSA_PEM
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/certificates")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let cert_id = json["data"]["id"].as_str().expect("test setup").to_string();

    // Create route referencing certificate
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "hostname": "example.com",
        "certificate_id": cert_id
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);

    // Try to delete certificate - should fail with conflict
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/certificates/{cert_id}"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CONFLICT);
}

// ---- Status Tests ----

#[tokio::test]
async fn test_status_endpoint() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["routes_count"], 0);
    assert_eq!(json["data"]["backends_count"], 0);
    assert_eq!(json["data"]["certificates_count"], 0);
}

// ---- Config Export/Import Tests ----

#[tokio::test]
async fn test_config_export_import() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create a backend first
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "address": "10.0.0.1:8080"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/backends")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);

    // Export
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/config/export")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let toml_content = String::from_utf8(
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("test setup")
            .to_vec(),
    )
    .expect("test setup");
    assert!(toml_content.contains("version = 1"));

    // Strip users section (contains redacted password hash from export)
    let toml_content: String = toml_content
        .lines()
        .take_while(|line| !line.starts_with("[[users]]"))
        .collect::<Vec<_>>()
        .join("\n");

    // Import the same config back
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "toml_content": toml_content
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/config/import")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
}

// ---- Ensure admin user tests ----

#[tokio::test]
async fn test_ensure_admin_user_creates_on_first_run() {
    let store = lorica_config::ConfigStore::open_in_memory().expect("test setup");
    let password = ensure_admin_user(&store).expect("test setup");
    assert!(password.is_some());
    assert!(password.expect("test setup").len() >= 24);
}

#[tokio::test]
async fn test_ensure_admin_user_noop_if_exists() {
    let store = lorica_config::ConfigStore::open_in_memory().expect("test setup");
    let first = ensure_admin_user(&store).expect("test setup");
    assert!(first.is_some());
    let second = ensure_admin_user(&store).expect("test setup");
    assert!(second.is_none());
}

// ---- JSON error format test ----

#[tokio::test]
async fn test_json_error_format() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/routes/nonexistent-id")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    // Verify error envelope structure
    assert!(json["error"].is_object());
    assert!(json["error"]["code"].is_string());
    assert!(json["error"]["message"].is_string());
}

/// Whether `response` expires the cookie 1.11.0 and earlier set,
/// `lorica_session` on `Path=/api`: a browser that still holds it keeps
/// sending it beside the session cookie until something expires it.
fn expires_the_pre_1_11_1_cookie(response: &http::Response<Body>) -> bool {
    response
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|cookie| {
            let mut parts = cookie.split(';').map(str::trim);
            parts.next() == Some("lorica_session=") && {
                let attributes: Vec<&str> = parts.collect();
                attributes.contains(&"Path=/api") && attributes.contains(&"Max-Age=0")
            }
        })
}

#[tokio::test]
async fn test_login_and_logout_expire_the_pre_1_11_1_cookie() {
    let (state, session_store, rate_limiter) = test_state().await;
    let password = {
        let store = state.store.lock().await;
        bootstrap_admin(&store)
    };
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::json!({"username": "admin", "password": password}).to_string(),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(expires_the_pre_1_11_1_cookie(&response));
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        extract_session_cookie(&response).expect("the session cookie still comes first")
    );

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/logout")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(expires_the_pre_1_11_1_cookie(&response));
}

// ---- Logout test ----

#[tokio::test]
async fn test_logout() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Logout
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/logout")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    // Verify session is invalidated
    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/routes")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ---- Certificate update test ----

#[tokio::test]
async fn test_certificate_update() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create certificate
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "domain": "example.com",
        "cert_pem": TEST_CERT_RSA_PEM,
        "key_pem": TEST_KEY_RSA_PEM
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/certificates")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let cert_id = json["data"]["id"].as_str().expect("test setup").to_string();
    let original_fingerprint = json["data"]["fingerprint"]
        .as_str()
        .expect("test setup")
        .to_string();

    // Update both cert_pem and key_pem to a different keypair so the
    // resulting bundle still satisfies the v1.5.3 SPKI-match invariant
    // (same loader the worker uses), while the leaf fingerprint
    // changes - swapping only one field of a valid bundle would
    // legitimately fail validation, which is the bug the invariant
    // was added to catch.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "domain": "updated.com",
        "cert_pem": TEST_CERT_EC_PEM,
        "key_pem": TEST_KEY_EC_PEM
    });

    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/certificates/{cert_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["domain"], "updated.com");
    assert_ne!(
        json["data"]["fingerprint"].as_str().expect("test setup"),
        original_fingerprint
    );
}

/// PUT /certificates/{id} that updates ONLY `cert_pem` must
/// re-validate the resulting `(new cert, existing key)` pair, NOT
/// just the new field on its own. Pre-v1.5.3 the API silently
/// landed an invalid bundle in the DB whenever an operator
/// renewed only one half ; the v1.5.3 work re-reads the existing
/// field from the store and validates the merged candidate. This
/// pin makes a future "stop reading the existing field" refactor
/// surface as a named regression instead of as a TLS DecryptError
/// alert weeks later in production.
#[tokio::test]
async fn test_certificate_update_cert_only_with_mismatched_keypair_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Seed with a valid RSA bundle (keypair A).
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "domain": "example.com",
        "cert_pem": TEST_CERT_RSA_PEM,
        "key_pem": TEST_KEY_RSA_PEM
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/certificates")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let cert_id = json["data"]["id"].as_str().expect("test setup").to_string();

    // PUT only `cert_pem` with a cert from a different keypair (the
    // EC SEC1 fixture). The existing key is RSA, so the merged
    // candidate (EC cert + RSA key) is SPKI-mismatched and must be
    // rejected with 400.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "cert_pem": TEST_CERT_EC_PEM
    });
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/certificates/{cert_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let msg = json["error"]["message"]
        .as_str()
        .expect("test setup")
        .to_lowercase();
    assert!(
        msg.contains("matching")
            || msg.contains("mismatch")
            || msg.contains("subjectpublickeyinfo"),
        "expected SPKI-mismatch diagnostic, got: {msg}"
    );
}

/// Same shape as `..._cert_only_...`, but the operator submits only
/// the new `key_pem` instead. The merged candidate `(existing cert,
/// new key)` is also SPKI-mismatched and must be rejected with 400.
#[tokio::test]
async fn test_certificate_update_key_only_with_mismatched_keypair_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Seed with the RSA bundle (keypair A).
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "domain": "example.com",
        "cert_pem": TEST_CERT_RSA_PEM,
        "key_pem": TEST_KEY_RSA_PEM
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/certificates")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let cert_id = json["data"]["id"].as_str().expect("test setup").to_string();

    // PUT only the EC key against the existing RSA cert.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "key_pem": TEST_KEY_EC_PEM
    });
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/certificates/{cert_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// `POST /api/v1/config/import` validates every `[[certificates]]`
/// row with the same loader the worker uses. A bulk import that
/// carries even one mismatched bundle must be rejected with 400
/// before any row touches the store, AND the error message must
/// name the offending domain so the operator can fix the source
/// TOML without bisecting the file. This pins the per-row error
/// prefix added in `lorica-api/src/config.rs::import_config`.
#[tokio::test]
async fn test_config_import_with_mismatched_cert_bundle_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Wrap PEMs in TOML triple-quoted strings so newlines round-trip
    // verbatim ; the loader needs the BEGIN/END framing intact.
    // The mismatched row pairs the RSA cert with the OTHER RSA key
    // (different keypair) - exactly the v1.5.3 incident shape.
    let toml_content = format!(
        r#"version = 1

[global_settings]
management_port = 9443
log_level = "info"
default_health_check_interval_s = 10

[[certificates]]
id = "cert-mismatched"
domain = "mismatched.example.com"
san_domains = []
fingerprint = "deadbeef"
cert_pem = """
{cert}"""
key_pem = """
{key}"""
issuer = "test"
not_before = "2025-01-01T00:00:00Z"
not_after = "2030-01-01T00:00:00Z"
is_acme = false
acme_auto_renew = false
created_at = "2025-01-01T00:00:00Z"
"#,
        cert = TEST_CERT_RSA_PEM,
        // Second RSA-2048 keypair - parses cleanly but does not
        // match `TEST_CERT_RSA_PEM`'s SPKI.
        key = include_str!("../../lorica-tls/tests/test-key-rsa-pkcs1-other.pem"),
    );

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "toml_content": toml_content });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/config/import")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let msg = json["error"]["message"]
        .as_str()
        .expect("test setup")
        .to_string();
    // The per-row prefix MUST surface the originating domain so the
    // operator can fix the TOML without bisecting the file.
    assert!(
        msg.contains("mismatched.example.com"),
        "import error must name the offending domain ; got: {msg}"
    );
    assert!(
        msg.to_lowercase().contains("matching")
            || msg.to_lowercase().contains("mismatch")
            || msg.to_lowercase().contains("subjectpublickeyinfo"),
        "import error must carry the SPKI-mismatch diagnostic ; got: {msg}"
    );

    // No row should have landed in the store - the gate is supposed
    // to fire before `import_to_store`.
    let store = state.store.lock().await;
    let certs = store.list_certificates().expect("list_certificates");
    assert!(
        certs.iter().all(|c| c.domain != "mismatched.example.com"),
        "rejected import must not have written the cert row : {certs:?}"
    );
}

// ---- Self-signed certificate generation test ----

/// A failed renewal stops showing once it no longer describes the
/// certificate: made on a leaf the certificate no longer serves, whatever
/// replaced it and whatever its `notBefore`, after the PEM is replaced,
/// after auto-renew is turned off.
#[tokio::test]
async fn a_failed_renewal_stops_showing_once_superseded() {
    use lorica_config::models::{CertificateRenewal, RenewalOutcome};
    let (state, sessions, limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    let response = send(
        &state,
        &sessions,
        &limiter,
        "POST",
        "/api/v1/certificates/self-signed",
        &admin,
        Some(serde_json::json!({ "domain": "renewal.example.com" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let id = body_json(response).await["data"]["id"]
        .as_str()
        .expect("an id")
        .to_string();
    let cert_pem = {
        let store = state.store.lock().await;
        let mut cert = store.get_certificate(&id).expect("reads").expect("stored");
        cert.acme_auto_renew = true;
        store.update_certificate(&cert).expect("test setup");
        cert.cert_pem
    };
    // Another leaf landing on the row without going through a write
    // that forgets the record: an import, or a renewal under 1.11.1.
    // Its `notBefore` is backdated before the failure, as Let's Encrypt
    // backdates it.
    let replace_leaf = |fingerprint: &'static str| {
        let state = state.clone();
        let id = id.clone();
        async move {
            let store = state.store.lock().await;
            let mut cert = store.get_certificate(&id).expect("reads").expect("stored");
            cert.fingerprint = fingerprint.to_string();
            cert.not_before = chrono::Utc::now() - chrono::TimeDelta::hours(1);
            store.update_certificate(&cert).expect("test setup");
        }
    };
    let fail_at = |attempted_at: chrono::DateTime<chrono::Utc>| {
        let state = state.clone();
        let id = id.clone();
        async move {
            state
                .store
                .lock()
                .await
                .record_certificate_renewal(&CertificateRenewal {
                    certificate_id: id,
                    attempted_at,
                    outcome: RenewalOutcome::Failed,
                    error_class: Some("order".into()),
                })
                .expect("test setup: recorded");
        }
    };
    let shown = |state: AppState, admin: String, id: String| {
        let (sessions, limiter) = (sessions.clone(), limiter.clone());
        async move {
            let response = send(
                &state,
                &sessions,
                &limiter,
                "GET",
                "/api/v1/certificates",
                &admin,
                None,
            )
            .await;
            let body = body_json(response).await;
            body["data"]["certificates"]
                .as_array()
                .expect("a list")
                .iter()
                .find(|cert| cert["id"] == id.as_str())
                .expect("listed")["last_renewal"]
                .clone()
        }
    };

    fail_at(chrono::Utc::now()).await;
    assert_eq!(
        shown(state.clone(), admin.clone(), id.clone()).await["outcome"],
        "failed"
    );
    replace_leaf("next-leaf").await;
    assert!(
        shown(state.clone(), admin.clone(), id.clone())
            .await
            .is_null(),
        "a failure on a leaf since replaced"
    );
    fail_at(chrono::Utc::now()).await;
    assert_eq!(
        shown(state.clone(), admin.clone(), id.clone()).await["outcome"],
        "failed",
        "a failure on the leaf in service"
    );

    let uri = format!("/api/v1/certificates/{id}");
    let response = send(
        &state,
        &sessions,
        &limiter,
        "PUT",
        &uri,
        &admin,
        Some(serde_json::json!({ "acme_auto_renew": false })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        shown(state.clone(), admin.clone(), id.clone())
            .await
            .is_null(),
        "auto-renew turned off"
    );

    fail_at(chrono::Utc::now()).await;
    let response = send(
        &state,
        &sessions,
        &limiter,
        "PUT",
        &uri,
        &admin,
        Some(serde_json::json!({ "cert_pem": cert_pem })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        shown(state.clone(), admin.clone(), id.clone())
            .await
            .is_null(),
        "the PEM replaced"
    );
}

/// A domain outside the hostname charset is refused by every write that
/// sets one (it names the certificate's export directory, whose ACL is
/// matched on it), while a row stored before the rule keeps its domain
/// through an update that does not change it.
#[tokio::test]
async fn a_certificate_domain_outside_the_hostname_charset_is_refused() {
    let (state, sessions, limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    let refused = "victim.example!";

    let response = send(
        &state,
        &sessions,
        &limiter,
        "POST",
        "/api/v1/certificates/self-signed",
        &admin,
        Some(serde_json::json!({ "domain": refused })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "self-signed");

    let response = send(
        &state,
        &sessions,
        &limiter,
        "POST",
        "/api/v1/certificates",
        &admin,
        Some(serde_json::json!({ "domain": refused, "cert_pem": "x", "key_pem": "y" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "upload");

    let response = send(
        &state,
        &sessions,
        &limiter,
        "POST",
        "/api/v1/certificates/self-signed",
        &admin,
        Some(serde_json::json!({ "domain": "legacy.example.com" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let id = body_json(response).await["data"]["id"]
        .as_str()
        .expect("an id")
        .to_string();
    let uri = format!("/api/v1/certificates/{id}");

    let response = send(
        &state,
        &sessions,
        &limiter,
        "PUT",
        &uri,
        &admin,
        Some(serde_json::json!({ "domain": refused })),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "a changed domain"
    );

    let legacy = "legacy_name.example.com";
    {
        let store = state.store.lock().await;
        let mut cert = store.get_certificate(&id).expect("reads").expect("stored");
        cert.domain = legacy.into();
        store
            .update_certificate(&cert)
            .expect("test setup: a row from before the rule");
    }
    let response = send(
        &state,
        &sessions,
        &limiter,
        "PUT",
        &uri,
        &admin,
        Some(serde_json::json!({ "domain": legacy })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "the domain it keeps");
    let response = send(
        &state,
        &sessions,
        &limiter,
        "GET",
        "/api/v1/certificates",
        &admin,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "the list reads the row");
}

#[tokio::test]
async fn test_generate_self_signed_certificate() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "domain": "localhost"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/certificates/self-signed")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["domain"], "localhost");
    // rcgen self-signed certs use "rcgen self signed cert" as issuer CN
    assert!(!json["data"]["issuer"]
        .as_str()
        .expect("test setup")
        .is_empty());
    assert!(!json["data"]["fingerprint"]
        .as_str()
        .expect("test setup")
        .is_empty());

    // Verify it's in the list
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/certificates")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(
        json["data"]["certificates"]
            .as_array()
            .expect("test setup")
            .len(),
        1
    );

    // The key is P-256 whatever rcgen's default is: 0.14.12 moved
    // `KeyPair::generate` to P-384 in a patch release.
    let stored = state
        .store
        .lock()
        .await
        .list_certificates()
        .expect("test setup");
    let key = rcgen::KeyPair::from_pem(&stored[0].key_pem).expect("stored key parses");
    assert_eq!(key.algorithm(), &rcgen::PKCS_ECDSA_P256_SHA256);

    // Verify detail contains valid PEM
    let cert_id = json["data"]["certificates"][0]["id"]
        .as_str()
        .expect("test setup")
        .to_string();
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/certificates/{cert_id}"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let cert_pem = json["data"]["cert_pem"].as_str().expect("test setup");
    assert!(cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(cert_pem.contains("-----END CERTIFICATE-----"));
}

// ---- Logs Endpoint Tests ----

#[tokio::test]
async fn test_logs_endpoint_empty() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/logs")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["total"], 0);
    assert!(json["data"]["entries"]
        .as_array()
        .expect("test setup")
        .is_empty());
}

#[tokio::test]
async fn test_logs_endpoint_with_entries() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Push some log entries
    use crate::logs::LogEntry;
    for i in 1..=3 {
        state.log_buffer.push(LogEntry {
            id: 0,
            timestamp: format!("2026-01-0{i}T00:00:00Z"),
            method: "GET".into(),
            path: format!("/path{i}"),
            host: "example.com".into(),
            status: 200,
            latency_ms: 10,
            backend: "10.0.0.1:8080".into(),
            error: None,
            client_ip: String::new(),
            is_xff: false,
            xff_proxy_ip: String::new(),
            source: String::new(),
            request_id: String::new(),
        });
    }

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/logs")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["total"], 3);
    assert_eq!(
        json["data"]["entries"]
            .as_array()
            .expect("test setup")
            .len(),
        3
    );
}

#[tokio::test]
async fn test_logs_endpoint_filtering() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    use crate::logs::LogEntry;
    state.log_buffer.push(LogEntry {
        id: 0,
        timestamp: "2026-01-01T00:00:00Z".into(),
        method: "GET".into(),
        path: "/ok".into(),
        host: "example.com".into(),
        status: 200,
        latency_ms: 10,
        backend: "10.0.0.1:8080".into(),
        error: None,
        client_ip: String::new(),
        is_xff: false,
        xff_proxy_ip: String::new(),
        source: String::new(),
        request_id: String::new(),
    });
    state.log_buffer.push(LogEntry {
        id: 0,
        timestamp: "2026-01-01T00:00:01Z".into(),
        method: "POST".into(),
        path: "/error".into(),
        host: "other.com".into(),
        status: 500,
        latency_ms: 50,
        backend: "10.0.0.2:8080".into(),
        error: Some("internal error".into()),
        client_ip: String::new(),
        is_xff: false,
        xff_proxy_ip: String::new(),
        source: String::new(),
        request_id: String::new(),
    });

    // Filter by route
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/logs?route=other.com")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["total"], 1);

    // Filter by search
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/logs?search=internal")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["total"], 1);
    assert_eq!(json["data"]["entries"][0]["status"], 500);
}

#[tokio::test]
async fn test_clear_logs_endpoint() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    use crate::logs::LogEntry;
    state.log_buffer.push(LogEntry {
        id: 0,
        timestamp: "2026-01-01T00:00:00Z".into(),
        method: "GET".into(),
        path: "/".into(),
        host: "example.com".into(),
        status: 200,
        latency_ms: 5,
        backend: "10.0.0.1:8080".into(),
        error: None,
        client_ip: String::new(),
        is_xff: false,
        xff_proxy_ip: String::new(),
        source: String::new(),
        request_id: String::new(),
    });

    // Clear logs
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/v1/logs")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    // Verify empty
    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/logs")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["total"], 0);
}

#[tokio::test]
async fn test_logs_endpoint_status_range() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    use crate::logs::LogEntry;
    for (status, path) in [(200, "/ok"), (301, "/redir"), (404, "/miss"), (500, "/err")] {
        state.log_buffer.push(LogEntry {
            id: 0,
            timestamp: "2026-01-01T00:00:00Z".into(),
            method: "GET".into(),
            path: path.into(),
            host: "test.com".into(),
            status,
            latency_ms: 5,
            backend: "10.0.0.1:80".into(),
            error: None,
            client_ip: String::new(),
            is_xff: false,
            xff_proxy_ip: String::new(),
            source: String::new(),
            request_id: String::new(),
        });
    }

    // Filter 4xx-5xx
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/logs?status_min=400")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["total"], 2);
}

#[tokio::test]
async fn test_logs_endpoint_time_range() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    use crate::logs::LogEntry;
    state.log_buffer.push(LogEntry {
        id: 0,
        timestamp: "2026-01-01T10:00:00Z".into(),
        method: "GET".into(),
        path: "/old".into(),
        host: "test.com".into(),
        status: 200,
        latency_ms: 5,
        backend: "10.0.0.1:80".into(),
        error: None,
        client_ip: String::new(),
        is_xff: false,
        xff_proxy_ip: String::new(),
        source: String::new(),
        request_id: String::new(),
    });
    state.log_buffer.push(LogEntry {
        id: 0,
        timestamp: "2026-01-01T15:00:00Z".into(),
        method: "GET".into(),
        path: "/new".into(),
        host: "test.com".into(),
        status: 200,
        latency_ms: 5,
        backend: "10.0.0.1:80".into(),
        error: None,
        client_ip: String::new(),
        is_xff: false,
        xff_proxy_ip: String::new(),
        source: String::new(),
        request_id: String::new(),
    });

    // Filter: only entries from 12:00 onwards
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/logs?time_from=2026-01-01T12:00:00Z")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["total"], 1);
    assert_eq!(json["data"]["entries"][0]["path"], "/new");
}

#[tokio::test]
async fn test_logs_endpoint_limit_and_after_id() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    use crate::logs::LogEntry;
    for i in 1..=10 {
        state.log_buffer.push(LogEntry {
            id: 0,
            timestamp: format!("2026-01-01T00:00:{:02}Z", i),
            method: "GET".into(),
            path: format!("/p{i}"),
            host: "test.com".into(),
            status: 200,
            latency_ms: 5,
            backend: "10.0.0.1:80".into(),
            error: None,
            client_ip: String::new(),
            is_xff: false,
            xff_proxy_ip: String::new(),
            source: String::new(),
            request_id: String::new(),
        });
    }

    // Limit to 3
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/logs?limit=3")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["total"], 10);
    assert_eq!(
        json["data"]["entries"]
            .as_array()
            .expect("test setup")
            .len(),
        3
    );

    // after_id: only entries after ID 5
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/logs?after_id=5")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["total"], 5);
}

// ---- System Endpoint Tests ----

#[tokio::test]
async fn test_system_endpoint() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/system")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");

    // Verify structure
    assert!(
        json["data"]["host"]["cpu_count"]
            .as_u64()
            .expect("test setup")
            > 0
    );
    assert!(
        json["data"]["host"]["memory_total_bytes"]
            .as_u64()
            .expect("test setup")
            > 0
    );
    assert!(json["data"]["proxy"]["version"].is_string());
    assert!(json["data"]["proxy"]["uptime_seconds"].as_u64().is_some());
    assert!(json["data"]["process"]["memory_bytes"].as_u64().is_some());
    // The proxy pid is surfaced so an operator can confirm a hot
    // binary upgrade took effect (Story 8.4 IV3). In-process tests run
    // in the same process as the handler, so it equals our own pid.
    assert_eq!(
        json["data"]["proxy"]["pid"].as_u64(),
        Some(u64::from(std::process::id()))
    );
}

// ---- Settings Endpoint Tests ----

#[tokio::test]
async fn test_get_settings_defaults() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/settings")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["management_port"], 9443);
    assert_eq!(json["data"]["log_level"], "info");
    assert_eq!(json["data"]["default_health_check_interval_s"], 10);
}

#[tokio::test]
async fn test_update_settings() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "log_level": "debug",
        "default_health_check_interval_s": 30
    });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["log_level"], "debug");
    assert_eq!(json["data"]["default_health_check_interval_s"], 30);
    assert_eq!(json["data"]["management_port"], 9443);
}

// ---- PROXY protocol settings (Story 12.8) ----

/// `PUT /api/v1/settings` with `body`, answering the status and the raw
/// response body.
async fn put_settings(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
    cookie: &str,
    body: serde_json::Value,
) -> (StatusCode, String) {
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", cookie)
        .body(Body::from(body.to_string()))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn test_proxy_protocol_settings_default_off_on_get() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/settings")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["proxy_protocol_http"], "off");
    assert_eq!(json["data"]["proxy_protocol_https"], "off");
    assert_eq!(
        json["data"]["proxy_protocol_trusted_cidrs"],
        serde_json::json!([])
    );
}

#[tokio::test]
async fn test_proxy_protocol_settings_are_written_together_and_read_back() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let (status, body) = put_settings(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        serde_json::json!({
            "proxy_protocol_http": "optional",
            "proxy_protocol_https": "required",
            "proxy_protocol_trusted_cidrs": ["10.0.0.0/24", "192.0.2.10"],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("test setup");
    assert_eq!(json["data"]["proxy_protocol_http"], "optional");
    assert_eq!(json["data"]["proxy_protocol_https"], "required");

    let stored = state
        .store
        .lock()
        .await
        .get_global_settings()
        .expect("test setup");
    assert_eq!(
        stored.proxy_protocol_http,
        lorica_config::models::ProxyProtocolMode::Optional
    );
    assert_eq!(
        stored.proxy_protocol_https,
        lorica_config::models::ProxyProtocolMode::Required
    );
    assert_eq!(
        stored.proxy_protocol_trusted_cidrs,
        ["10.0.0.0/24", "192.0.2.10"]
    );
}

#[tokio::test]
async fn test_proxy_protocol_trust_list_refuses_a_slash_zero_of_either_family() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    for slash_zero in ["0.0.0.0/0", "::/0"] {
        let (status, body) = put_settings(
            &state,
            &session_store,
            &rate_limiter,
            &cookie,
            serde_json::json!({ "proxy_protocol_trusted_cidrs": ["192.0.2.10", slash_zero] }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{slash_zero}: {body}");
        assert!(body.contains("proxy_protocol_trusted_cidrs"), "{body}");
    }
    let stored = state
        .store
        .lock()
        .await
        .get_global_settings()
        .expect("test setup");
    assert!(stored.proxy_protocol_trusted_cidrs.is_empty());
}

#[tokio::test]
async fn test_proxy_protocol_mode_on_with_no_trusted_peer_is_refused() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let put = |body: serde_json::Value| {
        let (state, session_store, rate_limiter, cookie) = (
            state.clone(),
            session_store.clone(),
            rate_limiter.clone(),
            cookie.clone(),
        );
        async move { put_settings(&state, &session_store, &rate_limiter, &cookie, body).await }
    };

    // In one request: a mode on, the list left empty.
    for field in ["proxy_protocol_http", "proxy_protocol_https"] {
        for mode in ["required", "optional"] {
            let (status, body) = put(serde_json::json!({ field: mode })).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field}={mode}: {body}");
            assert!(body.contains("proxy_protocol_trusted_cidrs"), "{body}");
            assert!(body.contains(field), "{body}");
        }
    }
    // In one request, a mode on with a list that holds only blanks.
    let (status, _) = put(serde_json::json!({
        "proxy_protocol_https": "required",
        "proxy_protocol_trusted_cidrs": ["  "],
    }))
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Across two requests: the list first, then the mode, is accepted.
    let (status, body) =
        put(serde_json::json!({ "proxy_protocol_trusted_cidrs": ["10.0.0.0/24"] })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = put(serde_json::json!({ "proxy_protocol_https": "required" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Clearing the list while a mode is on is refused, and nothing moves.
    let (status, body) = put(serde_json::json!({ "proxy_protocol_trusted_cidrs": [] })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let stored = state
        .store
        .lock()
        .await
        .get_global_settings()
        .expect("test setup");
    assert_eq!(stored.proxy_protocol_trusted_cidrs, ["10.0.0.0/24"]);

    // Turning the mode off and clearing the list in one request is fine.
    let (status, body) = put(serde_json::json!({
        "proxy_protocol_https": "off",
        "proxy_protocol_trusted_cidrs": [],
    }))
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn test_proxy_protocol_mode_outside_the_enum_is_refused() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let (status, body) = put_settings(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        serde_json::json!({ "proxy_protocol_http": "sometimes" }),
    )
    .await;
    assert!(status.is_client_error(), "{status}: {body}");
}

#[tokio::test]
async fn test_get_settings_scrubs_bot_hmac_secret_hex_when_set() {
    // v1.5.1 audit H-1 + followup : when the bot HMAC secret is
    // populated, GET /api/v1/settings must surface the
    // `**REDACTED**` sentinel (parity with the TOML export) so
    // a consumer can tell "secret in place but masked" apart
    // from "secret never initialised". The raw hex must never
    // appear in the response body.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let secret_hex = "a".repeat(64);
    {
        let s = state.store.lock().await;
        let mut cur = s.get_global_settings().expect("test setup");
        cur.bot_hmac_secret_hex = secret_hex.clone();
        s.update_global_settings(&cur).expect("test setup");
    }

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/settings")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(
        json["data"]["bot_hmac_secret_hex"], "**REDACTED**",
        "non-empty secret must surface the REDACTED sentinel"
    );
    assert!(
        !body
            .windows(secret_hex.len())
            .any(|w| w == secret_hex.as_bytes()),
        "raw hex must not appear anywhere in the response body"
    );
    // Sanity : an unrelated field is still present.
    assert_eq!(json["data"]["management_port"], 9443);
}

#[tokio::test]
async fn test_put_settings_response_masks_every_secret() {
    // Story 9.8 QA (CWE-200): the PUT /api/v1/settings response used
    // to return the merged row unmasked, handing back the raw bot
    // HMAC secret, scrape token, syslog mTLS client key and OTLP auth
    // header on every save. The response must mask all four exactly
    // like GET does, and none of the raw bytes may appear anywhere in
    // the body.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let secret_hex = "b".repeat(64);
    let scrape_token = "scrape-token-secret-42".to_string();
    let syslog_key = "-----BEGIN PRIVATE KEY-----\nsyslogsinkkey".to_string();
    let otlp_auth = "Bearer otlp-sink-token-42".to_string();
    {
        let s = state.store.lock().await;
        let mut cur = s.get_global_settings().expect("test setup");
        cur.bot_hmac_secret_hex = secret_hex.clone();
        cur.prometheus_scrape_token = Some(scrape_token.clone());
        cur.syslog_tls_client_key_pem = Some(syslog_key.clone());
        cur.otlp_logs_auth_header = Some(otlp_auth.clone());
        s.update_global_settings(&cur).expect("test setup");
    }

    let router = app(state, session_store, rate_limiter);
    // A minimal no-op PATCH: every field absent, so nothing changes
    // and the handler returns the (masked) merged row.
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Cookie", &cookie)
        .header("Content-Type", "application/json")
        .body(Body::from("{}"))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["bot_hmac_secret_hex"], "**REDACTED**");
    assert_eq!(json["data"]["prometheus_scrape_token"], "**REDACTED**");
    assert_eq!(json["data"]["syslog_tls_client_key_pem"], "**REDACTED**");
    assert_eq!(json["data"]["otlp_logs_auth_header"], "**REDACTED**");
    for raw in [
        secret_hex.as_bytes(),
        scrape_token.as_bytes(),
        b"syslogsinkkey".as_slice(),
        otlp_auth.as_bytes(),
    ] {
        assert!(
            !body.windows(raw.len()).any(|w| w == raw),
            "raw secret bytes must not appear anywhere in the PUT response body"
        );
    }
}

#[tokio::test]
async fn test_get_settings_returns_empty_bot_hmac_when_not_initialised() {
    // v1.5.1 audit H-1 followup : when the bot HMAC secret has
    // never been generated (fresh store, or import of an export
    // with the field already empty), GET /api/v1/settings returns
    // an empty string (NOT the REDACTED sentinel) so the consumer
    // can tell the difference from a masked-but-set secret. A
    // fresh `test_state` boot has no secret seeded, so the default
    // path covers this case.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/settings")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(
        json["data"]["bot_hmac_secret_hex"], "",
        "uninitialised secret must surface as empty string, not the REDACTED sentinel"
    );
}

#[tokio::test]
async fn test_get_settings_masks_prometheus_scrape_token() {
    // Story 8.8 AC #4: a configured Prometheus scrape token grants
    // unauthenticated /metrics access when `metrics_require_auth` is on,
    // so GET /api/v1/settings must surface the REDACTED sentinel and
    // never the raw token.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let token = "s3cr3t-scrape-token-value";
    {
        let s = state.store.lock().await;
        let mut cur = s.get_global_settings().expect("test setup");
        cur.prometheus_scrape_token = Some(token.to_string());
        s.update_global_settings(&cur).expect("test setup");
    }

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/settings")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["prometheus_scrape_token"], "**REDACTED**");
    assert!(
        !body.windows(token.len()).any(|w| w == token.as_bytes()),
        "raw scrape token must not appear anywhere in the response body"
    );
}

#[tokio::test]
async fn test_update_settings_scrape_token_sentinel_round_trip() {
    // The masked GET returns `**REDACTED**`; a dashboard PUT that echoes
    // that sentinel must leave the stored token untouched, a fresh value
    // must overwrite it, and an empty string must clear it.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let original = "original-scrape-token";
    {
        let s = state.store.lock().await;
        let mut cur = s.get_global_settings().expect("test setup");
        cur.prometheus_scrape_token = Some(original.to_string());
        s.update_global_settings(&cur).expect("test setup");
    }

    let put_token = |value: serde_json::Value| {
        let state = state.clone();
        let session_store = session_store.clone();
        let rate_limiter = rate_limiter.clone();
        let cookie = cookie.clone();
        async move {
            let router = app(state, session_store, rate_limiter);
            let body = serde_json::json!({ "prometheus_scrape_token": value });
            let req = Request::builder()
                .method("PUT")
                .uri("/api/v1/settings")
                .header("Content-Type", "application/json")
                .header("Cookie", &cookie)
                .body(Body::from(body.to_string()))
                .expect("test setup");
            router.oneshot(req).await.expect("test setup").status()
        }
    };

    // Echoing the sentinel leaves the token unchanged.
    assert_eq!(
        put_token(serde_json::json!("**REDACTED**")).await,
        StatusCode::OK
    );
    {
        let s = state.store.lock().await;
        assert_eq!(
            s.get_global_settings()
                .expect("test setup")
                .prometheus_scrape_token
                .as_deref(),
            Some(original)
        );
    }

    // A fresh value overwrites.
    assert_eq!(
        put_token(serde_json::json!("rotated-token")).await,
        StatusCode::OK
    );
    {
        let s = state.store.lock().await;
        assert_eq!(
            s.get_global_settings()
                .expect("test setup")
                .prometheus_scrape_token
                .as_deref(),
            Some("rotated-token")
        );
    }

    // An empty string clears it.
    assert_eq!(put_token(serde_json::json!("")).await, StatusCode::OK);
    {
        let s = state.store.lock().await;
        assert_eq!(
            s.get_global_settings()
                .expect("test setup")
                .prometheus_scrape_token,
            None
        );
    }
}

#[tokio::test]
async fn test_update_settings_rejects_cert_warning_not_above_critical() {
    // Backlog #48 cross-field invariant: the warning threshold must fire
    // before the critical one. Both values are within their per-field
    // bounds, so the 400 must come from the cross-field check.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "cert_warning_days": 3, "cert_critical_days": 7 });
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(body.to_string()))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("cert_warning_days") && text.contains("cert_critical_days"),
        "the 400 must name the inverted cert-day pair, got: {text}"
    );
}

#[tokio::test]
async fn test_update_settings_rejects_flood_strict_ge_threshold() {
    // Backlog #48 cross-field invariant: strict flood mode is a tighter
    // cap than the plain threshold when both are set, but `0` strict is
    // "auto" and exempt.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // strict == threshold -> rejected.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "flood_threshold_rps": 100, "flood_strict_rps": 100 });
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(body.to_string()))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // strict == 0 (auto) with a threshold set -> accepted.
    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "flood_threshold_rps": 100, "flood_strict_rps": 0 });
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(body.to_string()))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_dns_provider_credentials_never_returned() {
    // dns_providers promises credentials are never surfaced: a leaked
    // Cloudflare API token would let anyone edit the zone. Create one,
    // then assert neither the create response nor the list body carries
    // the raw token.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let secret = "cloudflare-secret-token-xyz";
    let create_body = serde_json::json!({
        "name": "cf-zone",
        "provider_type": "cloudflare",
        "config": { "api_token": secret, "zone_id": "zone-123" }
    });

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/dns-providers")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(create_body.to_string()))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    assert!(
        !created
            .windows(secret.len())
            .any(|w| w == secret.as_bytes()),
        "create response must not echo the raw credential"
    );

    // The list must surface provider metadata but never the secret.
    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/dns-providers")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["dns_providers"][0]["name"], "cf-zone");
    assert!(
        !body.windows(secret.len()).any(|w| w == secret.as_bytes()),
        "list response must not carry the raw credential"
    );
}

#[tokio::test]
async fn test_dns_provider_aliyun_config_accepted() {
    // The aliyun provider maps its two-part AccessKey credential onto
    // the generic dns01 config; both the create validation and the
    // challenger-build behind /test must accept it.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let create_body = serde_json::json!({
        "name": "aliyun-zone",
        "provider_type": "aliyun",
        "config": {
            "aliyun_access_key_id": "LTAI5tExampleKeyId",
            "aliyun_access_key_secret": "ExampleKeySecret"
        }
    });
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/dns-providers")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(create_body.to_string()))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let provider_id = json["data"]["id"].as_str().expect("test setup");

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/dns-providers/{provider_id}/test"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    // A missing AccessKey secret is refused at create time.
    let create_body = serde_json::json!({
        "name": "aliyun-incomplete",
        "provider_type": "aliyun",
        "config": { "aliyun_access_key_id": "LTAI5tExampleKeyId" }
    });
    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/dns-providers")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(create_body.to_string()))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let message = json["error"]["message"].as_str().expect("test setup");
    assert!(
        message.contains("aliyun_access_key_secret"),
        "error must name the missing field: {message}"
    );
}

#[tokio::test]
async fn test_update_settings_invalid_log_level() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "log_level": "invalid" });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_update_settings_otlp_service_name_rejects_control_chars() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    // LF inside the service name - rejected by the new validator
    // added in Batch 6 so a pasted binary blob can't reach the OTel
    // exporter as-is.
    let body = serde_json::json!({ "otlp_service_name": "bad\nname" });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert!(json["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("control character"));
}

#[tokio::test]
async fn test_update_settings_sla_purge_retention_cap() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "sla_purge_retention_days": 5000 });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn test_update_settings_automation_allowed_cidrs_rejects_a_typo() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    // The automation listener refuses to open on an allowlist it
    // cannot parse, and it is read at boot. A typo caught here costs
    // the operator one retry; the same typo stored costs them a
    // listener that does not come back after the next restart.
    let body = serde_json::json!({
        "automation_allowed_cidrs": ["10.0.0.0/8", "10.0.0.0/33"]
    });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let payload = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&payload).expect("test setup");
    let message = json["error"]["message"].as_str().unwrap_or("");
    // The message names the field and the offending entry: an
    // allowlist is a list, and "one of them is wrong" is not enough
    // to act on.
    assert!(message.contains("automation_allowed_cidrs"), "{message}");
    assert!(message.contains("10.0.0.0/33"), "{message}");

    // Nothing was stored: the write is all-or-nothing, so the good
    // entry did not land either.
    let stored = state
        .store
        .lock()
        .await
        .get_global_settings()
        .expect("test setup");
    assert!(stored.automation_allowed_cidrs.is_empty());
}

#[tokio::test]
async fn test_update_settings_automation_allowed_cidrs_roundtrip() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    // A bare address beside a CIDR: the listener promotes it to a
    // single-host network, so the API must accept both spellings.
    let body = serde_json::json!({
        "automation_allowed_cidrs": ["10.0.0.0/8", "192.0.2.10"]
    });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/settings")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let payload = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&payload).expect("test setup");
    assert_eq!(
        json["data"]["automation_allowed_cidrs"],
        serde_json::json!(["10.0.0.0/8", "192.0.2.10"])
    );
}

#[tokio::test]
async fn test_update_settings_cert_export_roundtrip() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "cert_export_enabled": true,
        "cert_export_dir": "/var/lib/lorica/exported-certs",
        "cert_export_owner_uid": 1001,
        "cert_export_group_gid": 2001,
        "cert_export_file_mode": 0o640,
        "cert_export_dir_mode": 0o750,
    });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let payload = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&payload).expect("test setup");
    // Handler returns the full GlobalSettings doc under the
    // standard "data" envelope. Assert each cert_export field
    // round-tripped with the posted value.
    assert_eq!(json["data"]["cert_export_enabled"], true);
    assert_eq!(
        json["data"]["cert_export_dir"].as_str(),
        Some("/var/lib/lorica/exported-certs")
    );
    assert_eq!(json["data"]["cert_export_owner_uid"], 1001);
    assert_eq!(json["data"]["cert_export_group_gid"], 2001);
    assert_eq!(json["data"]["cert_export_file_mode"], 0o640);
    assert_eq!(json["data"]["cert_export_dir_mode"], 0o750);
}

#[tokio::test]
async fn test_update_settings_upgrade_signing_pubkey_path_roundtrip() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "upgrade_signing_pubkey_path": "/etc/lorica/upgrade-signing.pub",
    });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let payload = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&payload).expect("test setup");
    // The PUT response echoes the full GlobalSettings doc; assert the
    // signing-key path round-tripped through the store.
    assert_eq!(
        json["data"]["upgrade_signing_pubkey_path"].as_str(),
        Some("/etc/lorica/upgrade-signing.pub")
    );

    // Confirm it is actually persisted (not just reflected back).
    let stored = {
        let s = state.store.lock().await;
        s.get_global_settings().expect("test setup")
    };
    assert_eq!(
        stored.upgrade_signing_pubkey_path.as_deref(),
        Some("/etc/lorica/upgrade-signing.pub")
    );
}

#[tokio::test]
async fn test_update_settings_cert_export_rejects_relative_dir() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "cert_export_dir": "var/lib/lorica" });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert!(json["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("absolute path"));
}

#[tokio::test]
async fn test_update_settings_cert_export_rejects_traversal_dir() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "cert_export_dir": "/var/lib/../etc/shadow" });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert!(json["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("traversal"));
}

#[tokio::test]
async fn test_update_settings_cert_export_rejects_mode_out_of_range() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    // 0o1000 = 512 = one bit past the 9 permission bits.
    let body = serde_json::json!({ "cert_export_file_mode": 0o1000 });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert!(json["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("9 permission bits"));
}

#[tokio::test]
async fn test_update_settings_cert_export_clears_dir_on_empty_string() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // First set a dir so we can observe the clear.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "cert_export_dir": "/tmp/lorica-export" });
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    // Now clear it with an empty string - the field should flip
    // back to null (None on the backend) instead of "unchanged".
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "cert_export_dir": "" });
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let payload = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&payload).expect("test setup");
    assert!(json["data"]["cert_export_dir"].is_null());
}

#[tokio::test]
async fn test_rate_limit_settings_bucket_returns_429_after_limit() {
    // PUT /api/v1/settings is capped at 30/60s per account (v1.5.0 A.3,
    // relaxed from the initial 10/60s after the e2e smoke flagged
    // realistic operator activity on the /settings endpoint under
    // test-isolation). Drive 31 PUTs from the same (simulated)
    // client and assert the 31st returns 429 with a Retry-After
    // header.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let body = serde_json::json!({ "log_level": "info" });
    for i in 0..30 {
        let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
        let req = Request::builder()
            .method("PUT")
            .uri("/api/v1/settings")
            .header("Content-Type", "application/json")
            .header("Cookie", &cookie)
            .body(Body::from(
                serde_json::to_string(&body).expect("test setup"),
            ))
            .expect("test setup");
        let response = router.oneshot(req).await.expect("test setup");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "request {i} within budget should be 200"
        );
    }

    // 11th request over the limit -> 429 + Retry-After.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry = response
        .headers()
        .get("Retry-After")
        .and_then(|v| v.to_str().ok())
        .expect("Retry-After header present on 429");
    let retry_seconds: u64 = retry.parse().expect("Retry-After is a number");
    assert!(
        (1..=60).contains(&retry_seconds),
        "Retry-After {retry_seconds} out of [1, 60]"
    );
}

#[tokio::test]
async fn test_rate_limit_buckets_are_isolated() {
    // Exhausting the settings bucket (10/60s) must NOT affect the
    // routes CRUD bucket (100/60s). Each state-mutating endpoint
    // carries its own bucket so a flood on one does not block the
    // operator from fixing the config elsewhere.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Exhaust the settings bucket (30/60s).
    let body = serde_json::json!({ "log_level": "info" });
    for _ in 0..=30 {
        let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
        let req = Request::builder()
            .method("PUT")
            .uri("/api/v1/settings")
            .header("Content-Type", "application/json")
            .header("Cookie", &cookie)
            .body(Body::from(
                serde_json::to_string(&body).expect("test setup"),
            ))
            .expect("test setup");
        let _ = router.oneshot(req).await;
    }

    // routes_cud bucket should still have budget: a GET /routes
    // (no bucket) + a POST /routes returns a normal 201/400, not
    // a 429. Skip the 400-prone full payload; a GET is enough to
    // prove the router still serves the authenticated session.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/routes")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_ne!(
        response.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "GET /routes must not be rate limited by the settings bucket"
    );
}

#[tokio::test]
async fn test_per_route_body_limit_rejects_oversize_payload() {
    // Global default is 1 MiB (v1.5.0 A.4). `POST /api/v1/waf/rules/
    // custom` has a per-route override at 8 KiB because a
    // ModSecurity rule is never legitimately that large. A payload
    // just above that override must land as 413 Payload Too Large
    // without reaching the handler.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Build a JSON body > 8 KiB. The handler would normally need
    // real WAF-rule fields ; the body here is padded garbage that
    // axum rejects BEFORE entering the handler (413 from the body
    // limit, not 400 from validation).
    let padding = "A".repeat(9 * 1024);
    let body = format!("{{\"description\":\"{padding}\"}}");

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/waf/rules/custom")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(body))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(
        response.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "body over 8 KiB should be rejected with 413"
    );
}

#[tokio::test]
async fn test_global_body_limit_applied_to_unbounded_routes() {
    // Routes without a per-route body-limit override fall back on
    // the global 1 MiB ceiling. Drive a 1.5 MiB payload at
    // `POST /api/v1/backends` (no specific override) and assert
    // 413 bubbles up.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let padding = "A".repeat(1_500_000);
    let body = format!("{{\"name\":\"{padding}\"}}");

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/backends")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(body))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(
        response.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "body over 1 MiB on an unbounded route should be rejected with 413"
    );
}

// ---- Notification Endpoint Tests ----

/// A stored secret goes only where it was entered for: a write that moves
/// the endpoint and keeps the secret is refused, one that sends it again
/// or keeps the endpoint is not.
#[tokio::test]
async fn a_write_that_moves_a_stored_secrets_endpoint_must_send_the_secret_again() {
    let (state, sessions, limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    let masked = lorica_config::models::NotificationConfig::MASKED_SECRET;
    let call = |method: &'static str, uri: String, body: serde_json::Value| {
        let (state, sessions, limiter, admin) = (&state, &sessions, &limiter, &admin);
        async move {
            let resp = send(state, sessions, limiter, method, &uri, admin, Some(body)).await;
            let status = resp.status();
            (status, body_json(resp).await)
        }
    };
    let email = |host: &str, port: u16, encryption: &str, secret: &str| {
        serde_json::json!({
            "smtp_host": host, "smtp_port": port, "smtp_encryption": encryption,
            "smtp_username": "lorica", "smtp_password": secret,
            "from_address": "lorica@example.com", "to_address": "ops@example.com",
        })
    };
    let webhook =
        |url: &str, secret: &str| serde_json::json!({ "url": url, "auth_header": secret });
    let url = "https://hooks.example.com/a";
    for (channel, secret, stored, kept, refused) in [
        (
            "email",
            "smtp_password",
            email("mail.example.com", 587, "starttls", "s3cret"),
            email("MAIL.example.com", 587, "starttls", masked),
            vec![
                email("mail.example.net", 587, "starttls", masked),
                email("mail.example.com", 25, "starttls", masked),
                email("mail.example.com", 587, "none", masked),
            ],
        ),
        (
            "webhook",
            "auth_header",
            webhook(url, "Bearer s3cret"),
            webhook("https://hooks.example.com:443/b", masked),
            vec![
                webhook("https://hooks.example.net/a", masked),
                webhook("https://hooks.example.com:8443/a", masked),
                webhook("http://hooks.example.com/a", masked),
            ],
        ),
    ] {
        let body = |config: &serde_json::Value| {
            serde_json::json!({
                "channel": channel, "config": config.to_string(), "alert_types": ["backend_down"],
            })
        };
        let created = call("POST", "/api/v1/notifications".to_string(), body(&stored)).await;
        assert_eq!(created.0, StatusCode::CREATED, "{}", created.1);
        let id = created.1["data"]["id"].as_str().expect("an id");
        let uri = format!("/api/v1/notifications/{id}");
        for config in refused {
            let (status, answer) = call("PUT", uri.clone(), body(&config)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{config}: {answer}");
            assert!(answer.to_string().contains(secret), "{answer}");
            let mut resent = config.clone();
            resent[secret] = stored[secret].clone();
            let (status, answer) = call("PUT", uri.clone(), body(&resent)).await;
            assert_eq!(status, StatusCode::OK, "{resent}: {answer}");
            let (status, answer) = call("PUT", uri.clone(), body(&stored)).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
        }
        let (status, answer) = call("PUT", uri, body(&kept)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    let settings = |body: serde_json::Value| call("PUT", "/api/v1/settings".to_string(), body);
    let endpoint = "https://otel.example.com";
    let (status, answer) = settings(serde_json::json!({
        "otlp_protocol": "http-proto",
        "otlp_endpoint": endpoint,
        "otlp_logs_auth_header": "Bearer s3cret",
    }))
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    for (body, expected) in [
        (
            serde_json::json!({ "otlp_endpoint": "https://otel.example.net" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({
                "otlp_endpoint": "http://otel.example.com",
                "otlp_logs_auth_header": "**REDACTED**",
            }),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({
                "otlp_endpoint": "https://otel.example.net", "otlp_logs_auth_header": masked,
            }),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({ "otlp_endpoint": "https://otel.example.com:443/otlp" }),
            StatusCode::OK,
        ),
        (serde_json::json!({ "otlp_endpoint": "" }), StatusCode::OK),
        (
            serde_json::json!({ "otlp_endpoint": "https://otel.example.net" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({
                "otlp_endpoint": "https://otel.example.net", "otlp_logs_auth_header": "Bearer n3w",
            }),
            StatusCode::OK,
        ),
        (
            serde_json::json!({ "otlp_endpoint": endpoint, "otlp_logs_auth_header": "" }),
            StatusCode::OK,
        ),
    ] {
        let (status, answer) = settings(body.clone()).await;
        assert_eq!(status, expected, "{body}: {answer}");
    }
}

#[tokio::test]
async fn test_notification_crud() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "channel": "email",
        "config": "{\"smtp_host\": \"mail.example.com\", \"from_address\": \"lorica@example.com\", \"to_address\": \"ops@example.com\"}",
        "alert_types": ["backend_down", "cert_expiring"]
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/notifications")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let notif_id = json["data"]["id"].as_str().expect("test setup").to_string();
    assert_eq!(json["data"]["channel"], "email");
    assert_eq!(json["data"]["enabled"], serde_json::json!(true));

    // List
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/notifications")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(
        json["data"]["notifications"]
            .as_array()
            .expect("test setup")
            .len(),
        1
    );

    // Update
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "channel": "webhook",
        "enabled": false,
        "config": "{\"url\": \"https://hooks.example.com\"}",
        "alert_types": ["backend_down"]
    });

    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/notifications/{notif_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["channel"], "webhook");
    assert_eq!(json["data"]["enabled"], serde_json::json!(false));

    // Delete
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/notifications/{notif_id}"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    // Verify empty
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/notifications")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert!(json["data"]["notifications"]
        .as_array()
        .expect("test setup")
        .is_empty());
}

// ---- Preference Endpoint Tests ----

#[tokio::test]
async fn test_preference_list_update_delete() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create preference directly via store
    {
        let store = state.store.lock().await;
        store
            .create_user_preference(&lorica_config::models::UserPreference {
                id: "pref-1".into(),
                preference_key: "self_signed_cert".into(),
                value: lorica_config::models::PreferenceValue::Once,
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
            })
            .expect("test setup");
    }

    // List
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/preferences")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(
        json["data"]["preferences"]
            .as_array()
            .expect("test setup")
            .len(),
        1
    );

    // Update
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "value": "always" });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/preferences/pref-1")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["value"], "always");

    // Delete
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/v1/preferences/pref-1")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
}

// ---- Import Preview Tests ----

#[tokio::test]
async fn test_import_preview_empty_diff() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Export current state
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/config/export")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    let toml_content = String::from_utf8(
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("test setup")
            .to_vec(),
    )
    .expect("test setup");

    // Strip users section (contains redacted password hash from export)
    let toml_content: String = toml_content
        .lines()
        .take_while(|line| !line.starts_with("[[users]]"))
        .collect::<Vec<_>>()
        .join("\n");

    // Preview with same content - should be empty diff
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "toml_content": toml_content });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/config/import/preview")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert!(json["data"]["routes"]["added"]
        .as_array()
        .expect("test setup")
        .is_empty());
    assert!(json["data"]["routes"]["removed"]
        .as_array()
        .expect("test setup")
        .is_empty());
}

#[tokio::test]
async fn test_import_preview_with_changes() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create a backend
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "address": "10.0.0.1:8080" });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/backends")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);

    // Preview import with empty config - should show the backend as "removed"
    let toml_content = "version = 1\n\n[global_settings]\nmanagement_port = 9443\nlog_level = \"info\"\ndefault_health_check_interval_s = 10\ncert_warning_days = 30\ncert_critical_days = 7\n";
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "toml_content": toml_content });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/config/import/preview")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(
        json["data"]["backends"]["removed"]
            .as_array()
            .expect("test setup")
            .len(),
        1
    );
}

// ---- Session GC test ----

#[tokio::test]
async fn test_session_purge_expired() {
    let db = lorica_config::ConfigStore::open_in_memory().expect("test setup");
    let store = SessionStore::new(Arc::new(Mutex::new(db))).await;

    // Create a session
    let sid = store
        .create(
            "user1".into(),
            "admin".into(),
            lorica_config::models::Role::SuperAdmin,
        )
        .await;

    // Nothing expired yet
    assert_eq!(store.purge_expired().await, 0);

    // Manually insert an expired session
    {
        use crate::middleware::auth::Session;
        let mut sessions = store.sessions.lock().await;
        sessions.insert(
            "expired-session".to_string(),
            Session {
                user_id: "user2".into(),
                username: "old".into(),
                role: lorica_config::models::Role::SuperAdmin,
                created_at: chrono::Utc::now() - chrono::Duration::hours(2),
                expires_at: chrono::Utc::now() - chrono::Duration::hours(1),
                must_change_password: false,
            },
        );
    }

    // Should purge the expired one
    assert_eq!(store.purge_expired().await, 1);
    // Valid session still exists
    assert!(store.get(&sid).await.is_some());
}

// ---- Validation Error Scenario Tests ----

#[tokio::test]
async fn test_create_route_empty_hostname_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "hostname": "",
        "path_prefix": "/"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["error"]["code"], "bad_request");
}

#[tokio::test]
async fn test_create_route_invalid_load_balancing_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "hostname": "example.com",
        "load_balancing": "invalid_algo"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn every_balancing_algorithm_is_taken_on_a_route_and_answered_back() {
    use lorica_config::models::LoadBalancing;
    use strum::VariantArray as _;

    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    for (n, algorithm) in LoadBalancing::VARIANTS.iter().enumerate() {
        let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
        let body = serde_json::json!({
            "hostname": format!("lb{n}.example.com"),
            "load_balancing": algorithm.as_str(),
        });
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/routes")
            .header("Content-Type", "application/json")
            .header("Cookie", &cookie)
            .body(Body::from(
                serde_json::to_string(&body).expect("test setup"),
            ))
            .expect("test setup");
        let response = router.oneshot(req).await.expect("test setup");
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "{}",
            algorithm.as_str()
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("test setup");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
        assert_eq!(json["data"]["load_balancing"], algorithm.as_str());
    }
}

#[tokio::test]
async fn test_update_route_nonexistent_returns_404() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "hostname": "new.com" });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/routes/nonexistent-id")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_delete_route_nonexistent_returns_error() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/v1/routes/nonexistent-id")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    // ConfigStore::delete_route returns NotFound for unknown IDs
    assert!(
        response.status() == StatusCode::NOT_FOUND
            || response.status() == StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[tokio::test]
async fn test_create_backend_empty_address_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "address": "" });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/backends")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// Store `interval_s` as `default_health_check_interval_s`.
pub(crate) async fn set_default_health_check_interval(state: &AppState, interval_s: i32) {
    let store = state.store.lock().await;
    let mut settings = store
        .get_global_settings()
        .expect("test setup: settings read");
    settings.default_health_check_interval_s = interval_s;
    store
        .update_global_settings(&settings)
        .expect("test setup: settings stored");
}

/// Every stored backend's `health_check_interval_s`, by address.
async fn stored_intervals_by_address(state: &AppState) -> std::collections::HashMap<String, i32> {
    let store = state.store.lock().await;
    store
        .list_backends()
        .expect("test setup: backends read")
        .into_iter()
        .map(|backend| (backend.address, backend.health_check_interval_s))
        .collect()
}

#[tokio::test]
async fn test_a_backend_created_without_an_interval_gets_the_default_setting() {
    let f = crate::automation::test_support::a_node_with_something_to_write().await;
    // The fixture's backend was created at the setting's default.
    let before = stored_intervals_by_address(&f.state).await;
    assert_eq!(before.len(), 1);
    let (seeded_address, seeded_interval) = before
        .into_iter()
        .next()
        .expect("test setup: the fixture's backend");
    assert_eq!(
        seeded_interval,
        lorica_config::models::GlobalSettings::default().default_health_check_interval_s
    );

    set_default_health_check_interval(&f.state, 30).await;
    for (address, interval) in [("10.0.0.21:8080", None), ("10.0.0.22:8080", Some(15))] {
        let mut body = serde_json::json!({ "address": address });
        if let Some(interval) = interval {
            body["health_check_interval_s"] = interval.into();
        }
        let created = send(
            &f.state,
            &f.session_store,
            &f.rate_limiter,
            "POST",
            "/api/v1/backends",
            &f.admin,
            Some(body),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED, "{address}");
        assert_eq!(
            parse_data(created).await["health_check_interval_s"],
            interval.unwrap_or(30),
            "{address}"
        );
    }
    let created = crate::automation::test_support::automation_call(
        &f.state,
        "POST",
        "/automation/v1/backends",
        &f.bearer,
        Some(serde_json::json!({ "address": "10.0.0.23:8080" })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);

    // The setting is read at create only: changing it moves no stored
    // backend.
    set_default_health_check_interval(&f.state, 45).await;
    let stored = stored_intervals_by_address(&f.state).await;
    assert_eq!(stored[&seeded_address], seeded_interval);
    assert_eq!(stored["10.0.0.21:8080"], 30);
    assert_eq!(stored["10.0.0.22:8080"], 15);
    assert_eq!(stored["10.0.0.23:8080"], 30, "the automation create");
}

#[tokio::test]
async fn test_a_backend_cannot_claim_an_automation_group_name_by_hand() {
    // The route path has refused a colon in a group name since v1.2;
    // the backend path never called the same validator, so a backend
    // could carry `automation:<name>` without ever being managed. The
    // guard on `managed_by` is the stronger one; this closes the name.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "address": "10.0.0.10:8080",
        "group_name": "automation:review-42"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/backends")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_get_backend_nonexistent_returns_404() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/backends/nonexistent")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_update_backend_nonexistent_returns_404() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "address": "10.0.0.1:80" });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/backends/nonexistent")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_create_certificate_empty_domain_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "domain": "",
        "cert_pem": "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----",
        "key_pem": "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/certificates")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_create_certificate_empty_pem_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "domain": "example.com",
        "cert_pem": "",
        "key_pem": ""
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/certificates")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_get_certificate_nonexistent_returns_404() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/certificates/nonexistent")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_update_certificate_nonexistent_returns_404() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "domain": "new.com" });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/certificates/nonexistent")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_self_signed_empty_domain_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "domain": "" });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/certificates/self-signed")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_change_password_too_short_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let known_password = "test_password_123";

    // Create admin and set known password
    {
        let store = state.store.lock().await;
        ensure_admin_user(&store).expect("test setup");
        let mut user = store
            .get_user_by_username("admin")
            .expect("test setup")
            .expect("test setup");
        user.password_hash = hash_password(known_password).expect("test setup");
        store.update_user(&user).expect("test setup");
    }

    // Login
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let login_body = serde_json::json!({
        "username": "admin",
        "password": known_password
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&login_body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        extract_session_cookie(&response).expect("test setup")
    );

    // Try change password with too-short new password
    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "current_password": known_password,
        "new_password": "short"
    });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/auth/password")
        .header("Content-Type", "application/json")
        .header("Cookie", cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_change_password_wrong_current_returns_400_and_keeps_the_session() {
    let (state, session_store, rate_limiter) = test_state().await;
    let known_password = "test_password_123";

    {
        let store = state.store.lock().await;
        ensure_admin_user(&store).expect("test setup");
        let mut user = store
            .get_user_by_username("admin")
            .expect("test setup")
            .expect("test setup");
        user.password_hash = hash_password(known_password).expect("test setup");
        store.update_user(&user).expect("test setup");
    }

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let login_body = serde_json::json!({
        "username": "admin",
        "password": known_password
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&login_body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        extract_session_cookie(&response).expect("test setup")
    );

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "current_password": "wrong_password",
        "new_password": "New_secure_password_456"
    });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/auth/password")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    // A 400, not a 401: the dashboard reads 401 as a session that ended
    // and would sign the user out for a typo.
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/auth/me",
        &cookie,
        None,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the session survives a wrong current password"
    );
}

#[tokio::test]
async fn test_login_nonexistent_user_returns_401() {
    let (state, session_store, rate_limiter) = test_state().await;
    {
        let store = state.store.lock().await;
        ensure_admin_user(&store).expect("test setup");
    }

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "username": "nonexistent_user",
        "password": "whatever"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ---- Import Error Scenarios ----

#[tokio::test]
async fn test_import_malformed_toml_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "toml_content": "this is {{ not valid toml !@#$"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/config/import")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_import_too_large_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Generate content larger than 1MB
    let large_content = "x".repeat(1_048_577);
    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "toml_content": large_content
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/config/import")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert!(json["error"]["message"]
        .as_str()
        .expect("test setup")
        .contains("too large"));
}

#[tokio::test]
async fn test_import_preview_malformed_toml_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "toml_content": "not valid { toml"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/config/import/preview")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_import_invalid_references_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let toml_content = r#"version = 1

[global_settings]
management_port = 9443
log_level = "info"
default_health_check_interval_s = 10

[[routes]]
id = "r1"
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

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "toml_content": toml_content });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/config/import")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// An import file with one route, `route_extra` appended to its table,
/// and one custom security preset whose headers are `preset_header`.
fn import_toml_with_headers(route_extra: &str, preset_header: &str) -> String {
    format!(
        r#"version = 1

[global_settings]
management_port = 9443
log_level = "info"
default_health_check_interval_s = 10

[[global_settings.custom_security_presets]]
name = "p1"

[global_settings.custom_security_presets.headers]
{preset_header}

[[routes]]
id = "r1"
hostname = "app.example.com"
path_prefix = "/"
load_balancing = "round_robin"
waf_enabled = false
waf_mode = "detection"
enabled = true
created_at = "2026-01-01T00:00:00Z"
updated_at = "2026-01-01T00:00:00Z"
{route_extra}
"#
    )
}

/// `toml_content` posted to `uri` by an admin of a node of its own: the
/// import endpoints share a rate budget a few requests exhaust.
async fn post_import_on_a_fresh_node(uri: &str, toml_content: &str) -> axum::response::Response {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::json!({ "toml_content": toml_content }).to_string(),
        ))
        .expect("test setup");
    app(state, session_store, rate_limiter)
        .oneshot(req)
        .await
        .expect("test setup")
}

/// The import writes routes and presets past the handlers that check
/// their headers, so it runs the same checks: a header the proxy cannot
/// send is refused, naming where it is, by the import and its preview.
#[tokio::test]
async fn test_import_refuses_a_header_the_proxy_cannot_send_naming_it() {
    let refused = [
        (
            import_toml_with_headers(
                "\n[routes.proxy_headers]\nX-Note = \"a\\u0001b\"",
                "X-Frame-Options = \"DENY\"",
            ),
            "route app.example.com (r1) proxy_headers[X-Note]",
        ),
        (
            import_toml_with_headers(
                "\n[[routes.path_rules]]\npath = \"/a\"\n\n\
                 [routes.path_rules.response_headers]\nX-Note = \"a\\u007fb\"",
                "X-Frame-Options = \"DENY\"",
            ),
            "route app.example.com (r1) path_rules[0].response_headers[X-Note]",
        ),
        (
            import_toml_with_headers("", "X-Note = \"a\\u001bb\""),
            "custom_security_presets[p1][X-Note]",
        ),
    ];
    for uri in ["/api/v1/config/import/preview", "/api/v1/config/import"] {
        for (toml_content, named) in &refused {
            let response = post_import_on_a_fresh_node(uri, toml_content).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri} {named}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("test setup");
            let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
            let message = json["error"]["message"].as_str().expect("test setup");
            assert!(message.contains(named), "{uri}: {message}");
        }
    }
    // The same file with sendable values, UTF-8 included, imports: the
    // refusals above are about the headers and nothing else.
    let accepted = import_toml_with_headers(
        "\n[routes.proxy_headers]\nX-Note = \"caf\u{e9}\"",
        "X-Note = \"caf\u{e9}\"",
    );
    for uri in ["/api/v1/config/import/preview", "/api/v1/config/import"] {
        let response = post_import_on_a_fresh_node(uri, &accepted).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
    }
}

/// A header name with whitespace around it used to be checked trimmed
/// and stored as typed, so the proxy never sent it, or never removed
/// it. Every write that stores a header name now refuses it, naming the
/// field.
#[tokio::test]
async fn test_a_header_name_with_surrounding_whitespace_is_refused_on_every_write() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let call = |method: &'static str, uri: String, body: serde_json::Value| {
        let (state, session_store, rate_limiter, cookie) = (
            state.clone(),
            session_store.clone(),
            rate_limiter.clone(),
            cookie.clone(),
        );
        async move {
            let response = send(
                &state,
                &session_store,
                &rate_limiter,
                method,
                &uri,
                &cookie,
                Some(body),
            )
            .await;
            let status = response.status();
            (status, body_json(response).await)
        }
    };

    let (status, created) = call(
        "POST",
        "/api/v1/routes".into(),
        serde_json::json!({ "hostname": "app.example.com" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = created["data"]["id"]
        .as_str()
        .expect("route id")
        .to_string();

    let padded = [
        (
            serde_json::json!({ "response_headers": { " Content-Security-Policy": "default-src 'self'" } }),
            "response_headers",
        ),
        (
            serde_json::json!({ "proxy_headers": { "X-Note ": "a" } }),
            "proxy_headers",
        ),
        (
            serde_json::json!({ "response_headers_remove": [" Server"] }),
            "response_headers_remove",
        ),
        (
            serde_json::json!({ "path_rules": [
                { "path": "/a", "response_headers": { " X-Frame-Options": "DENY" } }
            ] }),
            "path_rules[0].response_headers",
        ),
    ];
    for (fields, named) in padded {
        let mut create = fields.clone();
        create["hostname"] = serde_json::json!("other.example.com");
        for (method, uri, body) in [
            ("POST", "/api/v1/routes".to_string(), create),
            ("PUT", format!("/api/v1/routes/{id}"), fields),
        ] {
            let (status, answer) = call(method, uri, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {named}");
            let message = answer["error"]["message"].as_str().expect("message");
            assert!(message.contains(named), "{method} {named}: {message}");
        }
    }

    let (status, answer) = call(
        "PUT",
        "/api/v1/settings".into(),
        serde_json::json!({ "custom_security_presets": [
            { "name": "house", "headers": { " X-Frame-Options": "DENY" } }
        ] }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let message = answer["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("custom_security_presets[house]"),
        "{message}"
    );
}

/// `PUT /api/v1/settings` carrying `names` as the custom presets, each
/// with one header: its status and message.
async fn put_presets(
    state: &AppState,
    sessions: &SessionStore,
    limiter: &RateLimiter,
    cookie: &str,
    names: &[&str],
) -> (StatusCode, String) {
    let presets: Vec<serde_json::Value> = names
        .iter()
        .map(|name| serde_json::json!({ "name": name, "headers": { "X-Frame-Options": "DENY" } }))
        .collect();
    let response = send(
        state,
        sessions,
        limiter,
        "PUT",
        "/api/v1/settings",
        cookie,
        Some(serde_json::json!({ "custom_security_presets": presets })),
    )
    .await;
    let status = response.status();
    let answer = body_json(response).await;
    let message = answer["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    (status, message)
}

/// A route names its preset, so two custom presets of one name are
/// refused naming it, compared as written as the dashboard compares
/// them; the server used to store the list as sent.
#[tokio::test]
async fn two_custom_presets_of_one_name_are_refused_naming_it() {
    let (state, sessions, limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    let (status, message) =
        put_presets(&state, &sessions, &limiter, &admin, &["api", "web", "api"]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
    assert!(
        message.contains("custom_security_presets[api]"),
        "{message}"
    );
    let (status, message) = put_presets(&state, &sessions, &limiter, &admin, &["api", "API"]).await;
    assert_eq!(status, StatusCode::OK, "{message}");
}

/// A list saved before the name rules (1.11.2) keeps saving: what it
/// holds is not refused, a bad name or a twin a write adds is.
#[tokio::test]
async fn a_preset_list_saved_before_the_name_rules_keeps_taking_edits() {
    let (state, sessions, limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    {
        let store = state.store.lock().await;
        let mut settings = store.get_global_settings().expect("test setup: settings");
        settings.custom_security_presets = ["my preset", "dup", "dup"]
            .iter()
            .map(|name| lorica_config::models::SecurityHeaderPreset {
                name: (*name).to_string(),
                headers: std::collections::HashMap::new(),
            })
            .collect();
        store
            .update_global_settings(&settings)
            .expect("test setup: a list from before the rules");
    }
    let kept = ["my preset", "dup", "dup", "added"];
    let (status, message) = put_presets(&state, &sessions, &limiter, &admin, &kept).await;
    assert_eq!(status, StatusCode::OK, "{message}");
    for (added, named) in [("other preset", "other preset"), ("dup", "dup")] {
        let mut names = kept.to_vec();
        names.push(added);
        let (status, message) = put_presets(&state, &sessions, &limiter, &admin, &names).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{added}: {message}");
        assert!(
            message.contains(&format!("custom_security_presets[{named}]")),
            "{message}"
        );
    }
}

/// A webhook's auth header saved before its rule (1.11.2) is not
/// refused for itself: an update sending it back masked, as the
/// dashboard does, or as stored goes through; one setting another
/// header the rule refuses is a 400.
#[tokio::test]
async fn a_webhook_auth_header_saved_before_its_rule_takes_other_edits() {
    let (state, sessions, limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    let url = "https://hooks.example.com/alerts";
    let stored_header = "Bearer a\rb";
    let id = lorica_config::store::new_id();
    {
        let store = state.store.lock().await;
        store
            .create_notification_config(&lorica_config::models::NotificationConfig {
                id: id.clone(),
                channel: lorica_config::models::NotificationChannel::Webhook,
                enabled: true,
                config: serde_json::json!({ "url": url, "auth_header": stored_header }).to_string(),
                alert_types: vec!["backend_down".to_string()],
            })
            .expect("test setup: a channel from before the rule");
    }
    let masked = lorica_config::models::NotificationConfig::MASKED_SECRET;
    for (auth_header, expected) in [
        (masked, StatusCode::OK),
        (stored_header, StatusCode::OK),
        ("Bearer c\rd", StatusCode::BAD_REQUEST),
    ] {
        let response = send(
            &state,
            &sessions,
            &limiter,
            "PUT",
            &format!("/api/v1/notifications/{id}"),
            &admin,
            Some(serde_json::json!({
                "channel": "webhook",
                "enabled": false,
                "config": serde_json::json!({ "url": url, "auth_header": auth_header })
                    .to_string(),
                "alert_types": ["backend_down"],
            })),
        )
        .await;
        assert_eq!(response.status(), expected, "{auth_header:?}");
    }
    let stored = state
        .store
        .lock()
        .await
        .get_notification_config(&id)
        .expect("reads")
        .expect("stored");
    assert!(!stored.enabled, "the edit landed");
    assert!(stored.config.contains("Bearer a\\rb"), "the header kept");
}

// ---- Settings Validation Error Tests ----

#[tokio::test]
async fn test_settings_invalid_log_level_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "log_level": "verbose" });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_settings_invalid_health_check_interval_returns_422() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "default_health_check_interval_s": 0 });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn test_settings_invalid_cert_warning_days_returns_422() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "cert_warning_days": 0 });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn test_settings_invalid_cert_critical_days_returns_422() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "cert_critical_days": -1 });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/settings")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

// ---- Notification Validation Tests ----

#[tokio::test]
async fn test_create_notification_invalid_channel_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "channel": "sms",
        "config": "{}",
        "alert_types": ["cert_expiry"]
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/notifications")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_create_notification_empty_config_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "channel": "email",
        "config": "",
        "alert_types": ["cert_expiry"]
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/notifications")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_create_notification_invalid_json_config_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({
        "channel": "email",
        "config": "not json at all",
        "alert_types": ["cert_expiry"]
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/notifications")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_test_notification_nonexistent_returns_404() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/notifications/nonexistent/test")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_test_notification_email_missing_smtp_host_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // A row stored before channel configs were validated at save: the
    // API now refuses to create it, so it is seeded through the store.
    let notif_id = lorica_config::store::new_id();
    {
        let store = state.store.lock().await;
        store
            .create_notification_config(&lorica_config::models::NotificationConfig {
                id: notif_id.clone(),
                channel: lorica_config::models::NotificationChannel::Email,
                enabled: true,
                config: r#"{"recipient":"test@test.com"}"#.to_string(),
                alert_types: vec!["cert_expiring".to_string()],
            })
            .expect("test setup");
    }

    // Test it - should fail
    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/notifications/{notif_id}/test"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_test_notification_webhook_missing_url_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // A row stored before channel configs were validated at save: the
    // API now refuses to create it, so it is seeded through the store.
    let notif_id = lorica_config::store::new_id();
    {
        let store = state.store.lock().await;
        store
            .create_notification_config(&lorica_config::models::NotificationConfig {
                id: notif_id.clone(),
                channel: lorica_config::models::NotificationChannel::Webhook,
                enabled: true,
                config: r#"{"method":"POST"}"#.to_string(),
                alert_types: vec!["backend_down".to_string()],
            })
            .expect("test setup");
    }

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/notifications/{notif_id}/test"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// ---- Preference Validation Tests ----

#[tokio::test]
async fn test_update_preference_nonexistent_returns_404() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "value": "always" });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/preferences/nonexistent")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_update_preference_invalid_value_returns_400() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create a preference first
    {
        let store = state.store.lock().await;
        let pref = lorica_config::models::UserPreference {
            id: "pref-1".into(),
            preference_key: "test_key".into(),
            value: lorica_config::models::PreferenceValue::Never,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        store.create_user_preference(&pref).expect("test setup");
    }

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({ "value": "invalid_value" });

    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/preferences/pref-1")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// ---- Expired session test ----

#[tokio::test]
async fn test_expired_session_returns_401() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Manually expire all sessions
    {
        let mut sessions = session_store.sessions.lock().await;
        for session in sessions.values_mut() {
            session.expires_at = chrono::Utc::now() - chrono::Duration::minutes(1);
        }
    }

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/routes")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ---- System endpoint test ----

#[tokio::test]
async fn test_system_endpoint_returns_all_fields() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/system")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert!(
        json["data"]["host"]["cpu_count"]
            .as_u64()
            .expect("test setup")
            > 0
    );
    assert!(
        json["data"]["host"]["memory_total_bytes"]
            .as_u64()
            .expect("test setup")
            > 0
    );
    assert!(json["data"]["process"].is_object());
    assert!(json["data"]["proxy"]["version"].is_string());
    assert!(json["data"]["proxy"]["uptime_seconds"].is_number());
}

// ---- Route-backend association tests ----

#[tokio::test]
async fn test_create_route_with_backend_ids() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create a backend first
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "address": "10.0.0.1:8080" });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/backends")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    let backend_id = json["data"]["id"].as_str().expect("test setup").to_string();

    // Create route with backend_ids
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "hostname": "example.com",
        "backend_ids": [backend_id]
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    assert_eq!(
        json["data"]["backends"]
            .as_array()
            .expect("test setup")
            .len(),
        1
    );
}

#[tokio::test]
async fn test_update_route_backend_associations() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create two backends
    let mut backend_ids = Vec::new();
    for addr in ["10.0.0.1:8080", "10.0.0.2:8080"] {
        let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
        let body = serde_json::json!({ "address": addr });
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/backends")
            .header("Content-Type", "application/json")
            .header("Cookie", &cookie)
            .body(Body::from(
                serde_json::to_string(&body).expect("test setup"),
            ))
            .expect("test setup");
        let response = router.oneshot(req).await.expect("test setup");
        let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("test setup");
        let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
        backend_ids.push(json["data"]["id"].as_str().expect("test setup").to_string());
    }

    // Create route with first backend
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "hostname": "example.com",
        "backend_ids": [&backend_ids[0]]
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    let route_id = json["data"]["id"].as_str().expect("test setup").to_string();

    // Update route to use second backend only
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "backend_ids": [&backend_ids[1]]
    });
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    let backends = json["data"]["backends"].as_array().expect("test setup");
    assert_eq!(backends.len(), 1);
    assert_eq!(backends[0].as_str().expect("test setup"), backend_ids[1]);
}

// ---- Status with data test ----

#[tokio::test]
async fn test_status_counts_with_data() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create route + backend + certificate
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "hostname": "example.com" });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    router.oneshot(req).await.expect("test setup");

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "address": "10.0.0.1:8080" });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/backends")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    router.oneshot(req).await.expect("test setup");

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "domain": "example.com",
        "cert_pem": TEST_CERT_RSA_PEM,
        "key_pem": TEST_KEY_RSA_PEM
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/certificates")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    router.oneshot(req).await.expect("test setup");

    // Check status
    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["routes_count"], 1);
    assert_eq!(json["data"]["backends_count"], 1);
    // New backends are created with health_status=unknown (not healthy)
    // so backends_healthy is 0 until a health check runs
    assert_eq!(json["data"]["backends_healthy"], 0);
    assert_eq!(json["data"]["certificates_count"], 1);
}

// ---- WAF & Workers helpers ----

async fn test_state_with_waf() -> (AppState, SessionStore, RateLimiter) {
    let store = lorica_config::ConfigStore::open_in_memory().expect("test setup");
    let store = Arc::new(Mutex::new(store));
    let engine = Arc::new(lorica_waf::WafEngine::new());
    let event_buffer = engine.event_buffer();
    let rule_count = engine.rule_count();
    let state = AppState {
        store: Arc::clone(&store),
        log_buffer: Arc::new(LogBuffer::new(1000)),
        system_cache: Arc::new(Mutex::new(SystemCache::new())),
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
        mode: Mode::Test,
        waf_event_buffer: Some(event_buffer),
        waf_engine: Some(engine),
        waf_rule_count: Some(rule_count),
        acme_challenge_store: None,
        pending_dns_challenges: std::sync::Arc::new(dashmap::DashMap::new()),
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
        alerts: None,
        adcs: crate::adcs::AdcsRuntime::new(),
        stream_plane: crate::stream_budget::StreamPlaneState::unbound_at_packaged_limit(),
        traffic_history: Default::default(),
    };
    let session_store = SessionStore::new(store).await;
    let rate_limiter = RateLimiter::new();
    (state, session_store, rate_limiter)
}

async fn test_state_with_workers() -> (AppState, SessionStore, RateLimiter) {
    let store = lorica_config::ConfigStore::open_in_memory().expect("test setup");
    let store = Arc::new(Mutex::new(store));
    let state = AppState {
        store: Arc::clone(&store),
        log_buffer: Arc::new(LogBuffer::new(1000)),
        system_cache: Arc::new(Mutex::new(SystemCache::new())),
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
        mode: Mode::Supervisor {
            worker_metrics: Arc::new(WorkerMetrics::new()),
            aggregated_metrics: Arc::new(crate::workers::AggregatedMetrics::new()),
            metrics_refresher: None,
            worker_telemetry_clearer: None,
            // No test drives an upgrade through this state; the trigger
            // exists only to satisfy the Supervisor variant, and its
            // receiver is dropped at once (nothing sends on it).
            upgrade_trigger: tokio::sync::mpsc::channel(1).0,
            worker_directives: tokio::sync::broadcast::channel(
                crate::workers::WORKER_DIRECTIVE_CAPACITY,
            )
            .0,
        },
        waf_event_buffer: None,
        waf_engine: None,
        waf_rule_count: None,
        acme_challenge_store: None,
        pending_dns_challenges: std::sync::Arc::new(dashmap::DashMap::new()),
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
        alerts: None,
        adcs: crate::adcs::AdcsRuntime::new(),
        stream_plane: crate::stream_budget::StreamPlaneState::unbound_at_packaged_limit(),
        traffic_history: Default::default(),
    };
    let session_store = SessionStore::new(store).await;
    let rate_limiter = RateLimiter::new();
    (state, session_store, rate_limiter)
}

// ---- WAF Tests ----

#[tokio::test]
async fn test_waf_events_empty() {
    let (state, session_store, rate_limiter) = test_state_with_waf().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/waf/events")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["events"], serde_json::json!([]));
    assert_eq!(json["data"]["total"], 0);
    assert!(json["data"]["rule_count"].as_u64().expect("test setup") > 0);
}

#[tokio::test]
async fn test_waf_stats_empty() {
    let (state, session_store, rate_limiter) = test_state_with_waf().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/waf/stats")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["total_events"], 0);
    assert!(json["data"]["rule_count"].as_u64().expect("test setup") > 0);
    assert_eq!(json["data"]["by_category"], serde_json::json!([]));
}

#[tokio::test]
async fn test_waf_clear_events() {
    let (state, session_store, rate_limiter) = test_state_with_waf().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/v1/waf/events")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["cleared"], serde_json::json!(true));
}

#[tokio::test]
async fn test_waf_rules_list() {
    let (state, session_store, rate_limiter) = test_state_with_waf().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/waf/rules")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    let total = json["data"]["total"].as_u64().expect("test setup");
    let enabled = json["data"]["enabled"].as_u64().expect("test setup");
    assert!(total > 0, "expected at least one WAF rule");
    assert_eq!(total, enabled, "all rules should be enabled by default");
    assert!(json["data"]["rules"].is_array());
}

#[tokio::test]
async fn test_waf_rules_disable() {
    let (state, session_store, rate_limiter) = test_state_with_waf().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({"enabled": false});
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/waf/rules/942100")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["rule_id"], 942100);
    assert_eq!(json["data"]["enabled"], serde_json::json!(false));
}

#[tokio::test]
async fn test_waf_rules_enable() {
    let (state, session_store, rate_limiter) = test_state_with_waf().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // First disable rule 942100
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({"enabled": false});
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/waf/rules/942100")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);

    // Then re-enable it
    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({"enabled": true});
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/waf/rules/942100")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["rule_id"], 942100);
    assert_eq!(json["data"]["enabled"], serde_json::json!(true));
}

#[tokio::test]
async fn test_waf_rules_not_found() {
    let (state, session_store, rate_limiter) = test_state_with_waf().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let body = serde_json::json!({"enabled": false});
    let req = Request::builder()
        .method("PUT")
        .uri("/api/v1/waf/rules/999999")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

async fn json_call(
    router: axum::Router,
    method: &str,
    uri: &str,
    cookie: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("Cookie", cookie);
    let body = match body {
        Some(json) => {
            req = req.header("Content-Type", "application/json");
            Body::from(serde_json::to_string(&json).expect("test setup"))
        }
        None => Body::empty(),
    };
    let response = router
        .oneshot(req.body(body).expect("test setup"))
        .await
        .expect("test setup");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// A custom rule is stored under the canonical category name, a second
/// rule under the same id is refused instead of shadowing the first in
/// the engine, `ip_blocklist` is refused as a rule category, and the
/// listing publishes the categories a rule can take (G6).
#[tokio::test]
async fn test_waf_custom_rules_are_validated_and_publish_their_categories() {
    let (state, session_store, rate_limiter) = test_state_with_waf().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let router = app(state.clone(), session_store, rate_limiter);
    let rule = |id: u32, category: &str| {
        serde_json::json!({
            "id": id,
            "description": "probe",
            "category": category,
            "pattern": "evil-probe",
            "severity": 4,
        })
    };

    let (status, _) = json_call(
        router.clone(),
        "POST",
        "/api/v1/waf/rules/custom",
        &cookie,
        Some(rule(90_001, "ssrf")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let stored = state
        .store
        .lock()
        .await
        .load_waf_custom_rules()
        .expect("load");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].2, "SSRF", "stored under the canonical name");

    let (status, _) = json_call(
        router.clone(),
        "POST",
        "/api/v1/waf/rules/custom",
        &cookie,
        Some(rule(90_001, "xss")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let engine = state.waf_engine.as_ref().expect("engine");
    assert_eq!(engine.list_custom_rules().len(), 1);

    let (status, _) = json_call(
        router.clone(),
        "POST",
        "/api/v1/waf/rules/custom",
        &cookie,
        Some(rule(90_002, "ip_blocklist")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, listed) = json_call(
        router.clone(),
        "GET",
        "/api/v1/waf/rules/custom",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["data"]["rules"][0]["category"], "SSRF");
    let categories: Vec<String> = listed["data"]["categories"]
        .as_array()
        .expect("categories")
        .iter()
        .map(|c| c.as_str().expect("string").to_string())
        .collect();
    let expected: Vec<String> = lorica_waf::RuleCategory::ALL
        .iter()
        .filter(|c| **c != lorica_waf::RuleCategory::IpBlocklist)
        .map(|c| c.as_str().to_string())
        .collect();
    assert_eq!(categories, expected);

    let (status, _) = json_call(
        router.clone(),
        "DELETE",
        "/api/v1/waf/rules/custom/90001",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(state
        .store
        .lock()
        .await
        .load_waf_custom_rules()
        .expect("load")
        .is_empty());
    let (status, _) = json_call(
        router,
        "DELETE",
        "/api/v1/waf/rules/custom/90001",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The sync every reload runs: a WAF change another process wrote to
/// the store (the API under `--workers`, replication on a follower)
/// reaches this engine, and the blocklist turning on is reported once
/// so the caller fetches the list (B5, B6).
#[tokio::test]
async fn test_apply_waf_state_follows_the_store() {
    let store = lorica_config::ConfigStore::open_in_memory().expect("test setup");
    let engine = lorica_waf::WafEngine::new();
    store.save_waf_disabled_rules(&[942100]).expect("save");
    store
        .save_waf_custom_rule(7, "probe", "XXE", "evil-probe", 4, true)
        .expect("save");
    let mut settings = store.get_global_settings().expect("settings");
    settings.ip_blocklist_enabled = true;
    store.update_global_settings(&settings).expect("settings");

    let applied = crate::waf::apply_waf_state(&store, &engine);
    assert!(applied.blocklist_turned_on);
    assert!(engine.ip_blocklist().is_enabled());
    assert_eq!(engine.disabled_rule_ids(), vec![942100]);
    let custom = engine.list_custom_rules();
    assert_eq!(custom.len(), 1);
    assert_eq!(custom[0].category, lorica_waf::RuleCategory::XXE);

    assert!(
        !crate::waf::apply_waf_state(&store, &engine).blocklist_turned_on,
        "already on: nothing to fetch"
    );

    store.save_waf_disabled_rules(&[]).expect("save");
    store.delete_waf_custom_rule(7).expect("delete");
    crate::waf::apply_waf_state(&store, &engine);
    assert!(engine.disabled_rule_ids().is_empty());
    assert!(engine.list_custom_rules().is_empty());
}

/// The Settings page classifies a User-Agent without naming a route; the
/// endpoint required `route_id` and answered 400 to every test (B8).
#[tokio::test]
async fn test_ai_crawler_classification_needs_no_route() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let router = app(state, session_store, rate_limiter);
    let (status, body) = json_call(
        router,
        "GET",
        "/api/v1/ai-crawlers/test?ua=Mozilla%2F5.0%20(compatible%3B%20GPTBot%2F1.0)",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["matched_crawler"], "GPTBot");
    assert_eq!(body["data"]["would_apply_policy"], "off");
    assert!(!body["data"]["note"]
        .as_str()
        .expect("note")
        .contains("route policy"));
}

#[tokio::test]
async fn test_waf_events_without_engine() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/waf/events")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["events"], serde_json::json!([]));
    assert_eq!(json["data"]["total"], 0);
    assert_eq!(json["data"]["rule_count"], 0);
}

// ---- Workers Tests ----

#[tokio::test]
async fn test_workers_empty() {
    let (state, session_store, rate_limiter) = test_state_with_workers().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/workers")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["workers"], serde_json::json!([]));
    assert_eq!(json["data"]["total"], 0);
}

#[tokio::test]
async fn test_workers_with_metrics() {
    let (state, session_store, rate_limiter) = test_state_with_workers().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Record a heartbeat for worker 1
    let metrics = state.worker_metrics().expect("test setup");
    metrics.record_heartbeat(1, 12345, 5).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/workers")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");

    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["total"], 1);
    let workers = json["data"]["workers"].as_array().expect("test setup");
    assert_eq!(workers.len(), 1);
    assert_eq!(workers[0]["worker_id"], 1);
    assert_eq!(workers[0]["pid"], 12345);
    assert_eq!(workers[0]["healthy"], serde_json::json!(true));
}

// ---------------------------------------------------------------------------
// Bot-protection clear semantics: `bot_protection_disable: true` must remove
// an existing config, since the axum JSON layer cannot distinguish absent
// from null so a null-clear scheme would be ambiguous. See crud.rs comment
// on `bot_protection_disable` for the design rationale.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_update_route_bot_protection_disable_clears_existing_config() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // 1. Create a route.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "hostname": "bot-disable.example.com" });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    let route_id = json["data"]["id"].as_str().expect("test setup").to_string();

    // 2. PUT a bot_protection config on it (install path).
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "bot_protection": {
            "mode": "javascript",
            "cookie_ttl_s": 3600,
            "pow_difficulty": 18,
            "captcha_alphabet": "23456789abcdefghijkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ",
        }
    });
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    assert_eq!(json["data"]["bot_protection"]["mode"], "javascript");

    // 3. PUT `bot_protection_disable: true` with no config: must clear.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "bot_protection_disable": true });
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    assert!(
        json["data"]["bot_protection"].is_null(),
        "bot_protection must be null after disable: got {}",
        json["data"]["bot_protection"]
    );
}

#[tokio::test]
async fn test_update_route_bot_protection_disable_wins_over_concurrent_config() {
    // Contract: when BOTH `bot_protection_disable: true` AND a
    // `bot_protection` body are sent in the same PUT, disable wins.
    // Rationale: the combination is a client bug; picking either
    // side predictably is better than guessing. crud.rs:1740 uses
    // if/else-if so `disable` is checked first.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({ "hostname": "bot-disable-wins.example.com" });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    let route_id = json["data"]["id"].as_str().expect("test setup").to_string();

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "bot_protection_disable": true,
        "bot_protection": {
            "mode": "captcha",
            "cookie_ttl_s": 3600,
            "pow_difficulty": 18,
            "captcha_alphabet": "23456789abcdefghijkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ",
        }
    });
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    assert!(
        json["data"]["bot_protection"].is_null(),
        "disable must win over concurrent config: got {}",
        json["data"]["bot_protection"]
    );
}

// ---------------------------------------------------------------------------
// HMAC rotation wiring: the certificate-renewal handlers call
// `AppState::rotate_bot_hmac_on_cert_event`, which must write a new
// 32-byte (64-hex-char) secret to `global_settings.bot_hmac_secret_hex`.
// This test exercises the rotation entry point directly and asserts
// the persisted hex changes. The in-memory install (ArcSwap) is the
// responsibility of `lorica::reload::apply_bot_secret_from_store` and
// is covered by its own unit tests in the `lorica` crate.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_rotate_bot_hmac_persists_new_hex_secret() {
    let (state, _session_store, _rate_limiter) = test_state().await;

    // Seed a known starting secret so we can assert rotation changed it.
    let initial_hex = "a".repeat(64);
    {
        let s = state.store.lock().await;
        let mut cur = s.get_global_settings().expect("test setup");
        cur.bot_hmac_secret_hex = initial_hex.clone();
        s.update_global_settings(&cur).expect("test setup");
    }

    // Rotate.
    state.rotate_bot_hmac_on_cert_event().await;

    // Verify the hex changed and is 64 chars of lowercase hex.
    let s = state.store.lock().await;
    let new_hex = s
        .get_global_settings()
        .expect("test setup")
        .bot_hmac_secret_hex;
    drop(s);
    assert_ne!(
        new_hex, initial_hex,
        "rotation must produce a different secret"
    );
    assert_eq!(new_hex.len(), 64, "rotated secret must be 64 hex chars");
    assert!(
        new_hex.chars().all(|c| c.is_ascii_hexdigit()),
        "rotated secret must be valid hex: {new_hex}"
    );
}

// ---------------------------------------------------------------------------
// OTel collector reachability probe: the dashboard "Test connection"
// button POSTs to /api/v1/settings/otel/test, which reports whether
// the persisted otlp_endpoint accepts a connection. Cover three cases:
//   - endpoint set + mock HTTP server running = {ok: true}
//   - endpoint set + nothing listening on the port = {ok: false}
//   - endpoint unset = {ok: false} with the "save a URL first" hint
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_otel_connection_endpoint_unset_returns_save_first_message() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/settings/otel/test")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["ok"], serde_json::json!(false));
    let msg = json["data"]["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("otlp_endpoint is not set"),
        "unexpected message: {msg}"
    );
}

/// The probe carries the collector's authorization header, so a redirect
/// is reported and never followed.
#[tokio::test]
async fn an_otlp_probe_follows_no_redirect() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let elsewhere = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test setup");
    let target = elsewhere.local_addr().expect("test setup");
    let collector = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test setup");
    let addr = collector.local_addr().expect("test setup");
    tokio::spawn(async move {
        let (mut sock, _) = collector.accept().await.expect("the probe connects");
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => request.extend_from_slice(&buf[..n]),
            }
        }
        let answer = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{target}/\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = sock.write_all(answer.as_bytes()).await;
        let _ = sock.shutdown().await;
    });

    let (state, sessions, limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    {
        let store = state.store.lock().await;
        let mut settings = store.get_global_settings().expect("test setup");
        settings.otlp_endpoint = Some(format!("http://{addr}"));
        settings.otlp_protocol = "http-proto".to_string();
        store.update_global_settings(&settings).expect("test setup");
    }
    let uri = "/api/v1/settings/otel/test";
    let answer = send(&state, &sessions, &limiter, "POST", uri, &admin, None).await;
    let verdict = parse_data(answer).await;
    assert!(verdict.to_string().contains("not followed"), "{verdict}");
    let followed =
        tokio::time::timeout(std::time::Duration::from_millis(200), elsewhere.accept()).await;
    assert!(followed.is_err(), "the redirect was followed");
}

#[tokio::test]
async fn test_otel_connection_reachable_when_mock_server_responds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Spawn a minimal HTTP/1.1 server on a random local port. It
    // reads until the blank-line end of headers, then replies 202.
    // The test_otel_connection probe posts with an empty body +
    // Content-Length: 0, so "headers only" is enough to serve it.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("test setup");
    let addr = listener.local_addr().expect("test setup");
    let _server = tokio::spawn(async move {
        // One connection is enough for one probe.
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            // Read until we see "\r\n\r\n" or the peer half-closes.
            let mut total = Vec::new();
            loop {
                let n = match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                total.extend_from_slice(&buf[..n]);
                if total.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                if total.len() > 16_384 {
                    break;
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = sock.shutdown().await;
        }
    });

    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Persist the mock server as the OTLP endpoint. The probe path
    // appends /v1/traces for http-proto, which our dummy server
    // ignores - it answers any path.
    {
        let s = state.store.lock().await;
        let mut cur = s.get_global_settings().expect("test setup");
        cur.otlp_endpoint = Some(format!("http://{addr}"));
        cur.otlp_protocol = "http-proto".to_string();
        s.update_global_settings(&cur).expect("test setup");
    }

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/settings/otel/test")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(
        json["data"]["ok"],
        serde_json::json!(true),
        "mock server must look reachable: {json}"
    );
    let msg = json["data"]["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("reachable"),
        "expected 'reachable' in message: {msg}"
    );
    assert!(
        json["data"]["latency_ms"].is_u64(),
        "latency_ms must be a number: {json}"
    );
}

#[tokio::test]
async fn test_otel_connection_unreachable_when_port_is_dead() {
    // Bind and immediately drop to reserve a port number that we
    // KNOW nothing is listening on. Racing another test for this
    // port is fine: the assertion is on "ok: false", which holds
    // regardless of which process eventually wins the port.
    let addr = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test setup");
        listener.local_addr().expect("test setup")
    };

    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    {
        let s = state.store.lock().await;
        let mut cur = s.get_global_settings().expect("test setup");
        cur.otlp_endpoint = Some(format!("http://{addr}"));
        cur.otlp_protocol = "http-proto".to_string();
        s.update_global_settings(&cur).expect("test setup");
    }

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/settings/otel/test")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("test setup");
    assert_eq!(json["data"]["ok"], serde_json::json!(false));
    let msg = json["data"]["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("unreachable"),
        "expected 'unreachable' in message: {msg}"
    );
}

#[tokio::test]
async fn test_rotate_bot_hmac_is_non_deterministic_across_calls() {
    // Two back-to-back rotations on the same state must produce two
    // different secrets - the rotation path pulls fresh bytes from
    // `rand::rngs::SysRng`, so a collision here means the CSPRNG call
    // was accidentally swapped for a deterministic generator.
    let (state, _session_store, _rate_limiter) = test_state().await;

    state.rotate_bot_hmac_on_cert_event().await;
    let first = {
        let s = state.store.lock().await;
        s.get_global_settings()
            .expect("test setup")
            .bot_hmac_secret_hex
    };

    state.rotate_bot_hmac_on_cert_event().await;
    let second = {
        let s = state.store.lock().await;
        s.get_global_settings()
            .expect("test setup")
            .bot_hmac_secret_hex
    };

    assert_ne!(first, second);
}

/// v1.5.1 regression : the dashboard sends `max_connections: 0` to
/// mean "clear the field" on every UPDATE where the operator has
/// not configured an explicit max (see `route-form.ts::empty(0)`).
/// The v1.5.0 `validate_route_numeric_bounds` rejected 0 outright,
/// breaking every route save. End-to-end : a route created with
/// an explicit cap must be clearable back to `None` via an UPDATE
/// carrying 0.
#[tokio::test]
async fn test_update_route_max_connections_zero_clears_the_field() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // 1. Create the route with an explicit `max_connections = 100`.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let create_body = serde_json::json!({
        "hostname": "clear-max-conn.example.com",
        "max_connections": 100,
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&create_body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    assert_eq!(json["data"]["max_connections"], 100);
    let route_id = json["data"]["id"].as_str().expect("test setup").to_string();

    // 2. UPDATE with `max_connections: 0`. The validator must let it
    //    through ; the handler normalises `Some(0) => None`.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let update_body = serde_json::json!({ "max_connections": 0 });
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&update_body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "sending max_connections=0 must not 400 any more"
    );

    // 3. Re-fetch and confirm the stored value is cleared (None
    //    serialises as null in JSON).
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    assert!(
        json["data"]["max_connections"].is_null(),
        "max_connections should be cleared to null, got: {:?}",
        json["data"]["max_connections"]
    );
}

/// v1.5.1 companion : CREATE with `max_connections: 0` also
/// normalises to `None` so a raw `curl POST` does not land a
/// meaningless `Some(0)` in the DB that would be interpreted as
/// "cap at 0 connections = reject every request".
#[tokio::test]
async fn test_create_route_max_connections_zero_stores_none() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let body = serde_json::json!({
        "hostname": "zero-max.example.com",
        "max_connections": 0,
        "auto_ban_threshold": 0,
        "return_status": 0,
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    assert!(
        json["data"]["max_connections"].is_null(),
        "max_connections=0 on create must land as None"
    );
    assert!(
        json["data"]["auto_ban_threshold"].is_null(),
        "auto_ban_threshold=0 on create must land as None"
    );
    assert!(
        json["data"]["return_status"].is_null()
            || !json["data"]
                .as_object()
                .expect("test setup")
                .contains_key("return_status"),
        "return_status=0 on create must land as None (absent or null)"
    );
}

/// v1.5.1 follow-up : `cache_ttl_s == 0` and `cache_max_bytes == 0`
/// are valid runtime configurations (always-revalidate + no
/// per-entry size cap). The v1.5.0 validator rejected both with
/// "must be in 1..=MAX", breaking every route save on routes that
/// were legitimately running a 0-TTL cache setup in production.
#[tokio::test]
async fn test_update_route_cache_ttl_zero_is_accepted() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create a route with the default TTL.
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let create_body = serde_json::json!({
        "hostname": "zero-ttl.example.com",
        "cache_enabled": true,
        "cache_ttl_s": 300,
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/routes")
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&create_body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::CREATED);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    let route_id = json["data"]["id"].as_str().expect("test setup").to_string();

    // Update to cache_ttl_s = 0 (always revalidate) + cache_max_bytes = 0
    // (no per-entry size cap).
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let update_body = serde_json::json!({ "cache_ttl_s": 0, "cache_max_bytes": 0 });
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Content-Type", "application/json")
        .header("Cookie", &cookie)
        .body(Body::from(
            serde_json::to_string(&update_body).expect("test setup"),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "cache_ttl_s=0 and cache_max_bytes=0 must not 400 any more"
    );

    // Re-fetch and confirm the values landed verbatim (cache fields
    // do NOT use the "0 => None" normalisation ; 0 IS the stored
    // value because it carries a distinct runtime semantic).
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/routes/{route_id}"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("test setup");
    assert_eq!(json["data"]["cache_ttl_s"], 0);
    assert_eq!(json["data"]["cache_max_bytes"], 0);
}

#[tokio::test]
async fn list_bans_includes_reason() {
    let (mut state, _session_store, _rate_limiter) = test_state().await;
    let bans = Arc::new(dashmap::DashMap::new());
    bans.insert(
        "10.0.0.7".to_string(),
        crate::ban::BanRecord {
            banned_at: Instant::now(),
            duration_s: 600,
            reason: crate::ban::BanReason::WafFlood,
        },
    );
    // Put the state in single-process mode with the populated ban list.
    // list_bans reads only the ban list; the other proxy handles are
    // empty defaults, and the cache backend is leaked to obtain the
    // `&'static` the variant requires (one-shot test allocation).
    state.mode = Mode::SingleProcess {
        cache_hits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        cache_misses: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        ban_list: bans,
        ewma_scores: Arc::new(dashmap::DashMap::new()),
        backend_connections: Arc::new(crate::connections::BackendConnections::new()),
        cache_backend: Box::leak(Box::new(lorica_cache::MemCache::new())),
    };

    let response = crate::cache::list_bans(axum::Extension(state))
        .await
        .expect("list_bans");
    let body = response.0;
    assert_eq!(body["data"]["total"], 1);
    assert_eq!(body["data"]["bans"][0]["ip"], "10.0.0.7");
    assert_eq!(body["data"]["bans"][0]["reason"], "waf_flood");
}

/// The ban map is keyed by the canonical spelling of an address, so an
/// unban names the ban whichever way the operator writes it; a ban held
/// under another spelling is lifted by that one.
#[tokio::test]
async fn an_unban_accepts_every_spelling_of_the_address() {
    let (mut state, sessions, limiter) = test_state().await;
    let bans = Arc::new(dashmap::DashMap::new());
    let ban = || crate::ban::BanRecord {
        banned_at: Instant::now(),
        duration_s: 600,
        reason: crate::ban::BanReason::Manual,
    };
    bans.insert("2001:db8::7".to_string(), ban());
    bans.insert("2001:DB8::8".to_string(), ban());
    state.mode = Mode::SingleProcess {
        cache_hits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        cache_misses: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        ban_list: Arc::clone(&bans),
        ewma_scores: Arc::new(dashmap::DashMap::new()),
        backend_connections: Arc::new(crate::connections::BackendConnections::new()),
        cache_backend: Box::leak(Box::new(lorica_cache::MemCache::new())),
    };
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    for (spelling, expected) in [
        ("2001:DB8:0:0::7", StatusCode::OK),
        ("2001:DB8::8", StatusCode::OK),
        ("2001:db8::9", StatusCode::NOT_FOUND),
    ] {
        let uri = format!("/api/v1/bans/{spelling}");
        let answer = send(&state, &sessions, &limiter, "DELETE", &uri, &admin, None).await;
        assert_eq!(answer.status(), expected, "{spelling}");
    }
    assert!(bans.is_empty());
}

/// A node matches a request by the canonical spelling of its address, so
/// the fleet is sent that one: a ban pushed as typed was reported as
/// applied and blocked nobody.
#[tokio::test]
async fn a_fleet_ban_is_pushed_and_recorded_in_the_spelling_requests_match() {
    let (mut state, sessions, limiter) = test_state().await;
    let dir = tempfile::tempdir().expect("test setup: dir");
    let log_store =
        Arc::new(crate::log_store::LogStore::open(dir.path()).expect("test setup: log store"));
    state.log_store = Some(Arc::clone(&log_store));
    let (control, _liveness) = test_control_plane();
    state.cluster = crate::cluster::ClusterRuntime::ControlPlane(control);
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    let ban = |client_ip: &str| serde_json::json!({ "client_ip": client_ip, "duration_s": 60 });
    let uri = "/api/v1/cluster/bans";
    for (given, expected) in [
        ("2001:DB8:0:0::7", StatusCode::OK),
        ("app.example.com", StatusCode::BAD_REQUEST),
    ] {
        let body = Some(ban(given));
        let answer = send(&state, &sessions, &limiter, "POST", uri, &admin, body).await;
        assert_eq!(answer.status(), expected, "{given}");
    }
    log_store.flush_audit().await.expect("the audit drains");
    let (rows, _) = log_store
        .query_audit(&crate::audit::AuditQuery {
            operator: None,
            action_prefix: Some("cluster.ban.".to_string()),
            from: None,
            to: None,
            limit: 10,
            before_id: None,
            node_id: None,
        })
        .expect("audit query");
    let targets: Vec<&str> = rows.iter().map(|row| row.target_id.as_str()).collect();
    assert_eq!(targets, ["2001:db8::7"]);
}

/// Supervisor mode holds no ban map: the unban reaches every worker as a
/// directive, and the listing drops the IP without waiting for the
/// workers' next report. Before, it answered 404 "ban list not
/// available" while the listing showed the ban.
#[tokio::test]
async fn test_unban_in_worker_mode_reaches_every_worker() {
    let (state, session_store, rate_limiter) = test_state_with_workers().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let mut directives = state
        .worker_directives()
        .expect("supervisor mode")
        .subscribe();
    let agg = Arc::clone(state.aggregated_metrics().expect("supervisor mode"));
    agg.update_worker(
        1,
        0,
        0,
        0,
        vec![(
            "192.0.2.10".to_string(),
            300,
            600,
            crate::ban::BanReason::WafCriticalRule,
        )],
        std::collections::HashMap::new(),
        std::collections::HashMap::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        crate::workers::CaptureGauges::default(),
        0,
    )
    .await;

    let router = app(state, session_store, rate_limiter);
    let delete = |ip: &str| {
        Request::builder()
            .method("DELETE")
            .uri(format!("/api/v1/bans/{ip}"))
            .header("Cookie", &cookie)
            .body(Body::empty())
            .expect("test setup")
    };
    let response = router
        .clone()
        .oneshot(delete("192.0.2.10"))
        .await
        .expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        directives
            .try_recv()
            .expect("a directive went to the workers"),
        crate::workers::WorkerDirective::Unban("192.0.2.10".to_string())
    );
    assert!(
        agg.merged_ban_list().await.is_empty(),
        "the listing forgets the ban at once"
    );

    let response = router
        .oneshot(delete("192.0.2.10"))
        .await
        .expect("test setup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// Report `latency` for `worker_id` as its metrics report would, every
/// other figure zero.
async fn report_request_latency(
    agg: &crate::workers::AggregatedMetrics,
    worker_id: u32,
    latency: Vec<crate::metrics::RouteLatency>,
) {
    agg.update_worker(
        worker_id,
        0,
        0,
        0,
        Vec::new(),
        std::collections::HashMap::new(),
        std::collections::HashMap::new(),
        Vec::new(),
        Vec::new(),
        latency,
        crate::workers::CaptureGauges::default(),
        0,
    )
    .await;
}

/// Under `--workers` the requests are timed in the workers, whose
/// registries nobody scrapes: the supervisor's `/metrics` renders the
/// latency histogram they report, summed across them, in place of its
/// own. Before, the family was absent and the dashboard's p50/p95/p99
/// panel stayed empty on every multi-worker node.
// `get_metrics` refreshes system counters under `block_in_place`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_worker_request_latency_reaches_the_supervisor_metrics() {
    let (state, session_store, rate_limiter) = test_state_with_workers().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    // A request this process timed itself: in supervisor mode it is not
    // the node's latency and must not show next to the workers'.
    crate::metrics::record_request("supervisor-own-latency", 200, 0.002);

    // Each worker's histogram is built against the exporter's own
    // bounds, so the bucket layout is not one this test types.
    let worker_histogram = |observations: &[f64]| -> crate::metrics::RouteLatency {
        let bounds: &[f64] = crate::metrics::HTTP_REQUEST_DURATION_BUCKETS_S;
        crate::metrics::RouteLatency {
            route_id: "route-worker-latency".to_string(),
            cumulative_counts: bounds
                .iter()
                .map(|bound| observations.iter().filter(|o| *o <= bound).count() as u64)
                .collect(),
            sum_seconds: observations.iter().sum(),
            count: observations.len() as u64,
        }
    };
    let agg = Arc::clone(state.aggregated_metrics().expect("supervisor mode"));
    report_request_latency(&agg, 1, vec![worker_histogram(&[0.003, 0.2])]).await;
    report_request_latency(&agg, 2, vec![worker_histogram(&[0.003])]).await;
    let expected = worker_histogram(&[0.003, 0.2, 0.003]);

    let router = app(state, session_store, rate_limiter);
    let req = Request::builder()
        .method("GET")
        .uri("/metrics")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let text = String::from_utf8_lossy(&body);

    let family = "lorica_http_request_duration_seconds";
    assert_eq!(
        text.matches(&format!("# TYPE {family} histogram")).count(),
        1,
        "the family is exposed once: {text}"
    );
    assert!(
        !text.contains(&format!(
            "{family}_count{{route_id=\"supervisor-own-latency\"}}"
        )),
        "the supervisor's own timings are not the node's: {text}"
    );
    for (bound, count) in crate::metrics::HTTP_REQUEST_DURATION_BUCKETS_S
        .iter()
        .zip(&expected.cumulative_counts)
    {
        let line =
            format!("{family}_bucket{{route_id=\"route-worker-latency\",le=\"{bound}\"}} {count}");
        assert!(text.contains(&line), "missing `{line}`: {text}");
    }
    let total = expected.count;
    for line in [
        format!("{family}_bucket{{route_id=\"route-worker-latency\",le=\"+Inf\"}} {total}"),
        format!("{family}_count{{route_id=\"route-worker-latency\"}} {total}"),
        format!(
            "{family}_sum{{route_id=\"route-worker-latency\"}} {}",
            expected.sum_seconds
        ),
    ] {
        assert!(text.contains(&line), "missing `{line}`: {text}");
    }
}

// ---- Hot binary upgrade (Story 8.4) ----

/// Read the live value of `lorica_hot_upgrade_total{outcome=...}` from
/// the process-global registry so a test can assert the AC #5 counter
/// ticked. Returns 0 when the label combination has not been touched.
fn hot_upgrade_counter(outcome: &str) -> u64 {
    for mf in lorica_metrics::gather() {
        if mf.name() != "lorica_hot_upgrade_total" {
            continue;
        }
        for m in mf.get_metric() {
            let hit = m
                .get_label()
                .iter()
                .any(|l| l.name() == "outcome" && l.value() == outcome);
            if hit {
                return m.get_counter().value() as u64;
            }
        }
    }
    0
}

/// Read `lorica_hot_upgrade_stream_connections_total{stream_id,outcome}`
/// as the registry renders it, or `None` when the series does not exist.
fn hot_upgrade_stream_connections_counter(stream_id: &str, outcome: &str) -> Option<u64> {
    lorica_metrics::gather()
        .iter()
        .filter(|mf| mf.name() == "lorica_hot_upgrade_stream_connections_total")
        .flat_map(|mf| mf.get_metric())
        .find(|m| {
            let has = |name: &str, value: &str| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == name && l.value() == value)
            };
            has("stream_id", stream_id) && has("outcome", outcome)
        })
        .map(|m| m.get_counter().value() as u64)
}

#[test]
fn hot_upgrade_stream_connections_count_each_outcome_per_stream() {
    use crate::metrics::{record_hot_upgrade_stream_connections, HotUpgradeStreamOutcome};
    let stream_id = "s1211c-counts";
    for (i, outcome) in HotUpgradeStreamOutcome::ALL.into_iter().enumerate() {
        let first = 3 + i as u64;
        record_hot_upgrade_stream_connections(stream_id, outcome, first);
        record_hot_upgrade_stream_connections(stream_id, outcome, 10);
        assert_eq!(
            hot_upgrade_stream_connections_counter(stream_id, outcome.as_str()),
            Some(first + 10),
            "{outcome:?} adds what each report says"
        );
        assert_eq!(
            crate::metrics::hot_upgrade_stream_connections_value(stream_id, outcome),
            Some(first + 10)
        );
    }
    // A zero still renders the series: every outcome of a drained stream
    // exists even when nothing finished on its own.
    record_hot_upgrade_stream_connections("s1211c-zero", HotUpgradeStreamOutcome::Finished, 0);
    assert_eq!(
        hot_upgrade_stream_connections_counter("s1211c-zero", "finished"),
        Some(0)
    );
}

#[test]
fn hot_upgrade_stream_connections_series_go_with_their_stream() {
    use crate::metrics::{
        record_hot_upgrade_stream_connections, retain_hot_upgrade_stream_connections,
        HotUpgradeStreamOutcome,
    };
    for outcome in HotUpgradeStreamOutcome::ALL {
        record_hot_upgrade_stream_connections("s1211c-kept", outcome, 1);
        record_hot_upgrade_stream_connections("s1211c-deleted", outcome, 1);
    }

    // Other tests record in the same registry: keep every stream but the
    // deleted one, as a table holding them would.
    retain_hot_upgrade_stream_connections(|id| id != "s1211c-deleted");

    for outcome in HotUpgradeStreamOutcome::ALL {
        assert_eq!(
            hot_upgrade_stream_connections_counter("s1211c-deleted", outcome.as_str()),
            None
        );
        assert_eq!(
            hot_upgrade_stream_connections_counter("s1211c-kept", outcome.as_str()),
            Some(1)
        );
    }
}

#[test]
fn hot_upgrade_total_keeps_its_one_outcome_label_and_its_declared_outcomes() {
    // The outcomes `lorica_hot_upgrade_total` declares are the ones its
    // help names; the per-stream connection counts live on their own
    // family and never add a label here (Story 12.11 Resolved 1).
    crate::metrics::record_hot_upgrade_stream_connections(
        "s1211c-total",
        crate::metrics::HotUpgradeStreamOutcome::Drained,
        1,
    );
    let family = |name: &str| {
        lorica_metrics::gather()
            .into_iter()
            .find(|mf| mf.name() == name)
    };
    let declared: Vec<String> = {
        crate::metrics::record_hot_upgrade("completed");
        let help = family("lorica_hot_upgrade_total")
            .expect("the family renders once recorded")
            .help()
            .to_string();
        let list = help
            .split_once("outcome=")
            .and_then(|(_, rest)| rest.split(')').next())
            .expect("the help declares the outcomes");
        list.split('|').map(str::to_string).collect()
    };
    for outcome in &declared {
        crate::metrics::record_hot_upgrade(outcome);
    }
    let rendered = family("lorica_hot_upgrade_total").expect("the family renders");
    let mut seen: Vec<String> = Vec::new();
    for m in rendered.get_metric() {
        let names: Vec<&str> = m.get_label().iter().map(|l| l.name()).collect();
        assert_eq!(names, vec!["outcome"]);
        seen.push(m.get_label()[0].value().to_string());
    }
    seen.sort();
    let mut expected = declared.clone();
    expected.sort();
    assert_eq!(seen, expected);
}

/// Build a `multipart/form-data` body with a `binary` part (raw bytes)
/// and a `signature` part (hex). Returns `(content_type, body)`.
fn build_upgrade_multipart(binary: &[u8], signature_hex: &str) -> (String, Vec<u8>) {
    let boundary = "lorica84boundary";
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"binary\"; filename=\"lorica\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(binary);
    body.extend_from_slice(b"\r\n");
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"signature\"\r\n\r\n{signature_hex}\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[tokio::test]
async fn upgrade_endpoint_valid_signature_stages_and_200s() {
    use ed25519_dalek::{Signer, SigningKey};

    let data_dir = tempfile::tempdir().expect("test tempdir");
    let signing = SigningKey::from_bytes(&[42u8; 32]);
    let key_path = data_dir.path().join("upgrade-signing.pub");
    std::fs::write(&key_path, hex_encode(signing.verifying_key().as_bytes()))
        .expect("write key file");

    let (mut state, session_store, rate_limiter) = test_state().await;
    state.data_dir = data_dir.path().to_path_buf();
    {
        let store = state.store.lock().await;
        let mut s = store.get_global_settings().expect("get settings");
        s.upgrade_signing_pubkey_path = Some(key_path.to_string_lossy().into_owned());
        store.update_global_settings(&s).expect("set pubkey path");
    }

    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let binary = b"fake new lorica binary v9.9.9";
    let signature_hex = hex_encode(&signing.sign(binary).to_bytes());
    let (content_type, body) = build_upgrade_multipart(binary, &signature_hex);

    let before = hot_upgrade_counter("ok");

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/system/upgrade")
        .header("Content-Type", content_type)
        .header(http::header::COOKIE, &cookie)
        .body(Body::from(body))
        .expect("build request");
    let response = router.oneshot(req).await.expect("request");
    assert_eq!(response.status(), StatusCode::OK);

    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("json");
    assert_eq!(json["data"]["size"], binary.len() as u64);
    assert!(json["data"]["sha256"].as_str().expect("sha256").len() == 64);

    let staged = data_dir.path().join("upgrade").join("lorica.new");
    assert!(staged.exists(), "verified binary must be staged");
    assert_eq!(std::fs::read(&staged).expect("read staged"), binary);

    assert!(
        hot_upgrade_counter("ok") > before,
        "the ok outcome counter must increment on a successful stage"
    );
}

#[tokio::test]
async fn upgrade_endpoint_bad_signature_400s_and_increments_counter() {
    use ed25519_dalek::{Signer, SigningKey};

    let data_dir = tempfile::tempdir().expect("test tempdir");
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let key_path = data_dir.path().join("upgrade-signing.pub");
    std::fs::write(&key_path, hex_encode(signing.verifying_key().as_bytes()))
        .expect("write key file");

    let (mut state, session_store, rate_limiter) = test_state().await;
    state.data_dir = data_dir.path().to_path_buf();
    {
        let store = state.store.lock().await;
        let mut s = store.get_global_settings().expect("get settings");
        s.upgrade_signing_pubkey_path = Some(key_path.to_string_lossy().into_owned());
        store.update_global_settings(&s).expect("set pubkey path");
    }

    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let binary = b"fake new lorica binary";
    // Sign different bytes so the signature does not match `binary`.
    let mut signature = signing.sign(b"a different payload").to_bytes();
    signature[0] ^= 0xff;
    let signature_hex = hex_encode(&signature);
    let (content_type, body) = build_upgrade_multipart(binary, &signature_hex);

    let before = hot_upgrade_counter("signature_failed");

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/system/upgrade")
        .header("Content-Type", content_type)
        .header(http::header::COOKIE, &cookie)
        .body(Body::from(body))
        .expect("build request");
    let response = router.oneshot(req).await.expect("request");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    assert!(
        hot_upgrade_counter("signature_failed") > before,
        "the signature_failed outcome counter must increment on a bad signature"
    );

    // Nothing must be staged on a rejected upload.
    assert!(!data_dir.path().join("upgrade").join("lorica.new").exists());
}

#[tokio::test]
async fn upgrade_endpoint_missing_signing_key_400s() {
    use ed25519_dalek::{Signer, SigningKey};

    let data_dir = tempfile::tempdir().expect("test tempdir");
    let (mut state, session_store, rate_limiter) = test_state().await;
    state.data_dir = data_dir.path().to_path_buf();
    // Deliberately leave `upgrade_signing_pubkey_path` unset (None).

    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let signing = SigningKey::from_bytes(&[3u8; 32]);
    let binary = b"some binary";
    let signature_hex = hex_encode(&signing.sign(binary).to_bytes());
    let (content_type, body) = build_upgrade_multipart(binary, &signature_hex);

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/system/upgrade")
        .header("Content-Type", content_type)
        .header(http::header::COOKIE, &cookie)
        .body(Body::from(body))
        .expect("build request");
    let response = router.oneshot(req).await.expect("request");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let resp_body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("json");
    assert_eq!(
        json["error"]["message"], "bad request: no upgrade signing key configured",
        "an unconfigured signing key must produce the documented 400 message"
    );
}

// ---- Upgrade preview (Story 12.11 D-f) ----

const UPGRADE_PREVIEW: &str = "/api/v1/system/upgrade/preview";

/// A stream named `name` of `protocol` on `port`, listening on a private
/// address so a UDP one needs no source allowlist.
fn preview_model(
    name: &str,
    protocol: lorica_config::models::StreamProtocol,
    port: u16,
) -> lorica_config::models::Stream {
    lorica_config::models::Stream::new(
        uuid::Uuid::new_v4().to_string(),
        name.to_string(),
        protocol,
        "10.0.0.10".parse().expect("test setup: an address"),
        port,
        port,
        chrono::Utc::now(),
    )
}

/// [`preview_model`], stored, and bound on this node when `states` is
/// given.
async fn preview_stream(
    state: &AppState,
    states: Option<&lorica_stream::StreamBindStates>,
    name: &str,
    protocol: lorica_config::models::StreamProtocol,
    port: u16,
) -> lorica_config::models::Stream {
    let stream = preview_model(name, protocol, port);
    store_preview_stream(state, states, &stream).await;
    stream
}

async fn store_preview_stream(
    state: &AppState,
    states: Option<&lorica_stream::StreamBindStates>,
    stream: &lorica_config::models::Stream,
) {
    state
        .store
        .lock()
        .await
        .create_stream(stream)
        .expect("test setup: stream");
    if let Some(states) = states {
        states.set_bound(&stream.id, 2, 2);
    }
}

/// A node whose stream plane reads `states`.
async fn preview_node(
    states: &lorica_stream::StreamBindStates,
) -> (AppState, SessionStore, RateLimiter) {
    let (mut state, sessions, limiter) = test_state().await;
    state.stream_plane = crate::stream_budget::StreamPlaneState::new(states.clone(), 65_536, 2);
    (state, sessions, limiter)
}

async fn set_drain_timeout(state: &AppState, seconds: u32) {
    let store = state.store.lock().await;
    let mut settings = store.get_global_settings().expect("test setup: settings");
    settings.worker_drain_timeout_s = seconds;
    store
        .update_global_settings(&settings)
        .expect("test setup: settings");
}

async fn preview_as(
    state: &AppState,
    sessions: &SessionStore,
    limiter: &RateLimiter,
    cookie: &str,
) -> (StatusCode, serde_json::Value) {
    let response = send(
        state,
        sessions,
        limiter,
        "GET",
        UPGRADE_PREVIEW,
        cookie,
        None,
    )
    .await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, serde_json::from_slice(&body).expect("json"))
}

#[tokio::test]
async fn the_upgrade_preview_is_refused_below_the_uploads_role() {
    let (state, sessions, limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    let operator = create_user_and_login(
        &state,
        &sessions,
        &limiter,
        "operator01",
        lorica_config::models::Role::Operator,
    )
    .await;

    let (status, answer) = preview_as(&state, &sessions, &limiter, &operator).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    let (status, answer) = preview_as(&state, &sessions, &limiter, &admin).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

#[tokio::test]
async fn a_single_process_node_previews_no_handoff_and_the_stored_drain() {
    let states = lorica_stream::StreamBindStates::new();
    let (mut state, sessions, limiter) = preview_node(&states).await;
    state.mode = Mode::SingleProcess {
        cache_hits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        cache_misses: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        ban_list: Arc::new(crate::ban::BanMap::new()),
        ewma_scores: Arc::new(dashmap::DashMap::new()),
        backend_connections: Arc::new(crate::connections::BackendConnections::new()),
        cache_backend: Box::leak(Box::new(lorica_cache::MemCache::new())),
    };
    set_drain_timeout(&state, 120).await;
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;

    let (status, answer) = preview_as(&state, &sessions, &limiter, &admin).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["data"]["handoff_available"], false);
    assert_eq!(answer["data"]["drain_timeout_s"], 120);
    assert_eq!(answer["data"]["streams"], serde_json::json!([]));
}

#[tokio::test]
async fn a_supervisor_previews_a_handoff_with_the_workers_counters_pulled_first() {
    use crate::stream_metrics::stream_metrics;

    // A worker id no other test reports under, since the collector the
    // handler reads is the process's.
    const WORKER: u32 = 12_011;
    let states = lorica_stream::StreamBindStates::new();
    let (mut state, sessions, limiter) = preview_node(&states).await;
    let pg = preview_stream(
        &state,
        Some(&states),
        "pg",
        lorica_config::models::StreamProtocol::Tcp,
        5432,
    )
    .await;
    let counters = Arc::new(lorica_stream::StreamCounters::new());
    let _open = counters.stream(&pg.id).accept();
    let pulled = Arc::clone(&counters);
    let refresher: crate::server::MetricsRefresher =
        Arc::new(move || -> futures_util::future::BoxFuture<'static, ()> {
            let counters = Arc::clone(&pulled);
            Box::pin(async move {
                stream_metrics().apply_worker(WORKER, &counters.snapshot());
            })
        });
    let (upgrade_trigger, _staged) = tokio::sync::mpsc::channel(1);
    state.mode = Mode::Supervisor {
        worker_metrics: Arc::new(WorkerMetrics::new()),
        aggregated_metrics: Arc::new(crate::workers::AggregatedMetrics::new()),
        metrics_refresher: Some(refresher),
        worker_telemetry_clearer: None,
        upgrade_trigger,
        worker_directives: tokio::sync::broadcast::channel(
            crate::workers::WORKER_DIRECTIVE_CAPACITY,
        )
        .0,
    };
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;

    let (status, answer) = preview_as(&state, &sessions, &limiter, &admin).await;
    stream_metrics().forget_worker(WORKER);
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["data"]["handoff_available"], true);
    let streams = answer["data"]["streams"].as_array().expect("streams");
    assert_eq!(streams.len(), 1, "{answer}");
    assert_eq!(streams[0]["stream_id"], pg.id.as_str());
    assert_eq!(
        streams[0]["established"], 1,
        "the connection the refresher pulled: {answer}"
    );
}

#[tokio::test]
async fn each_bound_stream_previews_what_the_upgrade_does_to_it_and_its_open_count() {
    use lorica_config::models::{StreamProtocol, UpgradePolicy};

    let states = lorica_stream::StreamBindStates::new();
    let (state, _, _) = preview_node(&states).await;
    let tcp = preview_stream(&state, Some(&states), "a-tcp", StreamProtocol::Tcp, 5432).await;
    let bounded = preview_stream(&state, Some(&states), "b-dns", StreamProtocol::Udp, 53).await;
    let mut unbounded = preview_model("c-media", StreamProtocol::Udp, 5004);
    unbounded
        .udp
        .as_mut()
        .expect("a UDP stream has UDP settings")
        .unbounded_responses = true;
    store_preview_stream(&state, Some(&states), &unbounded).await;
    preview_stream(&state, None, "d-unbound", StreamProtocol::Tcp, 2525).await;

    // Two workers: the aggregate is their sum.
    let first = lorica_stream::StreamCounters::new();
    let second = lorica_stream::StreamCounters::new();
    let _open = [
        first.stream(&tcp.id).accept(),
        first.stream(&tcp.id).accept(),
        second.stream(&tcp.id).accept(),
        second.stream(&bounded.id).accept(),
    ];
    let collector = crate::stream_metrics::StreamMetricsCollector::new();
    collector.apply_worker(1, &first.snapshot());
    collector.apply_worker(2, &second.snapshot());

    let preview = crate::upgrade::upgrade_preview(&state, &collector)
        .await
        .expect("a preview");
    let seen: Vec<(&str, u64, UpgradePolicy)> = preview
        .streams
        .iter()
        .map(|s| (s.stream_id.as_str(), s.established, s.on_upgrade))
        .collect();
    assert_eq!(
        seen,
        vec![
            (tcp.id.as_str(), 3, UpgradePolicy::Drain),
            (bounded.id.as_str(), 1, UpgradePolicy::RelayInFlight),
            (unbounded.id.as_str(), 0, UpgradePolicy::Close),
        ],
        "every bound stream, its policy and its open count; the unbound one is absent"
    );
    assert!(preview.streams.iter().all(|s| !s.drains_on_upgrade));
    assert!(
        !preview.handoff_available,
        "no handoff, so no transfer, whatever the switch says"
    );
}

#[tokio::test]
async fn a_node_that_hands_off_previews_transfer_where_the_switch_and_the_stream_allow_it() {
    use lorica_config::models::{StreamProtocol, UpgradePolicy};

    let states = lorica_stream::StreamBindStates::new();
    let (mut state, _, _) = test_state_with_workers().await;
    state.stream_plane = crate::stream_budget::StreamPlaneState::new(states.clone(), 65_536, 2);
    let tcp = preview_stream(&state, Some(&states), "a-tcp", StreamProtocol::Tcp, 5432).await;
    let mut opted_out = preview_model("b-pinned", StreamProtocol::Tcp, 5433);
    opted_out.transfer_on_upgrade = false;
    store_preview_stream(&state, Some(&states), &opted_out).await;
    let udp = preview_stream(&state, Some(&states), "c-dns", StreamProtocol::Udp, 53).await;
    let collector = crate::stream_metrics::StreamMetricsCollector::new();

    let policies = |preview: crate::upgrade::UpgradePreview| -> Vec<(String, UpgradePolicy)> {
        assert!(preview.handoff_available);
        preview
            .streams
            .into_iter()
            .map(|s| (s.stream_id, s.on_upgrade))
            .collect()
    };
    let on = crate::upgrade::upgrade_preview(&state, &collector)
        .await
        .expect("a preview");
    assert_eq!(
        policies(on),
        vec![
            (tcp.id.clone(), UpgradePolicy::Transfer),
            (opted_out.id.clone(), UpgradePolicy::Drain),
            (udp.id.clone(), UpgradePolicy::Transfer),
        ],
        "the switch on by default; the opted-out stream drains"
    );

    {
        let store = state.store.lock().await;
        let mut settings = store.get_global_settings().expect("test setup: settings");
        settings.stream_transfer_on_upgrade = false;
        store
            .update_global_settings(&settings)
            .expect("test setup: settings");
    }
    let off = crate::upgrade::upgrade_preview(&state, &collector)
        .await
        .expect("a preview");
    assert_eq!(
        policies(off),
        vec![
            (tcp.id.clone(), UpgradePolicy::Drain),
            (opted_out.id.clone(), UpgradePolicy::Drain),
            (udp.id.clone(), UpgradePolicy::RelayInFlight),
        ],
        "the switch off: every stream as 1.11 drained it"
    );
}

#[tokio::test]
async fn the_preview_splits_each_streams_open_count_and_names_the_switch_that_decided() {
    use crate::upgrade::TransferDecision;
    use lorica_config::models::StreamProtocol;

    let states = lorica_stream::StreamBindStates::new();
    let (mut state, _, _) = test_state_with_workers().await;
    state.stream_plane = crate::stream_budget::StreamPlaneState::new(states.clone(), 65_536, 2);
    let tcp = preview_stream(&state, Some(&states), "a-tcp", StreamProtocol::Tcp, 5432).await;
    let mut opted_out = preview_model("b-pinned", StreamProtocol::Tcp, 5433);
    opted_out.transfer_on_upgrade = false;
    store_preview_stream(&state, Some(&states), &opted_out).await;
    let mut terminating = preview_model("c-tls", StreamProtocol::Tcp, 5434);
    terminating.tls_mode = lorica_config::models::StreamTlsMode::Terminate;
    terminating.tls_terminate = Some(lorica_config::models::StreamTlsTerminate {
        certificate_ids: vec!["server".into()],
        client_auth: None,
    });
    terminating.match_rules = vec![lorica_config::models::StreamMatchRule {
        name: "db".into(),
        matcher: lorica_config::models::StreamMatcher::Tls {
            server_names: vec!["db.example.com".into()],
            alpn: Vec::new(),
        },
    }];
    store_preview_stream(&state, Some(&states), &terminating).await;

    let counters = lorica_stream::StreamCounters::new();
    let _open = [
        counters.stream(&tcp.id).accept(),
        counters.stream(&tcp.id).accept(),
        counters.stream(&tcp.id).accept(),
        counters.stream(&opted_out.id).accept(),
        counters.stream(&terminating.id).accept(),
        counters.stream(&terminating.id).accept(),
    ];
    let collector = crate::stream_metrics::StreamMetricsCollector::new();
    collector.apply_worker(1, &counters.snapshot());
    // A gauge where the stream does not transfer is not counted: the
    // decision is the preview's, not the worker's.
    collector.apply_worker_transfer_eligible(
        1,
        std::collections::BTreeMap::from([
            (tcp.id.clone(), 2),
            (opted_out.id.clone(), 1),
            (terminating.id.clone(), 1),
        ]),
    );

    let split =
        |preview: crate::upgrade::UpgradePreview| -> Vec<(String, TransferDecision, u64, u64)> {
            preview
                .streams
                .into_iter()
                .map(|s| {
                    assert_eq!(s.transfer_eligible + s.draining, s.established);
                    (s.stream_id, s.transfer, s.transfer_eligible, s.draining)
                })
                .collect()
        };
    let on = crate::upgrade::upgrade_preview(&state, &collector)
        .await
        .expect("a preview");
    let json = serde_json::to_value(&on).expect("the preview serializes");
    let tls_entry = json["streams"]
        .as_array()
        .expect("a stream list")
        .iter()
        .find(|s| s["stream_id"] == terminating.id.as_str())
        .expect("the terminating stream listed");
    assert_eq!(
        tls_entry["transfer"],
        TransferDecision::NotEligible.as_str()
    );
    assert_eq!(tls_entry["drains_on_upgrade"], true);
    assert_eq!(
        split(on),
        vec![
            (tcp.id.clone(), TransferDecision::Transfer, 2, 1),
            (opted_out.id.clone(), TransferDecision::StreamSetting, 0, 1),
            (terminating.id.clone(), TransferDecision::NotEligible, 0, 2),
        ],
        "the eligible gauge counts only where the stream transfers"
    );

    {
        let store = state.store.lock().await;
        let mut settings = store.get_global_settings().expect("test setup: settings");
        settings.stream_transfer_on_upgrade = false;
        store
            .update_global_settings(&settings)
            .expect("test setup: settings");
    }
    let off = crate::upgrade::upgrade_preview(&state, &collector)
        .await
        .expect("a preview");
    assert_eq!(
        split(off),
        vec![
            (tcp.id.clone(), TransferDecision::NodeSwitch, 0, 3),
            (opted_out.id.clone(), TransferDecision::NodeSwitch, 0, 1),
            (terminating.id.clone(), TransferDecision::NodeSwitch, 0, 2),
        ],
        "the node switch is named before the stream's own"
    );
}

#[test]
fn a_transfer_decision_says_transfer_exactly_when_the_policy_does() {
    use crate::upgrade::TransferDecision;
    use lorica_config::models::{StreamProtocol, StreamUpstreamTls, UpgradePolicy};

    for protocol in [StreamProtocol::Tcp, StreamProtocol::Udp] {
        for (handoff, node, own, tls) in
            (0..16u8).map(|bits| (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0))
        {
            let mut stream = preview_model("s", protocol, 5432);
            stream.transfer_on_upgrade = own;
            if tls {
                stream.upstream_tls = Some(StreamUpstreamTls::default());
            }
            let decision = TransferDecision::of(&stream, handoff, node);
            assert_eq!(
                decision == TransferDecision::Transfer,
                stream.upgrade_policy(handoff && node) == UpgradePolicy::Transfer,
                "{protocol:?} handoff={handoff} node={node} own={own} tls={tls}: {decision:?}"
            );
            if !handoff {
                assert_eq!(decision, TransferDecision::SingleProcess);
            }
        }
    }
}

#[tokio::test]
async fn the_upgrade_report_serves_the_last_drain_report_received() {
    use crate::upgrade::{
        DrainReport, GenerationDrainEnd, GenerationTransfer, PairAbort, PairEnd, StreamDrainCounts,
        TransferSkip,
    };

    let (state, sessions, limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    let operator = create_user_and_login(
        &state,
        &sessions,
        &limiter,
        "operator02",
        lorica_config::models::Role::Operator,
    )
    .await;
    let get = |cookie: String| {
        let (state, sessions, limiter) = (state.clone(), sessions.clone(), limiter.clone());
        async move {
            let response = send(
                &state,
                &sessions,
                &limiter,
                "GET",
                "/api/v1/system/upgrade/report",
                &cookie,
                None,
            )
            .await;
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("body");
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&body).expect("json"),
            )
        }
    };

    let (status, _) = get(operator).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut transfer = GenerationTransfer {
        applied: true,
        timeout_ms: 1_000,
        ..GenerationTransfer::default()
    };
    transfer.record_pairs([
        PairEnd::Committed,
        PairEnd::Idle,
        PairEnd::Aborted(PairAbort::NoReady),
        PairEnd::Committed,
    ]);
    let report = DrainReport {
        old_pid: 10,
        new_pid: 20,
        drain_timeout_s: 30,
        drain_secs: 1.5,
        end: GenerationDrainEnd::Idle,
        workers_unreported: 0,
        http_cut: 0,
        streams: std::collections::BTreeMap::from([(
            "s1".to_string(),
            StreamDrainCounts {
                closed: 1,
                finished: 2,
                transferred: 3,
                slot_overflow: 4,
            },
        )]),
        transfer: Some(transfer),
    };
    crate::upgrade::record_last_drain_report(report.clone());
    let (status, answer) = get(admin).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let last = &answer["data"]["last"];
    assert_eq!(last["report"]["streams"]["s1"]["transferred"], 3);
    assert_eq!(last["report"]["streams"]["s1"]["slot_overflow"], 4);
    let served = &last["report"]["transfer"];
    assert_eq!(served["skipped"], serde_json::Value::Null);
    assert_eq!(
        (
            &served["worker_pairs"],
            &served["pairs_committed"],
            &served["pairs_idle"],
            &served["pairs_aborted"]
        ),
        (
            &serde_json::json!(4),
            &serde_json::json!(2),
            &serde_json::json!(1),
            &serde_json::json!(1)
        )
    );
    assert_eq!(
        served["pair_aborts"],
        serde_json::json!([{ "reason": "no_ready", "pairs": 1 }])
    );

    let schema = openapi_schema("DrainReport");
    let body = serde_json::to_value(&report).expect("serialises");
    assert_eq!(openapi_properties(&schema), json_keys(&body));
    assert_eq!(
        openapi_list(&schema, "      ", "required"),
        json_keys(&body)
    );
    let skips: std::collections::BTreeSet<String> = TransferSkip::ALL
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();
    let at = schema
        .iter()
        .position(|l| l.trim_end() == "            skipped:")
        .expect("a skipped property");
    assert_eq!(openapi_list(&schema[at..], "              ", "enum"), skips);
    let at = schema
        .iter()
        .position(|l| l.trim_end() == "        streams:")
        .expect("a streams property");
    assert_eq!(
        openapi_list(&schema[at..], "            ", "required"),
        json_keys(&body["streams"]["s1"])
    );
    let at = schema
        .iter()
        .position(|l| l.trim_end() == "        transfer:")
        .expect("a transfer property");
    assert_eq!(
        openapi_list(&schema[at..], "          ", "required"),
        json_keys(&body["transfer"])
    );
    let at = schema
        .iter()
        .position(|l| l.trim_end() == "                  reason:")
        .expect("a pair abort reason");
    let reasons: std::collections::BTreeSet<String> = PairAbort::ALL
        .iter()
        .map(|r| r.as_str().to_string())
        .collect();
    assert_eq!(
        openapi_list(&schema[at..], "                    ", "enum"),
        reasons
    );
    for reason in PairAbort::ALL {
        assert_eq!(
            serde_json::to_value(reason).unwrap(),
            reason.as_str(),
            "the served word is the published one"
        );
    }
    assert!(
        TransferSkip::ALL
            .iter()
            .all(|s| serde_json::to_value(s).unwrap() == s.as_str()),
        "the served skip words are the published ones"
    );
    assert_eq!(
        openapi_list(&openapi_schema("UpgradeReport"), "      ", "required"),
        json_keys(&serde_json::to_value(crate::upgrade::UpgradeReport { last: None }).unwrap())
    );
}

/// The preview computes `draining` as `established` minus
/// `transfer_eligible`, and the published description says so.
#[test]
fn the_draining_description_states_what_the_preview_computes() {
    let schema = openapi_schema("UpgradePreviewStream");
    let at = schema
        .iter()
        .position(|l| l.trim_end() == "        draining:")
        .expect("the draining property");
    let description: String = schema[at + 1..]
        .iter()
        .take_while(|l| l.starts_with("          "))
        .map(|l| l.trim())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        description.contains("`established` minus `transfer_eligible`"),
        "{description}"
    );
}

/// `lorica_hot_upgrade_stream_slot_overflow_total` adds what each report
/// carries per stream, and goes with the stream on the table's prune.
#[test]
fn hot_upgrade_slot_overflow_counts_per_stream_and_is_pruned() {
    use crate::metrics::{
        hot_upgrade_stream_slot_overflow_value, record_hot_upgrade_stream_slot_overflow,
        retain_hot_upgrade_stream_connections,
    };
    record_hot_upgrade_stream_slot_overflow("s1216-ovf", 5);
    record_hot_upgrade_stream_slot_overflow("s1216-ovf", 7);
    record_hot_upgrade_stream_slot_overflow("s1216-ovf-deleted", 1);
    assert_eq!(
        hot_upgrade_stream_slot_overflow_value("s1216-ovf"),
        Some(12)
    );
    assert_eq!(hot_upgrade_stream_slot_overflow_value("s1216-never"), None);

    retain_hot_upgrade_stream_connections(|id| id != "s1216-ovf-deleted");
    assert_eq!(
        hot_upgrade_stream_slot_overflow_value("s1216-ovf-deleted"),
        None
    );
    assert_eq!(
        hot_upgrade_stream_slot_overflow_value("s1216-ovf"),
        Some(12)
    );
}

/// The published worst case of a live transfer is the step count the
/// outgoing side runs, not a figure typed beside it.
#[test]
fn the_transfer_timeout_description_states_the_step_bound() {
    let steps = lorica_config::models::GlobalSettings::STREAM_TRANSFER_STEPS;
    let schema = openapi_schema("UpdateSettingsRequest");
    let at = schema
        .iter()
        .position(|l| l.trim_end() == "        stream_transfer_timeout_ms:")
        .expect("the timeout property");
    let description: String = schema[at + 1..]
        .iter()
        .take_while(|l| l.starts_with("          "))
        .map(|l| l.trim())
        .collect::<Vec<_>>()
        .join(" ");
    for bound in [
        format!("at most {steps} times this value"),
        format!("at most {} times it", steps - 1),
    ] {
        assert!(description.contains(&bound), "{bound}: {description}");
    }
}

#[tokio::test]
async fn the_preview_names_a_previous_generation_still_draining() {
    let states = lorica_stream::StreamBindStates::new();
    let (state, _, _) = preview_node(&states).await;
    let collector = crate::stream_metrics::StreamMetricsCollector::new();

    crate::upgrade::set_previous_generation(Some(4242));
    let draining = crate::upgrade::upgrade_preview(&state, &collector).await;
    crate::upgrade::set_previous_generation(None);
    let done = crate::upgrade::upgrade_preview(&state, &collector).await;

    assert_eq!(
        draining.expect("a preview").previous_generation,
        Some(crate::upgrade::PreviousGeneration { pid: 4242 })
    );
    assert_eq!(done.expect("a preview").previous_generation, None);
}

/// The lines of the component schema `name` in `openapi.yaml`, its
/// header excluded.
fn openapi_schema(name: &str) -> Vec<&'static str> {
    const OPENAPI: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.yaml"));
    let header = format!("    {name}:");
    let mut lines = OPENAPI.lines().skip_while(|l| l.trim_end() != header);
    assert!(lines.next().is_some(), "openapi.yaml has no schema {name}");
    lines
        .take_while(|l| l.trim().is_empty() || l.starts_with("     "))
        .collect()
}

/// The `[a, b]` list of the first `key:` line of `lines` at `indent`.
fn openapi_list(lines: &[&str], indent: &str, key: &str) -> std::collections::BTreeSet<String> {
    let prefix = format!("{indent}{key}: [");
    let list = lines
        .iter()
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {key} list at that depth"));
    list.trim_end_matches(']')
        .split(',')
        .map(|word| word.trim().to_string())
        .collect()
}

/// The property names of a schema's lines, at the top level.
fn openapi_properties(lines: &[&str]) -> std::collections::BTreeSet<String> {
    lines
        .iter()
        .filter_map(|line| {
            let key = line.strip_prefix("        ")?.strip_suffix(':')?;
            key.chars()
                .all(|c| c.is_ascii_lowercase() || c == '_')
                .then(|| key.to_string())
        })
        .collect()
}

fn json_keys(value: &serde_json::Value) -> std::collections::BTreeSet<String> {
    value
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect()
}

#[tokio::test]
async fn the_published_upgrade_preview_names_exactly_the_fields_it_answers() {
    use lorica_config::models::UpgradePolicy;
    use strum::VariantArray;

    let states = lorica_stream::StreamBindStates::new();
    let (state, _, _) = preview_node(&states).await;
    preview_stream(
        &state,
        Some(&states),
        "pg",
        lorica_config::models::StreamProtocol::Tcp,
        5432,
    )
    .await;
    let collector = crate::stream_metrics::StreamMetricsCollector::new();
    let preview = crate::upgrade::upgrade_preview(&state, &collector)
        .await
        .expect("a preview");
    let answer = serde_json::to_value(&preview).expect("serialises");

    let top = openapi_schema("UpgradePreview");
    assert_eq!(openapi_properties(&top), json_keys(&answer));
    assert_eq!(openapi_list(&top, "      ", "required"), json_keys(&answer));
    let entry = openapi_schema("UpgradePreviewStream");
    let fields = json_keys(&answer["streams"][0]);
    assert_eq!(openapi_properties(&entry), fields);
    assert_eq!(openapi_list(&entry, "      ", "required"), fields);
    let words: std::collections::BTreeSet<String> = UpgradePolicy::VARIANTS
        .iter()
        .map(|p| p.as_str().to_string())
        .collect();
    assert_eq!(openapi_list(&entry, "          ", "enum"), words);
    let decisions: std::collections::BTreeSet<String> = crate::upgrade::TransferDecision::ALL
        .iter()
        .map(|d| d.as_str().to_string())
        .collect();
    let transfer_at = entry
        .iter()
        .position(|l| l.trim_end() == "        transfer:")
        .expect("a transfer property");
    assert_eq!(
        openapi_list(&entry[transfer_at..], "          ", "enum"),
        decisions
    );
    for decision in crate::upgrade::TransferDecision::ALL {
        assert_eq!(
            serde_json::to_value(decision).expect("serialises"),
            decision.as_str()
        );
    }
    let pid =
        serde_json::to_value(crate::upgrade::PreviousGeneration { pid: 1 }).expect("serialises");
    assert_eq!(
        openapi_list(&top, "          ", "required"),
        json_keys(&pid)
    );
}

// ---- Settings schema endpoint (Story 8.10 AC #7) ----

pub(crate) async fn parse_data(response: axum::response::Response) -> serde_json::Value {
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    json["data"].clone()
}

#[tokio::test]
async fn test_settings_schema_endpoint_shape() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/settings/schema",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let schema = parse_data(resp).await;

    // Enum field: type + choices + default.
    assert_eq!(schema["log_level"]["type"], "enum");
    assert_eq!(schema["log_level"]["default"], "info");
    assert_eq!(
        schema["log_level"]["choices"],
        serde_json::json!(["trace", "debug", "info", "warn", "error"])
    );

    // Ranged integer field: min + max + default.
    assert_eq!(schema["header_timeout_s"]["type"], "integer");
    assert_eq!(schema["header_timeout_s"]["min"], 1);
    assert_eq!(schema["header_timeout_s"]["max"], 3600);
    assert_eq!(schema["header_timeout_s"]["default"], 10);

    // The ceiling the API enforces is the one the schema publishes.
    assert_eq!(schema["cert_warning_days"]["min"], 1);
    assert_eq!(schema["cert_warning_days"]["max"], 3650);

    // Enum sourced from the SpoofedFallback model (lowercase serde).
    assert_eq!(
        schema["ai_bot_treat_spoofed_as"]["choices"],
        serde_json::json!(["deny", "log", "allow"])
    );
    assert_eq!(schema["ai_bot_treat_spoofed_as"]["default"], "deny");
}

#[tokio::test]
async fn test_header_timeout_has_no_off_value() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        "/api/v1/settings",
        &admin,
        Some(serde_json::json!({ "header_timeout_s": 0 })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/settings",
        &admin,
        None,
    )
    .await;
    assert_eq!(parse_data(resp).await["header_timeout_s"], 10);
}

// ---- Story 9.3: cluster registry endpoints ----

/// A control-plane runtime for the API tests: a fresh CA, a leaf, and
/// the fleet handles wired the way the binary wires them. Returns the
/// handle and the token-liveness receiver the enrollment listener
/// would watch.
pub(crate) fn test_control_plane() -> (
    std::sync::Arc<crate::cluster::ControlPlaneRuntime>,
    tokio::sync::watch::Receiver<u32>,
) {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca = lorica_cluster::ClusterCa::generate("Test Cluster CA").expect("test setup");
    let (leaf_cert, leaf_key) = ca.issue_server_leaf("cp.internal").expect("test setup");
    let config = lorica_cluster::operational_server_config(ca.cert_pem(), &leaf_cert, &leaf_key)
        .expect("test setup");
    let acceptor = std::sync::Arc::new(lorica_cluster::SwappableAcceptor::new(
        std::sync::Arc::new(config),
    ));
    let (liveness_tx, liveness_rx) = tokio::sync::watch::channel(0u32);
    let control = std::sync::Arc::new(
        lorica_cluster::ControlPlane::new(
            ca,
            &leaf_cert,
            &leaf_key,
            acceptor,
            std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
            liveness_tx,
            false,
            "cp.internal",
            "test",
        )
        .with_join_endpoints(lorica_cluster::JoinEndpoints::of("cp.internal", 9444, 9445)),
    );
    (
        std::sync::Arc::new(crate::cluster::ControlPlaneRuntime::new(control)),
        liveness_rx,
    )
}

pub(crate) async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test setup");
    serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null)
}

#[tokio::test]
async fn test_cluster_status_standalone_and_role_floors() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let viewer = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "viewer1",
        lorica_config::models::Role::Viewer,
    )
    .await;

    // Standalone status is Viewer-readable.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/cluster/status",
        &viewer,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let status = body_json(resp).await;
    assert_eq!(status["data"]["role"], "standalone");
    assert_eq!(status["data"]["fleet"].as_array().map(Vec::len), Some(0));

    // Tokens are SuperAdmin for every method, even the list.
    for (method, path) in [
        ("GET", "/api/v1/cluster/tokens"),
        ("POST", "/api/v1/cluster/tokens"),
        ("DELETE", "/api/v1/cluster/tokens/abc"),
        ("POST", "/api/v1/cluster/nodes/abc/activate"),
        ("DELETE", "/api/v1/cluster/nodes/abc"),
        ("POST", "/api/v1/cluster/leave"),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            method,
            path,
            &viewer,
            Some(serde_json::json!({})),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }

    // On a standalone node the control-plane endpoints answer 409,
    // not 500, and leave is a follower-only operation.
    for (method, path) in [
        ("GET", "/api/v1/cluster/nodes"),
        ("GET", "/api/v1/cluster/tokens"),
        ("POST", "/api/v1/cluster/tokens"),
        ("POST", "/api/v1/cluster/leave"),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            method,
            path,
            &admin,
            Some(serde_json::json!({})),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT, "{method} {path}");
    }
}

#[tokio::test]
async fn test_cluster_tokens_and_nodes_on_a_control_plane() {
    let (mut state, session_store, rate_limiter) = test_state().await;
    let (control, mut liveness) = test_control_plane();
    state.cluster = crate::cluster::ClusterRuntime::ControlPlane(std::sync::Arc::clone(&control));
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Mint: the token is returned once, the window opens.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/cluster/tokens",
        &admin,
        Some(serde_json::json!({ "ttl_seconds": 600, "node_name": "edge-1" })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let minted = body_json(resp).await;
    let token_value = minted["data"]["token"].as_str().expect("token").to_string();
    let public_id = minted["data"]["public_id"]
        .as_str()
        .expect("public id")
        .to_string();
    assert!(token_value.starts_with(&format!("{public_id}.")));
    assert_eq!(minted["data"]["bound_node_name"], "edge-1");
    assert_eq!(
        *liveness.borrow_and_update(),
        1,
        "the enrollment window opened"
    );
    // The token pins the control plane's leaf SPKI.
    let parsed = lorica_cluster::token::parse(&token_value).expect("parse");
    assert_eq!(
        parsed.pin,
        lorica_cluster::leaf_spki_sha256(&control.control.leaf_cert_pem).expect("pin")
    );

    // Bad inputs are 400.
    for body in [
        serde_json::json!({ "ttl_seconds": 0 }),
        serde_json::json!({ "ttl_seconds": 90000 }),
        serde_json::json!({ "source_cidr": "not-a-cidr" }),
        serde_json::json!({ "node_name": "" }),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "POST",
            "/api/v1/cluster/tokens",
            &admin,
            Some(body.clone()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{body}");
    }

    // The list never carries the secret or its HMAC.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/cluster/tokens",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let listed = body_json(resp).await;
    let entries = listed["data"].as_array().expect("array");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["public_id"], public_id);
    assert_eq!(entries[0]["state"], "unused");
    assert!(entries[0].get("secret_hmac").is_none());
    assert!(entries[0].get("token").is_none());

    // Withdraw: the window closes; a second withdrawal is 404.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        &format!("/api/v1/cluster/tokens/{public_id}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        *liveness.borrow_and_update(),
        0,
        "the enrollment window closed"
    );
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        &format!("/api/v1/cluster/tokens/{public_id}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // A node enrolled through the registry (what the redemption
    // handler writes) shows up pending, activates once, then revokes.
    let node_id = "11111111-2222-4333-8444-555555555555";
    {
        let store = state.store.lock().await;
        let now = chrono::Utc::now();
        store
            .create_cluster_node(&lorica_config::models::ClusterNode {
                node_id: node_id.to_string(),
                name: "edge-1".to_string(),
                cert_fingerprint: "ab".repeat(32),
                cert_serial: "4A".repeat(16),
                prev_cert_fingerprint: None,
                prev_cert_serial: None,
                address: "192.0.2.10:5000".to_string(),
                version: "1.7.0".to_string(),
                schema_version: 50,
                status: lorica_config::models::NodeStatus::Pending,
                enrolled_at: now,
                last_seen_at: None,
                applied_config_generation: 0,
                applied_config_hash: String::new(),
                cert_not_after: now + chrono::Duration::days(90),
                revoked_at: None,
                reserved_ports: None,
            })
            .expect("test setup");
    }
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/cluster/nodes",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let nodes = body_json(resp).await;
    assert_eq!(nodes["data"][0]["node_id"], node_id);
    assert_eq!(nodes["data"][0]["status"], "pending");
    assert_eq!(nodes["data"][0]["connected"], false);

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        &format!("/api/v1/cluster/nodes/{node_id}/activate"),
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["data"]["status"], "active");
    assert_eq!(
        control
            .control
            .roster
            .lookup(&"ab".repeat(32))
            .map(|n| n.state),
        Some(lorica_cluster::NodeState::Active),
        "the roster is reloaded after activation"
    );
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        &format!("/api/v1/cluster/nodes/{node_id}/activate"),
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT, "already active");

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        &format!("/api/v1/cluster/nodes/{node_id}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["data"]["newly_revoked"], true);
    assert!(
        body["data"]["certificates_to_reissue"].is_array(),
        "a revocation names the keys it cannot take back: {body}"
    );
    assert_eq!(
        control
            .control
            .roster
            .lookup(&"ab".repeat(32))
            .map(|n| n.state),
        Some(lorica_cluster::NodeState::Revoked)
    );
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        &format!("/api/v1/cluster/nodes/{node_id}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["data"]["status"], "revoked");
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        &format!("/api/v1/cluster/nodes/{node_id}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "revoking twice is idempotent (re-runs CRL rebuild and session kill)"
    );
    let body = body_json(resp).await;
    assert_eq!(
        body["data"]["newly_revoked"], false,
        "the row had already flipped"
    );
    {
        let store = state.store.lock().await;
        let serials: Vec<String> = store
            .list_cluster_revoked_serials(chrono::Utc::now())
            .expect("crl")
            .into_iter()
            .map(|r| r.serial)
            .collect();
        assert_eq!(serials, vec!["4A".repeat(16)]);
    }

    // Status on a control plane lists the roster.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/cluster/status",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let status = body_json(resp).await;
    assert_eq!(status["data"]["role"], "control_plane");
    assert_eq!(status["data"]["fleet"][0]["status"], "revoked");
    // The address a joining node dials, for the dashboard's join
    // command; the enrollment port is the derived one, so not named.
    assert_eq!(status["data"]["control_plane"], "cp.internal:9444");
    assert!(status["data"]["enrollment"].is_null());
}

// ---- Story 9.4: replication, drift, break-glass, follower read-only ----

/// A follower runtime for the API tests, holding no live session: the
/// state a node is in before its first connect and between reconnects.
pub(crate) fn test_follower_runtime() -> std::sync::Arc<crate::cluster::FollowerRuntime> {
    std::sync::Arc::new(crate::cluster::FollowerRuntime {
        node_id: "11111111-2222-3333-4444-555555555555".to_string(),
        node_name: "edge-01".to_string(),
        control_plane: "cp.internal:7443".to_string(),
        connection: lorica_cluster::ClusterConnection::disconnected(),
        left: tokio::sync::watch::channel(false).0,
        applied: std::sync::Arc::new(std::sync::Mutex::new(
            lorica_cluster::AppliedConfig::default(),
        )),
        break_glass: tokio::sync::watch::channel(None).0,
    })
}

/// A route body the CRUD handler accepts, so the read-only gate is
/// what decides the outcome rather than validation.
fn a_valid_route(hostname: &str) -> serde_json::Value {
    serde_json::json!({
        "hostname": hostname,
        "path_prefix": "/",
        "load_balancing": "round_robin"
    })
}

#[tokio::test]
async fn test_replication_and_drift_are_control_plane_only() {
    let (mut state, session_store, rate_limiter) = test_state().await;
    let (control, _liveness) = test_control_plane();
    state.cluster = crate::cluster::ClusterRuntime::ControlPlane(std::sync::Arc::clone(&control));
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Before any round: the current version, nothing in flight, no
    // last report. The endpoint must not invent one.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/cluster/replication",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["data"]["current_generation"], 0);
    assert!(body["data"]["in_flight"].is_null());
    assert!(body["data"]["last"].is_null());

    // Drift on an empty fleet is empty, not an error.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/cluster/drift",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["data"]["drifted"].as_array().map(Vec::len), Some(0));
    assert_eq!(body["data"]["in_sync"], 0);

    // Break-glass is a follower lever; a control plane refuses it.
    for method in ["GET", "POST", "DELETE"] {
        let body = (method == "POST").then(|| serde_json::json!({"duration_s": 60}));
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            method,
            "/api/v1/cluster/break-glass",
            &admin,
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT, "{method} break-glass");
    }
}

#[tokio::test]
async fn test_follower_read_only_gate_and_break_glass_window() {
    let (mut state, session_store, rate_limiter) = test_state().await;
    let follower = test_follower_runtime();
    state.cluster = crate::cluster::ClusterRuntime::Follower(std::sync::Arc::clone(&follower));
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // A configuration mutation is refused with 409 NAMING the control
    // plane, so the operator knows where to make the change.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &admin,
        Some(a_valid_route("refused.example.com")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = body_json(resp).await;
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("cp.internal:7443"),
        "the refusal must name the control plane: {body}"
    );

    // Reads are untouched.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/routes",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // The window starts closed.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/cluster/break-glass",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["data"]["active"], false);

    // The duration is bounded on both ends.
    for duration in [0u64, lorica_fleet::runtime::MAX_BREAK_GLASS_SECS + 1] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "POST",
            "/api/v1/cluster/break-glass",
            &admin,
            Some(serde_json::json!({ "duration_s": duration })),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "duration {duration}"
        );
    }

    // Open it: the response says so, and it is persisted so a restart
    // does not silently reconcile the operator's edits away.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/cluster/break-glass",
        &admin,
        Some(serde_json::json!({"duration_s": 3600})),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["data"]["active"], true);
    assert!(body["data"]["remaining_s"].as_i64().unwrap_or(0) > 3500);
    assert!(follower.break_glass_active());
    assert!(state
        .store
        .lock()
        .await
        .cluster_break_glass_until()
        .expect("test setup")
        .is_some());

    // The same mutation now goes through.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &admin,
        Some(a_valid_route("break-glass.example.com")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Close it: read-only comes straight back.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        "/api/v1/cluster/break-glass",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["data"]["active"], false);
    assert!(!follower.break_glass_active());
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &admin,
        Some(a_valid_route("refused-again.example.com")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // An expired window is closed even though the row still holds a
    // timestamp: the check is against now, not against presence.
    follower
        .break_glass
        .send_replace(Some(chrono::Utc::now() - chrono::Duration::seconds(1)));
    assert!(!follower.break_glass_active());

    // Replication and drift are control-plane levers.
    for path in ["/api/v1/cluster/replication", "/api/v1/cluster/drift"] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "GET",
            path,
            &admin,
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT, "{path}");
    }
}

#[tokio::test]
async fn test_cluster_reads_do_not_spend_the_mutation_bucket() {
    let (mut state, session_store, rate_limiter) = test_state().await;
    state.cluster = crate::cluster::ClusterRuntime::Follower(test_follower_runtime());
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    // Past the mutation bucket's ceiling: a read in that bucket would
    // answer 429 before the loop ends.
    for i in 0..=crate::server::RL_CLUSTER {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "GET",
            "/api/v1/cluster/break-glass",
            &admin,
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "read {i}");
    }
}

#[tokio::test]
async fn test_leaving_the_fleet_makes_the_node_standalone_without_a_restart() {
    let (mut state, session_store, rate_limiter) = test_state().await;
    let follower = test_follower_runtime();
    state.cluster = crate::cluster::ClusterRuntime::Follower(std::sync::Arc::clone(&follower));
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let (reload_tx, reload_rx) = tokio::sync::watch::channel(0u64);
    state.config_reload_tx = Some(reload_tx);

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &admin,
        Some(a_valid_route("before-leave.example.com")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT, "still a follower");

    // No live session: the control plane cannot be told, the node
    // leaves anyway.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/cluster/leave",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        body_json(resp).await["data"]["control_plane_notified"],
        false
    );
    assert!(follower.has_left());
    assert!(
        *reload_rx.borrow() > 0,
        "the leave starts a reload pass, so the stream plane re-binds for its new role"
    );

    // The same process, the same boot-time state: the write is accepted
    // right after the leave.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &admin,
        Some(a_valid_route("after-leave.example.com")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/cluster/status",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let status = body_json(resp).await;
    assert_eq!(status["data"]["role"], "standalone");
    assert!(status["data"]["control_plane"].is_null());

    // A node that left has nothing left to leave.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/cluster/leave",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
}

// ---------------------------------------------------------------------------
// 1.7.0 hygiene pass: the OTLP signal-path helper (#55 c) and the metrics
// document behind the session (#80).
// ---------------------------------------------------------------------------

#[test]
fn otlp_signal_url_appends_the_signal_path_exactly_once() {
    use crate::settings::otlp_signal_url;
    assert_eq!(
        otlp_signal_url("http://otel.internal.example.org:4318", "/v1/traces"),
        "http://otel.internal.example.org:4318/v1/traces"
    );
    // A trailing slash on the endpoint does not double the separator.
    assert_eq!(
        otlp_signal_url("http://otel.internal.example.org:4318/", "/v1/logs"),
        "http://otel.internal.example.org:4318/v1/logs"
    );
    // An endpoint that already names the signal is left alone, slash or not.
    assert_eq!(
        otlp_signal_url(
            "http://otel.internal.example.org:4318/v1/traces",
            "/v1/traces"
        ),
        "http://otel.internal.example.org:4318/v1/traces"
    );
    assert_eq!(
        otlp_signal_url(
            "http://otel.internal.example.org:4318/v1/traces/",
            "/v1/traces"
        ),
        "http://otel.internal.example.org:4318/v1/traces"
    );
    // A different signal on a suffixed endpoint still gets its own path.
    assert_eq!(
        otlp_signal_url(
            "http://otel.internal.example.org:4318/v1/traces",
            "/v1/logs"
        ),
        "http://otel.internal.example.org:4318/v1/traces/v1/logs"
    );
}

// The handler refreshes system counters under `block_in_place`, which
// needs the multi-threaded runtime Lorica runs on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_api_v1_metrics_is_the_metrics_document_behind_the_session() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let router = app(state, session_store, rate_limiter);

    // No session: the ordinary API gate answers, not the metrics one.
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/metrics")
        .body(Body::empty())
        .expect("test setup");
    let response = router.clone().oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // With the session cookie: the Prometheus exposition, same as /metrics.
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/metrics")
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("# HELP lorica_") || text.contains("lorica_"),
        "expected a Prometheus exposition, got: {text}"
    );
}

/// A browser sends the session cookie to `/metrics` on its own since
/// it moved to `Path=/`; the gate there admits it only as the rest of
/// the API does, so a session that still owes its password change
/// reads no metrics.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_metrics_refuses_a_session_that_owes_its_password_change() {
    let (state, session_store, rate_limiter) = test_state().await;
    let password = {
        let store = state.store.lock().await;
        ensure_admin_user(&store)
            .expect("test setup")
            .expect("test setup")
    };
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::json!({"username": "admin", "password": password}).to_string(),
        ))
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    let owing = format!(
        "{SESSION_COOKIE_NAME}={}",
        extract_session_cookie(&response).expect("test setup")
    );
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/metrics",
        &owing,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let usable = session_store
        .create(
            "user-2".into(),
            "viewer".into(),
            lorica_config::models::Role::Viewer,
        )
        .await;
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/metrics",
        &format!("{SESSION_COOKIE_NAME}={usable}"),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

// ---------------------------------------------------------------------------
// SLA and active-probe handlers (`sla.rs`, `probes.rs`). Until the 1.7.0
// coverage pass these two files were exercised by the Docker e2e suite only.
// ---------------------------------------------------------------------------

/// One request against a fresh router; returns the status and the parsed body
/// (`Value::Null` when the body is not JSON, e.g. a CSV export).
async fn sla_call(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
    cookie: &str,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value, http::HeaderMap) {
    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("Cookie", cookie);
    let body = match body {
        Some(json) => {
            builder = builder.header("Content-Type", "application/json");
            Body::from(serde_json::to_string(&json).expect("test setup"))
        }
        None => Body::empty(),
    };
    let response = router
        .oneshot(builder.body(body).expect("test setup"))
        .await
        .expect("test setup");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json, headers)
}

async fn sla_create_route(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
    cookie: &str,
    hostname: &str,
) -> String {
    let (status, json, _) = sla_call(
        state,
        session_store,
        rate_limiter,
        cookie,
        "POST",
        "/api/v1/routes",
        Some(serde_json::json!({ "hostname": hostname })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{json}");
    json["data"]["id"].as_str().expect("route id").to_string()
}

fn sla_bucket(route_id: &str, source: &str, minutes_ago: i64) -> lorica_config::models::SlaBucket {
    lorica_config::models::SlaBucket {
        id: None,
        route_id: route_id.to_string(),
        bucket_start: chrono::Utc::now() - chrono::Duration::minutes(minutes_ago),
        request_count: 90,
        success_count: 81,
        error_count: 9,
        latency_sum_ms: 9_000,
        latency_min_ms: 20,
        latency_max_ms: 700,
        latency_p50_ms: 90,
        latency_p95_ms: 400,
        latency_p99_ms: 650,
        source: source.to_string(),
        cfg_max_latency_ms: 1_000,
        cfg_status_min: 200,
        cfg_status_max: 399,
        cfg_target_pct: 99.0,
    }
}

#[tokio::test]
async fn sla_reads_report_the_inserted_buckets_per_window_and_source() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = sla_create_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "sla-reads.example.com",
    )
    .await;
    {
        let store = state.store.lock().await;
        store
            .merge_sla_bucket(&sla_bucket(&route_id, "passive", 10))
            .expect("passive bucket");
        store
            .merge_sla_bucket(&sla_bucket(&route_id, "active", 10))
            .expect("active bucket");
    }

    // Overview: two windows (1h, 24h) per route, passive figures only.
    let (status, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        "/api/v1/sla/overview",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let rows = json["data"].as_array().expect("overview array");
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["route_id"], route_id);
        assert_eq!(row["total_requests"], 90);
        assert_eq!(row["successful_requests"], 81);
    }
    assert_eq!(rows[0]["window"], "1h");
    assert_eq!(rows[1]["window"], "24h");

    // Per-route passive windows, then the active-probe windows.
    for (path, expected_total) in [
        (format!("/api/v1/sla/routes/{route_id}"), 90),
        (format!("/api/v1/sla/routes/{route_id}/active"), 90),
    ] {
        let (status, json, _) = sla_call(
            &state,
            &session_store,
            &rate_limiter,
            &cookie,
            "GET",
            &path,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}: {json}");
        let windows = json["data"].as_array().expect("windows array");
        assert!(!windows.is_empty(), "{path}");
        assert!(
            windows
                .iter()
                .any(|w| w["total_requests"] == expected_total),
            "{path}: {json}"
        );
    }

    // Raw buckets: default source is passive, `source=active` selects the other
    // one, a window that ends before the bucket is empty.
    let (status, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        &format!("/api/v1/sla/routes/{route_id}/buckets"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let buckets = json["data"].as_array().expect("buckets");
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0]["source"], "passive");
    assert_eq!(buckets[0]["latency_p99_ms"], 650);

    let (_, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        &format!("/api/v1/sla/routes/{route_id}/buckets?source=active"),
        None,
    )
    .await;
    assert_eq!(json["data"].as_array().expect("buckets").len(), 1);
    assert_eq!(json["data"][0]["source"], "active");

    // `Z`, not `+00:00`: a bare `+` in a query string decodes as a space.
    let to = (chrono::Utc::now() - chrono::Duration::hours(2))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let (_, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        &format!("/api/v1/sla/routes/{route_id}/buckets?to={to}"),
        None,
    )
    .await;
    assert_eq!(json["data"].as_array().expect("buckets").len(), 0);

    // Unknown route: 404 on every per-route read.
    for path in [
        "/api/v1/sla/routes/no-such-route",
        "/api/v1/sla/routes/no-such-route/buckets",
        "/api/v1/sla/routes/no-such-route/active",
        "/api/v1/sla/routes/no-such-route/config",
        "/api/v1/sla/routes/no-such-route/export",
    ] {
        let (status, _, _) = sla_call(
            &state,
            &session_store,
            &rate_limiter,
            &cookie,
            "GET",
            path,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn sla_config_round_trips_and_rejects_out_of_range_values() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = sla_create_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "sla-config.example.com",
    )
    .await;
    let config_path = format!("/api/v1/sla/routes/{route_id}/config");

    let (status, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        &config_path,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["data"]["route_id"], route_id);
    let default_target = json["data"]["target_pct"].as_f64().expect("target_pct");
    assert!((0.0..=100.0).contains(&default_target));

    for bad in [
        serde_json::json!({ "target_pct": 150.0 }),
        serde_json::json!({ "target_pct": -1.0 }),
        serde_json::json!({ "max_latency_ms": 0 }),
    ] {
        let (status, json, _) = sla_call(
            &state,
            &session_store,
            &rate_limiter,
            &cookie,
            "PUT",
            &config_path,
            Some(bad.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {json}");
    }

    let (status, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "PUT",
        &config_path,
        Some(serde_json::json!({
            "target_pct": 95.5,
            "max_latency_ms": 800,
            "success_status_min": 200,
            "success_status_max": 399
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["data"]["target_pct"], 95.5);
    assert_eq!(json["data"]["max_latency_ms"], 800);
    assert_eq!(json["data"]["success_status_max"], 399);

    let (_, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        &config_path,
        None,
    )
    .await;
    assert_eq!(json["data"]["target_pct"], 95.5);
    assert_eq!(json["data"]["success_status_min"], 200);

    let (status, _, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "PUT",
        "/api/v1/sla/routes/no-such-route/config",
        Some(serde_json::json!({ "target_pct": 90.0 })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn sla_export_serves_json_and_csv_and_clear_empties_the_route() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = sla_create_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "sla-export.example.com",
    )
    .await;
    {
        let store = state.store.lock().await;
        store
            .merge_sla_bucket(&sla_bucket(&route_id, "passive", 30))
            .expect("bucket");
    }

    let (status, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        &format!("/api/v1/sla/routes/{route_id}/export"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["data"]["route_id"], route_id);
    assert!(json["data"]["config"].is_object());
    assert_eq!(
        json["data"]["buckets"].as_array().expect("buckets").len(),
        1
    );

    let router = app(state.clone(), session_store.clone(), rate_limiter.clone());
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/sla/routes/{route_id}/export?format=csv"))
        .header("Cookie", &cookie)
        .body(Body::empty())
        .expect("test setup");
    let response = router.oneshot(req).await.expect("test setup");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"].to_str().expect("header"),
        "text/csv"
    );
    assert!(response.headers()["content-disposition"]
        .to_str()
        .expect("header")
        .contains(&format!("sla-{route_id}.csv")));
    let csv = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("test setup");
    let csv = String::from_utf8(csv.to_vec()).expect("utf-8");
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 2, "{csv}");
    assert!(lines[0].starts_with("bucket_start,request_count,success_count,error_count"));
    assert!(
        lines[1].contains(",90,81,9,9000,20,700,90,400,650"),
        "{csv}"
    );

    let (status, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "DELETE",
        &format!("/api/v1/sla/routes/{route_id}/data"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["data"]["deleted_buckets"], 1);

    let (_, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        &format!("/api/v1/sla/routes/{route_id}/buckets"),
        None,
    )
    .await;
    assert_eq!(json["data"].as_array().expect("buckets").len(), 0);

    let (status, _, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "DELETE",
        "/api/v1/sla/routes/no-such-route/data",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn sla_reads_with_a_node_selector_are_refused_off_a_control_plane() {
    // Story 9.7 AC #5: `?node=` is a fleet read served through the control
    // plane. A single node has none, so the honest answer is 409, not an
    // empty chart. An empty selector means "this node" and is served.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = sla_create_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "sla-node.example.com",
    )
    .await;
    for path in [
        "/api/v1/sla/overview?node=edge-b".to_string(),
        format!("/api/v1/sla/routes/{route_id}?node=edge-b"),
        format!("/api/v1/sla/routes/{route_id}/buckets?node=edge-b"),
        format!("/api/v1/sla/routes/{route_id}/active?node=edge-b"),
    ] {
        let (status, json, _) = sla_call(
            &state,
            &session_store,
            &rate_limiter,
            &cookie,
            "GET",
            &path,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {json}");
    }
    let (status, _, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        "/api/v1/sla/overview?node=",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn answer_sla_pull_serves_what_a_follower_measures_and_round_trips_the_wire() {
    use crate::sla::{answer_sla_pull, bucket_from_wire, bucket_to_wire};
    use lorica_cluster::messages::SlaPull;

    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = sla_create_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "sla-pull.example.com",
    )
    .await;
    let bucket = sla_bucket(&route_id, "passive", 15);
    let store = state.store.lock().await;
    store.merge_sla_bucket(&bucket).expect("bucket");

    // No route id: the overview, two windows per route.
    let ack = answer_sla_pull(
        &store,
        &SlaPull {
            source: "passive".to_string(),
            ..SlaPull::default()
        },
    )
    .expect("overview");
    assert_eq!(ack.summaries.len(), 2);
    assert!(ack.buckets.is_empty());
    assert_eq!(ack.summaries[0].total_requests, 90);

    // One route, windows only.
    let ack = answer_sla_pull(
        &store,
        &SlaPull {
            route_id: route_id.clone(),
            source: "passive".to_string(),
            ..SlaPull::default()
        },
    )
    .expect("route windows");
    assert!(!ack.summaries.is_empty());
    assert!(ack.buckets.is_empty());

    // One route, raw buckets over the default 24 h window.
    let ack = answer_sla_pull(
        &store,
        &SlaPull {
            route_id: route_id.clone(),
            source: "passive".to_string(),
            buckets: true,
            ..SlaPull::default()
        },
    )
    .expect("route buckets");
    assert_eq!(ack.buckets.len(), 1);
    assert!(ack.summaries.is_empty());

    // A route this node does not hold is an error, not an empty answer.
    let err = answer_sla_pull(
        &store,
        &SlaPull {
            route_id: "no-such-route".to_string(),
            source: "passive".to_string(),
            ..SlaPull::default()
        },
    )
    .expect_err("unknown route");
    assert!(err.contains("not found"), "{err}");

    // Wire round trip keeps every figure; the row id is not carried.
    let back = bucket_from_wire(bucket_to_wire(&bucket)).expect("from wire");
    assert_eq!(back.id, None);
    assert_eq!(back.route_id, bucket.route_id);
    assert_eq!(back.bucket_start, bucket.bucket_start);
    assert_eq!(back.request_count, 90);
    assert_eq!(back.latency_p99_ms, 650);
    assert_eq!(back.cfg_target_pct, 99.0);
    let mut broken = bucket_to_wire(&bucket);
    broken.bucket_start = "yesterday".to_string();
    assert!(bucket_from_wire(broken).is_err());
}

#[tokio::test]
async fn probe_crud_history_and_validation() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = sla_create_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "probes.example.com",
    )
    .await;

    // Defaults on create.
    let (status, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "POST",
        "/api/v1/probes",
        Some(serde_json::json!({ "route_id": route_id })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{json}");
    let probe_id = json["data"]["id"].as_str().expect("probe id").to_string();
    assert_eq!(json["data"]["method"], "GET");
    assert_eq!(json["data"]["path"], "/");
    assert_eq!(json["data"]["expected_status"], 200);
    assert_eq!(json["data"]["interval_s"], 30);
    assert_eq!(json["data"]["timeout_ms"], 5000);
    assert_eq!(json["data"]["enabled"], true);

    // Validation and unknown route.
    let (status, _, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "POST",
        "/api/v1/probes",
        Some(serde_json::json!({ "route_id": route_id, "interval_s": 2 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "POST",
        "/api/v1/probes",
        Some(serde_json::json!({ "route_id": "no-such-route" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Listings.
    let (_, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        "/api/v1/probes",
        None,
    )
    .await;
    assert_eq!(json["data"].as_array().expect("probes").len(), 1);
    let (_, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        &format!("/api/v1/probes/route/{route_id}"),
        None,
    )
    .await;
    assert_eq!(json["data"][0]["id"], probe_id);
    let (status, _, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        "/api/v1/probes/route/no-such-route",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Update, its validation, and an unknown probe.
    let (status, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "PUT",
        &format!("/api/v1/probes/{probe_id}"),
        Some(serde_json::json!({
            "method": "HEAD",
            "path": "/health",
            "expected_status": 204,
            "interval_s": 60,
            "timeout_ms": 1500,
            "enabled": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["data"]["method"], "HEAD");
    assert_eq!(json["data"]["path"], "/health");
    assert_eq!(json["data"]["expected_status"], 204);
    assert_eq!(json["data"]["interval_s"], 60);
    assert_eq!(json["data"]["timeout_ms"], 1500);
    assert_eq!(json["data"]["enabled"], false);
    let (status, _, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "PUT",
        &format!("/api/v1/probes/{probe_id}"),
        Some(serde_json::json!({ "interval_s": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "PUT",
        "/api/v1/probes/no-such-probe",
        Some(serde_json::json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // History: newest first, capped by `limit`, 404 for an unknown probe.
    {
        let store = state.store.lock().await;
        for (code, ok) in [(200u16, true), (503u16, false), (200u16, true)] {
            store
                .insert_probe_result(&probe_id, &route_id, code, 12, ok, None)
                .expect("probe result");
        }
    }
    let (status, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        &format!("/api/v1/probes/{probe_id}/history?limit=2"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["data"]["total"], 2);
    assert_eq!(
        json["data"]["results"].as_array().expect("results").len(),
        2
    );
    let (_, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        &format!("/api/v1/probes/{probe_id}/history"),
        None,
    )
    .await;
    assert_eq!(json["data"]["total"], 3);
    let (status, _, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        "/api/v1/probes/no-such-probe/history",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Delete, then the listing is empty.
    let (status, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "DELETE",
        &format!("/api/v1/probes/{probe_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["data"]["deleted"], probe_id);
    let (_, json, _) = sla_call(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "GET",
        "/api/v1/probes",
        None,
    )
    .await;
    assert_eq!(json["data"].as_array().expect("probes").len(), 0);
}

// ---------------------------------------------------------------------------
// Story 10.0 AC #2: a node_selector is resolved at write time
// ---------------------------------------------------------------------------

/// One roster row in the shape the enrollment handler writes.
pub(crate) fn enrolled_node(
    node_id: &str,
    name: &str,
    seed: &str,
) -> lorica_config::models::ClusterNode {
    let now = chrono::Utc::now();
    lorica_config::models::ClusterNode {
        node_id: node_id.to_string(),
        name: name.to_string(),
        cert_fingerprint: seed.repeat(32),
        cert_serial: seed.to_uppercase().repeat(16),
        prev_cert_fingerprint: None,
        prev_cert_serial: None,
        address: "192.0.2.10:5000".to_string(),
        version: "1.8.0".to_string(),
        schema_version: 50,
        status: lorica_config::models::NodeStatus::Active,
        enrolled_at: now,
        last_seen_at: None,
        applied_config_generation: 0,
        applied_config_hash: String::new(),
        cert_not_after: now + chrono::Duration::days(90),
        revoked_at: None,
        reserved_ports: None,
    }
}

/// A control plane whose roster holds `nodes`.
async fn control_plane_with_roster(
    nodes: &[lorica_config::models::ClusterNode],
) -> (AppState, SessionStore, RateLimiter, String) {
    let (mut state, session_store, rate_limiter) = test_state().await;
    let (control, _liveness) = test_control_plane();
    state.cluster = crate::cluster::ClusterRuntime::ControlPlane(control);
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    {
        let store = state.store.lock().await;
        for node in nodes {
            store.create_cluster_node(node).expect("test setup");
        }
    }
    (state, session_store, rate_limiter, admin)
}

/// The `error.message` of a response the caller expects to be a 400.
async fn bad_request_message(resp: axum::response::Response) -> String {
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    body_json(resp).await["error"]["message"]
        .as_str()
        .expect("test setup")
        .to_string()
}

#[tokio::test]
async fn a_selector_naming_an_enrolled_node_is_accepted_on_a_control_plane() {
    let (state, session_store, rate_limiter, admin) =
        control_plane_with_roster(&[enrolled_node("node-a", "edge-1", "ab")]).await;

    let mut body = a_valid_route("pinned.example.com");
    body["node_selector"] = serde_json::json!(["edge-1"]);
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &admin,
        Some(body),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created = body_json(resp).await;
    assert_eq!(
        created["data"]["node_selector"],
        serde_json::json!(["edge-1"])
    );
    let route_id = created["data"]["id"]
        .as_str()
        .expect("test setup")
        .to_string();

    // The update handler resolves against the same roster.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        &format!("/api/v1/routes/{route_id}"),
        &admin,
        Some(serde_json::json!({ "node_selector": ["edge-1"] })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_selector_naming_no_enrolled_node_is_refused_on_a_control_plane() {
    let (state, session_store, rate_limiter, admin) =
        control_plane_with_roster(&[enrolled_node("node-a", "edge-1", "ab")]).await;

    let mut body = a_valid_route("typo.example.com");
    body["node_selector"] = serde_json::json!(["edge-9"]);
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &admin,
        Some(body),
    )
    .await;
    assert_eq!(
        bad_request_message(resp).await,
        "bad request: node_selector entry `edge-9` matches no enrolled cluster node"
    );

    // Same refusal on the patch path, so a fleet-wide route cannot be
    // narrowed into oblivion after the fact.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &admin,
        Some(a_valid_route("wide.example.com")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let route_id = body_json(resp).await["data"]["id"]
        .as_str()
        .expect("test setup")
        .to_string();
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        &format!("/api/v1/routes/{route_id}"),
        &admin,
        Some(serde_json::json!({ "node_selector": ["edge-9"] })),
    )
    .await;
    assert_eq!(
        bad_request_message(resp).await,
        "bad request: node_selector entry `edge-9` matches no enrolled cluster node"
    );
}

#[tokio::test]
async fn a_selector_is_not_resolved_off_a_control_plane() {
    // A standalone node has no authoritative roster, and an operator
    // legitimately pins a route before the node it names enrolls.
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let mut body = a_valid_route("unenrolled.example.com");
    body["node_selector"] = serde_json::json!(["edge-9"]);
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &admin,
        Some(body),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(
        body_json(resp).await["data"]["node_selector"],
        serde_json::json!(["edge-9"])
    );
}

// ---------------------------------------------------------------------------
// Argon2 upgrade compatibility (v1.7.3 dependency pass)
// ---------------------------------------------------------------------------

/// An Argon2id hash of "correct horse battery staple", produced by
/// argon2 0.5.3 with this project's production parameters (19456 KiB,
/// t=2, p=1, v0x13) before the 0.6 bump.
///
/// Every operator who upgrades carries hashes made by the old version
/// in their `users` table. If 0.6 stopped verifying them, the upgrade
/// would lock every account out of the dashboard with no way back in,
/// so this asserts the PHC string keeps verifying rather than trusting
/// that the format is stable.
const ARGON2_0_5_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$ZejrHZb5AuCSJUxQEdjwCg$AVRumvhNKCLBm3Id+0AZ32F6Bn4bXs3/vJ+UUnddKKc";

#[test]
fn argon2_0_5_hashes_still_verify() {
    verify_password("correct horse battery staple", ARGON2_0_5_HASH)
        .expect("a hash written by argon2 0.5 must still verify after the 0.6 bump");
}

#[test]
fn argon2_0_5_hashes_still_reject_a_wrong_password() {
    assert!(verify_password("wrong horse battery staple", ARGON2_0_5_HASH).is_err());
}

#[test]
fn hashing_round_trips_on_the_current_version() {
    let hash = hash_password("s3cret-passphrase").expect("hashing");
    assert!(
        hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "{hash}"
    );
    verify_password("s3cret-passphrase", &hash).expect("round trip");
    assert!(verify_password("s3cret-passphras3", &hash).is_err());
}

#[test]
fn hashing_the_same_password_twice_gives_different_salts() {
    // The salt now comes from argon2's own OS RNG rather than a
    // `SaltString` this crate built; assert it is still per-call.
    let a = hash_password("same").expect("hashing");
    let b = hash_password("same").expect("hashing");
    assert_ne!(a, b);
}

// ---- Traffic-capture rules (Story 10.1) ----

/// Create a route through the API and return its id, so a capture rule
/// has something real to hang on.
async fn seed_capture_route(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
    admin: &str,
    hostname: &str,
) -> String {
    let resp = send(
        state,
        session_store,
        rate_limiter,
        "POST",
        "/api/v1/routes",
        admin,
        Some(serde_json::json!({
            "hostname": hostname,
            "path_prefix": "/",
            "load_balancing": "round_robin"
        })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED, "test setup: route");
    body_json(resp).await["data"]["id"]
        .as_str()
        .expect("test setup: route id")
        .to_string()
}

/// A capture rule body that validates, so each test below changes
/// exactly one thing and the failure it asserts is the thing it changed.
fn capture_body(route_id: &str) -> serde_json::Value {
    serde_json::json!({
        "name": "checkout 5xx",
        "route_id": route_id,
        "emit": { "status": ["server_error"] },
        "limits": { "ttl_seconds": 900 },
    })
}

#[tokio::test]
async fn capture_listing_is_operator_and_refused_below() {
    let (state, session_store, rate_limiter) = test_state().await;
    let _admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let operator = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "cap-op-list",
        lorica_config::models::Role::Operator,
    )
    .await;
    let viewer = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "cap-viewer-list",
        lorica_config::models::Role::Viewer,
    )
    .await;

    for (cookie, expected, who) in [
        (&operator, StatusCode::OK, "operator"),
        (&viewer, StatusCode::FORBIDDEN, "viewer"),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "GET",
            "/api/v1/capture/rules",
            cookie,
            None,
        )
        .await;
        assert_eq!(resp.status(), expected, "{who}");
    }
}

#[tokio::test]
async fn capture_create_read_update_delete_are_super_admin_only() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let operator = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "cap-op-cud",
        lorica_config::models::Role::Operator,
    )
    .await;
    let route_id = seed_capture_route(
        &state,
        &session_store,
        &rate_limiter,
        &admin,
        "cap1.example",
    )
    .await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/capture/rules",
        &operator,
        Some(capture_body(&route_id)),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "an operator may not arm a recorder"
    );

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/capture/rules",
        &admin,
        Some(capture_body(&route_id)),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let rule_id = body_json(resp).await["data"]["id"]
        .as_str()
        .expect("rule id")
        .to_string();

    for (method, body) in [
        ("GET", None),
        ("PUT", Some(capture_body(&route_id))),
        ("DELETE", None),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            method,
            &format!("/api/v1/capture/rules/{rule_id}"),
            &operator,
            body,
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{method} for operator"
        );
    }

    for (method, body, expected) in [
        ("GET", None, StatusCode::OK),
        ("PUT", Some(capture_body(&route_id)), StatusCode::OK),
        ("DELETE", None, StatusCode::OK),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            method,
            &format!("/api/v1/capture/rules/{rule_id}"),
            &admin,
            body,
        )
        .await;
        assert_eq!(resp.status(), expected, "{method} for admin");
    }
}

#[tokio::test]
async fn an_operator_can_stop_a_capture_it_could_never_have_started() {
    // The asymmetry is the point: arming a recorder writes production
    // bodies to disk, stopping one only stops that.
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let operator = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "cap-op-disable",
        lorica_config::models::Role::Operator,
    )
    .await;
    let viewer = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "cap-viewer-disable",
        lorica_config::models::Role::Viewer,
    )
    .await;
    let route_id = seed_capture_route(
        &state,
        &session_store,
        &rate_limiter,
        &admin,
        "cap2.example",
    )
    .await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/capture/rules",
        &admin,
        Some(capture_body(&route_id)),
    )
    .await;
    let created = body_json(resp).await;
    assert_eq!(created["data"]["enabled"], true);
    let rule_id = created["data"]["id"].as_str().expect("rule id").to_string();
    let disable = format!("/api/v1/capture/rules/{rule_id}/disable");

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        &disable,
        &viewer,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "viewer");

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        &disable,
        &operator,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "operator");
    assert_eq!(body_json(resp).await["data"]["enabled"], false);

    // The same operator still cannot arm one.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/capture/rules",
        &operator,
        Some(capture_body(&route_id)),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_created_rule_expires_at_now_plus_its_ttl() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = seed_capture_route(
        &state,
        &session_store,
        &rate_limiter,
        &admin,
        "cap3.example",
    )
    .await;

    let before = chrono::Utc::now();
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/capture/rules",
        &admin,
        Some(capture_body(&route_id)),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = body_json(resp).await;

    let expires = chrono::DateTime::parse_from_rfc3339(
        body["data"]["expires_at"].as_str().expect("expires_at"),
    )
    .expect("expires_at parses")
    .with_timezone(&chrono::Utc);
    let drift = (expires - before).num_seconds() - 900;
    assert!(
        (0..5).contains(&drift),
        "expires_at must be creation plus ttl_seconds, drifted {drift}s"
    );
}

#[tokio::test]
async fn the_recent_captures_ring_is_operator_and_refused_below() {
    let (state, session_store, rate_limiter) = test_state().await;
    let _admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let operator = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "cap-op-recent",
        lorica_config::models::Role::Operator,
    )
    .await;
    let viewer = create_user_and_login(
        &state,
        &session_store,
        &rate_limiter,
        "cap-viewer-recent",
        lorica_config::models::Role::Viewer,
    )
    .await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/capture/recent",
        &viewer,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "viewer");

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/capture/recent",
        &operator,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "operator");
    let body = body_json(resp).await;
    assert!(body["data"]["captures"].is_array());
    assert_eq!(
        body["data"]["capacity"],
        crate::capture_ring::CAPTURE_RING_CAPACITY as u64
    );
}

#[tokio::test]
async fn the_ring_is_refused_on_a_workers_supervisor_and_the_refusal_names_the_sink() {
    // The one outcome not allowed is an empty ring on a node that is
    // capturing normally: the supervisor never emits, so it answers
    // 503 and says where the records are.
    let (state, session_store, rate_limiter) = test_state_with_workers().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    for uri in ["/api/v1/capture/recent", "/api/v1/capture/recent/abc"] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "GET",
            uri,
            &admin,
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "service_unavailable");
        let message = body["error"]["message"].as_str().expect("message");
        assert!(message.contains("--workers"), "{message}");
        assert!(message.contains("output.dir"), "{message}");
    }
}

#[tokio::test]
async fn a_record_in_the_ring_downloads_whole_and_an_evicted_one_is_a_404() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // The ring is process-global, so the id is unique to this test.
    let request_id = format!("ring-test-{}", uuid::Uuid::new_v4().simple());
    let document = serde_json::json!({
        "kind": "capture",
        "rule_id": "cap-ring",
        "request_id": request_id,
        "request": { "method": "POST", "body": "x".repeat(8192), "body_encoding": "utf8" },
        "response": { "status": 503, "body": "", "body_encoding": "base64" },
    });
    let text = serde_json::to_string(&document).expect("test setup: serialises");
    let file_name = format!("20260101T000000.000000000Z-{request_id}.json");
    crate::capture_ring::node_capture_ring().remember(
        "cap-ring",
        &request_id,
        &file_name,
        std::sync::Arc::from(text.clone()),
    );

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        &format!("/api/v1/capture/recent/{request_id}?rule_id=cap-ring"),
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(http::header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("attachment; filename=\"{file_name}\"").as_str())
    );
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    assert_eq!(
        bytes.as_ref(),
        text.as_bytes(),
        "the download is the record, whole"
    );

    // The listing carries the same record with its body cut.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/capture/recent",
        &admin,
        None,
    )
    .await;
    let listed = body_json(resp).await;
    let row = listed["data"]["captures"]
        .as_array()
        .expect("captures")
        .iter()
        .find(|row| row["request_id"] == request_id)
        .expect("this test's record is listed");
    assert_eq!(row["request"]["body_elided"], true);
    assert_eq!(row["request"]["body_elided_total"], 8192);
    assert_eq!(
        row["request"]["body"].as_str().expect("body").len(),
        crate::capture_ring::CAPTURE_RING_LIST_BODY_MAX
    );

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "GET",
        "/api/v1/capture/recent/never-in-the-ring",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_client_supplied_expires_at_is_refused() {
    // The instant is server-owned: a client that picks it can outlive
    // the seven-day retention ceiling by writing its own date.
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = seed_capture_route(
        &state,
        &session_store,
        &rate_limiter,
        &admin,
        "cap4.example",
    )
    .await;

    let mut body = capture_body(&route_id);
    body["expires_at"] = serde_json::json!("2099-01-01T00:00:00Z");
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/capture/rules",
        &admin,
        Some(body),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn capture_counters_are_refused_on_input() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = seed_capture_route(
        &state,
        &session_store,
        &rate_limiter,
        &admin,
        "cap5.example",
    )
    .await;

    for counter in ["captures_emitted", "captures_dropped"] {
        let mut body = capture_body(&route_id);
        body[counter] = serde_json::json!(0);
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "POST",
            "/api/v1/capture/rules",
            &admin,
            Some(body),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY, "{counter}");
    }
}

#[tokio::test]
async fn a_route_id_naming_no_route_names_the_field_instead_of_faulting() {
    // Without the pre-check the foreign key raises a driver error and
    // the client gets a 500 that names nothing.
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/capture/rules",
        &admin,
        Some(capture_body("no-such-route")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let message = body_json(resp).await["error"]["message"]
        .as_str()
        .expect("message")
        .to_string();
    assert!(message.contains("route_id"), "{message}");
}

#[tokio::test]
async fn each_refused_capture_rule_names_the_field_that_refused_it() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = seed_capture_route(
        &state,
        &session_store,
        &rate_limiter,
        &admin,
        "cap6.example",
    )
    .await;

    let no_route = {
        let mut body = capture_body(&route_id);
        body["route_id"] = serde_json::json!("");
        (body, "route_id")
    };
    let unconstrained_emit = {
        let mut body = capture_body(&route_id);
        body["emit"] = serde_json::json!({});
        (body, "emit.always")
    };
    let always_plus_predicate = {
        let mut body = capture_body(&route_id);
        body["emit"] = serde_json::json!({ "always": true, "upstream_error": true });
        (body, "emit.always")
    };
    let over_the_cap = {
        let mut body = capture_body(&route_id);
        body["limits"] = serde_json::json!({
            "ttl_seconds": lorica_config::models::CAPTURE_TTL_SECONDS_CAP + 1
        });
        (body, "limits.ttl_seconds")
    };

    for (body, field) in [
        no_route,
        unconstrained_emit,
        always_plus_predicate,
        over_the_cap,
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "POST",
            "/api/v1/capture/rules",
            &admin,
            Some(body),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY, "{field}");
        let message = body_json(resp).await["error"]["message"]
            .as_str()
            .expect("message")
            .to_string();
        assert!(message.contains(field), "expected {field} in: {message}");
    }
}

#[tokio::test]
async fn a_put_preserves_created_at_created_by_and_both_counters() {
    // Resetting the counters on an edit would make a rule that has
    // already spent its budget look untouched.
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = seed_capture_route(
        &state,
        &session_store,
        &rate_limiter,
        &admin,
        "cap7.example",
    )
    .await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/capture/rules",
        &admin,
        Some(capture_body(&route_id)),
    )
    .await;
    let created = body_json(resp).await;
    let rule_id = created["data"]["id"].as_str().expect("rule id").to_string();

    {
        let store = state.store.lock().await;
        store
            .bump_capture_counters(&rule_id, 7, 3)
            .expect("test setup: counter bump");
    }

    let mut edited = capture_body(&route_id);
    edited["name"] = serde_json::json!("renamed");

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        &format!("/api/v1/capture/rules/{rule_id}"),
        &admin,
        Some(edited),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let updated = body_json(resp).await;

    assert_eq!(updated["data"]["name"], "renamed");
    assert_eq!(updated["data"]["created_at"], created["data"]["created_at"]);
    assert_eq!(updated["data"]["created_by"], created["data"]["created_by"]);
    assert_eq!(updated["data"]["captures_emitted"], 7);
    assert_eq!(updated["data"]["captures_dropped"], 3);
}

#[tokio::test]
async fn deleting_an_unknown_capture_rule_is_404() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        "/api/v1/capture/rules/no-such-rule",
        &admin,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn every_capture_mutation_lands_in_the_audit_log() {
    let data_dir = tempfile::tempdir().expect("test tempdir");
    let (mut state, session_store, rate_limiter) = test_state().await;
    state.log_store = Some(Arc::new(
        crate::log_store::LogStore::open(data_dir.path()).expect("test setup: log store"),
    ));
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let route_id = seed_capture_route(
        &state,
        &session_store,
        &rate_limiter,
        &admin,
        "cap8.example",
    )
    .await;

    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/capture/rules",
        &admin,
        Some(capture_body(&route_id)),
    )
    .await;
    let rule_id = body_json(resp).await["data"]["id"]
        .as_str()
        .expect("rule id")
        .to_string();

    for (method, uri, body) in [
        (
            "PUT",
            format!("/api/v1/capture/rules/{rule_id}"),
            Some(capture_body(&route_id)),
        ),
        (
            "POST",
            format!("/api/v1/capture/rules/{rule_id}/disable"),
            None,
        ),
        ("DELETE", format!("/api/v1/capture/rules/{rule_id}"), None),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            method,
            &uri,
            &admin,
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "{method} {uri}");
    }

    let log_store = state.log_store.clone().expect("log store");
    // `record` only enqueues: the chain is durable within the audit
    // writer's next drain, not before the response returned above.
    log_store
        .flush_audit()
        .await
        .expect("the audit writer drains");
    let (rows, _total) = log_store
        .query_audit(&crate::audit::AuditQuery {
            operator: None,
            action_prefix: Some("capture.".to_string()),
            from: None,
            to: None,
            limit: 50,
            before_id: None,
            node_id: None,
        })
        .expect("audit query");

    let mut actions: Vec<&str> = rows.iter().map(|r| r.action.as_str()).collect();
    actions.sort_unstable();
    assert_eq!(
        actions,
        vec![
            "capture.create",
            "capture.delete",
            "capture.disable",
            "capture.update"
        ]
    );
    for row in &rows {
        assert_eq!(row.operator_username, "admin");
        assert_eq!(row.target_type, "capture_rule");
        assert_eq!(row.target_id, rule_id);
    }
}

// ---- Story 10.6 AC #9: the WAF body-scan budget on the settings surface ----

/// The global in-flight budget is operator-tunable, round-trips through
/// `GET /settings`, and refuses an out-of-range value with 422 (the
/// rule on `ApiError::Unprocessable`: the server understood the request
/// and refuses it on its merits). It is a capacity figure, not a
/// credential, so it is never masked.
#[tokio::test]
async fn test_update_settings_waf_body_scan_budget_bounds() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let schema = parse_data(
        send(
            &state,
            &session_store,
            &rate_limiter,
            "GET",
            "/api/v1/settings/schema",
            &admin,
            None,
        )
        .await,
    )
    .await;
    let field = "waf_body_scan_max_inflight_bytes";
    let min = schema[field]["min"].as_u64().expect("schema min");
    let max = schema[field]["max"].as_u64().expect("schema max");
    assert_eq!(
        schema[field]["default"].as_u64(),
        Some(268_435_456),
        "the advertised default must stay 256 MiB"
    );

    for (value, expected) in [
        (min, StatusCode::OK),
        (max, StatusCode::OK),
        (min - 1, StatusCode::UNPROCESSABLE_ENTITY),
        (max + 1, StatusCode::UNPROCESSABLE_ENTITY),
        (0, StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "PUT",
            "/api/v1/settings",
            &admin,
            Some(serde_json::json!({ field: value })),
        )
        .await;
        assert_eq!(
            resp.status(),
            expected,
            "{field}={value} should map to {expected}"
        );
    }

    // An absent field leaves the stored value alone, and the value the
    // last accepted PUT wrote (`max`) reads back unmasked.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        "/api/v1/settings",
        &admin,
        Some(serde_json::json!({ "waf_ban_threshold": 3 })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let settings = parse_data(
        send(
            &state,
            &session_store,
            &rate_limiter,
            "GET",
            "/api/v1/settings",
            &admin,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(settings[field].as_u64(), Some(max));
}

/// The per-route cap on the create and update payloads: every arm of
/// the validator over the wire, plus the read-path round trip.
#[tokio::test]
async fn test_route_waf_body_scan_max_bytes_over_the_api() {
    let (state, session_store, rate_limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Absent on create: the route stores `null` and runs the crate
    // default.
    let created = parse_data(
        send(
            &state,
            &session_store,
            &rate_limiter,
            "POST",
            "/api/v1/routes",
            &admin,
            Some(serde_json::json!({ "hostname": "scan-default.example.com" })),
        )
        .await,
    )
    .await;
    assert!(created["waf_body_scan_max_bytes"].is_null());
    let route_id = created["id"]
        .as_str()
        .expect("created route id")
        .to_string();

    for (value, expected) in [
        (4_096_u64, StatusCode::OK),
        (67_108_864, StatusCode::OK),
        (8_388_608, StatusCode::OK),
        (0, StatusCode::OK),
        (4_095, StatusCode::UNPROCESSABLE_ENTITY),
        (67_108_865, StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let resp = send(
            &state,
            &session_store,
            &rate_limiter,
            "PUT",
            &format!("/api/v1/routes/{route_id}"),
            &admin,
            Some(serde_json::json!({ "waf_body_scan_max_bytes": value })),
        )
        .await;
        assert_eq!(
            resp.status(),
            expected,
            "waf_body_scan_max_bytes={value} should map to {expected}"
        );
    }

    // `0` normalised to `None`, exactly as `max_request_body_bytes` is:
    // the last accepted PUT above sent `0`, so the read path answers
    // `null` rather than `0`.
    let read = parse_data(
        send(
            &state,
            &session_store,
            &rate_limiter,
            "GET",
            &format!("/api/v1/routes/{route_id}"),
            &admin,
            None,
        )
        .await,
    )
    .await;
    assert!(
        read["waf_body_scan_max_bytes"].is_null(),
        "0 must clear the override back to the crate default"
    );

    // Same normalisation on create, and a real value round-trips.
    let created = parse_data(
        send(
            &state,
            &session_store,
            &rate_limiter,
            "POST",
            "/api/v1/routes",
            &admin,
            Some(serde_json::json!({
                "hostname": "scan-zero.example.com",
                "waf_body_scan_max_bytes": 0,
            })),
        )
        .await,
    )
    .await;
    assert!(created["waf_body_scan_max_bytes"].is_null());

    let created = parse_data(
        send(
            &state,
            &session_store,
            &rate_limiter,
            "POST",
            "/api/v1/routes",
            &admin,
            Some(serde_json::json!({
                "hostname": "scan-8m.example.com",
                "waf_body_scan_max_bytes": 8_388_608,
            })),
        )
        .await,
    )
    .await;
    assert_eq!(created["waf_body_scan_max_bytes"].as_u64(), Some(8_388_608));

    // Out of range on create is refused before the row exists.
    let resp = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &admin,
        Some(serde_json::json!({
            "hostname": "scan-too-big.example.com",
            "waf_body_scan_max_bytes": 134_217_728_u64,
        })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

// ---- Route write contract fixes (1.11.0 end-to-end audit) ----

/// `PUT /api/v1/routes/{id}` with `body`, answering the status and the
/// stored route as the API reads it back.
async fn put_route_and_read(
    state: &AppState,
    session_store: &SessionStore,
    rate_limiter: &RateLimiter,
    cookie: &str,
    id: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let uri = format!("/api/v1/routes/{id}");
    let response = send(
        state,
        session_store,
        rate_limiter,
        "PUT",
        &uri,
        cookie,
        Some(body),
    )
    .await;
    let status = response.status();
    let read = send(
        state,
        session_store,
        rate_limiter,
        "GET",
        &uri,
        cookie,
        None,
    )
    .await;
    (status, parse_data(read).await)
}

#[tokio::test]
async fn test_update_route_zero_retries_and_max_age_are_values_and_null_clears() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let id = create_plain_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "retry-zero.example.com",
    )
    .await;

    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "retry_attempts": 3, "cors_max_age_s": 600 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(route["retry_attempts"], 3);
    assert_eq!(route["cors_max_age_s"], 600);

    // 0 is "never retry" and "preflight not cached": stored as 0, not
    // read as the clear sentinel the other numeric fields use.
    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "retry_attempts": 0, "cors_max_age_s": 0 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(route["retry_attempts"], 0);
    assert_eq!(route["cors_max_age_s"], 0);

    // Absent leaves both alone.
    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "read_timeout_s": 30 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(route["retry_attempts"], 0);
    assert_eq!(route["cors_max_age_s"], 0);

    // `null` clears.
    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "retry_attempts": null, "cors_max_age_s": null }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(route["retry_attempts"].is_null(), "{route}");
    assert!(route["cors_max_age_s"].is_null(), "{route}");
}

#[tokio::test]
async fn test_route_basic_auth_username_needs_a_password() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    // Create: a username alone would be stored and never enforced.
    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &cookie,
        Some(serde_json::json!({
            "hostname": "basic-alone.example.com",
            "basic_auth_username": "alice",
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let id = create_plain_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "basic-pair.example.com",
    )
    .await;
    // Update: the same, and an empty password does not count.
    for body in [
        serde_json::json!({ "basic_auth_username": "alice" }),
        serde_json::json!({ "basic_auth_username": "alice", "basic_auth_password": "" }),
    ] {
        let (status, route) =
            put_route_and_read(&state, &session_store, &rate_limiter, &cookie, &id, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(route["basic_auth_username"].is_null(), "{route}");
    }

    // With a password it is stored, and a later username change keeps
    // the stored password.
    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "basic_auth_username": "alice", "basic_auth_password": "s3cret-pass" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(route["basic_auth_username"], "alice");
    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "basic_auth_username": "bob" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(route["basic_auth_username"], "bob");

    // Clearing the username and the password turns it off.
    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "basic_auth_username": "", "basic_auth_password": "" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(route["basic_auth_username"].is_null(), "{route}");
}

#[tokio::test]
async fn test_route_ip_lists_refuse_an_entry_that_is_not_an_address() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    for field in ["ip_allowlist", "ip_denylist"] {
        let response = send(
            &state,
            &session_store,
            &rate_limiter,
            "POST",
            "/api/v1/routes",
            &cookie,
            Some(serde_json::json!({
                "hostname": format!("{}.example.com", field.replace('_', "-")),
                field: ["10.0.0.0/8", "192.0.2.300"],
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
    }

    let id = create_plain_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "ip-lists.example.com",
    )
    .await;
    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "ip_denylist": ["198.51.100.7", "not-an-ip"] }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(route["ip_denylist"], serde_json::json!([]));

    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({
            "ip_allowlist": ["10.0.0.0/8", "2001:db8::/32"],
            "ip_denylist": ["198.51.100.7"],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        route["ip_allowlist"],
        serde_json::json!(["10.0.0.0/8", "2001:db8::/32"])
    );
    assert_eq!(route["ip_denylist"], serde_json::json!(["198.51.100.7"]));
}

#[tokio::test]
async fn test_route_security_headers_must_name_a_preset() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;

    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "POST",
        "/api/v1/routes",
        &cookie,
        Some(serde_json::json!({
            "hostname": "preset-typo.example.com",
            "security_headers": "stirct",
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let id = create_plain_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "preset.example.com",
    )
    .await;
    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "security_headers": "does-not-exist" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(route["security_headers"], "moderate");

    // Every built-in preset is accepted, read from the one list.
    for preset in lorica_config::models::builtin_security_presets() {
        let (status, route) = put_route_and_read(
            &state,
            &session_store,
            &rate_limiter,
            &cookie,
            &id,
            serde_json::json!({ "security_headers": preset.name }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", preset.name);
        assert_eq!(route["security_headers"], preset.name);
    }

    // A custom preset from the settings is accepted too.
    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "PUT",
        "/api/v1/settings",
        &cookie,
        Some(serde_json::json!({
            "custom_security_presets": [
                { "name": "house", "headers": { "X-Frame-Options": "DENY" } }
            ],
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "security_headers": "house" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(route["security_headers"], "house");
}

#[tokio::test]
async fn test_route_cache_purge_is_refused_where_there_is_no_cache_to_purge() {
    // Single process: the purge clears the shared cache and says so.
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        "/api/v1/cache/routes/r1",
        &cookie,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // Under --workers the supervisor holds no cache: refusing beats a
    // 200 that cleared nothing.
    let (state, session_store, rate_limiter) = test_state_with_workers().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let response = send(
        &state,
        &session_store,
        &rate_limiter,
        "DELETE",
        "/api/v1/cache/routes/r1",
        &cookie,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn test_route_spoofed_ai_fallback_round_trips_and_inherits_again() {
    let (state, session_store, rate_limiter) = test_state().await;
    let cookie = setup_admin_and_login(&state, &session_store, &rate_limiter).await;
    let id = create_plain_route(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        "spoofed.example.com",
    )
    .await;

    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "ai_bot_policy": "deny", "ai_bot_spoofed_fallback": "log" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(route["ai_bot_spoofed_fallback"], "log");

    // `null` alone leaves the override in place: the dashboard has to
    // send the inherit flag, which is what it now does.
    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({ "ai_bot_spoofed_fallback": null }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(route["ai_bot_spoofed_fallback"], "log");

    let (status, route) = put_route_and_read(
        &state,
        &session_store,
        &rate_limiter,
        &cookie,
        &id,
        serde_json::json!({
            "ai_bot_spoofed_fallback": null,
            "ai_bot_spoofed_fallback_inherit": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(route["ai_bot_spoofed_fallback"].is_null(), "{route}");
}

/// `ConfigStore::handshake_schema_version()` in the wire's type.
fn offered_schema_version(store: &lorica_config::ConfigStore) -> u32 {
    u32::try_from(store.handshake_schema_version().expect("schema version"))
        .expect("schema version fits the wire")
}

fn hello_offering(schema_version: u32) -> lorica_cluster::Hello {
    lorica_cluster::Hello {
        protocol_min: lorica_cluster::PROTOCOL_VERSION,
        protocol_max: lorica_cluster::PROTOCOL_VERSION,
        schema_version,
        ..Default::default()
    }
}

/// The handshake gate fed with `handshake_schema_version()` on both
/// sides: a control plane whose database records a version a later
/// build added (a rollback, or an upgrade that ran its migrations and
/// failed) admits a follower on its own build, and refuses a follower
/// whose database an older build left, one version short of this
/// build's head. That every call site offers this value is held by
/// `every_cluster_call_site_offers_the_capped_schema_version` in the
/// `lorica` crate.
#[test]
fn the_handshake_schema_gate_compares_what_each_build_understands() {
    let head = lorica_config::ConfigStore::open_in_memory()
        .expect("test setup")
        .schema_version()
        .expect("schema version");
    let dir = tempfile::tempdir().expect("test tempdir");

    let control_plane_db = dir.path().join("control-plane.db");
    let control_plane =
        lorica_config::ConfigStore::open(&control_plane_db, None).expect("test setup");
    rusqlite::Connection::open(&control_plane_db)
        .expect("test setup")
        .execute(
            "INSERT INTO schema_migrations (version) VALUES (?1)",
            [head + 1],
        )
        .expect("a later build records its migration");
    assert_eq!(
        control_plane.schema_version().expect("schema version"),
        head + 1
    );
    let gate = lorica_cluster::HandshakeConfig::new(offered_schema_version(&control_plane));
    let nothing_applied = lorica_cluster::ConfigVersion::default();

    let same_build = lorica_config::ConfigStore::open_in_memory().expect("test setup");
    assert!(lorica_cluster::evaluate_hello(
        &gate,
        0,
        &nothing_applied,
        &hello_offering(offered_schema_version(&same_build)),
    )
    .is_ok());

    // A build one migration behind records, and so offers, at most the
    // version before this build's head.
    let behind_db = dir.path().join("behind.db");
    let behind = lorica_config::ConfigStore::open(&behind_db, None).expect("test setup");
    rusqlite::Connection::open(&behind_db)
        .expect("test setup")
        .execute("DELETE FROM schema_migrations WHERE version = ?1", [head])
        .expect("an older build never recorded the head");
    assert_eq!(
        lorica_cluster::evaluate_hello(
            &gate,
            0,
            &nothing_applied,
            &hello_offering(offered_schema_version(&behind)),
        ),
        Err(lorica_cluster::ClusterStatus::SchemaTooOld)
    );
}
