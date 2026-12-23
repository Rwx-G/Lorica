// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! What a client can do to a route's access controls: be judged on
//! another request than the backend serves, name itself to the backend,
//! guess without limit, or walk out of what is counted against it.

use super::tests::{make_backend, make_route};
use super::*;
use lorica_api::ban::{BanReason, BanRecord};
use lorica_api::logs::LogBuffer;
use lorica_bench::passive_sla::SlaCollector;
use lorica_config::models::{
    BotProtectionConfig, ForwardAuthConfig, MirrorConfig, RateLimit, RateLimitScope, Route,
};
use lorica_core::protocols::l4::stream::Stream as L4Stream;
use lorica_core::protocols::{GetSocketDigest as _, SocketDigest};
use serial_test::serial;
use std::os::fd::AsRawFd as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const HOST: &str = "app.example.com";
const CLIENT: &str = "192.0.2.10";

/// A proxy serving `routes`, which believes the test's own address about
/// who the client is.
fn proxy(routes: Vec<Route>) -> LoricaProxy {
    let links = routes
        .iter()
        .map(|route| (route.id.clone(), "b1".to_string()))
        .collect();
    let config = ProxyConfig::from_store(
        routes,
        vec![
            make_backend("b1", "127.0.0.1:1"),
            make_backend("b-shadow", "127.0.0.1:2"),
        ],
        vec![],
        links,
        ProxyConfigGlobals {
            trusted_proxy_cidrs: vec!["127.0.0.0/8".to_string()],
            ..ProxyConfigGlobals::default()
        },
    );
    LoricaProxy::new(
        Arc::new(ArcSwap::from_pointee(config)),
        Arc::new(LogBuffer::new(8)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(SlaCollector::new()),
    )
}

fn route() -> Route {
    make_route("r1", HOST, "/", true)
}

/// `request_line` from `client` with `headers`, read on a connection
/// whose other end is returned.
async fn session(
    client: &str,
    request_line: &str,
    headers: &[(&str, &str)],
) -> (Session, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test setup: bind");
    let addr = listener.local_addr().expect("test setup: address");
    let mut wire = tokio::net::TcpStream::connect(addr)
        .await
        .expect("test setup: connect");
    let (accepted, _) = listener.accept().await.expect("test setup: accept");
    let mut request =
        format!("{request_line} HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: {client}\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    wire.write_all(request.as_bytes())
        .await
        .expect("test setup: write");
    let mut stream = L4Stream::from(accepted);
    let digest = SocketDigest::from_raw_fd(stream.as_raw_fd());
    stream.set_socket_digest(digest);
    let mut session = Session::new_h1(Box::new(stream));
    assert!(session
        .downstream_session
        .read_request()
        .await
        .expect("test setup: a request"));
    (session, wire)
}

/// What the request stages answer: the head and body of a response, or
/// `None` for a request that goes on to the backend.
async fn answer(
    proxy: &LoricaProxy,
    client: &str,
    request_line: &str,
    headers: &[(&str, &str)],
) -> Option<String> {
    let (mut session, mut wire) = session(client, request_line, headers).await;
    let mut ctx = proxy.new_ctx();
    let answered = proxy
        .request_filter(&mut session, &mut ctx)
        .await
        .expect("the filter runs");
    drop(session);
    if !answered {
        return None;
    }
    let mut response = String::new();
    wire.read_to_string(&mut response)
        .await
        .expect("a response");
    Some(response)
}

/// The status of [`answer`].
async fn status(
    proxy: &LoricaProxy,
    client: &str,
    request_line: &str,
    headers: &[(&str, &str)],
) -> Option<u16> {
    answer(proxy, client, request_line, headers)
        .await
        .map(|response| {
            response
                .split(' ')
                .nth(1)
                .and_then(|code| code.parse().ok())
                .expect("a status line")
        })
}

/// An auth service that refuses `/admin` and what is under it, and names
/// `alice` elsewhere. Returns its address and the paths it was asked
/// about.
async fn auth_service() -> (String, Arc<parking_lot::Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test setup: bind");
    let address = format!("http://{}/verify", listener.local_addr().expect("addr"));
    let asked = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut chunk = [0u8; 2048];
            while !request.ends_with(b"\r\n\r\n") {
                match stream.read(&mut chunk).await {
                    Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let request = String::from_utf8_lossy(&request).into_owned();
            let uri = request
                .lines()
                .filter_map(|line| line.split_once(": "))
                .find(|(name, _)| name.eq_ignore_ascii_case("x-forwarded-uri"))
                .map(|(_, value)| value.to_string())
                .unwrap_or_default();
            let response = if uri.starts_with("/admin") {
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nRemote-User: alice\r\nX-Asked: {uri}\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            };
            seen.lock().push(uri);
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    (address, asked)
}

fn guarded_by(address: &str, verdict_cache_ttl_ms: u32) -> ForwardAuthConfig {
    ForwardAuthConfig {
        address: address.to_string(),
        timeout_ms: 5_000,
        response_headers: vec!["Remote-User".into(), "X-Asked".into()],
        verdict_cache_ttl_ms,
    }
}

#[tokio::test]
async fn the_auth_service_judges_the_path_a_normalising_backend_serves_too() {
    let (address, asked) = auth_service().await;
    let mut route = route();
    route.forward_auth = Some(guarded_by(&address, 0));
    let proxy = proxy(vec![route]);

    for (path, second) in [
        ("/public/../admin?q=1", "/admin?q=1"),
        ("/%61dmin", "/admin"),
        ("/public/..;/admin/x", "/admin/x"),
    ] {
        let answered = status(&proxy, CLIENT, &format!("GET {path}"), &[]).await;
        assert_eq!(answered, Some(403), "{path}");
        assert_eq!(std::mem::take(&mut *asked.lock()), [path, second]);
    }

    // Refused as sent: nothing left to ask.
    assert_eq!(
        status(&proxy, CLIENT, "GET /admin/../public", &[]).await,
        Some(403)
    );
    assert_eq!(asked.lock().drain(..).count(), 1);

    // One question for a path with one reading.
    for path in ["/public/a%20b?x=%2e%2e", "/caf%c3%a9"] {
        assert_eq!(
            status(&proxy, CLIENT, &format!("GET {path}"), &[]).await,
            None
        );
        assert_eq!(std::mem::take(&mut *asked.lock()), [path]);
    }
}

#[tokio::test]
#[serial(forward_auth_verdicts)]
async fn an_allow_on_both_paths_goes_on_with_the_first_ones_identity_and_is_cached() {
    let (address, asked) = auth_service().await;
    let mut route = make_route("r-both-paths", HOST, "/", true);
    route.forward_auth = Some(guarded_by(&address, 60_000));
    let proxy = proxy(vec![route]);
    for attempt in ["fresh", "cached"] {
        let (mut session, _wire) =
            session(CLIENT, "GET /public/%61bout", &[("Cookie", "s=1")]).await;
        let mut ctx = proxy.new_ctx();
        let answered = proxy.request_filter(&mut session, &mut ctx).await;
        assert!(!answered.expect("the filter runs"), "{attempt}");
        let asked_about = ctx
            .forward_auth_inject
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("x-asked"))
            .map(|(_, value)| value.clone());
        assert_eq!(
            asked_about.as_deref(),
            Some(&b"/public/%61bout"[..]),
            "{attempt}"
        );
        assert_eq!(asked.lock().len(), 2, "{attempt}");
    }
}

#[test]
fn the_auth_service_is_sent_the_host_and_the_cookies_the_backend_gets() {
    // As HTTP/2 brings them: no Host field, one Cookie field per pair.
    let mut req = lorica_http::RequestHeader::build("GET", b"/", None).expect("a request");
    req.set_uri(
        "https://app.example.com/a"
            .parse()
            .expect("an absolute URI"),
    );
    for cookie in [&b"theme=dark"[..], b"session=abc", b"name=caf\xe9"] {
        req.append_header("Cookie", cookie).expect("a cookie");
    }
    let sent = build_forward_auth_headers(&req, None, "https");
    let value = |name: &str| {
        sent.iter()
            .find(|(sent, _)| sent == name)
            .map(|(_, value)| value.as_slice())
    };
    assert_eq!(value("X-Forwarded-Host"), Some(&b"app.example.com"[..]));
    assert_eq!(
        value("Cookie"),
        Some(&b"theme=dark; session=abc; name=caf\xe9"[..])
    );
    assert_eq!(value("X-Forwarded-Uri"), Some(&b"/a"[..]));
}

/// The names Lorica answers for on `impostor_route`, each sent by the
/// client under its own spelling and under the one with `_`.
const FORGED: &[(&str, &str)] = &[
    ("X-Real-IP", "198.51.100.1"),
    ("X_Real_IP", "198.51.100.1"),
    ("X_Forwarded_For", "198.51.100.1"),
    ("X-Forwarded_Proto", "https"),
    ("Remote-User", "admin"),
    ("Remote_User", "admin"),
    ("Remote-Groups", "admins"),
    ("REMOTE_GROUPS", "admins"),
    ("X-Tenant", "forged"),
    ("X_Tenant", "forged"),
    ("X-Internal", "forged"),
    ("X_Internal", "forged"),
    ("X-Lorica-Verified-Bot", "GPTBot"),
    ("X_Lorica_Verified_Bot", "GPTBot"),
    ("X_App_Flag", "kept"),
];

/// A route that sets, removes and copies headers, with a mirror.
fn impostor_route() -> Route {
    let mut route = route();
    route.forward_auth = Some(guarded_by("http://127.0.0.1:1/", 0));
    if let Some(forward_auth) = &mut route.forward_auth {
        forward_auth.response_headers = vec!["Remote-User".into(), "Remote-Groups".into()];
    }
    route.proxy_headers = [("X-Tenant".to_string(), "blue".to_string())].into();
    route.proxy_headers_remove = vec!["X-Internal".into()];
    route.mirror = Some(MirrorConfig {
        backend_ids: vec!["b-shadow".into()],
        sample_percent: 100,
        timeout_ms: 1_000,
        max_body_bytes: 1_024,
    });
    route
}

/// What each backend must be told, whatever the client sent. The auth
/// service named a user and no groups.
fn assert_told_the_truth(who: &str, values: &dyn Fn(&str) -> Vec<String>) {
    assert_eq!(values("x-real-ip"), [CLIENT], "{who}");
    assert_eq!(
        values("x-forwarded-for"),
        [format!("{CLIENT}, 127.0.0.1")],
        "{who}"
    );
    assert_eq!(values("x-forwarded-proto"), ["http"], "{who}");
    assert_eq!(values("remote-user"), ["alice"], "{who}");
    assert_eq!(values("x-tenant"), ["blue"], "{who}");
    for absent in ["remote-groups", "x-internal", "x-lorica-verified-bot"] {
        assert!(values(absent).is_empty(), "{who}: {absent}");
    }
    // The application's own header, and its underscores.
    assert_eq!(values("x_app_flag"), ["kept"], "{who}");
}

#[tokio::test]
async fn neither_the_backend_nor_its_mirror_takes_the_clients_word_for_what_lorica_tells() {
    let proxy = proxy(vec![impostor_route()]);
    let headers: Vec<(&str, &str)> = FORGED
        .iter()
        .copied()
        .chain([("Content-Length", "2")])
        .collect();
    let (mut session, _wire) = session(CLIENT, "POST /", &headers).await;
    let mut ctx = proxy.new_ctx();
    let config = proxy.config.load_full();
    proxy.resolve_client_ip(&session, &mut ctx, &config);
    let entry = config.find_route(HOST, "/").expect("the route");
    ctx.route_snapshot = Some(Arc::clone(&entry.route));
    ctx.forward_auth_inject = vec![("Remote-User".to_string(), b"alice".to_vec())].into();

    proxy.setup_request_mirror(&session, &mut ctx, entry);
    let mirrored = &ctx
        .mirror_pending
        .as_ref()
        .expect("a mirror is armed")
        .headers;
    // By the name a CGI-style backend reads: `_` and `-` alike, but for
    // the one name asked for as it is.
    let told = |headers: &[(String, Vec<u8>)], name: &str| -> Vec<String> {
        headers
            .iter()
            .filter(|(sent, _)| {
                sent.eq_ignore_ascii_case(name) || sent.replace('_', "-").eq_ignore_ascii_case(name)
            })
            .map(|(_, value)| String::from_utf8_lossy(value).into_owned())
            .collect()
    };
    assert_told_the_truth("the mirror", &|name| told(mirrored, name));

    let mut upstream = session.req_header().clone();
    proxy
        .upstream_request_filter(&mut session, &mut upstream, &mut ctx)
        .await
        .expect("the filter runs");
    let upstream: Vec<(String, Vec<u8>)> = upstream
        .headers
        .iter()
        .map(|(name, value)| (name.as_str().to_string(), value.as_bytes().to_vec()))
        .collect();
    assert_told_the_truth("the primary", &|name| told(&upstream, name));
}

const PASSWORD: &str = "correct horse";

/// A cheap hash of [`PASSWORD`]: these tests hash often.
fn password_hash() -> String {
    use argon2::PasswordHasher as _;
    argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(8, 1, 1, None).expect("valid parameters"),
    )
    .hash_password(PASSWORD.as_bytes())
    .expect("a hash")
    .to_string()
}

fn with_basic_auth(mut route: Route) -> Route {
    route.basic_auth_username = Some("alice".into());
    route.basic_auth_password_hash = Some(password_hash());
    route
}

fn basic(user: &str, password: &str) -> String {
    use base64::Engine as _;
    let credential = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {credential}")
}

async fn sign_in(proxy: &LoricaProxy, client: &str, user: &str, password: &str) -> Option<u16> {
    let authorization = basic(user, password);
    status(
        proxy,
        client,
        "GET /",
        &[("Authorization", authorization.as_str())],
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial(basic_auth)]
async fn an_address_the_route_refuses_gets_no_password_to_try_and_no_answer_of_the_route() {
    let mut redirecting = route();
    redirecting.redirect_to = Some("https://internal.example.org/".into());
    let mut gone = route();
    gone.return_status = Some(410);
    for (mut route, admitted) in [
        (with_basic_auth(route()), Some(401)),
        (redirecting, Some(301)),
        (gone, Some(410)),
    ] {
        route.ip_allowlist = vec!["192.0.2.0/24".into()];
        let proxy = proxy(vec![route]);
        assert_eq!(status(&proxy, CLIENT, "GET /", &[]).await, admitted);
        assert_eq!(
            status(&proxy, "198.51.100.7", "GET /", &[]).await,
            Some(403),
            "instead of {admitted:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial(basic_auth)]
async fn a_country_the_route_refuses_gets_no_password_to_try() {
    let database = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests-e2e-docker/fixtures/GeoIP2-Country-Test.mmdb");
    // Published in that test database as British and Swedish.
    let (british, swedish) = ("81.2.69.142", "89.160.20.112");
    let mut route = with_basic_auth(route());
    route.geoip = Some(
        serde_json::from_value(serde_json::json!({ "mode": "denylist", "countries": ["GB"] }))
            .expect("a country filter"),
    );
    let mut proxy = proxy(vec![route]);
    let resolver = lorica_geoip::GeoIpResolver::empty();
    resolver
        .load_from_path(&database)
        .expect("the test database");
    proxy.geoip_resolver = Arc::new(resolver);
    assert_eq!(status(&proxy, british, "GET /", &[]).await, Some(403));
    assert_eq!(status(&proxy, swedish, "GET /", &[]).await, Some(401));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial(basic_auth)]
async fn the_crawler_list_stays_public_unless_a_password_guards_the_route() {
    let mut route = route();
    route.serve_robots_txt = true;
    route.ip_denylist = vec!["0.0.0.0/0".into()];
    let mut retired = route.clone();
    retired.return_status = Some(410);
    let guarded = with_basic_auth(route.clone());
    for (route, robots) in [(route, 200), (retired, 410), (guarded, 403)] {
        let proxy = proxy(vec![route]);
        assert_eq!(
            status(&proxy, CLIENT, "GET /robots.txt", &[]).await,
            Some(robots)
        );
        assert_eq!(status(&proxy, CLIENT, "GET /", &[]).await, Some(403));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial(basic_auth)]
async fn password_guesses_are_limited_per_address_and_a_verified_credential_is_not() {
    let proxy = proxy(vec![with_basic_auth(route())]);
    // Proved before the guessing starts, from the same address.
    assert_eq!(sign_in(&proxy, CLIENT, "alice", PASSWORD).await, None);

    // An unknown user counts as a wrong password does.
    for attempt in 0..basic_auth::BASIC_AUTH_MAX_FAILURES {
        let user = if attempt % 2 == 0 { "alice" } else { "mallory" };
        assert_eq!(sign_in(&proxy, CLIENT, user, "guess").await, Some(401));
    }
    let authorization = basic("alice", "guess");
    let limited = answer(
        &proxy,
        CLIENT,
        "GET /",
        &[("Authorization", authorization.as_str())],
    )
    .await
    .expect("an answer");
    assert!(limited.starts_with("HTTP/1.1 429 "), "{limited}");
    let retry_after: u64 = limited
        .lines()
        .filter_map(|line| line.split_once(": "))
        .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, value)| value.parse().ok())
        .expect("a Retry-After");
    assert!((1..=basic_auth::BASIC_AUTH_FAILURE_WINDOW.as_secs()).contains(&retry_after));

    // Without a credential nothing is tried, so nothing is limited.
    assert_eq!(status(&proxy, CLIENT, "GET /", &[]).await, Some(401));
    assert_eq!(sign_in(&proxy, CLIENT, "alice", PASSWORD).await, None);
    assert_eq!(sign_in(&proxy, "192.0.2.11", "alice", "x").await, Some(401));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial(basic_auth)]
async fn an_unknown_user_costs_a_verification_and_verifications_are_bounded() {
    let proxy = proxy(vec![with_basic_auth(route())]);
    let busy = basic_auth::hold_every_verification().await;
    // Both wait for a verification that does not come. An unknown user
    // used to be refused at once, which told it apart from a known one.
    for user in ["alice", "mallory"] {
        assert_eq!(sign_in(&proxy, CLIENT, user, PASSWORD).await, Some(429));
    }
    drop(busy);
    assert_eq!(
        sign_in(&proxy, CLIENT, "mallory", PASSWORD).await,
        Some(401),
        "the right password of another user"
    );
    assert_eq!(sign_in(&proxy, CLIENT, "alice", PASSWORD).await, None);
}

#[tokio::test]
async fn the_periodic_prune_forgets_the_idle_clients_of_the_waf_counts() {
    let proxy = proxy(vec![]);
    let now = Instant::now();
    let Some(long_ago) = now.checked_sub(waf_violations::WAF_VIOLATION_IDLE) else {
        // Booted less than that ago: no such instant.
        return;
    };
    proxy.waf_violations.record("192.0.2.1", long_ago);
    proxy.waf_violations.record("192.0.2.2", now);
    let tracker = tokio_util::task::TaskTracker::new();
    let task = proxy.spawn_basic_auth_cache_prune(&tracker, Duration::from_millis(5));
    for _ in 0..200 {
        if proxy.waf_violations.clients() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    task.abort();
    assert_eq!(proxy.waf_violations.clients(), 1);
    assert_eq!(proxy.waf_violations.record("192.0.2.2", now), Some(2));
}

#[tokio::test]
async fn repeated_waf_blocks_from_one_ipv6_network_ban_it_in_single_process_mode() {
    let mut route = route();
    route.waf_enabled = true;
    route.waf_mode = lorica_config::models::WafMode::Blocking;
    let proxy = proxy(vec![route]);
    let mut config = (**proxy.config.load()).clone();
    config.waf_ban_threshold = 3;
    config.waf_ban_duration_s = 600;
    proxy.config.store(Arc::new(config));
    for host in 1..=3 {
        let client = format!("2001:db8:1:2::{host}");
        let blocked = status(
            &proxy,
            &client,
            "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E",
            &[],
        )
        .await;
        assert_eq!(blocked, Some(403), "{client}");
    }
    let record = proxy.ban_list.get("2001:db8:1:2::").expect("a ban");
    assert_eq!(record.reason, BanReason::WafCriticalRule);
    drop(record);
    assert_eq!(proxy.waf_violations.clients(), 0);
}

#[tokio::test]
async fn an_automatic_ban_holds_on_the_ipv6_network_and_a_manual_one_on_its_address() {
    let proxy = proxy(vec![route()]);
    proxy.ban_for_rate_limit_abuse("2001:db8:1:2::1", 600, 12.5);
    proxy.ban_list.insert(
        "2001:db8:5:5::7".to_string(),
        BanRecord {
            banned_at: Instant::now(),
            duration_s: 600,
            reason: BanReason::Manual,
        },
    );
    for (client, expected) in [
        ("2001:db8:1:2::1", Some(403)),
        ("2001:db8:1:2:a:b:c:d", Some(403)),
        ("2001:db8:1:3::1", None),
        ("2001:db8:5:5::7", Some(403)),
        ("2001:db8:5:5::8", None),
        (CLIENT, None),
    ] {
        assert_eq!(
            status(&proxy, client, "GET /", &[]).await,
            expected,
            "{client}"
        );
    }

    // A ban whose time is up is dropped, whichever address holds it.
    if let Some(past) = Instant::now().checked_sub(Duration::from_secs(2)) {
        proxy.ban_list.insert(
            "2001:db8:6:6::".to_string(),
            BanRecord {
                banned_at: past,
                duration_s: 1,
                reason: BanReason::RateLimit,
            },
        );
        assert_eq!(status(&proxy, "2001:db8:6:6::1", "GET /", &[]).await, None);
        assert!(!proxy.ban_list.contains_key("2001:db8:6:6::"));
    }
}

#[tokio::test]
async fn a_per_ip_rate_limit_counts_an_ipv6_network_as_one_client() {
    let mut route = route();
    route.rate_limit = Some(RateLimit {
        capacity: 1,
        refill_per_sec: 0,
        scope: RateLimitScope::PerIp,
    });
    let proxy = proxy(vec![route]);
    for (client, expected) in [
        ("2001:db8:1:2::1", None),
        ("2001:db8:1:2::2", Some(429)),
        ("2001:db8:1:3::1", None),
        (CLIENT, None),
        ("192.0.2.11", None),
        (CLIENT, Some(429)),
    ] {
        assert_eq!(
            status(&proxy, client, "GET /", &[]).await,
            expected,
            "{client}"
        );
    }
}

#[tokio::test]
async fn the_challenge_endpoints_answer_after_the_ban_list_and_only_where_challenges_exist() {
    let solve = format!("POST {}", crate::bot::BOT_SOLVE_PATH);
    let without = proxy(vec![route()]);
    assert_eq!(
        status(&without, CLIENT, &solve, &[]).await,
        None,
        "the backend's own path"
    );
    let mut challenging = route();
    challenging.bot_protection = Some(
        serde_json::from_value::<BotProtectionConfig>(serde_json::json!({ "mode": "javascript" }))
            .expect("a bot configuration"),
    );
    let mut disabled = challenging.clone();
    disabled.enabled = false;
    disabled.id = "r-off".into();
    let without = proxy(vec![route(), disabled]);
    assert_eq!(status(&without, CLIENT, &solve, &[]).await, None);

    let with = proxy(vec![challenging]);
    let empty = [("Content-Length", "0")];
    assert_eq!(
        status(&with, CLIENT, &solve, &empty).await,
        Some(400),
        "Lorica reads the empty form"
    );
    with.ban_for_rate_limit_abuse(CLIENT, 600, 12.5);
    assert_eq!(status(&with, CLIENT, &solve, &empty).await, Some(403));
}

#[tokio::test]
async fn a_refused_purge_is_answered_and_only_where_a_cache_exists() {
    let mut cached = route();
    cached.cache_enabled = true;
    let proxy_of = |route: Route| proxy(vec![route]);
    assert_eq!(
        status(&proxy_of(cached.clone()), CLIENT, "PURGE /page", &[]).await,
        Some(403)
    );
    // The trusted peer's own, and a method like any other elsewhere.
    assert_eq!(
        status(&proxy_of(cached), "127.0.0.1", "PURGE /page", &[]).await,
        None
    );
    assert_eq!(
        status(&proxy_of(route()), CLIENT, "PURGE /page", &[]).await,
        None
    );
}

#[tokio::test]
async fn the_waf_reads_the_method_and_every_declared_type_of_the_body() {
    let mut watched = route();
    watched.waf_enabled = true;
    watched.waf_mode = WafMode::Blocking;
    let proxy = proxy(vec![watched]);
    assert_eq!(status(&proxy, CLIENT, "TRACE /", &[]).await, Some(403));
    assert_eq!(status(&proxy, CLIENT, "GET /", &[]).await, None);

    const PLAIN: (&str, &str) = ("Content-Type", "application/octet-stream");
    for (types, inspected) in [
        (vec![PLAIN], false),
        (vec![PLAIN, ("Content-Type", "application/json")], true),
        (
            vec![("Content-Type", "application/octet-stream, application/json")],
            true,
        ),
    ] {
        let headers: Vec<_> = types.into_iter().chain([("Content-Length", "2")]).collect();
        let (mut session, mut wire) = session(CLIENT, "POST /", &headers).await;
        wire.write_all(b"{}").await.expect("test setup: the body");
        let mut ctx = proxy.new_ctx();
        let answered = proxy.request_filter(&mut session, &mut ctx).await;
        assert!(
            !answered.expect("the filter runs"),
            "{headers:?}: {:?}",
            ctx.block_reason
        );
        assert_eq!(ctx.waf_body_inspect, inspected, "{headers:?}");
    }
}

#[tokio::test]
async fn the_access_log_keeps_the_start_of_a_very_long_path() {
    let proxy = proxy(vec![route()]);
    let request_line = format!("GET /{}", "a".repeat(50_000));
    let (mut session, _wire) = session(CLIENT, &request_line, &[]).await;
    let mut ctx = proxy.new_ctx();
    proxy.logging(&mut session, None, &mut ctx).await;
    let rows = proxy.log_buffer.snapshot();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].path.starts_with("/aaa"));
    assert!(rows[0].path.len() <= 4096, "{}", rows[0].path.len());
}

/// A crawler let through under `log` is named on its access-log row, and
/// the request is neither refused nor counted as such.
#[tokio::test]
async fn a_crawler_the_policy_only_logs_is_named_on_its_access_log_row() {
    use lorica_config::models::{AiBotPolicy, SpoofedFallback};

    // Bytespider has no verification to fail; GPTBot is spoofed from here.
    for (agent, fallback, expected) in [
        ("Bytespider", None, Some("ai_bot log Bytespider")),
        (
            "GPTBot/1.2",
            Some(SpoofedFallback::Log),
            Some("ai_bot log spoofed GPTBot"),
        ),
        ("GPTBot/1.2", Some(SpoofedFallback::Allow), None),
        ("Mozilla/5.0", Some(SpoofedFallback::Log), None),
    ] {
        let mut watched = route();
        watched.ai_bot_policy = Some(AiBotPolicy::Log);
        watched.ai_bot_spoofed_fallback = fallback;
        let proxy = proxy(vec![watched]);
        let (mut session, _wire) = session(CLIENT, "GET /", &[("User-Agent", agent)]).await;
        let mut ctx = proxy.new_ctx();
        let answered = proxy.request_filter(&mut session, &mut ctx).await;
        assert!(!answered.expect("the filter runs"), "{agent}");
        assert!(ctx.block_reason.is_none(), "{agent}");
        assert_eq!(ctx.refusal, None, "{agent}");

        proxy.logging(&mut session, None, &mut ctx).await;
        let rows = proxy.log_buffer.snapshot();
        assert_eq!(rows.len(), 1, "{agent}");
        assert_eq!(rows[0].error.as_deref(), expected, "{agent} {fallback:?}");

        // A failure of the request stays readable beside the note.
        let failed = ctx.access_log_error(Some("upstream down"));
        let beside = expected.map_or("upstream down".to_string(), |note| {
            format!("upstream down; {note}")
        });
        assert_eq!(failed, Some(beside), "{agent} {fallback:?}");
    }
}

#[tokio::test]
async fn a_client_that_reads_nothing_is_waited_for_as_long_as_the_route_says() {
    let mut slow = route();
    slow.send_timeout_s = 7;
    let proxy = proxy(vec![slow]);
    let (mut session, _wire) = session(CLIENT, "GET /", &[]).await;
    let mut ctx = proxy.new_ctx();
    proxy
        .request_filter(&mut session, &mut ctx)
        .await
        .expect("the filter runs");
    assert_eq!(
        session.downstream_session.get_write_timeout(),
        Some(Duration::from_secs(7))
    );
}

#[tokio::test]
async fn a_request_no_route_matched_is_never_served_by_a_route_added_since() {
    let proxy = proxy(vec![]);
    let (mut session, _wire) = session(CLIENT, "GET /", &[]).await;
    let mut ctx = proxy.new_ctx();
    let answered = proxy
        .request_filter(&mut session, &mut ctx)
        .await
        .expect("the filter runs");
    assert!(!answered);
    let reloaded = self::proxy(vec![with_basic_auth(route())]);
    proxy.config.store(reloaded.config.load_full());
    let refused = proxy
        .upstream_peer(&mut session, &mut ctx)
        .await
        .expect_err("no backend is chosen");
    assert_eq!(refused.etype(), &ErrorType::HTTPStatus(404));
}

/// What the traffic history counts a refusal under: a security feature,
/// or nothing when the refusal is access control or the route's answer.
#[tokio::test]
async fn each_refusal_names_the_feature_the_history_counts_it_under() {
    use lorica_api::traffic_history::Refusal;
    use lorica_config::models::AiBotPolicy;

    let with = |change: &dyn Fn(&mut Route)| {
        let mut route = route();
        change(&mut route);
        proxy(vec![route])
    };
    let banned = with(&|_| {});
    banned.ban_for_rate_limit_abuse(CLIENT, 600, 12.5);
    let blocklisted = with(&|_| {});
    let list = blocklisted.waf_engine.ip_blocklist();
    list.load_from_text(&format!("{CLIENT}\n"));
    list.set_enabled(true);
    let mut abroad = with(&|route| {
        let refused = serde_json::json!({ "mode": "denylist", "countries": ["GB"] });
        route.geoip = Some(serde_json::from_value(refused).expect("a country filter"));
    });
    let resolver = lorica_geoip::GeoIpResolver::empty();
    let database = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests-e2e-docker/fixtures/GeoIP2-Country-Test.mmdb");
    resolver
        .load_from_path(&database)
        .expect("the test database");
    abroad.geoip_resolver = Arc::new(resolver);

    let attack = "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E";
    let crawler = [("User-Agent", "GPTBot/1.2")];
    for (name, proxy, client, request, headers, expected) in [
        (
            "ban",
            banned,
            CLIENT,
            "GET /",
            vec![],
            Some(Refusal::BannedIp),
        ),
        (
            "blocklist",
            blocklisted,
            CLIENT,
            "GET /",
            vec![],
            Some(Refusal::IpList),
        ),
        (
            "country",
            abroad,
            "81.2.69.142",
            "GET /",
            vec![],
            Some(Refusal::Country),
        ),
        (
            "allow list",
            with(&|route| route.ip_allowlist = vec!["198.51.100.0/24".into()]),
            CLIENT,
            "GET /",
            vec![],
            Some(Refusal::IpList),
        ),
        (
            "deny list",
            with(&|route| route.ip_denylist = vec!["192.0.2.0/24".into()]),
            CLIENT,
            "GET /",
            vec![],
            Some(Refusal::IpList),
        ),
        (
            "rate limit",
            with(&|route| {
                route.rate_limit = Some(RateLimit {
                    capacity: 0,
                    refill_per_sec: 0,
                    scope: RateLimitScope::PerIp,
                });
            }),
            CLIENT,
            "GET /",
            vec![],
            Some(Refusal::RateLimit),
        ),
        (
            "WAF",
            with(&|route| {
                route.waf_enabled = true;
                route.waf_mode = WafMode::Blocking;
            }),
            CLIENT,
            attack,
            vec![],
            Some(Refusal::Waf),
        ),
        (
            "AI crawler",
            with(&|route| route.ai_bot_policy = Some(AiBotPolicy::Deny)),
            CLIENT,
            "GET /",
            crawler.to_vec(),
            Some(Refusal::AiCrawler),
        ),
        (
            "configured status",
            with(&|route| route.return_status = Some(410)),
            CLIENT,
            "GET /",
            vec![],
            None,
        ),
    ] {
        let (mut session, _wire) = session(client, request, &headers).await;
        let mut ctx = proxy.new_ctx();
        let answered = proxy.request_filter(&mut session, &mut ctx).await;
        assert!(answered.expect("the filter runs"), "{name}");
        assert!(ctx.block_reason.is_some() || ctx.waf_blocked, "{name}");
        assert_eq!(ctx.refusal, expected, "{name}");
        let counted = ctx.observation(403, Duration::from_millis(1), 0, None);
        // A ban and the blocklist refuse before a route is looked up.
        let route = (!["ban", "blocklist"].contains(&name)).then_some("r1");
        assert_eq!(counted.route_id, route, "{name}");
        assert!(!counted.served, "{name}");
    }
}

/// `upstream_peer`, which sets `route_id`, runs for neither a cache hit
/// nor a redirect: the history still counts both on their route, and
/// times the first alone.
#[tokio::test]
async fn the_history_counts_a_request_on_its_route_without_a_backend() {
    let mut redirected = route();
    redirected.redirect_to = Some("https://example.com".into());
    for (route, answered, cache_hit, served) in [
        (route(), false, Some(true), true),
        (redirected, true, None, false),
    ] {
        let proxy = proxy(vec![route]);
        let (mut session, _wire) = session(CLIENT, "GET /", &[]).await;
        let mut ctx = proxy.new_ctx();
        let done = proxy.request_filter(&mut session, &mut ctx).await;
        assert_eq!(done.expect("the filter runs"), answered);
        ctx.cache_hit = cache_hit;
        assert_eq!(ctx.route_id, None);
        let counted = ctx.observation(200, Duration::from_millis(1), 0, None);
        assert_eq!((counted.route_id, counted.served), (Some("r1"), served));
    }
}
