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

//! What one client can do to the cached responses of the others: read
//! them past a route's controls, replace them, purge them.

use super::tests::make_route;
use super::*;
use lorica_api::logs::LogBuffer;
use lorica_bench::passive_sla::SlaCollector;
use lorica_cache::key::CacheHashKey as _;
use lorica_config::models::{HeaderMatchType, HeaderRule, Route, TrafficSplit};
use lorica_core::protocols::l4::stream::Stream as L4Stream;
use lorica_core::protocols::{GetSocketDigest as _, SocketDigest};
use std::os::fd::AsRawFd as _;
use tokio::io::AsyncWriteExt as _;

fn proxy(trusted_proxies: &[&str]) -> LoricaProxy {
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
    LoricaProxy::new(
        Arc::new(ArcSwap::from_pointee(config)),
        Arc::new(LogBuffer::new(8)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(SlaCollector::new()),
    )
}

/// `method path` with `headers`, read on a connection from loopback. The
/// client's end is returned so that the connection stays open.
async fn session(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (Session, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test setup: bind");
    let addr = listener.local_addr().expect("test setup: address");
    let mut client = tokio::net::TcpStream::connect(addr)
        .await
        .expect("test setup: connect");
    let (accepted, _) = listener.accept().await.expect("test setup: accept");
    let mut request = format!("{method} {path} HTTP/1.1\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    client
        .write_all(request.as_bytes())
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
    (session, client)
}

fn cached_route(id: &str) -> Arc<Route> {
    let mut route = make_route(id, "app.example.com", "/", true);
    route.cache_enabled = true;
    Arc::new(route)
}

/// The context `request_filter` leaves for a request `route` takes.
fn selected(proxy: &LoricaProxy, session: &Session, route: Arc<Route>) -> RequestCtx {
    let mut ctx = proxy.new_ctx();
    ctx.request_host = request_host(session.req_header())
        .expect("test setup: a valid host")
        .into_owned();
    ctx.route_snapshot = Some(route);
    ctx
}

const HOST: (&str, &str) = ("Host", "app.example.com");

#[tokio::test]
async fn what_selects_another_response_selects_another_cache_entry() {
    let proxy = proxy(&[]);
    let (plain, _client) = session("GET", "/page", &[HOST]).await;
    let key = |session: &Session, change: &dyn Fn(&mut RequestCtx)| {
        let mut ctx = selected(&proxy, session, cached_route("r1"));
        change(&mut ctx);
        proxy
            .cache_key_callback(session, &mut ctx)
            .expect("a key")
            .combined()
    };
    let reference = key(&plain, &|_| {});

    // The same page, however the client spells its host.
    let (respelt, _client) = session("GET", "/page", &[("Host", "APP.example.com")]).await;
    assert_eq!(key(&respelt, &|_| {}), reference);

    let mut others = vec![
        key(&plain, &|ctx| ctx.route_snapshot = Some(cached_route("r2"))),
        key(&plain, &|ctx| ctx.forwarded_proto = Some("https")),
    ];
    // Another group of backends, chosen by a header rule or a split.
    for id in ["beta", "gamma"] {
        others.push(key(&plain, &|ctx| {
            let mut backend = tests::make_backend(id, "192.0.2.10:80");
            backend.id = id.into();
            ctx.matched_backends = Some(vec![backend]);
        }));
    }
    let (longer, _client) = session("GET", "/page?x=1", &[HOST]).await;
    others.push(key(&longer, &|_| {}));
    // The backend receives the port, and may write it in its links.
    let (ported, _client) = session("GET", "/page", &[("Host", "app.example.com:8080")]).await;
    others.push(key(&ported, &|_| {}));
    others.push(reference);
    let count = others.len();
    others.sort();
    others.dedup();
    assert_eq!(others.len(), count, "two of them share an entry");
}

#[tokio::test]
async fn a_request_carrying_an_identity_never_touches_the_cache() {
    let proxy = proxy(&[]);
    for name in ["Cookie", "Authorization", "Proxy-Authorization"] {
        let (mut session, _client) = session("GET", "/", &[HOST, (name, "x")]).await;
        let mut ctx = selected(&proxy, &session, cached_route("r1"));
        proxy.request_cache_filter(&mut session, &mut ctx).unwrap();
        assert!(!session.cache.enabled(), "{name}");
    }
    // Given by the auth service, and sent to the backend with the request.
    let (mut session, _client) = session("GET", "/", &[HOST]).await;
    let mut ctx = selected(&proxy, &session, cached_route("r1"));
    ctx.forward_auth_inject = vec![("Remote-User".to_string(), b"user01".to_vec())].into();
    proxy.request_cache_filter(&mut session, &mut ctx).unwrap();
    assert!(!session.cache.enabled(), "forward auth");
}

#[tokio::test]
async fn a_purge_covers_every_entry_of_its_url() {
    let backend = |id: &str| tests::make_backend(id, "192.0.2.10:80");
    let mut route = (*cached_route("r1")).clone();
    route.header_rules = vec![HeaderRule {
        header_name: "X-Version".into(),
        match_type: HeaderMatchType::Exact,
        value: "beta".into(),
        backend_ids: vec!["b2".into()],
    }];
    route.traffic_splits = vec![TrafficSplit {
        name: "canary".into(),
        weight_percent: 5,
        backend_ids: vec!["b3".into()],
    }];
    let config = ProxyConfig::from_store(
        vec![route],
        vec![backend("b1"), backend("b2"), backend("b3")],
        vec![],
        vec![("r1".into(), "b1".into())],
        ProxyConfigGlobals::default(),
    );
    let entry = Arc::clone(
        config
            .find_route("app.example.com", "/page")
            .expect("a route"),
    );
    let proxy = proxy(&[]);
    let (purge, _client) = session("PURGE", "/page", &[HOST]).await;
    let (get, _client) = session("GET", "/page", &[HOST]).await;
    let mut ctx = selected(&proxy, &purge, Arc::clone(&entry.route));
    ctx.matched_route_entry = Some(entry);
    let purged: Vec<String> = proxy
        .also_purged(&purge, &mut ctx)
        .iter()
        .map(|key| key.combined())
        .collect();
    for scheme in ["http", "https"] {
        for group in [None, Some("b2"), Some("b3")] {
            let mut reader = selected(
                &proxy,
                &get,
                Arc::clone(&ctx.route_snapshot.clone().unwrap()),
            );
            reader.forwarded_proto = Some(scheme);
            reader.matched_backends = group.map(|id| vec![backend(id)]);
            let key = proxy.cache_key_callback(&get, &mut reader).expect("a key");
            assert!(purged.contains(&key.combined()), "{scheme}, {group:?}");
        }
    }
}

#[tokio::test]
async fn a_purge_is_the_peers_own_or_it_is_refused_and_kept_off_the_cache() {
    // Loopback is trusted here: it may purge, but not whoever it forwards.
    let proxy = proxy(&["127.0.0.0/8"]);
    for (headers, allowed) in [
        (vec![HOST], true),
        (vec![HOST, ("X-Forwarded-For", "127.0.0.1")], true),
        (vec![HOST, ("X-Forwarded-For", "203.0.113.7")], false),
        (
            vec![HOST, ("X-Forwarded-For", "127.0.0.1, 203.0.113.7")],
            false,
        ),
        (vec![HOST, ("Forwarded", "for=203.0.113.7")], false),
    ] {
        let (mut session, _client) = session("PURGE", "/", &headers).await;
        let mut ctx = selected(&proxy, &session, cached_route("r1"));
        assert_eq!(proxy.is_purge(&session, &ctx), allowed, "{headers:?}");
        proxy.request_cache_filter(&mut session, &mut ctx).unwrap();
        assert_eq!(session.cache.enabled(), allowed, "{headers:?}");
    }
}

#[tokio::test]
async fn a_backend_filling_the_cache_does_not_see_who_asks() {
    const SENT: &[(&str, &str)] = &[
        HOST,
        ("X-Forwarded-Host", "attacker.example"),
        // Read as the same variable by a CGI-style backend.
        ("X_Forwarded_Host", "attacker.example"),
        ("Forwarded", "host=attacker.example"),
        ("X-Original-URL", "/admin"),
        ("X-Original-Host", "attacker.example"),
        ("X-HTTP-Host-Override", "attacker.example"),
        ("X-Method-Override", "DELETE"),
        ("Front-End-Https", "on"),
        ("X-Url-Scheme", "https"),
    ];
    let mut uncached = make_route("r1", "app.example.com", "/", true);
    uncached.cache_enabled = false;
    for (trusted, route, kept) in [
        (&[][..], cached_route("r1"), false),
        // A trusted proxy's word, and a route that stores nothing.
        (&["127.0.0.0/8"][..], cached_route("r1"), true),
        (&[][..], Arc::new(uncached), true),
    ] {
        let proxy = proxy(trusted);
        let (mut session, _client) = session("GET", "/", SENT).await;
        let stored = route.cache_enabled;
        let mut ctx = selected(&proxy, &session, route);
        ctx.ai_bot_inject = vec![("X-Lorica-Verified-Bot".into(), "GPTBot".into())];
        proxy.request_cache_filter(&mut session, &mut ctx).unwrap();
        let mut upstream = session.req_header().clone();
        proxy
            .upstream_request_filter(&mut session, &mut upstream, &mut ctx)
            .await
            .expect("the filter runs");
        for (name, _) in &SENT[1..] {
            assert_eq!(
                upstream.headers.contains_key(*name),
                kept,
                "{name}, trusted {trusted:?}"
            );
        }
        assert_eq!(
            upstream.headers.contains_key("X-Lorica-Verified-Bot"),
            !stored,
            "a verified crawler, trusted {trusted:?}"
        );
    }
}

#[tokio::test]
async fn a_response_takes_no_more_than_the_whole_cache_where_the_route_sets_no_limit() {
    let proxy = proxy(&[]);
    for (configured, applied) in [
        (0, CACHE_SIZE_LIMIT),
        (4096, 4096),
        (i64::MAX, CACHE_SIZE_LIMIT),
    ] {
        let mut route = (*cached_route("r1")).clone();
        route.cache_max_bytes = configured;
        let (mut session, _client) = session("GET", "/", &[HOST]).await;
        let mut ctx = selected(&proxy, &session, Arc::new(route));
        proxy.request_cache_filter(&mut session, &mut ctx).unwrap();
        assert_eq!(
            session.cache.max_file_size_bytes(),
            Some(applied),
            "{configured}"
        );
    }
}

/// One choice of codings is one entry, however the client writes it, and
/// the backend is told no more than the cache reads.
#[tokio::test]
async fn an_accepted_encoding_counts_for_what_it_accepts() {
    let proxy = proxy(&[]);
    let mut varied = (*cached_route("r1")).clone();
    varied.cache_vary_headers = vec!["Accept-Encoding".into()];
    let varied = Arc::new(varied);
    let now = std::time::SystemTime::now();
    let stored = CacheMeta::new(now, now, 0, 0, ResponseHeader::build(200, None).unwrap());
    let mut variances = Vec::new();
    for (lines, sent) in [
        (&["gzip, br"][..], Some("gzip, br")),
        (
            &["br;q=0.8 , GZIP, x-unknown", "zstd;q=0"],
            Some("gzip, br"),
        ),
        (&["br", "x-gzip"], Some("gzip, br")),
        (&["*, zstd;q=0, deflate;q=0"], Some("gzip, br")),
        (&["deflate"], Some("deflate")),
        (&["identity"], Some("identity")),
        (&["gzip;q=0"], Some("identity")),
        (&[], None),
    ] {
        let mut headers = vec![HOST];
        headers.extend(lines.iter().map(|line| ("Accept-Encoding", *line)));
        let (mut session, _client) = session("GET", "/", &headers).await;
        let mut ctx = selected(&proxy, &session, Arc::clone(&varied));
        proxy.request_cache_filter(&mut session, &mut ctx).unwrap();
        let mut upstream = session.req_header().clone();
        proxy
            .upstream_request_filter(&mut session, &mut upstream, &mut ctx)
            .await
            .expect("the filter runs");
        let told: Vec<_> = upstream.headers.get_all("accept-encoding").iter().collect();
        assert_eq!(told, sent.into_iter().collect::<Vec<_>>(), "{lines:?}");
        let variance = cache_vary_for_request(Some(&varied), &stored, session.req_header());
        variances.push((sent, variance));
    }
    for (sent, variance) in &variances {
        for (other_sent, other) in &variances {
            assert_eq!(
                sent == other_sent,
                variance == other,
                "{sent:?}, {other_sent:?}"
            );
        }
    }
}

#[test]
fn every_line_of_a_varied_header_counts() {
    let now = std::time::SystemTime::now();
    let mut response = ResponseHeader::build(200, None).unwrap();
    response.append_header("Vary", "Accept-Encoding").unwrap();
    response.append_header("Vary", "Origin").unwrap();
    let meta = CacheMeta::new(now, now, 0, 0, response);
    let variance = |headers: &[(&'static str, &str)]| {
        let mut request = lorica_http::RequestHeader::build("GET", b"/", None).unwrap();
        for (name, value) in headers {
            request.append_header(*name, *value).unwrap();
        }
        cache_vary_for_request(None, &meta, &request)
    };
    assert_ne!(
        variance(&[("accept-encoding", "")]),
        variance(&[("accept-encoding", ""), ("accept-encoding", "gzip")]),
        "the second line of the request"
    );
    assert_ne!(
        variance(&[("origin", "https://a.example")]),
        variance(&[("origin", "https://b.example")]),
        "the second line of the response"
    );
}
