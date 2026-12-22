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

//! Phase 4.1 - response body rewriting end-to-end.
//!
//! Drives real HTTP requests through a Pingora `Server` configured
//! with `response_rewrite` rules, against a mock origin that can emit:
//!   - various Content-Types (text/html, application/json, image/png)
//!   - chunked transfer encoding with body split across many chunks
//!   - Content-Encoding: gzip (must be left alone)
//!   - large bodies (overflow path)
//!
//! Asserts: rewritten body matches expectations byte-for-byte, the
//! Content-Length header is dropped (we can't predict rewritten size
//! ahead of time), Content-Encoding=gzip responses are NOT rewritten,
//! and oversize bodies stream through verbatim.

#![cfg(unix)]

mod common;

use common::reserve_port;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Scripted-origin responder: maps the raw request bytes to the raw
/// response bytes the mock should send back.
type ScriptedResponder = Arc<dyn Fn(&str) -> Vec<u8> + Send + Sync>;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use lorica::proxy_wiring::{LoricaProxy, ProxyConfig, ProxyConfigGlobals};
use lorica_config::models::*;
use lorica_core::server::{RunArgs, Server, ShutdownSignal, ShutdownSignalWatch};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ---------------------------------------------------------------------------
// Configurable mock origin.
//
// Spawned with a closure that receives the raw request text and returns
// the raw bytes to send back (headers + body). This lets each test
// script a precise response - including odd framings like chunked
// transfer encoding or Content-Encoding: gzip - without per-test
// scaffolding.
// ---------------------------------------------------------------------------

async fn spawn_scripted_origin(responder: ScriptedResponder) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(p) => p,
                Err(_) => return,
            };
            let responder = Arc::clone(&responder);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 4096];
                loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                            if buf.len() > 64 * 1024 {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let req = String::from_utf8_lossy(&buf);
                let resp_bytes = responder(&req);
                let _ = stream.write_all(&resp_bytes).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

fn static_response(content_type: &str, body: &[u8]) -> Vec<u8> {
    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(body);
    out
}

/// Emit the body in `chunk_size`-sized pieces using HTTP/1.1 chunked
/// transfer encoding. Lets us exercise the cross-chunk rewrite path:
/// if our engine only rewrote one chunk at a time, a pattern straddling
/// a chunk boundary would be missed. Our implementation buffers the
/// whole body (up to max_body_bytes) before running the regex, so
/// straddling patterns are covered - this test pins the behaviour.
fn chunked_response(content_type: &str, body: &[u8], chunk_size: usize) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: {content_type}\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\
         \r\n"
    )
    .into_bytes();
    for piece in body.chunks(chunk_size) {
        out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        out.extend_from_slice(piece);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn gzip_response(content_type: &str, gzipped_body: &[u8]) -> Vec<u8> {
    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: {content_type}\r\n\
         Content-Encoding: gzip\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        gzipped_body.len()
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(gzipped_body);
    out
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct ManualShutdown {
    rx: tokio::sync::watch::Receiver<bool>,
}

#[async_trait]
impl ShutdownSignalWatch for ManualShutdown {
    async fn recv(&self) -> ShutdownSignal {
        let mut rx = self.rx.clone();
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                break;
            }
        }
        ShutdownSignal::FastShutdown
    }
}

async fn wait_for_port(port: u16) {
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("proxy never bound 127.0.0.1:{port}");
}

fn init_crypto_provider_once() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

fn test_route(rewrite: Option<ResponseRewriteConfig>) -> Route {
    Route {
        id: "r-rw".into(),
        hostname: "_".into(),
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
        security_headers: "none".into(),
        connect_timeout_s: 5,
        read_timeout_s: 30,
        send_timeout_s: 30,
        strip_path_prefix: None,
        add_path_prefix: None,
        path_rewrite_pattern: None,
        path_rewrite_replacement: None,
        access_log_enabled: false,
        proxy_headers_remove: Vec::new(),
        response_headers_remove: Vec::new(),
        max_request_body_bytes: None,
        websocket_enabled: false,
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
        response_rewrite: rewrite,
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
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    }
}

fn test_backend(id: &str, addr: SocketAddr) -> Backend {
    Backend {
        id: id.into(),
        address: addr.to_string(),
        name: id.into(),
        group_name: String::new(),
        weight: 1,
        health_status: HealthStatus::Healthy,
        health_check_enabled: false,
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
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    }
}

struct ProxyHarness {
    port: u16,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ProxyHarness {
    async fn start(config: Arc<ArcSwap<ProxyConfig>>) -> Self {
        init_crypto_provider_once();
        let log_buffer = Arc::new(lorica_api::logs::LogBuffer::new(128));
        let active_conns = Arc::new(AtomicU64::new(0));
        let sla = Arc::new(lorica_bench::passive_sla::SlaCollector::new());
        let proxy = LoricaProxy::new(config, log_buffer, active_conns, sla);

        let port = reserve_port();
        let proxy_addr = format!("127.0.0.1:{port}");
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let thread = std::thread::spawn(move || {
            let server_conf = Arc::new(lorica_core::server::configuration::ServerConf {
                upstream_keepalive_pool_size: 0,
                ..Default::default()
            });
            let mut proxy_service = lorica_proxy::http_proxy_service(&server_conf, proxy);
            // HTTP/2 without TLS for the clients that open with it.
            let mut options = lorica_core::apps::HttpServerOptions::default();
            options.h2c = true;
            proxy_service.app_logic_mut().unwrap().server_options = Some(options);
            proxy_service.add_tcp(&proxy_addr);
            let mut server = Server::new(None).unwrap();
            server.add_service(proxy_service);
            server.bootstrap();
            server.run(RunArgs {
                shutdown_signal: Box::new(ManualShutdown { rx: shutdown_rx }),
            });
        });
        wait_for_port(port).await;
        Self {
            port,
            shutdown_tx,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }
}

impl Drop for ProxyHarness {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.thread.take() {
            std::thread::spawn(move || {
                let _ = t.join();
            });
        }
    }
}

fn literal(pattern: &str, replacement: &str) -> ResponseRewriteRule {
    ResponseRewriteRule {
        pattern: pattern.into(),
        replacement: replacement.into(),
        is_regex: false,
        max_replacements: None,
    }
}

fn simple_cfg(rules: Vec<ResponseRewriteRule>) -> ResponseRewriteConfig {
    ResponseRewriteConfig {
        rules,
        max_body_bytes: 1_048_576,
        content_type_prefixes: vec![],
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_literal_html_body_end_to_end() {
    let origin = spawn_scripted_origin(Arc::new(|_req| {
        static_response(
            "text/html; charset=utf-8",
            b"<html><body>backend at http://internal.svc:8080/api</body></html>",
        )
    }))
    .await;

    let route = test_route(Some(simple_cfg(vec![literal(
        "http://internal.svc:8080",
        "https://api.example.com",
    )])));
    let backends = vec![test_backend("b1", origin)];
    let links = vec![("r-rw".into(), "b1".into())];
    let config = ProxyConfig::from_store(
        vec![route],
        backends,
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let harness = ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await;

    let client = lorica_tls::http_client::client_builder(
        lorica_tls::http_client::public().expect("trust roots"),
    )
    .pool_max_idle_per_host(0)
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();
    let resp = client.get(harness.url()).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    // Content-Length must be gone: the rewrite produces a body of
    // different length, so the header would lie.
    assert!(
        resp.headers().get("content-length").is_none(),
        "Content-Length must be stripped for rewritten responses"
    );
    let body = resp.text().await.unwrap();
    assert_eq!(
        body,
        "<html><body>backend at https://api.example.com/api</body></html>"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_across_chunk_boundaries() {
    // Emit "secret-key-123" split across 3 chunks, with the pattern
    // "secret-key-123" straddling at least one chunk boundary. A
    // naive chunk-local rewrite would miss the match; our buffered
    // implementation catches it.
    let origin = spawn_scripted_origin(Arc::new(|_req| {
        chunked_response("text/plain", b"before-secret-key-123-after", 7)
    }))
    .await;
    let route = test_route(Some(simple_cfg(vec![literal(
        "secret-key-123",
        "[redacted]",
    )])));
    let backends = vec![test_backend("b1", origin)];
    let links = vec![("r-rw".into(), "b1".into())];
    let config = ProxyConfig::from_store(
        vec![route],
        backends,
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let harness = ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await;

    let client = lorica_tls::http_client::client_builder(
        lorica_tls::http_client::public().expect("trust roots"),
    )
    .pool_max_idle_per_host(0)
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();
    let resp = client.get(harness.url()).send().await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "before-[redacted]-after");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_skips_non_text_content_type() {
    // Default prefix is "text/" when the list is empty, so a PNG
    // response must NOT be rewritten even if its body happens to
    // contain bytes matching a literal pattern.
    let origin = spawn_scripted_origin(Arc::new(|_req| {
        // Fake PNG: include literal "secret" bytes that would match
        // the rule if the filter wrongly applied.
        static_response("image/png", b"\x89PNG\r\n\x1a\nsecret-bytes-inside")
    }))
    .await;
    let route = test_route(Some(simple_cfg(vec![literal(
        "secret-bytes-inside",
        "[R]",
    )])));
    let backends = vec![test_backend("b1", origin)];
    let links = vec![("r-rw".into(), "b1".into())];
    let config = ProxyConfig::from_store(
        vec![route],
        backends,
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let harness = ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await;

    let client = lorica_tls::http_client::client_builder(
        lorica_tls::http_client::public().expect("trust roots"),
    )
    .pool_max_idle_per_host(0)
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();
    let resp = client.get(harness.url()).send().await.unwrap();
    let body = resp.bytes().await.unwrap();
    assert_eq!(
        body.as_ref(),
        b"\x89PNG\r\n\x1a\nsecret-bytes-inside",
        "non-text responses must pass through unchanged"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_skips_gzip_encoded_responses() {
    // Pretend-gzip body: a fake payload that CONTAINS the literal
    // "v1" sequence. If the engine wrongly rewrote it, the supposedly-
    // compressed bytes would come back altered.
    let payload: Vec<u8> = b"\x1f\x8b\x08-fake-gzip-with-v1-inside".to_vec();
    let payload_cloned = payload.clone();
    let origin = spawn_scripted_origin(Arc::new(move |_req| {
        gzip_response("text/plain", &payload_cloned)
    }))
    .await;
    let route = test_route(Some(simple_cfg(vec![literal("v1", "v2")])));
    let backends = vec![test_backend("b1", origin)];
    let links = vec![("r-rw".into(), "b1".into())];
    let config = ProxyConfig::from_store(
        vec![route],
        backends,
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let harness = ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await;

    // Tell reqwest not to decompress so we observe exactly what the
    // proxy emits on the wire.
    let client = lorica_tls::http_client::client_builder(
        lorica_tls::http_client::public().expect("trust roots"),
    )
    .pool_max_idle_per_host(0)
    .timeout(Duration::from_secs(5))
    .no_gzip()
    .no_brotli()
    .no_deflate()
    .build()
    .unwrap();
    let resp = client.get(harness.url()).send().await.unwrap();
    let body = resp.bytes().await.unwrap();
    assert_eq!(
        body.as_ref(),
        payload.as_slice(),
        "gzip-encoded responses must NOT be rewritten (would corrupt the compressed stream)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_regex_with_capture_groups_end_to_end() {
    let origin = spawn_scripted_origin(Arc::new(|_req| {
        static_response("text/plain", b"user=alice email=alice@example.com")
    }))
    .await;
    // Redact everything after `email=` up to the next whitespace.
    let route = test_route(Some(simple_cfg(vec![ResponseRewriteRule {
        pattern: r"email=(\S+)".into(),
        replacement: "email=[redacted:$1]".into(),
        is_regex: true,
        max_replacements: None,
    }])));
    let backends = vec![test_backend("b1", origin)];
    let links = vec![("r-rw".into(), "b1".into())];
    let config = ProxyConfig::from_store(
        vec![route],
        backends,
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let harness = ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await;

    let client = lorica_tls::http_client::client_builder(
        lorica_tls::http_client::public().expect("trust roots"),
    )
    .pool_max_idle_per_host(0)
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();
    let resp = client.get(harness.url()).send().await.unwrap();
    assert_eq!(
        resp.text().await.unwrap(),
        "user=alice email=[redacted:alice@example.com]"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_oversize_body_streams_unchanged() {
    // max_body_bytes = 128 so a 512-byte payload blows the cap. The
    // engine falls back to streaming the original body through the
    // client. Better to pass through than emit a half-rewritten body.
    let payload = vec![b'a'; 512];
    let payload_cloned = payload.clone();
    let origin = spawn_scripted_origin(Arc::new(move |_req| {
        // Use chunked so the engine exercises the multi-chunk path.
        chunked_response("text/plain", &payload_cloned, 64)
    }))
    .await;
    let mut cfg = simple_cfg(vec![literal("aa", "XX")]);
    cfg.max_body_bytes = 128;
    let route = test_route(Some(cfg));
    let backends = vec![test_backend("b1", origin)];
    let links = vec![("r-rw".into(), "b1".into())];
    let config = ProxyConfig::from_store(
        vec![route],
        backends,
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let harness = ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await;

    let client = lorica_tls::http_client::client_builder(
        lorica_tls::http_client::public().expect("trust roots"),
    )
    .pool_max_idle_per_host(0)
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();
    let resp = client.get(harness.url()).send().await.unwrap();
    let body = resp.bytes().await.unwrap();
    assert_eq!(
        body.as_ref(),
        payload.as_slice(),
        "oversize body must pass through verbatim (no partial rewrite)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_disabled_route_passes_body_through() {
    let origin = spawn_scripted_origin(Arc::new(|_req| {
        static_response("text/html", b"nothing-to-see")
    }))
    .await;
    let route = test_route(None);
    let backends = vec![test_backend("b1", origin)];
    let links = vec![("r-rw".into(), "b1".into())];
    let config = ProxyConfig::from_store(
        vec![route],
        backends,
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let harness = ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await;

    let client = lorica_tls::http_client::client_builder(
        lorica_tls::http_client::public().expect("trust roots"),
    )
    .pool_max_idle_per_host(0)
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();
    let resp = client.get(harness.url()).send().await.unwrap();
    // Content-Length MUST still be present when rewrite is off -
    // proves we only drop it on the rewrite path.
    assert!(resp.headers().get("content-length").is_some());
    assert_eq!(resp.text().await.unwrap(), "nothing-to-see");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_skipped_for_head_requests_preserves_content_length() {
    // HEAD responses MUST report the same Content-Length a GET would
    // produce (RFC 7231 §4.3.2). If we stripped Content-Length on
    // HEAD just because the route has a rewrite config, clients
    // sizing range requests off HEAD responses would break.
    let origin = spawn_scripted_origin(Arc::new(|req| {
        let method = req
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .next()
            .unwrap_or("GET");
        if method == "HEAD" {
            // HEAD: headers only, no body (origin server-side we
            // send empty body + matching Content-Length).
            "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/html\r\n\
                 Content-Length: 42\r\n\
                 Connection: close\r\n\
                 \r\n"
                .to_string()
                .into_bytes()
        } else {
            static_response("text/html", b"<html>backend response body</html>")
        }
    }))
    .await;
    let route = test_route(Some(simple_cfg(vec![literal("backend", "frontend")])));
    let backends = vec![test_backend("b1", origin)];
    let links = vec![("r-rw".into(), "b1".into())];
    let config = ProxyConfig::from_store(
        vec![route],
        backends,
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let harness = ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await;

    let client = lorica_tls::http_client::client_builder(
        lorica_tls::http_client::public().expect("trust roots"),
    )
    .pool_max_idle_per_host(0)
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();
    let resp = client.head(harness.url()).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some("42"),
        "HEAD response must preserve Content-Length even on rewrite-enabled routes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_is_disabled_when_cache_enabled_on_same_route() {
    // v1 contract: response_rewrite and cache_enabled are mutually
    // exclusive per route (the cache captures raw upstream bytes and
    // re-streams them through response_body_filter, which would
    // either double-rewrite or collide with our Content-Length
    // stripping). The engine logs a warning and disables rewrite
    // for that response - rather than silently emitting corrupt
    // output. This test pins that escape hatch.
    let origin = spawn_scripted_origin(Arc::new(|_req| {
        static_response("text/html", b"<html>backend response body</html>")
    }))
    .await;
    let mut route = test_route(Some(simple_cfg(vec![literal("backend", "frontend")])));
    route.cache_enabled = true;
    route.cache_ttl_s = 60;
    let backends = vec![test_backend("b1", origin)];
    let links = vec![("r-rw".into(), "b1".into())];
    let config = ProxyConfig::from_store(
        vec![route],
        backends,
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let harness = ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await;

    let client = lorica_tls::http_client::client_builder(
        lorica_tls::http_client::public().expect("trust roots"),
    )
    .pool_max_idle_per_host(0)
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();
    let resp = client.get(harness.url()).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    // Rewrite is suppressed: the original "backend" substring must
    // still appear in the client-visible body. If a future version
    // wires cache + rewrite together this test will fail - that's
    // the signal to remove the warning and update the contract.
    assert_eq!(
        body, "<html>backend response body</html>",
        "cache_enabled must suppress response_rewrite in v1"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_multiple_rules_compose_in_declaration_order() {
    let origin = spawn_scripted_origin(Arc::new(|_req| {
        static_response("text/plain", b"one fish, two fish, red fish, blue fish")
    }))
    .await;
    let route = test_route(Some(simple_cfg(vec![
        literal("fish", "bird"),
        // Second rule operates on the output of the first.
        literal("red bird", "crow"),
    ])));
    let backends = vec![test_backend("b1", origin)];
    let links = vec![("r-rw".into(), "b1".into())];
    let config = ProxyConfig::from_store(
        vec![route],
        backends,
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let harness = ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await;

    let client = lorica_tls::http_client::client_builder(
        lorica_tls::http_client::public().expect("trust roots"),
    )
    .pool_max_idle_per_host(0)
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();
    let resp = client.get(harness.url()).send().await.unwrap();
    assert_eq!(
        resp.text().await.unwrap(),
        "one bird, two bird, crow, blue bird"
    );
}

// ---------------------------------------------------------------------------
// Stream-by-design content-types must bypass the buffer (v1.5.5 fix).
// ---------------------------------------------------------------------------

/// Stream-emitting origin: writes SSE-shaped HTTP/1.1 chunked frames
/// with a configurable inter-chunk delay so the client side can observe
/// real-time delivery. Pre-fix, response_rewrite buffered the body until
/// `end_of_stream` and the client saw nothing until the connection
/// closed; post-fix, chunks are forwarded as the upstream emits them.
async fn spawn_streaming_origin(
    content_type: &'static str,
    chunks: Vec<Vec<u8>>,
    between: Duration,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(p) => p,
                Err(_) => return,
            };
            let chunks = chunks.clone();
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::with_capacity(4096);
                let mut tmp = [0u8; 4096];
                loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                            if buf.len() > 64 * 1024 {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let header = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: {content_type}\r\n\
                     Cache-Control: no-cache\r\n\
                     Transfer-Encoding: chunked\r\n\
                     Connection: close\r\n\
                     \r\n"
                );
                if stream.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                let n = chunks.len();
                for (i, c) in chunks.into_iter().enumerate() {
                    let line = format!("{:x}\r\n", c.len());
                    if stream.write_all(line.as_bytes()).await.is_err() {
                        return;
                    }
                    if stream.write_all(&c).await.is_err() {
                        return;
                    }
                    if stream.write_all(b"\r\n").await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    if i + 1 < n {
                        tokio::time::sleep(between).await;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_does_not_buffer_sse_event_stream() {
    // v1.5.5 regression pin. With response_rewrite enabled on the
    // route, an SSE upstream (text/event-stream) emitting chunks with
    // an inter-chunk delay must deliver each chunk to the client in
    // near-real time. Pre-fix, `should_rewrite_response` matched
    // `text/event-stream` against the default `text/` prefix and
    // suppressed every chunk in `response_body_filter` until
    // `end_of_stream` - which on a long-poll never arrives, leaving
    // the client starved.
    let between = Duration::from_millis(300);
    let origin = spawn_streaming_origin(
        "text/event-stream",
        vec![
            b"event: ping\ndata: 1\n\n".to_vec(),
            b"event: ping\ndata: 2\n\n".to_vec(),
            b"event: ping\ndata: 3\n\n".to_vec(),
        ],
        between,
    )
    .await;

    // The literal pattern is irrelevant - it must not match the SSE
    // payload, but its mere presence proves the route has rewrite
    // configured (the surface that triggered the bug).
    let route = test_route(Some(simple_cfg(vec![literal("never-matches", "X")])));
    let backends = vec![test_backend("b1", origin)];
    let links = vec![("r-rw".into(), "b1".into())];
    let config = ProxyConfig::from_store(
        vec![route],
        backends,
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let harness = ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await;

    let client = lorica_tls::http_client::client_builder(
        lorica_tls::http_client::public().expect("trust roots"),
    )
    .pool_max_idle_per_host(0)
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();
    let start = std::time::Instant::now();
    let mut resp = client.get(harness.url()).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("text/event-stream"),
        "Content-Type must be preserved end-to-end, got {ct:?}"
    );

    // Read the first chunk and record arrival time. Pre-fix this
    // would block until upstream closes (~600ms after first emit);
    // post-fix it arrives within tens of ms.
    let first = resp
        .chunk()
        .await
        .unwrap()
        .expect("first SSE chunk must arrive");
    let first_arrival = start.elapsed();
    assert!(
        first_arrival < between,
        "first SSE chunk arrived after {first_arrival:?}, expected < {between:?} (proxy is buffering)"
    );

    // Drain remaining chunks and confirm body byte-for-byte preservation.
    let mut all: Vec<u8> = first.to_vec();
    while let Some(c) = resp.chunk().await.unwrap() {
        all.extend_from_slice(&c);
    }
    let body = String::from_utf8(all).unwrap();
    assert!(
        body.contains("data: 1") && body.contains("data: 2") && body.contains("data: 3"),
        "SSE body must contain all three events, got {body:?}"
    );
}

// ---------------------------------------------------------------------------
// Route compression beside the rewrite (backlog #98).
// ---------------------------------------------------------------------------

/// A compression context set to decompress gzip, the proxy's own, so the
/// tests need no decoder of their own.
fn gzip_decoder() -> lorica_core::protocols::http::compression::ResponseCompressionCtx {
    let mut ctx =
        lorica_core::protocols::http::compression::ResponseCompressionCtx::new(0, true, false);
    ctx.request_filter(&lorica_http::RequestHeader::build("GET", b"/", None).unwrap());
    let mut resp = lorica_http::ResponseHeader::build(200, None).unwrap();
    resp.insert_header("content-encoding", "gzip").unwrap();
    ctx.response_header_filter(&mut resp, false);
    ctx
}

/// `encoded`, a whole gzip body, decoded.
fn gunzip(encoded: &[u8]) -> Vec<u8> {
    gzip_decoder()
        .response_body_filter(Some(&bytes::Bytes::copy_from_slice(encoded)), true)
        .expect("a gzip body")
        .to_vec()
}

/// What `encoded`, the start of a gzip body cut where the encoder
/// sync-flushed, decodes to so far.
///
/// The gzip decoder of `lorica-core` hands over what one write decoded
/// only on its next write, or at the end, so the prefix alone decodes to
/// nothing. The empty stored block a sync flush ends with is written
/// after it to push that out: at a flush boundary it is a valid
/// continuation that adds no output. A prefix cut anywhere else may
/// decode to an error or to garbage, which is why a caller compares the
/// result with what it expects rather than looking for any byte.
fn gunzip_prefix(encoded: &[u8]) -> Vec<u8> {
    const EMPTY_STORED_BLOCK: [u8; 5] = [0x00, 0x00, 0x00, 0xff, 0xff];
    if encoded.is_empty() {
        return Vec::new();
    }
    let mut decoder = gzip_decoder();
    let mut decoded = Vec::new();
    for input in [encoded, &EMPTY_STORED_BLOCK[..]] {
        match decoder.response_body_filter(Some(&bytes::Bytes::copy_from_slice(input)), false) {
            Some(out) => decoded.extend_from_slice(&out),
            None => return Vec::new(),
        }
    }
    decoded
}

fn compressing(mut route: Route) -> Route {
    route.compression_enabled = true;
    route.compression_encodings = vec![CompressionEncoding::Gzip];
    route
}

async fn harness_for(route: Route, origin: SocketAddr) -> ProxyHarness {
    let config = ProxyConfig::from_store(
        vec![route],
        vec![test_backend("b1", origin)],
        vec![],
        vec![("r-rw".into(), "b1".into())],
        ProxyConfigGlobals::default(),
    );
    ProxyHarness::start(Arc::new(ArcSwap::from_pointee(config))).await
}

fn plain_client() -> reqwest::Client {
    lorica_tls::http_client::client_builder(lorica_tls::http_client::public().expect("trust roots"))
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

fn content_encoding(resp: &reqwest::Response) -> Option<&str> {
    resp.headers()
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewritten_body_is_compressed_after_the_rewrite() {
    let origin = spawn_scripted_origin(Arc::new(|_req| {
        static_response(
            "text/html; charset=utf-8",
            b"<html><body>backend at http://internal.svc:8080/api, again http://internal.svc:8080/</body></html>",
        )
    }))
    .await;
    let route = compressing(test_route(Some(simple_cfg(vec![literal(
        "http://internal.svc:8080",
        "https://api.example.com",
    )]))));
    let harness = harness_for(route, origin).await;

    let resp = plain_client()
        .get(harness.url())
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(content_encoding(&resp), Some("gzip"));
    assert!(resp
        .headers()
        .get("vary")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));
    assert!(resp.headers().get("content-length").is_none());
    let body = resp.bytes().await.unwrap();
    assert_eq!(
        String::from_utf8(gunzip(&body)).unwrap(),
        "<html><body>backend at https://api.example.com/api, again https://api.example.com/</body></html>"
    );
}

/// The rewrite changes the length, and the client is told where the body
/// ends: by chunks, or by the end of the connection for one that knows no
/// chunks. An origin that answers in HTTP/1.0 changes nothing to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewritten_body_is_delimited_for_the_client_that_asked() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let origin = spawn_scripted_origin(Arc::new(|_req| {
        let response = static_response("text/html", b"<p>old</p>");
        let head = String::from_utf8(response).unwrap();
        head.replacen("HTTP/1.1", "HTTP/1.0", 1).into_bytes()
    }))
    .await;
    let route = test_route(Some(simple_cfg(vec![literal("old", "renewed")])));
    let harness = harness_for(route, origin).await;

    for (version, chunked) in [("HTTP/1.1", true), ("HTTP/1.0", false)] {
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", harness.port))
            .await
            .unwrap();
        let host = format!("127.0.0.1:{}", harness.port);
        client
            .write_all(format!("GET / {version}\r\nHost: {host}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut answer = Vec::new();
        let mut part = [0u8; 4096];
        while !answer.ends_with(if chunked {
            b"0\r\n\r\n"
        } else {
            b"</p>" as &[u8]
        }) {
            let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut part))
                .await
                .unwrap_or_else(|_| panic!("{version}: {:?}", String::from_utf8_lossy(&answer)))
                .unwrap();
            assert_ne!(read, 0, "{version}: {:?}", String::from_utf8_lossy(&answer));
            answer.extend_from_slice(&part[..read]);
        }
        let answer = String::from_utf8(answer).unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        let head = head.to_ascii_lowercase();
        assert_eq!(
            head.contains("transfer-encoding: chunked"),
            chunked,
            "{head}"
        );
        assert!(!head.contains("content-length"), "{head}");
        assert!(body.contains("<p>renewed</p>"), "{body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewritten_body_for_a_client_without_accept_encoding_stays_plain() {
    let origin = spawn_scripted_origin(Arc::new(|_req| {
        static_response(
            "text/html",
            b"<p>see http://internal.svc:8080 for the details</p>",
        )
    }))
    .await;
    let route = compressing(test_route(Some(simple_cfg(vec![literal(
        "http://internal.svc:8080",
        "https://api.example.com",
    )]))));
    let harness = harness_for(route, origin).await;

    let resp = plain_client().get(harness.url()).send().await.unwrap();
    assert_eq!(content_encoding(&resp), None);
    assert_eq!(
        resp.text().await.unwrap(),
        "<p>see https://api.example.com for the details</p>"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_the_rewrite_does_not_target_is_compressed_as_usual() {
    const JSON: &[u8] = br#"{"backend":"http://internal.svc:8080","items":[1,2,3,4,5,6,7,8,9]}"#;
    let origin =
        spawn_scripted_origin(Arc::new(|_req| static_response("application/json", JSON))).await;
    // The rewrite targets text/ only, so the JSON is compressed before
    // it, and left as the backend wrote it.
    let route = compressing(test_route(Some(simple_cfg(vec![literal(
        "http://internal.svc:8080",
        "https://api.example.com",
    )]))));
    let harness = harness_for(route, origin).await;

    let resp = plain_client()
        .get(harness.url())
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(content_encoding(&resp), Some("gzip"));
    let body = resp.bytes().await.unwrap();
    assert_eq!(gunzip(&body), JSON.to_vec());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_compressed_body_without_content_length_reaches_the_client_chunk_by_chunk() {
    // A long poll or a log tail: JSON lines, chunked, with a pause. The
    // first line must reach the client decodable before the second is
    // sent, where an encoder holding its block would deliver nothing
    // until the end.
    const FIRST_LINE: &[u8] = b"{\"line\":1,\"text\":\"the first line of the tail\"}\n";
    let between = Duration::from_millis(400);
    let origin = spawn_streaming_origin(
        "application/json",
        vec![
            FIRST_LINE.to_vec(),
            b"{\"line\":2,\"text\":\"the second line of the tail\"}\n".to_vec(),
        ],
        between,
    )
    .await;
    let harness = harness_for(compressing(test_route(None)), origin).await;

    let start = std::time::Instant::now();
    let mut resp = plain_client()
        .get(harness.url())
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(content_encoding(&resp), Some("gzip"));
    let mut received = Vec::new();
    while gunzip_prefix(&received) != FIRST_LINE {
        let chunk = resp
            .chunk()
            .await
            .unwrap()
            .expect("the first line arrives before the body ends");
        received.extend_from_slice(&chunk);
    }
    let first_line_after = start.elapsed();
    assert!(
        first_line_after < between,
        "the first line arrived after {first_line_after:?}: the encoder held it"
    );
    while let Some(chunk) = resp.chunk().await.unwrap() {
        received.extend_from_slice(&chunk);
    }
    let body = String::from_utf8(gunzip(&received)).unwrap();
    assert!(
        body.contains("\"line\":1") && body.contains("\"line\":2"),
        "{body}"
    );
}

/// `client`'s gzip-accepting GET of `path` on `harness`.
async fn get_gzip(harness: &ProxyHarness, path: &str) -> reqwest::Response {
    plain_client()
        .get(format!("{}{path}", harness.url()))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_the_cache_takes_on_a_rewriting_route_is_compressed() {
    const PAGE: &[u8] =
        b"<html><body>backend at http://internal.svc:8080/api, again http://internal.svc:8080/</body></html>";
    let hits = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&hits);
    let origin = spawn_scripted_origin(Arc::new(move |_req| {
        counted.fetch_add(1, Ordering::SeqCst);
        static_response("text/html", PAGE)
    }))
    .await;
    let mut route = compressing(test_route(Some(simple_cfg(vec![literal(
        "http://internal.svc:8080",
        "https://api.example.com",
    )]))));
    route.cache_enabled = true;
    let harness = harness_for(route, origin).await;

    // The cache wins over the rewrite, so the page goes out as the
    // backend wrote it, compressed on the miss and on the hit alike.
    for request in ["miss", "hit"] {
        let resp = get_gzip(&harness, "cached").await;
        assert_eq!(content_encoding(&resp), Some("gzip"), "{request}");
        let body = resp.bytes().await.unwrap();
        assert_eq!(gunzip(&body), PAGE.to_vec(), "{request}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1, "the second came from cache");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_the_cache_refuses_on_a_rewriting_route_is_rewritten_then_compressed() {
    // The two ways the cache refuses a response on its header: the
    // backend forbids storing it, or it declares more than the route
    // caches. Compressing either before the rewrite would lose the
    // rewrite.
    const PAGE: &str = "<p>see http://internal.svc:8080 for the details, all of them</p>";
    let origin = spawn_scripted_origin(Arc::new(|req| {
        let plain = static_response("text/html", PAGE.as_bytes());
        if req.starts_with("GET /private ") {
            let head = b"HTTP/1.1 200 OK\r\n";
            let mut out = head.to_vec();
            out.extend_from_slice(b"Cache-Control: no-store\r\n");
            out.extend_from_slice(&plain[head.len()..]);
            out
        } else {
            plain
        }
    }))
    .await;
    let mut route = compressing(test_route(Some(simple_cfg(vec![literal(
        "http://internal.svc:8080",
        "https://api.example.com",
    )]))));
    route.cache_enabled = true;
    let mut capped = route.clone();
    capped.cache_max_bytes = PAGE.len() as i64 - 1;

    for (route, path) in [(route, "private"), (capped, "large")] {
        let harness = harness_for(route, origin).await;
        // Twice: the second request meets the cache's memory of the
        // first refusal, and is bypassed.
        for _ in 0..2 {
            let resp = get_gzip(&harness, path).await;
            assert_eq!(content_encoding(&resp), Some("gzip"), "{path}");
            let body = resp.bytes().await.unwrap();
            assert_eq!(
                String::from_utf8(gunzip(&body)).unwrap(),
                "<p>see https://api.example.com for the details, all of them</p>",
                "{path}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_larger_than_the_cache_takes_is_delivered_whole_when_compressed() {
    // Text that gzip cannot bring under the cap: the cache must refuse
    // it on the length the backend declared, not in the middle of the
    // transfer, which cuts the client off.
    const CAP: usize = 4_096;
    let mut state: u32 = 0x9E37_79B9;
    let page: Vec<u8> = (0..CAP * 32)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            b'!' + (state % 90) as u8
        })
        .collect();
    let served = page.clone();
    let origin =
        spawn_scripted_origin(Arc::new(move |_req| static_response("text/plain", &served))).await;
    let mut route = compressing(test_route(None));
    route.cache_enabled = true;
    route.cache_max_bytes = CAP as i64;
    let harness = harness_for(route, origin).await;

    for request in 1..=2 {
        let resp = get_gzip(&harness, "oversize").await;
        assert_eq!(resp.status(), 200);
        assert_eq!(content_encoding(&resp), Some("gzip"), "request {request}");
        let body = resp
            .bytes()
            .await
            .unwrap_or_else(|e| panic!("request {request} was cut off: {e}"));
        assert!(gunzip(&body) == page, "request {request}: another body");
    }
}

/// A route that caches responses up to `cap` bytes and does nothing else
/// to them.
fn caching_up_to(cap: usize) -> Route {
    let mut route = test_route(None);
    route.cache_enabled = true;
    route.cache_max_bytes = cap as i64;
    route
}

/// An origin that answers every request with `body` in chunks, `between`
/// apart, without declaring its length. Counts the requests it gets.
async fn spawn_counted_chunked_origin(
    chunks: Vec<Vec<u8>>,
    between: Duration,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let chunks = chunks.clone();
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let header = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                              ETag: \"v1\"\r\nTransfer-Encoding: chunked\r\n\
                              Connection: close\r\n\r\n";
                if stream.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                for chunk in chunks {
                    let mut framed = format!("{:x}\r\n", chunk.len()).into_bytes();
                    framed.extend_from_slice(&chunk);
                    framed.extend_from_slice(b"\r\n");
                    if stream.write_all(&framed).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(between).await;
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, requests)
}

/// `count` chunks of `size` bytes, each filled with its own index.
fn numbered_chunks(count: u8, size: usize) -> Vec<Vec<u8>> {
    (0..count).map(|i| vec![i; size]).collect()
}

fn cache_status(resp: &reqwest::Response) -> Option<&str> {
    resp.headers()
        .get("x-cache-status")
        .map(|v| v.to_str().unwrap())
}

async fn body_of(resp: reqwest::Response) -> Vec<u8> {
    assert_eq!(resp.status(), 200);
    resp.bytes()
        .await
        .unwrap_or_else(|e| panic!("the response was cut off: {e}"))
        .to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_of_undeclared_length_over_the_cap_is_delivered_whole_and_not_stored() {
    let chunks = numbered_chunks(32, 4_096);
    let whole = chunks.concat();
    let (origin, requests) = spawn_counted_chunked_origin(chunks, Duration::ZERO).await;
    let harness = harness_for(caching_up_to(4_096), origin).await;
    let url = harness.url() + "over-undeclared";

    for request in 1..=3 {
        let resp = plain_client().get(&url).send().await.unwrap();
        assert_ne!(cache_status(&resp), Some("HIT"), "request {request}");
        assert!(body_of(resp).await == whole, "request {request}");
        assert_eq!(requests.load(Ordering::SeqCst), request);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_of_undeclared_length_under_the_cap_is_stored() {
    let chunks = numbered_chunks(8, 1_000);
    let whole = chunks.concat();
    let (origin, requests) = spawn_counted_chunked_origin(chunks, Duration::ZERO).await;
    // The cap is the exact length: the bound is inclusive.
    let harness = harness_for(caching_up_to(whole.len()), origin).await;
    let url = harness.url() + "under-undeclared";

    for (request, status) in [(1, "MISS"), (2, "HIT"), (3, "HIT")] {
        let resp = plain_client().get(&url).send().await.unwrap();
        assert_eq!(cache_status(&resp), Some(status), "request {request}");
        assert!(body_of(resp).await == whole, "request {request}");
    }
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_that_meet_a_response_of_undeclared_length_all_get_it_whole() {
    // Under the cap the others wait and share the one fetch; over it they
    // are sent to the origin, since nothing will be stored.
    for (path, cap, fetches) in [("shared", 1 << 20, 1), ("unshared", 4_096, 4)] {
        let chunks = numbered_chunks(8, 2_048);
        let whole = chunks.concat();
        let (origin, requests) =
            spawn_counted_chunked_origin(chunks, Duration::from_millis(50)).await;
        let harness = harness_for(caching_up_to(cap), origin).await;
        let url = format!("{}{path}", harness.url());

        let mut clients = Vec::new();
        for _ in 0..4 {
            let url = url.clone();
            clients.push(tokio::spawn(async move {
                body_of(plain_client().get(&url).send().await.unwrap()).await
            }));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for (client, task) in clients.into_iter().enumerate() {
            assert!(task.await.unwrap() == whole, "{path}: client {client}");
        }
        assert_eq!(requests.load(Ordering::SeqCst), fetches, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_request_that_takes_no_body_is_answered_when_the_length_is_undeclared() {
    let chunks = numbered_chunks(8, 1_000);
    let whole = chunks.concat();
    let (origin, _) = spawn_counted_chunked_origin(chunks, Duration::ZERO).await;
    let harness = harness_for(caching_up_to(1 << 20), origin).await;

    let head_url = harness.url() + "undeclared-head";
    let resp = plain_client().head(&head_url).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.bytes().await.unwrap().is_empty());
    let resp = plain_client().get(&head_url).send().await.unwrap();
    assert!(body_of(resp).await == whole);

    let conditional_url = harness.url() + "undeclared-conditional";
    let resp = plain_client()
        .get(&conditional_url)
        .header("If-None-Match", "\"v1\"")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 304);
    assert!(resp.bytes().await.unwrap().is_empty());
    let resp = plain_client().get(&conditional_url).send().await.unwrap();
    assert!(body_of(resp).await == whole);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_waiting_for_a_slow_copy_are_all_released_together() {
    // Still being sent when the wait ends: whoever takes over as the
    // writer must not make the others wait for it in turn.
    let chunks = numbered_chunks(30, 100);
    let (origin, _) = spawn_counted_chunked_origin(chunks, Duration::from_secs(1)).await;
    let harness = harness_for(caching_up_to(1 << 20), origin).await;
    let url = harness.url() + "slow-copy";

    let started = std::time::Instant::now();
    let mut clients = Vec::new();
    for _ in 0..4 {
        let url = url.clone();
        clients.push(tokio::spawn(async move {
            let client = lorica_tls::http_client::client_builder(
                lorica_tls::http_client::public().expect("trust roots"),
            )
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap();
            let resp = client.get(&url).send().await.unwrap();
            assert_eq!(resp.status(), 200);
            // Kept: a writer that leaves releases the others.
            (started.elapsed(), resp)
        }));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut answered = Vec::new();
    for client in clients {
        answered.push(client.await.unwrap());
    }
    for (client, (after, _)) in answered.iter().enumerate() {
        assert!(
            *after < Duration::from_secs(14),
            "client {client}: {after:?}"
        );
    }
}

/// Status and body of `method path` over HTTP/2, as a client that enforces
/// the protocol reads them.
async fn answer_over_h2(
    harness: &ProxyHarness,
    method: &str,
    path: &str,
    if_none_match: Option<&str>,
) -> (u16, Vec<u8>) {
    let mut peer = lorica_core::upstreams::peer::HttpPeer::new(
        ("127.0.0.1", harness.port),
        false,
        String::new(),
    )
    .unwrap();
    peer.options.set_http_version(2, 2);
    let connector = lorica_core::connectors::http::Connector::new(None);
    let (mut session, _) = connector.get_http_session(&peer).await.unwrap();
    let mut request =
        lorica_http::RequestHeader::build(method, format!("/{path}").as_bytes(), None).unwrap();
    // The authority the HTTP/1.1 client sends: the cache keys on it.
    request
        .insert_header("host", format!("127.0.0.1:{}", harness.port))
        .unwrap();
    if let Some(etag) = if_none_match {
        request.insert_header("if-none-match", etag).unwrap();
    }
    session
        .write_request_header(Box::new(request))
        .await
        .unwrap();
    session.finish_request_body().await.unwrap();
    session.read_response_header().await.unwrap();
    let status = session.response_header().unwrap().status.as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = session
        .read_response_body()
        .await
        .unwrap_or_else(|e| panic!("{method} {path}: {e}"))
    {
        body.extend_from_slice(&chunk);
    }
    (status, body)
}

async fn answer_over_h1(
    harness: &ProxyHarness,
    method: &str,
    path: &str,
    if_none_match: Option<&str>,
) -> (u16, Vec<u8>) {
    let mut request =
        plain_client().request(method.parse().unwrap(), format!("{}{path}", harness.url()));
    if let Some(etag) = if_none_match {
        request = request.header("If-None-Match", etag);
    }
    let resp = request.send().await.unwrap();
    (resp.status().as_u16(), resp.bytes().await.unwrap().to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_request_that_takes_no_body_gets_none_and_fills_the_cache() {
    for (method, etag, status) in [("HEAD", None, 200), ("GET", Some("\"v1\""), 304)] {
        for h2 in [false, true] {
            let case = format!("{method}-{status}-h2-{h2}");
            let chunks = numbered_chunks(8, 1_000);
            let whole = chunks.concat();
            let (origin, requests) =
                spawn_counted_chunked_origin(chunks, Duration::from_millis(20)).await;
            let harness = harness_for(caching_up_to(1 << 20), origin).await;

            let answer = if h2 {
                answer_over_h2(&harness, method, &case, etag).await
            } else {
                answer_over_h1(&harness, method, &case, etag).await
            };
            assert_eq!(answer, (status, Vec::new()), "{case}");

            let resp = plain_client()
                .get(harness.url() + &case)
                .send()
                .await
                .unwrap();
            assert_eq!(cache_status(&resp), Some("HIT"), "{case}");
            assert!(body_of(resp).await == whole, "{case}");
            assert_eq!(requests.load(Ordering::SeqCst), 1, "{case}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_request_that_takes_no_body_is_answered_when_the_body_is_over_the_cap() {
    for between in [Duration::ZERO, Duration::from_millis(20)] {
        for h2 in [false, true] {
            let chunks = numbered_chunks(8, 1_000);
            let whole = chunks.concat();
            let (origin, _) = spawn_counted_chunked_origin(chunks, between).await;
            let harness = harness_for(caching_up_to(500), origin).await;
            let answer = if h2 {
                answer_over_h2(&harness, "HEAD", "capped", None).await
            } else {
                answer_over_h1(&harness, "HEAD", "capped", None).await
            };
            assert_eq!(answer, (200, Vec::new()), "h2 {h2}, {between:?}");
            let resp = plain_client()
                .get(harness.url() + "capped")
                .send()
                .await
                .unwrap();
            assert!(body_of(resp).await == whole, "h2 {h2}, {between:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_url_the_cache_refused_once_is_compressed_when_it_becomes_cacheable() {
    const PAGE: &str = "<p>see http://internal.svc:8080 for the details, all of them</p>";
    let answered = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&answered);
    let origin = spawn_scripted_origin(Arc::new(move |_req| {
        let page = static_response("text/html", PAGE.as_bytes());
        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
            let ok = b"HTTP/1.1 200 OK";
            let mut refused = b"HTTP/1.1 503 Service Unavailable".to_vec();
            refused.extend_from_slice(&page[ok.len()..]);
            refused
        } else {
            page
        }
    }))
    .await;
    let mut route = compressing(test_route(Some(simple_cfg(vec![literal(
        "http://internal.svc:8080",
        "https://api.example.com",
    )]))));
    route.cache_enabled = true;
    let harness = harness_for(route, origin).await;

    assert_eq!(get_gzip(&harness, "back").await.status(), 503);
    // The first good answer still finds the URL bypassed, so it is
    // rewritten; the cache takes the next one, and wins over the rewrite.
    let rewritten = PAGE.replace("http://internal.svc:8080", "https://api.example.com");
    for (request, expected) in [(2, rewritten.as_str()), (3, PAGE), (4, PAGE)] {
        let resp = get_gzip(&harness, "back").await;
        assert_eq!(content_encoding(&resp), Some("gzip"), "request {request}");
        let body = gunzip(&resp.bytes().await.unwrap());
        assert_eq!(
            String::from_utf8(body).unwrap(),
            expected,
            "request {request}"
        );
    }
    assert_eq!(
        answered.load(Ordering::SeqCst),
        3,
        "the last came from cache"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_url_over_the_cap_stays_bypassed_though_compressed_it_would_fit() {
    // The cache asks for the whole body when it means to store it, so the
    // client's Range reaches the backend only on a bypassed request.
    let ranged = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&ranged);
    let origin = spawn_scripted_origin(Arc::new(move |req| {
        if req.to_ascii_lowercase().contains("\r\nrange:") {
            counter.fetch_add(1, Ordering::SeqCst);
        }
        static_response("text/plain", &[b'a'; 4_000])
    }))
    .await;
    let mut route = compressing(caching_up_to(1_000));
    route.cache_enabled = true;
    let harness = harness_for(route, origin).await;

    for request in 0..4 {
        let resp = plain_client()
            .get(harness.url() + "flip")
            .header("Accept-Encoding", "gzip")
            .header("Range", "bytes=0-9")
            .send()
            .await
            .unwrap();
        assert_eq!(content_encoding(&resp), Some("gzip"), "request {request}");
        resp.bytes().await.unwrap();
        assert_eq!(ranged.load(Ordering::SeqCst), request, "request {request}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_range_of_a_response_never_stored_is_honoured_whatever_its_size() {
    let origin = spawn_scripted_origin(Arc::new(|_req| {
        let page = static_response("text/plain", &[b'a'; 4_000]);
        let ok = b"HTTP/1.1 200 OK\r\n";
        let mut out = ok.to_vec();
        out.extend_from_slice(b"Cache-Control: no-store\r\n");
        out.extend_from_slice(&page[ok.len()..]);
        out
    }))
    .await;
    let harness = harness_for(compressing(caching_up_to(1_000)), origin).await;
    let resp = plain_client()
        .get(harness.url() + "ranged")
        .header("Range", "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 206);
    assert_eq!(resp.bytes().await.unwrap().len(), 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_over_h2_gets_no_body_when_the_cache_refuses_the_response() {
    // The backend was asked for the body, for a cache that then does not
    // want it: too large, or not to be stored.
    let origin = spawn_scripted_origin(Arc::new(|req| {
        let page = static_response("text/plain", &[b'a'; 4_000]);
        if !req.contains("/private ") {
            return page;
        }
        let ok = b"HTTP/1.1 200 OK\r\n";
        let mut out = ok.to_vec();
        out.extend_from_slice(b"Cache-Control: no-store\r\n");
        out.extend_from_slice(&page[ok.len()..]);
        out
    }))
    .await;
    let harness = harness_for(caching_up_to(1_000), origin).await;
    for path in ["large", "private"] {
        let answer = answer_over_h2(&harness, "HEAD", path, None).await;
        assert_eq!(answer, (200, Vec::new()), "{path}");
    }
}
