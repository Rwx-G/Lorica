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

//! True HTTP end-to-end for header values that hold UTF-8.
//!
//! `http` 1.6 refuses any character outside visible ASCII in a header
//! value built from a string. The API has always accepted UTF-8 in a
//! route's `proxy_headers` and `response_headers`, and the request
//! parser keeps a UTF-8 request target, which redirects copy into their
//! `Location`. Drives a real `LoricaProxy` over raw TCP, so the bytes on
//! the wire are what is asserted: a configured value reaches the backend
//! and the client as its UTF-8 bytes, and a redirect carries its target
//! percent-encoded rather than failing.
//!
//! The WAF reads what a client sends the same way: a byte outside
//! visible ASCII in a header, in one `cookie` field of several, in a
//! `Content-Type` parameter or in a body does not take the request out
//! of the scan while the byte and the payload beside it go upstream.

#![cfg(unix)]

mod common;

use common::reserve_port;

use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use lorica::proxy_wiring::{LoricaProxy, ProxyConfig, ProxyConfigGlobals};
use lorica_config::models::*;
use lorica_core::server::{RunArgs, Server, ShutdownSignal, ShutdownSignalWatch};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// An origin that answers every request with the request head it read
/// as its body, so the test sees the bytes the proxy sent upstream.
async fn spawn_echo_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => return,
            };
            tokio::spawn(async move {
                let head = read_head(&mut stream).await;
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/octet-stream\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\
                     \r\n",
                    head.len()
                )
                .into_bytes();
                resp.extend_from_slice(&head);
                let _ = stream.write_all(&resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 64 * 1024 {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
        }
    }
    head
}

fn route(id: &str, hostname: &str) -> Route {
    Route {
        id: id.into(),
        hostname: hostname.into(),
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
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    }
}

fn backend(id: &str, addr: SocketAddr) -> Backend {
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
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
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

/// A `LoricaProxy` serving `routes`, every one linked to `origin`.
struct Proxy {
    port: u16,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    thread: std::thread::JoinHandle<()>,
}

impl Proxy {
    async fn start(routes: Vec<Route>, origin: SocketAddr) -> Self {
        init_crypto_provider_once();
        let links = routes
            .iter()
            .map(|r| (r.id.clone(), "b-echo".to_string()))
            .collect();
        let config = ProxyConfig::from_store(
            routes,
            vec![backend("b-echo", origin)],
            vec![],
            links,
            ProxyConfigGlobals::default(),
        );
        let config = Arc::new(ArcSwap::from_pointee(config));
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
            proxy_service.add_tcp(&proxy_addr);
            let mut server = Server::new(None).expect("pingora Server::new failed");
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
            thread,
        }
    }

    async fn stop(self) {
        self.shutdown_tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = self.thread.join();
    }
}

/// Send `target` to `host` through the proxy on a fresh connection and
/// return the whole response, head and body, as it came off the wire.
async fn exchange(port: u16, host: &str, target: &str) -> Vec<u8> {
    let request = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    exchange_raw(port, request.as_bytes()).await
}

/// Send `request` as it is on a fresh connection and return the whole
/// response.
async fn exchange_raw(port: u16, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("the proxy answered in time")
        .unwrap();
    response
}

/// Whether `haystack` holds the field line `name: value`, the name
/// compared without case and the value byte for byte.
fn has_field_line(haystack: &[u8], name: &str, value: &[u8]) -> bool {
    let mut line = format!("\r\n{}: ", name.to_ascii_lowercase()).into_bytes();
    line.extend_from_slice(value);
    line.extend_from_slice(b"\r\n");
    let lowered_names: Vec<u8> = haystack
        .split(|&b| b == b'\n')
        .flat_map(|field| {
            let colon = field.iter().position(|&b| b == b':').unwrap_or(0);
            let mut out = field[..colon].to_ascii_lowercase();
            out.extend_from_slice(&field[colon..]);
            out.push(b'\n');
            out
        })
        .collect();
    lowered_names.windows(line.len()).any(|w| w == line)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn header_values_outside_ascii_reach_the_wire_end_to_end() {
    let origin = spawn_echo_backend().await;

    let mut headers_route = route("r-headers", "headers.example.com");
    headers_route
        .proxy_headers
        .insert("X-Owner".into(), "Zoë".into());
    headers_route
        .response_headers
        .insert("X-Site".into(), "Café".into());
    let mut https_route = route("r-https", "secure.example.com");
    https_route.force_https = true;
    let mut moved_route = route("r-moved", "moved.example.com");
    moved_route.redirect_to = Some("https://exämple.com/über".into());

    let proxy = Proxy::start(vec![headers_route, https_route, moved_route], origin).await;
    let proxy_port = proxy.port;

    // A configured value goes upstream, and back to the client, as the
    // UTF-8 bytes it was saved with.
    let response = exchange(proxy_port, "headers.example.com", "/").await;
    assert!(
        response.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert!(
        has_field_line(&response, "X-Owner", "Zoë".as_bytes()),
        "the backend saw no `X-Owner: Zoë`: {}",
        String::from_utf8_lossy(&response)
    );
    assert!(
        has_field_line(&response, "X-Site", "Café".as_bytes()),
        "the client got no `X-Site: Café`: {}",
        String::from_utf8_lossy(&response)
    );

    // A request target in UTF-8 is redirected to HTTPS with the target
    // percent-encoded.
    let response = exchange(proxy_port, "secure.example.com", "/café?q=é").await;
    assert!(
        response.starts_with(b"HTTP/1.1 301"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert!(
        has_field_line(
            &response,
            "Location",
            b"https://secure.example.com/caf%C3%A9?q=%C3%A9"
        ),
        "{}",
        String::from_utf8_lossy(&response)
    );

    // A `redirect_to` in UTF-8, the request path appended to it, goes
    // out percent-encoded as a whole.
    let response = exchange(proxy_port, "moved.example.com", "/naïve").await;
    assert!(
        response.starts_with(b"HTTP/1.1 301"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert!(
        has_field_line(
            &response,
            "Location",
            b"https://ex%C3%A4mple.com/%C3%BCber/na%C3%AFve"
        ),
        "{}",
        String::from_utf8_lossy(&response)
    );

    proxy.stop().await;
}

/// A payload the built-in SQL injection rules block.
const SQLI: &[u8] = b"1' UNION SELECT password FROM users--";

/// A request to the WAF route: `fields` are extra header lines,
/// written as given, and `body` goes with a `Content-Length`.
fn waf_request(fields: &[&[u8]], body: &[u8]) -> Vec<u8> {
    let method: &[u8] = if body.is_empty() { b"GET" } else { b"POST" };
    let mut request = method.to_vec();
    request
        .extend_from_slice(b" /search HTTP/1.1\r\nHost: waf.example.com\r\nConnection: close\r\n");
    for field in fields {
        request.extend_from_slice(field);
        request.extend_from_slice(b"\r\n");
    }
    if !body.is_empty() {
        request.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(body);
    request
}

/// `prefix`, then `payload`, then the byte 0xE9, which is neither
/// visible ASCII nor UTF-8 on its own.
fn with_stray_byte(prefix: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = prefix.to_vec();
    out.extend_from_slice(payload);
    out.push(0xE9);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_byte_outside_ascii_does_not_take_a_payload_out_of_the_waf_scan() {
    let origin = spawn_echo_backend().await;
    let mut waf_route = route("r-waf", "waf.example.com");
    waf_route.waf_enabled = true;
    waf_route.waf_mode = WafMode::Blocking;
    let proxy = Proxy::start(vec![waf_route], origin).await;

    let form: &[u8] = b"Content-Type: application/x-www-form-urlencoded";
    let cases: [(&str, Vec<u8>); 4] = [
        (
            "a header",
            waf_request(&[&with_stray_byte(b"X-Api-Filter: ", SQLI)], b""),
        ),
        (
            "the second of two cookie fields",
            waf_request(
                &[
                    b"Cookie: theme=dark",
                    &with_stray_byte(b"Cookie: id=", SQLI),
                ],
                b"",
            ),
        ),
        (
            "a form body",
            waf_request(&[form], &with_stray_byte(b"q=", SQLI)),
        ),
        (
            "a body whose Content-Type carries the byte",
            waf_request(
                &[&with_stray_byte(
                    b"Content-Type: application/x-www-form-urlencoded; x=",
                    b"",
                )],
                &[&b"q="[..], SQLI].concat(),
            ),
        ),
    ];
    let mut let_through = Vec::new();
    for (place, request) in cases {
        let response = exchange_raw(proxy.port, &request).await;
        if !response.starts_with(b"HTTP/1.1 403") {
            let status = String::from_utf8_lossy(&response[..response.len().min(12)]).into_owned();
            let_through.push(format!("{place} ({status})"));
        }
    }
    assert!(
        let_through.is_empty(),
        "a payload went past the WAF in: {}",
        let_through.join(", ")
    );

    // The byte alone is no reason to refuse anything.
    let clean = waf_request(
        &[
            &with_stray_byte(b"X-Display-Name: Ren", b""),
            b"Cookie: theme=dark",
            &with_stray_byte(b"Cookie: name=Ren", b""),
            form,
        ],
        &with_stray_byte(b"q=Ren", b""),
    );
    let response = exchange_raw(proxy.port, &clean).await;
    assert!(
        response.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&response)
    );

    proxy.stop().await;
}
