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

//! True HTTP end-to-end for the redirects Lorica builds from a request
//! target the client chose.
//!
//! A target such as `//evil.example/login` or `/\evil.example/login` is
//! a path to the request parser, so it selects a route like any other
//! path. A browser reads the same text, put first in a `Location` or a
//! meta refresh, as a scheme-relative URL to `evil.example`. Every
//! redirect Lorica builds from the request path must therefore keep the
//! client on a host Lorica chose: the bot challenge's return address
//! collapses the leading slashes, and the HTTPS and `redirect_hostname`
//! redirects put a configured or requested host in front of the path.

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

/// An origin answering 200 to anything; none of these requests should
/// reach it, but a route needs a backend.
async fn spawn_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => return,
            };
            tokio::spawn(async move {
                let mut chunk = [0u8; 4096];
                let _ = stream.read(&mut chunk).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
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

/// Send `target` to `host` as a browser would, on a fresh connection,
/// and return the whole response.
async fn exchange(port: u16, host: &str, target: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("the proxy answered in time")
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

/// The value of the response's `Location`, if any.
fn location(response: &str) -> Option<&str> {
    response.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("location").then(|| value.trim())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_path_never_redirects_the_client_to_another_host() {
    init_crypto_provider_once();
    lorica_challenge::secret::install([7u8; lorica_challenge::secret::SECRET_LEN]);
    let origin = spawn_backend().await;

    let mut bot_route = route("r-bot", "shop.example.com");
    bot_route.bot_protection = Some(BotProtectionConfig {
        mode: BotProtectionMode::Cookie,
        cookie_ttl_s: 3_600,
        pow_difficulty: 14,
        captcha_alphabet: "abcdefghjkmnpqrstuvwxyz23456789".into(),
        bypass: BotBypassRules::default(),
        only_country: None,
    });
    let mut https_route = route("r-https", "secure.example.com");
    https_route.force_https = true;
    let mut moved_route = route("r-moved", "old.example.com");
    moved_route.redirect_hostname = Some("new.example.com".into());

    let routes = vec![bot_route, https_route, moved_route];
    let links = routes
        .iter()
        .map(|r| (r.id.clone(), "b-origin".to_string()))
        .collect();
    let config = ProxyConfig::from_store(
        routes,
        vec![backend("b-origin", origin)],
        vec![],
        links,
        ProxyConfigGlobals::default(),
    );
    let config = Arc::new(ArcSwap::from_pointee(config));
    let log_buffer = Arc::new(lorica_api::logs::LogBuffer::new(128));
    let active_conns = Arc::new(AtomicU64::new(0));
    let sla = Arc::new(lorica_bench::passive_sla::SlaCollector::new());
    let proxy = LoricaProxy::new(config, log_buffer, active_conns, sla);

    let proxy_port = reserve_port();
    let proxy_addr = format!("127.0.0.1:{proxy_port}");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server_thread = std::thread::spawn(move || {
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
    wait_for_port(proxy_port).await;

    for target in ["//evil.example/login", "/\\evil.example/login"] {
        // The bot challenge's page sends the browser back to where it
        // came from: a path on this host, whatever the target spelled.
        let response = exchange(proxy_port, "shop.example.com", target).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{target}: {response}");
        assert!(
            response.contains("url=/evil.example/login\"")
                && response.contains("href=\"/evil.example/login\""),
            "{target}: the challenge must return to a path on this host: {response}"
        );
        assert!(
            !response.contains("//evil.example") && !response.contains("\\evil.example"),
            "{target}: no scheme-relative return address: {response}"
        );

        // The HTTPS and hostname redirects put a host in front of the
        // path, so the path cannot become one.
        let response = exchange(proxy_port, "secure.example.com", target).await;
        let expected = format!("https://secure.example.com{target}");
        assert_eq!(location(&response), Some(expected.as_str()), "{response}");
        let response = exchange(proxy_port, "old.example.com", target).await;
        let expected = format!("https://new.example.com{target}");
        assert_eq!(location(&response), Some(expected.as_str()), "{response}");
    }

    shutdown_tx.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = server_thread.join();
}
