// Copyright 2024 Cloudflare, Inc.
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

#![warn(clippy::all)]
#![allow(clippy::new_without_default)]
#![allow(clippy::type_complexity)]
#![allow(clippy::match_wild_err_arm)]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::upper_case_acronyms)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! # Lorica
//!
//! A modern, secure, dashboard-first reverse proxy built in Rust.
//! Forked from Cloudflare's Pingora.
//!
//! # Features
//! - HTTP/1.x and HTTP/2
//! - TLS termination with rustls (no OpenSSL)
//! - Zero downtime upgrade
//!
//! # Usage
//! This crate provides low level service and protocol implementation and abstraction.
//!
//! If looking to build a (reverse) proxy, see [`lorica-proxy`](https://docs.rs/lorica-proxy) crate.

pub mod ai_bot;
pub mod alerts;
pub mod blocklist_share;
pub mod bot;
pub mod bot_rdns;
pub mod byte_budget;
pub mod capture;
pub mod connection_filter;
pub mod geoip;
pub mod mtls;
pub mod otel;
pub mod proxy_wiring;
pub mod reload;
pub mod stream_alerts;
pub mod stream_engine;
pub mod stream_log;
pub mod stream_report;
pub mod stream_transfer;

pub use lorica_core::*;

/// The `User-Agent` of every outbound HTTP request the `lorica` binary
/// makes, and of its HTTP health checks: `Lorica/` and the product's
/// major and minor version, so a proxy or a firewall in front of the
/// node can tell its traffic apart (issue #74). Installed by `main`
/// through [`lorica_tls::http_client::set_user_agent`], which every
/// client built from `lorica_tls::http_client` then sends; a mirrored or
/// forward-auth request keeps the client's own when it carried one.
///
/// No patch number (RFC 9110 section 10.1.5 asks a user agent not to
/// send needlessly fine-grained detail): security fixes ship in patch
/// releases, so the patch number would tell every feed and every
/// server the node talks to which advisories it has not applied.
pub const OUTBOUND_USER_AGENT: &str = concat!(
    "Lorica/",
    env!("CARGO_PKG_VERSION_MAJOR"),
    ".",
    env!("CARGO_PKG_VERSION_MINOR")
);

/// HTTP header objects that preserve http header cases
pub mod http {
    pub use lorica_http::*;
}

#[cfg(feature = "lb")]
#[cfg_attr(docsrs, doc(cfg(feature = "lb")))]
/// Load balancing recipes
pub mod lb {
    pub use lorica_lb::*;
}

#[cfg(feature = "proxy")]
#[cfg_attr(docsrs, doc(cfg(feature = "proxy")))]
/// Proxying recipes
pub mod proxy {
    pub use lorica_proxy::*;
}

#[cfg(feature = "time")]
#[cfg_attr(docsrs, doc(cfg(feature = "time")))]
/// Timeouts and other useful time utilities
pub mod time {
    pub use lorica_timeout::*;
}

/// A useful set of types for getting started
pub mod prelude {
    pub use lorica_core::prelude::*;
    pub use lorica_http::prelude::*;
    // Unconditional on purpose, and the reason it must stay that way is
    // the bug this line replaced: the prelude also carried a second,
    // `time`-gated re-export of the same crate, so `--all-features`
    // glob-imported `lorica_timeout` twice into one module and refused
    // to build. Re-gating this one behind `time` would narrow the
    // prelude every default build already relies on.
    pub use lorica_timeout::*;

    #[cfg(feature = "lb")]
    #[cfg_attr(docsrs, doc(cfg(feature = "lb")))]
    pub use lorica_lb::prelude::*;

    #[cfg(feature = "proxy")]
    #[cfg_attr(docsrs, doc(cfg(feature = "proxy")))]
    pub use lorica_proxy::prelude::*;
}

#[cfg(test)]
mod outbound_user_agent_tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A client built from the shared builder, once the binary installed
    /// the product's name, sends it with the major and minor version this
    /// build carries, and not the patch number.
    #[tokio::test]
    async fn an_outbound_request_names_the_product_and_its_version() {
        lorica_tls::http_client::set_user_agent(super::OUTBOUND_USER_AGENT);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut head = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = socket.read(&mut buffer).await.expect("read");
                assert!(read > 0, "the request ended before its head");
                head.extend_from_slice(&buffer[..read]);
            }
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("answer");
            String::from_utf8(head).expect("an ASCII head")
        });
        let client = lorica_tls::http_client::client_builder(lorica_tls::http_client::unverified())
            .build()
            .expect("client");
        client
            .get(format!("http://{address}/"))
            .send()
            .await
            .expect("request");
        let head = server.await.expect("server");
        let expected = format!(
            "user-agent: Lorica/{}.{}",
            env!("CARGO_PKG_VERSION_MAJOR"),
            env!("CARGO_PKG_VERSION_MINOR")
        );
        assert!(
            head.lines()
                .any(|line| line.eq_ignore_ascii_case(&expected)),
            "{head}"
        );
        assert!(
            env!("CARGO_PKG_VERSION").starts_with(&expected["user-agent: Lorica/".len()..]),
            "the value is the product version, cut after the minor"
        );
        assert!(
            !head.contains(env!("CARGO_PKG_VERSION")),
            "the patch number stays home: {head}"
        );
    }
}
