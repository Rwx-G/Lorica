// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! The request headers Lorica writes or removes on the way to a backend,
//! applied alike to the request the backend gets and to its mirror
//! copies.

use std::collections::HashSet;

use lorica_config::models::Route;
use lorica_http::RequestHeader;
use lorica_proxy::Session;

use super::forward_auth::InjectedHeaders;
use super::helpers::{extract_host, merged_cookie_field, upstream_forwarded_for};
use super::{request_scheme, RequestCtx};

/// Names Lorica sets on every request it forwards.
const ALWAYS_SET: [&str; 4] = ["X-Real-IP", "X-Forwarded-For", "X-Forwarded-Proto", "Host"];

/// Names only Lorica may set: a client's copy never goes upstream.
const VERIFIED_BOT_NAMES: [&str; 2] = ["X-Lorica-Verified-Bot", "X-Lorica-Bot-Verification"];

/// What Lorica writes over a client's headers on one request.
pub(crate) struct OwnedHeaders<'a> {
    route: &'a Route,
    real_ip: String,
    forwarded_for: Vec<u8>,
    scheme: &'static str,
    host: String,
    cookies: Option<Vec<u8>>,
    forward_auth_inject: &'a InjectedHeaders,
    verified_bot: &'a [(String, String)],
}

impl<'a> OwnedHeaders<'a> {
    /// The headers of the request `session` carries on `route`, from
    /// what the earlier stages settled in `ctx`. `verified_bot` is what
    /// to tell the receiver of a verified crawler.
    pub(crate) fn of(
        session: &Session,
        ctx: &'a RequestCtx,
        route: &'a Route,
        verified_bot: &'a [(String, String)],
    ) -> OwnedHeaders<'a> {
        let req = session.req_header();
        let peer_ip = session
            .as_downstream()
            .client_addr()
            .and_then(|addr| addr.as_inet())
            .map(|addr| addr.ip().to_string())
            .unwrap_or_default();
        OwnedHeaders {
            route,
            // The client Lorica resolved, the one its own controls and
            // logs use, where X-Forwarded-For extends the chain with
            // the hop Lorica saw.
            real_ip: ctx.client_ip.as_deref().unwrap_or(&peer_ip).to_string(),
            forwarded_for: upstream_forwarded_for(req, &peer_ip),
            scheme: request_scheme(session, ctx),
            host: extract_host(req).to_string(),
            cookies: merged_cookie_field(req),
            forward_auth_inject: &ctx.forward_auth_inject,
            verified_bot,
        }
    }

    /// Write them over `request`, whose headers are the client's.
    pub(crate) fn apply(&self, request: &mut RequestHeader) {
        self.drop_underscore_twins(request);

        // Merge HTTP/2 split Cookie headers into a single HTTP/1.1 Cookie header.
        // HTTP/1.1 backends (especially PHP/Apache) may only read the first one.
        if let Some(cookies) = &self.cookies {
            let _ = request.remove_header("cookie");
            let _ = request.insert_header("Cookie", cookies.as_slice());
        }

        let _ = request.insert_header("X-Real-IP", &self.real_ip);
        let _ = request.insert_header("X-Forwarded-For", self.forwarded_for.as_slice());
        let _ = request.insert_header("X-Forwarded-Proto", self.scheme);
        let _ = request.insert_header("Host", &self.host);

        // A header the route copies from the auth service's answer is
        // the auth service's to set, never the client's: drop every
        // client-sent copy before anything is injected. An answer that
        // leaves one out (a bypass policy, a user with no groups) used
        // to let the client's `Remote-User: admin` through as is. Done
        // on every request of the route, whether the verdict came from
        // the auth service, the local cache or the supervisor's, and
        // ahead of the route's own `proxy_headers`, which stay the
        // operator's to set.
        for name in self.copied_from_the_auth_service() {
            request.remove_header(name);
        }

        // As bytes: the API accepts UTF-8 in a configured value, and
        // `http`'s string conversions refuse anything outside visible
        // ASCII since 1.6, which would drop the header here.
        for (name, value) in &self.route.proxy_headers {
            let _ = request.insert_header(name.clone(), value.as_bytes());
        }
        for name in &self.route.proxy_headers_remove {
            request.remove_header(name.as_str());
        }

        // Forward-auth response headers: applied AFTER proxy_headers so
        // auth-derived values like Remote-User take precedence over any
        // static proxy_headers with the same name (an operator would be
        // surprised if their basic `X-User: static` overrode the
        // authenticated user's identity).
        // As bytes, which `from_bytes` checks again on the way in: a
        // value it refuses is skipped rather than failing the request.
        for (name, value) in self.forward_auth_inject.iter() {
            let _ = request.insert_header(name.clone(), value.as_slice());
        }

        // Story 8.2 AC #11 trust-laundering defense. Strip any
        // client-supplied values for the Lorica-namespaced verified-bot
        // headers BEFORE injecting our own, on EVERY upstream request.
        // A non-bot request stages nothing, so without this
        // unconditional removal a client could forge
        // `X-Lorica-Verified-Bot: GPTBot` and have it forwarded to the
        // backend (which trusts the header).
        for name in VERIFIED_BOT_NAMES {
            request.remove_header(name);
        }
        // As bytes: a custom crawler's name may hold UTF-8, which
        // `http`'s string conversions refuse since 1.6.
        for (name, value) in self.verified_bot {
            let _ = request.insert_header(name.clone(), value.as_bytes());
        }
    }

    fn copied_from_the_auth_service(&self) -> impl Iterator<Item = &str> {
        self.route
            .forward_auth
            .iter()
            .flat_map(|forward_auth| &forward_auth.response_headers)
            .map(|name| name.trim())
            .filter(|name| !name.is_empty())
    }

    /// Remove each client header that reads like one of these once its
    /// `_` are read as `-`: `X_Real_IP` beside `X-Real-IP`. A CGI, WSGI
    /// or FastCGI backend maps both to `HTTP_X_REAL_IP`, so the client's
    /// copy could be the one it reads. Any other name with a `_` is the
    /// application's own and goes through.
    fn drop_underscore_twins(&self, request: &mut RequestHeader) {
        if !request
            .headers
            .keys()
            .any(|name| name.as_str().contains('_'))
        {
            return;
        }
        let owned: HashSet<String> = ALWAYS_SET
            .into_iter()
            .chain(VERIFIED_BOT_NAMES)
            .chain(self.copied_from_the_auth_service())
            .chain(self.route.proxy_headers.keys().map(String::as_str))
            .chain(self.route.proxy_headers_remove.iter().map(String::as_str))
            .map(|name| dashed(name).to_ascii_lowercase())
            .collect();
        let twins: Vec<http::HeaderName> = request
            .headers
            .keys()
            .filter(|name| name.as_str().contains('_') && owned.contains(&dashed(name.as_str())))
            .cloned()
            .collect();
        for name in twins {
            request.remove_header(&name);
        }
    }
}

/// `name` as a backend that turns header names into variables reads it,
/// `_` and `-` alike.
pub(crate) fn dashed(name: &str) -> String {
    name.replace('_', "-")
}
