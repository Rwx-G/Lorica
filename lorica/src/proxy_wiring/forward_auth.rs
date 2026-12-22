// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Forward-auth sub-request engine + per-process verdict cache
//! (audit M-8 step 3).
//!
//! Moved verbatim from `proxy_wiring.rs`; no logic change. The module
//! owns:
//!   - the shared reqwest client (`FORWARD_AUTH_CLIENT`) with its
//!     connect-timeout + pool settings
//!   - the per-process Allow-only verdict cache
//!     (`FORWARD_AUTH_VERDICT_CACHE` + `FORWARD_AUTH_VERDICT_ORDER`)
//!     with its bounded-FIFO eviction policy
//!   - `run_forward_auth_on_both_paths` / `run_forward_auth_keyed` (the
//!     hot path)
//!   - `build_forward_auth_headers`
//!   - `ForwardAuthOutcome` (pub(crate) outcome enum)

use std::sync::Arc;
use std::time::Duration;

use lorica_config::route_selection::normalised_request_path;
use once_cell::sync::Lazy;

use super::helpers::{extract_host, merged_cookie_field};
use super::VerdictCacheEngine;

/// The headers an allow copies from the auth service's answer onto the
/// upstream request, as names and the bytes the service sent. Shared,
/// not copied: a cached verdict hands the same list to every request it
/// answers.
pub(crate) type InjectedHeaders = Arc<[(String, Vec<u8>)]>;

/// Built once per process, at startup ([`prepare_client`]) rather than
/// on the first protected request. A platform trust store that does not
/// load is logged once there, and every forward-auth request then fails
/// closed with that reason instead of panicking on the request path.
static FORWARD_AUTH_CLIENT: Lazy<Result<reqwest::Client, String>> = Lazy::new(|| {
    let client: Result<reqwest::Client, String> = lorica_tls::http_client::public()
        .map_err(|e| format!("forward-auth client trust roots: {e}"))
        .and_then(|tls| {
            lorica_tls::http_client::client_builder(tls)
                .redirect(reqwest::redirect::Policy::none())
                .pool_max_idle_per_host(32)
                // Default connect timeout; per-request total timeout is set on each call.
                .connect_timeout(Duration::from_secs(5))
                .build()
                .map_err(|e| format!("forward-auth client: {e}"))
        });
    if let Err(reason) = &client {
        tracing::error!(%reason, "forward auth unavailable: every protected request fails closed");
    }
    client
});

/// Build the forward-auth client now, so a trust store that does not
/// load is reported when the process starts.
pub(crate) fn prepare_client() {
    Lazy::force(&FORWARD_AUTH_CLIENT);
}

/// Per-route verdict cache for forward-auth. ONLY caches `Allow`
/// outcomes, keyed on what the sub-request sent ([`verdict_identity`]),
/// and only for a request carrying a session cookie. `Deny` and
/// `FailClosed` are never cached - re-evaluating them is cheap and
/// lets session revocation take effect immediately.
///
/// The cache is in-process (per worker). A ban-list-style cross-
/// worker cache would be a significant complexity increase for
/// bounded upside: auth services already cache session lookups
/// internally, so we're only saving the sub-request round-trip for
/// requests that the *same* worker sees in succession.
///
/// Opt-in via `ForwardAuthConfig.verdict_cache_ttl_ms > 0`, capped at
/// 60s by the API validator. Default is 0 (off) - strict zero-trust.
///
/// Eviction: bounded FIFO via a sibling VecDeque that records
/// insertion order. On cap overflow we pop_front the oldest key and
/// remove it from the map. This keeps insert cost O(1) even under a
/// cookie-flood attack where an attacker spins up new session IDs
/// faster than legitimate users - without the FIFO, `iter().take()`-
/// style eviction would scan the DashMap per insert (O(n)).
static FORWARD_AUTH_VERDICT_CACHE: Lazy<dashmap::DashMap<String, CachedVerdict>> =
    Lazy::new(|| dashmap::DashMap::with_capacity(4096));

/// Insertion-order queue for O(1) FIFO eviction. The queue tracks
/// the keys currently in `FORWARD_AUTH_VERDICT_CACHE`; when a key is
/// overwritten we still record a fresh entry (the older one becomes
/// a no-op pop later). Periodic cleanup isn't necessary because the
/// queue is bounded at the same cap as the map.
static FORWARD_AUTH_VERDICT_ORDER: Lazy<parking_lot::Mutex<std::collections::VecDeque<String>>> =
    Lazy::new(|| parking_lot::Mutex::new(std::collections::VecDeque::with_capacity(16_384)));

#[derive(Clone)]
struct CachedVerdict {
    /// The injected headers that should be added to the upstream
    /// request. Matches `ForwardAuthOutcome::Allow.response_headers`.
    response_headers: InjectedHeaders,
    /// Monotonic-time expiry; entry is treated as miss when
    /// `Instant::now() >= expires_at`.
    expires_at: std::time::Instant,
}

/// Hard cap on cache size. 16_384 distinct sessions is well above any
/// single-node workload we expect in practice; if you need higher,
/// scale horizontally rather than grow one cache.
const VERDICT_CACHE_MAX_ENTRIES: usize = 16_384;

/// Test-only helper that resets the verdict cache and its FIFO queue
/// together so tests aren't affected by leftover state from a prior
/// test that used the cache.
#[cfg(test)]
pub(crate) fn verdict_cache_reset_for_test() {
    FORWARD_AUTH_VERDICT_CACHE.clear();
    FORWARD_AUTH_VERDICT_ORDER.lock().clear();
}

/// Insert a freshly computed verdict into the cache, enforcing the
/// bounded-FIFO eviction policy. Returns nothing; the caller does
/// not need to know whether an older entry was displaced.
fn verdict_cache_insert(key: String, value: CachedVerdict) {
    // Audit L-13 closure : DashMap::insert returns the prior value
    // on overwrite. Only push to the FIFO `order` when this insert
    // grew the entries map, otherwise duplicate refreshes for the
    // same key would push twice into `order` and shrink the
    // effective cap by one per duplicate.
    let prior = FORWARD_AUTH_VERDICT_CACHE.insert(key.clone(), value);
    if prior.is_none() {
        let mut order = FORWARD_AUTH_VERDICT_ORDER.lock();
        // If we're at or over the cap, pop the oldest key until
        // we're strictly under. In normal operation this runs at
        // most once per insert. Under a cookie-flood it runs
        // exactly once.
        while order.len() >= VERDICT_CACHE_MAX_ENTRIES {
            if let Some(old) = order.pop_front() {
                FORWARD_AUTH_VERDICT_CACHE.remove(&old);
            } else {
                break;
            }
        }
        order.push_back(key);
    }
}

/// What a cached verdict answers: the hex SHA-256 of every header the
/// sub-request sends the auth service, `headers_out` as
/// [`build_forward_auth_headers`] built it.
///
/// The auth service decides on what it is sent and on nothing else, so
/// a verdict is reused only for a request whose sub-request would be
/// the same, header for header. Keying on the `Cookie` alone reused an allow earned on one path for every other path of
/// the route, and one earned with a bearer token for a request that
/// carried none. Deriving the identity from the list the sub-request
/// is built from, rather than naming its headers here, keeps the two
/// from drifting apart when that list changes.
///
/// `None` when the request carries no `Cookie`: without a session the
/// request is never cached, so an anonymous request can never be served
/// another one's verdict and identity headers.
///
/// Each name and value enters the digest behind its length, so no two
/// different lists hash alike by moving a boundary. The digest is the
/// full SHA-256, not a truncated hash: a collision would hand one
/// user's cached identity headers to another, and 2^128 work is out of
/// reach where 2^32 is not. It also keeps a cache entry at a fixed size
/// whatever the size of the cookies and tokens it stands for.
pub(crate) fn verdict_identity(headers_out: &[(String, Vec<u8>)]) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;

    if !headers_out
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("cookie") && !value.is_empty())
    {
        return None;
    }
    let mut hasher = Sha256::new();
    for (name, value) in headers_out {
        hasher.update((name.len() as u64).to_be_bytes());
        hasher.update(name.as_bytes());
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value);
    }
    let mut identity = String::with_capacity(64);
    for byte in hasher.finalize().iter() {
        // Writing to a String cannot fail.
        let _ = write!(identity, "{byte:02x}");
    }
    Some(identity)
}

/// The local verdict-cache key of `identity` on `route_id`:
/// `"{route_id}\0{identity}"`, the layout the supervisor's cache uses
/// for the same pair, so the route partitions both caches alike.
pub(crate) fn verdict_cache_key(route_id: &str, identity: &str) -> String {
    let mut key = String::with_capacity(route_id.len() + 1 + identity.len());
    key.push_str(route_id);
    key.push('\0');
    key.push_str(identity);
    key
}

#[derive(Debug)]
pub(crate) enum ForwardAuthOutcome {
    /// Request is authorised. `response_headers` lists headers harvested
    /// from the auth response that the caller should inject into the
    /// upstream request (owner-configured whitelist). Values are the
    /// bytes the auth service sent: one may hold obs-text, such as a
    /// UTF-8 display name in `Remote-Name`, which a `to_str` read drops.
    Allow { response_headers: InjectedHeaders },
    /// The auth service rejected the request. Status + headers + body
    /// are forwarded verbatim to the downstream client, values as bytes
    /// for the same reason.
    Deny {
        status: u16,
        headers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
    },
    /// The auth service is unreachable, timed out, or returned an
    /// unexpected status. Fail closed with a 503 so the client never
    /// accidentally proxies past a broken auth service.
    FailClosed {
        /// Short human-readable reason for logs / block_reason.
        reason: String,
    },
}

/// Build the fixed header set that Lorica forwards to the auth service.
/// Matches the Traefik / Authelia convention (`X-Forwarded-*`) plus any
/// identifying headers the client originally sent (Cookie, Authorization,
/// User-Agent) so stateful auth can see the session.
///
/// The host and the cookies are read as the backend is given them: the
/// host from the request authority when there is no `Host` field, as
/// HTTP/2 allows, and the `Cookie` fields merged into one. The auth
/// service must not decide on less than the backend acts on.
///
/// Values are bytes: a cookie may hold obs-text, which `to_str` refuses.
///
/// Extracted as a pure function so the header-wiring contract is
/// unit-testable without a live auth backend.
pub(crate) fn build_forward_auth_headers(
    req: &lorica_http::RequestHeader,
    client_ip: Option<&str>,
    scheme: &str,
) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::with_capacity(8);

    // X-Forwarded-Method: original HTTP method so auth can distinguish a
    // GET from a POST to the same path (Authelia's access control lists
    // can match on method).
    out.push(("X-Forwarded-Method".into(), req.method.as_str().into()));

    // X-Forwarded-Proto: http vs https so auth can enforce TLS-only
    // policies and generate correct login URLs.
    out.push(("X-Forwarded-Proto".into(), scheme.into()));

    // X-Forwarded-Host: the Host the client was trying to reach. Auth
    // redirects the user back here after login.
    let host = extract_host(req);
    if !host.is_empty() {
        out.push(("X-Forwarded-Host".into(), host.into()));
    }

    // X-Forwarded-Uri: the full original path+query so auth can enforce
    // per-resource policies.
    let uri = req
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    out.push(("X-Forwarded-Uri".into(), uri.into()));

    // X-Forwarded-For: true client IP (already resolved upstream - may
    // include XFF chain if trusted proxies are configured).
    if let Some(ip) = client_ip {
        out.push(("X-Forwarded-For".into(), ip.into()));
    }

    // Cookie: session cookies are how Authelia/Authentik identify users.
    // Without this, every request looks unauthenticated.
    let cookies = merged_cookie_field(req)
        .or_else(|| req.headers.get("cookie").map(|v| v.as_bytes().to_vec()));
    if let Some(cookies) = cookies {
        out.push(("Cookie".into(), cookies));
    }

    // Authorization: Bearer tokens (OAuth, API keys). Required for
    // header-based auth flows.
    if let Some(auth) = req.headers.get("authorization") {
        out.push(("Authorization".into(), auth.as_bytes().to_vec()));
    }

    // User-Agent: some auth services log or rate-limit by UA.
    if let Some(ua) = req.headers.get("user-agent") {
        out.push(("User-Agent".into(), ua.as_bytes().to_vec()));
    }

    out
}

/// Execute the forward-auth sub-request and classify the verdict. The
/// network I/O is contained here so the surrounding `request_filter`
/// stays a straight pipeline - the caller only has to match on
/// `ForwardAuthOutcome`.
///
/// Thin wrapper over `run_forward_auth_keyed` with cache disabled.
/// Production callers invoke the keyed variant directly; this one exists
/// for tests that predate the verdict cache.
#[cfg(test)]
pub(crate) async fn run_forward_auth(
    cfg: &lorica_config::models::ForwardAuthConfig,
    req: &lorica_http::RequestHeader,
    client_ip: Option<&str>,
    scheme: &str,
) -> ForwardAuthOutcome {
    run_forward_auth_keyed(cfg, req, client_ip, scheme, "", &VerdictCacheEngine::Local).await
}

/// The auth service's decision on `req`, asked about each path a backend
/// may read in it: the one the client sent, then, when the two differ,
/// the one a backend that normalises paths serves
/// ([`normalised_request_path`]). The request is allowed when both are.
///
/// Asked about the path as sent alone, a service with a policy per path
/// grants `/public/../admin` or `/%61dmin` under the policy of the path
/// it is given, and the backend then serves `/admin`. Lorica cannot tell
/// which reading either of them applies.
///
/// The second question is the first with the path replaced, asked
/// through [`run_forward_auth_keyed`], so the verdict cache holds each
/// under its own identity. The headers injected are those of the answer
/// on the path as sent, and the refusal returned is the first one met.
pub(crate) async fn run_forward_auth_on_both_paths(
    cfg: &lorica_config::models::ForwardAuthConfig,
    req: &lorica_http::RequestHeader,
    client_ip: Option<&str>,
    scheme: &str,
    route_id: &str,
    cache_engine: &VerdictCacheEngine,
) -> ForwardAuthOutcome {
    let as_sent = run_forward_auth_keyed(cfg, req, client_ip, scheme, route_id, cache_engine).await;
    if !matches!(as_sent, ForwardAuthOutcome::Allow { .. }) {
        return as_sent;
    }
    let Some(path) = normalised_request_path(req.uri.path()) else {
        return as_sent;
    };
    let normalised = match with_path(req, &path) {
        Ok(normalised) => normalised,
        Err(e) => {
            return ForwardAuthOutcome::FailClosed {
                reason: format!("normalised request path is not a request path: {e}"),
            };
        }
    };
    match run_forward_auth_keyed(cfg, &normalised, client_ip, scheme, route_id, cache_engine).await
    {
        ForwardAuthOutcome::Allow { .. } => as_sent,
        refused => refused,
    }
}

/// `req` with its path replaced by `path`, the query and the authority
/// kept.
fn with_path(
    req: &lorica_http::RequestHeader,
    path: &str,
) -> Result<lorica_http::RequestHeader, http::Error> {
    let target = match req.uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_string(),
    };
    let mut parts = req.uri.clone().into_parts();
    parts.path_and_query = Some(target.parse()?);
    let mut replaced = req.clone();
    replaced.set_uri(http::Uri::from_parts(parts)?);
    Ok(replaced)
}

/// Internal variant that takes a `route_id` so the verdict cache can
/// partition entries per route, plus a [`VerdictCacheEngine`] so workers
/// can delegate the cache to the supervisor via the pipelined RPC. The
/// public helper keeps the old signature for cases where caching is
/// definitely off (unit tests, ad-hoc validation) and simply passes an
/// empty route id which `verdict_cache_key` treats as "no cache".
pub(crate) async fn run_forward_auth_keyed(
    cfg: &lorica_config::models::ForwardAuthConfig,
    req: &lorica_http::RequestHeader,
    client_ip: Option<&str>,
    scheme: &str,
    route_id: &str,
    cache_engine: &VerdictCacheEngine,
) -> ForwardAuthOutcome {
    let headers_out = build_forward_auth_headers(req, client_ip, scheme);

    // Verdict cache lookup. Only applies when:
    //   - cache is enabled for this route (ttl > 0),
    //   - we have a route_id to partition on, and
    //   - the request carries a Cookie (session identity).
    // Any of those missing = skip cache path entirely.
    let cache_enabled = cfg.verdict_cache_ttl_ms > 0 && !route_id.is_empty();
    let identity = if cache_enabled {
        verdict_identity(&headers_out)
    } else {
        None
    };
    let cache_key = identity
        .as_deref()
        .map(|identity| verdict_cache_key(route_id, identity));

    if cache_enabled {
        match cache_engine {
            VerdictCacheEngine::Local => {
                if let Some(ref key) = cache_key {
                    // Clone out under the ref, then drop it before any
                    // potential mutation so we can't self-deadlock or
                    // hold the shard lock across the miss path below.
                    let snapshot = FORWARD_AUTH_VERDICT_CACHE
                        .get(key)
                        .map(|e| (e.expires_at, e.response_headers.clone()));
                    if let Some((expires_at, response_headers)) = snapshot {
                        if std::time::Instant::now() < expires_at {
                            lorica_api::metrics::inc_forward_auth_cache(route_id, "hit");
                            return ForwardAuthOutcome::Allow { response_headers };
                        }
                        // Expired: evict atomically only if the entry at
                        // `key` is still the one we just observed. A
                        // concurrent fresh `insert` between snapshot and
                        // remove is preserved - audit M-3 TOCTOU fix.
                        FORWARD_AUTH_VERDICT_CACHE
                            .remove_if(key, |_, e| e.expires_at == expires_at);
                    }
                    lorica_api::metrics::inc_forward_auth_cache(route_id, "miss");
                }
            }
            VerdictCacheEngine::Rpc { endpoint, timeout } => {
                if let Some(ref identity) = identity {
                    // The supervisor keys on `(route_id, cookie)` without
                    // reading either, so the field carries the request's
                    // whole verdict identity rather than its raw cookie.
                    let payload = lorica_command::command::Payload::VerdictLookup(
                        lorica_command::VerdictLookup {
                            route_id: route_id.to_string(),
                            cookie: identity.clone(),
                        },
                    );
                    match endpoint
                        .request_rpc(
                            lorica_command::CommandType::VerdictLookup,
                            payload,
                            *timeout,
                        )
                        .await
                    {
                        Ok(resp) => {
                            if let Some(lorica_command::response::Payload::VerdictResult(v)) =
                                resp.payload
                            {
                                if v.found
                                    && lorica_command::Verdict::from_i32(v.verdict)
                                        == lorica_command::Verdict::Allow
                                {
                                    lorica_api::metrics::inc_forward_auth_cache(route_id, "hit");
                                    return ForwardAuthOutcome::Allow {
                                        response_headers: v
                                            .response_headers
                                            .into_iter()
                                            .map(|h| (h.name, h.value))
                                            .collect(),
                                    };
                                }
                            }
                        }
                        Err(e) => {
                            // RPC failure degrades gracefully: we
                            // fall through to the upstream auth call
                            // rather than denying, matching the
                            // "transport fail open" semantics the
                            // local cache uses when evicting a stale
                            // entry.
                            tracing::debug!(
                                error = %e,
                                route_id,
                                "verdict cache RPC lookup failed; falling back to upstream auth call"
                            );
                        }
                    }
                    lorica_api::metrics::inc_forward_auth_cache(route_id, "miss");
                }
            }
        }
    }

    let client: &reqwest::Client = match &*FORWARD_AUTH_CLIENT {
        Ok(client) => client,
        Err(reason) => {
            return ForwardAuthOutcome::FailClosed {
                reason: reason.clone(),
            };
        }
    };
    let mut builder = client
        .get(&cfg.address)
        .timeout(Duration::from_millis(cfg.timeout_ms as u64));
    // As bytes: `X-Forwarded-Uri` carries the request target, which may
    // hold UTF-8, and `http` refuses that in a value built from a string
    // since 1.6, which failed the sub-request and so the request.
    for (name, value) in &headers_out {
        builder = builder.header(name, value.as_slice());
    }

    let resp = match builder.send().await {
        Ok(r) => r,
        Err(e) => {
            return ForwardAuthOutcome::FailClosed {
                reason: format!("forward-auth unreachable: {e}"),
            };
        }
    };

    let status = resp.status().as_u16();

    // 2xx -> allow. Harvest configured response_headers verbatim so
    // Authelia's Remote-User et al. propagate to the upstream.
    if resp.status().is_success() {
        // Honor `Cache-Control: no-store` / `no-cache` from the auth
        // service: if Authelia explicitly asks us not to cache this
        // verdict, we don't, even when the route opted in.
        // Read lossily rather than through `to_str`: a directive list
        // holding one byte outside visible ASCII would otherwise read as
        // no header at all, and so as cacheable.
        let cacheable = resp
            .headers()
            .get("cache-control")
            .map(|v| {
                let lower = String::from_utf8_lossy(v.as_bytes()).to_ascii_lowercase();
                !lower.contains("no-store") && !lower.contains("no-cache")
            })
            .unwrap_or(true);
        let resp_headers = resp.headers();
        let inject: InjectedHeaders = cfg
            .response_headers
            .iter()
            .map(|name| name.trim())
            .filter(|name| !name.is_empty())
            .filter_map(|name| {
                resp_headers
                    .get(name)
                    .map(|v| (name.to_string(), v.as_bytes().to_vec()))
            })
            .collect();
        if cache_enabled && cacheable {
            match cache_engine {
                VerdictCacheEngine::Local => {
                    if let Some(key) = cache_key {
                        let expires_at = std::time::Instant::now()
                            + Duration::from_millis(cfg.verdict_cache_ttl_ms as u64);
                        verdict_cache_insert(
                            key,
                            CachedVerdict {
                                response_headers: Arc::clone(&inject),
                                expires_at,
                            },
                        );
                    }
                }
                VerdictCacheEngine::Rpc { endpoint, timeout } => {
                    if let Some(cookie) = identity.clone() {
                        let headers = inject
                            .iter()
                            .map(|(n, v)| lorica_command::ForwardAuthHeader {
                                name: n.clone(),
                                value: v.clone(),
                            })
                            .collect();
                        let payload = lorica_command::command::Payload::VerdictPush(
                            lorica_command::VerdictPush {
                                route_id: route_id.to_string(),
                                cookie,
                                verdict: lorica_command::Verdict::Allow as i32,
                                ttl_ms: cfg.verdict_cache_ttl_ms as u64,
                                response_headers: headers,
                            },
                        );
                        // Fire-and-forget: a failed push just means the
                        // supervisor misses one entry; we still return
                        // Allow to the caller. No await on metrics
                        // either - keep the hot path lean.
                        let endpoint = endpoint.clone();
                        let timeout = *timeout;
                        tokio::spawn(async move {
                            if let Err(e) = endpoint
                                .request_rpc(
                                    lorica_command::CommandType::VerdictPush,
                                    payload,
                                    timeout,
                                )
                                .await
                            {
                                tracing::debug!(
                                    error = %e,
                                    "verdict cache RPC push failed; supervisor cache may miss this entry"
                                );
                            }
                        });
                    }
                }
            }
        }
        return ForwardAuthOutcome::Allow {
            response_headers: inject,
        };
    }

    // 401 / 403 / 3xx (login redirect) -> forward verdict verbatim.
    // Authelia returns 302 + Location for unauthenticated browser
    // traffic, and we must propagate that response body+headers so the
    // client is sent to the login page.
    if matches!(status, 300..=399) || matches!(status, 401 | 403) {
        let mut fwd_headers: Vec<(String, Vec<u8>)> = Vec::new();
        for (name, value) in resp.headers().iter() {
            // Skip hop-by-hop headers and Content-Length (re-computed
            // from body below).
            let n = name.as_str();
            if matches!(
                n.to_ascii_lowercase().as_str(),
                "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "te"
                    | "trailer"
                    | "upgrade"
            ) {
                continue;
            }
            fwd_headers.push((n.to_string(), value.as_bytes().to_vec()));
        }
        let body = resp.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
        return ForwardAuthOutcome::Deny {
            status,
            headers: fwd_headers,
            body,
        };
    }

    // Anything else (5xx, 400, 418, ...) is an anomaly. Treat as deny-
    // closed so a misbehaving auth service can't silently let traffic
    // through.
    ForwardAuthOutcome::FailClosed {
        reason: format!("forward-auth unexpected status {status}"),
    }
}
