// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Request mirroring + response body rewriting (audit M-8 step 4).
//!
//! Two closely related response-pipeline features grouped in one
//! submodule because they share the `request_has_body` helper and
//! both hook into the same `request_filter` -> `response_filter`
//! points on `LoricaProxy`. Moved verbatim from `proxy_wiring.rs`;
//! no logic change.
//!
//! Mirror:
//!   - `MIRROR_CLIENT` / `MIRROR_GLOBAL_SEMAPHORE` statics (shared
//!     reqwest client and the global concurrency net, sized from the
//!     settings).
//!   - `mirror_sample_hit` / `build_mirror_url` /
//!     `build_mirror_forward_headers` / `request_has_body`.
//!   - `MirrorPending` + `MirrorBodyState` ctx state.
//!   - `spawn_mirrors` entry point.
//!
//! Rewrite:
//!   - `CompiledRewriteRule` + `compile_rewrite_rule`.
//!   - `apply_response_rewrites` / `should_rewrite_response`.
//!   - `ResponseRewriteState` ctx state.

use std::sync::Arc;
use std::time::Duration;

use once_cell::sync::Lazy;

use super::Backend;

/// Built once per process, at startup ([`prepare_client`]) rather than
/// on the first mirrored request. A platform trust store that does not
/// load is logged once there, and every mirror is then dropped (counted
/// as `errored`) instead of panicking on the request path.
static MIRROR_CLIENT: Lazy<Result<reqwest::Client, String>> = Lazy::new(|| {
    let client: Result<reqwest::Client, String> = lorica_tls::http_client::public()
        .map_err(|e| format!("mirror client trust roots: {e}"))
        .and_then(|tls| {
            lorica_tls::http_client::client_builder(tls)
                .redirect(reqwest::redirect::Policy::none())
                .pool_max_idle_per_host(16)
                .connect_timeout(Duration::from_secs(3))
                .build()
                .map_err(|e| format!("mirror client: {e}"))
        });
    if let Err(reason) = &client {
        tracing::error!(%reason, "request mirroring unavailable: every mirror is dropped");
    }
    client
});

/// Build the mirror client now, so a trust store that does not load is
/// reported when the process starts.
pub(crate) fn prepare_client() {
    Lazy::force(&MIRROR_CLIENT);
}

/// A semaphore rebuilt whenever it is asked for a size other than the
/// one it was built with, so a settings change applies on the next
/// mirror without a restart.
///
/// Rebuilding never touches a permit already handed out: an in-flight
/// mirror keeps the permit of the semaphore it was admitted by, and
/// releases it there. Until those finish, the new size admits its full
/// count on top of them, so a shrink takes effect within one mirror
/// timeout rather than at once. A concurrent rebuild racing here is
/// harmless: the last writer wins and both hand out valid permits.
pub(crate) struct ResizableSemaphore {
    current: arc_swap::ArcSwapOption<(u32, Arc<tokio::sync::Semaphore>)>,
}

impl ResizableSemaphore {
    /// A holder with no semaphore yet; the first [`Self::sized`] builds it.
    pub(crate) const fn new() -> Self {
        Self {
            current: arc_swap::ArcSwapOption::const_empty(),
        }
    }

    /// The semaphore of `size` permits (at least one), built on the first
    /// call and rebuilt when `size` differs from the last one.
    pub(crate) fn sized(&self, size: u32) -> Arc<tokio::sync::Semaphore> {
        let size = size.max(1);
        if let Some(current) = self.current.load().as_ref() {
            if current.0 == size {
                return Arc::clone(&current.1);
            }
        }
        let semaphore = Arc::new(tokio::sync::Semaphore::new(size as usize));
        self.current
            .store(Some(Arc::new((size, Arc::clone(&semaphore)))));
        semaphore
    }
}

/// Global safety net on in-flight mirror sub-requests across every
/// route of this process (Story 8.9 AC #7), sized from the
/// `mirror_max_concurrent_global` setting each process carries in its
/// [`super::ProxyConfig`]. Prevents total tokio-task / FD exhaustion even
/// if many routes each mirror heavily.
static MIRROR_GLOBAL_SEMAPHORE: ResizableSemaphore = ResizableSemaphore::new();

/// Per-route mirror concurrency semaphores (Story 8.9 AC #7). A slow
/// or hung shadow target on route A saturates only route A's
/// semaphore; route B's mirrors keep flowing. The stored `size`
/// tracks the value the semaphore was built with so a settings
/// change (`mirror_max_concurrent_per_route`) rebuilds it on the
/// next issuance instead of requiring a restart.
static MIRROR_ROUTE_SEMAPHORES: Lazy<dashmap::DashMap<String, (u32, Arc<tokio::sync::Semaphore>)>> =
    Lazy::new(dashmap::DashMap::new);

/// Drop per-route mirror semaphores whose route no longer exists, so the
/// map does not accumulate one stale entry per route ever seen across a
/// long-running process's config churn. Called on every reload commit
/// with the live route-id set. Routes still present keep their semaphore
/// (and its in-flight permits) untouched.
pub(crate) fn retain_mirror_route_semaphores(live_route_ids: &std::collections::HashSet<String>) {
    MIRROR_ROUTE_SEMAPHORES.retain(|route_id, _| live_route_ids.contains(route_id));
}

/// Fetch (or lazily build / resize) the per-route mirror semaphore.
pub(super) fn route_mirror_semaphore(route_id: &str, size: u32) -> Arc<tokio::sync::Semaphore> {
    let size = size.max(1);
    if let Some(entry) = MIRROR_ROUTE_SEMAPHORES.get(route_id) {
        if entry.0 == size {
            return Arc::clone(&entry.1);
        }
    }
    // Missing or resized: rebuild. A concurrent rebuild racing here is
    // harmless - the last writer wins and both hand out valid permits.
    let sem = Arc::new(tokio::sync::Semaphore::new(size as usize));
    MIRROR_ROUTE_SEMAPHORES.insert(route_id.to_string(), (size, Arc::clone(&sem)));
    sem
}

pub(crate) fn mirror_sample_hit(request_id: &str, sample_percent: u8) -> bool {
    let pct = sample_percent.min(100);
    if pct == 0 {
        return false;
    }
    if pct == 100 {
        return true;
    }
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    request_id.hash(&mut h);
    (h.finish() % 100) < (pct as u64)
}

/// Build the mirror request URL by combining the shadow backend address
/// with the downstream request's path+query. The backend address can be
/// bare `host:port` (then we prepend `http://`) or a full URL. Returns
/// `None` if the resulting URL is unparseable (mirror is skipped, never
/// fatal).
pub(crate) fn build_mirror_url(backend_addr: &str, path_and_query: &str) -> Option<String> {
    let trimmed = backend_addr.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    // Ensure exactly one '/' between base and path.
    let base = base.trim_end_matches('/');
    let path = if path_and_query.starts_with('/') {
        path_and_query.to_string()
    } else {
        format!("/{path_and_query}")
    };
    let full = format!("{base}{path}");
    // Validate at the http::Uri level - reqwest will re-parse but this
    // rejects obvious typos at spawn time.
    full.parse::<http::Uri>().ok().map(|_| full)
}

/// Compiled form of a single response-rewrite rule. Pre-compiling the
/// `regex::bytes::Regex` at route-load time avoids re-parsing the
/// pattern for every response, and lets us report malformed regex
/// patterns once (at reload) rather than once per request.
#[derive(Debug, Clone)]
pub struct CompiledRewriteRule {
    pub regex: regex::bytes::Regex,
    pub replacement: Vec<u8>,
    pub max_replacements: Option<u32>,
}

/// Compile a raw `ResponseRewriteRule` to its engine form. Literal
/// patterns are regex-escaped so the same code path handles both. An
/// invalid regex is logged and returns `None` so the rule is silently
/// skipped at runtime - callers aggregate these into a
/// `Vec<Option<_>>` parallel to the declared rules.
pub(crate) fn compile_rewrite_rule(
    rule: &lorica_config::models::ResponseRewriteRule,
    route_id: &str,
    index: usize,
) -> Option<CompiledRewriteRule> {
    let pattern = if rule.is_regex {
        rule.pattern.clone()
    } else {
        regex::escape(&rule.pattern)
    };
    match regex::bytes::Regex::new(&pattern) {
        Ok(re) => Some(CompiledRewriteRule {
            regex: re,
            replacement: rule.replacement.as_bytes().to_vec(),
            max_replacements: rule.max_replacements,
        }),
        Err(e) => {
            tracing::warn!(
                route_id = %route_id,
                rule_index = index,
                pattern = %rule.pattern,
                is_regex = rule.is_regex,
                error = %e,
                "invalid response_rewrite pattern, skipping rule"
            );
            None
        }
    }
}

/// Apply all rewrite rules to a response body in declaration order.
/// Each rule operates on the output of the previous one, so rules
/// compose. `max_replacements` caps substitutions per rule; `None`
/// means unlimited.
///
/// Pure function over bytes, so the composition rules, cross-chunk
/// correctness (since we run on the full buffered body), and
/// per-rule replacement limits are all unit-testable.
pub(crate) fn apply_response_rewrites(
    body: &[u8],
    rules: &[Option<CompiledRewriteRule>],
) -> Vec<u8> {
    let mut out: std::borrow::Cow<[u8]> = std::borrow::Cow::Borrowed(body);
    for rule in rules.iter().flatten() {
        let rewritten = match rule.max_replacements {
            Some(n) => rule
                .regex
                .replacen(&out, n as usize, rule.replacement.as_slice()),
            None => rule.regex.replace_all(&out, rule.replacement.as_slice()),
        };
        // `replace_all` returns a Cow - promote to owned if it modified.
        out = std::borrow::Cow::Owned(rewritten.into_owned());
    }
    out.into_owned()
}

/// Content-Type prefixes that are stream-by-design and MUST NEVER be
/// buffered, regardless of operator configuration. Buffering a stream
/// of indefinite length would hold every chunk hostage until upstream
/// closes the connection - on a long-poll or open subscription, that
/// is "forever" - and the client receives nothing. Rewrite rules also
/// have no semantically correct application to these wire formats:
/// SSE event boundaries, multipart boundaries, and gRPC length-prefixed
/// frames are protocol framing, not body content.
///
/// The list is intentionally hard-coded: operators cannot opt back in,
/// because any opt-in would re-enable a protocol-breaking bug.
const STREAM_CONTENT_TYPE_PREFIXES: &[&str] = &[
    // Server-Sent Events (HTML Living Standard / RFC 8895). Event-stream
    // bodies are open-ended by design; clients consume incrementally.
    "text/event-stream",
    // Multipart server-push (MJPEG, real-time image feeds). The body
    // streams parts until the connection closes.
    "multipart/x-mixed-replace",
    // gRPC over HTTP/2 + gRPC-Web variants. Length-prefixed binary
    // framing; rewriting would corrupt the framing immediately.
    "application/grpc",
];

/// Whether `content_type` names one of the stream-by-design wire
/// formats above.
///
/// Shared with traffic capture (Story 10.1), which has the same reason
/// to refuse the body: buffering a stream with no end holds the client's
/// bytes for as long as the stream lives. One list, so the two features
/// cannot drift apart on what counts as a stream.
pub(crate) fn is_stream_content_type(content_type: &str) -> bool {
    STREAM_CONTENT_TYPE_PREFIXES
        .iter()
        .any(|p| starts_with_ignore_ascii_case(content_type, p))
}

/// ASCII case-insensitive `starts_with`, allocation-free. Replaces the
/// previous `to_ascii_lowercase()` of the Content-Type plus a per-prefix
/// lowercase of the configured list on every response (audit #41e);
/// media types are ASCII per RFC 9110 so ASCII folding is exact.
fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack.len() >= prefix.len()
        && haystack.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Decide whether a given response should be rewritten. Returns true
/// when:
///   - the route has a rewrite config
///   - the response is not compressed (Content-Encoding is absent,
///     empty, or explicitly "identity")
///   - the Content-Type is not a stream-by-design type
///     (`text/event-stream`, `multipart/x-mixed-replace`,
///     `application/grpc[-web[-text]]`)
///   - the Content-Type matches one of the configured prefixes
///     (case-insensitive), or to `RESPONSE_REWRITE_CONTENT_TYPE_PREFIX_DEFAULT`
///     when the list is empty
pub(crate) fn should_rewrite_response(
    cfg: &lorica_config::models::ResponseRewriteConfig,
    content_type: &str,
    content_encoding: &str,
) -> bool {
    // Skip compressed bodies: rewriting raw gzip/br would corrupt them.
    let enc = content_encoding.trim();
    if !enc.is_empty() && !enc.eq_ignore_ascii_case("identity") {
        return false;
    }
    // Hard bypass for stream-by-design wire formats. Buffering them is
    // a protocol-breaking bug (SSE long-poll never delivers a chunk;
    // gRPC framing is corrupted), so the operator's prefix list cannot
    // opt back in.
    if is_stream_content_type(content_type) {
        return false;
    }
    // Default to text/* when the operator list is empty. A typo-proof
    // defensive default: operators who enable rewriting almost always
    // mean "for HTML/text responses". Both branches are allocation-free
    // via the case-insensitive prefix compare.
    if cfg.content_type_prefixes.is_empty() {
        return starts_with_ignore_ascii_case(
            content_type,
            lorica_config::models::RESPONSE_REWRITE_CONTENT_TYPE_PREFIX_DEFAULT,
        );
    }
    cfg.content_type_prefixes
        .iter()
        .any(|p| starts_with_ignore_ascii_case(content_type, p))
}

/// Build the fixed forward-header set for a mirror sub-request: the
/// whole request header bag minus hop-by-hop headers, plus the mirror
/// tag and the propagated request id. Pure function so the filtering
/// contract is unit-testable without a proxy setup.
pub(crate) fn build_mirror_forward_headers(
    req: &lorica_http::RequestHeader,
    request_id: &str,
) -> Vec<(String, String)> {
    let mut forward_headers: Vec<(String, String)> = Vec::with_capacity(req.headers.len() + 2);
    forward_headers.push(("X-Lorica-Mirror".into(), "1".into()));
    forward_headers.push(("X-Request-Id".into(), request_id.to_string()));
    for (name, value) in req.headers.iter() {
        let n = name.as_str().to_ascii_lowercase();
        if matches!(
            n.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "upgrade"
                // Don't double-set the header we just injected.
                | "x-lorica-mirror"
                | "x-request-id"
                // Never copy a client-forged verified-bot trust value
                // into a shadow backend. The primary upstream path
                // strips these unconditionally ; the mirror path must
                // too, or a client could forge `X-Lorica-Verified-Bot`
                // straight to a mirror. We do not re-inject the real
                // verified value into mirrors - just drop the client's.
                | "x-lorica-verified-bot"
                | "x-lorica-bot-verification"
        ) {
            continue;
        }
        if let Ok(v) = value.to_str() {
            forward_headers.push((name.as_str().to_string(), v.to_string()));
        }
    }
    forward_headers
}

/// Classify whether a request carries (or will carry) a body based on
/// RFC-mandated framing headers. Returns true for `Content-Length > 0`
/// or `Transfer-Encoding: chunked`. Used to decide whether mirroring
/// must wait for `request_body_filter` or can fire immediately.
pub(crate) fn request_has_body(req: &lorica_http::RequestHeader) -> bool {
    if let Some(te) = req.headers.get("transfer-encoding") {
        if let Ok(v) = te.to_str() {
            if v.to_ascii_lowercase().contains("chunked") {
                return true;
            }
        }
    }
    if let Some(cl) = req.headers.get("content-length") {
        if let Ok(v) = cl.to_str() {
            if let Ok(n) = v.parse::<u64>() {
                return n > 0;
            }
        }
    }
    false
}

/// Captured state of a pending mirror. Sits in `RequestCtx` while we
/// wait for `request_body_filter` to collect the body.
#[derive(Debug, Clone)]
pub struct MirrorPending {
    pub cfg: lorica_config::models::MirrorConfig,
    pub backends: Vec<Backend>,
    pub method: http::Method,
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
    pub request_id: String,
    pub max_body_bytes: usize,
    pub route_id: String,
}

/// Body-accumulation state for a mirror sub-request. `Overflowed`
/// means the request body exceeded `max_body_bytes` and we have to
/// drop the mirror (a truncated body would produce misleading shadow
/// behaviour).
#[derive(Debug)]
pub enum MirrorBodyState {
    Active(Vec<u8>),
    Overflowed,
}

/// Response-body buffering state for rewriting. Active while below
/// `max_body_bytes`; flipped to Overflowed once the buffer would
/// exceed the cap. Overflowed means "flush what we have and stream
/// the rest unchanged" - a partial rewrite would corrupt the output
/// worse than no rewrite.
#[derive(Debug)]
pub enum ResponseRewriteState {
    Active(Vec<u8>),
    Overflowed,
}

/// Spawn fire-and-forget shadow copies of the current request to each
/// configured mirror backend. Runs under a global semaphore so a slow
/// shadow cannot leak unbounded tasks. Never returns an error - mirror
/// failures are logged at debug and forgotten.
///
/// The `body` parameter is the captured request body (already bounded
/// by `max_body_bytes` at buffer time); `None` means "do not send a
/// body" (GETs, HEADs, DELETE+no-body, or operator-configured
/// headers-only mode via `max_body_bytes = 0`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_mirrors(
    cfg: &lorica_config::models::MirrorConfig,
    resolved_backends: &[Backend],
    method: http::Method,
    path_and_query: String,
    forward_headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    request_id: String,
    route_id: String,
    concurrency_caps: (u32, u32),
) {
    if !mirror_sample_hit(&request_id, cfg.sample_percent) {
        return;
    }
    if resolved_backends.is_empty() {
        return;
    }

    let (per_route_max, global_max) = concurrency_caps;
    let timeout = Duration::from_millis(cfg.timeout_ms as u64);
    // Per-route semaphore isolates a slow shadow to its own route;
    // the global net caps total in-flight sub-requests across routes.
    let route_sem = route_mirror_semaphore(&route_id, per_route_max);
    let global_sem = MIRROR_GLOBAL_SEMAPHORE.sized(global_max);

    for backend in resolved_backends {
        let url = match build_mirror_url(&backend.address, &path_and_query) {
            Some(u) => u,
            None => {
                tracing::debug!(backend = %backend.address, "mirror: invalid URL, skipping");
                continue;
            }
        };
        let method_c = method.clone();
        let headers_c = forward_headers.clone();
        let body_c = body.clone();
        let route_sem_c = Arc::clone(&route_sem);
        let global_sem_c = Arc::clone(&global_sem);
        let route_id_c = route_id.clone();
        tokio::spawn(async move {
            // try_acquire_owned on BOTH: if either the per-route or the
            // global net is saturated, drop the mirror silently instead
            // of queuing (queuing builds a backlog behind a slow shadow
            // that never drains). The route permit is acquired first so
            // a saturated route does not consume global slots.
            let _route_permit = match route_sem_c.try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    tracing::debug!(url = %url, "mirror: per-route semaphore saturated, dropping");
                    lorica_api::metrics::inc_mirror_outcome(&route_id_c, "dropped_saturated");
                    return;
                }
            };
            let _global_permit = match global_sem_c.try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    tracing::debug!(url = %url, "mirror: global semaphore saturated, dropping");
                    lorica_api::metrics::inc_mirror_outcome(&route_id_c, "dropped_saturated");
                    return;
                }
            };
            lorica_api::metrics::inc_mirror_outcome(&route_id_c, "spawned");
            let method_r = match reqwest::Method::from_bytes(method_c.as_str().as_bytes()) {
                Ok(m) => m,
                Err(_) => {
                    lorica_api::metrics::inc_mirror_outcome(&route_id_c, "errored");
                    return;
                }
            };
            let Ok(client) = &*MIRROR_CLIENT else {
                // Logged once, when the client failed to build.
                lorica_api::metrics::inc_mirror_outcome(&route_id_c, "errored");
                return;
            };
            let mut builder = client.request(method_r, &url).timeout(timeout);
            for (name, value) in headers_c {
                builder = builder.header(name, value);
            }
            if let Some(body_bytes) = body_c {
                builder = builder.body(body_bytes);
            }
            match builder.send().await {
                Ok(_) => {
                    // Discard the response body to release the
                    // connection back to the pool.
                }
                Err(e) => {
                    tracing::debug!(url = %url, error = %e, "mirror request failed");
                    lorica_api::metrics::inc_mirror_outcome(&route_id_c, "errored");
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_size_rebuilds_the_semaphore_and_keeps_permits_in_flight() {
        let holder = ResizableSemaphore::new();
        let first = holder.sized(2);
        assert_eq!(first.available_permits(), 2);
        assert!(
            Arc::ptr_eq(&first, &holder.sized(2)),
            "an unchanged size keeps the semaphore"
        );
        let in_flight = Arc::clone(&first)
            .try_acquire_owned()
            .expect("a permit is free");

        let resized = holder.sized(5);
        assert!(!Arc::ptr_eq(&first, &resized));
        assert_eq!(resized.available_permits(), 5);
        assert_eq!(
            first.available_permits(),
            1,
            "the mirror admitted before the resize still holds its permit"
        );
        drop(in_flight);
        assert_eq!(first.available_permits(), 2);
        assert_eq!(
            resized.available_permits(),
            5,
            "a permit of the former size is returned there"
        );

        assert_eq!(holder.sized(1).available_permits(), 1);
    }

    #[test]
    fn a_size_of_zero_still_admits_one_mirror() {
        assert_eq!(ResizableSemaphore::new().sized(0).available_permits(), 1);
    }
}
