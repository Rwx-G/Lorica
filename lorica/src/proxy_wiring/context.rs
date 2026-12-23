// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Per-request context (backlog #7 step 3).
//!
//! `RequestCtx` is created once per request in `new_ctx` and is
//! threaded through every `ProxyHttp` hook of the pipeline.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lorica_api::traffic_history::{Observation, Refusal};
use lorica_config::models::{Backend, Route};

use super::{
    CompiledRewriteRule, MirrorBodyState, MirrorPending, ResponseRewriteState, RouteEntry,
    WafBodyHold,
};

/// Per-request context carried through the proxy pipeline.
pub struct RequestCtx {
    /// When the request started processing.
    pub start_time: Instant,
    /// The selected backend address (for logging).
    pub backend_addr: Option<String>,
    /// The matched route hostname (for logging).
    pub matched_host: Option<String>,
    /// The matched route path prefix (for logging).
    pub matched_path: Option<String>,
    /// The matched route ID (for metrics - bounded cardinality).
    pub route_id: Option<String>,
    /// Whether WAF blocked this request.
    pub waf_blocked: bool,
    /// Whether WAF detected (but allowed) a threat on this request.
    pub waf_detected: bool,
    /// Snapshot of the matched route for use in later pipeline stages.
    /// Arc-wrapped to avoid deep-cloning the Route struct on every request.
    pub route_snapshot: Option<Arc<Route>>,
    /// Full matched `RouteEntry` captured in `request_filter` so
    /// `upstream_peer` does not need to re-run `config.find_route`.
    /// Cheap (pointer clone) since the entry is already `Arc`'d in
    /// `ProxyConfig`. `None` when no route matched (request_filter
    /// returned `Ok(false)` and upstream_peer will 404).
    pub matched_route_entry: Option<Arc<RouteEntry>>,
    /// The request's host as routes are looked up (`request_host`):
    /// computed once by `request_filter` before it selects a route, and
    /// read by every later stage that compares it (the redirects, mTLS,
    /// `upstream_peer`). Empty until then.
    pub request_host: String,
    /// Unique request identifier for tracing (propagated to backend via X-Request-Id).
    pub request_id: String,
    /// Whether access logging is enabled for this route.
    pub access_log_enabled: bool,
    /// Client IP address (from socket or X-Forwarded-For).
    pub client_ip: Option<String>,
    /// Parsed form of `client_ip`, resolved once per request so the
    /// whitelist / blocklist / GeoIP / bot-protection checks reuse it
    /// instead of re-parsing the string (audit #41f). `None` exactly
    /// when `client_ip` is `None`.
    pub client_ip_addr: Option<std::net::IpAddr>,
    /// Whether the client IP was extracted from X-Forwarded-For header.
    pub is_xff: bool,
    /// The direct TCP peer IP when XFF is used (the forwarding proxy's IP).
    pub xff_proxy_ip: Option<String>,
    /// The scheme a trusted proxy reported in `X-Forwarded-Proto`
    /// (`forwarded_proto`), resolved with the client IP. `None` when the
    /// peer is not trusted or sent no usable value; the TLS state of the
    /// connection then decides.
    pub forwarded_proto: Option<&'static str>,
    /// Request source (from X-Lorica-Source header, e.g., "loadtest").
    pub source: String,
    /// Per-route connection counter for max_connections enforcement.
    /// Stored here so the counter is decremented in `logging()` when the request ends.
    pub route_conn_counter: Option<Arc<AtomicU64>>,
    /// Precompiled regex for path rewriting (from RouteEntry, avoids recompiling per request).
    pub path_rewrite_regex: Option<Arc<regex::Regex>>,
    /// Rate limit info for response headers: (limit_rps, current_rate).
    pub rate_limit_info: Option<(u32, f64)>,
    /// Retry counter for upstream connection failures.
    pub retry_count: u32,
    /// Backends overridden by a matched path rule (None = use route backends).
    pub matched_backends: Option<Vec<Backend>>,
    /// True when the active `redirect_to` originates from a path rule
    /// override. In that case the target URL is used verbatim (no
    /// path/query appended), because the operator explicitly set the
    /// destination for this specific path. Route-level `redirect_to`
    /// still appends the request path + query for migration use cases.
    pub path_rule_literal_redirect: bool,
    /// Human-readable reason when the proxy short-circuits with an error status
    /// (e.g. "WAF blocked", "rate limited", "return_status rule", "IP banned").
    pub block_reason: Option<String>,
    /// What the AI crawler policy recorded about a request it let
    /// through under `log`. Goes to the access-log row beside any error;
    /// it is not one, so it never makes the request count as refused.
    pub ai_crawler_note: Option<String>,
    /// The security feature that refused the request, for the traffic
    /// history. `None` on a refusal that is access control or capacity.
    pub refusal: Option<Refusal>,
    /// Whether the response cache answered, `None` when it was not
    /// looked up.
    pub cache_hit: Option<bool>,
    /// Accumulated request body bytes for chunked transfer size enforcement.
    pub body_bytes_received: u64,
    /// Buffered request body for WAF body scanning (only when the
    /// WAF is enabled AND the body is one the engine can parse, see
    /// `waf_body_inspect`).
    pub waf_body_buffer: Option<Vec<u8>>,
    /// Whether the WAF will look at this request body at all.
    ///
    /// Decided once in `check_body_limits`, where the request header
    /// is in hand: the route has the WAF on and the declared
    /// `Content-Type` is one `lorica_waf::body_is_inspectable`
    /// accepts. Both the Content-Length path and the chunked path
    /// read this field instead of re-deriving the answer per chunk.
    ///
    /// `false` means the body is never buffered, never counted
    /// against `waf_body_scan_max`, and never handed to
    /// `evaluate_body`. The route's `max_request_body_bytes` is then
    /// the only ceiling that applies.
    ///
    /// It is also cleared mid-body when the node-wide scan budget
    /// refuses the next chunk, which is how the fail-open path stops
    /// every later stage from buffering, capping or scanning.
    pub waf_body_inspect: bool,
    /// Bytes of this request's body the WAF will buffer at most.
    ///
    /// Resolved once in `check_body_limits` from the route's
    /// `waf_body_scan_max_bytes`, falling back to
    /// `WAF_BODY_SCAN_DEFAULT` (Story 10.6 AC #5). Both the
    /// Content-Length path and the chunked path read this field, so
    /// neither re-reads the route snapshot per chunk and neither can
    /// enforce a different cap than the other.
    pub waf_body_scan_max: usize,
    /// Bytes this request holds against the node-wide WAF scan budget.
    ///
    /// `None` until the first chunk is actually buffered, so a request
    /// with no inspectable body costs no reservation at all. Dropping
    /// it releases the bytes, which is why the release is never
    /// written out: the context is dropped whatever path the request
    /// took, including a connection the client abandoned mid-body.
    pub waf_body_reservation: Option<crate::byte_budget::ByteReservation>,
    /// Set to true the first time the scan budget refuses this
    /// request's body, so the `ScanSkippedBudget` event is emitted
    /// once per request rather than once per chunk. Its neighbour
    /// `waf_body_truncated` does the same job for truncation.
    pub waf_body_scan_skipped_budget: bool,
    /// Set to true the first time the request body crosses
    /// `waf_body_scan_max` in Detection mode, so the corresponding
    /// `WafEvent` (`BodyTruncated`) is emitted once per request
    /// rather than on every subsequent chunk. Has no effect in
    /// Blocking mode (the request is rejected with 413 instead).
    pub waf_body_truncated: bool,
    /// Whether this request's body is held back from the upstream until
    /// the WAF has ruled on it, and what the upstream is owed once it
    /// has. See [`WafBodyHold`].
    pub waf_body_hold: WafBodyHold,
    /// Backend ID for sticky session cookie injection (set in upstream_peer).
    pub sticky_backend_id: Option<String>,
    /// Headers harvested from a successful forward-auth response, to be
    /// injected into the upstream request (e.g. Remote-User).
    /// Values are bytes: an auth service may send obs-text, such as a
    /// UTF-8 display name.
    pub forward_auth_inject: super::forward_auth::InjectedHeaders,
    /// Headers to inject upstream when an AI-bot crawler's
    /// verification confirms (Story 8.2 AC #11). Drained by the
    /// upstream-injection loop alongside `forward_auth_inject`,
    /// using `insert_header` (overwrite) so a client-supplied
    /// `X-Lorica-Verified-Bot` value is replaced by ours, never
    /// appended (trust-laundering defense).
    pub ai_bot_inject: Vec<(String, String)>,
    /// Response-body rewrite state. `Some(Active(buf))` while we're
    /// buffering the upstream response to rewrite it at end-of-stream;
    /// `Some(Overflowed)` if the body exceeded `max_body_bytes` (we
    /// then flush the buffer and stream the rest verbatim - better
    /// than a half-rewritten body). `None` means the feature is off
    /// for this response (Content-Type/Encoding didn't qualify).
    pub response_rewrite_state: Option<ResponseRewriteState>,
    /// Precompiled rewrite rules for this response, resolved once in
    /// `response_filter` from the current ProxyConfig and stored here
    /// so `response_body_filter` does not re-scan the routes map on
    /// every chunk (which was O(routes) per chunk under load). `Arc`
    /// so clones stay cheap.
    pub response_rewrite_rules: Option<Arc<Vec<Option<CompiledRewriteRule>>>>,
    /// Route compression held back from the upstream response because
    /// the route's body rewrite may rewrite it: compressing first would
    /// hand the rewrite an encoded body, which it refuses. Taken in
    /// `response_filter`, which compresses after the rewrite when it
    /// fires ([`Self::rewrite_compression`]).
    pub deferred_compression: Option<lorica_proxy::ResponseCompression>,
    /// The compression run on the body the rewrite emits, set up in
    /// `response_filter` when a deferred compression meets a rewrite that
    /// fires, and fed by `response_body_filter` after the rewrite.
    pub rewrite_compression:
        Option<lorica_core::protocols::http::compression::ResponseCompressionCtx>,

    /// Pending mirror sub-request awaiting the downstream request body.
    /// Populated in `request_filter` when the route has mirroring
    /// enabled and the request carries a body; fired in
    /// `request_body_filter` on `end_of_stream`. `None` for requests
    /// that don't mirror, or that have already fired (no-body methods
    /// fire immediately from `request_filter`).
    pub mirror_pending: Option<MirrorPending>,
    /// Accumulating body state for a pending mirror. Separate from
    /// `mirror_pending` so the buffer can be taken without disturbing
    /// the pending metadata.
    pub mirror_body_state: Option<MirrorBodyState>,
    /// Address of the backend admitted via a HalfOpen probe slot on
    /// this request, when any. Drives `was_probe=true` on the
    /// subsequent `BreakerEngine::record_detached(...)` call for that exact
    /// backend so the supervisor can close the breaker on success (or
    /// bounce back to Open on failure). `None` for requests that went
    /// out on a Closed breaker.
    pub breaker_probe_backend: Option<String>,
    /// W3C `traceparent` to emit toward the upstream. `Some` once the
    /// request_filter pipeline has either preserved the client's
    /// header (with a new parent-span id rolled for Lorica) or
    /// synthesised a fresh trace from the request_id. `None` only
    /// during early startup between `new_ctx` and the first line of
    /// `request_filter`. See `lorica::otel`.
    pub outgoing_traceparent: Option<crate::otel::TraceParent>,
    /// Parsed incoming `traceparent` from the client, retained so the
    /// OTel span created in `request_filter` can link to the client's
    /// span as its parent. `None` when the client did not send a
    /// header or sent a malformed one.
    pub incoming_traceparent: Option<crate::otel::TraceParent>,
    /// Whether the outgoing traceparent was preserved from the
    /// client (true) or synthesised by Lorica (false). Used by later
    /// stories (span attributes, metrics) to distinguish trace origin.
    pub traceparent_from_client: bool,
    /// Root `tracing::Span` for this request. Created by the
    /// `#[instrument(name = "http_request")]` on `request_filter` and
    /// captured via `Span::current()` at the top of that hook so the
    /// downstream hooks (`upstream_request_filter`, `response_filter`,
    /// `logging`, `fail_to_proxy`) can parent their own `#[instrument]`
    /// spans under it - producing a clean nested tree in Jaeger /
    /// Tempo when the `otel` feature is on (the
    /// `tracing_opentelemetry` bridge installed in `init_logging`
    /// mirrors every tracing span to an OTel span, inheriting the
    /// parent link). Without the feature, the tracing span still
    /// exists but only feeds the fmt layer for log correlation. The
    /// field starts as `tracing::Span::none()` in `new_ctx` and is
    /// replaced at the top of `request_filter`.
    pub root_tracing_span: tracing::Span,
    /// Traffic capture state (Story 10.1). `Some` only for a request at
    /// least one capture rule considered, decided once in
    /// `request_filter` and never revisited per body chunk.
    ///
    /// `Box` so the overwhelmingly common case - no capture rule on the
    /// route - costs one null pointer check per hook and no allocation,
    /// instead of widening every `RequestCtx` by the buffers, the rule
    /// ids and the budget reservation.
    ///
    /// Separate from `waf_body_buffer` on purpose: the WAF reads the
    /// request body before the verdict and has no use for it afterwards
    /// (in Blocking mode the buffer becomes the body handed to the
    /// upstream, see `waf_body_hold`), while a capture is only decided once
    /// the response is known. The two buffers have different caps,
    /// different lifetimes, and different contents (the WAF skips a
    /// body it cannot parse).
    ///
    /// It also carries the route it was admitted on and the compiled
    /// rule set that admitted it, so `logging` does not read
    /// `route_id` below: that field is set in `upstream_peer`, which a
    /// request refused inside `request_filter` never reaches.
    ///
    /// Released in `logging`, which moves it out of the context; see the
    /// comment there.
    pub capture: Option<Box<crate::capture::CaptureState>>,
    /// Counts the request in `LoricaProxy::requests_in_flight` for as
    /// long as this context lives.
    pub in_flight: InFlightRequest,
}

impl RequestCtx {
    /// The `error` column of the access-log row: the request's `error`,
    /// then what the AI crawler policy recorded about it.
    pub(super) fn access_log_error(&self, error: Option<&str>) -> Option<String> {
        match (error, self.ai_crawler_note.as_deref()) {
            (Some(error), Some(note)) => Some(format!("{error}; {note}")),
            (error, note) => error.or(note).map(str::to_string),
        }
    }

    /// This finished request as the traffic history counts it.
    ///
    /// On `matched_route_entry`, not `route_id`: that one is set in
    /// `upstream_peer`, which a refusal, a redirect and a cache hit never
    /// reach.
    pub(super) fn observation(
        &self,
        status: u16,
        elapsed: Duration,
        bytes_sent: u64,
        sla_met: Option<bool>,
    ) -> Observation<'_> {
        let refused = self.block_reason.is_some() || self.waf_blocked;
        Observation {
            route_id: self
                .matched_route_entry
                .as_ref()
                .map(|entry| entry.route.id.as_str()),
            status,
            elapsed,
            served: !refused && (self.backend_addr.is_some() || self.cache_hit == Some(true)),
            refusal: self.refusal,
            bytes_sent,
            cache_hit: self.cache_hit,
            sla_met,
        }
    }
}

/// One request counted in a gauge, until dropped.
pub struct InFlightRequest(Arc<AtomicU64>);

impl InFlightRequest {
    /// Count one more request in `gauge`.
    pub fn new(gauge: &Arc<AtomicU64>) -> Self {
        gauge.fetch_add(1, Ordering::AcqRel);
        InFlightRequest(Arc::clone(gauge))
    }
}

impl Drop for InFlightRequest {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
