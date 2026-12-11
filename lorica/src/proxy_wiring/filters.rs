// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! `request_filter` stage methods and their helpers (backlog #7
//! step 3).
//!
//! The 22 sequential stage methods extracted in audit H-8, plus the
//! shared terminal-response helper (`write_error_response`) and the
//! WAF event persistence helpers they depend on.

use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lorica_config::models::{AiBotPolicy, SpoofedFallback, WafMode};
use lorica_error::Result;
use lorica_http::ResponseHeader;
use lorica_proxy::Session;
use tracing::{debug, warn};

use super::ai_bot_merged::{self, MergedCrawler, MergedVerification};
use super::{
    bot_handlers, build_mirror_forward_headers, canary_bucket, downstream_ssl_digest, extract_host,
    forwarded_client, forwarded_proto, host_without_port, mirror_sample_hit, mtls_refusal_status,
    render_error_body, request_has_body, route_client_cert, run_forward_auth_keyed, spawn_mirrors,
    ForwardAuthOutcome, ForwardedClient, HandshakeName, LoricaProxy, MirrorBodyState,
    MirrorPending, ProxyConfig, RequestCtx, RouteEntry, VerdictCacheEngine, WAF_BODY_SCAN_DEFAULT,
};
use crate::ai_bot::build_robots_txt_from_names;

/// Compact a client IP into a `u64` key for the shmem hashtables.
///
/// `lorica_shmem` pre-hashes this with its secret siphash key before
/// slotting, so the only requirement here is a deterministic, low-cost
/// serialisation of the IP into 64 bits. IPv4 becomes its 32-bit value;
/// IPv6 folds the two 64-bit halves via XOR; an unparseable string
/// falls back to a deterministic FNV-1a rollup so malformed inputs
/// still route consistently (they should not reach this path in
/// practice).
pub fn ip_to_shmem_key(ip: &str) -> u64 {
    use std::net::IpAddr;
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => u32::from(v4) as u64,
        Ok(IpAddr::V6(v6)) => {
            let o = v6.octets();
            let high = u64::from_be_bytes([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]);
            let low = u64::from_be_bytes([o[8], o[9], o[10], o[11], o[12], o[13], o[14], o[15]]);
            high ^ low
        }
        Err(_) => {
            let mut h: u64 = 0xcbf29ce484222325;
            for b in ip.as_bytes() {
                h ^= *b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            h
        }
    }
}

/// The window the rate-limit auto-ban weighs violations over: the
/// threshold is compared to the violations per second of the latest
/// completed window, in single-process mode (`rate_violations`) and in
/// worker mode ([`RATE_LIMIT_VIOLATIONS`]) alike.
pub const RATE_LIMIT_VIOLATION_WINDOW: Duration = Duration::from_secs(60);

/// Every worker's rate-limit violations, per client and window, in the
/// shared region: a client spreading its requests over the workers is
/// weighed on all of them.
pub const RATE_LIMIT_VIOLATIONS: lorica_shmem::WindowedCount = lorica_shmem::WindowedCount::new(
    lorica_shmem::CountKind::RateLimitViolations,
    RATE_LIMIT_VIOLATION_WINDOW,
);

/// The window the flood defence's proxy-wide rate is read over: the
/// latest completed second, in single-process mode (`global_rate`) and
/// worker mode ([`PROXY_REQUESTS`]) alike.
pub const FLOOD_RATE_WINDOW: Duration = Duration::from_secs(1);

/// Every worker's requests per second, in the shared region. Counted
/// on one key, [`PROXY_WIDE`]: the flood threshold is a rate for the
/// whole proxy, not per worker.
pub const PROXY_REQUESTS: lorica_shmem::WindowedCount =
    lorica_shmem::WindowedCount::new(lorica_shmem::CountKind::Requests, FLOOD_RATE_WINDOW);

/// The one subject [`PROXY_REQUESTS`] counts: the proxy as a whole.
pub const PROXY_WIDE: u64 = 0;

/// The one key `global_rate` counts in single-process mode.
const LOCAL_FLOOD_KEY: &str = "global";

/// The proxy-wide requests per second in single-process mode: what this
/// process counted in `global_rate` over the latest completed second.
pub fn local_proxy_rps(global_rate: &lorica_limits::rate::Rate) -> f64 {
    global_rate.rate(&LOCAL_FLOOD_KEY)
}

/// The proxy-wide requests per second under `--workers`: every worker's
/// requests in the shared region over the latest completed second. The
/// supervisor maps the region too, so it reads the same rate.
pub fn shared_proxy_rps(region: &lorica_shmem::SharedRegion, now_ns: u64) -> f64 {
    PROXY_REQUESTS.rate(region, PROXY_WIDE, now_ns)
}

/// A rate-limit auto-ban a worker decided, on its way to the
/// supervisor, which applies it on every worker and raises its alert
/// (`waf.sock`, see `startup::waf_forward`).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RateLimitBan {
    /// The banned client.
    pub client_ip: String,
    /// The route's `auto_ban_duration_s`.
    pub duration_s: u64,
    /// The violations per second that crossed the route's threshold.
    pub violations_per_s: f64,
}

/// The rate-limit bans a worker decided since its WAF forwarder last
/// drained them; the forwarder sends them to the supervisor every
/// forwarding interval.
#[derive(Debug, Default)]
pub struct RateLimitBanQueue {
    bans: parking_lot::Mutex<Vec<RateLimitBan>>,
}

impl RateLimitBanQueue {
    /// Bans held between two drains at most. A client is banned at most
    /// once per window, so this bounds the distinct clients banned
    /// within one forwarding interval, not a request rate.
    pub const CAPACITY: usize = 1024;

    /// Queue `ban`. Returns `false` when the queue is full and the ban
    /// was dropped; the deciding worker has applied it all the same.
    pub fn push(&self, ban: RateLimitBan) -> bool {
        let mut bans = self.bans.lock();
        if bans.len() >= Self::CAPACITY {
            return false;
        }
        bans.push(ban);
        true
    }

    /// Every queued ban, oldest first, leaving the queue empty.
    pub fn take(&self) -> Vec<RateLimitBan> {
        std::mem::take(&mut *self.bans.lock())
    }
}

/// Parse an operator's address list for the data plane, skipping what
/// the shared parser cannot read.
///
/// The RULE is
/// [`lorica_config::connection_filter::parse_cidr`]: one definition of
/// what an address entry is, shared with the TCP pre-filter, the
/// settings validators and the automation listener. A CIDR is a CIDR,
/// a bare address is its single-host network, and surrounding
/// whitespace is ignored.
///
/// The DISPOSITION is the runtime one: a bad entry is skipped with a
/// WARN naming `field`, and the rest of the list stands. These lists
/// are already stored, so failing the whole reload on one typo would
/// turn a stale settings row into an outage. The validators at the
/// write boundary are where a typo is refused.
///
/// A blank line is whitespace, not a rule somebody lost, so it is
/// dropped without a warning.
pub(crate) fn parse_cidrs_skipping(entries: &[String], field: &str) -> Vec<ipnet::IpNet> {
    entries
        .iter()
        .filter_map(
            |entry| match lorica_config::connection_filter::parse_cidr(entry) {
                Ok(net) => Some(net),
                Err(_) if entry.trim().is_empty() => None,
                Err(reason) => {
                    warn!(field, %reason, "ignoring invalid address entry");
                    None
                }
            },
        )
        .collect()
}

/// Whether the client's `X-Forwarded-For` may name the client of
/// `session`, and its `X-Forwarded-Proto` the scheme: the one rule every
/// reader of those headers goes through (Story 12.8 D-g).
///
/// The header is read when the socket peer is in `trusted_proxies`, and
/// never on a connection whose client address came from a PROXY header,
/// whatever `trusted_proxies` holds: the trusted peer already said who
/// the client is, and stacking a header the client wrote on top of it
/// would let that client choose its own address. A trusted PROXY peer
/// whose header carried no address (`LOCAL`, or none under `optional`)
/// is a direct connection from that peer and follows the rule above.
pub(super) fn forwarded_for_is_trusted(session: &Session, config: &ProxyConfig) -> bool {
    let downstream = session.as_downstream();
    let proxied = downstream
        .digest()
        .and_then(|digest| digest.socket_digest.as_ref())
        .is_some_and(|socket| socket.proxied_from().is_some());
    let peer = downstream
        .client_addr()
        .and_then(|addr| addr.as_inet())
        .map(|addr| addr.ip());
    forwarded_for_trusted_from(peer, proxied, &config.trusted_proxies)
}

/// [`forwarded_for_is_trusted`] on what it reads from the session.
pub(super) fn forwarded_for_trusted_from(
    peer: Option<std::net::IpAddr>,
    proxied: bool,
    trusted_proxies: &[ipnet::IpNet],
) -> bool {
    !proxied
        && peer.is_some_and(|ip| {
            let ip = ip.to_canonical();
            trusted_proxies.iter().any(|net| net.contains(&ip))
        })
}

/// Precompile a route's allow/deny patterns (bare IPs or CIDRs) into
/// `IpNet` ranges once at config-reload time, so `check_ip_allow_deny`
/// does not re-parse every entry on each request (audit hot-path finding).
/// A bare IP becomes a host route (`/32` or `/128`), matching the
/// exact-equality semantics of `ip_matches` for well-formed client IPs.
/// Unparseable patterns are dropped by [`parse_cidrs_skipping`]; the
/// caller keeps the original list's emptiness as the allowlist gate, so
/// an all-malformed allowlist still blocks (fail-closed) rather than
/// degrading to allow-all.
pub(crate) fn compile_ip_patterns(patterns: &[String]) -> Vec<ipnet::IpNet> {
    parse_cidrs_skipping(patterns, "route ip_allowlist / ip_denylist")
}

/// Build the `Location` header value for a `redirect_to` rule.
///
/// When `literal` is true (a path rule explicitly set `redirect_to`),
/// the target is emitted verbatim: the operator picked the exact
/// destination for this matched path, so appending the request path
/// would only produce a broken URL (the Plex `/tesla` case).
///
/// When `literal` is false (route-level `redirect_to`), the request
/// path and query are appended to the target with its trailing `/`
/// trimmed. This is the documented migration-friendly behavior:
/// pointing `old.example.com` at `https://new.example.com/` preserves
/// every subpath.
pub(crate) fn build_redirect_location(
    target: &str,
    req_path: &str,
    req_query: Option<&str>,
    literal: bool,
) -> String {
    if literal {
        return target.to_string();
    }
    let query_suffix = req_query.map(|q| format!("?{q}")).unwrap_or_default();
    let base = target.trim_end_matches('/');
    format!("{base}{req_path}{query_suffix}")
}

/// `location` with every byte outside visible ASCII percent-encoded, the
/// form a `Location` header carries.
///
/// A redirect target can hold UTF-8: a request path may (the parser
/// keeps a UTF-8 target), and so may a `redirect_to` the API accepted.
/// `http` refuses such text in a header value built from a string since
/// 1.6, which failed the redirect. A URI is ASCII (RFC 3986), and for a
/// path or a query this is the form a browser gives the raw text itself
/// (the WHATWG URL serializer), so the client lands where it did when
/// the bytes went out raw. A host is not serialized that way: a browser
/// writes a host outside ASCII as punycode (`xn--`), not as percent
/// escapes. A WHATWG URL parser percent-decodes a host before its IDNA
/// step, so a browser still reaches the same domain from the escaped
/// form; a client with a stricter parser may refuse it. `%` is left
/// alone, so what was already encoded stays as it was. The result is
/// always a valid header value.
pub(crate) fn ascii_location(location: &str) -> Cow<'_, str> {
    if location.bytes().all(|b| b.is_ascii_graphic()) {
        return Cow::Borrowed(location);
    }
    const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(location.len() + 16);
    for b in location.bytes() {
        if b.is_ascii_graphic() {
            encoded.push(char::from(b));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX_DIGITS[usize::from(b >> 4)]));
            encoded.push(char::from(HEX_DIGITS[usize::from(b & 0x0F)]));
        }
    }
    Cow::Owned(encoded)
}

/// Where an ACME CA fetches an HTTP-01 challenge token (RFC 8555
/// section 8.3).
pub(crate) const ACME_CHALLENGE_PATH_PREFIX: &str = "/.well-known/acme-challenge/";

/// Whether `path` is an ACME HTTP-01 challenge both as sent and once
/// normalised the way a backend may read it
/// ([`lorica_config::route_selection::normalised_path`]), which is what
/// exempts it from the HTTPS redirect: the CA fetches it over plain
/// HTTP. Judged on the raw path alone, a path under the prefix that a
/// backend reads as another resource would skip the redirect and be
/// served in clear text.
pub(crate) fn is_acme_challenge_path(path: &str) -> bool {
    path.starts_with(ACME_CHALLENGE_PATH_PREFIX)
        && lorica_config::route_selection::normalised_path(path)
            .starts_with(ACME_CHALLENGE_PATH_PREFIX)
}

impl LoricaProxy {
    /// Persist a `WafEvent` to the SQLite-backed `LogStore`.
    ///
    /// No-op while no log store is open in this process. The event is handed to
    /// the background log writer queue (backlog #24): the hot path
    /// never touches SQLite. Persistence failures surface from the
    /// writer thread as a `warn!` per batch plus
    /// `lorica_waf_event_persist_failed_total` (keeping the v1.5.1
    /// audit L-6 guarantee that the trail never breaks silently);
    /// queue overflow bumps `lorica_log_write_dropped_total{kind="waf"}`.
    /// The proxy keeps serving regardless ; the in-memory ring buffer +
    /// Prometheus category counters still surface the events, only
    /// the persistent forensics trail is shed.
    pub(super) fn persist_waf_event(&self, ev: &lorica_waf::WafEvent) {
        if let Some(writer) = self.log_store.writer() {
            writer.enqueue_waf(ev.clone());
        }
        // Story 9.8: offer the event to the log-export sinks. WAF
        // events are emitted from several stages, some pre-route with
        // no request ctx in scope, so no trace context is attached;
        // the access-log record for the same request carries the
        // trace correlation.
        lorica_api::log_sinks::publish_waf(ev, None, None);
    }

    /// Record that a request body crossed `ctx.waf_body_scan_max`
    /// while the route's WAF was in Detection mode (v1.5.1 audit H-2).
    ///
    /// Idempotent per request via `ctx.waf_body_truncated` so that a
    /// streaming chunked body that produces N chunks past the cap
    /// emits exactly one `WafEvent` (rather than spamming the
    /// dashboard with one event per chunk). Mirrors ModSecurity's
    /// `ProcessPartial` action and AWS WAF's `Continue`
    /// oversize-handling : the request proceeds with whatever the
    /// scanner already buffered (the first `ctx.waf_body_scan_max`
    /// bytes), but the operator gets a first-class signal in the
    /// WAF event log so they can decide to flip the route to
    /// Blocking or raise the cap.
    pub(super) fn record_waf_body_truncated(
        &self,
        ctx: &mut RequestCtx,
        route_id: &str,
        route_hostname: &str,
        observed_size: u64,
    ) {
        if ctx.waf_body_truncated {
            return;
        }
        ctx.waf_body_truncated = true;
        let cap = ctx.waf_body_scan_max;

        warn!(
            received = observed_size,
            cap = cap,
            route_id = route_id,
            "request body exceeds WAF scan window (partial scan, detection mode)"
        );

        lorica_api::metrics::record_waf_event("protocol_violation", "detected");
        lorica_api::metrics::inc_waf_body_scan_outcome("truncated");
        self.waf_counts
            .entry(("protocol_violation".to_string(), "detected".to_string()))
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Ordering::Relaxed);

        let ev = lorica_waf::WafEvent {
            rule_id: 0,
            description: format!(
                "request body ({observed_size} bytes) exceeded WAF scan window ({cap} bytes); partial scan only"
            ),
            category: lorica_waf::RuleCategory::ProtocolViolation,
            severity: 5,
            matched_field: "body_size".to_string(),
            matched_value: observed_size.to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            client_ip: ctx.client_ip.as_deref().unwrap_or("-").to_string(),
            route_hostname: route_hostname.to_string(),
            action: "detected".to_string(),
        };
        self.persist_waf_event(&ev);
    }

    /// Record that the node-wide scan budget refused this request's
    /// body, which is why it was forwarded unscanned (Story 10.6 AC
    /// #7, the `ScanSkippedBudget` event).
    ///
    /// Idempotent per request via `ctx.waf_body_scan_skipped_budget`,
    /// for the same reason its neighbour
    /// [`Self::record_waf_body_truncated`] is: a chunked body would
    /// otherwise produce one event per chunk.
    ///
    /// The action reads `skipped`, not `detected` or `blocked`: no
    /// rule fired and nothing was refused, the node declined to look.
    /// That distinction is the whole value of the event, because the
    /// operator reading it has a scan gap to size, not an attack to
    /// investigate.
    pub(super) fn record_waf_body_scan_skipped_budget(
        &self,
        ctx: &mut RequestCtx,
        route_id: &str,
        route_hostname: &str,
        observed_size: u64,
    ) {
        if ctx.waf_body_scan_skipped_budget {
            return;
        }
        ctx.waf_body_scan_skipped_budget = true;

        warn!(
            received = observed_size,
            budget = crate::proxy_wiring::waf_body_budget().ceiling(),
            route_id = route_id,
            "WAF scan buffer budget exhausted; request forwarded unscanned"
        );

        lorica_api::metrics::record_waf_event("protocol_violation", "skipped");
        lorica_api::metrics::inc_waf_body_scan_outcome("skipped_budget");
        self.waf_counts
            .entry(("protocol_violation".to_string(), "skipped".to_string()))
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Ordering::Relaxed);

        let ev = lorica_waf::WafEvent {
            rule_id: 0,
            description: format!(
                "request body ({observed_size} bytes) not scanned: the node-wide WAF scan buffer budget was exhausted; request forwarded"
            ),
            category: lorica_waf::RuleCategory::ProtocolViolation,
            severity: 5,
            matched_field: "body_size".to_string(),
            matched_value: observed_size.to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            client_ip: ctx.client_ip.as_deref().unwrap_or("-").to_string(),
            route_hostname: route_hostname.to_string(),
            action: "skipped".to_string(),
        };
        self.persist_waf_event(&ev);
    }

    /// Write a terminal HTML error response and end the request (audit H-10
    /// dedup).
    ///
    /// Renders the branded error page via [`render_error_body`] (per-route
    /// `error_page_html` override when provided, default Lorica page
    /// otherwise), sets `Content-Type` / `Content-Length`, writes the
    /// response header and body, and returns `Ok(true)` so `request_filter`
    /// call sites can `return` the call directly to stop the proxy pipeline.
    /// Write failures propagate as `Err`, exactly like the inline blocks
    /// this helper replaced.
    ///
    /// The host header shown on the error page is always derived from the
    /// downstream request via `extract_host`, which is what every former
    /// inline block did.
    ///
    /// `extra_headers` are inserted BEFORE `Content-Type`, preserving the
    /// exact wire order of the rate-limit 429 sites (`Retry-After`,
    /// `X-RateLimit-Reset`) that the e2e suites pin. Pass `&[]` when no
    /// extra headers are needed.
    pub(super) async fn write_error_response(
        &self,
        session: &mut Session,
        status: u16,
        request_id: &str,
        error_page_html: Option<&str>,
        reason: &str,
        extra_headers: &[(&'static str, String)],
    ) -> Result<bool> {
        let host_header: String = extract_host(session.req_header()).to_string();
        let body: String =
            render_error_body(status, request_id, &host_header, error_page_html, reason);
        let mut header = lorica_http::ResponseHeader::build(status, None)?;
        for (name, value) in extra_headers {
            header.insert_header(*name, value.as_str())?;
        }
        header.insert_header("Content-Type", "text/html; charset=utf-8")?;
        header.insert_header("Content-Length", body.len().to_string())?;
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session
            .write_response_body(Some(bytes::Bytes::from(body)), true)
            .await?;
        Ok(true)
    }
}

/// The slowloris threshold in milliseconds: the smallest strictly-positive
/// of the route's `slowloris_threshold_ms` and the global
/// `header_timeout_s`, `0` when both are off.
///
/// Computed in `u64`: `header_timeout_s` is bounded by the API but not by
/// an import or a replicated blob, and the `i32` product this replaced
/// wrapped negative past `i32::MAX` and refused every request.
fn effective_slowloris_ms(route_threshold_ms: i32, header_timeout_s: u32) -> u64 {
    let route_ms = u64::try_from(route_threshold_ms).unwrap_or(0);
    let global_ms = u64::from(header_timeout_s) * 1000;
    match (route_ms, global_ms) {
        (0, g) => g,
        (r, 0) => r,
        (r, g) => r.min(g),
    }
}

/// `Retry-After` advised on an AI-bot 403 (both the verified-Deny
/// and the spoofed-Deny arms). 24 h - an AI training crawler has no
/// business retrying the same denied route faster than once a day.
const AI_BOT_DENY_RETRY_AFTER_SECS: u64 = 86_400;

/// Verdict produced by `check_ai_bot`'s per-Verification dispatch
/// step, then mapped to a terminal response (or a fall-through)
/// based on the per-route policy and the spoofed-fallback chain.
enum AiBotVerdict {
    /// Apply the per-route `ai_bot_policy`. `verified` distinguishes
    /// a POSITIVELY verified identity (rDNS cache-hit + suffix match,
    /// or peer IP inside the vendor CIDR list) from a fail-open
    /// pass (rDNS cache-miss, resolver absent, no peer IP) or a
    /// `UaOnly` crawler. Only `verified == true` (non-`UaOnly`) is
    /// allowed to launder the `X-Lorica-Verified-Bot` trust header
    /// upstream ; the fail-open paths must stage nothing, otherwise
    /// an attacker spoofing a verified crawler UA from a rotating IP
    /// would forge that header (Story 8.2 audit fix).
    ApplyPolicy { verified: bool },
    /// Verification failed (rDNS suffix mismatch / IP outside the
    /// vendor CIDR list) - apply the spoofed-fallback.
    Spoofed,
}

/// Stage `X-Lorica-Verified-Bot` + `X-Lorica-Bot-Verification`
/// headers for the upstream-injection loop (Story 8.2 AC #11).
/// Gated by the global `ai_bot_inject_headers` setting.
///
/// Header staging is gated on ACTUAL verification (Story 8.2 audit
/// fix), not merely on reaching this stage:
/// - `UaOnly` crawler: stage ONLY the kind header
///   (`X-Lorica-Bot-Verification: ua_only`). No verified-bot header
///   because UA-only identity is forgeable by definition.
/// - non-`UaOnly`, `verified == true` (rDNS suffix-confirmed or peer
///   IP inside the vendor CIDR list): stage both the
///   `X-Lorica-Verified-Bot` name header and the kind header.
/// - non-`UaOnly`, `verified == false` (rDNS fail-open: cache-miss,
///   resolver absent, or no peer IP): stage NOTHING. Verification
///   did not actually happen, so laundering the trust header here
///   would let an attacker spoofing a verified crawler UA from a
///   rotating IP forge `X-Lorica-Verified-Bot` upstream.
fn stage_verified_bot_headers(
    ctx: &mut RequestCtx,
    crawler: &MergedCrawler,
    config: &ProxyConfig,
    verified: bool,
) {
    if !config.ai_bot_inject_headers {
        return;
    }
    ctx.ai_bot_inject
        .extend(verified_bot_headers(crawler, verified));
}

/// Pure header-staging decision for [`stage_verified_bot_headers`],
/// split out so the verification gate is unit-testable without
/// constructing a full `RequestCtx` / `ProxyConfig`. See
/// [`stage_verified_bot_headers`] for the per-arm rationale.
fn verified_bot_headers(crawler: &MergedCrawler, verified: bool) -> Vec<(String, String)> {
    let kind = crawler.verification.kind_str();
    match crawler.verification {
        MergedVerification::UaOnly => {
            vec![("X-Lorica-Bot-Verification".to_string(), kind.to_string())]
        }
        _ if verified => vec![
            ("X-Lorica-Verified-Bot".to_string(), crawler.name.clone()),
            ("X-Lorica-Bot-Verification".to_string(), kind.to_string()),
        ],
        // Fail-open, unverified non-UaOnly: stage nothing.
        _ => Vec::new(),
    }
}

/// `request_filter` stage helpers (audit H-8).
///
/// Each method wraps exactly one sequential check block of the filter
/// pipeline, preserving the original code, ordering, and side effects.
/// Convention: `Ok(Some(handled))` means the request was fully handled
/// (a terminal response was written) and `request_filter` must return
/// `Ok(handled)` immediately; `Ok(None)` means fall through to the
/// next stage.
impl LoricaProxy {
    /// Stage: bot-protection cross-cutting endpoints (v1.4.0 Epic 3
    /// story 3.5). Triggers on the two Lorica-handled paths below the
    /// `/lorica/bot/` namespace: POST `/lorica/bot/solve` (verify a
    /// submitted PoW / captcha, issue verdict cookie) and GET
    /// `/lorica/bot/captcha/{nonce}` (serve the captcha PNG). Both are
    /// route-independent: the stashed entry carries the route_id the
    /// cookie gets bound to, and the captcha nonce is self-scoped.
    /// The solve path binds the verdict to the client address the
    /// client-IP stage resolved, the one the challenge-render path saw.
    /// Terminal: handler-defined status, or 503 when the client address
    /// is unavailable on the solve path.
    pub(super) async fn check_bot_endpoints(
        &self,
        session: &mut Session,
        ctx: &RequestCtx,
    ) -> Result<Option<bool>> {
        let path: String = session.req_header().uri.path().to_owned();
        if crate::bot::is_bot_solve_path(&path) {
            let client_ip = ctx.client_ip_addr;
            let now_secs = chrono::Utc::now().timestamp();
            let secret = lorica_challenge::secret::handle();
            let secret_ref = secret.as_deref();
            if let Some(ip) = client_ip {
                return bot_handlers::handle_solve(
                    session,
                    &self.bot_engine,
                    secret_ref,
                    ip,
                    now_secs,
                )
                .await
                .map(Some);
            }
            // No client address is exotic but real (tests,
            // non-TCP transports). Fail closed so we never
            // issue a cookie to a request we cannot attribute.
            let msg = "client address unavailable";
            let mut header = ResponseHeader::build(503, None)?;
            header.insert_header("Content-Type", "text/plain; charset=utf-8")?;
            header.insert_header("Content-Length", msg.len().to_string())?;
            session
                .write_response_header(Box::new(header), false)
                .await?;
            session
                .write_response_body(Some(bytes::Bytes::from_static(msg.as_bytes())), true)
                .await?;
            return Ok(Some(true));
        }
        if let Some(nonce) = crate::bot::parse_bot_captcha_path(&path) {
            return bot_handlers::handle_captcha_image(session, &self.bot_engine, nonce)
                .await
                .map(Some);
        }
        Ok(None)
    }

    /// Stage: global connection limit. Triggers when
    /// `max_global_connections > 0` and the live connection count has
    /// reached it. Terminal: 503.
    pub(super) async fn check_global_connection_limit(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        config: &ProxyConfig,
    ) -> Result<Option<bool>> {
        if config.max_global_connections > 0 {
            let current = self.active_connections.load(Ordering::Relaxed);
            if current >= config.max_global_connections as u64 {
                ctx.block_reason = Some("global connection limit".to_string());
                // No route matched yet at this stage, so no per-route
                // override is consultable: always render the default page.
                return self
                    .write_error_response(
                        session,
                        503,
                        &ctx.request_id,
                        None,
                        "Global connection limit exceeded",
                        &[],
                    )
                    .await
                    .map(Some);
            }
        }
        Ok(None)
    }

    /// Stage: client IP resolution (never terminal), run before every
    /// stage that can answer the request. Derives the effective client
    /// IP - the connection's client address (the socket peer, or the
    /// address a trusted PROXY header carried), or the X-Forwarded-For
    /// entry [`forwarded_client`] attributes the request to when
    /// [`forwarded_for_is_trusted`] admits the connection - stamps
    /// `ctx.client_ip`, `ctx.client_ip_addr`, `ctx.is_xff`,
    /// `ctx.xff_proxy_ip`, `ctx.forwarded_proto` (read under the same
    /// rule) and `ctx.source`, and returns the IP string every later
    /// check keys on.
    pub(super) fn resolve_client_ip(
        &self,
        session: &Session,
        ctx: &mut RequestCtx,
        config: &ProxyConfig,
    ) -> Option<String> {
        let req = session.req_header();
        let peer = session
            .as_downstream()
            .client_addr()
            .and_then(|addr| addr.as_inet())
            .map(|addr| addr.ip());
        let forwarding_trusted = forwarded_for_is_trusted(session, config);
        let client = peer.map(|peer| {
            if forwarding_trusted {
                forwarded_client(peer, req, &config.trusted_proxies)
            } else {
                ForwardedClient::peer(peer)
            }
        });

        // Store client IP and source in context for access logging.
        // Every later per-request consumer (whitelist, blocklist, GeoIP,
        // bot protection) reuses `ctx.client_ip_addr` instead of
        // re-parsing the string form (audit #41f).
        let check_ip = client.map(|client| client.ip.to_string());
        ctx.client_ip = check_ip.clone();
        ctx.client_ip_addr = client.map(|client| client.ip);
        ctx.is_xff = client.is_some_and(|client| client.via_forwarded_for);
        ctx.xff_proxy_ip = if ctx.is_xff {
            peer.map(|peer| peer.to_string())
        } else {
            None
        };
        ctx.forwarded_proto = if forwarding_trusted {
            forwarded_proto(req)
        } else {
            None
        };
        ctx.source = req
            .headers
            .get("x-lorica-source")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        check_ip
    }

    /// Stage: WAF ban list + global IP blocklist (pre-route). Triggers
    /// when the client IP carries an unexpired auto-ban or matches the
    /// IP blocklist; the caller skips this stage entirely for
    /// whitelisted IPs. Terminal: 403 (both variants).
    pub(super) async fn check_ban_and_blocklist(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        ip: &str,
    ) -> Result<Option<bool>> {
        let banned = if let Some(entry) = self.ban_list.get(ip) {
            let rec = entry.value();
            if rec.banned_at.elapsed() >= Duration::from_secs(rec.duration_s) {
                drop(entry);
                // Ban expired - lazy cleanup
                self.ban_list.remove(ip);
                false
            } else {
                true
            }
        } else {
            false
        };
        if banned {
            ctx.block_reason = Some("IP banned".to_string());
            // Pre-route stage: no route override consultable.
            return self
                .write_error_response(session, 403, &ctx.request_id, None, "IP banned", &[])
                .await
                .map(Some);
        }

        let blocklisted = ctx
            .client_ip_addr
            .as_ref()
            .is_some_and(|addr| self.waf_engine.ip_blocklist().is_blocked(addr));
        if blocklisted {
            warn!(
                ip = %ip,
                "request blocked by IP blocklist"
            );
            ctx.waf_blocked = true;
            // Record as WAF event + Prometheus metric + persist
            let req = session.req_header();
            let path = req.uri.path();
            let host_val = extract_host(req);
            self.waf_engine.record_blocklist_event(ip, host_val, path);
            lorica_api::metrics::record_waf_event("ip_blocklist", "blocked");
            self.waf_counts
                .entry(("ip_blocklist".to_string(), "blocked".to_string()))
                .or_insert_with(|| AtomicU64::new(0))
                .fetch_add(1, Ordering::Relaxed);
            let ev = lorica_waf::WafEvent {
                rule_id: 0,
                description: format!("IP {ip} blocked by IP blocklist"),
                category: lorica_waf::RuleCategory::IpBlocklist,
                severity: 5,
                matched_field: "client_ip".to_string(),
                matched_value: ip.to_string(),
                timestamp: chrono::Utc::now().to_rfc3339(),
                client_ip: ip.to_string(),
                route_hostname: {
                    let h = extract_host(req);
                    if h.is_empty() {
                        "-"
                    } else {
                        h
                    }
                }
                .to_string(),
                action: "blocked".to_string(),
            };
            self.persist_waf_event(&ev);
            // Pre-route stage: no route override consultable.
            return self
                .write_error_response(session, 403, &ctx.request_id, None, "IP blocked", &[])
                .await
                .map(Some);
        }
        Ok(None)
    }

    /// Stage: WebSocket gate. Triggers when the route has
    /// `websocket_enabled = false` and the request carries an
    /// `Upgrade: websocket` header. Terminal: 403.
    pub(super) async fn check_websocket_gate(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
    ) -> Result<Option<bool>> {
        if !entry.route.websocket_enabled {
            if let Some(upgrade) = session.req_header().headers.get("upgrade") {
                if upgrade
                    .to_str()
                    .unwrap_or("")
                    .eq_ignore_ascii_case("websocket")
                {
                    ctx.block_reason = Some("WebSocket disabled".to_string());
                    return self
                        .write_error_response(
                            session,
                            403,
                            &ctx.request_id,
                            entry.route.error_page_html.as_deref(),
                            "WebSocket upgrades disabled on this route",
                            &[],
                        )
                        .await
                        .map(Some);
                }
            }
        }
        Ok(None)
    }

    /// Stage: route-level redirects. Covers the force-HTTPS redirect
    /// (skipped for ACME challenge paths, which must stay on HTTP) and
    /// the hostname redirect (`redirect_hostname`), which
    /// `ctx.request_host`, the request's host as routes are looked up,
    /// already names or not. The scheme of a plain-HTTP connection is
    /// the one a trusted proxy reported (`ctx.forwarded_proto`).
    /// Terminal: 301.
    pub(super) async fn check_route_redirects(
        &self,
        session: &mut Session,
        ctx: &RequestCtx,
        entry: &RouteEntry,
    ) -> Result<Option<bool>> {
        let host = ctx.request_host.as_str();
        let req = session.req_header();
        let path = req.uri.path();

        // Force HTTPS redirect (skip for ACME challenges - must stay HTTP)
        if entry.route.force_https && !is_acme_challenge_path(path) {
            let is_tls = session
                .digest()
                .and_then(|d| d.ssl_digest.as_ref())
                .is_some();
            let scheme = if is_tls {
                "https"
            } else {
                ctx.forwarded_proto.unwrap_or("http")
            };
            if scheme != "https" {
                let redir_host = extract_host(req);
                let redir_path = req.uri.path();
                let redir_query = req.uri.query().map(|q| format!("?{q}")).unwrap_or_default();
                let location = format!("https://{redir_host}{redir_path}{redir_query}");
                let mut header = lorica_http::ResponseHeader::build(301, None)?;
                header.insert_header("Location", &*ascii_location(&location))?;
                session
                    .write_response_header(Box::new(header), true)
                    .await?;
                return Ok(Some(true));
            }
        }

        // Hostname redirect
        if let Some(ref target) = entry.route.redirect_hostname {
            if !lorica_config::route_selection::same_name(host, target) {
                let redir_path = req.uri.path();
                let redir_query = req.uri.query().map(|q| format!("?{q}")).unwrap_or_default();
                let scheme = ctx.forwarded_proto.unwrap_or("https");
                let location = format!("{scheme}://{target}{redir_path}{redir_query}");
                let mut header = lorica_http::ResponseHeader::build(301, None)?;
                header.insert_header("Location", &*ascii_location(&location))?;
                session
                    .write_response_header(Box::new(header), true)
                    .await?;
                return Ok(Some(true));
            }
        }
        Ok(None)
    }

    /// Stage: structured per-route token-bucket rate limit. Runs after
    /// ban/blocklist and redirects so that an abusive client is
    /// rejected before we touch WAF / mtls / forward_auth. See design
    /// § 6 and `lorica_limits::token_bucket::AuthoritativeBucket`.
    /// Whitelisted IPs bypass the limiter (same policy as WAF ban
    /// checks - an operator who added an IP to the whitelist has made
    /// a deliberate trust decision). Terminal: 429 with `Retry-After`.
    /// Record one rate-limit violation by `ip` and decide whether it
    /// earns `ip` a ban. Returns the violations per second that crossed
    /// `ban_threshold` when it does.
    ///
    /// The rate is that of the latest completed
    /// [`RATE_LIMIT_VIOLATION_WINDOW`]. Single-process mode counts in
    /// `rate_violations` and bans on every violation past the threshold.
    /// Worker mode counts in the shared region, so the rate is the
    /// client's on every worker together; every worker then sees the
    /// crossing, and only the one that takes the completed window
    /// returns a ban, so the ban is requested once. `now_ns` is
    /// [`lorica_shmem::now_ns`] and only worker mode reads it.
    pub fn rate_limit_violation_earns_ban(
        &self,
        ip: &str,
        ban_threshold: u32,
        now_ns: u64,
    ) -> Option<f64> {
        let Some(region) = self.shmem else {
            let violation_key = format!("violation:{ip}");
            self.rate_violations.observe(&violation_key, 1);
            let violations = self.rate_violations.rate(&violation_key);
            return (violations > ban_threshold as f64).then_some(violations);
        };
        let client = ip_to_shmem_key(ip);
        if !RATE_LIMIT_VIOLATIONS.observe(region, client, now_ns) {
            lorica_api::metrics::inc_rate_limit_auto_ban_uncounted();
        }
        let violations = RATE_LIMIT_VIOLATIONS.rate(region, client, now_ns);
        (violations > ban_threshold as f64
            && RATE_LIMIT_VIOLATIONS.take_completed(region, client, now_ns))
        .then_some(violations)
    }

    /// Count one request toward the proxy-wide rate the flood defence
    /// weighs. Single-process mode counts every request in
    /// `global_rate`, as it always did. Worker mode counts in the shared
    /// region, so the rate is every worker's together, and only while
    /// the defence is on (`flood_threshold_rps > 0`): every worker adds
    /// to the same key, which is not worth contending for nothing.
    pub fn count_request_for_flood_defence(&self, flood_threshold_rps: u32, now_ns: u64) {
        match self.shmem {
            None => {
                self.global_rate.observe(&LOCAL_FLOOD_KEY, 1);
            }
            Some(region) => {
                if flood_threshold_rps > 0 {
                    PROXY_REQUESTS.observe(region, PROXY_WIDE, now_ns);
                }
            }
        }
    }

    /// Requests per second the whole proxy received over the latest
    /// completed second: this process's in single-process mode, every
    /// worker's together in worker mode.
    pub fn proxy_wide_rps(&self, now_ns: u64) -> f64 {
        match self.shmem {
            None => local_proxy_rps(&self.global_rate),
            Some(region) => shared_proxy_rps(region, now_ns),
        }
    }

    /// Tokens a per-IP rate-limited request costs under the adaptive
    /// flood defence: 1, or `flood_threshold_rps / flood_strict_rps`
    /// rounded while [`Self::proxy_wide_rps`] is above the threshold.
    pub fn flood_cost(&self, config: &ProxyConfig, now_ns: u64) -> u32 {
        // Off: the rate is not even read.
        if config.flood_threshold_rps == 0
            || !lorica_api::security_summary::flood_defence_engaged(
                config.flood_threshold_rps,
                self.proxy_wide_rps(now_ns),
            )
        {
            return 1;
        }
        let strict = if config.flood_strict_rps > 0 {
            config.flood_strict_rps
        } else {
            config.flood_threshold_rps / 2
        };
        if strict > 0 && config.flood_threshold_rps > strict {
            ((config.flood_threshold_rps as f64 / strict as f64).round() as u32).max(1)
        } else {
            1
        }
    }

    /// Ban `ip` for `ban_duration_s` (the route's `auto_ban_duration_s`)
    /// after [`Self::rate_limit_violation_earns_ban`] said so.
    ///
    /// The ban holds on this process at once. Single-process mode raises
    /// the alert here. A worker has no alert sender and its ban list is
    /// its own, so it queues the ban for the supervisor, which applies it
    /// on every worker and raises the alert once.
    pub fn ban_for_rate_limit_abuse(&self, ip: &str, ban_duration_s: i32, violations: f64) {
        self.ban_list.insert(
            ip.to_string(),
            lorica_api::ban::BanRecord {
                banned_at: Instant::now(),
                duration_s: ban_duration_s as u64,
                reason: lorica_api::ban::BanReason::RateLimit,
            },
        );
        warn!(
            ip = %ip,
            violations = %violations,
            ban_duration_s = %ban_duration_s,
            "IP auto-banned for rate limit abuse"
        );
        if let Some(ref sender) = self.alert_sender {
            sender.send(crate::alerts::ip_banned(
                ip,
                crate::alerts::BanCause::RateLimitAbuse,
                violations,
                ban_duration_s,
            ));
        }
        if self.shmem.is_some() {
            let queued = self.rate_limit_bans.push(RateLimitBan {
                client_ip: ip.to_string(),
                duration_s: ban_duration_s as u64,
                violations_per_s: violations,
            });
            if !queued {
                warn!(
                    ip = %ip,
                    "rate-limit auto-ban queue full; this ban holds on this worker only"
                );
            }
        }
    }

    pub(super) async fn check_structured_rate_limit(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
        is_whitelisted: bool,
        config: &ProxyConfig,
    ) -> Result<Option<bool>> {
        if is_whitelisted {
            return Ok(None);
        }
        // Story 8.10 AC #3. Single admission path: the structured
        // `rate_limit` struct wins, and a legacy `rate_limit_rps` route is
        // synthesised into an equivalent token bucket. This stage runs
        // before backend selection records the matched path rule, so the
        // rule is matched here too: a rule that sets its own rate limit
        // (AC #5) is enforced with its own bucket.
        let Some((rule, rl)) =
            super::rate_limit::resolve_request_limit(&entry.route, session.req_header().uri.path())
        else {
            return Ok(None);
        };

        let client_ip = ctx.client_ip_addr.and(ctx.client_ip.as_deref());
        let key = super::rate_limit::bucket_key(
            &entry.route.id,
            rule,
            &rl,
            super::rate_limit::scope_key(&rl, client_ip),
        );

        // Story 8.10 AC #2. Adaptive flood defense: while the proxy-wide
        // RPS is above `flood_threshold_rps`, tighten per-IP admission by
        // charging extra tokens per request. The cost multiplier is
        // `flood_threshold_rps / flood_strict_rps`, so the default
        // `flood_strict_rps = flood_threshold_rps / 2` doubles the cost -
        // the token-bucket equivalent of the historical 0.5x "halve the
        // limit" factor. Only PerIp buckets are tightened, matching the
        // legacy per-IP-only semantics.
        let now_ns = lorica_shmem::now_ns();
        let cost = if rl.scope == lorica_config::models::RateLimitScope::PerIp {
            self.flood_cost(config, now_ns)
        } else {
            1
        };
        let admitted = self.rate_limit_buckets.try_consume(&key, &rl, cost, now_ns);

        // Rate-limit response headers (kept even when admitted, matching
        // the legacy per-route behaviour the e2e suite pins): the reported
        // limit is the steady refill rate (or the capacity for a one-shot
        // bucket) and remaining is the live token count.
        let reported_limit = if rl.refill_per_sec > 0 {
            rl.refill_per_sec
        } else {
            rl.capacity
        };
        let remaining = self
            .rate_limit_buckets
            .remaining_tokens(&key, now_ns)
            .unwrap_or(0)
            .max(0);
        let used = (reported_limit as f64 - remaining as f64).max(0.0);
        ctx.rate_limit_info = Some((reported_limit, used));

        if admitted {
            return Ok(None);
        }

        ctx.block_reason = Some("rate limited".to_string());

        // Story 8.10 AC #4. Auto-ban escalation now lives on the unified
        // path, so a route using the structured config (or a legacy config
        // routed through the shim) still escalates repeat offenders.
        if let (Some(ban_threshold), Some(ip)) =
            (entry.route.auto_ban_threshold, ctx.client_ip.as_deref())
        {
            if let Some(violations) =
                self.rate_limit_violation_earns_ban(ip, ban_threshold, lorica_shmem::now_ns())
            {
                self.ban_for_rate_limit_abuse(ip, entry.route.auto_ban_duration_s, violations);
            }
        }

        // Retry-After in seconds. A refill rate >= 1 tok/s refills one
        // token in <= 1 s; a zero refill is a one-shot bucket, so advise a
        // generous 60 s backoff instead of a tight retry loop.
        let retry_after: u64 = if rl.refill_per_sec >= 1 { 1 } else { 60 };
        let reset_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + 1;
        self.write_error_response(
            session,
            429,
            &ctx.request_id,
            entry.route.error_page_html.as_deref(),
            "Rate limit exceeded",
            &[
                ("Retry-After", retry_after.to_string()),
                ("X-RateLimit-Reset", reset_ts.to_string()),
            ],
        )
        .await
        .map(Some)
    }

    /// Stage: mTLS client verification. Runs before forward_auth so a
    /// request that failed to present a valid client cert is rejected
    /// cheaply (no auth sub-request spawned). The listener accepted the
    /// chain against the union of every mTLS route's CA; this verifies
    /// it against THIS route's CA, then applies presence and the
    /// per-route org allowlist. Terminal: 495 (cert error) / 496 (cert
    /// required), the semi-standard Nginx codes that don't collide with
    /// our other rejection paths, or 421 when the connection was opened
    /// for another host (`mtls_refusal_status`).
    pub(super) async fn check_mtls(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
    ) -> Result<Option<bool>> {
        if let Some(ref enforcer) = entry.mtls_enforcer {
            let verdict = {
                let ssl = downstream_ssl_digest(session);
                mtls_refusal_status(
                    enforcer,
                    route_client_cert(ssl, enforcer),
                    HandshakeName::of(ssl),
                    &ctx.request_host,
                )
            };
            if let Some(status) = verdict {
                ctx.block_reason = Some(format!("mtls rejected ({status})"));
                let message = match status {
                    496 => "SSL certificate required",
                    495 => "SSL certificate error",
                    421 => "Misdirected request",
                    _ => "Forbidden",
                };
                return self
                    .write_error_response(
                        session,
                        status,
                        &ctx.request_id,
                        entry.route.error_page_html.as_deref(),
                        message,
                        &[],
                    )
                    .await
                    .map(Some);
            }
        }
        Ok(None)
    }

    /// Stage: forward authentication. Gates the request on an external
    /// auth service (Authelia / Authentik / Keycloak / oauth2-proxy).
    /// Runs after route match but before header/canary/path rules so a
    /// denied request never leaks into the backend-selection phase.
    /// On Allow, stashes the harvested response headers in
    /// `ctx.forward_auth_inject`. Terminal: auth-service status (deny /
    /// redirect), or 503 when the auth service is unreachable
    /// (fail-closed).
    pub(super) async fn check_forward_auth(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
    ) -> Result<Option<bool>> {
        if let Some(ref fa_cfg) = entry.route.forward_auth {
            // Detect TLS from the downstream socket, not HTTP version:
            // h2c (HTTP/2 over plaintext) would otherwise be reported
            // as https to the auth service, which is misleading and
            // may trigger redirect loops.
            let is_tls = session
                .digest()
                .and_then(|d| d.ssl_digest.as_ref())
                .is_some();
            let scheme = if is_tls { "https" } else { "http" };
            let req = session.req_header();
            let outcome = run_forward_auth_keyed(
                fa_cfg,
                req,
                ctx.client_ip.as_deref(),
                scheme,
                &entry.route.id,
                &self.verdict_cache,
            )
            .await;
            match outcome {
                ForwardAuthOutcome::Allow { response_headers } => {
                    ctx.forward_auth_inject = response_headers;
                }
                ForwardAuthOutcome::Deny {
                    status,
                    headers,
                    body,
                } => {
                    ctx.block_reason = Some(format!("forward auth denied ({status})"));
                    let mut resp_header = ResponseHeader::build(status, None)?;
                    // As bytes, which `from_bytes` checks again on the
                    // way in: a value it refuses is skipped.
                    for (name, value) in &headers {
                        let _ = resp_header.insert_header(name.clone(), value.as_slice());
                    }
                    let _ = resp_header.insert_header("Content-Length", body.len().to_string());
                    session
                        .write_response_header(Box::new(resp_header), false)
                        .await?;
                    session
                        .write_response_body(Some(bytes::Bytes::from(body)), true)
                        .await?;
                    return Ok(Some(true));
                }
                ForwardAuthOutcome::FailClosed { reason } => {
                    tracing::warn!(
                        route_id = %entry.route.id,
                        reason = %reason,
                        "forward auth fail-closed"
                    );
                    ctx.block_reason = Some(format!("forward auth error: {reason}"));
                    return self
                        .write_error_response(
                            session,
                            503,
                            &ctx.request_id,
                            entry.route.error_page_html.as_deref(),
                            "Authentication service unavailable",
                            &[],
                        )
                        .await
                        .map(Some);
                }
            }
        }
        Ok(None)
    }

    /// Stage: backend selection (never terminal). Applies, in order:
    /// header rule matching (first match wins, sets the backend
    /// override before path rules so a later path rule with its own
    /// `backend_ids` can still take precedence - "more specific
    /// wins"), the canary traffic split (only when no earlier phase
    /// already set `matched_backends`), and path rule matching (first
    /// match wins, overrides the route snapshot).
    pub(super) fn apply_backend_selection(
        &self,
        session: &Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
    ) {
        let req = session.req_header();
        let path = req.uri.path();

        // Header rule matching (first match wins; sets backend override
        // before path rules so a later path rule with its own backend_ids
        // can still take precedence - "more specific wins"). Also
        // emits a Prometheus counter so operators can see rule-match
        // activity in metrics, not just logs. `rule_index = "default"`
        // means no rule matched.
        if !entry.route.header_rules.is_empty() {
            let mut matched_idx: Option<usize> = None;
            for (i, rule) in entry.route.header_rules.iter().enumerate() {
                let value = req
                    .headers
                    .get(rule.header_name.as_str())
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let regex: Option<&regex::Regex> = entry
                    .header_rule_regexes
                    .get(i)
                    .and_then(|opt| opt.as_deref());
                if rule.matches(value, |v| regex.is_some_and(|re| re.is_match(v))) {
                    matched_idx = Some(i);
                    if let Some(b) = entry.header_rule_backends.get(i).and_then(|b| b.as_ref()) {
                        ctx.matched_backends = Some(b.clone());
                    }
                    break;
                }
            }
            match matched_idx {
                Some(i) => {
                    // Stack-allocated itoa buffer avoids the per-request
                    // String allocation that the old `i.to_string()`
                    // performed on every header-rule match. ~1-2% CPU
                    // saved at high QPS on routes with many rules.
                    let mut buf = itoa::Buffer::new();
                    lorica_api::metrics::inc_header_rule_match(&entry.route.id, buf.format(i));
                }
                None => lorica_api::metrics::inc_header_rule_match(&entry.route.id, "default"),
            }
        }

        // Canary traffic split: runs AFTER header rules (operator opt-in
        // always wins) and BEFORE path rules (URL-specific overrides
        // still win). The split is applied only when no earlier phase
        // already set `matched_backends`, so a user with X-Version: beta
        // is never accidentally rebalanced into the canary bucket for
        // the default version. Requests without a client IP (Unix-socket
        // listeners in tests, rare IPv6 edge cases) keep route defaults
        // rather than being bucketed deterministically on an empty
        // string.
        if ctx.matched_backends.is_none() && !entry.route.traffic_splits.is_empty() {
            if let Some(ref ip) = ctx.client_ip {
                let bucket = canary_bucket(&entry.route.id, ip);
                // Inline walk so we know which split matched (for the
                // split_name metric label). Mirrors
                // `pick_traffic_split_backends` logic; the helper stays
                // as-is for its unit-test callers.
                let mut cumulative: u32 = 0;
                let mut matched_split_name: Option<&str> = None;
                for (i, split) in entry.route.traffic_splits.iter().enumerate() {
                    let w = split.weight_percent.min(100) as u32;
                    if w == 0 {
                        continue;
                    }
                    cumulative = cumulative.saturating_add(w).min(100);
                    if (bucket as u32) < cumulative {
                        if let Some(backends) =
                            entry.traffic_split_backends.get(i).and_then(|b| b.as_ref())
                        {
                            ctx.matched_backends = Some(backends.clone());
                            matched_split_name = Some(if split.name.is_empty() {
                                "unnamed"
                            } else {
                                split.name.as_str()
                            });
                        }
                        break;
                    }
                }
                match matched_split_name {
                    Some(name) => {
                        lorica_api::metrics::inc_canary_split_selected(&entry.route.id, name)
                    }
                    None => {
                        lorica_api::metrics::inc_canary_split_selected(&entry.route.id, "default")
                    }
                }
            }
        }

        // Path rule matching (first match wins, overrides route config)
        if let Some((i, rule)) = entry.route.matching_path_rule(path) {
            let effective = entry.route.with_path_rule_overrides(rule);
            ctx.route_snapshot = Some(Arc::new(effective));
            if rule.backend_ids.is_some() {
                if let Some(ref backends) = entry.path_rule_backends[i] {
                    ctx.matched_backends = Some(backends.clone());
                }
            }
            // A path rule that explicitly sets redirect_to means
            // the operator picked the exact destination for this
            // path. Flag it so the redirect branches below emit
            // the target verbatim instead of appending the
            // request's path/query (which is the documented
            // route-level behavior, but nonsensical here: the
            // path has already been matched).
            if rule.redirect_to.is_some() {
                ctx.path_rule_literal_redirect = true;
            }
        }
    }

    /// Stage: request mirroring setup (never terminal). Fire-and-forget
    /// shadow copies: body-less requests (GET/HEAD/DELETE, or any
    /// request without Content-Length / Transfer-Encoding) spawn
    /// immediately; body-bearing requests stash the metadata in
    /// `ctx.mirror_pending` and fire in `request_body_filter` once the
    /// body is buffered - so shadow backends see the same request body
    /// as the primary, up to the configured max_body_bytes cap.
    pub(super) fn setup_request_mirror(
        &self,
        session: &Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
    ) {
        let req = session.req_header();
        if let Some(ref mirror_cfg) = entry.route.mirror {
            if !entry.mirror_backends.is_empty()
                && mirror_sample_hit(&ctx.request_id, mirror_cfg.sample_percent)
            {
                let headers = build_mirror_forward_headers(req, &ctx.request_id);
                let path = req
                    .uri
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| "/".to_string());
                let method = req.method.clone();
                let max_body = mirror_cfg.max_body_bytes as usize;
                let body_expected = max_body > 0 && request_has_body(req);

                if body_expected {
                    // Defer mirror firing until request_body_filter has
                    // buffered the full body.
                    ctx.mirror_pending = Some(MirrorPending {
                        cfg: mirror_cfg.clone(),
                        backends: entry.mirror_backends.clone(),
                        method,
                        path_and_query: path,
                        headers,
                        request_id: ctx.request_id.clone(),
                        max_body_bytes: max_body,
                        route_id: entry.route.id.clone(),
                    });
                    ctx.mirror_body_state = Some(MirrorBodyState::Active(Vec::new()));
                } else {
                    // No body to buffer (or operator opted into
                    // headers-only via max_body_bytes = 0): fire now.
                    let mirror_caps = {
                        let cfg = self.config.load();
                        (
                            cfg.mirror_max_concurrent_per_route,
                            cfg.mirror_max_concurrent_global,
                        )
                    };
                    spawn_mirrors(
                        mirror_cfg,
                        &entry.mirror_backends,
                        method,
                        path,
                        headers,
                        None,
                        ctx.request_id.clone(),
                        entry.route.id.clone(),
                        mirror_caps,
                    );
                }
            }
        }
    }

    /// Stage: maintenance mode. Triggers when the route snapshot has
    /// `maintenance_mode = true`. Terminal: 503 with `Retry-After: 300`
    /// and the route's custom error HTML when configured. Kept inline
    /// (not via `write_error_response`) because of the Retry-After
    /// variant.
    pub(super) async fn check_maintenance_mode(
        &self,
        session: &mut Session,
        ctx: &RequestCtx,
    ) -> Result<Option<bool>> {
        if let Some(ref route) = ctx.route_snapshot {
            if route.maintenance_mode {
                let host_header = extract_host(session.req_header()).to_string();
                let body_html = render_error_body(
                    503,
                    &ctx.request_id,
                    &host_header,
                    route.error_page_html.as_deref(),
                    "Service under maintenance",
                );
                let mut header = ResponseHeader::build(503, None)?;
                header.insert_header("Content-Type", "text/html; charset=utf-8")?;
                header.insert_header("Content-Length", body_html.len().to_string())?;
                header.insert_header("Retry-After", "300")?;
                session
                    .write_response_header(Box::new(header), false)
                    .await?;
                session
                    .write_response_body(Some(bytes::Bytes::from(body_html)), true)
                    .await?;
                return Ok(Some(true));
            }
        }
        Ok(None)
    }

    /// Stage: HTTP Basic Auth (per-route) with credential verification
    /// cache. The cache avoids running Argon2 (~100ms) on every request
    /// by caching the hash of verified credentials for 60 seconds.
    /// Triggers when the route snapshot carries both a username and a
    /// password hash and the request fails verification. Terminal: 401
    /// with `WWW-Authenticate`.
    pub(super) async fn check_basic_auth(
        &self,
        session: &mut Session,
        ctx: &RequestCtx,
    ) -> Result<Option<bool>> {
        if let Some(ref route) = ctx.route_snapshot {
            if let (Some(ref expected_user), Some(ref expected_hash)) =
                (&route.basic_auth_username, &route.basic_auth_password_hash)
            {
                let authorized = session
                    .req_header()
                    .headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Basic "))
                    .and_then(|b64| {
                        use base64::Engine;
                        base64::engine::general_purpose::STANDARD.decode(b64).ok()
                    })
                    .and_then(|decoded| String::from_utf8(decoded).ok())
                    .map(|cred| {
                        let mut parts = cred.splitn(2, ':');
                        let user = parts.next().unwrap_or("");
                        let pass = parts.next().unwrap_or("");
                        if user != expected_user {
                            return false;
                        }

                        // Check credential cache before running Argon2.
                        // Key is the NUL-joined literal "{cred}\0{hash}"
                        // so two distinct credentials cannot collide on
                        // a truncated 64-bit digest (which, at a small
                        // cache size, is not worth the bypass risk).
                        let mut cache_key =
                            String::with_capacity(cred.len() + 1 + expected_hash.len());
                        cache_key.push_str(&cred);
                        cache_key.push('\0');
                        cache_key.push_str(expected_hash.as_str());

                        const AUTH_CACHE_TTL: Duration = Duration::from_secs(60);
                        if let Some(verified_at) = self.basic_auth_cache.get(&cache_key) {
                            if verified_at.elapsed() < AUTH_CACHE_TTL {
                                return true; // cache hit - skip Argon2
                            }
                        }

                        // Cache miss or expired - run full Argon2 verification.
                        // Parse the hash first; if it's corrupt, deny immediately
                        // without paying the cost of block_in_place.
                        if argon2::PasswordHash::new(expected_hash).is_err() {
                            return false;
                        }
                        // Offload CPU-intensive Argon2 to the blocking thread
                        // pool to avoid stalling the async proxy runtime.
                        let pass_bytes = pass.as_bytes().to_vec();
                        let hash_str = expected_hash.to_string();
                        let ok = tokio::task::block_in_place(|| {
                            use argon2::PasswordVerifier;
                            match argon2::PasswordHash::new(&hash_str) {
                                Ok(h) => argon2::Argon2::default()
                                    .verify_password(&pass_bytes, &h)
                                    .is_ok(),
                                Err(_) => false,
                            }
                        });
                        if ok {
                            self.basic_auth_cache.insert(cache_key, Instant::now());
                            // Evict expired entries to prevent unbounded growth
                            self.basic_auth_cache
                                .retain(|_, t| t.elapsed() < AUTH_CACHE_TTL);
                        }
                        ok
                    })
                    .unwrap_or(false);

                if !authorized {
                    let mut header = ResponseHeader::build(401, None)?;
                    header.insert_header("WWW-Authenticate", "Basic realm=\"Lorica\"")?;
                    header.insert_header("Content-Length", "0")?;
                    session
                        .write_response_header(Box::new(header), true)
                        .await?;
                    return Ok(Some(true));
                }
            }
        }
        Ok(None)
    }

    /// Stage: direct status response (`return_status`) and external
    /// redirect (`redirect_to`), read from the route snapshot (path
    /// rules may have overridden them). `return_status` combined with
    /// `redirect_to` emits a redirect with that specific status;
    /// `return_status` alone renders the branded error page;
    /// `redirect_to` alone emits a 301. Terminal: configured status /
    /// 301.
    pub(super) async fn check_return_status_and_redirect(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
    ) -> Result<Option<bool>> {
        let req = session.req_header();

        // Direct status response (return_status)
        if let Some(status) = ctx.route_snapshot.as_ref().and_then(|r| r.return_status) {
            ctx.block_reason = Some(format!("return_status {status}"));
            if let Some(ref target) = ctx
                .route_snapshot
                .as_ref()
                .and_then(|r| r.redirect_to.clone())
            {
                // return_status + redirect_to = redirect with specific status code
                let location = build_redirect_location(
                    target,
                    req.uri.path(),
                    req.uri.query(),
                    ctx.path_rule_literal_redirect,
                );
                let mut header = lorica_http::ResponseHeader::build(status, None)?;
                header.insert_header("Location", &*ascii_location(&location))?;
                session
                    .write_response_header(Box::new(header), true)
                    .await?;
            } else {
                // return_status alone = direct response. Route the body
                // through render_error_body() so operators get Lorica's
                // branded error page (or their own error_page_html when
                // configured), consistent with every other terminal
                // branch (403 IP / WAF / GeoIP, 429 rate limit,
                // 502 / 504 upstream). Previously this path wrote empty
                // headers only, which produced a blank page for
                // return_status routes.
                let error_page_html = ctx
                    .route_snapshot
                    .as_ref()
                    .and_then(|r| r.error_page_html.as_deref())
                    .map(|s| s.to_string());
                self.write_error_response(
                    session,
                    status,
                    &ctx.request_id,
                    error_page_html.as_deref(),
                    &format!("return_status {status}"),
                    &[],
                )
                .await?;
            }
            return Ok(Some(true));
        }

        // Redirect to external URL (read from snapshot, path rules may have overridden it)
        if let Some(ref target) = ctx
            .route_snapshot
            .as_ref()
            .and_then(|r| r.redirect_to.clone())
        {
            let location = build_redirect_location(
                target,
                req.uri.path(),
                req.uri.query(),
                ctx.path_rule_literal_redirect,
            );
            let mut header = lorica_http::ResponseHeader::build(301, None)?;
            header.insert_header("Location", &*ascii_location(&location))?;
            session
                .write_response_header(Box::new(header), true)
                .await?;
            return Ok(Some(true));
        }
        Ok(None)
    }

    /// Stage: auto-served `/robots.txt` for routes that opted in via
    /// `Route.serve_robots_txt = true` (Story 8.2 AC #10). Triggers
    /// on GET `/robots.txt` only; everything else falls through to
    /// the backend (RFC 9309 advisory layer; the backend's own
    /// `/robots.txt` stays authoritative when the operator has not
    /// opted in). Terminal: 200 with the registry-driven body.
    ///
    /// Body shape per [`build_robots_txt_from_names`]: a header comment,
    /// then one `User-agent` / `Disallow: /` block per crawler when the
    /// route's `ai_bot_policy` is not `Off`, or a `User-agent: *` with
    /// `Allow: /` fallback when no crawlers are active. Consults the
    /// merged registry (built-in and enabled custom rows) so an
    /// operator's Custom Crawler shows up in `/robots.txt` after a
    /// hot-reload (Story 8.2 AC #8).
    pub(super) async fn check_robots_txt(
        &self,
        session: &mut Session,
        entry: &RouteEntry,
    ) -> Result<Option<bool>> {
        if !entry.route.serve_robots_txt {
            return Ok(None);
        }
        {
            let req = session.req_header();
            if req.uri.path() != "/robots.txt" || req.method.as_str() != "GET" {
                return Ok(None);
            }
        }
        let policy = entry.route.ai_bot_policy.unwrap_or(AiBotPolicy::Off);
        let body: String = if policy == AiBotPolicy::Off {
            build_robots_txt_from_names(&[])
        } else {
            // `load_full` (a single atomic Arc bump), not `load`, so
            // no non-`Send` arc-swap guard is alive across the
            // `.await` response writes below - same pattern, and same
            // reason, as `check_ai_bot`. The body is fully built here
            // and the snapshot dropped before the writes.
            let registry = ai_bot_merged::handle().load_full();
            let names: Vec<&str> = registry.iter().map(|c| c.name.as_str()).collect();
            build_robots_txt_from_names(&names)
        };
        let mut header = lorica_http::ResponseHeader::build(200, None)?;
        header.insert_header("Content-Type", "text/plain; charset=utf-8")?;
        header.insert_header("Cache-Control", "public, max-age=3600")?;
        header.insert_header("Content-Length", body.len().to_string())?;
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session
            .write_response_body(Some(bytes::Bytes::from(body)), true)
            .await?;
        Ok(Some(true))
    }

    /// Stage: per-route IP allowlist / denylist. Triggers when the
    /// route has a non-empty allowlist that does not match the client
    /// IP, or a denylist entry that does. Terminal: 403 (both
    /// variants).
    pub(super) async fn check_ip_allow_deny(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
        ip: &str,
    ) -> Result<Option<bool>> {
        // Match against the precompiled `IpNet` ranges (built once at
        // config-reload time). The allowlist emptiness gate still reads the
        // original `route.ip_allowlist` so an all-malformed list stays
        // fail-closed. A client IP that does not parse matches nothing:
        // fail-closed for the allowlist (blocked), fail-open for the
        // denylist (not denied).
        let client_addr: Option<std::net::IpAddr> = ip.parse().ok();
        if !entry.route.ip_allowlist.is_empty()
            && !client_addr.is_some_and(|a| entry.ip_allowlist_nets.iter().any(|n| n.contains(&a)))
        {
            ctx.block_reason = Some("IP not in allowlist".to_string());
            return self
                .write_error_response(
                    session,
                    403,
                    &ctx.request_id,
                    entry.route.error_page_html.as_deref(),
                    "IP not in allowlist",
                    &[],
                )
                .await
                .map(Some);
        }
        if client_addr.is_some_and(|a| entry.ip_denylist_nets.iter().any(|n| n.contains(&a))) {
            ctx.block_reason = Some("IP in denylist".to_string());
            return self
                .write_error_response(
                    session,
                    403,
                    &ctx.request_id,
                    entry.route.error_page_html.as_deref(),
                    "IP in denylist",
                    &[],
                )
                .await
                .map(Some);
        }
        Ok(None)
    }

    /// Stage: AI / LLM crawler deny-list (Story 8.2 AC #1 + #3).
    ///
    /// Flow:
    /// 1. Per-route policy gate: `Route.ai_bot_policy.unwrap_or(Off)
    ///    == Off` -> fall through (no decision).
    /// 2. UA match against the merged registry (built-in + enabled
    ///    custom rows): no match -> fall through (not an AI bot).
    /// 3. Dispatch on `crawler.verification`:
    ///    - `Rdns(suffixes)` -> cache-only forward-confirmed lookup
    ///      via `bot_rdns::handle()`. Cache hit + suffix match ->
    ///      `ApplyPolicy`. Cache hit + suffix mismatch -> `Spoofed`.
    ///      Cache miss -> fire-and-forget resolve, fail-open (the
    ///      next request from the same IP lands on a hit). Resolver
    ///      `None` -> `record_ai_bot_rdns_unavailable`, fail-open.
    ///    - `IpRanges(vendor_key)` -> post-trust-boundary peer IP
    ///      CIDR scan against the bundled list. In-range ->
    ///      `ApplyPolicy`, out-of-range -> `Spoofed`.
    ///    - `UaOnly` -> `ua_only_match` counter, `ApplyPolicy` (no
    ///      spoof signal possible).
    /// 4. Map the verdict: `ApplyPolicy + Deny` -> 403 with
    ///    `Retry-After: 86400` + the route's `error_page_html`;
    ///    `ApplyPolicy + Log` -> `log` counter, stage AC #11 headers,
    ///    fall through; `Spoofed` -> per-route
    ///    `ai_bot_spoofed_fallback` (global
    ///    `ai_bot_treat_spoofed_as` when unset) with the
    ///    `action="spoofed"` counter on Deny / Log.
    ///
    /// Terminal: 403 (Deny verdicts only).
    pub(super) async fn check_ai_bot(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
        check_ip: Option<&str>,
        config: &ProxyConfig,
    ) -> Result<Option<bool>> {
        let policy = entry.route.ai_bot_policy.unwrap_or(AiBotPolicy::Off);
        if policy == AiBotPolicy::Off {
            return Ok(None);
        }
        // Hold a full Arc clone of the merged registry across the
        // async response writes below. A bare `load()` guard is not
        // `Send`-safe to hold past an `.await` ; `load_full` is a
        // single atomic bump and keeps the matched `&MergedCrawler`
        // borrow valid for the whole stage.
        let registry = ai_bot_merged::handle().load_full();
        let crawler: &MergedCrawler = {
            let req = session.req_header();
            let ua = req.headers.get("user-agent").and_then(|v| v.to_str().ok());
            match ua.and_then(|ua| MergedCrawler::match_first(&registry, ua)) {
                Some(c) => c,
                None => return Ok(None),
            }
        };
        let route_id = entry.route.id.as_str();

        let verdict = match &crawler.verification {
            MergedVerification::UaOnly => {
                lorica_api::metrics::record_ai_bot(&crawler.name, route_id, "ua_only_match");
                // UaOnly is never positively verified.
                AiBotVerdict::ApplyPolicy { verified: false }
            }
            MergedVerification::IpRanges(ranges) => {
                let parsed_ip = check_ip.and_then(|s| s.parse::<std::net::IpAddr>().ok());
                match parsed_ip {
                    Some(ip) if ranges.iter().any(|net| net.contains(&ip)) => {
                        AiBotVerdict::ApplyPolicy { verified: true }
                    }
                    _ => AiBotVerdict::Spoofed,
                }
            }
            MergedVerification::Rdns(suffixes) => self.evaluate_ai_bot_rdns(check_ip, suffixes),
        };

        match verdict {
            AiBotVerdict::ApplyPolicy { verified } => match policy {
                AiBotPolicy::Off => Ok(None),
                AiBotPolicy::Deny => {
                    lorica_api::metrics::record_ai_bot(&crawler.name, route_id, "deny");
                    ctx.block_reason = Some(format!("ai_bot deny {}", crawler.name));
                    self.write_error_response(
                        session,
                        403,
                        &ctx.request_id,
                        entry.route.error_page_html.as_deref(),
                        "AI crawler denied",
                        &[("Retry-After", AI_BOT_DENY_RETRY_AFTER_SECS.to_string())],
                    )
                    .await
                    .map(Some)
                }
                AiBotPolicy::Log => {
                    lorica_api::metrics::record_ai_bot(&crawler.name, route_id, "log");
                    stage_verified_bot_headers(ctx, crawler, config, verified);
                    Ok(None)
                }
            },
            AiBotVerdict::Spoofed => {
                let fallback = entry
                    .route
                    .ai_bot_spoofed_fallback
                    .unwrap_or(config.ai_bot_treat_spoofed_as);
                match fallback {
                    SpoofedFallback::Deny => {
                        lorica_api::metrics::record_ai_bot(&crawler.name, route_id, "spoofed");
                        ctx.block_reason = Some(format!("ai_bot spoofed {}", crawler.name));
                        self.write_error_response(
                            session,
                            403,
                            &ctx.request_id,
                            entry.route.error_page_html.as_deref(),
                            "AI crawler denied",
                            &[("Retry-After", AI_BOT_DENY_RETRY_AFTER_SECS.to_string())],
                        )
                        .await
                        .map(Some)
                    }
                    SpoofedFallback::Log => {
                        lorica_api::metrics::record_ai_bot(&crawler.name, route_id, "spoofed");
                        Ok(None)
                    }
                    SpoofedFallback::Allow => {
                        // Fail-open Allow still records the spoofed
                        // signal so operators see spoofed volume in
                        // /metrics, not just the deny/log arms.
                        lorica_api::metrics::record_ai_bot(&crawler.name, route_id, "spoofed");
                        Ok(None)
                    }
                }
            }
        }
    }

    /// rDNS verification helper for `check_ai_bot`. Cache-only hot
    /// path: a miss does not block; we fire-and-forget a resolve so
    /// the next request from the same IP lands on a hit. Resolver
    /// `None` (rDNS disabled at startup) increments
    /// `lorica_ai_bot_rdns_unavailable_total` and falls open.
    fn evaluate_ai_bot_rdns(&self, check_ip: Option<&str>, suffixes: &[String]) -> AiBotVerdict {
        let parsed_ip = match check_ip.and_then(|s| s.parse::<std::net::IpAddr>().ok()) {
            Some(ip) => ip,
            // Without a peer IP we cannot verify; fail-open (same
            // semantic as a cache miss) but NOT verified - the trust
            // header must not be staged on this path.
            None => return AiBotVerdict::ApplyPolicy { verified: false },
        };
        let resolver = match crate::bot_rdns::handle() {
            Some(r) => r,
            None => {
                lorica_api::metrics::record_ai_bot_rdns_unavailable();
                return AiBotVerdict::ApplyPolicy { verified: false };
            }
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        match resolver.cache_check(parsed_ip, now) {
            Some(Some(name)) => {
                if crate::bot_rdns::suffix_matches(&name, suffixes) {
                    // Cache hit + suffix match = positively verified.
                    AiBotVerdict::ApplyPolicy { verified: true }
                } else {
                    AiBotVerdict::Spoofed
                }
            }
            Some(None) => AiBotVerdict::Spoofed,
            None => {
                // Cache miss: fire-and-forget resolve, fail-open but
                // unverified (no trust header this request).
                resolver.try_spawn_resolve(parsed_ip);
                AiBotVerdict::ApplyPolicy { verified: false }
            }
        }
    }

    /// Stage: per-route GeoIP country filter (v1.4.0 Epic 2 story 2.4).
    /// Evaluated after IP allow/denylist so a specific IP always wins
    /// over a country rule, and before WAF so cheap geographic
    /// rejection happens before expensive regex matching. Unknown
    /// country (reserved / private ranges, DB miss) falls through
    /// without blocking so a legitimate client behind a corporate NAT
    /// is never accidentally denied - the operator can layer an
    /// explicit `ip_allowlist` on top when they want fail-close
    /// semantics. Terminal: 403.
    ///
    /// Returns `(handled, cached_country)`: the country is resolved
    /// once here and reused by the bot-protection stage's
    /// `bypass.countries` / `only_country` checks, avoiding a redundant
    /// mmdb decode_path call on the hot path.
    pub(super) async fn check_geoip_filter(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
    ) -> Result<(Option<bool>, Option<String>)> {
        let mut cached_country: Option<String> = None;
        if let Some(ip_addr) = ctx.client_ip_addr {
            if let Some(country) = self.geoip_resolver.lookup_country(ip_addr) {
                cached_country = Some(country.as_str().to_string());
                // Always stamp the country on the root tracing
                // span - the attribute is useful even on requests
                // that are not blocked (traffic analytics per
                // country, anomaly detection). The bridge
                // mirrors this onto the exported OTel span when
                // the `otel` feature is on; without the feature
                // it just shows up as a span field in JSON logs.
                ctx.root_tracing_span
                    .record("client.geo.country_iso_code", country.as_str());

                if let Some(ref geoip_cfg) = entry.route.geoip {
                    use lorica_config::models::GeoIpMode;
                    if geoip_cfg.blocks(country.as_str()) {
                        let mode_str = match geoip_cfg.mode {
                            GeoIpMode::Allowlist => "allowlist",
                            GeoIpMode::Denylist => "denylist",
                        };
                        // Prometheus counter: bounded cardinality
                        // (routes * ~240 countries * 2 modes).
                        // Use `entry.route.id` directly - the
                        // per-request `ctx.route_id` is only
                        // assigned further down the filter (after
                        // response_headers + auth checks) and
                        // would show up as "_unknown" here.
                        lorica_api::metrics::inc_geoip_block(
                            entry.route.id.as_str(),
                            country.as_str(),
                            mode_str,
                        );

                        let reason = format!("GeoIP blocked ({country} via {mode_str})");
                        ctx.block_reason = Some(reason.clone());
                        let handled = self
                            .write_error_response(
                                session,
                                403,
                                &ctx.request_id,
                                entry.route.error_page_html.as_deref(),
                                &reason,
                                &[],
                            )
                            .await?;
                        return Ok((Some(handled), cached_country));
                    }
                }
            }
            // `country` is None = DB miss / unknown range;
            // fall through without blocking. Operators that
            // want fail-close behaviour can layer
            // ip_allowlist on top. No OTel attribute when
            // country is unknown - omitting is semantically
            // clearer than setting an empty string.
        }
        Ok((None, cached_country))
    }

    /// Stage: per-route bot-protection evaluation (v1.4.0 Epic 3
    /// story 3.5). Runs after GeoIP (so the `bypass.countries` and
    /// `only_country` checks can use the resolved country) and only on
    /// the request path; `POST /lorica/bot/solve` and the captcha image
    /// GET are intercepted earlier by `check_bot_endpoints`. Terminal:
    /// challenge response (HTML / JSON) when the evaluator decides
    /// `Challenge`; a `Pass` records metrics and span attributes and
    /// falls through.
    pub(super) async fn check_bot_protection(
        &self,
        session: &mut Session,
        ctx: &RequestCtx,
        entry: &RouteEntry,
        cached_country: &Option<String>,
    ) -> Result<Option<bool>> {
        if let Some(ref bot_cfg) = entry.route.bot_protection {
            if let Some(ip_addr) = ctx.client_ip_addr {
                // Reuse the country resolved in the GeoIP stage
                // (cached_country) to avoid a redundant
                // mmdb decode_path call on every request.
                let country = cached_country.clone();
                // ASN lookup via the hot-swappable resolver.
                // Returns None when no DB is loaded - the
                // evaluator treats that as "asn bypass
                // disabled for this request" and falls through
                // to the remaining categories. Zero-cost when
                // the operator has no ASN DB configured.
                let asn = self.asn_resolver.lookup_asn(ip_addr);
                // Forward-confirmed rDNS from the per-process
                // cache. Cache miss on the hot path is
                // intentional: the rDNS lookup is O(~network
                // RTT) and must not block request_filter. We
                // spawn a populate task so the NEXT request
                // from the same IP gets a hit, then proceed
                // with rdns_name = None for this request (the
                // evaluator treats that as "rdns bypass does
                // not fire").
                let rdns_name: Option<String> = if bot_cfg.bypass.rdns.is_empty() {
                    // Zero-cost when the operator has no rDNS
                    // bypass configured - do not even probe the
                    // cache.
                    None
                } else if let Some(resolver) = crate::bot_rdns::handle() {
                    let now_i = chrono::Utc::now().timestamp();
                    match resolver.cache_check(ip_addr, now_i) {
                        Some(cached) => cached,
                        None => {
                            // Fire-and-forget populate via the
                            // resolver's bounded `try_spawn_resolve`
                            // (v1.5.1 audit L-10). Dedups
                            // concurrent misses for the same
                            // fresh IP and caps total in-flight
                            // resolve tasks at
                            // `MAX_INFLIGHT_RESOLVES` (256).
                            // Each spawned task is bounded by
                            // hickory's own timeout + attempts
                            // (<= 6 s) and dropped on runtime
                            // shutdown.
                            resolver.try_spawn_resolve(ip_addr);
                            None
                        }
                    }
                } else {
                    None
                };
                let ua = session
                    .req_header()
                    .headers
                    .get(http::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let cookie_header = session
                    .req_header()
                    .headers
                    .get(http::header::COOKIE)
                    .and_then(|v| v.to_str().ok());
                let verdict_cookie = cookie_header.and_then(crate::bot::extract_verdict_cookie);
                let now_secs = chrono::Utc::now().timestamp();
                let secret = lorica_challenge::secret::handle();
                let secret_ref = secret.as_deref();
                // Cross-worker verdict cache (story 3.6 closure):
                // in worker mode, consult the supervisor-owned
                // cache BEFORE running HMAC verify so a cookie
                // issued on a sibling worker is honoured without
                // a fresh verify on this worker. Local-mode
                // evaluator handles the in-process cache
                // internally; Rpc-mode hits this path.
                let ip_prefix = lorica_challenge::IpPrefix::from_ip(ip_addr);
                let cached_cookie_hit =
                    if matches!(self.verdict_cache, VerdictCacheEngine::Rpc { .. }) {
                        if let Some(cookie) = verdict_cookie {
                            crate::bot::rpc_cache_check(
                                &self.verdict_cache,
                                &entry.route.id,
                                &ip_prefix,
                                cookie,
                                now_secs,
                            )
                            .await
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                let inputs = crate::bot::EvalInputs {
                    client_ip: ip_addr,
                    country,
                    asn,
                    rdns_name,
                    user_agent: ua,
                    verdict_cookie,
                    now: now_secs,
                    hmac_secret: secret_ref,
                    route_id: &entry.route.id,
                    config: bot_cfg,
                    cached_cookie_hit,
                    ua_regex_set: entry.bot_ua_regex_set.as_deref(),
                };
                match crate::bot::evaluate(&inputs) {
                    crate::bot::Decision::Pass { reason } => {
                        debug!(
                            route_id = %entry.route.id,
                            reason = reason.as_str(),
                            "bot-protection: pass"
                        );
                        // In Rpc mode AND on a fresh HMAC-verify
                        // hit (not a cache short-circuit), push
                        // the verdict to the supervisor cache so
                        // the next request on any worker skips
                        // the verify. Fire-and-forget - a failed
                        // push just means the next request
                        // re-verifies, which is the same as a
                        // cache miss. Skips pushes when the hit
                        // already came from the cache (to avoid
                        // refreshing TTL on every request, which
                        // would extend the cookie's effective
                        // life past its `expires_at`).
                        if reason == crate::bot::PassReason::ValidCookie
                            && cached_cookie_hit.is_none()
                            && matches!(self.verdict_cache, VerdictCacheEngine::Rpc { .. })
                        {
                            if let (Some(cookie), Some(secret)) = (verdict_cookie, secret_ref) {
                                if let Ok(payload) =
                                    lorica_challenge::cookie::verify(cookie, secret, now_secs)
                                {
                                    let engine = self.verdict_cache.clone();
                                    let route_id = entry.route.id.clone();
                                    let ip_prefix_c = ip_prefix.clone();
                                    let cookie_c = cookie.to_string();
                                    let exp = payload.expires_at;
                                    tokio::spawn(async move {
                                        crate::bot::rpc_cache_push(
                                            &engine,
                                            &route_id,
                                            &ip_prefix_c,
                                            &cookie_c,
                                            exp,
                                            now_secs,
                                        )
                                        .await;
                                    });
                                }
                            }
                        }
                        // Metric + OTel span attribute. A valid
                        // cookie yields outcome=passed; any of
                        // the bypass reasons yields
                        // outcome=bypassed. The detailed bypass
                        // category lives on the OTel span
                        // attribute so Prometheus cardinality
                        // stays bounded.
                        let outcome = match reason {
                            crate::bot::PassReason::ValidCookie => "passed",
                            crate::bot::PassReason::Disabled => "passed",
                            crate::bot::PassReason::OnlyCountryGateMiss => "bypassed",
                            crate::bot::PassReason::BypassIpCidr
                            | crate::bot::PassReason::BypassAsn
                            | crate::bot::PassReason::BypassRdns
                            | crate::bot::PassReason::BypassCountry
                            | crate::bot::PassReason::BypassUserAgent => "bypassed",
                        };
                        let mode_str = match bot_cfg.mode {
                            lorica_config::models::BotProtectionMode::Cookie => "cookie",
                            lorica_config::models::BotProtectionMode::Javascript => "javascript",
                            lorica_config::models::BotProtectionMode::Captcha => "captcha",
                        };
                        lorica_api::metrics::inc_bot_challenge(
                            entry.route.id.as_str(),
                            mode_str,
                            outcome,
                        );
                        ctx.root_tracing_span
                            .record("bot_protection.challenge.outcome", outcome);
                        ctx.root_tracing_span
                            .record("bot_protection.challenge.mode", mode_str);
                        ctx.root_tracing_span
                            .record("bot_protection.challenge.reason", reason.as_str());
                    }
                    crate::bot::Decision::Challenge => {
                        // Render the original request URI so a
                        // successful solve bounces the user back
                        // to where they came from (path + query).
                        let req = session.req_header();
                        let path_and_q = req
                            .uri
                            .path_and_query()
                            .map(|pq| pq.as_str().to_string())
                            .unwrap_or_else(|| "/".to_string());
                        let accept_html = bot_handlers::accept_prefers_html(
                            req.headers
                                .get(http::header::ACCEPT)
                                .and_then(|v| v.to_str().ok()),
                        );
                        let stash_caps = {
                            let cfg = self.config.load();
                            (cfg.bot_stash_max_entries, cfg.bot_stash_per_prefix_max)
                        };
                        return bot_handlers::serve_challenge(
                            session,
                            &self.bot_engine,
                            bot_cfg,
                            &entry.route.id,
                            ip_addr,
                            &path_and_q,
                            accept_html,
                            now_secs,
                            stash_caps,
                        )
                        .await
                        .map(Some);
                    }
                }
            }
        }
        Ok(None)
    }

    /// Stage: slowloris detection. Triggers when the request header took
    /// longer to arrive, from its first byte to the end of the header
    /// block, than the effective threshold (the client sent its header very
    /// slowly). The threshold is the smallest positive of the per-route
    /// `slowloris_threshold_ms` and the global `header_timeout_s` floor
    /// (Story 8.10 AC #1).
    ///
    /// The global floor is enforced earlier, inside the header read
    /// (`downstream_header_timeout`), which cuts the client before the
    /// header completes; it is repeated here only so a reload that lowered
    /// it between the read and this stage still applies. The per-route
    /// threshold cannot be known before the Host header is parsed, so it is
    /// judged here, after the fact: the header phase is over, but the
    /// request never reaches the backend and the event is logged. HTTP/2
    /// streams carry no header duration and are not judged.
    /// Terminal: 408, and the connection is closed (RFC 9110 section
    /// 15.5.9), so a client refused as slow cannot send its next header on
    /// the same socket.
    pub(super) async fn check_slowloris(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
        check_ip: Option<&str>,
        header_timeout_s: u32,
    ) -> Result<Option<bool>> {
        let slowloris_ms =
            effective_slowloris_ms(entry.route.slowloris_threshold_ms, header_timeout_s);
        let header_read = session
            .as_downstream()
            .header_read_duration()
            .filter(|_| slowloris_ms > 0);
        if let Some(header_read) = header_read {
            let elapsed_ms = u64::try_from(header_read.as_millis()).unwrap_or(u64::MAX);
            if elapsed_ms > slowloris_ms {
                let client_ip_str = check_ip.unwrap_or("-");
                warn!(
                    ip = %client_ip_str,
                    elapsed_ms = elapsed_ms,
                    threshold_ms = slowloris_ms,
                    route_id = %entry.route.id,
                    "slowloris detected - slow request headers"
                );
                ctx.block_reason = Some("slowloris detected".to_string());
                session.set_keepalive(None);
                return self
                    .write_error_response(
                        session,
                        408,
                        &ctx.request_id,
                        entry.route.error_page_html.as_deref(),
                        "Request headers took too long",
                        &[],
                    )
                    .await
                    .map(Some);
            }
        }
        Ok(None)
    }

    /// Stage: per-route max connections enforcement. Tracks active
    /// connections per route using atomic counters; on pass, stashes
    /// the incremented counter in `ctx.route_conn_counter` so
    /// `logging()` decrements it when the request ends. Terminal: 503
    /// when the route exceeds its configured connection limit.
    pub(super) async fn check_route_connection_limit(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
    ) -> Result<Option<bool>> {
        if let Some(max_conn) = entry.route.max_connections {
            let counter = self
                .route_connections
                .entry(entry.route.id.clone())
                .or_insert_with(|| Arc::new(AtomicU64::new(0)))
                .value()
                .clone();
            let current = counter.fetch_add(1, Ordering::Relaxed);
            if current >= max_conn as u64 {
                counter.fetch_sub(1, Ordering::Relaxed);
                warn!(
                    route_id = %entry.route.id,
                    current_connections = current + 1,
                    max_connections = max_conn,
                    "max connections exceeded for route (503)"
                );
                ctx.block_reason = Some("route connection limit".to_string());
                let error_page_html = ctx
                    .route_snapshot
                    .as_ref()
                    .and_then(|r| r.error_page_html.as_deref())
                    .map(|s| s.to_string());
                return self
                    .write_error_response(
                        session,
                        503,
                        &ctx.request_id,
                        error_page_html.as_deref(),
                        "Route connection limit exceeded",
                        &[],
                    )
                    .await
                    .map(Some);
            }
            ctx.route_conn_counter = Some(counter);
        }
        Ok(None)
    }

    /// Stage: request body limits on the advertised Content-Length.
    /// Covers the per-route `max_request_body_bytes` cap and the WAF
    /// body-scan cap (v1.5.1 audit H-2): when the WAF is going to
    /// inspect this body and the advertised Content-Length exceeds the
    /// scan window, Blocking mode rejects and Detection mode records a
    /// `BodyTruncated` event and proceeds (mirrors ModSecurity
    /// `SecRequestBodyLimitAction` and AWS WAF oversize handling). The
    /// chunked / no-Content-Length case is caught downstream in
    /// `request_body_filter` by the same caps.
    ///
    /// This is also where `ctx.waf_body_inspect` and
    /// `ctx.waf_body_scan_max` are decided, because it is the last
    /// stage that holds both the request header and the route, and the
    /// decision has to be made before the first body chunk arrives.
    /// Terminal: 413.
    pub(super) async fn check_body_limits(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
    ) -> Result<Option<bool>> {
        let req = session.req_header();

        // Request body size limit
        if let Some(max_bytes) = entry.route.max_request_body_bytes {
            if let Some(cl) = req.headers.get("content-length") {
                if let Ok(len) = cl.to_str().unwrap_or("0").parse::<u64>() {
                    if len > max_bytes {
                        let header = lorica_http::ResponseHeader::build(413, None)?;
                        session
                            .write_response_header(Box::new(header), true)
                            .await?;
                        return Ok(Some(true));
                    }
                }
            }
        }

        // Whether the WAF looks at this body at all. The engine scans
        // text, so buffering a binary upload is work for a scan that
        // has nothing to find, and a reason to reject it on size.
        // Deciding on the declared media type moves that verdict in
        // front of the buffer: a 500 MB `application/octet-stream` PUT
        // now flows through a WAF-Blocking route untouched, bounded by
        // `max_request_body_bytes` alone. The header is read lossily:
        // through `to_str`, one byte outside visible ASCII in a
        // parameter made `application/json` read as no type at all,
        // and the body went upstream unscanned.
        let content_type = req
            .headers
            .get("content-type")
            .map(|v| String::from_utf8_lossy(v.as_bytes()));
        ctx.waf_body_inspect =
            entry.route.waf_enabled && lorica_waf::body_is_inspectable(content_type.as_deref());

        // The effective scan window for this request, resolved once
        // (Story 10.6 AC #5). `None` on the route means the crate
        // default; a stored value larger than this platform's `usize`
        // is clamped rather than wrapped. Every later site reads this
        // field, never the route and never the constant.
        ctx.waf_body_scan_max = entry
            .route
            .waf_body_scan_max_bytes
            .map(|v| usize::try_from(v).unwrap_or(usize::MAX))
            .unwrap_or(WAF_BODY_SCAN_DEFAULT);

        // A body the engine cannot parse is a decision, not a
        // non-event: it is the one outcome an operator reading
        // `lorica_waf_body_scans_total` needs in order to tell "the
        // WAF is watching this route" from "the WAF is watching this
        // route and never sees its uploads". Only requests that carry
        // a body count, so a GET flood cannot drown the series.
        if entry.route.waf_enabled && !ctx.waf_body_inspect && request_has_body(req) {
            lorica_api::metrics::inc_waf_body_scan_outcome("skipped_content_type");
        }

        // WAF body-scan cap on the advertised Content-Length.
        // Fail-fast here avoids buffering bytes we would reject
        // anyway in `request_body_filter`.
        if ctx.waf_body_inspect {
            if let Some(cl) = req.headers.get("content-length") {
                if let Ok(len) = cl.to_str().unwrap_or("0").parse::<u64>() {
                    if len > ctx.waf_body_scan_max as u64 {
                        match entry.route.waf_mode {
                            WafMode::Blocking => {
                                warn!(
                                    content_length = len,
                                    cap = ctx.waf_body_scan_max,
                                    route_id = %entry.route.id,
                                    "request body exceeds WAF scan window (413, blocking, advertised CL)"
                                );
                                lorica_api::metrics::inc_waf_body_scan_outcome("rejected");
                                let header = lorica_http::ResponseHeader::build(413, None)?;
                                session
                                    .write_response_header(Box::new(header), true)
                                    .await?;
                                return Ok(Some(true));
                            }
                            WafMode::Detection => {
                                self.record_waf_body_truncated(
                                    ctx,
                                    &entry.route.id,
                                    &entry.route.hostname,
                                    len,
                                );
                            }
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// Stage: WAF evaluation over path, query, and headers (terminal
    /// stage of `request_filter`). Returns `Ok(false)` immediately when
    /// the IP is whitelisted or WAF is disabled on the route (zero
    /// overhead). A `Blocked` verdict records events, metrics, and the
    /// WAF auto-ban counter (shmem in multi-worker mode, local DashMap
    /// otherwise) and answers 403; `Detected` records events and lets
    /// the request through; `Pass` is a no-op. Terminal: 403, or
    /// `Ok(false)` to continue to `upstream_peer`.
    pub(super) async fn evaluate_waf_request(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        entry: &RouteEntry,
        check_ip: Option<&str>,
        is_whitelisted: bool,
    ) -> Result<bool> {
        // Skip WAF evaluation entirely if not enabled or IP is whitelisted (zero overhead)
        if is_whitelisted || !entry.route.waf_enabled {
            return Ok(false);
        }

        let req = session.req_header();
        // As the client sent it, its port aside: the WAF inspects the
        // request, not the name routes are looked up by.
        let host = host_without_port(extract_host(req));
        let path = req.uri.path();
        let query = req.uri.query();

        // Every header field is scanned, each field of a repeated name
        // (the `cookie` fields of an HTTP/2 request) on its own. A fixed
        // name allowlist was a WAF bypass: any header a backend trusts
        // but that was not on the list (`Forwarded`, `True-Client-IP`,
        // app-specific headers, ...) carried injection payloads straight
        // upstream with no event. So was reading values through
        // `to_str`, which refuses any byte outside visible ASCII: one
        // such byte took the whole field out of the scan while the
        // field still went upstream. A value is read lossily instead,
        // each invalid byte becoming U+FFFD, which is what the engine's
        // own percent-decoding makes of `%E9`, so a payload ends up
        // matched the same whichever way its stray byte was spelled.
        // The Aho-Corasick prefilter short-circuits clean values cheaply,
        // so scanning every header is affordable on the hot path.
        let lossy_values: Vec<(&str, Cow<'_, str>)> = req
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), String::from_utf8_lossy(value.as_bytes())))
            .collect();
        let headers: Vec<(&str, &str)> = lossy_values
            .iter()
            .map(|(name, value)| (*name, value.as_ref()))
            .collect();

        let waf_mode = match entry.route.waf_mode {
            WafMode::Detection => lorica_waf::WafMode::Detection,
            WafMode::Blocking => lorica_waf::WafMode::Blocking,
        };

        let mut verdict = self.waf_engine.evaluate(
            waf_mode,
            path,
            query,
            &headers,
            host,
            check_ip.unwrap_or("-"),
        );

        match verdict {
            lorica_waf::WafVerdict::Blocked(ref mut events) => {
                for ev in events.iter_mut() {
                    ev.route_hostname = host.to_string();
                    ev.action = "blocked".to_string();
                    lorica_api::metrics::record_waf_event(ev.category.as_str(), "blocked");
                    self.waf_counts
                        .entry((ev.category.as_str().to_string(), "blocked".to_string()))
                        .or_insert_with(|| AtomicU64::new(0))
                        .fetch_add(1, Ordering::Relaxed);
                    self.persist_waf_event(ev);
                }
                // Dispatch waf_alert notification
                if let (Some(ref sender), Some(ev)) = (&self.alert_sender, events.first()) {
                    sender.send(crate::alerts::waf_alert(ev, Some(path)));
                }
                ctx.waf_blocked = true;
                ctx.matched_host = Some(host.to_string());
                ctx.matched_path = Some(path.to_string());

                // WAF auto-ban counter. Two modes:
                //
                // - Multi-worker (`self.shmem.is_some()`): increment the
                //   cross-worker `waf_auto_ban` atomic counter. The
                //   supervisor reads the counter on each UDS WAF event,
                //   decides when the threshold is crossed, broadcasts
                //   `BanIp` to all workers, and resets the slot. Workers
                //   never issue bans directly - the supervisor is the
                //   sole authority so the ban is consistent across the
                //   pool.
                //
                // - Single-process (`self.shmem.is_none()`): fall back to
                //   the per-process `waf_violations` DashMap + local
                //   `ban_list` insertion, as before.
                if let Some(ip) = check_ip {
                    let config = self.config.load();
                    let threshold = config.waf_ban_threshold;
                    if threshold > 0 {
                        if let Some(region) = self.shmem {
                            // Multi-worker: just bump the shmem counter.
                            // Its return value is not the count (the
                            // supervisor reads that); only a refusal
                            // matters here, and it fails open.
                            let tagged = region.tagged(ip_to_shmem_key(ip));
                            let counted =
                                region
                                    .waf_auto_ban
                                    .increment(tagged, 1, lorica_shmem::now_ns());
                            if counted == lorica_shmem::SATURATED {
                                lorica_api::metrics::inc_waf_auto_ban_uncounted();
                            }
                        } else {
                            let violations = self
                                .waf_violations
                                .entry(ip.to_string())
                                .or_insert_with(|| AtomicU64::new(0))
                                .fetch_add(1, Ordering::Relaxed)
                                + 1;
                            if violations >= threshold as u64 {
                                let ban_duration = config.waf_ban_duration_s;
                                self.ban_list.insert(
                                    ip.to_string(),
                                    lorica_api::ban::BanRecord {
                                        banned_at: Instant::now(),
                                        duration_s: ban_duration as u64,
                                        reason: lorica_api::ban::BanReason::WafCriticalRule,
                                    },
                                );
                                self.waf_violations.remove(ip);
                                warn!(
                                    ip = %ip,
                                    violations = %violations,
                                    ban_duration_s = %ban_duration,
                                    "IP auto-banned for repeated WAF violations (local counter)"
                                );
                                if let Some(ref sender) = self.alert_sender {
                                    sender.send(crate::alerts::ip_banned(
                                        ip,
                                        crate::alerts::BanCause::RepeatedWafViolations,
                                        violations,
                                        ban_duration,
                                    ));
                                }
                            }
                        }
                    }
                }

                self.write_error_response(
                    session,
                    403,
                    &ctx.request_id,
                    entry.route.error_page_html.as_deref(),
                    "Request blocked by WAF",
                    &[],
                )
                .await
            }
            lorica_waf::WafVerdict::Detected(ref mut events) => {
                for ev in events.iter_mut() {
                    ev.route_hostname = host.to_string();
                    ev.action = "detected".to_string();
                    lorica_api::metrics::record_waf_event(ev.category.as_str(), "detected");
                    self.waf_counts
                        .entry((ev.category.as_str().to_string(), "detected".to_string()))
                        .or_insert_with(|| AtomicU64::new(0))
                        .fetch_add(1, Ordering::Relaxed);
                    self.persist_waf_event(ev);
                }
                ctx.waf_detected = true;
                Ok(false)
            }
            lorica_waf::WafVerdict::Pass => Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::IpNet;
    use regex::Regex;

    #[test]
    fn an_ascii_location_is_left_as_it_is() {
        let location = "https://example.com/a%20b?q=1&r=%C3%A9#frag";
        assert!(matches!(ascii_location(location), Cow::Borrowed(l) if l == location));
    }

    #[test]
    fn a_location_outside_ascii_is_percent_encoded_byte_by_byte() {
        assert_eq!(
            ascii_location("https://exämple.com/café?q=é"),
            "https://ex%C3%A4mple.com/caf%C3%A9?q=%C3%A9"
        );
        assert_eq!(ascii_location("/a b\t\u{7f}"), "/a%20b%09%7F");
    }

    #[test]
    fn every_encoded_location_is_a_header_value_built_from_a_string() {
        for location in ["https://exämple.com/café", "/\u{1}\u{1f}x", "/💯 100"] {
            let encoded = ascii_location(location);
            assert!(
                http::HeaderValue::from_str(&encoded).is_ok(),
                "{location:?} encoded as {encoded:?}"
            );
        }
    }

    #[test]
    fn an_acme_challenge_is_one_under_both_readings() {
        assert!(is_acme_challenge_path("/.well-known/acme-challenge/tok"));
        assert!(is_acme_challenge_path("/.well-known/acme-challenge//tok"));
        for leaves in [
            "/.well-known/acme-challenge/../../admin",
            "/.well-known/acme-challenge/%2e%2e/%2e%2e/admin",
            "/.well-known/acme-challenge/..;/..;/admin",
            "/.well-known/acme-challenge/..\\..\\admin",
            "/admin",
        ] {
            assert!(!is_acme_challenge_path(leaves), "{leaves}");
        }
    }

    #[test]
    fn the_slowloris_threshold_never_wraps_on_an_unvalidated_header_timeout() {
        // Past i32::MAX seconds the former i32 product went negative and
        // every request took a 408.
        assert_eq!(
            effective_slowloris_ms(0, u32::MAX),
            u64::from(u32::MAX) * 1000
        );
        assert_eq!(effective_slowloris_ms(300, u32::MAX), 300);
        assert_eq!(effective_slowloris_ms(0, 10), 10_000);
        assert_eq!(effective_slowloris_ms(5_000, 10), 5_000);
        assert_eq!(effective_slowloris_ms(-1, 0), 0, "both layers off");
    }

    /// The three data-plane address lists (trusted proxies, WAF
    /// whitelist, per-route allow/deny) used to carry three copies of
    /// "CIDR, else bare IP, else drop". They now share one parser, so
    /// this pins the contract for all three: a CIDR is kept, a bare
    /// address becomes its single-host network, a typo is skipped and
    /// the rest of the list survives it.
    #[test]
    fn the_data_plane_address_lists_share_one_parser() {
        for field in ["trusted_proxies", "waf_whitelist_ips", "route ip_allowlist"] {
            let nets = parse_cidrs_skipping(
                &[
                    "10.0.0.0/8".to_string(),
                    "192.0.2.10".to_string(),
                    "2001:db8::/32".to_string(),
                    "  ".to_string(),
                    "not-an-address".to_string(),
                    "10.0.0.0/33".to_string(),
                ],
                field,
            );
            assert_eq!(
                nets,
                vec![
                    "10.0.0.0/8".parse::<IpNet>().expect("test cidr"),
                    "192.0.2.10/32".parse::<IpNet>().expect("test host route"),
                    "2001:db8::/32".parse::<IpNet>().expect("test v6 cidr"),
                ],
                "{field}: a bad entry is skipped, never fatal, and a bare address is a /32"
            );
        }
    }

    #[test]
    fn a_route_allowlist_of_only_typos_compiles_to_nothing() {
        // The emptiness of the COMPILED list is not the allowlist
        // gate: the caller reads the original list's emptiness, so an
        // all-malformed allowlist blocks instead of degrading to
        // allow-all. This pins the compile half of that contract.
        assert!(compile_ip_patterns(&["10.0.0.0/33".to_string()]).is_empty());
        assert_eq!(
            compile_ip_patterns(&["203.0.113.7".to_string(), "bad".to_string()]),
            vec!["203.0.113.7/32".parse::<IpNet>().expect("test host route")]
        );
    }

    fn crawler(name: &str, verification: MergedVerification) -> MergedCrawler {
        MergedCrawler {
            name: name.to_string(),
            pattern: Regex::new(r"(?i)\btestbot\b").expect("test regex compiles"),
            verification,
        }
    }

    #[test]
    fn ip_ranges_verified_stages_both_headers() {
        let net: IpNet = "203.0.113.0/24".parse().unwrap();
        let c = crawler("GPTBot", MergedVerification::IpRanges(vec![net]));
        let headers = verified_bot_headers(&c, true);
        assert_eq!(
            headers,
            vec![
                ("X-Lorica-Verified-Bot".to_string(), "GPTBot".to_string()),
                (
                    "X-Lorica-Bot-Verification".to_string(),
                    "ip_ranges".to_string()
                ),
            ]
        );
    }

    #[test]
    fn rdns_confirmed_stages_both_headers() {
        let c = crawler(
            "CCBot",
            MergedVerification::Rdns(vec![".crawl.commoncrawl.org".to_string()]),
        );
        let headers = verified_bot_headers(&c, true);
        assert_eq!(
            headers,
            vec![
                ("X-Lorica-Verified-Bot".to_string(), "CCBot".to_string()),
                ("X-Lorica-Bot-Verification".to_string(), "rdns".to_string()),
            ]
        );
    }

    #[test]
    fn rdns_fail_open_stages_nothing() {
        // Cache-miss / resolver-absent / no-peer-IP all surface here
        // as verified=false on a non-UaOnly crawler. The trust header
        // must NOT be laundered upstream (the security fix).
        let c = crawler(
            "CCBot",
            MergedVerification::Rdns(vec![".crawl.commoncrawl.org".to_string()]),
        );
        let headers = verified_bot_headers(&c, false);
        assert!(headers.is_empty(), "fail-open must stage no headers");
    }

    #[test]
    fn ua_only_stages_only_kind_header() {
        let c = crawler("Bytespider", MergedVerification::UaOnly);
        // verified flag is irrelevant for UaOnly.
        let headers = verified_bot_headers(&c, false);
        assert_eq!(
            headers,
            vec![(
                "X-Lorica-Bot-Verification".to_string(),
                "ua_only".to_string()
            )]
        );
        assert!(
            !headers
                .iter()
                .any(|(name, _)| name == "X-Lorica-Verified-Bot"),
            "UaOnly must never stage the verified-bot name header"
        );
    }
}
