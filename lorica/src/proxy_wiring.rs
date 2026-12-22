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

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use lorica_api::logs::{LogBuffer, LogEntry};
use lorica_bench::SlaCollector;
use lorica_cache::cache_control::CacheControl;
use lorica_cache::eviction::simple_lru;
use lorica_cache::key::HashBinary;
use lorica_cache::lock::CacheLock;
use lorica_cache::predictor::Predictor;
use lorica_cache::{
    CacheKey, CacheMeta, CacheOptionOverrides, CachePhase, MemCache, NoCacheReason, RespCacheable,
};
use lorica_config::models::{Backend, HealthStatus, LifecycleState, WafMode};
use lorica_core::protocols::Digest;
use lorica_core::upstreams::peer::HttpPeer;
use lorica_error::{Error, ErrorSource, ErrorType, Result};
use lorica_http::ResponseHeader;
use lorica_proxy::{FailToProxy, ProxyHttp, Session};
use lorica_waf::WafEngine;
use once_cell::sync::Lazy;
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// HTTP cache infrastructure (MemCache storage + LRU eviction)
// ---------------------------------------------------------------------------

/// Global size limit for the HTTP response cache (bytes).
/// Entries beyond this threshold are evicted in LRU order.
const CACHE_SIZE_LIMIT: usize = 128 * 1024 * 1024; // 128 MiB

/// Request body bytes buffered for WAF scanning when the route says
/// nothing else (1 MiB).
///
/// The effective cap is the route's `waf_body_scan_max_bytes` when it
/// carries one, this value otherwise. It is resolved once per request
/// into `ctx.waf_body_scan_max` (Story 10.6 AC #5), and every
/// enforcement site reads that field rather than this constant, so the
/// route snapshot is not re-read per chunk.
///
/// Applies only to bodies the engine can parse, that is those whose
/// declared `Content-Type` passes `lorica_waf::body_is_inspectable`.
/// A body outside that set is never buffered and never measured
/// against the cap: `evaluate_body` scans text, so the buffer would be
/// spent on a scan with nothing to find and the oversize rejection
/// below would be a false positive with no rule behind it.
///
/// When a route has the WAF on, the body IS inspectable, and it
/// exceeds the effective cap, the action depends on the route's
/// `waf_mode` (v1.5.1 audit H-2) :
///
/// - **Blocking** : the proxy returns `413 Payload Too Large` and
///   never forwards a single byte upstream (mirrors ModSecurity's
///   `SecRequestBodyLimitAction = Reject`).
/// - **Detection** : the proxy emits a single `BodyTruncated`
///   `WafEvent`, lets the request through, and runs the body scan
///   on the first `ctx.waf_body_scan_max` bytes (mirrors ModSecurity's
///   `ProcessPartial` and AWS WAF's Continue oversize-handling).
///
/// The previous behaviour was to scan the first MiB and silently
/// forward the entire body upstream regardless of mode, so an
/// attacker could prefix 1 MiB of inert padding before a malicious
/// payload and slip past every WAF rule. That padding bypass stays
/// closed: the prefix is text, so the body is inspectable, so the cap
/// still applies to it, at whatever value the route set.
const WAF_BODY_SCAN_DEFAULT: usize =
    lorica_config::models::WAF_BODY_SCAN_MAX_BYTES_DEFAULT as usize;

/// In-memory cache storage backend (leaked to 'static for the Storage trait).
///
/// The eviction manager keeps the complete responses under [CACHE_SIZE_LIMIT].
/// Those being written, and those evicted that a client is still reading, get
/// as much again.
pub static CACHE_BACKEND: Lazy<MemCache> =
    Lazy::new(|| MemCache::with_body_budget(2 * CACHE_SIZE_LIMIT));

/// LRU eviction manager that enforces [CACHE_SIZE_LIMIT].
/// When new entries are admitted and the total tracked size exceeds the limit,
/// the manager returns the least-recently-used keys for purging from storage.
static CACHE_EVICTION: Lazy<simple_lru::Manager> =
    Lazy::new(|| simple_lru::Manager::new(CACHE_SIZE_LIMIT));

/// How long a writer keeps the others waiting, and how long one request
/// waits in all, whatever the number of writers it waited for: past the
/// first alone, the waiting requests would become the writer one at a time,
/// each after another full wait. A request that waited this long goes to the
/// backend and is not stored.
const CACHE_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Cache lock that prevents thundering herd on cache miss.
/// When multiple requests hit the same uncached key simultaneously, only the
/// first one fetches from upstream (the writer); others wait for the writer to
/// finish and then serve the cached response, `CACHE_LOCK_TIMEOUT` at most.
static CACHE_LOCK: Lazy<&'static CacheLock> = Lazy::new(|| {
    let lock = CacheLock::new_boxed(CACHE_LOCK_TIMEOUT);
    Box::leak(lock)
});

/// Cacheability predictor. Remembers keys whose origin recently responded as
/// uncacheable (OriginNotCache, ResponseTooLarge, or a user-defined custom
/// reason) and short-circuits the cache state machine on the next request,
/// avoiding cache-lock contention and variance-key computation for assets
/// that have proved they would bypass the cache anyway.
///
/// `16 * 2048 = 32_768` keys are remembered across 16 LRU shards. A shard is
/// selected by hash so concurrent writers only contend within their shard.
/// Internal errors (InternalError, StorageError, UpstreamError, lock
/// timeouts) are not remembered - those are transient and should not poison
/// future cacheability decisions.
const CACHE_PREDICTOR_SHARDS: usize = 16;
const CACHE_PREDICTOR_SHARD_CAPACITY: usize = 2048;

static CACHE_PREDICTOR: Lazy<&'static Predictor<CACHE_PREDICTOR_SHARDS>> = Lazy::new(|| {
    Box::leak(Box::new(Predictor::<CACHE_PREDICTOR_SHARDS>::new(
        CACHE_PREDICTOR_SHARD_CAPACITY,
        None,
    )))
});

/// The scheme the client used: TLS on this connection, or what a trusted
/// proxy reported in `X-Forwarded-Proto`.
fn request_scheme(session: &Session, ctx: &RequestCtx) -> &'static str {
    let is_tls = session
        .digest()
        .and_then(|d| d.ssl_digest.as_ref())
        .is_some();
    if is_tls {
        "https"
    } else {
        ctx.forwarded_proto.unwrap_or("http")
    }
}

/// The cache entry of a request: its route, the `backends` a rule or a split
/// chose over the route's, and its URL. The port is the one the client
/// wrote, since the backend receives it and may build links with it. A route
/// or a backend is an id and `request_host` admits no control character, so
/// the line breaks keep the parts apart.
fn response_cache_key(
    session: &Session,
    ctx: &RequestCtx,
    scheme: &str,
    backends: Option<&[Backend]>,
) -> CacheKey {
    let req = session.req_header();
    let route = ctx.route_snapshot.as_ref().map_or("", |r| r.id.as_str());
    let backends: Vec<&str> = backends
        .unwrap_or_default()
        .iter()
        .map(|b| b.id.as_str())
        .collect();
    let host = &ctx.request_host;
    let authority = extract_host(req);
    let port = &authority[host_without_port(authority).len()..];
    let path_and_query = req.uri.path_and_query().map_or("/", |pq| pq.as_str());
    CacheKey::new(
        format!("{route}\n{}\n", backends.join(",")),
        format!("{scheme}://{host}{port}{path_and_query}"),
        String::new(),
    )
}

/// Whether `name` (lower case) is a header some backends build links or pick
/// a page from, beside the two Lorica writes itself: `X-Forwarded-For`, and
/// `X-Forwarded-Proto`, which the cache key holds.
fn is_unkeyed_forwarding_header(name: &str) -> bool {
    const OTHERS: [&str; 6] = [
        "forwarded",
        "x-host",
        "x-original-url",
        "x-original-host",
        "x-rewrite-url",
        "x-http-method-override",
    ];
    OTHERS.contains(&name)
        || (name.starts_with("x-forwarded-")
            && !matches!(name, "x-forwarded-for" | "x-forwarded-proto"))
}

/// The Lorica ProxyHttp implementation that routes traffic based on database configuration.
pub struct LoricaProxy {
    /// The current in-memory config, atomically swappable.
    pub config: Arc<ArcSwap<ProxyConfig>>,
    /// Shared log buffer for dashboard access log viewing.
    pub log_buffer: Arc<LogBuffer>,
    /// Live counter of active proxy connections (global).
    pub active_connections: Arc<AtomicU64>,
    /// Requests from their header to the end of their response, which a
    /// drain waits for. `active_connections` starts later, once a backend
    /// is chosen.
    pub requests_in_flight: Arc<AtomicU64>,
    /// Per-backend connection counters for graceful drain.
    pub backend_connections: Arc<BackendConnections>,
    /// Peak EWMA latency tracker for load balancing.
    pub ewma_tracker: Arc<EwmaTracker>,
    /// WAF engine for request inspection.
    pub waf_engine: Arc<WafEngine>,
    /// Passive SLA metrics collector.
    pub sla_collector: Arc<SlaCollector>,
    /// Ban list: maps banned IP addresses to (ban timestamp, ban
    /// duration in seconds, ban reason). Bans expire after the
    /// route-specific `auto_ban_duration_s`.
    pub ban_list: Arc<lorica_api::ban::BanMap>,
    /// Rate limit violation counter (per minute) for auto-ban decisions,
    /// in single-process mode. Worker mode counts in `shmem` instead, see
    /// [`LoricaProxy::rate_limit_violation_earns_ban`].
    pub rate_violations: Arc<lorica_limits::rate::Rate>,
    /// Rate-limit auto-bans this worker decided, waiting for the WAF
    /// forwarder to send them to the supervisor, which applies them on
    /// every worker. Never filled in single-process mode.
    pub rate_limit_bans: Arc<RateLimitBanQueue>,
    /// Cumulative WAF block counter per IP for WAF auto-ban (single-process fallback).
    /// In multi-worker mode the supervisor counts globally and broadcasts BanIp commands.
    pub waf_violations: Arc<DashMap<String, AtomicU64>>,
    /// Per-route active connection counters for `max_connections` enforcement.
    pub route_connections: Arc<DashMap<String, Arc<AtomicU64>>>,
    /// Global request rate tracker for flood detection, in
    /// single-process mode. Worker mode counts in `shmem` instead, see
    /// [`LoricaProxy::count_request_for_flood_defence`].
    pub global_rate: Arc<lorica_limits::rate::Rate>,
    /// Cache hit counter for dashboard stats.
    pub cache_hits: Arc<AtomicU64>,
    /// Cache miss counter for dashboard stats.
    pub cache_misses: Arc<AtomicU64>,
    /// Per-(route_id, status_code) request counters for Prometheus aggregation.
    pub request_counts: Arc<DashMap<(String, u16), AtomicU64>>,
    /// Per-(category, action) WAF event counters for Prometheus aggregation.
    pub waf_counts: Arc<DashMap<(String, String), AtomicU64>>,
    /// ACME HTTP-01 challenge store (shared with API, None in worker mode).
    pub acme_challenge_store: Option<lorica_api::acme::AcmeChallengeStore>,
    /// Non-blocking alert sender for notification dispatch.
    pub alert_sender: Option<lorica_notify::AlertSender>,
    /// This process's access-log store, whose background writer takes
    /// the access logs and WAF events (batched SQLite persistence;
    /// backlog #24). Read per request, so a store installed after a
    /// failed boot open is written to without a restart.
    pub log_store: lorica_api::server::LogStoreSlot,
    /// Per-backend circuit breaker engine. Single-process deployments
    /// hold the state machine in-process (`BreakerEngine::Local`);
    /// worker-mode deployments delegate admission and outcome
    /// reporting to the supervisor via the pipelined RPC channel so
    /// probe-slot allocation and state transitions stay consistent
    /// across workers (design § 7 WPAR-3).
    pub circuit_breaker_engine: BreakerEngine,
    /// Basic auth credential verification cache. Maps a hash of
    /// "username:password" to the timestamp of the last successful Argon2
    /// verification. Entries older than 60 s are ignored, forcing a fresh
    /// Argon2 check. This avoids ~100 ms per request on auth-protected routes.
    /// HTTP Basic Auth credential cache. Keys are the NUL-joined
    /// concatenation `"{Authorization-header-value}\0{expected_hash}"`
    /// stored verbatim - NOT a 64-bit hash digest - so two
    /// distinct credentials cannot collide and share a cache slot,
    /// which would let one bypass Argon2. Same design as the forward
    /// auth verdict cache (see SEC-AUD-01).
    basic_auth_cache: Arc<DashMap<String, Instant>>,
    /// Cross-worker shared-memory region. `Some` in worker mode
    /// (populated from the memfd the supervisor passes at fork),
    /// `None` in single-process mode. Holds cross-worker WAF counters
    /// and future shared-state primitives (see
    /// `docs/architecture/worker-shared-state.md` § 5). `'static`
    /// because the mapping lives for the process lifetime.
    pub shmem: Option<&'static lorica_shmem::SharedRegion>,
    /// Per-route token-bucket rate limiters keyed by
    /// `"{route_id}|{scope_key}"`. In single-process mode each entry
    /// is an [`lorica_limits::token_bucket::AuthoritativeBucket`]; in
    /// worker mode each entry is a [`LocalBucket`] synced every 100 ms
    /// with the supervisor via the pipelined RPC channel (see design
    /// § 6). The [`RateLimitEngine`] enum hides the dispatch.
    pub rate_limit_buckets: RateLimitEngine,
    /// Forward-auth verdict cache engine. Single-process mode uses the
    /// process-local static cache; worker mode delegates to the
    /// supervisor via the pipelined RPC channel so Allow verdicts
    /// propagate across workers and a session revocation invalidates
    /// the cache for every worker at once. See design § 7 WPAR-2.
    pub verdict_cache: VerdictCacheEngine,
    /// Two-phase config reload pending state (WPAR-8). When the
    /// supervisor issues `ConfigReloadPrepare`, the worker reads the
    /// DB, builds a fresh `ProxyConfig`, and stashes it here keyed by
    /// generation. The subsequent `ConfigReloadCommit` pops this slot
    /// and does the ArcSwap atomically across all workers at once,
    /// collapsing the divergence window from ~10-50 ms down to the
    /// UDS RTT between workers (microseconds). See design § 7 WPAR-8.
    pub pending_proxy_config: Arc<parking_lot::Mutex<Option<PendingProxyConfig>>>,
    /// GeoIP country-code resolver (v1.4.0 Epic 2). Loaded from
    /// `GlobalSettings.geoip_db_path` at startup and refreshed by
    /// the supervisor's auto-update task when enabled. Every
    /// request may consult the resolver but the check is a no-op
    /// when no DB is loaded (resolver returns None, the GeoIP
    /// guard falls through) so installations without a DB pay
    /// nothing on the hot path besides the per-route-config
    /// presence check.
    pub geoip_resolver: Arc<lorica_geoip::GeoIpResolver>,
    /// ASN resolver (v1.4.0 Epic 3 follow-up closing the
    /// `bot_protection.bypass.asns` deferred item). Same shape as
    /// `geoip_resolver`: loaded from `GlobalSettings.asn_db_path`
    /// at startup, hot-swappable. `AsnResolver::empty()` at
    /// construction so installations without an ASN DB pay
    /// nothing on the hot path.
    pub asn_resolver: Arc<lorica_geoip::AsnResolver>,
    /// Bot-protection challenge engine (v1.4.0 Epic 3). Holds the
    /// in-process pending-challenge stash (keyed by server-side
    /// nonce) that the submit handler consumes on verify. Cookie /
    /// JS PoW / Captcha modes all share the same stash; a request
    /// that never reaches the challenge stage pays nothing (the
    /// evaluator short-circuits when `route.bot_protection` is
    /// `None`).
    pub bot_engine: Arc<crate::bot::BotEngine>,
}

// Audit M-8: BreakerAdmission / BreakerEngine / VerdictCacheEngine /
// RateLimitEngine moved to proxy_wiring/engines.rs to keep this
// file below the refactor threshold. Re-exported here so
// `lorica::proxy_wiring::BreakerEngine` (etc.) still resolves.
pub mod bot_handlers;
pub mod forward_auth;
#[cfg(test)]
pub(crate) use forward_auth::{
    build_forward_auth_headers, run_forward_auth, verdict_cache_key, verdict_cache_reset_for_test,
    verdict_identity,
};
pub(crate) use forward_auth::{run_forward_auth_keyed, ForwardAuthOutcome};

mod cache_admission;
use cache_admission::{cache_admission, over_cache_cap};

mod compression;
use compression::{compresses_response, rewrite_may_apply, route_response_compression};

pub mod mirror_rewrite;
#[cfg(test)]
pub(crate) use mirror_rewrite::build_mirror_url;
pub(crate) use mirror_rewrite::{
    apply_response_rewrites, build_mirror_forward_headers, compile_rewrite_rule,
    is_stream_content_type, mirror_sample_hit, request_has_body, should_rewrite_response,
    spawn_mirrors, CompiledRewriteRule, MirrorBodyState, MirrorPending, ResponseRewriteState,
};

pub mod helpers;
// `pub` (not `pub(crate)`) for `canary_bucket` and the mTLS helpers
// because they're re-exported by integration tests under `tests/`
// (canary_e2e_test, mtls_e2e_test).
pub(crate) use helpers::{
    assemble_response_headers, cache_vary_for_request, cors_allow_origin, downstream_ssl_digest,
    extract_host, forwarded_client, forwarded_proto, host_without_port, merged_cookie_field,
    path_after_strip, pick_consistent_hash, request_host, route_upstream_attempts, sanitize_html,
    upstream_forwarded_for, vary_covers, ForwardedClient,
};
pub use helpers::{
    canary_bucket, evaluate_mtls, mtls_refusal_status, route_client_cert, HandshakeName,
    RouteClientCert,
};
#[cfg(test)]
pub(crate) use helpers::{
    compute_cache_variance, match_header_rule_backends, pick_traffic_split_backends,
};

pub mod breaker_reports;
pub mod engines;
pub use engines::{BreakerAdmission, BreakerEngine, RateLimitEngine, VerdictCacheEngine};

pub mod rate_limit;
pub use rate_limit::SupervisorRateLimits;

pub mod error_pages;
pub(crate) use error_pages::render_error_body;

pub mod config;
pub use config::{
    compute_pool_size, MtlsEnforcer, ProxyConfig, ProxyConfigGlobals, RouteEntry, SmoothWrrState,
};

pub mod lb;
pub use lb::{BackendConnections, CircuitBreaker, EwmaTracker};

pub mod context;
pub use context::RequestCtx;

pub mod ai_bot_merged;

pub mod filters;
#[cfg(test)]
pub(crate) use filters::build_redirect_location;
pub use filters::{ip_to_shmem_key, RateLimitBan, RateLimitBanQueue};

pub mod waf_body_budget;
pub use waf_body_budget::{waf_body_budget, WAF_BODY_SCAN_DEFAULT_INFLIGHT_BYTES};

pub mod sla_outcome;

pub mod worker_rpc;
#[cfg(test)]
pub(crate) use worker_rpc::handle_config_reload_commit;
pub use worker_rpc::PendingProxyConfig;

impl LoricaProxy {
    pub fn new(
        config: Arc<ArcSwap<ProxyConfig>>,
        log_buffer: Arc<LogBuffer>,
        active_connections: Arc<AtomicU64>,
        sla_collector: Arc<SlaCollector>,
    ) -> Self {
        // The request path's outbound clients are built with the proxy,
        // so a trust store that does not load is logged when the process
        // starts rather than on the first request that needs one.
        forward_auth::prepare_client();
        mirror_rewrite::prepare_client();
        Self {
            config,
            log_buffer,
            active_connections,
            requests_in_flight: Arc::new(AtomicU64::new(0)),
            backend_connections: Arc::new(BackendConnections::new()),
            ewma_tracker: Arc::new(EwmaTracker::new()),
            waf_engine: Arc::new(WafEngine::new()),
            sla_collector,
            ban_list: Arc::new(DashMap::new()),
            rate_violations: Arc::new(lorica_limits::rate::Rate::new(
                filters::RATE_LIMIT_VIOLATION_WINDOW,
            )),
            rate_limit_bans: Arc::new(RateLimitBanQueue::default()),
            waf_violations: Arc::new(DashMap::new()),
            route_connections: Arc::new(DashMap::new()),
            global_rate: Arc::new(lorica_limits::rate::Rate::new(filters::FLOOD_RATE_WINDOW)),
            cache_hits: Arc::new(AtomicU64::new(0)),
            cache_misses: Arc::new(AtomicU64::new(0)),
            request_counts: Arc::new(DashMap::new()),
            waf_counts: Arc::new(DashMap::new()),
            acme_challenge_store: None,
            alert_sender: None,
            log_store: lorica_api::server::LogStoreSlot::default(),
            circuit_breaker_engine: BreakerEngine::local(
                lorica_config::models::CIRCUIT_BREAKER_FAILURE_THRESHOLD,
                lorica_config::models::CIRCUIT_BREAKER_COOLDOWN_S,
            ),
            basic_auth_cache: Arc::new(DashMap::new()),
            shmem: None,
            rate_limit_buckets: RateLimitEngine::authoritative(),
            verdict_cache: VerdictCacheEngine::local(),
            pending_proxy_config: Arc::new(parking_lot::Mutex::new(None)),
            geoip_resolver: Arc::new(lorica_geoip::GeoIpResolver::empty()),
            asn_resolver: Arc::new(lorica_geoip::AsnResolver::empty()),
            bot_engine: Arc::new(crate::bot::BotEngine::new()),
        }
    }

    /// Spawn a background task that prunes expired entries from the
    /// basic-auth credential cache every `interval`. Without this,
    /// expired entries linger until the next successful verification
    /// inserts a new entry (which is when `retain` runs); under a
    /// sustained password-spray with no successful logins the cache
    /// would grow until process restart. The task is registered with
    /// the supplied `TaskTracker` and, like every periodic task here,
    /// ends when the process's shutdown begins (`lorica_api::shutdown`),
    /// so the exit drain does not wait on it.
    pub fn spawn_basic_auth_cache_prune(
        &self,
        tracker: &tokio_util::task::TaskTracker,
        interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        const AUTH_CACHE_TTL: Duration = Duration::from_secs(60);
        let cache = Arc::clone(&self.basic_auth_cache);
        tracker.spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await; // skip the immediate tick
            while lorica_api::shutdown::tick(&mut ticker).await {
                cache.retain(|_, t| t.elapsed() < AUTH_CACHE_TTL);
            }
        })
    }

    /// Spawn a background prune task for the bot-protection pending
    /// stash. Without this, expired challenges only get cleaned up
    /// when a new challenge happens to render (opportunistic prune
    /// in bot_handlers). Under low traffic or JavaScript-only routes,
    /// expired rows could accumulate until the 10K row cap evicts
    /// them. This task runs every 60 s and is cheap: a single
    /// `DELETE WHERE expires_at <= ?` on the SQLite table.
    pub fn spawn_bot_stash_prune(
        &self,
        tracker: &tokio_util::task::TaskTracker,
    ) -> tokio::task::JoinHandle<()> {
        let engine = Arc::clone(&self.bot_engine);
        tracker.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.tick().await; // skip the immediate tick
            while lorica_api::shutdown::tick(&mut ticker).await {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                engine.prune_expired(now).await;
            }
        })
    }

    /// Spawn a background prune task for `rate_limit_buckets`.
    ///
    /// For `scope = per_ip` every distinct client IP gets its own
    /// bucket (~100 B each), in both engines. Without eviction, a scan
    /// or high-cardinality traffic pattern leaks memory at the rate
    /// of "one bucket per unique IP" until process restart. This
    /// task walks the map on `interval` and drops any bucket whose
    /// `last_activity_ns` is older than `idle_ttl`. A future request
    /// from the same key reconstructs a fresh bucket, which starts
    /// at full capacity - acceptable (and arguably desirable) since
    /// the client has been idle past the TTL anyway.
    pub fn spawn_rate_limit_prune(
        &self,
        tracker: &tokio_util::task::TaskTracker,
        interval: Duration,
        idle_ttl: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let engine = self.rate_limit_buckets.clone();
        let idle_ttl_ns = idle_ttl.as_nanos() as u64;
        tracker.spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await; // skip the immediate tick
            while lorica_api::shutdown::tick(&mut ticker).await {
                engine.prune_idle(lorica_shmem::now_ns(), idle_ttl_ns);
            }
        })
    }

    /// Spawn a background task that syncs the worker-side `LocalBucket`
    /// cache with the supervisor's authoritative bucket registry every
    /// `interval`. Called on workers only (single-process mode uses
    /// `RateLimitEngine::Authoritative`, no sync needed).
    ///
    /// Each tick the task batches the buckets that carry unpushed
    /// consumption or sit below capacity (see
    /// [`rate_limit::collect_sync_batch`]), sends the batch to the
    /// supervisor as one `RateLimitDelta`, and applies the reply: a
    /// tracked bucket is refreshed with the authoritative count, an
    /// untracked one is dropped. See design § 6.
    pub fn spawn_rate_limit_sync(
        &self,
        tracker: &tokio_util::task::TaskTracker,
        rpc: lorica_command::RpcEndpoint,
        interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let engine = self.rate_limit_buckets.clone();
        tracker.spawn(async move {
            let buckets = match engine {
                RateLimitEngine::Local(map) => map,
                RateLimitEngine::Authoritative(_) => {
                    tracing::debug!(
                        "rate-limit sync task launched on Authoritative engine; exiting"
                    );
                    return;
                }
            };
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await; // skip the immediate tick
            let mut cursor = 0usize;
            while lorica_api::shutdown::tick(&mut ticker).await {
                let entries = rate_limit::collect_sync_batch(
                    &buckets,
                    &mut cursor,
                    rate_limit::SYNC_BATCH_MAX_ENTRIES,
                );
                if entries.is_empty() {
                    continue;
                }
                let entry_count = entries.len();
                let payload = lorica_command::command::Payload::RateLimitDelta(
                    lorica_command::RateLimitDelta { entries },
                );
                let resp = rpc
                    .request_rpc(
                        lorica_command::CommandType::RateLimitDelta,
                        payload,
                        Duration::from_millis(500),
                    )
                    .await;
                match resp {
                    Ok(resp) => match resp.payload {
                        Some(lorica_command::response::Payload::RateLimitDeltaResult(r)) => {
                            rate_limit::apply_sync_reply(&buckets, r.snapshots);
                        }
                        _ => {
                            tracing::debug!(
                                "rate-limit sync: unexpected reply payload; buckets left stale"
                            );
                        }
                    },
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            entries = entry_count,
                            "rate-limit sync: RPC failed; buckets left stale until next tick"
                        );
                    }
                }
            }
        })
    }

    /// Return a reference to the WAF engine for API access.
    pub fn waf_engine(&self) -> &Arc<WafEngine> {
        &self.waf_engine
    }
}

/// Extract the request host from the Host header, falling back to URI authority.
/// HTTP/2 uses :authority pseudo-header which pingora maps to the URI authority,
/// while the Host header may be absent.
/// Extract the LORICA_SRV backend ID from a Cookie header value.
fn extract_sticky_backend(cookie_header: &str) -> Option<&str> {
    cookie_header.split(';').find_map(|c| {
        let c = c.trim();
        c.strip_prefix("LORICA_SRV=")
    })
}

/// Generate a compact hex request ID (16 bytes = 32 hex chars).
///
/// Uses `SysRng` (getrandom) so request IDs are unpredictable and
/// collision-resistant even under concurrent same-nanosecond requests
/// on the same thread (audit M-5). The prior `DefaultHasher`
/// implementation was SipHash-keyed per process and emitted
/// deterministic output given `(now, thread_id)` inputs, so an
/// attacker observing a few IDs could predict future ones.
fn generate_request_id() -> String {
    use rand::TryRng;
    let mut bytes = [0u8; 16];
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .expect("OS RNG must produce entropy for request id");
    let hi = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
    let lo = u64::from_le_bytes(bytes[8..].try_into().expect("8 bytes"));
    format!("{hi:016x}{lo:016x}")
}

/// What `request_body_filter` returns once it has answered a request
/// itself, so the upstream leg is dropped mid-body instead of ended.
///
/// A streamed body is forwarded as it arrives, so the upstream already
/// holds part of it when a refusal is decided: the chunked
/// `max_request_body_bytes` 413 on a body the WAF does not hold (see
/// [`WafBodyHold`]). Setting the body to `None` would end it: on a
/// chunked upstream the proxy then writes the terminating chunk, and
/// the origin receives the bytes forwarded so far as a complete,
/// well-formed request. An error instead abandons the upstream
/// connection without that chunk, and an origin discards a request
/// whose body never completes.
///
/// A held body is refused before the upstream is dialled, inside
/// `request_filter`, which turns this error back into "answered" (see
/// [`LoricaProxy::hold_body_until_verdict`]).
///
/// The source is `Downstream` because the client's request caused the
/// refusal: it must not count against the backend in the circuit
/// breaker. `fail_to_proxy` keeps the response already written.
fn refused_mid_body(status: u16) -> Box<Error> {
    Error::explain(
        ErrorType::HTTPStatus(status),
        "request refused while its body was being forwarded",
    )
    .into_down()
}

/// Where a request body stands between the client and the upstream
/// while the WAF has not ruled on it.
///
/// In Blocking mode a body the engine can parse is read in full inside
/// `request_filter`, before the upstream is dialled, and handed over
/// only once the scan has passed. A refused body therefore reaches no
/// backend at all, not even as an incomplete request. The memory this
/// takes is the scan buffer itself, which already holds every byte of
/// such a body: the scan window caps it (past it, 413) and the
/// node-wide scan budget accounts for it. Detection mode, a body the
/// engine cannot parse, and a route without the WAF stream as before.
pub enum WafBodyHold {
    /// The body is forwarded to the upstream as it arrives.
    Streaming,
    /// `request_filter` is reading the body ahead of the upstream leg.
    Reading,
    /// The read is over and the upstream is owed `owed` ahead of
    /// anything the proxy reads from the client itself: the whole body
    /// once the scan passed, or, when the node-wide scan budget refused
    /// the body mid-read, the bytes read until then, after which the
    /// rest streams unscanned as it does on every other fail-open path.
    ///
    /// Kept for the whole request because each upstream attempt sends
    /// it again: `upstream_request_filter` raises `replay_due` once per
    /// attempt and the first `request_body_filter` call of that attempt
    /// lowers it.
    Released {
        owed: bytes::Bytes,
        replay_due: bool,
    },
}

/// Whether this request's body is held until the WAF has ruled on it:
/// Blocking mode, a body the engine will scan, and a body to read.
/// An upgrade request is left alone, its body is a tunnel.
fn body_hold_applies(session: &mut Session, ctx: &RequestCtx) -> bool {
    ctx.waf_body_inspect
        && ctx
            .route_snapshot
            .as_ref()
            .is_some_and(|r| matches!(r.waf_mode, WafMode::Blocking))
        && !session.as_mut().is_body_empty()
        && !session.is_upgrade_req()
}

/// How long a held body may take to arrive: each read waits at most the
/// first value, the whole body at most the second.
///
/// The gap is `downstream_idle_timeout_s`: a client that sends nothing for
/// that long is idle, whether between requests or inside one. The total is
/// the route's upstream `read_timeout_s`, which is the time a body that
/// streams has to arrive: the proxy reads the backend's response while it
/// forwards the body, a backend sends nothing before the body is complete,
/// and that read gives up after `read_timeout_s`. Holding the body
/// therefore leaves a client the same time it had when the body streamed,
/// and an operator who raises the route's timeout for a slow backend
/// raises both together. A zero or negative stored value reads as one
/// second, so no value leaves the hold unbounded.
fn body_hold_bounds(downstream_idle_timeout_s: u32, read_timeout_s: i32) -> (Duration, Duration) {
    let gap = Duration::from_secs(u64::from(downstream_idle_timeout_s.max(1)));
    let total = Duration::from_secs(u64::try_from(read_timeout_s).unwrap_or(0).max(1));
    (gap, total)
}

/// `owed` followed by whatever `body` carries.
fn prepend_owed(body: &mut Option<bytes::Bytes>, owed: bytes::Bytes) {
    if owed.is_empty() {
        return;
    }
    *body = Some(match body.take() {
        Some(rest) if !rest.is_empty() => {
            let mut joined = bytes::BytesMut::with_capacity(owed.len() + rest.len());
            joined.extend_from_slice(&owed);
            joined.extend_from_slice(&rest);
            joined.freeze()
        }
        _ => owed,
    });
}

impl LoricaProxy {
    /// Reads a Blocking-mode inspectable body in full before the
    /// upstream is dialled, through `request_body_filter`, so every
    /// limit, the scan and every refusal apply exactly as they do to a
    /// streamed body. Returns `Ok(true)` when a refusal answered the
    /// request, `Ok(false)` to proxy it. See [`WafBodyHold`].
    ///
    /// A client that sent `Expect: 100-continue` waits for a go-ahead
    /// before sending the body, and the upstream that would normally
    /// give it is not contacted yet, so the proxy answers `100
    /// Continue` itself and `upstream_request_filter` strips the
    /// header from the upstream request.
    ///
    /// The read is bounded (see [`body_hold_bounds`]): a body that stops
    /// arriving, or arrives too slowly, is answered `408` and its
    /// connection closed, with no upstream contacted.
    async fn hold_body_until_verdict(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
    ) -> Result<bool> {
        if !body_hold_applies(session, ctx) {
            return Ok(false);
        }
        if lorica_core::protocols::http::v1::common::is_expect_continue_req(session.req_header()) {
            let go_ahead = ResponseHeader::build(100, None)?;
            session
                .write_response_header(Box::new(go_ahead), false)
                .await?;
        }
        let (gap, total) = body_hold_bounds(
            self.config.load().downstream_idle_timeout_s,
            ctx.route_snapshot
                .as_ref()
                .map_or(0, |route| route.read_timeout_s),
        );
        let deadline = Instant::now() + total;
        ctx.waf_body_hold = WafBodyHold::Reading;
        loop {
            let wait = gap.min(deadline.saturating_duration_since(Instant::now()));
            let read =
                tokio::time::timeout(wait, session.downstream_session.read_request_body()).await;
            let mut chunk = match read {
                Ok(Ok(chunk)) => chunk,
                // The session's own read timeout (HTTP/1.1) is the same
                // stall seen from below.
                Ok(Err(e)) if matches!(e.etype(), ErrorType::ReadTimedout) => {
                    return self.refuse_stalled_body(session, ctx, gap, total).await;
                }
                Ok(Err(e)) => return Err(e.into_down()),
                Err(_) => return self.refuse_stalled_body(session, ctx, gap, total).await,
            };
            let end_of_stream = chunk.is_none() || session.is_body_done();
            session
                .downstream_modules_ctx
                .request_body_filter(&mut chunk, end_of_stream)
                .await?;
            if let Err(e) = self
                .request_body_filter(session, &mut chunk, end_of_stream, ctx)
                .await
            {
                // A refusal has written a final response: the request
                // is answered and no upstream was dialled for it.
                let answered = session
                    .response_written()
                    .is_some_and(|r| !r.status.is_informational());
                return if answered { Ok(true) } else { Err(e) };
            }
            if matches!(ctx.waf_body_hold, WafBodyHold::Reading) {
                if !end_of_stream {
                    continue;
                }
                let owed = ctx
                    .waf_body_buffer
                    .take()
                    .map(bytes::Bytes::from)
                    .unwrap_or_default();
                ctx.waf_body_hold = WafBodyHold::Released {
                    owed,
                    replay_due: false,
                };
                return Ok(false);
            }
            // The scan budget refused this chunk: the filter released
            // the prefix it held, this chunk follows it, and the rest of
            // the body streams.
            if let (WafBodyHold::Released { owed, .. }, Some(chunk)) =
                (&mut ctx.waf_body_hold, chunk)
            {
                let mut joined = Some(chunk);
                prepend_owed(&mut joined, std::mem::take(owed));
                *owed = joined.unwrap_or_default();
            }
            return Ok(false);
        }
    }

    /// Answers a held body that did not arrive in time with `408` and
    /// closes the connection (RFC 9110 section 15.5.9): the rest of the
    /// body was never read, so the connection cannot carry another request.
    async fn refuse_stalled_body(
        &self,
        session: &mut Session,
        ctx: &mut RequestCtx,
        gap: Duration,
        total: Duration,
    ) -> Result<bool> {
        warn!(
            route_id = ctx.route_snapshot.as_ref().map_or("-", |r| r.id.as_str()),
            request_id = %ctx.request_id,
            body_bytes_received = ctx.body_bytes_received,
            gap_s = gap.as_secs(),
            total_s = total.as_secs(),
            "request body held for the WAF did not arrive in time (408)"
        );
        ctx.block_reason = Some("request body timeout".to_string());
        ctx.waf_body_buffer = None;
        ctx.waf_body_reservation = None;
        session.set_keepalive(None);
        let error_page_html = ctx
            .route_snapshot
            .as_ref()
            .and_then(|r| r.error_page_html.clone());
        self.write_error_response(
            session,
            408,
            &ctx.request_id,
            error_page_html.as_deref(),
            "Request body took too long",
            &[],
        )
        .await
    }
}

/// Escape HTML special characters to prevent XSS when injecting dynamic values
/// into HTML templates (e.g. error pages).
fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

#[async_trait]
impl ProxyHttp for LoricaProxy {
    type CTX = RequestCtx;

    fn init_downstream_modules(&self, modules: &mut lorica_core::modules::http::HttpModules) {
        // Default compression module (disabled; per-route compression is
        // set in response_compression)
        modules.add_module(
            lorica_core::modules::http::compression::ResponseCompressionBuilder::enable(0),
        );
        // gRPC-Web bridge: transparently converts HTTP/1.1 gRPC-web requests
        // (application/grpc-web) to HTTP/2 gRPC for the upstream backend.
        modules.add_module(Box::new(lorica_core::modules::http::grpc_web::GrpcWeb));
    }

    /// Backlog #82. Read from the live snapshot, so a settings change
    /// reaches the next connection and the next HTTP/1.1 reuse after a
    /// reload, in every worker the snapshot reaches.
    fn downstream_idle_timeout(&self) -> Option<Duration> {
        match self.config.load().downstream_idle_timeout_s {
            0 => None,
            seconds => Some(Duration::from_secs(u64::from(seconds))),
        }
    }

    /// Story 8.10 AC #1, enforced while the header is read: the global
    /// `header_timeout_s` bounds every HTTP/1.x request header, first byte
    /// to end of headers, on every route. Read from the live snapshot
    /// before every request, like the idle timeout. `0` disables it.
    fn downstream_header_timeout(&self) -> Option<Duration> {
        match self.config.load().header_timeout_s {
            0 => None,
            seconds => Some(Duration::from_secs(u64::from(seconds))),
        }
    }

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx {
            start_time: Instant::now(),
            backend_addr: None,
            matched_host: None,
            matched_path: None,
            route_id: None,
            waf_blocked: false,
            waf_detected: false,
            route_snapshot: None,
            matched_route_entry: None,
            request_host: String::new(),
            path_rewrite_regex: None,
            request_id: generate_request_id(),
            access_log_enabled: true,
            client_ip: None,
            client_ip_addr: None,
            is_xff: false,
            xff_proxy_ip: None,
            forwarded_proto: None,
            source: String::new(),
            route_conn_counter: None,
            rate_limit_info: None,
            retry_count: 0,
            matched_backends: None,
            path_rule_literal_redirect: false,
            block_reason: None,
            body_bytes_received: 0,
            waf_body_buffer: None,
            waf_body_inspect: false,
            waf_body_scan_max: WAF_BODY_SCAN_DEFAULT,
            waf_body_reservation: None,
            waf_body_scan_skipped_budget: false,
            waf_body_truncated: false,
            waf_body_hold: WafBodyHold::Streaming,
            sticky_backend_id: None,
            forward_auth_inject: Arc::default(),
            ai_bot_inject: Vec::new(),
            mirror_pending: None,
            mirror_body_state: None,
            breaker_probe_backend: None,
            response_rewrite_state: None,
            response_rewrite_rules: None,
            deferred_compression: None,
            rewrite_compression: None,
            outgoing_traceparent: None,
            incoming_traceparent: None,
            traceparent_from_client: false,
            root_tracing_span: tracing::Span::none(),
            capture: None,
            in_flight: context::InFlightRequest::new(&self.requests_in_flight),
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool>
    where
        Self::CTX: Send + Sync,
    {
        // W3C trace context capture. Runs before everything else so
        // even ACME challenges carry a traceparent forward. If the
        // client sent a well-formed header we keep the trace_id and
        // roll a new parent_id (Lorica sits between client and
        // origin); otherwise we synthesise a fresh trace seeded on
        // the request_id so backend sidecars can still correlate.
        // Parsing is ~50 ns and runs regardless of the `otel` feature
        // so header pass-through is always available.
        let incoming = session
            .req_header()
            .headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .and_then(crate::otel::TraceParent::parse);
        if let Some(ref parent) = incoming {
            ctx.outgoing_traceparent = Some(parent.child(&ctx.request_id));
            ctx.traceparent_from_client = true;
        } else {
            ctx.outgoing_traceparent =
                Some(crate::otel::traceparent_from_request_id(&ctx.request_id));
            ctx.traceparent_from_client = false;
        }
        ctx.incoming_traceparent = incoming;

        // Build the per-request tracing span. With the `otel` feature
        // on, the tracing_opentelemetry bridge mirrors this into an
        // OTel span via `on_new_span` *at span creation time* - and
        // the bridge latches `trace_id` right then from the currently-
        // attached OTel Context. Calling `OpenTelemetrySpanExt::set_parent`
        // AFTER creation only updates `OtelData.parent_cx`, not the
        // already-frozen builder trace_id, so the OTel span ends up
        // with an SDK-generated trace_id that does not match the
        // client's W3C header.
        //
        // Fix: attach the W3C remote span context as the current
        // OTel context BEFORE `info_span!` expansion, via
        // `Context::attach()`. The guard lives just long enough for
        // the macro to evaluate - `on_new_span` reads
        // `Context::current()`, picks up our remote parent, and
        // bakes the client's trace_id into the builder. We drop the
        // guard as the `info_span!` expression returns, so nothing
        // downstream inherits the attached context by accident.
        // The resulting `tracing::Span` carries the right trace_id
        // and can still be `set_parent`-ed later for edge cases.
        #[cfg(feature = "otel")]
        let _otel_cx_guard = ctx.incoming_traceparent.as_ref().and_then(|p| {
            use opentelemetry::trace::{
                SpanContext, SpanId, TraceContextExt as _, TraceFlags, TraceId, TraceState,
            };
            use opentelemetry::Context;
            let tid = TraceId::from_hex(&p.trace_id).ok()?;
            let sid = SpanId::from_hex(&p.parent_id).ok()?;
            let sc = SpanContext::new(
                tid,
                sid,
                TraceFlags::new(p.flags),
                true, // remote
                TraceState::default(),
            );
            Some(Context::new().with_remote_span_context(sc).attach())
        });

        let span = tracing::info_span!(
            "http_request",
            otel.kind = "server",
            http.request.method = %session.req_header().method.as_str(),
            url.path = %session.req_header().uri.path(),
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            request_id = %ctx.request_id,
            lorica.route_id = tracing::field::Empty,
            http.response.status_code = tracing::field::Empty,
            client.geo.country_iso_code = tracing::field::Empty,
            server.address = tracing::field::Empty,
            client.address = tracing::field::Empty,
            network.peer.address = tracing::field::Empty,
            lorica.latency_ms = tracing::field::Empty,
            lorica.trace.origin = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
            error.message = tracing::field::Empty,
            bot_protection.challenge.outcome = tracing::field::Empty,
            bot_protection.challenge.mode = tracing::field::Empty,
            bot_protection.challenge.reason = tracing::field::Empty,
        );

        // Drop the context guard now that the span has latched its
        // trace_id. Any subsequent code that inherits from
        // `Context::current()` (e.g. a manually-created OTel span
        // inside a child helper) will see the surrounding context,
        // not the W3C remote parent we briefly attached.
        #[cfg(feature = "otel")]
        drop(_otel_cx_guard);

        // Stamp the log-correlation fields now so the first events
        // inside the body (ACME challenge log, flood log) see them.
        if let Some(ref tp) = ctx.outgoing_traceparent {
            span.record("trace_id", tp.trace_id.as_str());
            span.record("span_id", tp.parent_id.as_str());
        }
        ctx.root_tracing_span = span.clone();

        // Run the body instrumented with the span. `.instrument`
        // re-enters the span on every poll so log records + nested
        // `#[instrument]` child hooks (upstream_request_filter,
        // response_filter, logging, fail_to_proxy) inherit it as
        // their parent without the body having to thread the span
        // manually. Kept as an inline `async move` rather than a
        // separate method because `impl ProxyHttp for LoricaProxy`
        // only accepts trait methods.
        use tracing::Instrument as _;
        async move {
            let config = self.config.load();

            // Client IP resolution (the connection's client address, or
            // XFF behind a trusted proxy on a connection that did not
            // come through a PROXY header), first of all: it is never terminal, and
            // every stage that can answer the request, the access log
            // and the console line read the address it stamps on ctx,
            // so all of them name the same client.
            let check_ip = self.resolve_client_ip(session, ctx, &config);

            // ACME HTTP-01 challenge intercept (must respond before any other check)
            if let Some(ref challenge_store) = self.acme_challenge_store {
                let path = session.req_header().uri.path();
                if let Some(token) = path.strip_prefix(filters::ACME_CHALLENGE_PATH_PREFIX) {
                    // Nothing is logged here: this is an unauthenticated
                    // public path and the token is caller-controlled
                    // text. `get` validates its shape and refuses an
                    // expired entry. Matched on the raw path alone: this
                    // answers a stored token itself and forwards nothing,
                    // and any other path falls through to every check
                    // below.
                    if let Some(key_auth) = challenge_store.get(token).await {
                        let mut header = ResponseHeader::build(200, None)?;
                        header.insert_header("Content-Type", "text/plain")?;
                        header.insert_header("Content-Length", key_auth.len().to_string())?;
                        session
                            .write_response_header(Box::new(header), false)
                            .await?;
                        session
                            .write_response_body(Some(bytes::Bytes::from(key_auth)), true)
                            .await?;
                        return Ok(true);
                    }
                }
            }

            // Bot-protection cross-cutting endpoints (solve + captcha image)
            if let Some(handled) = self.check_bot_endpoints(session, ctx).await? {
                return Ok(handled);
            }

            // Global flood tracking (before any other processing)
            self.count_request_for_flood_defence(
                config.flood_threshold_rps,
                lorica_shmem::now_ns(),
            );

            // Global connection limit (before any other processing)
            if let Some(handled) = self
                .check_global_connection_limit(session, ctx, &config)
                .await?
            {
                return Ok(handled);
            }

            // Global WAF whitelist: IPs in this list bypass ban checks, IP blocklist,
            // rate limiting, and WAF evaluation entirely.
            let is_whitelisted = ctx
                .client_ip_addr
                .as_ref()
                .is_some_and(|addr| config.waf_whitelist.iter().any(|net| net.contains(addr)));

            // Ban list + IP blocklist checks (skipped for whitelisted IPs)
            if !is_whitelisted {
                if let Some(ref ip) = check_ip {
                    if let Some(handled) = self.check_ban_and_blocklist(session, ctx, ip).await? {
                        return Ok(handled);
                    }
                }
            }

            // The host routes are looked up by, once for every stage. A
            // host followed by anything but a port, or a bracketed one
            // that is not an IPv6 literal, is refused like the other
            // malformed hosts: routed by the host alone, the rest would
            // reach that route's backend and its forward-auth service.
            match request_host(session.req_header()) {
                Ok(host) => ctx.request_host = host.into_owned(),
                Err(_) => {
                    ctx.block_reason = Some("malformed Host header".into());
                    return self
                        .write_error_response(
                            session,
                            400,
                            &ctx.request_id,
                            None,
                            "Bad request",
                            &[],
                        )
                        .await;
                }
            }

            // A path whose normalised reading selects another route, or
            // another path rule of its route, than the path as sent is
            // refused: forwarded as sent under the first, a backend that
            // normalises it would serve what the second one guards. Every
            // later stage that matches a path rule (the rate limit, the
            // backend selection) can then read the raw path alone.
            let selects_alike = config
                .selects_alike_once_normalised(&ctx.request_host, session.req_header().uri.path());
            if !selects_alike {
                ctx.block_reason =
                    Some("request path selects another route or path rule once normalised".into());
                return self
                    .write_error_response(session, 400, &ctx.request_id, None, "Bad request", &[])
                    .await;
            }

            let req = session.req_header();
            let path = req.uri.path();

            // Find matching route (exact hostname first, then wildcard).
            // Cache the matched entry in ctx so upstream_peer does not
            // re-run find_route on the same request.
            let entry = match config.find_route(&ctx.request_host, path) {
                Some(e) => e,
                None => return Ok(false), // No route = let upstream_peer handle 404
            };
            ctx.matched_route_entry = Some(Arc::clone(entry));

            // Store route snapshot, precompiled regex, and access log setting for later pipeline stages
            ctx.route_snapshot = Some(Arc::clone(&entry.route));
            ctx.path_rewrite_regex = entry.path_rewrite_regex.clone(); // Arc::clone, cheap
            ctx.access_log_enabled = entry.route.access_log_enabled;

            // Traffic capture, phase one (Story 10.1). A node with no
            // capture rule at all pays one length check; a node that has
            // some, but none on this route, pays one hash lookup. Either
            // way the request allocates nothing and the body filters see
            // one `None` check per chunk. The decision is taken once
            // here and never re-evaluated per chunk.
            if !config.capture_rules.is_empty()
                && config.capture_rules.has_rules_for_route(&entry.route.id)
            {
                // The access log's address, not the TCP peer: behind a
                // trusted proxy those differ, and a rule's `source_cidrs`
                // has to name the same client an operator reading the log
                // sees. An address that did not resolve reads as
                // 0.0.0.0, which satisfies no narrowing CIDR - the same
                // stance the header matcher takes on a value it cannot
                // read.
                let client_ip = ctx
                    .client_ip_addr
                    .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                let candidates = config.capture_rules.candidates_for_request(
                    &entry.route.id,
                    req.method.as_str(),
                    path,
                    &req.headers,
                    client_ip,
                    chrono::Utc::now(),
                );
                // The route and the compiled set travel WITH the state.
                // `ctx.route_id` is only set in `upstream_peer`, which
                // every early return below (websocket gate, redirect,
                // rate limit, mTLS, forward_auth, maintenance, basic
                // auth, return_status, robots, IP lists, AI bot, geoip,
                // bot protection, WAF) skips, so `logging` would
                // otherwise have no route to look the rules up by and a
                // rule watching 4xx could never record a refusal.
                ctx.capture = crate::capture::CaptureState::new(
                    crate::capture::node_budget(),
                    &config.capture_rules,
                    &entry.route.id,
                    &candidates,
                )
                .map(Box::new);
            }

            // Block WebSocket upgrades if disabled on this route
            if let Some(handled) = self.check_websocket_gate(session, ctx, entry).await? {
                return Ok(handled);
            }

            // Force HTTPS redirect + hostname redirect
            if let Some(handled) = self.check_route_redirects(session, ctx, entry).await? {
                return Ok(handled);
            }

            // Unified per-route rate limit (structured `rate_limit` struct
            // or a legacy `rate_limit_rps` route synthesised through the
            // compatibility shim). Story 8.10 AC #3/#4/#5.
            if let Some(handled) = self
                .check_structured_rate_limit(session, ctx, entry, is_whitelisted, &config)
                .await?
            {
                return Ok(handled);
            }

            // mTLS client verification (before forward_auth)
            if let Some(handled) = self.check_mtls(session, ctx, entry).await? {
                return Ok(handled);
            }

            // Forward authentication (external auth service gate)
            if let Some(handled) = self.check_forward_auth(session, ctx, entry).await? {
                return Ok(handled);
            }

            // Backend selection: header rules, canary split, path rules
            self.apply_backend_selection(session, ctx, entry);

            // Maintenance mode - return 503 with optional custom HTML
            if let Some(handled) = self.check_maintenance_mode(session, ctx).await? {
                return Ok(handled);
            }

            // HTTP Basic Auth (per-route, Argon2 with verification cache)
            if let Some(handled) = self.check_basic_auth(session, ctx).await? {
                return Ok(handled);
            }

            // Direct status response (return_status) / external redirect (redirect_to)
            if let Some(handled) = self.check_return_status_and_redirect(session, ctx).await? {
                return Ok(handled);
            }

            // Story 8.2 AC #10. Auto-served /robots.txt for routes
            // that opted in via `Route.serve_robots_txt = true`.
            // Lands BETWEEN return_status and ip_allow_deny so a
            // decommissioned route (return_status=410) keeps
            // returning 410 for /robots.txt too, while ip_allow_deny
            // stays an access-policy gate that would over-block the
            // public /robots.txt endpoint per RFC 9309.
            if let Some(handled) = self.check_robots_txt(session, entry).await? {
                return Ok(handled);
            }

            // Per-route IP allowlist/denylist
            if let Some(ref ip) = check_ip {
                if let Some(handled) = self.check_ip_allow_deny(session, ctx, entry, ip).await? {
                    return Ok(handled);
                }
            }

            // Story 8.2 AC #1 + #3. AI / LLM crawler deny-list.
            // Lands AFTER ip_allow_deny so a manually-allowlisted IP
            // bypasses AI policy too, and BEFORE geoip so deny
            // verdicts don't pay for the mmdb decode_path lookup
            // unnecessarily.
            if let Some(handled) = self
                .check_ai_bot(session, ctx, entry, check_ip.as_deref(), &config)
                .await?
            {
                return Ok(handled);
            }

            // Per-route GeoIP country filter; resolves the country once
            // and hands it to the bot-protection stage below.
            let (geo_handled, cached_country) =
                self.check_geoip_filter(session, ctx, entry).await?;
            if let Some(handled) = geo_handled {
                return Ok(handled);
            }

            // Per-route bot-protection evaluation (challenge / pass)
            if let Some(handled) = self
                .check_bot_protection(session, ctx, entry, &cached_country)
                .await?
            {
                return Ok(handled);
            }

            // Slowloris detection (headers took too long to arrive). The
            // global `header_timeout_s` (Story 8.10 AC #1) applies as a
            // floor across every route on top of `slowloris_threshold_ms`.
            if let Some(handled) = self
                .check_slowloris(
                    session,
                    ctx,
                    entry,
                    check_ip.as_deref(),
                    config.header_timeout_s,
                )
                .await?
            {
                return Ok(handled);
            }

            // Request body size limit + WAF body-scan cap (advertised CL)
            if let Some(handled) = self.check_body_limits(session, ctx, entry).await? {
                return Ok(handled);
            }

            // WAF evaluation over path / query / headers
            if self
                .evaluate_waf_request(session, ctx, entry, check_ip.as_deref(), is_whitelisted)
                .await?
            {
                return Ok(true);
            }

            // Request mirroring: fire-and-forget shadow copies. After
            // every stage that can refuse the request on security
            // grounds, so a shadow backend never sees a request the
            // primary was protected from. Before the body hold, which
            // feeds the held body through `request_body_filter`: that is
            // where a body-bearing mirror buffers its copy, and where a
            // body the WAF refuses cancels it.
            self.setup_request_mirror(session, ctx, entry);

            // Blocking-mode body hold: the body is read and scanned before
            // the upstream is dialled
            if self.hold_body_until_verdict(session, ctx).await? {
                return Ok(true);
            }

            // Per-route max connections enforcement (terminal stage). Last,
            // so the slot is taken only by a request about to be proxied:
            // a client holding a body back, or refused on any stage above,
            // never occupies one.
            Ok(self
                .check_route_connection_limit(session, ctx, entry)
                .await?
                .unwrap_or(false))
        }
        .instrument(span)
        .await
    }

    /// Handle incoming request body chunks.
    ///
    /// This method performs three functions:
    /// 1. Enforces `max_request_body_bytes` for chunked transfer encoding
    ///    (Content-Length-based enforcement is done in `request_filter`).
    /// 2. Enforces the WAF body-scan cap (`ctx.waf_body_scan_max`,
    ///    resolved once from the route) when `ctx.waf_body_inspect`
    ///    says the engine will read this body (v1.5.1 audit H-2).
    ///    Action depends on `route.waf_mode` : Blocking returns 413 ;
    ///    Detection emits a `BodyTruncated` `WafEvent` once and lets
    ///    the request through with a partial scan (matches ModSecurity
    ///    `ProcessPartial` and AWS WAF Continue).
    /// 3. Buffers the request body for WAF scanning, under the same
    ///    condition and under the node-wide in-flight budget. When the
    ///    full body is received (`end_of_stream`), the WAF engine
    ///    evaluates the buffered body. A body the budget cannot admit
    ///    is forwarded unscanned in both modes (Story 10.6 AC #7).
    ///
    /// Steps 2 and 3 are skipped entirely for a body the engine
    /// cannot parse: no buffer, no cap, no scan, and the route's
    /// `max_request_body_bytes` in step 1 is the only ceiling left.
    ///
    /// Every refusal here writes its response and then returns
    /// [`refused_mid_body`], never `Ok` with the body cleared: the
    /// upstream must see the request cut off, not completed.
    ///
    /// A Blocking-mode body the engine scans runs through here inside
    /// `request_filter`, before the upstream is dialled
    /// ([`WafBodyHold`]); the proxy's own first call of each upstream
    /// attempt then hands over the bytes owed, ahead of its own chunk.
    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        let owed = match &mut ctx.waf_body_hold {
            WafBodyHold::Released { owed, replay_due } if *replay_due => {
                *replay_due = false;
                Some(owed.clone())
            }
            _ => None,
        };

        if let Some(ref chunk) = body {
            ctx.body_bytes_received += chunk.len() as u64;

            // Chunked transfer body size enforcement.
            // Content-Length based check is in request_filter; this catches
            // Transfer-Encoding: chunked requests that have no Content-Length.
            if let Some(max) = ctx
                .route_snapshot
                .as_ref()
                .and_then(|r| r.max_request_body_bytes)
            {
                if ctx.body_bytes_received > max {
                    warn!(
                        received = ctx.body_bytes_received,
                        max = max,
                        "chunked request body exceeds max_request_body_bytes (413)"
                    );
                    let header = lorica_http::ResponseHeader::build(413, None)?;
                    session
                        .write_response_header(Box::new(header), true)
                        .await?;
                    return Err(refused_mid_body(413));
                }
            }

            // WAF body-scan cap (v1.5.1 audit H-2). When the engine
            // is going to read this body and the running size exceeds
            // the scan window, the action depends on the route's
            // `waf_mode`. Blocking returns 413 ; Detection emits a
            // single `BodyTruncated` event for visibility and proceeds
            // with the partially-buffered prefix (matches the
            // ModSecurity `SecRequestBodyLimitAction = ProcessPartial`
            // and AWS WAF Continue oversize-handling). Catches the
            // chunked / no-Content-Length case ; the advertised-CL
            // fast-path is in `request_filter`. The previous
            // unconditional buffer-and-forward behaviour silently
            // dropped post-cap bytes from the scan while still
            // forwarding them upstream, so a 1 MiB padding prefix
            // slipped past every signature.
            //
            // `ctx.waf_body_inspect` is read rather than the route
            // snapshot, so a body the engine cannot parse pays for
            // none of this and the route fields are cloned only on
            // the oversize path rather than on every chunk.
            let cap_meta =
                if ctx.waf_body_inspect && ctx.body_bytes_received > ctx.waf_body_scan_max as u64 {
                    ctx.route_snapshot
                        .as_ref()
                        .map(|r| (r.waf_mode.clone(), r.id.clone(), r.hostname.clone()))
                } else {
                    None
                };
            if let Some((waf_mode, route_id, route_hostname)) = cap_meta {
                match waf_mode {
                    WafMode::Blocking => {
                        warn!(
                            received = ctx.body_bytes_received,
                            cap = ctx.waf_body_scan_max,
                            route_id = %route_id,
                            "request body exceeds WAF scan window (413, blocking, streaming)"
                        );
                        lorica_api::metrics::inc_waf_body_scan_outcome("rejected");
                        let header = lorica_http::ResponseHeader::build(413, None)?;
                        session
                            .write_response_header(Box::new(header), true)
                            .await?;
                        return Err(refused_mid_body(413));
                    }
                    WafMode::Detection => {
                        let observed = ctx.body_bytes_received;
                        self.record_waf_body_truncated(ctx, &route_id, &route_hostname, observed);
                        // Fall through : buffer-extend below
                        // will refuse to grow past the cap, so
                        // the scan still runs on the prefix
                        // but the rest of the body proceeds
                        // upstream untouched.
                    }
                }
            }

            // Buffer body for WAF scanning (only when the engine
            // will read it). The `buffered < ctx.waf_body_scan_max`
            // guard caps the buffer growth so Detection-mode requests
            // past the cap keep the first-`waf_body_scan_max`-byte
            // prefix and discard the rest. Blocking-mode requests
            // already returned with 413 above so the guard is moot in
            // that branch ; keep it as defense-in-depth in case a
            // future refactor changes the return semantics.
            //
            // Every byte kept is reserved from the node-wide budget
            // first (Story 10.6 AC #7). One atomic read-modify-write
            // per buffered chunk, no lock, nothing held across the
            // upstream write. Over budget, the request is forwarded
            // unscanned rather than rejected; the reasoning for that
            // direction is on `waf_body_budget`.
            if ctx.waf_body_inspect {
                let buffered = ctx.waf_body_buffer.as_ref().map_or(0, Vec::len);
                if buffered < ctx.waf_body_scan_max {
                    let to_copy = chunk.len().min(ctx.waf_body_scan_max - buffered);
                    let reservation = ctx
                        .waf_body_reservation
                        .get_or_insert_with(|| waf_body_budget().reservation());
                    if reservation.grow(to_copy) {
                        ctx.waf_body_buffer
                            .get_or_insert_with(Vec::new)
                            .extend_from_slice(&chunk[..to_copy]);
                    } else {
                        let observed = ctx.body_bytes_received;
                        let route_meta = ctx
                            .route_snapshot
                            .as_ref()
                            .map(|r| (r.id.clone(), r.hostname.clone()));
                        let (route_id, route_hostname) =
                            route_meta.unwrap_or_else(|| ("-".to_string(), "-".to_string()));
                        self.record_waf_body_scan_skipped_budget(
                            ctx,
                            &route_id,
                            &route_hostname,
                            observed,
                        );
                        // Nothing further is buffered, measured or
                        // scanned for this request, in either WAF
                        // mode. Dropping the reservation returns the
                        // prefix it had already taken, unless that
                        // prefix was held back from the upstream: the
                        // upstream is still owed it, and the bytes
                        // stay reserved for as long as they are held.
                        ctx.waf_body_inspect = false;
                        let prefix = ctx.waf_body_buffer.take();
                        if matches!(ctx.waf_body_hold, WafBodyHold::Reading) {
                            ctx.waf_body_hold = WafBodyHold::Released {
                                owed: prefix.map(bytes::Bytes::from).unwrap_or_default(),
                                replay_due: false,
                            };
                        } else {
                            ctx.waf_body_reservation = None;
                        }
                    }
                }
            }

            // Traffic capture, request side (Story 10.1). The chunk is
            // read, never replaced: a request being captured reaches the
            // upstream byte for byte, including the bytes past the
            // rule's cap. Buffering stops at the cap and at the
            // node-wide ceiling; both are decided inside `push_request`.
            if let Some(ref mut capture) = ctx.capture {
                capture.push_request(chunk);
            }

            // Buffer body for mirror sub-request. Independent of WAF
            // buffering: the WAF buffers only inspectable bodies and
            // caps at 1 MiB hardcoded, the mirror buffers every body
            // and uses the route's configurable max_body_bytes. Overflow switches
            // the state to Overflowed so the mirror is skipped at
            // end_of_stream (a truncated body would lie to the shadow).
            if let Some(ref pending) = ctx.mirror_pending {
                if let Some(state) = ctx.mirror_body_state.take() {
                    match state {
                        MirrorBodyState::Active(mut buf) => {
                            if buf.len() + chunk.len() > pending.max_body_bytes {
                                tracing::debug!(
                                    max = pending.max_body_bytes,
                                    "mirror: body exceeded max_body_bytes, skipping"
                                );
                                ctx.mirror_body_state = Some(MirrorBodyState::Overflowed);
                            } else {
                                buf.extend_from_slice(chunk);
                                ctx.mirror_body_state = Some(MirrorBodyState::Active(buf));
                            }
                        }
                        MirrorBodyState::Overflowed => {
                            ctx.mirror_body_state = Some(MirrorBodyState::Overflowed);
                        }
                    }
                }
            }
        }

        // When the full body is received, run WAF body evaluation
        if end_of_stream {
            if let Some(ref buf) = ctx.waf_body_buffer {
                if !buf.is_empty() {
                    let host = ctx.matched_host.as_deref().unwrap_or("-");
                    let client_ip = ctx.client_ip.as_deref().unwrap_or("-");

                    let waf_mode = match ctx.route_snapshot.as_ref().map(|r| &r.waf_mode) {
                        Some(WafMode::Blocking) => lorica_waf::WafMode::Blocking,
                        _ => lorica_waf::WafMode::Detection,
                    };

                    // One `scanned` per request that actually reached
                    // the engine, so the five outcomes of
                    // `lorica_waf_body_scans_total` partition the
                    // bodies a WAF-enabled route saw.
                    lorica_api::metrics::inc_waf_body_scan_outcome("scanned");
                    let mut verdict = self
                        .waf_engine
                        .evaluate_body(waf_mode, buf, host, client_ip);

                    match verdict {
                        lorica_waf::WafVerdict::Blocked(ref mut events) => {
                            for ev in events.iter_mut() {
                                ev.route_hostname = host.to_string();
                                ev.action = "blocked".to_string();
                                lorica_api::metrics::record_waf_event(
                                    ev.category.as_str(),
                                    "blocked",
                                );
                                self.waf_counts
                                    .entry((
                                        ev.category.as_str().to_string(),
                                        "blocked".to_string(),
                                    ))
                                    .or_insert_with(|| AtomicU64::new(0))
                                    .fetch_add(1, Ordering::Relaxed);
                                self.persist_waf_event(ev);
                            }
                            ctx.waf_blocked = true;
                            let custom_html = ctx
                                .route_snapshot
                                .as_ref()
                                .and_then(|r| r.error_page_html.as_deref())
                                .map(|s| s.to_string());
                            self.write_error_response(
                                session,
                                403,
                                &ctx.request_id,
                                custom_html.as_deref(),
                                "Request body blocked by WAF",
                                &[],
                            )
                            .await?;
                            return Err(refused_mid_body(403));
                        }
                        lorica_waf::WafVerdict::Detected(ref mut events) => {
                            for ev in events.iter_mut() {
                                ev.route_hostname = host.to_string();
                                ev.action = "detected".to_string();
                                lorica_api::metrics::record_waf_event(
                                    ev.category.as_str(),
                                    "detected",
                                );
                                self.waf_counts
                                    .entry((
                                        ev.category.as_str().to_string(),
                                        "detected".to_string(),
                                    ))
                                    .or_insert_with(|| AtomicU64::new(0))
                                    .fetch_add(1, Ordering::Relaxed);
                                self.persist_waf_event(ev);
                            }
                            ctx.waf_detected = true;
                        }
                        lorica_waf::WafVerdict::Pass => {}
                    }
                }
            }
        }

        // End of stream: fire the mirror sub-request with the buffered
        // body (or skip it on overflow). After the WAF verdict, so a
        // body the WAF refused never reaches the shadow backend either;
        // otherwise regardless of WAF status - WAF may allow the request
        // while the mirror has overflowed, or vice versa.
        if end_of_stream {
            if let (Some(pending), Some(body_state)) =
                (ctx.mirror_pending.take(), ctx.mirror_body_state.take())
            {
                match body_state {
                    MirrorBodyState::Active(buf) => {
                        let mirror_caps = {
                            let cfg = self.config.load();
                            (
                                cfg.mirror_max_concurrent_per_route,
                                cfg.mirror_max_concurrent_global,
                            )
                        };
                        spawn_mirrors(
                            &pending.cfg,
                            &pending.backends,
                            pending.method,
                            pending.path_and_query,
                            pending.headers,
                            Some(buf),
                            pending.request_id,
                            pending.route_id,
                            mirror_caps,
                        );
                    }
                    MirrorBodyState::Overflowed => {
                        // Buffer exceeded max_body_bytes: skip silently.
                        // Already logged at overflow time.
                        lorica_api::metrics::inc_mirror_outcome(
                            &pending.route_id,
                            "dropped_oversize_body",
                        );
                    }
                }
            }
        }

        if let Some(owed) = owed {
            prepend_owed(body, owed);
        }

        Ok(())
    }

    /// Enable Pingora HTTP cache for cacheable routes.
    ///
    /// Caching is enabled when:
    /// - The matched route has `cache_enabled = true`
    /// - The request method is GET or HEAD
    /// - The request does not carry `Authorization`, `Proxy-Authorization` or
    ///   `Cookie` headers, and the auth service gave none to send with it
    /// - A `PURGE` is one [`Self::is_purge`] accepts
    /// - The request does not include `Cache-Control: no-cache` or `no-store`
    fn request_cache_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        // Snapshot a few fields out of ctx.route_snapshot as owned
        // values so we can re-borrow ctx mutably later in the function
        // (cache_key_callback takes `&mut ctx`). Without this the
        // short-lived immutable reborrow locks us out of the helper.
        let (route_id, cache_max_bytes) = match ctx.route_snapshot {
            Some(ref r) if r.cache_enabled => (r.id.clone(), r.cache_max_bytes),
            _ => return Ok(()),
        };

        let req = session.req_header();

        // Only cache GET and HEAD (but also enable for PURGE so the cache
        // subsystem can process purge requests via is_purge/proxy_purge)
        if req.method != http::Method::GET
            && req.method != http::Method::HEAD
            && req.method.as_str() != "PURGE"
        {
            return Ok(());
        }

        // Refused, it goes to the backend like any unknown method: what it
        // answers must not be stored as the page.
        if req.method.as_str() == "PURGE" && !self.is_purge(session, ctx) {
            return Ok(());
        }

        // Skip caching for authenticated or session-bearing requests
        let names_its_sender = ["authorization", "proxy-authorization", "cookie"]
            .iter()
            .any(|name| req.headers.contains_key(*name))
            || !ctx.forward_auth_inject.is_empty();
        if names_its_sender {
            return Ok(());
        }

        // Honor client Cache-Control: no-cache / no-store
        if let Some(cc) = CacheControl::from_req_headers(req) {
            if cc.no_cache() || cc.no_store() {
                return Ok(());
            }
        }

        // Observability: peek the predictor for this key and count
        // bypass hits BEFORE enabling the cache. Pingora's cache
        // state machine will consult the same predictor again
        // internally, but doing the observation here is the only
        // place we have the route_id in scope. The double read is
        // cheap (sharded LRU) compared to the cache-lock work it
        // saves.
        if let Ok(observed_key) = self.cache_key_callback(session, ctx) {
            use lorica_cache::predictor::CacheablePredictor as _;
            if !(*CACHE_PREDICTOR).cacheable_prediction(&observed_key) {
                lorica_api::metrics::inc_cache_predictor_bypass(&route_id);
            }
        }

        // Enable the cache state machine with MemCache storage + LRU eviction.
        // The predictor is shared across all cache-enabled routes: responses
        // marked uncacheable by the origin skip the cache state machine on
        // the next request, avoiding cache-lock contention on known-bypass
        // traffic.
        let mut options = CacheOptionOverrides::default();
        options.wait_timeout = Some(CACHE_LOCK_TIMEOUT);
        session.cache.enable(
            &*CACHE_BACKEND,
            Some(&*CACHE_EVICTION),
            Some(*CACHE_PREDICTOR),
            Some(*CACHE_LOCK),
            Some(options),
        );

        // Set max cacheable response size from route config
        if cache_max_bytes > 0 {
            session
                .cache
                .set_max_file_size_bytes(cache_max_bytes as usize);
        }

        Ok(())
    }

    /// Generate the cache key from the request.
    ///
    /// It holds all that selects the response beside the headers of
    /// [`Self::cache_vary_filter`]: see [`response_cache_key`].
    fn cache_key_callback(&self, session: &Session, ctx: &mut Self::CTX) -> Result<CacheKey> {
        Ok(response_cache_key(
            session,
            ctx,
            request_scheme(session, ctx),
            ctx.matched_backends.as_deref(),
        ))
    }

    /// A `PURGE` names a URL, not the scheme or the group of backends its
    /// sender happens to select: it covers the entries of them all.
    fn also_purged(&self, session: &Session, ctx: &mut Self::CTX) -> Vec<CacheKey> {
        let mut groups = vec![None, ctx.matched_backends.as_deref()];
        if let Some(entry) = ctx.matched_route_entry.as_ref() {
            groups.extend(
                entry
                    .header_rule_backends
                    .iter()
                    .chain(&entry.traffic_split_backends)
                    .map(|group| group.as_deref()),
            );
        }
        groups
            .into_iter()
            .flat_map(|group| {
                ["http", "https"].map(|scheme| response_cache_key(session, ctx, scheme, group))
            })
            .collect()
    }

    /// Partition the cache by request header values so responses that differ
    /// based on client capabilities (content negotiation, localization,
    /// auth tier, tenancy) stay separated under the same URL.
    ///
    /// Header names come from two sources, merged case-insensitively:
    ///   1. The route's `cache_vary_headers` - operator-controlled, set
    ///      regardless of what the origin advertises.
    ///   2. The origin response's `Vary` header captured in the cached
    ///      [`CacheMeta`] - respected as required by RFC 7234. A response
    ///      with `Vary: *` is never stored ([`cache_admission`]).
    ///
    /// Returning `None` (no headers contribute, or all target headers are
    /// absent) means "no variance" and the asset is cached under its
    /// primary key - the default state when this feature is unused.
    fn cache_vary_filter(
        &self,
        meta: &CacheMeta,
        ctx: &mut Self::CTX,
        req: &lorica_http::RequestHeader,
    ) -> Option<HashBinary> {
        cache_vary_for_request(ctx.route_snapshot.as_deref(), meta, req)
    }

    /// Decide whether the upstream response should be admitted to cache.
    ///
    /// The rule is [`cache_admission`], shared with the compression hook.
    fn response_cache_filter(
        &self,
        _session: &Session,
        resp: &ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<RespCacheable> {
        Ok(cache_admission(ctx.route_snapshot.as_deref(), resp))
    }

    /// Serve stale cached responses when the upstream is unavailable.
    ///
    /// Called in two scenarios:
    /// - `error = None`: during stale-while-revalidate (background refresh in
    ///   progress). We allow serving stale so users get an instant response.
    /// - `error = Some(e)`: upstream failed (5xx, connection refused, timeout).
    ///   We serve stale only for upstream errors, not for downstream or
    ///   internal errors.
    fn should_serve_stale(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
        error: Option<&Error>,
    ) -> bool {
        match error {
            None => true, // stale-while-revalidate
            Some(e) => e.esource() == &ErrorSource::Upstream,
        }
    }

    /// Detect HTTP PURGE requests for cache invalidation.
    ///
    /// When this returns true, the proxy cache layer handles the purge
    /// automatically: it deletes the cached entry matching the request URI
    /// and returns a 200 (purged) or 404 (not found) response.
    ///
    /// PURGE is restricted to loopback addresses and trusted proxy CIDRs
    /// to prevent external cache invalidation attacks. A peer that forwards
    /// the request of another does not lend it its standing: every address
    /// of `X-Forwarded-For` is held to the same rule, and a `Forwarded`
    /// header, which Lorica does not read, refuses it.
    fn is_purge(&self, session: &Session, _ctx: &Self::CTX) -> bool {
        let req = session.req_header();
        if req.method.as_str() != "PURGE" {
            return false;
        }
        let config = self.config.load();
        let may_purge = |ip: std::net::IpAddr| {
            let ip = ip.to_canonical();
            ip.is_loopback() || config.trusted_proxies.iter().any(|net| net.contains(&ip))
        };
        let client_ip = session
            .downstream_session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(|addr| addr.ip());
        let allowed = client_ip.is_some_and(may_purge)
            && !req.headers.contains_key("forwarded")
            && req.headers.get_all("x-forwarded-for").iter().all(|line| {
                line.to_str().is_ok_and(|line| {
                    line.split(',')
                        .all(|ip| ip.trim().parse().is_ok_and(may_purge))
                })
            });
        if !allowed {
            debug!("PURGE request denied: client IP not in trusted proxies or loopback");
        }
        allowed
    }

    /// Keeps a refusal decided in `request_body_filter` out of the
    /// error-level "Fail to proxy" line. The refusal is the proxy doing
    /// its job, it is already logged at its decision site and in the
    /// access log, and an error line per refused request would let any
    /// client write to the error log at will. The match is the shape
    /// `refused_mid_body` builds: an `HTTPStatus` error sourced downstream.
    fn suppress_error_log(&self, _session: &Session, _ctx: &Self::CTX, error: &Error) -> bool {
        matches!(error.etype(), ErrorType::HTTPStatus(_))
            && error.esource() == &ErrorSource::Downstream
    }

    /// Serve custom error pages when the upstream fails.
    ///
    /// If the route has an `error_page_html` configured, render it with the
    /// error status code. Otherwise fall back to the default Pingora error
    /// response (plain-text status line).
    #[tracing::instrument(
        name = "fail_to_proxy",
        parent = &ctx.root_tracing_span,
        skip_all,
        fields(
            trace_id = ctx.outgoing_traceparent.as_ref().map(|t| t.trace_id.as_str()).unwrap_or(""),
            span_id = ctx.outgoing_traceparent.as_ref().map(|t| t.parent_id.as_str()).unwrap_or(""),
            request_id = %ctx.request_id,
        )
    )]
    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        // A filter that answered the request itself and then aborted the
        // upstream leg (`refused_mid_body`) lands here with its response
        // already on the wire. A second header is refused by the session,
        // but the error page body after it would be appended to the
        // finished response and corrupt the stream. An informational
        // header other than 101 is not a final response, so an error page
        // still follows one, as `write_error_response` in lorica-core rules.
        if let Some(written) = session.response_written() {
            if !written.status.is_informational() || written.status == 101 {
                return FailToProxy {
                    error_code: written.status.as_u16(),
                    can_reuse_downstream: false,
                };
            }
        }

        let code = match e.etype() {
            ErrorType::HTTPStatus(code) => *code,
            _ => match e.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => {
                    // Connection already dead - skip response writing
                    match e.etype() {
                        ErrorType::WriteError
                        | ErrorType::ReadError
                        | ErrorType::ConnectionClosed => 0,
                        _ => 400,
                    }
                }
                _ => 500,
            },
        };

        if code > 0 {
            // Always render an HTML error page: per-route `error_page_html`
            // override if configured, default Lorica page otherwise.
            let host_header = extract_host(session.req_header()).to_string();
            let custom_html = ctx
                .route_snapshot
                .as_ref()
                .and_then(|r| r.error_page_html.as_deref());
            let body = render_error_body(
                code,
                &ctx.request_id,
                &host_header,
                custom_html,
                &e.to_string(),
            );
            let served = if let Ok(mut header) = ResponseHeader::build(code, None) {
                let _ = header.insert_header("Content-Type", "text/html; charset=utf-8");
                let _ = header.insert_header("Content-Length", body.len().to_string());
                let r1 = session.write_response_header(Box::new(header), false).await;
                let r2 = session
                    .write_response_body(Some(bytes::Bytes::from(body)), true)
                    .await;
                r1.is_ok() && r2.is_ok()
            } else {
                false
            };

            if !served {
                let _ = session.respond_error(code).await;
            }
        }

        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let req = session.req_header();

        let host: &str = &ctx.request_host;

        let path = req.uri.path();

        // Fast path: request_filter already matched and cached the
        // entry. Fall back to a fresh find_route only when ctx is
        // empty (e.g. request_filter returned Ok(false) and we need
        // to emit a 404 through the normal upstream_peer path).
        let config_guard;
        let entry: Arc<RouteEntry> = match ctx.matched_route_entry.as_ref() {
            Some(cached) => Arc::clone(cached),
            None => {
                config_guard = self.config.load();
                match config_guard.find_route(host, path) {
                    Some(e) => Arc::clone(e),
                    None => {
                        return Error::e_explain(
                            ErrorType::HTTPStatus(404),
                            format!("no route configured for host={host} path={path}"),
                        );
                    }
                }
            }
        };

        ctx.matched_host = Some(entry.route.hostname.clone());
        ctx.matched_path = Some(entry.route.path_prefix.clone());
        ctx.route_id = Some(entry.route.id.clone());
        // Ensure route snapshot is available for upstream_request_filter
        if ctx.route_snapshot.is_none() {
            ctx.route_snapshot = Some(Arc::clone(&entry.route));
            ctx.path_rewrite_regex = entry.path_rewrite_regex.clone();
            ctx.access_log_enabled = entry.route.access_log_enabled;
        }

        // Filter healthy backends (path-rule / header-rule / canary
        // override wins when set).
        //
        // Intentional fail-closed design: when an override group
        // (canary split, header rule, path rule) has all its backends
        // Down / Draining / breaker-Open, we return 502 rather than
        // silently falling back to the route's default backends. A
        // silent fallback would mask a broken deployment - an
        // operator rolling out a bad canary would see their primary
        // absorb the traffic and assume the release is healthy. The
        // explicit 502 (with the matching Prometheus counter) makes
        // the failure visible. If a graceful fallback is desired on
        // a given route, operators should use small weights on the
        // canary split so the default band still covers the majority
        // of traffic.
        let backends_source = if let Some(ref overridden) = ctx.matched_backends {
            overridden
        } else {
            &entry.backends
        };
        // Breaker admission is async (may hit the supervisor RPC in
        // worker mode), so we walk the backends manually instead of a
        // sync `filter()`. We also track which backend - if any - was
        // admitted via a HalfOpen probe; the outcome report in
        // `logging()` uses this to flag `was_probe` correctly.
        let mut healthy_backends: Vec<&Backend> = Vec::with_capacity(backends_source.len());
        let mut probe_backend: Option<String> = None;
        for b in backends_source.iter() {
            if b.health_status == HealthStatus::Down || b.lifecycle_state != LifecycleState::Normal
            {
                continue;
            }
            match self
                .circuit_breaker_engine
                .admit(&entry.route.id, &b.address)
                .await
            {
                BreakerAdmission::Allow => healthy_backends.push(b),
                BreakerAdmission::Probe => {
                    // Only one probe per request; later Probes for the
                    // same route-backend would deny anyway. Record the
                    // first one and stop asking for more probes on
                    // subsequent backends - `is_available` already
                    // drained the slot, but a probe we don't use would
                    // leave the breaker stuck in HalfOpen. For a
                    // multi-backend route we still want to prefer the
                    // probe-admitted backend (it's the only one that
                    // can close the breaker on success), so we push
                    // it to the head of the list.
                    healthy_backends.insert(0, b);
                    if probe_backend.is_none() {
                        probe_backend = Some(b.address.clone());
                    }
                }
                BreakerAdmission::Deny => {}
            }
        }
        // Remember for logging(): the outcome report must flag
        // `was_probe=true` for this specific backend so the supervisor
        // can finalize the HalfOpen state machine.
        ctx.breaker_probe_backend = probe_backend;

        if healthy_backends.is_empty() {
            return Error::e_explain(
                ErrorType::HTTPStatus(502),
                format!(
                    "no healthy backends for route host={host} path={}",
                    entry.route.path_prefix
                ),
            );
        }

        // Sticky session: if enabled, try to route to the backend from the cookie
        let sticky_backend_idx = if entry.route.sticky_session {
            session
                .req_header()
                .headers
                .get("cookie")
                .and_then(|v| v.to_str().ok())
                .and_then(extract_sticky_backend)
                .and_then(|backend_id| healthy_backends.iter().position(|b| b.id == backend_id))
        } else {
            None
        };

        // Backend selection by the route's algorithm. `ctx.client_ip`
        // is populated in `request_filter` and already honors
        // X-Forwarded-For when the immediate peer is in
        // `trusted_proxies`, so consistent hashing uses the same key
        // whether Lorica sits at the edge or behind another proxy.
        let idx = if let Some(sticky_idx) = sticky_backend_idx {
            sticky_idx
        } else {
            lb::select_index(
                &entry.route.load_balancing,
                &healthy_backends,
                None,
                ctx.client_ip.as_deref(),
                lb::random_seed(&ctx.start_time),
                lb::SelectionState {
                    wrr: &entry.wrr_state,
                    ewma: &self.ewma_tracker,
                    connections: &self.backend_connections,
                },
            )
        };
        let backend = healthy_backends[idx];

        // Set sticky session cookie if enabled and no existing cookie matched
        if entry.route.sticky_session && sticky_backend_idx.is_none() {
            ctx.sticky_backend_id = Some(backend.id.clone());
        }

        ctx.backend_addr = Some(backend.address.clone());
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.backend_connections.increment(&backend.address);

        let sni = if backend.tls_upstream {
            backend
                .tls_sni
                .clone()
                .unwrap_or_else(|| entry.route.hostname.clone())
        } else {
            String::new()
        };
        let mut peer = Box::new(HttpPeer::new(&*backend.address, backend.tls_upstream, sni)?);

        // Force HTTP/2 upstream if configured on the backend
        if backend.h2_upstream {
            peer.options.set_http_version(2, 2);
        }

        // Skip TLS certificate verification if configured (self-signed certs)
        if backend.tls_skip_verify {
            peer.options.verify_cert = false;
            peer.options.verify_hostname = false;
        }

        // Apply route-level timeouts to the peer options
        peer.options.connection_timeout =
            Some(Duration::from_secs(entry.route.connect_timeout_s as u64));
        peer.options.read_timeout = Some(Duration::from_secs(entry.route.read_timeout_s as u64));
        peer.options.write_timeout = Some(Duration::from_secs(entry.route.send_timeout_s as u64));

        // Drop idle pooled connections after 60s to avoid stale/half-closed TCP
        peer.options.idle_timeout = Some(Duration::from_secs(60));

        // TCP keepalive: detect dead connections in the pool before reuse
        peer.options.tcp_keepalive = Some(lorica_core::protocols::TcpKeepalive {
            idle: Duration::from_secs(15),
            interval: Duration::from_secs(5),
            count: 3,
            #[cfg(target_os = "linux")]
            user_timeout: Duration::from_secs(0),
        });

        Ok(peer)
    }

    #[tracing::instrument(
        name = "upstream_request_filter",
        parent = &ctx.root_tracing_span,
        skip_all,
        fields(
            trace_id = ctx.outgoing_traceparent.as_ref().map(|t| t.trace_id.as_str()).unwrap_or(""),
            span_id = ctx.outgoing_traceparent.as_ref().map(|t| t.parent_id.as_str()).unwrap_or(""),
            request_id = %ctx.request_id,
        )
    )]
    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut lorica_http::RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        // A body read ahead of the upstream leg is owed to every
        // attempt, a retry included. The client's `Expect:
        // 100-continue` was answered by the proxy and the body is in
        // hand, so the upstream is not asked for a go-ahead of its own.
        if let WafBodyHold::Released { replay_due, .. } = &mut ctx.waf_body_hold {
            *replay_due = true;
            upstream_request.remove_header(&http::header::EXPECT);
        }

        let route = match ctx.route_snapshot {
            Some(ref r) => r,
            None => return Ok(()),
        };

        // Inject X-Request-Id for end-to-end tracing
        let _ = upstream_request.insert_header("X-Request-Id", &ctx.request_id);

        // W3C trace context propagation. Always overwrite whatever the
        // client sent: the value stored on `ctx.outgoing_traceparent`
        // either preserves the client's trace_id with Lorica as the
        // new parent (client traceparent was well-formed) or is a
        // fresh deterministic trace from the request_id. The backend
        // thus always sees a valid traceparent and the trace tree
        // stays continuous across the hop. Tracestate passes through
        // unchanged when present (vendor-opaque); we do not touch it
        // here so a backend can still rely on any vendor baggage.
        if let Some(ref tp) = ctx.outgoing_traceparent {
            let _ = upstream_request.insert_header("traceparent", tp.to_header_value());
        }

        // Path rewriting: strip prefix then add prefix
        let original_path = upstream_request.uri.path().to_string();
        let query = upstream_request
            .uri
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();

        let mut rewritten = path_after_strip(&original_path, route).into_owned();

        if let Some(ref add) = route.add_path_prefix {
            rewritten = format!("{add}{rewritten}");
        }

        // Regex path rewrite (applied after strip/add prefix)
        if let Some(ref re) = ctx.path_rewrite_regex {
            if let Some(ref replacement) = route.path_rewrite_replacement {
                let result = re.replace(&rewritten, replacement.as_str());
                if result != rewritten {
                    rewritten = result.into_owned();
                    if !rewritten.starts_with('/') {
                        rewritten = format!("/{rewritten}");
                    }
                }
            }
        }

        if rewritten != original_path {
            let new_uri_str = format!("{rewritten}{query}");
            if let Ok(new_uri) = new_uri_str.parse::<http::Uri>() {
                upstream_request.set_uri(new_uri);
            }
        }

        // Merge HTTP/2 split Cookie headers into a single HTTP/1.1 Cookie header.
        // HTTP/1.1 backends (especially PHP/Apache) may only read the first one.
        if let Some(merged) = merged_cookie_field(session.req_header()) {
            let _ = upstream_request.remove_header("cookie");
            let _ = upstream_request.insert_header("Cookie", merged);
        }

        // Default proxy headers. X-Forwarded-For extends the chain with
        // the hop Lorica saw; X-Real-IP names the client Lorica resolved,
        // the one its own controls and logs use.
        let req = session.req_header();
        let peer_ip = session
            .as_downstream()
            .client_addr()
            .and_then(|addr| addr.as_inet())
            .map(|addr| addr.ip().to_string())
            .unwrap_or_default();
        let real_ip = ctx.client_ip.as_deref().unwrap_or(&peer_ip).to_string();
        let xff = upstream_forwarded_for(req, &peer_ip);

        let proto = request_scheme(session, ctx);

        let host_val = extract_host(req).to_string();

        let _ = upstream_request.insert_header("X-Real-IP", &real_ip);
        let _ = upstream_request.insert_header("X-Forwarded-For", xff);
        let _ = upstream_request.insert_header("X-Forwarded-Proto", proto);
        let _ = upstream_request.insert_header("Host", &host_val);

        // What the backend answers here may be stored, and served to the
        // others: it must not depend on a forwarding header only this client
        // sent, which the cache key does not hold.
        let through_the_cache = session.cache.enabled() || session.cache.bypassing();
        if through_the_cache && !filters::forwarded_for_is_trusted(session, &self.config.load()) {
            let unkeyed: Vec<http::HeaderName> = upstream_request
                .headers
                .keys()
                .filter(|name| {
                    is_unkeyed_forwarding_header(name.as_str())
                        && !route
                            .cache_vary_headers
                            .iter()
                            .any(|varied| varied.trim().eq_ignore_ascii_case(name.as_str()))
                })
                .cloned()
                .collect();
            for name in unkeyed {
                upstream_request.remove_header(&name);
            }
        }

        // Custom proxy headers from route config (override defaults)
        // Clone to avoid borrow checker issues with the route snapshot lifetime
        let custom_headers: Vec<(String, String)> = route
            .proxy_headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let remove_headers: Vec<String> = route.proxy_headers_remove.clone();

        // A header the route copies from the auth service's answer is
        // the auth service's to set, never the client's: drop every
        // client-sent copy before anything is injected. An answer that
        // leaves one out (a bypass policy, a user with no groups) used
        // to let the client's `Remote-User: admin` through as is. Done
        // on every request of the route, whether the verdict came from
        // the auth service, the local cache or the supervisor's, and
        // ahead of the route's own `proxy_headers`, which stay the
        // operator's to set.
        if let Some(ref forward_auth) = route.forward_auth {
            for name in &forward_auth.response_headers {
                let name = name.trim();
                if !name.is_empty() {
                    upstream_request.remove_header(name);
                }
            }
        }

        // As bytes: the API accepts UTF-8 in a configured value, and
        // `http`'s string conversions refuse anything outside visible
        // ASCII since 1.6, which would drop the header here.
        for (name, value) in custom_headers {
            let _ = upstream_request.insert_header(name, value.as_bytes());
        }
        for name in remove_headers {
            upstream_request.remove_header(&name);
        }

        // Forward-auth response headers: applied AFTER proxy_headers so
        // auth-derived values like Remote-User take precedence over any
        // static proxy_headers with the same name (an operator would be
        // surprised if their basic `X-User: static` overrode the
        // authenticated user's identity).
        // As bytes, which `from_bytes` checks again on the way in: a
        // value it refuses is skipped rather than failing the request.
        for (name, value) in ctx.forward_auth_inject.iter() {
            let _ = upstream_request.insert_header(name.clone(), value.as_slice());
        }

        // Story 8.2 AC #11 trust-laundering defense. Strip any
        // client-supplied values for the Lorica-namespaced verified-bot
        // headers BEFORE injecting our own, on EVERY upstream request.
        // A non-bot request stages nothing in `ctx.ai_bot_inject`, so
        // without this unconditional removal a client could forge
        // `X-Lorica-Verified-Bot: GPTBot` and have it forwarded to the
        // backend (which trusts the header). The subsequent inject uses
        // insert_header (overwrite), NOT append_header, so a verified
        // bot's value also replaces rather than augments any client value.
        upstream_request.remove_header("X-Lorica-Verified-Bot");
        upstream_request.remove_header("X-Lorica-Bot-Verification");
        // Neither goes with a request the cache handles, for the reason above.
        // As bytes: a custom crawler's name may hold UTF-8, which
        // `http`'s string conversions refuse since 1.6.
        for (name, value) in ctx.ai_bot_inject.iter().filter(|_| !through_the_cache) {
            let _ = upstream_request.insert_header(name.clone(), value.as_bytes());
        }

        Ok(())
    }

    // An upgraded (101) connection tunnels frames through the downstream
    // request-body channel, whose read timeout is bounded by the core H1
    // session default and whose write timeout is unset. Neither follows the
    // route's Read/Send settings. Align both directions of the downstream
    // session to the matched route once the upgrade is accepted.
    // Only upgraded requests are affected; a 101 connection is never reused,
    // so there is nothing to restore afterwards.
    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut lorica_http::ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        if upstream_response.status == 101 {
            if let Some(entry) = ctx.matched_route_entry.as_ref() {
                let previous_read = session.downstream_session.get_read_timeout();
                let read_timeout = Duration::from_secs(entry.route.read_timeout_s as u64);
                session
                    .downstream_session
                    .set_read_timeout(Some(read_timeout));

                let previous_write = session.downstream_session.get_write_timeout();
                let write_timeout = Duration::from_secs(entry.route.send_timeout_s as u64);
                session
                    .downstream_session
                    .set_write_timeout(Some(write_timeout));

                tracing::debug!(
                    request_id = %ctx.request_id,
                    previous_read = ?previous_read,
                    new_read = ?Some(read_timeout),
                    previous_write = ?previous_write,
                    new_write = ?Some(write_timeout),
                    "upgrade tunnel: downstream read/write timeouts aligned to route"
                );
            }
        }
        Ok(())
    }

    #[tracing::instrument(
        name = "response_filter",
        parent = &ctx.root_tracing_span,
        skip_all,
        fields(
            trace_id = ctx.outgoing_traceparent.as_ref().map(|t| t.trace_id.as_str()).unwrap_or(""),
            span_id = ctx.outgoing_traceparent.as_ref().map(|t| t.parent_id.as_str()).unwrap_or(""),
            request_id = %ctx.request_id,
        )
    )]
    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut lorica_http::ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        // Inject X-Cache header indicating cache HIT or MISS
        if session.cache.enabled() {
            let phase = session.cache.phase();
            let cache_status = match phase {
                CachePhase::Hit | CachePhase::StaleUpdating => "HIT",
                CachePhase::Stale => "STALE",
                CachePhase::Revalidated => "REVALIDATED",
                CachePhase::Miss | CachePhase::Expired => "MISS",
                _ => "BYPASS",
            };
            let _ = upstream_response.insert_header("X-Cache-Status", cache_status);

            // Increment cache counters for dashboard stats
            match cache_status {
                "HIT" | "REVALIDATED" => {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                }
                "MISS" | "BYPASS" | "STALE" => {
                    self.cache_misses.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }

        // Traffic capture, response side (Story 10.1). A stream-by-design
        // body is never buffered, for the reason
        // `STREAM_CONTENT_TYPE_PREFIXES` exists: it has no end, so
        // holding it would hold the client's bytes forever. Recorded as
        // a skip rather than left as an empty body so the record can say
        // which of the two it was. Runs before `route` is borrowed out of
        // the context so the capture state can be taken mutably.
        if let Some(ref mut capture) = ctx.capture {
            let content_type = upstream_response
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if is_stream_content_type(content_type) {
                capture.skip_response(crate::capture::CaptureSkip::Streaming);
            }
        }

        let route = match ctx.route_snapshot {
            Some(ref r) => r,
            None => return Ok(()),
        };

        let request_origin = session
            .req_header()
            .headers
            .get("origin")
            .and_then(|v| v.to_str().ok());
        let cors = cors_allow_origin(&route.cors_allowed_origins, request_origin);
        let mut cors_headers: Vec<(String, String)> = Vec::new();
        if let Some(origin) = cors.allow_origin {
            cors_headers.push((
                "Access-Control-Allow-Origin".to_string(),
                origin.to_string(),
            ));
        }
        let vary_on_origin = cors.vary_on_origin;
        if !route.cors_allowed_methods.is_empty() {
            let methods = route.cors_allowed_methods.join(", ");
            cors_headers.push(("Access-Control-Allow-Methods".to_string(), methods));
        }
        if let Some(max_age) = route.cors_max_age_s {
            cors_headers.push(("Access-Control-Max-Age".to_string(), max_age.to_string()));
        }

        let mut rate_limit_headers: Vec<(String, String)> = Vec::new();
        if let Some((limit, current)) = ctx.rate_limit_info {
            let remaining = if current < limit as f64 {
                (limit as f64 - current) as u32
            } else {
                0
            };
            let reset_ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                + 1;
            rate_limit_headers.push(("X-RateLimit-Limit".to_string(), limit.to_string()));
            rate_limit_headers.push(("X-RateLimit-Remaining".to_string(), remaining.to_string()));
            rate_limit_headers.push(("X-RateLimit-Reset".to_string(), reset_ts.to_string()));
        }

        // Removals strip what the upstream sent; a name one of the layers
        // below also sets still leaves with that layer's value.
        for name in &route.response_headers_remove {
            upstream_response.remove_header(name);
        }
        {
            let config = self.config.load();
            let preset = config
                .security_presets
                .iter()
                .find(|p| p.name == route.security_headers)
                .map(|p| &p.headers);
            // As bytes: a route's response headers and a custom security
            // preset may hold UTF-8, which `http`'s string conversions
            // refuse since 1.6.
            for (name, value) in assemble_response_headers(
                preset,
                &cors_headers,
                &route.response_headers,
                &rate_limit_headers,
            ) {
                let _ = upstream_response.insert_header(name.to_string(), value.as_bytes());
            }
        }
        // Added to the upstream's own `Vary`, never in place of it.
        if vary_on_origin
            && !upstream_response
                .headers
                .get_all("vary")
                .iter()
                .any(|v| v.to_str().is_ok_and(|v| vary_covers(v, "Origin")))
        {
            let _ = upstream_response.append_header("Vary", "Origin");
        }

        // Inject sticky session cookie
        if let Some(ref backend_id) = ctx.sticky_backend_id {
            let cookie = format!("LORICA_SRV={backend_id}; Path=/; Secure; HttpOnly; SameSite=Lax");
            let _ = upstream_response.append_header("Set-Cookie", &cookie);
        }

        // Decide if response-body rewriting will fire for this response.
        // Done at header-phase so we can drop Content-Length (our
        // rewritten body will have a different length) before the
        // response line is sent.
        //
        // Skip HEAD requests: the response MUST report the Content-Length
        // a GET would produce (RFC 7231 s4.3.2), and HEAD carries no
        // body for us to rewrite. Stripping Content-Length here would
        // break clients that size their follow-up GET based on HEAD.
        //
        // Also skip 1xx / 204 / 304 responses: they are defined as
        // having no body, and stripping Content-Length on a 304 would
        // corrupt the revalidation contract.
        let is_head = session
            .req_header()
            .method
            .as_str()
            .eq_ignore_ascii_case("HEAD");
        let status = upstream_response.status.as_u16();
        let body_forbidden = matches!(status, 100..=199 | 204 | 304);
        // v1 scope: response rewriting is mutually exclusive with
        // caching. Pingora's cache captures raw upstream bytes and
        // replays them through response_body_filter on cache hits,
        // so naively combining the two would either double-rewrite
        // (if the cache stored rewritten bytes) or silently break
        // the stream framing (the cache relies on the
        // upstream-reported Content-Length we would strip). The
        // cache wins: a response the cache handles is not rewritten, so
        // cached bytes never drift from the rules. A request the cache
        // does not take (not GET or HEAD, a Cookie or Authorization, a
        // client no-cache) is still rewritten. Logged at debug, as the
        // other per-request decisions here: it fires on every cached
        // response of the route, so a warn would flood the log.
        let cache_active = session.cache.enabled();
        if cache_active && route.response_rewrite.is_some() {
            tracing::debug!(
                route_id = %route.id,
                "response_rewrite skipped for this response because the cache handles it"
            );
        }
        if let Some(ref rr_cfg) = route.response_rewrite {
            if !is_head && !body_forbidden && !cache_active {
                let ct = upstream_response
                    .headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let ce = upstream_response
                    .headers
                    .get("content-encoding")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if should_rewrite_response(rr_cfg, ct, ce) {
                    // Strip Content-Length; the framework will emit the
                    // rewritten body as chunked. Transfer-Encoding is
                    // likewise re-derived by the server.
                    upstream_response.remove_header("content-length");
                    ctx.response_rewrite_state = Some(ResponseRewriteState::Active(Vec::new()));
                    // Resolve compiled rules ONCE from the cached
                    // route entry and hand them to response_body_filter
                    // via ctx. Prior code re-scanned routes on every
                    // chunk (O(routes) per chunk under load); now the
                    // per-chunk path is a pointer clone.
                    if let Some(entry) = ctx.matched_route_entry.as_ref() {
                        ctx.response_rewrite_rules =
                            Some(Arc::new(entry.response_rewrite_compiled.clone()));
                    }
                }
            }
        }

        // Route compression the hook held back for the rewrite runs on
        // the body the rewrite emits. A response the rewrite then passes
        // over (the route's header overrides moved it out of the rewrite's
        // types) goes out unencoded, as every response of a route with a
        // rewrite did before 1.11.0. One the cache stores was not held
        // back.
        if let Some(compression) = ctx.deferred_compression.take() {
            if ctx.response_rewrite_state.is_some() {
                let mut after_rewrite =
                    lorica_core::protocols::http::compression::ResponseCompressionCtx::new(
                        0, false, false,
                    );
                compression.configure(&mut after_rewrite);
                after_rewrite.response_header_filter(upstream_response, false);
                ctx.rewrite_compression = Some(after_rewrite);
            }
        }

        Ok(())
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<std::time::Duration>>
    where
        Self::CTX: Send + Sync,
    {
        // Traffic capture, response side (Story 10.1). Ahead of the
        // rewrite fast path for two reasons: a route with no rewrite
        // rule still captures, and the bytes recorded are the ones the
        // upstream sent, before any rewrite rule edits them. Route
        // compression has already run by this point, so on a route with
        // `compression_enabled` the recorded body is the encoded one the
        // client receives, except where the route's rewrite rewrites the
        // response: compression then runs after the rewrite, below, and
        // the recorded body is the upstream's, unencoded. The chunk is
        // read, never replaced.
        if let Some(ref mut capture) = ctx.capture {
            if let Some(ref chunk) = *body {
                capture.push_response(chunk);
            }
        }

        rewrite_response_chunk(body, end_of_stream, ctx);
        if let Some(compression) = ctx.rewrite_compression.as_mut() {
            if body.is_some() || end_of_stream {
                if let Some(encoded) =
                    compression.response_body_filter(body.as_ref(), end_of_stream)
                {
                    *body = Some(encoded);
                }
            }
            if end_of_stream {
                ctx.rewrite_compression = None;
            }
        }
        Ok(None)
    }

    /// Compression decided on the final upstream header. A route with a
    /// body rewrite holds it back for a response the rewrite may rewrite
    /// ([`rewrite_may_apply`]) and runs it after the rewrite: run first,
    /// it would hand the rewrite an encoded body, which the rewrite
    /// refuses. Whether the rewrite fires is only settled in
    /// `response_filter`, after the cache has judged the response and the
    /// route's header overrides have applied, so the hold is decided on
    /// what may happen there. A response the cache is about to store is
    /// the exception: the rewrite never runs on it, so it is compressed
    /// here, as on a route without a rewrite.
    ///
    /// Compressing drops `Content-Length`, which is what the cache reads
    /// next to refuse a response over the route's `cache_max_bytes`
    /// before it starts storing it, so the refusal is made here.
    ///
    /// The cache admits a response again on a URL it bypassed so far, after
    /// this hook has held the compression back for the rewrite it then
    /// skips. Such a response is left to the rewrite, and the cache takes
    /// the next one.
    fn response_compression(
        &self,
        session: &mut Session,
        upstream_response: &ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Option<lorica_proxy::ResponseCompression> {
        let route = ctx.route_snapshot.as_deref()?;
        if !route.compression_enabled || !compresses_response(upstream_response) {
            return None;
        }
        let compression =
            route_response_compression(route, session.req_header(), upstream_response);
        let admitted = (session.cache.enabled() || session.cache.bypassing())
            && matches!(
                cache_admission(Some(route), upstream_response),
                RespCacheable::Cacheable(_)
            );
        if admitted {
            let cap = session.cache.max_file_size_bytes();
            let length_known = upstream_response
                .headers
                .contains_key(http::header::CONTENT_LENGTH);
            if over_cache_cap(cap, upstream_response) {
                if session.cache.enabled() {
                    session
                        .cache
                        .response_became_uncacheable(NoCacheReason::ResponseTooLarge);
                    // The cache had the backend asked for the whole body, so
                    // a client that asked for a range gets it whole.
                    session.ignore_downstream_range = true;
                }
                session.cache.disable(NoCacheReason::ResponseTooLarge);
            } else if session.cache.bypassing()
                && route.response_rewrite.is_some()
                && (length_known || cap.is_none())
            {
                session.cache.response_became_cacheable();
                session.cache.disable(NoCacheReason::Deferred);
            }
        }
        let cache_stores = admitted && session.cache.enabled();
        if route.response_rewrite.is_some() && !cache_stores {
            let config = self.config.load();
            let preset = config
                .security_presets
                .iter()
                .find(|p| p.name == route.security_headers)
                .map(|p| &p.headers);
            if rewrite_may_apply(route, preset, session.req_header(), upstream_response) {
                ctx.deferred_compression = Some(compression);
                return None;
            }
        }
        Some(compression)
    }

    fn max_request_retries(&self, session: &Session, ctx: &Self::CTX) -> Option<usize> {
        let route = ctx.route_snapshot.as_ref()?;
        route_upstream_attempts(route, session.req_header().method.as_str())
    }

    /// A failed connection to the backend is retried when the route
    /// asks for retries and the request's method may be retried: no
    /// byte of the request reached the backend, so sending it again,
    /// to the same or another backend, cannot apply it twice. The
    /// proxy's default leaves a connect error final.
    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<Error>,
    ) -> Box<Error> {
        let retries_connect = ctx.route_snapshot.as_ref().is_some_and(|route| {
            route_upstream_attempts(route, session.req_header().method.as_str())
                .is_some_and(|attempts| attempts > 1)
        });
        if retries_connect && !session.as_ref().retry_buffer_truncated() {
            e.set_retry(true);
        }
        e
    }

    #[tracing::instrument(
        name = "logging",
        parent = &ctx.root_tracing_span,
        skip_all,
        fields(
            trace_id = ctx.outgoing_traceparent.as_ref().map(|t| t.trace_id.as_str()).unwrap_or(""),
            span_id = ctx.outgoing_traceparent.as_ref().map(|t| t.parent_id.as_str()).unwrap_or(""),
            request_id = %ctx.request_id,
        )
    )]
    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Self::CTX)
    where
        Self::CTX: Send + Sync,
    {
        // Traffic capture release (Story 10.1). The buffers leave the
        // context on the first line of `logging`, on every path into it:
        // a normal response, an early return from any filter, a WAF
        // block, `fail_to_proxy`. What guarantees the release is
        // ownership, not a call: `capture` is a local from here on, the
        // compiler drops it however this function returns (including a
        // panic unwind), and dropping it returns its bytes to the
        // node-wide budget through the reservation's `Drop`. There is no
        // release function anyone could forget to call, and no path that
        // can carry the bytes past this hook.
        let capture = ctx.capture.take();

        let elapsed = ctx.start_time.elapsed();
        let downstream = session.as_downstream();
        let req = downstream.req_header();

        let method = req.method.as_str();
        let path = req.uri.path();
        let host_val = extract_host(req);
        let host = if host_val.is_empty() { "-" } else { host_val };

        let status = session
            .as_downstream()
            .response_written()
            .map(|r| r.status.as_u16())
            .unwrap_or(0);

        let backend_addr = ctx.backend_addr.as_deref().unwrap_or("-");

        let client_ip = ctx.client_ip.as_deref().unwrap_or("-").to_string();

        let error_str = if let Some(ref reason) = ctx.block_reason {
            Some(reason.clone())
        } else if ctx.waf_blocked {
            Some("WAF blocked".to_string())
        } else if ctx.waf_detected {
            Some("WAF detected".to_string())
        } else {
            e.and_then(|err| {
                let msg = err.to_string();
                // Client disconnects (H2 stream reset, connection close) are not
                // server errors. Status 0 already signals the incomplete response.
                if msg.contains("not a result of an error") || msg.contains("Client closed") {
                    None
                } else {
                    Some(msg)
                }
            })
        };
        let latency_ms = elapsed.as_millis() as u64;

        if let Some(ref err) = error_str {
            // `client_ip` leads the fields: everything after it can carry
            // client-chosen text (`path`, `host`), so a log filter that
            // reads the field right after the message cannot be fed a
            // forged address.
            warn!(
                client_ip = %client_ip,
                method = method,
                path = path,
                host = host,
                status = status,
                latency_ms = latency_ms,
                backend = backend_addr,
                error = %err,
                "request completed with error"
            );
        } else {
            info!(
                client_ip = %client_ip,
                method = method,
                path = path,
                host = host,
                status = status,
                latency_ms = latency_ms,
                backend = backend_addr,
                "request completed"
            );
        }

        // Finalise the root `http_request` tracing span by recording
        // the response-time HTTP semconv attributes. Each `record`
        // call updates a field that was declared as
        // `field::Empty` on the `#[instrument]` attribute, so the
        // bridge picks them up on span close and exports the OTel
        // span with the full attribute set. The span itself is
        // closed automatically when `request_filter` returns and the
        // implicit `#[instrument]` guard drops - no explicit `end()`
        // call needed (the bridge runs on the layer's `on_close`).
        {
            let span = &ctx.root_tracing_span;
            span.record("http.response.status_code", status as i64);
            span.record("lorica.latency_ms", latency_ms as i64);
            if host != "-" {
                span.record("server.address", host);
            }
            if client_ip != "-" {
                span.record("client.address", client_ip.as_str());
            }
            if backend_addr != "-" {
                span.record("network.peer.address", backend_addr);
            }
            if let Some(ref rid) = ctx.route_id {
                span.record("lorica.route_id", rid.as_str());
            }
            span.record(
                "lorica.trace.origin",
                if ctx.traceparent_from_client {
                    "client"
                } else {
                    "lorica"
                },
            );
            // `otel.status_code` is the well-known field the
            // tracing-opentelemetry bridge reads to set the OTel
            // span status: "OK" / "ERROR" / "UNSET". Map 5xx -> ERROR,
            // everything else -> OK to match OTel semconv.
            span.record(
                "otel.status_code",
                if (500..600).contains(&status) {
                    "ERROR"
                } else {
                    "OK"
                },
            );
            if let Some(ref err) = error_str {
                span.record("error.message", err.as_str());
            }
        }

        // The access-log row. Built ahead of the consumers that want it
        // because the capture record (below) is made FROM it: a capture
        // joins the row on `request_id` and must agree with it on the
        // client address, the backend, the latency and the error, and
        // one struct read by both is how that agreement is kept rather
        // than checked. The sink export is deliberately NOT gated on
        // `ctx.access_log_enabled` (QA finding: a compliance-relevant
        // SIEM export must not be switched off by the unrelated
        // local-log toggle); the row is only built when at least one
        // consumer wants it.
        let sinks_want_access =
            lorica_api::log_sinks::wants(lorica_api::log_sinks::SinkKind::Access);
        let access_entry =
            (ctx.access_log_enabled || sinks_want_access || capture.is_some()).then(|| LogEntry {
                id: 0, // assigned by LogBuffer
                timestamp: chrono::Utc::now().to_rfc3339(),
                method: method.to_string(),
                path: path.to_string(),
                host: host.to_string(),
                status,
                latency_ms,
                backend: backend_addr.to_string(),
                error: error_str,
                client_ip: client_ip.clone(),
                is_xff: ctx.is_xff,
                xff_proxy_ip: ctx.xff_proxy_ip.as_deref().unwrap_or("").to_string(),
                source: ctx.source.clone(),
                request_id: ctx.request_id.clone(),
            });

        // Traffic capture, the record (Story 10.2). One record per rule
        // the budgets admit, built from the buffers, the rule and the
        // access-log row. The `emit` predicates are read by the rule ids
        // the request recorded at `request_filter`, so the `match` block
        // is not evaluated a second time.
        //
        // Each record owns its copy of the bytes it keeps, which is a
        // second copy while `capture` is alive; the buffer dies at the
        // end of this function and the record has to outlive it, so the
        // copy is the price of the hand-off and not a leak. The rule's
        // `output` rides along: it is the one thing the sinks need that
        // the record does not carry.
        let mut capture_records: Vec<crate::capture::CaptureEmission> = Vec::new();
        if let (Some(state), Some(entry)) = (capture.as_deref(), access_entry.as_ref()) {
            let upstream_error = e.is_some_and(|err| err.esource() == &ErrorSource::Upstream);
            // The route and the compiled set come from the state, not
            // from `ctx.route_id` and a fresh `self.config.load()`. The
            // context's route is `None` on every refusal that returned
            // before `upstream_peer`, and a reload between admission and
            // here would otherwise judge the exchange against a
            // generation that never saw it.
            let rules = state.admitted_rules();
            let response = session.as_downstream().response_written();
            // The budgets are spent HERE and nowhere else, one call per
            // rule that would emit. `admit` is the single critical
            // section that reads the total, reads the rate window and
            // advances both, so two requests racing for the last
            // capture cannot both take it.
            // A loop, not `any`: that one short-circuits, so the first
            // rule to emit would leave every other matching rule's
            // budget unspent and its counters wrong. Each rule that
            // would emit consults its own.
            let now = std::time::Instant::now();
            for rule in rules
                .iter()
                .filter(|rule| state.rule_ids.iter().any(|id| id == &rule.rule.id))
                .filter(|rule| rule.should_emit(status, latency_ms, upstream_error))
            {
                if crate::capture::node_budgets().admit(rule, now).emitted() {
                    capture_records.push(crate::capture::CaptureEmission {
                        record: crate::capture::CaptureRecord::build(
                            &rule.rule, state, entry, req, response,
                        ),
                        output: rule.rule.output.clone(),
                    });
                }
            }
            tracing::debug!(
                request_id = %ctx.request_id,
                capture_rules = state.rule_ids.len(),
                request_body_bytes = state.request.len(),
                request_body_truncated = state.request.truncated(),
                response_body_bytes = state.response.len(),
                response_body_truncated = state.response.truncated(),
                held_bytes = state.held_bytes(),
                records = capture_records.len(),
                "traffic capture buffered this exchange"
            );
        }

        // Traffic capture, the outputs (Story 10.2 AC #3 and #4). The
        // log line and the lane offers happen here, synchronously and
        // without blocking; the directory write is queued to its own
        // thread. Every failure on that path is a counted drop, so
        // nothing below waits on a sink.
        if !capture_records.is_empty() {
            crate::capture::emit_captures(
                capture_records,
                ctx.outgoing_traceparent
                    .as_ref()
                    .map(|t| t.trace_id.as_str()),
                ctx.outgoing_traceparent
                    .as_ref()
                    .map(|t| t.parent_id.as_str()),
            );
        }

        // Decrement per-route connection counter (max_connections enforcement)
        if let Some(ref counter) = ctx.route_conn_counter {
            counter.fetch_sub(1, Ordering::Relaxed);
        }

        // Only decrement if upstream_peer() actually incremented the counter
        if let Some(ref addr) = ctx.backend_addr {
            self.active_connections.fetch_sub(1, Ordering::Relaxed);
            self.backend_connections.decrement(addr);

            // Update circuit breaker: an upstream error or a 5xx response is a
            // failure, a completed sub-500 response is a success. Keyed by
            // (route_id, backend) so a failing route does not punish sibling
            // routes that share the same upstream IP:port. In worker mode the
            // supervisor owns the state machine and the report leaves from a
            // task of its own, so the connection is handed back without
            // waiting for the supervisor (backlog #99); `was_probe` is derived
            // from `ctx.breaker_probe_backend` so a HalfOpen probe can
            // transition the breaker back to Closed on success.
            //
            // A downstream-origin error (client navigated away, reset the
            // stream, or dropped the connection mid-flight) carries no signal
            // about backend health and must NOT feed the breaker: otherwise a
            // burst of client cancels during a slow page load trips the breaker
            // and 502s a perfectly healthy backend for the cooldown window.
            if let Some(ref route_id) = ctx.route_id {
                let client_aborted = e
                    .map(|err| err.esource() == &ErrorSource::Downstream)
                    .unwrap_or(false);
                if !client_aborted {
                    let success = e.is_none() && status < 500;
                    let was_probe = ctx
                        .breaker_probe_backend
                        .as_deref()
                        .map(|probe_addr| probe_addr == addr.as_str())
                        .unwrap_or(false);
                    self.circuit_breaker_engine
                        .record_detached(route_id, addr, success, was_probe);
                }
            }
        }

        // Push to the in-memory log buffer for dashboard viewing (if
        // enabled) and offer to the log-export sinks. A row built only
        // for a capture goes to neither.
        if let Some(entry) = access_entry {
            if sinks_want_access {
                // Story 9.8: trace context is captured here - the sink
                // consumer thread has no ambient span to read it from.
                lorica_api::log_sinks::publish_access(
                    &entry,
                    ctx.outgoing_traceparent
                        .as_ref()
                        .map(|t| t.trace_id.as_str()),
                    ctx.outgoing_traceparent
                        .as_ref()
                        .map(|t| t.parent_id.as_str()),
                );
            }
            if ctx.access_log_enabled {
                // Non-blocking hand-off to the background log writer
                // (backlog #24); the entry clone is far cheaper than
                // the synchronous INSERT it replaces.
                if let Some(writer) = self.log_store.writer() {
                    writer.enqueue_access(entry.clone());
                }
                self.log_buffer.push(entry);
            }
        }

        // Record Prometheus metrics (bounded labels: route_id, not hostname)
        let route_label = ctx
            .route_id
            .as_deref()
            .unwrap_or(lorica_api::metrics::UNMATCHED_ROUTE_LABEL);
        lorica_api::metrics::record_request(route_label, status, elapsed.as_secs_f64());

        // Track request count for worker -> supervisor aggregation
        self.request_counts
            .entry((route_label.to_string(), status))
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Ordering::Relaxed);

        // Record SLA metrics for passive monitoring: what counts and what
        // is left out is `sla_outcome`'s to say.
        if let Some(ref route_id) = ctx.route_id {
            let refused_by_proxy = ctx.block_reason.is_some() || ctx.waf_blocked;
            match sla_outcome::sla_outcome(status, refused_by_proxy, e) {
                sla_outcome::SlaOutcome::Judged => {
                    self.sla_collector.record(route_id, status, latency_ms)
                }
                sla_outcome::SlaOutcome::UpstreamFailure => self
                    .sla_collector
                    .record_upstream_failure(route_id, latency_ms),
                sla_outcome::SlaOutcome::Excluded => {}
            }
        }

        // Update EWMA latency tracker for Peak EWMA load balancing
        if let Some(ref addr) = ctx.backend_addr {
            self.ewma_tracker.record(addr, latency_ms as f64 * 1000.0);
            lorica_api::metrics::set_ewma_score(addr, self.ewma_tracker.get_score(addr));
        }
    }

    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        _reused: bool,
        _peer: &HttpPeer,
        _fd: std::os::unix::io::RawFd,
        _digest: Option<&Digest>,
        _ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        Ok(())
    }
}

/// The response-body rewrite's share of `response_body_filter`: buffers
/// `body` while the rewrite is active and emits the rewritten body at
/// `end_of_stream`, or streams the rest verbatim once it overflowed.
/// Leaves `body` alone when no rewrite runs on this response.
fn rewrite_response_chunk(
    body: &mut Option<bytes::Bytes>,
    end_of_stream: bool,
    ctx: &mut RequestCtx,
) {
    // Fast path: feature off for this response.
    if ctx.response_rewrite_state.is_none() {
        return;
    }

    // Resolve the configured cap and compiled rules. Config absent
    // would be an engine bug (we only set state when config exists)
    // but guard anyway so we fail open (stream unchanged).
    let (max_body_bytes, compiled) = {
        let route = match ctx.route_snapshot.as_ref() {
            Some(r) => r,
            None => {
                ctx.response_rewrite_state = None;
                return;
            }
        };
        let cfg = match route.response_rewrite.as_ref() {
            Some(c) => c,
            None => {
                ctx.response_rewrite_state = None;
                return;
            }
        };
        (cfg.max_body_bytes as usize, route.clone())
    };
    // Compiled rules were resolved once in response_filter and
    // stored in ctx - a pointer clone here, no per-chunk scan.
    let rules = ctx
        .response_rewrite_rules
        .clone()
        .unwrap_or_else(|| Arc::new(Vec::new()));
    let route_id = compiled.id.as_str();

    // Accumulate or overflow.
    let state = ctx.response_rewrite_state.take();
    let (mut buffer, was_overflowed) = match state {
        Some(ResponseRewriteState::Active(buf)) => (buf, false),
        Some(ResponseRewriteState::Overflowed) => (Vec::new(), true),
        None => return,
    };

    if was_overflowed {
        // Already overflowed: stream chunks verbatim, state stays
        // Overflowed until end_of_stream when we clear it.
        if end_of_stream {
            // no-op; drop state
        } else {
            ctx.response_rewrite_state = Some(ResponseRewriteState::Overflowed);
        }
        return;
    }

    if let Some(chunk) = body.take() {
        if buffer.len().saturating_add(chunk.len()) > max_body_bytes {
            tracing::debug!(
                route_id = %route_id,
                max = max_body_bytes,
                "response_rewrite: body exceeded max_body_bytes, streaming verbatim"
            );
            // Flush what we buffered so far plus the current chunk.
            // The downstream already received no bytes for this
            // response (we've suppressed previous chunks), so the
            // entire response body must be emitted now.
            let mut flush = std::mem::take(&mut buffer);
            flush.extend_from_slice(&chunk);
            *body = Some(bytes::Bytes::from(flush));
            ctx.response_rewrite_state = Some(ResponseRewriteState::Overflowed);
            return;
        }
        buffer.extend_from_slice(&chunk);
        // Suppress the chunk: we'll emit the rewritten body at
        // end_of_stream in one go.
        *body = None;
    }

    if end_of_stream {
        let rewritten = apply_response_rewrites(&buffer, rules.as_slice());
        *body = Some(bytes::Bytes::from(rewritten));
        // Drop state; no more chunks expected.
    } else {
        ctx.response_rewrite_state = Some(ResponseRewriteState::Active(buffer));
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod cache_isolation_tests;
#[cfg(test)]
mod cert_reload_commit_tests;

#[cfg(test)]
mod telemetry_clear_tests;

#[cfg(test)]
mod ai_bot_reload_tests;
