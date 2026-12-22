// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Worker-mode RPC engines (audit M-8).
//!
//! Three enums that route an admission / cache / rate-limit decision
//! either to a local in-process state machine (single-process mode)
//! or to the supervisor via the pipelined RPC channel (worker mode).
//! Extracted from the parent `proxy_wiring` module at the end of
//! v1.3.0 to shrink that 8 Ki-LOC file below the refactor threshold.
//! The previous import path `lorica::proxy_wiring::BreakerEngine`
//! still works via the `pub use` re-export at the top of
//! `proxy_wiring.rs`.

use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;

use super::breaker_reports::{send_probe_success, HeldSuccesses};
use super::CircuitBreaker;

/// Circuit-breaker admission result. The worker uses this to know
/// whether to proceed (`Allow` / `Probe`) and, on completion, whether
/// the subsequent outcome report must be flagged as `was_probe=true`
/// so the supervisor can transition HalfOpen -> Closed / Open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerAdmission {
    /// Admission granted by a Closed breaker. Report outcome without
    /// `was_probe` flag.
    Allow,
    /// HalfOpen probe admitted: the caller holds the sole probe slot
    /// for this (route, backend) until it reports. Must set
    /// `was_probe=true` when reporting.
    Probe,
    /// Breaker is Open; backend must not be contacted.
    Deny,
}

/// Circuit-breaker engine dispatch. Single-process mode uses the
/// in-process `CircuitBreaker`; worker mode delegates admission and
/// outcome reporting to the supervisor via the pipelined RPC channel so
/// probe slots and state transitions are consistent across workers.
/// See design § 7 WPAR-3.
#[derive(Clone)]
pub enum BreakerEngine {
    Local(Arc<CircuitBreaker>),
    Rpc {
        endpoint: lorica_command::RpcEndpoint,
        timeout: Duration,
        /// The reports [`BreakerEngine::record_detached`] sends without
        /// waiting, shared by every clone of the engine. The answers to
        /// [`BreakerEngine::admit`] tell it which circuits have left
        /// Closed.
        reports: Arc<HeldSuccesses>,
    },
}

impl BreakerEngine {
    pub fn local(failure_threshold: u32, cooldown_s: u64) -> Self {
        Self::Local(Arc::new(CircuitBreaker::new(failure_threshold, cooldown_s)))
    }

    pub fn rpc(endpoint: lorica_command::RpcEndpoint, timeout: Duration) -> Self {
        Self::Rpc {
            endpoint,
            timeout,
            reports: Arc::new(HeldSuccesses::default()),
        }
    }

    /// Query admission for `(route, backend)`. Fails open on transport
    /// error so a flaky supervisor UDS channel never DoS's the data
    /// plane - matches the design doc § 9 failure-matrix entry for
    /// "channel goes silent".
    pub async fn admit(&self, route_id: &str, backend: &str) -> BreakerAdmission {
        match self {
            BreakerEngine::Local(b) => {
                if b.is_available(route_id, backend) {
                    // The local breaker collapses Closed and HalfOpen
                    // into a single boolean; it tracks its own probe
                    // slot internally. So we always report `Allow` and
                    // never flag `was_probe`; record_{success,failure}
                    // on the inner CircuitBreaker handle the state
                    // transition uniformly.
                    BreakerAdmission::Allow
                } else {
                    BreakerAdmission::Deny
                }
            }
            BreakerEngine::Rpc {
                endpoint,
                timeout,
                reports,
            } => {
                let payload =
                    lorica_command::command::Payload::BreakerQuery(lorica_command::BreakerQuery {
                        route_id: route_id.to_string(),
                        backend: backend.to_string(),
                    });
                match endpoint
                    .request_rpc(lorica_command::CommandType::BreakerQuery, payload, *timeout)
                    .await
                {
                    Ok(resp) => match resp.payload {
                        Some(lorica_command::response::Payload::BreakerResult(r)) => {
                            let admission =
                                match lorica_command::BreakerDecision::from_i32(r.decision) {
                                    lorica_command::BreakerDecision::Allow => {
                                        BreakerAdmission::Allow
                                    }
                                    lorica_command::BreakerDecision::Deny => BreakerAdmission::Deny,
                                    lorica_command::BreakerDecision::AllowProbe => {
                                        BreakerAdmission::Probe
                                    }
                                    lorica_command::BreakerDecision::Unspecified => {
                                        return BreakerAdmission::Allow;
                                    }
                                };
                            // The registry's own answer says whether the
                            // circuit has left Closed; the fail-open
                            // `Allow`s of this function say nothing.
                            reports.observe(
                                route_id,
                                backend,
                                admission != BreakerAdmission::Allow,
                            );
                            admission
                        }
                        _ => BreakerAdmission::Allow,
                    },
                    Err(e) => {
                        tracing::debug!(
                            error = %e,
                            route_id,
                            backend,
                            "breaker RPC admission failed; failing open"
                        );
                        BreakerAdmission::Allow
                    }
                }
            }
        }
    }

    /// Report the outcome of an HTTP request and return at once
    /// (backlog #99). `was_probe` must be `true` if the prior `admit()`
    /// returned `BreakerAdmission::Probe`.
    ///
    /// The local breaker of single-process mode records inline, as
    /// [`BreakerEngine::record`] does. Over RPC (worker mode) the report
    /// leaves from a task of its own, through the engine's
    /// [`HeldSuccesses`], by the rules the stream engines report by: a
    /// probe's success is sent at once, a non-probe success is coalesced
    /// per circuit within
    /// [`SUCCESS_REPORT_WINDOW`](super::breaker_reports::SUCCESS_REPORT_WINDOW),
    /// and every failure is sent, after the success of the same circuit
    /// held back before it. A held success is dropped while the last
    /// answer to an admission of its circuit by this engine was open or
    /// half-open.
    /// The request never waits for the supervisor, whose answer to a
    /// report changes nothing for it.
    ///
    /// In worker mode it must be called from within a Tokio runtime.
    pub fn record_detached(&self, route_id: &str, backend: &str, success: bool, was_probe: bool) {
        match self {
            BreakerEngine::Local(b) => {
                if success {
                    b.record_success(route_id, backend);
                } else {
                    b.record_failure(route_id, backend);
                }
            }
            BreakerEngine::Rpc { reports, .. } => {
                let circuit = (route_id.to_string(), backend.to_string());
                match (success, was_probe) {
                    (true, true) => send_probe_success(self, circuit),
                    (true, false) => reports.record_success(self, circuit),
                    (false, _) => {
                        tokio::spawn(reports.record_failure(self, circuit, was_probe));
                    }
                }
            }
        }
    }

    /// Report request outcome and wait for the supervisor's answer.
    /// `was_probe` must be `true` if the prior `admit()` returned
    /// `BreakerAdmission::Probe`; the Local variant ignores the flag (its
    /// state machine handles probe transitions internally). HTTP reports
    /// through [`BreakerEngine::record_detached`].
    pub async fn record(&self, route_id: &str, backend: &str, success: bool, was_probe: bool) {
        match self {
            BreakerEngine::Local(b) => {
                if success {
                    b.record_success(route_id, backend);
                } else {
                    b.record_failure(route_id, backend);
                }
            }
            BreakerEngine::Rpc {
                endpoint, timeout, ..
            } => {
                let payload = lorica_command::command::Payload::BreakerReport(
                    lorica_command::BreakerReport {
                        route_id: route_id.to_string(),
                        backend: backend.to_string(),
                        success,
                        was_probe,
                    },
                );
                if let Err(e) = endpoint
                    .request_rpc(
                        lorica_command::CommandType::BreakerReport,
                        payload,
                        *timeout,
                    )
                    .await
                {
                    tracing::debug!(
                        error = %e,
                        route_id,
                        backend,
                        success,
                        was_probe,
                        "breaker RPC outcome report failed; state may drift until next report"
                    );
                }
            }
        }
    }
}

/// Forward-auth verdict cache dispatch. Single-process deployments use
/// the per-process `FORWARD_AUTH_VERDICT_CACHE` static (same behaviour
/// as pre-WPAR); worker-mode deployments delegate to the supervisor via
/// the pipelined RPC channel so every worker sees a consistent cache
/// and session revocation propagates uniformly.
///
/// `Clone` is cheap: the `Rpc` variant holds a cloneable `RpcEndpoint`
/// (internal `Arc<Inner>`), and `Local` is a unit variant.
#[derive(Clone)]
pub enum VerdictCacheEngine {
    /// Single-process: read/write the process-global static cache.
    /// There is at most one `LoricaProxy` per process, so no partitioning
    /// by proxy instance is needed.
    Local,
    /// Worker mode: issue `VerdictLookup` / `VerdictPush` RPC calls to
    /// the supervisor. A lookup miss or RPC failure degrades gracefully
    /// to an upstream auth call - the worker never denies on transport
    /// errors.
    Rpc {
        endpoint: lorica_command::RpcEndpoint,
        timeout: Duration,
    },
}

impl VerdictCacheEngine {
    pub fn local() -> Self {
        Self::Local
    }

    pub fn rpc(endpoint: lorica_command::RpcEndpoint, timeout: Duration) -> Self {
        Self::Rpc { endpoint, timeout }
    }
}

/// Per-route rate-limit engine: either the local authoritative state
/// (single-process) or a CAS-based local cache synced with the
/// supervisor (worker mode). `Clone` is cheap - the inner `DashMap` is
/// wrapped in `Arc`.
#[derive(Clone)]
pub enum RateLimitEngine {
    /// Owner of the bucket state lives in-process. Time-based refill
    /// happens lazily inside each `try_consume` call.
    Authoritative(Arc<DashMap<String, Arc<lorica_limits::token_bucket::AuthoritativeBucket>>>),
    /// Cache of buckets; supervisor holds the authoritative state. The
    /// 100 ms sync task (see `spawn_rate_limit_sync`) drains delta
    /// counters and refreshes token counts from the supervisor's reply.
    Local(Arc<DashMap<String, Arc<lorica_limits::token_bucket::LocalBucket>>>),
}

impl RateLimitEngine {
    /// Fresh single-process engine.
    pub fn authoritative() -> Self {
        Self::Authoritative(Arc::new(DashMap::new()))
    }

    /// Fresh worker-mode engine; caller is expected to spawn the
    /// supervisor sync task.
    pub fn local() -> Self {
        Self::Local(Arc::new(DashMap::new()))
    }

    /// Attempt to consume `cost` tokens for the bucket keyed by `key`,
    /// creating a fresh bucket on first-seen (seeded from `rl`, which
    /// must be the limit `key` was built for: see
    /// [`super::rate_limit::bucket_key`]). The
    /// hot path is lock-free for the `Local` variant (CAS loop on a
    /// single atomic); `Authoritative` takes the per-bucket mutex for
    /// refill + drain.
    pub fn try_consume(
        &self,
        key: &str,
        rl: &lorica_config::models::RateLimit,
        cost: u32,
        now_ns: u64,
    ) -> bool {
        match self {
            RateLimitEngine::Authoritative(map) => {
                // Fast path : lock-free `get` with `&str` ; only fall
                // back to the `entry(String)` allocation on miss.
                // Hot path is the existing-key case (rate limiter
                // serves the same client repeatedly), so this avoids
                // the per-request `key.to_string()` allocation that
                // `entry()` requires (audit M-12).
                let bucket = if let Some(b) = map.get(key) {
                    b.value().clone()
                } else {
                    map.entry(key.to_string())
                        .or_insert_with(|| {
                            Arc::new(lorica_limits::token_bucket::AuthoritativeBucket::new(
                                rl.capacity,
                                rl.refill_per_sec,
                                now_ns,
                            ))
                        })
                        .clone()
                };
                bucket.try_consume(cost, now_ns)
            }
            RateLimitEngine::Local(map) => {
                let bucket = if let Some(b) = map.get(key) {
                    b.value().clone()
                } else {
                    map.entry(key.to_string())
                        .or_insert_with(|| {
                            Arc::new(lorica_limits::token_bucket::LocalBucket::new(
                                rl.capacity,
                                now_ns,
                            ))
                        })
                        .clone()
                };
                bucket.try_consume(cost, now_ns)
            }
        }
    }

    /// Drop every bucket untouched for `idle_ttl_ns`. Worker buckets
    /// count refused requests as activity too, so a client hammering a
    /// drained bucket cannot earn a fresh one by waiting for eviction.
    pub fn prune_idle(&self, now_ns: u64, idle_ttl_ns: u64) {
        match self {
            RateLimitEngine::Authoritative(map) => {
                map.retain(|_, b| now_ns.saturating_sub(b.last_activity_ns()) < idle_ttl_ns);
            }
            RateLimitEngine::Local(map) => {
                map.retain(|_, b| now_ns.saturating_sub(b.last_activity_ns()) < idle_ttl_ns);
            }
        }
    }

    /// Current token count for the bucket keyed by `key`, or `None` when
    /// no bucket exists yet. Read right after `try_consume` to fill the
    /// `X-RateLimit-Remaining` response header (Story 8.10). `Authoritative`
    /// applies any pending refill via `snapshot`; `Local` returns the
    /// cached count.
    pub fn remaining_tokens(&self, key: &str, now_ns: u64) -> Option<i64> {
        match self {
            RateLimitEngine::Authoritative(map) => {
                map.get(key).map(|b| i64::from(b.value().snapshot(now_ns)))
            }
            RateLimitEngine::Local(map) => map.get(key).map(|b| b.value().tokens()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lorica_config::models::{RateLimit, RateLimitScope};

    const TTL_NS: u64 = 300_000_000_000;

    fn limit() -> RateLimit {
        RateLimit {
            capacity: 2,
            refill_per_sec: 1,
            scope: RateLimitScope::PerIp,
        }
    }

    fn assert_prunes_idle_buckets_only(engine: &RateLimitEngine) {
        assert!(engine.try_consume("idle", &limit(), 1, 0));
        assert!(engine.try_consume("busy", &limit(), 1, 0));
        assert!(engine.try_consume("busy", &limit(), 1, TTL_NS));
        engine.prune_idle(TTL_NS + 1, TTL_NS);
        assert!(engine.remaining_tokens("idle", TTL_NS + 1).is_none());
        assert!(engine.remaining_tokens("busy", TTL_NS + 1).is_some());
    }

    #[test]
    fn worker_engine_prunes_idle_buckets() {
        // Worker mode used to keep one bucket per client address forever.
        assert_prunes_idle_buckets_only(&RateLimitEngine::local());
    }

    #[test]
    fn single_process_engine_prunes_idle_buckets() {
        assert_prunes_idle_buckets_only(&RateLimitEngine::authoritative());
    }

    #[test]
    fn worker_engine_counts_refused_requests_as_activity() {
        let engine = RateLimitEngine::local();
        for _ in 0..2 {
            assert!(engine.try_consume("k", &limit(), 1, 0));
        }
        assert!(!engine.try_consume("k", &limit(), 1, TTL_NS));
        engine.prune_idle(TTL_NS + 1, TTL_NS);
        assert_eq!(
            engine.remaining_tokens("k", TTL_NS + 1),
            Some(0),
            "a drained bucket still being hit must not be evicted into a full one"
        );
    }

    /// The HTTP outcome report of backlog #99.
    mod http_reports {
        use super::super::*;
        use crate::proxy_wiring::{LoricaProxy, ProxyConfig};
        use arc_swap::ArcSwap;
        use lorica_api::logs::LogBuffer;
        use lorica_bench::SlaCollector;
        use lorica_core::protocols::l4::stream::Stream as L4Stream;
        use lorica_error::{Error, ErrorType};
        use lorica_proxy::{ProxyHttp, Session};
        use std::sync::atomic::AtomicU64;
        use tokio::io::AsyncWriteExt;

        const ROUTE_ID: &str = "route-1";
        const BACKEND: &str = "192.0.2.10:8080";

        #[test]
        fn single_process_records_inline() {
            let engine = BreakerEngine::local(2, 60);
            engine.record_detached(ROUTE_ID, BACKEND, false, false);
            engine.record_detached(ROUTE_ID, BACKEND, false, false);
            let BreakerEngine::Local(breaker) = &engine else {
                unreachable!("a local engine");
            };
            assert!(
                !breaker.is_available(ROUTE_ID, BACKEND),
                "the second failure opened the circuit before the call returned"
            );
        }

        /// An RPC engine whose supervisor end receives every request and
        /// answers none, recording each report's `success`.
        fn unanswering_rpc_engine(
            timeout: Duration,
        ) -> (BreakerEngine, Arc<parking_lot::Mutex<Vec<bool>>>) {
            let (worker_end, supervisor_end) =
                tokio::net::UnixStream::pair().expect("test setup: UnixStream::pair");
            let (endpoint, _worker_incoming) = lorica_command::RpcEndpoint::new(worker_end);
            let (supervisor, mut incoming) = lorica_command::RpcEndpoint::new(supervisor_end);
            let received = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let recorded = Arc::clone(&received);
            tokio::spawn(async move {
                let _supervisor = supervisor;
                let mut unanswered = Vec::new();
                while let Some(request) = incoming.recv().await {
                    if let Some(lorica_command::command::Payload::BreakerReport(r)) =
                        &request.command().payload
                    {
                        recorded.lock().push(r.success);
                    }
                    unanswered.push(request);
                }
            });
            (BreakerEngine::rpc(endpoint, timeout), received)
        }

        /// An HTTP/1 session over a loopback socket, its request read. The
        /// client half is returned so the socket stays open.
        async fn session() -> (Session, tokio::net::TcpStream) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("test setup: bind");
            let mut client = tokio::net::TcpStream::connect(listener.local_addr().expect("addr"))
                .await
                .expect("test setup: connect");
            let (server, _peer) = listener.accept().await.expect("test setup: accept");
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .expect("test setup: write");
            let mut session = Session::new_h1(Box::new(L4Stream::from(server)));
            assert!(session
                .downstream_session
                .read_request()
                .await
                .expect("test setup: a request"));
            (session, client)
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn logging_returns_while_the_supervisor_never_answers_a_report() {
            // Long enough that a `logging()` waiting on the report would
            // blow the bound below many times over.
            const RPC_TIMEOUT: Duration = Duration::from_secs(30);
            const BOUND: Duration = Duration::from_secs(2);
            let (engine, received) = unanswering_rpc_engine(RPC_TIMEOUT);
            let mut proxy = LoricaProxy::new(
                Arc::new(ArcSwap::from_pointee(ProxyConfig::default())),
                Arc::new(LogBuffer::new(8)),
                Arc::new(AtomicU64::new(0)),
                Arc::new(SlaCollector::new()),
            );
            proxy.circuit_breaker_engine = engine;
            let refused = Error::new(ErrorType::ConnectRefused).into_up();

            // A failed request, then a successful one, on the same circuit.
            for error in [Some(&*refused), None] {
                let (mut session, _client) = session().await;
                let mut ctx = proxy.new_ctx();
                ctx.route_id = Some(ROUTE_ID.to_string());
                ctx.backend_addr = Some(BACKEND.to_string());
                tokio::time::timeout(BOUND, proxy.logging(&mut session, error, &mut ctx))
                    .await
                    .expect("logging() waited for the supervisor's answer");
            }

            // The failure still reached the supervisor; the success waits
            // behind it, for an answer that never comes.
            let deadline = tokio::time::Instant::now() + BOUND;
            while received.lock().is_empty() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the failure report never left"
                );
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(*received.lock(), [false]);
        }
    }
}
