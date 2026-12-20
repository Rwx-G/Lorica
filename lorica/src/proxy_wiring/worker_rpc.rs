// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Worker-side RPC machinery (backlog #7 step 3).
//!
//! The pipelined RPC listener spawned on each worker and its
//! handlers: two-phase config reload (Prepare / Commit / Abort,
//! WPAR-8), the metrics snapshot reply (WPAR-7), and the telemetry
//! clear a Logs or SLA clear sends first.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use dashmap::DashMap;

use super::{BackendConnections, LoricaProxy, ProxyConfig};

/// Prepared-but-not-yet-committed proxy config. Held by workers
/// between `ConfigReloadPrepare` and `ConfigReloadCommit`. Carries the
/// full [`crate::reload::PreparedReload`] rather than only the
/// `ProxyConfig` so the Commit side can publish both the ArcSwap and
/// the connection-filter update atomically (audit H-3). See § 7
/// WPAR-8.
pub struct PendingProxyConfig {
    pub generation: u64,
    pub prepared: crate::reload::PreparedReload,
}

impl LoricaProxy {
    /// Spawn the worker-side pipelined RPC listener that handles
    /// supervisor-initiated commands on the shared RPC channel
    /// (`ConfigReloadPrepare`, `ConfigReloadCommit`, `ConfigReloadAbort`,
    /// `MetricsRequest`, `TelemetryClear`).
    ///
    /// Drops silently on supervisor EOF; dies with the runtime when
    /// the worker shuts down.
    ///
    /// The Prepare half reads the DB, rebuilds a fresh `ProxyConfig`,
    /// and stashes it in `self.pending_proxy_config` keyed by the
    /// generation number. The Commit half pops the stash and does
    /// the single-instruction `ArcSwap`, collapsing the divergence
    /// window across workers to the UDS RTT (microseconds). See
    /// design § 7 WPAR-8.
    ///
    /// Generation monotonicity is enforced by
    /// [`lorica_command::GenerationGate`] so a reordered Prepare is
    /// rejected rather than silently overwriting a fresher pending
    /// config.
    ///
    /// `MetricsRequest` (WPAR-7) builds an instant snapshot of the
    /// worker's per-request counters, ban list, EWMA scores, backend
    /// connections, request counts, and WAF counts and replies with
    /// a `Response` carrying a `MetricsReport` payload so /metrics
    /// pull-on-scrape can aggregate concurrently across workers.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_worker_rpc_listener(
        &self,
        tracker: &tokio_util::task::TaskTracker,
        mut incoming: lorica_command::IncomingCommands,
        store: Arc<tokio::sync::Mutex<lorica_config::ConfigStore>>,
        connection_filter: Option<Arc<crate::connection_filter::GlobalConnectionFilter>>,
        cert_resolver: Arc<lorica_tls::cert_resolver::CertResolver>,
        worker_id: u32,
    ) -> tokio::task::JoinHandle<()> {
        let proxy_config = Arc::clone(&self.config);
        let pending = Arc::clone(&self.pending_proxy_config);
        let log_store = self.log_store.clone();
        let sla_collector = Arc::clone(&self.sla_collector);
        let gate = Arc::new(lorica_command::GenerationGate::new());
        let metrics_ctx = WorkerMetricsCtx {
            ban_list: Arc::clone(&self.ban_list),
            ewma_scores: self.ewma_tracker.scores_ref(),
            backend_connections: Arc::clone(&self.backend_connections),
            request_counts: Arc::clone(&self.request_counts),
            waf_counts: Arc::clone(&self.waf_counts),
            cache_hits: Arc::clone(&self.cache_hits),
            cache_misses: Arc::clone(&self.cache_misses),
            active_connections: Arc::clone(&self.active_connections),
        };
        tracker.spawn(async move {
            tracing::info!(worker_id, "worker RPC listener started");
            while let Some(inc) = incoming.recv().await {
                match inc.command_type() {
                    lorica_command::CommandType::ConfigReloadPrepare => {
                        handle_config_reload_prepare(
                            inc,
                            &store,
                            &proxy_config,
                            &pending,
                            &gate,
                            worker_id,
                        )
                        .await;
                    }
                    lorica_command::CommandType::ConfigReloadCommit => {
                        handle_config_reload_commit(
                            inc,
                            &proxy_config,
                            &pending,
                            connection_filter.as_ref(),
                            &gate,
                            worker_id,
                            &store,
                            &cert_resolver,
                            &metrics_ctx,
                        )
                        .await;
                    }
                    lorica_command::CommandType::ConfigReloadAbort => {
                        handle_config_reload_abort(inc, &pending, worker_id).await;
                    }
                    lorica_command::CommandType::MetricsRequest => {
                        handle_metrics_request(inc, &metrics_ctx, worker_id).await;
                    }
                    lorica_command::CommandType::TelemetryClear => {
                        handle_telemetry_clear(inc, &log_store, &sla_collector, worker_id).await;
                    }
                    other => {
                        tracing::debug!(
                            worker_id,
                            command_type = ?other,
                            "worker RPC: supervisor-initiated command has no handler"
                        );
                        let _ = inc
                            .reply_error("no worker-side handler for this command")
                            .await;
                    }
                }
            }
            tracing::info!(worker_id, "worker RPC listener exiting (supervisor EOF)");
        })
    }
}

/// Handles needed to build a worker-side `MetricsReport` snapshot.
/// Mirrors the per-worker counter Arcs the proxy hot path writes to,
/// clonable via `Arc` so the pipelined-RPC listener task can own its
/// own handle without holding the whole `LoricaProxy`.
///
/// The single [`build_report`](Self::build_report) builder is shared
/// by BOTH `MetricsRequest` responders - the pipelined-RPC handler
/// here and the legacy `CommandChannel` handler in
/// `startup::worker` - so the two snapshots can never diverge. The
/// legacy path previously built its own report and silently omitted
/// `generic_counters`, dropping every per-worker generic counter
/// (bot_challenge, geoip_block, ai_bot, cert_resolver_reload, ...)
/// whenever metrics were pulled over the legacy channel.
#[derive(Clone)]
pub struct WorkerMetricsCtx {
    ban_list: Arc<lorica_api::ban::BanMap>,
    ewma_scores: Arc<dashmap::DashMap<String, f64>>,
    backend_connections: Arc<BackendConnections>,
    request_counts: Arc<DashMap<(String, u16), AtomicU64>>,
    waf_counts: Arc<DashMap<(String, String), AtomicU64>>,
    cache_hits: Arc<AtomicU64>,
    cache_misses: Arc<AtomicU64>,
    active_connections: Arc<AtomicU64>,
}

impl WorkerMetricsCtx {
    /// Assemble the context from the proxy's per-worker counter Arcs.
    /// Every argument is an `Arc` clone of a slot the proxy hot path
    /// writes to, so [`build_report`](Self::build_report) reads an
    /// instant snapshot.
    // Eight per-worker counter Arcs; grouping them into a sub-struct
    // would only move the same argument list one level down.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ban_list: Arc<lorica_api::ban::BanMap>,
        ewma_scores: Arc<dashmap::DashMap<String, f64>>,
        backend_connections: Arc<BackendConnections>,
        request_counts: Arc<DashMap<(String, u16), AtomicU64>>,
        waf_counts: Arc<DashMap<(String, String), AtomicU64>>,
        cache_hits: Arc<AtomicU64>,
        cache_misses: Arc<AtomicU64>,
        active_connections: Arc<AtomicU64>,
    ) -> Self {
        Self {
            ban_list,
            ewma_scores,
            backend_connections,
            request_counts,
            waf_counts,
            cache_hits,
            cache_misses,
            active_connections,
        }
    }

    /// Build an instant `MetricsReport` snapshot for `worker_id`:
    /// cache hits/misses, active connections, bans, EWMA scores,
    /// backend connections, request counts, WAF counts, the
    /// traffic-capture gauges, AND the per-worker `generic_counters`
    /// (bot_challenge, geoip_block, ai_bot, cert_resolver_reload,
    /// ocsp_refresh, ...). Shared by both `MetricsRequest` responders
    /// so neither can drop a field.
    pub fn build_report(&self, worker_id: u32) -> lorica_command::MetricsReport {
        use lorica_command::{
            BackendConnEntry, BanReportEntry, EwmaReportEntry, MetricsReport, RequestCountEntry,
            RequestLatencyEntry, RequestLatencyReport, WafCountEntry,
        };

        let ban_entries: Vec<BanReportEntry> = self
            .ban_list
            .iter()
            .filter_map(|entry| {
                let (ip, rec) = (entry.key(), entry.value());
                let elapsed = rec.banned_at.elapsed().as_secs();
                if elapsed >= rec.duration_s {
                    return None;
                }
                Some(BanReportEntry {
                    ip: ip.clone(),
                    remaining_seconds: rec.duration_s - elapsed,
                    ban_duration_seconds: rec.duration_s,
                    reason: rec.reason.as_i32(),
                })
            })
            .collect();

        let ewma_entries: Vec<EwmaReportEntry> = self
            .ewma_scores
            .iter()
            .map(|entry| EwmaReportEntry {
                backend_address: entry.key().clone(),
                score_us: *entry.value(),
            })
            .collect();

        let backend_conn_entries: Vec<BackendConnEntry> = self
            .backend_connections
            .snapshot()
            .into_iter()
            .map(|(addr, conns)| BackendConnEntry {
                backend_address: addr,
                connections: conns,
            })
            .collect();

        let request_entries: Vec<RequestCountEntry> = self
            .request_counts
            .iter()
            .map(|entry| {
                let ((route_id, status_code), counter) = (entry.key(), entry.value());
                RequestCountEntry {
                    route_id: route_id.clone(),
                    status_code: *status_code as u32,
                    count: counter.load(Ordering::Relaxed),
                }
            })
            .collect();

        let waf_entries: Vec<WafCountEntry> = self
            .waf_counts
            .iter()
            .map(|entry| {
                let ((category, action), counter) = (entry.key(), entry.value());
                WafCountEntry {
                    category: category.clone(),
                    action: action.clone(),
                    count: counter.load(Ordering::Relaxed),
                }
            })
            .collect();

        let mut report = MetricsReport::new(
            worker_id,
            0, // total_requests not tracked yet
            self.active_connections.load(Ordering::Relaxed),
        );
        report.cache_hits = self.cache_hits.load(Ordering::Relaxed);
        report.cache_misses = self.cache_misses.load(Ordering::Relaxed);
        report.ban_entries = ban_entries;
        report.ewma_entries = ewma_entries;
        report.backend_conn_entries = backend_conn_entries;
        report.request_entries = request_entries;
        report.waf_entries = waf_entries;
        // The latency histogram is this process's registry, as the
        // proxy's request path records it; the supervisor times no
        // request of its own.
        let routes: Vec<RequestLatencyEntry> = lorica_api::metrics::snapshot_request_latency()
            .into_iter()
            .map(|latency| RequestLatencyEntry {
                route_id: latency.route_id,
                cumulative_counts: latency.cumulative_counts,
                sum_seconds: latency.sum_seconds,
                count: latency.count,
            })
            .collect();
        report.request_latency = Some(Box::new(RequestLatencyReport { routes }));
        // Traffic-capture gauges (Story 10.1 AC #9 follow-up). Both are
        // published from worker-side code - the config compile for the
        // rule count, the request path's budget for the in-flight bytes
        // - so the supervisor's own registry holds zeros. They are read
        // straight from this process's registry rather than carried in
        // the ctx because neither has a counter Arc the proxy hands
        // out; the gauge static IS the state.
        report.capture_rules_active =
            lorica_api::metrics::capture_rules_active_value().max(0) as u64;
        report.capture_inflight_bytes =
            lorica_api::metrics::capture_inflight_bytes_value().max(0) as u64;
        // Same story for the WAF body-scan budget (Story 10.6): the
        // reservation is a worker-side process-global, so the
        // supervisor's own gauge is 0 and only this field lets
        // `/metrics` report what the node actually holds.
        report.waf_body_scan_inflight_bytes =
            lorica_api::metrics::waf_body_scan_inflight_bytes_value().max(0) as u64;
        // Cross-worker counter aggregation (v1.4.0 follow-up). Ships
        // every non-typed per-worker counter (bot_challenge,
        // geoip_block, forward_auth_cache, ...) to the supervisor so
        // `/metrics` at the supervisor sees the union across workers.
        // lorica-api exposes the snapshot as `(name, labels, value)`
        // tuples; translate into the lorica-command wire shape here -
        // keeps lorica-api free of the lorica-command dep. The worker's
        // log-store state rides the same list, so the supervisor can
        // report and alert on a worker that persists nothing.
        // The aggregated gauges (`lorica_log_sink_up`, Story 12.9 D-f)
        // ride the same list, zeros included: for a state, 0 is the news.
        report.generic_counters = lorica_api::metrics::snapshot_per_worker_counters()
            .into_iter()
            .chain(lorica_api::metrics::snapshot_log_store_up())
            .chain(lorica_api::metrics::snapshot_per_worker_gauges())
            .map(|(name, label_pairs, value)| {
                // Flatten name=value pairs into alternating strings on
                // the wire (`["route_id", "uuid", "mode", "cookie", ...]`).
                // The supervisor re-pairs them at apply time. This keeps
                // the wire format flat while preserving the label-name
                // metadata needed for positional reorder.
                let mut labels: Vec<String> = Vec::with_capacity(label_pairs.len() * 2);
                for (k, v) in label_pairs {
                    labels.push(k);
                    labels.push(v);
                }
                lorica_command::GenericCounterEntry {
                    name,
                    labels,
                    value,
                }
            })
            .collect();
        // This worker's stream counters, typed (Story 12.9 D-e): the
        // generic list carries neither gauges per stream nor histograms.
        report.stream_counters = crate::stream_report::worker_report().map(Box::new);

        report
    }

    /// Forget the request counts of every route `config` does not serve,
    /// so the report carries the routes of the configuration rather than
    /// every route this worker ever answered for. The latency histogram
    /// is the registry's, which the commit itself prunes
    /// (`reload::commit_prepared_reload`). Keeping the served set rather
    /// than removing the routes one reload dropped also forgets, at the
    /// next commit, a count a request still in flight recreated after its
    /// route left.
    pub(crate) fn retain_served_request_counts(&self, config: &ProxyConfig) {
        let served = config.route_ids();
        self.request_counts.retain(|(route_id, _), _| {
            route_id == lorica_api::metrics::UNMATCHED_ROUTE_LABEL
                || served.contains(route_id.as_str())
        });
    }

    /// A context whose per-worker counters are all empty.
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self::new(
            Arc::new(lorica_api::ban::BanMap::new()),
            Arc::new(DashMap::new()),
            Arc::new(BackendConnections::new()),
            Arc::new(DashMap::new()),
            Arc::new(DashMap::new()),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        )
    }
}

/// Worker-side handler for `CommandType::MetricsRequest` on the
/// pipelined RPC channel (WPAR-7). Builds an instant snapshot via the
/// shared [`WorkerMetricsCtx::build_report`] and replies with it as a
/// `Response::MetricsReport` payload so the supervisor's pull-on-
/// scrape coordinator can aggregate across workers within a single
/// 500 ms budget.
async fn handle_metrics_request(
    inc: lorica_command::IncomingCommand,
    ctx: &WorkerMetricsCtx,
    worker_id: u32,
) {
    let report = ctx.build_report(worker_id);
    let _ = inc
        .reply(lorica_command::Response::ok_with(
            0,
            lorica_command::response::Payload::MetricsReport(report),
        ))
        .await;
}

/// Worker-side handler for `TelemetryClear`: drop the unflushed SLA
/// minutes named, flush the access-log writer, then reply. The
/// supervisor clears the store only after every worker replied, so
/// nothing this worker held before the clear lands after it.
pub(crate) async fn handle_telemetry_clear(
    inc: lorica_command::IncomingCommand,
    log_store: &lorica_api::server::LogStoreSlot,
    sla_collector: &lorica_bench::SlaCollector,
    worker_id: u32,
) {
    let clear = match inc.command().payload.clone() {
        Some(lorica_command::command::Payload::TelemetryClear(c)) => c,
        _ => {
            let _ = inc.reply_error("malformed TelemetryClear payload").await;
            return;
        }
    };
    if !clear.sla_route_id.is_empty() {
        sla_collector.clear_route(&clear.sla_route_id);
    }
    if !clear.sla_stream_id.is_empty() {
        if let Some(collector) = crate::reload::registered_stream_sla_collector() {
            collector.clear_stream(&clear.sla_stream_id);
        }
    }
    if clear.access_logs {
        if let Some(writer) = log_store.writer() {
            if writer.flush().await.is_err() {
                tracing::warn!(
                    worker_id,
                    "TelemetryClear: the log writer (access-log and WAF event rows) is gone"
                );
                let _ = inc
                    .reply_error("the log writer (access-log and WAF event rows) is gone")
                    .await;
                return;
            }
        }
    }
    let _ = inc.reply(lorica_command::Response::ok(0)).await;
}

/// Worker-side handler for `ConfigReloadPrepare`. Reads the DB and
/// builds a fresh `ProxyConfig`, then stashes it in the pending slot.
/// Generation must strictly exceed the gate watermark; replies Ok on
/// success, Error on build failure or generation regression.
async fn handle_config_reload_prepare(
    inc: lorica_command::IncomingCommand,
    store: &Arc<tokio::sync::Mutex<lorica_config::ConfigStore>>,
    proxy_config: &Arc<ArcSwap<ProxyConfig>>,
    pending: &Arc<parking_lot::Mutex<Option<PendingProxyConfig>>>,
    gate: &Arc<lorica_command::GenerationGate>,
    worker_id: u32,
) {
    let prepare = match inc.command().payload.clone() {
        Some(lorica_command::command::Payload::ConfigReloadPrepare(p)) => p,
        _ => {
            let _ = inc
                .reply_error("malformed ConfigReloadPrepare payload")
                .await;
            return;
        }
    };
    if let Err(e) = gate.observe(prepare.generation) {
        tracing::warn!(
            worker_id,
            generation = prepare.generation,
            error = %e,
            "ConfigReloadPrepare rejected: stale generation"
        );
        let _ = inc.reply_error(format!("stale generation: {e}")).await;
        return;
    }
    match crate::reload::build_proxy_config(store, proxy_config, None).await {
        Ok(prepared) => {
            *pending.lock() = Some(PendingProxyConfig {
                generation: prepare.generation,
                prepared,
            });
            tracing::info!(
                worker_id,
                generation = prepare.generation,
                "ConfigReloadPrepare: pending config built and stashed (with connection-filter CIDRs)"
            );
            let _ = inc.reply(lorica_command::Response::ok(0)).await;
        }
        Err(e) => {
            tracing::error!(
                worker_id,
                generation = prepare.generation,
                error = %e,
                "ConfigReloadPrepare failed to build new ProxyConfig"
            );
            let _ = inc
                .reply_error(format!("Prepare failed to build config: {e}"))
                .await;
        }
    }
}

/// Worker-side handler for `ConfigReloadAbort`. Drops the pending
/// slot if its generation matches. A mismatch or an empty slot is a
/// silent no-op (Ok reply) - Abort is advisory; the worker is free
/// to already have moved on. Closes audit M-7 orphan.
async fn handle_config_reload_abort(
    inc: lorica_command::IncomingCommand,
    pending: &Arc<parking_lot::Mutex<Option<PendingProxyConfig>>>,
    worker_id: u32,
) {
    let abort = match inc.command().payload.clone() {
        Some(lorica_command::command::Payload::ConfigReloadAbort(a)) => a,
        _ => {
            let _ = inc.reply_error("malformed ConfigReloadAbort payload").await;
            return;
        }
    };
    let dropped = {
        let mut slot = pending.lock();
        match *slot {
            Some(ref p) if p.generation == abort.generation => {
                *slot = None;
                true
            }
            _ => false,
        }
    };
    if dropped {
        tracing::info!(
            worker_id,
            generation = abort.generation,
            "ConfigReloadAbort: pending config dropped"
        );
    } else {
        tracing::debug!(
            worker_id,
            generation = abort.generation,
            "ConfigReloadAbort: no matching pending (already committed or already dropped)"
        );
    }
    let _ = inc.reply(lorica_command::Response::ok(0)).await;
}

/// Worker-side handler for `ConfigReloadCommit`. Pops the pending
/// slot, verifies the generation, and atomically ArcSwaps. A commit
/// with no pending entry or a mismatched generation replies Error so
/// the supervisor's coordinator can decide whether to retry. A commit
/// that swapped also forgets the request counts of every route the new
/// config does not serve ([`WorkerMetricsCtx::retain_served_request_counts`]).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_config_reload_commit(
    inc: lorica_command::IncomingCommand,
    proxy_config: &Arc<ArcSwap<ProxyConfig>>,
    pending: &Arc<parking_lot::Mutex<Option<PendingProxyConfig>>>,
    connection_filter: Option<&Arc<crate::connection_filter::GlobalConnectionFilter>>,
    gate: &Arc<lorica_command::GenerationGate>,
    worker_id: u32,
    store: &Arc<tokio::sync::Mutex<lorica_config::ConfigStore>>,
    cert_resolver: &Arc<lorica_tls::cert_resolver::CertResolver>,
    metrics_ctx: &WorkerMetricsCtx,
) {
    let commit = match inc.command().payload.clone() {
        Some(lorica_command::command::Payload::ConfigReloadCommit(c)) => c,
        _ => {
            let _ = inc
                .reply_error("malformed ConfigReloadCommit payload")
                .await;
            return;
        }
    };
    if let Err(e) = gate.observe_commit(commit.generation) {
        tracing::warn!(
            worker_id,
            generation = commit.generation,
            error = %e,
            "ConfigReloadCommit rejected: stale generation"
        );
        let _ = inc.reply_error(format!("stale commit: {e}")).await;
        return;
    }
    // Pop the prepared snapshot atomically. It carries the ProxyConfig
    // AND the connection-filter CIDRs AND any mTLS fingerprint drift,
    // so the single `commit_prepared_reload` call below publishes them
    // together - no partial-state window between ArcSwap and filter
    // reload (audit H-3).
    let prepared = {
        let mut slot = pending.lock();
        match slot.take() {
            Some(p) if p.generation == commit.generation => Some(p.prepared),
            Some(p) => {
                let pending_gen = p.generation;
                // Put it back: a late commit for an older generation
                // should not clobber a fresher pending.
                *slot = Some(p);
                tracing::warn!(
                    worker_id,
                    pending_generation = pending_gen,
                    commit_generation = commit.generation,
                    "ConfigReloadCommit generation mismatch"
                );
                None
            }
            None => None,
        }
    };
    match prepared {
        Some(prepared) => {
            crate::reload::commit_prepared_reload(proxy_config, connection_filter, prepared);
            tracing::info!(
                worker_id,
                generation = commit.generation,
                "ConfigReloadCommit: pending config swapped in"
            );
            // Apply the per-process resolver hooks so the worker's
            // GeoIP / ASN / OTel / bot-HMAC state stays in sync with
            // the supervisor on every commit. Without these calls,
            // the pipelined RPC reload would only swap the proxy
            // config, leaving stale resolver state until a process
            // restart - which is the issue that caused
            // freshly-downloaded `.mmdb` files to never become
            // visible to worker lookups.
            // The single per-process reload bundle: OTel / GeoIP / ASN
            // / bot-HMAC resolver hooks AND the merged AI-crawler
            // registry rebuild (Story 8.2 AC #8). Calling the one
            // bundle means the registry rebuild can never be forgotten
            // on a reload path the way it was when it was wired
            // separately.
            crate::reload::apply_per_process_reload_state(store).await;
            // Reply BEFORE the cert resolver reload. The supervisor
            // coordinator's `CONFIG_RELOAD_COMMIT_TIMEOUT` is 500 ms and
            // protects the ProxyConfig + connection-filter swap above.
            // `reload_cert_resolver` reads and parses every served
            // certificate and takes its turn with a staple refresh on
            // the resolver's lock; none of that belongs inside the
            // deadline, where a miss triggers the legacy-broadcast
            // fallback and duplicates the reload on a second command
            // channel. OCSP fetching is not part of it: the refresh
            // loop does that on its own schedule. Single-process mode
            // has the same order: `reload_proxy_config_with_mtls`, then
            // `reload_cert_resolver`.
            let _ = inc.reply(lorica_command::Response::ok(0)).await;
            metrics_ctx.retain_served_request_counts(&proxy_config.load());
            // Reload the TLS cert resolver so uploaded / ACME-issued
            // certificates become visible on the worker without a
            // restart. Previously only the supervisor's single-process
            // reload path called `reload_cert_resolver`, so in worker
            // mode the cert set was frozen at worker boot (v1.5.2 fix).
            crate::reload::reload_cert_resolver(store, cert_resolver).await;
        }
        None => {
            let _ = inc
                .reply_error(format!(
                    "no matching pending for generation {}",
                    commit.generation
                ))
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two capture gauges are process-global statics shared with
    /// every other test in this binary, so the report assertions below
    /// are serialized against each other.
    static CAPTURE_GAUGE_TEST_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn report_routes(report: &lorica_command::MetricsReport) -> (Vec<&str>, Vec<&str>) {
        let counted = report
            .request_entries
            .iter()
            .map(|entry| entry.route_id.as_str())
            .collect();
        let timed = report
            .request_latency
            .as_deref()
            .map(|latency| {
                latency
                    .routes
                    .iter()
                    .map(|entry| entry.route_id.as_str())
                    .collect()
            })
            .unwrap_or_default();
        (counted, timed)
    }

    /// A route a committed reload left out is gone from the next
    /// report, from the request counts and the latency histogram alike;
    /// the route the new config serves is still there.
    #[tokio::test]
    async fn a_route_a_commit_removes_leaves_the_metrics_report() {
        use crate::reload::PreparedReload;
        use lorica_command::{command, Command, CommandType, ConfigReloadCommit};

        // A commit rebuilds the process-wide AI-crawler registry, which
        // another test in this binary writes and reads back.
        let _commits = super::super::ai_bot_merged::TEST_HANDLE_WRITERS
            .lock()
            .await;
        let served = lorica_config::store::new_id();
        let removed = lorica_config::store::new_id();
        let ctx = WorkerMetricsCtx::empty();
        for route_id in [&served, &removed] {
            lorica_api::metrics::record_request(route_id, 200, 0.01);
            ctx.request_counts
                .insert((route_id.clone(), 200), AtomicU64::new(1));
        }
        let report = ctx.build_report(0);
        let (counted, timed) = report_routes(&report);
        assert!(counted.contains(&removed.as_str()) && timed.contains(&removed.as_str()));

        let store = Arc::new(tokio::sync::Mutex::new(
            lorica_config::ConfigStore::open_in_memory().expect("in-memory store"),
        ));
        let serving = |route_ids: &[&String]| {
            ProxyConfig::from_store(
                route_ids
                    .iter()
                    .map(|route_id| {
                        super::super::tests::make_route(
                            route_id,
                            &format!("{route_id}.example.com"),
                            "/",
                            true,
                        )
                    })
                    .collect(),
                vec![],
                vec![],
                vec![],
                super::super::ProxyConfigGlobals::default(),
            )
        };
        let proxy_config = Arc::new(ArcSwap::from_pointee(serving(&[&served, &removed])));
        let pending = Arc::new(parking_lot::Mutex::new(Some(PendingProxyConfig {
            generation: 1,
            prepared: PreparedReload {
                config: serving(&[&served]),
                connection_allow_cidrs: vec![],
                connection_deny_cidrs: vec![],
                connection_limits_per_ip: None,
                proxy_protocol: None,
                mtls_fingerprint_drift: None,
            },
        })));
        let (tx_out, mut rx_out) = tokio::sync::mpsc::channel(8);
        let inc = lorica_command::IncomingCommand::for_test(
            Command::rpc(
                1,
                CommandType::ConfigReloadCommit,
                command::Payload::ConfigReloadCommit(ConfigReloadCommit { generation: 1 }),
            ),
            tx_out,
        );
        handle_config_reload_commit(
            inc,
            &proxy_config,
            &pending,
            None,
            &Arc::new(lorica_command::GenerationGate::new()),
            0,
            &store,
            &Arc::new(lorica_tls::cert_resolver::CertResolver::new()),
            &ctx,
        )
        .await;
        rx_out.recv().await.expect("the commit replies");

        let report = ctx.build_report(0);
        let (counted, timed) = report_routes(&report);
        for (part, routes) in [("request counts", &counted), ("latency", &timed)] {
            assert!(
                !routes.contains(&removed.as_str()),
                "{part}: the removed route is still reported: {routes:?}"
            );
            assert!(
                routes.contains(&served.as_str()),
                "{part}: the served route is gone: {routes:?}"
            );
        }
    }

    /// The report of a worker serving many routes fits its frame with
    /// room to spare: a thousand routes, each answered with four status
    /// codes, take less than half the command channel's frame cap.
    #[test]
    fn a_report_for_a_thousand_routes_takes_under_half_the_frame_cap() {
        const ROUTES: usize = 1_000;
        const STATUSES: [u16; 4] = [200, 301, 404, 502];
        let frame_cap = lorica_command::channel::MAX_MESSAGE_SIZE;

        let ctx = WorkerMetricsCtx::empty();
        let route_ids: std::collections::HashSet<String> = (0..ROUTES)
            .map(|_| lorica_config::store::new_id())
            .collect();
        for route_id in &route_ids {
            for status in STATUSES {
                lorica_api::metrics::record_request(route_id, status, 0.01);
                ctx.request_counts
                    .insert((route_id.clone(), status), AtomicU64::new(u64::MAX));
            }
        }
        let mut report = ctx.build_report(0);
        // The registry holds a handful of observations per route; a
        // long-lived worker's counts take the widest varints.
        for latency in &mut report
            .request_latency
            .as_mut()
            .expect("the report carries the latency histogram")
            .routes
        {
            latency.cumulative_counts.fill(u64::MAX);
            latency.count = u64::MAX;
        }
        // Through the `Frame` bound, whose `prost::Message` supertrait
        // this crate does not depend on by name.
        fn encoded_len<F: lorica_command::Frame>(frame: &F) -> u64 {
            frame.encoded_len() as u64
        }
        let frame_len = encoded_len(
            &<lorica_command::Envelope as lorica_command::Frame>::from_response(
                lorica_command::Response::ok_with(
                    u64::MAX,
                    lorica_command::response::Payload::MetricsReport(report),
                ),
            ),
        );
        lorica_api::metrics::retain_route_series(|route_id| !route_ids.contains(route_id));

        assert!(
            frame_len < frame_cap / 2,
            "{ROUTES} routes take {frame_len} bytes of a {frame_cap} byte frame"
        );
    }

    #[test]
    fn build_report_carries_the_worker_capture_gauges() {
        let _guard = CAPTURE_GAUGE_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Both gauges are published from worker-side code the
        // supervisor never runs, so the report is the only way the
        // fleet figure reaches the scrape.
        lorica_api::metrics::set_capture_rules_active(6);
        lorica_api::metrics::set_capture_inflight_bytes(65_536);
        lorica_api::metrics::set_waf_body_scan_inflight_bytes(16_384);

        let report = WorkerMetricsCtx::empty().build_report(3);

        assert_eq!(report.capture_rules_active, 6);
        assert_eq!(report.capture_inflight_bytes, 65_536);
        assert_eq!(report.waf_body_scan_inflight_bytes, 16_384);
    }

    #[test]
    fn build_report_capture_gauges_are_zero_on_an_idle_worker() {
        let _guard = CAPTURE_GAUGE_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        lorica_api::metrics::set_capture_rules_active(0);
        lorica_api::metrics::set_capture_inflight_bytes(0);
        lorica_api::metrics::set_waf_body_scan_inflight_bytes(0);

        let report = WorkerMetricsCtx::empty().build_report(3);

        assert_eq!(report.capture_rules_active, 0);
        assert_eq!(report.capture_inflight_bytes, 0);
        assert_eq!(report.waf_body_scan_inflight_bytes, 0);
    }
}
