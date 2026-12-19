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

//! Worker process metrics for the management API.

use std::collections::HashMap;
use std::time::Instant;

use axum::extract::Extension;
use axum::Json;
use serde::Serialize;
use tokio::sync::RwLock;

use crate::error::{json_data, ApiError};
use crate::server::AppState;

/// Per-worker health metrics, updated by the supervisor heartbeat loop.
#[derive(Debug, Clone, Serialize)]
pub struct WorkerStatus {
    /// Worker index assigned by the supervisor (0..N).
    pub worker_id: u32,
    /// PID of the worker process.
    pub pid: i32,
    /// Latency of the last heartbeat round-trip (ms).
    pub last_heartbeat_ms: u64,
    /// Seconds since the last heartbeat was observed.
    pub last_heartbeat_ago_s: u64,
    /// `true` when the supervisor still considers this worker live.
    pub healthy: bool,
}

/// Thread-safe store for worker metrics.
#[derive(Debug)]
pub struct WorkerMetrics {
    inner: RwLock<HashMap<u32, WorkerMetricEntry>>,
}

#[derive(Debug, Clone)]
struct WorkerMetricEntry {
    pid: i32,
    last_heartbeat_latency_ms: u64,
    last_heartbeat_at: Instant,
}

impl Default for WorkerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerMetrics {
    /// Build an empty metrics registry.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
        }
    }

    /// Record a heartbeat response from a worker.
    pub async fn record_heartbeat(&self, worker_id: u32, pid: i32, latency_ms: u64) {
        let mut map = self.inner.write().await;
        map.insert(
            worker_id,
            WorkerMetricEntry {
                pid,
                last_heartbeat_latency_ms: latency_ms,
                last_heartbeat_at: Instant::now(),
            },
        );
    }

    /// Remove a worker (e.g. on crash before restart).
    pub async fn remove_worker(&self, worker_id: u32) {
        self.inner.write().await.remove(&worker_id);
    }

    /// Snapshot of all worker statuses.
    pub async fn snapshot(&self) -> Vec<WorkerStatus> {
        let map = self.inner.read().await;
        let mut statuses: Vec<WorkerStatus> = map
            .iter()
            .map(|(&id, entry)| {
                let ago = entry.last_heartbeat_at.elapsed().as_secs();
                WorkerStatus {
                    worker_id: id,
                    pid: entry.pid,
                    last_heartbeat_ms: entry.last_heartbeat_latency_ms,
                    last_heartbeat_ago_s: ago,
                    healthy: ago < 15, // unhealthy if no heartbeat in 15s
                }
            })
            .collect();
        statuses.sort_by_key(|s| s.worker_id);
        statuses
    }
}

#[derive(Serialize)]
struct WorkersResponse {
    workers: Vec<WorkerStatus>,
    total: usize,
}

/// Aggregated proxy metrics from all worker processes.
///
/// Each worker periodically sends a MetricsReport via the command channel.
/// The supervisor stores per-worker snapshots and computes aggregations on read.
#[derive(Debug)]
pub struct AggregatedMetrics {
    inner: RwLock<HashMap<u32, WorkerSnapshot>>,
}

/// The traffic-capture gauges one worker reported in its
/// `MetricsReport` (Story 10.1 AC #9 follow-up).
///
/// The two fields aggregate differently on the supervisor side, which
/// is why they travel together in a named type rather than as two bare
/// `u64` arguments: see [`AggregatedMetrics::max_capture_rules_active`]
/// and [`AggregatedMetrics::total_capture_inflight_bytes`].
#[derive(Debug, Clone, Copy, Default)]
pub struct CaptureGauges {
    /// Capture rules the worker currently has armed.
    pub rules_active: u64,
    /// Bytes the worker holds in in-flight capture buffers.
    pub inflight_bytes: u64,
}

/// A one-off instruction the management API hands every worker, through
/// the supervisor's per-worker command tasks.
///
/// Supervisor mode only: there the ban map the data plane consults
/// lives in each worker, so an operator action on it has to reach every
/// worker rather than this process's copy. The IP blocklist needs none:
/// the supervisor hands every list it loads to its workers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerDirective {
    /// Drop this client IP from the worker's ban map.
    Unban(String),
}

/// How many directives may wait for a slow worker before it starts
/// missing them. An operator issues them one click at a time.
pub const WORKER_DIRECTIVE_CAPACITY: usize = 64;

#[derive(Debug, Clone)]
struct WorkerSnapshot {
    cache_hits: u64,
    cache_misses: u64,
    active_connections: u64,
    /// Traffic-capture gauges as of this worker's last report.
    capture: CaptureGauges,
    /// Bytes held in in-flight WAF body-scan buffers as of this
    /// worker's last report.
    waf_body_scan_inflight_bytes: u64,
    /// (ip, remaining_seconds, ban_duration_seconds, reason)
    ban_entries: Vec<(String, u64, u64, crate::ban::BanReason)>,
    /// backend_address -> score_us
    ewma_scores: HashMap<String, f64>,
    /// backend_address -> active connections
    backend_connections: HashMap<String, u64>,
    /// (route_id, status_code) -> cumulative count
    request_counts: Vec<(String, u32, u64)>,
    /// (category, action) -> cumulative count
    waf_counts: Vec<(String, String, u64)>,
    /// Per-route request latency histograms, cumulative.
    request_latency: Vec<crate::metrics::RouteLatency>,
}

impl Default for AggregatedMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl AggregatedMetrics {
    /// Build an empty aggregator with no worker snapshots.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
        }
    }

    /// Update metrics snapshot for a worker from its MetricsReport.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_worker(
        &self,
        worker_id: u32,
        cache_hits: u64,
        cache_misses: u64,
        active_connections: u64,
        ban_entries: Vec<(String, u64, u64, crate::ban::BanReason)>,
        ewma_scores: HashMap<String, f64>,
        backend_connections: HashMap<String, u64>,
        request_counts: Vec<(String, u32, u64)>,
        waf_counts: Vec<(String, String, u64)>,
        request_latency: Vec<crate::metrics::RouteLatency>,
        capture: CaptureGauges,
        waf_body_scan_inflight_bytes: u64,
    ) {
        let mut map = self.inner.write().await;
        map.insert(
            worker_id,
            WorkerSnapshot {
                cache_hits,
                cache_misses,
                active_connections,
                capture,
                waf_body_scan_inflight_bytes,
                ban_entries,
                ewma_scores,
                backend_connections,
                request_counts,
                waf_counts,
                request_latency,
            },
        );
    }

    /// Remove a worker's metrics (e.g. on crash).
    pub async fn remove_worker(&self, worker_id: u32) {
        self.inner.write().await.remove(&worker_id);
    }

    /// Sum of cache hits across all workers.
    pub async fn total_cache_hits(&self) -> u64 {
        self.inner.read().await.values().map(|w| w.cache_hits).sum()
    }

    /// Sum of cache misses across all workers.
    pub async fn total_cache_misses(&self) -> u64 {
        self.inner
            .read()
            .await
            .values()
            .map(|w| w.cache_misses)
            .sum()
    }

    /// Sum of active connections across all workers.
    pub async fn total_active_connections(&self) -> u64 {
        self.inner
            .read()
            .await
            .values()
            .map(|w| w.active_connections)
            .sum()
    }

    /// Capture rules armed across the fleet, as a MAXIMUM, not a sum.
    ///
    /// Every worker compiles the same configuration snapshot, so the
    /// figure is the same in each of them and summing would report the
    /// operator's rule count multiplied by the worker count. The
    /// maximum is preferred over "read worker 0" because there is no
    /// worker whose report is guaranteed to be present: a worker that
    /// has just been respawned, or one whose report timed out, has no
    /// snapshot yet, and a fixed pick would read 0 for the whole node
    /// while the rest of the fleet is armed. The maximum equals the
    /// common value as soon as any worker has reported, and during a
    /// rolling config reload it reports the larger of the two rule sets
    /// rather than a torn number from whichever worker was polled.
    pub async fn max_capture_rules_active(&self) -> u64 {
        self.inner
            .read()
            .await
            .values()
            .map(|w| w.capture.rules_active)
            .max()
            .unwrap_or(0)
    }

    /// Bytes held in in-flight capture buffers across the fleet, summed.
    ///
    /// Unlike the rule count this is genuinely per worker: each worker
    /// reserves against its own copy of the node budget, so the fleet
    /// figure is the sum and the configured ceiling applies per worker.
    pub async fn total_capture_inflight_bytes(&self) -> u64 {
        self.inner
            .read()
            .await
            .values()
            .map(|w| w.capture.inflight_bytes)
            .sum()
    }

    /// Bytes held in in-flight WAF body-scan buffers across the fleet,
    /// summed.
    ///
    /// Same reasoning as [`Self::total_capture_inflight_bytes`]: each
    /// worker holds its own buffers against its own copy of the
    /// `waf_body_scan_max_inflight_bytes` ceiling, so what an operator
    /// needs to see on the node is the total held at that moment, and
    /// the configured ceiling applies per worker rather than per node.
    pub async fn total_waf_body_scan_inflight_bytes(&self) -> u64 {
        self.inner
            .read()
            .await
            .values()
            .map(|w| w.waf_body_scan_inflight_bytes)
            .sum()
    }

    /// Union of ban lists from all workers. For duplicate IPs, keep the
    /// longest remaining ban (and its reason).
    pub async fn merged_ban_list(&self) -> Vec<(String, u64, u64, crate::ban::BanReason)> {
        use crate::ban::BanReason;
        let map = self.inner.read().await;
        let mut merged: HashMap<String, (u64, u64, BanReason)> = HashMap::new();
        for w in map.values() {
            for (ip, remaining, duration, reason) in &w.ban_entries {
                let entry = merged
                    .entry(ip.clone())
                    .or_insert((0, 0, BanReason::RateLimit));
                if *remaining > entry.0 {
                    *entry = (*remaining, *duration, *reason);
                }
            }
        }
        merged
            .into_iter()
            .map(|(ip, (remaining, duration, reason))| (ip, remaining, duration, reason))
            .collect()
    }

    /// Drop `ip` from every worker's last reported ban list, so the
    /// listing stops showing a ban the operator just lifted before the
    /// workers' next report says so. Returns whether any worker had
    /// reported it.
    pub async fn forget_ban(&self, ip: &str) -> bool {
        let mut map = self.inner.write().await;
        let mut found = false;
        for w in map.values_mut() {
            let before = w.ban_entries.len();
            w.ban_entries.retain(|(banned, ..)| banned != ip);
            found |= w.ban_entries.len() < before;
        }
        found
    }

    /// Sum of active connections per backend across all workers.
    pub async fn merged_backend_connections(&self) -> HashMap<String, u64> {
        let map = self.inner.read().await;
        let mut merged: HashMap<String, u64> = HashMap::new();
        for w in map.values() {
            for (addr, count) in &w.backend_connections {
                *merged.entry(addr.clone()).or_insert(0) += count;
            }
        }
        merged
    }

    /// Minimum EWMA score per backend across all workers (best latency wins).
    pub async fn merged_ewma_scores(&self) -> HashMap<String, f64> {
        let map = self.inner.read().await;
        let mut merged: HashMap<String, f64> = HashMap::new();
        for w in map.values() {
            for (addr, score) in &w.ewma_scores {
                let entry = merged.entry(addr.clone()).or_insert(f64::MAX);
                if *score < *entry {
                    *entry = *score;
                }
            }
        }
        merged
    }

    /// Sum of HTTP request counts across all workers, grouped by (route_id, status_code).
    pub async fn merged_request_counts(&self) -> HashMap<(String, u32), u64> {
        let map = self.inner.read().await;
        let mut merged: HashMap<(String, u32), u64> = HashMap::new();
        for w in map.values() {
            for (route_id, status, count) in &w.request_counts {
                *merged.entry((route_id.clone(), *status)).or_insert(0) += count;
            }
        }
        merged
    }

    /// Sum of the request latency histograms across all workers, per
    /// route: bucket by bucket, then the sums and the counts.
    pub async fn merged_request_latency(
        &self,
    ) -> std::collections::BTreeMap<String, crate::metrics::RouteLatency> {
        let map = self.inner.read().await;
        let mut merged: std::collections::BTreeMap<String, crate::metrics::RouteLatency> =
            std::collections::BTreeMap::new();
        for latency in map.values().flat_map(|w| &w.request_latency) {
            let route = merged
                .entry(latency.route_id.clone())
                .or_insert_with(|| crate::metrics::RouteLatency {
                    route_id: latency.route_id.clone(),
                    cumulative_counts: vec![0; latency.cumulative_counts.len()],
                    ..crate::metrics::RouteLatency::default()
                });
            for (total, count) in route
                .cumulative_counts
                .iter_mut()
                .zip(&latency.cumulative_counts)
            {
                *total += count;
            }
            route.sum_seconds += latency.sum_seconds;
            route.count += latency.count;
        }
        merged
    }

    /// Sum of WAF event counts across all workers, grouped by (category, action).
    pub async fn merged_waf_counts(&self) -> HashMap<(String, String), u64> {
        let map = self.inner.read().await;
        let mut merged: HashMap<(String, String), u64> = HashMap::new();
        for w in map.values() {
            for (category, action, count) in &w.waf_counts {
                *merged
                    .entry((category.clone(), action.clone()))
                    .or_insert(0) += count;
            }
        }
        merged
    }
}

/// GET /api/v1/workers - return per-worker heartbeat status (empty in single-process mode).
pub async fn get_workers(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let workers = if let Some(metrics) = state.worker_metrics() {
        metrics.snapshot().await
    } else {
        vec![]
    };
    let total = workers.len();
    Ok(json_data(WorkersResponse { workers, total }))
}

/// What a clear asks every worker to hand over or drop before the
/// supervisor clears the store.
///
/// Under `--workers` each worker batches its access-log and WAF event
/// rows and holds its open SLA minutes in memory. A clear made on the
/// supervisor alone is undone a moment later when those land, so the
/// clear handlers ask the workers first ([`clear_worker_telemetry`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkerTelemetryClear {
    /// Flush the worker's log writer. Its one queue carries access-log
    /// rows and WAF event rows alike, so the flush persists both; the
    /// access-log and the WAF event clears each set it.
    pub access_logs: bool,
    /// Drop the unflushed SLA minutes of this route.
    pub sla_route_id: Option<String>,
    /// Drop the unflushed SLA minutes of this stream.
    pub sla_stream_id: Option<String>,
}

/// Type-erased fan-out of a [`WorkerTelemetryClear`] to every worker,
/// wired by the supervisor over the pipelined RPC (it lives in the
/// `lorica` binary, which depends on `lorica-command`). Resolves to the
/// ids of the workers that did not confirm in time.
pub type WorkerTelemetryClearer = std::sync::Arc<
    dyn Fn(WorkerTelemetryClear) -> futures_util::future::BoxFuture<'static, Vec<u32>>
        + Send
        + Sync,
>;

/// Ask every worker to hand over or drop `request`'s telemetry and wait
/// for them; a no-op outside supervisor mode, where the API's own
/// process holds everything there is.
///
/// A worker that does not confirm is logged and the clear goes on: a
/// stuck worker must not leave the operator unable to clear at all,
/// and the worst it does is bring back its own last rows.
pub async fn clear_worker_telemetry(state: &AppState, request: WorkerTelemetryClear) {
    let Some(clearer) = state.worker_telemetry_clearer() else {
        return;
    };
    let unconfirmed = clearer(request.clone()).await;
    if !unconfirmed.is_empty() {
        tracing::warn!(
            workers = ?unconfirmed,
            request = ?request,
            "workers did not confirm the telemetry clear; their last rows may come back"
        );
    }
}

#[cfg(test)]
mod clear_tests;

#[cfg(test)]
mod tests {
    use super::{AggregatedMetrics, CaptureGauges};
    use crate::ban::BanReason;
    use std::collections::HashMap;

    /// Record a worker whose only interesting content is its capture
    /// gauges, so the aggregation assertions below read as the numbers
    /// they are about.
    async fn report_capture(agg: &AggregatedMetrics, worker_id: u32, capture: CaptureGauges) {
        report_gauges(agg, worker_id, capture, 0).await;
    }

    /// Record a worker's capture gauges plus its WAF body-scan
    /// reservation, for the assertions that are about the latter.
    async fn report_gauges(
        agg: &AggregatedMetrics,
        worker_id: u32,
        capture: CaptureGauges,
        waf_body_scan_inflight_bytes: u64,
    ) {
        agg.update_worker(
            worker_id,
            0,
            0,
            0,
            Vec::new(),
            HashMap::new(),
            HashMap::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            capture,
            waf_body_scan_inflight_bytes,
        )
        .await;
    }

    #[tokio::test]
    async fn capture_rules_active_is_maxed_not_summed_across_workers() {
        // Every worker compiles the same snapshot, so four workers each
        // reporting three armed rules describe a node with three rules,
        // not twelve.
        let agg = AggregatedMetrics::new();
        for worker_id in 0..4 {
            report_capture(
                &agg,
                worker_id,
                CaptureGauges {
                    rules_active: 3,
                    inflight_bytes: 0,
                },
            )
            .await;
        }

        assert_eq!(agg.max_capture_rules_active().await, 3);
    }

    #[tokio::test]
    async fn capture_rules_active_survives_a_worker_that_has_not_reported() {
        // A respawned worker's snapshot starts at zero. The fleet value
        // must stay at what the armed workers report rather than drop to
        // that worker's zero.
        let agg = AggregatedMetrics::new();
        report_capture(
            &agg,
            0,
            CaptureGauges {
                rules_active: 5,
                inflight_bytes: 0,
            },
        )
        .await;
        report_capture(&agg, 1, CaptureGauges::default()).await;

        assert_eq!(agg.max_capture_rules_active().await, 5);
    }

    #[tokio::test]
    async fn capture_inflight_bytes_is_summed_across_workers() {
        // Each worker holds its own bytes under its own ceiling, so the
        // fleet figure is the total held on the node.
        let agg = AggregatedMetrics::new();
        report_capture(
            &agg,
            0,
            CaptureGauges {
                rules_active: 2,
                inflight_bytes: 4_096,
            },
        )
        .await;
        report_capture(
            &agg,
            1,
            CaptureGauges {
                rules_active: 2,
                inflight_bytes: 1_024,
            },
        )
        .await;

        assert_eq!(agg.total_capture_inflight_bytes().await, 5_120);
    }

    #[tokio::test]
    async fn capture_gauges_are_zero_before_any_worker_reports() {
        let agg = AggregatedMetrics::new();
        assert_eq!(agg.max_capture_rules_active().await, 0);
        assert_eq!(agg.total_capture_inflight_bytes().await, 0);
    }

    #[tokio::test]
    async fn waf_body_scan_inflight_bytes_is_summed_across_workers() {
        // Each worker buffers request bodies against its own copy of
        // the ceiling, and all of it is memory the node holds at the
        // same moment, so the fleet figure is the total.
        let agg = AggregatedMetrics::new();
        report_gauges(&agg, 0, CaptureGauges::default(), 8_192).await;
        report_gauges(&agg, 1, CaptureGauges::default(), 2_048).await;
        report_gauges(&agg, 2, CaptureGauges::default(), 1_024).await;

        assert_eq!(agg.total_waf_body_scan_inflight_bytes().await, 11_264);

        agg.remove_worker(0).await;
        agg.remove_worker(1).await;
        agg.remove_worker(2).await;
        assert_eq!(agg.total_waf_body_scan_inflight_bytes().await, 0);
    }

    #[tokio::test]
    async fn merged_ban_list_carries_reason() {
        let agg = AggregatedMetrics::new();
        agg.update_worker(
            1,
            0,
            0,
            0,
            vec![("10.0.0.1".to_string(), 120, 600, BanReason::WafFlood)],
            HashMap::new(),
            HashMap::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            CaptureGauges::default(),
            0,
        )
        .await;

        let merged = agg.merged_ban_list().await;
        assert_eq!(merged.len(), 1);
        let (ip, remaining, duration, reason) = &merged[0];
        assert_eq!(ip, "10.0.0.1");
        assert_eq!(*remaining, 120);
        assert_eq!(*duration, 600);
        assert_eq!(reason.as_str(), "waf_flood");
    }
}
