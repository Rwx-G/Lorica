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

//! Prometheus metrics endpoint and registry for Lorica.
//!
//! All metrics use bounded label cardinality: route_id (not hostname/path)
//! to prevent OOM from malicious Host headers.

use axum::extract::Extension;
use axum::http::header;
use axum::response::IntoResponse;
use lorica_metrics::prometheus::{
    Encoder, Gauge, GaugeVec, Histogram, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, TextEncoder,
};
use lorica_metrics::REGISTRY;
use once_cell::sync::Lazy;

use crate::server::AppState;

/// HTTP request counter. Labels: route_id, status_code.
static HTTP_REQUESTS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "http_requests_total",
        "Total HTTP requests proxied",
        &["route_id", "status_code"],
    )
});

/// The upper bounds, in seconds, of the request latency histogram. A
/// worker ships its cumulative bucket counts in this order and the
/// supervisor renders them against it: both are the same binary. The
/// traffic history stores one column per bound.
pub const HTTP_REQUEST_DURATION_BUCKETS_S: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// The one label of the request latency histogram.
const ROUTE_ID_LABEL: &str = "route_id";

/// HTTP request latency histogram in seconds. Labels: route_id.
static HTTP_REQUEST_DURATION_SECONDS: Lazy<HistogramVec> = Lazy::new(|| {
    lorica_metrics::register_histogram_vec(
        "http_request_duration_seconds",
        "HTTP request latency in seconds",
        &[ROUTE_ID_LABEL],
        HTTP_REQUEST_DURATION_BUCKETS_S.to_vec(),
    )
});

/// Active proxy connections gauge.
static ACTIVE_CONNECTIONS: Lazy<IntGauge> = Lazy::new(|| {
    lorica_metrics::register_int_gauge(
        "active_connections",
        "Current number of active proxy connections",
    )
});

/// Backend health status gauge. Labels: backend_id, address. Value: 1=healthy, 0.5=degraded, 0=down.
static BACKEND_HEALTH: Lazy<GaugeVec> = Lazy::new(|| {
    lorica_metrics::register_gauge_vec(
        "backend_health",
        "Backend health status (1=healthy, 0.5=degraded, 0=down)",
        &["backend_id", "address"],
    )
});

/// Failed active health probes (Story 12.7, D-10), every one, whether
/// or not it flipped the backend. Labels: `backend_id` and `reason`,
/// the snake_case name of the health loop's closed `ProbeFailure` set:
/// the cardinality is backends times that set, with no address and no
/// byte read in a label. The health loop runs in the process that
/// serves `/metrics`, as for `backend_health`.
static BACKEND_HEALTH_PROBE_FAILURES_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "backend_health_probe_failures_total",
        "Failed active health probes, by backend and reason",
        &["backend_id", "reason"],
    )
});

/// Certificate days to expiry gauge. Labels: domain.
static CERT_EXPIRY_DAYS: Lazy<GaugeVec> = Lazy::new(|| {
    lorica_metrics::register_gauge_vec(
        "certificate_expiry_days",
        "Days until certificate expiration",
        &["domain"],
    )
});

// ---- Cluster plane (Story 9.2 AC #12) ----
//
// Cardinality discipline: `node_id` is the SERVER-side identity a
// node gets at enrollment (Story 9.3), never the follower-supplied
// `node_name` - a compromised follower rotating its name on every
// reconnect could otherwise mint unbounded series. `direction` is
// inbound|outbound, `method` is a fixed protocol vocabulary
// (hello|heartbeat|tls|bridge|session), `outcome` a fixed result
// vocabulary. Every fixed label combination is created at install
// time so a reason that never fired reads as 0, not as an absent
// series (`rate()` alerts on absent series do not fire).

/// Per-node cluster connection state (1 = in that state). Labels:
/// node_id, state. Series appear once enrolled identities exist
/// (Story 9.3); the family is registered here so the contract is
/// stable from v1.7.0.
static CLUSTER_CONNECTION_STATE: Lazy<GaugeVec> = Lazy::new(|| {
    lorica_metrics::register_gauge_vec(
        "cluster_connection_state",
        "Cluster-plane connection state per node (1 = in this state)",
        &["node_id", "state"],
    )
});

/// Cluster RPC outcomes. Labels: direction, method, outcome.
static CLUSTER_RPC_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "cluster_rpc_total",
        "Cluster-plane RPCs by direction, method and outcome",
        &["direction", "method", "outcome"],
    )
});

/// Cluster RPC latency. Labels: direction, method. Observed by the
/// per-node session layer (Story 9.3+); registered here with the
/// rest of the AC #12 contract.
static CLUSTER_RPC_DURATION_SECONDS: Lazy<HistogramVec> = Lazy::new(|| {
    lorica_metrics::register_histogram_vec(
        "cluster_rpc_duration_seconds",
        "Cluster-plane RPC latency in seconds",
        &["direction", "method"],
        vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0],
    )
});

/// Enrollment-listener pre-authentication rejections (Story 9.2
/// AC #3). Labels: reason, a fixed vocabulary.
static CLUSTER_PREAUTH_REJECTIONS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "cluster_preauth_rejections_total",
        "Enrollment connections dropped by a pre-authentication budget",
        &["reason"],
    )
});

/// Token redemptions on the enrollment listener (Story 9.3 AC #1/#4).
/// Labels: outcome (granted|refused).
static CLUSTER_ENROLLMENTS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "cluster_enrollments_total",
        "Join-token redemptions by outcome",
        &["outcome"],
    )
});

/// Failed `accept()` calls per listener (descriptor exhaustion and
/// the like; each one pauses the accept loop). Labels: listener
/// (operational|enrollment).
static CLUSTER_ACCEPT_ERRORS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "cluster_accept_errors_total",
        "Cluster listener accept() failures",
        &["listener"],
    )
});

/// Connections accepted by the enrollment listener before any budget
/// ran: the volume on the product's only unauthenticated surface.
static CLUSTER_ENROLLMENT_CONNECTIONS_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "cluster_enrollment_connections_total",
        "Connections accepted by the enrollment listener",
    )
});

/// Enrollment listener bind attempts that failed while a join token
/// was live (retried on a bounded backoff).
static CLUSTER_ENROLLMENT_BIND_FAILURES_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "cluster_enrollment_bind_failures_total",
        "Enrollment listener bind failures while a join token was live",
    )
});

/// Whether the token-gated enrollment listener is currently open
/// (1) or closed (0).
static CLUSTER_ENROLLMENT_LISTENER_OPEN: Lazy<IntGauge> = Lazy::new(|| {
    lorica_metrics::register_int_gauge(
        "cluster_enrollment_listener_open",
        "1 while the enrollment listener is bound (a join token is live), else 0",
    )
});

/// Configuration generation each connected node reports applying
/// (Story 9.4 AC #14). Labels: node_id (bounded by the fleet; a series
/// disappears when the node's session ends, so a disconnected node
/// never reports a stale generation).
static CLUSTER_CONFIG_GENERATION: Lazy<IntGaugeVec> = Lazy::new(|| {
    lorica_metrics::register_int_gauge_vec(
        "cluster_config_generation",
        "Configuration generation applied by each connected cluster node",
        &["node_id"],
    )
});

/// Replication outcomes per node (Story 9.4 AC #14). Labels: node_id,
/// outcome (`committed | evicted | rejected | commit_failed | pulled |
/// pull_failed | refused`).
static CLUSTER_CONFIG_APPLY_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "cluster_config_apply_total",
        "Configuration replication outcomes per cluster node",
        &["node_id", "outcome"],
    )
});

/// Nodes whose applied configuration differs from the control plane's
/// current one (Story 9.4 AC #12/#14), refreshed by the drift
/// evaluation task.
static CLUSTER_DRIFT_NODES: Lazy<IntGauge> = Lazy::new(|| {
    lorica_metrics::register_int_gauge(
        "cluster_drift_nodes",
        "Cluster nodes whose applied configuration differs from the current one",
    )
});

/// The session registry the generation gauge is read from at scrape
/// time; set once on the control plane.
static CLUSTER_REGISTRY: std::sync::OnceLock<std::sync::Arc<lorica_cluster::SessionRegistry>> =
    std::sync::OnceLock::new();

/// Node ids the generation gauge carried at the previous scrape, so a
/// node whose session ended has its series removed instead of
/// freezing at its last value.
static CLUSTER_GENERATION_SERIES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Hand the control plane's session registry to the Prometheus bridge
/// (Story 9.4 AC #14): `lorica_cluster_config_generation{node_id}` is
/// read from the live sessions at every scrape. A second call is
/// ignored (the plane starts once).
pub fn install_cluster_registry(registry: std::sync::Arc<lorica_cluster::SessionRegistry>) {
    Lazy::force(&CLUSTER_CONFIG_GENERATION);
    Lazy::force(&CLUSTER_CONFIG_APPLY_TOTAL);
    Lazy::force(&CLUSTER_DRIFT_NODES);
    Lazy::force(&CLUSTER_CERT_PUSH_TOTAL);
    let _ = CLUSTER_REGISTRY.set(registry);
}

/// Count one replication outcome for a node (Story 9.4 AC #14).
pub fn inc_cluster_config_apply(node_id: &str, outcome: &str) {
    CLUSTER_CONFIG_APPLY_TOTAL
        .with_label_values(&[node_id, outcome])
        .inc();
}

/// Telemetry rows the control plane refused to store, per node and
/// reason (Story 9.6 AC #5/#8).
///
/// `reason` is `node_quota` (that node is over its own budget) or
/// `storage_watermark` (the fan-in database is at its cap, so EVERY
/// node is shed). The two need different operator responses: the
/// first is one misbehaving node, the second is retention not keeping
/// up fleet-wide.
///
/// Bounded cardinality: fleet size times two.
static CLUSTER_TELEMETRY_DROPPED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "cluster_telemetry_dropped_total",
        "Telemetry rows the control plane did not store, by node and reason",
        &["node_id", "reason"],
    )
});

/// Count `rows` dropped for `node_id` with `reason` (AC #5/#8).
pub fn inc_cluster_telemetry_dropped(node_id: &str, reason: &str, rows: u64) {
    if rows == 0 {
        return;
    }
    CLUSTER_TELEMETRY_DROPPED_TOTAL
        .with_label_values(&[node_id, reason])
        .inc_by(rows);
}

/// Telemetry rows the control plane stored, per node (Story 9.6).
///
/// The denominator for the drop counter: without it, a non-zero drop
/// count says nothing about whether a node is mostly fine or mostly
/// shed.
static CLUSTER_TELEMETRY_INGESTED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "cluster_telemetry_ingested_total",
        "Telemetry rows the control plane stored, by node",
        &["node_id"],
    )
});

/// Count `rows` stored for `node_id`.
pub fn inc_cluster_telemetry_ingested(node_id: &str, rows: u64) {
    if rows == 0 {
        return;
    }
    CLUSTER_TELEMETRY_INGESTED_TOTAL
        .with_label_values(&[node_id])
        .inc_by(rows);
}

/// Local rows retention deleted before the fan-in drain had sent them
/// (backlog #76).
///
/// A follower that cannot reach its control plane keeps serving and
/// keeps logging, and its local retention keeps trimming. Rows below
/// the drain cursor are gone from the fleet view for good, and the
/// fleet page cannot tell a quiet edge from a truncated one. This is
/// the counter that says which it was.
static CLUSTER_TELEMETRY_LOST_TO_RETENTION_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "cluster_telemetry_lost_to_retention_total",
        "Local telemetry rows retention removed before the fan-in drain sent them, by kind",
        &["kind"],
    )
});

/// Count `rows` of `kind` (`access`, `waf` or `stream`) lost to local
/// retention.
pub fn inc_cluster_telemetry_lost_to_retention(kind: &str, rows: u64) {
    if rows == 0 {
        return;
    }
    CLUSTER_TELEMETRY_LOST_TO_RETENTION_TOTAL
        .with_label_values(&[kind])
        .inc_by(rows);
}

/// Publish the number of drifted nodes (Story 9.4 AC #12).
pub fn set_cluster_drift_nodes(count: usize) {
    CLUSTER_DRIFT_NODES.set(i64::try_from(count).unwrap_or(i64::MAX));
}

/// Certificate distribution outcomes per node (Story 9.5 AC #10).
///
/// One unit is one CERTIFICATE, on every outcome, so the series can
/// be compared with each other. `node_id` always names the FOLLOWER
/// the certificate was for, whichever side incremented it.
///
/// Control-plane side, what was sent:
/// - `pushed`: handed to that node at issuance and acknowledged installed.
/// - `push_failed`: the push round failed for that node (it converges by pull).
/// - `served`: handed to that node in answer to its own pull.
///
/// Follower side, what was applied:
/// - `installed`: written to the local store, whether pushed or pulled.
/// - `refused`: rejected locally (defective bundle, store error).
///
/// The two sides count different events on purpose: `pushed + served`
/// against `installed + refused` is the delivery gap. Nothing counts
/// the same certificate twice under the same outcome.
static CLUSTER_CERT_PUSH_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "cluster_cert_push_total",
        "Certificate distribution outcomes per cluster node, counted per certificate",
        &["node_id", "outcome"],
    )
});

/// Count one certificate-distribution outcome for a node (AC #10).
pub fn inc_cluster_cert_push(node_id: &str, outcome: &str) {
    CLUSTER_CERT_PUSH_TOTAL
        .with_label_values(&[node_id, outcome])
        .inc();
}

/// Count `n` certificates at once for a node (AC #10), for the paths
/// that resolve a batch rather than one certificate.
pub fn inc_cluster_cert_push_by(node_id: &str, outcome: &str, n: usize) {
    if n == 0 {
        return;
    }
    CLUSTER_CERT_PUSH_TOTAL
        .with_label_values(&[node_id, outcome])
        .inc_by(n as u64);
}

/// Publish this node's own applied generation (a follower reports
/// itself under its node id; the control plane reports its current
/// generation under `control_plane`).
pub fn set_cluster_config_generation(node_id: &str, generation: u64) {
    CLUSTER_CONFIG_GENERATION
        .with_label_values(&[node_id])
        .set(i64::try_from(generation).unwrap_or(i64::MAX));
}

/// Refresh the per-node generation gauge from the live sessions.
fn sync_cluster_generation_gauge() {
    let Some(registry) = CLUSTER_REGISTRY.get() else {
        return;
    };
    let snapshot = registry.snapshot();
    let mut previous = CLUSTER_GENERATION_SERIES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for node_id in previous.iter() {
        if !snapshot.iter().any(|s| &s.node_id == node_id) {
            let _ = CLUSTER_CONFIG_GENERATION.remove_label_values(&[node_id]);
        }
    }
    previous.clear();
    for session in snapshot {
        CLUSTER_CONFIG_GENERATION
            .with_label_values(&[&session.node_id])
            .set(i64::try_from(session.applied.generation).unwrap_or(i64::MAX));
        previous.push(session.node_id);
    }
}

/// The fixed `lorica_cluster_rpc_total` label triples the operational
/// listener feeds, one per `OperationalStats` counter.
const CLUSTER_RPC_LABELS: &[&[&str]] = &[
    &["inbound", "tls", "concurrent_limit"],
    &["inbound", "tls", "per_source_limit"],
    &["inbound", "tls", "timeout"],
    &["inbound", "tls", "failed"],
    &["inbound", "tls", "alpn_refused"],
    &["inbound", "tls", "identity_refused"],
    &["inbound", "hello", "opener_timeout"],
    &["inbound", "hello", "transport_failure"],
    &["inbound", "hello", "admitted"],
    &["inbound", "hello", "retry_later"],
    &["inbound", "hello", "session_full"],
    &["inbound", "hello", "refused"],
    &["inbound", "bridge", "protocol_violation"],
    &["inbound", "bridge", "unsupported_method"],
    &["inbound", "heartbeat", "ok"],
    &["inbound", "renew", "ok"],
    &["inbound", "leave", "ok"],
    &["inbound", "session", "killed"],
    &["inbound", "session", "ended"],
];

/// The fixed `lorica_cluster_preauth_rejections_total` reasons.
const CLUSTER_PREAUTH_REASONS: &[&str] = &[
    "handshake_failed",
    "handshake_timeout",
    "alpn",
    "concurrent_handshakes",
    "per_source",
    "attempt_window",
    "inflight_enrollments",
    "byte_budget",
    "time_budget",
    "window_closed",
];

/// Last-synced snapshot of the cluster-plane atomics, so each scrape
/// increments the Prometheus counters by exactly the delta since the
/// previous scrape (the crate exposes monotonic atomics, not
/// registry handles - it must stay free of the metrics dependency).
#[derive(Default)]
struct ClusterPlaneSnapshot {
    op_rejected_concurrent_handshakes: u64,
    op_rejected_per_source: u64,
    op_handshake_timeouts: u64,
    op_tls_failures: u64,
    op_alpn_refusals: u64,
    op_identity_refusals: u64,
    op_opener_timeouts: u64,
    op_handshake_transport_failures: u64,
    op_sessions_admitted: u64,
    op_sessions_retry_later: u64,
    op_sessions_rejected_full: u64,
    op_handshake_refusals: u64,
    op_protocol_violations: u64,
    op_unsupported_methods: u64,
    op_heartbeats_served: u64,
    op_renewals_served: u64,
    op_leaves_served: u64,
    op_sessions_killed: u64,
    op_sessions_ended: u64,
    op_accept_errors: u64,
    en_connections_total: u64,
    en_rejected_handshake_failed: u64,
    en_rejected_handshake_timeout: u64,
    en_rejected_alpn: u64,
    en_rejected_concurrent_handshakes: u64,
    en_rejected_per_source: u64,
    en_rejected_attempt_window: u64,
    en_rejected_inflight_enrollments: u64,
    en_rejected_byte_budget: u64,
    en_rejected_time_budget: u64,
    en_rejected_window_closed: u64,
    en_accept_errors: u64,
    en_enrollments_granted: u64,
    en_enrollments_refused: u64,
    en_bind_failures: u64,
}

struct ClusterPlaneStats {
    operational: std::sync::Arc<lorica_cluster::OperationalStats>,
    enrollment: std::sync::Arc<lorica_cluster::EnrollmentStats>,
    last: std::sync::Mutex<ClusterPlaneSnapshot>,
}

/// Set once per process. The plane starts once and is never
/// restarted in-process; if that ever changes, a fresh set of atomics
/// would under-count until it passed the old snapshot, and this must
/// become a swap that resets the snapshot.
static CLUSTER_PLANE_STATS: std::sync::OnceLock<ClusterPlaneStats> = std::sync::OnceLock::new();

/// Register the capture and automation families at startup, so they
/// are present on `/metrics` from the first scrape rather than after the
/// first event. The cluster families are forced the same way; a series
/// that appears only once something happened reads on a graph like a
/// feature that does not exist, and an alert on it cannot be written.
pub fn install_capture_and_automation_metrics() {
    Lazy::force(&CAPTURE_RULES_ACTIVE);
    Lazy::force(&CAPTURES_TOTAL);
    Lazy::force(&CAPTURE_INFLIGHT_BYTES);
    Lazy::force(&AUTOMATION_ENVIRONMENTS);
    Lazy::force(&AUTOMATION_ENVIRONMENT_OPS_TOTAL);
    Lazy::force(&AUTOMATION_REAPER_RUNS_TOTAL);
    Lazy::force(&AUTOMATION_REQUESTS_TOTAL);
    Lazy::force(&AUTOMATION_SOURCE_REFUSED_TOTAL);
    Lazy::force(&AUTOMATION_REJECTED_CONCURRENT_HANDSHAKES_TOTAL);
    Lazy::force(&AUTOMATION_REJECTED_PER_SOURCE_TOTAL);
    Lazy::force(&AUTOMATION_REJECTED_ATTEMPT_WINDOW_TOTAL);
    Lazy::force(&AUTOMATION_OIDC_REPLAY_EVICTIONS_TOTAL);
    Lazy::force(&AUTOMATION_OIDC_JWKS_FETCH_TOTAL);
    Lazy::force(&AUTOMATION_TLS_HANDSHAKE_FAILED_TOTAL);
    for outcome in ["ok", "unauthenticated", "forbidden", "refused", "error"] {
        AUTOMATION_REQUESTS_TOTAL.with_label_values(&[outcome]);
    }
    for state in ["active", "expired"] {
        AUTOMATION_ENVIRONMENTS.with_label_values(&[state]);
    }
}

/// Hand the running control plane's listener counters to the
/// Prometheus bridge. Called once at startup when `--cluster-listen`
/// is set; a second call is ignored (the plane starts once). Every
/// fixed label combination is created here so it scrapes as 0 from
/// the first scrape.
pub fn install_cluster_plane_stats(
    operational: std::sync::Arc<lorica_cluster::OperationalStats>,
    enrollment: std::sync::Arc<lorica_cluster::EnrollmentStats>,
) {
    for labels in CLUSTER_RPC_LABELS {
        CLUSTER_RPC_TOTAL.with_label_values(labels);
    }
    for reason in CLUSTER_PREAUTH_REASONS {
        CLUSTER_PREAUTH_REJECTIONS_TOTAL.with_label_values(&[reason]);
    }
    for listener in ["operational", "enrollment"] {
        CLUSTER_ACCEPT_ERRORS_TOTAL.with_label_values(&[listener]);
    }
    for outcome in ["granted", "refused"] {
        CLUSTER_ENROLLMENTS_TOTAL.with_label_values(&[outcome]);
    }
    Lazy::force(&CLUSTER_ENROLLMENT_CONNECTIONS_TOTAL);
    Lazy::force(&CLUSTER_ENROLLMENT_BIND_FAILURES_TOTAL);
    Lazy::force(&CLUSTER_ENROLLMENT_LISTENER_OPEN);
    Lazy::force(&CLUSTER_CONNECTION_STATE);
    Lazy::force(&CLUSTER_RPC_DURATION_SECONDS);
    let _ = CLUSTER_PLANE_STATS.set(ClusterPlaneStats {
        operational,
        enrollment,
        last: std::sync::Mutex::new(ClusterPlaneSnapshot::default()),
    });
}

/// Increment a labelled counter by the growth of a monotonic atomic
/// since the previous scrape.
fn bump_vec(counter: &IntCounterVec, labels: &[&str], now: u64, last: &mut u64) {
    let delta = now.saturating_sub(*last);
    if delta > 0 {
        counter.with_label_values(labels).inc_by(delta);
    }
    *last = now;
}

/// Same for an unlabelled counter.
fn bump(counter: &IntCounter, now: u64, last: &mut u64) {
    let delta = now.saturating_sub(*last);
    if delta > 0 {
        counter.inc_by(delta);
    }
    *last = now;
}

/// Fold the cluster-plane atomics into the registry (delta since the
/// last scrape). No-op when the plane is not running.
fn sync_cluster_plane_metrics() {
    use std::sync::atomic::Ordering::Relaxed;

    let Some(stats) = CLUSTER_PLANE_STATS.get() else {
        return;
    };
    let mut last = stats
        .last
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let op = &stats.operational;
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "tls", "concurrent_limit"],
        op.rejected_concurrent_handshakes.load(Relaxed),
        &mut last.op_rejected_concurrent_handshakes,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "tls", "per_source_limit"],
        op.rejected_per_source.load(Relaxed),
        &mut last.op_rejected_per_source,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "tls", "timeout"],
        op.handshake_timeouts.load(Relaxed),
        &mut last.op_handshake_timeouts,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "tls", "failed"],
        op.tls_failures.load(Relaxed),
        &mut last.op_tls_failures,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "tls", "alpn_refused"],
        op.alpn_refusals.load(Relaxed),
        &mut last.op_alpn_refusals,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "tls", "identity_refused"],
        op.identity_refusals.load(Relaxed),
        &mut last.op_identity_refusals,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "hello", "opener_timeout"],
        op.opener_timeouts.load(Relaxed),
        &mut last.op_opener_timeouts,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "hello", "transport_failure"],
        op.handshake_transport_failures.load(Relaxed),
        &mut last.op_handshake_transport_failures,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "hello", "admitted"],
        op.sessions_admitted.load(Relaxed),
        &mut last.op_sessions_admitted,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "hello", "retry_later"],
        op.sessions_retry_later.load(Relaxed),
        &mut last.op_sessions_retry_later,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "hello", "session_full"],
        op.sessions_rejected_full.load(Relaxed),
        &mut last.op_sessions_rejected_full,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "hello", "refused"],
        op.handshake_refusals.load(Relaxed),
        &mut last.op_handshake_refusals,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "bridge", "protocol_violation"],
        op.protocol_violations.load(Relaxed),
        &mut last.op_protocol_violations,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "bridge", "unsupported_method"],
        op.unsupported_methods.load(Relaxed),
        &mut last.op_unsupported_methods,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "heartbeat", "ok"],
        op.heartbeats_served.load(Relaxed),
        &mut last.op_heartbeats_served,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "renew", "ok"],
        op.renewals_served.load(Relaxed),
        &mut last.op_renewals_served,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "leave", "ok"],
        op.leaves_served.load(Relaxed),
        &mut last.op_leaves_served,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "session", "killed"],
        op.sessions_killed.load(Relaxed),
        &mut last.op_sessions_killed,
    );
    bump_vec(
        &CLUSTER_RPC_TOTAL,
        &["inbound", "session", "ended"],
        op.sessions_ended.load(Relaxed),
        &mut last.op_sessions_ended,
    );
    bump_vec(
        &CLUSTER_ACCEPT_ERRORS_TOTAL,
        &["operational"],
        op.accept_errors.load(Relaxed),
        &mut last.op_accept_errors,
    );

    let en = &stats.enrollment;
    bump(
        &CLUSTER_ENROLLMENT_CONNECTIONS_TOTAL,
        en.connections_total.load(Relaxed),
        &mut last.en_connections_total,
    );
    bump_vec(
        &CLUSTER_PREAUTH_REJECTIONS_TOTAL,
        &["handshake_failed"],
        en.rejected_handshake_failed.load(Relaxed),
        &mut last.en_rejected_handshake_failed,
    );
    bump_vec(
        &CLUSTER_PREAUTH_REJECTIONS_TOTAL,
        &["handshake_timeout"],
        en.rejected_handshake_timeout.load(Relaxed),
        &mut last.en_rejected_handshake_timeout,
    );
    bump_vec(
        &CLUSTER_PREAUTH_REJECTIONS_TOTAL,
        &["alpn"],
        en.rejected_alpn.load(Relaxed),
        &mut last.en_rejected_alpn,
    );
    bump_vec(
        &CLUSTER_PREAUTH_REJECTIONS_TOTAL,
        &["concurrent_handshakes"],
        en.rejected_concurrent_handshakes.load(Relaxed),
        &mut last.en_rejected_concurrent_handshakes,
    );
    bump_vec(
        &CLUSTER_PREAUTH_REJECTIONS_TOTAL,
        &["per_source"],
        en.rejected_per_source.load(Relaxed),
        &mut last.en_rejected_per_source,
    );
    bump_vec(
        &CLUSTER_PREAUTH_REJECTIONS_TOTAL,
        &["attempt_window"],
        en.rejected_attempt_window.load(Relaxed),
        &mut last.en_rejected_attempt_window,
    );
    bump_vec(
        &CLUSTER_PREAUTH_REJECTIONS_TOTAL,
        &["inflight_enrollments"],
        en.rejected_inflight_enrollments.load(Relaxed),
        &mut last.en_rejected_inflight_enrollments,
    );
    bump_vec(
        &CLUSTER_PREAUTH_REJECTIONS_TOTAL,
        &["byte_budget"],
        en.rejected_byte_budget.load(Relaxed),
        &mut last.en_rejected_byte_budget,
    );
    bump_vec(
        &CLUSTER_PREAUTH_REJECTIONS_TOTAL,
        &["time_budget"],
        en.rejected_time_budget.load(Relaxed),
        &mut last.en_rejected_time_budget,
    );
    bump_vec(
        &CLUSTER_PREAUTH_REJECTIONS_TOTAL,
        &["window_closed"],
        en.rejected_window_closed.load(Relaxed),
        &mut last.en_rejected_window_closed,
    );
    bump_vec(
        &CLUSTER_ACCEPT_ERRORS_TOTAL,
        &["enrollment"],
        en.accept_errors.load(Relaxed),
        &mut last.en_accept_errors,
    );
    bump_vec(
        &CLUSTER_ENROLLMENTS_TOTAL,
        &["granted"],
        en.enrollments_granted.load(Relaxed),
        &mut last.en_enrollments_granted,
    );
    bump_vec(
        &CLUSTER_ENROLLMENTS_TOTAL,
        &["refused"],
        en.enrollments_refused.load(Relaxed),
        &mut last.en_enrollments_refused,
    );
    bump(
        &CLUSTER_ENROLLMENT_BIND_FAILURES_TOTAL,
        en.bind_failures.load(Relaxed),
        &mut last.en_bind_failures,
    );

    let open = en.lifecycle_opens.load(Relaxed) > en.lifecycle_closes.load(Relaxed);
    CLUSTER_ENROLLMENT_LISTENER_OPEN.set(i64::from(open));
    sync_cluster_generation_gauge();
}

/// WAF events counter. Labels: category, action (detected/blocked).
static WAF_EVENTS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "waf_events_total",
        "Total WAF events",
        &["category", "action"],
    )
});

/// AI-bot evaluation counter (Story 8.2 AC #4). Labels: crawler,
/// route_id, action. `action` is one of `deny | log | spoofed |
/// ua_only_match`. Cardinality bound: crawler_count *
/// route_count * 4. The 12+ built-in BUILTIN_CRAWLERS plus the
/// AC #6 server-side cap of 256 custom crawlers gives a worst-case
/// crawler-label dimension of ~268 ; multiplied by routes and 4
/// actions, this stays comfortably below the per-process metric
/// budget. Operator visibility for AI-crawler hits surfaces here.
///
/// `ua_only_match` is an ADDITIONAL signal, not a mutually-exclusive
/// action: for a `UaOnly` crawler it is emitted alongside the policy
/// action, so a single UaOnly request increments BOTH `ua_only_match`
/// AND the policy bucket (`deny` or `log`). The double-count is
/// intentional - it lets an operator see how much of the deny/log
/// volume rests on the unverifiable UA-only signal. Do not sum the
/// four actions expecting the request total.
static AI_BOT_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "ai_bot_total",
        "Total AI / LLM crawler evaluations (deny / log / spoofed / ua_only_match)",
        &["crawler", "route_id", "action"],
    )
});

/// AI-bot rDNS resolver fail-open counter (Story 8.2 AC #4). No
/// labels: surfaces operator visibility for the path where
/// `bot_rdns::handle()` returns `None` (rDNS disabled at startup,
/// e.g. missing /etc/resolv.conf), so the rDNS verification flow
/// degrades to Allow. Hit count tells the operator how many
/// requests landed on the no-rDNS-substrate path.
/// TCP connections refused at accept() by the per-source-IP
/// connection cap (`connection_limits_per_ip`, Story 8.9 AC #5).
/// Deliberately label-less: the refused IP would be an unbounded
/// cardinality label.
static PER_IP_CONNECTION_REFUSED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "per_ip_connection_refused_total",
        "TCP connections refused by the per-source-IP connection cap",
    )
});

/// Increment the per-IP connection-cap refusal counter. Called from
/// the connection filter at accept time (worker processes in
/// multi-worker mode; aggregated via `PER_WORKER_COUNTERS`).
pub fn inc_per_ip_connection_refused() {
    PER_IP_CONNECTION_REFUSED_TOTAL.inc();
}

/// WAF violations the cross-worker auto-ban table could not count,
/// because every slot of the client's probe window held another client
/// (`lorica_shmem::SATURATED`). The request was blocked all the same;
/// only its weight toward an auto-ban is missing, so a rising count
/// means the table is past its documented capacity. Label-less: the
/// client address would be an unbounded cardinality label.
static WAF_AUTO_BAN_UNCOUNTED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "waf_auto_ban_uncounted_total",
        "WAF violations the shared auto-ban table refused to count (probe window full)",
    )
});

/// Count one WAF violation the shared auto-ban table refused. Called
/// from the worker's WAF path (multi-worker mode only; aggregated via
/// `PER_WORKER_COUNTERS`).
pub fn inc_waf_auto_ban_uncounted() {
    WAF_AUTO_BAN_UNCOUNTED_TOTAL.inc();
}

/// Rate-limit violations the cross-worker counts could not record,
/// because every slot of the client's probe window held another key
/// (`lorica_shmem::SATURATED`). The request was refused all the same;
/// only its weight toward a rate-limit auto-ban is missing. Label-less
/// for the same reason as [`inc_waf_auto_ban_uncounted`].
static RATE_LIMIT_AUTO_BAN_UNCOUNTED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "rate_limit_auto_ban_uncounted_total",
        "Rate-limit violations the shared counts refused to record (probe window full)",
    )
});

/// Count one rate-limit violation the shared counts refused. Called
/// from the worker's rate-limit stage (multi-worker mode only;
/// aggregated via `PER_WORKER_COUNTERS`).
pub fn inc_rate_limit_auto_ban_uncounted() {
    RATE_LIMIT_AUTO_BAN_UNCOUNTED_TOTAL.inc();
}

/// PROXY protocol header reads that let the connection through, on the
/// HTTP listeners (Story 12.8). Labels: `listener` (`http` or `https`)
/// and `kind`, the label of an accepted `ProxyHeaderOutcome` of
/// `lorica-core`, a closed enum: the label set is bounded by it.
static PROXY_PROTOCOL_ACCEPTED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "proxy_protocol_accepted_total",
        "Connections the PROXY protocol accept path let through, by listener and kind",
        &["listener", "kind"],
    )
});

/// PROXY protocol header reads that closed the connection (Story 12.8).
/// Labels: `listener` and `reason`, the label of a refused
/// `ProxyHeaderOutcome`. No peer address label: the peer of an
/// `untrusted_peer` refusal is attacker-chosen, an unbounded cardinality.
static PROXY_PROTOCOL_REFUSED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "proxy_protocol_refused_total",
        "Connections the PROXY protocol accept path closed, by listener and reason",
        &["listener", "reason"],
    )
});

/// Count one connection the PROXY protocol accept path let through.
/// Called from the listener policy, in the worker processes in
/// multi-worker mode (aggregated via `PER_WORKER_COUNTERS`).
pub fn inc_proxy_protocol_accepted(listener: &str, kind: &str) {
    PROXY_PROTOCOL_ACCEPTED_TOTAL
        .with_label_values(&[listener, kind])
        .inc();
}

/// Count one connection the PROXY protocol accept path closed.
pub fn inc_proxy_protocol_refused(listener: &str, reason: &str) {
    PROXY_PROTOCOL_REFUSED_TOTAL
        .with_label_values(&[listener, reason])
        .inc();
}

/// Read back this process's `lorica_proxy_protocol_accepted_total`.
pub fn proxy_protocol_accepted_value(listener: &str, kind: &str) -> u64 {
    PROXY_PROTOCOL_ACCEPTED_TOTAL
        .with_label_values(&[listener, kind])
        .get()
}

/// Read back this process's `lorica_proxy_protocol_refused_total`.
pub fn proxy_protocol_refused_value(listener: &str, reason: &str) -> u64 {
    PROXY_PROTOCOL_REFUSED_TOTAL
        .with_label_values(&[listener, reason])
        .get()
}

static AI_BOT_RDNS_UNAVAILABLE_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "ai_bot_rdns_unavailable_total",
        "AI-bot evaluations that hit the rDNS-resolver-unavailable fail-open path",
    )
});

/// Counter for custom crawlers skipped on reload (Story 8.2 AC #8
/// tampered-row defense). Labels: reason, one of a small fixed set
/// of buckets: `"regex_compile"` (UA pattern failed to compile),
/// `"cidr_parse"` (a CIDR string in an ip_ranges row was malformed),
/// `"row_decode"` (the lenient store loader could not decode the
/// row: DB/column error, unknown verification_kind, or datetime
/// parse). Surfaces operator visibility for the skip-with-warn path
/// so a corrupt SQLite row never silently disappears from the merged
/// registry.
static AI_BOT_SKIPPED_CUSTOM_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "ai_bot_skipped_custom_total",
        "Custom AI crawlers skipped on reload due to malformed regex or verification_data",
        &["reason"],
    )
});

/// Increment the `lorica_ai_bot_total{crawler, route_id, action}`
/// counter. Called from the request-filter helpers in
/// `lorica/src/proxy_wiring/filters/ai_bot.rs` at the decision
/// point. `action` MUST be one of the four documented strings
/// (`deny | log | spoofed | ua_only_match`) ; the counter API
/// itself does not constrain that, so the call site enforces.
pub fn record_ai_bot(crawler: &str, route_id: &str, action: &str) {
    AI_BOT_TOTAL
        .with_label_values(&[crawler, route_id, action])
        .inc();
    push_ai_bot_stat(route_id, crawler, action);
}

/// Sliding-window length for the in-process AI-bot stats ring
/// buffer backing `GET /api/v1/ai-crawlers/stats?window=5m`.
const AI_BOT_STATS_WINDOW: std::time::Duration = std::time::Duration::from_secs(300);

/// Per-route hard cap on retained ring-buffer events. Oldest
/// entries are dropped first when a single route exceeds this
/// under a sustained AI-crawler burst, bounding memory regardless
/// of traffic.
const AI_BOT_STATS_MAX_PER_ROUTE: usize = 4096;

/// One AI-bot evaluation recorded in the in-process ring buffer.
struct AiBotStatEvent {
    /// Monotonic insertion instant ; used for 5-minute pruning.
    at: std::time::Instant,
    /// Matched crawler name (built-in or custom).
    crawler: String,
    /// Decision action: `deny | log | spoofed | ua_only_match`.
    action: String,
}

/// In-process 5-minute sliding ring buffer of AI-bot evaluations,
/// keyed by `route_id`. Populated from [`record_ai_bot`] (the same
/// call site the proxy's `check_ai_bot` filter already drives), read
/// by the `/api/v1/ai-crawlers/stats` endpoint.
///
/// WORKERS-MODE LIMITATION : this buffer is per-process. In
/// multi-worker mode `check_ai_bot` runs inside the worker
/// processes while the stats endpoint is served by the supervisor,
/// so the supervisor's buffer reflects ONLY same-process
/// evaluations (e.g. requests the supervisor itself handled, which
/// in a pure worker deployment is none). The authoritative
/// cross-process source is the Prometheus `lorica_ai_bot_total`
/// counter exposed via `/metrics` : the AI-bot counters are shipped
/// from each worker to the supervisor's registry via
/// [`snapshot_per_worker_counters`] / [`apply_worker_generic_counters`]
/// (they are listed in [`PER_WORKER_COUNTERS`]), so `/metrics` is a
/// true cross-process aggregate. The 5-minute buffer here is only an
/// in-process convenience for the top-5 endpoint per Story 8.2 AC #7.
/// Sharded per `route_id` so the bot-match hot path only contends on
/// the shard for the route being recorded, not a single global lock
/// (audit hot-path finding). Each value is that route's time-ordered
/// sliding window.
static AI_BOT_STATS_BUFFER: Lazy<
    dashmap::DashMap<String, std::collections::VecDeque<AiBotStatEvent>>,
> = Lazy::new(dashmap::DashMap::new);

/// Push one AI-bot evaluation into the ring buffer and prune the
/// route's queue (drop entries older than the window, then enforce
/// the per-route cap).
fn push_ai_bot_stat(route_id: &str, crawler: &str, action: &str) {
    let now = std::time::Instant::now();
    let mut buf = AI_BOT_STATS_BUFFER.entry(route_id.to_string()).or_default();
    buf.push_back(AiBotStatEvent {
        at: now,
        crawler: crawler.to_string(),
        action: action.to_string(),
    });
    prune_ai_bot_buffer(buf.value_mut(), now);
    while buf.len() > AI_BOT_STATS_MAX_PER_ROUTE {
        buf.pop_front();
    }
}

/// Drop ring-buffer entries older than [`AI_BOT_STATS_WINDOW`].
/// Entries are appended in time order so a front-to-back scan stops
/// at the first in-window entry.
fn prune_ai_bot_buffer(
    buf: &mut std::collections::VecDeque<AiBotStatEvent>,
    now: std::time::Instant,
) {
    while let Some(front) = buf.front() {
        if now.duration_since(front.at) > AI_BOT_STATS_WINDOW {
            buf.pop_front();
        } else {
            break;
        }
    }
}

/// Return the `(crawler, action)` pairs recorded for `route_id`
/// within the last 5 minutes, pruning expired entries on the way.
/// Returns an empty vec when the route has no in-window events
/// (including the workers-mode case described on
/// [`AI_BOT_STATS_BUFFER`]).
pub fn ai_bot_window_events(route_id: &str) -> Vec<(String, String)> {
    let now = std::time::Instant::now();
    let Some(mut buf) = AI_BOT_STATS_BUFFER.get_mut(route_id) else {
        return Vec::new();
    };
    prune_ai_bot_buffer(buf.value_mut(), now);
    buf.iter()
        .map(|e| (e.crawler.clone(), e.action.clone()))
        .collect()
}

/// Test-only helper that clears the AI-bot stats ring buffer so a
/// fresh test starts from an empty window.
#[cfg(test)]
pub fn reset_ai_bot_stats_for_test() {
    AI_BOT_STATS_BUFFER.clear();
}

/// Increment the `lorica_ai_bot_rdns_unavailable_total` counter.
/// Called when `bot_rdns::handle()` returns `None` on a request
/// that would otherwise have walked the Rdns verification path.
pub fn record_ai_bot_rdns_unavailable() {
    AI_BOT_RDNS_UNAVAILABLE_TOTAL.inc();
}

/// Increment the `lorica_ai_bot_skipped_custom_total{reason}`
/// counter. Called inside the merged-registry rebuild whenever a
/// custom-crawler row's pattern fails to compile or its
/// `verification_data` blob fails to parse - the row is dropped
/// and the counter ticks ; valid rows + the entire built-in
/// registry stay operational.
pub fn record_ai_bot_skipped_custom(reason: &str) {
    AI_BOT_SKIPPED_CUSTOM_TOTAL
        .with_label_values(&[reason])
        .inc();
}

/// EWMA latency score per backend (microseconds). Labels: backend_address.
static EWMA_SCORE: Lazy<GaugeVec> = Lazy::new(|| {
    lorica_metrics::register_gauge_vec(
        "ewma_score_us",
        "Peak EWMA latency score per backend in microseconds",
        &["backend_address"],
    )
});

/// Update EWMA score metric for a backend.
pub fn set_ewma_score(address: &str, score_us: f64) {
    EWMA_SCORE.with_label_values(&[address]).set(score_us);
}

/// System CPU usage gauge (0-100).
static SYSTEM_CPU_PERCENT: Lazy<Gauge> = Lazy::new(|| {
    lorica_metrics::register_gauge("system_cpu_percent", "System CPU usage percentage")
});

/// System memory usage gauge (bytes).
static SYSTEM_MEMORY_USED_BYTES: Lazy<IntGauge> = Lazy::new(|| {
    lorica_metrics::register_int_gauge("system_memory_used_bytes", "System memory used in bytes")
});

/// Record an HTTP request in the metrics.
///
/// Uses `itoa::Buffer` instead of `status_code.to_string()` so the
/// per-request hot path doesn't allocate a 3-char `String` for a
/// label that's always `100..=599`. Mirrors the existing itoa usage
/// in `proxy_wiring.rs` for header rule indices (audit M-15).
pub fn record_request(route_id: &str, status_code: u16, latency_seconds: f64) {
    let mut status_buf = itoa::Buffer::new();
    let status_str = status_buf.format(status_code);
    HTTP_REQUESTS_TOTAL
        .with_label_values(&[route_id, status_str])
        .inc();
    HTTP_REQUEST_DURATION_SECONDS
        .with_label_values(&[route_id])
        .observe(latency_seconds);
}

/// One route's request latency histogram, cumulative since the process
/// that observed it started.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RouteLatency {
    /// The route the requests matched, as [`record_request`] labels it.
    pub route_id: String,
    /// The count of requests at or under each bound of
    /// [`HTTP_REQUEST_DURATION_BUCKETS_S`], in its order.
    pub cumulative_counts: Vec<u64>,
    /// The sum of every observed latency, in seconds.
    pub sum_seconds: f64,
    /// Every observed request, the `+Inf` bucket.
    pub count: u64,
}

/// This process's request latency histogram, one entry per route.
///
/// Under `--workers` the requests are observed in the workers, whose
/// registries the supervisor does not scrape: each worker ships this in
/// its metrics report, and the supervisor's `/metrics` renders the sum
/// ([`crate::workers::AggregatedMetrics::merged_request_latency`]).
pub fn snapshot_request_latency() -> Vec<RouteLatency> {
    use lorica_metrics::prometheus::core::Collector;
    HTTP_REQUEST_DURATION_SECONDS
        .collect()
        .iter()
        .flat_map(|family| family.get_metric())
        .filter_map(|metric| {
            let route_id: String = metric
                .get_label()
                .iter()
                .find(|pair| pair.name() == ROUTE_ID_LABEL)?
                .value()
                .to_string();
            let histogram = metric.get_histogram();
            Some(RouteLatency {
                route_id,
                cumulative_counts: histogram
                    .get_bucket()
                    .iter()
                    .map(|bucket| bucket.cumulative_count())
                    .collect(),
                sum_seconds: histogram.get_sample_sum(),
                count: histogram.get_sample_count(),
            })
        })
        .collect()
}

/// The `route_id` label of a request no route matched. It is no route's
/// id, so no configuration serves it, and [`retain_route_series`] keeps
/// it whatever it is told.
pub const UNMATCHED_ROUTE_LABEL: &str = "_unknown";

/// Forget the request counter and latency series of every route
/// `serves` answers false for, [`UNMATCHED_ROUTE_LABEL`] apart.
///
/// A label set outlives its route otherwise. A worker ships its latency
/// histogram in each metrics report, a frame of capped size, so a long
/// run of routes created and deleted would grow the report until the
/// worker could no longer send it.
pub fn retain_route_series(serves: impl Fn(&str) -> bool) {
    let keeps = |route: &str| route == UNMATCHED_ROUTE_LABEL || serves(route);
    forget_route_series(&*HTTP_REQUESTS_TOTAL, &keeps);
    forget_route_series(&*HTTP_REQUEST_DURATION_SECONDS, &keeps);
}

fn forget_route_series<T: lorica_metrics::prometheus::core::MetricVecBuilder>(
    family: &lorica_metrics::prometheus::core::MetricVec<T>,
    keeps: &dyn Fn(&str) -> bool,
) {
    use lorica_metrics::prometheus::core::Collector;
    for collected in family.collect() {
        for metric in collected.get_metric() {
            let labels = metric.get_label();
            let departed = labels
                .iter()
                .any(|pair| pair.name() == ROUTE_ID_LABEL && !keeps(pair.value()));
            if departed {
                let label_set: std::collections::HashMap<&str, &str> = labels
                    .iter()
                    .map(|pair| (pair.name(), pair.value()))
                    .collect();
                let _ = family.remove(&label_set);
            }
        }
    }
}

/// Put the workers' merged request latency in `families` in place of
/// this process's own family, named and described as the registered
/// histogram is. It replaces rather than joins: one family may not be
/// exposed twice. No family at all when no worker observed a request.
fn replace_request_latency_family(
    families: &mut Vec<lorica_metrics::prometheus::proto::MetricFamily>,
    merged: &std::collections::BTreeMap<String, RouteLatency>,
) {
    use lorica_metrics::prometheus::core::Collector;
    use lorica_metrics::prometheus::proto;

    let Some(desc) = HTTP_REQUEST_DURATION_SECONDS.desc().into_iter().next() else {
        return;
    };
    families.retain(|family| family.name() != desc.fq_name);
    if merged.is_empty() {
        return;
    }
    let metrics: Vec<proto::Metric> = merged
        .values()
        .map(|latency| {
            let mut route = proto::LabelPair::default();
            route.set_name(ROUTE_ID_LABEL.to_string());
            route.set_value(latency.route_id.clone());
            let mut histogram = proto::Histogram::default();
            histogram.set_sample_count(latency.count);
            histogram.set_sample_sum(latency.sum_seconds);
            histogram.set_bucket(
                HTTP_REQUEST_DURATION_BUCKETS_S
                    .iter()
                    .zip(&latency.cumulative_counts)
                    .map(|(bound, count)| {
                        let mut bucket = proto::Bucket::default();
                        bucket.set_upper_bound(*bound);
                        bucket.set_cumulative_count(*count);
                        bucket
                    })
                    .collect(),
            );
            let mut metric = proto::Metric::from_label(vec![route]);
            metric.set_histogram(histogram);
            metric
        })
        .collect();
    let mut family = proto::MetricFamily::default();
    family.set_name(desc.fq_name.clone());
    family.set_help(desc.help.clone());
    family.set_field_type(proto::MetricType::HISTOGRAM);
    family.set_metric(metrics);
    families.push(family);
}

/// Update the active connections gauge.
pub fn set_active_connections(count: i64) {
    ACTIVE_CONNECTIONS.set(count);
}

/// Update backend health metric.
pub fn set_backend_health(backend_id: &str, address: &str, health: f64) {
    BACKEND_HEALTH
        .with_label_values(&[backend_id, address])
        .set(health);
}

/// Count one failed active health probe of `backend_id`, `reason`
/// being a word of the health loop's closed failure set.
pub fn inc_backend_health_probe_failure(backend_id: &str, reason: &str) {
    BACKEND_HEALTH_PROBE_FAILURES_TOTAL
        .with_label_values(&[backend_id, reason])
        .inc();
}

/// Read back this process's `lorica_backend_health_probe_failures_total`
/// for one backend and reason.
pub fn backend_health_probe_failures_value(backend_id: &str, reason: &str) -> u64 {
    BACKEND_HEALTH_PROBE_FAILURES_TOTAL
        .with_label_values(&[backend_id, reason])
        .get()
}

/// Update certificate expiry metric.
pub fn set_cert_expiry_days(domain: &str, days: f64) {
    CERT_EXPIRY_DAYS.with_label_values(&[domain]).set(days);
}

/// Record a WAF event.
pub fn record_waf_event(category: &str, action: &str) {
    WAF_EVENTS_TOTAL
        .with_label_values(&[category, action])
        .inc();
}

/// Update system resource metrics.
pub fn set_system_metrics(cpu_percent: f64, memory_used_bytes: i64) {
    SYSTEM_CPU_PERCENT.set(cpu_percent);
    SYSTEM_MEMORY_USED_BYTES.set(memory_used_bytes);
}

// ---- v1.3.0 feature counters ---------------------------------------------
//
// All four counters share a small design rule: label cardinality must
// stay bounded so a Prometheus scrape doesn't explode under hostile
// or accidental traffic. Route ids are stable, operator-controlled
// strings. No user-input-derived label is added.

/// Cache predictor bypass counter. Increments each time the predictor
/// short-circuits the cache state machine because a prior origin
/// response marked the key as uncacheable.
/// Labels: `route_id` (bounded by the number of configured routes).
static CACHE_PREDICTOR_BYPASS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "cache_predictor_bypass_total",
        "Times the cache predictor short-circuited a request as uncacheable",
        &["route_id"],
    )
});

/// Record a cache-predictor bypass for a route.
pub fn inc_cache_predictor_bypass(route_id: &str) {
    CACHE_PREDICTOR_BYPASS_TOTAL
        .with_label_values(&[route_id])
        .inc();
}

/// Bytes held by the bodies of the response cache. A share each process
/// has of its own, so the node's value is the sum.
static CACHE_BODY_BYTES: Lazy<lorica_metrics::AggregatedGauge> = Lazy::new(|| {
    lorica_metrics::AggregatedGauge::register(
        "cache_body_bytes",
        "Bytes held by the bodies of the response cache, those being written or read included",
        &[],
        lorica_metrics::GaugeAggregation::Sum,
    )
});

/// Responses served and not stored because the cached bodies held all
/// the memory they may. Label-less: which response meets the limit says
/// nothing about what filled it.
static CACHE_STORAGE_FULL_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "cache_storage_full_total",
        "Responses not stored because the cached bodies held all the memory they may",
    )
});

/// What the response cache of a process says of its memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheStorageUse {
    /// Bytes its bodies hold now.
    pub body_bytes: usize,
    /// Responses it refused for lack of room since the process started.
    pub refusals: u64,
}

/// Reads the [`CacheStorageUse`] of this process.
pub type CacheStorageProbe = Box<dyn Fn() -> CacheStorageUse + Send + Sync>;

static CACHE_STORAGE_PROBE: std::sync::OnceLock<CacheStorageProbe> = std::sync::OnceLock::new();

/// Register how this process reads the memory of its response cache. A
/// process that serves no request has none. A second call keeps the
/// first.
pub fn register_cache_storage_probe(probe: CacheStorageProbe) {
    let _ = CACHE_STORAGE_PROBE.set(probe);
}

/// Bring the cache metrics of this process up to date, for a scrape or
/// for a worker's report.
fn refresh_cache_storage() {
    if let Some(probe) = CACHE_STORAGE_PROBE.get() {
        record_cache_storage(probe());
    }
}

fn record_cache_storage(now: CacheStorageUse) {
    CACHE_BODY_BYTES.set_local(&[], i64::try_from(now.body_bytes).unwrap_or(i64::MAX));
    // One at a time: two that read the same count would add it twice.
    static RECORDED: parking_lot::Mutex<u64> = parking_lot::Mutex::new(0);
    let mut recorded = RECORDED.lock();
    CACHE_STORAGE_FULL_TOTAL.inc_by(now.refusals.saturating_sub(*recorded));
    *recorded = now.refusals.max(*recorded);
}

/// Header-routing rule match counter. Increments each time a header
/// rule selected a backend override. A separate label "fallthrough"
/// is recorded when no rule matched, so operators can compare
/// matched vs. default traffic without a second metric.
/// Labels: `route_id`, `rule_index` (or `"default"` for fallthrough).
static HEADER_RULE_MATCH_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "header_rule_match_total",
        "Header-based routing rule matches (rule_index=\"default\" when no rule matched)",
        &["route_id", "rule_index"],
    )
});

/// Record a header-routing rule match. Pass `"default"` as rule_index
/// when no rule matched.
pub fn inc_header_rule_match(route_id: &str, rule_index: &str) {
    HEADER_RULE_MATCH_TOTAL
        .with_label_values(&[route_id, rule_index])
        .inc();
}

/// Canary traffic-split selection counter. `split_name` is the name
/// the operator gave the split (or `""` for unnamed; `"default"` for
/// the "didn't hit any split" bucket).
/// Labels: `route_id`, `split_name`.
static CANARY_SPLIT_SELECTED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "canary_split_selected_total",
        "Canary traffic split selections (split_name=\"default\" when no split matched)",
        &["route_id", "split_name"],
    )
});

/// Record a canary-split selection. Pass `"default"` as split_name
/// when no split matched.
pub fn inc_canary_split_selected(route_id: &str, split_name: &str) {
    CANARY_SPLIT_SELECTED_TOTAL
        .with_label_values(&[route_id, split_name])
        .inc();
}

/// Request-mirroring outcome counter. Three outcomes:
/// - `"spawned"`: mirror sub-request was launched
/// - `"dropped_saturated"`: dropped because the 256-slot semaphore
///   was exhausted (shadow fleet overloaded)
/// - `"dropped_oversize_body"`: dropped because request body
///   exceeded `max_body_bytes`
///
/// Labels: `route_id`, `outcome`.
static MIRROR_OUTCOME_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "mirror_outcome_total",
        "Request-mirroring sub-request outcomes per route",
        &["route_id", "outcome"],
    )
});

/// Record a mirror outcome.
pub fn inc_mirror_outcome(route_id: &str, outcome: &str) {
    MIRROR_OUTCOME_TOTAL
        .with_label_values(&[route_id, outcome])
        .inc();
}

/// Forward-auth verdict-cache hit/miss counter. `"hit"` means we
/// served a cached Allow verdict without calling the auth service;
/// `"miss"` means we made the sub-request. Labels: `route_id`,
/// `outcome` ("hit" | "miss").
static FORWARD_AUTH_CACHE_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "forward_auth_cache_total",
        "Forward-auth verdict cache lookups (outcome=hit|miss)",
        &["route_id", "outcome"],
    )
});

/// Record a forward-auth verdict cache lookup outcome.
pub fn inc_forward_auth_cache(route_id: &str, outcome: &str) {
    FORWARD_AUTH_CACHE_TOTAL
        .with_label_values(&[route_id, outcome])
        .inc();
}

/// Counter: GeoIP-filter rejections per route. Labels:
/// - `route_id`: bounded by number of configured routes.
/// - `country`: ISO 3166-1 alpha-2 (bounded ~240).
/// - `mode`: "allowlist" | "denylist".
///
/// Cardinality bound: routes * countries * 2, well within Prometheus
/// comfort envelope on any sensible deployment. A route with no
/// GeoIP config never increments this counter.
static GEOIP_BLOCK_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "geoip_block_total",
        "GeoIP-filter blocks (country=ISO3166 alpha-2, mode=allowlist|denylist)",
        &["route_id", "country", "mode"],
    )
});

/// Record a GeoIP filter rejection. Called from the proxy request
/// filter when a country mismatches the per-route
/// `Allowlist` / `Denylist` rule and Lorica returns 403.
pub fn inc_geoip_block(route_id: &str, country: &str, mode: &str) {
    GEOIP_BLOCK_TOTAL
        .with_label_values(&[route_id, country, mode])
        .inc();
}

/// Counter: bot-protection challenge outcomes per route (v1.4.0
/// Epic 3 story 3.7). Labels:
/// - `route_id`: bounded by the number of configured routes.
/// - `mode`: `"cookie"` / `"javascript"` / `"captcha"` (the mode
///   the route was configured with at the time of the event).
/// - `outcome`: `"shown"` (challenge page served), `"passed"`
///   (verdict cookie verified OR solve succeeded), `"failed"`
///   (wrong PoW / captcha answer, or cookie scope mismatch), or
///   `"bypassed"` (one of the five bypass categories matched;
///   detail carried on the OTel span, not the metric).
///
/// Cardinality bound: routes × 3 modes × 4 outcomes, well inside
/// Prometheus comfort on any plausible deployment. Routes without
/// `bot_protection` configured never touch this counter.
static BOT_CHALLENGE_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "bot_challenge_total",
        "Bot-protection challenge outcomes (outcome=shown|passed|failed|bypassed)",
        &["route_id", "mode", "outcome"],
    )
});

/// Record one bot-protection challenge outcome. Called from the
/// proxy request filter on every bot-protection decision that
/// reaches a terminal state: pass, challenge render, or verify
/// result.
pub fn inc_bot_challenge(route_id: &str, mode: &str, outcome: &str) {
    BOT_CHALLENGE_TOTAL
        .with_label_values(&[route_id, mode, outcome])
        .inc();
}

/// Counter: bot-protection challenges solved, per route and mode: a
/// proof-of-work or captcha answer that verified, or a cookie-mode page
/// that issued its verdict. `outcome="passed"` of
/// `lorica_bot_challenge_total` cannot say this: it also counts every
/// later request a valid verdict cookie lets through. Same label bounds
/// as that counter.
static BOT_CHALLENGE_SOLVED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "bot_challenge_solved_total",
        "Bot-protection challenges solved (an answer verified, or a cookie-mode verdict issued)",
        &["route_id", "mode"],
    )
});

/// Count one solved bot-protection challenge. Called once a verdict
/// cookie has been signed for a challenge, by the solve handler and by
/// the cookie-mode page: an answer that verified but met no installed
/// secret, and so was answered 503 without a cookie, is not counted.
pub fn inc_bot_challenge_solved(route_id: &str, mode: &str) {
    BOT_CHALLENGE_SOLVED_TOTAL
        .with_label_values(&[route_id, mode])
        .inc();
}

/// The sum of `counter`'s series in this process, over every series
/// whose `label` is `value`, or over all of them.
fn counter_vec_sum(counter: &IntCounterVec, matching: Option<(&str, &str)>) -> u64 {
    use lorica_metrics::prometheus::core::Collector;
    counter
        .collect()
        .iter()
        .flat_map(|family| family.get_metric())
        .filter(|metric| {
            matching.is_none_or(|(label, value)| {
                metric
                    .get_label()
                    .iter()
                    .any(|pair| pair.name() == label && pair.value() == value)
            })
        })
        .map(|metric| metric.get_counter().value() as u64)
        .sum()
}

/// This process's `lorica_bot_challenge_total` over every route and
/// mode, for one `outcome`. Under `--workers` the supervisor's counter
/// carries every worker's, through [`apply_worker_generic_counters`].
pub fn bot_challenge_total(outcome: &str) -> u64 {
    counter_vec_sum(&BOT_CHALLENGE_TOTAL, Some(("outcome", outcome)))
}

/// This process's `lorica_bot_challenge_solved_total` over every route
/// and mode; aggregated like [`bot_challenge_total`].
pub fn bot_challenge_solved_total() -> u64 {
    counter_vec_sum(&BOT_CHALLENGE_SOLVED_TOTAL, None)
}

/// This process's `lorica_ai_bot_total` over every crawler and route,
/// for one `action`; aggregated like [`bot_challenge_total`].
pub fn ai_bot_total(action: &str) -> u64 {
    counter_vec_sum(&AI_BOT_TOTAL, Some(("action", action)))
}

/// This process's `lorica_geoip_block_total` over every route, country
/// and mode; aggregated like [`bot_challenge_total`].
pub fn geoip_block_total() -> u64 {
    counter_vec_sum(&GEOIP_BLOCK_TOTAL, None)
}

// ---------------------------------------------------------------------------
// Cross-worker counter aggregation (v1.4.0 follow-up).
//
// In worker mode, each of the `IntCounterVec` statics above lives
// in the worker process that incremented it. The supervisor's
// `/metrics` handler scrapes the supervisor's own registry - which
// does NOT see worker-side increments for these counters because
// the existing `MetricsReport` wire format only carries the typed
// fields (cache_hits, active_connections, per-route request counts,
// WAF counts).
//
// The helpers below let a worker serialise a snapshot of the
// per-worker counters into `Vec<GenericCounterEntry>` (cheap: iter
// the `IntCounterVec::get_metric_with_label_values`-style family
// readback via `prometheus::core::Collector::collect()`), and let
// the supervisor apply that snapshot to its OWN registry - keyed
// per-worker so successive scrapes replace instead of double-count.
//
// The supervisor's apply path does not just `inc_by` - that would
// double-count on the second scrape. Instead it tracks per-worker
// snapshots (worker_id -> metric_name -> label_tuple -> value) and
// on every apply it computes the delta to reach the new value; if
// a worker resets or drops out, the delta goes negative and the
// counter stays where it is (prometheus counters cannot decrement).
// ---------------------------------------------------------------------------

/// Names of the per-worker counter vecs whose deltas ship on the
/// wire. Kept as a const array so worker snapshot and supervisor
/// apply look at the same list - a counter added here without
/// being added to both snapshot + apply logic will simply not
/// aggregate.
pub const PER_WORKER_COUNTERS: &[&str] = &[
    "lorica_cache_predictor_bypass_total",
    "lorica_header_rule_match_total",
    "lorica_canary_split_selected_total",
    "lorica_mirror_outcome_total",
    "lorica_forward_auth_cache_total",
    "lorica_geoip_block_total",
    "lorica_bot_challenge_total",
    "lorica_bot_challenge_solved_total",
    // AI-bot counters (Story 8.2). In worker mode check_ai_bot /
    // rebuild run in the workers, so without shipping these the
    // supervisor's /metrics never sees worker-side AI-bot activity -
    // which the stats doc claims is the cross-process source of truth.
    "lorica_ai_bot_total",
    "lorica_ai_bot_skipped_custom_total",
    "lorica_ai_bot_rdns_unavailable_total",
    // Per-IP connection-cap refusals (Story 8.9 AC #5) happen inside
    // the worker accept loops; without aggregation the supervisor's
    // /metrics would always read 0 in multi-worker mode.
    "lorica_per_ip_connection_refused_total",
    // PROXY protocol header reads (Story 12.8) happen in the connection
    // tasks of the worker listeners, like the per-IP refusals above.
    "lorica_proxy_protocol_accepted_total",
    "lorica_proxy_protocol_refused_total",
    // Cert-resolver reload + OCSP background-refresh outcomes (Story
    // 8.5) fire inside the workers (the resolver lives there); without
    // aggregation the supervisor's /metrics never sees them.
    "lorica_cert_resolver_reload_total",
    "lorica_ocsp_refresh_total",
    // Log-export sink counters (Story 9.8). Access-log and WAF events
    // publish from the worker processes, so without aggregation the
    // supervisor's /metrics would read ~0 for drops/sends in the
    // default packaged deployment (--workers auto) - exactly the
    // blind spot AC #4's drop counter exists to close.
    "lorica_log_sink_dropped_total",
    "lorica_log_sink_sent_total",
    "lorica_log_sink_truncated_total",
    // Capture decisions (Story 10.1 AC #9). The budget is consulted in
    // `logging`, which runs in the workers, so without aggregation the
    // supervisor's /metrics would read 0 for every rule in the default
    // packaged deployment - a feature that works and looks like it does
    // not.
    "lorica_captures_total",
    // WAF body-inspection decisions (Story 10.6 AC #8). Every one of
    // the five outcomes is produced inside `request_filter` /
    // `request_body_filter`, which run in the workers, so without
    // aggregation the supervisor's /metrics would read 0 - including
    // for `skipped_budget`, the fail-open series an operator is
    // supposed to alarm on.
    "lorica_waf_body_scans_total",
    // The shared auto-ban table is written only by the workers, and a
    // refused violation is a fail-open an operator should see.
    "lorica_waf_auto_ban_uncounted_total",
    // Same for the shared rate-limit violation counts.
    "lorica_rate_limit_auto_ban_uncounted_total",
    // Each worker holds a cache of its own.
    "lorica_cache_storage_full_total",
    // The automation plane's counters (`lorica_automation_*`, Story
    // 10.3 / 10.4) are absent on purpose, not forgotten: the listener,
    // the environment handlers and the reaper all run on the supervisor
    // (or the single process), never in a worker, so the supervisor's
    // own registry is the only one that ever increments them and there
    // is nothing to ship.
];

/// Re-export of the worker -> supervisor wire tuple. The lorica
/// binary translates between this tuple and the
/// `lorica_command::GenericCounterEntry` wire type, keeping this
/// crate free of the lorica-command dep. The definition and the
/// alphabetical-label-order rationale live in `lorica-metrics`.
pub use lorica_metrics::GenericCounterTuple;

/// Resolve a per-worker counter name to its registered label order
/// and the live supervisor-side counter handle. MUST stay in sync
/// with the `&[...]` label slice passed to each counter's
/// `IntCounterVec::new` constructor above and with
/// [`PER_WORKER_COUNTERS`]. `lorica-metrics` owns the snapshot/apply
/// mechanics; this crate owns the data-plane counter bindings.
fn resolve_per_worker_counter(
    metric: &str,
) -> Option<(&'static [&'static str], lorica_metrics::CounterTarget)> {
    use lorica_metrics::CounterTarget;
    match metric {
        "lorica_cache_predictor_bypass_total" => Some((
            &["route_id"],
            CounterTarget::Vec(&CACHE_PREDICTOR_BYPASS_TOTAL),
        )),
        "lorica_header_rule_match_total" => Some((
            &["route_id", "rule_index"],
            CounterTarget::Vec(&HEADER_RULE_MATCH_TOTAL),
        )),
        "lorica_canary_split_selected_total" => Some((
            &["route_id", "split_name"],
            CounterTarget::Vec(&CANARY_SPLIT_SELECTED_TOTAL),
        )),
        "lorica_mirror_outcome_total" => Some((
            &["route_id", "outcome"],
            CounterTarget::Vec(&MIRROR_OUTCOME_TOTAL),
        )),
        "lorica_forward_auth_cache_total" => Some((
            &["route_id", "outcome"],
            CounterTarget::Vec(&FORWARD_AUTH_CACHE_TOTAL),
        )),
        "lorica_geoip_block_total" => Some((
            &["route_id", "country", "mode"],
            CounterTarget::Vec(&GEOIP_BLOCK_TOTAL),
        )),
        "lorica_bot_challenge_total" => Some((
            &["route_id", "mode", "outcome"],
            CounterTarget::Vec(&BOT_CHALLENGE_TOTAL),
        )),
        "lorica_bot_challenge_solved_total" => Some((
            &["route_id", "mode"],
            CounterTarget::Vec(&BOT_CHALLENGE_SOLVED_TOTAL),
        )),
        "lorica_ai_bot_total" => Some((
            &["crawler", "route_id", "action"],
            CounterTarget::Vec(&AI_BOT_TOTAL),
        )),
        "lorica_ai_bot_skipped_custom_total" => Some((
            &["reason"],
            CounterTarget::Vec(&AI_BOT_SKIPPED_CUSTOM_TOTAL),
        )),
        // Label-less scalar : empty registered-order list.
        "lorica_ai_bot_rdns_unavailable_total" => {
            Some((&[], CounterTarget::Scalar(&AI_BOT_RDNS_UNAVAILABLE_TOTAL)))
        }
        "lorica_per_ip_connection_refused_total" => {
            Some((&[], CounterTarget::Scalar(&PER_IP_CONNECTION_REFUSED_TOTAL)))
        }
        "lorica_proxy_protocol_accepted_total" => Some((
            &["listener", "kind"],
            CounterTarget::Vec(&PROXY_PROTOCOL_ACCEPTED_TOTAL),
        )),
        "lorica_proxy_protocol_refused_total" => Some((
            &["listener", "reason"],
            CounterTarget::Vec(&PROXY_PROTOCOL_REFUSED_TOTAL),
        )),
        "lorica_cert_resolver_reload_total" => {
            Some((&["result"], CounterTarget::Vec(&CERT_RESOLVER_RELOAD_TOTAL)))
        }
        "lorica_ocsp_refresh_total" => Some((&["result"], CounterTarget::Vec(&OCSP_REFRESH_TOTAL))),
        "lorica_log_sink_dropped_total" => Some((
            &["sink", "kind"],
            CounterTarget::Vec(&LOG_SINK_DROPPED_TOTAL),
        )),
        "lorica_log_sink_sent_total" => {
            Some((&["sink", "kind"], CounterTarget::Vec(&LOG_SINK_SENT_TOTAL)))
        }
        "lorica_log_sink_truncated_total" => {
            Some((&["sink"], CounterTarget::Vec(&LOG_SINK_TRUNCATED_TOTAL)))
        }
        "lorica_captures_total" => {
            Some((&["rule_id", "outcome"], CounterTarget::Vec(&CAPTURES_TOTAL)))
        }
        "lorica_waf_body_scans_total" => {
            Some((&["outcome"], CounterTarget::Vec(&WAF_BODY_SCANS_TOTAL)))
        }
        "lorica_waf_auto_ban_uncounted_total" => {
            Some((&[], CounterTarget::Scalar(&WAF_AUTO_BAN_UNCOUNTED_TOTAL)))
        }
        "lorica_rate_limit_auto_ban_uncounted_total" => Some((
            &[],
            CounterTarget::Scalar(&RATE_LIMIT_AUTO_BAN_UNCOUNTED_TOTAL),
        )),
        "lorica_cache_storage_full_total" => {
            Some((&[], CounterTarget::Scalar(&CACHE_STORAGE_FULL_TOTAL)))
        }
        _ => None,
    }
}

/// Snapshot every per-worker counter into the wire form. Called on
/// every metrics-report tick by the worker. Returns an empty vec when
/// no counter has ever incremented on this worker. Delegates to
/// [`lorica_metrics::snapshot_per_worker_counters`] with this crate's
/// [`PER_WORKER_COUNTERS`] name list.
pub fn snapshot_per_worker_counters() -> Vec<GenericCounterTuple> {
    refresh_cache_storage();
    lorica_metrics::snapshot_per_worker_counters(PER_WORKER_COUNTERS)
}

/// Apply a worker's generic-counter snapshot to the supervisor's own
/// metrics registry. Called from the supervisor's `MetricsReport`
/// ingress. Delegates delta tracking and label reordering to
/// [`lorica_metrics::apply_worker_generic_counters`], supplying
/// [`resolve_per_worker_counter`] so the generic machinery can reach
/// this crate's counter statics. Counters receive a POSITIVE delta
/// only: a dropped worker's state stays at the last scrape until
/// another report arrives or a `forget` call removes it.
///
/// The worker's [`snapshot_log_store_up`] entry is recorded here as the
/// gauge it is; [`resolve_per_worker_counter`] knows no such counter, so
/// the delta machinery skips it.
///
/// The [`PER_WORKER_GAUGES`] entries are recorded as gauges, each by its
/// own aggregation; the counter resolver knows none of their names.
pub fn apply_worker_generic_counters(worker_id: u32, entries: &[GenericCounterTuple]) {
    if let Some((_, _, value)) = entries
        .iter()
        .rev()
        .find(|(name, _, _)| name == LOG_STORE_UP_NAME)
    {
        record_worker_log_store_up(worker_id, *value > 0);
    }
    for gauge in PER_WORKER_GAUGES {
        gauge.apply_worker(worker_id, entries);
    }
    let refused = lorica_metrics::apply_worker_generic_counters(
        worker_id,
        entries,
        resolve_per_worker_counter,
    );
    if refused > 0 {
        tracing::warn!(
            worker_id,
            refused,
            cap = lorica_metrics::MAX_LABEL_SETS,
            "worker counters not aggregated: too many distinct label sets for one metric"
        );
    }
}

/// Drop a worker's snapshot on the supervisor side. Called when the
/// supervisor detects a dead worker (RPC channel gone, crash
/// signalled). Without this, the supervisor would keep the last-known
/// counter values forever, skewing the aggregate.
///
/// The worker's log-store series goes with it, since a dead process
/// holds no store. Its last reported state does not: it stands until
/// the replacement, which takes the same id, sends its first report.
/// Forgetting it would read as "every worker is fine" for the length of
/// a respawn, and the log-store alerts would announce a recovery that
/// never happened, then the outage again.
///
/// Each [`PER_WORKER_GAUGES`] entry forgets the worker by its own
/// aggregation ([`lorica_metrics::GaugeAggregation::outlives_its_worker`]),
/// and the stream collector folds the worker's stream counters into its
/// retired totals, so they stay monotone across the respawn.
pub fn forget_worker_generic_counters(worker_id: u32) {
    lorica_metrics::forget_worker_generic_counters(worker_id);
    if WORKER_LOG_STORE_UP.lock().contains_key(&worker_id) {
        let _ = LOG_STORE_UP.remove_label_values(&["worker", &worker_id.to_string()]);
    }
    for gauge in PER_WORKER_GAUGES {
        gauge.forget_worker(worker_id);
    }
    crate::stream_metrics::stream_metrics().forget_worker(worker_id);
}

/// The gauges whose per-process values reach the supervisor and are
/// aggregated there (Story 12.9 D-f). Each carries its own
/// [`lorica_metrics::GaugeAggregation`], so a name cannot be listed with
/// the wrong one. A worker ships them through
/// [`snapshot_per_worker_gauges`], beside the counters; a gauge name never
/// belongs in [`PER_WORKER_COUNTERS`], whose delta machinery would read
/// its drops as restarts.
///
/// `lorica_log_store_up` is not one of them: it keeps one series per
/// process (see [`set_log_store_up`]).
pub static PER_WORKER_GAUGES: &[&Lazy<lorica_metrics::AggregatedGauge>] =
    &[&LOG_SINK_UP, &CACHE_BODY_BYTES];

/// This process's [`PER_WORKER_GAUGES`] values, for its metrics report.
/// Unlike the counters' snapshot it carries zeros: for a state, 0 is the
/// news.
pub fn snapshot_per_worker_gauges() -> Vec<GenericCounterTuple> {
    refresh_cache_storage();
    PER_WORKER_GAUGES
        .iter()
        .flat_map(|gauge| gauge.snapshot_local())
        .collect()
}

/// Gauge: whether a log-export sink is up (Story 12.9 AC #6), 1 up, 0
/// down, labelled `sink`. One series per configured sink, aggregated
/// across processes with [`lorica_metrics::GaugeAggregation::Min`]: each
/// worker ships its own share of the rows and the supervisor the audit
/// rows, so one process with a dead sink loses that process's share, and
/// the node reads 0. Which process it is shows in its own warn line and
/// in `lorica_log_sink_dropped_total`. A sink no process configures has
/// no series.
static LOG_SINK_UP: Lazy<lorica_metrics::AggregatedGauge> = Lazy::new(|| {
    lorica_metrics::AggregatedGauge::register(
        "log_sink_up",
        "Whether a log-export sink is up on every process that ships through it (1 up, 0 down)",
        &["sink"],
        lorica_metrics::GaugeAggregation::Min,
    )
});

/// Publish this process's state of the log-export `sink` (the label the
/// sink counters use). A process calls it for every sink its
/// configuration sets up, whatever the kind toggles, and reports 0, never
/// nothing, for one whose consumer failed for good: a lane that
/// disappears must not read as "not configured".
pub fn set_log_sink_up(sink: &str, up: bool) {
    LOG_SINK_UP.set_local(&[sink], i64::from(up));
}

/// This process no longer configures `sink`: its value leaves the
/// aggregate.
pub fn clear_log_sink_up(sink: &str) {
    LOG_SINK_UP.clear_local(&[sink]);
}

/// Test-only helper that wipes the supervisor's generic-counter
/// snapshot so a fresh test starts from zero.
#[cfg(test)]
pub fn reset_generic_counter_snapshot_for_test() {
    lorica_metrics::reset_generic_counter_snapshot_for_test();
}

/// Why the notifier dropped alert events: the `reason` label of
/// `lorica_notifier_events_dropped_total`, which the metric's help
/// lists from [`VariantArray::VARIANTS`](strum::VariantArray::VARIANTS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::IntoStaticStr, strum::VariantArray)]
#[strum(serialize_all = "snake_case")]
pub enum NotifierDropReason {
    /// The dispatcher fell behind the broadcast channel.
    Lag,
    /// The broadcast channel closed.
    Closed,
    /// Events held for a digest were not sent before the process
    /// exited.
    Exit,
    /// A dispatched event could not be written to the log store.
    PersistFailed,
    /// The notification history retention could not be enforced.
    RetentionFailed,
    /// The blocking persistence task did not complete.
    JoinFailed,
}

impl NotifierDropReason {
    /// The label word.
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Counter: alert events the notifier dropped, labeled by
/// [`NotifierDropReason`]. Bounded cardinality: one series per reason.
static NOTIFIER_EVENTS_DROPPED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    let reasons: Vec<&str> = <NotifierDropReason as strum::VariantArray>::VARIANTS
        .iter()
        .map(|reason| reason.as_str())
        .collect();
    lorica_metrics::register_int_counter_vec(
        "notifier_events_dropped_total",
        &format!(
            "Alert events the notifier dropped (reason={})",
            reasons.join("|")
        ),
        &["reason"],
    )
});

/// Record one or more dropped notification events.
pub fn inc_notifier_events_dropped(reason: NotifierDropReason, count: u64) {
    NOTIFIER_EVENTS_DROPPED_TOTAL
        .with_label_values(&[reason.as_str()])
        .inc_by(count);
}

/// Counter: log writes dropped because the background log writer
/// queue was full (backlog #24). Non-zero values mean the SQLite
/// writer cannot keep up with sustained request volume; the proxy
/// keeps serving and sheds forensics rows instead of latency.
static LOG_WRITE_DROPPED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "log_write_dropped_total",
        "Access-log entries, WAF events and stream log rows dropped on log-writer queue overflow (kind=access|waf|stream)",
        &["kind"],
    )
});

/// Bump the dropped-log-write counter for `kind`, the queue the entry
/// was meant for (the help text of `LOG_WRITE_DROPPED_TOTAL` names them).
pub fn inc_log_write_dropped(kind: &str) {
    LOG_WRITE_DROPPED_TOTAL.with_label_values(&[kind]).inc();
}

/// Name of the log-store gauge as a scrape renders it, and as a worker
/// ships its own value to the supervisor.
const LOG_STORE_UP_NAME: &str = "lorica_log_store_up";

/// Gauge: whether each process holds an open access-log store
/// (`access-log.db`), 1 open, 0 not. Labels: `role`
/// (`single`|`supervisor`|`worker`) and `worker_id` (empty except on
/// `role="worker"`).
///
/// One series per process rather than a min across workers: the access
/// logs and WAF events are written by the workers and the audit trail by
/// the supervisor, so which process lost its store says which trail
/// stopped. `min(lorica_log_store_up) == 0` is the node-level alert.
/// Cardinality is bounded by the worker count.
static LOG_STORE_UP: Lazy<IntGaugeVec> = Lazy::new(|| {
    lorica_metrics::register_int_gauge_vec(
        "log_store_up",
        "Whether the process holds an open access-log store (1 open, 0 not)",
        &["role", "worker_id"],
    )
});

/// This process's own log-store state as last published: 0 never set,
/// 1 down, 2 up. Read back by a worker building its metrics report.
static LOCAL_LOG_STORE_STATE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// The supervisor's view of each worker's log store, from the reports.
static WORKER_LOG_STORE_UP: Lazy<parking_lot::Mutex<std::collections::BTreeMap<u32, bool>>> =
    Lazy::new(|| parking_lot::Mutex::new(std::collections::BTreeMap::new()));

/// Publish whether this process holds an open access-log store. `role`
/// is `single`, `supervisor` or `worker`. In a worker the value only
/// reaches a scrape through [`snapshot_log_store_up`] and the
/// supervisor, since workers serve no `/metrics`.
pub fn set_log_store_up(role: &str, up: bool) {
    LOG_STORE_UP
        .with_label_values(&[role, ""])
        .set(i64::from(up));
    LOCAL_LOG_STORE_STATE.store(if up { 2 } else { 1 }, std::sync::atomic::Ordering::Relaxed);
}

/// This worker's log-store state as one entry of its metrics report,
/// `None` until [`set_log_store_up`] has run.
///
/// The value is a gauge, not a counter, and rides the generic-counter
/// list only because the typed report has no field for it: the
/// supervisor reads it by name in [`apply_worker_generic_counters`], and
/// the counter machinery, like a supervisor that predates the gauge,
/// skips a name it does not know.
pub fn snapshot_log_store_up() -> Option<GenericCounterTuple> {
    match LOCAL_LOG_STORE_STATE.load(std::sync::atomic::Ordering::Relaxed) {
        1 => Some((LOG_STORE_UP_NAME.to_string(), Vec::new(), 0)),
        2 => Some((LOG_STORE_UP_NAME.to_string(), Vec::new(), 1)),
        _ => None,
    }
}

/// Record a worker's reported log-store state on the supervisor.
fn record_worker_log_store_up(worker_id: u32, up: bool) {
    LOG_STORE_UP
        .with_label_values(&["worker", &worker_id.to_string()])
        .set(i64::from(up));
    WORKER_LOG_STORE_UP.lock().insert(worker_id, up);
}

/// Workers whose last report said their log store is not open, in id
/// order. Empty outside supervisor mode.
pub fn workers_without_log_store() -> Vec<u32> {
    WORKER_LOG_STORE_UP
        .lock()
        .iter()
        .filter(|(_, up)| !**up)
        .map(|(id, _)| *id)
        .collect()
}

/// Counter: events dropped by a log-export sink (Story 9.8 AC #4),
/// either on queue overflow or because the collector is unreachable
/// and the message was shed during backoff. Same policy as the log
/// writer: the proxy keeps serving and sheds export rows, never
/// latency.
static LOG_SINK_DROPPED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "log_sink_dropped_total",
        "Events dropped by a log-export sink (sink=syslog|otlp, kind=access|waf|audit|capture)",
        &["sink", "kind"],
    )
});

/// Bump the dropped-sink-event counter for `sink` (`"syslog"` /
/// `"otlp"`) and `kind` (`"access"` / `"waf"` / `"audit"` /
/// `"capture"`).
pub fn inc_log_sink_dropped(sink: &str, kind: &str) {
    LOG_SINK_DROPPED_TOTAL
        .with_label_values(&[sink, kind])
        .inc();
}

/// Counter: events a log-export sink took: for syslog, after a
/// successful socket write; for OTLP, once handed to the SDK's batch
/// processor, so an export failure or a batch-queue drop is still
/// counted here and never as dropped. Paired with the drop counter so
/// an operator can tell "sink healthy, low traffic" apart from "sink
/// dead" (QA finding, Story 9.8).
static LOG_SINK_SENT_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "log_sink_sent_total",
        "Events a log-export sink took: syslog after a successful socket write, otlp once handed to the SDK batch exporter, delivery to the collector not confirmed (sink=syslog|otlp)",
        &["sink", "kind"],
    )
});

/// Bump the sent-sink-event counter.
pub fn inc_log_sink_sent(sink: &str, kind: &str) {
    LOG_SINK_SENT_TOTAL.with_label_values(&[sink, kind]).inc();
}

/// Counter: syslog messages whose JSON body was truncated to the
/// per-transport size ceiling before sending (QA finding, Story 9.8:
/// an unbounded message lets a client evict its own records via UDP
/// EMSGSIZE or desync a size-capped collector).
static LOG_SINK_TRUNCATED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "log_sink_truncated_total",
        "Log-export sink messages truncated to the transport size ceiling (sink=syslog)",
        &["sink"],
    )
});

/// Bump the truncated-sink-message counter.
pub fn inc_log_sink_truncated(sink: &str) {
    LOG_SINK_TRUNCATED_TOTAL.with_label_values(&[sink]).inc();
}

/// Counter: log-stream WebSocket entries dropped because a
/// subscriber lagged the bounded broadcast channel (v1.5.0 audit
/// LOW-12 backpressure). Non-zero values signal a slow client (or
/// a client blocked at the kernel send buffer). The WebSocket
/// handler also closes the connection with WS close code 1008
/// (Policy Violation) once the per-connection drop count exceeds
/// `LOG_WS_CLOSE_ON_DROPS`, protecting Lorica from stuck-client
/// backpressure amplification.
static LOGS_WS_DROPPED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "logs_ws_dropped_total",
        "Log entries dropped by a WebSocket subscriber (reason=slow_client|closed)",
        &["reason"],
    )
});

/// Record one or more dropped log-stream WebSocket entries.
pub fn inc_logs_ws_dropped(reason: &str, count: u64) {
    LOGS_WS_DROPPED_TOTAL
        .with_label_values(&[reason])
        .inc_by(count);
}

/// Counter: WAF event persistence failures (v1.5.1 audit L-6).
///
/// Bumped each time the proxy hot path tries to persist a
/// `WafEvent` to the SQLite-backed `LogStore` and the call
/// returns `Err`. Pre-fix, every call site swallowed the result
/// with `let _ = ...` so a full disk / corrupted DB / schema
/// mismatch silently dropped events without an operator signal.
/// The companion log line at `tracing::warn!` carries the
/// underlying error string + the rule id / category so the
/// counter is "is the persistence working ?" and the log line
/// is "what failed". Non-zero values warrant investigation -
/// the proxy keeps running (events still flow through the
/// in-memory ring buffer + Prometheus categories), but the
/// persistent forensics trail is broken.
static WAF_EVENT_PERSIST_FAILED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "waf_event_persist_failed_total",
        "WAF events the proxy could not persist to the LogStore",
    )
});

/// Bump the WAF-event-persistence-failed counter by one.
///
/// Called from `LoricaProxy::persist_waf_event` whenever a
/// `LogStore::insert_waf_event` call returns `Err`.
pub fn inc_waf_event_persist_failed() {
    WAF_EVENT_PERSIST_FAILED_TOTAL.inc();
}

/// Counter: BanIp commands dropped by the supervisor -> worker
/// broadcast channel when a worker subscriber falls behind the
/// bounded queue. Non-zero values signal that the ban channel
/// capacity is too small for the ban burst rate or that a worker
/// is stuck long enough to lag the channel. The auto-ban logic
/// self-heals on subsequent WAF events + the next `ConfigReload`
/// picks up the persisted state, so this is observability, not a
/// correctness crisis.
static BAN_BROADCAST_LAGGED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "ban_broadcast_lagged_total",
        "BanIp commands missed by a worker subscriber due to broadcast channel lag",
        &["worker_id"],
    )
});

/// Counter: pipelined-RPC outcomes on the supervisor-to-worker
/// channel. Labels: `kind` (`metrics_pull` | `config_reload_abort` |
/// `config_reload_prepare` | `config_reload_commit`) and `outcome`
/// (`ok` | `timeout` | `error`). Use this to spot a worker that
/// consistently times out or errors on one RPC type while healthy
/// on others (e.g. a long-running config rebuild stalling Prepare
/// but leaving metrics pull responsive).
///
/// Non-zero `timeout` on `config_reload_prepare` usually means DB
/// contention or a pathological config payload; non-zero `timeout`
/// on `metrics_pull` means a worker is stuck past the 500 ms per-
/// worker budget.
static SUPERVISOR_RPC_OUTCOME_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "supervisor_rpc_outcome_total",
        "Outcome of supervisor -> worker pipelined RPCs, by kind and result",
        &["kind", "outcome"],
    )
});

/// Record the outcome of a supervisor-initiated RPC. `kind` is the
/// logical operation (`metrics_pull`, `config_reload_prepare`,
/// `config_reload_commit`, `config_reload_abort`) and `outcome` is
/// one of `ok`, `timeout`, `error`. Safe to call from any async
/// context (counter ops are lock-free).
pub fn inc_supervisor_rpc_outcome(kind: &str, outcome: &str) {
    SUPERVISOR_RPC_OUTCOME_TOTAL
        .with_label_values(&[kind, outcome])
        .inc();
}

/// Record one or more BanIp commands lagged on a given worker's
/// broadcast subscription. `count` is the number of missed messages
/// reported by `RecvError::Lagged(n)`.
pub fn inc_ban_broadcast_lagged(worker_id: &str, count: u64) {
    BAN_BROADCAST_LAGGED_TOTAL
        .with_label_values(&[worker_id])
        .inc_by(count);
}

/// Counter: ConfigReload broadcast messages missed by a worker
/// subscriber due to channel-capacity overflow. Same shape as
/// `ban_broadcast_lagged_total` ; non-zero means the legacy reload
/// broadcast (used as fallback when the two-phase RPC fails) lost
/// reload notifications faster than the worker could consume them.
/// The supervisor catches up by re-issuing a single ConfigReload on
/// the next iteration so the worker reaches the latest DB state, but
/// individual `seq` numbers are dropped on the floor (audit C-2).
static RELOAD_BROADCAST_LAGGED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "reload_broadcast_lagged_total",
        "ConfigReload broadcast messages missed by a worker subscriber due to channel lag",
        &["worker_id"],
    )
});

/// Record one or more ConfigReload broadcast messages lagged on a
/// given worker's subscription.
pub fn inc_reload_broadcast_lagged(worker_id: &str, count: u64) {
    RELOAD_BROADCAST_LAGGED_TOTAL
        .with_label_values(&[worker_id])
        .inc_by(count);
}

/// Counter: per-process resolver hooks (`apply_geoip` / `apply_asn`
/// / `apply_otel` / `apply_bot_secret`) that failed to apply because
/// the store fetch returned `Err`. Non-zero values pin the matching
/// resolver state at whatever was last applied successfully and are
/// only recoverable by the next successful settings read - so a
/// transient SQLite error during a `.mmdb` autoupdate cycle would
/// otherwise freeze the resolver for the lifetime of the process
/// without any operator-visible signal (audit M-19).
static RESOLVER_APPLY_FAILED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "resolver_apply_failed_total",
        "Per-process resolver hook failed to apply settings (store fetch error)",
        &["kind"],
    )
});

/// Record one resolver-apply failure. `kind` is one of `geoip`,
/// `asn`, `otel`, `bot_secret`.
pub fn inc_resolver_apply_failed(kind: &str) {
    RESOLVER_APPLY_FAILED_TOTAL.with_label_values(&[kind]).inc();
}

/// Counter: bot verdict cross-worker propagation RPCs (worker ->
/// supervisor verdict cache push) that failed. Bot cache propagation
/// is fire-and-forget (the local worker is already populated, so a
/// failure only delays cross-worker sharing) but a non-zero rate
/// flags a stuck supervisor RPC channel and was previously a silent
/// `let _ = endpoint.request_rpc(...).await` swallow (audit L-14).
static BOT_VERDICT_PUSH_FAILED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "bot_verdict_push_failed_total",
        "Bot verdict cross-worker propagation RPCs (worker -> supervisor) that failed",
    )
});

/// Record one bot-verdict-push RPC failure.
pub fn inc_bot_verdict_push_failed() {
    BOT_VERDICT_PUSH_FAILED_TOTAL.inc();
}

/// Counter: certificate bundles rejected as invalid (v1.5.3).
///
/// Bumped when a cert+key bundle fails the `CertifiedKey::keys_match`
/// SPKI-consistency check or fails to parse altogether. Two label
/// values exposed so operators can alert on each independently :
///
/// - `source="upload"` : the API gate (`POST /certificates`,
///   `PUT /certificates/{id}`, `POST /config/import`) rejected an
///   incoming bundle. Steady-state 0 ; non-zero is informational
///   (someone tried a paste error and the API caught it - no fleet
///   impact, no row in the DB).
///
/// - `source="reload"` : the worker-side `cert_resolver::reload`
///   skipped a row that was already in the DB (legacy v1.5.2 row,
///   row written outside the API gate, or a row that stopped
///   loading after a future schema change). Non-zero is alertable :
///   that domain is currently NOT served by TLS termination on the
///   affected worker, the `journalctl` per-row WARN names the
///   specific domain.
///
/// Bounded cardinality : two label values, no operator-controlled
/// or user-controlled string in the label set.
static CERTIFICATES_INVALID_BUNDLE_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "certificates_invalid_bundle_total",
        "Certificate bundles rejected as invalid (source=upload|reload)",
        &["source"],
    )
});

/// Bump the invalid-bundle counter by one. `source` must be either
/// `"upload"` (API gate rejection) or `"reload"` (worker resolver
/// skipped a row). Other values are accepted but waste cardinality.
pub fn inc_certificates_invalid_bundle(source: &str) {
    CERTIFICATES_INVALID_BUNDLE_TOTAL
        .with_label_values(&[source])
        .inc();
}

/// Bump the invalid-bundle counter by `count` for a given source.
/// Used by the worker boot / reload path which reports the skipped
/// total for one batch in a single call rather than N inc's.
pub fn inc_certificates_invalid_bundle_by(source: &str, count: u64) {
    if count == 0 {
        return;
    }
    CERTIFICATES_INVALID_BUNDLE_TOTAL
        .with_label_values(&[source])
        .inc_by(count);
}

/// Gauge: certificate rows this node holds with a chain but no
/// private key (Story 9.5 decision D12).
///
/// This is the state a follower is in between receiving a
/// configuration that announces a certificate and receiving the key
/// itself, so it is expected to be non-zero briefly and expected to
/// return to zero. It exists because before it, such a row was
/// indistinguishable from a corrupt bundle: both landed in
/// `certificates_invalid_bundle_total{source="reload"}`, and the two
/// need opposite operator responses. A row that stays here is a
/// distribution failure to chase on the control plane; an invalid
/// bundle is a broken certificate to replace.
static CERTIFICATES_AWAITING_KEY: Lazy<IntGauge> = Lazy::new(|| {
    lorica_metrics::register_int_gauge(
        "certificates_awaiting_key",
        "Certificate rows held with a chain but no private key, awaiting distribution",
    )
});

/// Publish how many certificate rows are waiting for their key (D12).
pub fn set_certificates_awaiting_key(count: usize) {
    CERTIFICATES_AWAITING_KEY.set(i64::try_from(count).unwrap_or(i64::MAX));
}

/// Counter: audit-log row inserts that failed (DB error or task panic).
/// The mutation itself still succeeded - availability beats auditability
/// (Story 8.9) - so this counter surfaces the resulting audit gap for
/// alerting, since a swallowed insert leaves no chain break to detect.
static AUDIT_INSERT_FAILED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "audit_insert_failed_total",
        "Audit-log row inserts that failed (the mutation still succeeded)",
    )
});

/// Bump the audit-insert-failure counter (Story 8.9).
pub fn inc_audit_insert_failed() {
    AUDIT_INSERT_FAILED_TOTAL.inc();
}

/// Counter: audit rows dropped because the write queue was full.
///
/// The row never reached the chain, so unlike a broken hash this
/// leaves NO evidence in the table: an operator who does not watch
/// this counter cannot tell a quiet period from a shed one. Any
/// non-zero value means the SQLite writer fell behind a burst on the
/// management API or the automation plane, and the trail has a gap
/// exactly there.
static AUDIT_ROWS_DROPPED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "audit_rows_dropped_total",
        "Audit rows dropped on write-queue overflow (the mutation still succeeded)",
    )
});

/// Request units each plane runs detached from their connections and
/// has not finished (`crate::db::DetachedUnits`). Labels: plane
/// (`management | automation`). A value that stays at the plane's
/// bound means requests are waiting for a slot; one that climbs while
/// the live connections do not means units outlive their clients.
static DETACHED_REQUEST_UNITS: Lazy<IntGaugeVec> = Lazy::new(|| {
    lorica_metrics::register_int_gauge_vec(
        "detached_request_units",
        "Request units running detached from their connections, per plane",
        &["plane"],
    )
});

/// Move the in-flight count of `plane`'s detached request units.
pub fn adjust_detached_request_units(plane: &str, delta: i64) {
    DETACHED_REQUEST_UNITS
        .with_label_values(&[plane])
        .add(delta);
}

/// Bump the dropped-audit-row counter.
pub fn inc_audit_rows_dropped() {
    AUDIT_ROWS_DROPPED_TOTAL.inc();
}

/// Read the dropped-audit-row counter, for the queue's drop-path test.
#[cfg(test)]
pub fn audit_rows_dropped_total() -> u64 {
    AUDIT_ROWS_DROPPED_TOTAL.get()
}

/// Counter: management-plane TLS handshakes that failed (client aborted,
/// spoke plaintext, or trusted the wrong cert). The management listener
/// is loopback-only, so this mainly surfaces local handshake churn - a
/// scanner, or an operator whose client pins a stale cert (Story 8.8).
static MANAGEMENT_TLS_HANDSHAKE_FAILED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "management_tls_handshake_failed_total",
        "Management-plane TLS handshakes that failed",
    )
});

/// Bump the management TLS handshake-failure counter (Story 8.8).
pub fn inc_management_tls_handshake_failed() {
    MANAGEMENT_TLS_HANDSHAKE_FAILED_TOTAL.inc();
}

// --- Story 8.5: cert-resolver reliability -------------------------------

/// Counter: cert-resolver reloads by outcome. `result` is `"ok"` (the
/// arc-swap published a fresh table) or `"fail"` (a store read failed
/// and the resolver kept its previous state). The resolver lives in the
/// workers, so this is per-worker aggregated - see
/// [`PER_WORKER_COUNTERS`]; the supervisor sums worker deltas rather
/// than carrying a `worker_id` label (the established Lorica pattern).
static CERT_RESOLVER_RELOAD_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "cert_resolver_reload_total",
        "Cert-resolver reloads by outcome (result=ok|fail)",
        &["result"],
    )
});

/// Bump the cert-resolver reload counter. `result` is `"ok"` | `"fail"`.
pub fn inc_cert_resolver_reload(result: &str) {
    CERT_RESOLVER_RELOAD_TOTAL
        .with_label_values(&[result])
        .inc();
}

/// Counter: OCSP staple background-refresh fetches by outcome. `result`
/// is `"ok"` (a staple saying the certificate is good, swapped in),
/// `"revoked"` (a staple saying it is revoked, swapped in too: the client
/// refuses the certificate) or `"fail"` (no staple: the fetch failed, or
/// its response was refused). A certificate naming no OCSP responder
/// has nothing to fetch and is not counted. Per-worker aggregated.
static OCSP_REFRESH_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "ocsp_refresh_total",
        "OCSP staple background-refresh fetches by outcome (result=ok|revoked|fail)",
        &["result"],
    )
});

/// Bump the OCSP-refresh counter by `count` for `result` (`"ok"`,
/// `"revoked"` or `"fail"`).
pub fn inc_ocsp_refresh_by(result: &str, count: u64) {
    if count == 0 {
        return;
    }
    OCSP_REFRESH_TOTAL
        .with_label_values(&[result])
        .inc_by(count);
}

/// Gauge: distinct domains the TLS cert resolver actively serves.
///
/// Refreshed supervisor-side from the store on every `/metrics` scrape
/// (the supervisor process has no resolver of its own), so it reflects
/// the route-referenced cert domain set in single-process AND worker
/// modes without depending on the counter-only cross-worker machinery.
static CERT_RESOLVER_ACTIVE_DOMAINS: Lazy<IntGauge> = Lazy::new(|| {
    lorica_metrics::register_int_gauge(
        "cert_resolver_active_domains",
        "Distinct domains currently served by the TLS cert resolver",
    )
});

/// Set the active-domains gauge (called from the `/metrics` refresh).
pub fn set_cert_resolver_active_domains(count: i64) {
    CERT_RESOLVER_ACTIVE_DOMAINS.set(count);
}

/// Gauge: seconds since each domain last received a fresh OCSP staple
/// (`0` right after a successful refresh). Labels: `domain`.
///
/// Set in-process by the OCSP refresh loop. In multi-worker mode this
/// is a per-worker-process gauge and is NOT shipped to the supervisor's
/// registry (Lorica's cross-worker aggregation covers counters only),
/// so - like every runtime gauge - it is authoritative in
/// single-process mode. The cross-worker OCSP signal is
/// `ocsp_refresh_total`, which does aggregate.
static CERT_RESOLVER_PENDING_OCSP_SECONDS: Lazy<GaugeVec> = Lazy::new(|| {
    lorica_metrics::register_gauge_vec(
        "cert_resolver_pending_ocsp_seconds",
        "Seconds since a domain last received a fresh OCSP staple",
        &["domain"],
    )
});

/// Set the pending-OCSP-seconds gauge for `domain`.
pub fn set_cert_resolver_pending_ocsp_seconds(domain: &str, seconds: f64) {
    CERT_RESOLVER_PENDING_OCSP_SECONDS
        .with_label_values(&[domain])
        .set(seconds);
}

/// Drop the pending-OCSP-seconds series of `domain`, which no served
/// certificate names any more.
pub fn remove_cert_resolver_pending_ocsp_seconds(domain: &str) {
    let _ = CERT_RESOLVER_PENDING_OCSP_SECONDS.remove_label_values(&[domain]);
}

/// Counter: two-phase config reload rounds where the Commit phase
/// partially succeeded - some workers committed, others failed
/// (timeout / error). The supervisor coordinator falls back to the
/// legacy broadcast which makes the failed workers re-do the work
/// via the legacy ConfigReload handler ; in the interim the fleet
/// is split (different workers serving different generations of the
/// config). Audit M-17 ; non-zero values flag a real fleet-coherence
/// gap that operators need to know about even though the system
/// self-heals on the next reload.
static CONFIG_RELOAD_SPLIT_FLEET_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "config_reload_split_fleet_total",
        "Config reload commits where some workers committed and others failed (transient fleet split)",
    )
});

/// Record one config-reload split-fleet event.
pub fn inc_config_reload_split_fleet() {
    CONFIG_RELOAD_SPLIT_FLEET_TOTAL.inc();
}

/// Counter: hot binary-upgrade outcomes (Story 8.4 AC #5). Label
/// `outcome` is one of a small fixed set, split into a STAGE outcome
/// (recorded by the API on the upload path) and terminal HANDOFF
/// outcomes (recorded by the supervisor), so a rollback no longer looks
/// like a success (audit M3/M4):
/// - `"ok"`: a signed binary verified and was STAGED. This is a
///   stage-level outcome; it does not mean the handoff succeeded.
/// - `"signature_failed"`: the uploaded binary failed Ed25519
///   verification and was rejected before staging.
/// - `"completed"`: the handoff finished - the NEW supervisor took over
///   (recorded in the new process's registry, the survivor, so it stays
///   observable after the old exits). This is the success signal to
///   alert on, NOT `ok`.
/// - `"exec_failed"`: the new supervisor never came up (fork/exec failed,
///   staged-binary re-verify failed, or it never signalled readiness);
///   the old rolled back and kept serving.
/// - `"drain_timeout"`: the outgoing generation's drain reached
///   `worker_drain_timeout_s` with traffic still open (its drain report
///   says `deadline` or `killed`), so what was left was closed at the
///   deadline. Since Story 12.11 a worker ends its drain as soon as no
///   request and no stream connection is in flight, so this counts
///   upgrades that cut live traffic, not idle keepalives. Recorded by the
///   NEW supervisor from the drain report it reads, beside `completed`,
///   so it survives the old process.
///
/// Bounded cardinality: five operator-controlled outcome strings, no
/// user-derived label.
static HOT_UPGRADE_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "hot_upgrade_total",
        "Hot binary-upgrade outcomes (outcome=ok|signature_failed|completed|exec_failed|drain_timeout)",
        &["outcome"],
    )
});

/// Record one hot binary-upgrade outcome. `outcome` MUST be one of
/// `ok | signature_failed | completed | exec_failed | drain_timeout`;
/// the counter API does not constrain it, so the call site enforces.
pub fn record_hot_upgrade(outcome: &str) {
    HOT_UPGRADE_TOTAL.with_label_values(&[outcome]).inc();
}

/// This process's `lorica_hot_upgrade_total{outcome}`, 0 when never
/// recorded. Reading never creates a series.
pub fn hot_upgrade_value(outcome: &str) -> u64 {
    use lorica_metrics::prometheus::core::Collector;
    HOT_UPGRADE_TOTAL
        .collect()
        .iter()
        .flat_map(|family| family.get_metric())
        .find(|m| m.get_label().iter().any(|l| l.value() == outcome))
        .map(|m| m.get_counter().value() as u64)
        .unwrap_or(0)
}

/// Worker connection-drain duration during a successful hot upgrade.
///
/// Observed once per successful handoff: the seconds the outgoing
/// generation's workers took to drain and exit, as its drain report
/// says. The NEW supervisor observes it when the report arrives, so the
/// figure outlives the process that measured it (Story 12.11 D-g).
/// Buckets span the whole range of `worker_drain_timeout_s` (up to an
/// hour) so an operator can alert on drains creeping toward the setting.
static HOT_UPGRADE_DRAIN_SECONDS: Lazy<Histogram> = Lazy::new(|| {
    lorica_metrics::register_histogram(
        "hot_upgrade_drain_seconds",
        "Worker connection-drain duration on a successful hot upgrade, in seconds",
        vec![
            0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 15.0, 20.0, 30.0, 45.0, 60.0, 120.0, 300.0, 600.0,
            1_200.0, 1_800.0, 3_600.0,
        ],
    )
});

/// Observe one successful-upgrade drain duration in seconds. Called by
/// the new supervisor once the outgoing generation's drain report has
/// arrived.
pub fn observe_hot_upgrade_drain(seconds: f64) {
    HOT_UPGRADE_DRAIN_SECONDS.observe(seconds);
}

/// What became of a stream connection or session at a hot upgrade: the
/// `outcome` of `lorica_hot_upgrade_stream_connections_total` (Story
/// 12.11 D-g, Story 12.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotUpgradeStreamOutcome {
    /// The upgrade ended it, with `drained_by_upgrade`.
    Drained,
    /// It ended on its own during the drain.
    Finished,
    /// A live transfer handed it to the new generation.
    Transferred,
}

impl HotUpgradeStreamOutcome {
    /// Every outcome, the family's closed label set.
    pub const ALL: [HotUpgradeStreamOutcome; 3] = [
        HotUpgradeStreamOutcome::Drained,
        HotUpgradeStreamOutcome::Finished,
        HotUpgradeStreamOutcome::Transferred,
    ];

    /// The `outcome` label value.
    pub fn as_str(self) -> &'static str {
        match self {
            HotUpgradeStreamOutcome::Drained => "drained",
            HotUpgradeStreamOutcome::Finished => "finished",
            HotUpgradeStreamOutcome::Transferred => "transferred",
        }
    }
}

/// Counter: per stream, the connections and sessions a hot upgrade
/// drained or transferred, by [`HotUpgradeStreamOutcome`] (Story 12.11
/// Resolved 1, Story 12.16). It counts connections, never upgrades:
/// `lorica_hot_upgrade_total` does.
///
/// Recorded by the NEW supervisor from the outgoing generation's drain
/// report, so it is read from the process that survives. Cardinality:
/// one series per outcome per stream on the node, the label being the stream id
/// (never its name, never client-chosen); a deleted stream's series are
/// removed by [`retain_hot_upgrade_stream_connections`] on the table
/// change that removes it.
static HOT_UPGRADE_STREAM_CONNECTIONS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    let outcomes: Vec<&str> = HotUpgradeStreamOutcome::ALL
        .iter()
        .map(|o| o.as_str())
        .collect();
    lorica_metrics::register_int_counter_vec(
        "hot_upgrade_stream_connections_total",
        &format!(
            "Stream connections and sessions a hot upgrade drained or transferred, per stream (outcome={})",
            outcomes.join("|")
        ),
        &["stream_id", "outcome"],
    )
});

/// Add `connections` to `stream_id`'s series of `outcome`. A count of 0
/// still creates the series, so every outcome of a drained stream renders.
pub fn record_hot_upgrade_stream_connections(
    stream_id: &str,
    outcome: HotUpgradeStreamOutcome,
    connections: u64,
) {
    HOT_UPGRADE_STREAM_CONNECTIONS_TOTAL
        .with_label_values(&[stream_id, outcome.as_str()])
        .inc_by(connections);
}

/// Counter: per stream, the datagrams the kernel dropped on its slot
/// sockets that a replaced generation counted as `slot_overflow` over its
/// life (Story 12.16), from that generation's drain report. A family of
/// its own, not an outcome of
/// `lorica_hot_upgrade_stream_connections_total`: that one counts
/// connections and sessions, this one datagrams, and a sum over its
/// outcomes must stay a number of connections.
///
/// Recorded by the NEW supervisor, so the drops a replaced generation
/// counted after the last scrape of its own
/// `lorica_stream_datagrams_dropped_total` stay visible. When the live
/// transfer reached the park, each drop is counted by one generation
/// only, so this plus the survivor's
/// `lorica_stream_datagrams_dropped_total{reason="slot_overflow"}` is
/// every drop across the handover; without one, both generations count
/// the drops of their overlap. Same cardinality and pruning as
/// `lorica_hot_upgrade_stream_connections_total`.
static HOT_UPGRADE_STREAM_SLOT_OVERFLOW_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "hot_upgrade_stream_slot_overflow_total",
        "Datagrams dropped on a stream's full slot sockets that a replaced generation counted, from its drain report",
        &["stream_id"],
    )
});

/// Add `datagrams` to `stream_id`'s
/// `lorica_hot_upgrade_stream_slot_overflow_total`.
pub fn record_hot_upgrade_stream_slot_overflow(stream_id: &str, datagrams: u64) {
    HOT_UPGRADE_STREAM_SLOT_OVERFLOW_TOTAL
        .with_label_values(&[stream_id])
        .inc_by(datagrams);
}

/// This process's `lorica_hot_upgrade_stream_slot_overflow_total` for
/// `stream_id`, or `None` when no such series exists. Reading never
/// creates a series.
pub fn hot_upgrade_stream_slot_overflow_value(stream_id: &str) -> Option<u64> {
    slot_overflow_series()
        .into_iter()
        .find(|(id, _)| id == stream_id)
        .map(|(_, value)| value)
}

fn slot_overflow_series() -> Vec<(String, u64)> {
    use lorica_metrics::prometheus::core::Collector;
    HOT_UPGRADE_STREAM_SLOT_OVERFLOW_TOTAL
        .collect()
        .iter()
        .flat_map(|family| family.get_metric())
        .map(|metric| {
            let stream_id = metric
                .get_label()
                .iter()
                .find(|l| l.name() == "stream_id")
                .map(|l| l.value().to_string())
                .unwrap_or_default();
            (stream_id, metric.get_counter().value() as u64)
        })
        .collect()
}

/// The stream ids `lorica_hot_upgrade_stream_connections_total` holds a
/// series of, read without creating one.
fn hot_upgrade_stream_connection_series() -> Vec<(String, String, u64)> {
    use lorica_metrics::prometheus::core::Collector;
    HOT_UPGRADE_STREAM_CONNECTIONS_TOTAL
        .collect()
        .iter()
        .flat_map(|family| family.get_metric())
        .map(|metric| {
            let label = |name: &str| {
                metric
                    .get_label()
                    .iter()
                    .find(|l| l.name() == name)
                    .map(|l| l.value().to_string())
                    .unwrap_or_default()
            };
            (
                label("stream_id"),
                label("outcome"),
                metric.get_counter().value() as u64,
            )
        })
        .collect()
}

/// This process's `lorica_hot_upgrade_stream_connections_total` for
/// `stream_id` and `outcome`, or `None` when no such series exists.
/// Reading never creates a series.
pub fn hot_upgrade_stream_connections_value(
    stream_id: &str,
    outcome: HotUpgradeStreamOutcome,
) -> Option<u64> {
    hot_upgrade_stream_connection_series()
        .into_iter()
        .find(|(id, o, _)| id == stream_id && o == outcome.as_str())
        .map(|(_, _, value)| value)
}

/// Remove the `lorica_hot_upgrade_stream_connections_total` and
/// `lorica_hot_upgrade_stream_slot_overflow_total` series of every stream
/// `keep` refuses: called with the node's stream table on every table
/// change, beside the stream metrics collector's own prune.
pub fn retain_hot_upgrade_stream_connections(keep: impl Fn(&str) -> bool) {
    let gone: std::collections::BTreeSet<String> = hot_upgrade_stream_connection_series()
        .into_iter()
        .map(|(id, _, _)| id)
        .chain(slot_overflow_series().into_iter().map(|(id, _)| id))
        .filter(|id| !keep(id))
        .collect();
    for stream_id in gone {
        for outcome in HotUpgradeStreamOutcome::ALL {
            // `Err` means that outcome was never recorded for the
            // stream, which is the state wanted.
            let _ = HOT_UPGRADE_STREAM_CONNECTIONS_TOTAL
                .remove_label_values(&[&stream_id, outcome.as_str()]);
        }
        // Likewise: a stream that never overflowed has no series.
        let _ = HOT_UPGRADE_STREAM_SLOT_OVERFLOW_TOTAL.remove_label_values(&[&stream_id]);
    }
}

// ---- Traffic capture (Story 10.1 AC #9) ----
//
// Cardinality discipline: `rule_id` is operator-controlled but bounded,
// because it is the primary key of a `capture_rules` row and the proxy
// only ever reports ids for rules it is tracking a budget for, which is
// itself capped (`lorica::capture::CAPTURE_MAX_TRACKED_RULES`). Do NOT
// add a label derived from a request - route, path, status, client -
// to this family: those are unbounded in a way the rule id is not, and
// this is the one metric family fed from the per-request path.

/// Capture rules loaded and enabled on this node.
static CAPTURE_RULES_ACTIVE: Lazy<IntGauge> = Lazy::new(|| {
    lorica_metrics::register_int_gauge(
        "capture_rules_active",
        "Capture rules loaded and enabled on this node",
    )
});

/// Publish how many capture rules this node currently has loaded.
///
/// Set when a configuration snapshot is built, which is the only moment
/// the set changes. A gauge rather than a counter: it answers "is
/// anything recording right now", which is the question an operator
/// asks before looking at the capture directory.
///
/// FLEET SEMANTICS (`--workers`): every worker compiles the same
/// configuration snapshot, so this is the SAME value in every worker
/// and the fleet figure is NOT a sum. Summing would report the
/// operator's rule count multiplied by the worker count: eight workers
/// with three rules each are one node with three rules. The supervisor
/// therefore reports the MAXIMUM across the workers that have reported
/// ([`crate::workers::AggregatedMetrics::max_capture_rules_active`]),
/// which equals the common value and does not read 0 just because a
/// freshly respawned worker has no snapshot yet.
pub fn set_capture_rules_active(count: i64) {
    CAPTURE_RULES_ACTIVE.set(count);
}

/// Read back this process's `lorica_capture_rules_active`.
///
/// A worker calls this when building its `MetricsReport`: the gauge is
/// published from the config-compile path, which the supervisor never
/// runs, so the value has to travel over the report for the
/// supervisor's scrape to describe the fleet.
pub fn capture_rules_active_value() -> i64 {
    CAPTURE_RULES_ACTIVE.get()
}

/// Capture decisions per rule. Labels: rule_id, outcome.
static CAPTURES_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "captures_total",
        "Capture decisions per rule (outcome=emitted|dropped_rate|dropped_budget|dropped_sink)",
        &["rule_id", "outcome"],
    )
});

/// Record one capture decision.
///
/// `outcome` MUST be one of `emitted | dropped_rate | dropped_budget |
/// dropped_sink`; the counter API does not constrain it, so the call
/// site enforces (`CaptureAdmission::metric_outcome` is the one that
/// does for the first three).
///
/// `dropped_sink` is produced by the capture emitter
/// (`lorica::capture::sink`), once per copy of a record a sink lost:
/// a full or dead lane, a directory that is missing or read-only, a
/// failed write. It is counted IN ADDITION to the `emitted` decision
/// the admission recorded, so `emitted - dropped_sink` is not "records
/// delivered" when more than one sink is on; the counter answers "how
/// many deliveries failed", which is what an operator watching a sink
/// needs.
pub fn inc_capture_outcome(rule_id: &str, outcome: &str) {
    CAPTURES_TOTAL.with_label_values(&[rule_id, outcome]).inc();
}

/// Read back this process's `lorica_captures_total{rule_id, outcome}`.
pub fn capture_outcome_value(rule_id: &str, outcome: &str) -> u64 {
    CAPTURES_TOTAL.with_label_values(&[rule_id, outcome]).get()
}

/// Every `outcome` a `lorica_captures_total` series can carry, so the
/// removal below covers the family and a new outcome cannot be added
/// without landing here.
const CAPTURE_OUTCOMES: [&str; 4] = ["emitted", "dropped_rate", "dropped_budget", "dropped_sink"];

/// Forget every `lorica_captures_total` series for `rule_id`.
///
/// Called when the budgets evict a rule, which is when a configuration
/// snapshot no longer carries it. A `CounterVec` never drops a label set
/// on its own, so without this a node that creates and retires capture
/// rules keeps exporting four series per retired rule for the life of
/// the process. A rule that comes back starts from zero, which matches
/// the budget entry it comes back with.
pub fn remove_capture_outcome_series(rule_id: &str) {
    for outcome in CAPTURE_OUTCOMES {
        // `Err` means the series was never created (the rule was
        // evicted without ever recording an outcome), which is the
        // state this function wants anyway.
        let _ = CAPTURES_TOTAL.remove_label_values(&[rule_id, outcome]);
    }
}

/// Bytes held by in-flight capture buffers on this process.
static CAPTURE_INFLIGHT_BYTES: Lazy<IntGauge> = Lazy::new(|| {
    lorica_metrics::register_int_gauge(
        "capture_inflight_bytes",
        "Bytes held by in-flight capture buffers on this process",
    )
});

/// Publish the capture budget's current reservation in this process.
///
/// Written by the proxy's capture reservation on every grow and
/// release.
///
/// FLEET SEMANTICS (`--workers`): this one IS per worker and additive.
/// Each worker runs its own budget and holds its own bytes against its
/// own copy of the ceiling, so the fleet figure is the SUM
/// ([`crate::workers::AggregatedMetrics::total_capture_inflight_bytes`]).
/// The ceiling is per worker too, which is the part worth saying out
/// loud: `CAPTURE_MAX_INFLIGHT_BYTES` is 64 MiB, so a node running
/// eight workers can hold up to 512 MiB of capture buffers, not 64.
/// Size the box against workers x ceiling, not against the ceiling.
pub fn set_capture_inflight_bytes(bytes: i64) {
    CAPTURE_INFLIGHT_BYTES.set(bytes);
}

/// Read back this process's `lorica_capture_inflight_bytes`.
///
/// A worker calls this when building its `MetricsReport`: the budget
/// that writes the gauge lives in the worker, so the value has to
/// travel over the report for the supervisor's scrape to describe the
/// fleet.
pub fn capture_inflight_bytes_value() -> i64 {
    CAPTURE_INFLIGHT_BYTES.get()
}

// ---- WAF body inspection (Story 10.6 AC #8) ----

/// What the WAF did with a request body. Labels: outcome.
static WAF_BODY_SCANS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "waf_body_scans_total",
        "WAF request-body inspection decisions (outcome=scanned|skipped_content_type|\
         skipped_budget|truncated|rejected)",
        &["outcome"],
    )
});

/// Every `outcome` a `lorica_waf_body_scans_total` series can carry.
///
/// Spelled out so the label set stays a closed enum: the call sites
/// pass one of these and nothing else, which is what keeps the series
/// count fixed at five whatever traffic the node sees.
pub const WAF_BODY_SCAN_OUTCOMES: [&str; 5] = [
    // The engine read the buffered body.
    "scanned",
    // The declared `Content-Type` is not one the engine can parse, so
    // the body was never buffered (Story 10.6 AC #1).
    "skipped_content_type",
    // The node-wide in-flight budget was full, so the body was not
    // buffered and the request was forwarded unscanned (AC #7). This
    // is the fail-open series: an operator alarms on it.
    "skipped_budget",
    // Detection mode, body past the effective scan cap: the prefix was
    // scanned and the rest forwarded.
    "truncated",
    // Blocking mode, body past the effective scan cap: 413.
    "rejected",
];

/// Record one WAF body-inspection decision.
///
/// `outcome` MUST be one of [`WAF_BODY_SCAN_OUTCOMES`]; the counter API
/// does not constrain it, so the call sites in the proxy's body filters
/// do. Exactly one outcome is recorded per request that carried a body
/// on a WAF-enabled route, so the five series sum to the number of such
/// requests.
pub fn inc_waf_body_scan_outcome(outcome: &str) {
    WAF_BODY_SCANS_TOTAL.with_label_values(&[outcome]).inc();
}

/// Read back this process's `lorica_waf_body_scans_total{outcome}`.
pub fn waf_body_scan_outcome_value(outcome: &str) -> u64 {
    WAF_BODY_SCANS_TOTAL.with_label_values(&[outcome]).get()
}

/// Bytes held by in-flight WAF body-scan buffers on this process.
static WAF_BODY_SCAN_INFLIGHT_BYTES: Lazy<IntGauge> = Lazy::new(|| {
    lorica_metrics::register_int_gauge(
        "waf_body_scan_inflight_bytes",
        "Bytes held by in-flight WAF body-scan buffers on this process",
    )
});

/// Publish the WAF body-scan budget's current reservation.
///
/// Written by the proxy's scan reservation on every grow and release
/// (`lorica::proxy_wiring::waf_body_budget`), for the same reason the
/// capture gauge is: the budget is a process-wide static this crate has
/// no handle on.
///
/// FLEET SEMANTICS (`--workers`): per worker and additive, like
/// `lorica_capture_inflight_bytes`, and aggregated the same way
/// ([`crate::workers::AggregatedMetrics::total_waf_body_scan_inflight_bytes`]).
/// Each worker runs its own budget against its own copy of the
/// `waf_body_scan_max_inflight_bytes` ceiling, so a node running eight
/// workers can hold eight times the configured value. Size the box
/// against workers x ceiling, not against the ceiling.
pub fn set_waf_body_scan_inflight_bytes(bytes: i64) {
    WAF_BODY_SCAN_INFLIGHT_BYTES.set(bytes);
}

/// Read back this process's `lorica_waf_body_scan_inflight_bytes`.
///
/// A worker calls this when building its `MetricsReport`: the budget
/// that writes the gauge lives in the worker, so the value has to
/// travel over the report for the supervisor's scrape to describe the
/// fleet.
pub fn waf_body_scan_inflight_bytes_value() -> i64 {
    WAF_BODY_SCAN_INFLIGHT_BYTES.get()
}

// ---- Automation plane (Story 10.3 listener, Story 10.4 AC #10) ----
//
// Every label set below is a closed enum spelled out at the call site,
// so the cardinality is bounded by construction: no token name, no
// environment name, no hostname ever becomes a label. All of these are
// supervisor-only (see the note at the end of `PER_WORKER_COUNTERS`).

/// Automation environments by state. Labels: state.
static AUTOMATION_ENVIRONMENTS: Lazy<IntGaugeVec> = Lazy::new(|| {
    lorica_metrics::register_int_gauge_vec(
        "automation_environments",
        "Automation environments by state (state=active|expired)",
        &["state"],
    )
});

/// Publish the environment counts.
///
/// `expired` is past `expires_at` and not yet reaped, a window of at
/// most one reaper interval on a healthy node; a value that stays
/// above zero across scrapes means the reaper cannot remove a row.
/// Refreshed by `lorica_api::automation::publish_environment_gauges`
/// after every write that changes the set: a `PUT`, a `DELETE`, and a
/// reaper sweep.
pub fn set_automation_environments(active: i64, expired: i64) {
    AUTOMATION_ENVIRONMENTS
        .with_label_values(&["active"])
        .set(active);
    AUTOMATION_ENVIRONMENTS
        .with_label_values(&["expired"])
        .set(expired);
}

/// Environment operations. Labels: op, outcome.
static AUTOMATION_ENVIRONMENT_OPS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "automation_environment_ops_total",
        "Automation environment operations (op=create|update|delete|expire, \
         outcome=ok|refused|error)",
        &["op", "outcome"],
    )
});

/// Record one environment operation.
///
/// `op` MUST be one of `create | update | delete | expire` and `outcome`
/// one of `ok | refused | error`; the counter API does not constrain
/// them, so the call sites in `lorica_api::automation::environments`
/// do. `refused` is a 4xx the caller provoked, `error` is a failure on
/// the node's side.
pub fn inc_automation_environment_op(op: &str, outcome: &str) {
    AUTOMATION_ENVIRONMENT_OPS_TOTAL
        .with_label_values(&[op, outcome])
        .inc();
}

/// Reaper sweeps, whether or not one removed anything.
static AUTOMATION_REAPER_RUNS_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "automation_reaper_runs_total",
        "Automation environment reaper sweeps",
    )
});

/// Record one reaper sweep. A counter that stops moving on a control
/// plane is the reaper task having died, which nothing else reports.
pub fn inc_automation_reaper_run() {
    AUTOMATION_REAPER_RUNS_TOTAL.inc();
}

/// Requests on the automation listener by outcome. Labels: outcome.
static AUTOMATION_REQUESTS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "automation_requests_total",
        "Automation API requests (outcome=ok|unauthenticated|forbidden|refused|error)",
        &["outcome"],
    )
});

/// Record one automation request. `outcome` is the word the audit
/// layer derives from the response status, so the counter and the
/// audit row always agree on what happened.
pub fn inc_automation_request(outcome: &str) {
    AUTOMATION_REQUESTS_TOTAL
        .with_label_values(&[outcome])
        .inc();
}

/// Requests on the automation listener by path and outcome. Labels:
/// path, outcome.
///
/// Separate from the counter above rather than a label added to it: the
/// plane-wide rate is what an operator alerts on and what a dashboard
/// shows without a sum, and a whole read surface made "which one" a
/// second question rather than a refinement of the first.
static AUTOMATION_REQUESTS_BY_PATH_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "automation_requests_by_path_total",
        "Automation API requests by declared path template and outcome",
        &["path", "outcome"],
    )
});

/// Record one automation request against its path template.
///
/// `path` MUST be a template the scope matrix declares, or the fixed
/// word for an undeclared one. Anything carrying a caller-chosen
/// segment is a new time series per value a caller sends.
pub fn inc_automation_request_by_path(path: &str, outcome: &str) {
    AUTOMATION_REQUESTS_BY_PATH_TOTAL
        .with_label_values(&[path, outcome])
        .inc();
}

/// Connections dropped before the handshake because the source was
/// outside `automation_allowed_cidrs`.
static AUTOMATION_SOURCE_REFUSED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "automation_source_refused_total",
        "Automation connections refused by the source allowlist",
    )
});

/// Record one source-allowlist refusal on the automation listener.
pub fn inc_automation_source_refused() {
    AUTOMATION_SOURCE_REFUSED_TOTAL.inc();
}

/// Connections dropped because every handshake permit was taken.
static AUTOMATION_REJECTED_CONCURRENT_HANDSHAKES_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "automation_rejected_concurrent_handshakes_total",
        "Automation connections rejected by the concurrent-handshake budget",
    )
});

/// Record one rejection by the global handshake budget.
pub fn inc_automation_rejected_concurrent_handshakes() {
    AUTOMATION_REJECTED_CONCURRENT_HANDSHAKES_TOTAL.inc();
}

/// Connections dropped because their source already held every
/// per-source slot.
static AUTOMATION_REJECTED_PER_SOURCE_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "automation_rejected_per_source_total",
        "Automation connections rejected by the per-source concurrency budget",
    )
});

/// Record one rejection by the per-source concurrency budget.
pub fn inc_automation_rejected_per_source() {
    AUTOMATION_REJECTED_PER_SOURCE_TOTAL.inc();
}

/// Connections dropped because their source exhausted the attempt
/// window.
static AUTOMATION_REJECTED_ATTEMPT_WINDOW_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "automation_rejected_attempt_window_total",
        "Automation connections rejected by the per-source attempt window",
    )
});

/// Record one rejection by the per-source attempt window.
pub fn inc_automation_rejected_attempt_window() {
    AUTOMATION_REJECTED_ATTEMPT_WINDOW_TOTAL.inc();
}

/// `jti` entries evicted from the OIDC replay set because it reached
/// its cap (Story 10.5 AC #4).
static AUTOMATION_OIDC_REPLAY_EVICTIONS_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "automation_oidc_replay_evictions_total",
        "OIDC replay-set entries evicted before their expiry because the set was full",
    )
});

/// Record `count` evictions from the OIDC replay set.
///
/// A value that moves at all is worth an alert: every evicted `jti`
/// was still valid, so the window between the eviction and that
/// token's `exp` is a replay window. A silent eviction would turn a
/// full set into exactly that, which is why the count is here.
pub fn inc_automation_oidc_replay_evictions(count: u64) {
    AUTOMATION_OIDC_REPLAY_EVICTIONS_TOTAL.inc_by(count);
}

/// JWKS fetches by outcome. Labels: outcome.
static AUTOMATION_OIDC_JWKS_FETCH_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    lorica_metrics::register_int_counter_vec(
        "automation_oidc_jwks_fetch_total",
        "OIDC JWKS fetches from registered issuers (outcome=ok|error)",
        &["outcome"],
    )
});

/// Record one JWKS fetch. `outcome` is `ok` or `error`.
pub fn inc_automation_oidc_jwks_fetch(outcome: &str) {
    AUTOMATION_OIDC_JWKS_FETCH_TOTAL
        .with_label_values(&[outcome])
        .inc();
}

/// TLS handshakes on the automation listener that failed or timed out.
static AUTOMATION_TLS_HANDSHAKE_FAILED_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    lorica_metrics::register_int_counter(
        "automation_tls_handshake_failed_total",
        "Automation listener TLS handshakes that failed or timed out",
    )
});

/// Record one failed or timed-out TLS handshake on the automation
/// listener.
pub fn inc_automation_tls_handshake_failed() {
    AUTOMATION_TLS_HANDSHAKE_FAILED_TOTAL.inc();
}

/// The gathered value of one counter series, or 0 when the family or
/// the label set has never been touched. Test seam shared by this
/// module's tests and the automation plane's, which assert on the same
/// registry a Prometheus server reads.
#[cfg(test)]
pub(crate) fn gathered_counter(name: &str, labels: &[(&str, &str)]) -> u64 {
    REGISTRY
        .gather()
        .iter()
        .find(|family| family.name() == name)
        .and_then(|family| {
            family.get_metric().iter().find(|metric| {
                labels.iter().all(|(key, value)| {
                    metric
                        .get_label()
                        .iter()
                        .any(|pair| pair.name() == *key && pair.value() == *value)
                })
            })
        })
        .map_or(0, |metric| metric.get_counter().value() as u64)
}

/// Mirror the gauges the workers own into the supervisor's registry
/// before a scrape encodes it.
///
/// Every gauge here is written by worker-side code the supervisor never
/// runs, so the supervisor's own value is always 0 and the fleet figure
/// only exists in the `MetricsReport`s the aggregator holds.
///
/// `aggregated` is `None` in single-process mode, where the proxy runs
/// in this very process and the gauges already hold the live local
/// values: the function returns without touching them. In worker mode
/// it overwrites them with the fleet figures, each aggregated the way
/// its own semantics demand (max for the capture rule count, sum for
/// both byte reservations; see the setters above).
///
/// This is the same shape as the `active_connections` refresh that
/// [`get_metrics`] does a few lines down, and for the same reason: the
/// value is produced in a process the scrape does not run in.
async fn refresh_worker_gauges(
    aggregated: Option<&std::sync::Arc<crate::workers::AggregatedMetrics>>,
) {
    let Some(agg) = aggregated else {
        return;
    };
    set_capture_rules_active(agg.max_capture_rules_active().await as i64);
    set_capture_inflight_bytes(agg.total_capture_inflight_bytes().await as i64);
    set_waf_body_scan_inflight_bytes(agg.total_waf_body_scan_inflight_bytes().await as i64);
}

/// GET /metrics - Prometheus scrape endpoint.
///
/// Refreshes dynamic gauges (active connections, backend health, cert expiry,
/// system resources) from AppState before encoding.
///
/// In worker mode, first invokes the pipelined `metrics_refresher`
/// (WPAR-7) so per-worker counters are pulled fresh over the RPC
/// channel before the scrape encodes them. The refresher dedups
/// concurrent scrapes internally and has a bounded per-worker
/// timeout, so an unresponsive worker cannot stall a Prometheus poll.
/// A conservative wall-clock timeout (~`refresher budget + margin`)
/// wraps the whole invocation in case the refresher hangs on a
/// supervisor-side lock - we never want /metrics to be the slowest
/// thing a Prometheus scrape waits on.
pub async fn get_metrics(Extension(state): Extension<AppState>) -> impl IntoResponse {
    // WPAR-7 pull-on-scrape: refresh aggregated counters before reading.
    // Wall-clock budget = per-worker timeout (500 ms) + generous margin
    // for scheduling overhead. On timeout we keep the cached state so
    // the scrape still returns something useful.
    if let Some(refresher) = state.metrics_refresher() {
        let _ = tokio::time::timeout(std::time::Duration::from_millis(1_000), refresher()).await;
    }

    // Refresh active connections (aggregated from workers if available)
    let active_conns = if let Some(agg) = state.aggregated_metrics() {
        agg.total_active_connections().await as i64
    } else {
        state
            .active_connections
            .load(std::sync::atomic::Ordering::Relaxed) as i64
    };
    set_active_connections(active_conns);

    refresh_cache_storage();

    // Refresh the traffic-capture gauges from workers. The capture
    // feature runs in the worker processes, so without this the
    // supervisor would report its own two zeros and a dashboard would
    // read as a feature that does not work.
    refresh_worker_gauges(state.aggregated_metrics()).await;

    // Refresh aggregated EWMA scores from workers
    if let Some(agg) = state.aggregated_metrics() {
        for (addr, score) in agg.merged_ewma_scores().await {
            set_ewma_score(&addr, score);
        }
    }

    // Refresh backend health and cert expiry from the store
    if let Ok(store) = state.store.try_lock() {
        if let Ok(backends) = store.list_backends() {
            for b in &backends {
                let health_val = match b.health_status {
                    lorica_config::models::HealthStatus::Healthy => 1.0,
                    lorica_config::models::HealthStatus::Degraded => 0.5,
                    lorica_config::models::HealthStatus::Down => 0.0,
                    lorica_config::models::HealthStatus::Unknown => -1.0,
                };
                set_backend_health(&b.id, &b.address, health_val);
            }
        }
        if let Ok(certs) = store.list_certificates() {
            for c in &certs {
                let days = (c.not_after - chrono::Utc::now()).num_days() as f64;
                set_cert_expiry_days(&c.domain, days);
            }
            // Story 8.5: mirror the resolver's active-domain set from the
            // store so the gauge is meaningful in worker mode too (the
            // supervisor has no resolver). Counts distinct primary + SAN
            // domains across certs referenced by at least one route -
            // the same active-cert filter `reload_cert_resolver` applies.
            if let Ok(routes) = store.list_routes() {
                let active_cert_ids: std::collections::HashSet<String> = routes
                    .iter()
                    .filter_map(|r| r.certificate_id.clone())
                    .collect();
                let active_domains: std::collections::HashSet<String> = certs
                    .iter()
                    .filter(|c| active_cert_ids.contains(&c.id))
                    .flat_map(|c| {
                        std::iter::once(c.domain.to_lowercase())
                            .chain(c.san_domains.iter().map(|s| s.to_lowercase()))
                    })
                    .collect();
                set_cert_resolver_active_domains(active_domains.len() as i64);
            }
        }
    }

    // Refresh system metrics. `sys_cache.refresh()` is sync I/O on
    // /proc (CPU, memory, process) that takes tens of milliseconds
    // on a busy box. Use `tokio::task::block_in_place` so the current
    // worker thread can host other tasks during the sync work instead
    // of stalling the entire reactor for the duration of every
    // /metrics scrape (audit L-8). Multi-threaded runtime required ;
    // Lorica's tokio runtime is multi-threaded by default. The lock
    // itself is brief (no .await crossing) so it stays a tokio Mutex.
    {
        let mut sys_cache = state.system_cache.lock().await;
        let (cpu, mem) = tokio::task::block_in_place(|| {
            sys_cache.refresh();
            (
                sys_cache.cpu_usage_percent() as f64,
                sys_cache.memory_used_bytes() as i64,
            )
        });
        set_system_metrics(cpu, mem);
    }

    // Cluster-plane counters (Story 9.2): delta-synced from the
    // listener atomics right before gathering.
    sync_cluster_plane_metrics();

    // Encode and return
    let encoder = TextEncoder::new();
    let content_type = encoder.format_type().to_string();
    let mut metric_families = REGISTRY.gather();
    // In supervisor mode the requests are timed in the workers, so the
    // latency histogram is theirs, summed.
    if let Some(agg) = state.aggregated_metrics() {
        replace_request_latency_family(&mut metric_families, &agg.merged_request_latency().await);
    }
    let mut buffer = Vec::new();
    if let Err(e) = encoder.encode(&metric_families, &mut buffer) {
        return (
            [(header::CONTENT_TYPE, "text/plain".to_string())],
            format!("metrics encoding failed: {e}").into_bytes(),
        );
    }

    // In supervisor mode, append aggregated worker request/WAF counters
    // (workers have their own Prometheus registries, so the supervisor's
    // counters are empty for these metrics)
    if let Some(agg) = state.aggregated_metrics() {
        let req_counts = agg.merged_request_counts().await;
        if !req_counts.is_empty() {
            buffer.extend_from_slice(
                b"# HELP lorica_http_requests_total Total HTTP requests proxied\n\
                  # TYPE lorica_http_requests_total counter\n",
            );
            for ((route_id, status), count) in &req_counts {
                buffer.extend_from_slice(
                    format!(
                        "lorica_http_requests_total{{route_id=\"{route_id}\",status_code=\"{status}\"}} {count}\n"
                    )
                    .as_bytes(),
                );
            }
        }

        let waf_counts = agg.merged_waf_counts().await;
        if !waf_counts.is_empty() {
            buffer.extend_from_slice(
                b"# HELP lorica_waf_events_total Total WAF events\n\
                  # TYPE lorica_waf_events_total counter\n",
            );
            for ((category, action), count) in &waf_counts {
                buffer.extend_from_slice(
                    format!(
                        "lorica_waf_events_total{{category=\"{category}\",action=\"{action}\"}} {count}\n"
                    )
                    .as_bytes(),
                );
            }
        }
    }

    ([(header::CONTENT_TYPE, content_type)], buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The help a scrape shows names every reason a series can carry,
    /// the one the exit flush added included.
    #[test]
    fn the_notifier_drop_help_names_every_reason() {
        inc_notifier_events_dropped(NotifierDropReason::Exit, 0);
        let families = REGISTRY.gather();
        let family = families
            .iter()
            .find(|family| family.name() == "lorica_notifier_events_dropped_total")
            .expect("the family is registered once a reason is counted");
        for reason in <NotifierDropReason as strum::VariantArray>::VARIANTS {
            assert!(
                family.help().contains(reason.as_str()),
                "{reason:?}: {}",
                family.help()
            );
        }
    }

    /// What a worker ships of its latency histogram is what it
    /// observed: one entry per route, a cumulative count per bound of
    /// the registered histogram, the sum and the count.
    #[test]
    fn the_request_latency_snapshot_is_what_the_process_observed() {
        let route = "snapshot-latency-route";
        let observations = [0.0005, 0.02, 0.02, 7.0];
        for latency in observations {
            record_request(route, 200, latency);
        }

        let snapshot = snapshot_request_latency();
        let latency = snapshot
            .iter()
            .find(|latency| latency.route_id == route)
            .expect("the route was observed");
        let expected: Vec<u64> = HTTP_REQUEST_DURATION_BUCKETS_S
            .iter()
            .map(|bound| observations.iter().filter(|o| *o <= bound).count() as u64)
            .collect();
        assert_eq!(latency.cumulative_counts, expected);
        assert_eq!(latency.count, observations.len() as u64);
        let sum: f64 = observations.iter().sum();
        assert!((latency.sum_seconds - sum).abs() < 1e-9, "{latency:?}");
    }

    fn routes_counted() -> std::collections::HashSet<String> {
        use lorica_metrics::prometheus::core::Collector;
        HTTP_REQUESTS_TOTAL
            .collect()
            .iter()
            .flat_map(|family| family.get_metric())
            .flat_map(|metric| metric.get_label())
            .filter(|pair| pair.name() == ROUTE_ID_LABEL)
            .map(|pair| pair.value().to_string())
            .collect()
    }

    fn routes_timed() -> std::collections::HashSet<String> {
        snapshot_request_latency()
            .into_iter()
            .map(|latency| latency.route_id)
            .collect()
    }

    /// A route the configuration no longer serves leaves both request
    /// families, every status it was answered with included; a served
    /// route and the unmatched label stay. The predicate refuses only
    /// this test's own labels, so the tests running beside it keep
    /// theirs.
    #[test]
    fn a_route_no_longer_served_leaves_the_request_series() {
        let departed = "retain-series-departed-route";
        let served = "retain-series-served-route";
        for route in [departed, served, UNMATCHED_ROUTE_LABEL] {
            record_request(route, 200, 0.01);
            record_request(route, 503, 0.2);
        }

        retain_route_series(|route| route != departed && route != UNMATCHED_ROUTE_LABEL);

        for (family, routes) in [("counted", routes_counted()), ("timed", routes_timed())] {
            assert!(!routes.contains(departed), "{family}: {routes:?}");
            assert!(routes.contains(served), "{family}: {routes:?}");
            assert!(
                routes.contains(UNMATCHED_ROUTE_LABEL),
                "{family}: the unmatched label is no route's and stays: {routes:?}"
            );
        }
    }

    // ---- Traffic-capture gauges under --workers ----

    /// The tests below all drive the process-global gauges the workers
    /// own. Rust runs tests in parallel inside one process, so without
    /// this guard one test's `set_` would land between another's
    /// refresh and its assertion.
    /// A tokio mutex, not a std one: the guard is held across the
    /// `refresh_worker_gauges` await.
    static CAPTURE_GAUGE_TEST_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Record a worker whose capture gauges hold the given values.
    async fn report_capture(
        agg: &crate::workers::AggregatedMetrics,
        worker_id: u32,
        rules_active: u64,
        inflight_bytes: u64,
    ) {
        report_worker_gauges(agg, worker_id, rules_active, inflight_bytes, 0).await;
    }

    /// Record a worker's capture gauges plus its WAF body-scan
    /// reservation.
    async fn report_worker_gauges(
        agg: &crate::workers::AggregatedMetrics,
        worker_id: u32,
        rules_active: u64,
        inflight_bytes: u64,
        waf_body_scan_inflight_bytes: u64,
    ) {
        agg.update_worker(
            worker_id,
            0,
            0,
            0,
            Vec::new(),
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            crate::workers::CaptureGauges {
                rules_active,
                inflight_bytes,
            },
            waf_body_scan_inflight_bytes,
        )
        .await;
    }

    /// The value the named label-less gauge family currently renders in
    /// the encoded scrape, which is what a Prometheus server reads.
    fn rendered_gauge(name: &str) -> Option<f64> {
        REGISTRY
            .gather()
            .iter()
            .find(|family| family.name() == name)
            .and_then(|family| family.get_metric().first().map(|m| m.get_gauge().value()))
    }

    #[tokio::test]
    async fn worker_capture_gauges_reach_the_supervisor_rendering() {
        let _guard = CAPTURE_GAUGE_TEST_GUARD.lock().await;
        // The supervisor's own gauges are zero: the capture feature runs
        // in the workers. This is the state an operator saw on every
        // scrape before the report carried these two fields.
        set_capture_rules_active(0);
        set_capture_inflight_bytes(0);

        let agg = std::sync::Arc::new(crate::workers::AggregatedMetrics::new());
        report_capture(&agg, 0, 4, 2_048).await;
        report_capture(&agg, 1, 4, 6_144).await;

        refresh_worker_gauges(Some(&agg)).await;

        assert_eq!(rendered_gauge("lorica_capture_rules_active"), Some(4.0));
        assert_eq!(
            rendered_gauge("lorica_capture_inflight_bytes"),
            Some(8192.0)
        );
    }

    #[tokio::test]
    async fn capture_rules_active_is_not_summed_across_workers() {
        let _guard = CAPTURE_GAUGE_TEST_GUARD.lock().await;
        set_capture_rules_active(0);

        // Eight workers all compiled the same snapshot of three rules.
        // The node has three rules, not twenty-four.
        let agg = std::sync::Arc::new(crate::workers::AggregatedMetrics::new());
        for worker_id in 0..8 {
            report_capture(&agg, worker_id, 3, 0).await;
        }

        refresh_worker_gauges(Some(&agg)).await;

        assert_eq!(rendered_gauge("lorica_capture_rules_active"), Some(3.0));
    }

    #[tokio::test]
    async fn capture_inflight_bytes_is_summed_across_workers() {
        let _guard = CAPTURE_GAUGE_TEST_GUARD.lock().await;
        set_capture_inflight_bytes(0);

        // Each worker holds its own bytes under its own ceiling, so the
        // node figure is the total.
        let agg = std::sync::Arc::new(crate::workers::AggregatedMetrics::new());
        report_capture(&agg, 0, 1, 1_000).await;
        report_capture(&agg, 1, 1, 2_000).await;
        report_capture(&agg, 2, 1, 3_000).await;

        refresh_worker_gauges(Some(&agg)).await;

        assert_eq!(
            rendered_gauge("lorica_capture_inflight_bytes"),
            Some(6000.0)
        );
    }

    #[tokio::test]
    async fn waf_body_scan_inflight_bytes_is_summed_across_workers() {
        let _guard = CAPTURE_GAUGE_TEST_GUARD.lock().await;
        // The supervisor never buffers a request body, so its own gauge
        // sits at zero and only the reports describe the node. Each
        // worker's reservation is memory held at the same moment, so
        // the node figure is the total.
        set_waf_body_scan_inflight_bytes(0);

        let agg = std::sync::Arc::new(crate::workers::AggregatedMetrics::new());
        report_worker_gauges(&agg, 0, 1, 0, 1_500).await;
        report_worker_gauges(&agg, 1, 1, 0, 2_500).await;
        report_worker_gauges(&agg, 2, 1, 0, 4_000).await;

        refresh_worker_gauges(Some(&agg)).await;

        assert_eq!(
            rendered_gauge("lorica_waf_body_scan_inflight_bytes"),
            Some(8000.0)
        );
    }

    #[tokio::test]
    async fn single_process_mode_keeps_the_local_capture_gauges() {
        let _guard = CAPTURE_GAUGE_TEST_GUARD.lock().await;
        // Without workers the proxy runs in this process and the gauges
        // already hold the live values. `aggregated_metrics()` is None
        // there, and the refresh must leave them exactly as published.
        set_capture_rules_active(7);
        set_capture_inflight_bytes(4_096);
        set_waf_body_scan_inflight_bytes(2_048);

        refresh_worker_gauges(None).await;

        assert_eq!(rendered_gauge("lorica_capture_rules_active"), Some(7.0));
        assert_eq!(
            rendered_gauge("lorica_waf_body_scan_inflight_bytes"),
            Some(2048.0)
        );
        assert_eq!(
            rendered_gauge("lorica_capture_inflight_bytes"),
            Some(4096.0)
        );
    }

    /// Epic 9 close: every cluster family was registered with a
    /// `lorica_` prefix while the registry adds the `lorica` namespace
    /// itself, so `/metrics` exported `lorica_lorica_cluster_*` from
    /// Story 9.2 on and no scrape ever matched the documented names.
    /// Found by the cluster load phase, the first e2e to read one.
    #[test]
    fn cluster_metric_families_carry_the_namespace_once() {
        inc_cluster_config_apply("node-namespace-test", "committed");
        inc_cluster_telemetry_ingested("node-namespace-test", 1);
        inc_cluster_telemetry_lost_to_retention("access", 1);
        let names: Vec<String> = REGISTRY
            .gather()
            .iter()
            .map(|family| family.name().to_string())
            .collect();
        for expected in [
            "lorica_cluster_config_apply_total",
            "lorica_cluster_telemetry_ingested_total",
            "lorica_cluster_telemetry_lost_to_retention_total",
        ] {
            assert!(
                names.iter().any(|n| n == expected),
                "{expected} missing from {names:?}"
            );
        }
        assert!(
            !names.iter().any(|n| n.starts_with("lorica_lorica_")),
            "a family carries the namespace twice: {names:?}"
        );
    }

    #[test]
    fn per_worker_counter_resolver_matches_registered_arity() {
        // Guards the two-sources-of-truth split between each counter's
        // `IntCounterVec::new(opts, &[..labels..])` constructor and
        // `resolve_per_worker_counter`'s hand-written label slice. The
        // two are synced only by a comment: a rename or reorder at the
        // constructor that is not mirrored in the resolver would write
        // to the wrong positional slot or silently drop the entry, with
        // no compile error. For every name in PER_WORKER_COUNTERS this
        // asserts (1) the resolver returns Some, and (2) its label
        // arity matches the live registered counter - a labelled vec
        // accepts a label set of exactly the resolved length (prometheus
        // rejects a wrong cardinality with Err), a scalar resolves to an
        // empty slice.
        use lorica_metrics::CounterTarget;
        for name in PER_WORKER_COUNTERS {
            let Some((labels, target)) = resolve_per_worker_counter(name) else {
                panic!("{name} listed in PER_WORKER_COUNTERS but missing from resolver");
            };
            match target {
                CounterTarget::Vec(counter) => {
                    let probe: Vec<&str> = vec!["x"; labels.len()];
                    assert!(
                        counter.get_metric_with_label_values(&probe).is_ok(),
                        "{name}: resolver arity {} disagrees with the registered counter's label set",
                        labels.len()
                    );
                }
                CounterTarget::Scalar(_) => {
                    assert!(
                        labels.is_empty(),
                        "{name}: label-less scalar must resolve to an empty label slice"
                    );
                }
            }
        }
    }

    #[test]
    fn test_record_request() {
        record_request("route-1", 200, 0.05);
        record_request("route-1", 200, 0.1);
        record_request("route-1", 404, 0.01);
        // Should not panic, counters should increment
    }

    #[test]
    fn test_record_waf_event() {
        record_waf_event("sql_injection", "blocked");
        record_waf_event("xss", "detected");
    }

    #[test]
    fn test_set_backend_health() {
        set_backend_health("b1", "10.0.0.1:8080", 1.0);
        set_backend_health("b1", "10.0.0.1:8080", 0.0);
    }

    #[test]
    fn test_set_cert_expiry() {
        set_cert_expiry_days("example.com", 30.0);
        set_cert_expiry_days("example.com", 7.0);
    }

    #[test]
    fn test_set_system_metrics() {
        set_system_metrics(45.5, 1024 * 1024 * 512);
    }

    #[test]
    fn test_set_active_connections() {
        set_active_connections(42);
        set_active_connections(0);
    }

    #[test]
    fn test_metrics_encode() {
        record_request("test-encode", 200, 0.001);
        let encoder = TextEncoder::new();
        let families = REGISTRY.gather();
        let mut buf = Vec::new();
        encoder
            .encode(&families, &mut buf)
            .expect("test setup: encode metrics");
        let text = String::from_utf8(buf).expect("test setup: metrics output is UTF-8");
        assert!(text.contains("lorica_http_requests_total"));
        assert!(text.contains("test-encode"));
    }

    #[test]
    fn test_inc_geoip_block_increments_counter() {
        // Story 2.5 coverage: exercise the counter through its public
        // entry point and scrape the Prometheus text format to prove
        // the (route_id, country, mode) triple actually shows up.
        // Use unique-per-test label values so this case does not race
        // with other tests reading from the shared REGISTRY.
        inc_geoip_block("metrics-test-rt", "ZZ", "denylist");
        inc_geoip_block("metrics-test-rt", "ZZ", "denylist");
        inc_geoip_block("metrics-test-rt", "ZZ", "allowlist");

        let encoder = TextEncoder::new();
        let families = REGISTRY.gather();
        let mut buf = Vec::new();
        encoder
            .encode(&families, &mut buf)
            .expect("test setup: encode metrics");
        let text = String::from_utf8(buf).expect("test setup: metrics output is UTF-8");

        // Both label combos must be present, and the denylist count
        // must be 2 (two inc calls above).
        let deny_line = text
            .lines()
            .find(|l| {
                l.starts_with("lorica_geoip_block_total{")
                    && l.contains("route_id=\"metrics-test-rt\"")
                    && l.contains("country=\"ZZ\"")
                    && l.contains("mode=\"denylist\"")
            })
            .unwrap_or_else(|| panic!("denylist counter missing. text=\n{text}"));
        let allow_line = text
            .lines()
            .find(|l| {
                l.starts_with("lorica_geoip_block_total{")
                    && l.contains("route_id=\"metrics-test-rt\"")
                    && l.contains("country=\"ZZ\"")
                    && l.contains("mode=\"allowlist\"")
            })
            .unwrap_or_else(|| panic!("allowlist counter missing. text=\n{text}"));

        let deny_val: u64 = deny_line
            .split_whitespace()
            .next_back()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("denylist value unparseable: {deny_line}"));
        let allow_val: u64 = allow_line
            .split_whitespace()
            .next_back()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("allowlist value unparseable: {allow_line}"));
        assert_eq!(deny_val, 2, "expected 2 denylist increments");
        assert_eq!(allow_val, 1, "expected 1 allowlist increment");
    }

    #[test]
    fn test_snapshot_then_apply_aggregates_across_workers() {
        // Two workers both increment the same counter. The
        // supervisor's apply_worker_generic_counters should
        // eventually produce `a + b` at the supervisor label
        // combo. Uses unique-per-test label values so we do not
        // race other tests on the shared REGISTRY.
        reset_generic_counter_snapshot_for_test();

        // Worker 1 pretends to have incremented 3 times.
        apply_worker_generic_counters(
            1,
            &[(
                "lorica_bot_challenge_total".to_string(),
                vec![
                    ("route_id".to_string(), "agg-test-rt".to_string()),
                    ("mode".to_string(), "cookie".to_string()),
                    ("outcome".to_string(), "shown".to_string()),
                ],
                3,
            )],
        );
        // Worker 2 pretends to have incremented 5 times.
        apply_worker_generic_counters(
            2,
            &[(
                "lorica_bot_challenge_total".to_string(),
                vec![
                    ("route_id".to_string(), "agg-test-rt".to_string()),
                    ("mode".to_string(), "cookie".to_string()),
                    ("outcome".to_string(), "shown".to_string()),
                ],
                5,
            )],
        );

        // Supervisor's vec must now show 3 + 5 = 8 at that label.
        let v = BOT_CHALLENGE_TOTAL
            .with_label_values(&["agg-test-rt", "cookie", "shown"])
            .get();
        assert_eq!(v, 8, "supervisor should see aggregated count");

        // Worker 1 sends a new snapshot with a bigger value (4).
        // Only the DELTA (4 - 3 = 1) is applied, not the full 4.
        apply_worker_generic_counters(
            1,
            &[(
                "lorica_bot_challenge_total".to_string(),
                vec![
                    ("route_id".to_string(), "agg-test-rt".to_string()),
                    ("mode".to_string(), "cookie".to_string()),
                    ("outcome".to_string(), "shown".to_string()),
                ],
                4,
            )],
        );
        let v = BOT_CHALLENGE_TOTAL
            .with_label_values(&["agg-test-rt", "cookie", "shown"])
            .get();
        assert_eq!(v, 9, "apply should be delta-based, not replace");

        // A regressed worker snapshot (worker crashes + restarts
        // at 0) must NOT decrement the counter. Prometheus
        // counters can't go down; we just skip the delta.
        apply_worker_generic_counters(
            1,
            &[(
                "lorica_bot_challenge_total".to_string(),
                vec![
                    ("route_id".to_string(), "agg-test-rt".to_string()),
                    ("mode".to_string(), "cookie".to_string()),
                    ("outcome".to_string(), "shown".to_string()),
                ],
                0,
            )],
        );
        let v = BOT_CHALLENGE_TOTAL
            .with_label_values(&["agg-test-rt", "cookie", "shown"])
            .get();
        assert_eq!(
            v, 9,
            "regressed snapshot must not decrement supervisor counter"
        );

        // Forgetting worker 2 clears its snapshot - but the
        // supervisor counter stays where it is (Prometheus
        // counters can't decrement). A later worker 2 snapshot
        // will therefore push full value again as new delta.
        forget_worker_generic_counters(2);
        apply_worker_generic_counters(
            2,
            &[(
                "lorica_bot_challenge_total".to_string(),
                vec![
                    ("route_id".to_string(), "agg-test-rt".to_string()),
                    ("mode".to_string(), "cookie".to_string()),
                    ("outcome".to_string(), "shown".to_string()),
                ],
                7,
            )],
        );
        let v = BOT_CHALLENGE_TOTAL
            .with_label_values(&["agg-test-rt", "cookie", "shown"])
            .get();
        // Before forget: 4 (w1) + 5 (w2) = 9.
        // After forget + w2 resend 7: 4 + 5 + 7 = 16 (the
        // forget wiped w2's prev=5 so the full 7 reappears as
        // delta). This is the correct semantics - a crashed
        // worker's counts are NOT lost at the supervisor.
        assert_eq!(v, 16);
    }

    #[test]
    fn test_ai_bot_counters_aggregate_across_workers() {
        // Story 8.2 audit fix: the AI-bot counters must reach the
        // supervisor's registry in worker mode. Exercises both a
        // 3-label IntCounterVec (ai_bot_total) and the label-less
        // IntCounter scalar (ai_bot_rdns_unavailable_total).
        reset_generic_counter_snapshot_for_test();

        // ai_bot_total{crawler,route_id,action} from two workers.
        for (wid, val) in [(11u32, 2u64), (12u32, 3u64)] {
            apply_worker_generic_counters(
                wid,
                &[(
                    "lorica_ai_bot_total".to_string(),
                    vec![
                        ("crawler".to_string(), "CCBot".to_string()),
                        ("route_id".to_string(), "ai-agg-rt".to_string()),
                        ("action".to_string(), "deny".to_string()),
                    ],
                    val,
                )],
            );
        }
        let v = AI_BOT_TOTAL
            .with_label_values(&["CCBot", "ai-agg-rt", "deny"])
            .get();
        assert_eq!(v, 5, "ai_bot_total must aggregate across workers");

        // Label-less scalar: ai_bot_rdns_unavailable_total. Wire form
        // carries an empty label set.
        let before = AI_BOT_RDNS_UNAVAILABLE_TOTAL.get();
        apply_worker_generic_counters(
            11,
            &[(
                "lorica_ai_bot_rdns_unavailable_total".to_string(),
                Vec::new(),
                4,
            )],
        );
        apply_worker_generic_counters(
            12,
            &[(
                "lorica_ai_bot_rdns_unavailable_total".to_string(),
                Vec::new(),
                6,
            )],
        );
        assert_eq!(
            AI_BOT_RDNS_UNAVAILABLE_TOTAL.get(),
            before + 10,
            "label-less rdns-unavailable scalar must aggregate across workers"
        );
    }

    #[test]
    fn the_proxy_protocol_counters_aggregate_across_workers() {
        // Story 12.8 D-j: the header is read in the worker listeners, so
        // the supervisor's /metrics sees only what the workers ship. Two
        // workers each report both counters; the supervisor holds the sum
        // under the same labels, whatever order the wire carries them in.
        let accepted_before = proxy_protocol_accepted_value("https", "v2");
        let refused_before = proxy_protocol_refused_value("http", "untrusted_peer");
        for (worker, accepted, refused) in [(41u32, 3u64, 1u64), (42u32, 4u64, 2u64)] {
            apply_worker_generic_counters(
                worker,
                &[
                    (
                        "lorica_proxy_protocol_accepted_total".to_string(),
                        vec![
                            ("kind".to_string(), "v2".to_string()),
                            ("listener".to_string(), "https".to_string()),
                        ],
                        accepted,
                    ),
                    (
                        "lorica_proxy_protocol_refused_total".to_string(),
                        vec![
                            ("listener".to_string(), "http".to_string()),
                            ("reason".to_string(), "untrusted_peer".to_string()),
                        ],
                        refused,
                    ),
                ],
            );
        }
        assert_eq!(
            proxy_protocol_accepted_value("https", "v2"),
            accepted_before + 7
        );
        assert_eq!(
            proxy_protocol_refused_value("http", "untrusted_peer"),
            refused_before + 3
        );
    }

    #[test]
    fn a_worker_ships_the_proxy_protocol_counters_it_moved() {
        // The snapshot side: a counter this process moved is on the wire
        // under its full name, so the supervisor's apply above is fed.
        inc_proxy_protocol_refused("https", "snapshot-test-reason");
        let shipped = snapshot_per_worker_counters();
        assert!(
            shipped.iter().any(|(name, labels, value)| {
                name == "lorica_proxy_protocol_refused_total"
                    && *value >= 1
                    && labels
                        .iter()
                        .any(|(k, v)| k == "reason" && v == "snapshot-test-reason")
            }),
            "{shipped:?}"
        );
    }

    #[test]
    fn the_waf_auto_ban_uncounted_counter_ships_and_aggregates_across_workers() {
        // Only workers write the shared auto-ban table, so a refusal is
        // seen on the supervisor's /metrics only through the shipped
        // snapshot: the worker side must put it on the wire, the
        // supervisor side must sum it across workers.
        inc_waf_auto_ban_uncounted();
        let shipped = snapshot_per_worker_counters();
        assert!(
            shipped.iter().any(|(name, labels, value)| {
                name == "lorica_waf_auto_ban_uncounted_total" && labels.is_empty() && *value >= 1
            }),
            "{shipped:?}"
        );
        let before = WAF_AUTO_BAN_UNCOUNTED_TOTAL.get();
        for (worker, uncounted) in [(51u32, 2u64), (52u32, 3u64)] {
            apply_worker_generic_counters(
                worker,
                &[(
                    "lorica_waf_auto_ban_uncounted_total".to_string(),
                    Vec::new(),
                    uncounted,
                )],
            );
        }
        assert_eq!(WAF_AUTO_BAN_UNCOUNTED_TOTAL.get(), before + 5);
    }

    #[test]
    fn the_rate_limit_auto_ban_uncounted_counter_ships_and_aggregates_across_workers() {
        inc_rate_limit_auto_ban_uncounted();
        let shipped = snapshot_per_worker_counters();
        assert!(
            shipped.iter().any(|(name, labels, value)| {
                name == "lorica_rate_limit_auto_ban_uncounted_total"
                    && labels.is_empty()
                    && *value >= 1
            }),
            "{shipped:?}"
        );
        let before = RATE_LIMIT_AUTO_BAN_UNCOUNTED_TOTAL.get();
        for (worker, uncounted) in [(61u32, 4u64), (62u32, 1u64)] {
            apply_worker_generic_counters(
                worker,
                &[(
                    "lorica_rate_limit_auto_ban_uncounted_total".to_string(),
                    Vec::new(),
                    uncounted,
                )],
            );
        }
        assert_eq!(RATE_LIMIT_AUTO_BAN_UNCOUNTED_TOTAL.get(), before + 5);
    }

    #[test]
    fn test_snapshot_emits_only_non_zero() {
        // Snapshot should skip counter entries that have never
        // been incremented - that keeps the RPC payload small
        // under steady state.
        inc_bot_challenge("snapshot-test", "javascript", "passed");
        let snap = snapshot_per_worker_counters();
        let hit = snap.iter().find(|(n, pairs, _)| {
            n == "lorica_bot_challenge_total" && pairs.iter().any(|(_, v)| v == "snapshot-test")
        });
        assert!(
            hit.is_some(),
            "incremented counter should appear in snapshot"
        );
        // None of the entries should have value 0 - that's the
        // skip-zero-entries guard.
        for (_, _, v) in &snap {
            assert!(*v > 0, "snapshot must not emit zero entries");
        }
    }

    #[test]
    fn a_removed_pending_ocsp_series_leaves_the_scrape() {
        let scrape = || -> String {
            let mut buf = Vec::new();
            TextEncoder::new()
                .encode(&REGISTRY.gather(), &mut buf)
                .expect("test setup: encode metrics");
            String::from_utf8(buf).expect("test setup: metrics output is UTF-8")
        };
        set_cert_resolver_pending_ocsp_seconds("pruned.example.com", 5.0);
        assert!(scrape().contains("domain=\"pruned.example.com\""));
        remove_cert_resolver_pending_ocsp_seconds("pruned.example.com");
        assert!(!scrape().contains("domain=\"pruned.example.com\""));
        remove_cert_resolver_pending_ocsp_seconds("never-set.example.com");
    }

    #[test]
    fn test_bounded_labels() {
        // Simulate high-cardinality attack: many different route_ids
        // With route_id (not hostname), this is bounded by DB routes
        for i in 0..10 {
            record_request(&format!("route-{i}"), 200, 0.01);
        }
        // Should not OOM - labels are bounded by actual routes
        let encoder = TextEncoder::new();
        let families = REGISTRY.gather();
        let mut buf = Vec::new();
        encoder
            .encode(&families, &mut buf)
            .expect("test setup: encode metrics");
        assert!(!buf.is_empty());
    }

    // ---- Automation plane (Story 10.4 AC #10) ----

    #[test]
    fn the_automation_listener_counters_each_move_on_their_own_path() {
        // The accept loop that owns these needs a bound socket, so the
        // registrations are exercised through their entry points: each
        // family exists, carries the documented name, and moves by one.
        let before = [
            gathered_counter("lorica_automation_source_refused_total", &[]),
            gathered_counter(
                "lorica_automation_rejected_concurrent_handshakes_total",
                &[],
            ),
            gathered_counter("lorica_automation_rejected_per_source_total", &[]),
            gathered_counter("lorica_automation_rejected_attempt_window_total", &[]),
            gathered_counter("lorica_automation_tls_handshake_failed_total", &[]),
        ];
        inc_automation_source_refused();
        inc_automation_rejected_concurrent_handshakes();
        inc_automation_rejected_per_source();
        inc_automation_rejected_attempt_window();
        inc_automation_tls_handshake_failed();
        let after = [
            gathered_counter("lorica_automation_source_refused_total", &[]),
            gathered_counter(
                "lorica_automation_rejected_concurrent_handshakes_total",
                &[],
            ),
            gathered_counter("lorica_automation_rejected_per_source_total", &[]),
            gathered_counter("lorica_automation_rejected_attempt_window_total", &[]),
            gathered_counter("lorica_automation_tls_handshake_failed_total", &[]),
        ];
        for (index, (b, a)) in before.iter().zip(after.iter()).enumerate() {
            assert_eq!(*a, b + 1, "listener counter {index} must move by one");
        }
    }

    #[test]
    fn the_automation_environment_gauge_renders_both_states() {
        set_automation_environments(3, 1);
        let families = REGISTRY.gather();
        let family = families
            .iter()
            .find(|family| family.name() == "lorica_automation_environments")
            .expect("the gauge family is registered");
        let states: Vec<&str> = family
            .get_metric()
            .iter()
            .flat_map(|metric| metric.get_label().iter().map(|pair| pair.value()))
            .collect();
        assert!(states.contains(&"active"), "states rendered: {states:?}");
        assert!(states.contains(&"expired"), "states rendered: {states:?}");
    }

    // ---- Log-store gauge (lorica_log_store_up) ----

    /// The gauge, the local state and the per-worker map are process
    /// globals the tests below all drive.
    static LOG_STORE_GAUGE_TEST_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The rendered value of the `lorica_log_store_up` series with these
    /// labels, `None` when the series is absent.
    fn rendered_log_store_up(role: &str, worker_id: &str) -> Option<f64> {
        REGISTRY
            .gather()
            .iter()
            .find(|family| family.name() == "lorica_log_store_up")
            .and_then(|family| {
                family
                    .get_metric()
                    .iter()
                    .find(|metric| {
                        let labels = metric.get_label();
                        labels
                            .iter()
                            .any(|pair| pair.name() == "role" && pair.value() == role)
                            && labels
                                .iter()
                                .any(|pair| pair.name() == "worker_id" && pair.value() == worker_id)
                    })
                    .map(|metric| metric.get_gauge().value())
            })
    }

    #[test]
    fn the_log_store_gauge_follows_the_process_state() {
        let _guard = LOG_STORE_GAUGE_TEST_GUARD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        set_log_store_up("supervisor", false);
        assert_eq!(rendered_log_store_up("supervisor", ""), Some(0.0));
        assert_eq!(
            snapshot_log_store_up(),
            Some(("lorica_log_store_up".to_string(), Vec::new(), 0))
        );

        set_log_store_up("supervisor", true);
        assert_eq!(rendered_log_store_up("supervisor", ""), Some(1.0));
        assert_eq!(
            snapshot_log_store_up(),
            Some(("lorica_log_store_up".to_string(), Vec::new(), 1))
        );
    }

    #[test]
    fn a_worker_log_store_state_reaches_the_supervisor_scrape_and_outlives_its_restart() {
        let _guard = LOG_STORE_GAUGE_TEST_GUARD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        const WORKER: u32 = 9_101;
        let down = ("lorica_log_store_up".to_string(), Vec::new(), 0);
        apply_worker_generic_counters(WORKER, std::slice::from_ref(&down));
        assert_eq!(rendered_log_store_up("worker", "9101"), Some(0.0));
        assert!(workers_without_log_store().contains(&WORKER));

        // A second report of the same state is the same gauge value,
        // not an accumulation, which is what a counter delta would give.
        apply_worker_generic_counters(WORKER, std::slice::from_ref(&down));
        assert_eq!(rendered_log_store_up("worker", "9101"), Some(0.0));

        let up = ("lorica_log_store_up".to_string(), Vec::new(), 1);
        apply_worker_generic_counters(WORKER, std::slice::from_ref(&up));
        assert_eq!(rendered_log_store_up("worker", "9101"), Some(1.0));
        assert!(!workers_without_log_store().contains(&WORKER));

        apply_worker_generic_counters(WORKER, std::slice::from_ref(&down));
        forget_worker_generic_counters(WORKER);
        assert_eq!(rendered_log_store_up("worker", "9101"), None);
        assert!(
            workers_without_log_store().contains(&WORKER),
            "a restart is not a recovery: the last report stands until the next one"
        );

        // The replacement reports, and only that decides.
        apply_worker_generic_counters(WORKER, &[up]);
        assert!(!workers_without_log_store().contains(&WORKER));
        assert_eq!(rendered_log_store_up("worker", "9101"), Some(1.0));
    }

    #[test]
    fn a_healthy_worker_restarting_is_not_an_outage() {
        let _guard = LOG_STORE_GAUGE_TEST_GUARD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        const WORKER: u32 = 9_102;
        let up = ("lorica_log_store_up".to_string(), Vec::new(), 1);
        apply_worker_generic_counters(WORKER, std::slice::from_ref(&up));
        forget_worker_generic_counters(WORKER);
        assert!(!workers_without_log_store().contains(&WORKER));
    }

    // ---- Per-worker gauges (lorica_log_sink_up) ----

    /// The rendered `lorica_log_sink_up` of `sink`, `None` without a
    /// series.
    fn rendered_log_sink_up(sink: &str) -> Option<f64> {
        REGISTRY
            .gather()
            .iter()
            .find(|family| family.name() == "lorica_log_sink_up")
            .and_then(|family| {
                family
                    .get_metric()
                    .iter()
                    .find(|metric| {
                        metric
                            .get_label()
                            .iter()
                            .any(|pair| pair.name() == "sink" && pair.value() == sink)
                    })
                    .map(|metric| metric.get_gauge().value())
            })
    }

    /// One worker's report entry for `sink`, in the wire shape a worker's
    /// [`snapshot_per_worker_gauges`] produces.
    fn sink_report(sink: &str, up: bool) -> GenericCounterTuple {
        (
            LOG_SINK_UP.name().to_string(),
            vec![("sink".to_string(), sink.to_string())],
            u64::from(up),
        )
    }

    #[test]
    fn the_sink_gauge_reads_down_when_one_process_is_down_and_a_dead_worker_stands() {
        // A label no other test publishes, so the process-global gauge is
        // this test's alone.
        const SINK: &str = "c2-test-sink";
        set_log_sink_up(SINK, true);
        assert_eq!(rendered_log_sink_up(SINK), Some(1.0));
        assert!(snapshot_per_worker_gauges().contains(&sink_report(SINK, true)));

        apply_worker_generic_counters(9_201, &[sink_report(SINK, true)]);
        apply_worker_generic_counters(9_202, &[sink_report(SINK, false)]);
        assert_eq!(
            rendered_log_sink_up(SINK),
            Some(0.0),
            "min across processes"
        );

        forget_worker_generic_counters(9_202);
        assert_eq!(
            rendered_log_sink_up(SINK),
            Some(0.0),
            "a dead worker's last value stands until its replacement reports"
        );
        apply_worker_generic_counters(9_202, &[sink_report(SINK, true)]);
        assert_eq!(rendered_log_sink_up(SINK), Some(1.0));

        set_log_sink_up(SINK, false);
        assert_eq!(
            rendered_log_sink_up(SINK),
            Some(0.0),
            "the supervisor's own"
        );
        assert!(snapshot_per_worker_gauges().contains(&sink_report(SINK, false)));

        clear_log_sink_up(SINK);
        apply_worker_generic_counters(9_201, &[]);
        apply_worker_generic_counters(9_202, &[]);
        assert_eq!(rendered_log_sink_up(SINK), None, "no process configures it");
    }

    #[test]
    fn the_cache_memory_of_a_process_reaches_its_report() {
        let refused = CACHE_STORAGE_FULL_TOTAL.get();
        // A total, read again and again.
        for refusals in [2, 2, 5] {
            record_cache_storage(CacheStorageUse {
                body_bytes: 4096,
                refusals,
            });
        }
        assert_eq!(CACHE_STORAGE_FULL_TOTAL.get(), refused + 5);
        let held = ("lorica_cache_body_bytes".to_string(), vec![], 4096);
        assert!(snapshot_per_worker_gauges().contains(&held));
        assert!(snapshot_per_worker_counters()
            .iter()
            .any(|(name, _, value)| name == "lorica_cache_storage_full_total" && *value >= 5));
    }

    #[test]
    fn no_per_worker_gauge_rides_the_counter_machinery() {
        for gauge in PER_WORKER_GAUGES {
            assert!(
                !PER_WORKER_COUNTERS.contains(&gauge.name()),
                "{} is a gauge",
                gauge.name()
            );
            assert!(resolve_per_worker_counter(gauge.name()).is_none());
        }
    }
}
