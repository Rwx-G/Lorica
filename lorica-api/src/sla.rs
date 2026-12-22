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

//! Read and configure SLA windows, raw buckets, and CSV/JSON exports per
//! route and per stream.
//!
//! On a control plane the three reads (overview, per-route windows,
//! raw buckets) and the active-probe windows in `probes.rs` accept
//! `?node=<node_id>` (Story 9.7 AC #5, Epic 9 close): the figures are
//! then ONE follower's own, computed on that follower over its cluster
//! session and served here unchanged. Nothing fans in for SLA, and
//! nothing is aggregated: a fleet percentile is not a function of
//! per-node percentiles, so the page shows one node at a time. The
//! three stream reads (overview, per-stream windows, raw buckets) take
//! it the same way since Story 12.9 Lot G, the pull marked as a stream
//! pull.

use axum::response::IntoResponse;
use axum::Extension;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use lorica_cluster::messages::{
    SlaBucketRow, SlaPull, SlaPullAck, SlaSummaryRow, StreamSlaBucketRow, StreamSlaSummaryRow,
};
use lorica_config::models::{
    Role, Route, SlaBucket, SlaSummary, StreamSlaBucket, StreamSlaSummary,
};
use serde::Deserialize;

use crate::db::db_blocking;
use crate::error::{json_data, ApiError};
use crate::extract::{JsonBody, PathParams, QueryParams};
use crate::middleware::auth::Session;
use crate::server::AppState;

/// `?node=` on an SLA read. Absent or empty: this node's own figures.
#[derive(Deserialize)]
pub struct NodeQuery {
    /// A follower's node id, on a control plane.
    pub node: Option<String>,
}

/// Which node a read is for, or `None` for this one.
fn foreign_node(node: &Option<String>) -> Option<&str> {
    node.as_deref().filter(|n| !n.is_empty())
}

/// Read one follower's SLA over the cluster plane (Story 9.7 AC #5).
///
/// Operator floor, like every other fleet read since the Epic 9
/// close; 409 off a control plane; 409 with the reason when the node
/// holds no session or refused, because the honest answer to "what
/// does that node measure" when it cannot be asked is not an empty
/// chart.
pub(crate) async fn pull_from_node(
    state: &AppState,
    session: &Session,
    node: &str,
    pull: SlaPull,
) -> Result<SlaPullAck, ApiError> {
    if session.role < Role::Operator {
        return Err(ApiError::Forbidden(
            "another node's SLA is a fleet read: Operator or above".into(),
        ));
    }
    let control = crate::cluster::control_plane_for_reads(state)?;
    control
        .sla_pull(node, pull)
        .await
        .map_err(|e| ApiError::Conflict(format!("node {node}: {e}")))
}

/// Answer a [`SlaPull`] over `store`: what the FOLLOWER runs. Kept in
/// this crate so the same code serves the local handlers and the
/// proxied read, and so it is testable without a cluster.
///
/// # Errors
///
/// The store's error text, or `route ... not found` for a route this
/// node does not hold (a control plane may ask about a route the
/// follower's selector excluded).
pub fn answer_sla_pull(
    store: &lorica_config::ConfigStore,
    pull: &SlaPull,
) -> Result<SlaPullAck, String> {
    if pull.streams {
        return answer_stream_sla_pull(store, pull);
    }
    let now = Utc::now();
    if pull.route_id.is_empty() {
        let routes = store.list_routes().map_err(|e| e.to_string())?;
        let mut summaries = Vec::with_capacity(routes.len() * 2);
        let from_1h = now - Duration::hours(1);
        let from_24h = now - Duration::hours(24);
        for route in &routes {
            for (from, window) in [(from_1h, "1h"), (from_24h, "24h")] {
                let summary = store
                    .compute_sla_summary(&route.id, &from, &now, window, &pull.source)
                    .map_err(|e| e.to_string())?;
                summaries.push(summary_to_wire(&summary));
            }
        }
        return Ok(SlaPullAck {
            summaries,
            ..SlaPullAck::default()
        });
    }
    store
        .get_route(&pull.route_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("route {} not found on this node", pull.route_id))?;
    if pull.buckets {
        let from = parse_rfc3339(&pull.from).unwrap_or_else(|| now - Duration::hours(24));
        let to = parse_rfc3339(&pull.to).unwrap_or(now);
        let buckets = store
            .query_sla_buckets(&pull.route_id, &from, &to, &pull.source)
            .map_err(|e| e.to_string())?;
        return Ok(SlaPullAck {
            buckets: buckets.iter().map(bucket_to_wire).collect(),
            ..SlaPullAck::default()
        });
    }
    let summaries = lorica_bench::results::compute_all_windows(store, &pull.route_id, &pull.source)
        .map_err(|e| e.to_string())?;
    Ok(SlaPullAck {
        summaries: summaries.iter().map(summary_to_wire).collect(),
        ..SlaPullAck::default()
    })
}

/// The stream half of [`answer_sla_pull`] (Story 12.9 D-g): the same
/// reads the local stream handlers make, the answer marked as a stream
/// answer so the control plane can tell it from an old follower's.
fn answer_stream_sla_pull(
    store: &lorica_config::ConfigStore,
    pull: &SlaPull,
) -> Result<SlaPullAck, String> {
    let answer = |stream_summaries: Vec<StreamSlaSummaryRow>,
                  stream_buckets: Vec<StreamSlaBucketRow>| SlaPullAck {
        stream_summaries,
        stream_buckets,
        streams: true,
        ..SlaPullAck::default()
    };
    if pull.stream_id.is_empty() {
        let overview = stream_sla_overview_rows(store, &OVERVIEW_WINDOWS, 0, usize::MAX)
            .map_err(|e| e.to_string())?;
        return Ok(answer(
            overview.iter().map(stream_summary_to_wire).collect(),
            Vec::new(),
        ));
    }
    store
        .get_stream(&pull.stream_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("stream {} not found on this node", pull.stream_id))?;
    if pull.buckets {
        let now = Utc::now();
        let from = parse_rfc3339(&pull.from).unwrap_or_else(|| now - Duration::hours(24));
        let to = parse_rfc3339(&pull.to).unwrap_or(now);
        let buckets = store
            .query_stream_sla_buckets(&pull.stream_id, &from, &to, &pull.source)
            .map_err(|e| e.to_string())?;
        return Ok(answer(
            Vec::new(),
            buckets.iter().map(stream_bucket_to_wire).collect(),
        ));
    }
    let summaries =
        lorica_bench::results::compute_all_stream_windows(store, &pull.stream_id, &pull.source)
            .map_err(|e| e.to_string())?;
    Ok(answer(
        summaries.iter().map(stream_summary_to_wire).collect(),
        Vec::new(),
    ))
}

/// Read one follower's stream SLA over the cluster plane (Story 12.9
/// D-g): [`pull_from_node`] with the pull marked as a stream pull, and
/// the answer refused unless the follower answered it as one. A
/// follower before 1.11.0 reads the pull as its route overview and
/// answers that; serving it would show an empty stream chart for a node
/// that was never asked, so the answer is a 409 naming the cause.
async fn pull_streams_from_node(
    state: &AppState,
    session: &Session,
    node: &str,
    pull: SlaPull,
) -> Result<SlaPullAck, ApiError> {
    let pull = SlaPull {
        streams: true,
        ..pull
    };
    stream_answer_of(node, pull_from_node(state, session, node, pull).await?)
}

/// `ack` when the follower answered a stream pull as one.
fn stream_answer_of(node: &str, ack: SlaPullAck) -> Result<SlaPullAck, ApiError> {
    if ack.streams {
        Ok(ack)
    } else {
        Err(ApiError::Conflict(format!(
            "node {node} runs a release that reports no stream SLA"
        )))
    }
}

/// The API stream summary, field for field, onto the wire.
pub fn stream_summary_to_wire(s: &StreamSlaSummary) -> StreamSlaSummaryRow {
    let StreamSlaSummary {
        stream_id,
        window,
        judged_count,
        success_count,
        failure_count,
        sla_pct,
        avg_connect_latency_ms,
        p50_connect_latency_ms,
        p95_connect_latency_ms,
        p99_connect_latency_ms,
        target_pct,
        meets_target,
    } = s.clone();
    StreamSlaSummaryRow {
        stream_id,
        window,
        judged_count,
        success_count,
        failure_count,
        sla_pct,
        avg_connect_latency_ms,
        p50_connect_latency_ms,
        p95_connect_latency_ms,
        p99_connect_latency_ms,
        target_pct,
        meets_target,
    }
}

/// The wire stream summary back into the API struct.
pub fn stream_summary_from_wire(r: StreamSlaSummaryRow) -> StreamSlaSummary {
    let StreamSlaSummaryRow {
        stream_id,
        window,
        judged_count,
        success_count,
        failure_count,
        sla_pct,
        avg_connect_latency_ms,
        p50_connect_latency_ms,
        p95_connect_latency_ms,
        p99_connect_latency_ms,
        target_pct,
        meets_target,
    } = r;
    StreamSlaSummary {
        stream_id,
        window,
        judged_count,
        success_count,
        failure_count,
        sla_pct,
        avg_connect_latency_ms,
        p50_connect_latency_ms,
        p95_connect_latency_ms,
        p99_connect_latency_ms,
        target_pct,
        meets_target,
    }
}

/// The API stream bucket, field for field, onto the wire. The row id
/// is this node's and travels nowhere.
pub fn stream_bucket_to_wire(b: &StreamSlaBucket) -> StreamSlaBucketRow {
    let StreamSlaBucket {
        id: _,
        stream_id,
        bucket_start,
        source,
        judged_count,
        success_count,
        failure_count,
        connected_count,
        connect_latency_sum_ms,
        connect_latency_min_ms,
        connect_latency_max_ms,
        connect_latency_p50_ms,
        connect_latency_p95_ms,
        connect_latency_p99_ms,
        cfg_target_pct,
        cfg_max_connect_latency_ms,
    } = b.clone();
    StreamSlaBucketRow {
        stream_id,
        bucket_start: bucket_start.to_rfc3339(),
        source,
        judged_count,
        success_count,
        failure_count,
        connected_count,
        connect_latency_sum_ms,
        connect_latency_min_ms,
        connect_latency_max_ms,
        connect_latency_p50_ms,
        connect_latency_p95_ms,
        connect_latency_p99_ms,
        cfg_target_pct,
        cfg_max_connect_latency_ms,
    }
}

/// The wire stream bucket back into the API struct.
///
/// # Errors
///
/// A `bucket_start` that is not RFC 3339, as [`bucket_from_wire`].
pub fn stream_bucket_from_wire(r: StreamSlaBucketRow) -> Result<StreamSlaBucket, String> {
    let StreamSlaBucketRow {
        stream_id,
        bucket_start,
        source,
        judged_count,
        success_count,
        failure_count,
        connected_count,
        connect_latency_sum_ms,
        connect_latency_min_ms,
        connect_latency_max_ms,
        connect_latency_p50_ms,
        connect_latency_p95_ms,
        connect_latency_p99_ms,
        cfg_target_pct,
        cfg_max_connect_latency_ms,
    } = r;
    let bucket_start = parse_rfc3339(&bucket_start)
        .ok_or_else(|| format!("bucket_start {bucket_start:?} is not RFC 3339"))?;
    Ok(StreamSlaBucket {
        id: None,
        stream_id,
        bucket_start,
        source,
        judged_count,
        success_count,
        failure_count,
        connected_count,
        connect_latency_sum_ms,
        connect_latency_min_ms,
        connect_latency_max_ms,
        connect_latency_p50_ms,
        connect_latency_p95_ms,
        connect_latency_p99_ms,
        cfg_target_pct,
        cfg_max_connect_latency_ms,
    })
}

fn parse_rfc3339(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// The API struct, field for field, onto the wire.
pub fn summary_to_wire(s: &SlaSummary) -> SlaSummaryRow {
    SlaSummaryRow {
        route_id: s.route_id.clone(),
        window: s.window.clone(),
        total_requests: s.total_requests,
        successful_requests: s.successful_requests,
        sla_pct: s.sla_pct,
        avg_latency_ms: s.avg_latency_ms,
        p50_latency_ms: s.p50_latency_ms,
        p95_latency_ms: s.p95_latency_ms,
        p99_latency_ms: s.p99_latency_ms,
        target_pct: s.target_pct,
        meets_target: s.meets_target,
    }
}

/// The wire row back into the API struct the dashboard already reads.
pub fn summary_from_wire(r: SlaSummaryRow) -> SlaSummary {
    SlaSummary {
        route_id: r.route_id,
        window: r.window,
        total_requests: r.total_requests,
        successful_requests: r.successful_requests,
        sla_pct: r.sla_pct,
        avg_latency_ms: r.avg_latency_ms,
        p50_latency_ms: r.p50_latency_ms,
        p95_latency_ms: r.p95_latency_ms,
        p99_latency_ms: r.p99_latency_ms,
        target_pct: r.target_pct,
        meets_target: r.meets_target,
    }
}

/// The API bucket, field for field, onto the wire. The row id is
/// this node's and travels nowhere.
pub fn bucket_to_wire(b: &SlaBucket) -> SlaBucketRow {
    SlaBucketRow {
        route_id: b.route_id.clone(),
        bucket_start: b.bucket_start.to_rfc3339(),
        request_count: b.request_count,
        success_count: b.success_count,
        error_count: b.error_count,
        latency_sum_ms: b.latency_sum_ms,
        latency_min_ms: b.latency_min_ms,
        latency_max_ms: b.latency_max_ms,
        latency_p50_ms: b.latency_p50_ms,
        latency_p95_ms: b.latency_p95_ms,
        latency_p99_ms: b.latency_p99_ms,
        source: b.source.clone(),
        cfg_max_latency_ms: b.cfg_max_latency_ms,
        cfg_status_min: b.cfg_status_min,
        cfg_status_max: b.cfg_status_max,
        cfg_target_pct: b.cfg_target_pct,
    }
}

/// The wire bucket back into the API struct.
///
/// # Errors
///
/// A `bucket_start` that is not RFC 3339: the follower wrote it from
/// a `DateTime`, so this is a peer that is not a Lorica follower.
pub fn bucket_from_wire(r: SlaBucketRow) -> Result<SlaBucket, String> {
    let bucket_start = parse_rfc3339(&r.bucket_start)
        .ok_or_else(|| format!("bucket_start {:?} is not RFC 3339", r.bucket_start))?;
    Ok(SlaBucket {
        id: None,
        route_id: r.route_id,
        bucket_start,
        request_count: r.request_count,
        success_count: r.success_count,
        error_count: r.error_count,
        latency_sum_ms: r.latency_sum_ms,
        latency_min_ms: r.latency_min_ms,
        latency_max_ms: r.latency_max_ms,
        latency_p50_ms: r.latency_p50_ms,
        latency_p95_ms: r.latency_p95_ms,
        latency_p99_ms: r.latency_p99_ms,
        source: r.source,
        cfg_max_latency_ms: r.cfg_max_latency_ms,
        cfg_status_min: r.cfg_status_min,
        cfg_status_max: r.cfg_status_max,
        cfg_target_pct: r.cfg_target_pct,
    })
}

/// This node's own passive SLA summaries for one route, every standard
/// window (1h, 24h, 7d, 30d).
///
/// Split out of [`get_route_sla`] so the automation plane's read
/// surface (Story 11.1) computes the figures the same way rather than a
/// second way. `?node=` stays in the handler: proxying a read to a
/// follower needs a management session to carry the operator floor, and
/// an automation credential has no role to check.
///
/// # Errors
///
/// `NotFound` when this node holds no such route or `admits` refuses it,
/// so a caller it is narrowed for cannot tell the two apart; or the
/// store's error.
pub(crate) async fn local_route_sla(
    state: &AppState,
    route_id: String,
    admits: impl Fn(&Route) -> bool + Send + 'static,
) -> Result<Vec<SlaSummary>, ApiError> {
    db_blocking(&state.store, move |store| {
        store
            .get_route(&route_id)?
            .filter(|route| admits(route))
            .ok_or_else(|| ApiError::NotFound(format!("route {route_id}")))?;

        lorica_bench::results::compute_all_windows(store, &route_id, "passive")
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await
}

/// GET /api/v1/sla/routes/:id - return passive SLA summaries for all standard windows (1h, 24h, 7d, 30d).
/// With `?node=`, the same for one follower (Story 9.7 AC #5).
pub async fn get_route_sla(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(route_id): PathParams<String>,
    QueryParams(node): QueryParams<NodeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(node) = foreign_node(&node.node) {
        let pull = SlaPull {
            route_id,
            source: "passive".to_string(),
            ..SlaPull::default()
        };
        let ack = pull_from_node(&state, &session, node, pull).await?;
        let summaries: Vec<SlaSummary> = ack.summaries.into_iter().map(summary_from_wire).collect();
        return Ok(json_data(summaries));
    }
    Ok(json_data(
        local_route_sla(&state, route_id, |_| true).await?,
    ))
}

/// Query parameters for bucket queries: `?from=&to=&source=passive|active&node=`.
#[derive(Deserialize)]
pub struct BucketQuery {
    /// Start of the window (RFC 3339) ; default now - 24 h.
    pub from: Option<String>,
    /// End of the window (RFC 3339) ; default now.
    pub to: Option<String>,
    /// Bucket source (`"passive"` / `"active"`) ; default `"passive"`.
    pub source: Option<String>,
    /// A follower's node id, on a control plane (Story 9.7 AC #5).
    pub node: Option<String>,
}

/// GET /api/v1/sla/routes/:id/buckets - return raw SLA buckets within the requested time range.
pub async fn get_route_sla_buckets(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(route_id): PathParams<String>,
    QueryParams(query): QueryParams<BucketQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(node) = foreign_node(&query.node) {
        let pull = SlaPull {
            route_id,
            source: query
                .source
                .clone()
                .unwrap_or_else(|| "passive".to_string()),
            from: query.from.clone().unwrap_or_default(),
            to: query.to.clone().unwrap_or_default(),
            buckets: true,
            ..SlaPull::default()
        };
        let ack = pull_from_node(&state, &session, node, pull).await?;
        let buckets = ack
            .buckets
            .into_iter()
            .map(bucket_from_wire)
            .collect::<Result<Vec<SlaBucket>, String>>()
            .map_err(ApiError::Internal)?;
        return Ok(json_data(buckets));
    }
    let now = Utc::now();
    let from = query
        .from
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|| now - Duration::hours(24));
    let to = query
        .to
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(now);
    let source = query.source.unwrap_or_else(|| "passive".to_string());

    let buckets = db_blocking(&state.store, move |store| {
        store
            .get_route(&route_id)?
            .ok_or_else(|| ApiError::NotFound(format!("route {route_id}")))?;

        store
            .query_sla_buckets(&route_id, &from, &to, &source)
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;

    Ok(json_data(buckets))
}

/// GET /api/v1/sla/routes/:id/config - return the per-route SLA target / latency / status thresholds.
pub async fn get_sla_config(
    Extension(state): Extension<AppState>,
    PathParams(route_id): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let config = db_blocking(&state.store, move |store| {
        store
            .get_route(&route_id)?
            .ok_or_else(|| ApiError::NotFound(format!("route {route_id}")))?;

        store
            .get_sla_config(&route_id)
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;

    Ok(json_data(config))
}

/// JSON body for `PUT /api/v1/sla/routes/:id/config`. Only supplied fields are mutated.
#[derive(Deserialize)]
pub struct UpdateSlaConfig {
    /// New SLA target percentage (0..=100).
    pub target_pct: Option<f64>,
    /// New latency ceiling (ms).
    pub max_latency_ms: Option<i64>,
    /// New success-status range lower bound.
    pub success_status_min: Option<i32>,
    /// New success-status range upper bound.
    pub success_status_max: Option<i32>,
}

/// The HTTP status codes a success range may name.
const HTTP_STATUS_RANGE: std::ops::RangeInclusive<i32> = 100..=599;

/// `BadRequest` unless both bounds are HTTP status codes and the range
/// is not empty: a range outside it, or inverted, judges every request
/// a failure while reading as a target.
fn validate_success_status_range(min: i32, max: i32) -> Result<(), ApiError> {
    if !HTTP_STATUS_RANGE.contains(&min) || !HTTP_STATUS_RANGE.contains(&max) {
        return Err(ApiError::BadRequest(format!(
            "success_status_min and success_status_max must be between {} and {}",
            HTTP_STATUS_RANGE.start(),
            HTTP_STATUS_RANGE.end()
        )));
    }
    if min > max {
        return Err(ApiError::BadRequest(
            "success_status_min must not exceed success_status_max".into(),
        ));
    }
    Ok(())
}

/// PUT /api/v1/sla/routes/:id/config - patch SLA targets, refresh this
/// process's collector, and signal the reload that carries the change
/// to the workers and the followers.
pub async fn update_sla_config(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(route_id): PathParams<String>,
    JsonBody(body): JsonBody<UpdateSlaConfig>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let db_route_id = route_id.clone();
    let (before_config, config) = db_blocking(&state.store, move |store| {
        store
            .get_route(&db_route_id)?
            .ok_or_else(|| ApiError::NotFound(format!("route {db_route_id}")))?;

        let mut config = store
            .get_sla_config(&db_route_id)
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        let before_config = config.clone();

        if let Some(target) = body.target_pct {
            if !(0.0..=100.0).contains(&target) {
                return Err(ApiError::BadRequest(
                    "target_pct must be between 0 and 100".into(),
                ));
            }
            config.target_pct = target;
        }
        if let Some(latency) = body.max_latency_ms {
            if latency <= 0 {
                return Err(ApiError::BadRequest(
                    "max_latency_ms must be positive".into(),
                ));
            }
            config.max_latency_ms = latency;
        }
        if let Some(min) = body.success_status_min {
            config.success_status_min = min;
        }
        if let Some(max) = body.success_status_max {
            config.success_status_max = max;
        }
        validate_success_status_range(config.success_status_min, config.success_status_max)?;
        config.updated_at = Utc::now();

        store
            .upsert_sla_config(&config)
            .map_err(|e| ApiError::Internal(e.to_string()))?;

        Ok((before_config, config))
    })
    .await?;

    // This process's collector at once; the workers and the followers
    // on the reload the signal drives.
    if let Some(ref collector) = state.sla_collector {
        collector.set_sla_config(&route_id, config.clone());
    }
    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let before = serde_json::to_value(&before_config).ok();
    let after = serde_json::to_value(&config).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "sla.config_update",
        ("route", &route_id),
        before.as_ref(),
        after.as_ref(),
    )
    .await;

    Ok(json_data(config))
}

/// Query parameters for SLA export: `?from=&to=&format=json|csv` (default 30d, JSON).
#[derive(Deserialize)]
pub struct ExportQuery {
    /// Start of the export window (RFC 3339). Default now - 30 d.
    pub from: Option<String>,
    /// End of the export window (RFC 3339). Default now.
    pub to: Option<String>,
    /// Output format (`"json"` / `"csv"`). Default `"json"`.
    pub format: Option<String>,
}

fn parse_export_range(query: &ExportQuery) -> (chrono::DateTime<Utc>, chrono::DateTime<Utc>) {
    let now = Utc::now();
    let from = query
        .from
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|| now - Duration::days(30));
    let to = query
        .to
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(now);
    (from, to)
}

/// GET /api/v1/sla/routes/:id/export - download passive SLA buckets as JSON or CSV.
pub async fn export_sla_data(
    Extension(state): Extension<AppState>,
    PathParams(route_id): PathParams<String>,
    QueryParams(query): QueryParams<ExportQuery>,
) -> Result<axum::response::Response, ApiError> {
    let (from, to) = parse_export_range(&query);

    let is_csv = query
        .format
        .as_deref()
        .map(|f| f.eq_ignore_ascii_case("csv"))
        .unwrap_or(false);

    let db_route_id = route_id.clone();
    let (buckets, config) = db_blocking(&state.store, move |store| {
        store
            .get_route(&db_route_id)?
            .ok_or_else(|| ApiError::NotFound(format!("route {db_route_id}")))?;

        let buckets = store
            .query_sla_buckets(&db_route_id, &from, &to, "passive")
            .map_err(|e| ApiError::Internal(e.to_string()))?;

        // The JSON export embeds the SLA config; CSV does not need it.
        let config = if is_csv {
            None
        } else {
            Some(
                store
                    .get_sla_config(&db_route_id)
                    .map_err(|e| ApiError::Internal(e.to_string()))?,
            )
        };

        Ok::<_, ApiError>((buckets, config))
    })
    .await?;

    // `config` is `Some` exactly when the JSON export was requested.
    if let Some(config) = config {
        let export = serde_json::json!({
            "route_id": route_id,
            "from": from.to_rfc3339(),
            "to": to.to_rfc3339(),
            "config": config,
            "buckets": buckets,
        });
        Ok(Json(serde_json::json!({ "data": export })).into_response())
    } else {
        let mut csv = String::from(
            "bucket_start,request_count,success_count,error_count,\
             latency_sum_ms,latency_min_ms,latency_max_ms,\
             latency_p50_ms,latency_p95_ms,latency_p99_ms\n",
        );
        for b in &buckets {
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{}\n",
                b.bucket_start.to_rfc3339(),
                b.request_count,
                b.success_count,
                b.error_count,
                b.latency_sum_ms,
                b.latency_min_ms,
                b.latency_max_ms,
                b.latency_p50_ms,
                b.latency_p95_ms,
                b.latency_p99_ms,
            ));
        }
        Ok(axum::response::Response::builder()
            .header("Content-Type", "text/csv")
            .header(
                "Content-Disposition",
                format!("attachment; filename=\"sla-{route_id}.csv\""),
            )
            .body(axum::body::Body::from(csv))
            .expect("CSV response builder"))
    }
}

/// DELETE /api/v1/sla/routes/:id/data - delete every persisted SLA bucket and clear the in-memory collector.
pub async fn clear_route_sla(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(route_id): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let db_route_id = route_id.clone();
    db_blocking(&state.store, move |store| {
        store
            .get_route(&db_route_id)?
            .ok_or_else(|| ApiError::NotFound(format!("route {db_route_id}")))
    })
    .await?;
    // The workers' unflushed minutes go before the stored ones, or the
    // next flush would merge them back into the emptied table.
    crate::workers::clear_worker_telemetry(
        &state,
        crate::workers::WorkerTelemetryClear {
            sla_route_id: Some(route_id.clone()),
            ..Default::default()
        },
    )
    .await;
    let db_route_id = route_id.clone();
    let deleted = db_blocking(&state.store, move |store| {
        store
            .delete_sla_buckets_for_route(&db_route_id)
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;

    // Clear in-memory buckets for this route
    if let Some(ref collector) = state.sla_collector {
        collector.clear_route(&route_id);
    }

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "sla.data_clear",
        ("route", &route_id),
        None,
        None,
    )
    .await;

    Ok(json_data(serde_json::json!({
        "route_id": route_id,
        "deleted_buckets": deleted,
    })))
}

/// This node's own 1h and 24h passive summaries, two rows per route,
/// or only the rows of `window`.
///
/// Split out of [`get_sla_overview`] for the reason given on
/// [`local_route_sla`]: the automation plane reads the same figures
/// through the same computation, and `?node=` stays in the handler.
///
/// `window` is what makes that split affordable. Every summary is two
/// synchronous SQL passes, and the whole loop runs inside ONE
/// acquisition of the process-wide config-store mutex, so computing
/// every route's figures to answer `?limit=1` held that lock against
/// configuration writes and the replication round for `2R` queries.
/// `None` asks for all of them. `Some(SlaWindow { skip, take })` is a
/// paginating caller's:
/// the rows at positions `skip..skip + take` of the full overview and
/// no other, the routes before `skip` never computed, so neither a deep
/// offset nor a large one costs a summary it does not answer. A caller
/// that wants `has_more` asks for one row past its window. The full
/// overview is that of the routes `admits` keeps, so the window counts
/// their rows alone.
///
/// # Errors
///
/// The store's error text.
pub(crate) async fn local_sla_overview(
    state: &AppState,
    window: Option<SlaWindow>,
    admits: impl Fn(&Route) -> bool + Send + 'static,
) -> Result<Vec<SlaSummary>, ApiError> {
    local_sla_overview_over(state, window, &OVERVIEW_WINDOWS, admits).await
}

/// [`local_sla_overview`] over `periods` only, one row per route and
/// period, in the order of `periods`. The skipped rows are never
/// computed: the iterator is lazy up to the `map` that computes.
async fn local_sla_overview_over(
    state: &AppState,
    window: Option<SlaWindow>,
    periods: &'static [lorica_bench::results::SlaWindow],
    admits: impl Fn(&Route) -> bool + Send + 'static,
) -> Result<Vec<SlaSummary>, ApiError> {
    let SlaWindow { skip, take } = window.unwrap_or(SlaWindow {
        skip: 0,
        take: usize::MAX,
    });
    // One store acquisition for the whole overview, as before the
    // blocking-pool migration: every per-route summary runs inside a
    // single closure.
    db_blocking(&state.store, move |store| {
        let routes = store
            .list_routes()
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        let now = Utc::now();
        routes
            .iter()
            .filter(|route| admits(route))
            .flat_map(|route| periods.iter().map(move |period| (route, period)))
            .skip(skip)
            .take(take)
            .map(|(route, period)| {
                store
                    .compute_sla_summary(
                        &route.id,
                        &(now - period.duration()),
                        &now,
                        period.label(),
                        "passive",
                    )
                    .map_err(|e| ApiError::Internal(e.to_string()))
            })
            .collect()
    })
    .await
}

/// The rows of the overview a paginating caller wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SlaWindow {
    /// How many rows of the full overview come before the window.
    pub(crate) skip: usize,
    /// How many rows the window holds at most.
    pub(crate) take: usize,
}

/// The windows of the two SLA overviews, shortest first: one row per
/// route (or stream) and window. A `static` so that one of them can be
/// lent out alone for `?window=`.
static OVERVIEW_WINDOWS: [lorica_bench::results::SlaWindow; 2] = [
    lorica_bench::results::SlaWindow::OneHour,
    lorica_bench::results::SlaWindow::TwentyFourHours,
];

/// `?node=` and `?window=` on the two SLA overviews.
#[derive(Deserialize)]
pub struct OverviewQuery {
    /// A follower's node id, on a control plane; see [`NodeQuery`].
    pub node: Option<String>,
    /// Only the rows of this window, named by the label the rows carry
    /// in `window`. Absent or empty: every window of the overview.
    ///
    /// The dashboard's Overview reads the shortest window alone: each
    /// row is two SQL passes under the config-store mutex, so the rows
    /// it never shows were held against every configuration write on
    /// each of its refreshes.
    pub window: Option<String>,
}

/// The overview windows `window` asks for.
///
/// # Errors
///
/// `BadRequest` naming the windows the overview has, for any other label.
fn overview_periods(
    window: Option<&str>,
) -> Result<&'static [lorica_bench::results::SlaWindow], ApiError> {
    let Some(label) = window.filter(|label| !label.is_empty()) else {
        return Ok(&OVERVIEW_WINDOWS);
    };
    OVERVIEW_WINDOWS
        .iter()
        .find(|period| period.label() == label)
        .map(std::slice::from_ref)
        .ok_or_else(|| {
            let labels: Vec<&str> = OVERVIEW_WINDOWS
                .iter()
                .map(lorica_bench::results::SlaWindow::label)
                .collect();
            ApiError::BadRequest(format!("window must be one of {}", labels.join(", ")))
        })
}

/// Whether `window`, a row's label, is one of `periods`. A follower
/// computes every window of the overview, so a proxied answer is cut
/// here rather than there.
fn in_periods(periods: &[lorica_bench::results::SlaWindow], window: &str) -> bool {
    periods.iter().any(|period| period.label() == window)
}

/// GET /api/v1/sla/overview - return the 1h and 24h passive SLA
/// summaries for every route, or one window's with `?window=`.
/// With `?node=`, one follower's overview (Story 9.7 AC #5).
pub async fn get_sla_overview(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    QueryParams(query): QueryParams<OverviewQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let periods = overview_periods(query.window.as_deref())?;
    if let Some(node) = foreign_node(&query.node) {
        let pull = SlaPull {
            source: "passive".to_string(),
            ..SlaPull::default()
        };
        let ack = pull_from_node(&state, &session, node, pull).await?;
        let summaries: Vec<SlaSummary> = ack
            .summaries
            .into_iter()
            .map(summary_from_wire)
            .filter(|summary| in_periods(periods, &summary.window))
            .collect();
        return Ok(json_data(summaries));
    }
    Ok(json_data(
        local_sla_overview_over(&state, None, periods, |_| true).await?,
    ))
}

// ---- Stream SLA (Story 12.9) ----
//
// The stream routes mirror the route ones and their role floors, and
// the three reads take `?node=` as the route reads do (Lot G), through
// `pull_streams_from_node`.

/// `NotFound` unless this node holds the stream `stream_id`.
fn ensure_stream_held(store: &lorica_config::ConfigStore, stream_id: &str) -> Result<(), ApiError> {
    store
        .get_stream(stream_id)?
        .ok_or_else(|| ApiError::NotFound(format!("stream {stream_id}")))?;
    Ok(())
}

/// This node's own passive SLA summaries for one stream, every standard
/// window (1h, 24h, 7d, 30d).
///
/// Shared by [`get_stream_sla`] and the automation plane's read, for the
/// reason [`local_route_sla`] gives.
///
/// # Errors
///
/// `NotFound` when this node holds no such stream, or the store's error.
pub(crate) async fn local_stream_sla(
    state: &AppState,
    stream_id: String,
) -> Result<Vec<StreamSlaSummary>, ApiError> {
    db_blocking(&state.store, move |store| {
        ensure_stream_held(store, &stream_id)?;
        lorica_bench::results::compute_all_stream_windows(store, &stream_id, "passive")
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await
}

/// GET /api/v1/sla/streams/:id - return passive SLA summaries for all standard windows.
/// With `?node=`, the same for one follower (Lot G).
pub async fn get_stream_sla(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(stream_id): PathParams<String>,
    QueryParams(node): QueryParams<NodeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(node) = foreign_node(&node.node) {
        let pull = SlaPull {
            stream_id,
            source: "passive".to_string(),
            ..SlaPull::default()
        };
        let ack = pull_streams_from_node(&state, &session, node, pull).await?;
        let summaries: Vec<StreamSlaSummary> = ack
            .stream_summaries
            .into_iter()
            .map(stream_summary_from_wire)
            .collect();
        return Ok(json_data(summaries));
    }
    Ok(json_data(local_stream_sla(&state, stream_id).await?))
}

/// This node's passive summaries over [`OVERVIEW_WINDOWS`] for
/// every stream it holds that has a stored target or recorded buckets,
/// one row per window, streams in the store's order; or only the rows
/// of `window`.
///
/// The stream sibling of [`local_sla_overview`], and a read of its own
/// rather than a `streams` key in that one: the route overview answers
/// a bare array of route rows (and the automation one a page of them),
/// which has no object to put such a key in (Story 12.9 Lot C3, the
/// maintainer's decision). A stream with neither a target nor a bucket
/// is left out, since its rows would read 0 % judged on nothing; a
/// bucket of a stream this node no longer holds is left out too, as
/// [`local_stream_sla`] answers 404 for it. `window` skips the rows
/// before it uncomputed, for the reason [`local_sla_overview`] gives.
///
/// # Errors
///
/// The store's error text.
pub(crate) async fn local_stream_sla_overview(
    state: &AppState,
    window: Option<SlaWindow>,
) -> Result<Vec<StreamSlaSummary>, ApiError> {
    local_stream_sla_overview_over(state, window, &OVERVIEW_WINDOWS).await
}

/// [`local_stream_sla_overview`] over `periods` only.
async fn local_stream_sla_overview_over(
    state: &AppState,
    window: Option<SlaWindow>,
    periods: &'static [lorica_bench::results::SlaWindow],
) -> Result<Vec<StreamSlaSummary>, ApiError> {
    let SlaWindow { skip, take } = window.unwrap_or(SlaWindow {
        skip: 0,
        take: usize::MAX,
    });
    db_blocking(&state.store, move |store| {
        stream_sla_overview_rows(store, periods, skip, take)
    })
    .await
}

/// The rows `skip..skip + take` of this node's stream overview over
/// `periods`, the computation [`local_stream_sla_overview`] runs and a
/// follower runs for the control plane's stream overview pull.
fn stream_sla_overview_rows(
    store: &lorica_config::ConfigStore,
    periods: &[lorica_bench::results::SlaWindow],
    skip: usize,
    take: usize,
) -> Result<Vec<StreamSlaSummary>, ApiError> {
    let targeted: std::collections::BTreeSet<String> = store
        .list_stream_sla_configs()?
        .into_iter()
        .map(|config| config.stream_id)
        .collect();
    let recorded = store.list_stream_ids_with_sla_buckets("passive")?;
    let streams = store.list_streams()?;
    let now = Utc::now();
    streams
        .iter()
        .filter(|stream| targeted.contains(&stream.id) || recorded.contains(&stream.id))
        .flat_map(|stream| periods.iter().map(move |period| (stream, period)))
        .skip(skip)
        .take(take)
        .map(|(stream, period)| {
            store
                .compute_stream_sla_summary(
                    &stream.id,
                    &(now - period.duration()),
                    &now,
                    period.label(),
                    "passive",
                )
                .map_err(|e| ApiError::Internal(e.to_string()))
        })
        .collect()
}

/// GET /api/v1/sla/streams - the passive 1h and 24h summaries of every
/// stream this node holds with a target or data, two rows per stream,
/// or one window's with `?window=`. With `?node=`, one follower's (Lot G).
pub async fn get_stream_sla_overview(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    QueryParams(query): QueryParams<OverviewQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let periods = overview_periods(query.window.as_deref())?;
    if let Some(node) = foreign_node(&query.node) {
        let pull = SlaPull {
            source: "passive".to_string(),
            ..SlaPull::default()
        };
        let ack = pull_streams_from_node(&state, &session, node, pull).await?;
        let summaries: Vec<StreamSlaSummary> = ack
            .stream_summaries
            .into_iter()
            .map(stream_summary_from_wire)
            .filter(|summary| in_periods(periods, &summary.window))
            .collect();
        return Ok(json_data(summaries));
    }
    Ok(json_data(
        local_stream_sla_overview_over(&state, None, periods).await?,
    ))
}

/// Query parameters for stream bucket queries: `?from=&to=&source=&node=`.
#[derive(Deserialize)]
pub struct StreamBucketQuery {
    /// Start of the window (RFC 3339); default now - 24 h.
    pub from: Option<String>,
    /// End of the window (RFC 3339); default now.
    pub to: Option<String>,
    /// Bucket source; default `"passive"`, the only one a stream records.
    pub source: Option<String>,
    /// A follower's node id, on a control plane (Lot G).
    pub node: Option<String>,
}

/// GET /api/v1/sla/streams/:id/buckets - return raw stream SLA buckets within the requested time range.
/// With `?node=`, one follower's (Lot G).
pub async fn get_stream_sla_buckets(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(stream_id): PathParams<String>,
    QueryParams(query): QueryParams<StreamBucketQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(node) = foreign_node(&query.node) {
        let pull = SlaPull {
            stream_id,
            source: query
                .source
                .clone()
                .unwrap_or_else(|| "passive".to_string()),
            from: query.from.clone().unwrap_or_default(),
            to: query.to.clone().unwrap_or_default(),
            buckets: true,
            ..SlaPull::default()
        };
        let ack = pull_streams_from_node(&state, &session, node, pull).await?;
        let buckets = ack
            .stream_buckets
            .into_iter()
            .map(stream_bucket_from_wire)
            .collect::<Result<Vec<StreamSlaBucket>, String>>()
            .map_err(ApiError::Internal)?;
        return Ok(json_data(buckets));
    }
    let now = Utc::now();
    let from = query
        .from
        .as_deref()
        .and_then(parse_rfc3339)
        .unwrap_or_else(|| now - Duration::hours(24));
    let to = query.to.as_deref().and_then(parse_rfc3339).unwrap_or(now);
    let source = query.source.unwrap_or_else(|| "passive".to_string());
    let buckets = db_blocking(&state.store, move |store| {
        ensure_stream_held(store, &stream_id)?;
        store
            .query_stream_sla_buckets(&stream_id, &from, &to, &source)
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;
    Ok(json_data(buckets))
}

/// GET /api/v1/sla/streams/:id/config - return the stream's SLA target and connect latency bound.
pub async fn get_stream_sla_config(
    Extension(state): Extension<AppState>,
    PathParams(stream_id): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let config = db_blocking(&state.store, move |store| {
        ensure_stream_held(store, &stream_id)?;
        store
            .get_stream_sla_config(&stream_id)
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;
    Ok(json_data(config))
}

/// JSON body for `PUT /api/v1/sla/streams/:id/config`. Only supplied
/// fields are mutated. Unknown fields are refused: a route's status
/// range sent to a stream would otherwise read as accepted.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateStreamSlaConfig {
    /// New SLA target percentage (0..=100).
    pub target_pct: Option<f64>,
    /// New connect latency bound (ms), positive. A UDP stream never
    /// reads it.
    pub max_connect_latency_ms: Option<i64>,
}

/// PUT /api/v1/sla/streams/:id/config - patch the stream's SLA target,
/// refresh this process's collector, and signal the reload that carries
/// the change to the workers and the followers.
pub async fn update_stream_sla_config(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(stream_id): PathParams<String>,
    JsonBody(body): JsonBody<UpdateStreamSlaConfig>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let db_stream_id = stream_id.clone();
    let (before_config, config) = db_blocking(&state.store, move |store| {
        ensure_stream_held(store, &db_stream_id)?;
        let mut config = store
            .get_stream_sla_config(&db_stream_id)
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        let before_config = config.clone();
        if let Some(target) = body.target_pct {
            if !(0.0..=100.0).contains(&target) {
                return Err(ApiError::BadRequest(
                    "target_pct must be between 0 and 100".into(),
                ));
            }
            config.target_pct = target;
        }
        if let Some(latency) = body.max_connect_latency_ms {
            if latency <= 0 {
                return Err(ApiError::BadRequest(
                    "max_connect_latency_ms must be positive".into(),
                ));
            }
            config.max_connect_latency_ms = latency;
        }
        config.updated_at = Utc::now();
        store
            .upsert_stream_sla_config(&config)
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        Ok((before_config, config))
    })
    .await?;

    if let Some(ref collector) = state.stream_sla_collector {
        collector.set_sla_config(config.clone());
    }
    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let before = serde_json::to_value(&before_config).ok();
    let after = serde_json::to_value(&config).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "sla.config_update",
        ("stream", &stream_id),
        before.as_ref(),
        after.as_ref(),
    )
    .await;

    Ok(json_data(config))
}

/// GET /api/v1/sla/streams/:id/export - download passive stream SLA buckets as JSON or CSV.
pub async fn export_stream_sla_data(
    Extension(state): Extension<AppState>,
    PathParams(stream_id): PathParams<String>,
    QueryParams(query): QueryParams<ExportQuery>,
) -> Result<axum::response::Response, ApiError> {
    let (from, to) = parse_export_range(&query);
    let is_csv = query
        .format
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("csv"));

    let db_stream_id = stream_id.clone();
    let export = db_blocking(&state.store, move |store| {
        ensure_stream_held(store, &db_stream_id)?;
        let export = if is_csv {
            StreamExport::Csv(
                store
                    .query_stream_sla_buckets(&db_stream_id, &from, &to, "passive")
                    .map_err(|e| ApiError::Internal(e.to_string()))?,
            )
        } else {
            StreamExport::Json(
                store
                    .export_stream_sla_data(&db_stream_id, &from, &to)
                    .map_err(|e| ApiError::Internal(e.to_string()))?,
            )
        };
        Ok::<_, ApiError>(export)
    })
    .await?;

    match export {
        StreamExport::Json(export) => {
            Ok(Json(serde_json::json!({ "data": export })).into_response())
        }
        StreamExport::Csv(buckets) => Ok(axum::response::Response::builder()
            .header("Content-Type", "text/csv")
            .header(
                "Content-Disposition",
                format!("attachment; filename=\"sla-stream-{stream_id}.csv\""),
            )
            .body(axum::body::Body::from(stream_buckets_csv(&buckets)))
            .expect("CSV response builder")),
    }
}

/// What one stream export read from the store.
enum StreamExport {
    /// The JSON document, config embedded.
    Json(serde_json::Value),
    /// The buckets the CSV is written from.
    Csv(Vec<StreamSlaBucket>),
}

/// The CSV of a stream export: one line per bucket. A latency column
/// with no sample (nothing connected, every UDP bucket) is empty, never
/// 0, which would read as an instant connect.
fn stream_buckets_csv(buckets: &[StreamSlaBucket]) -> String {
    fn cell(value: Option<i64>) -> String {
        value.map(|v| v.to_string()).unwrap_or_default()
    }
    let mut csv = String::from(
        "bucket_start,judged_count,success_count,failure_count,connected_count,\
         connect_latency_sum_ms,connect_latency_min_ms,connect_latency_max_ms,\
         connect_latency_p50_ms,connect_latency_p95_ms,connect_latency_p99_ms\n",
    );
    for b in buckets {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            b.bucket_start.to_rfc3339(),
            b.judged_count,
            b.success_count,
            b.failure_count,
            b.connected_count,
            cell(b.connect_latency_sum_ms),
            cell(b.connect_latency_min_ms),
            cell(b.connect_latency_max_ms),
            cell(b.connect_latency_p50_ms),
            cell(b.connect_latency_p95_ms),
            cell(b.connect_latency_p99_ms),
        ));
    }
    csv
}

/// DELETE /api/v1/sla/streams/:id/data - delete every persisted stream SLA bucket and the collector's unflushed minutes.
pub async fn clear_stream_sla(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(stream_id): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let db_stream_id = stream_id.clone();
    db_blocking(&state.store, move |store| {
        ensure_stream_held(store, &db_stream_id)
    })
    .await?;
    // The workers' unflushed minutes go before the stored ones, as for
    // a route.
    crate::workers::clear_worker_telemetry(
        &state,
        crate::workers::WorkerTelemetryClear {
            sla_stream_id: Some(stream_id.clone()),
            ..Default::default()
        },
    )
    .await;
    let db_stream_id = stream_id.clone();
    let deleted = db_blocking(&state.store, move |store| {
        store
            .delete_stream_sla_buckets(&db_stream_id)
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;

    if let Some(ref collector) = state.stream_sla_collector {
        collector.clear_stream(&stream_id);
    }

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "sla.data_clear",
        ("stream", &stream_id),
        None,
        None,
    )
    .await;

    Ok(json_data(serde_json::json!({
        "stream_id": stream_id,
        "deleted_buckets": deleted,
    })))
}

#[cfg(test)]
mod config_tests;
#[cfg(test)]
mod stream_tests;
