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

//! Active SLA probe configuration endpoints (CRUD plus per-probe history).

use axum::Extension;
use axum::Json;
use chrono::Utc;
use lorica_config::models::{ProbeConfig, ProbeResultRow, Role};
use lorica_config::store::new_id;
use serde::{Deserialize, Serialize};

use crate::automation::redact;
use crate::db::db_blocking;
use crate::error::{json_data, json_data_with_status, ApiError};
use crate::extract::{JsonBody, PathParams, QueryParams};
use crate::middleware::auth::Session;
use crate::server::AppState;

/// The last run of a probe, as a probe view carries it.
#[derive(Debug, Serialize)]
pub struct ProbeLastResult {
    /// RFC 3339 instant of the run.
    pub executed_at: String,
    /// Whether the status matched `expected_status`.
    pub success: bool,
    /// The status the route answered, 0 when no answer came.
    pub status_code: u16,
    /// Wire latency of the run (ms).
    pub latency_ms: u64,
    /// Why no answer came, when none did.
    pub error: Option<String>,
}

impl From<ProbeResultRow> for ProbeLastResult {
    fn from(row: ProbeResultRow) -> ProbeLastResult {
        ProbeLastResult {
            executed_at: row.executed_at,
            success: row.success,
            status_code: row.status_code,
            latency_ms: row.latency_ms,
            error: row.error,
        }
    }
}

/// `probes` as the API answers them: each configuration with `running`,
/// whether this node's probe scheduler runs it (enabled, and within
/// `max_active_probes`; see `lorica_bench::active_probes::running_probe_ids`),
/// and `last_result`, its newest stored run on this node or `null`,
/// read for the listed probes only.
///
/// Below Operator the query values of the path are withheld, and those of
/// the URL the last error quotes: a probe of a protected route carries
/// its key there.
fn probe_views(
    store: &lorica_config::ConfigStore,
    probes: Vec<ProbeConfig>,
    reader: Role,
) -> Result<Vec<serde_json::Value>, ApiError> {
    let running = lorica_bench::active_probes::running_probe_ids(store)?;
    let probe_ids: Vec<&str> = probes.iter().map(|probe| probe.id.as_str()).collect();
    let mut latest = store.latest_probe_results(&probe_ids)?;
    probes
        .into_iter()
        .map(|mut probe| {
            let is_running = running.contains(&probe.id);
            let mut last_result = latest.remove(&probe.id).map(ProbeLastResult::from);
            if reader < Role::Operator {
                probe.path = redact::query_values(&probe.path);
                if let Some(result) = &mut last_result {
                    result.error = result.error.as_deref().map(redact::urls_in);
                }
            }
            let mut view = serde_json::to_value(probe)
                .map_err(|e| ApiError::Internal(format!("probe encode: {e}")))?;
            view["running"] = serde_json::Value::Bool(is_running);
            view["last_result"] = serde_json::to_value(last_result)
                .map_err(|e| ApiError::Internal(format!("probe result encode: {e}")))?;
            Ok(view)
        })
        .collect()
}

/// Refuse a probe [`ProbeConfig::validate`] refuses, or whose path
/// carries the mask a Viewer reads ([`probe_views`]) where `before` does
/// not already store it.
fn check_probe(before: Option<&ProbeConfig>, probe: &ProbeConfig) -> Result<(), ApiError> {
    if probe.path.contains(redact::REDACTED) && before.is_none_or(|kept| kept.path != probe.path) {
        return Err(redact::mask_refused("path"));
    }
    probe.validate().map_err(ApiError::BadRequest)
}

/// `method` as stored: uppercase, so `get` reads as `GET`.
fn stored_method(method: &str) -> String {
    method.trim().to_ascii_uppercase()
}

/// GET /api/v1/probes
/// List all probe configurations, each with `running` and `last_result`
/// (see [`probe_views`]).
pub async fn list_probes(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let probes = db_blocking(&state.store, move |store| {
        let probes = store.list_probe_configs()?;
        probe_views(store, probes, session.role)
    })
    .await?;
    Ok(json_data(probes))
}

/// GET /api/v1/probes/route/:route_id
/// List probes for a specific route.
pub async fn list_probes_for_route(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(route_id): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let probes = db_blocking(&state.store, move |store| {
        store
            .get_route(&route_id)?
            .ok_or_else(|| ApiError::NotFound(format!("route {route_id}")))?;
        let probes = store.list_probes_for_route(&route_id)?;
        probe_views(store, probes, session.role)
    })
    .await?;
    Ok(json_data(probes))
}

/// JSON body for `POST /api/v1/probes`. Optional fields fall back to safe defaults.
#[derive(Deserialize)]
pub struct CreateProbe {
    /// `Route.id` the probe exercises.
    pub route_id: String,
    /// HTTP method (uppercase). Default `GET`.
    pub method: Option<String>,
    /// Request path. Default `/`.
    pub path: Option<String>,
    /// HTTP status that counts as success. Default
    /// [`DEFAULT_PROBE_EXPECTED_STATUS`].
    pub expected_status: Option<i32>,
    /// Interval between runs (s). Default [`DEFAULT_PROBE_INTERVAL_S`].
    pub interval_s: Option<i32>,
    /// Per-run timeout (ms). Default [`DEFAULT_PROBE_TIMEOUT_MS`].
    pub timeout_ms: Option<i32>,
}

/// The status a probe created without `expected_status` counts as success.
pub const DEFAULT_PROBE_EXPECTED_STATUS: i32 = 200;
/// The interval (s) of a probe created without `interval_s`.
pub const DEFAULT_PROBE_INTERVAL_S: i32 = 30;
/// The per-run timeout (ms) of a probe created without `timeout_ms`.
pub const DEFAULT_PROBE_TIMEOUT_MS: i32 = 5000;

/// POST /api/v1/probes - create a new active probe attached to a route.
///
/// Refused with 400 when a field is out of the bounds of
/// [`ProbeConfig::validate`].
pub async fn create_probe(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<CreateProbe>,
) -> Result<(axum::http::StatusCode, Json<serde_json::Value>), ApiError> {
    let probe = db_blocking(&state.store, move |store| {
        // Verify route exists
        store
            .get_route(&body.route_id)?
            .ok_or_else(|| ApiError::NotFound(format!("route {}", body.route_id)))?;

        let now = Utc::now();
        let probe = ProbeConfig {
            id: new_id(),
            route_id: body.route_id,
            method: body
                .method
                .as_deref()
                .map_or_else(|| "GET".to_string(), stored_method),
            path: body.path.unwrap_or_else(|| "/".to_string()),
            expected_status: body
                .expected_status
                .unwrap_or(DEFAULT_PROBE_EXPECTED_STATUS),
            interval_s: body.interval_s.unwrap_or(DEFAULT_PROBE_INTERVAL_S),
            timeout_ms: body.timeout_ms.unwrap_or(DEFAULT_PROBE_TIMEOUT_MS),
            enabled: true,
            created_at: now,
            updated_at: now,
        };

        check_probe(None, &probe)?;

        store.create_probe_config(&probe)?;

        Ok::<_, ApiError>(probe)
    })
    .await?;

    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let after = serde_json::to_value(&probe).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "probe.create",
        ("probe", &probe.id),
        None,
        after.as_ref(),
    )
    .await;

    Ok(json_data_with_status(
        axum::http::StatusCode::CREATED,
        probe,
    ))
}

/// JSON body for `PUT /api/v1/probes/:id`. Only supplied fields are applied.
#[derive(Deserialize)]
pub struct UpdateProbe {
    /// New HTTP method.
    pub method: Option<String>,
    /// New request path.
    pub path: Option<String>,
    /// New expected status code.
    pub expected_status: Option<i32>,
    /// New interval between runs (s, min 5).
    pub interval_s: Option<i32>,
    /// New per-run timeout (ms).
    pub timeout_ms: Option<i32>,
    /// Toggle the probe on / off.
    pub enabled: Option<bool>,
}

/// PUT /api/v1/probes/:id - patch fields on an existing probe configuration.
///
/// The patched probe is held to the rules of [`create_probe`].
pub async fn update_probe(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
    JsonBody(body): JsonBody<UpdateProbe>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (before_probe, probe) = db_blocking(&state.store, move |store| {
        let mut probe = store
            .get_probe_config(&id)
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .ok_or_else(|| ApiError::NotFound(format!("probe {id}")))?;
        let before_probe = probe.clone();

        if let Some(method) = body.method {
            probe.method = stored_method(&method);
        }
        if let Some(path) = body.path {
            probe.path = path;
        }
        if let Some(status) = body.expected_status {
            probe.expected_status = status;
        }
        if let Some(interval) = body.interval_s {
            probe.interval_s = interval;
        }
        if let Some(timeout) = body.timeout_ms {
            probe.timeout_ms = timeout;
        }
        if let Some(enabled) = body.enabled {
            probe.enabled = enabled;
        }
        probe.updated_at = Utc::now();
        check_probe(Some(&before_probe), &probe)?;

        store.update_probe_config(&probe)?;

        Ok::<_, ApiError>((before_probe, probe))
    })
    .await?;

    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let before = serde_json::to_value(&before_probe).ok();
    let after = serde_json::to_value(&probe).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "probe.update",
        ("probe", &probe.id),
        before.as_ref(),
        after.as_ref(),
    )
    .await;

    Ok(json_data(probe))
}

/// DELETE /api/v1/probes/:id
/// Delete a probe configuration; `404` for an unknown id. The audit row
/// carries the probe as it was.
pub async fn delete_probe(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let db_id = id.clone();
    let before_probe = db_blocking(&state.store, move |store| {
        let before = store
            .get_probe_config(&db_id)?
            .ok_or_else(|| ApiError::NotFound(format!("probe {db_id}")))?;
        store.delete_probe_config(&db_id)?;
        Ok::<_, ApiError>(before)
    })
    .await?;
    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let before = serde_json::to_value(&before_probe).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "probe.delete",
        ("probe", &id),
        before.as_ref(),
        None,
    )
    .await;

    Ok(json_data(serde_json::json!({"deleted": id})))
}

/// Optional `?limit=N` query parameter for probe history; capped at 1000.
#[derive(Deserialize)]
pub struct ProbeHistoryQuery {
    /// Maximum number of result rows to return.
    pub limit: Option<usize>,
}

/// GET /api/v1/probes/:id/history - return up to `limit` recent probe
/// execution results, the query values of a URL an error quotes withheld
/// from a Viewer session.
pub async fn probe_history(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
    QueryParams(params): QueryParams<ProbeHistoryQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = params.limit.unwrap_or(100).min(1000);
    let mut results = db_blocking(&state.store, move |store| {
        store
            .get_probe_config(&id)
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .ok_or_else(|| ApiError::NotFound(format!("probe {id}")))?;

        store
            .list_probe_results(&id, limit)
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;

    if session.role < Role::Operator {
        for result in &mut results {
            result.error = result.error.as_deref().map(redact::urls_in);
        }
    }
    let total = results.len();
    Ok(json_data(serde_json::json!({
        "results": results,
        "total": total,
    })))
}

/// GET /api/v1/sla/routes/:id/active
/// Returns active SLA summaries for a route (from probe results).
pub async fn get_active_sla(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(route_id): PathParams<String>,
    QueryParams(node): QueryParams<crate::sla::NodeQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // `?node=`: one follower's active windows (Story 9.7 AC #5).
    if let Some(node) = node.node.as_deref().filter(|n| !n.is_empty()) {
        let pull = lorica_cluster::messages::SlaPull {
            route_id,
            source: "active".to_string(),
            ..lorica_cluster::messages::SlaPull::default()
        };
        let ack = crate::sla::pull_from_node(&state, &session, node, pull).await?;
        let summaries: Vec<lorica_config::models::SlaSummary> = ack
            .summaries
            .into_iter()
            .map(crate::sla::summary_from_wire)
            .collect();
        return Ok(json_data(summaries));
    }
    let summaries = db_blocking(&state.store, move |store| {
        store
            .get_route(&route_id)?
            .ok_or_else(|| ApiError::NotFound(format!("route {route_id}")))?;

        lorica_bench::results::compute_all_windows(store, &route_id, "active")
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;

    Ok(json_data(summaries))
}

#[cfg(test)]
mod tests;
