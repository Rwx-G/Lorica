//! Response cache statistics, route purge, and IP ban list management.

use std::sync::atomic::Ordering;

use axum::http::StatusCode;
use axum::{Extension, Json};

use crate::error::{json_data, json_data_with_status, ApiError};
use crate::extract::PathParams;
use crate::middleware::auth::Session;
use crate::server::AppState;

/// DELETE /api/v1/cache/routes/:id
///
/// Purge cached responses for a specific route.
/// Since cache keys are composed of host+path+query (not route ID), a
/// per-route purge is not feasible without a secondary index. This endpoint
/// clears **all** cached entries as a pragmatic alternative and resets the
/// hit/miss counters.
///
/// Under `--workers` each worker holds its own cache and this API runs in
/// the supervisor, which holds none, so there is nothing here to clear:
/// the purge is refused with 503 rather than reported done.
pub async fn purge_route_cache(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    if matches!(state.mode, crate::server::Mode::Supervisor { .. }) {
        return Err(ApiError::ServiceUnavailable(
            "the response cache is per worker and this node runs --workers; the management API runs in the supervisor, which holds no cache to purge. Restart the workers to empty their caches"
                .to_string(),
        ));
    }
    let entries_cleared = state
        .cache_backend()
        .map(|backend| backend.clear_all())
        .unwrap_or(0);

    // Reset hit/miss counters so dashboard stats reflect the purge
    if let Some(hits) = state.cache_hits() {
        hits.store(0, Ordering::Relaxed);
    }
    if let Some(misses) = state.cache_misses() {
        misses.store(0, Ordering::Relaxed);
    }

    let payload = serde_json::json!({
        "message": format!("cache purged (requested route {id}, all {entries_cleared} entries cleared)"),
        "entries_cleared": entries_cleared,
    });

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "cache.purge",
        ("route", &id),
        None,
        Some(&payload),
    )
    .await;

    Ok(json_data_with_status(StatusCode::OK, payload))
}

/// GET /api/v1/cache/stats
///
/// Returns cache hit/miss counters from the proxy engine.
pub async fn get_cache_stats(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Single-process: read directly from shared Arc. Multi-worker: read from aggregated metrics.
    let (hits, misses) = if let Some(ch) = state.cache_hits() {
        (
            ch.load(Ordering::Relaxed),
            state
                .cache_misses()
                .map(|c| c.load(Ordering::Relaxed))
                .unwrap_or(0),
        )
    } else if let Some(agg) = state.aggregated_metrics() {
        (agg.total_cache_hits().await, agg.total_cache_misses().await)
    } else {
        (0, 0)
    };
    let total = hits + misses;
    let hit_rate = if total > 0 {
        (hits as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    Ok(json_data(serde_json::json!({
        "hits": hits,
        "misses": misses,
        "total": total,
        "hit_rate": (hit_rate * 100.0).round() / 100.0,
    })))
}

/// GET /api/v1/bans
///
/// Returns the list of currently banned IPs with remaining ban time.
pub async fn list_bans(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let bans = if let Some(bl) = state.ban_list() {
        // Single-process: read directly from shared DashMap
        bl.iter()
            .filter_map(|entry| {
                let rec = entry.value();
                let elapsed = rec.banned_at.elapsed().as_secs();
                if elapsed < rec.duration_s {
                    Some(serde_json::json!({
                        "ip": entry.key(),
                        "banned_seconds_ago": elapsed,
                        "remaining_seconds": rec.duration_s - elapsed,
                        "reason": rec.reason.as_str(),
                    }))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
    } else if let Some(agg) = state.aggregated_metrics() {
        // Multi-worker: read from aggregated metrics
        agg.merged_ban_list()
            .await
            .into_iter()
            .map(|(ip, remaining, duration, reason)| {
                serde_json::json!({
                    "ip": ip,
                    "banned_seconds_ago": duration.saturating_sub(remaining),
                    "remaining_seconds": remaining,
                    "reason": reason.as_str(),
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    Ok(json_data(serde_json::json!({
        "bans": bans,
        "total": bans.len(),
    })))
}

/// DELETE /api/v1/bans/:ip
///
/// Remove a specific IP from this node's ban list.
///
/// Single-process mode removes it from the map the proxy consults.
/// Supervisor mode has no map of its own: each worker holds one, so the
/// unban goes to every worker as a [`crate::workers::WorkerDirective`],
/// and the aggregated listing drops it at once rather than at the
/// workers' next report. 404 when no map on this node holds the IP.
pub async fn delete_ban(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(ip): PathParams<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // The map is keyed by text, the canonical spelling for every ban a
    // node sets itself. A ban an older control plane pushed may sit under
    // the operator's own, so the one asked for is tried as well.
    let canonical =
        lorica_cluster::messages::canonical_ban_target(&ip).filter(|canonical| *canonical != ip);
    let spellings: Vec<String> = std::iter::once(ip.clone()).chain(canonical).collect();
    let mut removed = false;
    if let Some(bl) = state.ban_list() {
        for spelling in &spellings {
            removed |= bl.remove(spelling).is_some();
        }
    } else if let (Some(agg), Some(directives)) =
        (state.aggregated_metrics(), state.worker_directives())
    {
        for spelling in spellings {
            removed |= agg.forget_ban(&spelling).await;
            // Sent whether or not a report carried it, so a ban a worker
            // set after its last report is lifted too. A send error means
            // no worker is running, and then no worker holds a ban.
            let _ = directives.send(crate::workers::WorkerDirective::Unban(spelling));
        }
    } else {
        return Err(ApiError::NotFound("ban list not available".to_string()));
    }
    if !removed {
        return Err(ApiError::NotFound(format!("IP {ip} not in ban list")));
    }
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(&state, &audit_ctx, "ban.delete", ("ban", &ip), None, None).await;
    Ok(json_data(serde_json::json!({
        "unbanned": true,
        "ip": ip,
    })))
}
