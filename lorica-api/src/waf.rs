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

//! WAF security events API for the management dashboard.

use axum::extract::{Extension, Query};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::db::{db_blocking, log_db_blocking};
use crate::error::{json_data, ApiError};
use crate::middleware::auth::Session;
use crate::server::AppState;
use lorica_waf::WafEvent;

/// The deepest one WAF-event read reaches, whatever `?limit=` asks for.
///
/// Public for the same reason as [`crate::logs::LOGS_QUERY_MAX_ROWS`]:
/// a surface paging over this source cannot reach a row past it, and
/// [`crate::automation::read`] refuses such an offset with a 400 naming
/// the depth rather than answering an empty page.
pub const WAF_EVENTS_MAX_ROWS: usize = 500;

/// Query parameters for the WAF events endpoint.
#[derive(Debug, Deserialize)]
pub struct WafEventsQuery {
    /// Maximum number of events to return (default 50).
    pub limit: Option<usize>,
    /// Filter by category (e.g. "sql_injection", "xss").
    pub category: Option<String>,
}

/// JSON envelope returned by the WAF events endpoint, including the engine's loaded rule count.
#[derive(Debug, Serialize)]
struct WafEventsResponse {
    events: Vec<WafEvent>,
    total: usize,
    rule_count: usize,
}

/// The window `total_1h` and `by_category_1h` count over.
const LAST_HOUR: std::time::Duration = std::time::Duration::from_secs(3600);

/// The window `total_24h` counts over: the longest the engine's
/// per-minute counters answer, so the no-log-store path never clamps it
/// to a shorter one.
const LAST_DAY: std::time::Duration = lorica_waf::engine::LONGEST_EVENT_WINDOW;

/// How old the persistent counters `GET /api/v1/waf/stats` answers may
/// be. The aggregates include whole-table passes under the log store's
/// one connection, which the access-log writer and the audit drain wait
/// on, and every open Security page polls them: within this age the
/// answer already computed is reused, so the table is scanned at most
/// once per this window however many dashboards are open. A clear
/// drops the cached answer.
pub const DASHBOARD_WAF_STATS_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(30);

/// Where the events `total_events` and `by_category` count are held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum StoredIn {
    /// The `waf_events` table, capped by `waf_event_retention`.
    LogStore,
    /// No log store: the engine's ring of the most recent events this
    /// process has seen since it started.
    Memory,
    /// Neither is wired: nothing is held.
    None,
}

/// JSON body of `GET /api/v1/waf/stats`.
///
/// `total_events` and `by_category` describe what is held, and
/// `stored_in` says where. The windowed counts are exact over their
/// window in every case.
#[derive(Debug, Serialize)]
struct WafStatsResponse {
    total_events: u64,
    total_24h: u64,
    total_1h: u64,
    rule_count: usize,
    by_category: Vec<CategoryCount>,
    by_category_1h: Vec<CategoryCount>,
    stored_in: StoredIn,
}

#[derive(Debug, Serialize)]
struct CategoryCount {
    category: String,
    count: u64,
}

fn category_counts(pairs: Vec<(String, u64)>) -> Vec<CategoryCount> {
    pairs
        .into_iter()
        .map(|(category, count)| CategoryCount { category, count })
        .collect()
}

/// GET /api/v1/waf/events - list recent WAF events
pub async fn get_waf_events(
    Extension(state): Extension<AppState>,
    Query(params): Query<WafEventsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = params.limit.unwrap_or(50).min(WAF_EVENTS_MAX_ROWS);
    let rule_count = state.waf_rule_count.unwrap_or(0);

    // Read from persistent store if available, fall back to in-memory buffer.
    // When a category filter is specified, it is applied at the SQL level for
    // the persistent store (so LIMIT applies to the filtered set), and
    // post-query for the in-memory fallback.
    let events = if let Some(ref store) = state.log_store {
        // Off the tokio worker (audit M-7 / backlog #23).
        let category = params.category.clone();
        log_db_blocking(store, move |s| {
            s.list_waf_events(limit, category.as_deref())
        })
        .await?
    } else if let Some(ref waf_buffer) = state.waf_event_buffer {
        let buf = waf_buffer.lock();
        let iter = buf.iter().rev();
        if let Some(ref cat) = params.category {
            iter.filter(|e| e.category.as_str() == cat.as_str())
                .take(limit)
                .cloned()
                .collect()
        } else {
            iter.take(limit).cloned().collect()
        }
    } else {
        vec![]
    };

    let total = events.len();
    Ok(json_data(WafEventsResponse {
        events,
        total,
        rule_count,
    }))
}

/// GET /api/v1/waf/stats - WAF statistics summary.
///
/// Aggregated at the SQL level via `COUNT(*)` + `GROUP BY category`
/// so the dashboard counter reflects the actual table size (up to
/// the configured `enforce_waf_retention` budget). The previous
/// implementation loaded up to 10 000 rows into memory and returned
/// `events.len()`, capping the counter at 10 000 once the retention
/// window exceeded that. `total_1h` and `by_category_1h` are the
/// rolling last hour the dashboard leads with. The persistent counters
/// are up to [`DASHBOARD_WAF_STATS_MAX_AGE`] old.
pub async fn get_waf_stats(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    waf_stats(&state, Some(DASHBOARD_WAF_STATS_MAX_AGE)).await
}

/// The answer [`get_waf_stats`] gives, with the persistent aggregates
/// reused while younger than `max_age` when one is given
/// ([`crate::log_store::LogStore::waf_event_stats_within`]) and
/// recomputed on every call otherwise.
///
/// # Errors
///
/// `Internal` when the blocking task could not be joined; a query
/// error answers empty counters, as it always has.
pub(crate) async fn waf_stats(
    state: &AppState,
    max_age: Option<std::time::Duration>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rule_count = state.waf_rule_count.unwrap_or(0);

    // Read from persistent store if available, fall back to in-memory buffer
    let (stats, stored_in) = if let Some(ref store) = state.log_store {
        // Off the tokio worker. COUNT(*) + GROUP BY scan the whole
        // waf_events table, which `waf_event_retention` caps.
        // The query Result is passed through untouched so a query
        // error still answers empty stats; only a join failure is a
        // hard error, as before.
        let stats = log_db_blocking(store, move |s| {
            Ok(match max_age {
                Some(max_age) => s.waf_event_stats_within(max_age),
                None => s.waf_event_stats(),
            })
        })
        .await?;
        (stats.unwrap_or_default(), StoredIn::LogStore)
    } else if let Some(ref waf_buffer) = state.waf_event_buffer {
        let (total, by_category) = {
            let buf = waf_buffer.lock();
            let mut counts = std::collections::HashMap::new();
            for event in buf.iter() {
                *counts
                    .entry(event.category.as_str().to_string())
                    .or_insert(0u64) += 1;
            }
            let mut by_category: Vec<(String, u64)> = counts.into_iter().collect();
            by_category.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            (buf.len() as u64, by_category)
        };
        // The windows come from the engine's per-minute counters, not
        // from the ring: the ring drops its oldest events past a few
        // hundred, and a count taken from it reads as the ring's size
        // during exactly the bursts an operator wants to see.
        let (day, hour) = match state.waf_engine {
            Some(ref engine) => (
                engine.event_counts_within(LAST_DAY),
                engine.event_counts_within(LAST_HOUR),
            ),
            None => Default::default(),
        };
        let stats = crate::log_store::WafEventStats {
            total,
            total_24h: day.total,
            total_1h: hour.total,
            by_category,
            by_category_1h: hour.by_category,
        };
        (stats, StoredIn::Memory)
    } else {
        (crate::log_store::WafEventStats::default(), StoredIn::None)
    };

    Ok(json_data(WafStatsResponse {
        total_events: stats.total,
        total_24h: stats.total_24h,
        total_1h: stats.total_1h,
        rule_count,
        by_category: category_counts(stats.by_category),
        by_category_1h: category_counts(stats.by_category_1h),
        stored_in,
    }))
}

/// GET /api/v1/waf/rules - list all WAF rules with enabled/disabled status,
/// and every category an event can carry (what the events filter offers)
pub async fn get_waf_rules(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rules = if let Some(ref engine) = state.waf_engine {
        engine.list_rules()
    } else {
        vec![]
    };
    let total = rules.len();
    let enabled = rules.iter().filter(|r| r.enabled).count();
    let categories: Vec<&str> = lorica_waf::RuleCategory::ALL
        .iter()
        .map(lorica_waf::RuleCategory::as_str)
        .collect();
    Ok(json_data(serde_json::json!({
        "rules": rules,
        "total": total,
        "enabled": enabled,
        "categories": categories,
    })))
}

/// JSON body for toggling a WAF rule on or off.
#[derive(Debug, Deserialize)]
pub struct RuleToggleRequest {
    /// Desired rule state (`true` = enabled).
    pub enabled: bool,
}

/// PUT /api/v1/waf/rules/:id - enable or disable a specific rule
///
/// The store is written first and the engine only once it holds: the
/// workers, the next restart and a follower all read the store, so a
/// toggle the store refused must not show as applied here.
pub async fn toggle_waf_rule(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    axum::extract::Path(rule_id): axum::extract::Path<u32>,
    Json(body): Json<RuleToggleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let engine = state
        .waf_engine
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("WAF engine not initialized".into()))?;

    if !engine.list_rules().iter().any(|r| r.id == rule_id) {
        return Err(ApiError::NotFound(format!("rule {rule_id} not found")));
    }
    let mut disabled_ids = engine.disabled_rule_ids();
    disabled_ids.retain(|id| *id != rule_id);
    if !body.enabled {
        disabled_ids.push(rule_id);
    }
    db_blocking(&state.store, move |store| {
        store.save_waf_disabled_rules(&disabled_ids)
    })
    .await?;
    if body.enabled {
        engine.enable_rule(rule_id);
    } else {
        engine.disable_rule(rule_id);
    }

    state.notify_config_changed();

    let payload = serde_json::json!({
        "rule_id": rule_id,
        "enabled": body.enabled,
    });
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.rule_toggle",
        ("waf_rule", &rule_id.to_string()),
        None,
        Some(&payload),
    )
    .await;

    Ok(json_data(payload))
}

/// DELETE /api/v1/waf/events - clear WAF event buffer
pub async fn clear_waf_events(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(ref engine) = state.waf_engine {
        engine.clear_events();
    }
    if let Some(ref waf_buffer) = state.waf_event_buffer {
        let mut buf = waf_buffer.lock();
        buf.clear();
    }
    if let Some(ref store) = state.log_store {
        // Drain queued WAF events before the wipe so in-flight rows
        // cannot land right after the DELETE (backlog #24 barrier).
        // Under `--workers` the rows are queued in each worker's log
        // writer, the one queue that carries its access-log and WAF
        // rows alike, so the access-log flush drains them too.
        crate::workers::clear_worker_telemetry(
            &state,
            crate::workers::WorkerTelemetryClear {
                access_logs: true,
                ..Default::default()
            },
        )
        .await;
        if let Some(ref writer) = state.log_writer {
            let _ = writer.flush().await;
        }
        log_db_blocking(store, |s| {
            s.clear_waf_events()
                .map_err(|e| format!("failed to clear WAF events: {e}"))
        })
        .await?;
    }

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.events_clear",
        ("waf_events", ""),
        None,
        None,
    )
    .await;

    Ok(json_data(serde_json::json!({"cleared": true})))
}

// ---- Custom WAF rules ----

/// JSON body for creating a user-defined WAF rule (regex pattern + category + severity).
#[derive(Debug, Deserialize)]
pub struct CreateCustomRuleRequest {
    /// Operator-assigned numeric rule id (must be unique).
    pub id: u32,
    /// Human-readable description.
    pub description: String,
    /// Rule category (e.g. `"sqli"`, `"xss"`).
    pub category: String,
    /// Rust `regex` pattern matched against the request.
    pub pattern: String,
    /// Severity on [`lorica_waf::SEVERITY_SCALE`] (higher = more
    /// urgent); [`lorica_waf::DEFAULT_CUSTOM_RULE_SEVERITY`] when absent.
    pub severity: Option<u8>,
}

/// The categories a custom rule can take: every rule category but the
/// one blocklist hits are recorded under.
pub fn custom_rule_categories() -> Vec<&'static str> {
    lorica_waf::RuleCategory::ALL
        .iter()
        .filter(|c| **c != lorica_waf::RuleCategory::IpBlocklist)
        .map(lorica_waf::RuleCategory::as_str)
        .collect()
}

/// POST /api/v1/waf/rules/custom - create a user-defined WAF rule
///
/// Validated in full (category, pattern, severity, an id no built-in
/// or custom rule holds) before anything is written, then written to
/// the store before the engine, for the reason [`toggle_waf_rule`]
/// gives.
pub async fn create_custom_rule(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    Json(body): Json<CreateCustomRuleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let engine = state
        .waf_engine
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("WAF engine not initialized".into()))?;

    let category = body
        .category
        .parse::<lorica_waf::RuleCategory>()
        .map_err(|e| ApiError::BadRequest(format!("invalid category: {e}")))?;
    if category == lorica_waf::RuleCategory::IpBlocklist {
        return Err(ApiError::BadRequest(
            "invalid category: ip_blocklist is reserved for IP blocklist hits".into(),
        ));
    }
    lorica_waf::WafEngine::compile_custom_pattern(&body.pattern).map_err(ApiError::BadRequest)?;
    let severity = body
        .severity
        .unwrap_or(lorica_waf::DEFAULT_CUSTOM_RULE_SEVERITY);
    if !lorica_waf::SEVERITY_SCALE.contains(&severity) {
        return Err(ApiError::BadRequest(format!(
            "invalid severity: {severity} is outside {}..={}",
            lorica_waf::SEVERITY_SCALE.start(),
            lorica_waf::SEVERITY_SCALE.end()
        )));
    }
    // A shared id would make the built-in rule's disable toggle and
    // every event attributed to the id ambiguous.
    if engine.is_builtin_rule(body.id) {
        return Err(ApiError::Conflict(format!(
            "rule {} is a built-in rule; a custom rule needs an id of its own",
            body.id
        )));
    }
    // Stored under the canonical name, whichever spelling was sent.
    let category_name = category.as_str();

    let audit_after = serde_json::json!({
        "id": body.id,
        "description": body.description.clone(),
        "category": category_name,
        "pattern": body.pattern.clone(),
        "severity": severity,
    });

    let rule_id = body.id;
    let stored_description = body.description.clone();
    let stored_pattern = body.pattern.clone();
    db_blocking(&state.store, move |store| {
        if store
            .load_waf_custom_rules()?
            .iter()
            .any(|(id, ..)| *id == rule_id)
        {
            return Err(ApiError::Conflict(format!(
                "custom rule {rule_id} already exists"
            )));
        }
        store.save_waf_custom_rule(
            rule_id,
            &stored_description,
            category_name,
            &stored_pattern,
            severity,
            true,
        )?;
        Ok(())
    })
    .await?;
    engine
        .add_custom_rule(
            rule_id,
            body.description.clone(),
            category,
            &body.pattern,
            severity,
        )
        .map_err(ApiError::BadRequest)?;

    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.custom_rule_create",
        ("waf_rule", &rule_id.to_string()),
        None,
        Some(&audit_after),
    )
    .await;

    Ok(json_data(serde_json::json!({
        "id": rule_id,
        "description": body.description,
        "created": true,
    })))
}

/// GET /api/v1/waf/rules/custom - list user-defined WAF rules, and the
/// categories a new one may take.
pub async fn list_custom_rules(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rules = if let Some(ref engine) = state.waf_engine {
        engine.list_custom_rules()
    } else {
        vec![]
    };
    let total = rules.len();
    Ok(json_data(serde_json::json!({
        "rules": rules,
        "total": total,
        "categories": custom_rule_categories(),
    })))
}

/// DELETE /api/v1/waf/rules/custom/:id - delete a user-defined WAF rule
pub async fn delete_custom_rule(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    axum::extract::Path(rule_id): axum::extract::Path<u32>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let engine = state
        .waf_engine
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("WAF engine not initialized".into()))?;

    db_blocking(&state.store, move |store| {
        if !store
            .load_waf_custom_rules()?
            .iter()
            .any(|(id, ..)| *id == rule_id)
        {
            return Err(ApiError::NotFound(format!("custom rule {rule_id}")));
        }
        store.delete_waf_custom_rule(rule_id)?;
        Ok(())
    })
    .await?;
    engine.remove_custom_rule(rule_id);
    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.custom_rule_delete",
        ("waf_rule", &rule_id.to_string()),
        None,
        None,
    )
    .await;

    Ok(json_data(
        serde_json::json!({"deleted": true, "id": rule_id}),
    ))
}

// ---- IP Blocklist endpoints ----

/// GET /api/v1/waf/blocklist - get IP blocklist status
///
/// `last_refreshed_at` is when this process last loaded the list, null
/// before the first load. A failed refresh keeps the previous list and
/// does not move it, so a stale time is a refresh that keeps failing.
/// Under `--workers` each worker fetches its own copy on the same
/// schedule; the time answered is the supervisor's.
pub async fn get_blocklist_status(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (enabled, count, last_refreshed_at) = if let Some(ref engine) = state.waf_engine {
        let bl = engine.ip_blocklist();
        (bl.is_enabled(), bl.len(), bl.loaded_at())
    } else {
        (false, 0, None)
    };
    Ok(json_data(serde_json::json!({
        "enabled": enabled,
        "ip_count": count,
        "source": lorica_waf::ip_blocklist::DEFAULT_BLOCKLIST_URL,
        "last_refreshed_at": last_refreshed_at,
    })))
}

/// JSON body for toggling the IP blocklist on or off.
#[derive(Debug, Deserialize)]
pub struct BlocklistToggleRequest {
    /// Desired state for the IP blocklist (`true` = active).
    pub enabled: bool,
}

/// PUT /api/v1/waf/blocklist - enable or disable the IP blocklist
///
/// Turning it on fetches the list into this process at once, so the
/// answer counts what is now enforced; before, the list stayed empty
/// until the six-hourly refresh. Each worker fetches its own copy when
/// the reload this signals reaches it ([`apply_waf_state`]). A failed
/// fetch leaves the blocklist on, empty, and says why in `load_error`.
pub async fn toggle_blocklist(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    Json(body): Json<BlocklistToggleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let engine = state
        .waf_engine
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("WAF engine not initialized".into()))?;

    let enabled = body.enabled;
    db_blocking(&state.store, move |store| {
        let mut settings = store.get_global_settings()?;
        settings.ip_blocklist_enabled = enabled;
        store.update_global_settings(&settings)
    })
    .await?;

    let turned_on = enabled && !engine.ip_blocklist().is_enabled();
    engine.ip_blocklist().set_enabled(enabled);
    let load_error = if turned_on {
        fetch_and_load_blocklist(engine.ip_blocklist()).await.err()
    } else {
        None
    };
    let count = engine.ip_blocklist().len();

    // Notify workers so they apply the new blocklist state
    state.notify_config_changed();

    let mut payload = serde_json::json!({
        "enabled": body.enabled,
        "ip_count": count,
    });
    if let Some(reason) = &load_error {
        payload["load_error"] = serde_json::Value::String(reason.clone());
    }
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.blocklist_toggle",
        ("waf_blocklist", ""),
        None,
        Some(&payload),
    )
    .await;

    Ok(json_data(payload))
}

/// What [`apply_waf_state`] changed that its caller has to act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WafStateApplied {
    /// The IP blocklist went from off to on: the list itself is not in
    /// the store and has to be fetched.
    pub blocklist_turned_on: bool,
}

/// Bring `engine` in line with the WAF state `store` holds: the IP
/// blocklist's enable flag, the disabled built-in rules and the custom
/// rules.
///
/// Every process that evaluates requests or answers the WAF API calls
/// it, at start and on every configuration change, so a change written
/// by another process (the API in supervisor mode, replication on a
/// follower) reaches this one's engine. A part the store cannot read
/// is left as it was, and logged.
pub fn apply_waf_state(
    store: &lorica_config::ConfigStore,
    engine: &lorica_waf::WafEngine,
) -> WafStateApplied {
    let mut blocklist_turned_on = false;
    match store.get_global_settings() {
        Ok(settings) => {
            let blocklist = engine.ip_blocklist();
            blocklist_turned_on = settings.ip_blocklist_enabled && !blocklist.is_enabled();
            blocklist.set_enabled(settings.ip_blocklist_enabled);
        }
        Err(e) => tracing::warn!(error = %e, "WAF state: settings unreadable, blocklist flag kept"),
    }
    match store.load_waf_disabled_rules() {
        Ok(ids) => engine.set_disabled_rules(&ids),
        Err(e) => tracing::warn!(error = %e, "WAF state: disabled rules unreadable, kept"),
    }
    match store.load_waf_custom_rules() {
        Ok(rows) => {
            // A row whose category this build does not know is left out
            // rather than filed under another category, which would put
            // its hits in the wrong place on every surface that counts
            // them.
            let rules =
                rows.into_iter()
                    .filter_map(|(id, description, category, pattern, severity, enabled)| {
                        match category.parse() {
                            Ok(category) => Some(lorica_waf::CustomRule {
                                id,
                                description,
                                category,
                                pattern,
                                severity,
                                enabled,
                            }),
                            Err(_) => {
                                tracing::warn!(
                                    rule_id = id,
                                    %category,
                                    "WAF state: custom rule left out, unknown category"
                                );
                                None
                            }
                        }
                    })
                    .collect();
            for (id, reason) in engine.replace_custom_rules(rules) {
                tracing::warn!(rule_id = id, %reason, "WAF state: custom rule left out");
            }
        }
        Err(e) => tracing::warn!(error = %e, "WAF state: custom rules unreadable, kept"),
    }
    WafStateApplied {
        blocklist_turned_on,
    }
}

/// Fetch and load the blocklist from the remote URL.
/// Shared between the manual reload endpoint and the background task.
pub async fn fetch_and_load_blocklist(
    blocklist: &lorica_waf::IpBlocklist,
) -> Result<usize, String> {
    let url = lorica_waf::ip_blocklist::DEFAULT_BLOCKLIST_URL;

    // Disable redirect following on the blocklist fetcher : the
    // blocklist URL is operator-configurable (or comes from a third-
    // party feed) ; a redirect to an internal address would let an
    // attacker who controls the feed pivot into the supervisor's
    // loopback. Audit L-7.
    let tls = lorica_tls::http_client::public().map_err(|e| format!("trust roots: {e}"))?;
    let client = lorica_tls::http_client::client_builder(tls)
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("failed to fetch blocklist: {e}"))?;

    if !response.status().is_success() {
        return Err(format!("blocklist fetch returned {}", response.status()));
    }

    let text = response
        .text()
        .await
        .map_err(|e| format!("failed to read blocklist body: {e}"))?;

    Ok(blocklist.load_from_text(&text))
}

/// The code of a blocklist reload whose fetch failed (502): the reason
/// names the source's answer, which an operator can act on.
pub const BLOCKLIST_FETCH_FAILED: &str = "blocklist_fetch_failed";

/// POST /api/v1/waf/blocklist/reload - reload the IP blocklist from the remote URL
///
/// Fetched into this process, then, in supervisor mode, into every
/// worker, each of which enforces its own copy.
pub async fn reload_blocklist(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let engine = state
        .waf_engine
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("WAF engine not initialized".into()))?;

    let count = fetch_and_load_blocklist(engine.ip_blocklist())
        .await
        .map_err(|reason| {
            ApiError::coded(
                http::StatusCode::BAD_GATEWAY,
                BLOCKLIST_FETCH_FAILED,
                reason,
            )
        })?;
    // Supervisor mode: each worker holds its own copy of the list.
    if let Some(directives) = state.worker_directives() {
        let _ = directives.send(crate::workers::WorkerDirective::RefreshBlocklist);
    }

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.blocklist_reload",
        ("waf_blocklist", ""),
        None,
        None,
    )
    .await;

    Ok(json_data(serde_json::json!({
        "reloaded": true,
        "ip_count": count,
        "source": lorica_waf::ip_blocklist::DEFAULT_BLOCKLIST_URL,
    })))
}

/// Spawn a background task that refreshes the IP blocklist periodically.
///
/// Default interval: 6 hours (matching the Data-Shield update frequency).
/// Only fetches if the blocklist is enabled. Failures are logged, never fatal.
/// Ends when the process's shutdown begins ([`crate::shutdown`]).
pub fn spawn_blocklist_refresh(
    engine: std::sync::Arc<lorica_waf::WafEngine>,
    interval: std::time::Duration,
    tracker: &tokio_util::task::TaskTracker,
) -> tokio::task::JoinHandle<()> {
    tracker.spawn(async move {
        // Initial fetch at startup if blocklist is already enabled (restored from settings)
        if engine.ip_blocklist().is_enabled() {
            match fetch_and_load_blocklist(engine.ip_blocklist()).await {
                Ok(count) => {
                    tracing::info!(count, "IP blocklist loaded at startup");
                }
                Err(e) => {
                    tracing::warn!(error = %e, "IP blocklist initial load failed");
                }
            }
        }

        while crate::shutdown::sleep(interval).await {
            if !engine.ip_blocklist().is_enabled() {
                tracing::debug!("IP blocklist disabled, skipping refresh");
                continue;
            }

            match fetch_and_load_blocklist(engine.ip_blocklist()).await {
                Ok(count) => {
                    tracing::info!(count, "IP blocklist refreshed from remote");
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "IP blocklist refresh failed, keeping previous list"
                    );
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn event(category: lorica_waf::RuleCategory, ago: chrono::Duration) -> WafEvent {
        WafEvent {
            rule_id: 942_100,
            description: "test".into(),
            category,
            severity: 5,
            matched_field: "query".into(),
            matched_value: "x".into(),
            timestamp: (chrono::Utc::now() - ago).to_rfc3339(),
            client_ip: "192.0.2.10".into(),
            route_hostname: "example.com".into(),
            action: "blocked".into(),
        }
    }

    async fn stats_of(state: &AppState) -> serde_json::Value {
        let Json(body) = waf_stats(state, None).await.expect("stats");
        body["data"].clone()
    }

    /// Without a log store the counts come from the engine: the stored
    /// total is the ring's length, the windows are exact past it.
    #[tokio::test]
    async fn without_a_log_store_the_windows_are_not_bounded_by_the_ring() {
        let (mut state, _sessions, _limiter) = crate::tests::test_state().await;
        let engine = Arc::new(lorica_waf::WafEngine::new());
        state.waf_event_buffer = Some(engine.event_buffer());
        state.waf_engine = Some(Arc::clone(&engine));
        let recent = 600;
        engine.record_events(
            (0..recent)
                .map(|_| event(lorica_waf::RuleCategory::Xss, chrono::Duration::zero()))
                .collect(),
        );
        engine.record_events(vec![event(
            lorica_waf::RuleCategory::SqlInjection,
            chrono::Duration::hours(2),
        )]);
        let ring = engine.event_count() as u64;
        assert!(
            ring < recent,
            "the ring must overflow for this to mean anything"
        );

        let data = stats_of(&state).await;
        assert_eq!(data["stored_in"], "memory");
        assert_eq!(data["total_events"], ring);
        assert_eq!(data["total_1h"], recent);
        assert_eq!(data["total_24h"], recent + 1);
        assert_eq!(
            data["by_category_1h"],
            serde_json::json!([{ "category": "xss", "count": recent }])
        );
    }

    #[tokio::test]
    async fn with_a_log_store_the_last_hour_is_counted_from_the_table() {
        let (mut state, _sessions, _limiter) = crate::tests::test_state().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(crate::log_store::LogStore::open(dir.path()).expect("open"));
        for ago in [chrono::Duration::minutes(10), chrono::Duration::minutes(50)] {
            store
                .insert_waf_event(&event(lorica_waf::RuleCategory::Xss, ago))
                .expect("insert");
        }
        store
            .insert_waf_event(&event(
                lorica_waf::RuleCategory::PathTraversal,
                chrono::Duration::hours(3),
            ))
            .expect("insert");
        state.log_store = Some(store);

        let data = stats_of(&state).await;
        assert_eq!(data["stored_in"], "log_store");
        assert_eq!(data["total_events"], 3);
        assert_eq!(data["total_24h"], 3);
        assert_eq!(data["total_1h"], 2);
        assert_eq!(
            data["by_category_1h"],
            serde_json::json!([{ "category": "xss", "count": 2 }])
        );
        assert_eq!(data["by_category"].as_array().expect("array").len(), 2);
    }

    #[tokio::test]
    async fn the_stats_answer_carries_every_field_when_nothing_is_wired() {
        let (state, _sessions, _limiter) = crate::tests::test_state().await;
        let data = stats_of(&state).await;
        assert_eq!(
            data,
            serde_json::json!({
                "total_events": 0,
                "total_24h": 0,
                "total_1h": 0,
                "rule_count": 0,
                "by_category": [],
                "by_category_1h": [],
                "stored_in": "none",
            })
        );
    }

    /// The dashboard's endpoint reuses the persistent aggregates within
    /// [`DASHBOARD_WAF_STATS_MAX_AGE`], so a page polling it does not
    /// scan the table on every call, and a clear is seen at once.
    #[tokio::test]
    async fn the_dashboard_stats_are_cached_and_a_clear_is_seen_at_once() {
        let (mut state, _sessions, _limiter) = crate::tests::test_state().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(crate::log_store::LogStore::open(dir.path()).expect("open"));
        let insert = |store: &crate::log_store::LogStore| {
            store
                .insert_waf_event(&event(
                    lorica_waf::RuleCategory::Xss,
                    chrono::Duration::zero(),
                ))
                .expect("insert");
        };
        insert(&store);
        state.log_store = Some(Arc::clone(&store));
        let dashboard_total = |state: AppState| async move {
            let Json(body) = get_waf_stats(Extension(state)).await.expect("stats");
            body["data"]["total_events"].clone()
        };

        assert_eq!(dashboard_total(state.clone()).await, 1);
        insert(&store);
        assert_eq!(
            dashboard_total(state.clone()).await,
            1,
            "a second poll within the age reuses the first answer"
        );
        assert_eq!(
            stats_of(&state).await["total_events"],
            2,
            "the table holds both"
        );

        store.clear_waf_events().expect("clear");
        assert_eq!(dashboard_total(state).await, 0);
    }

    #[tokio::test]
    async fn the_blocklist_status_answers_when_the_list_was_last_loaded() {
        let (mut state, _sessions, _limiter) = crate::tests::test_state().await;
        let engine = Arc::new(lorica_waf::WafEngine::new());
        state.waf_engine = Some(Arc::clone(&engine));
        let status = |state: AppState| async move {
            let Json(body) = get_blocklist_status(Extension(state))
                .await
                .expect("status");
            body["data"].clone()
        };

        assert!(status(state.clone()).await["last_refreshed_at"].is_null());

        engine.ip_blocklist().load_from_text("192.0.2.10\n");
        let loaded = engine.ip_blocklist().loaded_at().expect("loaded");
        let data = status(state).await;
        assert_eq!(data["ip_count"], 1);
        let answered: chrono::DateTime<chrono::Utc> =
            serde_json::from_value(data["last_refreshed_at"].clone()).expect("a timestamp");
        assert_eq!(answered, loaded);
    }

    /// A node whose API runs a WAF engine, and an operator's cookie.
    async fn node_with_waf() -> (
        AppState,
        crate::middleware::auth::SessionStore,
        crate::middleware::rate_limit::RateLimiter,
        String,
    ) {
        let (mut state, sessions, limiter) = crate::tests::test_state().await;
        state.waf_engine = Some(Arc::new(lorica_waf::WafEngine::new()));
        let cookie = crate::tests::setup_admin_and_login(&state, &sessions, &limiter).await;
        (state, sessions, limiter, cookie)
    }

    fn custom_rule(id: u32, severity: u8) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "description": "probe",
            "category": "xss",
            "pattern": "evil-probe",
            "severity": severity,
        })
    }

    /// A custom rule under a built-in rule's id, or scored off the scale
    /// the built-in rules use, was stored and loaded as sent.
    #[tokio::test]
    async fn a_custom_rule_off_the_scale_or_under_a_builtin_id_is_refused() {
        let (state, sessions, limiter, cookie) = node_with_waf().await;
        let engine = Arc::clone(state.waf_engine.as_ref().expect("engine"));
        let post = |body: serde_json::Value| {
            let (state, sessions, limiter, cookie) = (
                state.clone(),
                sessions.clone(),
                limiter.clone(),
                cookie.clone(),
            );
            async move {
                crate::tests::send(
                    &state,
                    &sessions,
                    &limiter,
                    "POST",
                    "/api/v1/waf/rules/custom",
                    &cookie,
                    Some(body),
                )
                .await
                .status()
            }
        };
        let free_id = 90_001;
        assert!(!engine.is_builtin_rule(free_id));
        let in_scale = *lorica_waf::SEVERITY_SCALE.start();

        for builtin in engine.list_rules() {
            assert_eq!(
                post(custom_rule(builtin.id, in_scale)).await,
                http::StatusCode::CONFLICT,
                "rule {}",
                builtin.id
            );
        }
        let off_scale = [
            lorica_waf::SEVERITY_SCALE.start().checked_sub(1),
            lorica_waf::SEVERITY_SCALE.end().checked_add(1),
        ];
        for severity in off_scale.into_iter().flatten() {
            assert_eq!(
                post(custom_rule(free_id, severity)).await,
                http::StatusCode::BAD_REQUEST,
                "severity {severity}"
            );
        }
        assert!(state
            .store
            .lock()
            .await
            .load_waf_custom_rules()
            .expect("load")
            .is_empty());
        assert!(engine.list_custom_rules().is_empty());

        for severity in lorica_waf::SEVERITY_SCALE {
            assert_eq!(
                post(custom_rule(free_id + u32::from(severity), severity)).await,
                http::StatusCode::OK,
                "severity {severity}"
            );
        }
    }

    /// A stored row whose category this build cannot read used to load
    /// as a protocol-violation rule; it is left out, and the rest load.
    #[tokio::test]
    async fn a_stored_custom_rule_with_an_unknown_category_is_left_out() {
        let store = lorica_config::ConfigStore::open_in_memory().expect("test setup");
        let engine = lorica_waf::WafEngine::new();
        assert!("nope".parse::<lorica_waf::RuleCategory>().is_err());
        store
            .save_waf_custom_rule(7, "unknown", "nope", "evil-probe", 4, true)
            .expect("save");
        store
            .save_waf_custom_rule(
                8,
                "known",
                lorica_waf::RuleCategory::Xss.as_str(),
                "evil-probe",
                4,
                true,
            )
            .expect("save");

        apply_waf_state(&store, &engine);

        let ids: Vec<u32> = engine.list_custom_rules().iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![8]);
    }
}
