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

use axum::extract::Extension;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::db::{db_blocking, log_db_blocking};
use crate::error::{json_data, ApiError};
use crate::extract::{JsonBody, PathParams, QueryParams};
use crate::granted_names::GrantedNames;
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
    QueryParams(params): QueryParams<WafEventsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    waf_events(&state, params, None).await
}

/// The answer [`get_waf_events`] gives, reduced to the events whose host
/// `names` cover when some are given, the limit counting those.
///
/// # Errors
///
/// The store's error text.
pub(crate) async fn waf_events(
    state: &AppState,
    params: WafEventsQuery,
    names: Option<GrantedNames>,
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
            s.list_waf_events(limit, category.as_deref(), names.as_ref())
        })
        .await?
    } else if let Some(ref waf_buffer) = state.waf_event_buffer {
        let buf = waf_buffer.lock();
        buf.iter()
            .rev()
            .filter(|e| {
                params
                    .category
                    .as_deref()
                    .is_none_or(|category| e.category.as_str() == category)
            })
            .filter(|e| {
                names
                    .as_ref()
                    .is_none_or(|names| names.covers(&e.route_hostname))
            })
            .take(limit)
            .cloned()
            .collect()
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
    waf_stats(&state, Some(DASHBOARD_WAF_STATS_MAX_AGE), None).await
}

/// The answer [`get_waf_stats`] gives, with the persistent aggregates
/// reused while younger than `max_age` when one is given
/// ([`crate::log_store::LogStore::waf_event_stats_within`]) and
/// recomputed on every call otherwise. With `names`, the counters are of
/// the events whose host they cover.
///
/// # Errors
///
/// `Internal` when the blocking task could not be joined; a query
/// error answers empty counters, as it always has.
pub(crate) async fn waf_stats(
    state: &AppState,
    max_age: Option<std::time::Duration>,
    names: Option<GrantedNames>,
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
            Ok(match (names, max_age) {
                (Some(names), max_age) => {
                    s.granted_waf_event_stats_within(&names, max_age.unwrap_or_default())
                }
                (None, Some(max_age)) => s.waf_event_stats_within(max_age),
                (None, None) => s.waf_event_stats(),
            })
        })
        .await?;
        (stats.unwrap_or_default(), StoredIn::LogStore)
    } else if let (Some(waf_buffer), Some(names)) = (&state.waf_event_buffer, &names) {
        (
            granted_ring_stats(&waf_buffer.lock(), names),
            StoredIn::Memory,
        )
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

/// The counters of the ring's events whose host `names` cover. The
/// windows come from the ring too: the engine's per-minute counters name
/// no host. They are therefore a lower bound once the ring has dropped
/// events.
fn granted_ring_stats(
    ring: &std::collections::VecDeque<WafEvent>,
    names: &GrantedNames,
) -> crate::log_store::WafEventStats {
    let now = chrono::Utc::now();
    let mut counts = std::collections::BTreeMap::<&str, (u64, u64)>::new();
    let mut stats = crate::log_store::WafEventStats::default();
    for event in ring.iter().filter(|e| names.covers(&e.route_hostname)) {
        let age = chrono::DateTime::parse_from_rfc3339(&event.timestamp)
            .ok()
            .and_then(|at| (now - at.with_timezone(&chrono::Utc)).to_std().ok())
            .unwrap_or_default();
        let in_last_hour = u64::from(age <= LAST_HOUR);
        stats.total += 1;
        stats.total_24h += u64::from(age <= LAST_DAY);
        stats.total_1h += in_last_hour;
        let count = counts.entry(event.category.as_str()).or_default();
        count.0 += 1;
        count.1 += in_last_hour;
    }
    for (category, (all, hour)) in counts {
        stats.by_category.push((category.to_string(), all));
        if hour > 0 {
            stats.by_category_1h.push((category.to_string(), hour));
        }
    }
    for list in [&mut stats.by_category, &mut stats.by_category_1h] {
        list.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    }
    stats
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
    PathParams(rule_id): PathParams<u32>,
    JsonBody(body): JsonBody<RuleToggleRequest>,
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
    JsonBody(body): JsonBody<CreateCustomRuleRequest>,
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
    PathParams(rule_id): PathParams<u32>,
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

/// The most bytes one blocklist fetch reads, after any content decoding.
///
/// Past it the fetch fails as [`BlocklistFetchError::TooLarge`] and the
/// list in place stays. The default feed weighed about 1.5 MB (about
/// 107 000 addresses, one per line) on 2026-12-11, so this leaves it ten
/// times room to grow. A source the operator chose can be anything, a
/// wrong URL included, and the body used to be read with no limit at
/// all.
pub const BLOCKLIST_MAX_BYTES: usize = 16 * 1024 * 1024;

/// The most distinct addresses a node blocks, every source together, and
/// so the most one source may list.
///
/// The source that passes it fails as
/// [`BlocklistFetchError::TooManyAddresses`] and keeps what it brought
/// before. About ten times the default feed's
/// 107 000 addresses, the same room to grow [`BLOCKLIST_MAX_BYTES`]
/// leaves, and about what that many bytes hold in IPv4 lines. The byte
/// cap alone does not bound the set: short IPv6 forms put three times
/// as many addresses in the same bytes, and every process that enforces
/// the list holds the whole set in memory.
pub const BLOCKLIST_MAX_ADDRESSES: usize = 1_000_000;

/// How long one blocklist fetch may take, connection to last byte.
pub const BLOCKLIST_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Why a blocklist fetch failed, in a closed vocabulary.
///
/// What a status, a toggle answer or a refused reload reports of a
/// failure is [`Self::class`] and [`Self::message`]: neither carries
/// text from the response, which is never echoed anywhere, so a source
/// URL pointed somewhere else can at most be fetched blind (issue #74).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlocklistFetchError {
    /// The source could not be reached: name resolution, connection,
    /// TLS or the transfer failed.
    Unreachable,
    /// The source did not finish answering within
    /// [`BLOCKLIST_FETCH_TIMEOUT`].
    Timeout,
    /// The source answered with this status other than a success.
    /// Redirects are not followed, so a 3xx lands here too.
    HttpStatus(u16),
    /// The body is larger than [`BLOCKLIST_MAX_BYTES`].
    TooLarge,
    /// The body holds more than [`BLOCKLIST_MAX_ADDRESSES`] addresses,
    /// alone or with those of the sources before it.
    /// Classed with [`Self::TooLarge`]: both are a list past what this
    /// node holds.
    TooManyAddresses,
    /// The body holds no IP address this node would block.
    NoAddress,
    /// This node could not build its HTTP client.
    Internal,
}

impl BlocklistFetchError {
    /// Every class [`Self::class`] answers, for a surface that
    /// documents the vocabulary.
    pub const CLASSES: [&'static str; 6] = [
        "unreachable",
        "timeout",
        "http_status",
        "too_large",
        "no_address",
        "internal",
    ];

    /// The failure's short fixed name, one of [`Self::CLASSES`].
    pub fn class(self) -> &'static str {
        match self {
            BlocklistFetchError::Unreachable => Self::CLASSES[0],
            BlocklistFetchError::Timeout => Self::CLASSES[1],
            BlocklistFetchError::HttpStatus(_) => Self::CLASSES[2],
            BlocklistFetchError::TooLarge | BlocklistFetchError::TooManyAddresses => {
                Self::CLASSES[3]
            }
            BlocklistFetchError::NoAddress => Self::CLASSES[4],
            BlocklistFetchError::Internal => Self::CLASSES[5],
        }
    }

    /// The failure as a sentence an operator reads, built from the class
    /// and the status code alone.
    pub fn message(self) -> String {
        match self {
            BlocklistFetchError::Unreachable => {
                "the blocklist source could not be reached".to_string()
            }
            BlocklistFetchError::Timeout => format!(
                "the blocklist source did not answer within {} s",
                BLOCKLIST_FETCH_TIMEOUT.as_secs()
            ),
            BlocklistFetchError::HttpStatus(status) => {
                format!("the blocklist source answered HTTP {status}")
            }
            BlocklistFetchError::TooLarge => format!(
                "the blocklist source is larger than the {} MiB cap",
                BLOCKLIST_MAX_BYTES / (1024 * 1024)
            ),
            BlocklistFetchError::TooManyAddresses => format!(
                "the blocklist source brings more than the {BLOCKLIST_MAX_ADDRESSES} addresses \
                 a node holds, every source together"
            ),
            BlocklistFetchError::NoAddress => {
                "the blocklist source holds no IP address this node would block".to_string()
            }
            BlocklistFetchError::Internal => {
                "this node could not build the client that fetches the blocklist".to_string()
            }
        }
    }

    fn as_failure(self) -> lorica_waf::ip_blocklist::LoadFailure {
        lorica_waf::ip_blocklist::LoadFailure {
            class: self.class(),
            message: self.message(),
        }
    }

    /// The class of a transfer that failed, logged without its URL: the
    /// source's query string may carry what its owner considers a
    /// token, and the log reaches places the settings do not.
    fn from_transfer(error: reqwest::Error, step: &'static str) -> Self {
        let failure = if error.is_timeout() {
            BlocklistFetchError::Timeout
        } else {
            BlocklistFetchError::Unreachable
        };
        tracing::warn!(error = %error.without_url(), step, "IP blocklist: source transfer failed");
        failure
    }
}

impl std::fmt::Display for BlocklistFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for BlocklistFetchError {}

/// Where a process fetches the IP blocklist from, how often, and what it
/// never blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocklistSource {
    /// The URLs fetched, in order: the stored source or the built-in
    /// feed, then the extra ones.
    pub urls: Vec<String>,
    /// The wait between two periodic fetches.
    pub refresh_interval: std::time::Duration,
    /// The networks of `trusted_proxies` and
    /// `proxy_protocol_trusted_cidrs`: what is in front of this node. A
    /// listed address inside one is left out of the list, as loopback,
    /// unspecified and link-local addresses are ([`is_never_blocked`]).
    pub protected: Vec<ipnet::IpNet>,
}

impl BlocklistSource {
    /// The source `settings` describe.
    ///
    /// The interval is held to its bounds here as well as at every
    /// writer: a row edited by hand reaches this function unchecked, and
    /// an interval of 0 would turn the refresh loop into a fetch loop.
    /// An entry of the protected lists that does not parse is skipped;
    /// the writers refuse one.
    pub fn from_settings(settings: &lorica_config::models::GlobalSettings) -> Self {
        use lorica_config::validation::settings::bounds::{
            IP_BLOCKLIST_REFRESH_INTERVAL_S_MAX, IP_BLOCKLIST_REFRESH_INTERVAL_S_MIN,
        };
        let interval_s = settings.ip_blocklist_refresh_interval_s.clamp(
            IP_BLOCKLIST_REFRESH_INTERVAL_S_MIN,
            IP_BLOCKLIST_REFRESH_INTERVAL_S_MAX,
        );
        let protected = settings
            .trusted_proxies
            .iter()
            .chain(&settings.proxy_protocol_trusted_cidrs)
            .filter_map(|entry| lorica_config::connection_filter::parse_cidr(entry).ok())
            .collect();
        Self {
            urls: settings
                .ip_blocklist_sources()
                .into_iter()
                .map(str::to_string)
                .collect(),
            refresh_interval: std::time::Duration::from_secs(u64::from(interval_s)),
            protected,
        }
    }

    /// What the lists fetched from this source are installed for: the URLs
    /// and the protected networks. A change of either supersedes the
    /// fetches in flight ([`lorica_waf::ip_blocklist::ListOrigin`]).
    pub fn origin(&self) -> lorica_waf::ip_blocklist::ListOrigin {
        lorica_waf::ip_blocklist::ListOrigin::new(
            &self.urls,
            self.protected.iter().map(ipnet::IpNet::trunc),
        )
    }

    /// The source `store` holds, or the shipped defaults when its
    /// settings cannot be read, which is logged.
    pub fn stored(store: &lorica_config::ConfigStore) -> Self {
        match store.get_global_settings() {
            Ok(settings) => Self::from_settings(&settings),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "settings unreadable; the IP blocklist uses its default source"
                );
                Self::from_settings(&lorica_config::models::GlobalSettings::default())
            }
        }
    }
}

/// Whether `ip` stays off the blocklist whatever the source lists:
/// loopback, unspecified and link-local addresses, and any address in
/// `protected`. A hostile or broken feed must not be able to ban the
/// node's own health checks or the load balancer in front of it.
pub fn is_never_blocked(ip: &std::net::IpAddr, protected: &[ipnet::IpNet]) -> bool {
    let ip = ip.to_canonical();
    let link_local = match ip {
        std::net::IpAddr::V4(v4) => v4.is_link_local(),
        std::net::IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    ip.is_loopback()
        || ip.is_unspecified()
        || link_local
        || protected.iter().any(|net| net.contains(&ip))
}

/// GET /api/v1/waf/blocklist - get IP blocklist status
///
/// `source` is the stored source resolved to `default_source` when none
/// is stored, `null` for a Viewer when a source is stored: its URL is
/// shown to the roles that act on it, not to the least-trusted one.
/// `source_plaintext` says the source is fetched over `http`.
/// `refresh_interval_s` is the interval the refresh runs on, the stored
/// one held to its bounds.
///
/// `sources` holds one entry per URL fetched (issue #88), in order, each
/// with its own count, age and last failure, so one dead source does not
/// hide behind the others; its `url` is `null` for a Viewer unless it is
/// the built-in feed. The fields beside it describe them together:
/// `source` is the first, `source_plaintext` is true when any is fetched
/// over `http`, `last_refreshed_at` is the oldest one's and `last_error`
/// the first failing one's.
///
/// `enabled`, `ip_count`, `excluded_count`, `last_refreshed_at` and
/// `last_error` describe the list this node enforces. Under `--workers`
/// the supervisor fetches it and hands each worker a copy, a worker
/// started later included, so they describe every process.
/// `excluded_count` is how many addresses the source listed that were
/// left out ([`is_never_blocked`]). `last_error` is the class and the
/// sentence of the last failed fetch, `null` once a fetch has loaded
/// the list. `last_refreshed_at` is when the list was last loaded, null
/// before the first load; a failed refresh keeps the previous list and
/// does not move it, so a stale time is a refresh that keeps failing.
/// The list a node saved before a restart, put back until the first
/// fetch lands, keeps the time it was loaded then.
pub async fn get_blocklist_status(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let settings = db_blocking(&state.store, |store| store.get_global_settings()).await?;
    let (enabled, count, excluded, last_refreshed_at, last_error) =
        if let Some(ref engine) = state.waf_engine {
            let bl = engine.ip_blocklist();
            (
                bl.is_enabled(),
                bl.len(),
                bl.excluded_count(),
                bl.loaded_at(),
                bl.last_load_failure(),
            )
        } else {
            (false, 0, 0, None, None)
        };
    let source = BlocklistSource::from_settings(&settings);
    let default_source = lorica_config::models::GlobalSettings::DEFAULT_IP_BLOCKLIST_SOURCE_URL;
    let is_viewer = session.role < lorica_config::models::Role::Operator;
    let withheld = is_viewer && settings.ip_blocklist_source_url.is_some();
    let is_plaintext = lorica_config::validation::settings::ip_blocklist_source_is_plaintext;
    let loaded = state
        .waf_engine
        .as_ref()
        .map(|engine| engine.ip_blocklist().sources())
        .unwrap_or_default();
    let sources: Vec<serde_json::Value> = source
        .urls
        .iter()
        .map(|url| {
            let of_url = loaded.iter().find(|loaded| loaded.url == *url);
            let list = of_url.and_then(|source| source.list.as_ref());
            let failure = of_url.and_then(|source| source.last_failure.as_ref());
            let shown = !is_viewer || url == default_source;
            serde_json::json!({
                "url": shown.then_some(url),
                "plaintext": is_plaintext(url),
                "ip_count": list.map_or(0, |list| list.addresses.len()),
                "excluded_count": list.map_or(0, |list| list.excluded),
                "last_refreshed_at": list.map(|list| list.loaded_at),
                "last_error": failure.map(load_failure_json),
            })
        })
        .collect();
    Ok(json_data(serde_json::json!({
        "enabled": enabled,
        "ip_count": count,
        "excluded_count": excluded,
        "source": (!withheld).then(|| source.urls.first()).flatten(),
        "source_plaintext": source.urls.iter().any(|url| is_plaintext(url)),
        "sources": sources,
        "default_source": default_source,
        "refresh_interval_s": source.refresh_interval.as_secs(),
        "last_refreshed_at": last_refreshed_at,
        "last_error": last_error.as_ref().map(load_failure_json),
    })))
}

fn load_failure_json(failure: &lorica_waf::ip_blocklist::LoadFailure) -> serde_json::Value {
    serde_json::json!({ "class": failure.class, "message": failure.message })
}

/// How many sources of `blocklist` failed their last fetch.
fn failed_sources(blocklist: &lorica_waf::IpBlocklist) -> usize {
    blocklist
        .sources()
        .iter()
        .filter(|source| source.last_failure.is_some())
        .count()
}

/// JSON body for toggling the IP blocklist on or off.
#[derive(Debug, Deserialize)]
pub struct BlocklistToggleRequest {
    /// Desired state for the IP blocklist (`true` = active).
    pub enabled: bool,
}

/// PUT /api/v1/waf/blocklist - enable or disable the IP blocklist
///
/// Turning it on fetches the list from the stored source at once, so the
/// answer counts what is now enforced; before, the list stayed empty
/// until the next periodic refresh. Under `--workers` the supervisor's
/// fetch reaches every worker. A failed fetch leaves the blocklist on,
/// with the list it had, and says why in `load_error` and
/// `load_error_class`; when some sources loaded and others did not,
/// `failed_sources` counts the latter and the status says which. Turning it off while that fetch runs drops what
/// the fetch brings.
pub async fn toggle_blocklist(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<BlocklistToggleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let engine = state
        .waf_engine
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("WAF engine not initialized".into()))?;

    let enabled = body.enabled;
    let source = db_blocking(&state.store, move |store| {
        let mut settings = store.get_global_settings()?;
        settings.ip_blocklist_enabled = enabled;
        store.update_global_settings(&settings)?;
        Ok::<_, lorica_config::ConfigError>(BlocklistSource::from_settings(&settings))
    })
    .await?;

    let blocklist = engine.ip_blocklist();
    let turned_on = enabled && !blocklist.is_enabled();
    blocklist.set_source(&source.origin());
    blocklist.set_enabled(enabled);
    let load_error = if turned_on {
        fetch_and_load_blocklist(blocklist, &source).await.err()
    } else {
        None
    };
    let count = blocklist.len();

    // Notify workers so they apply the new blocklist state
    state.notify_config_changed();

    let mut payload = serde_json::json!({
        "enabled": body.enabled,
        "ip_count": count,
    });
    if let Some(failure) = load_error {
        payload["load_error"] = serde_json::Value::String(failure.message());
        payload["load_error_class"] = serde_json::Value::String(failure.class().to_string());
    }
    if turned_on {
        payload["failed_sources"] = failed_sources(blocklist).into();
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WafStateApplied {
    /// The IP blocklist went from off to on: the list itself is not in
    /// the store and has to be fetched.
    pub blocklist_turned_on: bool,
    /// The blocklist source the store holds, `None` when its settings
    /// could not be read.
    pub blocklist_source: Option<BlocklistSource>,
}

/// Bring `engine` in line with the WAF state `store` holds: the IP
/// blocklist's enable flag and source, the disabled built-in rules and
/// the custom rules, and report the blocklist source the store holds.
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
    let mut blocklist_source = None;
    match store.get_global_settings() {
        Ok(settings) => {
            let blocklist = engine.ip_blocklist();
            let source = BlocklistSource::from_settings(&settings);
            blocklist_turned_on = settings.ip_blocklist_enabled && !blocklist.is_enabled();
            blocklist.set_source(&source.origin());
            blocklist.set_enabled(settings.ip_blocklist_enabled);
            blocklist_source = Some(source);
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
        blocklist_source,
    }
}

/// Fetch every URL of `source` at once and load what they bring into
/// `blocklist`. Shared by the toggle and reload endpoints, the reload
/// bundle and the background refresh, the one place this node's list is
/// fetched.
///
/// The URLs are the operator's, or the built-in feed. Each fetch is
/// fenced so that a URL can only download a list: no redirect is followed
/// (one to an internal address would let whoever controls the source
/// pivot into the node's loopback, audit L-7), it gives up after
/// [`BLOCKLIST_FETCH_TIMEOUT`] and past [`BLOCKLIST_MAX_BYTES`] or
/// [`BLOCKLIST_MAX_ADDRESSES`], an address [`is_never_blocked`] keeps is
/// left out and counted, and a body that holds no other address loads
/// nothing. A source that fails keeps what it brought before and its
/// failure is recorded on `blocklist` by class; the body is never
/// returned, logged or recorded.
///
/// The lists are installed together, and only if the blocklist was
/// neither toggled nor pointed at other sources, nor given other
/// protected networks, while they were fetched
/// ([`lorica_waf::ip_blocklist::LoadOutcome::Superseded`] otherwise).
///
/// # Errors
///
/// The first source's [`BlocklistFetchError`], when every fetch failed.
/// When some succeeded, which failed is in
/// [`lorica_waf::IpBlocklist::sources`].
pub async fn fetch_and_load_blocklist(
    blocklist: &lorica_waf::IpBlocklist,
    source: &BlocklistSource,
) -> Result<lorica_waf::ip_blocklist::LoadOutcome, BlocklistFetchError> {
    use lorica_waf::ip_blocklist::{InstallRules, SourceAddresses};
    let ticket = blocklist.begin_load(&source.origin());
    let fetched = futures_util::future::join_all(source.urls.iter().map(|url| async move {
        let mut addresses =
            fetch_blocklist_addresses(url, BLOCKLIST_MAX_BYTES, BLOCKLIST_MAX_ADDRESSES).await?;
        let listed = addresses.len();
        addresses.retain(|ip| !is_never_blocked(ip, &source.protected));
        if addresses.is_empty() {
            return Err(BlocklistFetchError::NoAddress);
        }
        let excluded = listed - addresses.len();
        Ok(SourceAddresses::fetched(addresses, excluded))
    }))
    .await;

    let excluded: usize = fetched.iter().flatten().map(|list| list.excluded).sum();
    if excluded > 0 {
        tracing::warn!(
            excluded,
            "IP blocklist: left out listed addresses this node never blocks \
             (loopback, unspecified, link-local, trusted proxies, PROXY protocol peers)"
        );
    }
    let all_failed = fetched
        .iter()
        .all(Result::is_err)
        .then(|| fetched.iter().find_map(|result| result.as_ref().err()))
        .flatten()
        .copied();
    let outcome = blocklist.install(
        &ticket,
        fetched
            .into_iter()
            .map(|result| result.map_err(BlocklistFetchError::as_failure))
            .collect(),
        &InstallRules {
            max_addresses: BLOCKLIST_MAX_ADDRESSES,
            past_max: BlocklistFetchError::TooManyAddresses.as_failure(),
            never_blocked: &|ip| is_never_blocked(ip, &source.protected),
        },
    );
    if let Some(failure) = all_failed {
        return Err(failure);
    }
    // By rank: the URL may carry what its owner considers a token.
    for (rank, source) in blocklist.sources().iter().enumerate() {
        if let Some(failure) = &source.last_failure {
            tracing::warn!(
                source = rank + 1,
                class = failure.class,
                error = %failure.message,
                kept = source.list.as_ref().map_or(0, |list| list.addresses.len()),
                "IP blocklist: a source failed; what it still blocks is `kept` addresses"
            );
        }
    }
    Ok(outcome)
}

/// The addresses the list at `url` holds, read up to `max_bytes` and
/// `max_addresses`.
async fn fetch_blocklist_addresses(
    url: &str,
    max_bytes: usize,
    max_addresses: usize,
) -> Result<std::collections::HashSet<std::net::IpAddr>, BlocklistFetchError> {
    let tls = lorica_tls::http_client::public().map_err(|e| {
        tracing::warn!(error = %e, "IP blocklist: trust roots unavailable");
        BlocklistFetchError::Internal
    })?;
    let client = lorica_tls::http_client::client_builder(tls)
        .timeout(BLOCKLIST_FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| {
            tracing::warn!(error = %e.without_url(), "IP blocklist: HTTP client not built");
            BlocklistFetchError::Internal
        })?;

    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|e| BlocklistFetchError::from_transfer(e, "request"))?;
    if !response.status().is_success() {
        return Err(BlocklistFetchError::HttpStatus(response.status().as_u16()));
    }
    let declared = response.content_length();
    if declared.is_some_and(|declared| declared > max_bytes as u64) {
        return Err(BlocklistFetchError::TooLarge);
    }
    // Read chunk by chunk so the cap holds whatever length the source
    // declared, or did not; a declared length within it sizes the buffer
    // once instead of growing it chunk by chunk.
    let mut body: Vec<u8> = Vec::with_capacity(declared.map_or(0, |declared| declared as usize));
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| BlocklistFetchError::from_transfer(e, "body"))?
    {
        if body.len() + chunk.len() > max_bytes {
            return Err(BlocklistFetchError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    let addresses = lorica_waf::ip_blocklist::parse_addresses_up_to(
        &String::from_utf8_lossy(&body),
        max_addresses,
    )
    .ok_or(BlocklistFetchError::TooManyAddresses)?;
    if addresses.is_empty() {
        return Err(BlocklistFetchError::NoAddress);
    }
    Ok(addresses)
}

/// The code of a blocklist reload whose fetch failed (502). The
/// envelope's `step` carries the failure's class
/// ([`BlocklistFetchError::class`]) and its message the sentence for it,
/// never anything the source answered.
pub const BLOCKLIST_FETCH_FAILED: &str = "blocklist_fetch_failed";

/// The code of a blocklist reload whose list was not installed because
/// the blocklist was toggled or its source changed while it was fetched
/// (409): the load that change started is the one that counts.
pub const BLOCKLIST_FETCH_SUPERSEDED: &str = "blocklist_fetch_superseded";

/// POST /api/v1/waf/blocklist/reload - reload the IP blocklist from its sources
///
/// Fetched from the stored sources into the list this node enforces;
/// under `--workers` the supervisor hands the new list to every worker.
/// A 502 when no source could be fetched; when some could,
/// `failed_sources` counts the others and the status says which.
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

    let source = db_blocking(&state.store, |store| {
        Ok::<_, lorica_config::ConfigError>(BlocklistSource::stored(store))
    })
    .await?;
    let outcome = fetch_and_load_blocklist(engine.ip_blocklist(), &source)
        .await
        .map_err(|failure| ApiError::Coded {
            status: http::StatusCode::BAD_GATEWAY,
            code: BLOCKLIST_FETCH_FAILED,
            message: failure.message(),
            step: Some(failure.class().to_string()),
        })?;
    let lorica_waf::ip_blocklist::LoadOutcome::Loaded(count) = outcome else {
        return Err(ApiError::coded(
            http::StatusCode::CONFLICT,
            BLOCKLIST_FETCH_SUPERSEDED,
            "the blocklist was toggled or its source changed during the fetch; \
             the list in place stays",
        ));
    };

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
        "source": source.urls.first(),
        "failed_sources": failed_sources(engine.ip_blocklist()),
    })))
}

/// Spawn a background task that keeps the IP blocklist loaded: a fetch
/// at once, then one every interval, while the blocklist is enabled.
///
/// It fetches from the source `source` holds, every interval it holds.
/// A new source published on `source` (the reload bundle publishes the
/// stored one on every configuration reload) starts a new interval at
/// once; fetching the list when the URL moves is the bundle's, which
/// knows whether the blocklist is on. A closed channel leaves the last
/// source in force. The first fetch runs here rather than in the boot
/// path, so an unreachable source delays nothing but the list. Failures
/// are logged, never fatal. Ends when the process's shutdown begins
/// ([`crate::shutdown`]).
pub fn spawn_blocklist_refresh(
    engine: std::sync::Arc<lorica_waf::WafEngine>,
    mut source: tokio::sync::watch::Receiver<BlocklistSource>,
    tracker: &tokio_util::task::TaskTracker,
) -> tokio::task::JoinHandle<()> {
    enum Wake {
        Due,
        ShuttingDown,
        SourceMoved,
        SourceGone,
    }
    tracker.spawn(async move {
        let mut following = true;
        let mut wake = Wake::Due;
        loop {
            match wake {
                Wake::ShuttingDown => break,
                Wake::SourceMoved => {}
                Wake::SourceGone => following = false,
                Wake::Due => {
                    if engine.ip_blocklist().is_enabled() {
                        let current = source.borrow().clone();
                        refresh_once(&engine, &current).await;
                    } else {
                        tracing::debug!("IP blocklist disabled, skipping refresh");
                    }
                }
            }
            let interval = source.borrow_and_update().refresh_interval;
            wake = tokio::select! {
                slept = crate::shutdown::sleep(interval) => {
                    if slept { Wake::Due } else { Wake::ShuttingDown }
                }
                moved = source.changed(), if following => {
                    if moved.is_ok() { Wake::SourceMoved } else { Wake::SourceGone }
                }
            };
        }
    })
}

async fn refresh_once(engine: &lorica_waf::WafEngine, source: &BlocklistSource) {
    match fetch_and_load_blocklist(engine.ip_blocklist(), source).await {
        Ok(lorica_waf::ip_blocklist::LoadOutcome::Loaded(count)) => {
            tracing::info!(count, "IP blocklist refreshed");
        }
        Ok(lorica_waf::ip_blocklist::LoadOutcome::Superseded) => {
            tracing::info!("IP blocklist refresh superseded by a change of state or source");
        }
        Err(e) => {
            tracing::warn!(
                class = e.class(),
                error = %e,
                "IP blocklist refresh failed, keeping previous list"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lorica_waf::ip_blocklist::LoadOutcome;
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
        let Json(body) = waf_stats(state, None, None).await.expect("stats");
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

    /// The blocklist status as the session behind `cookie` reads it.
    async fn blocklist_status_as(
        state: &AppState,
        sessions: &crate::middleware::auth::SessionStore,
        limiter: &crate::middleware::rate_limit::RateLimiter,
        cookie: &str,
    ) -> serde_json::Value {
        let answer = crate::tests::send(
            state,
            sessions,
            limiter,
            "GET",
            "/api/v1/waf/blocklist",
            cookie,
            None,
        )
        .await;
        crate::tests::parse_data(answer).await
    }

    /// A source of the default settings at `url`.
    fn source_at(url: &str) -> BlocklistSource {
        BlocklistSource {
            urls: vec![url.to_string()],
            ..BlocklistSource::from_settings(&lorica_config::models::GlobalSettings::default())
        }
    }

    /// A blocklist turned on, holding `text`.
    fn enabled_blocklist(text: &str) -> lorica_waf::IpBlocklist {
        let blocklist = lorica_waf::IpBlocklist::new();
        blocklist.set_enabled(true);
        blocklist.load_from_text(text);
        blocklist
    }

    #[tokio::test]
    async fn the_blocklist_status_answers_when_the_list_was_last_loaded() {
        let (state, sessions, limiter, cookie) = node_with_waf().await;
        let engine = Arc::clone(state.waf_engine.as_ref().expect("engine"));

        let data = blocklist_status_as(&state, &sessions, &limiter, &cookie).await;
        assert!(data["last_refreshed_at"].is_null());

        engine.ip_blocklist().load_from_text("192.0.2.10\n");
        let loaded = engine.ip_blocklist().loaded_at().expect("loaded");
        let data = blocklist_status_as(&state, &sessions, &limiter, &cookie).await;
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

    /// How a [`serve_list`] server shapes its answer.
    #[derive(Clone)]
    struct Answer {
        status: u16,
        body: Vec<u8>,
        /// The `Content-Length` it declares, `None` to end the body by
        /// closing the connection.
        declared_length: Option<usize>,
    }

    impl Answer {
        fn ok(body: &str) -> Self {
            Self {
                status: 200,
                body: body.as_bytes().to_vec(),
                declared_length: Some(body.len()),
            }
        }
    }

    /// A loopback HTTP server answering every request with `answer`,
    /// and the URL of its list.
    async fn serve_list(answer: Answer) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test setup: bind");
        let address = listener.local_addr().expect("test setup: address");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let answer = answer.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut request = Vec::new();
                    let mut buffer = [0u8; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => request.extend_from_slice(&buffer[..read]),
                        }
                    }
                    let mut head = format!(
                        "HTTP/1.1 {} Test\r\nConnection: close\r\nContent-Type: text/plain\r\n",
                        answer.status
                    );
                    if let Some(length) = answer.declared_length {
                        head.push_str(&format!("Content-Length: {length}\r\n"));
                    }
                    head.push_str("\r\n");
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(&answer.body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        format!("http://{address}/list.txt")
    }

    /// A list of `lines` distinct addresses.
    fn list_of(lines: u32) -> String {
        (0..lines)
            .map(|n| format!("198.51.{}.{}\n", n / 250, n % 250 + 1))
            .collect()
    }

    #[test]
    fn every_failure_has_a_class_of_its_own_from_the_vocabulary() {
        let failures = [
            BlocklistFetchError::Unreachable,
            BlocklistFetchError::Timeout,
            BlocklistFetchError::HttpStatus(404),
            BlocklistFetchError::TooLarge,
            BlocklistFetchError::TooManyAddresses,
            BlocklistFetchError::NoAddress,
            BlocklistFetchError::Internal,
        ];
        let mut classes: Vec<&str> = failures.iter().map(|f| f.class()).collect();
        classes.sort_unstable();
        classes.dedup();
        let mut vocabulary = BlocklistFetchError::CLASSES.to_vec();
        vocabulary.sort_unstable();
        assert_eq!(classes, vocabulary);
        assert!(failures.iter().all(|f| !f.message().is_empty()));
    }

    #[tokio::test]
    async fn a_list_is_fetched_from_the_url_it_is_given() {
        let url = serve_list(Answer::ok(&list_of(300))).await;
        let blocklist = lorica_waf::IpBlocklist::new();
        blocklist.set_enabled(true);
        assert_eq!(
            fetch_and_load_blocklist(&blocklist, &source_at(&url)).await,
            Ok(LoadOutcome::Loaded(300))
        );
        assert!(blocklist.is_blocked_str("198.51.0.1"));
        assert_eq!(blocklist.last_load_failure(), None);
    }

    /// A source answering past the cap, whether it declares its length
    /// or streams until it closes, fails the load as `too_large` and
    /// leaves the list in place.
    #[tokio::test]
    async fn a_source_past_the_size_cap_fails_the_load_and_the_previous_list_stays() {
        let cap = 4096;
        let oversized = list_of(1000);
        assert!(
            oversized.len() > cap,
            "test setup: the body must pass the cap"
        );
        for declared_length in [Some(oversized.len()), None] {
            let url = serve_list(Answer {
                status: 200,
                body: oversized.clone().into_bytes(),
                declared_length,
            })
            .await;
            assert_eq!(
                fetch_blocklist_addresses(&url, cap, BLOCKLIST_MAX_ADDRESSES).await,
                Err(BlocklistFetchError::TooLarge),
                "declared {declared_length:?}"
            );
            assert_eq!(
                fetch_blocklist_addresses(&url, oversized.len(), BLOCKLIST_MAX_ADDRESSES)
                    .await
                    .map(|set| set.len()),
                Ok(1000),
                "at the cap exactly, declared {declared_length:?}"
            );
        }

        // The shipped cap, through the loader: a body one byte past it,
        // with no declared length, so only the count read stops it.
        let blocklist = enabled_blocklist("192.0.2.1\n192.0.2.2\n");
        let url = serve_list(Answer {
            status: 200,
            body: vec![b'#'; BLOCKLIST_MAX_BYTES + 1],
            declared_length: None,
        })
        .await;
        assert_eq!(
            fetch_and_load_blocklist(&blocklist, &source_at(&url)).await,
            Err(BlocklistFetchError::TooLarge)
        );
        assert_eq!(blocklist.len(), 2, "the previous list stays");
        assert!(blocklist.is_blocked_str("192.0.2.1"));
        assert_eq!(
            blocklist.last_load_failure().map(|f| f.class),
            Some("too_large")
        );
    }

    #[tokio::test]
    async fn a_body_with_no_address_loads_nothing_and_a_redirect_is_not_followed() {
        let blocklist = enabled_blocklist("192.0.2.1\n");
        let page = serve_list(Answer::ok("<html><body>not a list</body></html>")).await;
        assert_eq!(
            fetch_and_load_blocklist(&blocklist, &source_at(&page)).await,
            Err(BlocklistFetchError::NoAddress)
        );
        let redirect = serve_list(Answer {
            status: 302,
            body: Vec::new(),
            declared_length: Some(0),
        })
        .await;
        assert_eq!(
            fetch_and_load_blocklist(&blocklist, &source_at(&redirect)).await,
            Err(BlocklistFetchError::HttpStatus(302))
        );
        assert_eq!(blocklist.len(), 1, "the previous list stays");
    }

    /// Issue #74: a wrong URL can at most be fetched blind. Whatever the
    /// source answers, neither the status endpoint nor the reload's 502
    /// carries a byte of it, only a count, a class and a sentence of
    /// this node's.
    #[tokio::test]
    async fn the_body_reaches_neither_the_status_nor_the_reload_refusal() {
        const SENTINEL: &str = "sentinel-from-the-fetched-body";
        for answer in [
            Answer {
                status: 404,
                body: format!("{SENTINEL} not found").into_bytes(),
                declared_length: Some(SENTINEL.len() + 10),
            },
            Answer::ok(&format!("<html>{SENTINEL}</html>")),
        ] {
            let (state, sessions, limiter, cookie) = node_with_waf().await;
            let url = serve_list(answer.clone()).await;
            {
                let store = state.store.lock().await;
                let mut settings = store.get_global_settings().expect("settings");
                settings.ip_blocklist_source_url = Some(url.clone());
                store.update_global_settings(&settings).expect("write");
            }
            let refused = crate::tests::send(
                &state,
                &sessions,
                &limiter,
                "POST",
                "/api/v1/waf/blocklist/reload",
                &cookie,
                None,
            )
            .await;
            assert_eq!(refused.status(), http::StatusCode::BAD_GATEWAY);
            let refusal = crate::tests::body_json(refused).await;
            assert_eq!(refusal["error"]["code"], BLOCKLIST_FETCH_FAILED);
            let expected = if answer.status == 404 {
                "http_status"
            } else {
                "no_address"
            };
            assert_eq!(refusal["error"]["step"], expected);
            assert!(!refusal.to_string().contains(SENTINEL), "{refusal}");

            let status = crate::tests::send(
                &state,
                &sessions,
                &limiter,
                "GET",
                "/api/v1/waf/blocklist",
                &cookie,
                None,
            )
            .await;
            let status = crate::tests::parse_data(status).await;
            assert_eq!(status["source"], url);
            assert_eq!(status["last_error"]["class"], expected);
            assert!(!status.to_string().contains(SENTINEL), "{status}");
        }
    }

    #[tokio::test]
    async fn the_status_reports_the_stored_source_and_interval_and_the_default() {
        let (state, sessions, limiter, cookie) = node_with_waf().await;
        let get_status = || async {
            let answer = crate::tests::send(
                &state,
                &sessions,
                &limiter,
                "GET",
                "/api/v1/waf/blocklist",
                &cookie,
                None,
            )
            .await;
            crate::tests::parse_data(answer).await
        };
        let default = lorica_config::models::GlobalSettings::DEFAULT_IP_BLOCKLIST_SOURCE_URL;
        let status = get_status().await;
        assert_eq!(status["source"], default);
        assert_eq!(status["default_source"], default);
        assert_eq!(
            status["refresh_interval_s"],
            lorica_config::models::GlobalSettings::DEFAULT_IP_BLOCKLIST_REFRESH_INTERVAL_S
        );
        assert!(status["last_error"].is_null());

        {
            let store = state.store.lock().await;
            let mut settings = store.get_global_settings().expect("settings");
            settings.ip_blocklist_source_url = Some("https://mirror.example.com/v4.txt".into());
            settings.ip_blocklist_refresh_interval_s = 3600;
            store.update_global_settings(&settings).expect("write");
        }
        let status = get_status().await;
        assert_eq!(status["source"], "https://mirror.example.com/v4.txt");
        assert_eq!(status["default_source"], default);
        assert_eq!(status["refresh_interval_s"], 3600);
        assert_eq!(status["source_plaintext"], false);

        // A row edited by hand reaches the status as the refresh runs it:
        // held to its bounds, not as stored.
        {
            let store = state.store.lock().await;
            let mut settings = store.get_global_settings().expect("settings");
            settings.ip_blocklist_source_url = Some("http://mirror.example.com/v4.txt".into());
            settings.ip_blocklist_refresh_interval_s = 0;
            store.update_global_settings(&settings).expect("write");
        }
        let status = get_status().await;
        assert_eq!(
            status["refresh_interval_s"],
            lorica_config::validation::settings::bounds::IP_BLOCKLIST_REFRESH_INTERVAL_S_MIN
        );
        assert_eq!(status["source_plaintext"], true);
    }

    /// The configured URL is shown to the roles that act on it; a Viewer
    /// reads that one is set, not where it points, in the status and in
    /// the settings (finding 4). The built-in feed is public and stays.
    #[tokio::test]
    async fn a_viewer_does_not_read_a_configured_source() {
        let (state, sessions, limiter, admin) = node_with_waf().await;
        let viewer = crate::tests::create_user_and_login(
            &state,
            &sessions,
            &limiter,
            "viewer-blocklist",
            lorica_config::models::Role::Viewer,
        )
        .await;
        let default = lorica_config::models::GlobalSettings::DEFAULT_IP_BLOCKLIST_SOURCE_URL;
        assert_eq!(
            blocklist_status_as(&state, &sessions, &limiter, &viewer).await["source"],
            default
        );

        let mirror = "https://mirror.example.com/v4.txt?key=opaque";
        {
            let store = state.store.lock().await;
            let mut settings = store.get_global_settings().expect("settings");
            settings.ip_blocklist_source_url = Some(mirror.into());
            store.update_global_settings(&settings).expect("write");
        }
        let seen = blocklist_status_as(&state, &sessions, &limiter, &viewer).await;
        assert!(seen["source"].is_null(), "{seen}");
        assert!(!seen.to_string().contains("mirror.example.com"), "{seen}");
        assert_eq!(
            blocklist_status_as(&state, &sessions, &limiter, &admin).await["source"],
            mirror
        );

        let settings = crate::tests::send(
            &state,
            &sessions,
            &limiter,
            "GET",
            "/api/v1/settings",
            &viewer,
            None,
        )
        .await;
        let settings = crate::tests::parse_data(settings).await;
        assert!(settings["ip_blocklist_source_url"].is_null(), "{settings}");
        let settings = crate::tests::send(
            &state,
            &sessions,
            &limiter,
            "GET",
            "/api/v1/settings",
            &admin,
            None,
        )
        .await;
        assert_eq!(
            crate::tests::parse_data(settings).await["ip_blocklist_source_url"],
            mirror
        );
    }

    /// Issue #88: two sources are enforced together, and the one that
    /// dies shows its own error and age while the other refreshes.
    #[tokio::test]
    async fn each_source_reports_its_own_count_and_failure() {
        let (state, sessions, limiter, cookie) = node_with_waf().await;
        let viewer = crate::tests::create_user_and_login(
            &state,
            &sessions,
            &limiter,
            "viewer-sources",
            lorica_config::models::Role::Viewer,
        )
        .await;
        let first = serve_list(Answer::ok("192.0.2.1\n192.0.2.2\n")).await;
        let second = serve_list(Answer::ok("192.0.2.2\n192.0.2.3\n127.0.0.1\n")).await;
        let dead = serve_list(Answer {
            status: 404,
            body: Vec::new(),
            declared_length: Some(0),
        })
        .await;
        {
            let store = state.store.lock().await;
            let mut settings = store.get_global_settings().expect("settings");
            settings.ip_blocklist_source_url = Some(first.clone());
            settings.ip_blocklist_extra_source_urls = vec![second.clone(), dead.clone()];
            store.update_global_settings(&settings).expect("write");
        }
        let reload = || async {
            let answer = crate::tests::send(
                &state,
                &sessions,
                &limiter,
                "POST",
                "/api/v1/waf/blocklist/reload",
                &cookie,
                None,
            )
            .await;
            assert_eq!(answer.status(), http::StatusCode::OK);
            crate::tests::parse_data(answer).await
        };
        let reloaded = reload().await;
        assert_eq!(reloaded["ip_count"], 3);
        assert_eq!(reloaded["failed_sources"], 1);

        let status = blocklist_status_as(&state, &sessions, &limiter, &cookie).await;
        assert_eq!(status["source"], first);
        assert_eq!(status["source_plaintext"], true);
        assert_eq!(status["excluded_count"], 1);
        assert_eq!(status["last_error"]["class"], "http_status");
        let sources = status["sources"].as_array().expect("sources");
        let urls: Vec<&serde_json::Value> = sources.iter().map(|source| &source["url"]).collect();
        assert_eq!(urls, [&first, &second, &dead]);
        for (at, count) in [2, 2, 0].into_iter().enumerate() {
            assert_eq!(sources[at]["ip_count"], count, "source {at}");
            assert_eq!(sources[at]["last_error"].is_null(), at != 2, "source {at}");
            assert_eq!(
                sources[at]["last_refreshed_at"].is_null(),
                at == 2,
                "source {at}"
            );
        }

        let seen = blocklist_status_as(&state, &sessions, &limiter, &viewer).await;
        assert!(!seen.to_string().contains("http://"), "{seen}");
        assert_eq!(seen["sources"][1]["ip_count"], 2);
        let settings = crate::tests::send(
            &state,
            &sessions,
            &limiter,
            "GET",
            "/api/v1/settings",
            &viewer,
            None,
        )
        .await;
        let settings = crate::tests::parse_data(settings).await;
        assert_eq!(
            settings["ip_blocklist_extra_source_urls"],
            serde_json::json!([])
        );
    }

    /// A list past the address cap fails as `too_large` and the list in
    /// place stays, whatever its size in bytes (finding 6).
    #[tokio::test]
    async fn a_list_past_the_address_cap_fails_the_load() {
        let url = serve_list(Answer::ok(&list_of(20))).await;
        assert_eq!(
            fetch_blocklist_addresses(&url, BLOCKLIST_MAX_BYTES, 19).await,
            Err(BlocklistFetchError::TooManyAddresses)
        );
        assert_eq!(
            fetch_blocklist_addresses(&url, BLOCKLIST_MAX_BYTES, 20)
                .await
                .map(|set| set.len()),
            Ok(20)
        );
        assert_eq!(BlocklistFetchError::TooManyAddresses.class(), "too_large");
    }

    /// A feed listing this node's own infrastructure does not get it
    /// blocked: loopback, unspecified, link-local and the trusted
    /// proxies are left out and counted (finding 7).
    #[tokio::test]
    async fn listed_addresses_this_node_never_blocks_are_left_out_and_counted() {
        let listed = "192.0.2.10\n127.0.0.1\n0.0.0.0\n::1\n::\n169.254.1.1\nfe80::1\n\
                      ::ffff:127.0.0.1\n203.0.113.7\n198.51.100.20\n";
        let url = serve_list(Answer::ok(listed)).await;
        let settings = lorica_config::models::GlobalSettings {
            trusted_proxies: vec!["203.0.113.0/24".into()],
            proxy_protocol_trusted_cidrs: vec!["198.51.100.20".into()],
            ..Default::default()
        };
        let source = BlocklistSource {
            urls: vec![url.clone()],
            ..BlocklistSource::from_settings(&settings)
        };
        let blocklist = lorica_waf::IpBlocklist::new();
        blocklist.set_enabled(true);
        assert_eq!(
            fetch_and_load_blocklist(&blocklist, &source).await,
            Ok(LoadOutcome::Loaded(1))
        );
        assert!(blocklist.is_blocked_str("192.0.2.10"));
        assert_eq!(blocklist.excluded_count(), 9);

        let only_protected = serve_list(Answer::ok("127.0.0.1\n203.0.113.9\n")).await;
        assert_eq!(
            fetch_and_load_blocklist(
                &blocklist,
                &BlocklistSource {
                    urls: vec![only_protected],
                    ..source.clone()
                }
            )
            .await,
            Err(BlocklistFetchError::NoAddress),
            "a list of nothing but protected addresses loads nothing"
        );
        assert!(blocklist.is_blocked_str("192.0.2.10"));
    }

    /// A fetch that started before the trusted proxies changed carries
    /// the old exclusions: once the change is applied it is not
    /// installed, though the URL is the same (finding V1-2).
    #[tokio::test]
    async fn a_fetch_started_before_a_trusted_proxy_was_declared_does_not_land() {
        let url = serve_list(Answer::ok("192.0.2.10\n203.0.113.7\n")).await;
        let store = lorica_config::ConfigStore::open_in_memory().expect("test setup");
        let mut settings = store.get_global_settings().expect("settings");
        settings.ip_blocklist_enabled = true;
        settings.ip_blocklist_source_url = Some(url.clone());
        store.update_global_settings(&settings).expect("write");
        let engine = lorica_waf::WafEngine::new();
        let before = apply_waf_state(&store, &engine)
            .blocklist_source
            .expect("readable");
        let ticket = engine.ip_blocklist().begin_load(&before.origin());

        settings.trusted_proxies = vec!["203.0.113.7/24".into()];
        store.update_global_settings(&settings).expect("write");
        let after = apply_waf_state(&store, &engine)
            .blocklist_source
            .expect("readable");
        assert_eq!(after.urls, before.urls);
        assert_eq!(
            after.origin(),
            lorica_waf::ip_blocklist::ListOrigin::new([&url], ["203.0.113.0/24"]),
            "the network compared in its canonical form"
        );
        let stale = lorica_waf::ip_blocklist::parse_addresses("192.0.2.10\n203.0.113.7\n");
        assert_eq!(
            engine.ip_blocklist().install(
                &ticket,
                vec![Ok(lorica_waf::ip_blocklist::SourceAddresses::fetched(
                    stale, 0
                ))],
                &lorica_waf::ip_blocklist::InstallRules {
                    max_addresses: BLOCKLIST_MAX_ADDRESSES,
                    past_max: BlocklistFetchError::TooManyAddresses.as_failure(),
                    never_blocked: &|_| false,
                },
            ),
            LoadOutcome::Superseded
        );
        assert_eq!(
            fetch_and_load_blocklist(engine.ip_blocklist(), &after).await,
            Ok(LoadOutcome::Loaded(1))
        );
        assert!(!engine.ip_blocklist().is_blocked_str("203.0.113.7"));
    }

    /// The vocabulary `openapi.yaml` publishes for a failed fetch is the
    /// one the code answers (finding 9).
    #[test]
    fn the_published_load_error_classes_are_the_code_s() {
        let spec = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.yaml"));
        let mut lines = spec
            .lines()
            .skip_while(|line| line.trim_end() != "    BlocklistLoadErrorClass:");
        assert!(
            lines.next().is_some(),
            "openapi.yaml has no BlocklistLoadErrorClass"
        );
        let published: Vec<&str> = lines
            .find_map(|line| line.trim().strip_prefix("enum: ["))
            .and_then(|rest| rest.strip_suffix(']'))
            .expect("an inline enum")
            .split(',')
            .map(str::trim)
            .collect();
        assert_eq!(published, BlocklistFetchError::CLASSES);
    }

    /// Wait, on real time, for `blocklist` to hold `len` addresses: the
    /// fetch runs on real sockets.
    async fn wait_for_len(blocklist: &lorica_waf::IpBlocklist, len: usize) {
        for _ in 0..500 {
            if blocklist.len() == len {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(blocklist.len(), len);
    }

    /// The refresh loads the list at once, schedules from the source it
    /// is handed, and a new one published while it waits starts a new
    /// interval at once.
    #[tokio::test]
    async fn the_refresh_loads_at_once_and_follows_a_new_interval_without_a_restart() {
        let url = serve_list(Answer::ok(&list_of(3))).await;
        let engine = Arc::new(lorica_waf::WafEngine::new());
        engine.ip_blocklist().set_enabled(true);
        let hour = std::time::Duration::from_secs(3600);
        let (publish, follow) = tokio::sync::watch::channel(BlocklistSource {
            refresh_interval: hour * 24,
            ..source_at(&url)
        });
        let tracker = tokio_util::task::TaskTracker::new();
        let task = spawn_blocklist_refresh(Arc::clone(&engine), follow, &tracker);
        wait_for_len(engine.ip_blocklist(), 3).await;

        tokio::time::pause();
        engine.ip_blocklist().load_addresses(Default::default());
        tokio::time::sleep(hour * 2).await;
        assert!(engine.ip_blocklist().is_empty(), "a day has not passed");
        publish.send_replace(BlocklistSource {
            refresh_interval: hour,
            ..source_at(&url)
        });
        tokio::time::sleep(hour + std::time::Duration::from_secs(1)).await;
        tokio::time::resume();
        wait_for_len(engine.ip_blocklist(), 3).await;
        task.abort();
    }

    /// The reload bundle's view of the store: the source it reports is
    /// what the store holds, so a URL written by the API or replication
    /// reaches every process on the next reload.
    #[test]
    fn the_waf_state_reports_the_stored_blocklist_source() {
        let store = lorica_config::ConfigStore::open_in_memory().expect("test setup");
        let engine = lorica_waf::WafEngine::new();
        let applied = apply_waf_state(&store, &engine);
        assert_eq!(
            applied.blocklist_source.map(|source| source.urls),
            Some(vec![
                lorica_config::models::GlobalSettings::DEFAULT_IP_BLOCKLIST_SOURCE_URL.to_string()
            ])
        );
        let mut settings = store.get_global_settings().expect("settings");
        settings.ip_blocklist_source_url = Some("https://mirror.example.com/v4.txt".into());
        settings.ip_blocklist_refresh_interval_s = 0;
        store.update_global_settings(&settings).expect("write");
        let source = apply_waf_state(&store, &engine)
            .blocklist_source
            .expect("settings readable");
        assert_eq!(source.urls, ["https://mirror.example.com/v4.txt"]);
        assert_eq!(
            source.refresh_interval.as_secs(),
            u64::from(
                lorica_config::validation::settings::bounds::IP_BLOCKLIST_REFRESH_INTERVAL_S_MIN
            ),
            "a hand-edited 0 does not spin the refresh loop"
        );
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
