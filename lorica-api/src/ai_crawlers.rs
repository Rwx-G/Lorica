// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//! Custom AI / LLM crawler CRUD + read HTTP handlers (Story 8.2
//! AC #6 + #7).
//!
//! Endpoints :
//! - `GET    /api/v1/ai-crawlers/custom`         - list custom entries
//! - `POST   /api/v1/ai-crawlers/custom`         - create one
//! - `PUT    /api/v1/ai-crawlers/custom/:id`     - update one
//! - `DELETE /api/v1/ai-crawlers/custom/:id`     - delete one
//! - `GET    /api/v1/ai-crawlers/builtin`        - list the 16 built-ins
//! - `GET    /api/v1/ai-crawlers/test`           - classify a UA (read-only)
//! - `GET    /api/v1/ai-crawlers/robots-preview` - preview the robots.txt body
//! - `GET    /api/v1/ai-crawlers/stats`          - 5-minute in-process top-5
//!
//! Server-side validation pipeline (per AC #6) :
//! - Regex compiles via `RegexBuilder` with `size_limit(1 << 20)` +
//!   `dfa_size_limit(1 << 21)` ; on `Err` return HTTP 400 with the
//!   regex error message.
//! - The regex is then matched against a shared baseline UA corpus
//!   (Chrome / Firefox / Safari / Edge / Opera plus version-wildcard
//!   majors and Chromium forks, curl, wget, and search-bot UAs) ; if
//!   any baseline UA matches, reject with HTTP 400 ("Pattern would
//!   match legitimate browser/crawler UA <example>"). Best-effort
//!   heuristic against the most common over-broad patterns ; not a
//!   complete guarantee.
//! - For `IpRanges`, every CIDR string is parsed via
//!   `ipnet::IpNet::from_str` ; first invalid entry returns HTTP 400.
//!   The list MUST have `len <= CUSTOM_CRAWLER_MAX_CIDRS`.
//! - For `Rdns`, the `suffixes` array MUST be non-empty.
//! - The total custom-crawler row count MUST stay below
//!   `CUSTOM_CRAWLER_MAX_COUNT` on insert.

use axum::extract::Extension;
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use ipnet::IpNet;
use lorica_config::ai_crawler_registry::{
    build_robots_txt_from_names, BASELINE_UAS, BUILTIN_CRAWLER_DESCRIPTORS,
};
use lorica_config::models::{
    AiBotPolicy, CustomCrawler, CustomVerification, Route, CUSTOM_CRAWLER_MAX_CIDRS,
    CUSTOM_CRAWLER_MAX_COUNT,
};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::error::{json_data, json_data_with_status, ApiError};
use crate::extract::{JsonBody, PathParams, QueryParams};
use crate::middleware::auth::Session;
use crate::server::AppState;

/// Body shape for POST / PUT.
#[derive(Debug, Deserialize)]
pub struct CustomCrawlerRequest {
    /// Unique label.
    pub name: String,
    /// Regex source.
    pub user_agent_pattern: String,
    /// Verification mechanism (Rdns / IpRanges / UaOnly).
    pub verification: CustomVerification,
    /// Per-row enabled flag (default true).
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

/// Response shape for GET single / list / POST / PUT.
#[derive(Debug, Serialize)]
pub struct CustomCrawlerResponse {
    /// DB-assigned row id.
    pub id: i64,
    /// Stable label.
    pub name: String,
    /// Regex source.
    pub user_agent_pattern: String,
    /// Verification mechanism.
    pub verification: CustomVerification,
    /// Enabled flag.
    pub enabled: bool,
    /// RFC 3339 first-insert timestamp.
    pub created_at: String,
    /// RFC 3339 last-write timestamp.
    pub updated_at: String,
}

impl From<CustomCrawler> for CustomCrawlerResponse {
    fn from(c: CustomCrawler) -> Self {
        Self {
            id: c.id,
            name: c.name,
            user_agent_pattern: c.user_agent_pattern,
            verification: c.verification,
            enabled: c.enabled,
            created_at: c.created_at.to_rfc3339(),
            updated_at: c.updated_at.to_rfc3339(),
        }
    }
}

/// `GET /api/v1/ai-crawlers/custom` - list every custom crawler row,
/// beside the caps a write is held to: the row count
/// (`CUSTOM_CRAWLER_MAX_COUNT`) and the CIDRs of an `ip_ranges`
/// verification (`CUSTOM_CRAWLER_MAX_CIDRS`), which the dashboard
/// states rather than restates.
pub async fn list_custom_crawlers(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let store = state.store.lock().await;
    let crawlers = store.list_custom_crawlers()?;
    let entries: Vec<CustomCrawlerResponse> = crawlers
        .into_iter()
        .map(CustomCrawlerResponse::from)
        .collect();
    Ok(json_data(serde_json::json!({
        "entries": entries,
        "built_in_count": BUILTIN_CRAWLER_DESCRIPTORS.len(),
        "max_count": CUSTOM_CRAWLER_MAX_COUNT,
        "max_cidrs": CUSTOM_CRAWLER_MAX_CIDRS,
    })))
}

/// `POST /api/v1/ai-crawlers/custom` - create a new custom crawler.
/// Pipeline-validates the regex (compile + baseline-UA smoke), the
/// verification kind payload, and the count cap.
pub async fn create_custom_crawler(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<CustomCrawlerRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    validate_request(&body)?;
    let store = state.store.lock().await;
    refuse_a_taken_name(&store, &body.name, None)?;
    let now = Utc::now();
    let entry = CustomCrawler {
        id: 0,
        name: body.name,
        user_agent_pattern: body.user_agent_pattern,
        verification: body.verification,
        enabled: body.enabled,
        created_at: now,
        updated_at: now,
    };
    let id = store.create_custom_crawler(&entry)?;
    let saved = store
        .get_custom_crawler(id)?
        .ok_or_else(|| ApiError::Internal("post-insert read failed".into()))?;
    drop(store);
    state.notify_config_changed();

    let response = CustomCrawlerResponse::from(saved);
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let after = serde_json::to_value(&response).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "ai_crawler.create",
        ("ai_crawler", &id.to_string()),
        None,
        after.as_ref(),
    )
    .await;

    Ok(json_data_with_status(StatusCode::CREATED, response))
}

/// `PUT /api/v1/ai-crawlers/custom/:id` - update an existing row.
pub async fn update_custom_crawler(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<i64>,
    JsonBody(body): JsonBody<CustomCrawlerRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_request(&body)?;
    let store = state.store.lock().await;
    let mut existing = store
        .get_custom_crawler(id)?
        .ok_or_else(|| ApiError::NotFound(format!("ai_crawler_custom {id}")))?;
    refuse_a_taken_name(&store, &body.name, Some(id))?;
    let before_row = existing.clone();
    existing.name = body.name;
    existing.user_agent_pattern = body.user_agent_pattern;
    existing.verification = body.verification;
    existing.enabled = body.enabled;
    existing.updated_at = Utc::now();
    store.update_custom_crawler(&existing)?;
    let saved = store
        .get_custom_crawler(id)?
        .ok_or_else(|| ApiError::Internal("post-update read failed".into()))?;
    drop(store);
    state.notify_config_changed();

    let response = CustomCrawlerResponse::from(saved);
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let before = serde_json::to_value(CustomCrawlerResponse::from(before_row)).ok();
    let after = serde_json::to_value(&response).ok();
    crate::audit::record(
        &state,
        &audit_ctx,
        "ai_crawler.update",
        ("ai_crawler", &id.to_string()),
        before.as_ref(),
        after.as_ref(),
    )
    .await;

    Ok(json_data(response))
}

/// `DELETE /api/v1/ai-crawlers/custom/:id` - remove a row.
pub async fn delete_custom_crawler(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let store = state.store.lock().await;
    store.delete_custom_crawler(id)?;
    drop(store);
    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "ai_crawler.delete",
        ("ai_crawler", &id.to_string()),
        None,
        None,
    )
    .await;

    Ok(json_data(serde_json::json!({ "deleted": id })))
}

/// `GET /api/v1/ai-crawlers/builtin` - list the 16 built-in
/// descriptors (name + UA pattern + verification kind + vendor).
/// Read-only, no store access.
pub async fn list_builtin_crawlers() -> Json<serde_json::Value> {
    let entries: Vec<serde_json::Value> = BUILTIN_CRAWLER_DESCRIPTORS
        .iter()
        .map(|d| {
            serde_json::json!({
                "name": d.name,
                "user_agent_pattern": d.user_agent_pattern,
                "verification_kind": d.verification_kind,
                "source": d.source,
            })
        })
        .collect();
    json_data(serde_json::json!({ "entries": entries }))
}

/// One merged (built-in overlaid with custom) registry entry used
/// by the `/test` classifier. Owned strings because custom rows
/// override built-ins by name.
struct MergedEntry {
    name: String,
    pattern: String,
    kind: String,
}

/// Verification-kind label for a custom row.
fn custom_kind_str(v: &CustomVerification) -> &'static str {
    match v {
        CustomVerification::Rdns { .. } => "rdns",
        CustomVerification::IpRanges { .. } => "ip_ranges",
        CustomVerification::UaOnly => "ua_only",
    }
}

/// Build the merged registry: the 16 built-in descriptors first,
/// then enabled custom rows overlaid by name (custom wins on a name
/// conflict, replacing the built-in in place ; new names append).
fn build_merged_registry(customs: &[CustomCrawler]) -> Vec<MergedEntry> {
    let mut merged: Vec<MergedEntry> = BUILTIN_CRAWLER_DESCRIPTORS
        .iter()
        .map(|d| MergedEntry {
            name: d.name.to_string(),
            pattern: d.user_agent_pattern.to_string(),
            kind: d.verification_kind.to_string(),
        })
        .collect();
    for c in customs.iter().filter(|c| c.enabled) {
        let kind = custom_kind_str(&c.verification);
        if let Some(existing) = merged.iter_mut().find(|m| m.name == c.name) {
            existing.pattern = c.user_agent_pattern.clone();
            existing.kind = kind.to_string();
        } else {
            merged.push(MergedEntry {
                name: c.name.clone(),
                pattern: c.user_agent_pattern.clone(),
                kind: kind.to_string(),
            });
        }
    }
    merged
}

/// Return the first merged-registry entry whose pattern matches
/// `ua`. Each pattern is compiled with the same `RegexBuilder`
/// caps as the CRUD validator ; a custom row whose regex fails to
/// compile is skipped (built-in patterns always compile). Pure
/// User-Agent match - does NOT consult rDNS or IP ranges.
fn classify_ua<'a>(merged: &'a [MergedEntry], ua: &str) -> Option<&'a MergedEntry> {
    merged.iter().find(|m| {
        match RegexBuilder::new(&m.pattern)
            .case_insensitive(true)
            .size_limit(1 << 20)
            .dfa_size_limit(1 << 21)
            .build()
        {
            Ok(re) => re.is_match(ua),
            Err(e) => {
                tracing::warn!(
                    target: "lorica::ai_bot",
                    crawler = %m.name,
                    pattern = %m.pattern,
                    error = %e,
                    "custom AI crawler pattern failed to compile in /test classifier ; skipping entry"
                );
                false
            }
        }
    })
}

/// Lowercased policy label (`off | deny | log`) for a route's
/// `ai_bot_policy`. `None` and `Off` both map to `off`.
fn policy_label(policy: Option<AiBotPolicy>) -> &'static str {
    match policy.unwrap_or(AiBotPolicy::Off) {
        AiBotPolicy::Off => "off",
        AiBotPolicy::Deny => "deny",
        AiBotPolicy::Log => "log",
    }
}

/// Capitalised policy label for the human-facing `note` field.
fn policy_display(policy: Option<AiBotPolicy>) -> &'static str {
    match policy.unwrap_or(AiBotPolicy::Off) {
        AiBotPolicy::Off => "Off",
        AiBotPolicy::Deny => "Deny",
        AiBotPolicy::Log => "Log",
    }
}

/// Query params for `GET /api/v1/ai-crawlers/test`.
#[derive(Debug, Deserialize)]
pub struct TestQuery {
    /// URL-decoded User-Agent string to classify.
    pub ua: String,
    /// Route whose `ai_bot_policy` decides `would_apply_policy`.
    /// Optional: without one the classification alone is answered and
    /// `would_apply_policy` is `off`, as for a route with no policy.
    #[serde(default)]
    pub route_id: Option<String>,
}

/// `GET /api/v1/ai-crawlers/test?ua=<urlencoded>[&route_id=<id>]` -
/// classify a User-Agent against the merged registry (built-in
/// overlaid with enabled custom rows). Read-only ; does NOT consult
/// rDNS or vendor IP ranges. The Settings page asks without a route;
/// it used to be refused with 400 for the missing parameter.
pub async fn test_crawler(
    Extension(state): Extension<AppState>,
    QueryParams(q): QueryParams<TestQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let store = state.store.lock().await;
    let customs = store.list_custom_crawlers()?;
    let route = match q.route_id.as_deref() {
        Some(route_id) => store.get_route(route_id)?,
        None => None,
    };
    drop(store);

    let policy = route.as_ref().and_then(|r| r.ai_bot_policy);
    let merged = build_merged_registry(&customs);
    let matched = classify_ua(&merged, &q.ua);

    let (name, kind, note) = match matched {
        Some(m) if q.route_id.is_some() => (
            Some(m.name.clone()),
            Some(m.kind.clone()),
            format!(
                "Matched {} via {}; route policy {}",
                m.name,
                m.kind,
                policy_display(policy)
            ),
        ),
        Some(m) => (
            Some(m.name.clone()),
            Some(m.kind.clone()),
            format!("Matched {} via {}", m.name, m.kind),
        ),
        None => (None, None, "No AI bot match".to_string()),
    };

    Ok(json_data(serde_json::json!({
        "matched_crawler": name,
        "verification_kind": kind,
        "would_apply_policy": policy_label(policy),
        "note": note,
    })))
}

/// Active crawler names for a route's `/robots.txt` body. Empty
/// when the route's policy is `Off` (caller emits the allow-all
/// fallback). Otherwise the 16 built-in names plus enabled custom
/// names, deduped by name (custom wins, no duplicate block).
fn active_crawler_names(route: &Route, customs: &[CustomCrawler]) -> Vec<String> {
    if route.ai_bot_policy.unwrap_or(AiBotPolicy::Off) == AiBotPolicy::Off {
        return Vec::new();
    }
    let mut names: Vec<String> = BUILTIN_CRAWLER_DESCRIPTORS
        .iter()
        .map(|d| d.name.to_string())
        .collect();
    for c in customs.iter().filter(|c| c.enabled) {
        if !names.iter().any(|n| n == &c.name) {
            names.push(c.name.clone());
        }
    }
    names
}

/// Build the `/robots.txt` body for the preview endpoint. Delegates
/// to the shared
/// [`lorica_config::ai_crawler_registry::build_robots_txt_from_names`]
/// builder - the same function the live proxy filter (via
/// `lorica::ai_bot::build_robots_txt_from_names`) calls - so the
/// preview is byte-for-byte identical to what `check_robots_txt`
/// would emit. The crate package version is passed in so the header
/// carries the product release.
fn build_robots_preview(active_names: &[String]) -> String {
    let names: Vec<&str> = active_names.iter().map(String::as_str).collect();
    build_robots_txt_from_names(&names, env!("CARGO_PKG_VERSION"))
}

/// Query params for `GET /api/v1/ai-crawlers/robots-preview`.
#[derive(Debug, Deserialize)]
pub struct RobotsPreviewQuery {
    /// Route whose merged registry + policy shapes the body.
    pub route_id: String,
}

/// `GET /api/v1/ai-crawlers/robots-preview?route_id=<id>` - return
/// the body `check_robots_txt` WOULD emit for the route, regardless
/// of the route's `serve_robots_txt` flag.
pub async fn robots_preview(
    Extension(state): Extension<AppState>,
    QueryParams(q): QueryParams<RobotsPreviewQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let store = state.store.lock().await;
    let customs = store.list_custom_crawlers()?;
    let route = store
        .get_route(&q.route_id)?
        .ok_or_else(|| ApiError::NotFound(format!("route {}", q.route_id)))?;
    drop(store);

    let active = active_crawler_names(&route, &customs);
    let body = build_robots_preview(&active);

    Ok(json_data(serde_json::json!({
        "body": body,
        "route_id": q.route_id,
        "generated_at": Utc::now().to_rfc3339(),
    })))
}

/// Per-crawler aggregate over the stats window.
#[derive(Default)]
struct CrawlerAgg {
    count: u64,
    deny: u64,
    log: u64,
    spoofed: u64,
    ua_only_match: u64,
}

/// Aggregate `(crawler, action)` pairs into the top-5 crawlers by
/// count (descending ; ties broken by crawler name ascending) with
/// per-action breakdown.
fn aggregate_top5(events: &[(String, String)]) -> Vec<serde_json::Value> {
    let mut map: std::collections::HashMap<&str, CrawlerAgg> = std::collections::HashMap::new();
    for (crawler, action) in events {
        let agg = map.entry(crawler.as_str()).or_default();
        agg.count += 1;
        match action.as_str() {
            "deny" => agg.deny += 1,
            "log" => agg.log += 1,
            "spoofed" => agg.spoofed += 1,
            "ua_only_match" => agg.ua_only_match += 1,
            _ => {}
        }
    }
    let mut ranked: Vec<(&str, CrawlerAgg)> = map.into_iter().collect();
    ranked.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(b.0)));
    ranked
        .into_iter()
        .take(5)
        .map(|(crawler, agg)| {
            serde_json::json!({
                "crawler": crawler,
                "count": agg.count,
                "action_breakdown": {
                    "deny": agg.deny,
                    "log": agg.log,
                    "spoofed": agg.spoofed,
                    "ua_only_match": agg.ua_only_match,
                },
            })
        })
        .collect()
}

/// Query params for `GET /api/v1/ai-crawlers/stats`.
#[derive(Debug, Deserialize)]
pub struct StatsQuery {
    /// Route to report on.
    pub route_id: String,
    /// Only `5m` is accepted ; absent defaults to `5m`.
    #[serde(default)]
    pub window: Option<String>,
}

/// `GET /api/v1/ai-crawlers/stats?route_id=<id>&window=5m` - top-5
/// crawlers in the in-process 5-minute window for a route.
///
/// WORKERS-MODE LIMITATION : the backing ring buffer
/// (`metrics::AI_BOT_STATS_BUFFER`) is per-process. In multi-worker
/// mode `check_ai_bot` runs in the worker processes while this
/// endpoint runs in the supervisor, so the buffer reflects only
/// same-process evaluations. For the cross-process view, scrape the
/// Prometheus `lorica_ai_bot_total` counter via `/metrics` : the
/// AI-bot counters are now shipped from each worker to the
/// supervisor's registry (see `metrics::PER_WORKER_COUNTERS`), so
/// `/metrics` is a true cross-process aggregate. The 5-minute buffer
/// here is only an in-process convenience for the top-5 list, not a
/// cross-process aggregate. In supervisor mode it therefore answers
/// 503 naming that source, rather than an empty list the dashboard
/// read as "no AI crawler seen" while the workers were counting them.
pub async fn ai_crawler_stats(
    Extension(state): Extension<AppState>,
    QueryParams(q): QueryParams<StatsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if matches!(state.mode, crate::server::Mode::Supervisor { .. }) {
        return Err(ApiError::ServiceUnavailable(
            "with --workers the 5-minute window is held by each worker, not by this process; \
             read lorica_ai_bot_total from /metrics instead"
                .into(),
        ));
    }
    let window = q.window.as_deref().unwrap_or("5m");
    if window != "5m" {
        return Err(ApiError::BadRequest(
            "window must be '5m' (in-process buffer size) ; for longer ranges, scrape /metrics into your time-series backend".into(),
        ));
    }
    let events = crate::metrics::ai_bot_window_events(&q.route_id);
    let top_5 = aggregate_top5(&events);
    Ok(json_data(serde_json::json!({
        "window": "5m",
        "route_id": q.route_id,
        "top_5": top_5,
    })))
}

/// Refuse a name another custom row already carries (`own_id` is the
/// row being updated, which may keep its own name). The table holds the
/// name UNIQUE, but that refusal reached the caller as a bare 500. The
/// comparison is the constraint's own, exact, so this answers 409 for
/// precisely what the store would refuse. Called with the store lock
/// held, so two concurrent writes cannot both pass it.
fn refuse_a_taken_name(
    store: &lorica_config::ConfigStore,
    name: &str,
    own_id: Option<i64>,
) -> Result<(), ApiError> {
    let taken = store
        .list_custom_crawlers()?
        .into_iter()
        .any(|row| row.name == name && Some(row.id) != own_id);
    if taken {
        return Err(ApiError::Conflict(format!(
            "a custom crawler named {name:?} already exists; edit that entry or pick another name"
        )));
    }
    Ok(())
}

fn validate_request(body: &CustomCrawlerRequest) -> Result<(), ApiError> {
    if body.name.trim().is_empty() {
        return Err(ApiError::BadRequest("name must not be empty".into()));
    }
    if body.name.len() > 64 {
        return Err(ApiError::BadRequest("name must be <= 64 characters".into()));
    }
    // The name is written verbatim into the auto-served /robots.txt as
    // `User-agent: {name}`. A control character (notably a newline)
    // would let an admin inject arbitrary robots.txt directives.
    if body.name.chars().any(|c| c.is_control()) {
        return Err(ApiError::BadRequest(
            "name must not contain control characters".into(),
        ));
    }
    reject_builtin_verification_downgrade(&body.name, &body.verification)?;
    let compiled = compile_pattern(&body.user_agent_pattern)?;
    check_baseline_uas(&compiled)?;
    validate_verification(&body.verification)?;
    Ok(())
}

/// Reject a custom row that would DOWNGRADE a built-in's verification
/// strength. AC #6 lets a custom row override a built-in by name (to
/// refresh a stale vendor IP list), but a custom `UaOnly` verification
/// replacing a built-in verified by `rdns` or `ip_ranges` turns a
/// strong, hard-to-spoof vendor identity into a forgeable UA-only
/// match. Same-or-stronger overrides (e.g. an `ip_ranges` refresh)
/// stay allowed. Name match is case-insensitive to mirror the
/// merge's name-collision semantics.
fn reject_builtin_verification_downgrade(
    name: &str,
    verification: &CustomVerification,
) -> Result<(), ApiError> {
    if !matches!(verification, CustomVerification::UaOnly) {
        return Ok(());
    }
    if let Some(descriptor) = BUILTIN_CRAWLER_DESCRIPTORS
        .iter()
        .find(|d| d.name.eq_ignore_ascii_case(name))
    {
        if matches!(descriptor.verification_kind, "rdns" | "ip_ranges") {
            return Err(ApiError::BadRequest(format!(
                "custom crawler '{name}' overrides a built-in verified by {}; \
                 downgrading to ua_only is not allowed - keep rdns/ip_ranges or rename",
                descriptor.verification_kind
            )));
        }
    }
    Ok(())
}

fn compile_pattern(pattern: &str) -> Result<Regex, ApiError> {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 21)
        .build()
        .map_err(|e| {
            ApiError::BadRequest(format!(
                "invalid user_agent_pattern: {e} \
                 (size_limit=1MB, dfa_size_limit=2MB ; simplify the regex)"
            ))
        })
}

fn check_baseline_uas(re: &Regex) -> Result<(), ApiError> {
    for baseline in BASELINE_UAS {
        if re.is_match(baseline) {
            return Err(ApiError::BadRequest(format!(
                "pattern would match legitimate browser/crawler UA: \
                 {baseline:?} ; please narrow the regex"
            )));
        }
    }
    Ok(())
}

fn validate_verification(v: &CustomVerification) -> Result<(), ApiError> {
    match v {
        CustomVerification::UaOnly => Ok(()),
        CustomVerification::Rdns { suffixes } => {
            if suffixes.is_empty() {
                return Err(ApiError::BadRequest(
                    "verification.suffixes must be non-empty for kind=rdns".into(),
                ));
            }
            for s in suffixes {
                if !s.starts_with('.') {
                    return Err(ApiError::BadRequest(format!(
                        "verification.suffixes entry {s:?} must start with a leading dot \
                         (e.g. .example.com)"
                    )));
                }
            }
            Ok(())
        }
        CustomVerification::IpRanges { cidrs } => {
            // An empty list verifies no address, so every request whose
            // user agent matches would be judged spoofed and, under the
            // default fallback, refused: a half-filled row would block
            // the crawler it was meant to admit.
            if cidrs.is_empty() {
                return Err(ApiError::BadRequest(
                    "verification.cidrs must be non-empty for kind=ip_ranges".into(),
                ));
            }
            if cidrs.len() > CUSTOM_CRAWLER_MAX_CIDRS {
                return Err(ApiError::BadRequest(format!(
                    "verification.cidrs has {} entries ; cap is {CUSTOM_CRAWLER_MAX_CIDRS} \
                     (split into multiple custom crawlers if you need more)",
                    cidrs.len()
                )));
            }
            for entry in cidrs {
                if entry.parse::<IpNet>().is_err() {
                    return Err(ApiError::BadRequest(format!(
                        "verification.cidrs entry {entry:?} is not a valid CIDR"
                    )));
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn re(pattern: &str) -> Regex {
        compile_pattern(pattern).unwrap()
    }

    #[test]
    fn baseline_smoke_blocks_dot_star() {
        let r = re(r"(?i).*");
        assert!(check_baseline_uas(&r).is_err());
    }

    #[test]
    fn baseline_smoke_blocks_mozilla_match() {
        let r = re(r"Mozilla");
        assert!(check_baseline_uas(&r).is_err());
    }

    #[test]
    fn baseline_smoke_passes_specific_ai_pattern() {
        let r = re(r"\bMyCustomBot\b");
        assert!(check_baseline_uas(&r).is_ok());
    }

    #[test]
    fn cidr_cap_rejected_at_65() {
        let mut cidrs = Vec::with_capacity(65);
        for i in 0..65 {
            cidrs.push(format!("203.0.113.{i}/32"));
        }
        let v = CustomVerification::IpRanges { cidrs };
        let err = validate_verification(&v).unwrap_err();
        match err {
            ApiError::BadRequest(msg) => assert!(msg.contains("cap is 64")),
            _ => panic!("wrong error"),
        }
    }

    #[test]
    fn cidr_cap_passes_at_64() {
        let mut cidrs = Vec::with_capacity(64);
        for i in 0..64 {
            cidrs.push(format!("203.0.113.{i}/32"));
        }
        let v = CustomVerification::IpRanges { cidrs };
        assert!(validate_verification(&v).is_ok());
    }

    #[test]
    fn invalid_cidr_rejected() {
        let v = CustomVerification::IpRanges {
            cidrs: vec!["not-a-cidr".into()],
        };
        assert!(validate_verification(&v).is_err());
    }

    #[test]
    fn rdns_empty_suffixes_rejected() {
        let v = CustomVerification::Rdns {
            suffixes: Vec::new(),
        };
        assert!(validate_verification(&v).is_err());
    }

    #[test]
    fn rdns_suffix_without_leading_dot_rejected() {
        let v = CustomVerification::Rdns {
            suffixes: vec!["example.com".into()],
        };
        assert!(validate_verification(&v).is_err());
    }

    #[test]
    fn rdns_suffix_with_leading_dot_accepted() {
        let v = CustomVerification::Rdns {
            suffixes: vec![".example.com".into(), ".other.org".into()],
        };
        assert!(validate_verification(&v).is_ok());
    }

    #[test]
    fn ua_only_no_payload_required() {
        assert!(validate_verification(&CustomVerification::UaOnly).is_ok());
    }

    fn request(
        name: &str,
        pattern: &str,
        verification: CustomVerification,
    ) -> CustomCrawlerRequest {
        CustomCrawlerRequest {
            name: name.to_string(),
            user_agent_pattern: pattern.to_string(),
            verification,
            enabled: true,
        }
    }

    #[test]
    fn name_with_control_char_rejected() {
        // A newline in the name would inject robots.txt directives.
        let body = request("Bad\nName", r"(?i)\bSomeBot\b", CustomVerification::UaOnly);
        let err = validate_request(&body).unwrap_err();
        match err {
            ApiError::BadRequest(msg) => assert!(msg.contains("control characters")),
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn builtin_verification_downgrade_to_ua_only_rejected() {
        // GPTBot is a built-in verified by ip_ranges. A custom row of
        // the same name with ua_only verification must be rejected.
        let body = request(
            "GPTBot",
            r"(?i)\bMyGptbotClone\b",
            CustomVerification::UaOnly,
        );
        let err = validate_request(&body).unwrap_err();
        match err {
            ApiError::BadRequest(msg) => {
                assert!(
                    msg.contains("downgrading to ua_only is not allowed"),
                    "{msg}"
                );
                assert!(msg.contains("ip_ranges"), "{msg}");
            }
            other => panic!("expected BadRequest, got {other:?}"),
        }
        // Case-insensitive name collision is caught too.
        let body_ci = request("ccbot", r"(?i)\bMyCcbotClone\b", CustomVerification::UaOnly);
        assert!(validate_request(&body_ci).is_err());
    }

    #[test]
    fn builtin_ip_ranges_refresh_allowed() {
        // The legitimate stale-IP-list refresh: same name, same-or-
        // stronger kind (ip_ranges), must pass.
        let body = request(
            "GPTBot",
            r"(?i)\bGPTBotRefresh\b",
            CustomVerification::IpRanges {
                cidrs: vec!["203.0.113.0/24".into()],
            },
        );
        assert!(validate_request(&body).is_ok());
    }

    fn custom(name: &str, pattern: &str, enabled: bool) -> CustomCrawler {
        let now = Utc::now();
        CustomCrawler {
            id: 0,
            name: name.to_string(),
            user_agent_pattern: pattern.to_string(),
            verification: CustomVerification::UaOnly,
            enabled,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn descriptor_count_matches_builtin_registry() {
        // The shared `BUILTIN_CRAWLER_DESCRIPTORS` (lorica-config) is
        // now the single source of truth this endpoint reads. The
        // content drift tripwire against the richer
        // `lorica::ai_bot::BUILTIN_CRAWLERS` registry lives in that
        // crate's `builtin_registry_matches_shared_descriptors` test
        // (name + pattern + verification_kind, in order). This keeps
        // a simple size assertion as a fast local sanity check.
        assert_eq!(BUILTIN_CRAWLER_DESCRIPTORS.len(), 16);
    }

    #[test]
    fn descriptor_kinds_are_valid_labels() {
        for d in BUILTIN_CRAWLER_DESCRIPTORS {
            assert!(
                matches!(d.verification_kind, "rdns" | "ip_ranges" | "ua_only"),
                "{} has invalid kind {}",
                d.name,
                d.verification_kind
            );
        }
    }

    #[test]
    fn classify_matches_builtin_ua() {
        let merged = build_merged_registry(&[]);
        let m = classify_ua(&merged, "Mozilla/5.0 (compatible; GPTBot/1.0)").expect("GPTBot");
        assert_eq!(m.name, "GPTBot");
        assert_eq!(m.kind, "ip_ranges");
    }

    #[test]
    fn classify_rejects_browser_ua() {
        let merged = build_merged_registry(&[]);
        let browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                       (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        assert!(classify_ua(&merged, browser).is_none());
    }

    #[test]
    fn custom_overrides_builtin_by_name() {
        // A custom row named "GPTBot" with a different pattern must
        // replace the built-in in place (custom-wins-on-conflict).
        let customs = vec![custom("GPTBot", r"(?i)\bMyGptbotClone\b", true)];
        let merged = build_merged_registry(&customs);
        // Count is unchanged (replace in place, not append).
        assert_eq!(merged.len(), BUILTIN_CRAWLER_DESCRIPTORS.len());
        // The real GPTBot UA no longer matches (built-in pattern gone).
        assert!(classify_ua(&merged, "Mozilla/5.0 (compatible; GPTBot/1.0)").is_none());
        // The override pattern matches and reports the custom name.
        let m = classify_ua(&merged, "MyGptbotClone/2.0").expect("override");
        assert_eq!(m.name, "GPTBot");
    }

    #[test]
    fn disabled_custom_is_ignored() {
        let customs = vec![custom("ExtraBot", r"(?i)\bExtraBot\b", false)];
        let merged = build_merged_registry(&customs);
        assert_eq!(merged.len(), BUILTIN_CRAWLER_DESCRIPTORS.len());
        assert!(classify_ua(&merged, "ExtraBot/1.0").is_none());
    }

    #[test]
    fn custom_with_uncompilable_regex_is_skipped_not_panic() {
        // Unbalanced group never compiles ; classify must skip it.
        let customs = vec![custom("BadBot", r"(", true)];
        let merged = build_merged_registry(&customs);
        assert!(classify_ua(&merged, "anything BadBot").is_none());
    }

    fn route_with_policy(policy: Option<AiBotPolicy>) -> Route {
        let now = Utc::now();
        Route {
            id: "r1".to_string(),
            hostname: "example.com".to_string(),
            path_prefix: "/".to_string(),
            certificate_id: None,
            load_balancing: lorica_config::models::LoadBalancing::RoundRobin,
            waf_enabled: false,
            waf_mode: lorica_config::models::WafMode::Detection,
            enabled: true,
            force_https: false,
            redirect_hostname: None,
            redirect_to: None,
            hostname_aliases: Vec::new(),
            proxy_headers: Default::default(),
            response_headers: Default::default(),
            security_headers: "moderate".to_string(),
            connect_timeout_s: 5,
            read_timeout_s: 60,
            send_timeout_s: 60,
            strip_path_prefix: None,
            add_path_prefix: None,
            path_rewrite_pattern: None,
            path_rewrite_replacement: None,
            access_log_enabled: true,
            proxy_headers_remove: Vec::new(),
            response_headers_remove: Vec::new(),
            max_request_body_bytes: None,
            waf_body_scan_max_bytes: None,
            websocket_enabled: true,
            rate_limit_rps: None,
            rate_limit_burst: None,
            ip_allowlist: Vec::new(),
            ip_denylist: Vec::new(),
            cors_allowed_origins: Vec::new(),
            cors_allowed_methods: Vec::new(),
            cors_max_age_s: None,
            compression_enabled: false,
            compression_encodings: lorica_config::models::default_compression_encodings(),
            compression_gzip_level: lorica_config::models::DEFAULT_COMPRESSION_LEVEL,
            compression_brotli_level: lorica_config::models::DEFAULT_COMPRESSION_LEVEL,
            compression_zstd_level: lorica_config::models::DEFAULT_COMPRESSION_LEVEL,
            retry_attempts: None,
            cache_enabled: false,
            cache_ttl_s: 300,
            cache_max_bytes: 52_428_800,
            max_connections: None,
            slowloris_threshold_ms: 5000,
            auto_ban_threshold: None,
            auto_ban_duration_s: 3600,
            path_rules: Vec::new(),
            return_status: None,
            sticky_session: false,
            basic_auth_username: None,
            basic_auth_password_hash: None,
            stale_while_revalidate_s: 10,
            stale_if_error_s: 60,
            retry_on_methods: Vec::new(),
            maintenance_mode: false,
            error_page_html: None,
            cache_vary_headers: Vec::new(),
            header_rules: Vec::new(),
            traffic_splits: Vec::new(),
            forward_auth: None,
            mirror: None,
            response_rewrite: None,
            mtls: None,
            rate_limit: None,
            geoip: None,
            bot_protection: None,
            ai_bot_policy: policy,
            ai_bot_spoofed_fallback: None,
            serve_robots_txt: false,
            case_insensitive_paths: false,
            managed_by: None,
            group_name: String::new(),
            node_selector: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn robots_preview_fallback_when_policy_off() {
        let route = route_with_policy(None);
        let names = active_crawler_names(&route, &[]);
        assert!(names.is_empty());
        let body = build_robots_preview(&names);
        assert!(body.contains("User-agent: *"));
        assert!(body.contains("Allow: /"));
        assert!(body.starts_with("# Generated by Lorica v"));
        assert!(body.ends_with('\n'));
        assert!(!body.ends_with("\n\n"));
    }

    #[test]
    fn robots_preview_active_when_policy_deny() {
        let route = route_with_policy(Some(AiBotPolicy::Deny));
        let customs = vec![custom("ExtraBot", r"(?i)\bExtraBot\b", true)];
        let names = active_crawler_names(&route, &customs);
        // 16 built-ins + 1 enabled custom.
        assert_eq!(names.len(), BUILTIN_CRAWLER_DESCRIPTORS.len() + 1);
        let body = build_robots_preview(&names);
        assert_eq!(body.matches("Disallow: /").count(), names.len());
        assert!(body.contains("User-agent: GPTBot"));
        assert!(body.contains("User-agent: ExtraBot"));
        assert!(body.ends_with('\n'));
        assert!(!body.ends_with("\n\n"));
    }

    #[test]
    fn aggregate_top5_orders_by_count_then_name() {
        let events = vec![
            ("GPTBot".to_string(), "deny".to_string()),
            ("GPTBot".to_string(), "deny".to_string()),
            ("CCBot".to_string(), "log".to_string()),
            ("Applebot".to_string(), "spoofed".to_string()),
            ("Applebot".to_string(), "ua_only_match".to_string()),
        ];
        let top = aggregate_top5(&events);
        assert_eq!(top[0]["crawler"], "Applebot");
        assert_eq!(top[0]["count"], 2);
        // Applebot ties GPTBot at 2 ; name "Applebot" < "GPTBot".
        assert_eq!(top[1]["crawler"], "GPTBot");
        assert_eq!(top[1]["count"], 2);
        assert_eq!(top[2]["crawler"], "CCBot");
        assert_eq!(top[0]["action_breakdown"]["spoofed"], 1);
        assert_eq!(top[0]["action_breakdown"]["ua_only_match"], 1);
        assert_eq!(top[1]["action_breakdown"]["deny"], 2);
    }

    /// L-6: a name another custom row carries is a 409 on create and on
    /// update, where it used to surface the UNIQUE constraint as a 500.
    /// A row keeping its own name on update is not a clash.
    #[tokio::test]
    async fn a_taken_custom_crawler_name_is_refused_with_409() {
        let (state, sessions, limiter) = crate::tests::test_state().await;
        let admin = crate::tests::setup_admin_and_login(&state, &sessions, &limiter).await;
        let write = |method: &'static str, uri: String, name: &str| {
            let body = serde_json::json!({
                "name": name,
                "user_agent_pattern": format!(r"\b{name}\b"),
                "verification": { "kind": "ua_only" },
            });
            let (state, sessions, limiter, admin) = (
                state.clone(),
                sessions.clone(),
                limiter.clone(),
                admin.clone(),
            );
            async move {
                crate::tests::send(
                    &state,
                    &sessions,
                    &limiter,
                    method,
                    &uri,
                    &admin,
                    Some(body),
                )
                .await
            }
        };
        let uri = "/api/v1/ai-crawlers/custom";

        let first = write("POST", uri.into(), "AcmeBot").await;
        assert_eq!(first.status(), StatusCode::CREATED);
        let first_id = crate::tests::body_json(first).await["data"]["id"]
            .as_i64()
            .expect("id");
        let other = write("POST", uri.into(), "OtherBot").await;
        assert_eq!(other.status(), StatusCode::CREATED);
        let other_id = crate::tests::body_json(other).await["data"]["id"]
            .as_i64()
            .expect("id");

        let clash = write("POST", uri.into(), "AcmeBot").await;
        assert_eq!(clash.status(), StatusCode::CONFLICT);
        let rename = write("PUT", format!("{uri}/{other_id}"), "AcmeBot").await;
        assert_eq!(rename.status(), StatusCode::CONFLICT);
        let keep = write("PUT", format!("{uri}/{first_id}"), "AcmeBot").await;
        assert_eq!(keep.status(), StatusCode::OK);
        let names: Vec<String> = state
            .store
            .lock()
            .await
            .list_custom_crawlers()
            .expect("list")
            .into_iter()
            .map(|row| row.name)
            .collect();
        assert_eq!(names, ["AcmeBot", "OtherBot"]);
    }

    #[tokio::test]
    async fn the_custom_listing_publishes_the_caps_a_write_is_held_to() {
        let (state, _sessions, _limiter) = crate::tests::test_state().await;
        let answer = list_custom_crawlers(Extension(state)).await.expect("ok").0;
        assert_eq!(answer["data"]["max_count"], CUSTOM_CRAWLER_MAX_COUNT);
        assert_eq!(answer["data"]["max_cidrs"], CUSTOM_CRAWLER_MAX_CIDRS);
    }

    #[tokio::test]
    async fn stats_rejects_non_5m_window() {
        let q: StatsQuery = StatsQuery {
            route_id: "r1".to_string(),
            window: Some("1h".to_string()),
        };
        let (state, _sessions, _limiter) = crate::tests::test_state().await;
        let err = ai_crawler_stats(Extension(state), QueryParams(q))
            .await
            .unwrap_err();
        match err {
            ApiError::BadRequest(msg) => assert!(msg.contains("window must be '5m'")),
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn stats_accepts_5m_window() {
        let q: StatsQuery = StatsQuery {
            route_id: "no-such-route".to_string(),
            window: Some("5m".to_string()),
        };
        let (state, _sessions, _limiter) = crate::tests::test_state().await;
        let resp = ai_crawler_stats(Extension(state), QueryParams(q))
            .await
            .expect("ok");
        let json = resp.0;
        assert_eq!(json["data"]["window"], "5m");
        assert!(json["data"]["top_5"].as_array().expect("array").is_empty());
    }

    /// Under `--workers` the window lives in the workers: the
    /// supervisor answers 503 naming where to read, not an empty list
    /// the dashboard showed as "no AI crawlers detected" (L6).
    #[tokio::test]
    async fn stats_in_supervisor_mode_says_where_the_window_is() {
        let (mut state, _sessions, _limiter) = crate::tests::test_state().await;
        state.mode = crate::server::Mode::Supervisor {
            worker_metrics: std::sync::Arc::new(crate::workers::WorkerMetrics::new()),
            aggregated_metrics: std::sync::Arc::new(crate::workers::AggregatedMetrics::new()),
            metrics_refresher: None,
            worker_telemetry_clearer: None,
            upgrade_trigger: tokio::sync::mpsc::channel(1).0,
            worker_directives: tokio::sync::broadcast::channel(1).0,
        };
        let q = StatsQuery {
            route_id: "r1".to_string(),
            window: None,
        };
        let err = ai_crawler_stats(Extension(state), QueryParams(q))
            .await
            .unwrap_err();
        match err {
            ApiError::ServiceUnavailable(msg) => {
                assert!(msg.contains("this process; read lorica_ai_bot_total"));
            }
            other => panic!("expected ServiceUnavailable, got {other:?}"),
        }
    }
}
