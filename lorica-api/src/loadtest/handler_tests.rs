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

//! The load-test endpoints, end to end through the router.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{json, Value};

use crate::server::AppState;
use crate::tests::{body_json, send, setup_admin_and_login, test_state};

/// A logged-in admin on a fresh in-memory node with a load-test engine,
/// whose audit rows can be read back.
struct Node {
    state: AppState,
    sessions: crate::middleware::auth::SessionStore,
    limiter: crate::middleware::rate_limit::RateLimiter,
    cookie: String,
    _audit_dir: tempfile::TempDir,
}

impl Node {
    async fn new() -> Self {
        let (mut state, sessions, limiter) = test_state().await;
        let audit_dir = tempfile::tempdir().expect("test setup: tempdir");
        state.log_store = Some(Arc::new(
            crate::log_store::LogStore::open(audit_dir.path()).expect("test setup: log store"),
        ));
        state.load_test_engine = Some(Arc::new(lorica_bench::LoadTestEngine::new()));
        let cookie = setup_admin_and_login(&state, &sessions, &limiter).await;
        Self {
            state,
            sessions,
            limiter,
            cookie,
            _audit_dir: audit_dir,
        }
    }

    /// `(status, whole answer)`.
    async fn call(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let response = send(
            &self.state,
            &self.sessions,
            &self.limiter,
            method,
            uri,
            &self.cookie,
            body,
        )
        .await;
        let status = response.status();
        (status, body_json(response).await)
    }

    /// A configuration targeting the proxy on loopback, with `extra`.
    async fn create(&self, extra: Value) -> (StatusCode, Value) {
        let mut body = json!({
            "name": "Smoke",
            "target_url": "http://127.0.0.1:8080/healthz",
            "concurrency": 1,
            "requests_per_second": 1,
            "duration_s": 1,
        });
        for (key, value) in extra.as_object().expect("an object") {
            body[key] = value.clone();
        }
        self.call("POST", "/api/v1/loadtest/configs", Some(body))
            .await
    }

    async fn audit_rows(&self, action: &str) -> Vec<crate::audit::AuditRecord> {
        let log_store = self.state.log_store.clone().expect("log store");
        log_store.flush_audit().await.expect("the audit drains");
        let (rows, _) = log_store
            .query_audit(&crate::audit::AuditQuery {
                operator: None,
                action_prefix: Some(action.to_string()),
                from: None,
                to: None,
                limit: 100,
                before_id: None,
                node_id: None,
            })
            .expect("audit query");
        rows
    }
}

/// Unknown ids used to answer 500, or an empty list.
#[tokio::test]
async fn an_unknown_configuration_is_not_found() {
    let node = Node::new().await;
    for (method, uri, body) in [
        ("DELETE", "/api/v1/loadtest/configs/nope", None),
        ("PUT", "/api/v1/loadtest/configs/nope", Some(json!({}))),
        (
            "POST",
            "/api/v1/loadtest/configs/nope/clone",
            Some(json!({})),
        ),
        ("GET", "/api/v1/loadtest/results/nope", None),
        ("GET", "/api/v1/loadtest/results/nope/compare", None),
        ("POST", "/api/v1/loadtest/start/nope", None),
    ] {
        let (status, answer) = node.call(method, uri, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}: {answer}");
    }
}

#[tokio::test]
async fn a_configuration_out_of_bounds_is_refused_naming_the_field() {
    let node = Node::new().await;
    for (field, value) in [
        ("name", json!(" ")),
        ("method", json!("TRACE")),
        ("concurrency", json!(0)),
        ("requests_per_second", json!(0)),
        ("duration_s", json!(0)),
        ("error_threshold_pct", json!(150.0)),
        ("schedule_cron", json!("*/0 * * * *")),
        ("schedule_cron", json!("0 3 * *")),
    ] {
        let mut extra = json!({});
        extra[field] = value;
        let (status, answer) = node.create(extra).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {answer}");
        assert!(answer.to_string().contains(field), "{field}: {answer}");
    }
}

/// `*/5` used to be stored and never fire; an emptied schedule used to
/// be omitted by the dashboard and kept by the server.
#[tokio::test]
async fn a_step_schedule_is_kept_and_an_empty_one_clears_it() {
    let node = Node::new().await;
    let (status, created) = node
        .create(json!({ "schedule_cron": " */5 * * * * ", "method": "post" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["data"]["schedule_cron"], "*/5 * * * *");
    assert_eq!(created["data"]["method"], "POST");
    let id = created["data"]["id"].as_str().expect("an id");

    let (status, updated) = node
        .call(
            "PUT",
            &format!("/api/v1/loadtest/configs/{id}"),
            Some(json!({ "schedule_cron": "" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["data"]["schedule_cron"], Value::Null);
}

/// An abort with nothing running used to answer success and be audited.
#[tokio::test]
async fn an_abort_with_nothing_running_is_a_conflict_and_is_not_audited() {
    let node = Node::new().await;
    let (status, answer) = node.call("POST", "/api/v1/loadtest/abort", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert!(node.audit_rows("loadtest.abort").await.is_empty());
}

/// A start while a run holds the engine is refused; the abort names the
/// configuration it stopped.
#[tokio::test]
async fn a_start_while_a_run_holds_the_engine_is_refused() {
    let node = Node::new().await;
    let (_, created) = node.create(json!({})).await;
    let id = created["data"]["id"].as_str().expect("an id").to_string();
    let config = node
        .state
        .store
        .lock()
        .await
        .get_load_test_config(&id)
        .expect("read")
        .expect("row");
    let engine = node.state.load_test_engine.clone().expect("an engine");
    let _held = engine.try_claim(&config).await.expect("the engine is free");

    for uri in [
        format!("/api/v1/loadtest/start/{id}"),
        format!("/api/v1/loadtest/start/{id}/confirm"),
    ] {
        let (status, answer) = node.call("POST", &uri, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{uri}: {answer}");
    }
    let (status, _) = node.call("POST", "/api/v1/loadtest/abort", None).await;
    assert_eq!(status, StatusCode::OK);
    let rows = node.audit_rows("loadtest.abort").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].target_id, id);
}

#[tokio::test]
async fn a_delete_is_audited_with_the_configuration_it_removed() {
    let node = Node::new().await;
    let (_, created) = node.create(json!({})).await;
    let id = created["data"]["id"].as_str().expect("an id");
    let (status, _) = node
        .call("DELETE", &format!("/api/v1/loadtest/configs/{id}"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let rows = node.audit_rows("loadtest.config_delete").await;
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].before_payload_hash.is_empty(), "a before snapshot");
}
