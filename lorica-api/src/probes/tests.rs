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

//! The probe endpoints, end to end through the router.

use axum::http::StatusCode;
use serde_json::{json, Value};

use crate::server::AppState;
use crate::tests::{body_json, send, setup_admin_and_login, test_state};

/// A logged-in admin on a fresh in-memory node whose audit rows can be
/// read back, holding one route.
struct Node {
    state: AppState,
    sessions: crate::middleware::auth::SessionStore,
    limiter: crate::middleware::rate_limit::RateLimiter,
    cookie: String,
    route_id: String,
    _audit_dir: tempfile::TempDir,
}

impl Node {
    async fn new() -> Self {
        let (mut state, sessions, limiter) = test_state().await;
        let audit_dir = tempfile::tempdir().expect("test setup: tempdir");
        state.log_store = Some(std::sync::Arc::new(
            crate::log_store::LogStore::open(audit_dir.path()).expect("test setup: log store"),
        ));
        let cookie = setup_admin_and_login(&state, &sessions, &limiter).await;
        let mut node = Self {
            state,
            sessions,
            limiter,
            cookie,
            route_id: String::new(),
            _audit_dir: audit_dir,
        };
        let (status, route) = node
            .call(
                "POST",
                "/api/v1/routes",
                Some(json!({ "hostname": "probed.example.com" })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{route}");
        node.route_id = route["data"]["id"]
            .as_str()
            .expect("a route id")
            .to_string();
        node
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

    async fn create(&self, extra: Value) -> (StatusCode, Value) {
        let mut body = json!({ "route_id": self.route_id });
        for (key, value) in extra.as_object().expect("an object") {
            body[key] = value.clone();
        }
        self.call("POST", "/api/v1/probes", Some(body)).await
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

/// An unknown id used to answer 500 on delete.
#[tokio::test]
async fn an_unknown_probe_is_not_found() {
    let node = Node::new().await;
    for (method, uri, body) in [
        ("DELETE", "/api/v1/probes/nope", None),
        (
            "PUT",
            "/api/v1/probes/nope",
            Some(json!({ "enabled": false })),
        ),
        ("GET", "/api/v1/probes/nope/history", None),
    ] {
        let (status, answer) = node.call(method, uri, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}: {answer}");
    }
}

/// An unknown method used to be stored and silently probed as `GET`.
#[tokio::test]
async fn a_probe_out_of_bounds_is_refused_naming_the_field() {
    let node = Node::new().await;
    for (field, value) in [
        ("method", json!("PATCH")),
        ("path", json!("healthz")),
        ("path", json!("/has space")),
        ("expected_status", json!(42)),
        ("interval_s", json!(2)),
        ("timeout_ms", json!(10)),
    ] {
        let mut extra = json!({});
        extra[field] = value;
        let (status, answer) = node.create(extra).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {answer}");
        assert!(answer.to_string().contains(field), "{field}: {answer}");
    }
    let (status, created) = node.create(json!({ "method": "head" })).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["data"]["method"], "HEAD", "stored uppercase");

    let id = created["data"]["id"].as_str().expect("an id");
    let (status, _) = node
        .call(
            "PUT",
            &format!("/api/v1/probes/{id}"),
            Some(json!({ "timeout_ms": 999_999 })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "an update is held alike");
}

#[tokio::test]
async fn the_list_says_which_probes_this_node_runs() {
    let node = Node::new().await;
    {
        let store = node.state.store.lock().await;
        let mut settings = store.get_global_settings().expect("settings");
        settings.max_active_probes = 1;
        store.update_global_settings(&settings).expect("settings");
    }
    for _ in 0..2 {
        let (status, _) = node.create(json!({})).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (status, listed) = node.call("GET", "/api/v1/probes", None).await;
    assert_eq!(status, StatusCode::OK);
    let running: Vec<bool> = listed["data"]
        .as_array()
        .expect("a bare array")
        .iter()
        .map(|probe| probe["running"].as_bool().expect("running is a bool"))
        .collect();
    assert_eq!(running.len(), 2);
    assert_eq!(
        running.iter().filter(|running| **running).count(),
        1,
        "the second probe is over the cap: {listed}"
    );
}

/// A delete used to be audited with no record of what it removed.
#[tokio::test]
async fn a_delete_is_audited_with_the_probe_it_removed() {
    let node = Node::new().await;
    let (_, created) = node.create(json!({})).await;
    let id = created["data"]["id"].as_str().expect("an id");
    let (status, _) = node
        .call("DELETE", &format!("/api/v1/probes/{id}"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let rows = node.audit_rows("probe.delete").await;
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].before_payload_hash.is_empty(), "a before snapshot");
}

/// A probe created naming none of its optional fields takes the
/// defaults its request doc links to. The interval doc used to say 60
/// while the handler used 30.
#[tokio::test]
async fn an_omitted_field_takes_its_documented_default() {
    let node = Node::new().await;
    let (status, created) = node.create(json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let probe = &created["data"];
    assert_eq!(
        probe["expected_status"],
        super::DEFAULT_PROBE_EXPECTED_STATUS
    );
    assert_eq!(probe["interval_s"], super::DEFAULT_PROBE_INTERVAL_S);
    assert_eq!(probe["timeout_ms"], super::DEFAULT_PROBE_TIMEOUT_MS);
}

/// Each listed probe carries its newest run, or `null` before its
/// first, so a page reading the list learns which probes fail without
/// one history read per probe.
#[tokio::test]
async fn the_list_carries_each_probes_last_result() {
    let node = Node::new().await;
    let mut ids = Vec::new();
    for _ in 0..2 {
        let (status, created) = node.create(json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        ids.push(created["data"]["id"].as_str().expect("an id").to_string());
    }
    {
        let store = node.state.store.lock().await;
        store
            .insert_probe_result(&ids[0], &node.route_id, 200, 12, true, None)
            .expect("result stored");
        store
            .insert_probe_result(&ids[0], &node.route_id, 0, 5000, false, Some("timed out"))
            .expect("result stored");
    }
    for uri in [
        "/api/v1/probes".to_string(),
        format!("/api/v1/probes/route/{}", node.route_id),
    ] {
        let (status, listed) = node.call("GET", &uri, None).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        let of = |id: &str| -> Value {
            listed["data"]
                .as_array()
                .expect("a bare array")
                .iter()
                .find(|probe| probe["id"] == id)
                .expect("the probe is listed")["last_result"]
                .clone()
        };
        let last = of(&ids[0]);
        assert_eq!(last["success"], false, "{uri}: the newest run, {last}");
        assert_eq!(last["status_code"], 0, "{uri}");
        assert_eq!(last["latency_ms"], 5000, "{uri}");
        assert_eq!(last["error"], "timed out", "{uri}");
        assert!(last["executed_at"].is_string(), "{uri}");
        assert!(of(&ids[1]).is_null(), "{uri}: never run");
    }
}
