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

//! The two SLA config writes: what they refuse, and the reload signal
//! that carries an accepted one to the workers and the followers.

use axum::http::StatusCode;
use chrono::Utc;
use lorica_config::models::{Stream, StreamProtocol};
use serde_json::{json, Value};
use tokio::sync::watch;

use crate::middleware::auth::SessionStore;
use crate::middleware::rate_limit::RateLimiter;
use crate::server::AppState;
use crate::tests::{body_json, send, setup_admin_and_login, test_state};

/// An admin on an in-memory node holding one route and one stream, its
/// reload signal observed.
struct Node {
    state: AppState,
    sessions: SessionStore,
    limiter: RateLimiter,
    admin: String,
    route_id: String,
    stream_id: String,
    reload: watch::Receiver<u64>,
}

impl Node {
    async fn new() -> Self {
        let (mut state, sessions, limiter) = test_state().await;
        let (reload_tx, reload) = watch::channel(0u64);
        state.config_reload_tx = Some(reload_tx);
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let response = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            "/api/v1/routes",
            &admin,
            Some(json!({ "hostname": "sla-config.example.com" })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let route_id = body_json(response).await["data"]["id"]
            .as_str()
            .expect("route id")
            .to_string();
        let stream = Stream::new(
            uuid::Uuid::new_v4().to_string(),
            "pg".to_string(),
            StreamProtocol::Tcp,
            "0.0.0.0".parse().expect("an address"),
            15433,
            15433,
            Utc::now(),
        );
        state
            .store
            .lock()
            .await
            .create_stream(&stream)
            .expect("test setup: stream");
        let mut node = Self {
            state,
            sessions,
            limiter,
            admin,
            route_id,
            stream_id: stream.id,
            reload,
        };
        node.reload.mark_unchanged();
        node
    }

    async fn put(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let response = send(
            &self.state,
            &self.sessions,
            &self.limiter,
            "PUT",
            path,
            &self.admin,
            Some(body),
        )
        .await;
        let status = response.status();
        (status, body_json(response).await)
    }

    fn route_path(&self) -> String {
        format!("/api/v1/sla/routes/{}/config", self.route_id)
    }

    fn stream_path(&self) -> String {
        format!("/api/v1/sla/streams/{}/config", self.stream_id)
    }

    /// Whether a reload was signalled since the last call.
    fn take_reload(&mut self) -> bool {
        let changed = self.reload.has_changed().expect("the sender lives");
        self.reload.mark_unchanged();
        changed
    }
}

#[tokio::test]
async fn a_route_sla_edit_signals_the_reload_that_reaches_workers_and_followers() {
    let mut node = Node::new().await;
    let (status, json) = node
        .put(&node.route_path(), json!({ "max_latency_ms": 750 }))
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(node.take_reload(), "an accepted edit signals a reload");

    let (status, _) = node
        .put(&node.route_path(), json!({ "max_latency_ms": 0 }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!node.take_reload(), "a refused edit signals nothing");
}

#[tokio::test]
async fn a_stream_sla_edit_signals_the_reload_that_reaches_workers_and_followers() {
    let mut node = Node::new().await;
    let (status, json) = node
        .put(&node.stream_path(), json!({ "target_pct": 98.0 }))
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(node.take_reload(), "an accepted edit signals a reload");
}

#[tokio::test]
async fn a_success_range_outside_http_statuses_or_inverted_is_refused() {
    let node = Node::new().await;
    let path = node.route_path();
    let start = *super::HTTP_STATUS_RANGE.start();
    let end = *super::HTTP_STATUS_RANGE.end();
    for bad in [
        json!({ "success_status_min": start - 1 }),
        json!({ "success_status_max": end + 1 }),
        json!({ "success_status_min": 0, "success_status_max": 0 }),
        json!({ "success_status_min": 500, "success_status_max": 200 }),
    ] {
        let (status, json) = node.put(&path, bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {json}");
    }

    // A one-sided edit is judged against the stored other bound.
    let (status, json) = node
        .put(
            &path,
            json!({ "success_status_min": 200, "success_status_max": 299 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let (status, json) = node.put(&path, json!({ "success_status_min": 300 })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");

    let (status, json) = node
        .put(
            &path,
            json!({ "success_status_min": start, "success_status_max": end }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["data"]["success_status_min"], start);
    assert_eq!(json["data"]["success_status_max"], end);
}
