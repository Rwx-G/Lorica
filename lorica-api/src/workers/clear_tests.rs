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

//! Under `--workers`, a Logs, WAF events or SLA clear asks the workers first and
//! clears the store after, so nothing a worker held comes back.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::json;

use super::{AggregatedMetrics, WorkerMetrics, WorkerTelemetryClear, WorkerTelemetryClearer};
use crate::server::{AppState, Mode};
use crate::tests::{body_json, send, setup_admin_and_login, test_state};

/// What the fake workers were asked, with how many SLA buckets of the
/// route the store still held at that moment.
type Asked = Arc<parking_lot::Mutex<Vec<(WorkerTelemetryClear, usize)>>>;

fn supervisor_mode(state: &mut AppState, route_id_for_count: Option<String>) -> Asked {
    let asked: Asked = Arc::default();
    let record = Arc::clone(&asked);
    let store = Arc::clone(&state.store);
    let clearer: WorkerTelemetryClearer = Arc::new(move |request| {
        let record = Arc::clone(&record);
        let store = Arc::clone(&store);
        let route_id = route_id_for_count.clone();
        Box::pin(async move {
            let held = match route_id {
                Some(id) => {
                    let now = chrono::Utc::now();
                    store
                        .lock()
                        .await
                        .query_sla_buckets(
                            &id,
                            &(now - chrono::Duration::hours(1)),
                            &(now + chrono::Duration::hours(1)),
                            "passive",
                        )
                        .expect("buckets")
                        .len()
                }
                None => 0,
            };
            record.lock().push((request, held));
            Vec::new()
        })
    });
    state.mode = Mode::Supervisor {
        worker_metrics: Arc::new(WorkerMetrics::new()),
        aggregated_metrics: Arc::new(AggregatedMetrics::new()),
        metrics_refresher: None,
        worker_telemetry_clearer: Some(clearer),
        upgrade_trigger: tokio::sync::mpsc::channel(1).0,
        worker_directives: tokio::sync::broadcast::channel(1).0,
    };
    asked
}

#[tokio::test]
async fn a_route_sla_clear_drops_the_workers_minutes_before_the_stored_ones() {
    let (mut state, sessions, limiter) = test_state().await;
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    let response = send(
        &state,
        &sessions,
        &limiter,
        "POST",
        "/api/v1/routes",
        &admin,
        Some(json!({ "hostname": "clear.example.com" })),
    )
    .await;
    let route_id = body_json(response).await["data"]["id"]
        .as_str()
        .expect("route id")
        .to_string();
    {
        let config = lorica_config::models::SlaConfig::default_for_route(&route_id);
        let bucket = lorica_config::models::SlaBucket {
            id: None,
            route_id: route_id.clone(),
            bucket_start: chrono::Utc::now() - chrono::Duration::minutes(5),
            request_count: 1,
            success_count: 1,
            error_count: 0,
            latency_sum_ms: 1,
            latency_min_ms: 1,
            latency_max_ms: 1,
            latency_p50_ms: 1,
            latency_p95_ms: 1,
            latency_p99_ms: 1,
            source: "passive".into(),
            cfg_max_latency_ms: config.max_latency_ms,
            cfg_status_min: config.success_status_min,
            cfg_status_max: config.success_status_max,
            cfg_target_pct: config.target_pct,
        };
        state
            .store
            .lock()
            .await
            .merge_sla_bucket(&bucket)
            .expect("test setup: bucket");
    }
    let asked = supervisor_mode(&mut state, Some(route_id.clone()));

    let response = send(
        &state,
        &sessions,
        &limiter,
        "DELETE",
        &format!("/api/v1/sla/routes/{route_id}/data"),
        &admin,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await;
    assert_eq!(json["data"]["deleted_buckets"], 1);

    let asked = asked.lock().clone();
    assert_eq!(
        asked,
        vec![(
            WorkerTelemetryClear {
                sla_route_id: Some(route_id),
                ..Default::default()
            },
            1
        )],
        "the workers are asked once, while the stored bucket is still there"
    );
}

#[tokio::test]
async fn a_logs_clear_has_the_workers_flush_their_writers_first() {
    let data_dir = tempfile::tempdir().expect("test setup: tempdir");
    let (mut state, sessions, limiter) = test_state().await;
    state.log_store = Some(Arc::new(
        crate::log_store::LogStore::open(data_dir.path()).expect("test setup: log store"),
    ));
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    let asked = supervisor_mode(&mut state, None);

    let response = send(
        &state,
        &sessions,
        &limiter,
        "DELETE",
        "/api/v1/logs",
        &admin,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let asked: Vec<WorkerTelemetryClear> = asked.lock().iter().map(|(r, _)| r.clone()).collect();
    assert_eq!(
        asked,
        vec![WorkerTelemetryClear {
            access_logs: true,
            ..Default::default()
        }]
    );
}

/// A WAF row a worker still had queued landed after the DELETE and came
/// back on the Security page: the WAF clear flushed only the
/// supervisor's writer. A worker queues its WAF rows on the same writer
/// as its access-log rows, so the clear asks for that flush.
#[tokio::test]
async fn a_waf_events_clear_has_the_workers_flush_their_writers_first() {
    let data_dir = tempfile::tempdir().expect("test setup: tempdir");
    let (mut state, sessions, limiter) = test_state().await;
    state.log_store = Some(Arc::new(
        crate::log_store::LogStore::open(data_dir.path()).expect("test setup: log store"),
    ));
    let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
    let asked = supervisor_mode(&mut state, None);

    let response = send(
        &state,
        &sessions,
        &limiter,
        "DELETE",
        "/api/v1/waf/events",
        &admin,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let asked: Vec<WorkerTelemetryClear> = asked.lock().iter().map(|(r, _)| r.clone()).collect();
    assert_eq!(
        asked,
        vec![WorkerTelemetryClear {
            access_logs: true,
            ..Default::default()
        }]
    );
}
