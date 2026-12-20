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

//! The acknowledgement of a node's problem alerts: `POST
//! /api/v1/notifications/history/acknowledge` moves it, and `GET
//! /api/v1/notifications/history` answers it with each entry it covers.
//!
//! A problem alert is an event, not a state: nothing resolves it, so
//! without an acknowledgement the Overview would count it for its whole
//! window after the operator dealt with it. The acknowledgement is one
//! mark per node, "every problem alert up to here has been seen", kept
//! in the log store beside the history it qualifies: the history is this
//! node's, so is the mark, and neither is configuration a fleet
//! replicates. Only problem alerts are covered; the other tones are not
//! something an operator owes an answer to.

use axum::extract::Extension;
use axum::Json;
use chrono::{DateTime, Utc};
use lorica_config::models::Role;
use serde::{Deserialize, Serialize};

use crate::db::log_db_blocking;
use crate::error::{json_data, ApiError};
use crate::extract::JsonBody;
use crate::log_store::NotificationAcknowledgement;
use crate::middleware::auth::Session;
use crate::server::AppState;
use crate::vocabulary::{alert_type_tone, AlertTone};

/// JSON body of `POST /api/v1/notifications/history/acknowledge`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeRequest {
    /// The timestamp of the newest problem alert the operator saw, as
    /// the history answered it (RFC 3339).
    pub up_to: String,
}

/// One entry of `GET /api/v1/notifications/history`: the event as it was
/// dispatched, and whether the acknowledgement covers it.
#[derive(Debug, Serialize)]
pub struct HistoryEntry {
    #[serde(flatten)]
    event: lorica_notify::AlertEvent,
    acknowledged: bool,
}

/// Each event with whether `acknowledgement` covers it: a problem alert
/// raised at or before its mark. An event whose timestamp does not parse
/// is not covered, so it stays counted rather than silently cleared.
pub fn history_entries(
    events: Vec<lorica_notify::AlertEvent>,
    acknowledgement: Option<&NotificationAcknowledgement>,
) -> Vec<HistoryEntry> {
    events
        .into_iter()
        .map(|event| {
            let acknowledged = acknowledgement.is_some_and(|ack| covers(ack, &event));
            HistoryEntry {
                event,
                acknowledged,
            }
        })
        .collect()
}

/// The acknowledgement as a session of `role` reads it. Who moved it is
/// an operator's login name, and no other answer names one below
/// Operator (the users list and the audit log sit above Viewer), so a
/// Viewer reads the mark and when it moved, not who moved it.
pub fn acknowledgement_as(
    acknowledgement: Option<&NotificationAcknowledgement>,
    role: Role,
) -> serde_json::Value {
    let mut value = serde_json::json!(acknowledgement);
    if role < Role::Operator {
        if let Some(fields) = value.as_object_mut() {
            fields.remove("acknowledged_by");
        }
    }
    value
}

fn covers(ack: &NotificationAcknowledgement, event: &lorica_notify::AlertEvent) -> bool {
    alert_type_tone(&event.alert_type) == AlertTone::Problem
        && DateTime::parse_from_rfc3339(&event.timestamp).is_ok_and(|raised| raised <= ack.up_to)
}

/// POST /api/v1/notifications/history/acknowledge - acknowledge this
/// node's problem alerts up to `up_to`, for every operator.
///
/// Operator and above, and reachable on a follower: the history and the
/// mark are the node's own. The mark never moves back, so a repeat or an
/// earlier `up_to` answers the acknowledgement in force and writes no
/// audit row; one that moves it writes `notification.acknowledge`. An
/// `up_to` later than this node's clock is taken as now: a mark past it
/// would cover alerts not raised yet, and refusing it would leave the
/// operator unable to acknowledge after the clock stepped back behind the
/// newest alert. Without an open log store there is nowhere to keep the
/// mark, and the answer is 503.
pub async fn acknowledge_notification_history(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<AcknowledgeRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let now = Utc::now();
    let up_to = DateTime::parse_from_rfc3339(&body.up_to)
        .map_err(|e| ApiError::BadRequest(format!("up_to: not an RFC 3339 timestamp: {e}")))?
        .with_timezone(&Utc)
        .min(now);
    let Some(log_store) = state.log_store.clone() else {
        return Err(ApiError::ServiceUnavailable(
            "no log store is open on this node: the acknowledgement is kept beside the persisted \
             notification history"
                .into(),
        ));
    };
    let by = session.username.clone();
    let (acknowledgement, moved) = log_db_blocking(&log_store, move |store| {
        store.acknowledge_notifications(up_to, &by, now)
    })
    .await?;

    if moved {
        let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
        let after = serde_json::json!({ "up_to": acknowledgement.up_to });
        crate::audit::record(
            &state,
            &audit_ctx,
            "notification.acknowledge",
            ("notification_history", &acknowledgement.up_to.to_rfc3339()),
            None,
            Some(&after),
        )
        .await;
    }

    Ok(json_data(acknowledgement))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::StatusCode;
    use lorica_config::models::Role;
    use lorica_notify::events::AlertType;
    use lorica_notify::AlertEvent;

    use crate::tests::{body_json, create_user_and_login, send, setup_admin_and_login, test_state};

    const ACKNOWLEDGE: &str = "/api/v1/notifications/history/acknowledge";
    const HISTORY: &str = "/api/v1/notifications/history";

    fn raised(alert_type: AlertType, minutes_ago: i64) -> AlertEvent {
        let summary = format!("{} raised", alert_type.as_str());
        let mut event = AlertEvent::new(alert_type, summary);
        event.timestamp =
            (chrono::Utc::now() - chrono::TimeDelta::minutes(minutes_ago)).to_rfc3339();
        event
    }

    /// A state whose log store holds `events`, oldest first, with its
    /// directory kept alive by the caller.
    async fn state_with_history(
        events: &[AlertEvent],
    ) -> (
        crate::server::AppState,
        crate::middleware::auth::SessionStore,
        crate::middleware::rate_limit::RateLimiter,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().expect("test setup: tempdir");
        let (mut state, sessions, limiter) = test_state().await;
        let store = crate::log_store::LogStore::open(dir.path()).expect("test setup: log store");
        for event in events {
            store
                .insert_notification_event(event)
                .expect("test setup: history row");
        }
        state.log_store = Some(Arc::new(store));
        (state, sessions, limiter, dir)
    }

    fn acknowledge_body(up_to: &str) -> Option<serde_json::Value> {
        Some(serde_json::json!({ "up_to": up_to }))
    }

    async fn acknowledgement_audit_rows(
        state: &crate::server::AppState,
    ) -> Vec<crate::audit::AuditRecord> {
        let log_store = state.log_store.clone().expect("log store");
        log_store
            .flush_audit()
            .await
            .expect("the audit writer drains");
        log_store
            .query_audit(&crate::audit::AuditQuery {
                action_prefix: Some("notification.acknowledge".to_string()),
                limit: 50,
                ..crate::audit::AuditQuery::default()
            })
            .expect("audit query")
            .0
    }

    #[tokio::test]
    async fn an_operator_acknowledges_the_problem_alerts_and_the_history_says_which() {
        let backend_down = raised(AlertType::BackendDown, 30);
        let config_changed = raised(AlertType::ConfigChanged, 20);
        let later_problem = raised(AlertType::StreamBindFailed, 10);
        let (state, sessions, limiter, _dir) =
            state_with_history(&[backend_down.clone(), config_changed, later_problem]).await;
        let _admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let operator =
            create_user_and_login(&state, &sessions, &limiter, "op-ack", Role::Operator).await;

        let history =
            body_json(send(&state, &sessions, &limiter, "GET", HISTORY, &operator, None).await)
                .await;
        assert!(history["data"]["acknowledgement"].is_null());
        assert!(history["data"]["events"]
            .as_array()
            .expect("events")
            .iter()
            .all(|event| event["acknowledged"] == false));

        let response = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            ACKNOWLEDGE,
            &operator,
            acknowledge_body(&backend_down.timestamp),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let acknowledged = body_json(response).await;
        assert_eq!(acknowledged["data"]["acknowledged_by"], "op-ack");

        let history =
            body_json(send(&state, &sessions, &limiter, "GET", HISTORY, &operator, None).await)
                .await;
        let data = &history["data"];
        assert_eq!(data["acknowledgement"], acknowledged["data"]);
        // Newest first: the later problem alert is not covered, the
        // info alert is never covered, the acknowledged one is.
        let covered: Vec<(&str, bool)> = data["events"]
            .as_array()
            .expect("events")
            .iter()
            .map(|event| {
                (
                    event["alert_type"].as_str().expect("a type"),
                    event["acknowledged"].as_bool().expect("a flag"),
                )
            })
            .collect();
        assert_eq!(
            covered,
            [
                ("stream_bind_failed", false),
                ("config_changed", false),
                ("backend_down", true),
            ]
        );

        let rows = acknowledgement_audit_rows(&state).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].operator_username, "op-ack");
        assert_eq!(rows[0].target_type, "notification_history");
    }

    #[tokio::test]
    async fn a_repeat_or_an_older_mark_changes_nothing_and_writes_no_audit_row() {
        let older = raised(AlertType::BackendDown, 30);
        let newer = raised(AlertType::BackendDown, 10);
        let (state, sessions, limiter, _dir) =
            state_with_history(&[older.clone(), newer.clone()]).await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;

        let first = body_json(
            send(
                &state,
                &sessions,
                &limiter,
                "POST",
                ACKNOWLEDGE,
                &admin,
                acknowledge_body(&newer.timestamp),
            )
            .await,
        )
        .await;
        for up_to in [&newer.timestamp, &older.timestamp] {
            let response = send(
                &state,
                &sessions,
                &limiter,
                "POST",
                ACKNOWLEDGE,
                &admin,
                acknowledge_body(up_to),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK, "{up_to}");
            assert_eq!(
                body_json(response).await["data"],
                first["data"],
                "the mark never moves back"
            );
        }

        let history =
            body_json(send(&state, &sessions, &limiter, "GET", HISTORY, &admin, None).await).await;
        assert!(history["data"]["events"]
            .as_array()
            .expect("events")
            .iter()
            .all(|event| event["acknowledged"] == true));
        assert_eq!(acknowledgement_audit_rows(&state).await.len(), 1);
    }

    /// A Viewer reads the mark and when it moved, not the login name of
    /// the operator who moved it; an Operator reads all three.
    #[tokio::test]
    async fn a_viewer_reads_the_acknowledgement_without_who_moved_it() {
        let problem = raised(AlertType::BackendDown, 10);
        let (state, sessions, limiter, _dir) =
            state_with_history(std::slice::from_ref(&problem)).await;
        let _admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let operator =
            create_user_and_login(&state, &sessions, &limiter, "op-named", Role::Operator).await;
        let viewer =
            create_user_and_login(&state, &sessions, &limiter, "viewer-reads", Role::Viewer).await;
        let response = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            ACKNOWLEDGE,
            &operator,
            acknowledge_body(&problem.timestamp),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let as_operator =
            body_json(send(&state, &sessions, &limiter, "GET", HISTORY, &operator, None).await)
                .await;
        let as_viewer =
            body_json(send(&state, &sessions, &limiter, "GET", HISTORY, &viewer, None).await).await;
        let operator_reads = &as_operator["data"]["acknowledgement"];
        let viewer_reads = &as_viewer["data"]["acknowledgement"];
        assert_eq!(operator_reads["acknowledged_by"], "op-named");
        assert!(
            viewer_reads.get("acknowledged_by").is_none(),
            "a Viewer reads no login name: {viewer_reads}"
        );
        for field in ["up_to", "acknowledged_at"] {
            assert_eq!(viewer_reads[field], operator_reads[field], "{field}");
        }
        assert_eq!(
            as_viewer["data"]["events"][0]["acknowledged"], true,
            "the mark still covers the alert for a Viewer"
        );
        assert!(
            !as_viewer.to_string().contains("op-named"),
            "the login name appears nowhere in a Viewer's answer: {as_viewer}"
        );
    }

    #[tokio::test]
    async fn a_viewer_may_not_acknowledge() {
        let problem = raised(AlertType::BackendDown, 10);
        let (state, sessions, limiter, _dir) =
            state_with_history(std::slice::from_ref(&problem)).await;
        let _admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let viewer =
            create_user_and_login(&state, &sessions, &limiter, "viewer-ack", Role::Viewer).await;

        let response = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            ACKNOWLEDGE,
            &viewer,
            acknowledge_body(&problem.timestamp),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let log_store = state.log_store.clone().expect("log store");
        assert_eq!(
            log_store.notification_acknowledgement().expect("read"),
            None
        );
        assert!(acknowledgement_audit_rows(&state).await.is_empty());
    }

    #[tokio::test]
    async fn a_mark_in_the_future_is_taken_as_now_and_an_unreadable_one_is_refused() {
        let problem = raised(AlertType::BackendDown, 10);
        let (state, sessions, limiter, _dir) =
            state_with_history(std::slice::from_ref(&problem)).await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;

        let response = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            ACKNOWLEDGE,
            &admin,
            acknowledge_body("yesterday"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let log_store = state.log_store.clone().expect("log store");
        assert_eq!(
            log_store.notification_acknowledgement().expect("read"),
            None
        );

        // A clock stepped back behind the newest alert puts its timestamp
        // in this node's future: the acknowledgement still goes through.
        let tomorrow = chrono::Utc::now() + chrono::TimeDelta::days(1);
        let before = chrono::Utc::now();
        let response = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            ACKNOWLEDGE,
            &admin,
            acknowledge_body(&tomorrow.to_rfc3339()),
        )
        .await;
        let after = chrono::Utc::now();
        assert_eq!(response.status(), StatusCode::OK);
        let mark = log_store
            .notification_acknowledgement()
            .expect("read")
            .expect("the mark is kept")
            .up_to;
        assert!(before <= mark && mark <= after, "clamped to now: {mark}");
        let history =
            body_json(send(&state, &sessions, &limiter, "GET", HISTORY, &admin, None).await).await;
        assert_eq!(history["data"]["events"][0]["acknowledged"], true);
    }

    #[tokio::test]
    async fn a_field_other_than_up_to_is_refused_by_the_json_extractor() {
        let (state, sessions, limiter, _dir) = state_with_history(&[]).await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let response = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            ACKNOWLEDGE,
            &admin,
            Some(serde_json::json!({
                "up_to": chrono::Utc::now().to_rfc3339(),
                "acknowledged_by": "someone-else",
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        // The extractor's refusal is an `ErrorResponse` naming the field,
        // as the OpenAPI document says.
        let refusal = body_json(response).await;
        assert_eq!(refusal["error"]["code"], "unprocessable_entity");
        let message = refusal["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("acknowledged_by"), "{refusal}");
        let log_store = state.log_store.clone().expect("log store");
        assert_eq!(
            log_store.notification_acknowledgement().expect("read"),
            None
        );
    }

    #[tokio::test]
    async fn without_a_log_store_there_is_nowhere_to_keep_the_mark() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let response = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            ACKNOWLEDGE,
            &admin,
            acknowledge_body(&chrono::Utc::now().to_rfc3339()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let history =
            body_json(send(&state, &sessions, &limiter, "GET", HISTORY, &admin, None).await).await;
        assert!(history["data"]["acknowledgement"].is_null());
    }
}
