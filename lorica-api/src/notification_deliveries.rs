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

//! `GET /api/v1/notifications/deliveries`: what each configured
//! notification channel's sends achieved on this node, read from the
//! dispatcher's [`lorica_notify::deliveries`] ledger.

use axum::extract::Extension;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::db::db_blocking;
use crate::error::{json_data, ApiError};
use crate::server::AppState;
use lorica_notify::deliveries::FAILURE_WINDOW;

/// One configured channel and what its sends achieved.
#[derive(Debug, Serialize)]
struct ChannelDeliveries {
    id: String,
    channel: lorica_config::models::NotificationChannel,
    enabled: bool,
    last_success_at: Option<DateTime<Utc>>,
    last_failure_at: Option<DateTime<Utc>>,
    /// The `outcome` word `lorica_notification_dispatch_total` files the
    /// last failure under.
    last_failure_class: Option<&'static str>,
    failures_in_window: u64,
}

/// JSON body of `GET /api/v1/notifications/deliveries`.
#[derive(Debug, Serialize)]
struct DeliveriesResponse {
    /// When this process started recording: nothing before it is known.
    since: DateTime<Utc>,
    /// The window `failures_in_window` counts over.
    window_seconds: i64,
    channels: Vec<ChannelDeliveries>,
}

/// GET /api/v1/notifications/deliveries - per configured channel, the
/// last send that delivered, the last that failed and its class, and
/// the failed sends within the window.
///
/// Every send the dispatcher attempts is recorded, and so is a test send
/// (`POST /notifications/{id}/test`); one the rate limiter held back is
/// not an attempt. Saving or deleting a channel clears its record. The record is this process's, in
/// memory: it starts empty with the process (`since`), and on a fleet
/// each node answers for the sends it made. Nothing of a message or of
/// a channel's configuration is in the answer.
pub async fn list_notification_deliveries(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let configs = db_blocking(&state.store, |store| store.list_notification_configs()).await?;
    let ledger = lorica_notify::deliveries::ledger();
    let now = Utc::now();
    let channels = configs
        .into_iter()
        .map(|nc| {
            let status = ledger.status(&nc.id, now);
            ChannelDeliveries {
                id: nc.id,
                channel: nc.channel,
                enabled: nc.enabled,
                last_success_at: status.last_success_at,
                last_failure_at: status.last_failure_at,
                last_failure_class: status.last_failure_class.map(|class| class.as_str()),
                failures_in_window: status.failures_in_window,
            }
        })
        .collect();
    Ok(json_data(DeliveriesResponse {
        since: ledger.since(),
        window_seconds: FAILURE_WINDOW.num_seconds(),
        channels,
    }))
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use lorica_config::models::Role;
    use lorica_notify::deliveries::{ledger, FailureClass};

    use crate::tests::{body_json, create_user_and_login, send, setup_admin_and_login, test_state};

    /// The property names `openapi.yaml` publishes for one channel.
    fn documented_channel_fields() -> std::collections::BTreeSet<String> {
        let spec = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.yaml"));
        let mut lines = spec
            .lines()
            .skip_while(|line| line.trim_end() != "    NotificationChannelDeliveries:");
        assert!(lines.next().is_some(), "openapi.yaml has no schema");
        lines
            .take_while(|line| line.trim().is_empty() || line.starts_with("     "))
            .filter_map(|line| {
                let key = line.strip_prefix("        ")?.strip_suffix(':')?;
                key.chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_')
                    .then(|| key.to_string())
            })
            .collect()
    }

    #[tokio::test]
    async fn a_viewer_reads_each_channels_last_success_failure_and_window_count() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let created = body_json(
            send(
                &state,
                &sessions,
                &limiter,
                "POST",
                "/api/v1/notifications",
                &admin,
                Some(serde_json::json!({
                    "channel": "webhook",
                    "config": "{\"url\":\"https://hooks.example.com/alert\",\"auth_header\":\"Bearer s3cr3t\"}",
                    "alert_types": [],
                })),
            )
            .await,
        )
        .await;
        let id = created["data"]["id"]
            .as_str()
            .expect("created id")
            .to_string();

        let now = chrono::Utc::now();
        let failed_at = now - chrono::TimeDelta::minutes(5);
        ledger().record(&id, Ok(()), now - chrono::TimeDelta::minutes(10));
        ledger().record(&id, Err(FailureClass::Http4xx), failed_at);

        let viewer =
            create_user_and_login(&state, &sessions, &limiter, "viewer-dl", Role::Viewer).await;
        let response = send(
            &state,
            &sessions,
            &limiter,
            "GET",
            "/api/v1/notifications/deliveries",
            &viewer,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        let data = &body["data"];
        assert_eq!(
            data["window_seconds"],
            lorica_notify::deliveries::FAILURE_WINDOW.num_seconds()
        );
        let channels = data["channels"].as_array().expect("channels");
        assert_eq!(channels.len(), 1);
        let channel = &channels[0];
        let answered: std::collections::BTreeSet<String> = channel
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect();
        assert_eq!(answered, documented_channel_fields());
        assert_eq!(channel["id"], id.as_str());
        assert_eq!(channel["channel"], "webhook");
        assert_eq!(channel["enabled"], true);
        assert_eq!(
            channel["last_failure_class"],
            FailureClass::Http4xx.as_str()
        );
        assert_eq!(channel["failures_in_window"], 1);
        let answered: chrono::DateTime<chrono::Utc> =
            serde_json::from_value(channel["last_failure_at"].clone()).expect("a timestamp");
        assert_eq!(answered, failed_at);
        assert!(channel["last_success_at"].is_string());
        assert!(
            !body.to_string().contains("s3cr3t") && !body.to_string().contains("hooks.example.com"),
            "nothing of the channel's configuration is answered: {body}"
        );
    }

    /// A listener on loopback that answers one request `200 OK`.
    fn answering_once() -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("test setup: bind");
        let port = listener.local_addr().expect("test setup: addr").port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut scratch = [0u8; 8192];
                let _ = stream.read(&mut scratch);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        port
    }

    /// A test send from Settings that delivers is the channel's last
    /// success, so a channel fixed after a failure stops reading as
    /// failing; saving the channel forgets what its previous
    /// configuration achieved.
    #[tokio::test]
    async fn a_test_send_is_recorded_and_a_saved_channel_starts_afresh() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let config = format!(
            "{{\"url\":\"http://127.0.0.1:{}/hook\",\"auth_header\":null}}",
            answering_once()
        );
        let created = body_json(
            send(
                &state,
                &sessions,
                &limiter,
                "POST",
                "/api/v1/notifications",
                &admin,
                Some(serde_json::json!({
                    "channel": "webhook",
                    "config": config,
                    "alert_types": [],
                })),
            )
            .await,
        )
        .await;
        let id = created["data"]["id"]
            .as_str()
            .expect("created id")
            .to_string();
        let failed_at = chrono::Utc::now() - chrono::TimeDelta::minutes(5);
        ledger().record(&id, Err(FailureClass::Http5xx), failed_at);

        let before = chrono::Utc::now();
        let response = send(
            &state,
            &sessions,
            &limiter,
            "POST",
            &format!("/api/v1/notifications/{id}/test"),
            &admin,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let status = ledger().status(&id, chrono::Utc::now());
        assert!(status.last_success_at.is_some_and(|at| at >= before));
        assert_eq!(status.last_failure_at, Some(failed_at));

        let response = send(
            &state,
            &sessions,
            &limiter,
            "PUT",
            &format!("/api/v1/notifications/{id}"),
            &admin,
            Some(serde_json::json!({
                "channel": "webhook",
                "config": config,
                "alert_types": [],
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            ledger().status(&id, chrono::Utc::now()),
            Default::default(),
            "a saved channel starts afresh"
        );
    }
}
