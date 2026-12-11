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

//! Certificate expiry check task (alerts only - does not renew).
//!
//! The one source of expiry reminders: every `CertExpiring` event comes
//! from [`check_cert_expiry`], with the operator's `cert_warning_days`
//! and `cert_critical_days`. The renewal loop renews inside its own
//! window and sends none, so a threshold saved on the Certificates page
//! is the one every reminder follows.

use std::time::Duration;

use tracing::{info, warn};

use crate::db::db_blocking;
use crate::error::ApiError;
use crate::server::AppState;

/// The least time between two reminders of one sweep, for a dispatcher
/// limited by `rate`.
///
/// The dispatcher drops an event of a type a channel already sent
/// `max_per_window` of within `window`, and a sweep sends one event of
/// one type per certificate: sent in a burst, every reminder past the
/// budget was lost, on every sweep. One reminder per
/// `window / max_per_window` would sit exactly on the limit, which
/// counts an event sent one full window earlier as still inside it, so
/// any delivery jitter would tip it over. Twice that interval holds the
/// channel at half its budget for the type, whatever the jitter up to
/// one interval.
pub fn reminder_interval(rate: &lorica_notify::RateLimitConfig) -> Duration {
    let per_window = u32::try_from(rate.max_per_window.max(1)).unwrap_or(u32::MAX);
    rate.window * 2 / per_window
}

/// Check all certificates for upcoming expiration and dispatch alerts.
///
/// It reads `cert_warning_days` and `cert_critical_days` from
/// `GlobalSettings` and sends one `CertExpiring` alert for every
/// certificate within the warning threshold, paced by
/// [`reminder_interval`] for the dispatcher's own rate limit
/// (`NotifyDispatcher::new` holds `RateLimitConfig::default()`). The
/// pacing ends early, sending nothing more, once the process's shutdown
/// begins.
pub async fn check_cert_expiry(state: &AppState, alert_sender: &lorica_notify::AlertSender) {
    let reminders = due_reminders(state).await;
    let pace = reminder_interval(&lorica_notify::RateLimitConfig::default());
    for (sent, reminder) in reminders.into_iter().enumerate() {
        if sent > 0 && !crate::shutdown::sleep(pace).await {
            return;
        }
        alert_sender.send(reminder);
    }
}

/// One `CertExpiring` event per certificate inside the warning window.
async fn due_reminders(state: &AppState) -> Vec<lorica_notify::AlertEvent> {
    // Single store acquisition for both reads, as before; the inner
    // Results come back out so each failure keeps its own log line.
    let (certs_result, settings_result) = match db_blocking(&state.store, |store| {
        Ok::<_, ApiError>((store.list_certificates(), store.get_global_settings()))
    })
    .await
    {
        Ok(results) => results,
        Err(e) => {
            warn!(error = %e, "cert expiry check: store access failed");
            return Vec::new();
        }
    };
    let certs = match certs_result {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "cert expiry check: failed to list certificates");
            return Vec::new();
        }
    };
    let settings = match settings_result {
        Ok(s) => s,
        Err(e) => {
            warn!(error = %e, "cert expiry check: failed to load global settings");
            return Vec::new();
        }
    };

    let warning_days = i64::from(settings.cert_warning_days);
    let critical_days = i64::from(settings.cert_critical_days);
    let now = chrono::Utc::now();

    let mut reminders = Vec::new();
    for cert in &certs {
        let days_remaining = (cert.not_after - now).num_days();

        if days_remaining > warning_days {
            continue;
        }

        let summary = if days_remaining <= critical_days {
            format!(
                "CRITICAL: Certificate for {} expires in {} days",
                cert.domain, days_remaining
            )
        } else {
            format!(
                "Certificate for {} expires in {} days",
                cert.domain, days_remaining
            )
        };

        info!(
            domain = %cert.domain,
            days_remaining = days_remaining,
            is_acme = cert.is_acme,
            "cert expiry check: certificate approaching expiry"
        );

        reminders.push(
            lorica_notify::AlertEvent::new(lorica_notify::events::AlertType::CertExpiring, summary)
                .with_detail("domain", cert.domain.clone())
                .with_detail("days_remaining", days_remaining.to_string())
                .with_detail("cert_id", cert.id.clone())
                .with_detail("is_acme", cert.is_acme.to_string()),
        );
    }
    reminders
}

/// Spawn a background task that periodically checks ALL certificates for expiration.
///
/// The only sender of expiry reminders: it alerts on every certificate
/// (ACME, AD CS or manual) within the warning/critical thresholds
/// defined in `GlobalSettings`, while `spawn_renewal_task` renews and
/// reminds of nothing. A threshold saved meanwhile applies from the
/// next check. Ends when the process's shutdown begins
/// ([`crate::shutdown`]).
pub fn spawn_cert_expiry_check_task(
    state: AppState,
    check_interval: std::time::Duration,
    alert_sender: lorica_notify::AlertSender,
) -> tokio::task::JoinHandle<()> {
    let tracker = state.task_tracker.clone();
    tracker.spawn(async move {
        check_cert_expiry(&state, &alert_sender).await;
        while crate::shutdown::sleep(check_interval).await {
            check_cert_expiry(&state, &alert_sender).await;
        }
    })
}
