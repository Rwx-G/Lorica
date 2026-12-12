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

use tracing::{info, warn};

use crate::db::db_blocking;
use crate::error::ApiError;
use crate::server::AppState;

/// How close a certificate is to its expiry, on the operator's
/// `cert_warning_days` and `cert_critical_days`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryTier {
    /// `not_after` is past.
    Expired,
    /// At most `cert_critical_days` whole days left.
    Critical,
    /// More than `cert_critical_days` and at most `cert_warning_days`
    /// whole days left.
    Warning,
}

/// The tier of a certificate that expires at `not_after`, seen at
/// `now`, or `None` outside the warning threshold.
///
/// Days left are whole days, rounded down, and a certificate is expired
/// once `not_after` is past: the way the dashboard's expiry badge
/// counts, so the status counts, the reminders and the badge agree.
pub fn expiry_tier(
    not_after: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
    warning_days: i32,
    critical_days: i32,
) -> Option<ExpiryTier> {
    if not_after < now {
        return Some(ExpiryTier::Expired);
    }
    let days_left = (not_after - now).num_days();
    if days_left <= i64::from(critical_days) {
        Some(ExpiryTier::Critical)
    } else if days_left <= i64::from(warning_days) {
        Some(ExpiryTier::Warning)
    } else {
        None
    }
}

/// `n` and `day`, plural unless `n` is one.
fn days(n: i64) -> String {
    if n == 1 {
        "1 day".to_string()
    } else {
        format!("{n} days")
    }
}

/// The summary of the reminder for a certificate of `domain` that
/// expires at `not_after`, in `tier`, seen at `now`.
///
/// An expired certificate is said to have expired, never to expire in a
/// negative count of days; a critical or expired one is flagged
/// `CRITICAL`, as the reminder always flagged both.
pub(super) fn reminder_summary(
    domain: &str,
    tier: ExpiryTier,
    not_after: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> String {
    match tier {
        ExpiryTier::Expired => {
            let ago = (now - not_after).num_days();
            let when = if ago == 0 {
                "less than a day ago".to_string()
            } else {
                format!("{} ago", days(ago))
            };
            format!("CRITICAL: Certificate for {domain} expired {when}")
        }
        ExpiryTier::Critical | ExpiryTier::Warning => {
            let left = (not_after - now).num_days();
            let when = if left == 0 {
                "less than a day".to_string()
            } else {
                days(left)
            };
            let flag = if tier == ExpiryTier::Critical {
                "CRITICAL: "
            } else {
                ""
            };
            format!("{flag}Certificate for {domain} expires in {when}")
        }
    }
}

/// Check all certificates for upcoming expiration and dispatch alerts
/// on `AppState::alerts` (none when it is `None`).
///
/// It reads `cert_warning_days` and `cert_critical_days` from
/// `GlobalSettings` and sends one `CertExpiring` alert for every
/// certificate within the warning threshold, all at once, each built
/// as it is sent, the soonest expiry first. The sender holds those past
/// their share of the dispatcher's rate limit and counts them in a
/// digest (`lorica_notify::digest`), so a sweep of any size neither
/// loses a reminder to the limiter nor spreads over hours, and the
/// reminders that leave at once are the most urgent ones.
pub async fn check_cert_expiry(state: &AppState) {
    let Some(alert_sender) = &state.alerts else {
        return;
    };
    for reminder in due_reminders(state).await {
        alert_sender.send(reminder);
    }
}

/// One `CertExpiring` event per certificate inside the warning window,
/// the soonest expiry first.
async fn due_reminders(state: &AppState) -> Vec<lorica_notify::AlertEvent> {
    // Single store acquisition for both reads, as before; the inner
    // Results come back out so each failure keeps its own log line.
    let (certs_result, settings_result) = match db_blocking(&state.store, |store| {
        Ok::<_, ApiError>((
            store.list_certificates_without_private_keys(),
            store.get_global_settings(),
        ))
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

    let now = chrono::Utc::now();

    let mut certs = certs;
    certs.sort_by_key(|cert| cert.not_after);
    let mut reminders = Vec::new();
    for cert in &certs {
        let Some(tier) = expiry_tier(
            cert.not_after,
            now,
            settings.cert_warning_days,
            settings.cert_critical_days,
        ) else {
            continue;
        };
        let days_remaining = (cert.not_after - now).num_days();
        let summary = reminder_summary(&cert.domain, tier, cert.not_after, now);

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
                .with_detail("is_acme", cert.is_acme.to_string())
                .with_detail(
                    lorica_notify::digest::NOT_AFTER_DETAIL,
                    cert.not_after.to_rfc3339(),
                ),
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
) -> tokio::task::JoinHandle<()> {
    let tracker = state.task_tracker.clone();
    tracker.spawn(async move {
        check_cert_expiry(&state).await;
        while crate::shutdown::sleep(check_interval).await {
            check_cert_expiry(&state).await;
        }
    })
}
