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

pub mod email;
pub mod slack;
pub mod stdout;
pub mod webhook;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::deliveries::Undelivered;
use crate::events::AlertEvent;
use tracing::{info, warn};

/// The HTTP client of the webhook and Slack channels, built once per
/// process instead of once per alert (which also read the platform
/// trust store from disk on every send).
///
/// Redirects are not followed. Both URLs are operator-configured, and a
/// 3xx from whatever answers there must not steer the alert, and the
/// `Authorization` header it may carry, into an internal service
/// (`http://10.0.0.5:8500/`, `http://169.254.169.254/`). Trust-boundary
/// fix, audit L-7. A trust store that does not load is logged once and
/// every send then fails with that reason.
static HTTP_CLIENT: LazyLock<Result<reqwest::Client, String>> = LazyLock::new(|| {
    let client: Result<reqwest::Client, String> = lorica_tls::http_client::public()
        .map_err(|e| format!("failed to load the trust roots: {e}"))
        .and_then(|tls| {
            lorica_tls::http_client::client_builder(tls)
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| format!("failed to create HTTP client: {e}"))
        });
    if let Err(reason) = &client {
        warn!(%reason, "webhook and Slack notifications unavailable");
    }
    client
});

/// The shared client of the HTTP channels, or why there is none.
fn http_client() -> Result<&'static reqwest::Client, NotifyError> {
    HTTP_CLIENT
        .as_ref()
        .map_err(|reason| NotifyError::Webhook(reason.clone()))
}

/// How much of a refused send's answer an error quotes, in bytes.
const REFUSAL_TEXT_MAX: usize = 1024;

/// What the endpoint answered with a refusal, for the error the
/// operator reads: its first [`REFUSAL_TEXT_MAX`] bytes, no more of it
/// being read, with control characters made spaces since the text ends
/// up in the log.
async fn refusal_text(mut response: reqwest::Response) -> String {
    let mut body = Vec::new();
    while body.len() < REFUSAL_TEXT_MAX {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(_) if body.is_empty() => return "<no body>".to_string(),
            Err(_) => break,
        }
    }
    body.truncate(REFUSAL_TEXT_MAX);
    String::from_utf8_lossy(&body).replace(char::is_control, " ")
}

/// Errors from notification delivery.
#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error("email: {0}")]
    Email(String),
    #[error("webhook: {0}")]
    Webhook(String),
    #[error("config: {0}")]
    Config(String),
}

/// Transport-level encryption mode for outbound SMTP.
///
/// - `Starttls` (default) connects in plaintext and upgrades to TLS via
///   the STARTTLS command (typical port 587 on the public internet).
/// - `Tls` opens an implicit-TLS connection (SMTPS, typical port 465).
/// - `None` sends in plaintext with no TLS at all. Required for LAN
///   MTA relays on port 25 that do not advertise STARTTLS (Postfix,
///   sendmail, Docker mailhog, corporate SMTP gateways). Credentials
///   and message bodies are transmitted in clear - never enable this
///   over a network the operator does not control end-to-end.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpEncryption {
    /// Opportunistic STARTTLS upgrade. Default for backwards-compat
    /// with v1.5.1 configs that pre-date this field.
    #[default]
    Starttls,
    /// Implicit TLS (SMTPS).
    Tls,
    /// No TLS. Plaintext SMTP for LAN relays on port 25.
    None,
}

/// Configuration for an email notification channel.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct EmailConfig {
    pub smtp_host: String,
    pub smtp_port: Option<u16>,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
    /// TLS mode for the outbound SMTP connection. Defaults to
    /// `starttls` when absent so pre-v1.5.2 configs keep working.
    #[serde(default)]
    pub smtp_encryption: SmtpEncryption,
    pub from_address: String,
    pub to_address: String,
}

/// Configuration for a webhook notification channel.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct WebhookConfig {
    pub url: String,
    pub auth_header: Option<String>,
}

/// A registered notification channel with its alert type subscriptions.
struct RegisteredChannel {
    id: String,
    channel_type: ChannelType,
    alert_types: Vec<String>,
    enabled: bool,
}

enum ChannelType {
    Email(EmailConfig),
    Webhook(WebhookConfig),
    Slack(WebhookConfig),
}

impl ChannelType {
    /// The kind and the configuration, serialised: equal for two
    /// channels that send the same way to the same endpoint.
    fn endpoint(&self) -> ChannelEndpoint {
        let config = match self {
            ChannelType::Email(config) => serde_json::to_string(config),
            ChannelType::Webhook(config) | ChannelType::Slack(config) => {
                serde_json::to_string(config)
            }
        };
        ChannelEndpoint(format!(
            "{}:{}",
            self.as_config().kind(),
            config.unwrap_or_default()
        ))
    }

    fn as_config(&self) -> ChannelConfig<'_> {
        match self {
            ChannelType::Email(config) => ChannelConfig::Email(config),
            ChannelType::Webhook(config) => ChannelConfig::Webhook(config),
            ChannelType::Slack(config) => ChannelConfig::Slack(config),
        }
    }
}

/// What a registered channel sends through: its kind and its whole
/// configuration, credentials included, so it has no `Debug` and is only
/// ever compared. Two values are equal when the channel would reach the
/// same endpoint the same way ([`NotifyDispatcher::channel_endpoints`]).
#[derive(Clone, PartialEq, Eq)]
pub struct ChannelEndpoint(String);

/// One notification channel's configuration, by kind, as
/// [`send_recorded`] takes it.
#[derive(Debug, Clone, Copy)]
pub enum ChannelConfig<'a> {
    /// An SMTP channel.
    Email(&'a EmailConfig),
    /// A generic JSON webhook.
    Webhook(&'a WebhookConfig),
    /// A Slack incoming webhook.
    Slack(&'a WebhookConfig),
}

impl ChannelConfig<'_> {
    /// The channel kind as the log lines name it.
    fn kind(self) -> &'static str {
        match self {
            ChannelConfig::Email(_) => "email",
            ChannelConfig::Webhook(_) => "webhook",
            ChannelConfig::Slack(_) => "Slack",
        }
    }
}

/// Send `event` to the channel `channel_id`, configured as `config`,
/// and record what the send achieved on the delivery ledger
/// ([`crate::deliveries`]): the one send path of
/// [`NotifyDispatcher::dispatch`] and of [`send_recorded`].
async fn deliver_recorded(
    channel_id: &str,
    config: ChannelConfig<'_>,
    event: &AlertEvent,
) -> Result<(), Undelivered> {
    let sent = match config {
        ChannelConfig::Email(config) => email::deliver(config, event).await,
        ChannelConfig::Webhook(config) => webhook::deliver(config, event).await,
        ChannelConfig::Slack(config) => slack::deliver(config, event).await,
    };
    crate::deliveries::ledger().record(
        channel_id,
        sent.as_ref()
            .map(|_| ())
            .map_err(|undelivered| undelivered.class),
        chrono::Utc::now(),
    );
    sent
}

/// Send `event` to the channel `channel_id`, configured as `config`,
/// outside any dispatcher and its rate limit: the test send from the
/// Settings page. The outcome is recorded on the delivery ledger as
/// [`NotifyDispatcher::dispatch`] records its own sends, so a test that
/// delivers is the channel's last success, and one that fails its last
/// failure.
///
/// # Errors
///
/// The send's [`NotifyError`] when it did not deliver.
pub async fn send_recorded(
    channel_id: &str,
    config: ChannelConfig<'_>,
    event: &AlertEvent,
) -> Result<(), NotifyError> {
    deliver_recorded(channel_id, config, event)
        .await
        .map_err(|undelivered| undelivered.error)
}

/// Rate limiter configuration.
///
/// The budget is per channel AND per alert type: a type that fires
/// often spends its own budget, never the one a rare and critical type
/// (`log_store_unavailable`, `ip_banned`) needs on the same channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Maximum number of notifications of one alert type per channel
    /// within the window.
    pub max_per_window: usize,
    /// Sliding window duration.
    pub window: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_per_window: 10,
            window: Duration::from_secs(60),
        }
    }
}

/// What one [`NotifyDispatcher::dispatch`] achieved on the external
/// channels (stdout always emits and is not counted).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DispatchOutcome {
    /// Enabled channels subscribed to the event's type.
    pub subscribed: usize,
    /// Of those, the ones that accepted it: not rate limited and sent
    /// without error.
    pub delivered: usize,
}

impl DispatchOutcome {
    /// Whether sending the event again could reach anyone it has not:
    /// `true` once a channel took it, or when no channel subscribes.
    pub fn settled(&self) -> bool {
        self.subscribed == 0 || self.delivered > 0
    }
}

/// Dispatches alert events to all configured notification channels.
pub struct NotifyDispatcher {
    channels: Vec<RegisteredChannel>,
    history: Arc<Mutex<VecDeque<AlertEvent>>>,
    max_history: usize,
    rate_limit: RateLimitConfig,
    /// Send timestamps per (channel id, alert type), for rate limiting.
    send_times: Mutex<HashMap<(String, &'static str), VecDeque<Instant>>>,
    /// Counter of rate-limited (suppressed) notifications.
    suppressed_count: Mutex<usize>,
}

impl NotifyDispatcher {
    /// Create an empty dispatcher with default rate limiting and a
    /// 100-event history ring buffer.
    pub fn new() -> Self {
        // The delivery ledger's `since` is its first use: taken here, it
        // is the process's start rather than its first alert.
        crate::deliveries::ledger();
        Self {
            channels: Vec::new(),
            history: Arc::new(Mutex::new(VecDeque::with_capacity(100))),
            max_history: 100,
            rate_limit: RateLimitConfig::default(),
            send_times: Mutex::new(HashMap::new()),
            suppressed_count: Mutex::new(0),
        }
    }

    /// Create a dispatcher with a custom rate-limit policy.
    pub fn with_rate_limit(rate_limit: RateLimitConfig) -> Self {
        Self {
            rate_limit,
            ..Self::new()
        }
    }

    /// The rate limit this dispatcher holds each channel to.
    pub fn rate_limit(&self) -> &RateLimitConfig {
        &self.rate_limit
    }

    /// Return the cumulative number of notifications suppressed by the
    /// rate limiter since this dispatcher was created.
    pub fn suppressed_count(&self) -> usize {
        *self.suppressed_count.lock()
    }

    /// Return a shared handle to the in-memory event history ring buffer.
    ///
    /// The buffer holds the most recent events (oldest first) up to the
    /// dispatcher's `max_history` capacity. The returned handle aliases
    /// the dispatcher's own buffer, so external readers see live updates.
    pub fn history(&self) -> Arc<Mutex<VecDeque<AlertEvent>>> {
        Arc::clone(&self.history)
    }

    /// Register an SMTP email channel.
    ///
    /// `alert_types` is a list of `snake_case` alert identifiers (or `"*"`
    /// for all). An empty list also matches every alert type. `enabled`
    /// gates dispatch without requiring the channel to be removed.
    pub fn add_email_channel(
        &mut self,
        id: String,
        config: EmailConfig,
        alert_types: Vec<String>,
        enabled: bool,
    ) {
        self.channels.push(RegisteredChannel {
            id,
            channel_type: ChannelType::Email(config),
            alert_types,
            enabled,
        });
    }

    /// Register a generic HTTP webhook channel.
    ///
    /// Events are POSTed as JSON. See [`add_email_channel`] for the
    /// semantics of `alert_types` and `enabled`.
    ///
    /// [`add_email_channel`]: Self::add_email_channel
    pub fn add_webhook_channel(
        &mut self,
        id: String,
        config: WebhookConfig,
        alert_types: Vec<String>,
        enabled: bool,
    ) {
        self.channels.push(RegisteredChannel {
            id,
            channel_type: ChannelType::Webhook(config),
            alert_types,
            enabled,
        });
    }

    /// Register a Slack-formatted webhook channel.
    ///
    /// Works with Slack Incoming Webhooks and Discord webhooks that accept
    /// the Slack-compatible payload. See [`add_email_channel`] for the
    /// semantics of `alert_types` and `enabled`.
    ///
    /// [`add_email_channel`]: Self::add_email_channel
    pub fn add_slack_channel(
        &mut self,
        id: String,
        config: WebhookConfig,
        alert_types: Vec<String>,
        enabled: bool,
    ) {
        self.channels.push(RegisteredChannel {
            id,
            channel_type: ChannelType::Slack(config),
            alert_types,
            enabled,
        });
    }

    /// Each registered channel's id with what it sends through, to
    /// tell, across a reload, a channel whose endpoint or credentials
    /// changed from one kept as it was.
    pub fn channel_endpoints(&self) -> HashMap<String, ChannelEndpoint> {
        self.channels
            .iter()
            .map(|ch| (ch.id.clone(), ch.channel_type.endpoint()))
            .collect()
    }

    /// Remove every registered channel.
    ///
    /// Used when reloading configuration so that channels can be re-added
    /// from the new state. History, rate-limit counters, and suppressed
    /// counts are preserved.
    pub fn clear_channels(&mut self) {
        self.channels.clear();
    }

    /// Dispatch an alert event to every matching channel.
    ///
    /// Stdout always emits and the event is always recorded in history.
    /// Email, webhook, and Slack channels fire only when enabled and when
    /// their `alert_types` filter matches (empty list or `"*"` matches
    /// everything). Per-channel send failures are logged and do not
    /// interrupt delivery to other channels. Channels exceeding their
    /// rate limit for the event's type are skipped and counted in
    /// [`suppressed_count`].
    ///
    /// [`suppressed_count`]: Self::suppressed_count
    pub async fn dispatch(&self, event: &AlertEvent) -> DispatchOutcome {
        // Always emit to stdout. This channel cannot fail, so its
        // dispatch outcome is always `ok`. Email / webhook / slack record
        // their own outcomes inside the respective `send` functions, where
        // the live transport error / HTTP status is available to classify.
        stdout::emit(event);
        crate::metrics::record_notification_dispatch("stdout", "ok");

        // Store in history
        {
            let mut hist = self.history.lock();
            if hist.len() >= self.max_history {
                hist.pop_front();
            }
            hist.push_back(event.clone());
        }

        let alert_str = event.alert_type.as_str();
        let mut outcome = DispatchOutcome::default();

        for ch in &self.channels {
            if !ch.enabled {
                continue;
            }

            // Check if this channel subscribes to this alert type
            if !ch.alert_types.is_empty()
                && !ch.alert_types.iter().any(|t| t == alert_str || t == "*")
            {
                continue;
            }
            outcome.subscribed += 1;

            if self.is_rate_limited(&ch.id, alert_str) {
                warn!(
                    channel_id = %ch.id,
                    alert_type = alert_str,
                    "notification suppressed by rate limiter"
                );
                *self.suppressed_count.lock() += 1;
                continue;
            }

            let config = ch.channel_type.as_config();
            let kind = config.kind();
            match deliver_recorded(&ch.id, config, event).await {
                Ok(()) => {
                    self.record_send(&ch.id, alert_str);
                    outcome.delivered += 1;
                    info!(
                        channel_id = %ch.id,
                        alert_type = alert_str,
                        "{kind} notification sent"
                    );
                }
                Err(undelivered) => warn!(
                    channel_id = %ch.id,
                    error = %undelivered.error,
                    class = undelivered.class.as_str(),
                    "failed to send {kind} notification"
                ),
            }
        }
        outcome
    }

    /// Return the number of currently registered channels (enabled or not).
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    /// Return up to `limit` of the most recent events, newest first.
    pub fn recent_history(&self, limit: usize) -> Vec<AlertEvent> {
        let hist = self.history.lock();
        hist.iter().rev().take(limit).cloned().collect()
    }

    /// Return the number of events currently held in the history buffer
    /// (capped at the dispatcher's `max_history`).
    pub fn history_count(&self) -> usize {
        self.history.lock().len()
    }

    /// Check if a channel has spent its budget for `alert_type`.
    fn is_rate_limited(&self, channel_id: &str, alert_type: &'static str) -> bool {
        let now = Instant::now();
        let mut times = self.send_times.lock();
        let entry = times
            .entry((channel_id.to_string(), alert_type))
            .or_default();

        // Evict expired entries
        while entry
            .front()
            .is_some_and(|t| now.duration_since(*t) > self.rate_limit.window)
        {
            entry.pop_front();
        }

        entry.len() >= self.rate_limit.max_per_window
    }

    /// Record a successful send of `alert_type` for rate limiting.
    fn record_send(&self, channel_id: &str, alert_type: &'static str) {
        let mut times = self.send_times.lock();
        let entry = times
            .entry((channel_id.to_string(), alert_type))
            .or_default();
        entry.push_back(Instant::now());
    }
}

impl Default for NotifyDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

/// Parse and validate an [`EmailConfig`] from a JSON string.
///
/// Returns [`NotifyError::Config`] if the JSON is malformed or if any of
/// `smtp_host`, `from_address`, or `to_address` is empty.
pub fn validate_email_config(config_json: &str) -> Result<EmailConfig, NotifyError> {
    let config: EmailConfig =
        serde_json::from_str(config_json).map_err(|e| NotifyError::Config(e.to_string()))?;
    if config.smtp_host.is_empty() {
        return Err(NotifyError::Config("smtp_host is required".into()));
    }
    if config.from_address.is_empty() {
        return Err(NotifyError::Config("from_address is required".into()));
    }
    if config.to_address.is_empty() {
        return Err(NotifyError::Config("to_address is required".into()));
    }
    Ok(config)
}

/// Parse and validate a [`WebhookConfig`] from a JSON string.
///
/// Returns [`NotifyError::Config`] if the JSON is malformed or if `url`
/// is empty.
pub fn validate_webhook_config(config_json: &str) -> Result<WebhookConfig, NotifyError> {
    let config: WebhookConfig =
        serde_json::from_str(config_json).map_err(|e| NotifyError::Config(e.to_string()))?;
    if config.url.is_empty() {
        return Err(NotifyError::Config("url is required".into()));
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::AlertType;

    /// A listener on loopback that answers one request with a redirect to
    /// `location`, on a thread of its own.
    fn redirecting_once(location: String) -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("test setup: bind");
        let port = listener.local_addr().expect("test setup: addr").port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut scratch = [0u8; 4096];
                let _ = stream.read(&mut scratch);
                let _ = write!(
                    stream,
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        });
        port
    }

    /// A listener on loopback that answers one request with `status`
    /// (`"200 OK"`), on a thread of its own.
    fn answering_once(status: &'static str) -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("test setup: bind");
        let port = listener.local_addr().expect("test setup: addr").port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut scratch = [0u8; 4096];
                let _ = stream.read(&mut scratch);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        });
        port
    }

    /// A listener that refuses one request with a body that never ends.
    fn refusing_without_end() -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("test setup: bind");
        let port = listener.local_addr().expect("test setup: addr").port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut scratch = [0u8; 4096];
                let _ = stream.read(&mut scratch);
                let _ = write!(stream, "HTTP/1.1 500 No\r\nConnection: close\r\n\r\n");
                while stream.write_all(b"no\nway\x1b[2J").is_ok() {}
            }
        });
        port
    }

    #[tokio::test]
    async fn an_endless_refusal_is_quoted_in_part_and_without_control_characters() {
        let event = AlertEvent::new(AlertType::WafAlert, "test");
        for slack in [false, true] {
            let config = WebhookConfig {
                url: format!("http://127.0.0.1:{}/", refusing_without_end()),
                auth_header: None,
            };
            let refused = if slack {
                slack::send(&config, &event).await
            } else {
                webhook::send(&config, &event).await
            };
            let error = refused.expect_err("a 500 is a failure").to_string();
            assert!(error.contains("no way"), "{error}");
            assert!(error.len() < REFUSAL_TEXT_MAX + 100, "{}", error.len());
            assert!(!error.contains(char::is_control), "{error:?}");
        }
    }

    /// The path of an incoming webhook is its credential.
    #[tokio::test]
    async fn a_failed_send_does_not_name_the_url() {
        let event = AlertEvent::new(AlertType::WafAlert, "test");
        let config = WebhookConfig {
            url: "http://127.0.0.1:1/services/planted-secret".into(),
            auth_header: None,
        };
        for refused in [
            webhook::send(&config, &event).await,
            slack::send(&config, &event).await,
        ] {
            let error = refused.expect_err("nothing listens").to_string();
            assert!(!error.contains("planted-secret"), "{error}");
        }
    }

    #[tokio::test]
    async fn each_attempted_send_lands_on_the_delivery_ledger_with_its_class() {
        use crate::deliveries::{ledger, FailureClass};
        let hook = |status| WebhookConfig {
            url: format!("http://127.0.0.1:{}/hook", answering_once(status)),
            auth_header: None,
        };
        let mut d = NotifyDispatcher::new();
        d.add_webhook_channel("ledger-ok".into(), hook("200 OK"), vec![], true);
        d.add_slack_channel(
            "ledger-5xx".into(),
            hook("503 Service Unavailable"),
            vec![],
            true,
        );
        let before = chrono::Utc::now();
        let outcome = d
            .dispatch(&AlertEvent::new(AlertType::BackendDown, "down"))
            .await;
        assert_eq!(
            outcome,
            DispatchOutcome {
                subscribed: 2,
                delivered: 1
            }
        );

        let now = chrono::Utc::now();
        let delivered = ledger().status("ledger-ok", now);
        assert!(delivered.last_success_at.is_some_and(|at| at >= before));
        assert_eq!(delivered.last_failure_at, None);
        let failed = ledger().status("ledger-5xx", now);
        assert_eq!(failed.last_success_at, None);
        assert!(failed.last_failure_at.is_some_and(|at| at >= before));
        assert_eq!(failed.last_failure_class, Some(FailureClass::Http5xx));
        assert_eq!(failed.failures_in_window, 1);

        // A send the rate limiter holds back is not an attempt.
        let mut held = NotifyDispatcher::with_rate_limit(RateLimitConfig {
            max_per_window: 0,
            window: Duration::from_secs(60),
        });
        held.add_webhook_channel(
            "ledger-held".into(),
            WebhookConfig {
                url: "http://192.0.2.1:1/hook".into(),
                auth_header: None,
            },
            vec![],
            true,
        );
        held.dispatch(&AlertEvent::new(AlertType::BackendDown, "down"))
            .await;
        assert_eq!(
            ledger().status("ledger-held", chrono::Utc::now()),
            Default::default()
        );
    }

    /// A send outside the dispatcher, the Settings page's test, lands on
    /// the ledger as the dispatcher's own sends do: a test that delivers
    /// after a failure makes the channel's last send a success.
    #[tokio::test]
    async fn a_test_send_lands_on_the_delivery_ledger() {
        use crate::deliveries::{ledger, FailureClass};
        let id = "ledger-test-send";
        let failed_at = chrono::Utc::now() - chrono::TimeDelta::minutes(5);
        ledger().record(id, Err(FailureClass::Http5xx), failed_at);
        let config = WebhookConfig {
            url: format!("http://127.0.0.1:{}/hook", answering_once("200 OK")),
            auth_header: None,
        };
        let before = chrono::Utc::now();
        send_recorded(
            id,
            ChannelConfig::Webhook(&config),
            &AlertEvent::new(AlertType::ConfigChanged, "test"),
        )
        .await
        .expect("delivered");
        let status = ledger().status(id, chrono::Utc::now());
        assert!(status.last_success_at.is_some_and(|at| at >= before));
        assert_eq!(status.last_failure_at, Some(failed_at));

        let refused = WebhookConfig {
            url: format!(
                "http://127.0.0.1:{}/hook",
                answering_once("503 Service Unavailable")
            ),
            auth_header: None,
        };
        send_recorded(
            id,
            ChannelConfig::Slack(&refused),
            &AlertEvent::new(AlertType::ConfigChanged, "test"),
        )
        .await
        .expect_err("a 503 is not a delivery");
        let status = ledger().status(id, chrono::Utc::now());
        assert_eq!(status.last_failure_class, Some(FailureClass::Http5xx));
        assert!(status.last_failure_at.is_some_and(|at| at >= before));
    }

    #[tokio::test]
    async fn neither_http_channel_follows_a_redirect() {
        // Observed rather than read from the source: the redirect target
        // is a listener that must never see a connection.
        let target = std::net::TcpListener::bind("127.0.0.1:0").expect("test setup: bind");
        target
            .set_nonblocking(true)
            .expect("test setup: nonblocking");
        let location = format!(
            "http://127.0.0.1:{}/internal",
            target.local_addr().expect("test setup: addr").port()
        );
        let event = AlertEvent::new(AlertType::BackendDown, "redirect probe");
        for (channel, send) in [("webhook", true), ("slack", false)] {
            let config = WebhookConfig {
                url: format!(
                    "http://127.0.0.1:{}/hook",
                    redirecting_once(location.clone())
                ),
                auth_header: Some("Bearer s3cr3t".into()),
            };
            let result = if send {
                webhook::send(&config, &event).await
            } else {
                slack::send(&config, &event).await
            };
            let refused = result.expect_err("a redirect is not a delivery");
            assert!(refused.to_string().contains("302"), "{channel}: {refused}");
            assert!(
                matches!(target.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
                "{channel} followed the redirect"
            );
        }
    }

    #[test]
    fn test_validate_email_config_valid() {
        let json = r#"{"smtp_host":"mail.example.com","from_address":"noreply@example.com","to_address":"admin@example.com"}"#;
        let config = validate_email_config(json).expect("valid email JSON should parse");
        assert_eq!(config.smtp_host, "mail.example.com");
        assert_eq!(config.from_address, "noreply@example.com");
    }

    #[test]
    fn test_email_config_defaults_to_starttls_when_field_missing() {
        // Backward compat : pre-v1.5.2 stored configs have no
        // `smtp_encryption` key at all. Deserialization must land on
        // `SmtpEncryption::Starttls` so existing operators keep the
        // same transport behaviour after upgrade.
        let json =
            r#"{"smtp_host":"mail.example.com","from_address":"a@b.com","to_address":"c@d.com"}"#;
        let config = validate_email_config(json).expect("pre-v1.5.2 JSON must still parse");
        assert_eq!(config.smtp_encryption, SmtpEncryption::Starttls);
    }

    #[test]
    fn test_email_config_smtp_encryption_none_parses() {
        // v1.5.2 : operators can pick `"none"` for LAN MTA port 25.
        let json = r#"{"smtp_host":"mailhog.internal","smtp_encryption":"none","from_address":"a@b.com","to_address":"c@d.com"}"#;
        let config = validate_email_config(json).expect("smtp_encryption=none must parse");
        assert_eq!(config.smtp_encryption, SmtpEncryption::None);
    }

    #[test]
    fn test_email_config_smtp_encryption_tls_parses() {
        let json = r#"{"smtp_host":"smtp.gmail.com","smtp_encryption":"tls","from_address":"a@b.com","to_address":"c@d.com"}"#;
        let config = validate_email_config(json).expect("smtp_encryption=tls must parse");
        assert_eq!(config.smtp_encryption, SmtpEncryption::Tls);
    }

    #[test]
    fn test_email_config_smtp_encryption_unknown_value_rejected() {
        // A typo like `"ssl"` should not silently fall back to the
        // default - the operator needs a clear error.
        let json = r#"{"smtp_host":"x","smtp_encryption":"ssl","from_address":"a@b.com","to_address":"c@d.com"}"#;
        assert!(validate_email_config(json).is_err());
    }

    #[test]
    fn test_validate_email_config_missing_host() {
        let json = r#"{"smtp_host":"","from_address":"a@b.com","to_address":"c@d.com"}"#;
        assert!(validate_email_config(json).is_err());
    }

    #[test]
    fn test_validate_email_config_invalid_json() {
        assert!(validate_email_config("not json").is_err());
    }

    #[test]
    fn test_validate_webhook_config_valid() {
        let json = r#"{"url":"https://hooks.example.com/alert"}"#;
        let config = validate_webhook_config(json).expect("valid webhook JSON should parse");
        assert_eq!(config.url, "https://hooks.example.com/alert");
        assert!(config.auth_header.is_none());
    }

    #[test]
    fn test_validate_webhook_config_with_auth() {
        let json =
            r#"{"url":"https://hooks.example.com/alert","auth_header":"Bearer secret-token"}"#;
        let config = validate_webhook_config(json).expect("valid webhook JSON should parse");
        assert_eq!(config.auth_header.as_deref(), Some("Bearer secret-token"));
    }

    #[test]
    fn test_validate_webhook_config_empty_url() {
        let json = r#"{"url":""}"#;
        assert!(validate_webhook_config(json).is_err());
    }

    #[test]
    fn test_dispatcher_new() {
        let d = NotifyDispatcher::new();
        assert_eq!(d.channel_count(), 0);
        assert_eq!(d.history_count(), 0);
    }

    #[test]
    fn test_dispatcher_add_channels() {
        let mut d = NotifyDispatcher::new();
        d.add_email_channel(
            "e1".into(),
            EmailConfig {
                smtp_host: "mail.test".into(),
                smtp_port: None,
                smtp_username: None,
                smtp_password: None,
                smtp_encryption: SmtpEncryption::Starttls,
                from_address: "a@b.com".into(),
                to_address: "c@d.com".into(),
            },
            vec!["backend_down".into()],
            true,
        );
        d.add_webhook_channel(
            "w1".into(),
            WebhookConfig {
                url: "https://hook.test".into(),
                auth_header: None,
            },
            vec![],
            true,
        );
        assert_eq!(d.channel_count(), 2);
    }

    #[test]
    fn test_dispatcher_clear_channels() {
        let mut d = NotifyDispatcher::new();
        d.add_webhook_channel(
            "w1".into(),
            WebhookConfig {
                url: "https://hook.test".into(),
                auth_header: None,
            },
            vec![],
            true,
        );
        assert_eq!(d.channel_count(), 1);
        d.clear_channels();
        assert_eq!(d.channel_count(), 0);
    }

    #[tokio::test]
    async fn test_dispatch_stores_in_history() {
        let d = NotifyDispatcher::new();
        let event = AlertEvent::new(AlertType::BackendDown, "test backend down");
        d.dispatch(&event).await;
        assert_eq!(d.history_count(), 1);
        let recent = d.recent_history(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].alert_type, AlertType::BackendDown);
    }

    // ---- Rate limiting ----

    #[test]
    fn test_rate_limit_config_default() {
        let cfg = RateLimitConfig::default();
        assert_eq!(cfg.max_per_window, 10);
        assert_eq!(cfg.window, Duration::from_secs(60));
    }

    const WAF: &str = "waf_alert";

    fn budget() -> usize {
        RateLimitConfig::default().max_per_window
    }

    #[test]
    fn test_is_rate_limited_under_threshold() {
        let d = NotifyDispatcher::new();
        for _ in 1..budget() {
            d.record_send("ch1", WAF);
        }
        assert!(!d.is_rate_limited("ch1", WAF));
    }

    #[test]
    fn test_is_rate_limited_at_threshold() {
        let d = NotifyDispatcher::new();
        for _ in 0..budget() {
            d.record_send("ch1", WAF);
        }
        assert!(d.is_rate_limited("ch1", WAF));
    }

    #[test]
    fn test_rate_limit_per_channel_isolation() {
        let d = NotifyDispatcher::new();
        for _ in 0..budget() {
            d.record_send("ch1", WAF);
        }
        assert!(d.is_rate_limited("ch1", WAF));
        assert!(!d.is_rate_limited("ch2", WAF));
    }

    #[test]
    fn one_alert_type_cannot_spend_another_types_budget() {
        let d = NotifyDispatcher::new();
        for _ in 0..budget() {
            d.record_send("ch1", WAF);
        }
        assert!(d.is_rate_limited("ch1", WAF));
        for critical in [AlertType::LogStoreUnavailable, AlertType::IpBanned] {
            assert!(!d.is_rate_limited("ch1", critical.as_str()), "{critical:?}");
        }
    }

    #[tokio::test]
    async fn a_waf_flood_does_not_suppress_a_log_store_alert_on_the_same_channel() {
        let mut d = NotifyDispatcher::new();
        d.add_webhook_channel(
            "w1".into(),
            WebhookConfig {
                url: "http://192.0.2.1:1/hook".into(),
                auth_header: None,
            },
            vec![],
            true,
        );
        for _ in 0..budget() {
            d.record_send("w1", WAF);
        }
        let flood = d
            .dispatch(&AlertEvent::new(AlertType::WafAlert, "xss"))
            .await;
        assert_eq!(
            flood,
            DispatchOutcome {
                subscribed: 1,
                delivered: 0
            },
            "the WAF budget is spent"
        );
        assert!(!flood.settled());
        assert_eq!(d.suppressed_count(), 1);
        assert!(
            !d.is_rate_limited("w1", AlertType::LogStoreUnavailable.as_str()),
            "the log-store alert still has its own budget"
        );
    }

    #[tokio::test]
    async fn a_dispatch_reports_who_subscribes() {
        let mut d = NotifyDispatcher::new();
        let unsubscribed = d
            .dispatch(&AlertEvent::new(AlertType::BackendDown, "down"))
            .await;
        assert_eq!(unsubscribed, DispatchOutcome::default());
        assert!(unsubscribed.settled());

        d.add_webhook_channel(
            "w1".into(),
            WebhookConfig {
                url: "http://192.0.2.1:1/hook".into(),
                auth_header: None,
            },
            vec!["cert_expiring".into()],
            true,
        );
        let other_type = d
            .dispatch(&AlertEvent::new(AlertType::BackendDown, "down"))
            .await;
        assert_eq!(other_type.subscribed, 0);
    }

    #[test]
    fn test_rate_limit_custom_config() {
        let d = NotifyDispatcher::with_rate_limit(RateLimitConfig {
            max_per_window: 2,
            window: Duration::from_secs(60),
        });
        d.record_send("ch1", WAF);
        assert!(!d.is_rate_limited("ch1", WAF));
        d.record_send("ch1", WAF);
        assert!(d.is_rate_limited("ch1", WAF));
    }

    #[test]
    fn test_suppressed_count_starts_at_zero() {
        let d = NotifyDispatcher::new();
        assert_eq!(d.suppressed_count(), 0);
    }

    #[tokio::test]
    async fn test_dispatch_with_disabled_channel_skips() {
        let mut d = NotifyDispatcher::new();
        d.add_webhook_channel(
            "w1".into(),
            WebhookConfig {
                url: "http://192.0.2.1:1/hook".into(),
                auth_header: None,
            },
            vec![],
            false, // disabled
        );
        let event = AlertEvent::new(AlertType::BackendDown, "test");
        d.dispatch(&event).await;
        // Should be in history (stdout always emits) but webhook not called
        assert_eq!(d.history_count(), 1);
    }

    #[tokio::test]
    async fn test_dispatch_with_unmatched_alert_type_skips() {
        let mut d = NotifyDispatcher::new();
        d.add_webhook_channel(
            "w1".into(),
            WebhookConfig {
                url: "http://192.0.2.1:1/hook".into(),
                auth_header: None,
            },
            vec!["cert_expiring".into()], // only cert_expiring
            true,
        );
        let event = AlertEvent::new(AlertType::BackendDown, "test");
        d.dispatch(&event).await;
        // Webhook should be skipped (wrong alert type), but event still in history
        assert_eq!(d.history_count(), 1);
    }

    #[tokio::test]
    async fn test_dispatch_wildcard_matches_all() {
        let mut d = NotifyDispatcher::new();
        d.add_webhook_channel(
            "w1".into(),
            WebhookConfig {
                url: "http://192.0.2.1:1/hook".into(),
                auth_header: None,
            },
            vec!["*".into()], // wildcard
            true,
        );
        let event = AlertEvent::new(AlertType::ConfigChanged, "test");
        d.dispatch(&event).await;
        // Event in history, webhook attempted (will fail but that's ok)
        assert_eq!(d.history_count(), 1);
    }

    #[tokio::test]
    async fn test_dispatch_email_with_invalid_address_logs_error() {
        let mut d = NotifyDispatcher::new();
        d.add_email_channel(
            "e1".into(),
            EmailConfig {
                smtp_host: "192.0.2.1".into(),
                smtp_port: None,
                smtp_username: None,
                smtp_password: None,
                smtp_encryption: SmtpEncryption::Starttls,
                from_address: "not-valid".into(),
                to_address: "admin@example.com".into(),
            },
            vec![],
            true,
        );
        let event = AlertEvent::new(AlertType::BackendDown, "test");
        d.dispatch(&event).await;
        // Email send fails but doesn't panic, event still in history
        assert_eq!(d.history_count(), 1);
    }

    #[tokio::test]
    async fn test_history_ring_buffer_overflow() {
        let d = NotifyDispatcher::new();
        // Default max_history is 100
        for i in 0..110 {
            let event = AlertEvent::new(AlertType::BackendDown, format!("event {i}"));
            d.dispatch(&event).await;
        }
        assert_eq!(d.history_count(), 100);
        let recent = d.recent_history(1);
        assert!(recent[0].summary.contains("event 109"));
    }

    #[tokio::test]
    async fn test_dispatch_ip_banned_alert() {
        let mut d = NotifyDispatcher::new();
        d.add_webhook_channel(
            "w1".into(),
            WebhookConfig {
                url: "http://192.0.2.1:1/hook".into(),
                auth_header: None,
            },
            vec!["ip_banned".into()],
            true,
        );
        let event = AlertEvent::new(
            AlertType::IpBanned,
            "IP 1.2.3.4 banned for rate limit abuse",
        )
        .with_detail("ip", "1.2.3.4")
        .with_detail("route_id", "route-1")
        .with_detail("duration_s", "3600");
        d.dispatch(&event).await;
        assert_eq!(d.history_count(), 1);
        let recent = d.recent_history(1);
        assert_eq!(recent[0].alert_type, AlertType::IpBanned);
        assert_eq!(
            recent[0]
                .details
                .get("ip")
                .expect("ip detail was set above"),
            "1.2.3.4"
        );
    }

    #[tokio::test]
    async fn test_dispatch_sla_breached_alert() {
        let d = NotifyDispatcher::new();
        let event = AlertEvent::new(AlertType::SlaBreached, "SLA below target on route-1")
            .with_detail("route_id", "route-1")
            .with_detail("current_pct", "98.5")
            .with_detail("target_pct", "99.9");
        d.dispatch(&event).await;
        assert_eq!(d.history_count(), 1);
        let recent = d.recent_history(1);
        assert_eq!(recent[0].alert_type, AlertType::SlaBreached);
    }

    #[test]
    fn test_add_slack_channel() {
        let mut d = NotifyDispatcher::new();
        d.add_slack_channel(
            "s1".into(),
            WebhookConfig {
                url: "https://hooks.slack.com/services/T00/B00/xxx".into(),
                auth_header: None,
            },
            vec!["*".into()],
            true,
        );
        assert_eq!(d.channel_count(), 1);
    }

    #[test]
    fn test_validate_email_config_missing_from_address() {
        let json =
            r#"{"smtp_host":"mail.example.com","from_address":"","to_address":"admin@test.com"}"#;
        let result = validate_email_config(json);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("from_address"));
    }

    #[test]
    fn test_validate_email_config_missing_to_address() {
        let json =
            r#"{"smtp_host":"mail.example.com","from_address":"noreply@test.com","to_address":""}"#;
        let result = validate_email_config(json);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("to_address"));
    }

    #[tokio::test]
    async fn test_recent_history_respects_limit() {
        let d = NotifyDispatcher::new();
        for i in 0..10 {
            let event = AlertEvent::new(AlertType::ConfigChanged, format!("event {i}"));
            d.dispatch(&event).await;
        }
        assert_eq!(d.history_count(), 10);
        let recent = d.recent_history(3);
        assert_eq!(recent.len(), 3);
        // Most recent first
        assert!(recent[0].summary.contains("event 9"));
        assert!(recent[1].summary.contains("event 8"));
        assert!(recent[2].summary.contains("event 7"));
    }

    #[tokio::test]
    async fn test_dispatch_multiple_channels_same_event() {
        let mut d = NotifyDispatcher::new();
        d.add_webhook_channel(
            "w1".into(),
            WebhookConfig {
                url: "http://192.0.2.1:1/hook1".into(),
                auth_header: None,
            },
            vec![],
            true,
        );
        d.add_webhook_channel(
            "w2".into(),
            WebhookConfig {
                url: "http://192.0.2.1:1/hook2".into(),
                auth_header: None,
            },
            vec![],
            true,
        );
        let event = AlertEvent::new(AlertType::BackendDown, "test");
        d.dispatch(&event).await;
        // Both channels attempted, event in history once
        assert_eq!(d.history_count(), 1);
        assert_eq!(d.channel_count(), 2);
    }

    #[test]
    fn test_default_dispatcher() {
        let d = NotifyDispatcher::default();
        assert_eq!(d.channel_count(), 0);
        assert_eq!(d.history_count(), 0);
        assert_eq!(d.suppressed_count(), 0);
    }

    #[test]
    fn test_notify_error_display() {
        let e1 = NotifyError::Email("test error".into());
        assert_eq!(e1.to_string(), "email: test error");
        let e2 = NotifyError::Webhook("timeout".into());
        assert_eq!(e2.to_string(), "webhook: timeout");
        let e3 = NotifyError::Config("missing field".into());
        assert_eq!(e3.to_string(), "config: missing field");
    }
}
