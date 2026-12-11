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

//! Digests of the certificate alerts a sweep raises in a burst.
//!
//! A sweep raises one event per certificate: the expiry check one
//! `cert_expiring` per certificate inside the warning window, a renewal
//! tick one `cert_issuance_failed` per certificate that failed to renew,
//! ACME and AD CS alike. The dispatcher refuses an event of a type a
//! channel already sent its budget of inside its window, so a burst past
//! that budget was dropped without a trace, an AD CS failure queued
//! behind a run of ACME ones with it. Pacing the sweep to the budget
//! instead made a large sweep last hours, its reminders built at its
//! start and their day counts stale by the time they left.
//!
//! The scheme, per type in [`DIGESTED_TYPES`], on the window and budget
//! of the dispatcher's own rate limit ([`crate::RateLimitConfig`]):
//!
//! - at most half the budget leaves per window, the other half kept for
//!   the time an event spends between being raised and being sent;
//! - of that half, every slot but one goes to events as they are raised;
//! - past them, events are held, and one digest leaves once the window
//!   that held them has passed: it counts them and repeats the first
//!   [`DIGEST_NAMED`] summaries. A digest holding one event is that
//!   event, unchanged.
//!
//! So these types never spend a channel's budget, and nothing a sweep
//! raises is lost: what is not alerted on its own is counted in a digest.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::channels::RateLimitConfig;
use crate::coalesce::EVENTS_DETAIL;
use crate::events::{AlertEvent, AlertType};

/// The alert types a sweep raises once per certificate, and so in a
/// burst.
pub const DIGESTED_TYPES: [AlertType; 2] = [AlertType::CertExpiring, AlertType::CertIssuanceFailed];

/// How many held events a digest repeats the summary of.
pub const DIGEST_NAMED: usize = 5;

/// The detail a digest carries the certificate ids of its named events
/// in, comma separated.
pub const DIGEST_CERT_IDS_DETAIL: &str = "cert_ids";

/// What leaves per window, derived from a dispatcher's rate limit.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pacing {
    window: Duration,
    /// Events of one type that leave per window, the digest included.
    per_window: usize,
}

impl Pacing {
    fn of(rate: &RateLimitConfig) -> Pacing {
        Pacing {
            window: rate.window,
            per_window: share_per_window(rate),
        }
    }
}

/// How many events of one type in [`DIGESTED_TYPES`] leave per window of
/// `rate`, a digest included: a burst of up to that many arrives whole,
/// each event on its own.
pub fn share_per_window(rate: &RateLimitConfig) -> usize {
    (rate.max_per_window / 2).max(1)
}

#[derive(Debug)]
struct Held {
    since: Instant,
    events: u64,
    named: Vec<AlertEvent>,
}

#[derive(Debug, Default)]
struct TypeState {
    /// When each event of the current window left, oldest first.
    left_at: VecDeque<Instant>,
    held: Option<Held>,
}

impl TypeState {
    fn prune(&mut self, now: Instant, window: Duration) {
        while self
            .left_at
            .front()
            .is_some_and(|at| now.duration_since(*at) >= window)
        {
            self.left_at.pop_front();
        }
    }
}

/// Holds the events of [`DIGESTED_TYPES`] past their share of the
/// dispatcher's budget, per the scheme in the module documentation.
/// Every other alert type passes through untouched.
#[derive(Debug)]
pub(crate) struct AlertDigester {
    rate: RateLimitConfig,
    pacing: Pacing,
    types: HashMap<&'static str, TypeState>,
}

impl Default for AlertDigester {
    fn default() -> Self {
        Self::new(&RateLimitConfig::default())
    }
}

impl AlertDigester {
    pub(crate) fn new(rate: &RateLimitConfig) -> Self {
        Self {
            rate: rate.clone(),
            pacing: Pacing::of(rate),
            types: HashMap::new(),
        }
    }

    /// Pace by `rate` from now on.
    pub(crate) fn follow(&mut self, rate: &RateLimitConfig) {
        self.rate = rate.clone();
        self.pacing = Pacing::of(rate);
    }

    /// The rate limit this digester paces by.
    pub(crate) fn rate_limit(&self) -> &RateLimitConfig {
        &self.rate
    }

    /// The event to broadcast now for `event`, or `None` when it is held
    /// for a later digest.
    pub(crate) fn admit(&mut self, event: AlertEvent, now: Instant) -> Option<AlertEvent> {
        if !DIGESTED_TYPES.contains(&event.alert_type) {
            return Some(event);
        }
        let pacing = self.pacing.clone();
        let state = self.types.entry(event.alert_type.as_str()).or_default();
        state.prune(now, pacing.window);
        if state.held.is_none() && state.left_at.len() + 1 < pacing.per_window {
            state.left_at.push_back(now);
            return Some(event);
        }
        let held = state.held.get_or_insert_with(|| Held {
            since: now,
            events: 0,
            named: Vec::new(),
        });
        held.events += 1;
        if held.named.len() < DIGEST_NAMED {
            held.named.push(event);
        }
        None
    }

    /// The digests owed at `now`: one per type whose events have been
    /// held for a whole window.
    pub(crate) fn flush(&mut self, now: Instant) -> Vec<AlertEvent> {
        let pacing = self.pacing.clone();
        let mut digests = Vec::new();
        for state in self.types.values_mut() {
            let due = state
                .held
                .as_ref()
                .is_some_and(|held| now.duration_since(held.since) >= pacing.window);
            if !due {
                continue;
            }
            state.prune(now, pacing.window);
            if state.left_at.len() >= pacing.per_window {
                continue;
            }
            if let Some(held) = state.held.take() {
                state.left_at.push_back(now);
                digests.push(digest_of(held, pacing.window));
            }
        }
        digests
    }
}

/// The one event that stands for `held`.
fn digest_of(mut held: Held, window: Duration) -> AlertEvent {
    if held.events == 1 {
        return held.named.remove(0);
    }
    let alert_type = held.named[0].alert_type.clone();
    let summaries: Vec<&str> = held.named.iter().map(|e| e.summary.as_str()).collect();
    let cert_ids: Vec<&str> = held
        .named
        .iter()
        .filter_map(|e| e.details.get("cert_id").map(String::as_str))
        .collect();
    let mut digest = AlertEvent::new(
        alert_type.clone(),
        format!(
            "{}: {} more alerts within {} s, held to stay within each channel's rate limit. \
             The first {}: {}",
            alert_type.label(),
            held.events,
            window.as_secs(),
            summaries.len(),
            summaries.join(" | ")
        ),
    )
    .with_detail(EVENTS_DETAIL, held.events.to_string())
    .with_detail("coalesce_window_s", window.as_secs().to_string());
    if !cert_ids.is_empty() {
        digest = digest.with_detail(DIGEST_CERT_IDS_DETAIL, cert_ids.join(","));
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rate() -> RateLimitConfig {
        RateLimitConfig::default()
    }

    fn expiring(n: usize) -> AlertEvent {
        AlertEvent::new(
            AlertType::CertExpiring,
            format!("Certificate for c{n}.example.com expires in 3 days"),
        )
        .with_detail("cert_id", format!("c{n}"))
    }

    /// The events of one type that leave at once, before any is held.
    fn at_once(rate: &RateLimitConfig) -> usize {
        Pacing::of(rate).per_window - 1
    }

    #[test]
    fn other_alert_types_pass_untouched() {
        let mut digester = AlertDigester::new(&rate());
        let start = Instant::now();
        for _ in 0..100 {
            let event = AlertEvent::new(AlertType::BackendDown, "down");
            assert!(digester.admit(event, start).is_some());
        }
        assert!(digester.flush(start + rate().window).is_empty());
    }

    #[test]
    fn a_burst_within_the_share_leaves_whole() {
        let mut digester = AlertDigester::new(&rate());
        let start = Instant::now();
        for n in 0..at_once(&rate()) {
            assert!(digester.admit(expiring(n), start).is_some(), "{n}");
        }
        assert!(digester.flush(start + rate().window).is_empty());
    }

    #[test]
    fn a_burst_past_the_share_is_counted_in_one_digest_per_window() {
        let rate = rate();
        let mut digester = AlertDigester::new(&rate);
        let start = Instant::now();
        let burst = 3_600;
        let left: usize = (0..burst)
            .map(|n| usize::from(digester.admit(expiring(n), start).is_some()))
            .sum();
        assert_eq!(left, at_once(&rate));
        assert!(digester.flush(start + rate.window / 2).is_empty());

        let digests = digester.flush(start + rate.window);
        assert_eq!(digests.len(), 1);
        let digest = &digests[0];
        assert_eq!(digest.alert_type, AlertType::CertExpiring);
        assert_eq!(
            digest.details.get(EVENTS_DETAIL).map(String::as_str),
            Some((burst - left).to_string().as_str()),
            "every held event is counted"
        );
        let named: Vec<String> = (left..left + DIGEST_NAMED)
            .map(|n| format!("c{n}"))
            .collect();
        assert_eq!(
            digest.details.get(DIGEST_CERT_IDS_DETAIL),
            Some(&named.join(","))
        );
        assert!(
            digest.summary.contains(&format!("c{left}.example.com")),
            "{}",
            digest.summary
        );
        assert!(digester.flush(start + rate.window * 2).is_empty());
    }

    #[test]
    fn a_digest_of_one_event_is_that_event() {
        let rate = rate();
        let mut digester = AlertDigester::new(&rate);
        let start = Instant::now();
        let share = at_once(&rate);
        for n in 0..=share {
            digester.admit(expiring(n), start);
        }
        let digests = digester.flush(start + rate.window);
        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].summary, expiring(share).summary);
        assert_eq!(digests[0].details, expiring(share).details);
    }

    /// Whatever the timing of the events, no window holds more of one
    /// type than the share, the digest included, so the dispatcher never
    /// refuses one of them.
    #[test]
    fn no_window_ever_carries_more_than_the_share() {
        let rate = rate();
        let pacing = Pacing::of(&rate);
        let mut digester = AlertDigester::new(&rate);
        let start = Instant::now();
        let step = Duration::from_secs(3);
        let mut left: Vec<Instant> = Vec::new();
        for tick in 0..200u32 {
            let now = start + step * tick;
            for n in 0..(tick % 4) as usize {
                if digester.admit(expiring(n), now).is_some() {
                    left.push(now);
                }
            }
            for _ in digester.flush(now) {
                left.push(now);
            }
        }
        for at in &left {
            let in_window = left
                .iter()
                .filter(|other| **other >= *at && other.duration_since(*at) < pacing.window)
                .count();
            assert!(in_window <= pacing.per_window, "{in_window} in one window");
        }
        assert!(pacing.per_window <= rate.max_per_window);
    }

    #[test]
    fn the_two_types_are_held_apart() {
        let rate = rate();
        let mut digester = AlertDigester::new(&rate);
        let start = Instant::now();
        for n in 0..at_once(&rate) * 3 {
            digester.admit(expiring(n), start);
        }
        let failed = AlertEvent::new(AlertType::CertIssuanceFailed, "AD CS issuance failed");
        assert!(
            digester.admit(failed, start).is_some(),
            "a run of reminders does not hold back a failure"
        );
    }

    #[test]
    fn the_share_follows_the_rate_limit() {
        let mut digester = AlertDigester::new(&rate());
        let tight = RateLimitConfig {
            max_per_window: 2,
            window: Duration::from_secs(10),
        };
        digester.follow(&tight);
        assert_eq!(digester.rate_limit(), &tight);
        let start = Instant::now();
        assert!(
            digester.admit(expiring(0), start).is_none(),
            "a share of one is the digest's"
        );
        let digests = digester.flush(start + tight.window);
        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].summary, expiring(0).summary);
    }
}
