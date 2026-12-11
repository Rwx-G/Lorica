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
//! - of that half, every slot but one goes to events as they are raised
//!   ([`at_once_per_window`]); the last is the digest's;
//! - past them, events are held, and one digest leaves once the window
//!   that held them has passed: it counts them, repeats the summaries of
//!   the [`DIGEST_NAMED`] most urgent and lists the certificate ids of
//!   up to [`DIGEST_CERT_IDS_MAX`] of them, most urgent first. A digest
//!   holding one event is that event, unchanged.
//!
//! Urgency is the certificate's expiry ([`NOT_AFTER_DETAIL`]): an
//! expired certificate first, then the one that expires soonest, for a
//! reminder and a failed renewal alike, whichever source renews it. What
//! an unnoticed alert costs is the time left before the certificate in
//! service lapses, so arrival order would be the wrong rank: a critical
//! certificate sorting after a run of others, or a set of fresh failing
//! certificates an automation token created, kept the named slots. The
//! sweeps raise their events soonest expiry first too, so the events
//! that leave at once are the most urgent of each sweep.
//!
//! So these types never spend a channel's budget, and nothing a sweep
//! raises is lost: what is not alerted on its own is counted in a digest.
//! When the process stops, what is held leaves at once ([`AlertDigester::close`]).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::channels::RateLimitConfig;
use crate::coalesce::EVENTS_DETAIL;
use crate::events::{AlertEvent, AlertType};

/// The alert types a sweep raises once per certificate, and so in a
/// burst.
pub const DIGESTED_TYPES: [AlertType; 2] = [AlertType::CertExpiring, AlertType::CertIssuanceFailed];

/// How many held events a digest repeats the summary of.
pub const DIGEST_NAMED: usize = 5;

/// The detail a digest carries the certificate ids of its held events
/// in, comma separated, most urgent first.
pub const DIGEST_CERT_IDS_DETAIL: &str = "cert_ids";

/// How many certificate ids [`DIGEST_CERT_IDS_DETAIL`] lists at most: a
/// few kilobytes of ids, which a mail body or a webhook payload carries
/// without trouble, and far more than an operator reads in one alert.
/// The digest's event count says how many it stands for.
pub const DIGEST_CERT_IDS_MAX: usize = 100;

/// The detail a certificate alert carries the certificate's `not_after`
/// in, RFC 3339: what a held event's urgency is read from. An event
/// without it ranks after every event with it, in arrival order.
pub const NOT_AFTER_DETAIL: &str = "not_after";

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
/// `rate`, a digest included: a burst of up to that many reaches the
/// channel whole, each event on its own, the last one a window later.
pub fn share_per_window(rate: &RateLimitConfig) -> usize {
    (rate.max_per_window / 2).max(1)
}

/// How many events of one type in [`DIGESTED_TYPES`] leave as they are
/// raised within one window of `rate`: the share but the slot kept for
/// the digest ([`share_per_window`]).
pub fn at_once_per_window(rate: &RateLimitConfig) -> usize {
    share_per_window(rate) - 1
}

/// The number of events `event` stands for: the count a digest carries,
/// one for any other event.
pub fn events_in(event: &AlertEvent) -> u64 {
    event
        .details
        .get(EVENTS_DETAIL)
        .and_then(|count| count.parse().ok())
        .unwrap_or(1)
}

/// The rank of a held event, the lowest first: its certificate's
/// `not_after` as a Unix time (`i64::MAX` without one), then its arrival.
type Urgency = (i64, u64);

fn urgency(event: &AlertEvent, arrival: u64) -> Urgency {
    let not_after = event
        .details
        .get(NOT_AFTER_DETAIL)
        .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
        .map_or(i64::MAX, |at| at.timestamp());
    (not_after, arrival)
}

#[derive(Debug)]
struct Held {
    since: Instant,
    events: u64,
    arrivals: u64,
    /// The most urgent held events, most urgent first, at most
    /// [`DIGEST_CERT_IDS_MAX`].
    ranked: Vec<(Urgency, AlertEvent)>,
}

impl Held {
    fn new(since: Instant) -> Held {
        Held {
            since,
            events: 0,
            arrivals: 0,
            ranked: Vec::new(),
        }
    }

    fn hold(&mut self, event: AlertEvent) {
        self.events += 1;
        let rank = urgency(&event, self.arrivals);
        self.arrivals += 1;
        let at = self.ranked.partition_point(|(held, _)| *held < rank);
        if at < DIGEST_CERT_IDS_MAX {
            self.ranked.insert(at, (rank, event));
            self.ranked.truncate(DIGEST_CERT_IDS_MAX);
        }
    }
}

#[derive(Debug, Default)]
struct TypeState {
    /// When each event of the current window left, oldest first.
    left_at: std::collections::VecDeque<Instant>,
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
    closed: bool,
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
            closed: false,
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
        if self.closed || !DIGESTED_TYPES.contains(&event.alert_type) {
            return Some(event);
        }
        let pacing = self.pacing.clone();
        let state = self.types.entry(event.alert_type.as_str()).or_default();
        state.prune(now, pacing.window);
        if state.held.is_none() && state.left_at.len() + 1 < pacing.per_window {
            state.left_at.push_back(now);
            return Some(event);
        }
        state.held.get_or_insert_with(|| Held::new(now)).hold(event);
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

    /// The digest of everything held, its window passed or not, and from
    /// now on every event passes through: the process is stopping, and
    /// an event held past its exit would be lost without a trace. One
    /// digest per type stays within the budget, since the scheme leaves
    /// half of it unspent; an event raised afterwards meets the
    /// dispatcher's limiter, which counts what it refuses.
    pub(crate) fn close(&mut self) -> Vec<AlertEvent> {
        self.closed = true;
        let window = self.pacing.window;
        self.types
            .values_mut()
            .filter_map(|state| state.held.take())
            .map(|held| digest_of(held, window))
            .collect()
    }
}

/// The one event that stands for `held`.
fn digest_of(mut held: Held, window: Duration) -> AlertEvent {
    if held.events == 1 {
        return held.ranked.remove(0).1;
    }
    let alert_type = held.ranked[0].1.alert_type.clone();
    let summaries: Vec<&str> = held
        .ranked
        .iter()
        .take(DIGEST_NAMED)
        .map(|(_, event)| event.summary.as_str())
        .collect();
    let cert_ids: Vec<&str> = held
        .ranked
        .iter()
        .filter_map(|(_, event)| event.details.get("cert_id").map(String::as_str))
        .collect();
    let mut digest = AlertEvent::new(
        alert_type.clone(),
        format!(
            "{}: {} more alerts within {} s, held to stay within each channel's rate limit. \
             The {} most urgent, soonest certificate expiry first: {}",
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

    /// A reminder for certificate `c<n>`, which expires `days` from now.
    fn expiring_in(n: usize, days: i64) -> AlertEvent {
        let not_after = chrono::Utc::now() + chrono::Duration::days(days);
        AlertEvent::new(
            AlertType::CertExpiring,
            format!("Certificate for c{n}.example.com expires in {days} days"),
        )
        .with_detail("cert_id", format!("c{n}"))
        .with_detail(NOT_AFTER_DETAIL, not_after.to_rfc3339())
    }

    fn expiring(n: usize) -> AlertEvent {
        expiring_in(n, 3)
    }

    fn failed(n: usize, source: &str, days: i64) -> AlertEvent {
        let not_after = chrono::Utc::now() + chrono::Duration::days(days);
        AlertEvent::new(
            AlertType::CertIssuanceFailed,
            format!("{source} renewal of c{n}.example.com failed"),
        )
        .with_detail("cert_id", format!("c{n}"))
        .with_detail(NOT_AFTER_DETAIL, not_after.to_rfc3339())
    }

    fn cert_ids(digest: &AlertEvent) -> Vec<&str> {
        digest
            .details
            .get(DIGEST_CERT_IDS_DETAIL)
            .map(|ids| ids.split(',').collect())
            .unwrap_or_default()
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

    /// Exactly [`at_once_per_window`] events leave as they are raised,
    /// the next is held, and with the default limit that is four, the
    /// fifth slot of the half budget being the digest's.
    #[test]
    fn a_burst_within_the_share_leaves_at_once_but_for_the_digest_slot() {
        let rate = rate();
        assert_eq!(at_once_per_window(&rate), 4, "with the default limit");
        let mut digester = AlertDigester::new(&rate);
        let start = Instant::now();
        for n in 0..at_once_per_window(&rate) {
            assert!(digester.admit(expiring(n), start).is_some(), "{n}");
        }
        assert!(digester.flush(start + rate.window).is_empty());
        assert!(
            digester
                .admit(expiring(at_once_per_window(&rate)), start)
                .is_none(),
            "the next one is held"
        );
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
        assert_eq!(left, at_once_per_window(&rate));
        assert!(digester.flush(start + rate.window / 2).is_empty());

        let digests = digester.flush(start + rate.window);
        assert_eq!(digests.len(), 1);
        let digest = &digests[0];
        assert_eq!(digest.alert_type, AlertType::CertExpiring);
        assert_eq!(
            events_in(digest),
            (burst - left) as u64,
            "every held event is counted"
        );
        assert_eq!(
            cert_ids(digest).len(),
            DIGEST_CERT_IDS_MAX,
            "the ids up to the cap"
        );
        assert!(digester.flush(start + rate.window * 2).is_empty());
    }

    /// The certificate that expires soonest is named and listed first
    /// whatever its place in the burst, the expired one before any.
    #[test]
    fn the_digest_names_the_soonest_expiry_whatever_the_arrival_order() {
        let rate = rate();
        let mut digester = AlertDigester::new(&rate);
        let start = Instant::now();
        let burst = DIGEST_CERT_IDS_MAX * 3;
        for n in 0..burst {
            digester.admit(expiring_in(n, 20), start);
        }
        digester.admit(expiring_in(burst, 1), start);
        digester.admit(expiring_in(burst + 1, -2), start);
        for n in burst + 2..burst + 20 {
            digester.admit(expiring_in(n, 20), start);
        }

        let digests = digester.flush(start + rate.window);
        let digest = &digests[0];
        let ids = cert_ids(digest);
        assert_eq!(ids[..2], [format!("c{}", burst + 1), format!("c{burst}")]);
        assert!(digest
            .summary
            .contains(&format!("c{}.example.com", burst + 1)));
        assert!(digest.summary.contains(&format!("c{burst}.example.com")));
    }

    /// An AD CS failure raised after a run of ACME ones is named when its
    /// certificate expires first, and the ACME arrivals cannot keep it
    /// out of the list.
    #[test]
    fn a_late_ad_cs_failure_is_named_by_its_expiry() {
        let rate = rate();
        let mut digester = AlertDigester::new(&rate);
        let start = Instant::now();
        for n in 0..DIGEST_CERT_IDS_MAX * 2 {
            digester.admit(failed(n, "ACME", 25), start);
        }
        digester.admit(failed(9_999, "AD CS", 4), start);
        let digests = digester.flush(start + rate.window);
        assert_eq!(cert_ids(&digests[0])[0], "c9999");
        assert!(digests[0]
            .summary
            .contains("AD CS renewal of c9999.example.com failed"));
    }

    #[test]
    fn an_event_without_an_expiry_ranks_after_those_with_one() {
        let rate = rate();
        let mut digester = AlertDigester::new(&rate);
        let start = Instant::now();
        for n in 0..at_once_per_window(&rate) {
            digester.admit(expiring(n), start);
        }
        let undated =
            AlertEvent::new(AlertType::CertExpiring, "undated").with_detail("cert_id", "undated");
        digester.admit(undated, start);
        digester.admit(expiring_in(100, 30), start);
        let digests = digester.flush(start + rate.window);
        assert_eq!(cert_ids(&digests[0]), ["c100", "undated"]);
    }

    #[test]
    fn a_digest_of_one_event_is_that_event() {
        let rate = rate();
        let mut digester = AlertDigester::new(&rate);
        let start = Instant::now();
        let share = at_once_per_window(&rate);
        let last = expiring(share);
        for n in 0..share {
            digester.admit(expiring(n), start);
        }
        digester.admit(last.clone(), start);
        let digests = digester.flush(start + rate.window);
        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].summary, last.summary);
        assert_eq!(digests[0].details, last.details);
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
        for n in 0..at_once_per_window(&rate) * 3 {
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
        assert_eq!(at_once_per_window(&tight), 0);
        let start = Instant::now();
        assert!(
            digester.admit(expiring(0), start).is_none(),
            "a share of one is the digest's"
        );
        let digests = digester.flush(start + tight.window);
        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].summary, expiring(0).summary);
    }

    /// Closing hands over what is held before its window has passed, one
    /// digest per type, and lets every later event through.
    #[test]
    fn closing_releases_what_is_held_and_holds_nothing_after() {
        let rate = rate();
        let mut digester = AlertDigester::new(&rate);
        let start = Instant::now();
        let burst = 50;
        for n in 0..burst {
            digester.admit(expiring(n), start);
            digester.admit(failed(n, "ACME", 10), start);
        }
        let mut released = digester.close();
        released.sort_by_key(|digest| digest.alert_type.as_str());
        let held = (burst - at_once_per_window(&rate)) as u64;
        assert_eq!(released.len(), 2);
        assert!(released.iter().all(|digest| events_in(digest) == held));
        assert!(digester.admit(expiring(burst), start).is_some());
        assert!(digester.flush(start + rate.window).is_empty());
    }
}
