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

//! What each notification channel's sends achieved, per channel id.
//!
//! [`crate::NotifyDispatcher::dispatch`] records every send it attempts
//! on the process's [`ledger`], as [`crate::channels::send_recorded`]
//! records a test send: delivered, or failed with the
//! [`FailureClass`] the `lorica_notification_dispatch_total` counter
//! files it under. A send the rate limiter suppressed is not an attempt
//! and is not recorded. Nothing of the message or of the channel's
//! configuration is kept, only times and classes.
//!
//! The ledger lives in memory, in the process that dispatches (the
//! supervisor, or the single process): it starts empty with the process,
//! and [`DeliveryLedger::since`] says when.

use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;

use crate::channels::NotifyError;

/// How far back [`ChannelDeliveryStatus::failures_in_window`] counts.
pub const FAILURE_WINDOW: chrono::TimeDelta = chrono::TimeDelta::hours(24);

/// The granularity of the failure window: failures are counted per
/// minute, so the window is exact to a minute and a channel holds at
/// most one entry per minute of it, however many sends fail.
const BUCKET_SECONDS: i64 = 60;

/// Why a send did not deliver, as the `outcome` label of
/// `lorica_notification_dispatch_total` spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    /// The endpoint answered a 4xx.
    Http4xx,
    /// The endpoint answered a 5xx.
    Http5xx,
    /// The send ran out of time.
    Timeout,
    /// Anything else: no connection, a TLS or SMTP failure, an answer
    /// with no 4xx or 5xx status (a redirect, which is not followed).
    ConnectFailed,
}

impl FailureClass {
    /// The label word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http4xx => "http_4xx",
            Self::Http5xx => "http_5xx",
            Self::Timeout => "timeout",
            Self::ConnectFailed => "connect_failed",
        }
    }
}

/// A send that did not deliver: its class and the error it carried.
#[derive(Debug)]
pub struct Undelivered {
    /// What the failure is filed under.
    pub class: FailureClass,
    /// The error, for the log line.
    pub error: NotifyError,
}

impl Undelivered {
    /// The failure of a send on `channel` (the metric's channel label),
    /// counted on `lorica_notification_dispatch_total` as it is built,
    /// so each failed send is counted exactly once.
    pub(crate) fn counted(channel: &str, class: FailureClass, error: NotifyError) -> Self {
        crate::metrics::record_notification_dispatch(channel, class.as_str());
        Self { class, error }
    }
}

/// What one channel's sends achieved, as of a given time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChannelDeliveryStatus {
    /// The last send that delivered.
    pub last_success_at: Option<DateTime<Utc>>,
    /// The last send that failed.
    pub last_failure_at: Option<DateTime<Utc>>,
    /// What the last failure is filed under.
    pub last_failure_class: Option<FailureClass>,
    /// Failed sends within [`FAILURE_WINDOW`].
    pub failures_in_window: u64,
}

#[derive(Debug, Default)]
struct ChannelRecord {
    last_success_at: Option<DateTime<Utc>>,
    last_failure: Option<(DateTime<Utc>, FailureClass)>,
    /// `(minute since the epoch, failures in it)`, oldest first.
    failures_per_minute: VecDeque<(i64, u64)>,
}

impl ChannelRecord {
    fn prune(&mut self, now: DateTime<Utc>) {
        let oldest_kept = minute_of(now - FAILURE_WINDOW);
        while self
            .failures_per_minute
            .front()
            .is_some_and(|(minute, _)| *minute <= oldest_kept)
        {
            self.failures_per_minute.pop_front();
        }
    }
}

fn minute_of(at: DateTime<Utc>) -> i64 {
    at.timestamp().div_euclid(BUCKET_SECONDS)
}

/// The delivery results of every channel this process dispatched to.
#[derive(Debug)]
pub struct DeliveryLedger {
    since: DateTime<Utc>,
    channels: Mutex<HashMap<String, ChannelRecord>>,
}

impl DeliveryLedger {
    /// An empty ledger, recording from now.
    pub fn new() -> Self {
        Self {
            since: Utc::now(),
            channels: Mutex::new(HashMap::new()),
        }
    }

    /// When this ledger started recording: nothing before it is known.
    pub fn since(&self) -> DateTime<Utc> {
        self.since
    }

    /// Record a send to `channel_id` made at `at`: `Ok` delivered, `Err`
    /// failed with that class.
    pub fn record(&self, channel_id: &str, result: Result<(), FailureClass>, at: DateTime<Utc>) {
        let mut channels = self.channels.lock();
        let record = channels.entry(channel_id.to_string()).or_default();
        match result {
            Ok(()) => record.last_success_at = Some(at),
            Err(class) => {
                record.last_failure = Some((at, class));
                let minute = minute_of(at);
                match record.failures_per_minute.back_mut() {
                    Some((last, count)) if *last == minute => *count += 1,
                    _ => record.failures_per_minute.push_back((minute, 1)),
                }
                record.prune(at);
            }
        }
    }

    /// Forget what `channel_id`'s sends achieved: its configuration
    /// changed or it is gone, and a failure of the endpoint it had says
    /// nothing of the one it has.
    pub fn forget(&self, channel_id: &str) {
        self.channels.lock().remove(channel_id);
    }

    /// What `channel_id`'s sends achieved as of `now`; the default
    /// (nothing known) for a channel never sent to.
    pub fn status(&self, channel_id: &str, now: DateTime<Utc>) -> ChannelDeliveryStatus {
        let mut channels = self.channels.lock();
        let Some(record) = channels.get_mut(channel_id) else {
            return ChannelDeliveryStatus::default();
        };
        record.prune(now);
        ChannelDeliveryStatus {
            last_success_at: record.last_success_at,
            last_failure_at: record.last_failure.map(|(at, _)| at),
            last_failure_class: record.last_failure.map(|(_, class)| class),
            failures_in_window: record.failures_per_minute.iter().map(|(_, n)| n).sum(),
        }
    }
}

impl Default for DeliveryLedger {
    fn default() -> Self {
        Self::new()
    }
}

static LEDGER: LazyLock<DeliveryLedger> = LazyLock::new(DeliveryLedger::new);

/// The process's ledger, the one [`crate::NotifyDispatcher::dispatch`]
/// records on.
pub fn ledger() -> &'static DeliveryLedger {
    &LEDGER
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(minutes: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).expect("test setup: timestamp")
            + chrono::TimeDelta::minutes(minutes)
    }

    #[test]
    fn a_channel_never_sent_to_reads_as_nothing_known() {
        let ledger = DeliveryLedger::new();
        assert_eq!(
            ledger.status("never", at(0)),
            ChannelDeliveryStatus::default()
        );
    }

    #[test]
    fn the_last_success_and_the_last_failure_are_kept_apart() {
        let ledger = DeliveryLedger::new();
        ledger.record("c", Ok(()), at(0));
        ledger.record("c", Err(FailureClass::Http5xx), at(1));
        ledger.record("c", Err(FailureClass::Timeout), at(2));
        ledger.record("c", Ok(()), at(3));
        assert_eq!(
            ledger.status("c", at(3)),
            ChannelDeliveryStatus {
                last_success_at: Some(at(3)),
                last_failure_at: Some(at(2)),
                last_failure_class: Some(FailureClass::Timeout),
                failures_in_window: 2,
            }
        );
        assert_eq!(
            ledger.status("other", at(3)),
            ChannelDeliveryStatus::default()
        );
    }

    #[test]
    fn failures_leave_the_window_after_it_but_the_last_failure_stays() {
        let ledger = DeliveryLedger::new();
        ledger.record("c", Err(FailureClass::ConnectFailed), at(0));
        ledger.record("c", Err(FailureClass::ConnectFailed), at(0));
        ledger.record("c", Err(FailureClass::Http4xx), at(30));
        let window = FAILURE_WINDOW.num_minutes();

        assert_eq!(ledger.status("c", at(window - 1)).failures_in_window, 3);
        assert_eq!(ledger.status("c", at(window)).failures_in_window, 1);
        let later = ledger.status("c", at(window + 30));
        assert_eq!(later.failures_in_window, 0);
        assert_eq!(later.last_failure_at, Some(at(30)));
        assert_eq!(later.last_failure_class, Some(FailureClass::Http4xx));
    }

    #[test]
    fn a_forgotten_channel_reads_as_nothing_known() {
        let ledger = DeliveryLedger::new();
        ledger.record("c", Err(FailureClass::Timeout), at(0));
        ledger.record("other", Ok(()), at(0));
        ledger.forget("c");
        assert_eq!(ledger.status("c", at(1)), ChannelDeliveryStatus::default());
        assert_eq!(ledger.status("other", at(1)).last_success_at, Some(at(0)));
    }

    #[test]
    fn a_failure_storm_holds_one_entry_per_minute() {
        let ledger = DeliveryLedger::new();
        for second in 0..600 {
            ledger.record(
                "c",
                Err(FailureClass::Timeout),
                at(0) + chrono::TimeDelta::seconds(second),
            );
        }
        let held = ledger.channels.lock()["c"].failures_per_minute.len();
        assert_eq!(held, 10);
        assert_eq!(ledger.status("c", at(10)).failures_in_window, 600);
    }
}
