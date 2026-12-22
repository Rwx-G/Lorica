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

//! What the proxy adds each finished request to: memory only, one slot
//! per route.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use dashmap::DashMap;

use super::{Column, Counts, Refusal};
use crate::metrics::UNMATCHED_ROUTE_LABEL;

/// The most minutes a route's slot keeps for a flush that does not come.
/// A flush empties the slot, so past it nothing is flushing at all.
const MINUTES_HELD: usize = 10;

/// One finished request, as `logging` saw it.
#[derive(Debug, Clone, Copy)]
pub struct Observation<'a> {
    /// The matched route, `None` when no route matched.
    pub route_id: Option<&'a str>,
    /// The status written to the client, 0 when none was.
    pub status: u16,
    /// From the request's first byte to its end.
    pub elapsed: Duration,
    /// Whether the proxy answered in the backend's place on purpose,
    /// whatever the reason.
    pub answered_by_proxy: bool,
    /// What refused it, when a security feature did.
    pub refusal: Option<Refusal>,
    /// Response body bytes written to the client.
    pub bytes_sent: u64,
    /// Whether the cache answered, `None` when it was not looked up.
    pub cache_hit: Option<bool>,
    /// Whether the request met the route's SLA, `None` when the passive
    /// SLA leaves it out.
    pub sla_met: Option<bool>,
}

impl Observation<'_> {
    fn counts(&self) -> Counts {
        let mut counts = Counts::default();
        counts.bump(Column::Requests, 1);
        let class = match self.status {
            200..=299 => Some(Column::Status2xx),
            300..=399 => Some(Column::Status3xx),
            400..=499 => Some(Column::Status4xx),
            500..=599 => Some(Column::Status5xx),
            _ => None,
        };
        let code = match self.status {
            500 => Some(Column::Status500),
            502 => Some(Column::Status502),
            503 => Some(Column::Status503),
            504 => Some(Column::Status504),
            _ => None,
        };
        for column in [class, code, self.refusal.map(Refusal::column)]
            .into_iter()
            .flatten()
        {
            counts.bump(column, 1);
        }
        counts.bump(Column::BytesSent, self.bytes_sent);
        if let Some(hit) = self.cache_hit {
            counts.bump(Column::CacheLookups, 1);
            counts.bump(Column::CacheHits, u64::from(hit));
        }
        if let Some(met) = self.sla_met {
            counts.bump(Column::SlaJudged, 1);
            counts.bump(Column::SlaMet, u64::from(met));
        }
        // A tunnel's duration is not a response time, and a refusal in
        // microseconds would make a slow backend look fast.
        let timed = self.route_id.is_some()
            && !self.answered_by_proxy
            && self.status != 0
            && self.status != 101;
        if timed {
            counts.time(u64::try_from(self.elapsed.as_micros()).unwrap_or(u64::MAX));
        }
        counts
    }
}

/// The minutes of one route not taken by a flush yet, by start.
type Slot = BTreeMap<i64, Counts>;

/// The requests this process finished since its last flush.
#[derive(Debug, Default)]
pub struct Recorder {
    routes: DashMap<String, Slot>,
}

impl Recorder {
    /// Count one finished request, now.
    pub fn record(&self, observation: &Observation<'_>) {
        self.record_at(observation, super::store::unix_now());
    }

    /// [`Self::record`] at `now`, in unix seconds.
    pub(crate) fn record_at(&self, observation: &Observation<'_>, now: i64) {
        let minute = now - now.rem_euclid(60);
        let counts = observation.counts();
        let route_id = observation.route_id.unwrap_or(UNMATCHED_ROUTE_LABEL);
        // The slot exists on all but a route's first request since the
        // flush, and `entry` would copy the id every time.
        if let Some(mut slot) = self.routes.get_mut(route_id) {
            Self::add(&mut slot, minute, &counts);
            return;
        }
        let mut slot = self.routes.entry(route_id.to_string()).or_default();
        Self::add(&mut slot, minute, &counts);
    }

    fn add(slot: &mut Slot, minute: i64, counts: &Counts) {
        slot.entry(minute).or_default().add(counts);
        if slot.len() > MINUTES_HELD {
            slot.pop_first();
        }
    }

    /// Take everything recorded, leaving the recorder empty.
    pub(crate) fn take(&self) -> Vec<(i64, String, Counts)> {
        let mut taken = Vec::new();
        self.routes.retain(|route_id, slot| {
            taken.extend(
                std::mem::take(slot)
                    .into_iter()
                    .map(|(minute, counts)| (minute, route_id.clone(), counts)),
            );
            false
        });
        taken
    }
}

static RECORDER: LazyLock<Recorder> = LazyLock::new(Recorder::default);

/// This process's recorder.
pub fn recorder() -> &'static Recorder {
    &RECORDER
}

#[cfg(test)]
mod tests {
    use super::*;

    fn served(status: u16) -> Observation<'static> {
        Observation {
            route_id: Some("r1"),
            status,
            elapsed: Duration::from_millis(20),
            answered_by_proxy: false,
            refusal: None,
            bytes_sent: 100,
            cache_hit: None,
            sla_met: Some(status < 500),
        }
    }

    #[test]
    fn a_status_counts_in_its_class_and_a_known_5xx_in_its_own_column_too() {
        for (status, class, code) in [
            (204, Column::Status2xx, None),
            (301, Column::Status3xx, None),
            (404, Column::Status4xx, None),
            (500, Column::Status5xx, Some(Column::Status500)),
            (502, Column::Status5xx, Some(Column::Status502)),
            (503, Column::Status5xx, Some(Column::Status503)),
            (504, Column::Status5xx, Some(Column::Status504)),
            (599, Column::Status5xx, None),
        ] {
            let counts = served(status).counts();
            assert_eq!(counts.get(Column::Requests), 1, "{status}");
            assert_eq!(counts.get(class), 1, "{status}");
            let codes: u64 = [
                Column::Status500,
                Column::Status502,
                Column::Status503,
                Column::Status504,
            ]
            .iter()
            .map(|column| counts.get(*column))
            .sum();
            assert_eq!(codes, u64::from(code.is_some()), "{status}");
            assert!(
                code.is_none_or(|column| counts.get(column) == 1),
                "{status}"
            );
        }
        let cut = served(0).counts();
        assert_eq!(cut.get(Column::Requests), 1);
        assert_eq!(cut.latency(), None);
    }

    #[test]
    fn only_what_a_backend_or_the_cache_answered_is_timed() {
        assert!(served(200).counts().latency().is_some());
        for left_out in [
            Observation {
                answered_by_proxy: true,
                refusal: Some(Refusal::RateLimit),
                ..served(429)
            },
            Observation {
                route_id: None,
                ..served(404)
            },
            served(101),
        ] {
            assert_eq!(left_out.counts().latency(), None, "{left_out:?}");
        }
    }

    #[test]
    fn each_refusal_has_a_column_of_its_own() {
        let refusals = [
            Refusal::Waf,
            Refusal::RateLimit,
            Refusal::BannedIp,
            Refusal::IpList,
            Refusal::Country,
            Refusal::AiCrawler,
            Refusal::SlowRequest,
        ];
        let mut columns: Vec<usize> = refusals
            .iter()
            .map(|refusal| refusal.column() as usize)
            .collect();
        columns.dedup();
        assert_eq!(columns.len(), refusals.len());
        for refusal in refusals {
            let counts = Observation {
                refusal: Some(refusal),
                ..served(403)
            }
            .counts();
            assert_eq!(counts.get(refusal.column()), 1, "{refusal:?}");
        }
    }

    #[test]
    fn a_flush_takes_every_minute_and_leaves_nothing() {
        let recorder = Recorder::default();
        recorder.record_at(&served(200), 1_000);
        recorder.record_at(&served(200), 1_010);
        recorder.record_at(&served(502), 1_020);
        recorder.record_at(
            &Observation {
                route_id: None,
                ..served(404)
            },
            1_000,
        );
        let mut taken = recorder.take();
        taken.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        let seen: Vec<(i64, &str, u64)> = taken
            .iter()
            .map(|(minute, route, counts)| (*minute, route.as_str(), counts.get(Column::Requests)))
            .collect();
        assert_eq!(
            seen,
            [
                (960, UNMATCHED_ROUTE_LABEL, 1),
                (960, "r1", 2),
                (1_020, "r1", 1)
            ]
        );
        assert!(recorder.take().is_empty());
    }

    #[test]
    fn a_recorder_nothing_flushes_stays_small() {
        let recorder = Recorder::default();
        for minute in 0..100 {
            recorder.record_at(&served(200), minute * 60);
        }
        let taken = recorder.take();
        assert_eq!(taken.len(), MINUTES_HELD);
        assert_eq!(taken.last().map(|row| row.0), Some(99 * 60), "the latest");
    }
}
