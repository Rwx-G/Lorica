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

//! The traffic history the Overview charts read: counts per route, per
//! node and per minute, kept for weeks in `traffic-history.db`.
//!
//! `docs/architecture/traffic-history.md` is the design. In short: the
//! proxy's `logging` hook adds to memory ([`Recorder`]), a thread writes
//! it down every [`FLUSH_INTERVAL`] ([`TrafficHistory`]), followers ship
//! their rows to the control plane, and [`get_traffic_history`] adds
//! rows up. Everything stored is a count, so any two rows can be added.

mod api;
mod recorder;
mod runtime;
mod store;

pub use api::get_traffic_history;
pub use recorder::{recorder, Observation, Recorder};
pub use runtime::{TrafficHistory, TrafficHistoryHandle, FLUSH_INTERVAL};
pub use store::{NodeFilter, StoredRow, TrafficHistoryStore, LOCAL_NODE};

use crate::metrics::HTTP_REQUEST_DURATION_BUCKETS_S;

/// The feature that refused a request, in the breakdown of what security
/// blocked. A refusal outside this set (forward auth, mTLS, a
/// configured status, a connection limit) is access control or capacity
/// and is not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A WAF rule in blocking mode.
    Waf,
    /// The route's rate limit, or too many Basic auth attempts.
    RateLimit,
    /// An address under an active ban.
    BannedIp,
    /// The IP blocklist, or the route's allow and deny lists.
    IpList,
    /// The route's GeoIP rule.
    Country,
    /// The route's AI crawler policy.
    AiCrawler,
    /// A request sent too slowly (slowloris detection).
    SlowRequest,
}

impl Refusal {
    fn column(self) -> Column {
        match self {
            Self::Waf => Column::BlockedWaf,
            Self::RateLimit => Column::BlockedRateLimit,
            Self::BannedIp => Column::BlockedBannedIp,
            Self::IpList => Column::BlockedIpList,
            Self::Country => Column::BlockedCountry,
            Self::AiCrawler => Column::BlockedAiCrawler,
            Self::SlowRequest => Column::BlockedSlowRequest,
        }
    }
}

macro_rules! columns {
    ($($(#[$doc:meta])* $variant:ident => $name:literal,)+) => {
        /// The counts of a row, in the order the wire carries them and
        /// the table declares them. **Append only**: a node of another
        /// version reads the list by position.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[repr(usize)]
        pub enum Column { $($(#[$doc])* $variant,)+ }

        /// The SQL name of each [`Column`], in its order.
        pub(crate) const COLUMN_NAMES: &[&str] = &[$($name,)+];
    };
}

columns! {
    /// Every finished request.
    Requests => "requests",
    /// Answered 200 to 299.
    Status2xx => "status_2xx",
    /// Answered 300 to 399.
    Status3xx => "status_3xx",
    /// Answered 400 to 499.
    Status4xx => "status_4xx",
    /// Answered 500 to 599.
    Status5xx => "status_5xx",
    /// Answered 500.
    Status500 => "status_500",
    /// Answered 502.
    Status502 => "status_502",
    /// Answered 503.
    Status503 => "status_503",
    /// Answered 504.
    Status504 => "status_504",
    /// See [`Refusal::Waf`].
    BlockedWaf => "blocked_waf",
    /// See [`Refusal::RateLimit`].
    BlockedRateLimit => "blocked_rate_limit",
    /// See [`Refusal::BannedIp`].
    BlockedBannedIp => "blocked_banned_ip",
    /// See [`Refusal::IpList`].
    BlockedIpList => "blocked_ip_list",
    /// See [`Refusal::Country`].
    BlockedCountry => "blocked_country",
    /// See [`Refusal::AiCrawler`].
    BlockedAiCrawler => "blocked_ai_crawler",
    /// See [`Refusal::SlowRequest`].
    BlockedSlowRequest => "blocked_slow_request",
    /// Response body bytes written to clients.
    BytesSent => "bytes_sent",
    /// Requests the response cache looked up.
    CacheLookups => "cache_lookups",
    /// Of those, the ones it answered.
    CacheHits => "cache_hits",
    /// Requests the passive SLA judged.
    SlaJudged => "sla_judged",
    /// Of those, the ones that met the route's target.
    SlaMet => "sla_met",
    /// The sum of the timed requests' latencies, in microseconds.
    LatencySumUs => "latency_sum_us",
    /// Timed requests at or under 1 ms.
    Latency0 => "latency_0",
    /// Timed requests up to the next bound, and so on.
    Latency1 => "latency_1",
    /// The third latency bucket.
    Latency2 => "latency_2",
    /// The fourth latency bucket.
    Latency3 => "latency_3",
    /// The fifth latency bucket.
    Latency4 => "latency_4",
    /// The sixth latency bucket.
    Latency5 => "latency_5",
    /// The seventh latency bucket.
    Latency6 => "latency_6",
    /// The eighth latency bucket.
    Latency7 => "latency_7",
    /// The ninth latency bucket.
    Latency8 => "latency_8",
    /// The tenth latency bucket.
    Latency9 => "latency_9",
    /// The eleventh latency bucket.
    Latency10 => "latency_10",
    /// The twelfth latency bucket.
    Latency11 => "latency_11",
    /// The thirteenth latency bucket.
    Latency12 => "latency_12",
    /// Timed requests past the last bound.
    Latency13 => "latency_13",
}

/// How many counts a row holds.
pub(crate) const COLUMNS: usize = COLUMN_NAMES.len();

const FIRST_LATENCY: usize = Column::Latency0 as usize;

/// One bucket per bound of [`HTTP_REQUEST_DURATION_BUCKETS_S`], and the
/// one past the last. A row stored under other bounds could not be added
/// to these, so changing them needs new columns.
const LATENCY_BUCKETS: usize = COLUMNS - FIRST_LATENCY;
const _: () = assert!(LATENCY_BUCKETS == HTTP_REQUEST_DURATION_BUCKETS_S.len() + 1);

/// The counts of one row, or of any number of rows added together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts([u64; COLUMNS]);

impl Default for Counts {
    fn default() -> Self {
        Self([0; COLUMNS])
    }
}

impl Counts {
    /// The value of `column`.
    pub fn get(&self, column: Column) -> u64 {
        self.0[column as usize]
    }

    /// Add `count` to `column`.
    pub fn bump(&mut self, column: Column, count: u64) {
        let slot = &mut self.0[column as usize];
        *slot = slot.saturating_add(count);
    }

    /// Add every count of `other`.
    pub fn add(&mut self, other: &Counts) {
        for (slot, count) in self.0.iter_mut().zip(other.0) {
            *slot = slot.saturating_add(count);
        }
    }

    /// The counts in wire order.
    pub fn as_slice(&self) -> &[u64] {
        &self.0
    }

    /// The counts a node sent, by position: a list from an earlier
    /// version is shorter and its missing counts are zero, one from a
    /// later version is longer and its extra counts are left out.
    pub fn from_wire(values: &[u64]) -> Self {
        let mut counts = Self::default();
        for (slot, value) in counts.0.iter_mut().zip(values) {
            *slot = *value;
        }
        counts
    }

    /// Count one request timed at `micros`.
    fn time(&mut self, micros: u64) {
        let seconds = micros as f64 / 1e6;
        let bucket = HTTP_REQUEST_DURATION_BUCKETS_S.partition_point(|bound| *bound < seconds);
        self.0[FIRST_LATENCY + bucket] += 1;
        self.bump(Column::LatencySumUs, micros);
    }

    /// The latency figures, `None` when no request was timed.
    pub fn latency(&self) -> Option<Latency> {
        let buckets = &self.0[FIRST_LATENCY..];
        let count: u64 = buckets.iter().fold(0, |sum, n| sum.saturating_add(*n));
        (count > 0).then(|| Latency {
            count,
            average_ms: self.get(Column::LatencySumUs) as f64 / 1000.0 / count as f64,
            p50_ms: percentile_ms(buckets, count, 0.50),
            p95_ms: percentile_ms(buckets, count, 0.95),
            p99_ms: percentile_ms(buckets, count, 0.99),
        })
    }
}

/// Latency figures read from the added histograms.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct Latency {
    /// The requests timed.
    pub count: u64,
    /// Their exact mean.
    pub average_ms: f64,
    /// The median, estimated.
    pub p50_ms: f64,
    /// 95% are faster, estimated.
    pub p95_ms: f64,
    /// 99% are faster, estimated.
    pub p99_ms: f64,
}

/// The `share` percentile, taking the requests of a bucket as spread
/// evenly between its bounds. Past the last bound the answer is that
/// bound: nothing says how much slower those requests were.
fn percentile_ms(buckets: &[u64], count: u64, share: f64) -> f64 {
    let rank = share * count as f64;
    let mut below = 0.0;
    let mut lower = 0.0;
    for (bound, in_bucket) in HTTP_REQUEST_DURATION_BUCKETS_S.iter().zip(buckets) {
        let in_bucket = *in_bucket as f64;
        if in_bucket > 0.0 && below + in_bucket >= rank {
            return (lower + (bound - lower) * ((rank - below) / in_bucket)) * 1000.0;
        }
        below += in_bucket;
        lower = *bound;
    }
    lower * 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The order is what a node of another version reads by: a name may
    /// only ever be added at the end.
    #[test]
    fn the_column_order_is_append_only() {
        assert_eq!(
            COLUMN_NAMES.join(" "),
            "requests status_2xx status_3xx status_4xx status_5xx status_500 status_502 \
             status_503 status_504 blocked_waf blocked_rate_limit blocked_banned_ip \
             blocked_ip_list blocked_country blocked_ai_crawler blocked_slow_request bytes_sent \
             cache_lookups cache_hits sla_judged sla_met latency_sum_us latency_0 latency_1 \
             latency_2 latency_3 latency_4 latency_5 latency_6 latency_7 latency_8 latency_9 \
             latency_10 latency_11 latency_12 latency_13"
        );
    }

    /// The stored histograms can only be added to ones with the same
    /// bounds, so the bounds are part of the stored format.
    #[test]
    fn the_latency_bounds_are_part_of_the_stored_format() {
        assert_eq!(
            HTTP_REQUEST_DURATION_BUCKETS_S,
            &[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0]
        );
    }

    #[test]
    fn a_request_lands_in_the_bucket_whose_bound_it_does_not_pass() {
        for (index, bound) in HTTP_REQUEST_DURATION_BUCKETS_S.iter().enumerate() {
            let micros = (bound * 1e6).round() as u64;
            let mut at = Counts::default();
            at.time(micros);
            assert_eq!(at.0[FIRST_LATENCY + index], 1, "at {bound} s");
            let mut past = Counts::default();
            past.time(micros + 1);
            assert_eq!(past.0[FIRST_LATENCY + index + 1], 1, "past {bound} s");
        }
    }

    #[test]
    fn percentiles_come_from_the_added_histograms() {
        let mut quick = Counts::default();
        for _ in 0..98 {
            quick.time(8_000);
        }
        let mut slow = Counts::default();
        slow.time(3_000_000);
        slow.time(3_000_000);
        assert!(quick.latency().expect("timed").p99_ms <= 10.0);
        quick.add(&slow);
        let both = quick.latency().expect("timed");
        assert_eq!(both.count, 100);
        assert!((5.0..=10.0).contains(&both.p95_ms), "{both:?}");
        assert!((2500.0..=5000.0).contains(&both.p99_ms), "{both:?}");
        assert!((both.average_ms - 67.84).abs() < 1e-9, "{both:?}");
    }

    #[test]
    fn a_percentile_past_the_last_bound_is_that_bound() {
        let mut counts = Counts::default();
        counts.time(120_000_000);
        assert_eq!(counts.latency().expect("timed").p50_ms, 30_000.0);
        assert_eq!(Counts::default().latency(), None);
    }

    #[test]
    fn a_list_from_another_version_is_read_by_position() {
        let mut counts = Counts::default();
        counts.bump(Column::Requests, 7);
        counts.bump(Column::Latency13, 2);
        assert_eq!(Counts::from_wire(counts.as_slice()), counts);
        assert_eq!(Counts::from_wire(&[7]).get(Column::Requests), 7);
        let mut longer = counts.as_slice().to_vec();
        longer.push(9);
        assert_eq!(Counts::from_wire(&longer), counts);
    }
}
