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

//! `GET /api/v1/security/summary`: what this node's security features
//! did over the last hour and the last day, whether the flood defence is
//! tightening admission now, and how old the GeoIP and ASN databases are.
//!
//! **The windows come from the counters `/metrics` serves**, never from a
//! second count. Those counters are cumulative, so a sampler
//! ([`spawn_sampler`]) records their totals once per
//! [`SAMPLE_INTERVAL`], and a window is the live total minus the oldest
//! sample inside it. Under `--workers` the totals read are the
//! supervisor's, which every worker's metrics report feeds
//! ([`crate::metrics::apply_worker_generic_counters`] and the stream
//! collector's `apply_worker`): the same path `/metrics` relies on, a
//! few seconds behind the workers at most. A process younger than a
//! window answers what it holds and says so in `covered_seconds`.
//!
//! **The flood defence and the databases are read where they live**,
//! through what the proxy side registers at start ([`register_flood_probe`],
//! [`register_geo_resolvers`]). The predicate saying whether the defence
//! is engaged is [`flood_defence_engaged`], the one the proxy's admission
//! path applies.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::Extension;
use axum::Json;
use chrono::{DateTime, Utc};
use lorica_config::models::StreamRefusal;
use parking_lot::Mutex;
use serde::Serialize;

use crate::db::db_blocking;
use crate::error::{json_data, ApiError};
use crate::server::AppState;

/// How often the sampler records the counter totals: the resolution of
/// the windows.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(60);

/// The short window.
pub const LAST_HOUR: Duration = Duration::from_secs(3600);

/// The long window, and how far back the sampler keeps samples.
pub const LAST_DAY: Duration = Duration::from_secs(24 * 3600);

/// The cumulative totals the summary windows, read from this process's
/// counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SecurityTotals {
    /// Challenge pages served (`lorica_bot_challenge_total{outcome="shown"}`).
    /// A cookie-mode page issues its verdict at once and is counted as
    /// solved instead.
    pub bot_challenges_shown: u64,
    /// Challenges solved (`lorica_bot_challenge_solved_total`).
    pub bot_challenges_solved: u64,
    /// Wrong answers and refused verdict cookies
    /// (`lorica_bot_challenge_total{outcome="failed"}`).
    pub bot_challenges_failed: u64,
    /// AI crawlers refused by a route's deny policy
    /// (`lorica_ai_bot_total{action="deny"}`).
    pub ai_crawlers_denied: u64,
    /// Requests claiming a crawler whose address does not verify
    /// (`lorica_ai_bot_total{action="spoofed"}`), refused or not as the
    /// route's spoofed fallback says.
    pub ai_crawlers_spoofed: u64,
    /// Requests a route's GeoIP list refused (`lorica_geoip_block_total`).
    pub geoip_blocked_requests: u64,
    /// Stream connections or sessions a stream's GeoIP list refused
    /// (`lorica_stream_refused_total{reason="geoip"}`), deleted streams
    /// included: see [`StreamRefusalTotal`].
    pub geoip_refused_stream_connections: u64,
}

impl SecurityTotals {
    /// The totals this process's counters hold now, the stream refusals
    /// folded into `stream_refusals` first.
    fn read(stream_refusals: &mut StreamRefusalTotal) -> Self {
        let geoip_refusal: &'static str = StreamRefusal::Geoip.into();
        let live_by_stream = crate::stream_metrics::stream_metrics()
            .live_counters()
            .into_iter()
            .map(|(stream_id, stream)| {
                let refused = stream
                    .refused
                    .iter()
                    .filter(|refused| refused.reason == geoip_refusal)
                    .map(|refused| refused.count)
                    .sum();
                (stream_id, refused)
            })
            .collect();
        let geoip_refused_stream_connections = stream_refusals.advance(live_by_stream);
        Self {
            bot_challenges_shown: crate::metrics::bot_challenge_total("shown"),
            bot_challenges_solved: crate::metrics::bot_challenge_solved_total(),
            bot_challenges_failed: crate::metrics::bot_challenge_total("failed"),
            ai_crawlers_denied: crate::metrics::ai_bot_total("deny"),
            ai_crawlers_spoofed: crate::metrics::ai_bot_total("spoofed"),
            geoip_blocked_requests: crate::metrics::geoip_block_total(),
            geoip_refused_stream_connections,
        }
    }

    /// What was counted between `earlier` and `self`. Every total is
    /// monotone; a counter that went down anyway reads as zero rather
    /// than wrapping.
    fn since(&self, earlier: &Self) -> Self {
        Self {
            bot_challenges_shown: self
                .bot_challenges_shown
                .saturating_sub(earlier.bot_challenges_shown),
            bot_challenges_solved: self
                .bot_challenges_solved
                .saturating_sub(earlier.bot_challenges_solved),
            bot_challenges_failed: self
                .bot_challenges_failed
                .saturating_sub(earlier.bot_challenges_failed),
            ai_crawlers_denied: self
                .ai_crawlers_denied
                .saturating_sub(earlier.ai_crawlers_denied),
            ai_crawlers_spoofed: self
                .ai_crawlers_spoofed
                .saturating_sub(earlier.ai_crawlers_spoofed),
            geoip_blocked_requests: self
                .geoip_blocked_requests
                .saturating_sub(earlier.geoip_blocked_requests),
            geoip_refused_stream_connections: self
                .geoip_refused_stream_connections
                .saturating_sub(earlier.geoip_refused_stream_connections),
        }
    }
}

/// The counts of one window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WindowCounts {
    /// How much of the window the counts cover: the window itself, or
    /// less while the process is younger than it.
    pub covered_seconds: u64,
    /// The counts.
    #[serde(flatten)]
    pub counts: SecurityTotals,
}

/// The samples of the totals, oldest first, kept for the longest window.
#[derive(Debug, Default)]
pub struct SampleRing {
    samples: VecDeque<(Instant, SecurityTotals)>,
}

impl SampleRing {
    /// Record the totals read at `at`, and drop what no window reaches.
    pub fn push(&mut self, at: Instant, totals: SecurityTotals) {
        self.samples.push_back((at, totals));
        let oldest_needed = at.checked_sub(LAST_DAY);
        while let Some((front, _)) = self.samples.front() {
            if oldest_needed.is_some_and(|oldest| *front < oldest) {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// The counts over the `window` that ends at `now`, `current` being
    /// the totals at `now`: from the oldest sample inside the window.
    /// Nothing inside it (no sample yet) counts nothing over nothing.
    pub fn window(&self, now: Instant, current: SecurityTotals, window: Duration) -> WindowCounts {
        let base = self
            .samples
            .iter()
            .find(|(at, _)| now.saturating_duration_since(*at) <= window);
        match base {
            Some((at, totals)) => WindowCounts {
                covered_seconds: now.saturating_duration_since(*at).as_secs(),
                counts: current.since(totals),
            },
            None => WindowCounts {
                covered_seconds: 0,
                counts: SecurityTotals::default(),
            },
        }
    }
}

/// The stream GeoIP refusals as a total that only grows.
///
/// The stream collector drops a deleted stream's series, so the sum of
/// the live per-stream counters goes down by that stream's whole count.
/// Subtracted as one sum against a window's base sample, that drop
/// would cancel every other stream's new refusals until the base sample
/// ages past the deletion, up to a whole day. The total therefore adds
/// what each stream gained since the previous reading, and a stream
/// that left takes nothing back.
#[derive(Debug, Default)]
struct StreamRefusalTotal {
    /// The previous reading, by stream id.
    last_by_stream: BTreeMap<String, u64>,
    /// Every refusal counted so far.
    total: u64,
}

impl StreamRefusalTotal {
    /// Fold in a reading of the live per-stream counters and answer the
    /// total. A stream absent from the previous reading started from
    /// zero: it is new, or nothing had counted it yet.
    fn advance(&mut self, live_by_stream: BTreeMap<String, u64>) -> u64 {
        for (stream_id, count) in &live_by_stream {
            let seen = self.last_by_stream.get(stream_id).copied().unwrap_or(0);
            self.total = self.total.saturating_add(count.saturating_sub(seen));
        }
        self.last_by_stream = live_by_stream;
        self.total
    }
}

/// The sample ring, with the stream refusal total its samples read.
#[derive(Debug, Default)]
struct Sampler {
    ring: SampleRing,
    stream_refusals: StreamRefusalTotal,
}

static SAMPLER: LazyLock<Mutex<Sampler>> = LazyLock::new(Mutex::default);

/// Start the sampler of this process: a sample now, then one every
/// [`SAMPLE_INTERVAL`], until the process's shutdown begins
/// ([`crate::shutdown`]). Called once by the process that serves the
/// API.
pub fn spawn_sampler(tracker: &tokio_util::task::TaskTracker) -> tokio::task::JoinHandle<()> {
    tracker.spawn(async move {
        loop {
            {
                let mut sampler = SAMPLER.lock();
                let totals = SecurityTotals::read(&mut sampler.stream_refusals);
                sampler.ring.push(Instant::now(), totals);
            }
            if !crate::shutdown::sleep(SAMPLE_INTERVAL).await {
                break;
            }
        }
    })
}

/// Whether the adaptive flood defence tightens per-IP admission at a
/// proxy-wide rate of `proxy_rps`: it is on (`threshold_rps > 0`) and the
/// rate is above the threshold. The proxy's admission path and this
/// summary both decide with it.
pub fn flood_defence_engaged(threshold_rps: u32, proxy_rps: f64) -> bool {
    threshold_rps > 0 && proxy_rps > f64::from(threshold_rps)
}

/// Reads the proxy-wide requests per second the flood defence weighs.
pub type FloodProbe = Box<dyn Fn() -> f64 + Send + Sync>;

static FLOOD_PROBE: OnceLock<FloodProbe> = OnceLock::new();

/// Register how this process reads the proxy-wide rate: its own counter
/// in single-process mode, the shared region every worker counts in
/// under `--workers`. A second call keeps the first.
pub fn register_flood_probe(probe: FloodProbe) {
    let _ = FLOOD_PROBE.set(probe);
}

struct GeoResolvers {
    country: Arc<lorica_geoip::GeoIpResolver>,
    asn: Arc<lorica_geoip::AsnResolver>,
}

static GEO_RESOLVERS: OnceLock<GeoResolvers> = OnceLock::new();

/// Register this process's GeoIP and ASN resolvers, the ones the
/// settings reload loads and the auto-update refreshes. A second call
/// keeps the first.
pub fn register_geo_resolvers(
    country: Arc<lorica_geoip::GeoIpResolver>,
    asn: Arc<lorica_geoip::AsnResolver>,
) {
    let _ = GEO_RESOLVERS.set(GeoResolvers { country, asn });
}

/// How old a loaded `.mmdb` database is. The path is not answered: the
/// settings name it, and this read is open to every role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct DatabaseFreshness {
    /// When this process loaded it: a restart or a refresh moves it.
    loaded_at: DateTime<Utc>,
    /// When its publisher built it, from its metadata: the age of the
    /// data itself. Null when the metadata holds no valid time.
    built_at: Option<DateTime<Utc>>,
    /// The prefixes it indexes.
    node_count: u32,
}

impl DatabaseFreshness {
    fn new(loaded_at: DateTime<Utc>, build_epoch: u64, node_count: u32) -> Self {
        Self {
            loaded_at,
            built_at: i64::try_from(build_epoch)
                .ok()
                .and_then(|epoch| DateTime::from_timestamp(epoch, 0)),
            node_count,
        }
    }
}

/// The flood defence as of the read.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
struct FloodDefence {
    /// `flood_threshold_rps` from the settings; 0 is off.
    threshold_rps: u32,
    /// The proxy-wide requests per second over the latest completed
    /// second. Null when the defence is off (under `--workers` the
    /// workers count nothing then) or the process reads no proxy.
    proxy_rps: Option<f64>,
    /// Whether it tightens admission now. Null when the rate is unknown.
    active: Option<bool>,
}

/// JSON body of `GET /api/v1/security/summary`.
#[derive(Debug, Serialize)]
struct SecuritySummary {
    last_hour: WindowCounts,
    last_24h: WindowCounts,
    flood_defence: FloodDefence,
    geoip_database: Option<DatabaseFreshness>,
    asn_database: Option<DatabaseFreshness>,
}

/// GET /api/v1/security/summary - this node's security activity over the
/// last hour and the last 24 hours, the flood defence now, and the age of
/// the GeoIP and ASN databases.
///
/// An ASN never blocks a request on its own (it only exempts a client
/// from bot protection), so there is no ASN count. Viewer, like
/// `/waf/stats`.
pub async fn get_security_summary(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let threshold = db_blocking(&state.store, |store| {
        store
            .get_global_settings()
            .map(|settings| settings.flood_threshold_rps)
    })
    .await?;
    let threshold_rps = u32::try_from(threshold).unwrap_or(0);
    let proxy_rps = (threshold_rps > 0)
        .then(|| FLOOD_PROBE.get().map(|probe| probe()))
        .flatten();

    let (last_hour, last_24h) = {
        let mut sampler = SAMPLER.lock();
        let now = Instant::now();
        let current = SecurityTotals::read(&mut sampler.stream_refusals);
        (
            sampler.ring.window(now, current, LAST_HOUR),
            sampler.ring.window(now, current, LAST_DAY),
        )
    };

    let (geoip_database, asn_database) = match GEO_RESOLVERS.get() {
        Some(resolvers) => (
            resolvers.country.status().map(|status| {
                DatabaseFreshness::new(status.loaded_at, status.build_epoch, status.node_count)
            }),
            resolvers.asn.status().map(|status| {
                DatabaseFreshness::new(status.loaded_at, status.build_epoch, status.node_count)
            }),
        ),
        None => (None, None),
    };

    Ok(json_data(SecuritySummary {
        last_hour,
        last_24h,
        flood_defence: FloodDefence {
            threshold_rps,
            proxy_rps,
            active: proxy_rps.map(|rps| flood_defence_engaged(threshold_rps, rps)),
        },
        geoip_database,
        asn_database,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn totals(shown: u64, geoip: u64) -> SecurityTotals {
        SecurityTotals {
            bot_challenges_shown: shown,
            geoip_blocked_requests: geoip,
            ..SecurityTotals::default()
        }
    }

    #[test]
    fn a_window_counts_from_its_oldest_sample_and_says_how_much_it_covers() {
        let start = Instant::now();
        let at = |minutes: u64| start + Duration::from_secs(minutes * 60);
        let mut ring = SampleRing::default();
        for minute in 0..=120 {
            ring.push(at(minute), totals(minute * 2, minute));
        }
        let now = at(120);
        let current = totals(240, 120);

        let hour = ring.window(now, current, LAST_HOUR);
        assert_eq!(hour.covered_seconds, LAST_HOUR.as_secs());
        assert_eq!(hour.counts, totals(120, 60));

        let day = ring.window(now, current, LAST_DAY);
        assert_eq!(day.covered_seconds, 120 * 60, "younger than the window");
        assert_eq!(day.counts, current);
    }

    #[test]
    fn no_sample_counts_nothing_and_a_counter_that_went_down_reads_zero() {
        let now = Instant::now();
        let empty = SampleRing::default();
        let window = empty.window(now, totals(5, 5), LAST_HOUR);
        assert_eq!(window.covered_seconds, 0);
        assert_eq!(window.counts, SecurityTotals::default());

        let mut ring = SampleRing::default();
        ring.push(now, totals(10, 3));
        assert_eq!(
            ring.window(now, totals(4, 7), LAST_HOUR).counts,
            totals(0, 4)
        );
    }

    fn by_stream(counts: &[(&str, u64)]) -> BTreeMap<String, u64> {
        counts
            .iter()
            .map(|(stream_id, count)| ((*stream_id).to_string(), *count))
            .collect()
    }

    /// Deleting a stream with refusals before a window's base sample
    /// used to hide the other streams' new refusals: the live sum went
    /// down by the deleted stream's count, and the window subtracted
    /// sums with saturation.
    #[test]
    fn a_deleted_stream_hides_no_other_streams_refusals() {
        let start = Instant::now();
        let mut ring = SampleRing::default();
        let mut refusals = StreamRefusalTotal::default();
        let geoip = |total: u64| SecurityTotals {
            geoip_refused_stream_connections: total,
            ..SecurityTotals::default()
        };
        ring.push(
            start,
            geoip(refusals.advance(by_stream(&[("busy", 1_000), ("quiet", 5)]))),
        );

        // `busy` is deleted, then `quiet` refuses 3 more and a new
        // stream refuses 2.
        let now = start + SAMPLE_INTERVAL;
        let current = geoip(refusals.advance(by_stream(&[("quiet", 8), ("new", 2)])));

        assert_eq!(
            ring.window(now, current, LAST_HOUR)
                .counts
                .geoip_refused_stream_connections,
            5
        );
    }

    #[test]
    fn the_stream_refusal_total_only_grows() {
        let mut refusals = StreamRefusalTotal::default();
        assert_eq!(refusals.advance(by_stream(&[("a", 4)])), 4);
        assert_eq!(refusals.advance(by_stream(&[("a", 4)])), 4, "nothing new");
        assert_eq!(refusals.advance(by_stream(&[])), 4, "a left");
        assert_eq!(
            refusals.advance(by_stream(&[("a", 1)])),
            5,
            "a stream seen again starts from zero"
        );
    }

    #[test]
    fn the_ring_keeps_no_sample_older_than_the_longest_window() {
        let start = Instant::now();
        let mut ring = SampleRing::default();
        let span = LAST_DAY + LAST_HOUR;
        let steps = span.as_secs() / SAMPLE_INTERVAL.as_secs();
        for step in 0..=steps {
            ring.push(
                start + SAMPLE_INTERVAL * u32::try_from(step).expect("test setup"),
                SecurityTotals::default(),
            );
        }
        let newest = ring.samples.back().expect("samples").0;
        let oldest = ring.samples.front().expect("samples").0;
        assert!(newest - oldest <= LAST_DAY);
        assert_eq!(
            ring.samples.len() as u64,
            LAST_DAY.as_secs() / SAMPLE_INTERVAL.as_secs() + 1
        );
    }

    #[test]
    fn the_defence_is_engaged_only_when_on_and_over_its_threshold() {
        assert!(!flood_defence_engaged(0, 1e9), "off");
        assert!(!flood_defence_engaged(100, 100.0), "at the threshold");
        assert!(flood_defence_engaged(100, 100.5));
    }

    /// Under `--workers` the counters the summary reads are the
    /// supervisor's, fed by every worker's metrics report: two workers'
    /// solves add up in the totals.
    #[test]
    fn the_totals_carry_every_workers_report() {
        let mut refusals = StreamRefusalTotal::default();
        let before = SecurityTotals::read(&mut refusals);
        for (worker_id, solved) in [(9_101u32, 2u64), (9_102, 3)] {
            crate::metrics::apply_worker_generic_counters(
                worker_id,
                &[(
                    "lorica_bot_challenge_solved_total".to_string(),
                    vec![
                        ("mode".to_string(), "javascript".to_string()),
                        ("route_id".to_string(), "summary-agg-rt".to_string()),
                    ],
                    solved,
                )],
            );
        }
        let after = SecurityTotals::read(&mut refusals);
        assert_eq!(
            after.bot_challenges_solved - before.bot_challenges_solved,
            5
        );
    }

    /// The property names of the component schema `name` in
    /// `openapi.yaml`.
    fn documented_properties(name: &str) -> std::collections::BTreeSet<String> {
        let spec = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.yaml"));
        let header = format!("    {name}:");
        let mut lines = spec.lines().skip_while(|line| line.trim_end() != header);
        assert!(lines.next().is_some(), "openapi.yaml has no schema {name}");
        lines
            .take_while(|line| line.trim().is_empty() || line.starts_with("     "))
            .filter_map(|line| {
                let key = line.strip_prefix("        ")?.strip_suffix(':')?;
                key.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                    .then(|| key.to_string())
            })
            .collect()
    }

    fn serialized_keys(value: impl Serialize) -> std::collections::BTreeSet<String> {
        serde_json::to_value(value)
            .expect("serializable")
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect()
    }

    #[test]
    fn the_published_schemas_name_every_field_answered() {
        let window = WindowCounts {
            covered_seconds: 0,
            counts: SecurityTotals::default(),
        };
        assert_eq!(
            documented_properties("SecurityWindowCounts"),
            serialized_keys(window)
        );
        assert_eq!(
            documented_properties("GeoDatabaseFreshness"),
            serialized_keys(DatabaseFreshness::new(Utc::now(), 0, 0))
        );
    }

    #[test]
    fn a_build_time_outside_the_calendar_is_answered_as_unknown() {
        let loaded = Utc::now();
        let built = DatabaseFreshness::new(loaded, 1_700_000_000, 1);
        assert_eq!(built.built_at.map(|at| at.timestamp()), Some(1_700_000_000));
        assert_eq!(DatabaseFreshness::new(loaded, u64::MAX, 1).built_at, None);
    }

    #[tokio::test]
    async fn a_viewer_reads_the_summary_with_every_part_answered() {
        use crate::tests::{body_json, create_user_and_login, send, test_state};
        let (state, sessions, limiter) = test_state().await;
        let viewer = create_user_and_login(
            &state,
            &sessions,
            &limiter,
            "viewer-sec",
            lorica_config::models::Role::Viewer,
        )
        .await;
        let response = send(
            &state,
            &sessions,
            &limiter,
            "GET",
            "/api/v1/security/summary",
            &viewer,
            None,
        )
        .await;
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let data = body_json(response).await["data"].clone();
        let counted = serde_json::to_value(SecurityTotals::default()).expect("totals");
        for window in ["last_hour", "last_24h"] {
            assert!(data[window]["covered_seconds"].is_u64(), "{window}");
            for field in counted.as_object().expect("an object").keys() {
                assert!(data[window][field].is_u64(), "{window}.{field}");
            }
        }
        assert_eq!(
            data["flood_defence"],
            serde_json::json!({ "threshold_rps": 0, "proxy_rps": null, "active": null })
        );
        assert!(data.get("geoip_database").is_some());
        assert!(data.get("asn_database").is_some());
    }
}
