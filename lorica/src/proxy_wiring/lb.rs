// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! Load-balancing primitives (backlog #7 step 3).
//!
//! The one backend selection function HTTP routes and streams share
//! ([`select_index`], Story 12.3 D-e), the Peak-EWMA latency tracker
//! (bounded explore/exploit selection), the per-(route, backend) circuit
//! breaker state machine, and the `BackendConnections` re-export.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lorica_config::models::{Backend, LoadBalancing};

use super::config::SmoothWrrState;
use super::pick_consistent_hash;

/// Per-backend active connection counter.
///
pub use lorica_api::connections::BackendConnections;

/// One call in `EXPLORE_EVERY` to [`EwmaTracker::select_best`] explores a
/// not-yet-scored backend instead of exploiting the lowest score, so a cold
/// backend acquires its first latency sample without being stampeded.
const EXPLORE_EVERY: usize = 10;

/// Peak EWMA latency tracker for load balancing.
///
/// Tracks exponentially weighted moving average of latency per backend.
/// The decay factor ensures recent measurements count more than old ones.
#[derive(Debug, Default)]
pub struct EwmaTracker {
    /// EWMA score per backend address (microseconds). Sharded map so
    /// concurrent `record` calls (one per upstream response, plus the
    /// health-prober's samples) contend per shard instead of
    /// serialising on a single global write lock (audit L-17).
    pub(crate) scores: Arc<dashmap::DashMap<String, f64>>,
    /// Monotonic selection ticket. Drives the bounded explore/exploit split
    /// and round-robin tie-breaking, and (via `fetch_add`) hands each
    /// concurrent caller a distinct value so they spread instead of stampeding.
    next: AtomicUsize,
}

impl EwmaTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Update the EWMA score for a backend with a new latency sample.
    ///
    /// Hot path: we try `get_mut` first so the common case (backend
    /// already known) avoids the `addr.to_string()` allocation that
    /// `insert` would incur; only the first-seen backend per process
    /// pays for the `String` (audit M-1). The guard must be dropped
    /// before the `insert` fallback: holding a DashMap shard ref while
    /// inserting into the same shard deadlocks.
    pub fn record(&self, addr: &str, latency_us: f64) {
        let alpha = 0.3;
        if let Some(mut current) = self.scores.get_mut(addr) {
            *current = alpha * latency_us + (1.0 - alpha) * *current;
            return;
        }
        // First-seen: seed the decay with the sample itself. Two racing
        // first samples both land here; last write wins, which is an
        // acceptable seed either way.
        self.scores.insert(addr.to_string(), latency_us);
    }

    /// Select a backend index, balancing exploit (lowest EWMA score) against
    /// bounded exploration of not-yet-scored backends.
    ///
    /// This is a plain latency EWMA: a backend's score does not rise under
    /// load, so treating an unscored backend as the minimum (the previous
    /// `unwrap_or(0.0)`) made it the best by default - every concurrent request
    /// then stampeded the same cold backend (a thundering herd). Instead:
    ///
    /// - roughly one call in [`EXPLORE_EVERY`] picks an unscored backend
    ///   (round-robin, so warm-up traffic is bounded and spread across
    ///   concurrent callers);
    /// - the rest exploit the lowest finite score, treating unscored backends
    ///   as `+inf` so they are never stampeded;
    /// - at a cold start (nothing scored yet) selection round-robins across all
    ///   backends rather than always returning index 0.
    ///
    /// A backend leaves the unscored set as soon as [`Self::record`] lands its
    /// first sample, after which it competes on real latency.
    pub fn select_best(&self, backends: &[&Backend]) -> usize {
        if backends.is_empty() {
            return 0;
        }
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);

        // Explore: bounded, round-robin over not-yet-scored backends.
        if ticket.is_multiple_of(EXPLORE_EVERY) {
            let unscored: Vec<usize> = backends
                .iter()
                .enumerate()
                .filter(|(_, b)| !self.scores.contains_key(&b.address))
                .map(|(i, _)| i)
                .collect();
            if !unscored.is_empty() {
                return unscored[(ticket / EXPLORE_EVERY) % unscored.len()];
            }
        }

        // Exploit: lowest scored backend. Unscored backends are ignored here
        // (treated as +inf); they receive traffic only via the explore path.
        // Per-key shard reads instead of one map-wide read lock: a sample
        // landing between two lookups can shift the winner by one sample,
        // which is within EWMA noise.
        let mut best_idx = 0;
        let mut best_score = f64::INFINITY;
        let mut any_scored = false;
        for (i, b) in backends.iter().enumerate() {
            if let Some(score) = self.scores.get(&b.address) {
                any_scored = true;
                if *score < best_score {
                    best_score = *score;
                    best_idx = i;
                }
            }
        }
        if !any_scored {
            // Cold start: nothing scored yet, spread round-robin.
            return ticket % backends.len();
        }
        best_idx
    }

    /// Get the EWMA score for a backend (for dashboard display).
    pub fn get_score(&self, addr: &str) -> f64 {
        self.scores.get(addr).map(|s| *s).unwrap_or(0.0)
    }

    /// Return a shared reference to the scores map (for passing to API state).
    pub fn scores_ref(&self) -> Arc<dashmap::DashMap<String, f64>> {
        Arc::clone(&self.scores)
    }
}

/// The per-process state the selection algorithms read and advance,
/// owned by whoever selects: a route's [`SmoothWrrState`], and the
/// process's EWMA scores and connection counts. A stream selector holds
/// its own instances, so a backend shared by a route and a stream is
/// balanced for each by its own traffic (Story 12.3 D-e).
pub struct SelectionState<'a> {
    /// Smooth weighted round-robin state, advanced by `round_robin` and
    /// by the `consistent_hash` fallback.
    pub wrr: &'a SmoothWrrState,
    /// Latency scores read by `peak_ewma`.
    pub ewma: &'a EwmaTracker,
    /// Open connections per backend address, read by `least_conn`.
    pub connections: &'a BackendConnections,
}

/// The seed of the `random` and `p2c` algorithms for a selection made
/// at `at`: the instant hashed, as HTTP has always seeded it.
pub fn random_seed(at: &Instant) -> u64 {
    let mut hasher = DefaultHasher::new();
    at.hash(&mut hasher);
    hasher.finish()
}

/// Pick one of `candidates` by `algorithm`; returns its index. HTTP's
/// `upstream_peer` and the stream engine's selector both call it, so an
/// algorithm exists once (Story 12.3 D-e).
///
/// - `round_robin`: smooth weighted round robin over the backend
///   addresses, weights `max(1)`.
/// - `consistent_hash`: a ketama ring over `ring_addresses`, or the
///   backends' configured addresses when `None`, weighted, keyed on
///   `client_ip`, an address named by hostname hashed by its name;
///   smooth weighted round robin when there is no client IP.
/// - `random`: `random_seed` modulo the candidate count, weights
///   ignored.
/// - `least_conn`: the fewest open connections in `state.connections`,
///   the first on a tie.
/// - `p2c`: [`power_of_two_choices`] on `random_seed` and
///   `state.connections`.
/// - `peak_ewma`: [`EwmaTracker::select_best`].
///
/// `ring_addresses` is an `Option` rather than the slice Story 12.3
/// sketched: HTTP passes `None` and allocates nothing, where a slice of
/// the configured addresses would cost it a vector per request; a stream
/// passes each candidate's resolved `ip:port`, index for index.
///
/// Returns 0 for no candidate; callers only select among at least one.
pub fn select_index(
    algorithm: &LoadBalancing,
    candidates: &[&Backend],
    ring_addresses: Option<&[&str]>,
    client_ip: Option<&str>,
    random_seed: u64,
    state: SelectionState<'_>,
) -> usize {
    if candidates.is_empty() {
        return 0;
    }
    let smooth_wrr = || {
        let weighted: Vec<(&str, i64)> = candidates
            .iter()
            .map(|b| (b.address.as_str(), i64::from(b.weight.max(1))))
            .collect();
        state.wrr.next(&weighted)
    };
    match algorithm {
        LoadBalancing::PeakEwma => state.ewma.select_best(candidates),
        LoadBalancing::Random => (random_seed as usize) % candidates.len(),
        LoadBalancing::LeastConn => candidates
            .iter()
            .enumerate()
            .min_by_key(|(_, b)| state.connections.get(&b.address))
            .map(|(i, _)| i)
            .unwrap_or(0),
        LoadBalancing::P2c => power_of_two_choices(candidates, random_seed, state.connections),
        LoadBalancing::ConsistentHash => {
            let pairs: Vec<(&str, i32)> = match ring_addresses {
                Some(ring) => ring
                    .iter()
                    .zip(candidates)
                    .map(|(address, b)| (*address, b.weight))
                    .collect(),
                None => candidates
                    .iter()
                    .map(|b| (b.address.as_str(), b.weight))
                    .collect(),
            };
            pick_consistent_hash(&pairs, client_ip).unwrap_or_else(smooth_wrr)
        }
        LoadBalancing::RoundRobin => smooth_wrr(),
    }
}

/// Weighted power of two choices (Story 12.13): two distinct candidates
/// drawn with probability proportional to `weight` (`max(1)`, as round
/// robin reads it), the first from `seed`, the second from the others
/// with `seed` passed through [`splitmix64`]; the one with fewer open
/// connections in `connections` wins, the first draw on a tie. One
/// candidate is that candidate.
///
/// Deterministic for a given `seed`, so a test replays a selection; in
/// production the seed is [`random_seed`].
pub fn power_of_two_choices(
    candidates: &[&Backend],
    seed: u64,
    connections: &BackendConnections,
) -> usize {
    if candidates.len() < 2 {
        return 0;
    }
    let first = weighted_draw(candidates, None, seed);
    let second = weighted_draw(candidates, Some(first), splitmix64(seed));
    let load = |index: usize| connections.get(&candidates[index].address);
    if load(second) < load(first) {
        second
    } else {
        first
    }
}

/// The index of one of `candidates` but `excluded`, drawn from `seed`
/// with probability proportional to its weight. The caller leaves at
/// least one candidate in the draw.
fn weighted_draw(candidates: &[&Backend], excluded: Option<usize>, seed: u64) -> usize {
    let weight = |backend: &Backend| u64::from(backend.weight.max(1).unsigned_abs());
    let drawn = || {
        candidates
            .iter()
            .enumerate()
            .filter(move |(index, _)| Some(*index) != excluded)
    };
    let total: u64 = drawn().map(|(_, backend)| weight(backend)).sum();
    let mut target = seed % total.max(1);
    let mut last = 0;
    for (index, backend) in drawn() {
        let w = weight(backend);
        if target < w {
            return index;
        }
        target -= w;
        last = index;
    }
    last
}

/// The splitmix64 finaliser: a fixed 64-bit mix that turns one seed
/// into an independent-looking second one, so P2C draws twice from the
/// one `u64` a selection carries.
fn splitmix64(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Per-(route, backend) circuit breaker.
///
/// Tracks consecutive failures per (route, backend) pair rather than per
/// backend alone. This matters when several routes share the same upstream
/// IP:port but exercise different paths on it - for example two virtual
/// hosts both pointing at `10.0.0.1:3080` where one path always succeeds
/// and the other structurally fails. Keying on the route prevents failures
/// on one route from tripping the breaker for siblings that are actually
/// healthy against the same physical backend.
///
/// When the failure count reaches the threshold, the circuit opens for that
/// (route, backend) pair and traffic on that route is redirected to other
/// backends for a cooldown period. After the cooldown, one probe request is
/// allowed through (half-open). If it succeeds the circuit closes; if it
/// fails the circuit re-opens.
#[derive(Debug)]
pub struct CircuitBreaker {
    /// Per-route map of per-backend state. Nested maps instead of a
    /// composite `(String, String)` key so the hot-path lookups
    /// (`is_available` per candidate backend, `record_*` per finished
    /// request) run on `&str` borrows with zero allocations; only the
    /// first request of a (route, backend) pair pays for the owned
    /// keys (audit #41b). The inner map is a different `DashMap`, so
    /// holding an outer shard ref while touching the inner one cannot
    /// self-deadlock.
    states: dashmap::DashMap<String, dashmap::DashMap<String, CircuitBreakerState>>,
    /// Number of consecutive errors before opening the circuit.
    threshold: u32,
    /// How long the circuit stays open before moving to half-open (seconds).
    cooldown_s: u64,
}

#[derive(Debug, Clone)]
struct CircuitBreakerState {
    failures: u32,
    state: CircuitStatus,
    changed_at: Instant,
}

impl CircuitBreakerState {
    fn closed() -> Self {
        Self {
            failures: 0,
            state: CircuitStatus::Closed,
            changed_at: Instant::now(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum CircuitStatus {
    Closed,
    Open,
    HalfOpen,
}

impl CircuitBreaker {
    pub fn new(threshold: u32, cooldown_s: u64) -> Self {
        Self {
            states: dashmap::DashMap::new(),
            threshold,
            cooldown_s,
        }
    }

    /// Check if a backend is available for the given route (not in Open state).
    /// Open circuits that have exceeded the cooldown move to HalfOpen.
    pub fn is_available(&self, route_id: &str, addr: &str) -> bool {
        let route_states = match self.states.get(route_id) {
            Some(r) => r,
            None => return true, // no state = closed = available
        };
        let mut entry = match route_states.get_mut(addr) {
            Some(e) => e,
            None => return true, // no state = closed = available
        };
        match entry.state {
            CircuitStatus::Closed | CircuitStatus::HalfOpen => true,
            CircuitStatus::Open => {
                if entry.changed_at.elapsed() >= Duration::from_secs(self.cooldown_s) {
                    entry.state = CircuitStatus::HalfOpen;
                    entry.changed_at = Instant::now();
                    true // allow one probe request
                } else {
                    false
                }
            }
        }
    }

    /// Record a successful response. Resets the failure count and closes the circuit.
    pub fn record_success(&self, route_id: &str, addr: &str) {
        if let Some(route_states) = self.states.get(route_id) {
            if let Some(mut entry) = route_states.get_mut(addr) {
                if entry.failures > 0 || entry.state != CircuitStatus::Closed {
                    entry.failures = 0;
                    entry.state = CircuitStatus::Closed;
                    entry.changed_at = Instant::now();
                }
            }
        }
    }

    /// The consecutive failures that open a circuit.
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Record a failure. Increments the counter and opens the circuit if
    /// threshold is reached. Returns whether this failure opened a closed
    /// circuit: the start of an incident, which a stream reports as
    /// `stream_backend_down` (Story 12.9 D-h). A failed half-open probe
    /// re-opens the circuit within the same incident and returns `false`;
    /// HTTP callers ignore the value.
    pub fn record_failure(&self, route_id: &str, addr: &str) -> bool {
        // Fast path: known (route, backend) pair, `&str` lookups only.
        // The `get_mut` guard must not outlive the early return: an
        // `entry()` insert on the same inner map while its shard ref
        // is alive would deadlock, hence the staged shape below.
        if let Some(route_states) = self.states.get(route_id) {
            if let Some(mut entry) = route_states.get_mut(addr) {
                return self.bump_failure(&mut entry, route_id, addr);
            }
            // Known route, first-seen backend: the inner guard from the
            // miss above is dropped, only the outer shard ref is held.
            let mut entry = route_states
                .entry(addr.to_string())
                .or_insert_with(CircuitBreakerState::closed);
            return self.bump_failure(&mut entry, route_id, addr);
        }
        // First-seen route: the outer `get` miss guard is dropped at the
        // end of the `if let` above, so the upsert cannot self-deadlock.
        let route_states = self.states.entry(route_id.to_string()).or_default();
        let mut entry = route_states
            .entry(addr.to_string())
            .or_insert_with(CircuitBreakerState::closed);
        self.bump_failure(&mut entry, route_id, addr)
    }

    /// Shared tail of [`Self::record_failure`]: bump the consecutive
    /// counter and open the circuit at the threshold. Returns whether it
    /// opened a closed circuit.
    fn bump_failure(&self, entry: &mut CircuitBreakerState, route_id: &str, addr: &str) -> bool {
        entry.failures += 1;
        if entry.failures >= self.threshold && entry.state != CircuitStatus::Open {
            let was_closed = entry.state == CircuitStatus::Closed;
            entry.state = CircuitStatus::Open;
            entry.changed_at = Instant::now();
            tracing::warn!(
                route_id = %route_id,
                backend = %addr,
                failures = entry.failures,
                cooldown_s = self.cooldown_s,
                "circuit breaker opened - backend removed from rotation for this route"
            );
            return was_closed;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_failure_reports_only_the_closed_to_open_edge() {
        let breaker = CircuitBreaker::new(2, 0);
        let (route, backend) = ("stream:s1", "192.0.2.10:53");
        assert!(!breaker.record_failure(route, backend));
        assert!(
            breaker.record_failure(route, backend),
            "the threshold opens it"
        );
        assert!(!breaker.record_failure(route, backend), "already open");
        // A zero cooldown lets the next check probe: half-open.
        assert!(breaker.is_available(route, backend));
        assert!(
            !breaker.record_failure(route, backend),
            "a failed probe is the same incident"
        );
        breaker.record_success(route, backend);
        assert!(!breaker.record_failure(route, backend));
        assert!(breaker.record_failure(route, backend), "a new incident");
        assert_eq!(breaker.threshold(), 2);
    }
}
