// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! The WAF violations of each client in single-process mode, counted
//! toward the global WAF auto-ban. Worker mode counts them in the shared
//! region; both forget a client after the same idle time and hold as
//! many clients.

use std::time::{Duration, Instant};

use dashmap::DashMap;

/// A client whose last violation is this old starts again at zero, as
/// the shared region's eviction makes it in worker mode.
pub const WAF_VIOLATION_IDLE: Duration = lorica_shmem::DEFAULT_STALE_AFTER;

/// Clients counted at once. Past it a new client is not counted until an
/// idle one is forgotten: its requests are blocked all the same.
pub const WAF_VIOLATION_MAX_CLIENTS: usize = lorica_shmem::WAF_SLOTS;

struct Violations {
    count: u64,
    last: Instant,
}

/// The counts, by the address the client is counted under
/// ([`super::counted_address`]).
#[derive(Default)]
pub struct WafViolationCounts {
    by_client: DashMap<String, Violations>,
}

impl WafViolationCounts {
    /// Count one violation by `client` and return its count, or `None`
    /// when [`WAF_VIOLATION_MAX_CLIENTS`] others are counted.
    pub fn record(&self, client: &str, now: Instant) -> Option<u64> {
        if let Some(mut violations) = self.by_client.get_mut(client) {
            violations.count = if is_idle(&violations, now) {
                1
            } else {
                violations.count + 1
            };
            violations.last = now;
            return Some(violations.count);
        }
        if self.by_client.len() >= WAF_VIOLATION_MAX_CLIENTS {
            return None;
        }
        let mut violations = self
            .by_client
            .entry(client.to_string())
            .or_insert(Violations {
                count: 0,
                last: now,
            });
        violations.count += 1;
        Some(violations.count)
    }

    /// Start `client` again at zero.
    pub fn forget(&self, client: &str) {
        self.by_client.remove(client);
    }

    /// Forget every idle client.
    pub fn prune(&self, now: Instant) {
        self.by_client
            .retain(|_, violations| !is_idle(violations, now));
    }

    /// The clients counted now.
    pub fn clients(&self) -> usize {
        self.by_client.len()
    }
}

fn is_idle(violations: &Violations, now: Instant) -> bool {
    now.saturating_duration_since(violations.last) >= WAF_VIOLATION_IDLE
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &str = "192.0.2.10";

    #[test]
    fn a_count_restarts_once_the_client_was_idle_as_long_as_in_worker_mode() {
        let counts = WafViolationCounts::default();
        let start = Instant::now();
        let almost = WAF_VIOLATION_IDLE - Duration::from_secs(1);
        assert_eq!(counts.record(CLIENT, start), Some(1));
        assert_eq!(counts.record(CLIENT, start + almost), Some(2));
        assert_eq!(counts.record(CLIENT, start + almost * 2), Some(3));
        let later = start + almost * 2 + WAF_VIOLATION_IDLE;
        assert_eq!(counts.record(CLIENT, later), Some(1));
    }

    #[test]
    fn idle_clients_are_pruned_and_active_ones_kept() {
        let counts = WafViolationCounts::default();
        let start = Instant::now();
        counts.record("192.0.2.11", start);
        let later = start + WAF_VIOLATION_IDLE;
        counts.record(CLIENT, later);
        counts.prune(later);
        assert_eq!(counts.clients(), 1);
        assert_eq!(counts.record(CLIENT, later), Some(2));
    }

    #[test]
    fn the_map_never_outgrows_its_cap_and_still_counts_who_is_in_it() {
        let counts = WafViolationCounts::default();
        let now = Instant::now();
        for client in 0..WAF_VIOLATION_MAX_CLIENTS {
            assert_eq!(counts.record(&client.to_string(), now), Some(1));
        }
        assert_eq!(counts.record(CLIENT, now), None);
        assert_eq!(counts.record("0", now), Some(2));
        assert_eq!(counts.clients(), WAF_VIOLATION_MAX_CLIENTS);

        counts.forget("0");
        assert_eq!(counts.record(CLIENT, now), Some(1));
    }
}
