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

//! IP address blocklist for WAF.
//!
//! Supports loading blocklists from plain-text files (one IP per line)
//! such as the [Data-Shield IPv4 Blocklist](https://github.com/duggytuxy/Data-Shield_IPv4_Blocklist),
//! the default source; where a node fetches the list from is the
//! `ip_blocklist_source_url` setting.
//! Lookup is O(1) via HashSet. Thread-safe with RwLock for hot-reload.

use std::collections::HashSet;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use tracing::info;

/// Why the last attempt to load the list failed, as its loader
/// classified it. The list in place is the one the last successful load
/// installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadFailure {
    /// A short fixed name of the kind of failure, from the loader's
    /// closed vocabulary.
    pub class: &'static str,
    /// The loader's own sentence for it. Never text taken from what was
    /// fetched: the source is fetched blind.
    pub message: String,
}

/// The addresses a plain-text list holds: one per line, blank lines and
/// `#` comments ignored. A line that does not parse as an `IpAddr`
/// (CIDR notation included) is skipped.
pub fn parse_addresses(text: &str) -> HashSet<IpAddr> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.parse::<IpAddr>().ok())
        .collect()
}

/// Thread-safe IP blocklist with O(1) lookup.
///
/// Backed by a `HashSet<IpAddr>` so both IPv4 and IPv6 are supported.
/// CIDR ranges are not expanded - callers must feed individual host
/// addresses. The `enabled` flag lets the blocklist be toggled at
/// runtime without dropping the loaded set.
pub struct IpBlocklist {
    ips: RwLock<HashSet<IpAddr>>,
    enabled: RwLock<bool>,
    last_failure: RwLock<Option<LoadFailure>>,
    loaded_at: RwLock<Option<DateTime<Utc>>>,
}

impl IpBlocklist {
    /// Create an empty blocklist.
    pub fn new() -> Self {
        Self {
            ips: RwLock::new(HashSet::new()),
            enabled: RwLock::new(false),
            last_failure: RwLock::new(None),
            loaded_at: RwLock::new(None),
        }
    }

    /// Check if an IP address is blocked.
    pub fn is_blocked(&self, ip: &IpAddr) -> bool {
        if !*self.enabled.read() {
            return false;
        }
        self.ips.read().contains(ip)
    }

    /// Check if an IP string is blocked (parses the string first).
    pub fn is_blocked_str(&self, ip_str: &str) -> bool {
        if !*self.enabled.read() {
            return false;
        }
        match ip_str.parse::<IpAddr>() {
            Ok(ip) => self.ips.read().contains(&ip),
            Err(_) => false,
        }
    }

    /// Load IPs from plain text, read by [`parse_addresses`].
    ///
    /// Replaces any previously loaded entries atomically and enables
    /// the blocklist, as [`Self::load_addresses`] does. Returns the
    /// number of unique IPs loaded.
    pub fn load_from_text(&self, text: &str) -> usize {
        self.load_addresses(parse_addresses(text))
    }

    /// Replace the list with `set` atomically, enable the blocklist and
    /// clear the last load failure. Returns the number of addresses.
    pub fn load_addresses(&self, set: HashSet<IpAddr>) -> usize {
        let count = set.len();
        *self.ips.write() = set;
        *self.enabled.write() = true;
        *self.last_failure.write() = None;
        *self.loaded_at.write() = Some(Utc::now());
        info!(count = count, "IP blocklist loaded");
        count
    }

    /// Record that an attempt to load the list failed. The list in place
    /// stays; the next successful load clears the failure.
    pub fn record_load_failure(&self, failure: LoadFailure) {
        *self.last_failure.write() = Some(failure);
    }

    /// Why the last load attempt failed, or `None` when the last attempt
    /// loaded the list or none was made.
    pub fn last_load_failure(&self) -> Option<LoadFailure> {
        self.last_failure.read().clone()
    }

    /// When the list was last loaded, `None` before the first load. A
    /// refresh that fails leaves it where it was, so its age is the age
    /// of the list being enforced.
    pub fn loaded_at(&self) -> Option<DateTime<Utc>> {
        *self.loaded_at.read()
    }

    /// Enable or disable the blocklist.
    pub fn set_enabled(&self, enabled: bool) {
        *self.enabled.write() = enabled;
    }

    /// Return whether the blocklist is enabled.
    pub fn is_enabled(&self) -> bool {
        *self.enabled.read()
    }

    /// Return the number of IPs in the blocklist.
    pub fn len(&self) -> usize {
        self.ips.read().len()
    }

    /// Return true if the blocklist is empty.
    pub fn is_empty(&self) -> bool {
        self.ips.read().is_empty()
    }

    /// Clear the blocklist and disable it. An empty list has no age, so
    /// [`Self::loaded_at`] goes back to `None`.
    pub fn clear(&self) {
        self.ips.write().clear();
        *self.enabled.write() = false;
        *self.loaded_at.write() = None;
    }
}

impl Default for IpBlocklist {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_LIST: &str = "\
1.0.164.165
1.1.179.83
1.2.164.188
# comment line
192.168.1.1

invalid-line
10.0.0.1
";

    #[test]
    fn test_load_from_text() {
        let bl = IpBlocklist::new();
        let count = bl.load_from_text(SAMPLE_LIST);
        assert_eq!(count, 5);
        assert!(bl.is_enabled());
    }

    #[test]
    fn test_is_blocked() {
        let bl = IpBlocklist::new();
        bl.load_from_text(SAMPLE_LIST);
        assert!(bl.is_blocked_str("1.0.164.165"));
        assert!(bl.is_blocked_str("10.0.0.1"));
        assert!(!bl.is_blocked_str("8.8.8.8"));
    }

    #[test]
    fn test_disabled_blocklist_passes_all() {
        let bl = IpBlocklist::new();
        bl.load_from_text(SAMPLE_LIST);
        bl.set_enabled(false);
        assert!(!bl.is_blocked_str("1.0.164.165"));
    }

    #[test]
    fn test_empty_blocklist() {
        let bl = IpBlocklist::new();
        assert!(!bl.is_enabled());
        assert!(!bl.is_blocked_str("1.0.164.165"));
        assert_eq!(bl.len(), 0);
        assert!(bl.is_empty());
    }

    #[test]
    fn test_clear() {
        let bl = IpBlocklist::new();
        bl.load_from_text(SAMPLE_LIST);
        assert_eq!(bl.len(), 5);
        bl.clear();
        assert_eq!(bl.len(), 0);
        assert!(!bl.is_enabled());
    }

    #[test]
    fn a_failed_load_is_recorded_beside_the_list_it_kept_and_a_load_clears_it() {
        let bl = IpBlocklist::new();
        assert_eq!(bl.last_load_failure(), None);
        bl.load_from_text(SAMPLE_LIST);
        let failure = LoadFailure {
            class: "too_large",
            message: "the blocklist source is larger than the cap".into(),
        };
        bl.record_load_failure(failure.clone());
        assert_eq!(bl.last_load_failure(), Some(failure));
        assert_eq!(bl.len(), 5, "the list in place stays");
        assert!(bl.is_blocked_str("10.0.0.1"));
        bl.load_from_text("192.0.2.1");
        assert_eq!(bl.last_load_failure(), None);
    }

    #[test]
    fn the_parser_and_the_loader_read_a_list_the_same_way() {
        let parsed = parse_addresses(SAMPLE_LIST);
        let bl = IpBlocklist::new();
        assert_eq!(bl.load_from_text(SAMPLE_LIST), parsed.len());
        assert!(parsed.iter().all(|ip| bl.is_blocked(ip)));
        assert!(parse_addresses("<html>\n# not a list\n10.0.0.0/8\n").is_empty());
    }

    #[test]
    fn a_load_stamps_its_time_a_toggle_keeps_it_and_a_clear_drops_it() {
        let bl = IpBlocklist::new();
        assert_eq!(bl.loaded_at(), None);
        let before = Utc::now();
        bl.load_from_text(SAMPLE_LIST);
        let loaded = bl.loaded_at().expect("a load stamps its time");
        assert!(loaded >= before);
        bl.set_enabled(false);
        assert_eq!(bl.loaded_at(), Some(loaded));
        bl.clear();
        assert_eq!(bl.loaded_at(), None);
    }

    #[test]
    fn test_skips_comments_and_blanks() {
        let bl = IpBlocklist::new();
        let text = "# header\n\n1.2.3.4\n# another comment\n5.6.7.8\n\n";
        let count = bl.load_from_text(text);
        assert_eq!(count, 2);
    }

    #[test]
    fn test_skips_invalid_lines() {
        let bl = IpBlocklist::new();
        let text = "1.2.3.4\nnot-an-ip\n999.999.999.999\n5.6.7.8";
        let count = bl.load_from_text(text);
        assert_eq!(count, 2);
    }

    #[test]
    fn test_ipv6_supported() {
        let bl = IpBlocklist::new();
        let text = "1.2.3.4\n::1\nfe80::1";
        let count = bl.load_from_text(text);
        assert_eq!(count, 3);
        assert!(bl.is_blocked_str("::1"));
    }

    #[test]
    fn test_is_blocked_with_parsed_ip() {
        let bl = IpBlocklist::new();
        bl.load_from_text("192.168.1.1");
        let ip: IpAddr = "192.168.1.1"
            .parse()
            .expect("test setup: literal IP parses");
        assert!(bl.is_blocked(&ip));
    }

    #[test]
    fn test_reload_replaces_list() {
        let bl = IpBlocklist::new();
        bl.load_from_text("1.2.3.4");
        assert!(bl.is_blocked_str("1.2.3.4"));

        bl.load_from_text("5.6.7.8");
        assert!(!bl.is_blocked_str("1.2.3.4"));
        assert!(bl.is_blocked_str("5.6.7.8"));
    }

    #[test]
    fn test_cidr_entries_are_skipped() {
        // CIDR notation is not supported; entries like "10.0.0.0/8" are skipped
        let bl = IpBlocklist::new();
        let text = "10.0.0.0/8\n192.168.1.1";
        let count = bl.load_from_text(text);
        assert_eq!(count, 1);
        assert!(bl.is_blocked_str("192.168.1.1"));
        assert!(!bl.is_blocked_str("10.0.0.1"));
    }

    #[test]
    fn test_ipv4_and_ipv6_mixed() {
        let bl = IpBlocklist::new();
        let text = "192.168.1.1\n::1\nfe80::1\n10.0.0.1\n2001:db8::1";
        let count = bl.load_from_text(text);
        assert_eq!(count, 5);
        assert!(bl.is_blocked_str("192.168.1.1"));
        assert!(bl.is_blocked_str("10.0.0.1"));
        assert!(bl.is_blocked_str("::1"));
        assert!(bl.is_blocked_str("fe80::1"));
        assert!(bl.is_blocked_str("2001:db8::1"));
    }

    #[test]
    fn test_lookup_miss() {
        let bl = IpBlocklist::new();
        bl.load_from_text("1.2.3.4\n5.6.7.8");
        assert!(!bl.is_blocked_str("9.9.9.9"));
        assert!(!bl.is_blocked_str("255.255.255.255"));
        assert!(!bl.is_blocked_str("::2"));
    }

    #[test]
    fn test_enable_disable_toggle() {
        let bl = IpBlocklist::new();
        bl.load_from_text("1.2.3.4");
        assert!(bl.is_enabled());
        assert!(bl.is_blocked_str("1.2.3.4"));

        bl.set_enabled(false);
        assert!(!bl.is_enabled());
        assert!(!bl.is_blocked_str("1.2.3.4"));

        bl.set_enabled(true);
        assert!(bl.is_enabled());
        assert!(bl.is_blocked_str("1.2.3.4"));
    }

    #[test]
    fn test_empty_blocklist_not_enabled() {
        let bl = IpBlocklist::new();
        assert!(!bl.is_enabled());
        assert_eq!(bl.len(), 0);
        assert!(bl.is_empty());
        assert!(!bl.is_blocked_str("1.2.3.4"));
        // IpAddr lookup should also return false
        let ip: IpAddr = "1.2.3.4".parse().expect("test setup: literal IP parses");
        assert!(!bl.is_blocked(&ip));
    }

    #[test]
    fn test_invalid_entries_skipped_gracefully() {
        let bl = IpBlocklist::new();
        let text = "not-an-ip\n999.999.999.999\nabc::xyz\n1.2.3.4\nhello world";
        let count = bl.load_from_text(text);
        assert_eq!(count, 1);
        assert!(bl.is_blocked_str("1.2.3.4"));
    }

    #[test]
    fn test_large_list_performance() {
        let bl = IpBlocklist::new();
        // Generate 100k IPs
        let mut text = String::new();
        for i in 0..100u32 {
            for j in 0..255u32 {
                for k in 0..4u32 {
                    text.push_str(&format!("{i}.{j}.{k}.1\n"));
                }
            }
        }
        let count = bl.load_from_text(&text);
        assert!(count > 90_000);

        // The claim is that a lookup does not grow with the list. An
        // absolute bound measured the machine instead: a loaded CI runner
        // in a debug build crossed 1000 ns on a correct implementation.
        // So the large list is timed against a one-entry list, side by
        // side on the same machine, and only a lookup that scales with
        // the list (a linear scan is ~100 000 times slower) fails.
        let small = IpBlocklist::new();
        small.load_from_text("50.128.2.1\n");
        let per_lookup = |list: &IpBlocklist| {
            (0..5)
                .map(|_| {
                    let start = std::time::Instant::now();
                    for _ in 0..10_000 {
                        std::hint::black_box(list.is_blocked_str("50.128.2.1"));
                    }
                    start.elapsed().as_nanos() / 10_000
                })
                .min()
                .expect("five rounds")
                .max(1)
        };
        let small_ns = per_lookup(&small);
        let large_ns = per_lookup(&bl);
        assert!(
            large_ns < small_ns * 50,
            "lookup scales with the list: {large_ns}ns on 100k entries against {small_ns}ns on one"
        );
    }
}
