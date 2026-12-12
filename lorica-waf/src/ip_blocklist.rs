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
use parking_lot::{Mutex, RwLock};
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
    listed_addresses(text).collect()
}

/// [`parse_addresses`], stopping past `max` distinct addresses: `None`
/// when the list holds more than `max`.
///
/// A byte cap alone does not bound the set: short IPv6 forms put about
/// three times as many addresses in a byte as IPv4 lines do.
pub fn parse_addresses_up_to(text: &str, max: usize) -> Option<HashSet<IpAddr>> {
    let mut set = HashSet::new();
    for address in listed_addresses(text) {
        set.insert(address);
        if set.len() > max {
            return None;
        }
    }
    Some(set)
}

fn listed_addresses(text: &str) -> impl Iterator<Item = IpAddr> + '_ {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.parse::<IpAddr>().ok())
}

/// What a load started with [`IpBlocklist::begin_load`] did with the
/// list it fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadOutcome {
    /// The list is in place; it holds this many addresses.
    Loaded(usize),
    /// The blocklist was turned on or off, or its origin moved, while
    /// the list was being fetched: the list in place stays, and the
    /// load that the change started is the one that counts.
    Superseded,
}

/// Where a fetched list comes from and what its loader left out of it:
/// the URL fetched, and the networks no listed address inside of which
/// is kept (the node's trusted proxies and PROXY protocol peers).
///
/// A list is installed only under the origin it was fetched for. Both
/// halves count: a list fetched before the operator declared the load
/// balancer trusted still holds the load balancer's address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListOrigin {
    url: String,
    protected: Vec<String>,
}

impl ListOrigin {
    /// The origin of a list fetched from `url` with the addresses inside
    /// `protected` left out. The networks are compared as a set, in their
    /// text form: give them canonical (`192.0.2.0/24`, not
    /// `192.0.2.7/24`).
    pub fn new<N: ToString>(url: &str, protected: impl IntoIterator<Item = N>) -> Self {
        let mut protected: Vec<String> = protected.into_iter().map(|net| net.to_string()).collect();
        protected.sort_unstable();
        protected.dedup();
        Self {
            url: url.to_string(),
            protected,
        }
    }

    /// The URL fetched.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The networks left out, sorted.
    pub fn protected(&self) -> &[String] {
        &self.protected
    }
}

/// A load in flight: what it fetches, and the state of the blocklist
/// when it started. Handed back to [`IpBlocklist::install`] and
/// [`IpBlocklist::record_failure`], which refuse it once the blocklist
/// has moved on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadTicket {
    generation: u64,
    origin: ListOrigin,
}

/// What a fetch result must still match to be installed: bumped by a
/// toggle and by a change of origin.
#[derive(Debug, Default)]
struct Fence {
    generation: u64,
    origin: Option<ListOrigin>,
}

/// The list in place, as the observers of installs see it
/// ([`IpBlocklist::observe_loads`]).
#[derive(Debug, Clone, Copy)]
pub struct InstalledList<'a> {
    /// The addresses enforced.
    pub addresses: &'a HashSet<IpAddr>,
    /// What the list was fetched for; `None` for a list not fetched by
    /// this process (a worker's copy from its supervisor) and before the
    /// first load.
    pub origin: Option<&'a ListOrigin>,
    /// When the list was loaded, `None` before the first load
    /// ([`IpBlocklist::loaded_at`]).
    pub loaded_at: Option<DateTime<Utc>>,
    /// How many listed addresses the loader left out
    /// ([`IpBlocklist::excluded_count`]).
    pub excluded: usize,
}

/// Called with the new list on every install, under the list's write
/// lock, so two installs reach it in the order they were made.
type InstallObserver = Box<dyn Fn(&InstalledList<'_>) + Send + Sync>;

/// The list in place and what describes it, changed together.
#[derive(Debug, Default)]
struct Installed {
    origin: Option<ListOrigin>,
    loaded_at: Option<DateTime<Utc>>,
    excluded: usize,
}

/// Thread-safe IP blocklist with O(1) lookup.
///
/// Backed by a `HashSet<IpAddr>` so both IPv4 and IPv6 are supported.
/// CIDR ranges are not expanded - callers must feed individual host
/// addresses. The `enabled` flag lets the blocklist be toggled at
/// runtime without dropping the loaded set; loading a list never turns
/// it on.
pub struct IpBlocklist {
    ips: RwLock<HashSet<IpAddr>>,
    enabled: RwLock<bool>,
    fence: Mutex<Fence>,
    last_failure: RwLock<Option<LoadFailure>>,
    installed: RwLock<Installed>,
    observers: RwLock<Vec<InstallObserver>>,
}

impl IpBlocklist {
    /// Create an empty blocklist.
    pub fn new() -> Self {
        Self {
            ips: RwLock::new(HashSet::new()),
            enabled: RwLock::new(false),
            fence: Mutex::new(Fence::default()),
            last_failure: RwLock::new(None),
            installed: RwLock::new(Installed::default()),
            observers: RwLock::new(Vec::new()),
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

    /// Load IPs from plain text, read by [`parse_addresses`], as
    /// [`Self::load_addresses`] does. Returns the number of unique IPs
    /// loaded.
    pub fn load_from_text(&self, text: &str) -> usize {
        self.load_addresses(parse_addresses(text))
    }

    /// Replace the list with `set` atomically and clear the last load
    /// failure, whatever loads are in flight. The enable flag is left
    /// as it is. Returns the number of addresses.
    ///
    /// For a list that is not fetched here: the copy a worker receives
    /// from its supervisor. A fetch goes through [`Self::begin_load`]
    /// and [`Self::install`].
    pub fn load_addresses(&self, set: HashSet<IpAddr>) -> usize {
        self.replace(set, 0, None, Utc::now())
    }

    /// Start a load for `origin`: the ticket [`Self::install`] and
    /// [`Self::record_failure`] check the outcome against.
    pub fn begin_load(&self, origin: &ListOrigin) -> LoadTicket {
        LoadTicket {
            generation: self.fence.lock().generation,
            origin: origin.clone(),
        }
    }

    /// Install `set`, fetched under `ticket`, unless the blocklist was
    /// toggled or its origin moved since the ticket was taken, or the
    /// ticket names another origin than the current one. `excluded` is
    /// how many addresses the source listed that the loader left out
    /// ([`Self::excluded_count`]).
    ///
    /// Without this check a fetch that started before an operator turned
    /// the blocklist off turned it back on when it landed, one from a
    /// source the operator had just replaced overwrote the new source's
    /// list for a whole interval, and one that started before the
    /// operator declared a proxy trusted installed a list that blocks it.
    pub fn install(
        &self,
        ticket: &LoadTicket,
        set: HashSet<IpAddr>,
        excluded: usize,
    ) -> LoadOutcome {
        let fence = self.fence.lock();
        if !Self::still_current(&fence, ticket) {
            return LoadOutcome::Superseded;
        }
        LoadOutcome::Loaded(self.replace(set, excluded, Some(ticket.origin.clone()), Utc::now()))
    }

    /// Install a list loaded at `loaded_at` and kept since (a node's
    /// last list, read back at start), under the same check as
    /// [`Self::install`], and only while no list was loaded: anything a
    /// fetch brings is newer. The list keeps its load time, so its age
    /// is what the status reports.
    pub fn install_saved(
        &self,
        ticket: &LoadTicket,
        set: HashSet<IpAddr>,
        excluded: usize,
        loaded_at: DateTime<Utc>,
    ) -> LoadOutcome {
        let fence = self.fence.lock();
        if !Self::still_current(&fence, ticket) || self.loaded_at().is_some() {
            return LoadOutcome::Superseded;
        }
        LoadOutcome::Loaded(self.replace(set, excluded, Some(ticket.origin.clone()), loaded_at))
    }

    /// Record that the load under `ticket` failed, unless the blocklist
    /// has moved on since, so a failure of the old source is not
    /// reported against the new one. The list in place stays; the next
    /// successful load clears the failure. Returns whether it was
    /// recorded.
    pub fn record_failure(&self, ticket: &LoadTicket, failure: LoadFailure) -> bool {
        let fence = self.fence.lock();
        if !Self::still_current(&fence, ticket) {
            return false;
        }
        *self.last_failure.write() = Some(failure);
        true
    }

    fn still_current(fence: &Fence, ticket: &LoadTicket) -> bool {
        fence.generation == ticket.generation
            && fence
                .origin
                .as_ref()
                .is_none_or(|origin| *origin == ticket.origin)
    }

    fn replace(
        &self,
        set: HashSet<IpAddr>,
        excluded: usize,
        origin: Option<ListOrigin>,
        loaded_at: DateTime<Utc>,
    ) -> usize {
        let count = set.len();
        {
            let mut ips = self.ips.write();
            *ips = set;
            let mut installed = self.installed.write();
            *installed = Installed {
                origin,
                loaded_at: Some(loaded_at),
                excluded,
            };
            let list = Self::described(&ips, &installed);
            for observer in self.observers.read().iter() {
                observer(&list);
            }
        }
        *self.last_failure.write() = None;
        info!(count = count, excluded, "IP blocklist loaded");
        count
    }

    fn described<'a>(ips: &'a HashSet<IpAddr>, installed: &'a Installed) -> InstalledList<'a> {
        InstalledList {
            addresses: ips,
            origin: installed.origin.as_ref(),
            loaded_at: installed.loaded_at,
            excluded: installed.excluded,
        }
    }

    /// Have `observer` called with the list on every load from now on,
    /// and once now with the list in place.
    ///
    /// For a supervisor, which hands the list it enforces to its
    /// workers, and for the process that keeps the node's list across
    /// restarts. The observer runs under the list's write lock, so it
    /// sees loads in the order they were made and must not call back
    /// into this blocklist.
    pub fn observe_loads(&self, observer: impl Fn(&InstalledList<'_>) + Send + Sync + 'static) {
        let ips = self.ips.write();
        {
            let installed = self.installed.read();
            observer(&Self::described(&ips, &installed));
        }
        self.observers.write().push(Box::new(observer));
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
        self.installed.read().loaded_at
    }

    /// How many addresses the source of the list in place listed that
    /// its loader left out, because blocking them would cut the node
    /// off from itself or from what is in front of it.
    pub fn excluded_count(&self) -> usize {
        self.installed.read().excluded
    }

    /// Enable or disable the blocklist. A change of state supersedes the
    /// loads in flight ([`LoadOutcome::Superseded`]); setting the state
    /// it already has does not.
    pub fn set_enabled(&self, enabled: bool) {
        let mut fence = self.fence.lock();
        let mut current = self.enabled.write();
        if *current != enabled {
            *current = enabled;
            fence.generation += 1;
        }
    }

    /// Record the origin the list is fetched for: its URL and the
    /// networks left out of it. A different origin than the one recorded
    /// supersedes the loads in flight, and a load for any other origin
    /// is refused from then on.
    pub fn set_source(&self, origin: &ListOrigin) {
        let mut fence = self.fence.lock();
        if fence.origin.as_ref() != Some(origin) {
            fence.origin = Some(origin.clone());
            fence.generation += 1;
        }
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
        self.set_enabled(false);
        let mut ips = self.ips.write();
        ips.clear();
        *self.installed.write() = Installed::default();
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

    const FEED: &str = "https://feed.example.com/v4.txt";
    const MIRROR: &str = "https://mirror.example.com/v4.txt";

    /// The origin of a list fetched from `url`, nothing protected.
    fn origin(url: &str) -> ListOrigin {
        ListOrigin::new(url, Vec::<String>::new())
    }

    const SAMPLE_LIST: &str = "\
1.0.164.165
1.1.179.83
1.2.164.188
# comment line
192.168.1.1

invalid-line
10.0.0.1
";

    /// A blocklist turned on, holding `text`.
    fn enabled_with(text: &str) -> IpBlocklist {
        let bl = IpBlocklist::new();
        bl.set_enabled(true);
        bl.load_from_text(text);
        bl
    }

    #[test]
    fn test_load_from_text() {
        let bl = IpBlocklist::new();
        let count = bl.load_from_text(SAMPLE_LIST);
        assert_eq!(count, 5);
        assert!(!bl.is_enabled(), "loading a list never turns it on");
    }

    #[test]
    fn test_is_blocked() {
        let bl = enabled_with(SAMPLE_LIST);
        assert!(bl.is_blocked_str("1.0.164.165"));
        assert!(bl.is_blocked_str("10.0.0.1"));
        assert!(!bl.is_blocked_str("8.8.8.8"));
    }

    #[test]
    fn test_disabled_blocklist_passes_all() {
        let bl = enabled_with(SAMPLE_LIST);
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
        let bl = enabled_with(SAMPLE_LIST);
        assert_eq!(bl.len(), 5);
        bl.clear();
        assert_eq!(bl.len(), 0);
        assert!(!bl.is_enabled());
    }

    #[test]
    fn a_failed_load_is_recorded_beside_the_list_it_kept_and_a_load_clears_it() {
        let bl = enabled_with(SAMPLE_LIST);
        assert_eq!(bl.last_load_failure(), None);
        let failure = LoadFailure {
            class: "too_large",
            message: "the blocklist source is larger than the cap".into(),
        };
        assert!(bl.record_failure(&bl.begin_load(&origin(FEED)), failure.clone()));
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
        bl.set_enabled(true);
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
        bl.set_enabled(true);
        let text = "1.2.3.4\n::1\nfe80::1";
        let count = bl.load_from_text(text);
        assert_eq!(count, 3);
        assert!(bl.is_blocked_str("::1"));
    }

    #[test]
    fn test_is_blocked_with_parsed_ip() {
        let bl = enabled_with("192.168.1.1");
        let ip: IpAddr = "192.168.1.1"
            .parse()
            .expect("test setup: literal IP parses");
        assert!(bl.is_blocked(&ip));
    }

    #[test]
    fn test_reload_replaces_list() {
        let bl = enabled_with("1.2.3.4");
        assert!(bl.is_blocked_str("1.2.3.4"));

        bl.load_from_text("5.6.7.8");
        assert!(!bl.is_blocked_str("1.2.3.4"));
        assert!(bl.is_blocked_str("5.6.7.8"));
    }

    #[test]
    fn test_cidr_entries_are_skipped() {
        // CIDR notation is not supported; entries like "10.0.0.0/8" are skipped
        let bl = IpBlocklist::new();
        bl.set_enabled(true);
        let text = "10.0.0.0/8\n192.168.1.1";
        let count = bl.load_from_text(text);
        assert_eq!(count, 1);
        assert!(bl.is_blocked_str("192.168.1.1"));
        assert!(!bl.is_blocked_str("10.0.0.1"));
    }

    #[test]
    fn test_ipv4_and_ipv6_mixed() {
        let bl = IpBlocklist::new();
        bl.set_enabled(true);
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
        let bl = enabled_with("1.2.3.4\n5.6.7.8");
        assert!(!bl.is_blocked_str("9.9.9.9"));
        assert!(!bl.is_blocked_str("255.255.255.255"));
        assert!(!bl.is_blocked_str("::2"));
    }

    #[test]
    fn test_enable_disable_toggle() {
        let bl = enabled_with("1.2.3.4");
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
        bl.set_enabled(true);
        let text = "not-an-ip\n999.999.999.999\nabc::xyz\n1.2.3.4\nhello world";
        let count = bl.load_from_text(text);
        assert_eq!(count, 1);
        assert!(bl.is_blocked_str("1.2.3.4"));
    }

    #[test]
    fn test_large_list_performance() {
        let bl = IpBlocklist::new();
        bl.set_enabled(true);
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
        let small = enabled_with("50.128.2.1\n");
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

    /// A fetch that started before a toggle lands after it: it neither
    /// turns the blocklist back on nor replaces the list (finding 1).
    #[test]
    fn a_fetch_that_started_before_a_toggle_is_not_installed() {
        let bl = enabled_with("192.0.2.1\n");
        bl.set_source(&origin(FEED));
        let in_flight = bl.begin_load(&origin(FEED));
        bl.set_enabled(false);
        assert_eq!(
            bl.install(&in_flight, parse_addresses("192.0.2.2\n"), 0),
            LoadOutcome::Superseded
        );
        assert!(!bl.is_enabled(), "the operator's off stands");
        bl.set_enabled(true);
        assert_eq!(
            bl.install(&in_flight, parse_addresses("192.0.2.2\n"), 0),
            LoadOutcome::Superseded,
            "turned back on is a new state, not the one the fetch started in"
        );
        assert!(bl.is_blocked_str("192.0.2.1"), "the list in place stays");
        assert!(!bl.is_blocked_str("192.0.2.2"));

        let failure = LoadFailure {
            class: "timeout",
            message: "late".into(),
        };
        assert!(!bl.record_failure(&in_flight, failure));
        assert_eq!(bl.last_load_failure(), None);

        let fresh = bl.begin_load(&origin(FEED));
        assert_eq!(
            bl.install(&fresh, parse_addresses("192.0.2.3\n"), 0),
            LoadOutcome::Loaded(1)
        );
    }

    /// A setting the blocklist already has moves nothing: a reload that
    /// re-applies the stored state does not throw away the fetch the
    /// toggle that triggered it started.
    #[test]
    fn re_applying_the_same_state_keeps_the_fetch_in_flight() {
        let bl = IpBlocklist::new();
        bl.set_enabled(true);
        bl.set_source(&origin(FEED));
        let in_flight = bl.begin_load(&origin(FEED));
        bl.set_enabled(true);
        bl.set_source(&origin(FEED));
        assert_eq!(
            bl.install(&in_flight, parse_addresses("192.0.2.1\n"), 0),
            LoadOutcome::Loaded(1)
        );
    }

    /// The old source's list landing after the source moved is dropped,
    /// and a fetch from a source that is not the current one is refused
    /// outright (finding 1).
    #[test]
    fn a_list_from_a_source_that_is_no_longer_current_is_not_installed() {
        let bl = enabled_with("192.0.2.1\n");
        bl.set_source(&origin(FEED));
        let old = bl.begin_load(&origin(FEED));
        bl.set_source(&origin(MIRROR));
        let new = bl.begin_load(&origin(MIRROR));
        assert_eq!(
            bl.install(&new, parse_addresses("198.51.100.1\n"), 0),
            LoadOutcome::Loaded(1)
        );
        assert_eq!(
            bl.install(&old, parse_addresses("192.0.2.9\n"), 0),
            LoadOutcome::Superseded
        );
        assert!(bl.is_blocked_str("198.51.100.1"));
        assert_eq!(
            bl.install(
                &bl.begin_load(&origin(FEED)),
                parse_addresses("192.0.2.9\n"),
                0
            ),
            LoadOutcome::Superseded,
            "a ticket for another source than the current one"
        );
    }

    #[test]
    fn the_address_cap_counts_distinct_addresses() {
        let text = "192.0.2.1\n192.0.2.1\n192.0.2.2\n";
        assert_eq!(parse_addresses_up_to(text, 2).map(|set| set.len()), Some(2));
        assert_eq!(parse_addresses_up_to(text, 1), None);
    }

    #[test]
    fn an_install_reports_what_it_left_out_and_reaches_the_observer_in_order() {
        let bl = enabled_with("192.0.2.1\n");
        let seen = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let observed = std::sync::Arc::clone(&seen);
        bl.observe_loads(move |list| observed.lock().push(list.addresses.len()));
        assert_eq!(*seen.lock(), vec![1], "the list in place, at once");
        bl.install(
            &bl.begin_load(&origin(FEED)),
            parse_addresses("192.0.2.1\n192.0.2.2\n"),
            3,
        );
        assert_eq!(bl.excluded_count(), 3);
        bl.load_from_text("192.0.2.5\n");
        assert_eq!(bl.excluded_count(), 0);
        assert_eq!(*seen.lock(), vec![1, 2, 1]);
    }

    /// A fetch that started before the operator declared a proxy trusted
    /// lands after it: its list may hold the proxy, so it is not
    /// installed, though the URL did not move (finding V1-2).
    #[test]
    fn a_fetch_that_started_before_a_change_of_protected_networks_is_not_installed() {
        let bl = enabled_with("192.0.2.1\n");
        let before = ListOrigin::new(FEED, Vec::<String>::new());
        bl.set_source(&before);
        let in_flight = bl.begin_load(&before);
        let after = ListOrigin::new(FEED, ["203.0.113.0/24"]);
        bl.set_source(&after);
        assert_eq!(
            bl.install(&in_flight, parse_addresses("203.0.113.5\n"), 0),
            LoadOutcome::Superseded
        );
        assert!(
            !bl.is_blocked_str("203.0.113.5"),
            "the load balancer stays reachable"
        );
        assert_eq!(
            bl.install(&bl.begin_load(&after), parse_addresses("192.0.2.9\n"), 0),
            LoadOutcome::Loaded(1)
        );
    }

    #[test]
    fn an_origin_compares_its_networks_as_a_set() {
        assert_eq!(
            ListOrigin::new(
                FEED,
                ["198.51.100.0/24", "203.0.113.0/24", "203.0.113.0/24"]
            ),
            ListOrigin::new(FEED, ["203.0.113.0/24", "198.51.100.0/24"])
        );
        assert_ne!(
            ListOrigin::new(FEED, ["203.0.113.0/24"]),
            ListOrigin::new(MIRROR, ["203.0.113.0/24"])
        );
    }

    /// A list kept from before a restart goes in with its own load time,
    /// for its origin only, and never over a list a fetch already
    /// installed.
    #[test]
    fn a_saved_list_installs_with_its_age_only_before_any_load() {
        let bl = IpBlocklist::new();
        bl.set_enabled(true);
        bl.set_source(&origin(FEED));
        let saved_at = Utc::now() - chrono::Duration::hours(3);
        assert_eq!(
            bl.install_saved(
                &bl.begin_load(&origin(MIRROR)),
                parse_addresses("192.0.2.1\n"),
                0,
                saved_at
            ),
            LoadOutcome::Superseded,
            "saved for another origin"
        );
        assert_eq!(
            bl.install_saved(
                &bl.begin_load(&origin(FEED)),
                parse_addresses("192.0.2.1\n"),
                2,
                saved_at
            ),
            LoadOutcome::Loaded(1)
        );
        assert_eq!(bl.loaded_at(), Some(saved_at));
        assert_eq!(bl.excluded_count(), 2);
        assert_eq!(
            bl.install_saved(
                &bl.begin_load(&origin(FEED)),
                parse_addresses("192.0.2.2\n"),
                0,
                saved_at
            ),
            LoadOutcome::Superseded,
            "a list is in place"
        );
    }

    #[test]
    fn an_observer_sees_the_origin_and_the_age_of_each_list() {
        let bl = IpBlocklist::new();
        let seen = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let observed = std::sync::Arc::clone(&seen);
        bl.observe_loads(move |list| {
            observed
                .lock()
                .push((list.origin.cloned(), list.loaded_at.is_some()))
        });
        bl.set_source(&origin(FEED));
        bl.install(
            &bl.begin_load(&origin(FEED)),
            parse_addresses("192.0.2.1\n"),
            0,
        );
        bl.load_from_text("192.0.2.2\n");
        assert_eq!(
            *seen.lock(),
            vec![(None, false), (Some(origin(FEED)), true), (None, true)]
        );
    }
}
