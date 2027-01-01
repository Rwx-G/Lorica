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
//! the default source. A node may fetch several (issue #88): each keeps
//! its own list, its age and its last failure, and what is enforced is
//! the union of them, so a source that fails takes away nothing it
//! brought and hides behind none of the others.
//! Lookup is O(1) via HashSet. Thread-safe with RwLock for hot-reload.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use parking_lot::{Mutex, RwLock};
use tracing::info;

/// Why the last attempt to load a source failed, as its loader
/// classified it. The addresses the source brought before stay.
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

/// What a load started with [`IpBlocklist::begin_load`] did with what it
/// fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadOutcome {
    /// The load was taken; the blocklist holds this many addresses. Which
    /// sources failed is in [`IpBlocklist::sources`].
    Loaded(usize),
    /// The blocklist was turned on or off, or its origin moved, while
    /// the list was being fetched: the list in place stays, and the
    /// load that the change started is the one that counts.
    Superseded,
}

/// Where the lists come from and what their loader left out of them: the
/// URLs fetched, and the networks no listed address inside of which is
/// kept (the node's trusted proxies and PROXY protocol peers).
///
/// A load is installed only under the origin it was fetched for. Both
/// halves count: a list fetched before the operator declared the load
/// balancer trusted still holds the load balancer's address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListOrigin {
    urls: Vec<String>,
    protected: Vec<String>,
}

impl ListOrigin {
    /// The origin of lists fetched from `urls` with the addresses inside
    /// `protected` left out. The URLs keep their order, which decides who
    /// is served first under the address cap. The networks are compared
    /// as a set, in their text form: give them canonical (`192.0.2.0/24`,
    /// not `192.0.2.7/24`).
    pub fn new<U: ToString, N: ToString>(
        urls: impl IntoIterator<Item = U>,
        protected: impl IntoIterator<Item = N>,
    ) -> Self {
        let mut protected: Vec<String> = protected.into_iter().map(|net| net.to_string()).collect();
        protected.sort_unstable();
        protected.dedup();
        Self {
            urls: urls.into_iter().map(|url| url.to_string()).collect(),
            protected,
        }
    }

    /// The URLs fetched, in order.
    pub fn urls(&self) -> &[String] {
        &self.urls
    }

    /// The networks left out, sorted.
    pub fn protected(&self) -> &[String] {
        &self.protected
    }
}

/// The addresses one source brought.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceAddresses {
    /// The addresses kept.
    pub addresses: Arc<HashSet<IpAddr>>,
    /// How many the source listed that were left out.
    pub excluded: usize,
    /// When they were fetched.
    pub loaded_at: DateTime<Utc>,
}

/// One source of the blocklist: what it brought and how its last fetch
/// went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceList {
    /// The URL fetched.
    pub url: String,
    /// What its last successful fetch brought, `None` before one.
    pub list: Option<SourceAddresses>,
    /// Why its last fetch failed, `None` once one succeeded.
    pub last_failure: Option<LoadFailure>,
}

/// What an install holds the addresses to.
pub struct InstallRules<'a> {
    /// The most distinct addresses enforced, every source together.
    pub max_addresses: usize,
    /// Recorded on a source whose addresses would pass
    /// [`Self::max_addresses`] once added to those of the sources before
    /// it. What it brought before stays when that fits.
    pub past_max: LoadFailure,
    /// Whether an address stays off the blocklist. The lists fetched are
    /// already without those; this is asked of a list kept from before a
    /// change of protected networks.
    pub never_blocked: &'a dyn Fn(&IpAddr) -> bool,
}

/// A load in flight: what it fetches, and the state of the blocklist
/// when it started. Handed back to [`IpBlocklist::install`], which refuses
/// it once the blocklist has moved on.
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
    /// The addresses enforced, every source together.
    pub addresses: &'a HashSet<IpAddr>,
    /// What the list was fetched for; `None` for a list not fetched by
    /// this process (a worker's copy from its supervisor) and before the
    /// first load.
    pub origin: Option<&'a ListOrigin>,
    /// The sources, in the order of [`ListOrigin::urls`]. Empty when
    /// `origin` is `None`.
    pub sources: &'a [SourceList],
}

impl SourceAddresses {
    /// `addresses`, fetched now, `excluded` more left out.
    pub fn fetched(addresses: HashSet<IpAddr>, excluded: usize) -> Self {
        Self {
            addresses: Arc::new(addresses),
            excluded,
            loaded_at: Utc::now(),
        }
    }

    /// This list less the addresses `never_blocked` names, counted as
    /// left out.
    fn without(self, never_blocked: &dyn Fn(&IpAddr) -> bool) -> Self {
        let (addresses, removed) = without(&self.addresses, never_blocked);
        Self {
            addresses,
            excluded: self.excluded + removed,
            loaded_at: self.loaded_at,
        }
    }
}

/// `set` less the addresses `never_blocked` names, and how many that was.
fn without(
    set: &Arc<HashSet<IpAddr>>,
    never_blocked: &dyn Fn(&IpAddr) -> bool,
) -> (Arc<HashSet<IpAddr>>, usize) {
    let removed = set.iter().filter(|ip| never_blocked(ip)).count();
    if removed == 0 {
        return (Arc::clone(set), 0);
    }
    let kept = set
        .iter()
        .copied()
        .filter(|ip| !never_blocked(ip))
        .collect();
    (Arc::new(kept), removed)
}

/// The addresses of several sources together, built one source at a
/// time. The first set is shared, not copied, until a second one comes.
#[derive(Default)]
struct Union(Option<Arc<HashSet<IpAddr>>>);

impl Union {
    /// Add `set`, unless that would make more than `max` addresses.
    /// Returns whether it was added.
    fn add(&mut self, set: &Arc<HashSet<IpAddr>>, max: usize) -> bool {
        let Some(union) = self.0.as_mut() else {
            if set.len() > max {
                return false;
            }
            self.0 = Some(Arc::clone(set));
            return true;
        };
        let new = set.iter().filter(|ip| !union.contains(ip)).count();
        if union.len() + new > max {
            return false;
        }
        if new > 0 {
            Arc::make_mut(union).extend(set.iter().copied());
        }
        true
    }

    fn into_set(self) -> Arc<HashSet<IpAddr>> {
        self.0.unwrap_or_default()
    }
}

/// Called with the new list on every install, under the list's write
/// lock, so two installs reach it in the order they were made.
type InstallObserver = Box<dyn Fn(&InstalledList<'_>) + Send + Sync>;

/// The sources of the list in place and its age, changed together.
#[derive(Debug, Default)]
struct Installed {
    origin: Option<ListOrigin>,
    loaded_at: Option<DateTime<Utc>>,
    sources: Vec<SourceList>,
}

/// Thread-safe IP blocklist with O(1) lookup.
///
/// Backed by a `HashSet<IpAddr>` so both IPv4 and IPv6 are supported.
/// CIDR ranges are not expanded - callers must feed individual host
/// addresses. The `enabled` flag lets the blocklist be toggled at
/// runtime without dropping the loaded set; loading a list never turns
/// it on.
pub struct IpBlocklist {
    /// Shared with the one source that has a list when there is only
    /// one, so a single source is held once.
    ips: RwLock<Arc<HashSet<IpAddr>>>,
    enabled: RwLock<bool>,
    fence: Mutex<Fence>,
    /// Held by whoever builds a new list from the one in place, so two
    /// loads do not each keep what the other replaces. Taken before
    /// every other lock.
    merging: Mutex<()>,
    installed: RwLock<Installed>,
    observers: RwLock<Vec<InstallObserver>>,
}

impl IpBlocklist {
    /// Create an empty blocklist.
    pub fn new() -> Self {
        Self {
            ips: RwLock::new(Arc::new(HashSet::new())),
            enabled: RwLock::new(false),
            fence: Mutex::new(Fence::default()),
            merging: Mutex::new(()),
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

    /// Replace the list with `set` atomically and forget the sources,
    /// whatever loads are in flight. The enable flag is left as it is.
    /// Returns the number of addresses.
    ///
    /// For a list that is not fetched here: the copy a worker receives
    /// from its supervisor. A fetch goes through [`Self::begin_load`]
    /// and [`Self::install`].
    pub fn load_addresses(&self, set: HashSet<IpAddr>) -> usize {
        let _merging = self.merging.lock();
        self.replace(
            Arc::new(set),
            Installed {
                loaded_at: Some(Utc::now()),
                ..Installed::default()
            },
        )
    }

    /// Start a load for `origin`: the ticket [`Self::install`] checks the
    /// outcome against.
    pub fn begin_load(&self, origin: &ListOrigin) -> LoadTicket {
        LoadTicket {
            generation: self.fence.lock().generation,
            origin: origin.clone(),
        }
    }

    /// Install what the fetch under `ticket` brought: one result per URL
    /// of its origin, in the same order. Nothing is installed or recorded
    /// when the blocklist was toggled or its origin moved since the
    /// ticket was taken, or when the ticket names another origin than the
    /// current one.
    ///
    /// A source that failed keeps what it brought before and its age, and
    /// the failure is recorded on it. A source no longer in the origin
    /// takes its addresses with it, unless another lists them. When every
    /// source is replaced and none of the new ones has answered yet, the
    /// list in place stays: an operator moving to a source that does not
    /// answer keeps the old one's addresses until it does.
    ///
    /// Without the ticket's check a fetch that started before an operator
    /// turned the blocklist off turned it back on when it landed, one
    /// from a source the operator had just replaced overwrote the new
    /// source's list for a whole interval, and one that started before
    /// the operator declared a proxy trusted installed a list that blocks
    /// it.
    pub fn install(
        &self,
        ticket: &LoadTicket,
        fetched: Vec<Result<SourceAddresses, LoadFailure>>,
        rules: &InstallRules<'_>,
    ) -> LoadOutcome {
        let _merging = self.merging.lock();
        if !Self::still_current(&self.fence.lock(), ticket) {
            return LoadOutcome::Superseded;
        }
        let (previous, protected_moved) = {
            let installed = self.installed.read();
            let moved = installed
                .origin
                .as_ref()
                .is_some_and(|origin| origin.protected != ticket.origin.protected);
            (installed.sources.clone(), moved)
        };
        let relieve = |list: SourceAddresses| {
            if protected_moved {
                list.without(rules.never_blocked)
            } else {
                list
            }
        };

        let mut union = Union::default();
        let mut sources = Vec::with_capacity(ticket.origin.urls.len());
        let mut fetched_any = false;
        for (url, result) in ticket.origin.urls.iter().zip(fetched) {
            let (fresh, mut last_failure) = match result {
                Ok(list) => (Some(list), None),
                Err(failure) => (None, Some(failure)),
            };
            let mut list = None;
            if let Some(fresh) = fresh {
                if union.add(&fresh.addresses, rules.max_addresses) {
                    fetched_any = true;
                    list = Some(fresh);
                } else {
                    last_failure = Some(rules.past_max.clone());
                }
            }
            if list.is_none() {
                let kept = previous
                    .iter()
                    .find(|source| source.url == *url)
                    .and_then(|source| source.list.clone())
                    .map(relieve);
                if let Some(kept) = kept {
                    if union.add(&kept.addresses, rules.max_addresses) {
                        list = Some(kept);
                    } else {
                        // Dropped for the room the others took, whatever
                        // failed its fetch.
                        last_failure = Some(rules.past_max.clone());
                    }
                }
            }
            sources.push(SourceList {
                url: url.clone(),
                list,
                last_failure,
            });
        }

        let lists = |sources: &[SourceList]| -> Vec<String> {
            sources
                .iter()
                .filter(|source| source.list.is_some())
                .map(|source| source.url.clone())
                .collect()
        };
        let in_place = Arc::clone(&self.ips.read());
        let oldest = sources
            .iter()
            .filter_map(|source| source.list.as_ref().map(|list| list.loaded_at))
            .min();
        // `None` when the addresses in place are already the ones to
        // enforce: nothing is handed to the workers or saved again.
        // The sources left have brought nothing, and those that had are gone.
        let withdrawn = oldest.is_none()
            && previous.iter().any(|source| source.list.is_some())
            && previous
                .iter()
                .any(|source| ticket.origin.urls.contains(&source.url));
        let replacement = if withdrawn {
            Some(Arc::default())
        } else if oldest.is_some() {
            (fetched_any || protected_moved || lists(&previous) != lists(&sources))
                .then(|| union.into_set())
        } else {
            protected_moved.then(|| without(&in_place, rules.never_blocked).0)
        };

        let fence = self.fence.lock();
        if !Self::still_current(&fence, ticket) {
            return LoadOutcome::Superseded;
        }
        let described = Installed {
            origin: Some(ticket.origin.clone()),
            loaded_at: if withdrawn {
                None
            } else {
                oldest.or(self.loaded_at())
            },
            sources,
        };
        LoadOutcome::Loaded(match replacement {
            Some(set) => self.replace(set, described),
            None => {
                *self.installed.write() = described;
                in_place.len()
            }
        })
    }

    /// Put back lists fetched before this process started (`saved`, by
    /// URL), under the same check as [`Self::install`], and only while no
    /// list was loaded: anything a fetch brings is newer. Each keeps its
    /// load time, so its age is what the status reports. A source of the
    /// origin with no saved list has none until its first fetch.
    pub fn install_saved(
        &self,
        ticket: &LoadTicket,
        mut saved: Vec<(String, SourceAddresses)>,
        max_addresses: usize,
    ) -> LoadOutcome {
        let _merging = self.merging.lock();
        let mut union = Union::default();
        let sources: Vec<SourceList> = ticket
            .origin
            .urls
            .iter()
            .map(|url| SourceList {
                url: url.clone(),
                list: saved
                    .iter()
                    .position(|(saved_url, _)| saved_url == url)
                    .map(|at| saved.swap_remove(at).1)
                    .filter(|list| union.add(&list.addresses, max_addresses)),
                last_failure: None,
            })
            .collect();
        let oldest = sources
            .iter()
            .filter_map(|source| source.list.as_ref().map(|list| list.loaded_at))
            .min();
        let fence = self.fence.lock();
        if !Self::still_current(&fence, ticket) || self.loaded_at().is_some() || oldest.is_none() {
            return LoadOutcome::Superseded;
        }
        LoadOutcome::Loaded(self.replace(
            union.into_set(),
            Installed {
                origin: Some(ticket.origin.clone()),
                loaded_at: oldest,
                sources,
            },
        ))
    }

    fn still_current(fence: &Fence, ticket: &LoadTicket) -> bool {
        fence.generation == ticket.generation
            && fence
                .origin
                .as_ref()
                .is_none_or(|origin| *origin == ticket.origin)
    }

    /// Put `set` in place, described by `described`, and tell the
    /// observers. The caller holds [`Self::merging`].
    fn replace(&self, set: Arc<HashSet<IpAddr>>, described: Installed) -> usize {
        let count = set.len();
        let mut ips = self.ips.write();
        *ips = set;
        let mut installed = self.installed.write();
        *installed = described;
        let list = Self::described(&ips, &installed);
        for observer in self.observers.read().iter() {
            observer(&list);
        }
        info!(
            count,
            sources = installed.sources.len(),
            "IP blocklist loaded"
        );
        count
    }

    fn described<'a>(ips: &'a HashSet<IpAddr>, installed: &'a Installed) -> InstalledList<'a> {
        InstalledList {
            addresses: ips,
            origin: installed.origin.as_ref(),
            sources: &installed.sources,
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

    /// The sources as the last load left them, in order; empty before
    /// one, and for a list this process did not fetch.
    pub fn sources(&self) -> Vec<SourceList> {
        self.installed.read().sources.clone()
    }

    /// Why the last fetch of the first failing source failed, `None` when
    /// every source loaded or none was fetched.
    pub fn last_load_failure(&self) -> Option<LoadFailure> {
        self.installed
            .read()
            .sources
            .iter()
            .find_map(|source| source.last_failure.clone())
    }

    /// When the oldest part of the list in place was loaded, `None`
    /// before the first load. A source whose refresh fails leaves its
    /// time where it was.
    pub fn loaded_at(&self) -> Option<DateTime<Utc>> {
        self.installed.read().loaded_at
    }

    /// How many addresses the sources listed that their loader left out,
    /// because blocking them would cut the node off from itself or from
    /// what is in front of it. An address two sources list counts twice.
    pub fn excluded_count(&self) -> usize {
        self.installed
            .read()
            .sources
            .iter()
            .filter_map(|source| source.list.as_ref().map(|list| list.excluded))
            .sum()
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

    /// Record the origin the list is fetched for: its URLs and the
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
        let _merging = self.merging.lock();
        let mut ips = self.ips.write();
        *ips = Arc::new(HashSet::new());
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
        origin_of(&[url])
    }

    /// The origin of lists fetched from `urls`, nothing protected.
    fn origin_of(urls: &[&str]) -> ListOrigin {
        ListOrigin::new(urls, Vec::<String>::new())
    }

    fn failure(class: &'static str) -> LoadFailure {
        LoadFailure {
            class,
            message: format!("{class} sentence"),
        }
    }

    /// A source that answered with `text`.
    fn brought(text: &str) -> Result<SourceAddresses, LoadFailure> {
        Ok(SourceAddresses::fetched(parse_addresses(text), 0))
    }

    /// Install `results` under `ticket`, at most `max` addresses, with
    /// `protected` never blocked.
    fn install_within(
        bl: &IpBlocklist,
        ticket: &LoadTicket,
        results: Vec<Result<SourceAddresses, LoadFailure>>,
        max: usize,
        protected: &[&str],
    ) -> LoadOutcome {
        bl.install(
            ticket,
            results,
            &InstallRules {
                max_addresses: max,
                past_max: failure("too_large"),
                never_blocked: &|ip| protected.contains(&ip.to_string().as_str()),
            },
        )
    }

    fn install(
        bl: &IpBlocklist,
        ticket: &LoadTicket,
        results: Vec<Result<SourceAddresses, LoadFailure>>,
    ) -> LoadOutcome {
        install_within(bl, ticket, results, usize::MAX, &[])
    }

    /// A blocklist turned on, its origin `urls`, loaded with `texts`.
    fn loaded_from(urls: &[&str], texts: &[&str]) -> IpBlocklist {
        let bl = IpBlocklist::new();
        bl.set_enabled(true);
        bl.set_source(&origin_of(urls));
        install(
            &bl,
            &bl.begin_load(&origin_of(urls)),
            texts.iter().map(|text| brought(text)).collect(),
        );
        bl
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
        let bl = loaded_from(&[FEED], &[SAMPLE_LIST]);
        let loaded_at = bl.loaded_at();
        assert_eq!(bl.last_load_failure(), None);
        let ticket = bl.begin_load(&origin(FEED));
        install(&bl, &ticket, vec![Err(failure("timeout"))]);
        assert_eq!(bl.last_load_failure(), Some(failure("timeout")));
        assert_eq!(bl.len(), 5, "the list in place stays");
        assert!(bl.is_blocked_str("10.0.0.1"));
        assert_eq!(bl.loaded_at(), loaded_at, "with its age");
        install(&bl, &ticket, vec![brought("192.0.2.1")]);
        assert_eq!(bl.last_load_failure(), None);
        assert_eq!(bl.len(), 1);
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
            install(&bl, &in_flight, vec![brought("192.0.2.2\n")]),
            LoadOutcome::Superseded
        );
        assert!(!bl.is_enabled(), "the operator's off stands");
        bl.set_enabled(true);
        assert_eq!(
            install(&bl, &in_flight, vec![brought("192.0.2.2\n")]),
            LoadOutcome::Superseded,
            "turned back on is a new state, not the one the fetch started in"
        );
        assert!(bl.is_blocked_str("192.0.2.1"), "the list in place stays");
        assert!(!bl.is_blocked_str("192.0.2.2"));

        assert_eq!(
            install(&bl, &in_flight, vec![Err(failure("timeout"))]),
            LoadOutcome::Superseded
        );
        assert_eq!(bl.last_load_failure(), None);

        let fresh = bl.begin_load(&origin(FEED));
        assert_eq!(
            install(&bl, &fresh, vec![brought("192.0.2.3\n")]),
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
            install(&bl, &in_flight, vec![brought("192.0.2.1\n")]),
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
            install(&bl, &new, vec![brought("198.51.100.1\n")]),
            LoadOutcome::Loaded(1)
        );
        assert_eq!(
            install(&bl, &old, vec![brought("192.0.2.9\n")]),
            LoadOutcome::Superseded
        );
        assert!(bl.is_blocked_str("198.51.100.1"));
        assert_eq!(
            install(
                &bl,
                &bl.begin_load(&origin(FEED)),
                vec![brought("192.0.2.9\n")]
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
        let seen = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&seen);
        bl.observe_loads(move |list| observed.lock().push(list.addresses.len()));
        assert_eq!(*seen.lock(), vec![1], "the list in place, at once");
        let ticket = bl.begin_load(&origin(FEED));
        let two = parse_addresses("192.0.2.1\n192.0.2.2\n");
        install(&bl, &ticket, vec![Ok(SourceAddresses::fetched(two, 3))]);
        assert_eq!(bl.excluded_count(), 3);
        install(&bl, &ticket, vec![Err(failure("timeout"))]);
        bl.load_from_text("192.0.2.5\n");
        assert_eq!(bl.excluded_count(), 0);
        assert_eq!(*seen.lock(), vec![1, 2, 1], "a failure changes no list");
    }

    /// A fetch that started before the operator declared a proxy trusted
    /// lands after it: its list may hold the proxy, so it is not
    /// installed, though the URL did not move (finding V1-2).
    #[test]
    fn a_fetch_that_started_before_a_change_of_protected_networks_is_not_installed() {
        let bl = enabled_with("192.0.2.1\n");
        let before = ListOrigin::new([FEED], Vec::<String>::new());
        bl.set_source(&before);
        let in_flight = bl.begin_load(&before);
        let after = ListOrigin::new([FEED], ["203.0.113.0/24"]);
        bl.set_source(&after);
        assert_eq!(
            install(&bl, &in_flight, vec![brought("203.0.113.5\n")]),
            LoadOutcome::Superseded
        );
        assert!(
            !bl.is_blocked_str("203.0.113.5"),
            "the load balancer stays reachable"
        );
        assert_eq!(
            install(&bl, &bl.begin_load(&after), vec![brought("192.0.2.9\n")]),
            LoadOutcome::Loaded(1)
        );
    }

    #[test]
    fn an_origin_compares_its_networks_as_a_set() {
        assert_eq!(
            ListOrigin::new(
                [FEED],
                ["198.51.100.0/24", "203.0.113.0/24", "203.0.113.0/24"]
            ),
            ListOrigin::new([FEED], ["203.0.113.0/24", "198.51.100.0/24"])
        );
        assert_ne!(
            ListOrigin::new([FEED], ["203.0.113.0/24"]),
            ListOrigin::new([MIRROR], ["203.0.113.0/24"])
        );
    }

    #[test]
    fn a_saved_list_installs_with_its_age_only_before_any_load() {
        let bl = IpBlocklist::new();
        bl.set_enabled(true);
        bl.set_source(&origin_of(&[FEED, MIRROR]));
        let saved_at = Utc::now() - chrono::Duration::hours(3);
        let saved = |url: &str| {
            let list = SourceAddresses {
                loaded_at: saved_at,
                ..SourceAddresses::fetched(parse_addresses("192.0.2.1\n"), 2)
            };
            vec![(url.to_string(), list)]
        };
        let both = bl.begin_load(&origin_of(&[FEED, MIRROR]));
        assert_eq!(
            bl.install_saved(&bl.begin_load(&origin(MIRROR)), saved(MIRROR), 10),
            LoadOutcome::Superseded,
            "saved for another origin"
        );
        assert_eq!(
            bl.install_saved(&both, saved("https://gone.example.com/"), 10),
            LoadOutcome::Superseded,
            "no source of the origin has a saved list"
        );
        assert_eq!(
            bl.install_saved(&both, saved(MIRROR), 10),
            LoadOutcome::Loaded(1)
        );
        assert_eq!(bl.loaded_at(), Some(saved_at));
        assert_eq!(bl.excluded_count(), 2);
        assert_eq!(bl.sources()[0].list, None, "the feed waits for its fetch");
        assert_eq!(
            bl.install_saved(&both, saved(FEED), 10),
            LoadOutcome::Superseded,
            "a list is in place"
        );
    }

    #[test]
    fn an_observer_sees_the_origin_and_the_sources_of_each_list() {
        let bl = IpBlocklist::new();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&seen);
        bl.observe_loads(move |list| {
            observed
                .lock()
                .push((list.origin.cloned(), list.sources.len()))
        });
        bl.set_source(&origin(FEED));
        install(
            &bl,
            &bl.begin_load(&origin(FEED)),
            vec![brought("192.0.2.1\n")],
        );
        bl.load_from_text("192.0.2.2\n");
        assert_eq!(
            *seen.lock(),
            vec![(None, 0), (Some(origin(FEED)), 1), (None, 0)]
        );
    }

    /// Issue #88: what is enforced is the union, and a source that stops
    /// answering keeps its addresses, its age and its failure to itself.
    #[test]
    fn a_source_that_fails_keeps_its_addresses_and_does_not_hide_behind_the_others() {
        let both = origin_of(&[FEED, MIRROR]);
        let bl = loaded_from(
            &[FEED, MIRROR],
            &["192.0.2.1\n192.0.2.2\n", "192.0.2.2\n192.0.2.3\n"],
        );
        assert_eq!(bl.len(), 3, "an address both list is held once");
        let first_load = bl.loaded_at().expect("loaded");

        install(
            &bl,
            &bl.begin_load(&both),
            vec![brought("192.0.2.9\n"), Err(failure("unreachable"))],
        );
        assert!(bl.is_blocked_str("192.0.2.9"));
        assert!(!bl.is_blocked_str("192.0.2.1"), "the feed dropped it");
        assert!(bl.is_blocked_str("192.0.2.2"), "the mirror still lists it");
        assert!(bl.is_blocked_str("192.0.2.3"));
        let sources = bl.sources();
        assert_eq!(sources[0].last_failure, None);
        assert_eq!(sources[1].last_failure, Some(failure("unreachable")));
        let age = |at: usize| sources[at].list.as_ref().map(|list| list.loaded_at);
        assert!(age(0) > Some(first_load));
        assert!(age(1) <= age(0));
        assert_eq!(bl.loaded_at(), age(1), "the age is the oldest source's");
        assert_eq!(bl.last_load_failure(), Some(failure("unreachable")));
    }

    #[test]
    fn a_removed_source_takes_its_addresses_even_when_the_next_fetch_fails() {
        let bl = loaded_from(&[FEED, MIRROR], &["192.0.2.1\n", "192.0.2.1\n192.0.2.3\n"]);
        bl.set_source(&origin(FEED));
        install(
            &bl,
            &bl.begin_load(&origin(FEED)),
            vec![Err(failure("timeout"))],
        );
        assert!(bl.is_blocked_str("192.0.2.1"), "the feed lists it too");
        assert!(!bl.is_blocked_str("192.0.2.3"));
        assert_eq!(bl.sources().len(), 1);
    }

    /// The source that stays never answered: that does not keep the
    /// addresses of the one the operator removed.
    #[test]
    fn a_removed_source_takes_its_addresses_when_the_others_never_answered() {
        let both = origin_of(&[FEED, MIRROR]);
        let bl = loaded_from(&[FEED], &["192.0.2.1\n"]);
        bl.set_source(&both);
        let failed = || Err(failure("timeout"));
        install(&bl, &bl.begin_load(&both), vec![failed(), failed()]);
        assert!(bl.is_blocked_str("192.0.2.1"));
        bl.set_source(&origin(MIRROR));
        let outcome = install(&bl, &bl.begin_load(&origin(MIRROR)), vec![failed()]);
        assert_eq!(outcome, LoadOutcome::Loaded(0));
        assert!(!bl.is_blocked_str("192.0.2.1"));
        assert_eq!(bl.loaded_at(), None);
    }

    /// A kept list that no longer fits says so, not why its fetch failed.
    #[test]
    fn a_kept_list_the_cap_drops_is_reported_as_too_large() {
        let both = origin_of(&[FEED, MIRROR]);
        let bl = loaded_from(&[FEED, MIRROR], &["192.0.2.1\n", "192.0.2.2\n"]);
        install_within(
            &bl,
            &bl.begin_load(&both),
            vec![brought("192.0.2.3\n192.0.2.4\n"), Err(failure("timeout"))],
            2,
            &[],
        );
        let dropped = &bl.sources()[1];
        assert_eq!(dropped.list, None);
        assert_eq!(dropped.last_failure, Some(failure("too_large")));
        assert!(!bl.is_blocked_str("192.0.2.2"));
    }

    /// Moving to a source that never answered keeps what was enforced.
    #[test]
    fn replacing_every_source_by_one_that_fails_keeps_the_list_in_place() {
        let bl = loaded_from(&[FEED], &["192.0.2.1\n"]);
        let loaded_at = bl.loaded_at();
        bl.set_source(&origin(MIRROR));
        let ticket = bl.begin_load(&origin(MIRROR));
        install(&bl, &ticket, vec![Err(failure("http_status"))]);
        assert!(bl.is_blocked_str("192.0.2.1"));
        assert_eq!(bl.loaded_at(), loaded_at);
        let sources = bl.sources();
        assert_eq!(sources[0].url, MIRROR);
        assert_eq!(sources[0].list, None);
        install(&bl, &ticket, vec![brought("192.0.2.2\n")]);
        assert!(!bl.is_blocked_str("192.0.2.1"));
        assert!(bl.is_blocked_str("192.0.2.2"));
    }

    /// The cap holds the union: the source that passes it is refused, the
    /// ones before it stay, and what it brought before stays if it fits.
    #[test]
    fn the_address_cap_holds_every_source_together() {
        let both = origin_of(&[FEED, MIRROR]);
        let bl = loaded_from(&[FEED, MIRROR], &["192.0.2.1\n", "192.0.2.2\n"]);
        let outcome = install_within(
            &bl,
            &bl.begin_load(&both),
            vec![
                brought("192.0.2.1\n"),
                brought("192.0.2.1\n192.0.2.3\n192.0.2.4\n"),
            ],
            2,
            &[],
        );
        assert_eq!(outcome, LoadOutcome::Loaded(2));
        assert!(bl.is_blocked_str("192.0.2.2"), "what it brought before");
        assert!(!bl.is_blocked_str("192.0.2.3"));
        assert_eq!(bl.sources()[1].last_failure, Some(failure("too_large")));
    }

    /// A proxy declared trusted leaves a kept list at once, its source
    /// answering or not, and so does one only an abandoned source listed.
    #[test]
    fn a_kept_list_gives_up_an_address_that_became_protected() {
        for next in [FEED, MIRROR] {
            let bl = loaded_from(&[FEED], &["192.0.2.1\n203.0.113.5\n"]);
            let after = ListOrigin::new([next], ["203.0.113.0/24"]);
            bl.set_source(&after);
            install_within(
                &bl,
                &bl.begin_load(&after),
                vec![Err(failure("timeout"))],
                10,
                &["203.0.113.5"],
            );
            assert!(!bl.is_blocked_str("203.0.113.5"), "next source {next}");
            assert!(bl.is_blocked_str("192.0.2.1"));
        }
    }

    #[test]
    fn one_source_is_held_once_in_memory() {
        let bl = loaded_from(&[FEED], &["192.0.2.1\n"]);
        let source = bl.sources().remove(0).list.expect("loaded");
        assert!(Arc::ptr_eq(&source.addresses, &bl.ips.read()));
    }
}
