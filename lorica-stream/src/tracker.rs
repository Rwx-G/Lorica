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

//! The worker's connection tracker (Story 12.2 D-g).
//!
//! Every TCP connection or UDP session registers here with its stream
//! id, `bind_gen`, the backend its engine chose, and the `Arc<Stream>`
//! it was accepted with. A drain marks entries with a deadline and a
//! pending end reason (`config_removed` for a configuration change,
//! `node_shutdown` for a stop, `drained_by_upgrade` for a hot upgrade).
//! At the deadline the tracker signals the connection to close with that
//! reason, so the end reason is written by the worker and never left to
//! a SIGKILL; a connection that ends on its own first keeps its natural
//! reason.
//!
//! An entry already draining keeps its reason and the earlier of its two
//! deadlines when drained again: a connection the configuration already
//! removed stays `config_removed` if the node then stops or upgrades.
//!
//! Entries marked `drained_by_upgrade` are counted per stream as they
//! leave (Story 12.11 D-g), [`ConnectionTracker::upgrade_drain_counts`]:
//! `closed` when they end with that reason, `finished` when they end on
//! their own first. That reason is only ever set by an upgrade quiesce,
//! so the counts start with it. A connection handed to the next
//! generation (Story 12.16) is counted `transferred` as it leaves.
//!
//! Each entry also carries its connection's park signal (Story 12.16),
//! beside its close watch: [`ConnectionTracker::request_parks`] asks the
//! forwarding loops that can park to do so.
//!
//! The tracker only signals. Closing the socket is the engine's job, on
//! [`TrackedConnection::closed`]; the entry leaves the tracker when the
//! engine drops its [`TrackedConnection`], which is what
//! [`ConnectionTracker::is_empty`] (the drain watcher's test) waits for.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use lorica_config::models::{Stream, StreamEndReason};
use tokio::sync::{oneshot, watch, Notify};
use tokio::time::Instant;

use crate::transfer::{AnyParked, ParkArm, ParkSignal};

#[derive(Debug, Clone, Copy)]
struct Drain {
    deadline: Instant,
    reason: StreamEndReason,
    signalled: bool,
}

#[derive(Debug)]
struct Entry {
    stream_id: String,
    bind_gen: u64,
    backend_id: Option<String>,
    snapshot: Arc<Stream>,
    drain: Option<Drain>,
    close: watch::Sender<Option<StreamEndReason>>,
    park: Arc<ParkSignal>,
}

/// The live entries of one binding, and the wait for its last end once
/// someone waits for it.
#[derive(Debug, Default)]
struct Binding {
    live: usize,
    ended: Option<Arc<Notify>>,
}

#[derive(Debug, Default)]
struct State {
    next_id: u64,
    entries: HashMap<u64, Entry>,
    /// Per stream id, per `bind_gen`, kept by register and deregister so
    /// a binding's count and its end are never a walk of `entries`; a
    /// binding leaves at its last end.
    bindings: HashMap<String, HashMap<u64, Binding>>,
    upgrade_counts: BTreeMap<String, UpgradeDrainCounts>,
}

impl State {
    fn binding(&self, stream_id: &str, bind_gen: u64) -> Option<&Binding> {
        self.bindings.get(stream_id)?.get(&bind_gen)
    }

    fn binding_registered(&mut self, stream_id: &str, bind_gen: u64) {
        // Looked up by `&str` first: the stream id is copied only when
        // the stream has no live entry yet.
        let bindings = match self.bindings.get_mut(stream_id) {
            Some(bindings) => bindings,
            None => self.bindings.entry(stream_id.to_string()).or_default(),
        };
        bindings.entry(bind_gen).or_default().live += 1;
    }

    /// Count one entry of the binding out; at its last, the binding
    /// leaves and its waiters, if any, are returned to be woken once the
    /// lock is released.
    fn binding_deregistered(&mut self, stream_id: &str, bind_gen: u64) -> Option<Arc<Notify>> {
        let bindings = self.bindings.get_mut(stream_id)?;
        let binding = bindings.get_mut(&bind_gen)?;
        binding.live -= 1;
        if binding.live > 0 {
            return None;
        }
        let ended = bindings.remove(&bind_gen).and_then(|b| b.ended);
        if bindings.is_empty() {
            self.bindings.remove(stream_id);
        }
        ended
    }
}

/// What an upgrade drain did to one stream's connections and sessions
/// in this worker (Story 12.11 D-g).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UpgradeDrainCounts {
    /// Ended with `drained_by_upgrade`.
    pub closed: u64,
    /// Marked draining for the upgrade, ended on their own first.
    pub finished: u64,
    /// Handed to the next generation (Story 12.16).
    pub transferred: u64,
}

#[derive(Debug, Default)]
struct Inner {
    state: Mutex<State>,
    drains_changed: Notify,
}

/// What a drain predicate sees of one tracked connection.
#[derive(Debug, Clone, Copy)]
pub struct EntryView<'a> {
    /// The stream the connection was accepted on.
    pub stream_id: &'a str,
    /// The binding it was accepted on.
    pub bind_gen: u64,
    /// The backend its engine chose, once chosen.
    pub backend_id: Option<&'a str>,
    /// The stream as it was when the connection was accepted.
    pub snapshot: &'a Arc<Stream>,
}

/// The worker's registry of live stream connections and sessions.
/// Cloning shares it.
#[derive(Debug, Clone, Default)]
pub struct ConnectionTracker {
    inner: Arc<Inner>,
}

impl ConnectionTracker {
    /// An empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    fn with_state<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        // Every critical section is a few map operations that leave the
        // map consistent, so a poisoned lock is still a usable one.
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        f(&mut guard)
    }

    /// Register a connection accepted on binding `bind_gen` of
    /// `snapshot`'s stream. The returned guard deregisters it on drop.
    pub fn register(&self, bind_gen: u64, snapshot: Arc<Stream>) -> TrackedConnection {
        let (close, close_rx) = watch::channel(None);
        let park = Arc::new(ParkSignal::default());
        let id = self.with_state(|s| {
            let id = s.next_id;
            s.next_id = s.next_id.wrapping_add(1);
            s.entries.insert(
                id,
                Entry {
                    stream_id: snapshot.id.clone(),
                    bind_gen,
                    backend_id: None,
                    snapshot: Arc::clone(&snapshot),
                    drain: None,
                    close,
                    park: Arc::clone(&park),
                },
            );
            s.binding_registered(&snapshot.id, bind_gen);
            id
        });
        TrackedConnection {
            id,
            tracker: self.clone(),
            snapshot,
            close_rx,
            ended: None,
            park,
            transferred: false,
        }
    }

    /// Ask every connection `eligible` selects to park, at most `limit`
    /// of them: those in a forwarding loop that can park and not
    /// draining. Each answer is the connection's signal and the receiver
    /// it arrives on once parked, which closes if it does not.
    pub(crate) fn request_parks(
        &self,
        mut eligible: impl FnMut(&EntryView<'_>) -> bool,
        limit: usize,
    ) -> Vec<(Arc<ParkSignal>, oneshot::Receiver<AnyParked>)> {
        self.with_state(|s| {
            let mut requested = Vec::new();
            for entry in s.entries.values() {
                if requested.len() == limit {
                    break;
                }
                let view = EntryView {
                    stream_id: &entry.stream_id,
                    bind_gen: entry.bind_gen,
                    backend_id: entry.backend_id.as_deref(),
                    snapshot: &entry.snapshot,
                };
                if entry.drain.is_some() || !entry.park.is_running() || !eligible(&view) {
                    continue;
                }
                if let Some(item) = entry.park.request() {
                    requested.push((Arc::clone(&entry.park), item));
                }
            }
            requested
        })
    }

    /// Mark draining every connection `pred` selects, closing at
    /// `deadline` with `reason`. Returns how many were not draining yet.
    pub fn drain_where(
        &self,
        mut pred: impl FnMut(&EntryView<'_>) -> bool,
        deadline: Instant,
        reason: StreamEndReason,
    ) -> usize {
        let marked = self.with_state(|s| {
            let mut marked = 0;
            for entry in s.entries.values_mut() {
                let view = EntryView {
                    stream_id: &entry.stream_id,
                    bind_gen: entry.bind_gen,
                    backend_id: entry.backend_id.as_deref(),
                    snapshot: &entry.snapshot,
                };
                if !pred(&view) {
                    continue;
                }
                match &mut entry.drain {
                    Some(d) => {
                        if deadline < d.deadline && !d.signalled {
                            d.deadline = deadline;
                        }
                    }
                    None => {
                        entry.drain = Some(Drain {
                            deadline,
                            reason,
                            signalled: false,
                        });
                        marked += 1;
                    }
                }
            }
            marked
        });
        self.inner.drains_changed.notify_one();
        marked
    }

    /// Drain the connections of binding `bind_gen` of `stream_id`.
    pub fn drain_binding(
        &self,
        stream_id: &str,
        bind_gen: u64,
        deadline: Instant,
        reason: StreamEndReason,
    ) -> usize {
        self.drain_where(
            |e| e.stream_id == stream_id && e.bind_gen == bind_gen,
            deadline,
            reason,
        )
    }

    /// Drain every connection.
    pub fn drain_all(&self, deadline: Instant, reason: StreamEndReason) -> usize {
        self.drain_where(|_| true, deadline, reason)
    }

    /// Signal every draining connection whose deadline is at or before
    /// `now` to close with its pending reason. Returns how many were
    /// signalled.
    pub fn close_expired(&self, now: Instant) -> usize {
        self.with_state(|s| {
            let mut closed = 0;
            for entry in s.entries.values_mut() {
                if let Some(d) = &mut entry.drain {
                    if !d.signalled && d.deadline <= now {
                        d.signalled = true;
                        entry.close.send_replace(Some(d.reason));
                        closed += 1;
                    }
                }
            }
            closed
        })
    }

    /// The earliest deadline not signalled yet.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.with_state(|s| {
            s.entries
                .values()
                .filter_map(|e| e.drain.filter(|d| !d.signalled).map(|d| d.deadline))
                .min()
        })
    }

    /// Wait until a drain is set after the last wait returned. A drain
    /// set while nobody waits is remembered for the next waiter.
    pub async fn drains_changed(&self) {
        self.inner.drains_changed.notified().await;
    }

    /// Live connections and sessions.
    pub fn len(&self) -> usize {
        self.with_state(|s| s.entries.len())
    }

    /// Whether no connection or session is live, the drain watcher's
    /// test.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Live connections and sessions of binding `bind_gen` of
    /// `stream_id`.
    pub fn binding_len(&self, stream_id: &str, bind_gen: u64) -> usize {
        self.with_state(|s| s.binding(stream_id, bind_gen).map_or(0, |b| b.live))
    }

    /// The wait for the last end of binding `bind_gen` of `stream_id`,
    /// `None` when it has no live entry.
    fn binding_end_signal(&self, stream_id: &str, bind_gen: u64) -> Option<Arc<Notify>> {
        self.with_state(|s| {
            let binding = s.bindings.get_mut(stream_id)?.get_mut(&bind_gen)?;
            Some(Arc::clone(binding.ended.get_or_insert_with(Arc::default)))
        })
    }

    /// Resolve once binding `bind_gen` of `stream_id` has no live entry:
    /// the moment a draining UDP binding's sockets may close (Story 12.5
    /// D-m). Only that binding's last end wakes it.
    pub async fn binding_ended(&self, stream_id: &str, bind_gen: u64) {
        loop {
            let Some(signal) = self.binding_end_signal(stream_id, bind_gen) else {
                return;
            };
            // Enabled before the binding is read again, so a last end in
            // between still wakes this wait.
            let ended = signal.notified();
            tokio::pin!(ended);
            ended.as_mut().enable();
            match self.binding_end_signal(stream_id, bind_gen) {
                None => return,
                Some(current) if Arc::ptr_eq(&current, &signal) => ended.await,
                // The binding ended and live entries came back on it in
                // between: wait on the signal they brought.
                Some(_) => {}
            }
        }
    }

    /// Per stream, what the upgrade drain closed and what finished on
    /// its own, among the entries that have left. Read by the drain
    /// watcher once the tracker is empty or the deadline has passed.
    pub fn upgrade_drain_counts(&self) -> BTreeMap<String, UpgradeDrainCounts> {
        self.with_state(|s| s.upgrade_counts.clone())
    }

    /// Per stream, the live connections a live transfer could ask to
    /// park now (Story 12.16): in a forwarding loop that can park and
    /// not draining. The upgrade preview's eligible count, before the
    /// stream's and the node's transfer settings are applied.
    pub fn parkable_counts(&self) -> BTreeMap<String, u64> {
        self.with_state(|s| {
            let mut counts: BTreeMap<String, u64> = BTreeMap::new();
            for entry in s.entries.values() {
                if entry.drain.is_none() && entry.park.is_running() {
                    *counts.entry(entry.stream_id.clone()).or_default() += 1;
                }
            }
            counts
        })
    }

    fn set_backend(&self, id: u64, backend_id: &str) {
        self.with_state(|s| {
            if let Some(e) = s.entries.get_mut(&id) {
                e.backend_id = Some(backend_id.to_string());
            }
        });
    }

    fn drain_reason(&self, id: u64) -> Option<StreamEndReason> {
        self.with_state(|s| s.entries.get(&id).and_then(|e| e.drain).map(|d| d.reason))
    }

    /// Remove entry `id`, which ended with `ended` when its engine said
    /// so ([`TrackedConnection::finish`]), and count it if the upgrade
    /// marked it or it was `transferred`.
    fn deregister(&self, id: u64, ended: Option<StreamEndReason>, transferred: bool) {
        let binding_ended = self.with_state(|s| {
            let entry = s.entries.remove(&id)?;
            let binding_ended = s.binding_deregistered(&entry.stream_id, entry.bind_gen);
            if transferred {
                s.upgrade_counts
                    .entry(entry.stream_id)
                    .or_default()
                    .transferred += 1;
            } else if let Some(drain) = entry
                .drain
                .filter(|d| d.reason == StreamEndReason::DrainedByUpgrade)
            {
                let ended = ended.or(drain.signalled.then_some(drain.reason));
                let counts = s.upgrade_counts.entry(entry.stream_id).or_default();
                if ended == Some(StreamEndReason::DrainedByUpgrade) {
                    counts.closed += 1;
                } else {
                    counts.finished += 1;
                }
            }
            binding_ended
        });
        if let Some(waiters) = binding_ended {
            waiters.notify_waiters();
        }
    }
}

/// One tracked connection or session, held by its engine for its whole
/// life. Dropping it deregisters the entry.
#[derive(Debug)]
pub struct TrackedConnection {
    id: u64,
    tracker: ConnectionTracker,
    snapshot: Arc<Stream>,
    close_rx: watch::Receiver<Option<StreamEndReason>>,
    /// The reason [`TrackedConnection::finish`] reported, for the count.
    ended: Option<StreamEndReason>,
    park: Arc<ParkSignal>,
    /// Set by [`TrackedConnection::finish_transferred`], for the count.
    transferred: bool,
}

impl TrackedConnection {
    /// The stream as it was when the connection was accepted. A later
    /// edit never changes it.
    pub fn snapshot(&self) -> &Arc<Stream> {
        &self.snapshot
    }

    /// Record the backend the engine chose, which a `refresh` that
    /// unlinks it drains.
    pub fn set_backend(&self, backend_id: &str) {
        self.tracker.set_backend(self.id, backend_id);
    }

    /// The reason the tracker closed this connection with, if it did.
    pub fn close_reason(&self) -> Option<StreamEndReason> {
        *self.close_rx.borrow()
    }

    /// The reason a drain marked this connection with, before or after
    /// its deadline; `None` while no drain selected it.
    pub fn drain_reason(&self) -> Option<StreamEndReason> {
        self.tracker.drain_reason(self.id)
    }

    /// Resolve when the tracker closes this connection, with the reason.
    /// Cancel-safe, so an engine can `select!` on it beside its I/O.
    pub async fn closed(&mut self) -> StreamEndReason {
        loop {
            if let Some(reason) = *self.close_rx.borrow_and_update() {
                return reason;
            }
            if self.close_rx.changed().await.is_err() {
                // The sender lives in the entry this guard keeps
                // registered, so it cannot go first; never resolve.
                std::future::pending::<()>().await;
            }
        }
    }

    /// End the connection: the tracker's reason if it closed it,
    /// otherwise `natural`, the way the connection ended by itself.
    /// `report` is handed that reason while the entry is still
    /// registered, and the entry leaves the tracker only once it
    /// returns: a drain that waits for an empty tracker therefore never
    /// stops while the connection's row or refusal is still on its way
    /// to the observer (Story 12.9 D-k). Returns what `report` returns.
    pub fn finish<R>(
        mut self,
        natural: StreamEndReason,
        report: impl FnOnce(StreamEndReason) -> R,
    ) -> R {
        let reason = self.close_reason().unwrap_or(natural);
        let reported = report(reason);
        self.ended = Some(reason);
        drop(self);
        reported
    }

    /// The connection's forwarding loop can park from now on, until the
    /// returned arm drops.
    pub(crate) fn arm_park(&self) -> ParkArm {
        ParkArm::new(Arc::clone(&self.park))
    }

    /// The connection was handed to the next generation (Story 12.16):
    /// `report` runs while the entry is still registered, as in
    /// [`TrackedConnection::finish`], then the entry leaves counted
    /// `transferred`.
    pub(crate) fn finish_transferred(mut self, report: impl FnOnce()) {
        report();
        self.transferred = true;
        drop(self);
    }
}

impl Drop for TrackedConnection {
    fn drop(&mut self) {
        self.tracker
            .deregister(self.id, self.ended, self.transferred);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use lorica_config::models::StreamProtocol;
    use std::time::Duration;

    fn stream(id: &str) -> Arc<Stream> {
        Arc::new(Stream::new(
            id.into(),
            id.into(),
            StreamProtocol::Tcp,
            "127.0.0.1".parse().unwrap(),
            5432,
            5432,
            Utc::now(),
        ))
    }

    #[test]
    fn an_edited_snapshot_leaves_a_live_entry_untouched() {
        let tracker = ConnectionTracker::new();
        let accepted = stream("s");
        let conn = tracker.register(1, Arc::clone(&accepted));
        let mut edited = (*accepted).clone();
        edited.name = "edited".into();
        let _table_now = Arc::new(edited);
        assert!(Arc::ptr_eq(conn.snapshot(), &accepted));
        assert_eq!(conn.snapshot().name, "s");
        let mut seen = None;
        tracker.drain_where(
            |e| {
                seen = Some(Arc::as_ptr(e.snapshot));
                false
            },
            Instant::now(),
            StreamEndReason::ConfigRemoved,
        );
        assert_eq!(seen, Some(Arc::as_ptr(&accepted)));
    }

    #[tokio::test]
    async fn a_draining_entry_closes_at_its_deadline_with_config_removed() {
        let tracker = ConnectionTracker::new();
        let mut conn = tracker.register(4, stream("s"));
        let other = tracker.register(5, stream("s"));
        let now = Instant::now();
        let deadline = now + Duration::from_millis(100);
        assert_eq!(
            tracker.drain_binding("s", 4, deadline, StreamEndReason::ConfigRemoved),
            1
        );
        assert_eq!(tracker.next_deadline(), Some(deadline));
        assert_eq!(tracker.close_expired(now), 0);
        assert_eq!(conn.close_reason(), None);
        assert_eq!(tracker.close_expired(deadline), 1);
        assert_eq!(conn.closed().await, StreamEndReason::ConfigRemoved);
        assert_eq!(other.close_reason(), None);
        assert_eq!(tracker.next_deadline(), None);
        assert_eq!(
            conn.finish(StreamEndReason::ClientClose, |reason| reason),
            StreamEndReason::ConfigRemoved
        );
        assert_eq!(tracker.len(), 1);
        drop(other);
        assert!(tracker.is_empty());
    }

    #[tokio::test]
    async fn a_quiesced_entry_closes_with_node_shutdown() {
        let tracker = ConnectionTracker::new();
        let mut conn = tracker.register(1, stream("s"));
        let now = Instant::now();
        assert_eq!(tracker.drain_all(now, StreamEndReason::NodeShutdown), 1);
        assert_eq!(tracker.close_expired(now), 1);
        assert_eq!(conn.closed().await, StreamEndReason::NodeShutdown);
    }

    /// A drain watcher on another thread waits for the tracker to read
    /// empty, then checks the end was reported. The report yields the
    /// thread for a while before it completes: were the entry to leave
    /// the tracker before the report ran, the watcher would see an empty
    /// tracker during that yield and find nothing reported.
    #[test]
    fn the_end_is_reported_before_the_entry_leaves_the_tracker() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let tracker = ConnectionTracker::new();
        let conn = tracker.register(1, stream("s"));
        let reported = Arc::new(AtomicBool::new(false));
        let watcher = {
            let (tracker, reported) = (tracker.clone(), Arc::clone(&reported));
            std::thread::spawn(move || {
                while !tracker.is_empty() {
                    std::thread::yield_now();
                }
                reported.load(Ordering::SeqCst)
            })
        };
        let reason = conn.finish(StreamEndReason::ClientClose, |reason| {
            std::thread::sleep(Duration::from_millis(50));
            reported.store(true, Ordering::SeqCst);
            reason
        });
        assert_eq!(reason, StreamEndReason::ClientClose);
        assert!(
            watcher.join().expect("the watcher ends"),
            "the tracker read empty before the end was reported"
        );
    }

    #[test]
    fn an_entry_ending_before_its_deadline_keeps_its_own_reason() {
        let tracker = ConnectionTracker::new();
        let conn = tracker.register(1, stream("s"));
        let now = Instant::now();
        tracker.drain_all(
            now + Duration::from_secs(30),
            StreamEndReason::ConfigRemoved,
        );
        assert_eq!(
            conn.finish(StreamEndReason::BackendClose, |reason| reason),
            StreamEndReason::BackendClose
        );
        assert!(tracker.is_empty());
        assert_eq!(tracker.next_deadline(), None);
    }

    #[test]
    fn a_second_drain_keeps_the_first_reason_and_the_earlier_deadline() {
        let tracker = ConnectionTracker::new();
        let conn = tracker.register(1, stream("s"));
        let now = Instant::now();
        let late = now + Duration::from_secs(30);
        let early = now + Duration::from_secs(5);
        assert_eq!(tracker.drain_all(late, StreamEndReason::ConfigRemoved), 1);
        assert_eq!(tracker.drain_all(early, StreamEndReason::NodeShutdown), 0);
        assert_eq!(tracker.next_deadline(), Some(early));
        tracker.close_expired(early);
        assert_eq!(conn.close_reason(), Some(StreamEndReason::ConfigRemoved));
    }

    /// Only an entry whose forwarding loop runs armed and that no drain
    /// marked is one a transfer could ask to park; one not armed yet (its
    /// engine still before the loop) and one draining are not.
    #[test]
    fn parkable_counts_only_armed_entries_not_draining() {
        let tracker = ConnectionTracker::new();
        let running = tracker.register(1, stream("s"));
        let _running_arm = running.arm_park();
        let _unarmed = tracker.register(1, stream("s"));
        let draining = tracker.register(2, stream("s"));
        let _draining_arm = draining.arm_park();
        tracker.drain_binding(
            "s",
            2,
            Instant::now() + Duration::from_secs(30),
            StreamEndReason::DrainedByUpgrade,
        );
        assert_eq!(
            tracker.parkable_counts(),
            BTreeMap::from([("s".to_string(), 1)])
        );
    }

    #[test]
    fn drain_where_selects_by_backend() {
        let tracker = ConnectionTracker::new();
        let on_b1 = tracker.register(1, stream("s"));
        on_b1.set_backend("b1");
        let on_b2 = tracker.register(1, stream("s"));
        on_b2.set_backend("b2");
        let undecided = tracker.register(1, stream("s"));
        let now = Instant::now();
        assert_eq!(
            tracker.drain_where(
                |e| e.backend_id == Some("b1"),
                now,
                StreamEndReason::ConfigRemoved
            ),
            1
        );
        tracker.close_expired(now);
        assert_eq!(on_b1.close_reason(), Some(StreamEndReason::ConfigRemoved));
        assert_eq!(on_b2.close_reason(), None);
        assert_eq!(undecided.close_reason(), None);
    }

    #[tokio::test]
    async fn binding_ended_resolves_when_the_bindings_last_entry_leaves() {
        let tracker = ConnectionTracker::new();
        let first = tracker.register(1, stream("s"));
        let second = tracker.register(1, stream("s"));
        let _other_binding = tracker.register(2, stream("s"));
        assert_eq!(tracker.binding_len("s", 1), 2);
        let waiter = {
            let tracker = tracker.clone();
            tokio::spawn(async move { tracker.binding_ended("s", 1).await })
        };
        drop(first);
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "one entry of the binding is left");
        drop(second);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("the binding ended")
            .unwrap();
        assert_eq!(tracker.binding_len("s", 2), 1);
        tokio::time::timeout(Duration::from_secs(1), tracker.binding_ended("s", 9))
            .await
            .expect("a binding without entries has ended");
    }

    /// A waker that counts its wakes.
    struct CountingWaker(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// A draining binding's wait is woken by its own last end only, never
    /// by the ends of other bindings, of its stream or another.
    #[test]
    fn other_bindings_ends_never_wake_a_binding_ended_wait() {
        use std::future::Future;
        use std::sync::atomic::Ordering;
        use std::task::{Context, Waker};

        let tracker = ConnectionTracker::new();
        let draining = tracker.register(1, stream("s"));
        let wakes = Arc::new(CountingWaker(std::sync::atomic::AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        let mut ended = std::pin::pin!(tracker.binding_ended("s", 1));
        assert!(ended.as_mut().poll(&mut cx).is_pending());
        for _ in 0..100 {
            drop(tracker.register(2, stream("s")));
            drop(tracker.register(1, stream("t")));
            assert!(ended.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(
            wakes.0.load(Ordering::SeqCst),
            0,
            "woken by the ends of other bindings"
        );
        drop(draining);
        assert!(wakes.0.load(Ordering::SeqCst) >= 1, "its own end wakes it");
        assert!(ended.as_mut().poll(&mut cx).is_ready());
    }

    #[tokio::test]
    async fn the_upgrade_counts_closed_and_finished_per_stream_and_nothing_else() {
        let tracker = ConnectionTracker::new();
        let mut closed = tracker.register(1, stream("a"));
        let finished = tracker.register(1, stream("a"));
        let removed = tracker.register(1, stream("b"));
        let idled = tracker.register(1, stream("a"));
        let before = tracker.register(1, stream("c"));
        let now = Instant::now();
        let later = now + Duration::from_secs(30);

        // Ends before the upgrade: never counted.
        assert_eq!(
            before.finish(StreamEndReason::ClientClose, |r| r),
            StreamEndReason::ClientClose
        );
        tracker.drain_where(
            |e| e.stream_id == "b" && e.bind_gen == 1,
            later,
            StreamEndReason::ConfigRemoved,
        );
        assert_eq!(
            tracker.drain_all(later, StreamEndReason::DrainedByUpgrade),
            3
        );
        assert_eq!(
            closed.drain_reason(),
            Some(StreamEndReason::DrainedByUpgrade)
        );
        assert_eq!(
            tracker.register(1, stream("d")).drain_reason(),
            None,
            "a connection no drain selected"
        );

        // Ends on its own during the drain: finished.
        finished.finish(StreamEndReason::BackendClose, |_| ());
        // Already draining for the configuration: keeps it, not counted.
        tracker.drain_where(
            |e| e.stream_id == "b",
            now,
            StreamEndReason::DrainedByUpgrade,
        );
        tracker.close_expired(now);
        assert_eq!(removed.close_reason(), Some(StreamEndReason::ConfigRemoved));
        drop(removed);
        // An engine that ends a drained session idle says so itself.
        assert_eq!(
            idled.finish(StreamEndReason::DrainedByUpgrade, |r| r),
            StreamEndReason::DrainedByUpgrade
        );
        // Closed at the deadline.
        tracker.close_expired(later);
        assert_eq!(closed.closed().await, StreamEndReason::DrainedByUpgrade);
        closed.finish(StreamEndReason::ClientClose, |_| ());

        let counts = tracker.upgrade_drain_counts();
        assert_eq!(
            counts.into_iter().collect::<Vec<_>>(),
            vec![(
                "a".to_string(),
                UpgradeDrainCounts {
                    closed: 2,
                    finished: 1,
                    transferred: 0
                }
            )]
        );
        assert!(tracker.is_empty());
    }

    #[tokio::test]
    async fn a_drain_set_while_nobody_waits_wakes_the_next_waiter() {
        let tracker = ConnectionTracker::new();
        let _conn = tracker.register(1, stream("s"));
        tracker.drain_all(Instant::now(), StreamEndReason::NodeShutdown);
        tokio::time::timeout(Duration::from_secs(1), tracker.drains_changed())
            .await
            .expect("the permit was kept");
    }
}
