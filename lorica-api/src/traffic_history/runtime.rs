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

//! Writing the history down: one thread per process, which also opens
//! the database, tries again when that fails, and prunes it.
//!
//! A plain thread, like the log writer's: it behaves the same in the
//! three process modes, and SQLite calls block.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tracing::{error, info, warn};

use super::store::{unix_now, TrafficHistoryStore};
use super::{recorder, Counts, Recorder};

/// How often a process writes what it recorded.
pub const FLUSH_INTERVAL: Duration = Duration::from_secs(15);

/// How long after its end a minute counts as recorded: every process of
/// the node has flushed it by then.
const SETTLE_S: i64 = 20;

/// The same for the flush of a process that exits: the minute under way
/// counts too, as it does for the process that starts in it.
const SETTLE_AT_EXIT_S: i64 = -60;

/// The most ended minutes one flush marks. A clock that jumped further
/// (a machine that slept) recorded nothing in between.
const MARKED_AT_ONCE: i64 = 3;

/// The most rows held while the database cannot be written.
const PENDING_MAX: usize = 20_000;

/// Seconds between two prunes.
const PRUNE_INTERVAL_S: i64 = 3600;

/// The history database of this process, once it is open.
#[derive(Debug, Clone, Default)]
pub struct TrafficHistoryHandle(Arc<RwLock<Option<Arc<TrafficHistoryStore>>>>);

impl TrafficHistoryHandle {
    /// A handle on a store already open.
    pub fn opened(store: TrafficHistoryStore) -> Self {
        Self(Arc::new(RwLock::new(Some(Arc::new(store)))))
    }

    /// The store, `None` while it could not be opened.
    pub fn store(&self) -> Option<Arc<TrafficHistoryStore>> {
        self.0.read().clone()
    }
}

/// What has not reached the database yet.
#[derive(Debug, Default)]
struct Pending {
    rows: BTreeMap<(i64, String), Counts>,
    /// Ended minutes to mark as recorded.
    present: Vec<i64>,
    /// The next minute to mark, `None` before the first flush.
    next_present: Option<i64>,
    pruned_at: i64,
    failing: bool,
}

/// This process's side of the history.
#[derive(Debug)]
pub struct TrafficHistory {
    data_dir: PathBuf,
    handle: TrafficHistoryHandle,
    /// Whether this process speaks for the node: it marks the minutes
    /// the node recorded, and prunes.
    speaks_for_node: bool,
    pending: Mutex<Pending>,
}

static HISTORY: OnceLock<Arc<TrafficHistory>> = OnceLock::new();

impl TrafficHistory {
    fn new(data_dir: PathBuf, speaks_for_node: bool) -> Self {
        Self {
            data_dir,
            handle: TrafficHistoryHandle::default(),
            speaks_for_node,
            pending: Mutex::default(),
        }
    }

    /// Open the database and start this process's flush thread. Called
    /// once, by each process that runs the proxy and by the one that
    /// serves the API, which passes `speaks_for_node`.
    ///
    /// Never fails: the history is not worth refusing traffic for, so a
    /// database that does not open is logged and tried again.
    pub fn start(data_dir: PathBuf, speaks_for_node: bool) -> TrafficHistoryHandle {
        let history = Arc::new(Self::new(data_dir, speaks_for_node));
        let handle = history.handle.clone();
        history.flush(recorder(), unix_now(), SETTLE_S);
        let _ = HISTORY.set(Arc::clone(&history));
        let spawned = std::thread::Builder::new()
            .name("traffic-history".into())
            .spawn(move || loop {
                std::thread::sleep(FLUSH_INTERVAL);
                history.flush(recorder(), unix_now(), SETTLE_S);
            });
        if let Err(e) = spawned {
            error!(error = %e, "could not start the traffic history thread; the Overview charts stop here");
        }
        handle
    }

    /// Write what this process still holds, before it exits. Does
    /// nothing in a process that never called [`Self::start`].
    pub fn flush_at_exit() {
        if let Some(history) = HISTORY.get() {
            history.flush(recorder(), unix_now(), SETTLE_AT_EXIT_S);
        }
    }

    /// One pass: take what `recorder` holds, mark the minutes that ended
    /// `settle_s` ago or more, write both, and prune when it is due.
    fn flush(&self, recorder: &Recorder, now: i64, settle_s: i64) {
        let mut pending = self.pending.lock();
        for (minute, route_id, counts) in recorder.take() {
            pending
                .rows
                .entry((minute, route_id))
                .or_default()
                .add(&counts);
        }
        if self.speaks_for_node {
            pending.mark_present(now, settle_s);
        }
        if let Err(e) = self.write(&mut pending, now) {
            if !std::mem::replace(&mut pending.failing, true) {
                error!(error = %e, "the traffic history is not being written; it is tried again every few seconds");
            }
            pending.shed();
        } else if std::mem::take(&mut pending.failing) {
            info!("the traffic history is being written again");
        }
    }

    fn write(&self, pending: &mut Pending, now: i64) -> Result<(), String> {
        let store = match self.handle.store() {
            Some(store) => store,
            None => {
                let store = Arc::new(TrafficHistoryStore::open(&self.data_dir)?);
                *self.handle.0.write() = Some(Arc::clone(&store));
                store
            }
        };
        let rows: Vec<(i64, String, Counts)> = pending
            .rows
            .iter()
            .map(|((minute, route_id), counts)| (*minute, route_id.clone(), *counts))
            .collect();
        store.add_local(&rows, &pending.present)?;
        pending.rows.clear();
        pending.present.clear();
        if self.speaks_for_node && now - pending.pruned_at >= PRUNE_INTERVAL_S {
            pending.pruned_at = now;
            store.prune(now)?;
        }
        Ok(())
    }
}

impl Pending {
    fn mark_present(&mut self, now: i64, settle_s: i64) {
        let running = now - now.rem_euclid(60);
        let ended = (now - settle_s).div_euclid(60) * 60;
        let next = self
            .next_present
            .unwrap_or(running)
            // A clock set back: the minutes to come are not marked yet.
            .min(running)
            .max(ended - MARKED_AT_ONCE * 60);
        self.present
            .extend((next..ended).step_by(60).collect::<Vec<_>>());
        self.next_present = Some(next.max(ended));
    }

    /// Forget the oldest rows past [`PENDING_MAX`].
    fn shed(&mut self) {
        let mut dropped = 0;
        while self.rows.len() > PENDING_MAX {
            self.rows.pop_first();
            dropped += 1;
        }
        let surplus = self.present.len().saturating_sub(PENDING_MAX);
        self.present.drain(..surplus);
        if dropped > 0 {
            warn!(
                dropped,
                "traffic history counts dropped: too many wait for the database"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Column, Observation};
    use super::*;

    const T0: i64 = 1_800_000_000;

    fn served() -> Observation<'static> {
        Observation {
            route_id: Some("r1"),
            status: 200,
            elapsed: Duration::from_millis(5),
            served: true,
            refusal: None,
            bytes_sent: 10,
            cache_hit: None,
            sla_met: None,
        }
    }

    fn minutes_and_requests(history: &TrafficHistory) -> (i64, u64) {
        let rows = history
            .handle
            .store()
            .expect("open")
            .node_buckets(60, T0 - 3600, T0 + 86_400, None)
            .expect("read");
        (
            rows.iter().map(|row| row.minutes).sum(),
            rows.iter()
                .map(|row| row.counts.get(Column::Requests))
                .sum(),
        )
    }

    #[test]
    fn a_minute_is_marked_once_it_has_settled() {
        let dir = tempfile::tempdir().expect("a directory");
        let history = TrafficHistory::new(dir.path().into(), true);
        let recorder = Recorder::default();
        recorder.record_at(&served(), T0 + 5);
        history.flush(&recorder, T0 + 6, SETTLE_S);
        assert_eq!(minutes_and_requests(&history), (0, 1));
        history.flush(&recorder, T0 + 60 + SETTLE_S - 1, SETTLE_S);
        assert_eq!(minutes_and_requests(&history).0, 0);
        history.flush(&recorder, T0 + 60 + SETTLE_S, SETTLE_S);
        assert_eq!(minutes_and_requests(&history).0, 1);
        history.flush(&recorder, T0 + 60 + SETTLE_S + 15, SETTLE_S);
        assert_eq!(minutes_and_requests(&history).0, 1);
    }

    #[test]
    fn a_machine_that_slept_did_not_record() {
        let dir = tempfile::tempdir().expect("a directory");
        let history = TrafficHistory::new(dir.path().into(), true);
        let recorder = Recorder::default();
        history.flush(&recorder, T0, SETTLE_S);
        history.flush(&recorder, T0 + 8 * 3600, SETTLE_S);
        assert!(minutes_and_requests(&history).0 <= MARKED_AT_ONCE);
    }

    #[test]
    fn a_clock_set_back_does_not_stop_the_marks() {
        let dir = tempfile::tempdir().expect("a directory");
        let history = TrafficHistory::new(dir.path().into(), true);
        let recorder = Recorder::default();
        history.flush(&recorder, T0 + 7200, SETTLE_S);
        for minute in 0..5 {
            history.flush(&recorder, T0 + minute * 60 + SETTLE_S, SETTLE_S);
        }
        assert_eq!(minutes_and_requests(&history).0, 4);
    }

    #[test]
    fn a_restart_across_a_minute_leaves_no_gap() {
        let dir = tempfile::tempdir().expect("a directory");
        let recorder = Recorder::default();
        let stopped = TrafficHistory::new(dir.path().into(), true);
        stopped.flush(&recorder, T0, SETTLE_S);
        stopped.flush(&recorder, T0 + 50, SETTLE_AT_EXIT_S);
        let started = TrafficHistory::new(dir.path().into(), true);
        started.flush(&recorder, T0 + 65, SETTLE_S);
        started.flush(&recorder, T0 + 120 + SETTLE_S, SETTLE_S);
        assert_eq!(minutes_and_requests(&started).0, 2);
    }

    #[test]
    fn a_worker_marks_nothing() {
        let dir = tempfile::tempdir().expect("a directory");
        let history = TrafficHistory::new(dir.path().into(), false);
        let recorder = Recorder::default();
        recorder.record_at(&served(), T0);
        history.flush(&recorder, T0, SETTLE_S);
        history.flush(&recorder, T0 + 300, SETTLE_S);
        assert_eq!(minutes_and_requests(&history), (0, 1));
    }

    #[test]
    fn what_a_failed_write_held_is_written_later() {
        let dir = tempfile::tempdir().expect("a directory");
        let missing = dir.path().join("not-there-yet");
        let history = TrafficHistory::new(missing.clone(), true);
        let recorder = Recorder::default();
        for minute in 0..5 {
            recorder.record_at(&served(), T0 + minute * 60);
            history.flush(&recorder, T0 + minute * 60, SETTLE_S);
        }
        assert!(history.handle.store().is_none());
        std::fs::create_dir(&missing).expect("the directory appears");
        history.flush(&recorder, T0 + 300 + SETTLE_S, SETTLE_S);
        assert_eq!(minutes_and_requests(&history), (5, 5));
    }

    #[test]
    fn what_waits_for_the_database_is_bounded() {
        let mut pending = Pending::default();
        for row in 0..PENDING_MAX as i64 + 3 {
            pending
                .rows
                .insert((T0 + row * 60, "r1".into()), Counts::default());
        }
        pending.shed();
        assert_eq!(pending.rows.len(), PENDING_MAX);
        assert_eq!(
            pending.rows.first_key_value().map(|(key, _)| key.0),
            Some(T0 + 180),
            "the oldest go first"
        );
    }
}
