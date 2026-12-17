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

//! The old generation's side: the park signal each tracked connection
//! carries beside its close watch, and the batch of parked connections
//! the caller hands over.
//!
//! A connection's park mode moves by compare-and-swap only, so the park
//! and the deadline never both win (Story 12.16 AC #2):
//!
//! - `UNARMED` until its engine reaches the forwarding loop of a
//!   connection whose two sides are plain sockets, `RUNNING` from there;
//! - the caller moves `RUNNING -> PARK_REQ` and wakes the loop;
//! - the loop moves `PARK_REQ -> PARKED` and hands the connection over,
//!   or declines it, `PARK_REQ -> DRAIN`, when its state cannot cross;
//! - at the deadline the caller moves `PARK_REQ -> DRAIN`; when that
//!   fails on `PARKED`, the connection is already on its way;
//! - `DRAIN` never parks again in this generation, and `ENDED` is a loop
//!   that has stopped.

use std::net::TcpStream as StdTcpStream;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::{oneshot, Notify};
use tokio::time::Instant;

use super::frame::{Frame, MAX_TRANSFER_ITEMS};
use crate::table::StreamTable;
use crate::tracker::ConnectionTracker;

const UNARMED: u8 = 0;
const RUNNING: u8 = 1;
const PARK_REQ: u8 = 2;
const PARKED: u8 = 3;
const DRAIN: u8 = 4;
const ENDED: u8 = 5;

/// One connection's park mode, the wake of its forwarding loop, and
/// where it is handed once parked.
#[derive(Debug)]
pub(crate) struct ParkSignal {
    mode: AtomicU8,
    requested: Notify,
    handoff: Mutex<Option<oneshot::Sender<ParkedTcp>>>,
}

impl Default for ParkSignal {
    fn default() -> Self {
        ParkSignal {
            mode: AtomicU8::new(UNARMED),
            requested: Notify::new(),
            handoff: Mutex::new(None),
        }
    }
}

impl ParkSignal {
    fn handoff(&self) -> MutexGuard<'_, Option<oneshot::Sender<ParkedTcp>>> {
        // One slot set or taken whole: a poisoned lock is still usable.
        self.handoff.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn swap(&self, from: u8, to: u8) -> Result<u8, u8> {
        self.mode
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
    }

    /// Whether the connection is in a forwarding loop that can park.
    pub(crate) fn is_running(&self) -> bool {
        self.mode.load(Ordering::Acquire) == RUNNING
    }

    /// Ask the connection to park. The receiver gets it once parked, or
    /// closes when it declines, ends, or the deadline wins; `None` when
    /// it is not in a forwarding loop that can park.
    pub(crate) fn request(&self) -> Option<oneshot::Receiver<ParkedTcp>> {
        let (tx, rx) = oneshot::channel();
        *self.handoff() = Some(tx);
        if self.swap(RUNNING, PARK_REQ).is_err() {
            self.handoff().take();
            return None;
        }
        self.requested.notify_waiters();
        Some(rx)
    }

    /// The park deadline passed: the connection drains unless it parked
    /// first. Returns whether it did, its item then on its way.
    pub(crate) fn deadline_passed(&self) -> bool {
        match self.swap(PARK_REQ, DRAIN) {
            Ok(_) => {
                self.handoff().take();
                false
            }
            Err(mode) => mode == PARKED,
        }
    }
}

/// A forwarding loop's hold on its connection's [`ParkSignal`], from the
/// moment it can park. Dropping it marks the loop ended.
#[derive(Debug)]
pub(crate) struct ParkArm(Arc<ParkSignal>);

impl ParkArm {
    pub(crate) fn new(signal: Arc<ParkSignal>) -> ParkArm {
        signal.mode.store(RUNNING, Ordering::Release);
        ParkArm(signal)
    }

    /// Resolve once a park is requested. Cancel-safe: the wait is
    /// enabled before the mode is read, so a request in between still
    /// wakes it.
    pub(crate) async fn requested(&self) {
        loop {
            let notified = self.0.requested.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.0.mode.load(Ordering::Acquire) == PARK_REQ {
                return;
            }
            notified.await;
        }
    }

    /// Take the requested park: `false` when the deadline won it.
    pub(crate) fn claim(&self) -> bool {
        self.0.swap(PARK_REQ, PARKED).is_ok()
    }

    /// Refuse the requested park: the connection stays and drains.
    pub(crate) fn decline(&self) {
        if self.0.swap(PARK_REQ, DRAIN).is_ok() {
            self.0.handoff().take();
        }
    }

    /// Hand the claimed connection to whoever requested it. Nobody left
    /// to take it drops it, which resumes it.
    pub(crate) fn hand_off(&self, parked: ParkedTcp) {
        let handoff = self.0.handoff().take();
        if let Some(handoff) = handoff {
            // A receiver gone hands the item back here, and dropping it
            // resumes the connection.
            let _ = handoff.send(parked);
        }
    }

    /// The parked connection came back: it never parks again in this
    /// generation.
    pub(crate) fn resumed(&self) {
        self.0.mode.store(DRAIN, Ordering::Release);
    }
}

impl Drop for ParkArm {
    fn drop(&mut self) {
        self.0.mode.store(ENDED, Ordering::Release);
        self.0.handoff().take();
    }
}

/// What the caller decided for a parked connection, sent to its task.
#[derive(Debug)]
pub(crate) enum Decision {
    /// Forward again, on these sockets: the new generation refused it,
    /// or the transfer aborted.
    Resume {
        client: StdTcpStream,
        backend: StdTcpStream,
    },
    /// The new generation forwards it: write the `Transferred` row with
    /// `at` as its handover instant, give back everything, then signal
    /// `done`.
    Commit {
        at: DateTime<Utc>,
        done: oneshot::Sender<()>,
    },
}

/// One parked connection: its frame, its sockets out of the old runtime,
/// and the way back to its task. Dropped undecided, it resumes.
#[derive(Debug)]
pub(crate) struct ParkedTcp {
    stream_id: String,
    frame: Vec<u8>,
    sockets: Option<(StdTcpStream, StdTcpStream)>,
    decision: Option<oneshot::Sender<Decision>>,
}

impl ParkedTcp {
    pub(crate) fn new(
        stream_id: String,
        frame: Vec<u8>,
        client: StdTcpStream,
        backend: StdTcpStream,
        decision: oneshot::Sender<Decision>,
    ) -> ParkedTcp {
        ParkedTcp {
            stream_id,
            frame,
            sockets: Some((client, backend)),
            decision: Some(decision),
        }
    }

    fn resume(&mut self) {
        if let (Some(decision), Some((client, backend))) =
            (self.decision.take(), self.sockets.take())
        {
            // A task gone hands the sockets back in the error, and they
            // close with it.
            let _ = decision.send(Decision::Resume { client, backend });
        }
    }

    /// Tell the task it transferred. Its sockets close with `self`,
    /// never shut down: the new generation holds them. Returns the wait
    /// for the task to have given everything back.
    fn commit(&mut self, at: DateTime<Utc>) -> Option<oneshot::Receiver<()>> {
        let decision = self.decision.take()?;
        let (done, released) = oneshot::channel();
        decision.send(Decision::Commit { at, done }).ok()?;
        Some(released)
    }
}

impl Drop for ParkedTcp {
    fn drop(&mut self) {
        self.resume();
    }
}

/// One parked connection as the caller sends it.
#[derive(Debug)]
pub struct ParkedItem<'a> {
    /// Its index, the id `READY` refuses it by.
    pub index: u32,
    /// Its stream.
    pub stream_id: &'a str,
    /// The encoded `TCP_CONNECTION` frame.
    pub frame: &'a [u8],
    /// The descriptors to send beside it, client then backend.
    pub fds: [BorrowedFd<'a>; 2],
}

/// The connections this worker parked for a transfer, by index, the
/// order their frames are sent in. Until [`ParkedBatch::commit`] each
/// keeps its sockets here and its permit in this generation's caps
/// region; dropping the batch, or [`ParkedBatch::abort`], resumes every
/// one still in it, which the upgrade quiesce then drains.
#[derive(Debug, Default)]
pub struct ParkedBatch {
    items: Vec<Option<ParkedTcp>>,
}

impl ParkedBatch {
    /// Connections parked: the TCP count `END` announces.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether nothing parked.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The parked connections not resumed yet, in index order.
    pub fn items(&self) -> impl Iterator<Item = ParkedItem<'_>> {
        self.items.iter().zip(0u32..).filter_map(|(item, index)| {
            let item = item.as_ref()?;
            let (client, backend) = item.sockets.as_ref()?;
            Some(ParkedItem {
                index,
                stream_id: &item.stream_id,
                frame: &item.frame,
                fds: [client.as_fd(), backend.as_fd()],
            })
        })
    }

    /// The `END` frame of this batch.
    pub fn end_frame(&self) -> Frame {
        Frame::End {
            tcp: u32::try_from(self.items.len()).unwrap_or(u32::MAX),
            udp: 0,
        }
    }

    /// Resume the connections `READY` refused, by index: each goes back
    /// to its forwarding loop at once, to drain with the rest of this
    /// generation. An index not in the batch is ignored.
    pub fn resume(&mut self, refused: &[u32]) {
        for &index in refused {
            if let Some(slot) = self.items.get_mut(index as usize) {
                drop(slot.take());
            }
        }
    }

    /// The new generation forwards what it did not refuse: each
    /// connection still in the batch writes its `Transferred` row with
    /// one handover instant, leaves this worker's tracker and gives back
    /// its caps permit, backend slot and gauges; its descriptors here
    /// close without `shutdown(2)`. Call it only once `COMMITTED` is
    /// read. Resolves once every one has; returns how many transferred.
    pub async fn commit(mut self) -> usize {
        let at = Utc::now();
        let released: Vec<oneshot::Receiver<()>> = self
            .items
            .drain(..)
            .flatten()
            .filter_map(|mut item| item.commit(at))
            .collect();
        let transferred = released.len();
        for done in released {
            // A task that ended without signalling has given everything
            // back by ending.
            let _ = done.await;
        }
        transferred
    }

    /// Resume every connection still in the batch: `ABORT` sent, or the
    /// channel lost before `COMMITTED`.
    pub fn abort(self) {
        drop(self);
    }
}

/// Ask every eligible forwarding connection of `tracker` to park, and
/// collect those that do by `wait` from now. Eligible: in a forwarding
/// loop over two plain sockets, not draining, on a stream `table` holds
/// and that transfers under `node_transfers`
/// ([`lorica_config::models::Stream::transfers_on_upgrade`]). At most
/// [`MAX_TRANSFER_ITEMS`] are asked.
pub(crate) async fn park(
    tracker: ConnectionTracker,
    table: Arc<StreamTable>,
    node_transfers: bool,
    wait: Duration,
) -> ParkedBatch {
    let deadline = Instant::now() + wait;
    let requests = tracker.request_parks(
        |entry| {
            table
                .stream(entry.stream_id)
                .is_some_and(|stream| stream.transfers_on_upgrade(node_transfers))
        },
        MAX_TRANSFER_ITEMS as usize,
    );
    let mut items = Vec::with_capacity(requests.len());
    for (signal, mut item) in requests {
        let parked = match tokio::time::timeout_at(deadline, &mut item).await {
            Ok(parked) => parked.ok(),
            Err(_) if signal.deadline_passed() => item.await.ok(),
            Err(_) => None,
        };
        items.extend(parked.map(Some));
    }
    ParkedBatch { items }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armed() -> (Arc<ParkSignal>, ParkArm) {
        let signal = Arc::new(ParkSignal::default());
        let arm = ParkArm::new(Arc::clone(&signal));
        (signal, arm)
    }

    fn socket_pair() -> (StdTcpStream, StdTcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let connected = StdTcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (connected, listener.accept().unwrap().0)
    }

    #[test]
    fn a_connection_not_in_a_forwarding_loop_is_never_asked() {
        let signal = ParkSignal::default();
        assert!(signal.request().is_none());
        let (signal, arm) = armed();
        drop(arm);
        assert!(signal.request().is_none(), "an ended loop");
    }

    #[test]
    fn the_deadline_wins_a_park_not_claimed_yet_and_the_claim_then_fails() {
        let (signal, arm) = armed();
        let mut item = signal.request().expect("a running loop is asked");
        assert!(!signal.deadline_passed());
        assert!(!arm.claim());
        assert!(matches!(
            item.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(signal.request().is_none(), "never asked again");
    }

    #[test]
    fn a_claimed_park_beats_the_deadline() {
        let (signal, arm) = armed();
        let _item = signal.request().expect("asked");
        assert!(arm.claim());
        assert!(signal.deadline_passed(), "the item is on its way");
        arm.resumed();
        assert!(
            signal.request().is_none(),
            "a resumed loop never parks again"
        );
    }

    #[test]
    fn a_declined_park_closes_its_receiver() {
        let (signal, arm) = armed();
        let mut item = signal.request().expect("asked");
        arm.decline();
        assert!(matches!(
            item.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(!signal.deadline_passed());
    }

    #[tokio::test]
    async fn a_request_wakes_a_loop_already_waiting() {
        let (signal, arm) = armed();
        let waiting = tokio::spawn(async move {
            arm.requested().await;
            arm
        });
        tokio::task::yield_now().await;
        let _item = signal.request().expect("asked");
        let arm = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .expect("woken")
            .unwrap();
        assert!(arm.claim());
    }

    #[tokio::test]
    async fn a_parked_item_dropped_undecided_resumes_its_connection() {
        let (client, backend) = socket_pair();
        let (decided, decision) = oneshot::channel();
        drop(ParkedTcp::new(
            "s".into(),
            Vec::new(),
            client,
            backend,
            decided,
        ));
        assert!(matches!(decision.await, Ok(Decision::Resume { .. })));
    }

    #[tokio::test]
    async fn a_batch_resumes_what_ready_refused_and_commits_the_rest() {
        let mut decisions = Vec::new();
        let mut items = Vec::new();
        for _ in 0..3 {
            let (client, backend) = socket_pair();
            let (decided, decision) = oneshot::channel();
            items.push(Some(ParkedTcp::new(
                "s".into(),
                vec![1],
                client,
                backend,
                decided,
            )));
            decisions.push(decision);
        }
        let mut batch = ParkedBatch { items };
        assert_eq!(batch.end_frame(), Frame::End { tcp: 3, udp: 0 });
        batch.resume(&[1, 7]);
        assert_eq!(
            batch.items().map(|item| item.index).collect::<Vec<_>>(),
            vec![0, 2]
        );
        let tasks: Vec<_> = decisions
            .into_iter()
            .map(|decision| {
                tokio::spawn(async move {
                    match decision.await.unwrap() {
                        Decision::Resume { .. } => "resumed",
                        Decision::Commit { done, .. } => {
                            done.send(()).unwrap();
                            "committed"
                        }
                    }
                })
            })
            .collect();
        assert_eq!(batch.commit().await, 2);
        let mut outcomes = Vec::new();
        for task in tasks {
            outcomes.push(task.await.unwrap());
        }
        assert_eq!(outcomes, vec!["committed", "resumed", "committed"]);
    }
}
