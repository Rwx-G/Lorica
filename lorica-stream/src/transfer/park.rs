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
//! or session carries beside its close watch, and the batch of parked
//! items the caller hands over.
//!
//! An item's park mode moves by compare-and-swap only, so the park and
//! the deadline never both win (Story 12.16 AC #2):
//!
//! - `UNARMED` until its engine reaches the forwarding loop of a
//!   connection whose two sides are plain sockets, or serves a UDP
//!   session whose upstream socket is connected, `RUNNING` from there;
//! - the caller moves `RUNNING -> PARK_REQ` and wakes the loop;
//! - the loop moves `PARK_REQ -> PARKED` and hands the connection over,
//!   or declines it, `PARK_REQ -> DRAIN`, when its state cannot cross;
//! - at the deadline the caller moves `PARK_REQ -> DRAIN`; when that
//!   fails on `PARKED`, the connection is already on its way;
//! - `DRAIN` never parks again in this generation, and `ENDED` is a loop
//!   that has stopped.

use std::collections::HashSet;
use std::net::{TcpStream as StdTcpStream, UdpSocket as StdUdpSocket};
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::{oneshot, Notify};
use tokio::time::Instant;

use lorica_config::models::StreamProtocol;

use super::frame::{Frame, SlotDrops, UdpSessionKey, MAX_TRANSFER_ITEMS};
use super::slots::{SlotHolds, SlotReadHold, SlotRegistry};
use crate::handler::DatagramHandler;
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
    handoff: Mutex<Option<oneshot::Sender<AnyParked>>>,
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
    fn handoff(&self) -> MutexGuard<'_, Option<oneshot::Sender<AnyParked>>> {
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
    pub(crate) fn request(&self) -> Option<oneshot::Receiver<AnyParked>> {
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

    /// Hand the claimed item to whoever requested it. Nobody left to take
    /// it drops it, which resumes it.
    pub(crate) fn hand_off(&self, parked: AnyParked) {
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

    /// A claimed park that cannot go ahead after all: nothing is handed
    /// over, the requester's wait ends, and the item never parks again
    /// in this generation.
    pub(crate) fn abandon(&self) {
        self.0.mode.store(DRAIN, Ordering::Release);
        self.0.handoff().take();
    }
}

impl Drop for ParkArm {
    fn drop(&mut self) {
        self.0.mode.store(ENDED, Ordering::Release);
        self.0.handoff().take();
    }
}

/// What the caller decided for a parked item, sent to its task. `S` is
/// what crossed: a connection's two sockets, a session's upstream one.
#[derive(Debug)]
pub(crate) enum Decision<S> {
    /// Forward again, on these sockets: the new generation refused it,
    /// or the transfer aborted.
    Resume(S),
    /// The new generation forwards it: write the `Transferred` row with
    /// `at` as its handover instant, give back everything, then signal
    /// `done`.
    Commit {
        at: DateTime<Utc>,
        done: oneshot::Sender<()>,
    },
}

/// What a parked item's descriptors are, in the order its frame type
/// sends them.
pub(crate) trait Crossing: std::fmt::Debug + Send + 'static {
    fn fds(&self) -> Vec<BorrowedFd<'_>>;
}

impl Crossing for (StdTcpStream, StdTcpStream) {
    fn fds(&self) -> Vec<BorrowedFd<'_>> {
        vec![self.0.as_fd(), self.1.as_fd()]
    }
}

impl Crossing for StdUdpSocket {
    fn fds(&self) -> Vec<BorrowedFd<'_>> {
        vec![self.as_fd()]
    }
}

/// One parked item: its frame, its sockets out of the old runtime, and
/// the way back to its task. Dropped undecided, it resumes.
#[derive(Debug)]
pub(crate) struct Parked<S: Crossing> {
    stream_id: String,
    /// A UDP session's key, which it is declared kept by when refused.
    session: Option<UdpSessionKey>,
    frame: Vec<u8>,
    sockets: Option<S>,
    decision: Option<oneshot::Sender<Decision<S>>>,
}

/// A parked TCP connection: its client then its backend socket.
pub(crate) type ParkedTcp = Parked<(StdTcpStream, StdTcpStream)>;

/// A parked UDP session: its upstream socket. Its slot socket stays: the
/// new generation holds its own descriptor of it.
pub(crate) type ParkedUdp = Parked<StdUdpSocket>;

/// A parked item of either kind, as the park signal hands it over.
#[derive(Debug)]
pub(crate) enum AnyParked {
    Tcp(ParkedTcp),
    Udp(ParkedUdp),
}

impl AnyParked {
    fn stream_id(&self) -> &str {
        match self {
            AnyParked::Tcp(p) => &p.stream_id,
            AnyParked::Udp(p) => &p.stream_id,
        }
    }

    fn frame(&self) -> &[u8] {
        match self {
            AnyParked::Tcp(p) => &p.frame,
            AnyParked::Udp(p) => &p.frame,
        }
    }

    fn fds(&self) -> Option<Vec<BorrowedFd<'_>>> {
        match self {
            AnyParked::Tcp(p) => p.sockets.as_ref().map(Crossing::fds),
            AnyParked::Udp(p) => p.sockets.as_ref().map(Crossing::fds),
        }
    }

    fn protocol(&self) -> StreamProtocol {
        match self {
            AnyParked::Tcp(_) => StreamProtocol::Tcp,
            AnyParked::Udp(_) => StreamProtocol::Udp,
        }
    }

    fn session(&self) -> Option<&UdpSessionKey> {
        match self {
            AnyParked::Tcp(_) => None,
            AnyParked::Udp(p) => p.session.as_ref(),
        }
    }

    fn commit(&mut self, at: DateTime<Utc>) -> Option<oneshot::Receiver<()>> {
        match self {
            AnyParked::Tcp(p) => p.commit(at),
            AnyParked::Udp(p) => p.commit(at),
        }
    }
}

impl<S: Crossing> Parked<S> {
    pub(crate) fn new(
        stream_id: String,
        frame: Vec<u8>,
        sockets: S,
        decision: oneshot::Sender<Decision<S>>,
    ) -> Self {
        Parked {
            stream_id,
            session: None,
            frame,
            sockets: Some(sockets),
            decision: Some(decision),
        }
    }

    /// This item is the UDP session `key`.
    pub(crate) fn of_session(mut self, key: UdpSessionKey) -> Self {
        self.session = Some(key);
        self
    }

    fn resume(&mut self) {
        if let (Some(decision), Some(sockets)) = (self.decision.take(), self.sockets.take()) {
            // A task gone hands the sockets back in the error, and they
            // close with it.
            let _ = decision.send(Decision::Resume(sockets));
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

impl<S: Crossing> Drop for Parked<S> {
    fn drop(&mut self) {
        self.resume();
    }
}

/// One parked item as the caller sends it.
#[derive(Debug)]
pub struct ParkedItem<'a> {
    /// Its index, the id `READY` refuses it by.
    pub index: u32,
    /// Its stream.
    pub stream_id: &'a str,
    /// What it is: TCP, a connection; UDP, a session.
    pub protocol: StreamProtocol,
    /// The encoded frame: `TCP_CONNECTION` or `UDP_SESSION`.
    pub frame: &'a [u8],
    /// The descriptors to send beside it, as many as its frame type
    /// carries: a connection's client then backend socket, a session's
    /// upstream socket.
    pub fds: Vec<BorrowedFd<'a>>,
}

/// The connections and sessions this worker parked for a transfer, by
/// index, the order their frames are sent in. Until
/// [`ParkedBatch::commit`] each keeps its sockets here and its permit in
/// this generation's caps region; dropping the batch, or
/// [`ParkedBatch::abort`], resumes every one still in it, which the
/// upgrade quiesce then drains.
///
/// The batch also holds this worker's reads of the slot sockets of
/// every UDP stream that transfers, stopped before any session was
/// asked to park: dropping or aborting the batch resumes them, a commit
/// keeps them stopped for the rest of this generation, the new one
/// reading those sockets from then on. It carries what the new
/// generation must learn beside the items: each slot socket's overflow
/// count ([`ParkedBatch::slot_drops`]) and the UDP sessions this
/// generation keeps ([`ParkedBatch::kept_sessions`]).
#[derive(Debug, Default)]
pub struct ParkedBatch {
    items: Vec<Option<AnyParked>>,
    slot_reads: Option<SlotReadHold>,
    /// The sessions of the held streams that stay here.
    kept: Vec<UdpSessionKey>,
    drops: Vec<SlotDrops>,
}

impl ParkedBatch {
    /// Items parked, both kinds: the sum of the counts `END` announces.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether nothing parked.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Each slot socket's overflow count where this worker stopped
    /// counting it at the park, for every slot socket it holds whose
    /// count it knows: send each as [`Frame::SlotDrops`] before the
    /// items, so the new generation counts on from there (see
    /// [`crate::transfer`]'s rule, in `slots`).
    pub fn slot_drops(&self) -> &[SlotDrops] {
        &self.drops
    }

    /// The UDP sessions of the streams whose reads this batch holds that
    /// stay in this generation: those not parked (still selecting their
    /// backend, declining, or past the deadline) and, once
    /// [`ParkedBatch::resume`] has run, those `READY` refused. Send each
    /// as [`Frame::SessionKept`] between `READY` and `COMMIT`: their
    /// clients' datagrams reach this worker only through
    /// [`crate::StreamRuntimeHandle::inject_datagram`] after a commit.
    pub fn kept_sessions(&self) -> &[UdpSessionKey] {
        &self.kept
    }

    /// The parked items not resumed yet, in index order.
    pub fn items(&self) -> impl Iterator<Item = ParkedItem<'_>> {
        self.items.iter().zip(0u32..).filter_map(|(item, index)| {
            let item = item.as_ref()?;
            Some(ParkedItem {
                index,
                stream_id: item.stream_id(),
                protocol: item.protocol(),
                frame: item.frame(),
                fds: item.fds()?,
            })
        })
    }

    /// The `END` frame of this batch.
    pub fn end_frame(&self) -> Frame {
        let udp = self
            .items
            .iter()
            .filter(|item| matches!(item, Some(AnyParked::Udp(_))))
            .count();
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        Frame::End {
            tcp: count(self.items.len() - udp),
            udp: count(udp),
        }
    }

    /// Resume the items `READY` refused, by index: each goes back to its
    /// forwarding loop at once, to drain with the rest of this
    /// generation. An index not in the batch is ignored. A refused UDP
    /// session takes its client's datagrams from
    /// [`crate::StreamRuntimeHandle::inject_datagram`] from now on: this
    /// worker no longer reads its slot socket.
    pub fn resume(&mut self, refused: &[u32]) {
        for &index in refused {
            let Some(item) = self.items.get_mut(index as usize).and_then(Option::take) else {
                continue;
            };
            if let Some(key) = item.session() {
                self.kept.push(key.clone());
            }
        }
    }

    /// The new generation forwards what it did not refuse: each item
    /// still in the batch writes its `Transferred` row with one handover
    /// instant, leaves this worker's tracker and gives back its caps
    /// permit, backend slot and gauges; its descriptors here close
    /// without `shutdown(2)`. The slot reads stay stopped. Call it only
    /// once `COMMITTED` is read. Resolves once every one has; returns how
    /// many transferred.
    pub async fn commit(mut self) -> usize {
        if let Some(hold) = self.slot_reads.take() {
            hold.keep();
        }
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

    /// Resume every item still in the batch, and this worker's slot
    /// reads: `ABORT` sent, or the channel lost before `COMMITTED`.
    pub fn abort(self) {
        drop(self);
    }
}

/// Stop this worker's reads of the slot sockets of every UDP stream that
/// transfers, and its count of their overflow on every slot socket, then
/// ask every eligible item of `tracker` to park, and collect those that
/// do by `wait` from now. Eligible: a TCP connection in a forwarding loop
/// over two plain sockets, or an open UDP session, not draining, on a
/// stream `table` holds and that transfers under `node_transfers`
/// ([`lorica_config::models::Stream::transfers_on_upgrade`]). At most
/// [`MAX_TRANSFER_ITEMS`] are asked. The batch carries each slot
/// socket's count from `slots`, and the sessions of those streams `udp`
/// still holds that did not park.
pub(crate) async fn park(
    tracker: ConnectionTracker,
    table: Arc<StreamTable>,
    holds: SlotHolds,
    slots: SlotRegistry,
    udp: Option<Arc<dyn DatagramHandler>>,
    node_transfers: bool,
    wait: Duration,
) -> ParkedBatch {
    let deadline = Instant::now() + wait;
    let held: Vec<String> = table
        .streams()
        .filter(|s| s.protocol == StreamProtocol::Udp && s.transfers_on_upgrade(node_transfers))
        .map(|s| s.id.clone())
        .collect();
    let held_streams: HashSet<String> = held.iter().cloned().collect();
    // Before any session is asked: no client datagram reaches a session
    // after its state was taken. Every loop is between two datagrams
    // here, on the runtime's one thread, so the counts read next are
    // where each slot socket's count stopped.
    let slot_reads = holds.hold(held);
    holds.hand_counting_over();
    let drops = slots.drops();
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
    // The reads are held, so no session of these streams opens from now
    // on; one that parked crosses unless `READY` refuses it.
    let crossing: HashSet<&UdpSessionKey> = items
        .iter()
        .flatten()
        .filter_map(AnyParked::session)
        .collect();
    let kept = udp
        .map(|udp| udp.sessions_on(&held_streams))
        .unwrap_or_default()
        .into_iter()
        .filter(|key| !crossing.contains(key))
        .collect();
    ParkedBatch {
        items,
        slot_reads: Some(slot_reads),
        kept,
        drops,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armed() -> (Arc<ParkSignal>, ParkArm) {
        let signal = Arc::new(ParkSignal::default());
        let arm = ParkArm::new(Arc::clone(&signal));
        (signal, arm)
    }

    fn session(port: u16) -> UdpSessionKey {
        UdpSessionKey {
            stream_id: "u".into(),
            bind_gen: 1,
            local: "192.0.2.1:53".parse().unwrap(),
            client: std::net::SocketAddr::new("192.0.2.10".parse().unwrap(), port),
        }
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
        let (decided, decision) = oneshot::channel();
        drop(ParkedTcp::new(
            "s".into(),
            Vec::new(),
            socket_pair(),
            decided,
        ));
        assert!(matches!(decision.await, Ok(Decision::Resume(_))));
    }

    #[tokio::test]
    async fn a_batch_resumes_what_ready_refused_and_commits_the_rest() {
        let mut decisions = Vec::new();
        let mut items = Vec::new();
        for _ in 0..3 {
            let (decided, decision) = oneshot::channel();
            items.push(Some(AnyParked::Tcp(ParkedTcp::new(
                "s".into(),
                vec![1],
                socket_pair(),
                decided,
            ))));
            decisions.push(decision);
        }
        let (decided, udp_decision) = oneshot::channel();
        let upstream = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        items.push(Some(AnyParked::Udp(
            ParkedUdp::new("u".into(), vec![2], upstream, decided).of_session(session(1000)),
        )));
        let holds = SlotHolds::default();
        let mut batch = ParkedBatch {
            items,
            slot_reads: Some(holds.hold(vec!["u".into()])),
            kept: vec![session(2000)],
            drops: Vec::new(),
        };
        assert_eq!(batch.end_frame(), Frame::End { tcp: 3, udp: 1 });
        let fds: Vec<usize> = batch.items().map(|item| item.fds.len()).collect();
        assert_eq!(fds, vec![2, 2, 2, 1]);
        let udp_task = tokio::spawn(async move {
            match udp_decision.await.unwrap() {
                Decision::Resume(_) => "resumed",
                Decision::Commit { done, .. } => {
                    done.send(()).unwrap();
                    "committed"
                }
            }
        });
        batch.resume(&[1, 7]);
        assert_eq!(
            batch.items().map(|item| item.index).collect::<Vec<_>>(),
            vec![0, 2, 3]
        );
        assert_eq!(
            batch.kept_sessions(),
            [session(2000)],
            "a refused connection is no kept session"
        );
        let tasks: Vec<_> = decisions
            .into_iter()
            .map(|decision| {
                tokio::spawn(async move {
                    match decision.await.unwrap() {
                        Decision::Resume(_) => "resumed",
                        Decision::Commit { done, .. } => {
                            done.send(()).unwrap();
                            "committed"
                        }
                    }
                })
            })
            .collect();
        assert_eq!(batch.commit().await, 3);
        let mut outcomes = Vec::new();
        for task in tasks {
            outcomes.push(task.await.unwrap());
        }
        assert_eq!(outcomes, vec!["committed", "resumed", "committed"]);
        assert_eq!(udp_task.await.unwrap(), "committed");
        assert!(
            holds.is_held("u", || false),
            "a commit keeps the slot reads stopped for this generation"
        );
    }

    #[tokio::test]
    async fn a_refused_session_is_declared_kept() {
        let (decided, decision) = oneshot::channel();
        let upstream = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        let mut batch = ParkedBatch {
            items: vec![Some(AnyParked::Udp(
                ParkedUdp::new("u".into(), vec![2], upstream, decided).of_session(session(1000)),
            ))],
            ..ParkedBatch::default()
        };
        assert!(batch.kept_sessions().is_empty());
        batch.resume(&[0]);
        assert_eq!(batch.kept_sessions(), [session(1000)]);
        assert!(matches!(decision.await, Ok(Decision::Resume(_))));
    }

    #[test]
    fn an_aborted_batch_resumes_its_slot_reads() {
        let holds = SlotHolds::default();
        let batch = ParkedBatch {
            items: Vec::new(),
            slot_reads: Some(holds.hold(vec!["u".into()])),
            ..ParkedBatch::default()
        };
        assert!(holds.is_held("u", || false));
        batch.abort();
        assert!(!holds.is_held("u", || false));
    }
}
