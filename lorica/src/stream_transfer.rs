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

//! The live-transfer protocol one pair of workers runs at a hot upgrade
//! (Story 12.16): the outgoing worker of a slot hands what can cross to
//! the incoming worker of the same slot, over their channel
//! ([`lorica_worker::transfer`]).
//!
//! | Step | Outgoing worker | Incoming worker |
//! |---|---|---|
//! | 1 | | `HELLO`, its protocol version and slot, at start |
//! | 2 | reads `HELLO` within the timeout, parks what transfers | |
//! | 3 | each item, its descriptors beside it, stop-and-wait; then `END` | offers each item to its engine |
//! | 4 | | `READY`, the items it refused listed |
//! | 5 | resumes the refused ones, sends `COMMIT` | |
//! | 6 | | `COMMITTED`, then forwards |
//! | 7 | releases what crossed once `COMMITTED` is read | |
//!
//! Every way out before step 7 keeps or gives back every connection on
//! exactly one side, never both:
//!
//! - no `READY` within the timeout, an `END` the items do not match, or
//!   the channel closing first: the outgoing side sends `ABORT`, resumes
//!   everything and drains it with the rest of its generation. On
//!   `ABORT`, or on the channel closing before `READY`, the incoming side
//!   lets go of what it adopted, its descriptors closed without
//!   `shutdown(2)`.
//! - no `COMMITTED` within the timeout: the outgoing side shuts the
//!   channel down, so a `COMMITTED` sent from then on fails and its
//!   sender aborts, then reads what was queued before: a `COMMITTED`
//!   there commits, nothing aborts. Which side keeps the connections is
//!   decided by the kernel's ordering of that one send against the
//!   shutdown, never by two clocks.
//! - the channel closing after `READY` with nothing queued is a commit on
//!   the incoming side (the outgoing worker died after `READY`, and its
//!   descriptors died with it): presumed commit. The outgoing side never
//!   closes after `READY` without sending `ABORT` or reading `COMMITTED`.
//!
//! Both sides run blocking on a thread of their own, the channel's waits
//! bounded by deadlines.
//!
//! # Fault injection (IV3)
//!
//! A build with the `transfer-fault-injection` feature, or a test build,
//! reads [`TRANSFER_FAULT_ENV`] in each incoming worker and fails its
//! side of the transfer on purpose: `fail-mid-way` closes the channel
//! after the first item, before `READY`; `refuse-first-udp` refuses the
//! first UDP session offered. A release build compiles the read out, so
//! the variable does nothing there. The end-to-end image enables the
//! feature to check that a failed transfer drains what it held.

use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lorica_stream::transfer::{
    decode, Frame, FrameType, MAX_FDS_PER_FRAME, MAX_FRAME_LEN, TRANSFER_PROTOCOL_VERSION,
};
use lorica_stream::{Adoption, ParkedBatch, StreamRuntimeHandle, TransferRequest};
use lorica_worker::transfer::{TransferChannel, TransferChannelError};

/// The variable a fault-injection build reads for the fault its incoming
/// workers inject.
pub const TRANSFER_FAULT_ENV: &str = "LORICA_TRANSFER_FAULT";

/// A failure the incoming side injects on purpose (IV3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferFault {
    /// Close the channel after the first item, before `READY`.
    FailMidWay,
    /// Refuse the first UDP session offered.
    RefuseFirstUdp,
}

impl TransferFault {
    /// Every fault, for parsing and tests.
    pub const ALL: [TransferFault; 2] = [TransferFault::FailMidWay, TransferFault::RefuseFirstUdp];

    /// The value [`TRANSFER_FAULT_ENV`] names it by.
    pub fn as_str(self) -> &'static str {
        match self {
            TransferFault::FailMidWay => "fail-mid-way",
            TransferFault::RefuseFirstUdp => "refuse-first-udp",
        }
    }

    /// The fault `value` names.
    pub fn parse(value: &str) -> Option<TransferFault> {
        TransferFault::ALL.into_iter().find(|f| f.as_str() == value)
    }
}

/// The fault [`TRANSFER_FAULT_ENV`] asks for, in a build that injects.
#[cfg(any(test, feature = "transfer-fault-injection"))]
pub fn injected_fault() -> Option<TransferFault> {
    let value = std::env::var(TRANSFER_FAULT_ENV).ok()?;
    let fault = TransferFault::parse(&value);
    if fault.is_none() {
        tracing::warn!(value = %value, "unknown live-transfer fault, none injected");
    }
    fault
}

/// The fault [`TRANSFER_FAULT_ENV`] asks for: none, in a build that does
/// not inject.
#[cfg(not(any(test, feature = "transfer-fault-injection")))]
pub fn injected_fault() -> Option<TransferFault> {
    None
}

/// What the outgoing side parked, as the protocol drives it.
pub trait OutgoingBatch {
    /// Whether nothing parked.
    fn is_empty(&self) -> bool;
    /// Hand every item not resumed, in index order, to `send`: its
    /// encoded frame and the descriptors beside it. Stops at the first
    /// error, which it returns.
    fn send_each(
        &self,
        send: &mut dyn FnMut(&[u8], &[BorrowedFd<'_>]) -> Result<(), TransferChannelError>,
    ) -> Result<(), TransferChannelError>;
    /// The `END` frame announcing them.
    fn end_frame(&self) -> Frame;
    /// Resume the items `READY` refused, by index.
    fn resume(&mut self, refused: &[u32]);
    /// `COMMITTED` read: release what crossed. Returns how many did.
    fn commit(self) -> usize;
    /// Resume everything still parked.
    fn abort(self);
}

/// What the incoming side adopts, as the protocol drives it.
pub trait IncomingAdoption {
    /// Offer one item, its encoded frame and the descriptors that came
    /// with it. An item it cannot adopt is counted refused, its
    /// descriptors closed.
    fn offer(&mut self, frame: &[u8], fds: Vec<OwnedFd>);
    /// Count one item refused without offering it.
    fn refuse_item(&mut self);
    /// Items received so far, refused ones included.
    fn items(&self) -> u32;
    /// The `READY` frame.
    fn ready_frame(&self) -> Frame;
    /// Forward what was adopted.
    fn commit(self);
    /// Let go of what was adopted.
    fn abort(self);
}

/// Why the outgoing side kept everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutgoingAbort {
    /// An item or `END` could not be sent in time.
    SendFailed,
    /// No `READY` in time, or the channel closed first.
    NoReady,
    /// `READY` counted other items than were sent.
    ReadyMismatch,
    /// `COMMIT` could not be sent, or no `COMMITTED` was read.
    NotCommitted,
    /// The incoming side sent a frame out of turn.
    Violation,
}

/// How the outgoing side of one transfer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutgoingOutcome {
    /// No `HELLO` in time, or one this side does not speak: nothing was
    /// parked.
    NoPeer,
    /// Nothing parked: the channel closed without an item.
    NothingParked,
    /// Everything parked resumed.
    Aborted(OutgoingAbort),
    /// `COMMITTED` read.
    Committed {
        /// Items that crossed.
        transferred: usize,
    },
}

impl OutgoingOutcome {
    /// What crossed, the count the `transfer` message's `ack` carries.
    pub fn transferred(self) -> usize {
        match self {
            OutgoingOutcome::Committed { transferred } => transferred,
            _ => 0,
        }
    }
}

/// Why the incoming side let go of what it adopted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingAbort {
    /// The outgoing side sent `ABORT`.
    Aborted,
    /// The channel closed, or went quiet, before `END`.
    LostBeforeEnd,
    /// `END` counted other items than arrived.
    EndMismatch,
    /// `READY` could not be sent.
    ReadyNotSent,
    /// No decision in time after `READY`.
    NoDecision,
    /// `COMMITTED` could not be sent: the outgoing side gave up first.
    CommittedNotSent,
    /// The outgoing side sent a frame out of turn.
    Violation,
    /// An injected fault (IV3).
    Injected,
}

/// How the incoming side of one transfer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingOutcome {
    /// The channel closed or stayed quiet before any item: nothing to
    /// adopt.
    NoTransfer,
    /// What was adopted was let go.
    Aborted(IncomingAbort),
    /// What was adopted forwards.
    Committed {
        /// Items received, refused ones included.
        items: u32,
        /// The channel closed after `READY` without a `COMMIT`.
        presumed: bool,
    },
}

/// The incoming side's bounds. It does not know the outgoing side's
/// timeout, so each wait takes the longest the setting allows, and the
/// first one also the outgoing generation's time to decide to drain.
#[derive(Debug, Clone, Copy)]
pub struct IncomingBounds {
    /// From `HELLO` to the first frame.
    pub first_frame: Duration,
    /// Between two frames before `END`.
    pub step: Duration,
    /// From `READY` to `COMMIT` or `ABORT`.
    pub decision: Duration,
}

fn send(
    channel: &TransferChannel,
    frame: &Frame,
    deadline: Instant,
) -> Result<(), TransferChannelError> {
    let bytes = frame
        .encode()
        .map_err(|_| TransferChannelError::Protocol("a control frame did not encode"))?;
    channel.send_frame(&bytes, &[], deadline)
}

/// One received frame, sorted.
enum Received {
    Item {
        bytes: Vec<u8>,
        fds: Vec<OwnedFd>,
    },
    Control(Frame),
    /// Undecodable, or a type out of place.
    Bad,
}

fn is_item(frame_type: FrameType) -> bool {
    matches!(frame_type, FrameType::TcpConnection | FrameType::UdpSession)
}

fn receive(channel: &TransferChannel, deadline: Instant) -> Result<Received, TransferChannelError> {
    let frame = channel.recv_frame(MAX_FRAME_LEN, MAX_FDS_PER_FRAME, deadline)?;
    let Some(frame_type) = frame.bytes.first().and_then(|b| FrameType::of(*b)) else {
        return Ok(Received::Bad);
    };
    if is_item(frame_type) {
        return Ok(Received::Item {
            bytes: frame.bytes,
            fds: frame.fds,
        });
    }
    Ok(match decode(&frame.bytes, frame.fds) {
        Ok((control, _)) => Received::Control(control),
        Err(_) => Received::Bad,
    })
}

/// Run the outgoing side of one transfer (BLOCKING): wait for the
/// incoming worker's `HELLO` on `channel` for `slot`, `park` what
/// transfers, hand it over, and release it once `COMMITTED` is read.
/// `timeout` bounds each wait, `stream_transfer_timeout_ms`.
pub fn run_outgoing<B: OutgoingBatch>(
    channel: &TransferChannel,
    slot: u32,
    timeout: Duration,
    park: impl FnOnce() -> B,
) -> OutgoingOutcome {
    match receive(channel, Instant::now() + timeout) {
        Ok(Received::Control(Frame::Hello {
            version,
            slot: peer,
        })) if version == TRANSFER_PROTOCOL_VERSION && peer == slot => {}
        Ok(Received::Control(Frame::Hello {
            version,
            slot: peer,
        })) => {
            tracing::warn!(
                version,
                peer_slot = peer,
                slot,
                "live transfer: the incoming worker speaks another protocol or slot; nothing transfers"
            );
            return OutgoingOutcome::NoPeer;
        }
        Ok(_) | Err(_) => return OutgoingOutcome::NoPeer,
    }
    let mut batch = park();
    if batch.is_empty() {
        return OutgoingOutcome::NothingParked;
    }
    let abort = |batch: B, cause: OutgoingAbort| {
        // The incoming side reads ABORT before the close; a channel
        // already gone has nobody left to tell.
        let _ = send(channel, &Frame::Abort, Instant::now() + timeout);
        channel.shut_down();
        batch.abort();
        OutgoingOutcome::Aborted(cause)
    };

    let ready_deadline = Instant::now() + timeout;
    let mut sent: u32 = 0;
    let sending = batch.send_each(&mut |frame, fds| {
        channel.send_frame(frame, fds, ready_deadline)?;
        sent = sent.saturating_add(1);
        Ok(())
    });
    if sending.is_err() || send(channel, &batch.end_frame(), ready_deadline).is_err() {
        return abort(batch, OutgoingAbort::SendFailed);
    }
    let refused = match receive(channel, ready_deadline) {
        Ok(Received::Control(Frame::Ready { items, refused })) if items == sent => refused,
        Ok(Received::Control(Frame::Ready { .. })) => {
            return abort(batch, OutgoingAbort::ReadyMismatch)
        }
        Ok(_) => return abort(batch, OutgoingAbort::Violation),
        Err(_) => return abort(batch, OutgoingAbort::NoReady),
    };
    batch.resume(&refused);
    if send(channel, &Frame::Commit, Instant::now() + timeout).is_err() {
        return abort(batch, OutgoingAbort::NotCommitted);
    }
    let committed = match receive(channel, Instant::now() + timeout) {
        Ok(Received::Control(Frame::Committed)) => true,
        Err(TransferChannelError::Timeout) => {
            // A COMMITTED sent from now on fails, and its sender aborts;
            // one queued before the shutdown is still read.
            channel.shut_down();
            matches!(
                receive(channel, Instant::now()),
                Ok(Received::Control(Frame::Committed))
            )
        }
        Ok(_) | Err(_) => false,
    };
    if !committed {
        channel.shut_down();
        batch.abort();
        return OutgoingOutcome::Aborted(OutgoingAbort::NotCommitted);
    }
    OutgoingOutcome::Committed {
        transferred: batch.commit(),
    }
}

/// Run the incoming side of one transfer (BLOCKING): send `HELLO` for
/// `slot` on `channel`, offer every item to the adoption `adopt` builds
/// at the first one, answer `READY`, and forward or let go as the
/// outgoing side decides. `fault` is [`injected_fault`] outside tests.
pub fn run_incoming<A: IncomingAdoption>(
    channel: &TransferChannel,
    slot: u32,
    bounds: IncomingBounds,
    fault: Option<TransferFault>,
    adopt: impl FnOnce() -> A,
) -> IncomingOutcome {
    let hello = Frame::Hello {
        version: TRANSFER_PROTOCOL_VERSION,
        slot,
    };
    if send(channel, &hello, Instant::now() + bounds.step).is_err() {
        return IncomingOutcome::NoTransfer;
    }
    let mut adopt = Some(adopt);
    let mut adoption: Option<A> = None;
    let mut udp_refused = false;
    let mut deadline = Instant::now() + bounds.first_frame;
    let aborted = |adoption: Option<A>, cause: IncomingAbort| {
        if let Some(adoption) = adoption {
            adoption.abort();
        }
        IncomingOutcome::Aborted(cause)
    };

    let end_total = loop {
        let received = match receive(channel, deadline) {
            Ok(received) => received,
            Err(_) if adoption.is_none() => return IncomingOutcome::NoTransfer,
            Err(_) => return aborted(adoption, IncomingAbort::LostBeforeEnd),
        };
        deadline = Instant::now() + bounds.step;
        if adoption.is_none() {
            adoption = adopt.take().map(|build| build());
        }
        let Some(current) = adoption.as_mut() else {
            return IncomingOutcome::NoTransfer;
        };
        match received {
            Received::Item { bytes, fds } => {
                let udp =
                    bytes.first().and_then(|b| FrameType::of(*b)) == Some(FrameType::UdpSession);
                if udp && !udp_refused && fault == Some(TransferFault::RefuseFirstUdp) {
                    udp_refused = true;
                    current.refuse_item();
                } else {
                    current.offer(&bytes, fds);
                }
                if fault == Some(TransferFault::FailMidWay) {
                    return aborted(adoption, IncomingAbort::Injected);
                }
            }
            Received::Control(Frame::End { tcp, udp }) => break u64::from(tcp) + u64::from(udp),
            Received::Control(Frame::Abort) => return aborted(adoption, IncomingAbort::Aborted),
            Received::Control(_) | Received::Bad => {
                return aborted(adoption, IncomingAbort::Violation)
            }
        }
    };
    let Some(adoption) = adoption else {
        return IncomingOutcome::NoTransfer;
    };
    if end_total != u64::from(adoption.items()) {
        return aborted(Some(adoption), IncomingAbort::EndMismatch);
    }
    if send(
        channel,
        &adoption.ready_frame(),
        Instant::now() + bounds.step,
    )
    .is_err()
    {
        return aborted(Some(adoption), IncomingAbort::ReadyNotSent);
    }
    let items = adoption.items();
    match receive(channel, Instant::now() + bounds.decision) {
        Ok(Received::Control(Frame::Commit)) => {
            // Sent before forwarding: a COMMITTED the outgoing side can
            // no longer read fails here, and nothing forwards twice.
            if send(channel, &Frame::Committed, Instant::now() + bounds.step).is_err() {
                return aborted(Some(adoption), IncomingAbort::CommittedNotSent);
            }
            adoption.commit();
            IncomingOutcome::Committed {
                items,
                presumed: false,
            }
        }
        Err(TransferChannelError::Closed) => {
            adoption.commit();
            IncomingOutcome::Committed {
                items,
                presumed: true,
            }
        }
        Ok(Received::Control(Frame::Abort)) => aborted(Some(adoption), IncomingAbort::Aborted),
        Err(TransferChannelError::Timeout) => aborted(Some(adoption), IncomingAbort::NoDecision),
        Ok(_) | Err(_) => aborted(Some(adoption), IncomingAbort::Violation),
    }
}

/// A [`ParkedBatch`] with the stream runtime it parked on, which its
/// release runs on.
pub struct ParkedOnRuntime {
    batch: ParkedBatch,
    runtime: tokio::runtime::Handle,
}

impl OutgoingBatch for ParkedOnRuntime {
    fn is_empty(&self) -> bool {
        self.batch.is_empty()
    }

    fn send_each(
        &self,
        send: &mut dyn FnMut(&[u8], &[BorrowedFd<'_>]) -> Result<(), TransferChannelError>,
    ) -> Result<(), TransferChannelError> {
        for item in self.batch.items() {
            send(item.frame, &item.fds)?;
        }
        Ok(())
    }

    fn end_frame(&self) -> Frame {
        self.batch.end_frame()
    }

    fn resume(&mut self, refused: &[u32]) {
        self.batch.resume(refused);
    }

    fn commit(self) -> usize {
        self.runtime.block_on(self.batch.commit())
    }

    fn abort(self) {
        self.batch.abort();
    }
}

impl IncomingAdoption for Adoption {
    fn offer(&mut self, frame: &[u8], fds: Vec<OwnedFd>) {
        match decode(frame, fds) {
            Ok((Frame::TcpConnection(state), fds)) => {
                if let Err(refusal) = self.offer_tcp(state, fds) {
                    tracing::debug!(?refusal, "live transfer: a connection was refused");
                }
            }
            // A kind this side does not adopt, or a frame that does not
            // decode: refused, its descriptors closed here.
            Ok(_) | Err(_) => Adoption::refuse_item(self),
        }
    }

    fn refuse_item(&mut self) {
        Adoption::refuse_item(self);
    }

    fn items(&self) -> u32 {
        Adoption::items(self)
    }

    fn ready_frame(&self) -> Frame {
        Adoption::ready_frame(self)
    }

    fn commit(self) {
        Adoption::commit(self);
    }

    fn abort(self) {
        Adoption::abort(self);
    }
}

/// Make `handle` apply a `transfer` stream control message with the
/// outgoing side of this protocol (Story 12.16): the stream runtime
/// awaits it before it answers, so the upgrade quiesce that follows
/// drains only what stayed. The supervisor sends `transfer` only when
/// the node transfers, so every stream's own setting decides.
pub fn drive_outgoing_transfers(handle: &Arc<StreamRuntimeHandle>) {
    let weak = Arc::downgrade(handle);
    handle.drive_transfers_with(Arc::new(move |request: TransferRequest| {
        let weak = weak.clone();
        Box::pin(async move {
            let runtime = tokio::runtime::Handle::current();
            let slot = request.slot;
            let ran = tokio::task::spawn_blocking(move || {
                let channel = TransferChannel::from(request.channel);
                run_outgoing(&channel, request.slot, request.timeout, || {
                    let batch = weak
                        .upgrade()
                        .map(|handle| {
                            runtime.block_on(handle.park_for_transfer(true, request.timeout))
                        })
                        .unwrap_or_default();
                    ParkedOnRuntime { batch, runtime }
                })
            })
            .await;
            let outcome = ran.unwrap_or(OutgoingOutcome::NoPeer);
            tracing::info!(slot, ?outcome, "live transfer: outgoing side done");
            u32::try_from(outcome.transferred()).unwrap_or(u32::MAX)
        })
    }));
}

/// Run the incoming side of this protocol on a thread of its own, over
/// `channel`, the end the outgoing generation's worker `slot` holds the
/// other of. The adoption is built at the first item, once the
/// supervisor has given this worker its table and caps regions.
///
/// # Errors
///
/// The thread could not be spawned: nothing is adopted, and the
/// channel's close tells the outgoing worker so.
pub fn spawn_incoming_transfer(
    handle: &Arc<StreamRuntimeHandle>,
    channel: OwnedFd,
    slot: u32,
    bounds: IncomingBounds,
) -> std::io::Result<()> {
    let handle = Arc::clone(handle);
    std::thread::Builder::new()
        .name("stream-transfer-in".to_string())
        .spawn(move || {
            let channel = TransferChannel::from(channel);
            let outcome = run_incoming(&channel, slot, bounds, injected_fault(), || {
                handle.adoption()
            });
            tracing::info!(slot, ?outcome, "live transfer: incoming side done");
        })
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex;
    use std::thread;

    use super::*;

    const SHORT: Duration = Duration::from_millis(200);

    const BOUNDS: IncomingBounds = IncomingBounds {
        first_frame: Duration::from_secs(5),
        step: Duration::from_secs(2),
        decision: Duration::from_secs(2),
    };

    /// What a fake side was told to do.
    #[derive(Debug, Default)]
    struct Log {
        parked: bool,
        resumed: Vec<u32>,
        committed: bool,
        aborted: bool,
        offered: Vec<u8>,
    }

    type SharedLog = Arc<Mutex<Log>>;

    fn log() -> SharedLog {
        Arc::default()
    }

    /// An item frame of `kind`: its type byte, then filler the fakes
    /// never decode.
    fn item(kind: FrameType) -> Vec<u8> {
        vec![kind as u8, 0, 0, 0, 1, 7]
    }

    /// A connected pair standing for one parked connection's two sockets:
    /// the end that crosses, and the end the test keeps to see it is
    /// still the same socket on the other side.
    fn sockets() -> (OwnedFd, UnixStream) {
        let (crossing, kept) = UnixStream::pair().unwrap();
        (OwnedFd::from(crossing), kept)
    }

    struct FakeBatch {
        items: Vec<(Vec<u8>, [OwnedFd; 2])>,
        log: SharedLog,
    }

    fn batch(items: usize, log: &SharedLog) -> (FakeBatch, Vec<UnixStream>) {
        let mut kept = Vec::new();
        let items = (0..items)
            .map(|_| {
                let (client, client_kept) = sockets();
                let (backend, backend_kept) = sockets();
                kept.extend([client_kept, backend_kept]);
                (item(FrameType::TcpConnection), [client, backend])
            })
            .collect();
        (
            FakeBatch {
                items,
                log: Arc::clone(log),
            },
            kept,
        )
    }

    impl OutgoingBatch for FakeBatch {
        fn is_empty(&self) -> bool {
            self.items.is_empty()
        }

        fn send_each(
            &self,
            send: &mut dyn FnMut(&[u8], &[BorrowedFd<'_>]) -> Result<(), TransferChannelError>,
        ) -> Result<(), TransferChannelError> {
            for (frame, [client, backend]) in &self.items {
                send(frame, &[client.as_fd(), backend.as_fd()])?;
            }
            Ok(())
        }

        fn end_frame(&self) -> Frame {
            Frame::End {
                tcp: u32::try_from(self.items.len()).unwrap(),
                udp: 0,
            }
        }

        fn resume(&mut self, refused: &[u32]) {
            self.log.lock().unwrap().resumed.extend_from_slice(refused);
        }

        fn commit(self) -> usize {
            let mut log = self.log.lock().unwrap();
            log.committed = true;
            self.items.len() - log.resumed.len()
        }

        fn abort(self) {
            self.log.lock().unwrap().aborted = true;
        }
    }

    struct FakeAdoption {
        items: u32,
        refused: Vec<u32>,
        refuse: Vec<u32>,
        held: Vec<OwnedFd>,
        log: SharedLog,
    }

    fn adoption(refuse: &[u32], log: &SharedLog) -> FakeAdoption {
        FakeAdoption {
            items: 0,
            refused: Vec::new(),
            refuse: refuse.to_vec(),
            held: Vec::new(),
            log: Arc::clone(log),
        }
    }

    impl IncomingAdoption for FakeAdoption {
        fn offer(&mut self, frame: &[u8], fds: Vec<OwnedFd>) {
            self.log.lock().unwrap().offered.push(frame[0]);
            if self.refuse.contains(&self.items) {
                self.refused.push(self.items);
            } else {
                self.held.extend(fds);
            }
            self.items += 1;
        }

        fn refuse_item(&mut self) {
            self.refused.push(self.items);
            self.items += 1;
        }

        fn items(&self) -> u32 {
            self.items
        }

        fn ready_frame(&self) -> Frame {
            Frame::Ready {
                items: self.items,
                refused: self.refused.clone(),
            }
        }

        fn commit(self) {
            let mut log = self.log.lock().unwrap();
            log.committed = true;
            // What forwarding would do: write through the adopted sockets.
            // A test whose far ends are already gone only checks the
            // outcome, so a failed write is no failure.
            for fd in self.held {
                let mut socket = UnixStream::from(fd);
                let _ = socket.write_all(b"x");
            }
        }

        fn abort(self) {
            self.log.lock().unwrap().aborted = true;
        }
    }

    fn send_raw(channel: &TransferChannel, frame: Frame) {
        send(channel, &frame, Instant::now() + BOUNDS.step).unwrap();
    }

    fn receive_raw(channel: &TransferChannel) -> Received {
        receive(channel, Instant::now() + BOUNDS.step).unwrap()
    }

    fn hello(slot: u32) -> Frame {
        Frame::Hello {
            version: TRANSFER_PROTOCOL_VERSION,
            slot,
        }
    }

    /// The outgoing side against a scripted incoming peer.
    fn outgoing_against(
        items: usize,
        timeout: Duration,
        peer: impl FnOnce(TransferChannel) + Send + 'static,
    ) -> (OutgoingOutcome, SharedLog, Vec<UnixStream>) {
        let (ours, theirs) = TransferChannel::pair().unwrap();
        let peer = thread::spawn(move || peer(theirs));
        let log = log();
        let (fake, kept) = batch(items, &log);
        let outcome = run_outgoing(&ours, 3, timeout, || {
            log.lock().unwrap().parked = true;
            fake
        });
        drop(ours);
        peer.join().unwrap();
        (outcome, log, kept)
    }

    /// The incoming side against a scripted outgoing peer.
    fn incoming_against(
        refuse: &[u32],
        fault: Option<TransferFault>,
        peer: impl FnOnce(TransferChannel) + Send + 'static,
    ) -> (IncomingOutcome, SharedLog) {
        let (ours, theirs) = TransferChannel::pair().unwrap();
        let peer = thread::spawn(move || peer(theirs));
        let log = log();
        let fake = adoption(refuse, &log);
        let outcome = run_incoming(&ours, 3, BOUNDS, fault, || fake);
        drop(ours);
        peer.join().unwrap();
        (outcome, log)
    }

    #[test]
    fn a_transfer_hands_over_what_was_not_refused_and_the_sockets_cross_whole() {
        let (old, new) = TransferChannel::pair().unwrap();
        let new_log = log();
        let incoming_log = Arc::clone(&new_log);
        let incoming = thread::spawn(move || {
            run_incoming(&new, 3, BOUNDS, None, || adoption(&[1], &incoming_log))
        });
        let old_log = log();
        let (fake, mut kept) = batch(3, &old_log);
        let outgoing = run_outgoing(&old, 3, Duration::from_secs(2), || fake);

        assert_eq!(outgoing, OutgoingOutcome::Committed { transferred: 2 });
        assert_eq!(
            incoming.join().unwrap(),
            IncomingOutcome::Committed {
                items: 3,
                presumed: false
            }
        );
        assert_eq!(old_log.lock().unwrap().resumed, vec![1]);
        assert!(new_log.lock().unwrap().committed);
        // Items 0 and 2 were adopted: their four sockets were written
        // through on the incoming side, and are the very sockets kept
        // here. Every copy is closed by now, so a read ends at once: the
        // byte, or end of file for the refused item.
        for (index, socket) in kept.iter_mut().enumerate() {
            let mut byte = [0u8; 1];
            let read = socket.read(&mut byte).unwrap();
            let adopted = index / 2 != 1;
            assert_eq!(read == 1, adopted, "socket {index}: read {read}");
        }
    }

    #[test]
    fn no_hello_in_time_parks_nothing() {
        let started = Instant::now();
        let (outcome, log, _) = outgoing_against(2, SHORT, |peer| {
            // Silent until the outgoing side gives up.
            let _ = peer.recv_frame(
                MAX_FRAME_LEN,
                MAX_FDS_PER_FRAME,
                Instant::now() + BOUNDS.step,
            );
        });
        assert_eq!(outcome, OutgoingOutcome::NoPeer);
        assert!(!log.lock().unwrap().parked);
        assert!(started.elapsed() < BOUNDS.step);
    }

    #[test]
    fn a_hello_for_another_version_or_slot_parks_nothing() {
        for wrong in [
            Frame::Hello {
                version: TRANSFER_PROTOCOL_VERSION + 1,
                slot: 3,
            },
            hello(4),
        ] {
            let (outcome, log, _) = outgoing_against(1, SHORT, move |peer| send_raw(&peer, wrong));
            assert_eq!(outcome, OutgoingOutcome::NoPeer);
            assert!(!log.lock().unwrap().parked);
        }
    }

    #[test]
    fn nothing_parked_closes_and_the_incoming_side_adopts_nothing() {
        let (old, new) = TransferChannel::pair().unwrap();
        let incoming = thread::spawn(move || {
            let log = log();
            run_incoming(&new, 3, BOUNDS, None, || adoption(&[], &log))
        });
        let log = log();
        let (fake, _) = batch(0, &log);
        assert_eq!(
            run_outgoing(&old, 3, SHORT, || fake),
            OutgoingOutcome::NothingParked
        );
        drop(old);
        assert_eq!(incoming.join().unwrap(), IncomingOutcome::NoTransfer);
    }

    #[test]
    fn no_ready_in_time_aborts_resumes_everything_and_tells_the_peer() {
        let (outcome, log, _) = outgoing_against(2, SHORT, |peer| {
            send_raw(&peer, hello(3));
            for _ in 0..3 {
                receive_raw(&peer);
            }
            // No READY: the next frame is the outgoing side's ABORT.
            assert!(matches!(
                receive_raw(&peer),
                Received::Control(Frame::Abort)
            ));
        });
        assert_eq!(outcome, OutgoingOutcome::Aborted(OutgoingAbort::NoReady));
        let log = log.lock().unwrap();
        assert!(log.aborted && !log.committed);
    }

    #[test]
    fn a_ready_counting_other_items_aborts() {
        let (outcome, log, _) = outgoing_against(2, SHORT, |peer| {
            send_raw(&peer, hello(3));
            for _ in 0..3 {
                receive_raw(&peer);
            }
            send_raw(
                &peer,
                Frame::Ready {
                    items: 1,
                    refused: Vec::new(),
                },
            );
        });
        assert_eq!(
            outcome,
            OutgoingOutcome::Aborted(OutgoingAbort::ReadyMismatch)
        );
        assert!(log.lock().unwrap().aborted);
    }

    #[test]
    fn eof_before_committed_resumes_everything() {
        let (outcome, log, _) = outgoing_against(1, SHORT, |peer| {
            send_raw(&peer, hello(3));
            for _ in 0..2 {
                receive_raw(&peer);
            }
            send_raw(
                &peer,
                Frame::Ready {
                    items: 1,
                    refused: Vec::new(),
                },
            );
            assert!(matches!(
                receive_raw(&peer),
                Received::Control(Frame::Commit)
            ));
            // Gone before COMMITTED.
        });
        assert_eq!(
            outcome,
            OutgoingOutcome::Aborted(OutgoingAbort::NotCommitted)
        );
        let log = log.lock().unwrap();
        assert!(log.aborted && !log.committed);
    }

    #[test]
    fn no_committed_in_time_shuts_the_channel_so_a_late_one_cannot_be_sent() {
        let (outcome, log, _) = outgoing_against(1, SHORT, |peer| {
            send_raw(&peer, hello(3));
            for _ in 0..2 {
                receive_raw(&peer);
            }
            send_raw(
                &peer,
                Frame::Ready {
                    items: 1,
                    refused: Vec::new(),
                },
            );
            receive_raw(&peer);
            thread::sleep(SHORT * 3);
            let late = send(&peer, &Frame::Committed, Instant::now() + BOUNDS.step);
            assert!(
                matches!(late, Err(TransferChannelError::Closed)),
                "{late:?}"
            );
        });
        assert_eq!(
            outcome,
            OutgoingOutcome::Aborted(OutgoingAbort::NotCommitted)
        );
        assert!(log.lock().unwrap().aborted);
    }

    /// The outgoing side of a scripted peer: `HELLO` read, then `items`
    /// TCP items and their `END`.
    fn send_items(peer: &TransferChannel, items: u32, end: u32) -> Vec<UnixStream> {
        assert!(matches!(
            receive_raw(peer),
            Received::Control(Frame::Hello { slot: 3, .. })
        ));
        let mut kept = Vec::new();
        for _ in 0..items {
            let (client, client_kept) = sockets();
            let (backend, backend_kept) = sockets();
            kept.extend([client_kept, backend_kept]);
            peer.send_frame(
                &item(FrameType::TcpConnection),
                &[client.as_fd(), backend.as_fd()],
                Instant::now() + BOUNDS.step,
            )
            .unwrap();
        }
        send_raw(peer, Frame::End { tcp: end, udp: 0 });
        kept
    }

    #[test]
    fn abort_lets_go_of_what_was_adopted() {
        let (outcome, log) = incoming_against(&[], None, |peer| {
            let _kept = send_items(&peer, 2, 2);
            assert!(matches!(
                receive_raw(&peer),
                Received::Control(Frame::Ready { items: 2, .. })
            ));
            send_raw(&peer, Frame::Abort);
        });
        assert_eq!(outcome, IncomingOutcome::Aborted(IncomingAbort::Aborted));
        let log = log.lock().unwrap();
        assert!(log.aborted && !log.committed);
    }

    #[test]
    fn a_bare_eof_after_ready_is_a_commit() {
        let (outcome, log) = incoming_against(&[], None, |peer| {
            let _kept = send_items(&peer, 1, 1);
            receive_raw(&peer);
            // The outgoing worker dies here.
        });
        assert_eq!(
            outcome,
            IncomingOutcome::Committed {
                items: 1,
                presumed: true
            }
        );
        assert!(log.lock().unwrap().committed);
    }

    #[test]
    fn eof_before_end_lets_go_of_what_was_adopted() {
        let (outcome, log) = incoming_against(&[], None, |peer| {
            assert!(matches!(
                receive_raw(&peer),
                Received::Control(Frame::Hello { .. })
            ));
            let (client, _a) = sockets();
            let (backend, _b) = sockets();
            peer.send_frame(
                &item(FrameType::TcpConnection),
                &[client.as_fd(), backend.as_fd()],
                Instant::now() + BOUNDS.step,
            )
            .unwrap();
        });
        assert_eq!(
            outcome,
            IncomingOutcome::Aborted(IncomingAbort::LostBeforeEnd)
        );
        assert!(log.lock().unwrap().aborted);
    }

    #[test]
    fn an_end_counting_other_items_sends_no_ready() {
        let (outcome, log) = incoming_against(&[], None, |peer| {
            let _kept = send_items(&peer, 1, 2);
            let after = peer.recv_frame(
                MAX_FRAME_LEN,
                MAX_FDS_PER_FRAME,
                Instant::now() + BOUNDS.step,
            );
            assert!(
                matches!(after, Err(TransferChannelError::Closed)),
                "{after:?}"
            );
        });
        assert_eq!(
            outcome,
            IncomingOutcome::Aborted(IncomingAbort::EndMismatch)
        );
        assert!(log.lock().unwrap().aborted);
    }

    #[test]
    fn a_channel_closed_before_any_item_is_no_transfer() {
        let (outcome, log) = incoming_against(&[], None, drop);
        assert_eq!(outcome, IncomingOutcome::NoTransfer);
        let log = log.lock().unwrap();
        assert!(!log.aborted && !log.committed);
    }

    #[test]
    fn an_injected_mid_way_failure_drains_on_the_outgoing_side() {
        let (old, new) = TransferChannel::pair().unwrap();
        let incoming = thread::spawn(move || {
            let log = log();
            run_incoming(&new, 3, BOUNDS, Some(TransferFault::FailMidWay), || {
                adoption(&[], &log)
            })
        });
        let log = log();
        let (fake, _) = batch(3, &log);
        let outgoing = run_outgoing(&old, 3, SHORT, || fake);

        assert_eq!(
            incoming.join().unwrap(),
            IncomingOutcome::Aborted(IncomingAbort::Injected)
        );
        assert!(
            matches!(outgoing, OutgoingOutcome::Aborted(_)),
            "{outgoing:?}"
        );
        let log = log.lock().unwrap();
        assert!(log.aborted && !log.committed);
    }

    #[test]
    fn an_injected_udp_refusal_refuses_the_first_session_only() {
        let (outcome, log) = incoming_against(&[], Some(TransferFault::RefuseFirstUdp), |peer| {
            assert!(matches!(
                receive_raw(&peer),
                Received::Control(Frame::Hello { .. })
            ));
            for kind in [FrameType::UdpSession, FrameType::UdpSession] {
                let (upstream, _kept) = sockets();
                peer.send_frame(
                    &item(kind),
                    &[upstream.as_fd()],
                    Instant::now() + BOUNDS.step,
                )
                .unwrap();
            }
            send_raw(&peer, Frame::End { tcp: 0, udp: 2 });
            match receive_raw(&peer) {
                Received::Control(Frame::Ready { items, refused }) => {
                    assert_eq!((items, refused), (2, vec![0]));
                }
                _ => panic!("expected READY"),
            }
            send_raw(&peer, Frame::Commit);
            assert!(matches!(
                receive_raw(&peer),
                Received::Control(Frame::Committed)
            ));
        });
        assert_eq!(
            outcome,
            IncomingOutcome::Committed {
                items: 2,
                presumed: false
            }
        );
        assert_eq!(
            log.lock().unwrap().offered,
            vec![FrameType::UdpSession as u8],
            "the first session was refused without being offered"
        );
    }

    #[test]
    fn a_fault_is_named_by_its_word() {
        for fault in TransferFault::ALL {
            assert_eq!(TransferFault::parse(fault.as_str()), Some(fault));
        }
        assert_eq!(TransferFault::parse("none"), None);
    }
}
