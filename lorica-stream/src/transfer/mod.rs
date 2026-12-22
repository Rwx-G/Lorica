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

//! Live transfer of established TCP connections and UDP sessions across
//! a hot upgrade (Story 12.16): the old generation parks its eligible
//! connections and sessions and hands their sockets and state to the new
//! one, which forwards them from where they stood.
//!
//! This module is the engine side. The channel between the two
//! generations, its `SCM_RIGHTS` I/O and the timeout on `READY` belong
//! to the caller, which drives the protocol with these pieces:
//!
//! | Step | Old generation | New generation |
//! |---|---|---|
//! | hold | | [`crate::StreamRuntime::spawn_held`]: the slot reads of transferring UDP streams and the `slot_overflow` count held from the start, as a [`SlotReadHold`] |
//! | `HELLO` | | sends [`Frame::Hello`] |
//! | park | [`crate::StreamRuntimeHandle::park_for_transfer`] gives a [`ParkedBatch`]; it stopped this worker's slot reads and overflow count first | |
//! | counts | each [`ParkedBatch::slot_drops`] as [`Frame::SlotDrops`] | [`crate::StreamRuntimeHandle::carry_slot_drops`] |
//! | items | each [`ParkedItem`]: its frame bytes, its descriptors beside them | [`decode`], then [`Adoption::offer_tcp`] or [`Adoption::offer_udp`] (or [`Adoption::refuse_item`] for an item it cannot read) |
//! | `END` | [`ParkedBatch::end_frame`] | |
//! | `READY` | | [`Adoption::ready_frame`]; nothing is forwarded yet |
//! | refused | [`ParkedBatch::resume`] with the ids `READY` lists | |
//! | kept | each [`ParkedBatch::kept_sessions`] as [`Frame::SessionKept`] | collected |
//! | `COMMIT` | sent | |
//! | `COMMITTED` | | sent, then [`Adoption::commit`] with the kept keys, which gives the [`KeptSessions`] |
//! | release | [`ParkedBatch::commit`] once `COMMITTED` is read | the [`SlotReadHold`] released |
//! | kept sessions | each [`Frame::Datagram`] read to [`crate::StreamRuntimeHandle::inject_datagram`]; [`Injection::SessionGone`] answered by [`Frame::SessionEnded`] carrying the datagram back | each [`KeptSessions::recv`] sent as [`Frame::Datagram`]; each [`Frame::SessionEnded`] read to [`KeptSessions::ended`], which serves its datagram here |
//!
//! On `ABORT`, or on EOF before `COMMITTED`, the old side drops (or
//! [`ParkedBatch::abort`]s) the batch: every parked item resumes its
//! loop where it stopped, this worker reads its slot sockets again, and
//! the upgrade quiesce that follows drains what is left with
//! `drained_by_upgrade` as anything that did not transfer. The new side
//! drops (or [`Adoption::abort`]s) its adoption: every adopted item is
//! let go without a row, its sockets closed without `shutdown(2)`, which
//! the old generation's descriptors keep open; then it releases its
//! [`SlotReadHold`]. A bare EOF after `READY` is a commit on the new
//! side. A timeout on the new side is an abort.
//!
//! **UDP sessions.** A session parks while it is open; one still
//! selecting its backend, or with its end decided, is not asked or
//! declines, and drains. Its upstream socket crosses, the one its backend
//! knows, so the backend sees one source port per client across the
//! handover. Its slot socket does not: both generations hold the
//! binding's slot sockets, and the adopted session answers from the one
//! with the address its frame names. Neither generation reads a slot
//! socket of a transferring stream while the transfer runs, so no client
//! datagram reaches a session after its state was taken; datagrams wait
//! in the socket's queue
//! ([`lorica_worker::stream_sockets::SLOT_RECEIVE_BUFFER`]), and
//! what the kernel drops on a full queue is counted `slot_overflow` by
//! the generation that counts it (see `slots` for which). A session
//! refused in `READY`, or not parked (still selecting its backend,
//! declining), stays with the old generation, which no longer reads its
//! slot socket and declares it kept: the new generation routes its
//! client's datagrams to the [`KeptSessions`] queue, never to a new
//! backend session, until the old one hands one back as ended or the
//! queue is dropped, at the end of the old generation's drain. A
//! datagram past the queue's [`FORWARD_QUEUE_DATAGRAMS`] is dropped and
//! counted `forward_queue_full`.
//!
//! A connection parks at once, at any point of its forwarding loop: the
//! unwritten part of each direction's buffer crosses with it and the new
//! generation writes it before reading anything new in that direction.
//! Its sockets leave the old runtime by `into_std`, which deregisters
//! them without touching their file status flags or options; nothing on
//! this path calls `shutdown(2)` on a socket that crosses.

use std::time::Duration;

use tokio::time::Instant;

mod adopt;
pub mod frame;
mod park;
mod slots;

pub use adopt::{AdoptedTcp, AdoptedUdp, Adoption, TransferRefusal};
pub use frame::{
    decode, BucketState, DirectionPhase, DirectionSnapshot, ForwardState, ForwardedDatagram, Frame,
    FrameError, FrameType, SlotDrops, TcpConnectionState, UdpSessionKey, UdpSessionState,
    MAX_DATAGRAMS_IN_HAND, MAX_DATAGRAM_LEN, MAX_FDS_PER_FRAME, MAX_FRAME_LEN, MAX_IN_HAND_BYTES,
    MAX_KEPT_SESSIONS, MAX_TRANSFER_ITEMS, TRANSFER_PROTOCOL_VERSION,
};
pub use park::{ParkedBatch, ParkedItem};
pub use slots::{Injection, KeptSessions, SlotReadHold, FORWARD_QUEUE_DATAGRAMS};

pub(crate) use adopt::{Release, Returning};
pub(crate) use park::{park, AnyParked, Decision, ParkArm, ParkSignal, ParkedTcp, ParkedUdp};
pub(crate) use slots::{
    session_key, KeptRegistry, Routed, SlotHolds, SlotOverflow, SlotRegistry, SlotWatch,
};

/// `at` as an absolute `CLOCK_MONOTONIC` value in nanoseconds, the clock
/// both generations read under one unit (Story 12.16 AC #3).
pub(crate) fn monotonic_ns(at: Instant) -> u64 {
    let (now, now_ns) = (Instant::now(), lorica_shmem::now_ns());
    match at.checked_duration_since(now) {
        Some(ahead) => now_ns.saturating_add(nanos(ahead)),
        None => now_ns.saturating_sub(nanos(now.saturating_duration_since(at))),
    }
}

/// The instant an absolute `CLOCK_MONOTONIC` value `ns` names on this
/// runtime's clock.
pub(crate) fn instant_at(ns: u64) -> Instant {
    let (now, now_ns) = (Instant::now(), lorica_shmem::now_ns());
    if ns >= now_ns {
        now + Duration::from_nanos(ns - now_ns)
    } else {
        let behind = Duration::from_nanos(now_ns - ns);
        now.checked_sub(behind).unwrap_or(now)
    }
}

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An instant read back from its monotonic value lands within the
    /// time the two clock reads took, past or future.
    #[test]
    fn an_instant_crosses_as_a_monotonic_value_and_back() {
        let now = Instant::now();
        for at in [
            now,
            now + Duration::from_secs(90),
            now.checked_sub(Duration::from_millis(1_500)).unwrap_or(now),
        ] {
            let back = instant_at(monotonic_ns(at));
            let drift = if back > at { back - at } else { at - back };
            assert!(drift < Duration::from_millis(50), "{drift:?}");
        }
    }
}
