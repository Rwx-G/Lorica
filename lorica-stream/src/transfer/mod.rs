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

//! Live transfer of established TCP connections across a hot upgrade
//! (Story 12.16): the old generation parks its eligible connections and
//! hands their sockets and state to the new one, which forwards them
//! from where they stood.
//!
//! This module is the engine side. The channel between the two
//! generations, its `SCM_RIGHTS` I/O and the timeout on `READY` belong
//! to the caller, which drives the protocol with these pieces:
//!
//! | Step | Old generation | New generation |
//! |---|---|---|
//! | `HELLO` | | sends [`Frame::Hello`] |
//! | park | [`crate::StreamRuntimeHandle::park_for_transfer`] gives a [`ParkedBatch`] | |
//! | items | each [`ParkedItem`]: its frame bytes, its two descriptors beside them | [`decode`], then [`Adoption::offer_tcp`] (or [`Adoption::refuse_item`] for an item it cannot read) |
//! | `END` | [`ParkedBatch::end_frame`] | |
//! | `READY` | | [`Adoption::ready_frame`]; nothing is forwarded yet |
//! | refused | [`ParkedBatch::resume`] with the ids `READY` lists | |
//! | `COMMIT` | sent | |
//! | `COMMITTED` | | sent after [`Adoption::commit`] |
//! | release | [`ParkedBatch::commit`] once `COMMITTED` is read | |
//!
//! On `ABORT`, or on EOF before `COMMITTED`, the old side drops (or
//! [`ParkedBatch::abort`]s) the batch: every parked connection resumes
//! its forwarding loop where it stopped, and the upgrade quiesce that
//! follows drains it with `drained_by_upgrade` as any connection that did
//! not transfer. The new side drops (or [`Adoption::abort`]s) its
//! adoption: every adopted connection is let go without a row, its
//! sockets closed without `shutdown(2)`, which the old generation's
//! descriptors keep open. A bare EOF after `READY` is a commit on the new
//! side.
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

pub use adopt::{AdoptedTcp, Adoption, TransferRefusal};
pub use frame::{
    decode, BucketState, DirectionPhase, DirectionSnapshot, ForwardState, Frame, FrameError,
    FrameType, TcpConnectionState, MAX_FDS_PER_FRAME, MAX_FRAME_LEN, MAX_TRANSFER_ITEMS,
    TRANSFER_PROTOCOL_VERSION,
};
pub use park::{ParkedBatch, ParkedItem};

pub(crate) use adopt::Release;
pub(crate) use park::{park, Decision, ParkArm, ParkSignal, ParkedTcp};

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
