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

//! The new generation's side: each received connection or session is
//! registered, admitted in this generation's caps region and handed to
//! its engine, whose task holds it unforwarded until the caller commits
//! or aborts the whole transfer.

use std::os::fd::OwnedFd;
use std::sync::Arc;

use lorica_config::models::{StreamProtocol, StreamRefusal};
use tokio::net::{TcpStream, UdpSocket};
use tokio::runtime::Handle;
use tokio::sync::watch;

use super::frame::{Frame, TcpConnectionState, UdpSessionKey, UdpSessionState};
use super::slots::{KeptRegistry, KeptSessions, SlotRegistry};
use crate::caps::CapsRegistry;
use crate::handler::{DatagramHandler, StreamHandler};
use crate::local::BoundPorts;
use crate::table::StreamTable;
use crate::tracker::{ConnectionTracker, TrackedConnection};

/// Why the new generation refused one item in `READY`. A refused
/// connection or session stays with the old generation, which resumes
/// and drains it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TransferRefusal {
    /// The frame did not decode, or carried no connection this side
    /// reads.
    #[error("the item could not be read")]
    Unreadable,
    /// The item did not arrive with its descriptors: two for a
    /// connection, one for a session.
    #[error("the item came without its sockets")]
    Descriptors,
    /// This generation's table does not hold the stream.
    #[error("the stream is not in this generation's table")]
    StreamGone,
    /// This generation's stream would not forward the item as it stands:
    /// another protocol now, or it terminates or originates TLS.
    #[error("the stream no longer forwards the item as it stands")]
    NotEligible,
    /// The stream no longer links the connection's backend.
    #[error("the backend is no longer linked to the stream")]
    BackendGone,
    /// This generation's caps region refused it (no region, the stream
    /// cap, the source cap or a full table), without charging an open.
    #[error("the caps region refused it: {0:?}")]
    Caps(StreamRefusal),
    /// The backend link is at its `max_active` in this generation.
    #[error("the backend link is at its cap")]
    BackendAtCap,
    /// No engine of the item's protocol runs here.
    #[error("no engine of the item's protocol runs in this generation")]
    NoEngine,
    /// A socket could not be registered with this runtime.
    #[error("a socket could not be registered")]
    Socket,
    /// This worker holds no slot socket of the session's binding with
    /// the address it answers from: its binding was not attached here,
    /// or is gone.
    #[error("no slot socket of the session's binding is attached here")]
    SlotGone,
}

/// What every adopted connection's task waits for before it forwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Release {
    /// `READY` sent, no answer yet: nothing is forwarded.
    Held,
    /// Forward.
    Commit,
    /// Let go: no row, sockets closed without `shutdown(2)`.
    Abort,
}

/// One received connection, registered and on this runtime, handed to
/// [`StreamHandler::adopt`]. Its fields are the engine's.
#[derive(Debug)]
pub struct AdoptedTcp {
    pub(crate) state: TcpConnectionState,
    pub(crate) client: TcpStream,
    pub(crate) backend: TcpStream,
    pub(crate) tracked: TrackedConnection,
    pub(crate) table: Arc<StreamTable>,
    pub(crate) bound_ports: BoundPorts,
    pub(crate) caps: CapsRegistry,
    pub(crate) release: watch::Receiver<Release>,
}

/// One received session, registered and on this runtime, handed to
/// [`DatagramHandler::adopt`]. Its fields are the engine's.
#[derive(Debug)]
pub struct AdoptedUdp {
    pub(crate) state: UdpSessionState,
    /// The upstream socket, connected to the session's backend.
    pub(crate) upstream: UdpSocket,
    /// This worker's handle on the slot socket the session answers from.
    pub(crate) slot: Arc<UdpSocket>,
    pub(crate) tracked: TrackedConnection,
    pub(crate) table: Arc<StreamTable>,
    pub(crate) caps: CapsRegistry,
    pub(crate) release: watch::Receiver<Release>,
}

/// One incoming transfer on the new generation: built by
/// [`crate::StreamRuntimeHandle::adoption`], fed every item frame in the
/// order they arrive, then committed or aborted as a whole. Dropping it
/// undecided aborts.
pub struct Adoption {
    pub(crate) runtime: Handle,
    pub(crate) tcp: Option<Arc<dyn StreamHandler>>,
    pub(crate) udp: Option<Arc<dyn DatagramHandler>>,
    pub(crate) tracker: ConnectionTracker,
    pub(crate) table: Arc<StreamTable>,
    pub(crate) bound_ports: BoundPorts,
    pub(crate) caps: CapsRegistry,
    pub(crate) slots: SlotRegistry,
    pub(crate) kept: KeptRegistry,
    pub(crate) release: watch::Sender<Release>,
    pub(crate) items: u32,
    pub(crate) refused: Vec<u32>,
    /// The sessions refused after their frame was read, which the old
    /// generation keeps.
    pub(crate) kept_keys: Vec<UdpSessionKey>,
}

impl std::fmt::Debug for Adoption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Adoption")
            .field("items", &self.items)
            .field("refused", &self.refused)
            .field("kept", &self.kept_keys.len())
            .finish_non_exhaustive()
    }
}

impl Adoption {
    /// Adopt one received connection, `fds` its client then its backend
    /// socket as they arrived: registered in this worker's tracker under
    /// the binding generation it carries, admitted in this generation's
    /// caps region (stream and source caps, no open charged to any
    /// rate, never pending), its backend link's slot claimed, its
    /// sockets registered with the stream runtime without a change to
    /// their flags or options. Its task forwards nothing until
    /// [`Adoption::commit`].
    ///
    /// # Errors
    ///
    /// [`TransferRefusal`]: the item is counted refused, its descriptors
    /// closed without `shutdown(2)`, and its index goes in `READY`.
    pub fn offer_tcp(
        &mut self,
        state: Box<TcpConnectionState>,
        fds: Vec<OwnedFd>,
    ) -> Result<(), TransferRefusal> {
        let index = self.items;
        self.items = self.items.saturating_add(1);
        let adopted = self.adopt(*state, fds);
        if adopted.is_err() {
            self.refused.push(index);
        }
        adopted
    }

    /// Adopt one received session, `fds` its upstream socket: registered
    /// in this worker's tracker under the binding generation it carries,
    /// admitted in this generation's caps region as a connection is (no
    /// open charged to any rate), its backend link's slot claimed, its
    /// upstream socket registered with the stream runtime as it came,
    /// still connected to the backend that knows its source port. It
    /// answers its client from this worker's slot socket of the address
    /// its frame names. Its task sends nothing until
    /// [`Adoption::commit`], then its datagrams in hand before any datagram
    /// read from the slot socket.
    ///
    /// # Errors
    ///
    /// [`TransferRefusal`]: the item is counted refused, its descriptor
    /// closed, its index goes in `READY`, and the old generation keeps
    /// the session: [`Adoption::commit`] routes its client's datagrams to
    /// the [`KeptSessions`] queue.
    pub fn offer_udp(
        &mut self,
        state: Box<UdpSessionState>,
        fds: Vec<OwnedFd>,
    ) -> Result<(), TransferRefusal> {
        let index = self.items;
        self.items = self.items.saturating_add(1);
        let record = &state.record;
        let key = UdpSessionKey {
            stream_id: record.stream_id.clone(),
            bind_gen: record.bind_gen,
            local: record.local,
            client: record.client,
        };
        let adopted = self.adopt_udp(*state, fds);
        if adopted.is_err() {
            self.refused.push(index);
            self.kept_keys.push(key);
        }
        adopted
    }

    /// Count one item refused without reading it: a frame that did not
    /// decode, or a kind this side does not adopt. Its descriptors are
    /// the caller's to drop. A session refused here is not known by its
    /// key, so its client's next datagram opens a session on this side
    /// while the old generation's still runs.
    pub fn refuse_item(&mut self) {
        self.refused.push(self.items);
        self.items = self.items.saturating_add(1);
    }

    /// Items received so far, refused ones included.
    pub fn items(&self) -> u32 {
        self.items
    }

    /// The indices refused so far.
    pub fn refused(&self) -> &[u32] {
        &self.refused
    }

    /// The `READY` frame: every item received, the refused ones listed.
    pub fn ready_frame(&self) -> Frame {
        Frame::Ready {
            items: self.items,
            refused: self.refused.clone(),
        }
    }

    /// `COMMIT` received (or a bare EOF after `READY`): every adopted
    /// connection writes what it holds, then forwards; every adopted
    /// session sends its datagrams in hand, then forwards. Returns the
    /// sessions refused after their frame was read, which the old
    /// generation keeps: from now on their clients' datagrams go to its
    /// queue, never to a backend from here (Story 12.16 AC #10). Call it
    /// before releasing this side's [`super::SlotReadHold`].
    pub fn commit(mut self) -> KeptSessions {
        let kept = KeptSessions::new(self.kept.clone(), std::mem::take(&mut self.kept_keys));
        self.release.send_replace(Release::Commit);
        kept
    }

    /// `ABORT` received: every adopted connection is let go without a
    /// row; the old generation forwards it again.
    pub fn abort(self) {
        drop(self);
    }

    fn adopt(&self, state: TcpConnectionState, fds: Vec<OwnedFd>) -> Result<(), TransferRefusal> {
        let [client, backend]: [OwnedFd; 2] =
            fds.try_into().map_err(|_| TransferRefusal::Descriptors)?;
        let stream = self
            .table
            .stream(&state.record.stream_id)
            .ok_or(TransferRefusal::StreamGone)?;
        if stream.protocol != StreamProtocol::Tcp || stream.drains_on_upgrade() {
            return Err(TransferRefusal::NotEligible);
        }
        let engine = self.tcp.as_ref().ok_or(TransferRefusal::NoEngine)?;
        let (client, backend) = {
            let _runtime = self.runtime.enter();
            let register = |fd: OwnedFd| TcpStream::from_std(std::net::TcpStream::from(fd)).ok();
            (register(client), register(backend))
        };
        let (Some(client), Some(backend)) = (client, backend) else {
            return Err(TransferRefusal::Socket);
        };
        let tracked = self.tracker.register(state.record.bind_gen, stream);
        let task = engine.adopt(AdoptedTcp {
            state,
            client,
            backend,
            tracked,
            table: Arc::clone(&self.table),
            bound_ports: self.bound_ports.clone(),
            caps: self.caps.clone(),
            release: self.release.subscribe(),
        })?;
        self.runtime.spawn(task);
        Ok(())
    }

    fn adopt_udp(&self, state: UdpSessionState, fds: Vec<OwnedFd>) -> Result<(), TransferRefusal> {
        let [upstream]: [OwnedFd; 1] = fds.try_into().map_err(|_| TransferRefusal::Descriptors)?;
        let record = &state.record;
        let stream = self
            .table
            .stream(&record.stream_id)
            .ok_or(TransferRefusal::StreamGone)?;
        if stream.protocol != StreamProtocol::Udp || stream.drains_on_upgrade() {
            return Err(TransferRefusal::NotEligible);
        }
        let engine = self.udp.as_ref().ok_or(TransferRefusal::NoEngine)?;
        let slot = self
            .slots
            .find(&stream.id, record.bind_gen, state.slot)
            .ok_or(TransferRefusal::SlotGone)?;
        let upstream = {
            let _runtime = self.runtime.enter();
            UdpSocket::from_std(std::net::UdpSocket::from(upstream))
                .map_err(|_| TransferRefusal::Socket)?
        };
        let tracked = self.tracker.register(record.bind_gen, stream);
        let task = engine.adopt(AdoptedUdp {
            state,
            upstream,
            slot,
            tracked,
            table: Arc::clone(&self.table),
            caps: self.caps.clone(),
            release: self.release.subscribe(),
        })?;
        self.runtime.spawn(task);
        Ok(())
    }
}

impl Drop for Adoption {
    fn drop(&mut self) {
        self.release.send_if_modified(|release| {
            let held = *release == Release::Held;
            if held {
                *release = Release::Abort;
            }
            held
        });
    }
}
