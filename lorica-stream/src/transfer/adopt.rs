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

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::Arc;

use lorica_config::models::{DatagramDropReason, StreamProtocol, StreamRefusal};
use tokio::net::{TcpStream, UdpSocket};
use tokio::runtime::Handle;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use tracing::debug;

use super::frame::{ForwardedDatagram, Frame, TcpConnectionState, UdpSessionKey, UdpSessionState};
use super::slots::{Found, KeptRegistry, KeptSessions, SlotRegistry, FORWARD_QUEUE_DATAGRAMS};
use crate::caps::CapsRegistry;
use crate::handler::{Datagram, DatagramHandler, Engines, StreamHandler};
use crate::local::BoundPorts;
use crate::table::{SharedTable, StreamTable};
use crate::tracker::{ConnectionTracker, TrackedConnection};
use crate::udp::SessionKey;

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
    /// No serving binding of the session's stream here has a slot
    /// socket at the address it answers from: not attached here, or
    /// draining or gone.
    #[error("no serving slot socket of the stream at the session's address here")]
    SlotGone,
    /// No serving binding of the connection's stream here has a listener
    /// its local address reaches: not attached here, or gone.
    #[error("no serving listener of the stream at the connection's address here")]
    NotBound,
}

impl TransferRefusal {
    /// The refusal's word in the incoming side's summary.
    pub fn as_str(&self) -> &'static str {
        match self {
            TransferRefusal::Unreadable => "unreadable",
            TransferRefusal::Descriptors => "descriptors",
            TransferRefusal::StreamGone => "stream_gone",
            TransferRefusal::NotEligible => "not_eligible",
            TransferRefusal::BackendGone => "backend_gone",
            TransferRefusal::Caps(_) => "caps",
            TransferRefusal::BackendAtCap => "backend_at_cap",
            TransferRefusal::NoEngine => "no_engine",
            TransferRefusal::Socket => "socket",
            TransferRefusal::SlotGone => "slot_gone",
            TransferRefusal::NotBound => "not_bound",
        }
    }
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
    /// The refusals so far, by [`TransferRefusal::as_str`].
    pub(crate) refusals: BTreeMap<&'static str, u32>,
    /// What serves a datagram the old generation hands back after the
    /// commit.
    pub(crate) returning: Returning,
}

impl std::fmt::Debug for Adoption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Adoption")
            .field("items", &self.items)
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

impl Adoption {
    /// Adopt one received connection, `fds` its client then its backend
    /// socket as they arrived: registered in this worker's tracker under
    /// this generation's binding of the listener it was accepted on (its
    /// record's `bind_gen` rewritten to it, see
    /// [`super::slots`]), admitted in this generation's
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
        if let Err(refusal) = adopted {
            self.refused_with(index, refusal);
        }
        adopted
    }

    /// Adopt one received session, `fds` its upstream socket: registered
    /// in this worker's tracker under this generation's binding of the
    /// slot socket it answers from (its record's `bind_gen` rewritten to
    /// it, so its key is the one the receive loops look up), admitted in
    /// this generation's caps region as a connection is (no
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
    /// the session, which it declares before `COMMIT`.
    pub fn offer_udp(
        &mut self,
        state: Box<UdpSessionState>,
        fds: Vec<OwnedFd>,
    ) -> Result<(), TransferRefusal> {
        let index = self.items;
        self.items = self.items.saturating_add(1);
        let adopted = self.adopt_udp(*state, fds);
        if let Err(refusal) = adopted {
            self.refused_with(index, refusal);
        }
        adopted
    }

    /// Count one item refused without reading it: a frame that did not
    /// decode, or a kind this side does not adopt. Its descriptors are
    /// the caller's to drop. A session refused here is kept by the old
    /// generation, which declares it by its key before `COMMIT`.
    pub fn refuse_item(&mut self) {
        let index = self.items;
        self.items = self.items.saturating_add(1);
        self.refused_with(index, TransferRefusal::Unreadable);
    }

    fn refused_with(&mut self, index: u32, refusal: TransferRefusal) {
        self.refused.push(index);
        *self.refusals.entry(refusal.as_str()).or_default() += 1;
    }

    /// How many items were refused, per reason.
    pub fn refusals(&self) -> &BTreeMap<&'static str, u32> {
        &self.refusals
    }

    /// Items received so far, refused ones included.
    pub fn items(&self) -> u32 {
        self.items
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
    /// session sends its datagrams in hand, then forwards. `kept` is
    /// what the old generation declared it keeps
    /// ([`super::Frame::SessionKept`]; none on a bare EOF, its worker
    /// gone with them): from now on their clients' datagrams go to the
    /// returned queue, never to a backend from here (Story 12.16 AC #10).
    /// Call it before releasing this side's [`super::SlotReadHold`].
    pub fn commit(self, kept: Vec<UdpSessionKey>) -> KeptSessions {
        // A session whose address no live binding here reaches gets no
        // route: no receive loop here reads its client's datagrams.
        let kept = kept
            .into_iter()
            .filter_map(|named| {
                let key = self.slots.translate(&named);
                if key.is_none() {
                    debug!(stream_id = %named.stream_id, local = %named.local,
                           "a kept session's address is reached by no binding here");
                }
                Some((named, key?))
            })
            .collect();
        let kept = KeptSessions::new(
            self.kept.clone(),
            kept,
            Some(Returns::new(self.returning.clone())),
            Arc::clone(&self.returning.engines.counters),
        );
        self.release.send_replace(Release::Commit);
        kept
    }

    /// `ABORT` received: every adopted connection is let go without a
    /// row; the old generation forwards it again.
    pub fn abort(self) {
        drop(self);
    }

    fn adopt(
        &self,
        mut state: TcpConnectionState,
        fds: Vec<OwnedFd>,
    ) -> Result<(), TransferRefusal> {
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
        state.record.bind_gen = self
            .slots
            .serving(&stream.id, state.record.local, false)
            .ok_or(TransferRefusal::NotBound)?
            .bind_gen;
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

    fn adopt_udp(
        &self,
        mut state: UdpSessionState,
        fds: Vec<OwnedFd>,
    ) -> Result<(), TransferRefusal> {
        let [upstream]: [OwnedFd; 1] = fds.try_into().map_err(|_| TransferRefusal::Descriptors)?;
        let stream = self
            .table
            .stream(&state.record.stream_id)
            .ok_or(TransferRefusal::StreamGone)?;
        if stream.protocol != StreamProtocol::Udp || stream.drains_on_upgrade() {
            return Err(TransferRefusal::NotEligible);
        }
        let engine = self.udp.as_ref().ok_or(TransferRefusal::NoEngine)?;
        let found = self
            .slots
            .serving(&stream.id, state.slot, true)
            .ok_or(TransferRefusal::SlotGone)?;
        let slot = found.socket.ok_or(TransferRefusal::SlotGone)?;
        state.record.bind_gen = found.bind_gen;
        let upstream = {
            let _runtime = self.runtime.enter();
            UdpSocket::from_std(std::net::UdpSocket::from(upstream))
                .map_err(|_| TransferRefusal::Socket)?
        };
        let tracked = self.tracker.register(state.record.bind_gen, stream);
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

/// What serves, on the new generation, a client datagram the old one
/// handed back once the kept session it was for had ended: the parts a
/// receive loop hands the engine.
#[derive(Clone)]
pub(crate) struct Returning {
    pub(crate) runtime: Handle,
    pub(crate) engines: Engines,
    pub(crate) table: SharedTable,
    pub(crate) tracker: ConnectionTracker,
    pub(crate) bound_ports: BoundPorts,
    pub(crate) caps: CapsRegistry,
    pub(crate) slots: SlotRegistry,
}

impl Returning {
    /// Hand `returned` to the UDP engine as if read from the slot socket
    /// its key reaches, on the runtime's thread. Dropped at debug when
    /// this worker no longer holds that socket or serves the stream, as
    /// a receive loop drops a datagram of a stream that left.
    fn serve(&self, returned: &ForwardedDatagram) {
        let key = &returned.key;
        // The key is the old generation's: its binding is found here by
        // the address it reaches.
        let Some(Found {
            bind_gen,
            draining,
            socket: Some(socket),
        }) = self.slots.reaching(&key.stream_id, key.local)
        else {
            debug!(stream_id = %key.stream_id, client = %key.client,
                   "a datagram handed back reaches no slot socket here: dropped");
            return;
        };
        let (Some(handler), Ok(slot)) = (self.engines.udp.as_ref(), socket.local_addr()) else {
            return;
        };
        let table = self.table.current();
        let Some(snapshot) = table.stream(&key.stream_id) else {
            debug!(stream_id = %key.stream_id, client = %key.client,
                   "a datagram handed back for a stream not in the table: dropped");
            return;
        };
        // The key is canonical; a dual-stack slot socket reports an IPv4
        // peer IPv4-mapped, and answers it that way.
        let as_read = |addr: SocketAddr| match (slot, addr) {
            (SocketAddr::V6(_), SocketAddr::V4(v4)) => {
                SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
            }
            _ => addr,
        };
        handler.handle(Datagram {
            payload: &returned.payload,
            source: as_read(key.client),
            local: as_read(key.local),
            wildcard: slot.ip().is_unspecified(),
            socket: &socket,
            bind_gen,
            snapshot: &snapshot,
            table: &table,
            tracker: &self.tracker,
            bound_ports: &self.bound_ports,
            caps: &self.caps,
            draining,
        });
    }
}

/// A datagram handed back, and the route its session kept until then.
type HandedBack = (ForwardedDatagram, Option<(KeptRegistry, SessionKey)>);

/// The datagrams the old generation handed back, served in the order
/// they came by one task on the stream runtime, started at the first.
/// At most [`FORWARD_QUEUE_DATAGRAMS`] wait; past it one is dropped and
/// counted `forward_queue_full`.
pub(crate) struct Returns {
    returning: Returning,
    queue: Option<mpsc::Sender<HandedBack>>,
}

impl std::fmt::Debug for Returns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Returns")
            .field("started", &self.queue.is_some())
            .finish_non_exhaustive()
    }
}

impl Returns {
    pub(crate) fn new(returning: Returning) -> Returns {
        Returns {
            returning,
            queue: None,
        }
    }

    /// Serve `returned` after every datagram given before it, then remove
    /// `route`, the route of the session it was for. Until then the
    /// client's next datagrams still go to the old generation, which
    /// hands them back after this one, so none overtakes it here. A
    /// datagram not queued takes its route with it at once.
    pub(crate) fn give(
        &mut self,
        returned: ForwardedDatagram,
        route: Option<(KeptRegistry, SessionKey)>,
    ) {
        let returning = &self.returning;
        let queue = self.queue.get_or_insert_with(|| {
            let (queue, mut given) = mpsc::channel::<HandedBack>(FORWARD_QUEUE_DATAGRAMS);
            let serving = returning.clone();
            returning.runtime.spawn(async move {
                while let Some((returned, route)) = given.recv().await {
                    serving.serve(&returned);
                    if let Some((routes, key)) = route {
                        routes.remove([&key]);
                    }
                }
            });
            queue
        });
        let unqueued = match queue.try_send((returned, route)) {
            Ok(()) => None,
            Err(TrySendError::Full((returned, route))) => {
                self.returning
                    .engines
                    .counters
                    .stream(&returned.key.stream_id)
                    .dropped(DatagramDropReason::ForwardQueueFull);
                route
            }
            // The runtime is gone, and the stream with it.
            Err(TrySendError::Closed((_, route))) => route,
        };
        if let Some((routes, key)) = unqueued {
            routes.remove([&key]);
        }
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
