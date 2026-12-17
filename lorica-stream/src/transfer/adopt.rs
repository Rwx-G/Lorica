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

//! The new generation's side: each received connection is registered,
//! admitted in this generation's caps region and handed to the TCP
//! engine, whose task holds it unforwarded until the caller commits or
//! aborts the whole transfer.

use std::os::fd::OwnedFd;
use std::sync::Arc;

use lorica_config::models::{StreamProtocol, StreamRefusal};
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio::sync::watch;

use super::frame::{Frame, TcpConnectionState};
use crate::caps::CapsRegistry;
use crate::handler::StreamHandler;
use crate::local::BoundPorts;
use crate::table::StreamTable;
use crate::tracker::{ConnectionTracker, TrackedConnection};

/// Why the new generation refused one connection in `READY`. A refused
/// connection stays with the old generation, which resumes and drains
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TransferRefusal {
    /// The frame did not decode, or carried no connection this side
    /// reads.
    #[error("the item could not be read")]
    Unreadable,
    /// The item did not arrive with its two descriptors.
    #[error("the item came without its two sockets")]
    Descriptors,
    /// This generation's table does not hold the stream.
    #[error("the stream is not in this generation's table")]
    StreamGone,
    /// This generation's stream would not forward the connection as it
    /// stands: not TCP any more, or it terminates or originates TLS.
    #[error("the stream no longer forwards plain TCP")]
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
    /// No TCP engine runs here.
    #[error("no TCP engine runs in this generation")]
    NoEngine,
    /// A socket could not be registered with this runtime.
    #[error("a socket could not be registered")]
    Socket,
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

/// One incoming transfer on the new generation: built by
/// [`crate::StreamRuntimeHandle::adoption`], fed every item frame in the
/// order they arrive, then committed or aborted as a whole. Dropping it
/// undecided aborts.
pub struct Adoption {
    pub(crate) runtime: Handle,
    pub(crate) engine: Option<Arc<dyn StreamHandler>>,
    pub(crate) tracker: ConnectionTracker,
    pub(crate) table: Arc<StreamTable>,
    pub(crate) bound_ports: BoundPorts,
    pub(crate) caps: CapsRegistry,
    pub(crate) release: watch::Sender<Release>,
    pub(crate) items: u32,
    pub(crate) refused: Vec<u32>,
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

    /// Count one item refused without reading it: a frame that did not
    /// decode, or a kind this side does not adopt. Its descriptors are
    /// the caller's to drop.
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
    /// connection writes what it holds, then forwards.
    pub fn commit(self) {
        self.release.send_replace(Release::Commit);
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
        let engine = self.engine.as_ref().ok_or(TransferRefusal::NoEngine)?;
        let (client, backend) = {
            let _runtime = self.runtime.enter();
            let register =
                |fd: OwnedFd| TcpStream::from_std(std::net::TcpStream::from(fd)).ok();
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
