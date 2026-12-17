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

//! The per-socket loops: a TCP accept loop and a UDP receive loop, each
//! owning its socket and closing it when told to stop.
//!
//! A loop reads the stream's snapshot from the current table at each
//! accept or datagram, so a `refresh` reaches new connections and only
//! them.
//!
//! The UDP loop reads into one buffer per runtime thread
//! ([`with_receive_buffer`]) and hands the engine a borrowed slice, so a
//! wide port range costs no buffer per socket and a datagram costs no
//! allocation (Story 12.5 D-h). It keeps serving while its binding
//! drains (D-m) and stops only when told to.
//!
//! A UDP loop reads nothing while its stream's slot reads are held
//! (Story 12.16 AC #9, [`crate::transfer::SlotReadHold`]): the check
//! runs before each read, on the runtime's thread. It reads the kernel's
//! overflow count (`SO_RXQ_OVFL`) with every datagram and counts what
//! the count moved by since the first datagram it read
//! (`slot_overflow`). Each datagram carries the count as it stood when
//! the datagram was queued, so drops during a held read are counted by
//! the generation that reads the queue next, once it reads a datagram
//! queued after them. Not counted: drops that fell between the last
//! datagram one generation read and the first the next one read, which
//! means an overload already running at the handover; and on a stream
//! two generations read at once (one that does not transfer, until the
//! upgrade quiesce) a drop is counted by both. Before the engine, a
//! datagram whose client has a session the previous generation kept
//! goes to that session's queue ([`crate::transfer::KeptSessions`]),
//! never to a new session (AC #10).
//!
//! A loop that panics, which on UDP includes a panic of the engine it
//! runs inline, or that ends without being told to, raises the runtime's
//! [`StreamDeath`] (Story 12.2 D-b).

use std::cell::RefCell;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, SockaddrStorage};
use socket2::{SockRef, Type};
use tokio::io::Interest;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tracing::{debug, warn};

use lorica_config::models::DatagramDropReason;
use lorica_worker::fd_passing::StreamProto;

use crate::caps::CapsRegistry;
use crate::handler::{AcceptedConnection, Datagram, Engines};
use crate::local::BoundPorts;
use crate::runtime::{panic_message, DeathSignal, StreamDeath};
use crate::table::SharedTable;
use crate::tracker::ConnectionTracker;
use crate::transfer::{KeptRegistry, Routed, SlotHolds, SlotWatch};
use crate::udp::SessionKey;

/// Pause after an accept or receive error, so a full fd table
/// (`EMFILE`) does not spin the loop while it lasts.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// The receive buffer's size: no UDP payload exceeds 65,507 bytes, so a
/// datagram is never truncated and the oversize check compares lengths.
pub const RECEIVE_BUFFER_SIZE: usize = 65_536;

thread_local! {
    static RECEIVE_BUFFER: RefCell<Box<[u8]>> =
        RefCell::new(vec![0u8; RECEIVE_BUFFER_SIZE].into_boxed_slice());
}

/// Run `f` on this thread's receive buffer, allocated once per thread on
/// first use. The stream runtime has one worker thread, so a worker
/// holds one buffer whatever its sockets and sessions: the receive loops
/// borrow it between two awaits, and so may an engine's session task for
/// a response. Never across an await.
///
/// # Panics
///
/// When called from inside another call on the same thread, which
/// includes a [`crate::DatagramHandler::handle`]: the handler already
/// holds the buffer through its payload.
pub fn with_receive_buffer<R>(f: impl FnOnce(&mut [u8]) -> R) -> R {
    RECEIVE_BUFFER.with(|buffer| f(&mut buffer.borrow_mut()))
}

/// What a binding's loops do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoopMode {
    /// Accept connections, admit new sessions.
    Serving,
    /// UDP only: keep the socket and serve existing sessions, open none
    /// (Story 12.5 D-m). A TCP loop stops.
    Draining,
    /// Stop and drop the loop's handle on the socket. A UDP session keeps
    /// its own until it ends.
    Stopped,
}

/// What every loop of one binding shares.
#[derive(Debug, Clone)]
pub(crate) struct LoopContext {
    pub(crate) stream_id: String,
    pub(crate) bind_gen: u64,
    pub(crate) table: SharedTable,
    pub(crate) tracker: ConnectionTracker,
    pub(crate) engines: Engines,
    pub(crate) bound_ports: BoundPorts,
    pub(crate) caps: CapsRegistry,
    pub(crate) death: DeathSignal,
    /// Whose slot reads are held (Story 12.16).
    pub(crate) holds: SlotHolds,
    /// The sessions the previous generation kept (Story 12.16 AC #10).
    pub(crate) kept: KeptRegistry,
}

impl LoopContext {
    /// Whether this loop's slot reads are held now. A hold of every
    /// transferring stream reads the stream's current snapshot.
    fn held(&self, holds: &mut SlotWatch) -> bool {
        holds.is_held(&self.stream_id, || {
            self.table
                .current()
                .stream(&self.stream_id)
                .is_some_and(|stream| stream.transfers_on_upgrade(true))
        })
    }
}

/// How a loop ended.
enum LoopEnd {
    /// Its mode told it to stop, or the mode's sender went away.
    Asked,
    /// On its own, for this reason.
    Unasked(String),
}

/// A socket adopted from an `attach`, ready for its loop.
#[derive(Debug)]
pub(crate) enum AdoptedSocket {
    Tcp(TcpListener),
    Udp(Arc<UdpSocket>),
}

impl AdoptedSocket {
    /// The port the socket listens on.
    pub(crate) fn port(&self) -> io::Result<u16> {
        match self {
            AdoptedSocket::Tcp(listener) => listener.local_addr().map(|a| a.port()),
            AdoptedSocket::Udp(socket) => socket.local_addr().map(|a| a.port()),
        }
    }

    fn proto(&self) -> StreamProto {
        match self {
            AdoptedSocket::Tcp(_) => StreamProto::Tcp,
            AdoptedSocket::Udp(_) => StreamProto::Udp,
        }
    }
}

/// Adopt a passed socket for `proto`, checking that the kernel agrees on
/// its type: a datagram socket handed in as a TCP listener would fail
/// every accept and spin. Must run inside a tokio runtime.
pub(crate) fn adopt(proto: StreamProto, fd: OwnedFd) -> io::Result<AdoptedSocket> {
    let expected = match proto {
        StreamProto::Tcp => Type::STREAM,
        StreamProto::Udp => Type::DGRAM,
    };
    let actual = SockRef::from(&fd).r#type()?;
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{proto} socket token on a socket of type {actual:?}"),
        ));
    }
    match proto {
        StreamProto::Tcp => {
            let std_listener = std::net::TcpListener::from(fd);
            std_listener.set_nonblocking(true)?;
            Ok(AdoptedSocket::Tcp(TcpListener::from_std(std_listener)?))
        }
        StreamProto::Udp => {
            let std_socket = std::net::UdpSocket::from(fd);
            std_socket.set_nonblocking(true)?;
            Ok(AdoptedSocket::Udp(Arc::new(UdpSocket::from_std(
                std_socket,
            )?)))
        }
    }
}

/// Serve `socket` until `mode` stops it or its sender goes away. The
/// socket is closed when this returns. A panic of the loop is caught
/// here, at the loop, so that it and an end nobody asked for raise the
/// runtime's death rather than leave the socket unread.
pub(crate) async fn run(socket: AdoptedSocket, ctx: LoopContext, mode: watch::Receiver<LoopMode>) {
    let proto = socket.proto();
    let death = ctx.death.clone();
    let stream_id = ctx.stream_id.clone();
    let bind_gen = ctx.bind_gen;
    let mut serving = Box::pin(async move {
        match socket {
            AdoptedSocket::Tcp(listener) => accept_loop(listener, ctx, mode).await,
            AdoptedSocket::Udp(socket) => receive_loop(socket, ctx, mode).await,
        }
    });
    let end = std::future::poll_fn(|cx| {
        match panic::catch_unwind(AssertUnwindSafe(|| serving.as_mut().poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(end)) => Poll::Ready(end),
            Err(payload) => Poll::Ready(LoopEnd::Unasked(format!(
                "panicked: {}",
                panic_message(&*payload)
            ))),
        }
    })
    .await;
    if let LoopEnd::Unasked(cause) = end {
        death.raise(StreamDeath::Loop {
            stream_id,
            bind_gen,
            proto,
            cause,
        });
    }
}

/// Resolve once `mode` satisfies `until`, or once its sender is gone,
/// which is a stop too.
async fn reached(mode: &mut watch::Receiver<LoopMode>, until: impl FnMut(&LoopMode) -> bool) {
    let _ = mode.wait_for(until).await;
}

/// Accept until `mode` leaves `Serving`, then drop the listener: a
/// `close` of this worker's descriptor only. Never `shutdown(2)`: the
/// listening socket is one kernel object shared with the supervisor and,
/// across a hot upgrade, with the new generation's workers, and a
/// `shutdown` would stop their accepts too (Story 12.11 D-c).
async fn accept_loop(
    listener: TcpListener,
    ctx: LoopContext,
    mut mode: watch::Receiver<LoopMode>,
) -> LoopEnd {
    loop {
        let accepted = tokio::select! {
            biased;
            _ = reached(&mut mode, |m| *m != LoopMode::Serving) => return LoopEnd::Asked,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                warn!(stream_id = %ctx.stream_id, bind_gen = ctx.bind_gen, error = %e,
                      "stream accept failed");
                tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                continue;
            }
        };
        let Some(handler) = ctx.engines.tcp.clone() else {
            debug!(stream_id = %ctx.stream_id, %peer,
                   "no TCP stream engine installed: connection closed");
            continue;
        };
        let table = ctx.table.current();
        let Some(snapshot) = table.stream(&ctx.stream_id) else {
            debug!(stream_id = %ctx.stream_id, %peer,
                   "stream not in the table: connection closed");
            continue;
        };
        let tracked = ctx.tracker.register(ctx.bind_gen, snapshot);
        tokio::spawn(handler.handle(AcceptedConnection {
            stream,
            peer,
            bind_gen: ctx.bind_gen,
            tracked,
            table,
            bound_ports: ctx.bound_ports.clone(),
            caps: ctx.caps.clone(),
        }));
    }
}

async fn receive_loop(
    socket: Arc<UdpSocket>,
    ctx: LoopContext,
    mut mode: watch::Receiver<LoopMode>,
) -> LoopEnd {
    let bound = match socket.local_addr() {
        Ok(addr) => addr,
        Err(e) => return LoopEnd::Unasked(format!("the socket has no local address: {e}")),
    };
    // Only a wildcard socket asked for the destination (Lot A sets
    // `IP_PKTINFO` / `IPV6_RECVPKTINFO` on unspecified addresses only).
    let wildcard = bound.ip().is_unspecified();
    let mut holds = ctx.holds.watch();
    let mut cmsg = nix::cmsg_space!(nix::libc::in6_pktinfo, nix::libc::in_pktinfo, u32);
    let mut overflow = Overflow::default();
    loop {
        if ctx.held(&mut holds) {
            tokio::select! {
                biased;
                _ = reached(&mut mode, |m| *m == LoopMode::Stopped) => return LoopEnd::Asked,
                _ = holds.changed() => continue,
            }
        }
        let ready = tokio::select! {
            biased;
            _ = reached(&mut mode, |m| *m == LoopMode::Stopped) => return LoopEnd::Asked,
            _ = holds.changed() => continue,
            ready = socket.readable() => ready,
        };
        if let Err(e) = ready {
            warn!(stream_id = %ctx.stream_id, bind_gen = ctx.bind_gen, error = %e,
                  "stream UDP socket readiness failed");
            tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
            continue;
        }
        // Again right before the read: a hold placed meanwhile stops it.
        if ctx.held(&mut holds) {
            continue;
        }
        let draining = *mode.borrow() == LoopMode::Draining;
        let received = with_receive_buffer(|buf| {
            let received = socket.try_io(Interest::READABLE, || {
                receive(&socket, wildcard, bound, buf, &mut cmsg)
            })?;
            overflow.observe(&ctx, received.dropped);
            deliver(
                &ctx,
                &socket,
                &buf[..received.len],
                received.source,
                received.local,
                wildcard,
                draining,
            );
            Ok::<(), io::Error>(())
        });
        let Err(e) = received else {
            continue;
        };
        if e.kind() == io::ErrorKind::WouldBlock {
            // A spurious readiness, cleared by the failed read.
            continue;
        }
        debug!(stream_id = %ctx.stream_id, bind_gen = ctx.bind_gen, error = %e,
               "stream datagram receive failed");
        // ICMP errors surface here on Linux (`ECONNREFUSED`) and concern
        // one peer, not the socket; anything else pauses so a broken
        // socket does not spin the loop.
        if !matches!(
            e.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
        ) {
            tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
        }
    }
}

/// The slot socket's overflow count as one loop follows it.
#[derive(Debug, Default)]
struct Overflow {
    /// The count the last datagram carried; `None` before the first.
    last: Option<u32>,
}

impl Overflow {
    /// Count what the kernel dropped since the last datagram this loop
    /// read: the first one only sets the base, its count belonging to
    /// whoever read the socket before.
    fn observe(&mut self, ctx: &LoopContext, carried: u32) {
        let Some(last) = self.last.replace(carried) else {
            return;
        };
        // The count is a wrapping `u32`; a datagram queued before the
        // previous one would read as a huge step and never arrives
        // after it on one socket.
        let dropped = carried.wrapping_sub(last);
        if dropped > 0 && dropped < u32::MAX / 2 {
            ctx.engines
                .counters
                .stream(&ctx.stream_id)
                .dropped_many(DatagramDropReason::SlotOverflow, u64::from(dropped));
        }
    }
}

/// One datagram read from a slot socket.
struct Received {
    len: usize,
    source: SocketAddr,
    /// The local address it reached.
    local: SocketAddr,
    /// The socket's overflow count as it stood when the datagram was
    /// queued: 0 when the kernel attached none, which it does until the
    /// first drop.
    dropped: u32,
}

/// Read one datagram into `buf` without waiting, with its control
/// messages in `cmsg`: its length, its source, the local address it
/// reached (`bound` itself unless the socket is a wildcard one, which
/// reads the destination from the packet info) and the overflow count.
fn receive(
    socket: &UdpSocket,
    wildcard: bool,
    bound: SocketAddr,
    buf: &mut [u8],
    cmsg: &mut [u8],
) -> io::Result<Received> {
    let mut iov = [IoSliceMut::new(buf)];
    let msg =
        recvmsg::<SockaddrStorage>(socket.as_raw_fd(), &mut iov, Some(cmsg), MsgFlags::empty())?;
    let source = msg
        .address
        .as_ref()
        .and_then(socket_addr_of)
        .ok_or_else(|| io::Error::other("datagram without an IP source address"))?;
    let mut destination = None;
    let mut dropped = 0;
    for c in msg.cmsgs()? {
        match c {
            ControlMessageOwned::Ipv4PacketInfo(info) if wildcard => {
                destination = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    info.ipi_addr.s_addr,
                ))));
            }
            ControlMessageOwned::Ipv6PacketInfo(info) if wildcard => {
                destination = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
            }
            ControlMessageOwned::RxqOvfl(count) => dropped = count,
            _ => {}
        }
    }
    // Without the packet info the reply leaves from the routing table's
    // choice, which is what the socket would do anyway.
    let local = SocketAddr::new(destination.unwrap_or(bound.ip()), bound.port());
    Ok(Received {
        len: msg.bytes,
        source,
        local,
        dropped,
    })
}

fn socket_addr_of(addr: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(v4) = addr.as_sockaddr_in() {
        return Some(SocketAddr::V4((*v4).into()));
    }
    addr.as_sockaddr_in6()
        .map(|v6| SocketAddr::V6((*v6).into()))
}

/// Hand one received datagram to the session the previous generation
/// kept for its client, or else to the UDP engine; drop it at debug when
/// there is no engine or its stream left the table.
fn deliver(
    ctx: &LoopContext,
    socket: &Arc<UdpSocket>,
    payload: &[u8],
    source: SocketAddr,
    local: SocketAddr,
    wildcard: bool,
    draining: bool,
) {
    let key = SessionKey {
        bind_gen: ctx.bind_gen,
        local: crate::canonical(local),
        client: crate::canonical(source),
    };
    match ctx.kept.route(&key, payload) {
        Routed::NotKept => {}
        Routed::Queued => return,
        Routed::Full => {
            ctx.engines
                .counters
                .stream(&ctx.stream_id)
                .dropped(DatagramDropReason::ForwardQueueFull);
            return;
        }
    }
    let Some(handler) = ctx.engines.udp.as_ref() else {
        debug!(stream_id = %ctx.stream_id, %source,
               "no UDP stream engine installed: datagram dropped");
        return;
    };
    let table = ctx.table.current();
    let Some(snapshot) = table.stream(&ctx.stream_id) else {
        debug!(stream_id = %ctx.stream_id, %source,
               "stream not in the table: datagram dropped");
        return;
    };
    handler.handle(Datagram {
        payload,
        source,
        local,
        wildcard,
        socket,
        bind_gen: ctx.bind_gen,
        snapshot: &snapshot,
        table: &table,
        tracker: &ctx.tracker,
        bound_ports: &ctx.bound_ports,
        caps: &ctx.caps,
        draining,
    });
}
