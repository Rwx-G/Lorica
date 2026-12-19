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

//! The live-transfer channel between an outgoing worker and the incoming
//! worker of the same slot (Story 12.16).
//!
//! One `SOCK_SEQPACKET` socketpair per worker slot, created by the
//! outgoing supervisor at a hot upgrade: one end reaches its worker `k`
//! in a stream control `transfer` message, the other the incoming
//! generation's worker `k` in its fork bundle ([`FdKind::StreamTransfer`]),
//! through the supervisors' `upgrade/xfer.sock`. The two workers then
//! talk directly; no supervisor copies a byte of what crosses.
//!
//! This module is the socket I/O only. A frame is one sequenced packet,
//! its descriptors beside it in one `SCM_RIGHTS` header; what a frame
//! means, its types and its named bounds belong to the protocol's
//! encoder, which hands this module bytes and descriptors and reads
//! them back. The channel refuses, and closes the descriptors of, a
//! packet longer than the reader's bound or carrying more descriptors
//! than it allows.
//!
//! Flow control is stop-and-wait per frame, owned by the sender: a
//! frame that carries descriptors returns only once the peer has read
//! it, so at most one frame's descriptors are ever in flight. That
//! matters because the kernel charges `SCM_RIGHTS` descriptors in flight
//! to the sending user's `RLIMIT_NOFILE` and refuses past it
//! (`ETOOMANYREFS`), and a transfer may carry tens of thousands. "Read"
//! is the kernel's own account: a unix socket's unread outgoing bytes
//! (`SIOCOUTQ`) stay charged to the sender until the receiver's
//! `recvmsg` has taken the packet and installed its descriptors.
//!
//! Every wait is bounded by a deadline. Nothing here touches a
//! descriptor that crosses: they are passed as borrowed and duplicated
//! by the kernel, never read, written, shut down or reconfigured.
//!
//! # Brokering the pairs
//!
//! The supervisors broker the pairs over their own socket, a
//! `SOCK_SEQPACKET` listener the outgoing supervisor binds before it
//! forks the incoming one ([`TransferBroker`]), never in the listener
//! table. The incoming supervisor connects and says how many workers it
//! runs ([`pull_transfer_channels`]); with the same count it gets one end
//! per slot, otherwise a refusal. Whatever the reason the incoming side
//! does not pull, a binary that knows nothing of it included, the
//! outgoing side keeps no end, transfers nothing and waits for nothing.
//! Each end crosses in a frame of its own, stop-and-wait like the
//! transfer itself.
//!
//! The socket file is owner-only, but that keeps out neither root nor
//! another process of the same user. So the broker serves one peer only:
//! the kernel's credentials of the connecting process (`SO_PEERCRED`)
//! must carry this process's effective uid and the pid of the supervisor
//! this one forked ([`BrokerPeer`]). Any other connection is closed
//! without a byte and the broker goes on waiting for its own child.

use std::io::IoSlice;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::libc;
use nix::sys::socket::{
    self, sockopt, AddressFamily, Backlog, ControlMessage, MsgFlags, Shutdown, SockFlag, SockType,
    UnixAddr,
};
use nix::unistd::Pid;

use crate::fd_passing::{self, recv_with_rights};

/// The brokering protocol's name and version, first in its first two
/// messages.
const BROKER_PROTOCOL: &str = "lorica-xfer/1";

/// Longest brokering message.
const BROKER_MAX_LEN: usize = 128;

/// How often the outgoing supervisor looks for the incoming one on the
/// broker socket.
const BROKER_ACCEPT_POLL: Duration = Duration::from_millis(20);

/// How long a sender sleeps between two looks at the peer's progress on
/// the frame it just sent, once a short spin has not seen it read.
const CONSUMED_POLL: Duration = Duration::from_micros(50);

/// Looks at the peer's progress spent yielding before the sender
/// starts sleeping between them: a reader already waiting takes a frame
/// within a few of them.
const CONSUMED_SPINS: u32 = 64;

/// Errors of the transfer channel.
#[derive(Debug, thiserror::Error)]
pub enum TransferChannelError {
    /// The socketpair could not be created.
    #[error("cannot create the transfer channel: {0}")]
    SocketPair(Errno),
    /// The deadline passed first.
    #[error("the transfer channel timed out")]
    Timeout,
    /// The peer closed its end (or shut the channel down).
    #[error("the transfer channel was closed by the peer")]
    Closed,
    /// A packet longer than the reader's bound: it was dropped whole,
    /// its descriptors closed.
    #[error("a transfer frame longer than {max} bytes was refused")]
    Oversized {
        /// The reader's bound.
        max: usize,
    },
    /// A packet carrying more descriptors than the reader allows, or
    /// more than one receive makes room for: every one that arrived was
    /// closed.
    #[error("a transfer frame carried {got} descriptors or more, at most {max} allowed")]
    TooManyFds {
        /// Descriptors that arrived.
        got: usize,
        /// The reader's bound.
        max: usize,
    },
    /// A frame to send carries more descriptors than one message may.
    #[error("refusing to send {0} descriptors in one transfer frame")]
    FdLimit(usize),
    /// `poll(2)` failed.
    #[error("waiting on the transfer channel failed: {0}")]
    Poll(Errno),
    /// `sendmsg(2)` failed.
    #[error("sending on the transfer channel failed: {0}")]
    Send(Errno),
    /// `recvmsg(2)` failed.
    #[error("receiving on the transfer channel failed: {0}")]
    Recv(Errno),
    /// The unread-bytes query failed.
    #[error("reading the transfer channel's queue failed: {0}")]
    Queue(Errno),
    /// Creating, binding, listening on, accepting on or connecting the
    /// broker socket failed.
    #[error("the transfer broker socket failed: {0}")]
    Socket(Errno),
    /// The broker socket's path could not be restricted to its owner.
    #[error("cannot restrict the transfer broker socket: {0}")]
    Permissions(std::io::Error),
    /// The other supervisor broke the brokering protocol.
    #[error("transfer brokering protocol violation: {0}")]
    Protocol(&'static str),
}

/// One frame as it arrived: its bytes and its descriptors, owned.
#[derive(Debug)]
pub struct ReceivedFrame {
    /// The packet's bytes.
    pub bytes: Vec<u8>,
    /// The descriptors that came with it, in order, close-on-exec.
    pub fds: Vec<OwnedFd>,
}

/// One end of a live-transfer channel.
#[derive(Debug)]
pub struct TransferChannel {
    fd: OwnedFd,
}

impl From<OwnedFd> for TransferChannel {
    fn from(fd: OwnedFd) -> Self {
        TransferChannel { fd }
    }
}

impl AsFd for TransferChannel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// For a readiness registration (`tokio::io::unix::AsyncFd`): every read
/// and write still goes through [`TransferChannel::recv_frame`] and
/// [`TransferChannel::send_frame`], which never block past their
/// deadline.
impl AsRawFd for TransferChannel {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl TransferChannel {
    /// A connected pair: `AF_UNIX`, `SOCK_SEQPACKET`, both ends
    /// `SOCK_CLOEXEC`. The outgoing supervisor creates one per worker
    /// slot.
    ///
    /// # Errors
    ///
    /// [`TransferChannelError::SocketPair`].
    pub fn pair() -> Result<(TransferChannel, TransferChannel), TransferChannelError> {
        let (a, b) = socket::socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .map_err(TransferChannelError::SocketPair)?;
        Ok((TransferChannel { fd: a }, TransferChannel { fd: b }))
    }

    /// The descriptor, to pass this end on.
    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }

    /// Send one frame, `fds` beside it, and when it carries descriptors
    /// return only once the peer has read it (stop-and-wait), all by
    /// `deadline`. The kernel duplicates the descriptors into the
    /// peer's table; the caller keeps its own.
    ///
    /// # Errors
    ///
    /// [`TransferChannelError::Timeout`] when the channel stays full or
    /// the peer does not read the frame in time; `Closed` when the peer
    /// is gone; `FdLimit` past [`fd_passing::MAX_FDS`] descriptors;
    /// `Send`, `Poll` or `Queue` for a failing call. On a timeout after
    /// the send, the frame is queued: the caller must treat the channel
    /// as failed.
    pub fn send_frame(
        &self,
        frame: &[u8],
        fds: &[BorrowedFd<'_>],
        deadline: Instant,
    ) -> Result<(), TransferChannelError> {
        if fds.len() > fd_passing::MAX_FDS {
            return Err(TransferChannelError::FdLimit(fds.len()));
        }
        let raw: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
        let iov = [IoSlice::new(frame)];
        let rights = [ControlMessage::ScmRights(&raw)];
        let cmsgs: &[ControlMessage<'_>] = if raw.is_empty() { &[] } else { &rights };
        loop {
            match socket::sendmsg::<UnixAddr>(
                self.fd.as_raw_fd(),
                &iov,
                cmsgs,
                MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT,
                None,
            ) {
                Ok(_) => break,
                Err(Errno::EINTR) => {}
                Err(Errno::EAGAIN) => self.wait(libc::POLLOUT, deadline)?,
                Err(Errno::EPIPE | Errno::ECONNRESET | Errno::ENOTCONN) => {
                    return Err(TransferChannelError::Closed)
                }
                Err(e) => return Err(TransferChannelError::Send(e)),
            }
        }
        if raw.is_empty() {
            return Ok(());
        }
        self.wait_read_by_peer(deadline)
    }

    /// Receive one frame of at most `max_len` bytes and `max_fds`
    /// descriptors by `deadline`.
    ///
    /// # Errors
    ///
    /// [`TransferChannelError::Closed`] at the peer's close;
    /// `Timeout`; `Oversized` or `TooManyFds` for a packet past the
    /// bounds, whose descriptors are closed; `Recv` or `Poll` for a
    /// failing call.
    pub fn recv_frame(
        &self,
        max_len: usize,
        max_fds: usize,
        deadline: Instant,
    ) -> Result<ReceivedFrame, TransferChannelError> {
        // One byte of headroom tells a packet of exactly `max_len` from a
        // longer one the kernel cut to fit.
        let mut buf = vec![0u8; max_len.saturating_add(1)];
        loop {
            match recv_with_rights(
                self.fd.as_raw_fd(),
                &mut buf,
                MsgFlags::MSG_CMSG_CLOEXEC | MsgFlags::MSG_DONTWAIT,
            ) {
                Ok(received) => {
                    if received.bytes > max_len {
                        return Err(TransferChannelError::Oversized { max: max_len });
                    }
                    if received.truncated {
                        // Not the payload, so the control buffer: more
                        // descriptors than one receive makes room for.
                        return Err(TransferChannelError::TooManyFds {
                            got: received.fds.len().max(fd_passing::MAX_FDS + 1),
                            max: max_fds,
                        });
                    }
                    if received.fds.len() > max_fds {
                        return Err(TransferChannelError::TooManyFds {
                            got: received.fds.len(),
                            max: max_fds,
                        });
                    }
                    if received.bytes == 0 && received.fds.is_empty() {
                        return Err(TransferChannelError::Closed);
                    }
                    buf.truncate(received.bytes);
                    return Ok(ReceivedFrame {
                        bytes: buf,
                        fds: received.fds,
                    });
                }
                Err(Errno::EINTR) => {}
                Err(Errno::EAGAIN) => self.wait(libc::POLLIN, deadline)?,
                Err(Errno::ECONNRESET | Errno::ENOTCONN) => {
                    return Err(TransferChannelError::Closed)
                }
                Err(e) => return Err(TransferChannelError::Recv(e)),
            }
        }
    }

    /// Bytes this end sent that the peer has not read yet.
    ///
    /// # Errors
    ///
    /// [`TransferChannelError::Queue`].
    pub fn unread_by_peer(&self) -> Result<usize, TransferChannelError> {
        let mut unread: libc::c_int = 0;
        // SAFETY: `SIOCOUTQ` (spelled `TIOCOUTQ`, the same request on a
        // socket) writes one `int` through the pointer, which points at
        // a live local of that type.
        let rc = unsafe {
            libc::ioctl(
                self.fd.as_raw_fd(),
                libc::TIOCOUTQ,
                &mut unread as *mut libc::c_int,
            )
        };
        if rc < 0 {
            return Err(TransferChannelError::Queue(Errno::last()));
        }
        Ok(usize::try_from(unread).unwrap_or(0))
    }

    /// Shut the channel down both ways, on this socket only: the peer's
    /// next send fails and its next read sees the end. Used when an
    /// answer did not come in time, so a late one can no longer be sent;
    /// what the peer had already queued here stays readable.
    pub fn shut_down(&self) {
        // Failing means the channel is already unusable, which is the
        // intent.
        let _ = socket::shutdown(self.fd.as_raw_fd(), Shutdown::Both);
    }

    fn wait_read_by_peer(&self, deadline: Instant) -> Result<(), TransferChannelError> {
        let mut looks = 0u32;
        while self.unread_by_peer()? > 0 {
            if Instant::now() >= deadline {
                return Err(TransferChannelError::Timeout);
            }
            if looks < CONSUMED_SPINS {
                std::thread::yield_now();
            } else {
                std::thread::sleep(CONSUMED_POLL);
            }
            looks = looks.saturating_add(1);
        }
        Ok(())
    }

    /// Wait until `events` is ready, or an error or hang-up is (the call
    /// that follows reports which), by `deadline`.
    fn wait(&self, events: libc::c_short, deadline: Instant) -> Result<(), TransferChannelError> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(TransferChannelError::Timeout);
            }
            let timeout_ms =
                libc::c_int::try_from(left.as_micros().div_ceil(1000)).unwrap_or(libc::c_int::MAX);
            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events,
                revents: 0,
            };
            // SAFETY: one valid `pollfd`, alive for the call.
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            match rc {
                0 => {}
                r if r > 0 => return Ok(()),
                _ => match Errno::last() {
                    Errno::EINTR => {}
                    e => return Err(TransferChannelError::Poll(e)),
                },
            }
        }
    }
}

/// What one brokering ended with, on the outgoing side.
#[derive(Debug)]
pub enum Brokered {
    /// The incoming supervisor took one end per slot: these are this
    /// generation's ends, in slot order.
    Taken(Vec<TransferChannel>),
    /// The incoming supervisor runs another worker count: no transfer.
    Refused {
        /// The count it runs.
        asked: usize,
    },
    /// Nobody pulled before the broker gave up: no transfer.
    NotPulled,
}

/// The one process a [`TransferBroker`] serves: the incoming supervisor
/// the outgoing one forked, known by its pid once the fork returned.
/// Clones share the pid.
#[derive(Debug, Clone, Default)]
pub struct BrokerPeer {
    /// The child's pid; 0 until [`BrokerPeer::expect`].
    pid: Arc<AtomicI32>,
}

impl BrokerPeer {
    /// A peer whose pid is not known yet: the broker serves nobody until
    /// [`BrokerPeer::expect`].
    pub fn new() -> BrokerPeer {
        BrokerPeer::default()
    }

    /// Serve the process `pid`, the incoming supervisor just forked.
    pub fn expect(&self, pid: Pid) {
        self.pid.store(pid.as_raw(), Ordering::Release);
    }

    fn expected(&self) -> Option<i32> {
        Some(self.pid.load(Ordering::Acquire)).filter(|pid| *pid > 0)
    }

    /// Whether a connection made by `peer_pid` running as `peer_uid` is
    /// the expected peer of a broker running as `own_uid`.
    fn admits(&self, peer_uid: u32, peer_pid: i32, own_uid: u32) -> bool {
        peer_uid == own_uid && self.expected() == Some(peer_pid)
    }

    /// Wait, by `deadline`, for the pid to be known: the child can
    /// connect before the fork's return reached [`BrokerPeer::expect`].
    fn known_by(&self, deadline: Instant) -> bool {
        while self.expected().is_none() {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(BROKER_ACCEPT_POLL);
        }
        true
    }
}

/// The outgoing supervisor's broker socket. Its path is removed when it
/// drops.
#[derive(Debug)]
pub struct TransferBroker {
    listener: OwnedFd,
    path: PathBuf,
}

impl TransferBroker {
    /// Bind and listen on `path`, owner-only, replacing what a crashed
    /// generation left there. Bind it before forking the incoming
    /// supervisor, so its connect never races the bind.
    ///
    /// # Errors
    ///
    /// [`TransferChannelError::Socket`] or
    /// [`TransferChannelError::Permissions`].
    pub fn bind(path: &Path) -> Result<TransferBroker, TransferChannelError> {
        let listener = socket::socket(
            AddressFamily::Unix,
            SockType::SeqPacket,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            None,
        )
        .map_err(TransferChannelError::Socket)?;
        let addr = UnixAddr::new(path).map_err(TransferChannelError::Socket)?;
        let _ = std::fs::remove_file(path);
        socket::bind(listener.as_raw_fd(), &addr).map_err(TransferChannelError::Socket)?;
        let broker = TransferBroker {
            listener,
            path: path.to_path_buf(),
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(TransferChannelError::Permissions)?;
        let backlog = Backlog::new(1).map_err(TransferChannelError::Socket)?;
        socket::listen(&broker.listener, backlog).map_err(TransferChannelError::Socket)?;
        Ok(broker)
    }

    /// Wait for the incoming supervisor `peer` until `give_up` is set or
    /// `accept_deadline` passes, then broker one pair per slot, each
    /// exchange bounded by `io_timeout` (BLOCKING). A connection from any
    /// other process is closed unanswered and the wait goes on, within
    /// the same bound: connections that keep coming never hold the
    /// broker past it.
    ///
    /// # Errors
    ///
    /// A failing call or a protocol violation; the brokering is then
    /// over without a transfer, every end it created closed.
    pub fn serve(
        &self,
        slots: usize,
        peer: &BrokerPeer,
        give_up: &AtomicBool,
        accept_deadline: Instant,
        io_timeout: Duration,
    ) -> Result<Brokered, TransferChannelError> {
        // SAFETY: `geteuid` has no precondition and cannot fail.
        let own_uid = unsafe { libc::geteuid() };
        let conn = loop {
            if give_up.load(Ordering::Acquire) || Instant::now() >= accept_deadline {
                return Ok(Brokered::NotPulled);
            }
            match socket::accept4(&self.listener, SockFlag::SOCK_CLOEXEC) {
                Ok(conn) => {
                    let creds = socket::getsockopt(&conn, sockopt::PeerCredentials)
                        .map_err(TransferChannelError::Socket)?;
                    let known_by = (Instant::now() + io_timeout).min(accept_deadline);
                    if peer.known_by(known_by) && peer.admits(creds.uid(), creds.pid(), own_uid) {
                        break TransferChannel::from(conn);
                    }
                    tracing::warn!(
                        peer_pid = creds.pid(),
                        peer_uid = creds.uid(),
                        "live-transfer broker: a connection from another process than the new supervisor; closed"
                    );
                }
                Err(Errno::EAGAIN | Errno::EINTR | Errno::ECONNABORTED) => {
                    std::thread::sleep(BROKER_ACCEPT_POLL);
                }
                Err(e) => return Err(TransferChannelError::Socket(e)),
            }
        };
        let deadline = Instant::now() + io_timeout;
        let hello = conn.recv_frame(BROKER_MAX_LEN, 0, deadline)?;
        let asked = std::str::from_utf8(&hello.bytes)
            .ok()
            .and_then(|h| h.strip_prefix(BROKER_PROTOCOL))
            .and_then(|h| h.strip_prefix(" workers="))
            .and_then(|n| n.parse::<usize>().ok())
            .ok_or(TransferChannelError::Protocol("malformed hello"))?;
        if asked != slots {
            conn.send_frame(
                format!("{BROKER_PROTOCOL} refused").as_bytes(),
                &[],
                deadline,
            )?;
            return Ok(Brokered::Refused { asked });
        }
        let mut ours = Vec::with_capacity(slots);
        let mut theirs = Vec::with_capacity(slots);
        for _ in 0..slots {
            let (a, b) = TransferChannel::pair()?;
            ours.push(a);
            theirs.push(b);
        }
        conn.send_frame(
            format!("{BROKER_PROTOCOL} slots={slots}").as_bytes(),
            &[],
            deadline,
        )?;
        for (slot, end) in theirs.iter().enumerate() {
            conn.send_frame(format!("slot {slot}").as_bytes(), &[end.as_fd()], deadline)?;
        }
        drop(theirs);
        let taken = conn.recv_frame(BROKER_MAX_LEN, 0, deadline)?;
        if taken.bytes != b"taken" {
            return Err(TransferChannelError::Protocol("ends not taken"));
        }
        Ok(Brokered::Taken(ours))
    }
}

impl Drop for TransferBroker {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The incoming supervisor's side of the brokering: connect to the
/// broker socket at `path` and take one end per worker of `workers`, in
/// slot order, by `deadline` (BLOCKING). `None` when there is nothing to
/// take: no broker socket (an outgoing binary without live transfer),
/// nobody listening on it, or a broker that refused the worker count.
///
/// # Errors
///
/// A failing call or a protocol violation once connected; every end
/// received so far is closed.
pub fn pull_transfer_channels(
    path: &Path,
    workers: usize,
    deadline: Instant,
) -> Result<Option<Vec<OwnedFd>>, TransferChannelError> {
    let sock = socket::socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(TransferChannelError::Socket)?;
    let addr = UnixAddr::new(path).map_err(TransferChannelError::Socket)?;
    match socket::connect(sock.as_raw_fd(), &addr) {
        Ok(()) => {}
        Err(Errno::ENOENT | Errno::ECONNREFUSED) => return Ok(None),
        Err(e) => return Err(TransferChannelError::Socket(e)),
    }
    let conn = TransferChannel::from(sock);
    conn.send_frame(
        format!("{BROKER_PROTOCOL} workers={workers}").as_bytes(),
        &[],
        deadline,
    )?;
    let answer = conn.recv_frame(BROKER_MAX_LEN, 0, deadline)?;
    let answer = std::str::from_utf8(&answer.bytes)
        .ok()
        .and_then(|a| a.strip_prefix(BROKER_PROTOCOL))
        .ok_or(TransferChannelError::Protocol("malformed answer"))?;
    if answer == " refused" {
        return Ok(None);
    }
    if answer != format!(" slots={workers}") {
        return Err(TransferChannelError::Protocol(
            "the broker offered another slot count",
        ));
    }
    let mut ends = Vec::with_capacity(workers);
    for slot in 0..workers {
        let mut frame = conn.recv_frame(BROKER_MAX_LEN, 1, deadline)?;
        if frame.bytes != format!("slot {slot}").as_bytes() {
            return Err(TransferChannelError::Protocol("slots out of order"));
        }
        let end = frame
            .fds
            .pop()
            .ok_or(TransferChannelError::Protocol("a slot without its end"))?;
        ends.push(end);
    }
    conn.send_frame(b"taken", &[], deadline)?;
    Ok(Some(ends))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn a_frame_without_descriptors_crosses_whole() {
        let (a, b) = TransferChannel::pair().unwrap();
        a.send_frame(b"hello", &[], soon()).unwrap();
        let got = b.recv_frame(64, 2, soon()).unwrap();
        assert_eq!(got.bytes, b"hello");
        assert!(got.fds.is_empty());
    }

    #[test]
    fn nothing_to_read_times_out_by_the_deadline() {
        let (_a, b) = TransferChannel::pair().unwrap();
        let started = Instant::now();
        let err = b
            .recv_frame(64, 2, Instant::now() + Duration::from_millis(50))
            .unwrap_err();
        assert!(matches!(err, TransferChannelError::Timeout), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn the_peers_close_reads_as_closed_after_what_it_queued() {
        let (a, b) = TransferChannel::pair().unwrap();
        a.send_frame(b"last", &[], soon()).unwrap();
        drop(a);
        assert_eq!(b.recv_frame(64, 2, soon()).unwrap().bytes, b"last");
        assert!(matches!(
            b.recv_frame(64, 2, soon()),
            Err(TransferChannelError::Closed)
        ));
    }

    #[test]
    fn a_shut_down_channel_refuses_the_peers_late_send_and_keeps_what_was_queued() {
        let (a, b) = TransferChannel::pair().unwrap();
        b.send_frame(b"early", &[], soon()).unwrap();
        a.shut_down();
        assert!(matches!(
            b.send_frame(b"late", &[], soon()),
            Err(TransferChannelError::Closed)
        ));
        assert_eq!(a.recv_frame(64, 2, soon()).unwrap().bytes, b"early");
        assert!(matches!(
            a.recv_frame(64, 2, soon()),
            Err(TransferChannelError::Closed)
        ));
    }

    #[test]
    fn a_frame_past_the_readers_bound_is_refused() {
        let (a, b) = TransferChannel::pair().unwrap();
        a.send_frame(&[7u8; 65], &[], soon()).unwrap();
        assert!(matches!(
            b.recv_frame(64, 2, soon()),
            Err(TransferChannelError::Oversized { max: 64 })
        ));
        a.send_frame(&[7u8; 64], &[], soon()).unwrap();
        assert_eq!(b.recv_frame(64, 2, soon()).unwrap().bytes.len(), 64);
    }

    #[test]
    fn a_descriptor_in_flight_arrives_as_the_same_socket() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let (a, b) = TransferChannel::pair().unwrap();
        let (crossing, mut kept) = UnixStream::pair().unwrap();
        let reader = std::thread::spawn(move || b.recv_frame(64, 2, soon()).unwrap());
        a.send_frame(b"item", &[crossing.as_fd()], soon()).unwrap();
        drop(crossing);
        let mut got = reader.join().unwrap();
        assert_eq!(got.bytes, b"item");
        assert_eq!(got.fds.len(), 1);
        let mut arrived = UnixStream::from(got.fds.pop().unwrap());
        arrived.write_all(b"x").unwrap();
        let mut byte = [0u8; 1];
        kept.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"x");
    }

    #[test]
    fn a_frame_with_descriptors_returns_only_once_the_peer_read_it() {
        let (a, b) = TransferChannel::pair().unwrap();
        let (one, _other) = TransferChannel::pair().unwrap();
        let delay = Duration::from_millis(150);
        let reader = std::thread::spawn(move || {
            std::thread::sleep(delay);
            b.recv_frame(64, 2, soon()).unwrap()
        });
        let started = Instant::now();
        a.send_frame(b"item", &[one.as_fd()], soon()).unwrap();
        assert!(started.elapsed() >= delay, "returned before the read");
        assert_eq!(a.unread_by_peer().unwrap(), 0);
        reader.join().unwrap();
    }

    #[test]
    fn a_peer_that_does_not_read_times_the_send_out() {
        let (a, _b) = TransferChannel::pair().unwrap();
        let (one, _other) = TransferChannel::pair().unwrap();
        let err = a
            .send_frame(
                b"item",
                &[one.as_fd()],
                Instant::now() + Duration::from_millis(50),
            )
            .unwrap_err();
        assert!(matches!(err, TransferChannelError::Timeout), "{err:?}");
    }

    #[test]
    fn more_descriptors_than_the_reader_allows_are_refused_and_closed() {
        let (a, b) = TransferChannel::pair().unwrap();
        let (one, _x) = TransferChannel::pair().unwrap();
        let (two, _y) = TransferChannel::pair().unwrap();
        let (three, _z) = TransferChannel::pair().unwrap();
        let reader = std::thread::spawn(move || b.recv_frame(64, 2, soon()));
        a.send_frame(b"item", &[one.as_fd(), two.as_fd(), three.as_fd()], soon())
            .unwrap();
        assert!(matches!(
            reader.join().unwrap(),
            Err(TransferChannelError::TooManyFds { got: 3, max: 2 })
        ));
    }

    #[test]
    fn a_packet_whose_descriptors_do_not_fit_one_receive_is_refused() {
        let (a, b) = TransferChannel::pair().unwrap();
        let ends: Vec<TransferChannel> = (0..=fd_passing::MAX_FDS)
            .map(|_| TransferChannel::pair().unwrap().0)
            .collect();
        let raw: Vec<RawFd> = ends.iter().map(|e| e.as_fd().as_raw_fd()).collect();
        let borrowed: Vec<BorrowedFd<'_>> = ends.iter().map(AsFd::as_fd).collect();
        assert!(matches!(
            a.send_frame(b"item", &borrowed, soon()),
            Err(TransferChannelError::FdLimit(n)) if n == raw.len()
        ));
        // Past the sender's own check: what a misbehaving peer could do.
        fd_passing::send_with_rights(a.as_fd().as_raw_fd(), b"item", &raw).unwrap();
        let err = b.recv_frame(64, fd_passing::MAX_FDS, soon()).unwrap_err();
        assert!(
            matches!(err, TransferChannelError::TooManyFds { .. }),
            "{err:?}"
        );
    }

    /// A broker path of the test's own under the temporary directory.
    fn broker_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("lorica-xfer-{}-{name}.sock", std::process::id()))
    }

    /// The test process, which pulls in these tests, as the expected peer.
    fn this_process() -> BrokerPeer {
        let peer = BrokerPeer::new();
        peer.expect(Pid::this());
        peer
    }

    #[test]
    fn the_broker_admits_its_own_child_running_as_itself_only() {
        let peer = BrokerPeer::new();
        assert!(!peer.admits(1000, 4242, 1000), "no pid known yet");
        peer.expect(Pid::from_raw(4242));
        assert!(peer.admits(1000, 4242, 1000));
        assert!(!peer.admits(1000, 4243, 1000), "another process");
        assert!(!peer.admits(0, 4242, 1000), "another uid, root included");
        assert!(!peer.admits(1001, 4242, 1000), "another uid");
    }

    #[test]
    fn a_pid_expected_late_is_waited_for_within_the_bound() {
        let peer = BrokerPeer::new();
        assert!(!peer.known_by(Instant::now() + Duration::from_millis(30)));
        let later = peer.clone();
        let setter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            later.expect(Pid::from_raw(4242));
        });
        assert!(peer.known_by(soon()));
        setter.join().unwrap();
    }

    /// Another process than the expected child is closed unanswered,
    /// and the broker still serves its own child afterwards.
    #[test]
    fn a_connection_from_another_process_is_closed_and_the_child_still_served() {
        let path = broker_path("stranger");
        let broker = TransferBroker::bind(&path).unwrap();
        let peer = BrokerPeer::new();
        // Someone else's pid: this process is a stranger to the broker.
        peer.expect(Pid::from_raw(i32::MAX));
        let expected = peer.clone();
        let server = std::thread::spawn(move || {
            let give_up = AtomicBool::new(false);
            broker.serve(2, &expected, &give_up, soon(), Duration::from_secs(5))
        });
        assert!(
            pull_transfer_channels(&path, 2, soon()).is_err(),
            "a stranger gets no end"
        );
        peer.expect(Pid::this());
        let theirs = pull_transfer_channels(&path, 2, soon())
            .unwrap()
            .expect("the child is served");
        assert_eq!(theirs.len(), 2);
        assert!(matches!(
            server.join().unwrap(),
            Ok(Brokered::Taken(ours)) if ours.len() == 2
        ));
    }

    #[test]
    fn the_broker_hands_one_end_per_slot_and_the_pairs_connect() {
        let path = broker_path("round-trip");
        let broker = TransferBroker::bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let server = std::thread::spawn(move || {
            let give_up = AtomicBool::new(false);
            broker.serve(3, &this_process(), &give_up, soon(), Duration::from_secs(5))
        });
        let theirs = pull_transfer_channels(&path, 3, soon())
            .unwrap()
            .expect("ends to take");
        let Brokered::Taken(ours) = server.join().unwrap().unwrap() else {
            panic!("expected the ends taken");
        };
        assert_eq!((ours.len(), theirs.len()), (3, 3));
        for (slot, (old, new)) in ours.iter().zip(theirs).enumerate() {
            let new = TransferChannel::from(new);
            old.send_frame(format!("to {slot}").as_bytes(), &[], soon())
                .unwrap();
            assert_eq!(
                new.recv_frame(64, 2, soon()).unwrap().bytes,
                format!("to {slot}").as_bytes(),
                "slot {slot} reaches its own pair"
            );
        }
        assert!(!path.exists(), "the broker removes its socket when done");
    }

    #[test]
    fn no_broker_socket_means_nothing_to_take_at_once() {
        let started = Instant::now();
        assert!(pull_transfer_channels(&broker_path("absent"), 2, soon())
            .unwrap()
            .is_none());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_broker_nobody_pulls_gives_up_when_told() {
        let path = broker_path("given-up");
        let broker = TransferBroker::bind(&path).unwrap();
        let give_up = std::sync::Arc::new(AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&give_up);
        let started = Instant::now();
        let server = std::thread::spawn(move || {
            broker.serve(2, &this_process(), &flag, soon(), Duration::from_secs(5))
        });
        std::thread::sleep(Duration::from_millis(50));
        give_up.store(true, Ordering::Release);
        assert!(matches!(server.join().unwrap(), Ok(Brokered::NotPulled)));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// Refused connections that never stop coming do not hold the broker
    /// past its deadline: each one is answered by a close, and the
    /// deadline is looked at before the next.
    #[test]
    fn a_steady_stream_of_refused_connections_still_ends_at_the_deadline() {
        let path = broker_path("steady");
        let broker = TransferBroker::bind(&path).unwrap();
        let peer = BrokerPeer::new();
        // Someone else's pid: every connection from here is refused.
        peer.expect(Pid::from_raw(i32::MAX));
        let bound = Duration::from_millis(300);
        let started = Instant::now();
        let server = std::thread::spawn(move || {
            let give_up = AtomicBool::new(false);
            broker.serve(
                2,
                &peer,
                &give_up,
                Instant::now() + bound,
                Duration::from_secs(5),
            )
        });
        // Several at once, so one always waits in the backlog and the
        // accept never finds the queue empty; each gives up on its own
        // after a while, so a broker that never ends fails the test
        // rather than hanging it.
        let connectors: Vec<_> = (0..4)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let mut refused = 0u32;
                    // The broker removes its socket when it drops.
                    while path.exists() && started.elapsed() < bound * 10 {
                        if pull_transfer_channels(&path, 2, soon()).is_err() {
                            refused += 1;
                        }
                    }
                    refused
                })
            })
            .collect();
        let served = server.join().unwrap();
        let took = started.elapsed();
        assert!(matches!(served, Ok(Brokered::NotPulled)), "{served:?}");
        assert!(took < bound * 4, "{took:?}");
        let refused: u32 = connectors.into_iter().map(|c| c.join().unwrap()).sum();
        assert!(refused > 0, "connections kept coming");
    }

    #[test]
    fn another_worker_count_is_refused_on_both_sides() {
        let path = broker_path("refused");
        let broker = TransferBroker::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let give_up = AtomicBool::new(false);
            broker.serve(2, &this_process(), &give_up, soon(), Duration::from_secs(5))
        });
        assert!(pull_transfer_channels(&path, 4, soon()).unwrap().is_none());
        assert!(matches!(
            server.join().unwrap(),
            Ok(Brokered::Refused { asked: 4 })
        ));
    }
}
