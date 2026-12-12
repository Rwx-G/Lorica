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

//! Async command channel over a Unix stream socket with length-prefixed framing.
//!
//! Wire format: `[8 bytes LE: message length][N bytes: prost-encoded message]`
//!
//! This custom framing ensures forward compatibility regardless of prost's
//! internal delimiter format changes.
//!
//! A frame is never left torn. A send or a receive that times out part
//! way through a frame keeps what it had: the next send writes the rest
//! of the half-sent frame before its own, and the next receive goes on
//! with the bytes already read. Before, a timed-out send left the peer
//! mid-frame, and it read the next frame's length and bytes as the rest
//! of the old one: the channel stayed out of step for good. A frame
//! larger than the socket's buffer (an IP blocklist part) made that
//! reachable whenever the peer was busy past the timeout.

use std::io;
use std::os::fd::{FromRawFd, RawFd};
use std::time::Duration;

use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::{timeout, timeout_at, Instant};

use crate::{ChannelError, Response};

/// Maximum allowed message size (1 MB). Prevents OOM from corrupt framing.
/// Public so a sender of large payloads can size its parts against it.
pub const MAX_MESSAGE_SIZE: u64 = 1024 * 1024;

/// Default timeout for send/recv operations.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Width of the length prefix in front of every frame.
const LENGTH_PREFIX: usize = 8;

/// How much the receive buffer grows by while a frame's length is not
/// known yet.
const READ_STEP: usize = 64 * 1024;

/// An async command channel over a Unix stream socket.
///
/// Used for bidirectional communication between the supervisor and a worker.
/// Messages are framed with an 8-byte little-endian size prefix followed
/// by prost-encoded protobuf bytes.
pub struct CommandChannel {
    stream: UnixStream,
    timeout: Duration,
    /// Framed bytes accepted by [`Self::send`] and not written yet: at
    /// most the tail of one frame a send gave up on part way.
    outgoing: Vec<u8>,
    /// How much of `outgoing` is written.
    written: usize,
    /// Bytes read and not handed out as a frame yet.
    incoming: Vec<u8>,
}

impl CommandChannel {
    /// Create a CommandChannel from a raw file descriptor.
    ///
    /// # Safety
    /// The fd must be a valid, open Unix stream socket not owned by anything else.
    /// After this call, the CommandChannel owns the fd and will close it on drop.
    pub unsafe fn from_raw_fd(fd: RawFd) -> Result<Self, ChannelError> {
        let std_stream = std::os::unix::net::UnixStream::from_raw_fd(fd);
        std_stream.set_nonblocking(true).map_err(ChannelError::Io)?;
        let stream = UnixStream::from_std(std_stream).map_err(ChannelError::Io)?;
        Ok(Self {
            stream,
            timeout: DEFAULT_TIMEOUT,
            outgoing: Vec::new(),
            written: 0,
            incoming: Vec::new(),
        })
    }

    /// Set the timeout for send/recv operations.
    pub fn set_timeout(&mut self, duration: Duration) {
        self.timeout = duration;
    }

    /// Send a protobuf message with length-prefix framing.
    ///
    /// The rest of a frame an earlier send left half written goes first.
    /// On [`ChannelError::Timeout`], a message none of which was written
    /// is dropped, as if never sent; one written in part is finished by
    /// the next send, so the peer never reads a torn frame.
    pub async fn send<T: Message>(&mut self, msg: &T) -> Result<(), ChannelError> {
        let encoded = msg.encode_to_vec();
        let frame_start = self.outgoing.len();
        self.outgoing
            .extend_from_slice(&(encoded.len() as u64).to_le_bytes());
        self.outgoing.extend_from_slice(&encoded);
        match timeout(self.timeout, self.write_outgoing()).await {
            Ok(written) => written,
            Err(_) => {
                if self.written <= frame_start {
                    self.outgoing.truncate(frame_start);
                }
                Err(ChannelError::Timeout)
            }
        }
    }

    /// Write `outgoing` out. Cancel safe: `write` writes nothing when
    /// cancelled, and what it wrote is counted before the next await.
    async fn write_outgoing(&mut self) -> Result<(), ChannelError> {
        while self.written < self.outgoing.len() {
            let wrote = self
                .stream
                .write(&self.outgoing[self.written..])
                .await
                .map_err(ChannelError::Io)?;
            if wrote == 0 {
                return Err(ChannelError::Io(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.written += wrote;
        }
        self.outgoing.clear();
        self.written = 0;
        self.stream.flush().await.map_err(ChannelError::Io)
    }

    /// Receive a protobuf message with length-prefix framing.
    ///
    /// On [`ChannelError::Timeout`] the bytes of a frame read so far are
    /// kept for the next receive.
    pub async fn recv<T: Message + Default>(&mut self) -> Result<T, ChannelError> {
        let deadline = Instant::now() + self.timeout;
        let frame = self.recv_frame(deadline).await?;
        T::decode(&frame[..]).map_err(ChannelError::Decode)
    }

    /// Receive the [`Response`] to the command sent with `sequence`,
    /// within one timeout.
    ///
    /// A response with another sequence answers an earlier command whose
    /// wait timed out: the peer answers every command, late or not. It is
    /// dropped, so a late answer is never read as the answer to the
    /// command after it. This needs every command on the channel to carry
    /// its own sequence and every frame the peer sends to be a
    /// [`Response`].
    pub async fn recv_response(&mut self, sequence: u64) -> Result<Response, ChannelError> {
        let deadline = Instant::now() + self.timeout;
        loop {
            let frame = self.recv_frame(deadline).await?;
            let response = Response::decode(&frame[..]).map_err(ChannelError::Decode)?;
            if response.sequence == sequence {
                return Ok(response);
            }
            tracing::debug!(
                expected = sequence,
                received = response.sequence,
                "command channel: dropped the late answer to an earlier command"
            );
        }
    }

    /// The next whole frame's message bytes, read by `deadline`.
    async fn recv_frame(&mut self, deadline: Instant) -> Result<Vec<u8>, ChannelError> {
        loop {
            if let Some(frame) = self.take_frame()? {
                return Ok(frame);
            }
            let read = timeout_at(deadline, self.stream.read_buf(&mut self.incoming))
                .await
                .map_err(|_| ChannelError::Timeout)?
                .map_err(ChannelError::Io)?;
            if read == 0 {
                return Err(ChannelError::Io(io::Error::from(
                    io::ErrorKind::UnexpectedEof,
                )));
            }
        }
    }

    /// Cut the first frame out of `incoming` when it is all there, and
    /// make room for the rest of it when it is not.
    fn take_frame(&mut self) -> Result<Option<Vec<u8>>, ChannelError> {
        let Some(prefix) = self.incoming.first_chunk::<LENGTH_PREFIX>() else {
            self.incoming.reserve(READ_STEP);
            return Ok(None);
        };
        let len = u64::from_le_bytes(*prefix);
        if len > MAX_MESSAGE_SIZE {
            return Err(ChannelError::MessageTooLarge(len));
        }
        let end = LENGTH_PREFIX + len as usize;
        if self.incoming.len() < end {
            self.incoming.reserve(end - self.incoming.len());
            return Ok(None);
        }
        let frame = self.incoming[LENGTH_PREFIX..end].to_vec();
        self.incoming.drain(..end);
        Ok(Some(frame))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{Command, CommandType, Response};
    use std::os::fd::IntoRawFd;

    fn make_socketpair() -> (RawFd, RawFd) {
        use nix::sys::socket::{socketpair, AddressFamily, SockFlag, SockType};
        let (fd1, fd2) = socketpair(
            AddressFamily::Unix,
            SockType::Stream,
            None,
            SockFlag::empty(),
        )
        .expect("socketpair failed");
        (fd1.into_raw_fd(), fd2.into_raw_fd())
    }

    #[tokio::test]
    async fn test_send_recv_command() {
        let (fd1, fd2) = make_socketpair();
        let mut sender = unsafe { CommandChannel::from_raw_fd(fd1).unwrap() };
        let mut receiver = unsafe { CommandChannel::from_raw_fd(fd2).unwrap() };

        let cmd = Command::new(CommandType::ConfigReload, 1);
        sender.send(&cmd).await.expect("send failed");

        let received: Command = receiver.recv().await.expect("recv failed");
        assert_eq!(received.typed_command(), CommandType::ConfigReload);
        assert_eq!(received.sequence, 1);
    }

    #[tokio::test]
    async fn test_send_recv_response() {
        let (fd1, fd2) = make_socketpair();
        let mut sender = unsafe { CommandChannel::from_raw_fd(fd1).unwrap() };
        let mut receiver = unsafe { CommandChannel::from_raw_fd(fd2).unwrap() };

        let resp = Response::error(42, "test error");
        sender.send(&resp).await.expect("send failed");

        let received: Response = receiver.recv().await.expect("recv failed");
        assert_eq!(received.sequence, 42);
        assert_eq!(received.message, "test error");
    }

    #[tokio::test]
    async fn test_bidirectional_communication() {
        let (fd1, fd2) = make_socketpair();
        let mut supervisor = unsafe { CommandChannel::from_raw_fd(fd1).unwrap() };
        let mut worker = unsafe { CommandChannel::from_raw_fd(fd2).unwrap() };

        // Supervisor sends command
        let cmd = Command::new(CommandType::Heartbeat, 10);
        supervisor.send(&cmd).await.expect("send cmd failed");

        // Worker receives and responds
        let received: Command = worker.recv().await.expect("recv cmd failed");
        assert_eq!(received.sequence, 10);

        let resp = Response::ok(received.sequence);
        worker.send(&resp).await.expect("send resp failed");

        // Supervisor receives response
        let received_resp: Response = supervisor.recv().await.expect("recv resp failed");
        assert_eq!(received_resp.sequence, 10);
    }

    #[tokio::test]
    async fn test_multiple_messages() {
        let (fd1, fd2) = make_socketpair();
        let mut sender = unsafe { CommandChannel::from_raw_fd(fd1).unwrap() };
        let mut receiver = unsafe { CommandChannel::from_raw_fd(fd2).unwrap() };

        for i in 0..10 {
            let cmd = Command::new(CommandType::Heartbeat, i);
            sender.send(&cmd).await.expect("send failed");
        }

        for i in 0..10 {
            let received: Command = receiver.recv().await.expect("recv failed");
            assert_eq!(received.sequence, i);
        }
    }

    #[tokio::test]
    async fn test_recv_timeout() {
        let (fd1, _fd2) = make_socketpair();
        let mut receiver = unsafe { CommandChannel::from_raw_fd(fd1).unwrap() };
        receiver.set_timeout(Duration::from_millis(50));

        let result: Result<Command, _> = receiver.recv().await;
        assert!(matches!(result, Err(ChannelError::Timeout)));
    }

    /// A socketpair whose buffers hold far less than one large frame, so
    /// a send of one waits on the reader.
    fn make_small_socketpair() -> (RawFd, RawFd) {
        use nix::sys::socket::{
            setsockopt, socketpair, sockopt, AddressFamily, SockFlag, SockType,
        };
        let (fd1, fd2) = socketpair(
            AddressFamily::Unix,
            SockType::Stream,
            None,
            SockFlag::empty(),
        )
        .expect("socketpair failed");
        setsockopt(&fd1, sockopt::SndBuf, &(16 * 1024)).expect("SO_SNDBUF");
        setsockopt(&fd2, sockopt::RcvBuf, &(16 * 1024)).expect("SO_RCVBUF");
        (fd1.into_raw_fd(), fd2.into_raw_fd())
    }

    /// A send that times out part way through a large frame does not
    /// leave the peer mid-frame: the next send finishes it first, and the
    /// peer reads both frames whole, in order.
    #[tokio::test]
    async fn a_send_cut_by_its_timeout_mid_frame_is_finished_by_the_next_send() {
        let (fd1, fd2) = make_small_socketpair();
        let mut sender = unsafe { CommandChannel::from_raw_fd(fd1).unwrap() };
        let mut receiver = unsafe { CommandChannel::from_raw_fd(fd2).unwrap() };
        sender.set_timeout(Duration::from_millis(50));
        let part = crate::BlocklistChunk {
            list_id: 1,
            index: 0,
            total: 1,
            ipv4: vec![7; 900 * 1024],
            ipv6: Vec::new(),
        };
        let large = Command::rpc(
            1,
            CommandType::BlocklistChunk,
            crate::command::Payload::BlocklistChunk(part),
        );
        assert!(
            matches!(sender.send(&large).await, Err(ChannelError::Timeout)),
            "nobody reads yet: the frame cannot all go out"
        );

        let reader = tokio::spawn(async move {
            let first: Command = receiver.recv().await.expect("the large frame");
            let second: Command = receiver.recv().await.expect("the frame after it");
            (first, second)
        });
        sender.set_timeout(Duration::from_secs(5));
        sender
            .send(&Command::new(CommandType::Heartbeat, 2))
            .await
            .expect("the rest of the large frame, then this one");
        let (first, second) = reader.await.expect("reader");
        assert_eq!(first, large);
        assert_eq!(second.sequence, 2);
    }

    /// A send that times out before writing any of its frame is dropped,
    /// so a stalled peer does not queue every message sent meanwhile.
    #[tokio::test]
    async fn a_send_that_wrote_nothing_before_its_timeout_is_dropped() {
        let (fd1, fd2) = make_small_socketpair();
        let mut sender = unsafe { CommandChannel::from_raw_fd(fd1).unwrap() };
        let mut receiver = unsafe { CommandChannel::from_raw_fd(fd2).unwrap() };
        sender.set_timeout(Duration::from_millis(50));
        let part = crate::BlocklistChunk {
            list_id: 1,
            index: 0,
            total: 1,
            ipv4: vec![7; 900 * 1024],
            ipv6: Vec::new(),
        };
        let large = Command::rpc(
            1,
            CommandType::BlocklistChunk,
            crate::command::Payload::BlocklistChunk(part),
        );
        assert!(matches!(
            sender.send(&large).await,
            Err(ChannelError::Timeout)
        ));
        assert!(
            matches!(
                sender.send(&Command::new(CommandType::Heartbeat, 2)).await,
                Err(ChannelError::Timeout)
            ),
            "still stuck behind the large frame"
        );

        let reader = tokio::spawn(async move {
            let first: Command = receiver.recv().await.expect("the large frame");
            let second: Command = receiver.recv().await.expect("the frame after it");
            (first.sequence, second.sequence)
        });
        sender.set_timeout(Duration::from_secs(5));
        sender
            .send(&Command::new(CommandType::Heartbeat, 3))
            .await
            .expect("sent");
        assert_eq!(reader.await.expect("reader"), (1, 3));
    }

    /// A receive that times out with half a frame read keeps it, and the
    /// next receive returns the frame whole once the rest arrives.
    #[tokio::test]
    async fn a_receive_cut_by_its_timeout_mid_frame_keeps_what_it_read() {
        use std::io::Write;
        let (fd1, fd2) = make_socketpair();
        let mut writer = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd1) };
        let mut receiver = unsafe { CommandChannel::from_raw_fd(fd2).unwrap() };
        receiver.set_timeout(Duration::from_millis(50));
        let sent = Command::ban_ip(9, "192.0.2.10", 60, 1);
        let encoded = sent.encode_to_vec();
        let mut frame = (encoded.len() as u64).to_le_bytes().to_vec();
        frame.extend_from_slice(&encoded);
        let (head, tail) = frame.split_at(LENGTH_PREFIX + 3);

        writer.write_all(head).expect("first half");
        let cut: Result<Command, _> = receiver.recv().await;
        assert!(matches!(cut, Err(ChannelError::Timeout)));
        writer.write_all(tail).expect("second half");
        let whole: Command = receiver.recv().await.expect("the frame, whole");
        assert_eq!(whole, sent);
    }

    /// The late answer to a command whose wait timed out is not taken for
    /// the answer to the next one: a heartbeat is proven by its own
    /// answer only.
    #[tokio::test]
    async fn a_late_answer_is_not_taken_for_the_answer_to_the_next_command() {
        let (fd1, fd2) = make_socketpair();
        let mut supervisor = unsafe { CommandChannel::from_raw_fd(fd1).unwrap() };
        let mut worker = unsafe { CommandChannel::from_raw_fd(fd2).unwrap() };
        supervisor.set_timeout(Duration::from_millis(50));
        worker
            .send(&Response::error(4, "late answer to a blocklist part"))
            .await
            .expect("late answer");
        assert!(
            matches!(
                supervisor.recv_response(5).await,
                Err(ChannelError::Timeout)
            ),
            "the heartbeat sent as 5 has no answer yet"
        );
        worker.send(&Response::ok(5)).await.expect("answer");
        let answer = supervisor.recv_response(5).await.expect("its own answer");
        assert_eq!(answer.sequence, 5);
        assert_eq!(answer.typed_status(), crate::ResponseStatus::Ok);
    }
}
