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

//! The transfer channel's wire format (Story 12.16): typed frames,
//! each checked against a named maximum, encoded and decoded as pure
//! functions on bytes. The descriptors a frame carries travel beside its
//! bytes (`SCM_RIGHTS`, in the caller); [`FrameType::fds`] says how many
//! each type carries and [`decode`] refuses any other count.
//!
//! A frame is a five-byte header, its [`FrameType`] then the length of
//! its body as a big-endian `u32`, followed by exactly that body. Every
//! integer is big-endian. A frame is one `SOCK_SEQPACKET` message, so
//! the length is a check, not a delimiter: a body longer or shorter than
//! the header says, or longer than its type's maximum, is refused.
//!
//! | Type | Body | Descriptors |
//! |---|---|---|
//! | `HELLO` | protocol version `u16`, worker slot `u32` | 0 |
//! | `TCP_CONNECTION` | a [`TcpConnectionState`], held bytes last | 2: client, backend |
//! | `UDP_SESSION` | reserved for UDP sessions, refused by this decoder | 1 |
//! | `END` | items sent, TCP `u32` then UDP `u32` | 0 |
//! | `READY` | items received `u32`, then one bit per item, set when refused | 0 |
//! | `COMMIT`, `COMMITTED`, `ABORT` | empty | 0 |
//!
//! Text fields carry a one-byte length, so none is longer than
//! [`MAX_TEXT_LEN`]; a connection whose record holds a longer one, more
//! than [`MAX_ALPN_PROTOCOLS`] offered ALPN protocols, or more than
//! [`MAX_HELD_BYTES`] held in one direction cannot be encoded and does
//! not transfer.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::OwnedFd;
use std::time::Duration;

use chrono::{DateTime, Utc};
use lorica_config::models::{StreamEndReason, StreamProtocol, StreamTlsMode};

use crate::handler::{ClientCertificateOutcome, ConnectionRecord, TlsRecord};
use crate::tcp::forward::Side;
use crate::tcp::FORWARD_BUFFER_SIZE;

/// The protocol version a `HELLO` carries. Both sides of a transfer
/// must speak the same one; a different one means no transfer.
pub const TRANSFER_PROTOCOL_VERSION: u16 = 1;

/// Bytes of a frame's header: its type and its body length.
pub const FRAME_HEADER_LEN: usize = 5;

/// The longest text field: its length is one byte.
pub const MAX_TEXT_LEN: usize = u8::MAX as usize;

/// The most ALPN protocols a transferred record may list as offered.
pub const MAX_ALPN_PROTOCOLS: usize = 16;

/// The most bytes one direction of a connection carries across: the
/// unwritten part of its forwarding buffer.
pub const MAX_HELD_BYTES: usize = FORWARD_BUFFER_SIZE;

/// The most items (connections and sessions) one transfer carries, so
/// a `READY` fits one frame. Connections past it drain.
pub const MAX_TRANSFER_ITEMS: u32 = 65_536;

/// The most descriptors one frame carries.
pub const MAX_FDS_PER_FRAME: usize = 2;

/// Bytes of an encoded socket address at most: an IPv6 one (tag,
/// address, port, flow info, scope id).
const MAX_ADDR_LEN: usize = 1 + 16 + 2 + 4 + 4;
/// Bytes of an encoded instant: seconds then nanoseconds.
const TIME_LEN: usize = 8 + 4;
/// Bytes of a text field at most: its length, then the text.
const MAX_TEXT_FIELD: usize = 1 + MAX_TEXT_LEN;
/// Bytes of an encoded direction, held bytes excluded: phase, the
/// FIN flag, a bucket (tag, rate, tokens, refill instant), held length.
const DIRECTION_LEN: usize = 1 + 1 + (1 + 8 + 8 + 8) + 4;

/// The longest encoded [`TcpConnectionState`] without its held bytes,
/// every field at its maximum.
pub const MAX_TCP_STATE_LEN: usize = 4 // hops
    + 3 * MAX_TEXT_FIELD // stream id, stream name, backend id
    + 8 // bind_gen
    + MAX_ADDR_LEN // client
    + MAX_ADDR_LEN // peer
    + 1 + MAX_ADDR_LEN // proxied from
    + MAX_ADDR_LEN // local
    + MAX_ADDR_LEN // backend address
    + 4 // attempts
    + 8 + 8 // bytes
    + TIME_LEN // accepted at
    + 1 + TIME_LEN // connected at
    + 1 // TLS tag
    + MAX_TEXT_FIELD // TLS mode
    + 1 + MAX_TEXT_FIELD // server name
    + 1 + MAX_ALPN_PROTOCOLS * MAX_TEXT_FIELD // offered ALPN
    + 1 + MAX_TEXT_FIELD // negotiated ALPN
    + 1 + MAX_TEXT_FIELD // rule
    + 1 // ECH
    + 1 // client certificate
    + 1 // upstream TLS
    + 1 + MAX_TEXT_FIELD // detected protocol
    + 8 // idle timeout
    + 1 + 8 // total deadline
    + 8 // last activity
    + 1 // first end
    + 2 * DIRECTION_LEN;

/// The longest `TCP_CONNECTION` body: the state, then both directions'
/// held bytes in full.
pub const MAX_TCP_BODY_LEN: usize = MAX_TCP_STATE_LEN + 2 * MAX_HELD_BYTES;

/// The longest `READY` body: the item count, then one bit per item.
pub const MAX_READY_BODY_LEN: usize = 4 + (MAX_TRANSFER_ITEMS as usize).div_ceil(8);

/// The longest frame of any type: a receive buffer of this size takes
/// every frame whole.
pub const MAX_FRAME_LEN: usize = FRAME_HEADER_LEN
    + if MAX_TCP_BODY_LEN > MAX_READY_BODY_LEN {
        MAX_TCP_BODY_LEN
    } else {
        MAX_READY_BODY_LEN
    };

/// A frame's type, its first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// New side to old: it is ready to receive, in this protocol version.
    Hello = 1,
    /// Old side to new: one parked TCP connection.
    TcpConnection = 2,
    /// Old side to new: one UDP session. Reserved for the UDP half of
    /// the transfer; this decoder refuses it.
    UdpSession = 3,
    /// Old side to new: every item was sent; the counts.
    End = 4,
    /// New side to old: everything is adopted but the items refused;
    /// nothing is forwarded yet.
    Ready = 5,
    /// Old side to new: forward what you adopted.
    Commit = 6,
    /// New side to old: forwarding; the old side releases its share.
    Committed = 7,
    /// Old side to new: close what you received, never `shutdown`; the
    /// old side resumes everything.
    Abort = 8,
}

impl FrameType {
    /// Every type, in wire order.
    pub const ALL: [FrameType; 8] = [
        FrameType::Hello,
        FrameType::TcpConnection,
        FrameType::UdpSession,
        FrameType::End,
        FrameType::Ready,
        FrameType::Commit,
        FrameType::Committed,
        FrameType::Abort,
    ];

    /// The type a frame's first byte names.
    pub fn of(byte: u8) -> Option<FrameType> {
        FrameType::ALL.into_iter().find(|t| *t as u8 == byte)
    }

    /// Descriptors a frame of this type carries beside its bytes.
    pub fn fds(self) -> usize {
        match self {
            FrameType::TcpConnection => 2,
            FrameType::UdpSession => 1,
            _ => 0,
        }
    }

    /// The longest body a frame of this type may carry.
    pub fn max_body_len(self) -> usize {
        match self {
            FrameType::Hello => 2 + 4,
            FrameType::TcpConnection => MAX_TCP_BODY_LEN,
            // Not decoded yet: no body is admissible.
            FrameType::UdpSession => 0,
            FrameType::End => 4 + 4,
            FrameType::Ready => MAX_READY_BODY_LEN,
            FrameType::Commit | FrameType::Committed | FrameType::Abort => 0,
        }
    }
}

/// One frame of the transfer protocol.
#[derive(Debug, Clone, PartialEq)]
pub enum Frame {
    /// The new side is ready to receive.
    Hello {
        /// [`TRANSFER_PROTOCOL_VERSION`] of the sender.
        version: u16,
        /// The worker slot the sender serves, the slot of its peer.
        slot: u32,
    },
    /// One parked TCP connection; its client and backend sockets travel
    /// beside it, in that order.
    TcpConnection(Box<TcpConnectionState>),
    /// Every item was sent.
    End {
        /// TCP connections sent.
        tcp: u32,
        /// UDP sessions sent.
        udp: u32,
    },
    /// Everything received is adopted, but for `refused`.
    Ready {
        /// Items received, the count `END` announced.
        items: u32,
        /// The items not adopted, by their index in the order they were
        /// sent, ascending.
        refused: Vec<u32>,
    },
    /// Forward what you adopted.
    Commit,
    /// Forwarding.
    Committed,
    /// Close what you received; nothing transfers.
    Abort,
}

impl Frame {
    /// This frame's type.
    pub fn frame_type(&self) -> FrameType {
        match self {
            Frame::Hello { .. } => FrameType::Hello,
            Frame::TcpConnection(_) => FrameType::TcpConnection,
            Frame::End { .. } => FrameType::End,
            Frame::Ready { .. } => FrameType::Ready,
            Frame::Commit => FrameType::Commit,
            Frame::Committed => FrameType::Committed,
            Frame::Abort => FrameType::Abort,
        }
    }

    /// The frame's bytes. The caller sends [`FrameType::fds`]
    /// descriptors beside them.
    ///
    /// # Errors
    ///
    /// [`FrameError`] when a field is past its maximum: a text, the
    /// offered ALPN list, a direction's held bytes, a `READY` past
    /// [`MAX_TRANSFER_ITEMS`] or naming an item it did not count.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let mut w = Writer::default();
        match self {
            Frame::Hello { version, slot } => {
                w.u16(*version);
                w.u32(*slot);
            }
            Frame::TcpConnection(state) => encode_tcp(&mut w, state)?,
            Frame::End { tcp, udp } => {
                w.u32(*tcp);
                w.u32(*udp);
            }
            Frame::Ready { items, refused } => encode_ready(&mut w, *items, refused)?,
            Frame::Commit | Frame::Committed | Frame::Abort => {}
        }
        let body = w.0;
        let frame_type = self.frame_type();
        if body.len() > frame_type.max_body_len() {
            return Err(FrameError::Oversized {
                frame_type,
                len: body.len(),
                max: frame_type.max_body_len(),
            });
        }
        let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
        frame.push(frame_type as u8);
        frame.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
        frame.extend_from_slice(&body);
        Ok(frame)
    }
}

/// Decode one frame from `bytes`, received with `fds`.
///
/// The descriptors are returned beside the frame in the order they
/// arrived; on any error they are dropped, which closes them and never
/// shuts them down.
///
/// # Errors
///
/// [`FrameError`]: a frame cut short, longer than its header says or
/// than its type's maximum, of an unknown or reserved type, carrying
/// another number of descriptors than its type, or whose body does not
/// read as its type.
pub fn decode(bytes: &[u8], fds: Vec<OwnedFd>) -> Result<(Frame, Vec<OwnedFd>), FrameError> {
    if bytes.len() < FRAME_HEADER_LEN {
        return Err(FrameError::Truncated);
    }
    let frame_type = FrameType::of(bytes[0]).ok_or(FrameError::UnknownType(bytes[0]))?;
    let declared = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if declared > frame_type.max_body_len() {
        return Err(FrameError::Oversized {
            frame_type,
            len: declared,
            max: frame_type.max_body_len(),
        });
    }
    let body = &bytes[FRAME_HEADER_LEN..];
    if body.len() < declared {
        return Err(FrameError::Truncated);
    }
    if body.len() > declared {
        return Err(FrameError::TrailingBytes);
    }
    if fds.len() != frame_type.fds() {
        return Err(FrameError::FdCount {
            frame_type,
            expected: frame_type.fds(),
            got: fds.len(),
        });
    }
    let mut r = Reader { bytes: body };
    let frame = match frame_type {
        FrameType::Hello => Frame::Hello {
            version: r.u16()?,
            slot: r.u32()?,
        },
        FrameType::TcpConnection => Frame::TcpConnection(Box::new(decode_tcp(&mut r)?)),
        FrameType::UdpSession => return Err(FrameError::Reserved(frame_type)),
        FrameType::End => Frame::End {
            tcp: r.u32()?,
            udp: r.u32()?,
        },
        FrameType::Ready => decode_ready(&mut r)?,
        FrameType::Commit => Frame::Commit,
        FrameType::Committed => Frame::Committed,
        FrameType::Abort => Frame::Abort,
    };
    if !r.bytes.is_empty() {
        return Err(FrameError::TrailingBytes);
    }
    Ok((frame, fds))
}

/// Why a frame could not be encoded or decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Fewer bytes than the header or a field needs.
    #[error("frame truncated")]
    Truncated,
    /// More bytes than the body needs or the header declares.
    #[error("frame carries bytes past its body")]
    TrailingBytes,
    /// A body longer than its type's maximum.
    #[error("{frame_type:?} body of {len} bytes, at most {max}")]
    Oversized {
        /// The frame's type.
        frame_type: FrameType,
        /// The body's length.
        len: usize,
        /// Its type's maximum.
        max: usize,
    },
    /// A first byte no [`FrameType`] has.
    #[error("unknown frame type {0}")]
    UnknownType(u8),
    /// A type this decoder does not read yet.
    #[error("{0:?} frames are reserved")]
    Reserved(FrameType),
    /// Another number of descriptors than the type carries.
    #[error("{frame_type:?} carries {expected} descriptors, {got} arrived")]
    FdCount {
        /// The frame's type.
        frame_type: FrameType,
        /// Descriptors its type carries.
        expected: usize,
        /// Descriptors that arrived.
        got: usize,
    },
    /// A field past its maximum, or not what its type allows.
    #[error("invalid {0}")]
    Invalid(&'static str),
}

/// A parked TCP connection as it crosses (Story 12.16 AC #3).
#[derive(Debug, Clone, PartialEq)]
pub struct TcpConnectionState {
    /// Transfers the connection went through before this one.
    pub hops: u32,
    /// Its record, counters cumulative from accept. `protocol` is TCP,
    /// the datagram counts `None`; `ended_at` and `end_reason` do not
    /// cross and decode as [`ConnectionRecord::accepted`] leaves them.
    /// `backend_id` and `backend_address` are set: the connection is
    /// forwarding.
    pub record: ConnectionRecord,
    /// The forwarding loop's state.
    pub forward: ForwardState,
}

/// What the forwarding loop of a parked connection was doing.
#[derive(Debug, Clone, PartialEq)]
pub struct ForwardState {
    /// The idle timeout the connection runs under.
    pub idle_timeout: Duration,
    /// The total-duration deadline, as an absolute `CLOCK_MONOTONIC`
    /// value in nanoseconds.
    pub total_deadline_ns: Option<u64>,
    /// The last activity, as an absolute `CLOCK_MONOTONIC` value in
    /// nanoseconds.
    pub last_activity_ns: u64,
    /// The side whose direction ended first, which names a natural end.
    pub first_end: Option<Side>,
    /// Client to backend.
    pub upload: DirectionSnapshot,
    /// Backend to client.
    pub download: DirectionSnapshot,
}

/// One direction of a parked connection.
#[derive(Debug, Clone, PartialEq)]
pub struct DirectionSnapshot {
    /// Where it stood.
    pub phase: DirectionPhase,
    /// Once the held bytes are written, the writer is shut down: the
    /// reader's FIN arrived behind them.
    pub fin_after_write: bool,
    /// Its bandwidth bucket, on a stream with a rate.
    pub bucket: Option<BucketState>,
}

/// Where one direction stood at the park.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectionPhase {
    /// Nothing held; the next step reads.
    Reading,
    /// These bytes were read and not yet written; the next step writes
    /// them, before anything new is read. Never empty.
    Writing(Vec<u8>),
    /// The reader's FIN was read; the writer's shutdown is owed.
    ShuttingDown,
    /// The direction has ended.
    Closed,
}

/// A bandwidth bucket's state.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BucketState {
    /// Bytes per second.
    pub rate: u64,
    /// Tokens held at `refilled_at_ns`.
    pub tokens: f64,
    /// The last refill, as an absolute `CLOCK_MONOTONIC` value in
    /// nanoseconds.
    pub refilled_at_ns: u64,
}

fn encode_ready(w: &mut Writer, items: u32, refused: &[u32]) -> Result<(), FrameError> {
    if items > MAX_TRANSFER_ITEMS {
        return Err(FrameError::Invalid("READY item count"));
    }
    let mut bitmap = vec![0u8; (items as usize).div_ceil(8)];
    for &id in refused {
        if id >= items {
            return Err(FrameError::Invalid("READY refused item"));
        }
        bitmap[id as usize / 8] |= 1 << (id % 8);
    }
    w.u32(items);
    w.0.extend_from_slice(&bitmap);
    Ok(())
}

fn decode_ready(r: &mut Reader<'_>) -> Result<Frame, FrameError> {
    let items = r.u32()?;
    if items > MAX_TRANSFER_ITEMS {
        return Err(FrameError::Invalid("READY item count"));
    }
    let bitmap = r.take((items as usize).div_ceil(8))?;
    let mut refused = Vec::new();
    for (byte_index, byte) in bitmap.iter().enumerate() {
        for bit in 0..8u32 {
            if byte & (1 << bit) == 0 {
                continue;
            }
            let id = byte_index as u32 * 8 + bit;
            if id >= items {
                return Err(FrameError::Invalid("READY padding bits"));
            }
            refused.push(id);
        }
    }
    Ok(Frame::Ready { items, refused })
}

fn encode_tcp(w: &mut Writer, state: &TcpConnectionState) -> Result<(), FrameError> {
    let record = &state.record;
    let (Some(backend_id), Some(backend_address)) = (&record.backend_id, record.backend_address)
    else {
        return Err(FrameError::Invalid("record without a backend"));
    };
    if record.protocol != StreamProtocol::Tcp {
        return Err(FrameError::Invalid("record protocol"));
    }
    w.u32(state.hops);
    w.text(&record.stream_id)?;
    w.text(&record.stream_name)?;
    w.text(backend_id)?;
    w.u64(record.bind_gen);
    w.addr(record.client);
    w.addr(record.peer);
    w.opt(record.proxied_from.as_ref(), |w, a| {
        w.addr(*a);
        Ok(())
    })?;
    w.addr(record.local);
    w.addr(backend_address);
    w.u32(record.attempts);
    w.u64(record.bytes_upload);
    w.u64(record.bytes_download);
    w.time(record.accepted_at);
    w.opt(record.connected_at.as_ref(), |w, t| {
        w.time(*t);
        Ok(())
    })?;
    w.opt(record.tls.as_ref(), encode_tls)?;
    w.opt(record.detected_protocol.as_ref(), |w, p| w.text(p))?;
    let forward = &state.forward;
    w.u64(u64::try_from(forward.idle_timeout.as_millis()).unwrap_or(u64::MAX));
    w.opt(forward.total_deadline_ns.as_ref(), |w, ns| {
        w.u64(*ns);
        Ok(())
    })?;
    w.u64(forward.last_activity_ns);
    w.u8(match forward.first_end {
        None => 0,
        Some(Side::Client) => 1,
        Some(Side::Backend) => 2,
    });
    let upload = encode_direction(w, &forward.upload)?;
    let download = encode_direction(w, &forward.download)?;
    w.0.extend_from_slice(upload);
    w.0.extend_from_slice(download);
    Ok(())
}

/// Encode `direction` without its held bytes, which are returned to be
/// written after both directions.
fn encode_direction<'a>(
    w: &mut Writer,
    direction: &'a DirectionSnapshot,
) -> Result<&'a [u8], FrameError> {
    let held: &[u8] = match &direction.phase {
        DirectionPhase::Writing(held) if held.is_empty() => {
            return Err(FrameError::Invalid("an empty held buffer"))
        }
        DirectionPhase::Writing(held) if held.len() > MAX_HELD_BYTES => {
            return Err(FrameError::Invalid("held bytes"))
        }
        DirectionPhase::Writing(held) => held,
        _ => &[],
    };
    w.u8(match direction.phase {
        DirectionPhase::Reading => 0,
        DirectionPhase::Writing(_) => 1,
        DirectionPhase::ShuttingDown => 2,
        DirectionPhase::Closed => 3,
    });
    w.u8(u8::from(direction.fin_after_write));
    w.opt(direction.bucket.as_ref(), |w, b| {
        w.u64(b.rate);
        w.u64(b.tokens.to_bits());
        w.u64(b.refilled_at_ns);
        Ok(())
    })?;
    w.u32(held.len() as u32);
    Ok(held)
}

fn encode_tls(w: &mut Writer, tls: &TlsRecord) -> Result<(), FrameError> {
    w.text(tls.mode.as_str())?;
    w.opt(tls.server_name.as_ref(), |w, s| w.text(s))?;
    if tls.offered_alpn.len() > MAX_ALPN_PROTOCOLS {
        return Err(FrameError::Invalid("offered ALPN list"));
    }
    w.u8(tls.offered_alpn.len() as u8);
    for protocol in &tls.offered_alpn {
        w.bytes8(protocol)?;
    }
    w.opt(tls.negotiated_alpn.as_ref(), |w, p| w.bytes8(p))?;
    w.opt(tls.rule.as_ref(), |w, r| w.text(r))?;
    w.u8(u8::from(tls.ech_offered));
    w.u8(match tls.client_certificate {
        None => 0,
        Some(ClientCertificateOutcome::Absent) => 1,
        Some(ClientCertificateOutcome::Verified) => 2,
    });
    w.u8(u8::from(tls.upstream_tls));
    Ok(())
}

fn decode_tcp(r: &mut Reader<'_>) -> Result<TcpConnectionState, FrameError> {
    let hops = r.u32()?;
    let stream_id = r.text()?;
    let stream_name = r.text()?;
    let backend_id = r.text()?;
    let bind_gen = r.u64()?;
    let client = r.addr()?;
    let peer = r.addr()?;
    let proxied_from = r.opt(Reader::addr)?;
    let local = r.addr()?;
    let backend_address = r.addr()?;
    let attempts = r.u32()?;
    let bytes_upload = r.u64()?;
    let bytes_download = r.u64()?;
    let accepted_at = r.time()?;
    let connected_at = r.opt(Reader::time)?;
    let tls = r.opt(decode_tls)?;
    let detected_protocol = r.opt(Reader::text)?;
    let idle_timeout = Duration::from_millis(r.u64()?);
    let total_deadline_ns = r.opt(Reader::u64)?;
    let last_activity_ns = r.u64()?;
    let first_end = match r.u8()? {
        0 => None,
        1 => Some(Side::Client),
        2 => Some(Side::Backend),
        _ => return Err(FrameError::Invalid("first end")),
    };
    let (upload, upload_held) = decode_direction(r)?;
    let (download, download_held) = decode_direction(r)?;
    let upload = with_held(upload, r.take(upload_held)?);
    let download = with_held(download, r.take(download_held)?);
    Ok(TcpConnectionState {
        hops,
        record: ConnectionRecord {
            stream_id,
            stream_name,
            protocol: StreamProtocol::Tcp,
            bind_gen,
            client,
            peer,
            proxied_from,
            local,
            backend_id: Some(backend_id),
            backend_address: Some(backend_address),
            attempts,
            bytes_upload,
            bytes_download,
            datagrams_upload: None,
            datagrams_download: None,
            accepted_at,
            connected_at,
            ended_at: accepted_at,
            end_reason: StreamEndReason::ClientClose,
            tls,
            detected_protocol,
        },
        forward: ForwardState {
            idle_timeout,
            total_deadline_ns,
            last_activity_ns,
            first_end,
            upload,
            download,
        },
    })
}

fn with_held(mut direction: DirectionSnapshot, held: &[u8]) -> DirectionSnapshot {
    if let DirectionPhase::Writing(buf) = &mut direction.phase {
        buf.extend_from_slice(held);
    }
    direction
}

/// A direction, its held bytes still to read: their count is returned.
fn decode_direction(r: &mut Reader<'_>) -> Result<(DirectionSnapshot, usize), FrameError> {
    let phase = r.u8()?;
    let fin_after_write = r.flag()?;
    let bucket = r.opt(|r| {
        Ok(BucketState {
            rate: r.u64()?,
            tokens: f64::from_bits(r.u64()?),
            refilled_at_ns: r.u64()?,
        })
    })?;
    let held = r.u32()? as usize;
    if held > MAX_HELD_BYTES {
        return Err(FrameError::Invalid("held bytes"));
    }
    let phase = match (phase, held) {
        (1, 0) => return Err(FrameError::Invalid("an empty held buffer")),
        (1, _) => DirectionPhase::Writing(Vec::with_capacity(held)),
        (_, 1..) => return Err(FrameError::Invalid("held bytes outside a write")),
        (0, _) => DirectionPhase::Reading,
        (2, _) => DirectionPhase::ShuttingDown,
        (3, _) => DirectionPhase::Closed,
        _ => return Err(FrameError::Invalid("direction phase")),
    };
    if bucket.is_some_and(|b| !b.tokens.is_finite()) {
        return Err(FrameError::Invalid("bucket tokens"));
    }
    Ok((
        DirectionSnapshot {
            phase,
            fin_after_write,
            bucket,
        },
        held,
    ))
}

fn decode_tls(r: &mut Reader<'_>) -> Result<TlsRecord, FrameError> {
    let mode: StreamTlsMode = r
        .text()?
        .parse()
        .map_err(|_| FrameError::Invalid("TLS mode"))?;
    let server_name = r.opt(Reader::text)?;
    let count = r.u8()? as usize;
    if count > MAX_ALPN_PROTOCOLS {
        return Err(FrameError::Invalid("offered ALPN list"));
    }
    let offered_alpn = (0..count)
        .map(|_| r.bytes8().map(<[u8]>::to_vec))
        .collect::<Result<Vec<_>, _>>()?;
    let negotiated_alpn = r.opt(|r| r.bytes8().map(<[u8]>::to_vec))?;
    let rule = r.opt(Reader::text)?;
    let ech_offered = r.flag()?;
    let client_certificate = match r.u8()? {
        0 => None,
        1 => Some(ClientCertificateOutcome::Absent),
        2 => Some(ClientCertificateOutcome::Verified),
        _ => return Err(FrameError::Invalid("client certificate outcome")),
    };
    let upstream_tls = r.flag()?;
    Ok(TlsRecord {
        mode,
        server_name,
        offered_alpn,
        negotiated_alpn,
        rule,
        ech_offered,
        client_certificate,
        upstream_tls,
    })
}

#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn bytes8(&mut self, v: &[u8]) -> Result<(), FrameError> {
        let len = u8::try_from(v.len()).map_err(|_| FrameError::Invalid("text length"))?;
        self.u8(len);
        self.0.extend_from_slice(v);
        Ok(())
    }

    fn text(&mut self, v: &str) -> Result<(), FrameError> {
        self.bytes8(v.as_bytes())
    }

    fn time(&mut self, at: DateTime<Utc>) {
        self.0.extend_from_slice(&at.timestamp().to_be_bytes());
        self.u32(at.timestamp_subsec_nanos());
    }

    fn addr(&mut self, addr: SocketAddr) {
        match addr {
            SocketAddr::V4(v4) => {
                self.u8(4);
                self.0.extend_from_slice(&v4.ip().octets());
                self.u16(v4.port());
            }
            SocketAddr::V6(v6) => {
                self.u8(6);
                self.0.extend_from_slice(&v6.ip().octets());
                self.u16(v6.port());
                self.u32(v6.flowinfo());
                self.u32(v6.scope_id());
            }
        }
    }

    fn opt<T>(
        &mut self,
        value: Option<&T>,
        write: impl FnOnce(&mut Self, &T) -> Result<(), FrameError>,
    ) -> Result<(), FrameError> {
        match value {
            None => {
                self.u8(0);
                Ok(())
            }
            Some(v) => {
                self.u8(1);
                write(self, v)
            }
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], FrameError> {
        if self.bytes.len() < n {
            return Err(FrameError::Truncated);
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], FrameError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, FrameError> {
        Ok(self.take(1)?[0])
    }

    fn flag(&mut self) -> Result<bool, FrameError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(FrameError::Invalid("flag")),
        }
    }

    fn u16(&mut self) -> Result<u16, FrameError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, FrameError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, FrameError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn bytes8(&mut self) -> Result<&'a [u8], FrameError> {
        let len = self.u8()? as usize;
        self.take(len)
    }

    fn text(&mut self) -> Result<String, FrameError> {
        let bytes = self.bytes8()?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|_| FrameError::Invalid("text encoding"))
    }

    fn time(&mut self) -> Result<DateTime<Utc>, FrameError> {
        let seconds = i64::from_be_bytes(self.array()?);
        let nanos = self.u32()?;
        DateTime::from_timestamp(seconds, nanos).ok_or(FrameError::Invalid("instant"))
    }

    fn addr(&mut self) -> Result<SocketAddr, FrameError> {
        match self.u8()? {
            4 => {
                let ip = Ipv4Addr::from(self.array::<4>()?);
                Ok(SocketAddr::V4(SocketAddrV4::new(ip, self.u16()?)))
            }
            6 => {
                let ip = Ipv6Addr::from(self.array::<16>()?);
                let port = self.u16()?;
                let flowinfo = self.u32()?;
                let scope_id = self.u32()?;
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    ip, port, flowinfo, scope_id,
                )))
            }
            _ => Err(FrameError::Invalid("address family")),
        }
    }

    fn opt<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, FrameError>,
    ) -> Result<Option<T>, FrameError> {
        if self.flag()? {
            read(self).map(Some)
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> ConnectionRecord {
        let accepted_at = DateTime::from_timestamp(1_765_000_000, 123_456_789).unwrap();
        ConnectionRecord {
            stream_id: "ssh".into(),
            stream_name: "SSH bastion".into(),
            protocol: StreamProtocol::Tcp,
            bind_gen: 7,
            client: "192.0.2.10:40000".parse().unwrap(),
            peer: "192.0.2.1:50000".parse().unwrap(),
            proxied_from: Some("192.0.2.1:50000".parse().unwrap()),
            local: "[2001:db8::1]:22".parse().unwrap(),
            backend_id: Some("b1".into()),
            backend_address: Some("10.0.0.10:22".parse().unwrap()),
            attempts: 2,
            bytes_upload: 1_000,
            bytes_download: 2_000,
            datagrams_upload: None,
            datagrams_download: None,
            accepted_at,
            connected_at: Some(accepted_at + chrono::Duration::milliseconds(3)),
            ended_at: accepted_at,
            end_reason: StreamEndReason::ClientClose,
            tls: Some(TlsRecord {
                mode: StreamTlsMode::Passthrough,
                server_name: Some("db.example.com".into()),
                offered_alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                negotiated_alpn: None,
                rule: Some("db".into()),
                ech_offered: true,
                client_certificate: None,
                upstream_tls: false,
            }),
            detected_protocol: Some("ssh".into()),
        }
    }

    fn state() -> TcpConnectionState {
        TcpConnectionState {
            hops: 3,
            record: record(),
            forward: ForwardState {
                idle_timeout: Duration::from_secs(600),
                total_deadline_ns: Some(9_000_000_000),
                last_activity_ns: 8_000_000_000,
                first_end: Some(Side::Client),
                upload: DirectionSnapshot {
                    phase: DirectionPhase::Closed,
                    fin_after_write: false,
                    bucket: None,
                },
                download: DirectionSnapshot {
                    phase: DirectionPhase::Writing(b"held answer".to_vec()),
                    fin_after_write: true,
                    bucket: Some(BucketState {
                        rate: 16_384,
                        tokens: -0.5,
                        refilled_at_ns: 7_999_000_000,
                    }),
                },
            },
        }
    }

    fn round_trip(frame: &Frame, fds: usize) -> Frame {
        let bytes = frame.encode().unwrap();
        let sent: Vec<OwnedFd> = (0..fds).map(|_| fd()).collect();
        let (decoded, received) = decode(&bytes, sent).unwrap();
        assert_eq!(received.len(), fds);
        decoded
    }

    fn fd() -> OwnedFd {
        std::fs::File::open("/dev/null").unwrap().into()
    }

    #[test]
    fn every_frame_type_reads_back_as_written() {
        let frames = [
            Frame::Hello {
                version: TRANSFER_PROTOCOL_VERSION,
                slot: 3,
            },
            Frame::TcpConnection(Box::new(state())),
            Frame::End { tcp: 12, udp: 0 },
            Frame::Ready {
                items: 12,
                refused: vec![0, 7, 8, 11],
            },
            Frame::Ready {
                items: 0,
                refused: vec![],
            },
            Frame::Commit,
            Frame::Committed,
            Frame::Abort,
        ];
        for frame in frames {
            let fds = frame.frame_type().fds();
            assert_eq!(round_trip(&frame, fds), frame);
        }
        for frame_type in FrameType::ALL {
            assert_eq!(FrameType::of(frame_type as u8), Some(frame_type));
            assert!(frame_type.fds() <= MAX_FDS_PER_FRAME);
            assert!(FRAME_HEADER_LEN + frame_type.max_body_len() <= MAX_FRAME_LEN);
        }
    }

    #[test]
    fn every_direction_phase_and_an_ipv4_only_record_read_back() {
        for phase in [
            DirectionPhase::Reading,
            DirectionPhase::ShuttingDown,
            DirectionPhase::Closed,
            DirectionPhase::Writing(vec![1]),
        ] {
            let mut s = state();
            s.record.tls = None;
            s.record.proxied_from = None;
            s.record.connected_at = None;
            s.record.detected_protocol = None;
            s.forward.total_deadline_ns = None;
            s.forward.first_end = None;
            s.forward.upload.phase = phase;
            let frame = Frame::TcpConnection(Box::new(s));
            assert_eq!(round_trip(&frame, 2), frame);
        }
    }

    /// The largest connection frame: every text at its maximum, every
    /// ALPN slot used, both directions holding a full forwarding buffer.
    /// Its length is the named maximum exactly, and it reads back.
    #[test]
    fn the_largest_connection_frame_is_the_named_maximum_and_reads_back() {
        let long = "x".repeat(MAX_TEXT_LEN);
        let mut s = state();
        s.record.stream_id = long.clone();
        s.record.stream_name = long.clone();
        s.record.backend_id = Some(long.clone());
        s.record.client = "[2001:db8::10]:1".parse().unwrap();
        s.record.peer = "[2001:db8::11]:1".parse().unwrap();
        s.record.proxied_from = Some("[2001:db8::12]:1".parse().unwrap());
        s.record.backend_address = Some("[2001:db8::13]:1".parse().unwrap());
        s.record.detected_protocol = Some(long.clone());
        let tls = s.record.tls.as_mut().unwrap();
        tls.mode = StreamTlsMode::Passthrough;
        tls.server_name = Some(long.clone());
        tls.offered_alpn = vec![long.as_bytes().to_vec(); MAX_ALPN_PROTOCOLS];
        tls.negotiated_alpn = Some(long.as_bytes().to_vec());
        tls.rule = Some(long.clone());
        tls.client_certificate = Some(ClientCertificateOutcome::Verified);
        let bucket = Some(BucketState {
            rate: 1,
            tokens: 1.0,
            refilled_at_ns: 1,
        });
        s.forward.upload = DirectionSnapshot {
            phase: DirectionPhase::Writing(vec![0xAB; MAX_HELD_BYTES]),
            fin_after_write: true,
            bucket,
        };
        s.forward.download = DirectionSnapshot {
            phase: DirectionPhase::Writing(vec![0xCD; MAX_HELD_BYTES]),
            fin_after_write: false,
            bucket,
        };
        // The TLS mode's own text is the one field below its maximum.
        let mode_slack = MAX_TEXT_LEN - StreamTlsMode::Passthrough.as_str().len();
        let frame = Frame::TcpConnection(Box::new(s));
        let bytes = frame.encode().unwrap();
        assert_eq!(bytes.len() + mode_slack, MAX_FRAME_LEN);
        assert_eq!(round_trip(&frame, 2), frame);
    }

    #[test]
    fn a_field_past_its_maximum_is_not_encoded() {
        let mut long_text = state();
        long_text.record.stream_name = "x".repeat(MAX_TEXT_LEN + 1);
        let mut many_alpn = state();
        many_alpn.record.tls.as_mut().unwrap().offered_alpn =
            vec![b"h2".to_vec(); MAX_ALPN_PROTOCOLS + 1];
        let mut held = state();
        held.forward.upload.phase = DirectionPhase::Writing(vec![0; MAX_HELD_BYTES + 1]);
        let mut empty = state();
        empty.forward.upload.phase = DirectionPhase::Writing(Vec::new());
        let mut unconnected = state();
        unconnected.record.backend_id = None;
        for s in [long_text, many_alpn, held, empty, unconnected] {
            assert!(matches!(
                Frame::TcpConnection(Box::new(s)).encode(),
                Err(FrameError::Invalid(_))
            ));
        }
        for (items, refused) in [(MAX_TRANSFER_ITEMS + 1, vec![]), (4, vec![4])] {
            assert!(matches!(
                Frame::Ready { items, refused }.encode(),
                Err(FrameError::Invalid(_))
            ));
        }
    }

    #[test]
    fn every_truncation_of_a_frame_is_refused_without_a_panic() {
        let bytes = Frame::TcpConnection(Box::new(state())).encode().unwrap();
        for cut in 0..bytes.len() {
            let mut short = bytes[..cut].to_vec();
            // The header keeps declaring the whole body.
            assert_eq!(
                decode(&short, vec![fd(), fd()]).unwrap_err(),
                FrameError::Truncated,
                "cut at {cut}"
            );
            // A header rewritten to the cut body reads past its end.
            if cut >= FRAME_HEADER_LEN {
                let body = (cut - FRAME_HEADER_LEN) as u32;
                short[1..5].copy_from_slice(&body.to_be_bytes());
                assert!(
                    decode(&short, vec![fd(), fd()]).is_err(),
                    "rewritten at {cut}"
                );
            }
        }
    }

    #[test]
    fn an_oversized_body_is_refused_from_its_header() {
        for frame_type in FrameType::ALL {
            let mut bytes = vec![frame_type as u8];
            let len = (frame_type.max_body_len() + 1) as u32;
            bytes.extend_from_slice(&len.to_be_bytes());
            let fds = (0..frame_type.fds()).map(|_| fd()).collect();
            assert!(
                matches!(decode(&bytes, fds), Err(FrameError::Oversized { .. })),
                "{frame_type:?}"
            );
        }
    }

    #[test]
    fn unknown_reserved_and_mismatched_frames_are_refused() {
        for byte in [0u8, 9, 0xFF] {
            assert_eq!(
                decode(&[byte, 0, 0, 0, 0], Vec::new()).unwrap_err(),
                FrameError::UnknownType(byte)
            );
        }
        assert_eq!(
            decode(&[FrameType::UdpSession as u8, 0, 0, 0, 0], vec![fd()]).unwrap_err(),
            FrameError::Reserved(FrameType::UdpSession)
        );
        let tcp = Frame::TcpConnection(Box::new(state())).encode().unwrap();
        assert!(matches!(
            decode(&tcp, vec![fd()]),
            Err(FrameError::FdCount {
                expected: 2,
                got: 1,
                ..
            })
        ));
        let commit = Frame::Commit.encode().unwrap();
        assert!(matches!(
            decode(&commit, vec![fd()]),
            Err(FrameError::FdCount { .. })
        ));
        let mut trailing = commit.clone();
        trailing.push(0);
        assert_eq!(
            decode(&trailing, Vec::new()).unwrap_err(),
            FrameError::TrailingBytes
        );
    }

    #[test]
    fn a_ready_bitmap_with_padding_bits_set_is_refused() {
        let mut bytes = Frame::Ready {
            items: 3,
            refused: vec![1],
        }
        .encode()
        .unwrap();
        *bytes.last_mut().unwrap() |= 1 << 5;
        assert_eq!(
            decode(&bytes, Vec::new()).unwrap_err(),
            FrameError::Invalid("READY padding bits")
        );
    }

    #[test]
    fn held_bytes_outside_a_write_or_past_the_maximum_are_refused() {
        let mut s = state();
        s.forward.upload.phase = DirectionPhase::Writing(vec![7]);
        let bytes = Frame::TcpConnection(Box::new(s)).encode().unwrap();
        // Past the header (whose body length differs), the first byte
        // that differs from the same state with the upload direction
        // `Closed` is that direction's phase.
        let mut closed = state();
        closed.forward.upload.phase = DirectionPhase::Closed;
        let reference = Frame::TcpConnection(Box::new(closed)).encode().unwrap();
        let at = FRAME_HEADER_LEN
            + bytes[FRAME_HEADER_LEN..]
                .iter()
                .zip(&reference[FRAME_HEADER_LEN..])
                .position(|(a, b)| a != b)
                .unwrap();
        let mut reading = bytes.clone();
        reading[at] = 0;
        assert_eq!(
            decode(&reading, vec![fd(), fd()]).unwrap_err(),
            FrameError::Invalid("held bytes outside a write")
        );
        // The upload direction has no bucket: its held count follows the
        // phase, the pending-FIN flag and the bucket's absent marker.
        let count = at + 3;
        assert_eq!(bytes[count..count + 4], 1u32.to_be_bytes());
        let mut past = bytes;
        past[count..count + 4].copy_from_slice(&(MAX_HELD_BYTES as u32 + 1).to_be_bytes());
        assert_eq!(
            decode(&past, vec![fd(), fd()]).unwrap_err(),
            FrameError::Invalid("held bytes")
        );
    }
}
