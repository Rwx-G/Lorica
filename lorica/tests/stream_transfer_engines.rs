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

//! The live transfer of UDP sessions (Story 12.16) between two stream
//! runtimes built as the worker builds them: the binary's engines from
//! [`stream_engines`], the incoming runtime spawned with its slot reads
//! held, each generation numbering its own bindings. The `lorica-stream`
//! transfer tests drive the UDP engine itself; what the binary wraps
//! around it is only exercised here, and a wrapper that leaves a method
//! to the trait's refusing default loses every session to the old
//! generation without failing any engine test.

#![cfg(target_os = "linux")]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use lorica::stream_engine::{stream_engines, stream_tls_parts, StreamBreakerGate};
use lorica::stream_log::StreamLogObserver;
use lorica::stream_transfer::{relay_kept_datagrams, RelayEnd};
use lorica_config::models::{DatagramDropReason, Stream, StreamBackend, StreamProtocol};
use lorica_stream::transfer::{decode, ForwardedDatagram, Frame, UdpSessionKey, MAX_FRAME_LEN};
use lorica_stream::{
    Adoption, ControlTransport, InProcessPeer, Injection, KeptSessions, NodeCapsRegions,
    ParkedBatch, SlotReadHold, StreamRuntime, StreamRuntimeHandle, StreamTable, StreamTableSource,
    TransferRefusal,
};
use lorica_tls::cert_resolver::CertResolver;
use lorica_worker::fd_passing::StreamProto;
use lorica_worker::stream_ctl::{StreamCtlMsg, StreamSocket};
use lorica_worker::stream_sockets::bind_udp_group;
use lorica_worker::transfer::{TransferChannel, TransferChannelError};
use tokio::net::UdpSocket;

mod common;

// The engine tests' fake seams and fixtures, shared with `lorica-stream`.
#[path = "../../lorica-stream/tests/common/mod.rs"]
mod stream_common;

use common::reserve_port;
use stream_common::{Dns, Gate, Source, EVENT_WAIT};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// How long the old generation waits for its sessions to park.
const PARK_WAIT: Duration = Duration::from_secs(10);

/// A UDP stream on loopback with local backends allowed, whose sessions
/// stay open: no request count retires one, and each owes more answers
/// than the echo sends.
fn stream(id: &str) -> Stream {
    let mut s = Stream::new(
        id.into(),
        id.into(),
        StreamProtocol::Udp,
        LOOPBACK,
        1,
        1,
        Utc::now(),
    );
    s.allow_local_backend = true;
    let udp = s.udp.as_mut().expect("UDP settings");
    udp.requests_per_session = None;
    udp.responses_per_request = 4;
    s
}

/// `stream`, linked to backend `backend_id` at `backend`.
fn table(stream: Stream, backend_id: &str, backend: SocketAddr) -> StreamTable {
    let link = StreamBackend {
        stream_id: stream.id.clone(),
        backend_id: backend_id.into(),
        backup: false,
        rule: None,
        max_active: None,
    };
    StreamTable::with_backends(
        vec![stream],
        &[link],
        vec![stream_common::backend(backend_id, backend)],
    )
}

async fn reserved_socket() -> UdpSocket {
    UdpSocket::bind(SocketAddr::new(LOOPBACK, reserve_port()))
        .await
        .unwrap()
}

type Seen = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

/// A UDP backend echoing every datagram, recording each with the
/// upstream address it came from.
struct Echo {
    addr: SocketAddr,
    seen: Seen,
}

impl Echo {
    async fn spawn() -> Echo {
        let socket = reserved_socket().await;
        let addr = socket.local_addr().unwrap();
        let seen: Seen = Arc::default();
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 70_000];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    continue;
                };
                log.lock().unwrap().push((peer, buf[..n].to_vec()));
                let _ = socket.send_to(&buf[..n], peer).await;
            }
        });
        Echo { addr, seen }
    }

    fn received(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn peers(&self) -> HashSet<SocketAddr> {
        self.seen.lock().unwrap().iter().map(|(p, _)| *p).collect()
    }
}

async fn reply(client: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0u8; 70_000];
    let (n, _) = tokio::time::timeout(EVENT_WAIT, client.recv_from(&mut buf))
        .await
        .expect("a reply in time")
        .unwrap();
    buf.truncate(n);
    buf
}

/// One generation: a stream runtime over the binary's engines, its
/// control channel, its caps regions and the number it gives its
/// bindings.
struct Generation {
    handle: StreamRuntimeHandle,
    peer: InProcessPeer,
    node: NodeCapsRegions,
    seq: u64,
    bind_gen: u64,
}

impl Generation {
    /// The runtime serving `stream` linked to `backend_id` at `backend`,
    /// built as the worker builds it: held when started by a hot upgrade
    /// that gave it a transfer channel.
    async fn start(
        stream: Stream,
        backend_id: &str,
        backend: SocketAddr,
        bind_gen: u64,
        held: bool,
    ) -> (Generation, Option<SlotReadHold>) {
        let source = Arc::new(Source::default());
        *source.0.lock().unwrap() = table(stream.clone(), backend_id, backend);
        let engines = stream_engines(
            Arc::new(StreamBreakerGate::new()),
            Arc::new(Dns::default()),
            None,
            stream_tls_parts(Arc::new(CertResolver::new())),
            Arc::new(Gate::default()),
            // No log store: rows go nowhere, which these tests do not read.
            Arc::new(StreamLogObserver::new(
                lorica_api::server::LogStoreSlot::default(),
                Arc::new(lorica_bench::StreamSlaCollector::new()),
            )),
        );
        let (peer, transport) = ControlTransport::in_process_pair(8);
        let source = source as Arc<dyn StreamTableSource>;
        let (handle, hold) = if held {
            let (handle, hold) = StreamRuntime::spawn_held(transport, engines, source).unwrap();
            (handle, Some(hold))
        } else {
            (
                StreamRuntime::spawn(transport, engines, source).unwrap(),
                None,
            )
        };
        let mut generation = Generation {
            handle,
            peer,
            node: NodeCapsRegions::new(1),
            seq: 0,
            bind_gen,
        };
        let max_sessions = u64::from(stream.udp.as_ref().unwrap().max_sessions);
        generation.node.ensure(&stream.id, max_sessions, 0).unwrap();
        generation.seq += 1;
        let caps = generation
            .node
            .caps_message(&stream.id, generation.seq, 0)
            .unwrap()
            .expect("a region");
        assert!(matches!(
            generation.send(caps).await,
            StreamCtlMsg::Ack { count: 1, .. }
        ));
        (generation, hold)
    }

    async fn send(&mut self, msg: StreamCtlMsg) -> StreamCtlMsg {
        self.peer.to_runtime.send(msg).await.unwrap();
        tokio::time::timeout(EVENT_WAIT, self.peer.from_runtime.recv())
            .await
            .expect("the runtime answers")
            .expect("the runtime is alive")
    }

    /// Attach `fd`, a slot socket on `addr`, for `stream_id` on this
    /// generation's binding.
    async fn attach(&mut self, stream_id: &str, addr: SocketAddr, fd: OwnedFd) {
        self.seq += 1;
        let attached = self
            .send(StreamCtlMsg::Attach {
                seq: self.seq,
                stream_id: stream_id.into(),
                bind_gen: self.bind_gen,
                sockets: vec![StreamSocket {
                    proto: StreamProto::Udp,
                    addr,
                    fd,
                }],
            })
            .await;
        assert!(matches!(attached, StreamCtlMsg::Ack { count: 1, .. }));
    }

    fn accepted(&self, stream_id: &str) -> u64 {
        self.handle
            .counters()
            .streams
            .get(stream_id)
            .map_or(0, |s| s.accepted)
    }
}

/// One slot socket as the supervisor binds it for worker slot 0; each
/// generation attaches a duplicate, as a hot upgrade hands it over.
fn slot() -> (SocketAddr, OwnedFd) {
    let fd = bind_udp_group(SocketAddr::new(LOOPBACK, reserve_port()), 1)
        .unwrap()
        .remove(0);
    let addr = std::net::UdpSocket::from(fd.try_clone().unwrap())
        .local_addr()
        .unwrap();
    (addr, fd)
}

/// A frame as the other side reads it: encoded, then decoded.
fn carried(frame: &Frame) -> Frame {
    decode(&frame.encode().unwrap(), Vec::new()).unwrap().0
}

/// The transfer of one worker pair, every frame through the codec:
/// the park, the slot counts, each session offered, `READY`, the refused
/// ones resumed, the kept ones declared, the commit. Returns each
/// session's adoption, how many transferred and the sessions the old
/// generation kept.
async fn transfer(
    old: &Generation,
    new: &Generation,
) -> (Vec<Result<(), TransferRefusal>>, usize, KeptSessions) {
    let mut batch: ParkedBatch = old.handle.park_for_transfer(true, PARK_WAIT).await;
    for drops in batch.slot_drops() {
        let Frame::SlotDrops(drops) = carried(&Frame::SlotDrops(drops.clone())) else {
            panic!("a SLOT_DROPS frame");
        };
        new.handle.carry_slot_drops(&drops);
    }
    let mut adoption: Adoption = new.handle.adoption();
    let mut adopted = Vec::new();
    for item in batch.items() {
        let fds: Vec<OwnedFd> = item
            .fds
            .iter()
            .map(|fd| fd.try_clone_to_owned().unwrap())
            .collect();
        let (frame, fds) = decode(item.frame, fds).expect("an item frame");
        let Frame::UdpSession(state) = frame else {
            panic!("a UDP session frame, got {frame:?}");
        };
        adopted.push(adoption.offer_udp(state, fds));
    }
    let Frame::Ready { refused, .. } = carried(&adoption.ready_frame()) else {
        panic!("a READY frame");
    };
    batch.resume(&refused);
    let declared: Vec<UdpSessionKey> = batch
        .kept_sessions()
        .iter()
        .map(|key| match carried(&Frame::SessionKept(key.clone())) {
            Frame::SessionKept(key) => key,
            other => panic!("a SESSION_KEPT frame, got {other:?}"),
        })
        .collect();
    let kept = adoption.commit(declared);
    (adopted, batch.commit().await, kept)
}

/// The datagram the new generation queued for a kept session, as the old
/// generation reads it off the channel.
async fn forwarded(kept: &mut KeptSessions) -> ForwardedDatagram {
    let datagram = tokio::time::timeout(EVENT_WAIT, kept.recv())
        .await
        .expect("a forwarded datagram in time")
        .expect("the queue open");
    match carried(&Frame::Datagram(datagram)) {
        Frame::Datagram(datagram) => datagram,
        other => panic!("a DATAGRAM frame, got {other:?}"),
    }
}

/// A live session crosses into a runtime built as the worker builds it
/// and keeps its backend source port: the binary's engine adopts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_crosses_into_the_binarys_engine() {
    let backend = Echo::spawn().await;
    let (mut old, _) = Generation::start(stream("u"), "b", backend.addr, 1, false).await;
    let (mut new, hold) = Generation::start(stream("u"), "b", backend.addr, 2, true).await;
    let (addr, fd) = slot();
    old.attach("u", addr, fd.try_clone().unwrap()).await;
    new.attach("u", addr, fd.try_clone().unwrap()).await;

    let client = reserved_socket().await;
    client.send_to(b"q1", addr).await.unwrap();
    assert_eq!(reply(&client).await, b"q1");

    let (adopted, transferred, kept) = transfer(&old, &new).await;
    assert_eq!(adopted, vec![Ok(())]);
    assert_eq!(transferred, 1);
    assert!(kept.is_empty());
    hold.expect("a held start").release();

    client.send_to(b"q2", addr).await.unwrap();
    assert_eq!(reply(&client).await, b"q2");
    assert_eq!(backend.received(), 2);
    assert_eq!(backend.peers().len(), 1, "one backend session");
    assert_eq!(new.accepted("u"), 0, "no session opened on the new side");
    old.handle.stop();
    new.handle.stop();
}

/// A session the new runtime refuses (its backend is no longer linked
/// there) stays with the old one, which declares it kept and is fed its
/// client's datagrams: never a second backend session meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_session_is_kept_and_fed_by_the_binarys_engine() {
    let backend = Echo::spawn().await;
    let other = Echo::spawn().await;
    let (mut old, _) = Generation::start(stream("u"), "b", backend.addr, 1, false).await;
    let (mut new, hold) = Generation::start(stream("u"), "other", other.addr, 2, true).await;
    let (addr, fd) = slot();
    old.attach("u", addr, fd.try_clone().unwrap()).await;
    new.attach("u", addr, fd.try_clone().unwrap()).await;

    let client = reserved_socket().await;
    client.send_to(b"q1", addr).await.unwrap();
    assert_eq!(reply(&client).await, b"q1");

    let (adopted, transferred, mut kept) = transfer(&old, &new).await;
    assert_eq!(adopted, vec![Err(TransferRefusal::BackendGone)]);
    assert_eq!(transferred, 0);
    assert_eq!(kept.len(), 1, "the old generation declared it");
    hold.expect("a held start").release();

    client.send_to(b"q2", addr).await.unwrap();
    let datagram = forwarded(&mut kept).await;
    assert_eq!(datagram.payload, b"q2");
    assert_eq!(old.handle.inject_datagram(&datagram), Injection::Delivered);
    assert_eq!(reply(&client).await, b"q2");
    assert_eq!(backend.peers().len(), 1, "one backend session");
    assert_eq!(other.received(), 0, "none on the new side's backend");
    assert_eq!(new.accepted("u"), 0);
    old.handle.stop();
    new.handle.stop();
}

/// The `DATAGRAM` frames the old side's end of the relay channel holds,
/// read until it stays quiet for a moment (BLOCKING).
fn relayed(channel: &TransferChannel) -> Vec<ForwardedDatagram> {
    let mut datagrams = Vec::new();
    loop {
        let deadline = Instant::now() + Duration::from_millis(500);
        match channel.recv_frame(MAX_FRAME_LEN, 0, deadline) {
            Ok(frame) => match decode(&frame.bytes, frame.fds) {
                Ok((Frame::Datagram(datagram), _)) => datagrams.push(datagram),
                other => panic!("a DATAGRAM frame, got {other:?}"),
            },
            Err(TransferChannelError::Timeout) => return datagrams,
            Err(e) => panic!("the relay channel failed: {e}"),
        }
    }
}

/// A kept session ends while the queue towards the kept ones is full and
/// the old side reads nothing, as its relay does while an answer of its
/// own waits for room: the new side's relay goes on reading, so the
/// session's end crosses and its client is served here, and it never
/// gives up the other kept session, whose client never reaches a backend
/// from the new side however long the old side stalls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_session_ending_on_a_full_forward_queue_opens_no_second_backend_session() {
    let backend = Echo::spawn().await;
    let other = Echo::spawn().await;
    let (mut old, _) = Generation::start(stream("u"), "b", backend.addr, 1, false).await;
    let (mut new, hold) = Generation::start(stream("u"), "other", other.addr, 2, true).await;
    let (addr, fd) = slot();
    old.attach("u", addr, fd.try_clone().unwrap()).await;
    new.attach("u", addr, fd.try_clone().unwrap()).await;

    let ending = reserved_socket().await;
    let flooding = reserved_socket().await;
    for client in [&ending, &flooding] {
        client.send_to(b"q1", addr).await.unwrap();
        assert_eq!(reply(client).await, b"q1");
    }
    let (_, _, kept) = transfer(&old, &new).await;
    assert_eq!(kept.len(), 2, "both refused, both kept");
    let ending_key = kept
        .keys()
        .find(|key| key.client == ending.local_addr().unwrap())
        .expect("the ending client's session kept")
        .clone();
    let flooding_client = flooding.local_addr().unwrap();
    hold.expect("a held start").release();

    let (old_end, new_end) = TransferChannel::pair().unwrap();
    let relay = tokio::spawn(async move {
        let mut kept = kept;
        relay_kept_datagrams(new_end, &mut kept).await.1
    });

    // More than the queue and the channel hold together, paced so the
    // slot's own queue never overflows.
    let payload = vec![0x66; 1_200];
    for _ in 0..50 {
        for _ in 0..32 {
            flooding.send_to(&payload, addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let deadline = Instant::now() + EVENT_WAIT;
    while new
        .handle
        .counters()
        .streams
        .get("u")
        .and_then(|s| {
            s.dropped
                .get(&DatagramDropReason::ForwardQueueFull)
                .copied()
        })
        .unwrap_or(0)
        == 0
    {
        assert!(Instant::now() < deadline, "the forward queue full in time");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let ended = Frame::SessionEnded(ForwardedDatagram {
        key: ending_key,
        payload: b"q2".to_vec(),
    });
    old_end
        .send_frame(
            &ended.encode().unwrap(),
            &[],
            Instant::now() + Duration::from_secs(1),
        )
        .expect("the new side reads while its own send waits");
    assert_eq!(
        reply(&ending).await,
        b"q2",
        "the datagram handed back is served here"
    );

    // Longer than any send wait a relay ever had before giving up.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(
        !relay.is_finished(),
        "the relay waits for room, never gives up"
    );
    flooding.send_to(b"stalled", addr).await.unwrap();

    let held = tokio::task::block_in_place(|| relayed(&old_end));
    assert!(!held.is_empty());
    assert!(held.iter().all(|d| d.key.client == flooding_client));
    flooding.send_to(b"after", addr).await.unwrap();
    let after = tokio::task::block_in_place(|| relayed(&old_end));
    assert_eq!(
        after
            .iter()
            .map(|d| d.payload.as_slice())
            .collect::<Vec<_>>(),
        vec![&b"after"[..]],
        "the flooding client still goes to the old side"
    );

    let served_here: Vec<Vec<u8>> = other
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|(_, payload)| payload.clone())
        .collect();
    assert_eq!(
        served_here,
        vec![b"q2".to_vec()],
        "only the ended session reached a backend from the new side"
    );
    assert_eq!(new.accepted("u"), 1, "one session opened on the new side");

    drop(old_end);
    assert_eq!(relay.await.unwrap(), RelayEnd::Closed);
    old.handle.stop();
    new.handle.stop();
}
