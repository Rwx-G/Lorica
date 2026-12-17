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

//! Live transfer of UDP sessions (Story 12.16), two generations in one
//! test process (Linux): an old stream runtime that serves a session, a
//! new one that adopts it, each with its own engine, table and caps
//! regions, both holding the same slot socket as two workers of two
//! generations do. The test plays the transfer channel: each frame goes
//! through the codec, each descriptor as a duplicate, as `SCM_RIGHTS`
//! hands another process its own descriptor on the same socket. Clients
//! and backends are real loopback sockets on reserved ports.

#![cfg(target_os = "linux")]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use lorica_config::models::{
    DatagramDropReason, Stream, StreamBackend, StreamEndReason, StreamProtocol,
};
use lorica_stream::transfer::{
    decode, ForwardedDatagram, Frame, UdpSessionState, FORWARD_QUEUE_DATAGRAMS,
};
use lorica_stream::{
    Adoption, ControlTransport, Engines, InProcessPeer, Injection, KeptSessions, NodeCapsRegions,
    ParkedBatch, ResolverCache, StreamCounters, StreamRuntime, StreamRuntimeHandle, StreamTable,
    StreamTableSource, TransferRefusal, UdpEngine, UdpEngineParts,
};
use lorica_worker::fd_passing::StreamProto;
use lorica_worker::stream_ctl::{StreamCtlMsg, StreamSocket};
use lorica_worker::stream_sockets::{bind_udp_group, receive_buffer_size};
use tokio::net::UdpSocket;
use tokio::time::Instant;

// Every socket a test reads from binds a port of the shared reservation
// scheme, which no autobind reaches: see `udp_engine.rs`.
#[path = "../../lorica/tests/common/mod.rs"]
mod ports;

mod common;

use common::{Breaker, Dns, Gate, Observed, Selector, Source, EVENT_WAIT};
use ports::reserve_port;

/// How long the old generation waits for its sessions to park.
const PARK_WAIT: Duration = Duration::from_secs(10);
/// How long a test waits for something that must not happen.
const QUIET: Duration = Duration::from_millis(300);

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// Every stream's idle timeout: long enough for a transfer on a loaded
/// host, short enough for a session to end within the test.
const IDLE_S: u32 = 3;

// ---- fixtures --------------------------------------------------------------

/// A UDP stream on loopback with local backends allowed, retiring each
/// session after `requests` requests when set. A session owes more
/// answers than the echo sends, so it stays open until it idles out.
fn stream(id: &str, requests: Option<u32>) -> Stream {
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
    s.idle_timeout_s = IDLE_S;
    let udp = s.udp.as_mut().expect("UDP settings");
    udp.requests_per_session = requests;
    udp.responses_per_request = 4;
    s
}

/// `streams`, each linked to backend `backend_id` at `backend`.
fn table(streams: Vec<Stream>, backend_id: &str, backend: SocketAddr) -> StreamTable {
    let links: Vec<StreamBackend> = streams
        .iter()
        .map(|s| StreamBackend {
            stream_id: s.id.clone(),
            backend_id: backend_id.into(),
            backup: false,
            rule: None,
            max_active: None,
        })
        .collect();
    StreamTable::with_backends(streams, &links, vec![common::backend(backend_id, backend)])
}

/// A UDP socket on loopback, on a reserved port.
async fn reserved_socket() -> UdpSocket {
    UdpSocket::bind(SocketAddr::new(LOOPBACK, reserve_port()))
        .await
        .unwrap()
}

type Seen = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

/// A UDP backend echoing every datagram and recording each with the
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

    fn received(&self) -> Vec<Vec<u8>> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|(_, d)| d.clone())
            .collect()
    }

    fn peers(&self) -> HashSet<SocketAddr> {
        self.seen.lock().unwrap().iter().map(|(p, _)| *p).collect()
    }
}

/// The next datagram `client` receives, within [`EVENT_WAIT`].
async fn reply(client: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0u8; 70_000];
    let (n, _) = tokio::time::timeout(EVENT_WAIT, client.recv_from(&mut buf))
        .await
        .expect("a reply in time")
        .unwrap();
    buf.truncate(n);
    buf
}

/// Nothing reaches `client` for [`QUIET`].
async fn assert_silent(client: &UdpSocket) {
    let mut buf = [0u8; 2048];
    assert!(
        tokio::time::timeout(QUIET, client.recv_from(&mut buf))
            .await
            .is_err(),
        "nothing expected"
    );
}

/// Wait until `ready` holds, within [`EVENT_WAIT`].
async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + EVENT_WAIT;
    while !ready() {
        assert!(Instant::now() < deadline, "{what} in time");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// One slot socket, as the supervisor binds it for worker slot 0, and
/// the duplicate the next generation's worker holds.
struct Slot {
    addr: SocketAddr,
    fd: OwnedFd,
}

impl Slot {
    fn bind() -> Slot {
        let fd = bind_udp_group(SocketAddr::new(LOOPBACK, reserve_port()), 1)
            .unwrap()
            .remove(0);
        let addr = socket2::SockRef::from(&fd)
            .local_addr()
            .unwrap()
            .as_socket()
            .unwrap();
        Slot { addr, fd }
    }

    fn duplicate(&self) -> OwnedFd {
        self.fd.try_clone().unwrap()
    }
}

// ---- one generation --------------------------------------------------------

/// One generation's stream runtime, its control channel, its caps
/// regions and what its engine reports.
struct Generation {
    handle: StreamRuntimeHandle,
    peer: InProcessPeer,
    node: NodeCapsRegions,
    selector: Arc<Selector>,
    observed: Observed,
    seq: u64,
}

impl Generation {
    /// A runtime serving `streams`, linked to `backend_id` at `backend`,
    /// with a caps region for each stream.
    async fn start(streams: Vec<Stream>, backend_id: &str, backend: SocketAddr) -> Generation {
        let source = Arc::new(Source::default());
        *source.0.lock().unwrap() = table(streams.clone(), backend_id, backend);
        let counters = Arc::new(StreamCounters::new());
        let (observer, observed) = common::observer();
        let selector = Arc::new(Selector::first());
        let engine = UdpEngine::new(UdpEngineParts {
            selector: Arc::clone(&selector) as _,
            breaker: Arc::new(Breaker::default()),
            resolver: ResolverCache::new(Arc::new(Dns::default()), Arc::clone(&counters)),
            counters: Arc::clone(&counters),
            observer,
            reserved_ports: None,
            source_gate: Arc::new(Gate::default()),
        });
        let (peer, transport) = ControlTransport::in_process_pair(8);
        let handle = StreamRuntime::spawn(
            transport,
            Engines {
                udp: Some(Arc::new(engine)),
                counters,
                ..Engines::default()
            },
            source as Arc<dyn StreamTableSource>,
        )
        .unwrap();
        let mut generation = Generation {
            handle,
            peer,
            node: NodeCapsRegions::new(1),
            selector,
            observed,
            seq: 0,
        };
        for stream in &streams {
            generation.caps(stream).await;
        }
        generation
    }

    async fn send(&mut self, msg: StreamCtlMsg) -> StreamCtlMsg {
        self.peer.to_runtime.send(msg).await.unwrap();
        tokio::time::timeout(EVENT_WAIT, self.peer.from_runtime.recv())
            .await
            .expect("the runtime answers")
            .expect("the runtime is alive")
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    async fn caps(&mut self, stream: &Stream) {
        let seq = self.next_seq();
        let max_sessions = u64::from(stream.udp.as_ref().unwrap().max_sessions);
        self.node.ensure(&stream.id, max_sessions, 0).unwrap();
        let caps = self
            .node
            .caps_message(&stream.id, seq, 0)
            .unwrap()
            .expect("a region");
        assert!(matches!(
            self.send(caps).await,
            StreamCtlMsg::Ack { count: 1, .. }
        ));
    }

    /// Attach `fd`, a slot socket on `addr`, for `stream_id` on binding
    /// generation 1.
    async fn attach(&mut self, stream_id: &str, addr: SocketAddr, fd: OwnedFd) {
        let seq = self.next_seq();
        let attached = self
            .send(StreamCtlMsg::Attach {
                seq,
                stream_id: stream_id.into(),
                bind_gen: 1,
                sockets: vec![StreamSocket {
                    proto: StreamProto::Udp,
                    addr,
                    fd,
                }],
            })
            .await;
        assert!(matches!(attached, StreamCtlMsg::Ack { count: 1, .. }));
    }

    /// Sessions counted in `stream_id`'s region.
    fn admitted(&self, stream_id: &str) -> u64 {
        self.node.sessions(stream_id)
    }

    fn dropped(&self, stream_id: &str, reason: DatagramDropReason) -> u64 {
        self.handle
            .counters()
            .streams
            .get(stream_id)
            .and_then(|s| s.dropped.get(&reason).copied())
            .unwrap_or(0)
    }

    fn accepted(&self, stream_id: &str) -> u64 {
        self.handle
            .counters()
            .streams
            .get(stream_id)
            .map_or(0, |s| s.accepted)
    }
}

// ---- the channel -----------------------------------------------------------

/// A frame as the other side reads it: encoded, then decoded.
fn carried(frame: &Frame) -> Frame {
    decode(&frame.encode().unwrap(), Vec::new()).unwrap().0
}

/// A transfer between `old` and `new` up to `READY`.
struct Transfer {
    batch: ParkedBatch,
    adoption: Adoption,
    /// Each session as the new side read it.
    states: Vec<UdpSessionState>,
    /// Each session's adoption.
    adopted: Vec<Result<(), TransferRefusal>>,
}

impl Transfer {
    /// The park, every item through `edit` then offered, `END`.
    async fn start_with(
        old: &Generation,
        new: &Generation,
        mut edit: impl FnMut(&mut UdpSessionState),
    ) -> Transfer {
        let batch = old.handle.park_for_transfer(true, PARK_WAIT).await;
        let mut adoption = new.handle.adoption();
        let mut states = Vec::new();
        let mut adopted = Vec::new();
        for item in batch.items() {
            assert_eq!(item.protocol, StreamProtocol::Udp);
            let fds: Vec<OwnedFd> = item
                .fds
                .iter()
                .map(|fd| fd.try_clone_to_owned().unwrap())
                .collect();
            let (frame, fds) = decode(item.frame, fds).expect("an item frame");
            let Frame::UdpSession(mut state) = frame else {
                panic!("a UDP session frame, got {frame:?}");
            };
            edit(&mut state);
            states.push(UdpSessionState::clone(&state));
            adopted.push(adoption.offer_udp(state, fds));
        }
        assert_eq!(
            carried(&batch.end_frame()),
            Frame::End {
                tcp: 0,
                udp: states.len() as u32
            }
        );
        Transfer {
            batch,
            adoption,
            states,
            adopted,
        }
    }

    async fn start(old: &Generation, new: &Generation) -> Transfer {
        Transfer::start_with(old, new, |_| {}).await
    }

    /// `READY`, the refused items resumed, `COMMIT`, `COMMITTED`, then the
    /// old side's release. Returns how many transferred and the sessions
    /// the old generation kept.
    async fn commit(self) -> (usize, KeptSessions) {
        let Transfer {
            mut batch,
            adoption,
            ..
        } = self;
        let Frame::Ready { items, refused } = carried(&adoption.ready_frame()) else {
            panic!("a READY frame");
        };
        assert_eq!(items as usize, batch.len());
        batch.resume(&refused);
        let kept = adoption.commit();
        assert_eq!(carried(&Frame::Committed), Frame::Committed);
        (batch.commit().await, kept)
    }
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

// ---- the rows --------------------------------------------------------------

/// A live session crosses: its upstream socket with it, so the backend
/// sees one source port for the client across the handover; the old
/// generation writes one `Transferred` row, the new one the cumulative
/// end. Neither generation reads the slot socket while the transfer
/// runs, and the new one only from its release.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_committed_session_keeps_its_backend_source_port() {
    let backend = Echo::spawn().await;
    let streams = vec![stream("u", Some(2))];
    let mut old = Generation::start(streams.clone(), "b", backend.addr).await;
    let mut new = Generation::start(streams, "b", backend.addr).await;
    let slot = Slot::bind();
    old.attach("u", slot.addr, slot.duplicate()).await;
    let hold = new.handle.hold_slot_reads();
    new.attach("u", slot.addr, slot.duplicate()).await;

    let client = reserved_socket().await;
    client.send_to(b"q1", slot.addr).await.unwrap();
    assert_eq!(reply(&client).await, b"q1");

    let transfer = Transfer::start(&old, &new).await;
    assert_eq!(transfer.adopted, vec![Ok(())]);
    let state = &transfer.states[0];
    assert_eq!(state.hops, 0);
    assert_eq!(state.record.backend_id.as_deref(), Some("b"));
    assert_eq!(state.record.datagrams_upload, Some(1));
    assert_eq!(state.record.datagrams_download, Some(1));
    assert_eq!((state.taken, state.received), (1, 1));
    assert_eq!(state.slot, slot.addr);
    assert!(state.in_hand.is_empty(), "an open session holds nothing");
    assert_eq!((old.admitted("u"), new.admitted("u")), (1, 1));

    // Sent while both hold their reads: it waits in the slot's queue.
    client.send_to(b"q2", slot.addr).await.unwrap();
    assert_silent(&client).await;
    let (transferred, kept) = transfer.commit().await;
    assert_eq!(transferred, 1);
    assert!(kept.is_empty());
    let handed = common::next(&mut old.observed.transferred, "the transferred row").await;
    assert_eq!(handed.datagrams_upload, Some(1));
    until("the old permit released", || old.admitted("u") == 0).await;
    assert_eq!(
        old.handle.tracker().upgrade_drain_counts()["u"].transferred,
        1
    );
    hold.release();

    assert_eq!(reply(&client).await, b"q2");
    assert_eq!(backend.received(), vec![b"q1".to_vec(), b"q2".to_vec()]);
    assert_eq!(
        backend.peers().len(),
        1,
        "one source port across the handover"
    );
    let ended = common::next(&mut new.observed.records, "the end row").await;
    assert_eq!(ended.end_reason, StreamEndReason::IdleTimeout);
    assert_eq!(ended.accepted_at, handed.accepted_at);
    assert_eq!(
        (ended.datagrams_upload, ended.datagrams_download),
        (Some(2), Some(2))
    );
    assert_eq!(*new.selector.adopted.lock().unwrap(), vec!["b".to_string()]);
    assert!(new.selector.connected.lock().unwrap().is_empty());
    assert_eq!(new.accepted("u"), 0, "no session opened in the new one");
    assert!(old.observed.records.try_recv().is_err());
    until("the new region empty", || new.admitted("u") == 0).await;
    old.handle.stop();
    new.handle.stop();
}

/// Datagrams in hand cross in the frame and reach the backend before
/// anything the new generation reads from the slot socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagrams_in_hand_are_forwarded_first() {
    let backend = Echo::spawn().await;
    let streams = vec![stream("u", None)];
    let mut old = Generation::start(streams.clone(), "b", backend.addr).await;
    let mut new = Generation::start(streams, "b", backend.addr).await;
    let slot = Slot::bind();
    old.attach("u", slot.addr, slot.duplicate()).await;
    let hold = new.handle.hold_slot_reads();
    new.attach("u", slot.addr, slot.duplicate()).await;

    let client = reserved_socket().await;
    client.send_to(b"q1", slot.addr).await.unwrap();
    assert_eq!(reply(&client).await, b"q1");

    let transfer = Transfer::start_with(&old, &new, |state| {
        state.in_hand = vec![b"h1".to_vec(), b"h2".to_vec()];
        state.taken += 2;
    })
    .await;
    assert_eq!(transfer.adopted, vec![Ok(())]);
    client.send_to(b"q2", slot.addr).await.unwrap();
    let (transferred, _kept) = transfer.commit().await;
    assert_eq!(transferred, 1);
    hold.release();

    let mut replies = Vec::new();
    for _ in 0..3 {
        replies.push(reply(&client).await);
    }
    assert_eq!(
        replies,
        vec![b"h1".to_vec(), b"h2".to_vec(), b"q2".to_vec()]
    );
    assert_eq!(
        backend.received(),
        vec![
            b"q1".to_vec(),
            b"h1".to_vec(),
            b"h2".to_vec(),
            b"q2".to_vec()
        ]
    );
    assert_eq!(backend.peers().len(), 1);
    old.handle.stop();
    new.handle.stop();
}

/// A session `READY` refuses stays with the old generation: the new one
/// queues its client's datagrams, the old one takes them as if read from
/// the slot, and no second backend session opens. Once the old session
/// ended, the old side says so and the client's next datagram opens a
/// session on the new side.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_session_is_served_through_the_forwarding_path() {
    let backend = Echo::spawn().await;
    let other = Echo::spawn().await;
    let mut old = Generation::start(vec![stream("u", Some(2))], "b", backend.addr).await;
    // The new generation no longer links `b`: the session is refused.
    let mut new = Generation::start(vec![stream("u", Some(2))], "other", other.addr).await;
    let slot = Slot::bind();
    old.attach("u", slot.addr, slot.duplicate()).await;
    let hold = new.handle.hold_slot_reads();
    new.attach("u", slot.addr, slot.duplicate()).await;

    let client = reserved_socket().await;
    client.send_to(b"q1", slot.addr).await.unwrap();
    assert_eq!(reply(&client).await, b"q1");

    let transfer = Transfer::start(&old, &new).await;
    assert_eq!(transfer.adopted, vec![Err(TransferRefusal::BackendGone)]);
    let (transferred, mut kept) = transfer.commit().await;
    assert_eq!(transferred, 0);
    assert_eq!(kept.len(), 1);
    let key = kept.keys().next().unwrap().clone();
    assert_eq!(key.client, client.local_addr().unwrap());
    hold.release();

    client.send_to(b"q2", slot.addr).await.unwrap();
    let datagram = forwarded(&mut kept).await;
    assert_eq!(
        (datagram.key.clone(), datagram.payload.as_slice()),
        (key.clone(), &b"q2"[..])
    );
    assert_eq!(old.handle.inject_datagram(&datagram), Injection::Delivered);
    assert_eq!(reply(&client).await, b"q2");
    assert_eq!(backend.peers().len(), 1);
    // Its last request taken, the session takes no more: the old side
    // says so.
    client.send_to(b"q3", slot.addr).await.unwrap();
    let late = forwarded(&mut kept).await;
    assert_eq!(old.handle.inject_datagram(&late), Injection::SessionGone);
    assert_eq!(
        carried(&Frame::SessionEnded(key.clone())),
        Frame::SessionEnded(key.clone())
    );
    assert!(kept.ended(&key));
    assert!(kept.is_empty());
    assert!(
        other.received().is_empty(),
        "no second backend session meanwhile"
    );
    assert_eq!(new.accepted("u"), 0);

    client.send_to(b"q4", slot.addr).await.unwrap();
    assert_eq!(reply(&client).await, b"q4");
    assert_eq!(other.received(), vec![b"q4".to_vec()]);
    assert_eq!(new.accepted("u"), 1);
    assert_eq!(
        backend.received(),
        vec![b"q1".to_vec(), b"q2".to_vec()],
        "the kept session's backend saw only its own"
    );
    let ended = common::next(&mut old.observed.records, "the old session's end").await;
    assert_eq!(ended.end_reason, StreamEndReason::IdleTimeout);
    assert_eq!(ended.datagrams_upload, Some(2));
    old.handle.stop();
    new.handle.stop();
}

/// The queue towards a kept session is bounded: past it, a datagram is
/// dropped and counted `forward_queue_full`, never served here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_forward_queue_drops_and_counts() {
    let backend = Echo::spawn().await;
    let other = Echo::spawn().await;
    let mut old = Generation::start(vec![stream("u", None)], "b", backend.addr).await;
    let mut new = Generation::start(vec![stream("u", None)], "other", other.addr).await;
    let slot = Slot::bind();
    old.attach("u", slot.addr, slot.duplicate()).await;
    let hold = new.handle.hold_slot_reads();
    new.attach("u", slot.addr, slot.duplicate()).await;

    let client = reserved_socket().await;
    client.send_to(b"q1", slot.addr).await.unwrap();
    assert_eq!(reply(&client).await, b"q1");
    let transfer = Transfer::start(&old, &new).await;
    let (_, mut kept) = transfer.commit().await;
    hold.release();

    let extra = 64;
    let sent = FORWARD_QUEUE_DATAGRAMS + extra;
    for chunk in 0..sent.div_ceil(32) {
        for i in chunk * 32..((chunk + 1) * 32).min(sent) {
            client
                .send_to(format!("d{i}").as_bytes(), slot.addr)
                .await
                .unwrap();
        }
        // Paced, so the slot's own queue never overflows.
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    until("every datagram read", || {
        new.dropped("u", DatagramDropReason::ForwardQueueFull)
            + new.dropped("u", DatagramDropReason::SlotOverflow)
            == extra as u64
    })
    .await;
    assert!(new.dropped("u", DatagramDropReason::ForwardQueueFull) > 0);
    let mut queued = 0;
    while tokio::time::timeout(QUIET, kept.recv()).await.is_ok() {
        queued += 1;
        if queued == FORWARD_QUEUE_DATAGRAMS {
            break;
        }
    }
    assert_eq!(queued, FORWARD_QUEUE_DATAGRAMS);
    assert!(other.received().is_empty(), "nothing served here");
    assert_eq!(new.accepted("u"), 0);
    old.handle.stop();
    new.handle.stop();
}

/// Held slot reads: nothing is read until the hold is released, then
/// what waited in the queue is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_slot_reads_wait_for_their_release() {
    let backend = Echo::spawn().await;
    let mut generation = Generation::start(vec![stream("u", None)], "b", backend.addr).await;
    let slot = Slot::bind();
    let hold = generation.handle.hold_slot_reads();
    generation.attach("u", slot.addr, slot.duplicate()).await;

    let client = reserved_socket().await;
    client.send_to(b"q1", slot.addr).await.unwrap();
    assert_silent(&client).await;
    assert!(backend.received().is_empty());
    hold.release();
    assert_eq!(reply(&client).await, b"q1");

    // A stream that does not transfer is never held.
    let mut opted_out = stream("o", None);
    opted_out.transfer_on_upgrade = false;
    let mut other = Generation::start(vec![opted_out], "b", backend.addr).await;
    let slot = Slot::bind();
    let _hold = other.handle.hold_slot_reads();
    other.attach("o", slot.addr, slot.duplicate()).await;
    client.send_to(b"q2", slot.addr).await.unwrap();
    assert_eq!(reply(&client).await, b"q2");
    generation.handle.stop();
    other.handle.stop();
}

/// What the kernel drops on a slot socket flooded while its reads are
/// held is counted `slot_overflow` by the generation that reads it next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slot_flooded_while_held_counts_its_overflow() {
    let backend = Echo::spawn().await;
    let mut generation = Generation::start(vec![stream("u", None)], "b", backend.addr).await;
    let slot = Slot::bind();
    let buffer = receive_buffer_size(&slot.fd).unwrap();
    let hold = generation.handle.hold_slot_reads();
    generation.attach("u", slot.addr, slot.duplicate()).await;

    let client = reserved_socket().await;
    let payload = vec![0x5A; 1_200];
    // More bytes than the whole receive buffer, which also counts each
    // datagram's overhead.
    let flood = buffer / payload.len() + 100;
    for _ in 0..flood {
        client.send_to(&payload, slot.addr).await.unwrap();
    }
    assert_eq!(generation.dropped("u", DatagramDropReason::SlotOverflow), 0);
    hold.release();
    // The datagrams queued before the drops carry the count from before
    // them; the next one queued after carries the drops.
    let deadline = Instant::now() + EVENT_WAIT;
    while generation.dropped("u", DatagramDropReason::SlotOverflow) == 0 {
        assert!(Instant::now() < deadline, "the overflow counted in time");
        client.send_to(b"tick", slot.addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let overflow = generation.dropped("u", DatagramDropReason::SlotOverflow);
    assert!(overflow <= flood as u64, "{overflow} of {flood}");
    generation.handle.stop();
}
