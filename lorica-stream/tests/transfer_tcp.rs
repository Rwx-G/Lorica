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

//! Live transfer of TCP connections (Story 12.16), two generations in
//! one test process (Linux): an old stream runtime that accepts, a new
//! one that adopts, each with its own engine, table and caps regions.
//! The test plays the transfer channel: it sends each parked item's
//! frame through the codec and its two descriptors as duplicates, as
//! `SCM_RIGHTS` hands another process its own descriptors on the same
//! sockets. Clients and backends are real sockets; what crosses is
//! checked byte for byte and by checksum at both ends.

#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use lorica_config::listen_ports::ReservedPorts;
use lorica_config::models::{
    Stream, StreamBackend, StreamEndReason, StreamMatchRule, StreamMatcher, StreamProtocol,
    StreamRefusal, StreamTlsMode, StreamTlsTerminate, StreamUpstreamTls,
};
use lorica_stream::caps::admitted_cap;
use lorica_stream::tcp::FORWARD_BUFFER_SIZE;
use lorica_stream::transfer::frame::MAX_HELD_BYTES;
use lorica_stream::transfer::{
    decode, DirectionPhase, Frame, TcpConnectionState, MAX_TRANSFER_ITEMS,
};
use lorica_stream::{
    Adoption, ControlTransport, Engines, InProcessPeer, NodeCapsRegions, ParkedBatch,
    ResolverCache, StreamCounters, StreamRuntime, StreamRuntimeHandle, StreamTable,
    StreamTableSource, TcpEngine, TcpEngineParts, TlsParts, TransferRefusal,
};
use lorica_tls::cert_resolver::{CertData, CertResolver, ResolvesServerCertByLocalIp};
use lorica_tls::http_client::config_builder;
use lorica_tls::{RootCertStore, ServerName, TlsConnector};
use lorica_worker::fd_passing::StreamProto;
use lorica_worker::stream_ctl::{
    QuiesceReason, StreamCtlMsg, StreamSocket, STREAM_CTL_ACK_TIMEOUT,
};
use lorica_worker::stream_sockets::bind_tcp_stream_listener;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;

mod common;

use common::{Breaker, Dns, Gate, Observed, Selector, Source, EVENT_WAIT};

/// How long the old generation waits for its connections to park: they
/// park at once, so this only bounds a loaded host.
const PARK_WAIT: Duration = Duration::from_secs(10);

/// Each generation numbers its bindings itself, and a hot upgrade's new
/// supervisor never reuses the old one's numbers: no two generations of
/// a test share one, so an item found by the old generation's number on
/// the new side finds nothing.
fn next_bind_gen() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

// ---- fixtures --------------------------------------------------------------

/// A plain TCP stream on loopback with local backends allowed.
fn stream(id: &str) -> Stream {
    let mut s = Stream::new(
        id.into(),
        id.into(),
        StreamProtocol::Tcp,
        "127.0.0.1".parse().unwrap(),
        1,
        1,
        Utc::now(),
    );
    s.allow_local_backend = true;
    s
}

/// `streams`, each linked to backend `b` at `backend`.
fn table(streams: Vec<Stream>, backend: SocketAddr) -> StreamTable {
    let links: Vec<StreamBackend> = streams
        .iter()
        .map(|s| StreamBackend {
            stream_id: s.id.clone(),
            backend_id: "b".into(),
            backup: false,
            rule: None,
            max_active: None,
        })
        .collect();
    StreamTable::with_backends(streams, &links, vec![common::backend("b", backend)])
}

/// `stream`, its one link to backend `b` at `backend` serving its rule
/// `rule`: a stream that reads its client's first bytes routes by rule.
fn rule_table(stream: Stream, rule: &str, backend: SocketAddr) -> StreamTable {
    let link = StreamBackend {
        stream_id: stream.id.clone(),
        backend_id: "b".into(),
        backup: false,
        rule: Some(rule.into()),
        max_active: None,
    };
    StreamTable::with_backends(vec![stream], &[link], vec![common::backend("b", backend)])
}

/// FNV-1a, the checksum both ends compare.
fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// `len` bytes no two offsets of which repeat a short cycle.
fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(6_364_136_223_846_793_005) | 1;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as u8
        })
        .collect()
}

/// A backend that echoes every connection.
async fn echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut read, mut write) = socket.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    addr
}

/// Write `payload` and read its echo back, compared byte for byte.
async fn echo_round(client: &mut TcpStream, payload: &[u8]) {
    client.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(EVENT_WAIT, client.read_exact(&mut got))
        .await
        .expect("the echo in time")
        .unwrap();
    assert_eq!(checksum(&got), checksum(payload));
    assert_eq!(got, payload);
}

/// Wait until `ready` holds, within [`EVENT_WAIT`].
async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + EVENT_WAIT;
    while !ready() {
        assert!(Instant::now() < deadline, "{what} in time");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Whether `client` was closed: EOF or a reset, within [`EVENT_WAIT`].
async fn closed<S: AsyncRead + Unpin>(client: &mut S) -> bool {
    let mut buf = [0u8; 64];
    loop {
        match tokio::time::timeout(EVENT_WAIT, client.read(&mut buf)).await {
            Err(_) => return false,
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => {}
        }
    }
}

// ---- one generation --------------------------------------------------------

/// One generation's stream runtime, its control channel, its caps
/// regions and what its engine reports.
struct Generation {
    handle: StreamRuntimeHandle,
    peer: InProcessPeer,
    node: NodeCapsRegions,
    source: Arc<Source>,
    selector: Arc<Selector>,
    observed: Observed,
    seq: u64,
    /// The number this generation gives its bindings.
    bind_gen: u64,
    /// A duplicate of each listener it attached, with its stream: what
    /// a hot upgrade hands the next generation.
    listeners: Vec<(String, SocketAddr, OwnedFd)>,
    /// The certificates its terminating streams present.
    resolver: Arc<CertResolver>,
}

impl Generation {
    /// A runtime serving `streams`, linked to backend `b` at `backend`,
    /// with a caps region for each stream.
    async fn start(streams: Vec<Stream>, backend: SocketAddr) -> Generation {
        Generation::start_on(table(streams, backend), None, Gate::default()).await
    }

    /// A runtime serving `table`, with a caps region for each stream, on
    /// a node with `reserved` ports, its source controls and HTTPS PROXY
    /// trust those of `gate`.
    async fn start_on(
        table: StreamTable,
        reserved: Option<ReservedPorts>,
        gate: Gate,
    ) -> Generation {
        let streams: Vec<Stream> = table.streams().map(|s| Stream::clone(s)).collect();
        let source = Arc::new(Source::default());
        *source.0.lock().unwrap() = table;
        let counters = Arc::new(StreamCounters::new());
        let (observer, observed) = common::observer();
        let selector = Arc::new(Selector::first());
        let resolver = Arc::new(CertResolver::new());
        let engine = TcpEngine::with_tls(
            TcpEngineParts {
                selector: Arc::clone(&selector) as _,
                breaker: Arc::new(Breaker::default()),
                resolver: ResolverCache::new(Arc::new(Dns::default()), Arc::clone(&counters)),
                counters: Arc::clone(&counters),
                observer,
                reserved_ports: reserved,
                source_gate: Arc::new(gate),
            },
            TlsParts {
                resolver: Arc::clone(&resolver) as Arc<dyn ResolvesServerCertByLocalIp>,
                public_roots: None,
            },
        );
        let (peer, transport) = ControlTransport::in_process_pair(8);
        let handle = StreamRuntime::spawn(
            transport,
            Engines {
                tcp: Some(Arc::new(engine)),
                counters,
                ..Engines::default()
            },
            Arc::clone(&source) as Arc<dyn StreamTableSource>,
        )
        .unwrap();
        let mut generation = Generation {
            handle,
            peer,
            node: NodeCapsRegions::new(1),
            source,
            selector,
            observed,
            seq: 0,
            bind_gen: next_bind_gen(),
            listeners: Vec::new(),
            resolver,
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

    /// The stream's region in this generation, as the supervisor sends
    /// it ahead of an `attach`.
    async fn caps(&mut self, stream: &Stream) {
        let seq = self.next_seq();
        self.node
            .ensure(&stream.id, admitted_cap(stream).unwrap(), 0)
            .unwrap();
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

    /// A listener for `stream_id` on this generation's binding.
    async fn listen(&mut self, stream_id: &str) -> SocketAddr {
        let fd = bind_tcp_stream_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = SockRef::from(&fd)
            .local_addr()
            .unwrap()
            .as_socket()
            .unwrap();
        self.listeners
            .push((stream_id.into(), addr, fd.try_clone().unwrap()));
        self.attach(stream_id, addr, fd).await;
        addr
    }

    async fn attach(&mut self, stream_id: &str, addr: SocketAddr, fd: OwnedFd) {
        let seq = self.next_seq();
        let attached = self
            .send(StreamCtlMsg::Attach {
                seq,
                stream_id: stream_id.into(),
                bind_gen: self.bind_gen,
                sockets: vec![StreamSocket {
                    proto: StreamProto::Tcp,
                    addr,
                    fd,
                }],
            })
            .await;
        assert!(matches!(attached, StreamCtlMsg::Ack { count: 1, .. }));
    }

    /// Attach `old`'s listeners on this generation's own bindings, as the
    /// new supervisor's first reconcile does before the transfer.
    async fn inherit(&mut self, old: &Generation) {
        for (stream_id, addr, fd) in &old.listeners {
            self.attach(stream_id, *addr, fd.try_clone().unwrap()).await;
        }
    }

    /// Remove `stream_id`'s binding here, draining its connections for
    /// `drain_ms`.
    async fn detach(&mut self, stream_id: &str, drain_ms: u64) {
        let seq = self.next_seq();
        let detached = self
            .send(StreamCtlMsg::Detach {
                seq,
                stream_id: stream_id.into(),
                bind_gen: self.bind_gen,
                drain_ms,
            })
            .await;
        assert!(matches!(detached, StreamCtlMsg::Ack { .. }));
    }

    /// Reload this generation's table from `table`.
    async fn refresh(&mut self, table: StreamTable) {
        *self.source.0.lock().unwrap() = table;
        let seq = self.next_seq();
        assert!(matches!(
            self.send(StreamCtlMsg::Refresh {
                seq,
                drain_ms: 60_000
            })
            .await,
            StreamCtlMsg::Ack { .. }
        ));
    }

    /// The upgrade quiesce, which drains what stayed here for `drain_ms`.
    async fn quiesce(&mut self, drain_ms: u64) {
        let seq = self.next_seq();
        assert!(matches!(
            self.send(StreamCtlMsg::Quiesce {
                seq,
                reason: QuiesceReason::Upgrade,
                drain_ms,
            })
            .await,
            StreamCtlMsg::Ack { .. }
        ));
    }

    /// Connections and sessions counted in `stream_id`'s region.
    fn admitted(&self, stream_id: &str) -> u64 {
        self.node.sessions(stream_id)
    }

    fn stream_bytes(&self, stream_id: &str) -> (u64, u64) {
        let counters = self.handle.counters();
        counters
            .streams
            .get(stream_id)
            .map_or((0, 0), |s| (s.bytes_upload, s.bytes_download))
    }

    async fn accepted(&self, connections: usize) {
        until("the connections tracked", || {
            self.handle.tracker().len() == connections
        })
        .await;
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
    /// Each item as the new side read it.
    states: Vec<TcpConnectionState>,
    /// Each item's adoption.
    adopted: Vec<Result<(), TransferRefusal>>,
}

impl Transfer {
    /// `HELLO`, the park, every item, `END`.
    async fn start(old: &Generation, new: &Generation) -> Transfer {
        Transfer::start_with(old, new, |_| {}).await
    }

    /// [`Transfer::start`], each item through `edit` before it is
    /// offered.
    async fn start_with(
        old: &Generation,
        new: &Generation,
        mut edit: impl FnMut(&mut TcpConnectionState),
    ) -> Transfer {
        assert!(matches!(
            carried(&Frame::Hello {
                version: lorica_stream::transfer::TRANSFER_PROTOCOL_VERSION,
                slot: 0
            }),
            Frame::Hello { slot: 0, .. }
        ));
        let batch = old.handle.park_for_transfer(true, PARK_WAIT).await;
        let mut adoption = new.handle.adoption();
        let mut states = Vec::new();
        let mut adopted = Vec::new();
        for item in batch.items() {
            let fds: Vec<OwnedFd> = item
                .fds
                .iter()
                .map(|fd| fd.try_clone_to_owned().unwrap())
                .collect();
            let (frame, fds) = decode(item.frame, fds).expect("an item frame");
            let Frame::TcpConnection(mut state) = frame else {
                panic!("a TCP connection frame, got {frame:?}");
            };
            edit(&mut state);
            states.push(TcpConnectionState::clone(&state));
            adopted.push(adoption.offer_tcp(state, fds));
        }
        assert_eq!(
            carried(&batch.end_frame()),
            Frame::End {
                tcp: states.len() as u32,
                udp: 0
            }
        );
        Transfer {
            batch,
            adoption,
            states,
            adopted,
        }
    }

    /// `READY`, the refused items resumed, `COMMIT`, `COMMITTED`, then the
    /// old side's release. Returns how many transferred.
    async fn commit(self) -> usize {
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
        assert_eq!(carried(&Frame::Commit), Frame::Commit);
        adoption.commit(Vec::new());
        assert_eq!(carried(&Frame::Committed), Frame::Committed);
        batch.commit().await
    }

    /// `ABORT`: both sides let go.
    fn abort(self) {
        assert_eq!(carried(&Frame::Abort), Frame::Abort);
        self.adoption.abort();
        self.batch.abort();
    }
}

// ---- the matrix ------------------------------------------------------------

/// The SSH row: a live connection crosses, keeps its backend socket and
/// its bytes, and has one `Transferred` record from the old generation
/// and one end record, cumulative, from the new one. Each generation's
/// counters hold only what it forwarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_committed_connection_keeps_forwarding_with_one_transferred_and_one_cumulative_end() {
    let backend = echo().await;
    let mut old = Generation::start(vec![stream("s")], backend).await;
    let mut new = Generation::start(vec![stream("s")], backend).await;
    let listen = old.listen("s").await;

    let mut client = TcpStream::connect(listen).await.unwrap();
    let before = pattern(1, 100_000);
    echo_round(&mut client, &before).await;

    new.inherit(&old).await;

    let transfer = Transfer::start(&old, &new).await;
    assert_eq!(transfer.adopted, vec![Ok(())]);
    let state = &transfer.states[0];
    assert_eq!(state.hops, 0);
    assert_eq!(state.record.stream_id, "s");
    assert_eq!(state.record.bind_gen, old.bind_gen);
    assert_eq!(state.record.backend_id.as_deref(), Some("b"));
    assert_eq!(state.record.bytes_upload, before.len() as u64);
    assert_eq!(state.record.bytes_download, before.len() as u64);
    // Held by both regions until the commit: the up-to-twice window.
    assert_eq!((old.admitted("s"), new.admitted("s")), (1, 1));
    assert_eq!(transfer.commit().await, 1);

    let handed = common::next(&mut old.observed.transferred, "the transferred record").await;
    assert_eq!(handed.bytes_upload, before.len() as u64);
    assert_eq!(handed.bytes_download, before.len() as u64);
    assert!(handed.ended_at >= handed.accepted_at);
    until("the old entry gone", || old.handle.tracker().is_empty()).await;
    assert_eq!(
        old.handle.tracker().upgrade_drain_counts()["s"].transferred,
        1
    );
    assert_eq!(old.admitted("s"), 0, "the old permit released at commit");
    assert_eq!(*old.selector.closed.lock().unwrap(), vec!["b".to_string()]);

    let after = pattern(2, 300_000);
    echo_round(&mut client, &after).await;
    assert_eq!(*new.selector.adopted.lock().unwrap(), vec!["b".to_string()]);
    assert!(new.selector.connected.lock().unwrap().is_empty());
    assert_eq!(new.selector.open_on("b"), 1);
    let counters = new.handle.counters();
    assert_eq!(
        counters.streams["s"].accepted, 0,
        "no accept in the new one"
    );
    assert_eq!(counters.streams["s"].active, 1);

    client.shutdown().await.unwrap();
    assert!(closed(&mut client).await);
    let ended = common::next(&mut new.observed.records, "the end record").await;
    assert_eq!(ended.end_reason, StreamEndReason::ClientClose);
    assert_eq!(ended.accepted_at, handed.accepted_at);
    let total = (before.len() + after.len()) as u64;
    assert_eq!((ended.bytes_upload, ended.bytes_download), (total, total));
    assert!(
        old.observed.records.try_recv().is_err(),
        "the old generation writes no end"
    );
    assert_eq!(
        old.stream_bytes("s"),
        (before.len() as u64, before.len() as u64)
    );
    assert_eq!(
        new.stream_bytes("s"),
        (after.len() as u64, after.len() as u64)
    );
    assert_eq!(new.selector.open_on("b"), 0);
    until("the new region empty", || new.admitted("s") == 0).await;
    old.handle.stop();
    new.handle.stop();
}

/// An adopted connection belongs to the new generation's own binding of
/// the listener it was accepted on, not to the number the old one gave
/// it: removing that binding drains it like a connection accepted here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_adopted_connection_drains_with_the_new_generations_binding() {
    let backend = echo().await;
    let mut old = Generation::start(vec![stream("s")], backend).await;
    let mut new = Generation::start(vec![stream("s")], backend).await;
    assert_ne!(old.bind_gen, new.bind_gen);
    let listen = old.listen("s").await;
    let mut client = TcpStream::connect(listen).await.unwrap();
    echo_round(&mut client, &pattern(1, 1_000)).await;

    new.inherit(&old).await;
    let transfer = Transfer::start(&old, &new).await;
    assert_eq!(transfer.adopted, vec![Ok(())]);
    assert_eq!(transfer.states[0].record.bind_gen, old.bind_gen);
    assert_eq!(transfer.commit().await, 1);
    echo_round(&mut client, &pattern(2, 1_000)).await;

    new.detach("s", 0).await;
    assert!(closed(&mut client).await, "drained with the binding");
    let ended = common::next(&mut new.observed.records, "the end record").await;
    assert_eq!(ended.stream_id, "s");
    until("the new tracker empty", || new.handle.tracker().is_empty()).await;
    old.handle.stop();
    new.handle.stop();
}

/// A connection whose listener the new generation does not hold stays
/// in the old one: adopted here it would belong to no binding, and no
/// removal or rebind would ever reach it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_whose_listener_is_not_attached_here_stays() {
    let backend = echo().await;
    let mut old = Generation::start(vec![stream("s")], backend).await;
    let new = Generation::start(vec![stream("s")], backend).await;
    let listen = old.listen("s").await;
    let mut client = TcpStream::connect(listen).await.unwrap();
    echo_round(&mut client, &pattern(1, 1_000)).await;

    let transfer = Transfer::start(&old, &new).await;
    assert_eq!(transfer.adopted, vec![Err(TransferRefusal::NotBound)]);
    assert_eq!(transfer.commit().await, 0);
    echo_round(&mut client, &pattern(2, 1_000)).await;
    assert!(new.handle.tracker().is_empty());
    old.handle.stop();
    new.handle.stop();
}

/// A backend that sends `download` while reading nothing until `go`,
/// then reads to EOF and reports the checksum and length of what it got.
async fn stalled_backend(
    download: Arc<Vec<u8>>,
    go: Arc<Notify>,
) -> (SocketAddr, mpsc::UnboundedReceiver<(u64, usize)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (report, received) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (mut read, mut write) = socket.into_split();
        let sender = tokio::spawn(async move {
            write.write_all(&download).await.unwrap();
            write.shutdown().await.unwrap();
        });
        go.notified().await;
        let mut got = Vec::new();
        read.read_to_end(&mut got).await.unwrap();
        let _ = report.send((checksum(&got), got.len()));
        sender.await.unwrap();
    });
    (addr, received)
}

/// The held-bytes row: both peers stop reading, so each direction stalls
/// with bytes read and not written; they cross in the frame and the new
/// generation writes them first. Every byte arrives once, in order, at
/// both ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_bytes_in_both_directions_cross_and_are_written_first() {
    // Past any loopback socket buffer pair, so both directions stall.
    const SIZE: usize = 32 * 1024 * 1024;
    let upload = Arc::new(pattern(3, SIZE));
    let download = Arc::new(pattern(4, SIZE));
    let go = Arc::new(Notify::new());
    let (backend, mut received) = stalled_backend(Arc::clone(&download), Arc::clone(&go)).await;
    let mut old = Generation::start(vec![stream("s")], backend).await;
    let mut new = Generation::start(vec![stream("s")], backend).await;
    let listen = old.listen("s").await;

    let client = TcpStream::connect(listen).await.unwrap();
    let (mut client_read, mut client_write) = client.into_split();
    let writer = {
        let upload = Arc::clone(&upload);
        tokio::spawn(async move {
            client_write.write_all(&upload).await.unwrap();
            client_write.shutdown().await.unwrap();
            client_write
        })
    };
    // Stalled: neither direction moves for a while.
    let mut last = (0, 0);
    let mut still = 0;
    until("both directions stalled", || {
        let now = old.stream_bytes("s");
        if now == last && now.0 > 0 && now.1 > 0 {
            still += 1;
        } else {
            still = 0;
        }
        last = now;
        still >= 30
    })
    .await;

    new.inherit(&old).await;

    let transfer = Transfer::start(&old, &new).await;
    assert_eq!(transfer.adopted, vec![Ok(())]);
    let forward = &transfer.states[0].forward;
    for (direction, phase) in [("upload", &forward.upload), ("download", &forward.download)] {
        match &phase.phase {
            DirectionPhase::Writing(held) => assert!(!held.is_empty(), "{direction}"),
            other => panic!("{direction} holds nothing: {other:?}"),
        }
    }
    assert_eq!(transfer.commit().await, 1);

    go.notify_one();
    let mut got = Vec::new();
    tokio::time::timeout(EVENT_WAIT, client_read.read_to_end(&mut got))
        .await
        .expect("the download in time")
        .unwrap();
    assert_eq!(got.len(), SIZE);
    assert_eq!(checksum(&got), checksum(&download));
    let (upload_sum, upload_len) = common::next(&mut received, "the upload").await;
    assert_eq!((upload_sum, upload_len), (checksum(&upload), SIZE));
    drop(writer.await.unwrap());

    let ended = common::next(&mut new.observed.records, "the end record").await;
    assert_eq!(
        (ended.bytes_upload, ended.bytes_download),
        (SIZE as u64, SIZE as u64)
    );
    old.handle.stop();
    new.handle.stop();
}

/// A backend that, once its client's FIN arrives, sends `chunks` of
/// `chunk` bytes a tenth of a second apart, then closes.
async fn talks_after_fin(chunks: usize, chunk: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut sink = Vec::new();
        socket.read_to_end(&mut sink).await.unwrap();
        for n in 0..chunks {
            socket.write_all(&pattern(n as u64, chunk)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        socket.shutdown().await.unwrap();
    });
    addr
}

/// The half-closed row: the client's FIN was passed on and the backend
/// still sends; the closed direction crosses closed, the connection
/// ends normally in the new generation, its natural end the client's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_connection_crosses_and_ends_normally() {
    const CHUNKS: usize = 10;
    const CHUNK: usize = 1_000;
    let backend = talks_after_fin(CHUNKS, CHUNK).await;
    let mut old = Generation::start(vec![stream("s")], backend).await;
    let mut new = Generation::start(vec![stream("s")], backend).await;
    let listen = old.listen("s").await;

    let mut client = TcpStream::connect(listen).await.unwrap();
    client.write_all(b"bye").await.unwrap();
    client.shutdown().await.unwrap();
    let mut first = vec![0u8; CHUNK];
    client.read_exact(&mut first).await.unwrap();

    new.inherit(&old).await;

    let transfer = Transfer::start(&old, &new).await;
    assert_eq!(
        transfer.states[0].forward.upload.phase,
        DirectionPhase::Closed
    );
    assert_eq!(transfer.commit().await, 1);

    let mut rest = Vec::new();
    tokio::time::timeout(EVENT_WAIT, client.read_to_end(&mut rest))
        .await
        .expect("the rest in time")
        .unwrap();
    let expected: Vec<u8> = (1..CHUNKS).flat_map(|n| pattern(n as u64, CHUNK)).collect();
    assert_eq!(checksum(&rest), checksum(&expected));
    let ended = common::next(&mut new.observed.records, "the end record").await;
    assert_eq!(ended.end_reason, StreamEndReason::ClientClose);
    assert_eq!(
        (ended.bytes_upload, ended.bytes_download),
        (3, (CHUNKS * CHUNK) as u64)
    );
    old.handle.stop();
    new.handle.stop();
}

/// The pending-read row: a connection still in its ClientHello read is
/// not in a forwarding loop, is not asked, and drains with the upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_in_its_clienthello_read_is_not_asked_and_drains() {
    let backend = echo().await;
    let mut passthrough = stream("p");
    passthrough.tls_mode = StreamTlsMode::Passthrough;
    passthrough.match_rules = vec![StreamMatchRule {
        name: "db".into(),
        matcher: StreamMatcher::Tls {
            server_names: vec!["db.example.com".into()],
            alpn: Vec::new(),
        },
    }];
    let mut old = Generation::start(vec![passthrough.clone()], backend).await;
    let mut new = Generation::start(vec![passthrough], backend).await;
    let listen = old.listen("p").await;

    let mut client = TcpStream::connect(listen).await.unwrap();
    old.accepted(1).await;
    new.inherit(&old).await;
    let transfer = Transfer::start(&old, &new).await;
    assert!(transfer.states.is_empty());
    assert_eq!(transfer.commit().await, 0);

    old.quiesce(0).await;
    assert!(closed(&mut client).await);
    until("the drain counted", || {
        old.handle
            .tracker()
            .upgrade_drain_counts()
            .get("p")
            .is_some_and(|c| c.closed == 1)
    })
    .await;
    assert!(new.handle.tracker().is_empty());
    old.handle.stop();
    new.handle.stop();
}

/// The TLS, switch-off and opt-out rows: with the node switch off
/// nothing is asked; with it on, a stream opted out and a stream the
/// current configuration terminates or originates TLS on are not asked,
/// and drain; the eligible one parks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_connections_of_streams_that_transfer_are_asked() {
    let backend = echo().await;
    let mut opted_out = stream("opted");
    opted_out.transfer_on_upgrade = false;
    let streams = vec![stream("plain"), opted_out.clone(), stream("tls")];
    let mut old = Generation::start(streams.clone(), backend).await;
    let mut new = Generation::start(streams, backend).await;
    let mut clients = Vec::new();
    for id in ["plain", "opted", "tls"] {
        let listen = old.listen(id).await;
        let mut client = TcpStream::connect(listen).await.unwrap();
        echo_round(&mut client, id.as_bytes()).await;
        clients.push(client);
    }
    // Upstream TLS from now on: what the upgrade reads is the current
    // configuration.
    let mut tls = stream("tls");
    tls.upstream_tls = Some(StreamUpstreamTls::default());
    old.refresh(table(vec![stream("plain"), opted_out, tls], backend))
        .await;

    assert!(old
        .handle
        .park_for_transfer(false, PARK_WAIT)
        .await
        .is_empty());
    new.inherit(&old).await;
    let transfer = Transfer::start(&old, &new).await;
    let parked: Vec<&str> = transfer
        .states
        .iter()
        .map(|s| s.record.stream_id.as_str())
        .collect();
    assert_eq!(parked, vec!["plain"]);
    transfer.abort();
    for (client, id) in clients.iter_mut().zip(["plain", "opted", "tls"]) {
        echo_round(client, id.as_bytes()).await;
    }

    old.quiesce(0).await;
    for client in &mut clients {
        assert!(closed(client).await);
    }
    until("every drain counted", || {
        let counts = old.handle.tracker().upgrade_drain_counts();
        ["plain", "opted", "tls"]
            .iter()
            .all(|id| counts.get(*id).is_some_and(|c| c.closed == 1))
    })
    .await;
    old.handle.stop();
    new.handle.stop();
}

/// The item-refused row, and caps never exceeded: the new generation's
/// table caps the stream at two, so of three connections one is refused
/// in `READY`, resumes in the old generation and drains there; the two
/// others transfer. No region ever counts past its stream's cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_item_the_new_region_cannot_admit_stays_and_drains_the_others_transfer() {
    let backend = echo().await;
    let mut old_stream = stream("s");
    old_stream.max_connections = 3;
    let mut new_stream = stream("s");
    new_stream.max_connections = 2;
    let mut old = Generation::start(vec![old_stream], backend).await;
    let mut new = Generation::start(vec![new_stream], backend).await;
    let listen = old.listen("s").await;
    let mut clients = Vec::new();
    for n in 0..3u64 {
        let mut client = TcpStream::connect(listen).await.unwrap();
        echo_round(&mut client, &pattern(n, 10_000)).await;
        clients.push(client);
    }

    new.inherit(&old).await;

    let transfer = Transfer::start(&old, &new).await;
    assert_eq!(transfer.states.len(), 3);
    let refused: Vec<usize> = (0..3).filter(|i| transfer.adopted[*i].is_err()).collect();
    assert_eq!(refused.len(), 1);
    assert_eq!(
        transfer.adopted[refused[0]],
        Err(TransferRefusal::Caps(StreamRefusal::ConnectionCap))
    );
    assert_eq!((old.admitted("s"), new.admitted("s")), (3, 2));
    let staying = transfer.states[refused[0]].record.client;
    assert_eq!(transfer.commit().await, 2);

    until("the old region down to the one that stayed", || {
        old.admitted("s") == 1
    })
    .await;
    assert_eq!(new.admitted("s"), 2);
    for (n, client) in clients.iter_mut().enumerate() {
        echo_round(client, &pattern(10 + n as u64, 50_000)).await;
    }

    old.quiesce(0).await;
    let drained = common::next(&mut old.observed.records, "the drained end").await;
    assert_eq!(drained.end_reason, StreamEndReason::DrainedByUpgrade);
    assert_eq!(drained.client, staying);
    for client in clients.iter_mut() {
        let local = client.local_addr().unwrap();
        if local == staying {
            assert!(closed(client).await);
        } else {
            echo_round(client, b"still the new generation's").await;
        }
    }
    let counts = old.handle.tracker().upgrade_drain_counts()["s"];
    assert_eq!((counts.closed, counts.transferred), (1, 2));
    assert_eq!((old.admitted("s"), new.admitted("s")), (0, 2));
    old.handle.stop();
    new.handle.stop();
}

/// The release after `COMMITTED` ([`ParkedBatch::commit`]: each item's
/// `Transferred` row, its tracker entry, caps permit and backend slot
/// given back) runs before the worker's `transferred` answer, which the
/// supervisor waits for within one [`STREAM_CTL_ACK_TIMEOUT`] past the
/// protocol's steps. Timed over as many live connections as one test
/// holds without nearing a descriptor limit, then projected linearly to
/// [`MAX_TRANSFER_ITEMS`], it fits that budget, in a debug build at that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_release_of_a_full_transfer_fits_the_answer_budget() {
    const CONNECTIONS: u32 = 2_048;
    let backend = echo().await;
    let mut wide = stream("s");
    wide.max_connections = CONNECTIONS;
    let mut old = Generation::start(vec![wide], backend).await;
    let listen = old.listen("s").await;
    let mut clients = Vec::new();
    for n in 0..CONNECTIONS {
        let mut client = TcpStream::connect(listen).await.unwrap();
        echo_round(&mut client, &pattern(u64::from(n), 16)).await;
        clients.push(client);
    }

    let batch = old.handle.park_for_transfer(true, PARK_WAIT).await;
    assert_eq!(batch.len(), CONNECTIONS as usize);
    let started = Instant::now();
    assert_eq!(batch.commit().await, CONNECTIONS as usize);
    let took = started.elapsed();
    let projected = took.mul_f64(f64::from(MAX_TRANSFER_ITEMS) / f64::from(CONNECTIONS));
    assert!(
        projected < STREAM_CTL_ACK_TIMEOUT,
        "{took:?} for {CONNECTIONS} connections, {projected:?} projected to {MAX_TRANSFER_ITEMS}"
    );
    println!(
        "release: {took:?} for {CONNECTIONS}, {projected:?} projected to {MAX_TRANSFER_ITEMS}"
    );
    old.handle.stop();
}

/// The abort row: the new side lets go of what it received without a
/// row and without `shutdown(2)`; every parked connection forwards again
/// in the old generation, then drains with the upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aborted_transfer_resumes_every_connection_which_then_drains() {
    let backend = echo().await;
    let mut old = Generation::start(vec![stream("s")], backend).await;
    let mut new = Generation::start(vec![stream("s")], backend).await;
    let listen = old.listen("s").await;
    let mut clients = Vec::new();
    for n in 0..2u64 {
        let mut client = TcpStream::connect(listen).await.unwrap();
        echo_round(&mut client, &pattern(n, 20_000)).await;
        clients.push(client);
    }

    new.inherit(&old).await;

    let transfer = Transfer::start(&old, &new).await;
    assert_eq!(transfer.adopted, vec![Ok(()), Ok(())]);
    assert_eq!(new.admitted("s"), 2);
    transfer.abort();
    until("the new side let go", || {
        new.handle.tracker().is_empty() && new.admitted("s") == 0
    })
    .await;
    for (n, client) in clients.iter_mut().enumerate() {
        echo_round(client, &pattern(20 + n as u64, 200_000)).await;
    }
    assert!(new.observed.records.try_recv().is_err());
    assert!(old.observed.transferred.try_recv().is_err());
    assert_eq!(old.admitted("s"), 2);

    old.quiesce(0).await;
    for client in &mut clients {
        assert!(closed(client).await);
    }
    for _ in 0..2 {
        let drained = common::next(&mut old.observed.records, "a drained end").await;
        assert_eq!(drained.end_reason, StreamEndReason::DrainedByUpgrade);
    }
    let counts = old.handle.tracker().upgrade_drain_counts()["s"];
    assert_eq!((counts.closed, counts.transferred), (2, 0));
    old.handle.stop();
    new.handle.stop();
}

/// The timers row: the total-duration deadline crosses as an absolute
/// instant, so a connection ends at its accept plus its total timeout
/// whatever generation forwards it; the idle deadline counts from the
/// last activity, the time parked included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deadlines_cross_as_absolute_instants() {
    let backend = echo().await;
    let mut total = stream("total");
    total.total_timeout_s = Some(3);
    let mut idle = stream("idle");
    idle.idle_timeout_s = 2;
    let streams = vec![total, idle];
    let mut old = Generation::start(streams.clone(), backend).await;
    let mut new = Generation::start(streams, backend).await;
    let total_listen = old.listen("total").await;
    let idle_listen = old.listen("idle").await;

    let accepted = Instant::now();
    let mut busy = TcpStream::connect(total_listen).await.unwrap();
    let mut quiet = TcpStream::connect(idle_listen).await.unwrap();
    echo_round(&mut busy, b"tick").await;
    echo_round(&mut quiet, b"once").await;
    let last_activity = Instant::now();
    tokio::time::sleep(Duration::from_secs(1)).await;

    new.inherit(&old).await;

    let transfer = Transfer::start(&old, &new).await;
    assert_eq!(transfer.states.len(), 2);
    assert_eq!(transfer.commit().await, 2);
    let chatter = tokio::spawn(async move {
        while busy.write_all(b"tick").await.is_ok() {
            let mut back = [0u8; 4];
            if busy.read_exact(&mut back).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });

    for _ in 0..2 {
        let ended = common::next(&mut new.observed.records, "an end").await;
        let (from, bound) = match ended.stream_id.as_str() {
            "total" => {
                assert_eq!(ended.end_reason, StreamEndReason::TotalTimeout);
                (accepted, Duration::from_secs(3))
            }
            _ => {
                assert_eq!(ended.end_reason, StreamEndReason::IdleTimeout);
                (last_activity, Duration::from_secs(2))
            }
        };
        let took = from.elapsed();
        assert!(
            took >= bound - Duration::from_millis(100) && took < bound + Duration::from_millis(900),
            "{} ended after {took:?}",
            ended.stream_id
        );
    }
    chatter.abort();
    assert!(old.observed.records.try_recv().is_err());
    old.handle.stop();
    new.handle.stop();
}

/// A backend that echoes its one connection and, once its client's FIN
/// arrives, reports the checksum and length of everything it received.
async fn recording_echo() -> (SocketAddr, mpsc::UnboundedReceiver<(u64, usize)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (report, received) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = socket.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
            socket.write_all(&buf[..n]).await.unwrap();
        }
        let _ = report.send((checksum(&got), got.len()));
        socket.shutdown().await.unwrap();
    });
    (addr, received)
}

/// The held-bytes row at its bounds: the upload direction holds
/// [`MAX_HELD_BYTES`], the most a replayed ClientHello buffer leaves
/// unwritten, past one forwarding buffer, and the download direction a
/// whole forwarding buffer. The new generation writes each first, from a
/// buffer as large as what it holds, then forwards; both ends see every
/// byte once, in order.
///
/// The held bytes are set in the frame: on loopback the kernel takes a
/// whole replayed ClientHello into the upstream socket's send buffer, so
/// no stall leaves that much unwritten on its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_bytes_at_the_bound_of_each_direction_cross_whole() {
    const {
        assert!(
            MAX_HELD_BYTES > FORWARD_BUFFER_SIZE,
            "a replayed preamble outgrows one buffer"
        )
    };
    let (backend, mut received) = recording_echo().await;
    let mut old = Generation::start(vec![stream("s")], backend).await;
    let mut new = Generation::start(vec![stream("s")], backend).await;
    let listen = old.listen("s").await;
    let mut client = TcpStream::connect(listen).await.unwrap();
    let before = pattern(5, 1_000);
    echo_round(&mut client, &before).await;

    let held_upload = pattern(6, MAX_HELD_BYTES);
    let held_download = pattern(7, FORWARD_BUFFER_SIZE);
    new.inherit(&old).await;
    let transfer = Transfer::start_with(&old, &new, |state| {
        state.forward.upload.phase = DirectionPhase::Writing(held_upload.clone());
        state.forward.download.phase = DirectionPhase::Writing(held_download.clone());
    })
    .await;
    assert_eq!(transfer.adopted, vec![Ok(())]);
    assert_eq!(transfer.commit().await, 1);

    let after = pattern(8, 100_000);
    client.write_all(&after).await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(EVENT_WAIT, client.read_to_end(&mut got))
        .await
        .expect("the download in time")
        .unwrap();
    // Download: what was held, then the echo of what the backend gets.
    let uploaded = [before.as_slice(), &held_upload, &after].concat();
    let downloaded = [held_download.as_slice(), &held_upload, &after].concat();
    assert_eq!(got.len(), downloaded.len());
    assert_eq!(checksum(&got), checksum(&downloaded));
    assert_eq!(
        common::next(&mut received, "the upload").await,
        (checksum(&uploaded), uploaded.len())
    );
    let ended = common::next(&mut new.observed.records, "the end record").await;
    assert_eq!(ended.bytes_upload, uploaded.len() as u64);
    assert_eq!(
        ended.bytes_download,
        (before.len() + downloaded.len()) as u64
    );
    old.handle.stop();
    new.handle.stop();
}

/// The pending-read row for a detect stream (Story 12.15): a connection
/// still in its protocol detection read, before any forwarding loop, is
/// not asked, and drains with the upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_in_its_detection_read_is_not_asked_and_drains() {
    let backend = echo().await;
    let mut detect = stream("d");
    detect.tls_mode = StreamTlsMode::Detect;
    detect.match_rules = vec![StreamMatchRule {
        name: "ssh".into(),
        matcher: StreamMatcher::Ssh {},
    }];
    // Far past the test: the read is still pending at the park.
    detect.clienthello_timeout_ms = Some(60_000);
    let mut old = Generation::start_on(
        rule_table(detect.clone(), "ssh", backend),
        None,
        Gate::default(),
    )
    .await;
    let mut new =
        Generation::start_on(rule_table(detect, "ssh", backend), None, Gate::default()).await;
    let listen = old.listen("d").await;

    let mut client = TcpStream::connect(listen).await.unwrap();
    // Two bytes of an SSH banner: not enough to tell the protocol.
    client.write_all(b"SS").await.unwrap();
    old.accepted(1).await;
    new.inherit(&old).await;
    let transfer = Transfer::start(&old, &new).await;
    assert!(transfer.states.is_empty(), "a detection read is not asked");
    assert_eq!(transfer.commit().await, 0);
    assert!(old.observed.transferred.try_recv().is_err());

    old.quiesce(0).await;
    assert!(closed(&mut client).await);
    let ended = common::next(&mut old.observed.records, "the drained record").await;
    assert_eq!(ended.end_reason, StreamEndReason::DrainedByUpgrade);
    assert!(new.handle.tracker().is_empty());
    old.handle.stop();
    new.handle.stop();
}

/// A CA-issued server certificate for `name`, as the resolver's row, and
/// the roots a client trusts it on.
fn server_certificate(name: &str) -> (CertData, RootCertStore) {
    let mut ca = CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name.push(DnType::CommonName, "Test CA");
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let mut leaf = CertificateParams::new(vec![name.to_string()]).unwrap();
    leaf.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = leaf.signed_by(&key, &issuer).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let row = CertData {
        domain: name.to_string(),
        san_domains: Vec::new(),
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        not_after_epoch: 4_102_444_800,
        ocsp_response: None,
    };
    (row, roots)
}

/// The TLS row for a stream that terminates TLS: its connection, past
/// the handshake and forwarding, is never asked to park, since its
/// rustls state cannot cross, and drains with the upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tls_terminating_connection_is_not_asked_and_drains() {
    const NAME: &str = "db.example.com";
    let backend = echo().await;
    let mut terminating = stream("t");
    terminating.tls_mode = StreamTlsMode::Terminate;
    terminating.tls_terminate = Some(StreamTlsTerminate {
        certificate_ids: vec!["server".into()],
        client_auth: None,
    });
    terminating.match_rules = vec![StreamMatchRule {
        name: "db".into(),
        matcher: StreamMatcher::Tls {
            server_names: vec![NAME.into()],
            alpn: Vec::new(),
        },
    }];
    assert!(terminating.drains_on_upgrade());
    let mut old = Generation::start_on(
        rule_table(terminating.clone(), "db", backend),
        None,
        Gate::default(),
    )
    .await;
    let mut new = Generation::start_on(
        rule_table(terminating, "db", backend),
        None,
        Gate::default(),
    )
    .await;
    let (row, roots) = server_certificate(NAME);
    old.resolver.reload(vec![row.clone()]).unwrap();
    new.resolver.reload(vec![row]).unwrap();
    let listen = old.listen("t").await;

    let config = Arc::new(
        config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let tcp = TcpStream::connect(listen).await.unwrap();
    let mut client = tokio::time::timeout(
        EVENT_WAIT,
        TlsConnector::from(config).connect(ServerName::try_from(NAME).unwrap(), tcp),
    )
    .await
    .expect("the handshake in time")
    .unwrap();
    client.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    tokio::time::timeout(EVENT_WAIT, client.read_exact(&mut echoed))
        .await
        .expect("the echo in time")
        .unwrap();
    assert_eq!(&echoed, b"ping", "forwarding, decrypted");

    new.inherit(&old).await;
    let transfer = Transfer::start(&old, &new).await;
    assert!(
        transfer.states.is_empty(),
        "a terminated connection is not asked"
    );
    assert_eq!(transfer.commit().await, 0);
    assert!(old.observed.transferred.try_recv().is_err());

    old.quiesce(0).await;
    assert!(closed(&mut client).await);
    let ended = common::next(&mut old.observed.records, "the drained record").await;
    assert_eq!(ended.end_reason, StreamEndReason::DrainedByUpgrade);
    assert!(new.handle.tracker().is_empty());
    old.handle.stop();
    new.handle.stop();
}

/// The HTTPS hairpin row (Story 12.15): a connection whose backend is
/// this node's own HTTPS listener is never asked to park, since its HTTP
/// side drains with the old generation anyway, and drains here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_to_the_https_hairpin_is_not_asked_and_drains() {
    let https = echo().await;
    let reserved = ReservedPorts {
        management: 1,
        http: 2,
        https: https.port(),
        cluster: None,
        enrollment: None,
        automation: None,
    };
    let gate = Gate::default();
    gate.https_trusted
        .lock()
        .unwrap()
        .insert("127.0.0.1".parse().unwrap());
    let mut old = Generation::start_on(table(vec![stream("h")], https), Some(reserved), gate).await;
    let mut new = Generation::start(vec![stream("h")], https).await;
    let listen = old.listen("h").await;

    let mut client = TcpStream::connect(listen).await.unwrap();
    client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    // The hairpin echoes its PROXY v2 header, then the request: past the
    // header, the connection is in its forwarding loop.
    let mut first = [0u8; 12];
    tokio::time::timeout(EVENT_WAIT, client.read_exact(&mut first))
        .await
        .expect("the echo in time")
        .unwrap();
    assert_eq!(&first, b"\r\n\r\n\0\r\nQUIT\n", "a PROXY v2 signature");

    new.inherit(&old).await;

    let transfer = Transfer::start(&old, &new).await;
    assert!(transfer.states.is_empty(), "the hairpin is not asked");
    assert_eq!(transfer.commit().await, 0);
    assert!(old.observed.transferred.try_recv().is_err());

    old.quiesce(0).await;
    assert!(closed(&mut client).await);
    let ended = common::next(&mut old.observed.records, "the drained record").await;
    assert_eq!(ended.end_reason, StreamEndReason::DrainedByUpgrade);
    assert!(new.handle.tracker().is_empty());
    old.handle.stop();
    new.handle.stop();
}
