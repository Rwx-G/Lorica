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

//! The TCP engine and its connection pipeline (Story 12.3 D-b):
//!
//! 1. **Admit** (Story 12.6 D-a): canonicalise the peer and run the
//!    admission sequence of [`crate::admission`] before the socket is
//!    read: the stream's region, the node's and the stream's source
//!    controls, the open rates, the stream cap and, when phase 2 has
//!    work, the pending cap; then the source cap and the source's share
//!    of the pending cap. A trusted PROXY peer is admitted for the
//!    stream only; its carried client gets the source checks once the
//!    header is read (D-b).
//! 2. **Pre-forwarding**: reads that must finish before a backend is
//!    chosen, bounded in bytes and time, keeping what they read past
//!    their need as the preamble. Here, a trusted peer's PROXY header,
//!    then on a TLS stream the ClientHello, the rule it matches and, on
//!    a terminating stream, the handshake (Story 12.4); on a detect
//!    stream (Story 12.15) the client's first bytes and the rule their
//!    protocol, or the client's silence, chooses. The whole phase holds
//!    one pending slot, given back when phase 3 starts or the connection
//!    ends.
//! 3. **Connect** ([`super::connect`]) over the matched rule's links,
//!    then the PROXY header to the backend in plaintext, before anything
//!    else on the socket (v2 to the HTTPS hairpin whatever the stream
//!    sends, Story 12.15); with upstream TLS the header and the handshake
//!    are part of the attempt.
//! 4. **Forward** ([`super::forward`]).
//! 5. **End**: the end reason; the record to the observer, or, for a
//!    connection that ends `refused(_)`, a row through the refusal log
//!    and no record (Story 12.6 D-j); a connection that ended before
//!    forwarding hands its record through the same log (Story 12.9 D-c);
//!    the region's counts and the gauges released by drop.
//!
//! The observer also hears how phase 3 resolved, once, when it does
//! ([`ConnectOutcome`], Story 12.9 D-g).
//!
//! **Transfer** (Story 12.16). A connection whose client and backend
//! sides are both plain sockets forwards in a loop that can park: asked
//! by [`crate::StreamRuntimeHandle::park_for_transfer`], it takes both
//! sockets out of the runtime and hands them over with its state, then
//! waits. Resumed, it forwards again from where it stopped and never
//! parks again in this generation; committed, it writes its
//! `Transferred` record and gives back its region counts, backend slot
//! and gauges, its sockets closed by the batch without `shutdown(2)`.
//! [`StreamHandler::adopt`] takes such a connection in the next
//! generation, bypassing phases 1 to 3: admitted in this generation's
//! region without an open charged, held unforwarded until the transfer
//! commits, then forwarded by the same loop, which can park again.
//!
//! The tracker's close and the total timeout are watched beside every
//! await of phases 2 to 4, so a drain ends a connection in any phase.
//! Closing means `shutdown(Both)` on both sockets, then drop: the peers
//! see a FIN.
//!
//! **Phase 2 on a TLS stream** (Story 12.4 D-b, D-e, D-f). Everything it
//! does ends by `accept + clienthello_timeout_ms`, the PROXY header
//! included. The ClientHello is read into one buffer of
//! [`CLIENTHELLO_BUFFER`] bytes, the PROXY read's leftover copied in
//! first; no rule matching it ends `refused(no_match)` before any byte is
//! forwarded or any handshake starts. In passthrough the whole buffer,
//! the hello and whatever followed it, is the preamble replayed to the
//! backend unchanged. In termination the buffer is replayed to rustls
//! through [`Rewind`], on the rule's config from the process's resolver,
//! and the server name rustls read must be the one the rule was chosen
//! by.
//!
//! **Phase 2 on a detect stream** (Story 12.15). One read deadline, the
//! same `accept + clienthello_timeout_ms`, and one buffer of
//! [`CLIENTHELLO_BUFFER`] bytes, the PROXY read's leftover copied in
//! first. After each read the bytes are put to [`detect::decide`]: a
//! protocol signature or a ClientHello some TLS rule matches routes the
//! connection by that rule, with the bytes read as the preamble replayed
//! unchanged; no rule able to match, or the buffer full undecided, ends
//! `refused(no_match)`; the deadline ends `detection_timeout`. A
//! `silent_client` rule routes a client that has sent no byte
//! `after_ms` after it started listening for one: after accept, or
//! after a trusted PROXY header, whose own time never counts. Nothing
//! is terminated.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use lorica_config::listen_ports::ReservedPorts;
use lorica_config::models::{
    Backend, Stream, StreamEndReason, StreamMatchRule, StreamProtocol, StreamRefusal, StreamTlsMode,
};
use lorica_config::route_selection::canonical_hostname;
use lorica_core::protocols::proxy_protocol::{
    classify_prefix, Prefix, HEADER_READ_TIMEOUT, MAX_HEADER_LEN,
};
use lorica_shmem::BackendSlot;
use lorica_tls::{ClientConfig, ServerTlsStream};
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use tracing::{debug, warn};

use super::connect::{
    Connected, ProxyHeaderTo, Request, Rotation, Shared, Upstream, UpstreamAttempt,
};
use super::forward::{close, Forwarded, Forwarder};
use super::proxy_header::{read_trusted, HeaderRead, TrustedPeers};
use crate::admission::{claim_backend, AdmissionControl, Admitted};
use crate::counters::{
    ActiveGuard, ClientHelloOutcome, HandshakeOutcome, LinkStats, ProxyHeaderOutcome,
    StreamCounters, StreamStats,
};
use crate::detect::{self, Detection};
use crate::handler::{
    AcceptedConnection, ConnectOutcome, ConnectionObserver, ConnectionRecord, HandlerFuture,
    RefusalRecord, StreamHandler, TlsRecord,
};
use crate::local::BoundPorts;
use crate::resolver::{LocalExclusions, ResolverCache};
use crate::seams::{BackendSelector, BreakerGate, SourceGate};
use crate::table::StreamTable;
use crate::tls::client_hello::{
    parse, ClientHelloError, InvalidClientHello, Parsed, CLIENTHELLO_BUFFER,
};
use crate::tls::rewind::Rewind;
use crate::tls::server::TerminateConfigs;
use crate::tls::{client_auth, matcher, server, TlsContext, TlsParts};
use crate::tracker::TrackedConnection;
use crate::transfer::{
    instant_at, AdoptedTcp, AnyParked, Decision, ForwardState, Frame, ParkedTcp, Release,
    TcpConnectionState, TransferRefusal,
};
use crate::{canonical, sleep_until_opt};

// What a trusted peer's PROXY read leaves past its header always fits in
// the ClientHello buffer it is copied into.
const _: () = assert!(MAX_HEADER_LEN <= CLIENTHELLO_BUFFER);

/// What the TCP engine is built from. The selector, the breaker gate
/// and the resolver cache are the process's, shared with the UDP engine
/// (Story 12.5 Interface edit E3); `counters` is the `Arc` the runtime's
/// [`crate::Engines::counters`] holds.
pub struct TcpEngineParts {
    /// Backend selection.
    pub selector: Arc<dyn BackendSelector>,
    /// The circuit breaker.
    pub breaker: Arc<dyn BreakerGate>,
    /// Host names and the node's interface addresses.
    pub resolver: Arc<ResolverCache>,
    /// The process's stream counters.
    pub counters: Arc<StreamCounters>,
    /// Where each connection's record and each admitted refusal goes.
    pub observer: Arc<dyn ConnectionObserver>,
    /// The node's reserved ports, for the connect-time local check;
    /// `None` until the process knows them (rule B then covers the
    /// stream listen ports only).
    pub reserved_ports: Option<ReservedPorts>,
    /// The node's source controls (Story 12.6 D-d), shared with the UDP
    /// engine.
    pub source_gate: Arc<dyn SourceGate>,
}

/// The TCP stream engine, a [`StreamHandler`].
#[derive(Clone)]
pub struct TcpEngine {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for TcpEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpEngine").finish_non_exhaustive()
    }
}

struct Inner {
    shared: Shared,
    observer: Arc<dyn ConnectionObserver>,
    admission: AdmissionControl,
    tls: TlsContext,
    /// The trust lists of the streams that accept PROXY headers, parsed
    /// once per table rather than on every accept.
    trusted_peers: Mutex<HashMap<String, Arc<TrustedPeers>>>,
}

impl TcpEngine {
    /// An engine over `parts`, with no certificate and no public roots
    /// ([`TlsParts::without_certificates`]): its terminating streams
    /// refuse every handshake `no_certificate`, and upstream TLS on the
    /// public roots ends `no_trust`. A process serving TLS streams builds
    /// its engine with [`TcpEngine::with_tls`].
    pub fn new(parts: TcpEngineParts) -> Self {
        Self::with_tls(parts, TlsParts::without_certificates())
    }

    /// An engine over `parts` whose TLS streams terminate with the
    /// certificates of `tls.resolver` and verify upstream TLS against
    /// `tls.public_roots` (Story 12.4 D-a).
    pub fn with_tls(parts: TcpEngineParts, tls: TlsParts) -> Self {
        TcpEngine {
            inner: Arc::new(Inner {
                shared: Shared {
                    selector: parts.selector,
                    breaker: parts.breaker,
                    resolver: parts.resolver,
                    counters: parts.counters,
                    reserved: parts.reserved_ports,
                    source_gate: Arc::clone(&parts.source_gate),
                    exclusions: LocalExclusions::default(),
                    rotation: Rotation::default(),
                },
                admission: AdmissionControl::new(parts.source_gate, Arc::clone(&parts.observer)),
                observer: parts.observer,
                tls: TlsContext::new(tls),
                trusted_peers: Mutex::new(HashMap::new()),
            }),
        }
    }
}

impl StreamHandler for TcpEngine {
    fn handle(&self, conn: AcceptedConnection) -> HandlerFuture {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move { inner.serve(conn).await })
    }

    fn adopt(&self, adopted: AdoptedTcp) -> Result<HandlerFuture, TransferRefusal> {
        let held = self.inner.admit_adopted(adopted)?;
        let inner = Arc::clone(&self.inner);
        Ok(Box::pin(async move { inner.serve_adopted(held).await }))
    }

    fn table_changed(&self, table: &StreamTable) {
        let shared = &self.inner.shared;
        shared.resolver.track(table);
        shared.selector.table_changed(table);
        shared.counters.retain(table);
        shared.exclusions.retain(table);
        shared.rotation.retain(table);
        self.inner.admission.table_changed(table);
        self.inner.tls.table_changed(table);
        self.inner.trusted_peers_changed(table);
    }
}

/// Run `work` unless the tracker closes the connection or the total
/// timeout fires first; either gives the end reason. Dropping `work`
/// drops whatever it had in flight (a half-open backend socket among
/// them), which reports nothing to the breaker.
async fn guarded<T>(
    tracked: &mut TrackedConnection,
    total: Option<Instant>,
    work: impl std::future::Future<Output = T>,
) -> Result<T, StreamEndReason> {
    tokio::select! {
        biased;
        reason = tracked.closed() => Err(reason),
        _ = sleep_until_opt(total) => Err(StreamEndReason::TotalTimeout),
        out = work => Ok(out),
    }
}

/// One connection while the engine serves it: the client socket, and
/// the rest apart, so a TLS stream wrapping the socket leaves the rest
/// usable.
struct Live {
    client: TcpStream,
    conn: Conn,
}

/// Everything of a live connection but its client socket.
struct Conn {
    tracked: TrackedConnection,
    table: Arc<StreamTable>,
    bound_ports: BoundPorts,
    /// When this generation took the connection: its accept, or its
    /// adoption from the previous generation.
    accepted_at: Instant,
    total: Option<Instant>,
    /// Its counters cumulative from accept: what earlier generations
    /// forwarded, plus this one's once [`Conn::count_forwarded`] runs.
    record: ConnectionRecord,
    /// The bytes earlier generations forwarded, upload then download.
    carried: (u64, u64),
    /// Transfers the connection went through before this generation.
    hops: u32,
    /// The connection's counts in its stream's region, given back when
    /// it ends; the pending slot is given back when phase 3 starts.
    admitted: Admitted,
    /// A trusted peer's PROXY header was accepted without carrying a
    /// client (`LOCAL`, or no TCP addresses): the record's client is the
    /// peer, which is no client a transparent stream may connect from.
    header_carried_no_client: bool,
}

impl Conn {
    /// The address a transparent stream connects from (Story 12.13): the
    /// record's client, the PROXY-carried one when a trusted peer sent
    /// it. `None` on any other stream; `None` too, counted
    /// `transparent_fallback`, when the header carried no client or the
    /// client is no [`connect_source`], the connection then leaving from
    /// the node's own address rather than being refused.
    fn transparent_from(&self, snapshot: &Stream, stats: &StreamStats) -> Option<IpAddr> {
        if !snapshot.transparent {
            return None;
        }
        let source = (!self.header_carried_no_client)
            .then(|| connect_source(self.record.client.ip()))
            .flatten();
        if source.is_none() {
            stats.transparent_fallback();
        }
        source
    }

    fn tls_record(&mut self) -> Option<&mut TlsRecord> {
        self.record.tls.as_mut()
    }

    /// The record's counters: what earlier generations forwarded, and
    /// what `forwarder` forwarded in this one.
    fn count_forwarded(&mut self, forwarder: &Forwarder) {
        self.record.bytes_upload = self.carried.0 + forwarder.upload().forwarded();
        self.record.bytes_download = self.carried.1 + forwarder.download().forwarded();
    }
}

/// What a forwarding connection holds on its backend: the selector's
/// count, the link's gauge and its slot on the link's `max_active`,
/// given back when it ends or transfers.
struct BackendHold {
    backend: Arc<Backend>,
    address: SocketAddr,
    /// The backend is this node's own HTTPS listener (Story 12.15): the
    /// connection never parks, since its HTTP side drains with the old
    /// generation anyway and a transfer would only hide the cut.
    hairpin: bool,
    _link_active: ActiveGuard,
    _slot: Option<BackendSlot>,
}

/// A connection phase 3 connected, its PROXY header sent.
struct Linked {
    hold: BackendHold,
    link: Arc<LinkStats>,
    upstream: Upstream,
    /// The route's preamble and whether its first bytes are classified,
    /// for the forwarder.
    preamble: Vec<u8>,
    classify: bool,
}

/// A connection whose client and backend sides are both plain sockets,
/// at phase 4.
struct PlainLinked {
    hold: BackendHold,
    backend: TcpStream,
    forwarder: Forwarder,
}

/// How phases 2 and 3 ended.
enum Phase {
    /// The connection has ended, forwarded or not, with its natural
    /// reason.
    Ended(StreamEndReason),
    /// Both sides are plain sockets: [`Inner::serve`] forwards them,
    /// owning both, so the connection can park.
    Forward(Box<PlainLinked>),
}

/// How a loop that can park ended.
enum Handover {
    /// The connection ended here, with its natural reason.
    Ended(StreamEndReason),
    /// The next generation forwards it from `at`; `done` once this one
    /// gave everything back.
    Transferred {
        at: DateTime<Utc>,
        done: oneshot::Sender<()>,
    },
}

/// A transferred connection admitted in this generation, held until the
/// transfer commits.
struct HeldAdoption {
    conn: Conn,
    client: TcpStream,
    backend: TcpStream,
    forward: ForwardState,
    linked: Arc<Backend>,
    address: SocketAddr,
    slot: Option<BackendSlot>,
    release: watch::Receiver<Release>,
}

/// Take both sockets out of the runtime for a transfer, file status
/// flags and options untouched. A socket whose deregistration fails is
/// lost (closed); the other is closed with a FIN, and the connection
/// ends `drained_by_upgrade`.
fn into_std_pair(
    stream_id: &str,
    client: TcpStream,
    backend: TcpStream,
) -> Result<(std::net::TcpStream, std::net::TcpStream), StreamEndReason> {
    let client = match client.into_std() {
        Ok(client) => client,
        Err(e) => {
            warn!(%stream_id, error = %e, "client socket not deregistered: no transfer");
            close(&backend);
            return Err(StreamEndReason::DrainedByUpgrade);
        }
    };
    match backend.into_std() {
        Ok(backend) => Ok((client, backend)),
        Err(e) => {
            warn!(%stream_id, error = %e, "backend socket not deregistered: no transfer");
            close_std(&client);
            Err(StreamEndReason::DrainedByUpgrade)
        }
    }
}

/// Put a resumed connection's sockets back on the runtime. One that
/// cannot be registered is lost as in [`into_std_pair`].
fn from_std_pair(
    stream_id: &str,
    client: std::net::TcpStream,
    backend: std::net::TcpStream,
) -> Result<(TcpStream, TcpStream), StreamEndReason> {
    let client = match TcpStream::from_std(client) {
        Ok(client) => client,
        Err(e) => {
            warn!(%stream_id, error = %e, "resumed client socket not registered");
            close_std(&backend);
            return Err(StreamEndReason::DrainedByUpgrade);
        }
    };
    match TcpStream::from_std(backend) {
        Ok(backend) => Ok((client, backend)),
        Err(e) => {
            warn!(%stream_id, error = %e, "resumed backend socket not registered");
            close(&client);
            Err(StreamEndReason::DrainedByUpgrade)
        }
    }
}

/// [`close`] on a socket out of the runtime.
fn close_std(socket: &std::net::TcpStream) {
    let _ = SockRef::from(socket).shutdown(std::net::Shutdown::Both);
}

/// `client` as the source of a transparent connection, an IPv4-mapped
/// IPv6 address unmapped, or `None` when no connection can leave from it:
/// unspecified, loopback, multicast, the IPv4 broadcast address, or an
/// IPv6 link-local address, which needs a scope id the record does not
/// carry. A trusted PROXY peer chooses the address, so it is checked here
/// rather than left to the kernel's refusal, which would end the
/// connection.
fn connect_source(client: IpAddr) -> Option<IpAddr> {
    let client = client.to_canonical();
    let unusable = client.is_unspecified()
        || client.is_loopback()
        || client.is_multicast()
        || matches!(client, IpAddr::V4(v4) if v4.is_broadcast())
        || matches!(client, IpAddr::V6(v6) if v6.is_unicast_link_local());
    (!unusable).then_some(client)
}

/// A complete ClientHello, carrying what phase 2 decided with it.
struct Hello {
    /// The buffer it was read into: the hello, then whatever the client
    /// sent after it.
    buf: Vec<u8>,
    parsed: Parsed,
    /// The name of the rule it matched.
    rule: String,
    /// The instant phase 2 ends by, a terminating handshake included.
    deadline: Instant,
}

/// What phase 2 decided on a detect stream.
struct Detected {
    /// The buffer the client's first bytes were read into, replayed to
    /// the backend unchanged: empty for a silent client.
    buf: Vec<u8>,
    /// The name of the rule that chose the backend.
    rule: String,
    /// A TLS client's server name, as matched.
    server_name: Option<String>,
}

/// What phases 3 and 4 need from phase 2.
struct Route<'a> {
    /// The rule matched, on a TLS stream.
    rule: Option<&'a str>,
    /// The destination the PROXY header sent to the backend names.
    destination: SocketAddr,
    /// Client bytes read before forwarding, replayed first; their
    /// buffer becomes the forwarder's upload buffer.
    preamble: Vec<u8>,
    /// Whether the forwarding loop checks the client's first bytes for a
    /// PROXY signature.
    classify: bool,
    /// The client's SNI as matched.
    client_sni: Option<&'a str>,
    /// The stream's upstream TLS config, or why it has none.
    upstream: Option<Result<Arc<ClientConfig>, &'a str>>,
}

impl Inner {
    fn trusted_peers_changed(&self, table: &StreamTable) {
        let lists = table
            .streams()
            .filter(|stream| stream.proxy_protocol_accept)
            .map(|stream| {
                (
                    stream.id.clone(),
                    Arc::new(TrustedPeers::of(&stream.proxy_protocol_trusted_cidrs)),
                )
            })
            .collect();
        *self
            .trusted_peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = lists;
    }

    /// Whether `peer` is a trusted PROXY peer of `stream`, from the list
    /// the last table parsed when it is the list of the connection's
    /// snapshot; a snapshot the engine has not seen parsed is read on
    /// the spot.
    fn trusts(&self, stream: &Stream, peer: IpAddr) -> bool {
        let parsed = self
            .trusted_peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&stream.id)
            .cloned();
        match parsed {
            Some(list) if list.lists(&stream.proxy_protocol_trusted_cidrs) => list.contains(peer),
            _ => TrustedPeers::of(&stream.proxy_protocol_trusted_cidrs).contains(peer),
        }
    }

    async fn serve(&self, conn: AcceptedConnection) {
        let accepted_at = Instant::now();
        let snapshot = Arc::clone(conn.tracked.snapshot());
        let stats = self.shared.counters.stream(&snapshot.id);
        let active = stats.accept();
        let peer = canonical(conn.peer);
        let local = conn.stream.local_addr().map(canonical).unwrap_or(peer);
        let trusted = snapshot.proxy_protocol_accept && self.trusts(&snapshot, peer.ip());
        let pending = trusted || snapshot.tls_mode.reads_before_choosing();
        let admitted = match self.admission.admit_connection(
            &conn.caps,
            &snapshot,
            &stats,
            peer.ip(),
            trusted,
            pending,
        ) {
            Ok(admitted) => admitted,
            Err(refusal) => {
                stats.refused(refusal);
                close(&conn.stream);
                // Reported before the entry leaves the tracker, so a
                // drain never ends with the refusal still in flight.
                conn.tracked
                    .finish(StreamEndReason::Refused(refusal), |reason| {
                        stats.ended(reason.kind());
                        self.admission.report(RefusalRecord::new(
                            &snapshot,
                            StreamProtocol::Tcp,
                            local.port(),
                            peer,
                            refusal,
                        ));
                    });
                return;
            }
        };
        // Both sockets of an admitted connection go without Nagle (D-c,
        // nginx `stream`'s `tcp_nodelay on`): an answer the backend sends
        // in two segments must not wait for the client's delayed ACK of
        // the first. A refused connection is closed before it matters.
        if let Err(e) = conn.stream.set_nodelay(true) {
            debug!(stream_id = %snapshot.id, error = %e,
                   "TCP_NODELAY not set on a stream client socket");
        }
        let mut record = ConnectionRecord::accepted(
            &snapshot,
            StreamProtocol::Tcp,
            conn.bind_gen,
            peer,
            local,
            Utc::now(),
        );
        record.tls = (snapshot.tls_mode != StreamTlsMode::None || snapshot.upstream_tls.is_some())
            .then(|| TlsRecord {
                mode: snapshot.tls_mode,
                server_name: None,
                offered_alpn: Vec::new(),
                negotiated_alpn: None,
                rule: None,
                ech_offered: false,
                client_certificate: None,
                upstream_tls: snapshot.upstream_tls.is_some(),
            });
        let mut live = Live {
            client: conn.stream,
            conn: Conn {
                tracked: conn.tracked,
                table: conn.table,
                bound_ports: conn.bound_ports,
                accepted_at,
                total: snapshot
                    .total_timeout_s
                    .map(|s| accepted_at + Duration::from_secs(u64::from(s))),
                record,
                carried: (0, 0),
                hops: 0,
                admitted,
                header_carried_no_client: false,
            },
        };

        let phase = self.pipeline(&mut live, trusted).await;
        let Live { client, mut conn } = live;
        let natural = match phase {
            Phase::Ended(reason) => {
                close(&client);
                reason
            }
            Phase::Forward(plain) => {
                let PlainLinked {
                    hold,
                    backend,
                    forwarder,
                } = *plain;
                let handover = self
                    .forward_plain(client, backend, forwarder, hold, &mut conn, &snapshot)
                    .await;
                match handover {
                    Handover::Ended(reason) => reason,
                    Handover::Transferred { at, done } => {
                        drop(active);
                        self.transferred(conn, at, done);
                        return;
                    }
                }
            }
        };
        self.end(conn, natural, &stats);
    }

    /// End `conn` with `natural` unless the tracker closed it: its region
    /// counts given back, then its record handed over.
    fn end(&self, conn: Conn, natural: StreamEndReason, stats: &StreamStats) {
        let Conn {
            tracked,
            mut record,
            admitted,
            ..
        } = conn;
        drop(admitted);
        // The record is handed over before the entry leaves the tracker
        // (Story 12.9 D-k): a drain waiting for an empty tracker then
        // never stops with a row still in flight.
        tracked.finish(natural, |reason| {
            stats.ended(reason.kind());
            record.end(reason);
            // A refused connection is a row through the refusal log, not
            // a record (D-j), and one that ended before forwarding passes
            // the same log (Story 12.9 D-c): whoever connects chooses how
            // often either happens.
            self.admission.ended(record);
        });
    }

    /// `conn` was handed to the next generation at `at`: its
    /// `Transferred` record, then its region counts given back, then
    /// `done`. No end is counted: the generation that ends it counts it.
    fn transferred(&self, conn: Conn, at: DateTime<Utc>, done: oneshot::Sender<()>) {
        let Conn {
            tracked,
            mut record,
            admitted,
            ..
        } = conn;
        record.ended_at = at;
        tracked.finish_transferred(|| self.observer.transferred(&record));
        drop(admitted);
        // The batch may have stopped waiting; everything is given back
        // either way.
        let _ = done.send(());
    }

    /// Phase 4 over two plain sockets, in a loop that can park (Story
    /// 12.16) unless its backend is the HTTPS hairpin, which is never
    /// asked and drains. Asked to park, the connection declines when its
    /// state cannot cross (see [`Forwarder::snapshot`]) and goes on;
    /// otherwise it claims the park, unless the deadline took it first,
    /// takes both sockets out of the runtime and hands them over with its
    /// frame, then waits for the decision.
    async fn forward_plain(
        &self,
        mut client: TcpStream,
        mut backend: TcpStream,
        mut forwarder: Forwarder,
        hold: BackendHold,
        conn: &mut Conn,
        snapshot: &Arc<Stream>,
    ) -> Handover {
        let arm = (!hold.hairpin).then(|| conn.tracked.arm_park());
        let reason = loop {
            let forwarded = forwarder
                .run_or_park(&mut client, &mut backend, &mut conn.tracked, arm.as_ref())
                .await;
            let arm = match (forwarded, arm.as_ref()) {
                (Forwarded::Ended(reason), _) => break reason,
                (Forwarded::ParkRequested, Some(arm)) => arm,
                // Only an armed loop is asked to park.
                (Forwarded::ParkRequested, None) => continue,
            };
            conn.count_forwarded(&forwarder);
            let Some(frame) = park_frame(conn, &forwarder) else {
                arm.decline();
                continue;
            };
            if !arm.claim() {
                continue;
            }
            let (decided, decision) = oneshot::channel();
            match into_std_pair(&snapshot.id, client, backend) {
                Ok(sockets) => arm.hand_off(AnyParked::Tcp(ParkedTcp::new(
                    snapshot.id.clone(),
                    frame,
                    sockets,
                    decided,
                ))),
                Err(reason) => {
                    self.backend_released(snapshot, &hold);
                    return Handover::Ended(reason);
                }
            }
            match decision.await {
                Ok(Decision::Resume((resumed_client, resumed_backend))) => {
                    arm.resumed();
                    match from_std_pair(&snapshot.id, resumed_client, resumed_backend) {
                        Ok((resumed_client, resumed_backend)) => {
                            client = resumed_client;
                            backend = resumed_backend;
                        }
                        Err(reason) => {
                            self.backend_released(snapshot, &hold);
                            return Handover::Ended(reason);
                        }
                    }
                }
                Ok(Decision::Commit { at, done }) => {
                    self.backend_released(snapshot, &hold);
                    drop(hold);
                    return Handover::Transferred { at, done };
                }
                // The parked item always answers, resuming when dropped
                // undecided; were it lost with its sockets, the
                // connection is gone.
                Err(_) => {
                    self.backend_released(snapshot, &hold);
                    return Handover::Ended(StreamEndReason::DrainedByUpgrade);
                }
            }
        };
        conn.count_forwarded(&forwarder);
        close(&client);
        close(&backend);
        self.backend_released(snapshot, &hold);
        Handover::Ended(reason)
    }

    /// The selector's count of `hold`'s backend given back.
    fn backend_released(&self, snapshot: &Stream, hold: &BackendHold) {
        self.shared
            .selector
            .closed(&snapshot.id, &hold.backend, hold.address);
    }

    /// Admit a connection the previous generation transferred, before
    /// `READY`: its backend must still be linked to the stream, then this
    /// generation's region admits it and the link's slot is claimed.
    fn admit_adopted(&self, adopted: AdoptedTcp) -> Result<HeldAdoption, TransferRefusal> {
        let AdoptedTcp {
            state,
            client,
            backend,
            tracked,
            table,
            bound_ports,
            caps,
            release,
        } = adopted;
        let snapshot = Arc::clone(tracked.snapshot());
        let TcpConnectionState {
            hops,
            record,
            forward,
        } = state;
        let link = record
            .backend_id
            .as_deref()
            .and_then(|id| {
                table
                    .linked_backends(&snapshot.id)
                    .iter()
                    .find(|link| link.backend.id == id)
            })
            .ok_or(TransferRefusal::BackendGone)?;
        let address = record.backend_address.ok_or(TransferRefusal::BackendGone)?;
        let admitted = self
            .admission
            .admit_transferred(&caps, &snapshot, record.client.ip())
            .map_err(TransferRefusal::Caps)?;
        let slot = claim_backend(admitted.worker_caps().as_ref(), link)
            .map_err(|()| TransferRefusal::BackendAtCap)?;
        tracked.set_backend(&link.backend.id);
        let linked = Arc::clone(&link.backend);
        Ok(HeldAdoption {
            conn: Conn {
                tracked,
                table,
                bound_ports,
                accepted_at: Instant::now(),
                total: forward.total_deadline_ns.map(instant_at),
                carried: (record.bytes_upload, record.bytes_download),
                record,
                hops: hops.saturating_add(1),
                admitted,
                header_carried_no_client: false,
            },
            client,
            backend,
            forward,
            linked,
            address,
            slot,
            release,
        })
    }

    /// An adopted connection's task: nothing until the transfer is
    /// decided; on a commit, the held bytes then forwarding, ended here
    /// with its cumulative record or transferred again. On an abort it
    /// lets go: no row, its region counts given back, its sockets closed
    /// without `shutdown(2)`, the old generation forwarding them again.
    async fn serve_adopted(&self, held: HeldAdoption) {
        let HeldAdoption {
            mut conn,
            client,
            backend,
            forward,
            linked,
            address,
            slot,
            mut release,
        } = held;
        let committed = release
            .wait_for(|release| *release != Release::Held)
            .await
            .is_ok_and(|release| *release == Release::Commit);
        if !committed {
            return;
        }
        let snapshot = Arc::clone(conn.tracked.snapshot());
        let stats = self.shared.counters.stream(&snapshot.id);
        let active = stats.adopted();
        let link = self.shared.counters.link(&snapshot.id, &linked.id);
        self.shared.selector.adopted(&snapshot.id, &linked, address);
        let hold = BackendHold {
            _link_active: link.adopted(),
            backend: linked,
            address,
            // A hairpin never parks, so it never arrives here.
            hairpin: false,
            _slot: slot,
        };
        let forwarder = Forwarder::resume(&forward, Arc::clone(&stats)).counting_link(link);
        let handover = self
            .forward_plain(client, backend, forwarder, hold, &mut conn, &snapshot)
            .await;
        match handover {
            Handover::Ended(reason) => self.end(conn, reason, &stats),
            Handover::Transferred { at, done } => {
                drop(active);
                self.transferred(conn, at, done);
            }
        }
    }

    /// Phases 2 and 3, and phase 4 unless both sides are plain sockets,
    /// which [`Phase::Forward`] hands to [`Inner::serve`]. `trusted`: the
    /// peer is a trusted PROXY peer, admitted for the stream only.
    async fn pipeline(&self, live: &mut Live, trusted: bool) -> Phase {
        let snapshot = Arc::clone(live.conn.tracked.snapshot());
        let stats = self.shared.counters.stream(&snapshot.id);
        let read_deadline = snapshot.tls_mode.reads_before_choosing().then(|| {
            live.conn.accepted_at
                + Duration::from_millis(u64::from(snapshot.effective_clienthello_timeout_ms()))
        });

        // Phase 2: a trusted peer's PROXY header, then on a TLS stream the
        // ClientHello and the rule it matches.
        let (destination, preamble) = if trusted {
            match self
                .read_proxy_header(live, &snapshot, &stats, read_deadline)
                .await
            {
                Ok(read) => read,
                Err(reason) => return Phase::Ended(reason),
            }
        } else {
            (live.conn.record.local, Vec::new())
        };
        let classify = snapshot.proxy_protocol_accept && !trusted;
        if let (StreamTlsMode::Detect, Some(deadline)) = (snapshot.tls_mode, read_deadline) {
            let detected = match self
                .read_detection(live, &snapshot, &stats, preamble, deadline, classify)
                .await
            {
                Ok(detected) => detected,
                Err(reason) => return Phase::Ended(reason),
            };
            // A silent client was routed before sending a byte, so its
            // first bytes are classified by the forwarder, as on a stream
            // that reads nothing before choosing.
            let classify = classify && detected.buf.is_empty();
            let route = Route {
                rule: Some(&detected.rule),
                destination,
                preamble: detected.buf,
                classify,
                client_sni: detected.server_name.as_deref(),
                // A detect stream originates no TLS (refused by the
                // model's validation).
                upstream: None,
            };
            return self.connect_plain(live, &snapshot, &stats, route).await;
        }
        let hello_deadline = read_deadline;
        let (hello, preamble) = match hello_deadline {
            None => (None, preamble),
            Some(deadline) => {
                match self
                    .read_hello(live, &snapshot, &stats, preamble, deadline, classify)
                    .await
                {
                    Ok(hello) => (Some(hello), Vec::new()),
                    Err(reason) => return Phase::Ended(reason),
                }
            }
        };

        let configs = (snapshot.tls_mode == StreamTlsMode::Terminate
            || snapshot.upstream_tls.is_some())
        .then(|| self.tls.configs(&snapshot, &live.conn.table));
        let upstream = configs.as_ref().and_then(|configs| {
            configs
                .upstream
                .as_ref()
                .map(|config| config.as_ref().map(Arc::clone).map_err(String::as_str))
        });
        let client_sni = hello
            .as_ref()
            .and_then(|hello| hello.parsed.server_name.clone());

        // Phases 3 and 4, on the TLS stream Lorica terminated or on the
        // client socket.
        match (snapshot.tls_mode, hello) {
            (StreamTlsMode::Terminate, Some(hello)) => {
                let rule = hello.rule.clone();
                let terminate = configs.as_ref().and_then(|c| c.terminate.as_ref());
                let terminated = self
                    .terminate(
                        &mut live.client,
                        &mut live.conn,
                        &snapshot,
                        &stats,
                        terminate,
                        hello,
                    )
                    .await;
                let mut tls = match terminated {
                    Ok(tls) => tls,
                    Err(reason) => return Phase::Ended(reason),
                };
                let route = Route {
                    rule: Some(&rule),
                    destination,
                    preamble: Vec::new(),
                    classify: false,
                    client_sni: client_sni.as_deref(),
                    upstream,
                };
                Phase::Ended(
                    self.connect_and_forward(&mut tls, &mut live.conn, &snapshot, &stats, route)
                        .await,
                )
            }
            (_, hello) => {
                // Passthrough replays the ClientHello and whatever
                // followed it; a stream without TLS replays what the
                // PROXY read left.
                let (rule, replayed) = match hello {
                    Some(Hello { buf, rule, .. }) => (Some(rule), buf),
                    None => (None, preamble),
                };
                let route = Route {
                    rule: rule.as_deref(),
                    destination,
                    preamble: replayed,
                    classify: classify && hello_deadline.is_none(),
                    client_sni: client_sni.as_deref(),
                    upstream,
                };
                self.connect_plain(live, &snapshot, &stats, route).await
            }
        }
    }

    /// Phase 2's PROXY read: the header a trusted peer must send, within
    /// [`HEADER_READ_TIMEOUT`] of accept and, on a stream that reads
    /// before choosing, by its read deadline too, since phase 2 as a whole
    /// ends by that instant: missed there, the connection ends
    /// `clienthello_timeout` on a TLS stream and `detection_timeout` on a
    /// detect one. Returns the destination the header sent to the backend
    /// names and the client bytes read past the header. A header that
    /// carries a client makes it the record's client, admitted by the
    /// source checks the peer skipped (D-b) before any byte moves.
    async fn read_proxy_header(
        &self,
        live: &mut Live,
        snapshot: &Stream,
        stats: &StreamStats,
        hello_deadline: Option<Instant>,
    ) -> Result<(SocketAddr, Vec<u8>), StreamEndReason> {
        let header_deadline = live.conn.accepted_at + HEADER_READ_TIMEOUT;
        let deadline = hello_deadline.map_or(header_deadline, |d| d.min(header_deadline));
        let read = guarded(
            &mut live.conn.tracked,
            live.conn.total,
            read_trusted(&mut live.client, deadline),
        )
        .await;
        match read {
            Err(reason) => Err(reason),
            Ok(HeaderRead::Refused(ProxyHeaderOutcome::RefusedTimeout))
                if hello_deadline.is_some_and(|d| d <= header_deadline) =>
            {
                if snapshot.tls_mode == StreamTlsMode::Detect {
                    Err(StreamEndReason::DetectionTimeout)
                } else {
                    stats.clienthello(ClientHelloOutcome::Timeout);
                    Err(StreamEndReason::ClienthelloTimeout)
                }
            }
            Ok(HeaderRead::Refused(outcome)) => {
                stats.proxy_header(outcome);
                debug!(stream_id = %snapshot.id, peer = %live.conn.record.peer,
                       outcome = outcome.as_str(), "PROXY header refused");
                Err(StreamEndReason::ProxyHeaderInvalid)
            }
            Ok(HeaderRead::Accepted {
                outcome,
                carried,
                preamble,
            }) => {
                stats.proxy_header(outcome);
                let mut destination = live.conn.record.local;
                match carried {
                    Some((source, carried_destination)) => {
                        live.conn.record.proxied_from = Some(live.conn.record.peer);
                        live.conn.record.client = source;
                        destination = carried_destination;
                    }
                    None => live.conn.header_carried_no_client = true,
                }
                if let Err(refusal) = self.admission.admit_carried(
                    &mut live.conn.admitted,
                    snapshot,
                    stats,
                    live.conn.record.client.ip(),
                ) {
                    stats.refused(refusal);
                    return Err(StreamEndReason::Refused(refusal));
                }
                Ok((destination, preamble))
            }
        }
    }

    /// The rest of phase 2 on a TLS stream: the ClientHello, `leftover`
    /// first and complete by `deadline`, and the rule it matches.
    async fn read_hello(
        &self,
        live: &mut Live,
        snapshot: &Stream,
        stats: &StreamStats,
        leftover: Vec<u8>,
        deadline: Instant,
        classify: bool,
    ) -> Result<Hello, StreamEndReason> {
        let (buf, parsed) = self
            .read_client_hello(live, leftover, deadline, classify)
            .await?;
        let rule = self.select_rule(&mut live.conn, snapshot, stats, &parsed)?;
        Ok(Hello {
            buf,
            parsed,
            rule,
            deadline,
        })
    }

    /// The name of the first rule of `snapshot` that `parsed` matches,
    /// counted and written to the record. A hello no rule matches ends
    /// `refused(no_match)` before any byte is forwarded or any handshake
    /// starts.
    fn select_rule(
        &self,
        conn: &mut Conn,
        snapshot: &Stream,
        stats: &StreamStats,
        parsed: &Parsed,
    ) -> Result<String, StreamEndReason> {
        let Some(rule) = matcher::select(
            &snapshot.match_rules,
            parsed.server_name.as_deref(),
            &parsed.alpn,
        ) else {
            stats.refused(StreamRefusal::NoMatch);
            debug!(stream_id = %snapshot.id, peer = %conn.record.peer,
                   server_name = ?parsed.server_name, "ClientHello matches no rule");
            return Err(StreamEndReason::Refused(StreamRefusal::NoMatch));
        };
        if parsed.server_name.is_none() {
            stats.no_sni_matched();
        }
        self.shared
            .counters
            .rule(&snapshot.id, &rule.name)
            .matched();
        if let Some(tls) = conn.tls_record() {
            tls.rule = Some(rule.name.clone());
        }
        Ok(rule.name.clone())
    }

    /// The terminating handshake on `client` (Story 12.4 D-f): the
    /// hello's buffer replayed to rustls on its rule's config, complete
    /// by its deadline; then the server name rustls read must be the one
    /// the rule was chosen by, and a stream that verifies client
    /// certificates must admit the client's. Any failure ends the
    /// connection refused.
    async fn terminate<'c>(
        &self,
        client: &'c mut TcpStream,
        conn: &mut Conn,
        snapshot: &Stream,
        stats: &StreamStats,
        configs: Option<&Result<TerminateConfigs, String>>,
        hello: Hello,
    ) -> Result<ServerTlsStream<Rewind<&'c mut TcpStream>>, StreamEndReason> {
        let Some(Ok(configs)) = configs else {
            return Err(handshake_refused(
                stats,
                snapshot,
                HandshakeOutcome::TlsHandshake,
            ));
        };
        let local_ip = conn.record.local.ip();
        let resolver = &self.tls.parts.resolver;
        let no_certificate = match &hello.parsed.server_name {
            Some(name) => !resolver.serves_server_name(name),
            None => !resolver.serves_local_ip(local_ip),
        };
        // The configs were built from this snapshot's rules, the matched
        // one among them.
        let Some(config) = configs.config(&hello.rule, local_ip) else {
            return Err(handshake_refused(
                stats,
                snapshot,
                HandshakeOutcome::TlsHandshake,
            ));
        };
        let Hello {
            buf,
            parsed,
            deadline,
            ..
        } = hello;
        let accepted = guarded(
            &mut conn.tracked,
            conn.total,
            tokio::time::timeout_at(deadline, server::accept(config, Rewind::new(buf, client))),
        )
        .await;
        let tls = match accepted {
            Err(reason) => return Err(reason),
            Ok(handshake) => match handshake.unwrap_or(Err(HandshakeOutcome::TlsHandshake)) {
                Ok(tls) => tls,
                Err(_) if no_certificate => {
                    return Err(handshake_refused(
                        stats,
                        snapshot,
                        HandshakeOutcome::NoCertificate,
                    ))
                }
                Err(outcome) => return Err(handshake_refused(stats, snapshot, outcome)),
            },
        };
        stats.handshake(HandshakeOutcome::Ok);
        let (_, connection) = tls.get_ref();
        let read_by_rustls = connection
            .server_name()
            .map(|name| canonical_hostname(name).into_owned());
        if read_by_rustls != parsed.server_name {
            stats.sni_mismatch();
            stats.refused(StreamRefusal::InvalidClientHello);
            debug!(stream_id = %snapshot.id, parsed = ?parsed.server_name,
                   rustls = ?read_by_rustls,
                   "the two ClientHello readers disagree on the server name");
            return Err(StreamEndReason::Refused(StreamRefusal::InvalidClientHello));
        }
        let client_auth = snapshot
            .tls_terminate
            .as_ref()
            .and_then(|terminate| terminate.client_auth.as_ref());
        let negotiated = connection.alpn_protocol().map(<[u8]>::to_vec);
        // `None` on a stream that does not verify: its row says null
        // there, not `absent` (Story 12.9 D-a).
        let certificate = match client_auth {
            None => None,
            Some(auth) => match client_auth::admit(auth, connection.peer_certificates()) {
                Some(outcome) => Some(outcome),
                None => {
                    stats.refused(StreamRefusal::ClientCertificate);
                    debug!(stream_id = %snapshot.id, peer = %conn.record.peer,
                           "client certificate organization not admitted");
                    return Err(StreamEndReason::Refused(StreamRefusal::ClientCertificate));
                }
            },
        };
        if let Some(record) = conn.tls_record() {
            record.negotiated_alpn = negotiated;
            record.client_certificate = certificate;
        }
        Ok(tls)
    }

    /// Read the ClientHello into the [`CLIENTHELLO_BUFFER`], `leftover`
    /// (the PROXY read's) first, complete by `deadline`.
    async fn read_client_hello(
        &self,
        live: &mut Live,
        leftover: Vec<u8>,
        deadline: Instant,
        classify: bool,
    ) -> Result<(Vec<u8>, Parsed), StreamEndReason> {
        let snapshot = Arc::clone(live.conn.tracked.snapshot());
        let stats = self.shared.counters.stream(&snapshot.id);
        let mut buf = vec![0u8; CLIENTHELLO_BUFFER];
        buf[..leftover.len()].copy_from_slice(&leftover);
        let mut filled = leftover.len();
        loop {
            match parse(&buf[..filled]) {
                Ok(parsed) => {
                    stats.clienthello(ClientHelloOutcome::Parsed);
                    if parsed.ech_offered {
                        stats.ech_offered();
                    }
                    if let Some(tls) = live.conn.tls_record() {
                        tls.server_name = parsed.server_name.clone();
                        tls.offered_alpn = parsed.alpn.clone();
                        tls.ech_offered = parsed.ech_offered;
                    }
                    buf.truncate(filled);
                    return Ok((buf, parsed));
                }
                Err(ClientHelloError::NeedMore) => {}
                Err(ClientHelloError::Invalid(kind)) => {
                    // An untrusted peer on an accepting stream opening
                    // with a PROXY signature is refused as such, as on a
                    // stream without TLS.
                    let prefix = if classify {
                        classify_prefix(&buf[..filled])
                    } else {
                        Prefix::NotProxy
                    };
                    match prefix {
                        Prefix::V1 | Prefix::V2 => {
                            stats.proxy_header(ProxyHeaderOutcome::RefusedUntrustedPeer);
                            return Err(StreamEndReason::ProxyHeaderInvalid);
                        }
                        Prefix::NeedMore => {}
                        Prefix::NotProxy => {
                            stats.clienthello(if kind == InvalidClientHello::Oversized {
                                ClientHelloOutcome::Oversized
                            } else {
                                ClientHelloOutcome::Invalid
                            });
                            stats.refused(StreamRefusal::InvalidClientHello);
                            debug!(stream_id = %snapshot.id, peer = %live.conn.record.peer,
                                   kind = kind.as_str(), "ClientHello refused");
                            return Err(StreamEndReason::Refused(
                                StreamRefusal::InvalidClientHello,
                            ));
                        }
                    }
                }
            }
            // A full buffer cannot be `NeedMore` (the reader refuses a
            // hello that would not fit); reading into no room gives 0,
            // which ends the connection as a close.
            let read = guarded(
                &mut live.conn.tracked,
                live.conn.total,
                tokio::time::timeout_at(deadline, live.client.read(&mut buf[filled..])),
            )
            .await;
            match read {
                Err(reason) => return Err(reason),
                Ok(Err(_elapsed)) => {
                    stats.clienthello(ClientHelloOutcome::Timeout);
                    return Err(StreamEndReason::ClienthelloTimeout);
                }
                Ok(Ok(Ok(0))) => return Err(StreamEndReason::ClientClose),
                // A reset or another error before the hello is complete:
                // the client's end, logged since nothing else says why.
                Ok(Ok(Err(e))) => {
                    debug!(stream_id = %snapshot.id, peer = %live.conn.record.peer,
                           error = %e, "ClientHello read failed");
                    return Err(StreamEndReason::ClientClose);
                }
                Ok(Ok(Ok(n))) => filled += n,
            }
        }
    }

    /// Phase 2 past the PROXY read on a detect stream (Story 12.15): the
    /// client's first bytes, `leftover` first, read into the
    /// [`CLIENTHELLO_BUFFER`] until [`detect::decide`] routes them or
    /// refuses them, or, for a client still silent `after_ms` past the
    /// PROXY read, its stream's `silent_client` rule. Everything ends by
    /// `deadline`, else `detection_timeout`. `classify`: an untrusted
    /// peer of a stream that accepts PROXY headers opening with a PROXY
    /// signature is refused as such, as on every other stream.
    async fn read_detection(
        &self,
        live: &mut Live,
        snapshot: &Stream,
        stats: &StreamStats,
        leftover: Vec<u8>,
        deadline: Instant,
        classify: bool,
    ) -> Result<Detected, StreamEndReason> {
        let mut buf = vec![0u8; CLIENTHELLO_BUFFER];
        buf[..leftover.len()].copy_from_slice(&leftover);
        let mut filled = leftover.len();
        let peer = live.conn.record.peer;
        // Silence counts from here, past a trusted peer's PROXY header, so
        // the header's own time never eats into `after_ms`; the read
        // deadline still bounds it.
        let listening_since = Instant::now();
        let silent = detect::silent_client_rule(&snapshot.match_rules).map(|(rule, after_ms)| {
            (
                rule,
                listening_since + Duration::from_millis(u64::from(after_ms)),
            )
        });
        loop {
            let detection = detect::decide(&snapshot.match_rules, &buf[..filled], buf.len());
            let decided = !matches!(detection, Detection::NeedMore | Detection::NoMatch);
            let prefix = if classify && !decided {
                classify_prefix(&buf[..filled])
            } else {
                Prefix::NotProxy
            };
            match prefix {
                Prefix::V1 | Prefix::V2 => {
                    stats.proxy_header(ProxyHeaderOutcome::RefusedUntrustedPeer);
                    return Err(StreamEndReason::ProxyHeaderInvalid);
                }
                Prefix::NeedMore | Prefix::NotProxy => {}
            }
            let refused = |why: &str| {
                stats.refused(StreamRefusal::NoMatch);
                debug!(stream_id = %snapshot.id, %peer, read = filled, why,
                       "detection refused the client's first bytes");
                Err(StreamEndReason::Refused(StreamRefusal::NoMatch))
            };
            let (rule, server_name) = match detection {
                Detection::NeedMore => (None, None),
                Detection::NoMatch if prefix == Prefix::NeedMore && filled < buf.len() => {
                    (None, None)
                }
                Detection::NoMatch => return refused("no rule matches"),
                Detection::Protocol(rule) => (Some(rule), None),
                Detection::Tls { parsed, rule } => {
                    stats.clienthello(ClientHelloOutcome::Parsed);
                    if parsed.ech_offered {
                        stats.ech_offered();
                    }
                    if let Some(tls) = live.conn.tls_record() {
                        tls.server_name = parsed.server_name.clone();
                        tls.offered_alpn = parsed.alpn.clone();
                        tls.ech_offered = parsed.ech_offered;
                    }
                    let Some(rule) = rule else {
                        return refused("a ClientHello no TLS rule matches");
                    };
                    if parsed.server_name.is_none() {
                        stats.no_sni_matched();
                    }
                    (Some(rule), parsed.server_name)
                }
            };
            if let Some(rule) = rule {
                buf.truncate(filled);
                return Ok(self.detected(&mut live.conn, snapshot, rule, buf, server_name));
            }

            let silent_at = silent.filter(|_| filled == 0).map(|(_, at)| at);
            let room = &mut buf[filled..];
            let client = &mut live.client;
            let read = guarded(&mut live.conn.tracked, live.conn.total, async move {
                tokio::select! {
                    biased;
                    read = tokio::time::timeout_at(deadline, client.read(room)) => Some(read),
                    () = sleep_until_opt(silent_at) => None,
                }
            })
            .await;
            match read {
                Err(reason) => return Err(reason),
                Ok(None) => {
                    // Only a stream with a silent rule arms the timer.
                    let Some((rule, _)) = silent else {
                        return Err(StreamEndReason::DetectionTimeout);
                    };
                    stats.silent_client_matched();
                    return Ok(self.detected(&mut live.conn, snapshot, rule, Vec::new(), None));
                }
                Ok(Some(Err(_elapsed))) => return Err(StreamEndReason::DetectionTimeout),
                Ok(Some(Ok(Ok(0)))) => return Err(StreamEndReason::ClientClose),
                // A reset or another error before detection decided: the
                // client's end, logged since nothing else says why.
                Ok(Some(Ok(Err(e)))) => {
                    debug!(stream_id = %snapshot.id, %peer, error = %e,
                           "detection read failed");
                    return Err(StreamEndReason::ClientClose);
                }
                Ok(Some(Ok(Ok(n)))) => filled += n,
            }
        }
    }

    /// The connection routed by `rule` of a detect stream, counted and
    /// written to the record: the rule in the TLS record, its kind as
    /// the detected protocol.
    fn detected(
        &self,
        conn: &mut Conn,
        snapshot: &Stream,
        rule: &StreamMatchRule,
        buf: Vec<u8>,
        server_name: Option<String>,
    ) -> Detected {
        self.shared
            .counters
            .rule(&snapshot.id, &rule.name)
            .matched();
        if let Some(tls) = conn.tls_record() {
            tls.rule = Some(rule.name.clone());
        }
        conn.record.detected_protocol = Some(rule.matcher.kind().as_str().to_string());
        Detected {
            buf,
            rule: rule.name.clone(),
            server_name,
        }
    }

    /// Phases 3 and 4 for a connection whose client side is the TLS
    /// stream Lorica terminated.
    async fn connect_and_forward<C>(
        &self,
        client: &mut C,
        conn: &mut Conn,
        snapshot: &Arc<Stream>,
        stats: &Arc<StreamStats>,
        route: Route<'_>,
    ) -> StreamEndReason
    where
        C: AsyncRead + AsyncWrite + Unpin,
    {
        match self.connect_backend(conn, snapshot, stats, route).await {
            Ok(linked) => {
                self.forward_linked(client, linked, conn, snapshot, stats)
                    .await
            }
            Err(reason) => reason,
        }
    }

    /// Phase 3 for a connection whose client side is the plain socket;
    /// phase 4 too when Lorica originates TLS to the backend, otherwise
    /// [`Phase::Forward`].
    async fn connect_plain(
        &self,
        live: &mut Live,
        snapshot: &Arc<Stream>,
        stats: &Arc<StreamStats>,
        route: Route<'_>,
    ) -> Phase {
        let linked = match self
            .connect_backend(&mut live.conn, snapshot, stats, route)
            .await
        {
            Ok(linked) => linked,
            Err(reason) => return Phase::Ended(reason),
        };
        let Linked {
            hold,
            link,
            upstream,
            preamble,
            classify,
        } = linked;
        match upstream {
            Upstream::Plain(backend) => {
                let forwarder = Forwarder::new(
                    snapshot,
                    live.conn.accepted_at,
                    preamble,
                    classify,
                    Arc::clone(stats),
                )
                .counting_link(link);
                Phase::Forward(Box::new(PlainLinked {
                    hold,
                    backend,
                    forwarder,
                }))
            }
            upstream => {
                let linked = Linked {
                    hold,
                    link,
                    upstream,
                    preamble,
                    classify,
                };
                Phase::Ended(
                    self.forward_linked(&mut live.client, linked, &mut live.conn, snapshot, stats)
                        .await,
                )
            }
        }
    }

    /// Phase 4 over `client` and `linked`'s backend side, in a loop that
    /// never parks: one side at least is TLS.
    async fn forward_linked<C>(
        &self,
        client: &mut C,
        linked: Linked,
        conn: &mut Conn,
        snapshot: &Arc<Stream>,
        stats: &Arc<StreamStats>,
    ) -> StreamEndReason
    where
        C: AsyncRead + AsyncWrite + Unpin,
    {
        let Linked {
            hold,
            link,
            mut upstream,
            preamble,
            classify,
        } = linked;
        let mut forwarder = Forwarder::new(
            snapshot,
            conn.accepted_at,
            preamble,
            classify,
            Arc::clone(stats),
        )
        .counting_link(link);
        let reason = forwarder
            .run(client, &mut upstream, &mut conn.tracked)
            .await;
        conn.count_forwarded(&forwarder);
        close(upstream.socket());
        self.backend_released(snapshot, &hold);
        reason
    }

    /// Phase 3: connect, then the PROXY header to the backend.
    async fn connect_backend(
        &self,
        conn: &mut Conn,
        snapshot: &Arc<Stream>,
        stats: &Arc<StreamStats>,
        route: Route<'_>,
    ) -> Result<Linked, StreamEndReason> {
        // Phase 2 is over: its pending slot goes back before the connect,
        // whose own bound is the connect timeout.
        conn.admitted.end_pending();
        let backend_caps = conn.admitted.worker_caps();
        let proxy_header = ProxyHeaderTo {
            mode: snapshot.proxy_protocol_send,
            client: conn.record.client,
            destination: route.destination,
        };
        let upstream_tls = snapshot
            .upstream_tls
            .as_ref()
            .map(|settings| UpstreamAttempt {
                settings,
                config: route
                    .upstream
                    .clone()
                    .unwrap_or(Err("the stream's upstream TLS has no config")),
                client_sni: route.client_sni,
            });

        // Phase 3: connect.
        let request = Request {
            stream: snapshot,
            table: &conn.table,
            listen_port: conn.record.local.port(),
            client: conn.record.client.ip(),
            transparent_from: conn.transparent_from(snapshot, stats),
            accepted_at: conn.accepted_at.into_std(),
            bound: &conn.bound_ports,
            stats,
            rule: route.rule,
            upstream_tls,
            proxy_header,
            backend_caps: backend_caps.as_ref(),
        };
        let mut attempts = 0;
        let connect_started = Instant::now();
        let connected = guarded(
            &mut conn.tracked,
            conn.total,
            self.shared.connect(&request, &mut attempts),
        )
        .await;
        conn.record.attempts = attempts;
        let Connected {
            backend,
            address,
            socket: mut upstream,
            latency,
            backend_slot,
            hairpin,
        } = match connected {
            Err(reason) => return Err(reason),
            Ok(Err(reason)) => {
                if let Some(outcome) = ConnectOutcome::for_unconnected(reason) {
                    self.observer
                        .connect_outcome(&snapshot.id, StreamProtocol::Tcp, outcome);
                }
                return Err(reason);
            }
            Ok(Ok(connected)) => connected,
        };
        self.observer.connect_outcome(
            &snapshot.id,
            StreamProtocol::Tcp,
            ConnectOutcome::Connected {
                latency: connect_started.elapsed(),
            },
        );
        conn.tracked.set_backend(&backend.id);
        conn.record.backend_id = Some(backend.id.clone());
        conn.record.backend_address = Some(address);
        conn.record.connected_at = Some(Utc::now());
        self.shared
            .selector
            .connected(&snapshot.id, &backend, address, latency);
        let link = self.shared.counters.link(&snapshot.id, &backend.id);
        let hold = BackendHold {
            _link_active: link.connected(latency),
            backend,
            address,
            hairpin,
            _slot: backend_slot,
        };

        // The PROXY header goes first, in plaintext. Committed: a failure
        // here is the backend's close, never a retry. With upstream TLS
        // the attempt already sent it, before its handshake.
        let header = (!upstream.is_tls())
            .then(|| proxy_header.encode(hairpin))
            .flatten();
        let sent = match header {
            Some(header) => {
                match guarded(&mut conn.tracked, conn.total, upstream.write_all(&header)).await {
                    Err(reason) => Err(reason),
                    Ok(Err(_)) => Err(StreamEndReason::BackendClose),
                    Ok(Ok(())) => Ok(()),
                }
            }
            None => Ok(()),
        };

        if let Err(reason) = sent {
            close(upstream.socket());
            self.backend_released(snapshot, &hold);
            return Err(reason);
        }
        Ok(Linked {
            hold,
            link,
            upstream,
            preamble: route.preamble,
            classify: route.classify,
        })
    }
}

/// The `TCP_CONNECTION` frame of `conn` as `forwarder` stands, its
/// counters already counted; `None` when the state cannot cross.
fn park_frame(conn: &Conn, forwarder: &Forwarder) -> Option<Vec<u8>> {
    let state = TcpConnectionState {
        hops: conn.hops,
        record: conn.record.clone(),
        forward: forwarder.snapshot()?,
    };
    match Frame::TcpConnection(Box::new(state)).encode() {
        Ok(frame) => Some(frame),
        Err(e) => {
            debug!(stream_id = %conn.record.stream_id, error = %e,
                   "connection state does not fit a transfer frame: it drains");
            None
        }
    }
}

/// Count a terminating handshake that failed with `outcome` and end the
/// connection with its refusal.
fn handshake_refused(
    stats: &StreamStats,
    snapshot: &Stream,
    outcome: HandshakeOutcome,
) -> StreamEndReason {
    stats.handshake(outcome);
    let refusal = outcome.refusal().unwrap_or(StreamRefusal::TlsHandshake);
    stats.refused(refusal);
    debug!(stream_id = %snapshot.id, outcome = outcome.as_str(), "TLS handshake refused");
    StreamEndReason::Refused(refusal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    #[test]
    fn a_client_no_connection_can_leave_from_takes_the_node_address() {
        for (class, client) in [
            ("IPv4 unspecified", "0.0.0.0"),
            ("IPv6 unspecified", "::"),
            ("IPv4 loopback", "127.0.0.2"),
            ("IPv6 loopback", "::1"),
            ("IPv4 multicast", "224.0.0.1"),
            ("IPv6 multicast", "ff02::1"),
            ("IPv4 broadcast", "255.255.255.255"),
            ("IPv4-mapped unspecified", "::ffff:0.0.0.0"),
            ("IPv4-mapped loopback", "::ffff:127.0.0.1"),
            ("IPv4-mapped multicast", "::ffff:239.1.2.3"),
            ("IPv4-mapped broadcast", "::ffff:255.255.255.255"),
            ("IPv6 link-local", "fe80::1"),
            ("IPv6 link-local, upper end of fe80::/10", "febf::1"),
        ] {
            assert_eq!(connect_source(ip(client)), None, "{class}: {client}");
        }
    }

    #[test]
    fn a_unicast_client_is_the_source_an_ipv4_mapped_one_unmapped() {
        for (client, source) in [
            ("192.0.2.10", "192.0.2.10"),
            ("2001:db8::10", "2001:db8::10"),
            ("::ffff:198.51.100.7", "198.51.100.7"),
        ] {
            assert_eq!(connect_source(ip(client)), Some(ip(source)), "{client}");
        }
    }
}
