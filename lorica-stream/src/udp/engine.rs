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

//! The UDP engine: the receive loop's synchronous path and the session
//! task.
//!
//! A client datagram, on the receive loop (D-c):
//!
//! 1. **Size**: over `udp.max_datagram_bytes` it is dropped
//!    (`request_oversize`).
//! 2. **Session**: one is open for its key: it is charged to its source
//!    and forwarded (or held while the session opens), and the session
//!    retires at its last request.
//! 3. **Drain**: on a draining binding a datagram that would open a
//!    session is dropped (`binding_draining`, D-m).
//! 4. **Admission**, the sequence of Story 12.6 D-a: the stream's region
//!    (`caps_unavailable` without one), the node's and the stream's
//!    source controls, then on the region the stream's and the source's
//!    open rates with the source's datagram and byte rates in one
//!    charge, then the stream and per-source session caps. A refusal is
//!    counted once, as the refusal, and goes to the refusal log; a
//!    datagram over its source's datagram or byte rate is a drop.
//! 5. **Spawn** the session task with the datagram held.
//!
//! The session task: selection (a link at its `max_active` left out,
//! Story 12.6 D-h) and breaker admission through the seams (D-i), the
//! local check, the upstream socket from `source_addresses` (D-a, D-f),
//! the held datagrams sent; then responses within the bounds of D-b,
//! idle and total timers, ICMP errors, the tracker's close; and at the
//! end the breaker report (an answer or an ICMP error, never a missing
//! response), the record, and the session's counts given back.
//!
//! On a hot upgrade (Story 12.11 D-e) the runtime stops the receive
//! loops, so a session takes no more requests, and its tracker entry
//! drains with `drained_by_upgrade`: at once when its stream's
//! [`Stream::upgrade_policy`] is `close`, otherwise at the drain
//! deadline. Meanwhile it relays the responses it is still owed from its
//! own handle on the slot socket, ends on its bound with its natural
//! reason, or idles out with `drained_by_upgrade`.
//!
//! A live transfer (Story 12.16) takes an open session instead: asked to
//! park, its task takes its state, hands its upstream socket over and
//! waits. Committed, it writes its `Transferred` row and gives back its
//! counts; resumed, it serves on. On the new generation
//! [`DatagramHandler::adopt`] admits the session in this generation's
//! region, holds it until the commit, then sends its datagrams in hand
//! and serves it as any other, from this worker's handle on the same
//! slot socket. [`DatagramHandler::inject`] hands a session the old
//! generation kept the client datagrams the new one read for it.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use lorica_config::listen_ports::ReservedPorts;
use lorica_config::models::{
    backend_address_host, Backend, DatagramDropReason, Stream, StreamEndReason, StreamProtocol,
    StreamProxyProtocol, StreamRefusal, UdpSettings,
};
use lorica_core::protocols::proxy_protocol::encode_v2_dgram;
use lorica_shmem::{now_ns, BackendSlot, NewSessionVerdict, SourceKey, StreamPermit, WorkerCaps};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::session::{
    fits, icmp_kind, rate_limits, send_to_client, upstream_error, Bounds, Carried, Ending,
    Forwarded, Offer, Session, SessionKey, UpstreamError,
};
use super::UPSTREAM_RECEIVE_BUFFER;
use crate::admission::{
    backend_at_cap, claim_backend, open_limits, udp_cap_refusal, AdmissionControl,
};
use crate::counters::{ActiveGuard, ConnectFailureKind, LinkStats, StreamCounters, StreamStats};
use crate::handler::{
    ConnectOutcome, ConnectionObserver, ConnectionRecord, Datagram, DatagramHandler, HandlerFuture,
    RefusalRecord,
};
use crate::listener::with_receive_buffer;
use crate::local::BoundPorts;
use crate::resolver::{LocalExclusions, ResolverCache};
use crate::seams::{Admission, BackendSelector, BreakerGate, SourceGate};
use crate::selection::{
    choose, is_candidate, primaries_or_backups, Eligible, LocalCheck, Rotation,
};
use crate::table::StreamTable;
use crate::tracker::TrackedConnection;
use crate::transfer::{
    instant_at, monotonic_ns, session_key, AdoptedUdp, AnyParked, Decision, ForwardedDatagram,
    Frame, Injection, ParkArm, ParkedUdp, Release, TransferRefusal, UdpSessionKey, UdpSessionState,
};
use crate::{canonical, sleep_until_opt};

/// What the UDP engine is built from: the process's selector, breaker
/// gate, resolver cache and counters, the same ones the TCP engine holds
/// (Story 12.5 Interface edit E3).
pub struct UdpEngineParts {
    /// Backend selection; least connections counts sessions.
    pub selector: Arc<dyn BackendSelector>,
    /// The circuit breaker.
    pub breaker: Arc<dyn BreakerGate>,
    /// Host names and the node's interface addresses.
    pub resolver: Arc<ResolverCache>,
    /// The process's stream counters.
    pub counters: Arc<StreamCounters>,
    /// Where each session's record and each admitted refusal goes.
    pub observer: Arc<dyn ConnectionObserver>,
    /// The node's reserved ports, for the local check; `None` until the
    /// process knows them.
    pub reserved_ports: Option<ReservedPorts>,
    /// The node's source controls (Story 12.6 D-d), shared with the TCP
    /// engine.
    pub source_gate: Arc<dyn SourceGate>,
}

/// The UDP stream engine, a [`DatagramHandler`].
#[derive(Clone)]
pub struct UdpEngine {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for UdpEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpEngine")
            .field("sessions", &self.inner.sessions().len())
            .finish_non_exhaustive()
    }
}

struct Inner {
    selector: Arc<dyn BackendSelector>,
    breaker: Arc<dyn BreakerGate>,
    resolver: Arc<ResolverCache>,
    counters: Arc<StreamCounters>,
    observer: Arc<dyn ConnectionObserver>,
    reserved: Option<ReservedPorts>,
    exclusions: LocalExclusions,
    admission: AdmissionControl,
    /// The turns among `source_addresses` (D-f) and among a backend's
    /// resolved addresses, as TCP keeps them.
    rotation: Rotation,
    /// The sessions taking requests, by key. A retired session leaves it
    /// and lives on in its task for the responses it is owed.
    sessions: Mutex<HashMap<SessionKey, Arc<Session>>>,
}

impl UdpEngine {
    /// An engine over `parts`.
    pub fn new(parts: UdpEngineParts) -> Self {
        UdpEngine {
            inner: Arc::new(Inner {
                selector: parts.selector,
                breaker: parts.breaker,
                resolver: parts.resolver,
                counters: parts.counters,
                admission: AdmissionControl::new(parts.source_gate, Arc::clone(&parts.observer)),
                observer: parts.observer,
                reserved: parts.reserved_ports,
                exclusions: LocalExclusions::default(),
                rotation: Rotation::default(),
                sessions: Mutex::new(HashMap::new()),
            }),
        }
    }
}

impl DatagramHandler for UdpEngine {
    fn handle(&self, datagram: Datagram<'_>) {
        Inner::handle(&self.inner, datagram);
    }

    fn table_changed(&self, table: &StreamTable) {
        let inner = &self.inner;
        inner.resolver.track(table);
        inner.selector.table_changed(table);
        inner.counters.retain(table);
        inner.exclusions.retain(table);
        inner.admission.table_changed(table);
        inner.rotation.retain(table);
    }

    fn adopt(&self, adopted: AdoptedUdp) -> Result<HandlerFuture, TransferRefusal> {
        let held = self.inner.admit_adopted(adopted)?;
        let inner = Arc::clone(&self.inner);
        Ok(Box::pin(async move { inner.serve_adopted(held).await }))
    }

    fn inject(&self, datagram: &ForwardedDatagram) -> Injection {
        self.inner.inject(datagram)
    }

    fn sessions_on(&self, streams: &HashSet<String>) -> Vec<UdpSessionKey> {
        self.inner
            .sessions()
            .values()
            .filter(|session| streams.contains(&session.stream_id))
            .map(|session| UdpSessionKey {
                stream_id: session.stream_id.clone(),
                bind_gen: session.key.bind_gen,
                local: session.key.local,
                client: session.key.client,
            })
            .collect()
    }
}

/// What the session task needs beyond the shared session.
struct SessionTask {
    held: Held,
    /// The client as the slot socket reports it, to answer to.
    client: SocketAddr,
    /// The address the client targeted, on a wildcard socket.
    reply_from: Option<IpAddr>,
    table: Arc<StreamTable>,
    bound_ports: BoundPorts,
    accepted_at: Instant,
}

/// What a session holds to its end, and gives back there.
struct Held {
    session: Arc<Session>,
    tracked: TrackedConnection,
    /// Holds the session's place in the region's counts until the end.
    permit: StreamPermit,
    active: ActiveGuard,
    stats: Arc<StreamStats>,
    /// The slot socket replies leave from. Dropped before `tracked`, so
    /// a draining binding's sockets close once its last session ends.
    slot: Arc<UdpSocket>,
    max_sessions: u64,
    record: ConnectionRecord,
    /// Transfers the session went through before this generation.
    hops: u32,
}

/// An adopted session waiting for its transfer's decision.
struct HeldAdoption {
    session: Arc<Session>,
    tracked: TrackedConnection,
    permit: StreamPermit,
    stats: Arc<StreamStats>,
    slot: Arc<UdpSocket>,
    max_sessions: u64,
    record: ConnectionRecord,
    hops: u32,
    upstream: UdpSocket,
    backend: Arc<Backend>,
    address: SocketAddr,
    backend_slot: Option<BackendSlot>,
    reply_to: SocketAddr,
    reply_from: Option<IpAddr>,
    idle: Duration,
    total: Option<Instant>,
    release: watch::Receiver<Release>,
}

/// How a session's time in this generation ended.
enum Outcome {
    /// It ended here, for this reason.
    Ended(StreamEndReason),
    /// The next generation took it at `at`; `done` once everything is
    /// given back.
    Transferred {
        at: DateTime<Utc>,
        done: oneshot::Sender<()>,
    },
}

/// A served session's backend: its upstream socket, the link it counts
/// on, and what it holds there until it ends or leaves.
struct Linked {
    backend: Arc<Backend>,
    address: SocketAddr,
    socket: Arc<UdpSocket>,
    was_probe: bool,
    link: Arc<LinkStats>,
    _link_active: ActiveGuard,
    _backend_slot: Option<BackendSlot>,
}

/// How a served session stopped being served.
enum Served {
    Ended(StreamEndReason),
    /// A transfer asks it to park.
    ParkRequested,
}

/// A session's backend, once its upstream socket is connected.
struct Opened {
    backend: Arc<Backend>,
    address: SocketAddr,
    socket: Arc<UdpSocket>,
    was_probe: bool,
    /// The session's place on its link's `max_active`, if the link has
    /// one; held to the end of the session.
    _backend_slot: Option<BackendSlot>,
}

/// Why an upstream socket was not opened.
enum OpenError {
    /// No socket: nothing about the backend.
    Socket(io::Error),
    /// No source address of the stream could be bound.
    SourceBind(io::Error),
    /// The connect itself failed (no route): the backend's failure.
    Connect(io::Error),
}

impl Inner {
    fn sessions(&self) -> MutexGuard<'_, HashMap<SessionKey, Arc<Session>>> {
        // Each critical section is one map operation.
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Remove `session` from the key map, if it is still the one there.
    fn forget(&self, session: &Arc<Session>) {
        let mut sessions = self.sessions();
        if sessions
            .get(&session.key)
            .is_some_and(|s| Arc::ptr_eq(s, session))
        {
            sessions.remove(&session.key);
        }
    }

    fn handle(self: &Arc<Self>, d: Datagram<'_>) {
        let snapshot = d.snapshot;
        let Some(udp) = snapshot.udp.as_ref() else {
            // Validation keeps every UDP stream's settings; a TCP stream
            // never binds a UDP socket.
            debug!(stream_id = %snapshot.id, "UDP datagram on a stream without udp settings: dropped");
            return;
        };
        let stats = self.counters.stream(&snapshot.id);
        if d.payload.len() > udp.max_datagram_bytes as usize {
            stats.dropped(DatagramDropReason::RequestOversize);
            return;
        }
        let key = SessionKey {
            bind_gen: d.bind_gen,
            local: canonical(d.local),
            client: canonical(d.source),
        };
        let existing = self.sessions().get(&key).cloned();
        if let Some(session) = existing {
            match session.offer(d.payload) {
                Offer::Taken { retired } => {
                    if retired {
                        self.forget(&session);
                    }
                    return;
                }
                Offer::Gone => self.forget(&session),
            }
        }
        if d.draining {
            stats.dropped(DatagramDropReason::BindingDraining);
            return;
        }
        self.open_session(&d, udp, key, stats);
    }

    /// Admit and start a session for `d`, or count why not.
    fn open_session(
        self: &Arc<Self>,
        d: &Datagram<'_>,
        udp: &UdpSettings,
        key: SessionKey,
        stats: Arc<StreamStats>,
    ) {
        let snapshot = d.snapshot;
        // A flood is refused here datagram by datagram: the row is built
        // only for the refusal the log writes.
        let refuse = |refusal: StreamRefusal| {
            stats.refused(refusal);
            self.admission.report_with(snapshot, refusal, || {
                RefusalRecord::new(
                    snapshot,
                    StreamProtocol::Udp,
                    key.local.port(),
                    key.client,
                    refusal,
                )
            });
        };
        let Some(caps) = d.caps.get(&snapshot.id) else {
            // The supervisor sends `caps` before a stream's first `attach`
            // (D-d), so this is a stream whose region has not arrived.
            refuse(StreamRefusal::CapsUnavailable);
            return;
        };
        let header = proxy_header(snapshot, key);
        if !fits(header.as_deref(), d.payload.len()) {
            stats.dropped(DatagramDropReason::RequestOversize);
            return;
        }
        let client = key.client.ip();
        if let Err(refusal) = self.admission.judge(snapshot, &stats, client) {
            refuse(refusal);
            return;
        }
        let source = SourceKey::of(client);
        let limits = rate_limits(udp);
        let current = caps.current();
        let region = current.region();
        let charged = region.charge_new_session(
            source,
            d.payload.len() as u64,
            limits,
            open_limits(snapshot),
            now_ns(),
        );
        match charged {
            NewSessionVerdict::Allowed => {}
            NewSessionVerdict::OpenRate => return refuse(StreamRefusal::OpenRate),
            NewSessionVerdict::SourceOpenRate => return refuse(StreamRefusal::SourceOpenRate),
            NewSessionVerdict::DatagramRate => {
                stats.dropped(DatagramDropReason::SourceDatagramRate);
                return;
            }
            NewSessionVerdict::ByteRate => {
                stats.dropped(DatagramDropReason::SourceByteRate);
                return;
            }
            NewSessionVerdict::TableFull => return refuse(StreamRefusal::SessionTableFull),
        }
        let max_sessions = u64::from(udp.max_sessions);
        let admitted = current
            .admit_stream(caps.stream_cap_left(max_sessions), false, 0)
            .and_then(|permit| {
                permit.admit_source(
                    source,
                    u64::from(udp.effective_source_session_cap()),
                    u64::MAX,
                )
            });
        let permit = match admitted {
            Ok(permit) => permit,
            Err(refusal) => {
                let refusal = udp_cap_refusal(refusal);
                refuse(refusal);
                if refusal == StreamRefusal::SessionCap && stats.session_cap_refused() {
                    info!(stream_id = %snapshot.id, stream = %snapshot.name, max_sessions,
                          "UDP stream reached its session ceiling on this node");
                }
                return;
            }
        };
        stats.sessions_held(
            caps.retired_sessions().saturating_add(region.total()),
            max_sessions,
        );

        let session = Arc::new(Session::new(
            snapshot.id.clone(),
            key,
            Bounds::of(udp),
            header,
            Arc::clone(region),
            source,
            limits,
            Arc::clone(&stats),
            d.payload,
        ));
        if !session.retired() {
            self.sessions().insert(key, Arc::clone(&session));
        }
        let reply_from = d.wildcard.then_some(d.local.ip());
        let tracked = d.tracker.register(d.bind_gen, Arc::clone(snapshot));
        let record = ConnectionRecord::accepted(
            snapshot,
            StreamProtocol::Udp,
            key.bind_gen,
            key.client,
            key.local,
            Utc::now(),
        );
        let task = SessionTask {
            held: Held {
                session,
                tracked,
                permit,
                active: stats.accept(),
                stats,
                slot: Arc::clone(d.socket),
                max_sessions,
                record,
                hops: 0,
            },
            client: d.source,
            reply_from,
            table: Arc::clone(d.table),
            bound_ports: d.bound_ports.clone(),
            accepted_at: Instant::now(),
        };
        tokio::spawn(Arc::clone(self).run(task));
    }

    async fn run(self: Arc<Self>, task: SessionTask) {
        let SessionTask {
            mut held,
            client,
            reply_from,
            table,
            bound_ports,
            accepted_at,
        } = task;
        let snapshot = Arc::clone(held.tracked.snapshot());
        let total = snapshot
            .total_timeout_s
            .map(|s| accepted_at + Duration::from_secs(u64::from(s)));

        let backend_caps = held.permit.region().worker(held.permit.slot());
        let key = held.session.key;
        let opening = tokio::select! {
            biased;
            reason = held.tracked.closed() => Err(reason),
            _ = sleep_until_opt(total) => Err(StreamEndReason::TotalTimeout),
            opened = self.open(&snapshot, &table, &bound_ports, &held.stats, key, accepted_at, backend_caps.as_ref()) => opened,
        };
        let outcome = match opening {
            Err(reason) => {
                if let Some(outcome) = ConnectOutcome::for_unconnected(reason) {
                    self.observer
                        .connect_outcome(&snapshot.id, StreamProtocol::Udp, outcome);
                }
                Outcome::Ended(reason)
            }
            Ok(opened) => {
                let Opened {
                    backend,
                    address,
                    socket,
                    was_probe,
                    _backend_slot,
                } = opened;
                held.tracked.set_backend(&backend.id);
                let record = &mut held.record;
                record.backend_id = Some(backend.id.clone());
                record.backend_address = Some(address);
                record.attempts = 1;
                record.connected_at = Some(Utc::now());
                self.selector
                    .connected(&snapshot.id, &backend, address, Duration::ZERO);
                let link = self.counters.link(&snapshot.id, &backend.id);
                let linked = Linked {
                    _link_active: link.session_opened(),
                    backend,
                    address,
                    socket,
                    was_probe,
                    link,
                    _backend_slot,
                };
                held.session.counting_link(Arc::clone(&linked.link));
                held.session.opened(&linked.socket);
                let serving = Serving {
                    session: &held.session,
                    stream_id: &snapshot.id,
                    slot: &held.slot,
                    client,
                    reply_from,
                    idle: Duration::from_secs(u64::from(snapshot.idle_timeout_s)),
                    total,
                };
                self.forward(&serving, &mut held.tracked, linked, &held.record, held.hops)
                    .await
            }
        };
        self.finish(held, outcome);
    }

    /// A session's end in this generation: its key forgotten, its counts
    /// given back, then its record handed over, the session's own one or
    /// its `Transferred` row.
    fn finish(&self, held: Held, outcome: Outcome) {
        let Held {
            session,
            tracked,
            permit,
            active,
            stats,
            slot,
            max_sessions,
            mut record,
            hops: _,
        } = held;
        session.end();
        self.forget(&session);
        drop(slot);
        count_forwarded(&mut record, session.forwarded());
        let region = Arc::clone(session.region());
        match outcome {
            Outcome::Ended(natural) => {
                drop(permit);
                stats.sessions_held(region.total(), max_sessions);
                // The record is handed over before the entry leaves the
                // tracker (Story 12.9 D-k): a drain waiting for an empty
                // tracker then never stops with a row still in flight.
                tracked.finish(natural, |reason| {
                    stats.ended(reason.kind());
                    drop(active);
                    record.end(reason);
                    // A refused session is a row through the refusal log,
                    // not a record (Story 12.6 D-j).
                    self.admission.ended(record);
                });
            }
            Outcome::Transferred { at, done } => {
                // No end is counted: the generation that ends it does.
                drop(active);
                record.ended_at = at;
                tracked.finish_transferred(|| self.observer.transferred(&record));
                drop(permit);
                stats.sessions_held(region.total(), max_sessions);
                // The batch may have stopped waiting; everything is given
                // back either way.
                let _ = done.send(());
            }
        }
    }

    /// Serve a session on `linked` until it ends here or transfers.
    /// Asked to park, it declines when it cannot cross (still holding
    /// datagrams of its opening, or with its end decided), otherwise it
    /// claims the park, unless the deadline took it first, hands its
    /// upstream socket over with its frame, and waits for the decision.
    async fn forward(
        &self,
        s: &Serving<'_>,
        tracked: &mut TrackedConnection,
        mut linked: Linked,
        record: &ConnectionRecord,
        hops: u32,
    ) -> Outcome {
        let arm = tracked.arm_park();
        let outcome = loop {
            if let Served::Ended(reason) = self.serve(s, &linked, tracked, &arm).await {
                break Outcome::Ended(reason);
            }
            let Some(frame) = park_frame(s, record, hops) else {
                arm.decline();
                continue;
            };
            if !arm.claim() {
                continue;
            }
            s.session.park();
            // The session gave its handle up; nothing else holds one.
            let socket = match Arc::try_unwrap(linked.socket) {
                Ok(socket) => socket,
                Err(socket) => {
                    arm.abandon();
                    s.session.reopen(&socket);
                    linked.socket = socket;
                    continue;
                }
            };
            let socket = match socket.into_std() {
                Ok(socket) => socket,
                Err(e) => {
                    warn!(stream_id = %s.stream_id, error = %e,
                          "UDP session socket not deregistered: no transfer");
                    break Outcome::Ended(StreamEndReason::DrainedByUpgrade);
                }
            };
            let (decided, decision) = oneshot::channel();
            let key = s.session.key;
            arm.hand_off(AnyParked::Udp(
                ParkedUdp::new(s.stream_id.to_string(), frame, socket, decided).of_session(
                    UdpSessionKey {
                        stream_id: s.stream_id.to_string(),
                        bind_gen: key.bind_gen,
                        local: key.local,
                        client: key.client,
                    },
                ),
            ));
            match decision.await {
                Ok(Decision::Resume(socket)) => {
                    arm.resumed();
                    match UdpSocket::from_std(socket) {
                        Ok(socket) => {
                            let socket = Arc::new(socket);
                            s.session.reopen(&socket);
                            linked.socket = socket;
                        }
                        Err(e) => {
                            warn!(stream_id = %s.stream_id, error = %e,
                                  "resumed UDP session socket not registered: session lost");
                            break Outcome::Ended(StreamEndReason::DrainedByUpgrade);
                        }
                    }
                }
                Ok(Decision::Commit { at, done }) => break Outcome::Transferred { at, done },
                // The parked item always answers, resuming when dropped
                // undecided; were it lost with its socket, the session is
                // gone.
                Err(_) => break Outcome::Ended(StreamEndReason::DrainedByUpgrade),
            }
        };
        self.selector
            .closed(s.stream_id, &linked.backend, linked.address);
        outcome
    }

    /// Admit a session the previous generation transferred, before
    /// `READY`: its stream's UDP settings and its backend still linked,
    /// then this generation's region admits it (stream and source session
    /// caps, no rate charged) and the link's slot is claimed. The session
    /// takes its key now, so a datagram of its client is never a new
    /// session's.
    fn admit_adopted(&self, adopted: AdoptedUdp) -> Result<HeldAdoption, TransferRefusal> {
        let AdoptedUdp {
            state,
            upstream,
            slot,
            tracked,
            table,
            caps,
            release,
        } = adopted;
        let snapshot = Arc::clone(tracked.snapshot());
        let udp = snapshot.udp.as_ref().ok_or(TransferRefusal::NotEligible)?;
        let UdpSessionState {
            hops,
            record,
            reply_to,
            reply_from,
            slot: _,
            taken,
            received,
            retired,
            idle_timeout,
            total_deadline_ns,
            last_activity_ns,
            in_hand,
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
        let caps = caps
            .get(&snapshot.id)
            .ok_or(TransferRefusal::Caps(StreamRefusal::CapsUnavailable))?;
        let key = SessionKey {
            bind_gen: record.bind_gen,
            local: canonical(record.local),
            client: canonical(record.client),
        };
        let source = SourceKey::of(key.client.ip());
        let max_sessions = u64::from(udp.max_sessions);
        let current = caps.current();
        let region = current.region();
        let permit = current
            .admit_stream(caps.stream_cap_left(max_sessions), false, 0)
            .and_then(|permit| {
                permit.admit_source(
                    source,
                    u64::from(udp.effective_source_session_cap()),
                    u64::MAX,
                )
            })
            .map_err(|refusal| TransferRefusal::Caps(udp_cap_refusal(refusal)))?;
        let backend_slot = claim_backend(permit.region().worker(permit.slot()).as_ref(), link)
            .map_err(|()| TransferRefusal::BackendAtCap)?;
        let stats = self.counters.stream(&snapshot.id);
        stats.sessions_held(
            caps.retired_sessions().saturating_add(region.total()),
            max_sessions,
        );
        let carried = Carried {
            taken,
            received,
            forwarded: Forwarded {
                datagrams_upload: record.datagrams_upload.unwrap_or(0),
                bytes_upload: record.bytes_upload,
                datagrams_download: record.datagrams_download.unwrap_or(0),
                bytes_download: record.bytes_download,
            },
            retired,
            last_activity: instant_at(last_activity_ns),
        };
        let session = Arc::new(Session::adopted(
            snapshot.id.clone(),
            key,
            Bounds::of(udp),
            proxy_header(&snapshot, key),
            Arc::clone(region),
            source,
            rate_limits(udp),
            Arc::clone(&stats),
            carried,
            in_hand.into_iter().map(Vec::into_boxed_slice).collect(),
        ));
        if !retired {
            self.sessions().insert(key, Arc::clone(&session));
        }
        tracked.set_backend(&link.backend.id);
        Ok(HeldAdoption {
            session,
            tracked,
            permit,
            stats,
            slot,
            max_sessions,
            record,
            hops: hops.saturating_add(1),
            upstream,
            backend: Arc::clone(&link.backend),
            address,
            backend_slot,
            reply_to,
            reply_from,
            idle: idle_timeout,
            total: total_deadline_ns.map(instant_at),
            release,
        })
    }

    /// An adopted session's task: nothing until the transfer is decided;
    /// on a commit, its datagrams in hand, then served as any other,
    /// ended here with its cumulative record or transferred again. On an
    /// abort it lets go: no row, its region counts given back, its
    /// upstream socket closed, the old generation serving it again.
    async fn serve_adopted(self: Arc<Self>, adoption: HeldAdoption) {
        let HeldAdoption {
            session,
            tracked,
            permit,
            stats,
            slot,
            max_sessions,
            record,
            hops,
            upstream,
            backend,
            address,
            backend_slot,
            reply_to,
            reply_from,
            idle,
            total,
            mut release,
        } = adoption;
        let committed = release
            .wait_for(|release| *release != Release::Held)
            .await
            .is_ok_and(|release| *release == Release::Commit);
        if !committed {
            // A receive loop may have handed the session a datagram of
            // its client between the abort and here: nothing sends it now,
            // and the old generation, which keeps the session, never sees
            // it.
            let unsent = session.abandon();
            self.forget(&session);
            for _ in 0..unsent {
                stats.dropped(DatagramDropReason::ForwardQueueFull);
            }
            let region = Arc::clone(session.region());
            drop(permit);
            stats.sessions_held(region.total(), max_sessions);
            return;
        }
        let snapshot = Arc::clone(tracked.snapshot());
        let mut held = Held {
            session,
            tracked,
            permit,
            active: stats.adopted(),
            stats,
            slot,
            max_sessions,
            record,
            hops,
        };
        self.selector.adopted(&snapshot.id, &backend, address);
        let link = self.counters.link(&snapshot.id, &backend.id);
        let linked = Linked {
            _link_active: link.adopted(),
            backend,
            address,
            socket: Arc::new(upstream),
            was_probe: false,
            link,
            _backend_slot: backend_slot,
        };
        held.session.counting_link(Arc::clone(&linked.link));
        held.session.opened(&linked.socket);
        let serving = Serving {
            session: &held.session,
            stream_id: &snapshot.id,
            slot: &held.slot,
            client: reply_to,
            reply_from,
            idle,
            total,
        };
        let outcome = self
            .forward(&serving, &mut held.tracked, linked, &held.record, held.hops)
            .await;
        self.finish(held, outcome);
    }

    /// Hand a datagram the next generation read to the session this one
    /// kept for its client, as the receive loop would.
    fn inject(&self, datagram: &ForwardedDatagram) -> Injection {
        let key = session_key(&datagram.key);
        let Some(session) = self.sessions().get(&key).cloned() else {
            return Injection::SessionGone;
        };
        if datagram.payload.len() > session.bounds().max_datagram() {
            self.counters
                .stream(&datagram.key.stream_id)
                .dropped(DatagramDropReason::RequestOversize);
            return Injection::Delivered;
        }
        match session.offer(&datagram.payload) {
            Offer::Taken { retired } => {
                if retired {
                    self.forget(&session);
                }
                Injection::Delivered
            }
            Offer::Gone => {
                self.forget(&session);
                Injection::SessionGone
            }
        }
    }

    /// Select a backend, admit it through the breaker, check it is not a
    /// refused local destination and open the upstream socket. Each
    /// backend is considered once per session; a link at its `max_active`
    /// (counted in `backend_caps`), a `Deny`, a local refusal or no
    /// source address of its family passes over it without opening
    /// anything. Never retried once a socket is connected (D-i). No
    /// candidate left, with a cap among the reasons: `refused(backend_cap)`.
    #[allow(clippy::too_many_arguments)] // one session's whole context, read once
    async fn open(
        &self,
        stream: &Stream,
        table: &StreamTable,
        bound: &BoundPorts,
        stats: &StreamStats,
        key: SessionKey,
        accepted_at: Instant,
        backend_caps: Option<&WorkerCaps>,
    ) -> Result<Opened, StreamEndReason> {
        let mut excluded: HashSet<String> = HashSet::new();
        let mut capped = false;
        loop {
            let eligible = self.eligible(
                stream,
                table,
                key.local.port(),
                &excluded,
                backend_caps,
                &mut capped,
            );
            if eligible.is_empty() {
                if capped {
                    stats.refused(StreamRefusal::BackendCap);
                    return Err(StreamEndReason::Refused(StreamRefusal::BackendCap));
                }
                return Err(StreamEndReason::NoHealthyBackend);
            }
            let index = choose(
                self.selector.as_ref(),
                stream,
                &eligible,
                key.client.ip(),
                accepted_at.into_std(),
            );
            let chosen = &eligible[index];
            let backend = Arc::clone(&chosen.link.backend);
            excluded.insert(backend.id.clone());
            let Ok(backend_slot) = claim_backend(backend_caps, chosen.link) else {
                capped = true;
                debug!(stream_id = %stream.id, backend_id = %backend.id,
                       "backend reached its max_active meanwhile: candidate skipped");
                continue;
            };

            let Some(destinations) = self
                .local_check()
                .destinations(stream, bound, stats, chosen)
            else {
                continue;
            };
            // No transparent UDP stream exists: `Stream::validate` refuses
            // the flag on UDP (Story 12.13).
            let Some((address, sources)) = self.rotation.sources(stream, None, &destinations)
            else {
                stats.source_family_mismatch();
                debug!(stream_id = %stream.id, backend_id = %backend.id,
                       "no source address of the backend's family: candidate skipped");
                continue;
            };
            drop(eligible);

            let admission = self.breaker.admit(&stream.id, &backend).await;
            if admission == Admission::Deny {
                stats.breaker_denied();
                continue;
            }
            let was_probe = admission == Admission::AllowProbe;
            return match open_upstream(address, &sources) {
                Ok(socket) => Ok(Opened {
                    backend,
                    address,
                    socket: Arc::new(socket),
                    was_probe,
                    _backend_slot: backend_slot,
                }),
                Err(OpenError::Socket(e)) => {
                    warn!(stream_id = %stream.id, backend_id = %backend.id, %address, error = %e,
                          "UDP session socket not opened");
                    Err(StreamEndReason::ConnectFailed)
                }
                Err(OpenError::SourceBind(e)) => {
                    stats.source_bind_failed();
                    warn!(stream_id = %stream.id, backend_id = %backend.id, %address,
                          sources = ?sources, error = %e,
                          "no source address of the UDP stream could be bound");
                    Err(StreamEndReason::ConnectFailed)
                }
                Err(OpenError::Connect(e)) => {
                    let kind = icmp_kind(&e).unwrap_or(ConnectFailureKind::Unreachable);
                    self.counters
                        .link(&stream.id, &backend.id)
                        .connect_failed(kind);
                    self.breaker
                        .record(&stream.id, &backend, false, was_probe)
                        .await;
                    debug!(stream_id = %stream.id, backend_id = %backend.id, %address,
                           error = %e, "UDP session socket not connected");
                    Err(StreamEndReason::ConnectFailed)
                }
            };
        }
    }

    /// The candidates of a session: linked, not passed over yet, not
    /// down, in the normal lifecycle, below its link's `max_active` (one
    /// at it sets `capped`), with an address known now (a name not
    /// resolved yet waits for the resolver's schedule, never for this
    /// session), the backups only when no primary is left (12.3 D-f).
    fn eligible<'a>(
        &self,
        stream: &Stream,
        table: &'a StreamTable,
        listen_port: u16,
        excluded: &HashSet<String>,
        backend_caps: Option<&WorkerCaps>,
        capped: &mut bool,
    ) -> Vec<Eligible<'a>> {
        let mut eligible: Vec<Eligible<'a>> = table
            .linked_backends(&stream.id)
            .iter()
            .filter(|link| is_candidate(link, excluded))
            .filter(|link| {
                let at_cap = backend_at_cap(backend_caps, link);
                *capped |= at_cap;
                !at_cap
            })
            .filter_map(|link| {
                let addresses = self
                    .resolver
                    .cached(backend_address_host(&link.backend.address))
                    .filter(|a| !a.is_empty())?;
                Some(Eligible::new(link, addresses, listen_port))
            })
            .collect();
        primaries_or_backups(&mut eligible);
        eligible
    }

    fn local_check(&self) -> LocalCheck<'_> {
        LocalCheck {
            resolver: &self.resolver,
            reserved: self.reserved.as_ref(),
            exclusions: &self.exclusions,
            counters: &self.counters,
            rotation: &self.rotation,
            // `is_https_hairpin` takes TCP streams only.
            https_trust: None,
        }
    }

    /// Forward responses until the session ends or a transfer asks it to
    /// park.
    async fn serve(
        &self,
        s: &Serving<'_>,
        linked: &Linked,
        tracked: &mut TrackedConnection,
        arm: &ParkArm,
    ) -> Served {
        match self.serve_until(s, linked, tracked, arm).await {
            Some(reason) => Served::Ended(reason),
            None => Served::ParkRequested,
        }
    }

    /// [`Inner::serve`]'s loop: `None` when a park is requested.
    async fn serve_until(
        &self,
        s: &Serving<'_>,
        linked: &Linked,
        tracked: &mut TrackedConnection,
        arm: &ParkArm,
    ) -> Option<StreamEndReason> {
        let mut reported = false;
        // One timer each for the session's life, never one per relayed
        // datagram: the idle one fires at the deadline it was armed for
        // and, when activity has moved it since, is re-armed there, so a
        // busy session pays one re-arm per idle window.
        let total = sleep_until_opt(s.total);
        tokio::pin!(total);
        let idle = tokio::time::sleep_until(s.session.last_activity() + s.idle);
        tokio::pin!(idle);
        let socket = &linked.socket;
        loop {
            tokio::select! {
                biased;
                reason = tracked.closed() => return Some(reason),
                _ = &mut total => return Some(StreamEndReason::TotalTimeout),
                _ = s.session.wake.notified() => match s.session.take_pending_end() {
                    Some(Ending::Natural(reason)) => return Some(reason),
                    Some(Ending::Icmp(kind)) => {
                        return Some(self.icmp_end(s, linked, kind, reported).await);
                    }
                    None => {}
                },
                () = arm.requested() => return None,
                _ = &mut idle => {
                    let idle_at = s.session.last_activity() + s.idle;
                    if idle_at <= Instant::now() {
                        if s.session.bounds().expects_responses() && !s.session.received_any() {
                            linked.link.connect_failed(ConnectFailureKind::NoResponse);
                            self.report(s, linked, ConnectOutcome::NoResponse).await;
                        }
                        return Some(idle_end(tracked));
                    }
                    idle.as_mut().reset(idle_at);
                },
                // An ICMP error raises only `EPOLLERR` on a UDP socket,
                // which read readiness alone never sees.
                ready = socket.ready(Interest::READABLE | Interest::ERROR) => {
                    let ready = match ready {
                        Ok(ready) => ready,
                        Err(e) => {
                            debug!(stream_id = %s.stream_id, error = %e,
                                   "UDP session socket readiness failed");
                            return Some(StreamEndReason::BackendClose);
                        }
                    };
                    let error = if ready.is_error() {
                        pending_error(socket)
                    } else {
                        None
                    };
                    let received = match error {
                        Some(e) => Err(e),
                        None if !ready.is_readable() => continue,
                        None => with_receive_buffer(|buf| {
                            let n = socket.try_recv(buf)?;
                            Ok::<_, io::Error>(s.session.on_response(&buf[..n], |payload| {
                                send_to_client(s.slot, payload, s.client, s.reply_from)
                            }))
                        }),
                    };
                    match received {
                        Ok(response) => {
                            if response.first && !reported {
                                reported = true;
                                self.report(s, linked, ConnectOutcome::Answered).await;
                            }
                            if let Some(end) = response.end {
                                return Some(end);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => match upstream_error(&e) {
                            UpstreamError::Icmp(kind) => {
                                return Some(self.icmp_end(s, linked, kind, reported).await);
                            }
                            UpstreamError::PathMtu => {
                                s.session.lost_on_path();
                                debug!(stream_id = %s.stream_id,
                                       "UDP session datagram larger than the path to its backend");
                            }
                            UpstreamError::Fatal => {
                                debug!(stream_id = %s.stream_id, error = %e,
                                       "UDP session receive failed");
                                return Some(StreamEndReason::BackendClose);
                            }
                        },
                    }
                }
            }
        }
    }

    /// An ICMP error from the backend: a failure if nothing came back
    /// before it (`connect_failed`), the backend's close otherwise.
    async fn icmp_end(
        &self,
        s: &Serving<'_>,
        linked: &Linked,
        kind: ConnectFailureKind,
        reported: bool,
    ) -> StreamEndReason {
        if s.session.received_any() {
            return StreamEndReason::BackendClose;
        }
        linked.link.connect_failed(kind);
        if !reported {
            self.report(s, linked, ConnectOutcome::IcmpError).await;
        }
        StreamEndReason::ConnectFailed
    }

    /// The session's connect outcome (Story 12.9 D-g) and its breaker
    /// outcome (D-i as the Phase 1 audit amended it): an answer is a
    /// success, an ICMP error a failure. A missing response is neither,
    /// since whether a datagram is answered is chosen by whoever sends
    /// it; only a half-open probe is answered, as a success, because it
    /// drew no ICMP error and an unreported probe would hold the probe
    /// slot until the supervisor counts it failed.
    async fn report(&self, s: &Serving<'_>, linked: &Linked, outcome: ConnectOutcome) {
        let was_probe = linked.was_probe;
        let success = match outcome {
            ConnectOutcome::Answered => Some(true),
            ConnectOutcome::IcmpError => Some(false),
            ConnectOutcome::NoResponse => was_probe.then_some(true),
            ConnectOutcome::Connected { .. } | ConnectOutcome::NotConnected => None,
        };
        if let Some(success) = success {
            self.breaker
                .record(s.stream_id, &linked.backend, success, was_probe)
                .await;
        }
        self.observer
            .connect_outcome(s.stream_id, StreamProtocol::Udp, outcome);
    }
}

/// How a session that went idle ends: `drained_by_upgrade` once an
/// upgrade drains it (Story 12.11 D-e), since the old generation reads no
/// more of its client's requests and an `idle_timeout` would hide that
/// the upgrade starved it; `idle_timeout` otherwise.
fn idle_end(tracked: &TrackedConnection) -> StreamEndReason {
    match tracked.drain_reason() {
        Some(StreamEndReason::DrainedByUpgrade) => StreamEndReason::DrainedByUpgrade,
        _ => StreamEndReason::IdleTimeout,
    }
}

/// The error pending on `socket` (an ICMP error the kernel queued on the
/// connected socket), read and cleared. `None` when there is none, which
/// also clears tokio's error readiness so the loop does not spin.
fn pending_error(socket: &UdpSocket) -> Option<io::Error> {
    socket
        .try_io(Interest::ERROR, || match socket.take_error() {
            Ok(Some(e)) | Err(e) => Ok(e),
            Ok(None) => Err(io::ErrorKind::WouldBlock.into()),
        })
        .ok()
}

/// A session being served: what [`Inner::serve`] reads beside its
/// backend.
struct Serving<'a> {
    session: &'a Session,
    stream_id: &'a str,
    slot: &'a UdpSocket,
    client: SocketAddr,
    reply_from: Option<IpAddr>,
    idle: Duration,
    total: Option<Instant>,
}

/// The PROXY v2 header a session of `key` sends before each datagram
/// (D-j), encoded once.
fn proxy_header(snapshot: &Stream, key: SessionKey) -> Option<Box<[u8]>> {
    match snapshot.proxy_protocol_send {
        StreamProxyProtocol::V2 => Some(encode_v2_dgram(key.client, key.local).into_boxed_slice()),
        // `v1` is refused on a UDP stream at validation: its text format
        // has no UDP transport.
        StreamProxyProtocol::Off | StreamProxyProtocol::V1 => None,
    }
}

/// `forwarded` as the record's byte and datagram counts.
fn count_forwarded(record: &mut ConnectionRecord, forwarded: Forwarded) {
    record.bytes_upload = forwarded.bytes_upload;
    record.bytes_download = forwarded.bytes_download;
    record.datagrams_upload = Some(forwarded.datagrams_upload);
    record.datagrams_download = Some(forwarded.datagrams_download);
}

/// The `UDP_SESSION` frame of a session asked to park, or `None` when it
/// cannot cross now: not open, its end decided, or its frame past a
/// bound. An open session forwards each client datagram as it takes it,
/// so it crosses with no datagram in hand.
fn park_frame(s: &Serving<'_>, record: &ConnectionRecord, hops: u32) -> Option<Vec<u8>> {
    let carried = s.session.carried()?;
    let slot = s.slot.local_addr().ok()?;
    let mut record = record.clone();
    count_forwarded(&mut record, carried.forwarded);
    let state = UdpSessionState {
        hops,
        record,
        reply_to: s.client,
        reply_from: s.reply_from,
        slot,
        taken: carried.taken,
        received: carried.received,
        retired: carried.retired,
        idle_timeout: s.idle,
        total_deadline_ns: s.total.map(monotonic_ns),
        last_activity_ns: monotonic_ns(carried.last_activity),
        in_hand: Vec::new(),
    };
    Frame::UdpSession(Box::new(state)).encode().ok()
}

/// Open the upstream socket of a session: non-blocking, close-on-exec,
/// its receive buffer capped, bound to the first of `sources` that binds
/// (port 0, D-f) or left to the kernel, and connected to `destination`.
/// A UDP `connect` sends nothing and never waits.
fn open_upstream(destination: SocketAddr, sources: &[IpAddr]) -> Result<UdpSocket, OpenError> {
    let socket = Socket::new(
        Domain::for_address(destination),
        Type::DGRAM.nonblocking(),
        Some(Protocol::UDP),
    )
    .map_err(OpenError::Socket)?;
    if let Err(e) = socket.set_recv_buffer_size(UPSTREAM_RECEIVE_BUFFER) {
        debug!(error = %e, "receive buffer not capped on a UDP session socket");
    }
    let mut bind_failure = None;
    for source in sources {
        match socket.bind(&SocketAddr::new(*source, 0).into()) {
            Ok(()) => {
                bind_failure = None;
                break;
            }
            Err(e) => bind_failure = Some(e),
        }
    }
    if let Some(e) = bind_failure {
        return Err(OpenError::SourceBind(e));
    }
    socket
        .connect(&destination.into())
        .map_err(OpenError::Connect)?;
    UdpSocket::from_std(socket.into()).map_err(OpenError::Socket)
}
