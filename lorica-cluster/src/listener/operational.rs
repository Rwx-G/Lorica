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

//! The mandatory-mTLS operational listener (Story 9.2 AC #2/#10,
//! Story 9.3 AC #7/#8).
//!
//! Per connection, in order: handshake permit and per-source slot
//! (taken in the accept loop, before a task exists), mTLS accept under
//! `handshake_timeout` (each accept reads the CURRENT config from the
//! acceptor - the revocation seam), the ALPN check, identity
//! resolution from the peer certificate fingerprint against the
//! roster (unknown or revoked: dropped and audited, nothing read), the
//! opener read under `opener_timeout` while the handshake permit is
//! STILL held (an authenticated peer that never speaks holds a
//! bounded, per-source-capped pre-session slot and no session slot),
//! the session cap, then the handshake permit is released into the
//! session pool, the admission gate with a bounded queued wait
//! (AC #10), the session handshake (AC #4/#5), registration in the
//! session registry (superseding the node's older session; the
//! registry's kill switch ends the session synchronously on
//! revocation), and the steady-state loop with every inbound request
//! routed through the bridge whitelist (AC #6).
//!
//! Story 9.4 adds two things to that sequence: the registered session
//! carries a CLONE of its RPC endpoint, so the replication coordinator
//! can push configuration down it, and the `HelloAck` plus every
//! `HeartbeatAck` advertise the control plane's configuration version,
//! so a follower that is behind pulls (AC #7) instead of drifting.
//!
//! Story 9.5 adds one dispatch arm on the same endpoint clone: a
//! follower's certificate pull (AC #8). It reuses the configuration
//! pull's `NodeState::Active` gate verbatim, for the same reason and
//! then some: a node awaiting operator activation must not receive
//! private keys either.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::rustls::CommonState;
use tokio_rustls::TlsAcceptor;

use lorica_command::{IncomingRequest, IncomingRequests, RpcEndpoint};

use crate::admission::{AdmissionDecision, AdmissionGate};
use crate::bridge::{
    translate_cluster_request, BridgeOutcome, InPlaneAction, ReservedPortsClaim, StreamPlaneClaim,
};
use crate::certs::{CertBundle, MAX_CERT_BUNDLES};
use crate::enroll::{RenewRequest, SessionHandler};
use crate::handshake::{serve_hello, HandshakeConfig};
use crate::limits::cluster_rpc_limits;
use crate::messages::{
    cluster_response, CertPullAck, ClusterFrame, ClusterResponse, ClusterStatus, ConfigPullAck,
    HeartbeatAck, LeaveAck, RenewAck, TelemetryPushAck,
};
use crate::preauth::{accept_error_pause, PreAuthBudgets, SourceGate, SourceSlot};
use crate::replication::{AcceptedConfig, AppliedConfig, ConfigVersion};
use crate::roster::{
    NodeIdentity, NodeState, Roster, SessionGuard, SessionRegistry, SESSION_RATE_WINDOW,
};
use crate::session::SessionContext;
use crate::tls::{negotiated_cluster_alpn, peer_fingerprint, SwappableAcceptor};

/// Default cap on established sessions (one per follower plus
/// headroom); past it a peer is answered RETRY_LATER after its opener.
pub const DEFAULT_MAX_SESSIONS: usize = 1024;

/// Default bound on the wait for an authenticated peer's opener. Short
/// on purpose: the peer already completed TLS and holds a pre-session
/// slot, and a well-behaved dialer sends its Hello immediately.
pub const DEFAULT_OPENER_TIMEOUT: Duration = Duration::from_secs(3);

/// Default convergence admission (AC #10): sessions converging at
/// once.
pub const DEFAULT_ADMISSION_MAX_CONCURRENT: usize = 32;
/// Default convergence admission: how many more may queue.
pub const DEFAULT_ADMISSION_QUEUE_DEPTH: usize = 128;
/// Default convergence admission: what a queued-out peer is told to
/// wait before retrying, in seconds.
pub const DEFAULT_ADMISSION_RETRY_AFTER_S: u32 = 5;

/// Grace period for a refusal to flush before the endpoint (and its
/// writer task) drops.
const REFUSAL_FLUSH_GRACE: Duration = Duration::from_secs(1);

/// Renewals one session may be GRANTED before it is treated as a
/// protocol violation: a well-behaved follower renews once per
/// session, twice at most across a retry; more is a peer abusing the
/// signing path (each grant costs the control plane a signature and
/// a CRL entry).
const MAX_RENEWALS_PER_SESSION: u32 = 3;

/// Renewal REFUSALS one session may accumulate before it is dropped
/// (without the protocol-violation audit: a node stuck behind the
/// control plane's cooldown is misconfigured or unlucky, not hostile,
/// but each refused request still costs a store read).
const MAX_RENEWAL_REFUSALS_PER_SESSION: u32 = 8;

/// Certificate pulls one session may issue (Story 9.5). A follower
/// pulls once on reconnect and once a minute from the reconciler, so
/// a long-lived session legitimately reaches double digits; the cap
/// is set where a follower would have to be looping to hit it. Each
/// pull costs a store pass over the certificate table AND decrypts
/// private keys, which is why it is capped at all.
const MAX_CERT_PULLS_PER_SESSION: u32 = 240;

/// What a node past its per-node session rate is told to wait, in
/// seconds (the sliding window itself).
const SESSION_RATE_RETRY_AFTER_S: u32 = SESSION_RATE_WINDOW.as_secs() as u32;

/// Telemetry pushes one session may make per [`TELEMETRY_PUSH_WINDOW`]
/// (Epic 9 close, security audit). The follower's drain ticks every
/// ten seconds and ships at most twenty batches per tick, so a node
/// catching up after a partition legitimately reaches 120 pushes a
/// minute; the cap is twice that. Above it a node is looping or
/// hostile, and each push it makes is a durable write into the control
/// plane's databases: the audit share into `access-log.db`, whose one
/// connection the dashboard and the local audit chain share. The other
/// two expensive methods (`CertPull`, `Renew`) have had per-session
/// caps since their stories; this was the one left uncapped.
///
/// A node over the rate is not dropped: it is answered an
/// acknowledgement accepting nothing with `retry_after_s` set to the
/// window, which the drain honours by sleeping, the same signal the
/// ingest quota sends. Its cursors stay put, so nothing is lost.
const MAX_TELEMETRY_PUSHES_PER_WINDOW: u32 = 240;

/// The window [`MAX_TELEMETRY_PUSHES_PER_WINDOW`] counts over.
const TELEMETRY_PUSH_WINDOW: Duration = Duration::from_secs(60);

/// Operational-listener counters (bridged to Prometheus by the
/// binary, AC #12). All monotonic.
#[derive(Debug, Default)]
pub struct OperationalStats {
    /// `accept()` calls that failed (descriptor exhaustion and the
    /// like); each one pauses the loop instead of spinning it.
    pub accept_errors: AtomicU64,
    /// Connections dropped before a task existed for them:
    /// `max_concurrent_handshakes` already in flight.
    pub rejected_concurrent_handshakes: AtomicU64,
    /// Connections dropped before a task existed for them: the source
    /// already holds `max_per_source` pre-session connections.
    pub rejected_per_source: AtomicU64,
    /// TLS handshakes that exceeded `handshake_timeout`.
    pub handshake_timeouts: AtomicU64,
    /// TLS handshakes that failed (no/invalid/revoked client
    /// certificate).
    pub tls_failures: AtomicU64,
    /// Authenticated peers dropped for not negotiating the cluster
    /// ALPN.
    pub alpn_refusals: AtomicU64,
    /// Authenticated peers whose certificate resolved to no enrolled
    /// node, or to a revoked one (Story 9.3 AC #8): dropped and
    /// audited before any byte was read.
    pub identity_refusals: AtomicU64,
    /// Authenticated peers that sent no opener within
    /// `opener_timeout`.
    pub opener_timeouts: AtomicU64,
    /// Authenticated peers whose connection failed during the session
    /// handshake (closed before or while the Hello was in flight).
    pub handshake_transport_failures: AtomicU64,
    /// Sessions admitted through the handshake.
    pub sessions_admitted: AtomicU64,
    /// Sessions answered RETRY_LATER by the admission gate (AC #10)
    /// or by the per-node session rate limit.
    pub sessions_retry_later: AtomicU64,
    /// Sessions answered RETRY_LATER because `max_sessions` are
    /// already established.
    pub sessions_rejected_full: AtomicU64,
    /// Handshakes refused (version / schema / protocol violation).
    pub handshake_refusals: AtomicU64,
    /// Established-session requests refused by the bridge whitelist;
    /// each one also dropped its connection (AC #6).
    pub protocol_violations: AtomicU64,
    /// Requests for a method this build does not implement, answered
    /// UNSUPPORTED_METHOD with the connection kept (AC #4).
    pub unsupported_methods: AtomicU64,
    /// Heartbeats served in-plane.
    pub heartbeats_served: AtomicU64,
    /// Convergence pulls served (Story 9.4 AC #7), whether or not a
    /// blob was transferred.
    pub config_pulls_served: AtomicU64,
    /// Convergence pulls the handler could not answer (the blob could
    /// not be built): refused opaquely, session kept.
    pub config_pull_refusals: AtomicU64,
    /// Telemetry batches accepted (Story 9.6 AC #5), whatever the
    /// per-node quota let through.
    pub telemetry_pushes_served: AtomicU64,
    /// Telemetry batches refused: the node is not Active, or the
    /// handler could not write. Opaque refusal, session kept.
    pub telemetry_push_refusals: AtomicU64,
    /// Certificate pulls served (Story 9.5 AC #8), whatever number of
    /// bundles the node turned out to be entitled to.
    pub cert_pulls_served: AtomicU64,
    /// Certificate pulls refused: the node is not Active, or the
    /// handler could not read the material. Opaque refusal, session
    /// kept.
    pub cert_pull_refusals: AtomicU64,
    /// Certificate renewals issued over a session (Story 9.3 AC #12).
    pub renewals_served: AtomicU64,
    /// Nodes that left the fleet over their session (Story 9.3
    /// AC #13).
    pub leaves_served: AtomicU64,
    /// Sessions ended by the registry's kill switch (revocation or
    /// supersession by a newer session of the same node).
    pub sessions_killed: AtomicU64,
    /// Established sessions that ended (any cause).
    pub sessions_ended: AtomicU64,
}

/// The fleet layer the listener consults once a peer is
/// authenticated: identity resolution, the session registry and the
/// binary's lifecycle hooks. Absent in transport-only tests.
#[derive(Clone)]
pub struct FleetHooks {
    /// Fingerprint -> identity.
    pub roster: Arc<Roster>,
    /// Live sessions with kill switches.
    pub sessions: Arc<SessionRegistry>,
    /// Renewal, leave and audit hooks.
    pub handler: Arc<dyn SessionHandler>,
}

/// Inputs for [`OperationalListener::spawn`]. Construct with
/// [`OperationalConfig::new`] and override what differs from the
/// documented defaults; every field stays public.
pub struct OperationalConfig {
    /// The already-bound socket (the binary owns bind validation and
    /// logging, AC #11).
    pub listener: TcpListener,
    /// Mandatory-mTLS acceptor; read per accept (the revocation seam).
    pub acceptor: Arc<SwappableAcceptor>,
    /// Protocol range and schema version for the session handshake.
    pub handshake: HandshakeConfig,
    /// Fleet-size hint handed to peers (loaded per handshake and
    /// heartbeat so it tracks roster growth). Default 0.
    pub fleet_size: Arc<AtomicU32>,
    /// What the fleet has accepted, which is what every `HelloAck`,
    /// `HeartbeatAck` and up-to-date `ConfigPullAck` advertises (Story
    /// 9.4 AC #7), read per answer so a follower converges within one
    /// heartbeat of a commit it missed.
    ///
    /// The version advertised is the PEER'S, not the fleet's: since
    /// Story 10.0 each node holds its own cut, so telling every node
    /// the hash of the control plane's full view would leave them all
    /// permanently behind. Default: an empty slot, generation 0 with
    /// an empty hash, which is what a transport-only listener (no
    /// fleet layer) reports. A control plane shares its own slot by
    /// cloning [`crate::roster::ControlPlane::accepted`], whose
    /// interior is shared.
    pub accepted: Arc<AcceptedConfig>,
    /// Convergence admission control (AC #10). Default: the
    /// `DEFAULT_ADMISSION_*` constants.
    pub admission: Arc<AdmissionGate>,
    /// Counters (bridged to Prometheus by the binary).
    pub stats: Arc<OperationalStats>,
    /// Pre-session budgets (`handshake_timeout`,
    /// `max_concurrent_handshakes`, `max_per_source`). Default:
    /// [`PreAuthBudgets::default`].
    pub budgets: PreAuthBudgets,
    /// Cap on established sessions; past it a peer is answered
    /// RETRY_LATER after its opener. Default [`DEFAULT_MAX_SESSIONS`].
    pub max_sessions: usize,
    /// Bound on the wait for an authenticated peer's opener. Default
    /// [`DEFAULT_OPENER_TIMEOUT`].
    pub opener_timeout: Duration,
    /// The supervisor takeover epoch stamped into every
    /// [`SessionContext`]. Default 0.
    pub takeover_epoch: u64,
    /// The fleet layer (roster, registry, hooks). Default `None`:
    /// every authenticated peer is served without identity, the
    /// transport-only mode the 9.2 tests exercise.
    pub fleet: Option<FleetHooks>,
}

impl OperationalConfig {
    /// A config with the documented defaults for everything but the
    /// three inputs that have none.
    pub fn new(
        listener: TcpListener,
        acceptor: Arc<SwappableAcceptor>,
        handshake: HandshakeConfig,
    ) -> Self {
        Self {
            listener,
            acceptor,
            handshake,
            fleet_size: Arc::new(AtomicU32::new(0)),
            accepted: Arc::new(AcceptedConfig::new()),
            admission: Arc::new(AdmissionGate::new(
                DEFAULT_ADMISSION_MAX_CONCURRENT,
                DEFAULT_ADMISSION_QUEUE_DEPTH,
                DEFAULT_ADMISSION_RETRY_AFTER_S,
            )),
            stats: Arc::new(OperationalStats::default()),
            budgets: PreAuthBudgets::default(),
            max_sessions: DEFAULT_MAX_SESSIONS,
            opener_timeout: DEFAULT_OPENER_TIMEOUT,
            takeover_epoch: 0,
            fleet: None,
        }
    }
}

/// Handle to a running operational listener.
pub struct OperationalHandle {
    task: JoinHandle<()>,
}

impl OperationalHandle {
    /// Stop accepting and tear down every established session (they
    /// live in a `JoinSet` owned by the accept task).
    pub fn shutdown(self) {
        self.task.abort();
    }
}

/// State shared by every operational connection task.
struct OperationalShared {
    acceptor: Arc<SwappableAcceptor>,
    handshake: HandshakeConfig,
    fleet_size: Arc<AtomicU32>,
    accepted: Arc<AcceptedConfig>,
    admission: Arc<AdmissionGate>,
    stats: Arc<OperationalStats>,
    budgets: PreAuthBudgets,
    session_slots: Arc<Semaphore>,
    opener_timeout: Duration,
    takeover_epoch: u64,
    fleet: Option<FleetHooks>,
}

/// The mandatory-mTLS operational listener (AC #2).
pub struct OperationalListener;

impl OperationalListener {
    /// Spawn the accept loop (see the module doc for the per-connection
    /// sequence).
    pub fn spawn(config: OperationalConfig) -> OperationalHandle {
        let OperationalConfig {
            listener,
            acceptor,
            handshake,
            fleet_size,
            accepted,
            admission,
            stats,
            budgets,
            max_sessions,
            opener_timeout,
            takeover_epoch,
            fleet,
        } = config;
        let handshakes = Arc::new(Semaphore::new(budgets.max_concurrent_handshakes));
        let sources = SourceGate::new(budgets.max_per_source);
        let shared = Arc::new(OperationalShared {
            acceptor,
            handshake,
            fleet_size,
            accepted,
            admission,
            stats,
            budgets,
            session_slots: Arc::new(Semaphore::new(max_sessions)),
            opener_timeout,
            takeover_epoch,
            fleet,
        });
        let task = tokio::spawn(async move {
            // Sessions live in a JoinSet so that aborting the accept
            // task (OperationalHandle::shutdown) also tears down every
            // established session, not just the accept loop.
            let mut sessions: JoinSet<()> = JoinSet::new();
            let mut accept_errors: u64 = 0;
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (tcp, peer) = match accepted {
                            Ok(accepted) => accepted,
                            Err(e) => {
                                accept_errors += 1;
                                shared.stats.accept_errors.fetch_add(1, Ordering::Relaxed);
                                accept_error_pause("operational", &e, accept_errors).await;
                                continue;
                            }
                        };
                        // Pre-TLS bounds: no task, no socket held, no
                        // rustls state for a peer past the global cap
                        // or its source's cap.
                        let Ok(hs_permit) = Arc::clone(&handshakes).try_acquire_owned() else {
                            shared
                                .stats
                                .rejected_concurrent_handshakes
                                .fetch_add(1, Ordering::Relaxed);
                            drop(tcp);
                            continue;
                        };
                        let Some(source_slot) = sources.try_enter(peer.ip()) else {
                            shared.stats.rejected_per_source.fetch_add(1, Ordering::Relaxed);
                            drop(tcp);
                            continue;
                        };
                        let shared = Arc::clone(&shared);
                        sessions.spawn(async move {
                            serve_operational_conn(tcp, peer, shared, hs_permit, source_slot).await;
                        });
                    }
                    // Reap finished sessions so the set stays small.
                    Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
                }
            }
        });
        OperationalHandle { task }
    }
}

/// Resolve the authenticated peer against the roster (Story 9.3
/// AC #8). `Ok(None)` when no fleet layer is installed.
async fn resolve_identity(
    shared: &OperationalShared,
    fingerprint: Option<&str>,
    peer: SocketAddr,
) -> Result<Option<NodeIdentity>, ()> {
    let Some(fleet) = &shared.fleet else {
        return Ok(None);
    };
    let Some(fingerprint) = fingerprint else {
        // Mandatory client auth always yields a chain; treat its
        // absence as unknown rather than trusting the peer.
        shared
            .stats
            .identity_refusals
            .fetch_add(1, Ordering::Relaxed);
        fleet
            .handler
            .on_identity_refused("-", peer, "no peer certificate exposed")
            .await;
        return Err(());
    };
    let prefix = &fingerprint[..fingerprint.len().min(16)];
    match fleet.roster.lookup(fingerprint) {
        Some(identity) if identity.state != NodeState::Revoked => Ok(Some(identity)),
        Some(_) => {
            shared
                .stats
                .identity_refusals
                .fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%peer, fingerprint = prefix, "revoked node reached identity resolution; dropped");
            fleet
                .handler
                .on_identity_refused(fingerprint, peer, "certificate revoked")
                .await;
            Err(())
        }
        None => {
            shared
                .stats
                .identity_refusals
                .fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%peer, fingerprint = prefix, "valid cluster certificate with no enrolled node; dropped");
            fleet
                .handler
                .on_identity_refused(fingerprint, peer, "no enrolled node for this certificate")
                .await;
            Err(())
        }
    }
}

/// One operational connection from accept to session end.
/// `_source_slot` is held for the connection's whole life, so one
/// source holds at most `max_per_source` connections in ANY phase,
/// established sessions included.
async fn serve_operational_conn(
    tcp: TcpStream,
    peer: SocketAddr,
    shared: Arc<OperationalShared>,
    hs_permit: OwnedSemaphorePermit,
    _source_slot: SourceSlot,
) {
    let stats = &shared.stats;
    let tls_acceptor = TlsAcceptor::from(shared.acceptor.current());
    let tls = match tokio::time::timeout(shared.budgets.handshake_timeout, tls_acceptor.accept(tcp))
        .await
    {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            stats.tls_failures.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%peer, error = %e, "operational mTLS handshake refused");
            return;
        }
        Err(_) => {
            stats.handshake_timeouts.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(%peer, "operational TLS handshake timed out");
            return;
        }
    };

    let conn: &CommonState = tls.get_ref().1;
    if !negotiated_cluster_alpn(conn) {
        stats.alpn_refusals.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(%peer, "authenticated peer did not negotiate the cluster ALPN; dropped");
        return;
    }
    // Captured BEFORE the stream is split into the endpoint - the
    // one value that becomes unreachable afterwards.
    let fingerprint = peer_fingerprint(conn);
    // Identity from the certificate, never from a payload (AC #8),
    // resolved before a single application byte is read.
    let Ok(node) = resolve_identity(&shared, fingerprint.as_deref(), peer).await else {
        return;
    };

    // The endpoint is bounded by the handshake permit (still held)
    // and the per-source slot until the peer earns a session slot.
    // It stays alive for the whole session: dropping it closes the
    // writer that replies ride on. A clone also goes into the session
    // registry, which is what the replication coordinator pushes
    // configuration down (Story 9.4 D6).
    let (endpoint, mut incoming) =
        RpcEndpoint::<ClusterFrame>::with_limits(tls, cluster_rpc_limits());

    let opener = match tokio::time::timeout(shared.opener_timeout, incoming.recv()).await {
        Ok(Some(opener)) => opener,
        Ok(None) => {
            stats
                .handshake_transport_failures
                .fetch_add(1, Ordering::Relaxed);
            tracing::debug!(%peer, "authenticated peer closed before sending an opener");
            return;
        }
        Err(_) => {
            stats.opener_timeouts.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(%peer, "authenticated peer sent no opener within the budget");
            return;
        }
    };

    // Session cap: the peer spoke, so it may now compete for a
    // session slot; the pre-session permit goes back to the pool once
    // it holds one (the permit rule in `preauth`).
    let Ok(_session_permit) = Arc::clone(&shared.session_slots).try_acquire_owned() else {
        stats.sessions_rejected_full.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(%peer, "session cap reached; answering RETRY_LATER");
        reply_retry_later(opener, &mut incoming, shared.admission.retry_after_s_hint()).await;
        return;
    };
    drop(hs_permit);

    // Per-node session rate (Story 9.3): a node reconnecting at line
    // rate is answered RETRY_LATER before it costs a queued admission
    // slot, a registry write and a lifecycle hook.
    if let (Some(fleet), Some(identity)) = (&shared.fleet, &node) {
        if !fleet.sessions.admit_session(&identity.node_id) {
            stats.sessions_retry_later.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                %peer,
                node_id = %identity.node_id,
                "node exceeded its session rate; answering RETRY_LATER"
            );
            reply_retry_later(opener, &mut incoming, SESSION_RATE_RETRY_AFTER_S).await;
            return;
        }
    }

    // Admission (AC #10): bounded queued wait, RETRY_LATER on expiry.
    let permit = match shared.admission.admit().await {
        AdmissionDecision::Admitted(permit) => permit,
        AdmissionDecision::RetryLater { retry_after_s } => {
            stats.sessions_retry_later.fetch_add(1, Ordering::Relaxed);
            reply_retry_later(opener, &mut incoming, retry_after_s).await;
            return;
        }
    };

    let hint = shared.fleet_size.load(Ordering::Relaxed);
    let current = advertised_version(&shared.accepted, node.as_ref());
    let (ack, hello) = match serve_hello(opener, &shared.handshake, hint, &current).await {
        Ok(Ok(admitted)) => admitted,
        Ok(Err(status)) => {
            stats.handshake_refusals.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%peer, ?status, "cluster session refused at handshake");
            // Keep the endpoint alive briefly so the refusal flushes.
            let _ = tokio::time::timeout(REFUSAL_FLUSH_GRACE, incoming.recv()).await;
            return;
        }
        Err(e) => {
            stats
                .handshake_transport_failures
                .fetch_add(1, Ordering::Relaxed);
            tracing::debug!(%peer, error = %e, "cluster handshake transport failure");
            return;
        }
    };
    stats.sessions_admitted.fetch_add(1, Ordering::Relaxed);
    // Convergence is over once the handshake completed. The Story 9.4
    // pull that follows a behind-detection is a normal in-session
    // request, deliberately NOT held under the admission permit: a
    // fleet-wide generation change would otherwise queue every node's
    // pull behind the gate's concurrency limit.
    drop(permit);

    let ctx = SessionContext {
        peer_addr: peer,
        peer_cert_fingerprint: fingerprint,
        negotiated_version: ack.negotiated_version,
        takeover_epoch: shared.takeover_epoch,
        node: node.clone(),
    };
    tracing::info!(
        peer = %ctx.peer_addr,
        fingerprint = ctx.fingerprint_prefix(),
        node_id = ctx.node_id().unwrap_or("-"),
        protocol = ctx.negotiated_version,
        epoch = ctx.takeover_epoch,
        "cluster session established"
    );

    // Register in the fleet layer: supersede the node's older
    // session, tell the binary (it retires a superseded certificate
    // on the first session over the new one), hold the kill switch.
    let applied = AppliedConfig {
        generation: hello.applied_generation,
        hash: hello.applied_hash.clone(),
        break_glass: hello.break_glass,
    };
    let guard: Option<SessionGuard> = match (&shared.fleet, &node) {
        (Some(fleet), Some(identity)) => {
            let guard = fleet.sessions.register(
                identity,
                peer,
                endpoint.clone(),
                &hello.build_version,
                hello.schema_version,
                applied,
            );
            fleet
                .handler
                .on_session_established(
                    &identity.node_id,
                    identity.via_previous_certificate,
                    peer,
                    &hello.build_version,
                    hello.schema_version,
                )
                .await;
            Some(guard)
        }
        _ => None,
    };

    serve_session(&mut incoming, &shared, &ctx, guard).await;
    stats.sessions_ended.fetch_add(1, Ordering::Relaxed);
    tracing::info!(
        peer = %ctx.peer_addr,
        fingerprint = ctx.fingerprint_prefix(),
        node_id = ctx.node_id().unwrap_or("-"),
        "cluster session ended"
    );
}

/// Answer RETRY_LATER on the opener's sequence and give the reply a
/// moment to flush before the endpoint drops.
async fn reply_retry_later(
    opener: IncomingRequest<ClusterFrame>,
    incoming: &mut IncomingRequests<ClusterFrame>,
    retry_after_s: u32,
) {
    let _ = opener
        .reply_frame(ClusterResponse::retry_later(retry_after_s))
        .await;
    let _ = tokio::time::timeout(REFUSAL_FLUSH_GRACE, incoming.recv()).await;
}

/// Why the steady-state loop returned.
enum SessionEnd {
    /// The peer went away or the loop chose to drop it.
    Closed,
    /// The registry's kill switch fired.
    Killed,
}

/// Steady-state loop for an established operational session: EVERY
/// inbound request routes through the bridge whitelist; a violation
/// answers `PROTOCOL_VIOLATION` and drops the connection (AC #6), an
/// unknown method answers `UNSUPPORTED_METHOD` and keeps it (AC #4).
/// The registry's kill switch (revocation, supersession) ends the
/// loop synchronously.
async fn serve_session(
    incoming: &mut IncomingRequests<ClusterFrame>,
    shared: &OperationalShared,
    ctx: &SessionContext,
    mut guard: Option<SessionGuard>,
) {
    let stats = &shared.stats;
    let mut tally = SessionTally::default();
    loop {
        let request = match &mut guard {
            Some(guard) => {
                tokio::select! {
                    next = incoming.recv() => match next {
                        Some(request) => request,
                        None => break,
                    },
                    _ = guard.killed() => {
                        stats.sessions_killed.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            peer = %ctx.peer_addr,
                            node_id = ctx.node_id().unwrap_or("-"),
                            "cluster session ended by the registry (revoked or superseded)"
                        );
                        return;
                    }
                }
            }
            None => match incoming.recv().await {
                Some(request) => request,
                None => break,
            },
        };
        if let Some(guard) = &guard {
            guard.entry().touch();
        }
        match serve_request(request, shared, ctx, guard.as_ref(), &mut tally).await {
            Some(SessionEnd::Closed) => return,
            Some(SessionEnd::Killed) => return,
            None => {}
        }
    }
}

/// What one session has already been granted, for the per-session
/// caps on the paths that cost the control plane real work.
#[derive(Default)]
struct SessionTally {
    renewals_granted: u32,
    renewals_refused: u32,
    cert_pulls: u32,
    telemetry_pushes: u32,
    telemetry_window_started: Option<Instant>,
    /// Whether this session already warned about a dropped reserved
    /// ports report: a node that sends an impossible port sends it on
    /// every beat, and one line per session says it.
    reserved_ports_drop_warned: bool,
    /// The same, for a dropped stream plane report.
    stream_plane_drop_warned: bool,
}

impl SessionTally {
    /// Charge one telemetry push against the session's window and say
    /// whether it is over the rate. The window is fixed, not sliding:
    /// a push that opens a new window resets the count, which lets a
    /// burst of at most twice the cap straddle a boundary and costs
    /// nothing worth a ring buffer per session.
    fn telemetry_push_over_rate(&mut self, now: Instant) -> bool {
        let fresh = match self.telemetry_window_started {
            Some(started) => now.duration_since(started) >= TELEMETRY_PUSH_WINDOW,
            None => true,
        };
        if fresh {
            self.telemetry_window_started = Some(now);
            self.telemetry_pushes = 0;
        }
        self.telemetry_pushes += 1;
        self.telemetry_pushes > MAX_TELEMETRY_PUSHES_PER_WINDOW
    }
}

/// Whether the node behind this session is `Active` NOW.
///
/// The live registry entry is consulted first, because it is the copy
/// a roster refresh updates; the identity captured at admission is the
/// fallback for a session that has no registry entry, which no
/// operational request should have. Reading only the captured copy is
/// the bug the `cluster` e2e profile found on its first run: a node
/// activated while its session was open stayed `Pending` in the eyes
/// of every gate here until it reconnected, while the roster and the
/// dashboard both said active.
fn node_is_active(ctx: &SessionContext, guard: Option<&SessionGuard>) -> bool {
    match guard {
        Some(guard) => guard.entry().state() == NodeState::Active,
        None => ctx.node.as_ref().map(|n| n.state) == Some(NodeState::Active),
    }
}

/// The version to advertise to one peer.
///
/// A peer mTLS has named is told what IT should be holding; a peer
/// with no identity, which a transport-only listener accepts, is told
/// the fleet's, since there is no cut to speak of.
fn advertised_version(accepted: &AcceptedConfig, node: Option<&NodeIdentity>) -> ConfigVersion {
    match node {
        Some(identity) => accepted.expected_for(&identity.node_id),
        None => accepted.version(),
    }
}

/// Serve one inbound request; `Some` ends the session.
async fn serve_request(
    request: IncomingRequest<ClusterFrame>,
    shared: &OperationalShared,
    ctx: &SessionContext,
    guard: Option<&SessionGuard>,
    tally: &mut SessionTally,
) -> Option<SessionEnd> {
    let stats = &shared.stats;
    match translate_cluster_request(request.request()) {
        BridgeOutcome::InPlane(InPlaneAction::Heartbeat {
            timestamp_ms,
            applied,
            resources,
            reserved_ports,
            stream_plane,
        }) => {
            stats.heartbeats_served.fetch_add(1, Ordering::Relaxed);
            // What the node runs, refreshed every interval: the drift
            // input (AC #12) and what makes a missed commit converge
            // within one heartbeat (AC #6). The gauges ride the same
            // beat (Story 9.7 AC #3) and stay on the session: they are
            // a current value, so they are re-learned on reconnect
            // rather than restored from a store.
            if let Some(guard) = guard {
                guard.entry().record_applied(applied);
                guard.entry().record_resources(resources);
            }
            // The reserved ports are a node fact (Story 12.1, D-4): the
            // session holds the latest valid report and the control
            // plane's flush persists it. A dropped report leaves the
            // node as not reported, which fails a stream closed.
            match reserved_ports {
                ReservedPortsClaim::Reported(ports) => {
                    if let Some(guard) = guard {
                        guard.entry().record_reserved_ports(ports);
                    }
                }
                ReservedPortsClaim::Dropped if !tally.reserved_ports_drop_warned => {
                    tally.reserved_ports_drop_warned = true;
                    tracing::warn!(
                        peer = %ctx.peer_addr,
                        node_id = ctx.node_id().unwrap_or("-"),
                        node_name = ctx.node.as_ref().map_or("-", |n| n.name.as_str()),
                        "reserved ports report dropped: a port is zero or above 65535; the node \
                         is treated as not reported and streams targeting it are refused"
                    );
                }
                ReservedPortsClaim::Dropped | ReservedPortsClaim::NotSent => {}
            }
            // The stream plane is session state, like the gauges
            // (Story 12.2 D-i). A dropped report leaves the previous one,
            // or none, which the fleet view shows as unknown.
            match stream_plane {
                StreamPlaneClaim::Reported(report) => {
                    if let Some(guard) = guard {
                        guard.entry().record_stream_plane(*report);
                    }
                }
                StreamPlaneClaim::Dropped(defect) if !tally.stream_plane_drop_warned => {
                    tally.stream_plane_drop_warned = true;
                    tracing::warn!(
                        peer = %ctx.peer_addr,
                        node_id = ctx.node_id().unwrap_or("-"),
                        node_name = ctx.node.as_ref().map_or("-", |n| n.name.as_str()),
                        defect,
                        "stream plane report dropped: the node's bind states and fd budget \
                         are shown as not reported until it sends a well-formed one"
                    );
                }
                StreamPlaneClaim::Dropped(_) | StreamPlaneClaim::NotSent => {}
            }
            let current = advertised_version(&shared.accepted, ctx.node.as_ref());
            let ack = HeartbeatAck {
                timestamp_ms,
                fleet_size_hint: shared.fleet_size.load(Ordering::Relaxed),
                current_generation: current.generation,
                current_hash: current.hash.clone(),
            };
            request
                .reply_frame(ClusterResponse::ok(cluster_response::Body::HeartbeatAck(
                    ack,
                )))
                .await
                .err()
                .map(|_| SessionEnd::Closed)
        }
        BridgeOutcome::InPlane(InPlaneAction::ConfigPull { applied }) => {
            let (Some(fleet), Some(node_id)) = (&shared.fleet, ctx.node_id()) else {
                return request
                    .reply_frame(ClusterResponse::refusal(ClusterStatus::UnsupportedMethod))
                    .await
                    .err()
                    .map(|_| SessionEnd::Closed);
            };
            // The SAME gate the push path applies in
            // `SessionRegistry::active_sessions`, and for the same
            // reason: a node awaiting operator activation is visible
            // and alive but receives no configuration (Story 9.3
            // AC #5). Without it the pull path hands the whole fleet
            // blob to anyone who redeemed a join token, and the
            // activation review an operator performs would protect
            // nothing.
            if !node_is_active(ctx, guard) {
                stats.config_pull_refusals.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    peer = %ctx.peer_addr,
                    node_id,
                    "configuration pull refused: the node is not active"
                );
                return request
                    .reply_frame(ClusterResponse::refusal(ClusterStatus::Unspecified))
                    .await
                    .err()
                    .map(|_| SessionEnd::Closed);
            }
            if let Some(guard) = guard {
                guard.entry().record_applied(applied.clone());
            }
            let reply = match fleet.handler.on_config_pull(node_id, applied).await {
                Ok(Some(payload)) => {
                    stats.config_pulls_served.fetch_add(1, Ordering::Relaxed);
                    tracing::info!(
                        peer = %ctx.peer_addr,
                        node_id,
                        generation = payload.generation,
                        "convergence pull served with a configuration blob"
                    );
                    ClusterResponse::ok(cluster_response::Body::ConfigPullAck(ConfigPullAck {
                        generation: payload.generation,
                        hash: payload.hash,
                        blob: payload.blob,
                        up_to_date: false,
                    }))
                }
                Ok(None) => {
                    stats.config_pulls_served.fetch_add(1, Ordering::Relaxed);
                    let current = shared.accepted.expected_for(node_id);
                    ClusterResponse::ok(cluster_response::Body::ConfigPullAck(ConfigPullAck {
                        generation: current.generation,
                        hash: current.hash,
                        blob: Vec::new(),
                        up_to_date: true,
                    }))
                }
                Err(reason) => {
                    stats.config_pull_refusals.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(peer = %ctx.peer_addr, node_id, %reason, "convergence pull refused");
                    ClusterResponse::refusal(ClusterStatus::Unspecified)
                }
            };
            request
                .reply_frame(reply)
                .await
                .err()
                .map(|_| SessionEnd::Closed)
        }
        BridgeOutcome::InPlane(InPlaneAction::TelemetryPush { batch }) => {
            let (Some(fleet), Some(node_id)) = (&shared.fleet, ctx.node_id()) else {
                return request
                    .reply_frame(ClusterResponse::refusal(ClusterStatus::UnsupportedMethod))
                    .await
                    .err()
                    .map(|_| SessionEnd::Closed);
            };
            // The same gate the configuration and certificate pulls
            // apply. A node awaiting activation is visible and alive,
            // but nothing it says belongs in the fleet's record of
            // what happened.
            if !node_is_active(ctx, guard) {
                stats
                    .telemetry_push_refusals
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    peer = %ctx.peer_addr,
                    node_id,
                    "telemetry push refused: the node is not active"
                );
                return request
                    .reply_frame(ClusterResponse::refusal(ClusterStatus::Unspecified))
                    .await
                    .err()
                    .map(|_| SessionEnd::Closed);
            }
            if tally.telemetry_push_over_rate(Instant::now()) {
                stats
                    .telemetry_push_refusals
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    peer = %ctx.peer_addr,
                    node_id,
                    cap = MAX_TELEMETRY_PUSHES_PER_WINDOW,
                    window_s = TELEMETRY_PUSH_WINDOW.as_secs(),
                    "telemetry push refused: the session is over its push rate; told to back off"
                );
                let ack = TelemetryPushAck {
                    retry_after_s: TELEMETRY_PUSH_WINDOW.as_secs() as u32,
                    access_cursor: batch.access_cursor,
                    waf_cursor: batch.waf_cursor,
                    audit_cursor: batch.audit_cursor,
                    stream_cursor: batch.stream_cursor,
                    traffic_cursor: batch.traffic_cursor,
                    ..TelemetryPushAck::default()
                };
                return request
                    .reply_frame(ClusterResponse::ok(
                        cluster_response::Body::TelemetryPushAck(ack),
                    ))
                    .await
                    .err()
                    .map(|_| SessionEnd::Closed);
            }
            let reply = match fleet.handler.on_telemetry_push(node_id, *batch).await {
                Ok(ack) => {
                    stats
                        .telemetry_pushes_served
                        .fetch_add(1, Ordering::Relaxed);
                    ClusterResponse::ok(cluster_response::Body::TelemetryPushAck(ack))
                }
                Err(reason) => {
                    // A control plane that cannot store telemetry must
                    // not drop the session that carries configuration.
                    stats
                        .telemetry_push_refusals
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(peer = %ctx.peer_addr, node_id, %reason, "telemetry push refused");
                    ClusterResponse::refusal(ClusterStatus::Unspecified)
                }
            };
            request
                .reply_frame(reply)
                .await
                .err()
                .map(|_| SessionEnd::Closed)
        }
        BridgeOutcome::InPlane(InPlaneAction::CertPull { cert_ids }) => {
            let (Some(fleet), Some(node_id)) = (&shared.fleet, ctx.node_id()) else {
                return request
                    .reply_frame(ClusterResponse::refusal(ClusterStatus::UnsupportedMethod))
                    .await
                    .err()
                    .map(|_| SessionEnd::Closed);
            };
            // The SAME gate the configuration pull applies, and the
            // reason is stronger here: a node awaiting operator
            // activation is visible and alive, and what it would
            // receive on this path is private keys.
            if !node_is_active(ctx, guard) {
                stats.cert_pull_refusals.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    peer = %ctx.peer_addr,
                    node_id,
                    "certificate pull refused: the node is not active"
                );
                return request
                    .reply_frame(ClusterResponse::refusal(ClusterStatus::Unspecified))
                    .await
                    .err()
                    .map(|_| SessionEnd::Closed);
            }
            if tally.cert_pulls >= MAX_CERT_PULLS_PER_SESSION {
                stats.protocol_violations.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    peer = %ctx.peer_addr,
                    node_id,
                    cap = MAX_CERT_PULLS_PER_SESSION,
                    "certificate pull flood; dropping the session"
                );
                fleet
                    .handler
                    .on_protocol_violation(node_id, ctx.peer_addr)
                    .await;
                let _ = request
                    .reply_frame(ClusterResponse::refusal(ClusterStatus::ProtocolViolation))
                    .await;
                tokio::time::sleep(REFUSAL_FLUSH_GRACE).await;
                return Some(SessionEnd::Closed);
            }
            tally.cert_pulls += 1;
            let requested = cert_ids.len();
            let reply = match fleet.handler.on_cert_pull(node_id, cert_ids).await {
                Ok(bundles) if bundles.len() > MAX_CERT_BUNDLES => {
                    // A local invariant, not a peer fact: an over-cap
                    // answer would be refused at the follower's decode
                    // boundary and drop the session, so it is refused
                    // here where it can be logged with its cause.
                    stats.cert_pull_refusals.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(
                        peer = %ctx.peer_addr,
                        node_id,
                        bundles = bundles.len(),
                        cap = MAX_CERT_BUNDLES,
                        "certificate pull resolved more bundles than one answer may carry; \
                         refusing rather than sending a batch the follower must reject"
                    );
                    ClusterResponse::refusal(ClusterStatus::Unspecified)
                }
                Ok(bundles) => {
                    stats.cert_pulls_served.fetch_add(1, Ordering::Relaxed);
                    tracing::info!(
                        peer = %ctx.peer_addr,
                        node_id,
                        requested,
                        granted = bundles.len(),
                        "certificate pull served"
                    );
                    ClusterResponse::ok(cluster_response::Body::CertPullAck(CertPullAck {
                        bundles: bundles.iter().map(CertBundle::to_material).collect(),
                    }))
                }
                Err(reason) => {
                    stats.cert_pull_refusals.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(peer = %ctx.peer_addr, node_id, %reason, "certificate pull refused");
                    ClusterResponse::refusal(ClusterStatus::Unspecified)
                }
            };
            request
                .reply_frame(reply)
                .await
                .err()
                .map(|_| SessionEnd::Closed)
        }
        BridgeOutcome::InPlane(InPlaneAction::Renew { public_key_der }) => {
            let (Some(fleet), Some(node_id)) = (&shared.fleet, ctx.node_id()) else {
                // No fleet layer: the method exists but nobody can
                // serve it here.
                return request
                    .reply_frame(ClusterResponse::refusal(ClusterStatus::UnsupportedMethod))
                    .await
                    .err()
                    .map(|_| SessionEnd::Closed);
            };
            if tally.renewals_granted >= MAX_RENEWALS_PER_SESSION {
                stats.protocol_violations.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(peer = %ctx.peer_addr, node_id, "renewal flood; dropping the session");
                fleet
                    .handler
                    .on_protocol_violation(node_id, ctx.peer_addr)
                    .await;
                let _ = request
                    .reply_frame(ClusterResponse::refusal(ClusterStatus::ProtocolViolation))
                    .await;
                tokio::time::sleep(REFUSAL_FLUSH_GRACE).await;
                return Some(SessionEnd::Closed);
            }
            if tally.renewals_refused >= MAX_RENEWAL_REFUSALS_PER_SESSION {
                tracing::warn!(
                    peer = %ctx.peer_addr,
                    node_id,
                    "too many refused renewals on one session; dropping it"
                );
                let _ = request
                    .reply_frame(ClusterResponse::refusal(ClusterStatus::Unspecified))
                    .await;
                tokio::time::sleep(REFUSAL_FLUSH_GRACE).await;
                return Some(SessionEnd::Closed);
            }
            let renewed = fleet
                .handler
                .on_renew(RenewRequest {
                    node_id: node_id.to_string(),
                    peer: ctx.peer_addr,
                    via_previous_certificate: ctx
                        .node
                        .as_ref()
                        .is_some_and(|n| n.via_previous_certificate),
                    public_key_der,
                })
                .await;
            let reply = match renewed {
                Ok(grant) => {
                    tally.renewals_granted += 1;
                    stats.renewals_served.fetch_add(1, Ordering::Relaxed);
                    tracing::info!(peer = %ctx.peer_addr, node_id, "node certificate renewed");
                    ClusterResponse::ok(cluster_response::Body::RenewAck(RenewAck {
                        cert_pem: grant.cert_pem,
                        cert_not_after: grant.cert_not_after,
                    }))
                }
                Err(reason) => {
                    tally.renewals_refused += 1;
                    tracing::warn!(peer = %ctx.peer_addr, node_id, %reason, "node certificate renewal refused");
                    ClusterResponse::refusal(ClusterStatus::Unspecified)
                }
            };
            request
                .reply_frame(reply)
                .await
                .err()
                .map(|_| SessionEnd::Closed)
        }
        BridgeOutcome::InPlane(InPlaneAction::Leave) => {
            let (Some(fleet), Some(node_id)) = (&shared.fleet, ctx.node_id()) else {
                return request
                    .reply_frame(ClusterResponse::refusal(ClusterStatus::UnsupportedMethod))
                    .await
                    .err()
                    .map(|_| SessionEnd::Closed);
            };
            match fleet.handler.on_leave(node_id, ctx.peer_addr).await {
                Ok(()) => {
                    stats.leaves_served.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(peer = %ctx.peer_addr, node_id, "node left the fleet");
                    let _ = request
                        .reply_frame(ClusterResponse::ok(cluster_response::Body::LeaveAck(
                            LeaveAck {},
                        )))
                        .await;
                    // The node is revoked now; its session ends with
                    // the acknowledgement.
                    tokio::time::sleep(REFUSAL_FLUSH_GRACE).await;
                    Some(SessionEnd::Killed)
                }
                Err(reason) => {
                    tracing::warn!(peer = %ctx.peer_addr, node_id, %reason, "leave refused");
                    request
                        .reply_frame(ClusterResponse::refusal(ClusterStatus::Unspecified))
                        .await
                        .err()
                        .map(|_| SessionEnd::Closed)
                }
            }
        }
        BridgeOutcome::Unsupported { body_kind } => {
            stats.unsupported_methods.fetch_add(1, Ordering::Relaxed);
            tracing::info!(
                peer = %ctx.peer_addr,
                fingerprint = ctx.fingerprint_prefix(),
                body_kind,
                "cluster request for a method this build does not implement; refused, session kept"
            );
            request
                .reply_frame(ClusterResponse::refusal(ClusterStatus::UnsupportedMethod))
                .await
                .err()
                .map(|_| SessionEnd::Closed)
        }
        BridgeOutcome::ProtocolViolation => {
            stats.protocol_violations.fetch_add(1, Ordering::Relaxed);
            // The highest-signal security event on this plane: an
            // enrolled node speaking out of plane or out of phase.
            tracing::warn!(
                peer = %ctx.peer_addr,
                fingerprint = ctx.fingerprint_prefix(),
                node_id = ctx.node_id().unwrap_or("-"),
                "cluster protocol violation from an authenticated peer; dropping the session"
            );
            if let (Some(fleet), Some(node_id)) = (&shared.fleet, ctx.node_id()) {
                fleet
                    .handler
                    .on_protocol_violation(node_id, ctx.peer_addr)
                    .await;
            }
            let _ = request
                .reply_frame(ClusterResponse::refusal(ClusterStatus::ProtocolViolation))
                .await;
            // Let the refusal flush (the caller drops the endpoint,
            // and with it the writer, the moment this returns),
            // then drop the connection.
            tokio::time::sleep(REFUSAL_FLUSH_GRACE).await;
            Some(SessionEnd::Closed)
        }
    }
}
