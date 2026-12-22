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

//! Control-plane side of the cluster plane (Stories 9.2 and 9.3):
//! validates the binds, loads the cluster CA, mints this node's server
//! leaf from a persisted keypair, builds the fleet runtime (roster,
//! session registry, CRL-backed acceptor) and spawns the two listeners
//! with the binary's redemption and lifecycle hooks.
//!
//! Opt-in: nothing here runs unless `--cluster-listen` is set. The
//! enrollment listener binds `cluster port + 1` on the same host by
//! default (or `--cluster-enrollment-listen`) and only exists while at
//! least one join token is live; a liveness publisher task recounts
//! live tokens on every mutation and at every expiry edge.
//!
//! # The store lock and the signing path
//!
//! The configuration store is one async mutex shared with the reload
//! path and every management handler. Redemption and renewal
//! therefore hold it only for the reads and the writes: the atomic
//! burn or the eligibility check first, then the certificate is signed
//! on the blocking pool with NO store lock, then a second short lock
//! persists the result. A fleet enrolling or renewing in a burst
//! never serializes the data plane's reload behind rcgen.
//!
//! Hot upgrade: the operational SOCKET is handed to the next
//! supervisor through Story 9.1's cluster FD slot, so there is no
//! rebind gap and no EADDRINUSE against the outgoing process. The
//! sessions on it do not survive: the outgoing supervisor stops its
//! cluster plane as soon as the new one is confirmed up, and followers
//! reconnect once, to the new process, under the new takeover epoch.
//! The socket is adopted only when the inherited bind equals the
//! configured one; a mismatch is logged and the socket bound fresh.
//! The enrollment socket is deliberately not handed off - it is bound
//! only inside an enrollment window and rebinds on the next liveness
//! edge, which is the honest lifecycle for a socket that usually does
//! not exist.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use lorica_api::audit::{record_with_store, AuditContext};
use lorica_api::cluster::boundary::{detached_audited, OwedAudit};
use lorica_api::cluster::{BREAK_GLASS_OPEN_ACTION, LEAVE_ACTION};
use lorica_api::db::db_blocking;
use lorica_api::error::ApiError;
use lorica_api::log_store::LogStore;
use lorica_api::metrics::UNMATCHED_ROUTE_LABEL;
use lorica_api::server::LogStoreSlot;
use lorica_api::traffic_history::{StoredRow, TrafficHistoryHandle};
use lorica_cluster::enroll::{
    BoxFuture, EnrollGrant, EnrollRefusal, EnrollRequest, EnrollmentHandler, RenewGrant,
    RenewRequest, SessionHandler,
};
use lorica_cluster::IngestQuota;
use lorica_cluster::{
    token, AppliedConfig, CertBundle, ClusterCa, ConfigPayload, ConfigVersion, ControlPlane,
    EnrollmentHandle, EnrollmentListener, EnrollmentStats, FleetHooks, HandshakeConfig, IssuedLeaf,
    LiveSessionSnapshot, OperationalConfig, OperationalHandle, OperationalListener,
    OperationalStats, PayloadSource, PreAuthBudgets, ReportedPorts, SwappableAcceptor,
};
use lorica_config::canonical::{restrict_for_recipient, CanonicalConfig, SelectorResolution};
use lorica_config::models::{ClusterNode, NodeStatus};
use lorica_config::store::{ConfigStore, LiveNodeFacts};
use lorica_fleet::ingest::{ChargedBatch, IngestOutcome, IngestStats};
use lorica_fleet::runtime::{
    cert_bundle, detached, drift_report, publish_token_liveness, refresh_control_plane,
    revoke_node, MAX_BREAK_GLASS_SECS,
};
use lorica_fleet::{ClusterTelemetryStore, ControlPlaneRuntime};
use lorica_notify::events::{AlertEvent, AlertType};
use lorica_notify::AlertSender;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::cli::{validate_cluster_listen, ReservedPorts};
use crate::startup::hot_upgrade::ClusterListenerRole;

/// How often live-session facts (last seen, address, version) are
/// persisted to `cluster_nodes` and expired revoked serials are
/// pruned, and the longest the liveness publisher sleeps between
/// recounts. A session's `last_seen_at` is therefore at most this
/// stale in the registry; the session hook does not write per session.
const FLUSH_INTERVAL: Duration = Duration::from_secs(30);

// ---- The renewal timing contract (Story 9.3 AC #12) ----
//
// Both sides of a renewal live here so their relation is checked by
// one test rather than remembered across two modules: the follower
// asks between RENEWAL_LEAD_MIN_DAYS and RENEWAL_LEAD_MAX_DAYS before
// expiry, checking every RENEWAL_CHECK_INTERVAL; the control plane
// serves only inside RENEWAL_ACCEPT_WINDOW and at most once per
// RENEWAL_COOLDOWN per node. Invariants: ACCEPT_WINDOW > LEAD_MAX (a
// due follower is never refused as "not due"), and a refused follower
// waits RENEWAL_RETRY_AFTER_REFUSAL >= COOLDOWN before asking again.

/// How often the follower's renewal task checks the certificate's
/// remaining lifetime.
pub(crate) const RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(600);

/// Lower bound of the follower's jittered renewal lead, in days
/// before expiry (a third of the 90-day lifetime at most).
pub(crate) const RENEWAL_LEAD_MIN_DAYS: i64 = 25;

/// Upper bound of the follower's jittered renewal lead, in days.
pub(crate) const RENEWAL_LEAD_MAX_DAYS: i64 = 30;

/// A renewal is served only when this much (or less) of the
/// certificate's lifetime is left; anything asking earlier is not a
/// renewal.
const RENEWAL_ACCEPT_WINDOW: chrono::Duration = chrono::Duration::days(35);

/// One renewal grant per node per this interval; a second request
/// inside it is refused (a grant costs a signature and a CRL entry).
const RENEWAL_COOLDOWN: Duration = Duration::from_secs(3600);

/// How long a follower waits after a refused renewal before asking
/// again, so a node behind the cooldown does not burn its per-session
/// refusal budget on the control plane.
pub(crate) const RENEWAL_RETRY_AFTER_REFUSAL: Duration = Duration::from_secs(3600);

/// The action of the row an enrolment records.
const ENROL_ACTION: &str = "cluster.node.enroll";

/// The action of the row a renewal records.
const RENEW_ACTION: &str = "cluster.node.renew";

/// Inputs for [`spawn_cluster_plane`], lifted from the CLI and the
/// process.
pub(crate) struct ClusterPlaneOptions {
    /// `--cluster-listen`; the plane is disabled when `None`.
    pub cluster_listen: Option<String>,
    /// `--cluster-enrollment-listen` (defaults to operational port + 1).
    pub enrollment_listen: Option<String>,
    /// `--cluster-advertise` (defaults to the operational host).
    pub advertise: Option<String>,
    /// `--cluster-listen-any`.
    pub listen_any: bool,
    /// `--cluster-auto-activate` (Story 9.3 AC #5): enrollments land
    /// `Active` instead of `Pending`.
    pub auto_activate: bool,
    /// Ports the cluster plane must never share.
    pub reserved: ReservedPorts,
    /// The operational listening socket inherited from an outgoing
    /// supervisor on `--hot-upgrade`, as `(bind, fd)`: adopted instead
    /// of binding when `bind` equals the configured operational bind,
    /// closed otherwise.
    pub inherited_operational: Option<(String, RawFd)>,
    /// The audit log the lifecycle hooks write to. Empty while the
    /// access-log store is not open; events still reach the sinks.
    pub log_store: LogStoreSlot,
    /// The traffic history, where the followers' rows join this node's.
    pub traffic_history: TrafficHistoryHandle,
    /// The alert dispatcher (`ClusterNodeLeft`, `ClusterDrift`).
    pub alert_sender: AlertSender,
    /// The proxy's configuration-reload signal. The control plane
    /// subscribes to it and replicates the new generation to the fleet
    /// after every local mutation (Story 9.4 AC #3).
    pub config_reload: watch::Sender<u64>,
    /// The data directory, where the fan-in database is created
    /// beside `lorica.db` and `access-log.db` (Story 9.6 AC #2).
    pub data_dir: std::path::PathBuf,
}

/// Live handles for a running control-plane cluster plane. Dropping
/// the handles does not stop the listeners; `shutdown` does.
pub(crate) struct ClusterPlane {
    /// The mandatory-mTLS operational listener.
    pub operational: OperationalHandle,
    /// The token-gated enrollment listener.
    pub enrollment: EnrollmentHandle,
    /// The transport crate's fleet handle (roster, sessions, CA, the
    /// replication coordinator).
    pub control: Arc<ControlPlane>,
    /// The same handle plus the drift bookkeeping, shared with the
    /// management API so the report an operator reads and the alert
    /// loop that suppresses per node are one object (Story 9.4 AC #12).
    pub runtime: Arc<ControlPlaneRuntime>,
    /// Operational-listener counters, bridged into Prometheus at
    /// scrape time.
    pub operational_stats: Arc<OperationalStats>,
    /// Enrollment-listener counters, bridged into Prometheus at
    /// scrape time.
    pub enrollment_stats: Arc<EnrollmentStats>,
    /// The liveness publisher and the last-seen flush.
    tasks: Vec<JoinHandle<()>>,
    /// A long-lived dup of the operational socket, kept only so the
    /// next hot upgrade can hand the SAME kernel socket over.
    handoff_listener: std::net::TcpListener,
    /// The operational bind, the key the handoff table uses.
    operational_bind: std::net::SocketAddr,
    /// The enrollment bind, held even while the listener is closed (no
    /// live token): it binds again on the next token, so its port stays
    /// reserved.
    enrollment_bind: std::net::SocketAddr,
}

impl ClusterPlane {
    /// The cluster entries for the hot-upgrade FD table: the
    /// operational socket under its role-qualified key.
    pub fn handoff_fds(&self) -> Vec<(ClusterListenerRole, String, RawFd)> {
        vec![(
            ClusterListenerRole::Operational,
            self.operational_bind.to_string(),
            self.handoff_listener.as_raw_fd(),
        )]
    }

    /// The operational bind's port, so another listener family's
    /// validator can refuse to share it (`ReservedPorts::cluster`).
    pub fn operational_port(&self) -> u16 {
        self.operational_bind.port()
    }

    /// The enrollment bind's port, reserved like the operational one
    /// (`ReservedPorts::enrollment`).
    pub fn enrollment_port(&self) -> u16 {
        self.enrollment_bind.port()
    }

    /// Stop both listeners, every established session and the
    /// background tasks.
    pub fn shutdown(self) {
        self.operational.shutdown();
        self.enrollment.shutdown();
        for task in self.tasks {
            task.abort();
        }
    }
}

/// Close an inherited descriptor this process will not use.
pub(crate) fn close_inherited_fd(fd: RawFd) {
    // SAFETY: `fd` was received via SCM_RIGHTS in
    // `pull_inherited_listeners`, is owned exclusively by this process
    // and is wrapped exactly once; dropping the `OwnedFd` closes it.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
}

/// A UUID v4 string from the process RNG (the node id every label and
/// audit entry uses).
fn new_node_id() -> String {
    let mut bytes: [u8; 16] = rand::random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// The audit identity of an event that arrived on the cluster plane
/// (no management session behind it): operator `cluster`, role
/// `node`, the peer address as the source.
fn plane_audit_ctx(peer: SocketAddr) -> AuditContext {
    AuditContext {
        ip: peer.ip().to_string(),
        ..AuditContext::node("cluster")
    }
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::Internal(e.to_string())
}

/// Why a renewal request over a session was refused. No HTTP is
/// involved on this path (the peer gets the opaque status); the
/// variant is what the journal line carries.
#[derive(Debug)]
enum RenewRefusal {
    /// No registry row for the session's node id.
    NotRegistered,
    /// The node is not `Active` (AC #5: a pending or revoked node
    /// receives no certificate).
    NotActive(&'static str),
    /// The current certificate has more than the accept window left.
    NotDue(DateTime<Utc>),
    /// A grant was issued inside the cooldown.
    Cooldown,
    /// The store or the CA failed.
    Internal(String),
}

impl std::fmt::Display for RenewRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRegistered => write!(f, "node not registered"),
            Self::NotActive(status) => {
                write!(f, "node is {status}; only an active node renews (AC #5)")
            }
            Self::NotDue(not_after) => write!(
                f,
                "certificate is valid until {}; renewal is not due",
                not_after.to_rfc3339()
            ),
            Self::Cooldown => write!(f, "renewal cooldown: one grant per hour per node"),
            Self::Internal(reason) => write!(f, "{reason}"),
        }
    }
}

/// What phase one of a redemption decided under the store lock.
struct BurnedToken {
    node_id: String,
    public_id: String,
}

/// Sign on the blocking pool with no store lock held (the module doc's
/// rule).
async fn sign_node_leaf(
    control: &Arc<ControlPlane>,
    node_id: &str,
    spki_der: Vec<u8>,
) -> Result<IssuedLeaf, String> {
    let control = Arc::clone(control);
    let node_id = node_id.to_string();
    tokio::task::spawn_blocking(move || control.issue_node_leaf(&node_id, &spki_der))
        .await
        .map_err(|e| format!("signing task failed: {e}"))?
        .map_err(|e| e.to_string())
}

/// The redemption pipeline (Story 9.3 AC #1/#3/#4/#5), separable from
/// the audit and refresh side effects so it can be tested against a
/// real store:
///
/// 1. under the store lock: ONE indexed lookup and ONE constant-time
///    verification (a dummy digest when the id is unknown), the
///    mint-time bindings, the key allowlist, then the atomic burn;
/// 2. with no lock: the certificate is signed on a bare public key;
/// 3. under the store lock again: the registry row.
///
/// A signing failure after the burn leaves a burned token and a loud
/// error: the operator mints another. The `Ok(Err(reason))` layer is
/// the refusal diagnostic that stays in the journal.
pub(crate) async fn redeem_with_store(
    store: &Arc<Mutex<ConfigStore>>,
    control: &Arc<ControlPlane>,
    request: EnrollRequest,
    now: DateTime<Utc>,
) -> Result<EnrollGrant, EnrollRefusal> {
    let peer = request.peer;
    let public_key_der = request.public_key_der.clone();
    let node_name = request.node_name.clone();
    let build_version = request.build_version.clone();
    let schema_version = request.schema_version;

    // Phase 1: verify, bind, allowlist, burn.
    let burned = db_blocking(store, move |store| {
        let token_row = store.get_join_token(&request.public_id).map_err(internal)?;
        let key = store.token_hmac_key().map_err(internal)?;
        let stored = token_row
            .as_ref()
            .map(|t| t.secret_hmac.clone())
            .unwrap_or_else(token::dummy_secret_hmac_hex);
        let verified = token::verify_secret(&key, &request.secret, &stored);
        let Some(token_row) = token_row.filter(|_| verified) else {
            return Ok(Err("unknown token or wrong secret"));
        };
        // The binding is mandatory at mint time since the Story 9.5 QA
        // (D15), and it is enforced here as a REQUIREMENT rather than
        // as an optional check: an unbound row can only come from a
        // token minted by an older build, and honouring it would
        // reopen the path where a joiner claims a name a route already
        // selects. Failing closed costs that operator one new token.
        let Some(bound) = &token_row.bound_node_name else {
            return Ok(Err(
                "this token is not bound to a node name; mint a new one",
            ));
        };
        if *bound != request.node_name {
            return Ok(Err("node name does not match the token's binding"));
        }
        if let Some(cidr) = &token_row.bound_source_cidr {
            let inside = cidr
                .parse::<ipnet::IpNet>()
                .map(|net| net.contains(&peer.ip()))
                .unwrap_or(false);
            if !inside {
                return Ok(Err("source address is outside the token's CIDR binding"));
            }
        }
        // Node names are UNIQUE since Story 9.5 migration 53, because
        // the name is what an operator writes in a route's
        // `node_selector`. Checked BEFORE the burn and answered as a
        // refusal, so a colliding name costs the operator a retry with
        // a different name rather than a burned token and a constraint
        // error out of the store.
        //
        // The name is still not an authorization input: entitlement is
        // resolved to a node id on the control plane (Story 9.5 D3).
        // Uniqueness is for the operator, not for the security model.
        let taken = store
            .list_cluster_nodes()
            .map_err(internal)?
            .into_iter()
            .any(|node| node.name == request.node_name);
        if taken {
            return Ok(Err("a node with this name is already enrolled"));
        }
        // The key must be acceptable BEFORE the burn: a bad key must
        // not consume a good token.
        if lorica_cluster::ca::check_public_key_allowlist(&request.public_key_der).is_err() {
            return Ok(Err(
                "public key is not on the allowlist (Ed25519, P-256, RSA-2048+)",
            ));
        }
        let node_id = new_node_id();
        if !store
            .burn_join_token(&token_row.public_id, &node_id, now)
            .map_err(internal)?
        {
            return Ok(Err("token expired, already redeemed or revoked"));
        }
        Ok::<_, ApiError>(Ok(BurnedToken {
            node_id,
            public_id: token_row.public_id,
        }))
    })
    .await
    .map_err(|e| EnrollRefusal::Internal(e.to_string()))?
    .map_err(EnrollRefusal::Refused)?;

    // Phase 2: sign, lock-free.
    let issued = sign_node_leaf(control, &burned.node_id, public_key_der)
        .await
        .map_err(|e| {
            error!(
                node_id = %burned.node_id,
                token_public_id = %burned.public_id,
                error = %e,
                "token burned but the node certificate could not be signed; mint another token"
            );
            EnrollRefusal::Internal(e)
        })?;

    // Phase 3: the registry row.
    let status = if control.auto_activate {
        NodeStatus::Active
    } else {
        NodeStatus::Pending
    };
    let node_id = burned.node_id.clone();
    let row = ClusterNode {
        node_id: node_id.clone(),
        name: node_name,
        cert_fingerprint: issued.fingerprint_sha256.clone(),
        cert_serial: issued.serial_hex.clone(),
        prev_cert_fingerprint: None,
        prev_cert_serial: None,
        address: peer.to_string(),
        version: build_version,
        schema_version: i64::from(schema_version),
        status,
        enrolled_at: now,
        last_seen_at: Some(now),
        applied_config_generation: 0,
        applied_config_hash: String::new(),
        cert_not_after: issued.not_after,
        revoked_at: None,
        reserved_ports: None,
    };
    db_blocking(store, move |store| {
        store.create_cluster_node(&row).map_err(internal)
    })
    .await
    .map_err(|e| EnrollRefusal::Internal(e.to_string()))?;

    Ok(EnrollGrant {
        node_id,
        cert_pem: issued.cert_pem,
        ca_pem: control.ca_pem().to_string(),
        status: status.as_str().to_string(),
        cert_not_after: issued.not_after.to_rfc3339(),
    })
}

/// The binary's redemption and lifecycle hooks: the store, the CA
/// (through the control-plane handle), the audit log and the alert
/// dispatcher behind the transport crate's traits.
///
/// A cloneable handle rather than the state itself, because the hooks
/// that commit a registry write (enrolment, renewal, leave, retiring a
/// superseded certificate) run on a task of their own that owns a
/// clone. A hook's future is dropped when its listener stops waiting
/// for it (the enrollment connection's time budget, a listener shutting
/// down), and a hook dropped between the commit and the refresh, the
/// alert or the audit row would leave the store, the acceptor and the
/// trail disagreeing.
#[derive(Clone)]
struct FleetHandlers(Arc<FleetState>);

impl std::ops::Deref for FleetHandlers {
    type Target = FleetState;

    fn deref(&self) -> &FleetState {
        &self.0
    }
}

/// The most routes this node does not know a follower may name: ones
/// deleted since it recorded them. The bound on what a node can have
/// stored, together with the retention.
const UNKNOWN_ROUTES_MAX: usize = 200;

/// The route ids one node's traffic figures were taken under.
#[derive(Default)]
struct SentRoutes {
    taken: HashSet<String>,
    /// How many of them were no route of this node's configuration.
    unknown: usize,
}

struct FleetState {
    control: Arc<ControlPlane>,
    /// The same control plane with its refresh coalescer: every roster
    /// write below refreshes through it (backlog #79).
    runtime: Arc<ControlPlaneRuntime>,
    store: Arc<Mutex<ConfigStore>>,
    log_store: LogStoreSlot,
    traffic_history: TrafficHistoryHandle,
    /// The routes each node has sent traffic figures of.
    traffic_routes: StdMutex<HashMap<String, SentRoutes>>,
    alert_sender: AlertSender,
    /// Last renewal grant per node, for [`RENEWAL_COOLDOWN`].
    renewals: StdMutex<HashMap<String, Instant>>,
    /// The fan-in database (Story 9.6 AC #2). `None` when it could
    /// not be opened, in which case telemetry is refused rather than
    /// silently dropped: a control plane that cannot store what its
    /// fleet reports should say so.
    telemetry: Option<Arc<ClusterTelemetryStore>>,
    /// Per-node ingest budgets and the storage watermark (AC #8).
    quota: IngestQuota,
    /// The same reload signal every configuration mutation fires, so a
    /// roster write that changes what a `node_selector` resolves to
    /// runs a replication round like any other configuration change
    /// (Story 10.0).
    config_reload: watch::Sender<u64>,
}

impl FleetState {
    /// Refresh and wait. Enrolment and renewal hand the node a
    /// certificate it dials with straight away, so its fingerprint must
    /// be in the roster before the grant leaves; a fire-and-forget
    /// refresh would let that first handshake be refused as unknown.
    async fn refresh(&self) {
        if let Err(e) = self.runtime.refresh(&self.store).await {
            error!(error = %e, "cluster plane: roster/CRL refresh failed");
        }
    }

    /// Fire the reload signal, the way `ApiState::notify_config_changed`
    /// does for a configuration mutation.
    ///
    /// # Which roster writes need this, and which do not
    ///
    /// `SelectorResolution::from_rows` is built from the
    /// `(name, node_id)` rows of `cluster_nodes`, every status
    /// included, so only a write that ADDS, REMOVES or RENAMES a row
    /// can change what a selector entry resolves to. Enrolment
    /// (`create_cluster_node`, the one call below) is the only runtime
    /// write that does. Activation and revocation flip `status` and
    /// leave the name and the id alone, so they change no cut and
    /// firing for them would cost the whole fleet a reload for
    /// nothing. The migration-53 duplicate-name rename runs at boot,
    /// before any signal could be delivered, and is caught by
    /// [`seed_accepted_config`] instead.
    fn signal_fleet_change(&self) {
        let next = *self.config_reload.borrow() + 1;
        let _ = self.config_reload.send(next);
    }

    /// The audit row a hook's unit owes if it panics; see [`OwedAudit`].
    fn owed_audit(
        &self,
        peer: SocketAddr,
        action: &'static str,
        target: (&'static str, String),
    ) -> OwedAudit {
        OwedAudit {
            log_store: self.log_store.store(),
            ctx: plane_audit_ctx(peer),
            action,
            target,
        }
    }

    async fn audit(
        &self,
        peer: SocketAddr,
        action: &str,
        target: (&str, &str),
        after: Option<serde_json::Value>,
    ) {
        record_with_store(
            self.log_store.store(),
            &plane_audit_ctx(peer),
            action,
            target,
            None,
            after.as_ref(),
        )
        .await;
    }

    /// Whether `node_id` may be granted a renewal now. The grant is
    /// recorded by [`Self::record_renewal_grant`] once it actually
    /// held, so a signing or store failure does not lock the node out
    /// for the cooldown.
    fn renewal_allowed(&self, node_id: &str) -> bool {
        let mut renewals = self.renewals.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        // Keep the map bounded by the fleet: drop entries past the
        // cooldown while we are here.
        renewals.retain(|_, granted| now.duration_since(*granted) < RENEWAL_COOLDOWN);
        !renewals.contains_key(node_id)
    }

    fn record_renewal_grant(&self, node_id: &str) {
        self.renewals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(node_id.to_string(), Instant::now());
    }
}

impl FleetState {
    /// The enrolment pipeline end to end: burn, sign, register, then
    /// the refresh, the replication signal, the window recount and the
    /// audit row the new node is owed.
    async fn enrol(&self, request: EnrollRequest) -> Result<EnrollGrant, EnrollRefusal> {
        let peer = request.peer;
        let node_name = request.node_name.clone();
        let public_id = request.public_id.clone();
        let grant = redeem_with_store(&self.store, &self.control, request, Utc::now()).await?;
        self.refresh().await;
        // A new `(name, node_id)` row is a change to what every
        // `node_selector` resolves to, which is half of what a
        // per-recipient payload is a function of. Left unsignalled
        // it would move every cut without moving the generation.
        self.signal_fleet_change();
        match publish_token_liveness(&self.control, &self.store).await {
            Ok(live) => info!(live_tokens = live, "join token redeemed"),
            Err(e) => error!(error = %e, "token liveness recount failed"),
        }
        self.audit(
            peer,
            ENROL_ACTION,
            ("cluster_node", &grant.node_id),
            Some(serde_json::json!({
                "name": node_name,
                "status": grant.status,
                "token_public_id": public_id,
            })),
        )
        .await;
        Ok(grant)
    }
}

impl FleetState {
    /// `rows` without those of routes `node_id` cannot have served: a
    /// node that invents ids would fill the history for every other.
    ///
    /// The configuration is read for an id not seen from the node yet.
    async fn of_acceptable_routes(
        &self,
        node_id: &str,
        rows: Vec<lorica_cluster::TelemetryTrafficRow>,
    ) -> Result<Vec<lorica_cluster::TelemetryTrafficRow>, ApiError> {
        let new: HashSet<String> = {
            let sent = self
                .traffic_routes
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let taken = sent.get(node_id).map(|routes| &routes.taken);
            rows.iter()
                .map(|row| &row.route_id)
                .filter(|id| !id.is_empty() && *id != UNMATCHED_ROUTE_LABEL)
                .filter(|id| !taken.is_some_and(|taken| taken.contains(*id)))
                .cloned()
                .collect()
        };
        if new.is_empty() {
            return Ok(rows);
        }
        let looked_up = db_blocking(&self.store, move |store| {
            new.into_iter()
                .map(|id| Ok((store.get_route(&id)?.is_some(), id)))
                .collect::<lorica_config::Result<Vec<_>>>()
        })
        .await?;
        let mut sent = self
            .traffic_routes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let routes = sent.entry(node_id.to_string()).or_default();
        let mut left_out = HashSet::new();
        for (known, id) in looked_up {
            if known {
                routes.taken.insert(id);
            } else if routes.unknown < UNKNOWN_ROUTES_MAX {
                routes.unknown += 1;
                routes.taken.insert(id);
            } else {
                left_out.insert(id);
            }
        }
        if left_out.is_empty() {
            return Ok(rows);
        }
        warn!(
            node_id,
            routes = left_out.len(),
            "a node sent traffic figures of routes this control plane does not know; they are left out"
        );
        Ok(rows
            .into_iter()
            .filter(|row| !left_out.contains(&row.route_id))
            .collect())
    }

    /// Store the traffic history rows of the node the session proved.
    /// Returns what to acknowledge: all of them, or none, which leaves
    /// them on the node to be sent again.
    async fn store_traffic(
        &self,
        node_id: &str,
        rows: Vec<lorica_cluster::TelemetryTrafficRow>,
    ) -> u64 {
        if rows.is_empty() {
            return 0;
        }
        let sent = rows.len() as u64;
        let Some(history) = self.traffic_history.store() else {
            return 0;
        };
        let rows = match self.of_acceptable_routes(node_id, rows).await {
            Ok(rows) => rows,
            Err(e) => {
                warn!(node_id, error = %e, "the routes of a node's traffic history could not be checked; the node sends it again");
                return 0;
            }
        };
        let stamped = node_id.to_string();
        let stored = tokio::task::spawn_blocking(move || {
            if history.used_bytes() >= lorica_cluster::DEFAULT_STORAGE_CAP_BYTES {
                return Err("the traffic history is at its size limit".to_string());
            }
            let rows: Vec<StoredRow> = rows.into_iter().map(StoredRow::from_wire).collect();
            history.replace_fanned_in(&stamped, &rows, chrono::Utc::now().timestamp())
        })
        .await
        .unwrap_or_else(|e| Err(format!("the traffic history task failed: {e}")));
        match stored {
            Ok(_) => sent,
            Err(e) => {
                warn!(node_id, error = %e, "a node's traffic history was not stored; the node keeps it and sends it again");
                0
            }
        }
    }
}

impl EnrollmentHandler for FleetHandlers {
    fn redeem(&self, request: EnrollRequest) -> BoxFuture<'_, Result<EnrollGrant, EnrollRefusal>> {
        let fleet = self.clone();
        Box::pin(async move {
            // Detached from the burn on: a joiner that hangs up after its
            // token burned must still leave a registered row the roster
            // knows and an audit row naming the token.
            // The node id is minted inside the unit, so a panicking
            // one is recorded against the token it burned.
            let owed = fleet.owed_audit(
                request.peer,
                ENROL_ACTION,
                ("cluster_token", request.public_id.clone()),
            );
            detached_audited("enrolment", owed, async move { fleet.enrol(request).await })
                .await
                .map_err(|e| EnrollRefusal::Internal(e.to_string()))?
        })
    }
}

impl SessionHandler for FleetHandlers {
    fn on_session_established(
        &self,
        node_id: &str,
        via_previous_certificate: bool,
        _peer: SocketAddr,
        _build_version: &str,
        _schema_version: u32,
    ) -> BoxFuture<'_, ()> {
        let node_id = node_id.to_string();
        let fleet = self.clone();
        Box::pin(async move {
            // The store is touched only when there is something to
            // retire: the first session on a renewed certificate closes
            // the grace window on the superseded one (AC #12). Live
            // facts (address, version, last seen) reach the registry
            // through the periodic flush, so an ordinary session, or a
            // node reconnecting in a loop, never takes the store lock.
            if via_previous_certificate
                || !fleet.control.roster.has_superseded_certificate(&node_id)
            {
                return;
            }
            // Detached: a retirement whose refresh is skipped leaves the
            // serial on the CRL in the store and admitted by the acceptor.
            let retire = async move { fleet.retire_superseded_certificate(node_id).await };
            if let Err(e) = detached("certificate retirement", retire).await {
                error!(error = %e, "retiring the superseded certificate failed");
            }
        })
    }

    fn on_renew(&self, request: RenewRequest) -> BoxFuture<'_, Result<RenewGrant, String>> {
        let fleet = self.clone();
        Box::pin(async move {
            let owed = fleet.owed_audit(
                request.peer,
                RENEW_ACTION,
                ("cluster_node", request.node_id.clone()),
            );
            detached_audited("renewal", owed, async move {
                fleet
                    .renew(request)
                    .await
                    .map_err(|refusal| refusal.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        })
    }

    fn on_leave(&self, node_id: &str, peer: SocketAddr) -> BoxFuture<'_, Result<(), String>> {
        let node_id = node_id.to_string();
        let fleet = self.clone();
        Box::pin(async move {
            // Detached as a whole, like every hook here that commits:
            // the alert and the audit row must not depend on the session
            // task carrying this call outliving the revocation.
            let owed = fleet.owed_audit(peer, LEAVE_ACTION, ("cluster_node", node_id.clone()));
            detached_audited(
                "leave",
                owed,
                async move { fleet.leave(node_id, peer).await },
            )
            .await
            .map_err(|e| e.to_string())?
        })
    }

    fn on_identity_refused(
        &self,
        fingerprint: &str,
        peer: SocketAddr,
        reason: &'static str,
    ) -> BoxFuture<'_, ()> {
        let fingerprint = fingerprint.to_string();
        Box::pin(async move {
            self.audit(
                peer,
                "cluster.identity.refused",
                ("cluster_certificate", &fingerprint),
                Some(serde_json::json!({ "reason": reason })),
            )
            .await;
        })
    }

    fn on_protocol_violation(&self, node_id: &str, peer: SocketAddr) -> BoxFuture<'_, ()> {
        let node_id = node_id.to_string();
        Box::pin(async move {
            self.audit(
                peer,
                "cluster.protocol.violation",
                ("cluster_node", &node_id),
                None,
            )
            .await;
        })
    }

    fn on_telemetry_push(
        &self,
        node_id: &str,
        mut batch: lorica_cluster::TelemetryPush,
    ) -> BoxFuture<'_, Result<lorica_cluster::TelemetryPushAck, String>> {
        let node_id = node_id.to_string();
        Box::pin(async move {
            // Before everything that may refuse or shed the batch: the
            // figures are bounded by routes and time, not by traffic.
            let traffic_cursor = batch.traffic_cursor;
            let accepted_traffic = self
                .store_traffic(&node_id, std::mem::take(&mut batch.traffic))
                .await;
            let Some(telemetry) = self.telemetry.as_ref() else {
                // Refused rather than silently accepted: a control
                // plane that cannot store what its fleet reports must
                // not tell the fleet it did.
                return Err("the telemetry database is not open".to_string());
            };

            // Audit rows first, and outside every shedding decision
            // below (Story 9.9 AC #2): charged against the quota, never
            // shed by it, see `lorica_fleet::ingest`. The watermark's
            // own comment already says audit writes keep the volume
            // when telemetry is dropped; this is that rule applied to
            // the rows that arrive over the fan-in rather than only to
            // local ones.
            //
            // They land in `audit_log` beside the local rows, not in
            // the telemetry database: verify and retention operate on
            // one table, partitioned by node.
            //
            // Bounded on the wire by `MAX_TELEMETRY_AUDIT`, so exempt
            // from shedding is not the same as unbounded.
            let (batch, audit_rows) = ChargedBatch::take_audit(batch);
            let accepted_audit = if audit_rows.is_empty() {
                0
            } else {
                let Some(log_store) = self.log_store.store() else {
                    // Refused, not silently dropped, for the same
                    // reason the missing telemetry database is: a
                    // control plane that cannot store what its fleet
                    // reports must not tell the fleet it did.
                    return Err("the audit log is not open on this node".to_string());
                };
                let stamped = node_id.clone();
                // Refused rather than clamped. A row id that does not
                // fit is a peer sending something the schema cannot
                // hold, and clamping it to `i64::MAX` would insert a
                // row whose position in the chain is a lie, breaking
                // the ordering `verify` depends on with no diagnostic
                // pointing at the cause. Unreachable today, since the
                // sender's ids are positive rowids; the point is that
                // the next thing to touch this field cannot make it
                // silent.
                let rows: Vec<lorica_api::audit::FannedInAuditRow> = audit_rows
                    .into_iter()
                    .map(|r| {
                        let origin_id = i64::try_from(r.origin_id).map_err(|_| {
                            "a fanned-in audit row carries an out-of-range origin id".to_string()
                        })?;
                        Ok(lorica_api::audit::FannedInAuditRow {
                            origin_id,
                            timestamp: r.timestamp,
                            operator_username: r.operator_username,
                            operator_role: r.operator_role,
                            action: r.action,
                            target_type: r.target_type,
                            target_id: r.target_id,
                            before_payload_hash: r.before_payload_hash,
                            after_payload_hash: r.after_payload_hash,
                            ip: r.ip,
                            user_agent: r.user_agent,
                            prev_chain_hash: r.prev_chain_hash,
                            chain_hash: r.chain_hash,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                tokio::task::spawn_blocking(move || {
                    // `stamped` is the id the SESSION proved, like
                    // every other fanned-in row.
                    log_store.insert_fanned_in_audit(&stamped, &rows)
                })
                .await
                .map_err(|e| format!("the audit fan-in task failed: {e}"))??
            };

            // The storage watermark's input. Off the executor with the
            // rest of the blocking work.
            let measured = Arc::clone(telemetry);
            let used = tokio::task::spawn_blocking(move || measured.used_bytes())
                .await
                .map_err(|e| format!("the storage watermark task failed: {e}"))?;
            let stats = IngestStats {
                storage_used_bytes: used,
                storage_cap_bytes: lorica_cluster::DEFAULT_STORAGE_CAP_BYTES,
            };
            let outcome = lorica_fleet::ingest::admit(&batch, &node_id, &stats, &self.quota);
            if let Some((reason, dropped)) = outcome.dropped() {
                lorica_api::metrics::inc_cluster_telemetry_dropped(
                    &node_id,
                    reason.label(),
                    dropped,
                );
            }
            let mut batch = batch.into_batch();
            let admission = match outcome {
                IngestOutcome::StorageShed { retry_after_s, .. } => {
                    warn!(
                        node_id,
                        used_bytes = used,
                        cap_bytes = lorica_cluster::DEFAULT_STORAGE_CAP_BYTES,
                        bans_shed = batch.bans.len(),
                        "shedding telemetry fleet-wide: the fan-in database is at its cap, which means retention is not keeping up. Configuration and audit writes keep the rest of the volume. The ban snapshot is shed too, so the fleet ban view goes stale until this clears"
                    );
                    return Ok(lorica_cluster::TelemetryPushAck {
                        retry_after_s,
                        // Already stored: the watermark sheds telemetry,
                        // never the audit trail.
                        accepted_audit,
                        audit_cursor: batch.audit_cursor,
                        stream_cursor: batch.stream_cursor,
                        accepted_traffic,
                        traffic_cursor,
                        ..Default::default()
                    });
                }
                IngestOutcome::Admitted(admission) => admission,
            };
            if admission.quota_dropped > 0 {
                warn!(
                    node_id,
                    shed = admission.quota_dropped,
                    offered = batch.access.len() + batch.waf.len() + batch.stream.len(),
                    "the node is over its telemetry ingest quota; the excess is dropped and counted"
                );
            }

            // The ban snapshot is authoritative for the node that sent
            // it: an address absent from it is no longer banned there
            // (decision D3).
            let ban_count = if admission.apply_bans {
                let telemetry_for_bans = Arc::clone(telemetry);
                let bans = std::mem::take(&mut batch.bans);
                let ban_node = node_id.clone();
                tokio::task::spawn_blocking(move || {
                    telemetry_for_bans.replace_ban_snapshot(&ban_node, &bans)
                })
                .await
                .map_err(|e| format!("the ban snapshot task failed: {e}"))??
            } else {
                0
            };

            let store = Arc::clone(telemetry);
            let stamped = node_id.clone();
            let access: Vec<_> = batch
                .access
                .into_iter()
                .take(admission.take_access)
                .collect();
            let waf: Vec<_> = batch.waf.into_iter().take(admission.take_waf).collect();
            let stream: Vec<_> = batch
                .stream
                .into_iter()
                .take(admission.take_stream)
                .collect();
            let outcome = tokio::task::spawn_blocking(move || {
                // `stamped` is the id the SESSION proved. Nothing in
                // the batch names a node (decision D2).
                store.ingest(&stamped, &access, &waf, &stream)
            })
            .await
            .map_err(|e| format!("the telemetry ingest task failed: {e}"))??;

            lorica_api::metrics::inc_cluster_telemetry_ingested(
                &node_id,
                outcome.access + outcome.waf + outcome.stream,
            );
            Ok(lorica_cluster::TelemetryPushAck {
                accepted_access: outcome.access,
                accepted_waf: outcome.waf,
                accepted_bans: ban_count,
                retry_after_s: admission.retry_after_s,
                access_cursor: batch.access_cursor,
                waf_cursor: batch.waf_cursor,
                accepted_audit,
                audit_cursor: batch.audit_cursor,
                accepted_stream: outcome.stream,
                stream_cursor: batch.stream_cursor,
                accepted_traffic,
                traffic_cursor,
            })
        })
    }

    /// A follower asks for certificate keys it lacks (Story 9.5 AC #8).
    ///
    /// The id list is a hint about what the node is missing, never an
    /// authorization input: entitlement is re-resolved here from the
    /// store for every id, and an id the node is not selected for is
    /// dropped in silence rather than refused, so the answer does not
    /// tell the node whether that certificate exists. Answering with
    /// fewer bundles than were asked for, or none, is the normal case.
    fn on_cert_pull(
        &self,
        node_id: &str,
        cert_ids: Vec<String>,
    ) -> BoxFuture<'_, Result<Vec<CertBundle>, String>> {
        let node_id = node_id.to_string();
        Box::pin(async move {
            let entitled_to = node_id.clone();
            let bundles = db_blocking(&self.store, move |store| {
                let mut out: Vec<CertBundle> = Vec::new();
                for cert_id in cert_ids.iter().take(lorica_cluster::MAX_CERT_BUNDLES) {
                    // Entitlement is resolved HERE, from the store, and
                    // never from what the peer asked for (Story 9.5
                    // D3). The id list is a hint about what the node is
                    // missing, not an authorization input.
                    let recipients = store.cert_key_recipients(cert_id).map_err(internal)?;
                    if !recipients.iter().any(|id| id == &entitled_to) {
                        continue;
                    }
                    let Some(cert) = store.get_certificate(cert_id).map_err(internal)? else {
                        continue;
                    };
                    if cert.key_pem.is_empty() {
                        continue;
                    }
                    out.push(cert_bundle(&cert));
                }
                Ok::<_, ApiError>(out)
            })
            .await
            .map_err(|e| e.to_string())?;
            // A node asking for something it is not selected for gets
            // silence on that id rather than a refusal: the answer must
            // not tell it whether the certificate exists at all.
            info!(node_id, sent = bundles.len(), "answered a certificate pull");
            lorica_api::metrics::inc_cluster_cert_push_by(&node_id, "served", bundles.len());
            Ok(bundles)
        })
    }

    fn on_config_pull(
        &self,
        node_id: &str,
        applied: AppliedConfig,
    ) -> BoxFuture<'_, Result<Option<ConfigPayload>, String>> {
        let node_id = node_id.to_string();
        Box::pin(async move {
            let accepted = &self.control.accepted;
            let expected = accepted.expected_for(&node_id);
            if !expected.is_behind(&applied) {
                // The node is where the fleet is. If it was quarantined
                // for slow or refused Prepares, it has converged on its
                // own and belongs back in the commit set, which is the
                // release the documentation promises.
                if self
                    .control
                    .replication
                    .release_converged(&node_id, expected.generation)
                {
                    info!(
                        node_id,
                        "node released from replication quarantine: it converged"
                    );
                }
                return Ok(None);
            }
            // Served from the ACCEPTED source, never re-read from the
            // store. Three reasons: a pull must not be able to make the
            // control plane walk every replicated table under the store
            // lock, it must never hand out a generation the fleet
            // aborted, and what it hands out is the caller's own cut
            // (Story 10.0), not the fleet's configuration.
            let Some(payload) = accepted.payload_for(&node_id) else {
                return Err("no configuration has been accepted by the fleet yet".to_string());
            };
            info!(
                node_id,
                from_generation = applied.generation,
                to_generation = payload.generation,
                "serving a configuration pull"
            );
            lorica_api::metrics::inc_cluster_config_apply(&node_id, "pulled");
            Ok(Some(payload))
        })
    }
}

impl FleetState {
    /// Retire the superseded certificate a node's first session on its
    /// renewed one closes the grace window on (AC #12).
    async fn retire_superseded_certificate(&self, node_id: String) {
        let id = node_id.clone();
        let retired = db_blocking(&self.store, move |store| {
            store
                .retire_previous_cluster_certificate(&id, Utc::now())
                .map_err(internal)
        })
        .await;
        match retired {
            Ok(Some(serial)) => {
                info!(
                    node_id,
                    serial, "superseded node certificate retired to the CRL"
                );
                // Not awaited: nothing this hook does depends on it,
                // and a fleet reconnecting after a renewal wave would
                // otherwise hold each new session on a refresh.
                self.runtime.request_refresh(&self.store);
            }
            Ok(None) => {}
            Err(e) => error!(node_id, error = %e, "retiring the superseded certificate failed"),
        }
    }

    /// A cooperative leave (AC #13): the revocation, then the alert and
    /// the audit row it is owed.
    async fn leave(&self, node_id: String, peer: SocketAddr) -> Result<(), String> {
        // A node id is a fresh UUID per enrolment, so a fleet
        // with churn would otherwise accumulate one spend entry
        // per historical node for the life of the process.
        self.quota.forget(&node_id);
        let outcome = revoke_node(&self.runtime, &self.store, &node_id, Utc::now())
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "node not registered".to_string())?;
        // The row flipped and the session is gone: alert and audit
        // that BEFORE surfacing a refresh failure (AC #13 says both
        // sides audit, and a revocation with no trail is worse than
        // a refused leave).
        warn!(node_id, name = %outcome.node.name, %peer, "node left the fleet; revoked");
        self.alert_sender.send(
            AlertEvent::new(
                AlertType::ClusterNodeLeft,
                format!(
                    "cluster node {} ({}) left the fleet",
                    outcome.node.name, node_id
                ),
            )
            .with_detail("node_id", node_id.clone())
            .with_detail("node_name", outcome.node.name.clone())
            .with_detail("peer", peer.to_string())
            // A cooperative leave wipes the node's copy of these
            // keys (Story 9.3 AC #13), but the wipe is the node's
            // word; the operator re-issues on the same evidence a
            // revocation gives them.
            .with_detail(
                "certificates_to_reissue",
                outcome.certificates_to_reissue.join(","),
            ),
        );
        self.audit(
            peer,
            LEAVE_ACTION,
            ("cluster_node", &node_id),
            Some(serde_json::json!({
                "name": outcome.node.name,
                "status": "revoked",
                "certificates_to_reissue": outcome.certificates_to_reissue,
                "refresh_error": outcome.refresh_error.as_ref().map(|e| e.to_string()),
            })),
        )
        .await;
        match outcome.refresh_error {
            Some(e) => Err(e.to_string()),
            None => Ok(()),
        }
    }

    /// The renewal pipeline (AC #12): eligibility under a short lock,
    /// signing lock-free, persistence under a second short lock.
    ///
    /// A session on the superseded certificate skips the "is it due"
    /// check: the node holds a grant it never persisted (crash between
    /// the answer and the write), and re-issuing is the only way for it
    /// to leave the grace window on its own. The cooldown still applies.
    async fn renew(&self, request: RenewRequest) -> Result<RenewGrant, RenewRefusal> {
        let node_id = request.node_id.clone();
        let peer = request.peer;
        let id = node_id.clone();
        let now = Utc::now();
        let lost_grant = request.via_previous_certificate;
        // `Ok(Err(refusal))` is the eligibility verdict; the outer
        // error is the store failing.
        db_blocking(&self.store, move |store| {
            let Some(node) = store.get_cluster_node(&id).map_err(internal)? else {
                return Ok::<_, ApiError>(Err(RenewRefusal::NotRegistered));
            };
            if node.status != NodeStatus::Active {
                return Ok(Err(RenewRefusal::NotActive(node.status.as_str())));
            }
            if !lost_grant && node.cert_not_after - now > RENEWAL_ACCEPT_WINDOW {
                return Ok(Err(RenewRefusal::NotDue(node.cert_not_after)));
            }
            Ok(Ok(()))
        })
        .await
        .map_err(|e| RenewRefusal::Internal(e.to_string()))??;
        if !self.renewal_allowed(&node_id) {
            return Err(RenewRefusal::Cooldown);
        }
        if lost_grant {
            warn!(
                node_id,
                %peer,
                "renewal requested over the superseded certificate: re-issuing the lost grant"
            );
        }
        let issued = sign_node_leaf(&self.control, &node_id, request.public_key_der)
            .await
            .map_err(RenewRefusal::Internal)?;
        let id = node_id.clone();
        let persisted = issued.clone();
        let recorded = db_blocking(&self.store, move |store| {
            store
                .record_cluster_node_renewal(
                    &id,
                    &persisted.fingerprint_sha256,
                    &persisted.serial_hex,
                    persisted.not_after,
                    Utc::now(),
                )
                .map_err(internal)
        })
        .await
        .map_err(|e| RenewRefusal::Internal(e.to_string()))?;
        if !recorded {
            return Err(RenewRefusal::NotActive("no longer active"));
        }
        self.record_renewal_grant(&node_id);
        self.refresh().await;
        self.audit(
            peer,
            RENEW_ACTION,
            ("cluster_node", &node_id),
            Some(serde_json::json!({
                "cert_fingerprint": issued.fingerprint_sha256,
                "cert_not_after": issued.not_after.to_rfc3339(),
                "via_previous_certificate": lost_grant,
            })),
        )
        .await;
        Ok(RenewGrant {
            cert_pem: issued.cert_pem,
            cert_not_after: issued.not_after.to_rfc3339(),
        })
    }
}

/// How often the drift evaluation runs on the control plane (Story
/// 9.4 AC #12). Alerts are additionally suppressed per node by the
/// runtime's exponential backoff, so this cadence bounds detection
/// latency, not alert volume.
const DRIFT_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Slack added to the break-glass window when looking for the
/// follower's own audit row: telemetry drains every ten seconds, so a
/// freshly opened window can be real and not yet corroborated.
const DRAIN_SLACK_SECS: i64 = 60;

/// Replicate the configuration this process just reloaded to the
/// fleet (Story 9.4 AC #3/#5/#6): increment the persisted generation,
/// encode the canonical blob and its hash, publish the new version so
/// every handshake and heartbeat advertises it, then run one
/// Prepare/Commit round over the connected active sessions.
///
/// Driven by [`spawn_replication_watch`] off the same signal the
/// local reload runs on. The store commits before that signal fires,
/// so the blob encoded here is the configuration this node owns
/// whether or not its own data plane has finished swapping. Failures
/// are logged and counted; they never fail the mutation that triggered
/// them, which is already committed locally.
pub(crate) async fn replicate_after_reload(
    runtime: &Arc<ControlPlaneRuntime>,
    store: &Arc<Mutex<ConfigStore>>,
) {
    let control = &runtime.control;
    // Encode and increment under ONE store lock. The pair
    // (generation, hash) is treated as atomic by every consumer, so
    // assembling it across two lock acquisitions would let a mutation
    // landing between them publish generation N stamped with the hash
    // of N-1.
    //
    // The encode comes first because the reload signal also fires for
    // changes that never replicate (an operator account, a session, a
    // GeoIP database downloaded by the auto-updater), and the fleet
    // identity hash is exactly the identity of what does replicate: an
    // unchanged identity means there is nothing for the fleet to
    // apply, so the generation does not move and no round runs.
    let accepted_hash = control.accepted.version().hash;
    let encoded = db_blocking(store, move |store| {
        let cfg = lorica_config::canonical::canonical_config(store).map_err(internal)?;
        let blob = lorica_config::canonical::encode_canonical(&cfg).map_err(internal)?;
        // From the bytes we already hold: `canonical_hash` would walk
        // every replicated table and serialise it a second time.
        let blob_hash = lorica_config::canonical::sha256_hex(&blob);
        let nodes = node_rows(store)?;
        // The ROSTER is part of what is compared, not just the blob.
        // A recipient's payload is a function of two sources since
        // Story 10.0: the configuration, and the roster that turns a
        // `node_selector` name into a node id. A node enrolling under
        // a name a route already selects changes every cut without
        // touching one byte of configuration, and comparing the blob
        // alone would call that "nothing to replicate". The fleet
        // would then hold cuts that the next boot, reading the roster
        // as it is THEN, recomputes differently at the same
        // generation, and every node would read as drifted. Folding
        // the roster in makes a roster change a configuration change,
        // so the generation advances with it.
        let hash = lorica_config::canonical::fleet_identity_hash(&blob_hash, &nodes);
        if hash == accepted_hash {
            return Ok::<_, ApiError>(None);
        }
        // A follower refuses a blob whose address lists do not parse
        // (backlog #88), which aborts the round for the whole fleet.
        // The API, the importer and the replica apply all validate, so
        // reaching this means a store written before they did; say so
        // HERE, where the setting and the node are known, instead of
        // leaving the operator with N identical refusals and no cause.
        if let Err(reason) = cfg.global.validate_cidr_lists() {
            warn!(
                %reason,
                "a replicated setting carries a malformed CIDR; every follower will refuse this \
                 configuration until it is corrected through the settings API"
            );
        }
        let generation = store
            .increment_cluster_config_generation()
            .map_err(internal)?;
        // Recorded under the same store lock as the increment, so the
        // pair a restart reads back is the pair this round is about to
        // publish. The increment comes FIRST on purpose: a crash
        // between the two leaves the persisted hash behind the
        // generation, which the boot seed reads as "a round is owed"
        // and repairs by publishing. The reverse order would leave a
        // hash claiming a generation that was never encoded, and the
        // seed would believe it.
        store
            .set_cluster_published_fleet_hash(&hash)
            .map_err(internal)?;
        Ok(Some(FleetPayloads::new(generation, hash, cfg, &nodes)))
    })
    .await;
    let payloads: Arc<FleetPayloads> = match encoded {
        Ok(Some(payloads)) => Arc::new(payloads),
        Ok(None) => {
            info!("configuration reload changed nothing the fleet replicates; no round");
            return;
        }
        Err(e) => {
            error!(error = %e, "cluster replication: could not encode the configuration");
            return;
        }
    };

    let generation = payloads.generation;
    // The round publishes the version itself, and only once Prepare
    // has succeeded fleet-wide: see `AcceptedConfig`.
    let report = control.replicate(payloads).await;
    for node_id in &report.committed {
        lorica_api::metrics::inc_cluster_config_apply(node_id, "committed");
    }
    for (node_id, _) in &report.evicted {
        lorica_api::metrics::inc_cluster_config_apply(node_id, "evicted");
    }
    for (node_id, _) in &report.rejected {
        lorica_api::metrics::inc_cluster_config_apply(node_id, "rejected");
    }
    for (node_id, _) in &report.commit_failed {
        lorica_api::metrics::inc_cluster_config_apply(node_id, "commit_failed");
    }
    if report.aborted {
        warn!(
            generation,
            rejected = report.rejected.len(),
            "cluster replication ABORTED: a follower refused the configuration semantically. The generation was not published, so the fleet stays on the previous one and does not pull this one; THIS node already serves it and is ahead of its own fleet. Fix what the follower refused, or revoke it, then change the configuration again"
        );
        return;
    }
    lorica_api::metrics::set_cluster_config_generation("control_plane", generation);
    if !report.commit_failed.is_empty() && !report.committed.is_empty() {
        warn!(
            generation,
            committed = report.committed.len(),
            commit_failed = report.commit_failed.len(),
            "cluster replication SPLIT FLEET: some nodes committed and others did not; the stragglers reconcile on their next heartbeat"
        );
    } else {
        info!(
            generation,
            committed = report.committed.len(),
            evicted = report.evicted.len(),
            skipped_break_glass = report.skipped_break_glass.len(),
            skipped_quarantined = report.skipped_quarantined.len(),
            "cluster configuration replicated"
        );
    }
}

/// The `(name, node_id)` rows a round resolves `node_selector`
/// against. Read under the same store lock as the configuration, so
/// the entitlement a payload is cut on matches the roster the
/// generation was encoded from.
fn node_rows(store: &ConfigStore) -> Result<Vec<(String, String)>, ApiError> {
    Ok(store
        .list_cluster_nodes()
        .map_err(internal)?
        .into_iter()
        .map(|node| (node.name, node.node_id))
        .collect())
}

/// Publish the generation the store already holds, so the accepted
/// configuration exists before the first session is admitted.
///
/// Two reasons it cannot wait: a follower that connects during startup
/// must not be told the control plane is at generation 0 and wipe
/// itself, and a convergence pull is answered from this payload rather
/// than from the store, so it has to exist before anyone can ask.
///
/// What the store holds at boot IS the accepted state: it is the
/// configuration this process is about to serve, and the fleet either
/// converged on it before the restart or converges on it now. That
/// holds only while the persisted generation still describes the
/// persisted content, which is what the fleet identity hash records
/// and what this repairs when it does not. Returns the generation
/// published.
async fn seed_accepted_config(
    control: &Arc<ControlPlane>,
    store: &Arc<Mutex<ConfigStore>>,
) -> Result<u64, String> {
    let s = store.lock().await;
    let mut generation = s
        .cluster_config_generation()
        .map_err(|e| format!("cluster plane: configuration generation: {e}"))?;
    let cfg = lorica_config::canonical::canonical_config(&s)
        .map_err(|e| format!("cluster plane: canonical read: {e}"))?;
    let blob = lorica_config::canonical::encode_canonical(&cfg)
        .map_err(|e| format!("cluster plane: canonical encode: {e}"))?;
    let nodes = node_rows(&s).map_err(|e| format!("cluster plane: {e}"))?;
    let hash = lorica_config::canonical::fleet_identity_hash(
        &lorica_config::canonical::sha256_hex(&blob),
        &nodes,
    );
    // Is this seed FAITHFUL to what the fleet was last told? The
    // generation is a counter over changes to the fleet's identity,
    // and the seed rebuilds a generation's payloads from the store.
    // The two agree only if nothing moved the identity without moving
    // the counter, which is exactly what the persisted hash records. A
    // crash between a roster write and the round it owed is that
    // window, and so is the migration-53 duplicate-name rename, which
    // renames rows at boot before this runs.
    let published = s
        .cluster_published_fleet_hash()
        .map_err(|e| format!("cluster plane: published fleet hash: {e}"))?;
    if published.is_empty() {
        // Nothing to compare against: a control plane that has never
        // published, or a database written before the key existed.
        // Record what is being published rather than inventing a round
        // nobody owes.
        s.set_cluster_published_fleet_hash(&hash)
            .map_err(|e| format!("cluster plane: published fleet hash: {e}"))?;
    } else if published != hash {
        generation = s
            .increment_cluster_config_generation()
            .map_err(|e| format!("cluster plane: configuration generation: {e}"))?;
        s.set_cluster_published_fleet_hash(&hash)
            .map_err(|e| format!("cluster plane: published fleet hash: {e}"))?;
        warn!(
            generation,
            "cluster plane: what the fleet replicates changed since the last round was published, \
             so a round is OWED. Seeding the previous generation would tell every node it is in \
             sync while holding a cut this process no longer computes, so the generation is \
             advanced instead and the fleet converges by pull or on the next mutation"
        );
    }
    control
        .accepted
        .publish(Arc::new(FleetPayloads::new(generation, hash, cfg, &nodes)));
    Ok(generation)
}

/// One generation's payloads, cut per recipient (Story 10.0).
///
/// Holds the control plane's full canonical view plus the round's
/// name-to-id resolution, and encodes a recipient's cut on demand. The
/// memo matters because the same node is asked for more than once: the
/// Prepare, then the Commit, then every convergence pull answered from
/// this source until the next generation replaces it.
pub(crate) struct FleetPayloads {
    generation: u64,
    /// The fleet's IDENTITY: the canonical blob's hash folded with the
    /// roster rows `resolution` was built from
    /// (`lorica_config::canonical::fleet_identity_hash`).
    ///
    /// It is not the hash of any blob on the wire, and has not been
    /// since Story 10.0 made the payload per recipient. Its two jobs
    /// are change detection on the reload path and the "where the
    /// fleet is" header of `/cluster/drift` and `/cluster/replication`.
    /// The roster belongs in it because a cut is a function of the
    /// roster as much as of the configuration.
    fleet_hash: String,
    config: CanonicalConfig,
    resolution: SelectorResolution,
    /// Behind an `Arc` so the expectation path can read a generation
    /// and a hash off a cut without copying the cut's blob: at fleet
    /// scale that copy happened once per node per heartbeat, pull,
    /// handshake and dashboard render.
    memo: StdMutex<HashMap<String, Arc<ConfigPayload>>>,
}

impl FleetPayloads {
    fn new(
        generation: u64,
        fleet_hash: String,
        config: CanonicalConfig,
        node_rows: &[(String, String)],
    ) -> Self {
        let resolution = SelectorResolution::from_rows(node_rows.iter().cloned());
        // A selector entry naming no single node reaches nobody. That
        // is the safe direction, but silence would leave an operator
        // debugging a route that is simply never delivered, so the
        // round says so once per encode of the fleet's view.
        for route in &config.routes {
            for name in resolution.unresolvable(&route.node_selector) {
                warn!(
                    route_id = %route.id,
                    selector_entry = %name,
                    "node_selector entry resolves to no single node; this route is delivered to nobody through it"
                );
            }
        }
        // Streams are cut by the same resolution (Story 12.1), so an
        // entry naming nobody is the same silent gap: a listener no
        // node ever opens through it.
        for stream in &config.streams {
            for name in resolution.unresolvable(&stream.node_selector) {
                warn!(
                    stream_id = %stream.id,
                    stream_name = %stream.name,
                    selector_entry = %name,
                    "node_selector entry resolves to no single node; this stream is delivered to nobody through it"
                );
            }
        }
        Self {
            generation,
            fleet_hash,
            config,
            resolution,
            memo: StdMutex::new(HashMap::new()),
        }
    }

    /// One recipient's cut, encoded once and shared thereafter.
    ///
    /// The only place a cut is built. Both trait methods go through
    /// here, so the bytes a node is sent and the hash it is told to
    /// hold cannot come from two different computations.
    fn cut(&self, node_id: &str) -> Arc<ConfigPayload> {
        {
            let memo = self.memo.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(found) = memo.get(node_id) {
                return Arc::clone(found);
            }
        }
        let cut = restrict_for_recipient(&self.config, node_id, &self.resolution);
        // An encode failure here would mean a configuration this
        // process just read cannot be serialised. The empty blob that
        // results is refused by the recipient's strict decode, which
        // fails the round, rather than applied as "nothing configured".
        let blob = lorica_config::canonical::encode_canonical(&cut).unwrap_or_default();
        let payload = Arc::new(ConfigPayload {
            generation: self.generation,
            hash: lorica_config::canonical::sha256_hex(&blob),
            blob,
        });
        self.memo
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(node_id.to_string(), Arc::clone(&payload));
        payload
    }
}

impl PayloadSource for FleetPayloads {
    fn generation(&self) -> u64 {
        self.generation
    }

    fn fleet_hash(&self) -> String {
        self.fleet_hash.clone()
    }

    fn payload_for(&self, node_id: &str) -> ConfigPayload {
        (*self.cut(node_id)).clone()
    }

    fn expected_version_for(&self, node_id: &str) -> ConfigVersion {
        self.cut(node_id).version()
    }
}

/// Replicate to the fleet after every local configuration mutation
/// (AC #3), driven by the same watch the local reload runs on.
///
/// The signal is a counter, not a queue: several mutations landing
/// while a round is in flight collapse into one round on the state
/// they all committed to, which is exactly the semantics wanted.
fn spawn_replication_watch(
    runtime: Arc<ControlPlaneRuntime>,
    store: Arc<Mutex<ConfigStore>>,
    mut reload: watch::Receiver<u64>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while reload.changed().await.is_ok() {
            replicate_after_reload(&runtime, &store).await;
        }
    })
}

/// Evaluate fleet drift every [`DRIFT_CHECK_INTERVAL`] (AC #12):
/// publish the drifted count as a gauge and raise one alert per node
/// whose suppression backoff has expired.
/// Whether the control plane holds a fanned-in `cluster.break_glass.open`
/// row for `node_id` inside the window a break-glass claim could still be
/// live ([`MAX_BREAK_GLASS_SECS`] plus one drain interval of slack).
///
/// A follower opens break-glass through its OWN management API, so the
/// only record the control plane can ever hold is the audit row that
/// follower fans in. A node that asserts the bit without ever sending the
/// row is either lagging by a drain cycle or lying, and the drift alert
/// says which of the two it cannot rule out (backlog #78). The row is
/// the node's own statement too: it shows the window went through the
/// node's audit trail, not that an operator opened it.
async fn break_glass_is_corroborated(log_store: &Option<Arc<LogStore>>, node_id: &str) -> bool {
    let Some(log_store) = log_store.clone() else {
        return false;
    };
    let node_id = node_id.to_string();
    let from = (Utc::now()
        - chrono::Duration::seconds(MAX_BREAK_GLASS_SECS as i64 + DRAIN_SLACK_SECS))
    .to_rfc3339();
    tokio::task::spawn_blocking(move || {
        let query = lorica_api::audit::AuditQuery {
            action_prefix: Some(BREAK_GLASS_OPEN_ACTION.to_string()),
            from: Some(from),
            limit: 1,
            node_id: Some(node_id),
            ..Default::default()
        };
        matches!(log_store.query_audit(&query), Ok((rows, _)) if !rows.is_empty())
    })
    .await
    .unwrap_or(false)
}

fn spawn_drift_watch(
    runtime: Arc<ControlPlaneRuntime>,
    store: Arc<Mutex<ConfigStore>>,
    log_store: LogStoreSlot,
    alert_sender: AlertSender,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // The one task entitled to advance the alert backoff. Claimed
        // before the loop: if something else already holds it, this
        // process would be alerting twice on one budget, which is a
        // wiring bug and not a condition to paper over at runtime.
        let Some(alerter) = runtime.claim_drift_alerter() else {
            error!("drift alerter already claimed; this watch task will not run");
            return;
        };
        loop {
            tokio::time::sleep(DRIFT_CHECK_INTERVAL).await;
            let report = match drift_report(&runtime, &store).await {
                Ok(report) => report,
                Err(e) => {
                    error!(error = %e, "cluster drift evaluation failed");
                    continue;
                }
            };
            lorica_api::metrics::set_cluster_drift_nodes(report.drifted.len());
            let ids: Vec<String> = report.drifted.iter().map(|d| d.node_id.clone()).collect();
            for node_id in alerter.due(&ids, Utc::now()) {
                let Some(entry) = report.drifted.iter().find(|d| d.node_id == node_id) else {
                    continue;
                };
                // A node in break-glass is drifted BY DESIGN. Say so
                // instead of paging as if it were a fault, and say
                // whether the node's own `cluster.break_glass.open` row
                // came with the bit (backlog #78). Both are the node's
                // word, so the alert states them as such.
                let corroborated = entry.break_glass
                    && break_glass_is_corroborated(&log_store.store(), &node_id).await;
                let summary = if entry.break_glass && corroborated {
                    format!(
                        "cluster node {} ({}) reports break-glass, its audit trail records the \
                         opening, and it diverges from generation {}: check that an operator \
                         opened the window",
                        entry.name, node_id, report.current_generation
                    )
                } else if entry.break_glass {
                    format!(
                        "cluster node {} ({}) claims break-glass and diverges from generation \
                         {}, and no break-glass audit row from that node has reached the control \
                         plane: treat the claim as unverified",
                        entry.name, node_id, report.current_generation
                    )
                } else {
                    format!(
                        "cluster node {} ({}) applied generation {} while the control plane is \
                         at {}",
                        entry.name, node_id, entry.applied_generation, report.current_generation
                    )
                };
                alert_sender.send(
                    AlertEvent::new(AlertType::ClusterDrift, summary)
                        .with_detail("node_id", node_id.clone())
                        .with_detail("node_name", entry.name.clone())
                        .with_detail("applied_generation", entry.applied_generation.to_string())
                        .with_detail("current_generation", report.current_generation.to_string())
                        .with_detail("connected", entry.connected.to_string())
                        .with_detail("break_glass", entry.break_glass.to_string())
                        .with_detail("break_glass_corroborated", corroborated.to_string())
                        .with_detail(
                            "age_s",
                            entry.age_s.map(|a| a.to_string()).unwrap_or_default(),
                        ),
                );
            }
        }
    })
}

/// Recount live tokens on every expiry edge (and at most every
/// [`FLUSH_INTERVAL`]), so the enrollment listener closes the moment
/// the last token expires even when no mutation happens.
fn spawn_liveness_publisher(
    control: Arc<ControlPlane>,
    store: Arc<Mutex<ConfigStore>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let now = Utc::now();
            let counted = db_blocking(&store, move |store| {
                let live = store.count_live_join_tokens(now).map_err(internal)?;
                let next = store.next_join_token_expiry(now).map_err(internal)?;
                Ok::<_, ApiError>((live, next))
            })
            .await;
            let sleep_for = match counted {
                Ok((live, next)) => {
                    control.publish_token_liveness(live);
                    next.map(|t: DateTime<Utc>| {
                        (t - Utc::now())
                            .to_std()
                            .unwrap_or(Duration::from_secs(1))
                            .max(Duration::from_secs(1))
                    })
                    .unwrap_or(FLUSH_INTERVAL)
                    .min(FLUSH_INTERVAL)
                }
                Err(e) => {
                    error!(error = %e, "token liveness recount failed");
                    FLUSH_INTERVAL
                }
            };
            tokio::time::sleep(sleep_for).await;
        }
    })
}

/// The facts one flush persists for each live session.
fn live_node_facts(sessions: Vec<LiveSessionSnapshot>) -> Vec<LiveNodeFacts> {
    sessions
        .into_iter()
        .map(|s| LiveNodeFacts {
            node_id: s.node_id,
            address: s.peer_addr.to_string(),
            version: s.build_version,
            schema_version: i64::from(s.schema_version),
            // Story 9.4: the generation each node reports is
            // persisted here too, so the drift view survives a
            // control-plane restart and a disconnected node
            // still has a last-known applied version.
            applied_config_generation: i64::try_from(s.applied.generation).unwrap_or(i64::MAX),
            applied_config_hash: s.applied.hash,
            last_seen_at: DateTime::<Utc>::from_timestamp(
                i64::try_from(s.last_seen_unix).unwrap_or(0),
                0,
            )
            .unwrap_or_else(Utc::now),
            // Story 12.1 D-4: a node fact the stream conflict check
            // reads for a node that is offline too. `None`, a session
            // that has not reported this time, keeps the stored value
            // (`COALESCE`).
            reserved_ports: s.reserved_ports.map(reserved_ports_of),
        })
        .collect()
}

/// A follower's validated report as the store and the conflict check
/// hold it. Destructured, so a listener added to the report fails to
/// compile here until `ReservedPorts` carries it.
fn reserved_ports_of(report: ReportedPorts) -> ReservedPorts {
    let ReportedPorts {
        management,
        http,
        https,
        cluster,
        enrollment,
        automation,
    } = report;
    ReservedPorts {
        management,
        http,
        https,
        cluster,
        enrollment,
        automation,
    }
}

/// One flush: persist every live session's facts in one transaction
/// and prune revoked serials whose certificate expired. Returns how
/// many serials were pruned.
async fn flush_session_facts(
    runtime: &ControlPlaneRuntime,
    store: &Arc<Mutex<ConfigStore>>,
) -> Result<u32, ApiError> {
    let facts = live_node_facts(runtime.control.sessions.snapshot());
    db_blocking(store, move |store| {
        if !facts.is_empty() {
            store.touch_cluster_nodes(&facts).map_err(internal)?;
        }
        store
            .prune_cluster_revoked_serials(Utc::now())
            .map_err(internal)
    })
    .await
}

/// Persist live-session facts every [`FLUSH_INTERVAL`] in one
/// transaction (AC #9's `last_seen_at`, `address`, `version`,
/// `schema_version`, Story 12.1's reserved ports) and prune revoked
/// serials whose certificate expired (the CRL stays bounded by the
/// live certificates).
fn spawn_session_flush(
    runtime: Arc<ControlPlaneRuntime>,
    store: Arc<Mutex<ConfigStore>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(FLUSH_INTERVAL).await;
            match flush_session_facts(&runtime, &store).await {
                Ok(pruned) if pruned > 0 => {
                    info!(pruned, "expired revoked serials pruned from the CRL source");
                    if let Err(e) = runtime.refresh(&store).await {
                        error!(error = %e, "cluster plane: refresh after CRL prune failed");
                    }
                }
                Ok(_) => {}
                Err(e) => error!(error = %e, "cluster session flush failed"),
            }
        }
    })
}

/// Validate the CLI binds, load the CA, build the fleet runtime and
/// start the listeners. `Ok(None)` when `--cluster-listen` is absent
/// (plane disabled).
///
/// Refuses to start (typed error, caller exits) when a bind is
/// invalid or no cluster CA exists: a control plane without a CA
/// cannot authenticate anyone, and silently running without the
/// plane the operator asked for is the wrong failure mode.
pub(crate) async fn spawn_cluster_plane(
    opts: ClusterPlaneOptions,
    store: &Arc<Mutex<ConfigStore>>,
) -> Result<Option<ClusterPlane>, String> {
    let Some(value) = opts.cluster_listen.as_deref() else {
        if let Some((bind, fd)) = opts.inherited_operational {
            warn!(
                inherited = %bind,
                "hot upgrade: inherited a cluster listener but --cluster-listen is not set; closing it"
            );
            close_inherited_fd(fd);
        }
        return Ok(None);
    };
    let binds = validate_cluster_listen(
        value,
        opts.enrollment_listen.as_deref(),
        opts.advertise.as_deref(),
        opts.reserved,
        opts.listen_any,
    )?;

    let (ca, stored_leaf, schema_version, takeover_epoch, is_follower) = {
        let store = store.lock().await;
        let ca = store
            .get_cluster_ca()
            .map_err(|e| format!("cluster plane: failed to read the cluster CA: {e}"))?
            .ok_or_else(|| {
                "cluster plane: no cluster CA in the database; run `lorica cluster init` \
                 on this node first"
                    .to_string()
            })?;
        let leaf = store
            .get_control_plane_leaf()
            .map_err(|e| format!("cluster plane: failed to read the control-plane leaf: {e}"))?;
        // What this build understands, not what the database records,
        // as a follower offers: this build encodes configurations in its
        // own format whatever a later build recorded before a rollback,
        // so a follower on the same build must not be refused.
        let schema = store
            .handshake_schema_version()
            .map_err(|e| format!("cluster plane: failed to read the schema version: {e}"))?;
        let epoch = store
            .cluster_takeover_epoch()
            .map_err(|e| format!("cluster plane: failed to read the takeover epoch: {e}"))?;
        let follower = store
            .get_cluster_identity()
            .map_err(|e| format!("cluster plane: failed to read the fleet identity: {e}"))?
            .is_some();
        (ca, leaf, schema, epoch, follower)
    };
    if is_follower {
        return Err(
            "cluster plane: this node holds a follower identity (it joined a fleet) and \
             --cluster-listen was passed; a node cannot be both. Run `lorica cluster leave` first"
                .to_string(),
        );
    }
    let ca = ClusterCa::from_pem(&ca.0, &ca.1)
        .map_err(|e| format!("cluster plane: stored cluster CA is unusable: {e}"))?;

    // The leaf KEYPAIR is persisted and the certificate re-issued per
    // boot (90 days, comfortably beyond any process lifetime): join
    // tokens pin the leaf SPKI, so a keypair minted per boot would
    // invalidate every outstanding token on restart. The SAN is the
    // advertised name, which is what followers dial. The stored row is
    // refreshed with the certificate actually served.
    let host = binds.advertise_host.as_str();
    let (server_cert, server_key, first_boot) = match stored_leaf {
        Some((_, key_pem)) => {
            let cert = ca.issue_server_leaf_with_key(host, &key_pem).map_err(|e| {
                format!("cluster plane: failed to re-issue the control-plane leaf: {e}")
            })?;
            (cert, key_pem, false)
        }
        None => {
            let (cert, key) = ca.issue_server_leaf(host).map_err(|e| {
                format!("cluster plane: failed to issue the control-plane leaf: {e}")
            })?;
            (cert, key, true)
        }
    };
    store
        .lock()
        .await
        .set_control_plane_leaf(&server_cert, &server_key)
        .map_err(|e| format!("cluster plane: failed to persist the control-plane leaf: {e}"))?;
    if first_boot {
        info!("cluster plane: control-plane leaf keypair generated and persisted");
    }

    let operational_config =
        lorica_cluster::operational_server_config(ca.cert_pem(), &server_cert, &server_key)
            .map_err(|e| format!("cluster plane: operational TLS config: {e}"))?;
    let enrollment_config = lorica_cluster::enrollment_server_config(&server_cert, &server_key)
        .map_err(|e| format!("cluster plane: enrollment TLS config: {e}"))?;

    // Adopt the inherited socket on a hot upgrade (no rebind gap, no
    // EADDRINUSE against the outgoing supervisor) - but only the
    // socket bound where THIS process is configured to listen. A
    // divergent bind means the two binaries disagree; serving the old
    // socket while logging the new address would be undebuggable.
    let configured_bind = binds.operational.to_string();
    let adopted: Option<std::net::TcpListener> = match opts.inherited_operational {
        Some((bind, fd)) if bind == configured_bind => {
            // SAFETY: `fd` was received via SCM_RIGHTS in
            // `pull_inherited_listeners` and is owned exclusively here
            // (the supervisor closes every other inherited cluster
            // descriptor); it refers to the same kernel listening
            // socket the outgoing supervisor accepts cluster sessions
            // on, and it is wrapped exactly once.
            Some(unsafe { std::net::TcpListener::from_raw_fd(fd) })
        }
        Some((bind, fd)) => {
            warn!(
                inherited = %bind,
                configured = %configured_bind,
                "hot upgrade: inherited cluster listener bind differs from --cluster-listen; \
                 closing it and binding fresh"
            );
            close_inherited_fd(fd);
            None
        }
        None => None,
    };
    let adopted_bind: Option<&str> = adopted.as_ref().map(|_| configured_bind.as_str());
    let std_listener: std::net::TcpListener = match adopted {
        Some(listener) => listener,
        None => std::net::TcpListener::bind(binds.operational)
            .map_err(|e| format!("cluster plane: failed to bind {}: {e}", binds.operational))?,
    };
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("cluster plane: listener non-blocking: {e}"))?;
    let handoff_listener = std_listener
        .try_clone()
        .map_err(|e| format!("cluster plane: failed to dup the listener for handoff: {e}"))?;
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .map_err(|e| format!("cluster plane: tokio listener: {e}"))?;

    // The fleet runtime: roster, session registry, CRL-backed acceptor.
    let acceptor = Arc::new(SwappableAcceptor::new(Arc::new(operational_config)));
    let fleet_size = Arc::new(AtomicU32::new(0));
    let (token_liveness, liveness_rx) = watch::channel(0u32);
    let control = Arc::new(
        ControlPlane::new(
            ca,
            &server_cert,
            &server_key,
            Arc::clone(&acceptor),
            Arc::clone(&fleet_size),
            token_liveness,
            opts.auto_activate,
            host,
            env!("CARGO_PKG_VERSION"),
        )
        .with_join_endpoints(lorica_cluster::JoinEndpoints::of(
            host,
            binds.operational.port(),
            binds.enrollment.port(),
        )),
    );
    refresh_control_plane(&control, store)
        .await
        .map_err(|e| format!("cluster plane: {e}"))?;
    seed_accepted_config(&control, store).await?;
    let telemetry = match ClusterTelemetryStore::open(&opts.data_dir) {
        Ok(store) => Some(Arc::new(store)),
        Err(e) => {
            error!(error = %e, "could not open the cluster telemetry database; fan-in is refused and the fleet log endpoints report it");
            None
        }
    };
    // One store, shared: the rows an operator reads through the API
    // must be the rows the listener's ingest handler wrote.
    let runtime = Arc::new(ControlPlaneRuntime::with_telemetry(
        Arc::clone(&control),
        telemetry.clone(),
    ));
    let drift_alerts = opts.alert_sender.clone();
    let drift_log_store = opts.log_store.clone();
    let replication_reload = opts.config_reload.subscribe();
    let handlers = Arc::new(FleetHandlers(Arc::new(FleetState {
        control: Arc::clone(&control),
        runtime: Arc::clone(&runtime),
        store: Arc::clone(store),
        log_store: opts.log_store,
        traffic_history: opts.traffic_history,
        alert_sender: opts.alert_sender,
        traffic_routes: StdMutex::default(),
        renewals: StdMutex::new(HashMap::new()),
        telemetry,
        quota: IngestQuota::new(),
        config_reload: opts.config_reload.clone(),
    })));

    let operational_stats = Arc::new(OperationalStats::default());
    let mut operational_config = OperationalConfig::new(
        listener,
        acceptor,
        HandshakeConfig::new(u32::try_from(schema_version).unwrap_or(u32::MAX))
            .with_build_version(env!("CARGO_PKG_VERSION")),
    );
    operational_config.fleet_size = fleet_size;
    operational_config.stats = Arc::clone(&operational_stats);
    operational_config.takeover_epoch = takeover_epoch;
    // Story 9.4 AC #7: the HelloAck and every HeartbeatAck advertise
    // the version below, so a follower that is behind pulls instead of
    // drifting. One slot shared with the control-plane handle, swapped
    // by the coordinator after each round.
    operational_config.accepted = Arc::new(control.accepted.clone());
    operational_config.fleet = Some(FleetHooks {
        roster: Arc::clone(&control.roster),
        sessions: Arc::clone(&control.sessions),
        handler: Arc::clone(&handlers) as Arc<dyn SessionHandler>,
    });
    let operational = OperationalListener::spawn(operational_config);

    let enrollment_stats = Arc::new(EnrollmentStats::default());
    let enrollment = EnrollmentListener::spawn(
        binds.enrollment,
        Arc::new(SwappableAcceptor::new(Arc::new(enrollment_config))),
        liveness_rx,
        PreAuthBudgets::default(),
        Arc::clone(&enrollment_stats),
        Arc::clone(&handlers) as Arc<dyn EnrollmentHandler>,
    );

    let tasks = vec![
        spawn_liveness_publisher(Arc::clone(&control), Arc::clone(store)),
        spawn_session_flush(Arc::clone(&runtime), Arc::clone(store)),
        spawn_drift_watch(
            Arc::clone(&runtime),
            Arc::clone(store),
            drift_log_store,
            drift_alerts,
        ),
        spawn_replication_watch(Arc::clone(&runtime), Arc::clone(store), replication_reload),
    ];

    // WARN, not INFO (AC #11): exposing a fleet listener is the kind
    // of fact an operator must be able to spot in the journal.
    warn!(
        operational = %binds.operational,
        enrollment = %binds.enrollment,
        advertise = %binds.advertise_host,
        adopted_bind = adopted_bind.unwrap_or("-"),
        auto_activate = opts.auto_activate,
        enrolled_nodes = control.roster.len(),
        takeover_epoch,
        "cluster plane enabled: operational listener bound (mTLS mandatory); \
         enrollment listener opens only while a join token is live"
    );
    // Backlog #58: eviction streaks, quarantine and the last round live
    // in this process. A restart or a hot upgrade therefore releases every
    // quarantined node and forgets a fleet that converged weeks ago. That
    // is the intended circuit-breaker behaviour, a restart being a fair
    // reason to re-probe, but an operator who quarantined a node yesterday
    // must not have to infer the release from silence.
    warn!(
        enrolled_nodes = control.roster.len(),
        "cluster plane: replication policy state starts empty (eviction \
         streaks, quarantine, last round). Any node quarantined before \
         this restart is released and will be probed again"
    );
    if opts.auto_activate {
        warn!("cluster plane: --cluster-auto-activate is set; enrolled nodes become Active without operator review");
    }

    Ok(Some(ClusterPlane {
        operational,
        enrollment,
        runtime,
        control,
        operational_stats,
        enrollment_stats,
        tasks,
        handoff_listener,
        operational_bind: binds.operational,
        enrollment_bind: binds.enrollment,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lorica_api::traffic_history::TrafficHistoryStore;
    use lorica_cluster::messages::{ClusterResponse, ConfigCommitAck, ConfigPrepareAck};
    use lorica_cluster::{ClusterFrame, NodeIdentity, NodeState, SessionGuard};
    use lorica_command::RpcEndpoint;
    use lorica_config::models::{JoinToken, TokenState};

    fn test_control(auto_activate: bool) -> Arc<ControlPlane> {
        let _ = lorica_cluster::tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
            .install_default();
        let ca = ClusterCa::generate("Test CA").expect("ca");
        let (leaf, key) = ca.issue_server_leaf("cp.internal").expect("leaf");
        let config =
            lorica_cluster::operational_server_config(ca.cert_pem(), &leaf, &key).expect("config");
        let acceptor = Arc::new(SwappableAcceptor::new(Arc::new(config)));
        let (liveness, _rx) = watch::channel(0u32);
        Arc::new(ControlPlane::new(
            ca,
            &leaf,
            &key,
            acceptor,
            Arc::new(AtomicU32::new(0)),
            liveness,
            auto_activate,
            "cp.internal",
            "test",
        ))
    }

    /// Mint a token straight into the store and return the request a
    /// joiner presenting it would send.
    fn minted_request(
        store: &ConfigStore,
        control: &ControlPlane,
        peer: &str,
        node_name: &str,
        bound_node_name: Option<&str>,
        bound_source_cidr: Option<&str>,
    ) -> (EnrollRequest, String) {
        let key = store.token_hmac_key().expect("hmac key");
        let pin = lorica_cluster::leaf_spki_sha256(&control.leaf_cert_pem).expect("pin");
        let minted = token::mint(&key, &pin).expect("mint");
        let now = Utc::now();
        store
            .create_join_token(&JoinToken {
                public_id: minted.public_id.clone(),
                secret_hmac: minted.secret_hmac.clone(),
                state: TokenState::Unused,
                created_at: now,
                expires_at: now + chrono::Duration::hours(1),
                created_by: "admin".to_string(),
                bound_node_name: bound_node_name.map(str::to_string),
                bound_source_cidr: bound_source_cidr.map(str::to_string),
                burned_at: None,
                burned_by_node_id: None,
            })
            .expect("token row");
        let parsed = token::parse(&minted.token).expect("parse");
        let (spki, _key_pem) = lorica_cluster::ca::generate_node_keypair().expect("keypair");
        (
            EnrollRequest {
                peer: peer.parse().expect("peer"),
                public_id: parsed.public_id,
                secret: parsed.secret.to_vec(),
                public_key_der: spki,
                node_name: node_name.to_string(),
                build_version: "test".to_string(),
                schema_version: 50,
            },
            minted.public_id,
        )
    }

    #[test]
    fn renewal_timing_contract_holds_across_both_sides() {
        // A follower asking at its latest lead must land inside the
        // control plane's accept window, and a refused follower must
        // wait at least the cooldown before asking again.
        assert!(RENEWAL_ACCEPT_WINDOW > chrono::Duration::days(RENEWAL_LEAD_MAX_DAYS));
        assert!(
            chrono::Duration::days(RENEWAL_LEAD_MIN_DAYS)
                < chrono::Duration::days(RENEWAL_LEAD_MAX_DAYS)
        );
        assert!(RENEWAL_RETRY_AFTER_REFUSAL >= RENEWAL_COOLDOWN);
        assert!(RENEWAL_CHECK_INTERVAL < RENEWAL_COOLDOWN);
    }

    fn store_with_key() -> Arc<Mutex<ConfigStore>> {
        let key = lorica_config::crypto::EncryptionKey::generate().expect("key");
        Arc::new(Mutex::new(
            ConfigStore::open_in_memory_with_key(key).expect("store"),
        ))
    }

    #[tokio::test]
    async fn redemption_burns_once_and_registers_pending_or_active() {
        let store = store_with_key();
        let control = test_control(false);
        let (request, public_id) = {
            let s = store.lock().await;
            minted_request(
                &s,
                &control,
                "192.0.2.10:5000",
                "edge-1",
                Some("edge-1"),
                None,
            )
        };
        let replay = request.clone();
        let grant = redeem_with_store(&store, &control, request, Utc::now())
            .await
            .expect("redeemed");
        assert_eq!(grant.status, "pending");
        assert_eq!(grant.ca_pem, control.ca_pem());
        {
            let s = store.lock().await;
            let node = s
                .get_cluster_node(&grant.node_id)
                .expect("read")
                .expect("row");
            assert_eq!(node.status, NodeStatus::Pending);
            assert_eq!(node.name, "edge-1");
            let tok = s.get_join_token(&public_id).expect("read").expect("row");
            assert_eq!(tok.state, TokenState::Burned);
            assert_eq!(
                tok.burned_by_node_id.as_deref(),
                Some(grant.node_id.as_str())
            );
        }
        // Replay of the same token is refused, and refused the same
        // way as an unknown one.
        let replayed = redeem_with_store(&store, &control, replay, Utc::now()).await;
        assert!(matches!(replayed, Err(EnrollRefusal::Refused(_))));

        let auto = test_control(true);
        let (request, _) = {
            let s = store.lock().await;
            minted_request(&s, &auto, "192.0.2.11:5000", "edge-2", Some("edge-2"), None)
        };
        let grant = redeem_with_store(&store, &auto, request, Utc::now())
            .await
            .expect("redeemed");
        assert_eq!(grant.status, "active");
    }

    #[tokio::test]
    async fn refusals_before_the_burn_keep_the_token_live() {
        let store = store_with_key();
        let control = test_control(false);
        let (good, public_id) = {
            let s = store.lock().await;
            minted_request(
                &s,
                &control,
                "192.0.2.10:5000",
                "edge-1",
                Some("edge-1"),
                Some("192.0.2.0/24"),
            )
        };
        // Wrong secret (unknown-id path shares it).
        let mut wrong_secret = good.clone();
        wrong_secret.secret = vec![0u8; 32];
        assert!(matches!(
            redeem_with_store(&store, &control, wrong_secret, Utc::now()).await,
            Err(EnrollRefusal::Refused("unknown token or wrong secret"))
        ));
        let mut unknown = good.clone();
        unknown.public_id = "0".repeat(24);
        assert!(matches!(
            redeem_with_store(&store, &control, unknown, Utc::now()).await,
            Err(EnrollRefusal::Refused("unknown token or wrong secret"))
        ));
        // Name binding.
        let mut wrong_name = good.clone();
        wrong_name.node_name = "edge-9".to_string();
        assert!(matches!(
            redeem_with_store(&store, &control, wrong_name, Utc::now()).await,
            Err(EnrollRefusal::Refused(r)) if r.contains("binding")
        ));
        // CIDR binding.
        let mut wrong_source = good.clone();
        wrong_source.peer = "198.51.100.7:5000".parse().expect("peer");
        assert!(matches!(
            redeem_with_store(&store, &control, wrong_source, Utc::now()).await,
            Err(EnrollRefusal::Refused(r)) if r.contains("CIDR")
        ));
        // Key allowlist, checked before the burn.
        let mut bad_key = good.clone();
        bad_key.public_key_der = vec![1, 2, 3];
        assert!(matches!(
            redeem_with_store(&store, &control, bad_key, Utc::now()).await,
            Err(EnrollRefusal::Refused(r)) if r.contains("allowlist")
        ));
        // None of that burned the token.
        {
            let s = store.lock().await;
            let tok = s.get_join_token(&public_id).expect("read").expect("row");
            assert_eq!(tok.state, TokenState::Unused);
        }
        // The right request still goes through.
        redeem_with_store(&store, &control, good, Utc::now())
            .await
            .expect("redeemed");
    }

    #[tokio::test]
    async fn a_token_with_no_name_binding_is_refused_rather_than_accepting_any_name() {
        // Story 9.5 D15. `bound_node_name` existed before this story
        // and was optional, so an unbound token meant "any name the
        // joiner picks". A route `node_selector` matches on that name
        // and decides which private keys the node receives, so an
        // unbound token is an entitlement the operator never granted.
        // It now fails closed instead.
        let store = store_with_key();
        let control = test_control(false);
        let (request, public_id) = {
            let s = store.lock().await;
            minted_request(&s, &control, "192.0.2.10:5000", "edge-1", None, None)
        };
        assert!(
            matches!(
                redeem_with_store(&store, &control, request, Utc::now()).await,
                Err(EnrollRefusal::Refused(_))
            ),
            "an unbound token must not enrol anything"
        );
        let s = store.lock().await;
        assert!(
            s.list_cluster_nodes().expect("list").is_empty(),
            "nothing is enrolled by a refused redemption"
        );
        assert_eq!(
            s.get_join_token(&public_id)
                .expect("read")
                .expect("row")
                .state,
            TokenState::Unused,
            "the refusal happens before the burn, so a corrected mint is not needed"
        );
    }

    #[tokio::test]
    async fn a_name_that_does_not_match_the_binding_is_refused() {
        let store = store_with_key();
        let control = test_control(false);
        let (mut request, _) = {
            let s = store.lock().await;
            minted_request(
                &s,
                &control,
                "192.0.2.10:5000",
                "edge-1",
                Some("edge-1"),
                None,
            )
        };
        request.node_name = "edge-2".to_string();
        assert!(matches!(
            redeem_with_store(&store, &control, request, Utc::now()).await,
            Err(EnrollRefusal::Refused(_))
        ));
    }

    #[tokio::test]
    async fn three_simultaneous_redemptions_of_one_token_enroll_one_node() {
        let store = store_with_key();
        let control = test_control(false);
        let (request, _) = {
            let s = store.lock().await;
            minted_request(
                &s,
                &control,
                "192.0.2.10:5000",
                "edge-1",
                Some("edge-1"),
                None,
            )
        };
        let (a, b, c) = tokio::join!(
            redeem_with_store(&store, &control, request.clone(), Utc::now()),
            redeem_with_store(&store, &control, request.clone(), Utc::now()),
            redeem_with_store(&store, &control, request.clone(), Utc::now())
        );
        let granted = [&a, &b, &c].iter().filter(|o| o.is_ok()).count();
        assert_eq!(granted, 1);
        let s = store.lock().await;
        assert_eq!(s.list_cluster_nodes().expect("list").len(), 1);
    }
    /// One fanned-in audit row, for the break-glass corroboration test.
    fn fanned_in_row(action: &str, origin_id: i64) -> lorica_api::audit::FannedInAuditRow {
        lorica_api::audit::FannedInAuditRow {
            origin_id,
            timestamp: Utc::now().to_rfc3339(),
            operator_username: "admin".into(),
            operator_role: "super_admin".into(),
            action: action.into(),
            target_type: "cluster_node".into(),
            target_id: "edge-01".into(),
            before_payload_hash: String::new(),
            after_payload_hash: String::new(),
            ip: "192.0.2.10".into(),
            user_agent: "e2e".into(),
            prev_chain_hash: String::new(),
            chain_hash: "0".repeat(64),
        }
    }

    #[tokio::test]
    async fn break_glass_is_corroborated_only_by_that_node_s_own_audit_row() {
        // Backlog #78: the drift alert used to soften on the peer-supplied
        // bit alone, so a compromised follower could keep itself out of every
        // commit round and have the drift paged as operator action.
        // A plain unique directory: `lorica` does not depend on tempfile.
        let dir = std::env::temp_dir().join(format!(
            "lorica-break-glass-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let log_store = Arc::new(LogStore::open(&dir).expect("log store"));

        // Nothing fanned in yet: a claim cannot be corroborated.
        assert!(!break_glass_is_corroborated(&Some(Arc::clone(&log_store)), "node-a").await);
        // No log store at all is not corroboration either.
        assert!(!break_glass_is_corroborated(&None, "node-a").await);

        // A different node's window says nothing about this one.
        log_store
            .insert_fanned_in_audit("node-b", &[fanned_in_row(BREAK_GLASS_OPEN_ACTION, 1)])
            .expect("insert node-b");
        assert!(!break_glass_is_corroborated(&Some(Arc::clone(&log_store)), "node-a").await);

        // A different action from this node says nothing either.
        log_store
            .insert_fanned_in_audit("node-a", &[fanned_in_row("cluster.leave", 1)])
            .expect("insert wrong action");
        assert!(!break_glass_is_corroborated(&Some(Arc::clone(&log_store)), "node-a").await);

        // This node's own open row corroborates it.
        log_store
            .insert_fanned_in_audit("node-a", &[fanned_in_row(BREAK_GLASS_OPEN_ACTION, 2)])
            .expect("insert node-a");
        assert!(break_glass_is_corroborated(&Some(Arc::clone(&log_store)), "node-a").await);

        drop(log_store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------
    // Story 10.0 follow-up: the roster is part of the fleet's identity
    // -----------------------------------------------------------------

    /// A route carrying only the fields that have no serde default,
    /// plus the selector under test. Spelling out all seventy-odd of
    /// `Route`'s fields in a test that cares about one of them would
    /// bury what it asserts.
    fn route_selected_for(
        id: &str,
        hostname: &str,
        selector: &[&str],
    ) -> lorica_config::models::Route {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "hostname": hostname,
            "path_prefix": "/",
            "certificate_id": null,
            "load_balancing": "round_robin",
            "waf_enabled": false,
            "waf_mode": "detection",
            "enabled": true,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "node_selector": selector,
        }))
        .expect("test setup: route")
    }

    /// A registry row, which is all a selector resolution reads: the
    /// name and the id.
    fn roster_row(node_id: &str, name: &str) -> ClusterNode {
        let now = Utc::now();
        ClusterNode {
            node_id: node_id.to_string(),
            name: name.to_string(),
            cert_fingerprint: format!("fp-{node_id}"),
            cert_serial: format!("serial-{node_id}"),
            prev_cert_fingerprint: None,
            prev_cert_serial: None,
            address: "192.0.2.10:9443".to_string(),
            version: "test".to_string(),
            schema_version: 50,
            status: NodeStatus::Active,
            enrolled_at: now,
            last_seen_at: None,
            applied_config_generation: 0,
            applied_config_hash: String::new(),
            cert_not_after: now + chrono::Duration::days(30),
            revoked_at: None,
            reserved_ports: None,
        }
    }

    async fn add_route(store: &Arc<Mutex<ConfigStore>>, id: &str, selector: &[&str]) {
        let s = store.lock().await;
        s.create_route(&route_selected_for(
            id,
            &format!("{id}.example.com"),
            selector,
        ))
        .expect("test setup: route");
    }

    async fn add_node(store: &Arc<Mutex<ConfigStore>>, node_id: &str, name: &str) {
        let s = store.lock().await;
        s.create_cluster_node(&roster_row(node_id, name))
            .expect("test setup: node");
    }

    #[tokio::test]
    async fn a_roster_change_alone_runs_a_round_and_an_unchanged_fleet_runs_none() {
        let store = store_with_key();
        let control = test_control(false);
        let runtime = Arc::new(ControlPlaneRuntime::new(Arc::clone(&control)));
        assert_eq!(
            seed_accepted_config(&control, &store).await.expect("seed"),
            0
        );

        // Nothing changed: no generation, no round.
        replicate_after_reload(&runtime, &store).await;
        assert_eq!(control.config_version().generation, 0);
        assert!(
            control.replication.last_report().is_none(),
            "an unchanged fleet must not be made to run a round"
        );

        // A configuration change with an unchanged roster: one round.
        add_route(&store, "route-a", &["edge-a"]).await;
        replicate_after_reload(&runtime, &store).await;
        assert_eq!(control.config_version().generation, 1);
        assert_eq!(
            control.replication.last_report().map(|r| r.generation),
            Some(1)
        );

        // A ROSTER change with an unchanged configuration: also one
        // round. Not one byte of the blob moves, but "edge-a" resolves
        // to a node now, so the cut of route-a changes for everyone.
        add_node(&store, "id-a", "edge-a").await;
        replicate_after_reload(&runtime, &store).await;
        assert_eq!(
            control.config_version().generation,
            2,
            "a roster change that can change a cut IS a configuration change"
        );
        assert_eq!(
            control.replication.last_report().map(|r| r.generation),
            Some(2)
        );

        // And nothing again is nothing again.
        replicate_after_reload(&runtime, &store).await;
        assert_eq!(control.config_version().generation, 2);
        assert_eq!(
            control.replication.last_report().map(|r| r.generation),
            Some(2)
        );
    }

    #[tokio::test]
    async fn the_boot_seed_bumps_only_when_a_change_landed_without_a_round() {
        let store = store_with_key();
        let control = test_control(false);
        let runtime = Arc::new(ControlPlaneRuntime::new(Arc::clone(&control)));
        seed_accepted_config(&control, &store).await.expect("seed");
        add_route(&store, "route-a", &["edge-a"]).await;
        replicate_after_reload(&runtime, &store).await;
        assert_eq!(control.config_version().generation, 1);

        // A restart with nothing moved under the generation: the seed
        // is faithful, so it publishes the stored generation unchanged
        // and no node reads as drifted.
        let restarted = test_control(false);
        assert_eq!(
            seed_accepted_config(&restarted, &store)
                .await
                .expect("seed"),
            1
        );

        // A roster row written with no round behind it: the shape a
        // crash between the registry write and the round leaves.
        add_node(&store, "id-a", "edge-a").await;
        let crashed = test_control(false);
        assert_eq!(
            seed_accepted_config(&crashed, &store).await.expect("seed"),
            2,
            "a change the fleet was never told about owes a round"
        );

        // The repair is recorded, so the boot after it is faithful
        // again rather than bumping on every start.
        let again = test_control(false);
        assert_eq!(seed_accepted_config(&again, &store).await.expect("seed"), 2);
    }

    /// The production `PayloadSource` against the canonical filter it
    /// is supposed to implement.
    ///
    /// The `lorica-cluster` suite asserts the round's contract against
    /// a hand-written double, which can only prove the double
    /// consistent with itself. This drives the real `Replicator` over
    /// a real `FleetPayloads` built from a real store, and checks the
    /// hash each node is OFFERED against `restrict_for_recipient`, so
    /// the two cannot diverge silently.
    #[tokio::test]
    async fn each_node_is_offered_the_hash_of_its_own_restricted_cut() {
        let store = store_with_key();
        let control = test_control(false);
        let runtime = Arc::new(ControlPlaneRuntime::new(Arc::clone(&control)));
        add_node(&store, "id-a", "edge-a").await;
        add_node(&store, "id-b", "edge-b").await;
        add_route(&store, "pinned", &["edge-a"]).await;
        add_route(&store, "fleetwide", &[]).await;
        seed_accepted_config(&control, &store).await.expect("seed");

        // Two live sessions, so the round addresses both and the
        // report carries what each one was offered.
        let a = spawn_scripted_follower(&control, "id-a");
        let b = spawn_scripted_follower(&control, "id-b");
        add_route(&store, "later", &["edge-b"]).await;
        replicate_after_reload(&runtime, &store).await;
        let report = control.replication.last_report().expect("a round ran");
        assert!(!report.aborted, "nothing rejected: {report:?}");
        assert_eq!(report.committed, vec!["id-a", "id-b"]);

        let (cfg, nodes) = {
            let s = store.lock().await;
            (
                lorica_config::canonical::canonical_config(&s).expect("canonical"),
                node_rows(&s).expect("rows"),
            )
        };
        let resolution = SelectorResolution::from_rows(nodes.iter().cloned());
        let offered: HashMap<String, String> = report.offered.into_iter().collect();
        for node_id in ["id-a", "id-b"] {
            let cut = restrict_for_recipient(&cfg, node_id, &resolution);
            let expected = lorica_config::canonical::sha256_hex(
                &lorica_config::canonical::encode_canonical(&cut).expect("encode"),
            );
            assert_eq!(
                offered.get(node_id),
                Some(&expected),
                "{node_id} was offered a blob the canonical filter does not produce"
            );
            assert_eq!(control.expected_config_version(node_id).hash, expected);
            assert_eq!(
                control
                    .accepted
                    .payload_for(node_id)
                    .expect("published")
                    .hash,
                expected
            );
        }
        assert_ne!(
            control.expected_config_version("id-a").hash,
            control.expected_config_version("id-b").hash,
            "each node is selected for a route the other is not"
        );
        assert_ne!(
            control.config_version().hash,
            control.expected_config_version("id-a").hash,
            "the fleet identity is not any recipient's cut"
        );
        drop((a, b));
    }

    /// Story 12.1 D-4: the flush persists the reserved ports a session
    /// holds, and a session that has not reported keeps the stored
    /// value rather than erasing it, so a control-plane restart or a
    /// reconnect never turns a reported node back into one the
    /// conflict check refuses as unreported.
    #[tokio::test]
    async fn the_flush_persists_reported_ports_and_a_silent_session_keeps_them() {
        let store = store_with_key();
        let control = test_control(false);
        let runtime = ControlPlaneRuntime::new(Arc::clone(&control));
        add_node(&store, "id-a", "edge-a").await;
        async fn stored_ports(store: &Arc<Mutex<ConfigStore>>) -> Option<ReservedPorts> {
            store
                .lock()
                .await
                .get_cluster_node("id-a")
                .expect("read")
                .expect("row")
                .reserved_ports
        }

        let (session, far) = spawn_scripted_follower(&control, "id-a");
        flush_session_facts(&runtime, &store).await.expect("flush");
        assert_eq!(
            stored_ports(&store).await,
            None,
            "nothing reported, nothing stored"
        );

        session.entry().record_reserved_ports(ReportedPorts {
            management: 9443,
            http: 8080,
            https: 8443,
            cluster: None,
            enrollment: None,
            automation: Some(9446),
        });
        flush_session_facts(&runtime, &store).await.expect("flush");
        let expected = ReservedPorts {
            management: 9443,
            http: 8080,
            https: 8443,
            cluster: None,
            enrollment: None,
            automation: Some(9446),
        };
        assert_eq!(stored_ports(&store).await, Some(expected));

        // A reconnect: the new session has not beaten yet.
        drop((session, far));
        let (session, far) = spawn_scripted_follower(&control, "id-a");
        assert_eq!(session.entry().reserved_ports(), None);
        flush_session_facts(&runtime, &store).await.expect("flush");
        assert_eq!(
            stored_ports(&store).await,
            Some(expected),
            "a session without a report keeps the stored ports"
        );
        drop((session, far));
    }

    /// The security half of the revocation contract under cancellation:
    /// a revoke caller dropped after the row flipped (an operator whose
    /// browser gave up, a leave whose peer hung up) still ends the
    /// node's session and closes the roster to it.
    #[tokio::test]
    async fn a_revocation_whose_caller_is_dropped_after_the_commit_still_ends_the_session() {
        let store = store_with_key();
        let control = test_control(false);
        let runtime = Arc::new(ControlPlaneRuntime::new(Arc::clone(&control)));
        {
            let mut row = roster_row("id-a", "edge-a");
            row.cert_serial = "0a01".to_string();
            store
                .lock()
                .await
                .create_cluster_node(&row)
                .expect("test setup: node");
        }
        runtime.refresh(&store).await.expect("initial refresh");
        let (_session, _far) = spawn_scripted_follower(&control, "id-a");
        assert!(control.sessions.is_connected("id-a"));

        // Held so the enforcement is still pending when the caller goes.
        let guard = control.refresh_guard().await;
        let dropped = tokio::time::timeout(
            Duration::from_millis(50),
            revoke_node(&runtime, &store, "id-a", Utc::now()),
        );
        assert!(
            dropped.await.is_err(),
            "the revocation could not finish yet"
        );
        assert!(
            control.sessions.is_connected("id-a"),
            "the session is ended after the refresh, not before"
        );
        drop(guard);

        let deadline = Instant::now() + Duration::from_secs(5);
        while control.sessions.is_connected("id-a") {
            assert!(
                Instant::now() < deadline,
                "the dropped revocation never ended the session"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            control.roster.lookup("fp-id-a").expect("entry").state,
            NodeState::Revoked
        );
        let row = store
            .lock()
            .await
            .get_cluster_node("id-a")
            .expect("read")
            .expect("row");
        assert_eq!(row.status, NodeStatus::Revoked);
    }

    /// The handlers of a control plane keeping its history in
    /// `traffic_history` and its fan-in database, whose quota admits
    /// `rows` log rows, in `dir`.
    fn fleet_receiving(
        dir: &std::path::Path,
        traffic_history: TrafficHistoryHandle,
        rows: u64,
    ) -> FleetHandlers {
        let control = test_control(false);
        let telemetry = ClusterTelemetryStore::open(dir).expect("test setup: telemetry");
        FleetHandlers(Arc::new(FleetState {
            control: Arc::clone(&control),
            runtime: Arc::new(ControlPlaneRuntime::new(control)),
            store: store_with_key(),
            log_store: LogStoreSlot::default(),
            traffic_history,
            alert_sender: AlertSender::new(16),
            traffic_routes: StdMutex::default(),
            renewals: StdMutex::new(HashMap::new()),
            telemetry: Some(Arc::new(telemetry)),
            quota: IngestQuota::with_budget(rows, u64::MAX, Duration::from_secs(3600)),
            config_reload: watch::channel(0u64).0,
        }))
    }

    /// Two access rows, and the current minute of the traffic history:
    /// one route, and the row that says the node was recording.
    fn push_with_traffic() -> lorica_cluster::TelemetryPush {
        let now = Utc::now().timestamp();
        let row = |route_id: &str, minutes: u32| lorica_cluster::TelemetryTrafficRow {
            span_s: 60,
            bucket: now - now.rem_euclid(60),
            route_id: route_id.to_string(),
            minutes,
            counts: vec![7],
        };
        lorica_cluster::TelemetryPush {
            access: vec![lorica_cluster::TelemetryAccessRow::default(); 2],
            traffic: vec![row("r1", 0), row("", 1)],
            traffic_cursor: 42,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn a_node_over_its_log_quota_keeps_its_traffic_figures() {
        let dir = tempfile::tempdir().expect("test setup: tempdir");
        let history = TrafficHistoryStore::open(dir.path()).expect("test setup: history");
        let handle = TrafficHistoryHandle::opened(history);
        let fleet = fleet_receiving(dir.path(), handle.clone(), 1);
        let ack = fleet
            .on_telemetry_push("id-a", push_with_traffic())
            .await
            .expect("the push is answered");
        assert!(ack.accepted_access < 2, "the log rows are over the quota");
        assert_eq!((ack.accepted_traffic, ack.traffic_cursor), (2, 42));
        let stored = handle.store().expect("open");
        assert!(
            stored.local_rows_after(0, 10).expect("read").is_empty(),
            "stored under the id the session proved, not as this node's own"
        );
        assert_eq!(stored.nodes().expect("read"), ["id-a"]);
    }

    #[tokio::test]
    async fn a_node_cannot_fill_the_history_with_invented_routes() {
        let dir = tempfile::tempdir().expect("test setup: tempdir");
        let history = TrafficHistoryStore::open(dir.path()).expect("test setup: history");
        let fleet = fleet_receiving(dir.path(), TrafficHistoryHandle::opened(history), 100);
        let rows = push_with_traffic().traffic;
        let invented = |from: usize| -> Vec<lorica_cluster::TelemetryTrafficRow> {
            (from..from + UNKNOWN_ROUTES_MAX)
                .map(|i| lorica_cluster::TelemetryTrafficRow {
                    route_id: format!("invented-{i}"),
                    ..rows[0].clone()
                })
                .chain([rows[1].clone()])
                .collect()
        };
        for (from, kept) in [
            (0, UNKNOWN_ROUTES_MAX),
            (UNKNOWN_ROUTES_MAX, 0),
            (0, UNKNOWN_ROUTES_MAX),
        ] {
            let taken = fleet
                .of_acceptable_routes("id-a", invented(from))
                .await
                .expect("checked");
            assert_eq!(taken.len(), kept + 1, "with the presence row, from {from}");
        }
        let push = lorica_cluster::TelemetryPush {
            traffic: invented(UNKNOWN_ROUTES_MAX),
            ..Default::default()
        };
        let sent = push.traffic.len() as u64;
        let ack = fleet
            .on_telemetry_push("id-a", push)
            .await
            .expect("the push is answered");
        assert_eq!(
            ack.accepted_traffic, sent,
            "kept back, they would come again"
        );
    }

    #[tokio::test]
    async fn traffic_that_cannot_be_stored_is_not_acknowledged() {
        let dir = tempfile::tempdir().expect("test setup: tempdir");
        let fleet = fleet_receiving(dir.path(), TrafficHistoryHandle::default(), 100);
        let ack = fleet
            .on_telemetry_push("id-a", push_with_traffic())
            .await
            .expect("the push is answered");
        assert_eq!((ack.accepted_access, ack.accepted_traffic), (2, 0));
    }

    /// The trail half of the same contract: a leave whose hook future
    /// is dropped after the row flipped still raises the alert and
    /// writes the audit row the revocation is owed.
    #[tokio::test]
    async fn a_leave_whose_caller_is_dropped_after_the_commit_still_alerts_and_audits() {
        let store = store_with_key();
        let control = test_control(false);
        let data_dir = tempfile::tempdir().expect("test setup: tempdir");
        let log_store = Arc::new(LogStore::open(data_dir.path()).expect("test setup: log store"));
        let alert_sender = AlertSender::new(16);
        let mut alerts = alert_sender.subscribe();
        let (config_reload, _reload) = watch::channel(0u64);
        let fleet = FleetHandlers(Arc::new(FleetState {
            control: Arc::clone(&control),
            runtime: Arc::new(ControlPlaneRuntime::new(Arc::clone(&control))),
            store: Arc::clone(&store),
            log_store: LogStoreSlot::opened(Arc::clone(&log_store), None),
            traffic_history: TrafficHistoryHandle::default(),
            alert_sender,
            traffic_routes: StdMutex::default(),
            renewals: StdMutex::new(HashMap::new()),
            telemetry: None,
            quota: IngestQuota::new(),
            config_reload,
        }));
        {
            let mut row = roster_row("id-a", "edge-a");
            row.cert_serial = "0a01".to_string();
            store
                .lock()
                .await
                .create_cluster_node(&row)
                .expect("test setup: node");
        }
        fleet
            .runtime
            .refresh(&store)
            .await
            .expect("initial refresh");

        let guard = control.refresh_guard().await;
        let peer: SocketAddr = "192.0.2.10:9443".parse().expect("test setup: peer");
        let dropped = tokio::time::timeout(Duration::from_millis(50), fleet.on_leave("id-a", peer));
        assert!(dropped.await.is_err(), "the leave could not finish yet");
        assert!(
            alerts.try_recv().is_err(),
            "alerted before the enforcement it reports"
        );
        drop(guard);

        let alert = tokio::time::timeout(Duration::from_secs(5), alerts.recv())
            .await
            .expect("the dropped leave never alerted")
            .expect("alert channel");
        assert_eq!(alert.alert_type, AlertType::ClusterNodeLeft);
        assert_eq!(
            alert.details.get("node_id").map(String::as_str),
            Some("id-a")
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            log_store
                .flush_audit()
                .await
                .expect("the audit writer drains");
            let (rows, _total) = log_store
                .query_audit(&lorica_api::audit::AuditQuery {
                    operator: None,
                    action_prefix: Some(LEAVE_ACTION.to_string()),
                    from: None,
                    to: None,
                    limit: 10,
                    before_id: None,
                    node_id: None,
                })
                .expect("audit query");
            if rows.iter().any(|r| r.target_id == "id-a") {
                break;
            }
            assert!(Instant::now() < deadline, "the dropped leave never audited");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A follower that stages and applies whatever it is sent, over an
    /// in-process duplex. Enough for a round to complete: what these
    /// assertions are about is what was OFFERED, not what a real node
    /// does with it.
    fn spawn_scripted_follower(
        control: &Arc<ControlPlane>,
        node_id: &str,
    ) -> (SessionGuard, RpcEndpoint<ClusterFrame>) {
        use lorica_cluster::messages::{cluster_request, cluster_response};
        let (cp_side, follower_side) = tokio::io::duplex(1024 * 1024);
        let (cp_endpoint, _cp_incoming) =
            RpcEndpoint::<ClusterFrame>::with_limits(cp_side, lorica_cluster::cluster_rpc_limits());
        let (follower_endpoint, mut incoming) = RpcEndpoint::<ClusterFrame>::with_limits(
            follower_side,
            lorica_cluster::cluster_rpc_limits(),
        );
        let identity = NodeIdentity {
            node_id: node_id.to_string(),
            name: node_id.to_string(),
            state: NodeState::Active,
            via_previous_certificate: false,
        };
        let peer: SocketAddr = "192.0.2.10:9443".parse().expect("test setup: peer");
        let guard = control.sessions.register(
            &identity,
            peer,
            cp_endpoint,
            "test",
            50,
            AppliedConfig::default(),
        );
        tokio::spawn(async move {
            let mut staged: Option<(u64, String)> = None;
            while let Some(request) = incoming.recv().await {
                let reply = match &request.request().body {
                    Some(cluster_request::Body::ConfigPrepare(prepare)) => {
                        staged = Some((prepare.generation, prepare.hash.clone()));
                        ClusterResponse::ok(cluster_response::Body::ConfigPrepareAck(
                            ConfigPrepareAck {
                                accepted: true,
                                reason: String::new(),
                            },
                        ))
                    }
                    Some(cluster_request::Body::ConfigCommit(commit)) => {
                        let (generation, hash) =
                            staged.clone().unwrap_or((commit.generation, String::new()));
                        ClusterResponse::ok(cluster_response::Body::ConfigCommitAck(
                            ConfigCommitAck {
                                applied_generation: generation,
                                applied_hash: hash,
                            },
                        ))
                    }
                    _ => ClusterResponse::refusal(lorica_cluster::ClusterStatus::UnsupportedMethod),
                };
                if request.reply_frame(reply).await.is_err() {
                    return;
                }
            }
        });
        (guard, follower_endpoint)
    }

    /// Every place that puts this node's schema version on the cluster
    /// wire (the control plane's handshake, the follower's dialer and
    /// `lorica cluster join`) reads it through
    /// `ConfigStore::handshake_schema_version()`, never through the
    /// recorded version. No runtime test reaches those call sites, and a
    /// merge that kept a recorded read would bring back a control plane
    /// refusing every follower on its own build after a rollback. What
    /// the capped value admits is tested in `lorica-api`
    /// (`the_handshake_schema_gate_compares_what_each_build_understands`).
    /// Comments and the contents of string literals are left out of the
    /// match, so one quoting either call neither fails the scan nor
    /// stands in for a read that is gone.
    #[test]
    fn every_cluster_call_site_offers_the_capped_schema_version() {
        let recorded_read = concat!(".", "schema_version()");
        let capped_read = concat!(".", "handshake_schema_version()");
        for (file, source) in [
            ("startup/cluster_plane.rs", include_str!("cluster_plane.rs")),
            (
                "startup/cluster_follower.rs",
                include_str!("cluster_follower.rs"),
            ),
            ("cli_cluster.rs", include_str!("../cli_cluster.rs")),
        ] {
            let code = code_of(source);
            assert!(!code.trim().is_empty(), "{file} holds no code");
            assert!(
                !code.contains(recorded_read),
                "{file} reads the recorded schema version"
            );
            assert!(
                code.contains(capped_read),
                "{file} offers no schema version"
            );
        }
    }

    /// `source` with only its code: line, doc and block comments,
    /// nested block comments included, are left out, and so are the
    /// contents of string literals (plain, raw, byte and C), whose
    /// delimiters stay. Character literals are code, and a quote inside
    /// one opens no string. A newline inside a comment or a string is
    /// kept, so the code keeps its lines.
    fn code_of(source: &str) -> String {
        let chars: Vec<char> = source.chars().collect();
        let mut code = String::with_capacity(source.len());
        let mut at = 0;
        while at < chars.len() {
            let token_end = match chars[at] {
                '/' if chars.get(at + 1) == Some(&'/') => {
                    while at < chars.len() && chars[at] != '\n' {
                        at += 1;
                    }
                    continue;
                }
                '/' if chars.get(at + 1) == Some(&'*') => {
                    at = past_block_comment(&chars, at, &mut code);
                    continue;
                }
                '"' => {
                    let end = past_string(&chars, at + 1);
                    push_blanked(&mut code, &chars[at..end], 1, 1);
                    at = end;
                    continue;
                }
                'r' => match past_raw_string(&chars, at) {
                    Some((end, hashes)) => {
                        push_blanked(&mut code, &chars[at..end], hashes + 2, hashes + 1);
                        at = end;
                        continue;
                    }
                    None => at + 1,
                },
                '\'' => past_char_literal(&chars, at),
                _ => at + 1,
            };
            code.extend(&chars[at..token_end]);
            at = token_end;
        }
        code
    }

    /// `literal` onto `code` with its `open` and `close` delimiters and,
    /// of what lies between them, only the newlines.
    fn push_blanked(code: &mut String, literal: &[char], open: usize, close: usize) {
        let close = close.min(literal.len() - open);
        let contents_end = literal.len() - close;
        code.extend(&literal[..open]);
        code.extend(literal[open..contents_end].iter().filter(|c| **c == '\n'));
        code.extend(&literal[contents_end..]);
    }

    /// Past the block comment opening at `start`, nested ones included,
    /// pushing its newlines onto `code`.
    fn past_block_comment(chars: &[char], start: usize, code: &mut String) -> usize {
        let mut depth = 0usize;
        let mut at = start;
        while at < chars.len() {
            match (chars[at], chars.get(at + 1).copied()) {
                ('/', Some('*')) => {
                    depth += 1;
                    at += 2;
                }
                ('*', Some('/')) => {
                    depth -= 1;
                    at += 2;
                    if depth == 0 {
                        return at;
                    }
                }
                ('\n', _) => {
                    code.push('\n');
                    at += 1;
                }
                _ => at += 1,
            }
        }
        at
    }

    /// Past the closing quote of the string whose content starts at
    /// `from`.
    fn past_string(chars: &[char], from: usize) -> usize {
        let mut at = from;
        while at < chars.len() {
            match chars[at] {
                '\\' => at += 2,
                '"' => return at + 1,
                _ => at += 1,
            }
        }
        chars.len()
    }

    /// Past the raw string (`r"..."`, `r#"..."#`, with a `b` or `c`
    /// prefix or none) whose `r` is at `start`, with the number of `#`
    /// around it, or `None` when that `r` opens none.
    fn past_raw_string(chars: &[char], start: usize) -> Option<(usize, usize)> {
        let in_identifier = |c: char| c.is_alphanumeric() || c == '_';
        let opens = match start.checked_sub(1).map(|before| chars[before]) {
            None => true,
            Some('b' | 'c') => start < 2 || !in_identifier(chars[start - 2]),
            Some(before) => !in_identifier(before),
        };
        let hashes = chars[start + 1..].iter().take_while(|c| **c == '#').count();
        if !opens || chars.get(start + 1 + hashes) != Some(&'"') {
            return None;
        }
        let mut at = start + 2 + hashes;
        while at < chars.len() {
            let closes = chars[at] == '"'
                && chars
                    .get(at + 1..at + 1 + hashes)
                    .is_some_and(|tail| tail.iter().all(|c| *c == '#'));
            if closes {
                return Some((at + 1 + hashes, hashes));
            }
            at += 1;
        }
        Some((chars.len(), hashes))
    }

    /// Past the character literal whose opening quote is at `start`, or
    /// just past that quote when it starts a lifetime or a label.
    fn past_char_literal(chars: &[char], start: usize) -> usize {
        match (chars.get(start + 1).copied(), chars.get(start + 2).copied()) {
            (Some('\\'), _) => chars
                .get(start + 3..)
                .unwrap_or_default()
                .iter()
                .position(|c| *c == '\'')
                .map_or(chars.len(), |offset| start + 4 + offset),
            (Some(_), Some('\'')) => start + 3,
            _ => start + 1,
        }
    }

    #[test]
    fn strings_and_comments_are_not_code_to_the_call_site_scan() {
        let source = concat!(
            "/// Reads `store.",
            "handshake_schema_version()`.\n",
            "let v = store.",
            "schema_version()?; // not .",
            "handshake_schema_version()\n",
            "let m = \"store.",
            "handshake_schema_version()\"; // gone\n",
            "#[doc = \".",
            "handshake_schema_version()\"]\n",
            "let url = \"https://example.com/\"; let w = store.",
            "count()?;\n",
            "let s = \"a \\\" quote // inside\n",
            "still the string\"; // gone\n",
            "let bytes = (b\"x // y\", c\"z\"); // gone\n",
            "if c == '\"' { x } // gone\n",
            "if c == '\\\"' || c == '\\'' { x } // gone\n",
            "let p = r\"C:\\\"; // gone\n",
            "let q = br#\"a \"quoted\" // kept\"#; // gone\n",
            "let a = 1; /* outer /* inner .",
            "handshake_schema_version() */ still */ let b = 2;\n",
            "/* spans\n",
            "two lines */ let c = 3;\n",
            "fn f<'a>(x: &'a str) -> &'a str { x } // gone\n",
        );
        assert_eq!(
            code_of(source),
            concat!(
                "\n",
                "let v = store.",
                "schema_version()?; \n",
                "let m = \"\"; \n",
                "#[doc = \"\"]\n",
                "let url = \"\"; let w = store.",
                "count()?;\n",
                "let s = \"\n",
                "\"; \n",
                "let bytes = (b\"\", c\"\"); \n",
                "if c == '\"' { x } \n",
                "if c == '\\\"' || c == '\\'' { x } \n",
                "let p = r\"\"; \n",
                "let q = br#\"\"#; \n",
                "let a = 1;  let b = 2;\n",
                "\n",
                " let c = 3;\n",
                "fn f<'a>(x: &'a str) -> &'a str { x } \n",
            )
        );
    }
}
