//! The fleet runtime layer (Story 9.3): what this process is in the
//! fleet, and the rule "the store is the truth; the roster, the
//! fleet-size hint and the CRL-backed acceptor are derived from it".
//!
//! No HTTP here. The control-plane binary and the API handlers both
//! act through these functions, so a mutation always goes store
//! first, then one serialized refresh, then the session registry.
//! Failures are typed ([`ClusterRuntimeError`]) so a caller can tell
//! "the store is unavailable" from "the acceptor could not be
//! rebuilt" without parsing a message; the management API maps them
//! to its own error at its handler boundary.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures_util::future::BoxFuture;
use lorica_cluster::{
    AppliedConfig, CertBundle, ClusterConnection, ClusterTlsError, ConfigVersion, ControlPlane,
    NodeIdentity, NodeState, RevokedEntry,
};
use lorica_config::models::{ClusterNode, NodeStatus};
use lorica_config::{ConfigError, ConfigStore};
use serde::Serialize;
use tokio::sync::{watch, Mutex};

/// Why a fleet runtime operation failed.
#[derive(Debug, thiserror::Error)]
pub enum ClusterRuntimeError {
    /// The configuration store refused or failed the read or write.
    #[error("cluster registry: {0}")]
    Store(#[from] ConfigError),
    /// The store task could not be joined (the blocking pool is gone).
    #[error("cluster registry: {0}")]
    StoreTask(String),
    /// The CRL could not be minted or the operational TLS acceptor
    /// could not be rebuilt over it; the roster was still swapped.
    #[error("acceptor rebuild: {0}")]
    Acceptor(#[from] ClusterTlsError),
    /// The coalesced refresh this call waited on failed. Shared, because
    /// one refresh answers every caller whose signal it covered.
    #[error("{0}")]
    Refresh(Arc<ClusterRuntimeError>),
    /// The detached task carrying a post-commit refresh or revocation
    /// could not be joined (it panicked, or the runtime is stopping).
    #[error("cluster enforcement task: {0}")]
    EnforcementTask(String),
}

/// Collapses a burst of control-plane refresh requests into as few
/// refreshes as correctness allows (backlog #79).
///
/// Every caller takes a ticket, then queues for the right to run. The
/// one that gets it reads the ticket counter BEFORE its refresh reads
/// the store, so every ticket up to that value belongs to a caller
/// whose registry write is already committed and is covered by this
/// refresh. A caller that reaches the front and finds its ticket
/// covered returns that refresh's outcome without running another. A
/// burst of N therefore costs one refresh in flight plus one for
/// everything that queued behind it, and no caller returns before a
/// refresh that started after its signal has completed: a revocation
/// still refuses the revoked serial by the time its caller returns.
///
/// Like the replication watch's counter, a signal is a number rather
/// than a queue entry. Unlike it, the caller can wait, which is what
/// the revoke, activate, enrol and renew paths need.
#[derive(Default)]
pub struct RefreshCoalescer {
    requested: AtomicU64,
    last: Mutex<RefreshCompletion>,
}

#[derive(Default)]
struct RefreshCompletion {
    /// The highest ticket the last completed refresh covered.
    covers: u64,
    error: Option<Arc<ClusterRuntimeError>>,
}

impl RefreshCoalescer {
    /// Signal a refresh and wait until one that started after the
    /// signal has completed, running `refresh` only when no such
    /// refresh exists yet.
    ///
    /// A leader dropped mid-refresh (a cancelled handler) records
    /// nothing, so the next caller in line runs its own refresh rather
    /// than trusting one that may not have finished.
    pub async fn run<F, Fut>(&self, refresh: F) -> Result<(), ClusterRuntimeError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), ClusterRuntimeError>>,
    {
        let ticket = self.requested.fetch_add(1, Ordering::SeqCst) + 1;
        let mut last = self.last.lock().await;
        if last.covers < ticket {
            let covers = self.requested.load(Ordering::SeqCst);
            let outcome = refresh().await;
            *last = RefreshCompletion {
                covers,
                error: outcome.err().map(Arc::new),
            };
        }
        match &last.error {
            None => Ok(()),
            Some(e) => Err(ClusterRuntimeError::Refresh(Arc::clone(e))),
        }
    }
}

/// The most cluster units ([`detached`]) that run at once, counting
/// only the outermost: a unit started inside another takes no slot, or
/// a saturated bound would leave every outer unit waiting on an inner
/// one that can never start.
///
/// The listener hooks are the reason for a bound of their own. A
/// management request is already bounded by the management plane's
/// units before it reaches one of these, but an enrolment, a renewal
/// or a leave arrives from the fleet with nothing above it, and each
/// unit outlives the connection that asked for it.
pub const CLUSTER_DETACHED_UNITS_MAX: usize = 64;

tokio::task_local! {
    /// Set for the whole of a unit's task, so a nested [`detached`]
    /// knows it is not the outermost.
    static INSIDE_DETACHED_UNIT: ();
}

/// Where every cluster unit runs: one tracker the shutdown drains
/// ([`drain_detached`]) and the slots of [`CLUSTER_DETACHED_UNITS_MAX`].
struct DetachedRegistry {
    tracker: tokio_util::task::TaskTracker,
    slots: Arc<tokio::sync::Semaphore>,
}

fn detached_registry() -> &'static DetachedRegistry {
    static REGISTRY: std::sync::OnceLock<DetachedRegistry> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| DetachedRegistry {
        tracker: tokio_util::task::TaskTracker::new(),
        slots: Arc::new(tokio::sync::Semaphore::new(CLUSTER_DETACHED_UNITS_MAX)),
    })
}

/// What a unit runs, on its own task, when it panics instead of
/// finishing.
///
/// What a unit owes when it panics is an audit row: a panic can land
/// after the commit and before the row the commit is owed, and the
/// change then took effect with nothing in the tamper-evident trail.
/// The unit cannot write that row itself once it has unwound, so the
/// row is described up front and written for it.
///
/// The dependency is inverted on purpose (backlog #52). The audit chain
/// belongs to the management API that owns it (`lorica-api`'s `audit`
/// and `log_store`, with their one-chain-per-node invariant), and this
/// crate owns the units, their bound and their drain. So the runtime
/// takes a hook and knows nothing of what it writes, and `lorica-api`'s
/// `detached_audited` is the thin wrapper that builds the hook from the
/// row it owes.
pub type PanicHook = Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send>;

/// Run `work` on its own task and await it, so dropping the caller
/// cannot cut it short.
///
/// For a sequence that commits a registry or token write and owes the
/// commit its enforcement, its audit row and its alert. A handler whose
/// client disconnected is dropped at its next await point, and if that
/// point sits between the commit and the rest, the store says one
/// thing, the roster another, and the tamper-evident trail has no row
/// for a change that took effect. Detached, the sequence either never
/// starts or runs to its end. `what` names the sequence in the error a
/// panicking or cancelled task produces.
///
/// The task runs on a tracker the shutdown drains ([`drain_detached`]),
/// within [`CLUSTER_DETACHED_UNITS_MAX`]; the slot is taken before the
/// task exists, so a caller dropped while it waits starts nothing. A
/// panic is caught on the task and logged at ERROR. A unit that owes
/// something when it panics goes through [`detached_with_panic_hook`]
/// instead.
pub async fn detached<T, Fut>(what: &'static str, work: Fut) -> Result<T, ClusterRuntimeError>
where
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    run_detached(what, None, work).await
}

/// [`detached`] for a unit that commits a change and owes something
/// when it panics: `on_panic` runs once, on the unit's own task, so
/// what it writes does not depend on the caller still being there. See
/// [`PanicHook`] for why the hook is a parameter.
pub async fn detached_with_panic_hook<T, Fut>(
    what: &'static str,
    on_panic: PanicHook,
    work: Fut,
) -> Result<T, ClusterRuntimeError>
where
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    run_detached(what, Some(on_panic), work).await
}

async fn run_detached<T, Fut>(
    what: &'static str,
    on_panic: Option<PanicHook>,
    work: Fut,
) -> Result<T, ClusterRuntimeError>
where
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    use futures_util::FutureExt;
    let registry = detached_registry();
    let slot = if INSIDE_DETACHED_UNIT.try_with(|_| ()).is_ok() {
        None
    } else {
        Some(
            Arc::clone(&registry.slots)
                .acquire_owned()
                .await
                .map_err(|e| ClusterRuntimeError::EnforcementTask(format!("{what}: {e}")))?,
        )
    };
    let unit = INSIDE_DETACHED_UNIT.scope((), async move {
        let _slot = slot;
        match std::panic::AssertUnwindSafe(work).catch_unwind().await {
            Ok(answer) => Some(answer),
            Err(panic) => {
                let reason = panic
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                tracing::error!(
                    task = what,
                    panic = %reason,
                    "a cluster unit panicked; a change it committed may lack its enforcement, and a unit that owes an audit row records it as incomplete"
                );
                if let Some(on_panic) = on_panic {
                    on_panic().await;
                }
                None
            }
        }
    });
    match registry.tracker.spawn(unit).await {
        Ok(Some(answer)) => Ok(answer),
        Ok(None) => Err(ClusterRuntimeError::EnforcementTask(format!(
            "{what} task panicked"
        ))),
        Err(e) => Err(ClusterRuntimeError::EnforcementTask(format!(
            "{what} task join failed: {e}"
        ))),
    }
}

/// Wait up to `grace` for every cluster unit in flight to end, for the
/// shutdown path: a unit between its commit and its audit row is
/// waited for rather than cut when the runtime drops. `false` when
/// some were still running at the deadline.
pub async fn drain_detached(grace: Duration) -> bool {
    let tracker = &detached_registry().tracker;
    tracker.close();
    let drained = tokio::time::timeout(grace, tracker.wait()).await.is_ok();
    // The tracker is process-wide: closing it only arms `wait`, and
    // reopening keeps a later drain meaningful.
    tracker.reopen();
    drained
}

/// Run a pure-store closure and keep its error typed: the management
/// API's `db_blocking` collapses everything into its own error, which
/// this layer must not name on its way out. Public for the management
/// API's certificate push, which reads the store the same way.
pub async fn store_op<T, F>(store: &Arc<Mutex<ConfigStore>>, f: F) -> Result<T, ClusterRuntimeError>
where
    F: FnOnce(&mut ConfigStore) -> Result<T, ConfigError> + Send + 'static,
    T: Send + 'static,
{
    let mut guard = Arc::clone(store).lock_owned().await;
    tokio::task::spawn_blocking(move || f(&mut guard))
        .await
        .map_err(|e| ClusterRuntimeError::StoreTask(format!("store task join failed: {e}")))?
        .map_err(ClusterRuntimeError::Store)
}

/// What this process is in the fleet, as the API sees it.
#[derive(Clone)]
pub enum ClusterRuntime {
    /// No cluster role (the default install).
    Standalone,
    /// This process serves the cluster plane.
    ControlPlane(Arc<ControlPlaneRuntime>),
    /// This process dials a control plane.
    Follower(Arc<FollowerRuntime>),
}

/// The control-plane side's live handles: the transport crate's
/// [`ControlPlane`] plus what only the API and the binary track
/// (drift first-seen times and the per-node alert backoff, Story 9.4
/// AC #12).
pub struct ControlPlaneRuntime {
    /// The fleet runtime shared with the listeners.
    pub control: Arc<ControlPlane>,
    /// Drift bookkeeping. The alert budget inside it is spendable
    /// only through [`DriftAlerter`], claimed once by the watch task.
    pub drift: DriftTracker,
    /// Whether the single [`DriftAlerter`] has been handed out.
    alerter_claimed: std::sync::atomic::AtomicBool,
    /// The fan-in database (Story 9.6 AC #2), shared with the
    /// listener's ingest handler so the rows an operator reads are
    /// the rows the fleet delivered. `None` when it could not be
    /// opened, which the fleet endpoints report rather than hide.
    pub telemetry: Option<Arc<crate::telemetry_store::ClusterTelemetryStore>>,
    /// Every post-boot roster/CRL refresh goes through here (backlog
    /// #79), through [`Self::refresh`] or [`Self::request_refresh`].
    refresher: RefreshCoalescer,
}

impl ControlPlaneRuntime {
    /// Refresh the roster, the fleet-size hint and the CRL-backed
    /// acceptor after a registry write, coalesced with every other
    /// caller signalling at the same time. Returns once a refresh that
    /// started after this call has completed, with its outcome; see
    /// [`RefreshCoalescer`].
    ///
    /// The refresh runs on its own task and this call awaits its
    /// handle. Every caller has already committed a registry write, and
    /// a caller dropped mid-wait (a handler whose client disconnected)
    /// must not take with it the refresh that write is owed: the store
    /// would say one thing and the roster and the acceptor another until
    /// some unrelated write came along.
    pub async fn refresh(
        self: &Arc<Self>,
        store: &Arc<Mutex<ConfigStore>>,
    ) -> Result<(), ClusterRuntimeError> {
        let runtime = Arc::clone(self);
        let store = Arc::clone(store);
        detached(
            "refresh",
            async move { runtime.refresh_in_place(&store).await },
        )
        .await?
    }

    /// The coalesced refresh on the caller's own task, for callers that
    /// already run detached.
    async fn refresh_in_place(
        &self,
        store: &Arc<Mutex<ConfigStore>>,
    ) -> Result<(), ClusterRuntimeError> {
        self.refresher
            .run(|| refresh_control_plane(&self.control, store))
            .await
    }

    /// The same without waiting, for a caller whose own answer does
    /// not depend on the refresh. A failure is logged, which is all
    /// such a caller did with it.
    pub fn request_refresh(self: &Arc<Self>, store: &Arc<Mutex<ConfigStore>>) {
        let runtime = Arc::clone(self);
        let store = Arc::clone(store);
        tokio::spawn(async move {
            if let Err(e) = runtime.refresh_in_place(&store).await {
                tracing::error!(error = %e, "cluster plane: roster/CRL refresh failed");
            }
        });
    }

    /// Claim the one [`DriftAlerter`] for this runtime.
    ///
    /// `Some` the first time, `None` afterwards: there is exactly one
    /// task entitled to advance the alert backoff, and a second caller
    /// asking for it is a bug worth failing on rather than a second
    /// consumer of the same budget (backlog #59).
    pub fn claim_drift_alerter(self: &Arc<Self>) -> Option<DriftAlerter> {
        if self.alerter_claimed.swap(true, Ordering::SeqCst) {
            return None;
        }
        Some(DriftAlerter {
            runtime: Arc::clone(self),
        })
    }

    /// Bundle a control plane with fresh drift bookkeeping and no
    /// telemetry store (the transport tests, and any caller that does
    /// not fan telemetry in).
    pub fn new(control: Arc<ControlPlane>) -> Self {
        Self {
            control,
            drift: DriftTracker::default(),
            alerter_claimed: std::sync::atomic::AtomicBool::new(false),
            telemetry: None,
            refresher: RefreshCoalescer::default(),
        }
    }

    /// The same, with the fan-in database attached (Story 9.6).
    pub fn with_telemetry(
        control: Arc<ControlPlane>,
        telemetry: Option<Arc<crate::telemetry_store::ClusterTelemetryStore>>,
    ) -> Self {
        Self {
            control,
            drift: DriftTracker::default(),
            alerter_claimed: std::sync::atomic::AtomicBool::new(false),
            telemetry,
            refresher: RefreshCoalescer::default(),
        }
    }
}

/// The follower side's live handles.
pub struct FollowerRuntime {
    /// This node's server-assigned id.
    pub node_id: String,
    /// This node's display name.
    pub node_name: String,
    /// The control plane's `host:port`.
    pub control_plane: String,
    /// The dialer's connection slot.
    pub connection: ClusterConnection,
    /// Flipped to `true` by `POST /api/v1/cluster/leave`; the follower
    /// runtime stops dialing and its background tasks when it sees it,
    /// and [`ClusterRuntime::current`] reads the node as standalone
    /// from then on.
    pub left: watch::Sender<bool>,
    /// What this node currently runs (generation, hash, break-glass),
    /// shared with the replica handler that updates it.
    pub applied: Arc<StdMutex<AppliedConfig>>,
    /// The break-glass window's end (Story 9.4 AC #11), `None` when
    /// closed; the follower runtime watches it to reconcile when it
    /// closes.
    pub break_glass: watch::Sender<Option<DateTime<Utc>>>,
}

impl FollowerRuntime {
    /// The break-glass window's end, when one is open now.
    pub fn break_glass_until(&self) -> Option<DateTime<Utc>> {
        (*self.break_glass.borrow()).filter(|until| *until > Utc::now())
    }

    /// Whether local mutations are allowed right now (AC #10/#11).
    pub fn break_glass_active(&self) -> bool {
        self.break_glass_until().is_some()
    }

    /// Whether this node has left the fleet (`POST /api/v1/cluster/leave`
    /// completed). Its identity is wiped by then, so it is a follower
    /// of nothing.
    pub fn has_left(&self) -> bool {
        *self.left.borrow()
    }

    /// What this node currently runs.
    pub fn applied(&self) -> AppliedConfig {
        self.applied
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// Longest break-glass window an operator may open (AC #11).
pub const MAX_BREAK_GLASS_SECS: u64 = 24 * 3600;

/// First suppression interval after a drift alert fires for a node;
/// doubles on every further alert up to [`DRIFT_BACKOFF_MAX`].
pub const DRIFT_BACKOFF_MIN: Duration = Duration::from_secs(60);
/// Cap on the per-node drift alert suppression.
pub const DRIFT_BACKOFF_MAX: Duration = Duration::from_secs(3600);

/// Per-node drift bookkeeping (AC #12): when a divergence was first
/// observed (its age in the report) and the exponential backoff that
/// keeps a flapping node from consuming the dispatcher's global
/// per-channel budget.
#[derive(Default)]
pub struct DriftTracker {
    first_seen: StdMutex<HashMap<String, DateTime<Utc>>>,
    backoff: StdMutex<HashMap<String, (Instant, Duration)>>,
}

impl DriftTracker {
    /// Record the set of drifted node ids observed now. Returns the
    /// ids whose alert is due (first observation, or the backoff
    /// expired); nodes back in sync are forgotten so their next drift
    /// starts from the shortest interval again.
    ///
    /// Crate-private on purpose: this call SPENDS the alert budget,
    /// and the only thing entitled to spend it is the periodic watch
    /// task, which reaches it through [`DriftAlerter`]. A read path
    /// that called this would consume a node's suppression window on
    /// behalf of whoever refreshed a dashboard, so the read path takes
    /// [`Self::record_first_seen`] and the compiler now says which is
    /// which (backlog #59).
    pub(crate) fn observe(&self, drifted: &[String], now: DateTime<Utc>) -> Vec<String> {
        let mut first_seen = self.first_seen.lock().unwrap_or_else(|p| p.into_inner());
        let mut backoff = self.backoff.lock().unwrap_or_else(|p| p.into_inner());
        first_seen.retain(|id, _| drifted.contains(id));
        // The suppression interval is kept, not dropped, when a node
        // returns to sync: a node that alternates in and out of sync
        // would otherwise restart at the shortest interval every time
        // and produce one alert per cycle forever. It expires on its
        // own once the node has been quiet longer than its current
        // interval, which is what "back to normal" should mean.
        let instant_now = Instant::now();
        backoff.retain(|id, (next_allowed, _)| drifted.contains(id) || instant_now < *next_allowed);
        let mut due = Vec::new();
        for id in drifted {
            first_seen.entry(id.clone()).or_insert(now);
            let fire = match backoff.get(id) {
                Some((next_allowed, _)) => instant_now >= *next_allowed,
                None => true,
            };
            if fire {
                let interval = backoff
                    .get(id)
                    .map(|(_, last)| (*last * 2).min(DRIFT_BACKOFF_MAX))
                    .unwrap_or(DRIFT_BACKOFF_MIN);
                backoff.insert(id.clone(), (instant_now + interval, interval));
                due.push(id.clone());
            }
        }
        due
    }

    /// Record first-seen times for `drifted` (and forget nodes that
    /// are back in sync) without touching the alert backoff.
    pub fn record_first_seen(&self, drifted: &[String], now: DateTime<Utc>) {
        let mut first_seen = self.first_seen.lock().unwrap_or_else(|p| p.into_inner());
        first_seen.retain(|id, _| drifted.contains(id));
        for id in drifted {
            first_seen.entry(id.clone()).or_insert(now);
        }
    }

    /// When `node_id`'s current divergence was first observed.
    pub fn since(&self, node_id: &str) -> Option<DateTime<Utc>> {
        self.first_seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(node_id)
            .copied()
    }
}

/// The right to spend the drift alert budget.
///
/// Claimed once per runtime by the task that owns the alerting loop.
/// A second claim returns `None`, so "who advances the backoff" has an
/// answer the type system can state rather than a comment asking
/// nicely. Everything else that wants drift reads
/// [`drift_report`], which records first-seen times and spends
/// nothing.
pub struct DriftAlerter {
    runtime: Arc<ControlPlaneRuntime>,
}

impl DriftAlerter {
    /// The ids whose alert is due now, advancing each one's backoff.
    pub fn due(&self, drifted: &[String], now: DateTime<Utc>) -> Vec<String> {
        self.runtime.drift.observe(drifted, now)
    }
}

/// One drifted node in [`DriftReport`].
#[derive(Debug, Clone, Serialize)]
pub struct DriftEntry {
    /// The node id.
    pub node_id: String,
    /// Display name.
    pub name: String,
    /// Lifecycle state.
    pub status: NodeStatus,
    /// Whether the node holds a session right now.
    pub connected: bool,
    /// The generation the node last reported applying.
    pub applied_generation: u64,
    /// The hash the node last reported applying.
    pub applied_hash: String,
    /// Whether the node is in a break-glass window (local edits).
    pub break_glass: bool,
    /// Whether the coordinator quarantined the node (slow Prepare).
    pub quarantined: bool,
    /// When the divergence was first observed, RFC 3339.
    pub since: Option<String>,
    /// Age of the divergence in seconds.
    pub age_s: Option<i64>,
}

/// Payload of `GET /api/v1/cluster/drift` (AC #12).
#[derive(Debug, Clone, Serialize)]
pub struct DriftReport {
    /// The control plane's current generation.
    pub current_generation: u64,
    /// The control plane's current canonical hash.
    pub current_hash: String,
    /// Active nodes whose applied generation or hash differs.
    pub drifted: Vec<DriftEntry>,
    /// Active nodes in sync.
    pub in_sync: usize,
    /// Nodes the coordinator excludes from commit sets.
    pub quarantined: Vec<String>,
}

/// Wrap a stored certificate for the wire (Story 9.5), stamping the
/// same digest shape the canonical blob carries so a receiver can tie
/// the key to the configuration that announced it.
pub fn cert_bundle(cert: &lorica_config::models::Certificate) -> CertBundle {
    CertBundle {
        cert_id: cert.id.clone(),
        domain: cert.domain.clone(),
        cert_pem: cert.cert_pem.clone(),
        key_pem: cert.key_pem.clone(),
        // The ONE function that owns this format, shared with the
        // canonical blob. A second expression of it here would drift.
        key_digest: lorica_config::canonical::secret_digest(&cert.key_pem),
    }
}

/// Compute the drift view (AC #12): every `Active` node compared to
/// the current version, the live session's report when the node is
/// connected, the registry row's persisted `applied_config_*` columns
/// otherwise. Records first-seen times in the tracker.
/// What the fleet knows about one node's applied configuration, and
/// the verdict that follows.
///
/// The single definition of drift. Two things used to answer this
/// question: this module, comparing generation AND hash against the
/// live session when the node is connected, and the dashboard,
/// comparing generation alone against the registry column that a 30 s
/// timer persists. Two divergences followed. A node that converged by
/// pull kept a drift pill for up to half a minute after the endpoint
/// called it in sync, and a same-generation hash divergence never
/// showed a pill at all (backlog #71).
#[derive(Debug, Clone, Serialize)]
pub struct DriftVerdict {
    /// Whether this node diverges from the control plane's current
    /// configuration.
    pub drifted: bool,
    /// The generation this verdict was formed against.
    pub applied_generation: u64,
    /// The hash this verdict was formed against.
    pub applied_hash: String,
    /// Whether those two came from the node's live session or from the
    /// registry row. The registry row is written on a timer, so it can
    /// lag a converged node; saying which clock produced the answer is
    /// what lets a reader tell a stale verdict from a real one.
    pub from_live_session: bool,
}

/// Form the verdict for one node.
///
/// `expected` is what THIS node should be holding: the fleet's
/// generation with the hash of the payload the control plane cut for
/// it (Story 10.0). Comparing against the fleet's own hash instead
/// would mark every node in a fleet that uses `node_selector` as
/// permanently drifted, since no follower ever receives the control
/// plane's full view.
///
/// `live` is the node's own report from its open session, when it has
/// one; otherwise the registry row is all there is. Both call sites,
/// the drift endpoint and the fleet node list, go through here.
pub fn evaluate_drift(
    expected: &ConfigVersion,
    registry_generation: i64,
    registry_hash: &str,
    live: Option<&AppliedConfig>,
) -> DriftVerdict {
    let (generation, hash, from_live_session) = match live {
        Some(applied) => (applied.generation, applied.hash.clone(), true),
        None => (
            u64::try_from(registry_generation).unwrap_or(0),
            registry_hash.to_string(),
            false,
        ),
    };
    DriftVerdict {
        drifted: !(generation == expected.generation && hash == expected.hash),
        applied_generation: generation,
        applied_hash: hash,
        from_live_session,
    }
}

/// Which Active nodes diverge from the control plane's current
/// configuration, with how long each has been diverging. Records
/// first-seen times; spends no alert budget (see [`DriftAlerter`]).
pub async fn drift_report(
    runtime: &ControlPlaneRuntime,
    store: &Arc<Mutex<ConfigStore>>,
) -> Result<DriftReport, ClusterRuntimeError> {
    let nodes = store_op(store, |store| store.list_cluster_nodes()).await?;
    // The report's header is the FLEET's identity, which is what an
    // operator reads as "where the fleet is". Each node is judged
    // against its own expected version below, because since Story 10.0
    // no follower holds the bytes this hash covers.
    let current: ConfigVersion = runtime.control.config_version();
    let live: HashMap<String, (AppliedConfig, bool)> = runtime
        .control
        .sessions
        .snapshot()
        .into_iter()
        .map(|s| (s.node_id, (s.applied, true)))
        .collect();
    let quarantined = runtime.control.replication.quarantined();
    let mut drifted = Vec::new();
    let mut in_sync = 0usize;
    for node in nodes.into_iter().filter(|n| n.status == NodeStatus::Active) {
        let session = live.get(&node.node_id);
        let expected = runtime.control.expected_config_version(&node.node_id);
        let verdict = evaluate_drift(
            &expected,
            node.applied_config_generation,
            &node.applied_config_hash,
            session.map(|(applied, _)| applied),
        );
        let connected = session.is_some_and(|(_, connected)| *connected);
        let applied = session
            .map(|(applied, _)| applied.clone())
            .unwrap_or_else(|| AppliedConfig {
                generation: verdict.applied_generation,
                hash: verdict.applied_hash.clone(),
                break_glass: false,
            });
        if !verdict.drifted {
            in_sync += 1;
            continue;
        }
        drifted.push(DriftEntry {
            quarantined: quarantined.contains(&node.node_id),
            node_id: node.node_id,
            name: node.name,
            status: node.status,
            connected,
            applied_generation: applied.generation,
            applied_hash: applied.hash,
            break_glass: applied.break_glass,
            since: None,
            age_s: None,
        });
    }
    let now = Utc::now();
    let ids: Vec<String> = drifted.iter().map(|d| d.node_id.clone()).collect();
    // Observe without firing: the alert decision belongs to the
    // periodic evaluation in the binary, which calls `observe` itself
    // and honours its return value. Here only the first-seen times
    // are needed, and `since` is read back after recording.
    runtime.drift.record_first_seen(&ids, now);
    for entry in &mut drifted {
        entry.since = runtime.drift.since(&entry.node_id).map(|t| t.to_rfc3339());
        entry.age_s = runtime
            .drift
            .since(&entry.node_id)
            .map(|t| (now - t).num_seconds().max(0));
    }
    Ok(DriftReport {
        current_generation: current.generation,
        current_hash: current.hash,
        drifted,
        in_sync,
        quarantined,
    })
}

impl ClusterRuntime {
    /// `snake_case` role name for responses.
    pub fn role_name(&self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::ControlPlane(_) => "control_plane",
            Self::Follower(_) => "follower",
        }
    }

    /// The role this process holds now.
    ///
    /// The role is chosen at boot, but a follower can leave the fleet
    /// while the process runs, and from that moment it is standalone:
    /// its identity is gone, its dialer is stopped, and nothing owns its
    /// configuration but its own operators. Everything that decides on
    /// the role after boot reads it through here, so leaving takes
    /// effect without a restart.
    pub fn current(&self) -> ClusterRuntime {
        match self {
            Self::Follower(follower) if follower.has_left() => Self::Standalone,
            other => other.clone(),
        }
    }
}

/// Build the roster the transport crate consults from the registry:
/// one entry per current fingerprint, plus one flagged
/// `via_previous_certificate` for every superseded certificate still
/// in its grace window.
pub fn roster_from_nodes(nodes: &[ClusterNode]) -> HashMap<String, NodeIdentity> {
    let mut map = HashMap::with_capacity(nodes.len() * 2);
    for node in nodes {
        let state = match node.status {
            NodeStatus::Pending => NodeState::Pending,
            NodeStatus::Active => NodeState::Active,
            NodeStatus::Revoked => NodeState::Revoked,
        };
        map.insert(
            node.cert_fingerprint.clone(),
            NodeIdentity {
                node_id: node.node_id.clone(),
                name: node.name.clone(),
                state,
                via_previous_certificate: false,
            },
        );
        if let Some(prev) = &node.prev_cert_fingerprint {
            map.insert(
                prev.clone(),
                NodeIdentity {
                    node_id: node.node_id.clone(),
                    name: node.name.clone(),
                    state,
                    via_previous_certificate: true,
                },
            );
        }
    }
    map
}

/// Reload the roster, the fleet-size hint and the CRL-backed acceptor
/// from the store. Called once at boot, before any listener exists;
/// every later caller goes through [`ControlPlaneRuntime::refresh`],
/// which coalesces a burst of registry writes into one refresh.
///
/// The store lock covers the two list reads and nothing else: the CRL
/// mint, the acceptor rebuild and the session reconciliation run after
/// it is released, so an unrelated route or settings mutation never
/// queues behind them.
///
/// Serialized on the control plane's refresh guard across the read AND
/// the swaps: two refreshes racing could otherwise land a pre-revocation
/// snapshot after the revocation and silently reopen the door. The
/// acceptor is rebuilt only when the revoked-serial set changed, and
/// BEFORE the roster swap, so a revoked node fails TLS before its
/// roster entry flips. When the rebuild fails the roster is swapped
/// anyway (the revoked node then fails identity resolution instead of
/// TLS) and the error is returned.
pub async fn refresh_control_plane(
    control: &Arc<ControlPlane>,
    store: &Arc<Mutex<ConfigStore>>,
) -> Result<(), ClusterRuntimeError> {
    let guard = control.refresh_guard().await;
    let now = Utc::now();
    let (nodes, revoked) = store_op(store, move |store| {
        let nodes = store.list_cluster_nodes()?;
        let revoked = store.list_cluster_revoked_serials(now)?;
        Ok((nodes, revoked))
    })
    .await?;
    let entries: Vec<RevokedEntry> = revoked
        .into_iter()
        .map(|r| RevokedEntry {
            serial_hex: r.serial,
            revoked_at: r.revoked_at,
            superseded: r.reason == "superseded",
        })
        .collect();
    let rebuilt = control.rebuild_acceptor(&guard, &entries);
    control.replace_roster(&guard, roster_from_nodes(&nodes));
    if rebuilt? {
        tracing::info!(
            revoked_serials = entries.len(),
            "cluster operational acceptor rebuilt over the current CRL"
        );
    } else {
        tracing::debug!("cluster refresh: revoked-serial set unchanged, acceptor kept");
    }
    Ok(())
}

/// Recount live tokens and publish the count to the enrollment
/// listener (opens or closes the window).
pub async fn publish_token_liveness(
    control: &Arc<ControlPlane>,
    store: &Arc<Mutex<ConfigStore>>,
) -> Result<u32, ClusterRuntimeError> {
    let live = store_op(store, |store| store.count_live_join_tokens(Utc::now())).await?;
    control.publish_token_liveness(live);
    Ok(live)
}

/// Outcome of [`revoke_node`]: what changed, and whether the refresh
/// that followed held. The row flip and the session kill are facts
/// the caller must audit even when `refresh_error` is set.
#[derive(Debug)]
pub struct RevokeOutcome {
    /// The node as it was before this call (already `Revoked` on a
    /// retry).
    pub node: ClusterNode,
    /// Whether this call flipped the registry row (false on a retry).
    pub newly_revoked: bool,
    /// Whether a live session was ended.
    pub session_ended: bool,
    /// Certificates whose private key the node was entitled to when
    /// it was revoked, read BEFORE the row flipped (a revoked node is
    /// entitled to nothing, so reading after would always say so).
    /// Revocation cannot recall them; they must be re-issued.
    pub certificates_to_reissue: Vec<String>,
    /// The roster/CRL refresh failure, if any: the revocation is
    /// recorded and the session is gone, but the acceptor may still
    /// admit the certificate until a retry succeeds.
    pub refresh_error: Option<ClusterRuntimeError>,
}

/// Revoke a node end to end (AC #7): registry row, CRL-backed
/// acceptor, live session. Idempotent: on an already-revoked node the
/// refresh and the kill run again, so an operator whose first attempt
/// failed half-way (acceptor rebuild error) can retry until every
/// step held. The session is ended even when the refresh fails: a
/// revoked node must not keep a session because the CRL could not be
/// rebuilt. `Ok(None)` when the node does not exist; the refresh
/// failure travels in the outcome so the caller audits what happened
/// before surfacing it.
///
/// The refresh is coalesced with any other in flight but still awaited:
/// when this returns without a `refresh_error`, the acceptor already
/// refuses the revoked serials.
///
/// The whole sequence runs on its own task and this call awaits its
/// handle, so dropping the caller cannot split it. A revoke handler
/// whose client disconnected after the row flipped would otherwise
/// leave a node the registry calls revoked with its session up and its
/// certificate still admitted, until an unrelated refresh.
pub async fn revoke_node(
    runtime: &Arc<ControlPlaneRuntime>,
    store: &Arc<Mutex<ConfigStore>>,
    node_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<RevokeOutcome>, ClusterRuntimeError> {
    let runtime = Arc::clone(runtime);
    let store = Arc::clone(store);
    let node_id = node_id.to_string();
    detached("revocation", async move {
        revoke_in_place(&runtime, &store, node_id, now).await
    })
    .await?
}

async fn revoke_in_place(
    runtime: &ControlPlaneRuntime,
    store: &Arc<Mutex<ConfigStore>>,
    node_id: String,
    now: DateTime<Utc>,
) -> Result<Option<RevokeOutcome>, ClusterRuntimeError> {
    let id = node_id.clone();
    let before = store_op(store, move |store| {
        let Some(existing) = store.get_cluster_node(&id)? else {
            return Ok(None);
        };
        let entitled = store.certificates_entitling_node(&id)?;
        let flipped = store.revoke_cluster_node(&id, now)?;
        Ok(Some((existing, flipped.is_some(), entitled)))
    })
    .await?;
    let Some((node, newly_revoked, certificates_to_reissue)) = before else {
        return Ok(None);
    };
    let refresh_error = runtime.refresh_in_place(store).await.err();
    let session_ended = runtime.control.sessions.kill(&node_id);
    Ok(Some(RevokeOutcome {
        node,
        newly_revoked,
        session_ended,
        certificates_to_reissue,
        refresh_error,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A control plane over a throwaway CA, with its liveness receiver
    /// kept alive by the caller.
    fn test_control_plane() -> (Arc<ControlPlaneRuntime>, watch::Receiver<u32>) {
        let _ = lorica_cluster::tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
            .install_default();
        let ca = lorica_cluster::ClusterCa::generate("Test Cluster CA").expect("test setup");
        let (leaf_cert, leaf_key) = ca.issue_server_leaf("cp.internal").expect("test setup");
        let config =
            lorica_cluster::operational_server_config(ca.cert_pem(), &leaf_cert, &leaf_key)
                .expect("test setup");
        let acceptor = Arc::new(lorica_cluster::SwappableAcceptor::new(Arc::new(config)));
        let (liveness_tx, liveness_rx) = watch::channel(0u32);
        let control = Arc::new(ControlPlane::new(
            ca,
            &leaf_cert,
            &leaf_key,
            acceptor,
            Arc::new(std::sync::atomic::AtomicU32::new(0)),
            liveness_tx,
            false,
            "cp.internal",
            "test",
        ));
        (Arc::new(ControlPlaneRuntime::new(control)), liveness_rx)
    }

    fn node(id: &str, fp: &str, prev: Option<&str>, status: NodeStatus) -> ClusterNode {
        let now = Utc::now();
        ClusterNode {
            node_id: id.to_string(),
            name: id.to_string(),
            cert_fingerprint: fp.to_string(),
            cert_serial: "01".to_string(),
            prev_cert_fingerprint: prev.map(str::to_string),
            prev_cert_serial: prev.map(|_| "00".to_string()),
            address: String::new(),
            version: String::new(),
            schema_version: 0,
            status,
            enrolled_at: now,
            last_seen_at: None,
            applied_config_generation: 0,
            applied_config_hash: String::new(),
            cert_not_after: now,
            revoked_at: None,
            reserved_ports: None,
        }
    }

    #[test]
    fn a_follower_that_left_is_standalone_from_then_on() {
        let follower = Arc::new(FollowerRuntime {
            node_id: "n1".to_string(),
            node_name: "edge-01".to_string(),
            control_plane: "cp.internal:7443".to_string(),
            connection: ClusterConnection::disconnected(),
            left: watch::channel(false).0,
            applied: Arc::new(StdMutex::new(AppliedConfig::default())),
            break_glass: watch::channel(None).0,
        });
        let runtime = ClusterRuntime::Follower(Arc::clone(&follower));
        assert_eq!(runtime.current().role_name(), "follower");
        follower.left.send_replace(true);
        assert!(follower.has_left());
        assert_eq!(runtime.current().role_name(), "standalone");
        assert_eq!(
            ClusterRuntime::Standalone.current().role_name(),
            "standalone"
        );
    }

    #[test]
    fn roster_maps_current_and_superseded_fingerprints() {
        let roster = roster_from_nodes(&[
            node("a", "fp-a", None, NodeStatus::Active),
            node("b", "fp-b", Some("fp-b-old"), NodeStatus::Pending),
            node("c", "fp-c", None, NodeStatus::Revoked),
        ]);
        assert_eq!(roster.len(), 4);
        assert_eq!(roster["fp-a"].state, NodeState::Active);
        assert!(!roster["fp-b"].via_previous_certificate);
        assert!(roster["fp-b-old"].via_previous_certificate);
        assert_eq!(roster["fp-b-old"].node_id, "b");
        assert_eq!(roster["fp-c"].state, NodeState::Revoked);
    }

    // -----------------------------------------------------------------
    // Story 10.0 AC #4: the verdict is formed against what THIS node
    // was offered, not against the control plane's own view.
    // -----------------------------------------------------------------

    fn expected(generation: u64, hash: &str) -> ConfigVersion {
        ConfigVersion {
            generation,
            hash: hash.to_string(),
        }
    }

    fn reported(generation: u64, hash: &str) -> AppliedConfig {
        AppliedConfig {
            generation,
            hash: hash.to_string(),
            break_glass: false,
        }
    }

    #[test]
    fn a_node_reporting_its_own_payload_at_the_current_generation_is_in_sync() {
        let verdict = evaluate_drift(&expected(7, "cut-a"), 0, "", Some(&reported(7, "cut-a")));
        assert!(!verdict.drifted);
        assert!(verdict.from_live_session);
    }

    #[test]
    fn a_node_a_generation_behind_is_drifted() {
        let verdict = evaluate_drift(&expected(7, "cut-a"), 0, "", Some(&reported(6, "cut-a")));
        assert!(verdict.drifted);
        assert_eq!(verdict.applied_generation, 6);
    }

    #[test]
    fn a_node_at_the_current_generation_with_the_wrong_bytes_is_drifted() {
        // The case a generation-only comparison misses (backlog #71),
        // and the one per-recipient payloads make easy to get wrong in
        // the other direction.
        let verdict = evaluate_drift(&expected(7, "cut-a"), 0, "", Some(&reported(7, "cut-b")));
        assert!(verdict.drifted);
    }

    #[test]
    fn a_node_that_never_connected_is_drifted_from_its_registry_row() {
        let verdict = evaluate_drift(&expected(7, "cut-a"), 0, "", None);
        assert!(verdict.drifted);
        assert!(!verdict.from_live_session);
        assert_eq!(verdict.applied_generation, 0);
    }

    #[test]
    fn two_nodes_at_one_generation_with_different_bytes_are_both_in_sync() {
        // The regression this story is most likely to introduce: judge
        // either node against the fleet's own hash and a fleet that
        // uses `node_selector` reads as entirely drifted, forever.
        let a = evaluate_drift(&expected(9, "cut-a"), 0, "", Some(&reported(9, "cut-a")));
        let b = evaluate_drift(&expected(9, "cut-b"), 0, "", Some(&reported(9, "cut-b")));
        assert!(!a.drifted && !b.drifted);

        let fleet = expected(9, "fleet-wide");
        assert!(
            evaluate_drift(&fleet, 0, "", Some(&reported(9, "cut-a"))).drifted,
            "this is what the old fleet-wide comparison would have said about a converged node"
        );
    }

    #[test]
    fn the_alert_budget_has_exactly_one_claimant() {
        // The contract #59 asked for: the backoff is spendable only
        // through a handle, and the handle exists once. A read path
        // that wants drift calls `drift_report`, which records
        // first-seen times and spends nothing.
        let (runtime, _liveness) = test_control_plane();
        assert!(runtime.claim_drift_alerter().is_some(), "first claim");
        assert!(
            runtime.claim_drift_alerter().is_none(),
            "a second claimant would alert on a budget it does not own"
        );
    }

    #[test]
    fn drift_alerts_back_off_per_node_and_a_flapping_node_cannot_reset_its_own_suppression() {
        let tracker = DriftTracker::default();
        let now = Utc::now();
        let a = vec!["a".to_string()];
        // First observation fires.
        assert_eq!(tracker.observe(&a, now), a);
        // Inside the backoff nothing fires, the first-seen time holds.
        assert!(tracker.observe(&a, now).is_empty());
        assert_eq!(tracker.since("a"), Some(now));
        // Back in sync: the divergence AGE is forgotten, because the
        // next one is a new divergence. The suppression interval is
        // not, or a node alternating in and out of sync would restart
        // at the shortest interval every cycle and alert forever.
        assert!(tracker.observe(&[], now).is_empty());
        assert_eq!(tracker.since("a"), None);
        let later = now + chrono::Duration::seconds(5);
        assert!(
            tracker.observe(&a, later).is_empty(),
            "a node that flaps back into drift is still suppressed"
        );
        assert_eq!(tracker.since("a"), Some(later));
        // Once the interval has genuinely elapsed, it fires again and
        // the interval doubles, up to the cap.
        let elapse = |tracker: &DriftTracker| {
            tracker
                .backoff
                .lock()
                .expect("map")
                .get_mut("a")
                .expect("entry")
                .0 = Instant::now();
        };
        elapse(&tracker);
        assert_eq!(tracker.observe(&a, later), a);
        assert_eq!(
            tracker.backoff.lock().expect("map")["a"].1,
            DRIFT_BACKOFF_MIN * 2
        );
        elapse(&tracker);
        assert_eq!(tracker.observe(&a, later), a);
        assert_eq!(
            tracker.backoff.lock().expect("map")["a"].1,
            DRIFT_BACKOFF_MIN * 4
        );
    }

    // -----------------------------------------------------------------
    // Backlog #79: refreshes coalesce, and none is lost.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn a_burst_of_refresh_signals_runs_fewer_refreshes_and_loses_none() {
        const BURST: u64 = 32;
        let coalescer = Arc::new(RefreshCoalescer::default());
        // `written` stands in for the store: each caller commits a write,
        // then signals. A refresh records the newest write it could see.
        let written = Arc::new(AtomicU64::new(0));
        let seen = Arc::new(AtomicU64::new(0));
        let refreshes = Arc::new(AtomicU64::new(0));
        let mut callers = Vec::new();
        for _ in 0..BURST {
            let (coalescer, written, seen, refreshes) = (
                Arc::clone(&coalescer),
                Arc::clone(&written),
                Arc::clone(&seen),
                Arc::clone(&refreshes),
            );
            callers.push(tokio::spawn(async move {
                let mine = written.fetch_add(1, Ordering::SeqCst) + 1;
                coalescer
                    .run(|| async {
                        refreshes.fetch_add(1, Ordering::SeqCst);
                        seen.fetch_max(written.load(Ordering::SeqCst), Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok(())
                    })
                    .await
                    .expect("refresh");
                assert!(
                    seen.load(Ordering::SeqCst) >= mine,
                    "a caller returned before any refresh had read its write"
                );
            }));
        }
        for caller in callers {
            caller.await.expect("caller");
        }
        let ran = refreshes.load(Ordering::SeqCst);
        assert!(ran >= 1, "no refresh ran");
        assert!(
            ran < BURST,
            "{ran} refreshes for {BURST} signals: nothing coalesced"
        );
        assert_eq!(
            seen.load(Ordering::SeqCst),
            BURST,
            "the last write was never refreshed"
        );
    }

    #[tokio::test]
    async fn a_refresh_failure_reaches_every_caller_it_covered() {
        let coalescer = Arc::new(RefreshCoalescer::default());
        let mut callers = Vec::new();
        for _ in 0..8 {
            let coalescer = Arc::clone(&coalescer);
            callers.push(tokio::spawn(async move {
                coalescer
                    .run(|| async {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Err(ClusterRuntimeError::StoreTask("store gone".into()))
                    })
                    .await
            }));
        }
        for caller in callers {
            let outcome = caller.await.expect("caller");
            assert!(
                matches!(&outcome, Err(e) if e.to_string().contains("store gone")),
                "{outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_cancelled_leader_does_not_cover_the_callers_behind_it() {
        let coalescer = Arc::new(RefreshCoalescer::default());
        let leader = {
            let coalescer = Arc::clone(&coalescer);
            tokio::spawn(async move {
                coalescer
                    .run(|| async {
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                        Ok(())
                    })
                    .await
            })
        };
        tokio::task::yield_now().await;
        let ran = Arc::new(AtomicU64::new(0));
        let follower = {
            let (coalescer, ran) = (Arc::clone(&coalescer), Arc::clone(&ran));
            tokio::spawn(async move {
                coalescer
                    .run(|| async {
                        ran.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })
                    .await
            })
        };
        tokio::task::yield_now().await;
        leader.abort();
        follower.await.expect("follower").expect("refresh");
        assert_eq!(
            ran.load(Ordering::SeqCst),
            1,
            "the follower trusted a refresh that never completed"
        );
    }

    #[tokio::test]
    async fn every_revocation_in_a_burst_is_enforced_when_its_call_returns() {
        let (runtime, _liveness) = test_control_plane();
        let store = Arc::new(Mutex::new(ConfigStore::open_in_memory().expect("store")));
        const NODES: usize = 6;
        {
            let store = store.lock().await;
            for i in 0..NODES {
                let mut row = node(
                    &format!("n{i}"),
                    &format!("fp-{i}"),
                    None,
                    NodeStatus::Active,
                );
                row.cert_serial = format!("0a{i:02x}");
                row.cert_not_after = Utc::now() + chrono::Duration::days(30);
                store.create_cluster_node(&row).expect("row");
            }
        }
        runtime.refresh(&store).await.expect("initial refresh");
        let before = runtime.control.acceptor.current();
        let mut revocations = Vec::new();
        for i in 0..NODES {
            let (runtime, store) = (Arc::clone(&runtime), Arc::clone(&store));
            revocations.push(tokio::spawn(async move {
                let outcome = revoke_node(&runtime, &store, &format!("n{i}"), Utc::now())
                    .await
                    .expect("revoke")
                    .expect("node exists");
                assert!(
                    outcome.refresh_error.is_none(),
                    "{:?}",
                    outcome.refresh_error
                );
                // Checked the moment the call returns, while other
                // revocations of the burst may still be running.
                let identity = runtime
                    .control
                    .roster
                    .lookup(&format!("fp-{i}"))
                    .expect("roster entry");
                assert_eq!(identity.state, NodeState::Revoked, "n{i}");
            }));
        }
        for revocation in revocations {
            revocation.await.expect("revocation");
        }
        assert!(
            !Arc::ptr_eq(&before, &runtime.control.acceptor.current()),
            "the acceptor was never rebuilt over the new CRL"
        );
    }

    // -----------------------------------------------------------------
    // A caller dropped after its registry write does not cancel the
    // enforcement that write is owed.
    // -----------------------------------------------------------------

    async fn eventually(what: &str, mut holds: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !holds() {
            assert!(Instant::now() < deadline, "never happened: {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn enrolled(id: &str, serial: &str) -> ClusterNode {
        let mut row = node(id, &format!("fp-{id}"), None, NodeStatus::Active);
        row.cert_serial = serial.to_string();
        row.cert_not_after = Utc::now() + chrono::Duration::days(30);
        row
    }

    #[tokio::test]
    async fn a_refresh_whose_caller_is_dropped_still_lands() {
        let (runtime, _liveness) = test_control_plane();
        let store = Arc::new(Mutex::new(ConfigStore::open_in_memory().expect("store")));
        store
            .lock()
            .await
            .create_cluster_node(&enrolled("n0", "0a00"))
            .expect("row");
        // Held so the refresh is still waiting when its caller goes.
        let guard = runtime.control.refresh_guard().await;
        let dropped = tokio::time::timeout(Duration::from_millis(50), runtime.refresh(&store));
        assert!(dropped.await.is_err(), "the refresh could not have run yet");
        drop(guard);
        eventually("the roster picks up the enrolled node", || {
            runtime.control.roster.lookup("fp-n0").is_some()
        })
        .await;
    }

    #[tokio::test]
    async fn a_revocation_whose_caller_is_dropped_after_the_commit_is_still_enforced() {
        let (runtime, _liveness) = test_control_plane();
        let store = Arc::new(Mutex::new(ConfigStore::open_in_memory().expect("store")));
        store
            .lock()
            .await
            .create_cluster_node(&enrolled("n0", "0a00"))
            .expect("row");
        runtime.refresh(&store).await.expect("initial refresh");
        let before = runtime.control.acceptor.current();

        let guard = runtime.control.refresh_guard().await;
        let dropped = tokio::time::timeout(
            Duration::from_millis(50),
            revoke_node(&runtime, &store, "n0", Utc::now()),
        );
        assert!(
            dropped.await.is_err(),
            "the revocation could not finish yet"
        );
        eventually("the row flip commits", || {
            store.try_lock().is_ok_and(|s| {
                s.get_cluster_node("n0")
                    .expect("read")
                    .is_some_and(|n| n.status == NodeStatus::Revoked)
            })
        })
        .await;
        assert_eq!(
            runtime.control.roster.lookup("fp-n0").expect("entry").state,
            NodeState::Active,
            "not enforced while the refresh is held"
        );
        drop(guard);

        eventually("the roster refuses the revoked node", || {
            runtime
                .control
                .roster
                .lookup("fp-n0")
                .is_some_and(|n| n.state == NodeState::Revoked)
        })
        .await;
        eventually("the acceptor is rebuilt over the new CRL", || {
            !Arc::ptr_eq(&before, &runtime.control.acceptor.current())
        })
        .await;
    }

    // -----------------------------------------------------------------
    // The panic hook: what a unit owes when it panics runs once, on the
    // unit's own task, whoever is still waiting for it.
    // -----------------------------------------------------------------

    /// A hook that counts its runs and records whether each ran inside
    /// a unit's task.
    fn counting_hook(
        runs: &Arc<AtomicU64>,
        inside_unit: &Arc<std::sync::atomic::AtomicBool>,
    ) -> PanicHook {
        let (runs, inside_unit) = (Arc::clone(runs), Arc::clone(inside_unit));
        Box::new(move || {
            Box::pin(async move {
                runs.fetch_add(1, Ordering::SeqCst);
                inside_unit.store(
                    INSIDE_DETACHED_UNIT.try_with(|_| ()).is_ok(),
                    Ordering::SeqCst,
                );
            })
        })
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_panicking_unit_runs_its_hook_exactly_once_on_its_own_task() {
        let runs = Arc::new(AtomicU64::new(0));
        let inside_unit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let outcome =
            detached_with_panic_hook("probe", counting_hook(&runs, &inside_unit), async {
                panic!("injected after the commit");
            })
            .await;

        assert!(
            matches!(outcome, Err(ClusterRuntimeError::EnforcementTask(_))),
            "the caller is told the unit failed"
        );
        assert_eq!(runs.load(Ordering::SeqCst), 1, "the hook ran once");
        assert!(
            inside_unit.load(Ordering::SeqCst),
            "the hook ran on the unit's task, not the caller's"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_panic_hook_runs_when_the_caller_is_gone_and_a_unit_that_finishes_runs_none() {
        let runs = Arc::new(AtomicU64::new(0));
        let inside_unit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (started, running) = tokio::sync::oneshot::channel::<()>();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let caller = tokio::spawn(detached_with_panic_hook(
            "probe",
            counting_hook(&runs, &inside_unit),
            async move {
                let _ = started.send(());
                let _ = released.await;
                panic!("injected after the caller left");
            },
        ));
        running.await.expect("the unit started");
        caller.abort();
        assert!(caller.await.is_err(), "the caller was cancelled");
        release.send(()).expect("the unit outlives its caller");
        eventually("the hook runs without its caller", || {
            runs.load(Ordering::SeqCst) == 1
        })
        .await;
        assert!(inside_unit.load(Ordering::SeqCst));

        let finished =
            detached_with_panic_hook("probe", counting_hook(&runs, &inside_unit), async { 7 })
                .await
                .expect("the unit");
        assert_eq!(finished, 7);
        assert_eq!(
            runs.load(Ordering::SeqCst),
            1,
            "a unit that finishes owes nothing"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_unit_nested_in_another_runs_and_the_drain_waits_for_units_in_flight() {
        let (started, running) = tokio::sync::oneshot::channel::<()>();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let unit = tokio::spawn(detached("outer", async move {
            // Nested: takes no slot of its own, so it can never wait on the
            // one its parent holds.
            let inner = detached("inner", async { 7 }).await;
            let _ = started.send(());
            let _ = released.await;
            inner
        }));
        running.await.expect("the unit started");

        assert!(
            !drain_detached(Duration::from_millis(50)).await,
            "a unit still in flight is not drained"
        );
        release.send(()).expect("the unit is waiting");
        assert!(drain_detached(Duration::from_secs(5)).await);
        let inner = unit
            .await
            .expect("the caller task")
            .expect("the outer unit");
        assert_eq!(inner.expect("the inner unit"), 7);
    }
}
