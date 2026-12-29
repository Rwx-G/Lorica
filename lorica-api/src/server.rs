use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Instant;

use dashmap::DashMap;

use axum::middleware;
use axum::routing::{delete, get, post, put};
use axum::Router;
use tokio::sync::{watch, Mutex};
use tracing::info;

use crate::db::db_blocking;
use crate::logs::LogBuffer;
use crate::middleware::auth::{require_auth, SessionStore};
use crate::middleware::rate_limit::{rate_limit_middleware, RateLimitConfig, RateLimiter};
use crate::system::SystemCache;
use crate::workers::WorkerMetrics;

// ===========================================================================
// Per-route body-size + rate-limit caps (audit L-24).
//
// All `bl(...)` body limits and `rl("bucket", N, S)` rate limits applied
// to the API routes below are sourced from the constants in this block,
// not inlined `512 * 1024` / `100, 60` magic. This keeps the policy
// readable in one place, makes tuning a single-edit, and prevents drift
// between rate-limit windows on similar endpoint groups (every group
// here uses the same 60s window today).
// ===========================================================================

/// Standard rate-limit window (seconds). Every per-route rl() call
/// uses this window today ; centralising lets a single edit change
/// the entire policy.
pub const RL_WINDOW_S: u64 = 60;

/// Default body cap for routes that handle small JSON payloads
/// (most CRUD endpoints).
pub const BODY_CAP_DEFAULT: usize = 128 * 1024;

/// Body cap for endpoints that carry PEM certificate material.
pub const BODY_CAP_PEM: usize = 512 * 1024;

/// Body cap for the WAF custom-rule create endpoint.
pub const BODY_CAP_WAF_RULE: usize = 8 * 1024;

/// Body cap for the cert-export reapply endpoint (carries an
/// optional ACL pattern, no payload).
pub const BODY_CAP_REAPPLY: usize = 4 * 1024;

/// Body cap for the TOML config import endpoint.
pub const BODY_CAP_CONFIG_IMPORT: usize = 2 * 1024 * 1024;

/// Body cap for the hot binary-upgrade endpoint (Story 8.4). The
/// multipart body carries a full `lorica` executable plus a detached
/// signature, so the limit is generous (128 MiB) relative to every
/// other endpoint. The Ed25519 verification gate downstream rejects
/// any payload that is not a correctly-signed binary, so the large cap
/// is not a free write primitive.
pub const BODY_CAP_UPGRADE: usize = 128 * 1024 * 1024;

/// Body cap for ACME provisioning (carries domains + DNS provider
/// id, modest JSON).
pub const BODY_CAP_ACME: usize = 16 * 1024;

/// Body cap for the global settings PUT (mid-size : carries the
/// full GlobalSettings struct including the WAF disabled rule list).
pub const BODY_CAP_SETTINGS: usize = 64 * 1024;

// Per-bucket rate limits (per RL_WINDOW_S window).

/// Cert create / update / delete : ACME quotas + audit-trail clarity.
pub const RL_CERT_CREATE: u32 = 20;
/// Cert export ACL CRUD.
pub const RL_CERT_EXPORT_ACLS: u32 = 100;
/// Cert export reapply (expensive : walks every cert).
pub const RL_CERT_EXPORT_REAPPLY: u32 = 5;
/// Routes CUD.
pub const RL_ROUTES_CUD: u32 = 100;
/// TOML config import (rare, expensive).
pub const RL_CONFIG_IMPORT: u32 = 3;
/// Settings update (mid-traffic : operators tune frequently while
/// configuring, but never under sustained load).
pub const RL_SETTINGS_UPDATE: u32 = 30;
/// Password change. Tight cap : an attacker with a stolen session
/// cookie should not be able to lock the operator out by spamming
/// password resets, AND argon2 hash cost is per-call expensive.
pub const RL_PASSWORD_CHANGE: u32 = 3;
/// ACME provision (rare, hits external CA). The AD CS connection test
/// shares the size in its own bucket (Epic 13 D15): each one spends a
/// pre-authentication attempt against the service account.
pub const RL_ACME_PROVISION: u32 = 3;

/// The bucket ACME provisioning and an ACME renewal spend.
pub(crate) const RL_BUCKET_ACME_PROVISION: &str = "acme_provision";

/// The bucket AD CS issuance and an AD CS renewal spend.
pub(crate) const RL_BUCKET_ADCS_ISSUE: &str = "adcs_issue";
/// Generic destructive CUD on small endpoints (bans, backends,
/// cache purge, dns providers, notifications, preferences,
/// probes, loadtest, sla, waf rule toggles).
pub const RL_DESTRUCTIVE_CUD: u32 = 60;
/// Pre-flight checks of a forward-auth address per window. Each one is a
/// request from this process to a host of the caller's choosing.
pub const RL_VALIDATE_FORWARD_AUTH: u32 = 10;
/// Manual IP blocklist refetches per window. Each one is an outbound
/// download in this process and, under `--workers`, in every worker.
pub const RL_BLOCKLIST_RELOAD: u32 = 6;
/// Forensics-trail wipe (logs clear, WAF events clear). Tight cap
/// so a stolen session cookie cannot flush the trail in one call.
pub const RL_LOGS_CLEAR: u32 = 1;
/// Users CRUD (Story 8.3). Moderate cap : account management is
/// low-frequency, and create/update run an argon2 hash per call.
pub const RL_USERS: u32 = 20;
/// Cluster registry mutations (token mint/revoke, activate, revoke,
/// leave) per window: operator-driven, a few per incident at most.
pub const RL_CLUSTER: u32 = 30;
/// Cluster reads (status, roster, replication, drift, fan-in queries)
/// per window: a separate, larger bucket. The dashboard polls the
/// roster every ten seconds and the status more often, and the
/// `cluster` e2e smoke polls between assertions, so sharing the
/// mutation bucket answered 429 to the fleet view within a minute.
/// Ten a second is far above any dashboard and still a ceiling on a
/// Viewer paging the fleet's rows against the ingest writer.
pub const RL_CLUSTER_READ: u32 = 600;

/// Type-erased metrics refresher closure (WPAR-7 pull-on-scrape).
///
/// Returning a `BoxFuture` keeps `lorica-api` decoupled from the
/// supervisor-side implementation (which lives in the `lorica`
/// binary and depends on `lorica-command`). The supervisor wires
/// this closure at startup with access to the per-worker RPC
/// endpoints, the AggregatedMetrics handle, and a dedup lock; the
/// /metrics handler awaits it with a bounded overall timeout.
pub type MetricsRefresher =
    Arc<dyn Fn() -> futures_util::future::BoxFuture<'static, ()> + Send + Sync>;

/// Channel the `POST /api/v1/system/upgrade` handler uses to signal the
/// supervisor that a verified binary has been staged and the
/// zero-downtime handoff (Story 8.4) should begin. The payload is the
/// staged binary plus the SHA-256 verified at stage time
/// ([`crate::upgrade::StagedBinary`]), so the supervisor can re-hash the
/// on-disk binary just before exec (audit M7).
///
/// `None` in single-process mode and tests, where there is no supervisor
/// to fork a replacement; the upload then stages only. Bounded capacity
/// (1): a concurrent second upgrade attempt while a handoff is in flight
/// is shed rather than queued.
pub type UpgradeTrigger = tokio::sync::mpsc::Sender<crate::upgrade::StagedBinary>;

/// Deployment mode of the API process, carrying the proxy-side handles
/// that are valid only for that mode.
///
/// Encoding the mode as an enum (rather than a dozen independent
/// `Option<Arc<...>>` fields on [`AppState`]) makes invalid handle
/// combinations unrepresentable: a single-process API holds direct
/// in-process proxy handles, a supervisor API holds handles aggregated
/// over RPC from workers, and the two sets can no longer coexist or go
/// half-populated (audit backlog #42b).
#[derive(Clone)]
pub enum Mode {
    /// Single-process: the API shares the proxy's in-process handles directly.
    SingleProcess {
        /// Cache hit counter shared with the proxy engine.
        cache_hits: Arc<AtomicU64>,
        /// Cache miss counter shared with the proxy engine.
        cache_misses: Arc<AtomicU64>,
        /// Ban list shared with the proxy engine: IP -> (ban timestamp,
        /// ban duration in seconds, ban reason).
        ban_list: Arc<crate::ban::BanMap>,
        /// EWMA scores per backend address (microseconds). Shared with
        /// the proxy engine.
        ewma_scores: Arc<DashMap<String, f64>>,
        /// Per-backend active connection counters. Shared with the proxy engine.
        backend_connections: Arc<crate::connections::BackendConnections>,
        /// Cache backend for purging cached entries.
        cache_backend: &'static lorica_cache::MemCache,
    },
    /// Supervisor/worker: proxy metrics arrive aggregated over RPC from workers.
    Supervisor {
        /// Per-worker heartbeat metrics.
        worker_metrics: Arc<WorkerMetrics>,
        /// Aggregated proxy metrics from worker processes.
        aggregated_metrics: Arc<crate::workers::AggregatedMetrics>,
        /// Pipelined metrics refresh closure (WPAR-7 pull-on-scrape).
        /// `Some` once the supervisor has wired the `MetricsPullCoordinator`;
        /// `None` until it registers the first worker RPC endpoint. Called
        /// from the `/metrics` handler before reading `aggregated_metrics`
        /// so Prometheus scrapes see sub-second fresh data. Internally
        /// dedups: concurrent scrapes within a short window collapse into a
        /// single supervisor fan-out.
        metrics_refresher: Option<MetricsRefresher>,
        /// Fan-out that asks every worker to flush or drop its telemetry
        /// before a clear ([`crate::workers::clear_worker_telemetry`]).
        worker_telemetry_clearer: Option<crate::workers::WorkerTelemetryClearer>,
        /// Channel to the supervisor's hot-upgrade orchestration (Story 8.4).
        /// The `POST /api/v1/system/upgrade` handler sends the staged binary
        /// here after a successful verify+stage to start the zero-downtime
        /// handoff.
        upgrade_trigger: UpgradeTrigger,
        /// The per-worker command tasks' feed of one-off instructions
        /// (an unban): the state that answers them
        /// lives in each worker, not in this process.
        worker_directives: tokio::sync::broadcast::Sender<crate::workers::WorkerDirective>,
    },
    /// Test harness: no proxy-side handles.
    Test,
}

/// Shared application state holding the config store, log buffer, and start time.
#[derive(Clone)]
pub struct AppState {
    /// SQLite-backed `ConfigStore` wrapped in a tokio `Mutex` so only
    /// one handler writes at a time.
    pub store: Arc<Mutex<lorica_config::ConfigStore>>,
    /// In-memory ring buffer + broadcast hub for access logs.
    pub log_buffer: Arc<LogBuffer>,
    /// Cached system-metrics snapshot populated by
    /// `GET /api/v1/system`.
    pub system_cache: Arc<Mutex<SystemCache>>,
    /// Live count of accepted downstream connections.
    pub active_connections: Arc<AtomicU64>,
    /// Proxy process start time for uptime computation.
    pub started_at: Instant,
    /// Lorica data directory (`--data-dir`, typically `/var/lib/lorica`).
    /// Used by `get_system` to report the disk usage of the filesystem
    /// that actually holds Lorica's SQLite DB, TLS archives, and MMDB
    /// files - which is what an operator cares about, distinct from
    /// the root filesystem.
    pub data_dir: PathBuf,
    /// HTTP proxy port (for load test URL construction).
    pub http_port: u16,
    /// HTTPS proxy port (for load test URL construction).
    pub https_port: u16,
    /// Every port this process's own listeners hold (management, proxy,
    /// cluster plane, automation), which a stream this node binds must
    /// not overlap (Story 12.1, D-5).
    pub reserved_ports: lorica_config::listen_ports::ReservedPorts,
    /// Sender that signals the proxy engine to reload its configuration.
    /// Incremented on each mutation. `None` in tests or when no proxy is running.
    pub config_reload_tx: Option<watch::Sender<u64>>,
    /// Deployment mode plus the proxy-side handles valid only for that
    /// mode. Encoding it as an enum makes invalid handle combinations
    /// (single-process direct handles AND supervisor aggregated handles
    /// at once) unrepresentable (audit backlog #42b).
    pub mode: Mode,
    /// WAF event ring buffer. `None` if WAF engine not initialized.
    pub waf_event_buffer: Option<Arc<parking_lot::Mutex<VecDeque<lorica_waf::WafEvent>>>>,
    /// WAF engine reference for rule management. `None` if not initialized.
    pub waf_engine: Option<Arc<lorica_waf::WafEngine>>,
    /// Number of loaded WAF rules.
    pub waf_rule_count: Option<usize>,
    /// ACME HTTP-01 challenge store.
    pub acme_challenge_store: Option<crate::acme::AcmeChallengeStore>,
    /// Pending manual DNS-01 challenges (two-step flow).
    pub pending_dns_challenges: crate::acme::PendingDnsChallenges,
    /// Passive SLA metrics collector.
    pub sla_collector: Option<Arc<lorica_bench::SlaCollector>>,
    /// Passive stream SLA collector (Story 12.9): the stream SLA API
    /// refreshes its cached target on a config write and drops its
    /// unflushed minutes when the stream's history is cleared. `None`
    /// where no collector runs in this process.
    pub stream_sla_collector: Option<Arc<lorica_bench::StreamSlaCollector>>,
    /// Load test engine.
    pub load_test_engine: Option<Arc<lorica_bench::LoadTestEngine>>,
    /// Notification event history ring buffer (shared with NotifyDispatcher).
    pub notification_history: Option<Arc<parking_lot::Mutex<VecDeque<lorica_notify::AlertEvent>>>>,
    /// Persistent access log store (SQLite). `None` in tests or worker mode.
    pub log_store: Option<Arc<crate::log_store::LogStore>>,
    /// Producer handle of the background log writer feeding
    /// `log_store`. `None` when no proxy-side writer runs in this
    /// process (tests; supervisor mode, whose API path inserts
    /// directly). The clear endpoints flush it before wiping so a
    /// forensics wipe cannot be trailed by stale in-flight rows.
    pub log_writer: Option<crate::log_writer::LogWriteHandle>,
    /// Tracker for background tasks that must be drained on graceful
    /// shutdown (ACME polling, session-store writes, WAF refresh,
    /// backend drain watchdog, etc.). The supervisor shutdown path
    /// calls `task_tracker.close(); task_tracker.wait().await` so
    /// in-flight work completes rather than being dropped mid-step.
    /// Cheap to clone (internal `Arc`).
    /// (`cluster` below carries the fleet role; see
    /// `crate::cluster::ClusterRuntime`.)
    pub task_tracker: tokio_util::task::TaskTracker,
    /// This process's fleet role and its live handles (Story 9.3):
    /// `Standalone` on every install without a cluster role.
    pub cluster: crate::cluster::ClusterRuntime,
    /// The GitLab ID-token verifier of the automation listener
    /// (Story 10.5): the JWKS cache and the replay set, one per
    /// process. Issuer entries are read from the store per request,
    /// so this holds no trust configuration of its own.
    pub oidc: Arc<crate::automation::OidcVerifier>,
    /// The MCP tool-invocation windows of the Streamable HTTP binding
    /// (Story 11.1 AC #9), one per token, for the process. The binding
    /// builds its protocol core per request, so the budget the MCP
    /// revision requires has to be held here, where a token's window
    /// outlives the request that opened it.
    pub mcp_invocations: Arc<crate::automation::InvocationLimiter>,
    /// What the two certificate-renewal paths, the background loop and
    /// the manual endpoint, know about each certificate between calls
    /// (Story 11.2): which ids have an ACME order open and which the CA
    /// has put on a rate-limit cooldown. One ledger for the process,
    /// because a token's renewals are budgeted per certificate against
    /// what the loop and the other callers are doing to that same id.
    pub renewals: Arc<crate::acme::RenewalLedger>,
    /// The automation plane's write budget, one window per credential
    /// and kind of write (Story 11.3). The plane mounts none of the
    /// management routes' rate-limit layers, so it holds its own, for
    /// the process, where a credential's window outlives a request.
    pub automation_writes: crate::middleware::rate_limit::RateLimiter,
    /// The process's alert channel, `None` in tests and one-shot
    /// commands. Every certificate alert the management side raises
    /// goes through it: the expiry reminders, the ACME and AD CS
    /// issuance and renewal failures, the AD CS breaker. One holder, so
    /// no duty reaches the channel through another's runtime.
    pub alerts: Option<lorica_notify::AlertSender>,
    /// The AD CS runtime (Story 13.2): the single-flight guard every AD
    /// CS operation and authority write takes, and the client the
    /// handlers call. One for the process, since the breaker protects
    /// one service account.
    pub adcs: crate::adcs::AdcsRuntime,
    /// This process's stream plane (Story 12.2): the bind-state
    /// registry its reconcile driver writes, read for each stream's
    /// `bind`, and the fd limit and worker count its budget is computed
    /// from, read by the budget check of stream writes and the budget
    /// view.
    pub stream_plane: crate::stream_budget::StreamPlaneState,
    /// The traffic history the Overview charts read, empty while its
    /// database cannot be opened.
    pub traffic_history: crate::traffic_history::TrafficHistoryHandle,
}

impl AppState {
    /// Single-process cache hit counter. `None` outside single-process mode.
    pub fn cache_hits(&self) -> Option<&Arc<AtomicU64>> {
        if let Mode::SingleProcess { cache_hits, .. } = &self.mode {
            Some(cache_hits)
        } else {
            None
        }
    }

    /// Single-process cache miss counter. `None` outside single-process mode.
    pub fn cache_misses(&self) -> Option<&Arc<AtomicU64>> {
        if let Mode::SingleProcess { cache_misses, .. } = &self.mode {
            Some(cache_misses)
        } else {
            None
        }
    }

    /// Single-process ban list shared with the proxy engine. `None`
    /// outside single-process mode.
    pub fn ban_list(&self) -> Option<&Arc<crate::ban::BanMap>> {
        if let Mode::SingleProcess { ban_list, .. } = &self.mode {
            Some(ban_list)
        } else {
            None
        }
    }

    /// Single-process per-backend EWMA scores. `None` outside
    /// single-process mode.
    pub fn ewma_scores(&self) -> Option<&Arc<DashMap<String, f64>>> {
        if let Mode::SingleProcess { ewma_scores, .. } = &self.mode {
            Some(ewma_scores)
        } else {
            None
        }
    }

    /// Single-process per-backend active connection counters. `None`
    /// outside single-process mode.
    pub fn backend_connections(&self) -> Option<&Arc<crate::connections::BackendConnections>> {
        if let Mode::SingleProcess {
            backend_connections,
            ..
        } = &self.mode
        {
            Some(backend_connections)
        } else {
            None
        }
    }

    /// Single-process cache backend for purging. `None` outside
    /// single-process mode.
    pub fn cache_backend(&self) -> Option<&'static lorica_cache::MemCache> {
        if let Mode::SingleProcess { cache_backend, .. } = &self.mode {
            Some(cache_backend)
        } else {
            None
        }
    }

    /// Supervisor per-worker heartbeat metrics. `None` outside
    /// supervisor mode.
    pub fn worker_metrics(&self) -> Option<&Arc<WorkerMetrics>> {
        if let Mode::Supervisor { worker_metrics, .. } = &self.mode {
            Some(worker_metrics)
        } else {
            None
        }
    }

    /// Supervisor aggregated proxy metrics from workers. `None` outside
    /// supervisor mode.
    pub fn aggregated_metrics(&self) -> Option<&Arc<crate::workers::AggregatedMetrics>> {
        if let Mode::Supervisor {
            aggregated_metrics, ..
        } = &self.mode
        {
            Some(aggregated_metrics)
        } else {
            None
        }
    }

    /// Supervisor pull-on-scrape metrics refresher. `None` outside
    /// supervisor mode, or before the first worker RPC endpoint registers.
    pub fn metrics_refresher(&self) -> Option<&MetricsRefresher> {
        if let Mode::Supervisor {
            metrics_refresher, ..
        } = &self.mode
        {
            metrics_refresher.as_ref()
        } else {
            None
        }
    }

    /// Supervisor feed of [`crate::workers::WorkerDirective`]s to every
    /// worker. `None` outside supervisor mode.
    pub fn worker_directives(
        &self,
    ) -> Option<&tokio::sync::broadcast::Sender<crate::workers::WorkerDirective>> {
        if let Mode::Supervisor {
            worker_directives, ..
        } = &self.mode
        {
            Some(worker_directives)
        } else {
            None
        }
    }

    /// The supervisor's fan-out of a telemetry clear to its workers.
    /// `None` outside supervisor mode.
    pub fn worker_telemetry_clearer(&self) -> Option<&crate::workers::WorkerTelemetryClearer> {
        if let Mode::Supervisor {
            worker_telemetry_clearer,
            ..
        } = &self.mode
        {
            worker_telemetry_clearer.as_ref()
        } else {
            None
        }
    }

    /// Supervisor hot-upgrade handoff channel. `None` outside supervisor
    /// mode (single-process and tests stage only).
    pub fn upgrade_trigger(&self) -> Option<&UpgradeTrigger> {
        if let Mode::Supervisor {
            upgrade_trigger, ..
        } = &self.mode
        {
            Some(upgrade_trigger)
        } else {
            None
        }
    }

    /// Signal the proxy engine to reload its configuration from the database.
    pub fn notify_config_changed(&self) {
        if let Some(tx) = &self.config_reload_tx {
            let next = *tx.borrow() + 1;
            let _ = tx.send(next);
        }
    }

    /// Rotate the bot-protection HMAC secret (v1.4.0 Epic 3,
    /// follow-up to story 3.5a). Called from every certificate
    /// install / renew success path - the design doc calls for
    /// "rotate the secret on every cert renewal so cookie
    /// lifetime is capped at the cert TTL".
    ///
    /// Generates fresh 32 bytes via `SysRng`, persists the hex
    /// form to `GlobalSettings.bot_hmac_secret_hex`, and leaves
    /// the actual in-memory swap to the next
    /// `apply_bot_secret_from_store` invocation (which fires on
    /// every subsequent `reload_proxy_config*`, triggered by the
    /// cert-save site's own `notify_config_changed` call). Two
    /// consecutive writes would double-rotate in a tight renewal
    /// loop, which is fine - the user just solves the challenge
    /// once more.
    ///
    /// Tolerates failures: a DB write error is `warn!`-logged
    /// and silently ignored so a bot-protection secret issue
    /// cannot block a certificate renewal (cert renewal is the
    /// higher-priority operation).
    pub async fn rotate_bot_hmac_on_cert_event(&self) {
        let new_bytes: [u8; 32] = {
            use rand::TryRng;
            let mut out = [0u8; 32];
            rand::rngs::SysRng
                .try_fill_bytes(&mut out)
                .expect("OS RNG must produce entropy for HMAC rotation");
            out
        };
        let mut hex_buf = String::with_capacity(64);
        for b in new_bytes.iter() {
            hex_buf.push_str(&format!("{b:02x}"));
        }
        // Failure logging happens inside the closure so the read and
        // write paths keep their distinct messages; the closure only
        // reports back whether the rotation landed.
        let rotated = db_blocking(&self.store, move |s| match s.get_global_settings() {
            Ok(mut cur) => {
                cur.bot_hmac_secret_hex = hex_buf;
                if let Err(e) = s.update_global_settings(&cur) {
                    tracing::warn!(
                        error = %e,
                        "failed to persist rotated bot HMAC secret; previous secret stays live"
                    );
                    return Ok(false);
                }
                Ok(true)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "failed to read global settings for bot HMAC rotation"
                );
                Ok::<bool, crate::error::ApiError>(false)
            }
        })
        .await;
        match rotated {
            Ok(true) => tracing::info!(
                "bot-protection HMAC secret rotated on cert event (outstanding verdict cookies invalidated)"
            ),
            Ok(false) => {}
            Err(e) => tracing::warn!(
                error = %e,
                "bot HMAC rotation store task failed; previous secret stays live"
            ),
        }
    }
}

/// This process's access-log store (`access-log.db`), as it stands now.
///
/// The store is installed at most once: at boot when
/// [`crate::log_store::LogStore::open`] succeeds, or later by the
/// startup retry loop once a failure (corrupt file, full disk, wrong
/// permissions) has been fixed. Until then [`Self::failure`] carries
/// the cause, which the status endpoint, the dashboard banner and the
/// log-store alerts all report. A clone shares the same slot, so a
/// consumer handed one at boot sees a store installed afterwards on
/// its next [`Self::store`] call, without a restart.
///
/// The writer handle rides along because the proxy persists access
/// logs and WAF events through it, never through the store directly;
/// it is `None` in a process that runs no proxy (the supervisor).
#[derive(Clone, Default)]
pub struct LogStoreSlot {
    inner: Arc<LogStoreSlotInner>,
}

#[derive(Default)]
struct LogStoreSlotInner {
    store: std::sync::OnceLock<Arc<crate::log_store::LogStore>>,
    writer: std::sync::OnceLock<crate::log_writer::LogWriteHandle>,
    failure: parking_lot::Mutex<Option<String>>,
}

impl LogStoreSlot {
    /// A slot holding a store that opened at boot.
    pub fn opened(
        store: Arc<crate::log_store::LogStore>,
        writer: Option<crate::log_writer::LogWriteHandle>,
    ) -> Self {
        let slot = Self::default();
        slot.install(store, writer);
        slot
    }

    /// A slot whose store failed to open, with the cause.
    pub fn failed(cause: String) -> Self {
        let slot = Self::default();
        *slot.inner.failure.lock() = Some(cause);
        slot
    }

    /// The store, once one is installed.
    pub fn store(&self) -> Option<Arc<crate::log_store::LogStore>> {
        self.inner.store.get().cloned()
    }

    /// The proxy's writer handle, once a store is installed in a process
    /// that runs the proxy.
    pub fn writer(&self) -> Option<&crate::log_writer::LogWriteHandle> {
        self.inner.writer.get()
    }

    /// Why the store is not open, while it is not.
    pub fn failure(&self) -> Option<String> {
        self.inner.failure.lock().clone()
    }

    /// Replace the recorded cause after another failed attempt. A no-op
    /// once a store is installed, so a late retry cannot mark a working
    /// store as down.
    pub fn record_failure(&self, cause: String) {
        let mut failure = self.inner.failure.lock();
        if self.inner.store.get().is_none() {
            *failure = Some(cause);
        }
    }

    /// Install `store` (and the proxy's `writer`, if any) and clear the
    /// failure. Returns `false`, leaving the slot untouched, when a store
    /// is already installed.
    ///
    /// The writer goes in first: the proxy checks for a writer and the
    /// API for a store, and a request path that sees the store must not
    /// then miss the writer that feeds it.
    pub fn install(
        &self,
        store: Arc<crate::log_store::LogStore>,
        writer: Option<crate::log_writer::LogWriteHandle>,
    ) -> bool {
        let mut failure = self.inner.failure.lock();
        if self.inner.store.get().is_some() {
            return false;
        }
        if let Some(writer) = writer {
            let _ = self.inner.writer.set(writer);
        }
        let _ = self.inner.store.set(store);
        *failure = None;
        true
    }

    /// Make this slot the one [`process_log_store`] returns. Called once
    /// per process by the startup code; a second call is ignored, since
    /// a process has one data directory and so one store.
    pub fn register_for_process(&self) {
        let _ = PROCESS_LOG_STORE.set(self.clone());
    }
}

static PROCESS_LOG_STORE: std::sync::OnceLock<LogStoreSlot> = std::sync::OnceLock::new();

/// The slot the startup code registered for this process, `None` in
/// tests and one-shot CLI commands, which register nothing.
pub fn process_log_store() -> Option<&'static LogStoreSlot> {
    PROCESS_LOG_STORE.get()
}

/// The store installed in this process's slot after boot, if any.
///
/// For holders of a boot-time `Option<Arc<LogStore>>` that cannot be
/// handed a [`LogStoreSlot`]: the `AppState` field, read by handlers in
/// modules that predate the slot, and the automation plane's audit
/// layer, which captured its `AppState` when the router was built.
pub fn recovered_log_store() -> Option<Arc<crate::log_store::LogStore>> {
    process_log_store().and_then(LogStoreSlot::store)
}

/// Give a request's `AppState` the store the retry loop installed
/// after the router was built.
///
/// The router clones one `AppState` into every request, and that
/// template was taken while the store was still down, so without this
/// layer the logs, WAF events and audit pages would read nothing until
/// a restart even though persistence had resumed. Only a `None` field
/// is filled; a process whose store opened at boot pays one branch.
async fn adopt_recovered_log_store(
    mut req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    if let (Some(state), Some(slot)) = (
        req.extensions_mut().get_mut::<AppState>(),
        process_log_store(),
    ) {
        adopt_log_store(state, slot);
    }
    next.run(req).await
}

/// Give a request's `AppState` the fleet role this process holds now.
///
/// The router clones one `AppState` into every request, taken at boot,
/// so a follower that left the fleet would otherwise keep answering as
/// one until a restart: `/cluster/status` would still say `follower`
/// and the read-only gate would keep refusing writes on a node nothing
/// replicates to any more. Every handler and gate below reads the role
/// from the patched clone, so they all switch together.
async fn adopt_current_cluster_role(
    mut req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    if let Some(state) = req.extensions_mut().get_mut::<AppState>() {
        adopt_cluster_role(state);
    }
    next.run(req).await
}

/// Replace `state`'s fleet role with the one it holds now; see
/// [`lorica_fleet::ClusterRuntime::current`].
pub(crate) fn adopt_cluster_role(state: &mut AppState) {
    state.cluster = state.cluster.current();
}

/// Fill the empty log-store handles of `state` from `slot`.
///
/// The management router runs it from [`adopt_recovered_log_store`],
/// the automation router from its own layer
/// ([`crate::automation::build_automation_router`]).
pub(crate) fn adopt_log_store(state: &mut AppState, slot: &LogStoreSlot) {
    if state.log_store.is_some() {
        return;
    }
    state.log_store = slot.store();
    if state.log_writer.is_none() {
        state.log_writer = slot.writer().cloned();
    }
}

/// Build the axum router with all API routes.
pub fn build_router(
    state: AppState,
    session_store: SessionStore,
    rate_limiter: RateLimiter,
) -> Router {
    // Helper: build a rate-limit middleware layer for a specific
    // bucket. Attached per-route on state-mutating management
    // endpoints (v1.5.0 audit A.3). Defense-in-depth for when the
    // dashboard is exposed behind a reverse proxy : a compromised
    // session cookie cannot flood ACME quotas, overwrite the whole
    // config, or password-spray.
    let rl = |bucket: &'static str, limit: u32, window_seconds: u64| {
        middleware::from_fn_with_state(
            RateLimitConfig {
                bucket,
                limit,
                window_seconds,
            },
            rate_limit_middleware,
        )
    };

    // Helper : build a per-route body-size limit layer (v1.5.0
    // audit A.4). Global default is 1 MiB ; this helper raises it
    // for specific endpoints that legitimately carry larger
    // payloads (cert PEM upload, TOML import, route configs with
    // many path rules).
    let bl = axum::extract::DefaultBodyLimit::max;

    // Public routes (no auth required)
    let auth_routes = Router::new()
        .route("/api/v1/auth/login", post(crate::auth::login))
        .route("/api/v1/auth/logout", post(crate::auth::logout));

    // `/metrics` carries an auth gate (Story 8.8 AC #4/#5, on by
    // default since v1.7.0): pass-through when `metrics_require_auth`
    // is off, else a session cookie OR the bearer scrape token is
    // required. The
    // ACME challenge stays fully public (the CA reaches it un
    // authenticated), so the two endpoints are split into separate
    // sub-routers and only `/metrics` gets the layer.
    let metrics_routes = Router::new()
        .route("/metrics", get(crate::metrics::get_metrics))
        .layer(middleware::from_fn(
            crate::middleware::metrics_auth::metrics_auth,
        ));
    let acme_challenge_routes = Router::new().route(
        "/.well-known/acme-challenge/{token}",
        get(crate::acme::serve_challenge),
    );

    // Protected routes (auth required)
    let protected_routes = Router::new()
        // The same document as `/metrics`, behind the session like
        // every other read here (backlog #80): the dashboard reaches
        // the metrics through this path, whatever `metrics_require_auth`
        // says, and a scraper through `/metrics` with the bearer token.
        // One handler, two doors.
        .route("/api/v1/metrics", get(crate::metrics::get_metrics))
        .route(
            "/api/v1/auth/password",
            put(crate::auth::change_password).layer(rl(
                "password_change",
                RL_PASSWORD_CHANGE,
                RL_WINDOW_S,
            )),
        )
        .route("/api/v1/auth/me", get(crate::auth::me))
        // Admin audit log (Story 8.9). Role floors live in the
        // authorize middleware: /audit is Operator+, /audit/verify
        // is SuperAdmin-only.
        .route("/api/v1/audit", get(crate::audit::list_audit))
        .route("/api/v1/audit/verify", get(crate::audit::verify_audit))
        // Users CRUD (Story 8.3 AC #5). SuperAdmin-only for every
        // method, enforced by the authorize middleware.
        .route(
            "/api/v1/users",
            get(crate::users::list_users)
                .post(crate::users::create_user)
                .layer(rl("users", RL_USERS, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/users/{id}",
            get(crate::users::get_user)
                .put(crate::users::update_user)
                .delete(crate::users::delete_user)
                .layer(rl("users", RL_USERS, RL_WINDOW_S)),
        )
        // Cluster registry (Story 9.3). Role floors live in the
        // authorize middleware: tokens and every mutation are
        // SuperAdmin, reads are Viewer+.
        // The reads carry a limiter too (Epic 9 close, security
        // audit): the two fan-in queries take the telemetry store's
        // one connection away from ingest for the duration, and every
        // one of these is at the Viewer floor. Their own bucket, not
        // the mutations': see `RL_CLUSTER_READ`.
        .route(
            "/api/v1/cluster/status",
            get(crate::cluster::get_status).layer(rl("cluster_read", RL_CLUSTER_READ, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/cluster/tokens",
            get(crate::cluster::list_tokens)
                .post(crate::cluster::mint_token)
                .layer(rl("cluster", RL_CLUSTER, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/cluster/tokens/{public_id}",
            delete(crate::cluster::revoke_token).layer(rl("cluster", RL_CLUSTER, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/cluster/nodes",
            get(crate::cluster::list_nodes).layer(rl("cluster_read", RL_CLUSTER_READ, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/cluster/nodes/{id}",
            get(crate::cluster::get_node).layer(rl("cluster_read", RL_CLUSTER_READ, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/cluster/nodes/{id}",
            delete(crate::cluster::revoke_node).layer(rl("cluster", RL_CLUSTER, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/cluster/nodes/{id}/activate",
            post(crate::cluster::activate_node).layer(rl("cluster", RL_CLUSTER, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/cluster/leave",
            post(crate::cluster::leave).layer(rl("cluster", RL_CLUSTER, RL_WINDOW_S)),
        )
        // Configuration replication (Story 9.4): the last round's
        // report, the drift view, and the follower's break-glass window.
        .route(
            "/api/v1/cluster/replication",
            get(crate::cluster::get_replication).layer(rl(
                "cluster_read",
                RL_CLUSTER_READ,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/cluster/drift",
            get(crate::cluster::get_drift).layer(rl("cluster_read", RL_CLUSTER_READ, RL_WINDOW_S)),
        )
        // Telemetry fan-in (Story 9.6 AC #9). Cursor-paginated with no
        // total: a COUNT(*) per page on an aggregated table is a full
        // scan under the store lock, which would stall ingest.
        // The reads of this path and the two below sit in the read
        // bucket like every other cluster read: the Security bans tab
        // polls the fan-in every ten seconds, which would spend the
        // mutation bucket's 30 a minute on its own.
        .route(
            "/api/v1/cluster/bans",
            get(crate::cluster::fleet_bans).layer(rl("cluster_read", RL_CLUSTER_READ, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/cluster/bans",
            post(crate::cluster::fleet_ban).layer(rl("cluster", RL_CLUSTER, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/cluster/logs",
            get(crate::cluster::fleet_logs).layer(rl("cluster_read", RL_CLUSTER_READ, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/cluster/waf-events",
            get(crate::cluster::fleet_waf_events).layer(rl(
                "cluster_read",
                RL_CLUSTER_READ,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/cluster/break-glass",
            get(crate::cluster::get_break_glass).layer(rl(
                "cluster_read",
                RL_CLUSTER_READ,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/cluster/break-glass",
            post(crate::cluster::open_break_glass)
                .delete(crate::cluster::close_break_glass)
                .layer(rl("cluster", RL_CLUSTER, RL_WINDOW_S)),
        )
        .route("/api/v1/routes", get(crate::routes::list_routes))
        .route(
            "/api/v1/routes",
            post(crate::routes::create_route)
                .layer(bl(BODY_CAP_DEFAULT))
                .layer(rl("routes_cud", RL_ROUTES_CUD, RL_WINDOW_S)),
        )
        .route("/api/v1/routes/{id}", get(crate::routes::get_route))
        .route(
            "/api/v1/routes/{id}",
            put(crate::routes::update_route)
                .layer(bl(BODY_CAP_DEFAULT))
                .layer(rl("routes_cud", RL_ROUTES_CUD, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/routes/{id}",
            delete(crate::routes::delete_route).layer(rl("routes_cud", RL_ROUTES_CUD, RL_WINDOW_S)),
        )
        // Streams (Story 12.1, D-10): the route's floors, body cap and
        // write budget, in a bucket of their own.
        .route("/api/v1/streams", get(crate::streams::list_streams))
        // The fd budget view (Story 12.2 D-e), Operator and above. A
        // static segment, so it wins over `{id}` below.
        .route(
            "/api/v1/streams/budget",
            get(crate::stream_budget::get_stream_budget),
        )
        .route(
            "/api/v1/streams/status",
            get(crate::streams::get_stream_status),
        )
        .route(
            "/api/v1/streams",
            post(crate::streams::create_stream)
                .layer(bl(BODY_CAP_DEFAULT))
                .layer(rl("streams_cud", RL_ROUTES_CUD, RL_WINDOW_S)),
        )
        .route("/api/v1/streams/{id}", get(crate::streams::get_stream))
        .route(
            "/api/v1/streams/{id}",
            put(crate::streams::update_stream)
                .layer(bl(BODY_CAP_DEFAULT))
                .layer(rl("streams_cud", RL_ROUTES_CUD, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/streams/{id}",
            delete(crate::streams::delete_stream).layer(rl(
                "streams_cud",
                RL_ROUTES_CUD,
                RL_WINDOW_S,
            )),
        )
        // Traffic-capture rules (Story 10.1). Role floors live in the
        // authorize middleware: the listing and `disable` are
        // Operator+, everything that arms or edits a recorder is
        // SuperAdmin.
        .route(
            "/api/v1/capture/rules",
            get(crate::capture::list_capture_rules)
                .post(crate::capture::create_capture_rule)
                .layer(bl(BODY_CAP_DEFAULT))
                .layer(rl("capture_cud", RL_ROUTES_CUD, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/capture/rules/{id}",
            get(crate::capture::get_capture_rule)
                .put(crate::capture::update_capture_rule)
                .delete(crate::capture::delete_capture_rule)
                .layer(bl(BODY_CAP_DEFAULT))
                .layer(rl("capture_cud", RL_ROUTES_CUD, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/capture/rules/{id}/disable",
            post(crate::capture::disable_capture_rule).layer(rl(
                "capture_cud",
                RL_ROUTES_CUD,
                RL_WINDOW_S,
            )),
        )
        // The recent-captures ring (Story 10.2 AC #5), Operator+. Its
        // own read bucket: the dashboard polls the listing while the
        // page is open, and sharing the mutation bucket would answer
        // 429 to a Disable pressed during an incident.
        .route(
            "/api/v1/capture/recent",
            get(crate::capture::list_recent_captures).layer(rl(
                "capture_read",
                RL_CLUSTER_READ,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/capture/recent/{request_id}",
            get(crate::capture::download_recent_capture).layer(rl(
                "capture_read",
                RL_CLUSTER_READ,
                RL_WINDOW_S,
            )),
        )
        // Automation-token administration (Story 10.3 AC #6). These
        // are MANAGEMENT-plane routes on purpose: they mint the
        // credential the automation listener accepts, and a token able
        // to mint tokens would outlive its own revocation.
        // `build_automation_router` has no route for these paths.
        .route(
            "/api/v1/automation/tokens",
            get(crate::automation_tokens::list_automation_tokens)
                .post(crate::automation_tokens::create_automation_token)
                .layer(bl(BODY_CAP_DEFAULT))
                .layer(rl("automation_tokens", RL_CLUSTER, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/automation/tokens/{public_id}",
            delete(crate::automation_tokens::revoke_automation_token).layer(rl(
                "automation_tokens",
                RL_CLUSTER,
                RL_WINDOW_S,
            )),
        )
        // OIDC issuer entries (Story 10.5 AC #1): the trust
        // configuration behind a GitLab ID token, on the management
        // plane for the same reason token administration is. An
        // entry decides who needs no secret at all to act on this
        // node, which is a larger power than minting one token.
        .route(
            "/api/v1/automation/oidc-issuers",
            get(crate::oidc_issuers::list_oidc_issuers)
                .post(crate::oidc_issuers::create_oidc_issuer)
                .layer(bl(BODY_CAP_DEFAULT))
                .layer(rl("automation_tokens", RL_CLUSTER, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/automation/oidc-issuers/{id}",
            delete(crate::oidc_issuers::delete_oidc_issuer).layer(rl(
                "automation_tokens",
                RL_CLUSTER,
                RL_WINDOW_S,
            )),
        )
        // Route protection records (backlog #93): what a route an
        // automation token deleted served, which the automation plane
        // holds its later writes to. Management-plane only, like the
        // tokens: the automation listener has no route for these paths,
        // so no token can list or clear what bounds it.
        .route(
            "/api/v1/automation/route-protection-records",
            get(crate::route_protection_records::list_route_protection_records),
        )
        .route(
            "/api/v1/automation/route-protection-records/{id}",
            delete(crate::route_protection_records::clear_route_protection_record).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/validate/mtls-pem",
            post(crate::routes::validate_mtls_pem),
        )
        .route(
            "/api/v1/validate/forward-auth",
            post(crate::routes::validate_forward_auth).layer(rl(
                "validate_forward_auth",
                RL_VALIDATE_FORWARD_AUTH,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/cache/routes/{id}",
            delete(crate::cache::purge_route_cache).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route("/api/v1/cache/stats", get(crate::cache::get_cache_stats))
        .route("/api/v1/bans", get(crate::cache::list_bans))
        .route(
            "/api/v1/bans/{ip}",
            delete(crate::cache::delete_ban).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route("/api/v1/backends", get(crate::backends::list_backends))
        .route(
            "/api/v1/backends",
            post(crate::backends::create_backend).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route("/api/v1/backends/{id}", get(crate::backends::get_backend))
        .route(
            "/api/v1/backends/{id}",
            put(crate::backends::update_backend).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/backends/{id}",
            delete(crate::backends::delete_backend).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/certificates",
            get(crate::certificates::list_certificates),
        )
        .route(
            "/api/v1/certificates",
            post(crate::certificates::create_certificate)
                .layer(bl(BODY_CAP_PEM))
                .layer(rl("cert_create", RL_CERT_CREATE, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/certificates/self-signed",
            post(crate::certificates::generate_self_signed).layer(rl(
                "cert_create",
                RL_CERT_CREATE,
                RL_WINDOW_S,
            )),
        )
        // Issuance from the AD CS authority (Story 13.3). Operator, the
        // certificate default; the bucket is its own so an issuance
        // burst does not starve uploads, and its size is ACME's because
        // each call is an issuance logged at the authority.
        .route(
            "/api/v1/certificates/adcs",
            post(crate::adcs::issue_certificate)
                .layer(bl(BODY_CAP_DEFAULT))
                .layer(rl(RL_BUCKET_ADCS_ISSUE, RL_ACME_PROVISION, RL_WINDOW_S)),
        )
        // Adoption and reversion (Story 13.5). Operator, the
        // certificate default; neither contacts the authority, so the
        // bucket is sized for a bulk adoption the dashboard sends one
        // certificate at a time, not for issuance.
        .route(
            "/api/v1/certificates/{id}/adcs/adopt",
            post(crate::adcs::adopt_certificate)
                .layer(bl(BODY_CAP_DEFAULT))
                .layer(rl("adcs_adopt", RL_DESTRUCTIVE_CUD, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/certificates/{id}/adcs/revert",
            post(crate::adcs::revert_certificate).layer(rl(
                "adcs_adopt",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/certificates/{id}",
            get(crate::certificates::get_certificate),
        )
        .route(
            "/api/v1/certificates/{id}",
            put(crate::certificates::update_certificate)
                .layer(bl(BODY_CAP_PEM))
                .layer(rl("cert_create", RL_CERT_CREATE, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/certificates/{id}",
            delete(crate::certificates::delete_certificate).layer(rl(
                "cert_create",
                RL_CERT_CREATE,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/certificates/{id}/download",
            get(crate::certificates::download_certificate),
        )
        .route(
            "/api/v1/cert-export/acls",
            get(crate::routes::cert_export::list_acls),
        )
        .route(
            "/api/v1/cert-export/acls",
            post(crate::routes::cert_export::create_acl).layer(rl(
                "cert_export_acls",
                RL_CERT_EXPORT_ACLS,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/cert-export/acls/{id}",
            delete(crate::routes::cert_export::delete_acl).layer(rl(
                "cert_export_acls",
                RL_CERT_EXPORT_ACLS,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/cert-export/reapply",
            post(crate::routes::cert_export::reapply)
                .layer(bl(BODY_CAP_REAPPLY))
                .layer(rl(
                    "cert_export_reapply",
                    RL_CERT_EXPORT_REAPPLY,
                    RL_WINDOW_S,
                )),
        )
        .route(
            "/api/v1/cert-export/orphans",
            get(crate::routes::cert_export::list_orphans),
        )
        .route(
            "/api/v1/cert-export/orphans/{name}",
            delete(crate::routes::cert_export::delete_orphan).layer(rl(
                "cert_export_acls",
                100,
                60,
            )),
        )
        .route("/api/v1/status", get(crate::status::get_status))
        .route("/api/v1/logs", get(crate::logs::get_logs))
        // Tight cap : DELETE /api/v1/logs wipes the entire forensics
        // trail. A stolen session cookie should not be able to flush
        // the trail faster than an operator can revoke. Audit L-6.
        .route(
            "/api/v1/logs",
            delete(crate::logs::clear_logs).layer(rl("logs_clear", RL_LOGS_CLEAR, RL_WINDOW_S)),
        )
        .route("/api/v1/logs/export", get(crate::logs::export_logs))
        .route("/api/v1/logs/ws", get(crate::logs::logs_ws))
        // Story 12.9 D-b: the stream access log, at the roles of its
        // `/api/v1/logs` counterparts (the authorize middleware's GET
        // default and Operator default). Its wipe has the same cap in a
        // bucket of its own, for the reason the WAF events wipe gives.
        .route(
            "/api/v1/stream-logs",
            get(crate::stream_logs::get_stream_logs),
        )
        .route(
            "/api/v1/stream-logs",
            delete(crate::stream_logs::clear_stream_logs).layer(rl(
                "stream_logs_clear",
                RL_LOGS_CLEAR,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/stream-logs/export",
            get(crate::stream_logs::export_stream_logs),
        )
        .route("/api/v1/system", get(crate::system::get_system))
        // Story 8.4 hot binary upgrade: upload + Ed25519-verify + stage
        // a new `lorica` executable. Generous body cap (carries a full
        // binary) and the `destructive_cud` bucket since a successful
        // call stages a replacement executable. Story 8.3 RBAC will
        // retag this SuperAdmin-only.
        .route(
            "/api/v1/system/upgrade",
            post(crate::upgrade::upgrade_binary)
                .layer(bl(BODY_CAP_UPGRADE))
                .layer(rl("destructive_cud", RL_DESTRUCTIVE_CUD, RL_WINDOW_S)),
        )
        // Story 12.11 D-f: what an upgrade started now would do here.
        .route(
            "/api/v1/system/upgrade/preview",
            get(crate::upgrade::get_upgrade_preview),
        )
        // Story 12.16: what the last upgrade did, transfer included.
        .route(
            "/api/v1/system/upgrade/report",
            get(crate::upgrade::get_upgrade_report),
        )
        .route("/api/v1/workers", get(crate::workers::get_workers))
        .route("/api/v1/config/export", post(crate::config::export_config))
        .route(
            "/api/v1/config/import",
            post(crate::config::import_config)
                .layer(bl(BODY_CAP_CONFIG_IMPORT))
                .layer(rl("config_import", RL_CONFIG_IMPORT, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/config/import/preview",
            post(crate::config::import_preview)
                .layer(bl(BODY_CAP_CONFIG_IMPORT))
                .layer(rl("config_import", RL_CONFIG_IMPORT, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/ai-crawlers/custom",
            get(crate::ai_crawlers::list_custom_crawlers),
        )
        .route(
            "/api/v1/ai-crawlers/custom",
            post(crate::ai_crawlers::create_custom_crawler).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/ai-crawlers/custom/{id}",
            put(crate::ai_crawlers::update_custom_crawler).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/ai-crawlers/custom/{id}",
            delete(crate::ai_crawlers::delete_custom_crawler).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/ai-crawlers/builtin",
            get(crate::ai_crawlers::list_builtin_crawlers),
        )
        .route(
            "/api/v1/ai-crawlers/test",
            get(crate::ai_crawlers::test_crawler),
        )
        .route(
            "/api/v1/ai-crawlers/robots-preview",
            get(crate::ai_crawlers::robots_preview),
        )
        .route(
            "/api/v1/ai-crawlers/stats",
            get(crate::ai_crawlers::ai_crawler_stats),
        )
        .route("/api/v1/settings", get(crate::settings::get_settings))
        .route(
            "/api/v1/settings",
            put(crate::settings::update_settings)
                .layer(bl(BODY_CAP_SETTINGS))
                .layer(rl("settings", RL_SETTINGS_UPDATE, RL_WINDOW_S)),
        )
        // Story 8.10 AC #7. Read-only field bounds; Viewer+ like the
        // GET /settings read (the GET/HEAD default in the authorize
        // middleware precedes the settings-write SuperAdmin overlay).
        .route(
            "/api/v1/settings/schema",
            get(crate::settings::get_settings_schema),
        )
        // Rate-limited since Story 9.8 QA flagged the asymmetry with
        // the sink test endpoints below: all three probes open an
        // outbound connection to an operator-configured target.
        .route(
            "/api/v1/settings/otel/test",
            post(crate::settings::test_otel_connection).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        // Story 9.8 AC #6. The syslog test emits a real message
        // towards an operator-configured network target.
        .route(
            "/api/v1/settings/syslog/test",
            post(crate::settings::test_syslog_connection).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/settings/otlp-logs/test",
            post(crate::settings::test_otlp_logs_connection).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/dns-providers",
            get(crate::dns_providers::list_dns_providers),
        )
        .route(
            "/api/v1/dns-providers",
            post(crate::dns_providers::create_dns_provider).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/dns-providers/{id}",
            put(crate::dns_providers::update_dns_provider).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/dns-providers/{id}",
            delete(crate::dns_providers::delete_dns_provider).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/dns-providers/{id}/test",
            post(crate::dns_providers::test_dns_provider).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        // The AD CS authority (Story 13.2). Role floors live in the
        // authorize middleware: writes are SuperAdmin, the connection
        // test is Operator, the read is Viewer.
        .route(
            "/api/v1/adcs/authority",
            get(crate::adcs::get_adcs_authority),
        )
        .route(
            "/api/v1/adcs/authority",
            put(crate::adcs::put_adcs_authority)
                .delete(crate::adcs::delete_adcs_authority)
                .layer(bl(BODY_CAP_PEM))
                .layer(rl("destructive_cud", RL_DESTRUCTIVE_CUD, RL_WINDOW_S)),
        )
        // Adoption candidates (Story 13.5): a read, Viewer.
        .route(
            "/api/v1/adcs/adoption-candidates",
            get(crate::adcs::list_adoption_candidates),
        )
        .route(
            "/api/v1/adcs/authority/test",
            post(crate::adcs::test_adcs_authority).layer(rl(
                "adcs_test",
                RL_ACME_PROVISION,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/notifications",
            get(crate::settings::list_notifications),
        )
        .route(
            "/api/v1/notifications",
            post(crate::settings::create_notification).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/notifications/{id}",
            put(crate::settings::update_notification).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/notifications/{id}",
            delete(crate::settings::delete_notification).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/notifications/{id}/test",
            post(crate::settings::test_notification).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/notifications/history",
            get(crate::settings::notification_history),
        )
        .route(
            "/api/v1/notifications/history/acknowledge",
            post(crate::notification_acknowledgement::acknowledge_notification_history).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/notifications/deliveries",
            get(crate::notification_deliveries::list_notification_deliveries),
        )
        .route(
            "/api/v1/preferences",
            get(crate::settings::list_preferences),
        )
        .route(
            "/api/v1/preferences/{id}",
            put(crate::settings::update_preference).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/preferences/{id}",
            delete(crate::settings::delete_preference).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route("/api/v1/waf/events", get(crate::waf::get_waf_events))
        // Own bucket, same 1/min cap: sharing "logs_clear" with
        // DELETE /api/v1/logs meant an operator clearing both
        // forensics surfaces within a minute got a silent 429 on the
        // second wipe. Separate buckets keep each wipe individually
        // capped (a stolen cookie still cannot flush either trail
        // faster than once a minute).
        .route(
            "/api/v1/waf/events",
            delete(crate::waf::clear_waf_events).layer(rl(
                "waf_events_clear",
                RL_LOGS_CLEAR,
                RL_WINDOW_S,
            )),
        )
        .route("/api/v1/waf/stats", get(crate::waf::get_waf_stats))
        .route(
            "/api/v1/traffic/history",
            get(crate::traffic_history::get_traffic_history),
        )
        .route(
            "/api/v1/security/summary",
            get(crate::security_summary::get_security_summary),
        )
        .route(
            "/api/v1/waf/blocklist",
            get(crate::waf::get_blocklist_status),
        )
        .route(
            "/api/v1/waf/blocklist",
            put(crate::waf::toggle_blocklist).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/waf/blocklist/reload",
            post(crate::waf::reload_blocklist).layer(rl(
                "waf_blocklist_reload",
                RL_BLOCKLIST_RELOAD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/acme/provision",
            post(crate::acme::provision_certificate)
                .layer(bl(BODY_CAP_ACME))
                .layer(rl(RL_BUCKET_ACME_PROVISION, RL_ACME_PROVISION, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/acme/provision-dns",
            post(crate::acme::provision_certificate_dns)
                .layer(bl(BODY_CAP_ACME))
                .layer(rl(RL_BUCKET_ACME_PROVISION, RL_ACME_PROVISION, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/acme/provision-dns-manual",
            post(crate::acme::provision_dns_manual)
                .layer(bl(BODY_CAP_ACME))
                .layer(rl(RL_BUCKET_ACME_PROVISION, RL_ACME_PROVISION, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/acme/provision-dns-manual/pending",
            get(crate::acme::list_pending_dns_manual),
        )
        .route(
            "/api/v1/acme/provision-dns-manual/check",
            post(crate::acme::check_dns_manual)
                .layer(bl(BODY_CAP_ACME))
                .layer(rl(RL_BUCKET_ACME_PROVISION, RL_ACME_PROVISION, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/acme/provision-dns-manual/confirm",
            post(crate::acme::provision_dns_manual_confirm)
                .layer(bl(BODY_CAP_ACME))
                .layer(rl(RL_BUCKET_ACME_PROVISION, RL_ACME_PROVISION, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/certificates/{id}/renew",
            // Rate limited inside the handler, by the certificate's
            // source (`crate::acme::renew_certificate`).
            post(crate::acme::renew_certificate).layer(bl(BODY_CAP_ACME)),
        )
        .route("/api/v1/waf/rules", get(crate::waf::get_waf_rules))
        .route(
            "/api/v1/waf/rules/custom",
            get(crate::waf::list_custom_rules),
        )
        .route(
            "/api/v1/waf/rules/custom",
            post(crate::waf::create_custom_rule)
                .layer(bl(BODY_CAP_WAF_RULE))
                .layer(rl("destructive_cud", RL_DESTRUCTIVE_CUD, RL_WINDOW_S)),
        )
        .route(
            "/api/v1/waf/rules/custom/{id}",
            delete(crate::waf::delete_custom_rule).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/waf/rules/{id}",
            put(crate::waf::toggle_waf_rule).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route("/api/v1/sla/overview", get(crate::sla::get_sla_overview))
        .route("/api/v1/sla/routes/{id}", get(crate::sla::get_route_sla))
        .route(
            "/api/v1/sla/routes/{id}/buckets",
            get(crate::sla::get_route_sla_buckets),
        )
        .route(
            "/api/v1/sla/routes/{id}/config",
            get(crate::sla::get_sla_config),
        )
        .route(
            "/api/v1/sla/routes/{id}/config",
            put(crate::sla::update_sla_config).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/sla/routes/{id}/export",
            get(crate::sla::export_sla_data),
        )
        .route(
            "/api/v1/sla/routes/{id}/data",
            delete(crate::sla::clear_route_sla).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/sla/routes/{id}/active",
            get(crate::probes::get_active_sla),
        )
        .route(
            "/api/v1/sla/streams",
            get(crate::sla::get_stream_sla_overview),
        )
        .route("/api/v1/sla/streams/{id}", get(crate::sla::get_stream_sla))
        .route(
            "/api/v1/sla/streams/{id}/buckets",
            get(crate::sla::get_stream_sla_buckets),
        )
        .route(
            "/api/v1/sla/streams/{id}/config",
            get(crate::sla::get_stream_sla_config),
        )
        .route(
            "/api/v1/sla/streams/{id}/config",
            put(crate::sla::update_stream_sla_config).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/sla/streams/{id}/export",
            get(crate::sla::export_stream_sla_data),
        )
        .route(
            "/api/v1/sla/streams/{id}/data",
            delete(crate::sla::clear_stream_sla).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route("/api/v1/probes", get(crate::probes::list_probes))
        .route(
            "/api/v1/probes",
            post(crate::probes::create_probe).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/probes/route/{route_id}",
            get(crate::probes::list_probes_for_route),
        )
        .route(
            "/api/v1/probes/{id}/history",
            get(crate::probes::probe_history),
        )
        .route(
            "/api/v1/probes/{id}",
            put(crate::probes::update_probe).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/probes/{id}",
            delete(crate::probes::delete_probe).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/loadtest/configs",
            get(crate::loadtest::list_configs),
        )
        .route(
            "/api/v1/loadtest/configs",
            post(crate::loadtest::create_config).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/loadtest/configs/{id}",
            put(crate::loadtest::update_config).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/loadtest/configs/{id}",
            delete(crate::loadtest::delete_config).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/loadtest/configs/{id}/clone",
            post(crate::loadtest::clone_config).layer(rl(
                "destructive_cud",
                RL_DESTRUCTIVE_CUD,
                RL_WINDOW_S,
            )),
        )
        .route(
            "/api/v1/loadtest/start/{config_id}",
            post(crate::loadtest::start_test),
        )
        .route(
            "/api/v1/loadtest/start/{config_id}/confirm",
            post(crate::loadtest::start_test_confirmed),
        )
        .route("/api/v1/loadtest/status", get(crate::loadtest::get_status))
        .route("/api/v1/loadtest/ws", get(crate::loadtest::loadtest_ws))
        .route("/api/v1/loadtest/abort", post(crate::loadtest::abort_test))
        .route(
            "/api/v1/loadtest/results/{config_id}",
            get(crate::loadtest::get_results),
        )
        .route(
            "/api/v1/loadtest/results/{config_id}/compare",
            get(crate::loadtest::compare_results),
        )
        // Layer order (outermost runs first): require_auth
        // authenticates and injects the Session extension, then
        // authorize enforces the role floor (Story 8.3 AC #6), then
        // the follower read-only gate refuses configuration mutations
        // owned by the control plane (Story 9.4 AC #10).
        .layer(middleware::from_fn(
            crate::middleware::authorize::follower_read_only,
        ))
        .layer(middleware::from_fn(crate::middleware::authorize::authorize))
        .layer(middleware::from_fn(require_auth));

    // Dashboard routes serve embedded frontend assets (SPA with fallback)
    let dashboard_routes = lorica_dashboard::router();

    Router::new()
        .merge(auth_routes)
        .merge(metrics_routes)
        .merge(acme_challenge_routes)
        .merge(protected_routes)
        .merge(dashboard_routes)
        // No CORS layer by design. The dashboard SPA is served from the
        // same origin as the API (same host, same port) and the API
        // binds to loopback only, so cross-origin requests are never
        // part of normal operation. Omitting the layer makes the browser
        // default-deny any cross-origin call, instead of the previous
        // `AllowOrigin::mirror_request()` which reflected an arbitrary
        // Origin back (permissive CORS, CWE-942). Same-origin requests
        // are unaffected: the CORS policy does not apply to them.
        // Global body-size ceiling : 1 MiB (v1.5.0 audit finding
        // MEDIUM, tightened from the previous 10 MiB). Endpoints that
        // legitimately need more (config import, cert PEM upload, route
        // CRUD with many path rules) declare their own limit via
        // `.layer(DefaultBodyLimit::max(N))` on the specific route ;
        // anything larger than this global default and without a per-
        // route override is rejected with 413 Payload Too Large.
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024)) // 1 MiB
        // Inside the `AppState` extension below, so it patches the
        // clone that layer has just inserted.
        .layer(middleware::from_fn(adopt_recovered_log_store))
        .layer(middleware::from_fn(adopt_current_cluster_role))
        .layer(axum::Extension(state.clone()))
        .layer(axum::Extension(session_store))
        .layer(axum::Extension(rate_limiter))
        // Resolve trusted forwarding headers once for the request so
        // audit emission and login rate limiting share the effective IP.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::audit::resolve_request_client_ip,
        ))
        // Every request that is not a read runs, from the session check
        // to its audit row, as one unit a client hanging up cannot cut
        // (`crate::db::detach_mutations`), inside the request span.
        .layer(middleware::from_fn_with_state(
            state,
            crate::db::detach_mutations,
        ))
        // Outermost: every API request runs inside an `api_request`
        // tracing span so `lorica::audit` events correlate with the
        // request in OTel (Story 8.9 AC #4).
        .layer(middleware::from_fn(
            crate::middleware::request_span::api_request_span,
        ))
}

/// Start the API server on localhost only, over TLS (Story 8.8 AC #1).
///
/// The management listener terminates TLS with either the operator's
/// certificate (`management_cert_pem_path` + `management_key_pem_path`,
/// AC #2) or the auto-generated self-signed leaf under
/// `<data_dir>/management/`, and records the one it serves at
/// [`crate::management_tls::served_certificate_path`] for the CLI to pin
/// (backlog #90). Serving is a manual accept loop: axum 0.7
/// `Router` -> `hyper-util` auto (h1/h2, with upgrades for the dashboard
/// websockets) over a `tokio-rustls` acceptor, replacing the previous
/// plaintext `axum::serve`.
///
/// When `inherited_listener` is `Some`, the server serves on that
/// pre-bound socket instead of binding a fresh one. The hot-upgrade
/// handoff (Story 8.4) uses this so the management port is served on the
/// SAME kernel listening socket the outgoing supervisor handed over, with
/// no rebind gap. The listener must already be in non-blocking mode (the
/// caller sets it before `from_std`). `None` binds `127.0.0.1:port`
/// fresh, the normal single-process / first-boot path.
pub async fn start_server(
    port: u16,
    state: AppState,
    session_store: SessionStore,
    rate_limiter: RateLimiter,
    inherited_listener: Option<std::net::TcpListener>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;
    use hyper_util::service::TowerToHyperService;
    use tokio_rustls::TlsAcceptor;
    use tower::Service;

    // Read the operator TLS override paths and the data dir before the
    // state is consumed into the router below.
    let data_dir: PathBuf = state.data_dir.clone();
    let (cert_override, key_override): (Option<String>, Option<String>) = {
        let store = state.store.lock().await;
        match store.get_global_settings() {
            Ok(gs) => (gs.management_cert_pem_path, gs.management_key_pem_path),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "failed to read global settings for management TLS; using self-signed certificate"
                );
                (None, None)
            }
        }
    };

    let server_config = crate::management_tls::build_and_record_management_server_config(
        &data_dir,
        cert_override.as_deref(),
        key_override.as_deref(),
    )?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    // The security summary's windows count from samples this process
    // takes, so the process that serves the API takes them.
    let _security_sampler = crate::security_summary::spawn_sampler(&state.task_tracker);

    // `into_make_service_with_connect_info` yields a maker whose per-call
    // output is the router with a `ConnectInfo<SocketAddr>` extension
    // injected; the manual loop calls it once per accepted connection so
    // handlers keep seeing the peer address (audit logging, rate limits).
    let mut make_service = build_router(state, session_store, rate_limiter)
        .into_make_service_with_connect_info::<SocketAddr>();

    let listener: tokio::net::TcpListener = match inherited_listener {
        Some(std_listener) => {
            info!(
                port = port,
                "API server adopting inherited management listener (hot upgrade)"
            );
            tokio::net::TcpListener::from_std(std_listener)?
        }
        None => {
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            info!(port = port, "API server listening on localhost only (TLS)");
            tokio::net::TcpListener::bind(addr).await?
        }
    };

    loop {
        let (tcp, remote_addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %e, "management listener accept failed");
                continue;
            }
        };

        // Build the per-connection service. `make_service` is always
        // ready and its error type is `Infallible`, so the `Err` arm is
        // an empty match on an uninhabited type.
        let tower_service = match make_service.call(remote_addr).await {
            Ok(svc) => svc,
            Err(err) => match err {},
        };
        let acceptor = acceptor.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(tcp).await {
                Ok(s) => s,
                Err(e) => {
                    crate::metrics::inc_management_tls_handshake_failed();
                    tracing::debug!(peer = %remote_addr, error = %e, "management TLS handshake failed");
                    return;
                }
            };
            let io = TokioIo::new(tls_stream);
            let hyper_service = TowerToHyperService::new(tower_service);
            // Ends with the process's shutdown, a hot upgrade's handoff
            // included, so no client keeps a keep-alive connection to
            // an outgoing binary.
            let builder = HyperAutoBuilder::new(TokioExecutor::new());
            let connection = builder.serve_connection_with_upgrades(io, hyper_service);
            tokio::pin!(connection);
            let served =
                crate::shutdown::serve_until(connection, &crate::shutdown::token(), |connection| {
                    connection.graceful_shutdown()
                })
                .await;
            if let Err(e) = served {
                tracing::debug!(peer = %remote_addr, error = %e, "management connection ended with error");
            }
        });
    }
}

#[cfg(test)]
mod log_store_slot_tests {
    use super::*;

    fn store_in(dir: &tempfile::TempDir) -> Arc<crate::log_store::LogStore> {
        Arc::new(crate::log_store::LogStore::open(dir.path()).expect("test setup: log store"))
    }

    #[test]
    fn a_failed_slot_reports_its_cause_until_a_store_is_installed() {
        let dir = tempfile::tempdir().expect("test setup: tempdir");
        let slot = LogStoreSlot::failed("disk full".to_string());
        assert!(slot.store().is_none());
        assert_eq!(slot.failure().as_deref(), Some("disk full"));

        slot.record_failure("permission denied".to_string());
        assert_eq!(slot.failure().as_deref(), Some("permission denied"));

        assert!(slot.install(store_in(&dir), None));
        assert!(slot.store().is_some());
        assert!(
            slot.failure().is_none(),
            "an installed store clears the cause"
        );

        slot.record_failure("late retry".to_string());
        assert!(
            slot.failure().is_none(),
            "a failure recorded after the install must not mark the store down"
        );
    }

    #[test]
    fn a_store_is_installed_once_and_every_clone_sees_it() {
        let first = tempfile::tempdir().expect("test setup: tempdir");
        let second = tempfile::tempdir().expect("test setup: tempdir");
        let slot = LogStoreSlot::failed("corrupt".to_string());
        let held_since_boot = slot.clone();

        let store = store_in(&first);
        assert!(slot.install(Arc::clone(&store), None));
        assert!(
            !slot.install(store_in(&second), None),
            "a second install is refused"
        );

        let seen = held_since_boot
            .store()
            .expect("the clone sees the late store");
        assert!(Arc::ptr_eq(&seen, &store));
    }

    #[tokio::test]
    async fn a_request_state_taken_while_the_store_was_down_adopts_the_recovered_one() {
        let dir = tempfile::tempdir().expect("test setup: tempdir");
        let (mut state, _, _) = crate::tests::test_state().await;
        let slot = LogStoreSlot::failed("corrupt".to_string());

        adopt_log_store(&mut state, &slot);
        assert!(
            state.log_store.is_none(),
            "nothing to adopt while the store is down"
        );

        let store = store_in(&dir);
        let writer = crate::log_writer::spawn_log_writer(Arc::clone(&store));
        slot.install(Arc::clone(&store), Some(writer));
        adopt_log_store(&mut state, &slot);
        let adopted = state
            .log_store
            .clone()
            .expect("the recovered store is adopted");
        assert!(Arc::ptr_eq(&adopted, &store));
        assert!(state.log_writer.is_some(), "the writer comes with it");
    }

    #[tokio::test]
    async fn a_store_opened_at_boot_is_never_replaced() {
        let boot_dir = tempfile::tempdir().expect("test setup: tempdir");
        let other_dir = tempfile::tempdir().expect("test setup: tempdir");
        let (mut state, _, _) = crate::tests::test_state().await;
        let boot = store_in(&boot_dir);
        state.log_store = Some(Arc::clone(&boot));

        adopt_log_store(
            &mut state,
            &LogStoreSlot::opened(store_in(&other_dir), None),
        );
        let kept = state.log_store.clone().expect("still set");
        assert!(Arc::ptr_eq(&kept, &boot));
    }
}
