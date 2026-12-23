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

//! Shared startup helpers for the three process modes (audit H-9).
//!
//! `run_supervisor`, `run_worker`, and `run_single_process` used to
//! duplicate several background-task clusters inline. The v1.5.2
//! worker-mode cert-hotswap bug came from exactly that duplication: a
//! spawn added to one mode was missed in another. Every helper in this
//! module is the single source of truth for one such cluster;
//! mode-specific differences are explicit parameters, never copies.

pub(crate) mod automation;
pub(crate) mod cluster_follower;
pub(crate) mod cluster_plane;
pub(crate) mod drain;
pub(crate) mod environment_reaper;
pub(crate) mod fd_transfer;
pub(crate) mod hot_upgrade;
pub(crate) mod log_store_health;
pub(crate) mod single;
pub(crate) mod stream_plane;
pub(crate) mod supervisor;
pub(crate) mod telemetry_drain;
pub(crate) mod waf_forward;
pub(crate) mod worker;
pub(crate) mod worker_lines;

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use chrono::Datelike;
use lorica_api::metrics::NotifierDropReason;
use lorica_api::middleware::auth::SessionStore;
use lorica_api::middleware::rate_limit::RateLimiter;
use lorica_api::server::AppState;
use lorica_config::store::TelemetryCursor;
use lorica_config::ConfigStore;
use lorica_tls::cert_resolver::LeafFingerprint;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use lorica::proxy_wiring::{BackendConnections, ProxyConfig};

/// Handles produced by [`start_alerting_stack`] that the calling mode
/// still needs after the shared spawns are done.
pub(crate) struct AlertingStack {
    /// Dispatcher behind a mutex so the supervisor's config-reload
    /// task can rebuild it when notification channels change.
    pub(crate) notify_dispatcher: Arc<Mutex<lorica_notify::NotifyDispatcher>>,
    /// Shared notification history ring, captured before the
    /// dispatcher is wrapped. Single-process mode hands it straight to
    /// `AppState`; supervisor mode re-reads it via
    /// `notify_dispatcher.lock().await.history()` at AppState build.
    pub(crate) notification_history: Arc<parking_lot::Mutex<VecDeque<lorica_notify::AlertEvent>>>,
    /// Active probe scheduler, already loaded via `reload()`.
    pub(crate) probe_scheduler: Arc<lorica_bench::ProbeScheduler>,
    /// SLA collector with its flush task already started.
    pub(crate) sla_collector: Arc<lorica_bench::SlaCollector>,
    /// Stream SLA collector (Story 12.9 D-g), its flush task started
    /// with the dispatcher, so this process evaluates the stream targets
    /// and raises their breaches; registered for the reload path.
    pub(crate) stream_sla_collector: Arc<lorica_bench::StreamSlaCollector>,
}

/// Start the alerting + probing + SLA cluster shared by supervisor and
/// single-process modes (audit H-9 dedup).
///
/// Covers: notification dispatcher built from DB configs, the
/// persisted alert-dispatcher bridge, the active probe scheduler
/// (with its initial `reload()`), and the SLA collector with its
/// flush task.
///
/// The `AlertSender` is created at the call site, not here: the
/// supervisor needs it well before this cluster runs (the health-check
/// loop and the WAF UDS listener both clone it first). Single-process
/// mode additionally starts the load-test scheduler right after this
/// cluster; that stays at its single call site.
///
/// Mode notes:
/// - Before extraction the supervisor created the probe scheduler
///   before the SLA collector and single-process mode did the reverse.
///   The two are independent (no shared state besides the store mutex,
///   locked at distinct points), so this helper fixes one order:
///   probe scheduler first, then SLA collector.
/// - The alert-dispatcher `JoinHandle` was discarded at both original
///   call sites (`let _alert_dispatcher = ...`), so it is dropped
///   here; dropping a `JoinHandle` detaches the task.
/// - The certificate alerts the sender holds for a digest are
///   dispatched when the shutdown begins, on `tracker`, so the exit
///   waits for them ([`spawn_held_alerts_flush_at_exit`]).
pub(crate) async fn start_alerting_stack(
    store: &Arc<Mutex<ConfigStore>>,
    alert_sender: &lorica_notify::AlertSender,
    log_store: lorica_api::server::LogStoreSlot,
    tracker: &tokio_util::task::TaskTracker,
) -> AlertingStack {
    let notify_dispatcher = {
        let s = store.lock().await;
        alert_dispatcher_for(&s, alert_sender)
    };
    let notification_history = notify_dispatcher.history();
    let notify_dispatcher = Arc::new(Mutex::new(notify_dispatcher));

    // Bridge: alert_sender (broadcast) -> NotifyDispatcher (async dispatch) + DB persistence
    let _alert_dispatcher = spawn_persisted_alert_dispatcher(
        alert_sender,
        Arc::clone(&notify_dispatcher),
        log_store.clone(),
    );
    spawn_held_alerts_flush_at_exit(
        alert_sender,
        Arc::clone(&notify_dispatcher),
        log_store,
        tracker,
    );

    // Start active probe scheduler
    let probe_store = Arc::clone(store);
    let probe_scheduler = Arc::new(lorica_bench::ProbeScheduler::new(
        probe_store,
        Some(Arc::clone(&notify_dispatcher)),
    ));
    probe_scheduler.reload().await;
    // The probes, the SLA flushes below and the load-test cron end with
    // the process's shutdown (`lorica_api::shutdown`): during a hot
    // upgrade's drain the new generation does their work, and the old
    // one must not do it twice (Story 12.11 D-b).
    {
        let probe_scheduler = Arc::clone(&probe_scheduler);
        tokio::spawn(async move {
            lorica_api::shutdown::token().cancelled().await;
            probe_scheduler.stop().await;
        });
    }

    // Create SLA collector and start background flush task. Stopped, it
    // flushes the minute it holds, open or not.
    let sla_collector = Arc::new(lorica_bench::SlaCollector::new());
    {
        let s = store.lock().await;
        sla_collector.load_configs(&s);
    }
    sla_collector.start_flush_task(
        Arc::clone(store),
        Some(Arc::clone(&notify_dispatcher)),
        lorica_api::shutdown::token().cancelled_owned(),
    );

    // The stream one beside it: in worker mode the workers record and
    // flush, and this one, which records nothing, evaluates.
    let stream_sla_collector = Arc::new(lorica_bench::StreamSlaCollector::new());
    stream_sla_collector.load_configs(&*store.lock().await);
    stream_sla_collector.start_flush_task(
        Arc::clone(store),
        Some(Arc::clone(&notify_dispatcher)),
        lorica_api::shutdown::token().cancelled_owned(),
    );
    lorica::reload::register_stream_sla_collector(Arc::clone(&stream_sla_collector));

    AlertingStack {
        notify_dispatcher,
        notification_history,
        probe_scheduler,
        sla_collector,
        stream_sla_collector,
    }
}

/// Create the load-test engine and start its cron scheduler.
///
/// One helper for both API-serving modes (Epic 8 Story 8.1 asymmetry,
/// fixed in v1.5.11): supervisor mode used to create a `LoadTestEngine`
/// for `AppState` but never called `start_scheduler`, so cron-scheduled
/// load tests silently never ran outside single-process mode. Going
/// through this helper makes "engine without scheduler" unrepresentable
/// at the call sites.
pub(crate) fn start_load_test_engine(
    store: &Arc<Mutex<ConfigStore>>,
) -> Arc<lorica_bench::LoadTestEngine> {
    let engine = Arc::new(lorica_bench::LoadTestEngine::new());
    lorica_bench::scheduler::start_scheduler(
        Arc::clone(store),
        Arc::clone(&engine),
        lorica_api::shutdown::token().cancelled_owned(),
    );
    engine
}

/// Run the shared API-server tail: session store, ACME auto-renewal,
/// cert-expiry notifier, then the blocking `start_server` loop
/// (audit H-9 dedup).
///
/// The mode-specific `AppState` is built at the call site, inside the
/// `tokio::spawn` that owns `api_handle` (aborted at shutdown in both
/// modes); everything after the state exists is identical across
/// supervisor and single-process modes and lives here. The ACME
/// renewal + cert-expiry spawns are the exact pair whose absence in
/// worker mode caused the v1.5.2 cert-hotswap bug; keeping them in one
/// place prevents the modes from drifting again.
///
/// Mode notes:
/// - Before extraction the supervisor built the session store before
///   spawning the ACME tasks and single-process mode did the reverse.
///   The steps are independent until `start_server`, so this helper
///   fixes one order: session store + rate limiter first.
/// - Renewal checks every 12 h and renews at 30 days before expiry;
///   the expiry notifier also runs every 12 h. Both alert through
///   `state.alerts`.
pub(crate) async fn run_api_server(
    management_port: u16,
    state: AppState,
    inherited_listener: Option<std::net::TcpListener>,
) {
    let session_store = SessionStore::new(Arc::clone(&state.store))
        .await
        .with_task_tracker(state.task_tracker.clone());
    session_store.spawn_gc(
        &state.task_tracker,
        lorica_api::middleware::auth::SESSION_GC_INTERVAL,
    );
    let rate_limiter = RateLimiter::new();

    // Issuance belongs to the control plane (Story 9.5 AC #3). A
    // follower renews nothing and warns about nothing: the fleet's
    // certificates are issued once, centrally, and pushed down.
    //
    // The guard sits HERE, at the spawn, not inside either task. The
    // expiry notifier runs one check immediately before entering its
    // loop, so a guard placed in the loop would still fire one
    // duplicate fleet-wide alert per node at every boot. The orphan
    // purge joins them because it DELETES certificates, which on a
    // follower is both redundant with the replica apply's own delete
    // pass and capable of racing it.
    //
    // OCSP refresh is deliberately NOT gated: stapling is a serving
    // concern and followers are the nodes terminating client TLS (AC
    // #4). See `spawn_ocsp_refresh_loop`.
    // Forced here rather than where each feature starts, so a node
    // that never captures and never opens the automation listener still
    // exposes the families at zero; an absent series reads like a
    // feature that does not exist.
    lorica_api::metrics::install_capture_and_automation_metrics();
    if let lorica_fleet::ClusterRuntime::Follower(follower) = &state.cluster {
        info!(
            "follower mode: certificate issuance, renewal and expiry alerting are the control plane's job; this node installs what it is sent and keeps stapling its own certs"
        );
        // A follower that leaves the fleet is standalone without a
        // restart, and these duties are a standalone node's: they start
        // the moment the leave completes.
        let mut left = follower.left.subscribe();
        let mut standalone = state.clone();
        // Tracked, so it must end with the shutdown rather than wait on
        // a leave that will never come and hold the drain open.
        state.task_tracker.spawn(async move {
            let shutdown = lorica_api::shutdown::token();
            while !*left.borrow_and_update() {
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    changed = left.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                }
            }
            standalone.cluster = standalone.cluster.current();
            info!("left the fleet: certificate issuance, renewal and expiry alerting start on this node");
            start_issuance_duties(&standalone).await;
        });
    } else {
        start_issuance_duties(&state).await;
    }

    // `start_server` returns only when the listener could not start:
    // TLS material refused, the served certificate unrecorded, or the
    // port taken. The process exits rather than serving traffic with no
    // management plane. A node that kept running would not be restarted
    // by systemd, and a local process holding the port would keep it,
    // collecting the password of every dashboard login meant for this
    // node. Supervisor mode already exits when it cannot bind the port
    // itself; this covers single-process mode and the failures past the
    // bind in both.
    if let Err(e) = lorica_api::server::start_server(
        management_port,
        state,
        session_store,
        rate_limiter,
        inherited_listener,
    )
    .await
    {
        error!(
            error = %e,
            port = management_port,
            "management API failed to start; exiting"
        );
        std::process::exit(1);
    }
}

/// The certificate duties a node runs when no control plane issues for
/// it: the orphan purge, the Kerberos configuration AD CS reads, the
/// issuer certificates OCSP stapling reads, ACME renewal and expiry
/// alerting. Started at boot on a node that is not a follower, and when
/// a follower leaves the fleet.
async fn start_issuance_duties(state: &AppState) {
    // One-shot purge of superseded orphan ACME certs (fix 1.5.12).
    // Shared by both modes here so single-process and supervisor cannot
    // drift, exactly like the renewal spawn below.
    purge_superseded_acme_orphans(&state.store).await;

    // AD CS operations run here and only here (Epic 13 D13), and
    // `KRB5_CONFIG` already points at this file (set in `main`).
    lorica_api::adcs::write_krb5_conf_at_startup(state).await;
    // Only the node holding the AD CS authority knows its issuing CA,
    // and the rows it fills replicate to the nodes that staple.
    lorica_api::adcs::backfill_certificate_issuers_at_startup(state).await;

    let _acme_renewal = lorica_api::acme::spawn_renewal_task(
        state.clone(),
        std::time::Duration::from_secs(12 * 3600),
        30,
    );
    let _cert_expiry_check = lorica_api::acme::spawn_cert_expiry_check_task(
        state.clone(),
        std::time::Duration::from_secs(12 * 3600),
    );
}

/// Purge superseded orphan ACME certificates left over by the old
/// insert-then-reassign renewal (fix 1.5.12). An orphan is an ACME
/// cert that is unreferenced by any route or stream AND has a sibling
/// for the same identifier set with a later `not_after`. A stream's
/// references are `Stream::certificate_references`, the list the
/// certificate delete guard reads, so a certificate the API refuses to
/// delete is never purged here either. Unique unbound certs
/// are kept (an operator may bind them); the decision lives in the
/// pure `superseded_orphans` selector so it is unit-tested in
/// `lorica-api`.
///
/// Best-effort and non-fatal: a store error is logged and startup
/// continues, since a failed purge never blocks serving traffic.
async fn purge_superseded_acme_orphans(store: &Arc<Mutex<ConfigStore>>) {
    let s = store.lock().await;

    let certs = match s.list_certificates() {
        Ok(certs) => certs,
        Err(e) => {
            warn!(error = %e, "startup orphan purge: failed to list certificates");
            return;
        }
    };
    let bound_ids = match s.certificate_ids_in_use() {
        Ok(ids) => ids,
        Err(e) => {
            warn!(error = %e, "startup orphan purge: failed to list the certificates in use");
            return;
        }
    };

    let orphan_ids = lorica_api::acme::superseded_orphans(&certs, &bound_ids);
    if orphan_ids.is_empty() {
        return;
    }

    for id in &orphan_ids {
        if let Err(e) = s.delete_certificate(id) {
            warn!(cert_id = %id, error = %e, "startup orphan purge: failed to delete orphan certificate");
        }
    }

    info!(
        count = orphan_ids.len(),
        ids = ?orphan_ids,
        "purged superseded orphan ACME certificates at startup"
    );
}

/// How far the fan-in drain has sent each local log, as retention
/// counts its losses against (backlog #76). `None` means "no drain":
/// retention then reports deletions only.
#[derive(Debug, Default, PartialEq, Eq)]
struct FanInDrainCursors {
    access: Option<u64>,
    waf: Option<u64>,
    stream: Option<u64>,
}

impl FanInDrainCursors {
    /// The cursors on a follower, and none anywhere else.
    ///
    /// A standalone node or a control plane drains to nobody, and its
    /// cursors read 0 because nothing ever advanced them. Counting
    /// against 0 took every row retention deleted for a row the fleet
    /// view would miss, and warned hourly on nodes that have no fleet
    /// view. Read per tick, from the stored identity, so a node that
    /// joins or leaves a fleet after boot is counted for what it is now.
    fn read(store: &ConfigStore) -> Self {
        if !store.is_follower() {
            return Self::default();
        }
        Self {
            access: store.telemetry_cursor(TelemetryCursor::Access).ok(),
            waf: store.telemetry_cursor(TelemetryCursor::Waf).ok(),
            stream: store.telemetry_cursor(TelemetryCursor::Stream).ok(),
        }
    }
}

/// A follower's fleet identity, for the tests that need a store to read
/// as one. Only its presence matters to [`ConfigStore::is_follower`].
#[cfg(test)]
fn follower_identity() -> lorica_config::models::ClusterIdentity {
    let now = chrono::Utc::now();
    lorica_config::models::ClusterIdentity {
        node_id: "00000000-0000-4000-8000-000000000001".to_string(),
        node_name: "follower01".to_string(),
        cert_pem: String::new(),
        key_pem: String::new(),
        ca_pem: String::new(),
        control_plane: "cp.internal:9444".to_string(),
        server_name: "cp.internal".to_string(),
        enrolled_at: now,
        cert_not_after: now + chrono::Duration::days(90),
    }
}

/// Spawn the hourly retention loop shared by supervisor and
/// single-process modes (audit H-9 dedup): access-log retention, probe
/// result purge (keep 1000), WAF event retention (keep 100 000),
/// expired ACME challenge purge (Story 9.5), and the daily SLA bucket
/// purge.
///
/// While `log_store` holds no store (it failed to open and the retry
/// loop has not installed one yet) only the jobs that read it are
/// skipped, tick by tick. The configuration-store jobs still run:
/// Story 9.5 iteration 1 found the challenge purge silently disabled
/// on any node whose log store was missing, which is exactly the
/// degraded node where stale rows accumulate unnoticed.
///
/// Every log-store job runs on the blocking pool and deletes in chunks
/// that release the store's connection between them: the runtime this
/// loop shares, on the supervisor, answers the workers' breaker RPCs.
///
/// The loop ends with `shutdown`, the process's shutdown signal: a hot
/// upgrade's outgoing generation leaves retention to the new one
/// (Story 12.11 D-b). Must be called from within a tokio runtime
/// context.
pub(crate) fn spawn_retention_loop(
    log_store: lorica_api::server::LogStoreSlot,
    config_store: Arc<Mutex<ConfigStore>>,
    telemetry: Option<Arc<lorica_fleet::telemetry_store::ClusterTelemetryStore>>,
    shutdown: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    // The loop runs even with no log store: several of its jobs
    // (expired ACME challenges, probe results, SLA windows) live in
    // the configuration store and must not be hostage to whether this
    // process happens to keep access logs.
    let retention_config_store = config_store;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        let mut last_sla_purge: Option<chrono::NaiveDate> = None;
        while lorica_api::shutdown::tick_on(&mut interval, &shutdown).await {
            let retention_log_store = log_store.store();
            let (retention, waf_retention, audit_retention_days, stream_retention) = {
                let s = retention_config_store.lock().await;
                s.get_global_settings()
                    .map(|gs| {
                        (
                            gs.access_log_retention,
                            gs.waf_event_retention,
                            gs.audit_log_retention_days,
                            gs.stream_access_log_retention,
                        )
                    })
                    .unwrap_or((
                        100_000,
                        100_000,
                        90,
                        lorica_config::models::GlobalSettings::DEFAULT_STREAM_ACCESS_LOG_RETENTION,
                    ))
            };
            // Backlog #76: retention trims the local log whether or not
            // the fan-in drain has sent those rows. On a follower cut off
            // from its control plane for longer than local retention, the
            // difference is rows the fleet view will never hold, and a
            // quiet edge and a truncated one look the same without a count.
            let FanInDrainCursors {
                access: access_cursor,
                waf: waf_cursor,
                stream: stream_cursor,
            } = {
                let s = retention_config_store.lock().await;
                FanInDrainCursors::read(&s)
            };
            // Off the runtime, like every log-store job below: a busy node
            // owes millions of rows to this pass, and on the supervisor
            // this runtime also answers the workers' breaker RPCs, which
            // every HTTP request waits on. Held here, the delete stalled
            // traffic for seconds once an hour.
            if let Some(logs) = &retention_log_store {
                if retention > 0 {
                    let logs = Arc::clone(logs);
                    let trimmed = tokio::task::spawn_blocking(move || {
                        logs.enforce_retention(retention as u64, access_cursor)
                    })
                    .await;
                    match trimmed {
                        Ok(Ok(outcome)) => {
                            if outcome.undrained > 0 {
                                tracing::warn!(
                                    rows = outcome.undrained,
                                    deleted = outcome.deleted,
                                    "access log retention removed rows the cluster \
                                     drain had not sent; the fleet view is short by \
                                     that many"
                                );
                                lorica_api::metrics::inc_cluster_telemetry_lost_to_retention(
                                    "access",
                                    outcome.undrained,
                                );
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "access log retention cleanup failed");
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "access log retention task failed");
                        }
                    }
                }
                // Its own row count (Story 12.9 D-b), so a chatty UDP
                // stream never evicts HTTP rows nor the reverse; `0` is
                // unlimited. Counted against the fleet drain's stream
                // cursor as the access rows are against theirs (D-i).
                if let Ok(max @ 1..) = u64::try_from(stream_retention) {
                    let logs = Arc::clone(logs);
                    let trimmed = tokio::task::spawn_blocking(move || {
                        logs.enforce_stream_retention(max, stream_cursor)
                    })
                    .await;
                    match trimmed {
                        Ok(Ok(outcome)) => {
                            if outcome.undrained > 0 {
                                tracing::warn!(
                                    rows = outcome.undrained,
                                    deleted = outcome.deleted,
                                    "stream log retention removed rows the cluster \
                                     drain had not sent; the fleet view is short by \
                                     that many"
                                );
                                lorica_api::metrics::inc_cluster_telemetry_lost_to_retention(
                                    "stream",
                                    outcome.undrained,
                                );
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "stream log retention cleanup failed");
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "stream log retention task failed");
                        }
                    }
                }
            }
            // Fan-in retention (Story 9.6 AC #3): a PER-NODE quota,
            // not a global row cap. A global cap would make the fleet
            // view shallower than each node's own local log and let
            // one noisy edge evict every quiet edge's rows, which is
            // the incident-correlation case fan-in exists for. Only a
            // control plane has this store.
            if let Some(telemetry) = &telemetry {
                let telemetry = Arc::clone(telemetry);
                // The roster decides which node ids still own their
                // rows. A node id absent from the registry (deleted,
                // or superseded by a re-enrolment under a fresh id)
                // owns nothing; a revoked node keeps its rows for a
                // day, because the hours before a revocation are
                // exactly what an operator reviews after one. Without
                // this, retired ids held up to twice their quota
                // forever and counted toward the watermark that sheds
                // the whole fleet (Epic 9 close, architecture review).
                let roster = {
                    let s = retention_config_store.lock().await;
                    s.list_cluster_nodes().unwrap_or_default()
                };
                let pruned = tokio::task::spawn_blocking(move || {
                    let mut total = 0u64;
                    let retired_cutoff = chrono::Utc::now() - chrono::Duration::hours(24);
                    let nodes = telemetry.nodes_with_rows()?;
                    for node_id in &nodes {
                        let owner = roster.iter().find(|n| &n.node_id == node_id);
                        let retired = match owner {
                            None => true,
                            Some(n) => {
                                n.status == lorica_config::models::NodeStatus::Revoked
                                    && n.revoked_at.is_some_and(|at| at < retired_cutoff)
                            }
                        };
                        if retired {
                            let reclaimed = telemetry.forget_node(node_id)?;
                            if reclaimed > 0 {
                                tracing::info!(
                                    node_id,
                                    rows = reclaimed,
                                    "fleet telemetry of a retired node reclaimed"
                                );
                            }
                            total += reclaimed;
                            continue;
                        }
                        for table in lorica_fleet::telemetry_store::TelemetryTable::ALL {
                            total += telemetry.enforce_node_quota(
                                table,
                                node_id,
                                lorica_fleet::telemetry_store::DEFAULT_ROWS_PER_NODE,
                            )?;
                        }
                    }
                    // A node that stops reporting keeps its rows until
                    // the quota reclaims them, but its BANS are live
                    // state: a snapshot nobody refreshed for a day is
                    // not a ban any more.
                    let cutoff = (chrono::Utc::now() - chrono::Duration::hours(24)).to_rfc3339();
                    total += telemetry.prune_stale_bans(&cutoff)?;
                    Ok::<_, String>(total)
                })
                .await;
                match pruned {
                    Ok(Ok(0)) => {}
                    Ok(Ok(rows)) => {
                        tracing::info!(rows, "fleet telemetry retention reclaimed rows");
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "fleet telemetry retention failed");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "fleet telemetry retention task failed");
                    }
                }
            }
            // Expired ACME challenges (Story 9.5 AC #6). Reclaiming the
            // rows is housekeeping, so it rides this loop rather than
            // the request path: the read side already refuses an
            // expired entry, so a late purge costs storage, never
            // correctness. Runs on every node, because every node can
            // hold challenges it served.
            {
                let s = retention_config_store.lock().await;
                match s.purge_expired_acme_challenges(chrono::Utc::now()) {
                    Ok(0) => {}
                    Ok(purged) => {
                        tracing::info!(purged, "expired ACME challenges removed");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "ACME challenge purge failed");
                    }
                }
            }
            // Audit-log retention is day-based and chain-safe: the
            // store writes a retention seal before truncating so
            // /api/v1/audit/verify keeps passing (Story 8.9 AC #9).
            // Off the runtime, like the cap below: on a control plane
            // the pass walks every follower's chain, in chunks that
            // each wait for the connection the writers share.
            if let Some(logs) = &retention_log_store {
                if audit_retention_days > 0 {
                    let cutoff = (chrono::Utc::now()
                        - chrono::Duration::days(i64::from(audit_retention_days)))
                    .to_rfc3339();
                    let logs = Arc::clone(logs);
                    let aged =
                        tokio::task::spawn_blocking(move || logs.enforce_audit_retention(&cutoff))
                            .await;
                    match aged {
                        Ok(Ok(0)) => {}
                        Ok(Ok(deleted)) => {
                            tracing::info!(
                                deleted,
                                "audit log retention: expired rows sealed and removed"
                            );
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "audit log retention cleanup failed");
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "audit log retention task failed");
                        }
                    }
                }
                // The per-node ceiling on fanned-in audit rows (backlog
                // #72). Independent of the day-based setting above, and
                // runs when that is 0: a retention that keeps forever is
                // exactly when a peer's push rate is the only other
                // bound. Off the runtime, because a node that has been
                // flooding for an hour leaves a reclaim worth chunking.
                let logs = Arc::clone(logs);
                let capped = tokio::task::spawn_blocking(move || {
                    logs.enforce_fanned_in_audit_cap(
                        lorica_api::log_store::FANNED_IN_AUDIT_ROWS_PER_NODE,
                    )
                })
                .await;
                match capped {
                    Ok(Ok(cuts)) => {
                        // WARN, not INFO: an honest node never reaches
                        // the ceiling, so reaching it is a node to look
                        // at, possibly a compromised one evicting what
                        // it sent before. The store has already moved
                        // the first rows ever cut into the node's
                        // backup and recorded the cut in this node's
                        // own chain; this line is for whoever reads the
                        // log first.
                        for cut in cuts {
                            tracing::warn!(
                                node_id = %cut.node_id,
                                rows = cut.removed,
                                backed_up = cut.backed_up,
                                deleted = cut.deleted(),
                                first_origin_id = cut.first_origin_id,
                                last_origin_id = cut.last_origin_id,
                                cap = lorica_api::log_store::FANNED_IN_AUDIT_ROWS_PER_NODE,
                                "fanned-in audit chain over its per-node cap: \
                                 oldest rows sealed and cut"
                            );
                        }
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "fanned-in audit cap enforcement failed");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "fanned-in audit cap task failed");
                    }
                }
            }
            {
                let s = retention_config_store.lock().await;
                if let Err(e) = s.purge_probe_results(1000) {
                    tracing::warn!(error = %e, "probe result retention cleanup failed");
                }
            }
            if let Some(logs) = &retention_log_store {
                if waf_retention > 0 {
                    let logs = Arc::clone(logs);
                    let trimmed = tokio::task::spawn_blocking(move || {
                        logs.enforce_waf_retention(waf_retention as u64, waf_cursor)
                    })
                    .await;
                    match trimmed {
                        Ok(Ok(outcome)) => {
                            if outcome.undrained > 0 {
                                tracing::warn!(
                                    rows = outcome.undrained,
                                    deleted = outcome.deleted,
                                    "WAF event retention removed rows the cluster \
                                     drain had not sent; the fleet view is short by \
                                     that many"
                                );
                                lorica_api::metrics::inc_cluster_telemetry_lost_to_retention(
                                    "waf",
                                    outcome.undrained,
                                );
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "WAF event retention cleanup failed");
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "WAF event retention task failed");
                        }
                    }
                }
            }
            last_sla_purge = run_sla_purge(&retention_config_store, last_sla_purge).await;
        }
    })
}

/// Wait for the next configuration change on `changes`: `true` when
/// one arrived, `false` once the channel is closed or `shutdown` is
/// cancelled, which ends the reload bridge that loops on it.
pub(crate) async fn next_config_change(
    changes: &mut tokio::sync::watch::Receiver<u64>,
    shutdown: &tokio_util::sync::CancellationToken,
) -> bool {
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => false,
        changed = changes.changed() => changed.is_ok(),
    }
}

/// Spawn the background OCSP-staple refresh loop (Story 8.5).
///
/// The cert resolver reloads cert bodies only (OCSP fetching was lifted
/// off the reload critical path, so a slow responder no longer delays a
/// freshly installed cert from being served), keeping the staple of a
/// certificate it loads again. This loop attaches the staples
/// out-of-band, one [`OcspRefresh::pass`] at a time, over the shared
/// `lorica_tls::ocsp` HTTP client, and swaps them into the resolver via
/// [`lorica_tls::cert_resolver::CertResolver::refresh_staples`].
///
/// It runs at start, when [`lorica::reload::ocsp_refresh_notify`] fires
/// right after a cert install or rotation, and when the schedule says,
/// never more than once a minute nor less than every 6 hours on its own.
/// A failed refresh is retried within the validity left; a staple nothing
/// replaced is withdrawn shortly before it expires: a strict client
/// refuses an expired staple, where it soft-fails on a missing one. Each
/// outcome is logged with the certificate ids and domains it concerns, a
/// failure warned about once and then at debug level while it repeats.
/// Must be called from within a tokio runtime context; the `JoinHandle`
/// is detached (the loop lives for the whole process, like the resolver).
pub(crate) fn spawn_ocsp_refresh_loop(
    cert_resolver: Arc<lorica_tls::cert_resolver::CertResolver>,
    config_store: Arc<Mutex<ConfigStore>>,
) {
    tokio::spawn(async move {
        let mut refresh: OcspRefresh = OcspRefresh::default();
        let mut first_pass: bool = true;
        loop {
            if !first_pass {
                let wait: Duration = refresh.schedule.wait(std::time::SystemTime::now());
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = lorica::reload::ocsp_refresh_notify().notified() => {}
                }
            }
            first_pass = false;
            let served = async {
                let s = config_store.lock().await;
                lorica::reload::served_certificates_without_private_keys(&s)
            };
            refresh
                .pass(&cert_resolver, served, fetch_stored_copies)
                .await;
        }
    });
}

/// Fetch the staple of the leaf every one of `copies`, its stored rows,
/// holds ([`lorica_tls::ocsp::fetch_staple`]). Owned, so the fetch runs
/// as a task of its own.
async fn fetch_stored_copies(
    copies: Vec<lorica_config::models::Certificate>,
) -> lorica_tls::ocsp::FetchOutcome {
    let copies: Vec<lorica_tls::ocsp::StoredCertificate<'_>> = copies
        .iter()
        .map(|c| lorica_tls::ocsp::StoredCertificate {
            cert_pem: &c.cert_pem,
            issuer_pem: c.issuer_cert_pem.as_deref(),
        })
        .collect();
    lorica_tls::ocsp::fetch_staple(&copies).await
}

/// Sleep for `duration`, or forever when there is none.
async fn sleep_or_never(duration: Option<Duration>) {
    match duration {
        Some(duration) => tokio::time::sleep(duration).await,
        None => std::future::pending().await,
    }
}

/// How much of a panic message the reason of a failed fetch keeps.
const PANIC_MESSAGE_KEPT: usize = 200;

/// The outcome of an OCSP fetch task that did not return, and the panic
/// message, if any, for the log. The outcome is a failed fetch whose
/// reason, what the schedule compares to warn about a repeated failure
/// once, is only what happened: "the fetch panicked" or "the fetch was
/// cancelled". A panic is a bug in the fetch whatever its message, so
/// every panic of one certificate's fetch is one repeated failure: it is
/// warned about once, then at debug level until the schedule warns
/// again, a panic with another message included. The message, which may
/// quote what the responder sent, is logged beside the reason at every
/// outcome and never compared. Of it only the start of its first line
/// is kept, at most [`PANIC_MESSAGE_KEPT`] bytes. The `JoinError` text
/// is used for neither: it carries the id of the task.
fn failed_fetch_task(
    error: tokio::task::JoinError,
) -> (lorica_tls::ocsp::FetchOutcome, Option<String>) {
    if !error.is_panic() {
        return (
            lorica_tls::ocsp::FetchOutcome::Failed("the fetch was cancelled".to_string()),
            None,
        );
    }
    let payload = error.into_panic();
    let message: Option<String> = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .map(|message: &str| start_of(message).to_string());
    (
        lorica_tls::ocsp::FetchOutcome::Failed("the fetch panicked".to_string()),
        message,
    )
}

/// The start of the first line of `message`, at most
/// [`PANIC_MESSAGE_KEPT`] bytes, cut on a character boundary.
fn start_of(message: &str) -> &str {
    let line: &str = message.lines().next().unwrap_or_default();
    let mut end: usize = line.len().min(PANIC_MESSAGE_KEPT);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    &line[..end]
}

/// How many fetches an OCSP refresh pass runs at once: a pass over many
/// certificates must not open a connection per certificate at once, nor
/// wait for each slow responder in turn.
const CONCURRENT_OCSP_FETCHES: usize = 8;

/// What the OCSP refresh loop keeps from one pass to the next.
#[derive(Default)]
pub(crate) struct OcspRefresh {
    /// When each certificate the resolver serves needs a fetch or a
    /// withdrawal ([`lorica_tls::ocsp::StapleSchedule`]).
    schedule: lorica_tls::ocsp::StapleSchedule,
    /// Per-domain instant of the last successful staple, feeding the
    /// `cert_resolver_pending_ocsp_seconds` gauge; only domains of
    /// certificates still served.
    last_ok: std::collections::HashMap<String, std::time::Instant>,
    /// The failed store read last warned about, and when; `None` once a
    /// read succeeds.
    listing_warned: Option<(String, std::time::SystemTime)>,
    /// What each loaded certificate was named by at the last read that
    /// found its rows: what a withdrawal names it by, the store unread.
    known: std::collections::HashMap<LeafFingerprint, CertificateNames>,
}

/// What the OCSP refresh loop names a certificate by in its log.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct CertificateNames {
    /// The ids of the stored rows holding it, by id; none for one no
    /// read has found a row of since it was last loaded.
    certificates: Vec<String>,
    /// The names it is served under.
    domains: std::collections::BTreeSet<String>,
}

impl OcspRefresh {
    /// Whether a failed read of the store for `reason`, at `now`,
    /// deserves a warning, as a failed fetch does: the last read did not
    /// fail, failed otherwise, or this failure was warned about
    /// [`lorica_tls::ocsp::FAILURE_REWARN_AFTER`] ago. A store that keeps
    /// failing the same way does not warn at every wake.
    fn listing_failed(&mut self, reason: &str, now: std::time::SystemTime) -> bool {
        let warn: bool = match &self.listing_warned {
            None => true,
            Some((last, warned_at)) => {
                last != reason
                    || now.duration_since(*warned_at).unwrap_or_default()
                        >= lorica_tls::ocsp::FAILURE_REWARN_AFTER
            }
        };
        if warn {
            self.listing_warned = Some((reason.to_string(), now));
        }
        warn
    }

    /// One pass of the loop. It:
    ///
    /// 1. withdraws each staple due to be, before anything else: the
    ///    decision rests on the schedule and the clock alone, so a store
    ///    slow to answer, or failing, never keeps an expiring staple
    ///    served;
    /// 2. reads `served`, the certificates the resolver serves
    ///    ([`lorica::reload::served_certificate_ids`]) without their
    ///    private keys, withdrawing each staple when it falls due while
    ///    it waits on the store, however long, and stops there if the
    ///    read failed;
    /// 3. plans over every certificate the resolver has loaded, so a
    ///    staple whose row is gone is still withdrawn in time, and one
    ///    the schedule does not know the age of is withdrawn at once;
    ///    except one a reload installed while the store was read and the
    ///    read did not list, which the pass that reload starts takes up;
    /// 4. fetches what is due with `fetch`, a few at a time, giving each
    ///    fetch every stored row of the leaf, and staples, logs and
    ///    counts each outcome with the certificate ids and domains it
    ///    concerns. A new staple is served as soon as it is fetched, and
    ///    between two fetches the pass withdraws what has come due
    ///    meanwhile.
    ///
    /// Each fetch runs as a task of its own, and one that panics counts
    /// as a failed fetch: the loop, which alone withdraws expiring
    /// staples, outlives it. The panic itself still reaches stderr at
    /// each retry, from Rust's panic hook, which Lorica leaves alone.
    pub(crate) async fn pass<Fetch, Fetched>(
        &mut self,
        cert_resolver: &lorica_tls::cert_resolver::CertResolver,
        served: impl std::future::Future<
            Output = lorica_config::Result<Vec<lorica_config::models::Certificate>>,
        >,
        fetch: Fetch,
    ) -> PassTally
    where
        Fetch: Fn(Vec<lorica_config::models::Certificate>) -> Fetched,
        Fetched: std::future::Future<Output = lorica_tls::ocsp::FetchOutcome> + Send + 'static,
    {
        use futures_util::stream::StreamExt;
        use lorica_config::models::Certificate;
        use lorica_tls::cert_resolver::StapleUpdate;
        use lorica_tls::ocsp::{FetchOutcome, Recorded};
        use lorica_tls::ocsp_verify::CertStatus;
        use std::collections::{BTreeSet, HashMap, HashSet};
        use std::time::{Instant, SystemTime};

        let mut tally: PassTally = PassTally::default();
        let mut updates: HashMap<LeafFingerprint, StapleUpdate> = self
            .schedule
            .withdraw_expiring(SystemTime::now())
            .into_iter()
            .map(|leaf| (leaf, StapleUpdate::Withdraw))
            .collect();
        publish_staples(cert_resolver, &mut updates, &mut tally, &self.known);

        // What the resolver served before the store was read: see below.
        let loaded_before_read: HashSet<LeafFingerprint> =
            cert_resolver.loaded_leaves().into_keys().collect();
        // The wait on the store's lock is not bounded: while it lasts, the
        // pass still withdraws each staple when it falls due.
        let mut served = std::pin::pin!(served);
        let listed: lorica_config::Result<Vec<Certificate>> = loop {
            let until_withdrawal: Option<Duration> = self
                .schedule
                .next_withdrawal()
                .map(|at: SystemTime| at.duration_since(SystemTime::now()).unwrap_or_default());
            tokio::select! {
                listed = &mut served => break listed,
                () = sleep_or_never(until_withdrawal) => {
                    updates.extend(
                        self.schedule
                            .withdraw_expiring(SystemTime::now())
                            .into_iter()
                            .map(|leaf| (leaf, StapleUpdate::Withdraw)),
                    );
                    publish_staples(cert_resolver, &mut updates, &mut tally, &self.known);
                }
            }
        };
        // And what came due as the read returned goes now, whether it
        // succeeded or not.
        updates.extend(
            self.schedule
                .withdraw_expiring(SystemTime::now())
                .into_iter()
                .map(|leaf| (leaf, StapleUpdate::Withdraw)),
        );
        publish_staples(cert_resolver, &mut updates, &mut tally, &self.known);
        let active_certs: Vec<Certificate> = match listed {
            Ok(certs) => certs,
            Err(e) => {
                let reason: String = e.to_string();
                if self.listing_failed(&reason, SystemTime::now()) {
                    warn!(
                        error = %reason,
                        "OCSP refresh: failed to list the served certificates (logged at \
                         debug level while it repeats unchanged)"
                    );
                } else {
                    tracing::debug!(
                        error = %reason,
                        "OCSP refresh: failed to list the served certificates, again"
                    );
                }
                self.schedule
                    .rows_unreadable(cert_resolver.loaded_leaves().into_keys(), SystemTime::now());
                tally.log();
                return tally;
            }
        };
        self.listing_warned = None;

        // By certificate, not by row or name: two rows of one leaf are
        // fetched once, and two certificates sharing a name each keep
        // their own response. A row the resolver did not load has
        // nothing to staple.
        let mut loaded: HashMap<LeafFingerprint, bool> = cert_resolver.loaded_leaves();
        let mut rows: HashMap<LeafFingerprint, Vec<&Certificate>> = HashMap::new();
        for c in &active_certs {
            if let Some(leaf) = LeafFingerprint::of_pem(&c.cert_pem) {
                if loaded.contains_key(&leaf) {
                    rows.entry(leaf).or_default().push(c);
                }
            }
        }
        // A certificate a reload installed while the store was read can be
        // missing from what the read listed: it is left to the pass that
        // reload's notice starts, not taken for one whose row is gone.
        loaded.retain(|leaf, _| loaded_before_read.contains(leaf) || rows.contains_key(leaf));
        // The order the fetch reads the copies of a leaf in, the same at
        // every pass.
        for copies in rows.values_mut() {
            copies.sort_by(|a, b| a.id.cmp(&b.id));
        }
        let domains_of = |certs: &[&Certificate]| -> BTreeSet<String> {
            certs
                .iter()
                .flat_map(|c| std::iter::once(&c.domain).chain(&c.san_domains))
                .map(|d| d.to_lowercase())
                .collect()
        };
        for (leaf, certs) in &rows {
            self.known.insert(
                *leaf,
                CertificateNames {
                    certificates: certs.iter().map(|c| c.id.clone()).collect(),
                    domains: domains_of(certs),
                },
            );
        }
        self.known.retain(|leaf, _| loaded.contains_key(leaf));
        let served_domains: HashSet<String> =
            rows.values().flat_map(|certs| domains_of(certs)).collect();
        self.last_ok.retain(|domain, _| {
            let served: bool = served_domains.contains(domain);
            if !served {
                lorica_api::metrics::remove_cert_resolver_pending_ocsp_seconds(domain);
            }
            served
        });

        let now: SystemTime = SystemTime::now();
        // A certificate the resolver serves that no stored row names (a
        // reload pending, or failing) cannot be fetched for: the schedule
        // does not fetch it, has the loop look for its row again shortly,
        // still withdraws its staple in time, and fetches it at the next
        // pass once its row is back.
        let rowless = loaded
            .keys()
            .filter(|leaf| !rows.contains_key(*leaf))
            .copied();
        let lost: Vec<LeafFingerprint> = self.schedule.set_unfetchable(rowless, now);
        if !lost.is_empty() {
            warn!(
                certificates = lost.len(),
                "OCSP: the resolver serves certificates the store read did not list (a \
                 reload pending or failing, or rows changed during the read); their \
                 staples are not refreshed, and are withdrawn before they expire"
            );
        }
        let pass = self
            .schedule
            .plan(loaded.iter().map(|(leaf, stapled)| (*leaf, *stapled)), now);
        updates.extend(
            pass.withdraw
                .iter()
                .map(|leaf| (*leaf, StapleUpdate::Withdraw)),
        );
        publish_staples(cert_resolver, &mut updates, &mut tally, &self.known);

        // Owned: each fetch runs as a task of its own. Every row of a
        // leaf goes to the fetch, which looks for an issuer across all
        // of them.
        let fetches: Vec<(LeafFingerprint, Vec<Certificate>)> = pass
            .fetch
            .iter()
            .filter_map(|leaf| {
                let copies = rows.get(leaf)?.iter().map(|c| (*c).clone()).collect();
                Some((*leaf, copies))
            })
            .collect();
        // `buffer_unordered` pulls the next fetch only once one ends, so
        // no more than CONCURRENT_OCSP_FETCHES tasks run at once.
        let mut outcomes = futures_util::stream::iter(fetches)
            .map(|(leaf, copies)| {
                let task = tokio::spawn(fetch(copies));
                async move {
                    let (outcome, panic_message): (FetchOutcome, Option<String>) = match task.await
                    {
                        Ok(outcome) => (outcome, None),
                        Err(error) => failed_fetch_task(error),
                    };
                    (leaf, outcome, panic_message)
                }
            })
            .buffer_unordered(CONCURRENT_OCSP_FETCHES);

        let (mut ok, mut revoked, mut fail): (u64, u64, u64) = (0, 0, 0);
        while let Some((leaf, outcome, panic_message)) = outcomes.next().await {
            let certs: &[&Certificate] = rows.get(&leaf).map(Vec::as_slice).unwrap_or_default();
            let certificates: Vec<&str> = certs.iter().map(|c| c.id.as_str()).collect();
            let domains: BTreeSet<String> = domains_of(certs);
            match self.schedule.record(leaf, outcome, SystemTime::now()) {
                Recorded::Staple { der, status } => {
                    if status == CertStatus::Revoked {
                        revoked += 1;
                        warn!(
                            ?certificates,
                            ?domains,
                            "OCSP: the responder says the certificate is revoked; the staple \
                             tells clients so"
                        );
                    } else {
                        ok += 1;
                        tracing::debug!(?certificates, ?domains, "OCSP: staple fetched");
                    }
                    for d in &domains {
                        lorica_api::metrics::set_cert_resolver_pending_ocsp_seconds(d, 0.0);
                        self.last_ok.insert(d.clone(), Instant::now());
                    }
                    updates.insert(leaf, StapleUpdate::Staple(der));
                }
                Recorded::Failed { reason, warn } => {
                    fail += 1;
                    for d in &domains {
                        // Age the gauge only for domains that were
                        // stapled before; a never-stapled domain is "no
                        // staple yet", not "aging".
                        if let Some(t) = self.last_ok.get(d) {
                            lorica_api::metrics::set_cert_resolver_pending_ocsp_seconds(
                                d,
                                t.elapsed().as_secs_f64(),
                            );
                        }
                    }
                    if warn {
                        warn!(
                            ?certificates,
                            ?domains,
                            %reason,
                            ?panic_message,
                            "OCSP: no fresh staple (logged at debug level while it repeats \
                             unchanged)"
                        );
                    } else {
                        tracing::debug!(
                            ?certificates,
                            ?domains,
                            %reason,
                            ?panic_message,
                            "OCSP: no fresh staple, again"
                        );
                    }
                }
                Recorded::NoResponder => {
                    tracing::debug!(
                        ?certificates,
                        "OCSP: the certificate names no OCSP responder, nothing to staple"
                    );
                }
            }
            // A new staple is served at once: from the moment it is
            // recorded the schedule times the withdrawal by it, not by the
            // staple it replaces, which must not stay served past its own
            // expiry while the pass goes on. And a pass over many slow
            // responders lasts: a staple that comes within its withdrawal
            // lead meanwhile goes now.
            updates.extend(
                self.schedule
                    .withdraw_expiring(SystemTime::now())
                    .into_iter()
                    .map(|leaf| (leaf, StapleUpdate::Withdraw)),
            );
            publish_staples(cert_resolver, &mut updates, &mut tally, &self.known);
        }
        lorica_api::metrics::inc_ocsp_refresh_by("ok", ok);
        lorica_api::metrics::inc_ocsp_refresh_by("revoked", revoked);
        lorica_api::metrics::inc_ocsp_refresh_by("fail", fail);
        tally.log();
        tally
    }
}

/// What one OCSP refresh pass changed in the resolver, logged once at
/// the end of the pass: a pass publishes each staple as it is fetched,
/// and one line per publication would be one per certificate.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PassTally {
    /// Certificates whose staple was replaced.
    refreshed: usize,
    /// Certificates whose staple was withdrawn.
    withdrawn: usize,
    /// The withdrawn certificates the log named, at most
    /// [`WITHDRAWALS_NAMED`] over the pass, whatever the number of
    /// publications they were withdrawn in.
    named: Vec<CertificateNames>,
    /// The withdrawn certificates past that bound, counted at the end of
    /// the pass rather than named.
    unnamed: usize,
}

impl PassTally {
    /// Log the pass, when it changed anything.
    fn log(&self) {
        if self.refreshed > 0 || self.withdrawn > 0 {
            info!(
                refreshed = self.refreshed,
                withdrawn = self.withdrawn,
                "OCSP refresh pass: staples published"
            );
        }
        if self.unnamed > 0 {
            warn!(
                more = self.unnamed,
                "OCSP: more staples withdrawn this pass than named above"
            );
        }
    }
}

/// How many withdrawn certificates one pass names, a warning each;
/// beyond, the end of the pass counts the rest in one warning, so a
/// mass withdrawal does not flood the journal, whether it comes in one
/// publication or in one per fetch.
const WITHDRAWALS_NAMED: usize = 16;

/// Apply and clear `updates`, counting in `tally` what changed. Each
/// staple withdrawn is a warning naming its certificate: past it, a
/// client that requires a staple refuses the handshake. The names are
/// those of `known`, or, for a certificate no read has found a row of
/// since it was last loaded, those the resolver served it under as it
/// withdrew the staple, with no certificate id.
fn publish_staples(
    cert_resolver: &lorica_tls::cert_resolver::CertResolver,
    updates: &mut std::collections::HashMap<
        LeafFingerprint,
        lorica_tls::cert_resolver::StapleUpdate,
    >,
    tally: &mut PassTally,
    known: &std::collections::HashMap<LeafFingerprint, CertificateNames>,
) {
    if updates.is_empty() {
        return;
    }
    let mut stats = cert_resolver.refresh_staples(updates);
    tracing::debug!(
        refreshed = stats.refreshed,
        withdrawn = stats.withdrawn.len(),
        unchanged = stats.unchanged,
        "OCSP staples published"
    );
    tally.refreshed += stats.refreshed;
    tally.withdrawn += stats.withdrawn.len();
    for (leaf, served_under) in stats.withdrawn.drain() {
        if tally.named.len() == WITHDRAWALS_NAMED {
            tally.unnamed += 1;
            continue;
        }
        let names: CertificateNames = known.get(&leaf).cloned().unwrap_or(CertificateNames {
            certificates: Vec::new(),
            domains: served_under,
        });
        warn!(
            certificates = ?names.certificates,
            domains = ?names.domains,
            "OCSP: staple withdrawn, about to expire with no fresh one, or of an age the \
             loop does not know; a client that requires a staple refuses the handshake \
             until one is fetched"
        );
        tally.named.push(names);
    }
    updates.clear();
}

/// Spawn the backend health-check loop (audit H-9 dedup).
///
/// Spawns `health::health_check_loop`, which probes each backend at its
/// own `health_check_interval_s`.
///
/// Mode differences are explicit parameters:
/// - `backend_connections`: `Some` in single-process mode (direct
///   drain monitoring); `None` in supervisor mode where drain
///   monitoring is per-worker.
/// - `config_reload_tx`: `Some` in supervisor mode so a health-status
///   flip triggers a worker config reload; `None` in single-process
///   mode (no workers to notify).
/// - `on_change`: the stream plane's `refresh_tables`, in both modes,
///   so a flip reaches every stream table (Story 12.3 D-i).
///
/// Returns the `JoinHandle` so the caller can abort it at shutdown
/// (both modes keep it bound as `health_handle`).
pub(crate) async fn spawn_health_check_loop(
    store: &Arc<Mutex<ConfigStore>>,
    proxy_config: &Arc<ArcSwap<ProxyConfig>>,
    backend_connections: Option<Arc<BackendConnections>>,
    alert_sender: lorica_notify::AlertSender,
    config_reload_tx: Option<tokio::sync::broadcast::Sender<u64>>,
    on_change: Option<Arc<dyn Fn() + Send + Sync>>,
) -> tokio::task::JoinHandle<()> {
    let health_store = Arc::clone(store);
    let health_config = Arc::clone(proxy_config);
    tokio::spawn(async move {
        crate::health::health_check_loop(
            health_store,
            health_config,
            backend_connections,
            Some(alert_sender),
            config_reload_tx,
            on_change,
        )
        .await;
    })
}

/// Register the process-wide GeoIP / ASN resolver handles, and
/// optionally the rDNS resolver (audit H-9 dedup; all three process
/// modes call this).
///
/// `rdns_log_prefix` controls the rDNS half:
/// - `None` (supervisor): skip rDNS entirely - the supervisor never
///   evaluates bot-protection bypasses, it only keeps the on-disk
///   `.mmdb` files fresh.
/// - `Some(prefix)` (worker passes `"worker: "`, single-process passes
///   `""`): build the resolver from the system resolv.conf and
///   register it. The prefix keeps the original per-mode log lines
///   byte-identical.
///
/// Synchronous on purpose: `RdnsResolver::from_system_conf` latches
/// onto the *current* tokio runtime at construction, so worker mode
/// calls this from inside an `rt.enter()` guard (no async context
/// exists there). A failure to build the rDNS resolver is non-fatal -
/// it just disables the `bot_protection.bypass.rdns` category for this
/// process (other bot-protection categories keep working).
pub(crate) fn init_geo_resolver_handles(
    geoip: &Arc<lorica_geoip::GeoIpResolver>,
    asn: &Arc<lorica_geoip::AsnResolver>,
    rdns_log_prefix: Option<&str>,
) {
    lorica::geoip::set_handle(Arc::clone(geoip));
    lorica::geoip::set_asn_handle(Arc::clone(asn));
    lorica_api::security_summary::register_geo_resolvers(Arc::clone(geoip), Arc::clone(asn));
    let Some(prefix) = rdns_log_prefix else {
        return;
    };
    match lorica::bot_rdns::RdnsResolver::from_system_conf() {
        Ok(r) => {
            lorica::bot_rdns::set_handle(Arc::new(r));
            info!("{prefix}rDNS resolver initialised from system resolv.conf");
        }
        Err(e) => warn!(
            error = %e,
            "{prefix}rDNS resolver init failed; bot_protection.bypass.rdns will be a silent no-op"
        ),
    }
}

/// Whether the SLA purge on `schedule` is due `today`, the last purge
/// having run on `last` (`None`: not yet in this process).
///
/// Due on a day the schedule names (`daily`, `first_of_month`, or a day
/// of the month as a number) and at most once that day. The guard is
/// the whole date, not the day of the month: a day number alone reads
/// the next month's matching day as the day already purged, which left
/// a monthly schedule purging once per process lifetime.
pub(crate) fn sla_purge_due(
    schedule: &str,
    last: Option<chrono::NaiveDate>,
    today: chrono::NaiveDate,
) -> bool {
    if last == Some(today) {
        return false;
    }
    match schedule {
        "daily" => true,
        "first_of_month" => today.day() == 1,
        other => other.parse::<u32>().is_ok_and(|d| d == today.day()),
    }
}

/// Run the SLA data purge if enabled and [`sla_purge_due`] today.
/// Returns the date of the last purge, the guard for the next call.
async fn run_sla_purge(
    store: &Arc<Mutex<ConfigStore>>,
    last_purge: Option<chrono::NaiveDate>,
) -> Option<chrono::NaiveDate> {
    let today = chrono::Utc::now().date_naive();
    let s = store.lock().await;
    let gs = match s.get_global_settings() {
        Ok(gs) => gs,
        Err(_) => return last_purge,
    };
    if !gs.sla_purge_enabled || !sla_purge_due(&gs.sla_purge_schedule, last_purge, today) {
        return last_purge;
    }
    let cutoff = chrono::Utc::now() - chrono::Duration::days(gs.sla_purge_retention_days as i64);
    match s.prune_sla_buckets(&cutoff) {
        Ok(n) if n > 0 => {
            tracing::info!(
                count = n,
                retention_days = gs.sla_purge_retention_days,
                "purged old SLA buckets"
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "SLA purge failed");
        }
        _ => {}
    }
    Some(today)
}

/// Spawn alert dispatcher that also persists events to the log store
/// (SQLite), once one is open. Each dispatch outcome is recorded on the
/// sender's ledger, and the coalesced `waf_alert` summaries it owes are
/// dispatched every [`lorica_notify::COALESCE_FLUSH_INTERVAL`].
fn spawn_persisted_alert_dispatcher(
    alert_sender: &lorica_notify::AlertSender,
    dispatcher: Arc<Mutex<lorica_notify::NotifyDispatcher>>,
    log_store: lorica_api::server::LogStoreSlot,
) -> tokio::task::JoinHandle<()> {
    let mut rx = alert_sender.subscribe();
    let ledger = alert_sender.ledger().clone();
    tokio::spawn(async move {
        let mut flush = tokio::time::interval(lorica_notify::COALESCE_FLUSH_INTERVAL);
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let events = tokio::select! {
                received = rx.recv() => match received {
                    Ok(event) => vec![event],
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(
                            dropped = n,
                            "alert dispatcher lagged, some notifications were dropped"
                        );
                        lorica_api::metrics::inc_notifier_events_dropped(NotifierDropReason::Lag, n);
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        lorica_api::metrics::inc_notifier_events_dropped(
                            NotifierDropReason::Closed,
                            1,
                        );
                        break;
                    }
                },
                _ = flush.tick() => ledger.due_summaries(),
            };
            for event in events {
                let outcome = dispatcher.lock().await.dispatch(&event).await;
                ledger.record_delivery(&event.alert_type, outcome);
                persist_notification(&log_store, event).await;
            }
        }
    })
}

/// How long the exit path spends at most dispatching the certificate
/// alerts held for a digest: within [`BACKGROUND_TASK_DRAIN_TIMEOUT`],
/// so what could not be sent is counted and logged before the drain
/// stops waiting.
const HELD_ALERTS_EXIT_TIMEOUT: Duration =
    Duration::from_secs(BACKGROUND_TASK_DRAIN_TIMEOUT.as_secs() * 3 / 4);

/// Dispatch the certificate alerts `alert_sender` holds for a digest as
/// soon as the process's shutdown begins, a stop or a hot upgrade alike
/// (`lorica_notify::AlertLedger::close_digests`). A digest leaves a
/// window after its first held event, and a process that exits before
/// that lost the events without a trace; the next generation does not
/// raise them again, a failed renewal least of all.
///
/// On `tracker`, so [`drain_for_exit`] waits for the sends. What is not
/// sent within [`HELD_ALERTS_EXIT_TIMEOUT`] is counted on
/// `lorica_notifier_events_dropped_total{reason="exit"}` and logged.
fn spawn_held_alerts_flush_at_exit(
    alert_sender: &lorica_notify::AlertSender,
    dispatcher: Arc<Mutex<lorica_notify::NotifyDispatcher>>,
    log_store: lorica_api::server::LogStoreSlot,
    tracker: &tokio_util::task::TaskTracker,
) {
    let ledger = alert_sender.ledger().clone();
    tracker.spawn(async move {
        lorica_api::shutdown::token().cancelled().await;
        dispatch_held_alerts_at_exit(&ledger, &dispatcher, &log_store, HELD_ALERTS_EXIT_TIMEOUT)
            .await;
    });
}

/// The body of [`spawn_held_alerts_flush_at_exit`], once the shutdown
/// has begun: returns how many held events were not sent in `budget`.
async fn dispatch_held_alerts_at_exit(
    ledger: &lorica_notify::AlertLedger,
    dispatcher: &Mutex<lorica_notify::NotifyDispatcher>,
    log_store: &lorica_api::server::LogStoreSlot,
    budget: Duration,
) -> u64 {
    let mut unsent: std::collections::VecDeque<lorica_notify::AlertEvent> =
        ledger.close_digests().into();
    let sent = tokio::time::timeout(budget, async {
        while let Some(event) = unsent.front() {
            let outcome = dispatcher.lock().await.dispatch(event).await;
            ledger.record_delivery(&event.alert_type, outcome);
            if let Some(event) = unsent.pop_front() {
                persist_notification(log_store, event).await;
            }
        }
    })
    .await;
    if sent.is_ok() {
        return 0;
    }
    let lost: u64 = unsent.iter().map(lorica_notify::digest::events_in).sum();
    warn!(
        events = lost,
        "certificate alerts held for a digest were not sent before the exit"
    );
    lorica_api::metrics::inc_notifier_events_dropped(NotifierDropReason::Exit, lost);
    lost
}

/// Persist one dispatched alert to the log store, when one is open.
///
/// Both calls are sync rusqlite under `parking_lot::Mutex<Connection>`;
/// running them inline would block the alert dispatcher's async reactor
/// (audit H-7). Off-load both to one `spawn_blocking` so the mutex
/// acquisition + the SELECT COUNT(*) + DELETE pair happen on the
/// blocking pool, and surface retention failures via the
/// notifier-events-dropped metric rather than leaving the table
/// unbounded if DELETE ever failed.
async fn persist_notification(
    log_store: &lorica_api::server::LogStoreSlot,
    event: lorica_notify::AlertEvent,
) {
    let Some(store) = log_store.store() else {
        return;
    };
    let blocking_outcome = tokio::task::spawn_blocking(move || {
        let insert = store.insert_notification_event(&event);
        let retention = store.enforce_notification_retention(500);
        (insert, retention)
    })
    .await;
    match blocking_outcome {
        Ok((insert, retention)) => {
            if let Err(e) = insert {
                tracing::warn!(error = %e, "failed to persist notification event");
                lorica_api::metrics::inc_notifier_events_dropped(
                    NotifierDropReason::PersistFailed,
                    1,
                );
            }
            if let Err(e) = retention {
                tracing::warn!(error = %e, "notification retention enforcement failed");
                lorica_api::metrics::inc_notifier_events_dropped(
                    NotifierDropReason::RetentionFailed,
                    1,
                );
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "notification persistence task join failed");
            lorica_api::metrics::inc_notifier_events_dropped(NotifierDropReason::JoinFailed, 1);
        }
    }
}

/// The dispatcher `alert_sender`'s events go through, built from the
/// stored notification channels, with the sender holding its
/// certificate alerts to that dispatcher's own rate limit
/// (`lorica_notify::digest`): one built on a different limit would hold
/// them to a budget the channels do not have.
fn alert_dispatcher_for(
    store: &lorica_config::ConfigStore,
    alert_sender: &lorica_notify::AlertSender,
) -> lorica_notify::NotifyDispatcher {
    let dispatcher = build_notify_dispatcher(store);
    alert_sender.follow_rate_limit_of(&dispatcher);
    dispatcher
}

/// Build a NotifyDispatcher from database notification configs.
pub(crate) fn build_notify_dispatcher(
    store: &lorica_config::ConfigStore,
) -> lorica_notify::NotifyDispatcher {
    let mut dispatcher = lorica_notify::NotifyDispatcher::new();
    if let Ok(configs) = store.list_notification_configs() {
        register_notify_channels(&mut dispatcher, configs);
    }
    dispatcher
}

/// Apply the stored notification channels to the live dispatcher, in
/// place, on a configuration change.
///
/// In place rather than by swapping in a new dispatcher: the history
/// ring is aliased by `AppState` (the in-memory fallback of the
/// notification history endpoint) and the per-channel rate-limit
/// budgets live in the dispatcher, so a fresh one would orphan the
/// first and reset the second on every save. The store lock is
/// released before the dispatcher lock is taken, because the alert
/// bridge holds the dispatcher lock across network sends. A store
/// that cannot be read keeps the current channels.
///
/// What a channel's sends achieved (`lorica_notify::deliveries`) is
/// forgotten here for each channel whose endpoint or credentials
/// changed, or which is gone, on every node and whatever made the
/// change: the save on this node or a replicated one. Under the
/// dispatcher lock, after the new channels are in, so no send made
/// with the previous configuration can record after the clear.
pub(crate) async fn reload_notify_dispatcher(
    store: &Arc<Mutex<ConfigStore>>,
    dispatcher: &Mutex<lorica_notify::NotifyDispatcher>,
) {
    let listed = store.lock().await.list_notification_configs();
    let configs = match listed {
        Ok(configs) => configs,
        Err(e) => {
            warn!(error = %e, "failed to read notification channels; the current ones stay");
            return;
        }
    };
    let mut dispatcher = dispatcher.lock().await;
    let before = dispatcher.channel_endpoints();
    dispatcher.clear_channels();
    register_notify_channels(&mut dispatcher, configs);
    let after = dispatcher.channel_endpoints();
    for (id, endpoint) in &before {
        if after.get(id) != Some(endpoint) {
            lorica_notify::deliveries::ledger().forget(id);
        }
    }
}

/// Add each stored channel to `dispatcher`. A channel whose stored
/// config does not deserialise for its kind is left out with a warning
/// naming it: silently, its alerts would never be sent and nothing would
/// say why.
fn register_notify_channels(
    dispatcher: &mut lorica_notify::NotifyDispatcher,
    configs: Vec<lorica_config::models::NotificationConfig>,
) {
    use lorica_config::models::NotificationChannel;
    use lorica_notify::channels::{EmailConfig, WebhookConfig};
    for nc in configs {
        let config_json = &nc.config;
        let refused = match nc.channel {
            NotificationChannel::Email => match serde_json::from_str::<EmailConfig>(config_json) {
                Ok(cfg) => {
                    dispatcher.add_email_channel(nc.id, cfg, nc.alert_types, nc.enabled);
                    continue;
                }
                Err(e) => e,
            },
            NotificationChannel::Webhook => {
                match serde_json::from_str::<WebhookConfig>(config_json) {
                    Ok(cfg) => {
                        dispatcher.add_webhook_channel(nc.id, cfg, nc.alert_types, nc.enabled);
                        continue;
                    }
                    Err(e) => e,
                }
            }
            NotificationChannel::Slack => {
                match serde_json::from_str::<WebhookConfig>(config_json) {
                    Ok(cfg) => {
                        dispatcher.add_slack_channel(nc.id, cfg, nc.alert_types, nc.enabled);
                        continue;
                    }
                    Err(e) => e,
                }
            }
        };
        // The error's class and position, not its message: serde quotes
        // the offending value in it, and a channel config holds secrets
        // (an SMTP password, a webhook token in a URL).
        warn!(
            channel_id = %nc.id,
            channel = ?nc.channel,
            error_class = ?refused.classify(),
            line = refused.line(),
            column = refused.column(),
            "notification channel left out: its stored config does not parse, no alert goes to it"
        );
    }
}

/// Try to initialise the OpenTelemetry exporter from persisted
/// `GlobalSettings`. No-op when the `otel` Cargo feature is off, the
/// settings row cannot be read, or `otlp_endpoint` is unset / blank.
///
/// Must be called from inside a Tokio runtime - the OTLP batch
/// exporter spawns a background flush task. `role` is a free-form
/// label (`"supervisor"`, `"worker"`, `"single-process"`) included in
/// the startup log line so multi-process installs can tell which
/// component finished tracing init.
///
/// Errors are logged at `warn!` and swallowed: observability is not
/// a critical path, so a misconfigured endpoint never blocks startup.
pub(crate) async fn try_init_otel_from_settings(
    store: &Arc<Mutex<lorica_config::ConfigStore>>,
    role: &str,
) {
    let s = store.lock().await;
    let gs = match s.get_global_settings() {
        Ok(gs) => gs,
        Err(e) => {
            warn!(error = %e, "failed to read global settings for OTel init");
            return;
        }
    };
    drop(s);

    let Some(endpoint) = gs.otlp_endpoint.as_ref().filter(|e| !e.trim().is_empty()) else {
        return;
    };

    let otel_cfg = lorica::otel::OtelConfig {
        endpoint: endpoint.clone(),
        protocol: lorica::otel::OtlpProtocol::from_settings(&gs.otlp_protocol),
        service_name: gs.otlp_service_name.clone(),
        sampling_ratio: gs.otlp_sampling_ratio,
    };
    match lorica::otel::init(&otel_cfg) {
        Ok(()) => info!(
            role = role,
            endpoint = %otel_cfg.endpoint,
            protocol = otel_cfg.protocol.as_str(),
            service_name = %otel_cfg.service_name,
            sampling_ratio = otel_cfg.sampling_ratio,
            "OpenTelemetry tracing enabled"
        ),
        Err(e) => warn!(
            role = role,
            error = %e,
            "OpenTelemetry init failed; tracing disabled (startup continues)"
        ),
    }
}

/// Install the process's seccomp filter (Story 12.13,
/// [`lorica_worker::seccomp`]), first thing in `main` while the process
/// is single-threaded. A failure ends the process with a line on stderr,
/// logging not being up yet: under the unit's `CAP_NET_RAW` it would
/// otherwise run able to open raw sockets. A kernel without seccomp
/// filters is not a failure: the process runs unfiltered, as on an
/// architecture the filter is not written for, and says so once logging
/// is up.
pub(crate) fn install_seccomp_filter() -> lorica_worker::seccomp::ProcessFilter {
    lorica_worker::seccomp::install_process_filter().unwrap_or_else(|e| {
        eprintln!("lorica: refusing to start, the seccomp filter could not be installed: {e}");
        std::process::exit(1)
    })
}

/// Log what [`install_seccomp_filter`] did, once logging is up.
pub(crate) fn log_seccomp_filter(filter: lorica_worker::seccomp::ProcessFilter, role: &str) {
    use lorica_worker::seccomp::ProcessFilter;
    match filter {
        ProcessFilter::Installed { stacked_filters } => info!(
            role,
            stacked_filters,
            "seccomp filter installed: raw sockets, packet sockets, io_uring, SO_MARK and SO_BINDTODEVICE refused"
        ),
        ProcessFilter::Unsupported { arch } => warn!(
            role,
            arch,
            "no seccomp filter for this architecture: the process can open raw sockets if it holds CAP_NET_RAW"
        ),
        ProcessFilter::NoKernelSupport => warn!(
            role,
            "the kernel offers no seccomp filter (PR_SET_SECCOMP refused with EINVAL): the process runs unfiltered and can open raw sockets if it holds CAP_NET_RAW"
        ),
    }
}

/// Restrict private key file permissions to owner-only read.
pub(crate) fn restrict_key_permissions(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        warn!(error = %e, path = %path.display(), "failed to restrict key file permissions");
        return false;
    }
    true
}

/// What [`spawn_cluster_runtime`] hands back to a startup mode.
pub(crate) struct ClusterStartup {
    /// The control plane, when `--cluster-listen` is set.
    pub plane: Option<cluster_plane::ClusterPlane>,
    /// The follower, when this node holds a fleet identity.
    pub follower: Option<cluster_follower::FollowerPlane>,
    /// The role handed to `AppState`.
    pub runtime: lorica_fleet::ClusterRuntime,
}

/// Start the fleet role shared by both startup modes (Stories
/// 9.2/9.3): the control-plane listeners and registry, opt-in via
/// `--cluster-listen`, or the follower dialer when this node holds a
/// fleet identity. Registers the Prometheus bridge. A bad bind, a
/// missing CA, or a node that is both is fatal: the operator asked
/// for a role, running without it is the wrong failure mode. The only
/// mode-specific input is the inherited operational socket inside
/// `opts`.
///
/// `listener_ports` are the ports this process's own listeners hold
/// outside the cluster plane, which a follower reports to its control
/// plane. A follower runs no cluster plane, so for it they are the whole
/// process's reserved ports. `stream_plane` is this process's stream
/// plane, which a follower reports in its heartbeat (Story 12.2 D-i).
pub(crate) async fn spawn_cluster_runtime(
    opts: cluster_plane::ClusterPlaneOptions,
    listener_ports: crate::cli::ReservedPorts,
    stream_plane: lorica_api::stream_budget::StreamPlaneState,
    store: &Arc<Mutex<ConfigStore>>,
    bans: cluster_follower::BanApplier,
) -> ClusterStartup {
    let drain_logs = opts.log_store.clone();
    let drain_traffic = opts.traffic_history.clone();
    let bans_for_drain = bans.clone();
    // Both roles need these; `opts` is consumed by the control-plane
    // path, so take the copies the follower needs first.
    let follower_reload = opts.config_reload.clone();
    let follower_alerts = opts.alert_sender.clone();
    let follower_data_dir = opts.data_dir.clone();
    let follower_log_store = opts.log_store.clone();
    let plane = match cluster_plane::spawn_cluster_plane(opts, store).await {
        Ok(Some(plane)) => {
            lorica_api::metrics::install_cluster_plane_stats(
                Arc::clone(&plane.operational_stats),
                Arc::clone(&plane.enrollment_stats),
            );
            // Story 9.4 AC #14: the per-node applied generation is read
            // from the live sessions at every scrape.
            lorica_api::metrics::install_cluster_registry(Arc::clone(&plane.control.sessions));
            Some(plane)
        }
        Ok(None) => None,
        Err(e) => {
            error!(error = %e, "cluster plane failed to start");
            std::process::exit(1);
        }
    };
    let follower = match cluster_follower::spawn_follower(
        cluster_follower::FollowerOptions {
            is_control_plane: plane.is_some(),
            config_reload: follower_reload,
            alert_sender: follower_alerts,
            bans,
            data_dir: follower_data_dir,
            log_store: follower_log_store,
            reserved_ports: listener_ports,
            stream_plane,
        },
        store,
    )
    .await
    {
        Ok(follower) => follower,
        Err(e) => {
            error!(error = %e, "cluster follower failed to start");
            std::process::exit(1);
        }
    };
    // Story 9.6 AC #5/#7: the follower's telemetry drain. It rides
    // the same connection the dialer owns and reads the shared log
    // store by cursor, so it starts here, once the follower exists,
    // and only on a node that actually has a control plane to report
    // to.
    if let Some(follower) = &follower {
        let drain = telemetry_drain::spawn_telemetry_drain(
            Arc::clone(&follower.runtime),
            drain_logs,
            drain_traffic,
            Arc::clone(store),
            bans_for_drain,
        );
        follower.watch(drain);
    }
    let runtime = match (&plane, &follower) {
        (Some(plane), _) => {
            // One runtime handle shared by the API and the binary's
            // replication tasks, so the drift bookkeeping the report
            // reads is the same one the alert loop advances.
            lorica_fleet::ClusterRuntime::ControlPlane(Arc::clone(&plane.runtime))
        }
        (None, Some(follower)) => {
            lorica_fleet::ClusterRuntime::Follower(Arc::clone(&follower.runtime))
        }
        (None, None) => lorica_fleet::ClusterRuntime::Standalone,
    };
    ClusterStartup {
        plane,
        follower,
        runtime,
    }
}

/// Inspect `encryption.key` before promoting it to the identity root
/// of a fleet (`lorica cluster init`), then tighten it to 0600.
///
/// Returns `Err` when the file is owned by a different uid than this
/// process (a key someone else controls must not become the fleet
/// root), `Ok(Some(warning))` when the file WAS readable beyond its
/// owner before being tightened (the key may already have leaked and
/// the operator must decide), and `Ok(None)` when it was already
/// private. The process uid is read from `/proc/self`, which the
/// kernel owns by the effective uid, so no libc binding is needed.
pub(crate) fn check_key_file_before_promotion(
    path: &std::path::Path,
) -> Result<Option<String>, String> {
    use std::os::unix::fs::MetadataExt;
    let meta =
        std::fs::metadata(path).map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
    let process_uid = std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .map_err(|e| format!("cannot determine the process uid from /proc/self: {e}"))?;
    if meta.uid() != process_uid {
        return Err(format!(
            "{} is owned by uid {} but this process runs as uid {}; the fleet identity root \
             must be owned by the service user",
            path.display(),
            meta.uid(),
            process_uid
        ));
    }
    let mode = meta.mode() & 0o777;
    let exposure = (mode & 0o077 != 0).then(|| {
        format!(
            "{} was mode {:04o} (readable beyond its owner) before being tightened to 0600; \
             treat the key as possibly exposed and consider `lorica rotate-key` before \
             clustering",
            path.display(),
            mode
        )
    });
    if !restrict_key_permissions(path) {
        return Err(format!("cannot restrict {} to mode 0600", path.display()));
    }
    Ok(exposure)
}

/// Persist the first-run admin password to a 0600 file under the data
/// directory and return its path.
///
/// The bootstrap credential must not reach stdout, because systemd runs
/// the service with `StandardOutput=journal`: the password would then
/// persist in `/var/log/journal`, readable by the `systemd-journal`
/// group long after the one-time login. Writing it to a service-owned
/// file with mode 0600 keeps it off the journal (audit M, CWE-532).
/// `must_change_password=true` still forces rotation on first login,
/// after which the operator deletes the file.
pub(crate) fn persist_initial_password(
    data_dir: &std::path::Path,
    password: &str,
) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let path = data_dir.join("initial-admin-password");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)?;
    // `mode` only applies on creation; force 0600 in case the file
    // pre-existed (a previous run that crashed after writing it).
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    writeln!(file, "{password}")?;
    Ok(path)
}

pub(crate) async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};

    let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");

    tokio::select! {
        _ = sigterm.recv() => {
            warn!("Received SIGTERM");
        }
        _ = sigint.recv() => {
            warn!("Received SIGINT");
        }
    }
    // Here rather than at each caller, so no mode can forget it: the
    // periodic loops (log-store retry and watch, prunes, certificate
    // checks) stop as the stop starts.
    lorica_api::shutdown::begin();
}

/// How long the exit path waits at most for the tracked background
/// tasks. A backstop: the wait ends as soon as the work in flight is
/// done, since every periodic loop on the tracker ends on the shutdown
/// signal (`lorica_api::shutdown`).
pub(crate) const BACKGROUND_TASK_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the exit path waits for cluster units in flight
/// (`lorica_fleet::runtime::detached`): a unit between its
/// commit and its audit row finishes instead of being cut when the
/// runtime drops.
pub(crate) const CLUSTER_UNIT_DRAIN_GRACE: Duration = Duration::from_secs(10);

/// What [`drain_for_exit`] managed to wait out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExitDrain {
    /// Every tracked background task ended in time.
    pub(crate) background_tasks: bool,
    /// Every cluster unit in flight ended in time.
    pub(crate) cluster_units: bool,
}

/// Wait out the tracked background tasks and the cluster units in
/// flight, concurrently and each within its own bound, before the
/// process exits. Called once the cluster plane is shut down, so no
/// fleet session can start a new unit while this waits.
///
/// It begins the process's shutdown itself, so the periodic loops on
/// `tracker` end on every exit path, the hot-upgrade drain included,
/// which has no shutdown signal: while they ran, `tracker.wait()` never
/// returned and every exit waited out [`BACKGROUND_TASK_DRAIN_TIMEOUT`].
///
/// The traffic history this process has not written yet goes first: its
/// thread writes on a period and nothing else stops it.
pub(crate) async fn drain_for_exit(tracker: &tokio_util::task::TaskTracker) -> ExitDrain {
    let flush = lorica_api::traffic_history::TrafficHistory::flush_at_exit;
    if let Err(e) = tokio::task::spawn_blocking(flush).await {
        warn!(error = %e, "the last traffic history flush failed");
    }
    lorica_api::shutdown::begin();
    tracker.close();
    let (background_tasks, cluster_units) = tokio::join!(
        async {
            tokio::time::timeout(BACKGROUND_TASK_DRAIN_TIMEOUT, tracker.wait())
                .await
                .is_ok()
        },
        lorica_fleet::runtime::drain_detached(CLUSTER_UNIT_DRAIN_GRACE),
    );
    if !background_tasks {
        warn!("some background tasks did not finish within drain timeout; aborting");
    }
    if !cluster_units {
        warn!(
            "some cluster units did not finish within the shutdown grace; their changes may \
             lack an audit row"
        );
    }
    ExitDrain {
        background_tasks,
        cluster_units,
    }
}

#[cfg(test)]
mod tests {
    use super::{follower_identity, FanInDrainCursors};
    use lorica_config::store::TelemetryCursor;
    use lorica_config::ConfigStore;

    /// Every cursor kind advanced to a distinct value, so a mix-up
    /// between kinds would show.
    fn advance_every_cursor(store: &ConfigStore) {
        for (n, kind) in (1u64..).zip(TelemetryCursor::ALL) {
            store
                .advance_telemetry_cursor(kind, 10 * n)
                .expect("cursor write");
        }
    }

    #[test]
    fn a_standalone_node_counts_no_retention_loss() {
        // No control plane to drain to: whatever the cursors read,
        // retention must not count its deletions as rows the fleet view
        // misses, or a standalone node warns every hour.
        let store = ConfigStore::open_in_memory().expect("test store opens");
        assert_eq!(
            FanInDrainCursors::read(&store),
            FanInDrainCursors::default()
        );
        advance_every_cursor(&store);
        assert_eq!(
            FanInDrainCursors::read(&store),
            FanInDrainCursors::default()
        );
    }

    #[test]
    fn a_follower_counts_retention_loss_against_each_drain_cursor() {
        let store = ConfigStore::open_in_memory().expect("test store opens");
        store
            .set_cluster_identity(&follower_identity())
            .expect("identity write");
        // A follower that has never pushed counts from the oldest row.
        assert_eq!(
            FanInDrainCursors::read(&store),
            FanInDrainCursors {
                access: Some(0),
                waf: Some(0),
                stream: Some(0),
            }
        );
        advance_every_cursor(&store);
        let cursors = FanInDrainCursors::read(&store);
        for (kind, cursor) in [
            (TelemetryCursor::Access, cursors.access),
            (TelemetryCursor::Waf, cursors.waf),
            (TelemetryCursor::Stream, cursors.stream),
        ] {
            let stored = store.telemetry_cursor(kind).expect("cursor read");
            assert_ne!(stored, 0, "test setup: the cursor moved");
            assert_eq!(cursor, Some(stored));
        }
    }

    #[tokio::test]
    async fn the_retention_loop_ends_on_the_shutdown() {
        let shutdown = tokio_util::sync::CancellationToken::new();
        let task = super::spawn_retention_loop(
            lorica_api::server::LogStoreSlot::failed("no log store in this test".to_string()),
            std::sync::Arc::new(tokio::sync::Mutex::new(
                lorica_config::ConfigStore::open_in_memory().expect("test setup: store"),
            )),
            None,
            shutdown.clone(),
        );

        shutdown.cancel();

        tokio::time::timeout(std::time::Duration::from_secs(10), task)
            .await
            .expect("the loop ends on the shutdown")
            .expect("the loop does not panic");
    }

    #[tokio::test]
    async fn the_reload_bridge_waits_for_a_change_and_ends_on_the_shutdown() {
        let shutdown = tokio_util::sync::CancellationToken::new();
        let (changes, mut rx) = tokio::sync::watch::channel(0u64);

        changes.send(1).expect("a receiver");
        assert!(super::next_config_change(&mut rx, &shutdown).await);

        shutdown.cancel();
        changes.send(2).expect("a receiver");
        assert!(
            !super::next_config_change(&mut rx, &shutdown).await,
            "a change pending at the shutdown is not applied"
        );
    }

    /// An ACME certificate of `domain` expiring in `days`, as the store
    /// holds one.
    fn acme_certificate(id: &str, domain: &str, days: i64) -> lorica_config::models::Certificate {
        let now = chrono::Utc::now();
        lorica_config::models::Certificate {
            id: id.to_string(),
            domain: domain.to_string(),
            san_domains: vec![domain.to_string()],
            fingerprint: format!("fp-{id}"),
            cert_pem: "---CERT---".to_string(),
            key_pem: "---KEY---".to_string(),
            issuer: "Test ACME".to_string(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(days),
            is_acme: true,
            acme_auto_renew: true,
            created_at: now - chrono::Duration::days(1),
            acme_method: Some("http01".to_string()),
            acme_dns_provider_id: None,
            adcs_authority_id: None,
            adcs_template: None,
            adcs_template_oid: None,
            adcs_request_id: None,
            acme_contact_email: None,
            issuer_cert_pem: None,
        }
    }

    /// The startup purge removes a superseded ACME certificate nothing
    /// names, and keeps one a stream names, as a terminating
    /// certificate or as its upstream client certificate, exactly as it
    /// keeps one a route names.
    #[tokio::test]
    async fn the_orphan_purge_keeps_a_certificate_a_stream_names() {
        use lorica_config::models::{
            Stream, StreamMatchRule, StreamMatcher, StreamProtocol, StreamTlsMode,
            StreamTlsTerminate, StreamUpstreamTls,
        };

        let store = lorica_config::ConfigStore::open_in_memory().expect("test setup: store");
        // Four certificates of one identity: the newest supersedes the
        // three others.
        for (id, days) in [
            ("terminated", 10),
            ("presented", 20),
            ("orphan", 30),
            ("newest", 80),
        ] {
            store
                .create_certificate(&acme_certificate(id, "mail.example.com", days))
                .expect("test setup: certificate");
        }
        let mut stream = Stream::new(
            "00000000-0000-4000-8000-000000000001".to_string(),
            "smtps".to_string(),
            StreamProtocol::Tcp,
            "0.0.0.0".parse().expect("an address"),
            465,
            465,
            chrono::Utc::now(),
        );
        stream.tls_mode = StreamTlsMode::Terminate;
        stream.match_rules = vec![StreamMatchRule {
            name: "mail".to_string(),
            matcher: StreamMatcher::Tls {
                server_names: vec!["mail.example.com".to_string()],
                alpn: Vec::new(),
            },
        }];
        stream.tls_terminate = Some(StreamTlsTerminate {
            certificate_ids: vec!["terminated".to_string()],
            client_auth: None,
        });
        stream.upstream_tls = Some(StreamUpstreamTls {
            client_certificate_id: Some("presented".to_string()),
            ..StreamUpstreamTls::default()
        });
        store.create_stream(&stream).expect("test setup: stream");

        let store = std::sync::Arc::new(tokio::sync::Mutex::new(store));
        super::purge_superseded_acme_orphans(&store).await;

        let mut kept: Vec<String> = store
            .lock()
            .await
            .list_certificates()
            .expect("certificates")
            .into_iter()
            .map(|c| c.id)
            .collect();
        kept.sort();
        assert_eq!(kept, vec!["newest", "presented", "terminated"]);
    }

    /// Story 9.5 AC #4 / D7 drift gate.
    ///
    /// OCSP stapling is a SERVING concern, not an issuance one: the
    /// loop attaches staples to the resolver the node actually
    /// terminates TLS from. Disabling it on followers would strip
    /// stapling from exactly the nodes serving client traffic, with
    /// no push path to replace it. AC #3 gates the renewal task and
    /// the expiry notifier on `is_follower`; the risk this test
    /// exists for is someone extending that guard by one line.
    ///
    /// The gate is deliberately a source scan rather than a runtime
    /// assertion, because the two call sites are in DIFFERENT
    /// PROCESSES (single-process boot, and each forked worker) and
    /// `supervisor.rs` never calls it at all. There is no single
    /// runtime in which both could be observed.
    #[test]
    fn ocsp_refresh_is_spawned_on_every_role_and_never_gated_on_being_a_follower() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/startup");
        let mut call_sites = Vec::new();

        for file in ["single.rs", "worker.rs"] {
            let src = std::fs::read_to_string(root.join(file))
                .unwrap_or_else(|e| panic!("test setup: {file} reads: {e}"));
            let lines: Vec<&str> = src.lines().collect();
            let calls: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter(|(_, l)| {
                    l.contains("spawn_ocsp_refresh_loop(") && !l.trim_start().starts_with("//")
                })
                .map(|(i, _)| i)
                .collect();
            assert_eq!(
                calls.len(),
                1,
                "{file} must spawn the OCSP refresh loop exactly once; found {} call sites",
                calls.len()
            );

            // Nothing in the enclosing run-up may make this call
            // conditional on the node's cluster role. Twenty lines is
            // well past the top of both call sites' blocks.
            let call = calls[0];
            let from = call.saturating_sub(20);
            for (offset, line) in lines[from..call].iter().enumerate() {
                assert!(
                    !line.contains("is_follower"),
                    "{file}:{}: the OCSP refresh loop must not be gated on the node being a \
                     follower (Story 9.5 AC #4): stapling is a serving concern and a follower \
                     is exactly the node terminating client TLS",
                    from + offset + 1
                );
            }
            call_sites.push(file);
        }

        assert_eq!(call_sites, vec!["single.rs", "worker.rs"]);
    }

    fn webhook_config(id: &str, enabled: bool) -> lorica_config::models::NotificationConfig {
        lorica_config::models::NotificationConfig {
            id: id.to_string(),
            channel: lorica_config::models::NotificationChannel::Webhook,
            enabled,
            config: r#"{"url":"https://hooks.example.com/alerts","auth_header":null}"#.to_string(),
            alert_types: vec!["backend_down".to_string()],
        }
    }

    /// The certificate alerts are held to the limit of the dispatcher
    /// startup builds for them, whatever that limit is.
    #[test]
    fn the_alert_sender_follows_the_dispatchers_rate_limit() {
        let store = lorica_config::ConfigStore::open_in_memory().expect("test setup: config store");
        let alert_sender = lorica_notify::AlertSender::new(4);
        // Off the default first, so the assertion holds only if startup
        // binds the sender, not because both sides start on the default.
        alert_sender.follow_rate_limit_of(&lorica_notify::NotifyDispatcher::with_rate_limit(
            lorica_notify::RateLimitConfig {
                max_per_window: 1,
                window: std::time::Duration::from_secs(1),
            },
        ));
        let dispatcher = super::alert_dispatcher_for(&store, &alert_sender);
        assert_eq!(&alert_sender.digest_rate_limit(), dispatcher.rate_limit());
    }

    /// A sender holding `burst` reminders past the at-once share, as a
    /// large expiry sweep leaves it.
    fn sender_holding(burst: usize) -> lorica_notify::AlertSender {
        let sender = lorica_notify::AlertSender::new(burst * 2);
        for n in 0..burst {
            sender.send(
                lorica_notify::AlertEvent::new(
                    lorica_notify::events::AlertType::CertExpiring,
                    format!("c{n} expires"),
                )
                .with_detail("cert_id", format!("c{n}")),
            );
        }
        sender
    }

    /// What a sweep left held leaves when the shutdown begins, before
    /// its digest window has passed, and nothing is held after it.
    #[tokio::test]
    async fn held_certificate_alerts_are_dispatched_at_exit() {
        let burst = 40;
        let sender = sender_holding(burst);
        let dispatcher = tokio::sync::Mutex::new(lorica_notify::NotifyDispatcher::new());
        let lost = super::dispatch_held_alerts_at_exit(
            sender.ledger(),
            &dispatcher,
            &lorica_api::server::LogStoreSlot::failed("none".to_string()),
            std::time::Duration::from_secs(5),
        )
        .await;
        assert_eq!(lost, 0);
        let history = dispatcher.lock().await.recent_history(10);
        assert_eq!(history.len(), 1, "one digest");
        let rate = lorica_notify::RateLimitConfig::default();
        assert_eq!(
            lorica_notify::digest::events_in(&history[0]),
            (burst - lorica_notify::digest::at_once_per_window(&rate)) as u64
        );
        assert!(
            sender.ledger().close_digests().is_empty(),
            "nothing is held once the exit began"
        );
    }

    /// A channel that does not answer within the exit's budget: what
    /// was not sent is counted, not dropped without a trace.
    #[tokio::test]
    async fn held_alerts_not_sent_in_time_are_counted() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("test setup: bind");
        let port = silent.local_addr().expect("test setup: addr").port();
        let mut dispatcher = lorica_notify::NotifyDispatcher::new();
        dispatcher.add_webhook_channel(
            "silent".into(),
            lorica_notify::channels::WebhookConfig {
                url: format!("http://127.0.0.1:{port}/hook"),
                auth_header: None,
            },
            vec![],
            true,
        );
        let burst = 40;
        let sender = sender_holding(burst);
        let lost = super::dispatch_held_alerts_at_exit(
            sender.ledger(),
            &tokio::sync::Mutex::new(dispatcher),
            &lorica_api::server::LogStoreSlot::failed("none".to_string()),
            std::time::Duration::from_millis(200),
        )
        .await;
        let rate = lorica_notify::RateLimitConfig::default();
        assert_eq!(
            lost,
            (burst - lorica_notify::digest::at_once_per_window(&rate)) as u64
        );
        drop(silent);
    }

    /// The history ring is aliased by `AppState` at boot; a reload that
    /// swapped in a new dispatcher would leave that alias reading a ring
    /// nothing writes to any more.
    #[tokio::test]
    async fn reloading_the_dispatcher_replaces_channels_and_keeps_its_history_ring() {
        use std::sync::Arc;
        let store = Arc::new(tokio::sync::Mutex::new(
            lorica_config::ConfigStore::open_in_memory().expect("test setup: config store"),
        ));
        store
            .lock()
            .await
            .create_notification_config(&webhook_config("nc-old", true))
            .expect("test setup: notification config");
        let dispatcher = {
            let s = store.lock().await;
            tokio::sync::Mutex::new(super::build_notify_dispatcher(&s))
        };
        let history_at_boot = dispatcher.lock().await.history();
        assert_eq!(dispatcher.lock().await.channel_count(), 1);

        {
            let s = store.lock().await;
            s.delete_notification_config("nc-old")
                .expect("test setup: delete");
            s.create_notification_config(&webhook_config("nc-a", true))
                .expect("test setup: notification config");
            s.create_notification_config(&webhook_config("nc-b", false))
                .expect("test setup: notification config");
        }
        super::reload_notify_dispatcher(&store, &dispatcher).await;

        let d = dispatcher.lock().await;
        assert_eq!(
            d.channel_count(),
            2,
            "removed channel gone, both new ones in"
        );
        assert!(
            Arc::ptr_eq(&history_at_boot, &d.history()),
            "the boot-time history alias still points at the live ring"
        );
    }

    /// A reload forgets the delivery record of a channel whose endpoint
    /// changed or that is gone, and keeps the record of one left as it
    /// was, whoever saved the change.
    #[tokio::test]
    async fn a_reload_forgets_the_deliveries_of_the_channels_it_changed() {
        use std::sync::Arc;
        let ledger = lorica_notify::deliveries::ledger();
        let store = Arc::new(tokio::sync::Mutex::new(
            lorica_config::ConfigStore::open_in_memory().expect("test setup: config store"),
        ));
        let ids = ["nc-ledger-kept", "nc-ledger-moved", "nc-ledger-gone"];
        {
            let s = store.lock().await;
            for id in ids {
                s.create_notification_config(&webhook_config(id, true))
                    .expect("test setup: notification config");
            }
        }
        let dispatcher = {
            let s = store.lock().await;
            tokio::sync::Mutex::new(super::build_notify_dispatcher(&s))
        };
        let failed = Err(lorica_notify::deliveries::FailureClass::Timeout);
        for id in ids {
            ledger.record(id, failed, chrono::Utc::now());
        }
        {
            let s = store.lock().await;
            let mut moved = webhook_config("nc-ledger-moved", true);
            moved.config =
                r#"{"url":"https://hooks.example.com/moved","auth_header":null}"#.to_string();
            s.update_notification_config(&moved)
                .expect("test setup: update");
            s.delete_notification_config("nc-ledger-gone")
                .expect("test setup: delete");
        }
        super::reload_notify_dispatcher(&store, &dispatcher).await;

        let failures = |id: &str| ledger.status(id, chrono::Utc::now()).failures_in_window;
        assert_eq!(failures("nc-ledger-kept"), 1, "unchanged, kept");
        assert_eq!(failures("nc-ledger-moved"), 0, "endpoint changed");
        assert_eq!(failures("nc-ledger-gone"), 0, "deleted");
    }

    #[test]
    fn a_channel_whose_config_does_not_parse_is_left_out_and_the_rest_registered() {
        let mut broken = webhook_config("nc-broken", true);
        broken.config = r#"{"endpoint":"https://hooks.example.com/alerts"}"#.to_string();
        let mut dispatcher = lorica_notify::NotifyDispatcher::new();
        super::register_notify_channels(
            &mut dispatcher,
            vec![broken, webhook_config("nc-good", true)],
        );
        assert_eq!(dispatcher.channel_count(), 1);
    }

    /// A webhook whose auth header was saved before the header value
    /// rule (1.11.2) is still registered at boot: the rule holds a
    /// write, never a load, and the channel's sends report the header
    /// the way they always did.
    #[test]
    fn a_channel_whose_auth_header_predates_its_rule_is_registered() {
        let store = lorica_config::ConfigStore::open_in_memory().expect("test setup: config store");
        let mut legacy = webhook_config("nc-legacy", true);
        legacy.config =
            r#"{"url":"https://hooks.example.com/alerts","auth_header":"Bearer a\rb"}"#.to_string();
        store
            .create_notification_config(&legacy)
            .expect("test setup: a channel from before the rule");
        assert_eq!(super::build_notify_dispatcher(&store).channel_count(), 1);
    }

    fn date(y: i32, m: u32, d: u32) -> chrono::NaiveDate {
        chrono::NaiveDate::from_ymd_opt(y, m, d).expect("a calendar date")
    }

    #[test]
    fn a_monthly_sla_purge_runs_every_month_across_a_year_boundary() {
        use super::sla_purge_due;
        // The purge of the last first of the month must not read as
        // today's, which a day-of-month guard did.
        let last = Some(date(2025, 12, 1));
        assert!(sla_purge_due("first_of_month", last, date(2026, 1, 1)));
        assert!(sla_purge_due("first_of_month", None, date(2026, 1, 1)));
        assert!(!sla_purge_due("first_of_month", last, date(2026, 1, 2)));
        assert!(
            !sla_purge_due("first_of_month", Some(date(2026, 1, 1)), date(2026, 1, 1)),
            "once a day"
        );

        let last = Some(date(2026, 1, 15));
        assert!(sla_purge_due("15", last, date(2026, 2, 15)));
        assert!(!sla_purge_due("15", last, date(2026, 2, 14)));
        assert!(!sla_purge_due(
            "15",
            Some(date(2026, 2, 15)),
            date(2026, 2, 15)
        ));
    }

    #[test]
    fn a_daily_sla_purge_runs_once_each_day_and_an_unknown_schedule_never() {
        use super::sla_purge_due;
        assert!(sla_purge_due(
            "daily",
            Some(date(2025, 12, 31)),
            date(2026, 1, 1)
        ));
        assert!(sla_purge_due("daily", None, date(2026, 1, 1)));
        assert!(!sla_purge_due(
            "daily",
            Some(date(2026, 1, 1)),
            date(2026, 1, 1)
        ));
        assert!(!sla_purge_due("weekly", None, date(2026, 1, 1)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_exit_drain_waits_for_a_cluster_unit_in_flight() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let finished = Arc::new(AtomicBool::new(false));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let unit_finished = Arc::clone(&finished);
        let caller = tokio::spawn(lorica_fleet::runtime::detached(
            "exit drain test",
            async move {
                let _ = started_tx.send(());
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                unit_finished.store(true, Ordering::Release);
            },
        ));
        started_rx.await.expect("the unit started");
        // The caller is gone, as a disconnected management client
        // would be; the unit still runs to its end on its own task.
        caller.abort();

        let drained = super::drain_for_exit(&tokio_util::task::TaskTracker::new()).await;

        assert!(drained.cluster_units);
        assert!(drained.background_tasks);
        assert!(
            finished.load(Ordering::Acquire),
            "shutdown returned only after the unit finished"
        );
    }

    /// An idle periodic loop on the tracker no longer holds the exit:
    /// before, `tracker.wait()` never returned while one ran and every
    /// stop waited out the whole `BACKGROUND_TASK_DRAIN_TIMEOUT`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_exit_drain_does_not_wait_on_idle_periodic_loops() {
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::sync::Mutex;

        const IDLE: Duration = Duration::from_secs(3600);
        let tracker = tokio_util::task::TaskTracker::new();
        let store = Arc::new(Mutex::new(
            lorica_config::ConfigStore::open_in_memory().expect("test setup: store"),
        ));
        let (_blocklist_source, follow) =
            tokio::sync::watch::channel(lorica_api::waf::BlocklistSource {
                refresh_interval: IDLE,
                ..lorica_api::waf::BlocklistSource::from_settings(
                    &lorica_config::models::GlobalSettings::default(),
                )
            });
        let blocklist = lorica_api::waf::spawn_blocklist_refresh(
            Arc::new(lorica_waf::WafEngine::new()),
            follow,
            &tracker,
        );
        let sessions = lorica_api::middleware::auth::SessionStore::new(Arc::clone(&store))
            .await
            .with_task_tracker(tracker.clone())
            .spawn_gc(&tracker, IDLE);
        let capture = lorica::capture::spawn_capture_disable_task(
            Arc::clone(lorica::capture::node_budgets()),
            Arc::clone(&store),
            lorica_api::server::LogStoreSlot::default(),
            &tracker,
            IDLE,
        );
        let (reload, _reload_rx) = tokio::sync::watch::channel(0u64);
        let reaper = super::environment_reaper::spawn_environment_reaper(
            Arc::clone(&store),
            lorica_api::server::LogStoreSlot::default(),
            reload,
            &tracker,
            IDLE,
        );
        let proxy = lorica::proxy_wiring::LoricaProxy::new(
            Arc::new(arc_swap::ArcSwap::from_pointee(
                lorica::proxy_wiring::ProxyConfig::default(),
            )),
            Arc::new(lorica_api::logs::LogBuffer::new(16)),
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            Arc::new(lorica_bench::SlaCollector::new()),
        );
        let prunes = [
            proxy.spawn_basic_auth_cache_prune(&tracker, IDLE),
            proxy.spawn_rate_limit_prune(&tracker, IDLE, IDLE),
            proxy.spawn_bot_stash_prune(&tracker),
        ];
        // Every loop is parked on its timer before the stop starts.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let start = std::time::Instant::now();
        let drained = super::drain_for_exit(&tracker).await;

        assert!(drained.background_tasks);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "the exit drain took {:?}",
            start.elapsed()
        );
        for handle in [blocklist, sessions, capture, reaper]
            .into_iter()
            .chain(prunes)
        {
            assert!(handle.is_finished());
        }
    }

    /// Every exit path goes through the drain: `drain_detached` shipped
    /// in 724fa6ec with no caller at all.
    #[test]
    fn every_exit_path_drains_cluster_units() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/startup");
        // Supervisor: the shutdown signal and the hot-upgrade drain.
        for (file, expected) in [("supervisor.rs", 2), ("single.rs", 1)] {
            let src = std::fs::read_to_string(root.join(file))
                .unwrap_or_else(|e| panic!("test setup: {file} reads: {e}"));
            let calls = src
                .lines()
                .filter(|l| l.contains("drain_for_exit(") && !l.trim_start().starts_with("//"))
                .count();
            assert_eq!(calls, expected, "{file}: exit paths calling drain_for_exit");
        }
    }
}

#[cfg(test)]
mod ocsp_refresh_tests {
    use super::{
        failed_fetch_task, publish_staples, CertificateNames, OcspRefresh, PassTally,
        PANIC_MESSAGE_KEPT, WITHDRAWALS_NAMED,
    };
    use lorica_config::error::ConfigError;
    use lorica_config::models::Certificate;
    use lorica_tls::cert_resolver::{CertData, CertResolver, LeafFingerprint, StapleUpdate};
    use lorica_tls::ocsp::{FetchOutcome, Staple, MIN_WAKE_INTERVAL, WITHDRAW_LEAD};
    use lorica_tls::ocsp_verify::{CertStatus, VerifiedResponse};
    use std::collections::HashMap;
    use std::time::{Duration, SystemTime};

    const HOUR: Duration = Duration::from_secs(60 * 60);

    /// A self-signed certificate for `domain`: what the resolver loads,
    /// and the stored row `id` that names it.
    fn certificate(id: &str, domain: &str) -> (CertData, Certificate, LeafFingerprint) {
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        let cert = rcgen::CertificateParams::new(vec![domain.to_string()])
            .expect("test setup: params")
            .self_signed(&key)
            .expect("test setup: certificate");
        let leaf = LeafFingerprint::of_pem(&cert.pem()).expect("test setup: a leaf");
        let data = CertData {
            domain: domain.to_string(),
            san_domains: Vec::new(),
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            not_after_epoch: 4_102_444_800,
            ocsp_response: None,
        };
        let at = chrono::Utc::now();
        let row = Certificate {
            id: id.to_string(),
            domain: domain.to_string(),
            san_domains: Vec::new(),
            fingerprint: String::new(),
            cert_pem: cert.pem(),
            key_pem: String::new(),
            issuer: String::new(),
            not_before: at,
            not_after: at,
            is_acme: false,
            acme_auto_renew: false,
            created_at: at,
            acme_method: None,
            acme_dns_provider_id: None,
            adcs_authority_id: None,
            adcs_template: None,
            adcs_template_oid: None,
            adcs_request_id: None,
            acme_contact_email: None,
            issuer_cert_pem: None,
        };
        (data, row, leaf)
    }

    /// A resolver serving a self-signed certificate for `domain`,
    /// stapled.
    fn stapled_resolver(domain: &str) -> (CertResolver, LeafFingerprint) {
        let (data, _, leaf) = certificate("stapled", domain);
        let resolver = CertResolver::new();
        resolver.reload(vec![data]).expect("test setup: loads");
        resolver.refresh_staples(&HashMap::from([(leaf, StapleUpdate::Staple(vec![0xAA]))]));
        assert_eq!(resolver.loaded_leaves().get(&leaf), Some(&true));
        (resolver, leaf)
    }

    /// A good staple fetched at `at`, valid an hour from then.
    fn valid_an_hour_from(at: SystemTime) -> FetchOutcome {
        FetchOutcome::Good(Staple {
            der: vec![0xAA],
            verified: VerifiedResponse {
                status: CertStatus::Good,
                this_update: at,
                next_update: Some(at + HOUR),
                signer_not_after: None,
            },
        })
    }

    /// A fetch whose responder is down.
    async fn responder_down(_copies: Vec<Certificate>) -> FetchOutcome {
        FetchOutcome::Failed("test: the responder is down".to_string())
    }

    /// `refresh`, as it stands after stapling `leaf` at `fetched_at`.
    fn stapled_at(refresh: &mut OcspRefresh, leaf: LeafFingerprint, fetched_at: SystemTime) {
        refresh.schedule.plan([(leaf, false)], fetched_at);
        refresh
            .schedule
            .record(leaf, valid_an_hour_from(fetched_at), fetched_at);
    }

    fn unreadable() -> lorica_config::Result<Vec<Certificate>> {
        Err(ConfigError::Malformed("test: a corrupt row".to_string()))
    }

    // The withdrawal rests on the schedule and the clock alone: a store
    // that fails to list, or holds its lock long, keeps no expiring
    // staple served.
    #[tokio::test]
    async fn a_staple_due_for_withdrawal_goes_before_the_store_is_read() {
        let (resolver, leaf) = stapled_resolver("stapled.example.com");
        let mut refresh = OcspRefresh::default();
        stapled_at(&mut refresh, leaf, SystemTime::now() - 2 * HOUR);
        refresh
            .pass(
                &resolver,
                async {
                    assert_eq!(
                        resolver.loaded_leaves().get(&leaf),
                        Some(&false),
                        "withdrawn before the store is read"
                    );
                    unreadable()
                },
                responder_down,
            )
            .await;
        assert_eq!(resolver.loaded_leaves().get(&leaf), Some(&false));
    }

    // A certificate the resolver still serves, stapled, that no served
    // row names any more (a route removed, the reload pending or
    // failing): its staple stays until it is due to go, and goes then;
    // the loop does not retry it every minute meanwhile.
    #[tokio::test]
    async fn a_staple_whose_row_is_gone_is_still_withdrawn_in_time() {
        let (resolver, leaf) = stapled_resolver("unlisted.example.com");
        let mut refresh = OcspRefresh::default();
        let fetched_at: SystemTime = SystemTime::now() - Duration::from_secs(40 * 60);
        stapled_at(&mut refresh, leaf, fetched_at);
        refresh
            .pass(&resolver, async { Ok(Vec::new()) }, responder_down)
            .await;
        assert_eq!(
            resolver.loaded_leaves().get(&leaf),
            Some(&true),
            "still current"
        );
        assert!(refresh.schedule.wait(SystemTime::now()) > lorica_tls::ocsp::MIN_WAKE_INTERVAL);
        assert_eq!(
            refresh.schedule.withdraw_expiring(fetched_at + HOUR),
            vec![leaf]
        );
    }

    // A staple the resolver serves that the schedule does not know the
    // age of: one carried over a reload after the schedule had let it
    // go. It is withdrawn at once.
    #[tokio::test]
    async fn a_staple_the_schedule_does_not_know_is_withdrawn() {
        let (resolver, leaf) = stapled_resolver("carried.example.com");
        let mut refresh = OcspRefresh::default();
        let tally: PassTally = refresh
            .pass(&resolver, async { Ok(Vec::new()) }, responder_down)
            .await;
        assert_eq!(resolver.loaded_leaves().get(&leaf), Some(&false));
        assert_eq!(
            tally.named,
            vec![CertificateNames {
                certificates: Vec::new(),
                domains: ["carried.example.com".to_string()].into(),
            }],
            "named by the names the resolver serves it under"
        );
    }

    // A domain whose certificate is no longer served leaves the
    // freshness map, and so the gauge.
    #[tokio::test]
    async fn the_freshness_of_a_domain_no_longer_served_is_forgotten() {
        let resolver = CertResolver::new();
        let mut refresh = OcspRefresh::default();
        refresh
            .last_ok
            .insert("gone.example.com".to_string(), std::time::Instant::now());
        refresh
            .pass(&resolver, async { Ok(Vec::new()) }, responder_down)
            .await;
        assert!(refresh.last_ok.is_empty());
    }

    // A fetch that panics is a failed fetch, retried: the pass goes on
    // with the other fetches, and the loop outlives it.
    #[tokio::test]
    async fn a_fetch_that_panics_is_a_failed_fetch() {
        let (panics_data, panics_row, panics) = certificate("a", "panics.example.com");
        let (fine_data, fine_row, fine) = certificate("b", "fine.example.com");
        let resolver = CertResolver::new();
        resolver
            .reload(vec![panics_data, fine_data])
            .expect("test setup: loads");
        let rows: Vec<Certificate> = vec![panics_row, fine_row];
        let fetch = |copies: Vec<Certificate>| async move {
            if copies.iter().any(|c| c.domain == "panics.example.com") {
                panic!("test: a fetch that panics");
            }
            valid_an_hour_from(SystemTime::now())
        };
        let mut refresh = OcspRefresh::default();
        let tally: PassTally = refresh
            .pass(&resolver, async { Ok(rows.clone()) }, fetch)
            .await;
        assert_eq!(
            tally,
            PassTally {
                refreshed: 1,
                withdrawn: 0,
                named: Vec::new(),
                unnamed: 0,
            },
            "one line for the pass, counting the staple"
        );
        let loaded: HashMap<LeafFingerprint, bool> = resolver.loaded_leaves();
        assert_eq!(loaded.get(&fine), Some(&true), "the other fetch is stapled");
        assert_eq!(loaded.get(&panics), Some(&false));
        assert_eq!(
            refresh.schedule.wait(SystemTime::now()),
            MIN_WAKE_INTERVAL,
            "retried like any failed fetch"
        );
        refresh
            .pass(&resolver, async { Ok(rows.clone()) }, fetch)
            .await;
    }

    // A staple fetched early in a long pass is served at once, not at
    // the end of the pass: the staple it replaces is no longer timed by
    // the schedule, and a revoked status must not wait either. The other
    // fetch, still running, sees it served.
    #[tokio::test]
    async fn a_fetched_staple_is_served_before_the_pass_ends() {
        let (quick_data, quick_row, quick) = certificate("a", "quick.example.com");
        let (slow_data, slow_row, _) = certificate("b", "slow.example.com");
        let resolver = std::sync::Arc::new(CertResolver::new());
        resolver
            .reload(vec![quick_data, slow_data])
            .expect("test setup: loads");
        let rows: Vec<Certificate> = vec![quick_row, slow_row];
        let served_mid_pass = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fetch = {
            let resolver = std::sync::Arc::clone(&resolver);
            let served_mid_pass = std::sync::Arc::clone(&served_mid_pass);
            move |copies: Vec<Certificate>| {
                let resolver = std::sync::Arc::clone(&resolver);
                let served_mid_pass = std::sync::Arc::clone(&served_mid_pass);
                async move {
                    if copies.iter().any(|c| c.domain == "quick.example.com") {
                        return valid_an_hour_from(SystemTime::now());
                    }
                    for _ in 0..200 {
                        if resolver.loaded_leaves().get(&quick) == Some(&true) {
                            served_mid_pass.store(true, std::sync::atomic::Ordering::SeqCst);
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    FetchOutcome::Failed("test: the slow responder timed out".to_string())
                }
            }
        };
        let mut refresh = OcspRefresh::default();
        refresh
            .pass(&resolver, async { Ok(rows.clone()) }, fetch)
            .await;
        assert!(served_mid_pass.load(std::sync::atomic::Ordering::SeqCst));
    }

    // A staple that falls due while the pass waits on the store lock is
    // withdrawn when it falls due, before the wait ends, however long the
    // wait; and the pass ends cleanly when the read then fails.
    #[tokio::test]
    async fn a_staple_due_while_the_store_is_awaited_goes_on_time() {
        let (resolver, leaf) = stapled_resolver("waited.example.com");
        let mut refresh = OcspRefresh::default();
        let now: SystemTime = SystemTime::now();
        let wait_for_the_store: Duration = Duration::from_millis(600);
        refresh.schedule.plan([(leaf, false)], now);
        refresh.schedule.record(
            leaf,
            FetchOutcome::Good(Staple {
                der: vec![0xAA],
                verified: VerifiedResponse {
                    status: CertStatus::Good,
                    this_update: now,
                    next_update: Some(now + WITHDRAW_LEAD + wait_for_the_store / 2),
                    signer_not_after: None,
                },
            }),
            now,
        );
        let tally: PassTally = refresh
            .pass(
                &resolver,
                async {
                    assert_eq!(
                        resolver.loaded_leaves().get(&leaf),
                        Some(&true),
                        "test setup: not due when the pass starts"
                    );
                    tokio::time::sleep(wait_for_the_store).await;
                    assert_eq!(
                        resolver.loaded_leaves().get(&leaf),
                        Some(&false),
                        "withdrawn while the store is awaited"
                    );
                    unreadable()
                },
                responder_down,
            )
            .await;
        assert_eq!(
            tally,
            PassTally {
                refreshed: 0,
                withdrawn: 1,
                named: vec![CertificateNames {
                    certificates: Vec::new(),
                    domains: ["waited.example.com".to_string()].into(),
                }],
                unnamed: 0,
            },
            "named by the resolver: no read ever found its row"
        );
        assert_eq!(resolver.loaded_leaves().get(&leaf), Some(&false));
    }

    async fn out_of_bounds_at(index: usize) -> FetchOutcome {
        let bytes: [u8; 3] = [0; 3];
        let index: usize = std::hint::black_box(index);
        FetchOutcome::Failed(format!("test: {}", bytes[index]))
    }

    // Two panics whose messages differ in their first bytes, as an index
    // out of bounds does with the index it names: the same reason, so the
    // schedule warns once; each message is kept for the log. A cancelled
    // fetch is not reported as a panic.
    #[tokio::test]
    async fn a_fetch_that_panics_at_every_retry_is_one_repeated_failure() {
        let (first, first_message) = failed_fetch_task(
            tokio::spawn(out_of_bounds_at(5))
                .await
                .expect_err("it panics"),
        );
        let (second, second_message) = failed_fetch_task(
            tokio::spawn(out_of_bounds_at(7))
                .await
                .expect_err("it panics"),
        );
        assert_eq!(first, second);
        assert_eq!(
            first,
            FetchOutcome::Failed("the fetch panicked".to_string())
        );
        let (first_message, second_message) = (
            first_message.expect("a message"),
            second_message.expect("a message"),
        );
        assert_ne!(first_message, second_message, "logged as they are");
        assert!(first_message.contains("index is 5"), "{first_message}");

        let leaf: LeafFingerprint = LeafFingerprint::of_der(b"a leaf");
        let mut schedule = lorica_tls::ocsp::StapleSchedule::new();
        let now: SystemTime = SystemTime::now();
        schedule.plan([(leaf, false)], now);
        assert!(matches!(
            schedule.record(leaf, first, now),
            lorica_tls::ocsp::Recorded::Failed { warn: true, .. }
        ));
        assert!(matches!(
            schedule.record(leaf, second, now + MIN_WAKE_INTERVAL),
            lorica_tls::ocsp::Recorded::Failed { warn: false, .. }
        ));

        let pending = tokio::spawn(std::future::pending::<FetchOutcome>());
        pending.abort();
        let (cancelled, message) = failed_fetch_task(pending.await.expect_err("aborted"));
        assert_eq!(
            cancelled,
            FetchOutcome::Failed("the fetch was cancelled".to_string())
        );
        assert_eq!(message, None);
    }

    async fn a_long_panic() -> FetchOutcome {
        let message: String = format!(
            "{}\u{e9} and what the responder sent\nand a second line",
            "x".repeat(PANIC_MESSAGE_KEPT - 1)
        );
        panic!("{message}")
    }

    // A panic message that goes on, over lines, to quote what the
    // responder sent: the log keeps only the start of the first line,
    // bounded, cut on a character boundary.
    #[tokio::test]
    async fn the_message_of_a_fetch_that_panics_is_bounded() {
        let (_, message) =
            failed_fetch_task(tokio::spawn(a_long_panic()).await.expect_err("it panics"));
        let message: String = message.expect("a message");
        assert!(message.len() <= PANIC_MESSAGE_KEPT);
        assert_eq!(
            message,
            "x".repeat(PANIC_MESSAGE_KEPT - 1),
            "cut before the split character"
        );
    }

    // A store that keeps failing the same way warns once, then again when
    // the failure changes or a day has passed, and warns anew after a
    // read that succeeds.
    #[test]
    fn a_failed_store_read_is_warned_about_once_while_it_repeats() {
        let mut refresh = OcspRefresh::default();
        let now: SystemTime = SystemTime::now();
        assert!(refresh.listing_failed("a corrupt row", now));
        assert!(!refresh.listing_failed("a corrupt row", now + MIN_WAKE_INTERVAL));
        assert!(refresh.listing_failed("the disk is full", now + MIN_WAKE_INTERVAL));
        assert!(refresh.listing_failed(
            "the disk is full",
            now + MIN_WAKE_INTERVAL + lorica_tls::ocsp::FAILURE_REWARN_AFTER
        ));
        refresh.listing_warned = None;
        assert!(refresh.listing_failed("the disk is full", now));
    }

    // While the store keeps failing, a certificate without a row brings
    // the loop back UNFETCHABLE_RECHECK after each failed read, not every
    // minute; and a failed pass keeps the warning it gave.
    #[tokio::test]
    async fn a_failing_store_does_not_wake_the_loop_every_minute_for_a_rowless_certificate() {
        let (resolver, leaf) = stapled_resolver("rowless.example.com");
        let mut refresh = OcspRefresh::default();
        let long_ago: SystemTime = SystemTime::now() - 2 * lorica_tls::ocsp::UNFETCHABLE_RECHECK;
        refresh.schedule.set_unfetchable([leaf], long_ago);
        assert_eq!(
            refresh.schedule.wait(SystemTime::now()),
            MIN_WAKE_INTERVAL,
            "test setup: the look for its row is due"
        );
        for _ in 0..2 {
            refresh
                .pass(&resolver, async { unreadable() }, responder_down)
                .await;
        }
        assert!(refresh.schedule.wait(SystemTime::now()) > MIN_WAKE_INTERVAL);
        assert!(refresh.listing_warned.is_some());
        refresh
            .pass(&resolver, async { Ok(Vec::new()) }, responder_down)
            .await;
        assert!(
            refresh.listing_warned.is_none(),
            "a read that succeeds ends it"
        );
    }

    // A staple withdrawn while the pass waits on the store is named by
    // the ids and domains the last read that found its row gave: the
    // store, unread then, cannot name it.
    #[tokio::test]
    async fn a_staple_withdrawn_during_the_store_wait_names_its_certificate() {
        let (data, row, leaf) = certificate("cert-7", "named.example.com");
        let resolver = CertResolver::new();
        resolver.reload(vec![data]).expect("test setup: loads");
        let mut refresh = OcspRefresh::default();
        let short_lived = |_copies: Vec<Certificate>| async {
            let now: SystemTime = SystemTime::now();
            FetchOutcome::Good(Staple {
                der: vec![0xAA],
                verified: VerifiedResponse {
                    status: CertStatus::Good,
                    this_update: now,
                    next_update: Some(now + WITHDRAW_LEAD + Duration::from_millis(400)),
                    signer_not_after: None,
                },
            })
        };
        let rows: Vec<Certificate> = vec![row];
        refresh
            .pass(&resolver, async { Ok(rows.clone()) }, short_lived)
            .await;
        assert_eq!(
            resolver.loaded_leaves().get(&leaf),
            Some(&true),
            "test setup"
        );

        let tally: PassTally = refresh
            .pass(
                &resolver,
                async {
                    tokio::time::sleep(Duration::from_millis(800)).await;
                    unreadable()
                },
                responder_down,
            )
            .await;
        assert_eq!(
            tally.named,
            vec![CertificateNames {
                certificates: vec!["cert-7".to_string()],
                domains: ["named.example.com".to_string()].into(),
            }]
        );
    }

    // A mass withdrawal names a bounded number of certificates, then
    // counts the rest.
    #[tokio::test]
    async fn a_mass_withdrawal_names_a_bounded_number_of_certificates() {
        let certificates: Vec<(CertData, Certificate, LeafFingerprint)> = (0..=WITHDRAWALS_NAMED)
            .map(|n| certificate(&format!("cert-{n}"), &format!("host{n}.example.com")))
            .collect();
        let resolver = CertResolver::new();
        resolver
            .reload(
                certificates
                    .iter()
                    .map(|(data, _, _)| data.clone())
                    .collect(),
            )
            .expect("test setup: loads");
        resolver.refresh_staples(
            &certificates
                .iter()
                .map(|(_, _, leaf)| (*leaf, StapleUpdate::Staple(vec![0xAA])))
                .collect(),
        );
        let mut refresh = OcspRefresh::default();
        let tally: PassTally = refresh
            .pass(&resolver, async { Ok(Vec::new()) }, responder_down)
            .await;
        assert_eq!(tally.withdrawn, certificates.len());
        assert_eq!(tally.named.len(), WITHDRAWALS_NAMED);
        assert_eq!(tally.unnamed, certificates.len() - WITHDRAWALS_NAMED);
    }

    // A store read that fails at boot, before the schedule knows any
    // certificate: the loop comes back UNFETCHABLE_RECHECK later, not
    // REFRESH_PERIOD, and the next read that succeeds fetches.
    #[tokio::test]
    async fn a_store_read_failing_at_boot_is_retried_shortly() {
        let (data, row, leaf) = certificate("boot", "boot.example.com");
        let resolver = CertResolver::new();
        resolver.reload(vec![data]).expect("test setup: loads");
        let mut refresh = OcspRefresh::default();
        refresh
            .pass(&resolver, async { unreadable() }, responder_down)
            .await;
        let wait: Duration = refresh.schedule.wait(SystemTime::now());
        assert!(
            wait <= lorica_tls::ocsp::UNFETCHABLE_RECHECK
                && wait > lorica_tls::ocsp::UNFETCHABLE_RECHECK - MIN_WAKE_INTERVAL,
            "{wait:?}"
        );
        let rows: Vec<Certificate> = vec![row];
        refresh
            .pass(
                &resolver,
                async { Ok(rows.clone()) },
                |_copies: Vec<Certificate>| async { valid_an_hour_from(SystemTime::now()) },
            )
            .await;
        assert_eq!(resolver.loaded_leaves().get(&leaf), Some(&true));
    }

    // Withdrawals spread over the publications of one pass, one per
    // fetch for instance, share the bound: the pass names no more than
    // WITHDRAWALS_NAMED of them and counts the rest.
    #[tokio::test]
    async fn withdrawals_over_many_publications_of_a_pass_share_the_bound() {
        let certificates: Vec<(CertData, Certificate, LeafFingerprint)> = (0..=WITHDRAWALS_NAMED)
            .map(|n| certificate(&format!("cert-{n}"), &format!("host{n}.example.com")))
            .collect();
        let resolver = CertResolver::new();
        resolver
            .reload(
                certificates
                    .iter()
                    .map(|(data, _, _)| data.clone())
                    .collect(),
            )
            .expect("test setup: loads");
        resolver.refresh_staples(
            &certificates
                .iter()
                .map(|(_, _, leaf)| (*leaf, StapleUpdate::Staple(vec![0xAA])))
                .collect(),
        );
        let mut tally = PassTally::default();
        let known: HashMap<LeafFingerprint, CertificateNames> = HashMap::new();
        for (_, _, leaf) in &certificates {
            let mut updates: HashMap<LeafFingerprint, StapleUpdate> =
                HashMap::from([(*leaf, StapleUpdate::Withdraw)]);
            publish_staples(&resolver, &mut updates, &mut tally, &known);
        }
        assert_eq!(tally.withdrawn, certificates.len());
        assert_eq!(tally.named.len(), WITHDRAWALS_NAMED);
        assert_eq!(tally.unnamed, certificates.len() - WITHDRAWALS_NAMED);
    }

    // The names a read found for a certificate go when a reload unloads
    // it: loaded again later, and its staple withdrawn before any read
    // finds its row, it is named by the resolver, not by the rows of
    // that earlier read.
    #[tokio::test]
    async fn the_names_of_a_certificate_a_reload_unloaded_are_forgotten() {
        let (data, row, leaf) = certificate("cert-old", "aged.example.com");
        let resolver = CertResolver::new();
        resolver
            .reload(vec![data.clone()])
            .expect("test setup: loads");
        let mut refresh = OcspRefresh::default();
        let rows: Vec<Certificate> = vec![row];
        refresh
            .pass(&resolver, async { Ok(rows.clone()) }, responder_down)
            .await;
        assert!(refresh.known.contains_key(&leaf), "test setup: named");

        resolver.reload(Vec::new()).expect("test setup: unloads");
        refresh
            .pass(&resolver, async { Ok(Vec::new()) }, responder_down)
            .await;
        assert!(!refresh.known.contains_key(&leaf));

        resolver
            .reload(vec![data])
            .expect("test setup: loads again");
        resolver.refresh_staples(&HashMap::from([(leaf, StapleUpdate::Staple(vec![0xAA]))]));
        let tally: PassTally = refresh
            .pass(&resolver, async { Ok(Vec::new()) }, responder_down)
            .await;
        assert_eq!(resolver.loaded_leaves().get(&leaf), Some(&false));
        assert_eq!(
            tally.named,
            vec![CertificateNames {
                certificates: Vec::new(),
                domains: ["aged.example.com".to_string()].into(),
            }],
            "named by the resolver, not by the row of the earlier read"
        );
    }

    // A read that succeeds without the row of a certificate still loaded
    // keeps the names an earlier read found for it: its withdrawal is
    // named by that row's id, not only by the names the resolver serves.
    #[tokio::test]
    async fn a_read_without_its_row_keeps_the_names_of_a_loaded_certificate() {
        let (data, row, leaf) = certificate("cert-kept", "kept.example.com");
        let resolver = CertResolver::new();
        resolver.reload(vec![data]).expect("test setup: loads");
        let mut refresh = OcspRefresh::default();
        let short_lived = |_copies: Vec<Certificate>| async {
            let now: SystemTime = SystemTime::now();
            FetchOutcome::Good(Staple {
                der: vec![0xAA],
                verified: VerifiedResponse {
                    status: CertStatus::Good,
                    this_update: now,
                    next_update: Some(now + WITHDRAW_LEAD + Duration::from_millis(400)),
                    signer_not_after: None,
                },
            })
        };
        let rows: Vec<Certificate> = vec![row];
        refresh
            .pass(&resolver, async { Ok(rows.clone()) }, short_lived)
            .await;
        let tally: PassTally = refresh
            .pass(&resolver, async { Ok(Vec::new()) }, responder_down)
            .await;
        assert_eq!(
            (tally.withdrawn, resolver.loaded_leaves().get(&leaf)),
            (0, Some(&true)),
            "test setup: the staple is not due yet"
        );

        tokio::time::sleep(Duration::from_millis(800)).await;
        let tally: PassTally = refresh
            .pass(&resolver, async { unreadable() }, responder_down)
            .await;
        assert_eq!(
            tally.named,
            vec![CertificateNames {
                certificates: vec!["cert-kept".to_string()],
                domains: ["kept.example.com".to_string()].into(),
            }],
            "named by the row the first read found"
        );
    }

    // A reload landing while the store is read installs a certificate
    // the listing, taken before it, does not hold: the pass leaves it to
    // the next one rather than report it as served with no stored row.
    #[tokio::test]
    async fn a_certificate_a_reload_installs_during_the_read_is_not_taken_for_rowless() {
        let (old_data, old_row, _) = certificate("cert-old", "old.example.com");
        let (new_data, _, new) = certificate("cert-new", "new.example.com");
        let resolver = CertResolver::new();
        resolver
            .reload(vec![old_data.clone()])
            .expect("test setup: loads");
        let mut refresh = OcspRefresh::default();
        let listed: Vec<Certificate> = vec![old_row];
        refresh
            .pass(
                &resolver,
                async {
                    resolver
                        .reload(vec![old_data, new_data])
                        .expect("test setup: the reload");
                    Ok(listed)
                },
                responder_down,
            )
            .await;
        assert_eq!(
            refresh.schedule.set_unfetchable([new], SystemTime::now()),
            vec![new],
            "not reported as without a row by the pass"
        );
    }
}
