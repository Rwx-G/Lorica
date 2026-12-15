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

//! Follower side of the cluster plane (Story 9.3): when this node
//! holds a fleet identity (it ran `lorica cluster join`), dial the
//! control plane for the life of the process, renew the node
//! certificate at two thirds of its lifetime over the established
//! session (AC #12), and stop when `POST /api/v1/cluster/leave` wipes
//! the identity.
//!
//! Renewals are jittered: the lead is drawn once per process between
//! 25 and 30 days before expiry, so a batch of nodes enrolled together
//! spreads its renewals over days instead of hitting the control
//! plane's signing path in the same ten minutes. After a successful
//! renewal the dialer reconnects immediately on the new certificate,
//! which is what lets the control plane retire the superseded one.
//!
//! Story 9.4 adds the receiving end of configuration replication: the
//! [`ReplicaHandler`] below serves the control plane's
//! Prepare/Commit/Abort on the session's incoming half, pulls when a
//! `HelloAck` or a `HeartbeatAck` says this node is behind, and holds
//! the break-glass window that suspends all of it.
//!
//! Shared by both startup modes: the follower runtime lives in the
//! supervisor (or the single process); workers never dial.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use lorica_api::db::db_blocking;
use lorica_api::error::ApiError;
use lorica_cluster::enroll::BoxFuture;
use lorica_cluster::messages::{cluster_response, ConfigPull, Renew};
use lorica_cluster::{
    AppliedConfig, CertBundle, CertInstallReport, ClusterRequest, ConfigPayload, ConfigVersion,
    Dialer, DialerConfig, DialerHandle, FollowerHandler, SessionHandle, MAX_CERT_PULL_IDS,
};
use lorica_config::canonical::CanonicalConfig;
use lorica_config::models::{Certificate, ClusterIdentity};
use lorica_config::store::ConfigStore;
use lorica_fleet::FollowerRuntime;
use lorica_notify::events::{AlertEvent, AlertType};
use lorica_notify::AlertSender;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::startup::cluster_plane::{
    RENEWAL_CHECK_INTERVAL, RENEWAL_LEAD_MAX_DAYS, RENEWAL_LEAD_MIN_DAYS,
    RENEWAL_RETRY_AFTER_REFUSAL,
};

/// Bound on one renewal exchange.
const RENEWAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Bound on one convergence pull exchange. Larger than a renewal: the
/// answer carries the whole canonical blob, which the 4 MiB frame cap
/// bounds but a slow WAN link still takes time to deliver.
const PULL_TIMEOUT: Duration = Duration::from_secs(30);

/// How often a follower checks whether it is missing certificate keys
/// and asks for them (Story 9.5 AC #8).
///
/// Short, because the window it closes is a hostname served by the
/// default certificate: a renewal whose key did not arrive leaves the
/// node functional but wrong, and every interval is time a client
/// spends getting the wrong certificate. Cheap too, since the check
/// short-circuits on an empty result without touching the session.
const KEY_RECONCILE_INTERVAL: Duration = Duration::from_secs(60);

/// How often the follower samples its own CPU, memory and disk for the
/// heartbeat's gauges (Story 9.7 AC #3).
///
/// The heartbeat interval, not something finer: a gauge refreshed
/// faster than it is sent is work nobody sees.
const RESOURCE_SAMPLE_INTERVAL: Duration = Duration::from_secs(15);

/// How often the follower recomputes what its streams commit against its
/// fd budget for the heartbeat (Story 12.2 D-i).
///
/// The heartbeat interval, as for the gauges. The figures move only with
/// a configuration change, and the control plane checks a stream write
/// against the limit and worker count, which never move at runtime; the
/// bind states are read fresh at every beat.
const STREAM_USAGE_INTERVAL: Duration = Duration::from_secs(15);

/// How this process reaches its data-plane ban map (Story 9.6 AC #10).
///
/// Two shapes because the two process modes genuinely differ, and both
/// already exist for the local ban paths: single-process holds the
/// shared map, supervisor mode broadcasts a `BanIp` command to every
/// worker. Reusing the existing mechanisms means a fleet-wide ban and
/// a local one land the same way and are visible in the same place.
/// One type for both directions, because a mode that can apply a ban
/// is exactly the mode that can read them back: splitting them into
/// two enums produced two parallel matches that could disagree about
/// which mode this process is in.
#[derive(Clone)]
pub(crate) enum BanApplier {
    /// Single-process: the shared data-plane map, read and written
    /// directly.
    Direct(Arc<lorica_api::ban::BanMap>),
    /// Supervisor mode: the map lives in each worker. Writes go out on
    /// the same broadcast the local WAF auto-ban uses; reads come from
    /// what the workers already report, which is the same source
    /// `GET /api/v1/bans` uses, so the fleet view and the local view
    /// cannot disagree.
    Workers {
        /// `(ip, duration_s, reason)` to every per-worker task.
        broadcast: tokio::sync::broadcast::Sender<(String, u64, i32)>,
        /// The per-worker reports, already merged.
        reports: Arc<lorica_api::workers::AggregatedMetrics>,
    },
}

impl BanApplier {
    /// The bans live on this node right now, bounded, as the wire
    /// wants them (Story 9.6 AC #10).
    ///
    /// Bans have no table (decision D3): they are an in-memory map
    /// rebuilt from nothing on restart, so this is a snapshot for
    /// visibility and is lossy across a restart by construction.
    pub(crate) async fn snapshot(&self) -> Vec<lorica_cluster::TelemetryBan> {
        match self {
            Self::Direct(map) => map
                .iter()
                .filter_map(|entry| {
                    let record = entry.value();
                    let elapsed = record.banned_at.elapsed().as_secs();
                    // An entry past its duration has not been reaped
                    // yet; it is not a ban and must not show as one.
                    (elapsed < record.duration_s).then(|| lorica_cluster::TelemetryBan {
                        client_ip: entry.key().clone(),
                        remaining_s: record.duration_s - elapsed,
                        reason: record.reason.as_str().to_string(),
                    })
                })
                .take(lorica_cluster::MAX_TELEMETRY_BANS)
                .collect(),
            Self::Workers { reports, .. } => reports
                .merged_ban_list()
                .await
                .into_iter()
                .map(
                    |(client_ip, remaining_s, _duration, reason)| lorica_cluster::TelemetryBan {
                        client_ip,
                        remaining_s,
                        reason: reason.as_str().to_string(),
                    },
                )
                .take(lorica_cluster::MAX_TELEMETRY_BANS)
                .collect(),
        }
    }
}

/// Inputs for [`spawn_follower`].
pub(crate) struct FollowerOptions {
    /// Whether this process also runs a control plane (`--cluster-listen`).
    /// A node cannot be both; the control-plane path refuses first,
    /// this is the belt to its braces.
    pub is_control_plane: bool,
    /// The proxy's configuration-reload signal, bumped after every
    /// applied replica so the data plane serves the new generation
    /// (Story 9.4 AC #4).
    pub config_reload: watch::Sender<u64>,
    /// The alert dispatcher (`ClusterConfigRefused`).
    pub alert_sender: AlertSender,
    /// How to apply a fleet-wide ban locally (Story 9.6 AC #10).
    pub bans: BanApplier,
    /// The data directory, whose filesystem is the one the heartbeat
    /// reports on (Story 9.7 AC #3). Not the root filesystem: what
    /// fills up on a proxy is where its logs and databases live.
    pub data_dir: std::path::PathBuf,
    /// The audit log this node records its own applies in
    /// (Story 9.9 AC #4). Empty while the access-log store is not
    /// open, where `record_with_store` writes to the sinks only and the
    /// apply goes unrecorded rather than failing.
    pub log_store: lorica_api::server::LogStoreSlot,
    /// The ports this process's listeners hold, which the follower
    /// reports in its heartbeat so the control plane can refuse a
    /// stream that would collide with them (Story 12.1, D-4).
    pub reserved_ports: crate::cli::ReservedPorts,
    /// This process's stream plane, which the follower reports in its
    /// heartbeat so the control plane shows its bind states and checks
    /// stream writes against its fd budget (Story 12.2 D-i).
    pub stream_plane: lorica_api::stream_budget::StreamPlaneState,
}

/// Live handles for a running follower.
pub(crate) struct FollowerPlane {
    /// The handle the management API reads (status, leave).
    pub runtime: Arc<FollowerRuntime>,
    /// The dialer, shared with the leave watcher and the renewal task
    /// (both need to reach it after spawn).
    dialer: Arc<std::sync::Mutex<Option<DialerHandle>>>,
    tasks: Vec<JoinHandle<()>>,
    /// Tasks adopted after construction; see [`FollowerPlane::watch`].
    /// Shared with the leave watcher, which stops them on a leave.
    extra: Arc<StdMutex<Vec<JoinHandle<()>>>>,
}

impl FollowerPlane {
    /// Adopt a task that must stop when this plane does.
    ///
    /// The telemetry drain is spawned after the plane exists (it
    /// needs the runtime handle), so it cannot be in `tasks` at
    /// construction; handing it over here keeps `shutdown` the single
    /// place that stops everything, and the leave watcher the single
    /// place that stops the fleet's tasks. A task handed over after the
    /// node left is stopped at once.
    pub fn watch(&self, task: JoinHandle<()>) {
        if self.runtime.has_left() {
            task.abort();
            return;
        }
        self.extra
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(task);
    }

    /// Stop dialing and the background tasks.
    pub fn shutdown(self) {
        for task in self.tasks {
            task.abort();
        }
        for task in self
            .extra
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
        {
            task.abort();
        }
        if let Some(dialer) = self.dialer.lock().unwrap_or_else(|p| p.into_inner()).take() {
            dialer.shutdown();
        }
    }
}

/// Stop the tasks that work for the fleet once this node has left it:
/// `tasks` by handle, and every task adopted into `adopted`.
fn stop_fleet_tasks(tasks: &[tokio::task::AbortHandle], adopted: &StdMutex<Vec<JoinHandle<()>>>) {
    for task in tasks {
        task.abort();
    }
    for task in adopted.lock().unwrap_or_else(|p| p.into_inner()).drain(..) {
        task.abort();
    }
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::Internal(e.to_string())
}

/// Install the private key `key_pem`, with its chain `cert_pem`, for
/// certificate `cert_id`, and return the row written. Run under the store
/// lock, with `awaiting` the certificates the applied generation
/// announced a key for that this node lacks.
///
/// A certificate the applied generation names there takes the key only
/// when it is the announced one, and the key lands on the announced row:
/// that generation left the previous pair serving, so the stored row
/// still describes the previous certificate, and pairing the key with it
/// would lose what the generation carried, its issuer certificate
/// included, until the next generation. The announced row's chain is the
/// one the key belongs to, so `cert_pem` is not used there.
///
/// Inside a break-glass window (`break_glass`) the operator may have
/// edited the row since that generation, and key delivery is the one
/// flow the window does not suspend. The row then takes from the
/// announced one only the chain, the key and what derives from the
/// chain (the issuer name, the validity, the SAN names, the fingerprint
/// and the issuer certificate), and keeps its other columns as stored.
///
/// Any other certificate takes the key onto its stored row, whose
/// metadata is then derived again from `cert_pem`: a key pushed before
/// the generation describing it, which that generation then keeps.
///
/// A row that does not exist yet is refused rather than created: the row
/// is the configuration's business, and a key without one means the
/// push overtook the generation that introduces it.
///
/// # Errors
///
/// Why the key was refused: no row yet, a key other than the announced
/// one, or the store's error.
fn install_key(
    store: &ConfigStore,
    awaiting: &mut HashMap<String, Certificate>,
    break_glass: bool,
    cert_id: &str,
    cert_pem: String,
    key_pem: String,
) -> Result<Certificate, String> {
    let existing: Certificate = store
        .get_certificate(cert_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "no certificate row for this id yet".to_string())?;
    let row: Certificate = match awaiting.get(cert_id) {
        Some(announced) => {
            if !lorica_config::store::key_matches_digest(&key_pem, &announced.key_pem) {
                return Err(
                    "key is not the one the applied configuration announced for this certificate"
                        .to_string(),
                );
            }
            if break_glass {
                Certificate {
                    cert_pem: announced.cert_pem.clone(),
                    key_pem,
                    issuer: announced.issuer.clone(),
                    not_before: announced.not_before,
                    not_after: announced.not_after,
                    san_domains: announced.san_domains.clone(),
                    fingerprint: announced.fingerprint.clone(),
                    issuer_cert_pem: announced.issuer_cert_pem.clone(),
                    ..existing
                }
            } else {
                Certificate {
                    key_pem,
                    ..announced.clone()
                }
            }
        }
        None => {
            let mut row = Certificate {
                cert_pem,
                key_pem,
                ..existing
            };
            lorica_api::cert_metadata::refresh_derived_metadata(&mut row);
            row
        }
    };
    // Encryption at rest happens on write, under THIS node's master key,
    // which is all AC #2 means by re-encrypting under the follower's own
    // key. There is no second crypto path.
    store.update_certificate(&row).map_err(|e| e.to_string())?;
    awaiting.remove(cert_id);
    Ok(row)
}

/// A generation staged by `ConfigPrepare` and not yet applied.
struct StagedConfig {
    generation: u64,
    hash: String,
    config: CanonicalConfig,
}

/// The follower's half of configuration replication (Story 9.4
/// AC #4/#5/#7/#11): it stages what the control plane pushes, applies
/// it in one transaction, publishes what it now runs, and refuses
/// everything while a break-glass window is open.
///
/// # Why break-glass refuses a Prepare instead of ignoring it
///
/// The control plane already skips break-glass nodes: it reads the
/// flag from the last `Hello` or `Heartbeat`, so a push during a
/// window only happens when the operator opened it inside the last
/// heartbeat interval. Refusing aborts that ONE round fleet-wide and
/// says why; the next round skips this node. Staging it and applying
/// anyway would wipe the edits the operator opened the window to make,
/// which is the failure AC #11 exists to prevent.
///
/// It holds the pieces it shares with [`FollowerRuntime`] directly
/// rather than the runtime itself: the runtime needs the dialer's
/// connection slot and the dialer needs this handler, so one of the
/// two has to own the shared state instead of the other object.
struct ReplicaHandler {
    /// This node's server-assigned id, for the metric label.
    node_id: String,
    /// What this node runs, the same slot the API reads.
    applied: Arc<StdMutex<AppliedConfig>>,
    /// The break-glass window, read-only here; the API writes it.
    break_glass: watch::Receiver<Option<DateTime<Utc>>>,
    store: Arc<Mutex<ConfigStore>>,
    /// This node's `cluster_nodes.name` on the control plane: what
    /// `node_selector` targeting is matched against (D11).
    node_name: String,
    /// Bumped after every applied generation so the proxy, the cert
    /// resolver and the probe scheduler pick it up.
    config_reload: watch::Sender<u64>,
    alert_sender: AlertSender,
    staged: StdMutex<Option<StagedConfig>>,
    /// The dialer's connection slot, set once right after the dialer
    /// spawns. It is a `OnceLock` because of a construction cycle: the
    /// dialer needs this handler, and this handler needs the slot the
    /// dialer creates.
    ///
    /// Without it the key reconciliation could only run from inside a
    /// request the control plane initiated, which is precisely the bug
    /// that made AC #8 conditional.
    connection: std::sync::OnceLock<lorica_cluster::ClusterConnection>,
    /// How a fleet-wide ban reaches this node's data plane.
    bans: BanApplier,
    /// `(generation, phase)` pairs already alerted on, so a generation
    /// this node cannot take raises one alert instead of one per
    /// heartbeat. Bounded by the number of generations this process
    /// refuses, which an operator fixing the configuration ends; a node
    /// refusing thousands of distinct generations has a louder problem
    /// than this map.
    alerted: StdMutex<HashSet<(u64, String)>>,
    /// The certificates whose key the last applied generation announced
    /// and this node does not hold, by id, each as that generation
    /// announced it
    /// ([`lorica_config::ReplicaOutcome::certificates_awaiting_key`]).
    /// The key reconciler asks for them, and a delivered key is checked
    /// against the announced digest and installed onto the announced row
    /// ([`install_key`]).
    ///
    /// Replaced inside the apply's store transaction and read inside the
    /// install's: both hold the store lock, so an install never sees the
    /// rows of a generation other than the one the store holds.
    ///
    /// In memory: a restart between the apply and the pull forgets
    /// them until the next generation names them again. The control
    /// plane's push on the key change is the first delivery; this is
    /// the fallback for a node the push missed.
    awaiting_key: Arc<StdMutex<HashMap<String, Certificate>>>,
    /// Where this node's own audit entries go (Story 9.9 AC #4).
    log_store: lorica_api::server::LogStoreSlot,
    /// The last reading a background task published (Story 9.7 AC #3).
    ///
    /// Published rather than sampled on demand, because `resources()`
    /// is called from the heartbeat's async task and sampling is
    /// blocking work: `sysinfo` reads `/proc` and the disk figure is a
    /// `statvfs(2)` on the data directory. On a stalled mount that
    /// syscall blocks the runtime thread with no await point, which
    /// can push the heartbeat past its own request timeout and make
    /// the control plane drop a session over a slow disk. Reading a
    /// published value is a lock and a copy.
    ///
    /// `None` until the first sample lands, which the wire and the
    /// dashboard both render as unknown rather than as an idle node.
    reading: StdMutex<Option<lorica_cluster::NodeResources>>,
    /// The ports this process's listeners hold, sent in every heartbeat
    /// (Story 12.1, D-4). Fixed for the life of the process: a listener
    /// moves only with a restart.
    reserved_ports: lorica_cluster::ReservedPortsReport,
    /// This process's stream plane: its registry is read at every
    /// heartbeat, so a bind state reaches the control plane one
    /// interval after it changes (Story 12.2 D-i).
    stream_plane: lorica_api::stream_budget::StreamPlaneState,
    /// What the streams this node binds commit against its fd budget,
    /// published by a background task for the same reason as `reading`:
    /// it needs the store, and the heartbeat's task must not wait on it.
    /// `None` until the first computation lands, and the heartbeat then
    /// carries no report.
    stream_usage: StdMutex<Option<lorica_stream::BudgetUsage>>,
}

impl ReplicaHandler {
    /// Record one cluster event in this node's own audit log
    /// (Story 9.9 AC #4).
    ///
    /// The actor is the control plane, not an operator: there is no
    /// management session behind a replication apply. The identity
    /// mirrors the one the control plane uses for events that arrive
    /// on the cluster plane, so the two sides of the same operation
    /// read alike when an operator compares them.
    ///
    /// These rows are this node's own, so they fan back UP to the
    /// control plane on the next drain, which is what links the
    /// operator's single record of a fleet-wide mutation to the
    /// per-node outcome (AC #6).
    async fn audit(&self, action: &str, after: serde_json::Value) {
        lorica_api::audit::record_with_store(
            self.log_store.store(),
            &lorica_api::audit::AuditContext::node("cluster"),
            action,
            ("cluster_node", &self.node_id),
            None,
            Some(&after),
        )
        .await;
    }

    /// Publish a fresh resource reading for the next heartbeat.
    fn publish_reading(&self, reading: lorica_cluster::NodeResources) {
        *self.reading.lock().unwrap_or_else(|p| p.into_inner()) = Some(reading);
    }

    /// Recompute what this node's streams commit against its fd budget
    /// and publish it for the heartbeat (Story 12.2 D-i). A store that
    /// cannot be read keeps the previous figures: the bind states the
    /// heartbeat carries come from the registry either way.
    async fn publish_stream_usage(&self) {
        let streams = {
            let store = self.store.lock().await;
            store.list_streams()
        };
        match streams {
            Ok(streams) => {
                let usage = lorica_api::stream_budget::committed(
                    &self.stream_plane,
                    lorica_config::models::NodeRole::Follower {
                        node_name: &self.node_name,
                    },
                    &streams,
                );
                *self.stream_usage.lock().unwrap_or_else(|p| p.into_inner()) = Some(usage);
            }
            Err(e) => warn!(error = %e, "follower: streams unreadable; fd budget figures kept"),
        }
    }

    /// Whether an operator's break-glass window is open right now.
    fn break_glass_active(&self) -> bool {
        (*self.break_glass.borrow()).is_some_and(|until| until > Utc::now())
    }

    /// What this node currently runs.
    fn applied(&self) -> AppliedConfig {
        self.applied
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Decode and validate a payload, then hold it until the Commit.
    /// A second Prepare replaces the first: the control plane runs one
    /// round at a time, so an unclaimed staged generation is the
    /// remains of a round that never reached this node's Commit.
    async fn stage(&self, payload: ConfigPayload) -> Result<(), String> {
        if self.break_glass_active() {
            return Err(
                "node is in a break-glass window; local configuration edits are in progress"
                    .to_string(),
            );
        }
        let generation = payload.generation;
        // A generation strictly BELOW what this node runs is a
        // rollback, and applying a replica deletes every row the blob
        // omits. A control plane restored from an older backup would
        // otherwise have the whole fleet delete the routes, backends,
        // certificates and rules added since that backup, each node
        // doing it to itself. Refusing is recoverable: the operator
        // raises the generation past the fleet's maximum and changes
        // the configuration again.
        let applied_now = self.applied();
        if generation < applied_now.generation {
            return Err(format!(
                "refusing to roll back from generation {} to {generation}",
                applied_now.generation
            ));
        }
        let hash = payload.hash.clone();
        let staged_hash = hash.clone();
        // A pure decode and validation: it needs no store, so it runs
        // on the blocking pool WITHOUT the store lock, which used to be
        // held for the whole of it for no reason (backlog #61 i). The
        // `Result` is the SEMANTIC verdict the control plane aborts the
        // round on.
        let config = tokio::task::spawn_blocking(move || {
            lorica_config::ConfigStore::prepare_replica(&payload.blob, &hash)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("the replica decode task failed: {e}"))??;
        *self.staged.lock().unwrap_or_else(|p| p.into_inner()) = Some(StagedConfig {
            generation,
            hash: staged_hash,
            config,
        });
        Ok(())
    }

    /// Apply the staged generation in one transaction, persist what is
    /// now applied, and signal the local reload.
    async fn apply_staged(&self, generation: u64) -> Result<AppliedConfig, String> {
        // Re-checked here, not only in `stage`: an operator can open a
        // window in the gap between the Prepare and the Commit, and
        // applying then would wipe the edits the window was opened to
        // make.
        if self.break_glass_active() {
            return Err(
                "a break-glass window opened after the configuration was staged".to_string(),
            );
        }
        let staged = self
            .staged
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .ok_or_else(|| "no staged configuration".to_string())?;
        if staged.generation != generation {
            return Err(format!(
                "staged generation {} does not match the commit's {generation}",
                staged.generation
            ));
        }
        let node_name = self.node_name.clone();
        let hash = staged.hash.clone();
        let applied_hash = staged.hash.clone();
        // The apply and the applied-generation marker are ONE
        // transaction: this node either serves the new generation and
        // says so, or keeps the previous one and says that. The marker
        // used to be a second write whose failure was reported as
        // "re-applies on its next pull", which never happened because
        // the pull compared against the in-memory copy updated below
        // (Epic 9 close, architecture review).
        let awaiting_key = Arc::clone(&self.awaiting_key);
        let outcome = db_blocking(&self.store, move |store| {
            let applied = store
                .apply_replica(&staged.config, &node_name, generation, &hash)
                .map_err(|e| e.to_string());
            if let Ok(outcome) = &applied {
                *awaiting_key.lock().unwrap_or_else(|p| p.into_inner()) = outcome
                    .certificates_awaiting_key
                    .iter()
                    .map(|cert: &Certificate| (cert.id.clone(), cert.clone()))
                    .collect();
            }
            Ok::<_, ApiError>(applied)
        })
        .await
        .map_err(|e| e.to_string())??;

        let applied = AppliedConfig {
            generation,
            hash: applied_hash,
            break_glass: self.break_glass_active(),
        };
        *self.applied.lock().unwrap_or_else(|p| p.into_inner()) = applied.clone();
        lorica_api::metrics::set_cluster_config_generation(&self.node_id, generation);
        // The store is the source of truth for every reload path and
        // the transaction above committed, so bumping the counter is
        // all the local data plane needs.
        self.config_reload
            .send_modify(|seq| *seq = seq.wrapping_add(1));
        info!(
            generation,
            routes = outcome.routes,
            routes_not_for_this_node = outcome.routes_skipped_by_selector,
            backends = outcome.backends,
            certificates = outcome.certificates,
            certificates_without_key = outcome.certificates_without_key(),
            streams = outcome.streams,
            streams_not_for_this_node = outcome.streams_skipped_by_selector,
            stream_backends = outcome.stream_backends,
            "applied a replicated configuration"
        );
        if outcome.certificates_without_key() > 0 {
            warn!(
                count = outcome.certificates_without_key(),
                "replicated certificates arrived without their private key; the TLS resolver \
                 skips them until the key is distributed"
            );
        }
        Ok(applied)
    }

    /// One convergence pull (AC #7): ask for the current generation,
    /// then run the same stage/apply a push would.
    async fn pull_and_apply(&self, session: SessionHandle) {
        // `session` is kept for the certificate pull at the end: the
        // connection is already open and authenticated, so the keys
        // ride the same round trip budget as the configuration.

        if self.break_glass_active() {
            return;
        }
        let applied = self.applied();
        let response = match tokio::time::timeout(
            PULL_TIMEOUT,
            session.endpoint.request(
                ClusterRequest::config_pull(ConfigPull {
                    applied_generation: applied.generation,
                    applied_hash: applied.hash.clone(),
                }),
                PULL_TIMEOUT,
            ),
        )
        .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(e)) => {
                warn!(error = %e, "configuration pull failed; retrying on the next heartbeat");
                return;
            }
            Err(_) => {
                warn!("configuration pull timed out; retrying on the next heartbeat");
                return;
            }
        };
        let Some(cluster_response::Body::ConfigPullAck(ack)) = response.body else {
            warn!(
                status = ?response.cluster_status(),
                "control plane refused the configuration pull"
            );
            return;
        };
        if ack.up_to_date {
            info!("control plane reports this node is already up to date");
            return;
        }
        let generation = ack.generation;
        let payload = ConfigPayload {
            generation,
            hash: ack.hash,
            blob: ack.blob,
        };
        // Through the trait methods, so a pull and a push refuse, log
        // and alert identically.
        if self.on_prepare(payload).await.is_err() {
            return;
        }
        let _ = self.on_commit(generation).await;
    }

    /// Install certificate material the control plane sent (Story 9.5
    /// AC #7/#8), verifying each key against the digest that travelled
    /// with it before writing anything, then against the digest the
    /// applied generation announced for it ([`install_key`]).
    ///
    /// A bundle whose certificate row does not exist yet is REFUSED
    /// rather than created: the row is the configuration's business,
    /// and a key without one means the push overtook the generation
    /// that introduces it. That resolves itself, because the follower
    /// asks again after its next apply, when the row exists and it can
    /// see exactly what it still lacks.
    async fn install_certs(&self, bundles: Vec<CertBundle>) -> CertInstallReport {
        let mut report = CertInstallReport::default();
        for bundle in bundles {
            // Computed with the SAME function the canonical blob uses,
            // so this check cannot pass here and fail there.
            //
            // What it proves and what it does not: both the key and the
            // digest arrived in the same message from the same sender,
            // so this detects corruption in transit, NOT a disagreement
            // between the key channel and the configuration channel.
            // That one is [`install_key`]'s, against the digest the
            // applied generation announced.
            let computed = lorica_config::canonical::secret_digest(&bundle.key_pem);
            if computed != bundle.key_digest {
                report.refused.push((
                    bundle.cert_id.clone(),
                    "key does not match the digest it arrived with".to_string(),
                ));
                continue;
            }
            let cert_id = bundle.cert_id.clone();
            let awaiting_key = Arc::clone(&self.awaiting_key);
            let break_glass: bool = self.break_glass_active();
            let installed = db_blocking(&self.store, move |store| {
                let mut awaiting = awaiting_key.lock().unwrap_or_else(|p| p.into_inner());
                Ok::<_, ApiError>(install_key(
                    store,
                    &mut awaiting,
                    break_glass,
                    &bundle.cert_id,
                    bundle.cert_pem,
                    bundle.key_pem,
                ))
            })
            .await;
            match installed {
                Ok(Ok(row)) => {
                    self.export_installed(row).await;
                    report.installed.push(cert_id);
                }
                Ok(Err(reason)) => report.refused.push((cert_id, reason)),
                Err(e) => report.refused.push((cert_id, e.to_string())),
            }
        }
        if !report.installed.is_empty() {
            info!(
                installed = report.installed.len(),
                refused = report.refused.len(),
                "installed certificate keys from the control plane"
            );
            lorica_api::metrics::inc_cluster_cert_push_by(
                &self.node_id,
                "installed",
                report.installed.len(),
            );
            // The resolver reads keys at reload, and until now these
            // certificates were being skipped for having none.
            self.config_reload
                .send_modify(|seq| *seq = seq.wrapping_add(1));
        }
        for (cert_id, reason) in &report.refused {
            warn!(cert_id, %reason, "refused a certificate the control plane sent");
            lorica_api::metrics::inc_cluster_cert_push(&self.node_id, "refused");
        }
        report
    }

    /// Write a newly-installed certificate to the filesystem export
    /// zone (Story 9.5 AC #9, decision D8).
    ///
    /// Triggered HERE and not from the configuration apply, because at
    /// apply time a certificate this node has no key for would export
    /// an empty private-key file. By the time this runs the key is
    /// present and verified. The zone itself is node-local settings,
    /// which never replicate; only the ACL rows do.
    async fn export_installed(&self, cert: lorica_config::models::Certificate) {
        let inputs = db_blocking(&self.store, |store| {
            Ok::<_, ApiError>(lorica_api::cert_export::snapshot_export_inputs(store))
        })
        .await;
        if let Ok(Some((settings, acls))) = inputs {
            lorica_api::cert_export::export_after_release(settings, acls, cert).await;
        }
    }

    /// Reconcile this node's certificate keys with the control plane
    /// (AC #8).
    ///
    /// # Why this is a reconciler and not a step of the apply
    ///
    /// It was originally chained to the end of a configuration pull,
    /// which made it unreachable on the ordinary path: a node that a
    /// push brought up to date is by definition NOT behind, so the
    /// pull that carried the chained request never ran again. A node
    /// could sit indefinitely holding a certificate row with no key,
    /// serving the default certificate, with nothing left to ask.
    ///
    /// Configuration has a reconciler, the version comparison on every
    /// heartbeat. Keys need their own, driven by what the node is
    /// missing rather than by what generation it is on.
    ///
    /// # Why break-glass does not gate this
    ///
    /// A key delivered inside a window replaces the certificate's chain
    /// and key, and what derives from the chain, and keeps the row's
    /// other columns, so the operator's edits stay (D9). An operator who
    /// replaced an awaited certificate's pair locally gets the announced
    /// pair back, the valid renewed one. Gating delivery was the same
    /// mistake in a second place: it would let a certificate expire in
    /// the middle of the incident the window was opened for, which is
    /// exactly what D9 exists to prevent.
    async fn reconcile_keys(&self) {
        let Some(connection) = self.connection.get() else {
            return;
        };
        let Some(session) = connection.current() else {
            return;
        };
        self.pull_missing_certs(&session).await;
    }

    /// Ask the control plane for the keys this node is missing (AC #8).
    ///
    /// Called after an apply, which is exactly when the node knows what
    /// it lacks: the apply just counted the certificates it wrote
    /// without a key. This is the path that carries the guarantee; the
    /// control plane's push is the latency optimisation on top of it
    /// (decision D2).
    async fn pull_missing_certs(&self, session: &SessionHandle) {
        let awaiting: Vec<String> = self
            .awaiting_key
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .cloned()
            .collect();
        let missing = db_blocking(&self.store, move |store| {
            let ids: Vec<String> = store
                .list_certificates()
                .map_err(internal)?
                .into_iter()
                .filter(|c| c.key_pem.is_empty() || awaiting.contains(&c.id))
                .map(|c| c.id)
                .take(MAX_CERT_PULL_IDS)
                .collect();
            Ok::<_, ApiError>(ids)
        })
        .await;
        let Ok(missing) = missing else {
            return;
        };
        if missing.is_empty() {
            return;
        }
        info!(
            missing = missing.len(),
            "asking the control plane for certificate keys this node lacks"
        );
        let response = tokio::time::timeout(
            PULL_TIMEOUT,
            session.endpoint.request(
                ClusterRequest::cert_pull(lorica_cluster::messages::CertPull { cert_ids: missing }),
                PULL_TIMEOUT,
            ),
        )
        .await;
        let bundles = match response {
            Ok(Ok(response)) => match response.body {
                Some(cluster_response::Body::CertPullAck(ack)) => ack.bundles,
                _ => {
                    warn!(
                        status = ?response.cluster_status(),
                        "control plane refused the certificate pull"
                    );
                    return;
                }
            },
            Ok(Err(e)) => {
                warn!(error = %e, "certificate pull failed; retrying after the next apply");
                return;
            }
            Err(_) => {
                warn!("certificate pull timed out; retrying after the next apply");
                return;
            }
        };
        if bundles.is_empty() {
            // Entitlement is the control plane's call, so an empty
            // answer is a legitimate "you are not selected for these",
            // not a failure. Saying so once beats a silent no-op.
            info!("control plane sent no keys: this node is selected for none of them");
            return;
        }
        let bundles: Vec<CertBundle> = bundles.into_iter().map(CertBundle::from_material).collect();
        // `install_certs` counts what was installed and what was
        // refused; counting the pull here too would book the same
        // certificates twice under this node id.
        let report = self.install_certs(bundles).await;
        info!(
            installed = report.installed.len(),
            refused = report.refused.len(),
            "certificate pull complete"
        );
    }

    /// Raise `ClusterConfigRefused` (AC #1): a generation this node
    /// could not take, whether it was pushed or pulled.
    /// Operator-visible, because a follower stuck on an old
    /// configuration is a silent failure otherwise.
    ///
    /// At most one alert per `(generation, phase)`. Without that, a
    /// node that cannot take the current generation refuses it again
    /// on every heartbeat pull, forever, and the dispatcher's global
    /// per-channel budget is shared with certificate-expiry and
    /// backend-down alerts: the refusal would drown the alerts an
    /// operator actually needs. The journal still records every
    /// attempt.
    fn refused(&self, generation: u64, reason: &str, phase: &str) {
        // Peer-supplied: this string reaches a journal line and a
        // notification channel, so it is bounded and control
        // characters are dropped, exactly as the control plane bounds
        // what a follower tells IT.
        let reason = &lorica_cluster::safe_reason(reason);
        let first_time = self
            .alerted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((generation, phase.to_string()));
        if !first_time {
            warn!(
                generation,
                phase,
                %reason,
                "refused a replicated configuration again; the alert is suppressed"
            );
            return;
        }
        error!(
            generation,
            phase,
            %reason,
            "refused a replicated configuration; this node stays on its previous generation"
        );
        self.alert_sender.send(
            AlertEvent::new(
                AlertType::ClusterConfigRefused,
                format!(
                    "node {} refused configuration generation {generation} at {phase}: {reason}",
                    self.node_name
                ),
            )
            .with_detail("node_id", self.node_id.clone())
            .with_detail("node_name", self.node_name.clone())
            .with_detail("generation", generation.to_string())
            .with_detail("phase", phase.to_string())
            .with_detail("reason", reason.to_string()),
        );
    }
}

impl FollowerHandler for ReplicaHandler {
    fn applied_config(&self) -> AppliedConfig {
        let mut applied = self.applied();
        applied.break_glass = self.break_glass_active();
        applied
    }

    fn resources(&self) -> Option<lorica_cluster::NodeResources> {
        self.reading
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn reserved_ports(&self) -> Option<lorica_cluster::ReservedPortsReport> {
        Some(self.reserved_ports)
    }

    fn stream_plane(&self) -> Option<lorica_cluster::StreamPlaneReport> {
        let usage = (*self.stream_usage.lock().unwrap_or_else(|p| p.into_inner()))?;
        Some(lorica_api::stream_budget::heartbeat_report(
            &self.stream_plane,
            usage,
        ))
    }

    fn on_prepare(&self, payload: ConfigPayload) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let generation = payload.generation;
            let staged = self.stage(payload).await;
            // A break-glass refusal is the operator's own doing and is
            // already bannered; only a blob this node cannot take is
            // worth an alert (AC #1).
            if let Err(reason) = &staged {
                if !self.break_glass_active() {
                    self.refused(generation, reason, "prepare");
                }
            }
            staged
        })
    }

    fn on_commit(&self, generation: u64) -> BoxFuture<'_, Result<AppliedConfig, String>> {
        Box::pin(async move {
            let applied = self.apply_staged(generation).await;
            // Audited on BOTH outcomes (Story 9.9 AC #4). A refusal is
            // the more interesting of the two: it is the case where
            // this node is knowingly serving something other than what
            // the fleet was told to serve, and an audit trail that
            // records only successful applies would show a converged
            // fleet on a node that never converged.
            match &applied {
                Ok(state) => {
                    self.audit(
                        "cluster.config.apply",
                        serde_json::json!({
                            "generation": state.generation,
                            "hash": state.hash,
                            "outcome": "applied",
                        }),
                    )
                    .await;
                }
                Err(reason) => {
                    self.refused(generation, reason, "apply");
                    self.audit(
                        "cluster.config.apply",
                        serde_json::json!({
                            "generation": generation,
                            "outcome": "refused",
                            "reason": lorica_cluster::safe_reason(reason),
                        }),
                    )
                    .await;
                }
            }
            applied
        })
        // Reconciliation is NOT chained here on purpose. The commit ack
        // is on the control plane's per-node deadline, and a key pull
        // is a second round trip on the same session; the periodic
        // reconciler picks it up within its interval instead. Chaining
        // it would put an unrelated exchange inside the budget the
        // coordinator measures.
    }

    fn on_abort(&self, generation: u64) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut staged = self.staged.lock().unwrap_or_else(|p| p.into_inner());
            if staged.as_ref().is_some_and(|s| s.generation == generation) {
                *staged = None;
            }
        })
    }

    fn on_behind(&self, session: SessionHandle, current: ConfigVersion) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            info!(
                current_generation = current.generation,
                "pulling the control plane's configuration"
            );
            self.pull_and_apply(session).await;
        })
    }

    fn on_challenge_publish(
        &self,
        identifier: String,
        token: String,
        key_authorization: String,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            // The deadline is stamped HERE, from this node's own clock,
            // which is why the message carries none: an absolute
            // instant chosen by the control plane would make a token's
            // validity depend on clock agreement between two machines,
            // and produce either tokens already expired on arrival or
            // tokens outliving their window.
            let expires_at = Utc::now() + lorica_api::acme::CHALLENGE_TTL;
            let written = db_blocking(&self.store, move |store| {
                store
                    .set_acme_challenge(&token, &key_authorization, expires_at)
                    .map_err(internal)
            })
            .await;
            match written {
                Ok(()) => {
                    info!(
                        identifier,
                        "published an HTTP-01 challenge for the control plane"
                    );
                    Ok(())
                }
                Err(e) => {
                    // Answering Err is what stops the order: the
                    // control plane refuses rather than telling the
                    // certificate authority to validate against a node
                    // that will answer 404.
                    error!(identifier, error = %e, "could not publish the HTTP-01 challenge");
                    Err(e.to_string())
                }
            }
        })
    }

    fn on_sla_pull(
        &self,
        pull: lorica_cluster::messages::SlaPull,
    ) -> BoxFuture<'_, Result<lorica_cluster::messages::SlaPullAck, String>> {
        Box::pin(async move {
            // The same code the local SLA handlers run, over this
            // node's own store: a read, off the request path.
            db_blocking(&self.store, move |store| {
                Ok::<_, ApiError>(lorica_api::sla::answer_sla_pull(store, &pull))
            })
            .await
            .map_err(|e| e.to_string())?
        })
    }

    fn on_ban_push(
        &self,
        client_ip: String,
        duration_s: u64,
        reason: String,
    ) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async move {
            // The reason travelled as text on the wire but the data
            // plane stores an enum, so an unknown one lands as a
            // manual ban rather than being mislabelled as an
            // automatic one: this arrived from an operator, whatever
            // string they used.
            let reason_code = match reason.as_str() {
                "rate_limit" => lorica_api::ban::BanReason::RateLimit,
                "waf_flood" => lorica_api::ban::BanReason::WafFlood,
                "waf_critical_rule" => lorica_api::ban::BanReason::WafCriticalRule,
                _ => lorica_api::ban::BanReason::Manual,
            };
            match &self.bans {
                BanApplier::Direct(map) => {
                    map.insert(
                        client_ip.clone(),
                        lorica_api::ban::BanRecord {
                            banned_at: std::time::Instant::now(),
                            duration_s,
                            reason: reason_code,
                        },
                    );
                    info!(client_ip = %client_ip, duration_s, "applied a fleet-wide ban");
                    Ok(true)
                }
                BanApplier::Workers { broadcast: tx, .. } => {
                    // A send with no subscribers is not an error: it
                    // means no worker is up right now, and a worker
                    // that starts later picks the ban up from the
                    // store on its next reload.
                    let applied = tx
                        .send((client_ip.clone(), duration_s, reason_code.as_i32()))
                        .is_ok();
                    info!(
                        client_ip = %client_ip,
                        duration_s,
                        applied,
                        "broadcast a fleet-wide ban to the workers"
                    );
                    Ok(applied)
                }
            }
        })
    }

    fn on_challenge_retract(&self, token: String) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let removed = db_blocking(&self.store, move |store| {
                store.delete_acme_challenge(&token).map_err(internal)
            })
            .await;
            if let Err(e) = removed {
                // Infallible by contract, like the driver cleanup it
                // mirrors. A miss now costs the entry its deadline
                // rather than leaking it, which is what the expiry
                // added by this story is for.
                warn!(error = %e, "could not retract an HTTP-01 challenge; it expires on its own");
            }
        })
    }

    fn on_cert_push(&self, bundles: Vec<CertBundle>) -> BoxFuture<'_, CertInstallReport> {
        // No break-glass check, deliberately (Story 9.5 D9): a key
        // delivered inside a window replaces the chain and key and keeps
        // the row's other columns (`reconcile_keys` says what that means
        // for a pair the operator replaced), and freezing delivery for a
        // window of up to a day could expire a certificate during the
        // very incident the window was opened for.
        Box::pin(async move { self.install_certs(bundles).await })
    }
}

/// This process's renewal lead, drawn once (the jitter).
fn renewal_lead() -> chrono::Duration {
    let span = (RENEWAL_LEAD_MAX_DAYS - RENEWAL_LEAD_MIN_DAYS) as u64 * 86_400;
    let offset = rand::random::<u64>() % (span + 1);
    chrono::Duration::days(RENEWAL_LEAD_MIN_DAYS) + chrono::Duration::seconds(offset as i64)
}

/// Start the follower runtime when a fleet identity exists.
/// `Ok(None)` on a node that never joined.
pub(crate) async fn spawn_follower(
    opts: FollowerOptions,
    store: &Arc<Mutex<ConfigStore>>,
) -> Result<Option<FollowerPlane>, String> {
    let (identity, schema_version, applied_config, break_glass_until) = {
        let store = store.lock().await;
        let identity = store
            .get_cluster_identity()
            .map_err(|e| format!("follower: failed to read the fleet identity: {e}"))?;
        // What this build understands, not what the database records: a
        // binary rolled back below its control plane is then refused at
        // the handshake instead of admitted to refuse every round.
        let schema = store
            .handshake_schema_version()
            .map_err(|e| format!("follower: failed to read the schema version: {e}"))?;
        let (generation, hash) = store
            .cluster_applied_config()
            .map_err(|e| format!("follower: failed to read the applied configuration: {e}"))?;
        // A break-glass window must survive a restart (Story 9.4
        // AC #11): a process that forgot it would silently reconcile
        // away the edits the operator opened the window to make.
        let break_glass = store
            .cluster_break_glass_until()
            .map_err(|e| format!("follower: failed to read the break-glass window: {e}"))?
            .filter(|until| *until > Utc::now());
        (identity, schema, (generation, hash), break_glass)
    };
    let Some(identity) = identity else {
        return Ok(None);
    };
    if opts.is_control_plane {
        return Err(
            "follower: this node holds a fleet identity and --cluster-listen was passed; a \
             node cannot be both. Run `lorica cluster leave` first"
                .to_string(),
        );
    }

    let opts_data_dir = opts.data_dir.clone();
    let (break_glass_tx, break_glass_rx) = watch::channel(break_glass_until);
    let applied = Arc::new(StdMutex::new(AppliedConfig {
        generation: applied_config.0,
        hash: applied_config.1,
        break_glass: break_glass_until.is_some(),
    }));
    lorica_api::metrics::set_cluster_config_generation(&identity.node_id, applied_config.0);
    let replica = Arc::new(ReplicaHandler {
        node_id: identity.node_id.clone(),
        applied: Arc::clone(&applied),
        break_glass: break_glass_rx,
        store: Arc::clone(store),
        node_name: identity.node_name.clone(),
        config_reload: opts.config_reload,
        alert_sender: opts.alert_sender,
        staged: StdMutex::new(None),
        bans: opts.bans,
        alerted: StdMutex::new(HashSet::new()),
        awaiting_key: Arc::new(StdMutex::new(HashMap::new())),
        connection: std::sync::OnceLock::new(),
        reading: StdMutex::new(None),
        log_store: opts.log_store,
        reserved_ports: reserved_ports_report(&opts.reserved_ports),
        stream_plane: opts.stream_plane,
        stream_usage: StdMutex::new(None),
    });

    let mut config = DialerConfig::new(
        &identity.control_plane,
        &identity.server_name,
        &identity.ca_pem,
        &identity.cert_pem,
        &identity.key_pem,
        u32::try_from(schema_version).unwrap_or(u32::MAX),
    )
    .with_node_name(&identity.node_name)
    .with_follower(Arc::clone(&replica) as Arc<dyn FollowerHandler>);
    config.handshake = config
        .handshake
        .with_build_version(env!("CARGO_PKG_VERSION"));
    let dialer = Dialer::spawn(config).map_err(|e| format!("follower: dialer: {e}"))?;
    let connection = dialer.connection();
    // Close the construction cycle: the dialer owns the slot, and the
    // handler needs it to reconcile keys outside any request the
    // control plane initiated.
    let _ = replica.connection.set(connection.clone());
    let (left_tx, mut left_rx) = watch::channel(false);
    let runtime = Arc::new(FollowerRuntime {
        node_id: identity.node_id.clone(),
        node_name: identity.node_name.clone(),
        control_plane: identity.control_plane.clone(),
        connection: connection.clone(),
        left: left_tx,
        applied,
        break_glass: break_glass_tx,
    });
    let dialer = Arc::new(std::sync::Mutex::new(Some(dialer)));

    // Resource sampler (AC #3). Off the heartbeat's task on purpose:
    // `sysinfo` reads `/proc` and the disk figure is a `statvfs(2)`,
    // and a stalled mount would block the runtime thread with no await
    // point, which can push a heartbeat past its own timeout and cost
    // the node its session. Here the sampling happens on a blocking
    // thread and the heartbeat only ever reads what was published.
    //
    // The cadence matches the heartbeat's rather than being finer: a
    // gauge refreshed faster than it is sent is work nobody sees.
    let sampler_replica = Arc::clone(&replica);
    let sampler_data_dir = opts_data_dir;
    let sampler_task = tokio::spawn(async move {
        let mut sampler = lorica_api::system::SystemCache::new();
        let mut ticker = tokio::time::interval(RESOURCE_SAMPLE_INTERVAL);
        loop {
            ticker.tick().await;
            let dir = sampler_data_dir.clone();
            let sampled = tokio::task::spawn_blocking(move || {
                sampler.refresh();
                // `disk_usage_statvfs` returns `None` on a path it
                // cannot stat, which is a reason to report zero for the
                // disk pair rather than to withhold the CPU and memory
                // readings that did work: a zero total renders as
                // unknown, a missing message would blank all three.
                let disk = lorica_api::system::disk_usage_statvfs(&dir, "data");
                let reading = lorica_cluster::NodeResources {
                    // Rounded to whole percent on the sender, so the
                    // wire carries the figure the gauge shows and
                    // nothing downstream decides how to round it.
                    cpu_percent: sampler.cpu_usage_percent().round().clamp(0.0, 100.0) as u32,
                    memory_used_bytes: sampler.memory_used_bytes(),
                    memory_total_bytes: sampler.memory_total_bytes(),
                    disk_used_bytes: disk.as_ref().map(|d| d.used_bytes).unwrap_or(0),
                    disk_total_bytes: disk.as_ref().map(|d| d.total_bytes).unwrap_or(0),
                };
                (sampler, reading)
            })
            .await;
            match sampled {
                Ok((returned, reading)) => {
                    sampler = returned;
                    sampler_replica.publish_reading(reading);
                }
                // The blocking pool refused or the task panicked. Keep
                // the previous reading rather than blanking the gauge:
                // a node that stopped sampling has not become idle.
                Err(e) => {
                    warn!(error = %e, "follower: resource sampling failed");
                    return;
                }
            }
        }
    });

    // Stream plane figures (Story 12.2 D-i). Off the heartbeat's task
    // because they need the store; the bind states the heartbeat carries
    // are read from the registry at every beat and do not wait on this.
    let usage_replica = Arc::clone(&replica);
    let stream_usage_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(STREAM_USAGE_INTERVAL);
        loop {
            ticker.tick().await;
            usage_replica.publish_stream_usage().await;
        }
    });

    // Renewal task (AC #12), jittered per process.
    let lead = renewal_lead();
    let renew_dialer = Arc::clone(&dialer);
    let renew_store = Arc::clone(store);
    let renew_connection = connection;
    let renewal_task = tokio::spawn(async move {
        let mut hold_until: Option<tokio::time::Instant> = None;
        loop {
            tokio::time::sleep(RENEWAL_CHECK_INTERVAL).await;
            // A refused renewal (the control plane's cooldown, or a
            // node no longer active) is not retried every check: that
            // would burn the per-session refusal budget on the control
            // plane for nothing.
            if hold_until.is_some_and(|until| tokio::time::Instant::now() < until) {
                continue;
            }
            let current = db_blocking(&renew_store, |store| {
                store.get_cluster_identity().map_err(internal)
            })
            .await;
            let Ok(Some(current)) = current else {
                continue;
            };
            if Utc::now() + lead < current.cert_not_after {
                continue;
            }
            let Some(session) = renew_connection.current() else {
                warn!("follower: certificate renewal due but the control plane is unreachable; will retry");
                continue;
            };
            match renew_once(&session.endpoint, &current, &renew_store).await {
                Ok((cert_pem, key_pem, not_after)) => {
                    let outcome = renew_dialer
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .as_ref()
                        .map(|d| {
                            d.update_identity(&cert_pem, &key_pem)
                                .map(|()| d.reconnect())
                        });
                    match outcome {
                        Some(Ok(())) => info!(
                            not_after = %not_after.to_rfc3339(),
                            "follower: node certificate renewed; reconnecting on it now"
                        ),
                        Some(Err(e)) => {
                            error!(error = %e, "follower: renewed identity rejected by the dialer")
                        }
                        None => {}
                    }
                }
                Err(e) => {
                    hold_until = Some(tokio::time::Instant::now() + RENEWAL_RETRY_AFTER_REFUSAL);
                    warn!(
                        error = %e,
                        retry_in_s = RENEWAL_RETRY_AFTER_REFUSAL.as_secs(),
                        "follower: certificate renewal failed; will retry"
                    );
                }
            }
        }
    });

    // Key reconciliation (AC #8). Driven by what this node is missing,
    // never by what generation it is on, and deliberately outside the
    // break-glass gate.
    let reconcile_handler = Arc::clone(&replica);
    let key_reconciler = tokio::spawn(async move {
        loop {
            tokio::time::sleep(KEY_RECONCILE_INTERVAL).await;
            reconcile_handler.reconcile_keys().await;
        }
    });

    // Leave watcher: the API wiped the identity; stop dialing so the
    // control plane sees the node go and no reconnect presents a
    // certificate this node no longer owns, and stop every task that
    // works for the fleet, so the node is standalone without a restart.
    // The tasks adopted later (the telemetry drain) are reached through
    // the shared `extra` list.
    let extra: Arc<StdMutex<Vec<JoinHandle<()>>>> = Arc::new(StdMutex::new(Vec::new()));
    let leave_dialer = Arc::clone(&dialer);
    let leave_extra = Arc::clone(&extra);
    let fleet_tasks: Vec<tokio::task::AbortHandle> = [
        &sampler_task,
        &stream_usage_task,
        &renewal_task,
        &key_reconciler,
    ]
    .into_iter()
    .map(JoinHandle::abort_handle)
    .collect();
    let leave_task = tokio::spawn(async move {
        while !*left_rx.borrow() {
            if left_rx.changed().await.is_err() {
                return;
            }
        }
        if let Some(dialer) = leave_dialer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            dialer.shutdown();
        }
        stop_fleet_tasks(&fleet_tasks, &leave_extra);
        warn!("follower: left the fleet; cluster session closed and fleet tasks stopped, this node is standalone");
    });

    warn!(
        node_id = %identity.node_id,
        node_name = %identity.node_name,
        control_plane = %identity.control_plane,
        cert_not_after = %identity.cert_not_after.to_rfc3339(),
        renewal_lead_days = lead.num_days(),
        applied_generation = applied_config.0,
        "follower mode: dialing the control plane"
    );
    if let Some(until) = break_glass_until {
        warn!(
            until = %until.to_rfc3339(),
            "follower: a break-glass window is still open; this node refuses replicated \
             configuration and keeps its local edits until the window ends"
        );
    }
    Ok(Some(FollowerPlane {
        runtime,
        dialer,
        tasks: vec![
            sampler_task,
            stream_usage_task,
            leave_task,
            renewal_task,
            key_reconciler,
        ],
        extra,
    }))
}

/// One renewal exchange: fresh keypair, `Renew` over the session,
/// persist the granted certificate with the new key.
async fn renew_once(
    endpoint: &lorica_command::RpcEndpoint<lorica_cluster::ClusterFrame>,
    current: &ClusterIdentity,
    store: &Arc<Mutex<ConfigStore>>,
) -> Result<(String, String, DateTime<Utc>), String> {
    let (spki_der, key_pem) =
        lorica_cluster::ca::generate_node_keypair().map_err(|e| e.to_string())?;
    let response = tokio::time::timeout(
        RENEWAL_TIMEOUT,
        endpoint.request(
            ClusterRequest::renew(Renew {
                public_key_der: spki_der,
            }),
            RENEWAL_TIMEOUT,
        ),
    )
    .await
    .map_err(|_| "timed out".to_string())?
    .map_err(|e| e.to_string())?;
    let Some(cluster_response::Body::RenewAck(ack)) = response.body else {
        return Err(format!(
            "control plane refused the renewal ({:?})",
            response.cluster_status()
        ));
    };
    let not_after = DateTime::parse_from_rfc3339(&ack.cert_not_after)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|e| format!("bad notAfter in the renewal: {e}"))?;
    let renewed = ClusterIdentity {
        cert_pem: ack.cert_pem.clone(),
        key_pem: key_pem.clone(),
        cert_not_after: not_after,
        ..current.clone()
    };
    db_blocking(store, move |store| {
        store.set_cluster_identity(&renewed).map_err(internal)
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok((ack.cert_pem, key_pem, not_after))
}

/// The wire form of this process's reserved ports. Destructured, so a
/// listener added to `ReservedPorts` fails to compile here until the
/// report carries it.
fn reserved_ports_report(ports: &crate::cli::ReservedPorts) -> lorica_cluster::ReservedPortsReport {
    let crate::cli::ReservedPorts {
        management,
        http,
        https,
        cluster,
        enrollment,
        automation,
    } = *ports;
    lorica_cluster::ReservedPortsReport::from(lorica_cluster::ReportedPorts {
        management,
        http,
        https,
        cluster,
        enrollment,
        automation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREVIOUS_KEY: &str = "-----BEGIN PRIVATE KEY-----\nprevious\n-----END PRIVATE KEY-----\n";
    const RENEWED_KEY: &str = "-----BEGIN PRIVATE KEY-----\nrenewed\n-----END PRIVATE KEY-----\n";

    /// A follower serving the previous pair of `c-1`, and the row a
    /// generation renewing it announced: another chain, another key
    /// digest, and an issuer certificate the stored row does not have.
    fn serving_the_previous_pair() -> (ConfigStore, HashMap<String, Certificate>, Certificate) {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let now = Utc::now();
        let previous = Certificate {
            id: "c-1".to_string(),
            domain: "web.example.com".to_string(),
            san_domains: vec!["web.example.com".to_string()],
            fingerprint: "previous".to_string(),
            cert_pem: "previous chain".to_string(),
            key_pem: PREVIOUS_KEY.to_string(),
            issuer: "Test Root".to_string(),
            not_before: now,
            not_after: now,
            is_acme: false,
            acme_auto_renew: false,
            created_at: now,
            acme_method: None,
            acme_dns_provider_id: None,
            adcs_authority_id: Some("adcs-1".to_string()),
            adcs_template: None,
            adcs_template_oid: None,
            adcs_request_id: None,
            acme_contact_email: None,
            issuer_cert_pem: None,
        };
        store
            .create_certificate(&previous)
            .expect("test setup: previous pair");
        let announced = Certificate {
            fingerprint: "renewed".to_string(),
            cert_pem: "renewed chain".to_string(),
            key_pem: lorica_config::canonical::key_material_digest(RENEWED_KEY),
            issuer_cert_pem: Some("Test Root certificate".to_string()),
            ..previous
        };
        let awaiting = HashMap::from([("c-1".to_string(), announced.clone())]);
        (store, awaiting, announced)
    }

    /// The key of a generation that left the previous pair serving lands
    /// on the row that generation announced, its issuer certificate
    /// included, not on the previous row.
    #[test]
    fn an_awaited_key_lands_on_the_announced_row_and_keeps_its_issuer() {
        let (store, mut awaiting, announced) = serving_the_previous_pair();
        let row = install_key(
            &store,
            &mut awaiting,
            false,
            "c-1",
            "chain in the push".to_string(),
            RENEWED_KEY.to_string(),
        )
        .expect("the announced key is installed");
        let stored = store.get_certificate("c-1").expect("reads").expect("row");
        assert_eq!(stored, row);
        assert_eq!(
            stored,
            Certificate {
                key_pem: RENEWED_KEY.to_string(),
                ..announced
            }
        );
        assert!(awaiting.is_empty(), "no longer awaited");
    }

    /// Inside a break-glass window the awaited key brings the announced
    /// chain, and what derives from it, issuer certificate included, onto
    /// the row as the operator left it: the other columns keep the local
    /// edits, and a pair the operator put there gives way to the
    /// announced one.
    #[test]
    fn an_awaited_key_in_a_break_glass_window_keeps_the_local_edits() {
        let (store, mut awaiting, announced) = serving_the_previous_pair();
        let mut edited = store.get_certificate("c-1").expect("reads").expect("row");
        edited.domain = "edited.example.com".to_string();
        edited.acme_auto_renew = true;
        edited.cert_pem = "operator's emergency chain".to_string();
        edited.key_pem = "operator's emergency key".to_string();
        store
            .update_certificate(&edited)
            .expect("test setup: the operator edits the row in the window");

        let row = install_key(
            &store,
            &mut awaiting,
            true,
            "c-1",
            "chain in the push".to_string(),
            RENEWED_KEY.to_string(),
        )
        .expect("the announced key is installed");
        assert_eq!(
            row,
            Certificate {
                cert_pem: announced.cert_pem.clone(),
                key_pem: RENEWED_KEY.to_string(),
                issuer: announced.issuer.clone(),
                not_before: announced.not_before,
                not_after: announced.not_after,
                san_domains: announced.san_domains.clone(),
                fingerprint: announced.fingerprint.clone(),
                issuer_cert_pem: announced.issuer_cert_pem.clone(),
                ..edited
            }
        );
        assert_eq!(
            store.get_certificate("c-1").expect("reads").expect("row"),
            row
        );
        assert!(awaiting.is_empty(), "no longer awaited");
    }

    /// A key other than the one the applied generation announced is
    /// refused, and the previous pair keeps serving.
    #[test]
    fn a_key_other_than_the_announced_one_is_refused() {
        let (store, mut awaiting, _) = serving_the_previous_pair();
        let before = store.get_certificate("c-1").expect("reads").expect("row");
        let other = "-----BEGIN PRIVATE KEY-----\nother\n-----END PRIVATE KEY-----\n";
        let refused = install_key(
            &store,
            &mut awaiting,
            false,
            "c-1",
            "renewed chain".to_string(),
            other.to_string(),
        )
        .expect_err("refused");
        assert!(refused.contains("announced"), "{refused}");
        assert_eq!(
            store.get_certificate("c-1").expect("reads").expect("row"),
            before
        );
        assert!(awaiting.contains_key("c-1"), "still awaited");
    }

    /// A certificate no applied generation awaits a key for takes the key
    /// onto its stored row; one with no row is refused.
    #[test]
    fn a_key_nobody_awaits_lands_on_the_stored_row_and_needs_one() {
        let (store, _, _) = serving_the_previous_pair();
        let mut awaiting = HashMap::new();
        let row = install_key(
            &store,
            &mut awaiting,
            false,
            "c-1",
            "pushed chain".to_string(),
            RENEWED_KEY.to_string(),
        )
        .expect("installed");
        assert_eq!(row.cert_pem, "pushed chain");
        assert_eq!(row.key_pem, RENEWED_KEY);
        assert_eq!(row.adcs_authority_id.as_deref(), Some("adcs-1"));
        assert!(install_key(
            &store,
            &mut awaiting,
            false,
            "absent",
            String::new(),
            RENEWED_KEY.to_string()
        )
        .is_err());
    }

    #[tokio::test]
    async fn leaving_stops_the_fleet_tasks_and_the_adopted_ones() {
        let forever = || tokio::spawn(std::future::pending::<()>());
        let own = forever();
        let adopted = StdMutex::new(vec![forever()]);
        stop_fleet_tasks(&[own.abort_handle()], &adopted);
        assert!(own.await.expect_err("stopped").is_cancelled());
        assert!(
            adopted.lock().expect("list").is_empty(),
            "every adopted task was taken and stopped"
        );
    }

    #[test]
    fn the_heartbeat_reports_every_reserved_listener_of_this_process() {
        // Each listener on its own port, so a field mapped onto another
        // comes back as a different value rather than passing by
        // coincidence.
        let ports = crate::cli::ReservedPorts {
            management: 9443,
            http: 8080,
            https: 8443,
            cluster: Some(9444),
            enrollment: Some(9445),
            automation: Some(9446),
        };
        let lorica_cluster::ReportedPorts {
            management,
            http,
            https,
            cluster,
            enrollment,
            automation,
        } = reserved_ports_report(&ports)
            .checked()
            .expect("a process's own ports are ports");
        assert_eq!(
            crate::cli::ReservedPorts {
                management,
                http,
                https,
                cluster,
                enrollment,
                automation,
            },
            ports
        );

        let plane_off = crate::cli::ReservedPorts {
            cluster: None,
            enrollment: None,
            automation: None,
            ..ports
        };
        let report = reserved_ports_report(&plane_off);
        assert_eq!(
            (report.cluster, report.enrollment, report.automation),
            (None, None, None),
            "a listener that is off is absent, never zero"
        );
    }

    #[test]
    fn renewal_lead_stays_inside_the_jitter_band() {
        for _ in 0..100 {
            let lead = renewal_lead();
            assert!(lead >= chrono::Duration::days(RENEWAL_LEAD_MIN_DAYS));
            assert!(lead <= chrono::Duration::days(RENEWAL_LEAD_MAX_DAYS));
        }
    }
}
