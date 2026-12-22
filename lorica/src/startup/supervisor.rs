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

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use lorica_api::logs::LogBuffer;
use lorica_api::server::AppState;
use lorica_api::system::SystemCache;
use lorica_api::traffic_history::TrafficHistory;
use lorica_config::validation::route as validation;
use lorica_config::ConfigStore;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use lorica::proxy_wiring::ProxyConfig;
use lorica::reload::reload_proxy_config;

use crate::cli::Cli;
use crate::startup;
use crate::startup::stream_plane;
use crate::startup::{
    persist_initial_password, restrict_key_permissions, shutdown_signal,
    try_init_otel_from_settings,
};

/// Wire shape a worker sends for each generic counter slot:
/// `(counter_name, [(label_key, label_value), ...], value)`.
type GenericCounterRow = (String, Vec<(String, String)>, u64);

/// Decode a worker's [`lorica_command::BanReportEntry`] wire row into the
/// supervisor-side ban tuple
/// `(ip, remaining_seconds, ban_duration_seconds, reason)`.
///
/// `reason` is an i32 on the wire; an unrecognized value (a legacy `0`,
/// or a future reason emitted by a newer worker) falls back to
/// [`lorica_api::ban::BanReason::WafCriticalRule`] rather than dropping
/// the row or mislabeling it, matching the worker-side decode in
/// `startup::worker`. Single source of truth for the metrics-report
/// ingestion sites that previously inlined this map closure verbatim.
fn decode_ban_report_entry(
    b: &lorica_command::BanReportEntry,
) -> (String, u64, u64, lorica_api::ban::BanReason) {
    (
        b.ip.clone(),
        b.remaining_seconds,
        b.ban_duration_seconds,
        lorica_api::ban::BanReason::from_i32(b.reason)
            .unwrap_or(lorica_api::ban::BanReason::WafCriticalRule),
    )
}

/// The part of a worker's message that goes in the log: it may be as
/// long as a frame.
fn worker_text(message: &str) -> &str {
    const LOGGED_MAX: usize = 1024;
    &message[..message.floor_char_boundary(LOGGED_MAX)]
}

/// Lift a worker's traffic-capture gauges out of its
/// [`lorica_command::MetricsReport`].
///
/// Both metrics-report ingestion sites need the same two fields, and
/// the supervisor's own gauges are always zero (the capture feature
/// runs in the workers), so this is where the fleet figure comes from.
/// The aggregation each one gets is decided in
/// [`lorica_api::workers::AggregatedMetrics`], not here.
fn capture_gauges_from(
    report: &lorica_command::MetricsReport,
) -> lorica_api::workers::CaptureGauges {
    lorica_api::workers::CaptureGauges {
        rules_active: report.capture_rules_active,
        inflight_bytes: report.capture_inflight_bytes,
    }
}

/// The request latency histograms a worker reported, in the shape the
/// aggregator sums.
fn request_latency_from(
    report: &lorica_command::MetricsReport,
) -> Vec<lorica_api::metrics::RouteLatency> {
    report
        .request_latency
        .iter()
        .flat_map(|latency| &latency.routes)
        .map(|entry| lorica_api::metrics::RouteLatency {
            route_id: entry.route_id.clone(),
            cumulative_counts: entry.cumulative_counts.clone(),
            sum_seconds: entry.sum_seconds,
            count: entry.count,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Supervisor mode (Unix only): forks workers, runs API server, monitors workers
// ---------------------------------------------------------------------------

/// Reload-bundle members the supervisor applies before it starts any
/// worker and before every worker reload. A member that stores a value
/// it generated (the bot HMAC secret on a fresh install, or after a
/// change cleared it) is generated here only: a worker reads the stored
/// value and never stores one of its own, so every worker reads this
/// one.
const MEMBERS_SETTLED_BEFORE_WORKERS: &[lorica::reload::ReloadMember] =
    &[lorica::reload::ReloadMember::BotSecret];

/// Apply [`MEMBERS_SETTLED_BEFORE_WORKERS`] to `store`.
async fn apply_members_before_workers(store: &Arc<Mutex<ConfigStore>>) {
    for member in MEMBERS_SETTLED_BEFORE_WORKERS {
        member.apply(store).await;
    }
}

/// Run [`apply_members_before_workers`] on the store the migrations just
/// opened. The workers are forked while this process still has a single
/// thread, so the members run on a current-thread runtime, which starts
/// no thread of its own and is gone before the fork.
fn settle_members_before_workers(store: ConfigStore) {
    let runtime = match tokio::runtime::Builder::new_current_thread().build() {
        Ok(runtime) => runtime,
        Err(e) => {
            error!(error = %e, "failed to build the runtime that settles state before workers");
            std::process::exit(1);
        }
    };
    runtime.block_on(apply_members_before_workers(&Arc::new(Mutex::new(store))));
}

pub(crate) fn run_supervisor(cli: Cli) {
    use lorica_command::CommandChannel;
    use lorica_worker::manager::{WorkerConfig, WorkerEvent, WorkerManager};
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
    use std::time::Duration;
    use tokio::sync::broadcast;

    use crate::startup::hot_upgrade;

    let data_dir_path = PathBuf::from(&cli.data_dir);

    // The generation this process takes over from, by the parent pid it
    // has at start: it drains until its report arrives or it is no
    // longer this process's parent (Story 12.11 D-h).
    let predecessor: Option<u32> = cli.hot_upgrade.then(std::os::unix::process::parent_id);

    // Hot upgrade (Story 8.4), NEW supervisor side: pull the inherited
    // listening sockets from the outgoing supervisor's transfer socket
    // BEFORE any other startup work, so we bind/adopt the transfer socket
    // well within the old side's connect-retry budget. The pulled FDs are
    // the SAME kernel listening sockets the old workers accept on, so the
    // overlap never drops a connection.
    let inherited: Option<hot_upgrade::InheritedListeners> = if cli.hot_upgrade {
        match hot_upgrade::pull_inherited_listeners(&data_dir_path, cli.management_port) {
            Ok(i) => {
                info!(
                    proxy_listeners = i.proxy.len(),
                    has_management = i.management.is_some(),
                    // The operational cluster listener is handed off
                    // (Story 9.2); the enrollment one is not (its
                    // socket is only bound while a join token is
                    // live, and it rebinds on the next liveness edge).
                    cluster_listeners = i.cluster.len(),
                    automation_listeners = i.automation.len(),
                    stream_tcp_listeners = i.stream_tcp.len(),
                    stream_udp_slots = i.stream_udp.len(),
                    "hot upgrade: pulled inherited listeners from outgoing supervisor"
                );
                Some(i)
            }
            Err(e) => {
                error!(error = %e, "hot upgrade: failed to pull inherited listeners; aborting");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let worker_count = cli.workers.resolved();

    // Hot upgrade, NEW side (Story 12.16): one live-transfer channel per
    // worker, pulled from the outgoing supervisor right after the
    // listeners and handed to each worker in its fork bundle. None when
    // the outgoing binary offers none or runs another worker count:
    // its connections then drain, as every earlier upgrade did.
    let inbound_transfer: Vec<std::os::fd::OwnedFd> = if cli.hot_upgrade && worker_count > 0 {
        hot_upgrade::pull_transfer_channels(&data_dir_path, worker_count)
    } else {
        Vec::new()
    };

    // The ports this node's listeners hold, for the workers' stream
    // engines, which never connect to them (Story 12.3 D-m). Workers are
    // forked before the cluster plane starts, so its binds are read the
    // way the plane validates them; an invalid one stops the process
    // when the plane starts.
    let worker_reserved_ports = {
        let listener_ports = crate::cli::ReservedPorts {
            management: cli.management_port,
            http: cli.http_port,
            https: cli.https_port,
            cluster: None,
            enrollment: None,
            automation: None,
        };
        let cluster_binds = cli.cluster_listen.as_deref().and_then(|value| {
            crate::cli::validate_cluster_listen(
                value,
                cli.cluster_enrollment_listen.as_deref(),
                cli.cluster_advertise.as_deref(),
                listener_ports,
                cli.cluster_listen_any,
            )
            .ok()
        });
        crate::cli::ReservedPorts {
            cluster: cluster_binds.as_ref().map(|b| b.operational.port()),
            enrollment: cluster_binds.as_ref().map(|b| b.enrollment.port()),
            automation: cli
                .automation_listen
                .as_deref()
                .and_then(crate::cli::requested_port),
            ..listener_ports
        }
    };

    let config = WorkerConfig {
        worker_count,
        data_dir: cli.data_dir.clone(),
        log_level: cli.log_level.clone(),
        log_format: cli.log_format.clone(),
        log_file: cli.log_file.clone(),
        http_addr: format!("0.0.0.0:{}", cli.http_port),
        https_addr: Some(format!("0.0.0.0:{}", cli.https_port)),
        https_port: cli.https_port,
        upstream_crl_file: cli.upstream_crl_file.clone(),
        reserved_ports: Some(crate::cli::reserved_ports_arg(worker_reserved_ports)),
    };

    // Run DB migrations BEFORE forking workers to avoid SQLite lock contention.
    // Workers will open the DB after migrations are complete.
    {
        let data_dir = PathBuf::from(&cli.data_dir);
        let _ = std::fs::create_dir_all(&data_dir);
        let key_path = data_dir.join("encryption.key");
        let encryption_key = match lorica_config::crypto::EncryptionKey::load_or_create(&key_path) {
            Ok(key) => Some(key),
            Err(e) => {
                error!(
                    error = %e,
                    path = %key_path.display(),
                    "failed to load encryption key - database will open WITHOUT encryption. \
                     Certificate private keys and notification credentials will be stored in cleartext. \
                     Fix the key file permissions or path and restart."
                );
                None
            }
        };
        let db_path = data_dir.join("lorica.db");
        match ConfigStore::open(&db_path, encryption_key) {
            Ok(store) => {
                // Story 9.1 AC #7 interlock: a NEW supervisor taking
                // over via --hot-upgrade bumps the takeover epoch
                // BEFORE it serves anything. Cluster sessions (Story
                // 9.2) tag themselves with the epoch they were
                // accepted under and the registry fences older
                // epochs, so a follower never holds two live sessions
                // for one node_id during the old/new overlap.
                if cli.hot_upgrade {
                    match store.increment_cluster_takeover_epoch() {
                        Ok(epoch) => info!(epoch, "hot upgrade: took cluster takeover epoch"),
                        Err(e) => {
                            error!(error = %e, "hot upgrade: failed to take cluster takeover epoch");
                            std::process::exit(1);
                        }
                    }
                }
                settle_members_before_workers(store);
            }
            Err(e) => {
                error!(error = %e, "failed to run database migrations before forking workers");
                std::process::exit(1);
            }
        }
        info!("database migrations completed, forking workers");
    }

    // Create the shared-memory region BEFORE forking so every worker
    // inherits a mapping to the same pages. See
    // docs/architecture/worker-shared-state.md § 5.
    // The returned &'static reference outlives the fork; the OwnedFd is
    // passed to every worker via SCM_RIGHTS and is closed in the
    // supervisor once all workers have received it (workers then keep
    // the pages alive via their own OwnedFd inside `open_worker`).
    let (shmem_region, shmem_fd) = match lorica_shmem::SharedRegion::create_supervisor() {
        Ok(pair) => pair,
        Err(e) => {
            error!(error = %e, "failed to create shared-memory region");
            std::process::exit(1);
        }
    };
    info!(
        bytes = lorica_shmem::REGION_SIZE,
        "shared-memory region created; forking workers"
    );

    // Fork workers BEFORE creating any threads/runtime
    let mut manager = WorkerManager::new(config);
    // Hand the memfd to the manager so every forked worker receives it
    // alongside the listener FDs.
    {
        use std::os::fd::AsRawFd;
        manager.set_shmem_fd(Some(shmem_fd.as_raw_fd()));
    }
    manager.set_inbound_transfer_channels(inbound_transfer);
    // On a hot upgrade, build workers from the inherited listening
    // sockets (same kernel sockets the old workers accept on); otherwise
    // bind fresh ones. Either path captures long-lived handoff dups so
    // THIS supervisor can itself be upgraded later.
    let manager_start = match inherited {
        Some(ref inh) => manager.start_with_inherited_listeners(inh.proxy.clone()),
        None => manager.start(),
    };
    if let Err(e) = manager_start {
        error!(error = %e, "failed to start worker processes");
        std::process::exit(1);
    }
    // The supervisor keeps the fd alive (via `shmem_fd`) for the
    // eviction task and any later supervisor-side reads/writes.

    // Capture the proxy listening sockets to hand over on a future hot
    // upgrade. These raw FDs stay owned by the manager for its lifetime.
    let handoff_proxy_fds: Vec<(String, RawFd)> = manager.handoff_listen_fds();

    info!(
        worker_count = manager.worker_count(),
        "all workers spawned, starting supervisor services"
    );

    // Pre-bind (or adopt) the management-API listening socket in the
    // supervisor itself so it can be handed over on a hot upgrade with no
    // rebind gap. On the new side we adopt the inherited management FD; on
    // a fresh start we bind 127.0.0.1:<port>. We keep a long-lived dup
    // (`mgmt_handoff_listener`) for the next upgrade and pass the original
    // to the API task.
    let mgmt_listener: std::net::TcpListener = match inherited.as_ref().and_then(|i| i.management) {
        Some(fd) => {
            // SAFETY: `fd` was just received via SCM_RIGHTS in
            // `pull_inherited_listeners` and is owned exclusively here; it
            // refers to the same kernel listening socket the old API served
            // on, so adopting it avoids a rebind gap on the management port.
            unsafe { std::net::TcpListener::from_raw_fd(fd) }
        }
        None => match std::net::TcpListener::bind(("127.0.0.1", cli.management_port)) {
            Ok(l) => l,
            Err(e) => {
                error!(error = %e, port = cli.management_port, "failed to bind management listener");
                std::process::exit(1);
            }
        },
    };
    if let Err(e) = mgmt_listener.set_nonblocking(true) {
        error!(error = %e, "failed to set management listener non-blocking");
        std::process::exit(1);
    }
    let mgmt_handoff_listener: std::net::TcpListener = match mgmt_listener.try_clone() {
        Ok(l) => l,
        Err(e) => {
            error!(error = %e, "failed to duplicate management listener for handoff");
            std::process::exit(1);
        }
    };
    let mgmt_handoff_fd: RawFd = mgmt_handoff_listener.as_raw_fd();

    // Extract raw FDs from worker handles before entering the tokio runtime.
    // CommandChannel::from_raw_fd requires a tokio runtime, so we take the raw FDs
    // here and create channels inside block_on. Each worker has two channels:
    // the legacy `cmd` socketpair (for Heartbeat/ConfigReload/BanIp/Shutdown)
    // and the pipelined `rpc` socketpair (for WPAR-1 token-bucket sync and
    // future WPAR RPCs).
    let worker_fds: Vec<(u32, i32, RawFd, RawFd)> = manager
        .workers_mut()
        .iter_mut()
        .filter_map(|w| {
            let cmd = w.take_cmd_fd()?;
            let rpc = w.take_rpc_fd()?;
            Some((
                w.id(),
                w.pid().as_raw(),
                cmd.into_raw_fd(),
                rpc.into_raw_fd(),
            ))
        })
        .collect();
    // The third channel of each worker, the stream control one (Story
    // 12.2 D-a), registered with the runtime below.
    let stream_ctl_fds: Vec<(u32, OwnedFd)> = manager
        .workers_mut()
        .iter_mut()
        .filter_map(|w| Some((w.id(), w.take_stream_ctl_fd()?)))
        .collect();

    // Now start the async runtime for API server + worker monitoring
    let rt = tokio::runtime::Runtime::new().expect("failed to create tokio runtime");
    rt.block_on(async move {
        let data_dir = PathBuf::from(&cli.data_dir);
        if let Err(e) = std::fs::create_dir_all(&data_dir) {
            error!(error = %e, path = %data_dir.display(), "failed to create data directory");
            std::process::exit(1);
        }
        // Drain reports a crash left behind (Story 12.11 D-g); a young
        // one may still be awaited by a chained upgrade and is kept.
        match hot_upgrade::remove_stale_drain_reports(
            &data_dir,
            std::process::id(),
            hot_upgrade::DRAIN_REPORT_WAIT,
        ) {
            Ok(removed) => {
                for path in removed {
                    info!(path = %path.display(), "hot upgrade: stale drain report deleted");
                }
            }
            Err(e) => warn!(error = %e, "hot upgrade: stale drain reports not cleaned up"),
        }

        // Load or create encryption key for certificate private keys at rest
        let key_path = data_dir.join("encryption.key");
        let encryption_key = match lorica_config::crypto::EncryptionKey::load_or_create(&key_path) {
            Ok(k) => k,
            Err(e) => {
                error!(error = %e, "failed to load/create encryption key");
                std::process::exit(1);
            }
        };
        restrict_key_permissions(&key_path);

        let db_path = data_dir.join("lorica.db");
        let store = match ConfigStore::open(&db_path, Some(encryption_key)) {
            Ok(s) => s,
            Err(e) => {
                error!(error = %e, "failed to open configuration database");
                std::process::exit(1);
            }
        };
        // Restrict database file permissions (contains encrypted private keys)
        restrict_key_permissions(&db_path);

        match lorica_api::auth::ensure_admin_user(&store) {
            Ok(Some(password)) => match persist_initial_password(&data_dir, &password) {
                Ok(path) => {
                    println!();
                    println!("  ===================================================");
                    println!("  Initial admin password written to (mode 0600):");
                    println!("    {}", path.display());
                    println!("  Read it with:  sudo cat {}", path.display());
                    println!(
                        "  Login at https://localhost:{}/ (self-signed cert - accept the browser warning)",
                        cli.management_port
                    );
                    println!("  You will be asked to change it on first login,");
                    println!("  after which you can delete that file.");
                    println!("  ===================================================");
                    println!();
                    info!(path = %path.display(), "admin user created (first run); password written to 0600 file");
                }
                Err(e) => {
                    // Last resort: never lose the only copy of the
                    // bootstrap credential. Fall back to stdout (journal)
                    // with a warning so the operator can still log in.
                    warn!(error = %e, "failed to write initial password file; printing to stdout as fallback");
                    println!();
                    println!("  ===================================================");
                    println!("  Initial admin password: {password}");
                    println!(
                        "  Login at https://localhost:{}/ (self-signed cert - accept the browser warning)",
                        cli.management_port
                    );
                    println!("  You will be asked to change it on first login.");
                    println!("  ===================================================");
                    println!();
                }
            },
            Ok(None) => {}
            Err(e) => {
                error!(error = %e, "failed to ensure admin user");
                std::process::exit(1);
            }
        }

        // A store that will not open is retried, alerted on and shown
        // on every dashboard page, never fatal: see
        // `startup::log_store_health`. Each worker opens its own.
        let log_store = startup::log_store_health::open_log_store(
            &data_dir,
            startup::log_store_health::LogStoreRole::Supervisor,
        );
        // The workers count the requests; this process marks the minutes
        // the node recorded.
        let traffic_history = TrafficHistory::start(data_dir.clone(), true);

        let store = Arc::new(Mutex::new(store));
        let log_buffer = Arc::new(LogBuffer::new(10_000));
        let active_connections = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let worker_metrics = Arc::new(lorica_api::workers::WorkerMetrics::new());

        try_init_otel_from_settings(&store, "supervisor").await;

        // Supervisor-side GeoIP / ASN state. Workers load the `.mmdb`
        // files from disk at fork and keep their own copy (see the
        // corresponding block in `run_worker`), so the supervisor's
        // job here is to keep the on-disk files fresh via the auto-
        // update task AND to expose a registered resolver handle so
        // the config-reload hook can spawn / abort the updater on
        // `*_auto_update_enabled` toggles from the dashboard.
        //
        // The actual spawn happens inside `apply_geoip_settings_from_store`
        // / `apply_asn_settings_from_store` (called from the first
        // `reload_proxy_config` below), which reads the persisted
        // flag and starts the updater when it is true. This unifies
        // the boot-time path with the runtime hot-reload path so the
        // two can never drift.
        let supervisor_geoip = std::sync::Arc::new(lorica_geoip::GeoIpResolver::empty());
        let supervisor_asn = std::sync::Arc::new(lorica_geoip::AsnResolver::empty());
        // Handle registration shared with worker / single-process
        // modes (audit H-9, see `startup::init_geo_resolver_handles`).
        // No rDNS in the supervisor: it never evaluates
        // bot-protection bypasses.
        startup::init_geo_resolver_handles(&supervisor_geoip, &supervisor_asn, None);
        // The workers count the proxy-wide rate in the shared region,
        // which this process maps too.
        lorica_api::security_summary::register_flood_probe(Box::new(move || {
            lorica::proxy_wiring::filters::shared_proxy_rps(shmem_region, lorica_shmem::now_ns())
        }));
        // `apply_supervisor_settings_from_store` boot call happens
        // below, AFTER `register_supervisor_reload_trigger`, so the
        // "is_supervisor" guard in `apply_auto_update_flip` sees the
        // trigger in place and allows the spawn.

        // UDS log stream: workers send access logs in real-time to the supervisor
        let log_listener = super::worker_lines::bind(&data_dir.join("log.sock"))
            .expect("failed to bind log socket");
        let log_sink = Arc::clone(&log_buffer);
        tokio::spawn(super::worker_lines::serve(
            log_listener,
            "log.sock",
            move |line: &[u8]| {
                // Workers persist access logs directly via their own
                // LogStore, so we only push to the in-memory buffer
                // here (for WebSocket streaming to the dashboard).
                if let Ok(entry) = serde_json::from_slice::<lorica_api::logs::LogEntry>(line) {
                    log_sink.push(entry);
                }
            },
        ));

        // Shared-memory region eviction task. The supervisor is the sole
        // evictor; workers only read and increment. See
        // docs/architecture/worker-shared-state.md § 5.4. Cadence and
        // staleness come from `lorica_shmem::DEFAULT_SCAN_INTERVAL` (60s)
        // and `DEFAULT_STALE_AFTER` (5 min) respectively.
        {
            let region = shmem_region;
            tokio::spawn(async move {
                let mut tick =
                    tokio::time::interval(lorica_shmem::DEFAULT_SCAN_INTERVAL);
                tick.set_missed_tick_behavior(
                    tokio::time::MissedTickBehavior::Delay,
                );
                tick.tick().await; // skip the immediate tick
                let stale_ns = lorica_shmem::DEFAULT_STALE_AFTER.as_nanos() as u64;
                loop {
                    tick.tick().await;
                    let now = lorica_shmem::now_ns();
                    let stats = lorica_shmem::evict_once(region, now, stale_ns);
                    lorica_shmem::eviction::log_pass(stats);
                }
            });
        }

        // Broadcast channel: API config changes fan out to all per-worker tasks
        let (reload_bc_tx, _) = broadcast::channel::<u64>(16);
        // Broadcast channel: supervisor sends BanIp commands to all
        // per-worker tasks. Capacity 1024: large enough to absorb a
        // sweep-like burst from `/api/v1/bans/bulk` or a WAF flood
        // without tripping `RecvError::Lagged` under normal load. If
        // a worker still lags, the drop count is exported via the
        // `lorica_ban_broadcast_lagged_total{worker_id}` Prometheus
        // counter and the ban is still persisted to SQLite, so the
        // next `ConfigReload` picks it up.
        // The reason rides with the ban (Story 9.6 AC #10): a
        // fleet-wide operator ban and a local WAF auto-ban are
        // different events, and a worker that labelled every ban as
        // an auto-ban would make the two indistinguishable in
        // `GET /api/v1/bans` and in the fleet view.
        let (ban_bc_tx, _) = broadcast::channel::<(String, u64, i32)>(1024);
        // Operator actions on state each worker holds (an unban, a
        // blocklist refetch), fanned out the same way as the bans.
        let (directive_bc_tx, _) = broadcast::channel::<lorica_api::workers::WorkerDirective>(
            lorica_api::workers::WORKER_DIRECTIVE_CAPACITY,
        );
        let (config_reload_tx, mut config_reload_rx) = tokio::sync::watch::channel(0u64);

        // Register the watch sender with the reload module so the
        // GeoIP / ASN auto-update task can bump it after every
        // successful download. That triggers the worker reload
        // coordinator below, which makes the freshly-downloaded
        // .mmdb visible to the data plane without a manual save.
        lorica::reload::register_supervisor_reload_trigger(config_reload_tx.clone());
        tokio::spawn(lorica::reload::stop_auto_updaters_on(
            lorica_api::shutdown::token(),
        ));

        // Fire the hot-reload path once at boot so the updater
        // tasks spawn if `*_auto_update_enabled` is persisted true.
        // Must run AFTER `register_supervisor_reload_trigger` above
        // so the supervisor-guard in `apply_auto_update_flip` lets
        // the spawn through.
        lorica::reload::apply_supervisor_settings_from_store(&store).await;

        // Per-worker RPC endpoint table. Used by the config-reload
        // coordinator (§ 7 WPAR-8) to fan out `ConfigReloadPrepare`
        // and `ConfigReloadCommit` in two phases. Each worker's spawn
        // block inserts here; on worker crash + respawn the table is
        // updated with the new endpoint.
        let worker_rpc_endpoints: Arc<
            dashmap::DashMap<u32, lorica_command::RpcEndpoint>,
        > = Arc::new(dashmap::DashMap::new());
        // Monotonic generation counter owned by the supervisor. Every
        // coordinated Prepare+Commit round bumps it so late/reordered
        // workers detect stale Prepares via `GenerationGate::observe`.
        let reload_generation: Arc<std::sync::atomic::AtomicU64> =
            Arc::new(std::sync::atomic::AtomicU64::new(0));

        // Cross-worker authoritative token buckets and the per-route
        // policy cache that sizes them. Every `RateLimitDelta` RPC from
        // a worker drains its consumption into the bucket for each key
        // and replies with the current token count, or `untracked` for
        // a key with no limit behind it. Policies are dropped on every
        // config change (see the reload bridge below), buckets by the
        // idle prune spawned here. See docs/architecture/worker-shared-state.md § 6.
        let rate_limits: Arc<lorica::proxy_wiring::SupervisorRateLimits> =
            Arc::new(lorica::proxy_wiring::SupervisorRateLimits::new());
        {
            let rate_limits = Arc::clone(&rate_limits);
            tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(lorica::proxy_wiring::rate_limit::BUCKET_PRUNE_INTERVAL);
                ticker.tick().await; // skip the immediate tick
                loop {
                    ticker.tick().await;
                    rate_limits.prune_idle(
                        lorica_shmem::now_ns(),
                        lorica::proxy_wiring::rate_limit::BUCKET_IDLE_TTL,
                    );
                }
            });
        }

        // Shared by the config-reload bridge (spawned once the
        // alerting stack exists, below) and the per-worker heartbeat
        // tasks.
        let sequence = Arc::new(AtomicU64::new(1));

        // Aggregated metrics from all workers (shared with API)
        let aggregated_metrics = Arc::new(lorica_api::workers::AggregatedMetrics::new());

        // Track per-worker task handles so we can abort stale tasks on restart
        let worker_task_handles: Arc<parking_lot::Mutex<std::collections::HashMap<u32, tokio::task::JoinHandle<()>>>> =
            Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new()));

        // Cross-worker forward-auth verdict cache. Workers issue
        // `VerdictLookup` before calling the auth upstream and
        // `VerdictPush` after a successful Allow. A single shared cache
        // means every worker sees Allow verdicts populated by any peer
        // and a session revocation invalidates them uniformly. See
        // design § 7 WPAR-2.
        let verdict_cache: Arc<SupervisorVerdictCache> =
            Arc::new(SupervisorVerdictCache::new());

        // Cross-worker circuit breaker state. Workers ask the
        // supervisor whether a request to `(route, backend)` should be
        // admitted and report back the outcome; the supervisor owns
        // the Closed/Open/HalfOpen state machine so probe admission
        // never races across workers. See design § 7 WPAR-3.
        let breaker_registry: Arc<SupervisorBreakerRegistry> = Arc::new(
            SupervisorBreakerRegistry::new(
                lorica_config::models::CIRCUIT_BREAKER_FAILURE_THRESHOLD,
                Duration::from_secs(lorica_config::models::CIRCUIT_BREAKER_COOLDOWN_S),
            )
            .publishing_to(shmem_region),
        );
        breaker_registry.follow_config(&*store.lock().await);

        // Shared shutdown flag. Set by the SIGTERM handler before
        // `manager.shutdown_all()` so the worker monitor short-circuits
        // crash-event respawns and the per-worker heartbeat tasks stop
        // probing workers that were just SIGTERM'd (avoids a burst of
        // "heartbeat send failed: Broken pipe" warnings at every
        // shutdown).
        let shutting_down = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // Create WAF engine in supervisor for API access (rules listing,
        // blocklist toggle, events). Workers have their own engines for
        // real-time evaluation in the proxy pipeline. The IP blocklist is
        // the exception: this process is the only one that fetches it,
        // and every list it loads reaches each worker through its
        // command task (`blocklist_share`), so the node enforces one list.
        let waf_engine = Arc::new(lorica_waf::WafEngine::new());
        let waf_event_buffer = waf_engine.event_buffer();
        let waf_rule_count = waf_engine.rule_count();
        let blocklist_share = lorica::blocklist_share::share_with_workers(waf_engine.ip_blocklist());

        // Spawn a per-worker task that handles both config reload and heartbeat
        // No shared Mutex - each worker has its own channel and task
        for (worker_id, worker_pid, raw_fd, rpc_raw_fd) in worker_fds {
            // SAFETY: raw_fd is a valid file descriptor from the socketpair
            // created by WorkerManager::spawn_workers(), passed to this task
            // immediately after fork. The fd is exclusively owned by this task.
            let channel = match unsafe { CommandChannel::from_raw_fd(raw_fd) } {
                Ok(ch) => ch,
                Err(e) => {
                    error!(worker_id, error = %e, "failed to create command channel");
                    continue;
                }
            };
            let reload_rx = reload_bc_tx.subscribe();
            let ban_rx = ban_bc_tx.subscribe();
            let directive_rx = directive_bc_tx.subscribe();
            let hb_seq = Arc::clone(&sequence);
            let hb_metrics = Arc::clone(&worker_metrics);
            let agg_metrics = Arc::clone(&aggregated_metrics);
            let hb_shutting_down = Arc::clone(&shutting_down);

            // Pipelined RPC channel task: consumes the per-worker
            // RpcEndpoint stream and handles RateLimitDelta /
            // VerdictLookup / VerdictPush / BreakerQuery /
            // BreakerReport. Spawned alongside the legacy channel
            // task ; dies with the worker. Same wiring is re-issued
            // by the crash branch in `monitor_workers` (audit C-1
            // closure) - both call sites go through one helper so a
            // new RPC variant is wired uniformly.
            spawn_supervisor_rpc_handler(
                worker_id,
                rpc_raw_fd,
                Arc::clone(&rate_limits),
                Arc::clone(&store),
                Arc::clone(&verdict_cache),
                Arc::clone(&breaker_registry),
                Arc::clone(&worker_rpc_endpoints),
            );

            let handle = spawn_worker_channel_task(
                worker_id,
                worker_pid,
                channel,
                ban_rx,
                directive_rx,
                reload_rx,
                blocklist_share.clone(),
                hb_seq,
                hb_shutting_down,
                hb_metrics,
                agg_metrics,
            );
            worker_task_handles.lock().insert(worker_id, handle);
        }

        // Bug 1 fix: Create a ProxyConfig for health checks in supervisor mode.
        // The supervisor does not route traffic, but it needs a ProxyConfig to
        // resolve backend topologies for health check decisions. It also triggers
        // reload_proxy_config so the health loop sees updated backends.
        let proxy_config = Arc::new(ArcSwap::from_pointee(ProxyConfig::default()));
        if let Err(e) = reload_proxy_config(&store, &proxy_config, None).await {
            warn!(error = %e, "supervisor: failed to load initial proxy config for health checks");
        }

        // Create non-blocking alert sender (broadcast channel for proxy/health/acme -> dispatcher)
        let alert_sender = lorica_notify::AlertSender::new(256);

        // UDS WAF event stream: workers forward WAF events to the supervisor
        let waf_listener = super::worker_lines::bind(&data_dir.join("waf.sock"))
            .expect("failed to bind WAF socket");
        // The auto-ban settings, read once here and again on every
        // config change, so the per-line path reads no store.
        let waf_ban_policy = {
            let s = store.lock().await;
            Arc::new(ArcSwap::from_pointee(
                super::waf_forward::WafBanPolicy::load(&s),
            ))
        };
        {
            let policy = Arc::clone(&waf_ban_policy);
            let policy_store = Arc::clone(&store);
            let mut changes = config_reload_tx.subscribe();
            tokio::spawn(async move {
                while changes.changed().await.is_ok() {
                    let s = policy_store.lock().await;
                    policy.store(Arc::new(super::waf_forward::WafBanPolicy::load(&s)));
                }
            });
        }
        // The supervisor is the sole WAF ban issuer (see
        // `SupervisorWafIngest::check_auto_ban`) and relays the
        // rate-limit bans workers decide to every worker (see
        // `SupervisorWafIngest::handle_rate_limit_ban`).
        let waf_ingest = Arc::new(super::waf_forward::SupervisorWafIngest {
            engine: Arc::clone(&waf_engine),
            alerts: alert_sender.clone(),
            ban_tx: ban_bc_tx.clone(),
            policy: waf_ban_policy,
            shmem: shmem_region,
        });
        tokio::spawn(super::worker_lines::serve(
            waf_listener,
            "waf.sock",
            move |line: &[u8]| waf_ingest.handle_line(line),
        ));

        // Restore WAF state (IP blocklist flag and source, disabled + custom rules)
        supervisor_restore_waf_state(&store, &waf_engine).await;
        // The list this node last installed, until the first fetch
        // lands, and every list fetched from here on saved for the next
        // start.
        lorica::blocklist_share::keep_across_restarts(
            waf_engine.ip_blocklist(),
            &lorica_api::waf::BlocklistSource::stored(&*store.lock().await),
            &data_dir,
        );

        // Tracker shared by every background task that must drain on
        // shutdown (blocklist refresh, ACME polling, session GC,
        // backend drain, loadtest driver). The shutdown path below
        // calls `close(); wait().await` on its clone.
        let task_tracker = tokio_util::task::TaskTracker::new();

        // IP blocklist: the first fetch at once, then the refresh, from
        // the stored source at the stored interval, both followed across
        // reloads. Spawned, so an unreachable source delays nothing else
        // of the start.
        let _blocklist_refresh = lorica_api::waf::spawn_blocklist_refresh(
            Arc::clone(&waf_engine),
            lorica::reload::follow_blocklist_source(&store).await,
            &task_tracker,
        );

        // Notification dispatcher + alert bridge + probe scheduler +
        // SLA collector cluster, shared with single-process mode
        // (audit H-9, see `startup::start_alerting_stack`). The
        // notification history is re-read from the dispatcher at
        // AppState build below, so the handle is discarded here.
        let startup::AlertingStack {
            notify_dispatcher,
            notification_history: _,
            probe_scheduler,
            sla_collector,
            stream_sla_collector,
        } = startup::start_alerting_stack(
            &store,
            &alert_sender,
            log_store.clone(),
            &task_tracker,
        )
        .await;
        let _log_store_retry = startup::log_store_health::spawn_log_store_retry(
            log_store.clone(),
            data_dir.clone(),
            startup::log_store_health::LogStoreRole::Supervisor,
            startup::log_store_health::LOG_STORE_RETRY_INTERVAL,
        );
        // Watches the workers too: their state arrives with their
        // metrics reports, and this is the process that can alert.
        let _log_store_watch = startup::log_store_health::spawn_log_store_watch(
            alert_sender.clone(),
            startup::log_store_health::LOG_STORE_WATCH_INTERVAL,
        );

        // Start API server
        let api_store = Arc::clone(&store);
        let api_log_buffer = Arc::clone(&log_buffer);
        let api_active_connections = Arc::clone(&active_connections);
        let api_log_store = log_store.store();
        let api_worker_metrics = Arc::clone(&worker_metrics);
        let api_aggregated_metrics = Arc::clone(&aggregated_metrics);
        let api_worker_directives = directive_bc_tx.clone();
        // Pipelined metrics refresher (WPAR-7 pull-on-scrape). Captures
        // the per-worker RPC endpoint map, the AggregatedMetrics
        // handle, and a dedup lock so concurrent /metrics scrapes
        // collapse into a single supervisor fan-out. Lives for the
        // lifetime of the API task.
        let refresher_endpoints = Arc::clone(&worker_rpc_endpoints);
        let refresher_aggregated = Arc::clone(&aggregated_metrics);
        let refresher_dedup: Arc<tokio::sync::Mutex<Option<Instant>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let api_metrics_refresher: lorica_api::server::MetricsRefresher = Arc::new(move || {
            let endpoints = Arc::clone(&refresher_endpoints);
            let aggregated = Arc::clone(&refresher_aggregated);
            let dedup = Arc::clone(&refresher_dedup);
            Box::pin(pull_all_metrics_via_rpc(
                endpoints,
                aggregated,
                dedup,
                METRICS_PULL_PER_WORKER_TIMEOUT,
                METRICS_PULL_DEDUP_TTL,
            ))
        });
        let clearer_endpoints = Arc::clone(&worker_rpc_endpoints);
        let api_worker_telemetry_clearer: lorica_api::workers::WorkerTelemetryClearer =
            Arc::new(move |request| {
                Box::pin(clear_worker_telemetry_via_rpc(
                    Arc::clone(&clearer_endpoints),
                    request,
                ))
            });
        let management_port = cli.management_port;
        let api_db_path = db_path.clone();
        // `task_tracker` is already defined above (before the WAF
        // blocklist refresh spawn). Re-use its clones for the API
        // task's AppState and the shutdown drain path.
        let api_task_tracker = task_tracker.clone();
        let shutdown_task_tracker = task_tracker.clone();
        // Clone the alert sender so the ACME renewal + cert-expiry
        // background tasks spawned inside the API tail can surface
        // alerts through the same dispatcher the health / WAF paths
        // already use. The tail itself is shared with single-process
        // mode (audit H-9, see `startup::run_api_server`; v1.5.2 fix:
        // worker mode was missing auto-renewal entirely).
        let api_alert_sender = alert_sender.clone();
        // Load-test engine + cron scheduler (shared helper, see
        // `startup::start_load_test_engine`). Story 8.1 asymmetry,
        // fixed in v1.5.11: supervisor mode used to create the engine
        // for AppState without ever starting the scheduler, so
        // cron-scheduled load tests silently never ran in worker mode.
        let load_test_engine = startup::start_load_test_engine(&store);
        // Snapshot the whole CLI for the hot-upgrade control loop, as the
        // API task's `async move` below moves `cli` into itself. Cloning
        // the live `Cli` (rather than a hand-picked subset of scalars) is
        // what lets the handoff derive the child argv from it without the
        // two drifting apart (audit M2).
        let hu_cli = cli.clone();
        // Hot-upgrade trigger channel (Story 8.4). The API's
        // `POST /api/v1/system/upgrade` handler sends the staged binary
        // path here after a successful verify+stage; the supervisor's
        // control loop (below) receives it and drives the handoff.
        // Capacity 1: a second upgrade while one is in flight is shed.
        let (upgrade_tx, mut upgrade_rx) =
            tokio::sync::mpsc::channel::<lorica_api::upgrade::StagedBinary>(1);
        // The fleet role (control plane, follower or standalone), shared
        // by both startup modes: see `startup::spawn_cluster_runtime`.
        // Spawned BEFORE the API so AppState carries it.
        // On a hot upgrade the operational cluster SOCKET is adopted
        // from the outgoing supervisor (Story 9.1's FD slot) so there
        // is no rebind gap; its sessions reconnect once, to this
        // process. Exactly one descriptor is adoptable (the
        // operational one, when the plane is configured); every
        // other inherited cluster descriptor is closed here so it
        // cannot leak for the process lifetime. The enrollment socket
        // is never handed off: it only exists while a join token is
        // live and rebinds on the next liveness edge.
        let mut inherited_operational: Option<(String, RawFd)> = None;
        if let Some(inherited) = inherited.as_ref() {
            for (role, bind, fd) in &inherited.cluster {
                let adoptable = *role == hot_upgrade::ClusterListenerRole::Operational
                    && hu_cli.cluster_listen.is_some()
                    && inherited_operational.is_none();
                if adoptable {
                    inherited_operational = Some((bind.clone(), *fd));
                } else {
                    info!(?role, %bind, "hot upgrade: closing an inherited cluster listener this process does not adopt");
                    startup::cluster_plane::close_inherited_fd(*fd);
                }
            }
        }
        // The ports this process's listeners hold outside the cluster
        // plane, described once: a follower reports them, and the
        // cluster plane's own ports are added below for the API.
        let listener_ports = crate::cli::ReservedPorts {
            management: management_port,
            http: hu_cli.http_port,
            https: hu_cli.https_port,
            cluster: None,
            enrollment: None,
            automation: hu_cli
                .automation_listen
                .as_deref()
                .and_then(crate::cli::requested_port),
        };
        // The stream plane's registry and budget inputs (Story 12.2):
        // read here, ahead of the cluster runtime, because a follower
        // reports them in its heartbeat (D-i); the driver that writes
        // the registry is built further down, once the role is known.
        let stream_states = lorica_stream::StreamBindStates::new();
        let fd_limit = match lorica_worker::stream_sockets::process_fd_limit() {
            Ok(limit) => {
                info!(fd_limit = limit, "process fd limit");
                limit
            }
            Err(e) => {
                // A zero budget refuses every stream with `fd_budget`
                // and the reason, rather than guessing a limit.
                error!(error = %e, "process fd limit unreadable; no stream can bind");
                0
            }
        };
        let api_stream_plane = lorica_api::stream_budget::StreamPlaneState::new(
            stream_states.clone(),
            fd_limit,
            u32::try_from(worker_count).unwrap_or(u32::MAX),
        );
        let startup::ClusterStartup {
            plane: mut cluster_plane,
            follower: mut follower_plane,
            runtime: cluster_runtime,
        } = startup::spawn_cluster_runtime(
            startup::cluster_plane::ClusterPlaneOptions {
                cluster_listen: hu_cli.cluster_listen.clone(),
                enrollment_listen: hu_cli.cluster_enrollment_listen.clone(),
                advertise: hu_cli.cluster_advertise.clone(),
                listen_any: hu_cli.cluster_listen_any,
                reserved: crate::cli::ReservedPorts {
                    // The cluster binds are the plane's own, and the
                    // automation API is not started yet: the automation
                    // validator refuses that pair once the plane's
                    // ports are known.
                    automation: None,
                    ..listener_ports
                },
                inherited_operational,
                auto_activate: hu_cli.cluster_auto_activate,
                log_store: log_store.clone(),
                traffic_history: traffic_history.clone(),
                alert_sender: alert_sender.clone(),
                config_reload: config_reload_tx.clone(),
                data_dir: PathBuf::from(&hu_cli.data_dir),
            },
            listener_ports,
            api_stream_plane.clone(),
            &store,
            // Supervisor mode: the ban map lives in each worker, so a
            // fleet-wide ban rides the same broadcast the local WAF
            // auto-ban uses and lands as a `BanIp` command.
            startup::cluster_follower::BanApplier::Workers {
                broadcast: ban_bc_tx.clone(),
                reports: Arc::clone(&aggregated_metrics),
            },
        )
        .await;

        // Captured before `cluster_runtime` moves into the API task:
        // only a control plane has a fan-in store, and the retention
        // loop below needs it.
        let fleet_telemetry = match &cluster_runtime {
            lorica_fleet::ClusterRuntime::ControlPlane(runtime) => runtime.telemetry.clone(),
            _ => None,
        };

        // Story 10.4 AC #7: collect environments past their expiry.
        // Gated on the stored identity at every tick; a follower never
        // sweeps, replication does, and one that leaves starts to.
        let _environment_reaper = startup::environment_reaper::spawn_environment_reaper(
            Arc::clone(&store),
            log_store.clone(),
            config_reload_tx.clone(),
            &task_tracker,
            startup::environment_reaper::ENVIRONMENT_REAPER_INTERVAL,
        );

        // The automation listener's inherited sockets, partitioned out
        // of the pulled FD table beside the cluster ones above. Every
        // entry is handed to `prepare_automation_listener`, which
        // adopts or closes each by comparing it to the configured
        // bind: a descriptor that reaches neither would leak for the
        // process lifetime.
        let inherited_automation: Vec<(String, RawFd)> = inherited
            .as_ref()
            .map(|i| i.automation.clone())
            .unwrap_or_default();
        let automation_listen = hu_cli.automation_listen.clone();
        let automation_listen_any = hu_cli.automation_listen_any;
        let automation_store = Arc::clone(&store);
        // The listener opens inside the API task below, and the
        // upgrade that hands its socket to the next binary runs out
        // here, so the dup travels through this slot rather than a
        // return value.
        let automation_handoff = Arc::new(startup::automation::AutomationHandoff::default());
        let task_automation_handoff = Arc::clone(&automation_handoff);
        // Read before the plane moves into the API task: the automation
        // bind must not land on a port the cluster plane just took, and
        // the API checks streams against every port of this process.
        let process_reserved_ports = crate::cli::ReservedPorts {
            cluster: cluster_plane.as_ref().map(|plane| plane.operational_port()),
            enrollment: cluster_plane.as_ref().map(|plane| plane.enrollment_port()),
            ..listener_ports
        };
        let oidc_verifier = super::single::build_oidc_verifier();

        // The stream plane (Story 12.2): this supervisor binds every
        // stream socket and attaches it to the workers over their stream
        // control channels. Built once the role and this process's own
        // ports are known, before the reload bridge that drives it. The
        // registry and the budget inputs are the ones read above, which
        // the API and the follower's heartbeat read too.
        let stream_plane = {
            let links: Vec<(u32, stream_plane::SeqpacketLink)> = stream_ctl_fds
                .into_iter()
                .filter_map(|(id, fd)| match stream_plane::SeqpacketLink::new(fd) {
                    Ok(link) => Some((id, link)),
                    Err(e) => {
                        error!(worker_id = id, error = %e,
                               "stream control channel not registered; this worker serves no stream");
                        None
                    }
                })
                .collect();
            let mut plane = stream_plane::StreamPlane::new(
                links,
                u32::try_from(worker_count).unwrap_or(u32::MAX),
                lorica_stream::FdBudget::from_limit(fd_limit),
                process_reserved_ports,
                stream_states.clone(),
                stream_plane::STREAM_CTL_ACK_TIMEOUT,
            );
            // D-j: the TCP stream listeners of the outgoing supervisor,
            // adopted before the first reconcile.
            if let Some(inherited) = inherited.as_ref() {
                plane.adopt_inherited(
                    inherited
                        .stream_tcp
                        .iter()
                        .map(|entry| {
                            // SAFETY: received via SCM_RIGHTS in
                            // `pull_inherited_listeners` and owned by
                            // nothing else; the plane adopts or closes it.
                            (entry.clone(), unsafe { OwnedFd::from_raw_fd(entry.fd) })
                        })
                        .collect(),
                );
                // Story 12.11 D-e: the UDP slot sockets, adopted group by
                // group, slot `k` to worker `k`.
                plane.adopt_inherited_udp(
                    inherited
                        .stream_udp
                        .iter()
                        .map(|entry| {
                            // SAFETY: as above, received via SCM_RIGHTS
                            // and owned by nothing else.
                            (entry.clone(), unsafe { OwnedFd::from_raw_fd(entry.fd) })
                        })
                        .collect(),
                );
            }
            // Stream observability (Story 12.9): the workers count and
            // log; this process sees the node, so it renders the
            // aggregate, reads the regions and raises the stream alerts.
            let role = stream_plane::PlaneRole::of(&cluster_runtime);
            let stream_alerts = Arc::new(lorica::stream_alerts::StreamAlerts::new(
                alert_sender.clone(),
                role.label(),
                breaker_registry.failure_threshold,
            ));
            breaker_registry.set_stream_alerts(Arc::clone(&stream_alerts));
            let metrics = lorica_api::stream_metrics::stream_metrics();
            metrics.set_bind_states(stream_states.clone());
            stream_plane::StreamPlaneHandle::new(
                plane,
                Arc::clone(&store),
                role,
                Some(log_store.clone()),
                alert_sender.clone(),
            )
            .with_fleet_exit(&cluster_runtime)
            .with_watch(stream_plane::PlaneWatch::new(
                stream_alerts,
                metrics.clone(),
                // Each worker sees its own edge: the node's count is the
                // aggregate of every worker's reports.
                |stream_id| {
                    lorica_api::stream_metrics::stream_metrics()
                        .counter_total(
                            lorica_api::stream_metrics::StreamFamily::CeilingReached,
                            &[stream_id],
                        )
                        .unwrap_or(0)
                },
            ))
        };

        // Start health check background task (runs in supervisor, not
        // workers). No backend_connections in supervisor - drain
        // monitoring is per-worker. Spawn shared with single-process
        // mode (audit H-9, see `startup::spawn_health_check_loop`).
        // Spawned once the stream plane exists: a confirmed flip also
        // refreshes every worker's stream table (Story 12.3 D-i).
        let health_handle = startup::spawn_health_check_loop(
            &store,
            &proxy_config,
            None,
            alert_sender.clone(),
            Some(reload_bc_tx.clone()),
            Some(stream_plane.refresh_hook()),
        )
        .await;

        // Config-change bridge: every change signalled on the watch
        // channel (API, environment reaper, GeoIP updater, cluster
        // replication) reaches the stream plane, the workers and the
        // supervisor's own state through
        // `ConfigReloadBridge::apply_config_change`. A change already
        // pending when this spawns is not lost: the watch receiver still
        // reports it.
        let reload_bridge = ConfigReloadBridge::new(
            Arc::clone(&worker_rpc_endpoints),
            Arc::clone(&reload_generation),
            Arc::clone(&sequence),
            Arc::clone(&rate_limits),
            reload_bc_tx.clone(),
            SupervisorReloadTargets {
                store: Arc::clone(&store),
                proxy_config: Arc::clone(&proxy_config),
                probe_scheduler: Arc::clone(&probe_scheduler),
                sla_collector: Arc::clone(&sla_collector),
                notify_dispatcher: Arc::clone(&notify_dispatcher),
                breakers: Arc::clone(&breaker_registry),
            },
            Some(stream_plane.clone()),
        );
        let supervisor_reload_store = Arc::clone(&store);
        // Ends with the process's shutdown: a hot upgrade's outgoing
        // generation applies no change any more, the new one does.
        let reload_shutdown = lorica_api::shutdown::token();
        tokio::spawn(async move {
            while startup::next_config_change(&mut config_reload_rx, &reload_shutdown).await {
                // Per-process hot-reload hooks (GeoIP / ASN updater
                // lifecycle, OTel exporter, log sinks, bot HMAC secret)
                // on the SUPERVISOR side; without this they would only
                // refresh at boot.
                lorica::reload::apply_supervisor_settings_from_store(&supervisor_reload_store)
                    .await;
                reload_bridge.apply_config_change().await;
            }
        });

        let api_handle = tokio::spawn(async move {
            let state = AppState {
                store: api_store,
                log_buffer: api_log_buffer,
                system_cache: Arc::new(tokio::sync::Mutex::new(SystemCache::new())),
                active_connections: api_active_connections,
                started_at: Instant::now(),
                data_dir: PathBuf::from(&cli.data_dir),
                http_port: cli.http_port,
                https_port: cli.https_port,
                reserved_ports: process_reserved_ports,
                config_reload_tx: Some(config_reload_tx),
                // Supervisor: cache/ban are per-worker process, surfaced
                // to the API as metrics aggregated over the command channel.
                mode: lorica_api::server::Mode::Supervisor {
                    worker_metrics: api_worker_metrics,
                    aggregated_metrics: api_aggregated_metrics,
                    metrics_refresher: Some(api_metrics_refresher),
                    worker_telemetry_clearer: Some(api_worker_telemetry_clearer),
                    upgrade_trigger: upgrade_tx,
                    worker_directives: api_worker_directives,
                },
                waf_event_buffer: Some(waf_event_buffer),
                waf_engine: Some(waf_engine),
                waf_rule_count: Some(waf_rule_count),
                acme_challenge_store: Some(lorica_api::acme::AcmeChallengeStore::with_db_path(api_db_path)),
                pending_dns_challenges: std::sync::Arc::new(dashmap::DashMap::new()),
                sla_collector: Some(Arc::clone(&sla_collector)),
                stream_sla_collector: Some(Arc::clone(&stream_sla_collector)),
                load_test_engine: Some(load_test_engine),
                notification_history: {
                    let d = notify_dispatcher.lock().await;
                    Some(d.history())
                },
                log_store: api_log_store,
                log_writer: None,
                task_tracker: api_task_tracker,
                cluster: cluster_runtime,
                oidc: oidc_verifier,
                mcp_invocations: Arc::new(lorica_api::automation::InvocationLimiter::new()),
                renewals: Arc::new(lorica_api::acme::RenewalLedger::new()),
                automation_writes: lorica_api::middleware::rate_limit::RateLimiter::new(),
                alerts: Some(api_alert_sender.clone()),
                adcs: lorica_api::adcs::AdcsRuntime::new(),
                stream_plane: api_stream_plane,
                traffic_history,
            };
            // The automation API rides the same `AppState` as the
            // management API and starts before it, so a refused
            // listener stops the process instead of leaving the
            // operator with a management API and no automation plane.
            let automation = startup::automation::prepare_automation_listener(
                startup::automation::AutomationOptions {
                    automation_listen,
                    listen_any: automation_listen_any,
                    reserved: process_reserved_ports,
                    inherited: inherited_automation,
                    handoff: task_automation_handoff,
                },
                &automation_store,
                state.clone(),
            )
            .await;
            // Held by this task, so that aborting it at a hot upgrade's
            // handoff stops the automation server with the management one
            // (Story 12.11 D-b).
            let _automation_server = match automation {
                Ok(server) => server.map(tokio_util::task::AbortOnDropHandle::new),
                Err(e) => {
                    error!(error = %e, "automation listener failed to start");
                    std::process::exit(1);
                }
            };

            // Session store + ACME auto-renewal + cert-expiry notifier
            // + server loop, shared with single-process mode (audit
            // H-9, see `startup::run_api_server`). The management listener
            // is pre-bound (or adopted from the outgoing supervisor) so it
            // can be handed over on the next hot upgrade without a gap.
            startup::run_api_server(management_port, state, Some(mgmt_listener))
                .await;
        });

        // Hourly retention loop (access logs, probe results, WAF
        // events, SLA buckets), shared across modes (audit H-9, see
        // `startup::spawn_retention_loop`). The access-log jobs wait
        // for a store that failed to open.
        startup::spawn_retention_loop(
            log_store.clone(),
            Arc::clone(&store),
            // Only a control plane holds a fan-in store; every other
            // role passes `None` and the per-node quota is skipped.
            fleet_telemetry,
            lorica_api::shutdown::token(),
        );


        // Worker monitoring loop (crash detection and restart with backoff)
        let manager = Arc::new(std::sync::Mutex::new(manager));
        let monitor_mgr = Arc::clone(&manager);
        let monitor_reload_tx = reload_bc_tx.clone();
        let monitor_ban_tx = ban_bc_tx.clone();
        let monitor_directive_tx = directive_bc_tx.clone();
        let monitor_blocklist_share = blocklist_share.clone();
        let monitor_seq = Arc::clone(&sequence);
        let monitor_hb_metrics = Arc::clone(&worker_metrics);
        let monitor_agg_metrics = Arc::clone(&aggregated_metrics);
        let monitor_task_handles = Arc::clone(&worker_task_handles);
        // Audit C-1 fix : the worker-respawn path now re-wires the
        // RPC endpoint as well as the legacy command channel, so the
        // supervisor's two-phase config-reload coordinator finds the
        // restarted worker and stops silently skipping it. Cloning
        // the deps the helper needs once at monitor scope so the
        // crash branch can move them into `spawn_supervisor_rpc_handler`.
        let monitor_rpc_endpoints = Arc::clone(&worker_rpc_endpoints);
        let monitor_rate_limits = Arc::clone(&rate_limits);
        let monitor_store = Arc::clone(&store);
        let monitor_verdict_cache = Arc::clone(&verdict_cache);
        let monitor_breaker_registry = Arc::clone(&breaker_registry);
        let monitor_stream_plane = stream_plane.clone();
        // `shutting_down` is declared above, shared with the per-worker
        // heartbeat tasks. The monitor short-circuits on the same flag
        // so shutdown-driven worker SIGKILLs don't trigger a respawn:
        // `monitor_handle.abort()` alone is not enough because the
        // monitor's loop blocks on `monitor_mgr.lock()` (a
        // `std::sync::Mutex`, not a tokio one), so abort cannot fire
        // while the supervisor is holding that mutex inside
        // `manager.shutdown_all()`. The monitor would then unblock
        // once the drain ended, see the SIGKILL'd workers as crashed, and
        // respawn them - the exact race that drove systemd to SIGKILL
        // the whole service group past `TimeoutStopSec`.
        let monitor_shutting_down = Arc::clone(&shutting_down);
        let monitor_handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;

                if monitor_shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }

                let events = {
                    let mgr = monitor_mgr.lock().unwrap_or_else(|e| {
                        warn!("worker monitor mutex poisoned, recovering");
                        e.into_inner()
                    });
                    // Re-check after acquiring the mutex: shutdown may have
                    // grabbed the mutex while we waited (the supervisor
                    // shutdown path holds it for the whole drain). If
                    // we observe the flag now, the workers we are about to
                    // see as "crashed" were actually SIGKILL'd by us and
                    // must not be respawned.
                    if monitor_shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    mgr.check_workers()
                };
                // The std::sync::Mutex guard is dropped here on
                // purpose. Audit M-26 closure : the per-event restart
                // path below uses `tokio::time::sleep` for the
                // exponential backoff, which is illegal across an
                // .await while holding a !Send sync-Mutex guard.
                // Re-acquire the lock briefly inside the loop for
                // each `restart_backoff` / `restart_worker` /
                // `worker_pids` read.
                for event in events {
                    let (id, log_msg) = match event {
                        WorkerEvent::Exited { id, pid, status } => {
                            warn!(worker_id = id, pid = pid.as_raw(), status, "worker exited");
                            (id, "exited")
                        }
                        WorkerEvent::Crashed { id, pid, signal } => {
                            error!(worker_id = id, pid = pid.as_raw(), signal = %signal, "worker crashed");
                            (id, "crashed")
                        }
                    };

                    // Abort the old heartbeat/reload task for this worker
                    if let Some(old_handle) = monitor_task_handles.lock().remove(&id) {
                        old_handle.abort();
                        info!(worker_id = id, "aborted stale worker task");
                    }

                    // Drop the dead worker's generic-counter baseline before
                    // it respawns with the SAME worker_id. The aggregator
                    // keeps a per-worker last-value baseline and applies
                    // positive deltas only; a respawned worker restarts its
                    // counters at 0, so without this forget the supervisor
                    // would hold the pre-crash high-water mark and freeze the
                    // worker's contribution until it climbed back over it.
                    // Typed metrics (cache/bans/EWMA/...) self-heal because
                    // `AggregatedMetrics::update_worker` stores absolute
                    // values keyed by worker_id; only the delta-based generic
                    // counters need this reset.
                    lorica_api::metrics::forget_worker_generic_counters(id);

                    // The dead worker's UDP sessions are gone with its
                    // process: release their counts from every stream
                    // caps region now (Story 12.5 D-d), whether or not a
                    // respawn follows. The replay releases again first
                    // thing, which then finds nothing.
                    monitor_stream_plane.worker_lost(id);

                    // Re-check shutdown flag before respawning - a
                    // crash detected just before SIGTERM should not
                    // trigger a respawn that races shutdown.
                    if monitor_shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                        info!(worker_id = id, "shutdown in progress, skipping respawn");
                        break;
                    }

                    // Audit M-26 closure : compute the exponential-
                    // backoff delay, drop the mgr lock, sleep async
                    // (was `std::thread::sleep` inside `restart_worker`
                    // - blocked the supervisor tokio thread for up to
                    // 30 s, starving heartbeats from peer workers and
                    // every other tokio task on the same runtime).
                    let backoff = {
                        let mgr = monitor_mgr.lock().unwrap_or_else(|e| {
                            warn!("worker monitor mutex poisoned, recovering");
                            e.into_inner()
                        });
                        mgr.restart_backoff(id)
                    };
                    if !backoff.is_zero() {
                        tokio::time::sleep(backoff).await;
                        if monitor_shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                            info!(worker_id = id, "shutdown raced backoff sleep, skipping respawn");
                            break;
                        }
                    }

                    let (restart_result, new_pid, new_stream_ctl) = {
                        let mut mgr = monitor_mgr.lock().unwrap_or_else(|e| {
                            warn!("worker monitor mutex poisoned, recovering");
                            e.into_inner()
                        });
                        let result = mgr.restart_worker(id);
                        let pid = mgr
                            .worker_pids()
                            .iter()
                            .find(|(wid, _)| *wid == id)
                            .map(|(_, pid)| pid.as_raw())
                            .unwrap_or(0);
                        let stream_ctl = mgr
                            .workers_mut()
                            .iter_mut()
                            .find(|w| w.id() == id)
                            .and_then(|w| w.take_stream_ctl_fd());
                        (result, pid, stream_ctl)
                    };

                    // Replay every live stream binding to the new worker
                    // (D-a), each UDP stream's caps region ahead of its
                    // `attach`. Its UDP slot sockets never closed: the
                    // supervisor kept them through the crash, so the
                    // group, and every other client's worker, is
                    // unchanged.
                    if let Some(fd) = new_stream_ctl {
                        match stream_plane::SeqpacketLink::new(fd) {
                            Ok(link) => monitor_stream_plane.replay(id, link).await,
                            Err(e) => error!(worker_id = id, error = %e,
                                             "stream control channel of the restarted worker not registered"),
                        }
                    }

                    match restart_result {
                        Ok(Some((new_cmd_fd, new_rpc_fd))) => {
                            info!(worker_id = id, new_pid, reason = log_msg, "worker restarted, reconnecting channel");

                            // Audit C-1 closure : re-spawn the
                            // pipelined RPC handler so the supervisor's
                            // two-phase config-reload coordinator finds
                            // the restarted worker. Without this, the
                            // worker silently sits outside
                            // `worker_rpc_endpoints` and every
                            // subsequent ConfigReloadPrepare / Commit
                            // fan-out skips it (proxy config /
                            // CertResolver / OTel / GeoIP / ASN /
                            // bot-secret state stay frozen at boot
                            // until full process restart). Same helper
                            // the initial-spawn path uses, so a new
                            // RPC variant added to the match arm is
                            // wired uniformly across both paths.
                            spawn_supervisor_rpc_handler(
                                id,
                                new_rpc_fd.into_raw_fd(),
                                Arc::clone(&monitor_rate_limits),
                                Arc::clone(&monitor_store),
                                Arc::clone(&monitor_verdict_cache),
                                Arc::clone(&monitor_breaker_registry),
                                Arc::clone(&monitor_rpc_endpoints),
                            );

                            // SAFETY: new_cmd_fd is a fresh socketpair fd
                            // from WorkerManager::restart_worker(),
                            // exclusively owned here.
                            match unsafe { CommandChannel::from_raw_fd(new_cmd_fd.into_raw_fd()) } {
                                Ok(channel) => {
                                    let rx = monitor_reload_tx.subscribe();
                                    let ban_rx = monitor_ban_tx.subscribe();
                                    let directive_rx = monitor_directive_tx.subscribe();
                                    let seq = Arc::clone(&monitor_seq);
                                    let hb_metrics = Arc::clone(&monitor_hb_metrics);
                                    let agg_metrics = Arc::clone(&monitor_agg_metrics);
                                    let new_handle = spawn_worker_channel_task(
                                        id,
                                        new_pid,
                                        channel,
                                        ban_rx,
                                        directive_rx,
                                        rx,
                                        monitor_blocklist_share.clone(),
                                        seq,
                                        Arc::clone(&monitor_shutting_down),
                                        hb_metrics,
                                        agg_metrics,
                                    );
                                    monitor_task_handles.lock().insert(id, new_handle);
                                }
                                Err(e) => error!(worker_id = id, error = %e, "failed to create channel for restarted worker"),
                            }
                        }
                        Ok(None) => {
                            warn!(worker_id = id, "restarted worker has no command channel");
                        }
                        Err(e) => {
                            error!(worker_id = id, error = %e, "failed to restart worker");
                        }
                    }
                }
            }
        });

        // The first stream reconcile runs before READY (D-a), so a start
        // returns with the stream ports listening. Each worker's answer
        // is bounded by the ack timeout, and a bind failure is a state,
        // never a delay.
        stream_plane.after_commit().await;
        let _stream_bind_retry = stream_plane.spawn_retry_loop();
        let _stream_caps_tick = stream_plane.spawn_caps_tick();

        // Hot upgrade (Story 8.4), NEW supervisor side: now that workers
        // are forked from the inherited sockets and the API task is
        // running on the inherited management socket, confirm we are up to
        // the outgoing supervisor so it can drain. The shared listening
        // sockets mean the old process is still accepting until it drains,
        // so an early "ready" here is safe.
        let self_pid: i32 = std::process::id() as i32;
        if hu_cli.hot_upgrade {
            // Robust readiness handshake (audit H3): resend "ready" until
            // the old acks, and ONLY THEN reassign the systemd MAINPID. A
            // dropped datagram must never leave the old rolling back (and
            // SIGKILLing us) after we have claimed MAINPID (split-brain).
            match hot_upgrade::handshake_ready_with_old(
                &data_dir_path,
                hot_upgrade::READY_ACK_DEADLINE,
            )
            .await
            {
                Ok(true) => {
                    info!("hot upgrade: outgoing supervisor acked readiness");
                    match hot_upgrade::sd_notify_ready(self_pid) {
                        Ok(true) => info!(pid = self_pid, "sent sd_notify READY + MAINPID"),
                        Ok(false) => info!("NOTIFY_SOCKET unset, skipping sd_notify"),
                        Err(e) => warn!(error = %e, "sd_notify failed"),
                    }
                    // Terminal success recorded HERE, in the surviving new
                    // process's registry (the old's dies on exit), so an
                    // operator can see the completed upgrade on /metrics
                    // (audit M4).
                    lorica_api::metrics::record_hot_upgrade("completed");
                    // The outgoing generation now drains for up to
                    // `worker_drain_timeout_s`; its drain metrics arrive
                    // with its report (Story 12.11 D-g, D-h).
                    if let Some(predecessor) = predecessor {
                        tokio::spawn(receive_drain_report(
                            data_dir_path.clone(),
                            std::process::id(),
                            predecessor,
                            Arc::clone(&store),
                        ));
                    }
                }
                Ok(false) => {
                    // No ack within the deadline: the old never saw us (or
                    // the ack path is broken). Exit so it rolls back
                    // cleanly; we never claimed MAINPID, so systemd still
                    // tracks the (live) old supervisor.
                    error!(
                        "hot upgrade: no ack from outgoing supervisor within the deadline; \
                         exiting so it resumes serving"
                    );
                    std::process::exit(1);
                }
                Err(e) => {
                    error!(error = %e, "hot upgrade: readiness handshake failed; exiting so the outgoing supervisor resumes");
                    std::process::exit(1);
                }
            }
        } else {
            // Cold boot: tell systemd we are accepting. REQUIRED for
            // `Type=notify` on every start or systemd times the unit out.
            // `MAINPID=self` is a no-op (self is already the tracked main
            // PID). No-op when `$NOTIFY_SOCKET` is unset (Docker, manual run).
            match hot_upgrade::sd_notify_ready(self_pid) {
                Ok(true) => info!(pid = self_pid, "sent sd_notify READY + MAINPID"),
                Ok(false) => info!("NOTIFY_SOCKET unset, skipping sd_notify"),
                Err(e) => warn!(error = %e, "sd_notify failed"),
            }
        }

        // Main control loop: serve until either a shutdown signal or a
        // hot-upgrade trigger arrives. A rollback resumes the loop
        // (keeps serving); a successful handoff or a shutdown breaks out.
        loop {
            tokio::select! {
                _ = shutdown_signal() => {
                    info!("supervisor shutting down");
                    // First, so systemd's stop timeout never cuts the
                    // drain below short (D-f). Never stopped: it renews
                    // until the process exits.
                    let _stop_keepalive =
                        startup::drain::start_stop_keepalive(hot_upgrade::notify_socket());
                    // Stop accepting cluster sessions and tear down the
                    // established ones before the workers drain.
                    if let Some(plane) = cluster_plane.take() {
                        plane.shutdown();
                    }
                    if let Some(follower) = follower_plane.take() {
                        follower.shutdown();
                    }
                    // CRITICAL ordering: stop the worker monitor BEFORE
                    // telling workers to drain. The monitor respawns
                    // crashed workers; during shutdown the SIGKILL we
                    // send to stragglers shows up as a crash and would
                    // trigger a respawn-into-shutdown race. The atomic
                    // flag is the primary defence (the monitor checks it
                    // around its std::sync::Mutex acquire); abort is the
                    // backstop.
                    shutting_down.store(true, std::sync::atomic::Ordering::Release);
                    monitor_handle.abort();
                    // The drain is the setting as it is now. Each worker's
                    // watcher ends it as soon as its traffic is gone, so
                    // the SIGKILL past the margin only meets a worker
                    // whose watcher failed.
                    let drain = startup::drain::stored_drain_timeout(&*store.lock().await);
                    stream_plane.quiesce(drain).await;
                    manager
                        .lock()
                        .unwrap_or_else(|e| {
                            warn!("worker manager mutex poisoned during shutdown, recovering");
                            e.into_inner()
                        })
                        .shutdown_all(drain + startup::drain::WORKER_KILL_MARGIN);
                    startup::drain_for_exit(&shutdown_task_tracker).await;
                    api_handle.abort();
                    health_handle.abort();
                    lorica::otel::shutdown();
                    break;
                }
                staged = upgrade_rx.recv() => {
                    let Some(staged) = staged else {
                        // All senders dropped (API task gone): nothing
                        // more can trigger an upgrade. Keep serving until
                        // a shutdown signal arrives.
                        continue;
                    };
                    let staged_path = staged.path.clone();
                    info!(
                        staged = %staged_path.display(),
                        "hot upgrade triggered; beginning handoff to new supervisor"
                    );

                    // Re-verify the staged binary against the SHA-256
                    // computed at verify+stage time, immediately before we
                    // fork/exec it. Closes the TOCTOU where the on-disk
                    // binary is swapped between staging and exec (audit M7).
                    if let Err(e) =
                        lorica_api::upgrade::verify_staged_digest(&staged_path, &staged.sha256)
                    {
                        error!(
                            error = %e,
                            staged = %staged_path.display(),
                            "hot upgrade: staged binary failed re-verification; refusing to exec it"
                        );
                        lorica_api::metrics::record_hot_upgrade(
                            hot_upgrade::RollbackReason::ExecFailed.metric_outcome(),
                        );
                        let unix_ts: u64 = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        if let Ok(dest) =
                            hot_upgrade::quarantine_failed_binary(&data_dir_path, &staged_path, unix_ts)
                        {
                            info!(quarantined = %dest.display(), "hot upgrade: quarantined the mismatched staged binary");
                        }
                        continue;
                    }

                    // Build the new binary's argv from this process's live
                    // CLI (audit M2), resolving the concrete worker count so
                    // the child does not re-resolve `auto`.
                    let child_argv: Vec<String> =
                        hu_cli.hot_upgrade_argv(&staged_path.to_string_lossy(), worker_count);

                    let run = hot_upgrade::run_old_side_handoff(hot_upgrade::HandoffArgs {
                        data_dir: data_dir_path.clone(),
                        staged_binary: staged_path.clone(),
                        proxy_fds: handoff_proxy_fds.clone(),
                        management_fd: mgmt_handoff_fd,
                        management_port,
                        // The operational cluster listener rides the
                        // same FD handoff as the proxy sockets; the
                        // enrollment one is rebound by the new side.
                        cluster_fds: cluster_plane
                            .as_ref()
                            .map(|plane| plane.handoff_fds())
                            .unwrap_or_default(),
                        // The automation listener rides the same FD
                        // handoff. Empty when the node runs without
                        // `--automation-listen`, in which case the new
                        // side binds nothing either.
                        automation_fds: automation_handoff.fds(),
                        // TCP stream listeners hold their ports without
                        // SO_REUSEPORT: the new generation inherits them
                        // or meets EADDRINUSE until this one exits (D-j).
                        // UDP groups are handed over whole, so their size
                        // never changes and no client is remapped
                        // (Story 12.11 D-e).
                        stream_fds: stream_plane.handoff_fds().await,
                        child_argv,
                        transfer_slots: worker_count,
                    })
                    .await;

                    match run.decision {
                        hot_upgrade::HandoffDecision::Drain => {
                            info!("hot upgrade: new supervisor is up; draining the old generation");
                            // Story 12.11 D-b, in its order.
                            //
                            // 1. The new supervisor owns its own dup of
                            // the cluster socket and serves the new
                            // takeover epoch: stop accepting and end
                            // every session here NOW, so no follower
                            // lands a session on a process that is
                            // about to exit (it would be stamped with
                            // the old epoch and cut without a goodbye).
                            if let Some(plane) = cluster_plane.take() {
                                plane.shutdown();
                            }
                            if let Some(follower) = follower_plane.take() {
                                follower.shutdown();
                            }
                            // Stop the monitor so a drained worker is not
                            // seen as a crash and respawned.
                            shutting_down.store(true, std::sync::atomic::Ordering::Release);
                            monitor_handle.abort();
                            // 2. Stop serving the management and
                            // automation APIs: the new supervisor accepts
                            // on its own copies of both sockets, so no
                            // request is refused and every new one reaches
                            // the new binary. The health loop and every
                            // periodic control-plane loop stop with them.
                            // What the draining workers still call stays
                            // up: their command channels, the RPC handlers
                            // (rate limits, forward-auth verdicts,
                            // breakers), the log and WAF fan-in, and the
                            // stream plane.
                            api_handle.abort();
                            health_handle.abort();
                            lorica_api::shutdown::begin();
                            // 3. Read once: the drain an operator previewed
                            // is the one applied.
                            let drain = startup::drain::stored_drain_timeout(&*store.lock().await);
                            // 3b. Live transfer (Story 12.16), before the
                            // quiesce, so the drain finds only what
                            // stayed.
                            let channels = match run.transfer {
                                Some(brokering) => brokering.finish().await,
                                None => None,
                            };
                            let (node_transfers, transfer_timeout_ms) =
                                hot_upgrade::stored_transfer_settings(&*store.lock().await);
                            let mut transfer = hot_upgrade::decide_transfer(
                                node_transfers,
                                channels.is_some(),
                                transfer_timeout_ms,
                            );
                            match hot_upgrade::ends_to_transfer(channels, &transfer) {
                                Some(channels) => {
                                    let pairs = stream_plane
                                        .transfer_for_upgrade(
                                            channels
                                                .into_iter()
                                                .map(lorica_worker::transfer::TransferChannel::into_fd)
                                                .collect(),
                                            std::time::Duration::from_millis(u64::from(
                                                transfer_timeout_ms,
                                            )),
                                        )
                                        .await;
                                    transfer.record_pairs(pairs);
                                    info!(
                                        worker_pairs = transfer.worker_pairs,
                                        committed = transfer.pairs_committed,
                                        aborted = transfer.pairs_aborted,
                                        "hot upgrade: live transfer done; draining what stayed"
                                    );
                                }
                                None => info!(
                                    skipped = transfer.skipped.map_or("", |s| s.as_str()),
                                    "hot upgrade: no live transfer; every stream connection drains"
                                ),
                            }
                            // 4 and 5. Quiesce for the upgrade, then
                            // SIGTERM and wait up to the drain plus the
                            // kill margin. Until each old worker exits,
                            // both generations accept HTTP from the
                            // shared queues, so no connection is dropped.
                            let terminate_manager = Arc::clone(&manager);
                            let drained = stream_plane
                                .drain_for_upgrade(drain, move |bound| {
                                    terminate_manager
                                        .lock()
                                        .unwrap_or_else(|e| {
                                            warn!("worker manager mutex poisoned during handoff, recovering");
                                            e.into_inner()
                                        })
                                        .drain_for_handoff(bound)
                                })
                                .await;
                            // 6. The new generation records the drain's
                            // metrics from this report: this process's
                            // registry dies with it.
                            let end = drained.end();
                            match run.child.and_then(|child| u32::try_from(child.as_raw()).ok()) {
                                Some(new_pid) => {
                                    let report =
                                        drained.report(std::process::id(), new_pid, drain, transfer);
                                    match hot_upgrade::write_drain_report(&data_dir_path, &report) {
                                        Ok(path) => info!(path = %path.display(), "hot upgrade: drain report written"),
                                        Err(e) => warn!(error = %e,
                                            "hot upgrade: drain report not written; the new generation records no drain metrics"),
                                    }
                                }
                                None => warn!("hot upgrade: the new supervisor's pid is unknown; no drain report written"),
                            }
                            if end.reached_the_deadline() {
                                warn!(
                                    end = end.as_str(),
                                    drain_s = drain.as_secs(),
                                    "hot upgrade: the drain reached worker_drain_timeout_s with traffic still open"
                                );
                            }
                            startup::drain_for_exit(&shutdown_task_tracker).await;
                            lorica::otel::shutdown();
                            info!(
                                drain_secs = drained.drain_secs,
                                end = end.as_str(),
                                "hot upgrade complete; exiting so the new supervisor takes over"
                            );
                            std::process::exit(0);
                        }
                        hot_upgrade::HandoffDecision::Rollback(reason) => {
                            // The new process never came up. The old one
                            // never stopped accepting, so this is seamless.
                            if let Some(child) = run.child {
                                lorica_worker::hot_upgrade::kill_and_reap(child);
                            }
                            // Abort the FD-transfer task and surface its
                            // outcome rather than silently dropping it: an
                            // error here (e.g. the socket serve failed)
                            // explains WHY the new side never connected
                            // (audit L6).
                            run.serve_task.abort();
                            // No transfer on a rollback: the channels
                            // close, and the broker socket goes with them.
                            if let Some(brokering) = run.transfer {
                                drop(brokering.finish().await);
                            }
                            match run.serve_task.await {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => warn!(
                                    error = %e,
                                    "hot upgrade: FD-transfer task errored during rollback"
                                ),
                                Err(join_err) if join_err.is_cancelled() => {}
                                Err(join_err) => warn!(
                                    error = %join_err,
                                    "hot upgrade: FD-transfer task panicked during rollback"
                                ),
                            }
                            let unix_ts: u64 = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            match hot_upgrade::quarantine_failed_binary(
                                &data_dir_path,
                                &staged_path,
                                unix_ts,
                            ) {
                                Ok(dest) => info!(
                                    quarantined = %dest.display(),
                                    "hot upgrade: staged binary quarantined after failed handoff"
                                ),
                                Err(e) => warn!(
                                    error = %e,
                                    "hot upgrade: failed to quarantine staged binary"
                                ),
                            }
                            let _ = std::fs::remove_file(hot_upgrade::transfer_sock_path(&data_dir_path));
                            let _ = std::fs::remove_file(hot_upgrade::ready_sock_path(&data_dir_path));
                            let _ = std::fs::remove_file(hot_upgrade::ack_sock_path(&data_dir_path));
                            // The failed NEW supervisor already bumped the
                            // persisted takeover epoch during its boot, so
                            // under Story 9.2's "fence sessions from older
                            // epochs" rule the SURVIVING supervisor's
                            // sessions would be the ones fenced - the
                            // interlock inverting on exactly the path it
                            // exists to protect. Re-take the epoch so the
                            // survivor is newest again ("newest writer
                            // wins" is preserved: we still own the DB).
                            match store.lock().await.increment_cluster_takeover_epoch() {
                                Ok(epoch) => info!(
                                    epoch,
                                    "hot upgrade: re-took cluster takeover epoch after rollback"
                                ),
                                Err(e) => warn!(
                                    error = %e,
                                    "hot upgrade: failed to re-take cluster takeover epoch after rollback"
                                ),
                            }
                            lorica_api::metrics::record_hot_upgrade(reason.metric_outcome());
                            error!(
                                reason = reason.metric_outcome(),
                                "hot upgrade rolled back; resuming normal operation"
                            );
                            continue;
                        }
                    }
                }
            }
        }
    });
}

/// The new generation's half of the drain report (Story 12.11 D-g, D-h):
/// while `predecessor` drains, the preview says so; every
/// [`hot_upgrade::DRAIN_REPORT_POLL`] look for the report it writes for
/// `self_pid`, and once it is there record its metrics in this process,
/// log one summary line and delete it. The wait ends without a report
/// when `predecessor` is no longer this process's parent or after
/// [`hot_upgrade::DRAIN_REPORT_WAIT`], with a warning.
async fn receive_drain_report(
    data_dir: PathBuf,
    self_pid: u32,
    predecessor: u32,
    store: Arc<Mutex<ConfigStore>>,
) {
    use crate::startup::hot_upgrade;

    lorica_api::upgrade::set_previous_generation(Some(predecessor));
    let started = Instant::now();
    let mut tick = tokio::time::interval(hot_upgrade::DRAIN_REPORT_POLL);
    loop {
        tick.tick().await;
        // The parent is read before the file: the old generation writes
        // its report before it exits, so once it is gone the report is
        // there or never will be.
        let gone = std::os::unix::process::parent_id() != predecessor;
        match hot_upgrade::read_drain_report(&data_dir, self_pid) {
            Ok(Some(report)) => {
                record_received_drain_report(&report, &store).await;
                break;
            }
            Ok(None) if gone => {
                warn!(
                    previous_pid = predecessor,
                    "hot upgrade: the previous generation exited without a drain report"
                );
                break;
            }
            Ok(None) if started.elapsed() > hot_upgrade::DRAIN_REPORT_WAIT => {
                warn!(
                    previous_pid = predecessor,
                    waited_s = started.elapsed().as_secs(),
                    "hot upgrade: no drain report from the previous generation"
                );
                break;
            }
            Ok(None) => {}
            Err(e) => {
                warn!(error = %e, "hot upgrade: the drain report is unreadable; deleted");
                break;
            }
        }
    }
    let _ = std::fs::remove_file(hot_upgrade::drain_report_path(&data_dir, self_pid));
    lorica_api::upgrade::set_previous_generation(None);
}

/// Record `report` against the streams this node holds now and log its
/// summary line.
async fn record_received_drain_report(
    report: &crate::startup::hot_upgrade::DrainReport,
    store: &Arc<Mutex<ConfigStore>>,
) {
    let held: Option<std::collections::BTreeSet<String>> = match store.lock().await.list_streams() {
        Ok(streams) => Some(streams.into_iter().map(|s| s.id).collect()),
        Err(e) => {
            warn!(error = %e, "hot upgrade: streams unreadable; every stream of the drain report is recorded");
            None
        }
    };
    let recorded = crate::startup::hot_upgrade::record_drain_report(report, |id| {
        held.as_ref().is_none_or(|held| held.contains(id))
    });
    lorica_api::upgrade::record_last_drain_report(report.clone());
    for stream_id in &recorded.skipped {
        info!(%stream_id, "hot upgrade: the drain report names a stream this node no longer holds; not recorded");
    }
    let (closed, finished, transferred) =
        report
            .streams
            .values()
            .fold((0u64, 0u64, 0u64), |(c, f, t), counts| {
                (
                    c.saturating_add(counts.closed),
                    f.saturating_add(counts.finished),
                    t.saturating_add(counts.transferred),
                )
            });
    info!(
        previous_pid = report.old_pid,
        drain_timeout_s = report.drain_timeout_s,
        drain_secs = report.drain_secs,
        end = report.end.as_str(),
        workers_unreported = report.workers_unreported,
        http_cut = report.http_cut,
        streams = report.streams.len(),
        closed,
        finished,
        transferred,
        transfer_applied = report.transfer.as_ref().is_some_and(|t| t.applied),
        "hot upgrade: the previous generation drained"
    );
}

/// Restore WAF runtime state for the supervisor from persisted settings:
/// the IP blocklist's enable flag and source, the disabled-rule set, and
/// custom rules. The list itself is fetched by the refresh task
/// (`spawn_blocklist_refresh`), which loads it at once, and handed to
/// the workers from there.
async fn supervisor_restore_waf_state(
    store: &Arc<Mutex<ConfigStore>>,
    waf_engine: &Arc<lorica_waf::WafEngine>,
) {
    lorica_api::waf::apply_waf_state(&*store.lock().await, waf_engine);
    // From here every reload re-reads the WAF state, so the engine the
    // WAF API answers from follows what replication writes.
    lorica::reload::register_waf_engine(Arc::clone(waf_engine));
}

/// Drive one worker's command channel: BanIp fan-out, ConfigReload,
/// heartbeat + metrics pull. One source of truth shared by the
/// initial-spawn and crash-respawn paths so the two cannot drift
/// (the respawn path previously ran a simplified copy that lacked the
/// BanIp broadcast-lag handling and the shutdown heartbeat guard).
#[allow(clippy::too_many_arguments)]
fn spawn_worker_channel_task(
    worker_id: u32,
    worker_pid: i32,
    mut channel: lorica_command::CommandChannel,
    mut ban_rx: tokio::sync::broadcast::Receiver<(String, u64, i32)>,
    mut directive_rx: tokio::sync::broadcast::Receiver<lorica_api::workers::WorkerDirective>,
    mut reload_rx: tokio::sync::broadcast::Receiver<u64>,
    mut blocklist_rx: tokio::sync::watch::Receiver<Arc<lorica::blocklist_share::SharedBlocklist>>,
    hb_seq: Arc<std::sync::atomic::AtomicU64>,
    hb_shutting_down: Arc<std::sync::atomic::AtomicBool>,
    hb_metrics: Arc<lorica_api::workers::WorkerMetrics>,
    agg_metrics: Arc<lorica_api::workers::AggregatedMetrics>,
) -> tokio::task::JoinHandle<()> {
    use lorica_command::{Command, CommandType, Response};
    use std::sync::atomic::Ordering;
    tokio::spawn(async move {
        let heartbeat_interval = Duration::from_secs(5);
        let mut heartbeat_timer = tokio::time::interval(heartbeat_interval);
        heartbeat_timer.tick().await; // skip first immediate tick

        // A worker started after the list was loaded, a respawned one
        // included, is sent the list in place first.
        blocklist_rx.mark_changed();
        let mut blocklist_open = true;
        // A list whose parts did not all get through, or one the worker
        // refused a part of, is sent again from its first part once a
        // heartbeat shows the channel answers, rather than leaving the
        // worker on its previous list until the next refresh. The
        // worker starts a list over on a first part, so the resend
        // installs.
        let mut blocklist_resend = false;

        loop {
            tokio::select! {
                // BanIp command: a WAF or rate-limit auto-ban, or an
                // operator ban, applied on every worker
                ban_result = ban_rx.recv() => {
                    match ban_result {
                        Ok((ip, duration_s, reason)) => {
                            let seq = hb_seq.fetch_add(1, Ordering::Relaxed);
                            let cmd = Command::ban_ip(seq, &ip, duration_s, reason);
                            if let Err(e) = channel.send(&cmd).await {
                                warn!(worker_id, error = %e, "BanIp send failed");
                                continue;
                            }
                            match channel.recv_response(seq).await {
                                Ok(resp) => match resp.typed_status() {
                                    lorica_command::ResponseStatus::Ok => {
                                        info!(worker_id, ip = %ip, "worker applied BanIp");
                                    }
                                    lorica_command::ResponseStatus::Error => {
                                        error!(worker_id, message = ?worker_text(&resp.message), "worker BanIp failed");
                                    }
                                    _ => {}
                                },
                                Err(e) => warn!(worker_id, error = %e, "BanIp response failed"),
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            // Subscriber fell behind the bounded channel.
                            // The missed bans are still in SQLite (auto-
                            // ban logic persists before broadcasting),
                            // and the next ConfigReload rehydrates them.
                            warn!(
                                worker_id,
                                dropped = n,
                                "BanIp broadcast lagged; missed bans will be applied via next ConfigReload"
                            );
                            lorica_api::metrics::inc_ban_broadcast_lagged(
                                &worker_id.to_string(),
                                n,
                            );
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            break;
                        }
                    }
                }
                // An operator action on state this worker holds.
                directive = directive_rx.recv() => {
                    let directive = match directive {
                        Ok(d) => d,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            warn!(worker_id, dropped = n, "worker directive broadcast lagged");
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    let seq = hb_seq.fetch_add(1, Ordering::Relaxed);
                    let cmd = match &directive {
                        lorica_api::workers::WorkerDirective::Unban(ip) => {
                            Command::unban_ip(seq, ip.as_str())
                        }
                    };
                    if let Err(e) = channel.send(&cmd).await {
                        warn!(worker_id, ?directive, error = %e, "worker directive send failed");
                        continue;
                    }
                    match channel.recv_response(seq).await {
                        Ok(resp) if resp.typed_status() == lorica_command::ResponseStatus::Error => {
                            error!(worker_id, ?directive, message = ?worker_text(&resp.message), "worker refused a directive");
                        }
                        Ok(_) => info!(worker_id, ?directive, "worker applied a directive"),
                        Err(e) => warn!(worker_id, ?directive, error = %e, "worker directive response failed"),
                    }
                }
                // The IP blocklist this process loaded. Only the latest
                // list matters, so one loaded while an older one is
                // being sent is sent whole after it.
                changed = blocklist_rx.changed(), if blocklist_open => {
                    if changed.is_err() {
                        blocklist_open = false;
                        continue;
                    }
                    let shared = Arc::clone(&blocklist_rx.borrow_and_update());
                    for chunk in &shared.chunks {
                        let seq = hb_seq.fetch_add(1, Ordering::Relaxed);
                        let cmd = Command::rpc(
                            seq,
                            CommandType::BlocklistChunk,
                            lorica_command::command::Payload::BlocklistChunk(chunk.clone()),
                        );
                        if let Err(e) = channel.send(&cmd).await {
                            warn!(worker_id, error = %e, "IP blocklist part send failed");
                            blocklist_resend = true;
                            break;
                        }
                        match channel.recv_response(seq).await {
                            Ok(resp) if resp.typed_status() == lorica_command::ResponseStatus::Error => {
                                error!(worker_id, message = ?worker_text(&resp.message), "worker refused an IP blocklist part");
                                blocklist_resend = true;
                                break;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                warn!(worker_id, error = %e, "IP blocklist part response failed");
                                blocklist_resend = true;
                                break;
                            }
                        }
                    }
                }
                // Config reload triggered by API.
                //
                // Use an explicit `match` on `reload_rx.recv()` instead
                // of the convenience `Ok(seq) = ...` pattern so that a
                // `RecvError::Lagged(n)` is surfaced (counter + warn +
                // catch-up reload) instead of silently disabling the
                // branch for this select iteration. Without this, a
                // burst > the broadcast capacity (16 today) leaves the
                // worker on a stale config with zero log, zero metric,
                // zero notification (audit C-2 ; mirrors the BanIp
                // arm above).
                reload_result = reload_rx.recv() => {
                    let reload_seq = match reload_result {
                        Ok(s) => Some(s),
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            warn!(
                                worker_id,
                                dropped = n,
                                "ConfigReload broadcast lagged ; issuing catch-up reload to bring worker to latest DB state"
                            );
                            lorica_api::metrics::inc_reload_broadcast_lagged(
                                &worker_id.to_string(),
                                n,
                            );
                            // A single catch-up reload brings the
                            // worker to the latest state.
                            None
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            break;
                        }
                    };
                    // The command travels under this channel's own
                    // sequence, like every other one, so its answer
                    // cannot be confused with another command's; the
                    // reload's number is for the log.
                    let seq = hb_seq.fetch_add(1, Ordering::Relaxed);
                    let cmd = Command::new(CommandType::ConfigReload, seq);
                    if let Err(e) = channel.send(&cmd).await {
                        warn!(worker_id, error = %e, "config reload send failed");
                        continue;
                    }
                    match channel.recv_response(seq).await {
                        Ok(resp) => match resp.typed_status() {
                            lorica_command::ResponseStatus::Ok => {
                                info!(worker_id, reload_seq = ?reload_seq, "worker applied config reload");
                            }
                            lorica_command::ResponseStatus::Error => {
                                error!(worker_id, message = ?worker_text(&resp.message), "worker config reload failed");
                            }
                            lorica_command::ResponseStatus::Processing => {
                                info!(worker_id, message = ?worker_text(&resp.message), "worker processing config reload");
                            }
                            _ => {}
                        },
                        Err(e) => warn!(worker_id, error = %e, "config reload response failed"),
                    }
                }
                // Periodic heartbeat
                _ = heartbeat_timer.tick() => {
                    // Skip the probe entirely once the supervisor is
                    // tearing down: workers are SIGTERM'd in the same
                    // instant, so any send would race the worker's
                    // exit and log a spurious "Broken pipe" warning.
                    if hb_shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                        continue;
                    }
                    let seq = hb_seq.fetch_add(1, Ordering::Relaxed);
                    let cmd = Command::new(CommandType::Heartbeat, seq);
                    let start = Instant::now();
                    if let Err(e) = channel.send(&cmd).await {
                        warn!(worker_id, error = %e, "heartbeat send failed");
                        continue;
                    }
                    match channel.recv_response(seq).await {
                        Ok(_) => {
                            let latency_ms = start.elapsed().as_millis() as u64;
                            hb_metrics.record_heartbeat(worker_id, worker_pid, latency_ms).await;
                            if std::mem::take(&mut blocklist_resend) {
                                blocklist_rx.mark_changed();
                            }

                            // Request metrics from this worker
                            let m_seq = hb_seq.fetch_add(1, Ordering::Relaxed);
                            let m_cmd = Command::new(CommandType::MetricsRequest, m_seq);
                            if let Err(e) = channel.send(&m_cmd).await {
                                warn!(worker_id, error = %e, "metrics request send failed");
                            } else if let Ok(Response {
                                payload: Some(lorica_command::response::Payload::MetricsReport(report)),
                                ..
                            }) = channel.recv_response(m_seq).await
                            {
                                let ewma: std::collections::HashMap<String, f64> = report
                                    .ewma_entries
                                    .iter()
                                    .map(|e| (e.backend_address.clone(), e.score_us))
                                    .collect();
                                let bans: Vec<(String, u64, u64, lorica_api::ban::BanReason)> = report
                                    .ban_entries
                                    .iter()
                                    .map(decode_ban_report_entry)
                                    .collect();
                                let backend_conns: std::collections::HashMap<String, u64> = report
                                    .backend_conn_entries
                                    .iter()
                                    .map(|e| (e.backend_address.clone(), e.connections))
                                    .collect();
                                let req_counts: Vec<(String, u32, u64)> = report
                                    .request_entries
                                    .iter()
                                    .map(|e| (e.route_id.clone(), e.status_code, e.count))
                                    .collect();
                                let waf_counts: Vec<(String, String, u64)> = report
                                    .waf_entries
                                    .iter()
                                    .map(|e| (e.category.clone(), e.action.clone(), e.count))
                                    .collect();
                                agg_metrics
                                    .update_worker(
                                        worker_id,
                                        report.cache_hits,
                                        report.cache_misses,
                                        report.active_connections,
                                        bans,
                                        ewma,
                                        backend_conns,
                                        req_counts,
                                        waf_counts,
                                        request_latency_from(&report),
                                        capture_gauges_from(&report),
                                        report.waf_body_scan_inflight_bytes,
                                    )
                                    .await;
                                // Cross-worker generic-counter
                                // aggregation (v1.4.0
                                // follow-up).
                                // Pair up the flat ["k","v","k","v",...]
                                // list back into (String, String) label
                                // pairs. Odd trailing entries are
                                // silently dropped - safe default
                                // since a truncated wire payload
                                // just skips the affected metric.
                                let gc: Vec<GenericCounterRow> =
                                    report
                                        .generic_counters
                                        .iter()
                                        .map(|e| {
                                            let pairs: Vec<(String, String)> = e
                                                .labels
                                                .as_chunks::<2>()
                                                .0
                                                .iter()
                                                .map(|[k, v]| (k.clone(), v.clone()))
                                                .collect();
                                            (e.name.clone(), pairs, e.value)
                                        })
                                        .collect();
                                lorica_api::metrics::apply_worker_generic_counters(
                                    worker_id,
                                    &gc,
                                );
                                lorica::stream_report::apply_worker_report(
                                    lorica_api::stream_metrics::stream_metrics(),
                                    worker_id,
                                    &report,
                                );
                            }
                        }
                        Err(e) => {
                            warn!(worker_id, error = %e, "heartbeat response failed - worker may be unresponsive");
                        }
                    }
                }
            }
        }
    })
}

/// Supervisor-side handler for `CommandType::RateLimitDelta`. Walks the
/// Spawn the supervisor-side RPC handler for one worker. Owns the
/// `RpcEndpoint`'s incoming half and dispatches each command type to
/// the matching `handle_*` function. On EOF (worker died), removes
/// the worker's entry from `worker_rpc_endpoints` so the config-
/// reload coordinator stops fanning out to a dead channel.
///
/// Extracted from the inline initial-spawn block (was duplicated when
/// audit C-1 added the same wiring to the worker-respawn crash branch
/// in `monitor_workers`). One source of truth for "supervisor RPC
/// loop for worker N" means the next RPC variant added to the match
/// arm is wired uniformly across initial-spawn AND respawn paths.
#[allow(clippy::too_many_arguments)]
fn spawn_supervisor_rpc_handler(
    worker_id: u32,
    rpc_fd: std::os::fd::RawFd,
    rate_limits: Arc<lorica::proxy_wiring::SupervisorRateLimits>,
    store: Arc<Mutex<lorica_config::ConfigStore>>,
    verdict_cache: Arc<SupervisorVerdictCache>,
    breaker_registry: Arc<SupervisorBreakerRegistry>,
    worker_rpc_endpoints: Arc<dashmap::DashMap<u32, lorica_command::RpcEndpoint>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // SAFETY: rpc_fd is a fresh socketpair end from
        // WorkerManager::spawn_worker / restart_worker, exclusively
        // owned by this task.
        let (endpoint, mut incoming) =
            match unsafe { lorica_command::RpcEndpoint::from_raw_fd(rpc_fd) } {
                Ok(pair) => pair,
                Err(e) => {
                    error!(
                        worker_id,
                        error = %e,
                        "failed to create supervisor RpcEndpoint"
                    );
                    return;
                }
            };
        // Register for supervisor-initiated RPCs (config reload
        // coordinator, metrics pull, breaker queries).
        worker_rpc_endpoints.insert(worker_id, endpoint);
        while let Some(inc) = incoming.recv().await {
            match inc.command_type() {
                lorica_command::CommandType::RateLimitDelta => {
                    lorica::proxy_wiring::rate_limit::handle_rate_limit_delta(
                        inc,
                        &rate_limits,
                        &store,
                    )
                    .await;
                }
                lorica_command::CommandType::VerdictLookup => {
                    handle_verdict_lookup(inc, &verdict_cache).await;
                }
                lorica_command::CommandType::VerdictPush => {
                    handle_verdict_push(inc, &verdict_cache).await;
                }
                lorica_command::CommandType::BreakerQuery => {
                    handle_breaker_query(inc, &breaker_registry).await;
                }
                lorica_command::CommandType::BreakerReport => {
                    handle_breaker_report(inc, &breaker_registry).await;
                }
                other => {
                    tracing::debug!(
                        worker_id,
                        command_type = ?other,
                        "supervisor RPC: ignoring command (no handler)"
                    );
                    let _ = inc
                        .reply_error("no handler registered for this command")
                        .await;
                }
            }
        }
        // Worker died or channel EOF: drop the registered endpoint so
        // the config-reload coordinator does not try to fan out
        // commands to a dead worker.
        worker_rpc_endpoints.remove(&worker_id);
        tracing::debug!(worker_id, "supervisor RPC loop exiting");
    })
}

// ---------------------------------------------------------------------------
// Supervisor-side forward-auth verdict cache (WPAR-2).
//
// Mirrors the per-process FIFO cache that `proxy_wiring.rs` keeps for
// single-process deployments, but as an instance rather than a static.
// Worker-mode deployments route lookup/push through the pipelined RPC
// channel so every worker sees the same Allow verdicts and session
// revocation invalidates them uniformly.
// ---------------------------------------------------------------------------

const SUPERVISOR_VERDICT_CACHE_MAX_ENTRIES: usize = 16_384;

/// Most bytes one verdict may take: its key, which holds the client's
/// cookies, and the headers it answers with. The authority is asked again
/// for a session larger than that.
const SUPERVISOR_VERDICT_MAX_BYTES: usize = 32 * 1024;

/// Triple returned by [`SupervisorVerdictCache::lookup`]: encoded
/// `Verdict`, response-header pairs, and remaining TTL in ms.
type VerdictLookupResult = (i32, Vec<(String, Vec<u8>)>, u64);

struct SupervisorVerdictCacheEntry {
    verdict: i32,
    response_headers: Vec<(String, Vec<u8>)>,
    expires_at: Instant,
}

struct SupervisorVerdictCache {
    entries: dashmap::DashMap<String, SupervisorVerdictCacheEntry>,
    order: parking_lot::Mutex<std::collections::VecDeque<String>>,
    /// The [`lorica::bot::verdict_generation`] the bot verdicts here are
    /// of.
    bot_generation: AtomicU64,
}

impl SupervisorVerdictCache {
    fn new() -> Self {
        Self {
            entries: dashmap::DashMap::with_capacity(SUPERVISOR_VERDICT_CACHE_MAX_ENTRIES),
            order: parking_lot::Mutex::new(std::collections::VecDeque::with_capacity(
                SUPERVISOR_VERDICT_CACHE_MAX_ENTRIES,
            )),
            bot_generation: AtomicU64::new(lorica::bot::verdict_generation()),
        }
    }

    /// Drop the bot verdicts, and only those, once the bot secret has
    /// changed: their cookies were signed with the former one.
    fn follow_bot_secret(&self) {
        let current = lorica::bot::verdict_generation();
        if self.bot_generation.load(Ordering::SeqCst) == current {
            return;
        }
        let kept = |key: &String| !key.starts_with(lorica::bot::RPC_VERDICT_PREFIX);
        let mut order = self.order.lock();
        order.retain(kept);
        self.entries.retain(|key, _| kept(key));
        self.bot_generation.store(current, Ordering::SeqCst);
    }

    fn key(route_id: &str, cookie: &str) -> String {
        let mut k = String::with_capacity(route_id.len() + 1 + cookie.len());
        k.push_str(route_id);
        k.push('\0');
        k.push_str(cookie);
        k
    }

    fn lookup(&self, route_id: &str, cookie: &str) -> Option<VerdictLookupResult> {
        self.follow_bot_secret();
        let key = Self::key(route_id, cookie);
        // Fast path: clone out under the read guard, then drop the ref.
        let (verdict, response_headers, expires_at) = {
            let entry = self.entries.get(&key)?;
            (
                entry.verdict,
                entry.response_headers.clone(),
                entry.expires_at,
            )
        };
        let now = Instant::now();
        if now >= expires_at {
            // Expired: evict atomically only if the entry at `key` is
            // still the one we read. `remove_if` closes the TOCTOU noted
            // in audit M-2 - a fresh `insert` racing with this lookup
            // can no longer be evicted by a stale expiry observation.
            self.entries
                .remove_if(&key, |_, e| e.expires_at == expires_at);
            return None;
        }
        let ttl_ms = expires_at.saturating_duration_since(now).as_millis() as u64;
        Some((verdict, response_headers, ttl_ms))
    }

    /// Keep a verdict for `ttl_ms`, and for no longer than any route may
    /// ask. One larger than [`SUPERVISOR_VERDICT_MAX_BYTES`] is not kept.
    fn insert(
        &self,
        route_id: &str,
        cookie: &str,
        verdict: i32,
        response_headers: Vec<(String, Vec<u8>)>,
        ttl_ms: u64,
    ) {
        self.follow_bot_secret();
        let key = Self::key(route_id, cookie);
        let headers_len: usize = response_headers
            .iter()
            .map(|(n, v)| n.len() + v.len())
            .sum();
        if key.len() + headers_len > SUPERVISOR_VERDICT_MAX_BYTES {
            return;
        }
        let longest = if route_id.starts_with(lorica::bot::RPC_VERDICT_PREFIX) {
            Duration::from_secs(u64::from(validation::BOT_COOKIE_TTL_MAX))
        } else {
            Duration::from_millis(u64::from(validation::FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX))
        };
        let expires_at = Instant::now() + Duration::from_millis(ttl_ms).min(longest);
        let prior = self.entries.insert(
            key.clone(),
            SupervisorVerdictCacheEntry {
                verdict,
                response_headers,
                expires_at,
            },
        );
        // Only push to the FIFO `order` when this insert actually
        // grew the entries map. Audit L-13 closure : a duplicate
        // verdict refresh used to push twice into `order` ; on
        // overflow `pop_front` removed the entries row even though a
        // logically-still-present duplicate sat further back in the
        // queue, the next pop became a no-op, and the effective FIFO
        // cap shrunk per duplicate. DashMap's `insert` returns the
        // previous value on overwrite ; gate the push on `is_none()`.
        if prior.is_none() {
            // FIFO bound: pop oldest keys until strictly under the cap.
            // Matches `verdict_cache_insert` in proxy_wiring.rs so
            // worker mode and single-process mode agree on memory
            // ceiling.
            let mut order = self.order.lock();
            while order.len() >= SUPERVISOR_VERDICT_CACHE_MAX_ENTRIES {
                if let Some(old) = order.pop_front() {
                    self.entries.remove(&old);
                } else {
                    break;
                }
            }
            order.push_back(key);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

async fn handle_verdict_lookup(
    inc: lorica_command::IncomingCommand,
    cache: &SupervisorVerdictCache,
) {
    use lorica_command::{command, response, ForwardAuthHeader, VerdictResult};

    let lookup = match inc.command().payload.clone() {
        Some(command::Payload::VerdictLookup(l)) => l,
        _ => {
            let _ = inc.reply_error("malformed VerdictLookup payload").await;
            return;
        }
    };
    let result = match cache.lookup(&lookup.route_id, &lookup.cookie) {
        Some((verdict, headers, ttl_ms)) => VerdictResult {
            found: true,
            verdict,
            ttl_ms,
            response_headers: headers
                .into_iter()
                .map(|(n, v)| ForwardAuthHeader { name: n, value: v })
                .collect(),
        },
        None => VerdictResult {
            found: false,
            verdict: 0,
            ttl_ms: 0,
            response_headers: Vec::new(),
        },
    };
    let _ = inc
        .reply(lorica_command::Response::ok_with(
            0,
            response::Payload::VerdictResult(result),
        ))
        .await;
}

async fn handle_verdict_push(inc: lorica_command::IncomingCommand, cache: &SupervisorVerdictCache) {
    use lorica_command::command;

    let push = match inc.command().payload.clone() {
        Some(command::Payload::VerdictPush(p)) => p,
        _ => {
            let _ = inc.reply_error("malformed VerdictPush payload").await;
            return;
        }
    };
    // Only Allow verdicts with a positive TTL are cached, matching the
    // single-process semantics. A Deny or zero-TTL push is treated as a
    // silent no-op so a worker that miscomputes the cache predicate
    // cannot poison the supervisor's cache.
    if push.ttl_ms > 0
        && lorica_command::Verdict::from_i32(push.verdict) == lorica_command::Verdict::Allow
        && lorica::bot::is_shareable_verdict(
            &push.route_id,
            &push.cookie,
            chrono::Utc::now().timestamp(),
        )
    {
        let headers = push
            .response_headers
            .into_iter()
            .map(|h| (h.name, h.value))
            .collect();
        cache.insert(
            &push.route_id,
            &push.cookie,
            push.verdict,
            headers,
            push.ttl_ms,
        );
    }
    let _ = inc.reply(lorica_command::Response::ok(0)).await;
}

// ---------------------------------------------------------------------------
// Supervisor-side circuit breaker (WPAR-3).
//
// Mirrors the per-process `CircuitBreaker` kept in `proxy_wiring.rs` but
// elevated to the supervisor so admission decisions and probe slots are
// consistent across workers. Reuses the same `threshold` / `cooldown`
// shape so operator-visible behaviour is unchanged.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SupervisorBreakerState {
    Closed,
    Open {
        opened_at: Instant,
    },
    /// HalfOpen grants a single probe slot. `probe_started_at` is set to
    /// `Some(Instant)` on admission and back to `None` on report. The
    /// deadlock-avoidance guarantee (audit H-1) lives here: if the
    /// probe-admitted worker crashes between admit and report, every
    /// subsequent query observes `probe_started_at.elapsed() > cooldown`
    /// and synthesises a failed-probe transition back to Open with a
    /// fresh cooldown, so the backend is never locked out forever.
    HalfOpen {
        probe_started_at: Option<Instant>,
    },
}

struct SupervisorBreakerEntry {
    state: SupervisorBreakerState,
    consecutive_failures: u32,
}

struct SupervisorBreakerRegistry {
    /// Key: `{route_id}|{backend}`
    entries: dashmap::DashMap<String, parking_lot::Mutex<SupervisorBreakerEntry>>,
    failure_threshold: u32,
    cooldown: Duration,
    /// Where a stream's opened circuit is reported (Story 12.9 D-h),
    /// set once the alert channel and the stream plane exist, after the
    /// first RPC handlers already hold the registry.
    stream_alerts: std::sync::OnceLock<Arc<lorica::stream_alerts::StreamAlerts>>,
    /// Where the state of every stream circuit is published for the
    /// workers' admissions (Story 12.3 D-g, amended 2026-11-24): the
    /// shared region they map. `None` publishes nothing, and every
    /// admission keeps asking.
    published: Option<&'static lorica_shmem::SharedRegion>,
    /// What a circuit may be of. `None` until [`Self::follow_config`]
    /// has read it: every circuit is kept.
    configured: arc_swap::ArcSwapOption<ConfiguredCircuits>,
}

/// The two halves of a circuit's key the configuration knows.
struct ConfiguredCircuits {
    /// Route ids, and the breaker keys of the streams.
    owners: std::collections::HashSet<String>,
    /// Backend addresses.
    backends: std::collections::HashSet<String>,
}

impl ConfiguredCircuits {
    fn load(store: &ConfigStore) -> lorica_config::Result<Self> {
        let routes = store.list_routes()?.into_iter().map(|route| route.id);
        let streams = store
            .list_streams()?
            .into_iter()
            .map(|stream| lorica::stream_engine::stream_breaker_key(&stream.id));
        Ok(Self {
            owners: routes.chain(streams).collect(),
            backends: store
                .list_backends()?
                .into_iter()
                .map(|backend| backend.address)
                .collect(),
        })
    }

    fn have(&self, route_id: &str, backend: &str) -> bool {
        self.owners.contains(route_id) && self.backends.contains(backend)
    }
}

impl SupervisorBreakerRegistry {
    fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            entries: dashmap::DashMap::new(),
            failure_threshold,
            cooldown,
            stream_alerts: std::sync::OnceLock::new(),
            published: None,
            configured: arc_swap::ArcSwapOption::empty(),
        }
    }

    /// Keep circuits of the routes, streams and backends in `store`, and
    /// of nothing else, from now on.
    fn follow_config(&self, store: &ConfigStore) {
        let configured = match ConfiguredCircuits::load(store) {
            Ok(configured) => Arc::new(configured),
            Err(e) => {
                warn!(error = %e, "circuit breakers not matched against the configuration");
                return;
            }
        };
        self.configured.store(Some(Arc::clone(&configured)));
        self.entries.retain(|key, entry| {
            let Some((route_id, backend)) = key.split_once('|') else {
                return false;
            };
            let kept = configured.have(route_id, backend);
            // A stream that comes back under the same id starts closed,
            // here and where the workers read it.
            if !kept && entry.get_mut().state != SupervisorBreakerState::Closed {
                self.publish(route_id, backend, SupervisorBreakerState::Closed);
            }
            kept
        });
    }

    /// Whether this registry keeps a circuit for `(route, backend)`.
    fn keeps(&self, route_id: &str, backend: &str) -> bool {
        self.configured
            .load()
            .as_ref()
            .is_none_or(|configured| configured.have(route_id, backend))
    }

    /// Publish every state change of a stream circuit into `region`'s
    /// [`lorica_shmem::BreakerStates`], so a worker admits on a closed
    /// circuit and refuses on an open one inside its cooldown without a
    /// round trip.
    fn publishing_to(mut self, region: &'static lorica_shmem::SharedRegion) -> Self {
        self.published = Some(region);
        self
    }

    /// Write `state`, the new state of a stream circuit, where the
    /// workers read it. Called under the entry's lock, before the answer
    /// to the query or report that changed it leaves: a worker's awaited
    /// failure report returns only once its effect is readable.
    fn publish(&self, route_id: &str, backend: &str, state: SupervisorBreakerState) {
        let Some(region) = self.published else {
            return;
        };
        if !route_id.starts_with(lorica::stream_engine::STREAM_BREAKER_PREFIX) {
            return;
        }
        let published = match state {
            SupervisorBreakerState::Closed => lorica_shmem::BreakerState::Closed,
            SupervisorBreakerState::Open { opened_at } => {
                // The time left is taken before the clock is read, so the
                // published end is never earlier than this registry's.
                let left = self.cooldown.saturating_sub(opened_at.elapsed());
                lorica_shmem::BreakerState::Open {
                    until_ns: lorica_shmem::now_ns()
                        .saturating_add(u64::try_from(left.as_nanos()).unwrap_or(u64::MAX)),
                }
            }
            SupervisorBreakerState::HalfOpen { .. } => lorica_shmem::BreakerState::HalfOpen,
        };
        let key = region.breaker_key(route_id, backend);
        if !region.stream_breakers.publish(key, published) {
            tracing::warn!(
                route_id,
                backend,
                "stream breaker state not published: its table window is full; \
                 admissions of this circuit keep asking the supervisor"
            );
        }
    }

    /// Report the circuits of streams (`stream:<id>` keys) that open
    /// from now on to `alerts`.
    fn set_stream_alerts(&self, alerts: Arc<lorica::stream_alerts::StreamAlerts>) {
        let _ = self.stream_alerts.set(alerts);
    }

    /// The outcome a worker reported: [`Self::report`], then a circuit
    /// it opened for a stream raises `stream_backend_down`.
    fn report_outcome(&self, route_id: &str, backend: &str, success: bool, was_probe: bool) {
        if !self.report(route_id, backend, success, was_probe) {
            return;
        }
        let stream_id = route_id.strip_prefix(lorica::stream_engine::STREAM_BREAKER_PREFIX);
        if let (Some(stream_id), Some(alerts)) = (stream_id, self.stream_alerts.get()) {
            alerts.breaker_opened(stream_id, backend);
        }
    }

    fn key(route_id: &str, backend: &str) -> String {
        let mut k = String::with_capacity(route_id.len() + 1 + backend.len());
        k.push_str(route_id);
        k.push('|');
        k.push_str(backend);
        k
    }

    /// Decide admission for a `(route, backend)`. Closed = Allow; Open
    /// past cooldown = promote to HalfOpen and grant the sole probe
    /// (`AllowProbe`); HalfOpen with probe already in flight = Deny
    /// (unless the probe is stale past `cooldown`, in which case we
    /// synthesise a failed-probe transition to Open and grant a fresh
    /// probe to the caller).
    ///
    /// The stale-probe path closes audit H-1: a worker that crashes
    /// between admit and report no longer pins the breaker in
    /// HalfOpen forever.
    ///
    /// What the configuration does not have is admitted and has no
    /// circuit: a worker may still serve the one it replaced.
    fn query(&self, route_id: &str, backend: &str) -> lorica_command::BreakerDecision {
        if !self.keeps(route_id, backend) {
            return lorica_command::BreakerDecision::Allow;
        }
        let key = Self::key(route_id, backend);
        let entry = self.entries.entry(key).or_insert_with(|| {
            parking_lot::Mutex::new(SupervisorBreakerEntry {
                state: SupervisorBreakerState::Closed,
                consecutive_failures: 0,
            })
        });
        let mut guard = entry.value().lock();
        let before = guard.state;
        let decision = match guard.state {
            SupervisorBreakerState::Closed => lorica_command::BreakerDecision::Allow,
            SupervisorBreakerState::Open { opened_at } => {
                if opened_at.elapsed() >= self.cooldown {
                    guard.state = SupervisorBreakerState::HalfOpen {
                        probe_started_at: Some(Instant::now()),
                    };
                    lorica_command::BreakerDecision::AllowProbe
                } else {
                    lorica_command::BreakerDecision::Deny
                }
            }
            SupervisorBreakerState::HalfOpen { probe_started_at } => {
                match probe_started_at {
                    None => {
                        // Slot is free (prior probe reported). Grant.
                        guard.state = SupervisorBreakerState::HalfOpen {
                            probe_started_at: Some(Instant::now()),
                        };
                        lorica_command::BreakerDecision::AllowProbe
                    }
                    Some(started) if started.elapsed() >= self.cooldown => {
                        // Stale probe: the admitted worker never reported
                        // back within cooldown. Treat as a failed probe
                        // so the backend isn't locked out forever (H-1).
                        // Bounce to Open with a fresh cooldown; account
                        // the miss as a failure for consistency with the
                        // HalfOpen -> Open transition path in `report`.
                        guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
                        guard.state = SupervisorBreakerState::Open {
                            opened_at: Instant::now(),
                        };
                        tracing::warn!(
                            route_id,
                            backend,
                            probe_age_s = started.elapsed().as_secs(),
                            "breaker probe stale past cooldown; synthesising failed probe (audit H-1)"
                        );
                        lorica_command::BreakerDecision::Deny
                    }
                    Some(_) => lorica_command::BreakerDecision::Deny,
                }
            }
        };
        if guard.state != before {
            self.publish(route_id, backend, guard.state);
        }
        decision
    }

    /// Update breaker state after a worker reports the outcome. Returns
    /// whether the report opened a closed circuit: the start of an
    /// incident. A failed probe re-opens within the same incident.
    fn report(&self, route_id: &str, backend: &str, success: bool, was_probe: bool) -> bool {
        if !self.keeps(route_id, backend) {
            return false;
        }
        let key = Self::key(route_id, backend);
        let entry = self.entries.entry(key).or_insert_with(|| {
            parking_lot::Mutex::new(SupervisorBreakerEntry {
                state: SupervisorBreakerState::Closed,
                consecutive_failures: 0,
            })
        });
        let mut guard = entry.value().lock();
        let before = guard.state;
        let was_closed = matches!(guard.state, SupervisorBreakerState::Closed);
        if success {
            guard.consecutive_failures = 0;
            if was_probe
                || matches!(
                    guard.state,
                    SupervisorBreakerState::HalfOpen { .. } | SupervisorBreakerState::Open { .. }
                )
            {
                guard.state = SupervisorBreakerState::Closed;
            }
        } else {
            guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
            if guard.consecutive_failures >= self.failure_threshold {
                guard.state = SupervisorBreakerState::Open {
                    opened_at: Instant::now(),
                };
            } else if was_probe {
                // Probe failed: bounce back to Open with fresh cooldown.
                guard.state = SupervisorBreakerState::Open {
                    opened_at: Instant::now(),
                };
            }
        }
        if guard.state != before {
            self.publish(route_id, backend, guard.state);
        }
        was_closed && matches!(guard.state, SupervisorBreakerState::Open { .. })
    }
}

async fn handle_breaker_query(
    inc: lorica_command::IncomingCommand,
    registry: &SupervisorBreakerRegistry,
) {
    use lorica_command::{command, response, BreakerResult};

    let q = match inc.command().payload.clone() {
        Some(command::Payload::BreakerQuery(q)) => q,
        _ => {
            let _ = inc.reply_error("malformed BreakerQuery payload").await;
            return;
        }
    };
    let decision = registry.query(&q.route_id, &q.backend);
    let _ = inc
        .reply(lorica_command::Response::ok_with(
            0,
            response::Payload::BreakerResult(BreakerResult {
                decision: decision as i32,
            }),
        ))
        .await;
}

async fn handle_breaker_report(
    inc: lorica_command::IncomingCommand,
    registry: &SupervisorBreakerRegistry,
) {
    use lorica_command::command;

    let r = match inc.command().payload.clone() {
        Some(command::Payload::BreakerReport(r)) => r,
        _ => {
            let _ = inc.reply_error("malformed BreakerReport payload").await;
            return;
        }
    };
    registry.report_outcome(&r.route_id, &r.backend, r.success, r.was_probe);
    let _ = inc.reply(lorica_command::Response::ok(0)).await;
}

// ---------------------------------------------------------------------------
// Config-change bridge: one change signal, applied to the workers and to
// the supervisor's own copies of the configuration.
// ---------------------------------------------------------------------------

/// The configuration the supervisor itself acts on, as opposed to what
/// its workers serve: the proxy view its health checks resolve, the
/// active probes and SLA thresholds it evaluates, and the notification
/// channels every alert leaves through.
struct SupervisorReloadTargets {
    store: Arc<Mutex<ConfigStore>>,
    proxy_config: Arc<ArcSwap<ProxyConfig>>,
    probe_scheduler: Arc<lorica_bench::ProbeScheduler>,
    sla_collector: Arc<lorica_bench::SlaCollector>,
    notify_dispatcher: Arc<Mutex<lorica_notify::NotifyDispatcher>>,
    breakers: Arc<SupervisorBreakerRegistry>,
}

impl SupervisorReloadTargets {
    async fn refresh(&self) {
        if let Err(e) = reload_proxy_config(&self.store, &self.proxy_config, None).await {
            error!(error = %e, "supervisor: failed to reload proxy config");
        }
        self.probe_scheduler.reload().await;
        self.sla_collector.load_configs(&*self.store.lock().await);
        startup::reload_notify_dispatcher(&self.store, &self.notify_dispatcher).await;
    }
}

/// Everything one configuration change drives from the supervisor.
///
/// The supervisor's own state is refreshed here, on every change,
/// rather than by a listener on the legacy broadcast: that broadcast
/// only fires when the two-phase reload fails or no worker has
/// registered, so from v1.3.0 to v1.9.1 a reload that the workers
/// committed left the supervisor's notification channels, probes, SLA
/// thresholds and health-check view as they were until a restart.
struct ConfigReloadBridge {
    worker_endpoints: Arc<dashmap::DashMap<u32, lorica_command::RpcEndpoint>>,
    generation: Arc<std::sync::atomic::AtomicU64>,
    sequence: Arc<std::sync::atomic::AtomicU64>,
    rate_limits: Arc<lorica::proxy_wiring::SupervisorRateLimits>,
    legacy_broadcast: tokio::sync::broadcast::Sender<u64>,
    supervisor_state: SupervisorReloadTargets,
    stream_plane: Option<stream_plane::StreamPlaneHandle<stream_plane::SeqpacketLink>>,
}

impl ConfigReloadBridge {
    fn new(
        worker_endpoints: Arc<dashmap::DashMap<u32, lorica_command::RpcEndpoint>>,
        generation: Arc<std::sync::atomic::AtomicU64>,
        sequence: Arc<std::sync::atomic::AtomicU64>,
        rate_limits: Arc<lorica::proxy_wiring::SupervisorRateLimits>,
        legacy_broadcast: tokio::sync::broadcast::Sender<u64>,
        supervisor_state: SupervisorReloadTargets,
        stream_plane: Option<stream_plane::StreamPlaneHandle<stream_plane::SeqpacketLink>>,
    ) -> Self {
        Self {
            worker_endpoints,
            generation,
            sequence,
            rate_limits,
            legacy_broadcast,
            supervisor_state,
            stream_plane,
        }
    }

    /// The three steps of Story 12.2 D-d around the workers' commit:
    /// stream bindings no longer desired are detached before it, so an
    /// accept never meets a stream the committed config no longer has;
    /// new ones are bound and attached after it, then every worker
    /// refreshes its stream table.
    ///
    /// The members a worker only reads are settled first: a change that
    /// cleared the bot secret (an import does) is given its new secret
    /// here, once, and every worker reloads onto that one.
    async fn apply_config_change(&self) {
        apply_members_before_workers(&self.supervisor_state.store).await;
        // Before the workers ask about a backend they just learnt of.
        self.supervisor_state
            .breakers
            .follow_config(&*self.supervisor_state.store.lock().await);
        if let Some(plane) = &self.stream_plane {
            plane.before_commit().await;
        }
        self.reload_workers().await;
        if let Some(plane) = &self.stream_plane {
            plane.after_commit().await;
        }
        // Route policies may have changed whichever way the workers
        // reloaded: the next RateLimitDelta re-reads them (audit M-4).
        self.rate_limits.invalidate_policies();
        self.supervisor_state.refresh().await;
    }

    /// Two-phase RPC reload (WPAR-8) when any worker has registered an
    /// endpoint, the legacy per-worker broadcast otherwise or when the
    /// two-phase round fails.
    async fn reload_workers(&self) {
        use std::sync::atomic::Ordering;
        let seq = self.sequence.fetch_add(1, Ordering::Relaxed);
        if !self.worker_endpoints.is_empty() {
            let gen = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
            let report = coordinate_config_reload(&self.worker_endpoints, gen).await;
            if !report.prepare_failed.is_empty() || !report.commit_failed.is_empty() {
                // Audit M-17: some workers serve the new config and
                // others the old one until the fallback below reconciles
                // them. Counted so operators can alert on the gap.
                if !report.commit_failed.is_empty() && !report.committed.is_empty() {
                    warn!(
                        seq,
                        generation = report.generation,
                        committed = report.committed.len(),
                        commit_failed = report.commit_failed.len(),
                        "two-phase config reload split fleet : some workers committed, others did not - legacy broadcast fallback will reconcile"
                    );
                    lorica_api::metrics::inc_config_reload_split_fleet();
                }
                warn!(
                    seq,
                    generation = report.generation,
                    prepare_failed = report.prepare_failed.len(),
                    commit_failed = report.commit_failed.len(),
                    "two-phase config reload had failures; falling back to legacy broadcast"
                );
                let _ = self.legacy_broadcast.send(seq);
            }
        } else {
            let _ = self.legacy_broadcast.send(seq);
        }
    }
}

// ---------------------------------------------------------------------------
// Supervisor-side two-phase config reload coordinator (WPAR-8).
//
// Replaces the legacy one-shot `CommandType::ConfigReload` with a
// Prepare (2 s timeout per worker, slow path: SQLite read + config
// build) + Commit (500 ms timeout, fast path: single ArcSwap). The
// result is that the divergence window between workers collapses
// from ~10-50 ms down to the UDS RTT between workers (microseconds).
//
// A failed Prepare aborts the whole reload - workers that did reply
// Ok to Prepare are asked to drop their pending slot via a best-effort
// Commit of the *same* generation so they don't leak a stale pending
// entry across a subsequent reload.
// ---------------------------------------------------------------------------

const CONFIG_RELOAD_PREPARE_TIMEOUT: Duration = Duration::from_secs(2);
const CONFIG_RELOAD_COMMIT_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug)]
#[allow(dead_code)] // Lists are exported via the Debug derive for ops diagnostics.
struct ConfigReloadReport {
    generation: u64,
    prepared: Vec<u32>,
    prepare_failed: Vec<(u32, String)>,
    committed: Vec<u32>,
    commit_failed: Vec<(u32, String)>,
}

async fn coordinate_config_reload(
    endpoints: &dashmap::DashMap<u32, lorica_command::RpcEndpoint>,
    generation: u64,
) -> ConfigReloadReport {
    // Snapshot the endpoint list so a worker re-registering or dying
    // mid-coordination doesn't change the set we're operating on.
    let targets: Vec<(u32, lorica_command::RpcEndpoint)> = endpoints
        .iter()
        .map(|e| (*e.key(), e.value().clone()))
        .collect();
    let mut prepared = Vec::new();
    let mut prepare_failed = Vec::new();
    let mut committed = Vec::new();
    let mut commit_failed = Vec::new();

    // Phase 1: Prepare. Per-worker timeout; concurrent dispatch.
    let prepare_futures = targets.iter().map(|(wid, ep)| {
        let payload = lorica_command::command::Payload::ConfigReloadPrepare(
            lorica_command::ConfigReloadPrepare { generation },
        );
        let ep = ep.clone();
        let wid = *wid;
        async move {
            let res = ep
                .request_rpc(
                    lorica_command::CommandType::ConfigReloadPrepare,
                    payload,
                    CONFIG_RELOAD_PREPARE_TIMEOUT,
                )
                .await;
            (wid, res)
        }
    });
    let prepare_results = futures_util::future::join_all(prepare_futures).await;
    for (wid, result) in prepare_results {
        match result {
            Ok(resp) if resp.typed_status() == lorica_command::ResponseStatus::Ok => {
                lorica_api::metrics::inc_supervisor_rpc_outcome("config_reload_prepare", "ok");
                prepared.push(wid);
            }
            Ok(resp) => {
                lorica_api::metrics::inc_supervisor_rpc_outcome("config_reload_prepare", "error");
                prepare_failed.push((wid, worker_text(&resp.message).to_string()));
            }
            Err(e) => {
                let outcome = if matches!(e, lorica_command::ChannelError::Timeout) {
                    "timeout"
                } else {
                    "error"
                };
                lorica_api::metrics::inc_supervisor_rpc_outcome("config_reload_prepare", outcome);
                prepare_failed.push((wid, format!("rpc error: {e}")));
            }
        }
    }
    if !prepare_failed.is_empty() {
        warn!(
            generation,
            failed = prepare_failed.len(),
            succeeded = prepared.len(),
            "ConfigReloadPrepare failed on some workers; aborting reload"
        );
        // Best-effort drop of the pending slot on workers that did
        // Prepare successfully via the `ConfigReloadAbort` RPC (audit
        // M-7). Without this, a partial-Prepare failure leaves one
        // orphan `Arc<ProxyConfig>` per successful-Prepare worker
        // until the next reload overwrites it. Abort is advisory so
        // we ignore reply errors - the worst case (RPC timeout) is
        // exactly what we already guarded against.
        let abort_futures = prepared.iter().filter_map(|wid| {
            let ep = endpoints.get(wid).map(|e| e.value().clone())?;
            let payload = lorica_command::command::Payload::ConfigReloadAbort(
                lorica_command::ConfigReloadAbort { generation },
            );
            let wid = *wid;
            Some(async move {
                let res = ep
                    .request_rpc(
                        lorica_command::CommandType::ConfigReloadAbort,
                        payload,
                        CONFIG_RELOAD_COMMIT_TIMEOUT,
                    )
                    .await;
                let outcome = match res {
                    Ok(r) if r.typed_status() == lorica_command::ResponseStatus::Ok => "ok",
                    Ok(_) => "error",
                    Err(lorica_command::ChannelError::Timeout) => "timeout",
                    Err(_) => "error",
                };
                lorica_api::metrics::inc_supervisor_rpc_outcome("config_reload_abort", outcome);
                wid
            })
        });
        let _ = futures_util::future::join_all(abort_futures).await;
        return ConfigReloadReport {
            generation,
            prepared,
            prepare_failed,
            committed,
            commit_failed,
        };
    }

    // Phase 2: Commit. Smaller timeout; still concurrent.
    let commit_futures = targets.iter().map(|(wid, ep)| {
        let payload = lorica_command::command::Payload::ConfigReloadCommit(
            lorica_command::ConfigReloadCommit { generation },
        );
        let ep = ep.clone();
        let wid = *wid;
        async move {
            let res = ep
                .request_rpc(
                    lorica_command::CommandType::ConfigReloadCommit,
                    payload,
                    CONFIG_RELOAD_COMMIT_TIMEOUT,
                )
                .await;
            (wid, res)
        }
    });
    let commit_results = futures_util::future::join_all(commit_futures).await;
    for (wid, result) in commit_results {
        match result {
            Ok(resp) if resp.typed_status() == lorica_command::ResponseStatus::Ok => {
                lorica_api::metrics::inc_supervisor_rpc_outcome("config_reload_commit", "ok");
                committed.push(wid);
            }
            Ok(resp) => {
                lorica_api::metrics::inc_supervisor_rpc_outcome("config_reload_commit", "error");
                commit_failed.push((wid, worker_text(&resp.message).to_string()));
            }
            Err(e) => {
                let outcome = if matches!(e, lorica_command::ChannelError::Timeout) {
                    "timeout"
                } else {
                    "error"
                };
                lorica_api::metrics::inc_supervisor_rpc_outcome("config_reload_commit", outcome);
                commit_failed.push((wid, format!("rpc error: {e}")));
            }
        }
    }
    info!(
        generation,
        prepared = prepared.len(),
        committed = committed.len(),
        commit_failed = commit_failed.len(),
        "config reload coordinated via pipelined RPC"
    );
    ConfigReloadReport {
        generation,
        prepared,
        prepare_failed,
        committed,
        commit_failed,
    }
}

// ---------------------------------------------------------------------------
// Supervisor-side metrics pull-on-scrape coordinator (WPAR-7).
//
// The /metrics HTTP handler invokes the refresher closure (see
// `lorica_api::server::MetricsRefresher`) before reading
// `AggregatedMetrics`. Internally, the refresher dedups concurrent
// calls and, at most once per `METRICS_PULL_DEDUP_TTL`, fans out a
// `CommandType::MetricsRequest` RPC to every registered worker with
// a per-worker timeout of `METRICS_PULL_PER_WORKER_TIMEOUT`. Non-
// responders fall back silently to the cached AggregatedMetrics
// (populated by the periodic-pull task that still runs on the
// legacy channel), so a stuck worker never blocks the scrape.
// ---------------------------------------------------------------------------

const METRICS_PULL_PER_WORKER_TIMEOUT: Duration = Duration::from_millis(500);

/// How long a worker has to flush its access-log writer and drop its SLA
/// minutes before a clear goes on without it. A flush is one batched
/// insert, so this is generous on purpose: a clear is rare and an
/// operator waits on it.
const TELEMETRY_CLEAR_PER_WORKER_TIMEOUT: Duration = Duration::from_secs(5);

/// Ask every worker registered in `endpoints` to hand over or drop the
/// telemetry `request` names, concurrently; resolves to the ids of the
/// workers that did not confirm.
async fn clear_worker_telemetry_via_rpc(
    endpoints: Arc<dashmap::DashMap<u32, lorica_command::RpcEndpoint>>,
    request: lorica_api::workers::WorkerTelemetryClear,
) -> Vec<u32> {
    let payload = lorica_command::TelemetryClear {
        access_logs: request.access_logs,
        sla_route_id: request.sla_route_id.unwrap_or_default(),
        sla_stream_id: request.sla_stream_id.unwrap_or_default(),
    };
    let targets: Vec<(u32, lorica_command::RpcEndpoint)> = endpoints
        .iter()
        .map(|e| (*e.key(), e.value().clone()))
        .collect();
    let futures = targets.into_iter().map(|(wid, ep)| {
        let payload = payload.clone();
        async move {
            let res = ep
                .request_rpc(
                    lorica_command::CommandType::TelemetryClear,
                    lorica_command::command::Payload::TelemetryClear(payload),
                    TELEMETRY_CLEAR_PER_WORKER_TIMEOUT,
                )
                .await;
            let confirmed = matches!(
                res,
                Ok(ref resp) if resp.typed_status() == lorica_command::ResponseStatus::Ok
            );
            (wid, confirmed)
        }
    });
    futures_util::future::join_all(futures)
        .await
        .into_iter()
        .filter_map(|(wid, confirmed)| (!confirmed).then_some(wid))
        .collect()
}
const METRICS_PULL_DEDUP_TTL: Duration = Duration::from_millis(250);

async fn pull_all_metrics_via_rpc(
    endpoints: Arc<dashmap::DashMap<u32, lorica_command::RpcEndpoint>>,
    aggregated: Arc<lorica_api::workers::AggregatedMetrics>,
    dedup: Arc<tokio::sync::Mutex<Option<Instant>>>,
    per_worker_timeout: Duration,
    dedup_ttl: Duration,
) {
    // Dedup: if a refresh started within `dedup_ttl`, this call is a
    // no-op. The caller will read the existing cached state which is
    // at most `dedup_ttl` old.
    {
        let mut guard = dedup.lock().await;
        if let Some(last) = *guard {
            if last.elapsed() < dedup_ttl {
                return;
            }
        }
        *guard = Some(Instant::now());
    }

    if endpoints.is_empty() {
        return;
    }

    // Snapshot endpoints so a concurrent worker insert/remove doesn't
    // skew the fan-out set.
    let targets: Vec<(u32, lorica_command::RpcEndpoint)> = endpoints
        .iter()
        .map(|e| (*e.key(), e.value().clone()))
        .collect();

    let futures = targets.into_iter().map(|(wid, ep)| {
        let cmd = lorica_command::Command::new(lorica_command::CommandType::MetricsRequest, 0);
        async move {
            let res = ep.request(cmd, per_worker_timeout).await;
            (wid, res)
        }
    });
    let results = futures_util::future::join_all(futures).await;

    for (wid, result) in results {
        match result {
            Ok(resp) => match resp.payload {
                Some(lorica_command::response::Payload::MetricsReport(report)) => {
                    lorica_api::metrics::inc_supervisor_rpc_outcome("metrics_pull", "ok");
                    let ewma: std::collections::HashMap<String, f64> = report
                        .ewma_entries
                        .iter()
                        .map(|e| (e.backend_address.clone(), e.score_us))
                        .collect();
                    let bans: Vec<(String, u64, u64, lorica_api::ban::BanReason)> = report
                        .ban_entries
                        .iter()
                        .map(|b| {
                            (
                                b.ip.clone(),
                                b.remaining_seconds,
                                b.ban_duration_seconds,
                                lorica_api::ban::BanReason::from_i32(b.reason)
                                    .unwrap_or(lorica_api::ban::BanReason::WafCriticalRule),
                            )
                        })
                        .collect();
                    let backend_conns: std::collections::HashMap<String, u64> = report
                        .backend_conn_entries
                        .iter()
                        .map(|e| (e.backend_address.clone(), e.connections))
                        .collect();
                    let req_counts: Vec<(String, u32, u64)> = report
                        .request_entries
                        .iter()
                        .map(|e| (e.route_id.clone(), e.status_code, e.count))
                        .collect();
                    let waf_counts: Vec<(String, String, u64)> = report
                        .waf_entries
                        .iter()
                        .map(|e| (e.category.clone(), e.action.clone(), e.count))
                        .collect();
                    aggregated
                        .update_worker(
                            wid,
                            report.cache_hits,
                            report.cache_misses,
                            report.active_connections,
                            bans,
                            ewma,
                            backend_conns,
                            req_counts,
                            waf_counts,
                            request_latency_from(&report),
                            capture_gauges_from(&report),
                            report.waf_body_scan_inflight_bytes,
                        )
                        .await;
                    // Cross-worker counter aggregation (v1.4.0
                    // follow-up). Apply the per-worker snapshot
                    // to the supervisor's own prometheus registry
                    // so the supervisor's `/metrics` sees the
                    // union of every worker's counters for
                    // bot_challenge / geoip_block / forward_auth
                    // cache / header rule match / canary split /
                    // mirror outcome / cache predictor bypass.
                    let gc: Vec<GenericCounterRow> = report
                        .generic_counters
                        .iter()
                        .map(|e| {
                            let pairs: Vec<(String, String)> = e
                                .labels
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .map(|[k, v]| (k.clone(), v.clone()))
                                .collect();
                            (e.name.clone(), pairs, e.value)
                        })
                        .collect();
                    lorica_api::metrics::apply_worker_generic_counters(wid, &gc);
                    // The workers' stream counters (Story 12.9 D-e).
                    lorica::stream_report::apply_worker_report(
                        lorica_api::stream_metrics::stream_metrics(),
                        wid,
                        &report,
                    );
                }
                _ => {
                    lorica_api::metrics::inc_supervisor_rpc_outcome("metrics_pull", "error");
                    tracing::debug!(
                        worker_id = wid,
                        "MetricsRequest RPC: response missing MetricsReport payload; keeping cached state"
                    );
                }
            },
            Err(e) => {
                let outcome = if matches!(e, lorica_command::ChannelError::Timeout) {
                    "timeout"
                } else {
                    "error"
                };
                lorica_api::metrics::inc_supervisor_rpc_outcome("metrics_pull", outcome);
                tracing::debug!(
                    worker_id = wid,
                    error = %e,
                    "MetricsRequest RPC failed; keeping cached state for this worker"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests for supervisor-side RPC registries (WPAR-2 + WPAR-3).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod supervisor_tests {
    use super::*;

    fn stored_bot_secret(db: &std::path::Path) -> String {
        ConfigStore::open(db, None)
            .expect("reopen")
            .get_global_settings()
            .expect("settings")
            .bot_hmac_secret_hex
    }

    /// P-4: on a fresh install the supervisor stores the bot secret
    /// before the first worker starts, and a worker's boot then applies
    /// the bundle member against that stored value instead of storing
    /// one of its own.
    #[test]
    fn the_bot_secret_is_stored_before_the_workers_start() {
        let dir = tempfile::tempdir().expect("test setup");
        let db = dir.path().join("lorica.db");
        assert!(stored_bot_secret(&db).is_empty(), "a fresh install");

        settle_members_before_workers(ConfigStore::open(&db, None).expect("open"));
        let settled = stored_bot_secret(&db);
        assert_eq!(settled.len(), 2 * lorica_challenge::secret::SECRET_LEN);

        let worker_store = Arc::new(Mutex::new(ConfigStore::open(&db, None).expect("open")));
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(lorica::reload::ReloadMember::BotSecret.apply(&worker_store));
        drop(worker_store);
        assert_eq!(stored_bot_secret(&db), settled, "the worker read it");
    }

    #[test]
    fn decode_ban_report_entry_round_trips_reason_and_falls_back() {
        use lorica_api::ban::BanReason;
        use lorica_command::BanReportEntry;

        // Every known wire reason decodes back to its variant, with the
        // ip / remaining / duration fields carried through verbatim.
        for reason in [
            BanReason::RateLimit,
            BanReason::WafFlood,
            BanReason::WafCriticalRule,
            BanReason::Manual,
        ] {
            let entry = BanReportEntry {
                ip: "192.0.2.7".to_string(),
                remaining_seconds: 12,
                ban_duration_seconds: 60,
                reason: reason.as_i32(),
            };
            let (ip, remaining, duration, decoded) = decode_ban_report_entry(&entry);
            assert_eq!(ip, "192.0.2.7");
            assert_eq!(remaining, 12);
            assert_eq!(duration, 60);
            assert_eq!(decoded, reason);
        }

        // An unknown wire value (legacy 0 or a future reason) falls back
        // to WafCriticalRule rather than dropping the row.
        for unknown in [0, 99] {
            let entry = BanReportEntry {
                ip: "192.0.2.8".to_string(),
                remaining_seconds: 1,
                ban_duration_seconds: 2,
                reason: unknown,
            };
            let (_, _, _, decoded) = decode_ban_report_entry(&entry);
            assert_eq!(decoded, BanReason::WafCriticalRule);
        }
    }

    #[test]
    fn verdict_cache_lookup_miss_on_empty() {
        let c = SupervisorVerdictCache::new();
        assert!(c.lookup("r1", "cookie-a").is_none());
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn verdict_cache_hit_round_trip() {
        let c = SupervisorVerdictCache::new();
        c.insert(
            "r1",
            "session=abc",
            lorica_command::Verdict::Allow as i32,
            vec![("Remote-User".into(), "alice".into())],
            30_000,
        );
        let (verdict, headers, ttl_ms) = c.lookup("r1", "session=abc").expect("hit");
        assert_eq!(verdict, lorica_command::Verdict::Allow as i32);
        assert_eq!(headers, vec![("Remote-User".into(), "alice".into())]);
        assert!(ttl_ms > 29_000 && ttl_ms <= 30_000);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn verdict_cache_miss_on_expired_entry() {
        let c = SupervisorVerdictCache::new();
        c.insert(
            "r1",
            "cookie",
            lorica_command::Verdict::Allow as i32,
            Vec::new(),
            1,
        );
        std::thread::sleep(Duration::from_millis(10));
        assert!(c.lookup("r1", "cookie").is_none());
        // Lazy eviction on lookup: expired entry removed.
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn a_changed_bot_secret_drops_the_bot_verdicts_and_only_those() {
        let c = SupervisorVerdictCache::new();
        let allow = lorica_command::Verdict::Allow as i32;
        let bot_route = format!("{}r1\0c00002", lorica::bot::RPC_VERDICT_PREFIX);
        c.insert("r1", "session", allow, Vec::new(), 30_000);
        c.insert(&bot_route, "cookie", allow, Vec::new(), 30_000);
        assert!(c.lookup(&bot_route, "cookie").is_some());

        lorica::bot::forget_verdicts();
        assert!(c.lookup(&bot_route, "cookie").is_none());
        assert!(c.lookup("r1", "session").is_some());
        assert_eq!(c.order.lock().len(), 1);
    }

    /// A worker that has not applied the changed secret yet pushes a
    /// verdict of the former one.
    #[test]
    fn a_bot_verdict_the_installed_secret_did_not_sign_is_not_shared() {
        use lorica_challenge::cookie::{sign, Payload};
        let now = chrono::Utc::now().timestamp();
        let cookie = sign(
            &Payload {
                route_id: lorica::bot::route_id_bytes("r1"),
                ip_prefix: lorica_challenge::IpPrefix::from_ip(
                    "192.0.2.10".parse().expect("literal"),
                ),
                expires_at: now + 3600,
                mode: lorica_challenge::Mode::Javascript,
            },
            &[0x11; 32],
        )
        .expect("a cookie");
        let bot_route = format!("{}r1\0c00002", lorica::bot::RPC_VERDICT_PREFIX);
        // No test of this binary installs that secret.
        assert!(!lorica::bot::is_shareable_verdict(&bot_route, &cookie, now));
        assert!(lorica::bot::is_shareable_verdict("r1", "session", now));
    }

    #[test]
    fn verdict_cache_partitions_by_route() {
        let c = SupervisorVerdictCache::new();
        c.insert(
            "route-a",
            "c",
            lorica_command::Verdict::Allow as i32,
            Vec::new(),
            30_000,
        );
        assert!(c.lookup("route-a", "c").is_some());
        assert!(c.lookup("route-b", "c").is_none());
    }

    #[test]
    fn a_pushed_verdict_is_bounded_in_time_and_in_size() {
        let c = SupervisorVerdictCache::new();
        let allow = lorica_command::Verdict::Allow as i32;
        c.insert("r1", "session", allow, Vec::new(), u64::MAX);
        let (_, _, ttl_ms) = c.lookup("r1", "session").expect("kept");
        assert!(ttl_ms <= u64::from(validation::FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX));

        let bot_route = format!("{}r1\0c00002", lorica::bot::RPC_VERDICT_PREFIX);
        c.insert(&bot_route, "cookie", allow, Vec::new(), u64::MAX);
        let (_, _, ttl_ms) = c.lookup(&bot_route, "cookie").expect("kept");
        assert!(ttl_ms <= u64::from(validation::BOT_COOKIE_TTL_MAX) * 1000);

        let long = "c".repeat(SUPERVISOR_VERDICT_MAX_BYTES);
        c.insert("r1", &long, allow, Vec::new(), 30_000);
        assert!(c.lookup("r1", &long).is_none());
        let header = vec![("Remote-User".to_string(), long.into_bytes())];
        c.insert("r1", "other", allow, header, 30_000);
        assert!(c.lookup("r1", "other").is_none());
    }

    #[test]
    fn a_workers_message_is_cut_for_the_log() {
        assert_eq!(worker_text("no such ban"), "no such ban");
        let long = "é".repeat(5_000);
        let logged = worker_text(&long);
        assert!(!logged.is_empty() && logged.len() < 2_000);
    }

    /// The registry keeps circuits of what the configuration has: one
    /// that leaves it is dropped, and none is made for the rest.
    #[test]
    fn breaker_registry_keeps_circuits_of_the_configuration_alone() {
        use lorica_command::BreakerDecision::{Allow, Deny};
        let store = ConfigStore::open_in_memory().expect("test setup: config store");
        let backend = stream_backend();
        store.create_backend(&backend).expect("test setup: backend");
        let stream = lorica_config::models::Stream::new(
            PUBLISHED_STREAM_ID.into(),
            "db".into(),
            lorica_config::models::StreamProtocol::Tcp,
            "127.0.0.1".parse().expect("literal"),
            5432,
            5432,
            chrono::Utc::now(),
        );
        store.create_stream(&stream).expect("test setup: stream");
        let owner = lorica::stream_engine::stream_breaker_key(&stream.id);

        let (region, _fd) =
            lorica_shmem::SharedRegion::create_supervisor().expect("test setup: region");
        let r = SupervisorBreakerRegistry::new(1, Duration::from_secs(60)).publishing_to(region);
        r.follow_config(&store);
        for (owner, address) in [
            (&*owner, &*backend.address),
            (&*owner, "192.0.2.99:80"),
            ("gone", &*backend.address),
        ] {
            r.report(owner, address, false, false);
        }
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.query(&owner, &backend.address), Deny);
        assert_eq!(r.query("gone", &backend.address), Allow);
        assert_eq!(r.entries.len(), 1);

        store
            .delete_stream(&stream.id)
            .expect("test setup: deletion");
        r.follow_config(&store);
        assert!(r.entries.is_empty());
        assert_eq!(r.query(&owner, &backend.address), Allow);
        assert_eq!(
            region
                .stream_breakers
                .lookup(region.breaker_key(&owner, &backend.address)),
            Some(lorica_shmem::BreakerState::Closed)
        );
    }

    #[test]
    fn breaker_registry_defaults_to_allow() {
        let r = SupervisorBreakerRegistry::new(5, Duration::from_secs(10));
        assert_eq!(
            r.query("r", "10.0.0.1:80"),
            lorica_command::BreakerDecision::Allow
        );
    }

    #[test]
    fn breaker_registry_opens_after_threshold() {
        let r = SupervisorBreakerRegistry::new(3, Duration::from_secs(60));
        for _ in 0..3 {
            r.report("r", "b", false, false);
        }
        assert_eq!(r.query("r", "b"), lorica_command::BreakerDecision::Deny);
    }

    #[test]
    fn breaker_registry_success_resets_failures() {
        let r = SupervisorBreakerRegistry::new(3, Duration::from_secs(60));
        r.report("r", "b", false, false);
        r.report("r", "b", false, false);
        r.report("r", "b", true, false);
        r.report("r", "b", false, false);
        r.report("r", "b", false, false);
        assert_eq!(r.query("r", "b"), lorica_command::BreakerDecision::Allow);
    }

    #[test]
    fn breaker_registry_half_open_probe_single_slot() {
        let r = SupervisorBreakerRegistry::new(1, Duration::from_millis(0));
        r.report("r", "b", false, false);
        // First query after cooldown moves to HalfOpen and grants probe.
        assert_eq!(
            r.query("r", "b"),
            lorica_command::BreakerDecision::AllowProbe
        );
        // Second concurrent query is denied (slot already held).
        assert_eq!(r.query("r", "b"), lorica_command::BreakerDecision::Deny);
    }

    #[test]
    fn breaker_registry_probe_success_closes() {
        let r = SupervisorBreakerRegistry::new(1, Duration::from_millis(0));
        r.report("r", "b", false, false);
        let d = r.query("r", "b");
        assert_eq!(d, lorica_command::BreakerDecision::AllowProbe);
        r.report("r", "b", true, true);
        assert_eq!(r.query("r", "b"), lorica_command::BreakerDecision::Allow);
    }

    #[test]
    fn breaker_registry_probe_failure_reopens() {
        let r = SupervisorBreakerRegistry::new(5, Duration::from_millis(0));
        // Hit the threshold to open.
        for _ in 0..5 {
            r.report("r", "b", false, false);
        }
        assert_eq!(
            r.query("r", "b"),
            lorica_command::BreakerDecision::AllowProbe
        );
        // Probe fails: breaker re-opens.
        r.report("r", "b", false, true);
        // Still Open immediately (cooldown=0 means next query admits a fresh probe).
        assert_eq!(
            r.query("r", "b"),
            lorica_command::BreakerDecision::AllowProbe
        );
    }

    #[test]
    fn breaker_registry_stale_probe_recovers_after_cooldown() {
        // Audit H-1: if the probe-admitted worker crashes between admit
        // and report, the breaker must not lock the backend out forever.
        // After `cooldown` elapses past probe_started_at, the next query
        // synthesises a failed probe and transitions back to Open.
        let cooldown = Duration::from_millis(40);
        let r = SupervisorBreakerRegistry::new(1, cooldown);
        r.report("r", "b", false, false); // state: Open at t0

        // Wait past the initial cooldown so Open promotes to HalfOpen.
        std::thread::sleep(cooldown + Duration::from_millis(10));
        assert_eq!(
            r.query("r", "b"),
            lorica_command::BreakerDecision::AllowProbe,
            "first admission past cooldown grants probe"
        );
        // Worker "crashes" - no report arrives.

        // Concurrent query within cooldown of the probe: denied.
        assert_eq!(
            r.query("r", "b"),
            lorica_command::BreakerDecision::Deny,
            "second query within probe cooldown is denied"
        );

        // Wait past cooldown from probe_started_at. Next query
        // synthesises the failed probe: state -> Open with a fresh
        // opened_at, returns Deny (fresh cooldown starts now).
        std::thread::sleep(cooldown + Duration::from_millis(10));
        assert_eq!(
            r.query("r", "b"),
            lorica_command::BreakerDecision::Deny,
            "stale-probe detection path: synthesises failed probe and returns Deny"
        );

        // Wait past the fresh cooldown.
        std::thread::sleep(cooldown + Duration::from_millis(10));
        assert_eq!(
            r.query("r", "b"),
            lorica_command::BreakerDecision::AllowProbe,
            "backend admits a fresh probe; if this fails the breaker has stuck (audit H-1)"
        );
    }

    #[test]
    fn a_stream_circuit_the_registry_opens_alerts_once_per_incident_and_holds() {
        const BACKEND: &str = "192.0.2.10:5432";
        let sender = lorica_notify::AlertSender::new(16);
        let mut alerts = sender.subscribe();
        let r = SupervisorBreakerRegistry::new(2, Duration::from_millis(0));
        r.set_stream_alerts(Arc::new(lorica::stream_alerts::StreamAlerts::new(
            sender,
            "standalone",
            2,
        )));
        let key = lorica::stream_engine::stream_breaker_key("s1");

        r.report_outcome(&key, BACKEND, false, false);
        r.report_outcome(&key, BACKEND, false, false);
        r.report_outcome(&key, BACKEND, false, false);
        // The probe fails: the same incident.
        assert_eq!(
            r.query(&key, BACKEND),
            lorica_command::BreakerDecision::AllowProbe
        );
        r.report_outcome(&key, BACKEND, false, true);
        // An HTTP route's circuit is not a stream's.
        r.report_outcome("route-1", BACKEND, false, false);
        r.report_outcome("route-1", BACKEND, false, false);

        let alert = alerts.try_recv().expect("one stream_backend_down");
        assert_eq!(
            alert.alert_type,
            lorica_notify::events::AlertType::StreamBackendDown
        );
        assert_eq!(alert.details["stream_id"], "s1");
        assert_eq!(alert.details["address"], BACKEND);
        assert_eq!(alert.details["threshold"], "2");
        assert!(alerts.try_recv().is_err(), "one alert per incident");

        // Closed, then open again within the hold: a new incident, held.
        assert_eq!(
            r.query(&key, BACKEND),
            lorica_command::BreakerDecision::AllowProbe
        );
        r.report_outcome(&key, BACKEND, true, true);
        r.report_outcome(&key, BACKEND, false, false);
        r.report_outcome(&key, BACKEND, false, false);
        assert_eq!(
            r.query(&key, BACKEND),
            lorica_command::BreakerDecision::AllowProbe
        );
        assert!(alerts.try_recv().is_err(), "held for the incident's pair");
    }

    #[test]
    fn breaker_registry_isolates_routes_sharing_backend() {
        let r = SupervisorBreakerRegistry::new(1, Duration::from_secs(60));
        r.report("route-a", "b", false, false);
        assert_eq!(
            r.query("route-a", "b"),
            lorica_command::BreakerDecision::Deny
        );
        assert_eq!(
            r.query("route-b", "b"),
            lorica_command::BreakerDecision::Allow
        );
    }

    /// A worker's end of a real RPC socketpair whose supervisor end
    /// serves breaker traffic from `registry`, as the supervisor's RPC
    /// loop does.
    fn breaker_rpc_worker(registry: Arc<SupervisorBreakerRegistry>) -> lorica_command::RpcEndpoint {
        counted_breaker_rpc_worker(registry, Arc::default())
    }

    /// The breaker traffic that reaches the supervisor end of one test
    /// worker's channel.
    #[derive(Default)]
    struct BreakerTraffic {
        queries: std::sync::atomic::AtomicUsize,
        /// Every report as `(success, was_probe)`, in the order the
        /// registry applied them.
        reports: parking_lot::Mutex<Vec<(bool, bool)>>,
    }

    /// [`breaker_rpc_worker`], recording in `traffic` every breaker query
    /// and report that reaches the supervisor end.
    fn counted_breaker_rpc_worker(
        registry: Arc<SupervisorBreakerRegistry>,
        traffic: Arc<BreakerTraffic>,
    ) -> lorica_command::RpcEndpoint {
        let (supervisor_end, worker_end) =
            tokio::net::UnixStream::pair().expect("test setup: UnixStream::pair");
        let (supervisor_ep, mut supervisor_incoming) =
            lorica_command::RpcEndpoint::new(supervisor_end);
        let (worker_ep, _worker_incoming) = lorica_command::RpcEndpoint::new(worker_end);
        tokio::spawn(async move {
            let _keep_open = supervisor_ep;
            while let Some(inc) = supervisor_incoming.recv().await {
                match inc.command_type() {
                    lorica_command::CommandType::BreakerQuery => {
                        traffic
                            .queries
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        handle_breaker_query(inc, &registry).await
                    }
                    lorica_command::CommandType::BreakerReport => {
                        if let Some(lorica_command::command::Payload::BreakerReport(r)) =
                            &inc.command().payload
                        {
                            traffic.reports.lock().push((r.success, r.was_probe));
                        }
                        handle_breaker_report(inc, &registry).await
                    }
                    _ => {
                        let _ = inc.reply_error("not a breaker command").await;
                    }
                }
            }
        });
        worker_ep
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stream_breaker_traffic_of_two_workers_trips_the_stream_entry_and_not_the_route() {
        use lorica::stream_engine::{stream_breaker_key, StreamBreakerGate};
        use lorica_stream::{Admission, BreakerGate};

        const STREAM_ID: &str = "6f1c1a52-5b0e-4f7e-9a51-1a7c5a1b2c3d";
        const ROUTE_ID: &str = "0b7e3c2a-1d4f-4e5a-8b6c-7d8e9f0a1b2c";
        let registry = Arc::new(SupervisorBreakerRegistry::new(5, Duration::from_secs(10)));
        let backend = stream_backend();

        let workers: Vec<(StreamBreakerGate, lorica::proxy_wiring::BreakerEngine)> = (0..2)
            .map(|_| {
                let engine = lorica::proxy_wiring::BreakerEngine::rpc(
                    breaker_rpc_worker(Arc::clone(&registry)),
                    Duration::from_millis(500),
                );
                (StreamBreakerGate::new(), engine)
            })
            .collect();
        // Before a worker's RPC endpoint exists the gate admits, the
        // fail-open policy of an RPC failure (D-g).
        assert_eq!(
            workers[0].0.admit(STREAM_ID, &backend).await,
            Admission::Allow
        );
        for (gate, engine) in &workers {
            gate.install(engine.clone());
        }

        // Connect failures from both workers, the threshold between them.
        for _ in 0..3 {
            workers[0].0.record(STREAM_ID, &backend, false, false).await;
        }
        assert_eq!(
            workers[1].0.admit(STREAM_ID, &backend).await,
            Admission::Allow
        );
        for _ in 0..2 {
            workers[1].0.record(STREAM_ID, &backend, false, false).await;
        }

        for (gate, _) in &workers {
            assert_eq!(
                gate.admit(STREAM_ID, &backend).await,
                Admission::Deny,
                "one registry entry for the (stream, backend), whichever worker asks"
            );
        }
        assert!(registry
            .entries
            .contains_key(&SupervisorBreakerRegistry::key(
                &stream_breaker_key(STREAM_ID),
                &backend.address
            )));
        // A route on the same backend address asks the same registry
        // under its own key and stays closed.
        assert_eq!(
            workers[0].1.admit(ROUTE_ID, &backend.address).await,
            lorica::proxy_wiring::BreakerAdmission::Allow
        );
        assert_eq!(
            registry.query(ROUTE_ID, &backend.address),
            lorica_command::BreakerDecision::Allow
        );
    }

    /// The one backend of the stream breaker tests.
    fn stream_backend() -> lorica_config::models::Backend {
        lorica_config::models::Backend {
            id: "b1".into(),
            address: "192.0.2.10:5432".into(),
            name: "b1".into(),
            group_name: String::new(),
            weight: 1,
            health_status: lorica_config::models::HealthStatus::Healthy,
            health_check_enabled: false,
            health_check_interval_s: 10,
            health_check_port: None,
            health_check_path: None,
            health_check: lorica_config::models::HealthCheck::TcpConnect,
            lifecycle_state: lorica_config::models::LifecycleState::Normal,
            active_connections: 0,
            tls_upstream: false,
            tls_skip_verify: false,
            tls_sni: None,
            h2_upstream: false,
            managed_by: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    const PUBLISHED_STREAM_ID: &str = "3a9d1c7e-2b4f-4c8a-9e1d-5f6a7b8c9d0e";

    /// Two workers' stream gates over one registry that publishes into a
    /// fresh shared region, as the supervisor's does: each gate reads the
    /// region through a mapping of its own, as a forked worker does, and
    /// asks over an RPC endpoint of its own. The breaker traffic of each
    /// worker that reaches the registry is recorded in `traffic`.
    struct PublishedWorkers {
        registry: Arc<SupervisorBreakerRegistry>,
        region: &'static lorica_shmem::SharedRegion,
        gates: Vec<lorica::stream_engine::StreamBreakerGate>,
        traffic: Vec<Arc<BreakerTraffic>>,
    }

    impl PublishedWorkers {
        fn new(threshold: u32, cooldown: Duration) -> Self {
            use std::os::fd::IntoRawFd;
            let (region, fd) =
                lorica_shmem::SharedRegion::create_supervisor().expect("test setup: region");
            let registry =
                Arc::new(SupervisorBreakerRegistry::new(threshold, cooldown).publishing_to(region));
            let traffic: Vec<Arc<BreakerTraffic>> = (0..2).map(|_| Arc::default()).collect();
            let gates = traffic
                .iter()
                .map(|traffic| {
                    let worker_fd = fd.try_clone().expect("test setup: dup").into_raw_fd();
                    // SAFETY: a fresh duplicate of the region's own memfd,
                    // owned by nothing else.
                    let mapping = unsafe { lorica_shmem::SharedRegion::open_worker(worker_fd) }
                        .expect("test setup: worker mapping");
                    let gate =
                        lorica::stream_engine::StreamBreakerGate::new().reading_published(mapping);
                    gate.install(lorica::proxy_wiring::BreakerEngine::rpc(
                        counted_breaker_rpc_worker(Arc::clone(&registry), Arc::clone(traffic)),
                        Duration::from_millis(500),
                    ));
                    gate
                })
                .collect();
            PublishedWorkers {
                registry,
                region,
                gates,
                traffic,
            }
        }

        /// The breaker queries of both workers.
        fn queries(&self) -> usize {
            self.traffic
                .iter()
                .map(|t| t.queries.load(std::sync::atomic::Ordering::SeqCst))
                .sum()
        }

        /// The reports of `worker` the registry applied, in order.
        fn reports(&self, worker: usize) -> Vec<(bool, bool)> {
            self.traffic[worker].reports.lock().clone()
        }

        /// The reports of `worker` once there are at least `count`, or
        /// as they stand after `within`.
        async fn reports_within(
            &self,
            worker: usize,
            count: usize,
            within: Duration,
        ) -> Vec<(bool, bool)> {
            let deadline = tokio::time::Instant::now() + within;
            loop {
                let reports = self.reports(worker);
                if reports.len() >= count || tokio::time::Instant::now() >= deadline {
                    return reports;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }

        async fn admit(&self, worker: usize) -> lorica_stream::Admission {
            use lorica_stream::BreakerGate;
            self.gates[worker]
                .admit(PUBLISHED_STREAM_ID, &stream_backend())
                .await
        }

        async fn record(&self, worker: usize, success: bool, was_probe: bool) {
            use lorica_stream::BreakerGate;
            self.gates[worker]
                .record(PUBLISHED_STREAM_ID, &stream_backend(), success, was_probe)
                .await
        }

        /// Admit from `worker` until it answers `expected`, for at most
        /// `within`.
        async fn admits_within(
            &self,
            worker: usize,
            expected: lorica_stream::Admission,
            within: Duration,
        ) -> bool {
            let deadline = tokio::time::Instant::now() + within;
            loop {
                if self.admit(worker).await == expected {
                    return true;
                }
                if tokio::time::Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_closed_stream_circuit_admits_in_every_worker_without_a_round_trip() {
        use lorica_stream::Admission;
        let w = PublishedWorkers::new(5, Duration::from_secs(10));
        // Failures below the threshold leave the circuit closed.
        w.record(0, false, false).await;
        w.record(1, false, false).await;
        for _ in 0..50 {
            for worker in 0..2 {
                assert_eq!(w.admit(worker).await, Admission::Allow);
            }
        }
        assert_eq!(w.queries(), 0, "a closed circuit is admitted locally");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_open_stream_circuit_refuses_in_every_worker_without_a_round_trip() {
        use lorica_stream::Admission;
        const ROUTE_ID: &str = "0b7e3c2a-1d4f-4e5a-8b6c-7d8e9f0a1b2c";
        let w = PublishedWorkers::new(5, Duration::from_secs(10));
        for _ in 0..3 {
            w.record(0, false, false).await;
        }
        for _ in 0..2 {
            w.record(1, false, false).await;
        }
        for _ in 0..50 {
            for worker in 0..2 {
                assert_eq!(w.admit(worker).await, Admission::Deny);
            }
        }
        assert_eq!(
            w.queries(),
            0,
            "an open circuit inside its cooldown is refused locally"
        );
        // HTTP keeps asking: a route's circuit is never published.
        for _ in 0..5 {
            w.registry
                .report_outcome(ROUTE_ID, &stream_backend().address, false, false);
        }
        assert_eq!(
            w.registry.query(ROUTE_ID, &stream_backend().address),
            lorica_command::BreakerDecision::Deny
        );
        let route_key = w.region.breaker_key(ROUTE_ID, &stream_backend().address);
        assert_eq!(
            w.region.stream_breakers.lookup(route_key),
            Some(lorica_shmem::BreakerState::Closed)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_circuit_one_worker_opens_is_refused_by_the_other_at_its_next_admission() {
        use lorica_stream::Admission;
        let w = PublishedWorkers::new(1, Duration::from_secs(10));
        assert_eq!(w.admit(1).await, Admission::Allow);
        // The failure report is awaited, and the supervisor publishes
        // before it answers: no window is left for the other worker.
        w.record(0, false, false).await;
        assert_eq!(w.admit(1).await, Admission::Deny);
        assert_eq!(w.queries(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_half_open_probe_stays_single_across_two_workers_and_its_success_closes_for_both() {
        use lorica_stream::Admission;
        let cooldown = Duration::from_millis(50);
        let w = PublishedWorkers::new(1, cooldown);
        w.record(0, false, false).await;
        assert_eq!(w.admit(1).await, Admission::Deny);
        assert_eq!(w.queries(), 0);

        // Past the cooldown both workers ask, and the supervisor grants
        // one probe.
        tokio::time::sleep(cooldown + Duration::from_millis(20)).await;
        let (first, second) = tokio::join!(w.admit(0), w.admit(1));
        let mut answers = [first, second];
        answers.sort_by_key(|a| *a == Admission::AllowProbe);
        assert_eq!(answers, [Admission::Deny, Admission::AllowProbe]);
        assert_eq!(w.queries(), 2, "past the cooldown the supervisor decides");
        let prober = if first == Admission::AllowProbe { 0 } else { 1 };
        // While the probe is out the circuit is half-open: still asked,
        // still refused.
        assert_eq!(w.admit(1 - prober).await, Admission::Deny);
        assert_eq!(w.queries(), 3);

        // The probe's success report is not awaited (C9); once it lands,
        // both workers admit locally again.
        w.record(prober, true, true).await;
        for worker in 0..2 {
            assert!(
                w.admits_within(worker, Admission::Allow, Duration::from_secs(2))
                    .await,
                "worker {worker} never saw the circuit close"
            );
        }
        let settled = w.queries();
        for worker in 0..2 {
            assert_eq!(w.admit(worker).await, Admission::Allow);
        }
        assert_eq!(w.queries(), settled, "closed again, admitted locally");
    }

    const SUCCESS: (bool, bool) = (true, false);
    const FAILURE: (bool, bool) = (false, false);
    const PROBE_SUCCESS: (bool, bool) = (true, true);
    /// Far longer than a report's round trip on a socketpair.
    const DELIVERY: Duration = Duration::from_secs(2);

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_burst_of_stream_successes_is_one_report_then_one_at_the_end_of_its_window() {
        use lorica::stream_engine::STREAM_SUCCESS_REPORT_WINDOW;
        let w = PublishedWorkers::new(5, Duration::from_secs(10));
        w.record(0, true, false).await;
        assert_eq!(
            w.reports_within(0, 1, DELIVERY).await,
            [SUCCESS],
            "the first success of a circuit is sent at once"
        );

        for _ in 0..200 {
            w.record(0, true, false).await;
        }
        assert_eq!(w.reports(0), [SUCCESS], "held back inside the window");
        tokio::time::sleep(STREAM_SUCCESS_REPORT_WINDOW * 4).await;
        assert_eq!(
            w.reports(0),
            [SUCCESS, SUCCESS],
            "one trailing report for the whole burst, then nothing"
        );
        assert!(w.reports(1).is_empty(), "the other worker reported nothing");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_last_held_back_stream_success_reaches_the_supervisor_when_its_window_ends() {
        use lorica_stream::Admission;
        let w = PublishedWorkers::new(3, Duration::from_secs(10));
        w.record(0, true, false).await;
        assert_eq!(w.reports_within(0, 1, DELIVERY).await, [SUCCESS]);
        w.record(0, false, false).await;
        w.record(0, false, false).await;
        // Inside the window the first success opened: held back.
        w.record(0, true, false).await;
        assert_eq!(w.reports(0), [SUCCESS, FAILURE, FAILURE]);

        assert_eq!(
            w.reports_within(0, 4, DELIVERY).await,
            [SUCCESS, FAILURE, FAILURE, SUCCESS],
            "the trailing success is sent when the window ends"
        );
        // It reset the consecutive failures: one more does not open.
        w.record(1, false, false).await;
        assert_eq!(w.admit(1).await, Admission::Allow);
        assert_eq!(
            w.registry.query(
                &lorica::stream_engine::stream_breaker_key(PUBLISHED_STREAM_ID),
                &stream_backend().address
            ),
            lorica_command::BreakerDecision::Allow
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_back_stream_success_reaches_the_supervisor_before_the_failure_after_it() {
        use lorica::stream_engine::STREAM_SUCCESS_REPORT_WINDOW;
        use lorica_stream::Admission;
        let w = PublishedWorkers::new(2, Duration::from_secs(10));
        w.record(0, true, false).await;
        assert_eq!(w.reports_within(0, 1, DELIVERY).await, [SUCCESS]);
        w.record(0, false, false).await;
        for _ in 0..10 {
            w.record(0, true, false).await;
        }
        // The failure report is awaited, and the success held back
        // before it is sent first: no waiting for the window here.
        w.record(0, false, false).await;
        assert_eq!(w.reports(0), [SUCCESS, FAILURE, SUCCESS, FAILURE]);
        assert_eq!(
            w.admit(1).await,
            Admission::Allow,
            "failure, success, failure: one consecutive failure, below the threshold"
        );

        // The other worker's failure is the second consecutive one.
        w.record(1, false, false).await;
        for worker in 0..2 {
            assert_eq!(w.admit(worker).await, Admission::Deny);
        }
        tokio::time::sleep(STREAM_SUCCESS_REPORT_WINDOW * 3).await;
        assert_eq!(
            w.reports(0),
            [SUCCESS, FAILURE, SUCCESS, FAILURE],
            "the success sent before the failure is not sent again"
        );
        assert_eq!(w.admit(0).await, Admission::Deny);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stream_probe_success_is_reported_at_once_inside_a_window() {
        let w = PublishedWorkers::new(5, Duration::from_secs(10));
        w.record(0, true, false).await;
        assert_eq!(w.reports_within(0, 1, DELIVERY).await, [SUCCESS]);
        for _ in 0..5 {
            w.record(0, true, false).await;
        }
        w.record(0, true, true).await;
        // The probe lands while the successes before it are still held.
        assert_eq!(
            w.reports_within(0, 2, DELIVERY).await,
            [SUCCESS, PROBE_SUCCESS]
        );
        assert_eq!(
            w.reports_within(0, 3, DELIVERY).await,
            [SUCCESS, PROBE_SUCCESS, SUCCESS]
        );
    }

    /// The registry's answer for the circuit of [`PublishedWorkers`].
    fn published_circuit_decision(w: &PublishedWorkers) -> lorica_command::BreakerDecision {
        w.registry.query(
            &lorica::stream_engine::stream_breaker_key(PUBLISHED_STREAM_ID),
            &stream_backend().address,
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_stream_success_is_dropped_once_another_worker_opens_its_circuit() {
        use lorica::stream_engine::STREAM_SUCCESS_REPORT_WINDOW;
        use lorica_stream::Admission;
        let w = PublishedWorkers::new(2, Duration::from_secs(10));
        w.record(0, true, false).await;
        assert_eq!(w.reports_within(0, 1, DELIVERY).await, [SUCCESS]);
        // Held: its attempt was admitted while the circuit was closed.
        w.record(0, true, false).await;
        // The backend dies; the other worker's failures open the circuit.
        w.record(1, false, false).await;
        w.record(1, false, false).await;
        assert_eq!(w.admit(0).await, Admission::Deny);

        tokio::time::sleep(STREAM_SUCCESS_REPORT_WINDOW * 3).await;
        assert_eq!(
            w.reports(0),
            [SUCCESS],
            "a stale success would close the circuit the failures opened"
        );
        assert_eq!(
            published_circuit_decision(&w),
            lorica_command::BreakerDecision::Deny,
            "still open, inside its cooldown"
        );
        for worker in 0..2 {
            assert_eq!(w.admit(worker).await, Admission::Deny);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_stream_success_is_dropped_before_a_failure_of_its_open_circuit() {
        use lorica::stream_engine::STREAM_SUCCESS_REPORT_WINDOW;
        let w = PublishedWorkers::new(2, Duration::from_secs(10));
        w.record(0, true, false).await;
        assert_eq!(w.reports_within(0, 1, DELIVERY).await, [SUCCESS]);
        w.record(0, true, false).await;
        w.record(1, false, false).await;
        w.record(1, false, false).await;

        // The worker's own failure, with the circuit open: the held
        // success is not sent ahead of it.
        w.record(0, false, false).await;
        assert_eq!(w.reports(0), [SUCCESS, FAILURE]);
        tokio::time::sleep(STREAM_SUCCESS_REPORT_WINDOW * 3).await;
        assert_eq!(w.reports(0), [SUCCESS, FAILURE]);
        assert_eq!(
            published_circuit_decision(&w),
            lorica_command::BreakerDecision::Deny
        );
    }

    const HTTP_ROUTE_ID: &str = "7c2e9a41-3f5b-4d6e-8a7c-9b0d1e2f3a4b";
    const HTTP_BACKEND: &str = "192.0.2.20:8080";

    /// Two workers' HTTP breaker engines over one registry, each over an
    /// RPC endpoint of its own, as `LoricaProxy` holds them in worker
    /// mode: every admission asks (a route's circuit is never published),
    /// and every outcome is reported with
    /// [`lorica::proxy_wiring::BreakerEngine::record_detached`], as
    /// `logging()` does. The breaker traffic of each worker that reaches
    /// the registry is recorded in `traffic`.
    struct HttpWorkers {
        registry: Arc<SupervisorBreakerRegistry>,
        engines: Vec<lorica::proxy_wiring::BreakerEngine>,
        traffic: Vec<Arc<BreakerTraffic>>,
    }

    impl HttpWorkers {
        fn new(threshold: u32, cooldown: Duration) -> Self {
            let registry = Arc::new(SupervisorBreakerRegistry::new(threshold, cooldown));
            let traffic: Vec<Arc<BreakerTraffic>> = (0..2).map(|_| Arc::default()).collect();
            let engines = traffic
                .iter()
                .map(|traffic| {
                    lorica::proxy_wiring::BreakerEngine::rpc(
                        counted_breaker_rpc_worker(Arc::clone(&registry), Arc::clone(traffic)),
                        Duration::from_millis(500),
                    )
                })
                .collect();
            HttpWorkers {
                registry,
                engines,
                traffic,
            }
        }

        /// The reports of `worker` the registry applied, in order.
        fn reports(&self, worker: usize) -> Vec<(bool, bool)> {
            self.traffic[worker].reports.lock().clone()
        }

        /// The reports of `worker` once there are at least `count`, or
        /// as they stand after `within`.
        async fn reports_within(
            &self,
            worker: usize,
            count: usize,
            within: Duration,
        ) -> Vec<(bool, bool)> {
            let deadline = tokio::time::Instant::now() + within;
            loop {
                let reports = self.reports(worker);
                if reports.len() >= count || tokio::time::Instant::now() >= deadline {
                    return reports;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }

        /// The admission of the next request of `worker`. Its channel
        /// serves one command at a time, in order, so the answer follows
        /// every report of `worker` the registry has already received.
        async fn admit(&self, worker: usize) -> lorica::proxy_wiring::BreakerAdmission {
            self.engines[worker]
                .admit(HTTP_ROUTE_ID, HTTP_BACKEND)
                .await
        }

        /// The outcome of a request of `worker`, reported as `logging()`
        /// reports it: the call returns before anything is sent.
        fn record(&self, worker: usize, success: bool, was_probe: bool) {
            self.engines[worker].record_detached(HTTP_ROUTE_ID, HTTP_BACKEND, success, was_probe);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_burst_of_http_successes_is_one_report_then_one_at_the_end_of_its_window() {
        use lorica::proxy_wiring::breaker_reports::SUCCESS_REPORT_WINDOW;
        let w = HttpWorkers::new(5, Duration::from_secs(10));
        w.record(0, true, false);
        assert_eq!(
            w.reports_within(0, 1, DELIVERY).await,
            [SUCCESS],
            "the first success of a circuit is sent at once"
        );

        for _ in 0..200 {
            w.record(0, true, false);
        }
        assert_eq!(w.reports(0), [SUCCESS], "held back inside the window");
        tokio::time::sleep(SUCCESS_REPORT_WINDOW * 4).await;
        assert_eq!(
            w.reports(0),
            [SUCCESS, SUCCESS],
            "one trailing report for the whole burst, then nothing"
        );
        assert!(w.reports(1).is_empty(), "the other worker reported nothing");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_back_http_success_reaches_the_supervisor_before_the_failure_after_it() {
        use lorica::proxy_wiring::breaker_reports::SUCCESS_REPORT_WINDOW;
        use lorica::proxy_wiring::BreakerAdmission;
        let w = HttpWorkers::new(2, Duration::from_secs(10));
        w.record(0, true, false);
        assert_eq!(w.reports_within(0, 1, DELIVERY).await, [SUCCESS]);
        w.record(0, false, false);
        for _ in 0..10 {
            w.record(0, true, false);
        }
        // Neither failure is awaited, and the success held back between
        // them still lands between them: no waiting for the window here.
        w.record(0, false, false);
        assert_eq!(
            w.reports_within(0, 4, DELIVERY).await,
            [SUCCESS, FAILURE, SUCCESS, FAILURE]
        );
        assert_eq!(
            w.admit(0).await,
            BreakerAdmission::Allow,
            "failure, success, failure: one consecutive failure, below the threshold"
        );

        // The other worker's failure is the second consecutive one.
        w.record(1, false, false);
        assert_eq!(w.reports_within(1, 1, DELIVERY).await, [FAILURE]);
        assert_eq!(w.admit(1).await, BreakerAdmission::Deny);
        assert_eq!(w.admit(0).await, BreakerAdmission::Deny);
        tokio::time::sleep(SUCCESS_REPORT_WINDOW * 3).await;
        assert_eq!(
            w.reports(0),
            [SUCCESS, FAILURE, SUCCESS, FAILURE],
            "the success sent before the failure is not sent again"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_http_probe_success_is_reported_at_once_inside_a_window() {
        let w = HttpWorkers::new(5, Duration::from_secs(10));
        w.record(0, true, false);
        assert_eq!(w.reports_within(0, 1, DELIVERY).await, [SUCCESS]);
        for _ in 0..5 {
            w.record(0, true, false);
        }
        w.record(0, true, true);
        // The probe lands while the successes before it are still held.
        assert_eq!(
            w.reports_within(0, 2, DELIVERY).await,
            [SUCCESS, PROBE_SUCCESS]
        );
        assert_eq!(
            w.reports_within(0, 3, DELIVERY).await,
            [SUCCESS, PROBE_SUCCESS, SUCCESS]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_http_probe_a_worker_is_granted_closes_the_circuit_for_both_workers() {
        use lorica::proxy_wiring::BreakerAdmission;
        let cooldown = Duration::from_millis(50);
        let w = HttpWorkers::new(1, cooldown);
        w.record(0, false, false);
        assert_eq!(w.reports_within(0, 1, DELIVERY).await, [FAILURE]);
        assert_eq!(w.admit(0).await, BreakerAdmission::Deny);

        // Past the cooldown the supervisor grants one probe: the request
        // it admits is the one `logging()` reports with `was_probe`.
        tokio::time::sleep(cooldown + Duration::from_millis(20)).await;
        assert_eq!(w.admit(0).await, BreakerAdmission::Probe);
        assert_eq!(w.admit(1).await, BreakerAdmission::Deny);
        w.record(0, true, true);
        assert_eq!(
            w.reports_within(0, 2, DELIVERY).await,
            [FAILURE, PROBE_SUCCESS]
        );
        for worker in 0..2 {
            assert_eq!(w.admit(worker).await, BreakerAdmission::Allow);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_http_success_is_dropped_once_another_worker_opens_its_circuit() {
        use lorica::proxy_wiring::breaker_reports::SUCCESS_REPORT_WINDOW;
        use lorica::proxy_wiring::BreakerAdmission;
        let w = HttpWorkers::new(2, Duration::from_secs(10));
        w.record(0, true, false);
        assert_eq!(w.reports_within(0, 1, DELIVERY).await, [SUCCESS]);
        // Held: its request was admitted while the circuit was closed.
        w.record(0, true, false);
        // The backend dies; the other worker's failures open the circuit.
        w.record(1, false, false);
        w.record(1, false, false);
        assert_eq!(w.reports_within(1, 2, DELIVERY).await, [FAILURE, FAILURE]);
        assert_eq!(w.admit(1).await, BreakerAdmission::Deny);
        // This worker's next request asks, and learns the circuit is open.
        assert_eq!(w.admit(0).await, BreakerAdmission::Deny);

        tokio::time::sleep(SUCCESS_REPORT_WINDOW * 3).await;
        assert_eq!(
            w.reports(0),
            [SUCCESS],
            "a stale success would close the circuit the failures opened"
        );
        assert_eq!(
            w.registry.query(HTTP_ROUTE_ID, HTTP_BACKEND),
            lorica_command::BreakerDecision::Deny,
            "still open, inside its cooldown"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_http_success_is_dropped_before_a_failure_of_its_open_circuit() {
        use lorica::proxy_wiring::breaker_reports::SUCCESS_REPORT_WINDOW;
        use lorica::proxy_wiring::BreakerAdmission;
        let w = HttpWorkers::new(2, Duration::from_secs(10));
        w.record(0, true, false);
        assert_eq!(w.reports_within(0, 1, DELIVERY).await, [SUCCESS]);
        w.record(0, true, false);
        w.record(1, false, false);
        w.record(1, false, false);
        assert_eq!(w.reports_within(1, 2, DELIVERY).await, [FAILURE, FAILURE]);
        assert_eq!(w.admit(0).await, BreakerAdmission::Deny);

        // The failure of a request admitted before the circuit opened: the
        // held success is not sent ahead of it.
        w.record(0, false, false);
        assert_eq!(w.reports_within(0, 2, DELIVERY).await, [SUCCESS, FAILURE]);
        tokio::time::sleep(SUCCESS_REPORT_WINDOW * 3).await;
        assert_eq!(w.reports(0), [SUCCESS, FAILURE]);
        assert_eq!(
            w.registry.query(HTTP_ROUTE_ID, HTTP_BACKEND),
            lorica_command::BreakerDecision::Deny
        );
    }

    /// A worker on the far end of a real RPC socketpair that answers
    /// the two-phase reload, accepting it or refusing the Prepare.
    fn fake_worker(accept_prepare: bool) -> lorica_command::RpcEndpoint {
        let (supervisor_end, worker_end) =
            tokio::net::UnixStream::pair().expect("test setup: UnixStream::pair");
        let (supervisor_ep, _supervisor_incoming) =
            lorica_command::RpcEndpoint::new(supervisor_end);
        let (worker_ep, mut worker_incoming) = lorica_command::RpcEndpoint::new(worker_end);
        tokio::spawn(async move {
            let _keep_open = worker_ep;
            while let Some(inc) = worker_incoming.recv().await {
                let refuse = !accept_prepare
                    && inc.command_type() == lorica_command::CommandType::ConfigReloadPrepare;
                if refuse {
                    let _ = inc.reply_error("injected Prepare failure").await;
                } else {
                    let _ = inc.reply(lorica_command::Response::ok(0)).await;
                }
            }
        });
        supervisor_ep
    }

    /// A worker that records the bot secret the store holds when it
    /// receives the Prepare, the moment a real worker reads it, then
    /// accepts the reload.
    fn secret_reading_worker(
        store: Arc<Mutex<ConfigStore>>,
        read: Arc<parking_lot::Mutex<Vec<String>>>,
    ) -> lorica_command::RpcEndpoint {
        let (supervisor_end, worker_end) =
            tokio::net::UnixStream::pair().expect("test setup: UnixStream::pair");
        let (supervisor_ep, _supervisor_incoming) =
            lorica_command::RpcEndpoint::new(supervisor_end);
        let (worker_ep, mut worker_incoming) = lorica_command::RpcEndpoint::new(worker_end);
        tokio::spawn(async move {
            let _keep_open = worker_ep;
            while let Some(inc) = worker_incoming.recv().await {
                if inc.command_type() == lorica_command::CommandType::ConfigReloadPrepare {
                    let hex = store
                        .lock()
                        .await
                        .get_global_settings()
                        .expect("settings")
                        .bot_hmac_secret_hex;
                    read.lock().push(hex);
                }
                let _ = inc.reply(lorica_command::Response::ok(0)).await;
            }
        });
        supervisor_ep
    }

    struct BridgeFixture {
        bridge: ConfigReloadBridge,
        store: Arc<Mutex<ConfigStore>>,
        dispatcher: Arc<Mutex<lorica_notify::NotifyDispatcher>>,
        legacy_rx: tokio::sync::broadcast::Receiver<u64>,
    }

    fn bridge_fixture(workers: &[bool]) -> BridgeFixture {
        let store = Arc::new(Mutex::new(
            ConfigStore::open_in_memory().expect("test setup: config store"),
        ));
        let dispatcher = Arc::new(Mutex::new(lorica_notify::NotifyDispatcher::new()));
        let endpoints = Arc::new(dashmap::DashMap::new());
        for (id, accept) in workers.iter().enumerate() {
            endpoints.insert(id as u32, fake_worker(*accept));
        }
        let (legacy_tx, legacy_rx) = tokio::sync::broadcast::channel(16);
        let bridge = ConfigReloadBridge::new(
            endpoints,
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            Arc::new(std::sync::atomic::AtomicU64::new(1)),
            Arc::new(lorica::proxy_wiring::SupervisorRateLimits::new()),
            legacy_tx,
            SupervisorReloadTargets {
                store: Arc::clone(&store),
                proxy_config: Arc::new(ArcSwap::from_pointee(ProxyConfig::default())),
                probe_scheduler: Arc::new(lorica_bench::ProbeScheduler::new(
                    Arc::clone(&store),
                    Some(Arc::clone(&dispatcher)),
                )),
                sla_collector: Arc::new(lorica_bench::SlaCollector::new()),
                notify_dispatcher: Arc::clone(&dispatcher),
                breakers: Arc::new(SupervisorBreakerRegistry::new(1, Duration::from_secs(60))),
            },
            None,
        );
        BridgeFixture {
            bridge,
            store,
            dispatcher,
            legacy_rx,
        }
    }

    async fn add_webhook_channel(store: &Mutex<ConfigStore>) {
        store
            .lock()
            .await
            .create_notification_config(&lorica_config::models::NotificationConfig {
                id: "nc-1".to_string(),
                channel: lorica_config::models::NotificationChannel::Webhook,
                enabled: true,
                config: r#"{"url":"https://hooks.example.com/alerts","auth_header":null}"#
                    .to_string(),
                alert_types: vec!["backend_down".to_string()],
            })
            .expect("test setup: notification config");
    }

    /// Long enough for the slowest path to land; a correct bridge has
    /// applied the change before `apply_config_change` returns.
    async fn channel_count_after_settling(
        dispatcher: &Mutex<lorica_notify::NotifyDispatcher>,
    ) -> usize {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let count = dispatcher.lock().await.channel_count();
            if count > 0 || Instant::now() >= deadline {
                return count;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_committed_two_phase_reload_applies_the_new_notification_channels() {
        let mut f = bridge_fixture(&[true, true]);
        add_webhook_channel(&f.store).await;

        f.bridge.apply_config_change().await;

        assert_eq!(
            channel_count_after_settling(&f.dispatcher).await,
            1,
            "the supervisor alerts through the channel the operator just added"
        );
        assert!(
            f.legacy_rx.try_recv().is_err(),
            "a fully committed reload does not also fire the legacy per-worker broadcast"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_two_phase_reload_falls_back_and_still_applies_the_channels() {
        let mut f = bridge_fixture(&[true, false]);
        add_webhook_channel(&f.store).await;

        f.bridge.apply_config_change().await;

        assert_eq!(channel_count_after_settling(&f.dispatcher).await, 1);
        assert!(
            f.legacy_rx.try_recv().is_ok(),
            "a refused Prepare falls back to the legacy per-worker broadcast"
        );
    }

    /// A change that cleared the bot secret (an import tells the operator
    /// to) reaches the workers with a secret already stored, so they all
    /// read the same one instead of each generating its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cleared_bot_secret_is_settled_before_the_workers_reload() {
        let f = bridge_fixture(&[]);
        let read = Arc::new(parking_lot::Mutex::new(Vec::new()));
        for id in 0..2 {
            f.bridge.worker_endpoints.insert(
                id,
                secret_reading_worker(Arc::clone(&f.store), Arc::clone(&read)),
            );
        }
        {
            let store = f.store.lock().await;
            let mut settings = store.get_global_settings().expect("test setup: settings");
            settings.bot_hmac_secret_hex = String::new();
            store
                .update_global_settings(&settings)
                .expect("test setup: clear the secret");
        }

        f.bridge.apply_config_change().await;

        let stored = f
            .store
            .lock()
            .await
            .get_global_settings()
            .expect("settings")
            .bot_hmac_secret_hex;
        assert_eq!(stored.len(), 2 * lorica_challenge::secret::SECRET_LEN);
        assert_eq!(*read.lock(), [stored.clone(), stored]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reload_with_no_registered_worker_applies_the_channels() {
        let mut f = bridge_fixture(&[]);
        add_webhook_channel(&f.store).await;

        f.bridge.apply_config_change().await;

        assert_eq!(channel_count_after_settling(&f.dispatcher).await, 1);
        assert!(f.legacy_rx.try_recv().is_ok());
    }

    /// A latency a worker times crosses the wire in its metrics report
    /// and lands in the aggregate the supervisor's `/metrics` renders
    /// (`lorica_api::tests` covers the rendering). The worker side is
    /// the real report builder answering over a real RPC socketpair;
    /// the supervisor side reads the answer as both ingestion sites do.
    /// Not the whole pull: it also applies every generic counter of the
    /// report to this process's registry, which other tests read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_latency_a_worker_records_reaches_the_supervisor_aggregate() {
        use lorica::proxy_wiring::worker_rpc::WorkerMetricsCtx;
        use lorica::proxy_wiring::BackendConnections;
        use lorica_command::{response, CommandType, Response, RpcEndpoint};

        let route = "worker-reported-latency";
        lorica_api::metrics::record_request(route, 200, 0.02);
        lorica_api::metrics::record_request(route, 502, 2.0);

        let (supervisor_side, worker_side) = tokio::net::UnixStream::pair().expect("socketpair");
        let (supervisor_endpoint, _supervisor_incoming) = RpcEndpoint::new(supervisor_side);
        let (worker_endpoint, mut worker_incoming) = RpcEndpoint::new(worker_side);
        let ctx = WorkerMetricsCtx::new(
            Arc::new(lorica_api::ban::BanMap::new()),
            Arc::new(dashmap::DashMap::new()),
            Arc::new(BackendConnections::new()),
            Arc::new(dashmap::DashMap::new()),
            Arc::new(dashmap::DashMap::new()),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        );
        let _worker = tokio::spawn(async move {
            let _endpoint = worker_endpoint;
            while let Some(request) = worker_incoming.recv().await {
                assert_eq!(request.command_type(), CommandType::MetricsRequest);
                let report = ctx.build_report(1);
                let _ = request
                    .reply(Response::ok_with(
                        0,
                        response::Payload::MetricsReport(report),
                    ))
                    .await;
            }
        });

        let answer = supervisor_endpoint
            .request(
                lorica_command::Command::new(CommandType::MetricsRequest, 0),
                Duration::from_millis(1_000),
            )
            .await
            .expect("the worker answers");
        let Some(response::Payload::MetricsReport(report)) = answer.payload else {
            panic!("not a metrics report: {answer:?}");
        };
        let aggregated = lorica_api::workers::AggregatedMetrics::new();
        aggregated
            .update_worker(
                1,
                report.cache_hits,
                report.cache_misses,
                report.active_connections,
                Vec::new(),
                std::collections::HashMap::new(),
                std::collections::HashMap::new(),
                Vec::new(),
                Vec::new(),
                request_latency_from(&report),
                capture_gauges_from(&report),
                report.waf_body_scan_inflight_bytes,
            )
            .await;

        let observed = lorica_api::metrics::snapshot_request_latency()
            .into_iter()
            .find(|latency| latency.route_id == route)
            .expect("the worker observed the route");
        let merged = aggregated.merged_request_latency().await;
        assert_eq!(
            merged.get(route),
            Some(&observed),
            "the supervisor holds what the worker timed: {merged:?}"
        );
        assert_eq!(observed.count, 2, "{observed:?}");
    }
}
