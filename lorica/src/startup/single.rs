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
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use lorica_api::logs::LogBuffer;
use lorica_api::server::AppState;
use lorica_api::system::SystemCache;
use lorica_api::traffic_history::TrafficHistory;
use lorica_config::ConfigStore;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use lorica::proxy_wiring::{LoricaProxy, ProxyConfig};
use lorica::reload::reload_proxy_config;

use crate::cli::Cli;
use crate::startup;
use crate::startup::log_store_health::LogStoreRole;
use crate::startup::stream_plane::{
    InProcessLink, PlaneRole, PlaneWatch, StoreStreamTable, StreamPlane, StreamPlaneHandle,
    STREAM_CTL_ACK_TIMEOUT,
};

/// Messages the in-process stream control channel holds each way. The
/// driver is stop-and-wait, so one is ever in flight; the rest is slack.
const STREAM_CHANNEL_CAPACITY: usize = 4;
use crate::startup::{
    persist_initial_password, restrict_key_permissions, shutdown_signal,
    try_init_otel_from_settings,
};

// ---------------------------------------------------------------------------
// Single-process mode (original behavior, no workers)
// ---------------------------------------------------------------------------

/// The GitLab ID-token verifier the automation listener shares with
/// the management API's `AppState` (Story 10.5). Built once per
/// process, outside the API task, so a broken TLS backend is a
/// startup failure with a message and not a panic inside a spawned
/// task.
pub(crate) fn build_oidc_verifier() -> Arc<lorica_api::automation::OidcVerifier> {
    match lorica_api::automation::OidcVerifier::with_http_fetcher() {
        Ok(verifier) => Arc::new(verifier),
        Err(e) => {
            tracing::error!(error = %e, "OIDC JWKS client could not be built");
            std::process::exit(1);
        }
    }
}

pub(crate) fn run_single_process(cli: Cli) {
    let rt = tokio::runtime::Runtime::new().expect("failed to create tokio runtime");
    rt.block_on(async move {
        // Ensure data directory exists
        let data_dir = PathBuf::from(&cli.data_dir);
        if let Err(e) = std::fs::create_dir_all(&data_dir) {
            error!(error = %e, path = %data_dir.display(), "failed to create data directory");
            std::process::exit(1);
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

        // Open the configuration database
        let db_path = data_dir.join("lorica.db");
        let store = match ConfigStore::open(&db_path, Some(encryption_key.clone())) {
            Ok(s) => s,
            Err(e) => {
                error!(error = %e, "failed to open configuration database");
                std::process::exit(1);
            }
        };
        restrict_key_permissions(&db_path);

        // Ensure an admin user exists (first-run password generation)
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
        // `startup::log_store_health`.
        let log_store =
            startup::log_store_health::open_log_store(&data_dir, LogStoreRole::Single);
        let traffic_history = TrafficHistory::start(data_dir.clone(), true);

        let store = Arc::new(Mutex::new(store));
        let log_buffer = Arc::new(LogBuffer::new(10_000));
        let active_connections = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let proxy_config = Arc::new(ArcSwap::from_pointee(ProxyConfig::default()));
        let connection_filter =
            Arc::new(lorica::connection_filter::GlobalConnectionFilter::empty());

        if let Err(e) = reload_proxy_config(&store, &proxy_config, Some(&connection_filter)).await {
            error!(error = %e, "failed to load initial proxy configuration");
            std::process::exit(1);
        }

        try_init_otel_from_settings(&store, "single-process").await;

        // Story 9.8: install the log-export sinks (syslog / OTLP
        // logs) from persisted settings. Reloads go through
        // apply_per_process_reload_state; this is the boot-time
        // equivalent, mirroring the OTel init above.
        lorica::reload::apply_log_sinks_from_store(&store).await;

        // Build the CertResolver for SNI-based certificate selection
        let cert_resolver = Arc::new(lorica_tls::cert_resolver::CertResolver::new());
        load_certs_into_resolver(&store, &cert_resolver).await;

        // Create shared WAF engine
        let waf_engine = Arc::new(lorica_waf::WafEngine::new());
        let waf_event_buffer = waf_engine.event_buffer();
        let waf_rule_count = waf_engine.rule_count();

        // Restore WAF state (IP blocklist, disabled + custom rules) from settings
        restore_waf_state(&store, &waf_engine).await;
        // The list this node last installed, until the first fetch
        // lands, and every list fetched from here on saved for the next
        // start.
        lorica::blocklist_share::keep_across_restarts(
            waf_engine.ip_blocklist(),
            &lorica_api::waf::BlocklistSource::stored(&*store.lock().await),
            &data_dir,
        );

        // Tracker shared by every background task that must drain on
        // shutdown. The shutdown path below calls `close(); wait().
        // await` on its clone, giving in-flight work a bounded time
        // to complete.
        let single_task_tracker = tokio_util::task::TaskTracker::new();

        // IP blocklist: the first fetch at once, then the refresh, from
        // the stored source at the stored interval, both followed across
        // reloads. Spawned, so an unreachable source delays nothing else
        // of the start.
        let _blocklist_refresh = lorica_api::waf::spawn_blocklist_refresh(
            Arc::clone(&waf_engine),
            lorica::reload::follow_blocklist_source(&store).await,
            &single_task_tracker,
        );

        // Create non-blocking alert sender, then the notification
        // dispatcher + alert bridge + probe scheduler + SLA collector
        // cluster shared with supervisor mode (audit H-9, see
        // `startup::start_alerting_stack`). The dispatcher handle is
        // kept: the config-reload listener below reapplies its channels
        // when notification settings change (Story 8.1 asymmetry, fixed
        // in v1.5.11).
        let alert_sender = lorica_notify::AlertSender::new(256);
        let startup::AlertingStack {
            notify_dispatcher,
            notification_history,
            probe_scheduler,
            sla_collector,
            stream_sla_collector,
        } = startup::start_alerting_stack(
            &store,
            &alert_sender,
            log_store.clone(),
            &single_task_tracker,
        )
        .await;
        let _log_store_retry = startup::log_store_health::spawn_log_store_retry(
            log_store.clone(),
            data_dir.clone(),
            LogStoreRole::Single,
            startup::log_store_health::LOG_STORE_RETRY_INTERVAL,
        );
        let _log_store_watch = startup::log_store_health::spawn_log_store_watch(
            alert_sender.clone(),
            startup::log_store_health::LOG_STORE_WATCH_INTERVAL,
        );

        // Load-test engine + cron scheduler (shared helper, see
        // `startup::start_load_test_engine`)
        let load_test_engine = startup::start_load_test_engine(&store);

        // Create shared ACME challenge store backed by SQLite for cross-process access
        let acme_challenge_store =
            lorica_api::acme::AcmeChallengeStore::with_db_path(db_path.clone());

        // Start the HTTP proxy service
        let mut lorica_proxy = LoricaProxy::new(
            Arc::clone(&proxy_config),
            Arc::clone(&log_buffer),
            Arc::clone(&active_connections),
            Arc::clone(&sla_collector),
        );
        lorica_proxy.waf_engine = Arc::clone(&waf_engine);
        lorica_proxy.acme_challenge_store = Some(acme_challenge_store.clone());
        lorica_proxy.alert_sender = Some(alert_sender.clone());
        // Hand the proxy the slot whose background log writer takes
        // the access logs and WAF events (batched persistence, backlog
        // #24) instead of a direct LogStore reference. The writer also
        // goes into AppState so the clear endpoints can flush in-flight
        // writes before wiping.
        lorica_proxy.log_store = log_store.clone();
        let api_log_writer = log_store.writer().cloned();

        // GeoIP: load the DB from `GlobalSettings.geoip_db_path` so
        // the request_filter can resolve client IPs. If auto-update is
        // enabled, also spawn the periodic refresh task inside the
        // current tokio runtime. Silent no-op when the path is unset
        // (installations without GeoIP pay nothing). The resolver
        // handle is also stashed in the process-wide `lorica::geoip`
        // static so `reload::apply_geoip_settings_from_store` can
        // hot-swap the DB when the dashboard changes the path,
        // without forcing a restart.
        // Handle registration + rDNS init for bot-protection's rdns
        // bypass (v1.4.0 follow-up) are shared across all three modes
        // (audit H-9, see `startup::init_geo_resolver_handles`). A
        // missing / broken resolv.conf is not fatal, it just disables
        // the rDNS bypass category for this process (other
        // bot-protection categories keep working).
        startup::init_geo_resolver_handles(
            &lorica_proxy.geoip_resolver,
            &lorica_proxy.asn_resolver,
            Some(""),
        );
        let flood_rate = Arc::clone(&lorica_proxy.global_rate);
        lorica_api::security_summary::register_flood_probe(Box::new(move || {
            lorica::proxy_wiring::filters::local_proxy_rps(&flood_rate)
        }));
        // Load + auto-update spawn are handled by
        // `apply_supervisor_settings_from_store` further down, after
        // `register_supervisor_reload_trigger`. That call does the
        // initial load via the same hot-reload path that fires on
        // every dashboard save, so boot and runtime behave identically.

        // Periodic prune of expired basic-auth cache entries so a
        // password-spray with no successful logins cannot grow the
        // cache unboundedly until next restart (PERF-8).
        let _basic_auth_prune = lorica_proxy
            .spawn_basic_auth_cache_prune(&single_task_tracker, Duration::from_secs(30));
        // Same lazy-prune for per-IP rate-limit buckets; see worker
        // path comment for rationale.
        let _rate_limit_prune = lorica_proxy.spawn_rate_limit_prune(
            &single_task_tracker,
            lorica::proxy_wiring::rate_limit::BUCKET_PRUNE_INTERVAL,
            lorica::proxy_wiring::rate_limit::BUCKET_IDLE_TTL,
        );
        let _bot_stash_prune = lorica_proxy.spawn_bot_stash_prune(&single_task_tracker);
        // A capture rule that spends its total stops recording under
        // the budget lock, but the stored `enabled` flag and the audit
        // row are written here: the request path must never wait on a
        // SQLite UPDATE. Without this task an operator sees a rule that
        // still claims to be armed and no line saying why it stopped.
        let _capture_disable = lorica::capture::spawn_capture_disable_task(
            Arc::clone(lorica::capture::node_budgets()),
            Arc::clone(&store),
            log_store.clone(),
            &single_task_tracker,
            lorica::capture::CAPTURE_DISABLE_INTERVAL,
        );
        // The stream engine's breaker is HTTP's local one, keyed
        // `stream:<id>` (Story 12.3 D-g).
        let stream_breaker_engine = lorica_proxy.circuit_breaker_engine.clone();
        // The stream engines judge sources against the very instances
        // the proxy reads: this resolver is the one the settings reload
        // hot-swaps (Story 12.6 D-d).
        let stream_geoip_resolver = Arc::clone(&lorica_proxy.geoip_resolver);
        let backend_conns = Arc::clone(&lorica_proxy.backend_connections);
        let health_backend_conns = Arc::clone(&backend_conns);
        let proxy_cache_hits = Arc::clone(&lorica_proxy.cache_hits);
        let proxy_cache_misses = Arc::clone(&lorica_proxy.cache_misses);
        let proxy_ban_list = Arc::clone(&lorica_proxy.ban_list);
        let proxy_ewma_scores = lorica_proxy.ewma_tracker.scores_ref();
        let pool_size = {
            let s = store.lock().await;
            let backend_count = s.list_backends().map(|b| b.len()).unwrap_or(0);
            lorica::proxy_wiring::compute_pool_size(backend_count)
        };
        info!(pool_size, "upstream keepalive pool size");
        // One configuration for the proxy service and the `Server` that
        // runs it, so Pingora's shutdown waits are Lorica's (Story 12.2
        // D-f).
        let lorica_server_conf = || {
            startup::drain::pingora_server_conf(lorica_core::server::configuration::ServerConf {
                upstream_crl_file: cli.upstream_crl_file.clone(),
                upstream_keepalive_pool_size: pool_size,
                ..lorica_core::server::configuration::ServerConf::new()
            })
        };
        let server_conf = Arc::new(lorica_server_conf());
        let pingora_conf = lorica_server_conf();
        let requests_in_flight = Arc::clone(&lorica_proxy.requests_in_flight);
        let mut proxy_service = lorica_proxy::http_proxy_service(&server_conf, lorica_proxy);
        proxy_service.set_connection_filter(
            connection_filter.clone() as Arc<dyn lorica_core::listeners::ConnectionFilter>
        );
        // Both listeners carry their PROXY protocol policy (Story 12.8)
        // whatever the stored mode: the mode is read on every accept, and
        // with it off the endpoint behaves as one without a policy.
        let proxy_protocol = Arc::clone(connection_filter.proxy_protocol());
        let mut tcp_opts = lorica_core::listeners::TcpSocketOptions::default();
        tcp_opts.so_reuseport = Some(true);
        proxy_service.endpoints().add_endpoint_with_proxy_protocol(
            lorica_core::listeners::ServerAddress::Tcp(
                format!("0.0.0.0:{}", cli.http_port),
                Some(tcp_opts),
            ),
            None,
            proxy_protocol.policy(lorica::connection_filter::HttpListener::Http),
        );

        info!(port = cli.http_port, "HTTP proxy listener configured");

        // Add TLS listener with SNI-based cert resolver (always, even with no certs yet).
        // Connections to unknown domains fail TLS handshake; when the first cert is uploaded
        // and the resolver is reloaded, TLS starts working without restart.
        let https_port = cli.https_port;
        // Snapshot the CA fingerprint once at startup and pass the slot
        // to the reload loop further down so it can warn the operator
        // if an `mtls.ca_cert_pem` edit happens at runtime (rustls
        // ServerConfig is immutable: the listener union only changes on
        // restart, the per-route check on reload).
        let mtls_installed_fingerprint: Arc<parking_lot::Mutex<Option<String>>> =
            Arc::new(parking_lot::Mutex::new(None));
        {
            // Build the optional mTLS verifier from the union of per-route
            // CA bundles. `store` is a `tokio::sync::Mutex`, and we are
            // inside the `rt.block_on(async move { ... })` runtime
            // context - so we must `await` the lock instead of using
            // the blocking_lock which panics from within a runtime.
            let (mtls_verifier, startup_fp) = {
                let routes = store.lock().await.list_routes().unwrap_or_default();
                (
                    lorica::mtls::build_from_routes(&routes),
                    lorica::mtls::compute_ca_fingerprint(&routes),
                )
            };
            *mtls_installed_fingerprint.lock() = startup_fp.clone();
            if let Some(ref fp) = startup_fp {
                info!(fingerprint = %fp, "mTLS enabled at listener: per-route enforcement applies");
            }
            let mut tls_settings =
                lorica_core::listeners::tls::TlsSettings::with_resolver(cert_resolver.clone());
            tls_settings.enable_h2();
            if let Some(ref v) = mtls_verifier {
                tls_settings.set_client_cert_verifier(v.clone());
            }
            let mut tls_tcp_opts = lorica_core::listeners::TcpSocketOptions::default();
            tls_tcp_opts.so_reuseport = Some(true);
            proxy_service.endpoints().add_endpoint_with_proxy_protocol(
                lorica_core::listeners::ServerAddress::Tcp(
                    format!("0.0.0.0:{https_port}"),
                    Some(tls_tcp_opts),
                ),
                Some(tls_settings),
                proxy_protocol.policy(lorica::connection_filter::HttpListener::Https),
            );
            info!(
                port = https_port,
                domains = cert_resolver.domain_count(),
                "HTTPS proxy listener configured with SNI resolver"
            );
        }

        // Create config reload channel so API mutations can trigger proxy reload
        let (config_reload_tx, mut config_reload_rx) = tokio::sync::watch::channel(0u64);

        // Register with the reload module so the GeoIP / ASN auto-
        // update task can bump the watch after every successful
        // download. Same rationale as the supervisor path: the
        // updater must be spawned in THIS process (we own the
        // resolver that serves requests), and the flag doubles as
        // a "this process owns the updater" marker for
        // `apply_auto_update_flip`.
        lorica::reload::register_supervisor_reload_trigger(config_reload_tx.clone());

        // Fire the hot-reload path once at boot so the resolvers
        // load from disk AND the updater tasks spawn if
        // `*_auto_update_enabled` is persisted true. Must run AFTER
        // `register_supervisor_reload_trigger` above.
        lorica::reload::apply_supervisor_settings_from_store(&store).await;

        // Clone sla_collector before the async move closure captures it
        let reload_sla_collector = Arc::clone(&sla_collector);

        // Clone alert_sender before it's moved into the API spawn block
        let health_alert_sender2 = alert_sender.clone();

        // Start API server
        let api_store = Arc::clone(&store);
        let api_log_buffer = Arc::clone(&log_buffer);
        let api_active_connections = Arc::clone(&active_connections);
        let api_log_store = log_store.store();
        let management_port = cli.management_port;
        let cluster_listen = cli.cluster_listen.clone();
        let cluster_enrollment_listen = cli.cluster_enrollment_listen.clone();
        let cluster_advertise = cli.cluster_advertise.clone();
        let cluster_listen_any = cli.cluster_listen_any;
        let cluster_auto_activate = cli.cluster_auto_activate;
        let http_port = cli.http_port;
        let https_port = cli.https_port;
        // `single_task_tracker` is already defined above (before the
        // WAF blocklist refresh spawn). Clone it for AppState and the
        // shutdown drain path.
        let api_task_tracker = single_task_tracker.clone();
        let shutdown_task_tracker = single_task_tracker.clone();
        // The ports this process's listeners hold outside the cluster
        // plane, described once: a follower reports them, and the
        // cluster plane's own ports are added below for the API.
        let listener_ports = crate::cli::ReservedPorts {
            management: management_port,
            http: http_port,
            https: https_port,
            cluster: None,
            enrollment: None,
            automation: cli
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
                // A zero budget refuses every stream with `fd_budget` and
                // the reason, rather than guessing a limit.
                error!(error = %e, "process fd limit unreadable; no stream can bind");
                0
            }
        };
        let api_stream_plane =
            lorica_api::stream_budget::StreamPlaneState::new(stream_states.clone(), fd_limit, 1);
        // The fleet role (control plane, follower or standalone), shared
        // by both startup modes: see `startup::spawn_cluster_runtime`.
        // Spawned BEFORE the API so AppState carries it.
        let startup::ClusterStartup {
            plane: mut cluster_plane,
            follower: mut follower_plane,
            runtime: cluster_runtime,
        } = startup::spawn_cluster_runtime(
            startup::cluster_plane::ClusterPlaneOptions {
                cluster_listen,
                enrollment_listen: cluster_enrollment_listen,
                advertise: cluster_advertise,
                listen_any: cluster_listen_any,
                reserved: crate::cli::ReservedPorts {
                    // The cluster binds are the plane's own, and the
                    // automation API is not started yet: the automation
                    // validator refuses that pair once the plane's
                    // ports are known.
                    automation: None,
                    ..listener_ports
                },
                // Single-process mode never hot-upgrades (it binds the
                // management port fresh), so there is nothing to adopt.
                inherited_operational: None,
                auto_activate: cluster_auto_activate,
                log_store: log_store.clone(),
                traffic_history: traffic_history.clone(),
                alert_sender: alert_sender.clone(),
                config_reload: config_reload_tx.clone(),
                data_dir: data_dir.clone(),
            },
            listener_ports,
            api_stream_plane.clone(),
            &store,
            // Single-process: a fleet-wide ban writes the shared
            // data-plane map the request path already reads.
            startup::cluster_follower::BanApplier::Direct(Arc::clone(&proxy_ban_list)),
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
            &single_task_tracker,
            startup::environment_reaper::ENVIRONMENT_REAPER_INTERVAL,
        );

        let automation_listen = cli.automation_listen.clone();
        let automation_listen_any = cli.automation_listen_any;
        let automation_store = Arc::clone(&store);
        // Read before the plane moves out of scope: the automation bind
        // must not land on a port the cluster plane just took, and the
        // API checks streams against every port of this process.
        let process_reserved_ports = crate::cli::ReservedPorts {
            cluster: cluster_plane.as_ref().map(|plane| plane.operational_port()),
            enrollment: cluster_plane.as_ref().map(|plane| plane.enrollment_port()),
            ..listener_ports
        };
        let oidc_verifier = build_oidc_verifier();

        // The stream plane, single-process (D-k): the supervisor's
        // reconcile code driving this process's own stream runtime over
        // an in-process channel, one worker slot. The registry and the
        // budget inputs are the ones read above, which the API and the
        // follower's heartbeat read too.
        let stream_source = match StoreStreamTable::open(&db_path, Some(encryption_key)) {
            Ok(source) => Arc::new(source),
            Err(e) => {
                error!(error = %e, "failed to open the stream table");
                std::process::exit(1);
            }
        };
        let (stream_peer, stream_transport) =
            lorica_stream::ControlTransport::in_process_pair(STREAM_CHANNEL_CAPACITY);
        // Stream observability (Story 12.9): this process is the whole
        // node, so it writes the rows, judges the SLA, renders its own
        // counters at scrape and raises the stream alerts itself.
        let stream_role = PlaneRole::of(&cluster_runtime);
        let stream_breaker_threshold = match &stream_breaker_engine {
            lorica::proxy_wiring::BreakerEngine::Local(breaker) => breaker.threshold(),
            // Single-process mode builds only its local breaker.
            lorica::proxy_wiring::BreakerEngine::Rpc { .. } => 0,
        };
        let stream_alerts = Arc::new(lorica::stream_alerts::StreamAlerts::new(
            alert_sender.clone(),
            stream_role.label(),
            stream_breaker_threshold,
        ));
        let stream_observer = Arc::new(lorica::stream_log::StreamLogObserver::new(
            log_store.clone(),
            Arc::clone(&stream_sla_collector),
        ));
        // The TCP engine (Story 12.3) and the UDP engine (Story 12.5),
        // over one selector and one resolver cache. TLS streams terminate
        // on the resolver the HTTPS listener answers from, which the
        // reload loop below swaps on every certificate change (Story
        // 12.4). Sources are judged by the HTTP listeners' connection
        // filter, IP blocklist, WAF whitelist and GeoIP resolver, every
        // one loaded above and reloaded in place by the same paths
        // (Story 12.6).
        let stream_engines = lorica::stream_engine::stream_engines(
            Arc::new(
                lorica::stream_engine::StreamBreakerGate::with_engine(stream_breaker_engine)
                    .with_alerts(Arc::clone(&stream_alerts)),
            ),
            Arc::new(lorica::stream_engine::HickoryResolve::from_system_conf()),
            Some(process_reserved_ports),
            lorica::stream_engine::stream_tls_parts(Arc::clone(&cert_resolver)),
            Arc::new(lorica::stream_engine::StreamSourceGate::new(
                Arc::clone(&connection_filter),
                Arc::clone(&waf_engine),
                Arc::clone(&proxy_config),
                stream_geoip_resolver,
            )),
            stream_observer,
        );
        let stream_counters = Arc::clone(&stream_engines.counters);
        lorica_api::stream_metrics::stream_metrics()
            .set_local_counters(Arc::clone(&stream_counters));
        lorica_api::stream_metrics::stream_metrics().set_bind_states(stream_states.clone());
        let stream_runtime = match lorica_stream::StreamRuntime::spawn(
            stream_transport,
            stream_engines,
            stream_source as Arc<dyn lorica_stream::StreamTableSource>,
        ) {
            Ok(handle) => handle,
            Err(e) => {
                error!(error = %e, "failed to start the stream runtime");
                std::process::exit(1);
            }
        };
        let stream_plane = StreamPlaneHandle::new(
            StreamPlane::new(
                vec![(0, InProcessLink(stream_peer))],
                1,
                lorica_stream::FdBudget::from_limit(fd_limit),
                process_reserved_ports,
                stream_states.clone(),
                STREAM_CTL_ACK_TIMEOUT,
            ),
            Arc::clone(&store),
            stream_role,
            Some(log_store.clone()),
            alert_sender.clone(),
        )
        .with_fleet_exit(&cluster_runtime)
        // The process's counters are the node's: a stream's ceiling
        // edges are its own.
        .with_watch(PlaneWatch::new(
            stream_alerts,
            lorica_api::stream_metrics::stream_metrics().clone(),
            move |stream_id| {
                stream_counters
                    .snapshot()
                    .streams
                    .get(stream_id)
                    .map_or(0, |s| s.ceiling_reached)
            },
        ));

        // Flushed at exit, after the drain (see the stop path below).
        let exit_sla_collector = Arc::clone(&sla_collector);
        let exit_stream_sla_collector = Arc::clone(&stream_sla_collector);
        // A dead stream loop or thread is fatal to the process (Story
        // 12.2 D-b): systemd restarts it with its streams.
        let died_log_store = log_store.clone();
        let died_sla = (
            Arc::clone(&store),
            Arc::clone(&sla_collector),
            Arc::clone(&stream_sla_collector),
        );
        if let Err(e) = startup::worker::exit_when_stream_runtime_dies(
            stream_runtime.died(),
            move || {
                lorica::stream_log::flush_rows_at_exit_blocking(&died_log_store);
                startup::worker::flush_counts_at_exit(&died_sla.0, &died_sla.1, &died_sla.2);
                lorica::otel::shutdown();
            },
        ) {
            error!(error = %e, "stream runtime watcher not started");
            std::process::exit(1);
        }
        let api_handle = tokio::spawn(async move {
            let state = AppState {
                store: api_store.clone(),
                log_buffer: api_log_buffer,
                system_cache: Arc::new(tokio::sync::Mutex::new(SystemCache::new())),
                active_connections: api_active_connections,
                started_at: Instant::now(),
                data_dir: PathBuf::from(&cli.data_dir),
                http_port: cli.http_port,
                https_port: cli.https_port,
                reserved_ports: process_reserved_ports,
                config_reload_tx: Some(config_reload_tx),
                // Single-process: the API shares the proxy's in-process
                // handles directly. No supervisor, so the hot-upgrade
                // endpoint stages only and there is no aggregated/refresher
                // path.
                mode: lorica_api::server::Mode::SingleProcess {
                    cache_hits: proxy_cache_hits,
                    cache_misses: proxy_cache_misses,
                    ban_list: proxy_ban_list,
                    ewma_scores: proxy_ewma_scores,
                    backend_connections: backend_conns.clone(),
                    cache_backend: &lorica::proxy_wiring::CACHE_BACKEND,
                },
                waf_event_buffer: Some(waf_event_buffer),
                waf_engine: Some(waf_engine),
                waf_rule_count: Some(waf_rule_count),
                acme_challenge_store: Some(acme_challenge_store),
                pending_dns_challenges: std::sync::Arc::new(dashmap::DashMap::new()),
                sla_collector: Some(Arc::clone(&sla_collector)),
                stream_sla_collector: Some(Arc::clone(&stream_sla_collector)),
                load_test_engine: Some(Arc::clone(&load_test_engine)),
                notification_history: Some(notification_history),
                log_store: api_log_store,
                log_writer: api_log_writer,
                task_tracker: api_task_tracker,
                cluster: cluster_runtime,
                oidc: oidc_verifier,
                mcp_invocations: Arc::new(lorica_api::automation::InvocationLimiter::new()),
                renewals: Arc::new(lorica_api::acme::RenewalLedger::new()),
                automation_writes: lorica_api::middleware::rate_limit::RateLimiter::new(),
                alerts: Some(alert_sender.clone()),
                adcs: lorica_api::adcs::AdcsRuntime::new(),
                stream_plane: api_stream_plane,
                traffic_history,
            };

            // The automation API rides the same `AppState` as the
            // management API and starts before it, so a refused
            // listener stops the process instead of leaving the
            // operator with a management API and no automation plane.
            // Single-process mode never hot-upgrades, so it inherits
            // nothing to adopt and nothing reads back the handoff slot
            // it publishes into.
            let automation = startup::automation::prepare_automation_listener(
                startup::automation::AutomationOptions {
                    automation_listen,
                    listen_any: automation_listen_any,
                    reserved: process_reserved_ports,
                    inherited: Vec::new(),
                    handoff: Arc::new(startup::automation::AutomationHandoff::default()),
                },
                &automation_store,
                state.clone(),
            )
            .await;
            if let Err(e) = automation {
                error!(error = %e, "automation listener failed to start");
                std::process::exit(1);
            }

            // Session store + ACME auto-renewal + cert-expiry notifier
            // + server loop, shared with supervisor mode (audit H-9,
            // see `startup::run_api_server`). No inherited listener:
            // single-process binds the management port fresh.
            startup::run_api_server(management_port, state, None).await;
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


        // Background OCSP-staple refresh (Story 8.5). Reload swaps cert
        // bodies with no staple; this loop attaches OCSP responses out
        // of band, nudged immediately after each reload.
        startup::spawn_ocsp_refresh_loop(Arc::clone(&cert_resolver), Arc::clone(&store));

        // Background task: reload proxy config, cert resolver, and probe scheduler when API signals a change
        let reload_store = Arc::clone(&store);
        let reload_config = Arc::clone(&proxy_config);
        let reload_cert_resolver = Arc::clone(&cert_resolver);
        let reload_probe_scheduler = Arc::clone(&probe_scheduler);
        let reload_connection_filter = Arc::clone(&connection_filter);
        let reload_mtls_fp = Arc::clone(&mtls_installed_fingerprint);
        let reload_notify_dispatcher = Arc::clone(&notify_dispatcher);
        let reload_stream_plane = stream_plane.clone();
        let _reload_handle = tokio::spawn(async move {
            while config_reload_rx.changed().await.is_ok() {
                // D-d around this process's commit: stream bindings no
                // longer desired are detached before it, new ones bound
                // after it.
                reload_stream_plane.before_commit().await;
                if let Err(e) = lorica::reload::reload_proxy_config_with_mtls(
                    &reload_store,
                    &reload_config,
                    Some(&reload_connection_filter),
                    Some(&*reload_mtls_fp),
                )
                .await
                {
                    tracing::error!(error = %e, "failed to reload proxy configuration");
                }
                lorica::reload::reload_cert_resolver(&reload_store, &reload_cert_resolver).await;
                reload_probe_scheduler.reload().await;
                reload_sla_collector.load_configs(&*reload_store.lock().await);
                startup::reload_notify_dispatcher(&reload_store, &reload_notify_dispatcher).await;
                reload_stream_plane.after_commit().await;
            }
        });

        // Start health check background task. Spawn shared with
        // supervisor mode (audit H-9, see
        // `startup::spawn_health_check_loop`). Single-process mode
        // passes direct backend-connection handles for drain
        // monitoring and has no workers to notify on a status flip; its
        // own stream table is refreshed on one (Story 12.3 D-i).
        let health_handle = startup::spawn_health_check_loop(
            &store,
            &proxy_config,
            Some(health_backend_conns),
            health_alert_sender2,
            None,
            Some(stream_plane.refresh_hook()),
        )
        .await;

        // Run the proxy engine in a dedicated thread. `run`, not
        // `run_forever`: the latter's `exit(0)` at the end of Pingora's
        // grace would race the stop path below, which owns the exit.
        let _proxy_thread = std::thread::spawn(move || {
            let mut server = lorica_core::server::Server::new_with_opt_and_conf(None, pingora_conf);
            server.bootstrap();
            server.add_service(proxy_service);
            server.run(lorica_core::server::RunArgs::default());
        });

        // The first stream reconcile runs before READY (D-a), so a start
        // returns with the stream ports listening; a bind failure is a
        // state, never a delay.
        stream_plane.after_commit().await;
        let _stream_bind_retry = stream_plane.spawn_retry_loop();
        let _stream_caps_tick = stream_plane.spawn_caps_tick();

        // Tell systemd we are accepting. REQUIRED for `Type=notify` or
        // systemd times the unit out and marks the start failed. No-op
        // when `$NOTIFY_SOCKET` is unset (Docker, manual run). MAINPID is
        // self here (single-process has no handover), a no-op for a cold
        // start. Mirrors the supervisor cold path.
        let self_pid = std::process::id() as i32;
        match crate::startup::hot_upgrade::sd_notify_ready(self_pid) {
            Ok(true) => info!(pid = self_pid, "sent sd_notify READY + MAINPID"),
            Ok(false) => info!("NOTIFY_SOCKET unset, skipping sd_notify"),
            Err(e) => warn!(error = %e, "sd_notify failed"),
        }

        // Wait for shutdown signal
        shutdown_signal().await;

        info!("Lorica shutting down gracefully");
        // First, so systemd's stop timeout never cuts the drain below
        // short (D-f). It renews until the process exits.
        let _stop_keepalive = startup::drain::start_stop_keepalive(
            crate::startup::hot_upgrade::notify_socket(),
        );

        // Stop accepting cluster sessions and tear down the established
        // ones before the rest of the process winds down.
        if let Some(plane) = cluster_plane.take() {
            plane.shutdown();
        }
        if let Some(follower) = follower_plane.take() {
            follower.shutdown();
        }

        // Drain (D-f): Pingora stopped accepting on the same signal and
        // finishes the requests in flight; the stream runtime stops its
        // loops and drains with `node_shutdown`. The stop waits for both
        // to be idle, for the setting as it is now at most.
        let drain = startup::drain::stored_drain_timeout(&*store.lock().await);
        stream_plane.quiesce(drain).await;
        let probe = startup::drain::DrainProbe::new(
            requests_in_flight,
            stream_runtime.tracker().clone(),
            lorica_worker::stream_ctl::QuiesceReason::Shutdown,
        );
        match tokio::task::spawn_blocking(move || {
            startup::drain::wait_for_drain(&probe, drain, startup::drain::DRAIN_POLL_INTERVAL)
        })
        .await
        {
            Ok(end) => info!(?end, "drain finished"),
            Err(e) => warn!(error = %e, "drain watcher failed; stopping without it"),
        }
        // Joins the stream thread: every record of the drain, the
        // `node_shutdown` ones included, has been observed once it returns.
        stream_runtime.stop();
        // Then the rows reach the store, before the sinks drain in
        // `otel::shutdown` below (Story 12.9 D-k).
        lorica::stream_log::flush_rows_at_exit(&log_store).await;
        // The SLA flush loops stopped when the stop began; what the drain
        // recorded since, the open minute included, is merged here.
        {
            let store = store.lock().await;
            let routes = exit_sla_collector.flush_all(&store);
            let streams = exit_stream_sla_collector.flush_all(&store);
            info!(routes, streams, "SLA buckets flushed at exit");
        }

        // Drain tracked background tasks and cluster units in flight
        // before tearing down the API server, each bounded so a hung
        // task does not delay exit.
        startup::drain_for_exit(&shutdown_task_tracker).await;
        api_handle.abort();
        health_handle.abort();

        // Flush the OTel batch exporter before the runtime drops so
        // in-flight spans reach the collector on clean shutdown. No-op
        // when the `otel` feature is off or when the endpoint was
        // never configured, so it's always safe to call.
        lorica::otel::shutdown();
    });
}

/// Load every persisted certificate into the SNI resolver at boot. OCSP
/// staples are attached out of band by the background refresh loop, so
/// each `CertData` starts with `ocsp_response: None`. A parse failure on
/// an individual bundle is counted and skipped, never fatal.
async fn load_certs_into_resolver(
    store: &Arc<Mutex<ConfigStore>>,
    cert_resolver: &Arc<lorica_tls::cert_resolver::CertResolver>,
) {
    let s = store.lock().await;
    let db_certs = lorica::reload::served_certificates(&s).unwrap_or_default();
    if db_certs.is_empty() {
        return;
    }
    let cert_data = lorica::reload::cert_data_for_resolver(&db_certs);
    match cert_resolver.reload(cert_data) {
        Ok(stats) => {
            if stats.skipped > 0 {
                lorica_api::metrics::inc_certificates_invalid_bundle_by(
                    "reload",
                    stats.skipped as u64,
                );
            }
            info!(
                domains = cert_resolver.domain_count(),
                skipped = stats.skipped,
                total = stats.total,
                "loaded certificates into SNI resolver"
            );
        }
        Err(e) => warn!(error = %e, "failed to load certificates into resolver"),
    }
}

/// Restore WAF runtime state from persisted settings: the IP blocklist's
/// enable flag and source, the operator disabled-rule set, and any
/// custom rules. The list itself is fetched by the refresh task
/// (`spawn_blocklist_refresh`), which loads it at once.
async fn restore_waf_state(
    store: &Arc<Mutex<ConfigStore>>,
    waf_engine: &Arc<lorica_waf::WafEngine>,
) {
    lorica_api::waf::apply_waf_state(&*store.lock().await, waf_engine);
    // From here every reload re-reads the WAF state, so a change
    // replication writes reaches this engine (single-process mode
    // evaluates with the API's engine).
    lorica::reload::register_waf_engine(Arc::clone(waf_engine));
}
