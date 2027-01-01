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

use std::sync::Arc;

use arc_swap::ArcSwap;
use lorica_config::ConfigStore;
use lorica_tls::cert_resolver::{CertData, CertResolver};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::connection_filter::{
    ConnectionFilterPolicy, GlobalConnectionFilter, HttpListener, ProxyProtocolSettings,
};
use crate::proxy_wiring::ProxyConfig;

/// Load all routes, backends, certificates and route-backend links from the store
/// and build a new ProxyConfig, then atomically swap it in.
///
/// When `connection_filter` is provided, its CIDR policy is refreshed in the
/// same transaction as the ProxyConfig swap, so listener-level filtering
/// stays coherent with route/backend state after a settings change.
pub async fn reload_proxy_config(
    store: &Arc<Mutex<ConfigStore>>,
    proxy_config: &Arc<ArcSwap<ProxyConfig>>,
    connection_filter: Option<&Arc<GlobalConnectionFilter>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    reload_proxy_config_with_mtls(store, proxy_config, connection_filter, None).await
}

/// Result of the Prepare half of the two-phase config reload. Holds
/// both the rebuilt [`ProxyConfig`] and the connection-filter policy
/// so the Commit half can publish them together in the same ArcSwap-
/// adjacent window. See design § 7 WPAR-8.
pub struct PreparedReload {
    pub config: ProxyConfig,
    pub connection_allow_cidrs: Vec<String>,
    pub connection_deny_cidrs: Vec<String>,
    /// Per-source-IP live-connection cap (Story 8.9 AC #5); `None`
    /// disables it. Applied on the connection filter at commit time,
    /// beside the CIDR policy.
    pub connection_limits_per_ip: Option<u32>,
    /// The PROXY protocol settings of the HTTP listeners (Story 12.8),
    /// installed on the connection filter's gate at commit time. `None`
    /// when the settings could not be read: the gate then keeps what it
    /// has, since falling back to off would turn a `required` listener's
    /// balancer traffic into bytes the HTTP parser refuses.
    pub proxy_protocol: Option<ProxyProtocolSettings>,
    pub mtls_fingerprint_drift: Option<(Option<String>, Option<String>)>,
}

/// Prepare half of a two-phase config reload (WPAR-8).
///
/// Performs the slow work - SQLite reads, ProxyConfig construction,
/// wrr_state preservation, mTLS fingerprint drift detection - but
/// does **not** ArcSwap the current config or reload the connection
/// filter. The caller stashes the result and commits it later via
/// [`commit_prepared_reload`] so multi-worker deployments can
/// coordinate the swap within microseconds instead of the ~10-50 ms
/// window the slow rebuild takes.
pub async fn build_proxy_config(
    store: &Arc<Mutex<ConfigStore>>,
    proxy_config: &Arc<ArcSwap<ProxyConfig>>,
    installed_mtls_fingerprint: Option<&parking_lot::Mutex<Option<String>>>,
) -> Result<PreparedReload, Box<dyn std::error::Error + Send + Sync>> {
    let prepared =
        build_proxy_config_inner(store, proxy_config, installed_mtls_fingerprint).await?;
    Ok(prepared)
}

/// Commit half of a two-phase config reload (WPAR-8).
///
/// Atomically publishes the [`PreparedReload`] built by
/// [`build_proxy_config`]. This is the fast path; under normal
/// operation it's a single ArcSwap plus a lockfree connection filter
/// reload, so the divergence window between workers collapses to
/// RTT skew on the UDS channel.
pub fn commit_prepared_reload(
    proxy_config: &Arc<ArcSwap<ProxyConfig>>,
    connection_filter: Option<&Arc<GlobalConnectionFilter>>,
    prepared: PreparedReload,
) {
    if let Some((installed_fp, current_fp)) = &prepared.mtls_fingerprint_drift {
        warn!(
            installed = ?installed_fp,
            current = ?current_fp,
            "mtls CA bundle changed since startup; routes now verify client certificates against their new bundles, but the TLS listener keeps trusting the startup set until Lorica restarts (rustls ServerConfig is immutable): a certificate from a CA added since startup fails the handshake until then. Toggling mtls.required or editing allowed_organizations takes effect live."
        );
    }
    // Evict per-route mirror semaphores for routes that no longer exist,
    // so the map does not grow unbounded across a long-running process's
    // config churn. Collected before the config is moved into the ArcSwap,
    // wildcard routes included: a route served under `*.` names only was
    // left out, so its semaphore was dropped on every reload and rebuilt
    // with every permit free while its mirrors still held the old ones.
    let live_route_ids: std::collections::HashSet<String> = prepared
        .config
        .route_ids()
        .into_iter()
        .map(str::to_string)
        .collect();
    let routes_left: std::collections::HashSet<String> = proxy_config
        .load()
        .route_ids()
        .into_iter()
        .filter(|route_id| !live_route_ids.contains(*route_id))
        .map(str::to_string)
        .collect();
    // `lorica_capture_rules_active` is published HERE, at the one place
    // that arms a snapshot, rather than inside
    // `CompiledCaptureRules::compile`. The count is the compiled one,
    // not the stored one: a rule whose pattern does not compile is
    // dropped by `compile`, so what the node is armed with and what the
    // database holds are not the same number.
    lorica_api::metrics::set_capture_rules_active(prepared.config.capture_rules.rule_count() as i64);
    proxy_config.store(Arc::new(prepared.config));
    crate::proxy_wiring::mirror_rewrite::retain_mirror_route_semaphores(&live_route_ids);
    forget_request_series_of_routes_left(&ROUTES_LEFT_AT_LAST_COMMIT, routes_left, &live_route_ids);
    if let Some(filter) = connection_filter {
        let policy = ConnectionFilterPolicy::from_cidrs(
            &prepared.connection_allow_cidrs,
            &prepared.connection_deny_cidrs,
        );
        let allow_count = policy.allow.len();
        let deny_count = policy.deny.len();
        filter.reload(policy);
        filter.set_per_ip_limit(prepared.connection_limits_per_ip);
        info!(
            allow_cidrs = allow_count,
            deny_cidrs = deny_count,
            per_ip_limit = prepared.connection_limits_per_ip.unwrap_or(0),
            "connection filter reloaded"
        );
        match &prepared.proxy_protocol {
            Some(settings) => {
                let gate = filter.proxy_protocol();
                gate.reload(settings);
                info!(
                    http = ?gate.mode(HttpListener::Http),
                    https = ?gate.mode(HttpListener::Https),
                    trusted_cidrs = settings.trusted_cidrs.len(),
                    "PROXY protocol policy reloaded"
                );
            }
            None => warn!(
                "settings unreadable on this reload: the PROXY protocol policy keeps its last applied state"
            ),
        }
    }
}

/// The routes the last committed reload removed.
static ROUTES_LEFT_AT_LAST_COMMIT: std::sync::LazyLock<
    parking_lot::Mutex<std::collections::HashSet<String>>,
> = std::sync::LazyLock::new(Default::default);

/// Forget the request counter and latency series of the routes this
/// commit removed, in this process's registry, so they do not outlive
/// their route: a worker ships its histogram in a metrics report of
/// capped size, and every process keeps the series in memory. The
/// routes the previous commit removed are forgotten once more, unless
/// they came back: a request still in flight when its route left
/// records under it again as it ends.
///
/// Only the routes a commit saw leave, never every series the new config
/// does not name: the registry is the whole process's, and a commit
/// answers only for the routes its own configurations held.
///
/// `left_at_last_commit` holds the routes the previous commit removed,
/// and this one's when it returns.
fn forget_request_series_of_routes_left(
    left_at_last_commit: &parking_lot::Mutex<std::collections::HashSet<String>>,
    routes_left: std::collections::HashSet<String>,
    live_route_ids: &std::collections::HashSet<String>,
) {
    let mut left_before = left_at_last_commit.lock();
    lorica_api::metrics::retain_route_series(|route_id| {
        !routes_left.contains(route_id)
            && !(left_before.contains(route_id) && !live_route_ids.contains(route_id))
    });
    *left_before = routes_left;
}

/// Variant of [`reload_proxy_config`] that also compares the current
/// CA fingerprint against the one installed on the listener at startup
/// and logs a warning when they differ. Kept as a separate entry
/// point so existing callers (tests, internal call sites that never
/// see a fingerprint) don't need to track a new argument.
pub async fn reload_proxy_config_with_mtls(
    store: &Arc<Mutex<ConfigStore>>,
    proxy_config: &Arc<ArcSwap<ProxyConfig>>,
    connection_filter: Option<&Arc<GlobalConnectionFilter>>,
    installed_mtls_fingerprint: Option<&parking_lot::Mutex<Option<String>>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let prepared =
        build_proxy_config_inner(store, proxy_config, installed_mtls_fingerprint).await?;
    commit_prepared_reload(proxy_config, connection_filter, prepared);
    apply_per_process_reload_state(store).await;
    Ok(())
}

/// Rebuild the process-wide merged AI-crawler registry (built-in +
/// enabled custom rows) from the current store and atomically swap it
/// in (Story 8.2 AC #8). Called from every config-application path -
/// worker / single-process startup and every reload commit - so a
/// dashboard Custom Crawler edit takes effect on the next request
/// without a process restart. Lenient by construction : a single
/// unreadable or malformed custom row is dropped (logged + counted)
/// while the rest of the registry stays live. Placed next to the
/// per-process resolver hooks so the call site reads uniformly with
/// the GeoIP / ASN / OTel / bot-secret re-application.
pub async fn rebuild_merged_crawlers(store: &Arc<Mutex<ConfigStore>>) {
    let guard = store.lock().await;
    crate::proxy_wiring::ai_bot_merged::rebuild_from_store(&guard);
}

/// Re-apply the full per-process reload state from the current store:
/// the log filter, the four resolver hooks (OTel exporter, GeoIP / ASN
/// updater task lifecycle, bot HMAC secret) AND the merged AI-crawler
/// registry rebuild. Idempotent ; each step dedups internally so calling this
/// on every reload is cheap when nothing changed.
///
/// This is THE single bundle every reload path must invoke. The
/// AI-crawler registry rebuild used to be wired separately from the
/// resolver hooks, so any reload path that called only the hooks
/// (notably the legacy `CommandType::ConfigReload` worker fallback)
/// refreshed resolvers but silently skipped the registry - the exact
/// missed-rebuild asymmetry Story 8.1 killed for resolver spawns.
/// Folding the rebuild in here makes that class of bug unrepresentable.
///
/// Used by both the supervisor's `config_reload_tx` listener (the
/// supervisor never calls `reload_proxy_config` itself - only workers
/// do, via the two-phase RPC coordinator) AND by every worker reload
/// path. The two-phase RPC `ConfigReloadCommit` handler at
/// `proxy_wiring/worker_rpc.rs::handle_config_reload_commit` calls it ;
/// the legacy `CommandType::ConfigReload` worker handler calls it too
/// (audit M-18 - was previously skipping this sequence, so a
/// fallback-from-two-phase reload left GeoIP / OTel / ASN / bot-secret
/// state frozen even though the proxy config swap completed).
///
/// The members are [`ReloadMember::ALL`], applied in that order. A
/// process boot that cannot run the whole bundle (a worker's, see
/// `startup::worker`) decides per member how it installs it, so a new
/// member does not compile until each boot has made that decision.
pub async fn apply_per_process_reload_state(store: &Arc<Mutex<ConfigStore>>) {
    for member in ReloadMember::ALL {
        member.apply(store).await;
    }
}

/// Declares [`ReloadMember`] and its `ALL` from one list, so a variant
/// cannot exist without being applied by the bundle.
macro_rules! reload_members {
    ($($(#[$doc:meta])* $variant:ident,)+) => {
        /// One piece of per-process state derived from the store,
        /// re-applied by [`apply_per_process_reload_state`] on every
        /// reload.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ReloadMember {
            $($(#[$doc])* $variant,)+
        }

        impl ReloadMember {
            /// Every member, in the order the bundle applies them.
            pub const ALL: &'static [ReloadMember] = &[$(ReloadMember::$variant,)+];
        }
    };
}

reload_members! {
    /// `GlobalSettings.log_level` on this process's log filter.
    LogLevel,
    /// The OTel exporter.
    Otel,
    /// The GeoIP database and its updater task.
    GeoIp,
    /// The ASN database and its updater task.
    Asn,
    /// The bot-protection HMAC secret.
    BotSecret,
    /// The merged AI-crawler registry.
    MergedCrawlers,
    /// The log-export sinks.
    LogSinks,
    /// The automation listener's source allowlist.
    AutomationAllowlist,
    /// The registered route SLA collector's targets.
    RouteSlaConfigs,
    /// The registered stream SLA collector's targets.
    StreamSlaConfigs,
    /// The registered WAF engine's rule toggles, custom rules and
    /// blocklist flag, and the blocklist source and interval the
    /// refresh task follows.
    WafState,
}

impl ReloadMember {
    /// Re-derive this member from the store and install it in this
    /// process. Idempotent: each member dedups against what it last
    /// installed.
    pub async fn apply(self, store: &Arc<Mutex<ConfigStore>>) {
        match self {
            ReloadMember::LogLevel => apply_log_level_from_store(store).await,
            ReloadMember::Otel => apply_otel_settings_from_store(store).await,
            ReloadMember::GeoIp => apply_geoip_settings_from_store(store).await,
            ReloadMember::Asn => apply_asn_settings_from_store(store).await,
            ReloadMember::BotSecret => apply_bot_secret_from_store(store).await,
            ReloadMember::MergedCrawlers => rebuild_merged_crawlers(store).await,
            ReloadMember::LogSinks => apply_log_sinks_from_store(store).await,
            ReloadMember::AutomationAllowlist => apply_automation_allowlist_from_store(store).await,
            ReloadMember::RouteSlaConfigs => apply_route_sla_configs_from_store(store).await,
            ReloadMember::StreamSlaConfigs => apply_stream_sla_configs_from_store(store).await,
            ReloadMember::WafState => apply_waf_state_from_store(store).await,
        }
    }
}

/// The WAF engine of this process, registered by its startup
/// ([`register_waf_engine`]).
static WAF_ENGINE: std::sync::OnceLock<Arc<lorica_waf::WafEngine>> = std::sync::OnceLock::new();

/// Register the process's WAF engine, whose rule toggles, custom rules
/// and blocklist flag every reload re-reads from the store. A second
/// call keeps the first.
///
/// Every process that holds one registers it: a worker evaluates with
/// its own, single-process mode evaluates with the API's, and the
/// supervisor's answers the WAF API. Before, each read the store once
/// at start, so a change written by another process (the API under
/// `--workers`, replication on a follower) never reached it.
pub fn register_waf_engine(engine: Arc<lorica_waf::WafEngine>) {
    let _ = WAF_ENGINE.set(engine);
}

/// Set in a worker: the supervisor fetches the IP blocklist and sends
/// it ([`crate::blocklist_share`]), so a reload here never fetches it.
static BLOCKLIST_FROM_SUPERVISOR: std::sync::OnceLock<()> = std::sync::OnceLock::new();

/// Mark this process as one that receives the IP blocklist from its
/// supervisor rather than fetching it: a worker, before it registers its
/// WAF engine. Its reloads then apply the blocklist's flag and leave the
/// list to the supervisor.
pub fn take_blocklist_from_supervisor() {
    let _ = BLOCKLIST_FROM_SUPERVISOR.set(());
}

/// The IP blocklist source this process's refresh task follows,
/// published by every reload ([`apply_waf_state_from_store`]).
static BLOCKLIST_SOURCE: std::sync::OnceLock<
    tokio::sync::watch::Sender<lorica_api::waf::BlocklistSource>,
> = std::sync::OnceLock::new();

/// The IP blocklist source this process fetches from, as a channel each
/// reload publishes a new one on, for
/// [`lorica_api::waf::spawn_blocklist_refresh`]. Its first value is the
/// source `store` holds now, or the one an earlier call or reload
/// published.
///
/// Issue #74: an operator's change of source or interval reaches the
/// refresh task this way, without a restart.
pub async fn follow_blocklist_source(
    store: &Arc<Mutex<ConfigStore>>,
) -> tokio::sync::watch::Receiver<lorica_api::waf::BlocklistSource> {
    let stored = lorica_api::waf::BlocklistSource::stored(&*store.lock().await);
    BLOCKLIST_SOURCE
        .get_or_init(|| tokio::sync::watch::channel(stored).0)
        .subscribe()
}

/// Publish the source `applied` read from the store on `publisher`, and
/// say which source the reload must fetch now, if any: the stored one
/// when the store just turned the blocklist on, or when the URLs or the
/// networks the list must leave out moved while it is on: the list in
/// place came from somewhere the operator no longer points at, or still
/// holds a proxy the operator just declared trusted. An interval change
/// only reschedules.
fn blocklist_source_to_fetch(
    applied: &lorica_api::waf::WafStateApplied,
    publisher: &tokio::sync::watch::Sender<lorica_api::waf::BlocklistSource>,
    blocklist_enabled: bool,
) -> Option<lorica_api::waf::BlocklistSource> {
    let source = applied.blocklist_source.clone()?;
    let mut list_moved = false;
    publisher.send_if_modified(|current| {
        if *current == source {
            return false;
        }
        list_moved = current.origin() != source.origin();
        *current = source.clone();
        true
    });
    (applied.blocklist_turned_on || (list_moved && blocklist_enabled)).then_some(source)
}

/// Bring the registered WAF engine in line with the store, publish the
/// blocklist source to the refresh task, and fetch the IP blocklist
/// when the store just turned it on or moved its source (the list
/// itself is not in the store). A no-op in a process that registered
/// no engine; a worker applies the flag and leaves the list to its
/// supervisor ([`take_blocklist_from_supervisor`]).
async fn apply_waf_state_from_store(store: &Arc<Mutex<ConfigStore>>) {
    let Some(engine) = WAF_ENGINE.get() else {
        return;
    };
    let applied = lorica_api::waf::apply_waf_state(&*store.lock().await, engine);
    if BLOCKLIST_FROM_SUPERVISOR.get().is_some() {
        return;
    }
    let Some(source) = applied.blocklist_source.clone() else {
        return;
    };
    let publisher = BLOCKLIST_SOURCE.get_or_init(|| tokio::sync::watch::channel(source).0);
    let Some(source) =
        blocklist_source_to_fetch(&applied, publisher, engine.ip_blocklist().is_enabled())
    else {
        return;
    };
    let engine = Arc::clone(engine);
    tokio::spawn(async move {
        match lorica_api::waf::fetch_and_load_blocklist(engine.ip_blocklist(), &source).await {
            Ok(lorica_waf::ip_blocklist::LoadOutcome::Loaded(count)) => {
                info!(count, "IP blocklist loaded from its source")
            }
            Ok(lorica_waf::ip_blocklist::LoadOutcome::Superseded) => {
                info!("IP blocklist load superseded by a later change of state or source")
            }
            Err(e) => warn!(
                class = e.class(),
                error = %e,
                "IP blocklist load failed, keeping the previous list"
            ),
        }
    });
}

/// The route SLA collector of this process, registered by a worker's
/// startup ([`register_route_sla_collector`]).
static ROUTE_SLA_COLLECTOR: std::sync::OnceLock<Arc<lorica_bench::SlaCollector>> =
    std::sync::OnceLock::new();

/// Register the process's route SLA collector, whose configs every
/// reload re-reads. A worker judges each request against the cached
/// latency bound and success range, and used to read them once at
/// start, so an SLA edit on the dashboard never reached it under
/// `--workers`. The supervisor and the single process reload theirs on
/// their own reload paths. A second call keeps the first.
pub fn register_route_sla_collector(collector: Arc<lorica_bench::SlaCollector>) {
    let _ = ROUTE_SLA_COLLECTOR.set(collector);
}

/// Reload the registered route SLA collector's configs; a no-op in a
/// process that registered none.
async fn apply_route_sla_configs_from_store(store: &Arc<Mutex<ConfigStore>>) {
    if let Some(collector) = ROUTE_SLA_COLLECTOR.get() {
        collector.load_configs(&*store.lock().await);
    }
}

/// The stream SLA collector of this process, registered by its startup
/// ([`register_stream_sla_collector`]).
static STREAM_SLA_COLLECTOR: std::sync::OnceLock<Arc<lorica_bench::StreamSlaCollector>> =
    std::sync::OnceLock::new();

/// Register the process's stream SLA collector, whose targets every
/// reload re-reads (Story 12.9 D-g): a worker judges its streams'
/// connections against them, so a target edited on the dashboard must
/// reach it without a restart. A second call keeps the first.
pub fn register_stream_sla_collector(collector: Arc<lorica_bench::StreamSlaCollector>) {
    let _ = STREAM_SLA_COLLECTOR.set(collector);
}

/// The stream SLA collector this process registered, if any: what a
/// worker's `TelemetryClear` handler drops a stream's minutes from.
pub(crate) fn registered_stream_sla_collector(
) -> Option<&'static Arc<lorica_bench::StreamSlaCollector>> {
    STREAM_SLA_COLLECTOR.get()
}

/// Reload the registered stream SLA collector's targets; a no-op in a
/// process that registered none.
async fn apply_stream_sla_configs_from_store(store: &Arc<Mutex<ConfigStore>>) {
    if let Some(collector) = STREAM_SLA_COLLECTOR.get() {
        collector.load_configs(&*store.lock().await);
    }
}

/// Re-apply `automation_allowed_cidrs` to the automation listener this
/// process runs, if it runs one.
///
/// The allowlist used to be read once, when the socket opened. An
/// operator narrowing it after an incident got no effect until the
/// next restart, and nothing in the logs said so. It belongs in this
/// bundle for the same reason the GeoIP path and the OTel exporter do:
/// it is per-process state derived from the settings, and every reload
/// path already calls this function.
///
/// A no-op on every process that runs no automation listener, which is
/// every worker and every node that did not pass `--automation-listen`.
/// A list that is empty or carries an unreadable entry leaves the
/// previous allowlist in place and logs at ERROR; the listener never
/// fails open, live or at start.
async fn apply_automation_allowlist_from_store(store: &Arc<Mutex<ConfigStore>>) {
    let allowed_cidrs: Vec<String> = {
        let guard = store.lock().await;
        match guard.get_global_settings() {
            Ok(settings) => settings.automation_allowed_cidrs,
            Err(e) => {
                warn!(
                    error = %e,
                    "could not read the global settings for the automation source allowlist; \
                     the previous allowlist still applies"
                );
                return;
            }
        }
    };
    lorica_api::automation::listener::reload_automation_source_policy(&allowed_cidrs);
}

/// Replaces this process's log filter with one built from a level
/// name. Returns why it did not, when it did not.
pub type LogFilterReload = Box<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// This process's [`LogFilterReload`], registered once by the binary
/// when it installs the subscriber. Empty in tests and in any process
/// that installed no reloadable filter, where the stored level is not
/// applied.
pub static LOG_FILTER_RELOAD: std::sync::OnceLock<LogFilterReload> = std::sync::OnceLock::new();

/// The filter layer to install at the root of the subscriber, and the
/// function that replaces it later.
///
/// `pinned_by_env` is whether `RUST_LOG` built `initial`. An operator
/// who set it wrote directives, per target, that a level name cannot
/// express, so the stored level does not replace them: the returned
/// function refuses, and says why.
pub fn reloadable_log_filter(
    initial: tracing_subscriber::EnvFilter,
    pinned_by_env: bool,
) -> (
    tracing_subscriber::reload::Layer<tracing_subscriber::EnvFilter, tracing_subscriber::Registry>,
    LogFilterReload,
) {
    let (layer, handle) = tracing_subscriber::reload::Layer::new(initial);
    let reload: LogFilterReload = Box::new(move |level: &str| {
        if pinned_by_env {
            return Err(
                "RUST_LOG is set and pins this process's log filter; unset it for the stored \
                 log level to apply"
                    .to_string(),
            );
        }
        let filter = tracing_subscriber::EnvFilter::try_new(level)
            .map_err(|refused| format!("{level:?} is not a log filter: {refused}"))?;
        handle
            .reload(filter)
            .map_err(|refused| format!("the log filter could not be replaced: {refused}"))
    });
    (layer, reload)
}

/// Apply `stored` through `reload` when it is not what `last_applied`
/// holds, and remember it either way so a refusal is logged once per
/// change rather than on every reload. `None` when there was nothing
/// to apply.
fn apply_log_level(
    stored: &str,
    last_applied: &mut Option<String>,
    reload: &dyn Fn(&str) -> Result<(), String>,
) -> Option<Result<(), String>> {
    if last_applied.as_deref() == Some(stored) {
        return None;
    }
    *last_applied = Some(stored.to_string());
    Some(reload(stored))
}

/// Apply `GlobalSettings.log_level` to this process's log filter.
///
/// Part of the reload bundle, so it runs in every process that logs,
/// the supervisor, each worker and the single-process node, at boot
/// once the store is open and on every reload after it: a level saved
/// in the dashboard takes effect without a restart. The `--log-level`
/// flag governs the lines written before the store is read, and
/// `RUST_LOG`, when set, governs throughout (see
/// [`reloadable_log_filter`]).
async fn apply_log_level_from_store(store: &Arc<Mutex<ConfigStore>>) {
    static LAST_APPLIED: std::sync::OnceLock<parking_lot::Mutex<Option<String>>> =
        std::sync::OnceLock::new();
    let Some(reload) = LOG_FILTER_RELOAD.get() else {
        return;
    };
    let stored = {
        let guard = store.lock().await;
        match guard.get_global_settings() {
            Ok(settings) => settings.log_level,
            Err(e) => {
                warn!(error = %e, "could not read the stored log level; the current filter stays");
                return;
            }
        }
    };
    let slot = LAST_APPLIED.get_or_init(|| parking_lot::Mutex::new(None));
    let outcome = apply_log_level(&stored, &mut slot.lock(), reload.as_ref());
    match outcome {
        None => {}
        Some(Ok(())) => info!(log_level = %stored, "log level applied from the stored settings"),
        Some(Err(refused)) => warn!(
            log_level = %stored,
            reason = %refused,
            "the stored log level is not applied"
        ),
    }
}

/// Supervisor-only alias for [`apply_per_process_reload_state`].
/// Kept as the public symbol used by the supervisor boot + reload
/// listener for backwards naming clarity ; the body delegates.
pub async fn apply_supervisor_settings_from_store(store: &Arc<Mutex<ConfigStore>>) {
    apply_per_process_reload_state(store).await;
}

/// Supervisor-side reload trigger registered at boot. The
/// auto-update task fires this after a successful `.mmdb` download
/// so the supervisor's config-reload coordinator broadcasts a
/// ConfigReload to every worker. Workers then re-read the freshly
/// landed file from disk via their own `apply_*_settings_from_store`
/// hooks, which keeps the data plane in sync without a manual
/// dashboard save or process restart.
static SUPERVISOR_RELOAD_TRIGGER: once_cell::sync::OnceCell<tokio::sync::watch::Sender<u64>> =
    once_cell::sync::OnceCell::new();

/// Called once at supervisor boot with the same `watch::Sender` that
/// the API uses for `notify_config_changed`. Subsequent calls are
/// silently ignored (the trigger is a process-wide singleton).
pub fn register_supervisor_reload_trigger(tx: tokio::sync::watch::Sender<u64>) {
    let _ = SUPERVISOR_RELOAD_TRIGGER.set(tx);
}

/// Bump the supervisor's reload watch by one. Called from the
/// updater's `on_success` callback. No-op when no trigger has been
/// registered (e.g. single-process mode, test harness).
fn fire_supervisor_reload() {
    if let Some(tx) = SUPERVISOR_RELOAD_TRIGGER.get() {
        tx.send_modify(|seq| *seq = seq.wrapping_add(1));
        info!("supervisor reload broadcast triggered after auto-update download");
    }
}

/// Story 10.4 AC #4: re-resolve every `certificate_mode = auto`
/// environment while the snapshot is being built, and land the result
/// on the route row.
///
/// Only the process that owns the reload trigger does this: the
/// supervisor, or the single-process node. A worker builds the same
/// snapshot from the same store, but it is not the writer of record
/// and eight workers rewriting one row at once is the kind of thing
/// that works until it does not. The follower gate lives inside
/// `reresolve_auto_certificates` itself, on the stored identity, the
/// same check the reaper uses.
///
/// How the row reaches the fleet: the reload signal is a counter on a
/// `watch` channel, and the control plane's replication watch encodes
/// the canonical blob from the store each time it moves. The rows are
/// rewritten HERE, before this build returns, and then the counter is
/// bumped once more, so the round that wakes on that bump reads the
/// new `certificate_id` from the store. Ordering between this build
/// and the round already in flight does not matter: whichever encodes
/// first, the bump guarantees one round after the write. The next
/// build finds nothing to rewrite and does not bump, so this settles
/// in one extra round rather than looping.
///
/// A store failure is logged and the snapshot goes on with the ids the
/// rows already hold: yesterday's certificate is a better outcome than
/// no configuration at all.
fn reresolve_environment_certificates(
    store: &ConfigStore,
    routes: &mut [lorica_config::models::Route],
    certificates: &[lorica_config::models::Certificate],
) {
    let Some(trigger) = SUPERVISOR_RELOAD_TRIGGER.get() else {
        return;
    };
    match lorica_api::automation::reresolve_auto_certificates(
        store,
        routes,
        certificates,
        chrono::Utc::now(),
    ) {
        Ok(rewritten) if rewritten.is_empty() => {}
        Ok(rewritten) => {
            for change in &rewritten {
                info!(
                    environment = %change.environment,
                    hostname = %change.hostname,
                    route_id = %change.route_id,
                    previous = ?change.previous,
                    current = %change.current,
                    "environment certificate re-resolved at snapshot build"
                );
            }
            trigger.send_modify(|seq| *seq = seq.wrapping_add(1));
        }
        Err(e) => warn!(
            error = %e,
            "environment certificates could not be re-resolved; this snapshot keeps the stored ids"
        ),
    }
}

/// Hot-reload the ASN resolver from `GlobalSettings.asn_db_path`.
/// Same pattern as `apply_geoip_settings_from_store` - parallels
/// are intentional so both DBs follow one operator-visible model.
pub(crate) async fn apply_asn_settings_from_store(store: &Arc<Mutex<ConfigStore>>) {
    use std::sync::OnceLock;

    static LAST_APPLIED: OnceLock<parking_lot::Mutex<Option<String>>> = OnceLock::new();
    let slot = LAST_APPLIED.get_or_init(|| parking_lot::Mutex::new(None));

    let resolver = match crate::geoip::asn_handle() {
        Some(r) => r,
        None => return,
    };

    let s = store.lock().await;
    let settings = match s.get_global_settings() {
        Ok(settings) => settings,
        Err(e) => {
            warn!(error = %e, "apply_asn_settings_from_store: store fetch failed, resolver pinned at last applied state");
            lorica_api::metrics::inc_resolver_apply_failed("asn");
            return;
        }
    };
    drop(s);

    let next = settings
        .asn_db_path
        .as_ref()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty());

    {
        let mut last = slot.lock();
        if *last != next {
            match next.as_ref() {
                Some(path) => match resolver.load_from_path(path) {
                    Ok(()) => {
                        info!(path = %path, "ASN database hot-reloaded from settings");
                        *last = next.clone();
                    }
                    Err(e) => {
                        // Same reasoning as the GeoIP path: missing
                        // file is the expected case when the operator
                        // just enabled auto-update with a fresh path.
                        info!(
                            path = %path,
                            error = %e,
                            "ASN database not yet present on disk; auto-update task (if enabled) will download it"
                        );
                    }
                },
                None => {
                    resolver.unload();
                    info!("ASN database unloaded by settings change (asn_db_path cleared)");
                    *last = next.clone();
                }
            }
        }
    }

    apply_auto_update_flip(
        &ASN_UPDATER_HANDLE,
        settings.asn_auto_update_enabled,
        next.clone(),
        lorica_geoip::updater::DEFAULT_ASN_URL_TEMPLATE,
        Arc::clone(&resolver),
        "asn",
        lorica_geoip::updater::spawn_asn_updater,
    );
}

/// What a process does when the bot HMAC secret it finds in the store
/// is missing or malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BotSecretRole {
    /// Generate a secret, store it and install it: the supervisor, which
    /// settles the secret before it forks the workers and before it asks
    /// them to reload, and the single process.
    Settles,
    /// Keep the secret already installed and store nothing: a worker.
    /// Every worker reads the one row, so the secret they install is the
    /// same; a worker storing a secret of its own would leave its
    /// siblings on another, and a challenge solved on one worker would be
    /// refused by the next until a later reload.
    ReadsStored,
}

/// The role this process declared through [`declare_bot_secret_role`].
static BOT_SECRET_ROLE: std::sync::OnceLock<BotSecretRole> = std::sync::OnceLock::new();

/// Declare how this process treats a missing or malformed stored bot
/// secret. A process that declares nothing is [`BotSecretRole::Settles`];
/// a worker declares [`BotSecretRole::ReadsStored`] before its first
/// configuration load. A second call keeps the first.
pub fn declare_bot_secret_role(role: BotSecretRole) {
    let _ = BOT_SECRET_ROLE.set(role);
}

/// The reload-bundle member for the bot secret: [`apply_bot_secret`]
/// with the role this process declared.
pub(crate) async fn apply_bot_secret_from_store(store: &Arc<Mutex<ConfigStore>>) {
    let role = BOT_SECRET_ROLE
        .get()
        .copied()
        .unwrap_or(BotSecretRole::Settles);
    apply_bot_secret(store, role).await;
}

/// Re-apply the bot-protection HMAC secret stored in
/// `GlobalSettings.bot_hmac_secret_hex` to the live process
/// (v1.4.0 Epic 3). Called from every `reload_proxy_config*` so a
/// cert-renewal-triggered `rotate_bot_hmac_secret` persistence
/// takes effect without a proxy restart.
///
/// When the stored hex is empty (a fresh install) or malformed (a
/// hand-edited row, an imported configuration that cleared it), a
/// process that [`BotSecretRole::Settles`] generates a random 32-byte
/// secret, writes it back and installs it. Cookies signed with the
/// previous bytes stop validating, an accepted degradation for a
/// cleared or corrupt row. A [`BotSecretRole::ReadsStored`] process
/// warns and keeps what it has installed. A secret that changed also
/// empties this process's bot verdict cache, which would otherwise keep
/// accepting the cookies the former one signed. Reloads that find a valid
/// row install it (idempotent - dedup is by value, not by "already run
/// once").
///
/// A store read or write failure: `warn!`, leave the in-memory slot
/// alone. The process serves traffic with whatever secret is installed
/// (or without bot-protection until the next reload succeeds).
pub async fn apply_bot_secret(store: &Arc<Mutex<ConfigStore>>, role: BotSecretRole) {
    use std::sync::OnceLock;

    static LAST_APPLIED: OnceLock<parking_lot::Mutex<Option<[u8; 32]>>> = OnceLock::new();
    let slot = LAST_APPLIED.get_or_init(|| parking_lot::Mutex::new(None));

    let s = store.lock().await;
    let settings = match s.get_global_settings() {
        Ok(settings) => settings,
        Err(e) => {
            warn!(error = %e, "apply_bot_secret_from_store: store fetch failed, secret pinned at last installed value");
            lorica_api::metrics::inc_resolver_apply_failed("bot_secret");
            return;
        }
    };
    drop(s);

    // Decode persisted hex if present + correctly shaped; otherwise
    // generate a fresh secret and schedule it for persistence.
    let (bytes, persist_back) = match parse_bot_secret_hex(&settings.bot_hmac_secret_hex) {
        Some(b) => (b, false),
        None if role == BotSecretRole::ReadsStored => {
            warn!(
                "bot_hmac_secret_hex in DB is missing or malformed; keeping the installed secret until the supervisor stores one"
            );
            lorica_api::metrics::inc_resolver_apply_failed("bot_secret");
            return;
        }
        None => {
            if !settings.bot_hmac_secret_hex.trim().is_empty() {
                warn!(
                    "bot_hmac_secret_hex in DB is malformed or wrong length; generating a fresh secret"
                );
            } else {
                info!("bot-protection HMAC secret not set; generating on first boot");
            }
            (lorica_challenge::secret::generate(), true)
        }
    };

    // Dedup: if the decoded (or generated) bytes match the last
    // installed value AND nothing needs persisting, skip the
    // ArcSwap store + the DB write.
    {
        let mut last = slot.lock();
        let changed = match *last {
            Some(prev) => prev != bytes,
            None => true,
        };
        if !changed && !persist_back {
            return;
        }
        *last = Some(bytes);
    }

    lorica_challenge::secret::install(bytes);
    crate::bot::forget_verdicts();

    if persist_back {
        let hex = encode_bot_secret_hex(&bytes);
        let s = store.lock().await;
        match s.get_global_settings() {
            Ok(mut cur) => {
                cur.bot_hmac_secret_hex = hex;
                if let Err(e) = s.update_global_settings(&cur) {
                    warn!(
                        error = %e,
                        "failed to persist newly-generated bot HMAC secret; next boot will regenerate"
                    );
                } else {
                    info!("bot-protection HMAC secret persisted to SQLite");
                }
            }
            Err(e) => {
                warn!(
                    error = %e,
                    "failed to read global settings to persist bot HMAC secret"
                );
            }
        }
    }
}

/// Parse a 64-char hex string into a fixed 32-byte secret. Returns
/// `None` on malformed hex or wrong length - callers treat that as
/// "regenerate". Kept module-private because the wire format is an
/// internal contract between `GlobalSettings.bot_hmac_secret_hex`
/// and the in-memory slot.
fn parse_bot_secret_hex(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = hex_digit(chunk[0])?;
        let lo = hex_digit(chunk[1])?;
        out[i] = hi << 4 | lo;
    }
    Some(out)
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encode 32 raw bytes into a 64-char lowercase hex string. Paired
/// with [`parse_bot_secret_hex`]; round-trip-equal.
fn encode_bot_secret_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Re-apply the GeoIP settings stored in `GlobalSettings` to the live
/// process. Called from each `reload_proxy_config*` so a dashboard
/// edit to `geoip_db_path` takes effect without a restart.
///
/// Semantics:
/// - Path changed to a non-empty value → `load_from_path` on the
///   process-wide resolver (atomic ArcSwap; in-flight lookups on the
///   old DB complete unaffected). Failure keeps the old DB live and
///   emits a `warn!` so the operator sees the problem on the next
///   settings save.
/// - Path cleared → `unload()` so `lookup_country` returns `None`
///   and GeoIP rules stop firing.
/// - Path unchanged from the previous snapshot → no-op (dedup, so
///   unrelated settings edits do not churn the resolver).
///
/// The auto-update task is now hot-reloadable: flipping
/// `geoip_auto_update_enabled` from false to true spawns the updater;
/// flipping back to false aborts the running task. The task's
/// `JoinHandle` is kept in a process-wide OnceLock so the reload hook
/// can reach it.
pub(crate) async fn apply_geoip_settings_from_store(store: &Arc<Mutex<ConfigStore>>) {
    use std::sync::OnceLock;

    static LAST_APPLIED: OnceLock<parking_lot::Mutex<Option<String>>> = OnceLock::new();
    let slot = LAST_APPLIED.get_or_init(|| parking_lot::Mutex::new(None));

    let resolver = match crate::geoip::handle() {
        Some(r) => r,
        // No resolver registered: either the startup path hasn't run
        // yet (early boot) or we are in a test harness. Nothing to
        // do; a later reload call after `set_handle` will pick up
        // the persisted setting.
        None => return,
    };

    let s = store.lock().await;
    let settings = match s.get_global_settings() {
        Ok(settings) => settings,
        Err(e) => {
            warn!(error = %e, "apply_geoip_settings_from_store: store fetch failed, resolver pinned at last applied state");
            lorica_api::metrics::inc_resolver_apply_failed("geoip");
            return;
        }
    };
    drop(s);

    let next = settings
        .geoip_db_path
        .as_ref()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty());

    {
        let mut last = slot.lock();
        if *last != next {
            match next.as_ref() {
                Some(path) => match resolver.load_from_path(path) {
                    Ok(()) => {
                        info!(path = %path, "GeoIP database hot-reloaded from settings");
                        *last = next.clone();
                    }
                    Err(e) => {
                        // File missing / unreadable is the EXPECTED case
                        // when auto-update is enabled with a not-yet-
                        // downloaded path: the updater task we spawn
                        // below will fetch and write it. Log at info
                        // level so a fresh-install boot does not look
                        // like a misconfiguration. Do NOT advance the
                        // snapshot - a future save retries the load
                        // once the file exists.
                        info!(
                            path = %path,
                            error = %e,
                            "GeoIP database not yet present on disk; auto-update task (if enabled) will download it"
                        );
                    }
                },
                None => {
                    resolver.unload();
                    info!("GeoIP database unloaded by settings change (geoip_db_path cleared)");
                    *last = next.clone();
                }
            }
        }
    }

    // Auto-update task lifecycle: flip false->true spawns, flip
    // true->false aborts. Path-only changes are ignored - the running
    // updater picks up the new `target_path` on the next tick via
    // `UpdaterConfig` which is built fresh on each spawn. The file
    // existing on disk is NOT a precondition: the whole point of
    // the updater is to populate it.
    apply_auto_update_flip(
        &GEOIP_UPDATER_HANDLE,
        settings.geoip_auto_update_enabled,
        next.clone(),
        lorica_geoip::updater::DEFAULT_URL_TEMPLATE,
        Arc::clone(&resolver),
        "geoip",
        lorica_geoip::updater::spawn_updater,
    );
}

/// Process-wide handle to the running GeoIP auto-update task. `None`
/// when auto-update is off; `Some(_)` while the task is live so the
/// reload hook can abort it on toggle.
static GEOIP_UPDATER_HANDLE: once_cell::sync::Lazy<
    parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
> = once_cell::sync::Lazy::new(|| parking_lot::Mutex::new(None));

/// Same pattern as GEOIP_UPDATER_HANDLE but for the ASN auto-update
/// task.
static ASN_UPDATER_HANDLE: once_cell::sync::Lazy<
    parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
> = once_cell::sync::Lazy::new(|| parking_lot::Mutex::new(None));

/// Once `shutdown` is cancelled, stop the GeoIP and ASN auto-update
/// tasks for good: the process is going away, and during a hot
/// upgrade's drain the new generation updates in its place (Story 12.11
/// D-b). The supervisor spawns this once with the process's shutdown
/// token; no updater starts after it.
pub async fn stop_auto_updaters_on(shutdown: tokio_util::sync::CancellationToken) {
    shutdown.cancelled().await;
    stop_updater(&GEOIP_UPDATER_HANDLE, "geoip");
    stop_updater(&ASN_UPDATER_HANDLE, "asn");
}

/// Abort the updater `slot` holds, if any. The download writes a temp
/// file and renames it, so an abort never leaves a half-written DB.
fn stop_updater(slot: &parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>, log_tag: &str) {
    if let Some(handle) = slot.lock().take() {
        handle.abort();
        info!(tag = log_tag, "auto-update task stopped by the shutdown");
    }
}

/// Generic auto-update flip handler: aborts any running task, then
/// spawns a new one when `enabled && path.is_some()`. The
/// `spawn_fn` closure is the only piece that varies between GeoIP
/// (`spawn_updater`) and ASN (`spawn_asn_updater`).
fn apply_auto_update_flip<R: Send + Sync + 'static>(
    slot: &parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
    enabled: bool,
    path: Option<String>,
    url_template: &'static str,
    resolver: Arc<R>,
    log_tag: &'static str,
    spawn_fn: fn(Arc<R>, lorica_geoip::updater::UpdaterConfig) -> tokio::task::JoinHandle<()>,
) {
    let mut guard = slot.lock();
    let should_run = enabled && path.is_some();
    let is_running = guard.is_some();

    // Only the supervisor process owns the auto-update task. Worker
    // processes read the freshly-downloaded file from disk via their
    // own resolver-reload hook. Running the updater in every worker
    // would stampede the DB-IP feed AND corrupt the on-disk
    // `.tmp` file via the concurrent rename contention. Detect the
    // supervisor by the presence of the registered reload trigger:
    // only `run_supervisor` calls `register_supervisor_reload_trigger`.
    let is_supervisor = SUPERVISOR_RELOAD_TRIGGER.get().is_some();
    // A process whose shutdown has begun starts no updater: see
    // `stop_auto_updaters_on`.
    let stopping = lorica_api::shutdown::token().is_cancelled();

    if should_run && !is_running && is_supervisor && !stopping {
        if let Some(p) = path {
            let mut cfg = lorica_geoip::updater::UpdaterConfig::new(p.clone());
            cfg.url_template = url_template.to_string();
            // Wire the supervisor-side reload trigger: after each
            // successful download, bump the config-reload watch so
            // the workers re-read the new file from disk via their
            // own RPC reload path.
            cfg.on_success = Some(std::sync::Arc::new(fire_supervisor_reload));
            let handle = spawn_fn(resolver, cfg);
            *guard = Some(handle);
            info!(
                tag = log_tag,
                path = %p,
                "auto-update task spawned via hot-reload"
            );
        }
    } else if !should_run && is_running {
        if let Some(h) = guard.take() {
            h.abort();
            info!(tag = log_tag, "auto-update task stopped via hot-reload");
        }
    }
}

/// Re-apply the OTel settings stored in `GlobalSettings` to the live
/// process. Called from each `reload_proxy_config*` so a dashboard
/// edit to `otlp_endpoint` / `otlp_protocol` / `otlp_service_name`
/// / `otlp_sampling_ratio` takes effect without a restart.
///
/// Strategy: snapshot the four fields, hash them, and only call
/// `otel::init` (or `otel::shutdown` when the endpoint is cleared)
/// when the snapshot diverges from the last applied value. Without
/// the dedup we would tear down the BatchSpanProcessor on every
/// route edit, which is needlessly expensive.
pub(crate) async fn apply_otel_settings_from_store(store: &Arc<Mutex<ConfigStore>>) {
    use std::sync::OnceLock;

    static LAST_APPLIED: OnceLock<parking_lot::Mutex<Option<OtelSnapshot>>> = OnceLock::new();
    let slot = LAST_APPLIED.get_or_init(|| parking_lot::Mutex::new(None));

    let s = store.lock().await;
    let settings = match s.get_global_settings() {
        Ok(settings) => settings,
        Err(e) => {
            warn!(error = %e, "apply_otel_settings_from_store: store fetch failed, exporter pinned at last applied state");
            lorica_api::metrics::inc_resolver_apply_failed("otel");
            return;
        }
    };
    drop(s);

    let endpoint = settings
        .otlp_endpoint
        .as_ref()
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty());
    let next = endpoint.map(|ep| OtelSnapshot {
        endpoint: ep,
        protocol: settings.otlp_protocol.clone(),
        service_name: settings.otlp_service_name.clone(),
        sampling_ratio: settings.otlp_sampling_ratio,
    });

    let mut last = slot.lock();
    if *last == next {
        return;
    }

    match (last.as_ref(), next.as_ref()) {
        (_, Some(snapshot)) => {
            let cfg = crate::otel::OtelConfig {
                endpoint: snapshot.endpoint.clone(),
                protocol: crate::otel::OtlpProtocol::from_settings(&snapshot.protocol),
                service_name: snapshot.service_name.clone(),
                sampling_ratio: snapshot.sampling_ratio,
            };
            match crate::otel::init(&cfg) {
                Ok(()) => info!(
                    endpoint = %cfg.endpoint,
                    protocol = cfg.protocol.as_str(),
                    service_name = %cfg.service_name,
                    sampling_ratio = cfg.sampling_ratio,
                    "OpenTelemetry tracing reloaded from settings"
                ),
                Err(e) => {
                    warn!(error = %e, "OpenTelemetry reload failed; previous provider stays live")
                }
            }
        }
        (Some(_), None) => {
            // Endpoint cleared: tear down so dashboard "disable"
            // actually stops emitting spans.
            crate::otel::shutdown();
            info!("OpenTelemetry tracing disabled by settings change");
        }
        (None, None) => {}
    }

    *last = next;
}

#[derive(Clone, PartialEq)]
struct OtelSnapshot {
    endpoint: String,
    protocol: String,
    service_name: String,
    sampling_ratio: f64,
}

/// Story 9.8: (re)install this process's log-export sinks (syslog +
/// OTLP logs) from settings, with the same snapshot-dedup strategy as
/// the OTel exporter: replacing the hub tears down the sink
/// connections, so it only happens when a sink-relevant field
/// actually changed. Runs on every reload via
/// [`apply_per_process_reload_state`] and at boot from each startup
/// path.
pub async fn apply_log_sinks_from_store(store: &Arc<Mutex<ConfigStore>>) {
    use std::sync::OnceLock;

    static LAST_APPLIED: OnceLock<parking_lot::Mutex<Option<LogSinksSnapshot>>> = OnceLock::new();
    let slot = LAST_APPLIED.get_or_init(|| parking_lot::Mutex::new(None));

    let stored = {
        let s = store.lock().await;
        match s.get_global_settings() {
            Ok(settings) => Some(LogSinksSnapshot::from_settings(&settings)),
            Err(e) => {
                warn!(error = %e, "apply_log_sinks_from_store: store fetch failed, sinks pinned at last applied state");
                lorica_api::metrics::inc_resolver_apply_failed("log_sinks");
                None
            }
        }
    };

    let mut last = slot.lock();
    let transition = log_sinks_transition(&mut last, stored);
    let Some(applied) = last.as_ref() else {
        return;
    };
    match transition {
        LogSinksTransition::KeepLastApplied | LogSinksTransition::Unchanged => {}
        LogSinksTransition::Start | LogSinksTransition::Replace => install_log_sinks(applied),
        LogSinksTransition::Stop => {
            install_log_sinks(applied);
            info!("log-export sinks disabled by settings change");
        }
    }
}

/// What [`apply_log_sinks_from_store`] does with one reading of the
/// store, decided by [`log_sinks_transition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogSinksTransition {
    /// The store could not be read; the sinks already installed stay.
    KeepLastApplied,
    /// Nothing to (re)install: the stored configuration is the one in
    /// place, or nothing was ever installed and nothing is configured.
    Unchanged,
    /// No sink was configured and one now is.
    Start,
    /// Sinks were configured and none now is.
    Stop,
    /// Any other change: the hub is torn down and rebuilt.
    Replace,
}

/// Decide what a reading of the store (`None` when it could not be
/// read) does to the sinks, and record it in `last_applied` unless it
/// keeps them. Kept free of the hub and the process-wide slot so the
/// transitions are testable without one test's install bleeding into
/// the next.
fn log_sinks_transition(
    last_applied: &mut Option<LogSinksSnapshot>,
    stored: Option<LogSinksSnapshot>,
) -> LogSinksTransition {
    let Some(next) = stored else {
        return LogSinksTransition::KeepLastApplied;
    };
    let transition = match last_applied.as_ref() {
        Some(last) if *last == next => LogSinksTransition::Unchanged,
        // The common standalone boot with sinks off: nothing installed
        // yet and nothing to install.
        None if next.sinks.is_empty() => LogSinksTransition::Unchanged,
        None => LogSinksTransition::Start,
        Some(last) => match (last.sinks.is_empty(), next.sinks.is_empty()) {
            (true, false) => LogSinksTransition::Start,
            (false, true) => LogSinksTransition::Stop,
            _ => LogSinksTransition::Replace,
        },
    };
    *last_applied = Some(next);
    transition
}

fn install_log_sinks(next: &LogSinksSnapshot) {
    // Installs the lanes whose consumer `log_sinks` owns (syslog). The
    // OTLP consumer lives here, so it registers its own lane below,
    // and only once it is running: a lane that exists before its
    // consumer does is a queue nobody reads (backlog #51).
    lorica_api::log_sinks::install(&next.sinks);
    if next.sinks.otlp {
        let cfg = crate::otel::OtelLogsConfig {
            endpoint: next.otlp_endpoint.clone().unwrap_or_default(),
            protocol: crate::otel::OtlpProtocol::from_settings(&next.otlp_protocol),
            service_name: next.otlp_service_name.clone(),
            auth_header: next.otlp_auth_header.clone(),
            // Part of `next.sinks`, so a flipped toggle is a snapshot
            // change and lands here on the same reload (backlog #50).
            kinds: next.sinks.otlp_kinds,
        };
        match crate::otel::init_logs(&cfg) {
            Ok(()) => info!(
                endpoint = %cfg.endpoint,
                protocol = cfg.protocol.as_str(),
                "OTLP logs sink (re)installed from settings"
            ),
            Err(e) => {
                // Configured and not running: down, never absent, so a
                // lane that never came up does not read as "not
                // configured" (Story 12.9 D-f).
                lorica_api::metrics::set_log_sink_up("otlp", false);
                warn!(error = %e, "OTLP logs sink init failed; no otlp lane is registered")
            }
        }
    } else {
        crate::otel::shutdown_logs();
        lorica_api::metrics::clear_log_sink_up("otlp");
    }
    if let Some(syslog) = &next.sinks.syslog {
        info!(
            endpoint = %syslog.endpoint,
            transport = ?syslog.transport,
            "syslog sink (re)installed from settings"
        );
    }
}

#[derive(Clone, PartialEq)]
struct LogSinksSnapshot {
    sinks: lorica_api::log_sinks::LogSinksConfig,
    otlp_endpoint: Option<String>,
    otlp_protocol: String,
    otlp_service_name: String,
    otlp_auth_header: Option<String>,
}

impl LogSinksSnapshot {
    fn from_settings(settings: &lorica_config::models::GlobalSettings) -> Self {
        // The OTLP exporter fields feed the logs exporter, so they are
        // part of the change detection alongside the sink fields carried
        // by `LogSinksConfig` itself.
        LogSinksSnapshot {
            sinks: lorica_api::log_sinks::LogSinksConfig::from_settings(
                settings,
                cfg!(feature = "otel"),
            ),
            otlp_endpoint: settings
                .otlp_endpoint
                .as_ref()
                .map(|e| e.trim().to_string())
                .filter(|e| !e.is_empty()),
            otlp_protocol: settings.otlp_protocol.clone(),
            otlp_service_name: settings.otlp_service_name.clone(),
            otlp_auth_header: settings.otlp_logs_auth_header.clone(),
        }
    }
}

/// Story 8.10 AC #8. Emit a single operator-facing notice, once per
/// process, listing routes that still carry the legacy `rate_limit_rps`
/// fields without a structured `rate_limit` block. The unified limiter
/// keeps enforcing these via a compatibility shim, so this is advisory
/// only: no database row is written and operators are encouraged (not
/// forced) to migrate to the richer `rate_limit` struct. The
/// `std::sync::Once` guard keeps it to the first config build of the
/// process (`build_proxy_config_inner` also runs on every hot reload).
fn log_legacy_rate_limit_migration_notice(routes: &[lorica_config::models::Route]) {
    static NOTICE: std::sync::Once = std::sync::Once::new();
    NOTICE.call_once(|| {
        let legacy: Vec<&str> = routes
            .iter()
            .filter(|r| r.rate_limit_rps.is_some() && r.rate_limit.is_none())
            .map(|r| r.hostname.as_str())
            .collect();
        if !legacy.is_empty() {
            tracing::warn!(
                count = legacy.len(),
                routes = %legacy.join(", "),
                "routes still use the legacy rate_limit_rps field; they keep working via the \
                 compatibility shim, but migrating them to the structured rate_limit block is \
                 recommended (Story 8.10)"
            );
        }
    });
}

async fn build_proxy_config_inner(
    store: &Arc<Mutex<ConfigStore>>,
    proxy_config: &Arc<ArcSwap<ProxyConfig>>,
    installed_mtls_fingerprint: Option<&parking_lot::Mutex<Option<String>>>,
) -> Result<PreparedReload, Box<dyn std::error::Error + Send + Sync>> {
    let store = store.lock().await;

    let mut routes = store.list_routes()?;
    log_legacy_rate_limit_migration_notice(&routes);
    let backends = store.list_backends()?;
    let certificates = store.list_certificates()?;
    // Story 10.4 AC #4. Between the reads above and the snapshot below,
    // under the same lock, so the certificate an `auto` environment is
    // rebound to is one of the `certificates` this snapshot carries.
    reresolve_environment_certificates(&store, &mut routes, &certificates);
    let route_backends = store.list_route_backends()?;
    let settings = store.get_global_settings().ok();
    let custom_presets = settings
        .as_ref()
        .map(|s| s.custom_security_presets.clone())
        .unwrap_or_default();
    let max_global_connections = settings
        .as_ref()
        .map(|s| s.max_global_connections.max(0) as u32)
        .unwrap_or(0);
    let flood_threshold_rps = settings
        .as_ref()
        .map(|s| s.flood_threshold_rps.max(0) as u32)
        .unwrap_or(0);
    let flood_strict_rps = settings.as_ref().map(|s| s.flood_strict_rps).unwrap_or(0);
    // The API bounds it to 1..=3600; an import or a replicated blob is not
    // checked against that bound. 0 must not reach the proxy as "no bound",
    // and a value past the ceiling is read as the ceiling.
    let header_timeout_s = match settings.as_ref().map(|s| s.header_timeout_s) {
        None | Some(0) => lorica_config::models::DEFAULT_HEADER_TIMEOUT_S,
        Some(seconds) => seconds.min(lorica_config::models::MAX_HEADER_TIMEOUT_S),
    };
    // The API refuses 0; an import or a replicated blob is not checked
    // against that bound, and 0 must not reach the proxy as "no limit".
    let downstream_idle_timeout_s = settings
        .as_ref()
        .map(|s| s.downstream_idle_timeout_s)
        .filter(|s| *s > 0)
        .unwrap_or(lorica_config::models::DEFAULT_DOWNSTREAM_IDLE_TIMEOUT_S);
    // An unreadable settings row falls back to the model's defaults, the
    // values a fresh install stores, so the ban policy cannot differ from
    // the one the dashboard shows for an untouched node.
    let ban_settings = settings.clone().unwrap_or_default();
    let waf_ban_threshold = ban_settings.waf_ban_threshold.max(0) as u32;
    let waf_ban_duration_s = ban_settings.waf_ban_duration_s.max(0) as u32;
    let trusted_proxies = settings
        .as_ref()
        .map(|s| s.trusted_proxies.clone())
        .unwrap_or_default();
    let waf_whitelist_ips = settings
        .as_ref()
        .map(|s| s.waf_whitelist_ips.clone())
        .unwrap_or_default();
    let connection_allow_cidrs = settings
        .as_ref()
        .map(|s| s.connection_allow_cidrs.clone())
        .unwrap_or_default();
    let connection_deny_cidrs = settings
        .as_ref()
        .map(|s| s.connection_deny_cidrs.clone())
        .unwrap_or_default();
    let connection_limits_per_ip = settings
        .as_ref()
        .and_then(|s| s.connection_limits_per_ip)
        .filter(|v| *v > 0);
    let proxy_protocol = settings.as_ref().map(ProxyProtocolSettings::from_global);
    // Story 8.2 AC #3 / #11. Plumbed at config-load time so the
    // filter-chain helpers read a stable snapshot, no SettingsStore
    // lookup on the hot path.
    let ai_bot_treat_spoofed_as = settings
        .as_ref()
        .map(|s| s.ai_bot_treat_spoofed_as)
        .unwrap_or_default();
    let ai_bot_inject_headers = settings
        .as_ref()
        .map(|s| s.ai_bot_inject_headers)
        .unwrap_or(true);

    // Story 10.1. Read with the rest of the snapshot, under the same
    // store lock, so the compiled rules a request sees belong to the
    // same configuration generation as the routes it matched. A store
    // read that fails leaves the node with no capture rules rather than
    // failing the reload: capture is a diagnostic, and the snapshot
    // being built also carries routes, backends and certificates.
    let capture_rules = store.list_capture_rules().unwrap_or_else(|e| {
        tracing::warn!(error = %e, "capture rules unreadable, this snapshot captures nothing");
        Vec::new()
    });

    let links: Vec<(String, String)> = route_backends
        .into_iter()
        .map(|rb| (rb.route_id, rb.backend_id))
        .collect();

    // The fingerprint the drift check below compares with the startup
    // one. Taken over the stored routes, as startup takes it to build
    // the listener's union: disabled routes count there, and each route
    // counts once. The snapshot's index would skip the disabled ones and
    // the wildcards and repeat a route under each alias, so a route with
    // either would read as drift on every reload.
    let current_mtls_fingerprint =
        installed_mtls_fingerprint.map(|_| crate::mtls::compute_ca_fingerprint(&routes));

    let mut new_config = ProxyConfig::from_store(
        routes,
        backends,
        certificates,
        links,
        crate::proxy_wiring::ProxyConfigGlobals {
            custom_security_presets: custom_presets,
            max_global_connections,
            flood_threshold_rps,
            flood_strict_rps,
            header_timeout_s,
            downstream_idle_timeout_s,
            waf_ban_threshold,
            waf_ban_duration_s,
            trusted_proxy_cidrs: trusted_proxies,
            waf_whitelist_cidrs: waf_whitelist_ips,
            ai_bot_treat_spoofed_as,
            ai_bot_inject_headers,
            bot_stash_max_entries: settings
                .as_ref()
                .map(|s| s.bot_stash_max_entries)
                .unwrap_or(10_000),
            bot_stash_per_prefix_max: settings
                .as_ref()
                .map(|s| s.bot_stash_per_prefix_max)
                .unwrap_or(100),
            mirror_max_concurrent_per_route: settings
                .as_ref()
                .map(|s| s.mirror_max_concurrent_per_route)
                .unwrap_or(32),
            mirror_max_concurrent_global: settings
                .as_ref()
                .map(|s| s.mirror_max_concurrent_global)
                .unwrap_or(4096),
            capture_rules,
            // Story 10.6 AC #7. A store that did not answer leaves the
            // process-wide WAF scan budget on its built-in default
            // rather than on zero, which would skip every body scan on
            // the node.
            waf_body_scan_max_inflight_bytes: settings
                .as_ref()
                .map(|s| s.waf_body_scan_max_inflight_bytes)
                .unwrap_or(0),
        },
    );

    // Preserve round-robin counters from the old config to avoid
    // resetting load distribution on every config reload. Entries are
    // now stored as `Arc<RouteEntry>` (shared across hostname +
    // aliases), so we rebuild the inner struct with the preserved
    // wrr_state once per route_id and then replace every Arc slot
    // pointing at that route.
    let old_config = proxy_config.load();
    let mut rebuilt: std::collections::HashMap<String, Arc<crate::proxy_wiring::RouteEntry>> =
        std::collections::HashMap::new();
    for entries in new_config.routes_by_host.values() {
        for entry in entries {
            if rebuilt.contains_key(&entry.route.id) {
                continue;
            }
            let key = lorica_config::route_selection::canonical_hostname(&entry.route.hostname);
            if let Some(old_entries) = old_config.routes_by_host.get(key.as_ref()) {
                if let Some(old_entry) = old_entries.iter().find(|e| e.route.id == entry.route.id) {
                    let mut new_inner = (**entry).clone();
                    new_inner.wrr_state = Arc::clone(&old_entry.wrr_state);
                    rebuilt.insert(entry.route.id.clone(), Arc::new(new_inner));
                }
            }
        }
    }
    for entries in new_config.routes_by_host.values_mut() {
        for slot in entries.iter_mut() {
            if let Some(new_arc) = rebuilt.get(&slot.route.id) {
                *slot = Arc::clone(new_arc);
            }
        }
    }

    let route_count: usize = new_config.routes_by_host.values().map(|v| v.len()).sum();
    info!(routes = route_count, "proxy configuration reloaded");

    // mTLS CA bundle drift detection: rustls `ServerConfig` is
    // immutable after the listener is built, so an edit to a route's
    // `mtls.ca_cert_pem` reaches the per-route check (the new snapshot
    // builds new route verifiers) but not the listener's union until
    // the process is restarted. We detect drift in Prepare so the
    // log lands once per reload (rather than twice if both Prepare
    // and Commit emit it); the actual warn! is deferred to
    // `commit_prepared_reload` so it only fires if the commit
    // succeeds.
    let mtls_fingerprint_drift = installed_mtls_fingerprint
        .zip(current_mtls_fingerprint)
        .and_then(|(slot, current_fp)| {
            let installed_fp = slot.lock().clone();
            (installed_fp != current_fp).then_some((installed_fp, current_fp))
        });

    Ok(PreparedReload {
        config: new_config,
        connection_allow_cidrs,
        connection_deny_cidrs,
        connection_limits_per_ip,
        proxy_protocol,
        mtls_fingerprint_drift,
    })
}

/// Per-process serialisation guard for `reload_cert_resolver`. Each
/// call reads the certificate table, then publishes what it read. Two
/// calls back to back (the supervisor's two-phase coordinator firing
/// Commit RPCs for two consecutive generations) must publish in the
/// order they read, or the resolver is left on the OLDER database
/// state. Audit L-16 ; serialising at the per-process level is the
/// simplest correct fix.
static CERT_RESOLVER_RELOAD_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Process-wide nudge from [`reload_cert_resolver`] to the background
/// `ocsp_refresh_loop` (Story 8.5). A reload loads a certificate it did
/// not serve before without an OCSP staple (one it loads again keeps its
/// own); firing this after the swap lets the loop staple the new ones
/// within a few seconds instead of waiting for its next periodic tick.
static OCSP_REFRESH_NOTIFY: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Handle to the OCSP-refresh nudge. The background loop awaits
/// [`tokio::sync::Notify::notified`] on it alongside its periodic timer.
pub fn ocsp_refresh_notify() -> &'static tokio::sync::Notify {
    &OCSP_REFRESH_NOTIFY
}

/// Turn certificate rows into resolver input, holding back the ones
/// that have no private key yet and publishing how many there are
/// (Story 9.5 decision D12).
///
/// A row with a chain and no key is what a follower holds between
/// receiving a configuration that announces a certificate and
/// receiving the key on the distribution channel. Feeding it to the
/// resolver would count it as an invalid bundle, which is the alert
/// for a BROKEN certificate; the two need opposite responses, so the
/// keyless ones are counted on their own gauge and left out.
///
/// Shared by the three places that load certificates into a resolver
/// (reload, single-process boot, worker boot) so the gauge cannot
/// disagree with itself across process modes.
pub fn cert_data_for_resolver(certs: &[lorica_config::models::Certificate]) -> Vec<CertData> {
    let (with_key, awaiting): (Vec<_>, Vec<_>) = certs.iter().partition(|c| !c.key_pem.is_empty());
    lorica_api::metrics::set_certificates_awaiting_key(awaiting.len());
    if !awaiting.is_empty() {
        let domains: Vec<&str> = awaiting.iter().map(|c| c.domain.as_str()).collect();
        info!(
            count = awaiting.len(),
            ?domains,
            "certificates held back from the resolver: no private key yet \
             (a follower gets one on the distribution channel)"
        );
    }
    with_key
        .into_iter()
        .map(|c| CertData {
            domain: c.domain.clone(),
            san_domains: c.san_domains.clone(),
            cert_pem: c.cert_pem.clone(),
            key_pem: c.key_pem.clone(),
            not_after_epoch: c.not_after.timestamp(),
            // OCSP is fetched out of band by the background refresh
            // loop, never on this path.
            ocsp_response: None,
        })
        .collect()
}

/// The ids of the certificates the TLS certificate resolver serves: each
/// route's `certificate_id` and each terminating stream's
/// `tls_terminate.certificate_ids`, since such a stream answers from
/// that resolver (Story 12.4 D-f). A stream's upstream client
/// certificate is presented, never served: the stream table carries it,
/// not the resolver.
///
/// The reload, both boot loaders and the OCSP refresh loop all read this
/// one set, so the loop staples every certificate a handshake can be
/// answered with, a certificate only a stream names included.
pub fn served_certificate_ids(
    store: &ConfigStore,
) -> lorica_config::Result<std::collections::HashSet<String>> {
    let mut ids: std::collections::HashSet<String> = store
        .list_routes()?
        .into_iter()
        .filter_map(|route| route.certificate_id)
        .collect();
    ids.extend(
        store
            .list_streams()?
            .into_iter()
            .filter_map(|stream| stream.tls_terminate)
            .flat_map(|terminate| terminate.certificate_ids),
    );
    Ok(ids)
}

/// The certificates the resolver serves ([`served_certificate_ids`]),
/// private keys included.
pub fn served_certificates(
    store: &ConfigStore,
) -> lorica_config::Result<Vec<lorica_config::models::Certificate>> {
    let served: std::collections::HashSet<String> = served_certificate_ids(store)?;
    Ok(store
        .list_certificates()?
        .into_iter()
        .filter(|certificate| served.contains(&certificate.id))
        .collect())
}

/// The certificates the resolver serves ([`served_certificate_ids`]),
/// with `key_pem` left empty: what the OCSP refresh loop reads, which
/// needs no key and must not decrypt one under the config lock.
pub fn served_certificates_without_private_keys(
    store: &ConfigStore,
) -> lorica_config::Result<Vec<lorica_config::models::Certificate>> {
    let served: std::collections::HashSet<String> = served_certificate_ids(store)?;
    Ok(store
        .list_certificates_without_private_keys()?
        .into_iter()
        .filter(|certificate| served.contains(&certificate.id))
        .collect())
}

/// Reload the TLS certificate resolver from the database, with the
/// certificates it serves ([`served_certificates`]).
/// Called alongside `reload_proxy_config` when certificates change.
pub async fn reload_cert_resolver(
    store: &Arc<Mutex<ConfigStore>>,
    cert_resolver: &Arc<CertResolver>,
) {
    // Serialise concurrent invocations so two back-to-back commits
    // cannot publish out of order and leave the older db state on top
    // of the newer (audit L-16). Lock is per-process ; held for the
    // whole reload (SQLite read + arc-swap) so the next caller sees a
    // complete predecessor.
    let _reload_guard = CERT_RESOLVER_RELOAD_LOCK.lock().await;

    let s = store.lock().await;
    // Build cert bodies only - no OCSP fetch on the reload critical
    // path (Story 8.5 AC #3). Stapling used to run a 10 s-per-responder
    // parallel fetch here, so a slow OCSP responder delayed the TLS
    // listener from serving a freshly installed cert by up to 10 s. The
    // staples are now attached by the background `ocsp_refresh_loop`,
    // nudged via `OCSP_REFRESH_NOTIFY` right after this swap (typically
    // stapled within a few seconds). Drop the store lock before the
    // (now purely CPU) key parsing in `reload`.
    let active_certs = match served_certificates(&s) {
        Ok(certs) => certs,
        Err(e) => {
            lorica_api::metrics::inc_cert_resolver_reload("fail");
            warn!(error = %e, "failed to list the served certificates for resolver reload");
            return;
        }
    };
    drop(s);

    let cert_data = cert_data_for_resolver(&active_certs);

    match cert_resolver.reload(cert_data) {
        Ok(stats) => {
            lorica_api::metrics::inc_cert_resolver_reload("ok");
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
                "TLS certificate resolver reloaded (OCSP staples deferred to background refresh)"
            );
            // Nudge the background OCSP loop so the fresh certs get
            // stapled promptly instead of at the next periodic tick.
            OCSP_REFRESH_NOTIFY.notify_one();
        }
        Err(e) => {
            lorica_api::metrics::inc_cert_resolver_reload("fail");
            warn!(error = %e, "failed to reload TLS certificate resolver");
        }
    }
}

#[cfg(test)]
mod auto_updater_stop_tests {
    use super::stop_updater;

    #[tokio::test]
    async fn a_stopped_updater_slot_is_emptied_and_its_task_aborted() {
        let slot = parking_lot::Mutex::new(Some(tokio::spawn(std::future::pending::<()>())));
        let probe = slot
            .lock()
            .as_ref()
            .map(tokio::task::JoinHandle::abort_handle)
            .expect("a running updater");

        stop_updater(&slot, "geoip");

        assert!(slot.lock().is_none());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !probe.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the updater task is aborted");
    }
}

#[cfg(test)]
mod log_level_tests {
    use tracing_subscriber::layer::SubscriberExt;

    use super::{apply_log_level, reloadable_log_filter};

    #[test]
    fn a_stored_level_replaces_the_filter_the_process_started_with() {
        let (layer, reload) =
            reloadable_log_filter(tracing_subscriber::EnvFilter::new("info"), false);
        let subscriber = tracing_subscriber::Registry::default().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            assert!(!tracing::enabled!(tracing::Level::DEBUG));
            reload("debug").expect("a level name is a filter");
            assert!(tracing::enabled!(tracing::Level::DEBUG));
            reload("warn").expect("a level name is a filter");
            assert!(!tracing::enabled!(tracing::Level::INFO));
        });
    }

    #[test]
    fn a_filter_rust_log_built_is_not_replaced() {
        let (_layer, reload) =
            reloadable_log_filter(tracing_subscriber::EnvFilter::new("lorica=trace"), true);
        let refused = reload("info").expect_err("RUST_LOG pins the filter");
        assert!(refused.contains("RUST_LOG"), "{refused}");
    }

    #[test]
    fn a_level_is_applied_once_per_change_and_a_refusal_is_not_retried() {
        let applied = std::cell::RefCell::new(Vec::new());
        let reload = |level: &str| {
            applied.borrow_mut().push(level.to_string());
            Ok(())
        };
        let mut last = None;
        assert_eq!(apply_log_level("info", &mut last, &reload), Some(Ok(())));
        assert_eq!(apply_log_level("info", &mut last, &reload), None);
        assert_eq!(apply_log_level("debug", &mut last, &reload), Some(Ok(())));
        assert_eq!(*applied.borrow(), vec!["info", "debug"]);

        let refuse = |_: &str| Err("pinned".to_string());
        let mut last = None;
        assert!(matches!(
            apply_log_level("debug", &mut last, &refuse),
            Some(Err(_))
        ));
        assert_eq!(apply_log_level("debug", &mut last, &refuse), None);
    }
}

#[cfg(test)]
mod log_sinks_transition_tests {
    //! Backlog #53 (b): the decision `apply_log_sinks_from_store` takes
    //! on each reload, without the process-wide slot or the sink hub.

    use lorica_config::models::GlobalSettings;

    use super::{log_sinks_transition, LogSinksSnapshot, LogSinksTransition};

    fn syslog_to(endpoint: &str) -> LogSinksSnapshot {
        let settings = GlobalSettings {
            syslog_endpoint: Some(endpoint.to_string()),
            syslog_transport: "udp".to_string(),
            ..GlobalSettings::default()
        };
        LogSinksSnapshot::from_settings(&settings)
    }

    fn sinks_off() -> LogSinksSnapshot {
        LogSinksSnapshot::from_settings(&GlobalSettings::default())
    }

    #[test]
    fn a_boot_with_sinks_off_installs_nothing_and_records_the_state() {
        let mut last = None;
        assert_eq!(
            log_sinks_transition(&mut last, Some(sinks_off())),
            LogSinksTransition::Unchanged
        );
        assert!(last.is_some_and(|l: LogSinksSnapshot| l.sinks.is_empty()));
    }

    #[test]
    fn the_same_configuration_twice_is_a_no_op() {
        let mut last = None;
        assert_eq!(
            log_sinks_transition(&mut last, Some(syslog_to("host01:514"))),
            LogSinksTransition::Start
        );
        assert_eq!(
            log_sinks_transition(&mut last, Some(syslog_to("host01:514"))),
            LogSinksTransition::Unchanged
        );
    }

    #[test]
    fn enabling_a_sink_from_disabled_starts_it() {
        let mut last = Some(sinks_off());
        assert_eq!(
            log_sinks_transition(&mut last, Some(syslog_to("host01:514"))),
            LogSinksTransition::Start
        );
        assert!(last.is_some_and(|l| l.sinks.syslog.is_some()));
    }

    #[test]
    fn disabling_every_sink_from_enabled_stops_them() {
        let mut last = Some(syslog_to("host01:514"));
        assert_eq!(
            log_sinks_transition(&mut last, Some(sinks_off())),
            LogSinksTransition::Stop
        );
        assert!(last.is_some_and(|l| l.sinks.is_empty()));
    }

    #[test]
    fn a_changed_target_replaces_the_sinks() {
        let mut last = Some(syslog_to("host01:514"));
        assert_eq!(
            log_sinks_transition(&mut last, Some(syslog_to("host02:514"))),
            LogSinksTransition::Replace
        );
        assert!(last.is_some_and(|l| l.sinks.syslog.is_some_and(|s| s.endpoint == "host02:514")));
    }

    #[test]
    fn a_changed_otlp_exporter_field_replaces_even_with_sinks_off() {
        let mut last = Some(sinks_off());
        let settings = GlobalSettings {
            otlp_service_name: "edge-01".to_string(),
            ..GlobalSettings::default()
        };
        assert_eq!(
            log_sinks_transition(&mut last, Some(LogSinksSnapshot::from_settings(&settings))),
            LogSinksTransition::Replace
        );
    }

    #[test]
    fn a_store_fetch_failure_keeps_the_last_applied_state() {
        let mut last = Some(syslog_to("host01:514"));
        assert_eq!(
            log_sinks_transition(&mut last, None),
            LogSinksTransition::KeepLastApplied
        );
        assert!(last.as_ref().is_some_and(|l| l
            .sinks
            .syslog
            .as_ref()
            .is_some_and(|s| s.endpoint == "host01:514")));
        // The next good reading is compared against what is still
        // installed, not against the failed one.
        assert_eq!(
            log_sinks_transition(&mut last, Some(syslog_to("host01:514"))),
            LogSinksTransition::Unchanged
        );

        let mut never_applied = None;
        assert_eq!(
            log_sinks_transition(&mut never_applied, None),
            LogSinksTransition::KeepLastApplied
        );
        assert!(never_applied.is_none());
    }
}

#[cfg(test)]
mod bot_secret_hex_tests {
    use super::{
        apply_bot_secret, encode_bot_secret_hex, parse_bot_secret_hex, BotSecretRole, ConfigStore,
    };
    use serial_test::serial;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    async fn store_holding(hex: &str) -> Arc<Mutex<ConfigStore>> {
        let store = ConfigStore::open_in_memory().expect("test setup: config store");
        let mut settings = store.get_global_settings().expect("test setup: settings");
        settings.bot_hmac_secret_hex = hex.to_string();
        store
            .update_global_settings(&settings)
            .expect("test setup: store the hex");
        Arc::new(Mutex::new(store))
    }

    async fn stored_hex(store: &Mutex<ConfigStore>) -> String {
        store
            .lock()
            .await
            .get_global_settings()
            .expect("settings")
            .bot_hmac_secret_hex
    }

    /// A worker that finds the row cleared (an import) or garbled stores
    /// nothing: only the supervisor writes the secret every worker reads.
    #[tokio::test]
    #[serial(verdict_cache)]
    async fn a_worker_never_stores_a_secret_of_its_own() {
        for hex in ["", "not-hex"] {
            let store = store_holding(hex).await;
            apply_bot_secret(&store, BotSecretRole::ReadsStored).await;
            assert_eq!(stored_hex(&store).await, hex, "{hex:?}");
        }
    }

    /// The settling process replaces a cleared or garbled row with a
    /// valid secret, and keeps a valid one as it is.
    #[tokio::test]
    #[serial(verdict_cache)]
    async fn the_settling_process_stores_a_secret_when_the_row_has_none() {
        for hex in ["", "not-hex"] {
            let store = store_holding(hex).await;
            apply_bot_secret(&store, BotSecretRole::Settles).await;
            let settled = stored_hex(&store).await;
            assert!(
                parse_bot_secret_hex(&settled).is_some(),
                "{hex:?}: {settled:?}"
            );
        }
        let valid = encode_bot_secret_hex(&[0x5a; 32]);
        let store = store_holding(&valid).await;
        apply_bot_secret(&store, BotSecretRole::Settles).await;
        assert_eq!(stored_hex(&store).await, valid);
    }

    /// A cached cookie is accepted without being verified again, so the
    /// cookies of a secret an operator rotated away stayed good until
    /// they expired.
    #[tokio::test]
    #[serial(verdict_cache)]
    async fn a_changed_secret_forgets_the_verdicts_of_the_former_one() {
        let prefix = lorica_challenge::IpPrefix::from_ip("192.0.2.10".parse().expect("literal"));
        let cached = || crate::bot::cache_check("r", &prefix, "cookie", 1_900_000_000).is_some();
        let first = store_holding(&encode_bot_secret_hex(&[0x11; 32])).await;
        apply_bot_secret(&first, BotSecretRole::ReadsStored).await;
        crate::bot::cache_insert("r", &prefix, "cookie", 2_000_000_000);

        apply_bot_secret(&first, BotSecretRole::ReadsStored).await;
        assert!(cached(), "an unchanged secret keeps them");

        let rotated = store_holding(&encode_bot_secret_hex(&[0x22; 32])).await;
        apply_bot_secret(&rotated, BotSecretRole::ReadsStored).await;
        assert!(!cached(), "a changed one drops them");
    }

    #[test]
    fn round_trip_preserves_bytes() {
        let bytes = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4,
            0xc3, 0xd2, 0xe1, 0xf0,
        ];
        let hex = encode_bot_secret_hex(&bytes);
        assert_eq!(hex.len(), 64);
        let decoded = parse_bot_secret_hex(&hex).expect("round-trip must decode");
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn encode_is_lowercase() {
        let bytes = [0xABu8; 32];
        let hex = encode_bot_secret_hex(&bytes);
        assert!(
            hex.chars().all(|c| !c.is_ascii_uppercase()),
            "encoded hex must be lowercase: {hex}"
        );
    }

    #[test]
    fn parse_accepts_uppercase_and_mixed_case_hex() {
        // Operator-hand-edited DB rows might mix case; the decoder
        // must be tolerant there even though the encoder emits lower.
        let upper = "A".repeat(64);
        let decoded = parse_bot_secret_hex(&upper).expect("uppercase must decode");
        assert_eq!(decoded, [0xAAu8; 32]);

        let mixed = "aAbBcCdDeEfF0011".repeat(4);
        assert_eq!(mixed.len(), 64);
        parse_bot_secret_hex(&mixed).expect("mixed-case must decode");
    }

    #[test]
    fn parse_trims_surrounding_whitespace() {
        // Hex copied from the dashboard form field often carries a
        // trailing newline - the helper strips it.
        let hex = format!("  {}\n", "0".repeat(64));
        parse_bot_secret_hex(&hex).expect("trimmed hex must decode");
    }

    #[test]
    fn parse_rejects_wrong_length() {
        assert!(parse_bot_secret_hex("").is_none());
        assert!(parse_bot_secret_hex(&"0".repeat(63)).is_none());
        assert!(parse_bot_secret_hex(&"0".repeat(65)).is_none());
    }

    #[test]
    fn parse_rejects_non_hex_characters() {
        let mut bad = "0".repeat(63);
        bad.push('z');
        assert!(parse_bot_secret_hex(&bad).is_none());
    }
}

#[cfg(test)]
mod environment_certificate_tests {
    //! Story 10.4 AC #4, through the real snapshot build.

    use std::sync::Arc;

    use arc_swap::ArcSwap;
    use chrono::{DateTime, Utc};
    use lorica_config::models::{
        AutomationEnvironment, Certificate, CertificateMode, EnvironmentOwner, LoadBalancing,
        OwnerKind, Route, WafMode,
    };
    use lorica_config::ConfigStore;
    use tokio::sync::Mutex;

    use super::{
        build_proxy_config, register_supervisor_reload_trigger, SUPERVISOR_RELOAD_TRIGGER,
    };
    use crate::proxy_wiring::{ProxyConfig, ProxyConfigGlobals};

    /// The reload trigger is a process-wide singleton and both tests
    /// below read its counter, so they take turns.
    static TRIGGER_TEST_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    const HOSTNAME: &str = "pr-42.review.example.com";

    fn at(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339)
            .expect("test setup: valid timestamp")
            .with_timezone(&Utc)
    }

    pub(super) fn certificate(id: &str, domain: &str, not_after: &str) -> Certificate {
        Certificate {
            id: id.to_string(),
            domain: domain.to_string(),
            san_domains: Vec::new(),
            fingerprint: format!("fp-{id}"),
            cert_pem: "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----".to_string(),
            key_pem: "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----".to_string(),
            issuer: "test".to_string(),
            not_before: at("2026-01-01T00:00:00Z"),
            not_after: at(not_after),
            is_acme: false,
            acme_auto_renew: false,
            created_at: at("2026-01-01T00:00:00Z"),
            acme_method: None,
            acme_dns_provider_id: None,
            adcs_authority_id: None,
            adcs_template: None,
            adcs_template_oid: None,
            adcs_request_id: None,
            acme_contact_email: None,
            issuer_cert_pem: None,
        }
    }

    pub(super) fn route(id: &str, certificate_id: &str) -> Route {
        let now = at("2026-01-01T00:00:00Z");
        Route {
            id: id.to_string(),
            hostname: HOSTNAME.to_string(),
            path_prefix: "/".to_string(),
            certificate_id: Some(certificate_id.to_string()),
            load_balancing: LoadBalancing::RoundRobin,
            waf_enabled: false,
            waf_mode: WafMode::Detection,
            enabled: true,
            force_https: false,
            redirect_hostname: None,
            redirect_to: None,
            hostname_aliases: Vec::new(),
            proxy_headers: std::collections::HashMap::new(),
            response_headers: std::collections::HashMap::new(),
            security_headers: "moderate".to_string(),
            connect_timeout_s: 5,
            read_timeout_s: 60,
            send_timeout_s: 60,
            strip_path_prefix: None,
            add_path_prefix: None,
            path_rewrite_pattern: None,
            path_rewrite_replacement: None,
            access_log_enabled: true,
            proxy_headers_remove: Vec::new(),
            response_headers_remove: Vec::new(),
            max_request_body_bytes: None,
            websocket_enabled: true,
            rate_limit_rps: None,
            rate_limit_burst: None,
            ip_allowlist: Vec::new(),
            ip_denylist: Vec::new(),
            cors_allowed_origins: Vec::new(),
            cors_allowed_methods: Vec::new(),
            cors_max_age_s: None,
            compression_enabled: false,
            compression_encodings: lorica_config::models::default_compression_encodings(),
            compression_gzip_level: lorica_config::models::DEFAULT_COMPRESSION_LEVEL,
            compression_brotli_level: lorica_config::models::DEFAULT_COMPRESSION_LEVEL,
            compression_zstd_level: lorica_config::models::DEFAULT_COMPRESSION_LEVEL,
            retry_attempts: None,
            cache_enabled: false,
            cache_ttl_s: 300,
            cache_max_bytes: 52_428_800,
            max_connections: None,
            slowloris_threshold_ms: 5_000,
            auto_ban_threshold: None,
            auto_ban_duration_s: 3_600,
            path_rules: Vec::new(),
            return_status: None,
            sticky_session: false,
            basic_auth_username: None,
            basic_auth_password_hash: None,
            stale_while_revalidate_s: 10,
            stale_if_error_s: 60,
            retry_on_methods: Vec::new(),
            maintenance_mode: false,
            error_page_html: None,
            cache_vary_headers: Vec::new(),
            header_rules: Vec::new(),
            traffic_splits: Vec::new(),
            forward_auth: None,
            mirror: None,
            response_rewrite: None,
            mtls: None,
            rate_limit: None,
            geoip: None,
            bot_protection: None,
            group_name: "automation:pr-42".to_string(),
            node_selector: Vec::new(),
            ai_bot_policy: None,
            ai_bot_spoofed_fallback: None,
            serve_robots_txt: false,
            case_insensitive_paths: false,
            managed_by: Some(lorica_config::models::ManagedBy::Automation {
                environment: "pr-42".to_string(),
            }),
            waf_body_scan_max_bytes: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn environment(route_id: &str) -> AutomationEnvironment {
        let now = at("2026-01-01T00:00:00Z");
        AutomationEnvironment {
            name: "pr-42".to_string(),
            route_id: route_id.to_string(),
            owner: EnvironmentOwner {
                kind: OwnerKind::StaticToken,
                principal: "acme-ci".to_string(),
            },
            certificate_mode: CertificateMode::Auto,
            labels: std::collections::BTreeMap::new(),
            expires_at: now + chrono::Duration::hours(1),
            created_at: now,
            updated_at: now,
            last_pipeline: None,
            pipeline: None,
        }
    }

    /// A store holding one `auto` environment bound to certificate
    /// `wild-a`.
    fn seeded_store() -> Arc<Mutex<ConfigStore>> {
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        store
            .create_certificate(&certificate(
                "wild-a",
                "*.review.example.com",
                "2027-01-01T00:00:00Z",
            ))
            .expect("test setup: certificate");
        store
            .create_route(&route("route-1", "wild-a"))
            .expect("test setup: route");
        store
            .upsert_automation_environment(&environment("route-1"))
            .expect("test setup: environment");
        Arc::new(Mutex::new(store))
    }

    fn empty_proxy_config() -> Arc<ArcSwap<ProxyConfig>> {
        Arc::new(ArcSwap::from_pointee(ProxyConfig::from_store(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            ProxyConfigGlobals::default(),
        )))
    }

    /// The trigger's current counter. Registering is a no-op once set,
    /// so every test reads the same channel.
    fn trigger_value() -> u64 {
        let (tx, _rx) = tokio::sync::watch::channel(0u64);
        register_supervisor_reload_trigger(tx);
        *SUPERVISOR_RELOAD_TRIGGER
            .get()
            .expect("the trigger was just registered")
            .borrow()
    }

    fn stored_certificate_id(store: &ConfigStore, route_id: &str) -> Option<String> {
        store
            .get_route(route_id)
            .expect("route read")
            .expect("the route exists")
            .certificate_id
    }

    #[tokio::test]
    async fn an_auto_environment_is_rebound_when_a_newer_certificate_appears_at_snapshot_build() {
        let _serial = TRIGGER_TEST_GUARD.lock().await;
        let store = seeded_store();
        let proxy_config = empty_proxy_config();

        // Replacing the wildcard with a NEW id, not renewing in place.
        store
            .lock()
            .await
            .create_certificate(&certificate(
                "wild-b",
                "*.review.example.com",
                "2028-01-01T00:00:00Z",
            ))
            .expect("test setup: second certificate");

        let before = trigger_value();
        let prepared = build_proxy_config(&store, &proxy_config, None)
            .await
            .expect("the snapshot builds");

        // The snapshot carries the new certificate...
        let entry = &prepared.config.routes_by_host[HOSTNAME][0];
        assert_eq!(
            entry.certificate.as_ref().map(|c| c.id.as_str()),
            Some("wild-b")
        );
        // ...and so does the row a follower would receive.
        assert_eq!(
            stored_certificate_id(&*store.lock().await, "route-1").as_deref(),
            Some("wild-b")
        );
        assert_eq!(
            trigger_value(),
            before + 1,
            "a rewrite owes the fleet one more round"
        );

        // The next build has nothing to change and does not bump again.
        build_proxy_config(&store, &proxy_config, None)
            .await
            .expect("the second snapshot builds");
        assert_eq!(trigger_value(), before + 1);
    }

    /// Collects the `environment` field of every WARN event.
    #[derive(Default)]
    struct WarnedEnvironments(std::sync::Mutex<Vec<String>>);

    struct EnvironmentFieldVisitor(Option<String>);

    impl tracing::field::Visit for EnvironmentFieldVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "environment" {
                self.0 = Some(format!("{value:?}"));
            }
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "environment" {
                self.0 = Some(value.to_string());
            }
        }
    }

    struct WarnTapLayer(Arc<WarnedEnvironments>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarnTapLayer {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() != tracing::Level::WARN {
                return;
            }
            let mut visitor = EnvironmentFieldVisitor(None);
            event.record(&mut visitor);
            if let Some(environment) = visitor.0 {
                self.0 .0.lock().expect("tap lock").push(environment);
            }
        }
    }

    #[tokio::test]
    async fn no_covering_certificate_keeps_the_last_id_and_warns() {
        use tracing_subscriber::layer::SubscriberExt;

        let _serial = TRIGGER_TEST_GUARD.lock().await;
        let store = seeded_store();
        let proxy_config = empty_proxy_config();

        // The only certificate no longer covers the hostname; the row
        // still exists, so the route's binding is intact.
        store
            .lock()
            .await
            .update_certificate(&certificate(
                "wild-a",
                "*.prod.example.com",
                "2027-01-01T00:00:00Z",
            ))
            .expect("test setup: certificate moved off the hostname");

        let warned = Arc::new(WarnedEnvironments::default());
        let subscriber =
            tracing_subscriber::Registry::default().with(WarnTapLayer(Arc::clone(&warned)));
        let _tracing = tracing::subscriber::set_default(subscriber);

        let before = trigger_value();
        build_proxy_config(&store, &proxy_config, None)
            .await
            .expect("the snapshot builds");

        assert_eq!(
            stored_certificate_id(&*store.lock().await, "route-1").as_deref(),
            Some("wild-a"),
            "the last certificate that served stays on the row"
        );
        assert_eq!(trigger_value(), before, "nothing was rewritten");
        let warned = warned.0.lock().expect("tap lock");
        assert!(
            warned
                .iter()
                .any(|environment| environment.contains("pr-42")),
            "a WARN must name the environment; warned: {warned:?}"
        );
    }
}

#[cfg(test)]
mod served_certificate_tests {
    use lorica_config::models::{
        Stream, StreamMatchRule, StreamMatcher, StreamProtocol, StreamTlsMode, StreamTlsTerminate,
        StreamUpstreamTls,
    };
    use lorica_config::ConfigStore;

    use super::environment_certificate_tests::{certificate, route};
    use super::{
        served_certificate_ids, served_certificates, served_certificates_without_private_keys,
    };

    /// The resolver serves what a route or a terminating stream names,
    /// and nothing else: not a stream's upstream client certificate, not
    /// a certificate nothing names.
    #[test]
    fn the_served_certificates_are_those_a_route_or_a_terminating_stream_names() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        for id in ["routed", "terminated", "presented", "unnamed"] {
            store
                .create_certificate(&certificate(
                    id,
                    &format!("{id}.example.com"),
                    "2027-01-01T00:00:00Z",
                ))
                .expect("test setup: certificate");
        }
        store
            .create_route(&route("route-1", "routed"))
            .expect("test setup: route");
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
                server_names: vec!["terminated.example.com".to_string()],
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

        let mut ids: Vec<String> = served_certificate_ids(&store)
            .expect("listed")
            .into_iter()
            .collect();
        ids.sort();
        assert_eq!(ids, vec!["routed", "terminated"]);
        let mut served: Vec<String> = served_certificates(&store)
            .expect("listed")
            .into_iter()
            .map(|certificate| certificate.id)
            .collect();
        served.sort();
        assert_eq!(served, ids, "the certificates of those ids");
        let keyless: Vec<lorica_config::models::Certificate> =
            served_certificates_without_private_keys(&store).expect("listed");
        let mut keyless_ids: Vec<String> = keyless.iter().map(|c| c.id.clone()).collect();
        keyless_ids.sort();
        assert_eq!(keyless_ids, ids, "the same certificates");
        assert!(keyless.iter().all(|c| c.key_pem.is_empty()), "no key read");
    }
}

#[cfg(test)]
mod mtls_drift_tests {
    //! The mTLS CA drift warning, through the real snapshot build.

    use std::sync::Arc;

    use arc_swap::ArcSwap;
    use lorica_config::models::{MtlsConfig, Route};
    use lorica_config::ConfigStore;
    use tokio::sync::Mutex;

    use super::build_proxy_config;
    use crate::proxy_wiring::ProxyConfig;

    fn ca_pem(cn: &str) -> String {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("test setup");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup");
        params.self_signed(&key).expect("test setup").pem()
    }

    fn mtls_route(id: &str, hostname: &str, ca_cert_pem: String) -> Route {
        let mut route: Route = serde_json::from_value(serde_json::json!({
            "id": id,
            "hostname": hostname,
            "path_prefix": "/",
            "certificate_id": null,
            "load_balancing": "round_robin",
            "waf_enabled": false,
            "waf_mode": "detection",
            "enabled": true,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z"
        }))
        .expect("test setup: a route with every defaulted field left out");
        route.mtls = Some(MtlsConfig {
            ca_cert_pem,
            required: true,
            allowed_organizations: Vec::new(),
        });
        route
    }

    /// Whether a reload of `routes` reports drift against the
    /// fingerprint startup takes of the same stored rows.
    async fn reload_reports_drift(routes: Vec<Route>) -> bool {
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        for route in &routes {
            store.create_route(route).expect("test setup: route");
        }
        let startup = parking_lot::Mutex::new(crate::mtls::compute_ca_fingerprint(
            &store.list_routes().expect("test setup: routes"),
        ));
        let store = Arc::new(Mutex::new(store));
        let proxy_config = Arc::new(ArcSwap::from_pointee(ProxyConfig::default()));
        build_proxy_config(&store, &proxy_config, Some(&startup))
            .await
            .expect("the snapshot builds")
            .mtls_fingerprint_drift
            .is_some()
    }

    #[tokio::test]
    async fn an_unchanged_route_set_reports_no_drift_whatever_its_shape() {
        let mut aliased = mtls_route("aliased", "a.example.com", ca_pem("CA A"));
        aliased.hostname_aliases = vec!["a2.example.com".into(), "a3.example.com".into()];
        let wildcard = mtls_route("wild", "*.example.org", ca_pem("CA W"));
        let mut disabled = mtls_route("off", "off.example.com", ca_pem("CA D"));
        disabled.enabled = false;
        assert!(!reload_reports_drift(vec![aliased]).await, "alias");
        assert!(!reload_reports_drift(vec![wildcard]).await, "wildcard");
        assert!(!reload_reports_drift(vec![disabled]).await, "disabled");
    }

    #[tokio::test]
    async fn a_bundle_changed_since_startup_reports_drift() {
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        let mut route = mtls_route("r", "r.example.com", ca_pem("CA 1"));
        store.create_route(&route).expect("test setup: route");
        let startup = parking_lot::Mutex::new(crate::mtls::compute_ca_fingerprint(
            &store.list_routes().expect("test setup: routes"),
        ));
        route.mtls.as_mut().expect("mtls").ca_cert_pem = ca_pem("CA 2");
        store.update_route(&route).expect("test setup: edit");
        let store = Arc::new(Mutex::new(store));
        let proxy_config = Arc::new(ArcSwap::from_pointee(ProxyConfig::default()));
        let prepared = build_proxy_config(&store, &proxy_config, Some(&startup))
            .await
            .expect("the snapshot builds");
        assert!(prepared.mtls_fingerprint_drift.is_some());
    }
}

#[cfg(test)]
mod blocklist_source_tests {
    //! Issue #74: what a reload does with the blocklist source it reads.

    use lorica_api::waf::{BlocklistSource, WafStateApplied};

    use super::blocklist_source_to_fetch;

    const HOUR: std::time::Duration = std::time::Duration::from_secs(3600);

    fn source(url: &str, refresh_interval: std::time::Duration) -> BlocklistSource {
        BlocklistSource {
            urls: vec![url.to_string()],
            refresh_interval,
            ..BlocklistSource::from_settings(&lorica_config::models::GlobalSettings::default())
        }
    }

    fn read(url: &str, refresh_interval: std::time::Duration, turned_on: bool) -> WafStateApplied {
        WafStateApplied {
            blocklist_turned_on: turned_on,
            blocklist_source: Some(source(url, refresh_interval)),
        }
    }

    /// The URL of the source a reload would fetch.
    fn url_to_fetch(
        applied: &WafStateApplied,
        publisher: &tokio::sync::watch::Sender<BlocklistSource>,
        enabled: bool,
    ) -> Option<String> {
        blocklist_source_to_fetch(applied, publisher, enabled).map(|source| source.urls.concat())
    }

    #[test]
    fn a_new_url_is_fetched_while_the_blocklist_is_on_and_an_interval_only_reschedules() {
        let (publisher, mut follower) =
            tokio::sync::watch::channel(source("https://feed.example.com/v4.txt", HOUR * 6));
        follower.mark_unchanged();

        let same = read("https://feed.example.com/v4.txt", HOUR * 6, false);
        assert_eq!(url_to_fetch(&same, &publisher, true), None);
        assert!(!follower.has_changed().expect("open"), "nothing moved");

        let rescheduled = read("https://feed.example.com/v4.txt", HOUR, false);
        assert_eq!(url_to_fetch(&rescheduled, &publisher, true), None);
        assert!(
            follower.has_changed().expect("open"),
            "the interval reaches the task"
        );
        assert_eq!(follower.borrow_and_update().refresh_interval, HOUR);

        let moved = read("https://mirror.example.com/v4.txt", HOUR, false);
        assert_eq!(
            url_to_fetch(&moved, &publisher, true).as_deref(),
            Some("https://mirror.example.com/v4.txt"),
            "a new URL is fetched at once"
        );
        assert_eq!(
            follower.borrow_and_update().urls,
            ["https://mirror.example.com/v4.txt"]
        );

        let moved_while_off = read("https://other.example.com/v4.txt", HOUR, false);
        assert_eq!(
            url_to_fetch(&moved_while_off, &publisher, false),
            None,
            "a blocklist that is off fetches nothing"
        );
        assert_eq!(follower.borrow().urls, ["https://other.example.com/v4.txt"]);

        let turned_on = read("https://other.example.com/v4.txt", HOUR, true);
        assert_eq!(
            url_to_fetch(&turned_on, &publisher, true).as_deref(),
            Some("https://other.example.com/v4.txt"),
            "turning it on fetches from the stored source"
        );
    }

    /// A proxy declared trusted while the blocklist is on is left out at
    /// once, not at the next refresh: the reload fetches again.
    #[test]
    fn a_new_trusted_proxy_is_fetched_again_while_the_blocklist_is_on() {
        let (publisher, _follower) =
            tokio::sync::watch::channel(source("https://feed.example.com/v4.txt", HOUR));
        let settings = lorica_config::models::GlobalSettings {
            trusted_proxies: vec!["203.0.113.0/24".into()],
            ..Default::default()
        };
        let trusted = WafStateApplied {
            blocklist_turned_on: false,
            blocklist_source: Some(BlocklistSource {
                urls: vec!["https://feed.example.com/v4.txt".into()],
                refresh_interval: HOUR,
                ..BlocklistSource::from_settings(&settings)
            }),
        };
        assert_eq!(
            url_to_fetch(&trusted, &publisher, true).as_deref(),
            Some("https://feed.example.com/v4.txt")
        );
        assert_eq!(url_to_fetch(&trusted, &publisher, true), None, "once");
    }

    #[test]
    fn unreadable_settings_publish_nothing_and_fetch_nothing() {
        let (publisher, follower) =
            tokio::sync::watch::channel(source("https://feed.example.com/v4.txt", HOUR));
        let unread = WafStateApplied {
            blocklist_turned_on: false,
            blocklist_source: None,
        };
        assert_eq!(url_to_fetch(&unread, &publisher, true), None);
        assert!(!follower.has_changed().expect("open"));
    }
}

#[cfg(test)]
mod downstream_idle_timeout_tests {
    //! Backlog #82 and the header timeout, through the real snapshot build.

    use std::sync::Arc;

    use arc_swap::ArcSwap;
    use lorica_config::models::{
        GlobalSettings, DEFAULT_DOWNSTREAM_IDLE_TIMEOUT_S, DEFAULT_HEADER_TIMEOUT_S,
        MAX_HEADER_TIMEOUT_S,
    };
    use lorica_config::ConfigStore;
    use tokio::sync::Mutex;

    use super::build_proxy_config;
    use crate::proxy_wiring::ProxyConfig;

    async fn snapshot_with(edit: impl FnOnce(&mut GlobalSettings)) -> ProxyConfig {
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        let mut settings = store.get_global_settings().expect("test setup: settings");
        edit(&mut settings);
        store
            .update_global_settings(&settings)
            .expect("test setup: settings write");
        let store = Arc::new(Mutex::new(store));
        let proxy_config = Arc::new(ArcSwap::from_pointee(ProxyConfig::default()));
        build_proxy_config(&store, &proxy_config, None)
            .await
            .expect("the snapshot builds")
            .config
    }

    async fn snapshot_with_stored(seconds: u32) -> u32 {
        snapshot_with(|s| s.downstream_idle_timeout_s = seconds)
            .await
            .downstream_idle_timeout_s
    }

    async fn header_timeout_with_stored(seconds: u32) -> u32 {
        snapshot_with(|s| s.header_timeout_s = seconds)
            .await
            .header_timeout_s
    }

    #[tokio::test]
    async fn a_stored_header_timeout_reaches_the_snapshot() {
        assert_eq!(header_timeout_with_stored(15).await, 15);
    }

    #[tokio::test]
    async fn a_stored_zero_header_timeout_reads_as_the_default_and_never_as_no_bound() {
        assert_eq!(
            header_timeout_with_stored(0).await,
            DEFAULT_HEADER_TIMEOUT_S
        );
    }

    #[tokio::test]
    async fn a_header_timeout_past_the_ceiling_reads_as_the_ceiling() {
        assert_eq!(
            header_timeout_with_stored(u32::MAX).await,
            MAX_HEADER_TIMEOUT_S
        );
    }

    #[tokio::test]
    async fn the_stored_timeout_reaches_the_snapshot() {
        assert_eq!(snapshot_with_stored(30).await, 30);
    }

    #[tokio::test]
    async fn a_stored_zero_reads_as_the_default_and_never_as_no_limit() {
        assert_eq!(
            snapshot_with_stored(0).await,
            DEFAULT_DOWNSTREAM_IDLE_TIMEOUT_S
        );
    }

    #[tokio::test]
    async fn a_fresh_store_ships_the_default() {
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        assert_eq!(
            store
                .get_global_settings()
                .expect("settings")
                .downstream_idle_timeout_s,
            DEFAULT_DOWNSTREAM_IDLE_TIMEOUT_S
        );
    }
}

#[cfg(test)]
mod proxy_protocol_reload_tests {
    //! Story 12.8: the PROXY protocol settings reach the gate the
    //! listeners read, on every reload, without a restart.

    use std::net::SocketAddr;
    use std::sync::Arc;

    use arc_swap::ArcSwap;
    use lorica_config::models::ProxyProtocolMode as Stored;
    use lorica_config::ConfigStore;
    use lorica_core::listeners::ProxyProtocolMode;
    use tokio::sync::Mutex;

    use super::{build_proxy_config, commit_prepared_reload, reload_proxy_config};
    use crate::connection_filter::{GlobalConnectionFilter, HttpListener};
    use crate::proxy_wiring::ProxyConfig;

    fn balancer() -> SocketAddr {
        "192.0.2.10:40000".parse().expect("literal")
    }

    #[tokio::test]
    async fn a_settings_change_reaches_the_gate_on_the_next_reload() {
        let _commits = crate::proxy_wiring::ai_bot_merged::TEST_HANDLE_WRITERS
            .lock()
            .await;
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        let store = Arc::new(Mutex::new(store));
        let proxy_config = Arc::new(ArcSwap::from_pointee(ProxyConfig::default()));
        let filter = Arc::new(GlobalConnectionFilter::empty());
        let https = filter.proxy_protocol().policy(HttpListener::Https);

        reload_proxy_config(&store, &proxy_config, Some(&filter))
            .await
            .expect("reload");
        assert_eq!(https.mode(), ProxyProtocolMode::Off);
        assert!(!https.is_trusted(&balancer()));

        {
            let s = store.lock().await;
            let mut settings = s.get_global_settings().expect("settings");
            settings.proxy_protocol_https = Stored::Required;
            settings.proxy_protocol_trusted_cidrs = vec!["192.0.2.0/24".to_string()];
            s.update_global_settings(&settings).expect("settings write");
        }
        reload_proxy_config(&store, &proxy_config, Some(&filter))
            .await
            .expect("reload");
        assert_eq!(https.mode(), ProxyProtocolMode::Required);
        assert!(https.is_trusted(&balancer()));
        assert_eq!(
            filter.proxy_protocol().mode(HttpListener::Http),
            ProxyProtocolMode::Off
        );
    }

    #[tokio::test]
    async fn unreadable_settings_leave_the_gate_as_it_was() {
        let _commits = crate::proxy_wiring::ai_bot_merged::TEST_HANDLE_WRITERS
            .lock()
            .await;
        let store = ConfigStore::open_in_memory().expect("test setup: store opens");
        {
            let mut settings = store.get_global_settings().expect("settings");
            settings.proxy_protocol_http = Stored::Optional;
            settings.proxy_protocol_trusted_cidrs = vec!["192.0.2.0/24".to_string()];
            store
                .update_global_settings(&settings)
                .expect("settings write");
        }
        let store = Arc::new(Mutex::new(store));
        let proxy_config = Arc::new(ArcSwap::from_pointee(ProxyConfig::default()));
        let filter = Arc::new(GlobalConnectionFilter::empty());
        let mut prepared = build_proxy_config(&store, &proxy_config, None)
            .await
            .expect("the snapshot builds");
        assert!(prepared.proxy_protocol.is_some());
        commit_prepared_reload(&proxy_config, Some(&filter), prepared);
        assert_eq!(
            filter.proxy_protocol().mode(HttpListener::Http),
            ProxyProtocolMode::Optional
        );

        prepared = build_proxy_config(&store, &proxy_config, None)
            .await
            .expect("the snapshot builds");
        prepared.proxy_protocol = None;
        commit_prepared_reload(&proxy_config, Some(&filter), prepared);
        assert_eq!(
            filter.proxy_protocol().mode(HttpListener::Http),
            ProxyProtocolMode::Optional
        );
        assert!(filter
            .proxy_protocol()
            .trusts(HttpListener::Http, &balancer()));
    }
}

#[cfg(test)]
mod request_series_tests {
    use std::collections::HashSet;

    use super::forget_request_series_of_routes_left;

    fn timed() -> HashSet<String> {
        lorica_api::metrics::snapshot_request_latency()
            .into_iter()
            .map(|latency| latency.route_id)
            .collect()
    }

    fn set(route_ids: &[&str]) -> HashSet<String> {
        route_ids
            .iter()
            .map(|route_id| route_id.to_string())
            .collect()
    }

    /// A removed route's series go at the commit that removes it, and
    /// once more at the next one, which is when a request in flight at
    /// the removal has recorded under it again; a route that came back
    /// in between keeps its series, and so does every route no commit
    /// removed. The route ids are this test's own, so the tests beside
    /// it keep theirs.
    #[test]
    fn a_removed_route_leaves_the_registry_and_a_late_request_does_not_bring_it_back() {
        let left_at_last_commit = parking_lot::Mutex::new(HashSet::new());
        let removed = "series-test-removed-route";
        let returning = "series-test-returning-route";
        let untouched = "series-test-untouched-route";
        for route_id in [removed, returning, untouched] {
            lorica_api::metrics::record_request(route_id, 200, 0.01);
        }

        forget_request_series_of_routes_left(
            &left_at_last_commit,
            set(&[removed, returning]),
            &set(&[untouched]),
        );
        let after_removal = timed();
        assert!(!after_removal.contains(removed) && !after_removal.contains(returning));
        assert!(after_removal.contains(untouched));

        // The in-flight request ends; `returning` is created again.
        lorica_api::metrics::record_request(removed, 200, 0.01);
        lorica_api::metrics::record_request(returning, 200, 0.01);
        forget_request_series_of_routes_left(
            &left_at_last_commit,
            HashSet::new(),
            &set(&[untouched, returning]),
        );
        let next_commit = timed();
        assert!(
            !next_commit.contains(removed),
            "the late series is forgotten"
        );
        assert!(
            next_commit.contains(returning),
            "a route that came back keeps its series"
        );
        assert!(next_commit.contains(untouched));
        assert!(left_at_last_commit.lock().is_empty());
    }
}
