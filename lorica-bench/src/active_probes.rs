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

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{Timelike, Utc};
use lorica_config::models::{ProbeConfig, SlaBucket};
use lorica_config::ConfigStore;
use lorica_notify::events::{AlertEvent, AlertType};
use lorica_notify::NotifyDispatcher;
use tokio::sync::Mutex as TokioMutex;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

/// Result of a single probe execution.
#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub route_id: String,
    pub status_code: u16,
    pub latency_ms: u64,
    pub success: bool,
    pub error: Option<String>,
}

/// Manages active probe scheduling and execution.
///
/// Runs synthetic health probes against backends at configured intervals,
/// independently from real traffic. Results are stored as "active" source
/// SLA buckets in the database.
pub struct ProbeScheduler {
    store: Arc<TokioMutex<ConfigStore>>,
    dispatcher: Option<Arc<TokioMutex<NotifyDispatcher>>>,
    http_client: reqwest::Client,
    /// Each running probe, with the configuration its task runs.
    tasks: TokioMutex<HashMap<String, (ProbeConfig, JoinHandle<()>)>>,
    /// Set by [`Self::stop`]: no probe runs or starts again.
    stopped: std::sync::atomic::AtomicBool,
}

impl ProbeScheduler {
    pub fn new(
        store: Arc<TokioMutex<ConfigStore>>,
        dispatcher: Option<Arc<TokioMutex<NotifyDispatcher>>>,
    ) -> Self {
        // Probes hit internal backends, whose certificates are not checked.
        let http_client =
            lorica_tls::http_client::client_builder(lorica_tls::http_client::unverified())
                .timeout(Duration::from_secs(10))
                .build()
                .expect("a preconfigured client with a timeout has nothing left to fail on");

        Self {
            store,
            dispatcher,
            http_client,
            tasks: TokioMutex::new(HashMap::new()),
            stopped: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Stop every probe for good: the process is going away, and a hot
    /// upgrade's new generation probes in its place. A later
    /// [`Self::reload`] starts nothing.
    pub async fn stop(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Release);
        for (_, (_, handle)) in self.tasks.lock().await.drain() {
            handle.abort();
        }
    }

    /// Reload probe configurations from the database: start the probes
    /// new or changed since the last reload, stop the ones gone,
    /// disabled or over the cap, and leave every unchanged probe running
    /// on its own cadence, since any configuration change reloads.
    /// Enforces the system-wide `max_active_probes` limit from global
    /// settings ([`probes_within_cap`]).
    pub async fn reload(&self) {
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let (probes, max_probes) = {
            let store = self.store.lock().await;
            let probes = match store.list_enabled_probes() {
                Ok(p) => p,
                Err(e) => {
                    error!(error = %e, "failed to load probe configs");
                    return;
                }
            };
            let max = store
                .get_global_settings()
                .map(|s| s.max_active_probes as usize)
                .unwrap_or(50);
            (probes, max)
        };

        let mut tasks = self.tasks.lock().await;

        if probes.len() > max_probes {
            warn!(
                total = probes.len(),
                max = max_probes,
                "probe count exceeds max_active_probes limit, only first {} will run",
                max_probes
            );
        }
        let capped = probes_within_cap(&probes, max_probes);

        let mut running = HashMap::with_capacity(capped.len());
        for probe in capped {
            // Dropping a JoinHandle detaches its task: a changed probe's
            // old task is aborted, never just dropped.
            let kept = match tasks.remove(&probe.id) {
                Some((config, handle)) if config == *probe && !handle.is_finished() => {
                    Some((config, handle))
                }
                Some((_, handle)) => {
                    handle.abort();
                    None
                }
                None => None,
            };
            let entry = match kept {
                Some(entry) => entry,
                None => (probe.clone(), self.spawn_probe_task(probe.clone())),
            };
            running.insert(probe.id.clone(), entry);
        }
        for (_, (_, handle)) in tasks.drain() {
            handle.abort();
        }
        *tasks = running;

        info!(
            count = tasks.len(),
            max = max_probes,
            "active probes reloaded"
        );
    }

    fn spawn_probe_task(&self, probe: ProbeConfig) -> JoinHandle<()> {
        let store = Arc::clone(&self.store);
        let dispatcher = self.dispatcher.clone();
        let client = self.http_client.clone();

        tokio::spawn(async move {
            let interval_duration = Duration::from_secs(probe.interval_s.max(5) as u64);
            let timeout = Duration::from_millis(probe.timeout_ms.max(1000) as u64);
            let mut interval = tokio::time::interval(interval_duration);

            loop {
                interval.tick().await;

                let result = execute_probe(&client, &probe, timeout, &store).await;

                crate::metrics::record_probe_outcome(&probe.id, probe_outcome(&result));

                debug!(
                    probe_id = %probe.id,
                    route_id = %probe.route_id,
                    status = result.status_code,
                    latency_ms = result.latency_ms,
                    success = result.success,
                    "probe executed"
                );

                // Persist individual probe result
                {
                    let s = store.lock().await;
                    if let Err(e) = s.insert_probe_result(
                        &probe.id,
                        &result.route_id,
                        result.status_code,
                        result.latency_ms,
                        result.success,
                        result.error.as_deref(),
                    ) {
                        warn!(error = %e, probe_id = %probe.id, "failed to persist probe result");
                    }
                }

                // One probe is one slice of the open minute: `merge_sla_bucket`
                // adds it to whatever that minute already holds, so a route
                // probed every five seconds reports the twelve probes rather
                // than the last one (backlog #68).
                let bucket_start = {
                    let now = Utc::now();
                    now.with_nanosecond(0)
                        .expect("0 is a valid nanosecond value")
                        .with_second(0)
                        .expect("0 is a valid second value")
                };

                let bucket = SlaBucket {
                    id: None,
                    route_id: result.route_id.clone(),
                    bucket_start,
                    request_count: 1,
                    success_count: if result.success { 1 } else { 0 },
                    error_count: if result.success { 0 } else { 1 },
                    latency_sum_ms: result.latency_ms as i64,
                    latency_min_ms: result.latency_ms as i64,
                    latency_max_ms: result.latency_ms as i64,
                    latency_p50_ms: result.latency_ms as i64,
                    latency_p95_ms: result.latency_ms as i64,
                    latency_p99_ms: result.latency_ms as i64,
                    source: "active".to_string(),
                    cfg_max_latency_ms: probe.timeout_ms as i64,
                    cfg_status_min: probe.expected_status,
                    cfg_status_max: probe.expected_status,
                    cfg_target_pct: 99.9,
                };

                {
                    let s = store.lock().await;
                    if let Err(e) = s.merge_sla_bucket(&bucket) {
                        warn!(error = %e, "failed to store probe result");
                    }
                }

                // Alert on probe failure
                if !result.success {
                    if let Some(ref dispatcher) = dispatcher {
                        let route =
                            crate::route_display_name(&*store.lock().await, &result.route_id);
                        let event = probe_failure_alert(route, &result, &probe.id);

                        let d = dispatcher.lock().await;
                        d.dispatch(&event).await;
                    }
                }
            }
        })
    }

    /// Get number of active probe tasks.
    pub async fn active_count(&self) -> usize {
        self.tasks.lock().await.len()
    }
}

/// The probes the scheduler runs among `enabled`, in the order
/// `ConfigStore::list_enabled_probes` returns them: the first `max`.
pub fn probes_within_cap(enabled: &[ProbeConfig], max: usize) -> &[ProbeConfig] {
    &enabled[..enabled.len().min(max)]
}

/// The ids of the probes this node's scheduler runs: enabled and within
/// `max_active_probes`, as [`ProbeScheduler::reload`] selects them.
///
/// # Errors
///
/// The store's, when the probes or the settings cannot be read.
pub fn running_probe_ids(
    store: &ConfigStore,
) -> lorica_config::Result<std::collections::HashSet<String>> {
    let enabled = store.list_enabled_probes()?;
    let max = usize::try_from(store.get_global_settings()?.max_active_probes).unwrap_or(0);
    Ok(probes_within_cap(&enabled, max)
        .iter()
        .map(|probe| probe.id.clone())
        .collect())
}

/// The alert a failed probe raises, naming the route as `route`.
fn probe_failure_alert(route: String, result: &ProbeResult, probe_id: &str) -> AlertEvent {
    AlertEvent::new(
        AlertType::SlaBreached,
        format!(
            "Active probe failed for {route}: {}",
            result.error.as_deref().unwrap_or("unexpected status")
        ),
    )
    .with_detail("route", route)
    .with_detail("route_id", &result.route_id)
    .with_detail("probe_id", probe_id)
    .with_detail("status_code", result.status_code.to_string())
    .with_detail("latency_ms", result.latency_ms.to_string())
}

/// The backend a probe of `route_id` targets: the first of the route's
/// backends not marked down, else its first backend whatever its health.
async fn resolve_probe_backend(
    store: &TokioMutex<ConfigStore>,
    route_id: &str,
) -> Option<lorica_config::models::Backend> {
    let s = store.lock().await;
    let backend_ids = s.list_backends_for_route(route_id).ok()?;
    let backends = s.list_backends().ok()?;
    let of_route = || {
        backend_ids
            .iter()
            .filter_map(|id| backends.iter().find(|b| &b.id == id))
    };
    of_route()
        .find(|b| b.health_status != lorica_config::models::HealthStatus::Down)
        .or_else(|| of_route().next())
        .cloned()
}

/// The URL a probe of `path` requests from `backend`: `https` when the
/// proxy reaches the backend over TLS (`tls_upstream`), `http` otherwise,
/// so the probe speaks to the backend the way the proxy does.
fn probe_url(backend: &lorica_config::models::Backend, path: &str) -> String {
    let scheme = if backend.tls_upstream {
        "https"
    } else {
        "http"
    };
    format!("{scheme}://{}{path}", backend.address)
}

/// Map a [`ProbeResult`] to its `lorica_active_probe_outcome_total`
/// outcome label.
///
/// `success == true` -> `ok`. Otherwise the failure is classified from
/// `ProbeResult::error`, where [`transport_error`] writes "timed out" for
/// an elapsed timeout: a case-insensitive `timed out` / `timeout` match
/// buckets the failure as `timeout`. Every other failure
/// (unexpected status, connection refused, DNS, no backend) -> `fail`.
fn probe_outcome(result: &ProbeResult) -> &'static str {
    if result.success {
        return "ok";
    }
    let is_timeout = result.error.as_deref().is_some_and(|err| {
        let err = err.to_ascii_lowercase();
        err.contains("timed out") || err.contains("timeout")
    });
    if is_timeout {
        "timeout"
    } else {
        "fail"
    }
}

/// Execute a single probe against a backend of the route.
async fn execute_probe(
    client: &reqwest::Client,
    probe: &ProbeConfig,
    timeout: Duration,
    store: &TokioMutex<ConfigStore>,
) -> ProbeResult {
    let start = std::time::Instant::now();

    let backend = match resolve_probe_backend(store, &probe.route_id).await {
        Some(backend) => backend,
        None => {
            return ProbeResult {
                route_id: probe.route_id.clone(),
                status_code: 0,
                latency_ms: 0,
                success: false,
                error: Some(format!(
                    "no backends configured for route {}",
                    probe.route_id
                )),
            };
        }
    };

    let url = probe_url(&backend, &probe.path);

    let request = match reqwest::Method::from_bytes(probe.method.as_bytes()) {
        Ok(method) => client.request(method, &url),
        Err(_) => {
            return ProbeResult {
                route_id: probe.route_id.clone(),
                status_code: 0,
                latency_ms: 0,
                success: false,
                error: Some(format!("invalid method `{}`", probe.method)),
            };
        }
    };

    let result = request.timeout(timeout).send().await;
    let latency_ms = start.elapsed().as_millis() as u64;

    match result {
        Ok(response) => {
            let status = response.status().as_u16();
            let success = status == probe.expected_status as u16;
            ProbeResult {
                route_id: probe.route_id.clone(),
                status_code: status,
                latency_ms,
                success,
                error: if success {
                    None
                } else {
                    Some(format!(
                        "expected status {}, got {}",
                        probe.expected_status, status
                    ))
                },
            }
        }
        Err(e) => ProbeResult {
            route_id: probe.route_id.clone(),
            status_code: 0,
            latency_ms,
            success: false,
            error: Some(transport_error(e)),
        },
    }
}

/// What a probe that got no answer stores: how it failed and why.
///
/// Without its URL, whose path may hold a credential: the text is read by
/// every role and sent in alerts.
fn transport_error(e: reqwest::Error) -> String {
    use std::error::Error as _;
    if e.is_timeout() {
        return "request timed out".to_string();
    }
    let e = e.without_url();
    let mut cause = e.source();
    while let Some(deeper) = cause.and_then(|c| c.source()) {
        cause = Some(deeper);
    }
    match cause {
        Some(cause) => format!("{e}: {cause}"),
        None => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn a_failed_probe_alert_names_the_route() {
        let result = ProbeResult {
            route_id: "r1".to_string(),
            status_code: 503,
            latency_ms: 12,
            success: false,
            error: None,
        };
        let alert = probe_failure_alert("app.example.com/api".to_string(), &result, "p1");
        assert_eq!(
            alert.summary,
            "Active probe failed for app.example.com/api: unexpected status"
        );
        for (key, value) in [
            ("route", "app.example.com/api"),
            ("route_id", "r1"),
            ("probe_id", "p1"),
            ("status_code", "503"),
        ] {
            assert_eq!(
                alert.details.get(key).map(String::as_str),
                Some(value),
                "{key}"
            );
        }
    }

    /// An alert about a route deleted meanwhile still says which one.
    #[test]
    fn a_route_the_store_no_longer_holds_is_named_by_its_id() {
        let store = ConfigStore::open_in_memory().expect("test setup: open in-memory store");
        assert_eq!(crate::route_display_name(&store, "gone"), "gone");
    }

    fn make_probe_config(id: &str, route_id: &str) -> ProbeConfig {
        let now = Utc::now();
        ProbeConfig {
            id: id.to_string(),
            route_id: route_id.to_string(),
            method: "GET".to_string(),
            path: "/health".to_string(),
            expected_status: 200,
            interval_s: 30,
            timeout_ms: 5000,
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    /// A stored route `id` with every field at its usual value, for the
    /// probes' foreign key.
    fn route(id: &str) -> lorica_config::models::Route {
        lorica_config::models::Route {
            id: id.to_string(),
            hostname: "example.com".to_string(),
            path_prefix: "/".to_string(),
            certificate_id: None,
            load_balancing: lorica_config::models::LoadBalancing::RoundRobin,
            waf_enabled: false,
            waf_mode: lorica_config::models::WafMode::Detection,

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
            waf_body_scan_max_bytes: None,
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
            cache_max_bytes: 52428800,
            max_connections: None,
            slowloris_threshold_ms: 5000,
            auto_ban_threshold: None,
            auto_ban_duration_s: 3600,
            path_rules: vec![],
            return_status: None,
            sticky_session: false,
            basic_auth_username: None,
            basic_auth_password_hash: None,
            stale_while_revalidate_s: 10,
            stale_if_error_s: 60,
            retry_on_methods: vec![],
            maintenance_mode: false,
            error_page_html: None,
            cache_vary_headers: vec![],
            header_rules: vec![],
            traffic_splits: vec![],
            forward_auth: None,
            mirror: None,
            response_rewrite: None,
            mtls: None,
            rate_limit: None,
            geoip: None,
            bot_protection: None,
            ai_bot_policy: None,
            ai_bot_spoofed_fallback: None,
            serve_robots_txt: false,
            case_insensitive_paths: false,
            managed_by: None,
            group_name: String::new(),
            node_selector: Vec::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn backend(address: &str, tls_upstream: bool) -> lorica_config::models::Backend {
        serde_json::from_value(serde_json::json!({
            "id": "b1",
            "address": address,
            "weight": 100,
            "health_status": "healthy",
            "health_check_enabled": false,
            "health_check_interval_s": 10,
            "lifecycle_state": "normal",
            "active_connections": 0,
            "tls_upstream": tls_upstream,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }))
        .expect("test setup: a backend")
    }

    #[test]
    fn a_tls_backend_is_probed_over_https_and_a_plain_one_over_http() {
        assert_eq!(
            probe_url(&backend("192.0.2.10:8443", true), "/health"),
            "https://192.0.2.10:8443/health"
        );
        assert_eq!(
            probe_url(&backend("192.0.2.10:8080", false), "/health"),
            "http://192.0.2.10:8080/health"
        );
    }

    /// Run `probe` once against `backend`, the one backend of route `r1`.
    async fn run_probe(
        probe: &ProbeConfig,
        backend: &lorica_config::models::Backend,
        timeout_ms: u64,
    ) -> ProbeResult {
        let store = ConfigStore::open_in_memory().expect("test setup: open in-memory store");
        store
            .create_route(&route("r1"))
            .expect("test setup: create route");
        store
            .create_backend(backend)
            .expect("test setup: create backend");
        store
            .link_route_backend("r1", "b1")
            .expect("test setup: link backend");
        let store = Arc::new(TokioMutex::new(store));
        let scheduler = ProbeScheduler::new(Arc::clone(&store), None);
        execute_probe(
            &scheduler.http_client,
            probe,
            Duration::from_millis(timeout_ms),
            &store,
        )
        .await
    }

    /// The stored error says how the probe failed, and never quotes its
    /// path, which may hold a token.
    #[tokio::test]
    async fn a_probe_without_an_answer_says_why_and_not_where() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test setup: bind");
        let address = listener.local_addr().expect("test setup: address");
        let mut probe = make_probe_config("p1", "r1");
        probe.path = "/health?token=s3cr3t".to_string();
        let backend = backend(&address.to_string(), false);

        // Accepted by the kernel, answered by nobody.
        let silent = run_probe(&probe, &backend, 200).await;
        assert_eq!(probe_outcome(&silent), "timeout", "{silent:?}");
        drop(listener);
        let refused = run_probe(&probe, &backend, 2_000).await;
        assert_eq!(probe_outcome(&refused), "fail", "{refused:?}");
        let why = refused.error.as_deref().unwrap_or_default();
        assert!(why.to_ascii_lowercase().contains("refused"), "{why}");
        for result in [silent, refused] {
            let error = result.error.unwrap_or_default();
            assert!(!error.contains("s3cr3t"), "{error}");
        }
    }

    /// The first bytes a probe of a `tls_upstream` backend sends: a TLS
    /// handshake record (content type 0x16), where the probe used to send
    /// a plain `GET` and fail on every run.
    #[tokio::test]
    async fn a_probe_of_a_tls_backend_opens_a_tls_handshake() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test setup: bind");
        let address = listener.local_addr().expect("test setup: address");
        let first_byte = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("the probe connects");
            let mut byte = [0u8; 1];
            socket.read_exact(&mut byte).await.expect("the probe sends");
            byte[0]
        });

        let probe = make_probe_config("p1", "r1");
        let result = run_probe(&probe, &backend(&address.to_string(), true), 2_000).await;
        assert!(!result.success, "the listener answers no handshake");
        assert_eq!(
            first_byte.await.expect("the listener task ends"),
            0x16,
            "a TLS handshake record, not a plain request"
        );
    }

    #[test]
    fn test_probe_config_creation() {
        let probe = make_probe_config("p1", "r1");
        assert_eq!(probe.method, "GET");
        assert_eq!(probe.interval_s, 30);
        assert_eq!(probe.expected_status, 200);
    }

    #[test]
    fn test_store_probe_crud() {
        let store = ConfigStore::open_in_memory().expect("test setup: open in-memory store");

        // Create a route (FK constraint)
        let route = route("r1");
        store
            .create_route(&route)
            .expect("test setup: create route");

        let probe = make_probe_config("p1", "r1");
        store
            .create_probe_config(&probe)
            .expect("test setup: create probe config");

        // List all
        let probes = store
            .list_probe_configs()
            .expect("test setup: list probe configs");
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].id, "p1");

        // Get by ID
        let p = store
            .get_probe_config("p1")
            .expect("test setup: get probe config")
            .expect("test setup: probe exists after create");
        assert_eq!(p.route_id, "r1");
        assert_eq!(p.method, "GET");

        // List for route
        let probes = store
            .list_probes_for_route("r1")
            .expect("test setup: list probes for route");
        assert_eq!(probes.len(), 1);

        // List enabled
        let enabled = store
            .list_enabled_probes()
            .expect("test setup: list enabled probes");
        assert_eq!(enabled.len(), 1);

        // Update
        let mut updated = p;
        updated.method = "HEAD".to_string();
        updated.interval_s = 60;
        store
            .update_probe_config(&updated)
            .expect("test setup: update probe config");
        let p = store
            .get_probe_config("p1")
            .expect("test setup: get probe config")
            .expect("test setup: probe exists after update");
        assert_eq!(p.method, "HEAD");
        assert_eq!(p.interval_s, 60);

        // Delete
        store
            .delete_probe_config("p1")
            .expect("test setup: delete probe config");
        assert!(store
            .get_probe_config("p1")
            .expect("test setup: get probe config after delete")
            .is_none());
    }

    #[test]
    fn test_store_probe_cascade_delete() {
        let store = ConfigStore::open_in_memory().expect("test setup: open in-memory store");

        let route = route("r1");
        store
            .create_route(&route)
            .expect("test setup: create route");

        let probe = make_probe_config("p1", "r1");
        store
            .create_probe_config(&probe)
            .expect("test setup: create probe config");

        // Deleting the route should cascade-delete the probe
        store.delete_route("r1").expect("test setup: delete route");
        assert!(store
            .get_probe_config("p1")
            .expect("test setup: get probe config after cascade")
            .is_none());
    }

    #[tokio::test]
    async fn a_stopped_scheduler_ends_its_probes_and_starts_none_again() {
        let store = ConfigStore::open_in_memory().expect("test setup: open in-memory store");
        store
            .create_route(&route("r1"))
            .expect("test setup: create route");
        store
            .create_probe_config(&make_probe_config("p1", "r1"))
            .expect("test setup: create probe config");
        let scheduler = ProbeScheduler::new(Arc::new(TokioMutex::new(store)), None);
        scheduler.reload().await;
        assert_eq!(scheduler.active_count().await, 1);

        scheduler.stop().await;
        assert_eq!(scheduler.active_count().await, 0);
        scheduler.reload().await;
        assert_eq!(
            scheduler.active_count().await,
            0,
            "a reload after the stop starts nothing"
        );
    }

    /// A reload used to restart every probe, resetting its phase, on any
    /// configuration change; and a probe over the cap read as active.
    #[tokio::test]
    async fn a_reload_restarts_only_the_probes_that_changed_and_honours_the_cap() {
        let store = ConfigStore::open_in_memory().expect("test setup: open in-memory store");
        store
            .create_route(&route("r1"))
            .expect("test setup: create route");
        for id in ["p1", "p2", "p3"] {
            store
                .create_probe_config(&make_probe_config(id, "r1"))
                .expect("test setup: create probe config");
        }
        let mut settings = store.get_global_settings().expect("settings");
        settings.max_active_probes = 2;
        store.update_global_settings(&settings).expect("settings");
        let store = Arc::new(TokioMutex::new(store));
        let scheduler = ProbeScheduler::new(Arc::clone(&store), None);
        scheduler.reload().await;

        let running = running_probe_ids(&*store.lock().await).expect("ids");
        let mut tasks_ids: Vec<String> = scheduler.tasks.lock().await.keys().cloned().collect();
        tasks_ids.sort();
        let mut expected: Vec<String> = running.into_iter().collect();
        expected.sort();
        assert_eq!(tasks_ids, expected, "the API names what the scheduler runs");
        assert_eq!(tasks_ids.len(), 2);

        let task_of = |tasks: &HashMap<String, (ProbeConfig, JoinHandle<()>)>, id: &str| {
            tasks.get(id).map(|(_, handle)| handle.id())
        };
        let (first, second, replaced) = {
            let tasks = scheduler.tasks.lock().await;
            let replaced = tasks
                .get(&tasks_ids[1])
                .map(|(_, handle)| handle.abort_handle())
                .expect("a task");
            (
                task_of(&tasks, &tasks_ids[0]),
                task_of(&tasks, &tasks_ids[1]),
                replaced,
            )
        };
        let mut edited = store
            .lock()
            .await
            .get_probe_config(&tasks_ids[1])
            .expect("read")
            .expect("row");
        edited.interval_s = 60;
        store
            .lock()
            .await
            .update_probe_config(&edited)
            .expect("an edit");
        scheduler.reload().await;
        let tasks = scheduler.tasks.lock().await;
        assert_eq!(
            task_of(&tasks, &tasks_ids[0]),
            first,
            "an unchanged probe keeps its task"
        );
        assert_ne!(
            task_of(&tasks, &tasks_ids[1]),
            second,
            "an edited probe restarts"
        );
        drop(tasks);
        for _ in 0..100 {
            if replaced.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            replaced.is_finished(),
            "the task it replaces is stopped, not left running detached"
        );
    }

    #[tokio::test]
    async fn test_probe_scheduler_active_count() {
        let store = Arc::new(TokioMutex::new(
            ConfigStore::open_in_memory().expect("test setup: open in-memory store"),
        ));
        let scheduler = ProbeScheduler::new(store, None);
        assert_eq!(scheduler.active_count().await, 0);
    }

    #[test]
    fn test_probe_result_success() {
        let result = ProbeResult {
            route_id: "r1".to_string(),
            status_code: 200,
            latency_ms: 42,
            success: true,
            error: None,
        };
        assert!(result.success);
        assert!(result.error.is_none());
    }

    #[test]
    fn test_probe_result_failure() {
        let result = ProbeResult {
            route_id: "r1".to_string(),
            status_code: 503,
            latency_ms: 100,
            success: false,
            error: Some("expected status 200, got 503".to_string()),
        };
        assert!(!result.success);
        assert!(result
            .error
            .expect("test setup: error field is Some for failure result")
            .contains("503"));
    }

    #[test]
    fn test_probe_outcome_mapping() {
        let ok = ProbeResult {
            route_id: "r1".to_string(),
            status_code: 200,
            latency_ms: 12,
            success: true,
            error: None,
        };
        assert_eq!(probe_outcome(&ok), "ok");

        let timed_out = ProbeResult {
            route_id: "r1".to_string(),
            status_code: 0,
            latency_ms: 10_000,
            success: false,
            error: Some("error sending request: operation timed out".to_string()),
        };
        assert_eq!(probe_outcome(&timed_out), "timeout");

        let failed = ProbeResult {
            route_id: "r1".to_string(),
            status_code: 503,
            latency_ms: 100,
            success: false,
            error: Some("expected status 200, got 503".to_string()),
        };
        assert_eq!(probe_outcome(&failed), "fail");
    }
}
