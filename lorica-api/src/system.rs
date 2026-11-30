//! Host, process, and proxy resource metrics surfaced via `/api/v1/system`.

use axum::extract::Extension;
use axum::Json;
use serde::Serialize;
use sysinfo::{Pid, System};

use crate::error::{json_data, ApiError};
use crate::server::AppState;

/// Top-level payload returned by `GET /api/v1/system`.
#[derive(Serialize)]
pub struct SystemResponse {
    /// Host-level CPU, memory, and disk usage.
    pub host: HostMetrics,
    /// Lorica process resource counters.
    pub process: ProcessMetrics,
    /// Build / runtime info about the proxy.
    pub proxy: ProxyInfo,
}

/// Host-level CPU, memory, and disk usage.
#[derive(Serialize)]
pub struct HostMetrics {
    /// Total CPU usage percentage (0-100).
    pub cpu_usage_percent: f32,
    /// Number of CPU cores.
    pub cpu_count: usize,
    /// Total physical memory in bytes.
    pub memory_total_bytes: u64,
    /// Used physical memory in bytes.
    pub memory_used_bytes: u64,
    /// Memory usage percentage (0-100).
    pub memory_usage_percent: f64,
    /// Root filesystem (`/`). Null if the mount cannot be read.
    pub disk_root: Option<DiskUsage>,
    /// Filesystem that holds the Lorica data-dir (typically
    /// `/var/lib/lorica`). Picked as the mount entry with the
    /// longest path prefix that `data_dir` starts with. Null if
    /// resolution fails. On a typical single-disk host this is the
    /// same filesystem as `disk_root`; the frontend surfaces both
    /// so an operator whose data-dir lives on a dedicated volume
    /// sees the relevant one at a glance.
    pub disk_data: Option<DiskUsage>,
}

/// One filesystem's usage snapshot. Used for both the root mount
/// and the data-dir mount.
#[derive(Serialize)]
pub struct DiskUsage {
    /// Short label identifying the mount role (`root`, `data`) -
    /// not the absolute path. We intentionally hide the real
    /// path because this response rides a session-gated endpoint
    /// but still goes to operators whose session may have been
    /// compromised ; absolute paths feed reconnaissance post-auth
    /// (v1.5.0 audit finding LOW-14).
    pub mount_label: String,
    /// Total bytes available to users on this filesystem.
    pub total_bytes: u64,
    /// Bytes currently in use (total - available).
    pub used_bytes: u64,
    /// Usage percentage (0-100).
    pub usage_percent: f64,
}

/// Lorica's own resource usage, summed over every process of this node:
/// the process serving this API and, under `--workers`, each worker the
/// supervisor reports. A supervisor alone does none of the proxying, so
/// its own figures would read as an idle Lorica under any load.
#[derive(Serialize)]
pub struct ProcessMetrics {
    /// Resident memory in bytes (RSS), summed over the processes.
    pub memory_bytes: u64,
    /// CPU usage summed over the processes and over cores: 100 is one
    /// core fully busy, so a busy node reads above 100.
    pub cpu_usage_percent: f32,
    /// How many processes the figures cover, the one serving this API
    /// included; a worker whose process could not be read is left out.
    pub process_count: usize,
}

/// Proxy version, uptime, listen ports, and live connection count.
#[derive(Serialize)]
pub struct ProxyInfo {
    /// Lorica's full build version, the one `GET /api/v1/cluster/status`
    /// reports as `build_version` at the same Viewer floor. It used to be
    /// masked to `MAJOR.MINOR` here while that read gave it whole, which
    /// hid nothing and left the two pages disagreeing.
    pub version: String,
    /// Uptime in seconds since the process started.
    pub uptime_seconds: u64,
    /// Number of active proxy connections (from config backends).
    pub active_connections: u64,
    /// HTTP proxy listen port.
    pub http_port: u16,
    /// HTTPS proxy listen port.
    pub https_port: u16,
    /// OS process id of the running proxy. After a hot binary upgrade
    /// (Story 8.4) the replacement process reports a fresh pid here, so
    /// an operator can confirm the swap took effect by watching this
    /// value change.
    pub pid: u32,
}

/// Cached `sysinfo::System` instance, kept in `AppState` to avoid the cost of
/// recreating it on every request.
pub struct SystemCache {
    sys: System,
}

impl Default for SystemCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemCache {
    /// Initialize the cache and perform a full first refresh.
    pub fn new() -> Self {
        // sysinfo 0.40 makes construction fallible for the platforms it
        // does not support; its Linux backend always succeeds, and Linux
        // is the only platform Lorica runs on.
        let mut sys = System::new_all().expect("sysinfo supports Linux");
        sys.refresh_all();
        Self { sys }
    }

    /// Get CPU usage percentage after refresh.
    pub fn cpu_usage_percent(&self) -> f32 {
        self.sys.global_cpu_usage()
    }

    /// Get used memory in bytes after refresh.
    pub fn memory_used_bytes(&self) -> u64 {
        self.sys.used_memory()
    }

    /// Get total memory in bytes after refresh.
    ///
    /// Paired with [`SystemCache::memory_used_bytes`] so a consumer
    /// can report a ratio rather than a bare figure; the cluster
    /// heartbeat sends both for exactly that reason.
    pub fn memory_total_bytes(&self) -> u64 {
        self.sys.total_memory()
    }

    /// Refresh only the metrics we need (CPU, memory, process).
    pub fn refresh(&mut self) {
        self.refresh_with_processes(&[]);
    }

    /// [`Self::refresh`], plus the processes `extra` names beside this
    /// one (a supervisor's workers).
    fn refresh_with_processes(&mut self, extra: &[Pid]) {
        self.sys.refresh_cpu_all();
        self.sys.refresh_memory();
        let mut pids = vec![Pid::from_u32(std::process::id())];
        pids.extend_from_slice(extra);
        self.sys
            .refresh_processes(sysinfo::ProcessesToUpdate::Some(&pids), true);
    }

    /// Memory, CPU and count summed over this process and `extra`, the
    /// ones [`Self::refresh_with_processes`] last read. A pid that names
    /// no process (a worker that just died) is left out.
    fn process_totals(&self, extra: &[Pid]) -> ProcessMetrics {
        let mut totals = ProcessMetrics {
            memory_bytes: 0,
            cpu_usage_percent: 0.0,
            process_count: 0,
        };
        let own = Pid::from_u32(std::process::id());
        for pid in std::iter::once(&own).chain(extra) {
            if let Some(process) = self.sys.process(*pid) {
                totals.memory_bytes += process.memory();
                totals.cpu_usage_percent += process.cpu_usage();
                totals.process_count += 1;
            }
        }
        totals
    }
}

/// GET /api/v1/system - return host, process, and proxy resource usage.
pub async fn get_system(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let worker_pids: Vec<Pid> = match state.worker_metrics() {
        Some(metrics) => metrics
            .snapshot()
            .await
            .iter()
            .filter_map(|w| u32::try_from(w.pid).ok().map(Pid::from_u32))
            .collect(),
        None => Vec::new(),
    };
    let mut sys_cache = state.system_cache.lock().await;
    sys_cache.refresh_with_processes(&worker_pids);
    let process = sys_cache.process_totals(&worker_pids);
    let sys = &sys_cache.sys;

    // Host CPU
    let cpu_usage = sys.global_cpu_usage();
    let cpu_count = sys.cpus().len();

    // Host memory
    let mem_total = sys.total_memory();
    let mem_used = sys.used_memory();
    let mem_percent = if mem_total > 0 {
        (mem_used as f64 / mem_total as f64) * 100.0
    } else {
        0.0
    };

    // Disk: two distinct entries, root (`/`) and the mount holding
    // the Lorica data-dir. We call statvfs(2) directly on each path
    // rather than summing `Disks::new_with_refreshed_list()`, for
    // two reasons: sysinfo's list-based aggregation double-counts
    // tmpfs / bind mounts / overlayfs, and sysinfo's
    // `available_space()` excludes reserved root blocks - which
    // inflates the computed "used" by the reserved pool (~5 % of
    // total on ext4 default). statvfs gives us the same numbers as
    // `df -h`.
    let disk_root = disk_usage_statvfs(std::path::Path::new("/"), "root");
    let disk_data = disk_usage_statvfs(&state.data_dir, "data");

    // Proxy info
    let uptime = state.started_at.elapsed().as_secs();
    let mut active_connections = state
        .active_connections
        .load(std::sync::atomic::Ordering::Relaxed);
    // In supervisor mode, the local counter is 0; read from aggregated workers
    if active_connections == 0 {
        if let Some(agg) = state.aggregated_metrics() {
            active_connections = agg.total_active_connections().await;
        }
    }

    let response = SystemResponse {
        host: HostMetrics {
            cpu_usage_percent: cpu_usage,
            cpu_count,
            memory_total_bytes: mem_total,
            memory_used_bytes: mem_used,
            memory_usage_percent: (mem_percent * 10.0).round() / 10.0,
            disk_root,
            disk_data,
        },
        process,
        proxy: ProxyInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_seconds: uptime,
            active_connections,
            http_port: state.http_port,
            https_port: state.https_port,
            pid: std::process::id(),
        },
    };

    Ok(json_data(response))
}

/// Run `statvfs(path)` and translate the result into a `DiskUsage`
/// that matches `df -h`'s columns:
///
/// - `total_bytes` = (f_blocks - reserved) * f_frsize, the capacity
///   visible to a non-root user. Matches df's "Size" column.
/// - `used_bytes`  = (f_blocks - f_bfree) * f_frsize, matches df's
///   "Used" column (the bytes currently written to the filesystem,
///   independent of the reserved-for-root pool).
/// - `usage_percent` = used / (used + avail), matches df's "Use%"
///   column exactly.
///
/// `label` is the role string surfaced in the JSON response
/// (`"root"` / `"data"`) ; we intentionally do NOT serialise the
/// absolute mount path - it is useful for reconnaissance on a
/// compromised session and the two labels are enough for an
/// operator to identify which filesystem is which.
///
/// Returns `None` if the path does not exist, is on a filesystem
/// that does not support statvfs, or the call fails.
///
/// Public because the cluster heartbeat samples the data directory's
/// filesystem the same way (Story 9.7 AC #3), and two implementations
/// of "how full is this disk" would be two places for the reserved-
/// blocks correction above to drift.
pub fn disk_usage_statvfs(path: &std::path::Path, label: &str) -> Option<DiskUsage> {
    let stat = nix::sys::statvfs::statvfs(path).ok()?;

    let frsize = stat.fragment_size();
    let blocks = stat.blocks();
    let free = stat.blocks_free();
    let avail = stat.blocks_available();
    let reserved = free.saturating_sub(avail);
    let used_blocks = blocks.saturating_sub(free);
    let visible_blocks = blocks.saturating_sub(reserved);

    let total_bytes = visible_blocks * frsize;
    let used_bytes = used_blocks * frsize;
    let avail_bytes = avail * frsize;
    let denom = used_bytes + avail_bytes;
    let percent = if denom > 0 {
        (used_bytes as f64 / denom as f64) * 100.0
    } else {
        0.0
    };

    Some(DiskUsage {
        mount_label: label.to_string(),
        total_bytes,
        used_bytes,
        usage_percent: (percent * 10.0).round() / 10.0,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::StatusCode;
    use sysinfo::Pid;

    use crate::server::Mode;
    use crate::tests::{body_json, send, setup_admin_and_login, test_state};
    use crate::workers::{AggregatedMetrics, WorkerMetrics};

    #[tokio::test]
    async fn the_system_read_reports_the_version_cluster_status_reports() {
        let (state, sessions, limiter) = test_state().await;
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let system = body_json(
            send(
                &state,
                &sessions,
                &limiter,
                "GET",
                "/api/v1/system",
                &admin,
                None,
            )
            .await,
        )
        .await;
        let cluster = body_json(
            send(
                &state,
                &sessions,
                &limiter,
                "GET",
                "/api/v1/cluster/status",
                &admin,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(
            system["data"]["proxy"]["version"],
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(
            system["data"]["proxy"]["version"],
            cluster["data"]["build_version"]
        );
    }

    #[tokio::test]
    async fn the_process_figures_cover_the_workers_the_supervisor_reports() {
        let (mut state, sessions, limiter) = test_state().await;
        let workers = Arc::new(WorkerMetrics::new());
        // This test process stands in for a worker: a pid that names a
        // live process, so the figures must count it a second time.
        workers
            .record_heartbeat(0, std::process::id() as i32, 1)
            .await;
        state.mode = Mode::Supervisor {
            worker_metrics: workers,
            aggregated_metrics: Arc::new(AggregatedMetrics::new()),
            metrics_refresher: None,
            worker_telemetry_clearer: None,
            upgrade_trigger: tokio::sync::mpsc::channel(1).0,
            worker_directives: tokio::sync::broadcast::channel(1).0,
        };
        let admin = setup_admin_and_login(&state, &sessions, &limiter).await;
        let response = send(
            &state,
            &sessions,
            &limiter,
            "GET",
            "/api/v1/system",
            &admin,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["data"]["process"]["process_count"], 2);

        let cache = state.system_cache.lock().await;
        let own = cache.process_totals(&[]);
        let summed = cache.process_totals(&[Pid::from_u32(std::process::id())]);
        assert_eq!(summed.memory_bytes, own.memory_bytes * 2);
    }
}
