use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// --- Probe Models ---

/// The HTTP methods an active probe may issue.
pub const PROBE_METHODS: [&str; 3] = ["GET", "HEAD", "POST"];
/// Shortest interval between two runs of a probe (s).
pub const PROBE_INTERVAL_S_MIN: i32 = 5;
/// Longest interval between two runs of a probe (s).
pub const PROBE_INTERVAL_S_MAX: i32 = 3_600;
/// Shortest per-run timeout of a probe (ms); the scheduler never waits
/// less.
pub const PROBE_REQUEST_TIMEOUT_MS_MIN: i32 = 1_000;
/// Longest per-run timeout of a probe (ms).
pub const PROBE_REQUEST_TIMEOUT_MS_MAX: i32 = 60_000;
/// Lowest status a probe may expect.
pub const PROBE_EXPECTED_STATUS_MIN: i32 = 100;
/// Highest status a probe may expect.
pub const PROBE_EXPECTED_STATUS_MAX: i32 = 599;
/// Longest request path a probe may carry, in bytes.
pub const PROBE_PATH_MAX_BYTES: usize = 1_024;

/// Active synthetic probe attached to a [`Route`]. Each enabled probe is
/// scheduled to issue `method path` against the route every `interval_s`
/// seconds and assert the response status equals `expected_status`
/// within `timeout_ms`.
///
/// [`Route`]: super::route::Route
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeConfig {
    /// Stable UUID; primary key of the `probes` table.
    pub id: String,
    /// `Route.id` this probe exercises.
    pub route_id: String,
    /// HTTP method issued by the probe (uppercase).
    pub method: String,
    /// Request-target path (`/foo?bar=baz` style).
    pub path: String,
    /// HTTP status the probe must see to count as a success.
    pub expected_status: i32,
    /// Interval in seconds between consecutive probe runs.
    pub interval_s: i32,
    /// Per-probe request timeout in milliseconds.
    pub timeout_ms: i32,
    /// Whether the probe is currently running (admin toggle).
    pub enabled: bool,
    /// Insert timestamp.
    pub created_at: DateTime<Utc>,
    /// Last-write timestamp.
    pub updated_at: DateTime<Utc>,
}

impl ProbeConfig {
    /// Why this probe cannot be stored, naming the field, or `Ok` when
    /// every field is within the bounds above: a method of
    /// [`PROBE_METHODS`], an origin-form path, and the ranges.
    ///
    /// ```
    /// # use lorica_config::models::ProbeConfig;
    /// let mut probe: ProbeConfig = serde_json::from_value(serde_json::json!({
    ///     "id": "p1", "route_id": "r1", "method": "GET", "path": "/healthz",
    ///     "expected_status": 200, "interval_s": 30, "timeout_ms": 5000,
    ///     "enabled": true, "created_at": "2026-01-01T00:00:00Z",
    ///     "updated_at": "2026-01-01T00:00:00Z",
    /// })).unwrap();
    /// assert!(probe.validate().is_ok());
    /// probe.method = "PATCH".into();
    /// assert!(probe.validate().unwrap_err().starts_with("method"));
    /// ```
    ///
    /// # Errors
    ///
    /// A message naming the first field out of bounds.
    pub fn validate(&self) -> Result<(), String> {
        if !PROBE_METHODS.contains(&self.method.as_str()) {
            return Err(format!(
                "method must be one of {} (got `{}`)",
                PROBE_METHODS.join(", "),
                self.method
            ));
        }
        if !self.path.starts_with('/')
            || self.path.len() > PROBE_PATH_MAX_BYTES
            || self
                .path
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(format!(
                "path must start with `/`, hold no whitespace and be at most \
                 {PROBE_PATH_MAX_BYTES} bytes"
            ));
        }
        let ranges = [
            (
                "expected_status",
                self.expected_status,
                PROBE_EXPECTED_STATUS_MIN,
                PROBE_EXPECTED_STATUS_MAX,
            ),
            (
                "interval_s",
                self.interval_s,
                PROBE_INTERVAL_S_MIN,
                PROBE_INTERVAL_S_MAX,
            ),
            (
                "timeout_ms",
                self.timeout_ms,
                PROBE_REQUEST_TIMEOUT_MS_MIN,
                PROBE_REQUEST_TIMEOUT_MS_MAX,
            ),
        ];
        for (field, value, min, max) in ranges {
            if !(min..=max).contains(&value) {
                return Err(format!("{field} must be in {min}..={max} (got {value})"));
            }
        }
        Ok(())
    }
}

/// One historical probe execution result, returned by
/// `ConfigStore::list_probe_results`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResultRow {
    /// Auto-incremented row id.
    pub id: i64,
    /// `ProbeConfig.id` this row was produced by.
    pub probe_id: String,
    /// Cached `Route.id` at the time of the probe run (denormalised).
    pub route_id: String,
    /// HTTP status returned by the upstream.
    pub status_code: u16,
    /// Wire latency observed by the probe (ms).
    pub latency_ms: u64,
    /// Whether `status_code` matched `ProbeConfig.expected_status`.
    pub success: bool,
    /// Error surface for connect / read failures. `None` on success.
    pub error: Option<String>,
    /// RFC 3339 timestamp of the probe execution.
    pub executed_at: String,
}
