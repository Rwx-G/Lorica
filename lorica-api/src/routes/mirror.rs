//! Request mirroring configuration types and validator.

use lorica_config::models::{
    MIRROR_MAX_BODY_BYTES_DEFAULT, MIRROR_SAMPLE_PERCENT_DEFAULT, MIRROR_TIMEOUT_MS_DEFAULT,
};
use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// Request mirroring configuration (shadow backends, sample percent, body cap, timeout).
#[derive(Serialize, Deserialize, Clone)]
pub struct MirrorConfigRequest {
    /// Backend IDs that receive shadow copies.
    #[serde(default)]
    pub backend_ids: Vec<String>,
    /// Percentage of eligible requests to mirror (0..=100).
    #[serde(default = "default_mirror_sample_percent")]
    pub sample_percent: u8,
    /// Per-mirror-request timeout (ms).
    #[serde(default = "default_mirror_timeout_ms")]
    pub timeout_ms: u32,
    /// Maximum request body to buffer for mirroring (bytes).
    #[serde(default = "default_mirror_max_body_bytes")]
    pub max_body_bytes: u32,
}

fn default_mirror_sample_percent() -> u8 {
    MIRROR_SAMPLE_PERCENT_DEFAULT
}
fn default_mirror_timeout_ms() -> u32 {
    MIRROR_TIMEOUT_MS_DEFAULT
}
fn default_mirror_max_body_bytes() -> u32 {
    MIRROR_MAX_BODY_BYTES_DEFAULT
}

/// Validate a MirrorConfigRequest and convert to stored model: a
/// non-empty, trimmed and deduplicated id list, and a sample percent,
/// timeout and body cap in range.
///
/// The ids are not looked up among the stored backends here: the route
/// write does it under the store lock, for every sub-resource that names
/// backends, and refuses an id that names none. A backend a mirror names
/// cannot be deleted from under it: the delete answers 409 while a
/// route's mirror names it, and a drain delete checks again before it
/// removes the row. An id that still names no backend (a row written
/// before the check existed) is skipped when the proxy builds its
/// configuration, with a warning, and the mirror sends to the ids that
/// resolve.
pub(super) fn build_mirror_config(
    body: &MirrorConfigRequest,
) -> Result<lorica_config::models::MirrorConfig, ApiError> {
    // The shared rule runs on the request as sent, the one the TOML
    // import runs on a stored mirror; the ids are then trimmed and
    // deduplicated so the engine does not spawn two sub-requests to
    // the same shadow.
    lorica_config::validation::route::validate_mirror(&lorica_config::models::MirrorConfig {
        backend_ids: body.backend_ids.clone(),
        sample_percent: body.sample_percent,
        timeout_ms: body.timeout_ms,
        max_body_bytes: body.max_body_bytes,
    })
    .map_err(ApiError::BadRequest)?;
    let mut seen = std::collections::HashSet::new();
    let backend_ids = body
        .backend_ids
        .iter()
        .map(|id| id.trim().to_string())
        .filter(|id| seen.insert(id.clone()))
        .collect();
    Ok(lorica_config::models::MirrorConfig {
        backend_ids,
        sample_percent: body.sample_percent,
        timeout_ms: body.timeout_ms,
        max_body_bytes: body.max_body_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mirror_req(backends: Vec<&str>, pct: u8, timeout: u32) -> MirrorConfigRequest {
        MirrorConfigRequest {
            backend_ids: backends.into_iter().map(String::from).collect(),
            sample_percent: pct,
            timeout_ms: timeout,
            max_body_bytes: 1_048_576,
        }
    }

    #[test]
    fn build_mirror_accepts_valid() {
        let built =
            build_mirror_config(&mirror_req(vec!["b1", "b2"], 25, 3000)).expect("test setup");
        assert_eq!(built.backend_ids, vec!["b1".to_string(), "b2".to_string()]);
        assert_eq!(built.sample_percent, 25);
        assert_eq!(built.timeout_ms, 3000);
    }

    #[test]
    fn build_mirror_rejects_empty_backend_list() {
        let err = build_mirror_config(&mirror_req(vec![], 100, 5000)).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("must not be empty")));
    }

    #[test]
    fn build_mirror_rejects_sample_over_100() {
        let err = build_mirror_config(&mirror_req(vec!["b"], 101, 5000)).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("0..=100")));
    }

    #[test]
    fn build_mirror_rejects_zero_timeout() {
        let err = build_mirror_config(&mirror_req(vec!["b"], 50, 0)).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("> 0")));
    }

    #[test]
    fn build_mirror_rejects_over_60s_timeout() {
        let err = build_mirror_config(&mirror_req(vec!["b"], 50, 60_001)).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("60000")));
    }

    #[test]
    fn build_mirror_rejects_blank_backend_id() {
        let err = build_mirror_config(&mirror_req(vec!["   "], 50, 5000)).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("non-empty")));
    }

    #[test]
    fn build_mirror_dedups_backend_ids() {
        // Duplicate backend IDs would spawn two sub-requests to the same
        // shadow per primary request, which is wasteful and skews any
        // load/error metrics the operator is watching on the shadow.
        let built =
            build_mirror_config(&mirror_req(vec!["b1", "b2", "b1"], 50, 5000)).expect("test setup");
        assert_eq!(built.backend_ids, vec!["b1".to_string(), "b2".to_string()]);
    }

    #[test]
    fn build_mirror_trims_backend_ids() {
        let built = build_mirror_config(&mirror_req(vec!["  b1  "], 50, 5000)).expect("test setup");
        assert_eq!(built.backend_ids, vec!["b1".to_string()]);
    }

    #[test]
    fn build_mirror_rejects_excessive_max_body_bytes() {
        // Cap is 128 MiB. Operator writing 512 MB would blow memory
        // under the 256 concurrent-mirror cap.
        let mut req = mirror_req(vec!["b"], 50, 5000);
        req.max_body_bytes = 256 * 1_048_576;
        let err = build_mirror_config(&req).expect_err("test setup");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("128 MiB")));
    }

    #[test]
    fn build_mirror_accepts_zero_max_body_bytes_as_headers_only() {
        // 0 = opt into headers-only mirroring (the old v1 behaviour).
        // Explicitly allowed, not an error.
        let mut req = mirror_req(vec!["b"], 50, 5000);
        req.max_body_bytes = 0;
        let built = build_mirror_config(&req).expect("test setup");
        assert_eq!(built.max_body_bytes, 0);
    }
}
