//! Canary traffic split types and validators.

use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// Canary traffic split assigning a percent of traffic to a backend pool.
#[derive(Serialize, Deserialize, Clone)]
pub struct TrafficSplitRequest {
    /// Human-readable split label (shown in dashboards).
    #[serde(default)]
    pub name: String,
    /// Percentage of eligible traffic that hits this split (0..=100).
    pub weight_percent: u8,
    /// Backend IDs serving this split.
    #[serde(default)]
    pub backend_ids: Vec<String>,
}

/// Convert a traffic split request to the stored model, its name
/// trimmed, held to
/// [`validate_traffic_split`](lorica_config::validation::route::validate_traffic_split),
/// the rule the TOML import applies too.
pub(super) fn build_traffic_split(
    body: &TrafficSplitRequest,
) -> Result<lorica_config::models::TrafficSplit, ApiError> {
    let split = lorica_config::models::TrafficSplit {
        name: body.name.trim().to_string(),
        weight_percent: body.weight_percent,
        backend_ids: body.backend_ids.clone(),
    };
    lorica_config::validation::route::validate_traffic_split(&split)
        .map_err(ApiError::BadRequest)?;
    Ok(split)
}

/// Per-route check: each split and their cumulative weight, by
/// [`validate_traffic_splits`](lorica_config::validation::route::validate_traffic_splits).
pub(super) fn validate_traffic_splits(
    splits: &[lorica_config::models::TrafficSplit],
) -> Result<(), ApiError> {
    lorica_config::validation::route::validate_traffic_splits(splits).map_err(ApiError::BadRequest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(name: &str, w: u8, ids: &[&str]) -> TrafficSplitRequest {
        TrafficSplitRequest {
            name: name.into(),
            weight_percent: w,
            backend_ids: ids.iter().map(|s| (*s).into()).collect(),
        }
    }

    #[test]
    fn build_traffic_split_rejects_weight_over_100() {
        let req = split("bad", 150, &["b"]);
        let err = build_traffic_split(&req).expect_err("should reject");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("must be 0..=100")));
    }

    #[test]
    fn build_traffic_split_rejects_non_zero_weight_without_backends() {
        // Split that would consume a weight band but divert to nothing -
        // operator typo; surface as 400 instead of silently swallowing
        // traffic on reload.
        let req = split("typo", 5, &[]);
        let err = build_traffic_split(&req).expect_err("should reject");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("at least one backend")));
    }

    #[test]
    fn build_traffic_split_accepts_zero_weight_with_no_backends() {
        // Zero-weight entry is a valid "prepared but disabled" state,
        // used while staging a rollout.
        let req = split("", 0, &[]);
        assert!(build_traffic_split(&req).is_ok());
    }

    #[test]
    fn build_traffic_split_trims_name() {
        let req = split("  v2  ", 5, &["b"]);
        let built = build_traffic_split(&req).expect("test setup");
        assert_eq!(built.name, "v2");
    }

    #[test]
    fn validate_traffic_splits_rejects_cumulative_over_100() {
        let splits = vec![
            build_traffic_split(&split("a", 60, &["x"])).expect("test setup"),
            build_traffic_split(&split("b", 50, &["y"])).expect("test setup"),
        ];
        let err = validate_traffic_splits(&splits).expect_err("should reject");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("<= 100")));
    }

    #[test]
    fn validate_traffic_splits_accepts_cumulative_exactly_100() {
        let splits = vec![
            build_traffic_split(&split("a", 40, &["x"])).expect("test setup"),
            build_traffic_split(&split("b", 60, &["y"])).expect("test setup"),
        ];
        assert!(validate_traffic_splits(&splits).is_ok());
    }

    #[test]
    fn validate_traffic_splits_empty_is_ok() {
        assert!(validate_traffic_splits(&[]).is_ok());
    }

    #[test]
    fn build_traffic_split_rejects_name_too_long() {
        let name: String = "a".repeat(200);
        let req = split(&name, 5, &["b"]);
        let err = build_traffic_split(&req).expect_err("should reject");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("128")));
    }

    #[test]
    fn build_traffic_split_rejects_control_char_in_name() {
        let req = split("bad\nname", 5, &["b"]);
        let err = build_traffic_split(&req).expect_err("should reject");
        assert!(matches!(err, ApiError::BadRequest(ref m) if m.contains("control character")));
    }
}
