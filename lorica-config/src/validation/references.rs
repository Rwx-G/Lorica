//! The rule that a route names only backends that exist, held by the
//! route write handlers against the store and by the TOML import against
//! the file's own backends.
//!
//! A route's path rules, header rules, traffic splits and mirror carry
//! backend ids in the row itself ([`Route::backend_references`]), outside
//! the `route_backends` foreign key. An id that names no backend is not
//! refused by the database: the proxy then serves the rule from an empty
//! pool, or a header rule falls back to the default pool, without a word.

use std::collections::HashSet;

use crate::models::Route;

/// Refuse a route whose path rules, header rules, traffic splits or
/// mirror name a backend that is not among `known`.
///
/// # Errors
///
/// The operator-facing reason, naming the first unknown id; the caller
/// prefixes the route when it has to name it.
///
/// ```
/// use std::collections::HashSet;
/// use lorica_config::validation::references::validate_backend_references;
/// # fn demo(route: lorica_config::models::Route) {
/// let known: HashSet<&str> = route.backend_references().into_iter().collect();
/// assert!(validate_backend_references(&route, &known).is_ok());
/// # }
/// ```
pub fn validate_backend_references(route: &Route, known: &HashSet<&str>) -> Result<(), String> {
    match route
        .backend_references()
        .into_iter()
        .find(|id| !known.contains(id))
    {
        Some(unknown) => Err(format!(
            "a path rule, header rule, traffic split or mirror names backend {unknown}, which \
             does not exist"
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{HeaderRule, PathRule, TrafficSplit};

    fn route() -> Route {
        serde_json::from_value(serde_json::json!({
            "id": "r1", "hostname": "app.example.com", "path_prefix": "/",
            "certificate_id": null, "load_balancing": "round_robin",
            "waf_enabled": false, "waf_mode": "detection", "enabled": true,
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
        }))
        .expect("test setup: a minimal route")
    }

    #[test]
    fn a_route_naming_only_known_backends_passes() {
        let mut route = route();
        assert!(validate_backend_references(&route, &HashSet::new()).is_ok());
        route.path_rules = vec![PathRule {
            path: "/api".to_string(),
            backend_ids: Some(vec!["b-1".to_string()]),
            ..PathRule::default()
        }];
        let known: HashSet<&str> = ["b-1"].into_iter().collect();
        assert!(validate_backend_references(&route, &known).is_ok());
    }

    #[test]
    fn each_sub_resource_naming_an_unknown_backend_is_refused() {
        let named = |route: Route| {
            let reason = validate_backend_references(&route, &["b-1"].into_iter().collect())
                .expect_err("an unknown backend");
            assert!(reason.contains("b-ghost"), "{reason}");
        };
        let mut path = route();
        path.path_rules = vec![PathRule {
            path: "/api".to_string(),
            backend_ids: Some(vec!["b-1".to_string(), "b-ghost".to_string()]),
            ..PathRule::default()
        }];
        named(path);
        let mut header = route();
        header.header_rules = vec![HeaderRule {
            header_name: "X-Tenant".to_string(),
            backend_ids: vec!["b-ghost".to_string()],
            ..HeaderRule::default()
        }];
        named(header);
        let mut split = route();
        split.traffic_splits = vec![TrafficSplit {
            weight_percent: 10,
            backend_ids: vec!["b-ghost".to_string()],
            ..TrafficSplit::default()
        }];
        named(split);
        let mut mirror = route();
        mirror.mirror = Some(
            serde_json::from_value(serde_json::json!({ "backend_ids": ["b-ghost"] }))
                .expect("test setup: a mirror block"),
        );
        named(mirror);
    }
}
