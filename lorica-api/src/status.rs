//! Aggregate counts of routes, backends, and certificates for the dashboard
//! landing page.

use std::collections::HashSet;

use axum::extract::Extension;
use axum::Json;
use lorica_config::models::{
    HealthStatus, LifecycleState, Role, Route, RouteBackend, StreamBackend,
};
use serde::Serialize;

use crate::acme::ExpiryTier;
use crate::db::db_blocking;
use crate::error::{json_data, ApiError};
use crate::middleware::auth::Session;
use crate::server::AppState;

/// Snapshot returned by `GET /api/v1/status` summarizing the proxy fleet.
#[derive(Serialize)]
pub struct StatusResponse {
    /// Number of routes in the `routes` table.
    pub routes_count: usize,
    /// Number of backends in the `backends` table.
    pub backends_count: usize,
    /// Backends with `health_status == Healthy`.
    pub backends_healthy: usize,
    /// Backends with `health_status == Degraded`.
    pub backends_degraded: usize,
    /// Backends with `health_status == Down`.
    pub backends_down: usize,
    /// Backends with `health_status == Unknown`: not probed yet, or
    /// with no active check. With the three above it sums to
    /// `backends_count`.
    pub backends_unknown: usize,
    /// Backends being drained (`lifecycle_state == Closing`), whatever
    /// their health: a count across the four above, not a fifth part.
    pub backends_draining: usize,
    /// The same counts, split by what each backend serves.
    pub backends_by_use: BackendsByUse,
    /// Number of certificates in the `certificates` table.
    pub certificates_count: usize,
    /// Certificates past their `not_after`.
    pub certificates_expired: usize,
    /// Certificates not expired with at most `cert_critical_days` left.
    pub certificates_critical: usize,
    /// Certificates with more than `cert_critical_days` and at most
    /// `cert_warning_days` left.
    pub certificates_warning: usize,
    /// The three above summed: every certificate inside the warning
    /// threshold, expired ones included. Kept for the readers of the
    /// field from before the tiers; it counted a fixed 30 days then.
    pub certificates_expiring_soon: usize,
    /// The setting `cert_warning_days`, the threshold the tiers above
    /// were counted on, so a reader can say what they mean without a
    /// second read.
    pub cert_warning_days: i32,
    /// The setting `cert_critical_days`, the other threshold.
    pub cert_critical_days: i32,
    /// Whether this node is persisting its audit trail, access logs and
    /// WAF events; the dashboard shows a banner on every page while not.
    pub log_store: LogStoreStatus,
}

/// Backend health counts of one set of backends.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct BackendHealthCounts {
    /// Backends in the set.
    pub total: usize,
    /// Of those, `health_status == Healthy`.
    pub healthy: usize,
    /// Of those, `health_status == Degraded`.
    pub degraded: usize,
    /// Of those, `health_status == Down`.
    pub down: usize,
    /// Of those, `health_status == Unknown`.
    pub unknown: usize,
    /// Of those, being drained (`lifecycle_state == Closing`), counted
    /// apart from their health.
    pub draining: usize,
}

impl BackendHealthCounts {
    fn count(&mut self, health: &HealthStatus, lifecycle: &LifecycleState) {
        self.total += 1;
        match health {
            HealthStatus::Healthy => self.healthy += 1,
            HealthStatus::Degraded => self.degraded += 1,
            HealthStatus::Down => self.down += 1,
            HealthStatus::Unknown => self.unknown += 1,
        }
        if *lifecycle == LifecycleState::Closing {
            self.draining += 1;
        }
    }
}

/// Every backend's health counts by what it serves: a route serves the
/// backends of its list (`route_backends`) and the ones its path rules,
/// header rules, traffic splits and mirror name
/// ([`Route::backend_references`], the list the fleet cut and the
/// delete guard read), a stream the backends it links
/// (`stream_backends`, primaries, backups and TLS rules alike). The
/// four sets partition the backends.
///
/// Counts, never names, so the split goes in the status every role
/// reads: which streams use a backend stays with the stream reads.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct BackendsByUse {
    /// Backends some route uses and no stream does.
    pub routes: BackendHealthCounts,
    /// Backends some stream uses and no route does. A UDP stream's
    /// backends have no active check yet, so they stay `unknown`.
    pub streams: BackendHealthCounts,
    /// Backends both a route and a stream use.
    pub both: BackendHealthCounts,
    /// Backends nothing uses.
    pub unused: BackendHealthCounts,
}

/// The ids of every backend a route serves: the routes' backend lists
/// and what each route's own fields name.
pub fn backends_routes_serve<'a>(
    route_links: &'a [RouteBackend],
    routes: &'a [Route],
) -> HashSet<&'a str> {
    route_links
        .iter()
        .map(|link| link.backend_id.as_str())
        .chain(routes.iter().flat_map(Route::backend_references))
        .collect()
}

/// The overall counts and the split by use of `backends`, each given as
/// `(id, health, lifecycle)`; `on_routes` is [`backends_routes_serve`].
pub fn backend_counts<'a>(
    backends: impl IntoIterator<Item = (&'a str, &'a HealthStatus, &'a LifecycleState)>,
    on_routes: &HashSet<&str>,
    stream_links: &[StreamBackend],
) -> (BackendHealthCounts, BackendsByUse) {
    let on_streams: HashSet<&str> = stream_links.iter().map(|l| l.backend_id.as_str()).collect();
    let mut all = BackendHealthCounts::default();
    let mut by_use = BackendsByUse::default();
    for (id, health, lifecycle) in backends {
        all.count(health, lifecycle);
        let set = match (on_routes.contains(id), on_streams.contains(id)) {
            (true, false) => &mut by_use.routes,
            (false, true) => &mut by_use.streams,
            (true, true) => &mut by_use.both,
            (false, false) => &mut by_use.unused,
        };
        set.count(health, lifecycle);
    }
    (all, by_use)
}

/// Certificates by expiry tier.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CertificateExpiryCounts {
    /// [`ExpiryTier::Expired`].
    pub expired: usize,
    /// [`ExpiryTier::Critical`].
    pub critical: usize,
    /// [`ExpiryTier::Warning`].
    pub warning: usize,
}

/// Count `not_afters` by [`crate::acme::expiry_tier`] at `now`, on the
/// thresholds the expiry reminders use.
pub fn certificate_expiry_counts(
    not_afters: impl IntoIterator<Item = chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
    warning_days: i32,
    critical_days: i32,
) -> CertificateExpiryCounts {
    let mut counts = CertificateExpiryCounts::default();
    for not_after in not_afters {
        match crate::acme::expiry_tier(not_after, now, warning_days, critical_days) {
            Some(ExpiryTier::Expired) => counts.expired += 1,
            Some(ExpiryTier::Critical) => counts.critical += 1,
            Some(ExpiryTier::Warning) => counts.warning += 1,
            None => {}
        }
    }
    counts
}

/// The node's access-log store, as `GET /api/v1/status` reports it.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct LogStoreStatus {
    /// `false` while this process, or any worker, has no open store.
    pub persisting: bool,
    /// Why not, while `persisting` is `false`. The open error itself
    /// only for Operator and above; see [`log_store_status`].
    pub cause: Option<String>,
}

/// What a Viewer reads in place of this process's open error.
const WITHHELD_CAUSE: &str =
    "this node could not open access-log.db (the cause is in its journal, and shown to Operators)";

/// Why this node is not persisting to its access-log store, or `None`
/// when every process holds one.
///
/// Reads this process's registered slot and, in supervisor mode, the
/// state each worker last reported. One answer for the status
/// endpoint, the dashboard banner and the log-store alerts, so the
/// three cannot disagree on whether the node is degraded.
pub fn log_store_failure() -> Option<String> {
    describe_log_store_failure(
        own_log_store_failure(),
        &crate::metrics::workers_without_log_store(),
    )
}

fn own_log_store_failure() -> Option<String> {
    crate::server::process_log_store().and_then(crate::server::LogStoreSlot::failure)
}

/// The log-store part of the status, as `role` may read it.
///
/// The open error is SQLite's text, which names the data directory and
/// can name tables and columns: system internals, which the API withholds
/// from a Viewer elsewhere too (`GET /settings` blanks the log pipeline's
/// topology below Operator). A Viewer still learns that the node is not
/// persisting and which process failed, which is what the banner is for.
pub fn log_store_status(
    role: Role,
    own_failure: Option<String>,
    failed_workers: &[u32],
) -> LogStoreStatus {
    let own_failure = if role < Role::Operator {
        own_failure.map(|_| WITHHELD_CAUSE.to_string())
    } else {
        own_failure
    };
    let cause = describe_log_store_failure(own_failure, failed_workers);
    LogStoreStatus {
        persisting: cause.is_none(),
        cause,
    }
}

/// Combine this process's failure and the failed workers into one cause.
///
/// A worker's cause stays in that worker's own log: the report it sends
/// carries the state, not the error text.
pub fn describe_log_store_failure(own: Option<String>, failed_workers: &[u32]) -> Option<String> {
    let workers = (!failed_workers.is_empty()).then(|| {
        let ids: Vec<String> = failed_workers.iter().map(u32::to_string).collect();
        let noun = if ids.len() == 1 { "worker" } else { "workers" };
        format!(
            "{noun} {} could not open access-log.db (the cause is in the worker log)",
            ids.join(", ")
        )
    });
    match (own, workers) {
        (Some(own), Some(workers)) => Some(format!("{own}; {workers}")),
        (own, workers) => own.or(workers),
    }
}

/// GET /api/v1/status - return aggregate counts of routes, backends (by
/// health and by use), and certificates (by expiry tier, on the
/// operator's thresholds).
pub async fn get_status(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (routes, backends, route_links, stream_links, certs, settings) =
        db_blocking(&state.store, move |store| {
            Ok::<_, ApiError>((
                store.list_routes()?,
                store.list_backends()?,
                store.list_route_backends()?,
                store.list_stream_backends()?,
                store.list_certificates_without_private_keys()?,
                store.get_global_settings()?,
            ))
        })
        .await?;

    let (all, backends_by_use) = backend_counts(
        backends
            .iter()
            .map(|b| (b.id.as_str(), &b.health_status, &b.lifecycle_state)),
        &backends_routes_serve(&route_links, &routes),
        &stream_links,
    );
    let expiry = certificate_expiry_counts(
        certs.iter().map(|c| c.not_after),
        chrono::Utc::now(),
        settings.cert_warning_days,
        settings.cert_critical_days,
    );

    let response = StatusResponse {
        routes_count: routes.len(),
        backends_count: all.total,
        backends_healthy: all.healthy,
        backends_degraded: all.degraded,
        backends_down: all.down,
        backends_unknown: all.unknown,
        backends_draining: all.draining,
        backends_by_use,
        certificates_count: certs.len(),
        certificates_expired: expiry.expired,
        certificates_critical: expiry.critical,
        certificates_warning: expiry.warning,
        certificates_expiring_soon: expiry.expired + expiry.critical + expiry.warning,
        cert_warning_days: settings.cert_warning_days,
        cert_critical_days: settings.cert_critical_days,
        log_store: log_store_status(
            session.role,
            own_log_store_failure(),
            &crate::metrics::workers_without_log_store(),
        ),
    };

    Ok(json_data(response))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cause_names_this_process_then_the_failed_workers() {
        assert_eq!(describe_log_store_failure(None, &[]), None);
        assert_eq!(
            describe_log_store_failure(Some("disk full".to_string()), &[]).as_deref(),
            Some("disk full")
        );
        assert_eq!(
            describe_log_store_failure(None, &[2]).as_deref(),
            Some("worker 2 could not open access-log.db (the cause is in the worker log)")
        );
        assert_eq!(
            describe_log_store_failure(Some("disk full".to_string()), &[0, 3]).as_deref(),
            Some(
                "disk full; workers 0, 3 could not open access-log.db (the cause is in the worker log)"
            )
        );
    }

    /// The text rusqlite gives for a file it cannot open, path included.
    const OPEN_ERROR: &str = "failed to open access log database: unable to open database \
                              file: /var/lib/lorica/access-log.db";

    const ROLES: [Role; 3] = [Role::Viewer, Role::Operator, Role::SuperAdmin];

    #[test]
    fn a_viewer_learns_the_node_is_down_but_not_the_open_error() {
        let viewer = log_store_status(Role::Viewer, Some(OPEN_ERROR.to_string()), &[]);
        assert!(!viewer.persisting);
        let cause = viewer.cause.expect("the banner still has something to say");
        assert!(!cause.contains("/var/lib"), "{cause}");
        assert!(!cause.contains("unable to open"), "{cause}");
        assert!(cause.contains("access-log.db"), "{cause}");
    }

    #[test]
    fn operators_and_above_read_the_open_error() {
        for role in ROLES.into_iter().filter(|role| *role >= Role::Operator) {
            let status = log_store_status(role, Some(OPEN_ERROR.to_string()), &[]);
            assert!(!status.persisting, "{role:?}");
            assert_eq!(status.cause.as_deref(), Some(OPEN_ERROR), "{role:?}");
        }
    }

    #[test]
    fn every_role_reads_which_workers_failed() {
        for role in ROLES {
            let status = log_store_status(role, None, &[2]);
            assert!(!status.persisting, "{role:?}");
            assert_eq!(
                status.cause,
                describe_log_store_failure(None, &[2]),
                "{role:?}"
            );
        }
    }

    #[test]
    fn a_healthy_node_reports_persisting_to_every_role() {
        for role in ROLES {
            assert_eq!(
                log_store_status(role, None, &[]),
                LogStoreStatus {
                    persisting: true,
                    cause: None
                },
                "{role:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_status_endpoint_answers_with_the_log_store() {
        let (state, _, _) = crate::tests::test_state().await;
        let now = chrono::Utc::now();
        let session = Session {
            user_id: "user01".into(),
            username: "user01".into(),
            role: Role::Viewer,
            created_at: now,
            expires_at: now + chrono::Duration::hours(1),
            must_change_password: false,
        };
        let Json(body) = get_status(Extension(state), Extension(session))
            .await
            .expect("status answers");
        let persisting = body["data"]["log_store"]["persisting"]
            .as_bool()
            .expect("`persisting` is a boolean");
        assert_eq!(body["data"]["log_store"]["cause"].is_string(), !persisting);
        for field in [
            "backends_unknown",
            "backends_draining",
            "certificates_expired",
            "certificates_critical",
            "certificates_warning",
            "certificates_expiring_soon",
            "cert_warning_days",
            "cert_critical_days",
        ] {
            assert!(body["data"][field].is_u64(), "{field}");
        }
        for set in ["routes", "streams", "both", "unused"] {
            assert!(
                body["data"]["backends_by_use"][set]["total"].is_u64(),
                "{set}"
            );
        }
    }

    fn route_link(backend_id: &str) -> RouteBackend {
        RouteBackend {
            route_id: "route01".to_string(),
            backend_id: backend_id.to_string(),
        }
    }

    #[test]
    fn the_health_counts_add_up_and_the_split_partitions_the_backends() {
        use HealthStatus::{Degraded, Down, Healthy, Unknown};
        let normal = LifecycleState::Normal;
        let closing = LifecycleState::Closing;
        let backends: [(&str, HealthStatus, LifecycleState); 6] = [
            ("web01", Healthy, normal.clone()),
            ("web02", Down, closing.clone()),
            ("db01", Unknown, normal.clone()),
            ("db02", Degraded, normal.clone()),
            ("both01", Healthy, closing),
            ("idle01", Unknown, normal),
        ];
        let routes = [
            route_link("web01"),
            route_link("web02"),
            route_link("both01"),
        ];
        let streams = [
            StreamBackend::primary("stream01", "db01"),
            StreamBackend {
                backup: true,
                ..StreamBackend::primary("stream01", "db02")
            },
            StreamBackend::primary("stream02", "both01"),
        ];
        let (all, by_use) = backend_counts(
            backends.iter().map(|(id, h, l)| (*id, h, l)),
            &backends_routes_serve(&routes, &[]),
            &streams,
        );

        assert_eq!(all.total, backends.len());
        assert_eq!(
            all.healthy + all.degraded + all.down + all.unknown,
            all.total
        );
        assert_eq!((all.unknown, all.draining), (2, 2));
        let sets = [
            &by_use.routes,
            &by_use.streams,
            &by_use.both,
            &by_use.unused,
        ];
        assert_eq!(sets.iter().map(|s| s.total).sum::<usize>(), all.total);
        assert_eq!(sets.iter().map(|s| s.draining).sum::<usize>(), all.draining);
        assert_eq!(
            by_use.routes,
            BackendHealthCounts {
                total: 2,
                healthy: 1,
                down: 1,
                draining: 1,
                ..BackendHealthCounts::default()
            }
        );
        assert_eq!(
            by_use.streams,
            BackendHealthCounts {
                total: 2,
                degraded: 1,
                unknown: 1,
                ..BackendHealthCounts::default()
            }
        );
        assert_eq!(
            by_use.both,
            BackendHealthCounts {
                total: 1,
                healthy: 1,
                draining: 1,
                ..BackendHealthCounts::default()
            }
        );
        assert_eq!(
            by_use.unused,
            BackendHealthCounts {
                total: 1,
                unknown: 1,
                ..BackendHealthCounts::default()
            }
        );
    }

    /// A backend a route reaches only through a path rule is served by
    /// that route, as the fleet cut and the delete guard count it, and
    /// not unused.
    #[tokio::test]
    async fn a_backend_a_route_names_in_a_rule_counts_as_serving_routes() {
        use axum::http::StatusCode;
        use serde_json::json;

        let (state, sessions, limiter) = crate::tests::test_state().await;
        let cookie = crate::tests::setup_admin_and_login(&state, &sessions, &limiter).await;
        let call = |method: &'static str, uri: String, body: Option<serde_json::Value>| {
            let (state, sessions, limiter, cookie) = (&state, &sessions, &limiter, &cookie);
            async move {
                let response =
                    crate::tests::send(state, sessions, limiter, method, &uri, cookie, body).await;
                let status = response.status();
                (status, crate::tests::body_json(response).await)
            }
        };
        let mut backend_ids = Vec::new();
        for octet in [30, 31] {
            let (status, answer) = call(
                "POST",
                "/api/v1/backends".to_string(),
                Some(json!({
                    "address": format!("192.0.2.{octet}:8080"),
                    "health_check_enabled": false,
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{answer}");
            backend_ids.push(answer["data"]["id"].as_str().expect("an id").to_string());
        }
        let (status, answer) = call(
            "POST",
            "/api/v1/routes".to_string(),
            Some(json!({ "hostname": "app.example.com" })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        let route_id = answer["data"]["id"].as_str().expect("an id").to_string();
        {
            let store = state.store.lock().await;
            let mut route = store
                .get_route(&route_id)
                .expect("store read")
                .expect("the route is stored");
            route.path_rules = vec![lorica_config::models::PathRule {
                path: "/api".to_string(),
                backend_ids: Some(vec![backend_ids[0].clone()]),
                ..lorica_config::models::PathRule::default()
            }];
            store.update_route(&route).expect("store write");
        }

        let (status, answer) = call("GET", "/api/v1/status".to_string(), None).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let by_use = &answer["data"]["backends_by_use"];
        assert_eq!(by_use["routes"]["total"], 1, "{by_use}");
        assert_eq!(by_use["unused"]["total"], 1, "{by_use}");
    }

    #[test]
    fn certificates_are_counted_on_the_operators_thresholds() {
        let now = chrono::Utc::now();
        let defaults = lorica_config::models::GlobalSettings::default();
        let (warning, critical) = (defaults.cert_warning_days, defaults.cert_critical_days);
        let days = |n: i32| now + chrono::Duration::days(i64::from(n));
        let not_afters = [
            now - chrono::Duration::seconds(1),
            now + chrono::Duration::hours(1),
            days(critical),
            days(critical + 1),
            days(warning),
            days(warning + 1),
        ];
        let counts = certificate_expiry_counts(not_afters, now, warning, critical);
        assert_eq!(
            counts,
            CertificateExpiryCounts {
                expired: 1,
                critical: 2,
                warning: 2,
            }
        );
    }
}
