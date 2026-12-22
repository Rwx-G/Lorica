//! Role-based authorization middleware (Story 8.3 AC #6).
//!
//! Runs AFTER [`super::auth::require_auth`] on the protected router,
//! so the [`Session`] extension (with its role) is always present.
//!
//! The whole authorization matrix lives in [`required_role`] instead
//! of per-route layers or in-handler macros, for three reasons:
//! the policy stays reviewable in one screen; the default for any
//! state-mutating method is fail-closed (Operator minimum, so a new
//! endpoint added without touching this file cannot be mutated by a
//! Viewer); and WebSocket upgrades are covered at upgrade time like
//! any other GET.
//!
//! Handler-level guards that need the caller identity (self-delete
//! protection, last-super-admin protection in the users CRUD) still
//! read `Extension<Session>` directly.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use lorica_config::models::Role;

use super::auth::Session;
use crate::cluster::ClusterRuntime;
use crate::error::ApiError;
use crate::server::AppState;

/// Minimum role required for a request on the protected router.
///
/// Rules, in precedence order:
/// 1. `/api/v1/users*` is SuperAdmin for EVERY method (AC #5: even
///    listing accounts is user management).
/// 2. Read methods (GET / HEAD) are Viewer-accessible, except
///    certificate downloads (`.../download` can serve the private
///    key depending on `format`) which need Operator.
/// 3. Every other method defaults to Operator (fail-closed), with a
///    SuperAdmin overlay for settings writes, DNS providers,
///    notification configs, cert-export ACLs, config import, the
///    hot binary upgrade and the AD CS authority (whose connection
///    test is carved out at Operator ahead of it); and a Viewer floor
///    for the self password change.
pub fn required_role(method: &http::Method, path: &str) -> Role {
    if path == "/api/v1/users" || path.starts_with("/api/v1/users/") {
        return Role::SuperAdmin;
    }

    // Audit log (Story 8.9 AC #3/#8): reads are Operator+, the chain
    // verification is SuperAdmin-only. Both are carved out of the
    // Viewer-open GET default below.
    if path == "/api/v1/audit/verify" {
        return Role::SuperAdmin;
    }
    if path == "/api/v1/audit" {
        return Role::Operator;
    }

    // Cluster registry (Story 9.3 AC #10). A join token is a
    // credential, so the token endpoints are SuperAdmin for every
    // method; node mutations (activate, revoke) and leaving the fleet
    // are SuperAdmin; roster and status reads stay Viewer.
    if path == "/api/v1/cluster/tokens"
        || path.starts_with("/api/v1/cluster/tokens/")
        || path == "/api/v1/cluster/leave"
    {
        return Role::SuperAdmin;
    }
    // Break-glass (Story 9.4 AC #11) re-enables local mutations on a
    // follower: SuperAdmin for every method, including reading who
    // opened it.
    if path == "/api/v1/cluster/break-glass" {
        return Role::SuperAdmin;
    }
    // ISSUING a fleet-wide ban takes a client off every node at once
    // (Story 9.6 AC #10): the same floor as the other fleet-wide
    // actions, not the Operator floor the local ban endpoints use.
    // READING the fan-in view falls through to the Viewer floor every
    // other cluster read uses.
    if path == "/api/v1/cluster/bans" && method != http::Method::GET && method != http::Method::HEAD
    {
        return Role::SuperAdmin;
    }
    if path.starts_with("/api/v1/cluster/nodes")
        && method != http::Method::GET
        && method != http::Method::HEAD
    {
        return Role::SuperAdmin;
    }
    // Fleet READS sit at the Operator floor (Epic 9 close, backlog
    // #69 decided). The roster discloses each follower's source
    // address and the hostnames whose private keys it holds; the
    // fan-in views return every node's client addresses, paths and
    // matched payloads; the replication and drift reports name which
    // node runs what. On a delegated fleet that is cross-node data in
    // the least-trusted role's hands. `status` stays Viewer: it
    // carries no address, no selector and no row, and the header
    // badge every role sees is built from it.
    if path.starts_with("/api/v1/cluster/nodes")
        || path == "/api/v1/cluster/replication"
        || path == "/api/v1/cluster/drift"
        || path == "/api/v1/cluster/logs"
        || path == "/api/v1/cluster/waf-events"
        || path == "/api/v1/cluster/bans"
    {
        return Role::Operator;
    }

    // Traffic-capture rules (Story 10.1). A capture rule writes real
    // request and response bodies to disk, so arming or editing one is
    // SuperAdmin, and so is reading one back: the stored rule spells
    // out the paths, headers and source ranges a node records.
    //
    // Two openings sit below that floor, both deliberate. The listing
    // is Operator+ so an on-call operator can see WHICH rules are
    // armed without being able to read what any of them records. And
    // `disable` is Operator+ because stopping a recorder is the safe
    // direction: someone paged at 3am about a capture filling a disk
    // must be able to end it without waking the SuperAdmin who armed
    // it. Arming still takes the higher role.
    if path == "/api/v1/capture/rules"
        && (method == http::Method::GET || method == http::Method::HEAD)
    {
        return Role::Operator;
    }
    if path.starts_with("/api/v1/capture/rules/") && path.ends_with("/disable") {
        return Role::Operator;
    }
    if path == "/api/v1/capture/rules" || path.starts_with("/api/v1/capture/rules/") {
        return Role::SuperAdmin;
    }
    // The recent-captures ring (Story 10.2 AC #5) is Operator+, the
    // same floor as the listing: a record is what an operator
    // debugging an incident came for, it has already been redacted,
    // and a Viewer is not someone who reads production bodies. Stated
    // explicitly because the GET default below is Viewer.
    if path == "/api/v1/capture/recent" || path.starts_with("/api/v1/capture/recent/") {
        return Role::Operator;
    }

    // Automation tokens (Story 10.3 AC #6) are credentials, so every
    // method is SuperAdmin, listing included. The listing names which
    // hostnames each token may claim and which backends it may point
    // them at, which is the map of what a stolen token is worth; and
    // minting one hands out authority over a name, which is the same
    // decision a join token makes and sits at the same floor.
    if path == "/api/v1/automation/tokens" || path.starts_with("/api/v1/automation/tokens/") {
        return Role::SuperAdmin;
    }
    // OIDC issuer entries (Story 10.5 AC #1) sit at the same floor,
    // listing included: an entry names the identity provider whose
    // signed statements this node acts on and the exact claims that
    // unlock it, which is the map of what a forged or stolen ID token
    // would be worth. Registering one hands authority over a name to
    // whoever the issuer says, with no secret this node ever sees.
    if path == "/api/v1/automation/oidc-issuers"
        || path.starts_with("/api/v1/automation/oidc-issuers/")
    {
        return Role::SuperAdmin;
    }
    // Route protection records (backlog #93) sit at the Operator floor
    // for every method, listing included. Clearing one lets a token's
    // route serve the record's names weaker than the deleted route did,
    // which an Operator may already do by deleting a route and creating
    // it bare; and the listing names which token deleted what, which is
    // the audit log's floor, not a Viewer's.
    if path == "/api/v1/automation/route-protection-records"
        || path.starts_with("/api/v1/automation/route-protection-records/")
    {
        return Role::Operator;
    }

    // The stream fd budget view (Story 12.2 D-e) is Operator+, the
    // Story 9.7 reasoning for a node's `resources`: a Viewer does not
    // get node capacity. Stated because the GET default is Viewer and
    // the path would otherwise read as a stream id.
    if path == "/api/v1/streams/budget" {
        return Role::Operator;
    }

    // The upgrade preview (Story 12.11 D-f) sits at the upload's floor:
    // it is the first step of the upgrade, and it names the node's
    // drain delay and the streams holding connections.
    // The report of the last upgrade (Story 12.16) sits beside it, at
    // the same floor: it names the same streams and counts.
    if path == "/api/v1/system/upgrade/preview" || path == "/api/v1/system/upgrade/report" {
        return Role::SuperAdmin;
    }

    // The pending manual DNS-01 orders sit at the floor of the flow
    // they belong to: starting, checking and confirming an order are
    // Operator, so the list of the orders waiting is too. Stated
    // because the GET default is Viewer.
    if path == "/api/v1/acme/provision-dns-manual/pending" {
        return Role::Operator;
    }

    if method == http::Method::GET || method == http::Method::HEAD {
        // `part=key` / `part=bundle` return the private key; the
        // whole download endpoint is treated as secret material
        // rather than parsing the query string here.
        if path.starts_with("/api/v1/certificates/") && path.ends_with("/download") {
            return Role::Operator;
        }
        return Role::Viewer;
    }

    // Self password rotation is open to every authenticated role.
    if path == "/api/v1/auth/password" {
        return Role::Viewer;
    }

    // The AD CS connection test (Story 13.2, Epic 13 D11) is Operator:
    // it tells an operator whether issuance will work and changes no
    // configuration. It must precede the overlay below, whose
    // `/api/v1/adcs/` prefix would otherwise capture it.
    if method == http::Method::POST && path == "/api/v1/adcs/authority/test" {
        return Role::Operator;
    }

    // Acknowledging the problem alerts of the notification history is
    // Operator: the operator on call is the one who deals with an alert,
    // and the acknowledgement changes no channel, only which alerts the
    // Overview still counts. It must precede the overlay below, whose
    // `/api/v1/notifications/` prefix would otherwise capture it.
    if method == http::Method::POST && path == "/api/v1/notifications/history/acknowledge" {
        return Role::Operator;
    }

    // SuperAdmin overlay (AC #6): settings / DNS providers /
    // notification configs / cert-export ACL editing / config
    // import / binary upgrade / the AD CS authority (Epic 13 D11:
    // whoever edits its realm, KDCs or suffixes decides where the
    // service account authenticates and which names Lorica may
    // request, which must not be the role that issues).
    if path == "/api/v1/settings"
        || path.starts_with("/api/v1/adcs/")
        || path.starts_with("/api/v1/settings/")
        || path == "/api/v1/dns-providers"
        || path.starts_with("/api/v1/dns-providers/")
        || path == "/api/v1/notifications"
        || path.starts_with("/api/v1/notifications/")
        || path.starts_with("/api/v1/cert-export/")
        || path.starts_with("/api/v1/config/import")
        || path == "/api/v1/system/upgrade"
    {
        return Role::SuperAdmin;
    }

    Role::Operator
}

/// What a session that owes a password change may still reach: the
/// change itself, and `me`, which tells the dashboard to show the
/// change screen. Logout is a public route and needs no admission.
///
/// Everything else is refused, so a first-run or admin-reset password
/// cannot be used for anything but its own rotation, whatever client
/// holds the session (the dashboard's screen used to be the only
/// thing standing in the way, and a page refresh walked past it).
pub fn password_change_admits(path: &str) -> bool {
    path == "/api/v1/auth/password" || path == "/api/v1/auth/me"
}

/// The `code` of the 403 a session owing a password change receives
/// anywhere else, so a client can tell it from a role refusal.
pub const PASSWORD_CHANGE_REQUIRED: &str = "password_change_required";

/// Axum middleware enforcing [`required_role`] against the session
/// role. 403 on insufficient role; the message names the required
/// role so the dashboard can render a meaningful toast. Before the
/// role, a session that owes a password change is held to
/// [`password_change_admits`].
pub async fn authorize(req: Request, next: Next) -> Result<Response, ApiError> {
    let session = req
        .extensions()
        .get::<Session>()
        .ok_or_else(|| ApiError::Internal("session missing in authorize middleware".into()))?;

    if session.must_change_password && !password_change_admits(req.uri().path()) {
        return Err(ApiError::coded(
            http::StatusCode::FORBIDDEN,
            PASSWORD_CHANGE_REQUIRED,
            "this account must change its password first (PUT /api/v1/auth/password)",
        ));
    }

    let min_role = required_role(req.method(), req.uri().path());
    if session.role < min_role {
        return Err(ApiError::Forbidden(format!(
            "requires {} role",
            min_role.as_str()
        )));
    }

    Ok(next.run(req).await)
}

/// Whether a request is follower-local by design and stays reachable
/// while the follower is read-only (Story 9.4 AC #10): reads, session
/// and account management, the audit log, the cluster commands the
/// follower itself owns (leave, break-glass, status), validation and
/// test endpoints that mutate nothing, config export and import
/// preview, load-test start / abort (a probe, not configuration),
/// lifting one of the node's own bans and acknowledging its own problem
/// alerts.
/// Everything else that is not GET / HEAD is a configuration mutation
/// owned by the control plane.
pub fn follower_local_request(method: &http::Method, path: &str) -> bool {
    if method == http::Method::GET || method == http::Method::HEAD {
        return true;
    }
    // `/api/v1/users` and `/api/v1/audit` are spelled with and
    // without the trailing slash rather than as bare prefixes: a bare
    // `starts_with` would also admit a future `/api/v1/users-export`
    // or `/api/v1/audit-archive`, which is the open-ended matching the
    // probe list below already refuses to rely on.
    //
    // The cluster commands a follower owns are spelled out for the
    // same reason. A bare `/api/v1/cluster/` prefix admitted every
    // fleet mutation (mint a token, activate, revoke, fleet ban) and
    // left each handler's own `control_plane(&state)?` check as the
    // only thing standing between a follower and a 409; the doc
    // comment above described a list of three while the code
    // admitted the prefix (Epic 9 close, security audit).
    // `/api/v1/bans/` is the unban of one address (`DELETE
    // /api/v1/bans/{ip}`), the only route under it. A ban is this
    // node's in-memory state, never replicated configuration: the
    // follower's own dashboard is the only place one it holds can be
    // lifted.
    const PREFIXES: &[&str] = &[
        "/api/v1/auth/",
        "/api/v1/users/",
        "/api/v1/audit/",
        "/api/v1/validate/",
        "/api/v1/loadtest/start/",
        "/api/v1/bans/",
    ];
    const EXACT: &[&str] = &[
        "/api/v1/users",
        "/api/v1/audit",
        "/api/v1/cluster/leave",
        "/api/v1/cluster/break-glass",
        "/api/v1/config/export",
        "/api/v1/config/import/preview",
        "/api/v1/loadtest/abort",
        "/api/v1/acme/provision-dns-manual/check",
        // The node's own notification history, never replicated: its
        // problem alerts are acknowledged where they were raised.
        "/api/v1/notifications/history/acknowledge",
    ];
    // The connectivity probes, spelled out rather than matched by a
    // `/test` suffix. This gate must fail closed by default, and an
    // open-ended suffix silently exempts any future endpoint that
    // happens to end the same way, with no test failing. `{id}` paths
    // are matched as prefix plus suffix because the id is opaque.
    const PROBE_EXACT: &[&str] = &[
        "/api/v1/settings/otel/test",
        "/api/v1/settings/syslog/test",
        "/api/v1/settings/otlp-logs/test",
    ];
    const PROBE_SCOPED: &[&str] = &["/api/v1/notifications/", "/api/v1/dns-providers/"];
    let is_probe = PROBE_EXACT.contains(&path)
        || (path.ends_with("/test") && PROBE_SCOPED.iter().any(|prefix| path.starts_with(prefix)));
    PREFIXES.iter().any(|p| path.starts_with(p)) || EXACT.contains(&path) || is_probe
}

/// Axum middleware for the follower read-only gate (Story 9.4 AC #10):
/// on a follower without an active break-glass window, a configuration
/// mutation answers `409 Conflict` naming the control plane. Runs
/// after `authorize`, so an unauthorised caller still gets 401/403
/// first and learns nothing about the fleet role.
pub async fn follower_read_only(req: Request, next: Next) -> Result<Response, ApiError> {
    // Fails CLOSED on a missing extension, like `authorize` above. The
    // router installs it outside this layer today, so the branch is
    // unreachable; treating it as "not a follower" would make a
    // re-layering silently disable the whole gate, with no error and
    // no test failure.
    let state = req.extensions().get::<AppState>().ok_or_else(|| {
        ApiError::Internal("application state missing in the follower read-only middleware".into())
    })?;
    if let ClusterRuntime::Follower(follower) = &state.cluster {
        if !follower.break_glass_active() && !follower_local_request(req.method(), req.uri().path())
        {
            return Err(ApiError::Conflict(format!(
                "this node is a follower of {}: configuration is owned by the control \
                 plane; change it there, or open a break-glass window \
                 (POST /api/v1/cluster/break-glass) for local emergency changes",
                follower.control_plane
            )));
        }
    }
    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Method;

    #[test]
    fn follower_gate_keeps_the_read_like_posts_reachable() {
        for (method, path) in [
            (Method::GET, "/api/v1/routes"),
            (Method::POST, "/api/v1/auth/login"),
            (Method::POST, "/api/v1/users"),
            (Method::DELETE, "/api/v1/users/u1"),
            (Method::POST, "/api/v1/cluster/leave"),
            (Method::POST, "/api/v1/cluster/break-glass"),
            (Method::POST, "/api/v1/validate/mtls-pem"),
            (Method::POST, "/api/v1/config/export"),
            (Method::POST, "/api/v1/config/import/preview"),
            (Method::POST, "/api/v1/loadtest/start/c1"),
            (Method::POST, "/api/v1/loadtest/abort"),
            (Method::POST, "/api/v1/notifications/n1/test"),
            (Method::POST, "/api/v1/dns-providers/d1/test"),
            (Method::DELETE, "/api/v1/bans/192.0.2.10"),
        ] {
            assert!(follower_local_request(&method, path), "{method} {path}");
        }
        for (method, path) in [
            (Method::POST, "/api/v1/routes"),
            (Method::PUT, "/api/v1/routes/r1"),
            (Method::DELETE, "/api/v1/backends/b1"),
            (Method::PUT, "/api/v1/settings"),
            (Method::POST, "/api/v1/config/import"),
            (Method::POST, "/api/v1/waf/rules/custom"),
            (Method::POST, "/api/v1/certificates"),
            // Fleet mutations are the control plane's, whatever node
            // the request lands on; the handler's own 409 is the
            // second line, not the first.
            (Method::POST, "/api/v1/cluster/tokens"),
            (Method::DELETE, "/api/v1/cluster/tokens/t1"),
            (Method::POST, "/api/v1/cluster/nodes/n1/activate"),
            (Method::DELETE, "/api/v1/cluster/nodes/n1"),
            (Method::POST, "/api/v1/cluster/bans"),
            // The AD CS authority lives on the control plane only
            // (Epic 13 D13), its connection test included: a follower
            // holds no authority to test.
            (Method::PUT, "/api/v1/adcs/authority"),
            (Method::DELETE, "/api/v1/adcs/authority"),
            (Method::POST, "/api/v1/adcs/authority/test"),
            (Method::POST, "/api/v1/certificates/adcs"),
            (Method::POST, "/api/v1/certificates/c1/adcs/adopt"),
            (Method::POST, "/api/v1/certificates/c1/adcs/revert"),
        ] {
            assert!(!follower_local_request(&method, path), "{method} {path}");
        }
    }

    /// Story 13.2 AC #2: one row per AD CS path and method. The test
    /// carve-out is listed beside the writes it is carved out of, so a
    /// reordering of the rules that lets the overlay capture it fails
    /// here.
    #[test]
    fn adcs_authority_paths_follow_d11() {
        for (method, path, expected) in [
            (Method::GET, "/api/v1/adcs/authority", Role::Viewer),
            (Method::PUT, "/api/v1/adcs/authority", Role::SuperAdmin),
            (Method::DELETE, "/api/v1/adcs/authority", Role::SuperAdmin),
            (Method::POST, "/api/v1/adcs/authority", Role::SuperAdmin),
            (Method::POST, "/api/v1/adcs/authority/test", Role::Operator),
            (Method::PUT, "/api/v1/adcs/authority/test", Role::SuperAdmin),
            // Issuance is the certificate default (D11): the role that
            // issues is not the one that edits the allowlist bounding it.
            (Method::POST, "/api/v1/certificates/adcs", Role::Operator),
            // Adoption (Story 13.5): the candidate listing is a read,
            // admitted by the GET rule ahead of the `/api/v1/adcs/`
            // overlay, which keeps every other method SuperAdmin;
            // adopting and reverting are the certificate default.
            (
                Method::GET,
                "/api/v1/adcs/adoption-candidates",
                Role::Viewer,
            ),
            (
                Method::POST,
                "/api/v1/adcs/adoption-candidates",
                Role::SuperAdmin,
            ),
            (
                Method::POST,
                "/api/v1/certificates/c1/adcs/adopt",
                Role::Operator,
            ),
            (
                Method::POST,
                "/api/v1/certificates/c1/adcs/revert",
                Role::Operator,
            ),
        ] {
            assert_eq!(required_role(&method, path), expected, "{method} {path}");
        }
    }

    /// The dashboard hides a control on a follower unless this
    /// function admits its path (Story 9.7 D19). Those two facts live
    /// in different languages with nothing between them, and one
    /// manual review pass across the dashboard found four controls
    /// hidden from a follower that this list admits, so the seam does
    /// not hold on review alone.
    ///
    /// This pins the direction that fails silently: the list is
    /// narrowed, the dashboard keeps offering the control, and an
    /// operator presses a button that answers 409 during an incident.
    ///
    /// It does NOT catch the reverse, a `.svelte` file switching from
    /// `canWriteRole` to `canWrite`. Catching that needs the allow-list
    /// served as data, which is not worth building for six paths.
    #[test]
    fn every_path_the_dashboard_offers_on_a_follower_is_still_admitted() {
        for (method, path, offered_by) in [
            // routes/LoadTest.svelte, `$canWriteRole` on Run
            (Method::POST, "/api/v1/loadtest/start/c1", "LoadTest.svelte"),
            // routes/LoadTest.svelte, `$canWriteRole` on Abort
            (Method::POST, "/api/v1/loadtest/abort", "LoadTest.svelte"),
            // components/settings-tabs/ExportImportTab.svelte,
            // `$canWriteRole` on Download TOML
            (
                Method::POST,
                "/api/v1/config/export",
                "ExportImportTab.svelte",
            ),
            // routes/Security.svelte, `$isSuperAdminRole` on Verify
            (Method::POST, "/api/v1/audit/verify", "Security.svelte"),
            // routes/Settings.svelte, `$isSuperAdminRole` on the tab
            (Method::POST, "/api/v1/users", "Settings.svelte"),
            // routes/Cluster.svelte, `superAdminRole` on the two ways
            // out of read-only mode
            (
                Method::POST,
                "/api/v1/cluster/break-glass",
                "Cluster.svelte",
            ),
            (
                Method::DELETE,
                "/api/v1/cluster/break-glass",
                "Cluster.svelte",
            ),
            (Method::POST, "/api/v1/cluster/leave", "Cluster.svelte"),
            // routes/Overview.svelte, `$canWriteRole` on Acknowledge
            (
                Method::POST,
                "/api/v1/notifications/history/acknowledge",
                "Overview.svelte",
            ),
        ] {
            assert!(
                follower_local_request(&method, path),
                "{offered_by} offers {method} {path} on a follower, but this gate now refuses it: either restore the path or change that control to `canWrite` / `isSuperAdmin`"
            );
        }
    }

    #[test]
    fn break_glass_is_super_admin() {
        assert_eq!(
            required_role(&Method::POST, "/api/v1/cluster/break-glass"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::GET, "/api/v1/cluster/break-glass"),
            Role::SuperAdmin
        );
        // Operator since the Epic 9 close (#69): both name which node
        // runs what.
        assert_eq!(
            required_role(&Method::GET, "/api/v1/cluster/drift"),
            Role::Operator
        );
        assert_eq!(
            required_role(&Method::GET, "/api/v1/cluster/replication"),
            Role::Operator
        );
    }

    #[test]
    fn cluster_endpoints_follow_the_story_9_3_floors() {
        assert_eq!(
            required_role(&Method::GET, "/api/v1/cluster/tokens"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::POST, "/api/v1/cluster/tokens"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::DELETE, "/api/v1/cluster/tokens/abc"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::POST, "/api/v1/cluster/leave"),
            Role::SuperAdmin
        );
        // Fleet reads are Operator since the Epic 9 close (#69); the
        // status the header badge is built from stays Viewer.
        for path in [
            "/api/v1/cluster/nodes",
            "/api/v1/cluster/nodes/abc",
            "/api/v1/cluster/replication",
            "/api/v1/cluster/drift",
            "/api/v1/cluster/logs",
            "/api/v1/cluster/waf-events",
            "/api/v1/cluster/bans",
        ] {
            assert_eq!(required_role(&Method::GET, path), Role::Operator, "{path}");
        }
        assert_eq!(
            required_role(&Method::GET, "/api/v1/cluster/status"),
            Role::Viewer
        );
        assert_eq!(
            required_role(&Method::POST, "/api/v1/cluster/nodes/abc/activate"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::DELETE, "/api/v1/cluster/nodes/abc"),
            Role::SuperAdmin
        );
    }

    #[test]
    fn users_endpoints_are_super_admin_for_all_methods() {
        assert_eq!(
            required_role(&Method::GET, "/api/v1/users"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::POST, "/api/v1/users"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::DELETE, "/api/v1/users/abc"),
            Role::SuperAdmin
        );
    }

    #[test]
    fn reads_are_viewer_accessible() {
        assert_eq!(required_role(&Method::GET, "/api/v1/routes"), Role::Viewer);
        assert_eq!(
            required_role(&Method::GET, "/api/v1/settings"),
            Role::Viewer
        );
        assert_eq!(required_role(&Method::GET, "/api/v1/logs/ws"), Role::Viewer);
    }

    #[test]
    fn the_recent_captures_ring_is_operator_and_never_viewer() {
        // Stated because the GET default is Viewer: without the
        // explicit clause a Viewer would read production bodies.
        assert_eq!(
            required_role(&Method::GET, "/api/v1/capture/recent"),
            Role::Operator
        );
        assert_eq!(
            required_role(&Method::GET, "/api/v1/capture/recent/0123abcd"),
            Role::Operator
        );
        // Reading one stored rule stays above the ring: the rule spells
        // out what the node records, the record has already been
        // redacted.
        assert_eq!(
            required_role(&Method::GET, "/api/v1/capture/rules/abc"),
            Role::SuperAdmin
        );
    }

    #[test]
    fn route_protection_records_are_operator_for_every_method() {
        // Stated because the GET default is Viewer and the token paths
        // beside these are SuperAdmin: the listing names which token
        // deleted what, and the clear is a decision an Operator already
        // takes by deleting a route and creating it bare.
        for (method, path) in [
            (Method::GET, "/api/v1/automation/route-protection-records"),
            (
                Method::DELETE,
                "/api/v1/automation/route-protection-records/abc",
            ),
        ] {
            assert_eq!(
                required_role(&method, path),
                Role::Operator,
                "{method} {path}"
            );
        }
        assert!(!follower_local_request(
            &Method::DELETE,
            "/api/v1/automation/route-protection-records/abc"
        ));
    }

    #[test]
    fn streams_have_the_route_floors() {
        // Story 12.1 D-10: no rule of its own, so a later rule that
        // moves a stream path off the defaults fails here. Each row
        // states the route twin it must agree with.
        for (method, stream_path, route_path, floor) in [
            (
                Method::GET,
                "/api/v1/streams",
                "/api/v1/routes",
                Role::Viewer,
            ),
            (
                Method::GET,
                "/api/v1/streams/abc",
                "/api/v1/routes/abc",
                Role::Viewer,
            ),
            (
                Method::POST,
                "/api/v1/streams",
                "/api/v1/routes",
                Role::Operator,
            ),
            (
                Method::PUT,
                "/api/v1/streams/abc",
                "/api/v1/routes/abc",
                Role::Operator,
            ),
            (
                Method::DELETE,
                "/api/v1/streams/abc",
                "/api/v1/routes/abc",
                Role::Operator,
            ),
        ] {
            assert_eq!(
                required_role(&method, stream_path),
                floor,
                "{method} {stream_path}"
            );
            assert_eq!(
                required_role(&method, route_path),
                floor,
                "{method} {route_path}"
            );
            // A stream write is configuration: a follower answers 409
            // outside break-glass, reads stay local.
            assert_eq!(
                follower_local_request(&method, stream_path),
                method == Method::GET,
                "{method} {stream_path}"
            );
        }
    }

    #[test]
    fn the_stream_budget_view_is_operator_and_never_viewer() {
        // Story 12.2 D-e: node capacity is withheld from Viewers, while
        // a stream read beside it stays Viewer.
        assert_eq!(
            required_role(&Method::GET, "/api/v1/streams/budget"),
            Role::Operator
        );
        assert_eq!(
            required_role(&Method::GET, "/api/v1/streams/abc"),
            Role::Viewer
        );
        // A read: a follower answers it for its own node.
        assert!(follower_local_request(
            &Method::GET,
            "/api/v1/streams/budget"
        ));
    }

    #[test]
    fn the_pending_manual_dns_orders_sit_at_the_flows_floor() {
        for (method, path) in [
            (Method::GET, "/api/v1/acme/provision-dns-manual/pending"),
            (Method::POST, "/api/v1/acme/provision-dns-manual"),
            (Method::POST, "/api/v1/acme/provision-dns-manual/check"),
            (Method::POST, "/api/v1/acme/provision-dns-manual/confirm"),
        ] {
            assert_eq!(
                required_role(&method, path),
                Role::Operator,
                "{method} {path}"
            );
        }
    }

    #[test]
    fn cert_download_needs_operator() {
        assert_eq!(
            required_role(&Method::GET, "/api/v1/certificates/abc/download"),
            Role::Operator
        );
        // The certificate detail read stays Viewer-accessible.
        assert_eq!(
            required_role(&Method::GET, "/api/v1/certificates/abc"),
            Role::Viewer
        );
    }

    #[test]
    fn mutations_default_to_operator() {
        assert_eq!(
            required_role(&Method::POST, "/api/v1/routes"),
            Role::Operator
        );
        assert_eq!(
            required_role(&Method::DELETE, "/api/v1/bans/1.2.3.4"),
            Role::Operator
        );
        assert_eq!(
            required_role(&Method::POST, "/api/v1/config/export"),
            Role::Operator
        );
        assert_eq!(
            required_role(&Method::POST, "/api/v1/waf/rules/custom"),
            Role::Operator
        );
    }

    #[test]
    fn super_admin_overlay_covers_ac6_domains() {
        assert_eq!(
            required_role(&Method::PUT, "/api/v1/settings"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::POST, "/api/v1/dns-providers"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::DELETE, "/api/v1/notifications/n1"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::POST, "/api/v1/cert-export/acls"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::POST, "/api/v1/config/import"),
            Role::SuperAdmin
        );
        assert_eq!(
            required_role(&Method::POST, "/api/v1/system/upgrade"),
            Role::SuperAdmin
        );
    }

    #[test]
    fn acknowledging_problem_alerts_is_operator_beside_super_admin_channel_writes() {
        // Carved out of the notifications overlay: the channels stay
        // SuperAdmin, the history read stays Viewer.
        for (method, path, expected) in [
            (
                Method::POST,
                "/api/v1/notifications/history/acknowledge",
                Role::Operator,
            ),
            (
                Method::PUT,
                "/api/v1/notifications/history/acknowledge",
                Role::SuperAdmin,
            ),
            (Method::GET, "/api/v1/notifications/history", Role::Viewer),
            (Method::POST, "/api/v1/notifications", Role::SuperAdmin),
            (
                Method::POST,
                "/api/v1/notifications/n1/test",
                Role::SuperAdmin,
            ),
        ] {
            assert_eq!(required_role(&method, path), expected, "{method} {path}");
        }
    }

    #[test]
    fn the_upgrade_preview_sits_at_the_uploads_floor() {
        assert_eq!(
            required_role(&Method::GET, "/api/v1/system/upgrade/preview"),
            required_role(&Method::POST, "/api/v1/system/upgrade")
        );
    }

    #[test]
    fn the_upgrade_report_sits_beside_the_preview() {
        assert_eq!(
            required_role(&Method::GET, "/api/v1/system/upgrade/report"),
            required_role(&Method::GET, "/api/v1/system/upgrade/preview")
        );
    }

    #[test]
    fn audit_endpoints_are_carved_out_of_viewer_reads() {
        assert_eq!(required_role(&Method::GET, "/api/v1/audit"), Role::Operator);
        assert_eq!(
            required_role(&Method::GET, "/api/v1/audit/verify"),
            Role::SuperAdmin
        );
    }

    #[test]
    fn a_session_owing_a_password_change_reaches_only_the_change_and_me() {
        assert!(password_change_admits("/api/v1/auth/password"));
        assert!(password_change_admits("/api/v1/auth/me"));
        for path in [
            "/api/v1/routes",
            "/api/v1/settings",
            "/api/v1/users",
            "/api/v1/auth/password/extra",
            "/api/v1/auth/me2",
            "/api/v1/cluster/status",
        ] {
            assert!(!password_change_admits(path), "{path}");
        }
    }

    #[test]
    fn password_change_is_open_to_every_role() {
        assert_eq!(
            required_role(&Method::PUT, "/api/v1/auth/password"),
            Role::Viewer
        );
    }
}
