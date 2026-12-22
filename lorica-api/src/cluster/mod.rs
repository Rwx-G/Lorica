//! Cluster registry endpoints (Story 9.3 AC #5/#10/#13/#14, plus the
//! token-minting surface Story 9.7's dialog needs). The fleet runtime
//! rule (store first, serialized refresh, then the session registry)
//! lives in `lorica_fleet::runtime`, which the control-plane binary
//! composes too; the handlers here only call it and audit, and
//! [`boundary`] holds what this crate adds around it.
//!
//! Role floors live in the authorize middleware: token endpoints and
//! every node mutation are SuperAdmin, `status` is Viewer+, and every
//! other read is Operator+ (fleet reads carry cross-node data).

pub mod boundary;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Extension;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Utc};
use lorica_cluster::{
    leaf_spki_sha256, token, ClusterRequest, ControlPlane, LiveSessionSnapshot, StreamPlaneReport,
    MAX_STREAM_PLANE_BINDINGS,
};
use lorica_config::models::{
    binds_here, ClusterNode, JoinToken, NodeRole, NodeStatus, Role, Stream, StreamProtocol,
    TokenState,
};
use lorica_stream::{BindFailureKind, BindStateKind};
use serde::{Deserialize, Serialize};

use crate::db::db_blocking;
use crate::error::{json_data, json_data_with_status, ApiError};
use crate::extract::{JsonBody, PathParams, QueryParams};
use crate::middleware::auth::Session;
use crate::server::AppState;
use crate::stream_budget::{listed_state, ReportedBindings};
use lorica_fleet::telemetry_store::{FleetQuery, DEFAULT_PAGE, MAX_PAGE};

pub use lorica_fleet::{ClusterRuntime, ControlPlaneRuntime, FollowerRuntime};

/// Default join-token lifetime.
pub const DEFAULT_TOKEN_TTL_S: u64 = 3600;
/// Longest join-token lifetime an operator may request (the TTL cap
/// the PRD relies on: past it a token is an identity, not a window).
pub const MAX_TOKEN_TTL_S: u64 = 24 * 3600;

/// How long `POST /api/v1/cluster/leave` waits for the control plane
/// to acknowledge before wiping locally anyway.
const LEAVE_NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);

/// The control plane's runtime handle, or 409 on any other role.
fn control_plane_runtime(state: &AppState) -> Result<Arc<ControlPlaneRuntime>, ApiError> {
    match &state.cluster {
        ClusterRuntime::ControlPlane(runtime) => Ok(Arc::clone(runtime)),
        _ => Err(ApiError::Conflict(
            "this node is not a cluster control plane".into(),
        )),
    }
}

/// The transport crate's fleet handle, for the endpoints that need
/// only the roster, the sessions or the CA.
/// The control plane, for a read elsewhere in the crate (the SLA
/// reads take `?node=`); 409 off a control plane like every handler
/// here.
pub(crate) fn control_plane_for_reads(state: &AppState) -> Result<Arc<ControlPlane>, ApiError> {
    control_plane(state)
}

/// The fan-in database, for a fleet read elsewhere in the crate (the
/// stream log takes `?node=`, Story 12.9 D-i): 409 off a control plane,
/// 500 when the database could not be opened, as the fan-in endpoints
/// here answer.
pub(crate) fn fleet_telemetry_for_reads(
    state: &AppState,
) -> Result<Arc<lorica_fleet::telemetry_store::ClusterTelemetryStore>, ApiError> {
    control_plane_runtime(state)?
        .telemetry
        .clone()
        .ok_or_else(|| ApiError::Internal("the cluster telemetry database is not open".into()))
}

fn control_plane(state: &AppState) -> Result<Arc<ControlPlane>, ApiError> {
    Ok(Arc::clone(&control_plane_runtime(state)?.control))
}

/// The audit row a detached unit owes its change if it panics; see
/// [`boundary::OwedAudit`].
fn owed_audit(
    state: &AppState,
    ctx: &crate::audit::AuditContext,
    action: &'static str,
    target: (&'static str, String),
) -> boundary::OwedAudit {
    boundary::OwedAudit {
        log_store: state.log_store.clone(),
        ctx: ctx.clone(),
        action,
        target,
    }
}

/// The follower's runtime handle, or 409 on any other role.
fn follower_runtime(state: &AppState) -> Result<Arc<FollowerRuntime>, ApiError> {
    match &state.cluster {
        ClusterRuntime::Follower(follower) => Ok(Arc::clone(follower)),
        _ => Err(ApiError::Conflict(
            "this node is not a cluster follower".into(),
        )),
    }
}

// ---- Tokens ----

/// Body of `POST /api/v1/cluster/tokens`.
#[derive(Debug, Deserialize)]
pub struct MintTokenRequest {
    /// Lifetime in seconds (default 3600, max 86400).
    pub ttl_seconds: Option<u64>,
    /// When set, only a node presenting exactly this name may redeem.
    pub node_name: Option<String>,
    /// When set, only a connection from this CIDR may redeem.
    pub source_cidr: Option<String>,
}

/// Payload of `POST /api/v1/cluster/tokens`: the token, shown once.
#[derive(Debug, Serialize)]
pub struct MintedTokenResponse {
    /// The full token. Shown once; never stored, never logged.
    pub token: String,
    /// The lookup half (what the token list shows).
    pub public_id: String,
    /// RFC 3339 expiry.
    pub expires_at: String,
    /// The name the redeeming node must present, if bound.
    pub bound_node_name: Option<String>,
    /// The CIDR the redeeming connection must come from, if bound.
    pub bound_source_cidr: Option<String>,
}

/// POST /api/v1/cluster/tokens - mint a join token (SuperAdmin).
pub async fn mint_token(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<MintTokenRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let control = control_plane(&state)?;
    let ttl = body.ttl_seconds.unwrap_or(DEFAULT_TOKEN_TTL_S);
    if ttl == 0 || ttl > MAX_TOKEN_TTL_S {
        return Err(ApiError::BadRequest(format!(
            "ttl_seconds must be between 1 and {MAX_TOKEN_TTL_S}"
        )));
    }
    // The name binding is MANDATORY (Story 9.5 QA, decision D15).
    //
    // A route's `node_selector` names nodes, and that name decides who
    // receives a private key. The name is written at enrollment from a
    // value the JOINING node supplies, so an unbound token lets its
    // holder claim any name no node currently holds, including one a
    // route already names because the operator wrote the routing
    // before provisioning the machine. Binding the token is what makes
    // the claim the operator's decision rather than the joiner's.
    //
    // This is Consul's node identity: the token, not the agent, decides
    // which name may be registered. It costs the operator one argument
    // and removes a whole class of impersonation.
    let Some(name) = &body.node_name else {
        return Err(ApiError::BadRequest(
            "node_name is required: a join token must name the node it may enrol, because that name is what route selectors resolve against"
                .into(),
        ));
    };
    // The same alphabet a `node_selector` entry must satisfy. These
    // used to differ, so a node could register a name no selector could
    // ever reference (uppercase, spaces, homoglyphs), which made the
    // two sides of one string disagree.
    if let Err(reason) =
        lorica_config::models::validate_node_selector_names(std::slice::from_ref(name))
    {
        return Err(ApiError::BadRequest(format!("node_name: {reason}")));
    }
    if let Some(cidr) = &body.source_cidr {
        cidr.parse::<ipnet::IpNet>()
            .map_err(|e| ApiError::BadRequest(format!("source_cidr: {e}")))?;
    }
    let pin = leaf_spki_sha256(&control.leaf_cert_pem)
        .map_err(|e| ApiError::Internal(format!("control-plane leaf: {e}")))?;

    let now = Utc::now();
    let expires_at = now + chrono::Duration::seconds(i64::try_from(ttl).unwrap_or(i64::MAX));
    let created_by = session.username.clone();
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // The write, the window it opens and its audit row as one unit: a
    // token that exists with no row saying who minted it is the worst
    // kind of hole, because it is a credential.
    const ACTION: &str = "cluster.token.mint";
    let owed = owed_audit(&state, &audit_ctx, ACTION, ("cluster_token", String::new()));
    let response = boundary::detached_audited("token mint", owed, async move {
        let bound_node_name = body.node_name.clone();
        let bound_source_cidr = body.source_cidr.clone();
        let minted = db_blocking(&state.store, move |store| {
            let key = store
                .token_hmac_key()
                .map_err(|e| ApiError::Internal(e.to_string()))?;
            let minted = token::mint(&key, &pin).map_err(|e| ApiError::Internal(e.to_string()))?;
            store
                .create_join_token(&JoinToken {
                    public_id: minted.public_id.clone(),
                    secret_hmac: minted.secret_hmac.clone(),
                    state: TokenState::Unused,
                    created_at: now,
                    expires_at,
                    created_by,
                    bound_node_name,
                    bound_source_cidr,
                    burned_at: None,
                    burned_by_node_id: None,
                })
                .map_err(|e| ApiError::Internal(e.to_string()))?;
            Ok::<_, ApiError>(minted)
        })
        .await?;

        let live = lorica_fleet::runtime::publish_token_liveness(&control, &state.store).await;
        if let Ok(live) = &live {
            tracing::warn!(
                public_id = %minted.public_id,
                live_tokens = live,
                expires_at = %expires_at.to_rfc3339(),
                "join token minted; enrollment window open"
            );
        }

        let response = MintedTokenResponse {
            token: minted.token,
            public_id: minted.public_id,
            expires_at: expires_at.to_rfc3339(),
            bound_node_name: body.node_name,
            bound_source_cidr: body.source_cidr,
        };
        // The audit payload carries the public half and the bindings,
        // never the token.
        let after = serde_json::json!({
            "public_id": response.public_id,
            "expires_at": response.expires_at,
            "bound_node_name": response.bound_node_name,
            "bound_source_cidr": response.bound_source_cidr,
        });
        // Recorded before a liveness failure is surfaced: the token
        // row is committed either way.
        crate::audit::record(
            &state,
            &audit_ctx,
            ACTION,
            ("cluster_token", &response.public_id),
            None,
            Some(&after),
        )
        .await;
        live?;
        Ok::<_, ApiError>(response)
    })
    .await??;
    Ok(json_data_with_status(StatusCode::CREATED, response))
}

/// GET /api/v1/cluster/tokens - list join tokens (SuperAdmin; the
/// secret never exists to be shown).
pub async fn list_tokens(
    Extension(state): Extension<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    control_plane(&state)?;
    let tokens = db_blocking(&state.store, |store| {
        store
            .list_join_tokens()
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;
    Ok(json_data(tokens))
}

/// DELETE /api/v1/cluster/tokens/{public_id} - withdraw an unused
/// token (SuperAdmin).
pub async fn revoke_token(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(public_id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    let control = control_plane(&state)?;
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    const ACTION: &str = "cluster.token.revoke";
    let owed = owed_audit(
        &state,
        &audit_ctx,
        ACTION,
        ("cluster_token", public_id.clone()),
    );
    boundary::detached_audited("token revocation", owed, async move {
        let id = public_id.clone();
        let revoked = db_blocking(&state.store, move |store| {
            store
                .revoke_join_token(&id)
                .map_err(|e| ApiError::Internal(e.to_string()))
        })
        .await?;
        if !revoked {
            return Err(ApiError::NotFound(
                "no unused token with this public id".into(),
            ));
        }
        let live = lorica_fleet::runtime::publish_token_liveness(&control, &state.store).await;
        crate::audit::record(
            &state,
            &audit_ctx,
            ACTION,
            ("cluster_token", &public_id),
            None,
            None,
        )
        .await;
        live?;
        Ok(())
    })
    .await??;
    Ok(StatusCode::NO_CONTENT)
}

// ---- Nodes ----

/// What a node last reported it is using (Story 9.7 AC #3).
///
/// Used and total rather than a percentage, for both memory and disk:
/// "83% of what" is the question an operator asks next, and sending
/// both means the dashboard never has to guess the denominator. A zero
/// total is how a node says it could not read that figure, and the
/// dashboard renders it as unknown rather than as a full disk.
#[derive(Debug, Clone, Serialize)]
pub struct NodeResourcesResponse {
    /// Whole percent, 0 to 100, as the node rounded it.
    pub cpu_percent: u32,
    /// Memory in use, bytes.
    pub memory_used_bytes: u64,
    /// Total memory, bytes. Zero when the node could not read it.
    pub memory_total_bytes: u64,
    /// Bytes used on the filesystem holding the node's data directory,
    /// not on its root filesystem: what fills up on a proxy is where
    /// its logs and databases live.
    pub disk_used_bytes: u64,
    /// Total bytes on that filesystem. Zero when unreadable.
    pub disk_total_bytes: u64,
}

impl From<&lorica_cluster::NodeResources> for NodeResourcesResponse {
    fn from(r: &lorica_cluster::NodeResources) -> Self {
        Self {
            cpu_percent: r.cpu_percent,
            memory_used_bytes: r.memory_used_bytes,
            memory_total_bytes: r.memory_total_bytes,
            disk_used_bytes: r.disk_used_bytes,
            disk_total_bytes: r.disk_total_bytes,
        }
    }
}

/// A stream a node binds once it is active (Story 12.2 D-i): the
/// enrollment preview's `stream_ports`, and the stream list the fleet
/// view's bind states are read against.
///
/// `port_first` and `port_last`, as the stream resource carries them,
/// rather than a list of ports: a range is up to 1,024 ports and its
/// two ends say all of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StreamPortsEntry {
    /// The stream's id.
    pub id: String,
    /// The stream's name.
    pub name: String,
    /// `tcp` or `udp`.
    pub protocol: StreamProtocol,
    /// The address the node will listen on.
    pub listen_address: IpAddr,
    /// First port of the range.
    pub port_first: u16,
    /// Last port of the range, `port_first` for a single port.
    pub port_last: u16,
}

impl StreamPortsEntry {
    fn of(stream: &Stream) -> Self {
        StreamPortsEntry {
            id: stream.id.clone(),
            name: stream.name.clone(),
            protocol: stream.protocol,
            listen_address: stream.listen_address,
            port_first: stream.port_first,
            port_last: stream.port_last,
        }
    }
}

/// Every stream `node` binds once active: the enabled streams its
/// selector names and the fleet-wide ones, by `binds_here`, the rule
/// the node's own stream plane binds by. Empty for a revoked node,
/// which binds nothing the fleet gives it.
///
/// Fleet-wide streams are listed, unlike in `selected_for_hostnames`:
/// a port a node opens is a perimeter change whether one node or all of
/// them open it, and that is what an operator approving a node decides.
pub(crate) fn stream_ports(node: &ClusterNode, streams: &[Stream]) -> Vec<StreamPortsEntry> {
    if node.status == NodeStatus::Revoked {
        return Vec::new();
    }
    let role = NodeRole::Follower {
        node_name: &node.name,
    };
    streams
        .iter()
        .filter(|s| binds_here(s, role))
        .map(StreamPortsEntry::of)
        .collect()
}

/// One stream's bind state on one node, as the control plane reads it
/// from the node's report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeBindState {
    /// `pending` or `failed` as the node reported it, `bound` for a
    /// targeted stream an in-sync node did not list, `unknown` for one
    /// it did not list while it drifts or after its list was cut, for a
    /// node that has not reported, or for a state only a newer node
    /// knows.
    pub state: BindStateKind,
    /// `failed` only: why. A kind this build does not know is `other`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
    /// `failed` only: the OS error's text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_error: Option<String>,
    /// `failed` only: the port that failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// `failed` only: when the binding entered the failed state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<DateTime<Utc>>,
}

impl NodeBindState {
    fn without_detail(state: BindStateKind) -> Self {
        NodeBindState {
            state,
            kind: None,
            os_error: None,
            port: None,
            since: None,
        }
    }

    fn listed(binding: &lorica_cluster::StreamBindingReport) -> Self {
        let state = listed_state(binding);
        if state != BindStateKind::Failed {
            return Self::without_detail(state);
        }
        NodeBindState {
            state,
            kind: Some(
                BindFailureKind::from_name(&binding.kind)
                    .unwrap_or(BindFailureKind::Other)
                    .as_str(),
            ),
            os_error: Some(binding.os_error.clone()),
            port: u16::try_from(binding.port).ok().filter(|p| *p != 0),
            since: i64::try_from(binding.failed_since_ms)
                .ok()
                .and_then(DateTime::<Utc>::from_timestamp_millis),
        }
    }
}

/// The state of `stream_id`, a stream this control plane expects the
/// node to bind, from the node's `report` (`None` before one) and its
/// drift verdict (Story 12.10 D-d). The one rule the fleet view's
/// bindings and `GET /api/v1/streams/status` read a node by: a listed
/// binding is in the state listed; an unlisted one is bound while the
/// node is in sync and its list whole, as [`ReportedBindings`] reads it;
/// without a report nothing can be vouched for.
pub(crate) fn node_bind_state(
    report: Option<&StreamPlaneReport>,
    drifted: bool,
    stream_id: &str,
) -> NodeBindState {
    let Some(report) = report else {
        return NodeBindState::without_detail(BindStateKind::Unknown);
    };
    let reported = ReportedBindings::new(report, drifted);
    match reported.listed(stream_id) {
        Some(binding) => NodeBindState::listed(binding),
        None => NodeBindState::without_detail(reported.state_of(stream_id)),
    }
}

/// One binding that is not bound on a node, as the fleet view shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeStreamBinding {
    /// The stream's id.
    pub stream_id: String,
    /// The stream's name in this control plane's configuration, `null`
    /// for a stream it no longer holds (a node still reporting one
    /// deleted since).
    pub stream_name: Option<String>,
    /// The binding's state.
    #[serde(flatten)]
    pub bind: NodeBindState,
}

/// A node's stream plane as the fleet view shows it (Story 12.2 D-i,
/// Story 12.10 AC #4): with `stream_ports`, each stream's bind state on
/// the node. A stream of `stream_ports` absent from `bindings` is bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeStreamPlane {
    /// Bindings the node holds bound.
    pub bound_count: u32,
    /// The node's stream listening sockets, one per port.
    pub listen_sockets_used: u64,
    /// Every binding that is not bound, at most
    /// [`MAX_STREAM_PLANE_BINDINGS`]: what the node reported, and while
    /// the node drifts, `unknown` for each stream it should bind and
    /// did not list.
    pub bindings: Vec<NodeStreamBinding>,
    /// More bindings were not bound than `bindings` holds.
    pub truncated: bool,
    /// The node's fd limit; withheld from Viewers, like `resources`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fd_limit: Option<u64>,
    /// Workers on the node; withheld from Viewers, like `resources`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_count: Option<u32>,
}

/// The fleet view of a node's `report`, against the streams this
/// control plane expects it to bind (`targeted`, its `stream_ports`),
/// `drifted` its drift verdict, as `role` may see it. `names` holds
/// the name of every stream this control plane stores, by id: a node
/// may list a binding for a stream it no longer targets, or one
/// deleted since.
///
/// Under drift a targeted stream the node did not list cannot be
/// vouched for: the node may not hold it yet. It is listed `unknown`
/// rather than read as bound.
pub(crate) fn stream_plane_view(
    report: &StreamPlaneReport,
    targeted: &[StreamPortsEntry],
    names: &HashMap<&str, &str>,
    drifted: bool,
    role: Role,
) -> NodeStreamPlane {
    let reported = ReportedBindings::new(report, drifted);
    let named = |stream_id: &str, bind: NodeBindState| NodeStreamBinding {
        stream_id: stream_id.to_string(),
        stream_name: names.get(stream_id).map(|name| (*name).to_string()),
        bind,
    };
    let mut bindings: Vec<NodeStreamBinding> = report
        .bindings
        .iter()
        .map(|binding| named(&binding.stream_id, NodeBindState::listed(binding)))
        .collect();
    if drifted {
        bindings.extend(
            targeted
                .iter()
                .filter(|s| reported.listed(&s.id).is_none())
                .map(|s| named(&s.id, node_bind_state(Some(report), drifted, &s.id))),
        );
    }
    let truncated = report.truncated || bindings.len() > MAX_STREAM_PLANE_BINDINGS;
    bindings.truncate(MAX_STREAM_PLANE_BINDINGS);
    let budget = role >= Role::Operator;
    NodeStreamPlane {
        bound_count: report.bound_count,
        listen_sockets_used: report.listen_sockets_used,
        bindings,
        truncated,
        fd_limit: budget.then_some(report.fd_limit),
        worker_count: budget.then_some(report.worker_count),
    }
}

/// The stored streams, for the fleet view and the enrollment preview.
///
/// A read failure degrades both to "no stream" rather than failing the
/// roster, as `selected_hostnames` does, and says so in the journal,
/// since an empty `stream_ports` reads as a node that opens no port.
fn streams_for_review(store: &lorica_config::ConfigStore) -> Vec<Stream> {
    store.list_streams().unwrap_or_else(|e| {
        tracing::warn!(error = %e, "cluster roster: streams unreadable; stream_ports shown empty");
        Vec::new()
    })
}

/// The control plane's open sessions, by node id.
fn live_sessions(control: &ControlPlane) -> HashMap<String, LiveSessionSnapshot> {
    control
        .sessions
        .snapshot()
        .into_iter()
        .map(|s| (s.node_id.clone(), s))
        .collect()
}

/// The drift verdict of `node`, from its open session when it has one.
fn drift_of(
    control: &ControlPlane,
    node: &ClusterNode,
    session: Option<&LiveSessionSnapshot>,
) -> lorica_fleet::runtime::DriftVerdict {
    lorica_fleet::runtime::evaluate_drift(
        &control.expected_config_version(&node.node_id),
        node.applied_config_generation,
        &node.applied_config_hash,
        session.map(|s| &s.applied),
    )
}

/// One node's bind state of one stream, as `GET /api/v1/streams/status`
/// lists it (Story 12.10 D-d).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StreamNodeState {
    /// The node's id.
    pub node_id: String,
    /// The node's name.
    pub node_name: String,
    /// The stream's state on the node.
    #[serde(flatten)]
    pub bind: NodeBindState,
}

/// What this control plane holds of an enrolled node's stream plane.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NodeStreamSight<'a> {
    /// The node's roster row.
    pub(crate) node: &'a ClusterNode,
    /// The report its open session last carried, `None` while it has
    /// none (offline, or connected and not reported yet).
    pub(crate) report: Option<&'a StreamPlaneReport>,
    /// Its drift verdict.
    pub(crate) drifted: bool,
}

/// Each stream's state on every active node that binds it, by stream id
/// and each list by node name: the nodes of `stream_ports`, read by
/// [`node_bind_state`]. A pending node binds nothing yet and a revoked
/// one nothing at all, so neither is listed.
pub(crate) fn stream_node_states(
    sights: &[NodeStreamSight<'_>],
    streams: &[Stream],
) -> HashMap<String, Vec<StreamNodeState>> {
    let mut active: Vec<&NodeStreamSight<'_>> = sights
        .iter()
        .filter(|s| s.node.status == NodeStatus::Active)
        .collect();
    active.sort_by(|a, b| a.node.name.cmp(&b.node.name));
    let mut states: HashMap<String, Vec<StreamNodeState>> = HashMap::new();
    for sight in active {
        for target in stream_ports(sight.node, streams) {
            let bind = node_bind_state(sight.report, sight.drifted, &target.id);
            states.entry(target.id).or_default().push(StreamNodeState {
                node_id: sight.node.node_id.clone(),
                node_name: sight.node.name.clone(),
                bind,
            });
        }
    }
    states
}

/// [`stream_node_states`] over the roster `nodes`, each read from its
/// open session on `control`.
pub(crate) fn fleet_stream_states(
    control: &ControlPlane,
    nodes: &[ClusterNode],
    streams: &[Stream],
) -> HashMap<String, Vec<StreamNodeState>> {
    let live = live_sessions(control);
    let sights: Vec<NodeStreamSight<'_>> = nodes
        .iter()
        .map(|node| {
            let session = live.get(&node.node_id);
            NodeStreamSight {
                node,
                report: session.and_then(|s| s.stream_plane.as_ref()),
                drifted: drift_of(control, node, session).drifted,
            }
        })
        .collect();
    stream_node_states(&sights, streams)
}

/// JSON shape of a registered node: the registry row plus the live
/// session facts.
#[derive(Debug, Serialize)]
pub struct NodeResponse {
    /// The registry row.
    #[serde(flatten)]
    pub node: ClusterNode,
    /// Whether the node holds an operational session right now.
    pub connected: bool,
    /// The control plane's own drift verdict for this node, formed the
    /// same way `/cluster/drift` forms it: generation and hash, taken
    /// from the live session when there is one and from the registry
    /// row otherwise.
    ///
    /// Present so a reader does not have to recompute it. The
    /// dashboard did, from the registry generation alone, and answered
    /// a different question: it kept a drift pill for up to the 30 s
    /// flush interval after a node converged by pull, and never showed
    /// one for a divergence that kept the generation and changed the
    /// hash (backlog #71).
    #[serde(flatten)]
    pub drift: lorica_fleet::runtime::DriftVerdict,
    /// The live session's peer address, when connected.
    pub session_peer: Option<String>,
    /// Unix seconds of the live session's last activity.
    pub session_last_seen_unix: Option<u64>,
    /// Hostnames whose routes name this node in their selector, and
    /// whose certificate private keys it therefore receives (Story 9.5
    /// QA, decision D15).
    ///
    /// Present so activating a node is a decision rather than a
    /// button: the name is chosen by the joining machine, so an
    /// operator approving a `pending` node has to be able to see that
    /// a route is already waiting for that name with a private key
    /// attached. Fleet-wide routes are excluded; they apply to every
    /// node and would bury the entries that need thought.
    pub selected_for_hostnames: Vec<String>,
    /// The certificates whose private key this node receives.
    ///
    /// Resolved by `certificates_by_node`, the stated inverse of the
    /// push path's own `cert_key_recipients`, and NOT derived from
    /// `selected_for_hostnames`: that field deliberately omits
    /// fleet-wide routes, which entitle every Active node, so deriving
    /// from it would tell an operator a node holds no key material
    /// while it holds every fleet-wide certificate.
    ///
    /// Empty on a node that is not `Active`, which receives nothing.
    pub certificate_ids: Vec<String>,
    /// What the node last reported it is using, or `null` from a node
    /// that has sent no reading on its current session.
    ///
    /// Session state, so it disappears when the node disconnects and
    /// is re-learned within one heartbeat when it returns. A figure
    /// from before a reconnect would be worse than none: the gauge
    /// would look live while describing a process that no longer runs.
    ///
    /// Also `null` for a Viewer, whatever the node reported. How much
    /// RAM each node has and how full the filesystem holding its logs
    /// and databases is are the two facts an attacker needs to pick
    /// which node to exhaust to take a hostname offline, and no Viewer
    /// workflow needs them. The field is new in Story 9.7, so the
    /// house convention that carries the roster's other columns does
    /// not carry it by default.
    pub resources: Option<NodeResourcesResponse>,
    /// The node's stream plane as its heartbeat last reported it, or
    /// `null` from a node that has sent no report on its current
    /// session (Story 12.2 D-i). Session state, like `resources`; its
    /// fd figures are withheld from a Viewer for the same reason.
    pub stream_plane: Option<NodeStreamPlane>,
    /// Every stream this node binds once active (Story 12.2 D-i, AC #9):
    /// the ports approving a pending node opens on it, and the streams
    /// the fleet view reads `stream_plane` against.
    pub stream_ports: Vec<StreamPortsEntry>,
}

fn node_responses(
    control: &ControlPlane,
    nodes: Vec<ClusterNode>,
    selected: &HashMap<String, Vec<String>>,
    certificates: &BTreeMap<String, Vec<String>>,
    streams: &[Stream],
    role: Role,
) -> Vec<NodeResponse> {
    let live = live_sessions(control);
    let names: HashMap<&str, &str> = streams
        .iter()
        .map(|s| (s.id.as_str(), s.name.as_str()))
        .collect();
    nodes
        .into_iter()
        .map(|node| {
            let session = live.get(&node.node_id);
            let drift = drift_of(control, &node, session);
            let stream_ports = stream_ports(&node, streams);
            NodeResponse {
                connected: session.is_some(),
                stream_plane: session.and_then(|s| s.stream_plane.as_ref()).map(|report| {
                    stream_plane_view(report, &stream_ports, &names, drift.drifted, role)
                }),
                stream_ports,
                drift,
                session_peer: session.map(|s| s.peer_addr.to_string()),
                session_last_seen_unix: session.map(|s| s.last_seen_unix),
                resources: (role >= Role::Operator)
                    .then(|| session.and_then(|s| s.resources.as_ref()))
                    .flatten()
                    .map(NodeResourcesResponse::from),
                selected_for_hostnames: selected.get(&node.name).cloned().unwrap_or_default(),
                certificate_ids: certificates.get(&node.node_id).cloned().unwrap_or_default(),
                node,
            }
        })
        .collect()
}

/// Which hostnames each of these node NAMES is selected for, resolved
/// in one store pass. This comment said "one pass" while the body
/// walked the route table once per distinct name (Epic 9 close,
/// performance audit); the store now answers for every name at once.
fn selected_hostnames(
    store: &lorica_config::ConfigStore,
    nodes: &[ClusterNode],
) -> HashMap<String, Vec<String>> {
    // A read failure here degrades the review to "no entries known"
    // rather than failing the roster: an operator who cannot list the
    // fleet is worse off than one whose advisory column is empty.
    let mut by_name = store.hostnames_by_selected_name().unwrap_or_default();
    nodes
        .iter()
        .map(|node| {
            let hostnames = by_name.remove(&node.name).unwrap_or_default();
            (node.name.clone(), hostnames)
        })
        .collect()
}

/// The fleet roster as `role` is allowed to see it.
///
/// Split out of [`list_nodes`] so the automation plane's read surface
/// (Story 11.1) walks the same store passes and the same
/// [`node_responses`] view builder. `role` is what decides the
/// Operator-only host telemetry, and it is the caller's business to say
/// which one stands in for a credential that has none.
///
/// # Errors
///
/// `Conflict` off a control plane, or the store's error.
pub(crate) async fn roster(state: &AppState, role: Role) -> Result<Vec<NodeResponse>, ApiError> {
    let control = control_plane(state)?;
    let (nodes, selected, certificates, streams) = db_blocking(&state.store, |store| {
        let nodes = store
            .list_cluster_nodes()
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        let selected = selected_hostnames(store, &nodes);
        // A read failure degrades the drawer's certificate list to
        // empty rather than failing the roster, matching what
        // `selected_hostnames` does and for the same reason: an
        // operator who cannot list the fleet is worse off than one
        // whose advisory column is short. The list is advisory; the
        // push path resolves entitlement itself.
        let certificates = store.certificates_by_node().unwrap_or_default();
        Ok::<_, ApiError>((nodes, selected, certificates, streams_for_review(store)))
    })
    .await?;
    Ok(node_responses(
        &control,
        nodes,
        &selected,
        &certificates,
        &streams,
        role,
    ))
}

/// One node of the roster as `role` is allowed to see it. See
/// [`roster`].
///
/// # Errors
///
/// `Conflict` off a control plane, `NotFound` for an id the roster does
/// not hold, or the store's error.
pub(crate) async fn one_node(
    state: &AppState,
    role: Role,
    id: String,
) -> Result<NodeResponse, ApiError> {
    let control = control_plane(state)?;
    let (node, selected, certificates, streams) = db_blocking(&state.store, move |store| {
        let node = store
            .get_cluster_node(&id)
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .ok_or_else(|| ApiError::NotFound("node not found".into()))?;
        let selected = selected_hostnames(store, std::slice::from_ref(&node));
        let certificates = store.certificates_by_node().unwrap_or_default();
        Ok::<_, ApiError>((node, selected, certificates, streams_for_review(store)))
    })
    .await?;
    let mut responses = node_responses(
        &control,
        vec![node],
        &selected,
        &certificates,
        &streams,
        role,
    );
    Ok(responses.remove(0))
}

/// GET /api/v1/cluster/nodes - the fleet roster (Operator+).
pub async fn list_nodes(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<impl IntoResponse, ApiError> {
    Ok(json_data(roster(&state, session.role).await?))
}

/// GET /api/v1/cluster/nodes/{id} - one node (Operator+).
pub async fn get_node(
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    Ok(json_data(one_node(&state, session.role, id).await?))
}

/// POST /api/v1/cluster/nodes/{id}/activate - `Pending` -> `Active`
/// (SuperAdmin, AC #5).
pub async fn activate_node(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    let runtime = control_plane_runtime(&state)?;
    let control = Arc::clone(&runtime.control);
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // The write, the refresh that admits the node and the audit row as
    // one detached unit, so a client that disconnects cannot leave an
    // activated row the acceptor does not know about, or one no audit
    // row accounts for.
    const ACTION: &str = "cluster.node.activate";
    let owed = owed_audit(&state, &audit_ctx, ACTION, ("cluster_node", id.clone()));
    let (node, selected, certificates, streams) =
        boundary::detached_audited("activation", owed, async move {
            let node_id = id.clone();
            let (node, selected, certificates, streams) = db_blocking(&state.store, move |store| {
                let before = store
                    .get_cluster_node(&node_id)
                    .map_err(|e| ApiError::Internal(e.to_string()))?
                    .ok_or_else(|| ApiError::NotFound("node not found".into()))?;
                if before.status != NodeStatus::Pending {
                    return Err(ApiError::Conflict(format!(
                        "node is {}, only a pending node can be activated",
                        before.status.as_str()
                    )));
                }
                store
                    .activate_cluster_node(&node_id)
                    .map_err(|e| ApiError::Internal(e.to_string()))?;
                let node = store
                    .get_cluster_node(&node_id)
                    .map_err(|e| ApiError::Internal(e.to_string()))?
                    .ok_or_else(|| ApiError::NotFound("node not found".into()))?;
                let selected = selected_hostnames(store, std::slice::from_ref(&node));
                let certificates = store.certificates_by_node().unwrap_or_default();
                Ok::<_, ApiError>((node, selected, certificates, streams_for_review(store)))
            })
            .await?;
            // Awaited: the response says `active`, and a pending session must
            // already be admitted as one when the operator reads it.
            let refreshed = runtime.refresh(&state.store).await;
            // Recorded before a refresh failure is surfaced: the row is
            // active either way, and the next refresh admits the node.
            //
            // The streams the node starts binding ride the row (Story
            // 12.2 AC #9): activation is when a node that matches a
            // stream's selector at enrollment starts receiving it, so the
            // control plane's own chain says which ports the operator
            // approved, before the node's `stream.bind` rows fan in.
            crate::audit::record(
                &state,
                &audit_ctx,
                ACTION,
                ("cluster_node", &id),
                None,
                Some(&activation_payload(&node, &streams)),
            )
            .await;
            refreshed?;
            Ok::<_, ApiError>((node, selected, certificates, streams))
        })
        .await??;
    let mut responses = node_responses(
        &control,
        vec![node],
        &selected,
        &certificates,
        &streams,
        session.role,
    );
    Ok(json_data(responses.remove(0)))
}

/// The `after` of a `cluster.node.activate` row: the new status, the
/// node's name, and the streams it binds from now on.
fn activation_payload(node: &ClusterNode, streams: &[Stream]) -> serde_json::Value {
    serde_json::json!({
        "status": "active",
        "name": node.name,
        "stream_ports": stream_ports(node, streams),
    })
}

/// What `DELETE /api/v1/cluster/nodes/{id}` answers.
///
/// Revocation cuts the node's ACCESS: it cannot open a session again.
/// It does not take back what the node already holds, and the one
/// thing worth holding is the private keys Story 9.5 distributed to
/// it. Those certificates are named here so the operator re-issues
/// them; the audit row and the alert carry the same list (Epic 9
/// close, security audit).
#[derive(Debug, Serialize)]
pub struct RevokeNodeResponse {
    /// The revoked node's id.
    pub node_id: String,
    /// Its name, for the operator reading the response.
    pub name: String,
    /// Whether this call flipped the row (false on a retry).
    pub newly_revoked: bool,
    /// Whether a live session was ended.
    pub session_ended: bool,
    /// Certificates whose private key this node was entitled to at
    /// the moment of revocation. Each must be re-issued: the node
    /// keeps its copy. Empty on a retry, because a revoked node is
    /// entitled to nothing; the first call's audit row has the list.
    pub certificates_to_reissue: Vec<String>,
    /// Whether the revocation list and the acceptor built over it were
    /// refreshed. `false` when that refresh failed: the row is revoked,
    /// the session ended and the roster refuses the node, but the
    /// acceptor may still admit its certificate at the TLS layer until a
    /// retry succeeds. Answered rather than turned into an error, because
    /// the list above is only on the first call and an error would lose
    /// it; the failure's detail is in the journal and the audit row.
    pub revocation_list_refreshed: bool,
}

impl RevokeNodeResponse {
    fn of(node_id: String, outcome: lorica_fleet::runtime::RevokeOutcome) -> Self {
        RevokeNodeResponse {
            node_id,
            name: outcome.node.name,
            newly_revoked: outcome.newly_revoked,
            session_ended: outcome.session_ended,
            certificates_to_reissue: outcome.certificates_to_reissue,
            revocation_list_refreshed: outcome.refresh_error.is_none(),
        }
    }
}

/// DELETE /api/v1/cluster/nodes/{id} - revoke (SuperAdmin, AC #7):
/// the serials go on the CRL, the acceptor is rebuilt, the live
/// session is ended synchronously. Idempotent: revoking an already
/// revoked node re-runs the CRL rebuild and the session kill, so a
/// half-applied first attempt can be retried; only an absent node is
/// 404. A refresh failure is audited (the row flip and the session
/// kill happened) and answered with `revocation_list_refreshed: false`
/// beside the certificates to re-issue, which a retry would no longer
/// list; the operator retries.
///
/// Answers 200 with [`RevokeNodeResponse`] rather than 204, because
/// the list of certificates to re-issue is the part of a revocation
/// the operator cannot reconstruct afterwards.
pub async fn revoke_node(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    PathParams(id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    let runtime = control_plane_runtime(&state)?;
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let node_id = id.clone();
    // `lorica_fleet::runtime::revoke_node` already finishes the enforcement whatever
    // happens to its caller. The journal line and the audit row ride in
    // the same detached unit, or a client that disconnected after the
    // row flipped would leave a revocation that took effect with no
    // trace in the tamper-evident trail.
    const ACTION: &str = "cluster.node.revoke";
    let owed = owed_audit(&state, &audit_ctx, ACTION, ("cluster_node", id.clone()));
    let outcome = boundary::detached_audited("revocation record", owed, async move {
        let Some(outcome) =
            lorica_fleet::runtime::revoke_node(&runtime, &state.store, &node_id, Utc::now()).await?
        else {
            return Ok::<_, ApiError>(None);
        };
        tracing::warn!(
            node_id = %node_id,
            name = %outcome.node.name,
            newly_revoked = outcome.newly_revoked,
            session_ended = outcome.session_ended,
            certificates_to_reissue = ?outcome.certificates_to_reissue,
            refresh_error = outcome.refresh_error.as_ref().map(|e| e.to_string()).as_deref().unwrap_or("-"),
            "cluster node revoked"
        );
        crate::audit::record(
            &state,
            &audit_ctx,
            ACTION,
            ("cluster_node", &node_id),
            Some(&serde_json::json!({
                "status": outcome.node.status.as_str(),
                "name": outcome.node.name,
            })),
            Some(&serde_json::json!({
                "status": "revoked",
                "newly_revoked": outcome.newly_revoked,
                "session_ended": outcome.session_ended,
                "certificates_to_reissue": outcome.certificates_to_reissue,
                "refresh_error": outcome.refresh_error.as_ref().map(|e| e.to_string()),
            })),
        )
        .await;
        Ok(Some(outcome))
    })
    .await??
    .ok_or_else(|| ApiError::NotFound("node not found".into()))?;
    Ok(json_data(RevokeNodeResponse::of(id, outcome)))
}

// ---- Status and leave ----

/// One roster line of `GET /api/v1/cluster/status` on a control plane.
#[derive(Debug, Serialize)]
pub struct FleetEntry {
    /// The node id.
    pub node_id: String,
    /// Display name.
    pub name: String,
    /// Lifecycle state.
    pub status: NodeStatus,
    /// Whether a session is live.
    pub connected: bool,
    /// Last persisted or live activity, RFC 3339.
    pub last_seen_at: Option<String>,
    /// Reported build version.
    pub version: String,
    /// Applied configuration generation (Story 9.4).
    pub applied_config_generation: i64,
}

/// Payload of `GET /api/v1/cluster/status` (AC #14).
#[derive(Debug, Serialize)]
pub struct ClusterStatusResponse {
    /// `standalone`, `control_plane` or `follower`.
    pub role: &'static str,
    /// This process's build version.
    pub build_version: String,
    /// The schema version this node offers at the cluster handshake, what
    /// the roster's `schema_version` is for an enrolled node.
    pub schema_version: i64,
    /// This node's id (follower).
    pub node_id: Option<String>,
    /// This node's name (follower).
    pub node_name: Option<String>,
    /// The control plane's operational `host:port`: on a follower the
    /// one it dials, on a control plane the one it advertises to joining
    /// nodes (`--cluster-advertise` and the `--cluster-listen` port),
    /// `None` there when it advertises no dialable host.
    pub control_plane: Option<String>,
    /// The enrollment listener a joining node dials (control plane),
    /// only when it is not the operational port + 1 that
    /// `lorica cluster join` derives.
    pub enrollment: Option<String>,
    /// `connected` / `disconnected` (follower).
    pub connection_state: Option<&'static str>,
    /// The live session's generation (follower).
    pub session_generation: Option<u64>,
    /// Applied configuration generation (Story 9.4).
    pub applied_config_generation: i64,
    /// Canonical hash of the applied configuration (Story 9.4).
    pub applied_config_hash: String,
    /// End of the break-glass window on a follower, RFC 3339 (Story
    /// 9.4 AC #11); `None` when closed. The dashboard banners it.
    pub break_glass_until: Option<String>,
    /// The roster (control plane).
    pub fleet: Vec<FleetEntry>,
}

/// GET /api/v1/cluster/status (Viewer+).
///
/// The concrete `Json` return type rather than `impl IntoResponse`: the
/// automation plane's read surface (Story 11.1) serves this same answer
/// under `cluster:read` by calling this function, and an opaque return
/// type cannot be passed through.
pub async fn get_status(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let build_version = env!("CARGO_PKG_VERSION").to_string();
    let schema_version = db_blocking(&state.store, |store| {
        store
            .handshake_schema_version()
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;
    // A control plane reports the version it OWNS, generation and
    // hash from the same object; a follower and a standalone node
    // report what they last applied. The previous shape read both and
    // could pair the control plane's generation with the applied
    // marker's hash, two different quantities (backlog #61 e).
    let (applied_config_generation, applied_config_hash) = match &state.cluster {
        ClusterRuntime::ControlPlane(runtime) => {
            let version = runtime.control.config_version();
            (
                i64::try_from(version.generation).unwrap_or(i64::MAX),
                version.hash,
            )
        }
        _ => {
            db_blocking(&state.store, |store| {
                let (applied, hash) = store
                    .cluster_applied_config()
                    .map_err(|e| ApiError::Internal(e.to_string()))?;
                Ok::<_, ApiError>((i64::try_from(applied).unwrap_or(i64::MAX), hash))
            })
            .await?
        }
    };
    let response = match &state.cluster {
        ClusterRuntime::Standalone => ClusterStatusResponse {
            role: "standalone",
            build_version,
            schema_version,
            node_id: None,
            node_name: None,
            control_plane: None,
            enrollment: None,
            connection_state: None,
            session_generation: None,
            applied_config_generation,
            applied_config_hash,
            break_glass_until: None,
            fleet: Vec::new(),
        },
        ClusterRuntime::ControlPlane(runtime) => {
            let control = &runtime.control;
            let nodes = db_blocking(&state.store, |store| {
                store
                    .list_cluster_nodes()
                    .map_err(|e| ApiError::Internal(e.to_string()))
            })
            .await?;
            // `FleetEntry` carries neither a selector nor a certificate
            // column, so the status summary skips the store passes the
            // roster does.
            // `FleetEntry` carries no resource column either, so the
            // role passed here decides nothing, and no stream column, so
            // the streams are not read.
            let fleet = node_responses(
                control,
                nodes,
                &HashMap::new(),
                &BTreeMap::new(),
                &[],
                Role::Viewer,
            )
            .into_iter()
            .map(|n| FleetEntry {
                node_id: n.node.node_id,
                name: n.node.name,
                status: n.node.status,
                connected: n.connected,
                last_seen_at: n
                    .session_last_seen_unix
                    .and_then(|s| DateTime::<Utc>::from_timestamp(i64::try_from(s).ok()?, 0))
                    .or(n.node.last_seen_at)
                    .map(|t| t.to_rfc3339()),
                version: n.node.version,
                applied_config_generation: n.node.applied_config_generation,
            })
            .collect();
            let version = control.config_version();
            let join = control.join_endpoints.clone();
            ClusterStatusResponse {
                role: "control_plane",
                build_version,
                schema_version,
                node_id: None,
                node_name: None,
                control_plane: join.as_ref().map(|j| j.control_plane.clone()),
                enrollment: join.and_then(|j| j.enrollment),
                connection_state: None,
                session_generation: None,
                applied_config_generation: i64::try_from(version.generation).unwrap_or(i64::MAX),
                applied_config_hash: version.hash,
                break_glass_until: None,
                fleet,
            }
        }
        ClusterRuntime::Follower(follower) => {
            let session = follower.connection.current();
            ClusterStatusResponse {
                role: "follower",
                build_version,
                schema_version,
                node_id: Some(follower.node_id.clone()),
                node_name: Some(follower.node_name.clone()),
                control_plane: Some(follower.control_plane.clone()),
                enrollment: None,
                connection_state: Some(if session.is_some() {
                    "connected"
                } else {
                    "disconnected"
                }),
                session_generation: session.map(|s| s.generation),
                applied_config_generation,
                applied_config_hash,
                break_glass_until: follower.break_glass_until().map(|t| t.to_rfc3339()),
                fleet: Vec::new(),
            }
        }
    };
    Ok(json_data(response))
}

/// Payload of `POST /api/v1/cluster/leave`.
#[derive(Debug, Serialize)]
pub struct LeaveResponse {
    /// The node that left.
    pub node_id: String,
    /// Whether the control plane acknowledged the leave (and so
    /// revoked, audited and alerted on its side). When `false`, the
    /// operator must revoke the node on the control plane.
    pub control_plane_notified: bool,
}

/// POST /api/v1/cluster/leave - leave the fleet (SuperAdmin, AC #13,
/// follower only): tell the control plane over the live session, wipe
/// the local identity, audit. The node is standalone when this returns:
/// no restart is needed for its writes to be accepted again.
pub async fn leave(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<impl IntoResponse, ApiError> {
    let follower = follower_runtime(&state)?;
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // Detached as a whole: once the control plane may
    // have revoked this node, the wipe, the `left` flag and the audit
    // row must follow whether or not the operator's client is still
    // there to read the answer.
    let owed = owed_audit(
        &state,
        &audit_ctx,
        LEAVE_ACTION,
        ("cluster_node", follower.node_id.clone()),
    );
    let response = boundary::detached_audited("leave", owed, async move {
        leave_detached(&state, &follower, &audit_ctx).await
    })
    .await??;
    Ok(json_data(response))
}

/// The action of a leave row, the one the follower writes on its own
/// chain and the one the control plane writes for the node that left.
pub const LEAVE_ACTION: &str = "cluster.node.leave";

/// The body of [`leave`], run to its end on its own task.
async fn leave_detached(
    state: &AppState,
    follower: &FollowerRuntime,
    audit_ctx: &crate::audit::AuditContext,
) -> Result<LeaveResponse, ApiError> {
    let notified = match follower.connection.current() {
        Some(live) => {
            match tokio::time::timeout(
                LEAVE_NOTIFY_TIMEOUT,
                live.endpoint
                    .request(ClusterRequest::leave(), LEAVE_NOTIFY_TIMEOUT),
            )
            .await
            {
                Ok(Ok(response)) => response.cluster_status() == lorica_cluster::ClusterStatus::Ok,
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "leave: control plane did not acknowledge");
                    false
                }
                Err(_) => {
                    tracing::warn!("leave: control plane did not answer in time");
                    false
                }
            }
        }
        None => false,
    };
    // Wipe locally regardless: a SuperAdmin decided this node leaves.
    // Replicated certificate private keys arrive with Story 9.5,
    // whose provenance column extends this wipe.
    let wiped = db_blocking(&state.store, |store| {
        store
            .delete_cluster_identity()
            .map_err(|e| ApiError::Internal(e.to_string()))
    })
    .await?;
    // `send_replace`, not `send`: a watch send is a no-op once every
    // receiver is gone, and the value here is authoritative state the
    // API reads back, not only a wake-up for a listener.
    //
    // From here the node is standalone without a restart: every request
    // reads the role through `ClusterRuntime::current`, so the status
    // says `standalone` and the read-only gate admits writes, and the
    // follower plane's watcher stops the dialer and its tasks.
    follower.left.send_replace(true);
    // One reload pass, so the stream plane re-binds for its new role
    // now rather than at the next configuration change.
    state.notify_config_changed();
    tracing::warn!(
        node_id = %follower.node_id,
        control_plane_notified = notified,
        identity_wiped = wiped,
        "this node left the fleet"
    );
    crate::audit::record(
        state,
        audit_ctx,
        LEAVE_ACTION,
        ("cluster_node", &follower.node_id),
        None,
        Some(&serde_json::json!({
            "control_plane_notified": notified,
            "identity_wiped": wiped,
        })),
    )
    .await;
    Ok(LeaveResponse {
        node_id: follower.node_id.clone(),
        control_plane_notified: notified,
    })
}

// ---- Configuration replication (Story 9.4) ----

/// Payload of `GET /api/v1/cluster/replication` (AC #8): the last
/// completed round plus the generation in flight, so the dashboard can
/// poll the outcome of a mutation instead of the handler blocking on
/// fleet latency.
#[derive(Debug, Serialize)]
pub struct ReplicationStatus {
    /// The control plane's current configuration generation.
    pub current_generation: u64,
    /// Canonical hash of the current configuration.
    pub current_hash: String,
    /// The generation being replicated right now, if any.
    pub in_flight: Option<u64>,
    /// The last completed round, `None` before the first one.
    pub last: Option<ReplicationRoundResponse>,
    /// Whether `last` is `None` only because this control-plane process
    /// has not run a round yet.
    ///
    /// Replication policy state (eviction streaks, quarantine, the last
    /// report) is a within-process circuit breaker and is not persisted:
    /// a restart is a legitimate reason to re-probe every node. Without
    /// this flag a fleet converged for weeks reads exactly like a fleet
    /// that never replicated, and the restart that released a quarantine
    /// looks like nothing happened (backlog #58).
    pub policy_state_reset_by_restart: bool,
}

/// One completed replication round, as the API renders it.
#[derive(Debug, Serialize)]
pub struct ReplicationRoundResponse {
    /// The generation the round replicated.
    pub generation: u64,
    /// Canonical hash of that generation.
    pub hash: String,
    /// Node ids the round addressed.
    pub targets: Vec<String>,
    /// Nodes that staged the generation.
    pub prepared: Vec<String>,
    /// Nodes evicted on a transport failure, with the reason: the
    /// commit proceeded without them and they converge by pull (AC #5).
    pub evicted: Vec<NodeOutcome>,
    /// Nodes that refused the blob semantically; a single one aborts
    /// the round fleet-wide (AC #5).
    pub rejected: Vec<NodeOutcome>,
    /// Nodes that applied the generation.
    pub committed: Vec<String>,
    /// Nodes whose Commit failed after others committed: the fleet is
    /// split until the next heartbeat reconciles it (AC #6).
    pub commit_failed: Vec<NodeOutcome>,
    /// Nodes excluded because the coordinator quarantined them.
    pub skipped_quarantined: Vec<String>,
    /// Nodes excluded because they are in a break-glass window.
    pub skipped_break_glass: Vec<String>,
    /// Whether a semantic rejection aborted the round.
    pub aborted: bool,
    /// Whether some nodes committed and others did not (AC #6).
    pub split_fleet: bool,
}

/// A per-node failure with its reason.
#[derive(Debug, Serialize)]
pub struct NodeOutcome {
    /// The node id.
    pub node_id: String,
    /// Why it failed, for the operator's journal and the dashboard.
    pub reason: String,
}

impl From<lorica_cluster::ReplicationReport> for ReplicationRoundResponse {
    fn from(report: lorica_cluster::ReplicationReport) -> Self {
        let outcomes = |pairs: Vec<(String, String)>| -> Vec<NodeOutcome> {
            pairs
                .into_iter()
                .map(|(node_id, reason)| NodeOutcome { node_id, reason })
                .collect()
        };
        Self {
            split_fleet: !report.committed.is_empty() && !report.commit_failed.is_empty(),
            generation: report.generation,
            hash: report.hash,
            targets: report.targets,
            prepared: report.prepared,
            evicted: outcomes(report.evicted),
            rejected: outcomes(report.rejected),
            committed: report.committed,
            commit_failed: outcomes(report.commit_failed),
            skipped_quarantined: report.skipped_quarantined,
            skipped_break_glass: report.skipped_break_glass,
            aborted: report.aborted,
        }
    }
}

/// GET /api/v1/cluster/replication - the last replication round and
/// the generation in flight (Operator+, control plane only).
pub async fn get_replication(
    Extension(state): Extension<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    let control = control_plane(&state)?;
    let version = control.config_version();
    Ok(json_data(ReplicationStatus {
        current_generation: version.generation,
        current_hash: version.hash,
        in_flight: control.replication.in_flight(),
        policy_state_reset_by_restart: control.replication.last_report().is_none(),
        last: control.replication.last_report().map(Into::into),
    }))
}

/// GET /api/v1/cluster/drift - nodes whose applied configuration
/// differs from the current one, with the age of the divergence
/// (Operator+, control plane only, AC #12).
pub async fn get_drift(
    Extension(state): Extension<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    let runtime = control_plane_runtime(&state)?;
    let report = lorica_fleet::runtime::drift_report(&runtime, &state.store).await?;
    Ok(json_data(report))
}

/// Query string for the two fan-in endpoints (Story 9.6 AC #9).
#[derive(Debug, Deserialize, Default)]
pub struct FleetLogsQuery {
    /// Restrict to one node id.
    pub node: Option<String>,
    /// Substring match on the host (logs) or route hostname (WAF).
    pub route: Option<String>,
    /// Exact WAF rule category. Ignored by the access-log endpoint,
    /// which has no such column.
    pub category: Option<String>,
    /// First digit of the response status, 1 to 5. Ignored by the WAF
    /// endpoint, which has no such column.
    pub status_class: Option<u8>,
    /// Inclusive lower bound on the origin timestamp, RFC 3339.
    pub from: Option<String>,
    /// Inclusive upper bound on the origin timestamp, RFC 3339.
    pub to: Option<String>,
    /// Cursor: return rows with an id strictly below this one. Take
    /// it from `next_cursor` of the previous page.
    pub before_id: Option<i64>,
    /// Rows per page.
    pub limit: Option<u32>,
}

impl FleetLogsQuery {
    fn to_store_query(&self) -> FleetQuery {
        FleetQuery {
            node_id: self.node.clone(),
            route: self.route.clone(),
            category: self.category.clone(),
            status_class: self.status_class,
            from: self.from.clone(),
            to: self.to.clone(),
            before_id: self.before_id,
            limit: self.limit.unwrap_or(0),
        }
    }
}

/// One page of fanned-in rows.
///
/// There is no total, deliberately (AC #9): the single-node logs
/// query runs `SELECT COUNT(*)` on every page, and on an aggregated
/// table that is a full scan per page under the store lock, so the
/// dashboard would stall the ingest writer. `next_cursor` is `None`
/// on the last page.
#[derive(Debug, Serialize)]
pub struct FleetPage<T> {
    /// The rows, newest first.
    pub rows: Vec<T>,
    /// Pass as `before_id` to get the next page; `None` when this is
    /// the last one.
    pub next_cursor: Option<i64>,
}

/// GET /api/v1/cluster/logs - the fleet's access logs (Operator+,
/// Story 9.6 AC #9).
///
/// Control plane only: a follower holds its own rows and serves them
/// through `/api/v1/logs`.
pub async fn fleet_logs(
    Extension(state): Extension<AppState>,
    QueryParams(params): QueryParams<FleetLogsQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let runtime = control_plane_runtime(&state)?;
    if let Some(class) = params.status_class.filter(|class| !(1..=5).contains(class)) {
        return Err(ApiError::BadRequest(format!(
            "status_class must be 1 to 5, got {class}"
        )));
    }
    let telemetry = runtime
        .telemetry
        .clone()
        .ok_or_else(|| ApiError::Internal("the cluster telemetry database is not open".into()))?;
    let query = params.to_store_query();
    let rows = tokio::task::spawn_blocking(move || telemetry.query_access(&query))
        .await
        .map_err(|e| ApiError::Internal(format!("fleet log query task failed: {e}")))?
        .map_err(ApiError::Internal)?;
    let next_cursor = next_cursor(rows.len(), params.limit, rows.last().map(|r| r.id));
    Ok(json_data(FleetPage { rows, next_cursor }))
}

/// GET /api/v1/cluster/waf-events - the fleet's WAF events (Operator+,
/// Story 9.6 AC #9).
pub async fn fleet_waf_events(
    Extension(state): Extension<AppState>,
    QueryParams(params): QueryParams<FleetLogsQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let runtime = control_plane_runtime(&state)?;
    let telemetry = runtime
        .telemetry
        .clone()
        .ok_or_else(|| ApiError::Internal("the cluster telemetry database is not open".into()))?;
    let query = params.to_store_query();
    let rows = tokio::task::spawn_blocking(move || telemetry.query_waf(&query))
        .await
        .map_err(|e| ApiError::Internal(format!("fleet WAF query task failed: {e}")))?
        .map_err(ApiError::Internal)?;
    let next_cursor = next_cursor(rows.len(), params.limit, rows.last().map(|r| r.id));
    Ok(json_data(FleetPage { rows, next_cursor }))
}

/// The cursor for the next page, or `None` when this page was short.
///
/// A short page means the table had nothing more to give, so there is
/// no need to spend a round trip discovering that.
fn next_cursor(returned: usize, requested: Option<u32>, last_id: Option<i64>) -> Option<i64> {
    let page = match requested {
        None | Some(0) => DEFAULT_PAGE,
        Some(n) => n.min(MAX_PAGE),
    };
    (returned as u32 >= page).then_some(last_id).flatten()
}

/// GET /api/v1/cluster/bans - every node's live bans (Operator+,
/// control plane, Story 9.6 AC #10).
///
/// A snapshot of what each node last reported, not a history: bans
/// are in-memory state on each node, so this is lossy across a node
/// restart by construction (decision D3).
pub async fn fleet_bans(
    Extension(state): Extension<AppState>,
    QueryParams(params): QueryParams<FleetLogsQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let runtime = control_plane_runtime(&state)?;
    let telemetry = runtime
        .telemetry
        .clone()
        .ok_or_else(|| ApiError::Internal("the cluster telemetry database is not open".into()))?;
    let node = params.node.clone();
    let rows = tokio::task::spawn_blocking(move || telemetry.query_bans(node.as_deref()))
        .await
        .map_err(|e| ApiError::Internal(format!("fleet ban query task failed: {e}")))?
        .map_err(ApiError::Internal)?;
    Ok(json_data(rows))
}

/// Body of `POST /api/v1/cluster/bans`.
#[derive(Debug, Deserialize)]
pub struct FleetBanRequest {
    /// The client address to ban across the fleet, in any spelling: the
    /// nodes are sent its canonical one, which requests are matched by.
    pub client_ip: String,
    /// How long the ban lasts, in seconds.
    pub duration_s: u64,
}

/// Which nodes took a fleet-wide ban.
#[derive(Debug, Serialize)]
pub struct FleetBanResponse {
    /// Nodes now enforcing it.
    pub applied: Vec<String>,
    /// Nodes that did not answer. They do NOT receive it later: a ban
    /// has no convergence path, unlike configuration and keys.
    pub unreachable: Vec<String>,
}

/// Longest a fleet-wide ban may last: a day.
///
/// Past that it is a routing or firewall decision, not an incident
/// response, and an operator who wants it permanent should say so
/// somewhere that survives a restart. The data-plane ban map does
/// not.
pub const MAX_FLEET_BAN_DURATION_S: u64 = 24 * 3600;

/// POST /api/v1/cluster/bans - ban a client across the fleet
/// (SuperAdmin, Story 9.6 AC #10).
///
/// Fleet-wide by definition and NOT need-to-know: the operator
/// decided this client should reach nothing, so it goes to every
/// active node rather than to a resolved subset.
///
/// Automatic per-node auto-ban is deliberately not replicated. It is
/// a local reflex to local traffic, and replicating it would turn one
/// node's false positive into a fleet-wide outage for that client.
pub async fn fleet_ban(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<FleetBanRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let control = control_plane(&state)?;
    // The address becomes a key in every node's data-plane ban map,
    // which the request path consults on every request. A ban on
    // something that is not an address, or on another spelling of one,
    // could never match a client and would sit there until it expired.
    let client_ip = lorica_cluster::messages::canonical_ban_target(&body.client_ip)
        .ok_or_else(|| ApiError::BadRequest("client_ip must be an IP address".into()))?;
    if body.duration_s == 0 || body.duration_s > MAX_FLEET_BAN_DURATION_S {
        return Err(ApiError::BadRequest(format!(
            "duration_s must be between 1 and {MAX_FLEET_BAN_DURATION_S}"
        )));
    }
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    // Nodes start enforcing as the push reaches them, so the push and
    // its audit row run detached: a client that gives up mid-push must
    // not leave a ban in force on part of the fleet with no record.
    const ACTION: &str = "cluster.ban.fleet";
    let owed = owed_audit(
        &state,
        &audit_ctx,
        ACTION,
        ("cluster_ban", client_ip.clone()),
    );
    let (applied, unreachable) = boundary::detached_audited("fleet ban", owed, async move {
        let (applied, unreachable) = control
            .push_ban(&client_ip, body.duration_s, "manual")
            .await;
        crate::audit::record(
            &state,
            &audit_ctx,
            ACTION,
            ("cluster_ban", &client_ip),
            None,
            Some(&serde_json::json!({
                "duration_s": body.duration_s,
                "applied": applied,
                "unreachable": unreachable,
            })),
        )
        .await;
        tracing::warn!(
            client_ip = %client_ip,
            duration_s = body.duration_s,
            applied = applied.len(),
            unreachable = unreachable.len(),
            "fleet-wide ban issued"
        );
        (applied, unreachable)
    })
    .await?;
    Ok(json_data(FleetBanResponse {
        applied,
        unreachable,
    }))
}

/// Body of `POST /api/v1/cluster/break-glass`.
#[derive(Debug, Deserialize)]
pub struct BreakGlassRequest {
    /// How long local mutations stay allowed, in seconds (max 24 h).
    pub duration_s: u64,
}

/// Payload of every break-glass endpoint (AC #11).
#[derive(Debug, Serialize)]
pub struct BreakGlassResponse {
    /// Whether a window is open right now.
    pub active: bool,
    /// When the window ends, RFC 3339; `None` when closed.
    pub until: Option<String>,
    /// Seconds remaining, `None` when closed.
    pub remaining_s: Option<i64>,
}

fn break_glass_response(follower: &FollowerRuntime) -> BreakGlassResponse {
    match follower.break_glass_until() {
        Some(until) => BreakGlassResponse {
            active: true,
            until: Some(until.to_rfc3339()),
            remaining_s: Some((until - Utc::now()).num_seconds().max(0)),
        },
        None => BreakGlassResponse {
            active: false,
            until: None,
            remaining_s: None,
        },
    }
}

/// The action of the row a break-glass open records. The control plane
/// reads it back from the fan-in to corroborate a follower's drift.
pub const BREAK_GLASS_OPEN_ACTION: &str = "cluster.break_glass.open";

/// GET /api/v1/cluster/break-glass - the current window (SuperAdmin,
/// follower only).
pub async fn get_break_glass(
    Extension(state): Extension<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    let follower = follower_runtime(&state)?;
    Ok(json_data(break_glass_response(&follower)))
}

/// POST /api/v1/cluster/break-glass - re-enable local mutations for a
/// bounded window (SuperAdmin, follower only, AC #11). Loudly logged
/// and audited: this is the lever that lets an operator act on an edge
/// while the control plane is unreachable, and everything it changes
/// is reconciled away when the window ends.
pub async fn open_break_glass(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    JsonBody(body): JsonBody<BreakGlassRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let follower = follower_runtime(&state)?;
    if body.duration_s == 0 || body.duration_s > lorica_fleet::runtime::MAX_BREAK_GLASS_SECS {
        return Err(ApiError::BadRequest(format!(
            "duration_s must be between 1 and {}",
            lorica_fleet::runtime::MAX_BREAK_GLASS_SECS
        )));
    }
    let until = Utc::now() + chrono::Duration::seconds(i64::try_from(body.duration_s).unwrap_or(0));
    // Opening the window INVALIDATES what this node reports as applied.
    //
    // Local edits made inside a window never touch the applied marker
    // (only a replica apply writes it), so without this the node would
    // still report the generation it last replicated, the control
    // plane's "is this node behind" check would say no, and the
    // divergent configuration would stand forever while the drift view
    // reported the node in sync. Clearing the hash makes the node
    // unconditionally behind, so the first heartbeat after the window
    // closes pulls the fleet's configuration and reconciles the edits
    // away, which is what AC #11 promises.
    //
    // The writes, the in-memory window and the audit row run detached:
    // a window the store holds open while this process and the audit
    // trail know nothing of it would let local edits through unrecorded.
    //
    // The marker is cleared first and the window written last, each in
    // its own commit (`set_cluster_applied_config` opens its own
    // transaction, so the two cannot share one). The window is then the
    // single write that opens anything: a failure or a crash before it
    // leaves a node that is merely behind and re-pulls the fleet's
    // configuration, never a window with no audit row and no
    // reconciliation owed. Both under one store lock hold, so a replica
    // apply cannot record a generation between them.
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let operator = session.username.clone();
    let opened = Arc::clone(&follower);
    let owed = owed_audit(
        &state,
        &audit_ctx,
        BREAK_GLASS_OPEN_ACTION,
        ("cluster_node", follower.node_id.clone()),
    );
    boundary::detached_audited("break-glass open", owed, async move {
        let cleared = Arc::clone(&opened);
        db_blocking(&state.store, move |store| {
            store
                .set_cluster_applied_config(0, "")
                .map_err(|e| ApiError::Internal(e.to_string()))?;
            {
                let mut applied = cleared
                    .applied
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                applied.generation = 0;
                applied.hash = String::new();
            }
            store
                .set_cluster_break_glass_until(Some(until))
                .map_err(|e| ApiError::Internal(e.to_string()))
        })
        .await?;
        opened.break_glass.send_replace(Some(until));
        tracing::warn!(
            node_id = %opened.node_id,
            control_plane = %opened.control_plane,
            until = %until.to_rfc3339(),
            operator = %operator,
            "cluster break-glass OPEN: local configuration mutations are allowed on this follower \
             until the window ends; the control plane reconciles them away afterwards"
        );
        crate::audit::record(
            &state,
            &audit_ctx,
            BREAK_GLASS_OPEN_ACTION,
            ("cluster_node", &opened.node_id),
            None,
            Some(&serde_json::json!({
                "until": until.to_rfc3339(),
                "duration_s": body.duration_s,
            })),
        )
        .await;
        Ok::<_, ApiError>(())
    })
    .await??;
    Ok(json_data(break_glass_response(&follower)))
}

/// DELETE /api/v1/cluster/break-glass - close the window now
/// (SuperAdmin, follower only). The follower pulls the current
/// generation and applies it, so local edits are reconciled away.
pub async fn close_break_glass(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<impl IntoResponse, ApiError> {
    let follower = follower_runtime(&state)?;
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    let operator = session.username.clone();
    let closed = Arc::clone(&follower);
    // Detached for the same reason as the open: the store, this
    // process and the audit trail must agree on the window.
    const ACTION: &str = "cluster.break_glass.close";
    let owed = owed_audit(
        &state,
        &audit_ctx,
        ACTION,
        ("cluster_node", follower.node_id.clone()),
    );
    boundary::detached_audited("break-glass close", owed, async move {
        db_blocking(&state.store, |store| {
            store
                .set_cluster_break_glass_until(None)
                .map_err(|e| ApiError::Internal(e.to_string()))
        })
        .await?;
        closed.break_glass.send_replace(None);
        tracing::warn!(
            node_id = %closed.node_id,
            operator = %operator,
            "cluster break-glass CLOSED; reconciling with the control plane"
        );
        crate::audit::record(
            &state,
            &audit_ctx,
            ACTION,
            ("cluster_node", &closed.node_id),
            None,
            None,
        )
        .await;
        Ok::<_, ApiError>(())
    })
    .await??;
    Ok(json_data(break_glass_response(&follower)))
}
