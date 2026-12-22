import { writable, derived, type Readable } from 'svelte/store';

import type { NodeStreamPlane, StreamPortsEntry } from './api';

/**
 * What this node is in the fleet (Story 9.7).
 *
 * `standalone` is the default install and the state the whole cluster
 * UI hides itself in: an operator who never clustered must not see a
 * node filter, a fleet badge or a read-only banner.
 */
export type ClusterRole = 'standalone' | 'control_plane' | 'follower';

/** One node as `GET /api/v1/cluster/status` reports it. */
export interface FleetEntry {
  node_id: string;
  name: string;
  status: 'pending' | 'active' | 'revoked';
  connected: boolean;
  last_seen_at: string | null;
  version: string;
  applied_config_generation: number;
}

/** Payload of `GET /api/v1/cluster/status`. */
export interface ClusterStatus {
  role: ClusterRole;
  build_version: string;
  /** The schema this node offers the fleet, as `ClusterNodeResponse.schema_version`. */
  schema_version: number;
  node_id: string | null;
  node_name: string | null;
  /**
   * `host:port`: on a follower the control plane it dials, on a control
   * plane the address it advertises to joining nodes (null when it
   * advertises no dialable host).
   */
  control_plane: string | null;
  /** Control plane only: the enrollment `host:port` when it is not the next port. */
  enrollment?: string | null;
  connection_state: string | null;
  applied_config_generation: number;
  applied_config_hash: string;
  break_glass_until: string | null;
  fleet: FleetEntry[];
}

/**
 * What a node last reported it is using (Story 9.7 AC #3).
 *
 * Session state on the control plane: absent from a node that has sent
 * no reading on its current session, and re-learned within a heartbeat
 * after a reconnect. A zero total is how a node says it could not read
 * that figure, which `gaugePercent` renders as unknown rather than as
 * a full disk.
 */
export interface NodeResources {
  cpu_percent: number;
  memory_used_bytes: number;
  memory_total_bytes: number;
  disk_used_bytes: number;
  disk_total_bytes: number;
}

/**
 * A used-over-total ratio as a whole percent, or `null` when the total
 * is missing.
 *
 * `null` rather than 0: a node that could not read its disk size has
 * not got an empty disk, and a gauge at zero would say it has.
 */
export function gaugePercent(used: number, total: number): number | null {
  if (!Number.isFinite(total) || total <= 0) return null;
  if (!Number.isFinite(used) || used < 0) return null;
  return Math.min(100, Math.round((used / total) * 100));
}

/**
 * What `DELETE /api/v1/cluster/nodes/{id}` answers. Revocation cuts the
 * node's access; it cannot take back the private keys the node already
 * holds, so it names the certificates to re-issue.
 */
export interface RevokeNodeResponse {
  node_id: string;
  name: string;
  newly_revoked: boolean;
  session_ended: boolean;
  certificates_to_reissue: string[];
  /**
   * `false` when the revocation list could not be rebuilt: the node is
   * revoked and its session ended, but a retry is owed. The list above
   * is answered all the same, since a retry lists nothing.
   */
  revocation_list_refreshed: boolean;
}

/**
 * One node in the roster, as `GET /api/v1/cluster/nodes` reports it.
 *
 * FLAT, because the server's `NodeResponse` carries `#[serde(flatten)]`
 * on its registry row: the roster row's columns and the live session
 * facts arrive as siblings, not as a `node` sub-object. The first
 * version of this type nested them, so the Cluster page read
 * `n.node.name` and rendered nothing on a real fleet. The unit tests
 * did not catch it because their fixtures encoded the same fiction;
 * the `cluster` e2e profile did, on its first run.
 */
export interface ClusterNodeResponse {
  node_id: string;
  name: string;
  status: 'pending' | 'active' | 'revoked';
  version: string;
  schema_version: number;
  applied_config_generation: number;
  applied_config_hash: string;
  last_seen_at: string | null;
  enrolled_at: string;
  connected: boolean;
  session_peer: string | null;
  session_last_seen_unix: number | null;
  /**
   * The control plane's own drift verdict, formed the same way
   * `/cluster/drift` forms it: generation and hash, from the live
   * session when there is one and from the registry row otherwise.
   *
   * Read it; do not recompute it. This page used to compare the
   * registry generation against the fleet's, which answered a
   * different question: a node that converged by pull kept a pill for
   * up to the 30 s flush interval, and a divergence that kept the
   * generation and changed the hash never showed one (backlog #71).
   */
  drifted: boolean;
  /** The generation the verdict above was formed against. */
  applied_generation: number;
  /** The hash the verdict above was formed against. */
  applied_hash: string;
  /**
   * Whether that generation and hash came from the node's live session
   * or from the registry row, which a timer writes and which can
   * therefore lag a converged node.
   */
  from_live_session: boolean;
  /**
   * Hostnames whose route selectors already name this node
   * (Story 9.5 D15). Shown when approving a pending node, because
   * activating is the moment those selectors start handing it keys.
   */
  selected_for_hostnames: string[];
  /**
   * The certificates whose private key this node receives, resolved
   * server-side by the stated inverse of the push path's own resolver.
   *
   * NOT derivable from `selected_for_hostnames`: that field omits
   * fleet-wide routes, which entitle every Active node, so deriving
   * from it reports "no certificate keys" on a node holding every
   * fleet-wide one.
   */
  certificate_ids: string[];
  /** Absent from a node that has sent no reading on this session. */
  resources: NodeResources | null;
  /**
   * The node's stream bindings as its heartbeat last reported them
   * (Story 12.2 D-i); `null` while it has sent no report on its current
   * session. Read against `stream_ports`.
   */
  stream_plane: NodeStreamPlane | null;
  /**
   * Every stream the node binds once active, fleet-wide ones included:
   * a port a node opens is a perimeter change whether one node or all
   * of them open it. Empty on a revoked node.
   */
  stream_ports: StreamPortsEntry[];
}

/**
 * A join token's public facts, as `GET /api/v1/cluster/tokens` lists it
 * (`lorica_config::models::JoinToken`). The secret half is never stored,
 * so it can never be shown again.
 */
export interface JoinTokenResponse {
  public_id: string;
  state: 'unused' | 'burned' | 'revoked';
  created_at: string;
  expires_at: string;
  created_by: string;
  bound_node_name: string | null;
  bound_source_cidr: string | null;
  burned_at: string | null;
  burned_by_node_id: string | null;
}

/**
 * Whether a token can still be redeemed: unused and not expired. The
 * enrollment window stays open while one exists, so this is what an
 * operator withdraws.
 */
export function tokenIsLive(token: JoinTokenResponse, now: Date = new Date()): boolean {
  return token.state === 'unused' && Date.parse(token.expires_at) > now.getTime();
}

/** A per-node failure of a replication round, with its reason. */
export interface NodeOutcome {
  node_id: string;
  reason: string;
}

/** One completed replication round (`ReplicationRoundResponse`). */
export interface ReplicationRound {
  generation: number;
  hash: string;
  targets: string[];
  prepared: string[];
  evicted: NodeOutcome[];
  rejected: NodeOutcome[];
  committed: string[];
  commit_failed: NodeOutcome[];
  skipped_quarantined: string[];
  skipped_break_glass: string[];
  aborted: boolean;
  split_fleet: boolean;
}

/** Payload of `GET /api/v1/cluster/replication` (Story 9.4 AC #8). */
export interface ReplicationStatus {
  current_generation: number;
  current_hash: string;
  in_flight: number | null;
  last: ReplicationRound | null;
  /** `last` is null only because this process has not run a round yet. */
  policy_state_reset_by_restart: boolean;
}

/** One drifted node in the drift report. */
export interface DriftEntry {
  node_id: string;
  name: string;
  status: 'pending' | 'active' | 'revoked';
  connected: boolean;
  applied_generation: number;
  applied_hash: string;
  break_glass: boolean;
  quarantined: boolean;
  since: string | null;
  age_s: number | null;
}

/** Payload of `GET /api/v1/cluster/drift` (Story 9.4 AC #12). */
export interface DriftReport {
  current_generation: number;
  current_hash: string;
  drifted: DriftEntry[];
  in_sync: number;
  quarantined: string[];
}

/**
 * Whether a node runs another build than this control plane. An empty
 * version is a node that never reported one, which is not a skew.
 */
export function versionSkew(nodeVersion: string, controlPlaneVersion: string | null | undefined): boolean {
  return nodeVersion !== '' && !!controlPlaneVersion && nodeVersion !== controlPlaneVersion;
}

/**
 * One fanned-in access row, as `GET /api/v1/cluster/logs` returns it
 * (`FleetAccessRow` in `lorica-api/src/cluster_telemetry_store.rs`).
 *
 * Narrower than the single-node `LogEntry`: the fan-in schema carries
 * only the columns the fleet table shows, so `is_xff`, `xff_proxy_ip`
 * and `source` are absent rather than empty.
 */
export interface FleetAccessRow {
  /** Cursor for pagination: the control plane's own row id. */
  id: number;
  /** The node that produced the row. */
  node_id: string;
  timestamp: string;
  method: string;
  path: string;
  host: string;
  status: number;
  latency_ms: number;
  backend: string;
  /** Empty when the request did not fail, never null. */
  error: string;
  client_ip: string;
  request_id: string;
}

/**
 * One fanned-in WAF event, as `GET /api/v1/cluster/waf-events` returns
 * it (`FleetWafRow` in `lorica-api/src/cluster_telemetry_store.rs`).
 */
export interface FleetWafRow {
  id: number;
  node_id: string;
  rule_id: number;
  description: string;
  category: string;
  severity: number;
  matched_field: string;
  /** Already truncated by the origin node. */
  matched_value: string;
  timestamp: string;
  client_ip: string;
  route_hostname: string;
  action: string;
}

/**
 * One node's view of one banned client, as
 * `GET /api/v1/cluster/bans` returns it.
 *
 * A snapshot, not a history: bans are in-memory state on each node,
 * so this is lossy across a node restart by construction (9.6 D3).
 * There is no row id, so this endpoint is not paginated.
 */
export interface FleetBanRow {
  node_id: string;
  client_ip: string;
  /** Seconds left when the origin node took the snapshot. */
  remaining_s: number;
  reason: string;
  /** When the control plane recorded the snapshot, RFC 3339. */
  observed_at: string;
}

/**
 * The live cluster view, refreshed by the Cluster page and the header
 * badge. `null` until the first successful read, which is NOT the same
 * as standalone: a failed read must not make a follower look like a
 * standalone install and quietly re-enable write controls.
 */
export const clusterStatus = writable<ClusterStatus | null>(null);

/**
 * This node's role, or `standalone` once we know it is not clustered.
 *
 * `null` while unknown. Consumers that gate WRITES must treat `null`
 * as "not yet known" and not as "standalone".
 */
export const nodeRole: Readable<ClusterRole | null> = derived(
  clusterStatus,
  (s) => (s === null ? null : s.role),
);

/**
 * Whether a break-glass window is open right now (Story 9.4 AC #11).
 *
 * Recomputed from the timestamp rather than trusted as a boolean, so a
 * window that expires while the tab is open stops being reported as
 * open without waiting for the next poll.
 */
export function breakGlassActive(
  status: ClusterStatus | null,
  now: Date = new Date(),
): boolean {
  if (!status?.break_glass_until) return false;
  const until = Date.parse(status.break_glass_until);
  return Number.isFinite(until) && until > now.getTime();
}

/**
 * Whether local mutations are refused because this node is a follower
 * (Story 9.7 AC #4).
 *
 * A follower's configuration is replaced by the control plane on every
 * apply, so a local edit is not merely discouraged, it is lost. The
 * exception is an open break-glass window, which is exactly what that
 * window is for.
 *
 * Returns `false` while the role is unknown, deliberately: the server
 * is the enforcement, and blanking the UI on a slow status read would
 * be worse than briefly showing controls the server will refuse.
 */
export function isReadOnlyNode(
  status: ClusterStatus | null,
  now: Date = new Date(),
): boolean {
  if (status === null) return false;
  return status.role === 'follower' && !breakGlassActive(status, now);
}

/** True on a node that is part of a fleet, either side of it. */
export function isClustered(status: ClusterStatus | null): boolean {
  return status !== null && status.role !== 'standalone';
}

/**
 * Whether this node is a control plane, the only node that can show
 * other nodes' data (Story 9.7 AC #5).
 *
 * Only a control plane holds fanned-in rows: a follower ships its own
 * and keeps no copy of anyone else's, so on a follower the local
 * tables are the only truth there is. Which store a page reads is
 * [`nodeScope`]'s answer, not this predicate's. Pages gate on
 * `canReadFleet` in `auth.ts`, which adds the role floor.
 */
export function isControlPlane(status: ClusterStatus | null): boolean {
  return status?.role === 'control_plane';
}

/**
 * The node filter's choice of every follower at once, on the pages
 * whose rows fan in.
 *
 * `''` is this node, not the fleet: the control plane's own traffic
 * never reaches the fan-in store (Story 9.6 AC #2), so the fan-in
 * aggregate leaves out the very node the operator is logged into, and
 * defaulting to it is what hid that node's access logs in 1.10.8
 * (Story 9.7 D23). Node ids are UUIDs, so this value cannot name one.
 */
export const ALL_FOLLOWERS = '*';

/**
 * Longest fleet ban the API accepts, in the minutes the form takes
 * (`MAX_FLEET_BAN_DURATION_S` in `lorica-api/src/cluster/mod.rs`;
 * `cluster-bounds.test.ts` reads that file to hold the two equal).
 */
export const FLEET_BAN_MAX_MINUTES = 24 * 60;

/**
 * Lifetime the mint dialog offers a join token
 * (`DEFAULT_TOKEN_TTL_S` in `lorica-api/src/cluster/mod.rs`; held equal
 * by `cluster-bounds.test.ts`).
 */
export const JOIN_TOKEN_TTL_DEFAULT_S = 3600;

/**
 * Longest join token lifetime the API mints
 * (`MAX_TOKEN_TTL_S` in `lorica-api/src/cluster/mod.rs`; held equal by
 * `cluster-bounds.test.ts`).
 */
export const JOIN_TOKEN_TTL_MAX_S = 24 * 3600;

/**
 * Longest break-glass window the API opens
 * (`MAX_BREAK_GLASS_SECS` in `lorica-fleet/src/runtime.rs`; held equal
 * by `cluster-bounds.test.ts`).
 */
export const BREAK_GLASS_MAX_S = 24 * 3600;

/**
 * The audit tab's choice of every chain, this node's included.
 *
 * Deliberately not `ALL_FOLLOWERS`: audit rows fan into this node's
 * own audit store (Story 9.9), so the audit aggregate does include the
 * control plane and "All nodes" is its honest label. The telemetry
 * aggregate cannot include it. Unifying the two would mislabel one.
 */
export const ALL_AUDIT_CHAINS = '__all__';

/** Where a page reads its rows from, for one node filter choice. */
export type NodeScope =
  | { store: 'local' }
  | { store: 'fan-in'; node: string | undefined };

/**
 * The one place a node filter choice becomes a store and a `node`
 * parameter: `''` is this node's own tables, `ALL_FOLLOWERS` is the
 * fan-in store unfiltered, anything else is one follower's fan-in rows.
 */
export function nodeScope(choice: string): NodeScope {
  if (choice === '') return { store: 'local' };
  return { store: 'fan-in', node: choice === ALL_FOLLOWERS ? undefined : choice };
}

/** How the header badge should present the fleet (AC #6). */
export type BadgeTone = 'ok' | 'warning';

/** What the header badge shows. */
export interface FleetBadge {
  tone: BadgeTone;
  /** Short label, e.g. `Control plane 2/3`. */
  label: string;
  /** Why it is in a warning state, for the title attribute. */
  reason: string | null;
}

/**
 * The follower's heartbeat cadence (`lorica-cluster` dialer default,
 * 15 s). Not negotiated on the wire, so this copy is the one the badge
 * reasons with; retune both together.
 */
export const HEARTBEAT_INTERVAL_MS = 15_000;

/**
 * How stale a node's last contact may be before the badge warns: six
 * heartbeat intervals. One missed beat is a hiccup and the dialer's own
 * reconnect backoff spans a few, so the badge waits for a node that has
 * stopped talking rather than one that is reconnecting. (An earlier
 * comment here said "three intervals" over the same 90 s value; the
 * number was right and the sentence was not.)
 */
export const STALE_AFTER_MS = 6 * HEARTBEAT_INTERVAL_MS;

/**
 * Build the header badge (AC #6).
 *
 * Warns on distinct conditions, and names WHICH one in the reason,
 * because "something is wrong with the fleet" is not actionable at
 * 03:00:
 *
 * - on a follower, its own session to the control plane is down,
 * - a node the control plane expects is not connected,
 * - a connected node has not been heard from recently,
 * - a break-glass window is open somewhere.
 *
 * Returns `null` on a standalone install, which is what keeps the
 * whole cluster UI invisible there.
 */
export function fleetBadge(
  status: ClusterStatus | null,
  now: Date = new Date(),
): FleetBadge | null {
  if (!isClustered(status) || status === null) return null;

  if (status.role === 'follower') {
    if (status.connection_state !== 'connected') {
      return {
        tone: 'warning',
        label: 'Follower',
        reason: `Not connected to ${status.control_plane ?? 'the control plane'}: this node serves what it last applied and receives no change until it reconnects`,
      };
    }
    const glass = breakGlassActive(status, now);
    return {
      tone: glass ? 'warning' : 'ok',
      label: 'Follower',
      reason: glass ? 'Break-glass is open: local edits are allowed and will be overwritten' : null,
    };
  }

  // Revoked nodes are not expected to connect, so they are neither in
  // the numerator nor the denominator.
  const expected = status.fleet.filter((n) => n.status !== 'revoked');
  const connected = expected.filter((n) => n.connected);
  const stale = connected.filter((n) => {
    if (!n.last_seen_at) return false;
    const seen = Date.parse(n.last_seen_at);
    return Number.isFinite(seen) && now.getTime() - seen > STALE_AFTER_MS;
  });

  const label = `Control plane ${connected.length}/${expected.length}`;
  if (connected.length < expected.length) {
    const missing = expected.length - connected.length;
    return {
      tone: 'warning',
      label,
      reason: `${missing} node${missing === 1 ? '' : 's'} not connected`,
    };
  }
  if (stale.length > 0) {
    return {
      tone: 'warning',
      label,
      reason: `${stale.length} node${stale.length === 1 ? '' : 's'} last seen over ${STALE_AFTER_MS / 1000}s ago`,
    };
  }
  if (breakGlassActive(status, now)) {
    return { tone: 'warning', label, reason: 'A break-glass window is open' };
  }
  return { tone: 'ok', label, reason: null };
}

/**
 * The join command an operator runs on the new node (AC #2).
 *
 * Deliberately does NOT contain the token. `argv` is readable through
 * `/proc`, lands in shell history and is logged verbatim by CI and
 * configuration-management `command` modules, so the token goes on
 * stdin and is offered in its own copy field.
 */
export function joinCommand(controlPlane: string, enrollment?: string | null): string {
  const enrollmentArg = enrollment ? ` --enrollment ${enrollment}` : '';
  return `lorica cluster join --control-plane ${controlPlane}${enrollmentArg} --token-stdin`;
}

/**
 * Seconds until a token expires, or 0 once it has.
 *
 * Used to tell an operator how long they have, since a minted token is
 * shown once and cannot be recovered.
 */
export function secondsUntil(expiresAt: string, now: Date = new Date()): number {
  const at = Date.parse(expiresAt);
  if (!Number.isFinite(at)) return 0;
  return Math.max(0, Math.floor((at - now.getTime()) / 1000));
}
