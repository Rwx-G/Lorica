/**
 * The rows of the Overview's Nodes and Routes tables: the traffic
 * history's totals beside what the cluster and the configuration say of
 * each. Pure functions of the reads.
 */

import { TRAFFIC_LOCAL_NODE, TRAFFIC_NO_ROUTE, type RouteResponse, type TrafficCounts, type TrafficHistory, type TrafficNode } from './api';
import {
  gaugePercent,
  versionSkew,
  type ClusterNodeResponse,
  type ClusterStatus,
  type DriftReport,
} from './cluster';
import { belowTarget, DEFAULT_SLA_TARGET_PCT, overAllowance } from './traffic-figures';
import { sinceText } from './traffic-periods';

/** How to call the requests of no route: none matched, or they were refused before one was looked up. */
export const NO_ROUTE_NAME = 'No route';

/** A route as its host and, where it has one, its path: two routes may share a host. */
export function routeName(route: Pick<RouteResponse, 'hostname' | 'path_prefix'>): string {
  return `${route.hostname}${route.path_prefix === '/' ? '' : route.path_prefix}`;
}

/** The names of the routes, by id. */
export function routeNames(routes: readonly RouteResponse[]): Map<string, string> {
  return new Map(routes.map((route) => [route.id, routeName(route)]));
}

/**
 * The name of a route id of the history, one deleted since it was
 * recorded included. Only a list that was read says one is deleted.
 */
export function historyRouteName(id: string, names: ReadonlyMap<string, string>, listed: boolean): string {
  if (id === TRAFFIC_NO_ROUTE) return NO_ROUTE_NAME;
  return names.get(id) ?? `${listed ? 'deleted route' : 'route'} ${id.slice(0, 8)}`;
}

function errorRate(counts: TrafficCounts): number {
  return counts.requests > 0 ? counts.status_5xx / counts.requests : 0;
}

export interface RouteRow {
  id: string;
  name: string;
  requests: number;
  errors: number;
  errorRate: number;
  /** More 5xx than the route's own target leaves room for. */
  high: boolean;
  /** The SLA counts of the period miss the route's own target. */
  below: boolean;
  /** Whether the SLA counts anything of it. */
  judged: boolean;
  p95: number | null;
  blocked: number;
}

/** The routes that served requests. Requests that matched none have no target to miss. */
export function routeRows(
  history: TrafficHistory,
  names: ReadonlyMap<string, string>,
  targets: ReadonlyMap<string, number>,
  listed: boolean,
): RouteRow[] {
  return history.routes
    .filter((route) => route.requests > 0)
    .map((route) => {
      const matched = route.route_id !== TRAFFIC_NO_ROUTE;
      const target = targets.get(route.route_id) ?? DEFAULT_SLA_TARGET_PCT;
      return {
        id: route.route_id,
        name: historyRouteName(route.route_id, names, listed),
        requests: route.requests,
        errors: route.status_5xx,
        errorRate: errorRate(route),
        high: matched && overAllowance(route.status_5xx, route.requests, target),
        below: matched && belowTarget(route, target),
        judged: matched && route.sla_judged > 0,
        p95: matched ? (route.latency?.p95_ms ?? null) : null,
        blocked: route.blocked.total,
      };
    });
}

/** The columns a route table is sorted by, always from the largest. */
export const ROUTE_COLUMNS = [
  { key: 'errorRate', label: '5xx rate', secondary: false },
  { key: 'requests', label: 'Requests', secondary: false },
  { key: 'errors', label: '5xx', secondary: true },
  { key: 'p95', label: 'p95', secondary: true },
  { key: 'blocked', label: 'Blocked', secondary: true },
] as const;

export type RouteSort = (typeof ROUTE_COLUMNS)[number]['key'];

/** By the chosen column, or with the routes below their target first and the busiest next. */
export function sortedRoutes(rows: readonly RouteRow[], sort: RouteSort | null): RouteRow[] {
  const value = (row: RouteRow) => row[sort ?? 'requests'] ?? 0;
  return [...rows].sort((a, b) => (sort ? 0 : Number(b.below) - Number(a.below)) || value(b) - value(a));
}

/** How a node of the history is called; one deleted since has only its id left. */
export function historyNodeName(node: Pick<TrafficNode, 'node_id' | 'name'>, localName: string): string {
  if (node.node_id === TRAFFIC_LOCAL_NODE) return localName;
  return node.name ?? node.node_id.slice(0, 8);
}

export interface NodeRow {
  id: string;
  name: string;
  /** What the node is, beside its name. */
  role: string;
  /** Left the cluster: listed so that the lines add up, neither a problem nor a choice. */
  removed: boolean;
  tone: 'ok' | 'warn' | 'bad' | 'none';
  state: string;
  requests: number;
  /** Of the requests every node served. */
  share: number;
  errorRate: number;
  high: boolean;
  p95: number | null;
  /** `null` where the server did not say, or not to this role. */
  load: { cpu: number | null; memory: number | null; disk: number | null } | null;
  /** Milliseconds; `null` for a node that never recorded. */
  dataUntil: number | null;
}

export interface NodeRowInputs {
  now: number;
  history: TrafficHistory;
  cluster: ClusterStatus;
  /** Operator and above. */
  roster: readonly ClusterNodeResponse[] | null;
  /** Operator and above. */
  drift: DriftReport | null;
  localName: string;
  localLoad: NodeRow['load'];
  /** The SLA target the 5xx rate is read against. */
  targetPct: number;
}

function followerState(inputs: NodeRowInputs, nodeId: string): Pick<NodeRow, 'tone' | 'state'> {
  const { cluster, drift, now } = inputs;
  const entry = cluster.fleet.find((node) => node.node_id === nodeId);
  if (!entry?.connected) {
    const since = entry?.last_seen_at ? ` since ${sinceText(Date.parse(entry.last_seen_at), now)}` : '';
    return { tone: 'bad', state: `Not connected${since}` };
  }
  const drifted = drift?.drifted.find((node) => node.node_id === nodeId);
  if (drifted?.quarantined || drift?.quarantined.includes(nodeId)) return { tone: 'bad', state: 'Connected, quarantined' };
  const version = versionSkew(entry.version, cluster.build_version) ? `, Lorica ${entry.version}` : '';
  if (drifted?.break_glass) return { tone: 'warn', state: `Connected, break-glass open${version}` };
  if (drifted) return { tone: 'warn', state: `Connected, not in sync${version}` };
  const sync = drift ? ', in sync' : '';
  return { tone: version ? 'warn' : 'ok', state: `Connected${sync}${version}` };
}

/** The nodes of the cluster, the ones in trouble first, then the busiest, then those that left it. */
export function nodeRows(inputs: NodeRowInputs): NodeRow[] {
  const { history, roster } = inputs;
  const all = history.nodes.reduce((sum, node) => sum + node.requests, 0);
  const rank = { bad: 0, warn: 1, ok: 1, none: 2 };
  return history.nodes
    .map((node): NodeRow => {
      const local = node.node_id === TRAFFIC_LOCAL_NODE;
      const resources = roster?.find((other) => other.node_id === node.node_id)?.resources;
      const state = local
        ? { tone: 'ok' as const, state: 'Answering' }
        : node.removed
          ? { tone: 'none' as const, state: 'Removed' }
          : followerState(inputs, node.node_id);
      return {
        id: node.node_id,
        name: historyNodeName(node, inputs.localName),
        role: local ? 'control plane' : node.removed ? '' : 'follower',
        removed: node.removed,
        ...state,
        requests: node.requests,
        share: all > 0 ? node.requests / all : 0,
        errorRate: errorRate(node),
        high: !node.removed && overAllowance(node.status_5xx, node.requests, inputs.targetPct),
        p95: node.latency?.p95_ms ?? null,
        load: local
          ? inputs.localLoad
          : resources
            ? {
                cpu: Math.round(resources.cpu_percent),
                memory: gaugePercent(resources.memory_used_bytes, resources.memory_total_bytes),
                disk: gaugePercent(resources.disk_used_bytes, resources.disk_total_bytes),
              }
            : null,
        dataUntil: node.recorded_until === null ? null : node.recorded_until * 1000,
      };
    })
    .sort((a, b) => rank[a.tone] - rank[b.tone] || b.requests - a.requests);
}

/** `19%, 47%, 36%`, a figure the node could not read as `?`. */
export function loadText(load: NodeRow['load']): string {
  if (!load) return '-';
  return [load.cpu, load.memory, load.disk].map((value) => (value === null ? '?' : `${value}%`)).join(', ');
}
