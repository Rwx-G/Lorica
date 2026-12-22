import type { TrafficBlocked, TrafficCounts, TrafficHistory, TrafficInterval, TrafficLatency, TrafficNode, TrafficRoute } from './lib/api';
import type { TrafficView } from './lib/traffic-figures';
import type { Period } from './lib/traffic-periods';

/** Traffic history answers as the server shapes them, for the tests of what reads one. */

export function blocked(over: Partial<Omit<TrafficBlocked, 'total'>> = {}): TrafficBlocked {
  const parts = { waf: 0, rate_limit: 0, banned_ip: 0, ip_list: 0, country: 0, ai_crawler: 0, slow_request: 0, ...over };
  return { ...parts, total: Object.values(parts).reduce((sum, part) => sum + part, 0) };
}

export function latency(p95: number): TrafficLatency {
  return { count: 100, average_ms: p95 / 4, p50_ms: p95 / 5, p95_ms: p95, p99_ms: p95 * 2 };
}

/** Counts of `requests` that all succeeded, `over` laid on top. */
export function counts(requests = 0, over: Partial<TrafficCounts> = {}): TrafficCounts {
  const errors = over.status_5xx ?? 0;
  return {
    requests,
    status_2xx: requests - errors,
    status_3xx: 0,
    status_4xx: 0,
    status_5xx: 0,
    status_500: 0,
    status_502: errors,
    status_503: 0,
    status_504: 0,
    blocked: blocked(),
    bytes_sent: requests * 1000,
    cache_lookups: 0,
    cache_hits: 0,
    sla_judged: requests,
    sla_met: requests - errors,
    latency: requests > 0 ? latency(100) : null,
    ...over,
  };
}

/** The intervals of `edges` (Unix seconds), whole minutes recorded up to `until`. */
export function intervals(
  edges: readonly number[],
  until: number,
  of: (index: number) => TrafficCounts = () => counts(100),
): TrafficInterval[] {
  return edges.slice(0, -1).map((start, index) => {
    const end = edges[index + 1];
    const minutes = Math.max(0, Math.floor((Math.min(end, until) - start) / 60));
    return { start, end, recorded_minutes: minutes, nodes: minutes > 0 ? 1 : 0, ...(minutes > 0 ? of(index) : counts()) };
  });
}

export function trafficNode(id: string, until: number, over: Partial<TrafficNode> = {}): TrafficNode {
  return { node_id: id, name: id === 'local' ? null : id, removed: false, recorded_from: 0, recorded_until: until, ...counts(100), ...over };
}

export function trafficRoute(id: string, of: TrafficCounts): TrafficRoute {
  return { route_id: id, ...of };
}

/** An answer for `edges`, everything recorded up to `until` by this node alone. */
export function trafficHistory(edges: readonly number[], until: number, over: Partial<TrafficHistory> = {}): TrafficHistory {
  const drawn = over.intervals ?? intervals(edges, until);
  return {
    available: true,
    recording_since: 0,
    span_seconds: 60,
    intervals: drawn,
    total: counts(drawn.reduce((sum, interval) => sum + interval.requests, 0)),
    routes: [],
    nodes: [trafficNode('local', until)],
    recent: { start: until - 300, end: until, ...counts(300) },
    pace: { requests: 900, requests_yesterday: 900 },
    ...over,
  };
}

export function trafficView(period: Period, now: number, history: TrafficHistory, over: Partial<TrafficView> = {}): TrafficView {
  return { period, now, node: '', route: '', history, earlier: null, earlierUntilS: 0, ...over };
}
