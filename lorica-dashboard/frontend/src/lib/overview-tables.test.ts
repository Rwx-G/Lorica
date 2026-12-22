import { describe, expect, it } from 'vitest';
import { counts, trafficHistory, trafficNode, trafficRoute } from '../test-traffic-fixtures';
import type { RouteResponse, TrafficHistory } from './api';
import type { FleetEntry, ClusterStatus, DriftReport } from './cluster';
import {
  historyRouteName,
  loadText,
  NO_ROUTE_NAME,
  nodeRows,
  routeNames,
  routeRows,
  sortedRoutes,
  type NodeRowInputs,
} from './overview-tables';

const EDGES = [0, 1800, 3600];
const END = 3600;
const NOW = new Date(2026, 11, 22, 21, 7).getTime();

const route = (id: string, hostname: string, path_prefix = '/') => ({ id, hostname, path_prefix }) as RouteResponse;
const NAMES = routeNames([route('a', 'a.example.com'), route('b', 'a.example.com', '/api')]);

describe('the names of the routes', () => {
  it('tell two routes of one host apart, and cover a deleted one', () => {
    expect(historyRouteName('a', NAMES, true)).toBe('a.example.com');
    expect(historyRouteName('b', NAMES, true)).toBe('a.example.com/api');
    expect(historyRouteName('_unknown', NAMES, true)).toBe(NO_ROUTE_NAME);
    expect(historyRouteName('0123456789', NAMES, true)).toBe('deleted route 01234567');
    expect(historyRouteName('0123456789', new Map(), false)).toBe('route 01234567');
  });
});

describe('routeRows', () => {
  const history = trafficHistory(EDGES, END, {
    routes: [
      trafficRoute('a', counts(1000, { status_5xx: 4 })),
      trafficRoute('b', counts(100, { status_5xx: 1 })),
      trafficRoute('idle', counts(0)),
      trafficRoute('_unknown', counts(5000, { status_5xx: 50 })),
    ],
  });

  it("judges each route by its own target, the product's where none was read", () => {
    const strict = routeRows(history, NAMES, new Map([['b', 98]]), true);
    expect(strict.map((row) => [row.id, row.high, row.below])).toEqual([
      ['a', true, true],
      ['b', false, false],
      ['_unknown', false, false],
    ]);
  });

  it('puts the routes below target first, unless a column was chosen', () => {
    const rows = routeRows(history, NAMES, new Map([['a', 90]]), true);
    expect(sortedRoutes(rows, null).map((row) => row.id)).toEqual(['b', '_unknown', 'a']);
    expect(sortedRoutes(rows, 'requests').map((row) => row.id)).toEqual(['_unknown', 'a', 'b']);
    expect(sortedRoutes(rows, 'errorRate')[0].errorRate).toBe(0.01);
  });
});

describe('nodeRows', () => {
  const follower = (id: string, over: Partial<FleetEntry> = {}) =>
    ({ node_id: id, name: id, status: 'active', connected: true, last_seen_at: null, version: '1.12.2', applied_config_generation: 1, ...over }) as FleetEntry;
  const drift = (over: Partial<DriftReport> = {}): DriftReport => ({ current_generation: 1, current_hash: 'h', drifted: [], in_sync: 1, quarantined: [], ...over });

  function rows(history: TrafficHistory, fleet: FleetEntry[], over: Partial<NodeRowInputs> = {}) {
    return nodeRows({
      now: NOW,
      history,
      cluster: { role: 'control_plane', build_version: '1.12.2', fleet } as unknown as ClusterStatus,
      roster: null,
      drift: null,
      localName: 'This node',
      localLoad: { cpu: 7, memory: 41, disk: 58 },
      targetPct: 99.9,
      ...over,
    });
  }

  it('puts a lost node first and says since when', () => {
    const seen = new Date(2026, 11, 22, 20, 43).toISOString();
    const nodes = [trafficNode('local', END, counts(900)), trafficNode('web-01', END, counts(100))];
    const [first, second] = rows(trafficHistory(EDGES, END, { nodes }), [follower('web-01', { connected: false, last_seen_at: seen })]);
    expect(first).toMatchObject({ name: 'web-01', tone: 'bad', state: 'Not connected since 20:43', share: 0.1 });
    expect(second).toMatchObject({ name: 'This node', role: 'control plane', tone: 'ok', state: 'Answering' });
  });

  it('lists a node that left at the bottom, never as a problem, with the start of its id for a name', () => {
    const nodes = [
      trafficNode('local', END, counts(10)),
      trafficNode('3f9a1c22-0000', 1800, { ...counts(5000, { status_5xx: 500 }), name: null, removed: true }),
    ];
    const all = rows(trafficHistory(EDGES, END, { nodes }), []);
    expect(all.at(-1)).toMatchObject({ name: '3f9a1c22', removed: true, tone: 'none', state: 'Removed', high: false, load: null });
    // It still weighs in the total, so that the lines add up.
    expect(all.reduce((sum, row) => sum + row.share, 0)).toBeCloseTo(1);
  });

  it('says what an operator may know, and nothing in its place for a Viewer', () => {
    const history = trafficHistory(EDGES, END, { nodes: [trafficNode('web-01', END)] });
    const fleet = [follower('web-01')];
    expect(rows(history, fleet)[0]).toMatchObject({ state: 'Connected', load: null });
    expect(loadText(null)).toBe('-');
    const roster = [{ node_id: 'web-01', resources: { cpu_percent: 19.4, memory_used_bytes: 47, memory_total_bytes: 100, disk_used_bytes: 1, disk_total_bytes: 0 } }];
    const known = rows(history, fleet, { drift: drift(), roster: roster as never })[0];
    expect(known.state).toBe('Connected, in sync');
    expect(loadText(known.load)).toBe('19%, 47%, ?');
  });

  it('names drift, quarantine and another version', () => {
    const history = trafficHistory(EDGES, END, { nodes: [trafficNode('web-01', END)] });
    const state = (over: Partial<DriftReport>, node: Partial<FleetEntry> = {}) => {
      const [{ tone, state: text }] = rows(history, [follower('web-01', node)], { drift: drift(over) });
      return [tone, text];
    };
    const entry = { node_id: 'web-01', name: 'web-01', quarantined: false, break_glass: false };
    expect(state({ drifted: [entry as never] })).toEqual(['warn', 'Connected, not in sync']);
    expect(state({ quarantined: ['web-01'] })).toEqual(['bad', 'Connected, quarantined']);
    expect(state({}, { version: '1.11.0' })).toEqual(['warn', 'Connected, in sync, Lorica 1.11.0']);
  });
});
