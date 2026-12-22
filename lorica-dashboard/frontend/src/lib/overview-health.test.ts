import { describe, expect, it } from 'vitest';
import type { BackendResponse, CertificateResponse, ProbeConfigResponse, StatusResponse, StreamStatus, WorkerStatus } from './api';
import type { ClusterStatus } from './cluster';
import { HEALTH_WORDS, healthRows, type HealthInputs } from './overview-health';

const NOW = new Date(2026, 11, 22, 21, 7).getTime();
const DAY_MS = 86_400_000;

const use = (total: number, healthy: number) => ({ total, healthy, degraded: 0, down: total - healthy, unknown: 0, draining: 0 });

function status(over: Partial<StatusResponse> = {}): StatusResponse {
  return {
    backends_count: 3,
    backends_healthy: 3,
    backends_degraded: 0,
    backends_down: 0,
    backends_unknown: 0,
    backends_draining: 0,
    backends_by_use: { routes: use(3, 3), streams: use(0, 0), both: use(0, 0), unused: use(0, 0) },
    certificates_count: 0,
    certificates_expired: 0,
    certificates_critical: 0,
    certificates_warning: 0,
    cert_warning_days: 30,
    cert_critical_days: 7,
    ...over,
  } as StatusResponse;
}

const EMPTY: HealthInputs = {
  now: NOW,
  status: status(),
  backends: [],
  alerts: [],
  streams: [],
  streamHour: null,
  streamRates: { acceptedPerS: null, bytesPerS: null },
  certificates: [],
  probes: [],
  workers: [],
  deliveries: { since: '', window_seconds: 86_400, channels: [] },
  cluster: null,
  routeNames: new Map([['r1', 'app.example.com']]),
};

const row = (key: string, over: Partial<HealthInputs>) => healthRows({ ...EMPTY, ...over }).find((r) => r.key === key);

const probe = (over: Partial<ProbeConfigResponse> = {}, success = true) =>
  ({ id: 'p', route_id: 'r1', method: 'GET', path: '/health', enabled: true, running: true, last_result: { success }, ...over }) as ProbeConfigResponse;

const cert = (days: number, source = 'acme') =>
  ({ id: `c${days}`, domain: 'example.com', source, not_after: new Date(NOW + days * DAY_MS + 3_600_000).toISOString() }) as CertificateResponse;

describe('healthRows', () => {
  it('takes no row for what is not in use', () => {
    expect(healthRows(EMPTY).map((r) => r.key)).toEqual(['backends', 'channels']);
  });

  it('says of each failed read that it failed, never that all is well', () => {
    const rows = healthRows({ ...EMPTY, status: null, streams: null, certificates: null, probes: null, workers: null, deliveries: null });
    expect(rows.map((r) => r.key)).toEqual(['backends', 'streams', 'certificates', 'probes', 'workers', 'channels']);
    for (const r of rows) expect(r).toMatchObject({ tone: 'unknown', value: '-', detail: 'could not be read' });
    expect(HEALTH_WORDS.unknown).not.toBe(HEALTH_WORDS.ok);
  });

  it('names the one backend down and since when, with the split by use', () => {
    const at = new Date(2026, 11, 22, 20, 25).toISOString();
    const down = row('backends', {
      status: status({ backends_healthy: 2, backends_down: 1, backends_by_use: { routes: use(2, 1), streams: use(1, 1), both: use(0, 0), unused: use(0, 0) } }),
      backends: [{ id: 'b', name: 'api-2', address: '10.0.0.12:8080', health_status: 'down' } as BackendResponse],
      alerts: [{ alert_type: 'backend_down', timestamp: at, details: { backend_id: 'b' }, acknowledged: false }],
    });
    expect(down).toMatchObject({ tone: 'bad', value: '2/3' });
    expect(down?.detail).toBe('api-2 down since 20:25; routes 1/2, streams 1/1 healthy');
  });

  it('keeps the unknown, draining and degraded backends apart from the healthy ones', () => {
    const mixed = row('backends', { status: status({ backends_count: 5, backends_healthy: 2, backends_degraded: 1, backends_unknown: 2, backends_draining: 1 }) });
    expect(mixed).toMatchObject({ tone: 'warn', value: '2/5' });
    expect(mixed?.detail).toMatch(/^1 degraded, 2 unknown, 1 draining/);
  });

  it('counts the bound streams, a failed bind in red', () => {
    const stream = (state: string) => ({ id: state, name: state, bind: { state }, nodes: null, counters: null }) as unknown as StreamStatus;
    expect(row('streams', { streams: [stream('bound'), stream('pending')] })).toMatchObject({ tone: 'unknown', value: '1/2' });
    expect(row('streams', { streams: [stream('failed')] })).toMatchObject({ tone: 'bad', detail: '1 failed to bind' });
    // Off, or another node's to bind.
    const elsewhere = { ...stream('bound'), bind: null } as StreamStatus;
    expect(row('streams', { streams: [stream('bound'), elsewhere] })).toMatchObject({ tone: 'ok', value: '1/1' });
    expect(row('streams', { streams: [elsewhere] })).toMatchObject({ tone: 'ok', value: '0/0', detail: 'none to listen for here' });
  });

  it('says when the next certificate expires, and the sources', () => {
    const fine = row('certificates', { status: status({ certificates_count: 2 }), certificates: [cert(61), cert(90, 'adcs')] });
    expect(fine).toMatchObject({ tone: 'ok', value: '2/2', detail: 'next expiry in 61 days; ACME 1, AD CS 1' });
    const soon = row('certificates', { status: status({ certificates_count: 2, certificates_warning: 1 }), certificates: [cert(12), cert(90)] });
    expect(soon).toMatchObject({ tone: 'warn', value: '1/2' });
    expect(soon?.detail).toContain('1 expires in 12 days');
    const selfSigned = row('certificates', { status: status({ certificates_count: 1 }), certificates: [cert(755_696)] });
    expect(selfSigned?.detail).toBe('none about to expire; ACME 1');
  });

  it('keeps the tiers the status counts when the list cannot be read', () => {
    const counted = row('certificates', { status: status({ certificates_count: 2, certificates_critical: 1 }), certificates: null });
    expect(counted).toMatchObject({ tone: 'bad', value: '1/2', detail: '1 expiring within 7 days' });
  });

  it('names the one failing probe, leaves out the disabled ones and tells the idle ones', () => {
    expect(row('probes', { probes: [probe({}, false), probe(), probe({ enabled: false, running: false }, false)] })).toMatchObject({
      tone: 'bad',
      value: '1/2',
      detail: 'GET app.example.com/health failing',
    });
    expect(row('probes', { probes: [probe({ running: false }), probe()] })).toMatchObject({ tone: 'warn', value: '1/2' });
  });

  it('counts the healthy workers', () => {
    const worker = (healthy: boolean) => ({ worker_id: 1, healthy }) as WorkerStatus;
    expect(row('workers', { workers: [worker(true), worker(false)] })).toMatchObject({ tone: 'bad', value: '1/2', detail: '1 unhealthy' });
  });

  it('warns when alerts reach no one, or a channel fails', () => {
    expect(row('channels', {})).toMatchObject({ tone: 'warn', value: '0' });
    const channel = (failures_in_window: number, enabled = true) => ({ id: 'n', channel: 'email', enabled, last_success_at: null, last_failure_at: null, last_failure_class: null, failures_in_window });
    const deliveries = { since: '', window_seconds: 86_400, channels: [channel(0), channel(2), channel(0, false)] };
    expect(row('channels', { deliveries })).toMatchObject({ tone: 'warn', value: '1/2', detail: '1 failing to deliver; 1 not enabled' });
  });

  it("carries a follower's link to its control plane", () => {
    const cluster = { role: 'follower', control_plane: 'cp.example.com:8444', connection_state: 'reconnecting', applied_config_generation: 48 } as ClusterStatus;
    expect(row('control_plane', { cluster })).toMatchObject({ tone: 'bad', value: '0/1', detail: 'reconnecting, cp.example.com:8444; generation 48 applied' });
    expect(row('control_plane', { cluster: { ...cluster, role: 'control_plane' } })).toBeUndefined();
  });
});
