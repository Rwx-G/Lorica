import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import {
  api,
  type BlocklistStatus,
  type CertificateResponse,
  type ChannelDeliveries,
  type RouteResponse,
  type SecuritySummary,
  type SecurityWindowCounts,
  type SlaSummary,
  type StatusResponse,
  type StreamLiveCounters,
  type StreamStatus,
  type TrafficHistory,
  type TrafficHistoryQuery,
  type WafStatsResponse,
} from '../lib/api';
import { ALERT_TYPES } from '../lib/adcs.generated';
import { auth, type Role } from '../lib/auth';
import { certificateHref } from '../lib/cert-links';
import { ALL_FOLLOWERS, clusterStatus, type ClusterStatus } from '../lib/cluster';
import { hostFilterOf, logsFiltersOf, routeSlaHref } from '../lib/route-links';
import { currentQuery, hash, splitHash } from '../lib/router';
import { settingsSectionHref } from '../lib/settings-sections';
import { toasts } from '../lib/toast';
import { apiEdges, clockText, rangePeriod } from '../lib/traffic-periods';
import { blocked, counts, latency, trafficHistory, trafficNode, trafficRoute } from '../test-traffic-fixtures';
import Overview, { MISSES_SHOWN, NODE_SCOPE, REFRESH_MS, SLOW_REFRESH_MS } from './Overview.svelte';

const DAY_MS = 86_400_000;

/**
 * When every test starts: well inside a bar. In the first minute of one,
 * the last bar has nothing reported yet and so no logs to lead to, which
 * failed the runs that started there.
 */
const NOW = new Date('2026-06-17T10:52:30').getTime();

/** A blocklist status with every field the server sends, `over` laid on top. */
function blocklistStatus(over: Partial<BlocklistStatus> = {}): BlocklistStatus {
  return {
    sources: [
      {
        url: 'x',
        plaintext: false,
        ip_count: over.ip_count ?? 0,
        excluded_count: 0,
        last_refreshed_at: over.last_refreshed_at ?? null,
        last_error: null,
      },
    ],
    enabled: false,
    ip_count: 0,
    excluded_count: 0,
    source: 'x',
    source_plaintext: false,
    default_source: 'x',
    refresh_interval_s: 21_600,
    last_error: null,
    last_refreshed_at: null,
    ...over,
  };
}

function wafStats(overrides: Partial<WafStatsResponse> = {}): WafStatsResponse {
  return {
    total_events: 100000,
    total_24h: 4200,
    total_1h: 640,
    rule_count: 40,
    by_category: [{ category: 'sql_injection', count: 90000 }],
    by_category_1h: [
      { category: 'xss', count: 600 },
      { category: 'sql_injection', count: 40 },
    ],
    stored_in: 'log_store',
    ...overrides,
  };
}

function status(overrides: Partial<StatusResponse> = {}): StatusResponse {
  return {
    routes_count: 1,
    backends_count: 1,
    backends_healthy: 1,
    backends_degraded: 0,
    backends_down: 0,
    backends_unknown: 0,
    backends_draining: 0,
    backends_by_use: {
      routes: { total: 1, healthy: 1, degraded: 0, down: 0, unknown: 0, draining: 0 },
      streams: { total: 0, healthy: 0, degraded: 0, down: 0, unknown: 0, draining: 0 },
      both: { total: 0, healthy: 0, degraded: 0, down: 0, unknown: 0, draining: 0 },
      unused: { total: 0, healthy: 0, degraded: 0, down: 0, unknown: 0, draining: 0 },
    },
    certificates_count: 0,
    certificates_expired: 0,
    certificates_critical: 0,
    certificates_warning: 0,
    certificates_expiring_soon: 0,
    cert_warning_days: 30,
    cert_critical_days: 7,
    log_store: { persisting: true, cause: null },
    ...overrides,
  };
}

function counters(active: number, accepted: number): StreamLiveCounters {
  return {
    node_name: null,
    active,
    pending: 0,
    accepted_total: accepted,
    bytes_upload_total: 0,
    bytes_download_total: 0,
    refused: [],
    ended: [],
    datagrams_dropped: [],
  };
}

function stream(id: string, overrides: Partial<StreamStatus> = {}): StreamStatus {
  return { id, name: id, protocol: 'tcp', bind: { state: 'bound' }, nodes: null, counters: null, ...overrides };
}

function certificate(daysLeft: number, source: CertificateResponse['source'] = 'acme'): CertificateResponse {
  return {
    id: `c${daysLeft}`,
    domain: 'example.com',
    not_after: new Date(Date.now() + daysLeft * DAY_MS + 3_600_000).toISOString(),
    source,
  } as CertificateResponse;
}

function channel(overrides: Partial<ChannelDeliveries> = {}): ChannelDeliveries {
  return {
    id: 'n',
    channel: 'email',
    enabled: true,
    last_success_at: null,
    last_failure_at: null,
    last_failure_class: null,
    failures_in_window: 0,
    ...overrides,
  };
}

function deliveriesOf(channels: ChannelDeliveries[]) {
  return { data: { since: new Date(Date.now() - DAY_MS).toISOString(), window_seconds: 86_400, channels } };
}

function controlPlane(overrides: Partial<ClusterStatus> = {}): ClusterStatus {
  return {
    role: 'control_plane',
    build_version: '1.11.0',
    schema_version: 90,
    node_id: 'cp',
    node_name: 'edge-01',
    control_plane: null,
    connection_state: null,
    applied_config_generation: 1,
    applied_config_hash: 'abc',
    break_glass_until: null,
    fleet: [],
    ...overrides,
  };
}

function signIn(role: Role) {
  auth.set({ status: 'authenticated', username: 'user01', role });
}

/** The figure labelled `label` in one of the two strips. */
function figure(label: string): HTMLElement | null {
  return screen.queryByText(label)?.closest<HTMLElement>('a, [class*=cell], li, div') ?? null;
}

/** What the figure labelled `label` says after its label. */
function figureText(label: string): string | undefined {
  return figure(label)?.textContent?.replace(label, '').replace(/\s+/g, ' ').trim();
}

/** The row of "Health now" titled `title`. */
function healthRow(title: string): HTMLElement | null {
  const panel = screen.getByRole('heading', { name: /^Health now/ }).closest('section, article, div');
  return [...(panel?.parentElement?.querySelectorAll('li') ?? [])].find((li) => li.querySelector('.title')?.textContent?.startsWith(title)) ?? null;
}

function healthText(title: string): string | undefined {
  return healthRow(title)?.textContent?.replace(/\s+/g, ' ').trim();
}

const card = (title: string) => screen.getByRole('article', { name: title });
const text = (element: Element) => element.textContent?.replace(/\s+/g, ' ').trim() ?? '';

/** An attention line, by its text. */
const attention = (words: string | RegExp) => screen.findByText(words, { selector: '.attention *' });

function windowCounts(overrides: Partial<SecurityWindowCounts> = {}): SecurityWindowCounts {
  return {
    covered_seconds: 3600,
    bot_challenges_shown: 0,
    bot_challenges_solved: 0,
    bot_challenges_failed: 0,
    ai_crawlers_denied: 0,
    ai_crawlers_spoofed: 0,
    geoip_blocked_requests: 0,
    geoip_refused_stream_connections: 0,
    ...overrides,
  };
}

function securitySummary(overrides: Partial<SecuritySummary> = {}): SecuritySummary {
  return {
    last_hour: windowCounts(),
    last_24h: windowCounts({ covered_seconds: 86_400 }),
    flood_defence: { threshold_rps: 0, proxy_rps: null, active: null },
    geoip_database: null,
    asn_database: null,
    ...overrides,
  };
}

function hour(routeId: string, total: number, successful: number, avgLatency: number, meetsTarget = true): SlaSummary {
  return {
    route_id: routeId,
    window: '1h',
    total_requests: total,
    successful_requests: successful,
    sla_pct: total > 0 ? (successful / total) * 100 : 0,
    avg_latency_ms: avgLatency,
    p50_latency_ms: 0,
    p95_latency_ms: 0,
    p99_latency_ms: 0,
    target_pct: 99.9,
    meets_target: meetsTarget,
  };
}

/** The bars of the default range. */
const RANGE_BARS = rangePeriod('24h', NOW).edges.length - 1;

const FAILURE = { error: { code: 'internal', message: 'store busy' } };

/** What `getTrafficHistory` answers for a query: a full recording, `over` laid on top. */
function answer(query: TrafficHistoryQuery, over: Partial<TrafficHistory> = {}): { data: TrafficHistory } {
  const until = Math.min(Math.floor(Date.now() / 60_000) * 60, query.edges[query.edges.length - 1]);
  return { data: trafficHistory(query.edges, until, { routes: [trafficRoute('r1', counts(1000))], ...over }) };
}

const history = () => vi.mocked(api.getTrafficHistory);
/** The queries sent, the current period's and the earlier one's of each reading. */
const asked = () => history().mock.calls.map(([query]) => query);

const ROUTE = { id: 'r1', hostname: 'shop.example.com', path_prefix: '/', waf_enabled: true, rate_limit_rps: 50 } as RouteResponse;

const fleetNode = (id: string, name: string, connected = true) => ({
  node_id: id,
  name,
  status: 'active' as const,
  connected,
  last_seen_at: null,
  version: '1.12.2',
  applied_config_generation: 1,
});

const fleet = (over: Partial<ClusterStatus> = {}) =>
  controlPlane({ build_version: '1.12.2', fleet: [fleetNode('n1', 'web-01'), fleetNode('n2', 'web-02')], ...over });

beforeEach(() => {
  vi.restoreAllMocks();
  vi.useFakeTimers({ shouldAdvanceTime: true, now: NOW });
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  localStorage.setItem('lorica_helper_dismissed', 'true');
  hash.set('/');
  signIn('viewer');
  vi.spyOn(api, 'getTrafficHistory').mockImplementation(async (query) => answer(query));
  vi.spyOn(api, 'getStatus').mockResolvedValue({ data: status() });
  vi.spyOn(api, 'getSystem').mockResolvedValue({});
  vi.spyOn(api, 'getWafStats').mockResolvedValue({ data: wafStats() });
  vi.spyOn(api, 'getSlaOverview').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'getStreamSlaOverview').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'listBans').mockResolvedValue({ data: { bans: [], total: 0 } });
  vi.spyOn(api, 'getWorkers').mockResolvedValue({ data: { workers: [], total: 0 } });
  vi.spyOn(api, 'listProbes').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends: [] } });
  vi.spyOn(api, 'getStreamStatus').mockResolvedValue({ data: { streams: [] } });
  vi.spyOn(api, 'listCertificates').mockResolvedValue({ data: { certificates: [] } });
  vi.spyOn(api, 'notificationHistory').mockResolvedValue({ data: { events: [], total: 0, acknowledgement: null } });
  vi.spyOn(api, 'getLoadTestStatus').mockResolvedValue({ data: { active: false } as never });
  vi.spyOn(api, 'getBlocklistStatus').mockResolvedValue({ data: blocklistStatus() });
  vi.spyOn(api, 'getStreamBudget').mockResolvedValue({ data: { nodes: [] } });
  vi.spyOn(api, 'listCaptureRules').mockResolvedValue({ data: { rules: [] } });
  vi.spyOn(api, 'getClusterDrift').mockResolvedValue({
    data: { current_generation: 1, current_hash: 'abc', drifted: [], in_sync: 0, quarantined: [] },
  });
  vi.spyOn(api, 'getClusterReplication').mockResolvedValue({
    data: { current_generation: 1, current_hash: 'abc', in_flight: null, last: null, policy_state_reset_by_restart: true },
  });
  vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({ data: { tokens: [] } });
  vi.spyOn(api, 'listRoutes').mockResolvedValue({ data: { routes: [ROUTE] } });
  vi.spyOn(api, 'listPendingAcmeDnsManual').mockResolvedValue({ data: { pending: [] } });
  vi.spyOn(api, 'notificationDeliveries').mockResolvedValue(deliveriesOf([channel()]));
  vi.spyOn(api, 'getSecuritySummary').mockResolvedValue({ data: securitySummary() });
  vi.spyOn(api, 'getLogs').mockResolvedValue({ data: { entries: [{}], total: 1 } } as never);
  vi.spyOn(api, 'getFleetLogs').mockResolvedValue({ data: { rows: [{}], next_cursor: null } } as never);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  localStorage.clear();
  hash.set('/');
  toasts.set([]);
  clusterStatus.set(null);
  auth.set({ status: 'unauthenticated' });
});

/** The page once its figures and its charts are drawn. */
async function drawn() {
  const page = render(Overview);
  await screen.findByRole('article', { name: 'Requests' });
  await screen.findByRole('heading', { name: /^Health now/ });
  return page;
}

describe('Overview traffic history', () => {
  it('reads the last 24 hours and the 24 before, the latter up to the same elapsed part', async () => {
    await drawn();
    const [current, earlier] = asked();
    const period = rangePeriod('24h', Date.now());
    expect(current).toEqual({ edges: apiEdges(period.edges) });
    expect(earlier.edges).toEqual(apiEdges(period.earlierEdges));
    const into = Date.now() / 1000 - current.edges[0];
    expect(Math.abs((earlier.until ?? 0) - earlier.edges[0] - into)).toBeLessThanOrEqual(60);
  });

  it('draws the four charts with their headline', async () => {
    history().mockImplementation(async (query) =>
      answer(query, { total: counts(518_000, { status_5xx: 1222, blocked: blocked({ waf: 1619 }), latency: latency(160) }) }),
    );
    await drawn();
    expect(text(card('Requests'))).toContain('518K');
    expect(text(card('5xx errors'))).toContain('0.24% of requests');
    expect(text(card('Response time'))).toContain('160 ms');
    expect(text(card('Blocked by security'))).toContain('WAF 1,619');
  });

  it('reads again for a range, a route and the comparison, and keeps them in the URL', async () => {
    await drawn();
    await fireEvent.click(screen.getByRole('button', { name: '7d' }));
    await waitFor(() => expect(asked()).toHaveLength(4));
    expect(asked()[2].edges).toEqual(apiEdges(rangePeriod('7d', Date.now()).edges));
    expect(get(currentQuery).get('range')).toBe('7d');

    await fireEvent.click(screen.getByRole('checkbox'));
    await waitFor(() => expect(asked()).toHaveLength(5));
    expect(get(currentQuery).get('compare')).toBe('off');

    await fireEvent.click(within(screen.getByRole('table')).getByRole('button', { name: /shop\.example\.com/ }));
    await waitFor(() => expect(asked()).toHaveLength(6));
    expect(asked()[5].route).toBe('r1');
    expect(get(currentQuery).get('route')).toBe('r1');
  });

  it('opens on what its URL asks for', async () => {
    hash.set('/?range=1h&route=r1&compare=off');
    await drawn();
    expect(asked()).toEqual([{ edges: apiEdges(rangePeriod('1h', Date.now()).edges), route: 'r1' }]);
    expect(screen.getByRole('button', { name: '1h' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('shows the answer to the last choice, not the one that arrives last', async () => {
    await drawn();
    let late: (value: { data: TrafficHistory }) => void = () => {};
    history().mockImplementationOnce(() => new Promise((resolve) => (late = resolve)));
    await fireEvent.click(screen.getByRole('button', { name: '1h' }));
    history().mockImplementation(async (query) => answer(query, { total: counts(777) }));
    await fireEvent.click(screen.getByRole('button', { name: '6h' }));
    await waitFor(() => expect(text(card('Requests'))).toContain('777'));
    late(answer({ edges: apiEdges(rangePeriod('1h', Date.now()).edges) }, { total: counts(111) }));
    await vi.advanceTimersByTimeAsync(50);
    expect(text(card('Requests'))).toContain('777');
  });

  it('refreshes the short ranges every time and the long ones every fourth', async () => {
    hash.set('/?range=28d');
    await drawn();
    expect(asked()).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(REFRESH_MS * 2);
    expect(asked()).toHaveLength(2);
    expect(vi.mocked(api.getStatus).mock.calls.length).toBeGreaterThanOrEqual(3);
    await vi.advanceTimersByTimeAsync(SLOW_REFRESH_MS - REFRESH_MS * 2);
    await waitFor(() => expect(asked()).toHaveLength(4));

    await fireEvent.click(screen.getByRole('button', { name: '1h' }));
    await waitFor(() => expect(asked()).toHaveLength(6));
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    await waitFor(() => expect(asked()).toHaveLength(8));
  });

  it('says when it is loading, was never recorded, or cannot be served', async () => {
    let first: (value: { data: TrafficHistory }) => void = () => {};
    history().mockImplementationOnce(() => new Promise((resolve) => (first = resolve)));
    const { unmount } = render(Overview);
    expect(await screen.findByText('Loading the traffic history...')).toBeInTheDocument();
    first(answer({ edges: [0, 60] }, { recording_since: null }));
    expect(await screen.findByText(/^No traffic history yet/)).toBeInTheDocument();
    unmount();

    history().mockImplementation(async (query) => answer(query, { available: false, intervals: [], routes: [], nodes: [] }));
    render(Overview);
    expect(await screen.findByText(/^The traffic history is not available/)).toBeInTheDocument();
    // The rest of the page does not depend on it.
    expect(await screen.findByRole('heading', { name: /^Health now/ })).toBeInTheDocument();
  });

  it('offers to try again when the first read fails', async () => {
    history().mockResolvedValue(FAILURE);
    render(Overview);
    expect(await screen.findByText('The traffic history could not be read: store busy')).toBeInTheDocument();
    history().mockImplementation(async (query) => answer(query));
    await fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('article', { name: 'Requests' })).toBeInTheDocument();
  });
});

describe('Overview last five minutes', () => {
  const recentOf = (query: TrafficHistoryQuery, over: Partial<TrafficHistory>) => answer(query, over);

  it('warns when requests are well below the same minutes yesterday', async () => {
    history().mockImplementation(async (query) => recentOf(query, { pace: { requests: 100, requests_yesterday: 900 } }));
    await drawn();
    expect(text(card('Requests'))).toContain('well below yesterday');
  });

  it("reads the 5xx of a chosen route against that route's own target", async () => {
    const lenient: SlaSummary = { ...hour('r1', 1000, 1000, 10), target_pct: 95 };
    vi.mocked(api.getSlaOverview).mockResolvedValue({ data: [lenient] });
    history().mockImplementation(async (query) => {
      const base = answer(query);
      return { data: { ...base.data, recent: { ...base.data.recent!, ...counts(1000, { status_5xx: 20 }) } } };
    });
    await drawn();
    await waitFor(() => expect(text(card('5xx errors'))).toContain('2.0%, high'));
    await fireEvent.click(within(screen.getByRole('table')).getByRole('button', { name: /shop\.example\.com/ }));
    await waitFor(() => expect(text(card('5xx errors'))).not.toContain('high'));
  });
});

describe('Overview charts', () => {
  const svg = (title: string) => card(title).querySelector('svg')!;
  /** Open the interval `back` bars before the newest one, from the keyboard. */
  async function openInterval(title: string, back: number) {
    svg(title).focus();
    await fireEvent.keyDown(svg(title), { key: 'End' });
    for (let i = 0; i < back; i++) await fireEvent.keyDown(svg(title), { key: 'ArrowLeft' });
    await fireEvent.keyDown(svg(title), { key: 'Enter' });
    return screen.findByRole('dialog', { name: 'Interval' });
  }

  it('are read with the arrow keys, aloud', async () => {
    await drawn();
    await fireEvent.keyDown(svg('Requests'), { key: 'End' });
    await fireEvent.keyDown(svg('Requests'), { key: 'ArrowLeft' });
    const live = document.querySelector('[aria-live=polite]');
    await waitFor(() => expect(live?.textContent).toMatch(/^\d\d:\d\d to \d\d:\d\d.*: 100 requests/));
  });

  it('turn into a table with every interval, newest first', async () => {
    await drawn();
    await fireEvent.click(within(card('Requests')).getByRole('button', { name: 'Show table' }));
    const rows = within(card('Requests')).getAllByRole('row');
    expect(rows).toHaveLength(RANGE_BARS + 1);
    expect(rows[1].textContent).toContain('100');
  });

  it('lead from an interval to its logs: the time, the route and the 5xx', async () => {
    hash.set('/?route=r1');
    await drawn();
    const dialog = await openInterval('5xx errors', 4);
    const link = await within(dialog).findByRole('link', { name: 'Open logs' });
    const { query } = splitHash(link.getAttribute('href')!.slice(1));
    const { edges } = asked()[0];
    expect(hostFilterOf(query)).toBe('shop.example.com');
    expect(logsFiltersOf(query)).toMatchObject({
      status: '5xx',
      node: '',
      window: { from: edges[edges.length - 6] * 1000, to: edges[edges.length - 5] * 1000 },
    });
  });

  it('say so when the logs no longer go back that far', async () => {
    vi.mocked(api.getLogs).mockResolvedValue({ data: { entries: [], total: 0 } } as never);
    await drawn();
    const dialog = await openInterval('Requests', 40);
    expect(await within(dialog).findByText('Logs are no longer kept for this time')).toBeInTheDocument();
    expect(within(dialog).queryByRole('link', { name: 'Open logs' })).toBeNull();
  });

  it('still offer the logs when nobody can say how far back they go', async () => {
    vi.mocked(api.getLogs).mockResolvedValue(FAILURE);
    await drawn();
    const dialog = await openInterval('Requests', 40);
    await waitFor(() => expect(api.getLogs).toHaveBeenCalled());
    expect(within(dialog).getByRole('link', { name: 'Open logs' })).toBeInTheDocument();
  });

  it('stay open on an interval while the figures are read again', async () => {
    await drawn();
    const dialog = await openInterval('Requests', 8);
    const button = within(dialog).getByRole('button', { name: 'Zoom in here' });
    button.focus();
    const when = dialog.textContent;
    const reads = asked().length;
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    await waitFor(() => expect(asked().length).toBeGreaterThan(reads));
    expect(document.activeElement).toBe(button);
    expect(dialog.textContent).toBe(when);

    await fireEvent.click(screen.getByRole('button', { name: '6h' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Interval' })).toBeNull());
  });

  it('offer no logs for what the logs cannot be filtered on', async () => {
    hash.set('/?route=_unknown');
    await drawn();
    const dialog = await openInterval('Requests', 8);
    expect(within(dialog).getByRole('button', { name: 'Zoom in here' })).toBeInTheDocument();
    expect(within(dialog).queryByRole('link')).toBeNull();
  });

  it('zoom into an interval and back out', async () => {
    await drawn();
    const dialog = await openInterval('Requests', 8);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Zoom in here' }));
    await waitFor(() => expect(asked()).toHaveLength(4));
    const zoomed = asked()[2].edges;
    expect(zoomed[1] - zoomed[0]).toBe(60);
    expect(asked()[3].until).toBeUndefined();

    await fireEvent.click(screen.getByRole('button', { name: '24h' }));
    await waitFor(() => expect(asked()).toHaveLength(6));
    expect(asked()[4].edges).toHaveLength(RANGE_BARS + 1);
  });
});

describe('Overview figures under the charts', () => {
  it('give the SLA of the period with every request weighing the same', async () => {
    history().mockImplementation(async (query) =>
      answer(query, {
        total: counts(1010, { sla_judged: 1010, sla_met: 1000 }),
        routes: [trafficRoute('r1', counts(1000)), trafficRoute('r2', counts(10, { sla_met: 0 }))],
      }),
    );
    await drawn();
    // 1000 of 1010 requests, not the 50% a mean of the two routes' figures gives.
    expect(figureText('Route SLA')).toBe(`${((1000 / 1010) * 100).toFixed(2)}% 1 of 2 routes below target`);
  });

  it("judge a route by its own target, not by a fixed percentage", async () => {
    vi.mocked(api.getSlaOverview).mockResolvedValue({ data: [{ ...hour('r1', 100, 95, 10), target_pct: 90 }] });
    history().mockImplementation(async (query) =>
      answer(query, { total: counts(100, { sla_met: 95 }), routes: [trafficRoute('r1', counts(100, { sla_met: 95 }))] }),
    );
    hash.set('/?route=r1');
    await drawn();
    expect(figureText('Route SLA')).toBe('95.00% on its 90% target');
    expect(figure('Route SLA')?.getAttribute('href')).toBe(routeSlaHref('r1'));
  });

  it('show the cache hit rate only where a route looks in it', async () => {
    const { unmount } = await drawn();
    expect(screen.queryByText('Cache hit rate')).toBeNull();
    unmount();
    history().mockImplementation(async (query) => answer(query, { total: counts(100, { cache_lookups: 4, cache_hits: 3 }) }));
    await drawn();
    expect(figureText('Cache hit rate')).toBe('75.0% of 4 lookups');
  });

  it('compare the traffic sent with the earlier period', async () => {
    await drawn();
    expect(figureText('Traffic sent')).toMatch(/the 24 hours before$/);
  });
});

describe('Overview routes table', () => {
  it('compare no traffic sent with a period barely recorded', async () => {
    history().mockImplementation(async (query) => {
      const { edges } = query;
      return query.until === undefined ? answer(query) : { data: trafficHistory(edges, edges[5]) };
    });
    await drawn();
    expect(figureText('Traffic sent')).toMatch(/to clients$/);
  });

  it('count a route on target only when its SLA judged a request', async () => {
    history().mockImplementation(async (query) =>
      answer(query, { routes: [trafficRoute('r1', counts(100)), trafficRoute('r2', counts(100, { sla_judged: 0, sla_met: 0 }))] }),
    );
    await drawn();
    expect(figureText('Route SLA')).toMatch(/the one route on target$/);
  });

  it('calls no route deleted while the list of routes cannot be read', async () => {
    vi.mocked(api.listRoutes).mockResolvedValue(FAILURE as never);
    await drawn();
    const table = screen.getByRole('table');
    expect(await within(table).findByText('route r1')).toBeInTheDocument();
    expect(screen.getByText(/could not be read.*routes \(store busy\)/)).toBeInTheDocument();
  });

  it('names the routes, the requests that matched none, and a route deleted since', async () => {
    history().mockImplementation(async (query) =>
      answer(query, {
        routes: [trafficRoute('r1', counts(100)), trafficRoute('_unknown', counts(50)), trafficRoute('deadbeef-1', counts(10))],
      }),
    );
    await drawn();
    const table = screen.getByRole('table');
    await waitFor(() => expect(within(table).getByText(/shop\.example\.com/)).toBeInTheDocument());
    expect(within(table).getByText('No route')).toBeInTheDocument();
    expect(within(table).getByText(/deleted route deadbeef/)).toBeInTheDocument();

    // Looked for once more, then left alone.
    const reads = vi.mocked(api.listRoutes).mock.calls.length;
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(vi.mocked(api.listRoutes).mock.calls.length).toBe(reads);
  });
});

describe('Overview security and access', () => {
  it('leads with the last hour of the WAF, not the retained total, and names its top category', async () => {
    await drawn();
    expect(figureText('WAF events, last hour')).toBe('640 top: xss (600)');
    expect(screen.queryByText(/100,?000/)).toBeNull();
  });

  it('names no top category when the last hour is quiet', async () => {
    vi.mocked(api.getWafStats).mockResolvedValue({ data: wafStats({ total_1h: 0, by_category_1h: [] }) });
    await drawn();
    expect(figureText('WAF events, last hour')).toBe('0');
  });

  it('re-reads the counters so the window rolls', async () => {
    vi.mocked(api.getWafStats)
      .mockResolvedValueOnce({ data: wafStats() })
      .mockResolvedValue({ data: wafStats({ total_1h: 12 }) });
    await drawn();
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    await waitFor(() => expect(figureText('WAF events, last hour')).toMatch(/^12 /));
  });

  it('counts the bans by what raised them, and leads to where they are managed', async () => {
    const ban = (reason: string) => ({ ip: '192.0.2.10', banned_seconds_ago: 5, remaining_seconds: 50, reason });
    vi.mocked(api.listBans).mockResolvedValue({ data: { bans: [ban('waf_flood'), ban('rate_limit'), ban('waf_flood')], total: 3 } } as never);
    await drawn();
    expect(figureText('Active bans')).toBe('3 waf flood 2, rate limit 1');
    expect(figure('Active bans')?.getAttribute('href')).toBe('#/security');
  });

  it('shows the bot challenges of the last hour, since start on a young process', async () => {
    const young = { covered_seconds: 600, bot_challenges_shown: 12, bot_challenges_solved: 9 };
    vi.mocked(api.getSecuritySummary).mockResolvedValue({
      data: securitySummary({ last_hour: windowCounts(young), last_24h: windowCounts(young) }),
    });
    await drawn();
    expect(figureText('Bot challenges, since start')).toBe('12 9 solved');
  });

  it('says when the blocklist was last refreshed', async () => {
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({
      data: blocklistStatus({ enabled: true, ip_count: 1234, last_refreshed_at: new Date(Date.now() - 3 * 3_600_000).toISOString() }),
    });
    await drawn();
    expect(figureText('Blocklist IPs')).toBe('1,234 refreshed 3 hours ago');
    expect(screen.queryByText(/^IP blocklist not refreshed for/)).toBeNull();
  });

  it('shows the stream connections refused by country, which no chart counts', async () => {
    const day = windowCounts({ covered_seconds: 86_400, geoip_refused_stream_connections: 31 });
    vi.mocked(api.getSecuritySummary).mockResolvedValue({ data: securitySummary({ last_24h: day }) });
    await drawn();
    expect(figureText('Streams refused by country, last 24 hours')).toBe('31 connections');
  });

  it('shows nothing for a feature that is off', async () => {
    await drawn();
    for (const label of ['Blocklist IPs', 'Automation tokens', 'Cache hit rate', 'Stream connections, now']) {
      expect(screen.queryByText(label)).toBeNull();
    }
    expect(screen.queryByText(/^Bot challenges/)).toBeNull();
    for (const title of ['Workers', 'Probes', 'Streams', 'Certificates', 'Control plane']) expect(healthRow(title)).toBeNull();
  });
});

describe('Overview when a read fails', () => {
  it('shows "-" where it feeds, never an all-clear zero', async () => {
    vi.mocked(api.getWafStats).mockResolvedValue(FAILURE);
    vi.mocked(api.getWorkers).mockResolvedValue(FAILURE);
    vi.mocked(api.listBans).mockResolvedValue(FAILURE);
    vi.mocked(api.getStreamStatus).mockResolvedValue(FAILURE);
    await drawn();
    expect(figureText('WAF events, last hour')).toBe('-');
    expect(figureText('Active bans')).toBe('-');
    expect(figureText('Stream connections, now')).toMatch(/^-/);
    expect(healthText('Workers')).toMatch(/could not be read -$/);
    expect(screen.getByText(/Some figures could not be read/)).toBeInTheDocument();
    expect(screen.getByText('Nothing to report in the figures that could be read')).toBeInTheDocument();
  });

  it('replaces the page only when nothing was ever read', async () => {
    vi.mocked(api.getStatus).mockResolvedValue(FAILURE);
    render(Overview);
    expect(await screen.findByRole('alert')).toHaveTextContent('store busy');
    expect(screen.queryByText('Loading the overview...')).toBeNull();
  });

  it('keeps the last figures and says how old they are from the second miss on', async () => {
    await drawn();
    await waitFor(() => expect(screen.getByText(/^Updated at/)).toBeInTheDocument());
    const read = clockText(Date.now());
    history().mockResolvedValue(FAILURE);
    vi.mocked(api.getStatus).mockResolvedValue(FAILURE);

    await vi.advanceTimersByTimeAsync(REFRESH_MS * (MISSES_SHOWN - 1));
    expect(screen.getByText(/^Updated at/)).toBeInTheDocument();
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(await screen.findByText(`Not updated since ${read}`)).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('store busy');
    // The figures stay, without passing for the last minutes.
    expect(text(card('Requests'))).toContain('Peak');
    expect(text(card('Requests'))).not.toContain('Last 5 min');

    vi.mocked(api.getStatus).mockResolvedValue({ data: status() });
    history().mockImplementation(async (query) => answer(query));
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(await screen.findByText(/^Updated at/)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('says at once that a refresh asked for by hand failed', async () => {
    await drawn();
    await waitFor(() => expect(screen.getByText(/^Updated at/)).toBeInTheDocument());
    vi.mocked(api.getStatus).mockResolvedValue(FAILURE);
    await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(get(toasts).map((toast) => toast.message)).toEqual(['Refresh failed: store busy']));
  });
});

describe('Overview streams', () => {
  it('counts the bound streams and their open connections', async () => {
    vi.mocked(api.getStreamStatus).mockResolvedValue({
      data: {
        streams: [
          stream('a', { counters: counters(3, 100) }),
          stream('b', { bind: { state: 'pending' }, counters: counters(2, 50) }),
        ],
      },
    });
    await drawn();
    expect(healthText('Streams')).toMatch(/1\/2$/);
    expect(figureText('Stream connections, now')).toMatch(/^5/);
  });

  it('shows the counters as a rate between two reads, never a lifetime total', async () => {
    vi.mocked(api.getStreamStatus)
      .mockResolvedValueOnce({ data: { streams: [stream('a', { counters: counters(1, 1000) })] } })
      .mockResolvedValue({ data: { streams: [stream('a', { counters: counters(1, 1000 + REFRESH_MS / 1000) })] } });
    await drawn();
    expect(healthText('Streams')).not.toContain('new connections');
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    await waitFor(() => expect(healthText('Streams')).toContain('1.0 new connections/s'));
    expect(screen.queryByText(/1,?030/)).toBeNull();
  });
});

describe('Overview certificates', () => {
  it('shows the tiers the status counts and the certificates by source', async () => {
    vi.mocked(api.getStatus).mockResolvedValue({
      data: status({ certificates_count: 4, certificates_expired: 1, certificates_critical: 1, certificates_warning: 1 }),
    });
    vi.mocked(api.listCertificates).mockResolvedValue({
      data: { certificates: [certificate(-1), certificate(3, 'adcs'), certificate(20, 'manual'), certificate(90)] },
    });
    await drawn();
    expect(healthText('Certificates')).toBe('Certificates 1 expired, 2 expiring within 30 days; ACME 2, AD CS 1, Manual 1 1/4');
  });

  it('names the thresholds the status counted on', async () => {
    vi.mocked(api.getStatus).mockResolvedValue({
      data: status({ certificates_count: 1, certificates_warning: 1, cert_warning_days: 60, cert_critical_days: 14 }),
    });
    await drawn();
    expect(screen.getByText('1 certificate expiring within 60 days')).toBeInTheDocument();
  });

  it('links a failed renewal to its certificate', async () => {
    vi.mocked(api.listCertificates).mockResolvedValue({
      data: {
        certificates: [
          {
            ...certificate(60),
            id: 'cert-1',
            last_renewal: { attempted_at: new Date().toISOString(), outcome: 'failed', error_class: 'rate_limited' },
          },
        ],
      },
    });
    render(Overview);
    const line = await screen.findByText('Renewal of example.com failed (rate_limited)');
    expect(line.closest('a')?.getAttribute('href')).toBe(certificateHref('cert-1'));
    expect(line.closest('.red')).not.toBeNull();
  });
});

describe('Overview needs attention', () => {
  it('says there is nothing to report when nothing calls for action', async () => {
    render(Overview);
    expect(await screen.findByText('Nothing to report')).toBeInTheDocument();
  });

  it('lists each problem as a link to where it is fixed, red first, and names the backend', async () => {
    vi.mocked(api.getStatus).mockResolvedValue({
      data: status({ backends_count: 3, backends_healthy: 1, backends_degraded: 1, backends_down: 1 }),
    });
    vi.mocked(api.listBackends).mockResolvedValue({
      data: { backends: [{ id: 'b', name: 'api-2', address: '10.0.0.12:8080', health_status: 'down' }] },
    } as never);
    vi.mocked(api.notificationDeliveries).mockResolvedValue(deliveriesOf([]));
    render(Overview);

    const down = await attention('Backend api-2 down');
    expect(down.closest('a')?.getAttribute('href')).toBe('#/backends');
    const lines = ['Backend api-2 down', '1 backend degraded', 'No alert channel enabled: alerts reach no one'].map((words) => screen.getByText(words, { selector: '.attention *' }));
    expect(lines.map((line) => line.closest('.red') !== null)).toEqual([true, false, false]);
    expect(lines[0].compareDocumentPosition(lines[1]) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(lines[1].compareDocumentPosition(lines[2]) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('reads the backends only while one is in trouble', async () => {
    await drawn();
    expect(api.listBackends).not.toHaveBeenCalled();
  });

  it('judges the blocklist stale against the interval the server reports', async () => {
    // Three hours without a refresh: past two one-hour intervals.
    const threeHoursAgo = new Date(Date.now() - 3 * 3_600_000).toISOString();
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({
      data: blocklistStatus({ enabled: true, ip_count: 10, last_refreshed_at: threeHoursAgo, refresh_interval_s: 3600 }),
    });
    render(Overview);
    expect(await screen.findByText(/^IP blocklist not refreshed for/)).toBeInTheDocument();
  });

  it('names the failing probe, in Health now too', async () => {
    const at = new Date().toISOString();
    vi.mocked(api.listProbes).mockResolvedValue({
      data: [
        {
          id: 'p',
          route_id: 'r1',
          method: 'GET',
          path: '/health',
          expected_status: 200,
          interval_s: 30,
          timeout_ms: 1000,
          enabled: true,
          running: true,
          last_result: { executed_at: at, success: false, status_code: 503, latency_ms: 4, error: null },
          created_at: at,
          updated_at: at,
        },
      ],
    });
    await drawn();
    expect(await attention('Probe GET shop.example.com/health failing')).toBeInTheDocument();
    expect(healthText('Probes')).toMatch(/failing 0\/1$/);
  });

  it('warns when an alert channel failed to deliver, red when none delivers', async () => {
    vi.mocked(api.notificationDeliveries).mockResolvedValue(
      deliveriesOf([channel({ channel: 'webhook', failures_in_window: 2, last_failure_at: new Date().toISOString(), last_failure_class: 'timeout' })]),
    );
    await drawn();
    const line = await attention('Every alert channel is failing to deliver: alerts reach no one');
    expect(line.closest('.red')).not.toBeNull();
    expect(healthText('Alert channels')).toMatch(/1 failing to deliver 0\/1$/);
  });

  it('still warns when no alert channel is enabled', async () => {
    vi.mocked(api.notificationDeliveries).mockResolvedValue(deliveriesOf([channel({ enabled: false })]));
    await drawn();
    expect(await attention('No alert channel enabled: alerts reach no one')).toBeInTheDocument();
    expect(healthRow('Alert channels')?.querySelector('a')?.getAttribute('href')).toBe(settingsSectionHref('notifications'));
  });

  it('links the problem alerts to the notification history', async () => {
    const problem = ALERT_TYPES.find((definition) => definition.tone === 'problem')!.value;
    vi.mocked(api.notificationHistory).mockResolvedValue({
      data: {
        events: [{ alert_type: problem, summary: 's', timestamp: new Date().toISOString(), details: {}, acknowledged: false }],
        total: 1,
        acknowledgement: null,
      },
    });
    render(Overview);
    const line = await screen.findByText('1 problem alert in the last 24 hours');
    expect(line.closest('a')?.getAttribute('href')).toBe(settingsSectionHref('history'));
  });

  it('raises a red line while the flood defence is engaged', async () => {
    vi.mocked(api.getSecuritySummary).mockResolvedValue({
      data: securitySummary({ flood_defence: { threshold_rps: 500, proxy_rps: 812.4, active: true } }),
    });
    render(Overview);
    const line = await screen.findByText(/^Flood defence engaged: 812 requests\/s/);
    expect(line.closest('.red')).not.toBeNull();
  });
});

describe('Overview reads', () => {
  it('asks the SLA overviews for the hour alone, the only window it shows', async () => {
    await drawn();
    expect(api.getSlaOverview).toHaveBeenCalledWith(undefined, '1h');
    expect(api.getStreamSlaOverview).toHaveBeenCalledWith(undefined, '1h');
  });

  it('reads neither the settings nor the channel list, which other answers carry', async () => {
    const settings = vi.spyOn(api, 'getSettings');
    const channels = vi.spyOn(api, 'listNotifications');
    signIn('super_admin');
    await drawn();
    expect(settings).not.toHaveBeenCalled();
    expect(channels).not.toHaveBeenCalled();
  });
});

describe('Overview by role', () => {
  it('sends a Viewer none of the reads it may not make, and still the history of the cluster', async () => {
    clusterStatus.set(fleet());
    await drawn();
    for (const read of [
      api.listPendingAcmeDnsManual,
      api.getStreamBudget,
      api.listCaptureRules,
      api.listAutomationTokens,
      api.getClusterDrift,
      api.getClusterReplication,
      api.listClusterNodes,
    ]) {
      expect(read).not.toHaveBeenCalled();
    }
    expect(asked()[0].node).toBeUndefined();
    expect(screen.getByRole('heading', { name: /^Nodes/ })).toBeInTheDocument();
  });

  it('reads the stream budget and the captures for an Operator, the tokens for a SuperAdmin only', async () => {
    signIn('operator');
    await drawn();
    expect(api.listCaptureRules).toHaveBeenCalled();
    expect(api.getStreamBudget).toHaveBeenCalled();
    expect(api.listPendingAcmeDnsManual).toHaveBeenCalled();
    expect(api.listAutomationTokens).not.toHaveBeenCalled();
  });

  it('lists a pending manual DNS-01 order to an Operator', async () => {
    signIn('operator');
    vi.mocked(api.listPendingAcmeDnsManual).mockResolvedValue({
      data: {
        pending: [
          {
            domain: 'example.com',
            domains: ['example.com'],
            record_names: ['_acme-challenge.example.com'],
            staging: false,
            certificate_id: null,
            created_at: new Date(Date.now() - 60_000).toISOString(),
            expires_at: new Date(Date.now() + 9 * 60_000).toISOString(),
          },
        ],
      },
    });
    render(Overview);
    const line = await screen.findByText('1 manual DNS-01 order waiting for its TXT record');
    expect(line.closest('.red')).toBeNull();
  });

  it('lists the tokens about to expire to a SuperAdmin', async () => {
    signIn('super_admin');
    const expires_at = new Date(Date.now() + 3 * DAY_MS + 60_000).toISOString();
    vi.mocked(api.listAutomationTokens).mockResolvedValue({
      data: { tokens: [{ public_id: 't', name: 'ci', expires_at, revoked_at: null } as never] },
    });
    await drawn();
    const line = await attention('Automation token ci expires in 3 days');
    expect(line.closest('a')?.getAttribute('href')).toBe(settingsSectionHref('automation_tokens'));
    expect(figure('Automation tokens')?.getAttribute('href')).toBe(settingsSectionHref('automation_tokens'));
    expect(figureText('Automation tokens')).toBe('1 1 expiring within 7 days');
  });

  it('hides the guide from a Viewer and on a follower', async () => {
    localStorage.removeItem('lorica_helper_dismissed');
    const { unmount } = await drawn();
    expect(screen.queryByText(/Welcome to Lorica/)).toBeNull();
    unmount();

    signIn('super_admin');
    clusterStatus.set(controlPlane({ role: 'follower', connection_state: 'connected', control_plane: 'cp.example.com:8444' }));
    await drawn();
    expect(screen.queryByText(/Welcome to Lorica/)).toBeNull();
  });
});

describe('Overview getting-started guide', () => {
  beforeEach(() => {
    localStorage.removeItem('lorica_helper_dismissed');
    signIn('operator');
  });

  /** A step left to do leads to where it is done; one that is done does not. */
  const stepDone = (label: string) => screen.getByText(new RegExp(label), { selector: '.guide *' }).closest('button') === null;

  it('checks the WAF, rate-limit and blocklist steps from what is set, not from routes existing', async () => {
    vi.mocked(api.listRoutes).mockResolvedValue({ data: { routes: [{ ...ROUTE, waf_enabled: false, rate_limit_rps: null }] } });
    await drawn();
    for (const step of ['Enable WAF protection', 'Configure rate limiting', 'Enable IP blocklist']) expect(stepDone(step)).toBe(false);
  });

  it('checks them once a route enables them and the blocklist is on, and counts the rules the WAF has', async () => {
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({ data: blocklistStatus({ enabled: true, ip_count: 1234 }) });
    await drawn();
    for (const step of ['Enable WAF protection', 'Configure rate limiting', 'Enable IP blocklist']) expect(stepDone(step)).toBe(true);
    await fireEvent.click(screen.getByRole('button', { name: 'Show details' }));
    expect(screen.getByText(/includes 40 built-in rules/)).toBeInTheDocument();
  });

  it('ticks the route step for a stream alone', async () => {
    vi.mocked(api.getStatus).mockResolvedValue({ data: status({ routes_count: 0 }) });
    vi.mocked(api.getStreamStatus).mockResolvedValue({ data: { streams: [stream('a')] } });
    await drawn();
    expect(stepDone('Create a route or a stream')).toBe(true);
  });

  it('stays away once dismissed', async () => {
    const { unmount } = await drawn();
    await fireEvent.click(screen.getByRole('button', { name: /dismiss/i }));
    expect(screen.queryByText(/Welcome to Lorica/)).toBeNull();
    unmount();
    await drawn();
    expect(screen.queryByText(/Welcome to Lorica/)).toBeNull();
  });
});

describe('Overview in a cluster', () => {
  const nodes = (until: number) => [trafficNode('local', until), trafficNode('n1', until, { name: 'web-01' }), trafficNode('n2', until, { name: 'web-02' })];

  beforeEach(() => {
    history().mockImplementation(async (query) => {
      const base = answer(query);
      return { data: { ...base.data, nodes: nodes(base.data.nodes[0].recorded_until ?? 0) } };
    });
  });

  it('has no nodes, no node filter and no scope note on a standalone node', async () => {
    await drawn();
    expect(screen.queryByRole('heading', { name: /^Nodes/ })).toBeNull();
    expect(screen.queryByRole('option', { name: /All nodes/ })).toBeNull();
    expect(screen.queryByText(NODE_SCOPE)).toBeNull();
  });

  it("says which figures are this node's on a control plane", async () => {
    clusterStatus.set(fleet());
    await drawn();
    expect(screen.getByText(NODE_SCOPE)).toBeInTheDocument();
    expect(screen.getByText(/seen from edge-01/)).toBeInTheDocument();
  });

  it('counts the nodes and the versions, names the one away and reads drift for an Operator', async () => {
    signIn('operator');
    clusterStatus.set(fleet({ fleet: [fleetNode('n1', 'web-01'), { ...fleetNode('n2', 'web-02', false), version: '1.11.3' }] }));
    await drawn();
    expect(screen.getByText(/^Cluster: 2 of 3 nodes reporting, 1 node on another version than Lorica 1\.12\.2/)).toBeInTheDocument();
    expect(await attention('web-02 not connected')).toBeInTheDocument();
    expect(api.getClusterDrift).toHaveBeenCalled();
  });

  it("reads the followers' state once, as soon as the cluster is known", async () => {
    signIn('operator');
    await drawn();
    expect(api.listClusterNodes).not.toHaveBeenCalled();
    clusterStatus.set(fleet());
    expect((await screen.findAllByText('Connected, in sync')).length).toBe(2);
    clusterStatus.set(fleet());
    await vi.advanceTimersByTimeAsync(0);
    for (const read of [api.getClusterDrift, api.getClusterReplication, api.listClusterNodes]) expect(read).toHaveBeenCalledTimes(1);
  });

  it('narrows to a node with the route filter kept, and puts both in the URL', async () => {
    clusterStatus.set(fleet());
    hash.set('/?route=r1');
    await drawn();
    await fireEvent.change(screen.getByRole('combobox', { name: /node/i }), { target: { value: 'n1' } });
    await waitFor(() => expect(asked().at(-1)).toMatchObject({ node: 'n1', route: 'r1' }));
    expect(get(currentQuery).toString()).toBe('node=n1&route=r1');
  });

  it('goes back to every node when the one in the URL is not in the cluster', async () => {
    clusterStatus.set(fleet());
    hash.set('/?node=gone');
    await drawn();
    await waitFor(() => expect(asked().at(-1)?.node).toBeUndefined());
    expect(get(currentQuery).get('node')).toBeNull();
  });

  it('says a chosen node has sent nothing, and keeps the nodes on screen', async () => {
    clusterStatus.set(fleet());
    hash.set('/?node=n1');
    history().mockImplementation(async (query) => {
      const { data } = answer(query);
      return { data: { ...data, recording_since: null, nodes: nodes(data.nodes[0].recorded_until ?? 0) } };
    });
    render(Overview);
    expect(await screen.findByText(/^web-01 has sent no traffic figures yet/)).toBeInTheDocument();
    expect(await screen.findByRole('heading', { name: /^Nodes/ })).toBeInTheDocument();
  });

  it('lists a node that left the cluster last, as removed and not as a problem', async () => {
    clusterStatus.set(fleet());
    history().mockImplementation(async (query) => {
      const base = answer(query);
      const until = base.data.nodes[0].recorded_until ?? 0;
      const gone = trafficNode('3f9a1c22-aaaa', until - 36_000, { name: null, removed: true });
      return { data: { ...base.data, nodes: [...nodes(until), gone] } };
    });
    await drawn();
    const table = within(screen.getByRole('heading', { name: /^Nodes/ }).closest<HTMLElement>('.panel')!).getByRole('table');
    const last = within(table).getAllByRole('row').at(-1)!;
    expect(text(last)).toMatch(/^3f9a1c22\s*Removed/);
    expect(within(last).queryByRole('button')).toBeNull();
    expect(document.querySelector('rect[fill^="url(#hatch-"]')).toBeNull();
    expect(screen.getByText('Nothing to report')).toBeInTheDocument();
  });

  it('leads to the logs of the chosen node for an Operator, and offers a Viewer none', async () => {
    const openLast = async () => {
      const chart = card('Requests').querySelector('svg')!;
      await fireEvent.keyDown(chart, { key: 'End' });
      await fireEvent.keyDown(chart, { key: 'Enter' });
      return screen.findByRole('dialog', { name: 'Interval' });
    };
    clusterStatus.set(fleet());
    hash.set('/?node=n1');
    const { unmount } = await drawn();
    const viewer = await openLast();
    expect(within(viewer).queryByRole('link')).toBeNull();
    expect(within(viewer).queryByText(/no longer kept/)).toBeNull();
    unmount();

    signIn('operator');
    await drawn();
    const link = within(await openLast()).getByRole('link', { name: 'Open logs' });
    expect(logsFiltersOf(splitHash(link.getAttribute('href')!.slice(1)).query).node).toBe('n1');
  });

  it("offers the followers' logs and this node's when every node is shown", async () => {
    signIn('operator');
    clusterStatus.set(fleet());
    await drawn();
    const chart = card('Requests').querySelector('svg')!;
    await fireEvent.keyDown(chart, { key: 'End' });
    await fireEvent.keyDown(chart, { key: 'Enter' });
    const dialog = await screen.findByRole('dialog', { name: 'Interval' });
    const nodeOf = (name: string) => {
      const href = within(dialog).getByRole('link', { name }).getAttribute('href')!;
      return logsFiltersOf(splitHash(href.slice(1)).query).node;
    };
    expect(nodeOf("Open followers' logs")).toBe(ALL_FOLLOWERS);
    expect(nodeOf("Open this node's logs")).toBe('');
  });

  it('tells a follower it lost its control plane', async () => {
    clusterStatus.set(controlPlane({ role: 'follower', connection_state: 'reconnecting', control_plane: 'cp.example.com:8444' }));
    await drawn();
    expect(await attention('Not connected to the control plane cp.example.com:8444: no change reaches this node')).toBeInTheDocument();
    expect(healthText('Control plane')).toContain('reconnecting');
  });
});

describe('Overview acknowledgement of the problem alerts', () => {
  const problem = ALERT_TYPES.find((definition) => definition.tone === 'problem')!.value;
  const newest = new Date(Date.now() - 60_000).toISOString();
  const older = new Date(Date.now() - 3_600_000).toISOString();
  const history = (acknowledged: boolean) => ({
    data: {
      events: [newest, older].map((timestamp) => ({ alert_type: problem, summary: 's', timestamp, details: {}, acknowledged })),
      total: 2,
      acknowledgement: acknowledged ? { up_to: newest, acknowledged_by: 'user01', acknowledged_at: newest } : null,
    },
  });

  it('offers no acknowledgement to a Viewer', async () => {
    vi.mocked(api.notificationHistory).mockResolvedValue(history(false));
    render(Overview);

    await screen.findByText('2 problem alerts in the last 24 hours');
    expect(screen.queryByRole('button', { name: 'Acknowledge' })).toBeNull();
  });

  it('acknowledges up to the newest alert after a confirmation naming the count, then drops the line', async () => {
    signIn('operator');
    vi.mocked(api.notificationHistory).mockResolvedValueOnce(history(false)).mockResolvedValue(history(true));
    const acknowledge = vi.spyOn(api, 'acknowledgeProblemAlerts').mockResolvedValue({
      data: { up_to: newest, acknowledged_by: 'user01', acknowledged_at: newest },
    });
    render(Overview);

    await screen.findByText('2 problem alerts in the last 24 hours');
    await fireEvent.click(screen.getByRole('button', { name: 'Acknowledge' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('Acknowledge 2 problem alerts of this node');
    expect(acknowledge).not.toHaveBeenCalled();

    await fireEvent.click(within(dialog).getByRole('button', { name: 'Acknowledge' }));
    expect(acknowledge).toHaveBeenCalledWith(newest);
    await waitFor(() => expect(screen.queryByText('2 problem alerts in the last 24 hours')).toBeNull());
    expect(screen.getByText('Nothing to report')).toBeInTheDocument();
  });

  it('sends nothing when the confirmation is cancelled', async () => {
    signIn('operator');
    vi.mocked(api.notificationHistory).mockResolvedValue(history(false));
    const acknowledge = vi.spyOn(api, 'acknowledgeProblemAlerts');
    render(Overview);

    await screen.findByText('2 problem alerts in the last 24 hours');
    await fireEvent.click(screen.getByRole('button', { name: 'Acknowledge' }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(acknowledge).not.toHaveBeenCalled();
  });
});
