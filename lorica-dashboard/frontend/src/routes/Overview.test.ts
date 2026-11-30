import { render, screen, waitFor } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api, type SlaSummary, type WafStatsResponse } from '../lib/api';
import { clusterStatus } from '../lib/cluster';
import Overview, { REFRESH_MS } from './Overview.svelte';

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

/** The value a `Card` titled `title` shows. */
function cardValue(title: string): string | null | undefined {
  return screen.getByText(title).closest('.card')?.querySelector('.card-value')?.textContent;
}

beforeEach(() => {
  vi.restoreAllMocks();
  vi.useFakeTimers({ shouldAdvanceTime: true });
  localStorage.setItem('lorica_helper_dismissed', 'true');
  vi.spyOn(api, 'getStatus').mockResolvedValue({
    data: {
      routes_count: 1,
      backends_count: 1,
      backends_healthy: 1,
      backends_degraded: 0,
      backends_down: 0,
      certificates_count: 0,
      certificates_expiring_soon: 0,
      log_store: { persisting: true, cause: null },
    },
  });
  vi.spyOn(api, 'getSystem').mockResolvedValue({});
  vi.spyOn(api, 'getSlaOverview').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'getCacheStats').mockResolvedValue({});
  vi.spyOn(api, 'listBans').mockResolvedValue({ data: { bans: [], total: 0 } });
  vi.spyOn(api, 'getWorkers').mockResolvedValue({ data: { workers: [], total: 0 } });
  vi.spyOn(api, 'listProbes').mockResolvedValue({ data: [] });
});

afterEach(() => {
  vi.useRealTimers();
  localStorage.clear();
});

describe('Overview WAF cards', () => {
  it('leads with the last hour, not the retained total', async () => {
    vi.spyOn(api, 'getWafStats').mockResolvedValue({ data: wafStats() });
    render(Overview);

    await waitFor(() => expect(screen.getByText('WAF Events (1h)')).toBeInTheDocument());
    expect(cardValue('WAF Events (1h)')).toBe('640');
    expect(screen.queryByText('100000')).toBeNull();
  });

  it('names the top category of the last hour as the WAF names it', async () => {
    vi.spyOn(api, 'getWafStats').mockResolvedValue({ data: wafStats() });
    render(Overview);

    await waitFor(() => expect(screen.getByText('Top Category (1h)')).toBeInTheDocument());
    expect(cardValue('Top Category (1h)')).toBe('xss (600)');
  });

  it('shows no top category when the last hour is quiet', async () => {
    vi.spyOn(api, 'getWafStats').mockResolvedValue({
      data: wafStats({ total_1h: 0, by_category_1h: [] }),
    });
    render(Overview);

    await waitFor(() => expect(screen.getByText('WAF Events (1h)')).toBeInTheDocument());
    expect(cardValue('WAF Events (1h)')).toBe('0');
    expect(screen.queryByText('Top Category (1h)')).toBeNull();
  });

  it('re-reads the counters so the window rolls', async () => {
    const stats = vi
      .spyOn(api, 'getWafStats')
      .mockResolvedValueOnce({ data: wafStats() })
      .mockResolvedValue({ data: wafStats({ total_1h: 12 }) });
    render(Overview);
    await waitFor(() => expect(cardValue('WAF Events (1h)')).toBe('640'));

    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    await waitFor(() => expect(cardValue('WAF Events (1h)')).toBe('12'));
    expect(stats).toHaveBeenCalledTimes(2);
  });
});

function hour(routeId: string, total: number, successful: number, avgLatency: number): SlaSummary {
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
    meets_target: true,
  };
}

describe('Overview when a read fails', () => {
  it('shows "-" on the cards it feeds, never an all-clear zero', async () => {
    const failure = { error: { code: 'internal', message: 'store busy' } };
    vi.spyOn(api, 'getWafStats').mockResolvedValue(failure);
    vi.mocked(api.getSlaOverview).mockResolvedValue(failure);
    vi.mocked(api.getWorkers).mockResolvedValue(failure);
    vi.mocked(api.listBans).mockResolvedValue(failure);
    render(Overview);

    await waitFor(() => expect(screen.getByText('WAF Events (1h)')).toBeInTheDocument());
    expect(cardValue('WAF Events (1h)')).toBe('-');
    expect(cardValue('SLA Breaches')).toBe('-');
    expect(cardValue('Workers')).toBe('-');
    expect(cardValue('Active Bans')).toBe('-');
    expect(screen.getByText(/Some figures could not be read/)).toBeInTheDocument();
  });
});

describe('Overview SLA cards', () => {
  it('weighs every request the same across routes', async () => {
    vi.spyOn(api, 'getWafStats').mockResolvedValue({ data: wafStats() });
    vi.mocked(api.getSlaOverview).mockResolvedValue({
      data: [hour('busy', 1000, 1000, 10), hour('quiet', 10, 0, 1010)],
    });
    render(Overview);

    await waitFor(() => expect(screen.getByText('SLA (1h)')).toBeInTheDocument());
    // 1000 of 1010 requests succeeded, not the 50 % a mean of the two routes' figures gives.
    expect(cardValue('SLA (1h)')).toBe(`${((1000 / 1010) * 100).toFixed(2)}%`);
    expect(cardValue('Avg Latency (1h)')).toBe('20 ms');
    expect(cardValue('SLA Requests (1h)')).toBe((1010).toLocaleString());
  });
});

describe('Overview getting-started guide', () => {
  beforeEach(() => {
    localStorage.removeItem('lorica_helper_dismissed');
    vi.spyOn(api, 'getWafStats').mockResolvedValue({ data: wafStats() });
  });

  function stepDone(label: string): boolean {
    return screen.getByText(label).closest('li')?.classList.contains('done') ?? false;
  }

  it('checks the WAF, rate-limit and blocklist steps from what is set, not from routes existing', async () => {
    vi.spyOn(api, 'listRoutes').mockResolvedValue({
      data: { routes: [{ id: 'r1', waf_enabled: false, rate_limit_rps: null }] },
    } as never);
    vi.spyOn(api, 'getBlocklistStatus').mockResolvedValue({ data: { enabled: false, ip_count: 0, source: '' } });
    render(Overview);

    await waitFor(() => expect(screen.getByText('Enable WAF protection')).toBeInTheDocument());
    expect(stepDone('Enable WAF protection')).toBe(false);
    expect(stepDone('Configure rate limiting')).toBe(false);
    expect(stepDone('Enable IP blocklist')).toBe(false);
  });

  it('checks them once a route enables them and the blocklist is on, and counts the rules the WAF has', async () => {
    vi.spyOn(api, 'listRoutes').mockResolvedValue({
      data: { routes: [{ id: 'r1', waf_enabled: true, rate_limit_rps: 50 }] },
    } as never);
    vi.spyOn(api, 'getBlocklistStatus').mockResolvedValue({ data: { enabled: true, ip_count: 1234, source: 'x' } });
    render(Overview);

    await waitFor(() => expect(stepDone('Enable WAF protection')).toBe(true));
    expect(stepDone('Configure rate limiting')).toBe(true);
    expect(stepDone('Enable IP blocklist')).toBe(true);
    expect(screen.getByText(/includes 40 built-in rules/)).toBeInTheDocument();
  });
});

describe('Overview on a control plane', () => {
  afterEach(() => {
    clusterStatus.set(null);
  });

  it('says its figures are this node\'s only', async () => {
    vi.spyOn(api, 'getWafStats').mockResolvedValue({ data: wafStats() });
    clusterStatus.set({
      role: 'control_plane',
      build_version: '1.11.0',
      node_id: 'cp',
      node_name: 'edge-01',
      control_plane: null,
      connection_state: null,
      applied_config_generation: 1,
      applied_config_hash: 'abc',
      break_glass_until: null,
      fleet: [],
    });
    render(Overview);
    expect(await screen.findByText(/This node \(edge-01\) only/)).toBeInTheDocument();
  });
});
