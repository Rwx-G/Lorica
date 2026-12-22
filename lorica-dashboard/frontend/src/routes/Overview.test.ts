import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import {
  api,
  type BlocklistStatus,
  type CertificateResponse,
  type ChannelDeliveries,
  type SecuritySummary,
  type SecurityWindowCounts,
  type SlaSummary,
  type StatusResponse,
  type StreamLiveCounters,
  type StreamStatus,
  type WafStatsResponse,
} from '../lib/api';
import { ALERT_TYPES } from '../lib/adcs.generated';
import { auth, type Role } from '../lib/auth';
import { certificateHref } from '../lib/cert-links';
import { clusterStatus, type ClusterStatus } from '../lib/cluster';
import { settingsSectionHref } from '../lib/settings-sections';
import Overview, { NODE_SCOPE, REFRESH_MS } from './Overview.svelte';

const DAY_MS = 86_400_000;

/** A blocklist status with every field the server sends, `over` laid on top. */
function blocklistStatus(over: Partial<BlocklistStatus> = {}): BlocklistStatus {
  return {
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

/** The card titled `title`. */
function card(title: string): Element | null {
  return screen.getByText(title, { selector: '.card-title' }).closest('.card');
}

/** The value a `Card` titled `title` shows. */
function cardValue(title: string): string | null | undefined {
  return card(title)?.querySelector('.card-value')?.textContent;
}

/** The detail lines of the `Card` titled `title`, joined by ` | `; `undefined` without one. */
function cardDetail(title: string): string | undefined {
  const lines = [...(card(title)?.querySelectorAll('.card-detail') ?? [])].map((line) => line.textContent);
  return lines.length === 0 ? undefined : lines.join(' | ');
}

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

beforeEach(() => {
  vi.restoreAllMocks();
  vi.useFakeTimers({ shouldAdvanceTime: true });
  localStorage.setItem('lorica_helper_dismissed', 'true');
  signIn('viewer');
  vi.spyOn(api, 'getStatus').mockResolvedValue({ data: status() });
  vi.spyOn(api, 'getSystem').mockResolvedValue({});
  vi.spyOn(api, 'getWafStats').mockResolvedValue({ data: wafStats() });
  vi.spyOn(api, 'getSlaOverview').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'getStreamSlaOverview').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'getCacheStats').mockResolvedValue({ data: { hits: 0, misses: 0, total: 0, hit_rate: 0 } });
  vi.spyOn(api, 'listBans').mockResolvedValue({ data: { bans: [], total: 0 } });
  vi.spyOn(api, 'getWorkers').mockResolvedValue({ data: { workers: [], total: 0 } });
  vi.spyOn(api, 'listProbes').mockResolvedValue({ data: [] });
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
  vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({ data: { tokens: [] } });
  vi.spyOn(api, 'listRoutes').mockResolvedValue({ data: { routes: [] } });
  vi.spyOn(api, 'listPendingAcmeDnsManual').mockResolvedValue({ data: { pending: [] } });
  vi.spyOn(api, 'notificationDeliveries').mockResolvedValue(deliveriesOf([channel()]));
  vi.spyOn(api, 'getSecuritySummary').mockResolvedValue({ data: securitySummary() });
});

afterEach(() => {
  vi.useRealTimers();
  localStorage.clear();
  clusterStatus.set(null);
  auth.set({ status: 'unauthenticated' });
});

describe('Overview WAF card', () => {
  it('leads with the last hour, not the retained total, and names its top category', async () => {
    render(Overview);

    await waitFor(() => expect(screen.getByText('WAF Events (1h)')).toBeInTheDocument());
    expect(cardValue('WAF Events (1h)')).toBe('640');
    expect(cardDetail('WAF Events (1h)')).toBe('top: xss (600)');
    expect(screen.queryByText('100000')).toBeNull();
  });

  it('names no top category when the last hour is quiet', async () => {
    vi.mocked(api.getWafStats).mockResolvedValue({ data: wafStats({ total_1h: 0, by_category_1h: [] }) });
    render(Overview);

    await waitFor(() => expect(cardValue('WAF Events (1h)')).toBe('0'));
    expect(cardDetail('WAF Events (1h)')).toBeUndefined();
  });

  it('re-reads the counters so the window rolls', async () => {
    const stats = vi
      .mocked(api.getWafStats)
      .mockResolvedValueOnce({ data: wafStats() })
      .mockResolvedValue({ data: wafStats({ total_1h: 12 }) });
    render(Overview);
    await waitFor(() => expect(cardValue('WAF Events (1h)')).toBe('640'));

    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    await waitFor(() => expect(cardValue('WAF Events (1h)')).toBe('12'));
    expect(stats).toHaveBeenCalledTimes(2);
  });
});

describe('Overview cards', () => {
  it('lead to the page each figure is managed on', async () => {
    render(Overview);

    await waitFor(() => expect(screen.getByText('Backends Healthy')).toBeInTheDocument());
    expect(card('Backends Healthy')?.getAttribute('href')).toBe('#/backends');
    expect(card('Routes')?.getAttribute('href')).toBe('#/routes');
    expect(card('Active Bans')?.getAttribute('href')).toBe('#/security');
  });

  it('no longer show the WAF rule count nor the probe total', async () => {
    render(Overview);

    await waitFor(() => expect(screen.getByText('WAF Events (1h)')).toBeInTheDocument());
    expect(screen.queryByText('WAF Rules')).toBeNull();
    expect(screen.queryByText('Total Probes')).toBeNull();
  });

  it('read the backends without a verdict and the draining ones from the status, split by use', async () => {
    vi.mocked(api.getStatus).mockResolvedValue({
      data: status({
        backends_count: 5,
        backends_healthy: 2,
        backends_degraded: 1,
        backends_down: 0,
        backends_unknown: 2,
        backends_draining: 1,
        backends_by_use: {
          routes: { total: 3, healthy: 2, degraded: 1, down: 0, unknown: 0, draining: 1 },
          streams: { total: 2, healthy: 0, degraded: 0, down: 0, unknown: 2, draining: 0 },
          both: { total: 0, healthy: 0, degraded: 0, down: 0, unknown: 0, draining: 0 },
          unused: { total: 0, healthy: 0, degraded: 0, down: 0, unknown: 0, draining: 0 },
        },
      }),
    });
    render(Overview);

    await waitFor(() => expect(cardValue('Backends Healthy')).toBe('2/5'));
    expect(cardDetail('Backends Healthy')).toBe('1 degraded, 2 unknown, 1 draining | routes 2/3, streams 0/2 healthy');
  });
});

describe('Overview when a read fails', () => {
  it('shows "-" on the cards it feeds, never an all-clear zero', async () => {
    const failure = { error: { code: 'internal', message: 'store busy' } };
    vi.mocked(api.getWafStats).mockResolvedValue(failure);
    vi.mocked(api.getSlaOverview).mockResolvedValue(failure);
    vi.mocked(api.getWorkers).mockResolvedValue(failure);
    vi.mocked(api.listBans).mockResolvedValue(failure);
    render(Overview);

    await waitFor(() => expect(screen.getByText('WAF Events (1h)')).toBeInTheDocument());
    expect(cardValue('WAF Events (1h)')).toBe('-');
    expect(cardValue('Route SLA (1h)')).toBe('-');
    expect(cardValue('Workers Healthy')).toBe('-');
    expect(cardValue('Active Bans')).toBe('-');
    expect(screen.getByText(/Some figures could not be read/)).toBeInTheDocument();
    expect(screen.getByText('Nothing to report in the figures that could be read')).toBeInTheDocument();
  });
});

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

describe('Overview SLA cards', () => {
  it('weighs every request the same across routes', async () => {
    vi.mocked(api.getSlaOverview).mockResolvedValue({
      data: [hour('busy', 1000, 1000, 10), hour('quiet', 10, 0, 1010)],
    });
    render(Overview);

    await waitFor(() => expect(screen.getByText('Route SLA (1h)')).toBeInTheDocument());
    // 1000 of 1010 requests succeeded, not the 50 % a mean of the two routes' figures gives.
    expect(cardValue('Route SLA (1h)')).toBe(`${((1000 / 1010) * 100).toFixed(2)}%`);
    expect(cardValue('Avg Latency (1h)')).toBe('20 ms');
  });

  it('colours by the breaches, not by a fixed percentage', async () => {
    vi.mocked(api.getSlaOverview).mockResolvedValue({ data: [hour('lenient', 100, 95, 10)] });
    render(Overview);

    await waitFor(() => expect(cardValue('Route SLA (1h)')).toBe('95.00%'));
    expect(card('Route SLA (1h)')?.classList.contains('green')).toBe(true);
    expect(cardDetail('Route SLA (1h)')).toBe('breaches 0/1, 100 requests');
  });
});

describe('Overview streams', () => {
  it('takes no space when there is no stream', async () => {
    render(Overview);

    await waitFor(() => expect(screen.getByText('Routes')).toBeInTheDocument());
    expect(screen.queryByText('Streams')).toBeNull();
    expect(screen.queryByText('Stream Connections')).toBeNull();
    expect(screen.queryByText('Stream SLA (1h)')).toBeNull();
  });

  it('counts the bound streams and their open connections', async () => {
    vi.mocked(api.getStreamStatus).mockResolvedValue({
      data: {
        streams: [
          stream('a', { counters: counters(3, 100) }),
          stream('b', { bind: { state: 'pending' }, counters: counters(2, 50) }),
        ],
      },
    });
    render(Overview);

    await waitFor(() => expect(cardValue('Streams')).toBe('2'));
    expect(cardDetail('Streams')).toBe('bound 1/2');
    expect(cardValue('Stream Connections')).toBe('5');
    expect(cardDetail('Stream Connections')).toBe('rates after the next refresh');
  });

  it('shows the counters as a rate between two reads, never a lifetime total', async () => {
    vi.mocked(api.getStreamStatus)
      .mockResolvedValueOnce({ data: { streams: [stream('a', { counters: counters(1, 1000) })] } })
      .mockResolvedValue({ data: { streams: [stream('a', { counters: counters(1, 1000 + REFRESH_MS / 1000) })] } });
    render(Overview);
    await waitFor(() => expect(cardDetail('Stream Connections')).toBe('rates after the next refresh'));

    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    await waitFor(() => expect(cardDetail('Stream Connections')).toMatch(/^1\.0 new\/s/));
    expect(screen.queryByText(/1030/)).toBeNull();
  });

  it('ticks the route step of the guide for a stream alone', async () => {
    localStorage.removeItem('lorica_helper_dismissed');
    signIn('operator');
    vi.mocked(api.getStatus).mockResolvedValue({ data: status({ routes_count: 0 }) });
    vi.mocked(api.getStreamStatus).mockResolvedValue({ data: { streams: [stream('a')] } });
    render(Overview);

    const step = await screen.findByText('Create a route or a stream');
    expect(step.closest('li')?.classList.contains('done')).toBe(true);
  });
});

describe('Overview certificates', () => {
  it('takes no space without a certificate', async () => {
    render(Overview);

    await waitFor(() => expect(screen.getByText('Routes')).toBeInTheDocument());
    expect(screen.queryByText('Expiring')).toBeNull();
  });

  it('shows the tiers the status counts and the certificates by source', async () => {
    vi.mocked(api.getStatus).mockResolvedValue({
      data: status({ certificates_count: 4, certificates_expired: 1, certificates_critical: 1, certificates_warning: 1 }),
    });
    vi.mocked(api.listCertificates).mockResolvedValue({
      data: { certificates: [certificate(-1), certificate(3, 'adcs'), certificate(20, 'manual'), certificate(90)] },
    });
    render(Overview);

    await waitFor(() => expect(cardValue('Expiring')).toBe('3'));
    expect(cardValue('Certificates')).toBe('4');
    expect(cardDetail('Expiring')).toBe('1 expired, 1 critical, 1 warning');
    expect(card('Expiring')?.classList.contains('red')).toBe(true);
    expect(cardDetail('Certificates')).toBe('ACME 2, AD CS 1, Manual 1');
  });

  it('names the thresholds the status counted on', async () => {
    vi.mocked(api.getStatus).mockResolvedValue({
      data: status({ certificates_count: 1, certificates_warning: 1, cert_warning_days: 60, cert_critical_days: 14 }),
    });
    render(Overview);

    await waitFor(() => expect(cardDetail('Expiring')).toBe('1 warning'));
    expect(screen.getByText('1 certificate expiring within 60 days')).toBeInTheDocument();
  });

  it('keeps the tiers when the certificate list cannot be read', async () => {
    vi.mocked(api.getStatus).mockResolvedValue({ data: status({ certificates_count: 2, certificates_critical: 1 }) });
    vi.mocked(api.listCertificates).mockResolvedValue({ error: { code: 'internal', message: 'store busy' } });
    render(Overview);

    await waitFor(() => expect(cardValue('Expiring')).toBe('1'));
    expect(cardValue('Certificates')).toBe('2');
    expect(cardDetail('Certificates')).toBeUndefined();
  });
});

describe('Overview needs attention', () => {
  it('says there is nothing to report when nothing calls for action', async () => {
    render(Overview);

    expect(await screen.findByText('Nothing to report')).toBeInTheDocument();
  });

  it('lists each problem as a link to where it is fixed, red first', async () => {
    vi.mocked(api.getStatus).mockResolvedValue({
      data: status({ backends_count: 3, backends_healthy: 1, backends_degraded: 1, backends_down: 1 }),
    });
    vi.mocked(api.notificationDeliveries).mockResolvedValue(deliveriesOf([]));
    render(Overview);

    const down = await screen.findByText('1 backend down');
    expect(down.getAttribute('href')).toBe('#/backends');
    const lines = [...document.querySelectorAll('.attention-line')];
    expect(lines.map((line) => line.textContent)).toEqual([
      '1 backend down',
      '1 backend degraded',
      'No alert channel enabled: alerts reach no one',
    ]);
    expect(lines.map((line) => line.classList.contains('red'))).toEqual([true, false, false]);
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

  it('leaves a blocklist refreshed within two of its intervals off the list', async () => {
    const threeHoursAgo = new Date(Date.now() - 3 * 3_600_000).toISOString();
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({
      data: blocklistStatus({ enabled: true, ip_count: 10, last_refreshed_at: threeHoursAgo, refresh_interval_s: 21_600 }),
    });
    render(Overview);
    await waitFor(() => expect(cardDetail('Blocklist IPs')).toBe('refreshed 3 hours ago'));
    expect(screen.queryByText(/^IP blocklist not refreshed for/)).toBeNull();
  });
});

describe('Overview reads', () => {
  it('asks the SLA overviews for the hour alone, the only window it shows', async () => {
    render(Overview);

    await waitFor(() => expect(api.getStreamSlaOverview).toHaveBeenCalled());
    expect(api.getSlaOverview).toHaveBeenCalledWith(undefined, '1h');
    expect(api.getStreamSlaOverview).toHaveBeenCalledWith(undefined, '1h');
  });

  it('reads neither the settings nor the channel list, which other answers carry', async () => {
    const settings = vi.spyOn(api, 'getSettings');
    const channels = vi.spyOn(api, 'listNotifications');
    signIn('super_admin');
    render(Overview);

    await waitFor(() => expect(api.notificationDeliveries).toHaveBeenCalled());
    expect(settings).not.toHaveBeenCalled();
    expect(channels).not.toHaveBeenCalled();
  });
});

describe('Overview by role', () => {
  it('sends a Viewer none of the reads it may not make', async () => {
    render(Overview);

    await waitFor(() => expect(screen.getByText('Nothing to report')).toBeInTheDocument());
    expect(api.listPendingAcmeDnsManual).not.toHaveBeenCalled();
    expect(api.getStreamBudget).not.toHaveBeenCalled();
    expect(api.listCaptureRules).not.toHaveBeenCalled();
    expect(api.listAutomationTokens).not.toHaveBeenCalled();
    expect(api.getClusterDrift).not.toHaveBeenCalled();
    expect(api.getClusterReplication).not.toHaveBeenCalled();
  });

  it('reads the stream budget and the captures for an Operator, the tokens for a SuperAdmin only', async () => {
    signIn('operator');
    render(Overview);
    await waitFor(() => expect(api.listCaptureRules).toHaveBeenCalled());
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
    expect(line.classList.contains('orange')).toBe(true);
  });

  it('lists the tokens about to expire to a SuperAdmin', async () => {
    signIn('super_admin');
    vi.mocked(api.listAutomationTokens).mockResolvedValue({
      data: {
        tokens: [
          { public_id: 't', name: 'ci', expires_at: new Date(Date.now() + DAY_MS).toISOString(), revoked_at: null } as never,
        ],
      },
    });
    render(Overview);

    const line = await screen.findByText('1 automation token expiring within 7 days');
    expect(line.getAttribute('href')).toBe(settingsSectionHref('automation_tokens'));
    expect(card('Automation Tokens')?.getAttribute('href')).toBe(settingsSectionHref('automation_tokens'));
  });

  it('hides the guide from a Viewer and on a follower', async () => {
    localStorage.removeItem('lorica_helper_dismissed');
    const { unmount } = render(Overview);
    await waitFor(() => expect(screen.getByText('Routes')).toBeInTheDocument());
    expect(screen.queryByText('Welcome to Lorica')).toBeNull();
    unmount();

    signIn('super_admin');
    clusterStatus.set(controlPlane({ role: 'follower', connection_state: 'connected', control_plane: 'cp.example.com:8444' }));
    render(Overview);
    await waitFor(() => expect(screen.getByText('Routes')).toBeInTheDocument());
    expect(screen.queryByText('Welcome to Lorica')).toBeNull();
  });
});

describe('Overview getting-started guide', () => {
  beforeEach(() => {
    localStorage.removeItem('lorica_helper_dismissed');
    signIn('operator');
  });

  function stepDone(label: string): boolean {
    return screen.getByText(label).closest('li')?.classList.contains('done') ?? false;
  }

  it('checks the WAF, rate-limit and blocklist steps from what is set, not from routes existing', async () => {
    vi.mocked(api.listRoutes).mockResolvedValue({
      data: { routes: [{ id: 'r1', waf_enabled: false, rate_limit_rps: null }] },
    } as never);
    render(Overview);

    await waitFor(() => expect(screen.getByText('Enable WAF protection')).toBeInTheDocument());
    expect(stepDone('Enable WAF protection')).toBe(false);
    expect(stepDone('Configure rate limiting')).toBe(false);
    expect(stepDone('Enable IP blocklist')).toBe(false);
  });

  it('checks them once a route enables them and the blocklist is on, and counts the rules the WAF has', async () => {
    vi.mocked(api.listRoutes).mockResolvedValue({
      data: { routes: [{ id: 'r1', waf_enabled: true, rate_limit_rps: 50 }] },
    } as never);
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({ data: blocklistStatus({ enabled: true, ip_count: 1234 }) });
    render(Overview);

    await waitFor(() => expect(stepDone('Enable WAF protection')).toBe(true));
    expect(stepDone('Configure rate limiting')).toBe(true);
    expect(stepDone('Enable IP blocklist')).toBe(true);
    expect(screen.getByText(/includes 40 built-in rules/)).toBeInTheDocument();
  });
});

describe('Overview in a fleet', () => {
  it('has no fleet section on a standalone node', async () => {
    render(Overview);

    await waitFor(() => expect(screen.getByText('Routes')).toBeInTheDocument());
    expect(screen.queryByText('Nodes Connected')).toBeNull();
    expect(screen.queryByText('Control Plane')).toBeNull();
  });

  it("says which figures are this node's on a control plane", async () => {
    clusterStatus.set(controlPlane());
    render(Overview);

    expect(await screen.findByText(`This node (edge-01): ${NODE_SCOPE}`)).toBeInTheDocument();
  });

  it('counts the connected nodes and reads drift for an Operator on a control plane', async () => {
    signIn('operator');
    clusterStatus.set(
      controlPlane({
        fleet: [
          { node_id: 'n1', name: 'edge-02', status: 'active', connected: true, last_seen_at: null, version: '1.11.0', applied_config_generation: 1 },
          { node_id: 'n2', name: 'edge-03', status: 'active', connected: false, last_seen_at: null, version: '1.10.9', applied_config_generation: 1 },
        ],
      }),
    );
    render(Overview);

    await waitFor(() => expect(cardValue('Nodes Connected')).toBe('1/2'));
    expect(cardDetail('Nodes Connected')).toBe('1 node on another version');
    expect(screen.getByText('1 node not connected')).toBeInTheDocument();
    await waitFor(() => expect(api.getClusterDrift).toHaveBeenCalled());
  });

  it('tells a follower it lost its control plane', async () => {
    clusterStatus.set(controlPlane({ role: 'follower', connection_state: 'reconnecting', control_plane: 'cp.example.com:8444' }));
    render(Overview);

    expect(
      await screen.findByText('Not connected to the control plane cp.example.com:8444: no change reaches this node'),
    ).toBeInTheDocument();
    expect(cardValue('Control Plane')).toBe('reconnecting');
  });
});

describe('Overview with the API state of 1.11.2', () => {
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
    expect(line.getAttribute('href')).toBe(certificateHref('cert-1'));
    expect(line.classList.contains('red')).toBe(true);
  });

  it('counts the failing probes on the Operations card', async () => {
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
          last_result: { executed_at: new Date().toISOString(), success: false, status_code: 503, latency_ms: 4, error: null },
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        },
      ],
    });
    render(Overview);

    expect(await screen.findByText('1 probe failing')).toBeInTheDocument();
    expect(cardDetail('Probes Running')).toBe('1 failing');
    expect(card('Probes Running')?.classList.contains('red')).toBe(true);
  });

  it('warns when an alert channel failed to deliver, red when none delivers', async () => {
    const failing = {
      id: 'n',
      channel: 'webhook',
      enabled: true,
      last_success_at: null,
      last_failure_at: new Date().toISOString(),
      last_failure_class: 'timeout',
      failures_in_window: 2,
    };
    vi.mocked(api.notificationDeliveries).mockResolvedValue({
      data: { since: new Date().toISOString(), window_seconds: 86_400, channels: [failing] },
    });
    render(Overview);

    const line = await screen.findByText('Every alert channel is failing to deliver: alerts reach no one');
    expect(line.classList.contains('red')).toBe(true);
    expect(cardDetail('Alert Channels')).toBe('enabled, of 1; 1 failing');
  });

  it('shows the bot challenges and the GeoIP blocks of the last hour, since start on a young process', async () => {
    vi.mocked(api.getSecuritySummary).mockResolvedValue({
      data: securitySummary({
        last_hour: windowCounts({ covered_seconds: 600, bot_challenges_shown: 12, bot_challenges_solved: 9, geoip_blocked_requests: 4 }),
        last_24h: windowCounts({ covered_seconds: 600, bot_challenges_shown: 12, bot_challenges_solved: 9, geoip_blocked_requests: 4 }),
        geoip_database: {
          loaded_at: new Date().toISOString(),
          built_at: new Date(Date.now() - 10 * DAY_MS).toISOString(),
          node_count: 100,
        },
      }),
    });
    render(Overview);

    await waitFor(() => expect(cardValue('Bot Challenges (since start)')).toBe('12'));
    expect(cardDetail('Bot Challenges (since start)')).toBe('9 solved');
    expect(cardValue('GeoIP Blocks (since start)')).toBe('4');
    expect(cardDetail('GeoIP Blocks (since start)')).toBe('database 10 days old');
    expect(screen.queryByText(/AI Crawlers/)).toBeNull();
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
    expect(line.getAttribute('href')).toBe(settingsSectionHref('history'));
  });

  it('counts the AI crawlers denied and links them to their section', async () => {
    vi.mocked(api.getSecuritySummary).mockResolvedValue({
      data: securitySummary({
        last_hour: windowCounts({ ai_crawlers_denied: 3 }),
        last_24h: windowCounts({ covered_seconds: 86_400, ai_crawlers_denied: 7 }),
      }),
    });
    render(Overview);

    await waitFor(() => expect(cardValue('AI Crawlers (1h)')).toBe('3'));
    expect(cardDetail('AI Crawlers (1h)')).toBe('denied');
    expect(card('AI Crawlers (1h)')?.getAttribute('href')).toBe(settingsSectionHref('ai_crawlers'));
  });

  it('raises a red line while the flood defence is engaged', async () => {
    vi.mocked(api.getSecuritySummary).mockResolvedValue({
      data: securitySummary({ flood_defence: { threshold_rps: 500, proxy_rps: 812.4, active: true } }),
    });
    render(Overview);

    const line = await screen.findByText(/^Flood defence engaged: 812 requests\/s/);
    expect(line.classList.contains('red')).toBe(true);
  });

  it('says when the blocklist was last refreshed', async () => {
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({
      data: blocklistStatus({ enabled: true, ip_count: 1234, last_refreshed_at: new Date(Date.now() - 3 * 3_600_000).toISOString() }),
    });
    render(Overview);

    await waitFor(() => expect(cardDetail('Blocklist IPs')).toBe('refreshed 3 hours ago'));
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

describe('Overview features that are off', () => {
  it('shows no blocklist, cache or worker card while they are off', async () => {
    render(Overview);

    await waitFor(() => expect(screen.getByText('Routes')).toBeInTheDocument());
    expect(screen.queryByText('Blocklist IPs')).toBeNull();
    expect(screen.queryByText('Cache Hit Rate')).toBeNull();
    expect(screen.queryByText('Workers Healthy')).toBeNull();
    expect(screen.queryByText('Probes Running')).toBeNull();
    expect(screen.queryByText(/Bot Challenges/)).toBeNull();
    expect(screen.queryByText(/GeoIP Blocks/)).toBeNull();
  });

  it('labels the cache rate as since start once there is a lookup', async () => {
    vi.mocked(api.getCacheStats).mockResolvedValue({ data: { hits: 3, misses: 1, total: 4, hit_rate: 75 } });
    render(Overview);

    await waitFor(() => expect(cardValue('Cache Hit Rate')).toBe('75.0%'));
    expect(cardDetail('Cache Hit Rate')).toBe('since start, 4 lookups');
  });

  it('still warns when no alert channel is enabled', async () => {
    vi.mocked(api.notificationDeliveries).mockResolvedValue(deliveriesOf([channel({ enabled: false })]));
    render(Overview);

    expect(await screen.findByText('No alert channel enabled: alerts reach no one')).toBeInTheDocument();
    expect(cardValue('Alert Channels')).toBe('0');
    expect(cardDetail('Alert Channels')).toBe('enabled, of 1');
    expect(card('Alert Channels')?.getAttribute('href')).toBe(settingsSectionHref('notifications'));
  });
});
