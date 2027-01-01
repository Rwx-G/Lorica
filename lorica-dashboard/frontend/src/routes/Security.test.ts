import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { auth } from '../lib/auth';
import { toasts } from '../lib/toast';
import { api, type BlocklistStatus, type BlocklistSourceStatus, type GlobalSettingsResponse, type NodeVerifyResult, type WafEvent } from '../lib/api';
import {
  ALL_FOLLOWERS,
  clusterStatus,
  FLEET_BAN_MAX_MINUTES,
  type ClusterNodeResponse,
  type ClusterStatus,
  type FleetWafRow,
} from '../lib/cluster';
import Security, { STATS_REFRESH_MS } from './Security.svelte';

function controlPlane(): ClusterStatus {
  return {
    role: 'control_plane',
    build_version: '1.9.2',
    schema_version: 90,
    node_id: 'cp',
    node_name: 'control',
    control_plane: null,
    connection_state: null,
    applied_config_generation: 4,
    applied_config_hash: 'abc',
    break_glass_until: null,
    fleet: [],
  };
}

function node(id: string, name: string): ClusterNodeResponse {
  return {
    node_id: id,
    name,
    status: 'active',
    version: '1.9.2',
    schema_version: 1,
    applied_config_generation: 4,
    applied_config_hash: 'abc',
    last_seen_at: null,
    enrolled_at: '2026-09-09T00:00:00Z',
    connected: true,
    session_peer: '192.0.2.10:9444',
    session_last_seen_unix: null,
    drifted: false,
    applied_generation: 4,
    applied_hash: 'abc',
    from_live_session: true,
    selected_for_hostnames: [],
    certificate_ids: [],
    resources: null,
    stream_plane: null,
    stream_ports: [],
  };
}

/** A WAF event whose matched value is `matched`, which the table shows verbatim. */
function wafEvent(matched: string): WafEvent {
  return {
    rule_id: 942100,
    description: 'SQL injection',
    category: 'sql_injection',
    severity: 5,
    matched_field: 'path',
    matched_value: matched,
    timestamp: '2026-11-20T10:00:00Z',
    client_ip: '192.0.2.10',
    route_hostname: 'app.example.com',
    action: 'blocked',
  };
}

function fanInWafRow(id: number, nodeId: string, matched: string): FleetWafRow {
  return { ...wafEvent(matched), id, node_id: nodeId };
}

const DEFAULT_FEED = 'https://feed.example.com/v4.txt';

function blocklistSource(url: string | null, over: Partial<BlocklistSourceStatus> = {}): BlocklistSourceStatus {
  return {
    url,
    plaintext: false,
    ip_count: 0,
    excluded_count: 0,
    last_refreshed_at: null,
    last_error: null,
    ...over,
  };
}

/** A blocklist status on the built-in feed, with `over` laid on top. */
function blocklistStatus(over: Partial<BlocklistStatus> = {}): BlocklistStatus {
  const url = over.source === undefined ? DEFAULT_FEED : over.source;
  return {
    enabled: false,
    ip_count: 0,
    excluded_count: 0,
    source: DEFAULT_FEED,
    sources: [
      blocklistSource(url, {
        last_error: over.last_error ?? null,
        last_refreshed_at: over.last_refreshed_at ?? null,
      }),
    ],
    source_plaintext: false,
    default_source: DEFAULT_FEED,
    refresh_interval_s: 21600,
    last_error: null,
    last_refreshed_at: null,
    ...over,
  };
}

/** Render the page, open the audit tab and verify, with `chain` as the one follower verdict. */
async function verifyWith(chain: NodeVerifyResult) {
  vi.spyOn(api, 'verifyAudit').mockResolvedValue({
    data: {
      verified: chain.verified && (chain.backup?.verified ?? true),
      nodes: [{ node_id: '', verified: true, total_rows: 3 }, chain],
    },
  });
  render(Security);
  (screen.getByText('Audit log') as HTMLElement).click();
  await waitFor(() => expect(screen.getByText('Verify chain integrity')).toBeInTheDocument());
  (screen.getByText('Verify chain integrity') as HTMLElement).click();
  await waitFor(() =>
    expect(screen.getByText(/edge-a: chain verified, 40 rows/)).toBeInTheDocument(),
  );
}

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(controlPlane());
  vi.spyOn(api, 'getWafStats').mockResolvedValue({
    data: {
      total_events: 0,
      total_24h: 0,
      total_1h: 0,
      rule_count: 0,
      by_category: [],
      by_category_1h: [],
      stored_in: 'none',
    },
  });
  vi.spyOn(api, 'getWafRules').mockResolvedValue({
    data: { rules: [], total: 0, enabled: 0, categories: ['sql_injection', 'SSRF', 'ip_blocklist'] },
  });
  vi.spyOn(api, 'getBlocklistStatus').mockResolvedValue({ data: blocklistStatus() });
  vi.spyOn(api, 'getSettingsSchema').mockResolvedValue({
    data: {
      ip_blocklist_refresh_interval_s: { type: 'integer', min: 900, max: 604800, default: 21600 },
      ip_blocklist_extra_source_urls: { type: 'list', max_items: 4, default: [] },
    },
  });
  vi.spyOn(api, 'listCustomRules').mockResolvedValue({
    data: { rules: [], total: 0, categories: ['sql_injection', 'SSRF', 'XXE'] },
  });
  vi.spyOn(api, 'getWafEvents').mockResolvedValue({ data: { events: [], total: 0, rule_count: 0 } });
  vi.spyOn(api, 'listBans').mockResolvedValue({ data: { bans: [], total: 0 } } as never);
  vi.spyOn(api, 'getFleetWafEvents').mockResolvedValue({ data: { rows: [], next_cursor: null } });
  vi.spyOn(api, 'getFleetBans').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'listAudit').mockResolvedValue({ data: { entries: [], total: 0 } });
  vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [node('id-a', 'edge-a')] });
});

afterEach(() => {
  vi.useRealTimers();
  clusterStatus.set(null);
  auth.set({ status: 'unauthenticated' });
});

/** The figure on the stat card labelled `label`. */
function statValue(label: string): string | null | undefined {
  return screen.getByText(label).closest('.stat-card')?.querySelector('.stat-value')?.textContent;
}

describe('Security page, WAF counters', () => {
  const counters = {
    total_events: 100000,
    total_24h: 4200,
    total_1h: 640,
    rule_count: 40,
    by_category: [{ category: 'xss', count: 100000 }],
    by_category_1h: [{ category: 'xss', count: 640 }],
    stored_in: 'log_store' as const,
  };

  it('shows the last hour, the last day and the stored total, labelled apart', async () => {
    vi.spyOn(api, 'getWafStats').mockResolvedValue({ data: counters });
    render(Security);

    await waitFor(() => expect(statValue('Events (1h)')).toBe('640'));
    expect(statValue('Events (24h)')).toBe('4200');
    expect(statValue('Stored events')).toBe('100000');
    expect(screen.getByText('Stored events').closest('.stat-card')).toHaveAttribute(
      'title',
      expect.stringContaining('retention'),
    );
    expect(screen.queryByText('Total Events')).toBeNull();
  });

  it('labels the count as the in-memory events when no log store is open', async () => {
    vi.spyOn(api, 'getWafStats').mockResolvedValue({
      data: { ...counters, total_events: 480, stored_in: 'memory' },
    });
    render(Security);

    await waitFor(() => expect(statValue('Events in memory')).toBe('480'));
    expect(screen.queryByText('Stored events')).toBeNull();
    const card = screen.getByText('Events in memory').closest('.stat-card');
    expect(card).toHaveAttribute('title', expect.stringContaining('No log store'));
    expect(card).not.toHaveAttribute('title', expect.stringContaining('retention'));
  });

  it('re-reads the counters so the windows roll without a click', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const stats = vi
      .spyOn(api, 'getWafStats')
      .mockResolvedValueOnce({ data: counters })
      .mockResolvedValue({ data: { ...counters, total_1h: 3 } });
    render(Security);
    await waitFor(() => expect(statValue('Events (1h)')).toBe('640'));

    await vi.advanceTimersByTimeAsync(STATS_REFRESH_MS);
    await waitFor(() => expect(statValue('Events (1h)')).toBe('3'));
    expect(stats).toHaveBeenCalledTimes(2);
  });
});

describe('Security page, node filter on a control plane', () => {
  function nodeFilter(): HTMLSelectElement {
    return screen.getByLabelText('Filter by node') as HTMLSelectElement;
  }

  it("shows the control plane's own events and bans by default", async () => {
    // Its own events and bans are never fanned in, so opening on the
    // fan-in store hid them.
    render(Security);
    await waitFor(() => expect(api.getWafEvents).toHaveBeenCalled());
    expect(api.listBans).toHaveBeenCalled();
    expect(api.getFleetWafEvents).not.toHaveBeenCalled();
    expect(api.getFleetBans).not.toHaveBeenCalled();
  });

  it('reads the fan-in store for every follower, without a node parameter', async () => {
    render(Security);
    await waitFor(() => expect(nodeFilter()).toBeInTheDocument());

    await fireEvent.change(nodeFilter(), { target: { value: ALL_FOLLOWERS } });
    await waitFor(() => expect(api.getFleetWafEvents).toHaveBeenCalled());
    expect(vi.mocked(api.getFleetWafEvents).mock.calls[0][0]).not.toHaveProperty('node');
  });

  it('reads one follower by id', async () => {
    render(Security);
    await waitFor(() => expect(screen.getByRole('option', { name: 'edge-a' })).toBeInTheDocument());

    await fireEvent.change(nodeFilter(), { target: { value: 'id-a' } });
    await waitFor(() =>
      expect(api.getFleetWafEvents).toHaveBeenCalledWith(expect.objectContaining({ node: 'id-a' })),
    );
  });

  it('labels each fanned-in event with its node, and drops Clear Events for them', async () => {
    vi.mocked(api.getWafEvents).mockResolvedValue({
      data: { events: [wafEvent('/own')], total: 1, rule_count: 0 },
    });
    vi.mocked(api.getFleetWafEvents).mockResolvedValue({
      data: { rows: [fanInWafRow(7, 'node-b', '/from-b')], next_cursor: null },
    });
    render(Security);
    await waitFor(() => expect(screen.getByText('Clear Events')).toBeInTheDocument());

    await fireEvent.change(nodeFilter(), { target: { value: ALL_FOLLOWERS } });
    await waitFor(() => expect(screen.getByText('/from-b')).toBeInTheDocument());
    expect(screen.getByText('/from-b').closest('tr')?.querySelector('td')?.textContent).toBe(
      'node-b',
    );
    expect(screen.queryByText('Clear Events')).toBeNull();
  });

  it('reloads the events when the filter changes on the Bans tab', async () => {
    // Events and bans share the filter. A switch made on Bans used to
    // leave the events table holding the previous store's rows, under
    // the new choice's columns and Clear Events.
    vi.mocked(api.getWafEvents).mockResolvedValue({
      data: { events: [wafEvent('/own')], total: 1, rule_count: 0 },
    });
    vi.mocked(api.getFleetWafEvents).mockResolvedValue({
      data: { rows: [fanInWafRow(7, 'id-a', '/from-a')], next_cursor: null },
    });
    render(Security);
    await waitFor(() => expect(screen.getByText('/own')).toBeInTheDocument());

    (screen.getByText('Bans') as HTMLElement).click();
    // The Bans tab mounts its own filter, which loads the roster again.
    await waitFor(() => expect(screen.getByText('No IPs currently banned.')).toBeInTheDocument());
    await waitFor(() => expect(nodeFilter().querySelector('option[value="id-a"]')).not.toBeNull());
    await fireEvent.change(nodeFilter(), { target: { value: 'id-a' } });
    await waitFor(() => expect(api.getFleetBans).toHaveBeenCalledWith('id-a'));

    (screen.getByText('Events') as HTMLElement).click();
    await waitFor(() => expect(screen.getByText('/from-a')).toBeInTheDocument());
    expect(screen.queryByText('/own')).toBeNull();
    expect(screen.queryByText('Clear Events')).toBeNull();
  });

  it("drops this node's events when they land after a follower was picked", async () => {
    let releaseLocal: (value: unknown) => void = () => {};
    vi.mocked(api.getWafEvents).mockImplementationOnce(
      () => new Promise((resolve) => (releaseLocal = resolve)) as never,
    );
    vi.mocked(api.getFleetWafEvents).mockResolvedValue({
      data: { rows: [fanInWafRow(7, 'id-a', '/from-a')], next_cursor: null },
    });
    render(Security);
    await waitFor(() => expect(screen.getByRole('option', { name: 'edge-a' })).toBeInTheDocument());

    await fireEvent.change(nodeFilter(), { target: { value: 'id-a' } });
    await waitFor(() => expect(screen.getByText('/from-a')).toBeInTheDocument());
    releaseLocal({ data: { events: [wafEvent('/own')], total: 1, rule_count: 0 } });
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(screen.queryByText('/own')).toBeNull();
    expect(screen.getByText('/from-a')).toBeInTheDocument();
  });

  it('keeps the audit node selector while the events show this node', async () => {
    // The audit log fans into this node's own store, so its selector
    // does not follow the events filter.
    render(Security);
    (screen.getByText('Audit log') as HTMLElement).click();
    await waitFor(() =>
      expect(screen.getByLabelText('Filter audit by node')).toBeInTheDocument(),
    );
  });
});

describe('Security page, fan-in backup verdict', () => {
  it('reports a verified backup beside the chain it came from', async () => {
    await verifyWith({
      node_id: 'id-a',
      verified: true,
      total_rows: 40,
      backup: { verified: true, total_rows: 1200 },
    });

    const line = screen.getByText(/fan-in backup verified/);
    expect(line).toHaveTextContent('edge-a: fan-in backup verified, 1200 rows');
    expect(line).toHaveAttribute('role', 'status');
  });

  it('reports a broken backup as an alert of its own, the chain staying green', async () => {
    // A tampered backup is a different finding from a tampered chain:
    // the live chain's verdict must not absorb it, and the backup's
    // must name the row it broke at.
    await verifyWith({
      node_id: 'id-a',
      verified: true,
      total_rows: 40,
      backup: {
        verified: false,
        total_rows: 16,
        first_break_id: 17,
        first_break_reason: 'chain_hash_mismatch',
      },
    });

    const line = screen.getByText(/fan-in backup BROKEN/);
    expect(line).toHaveTextContent('edge-a: fan-in backup BROKEN at row 17: chain_hash_mismatch');
    expect(line).toHaveAttribute('role', 'alert');
    expect(screen.queryByText(/fan-in backup verified/)).toBeNull();
    expect(screen.getByText(/edge-a: chain verified, 40 rows/)).toHaveAttribute('role', 'status');
  });

  it('shows no backup line for a node the cap never moved rows from', async () => {
    await verifyWith({ node_id: 'id-a', verified: true, total_rows: 40 });

    expect(screen.queryByText(/fan-in backup/)).toBeNull();
  });
});

function follower(): ClusterStatus {
  return { ...controlPlane(), role: 'follower', control_plane: 'cp.example.com:9444' };
}

function lastToast(): { message: string; type: string } | undefined {
  const all = get(toasts);
  return all[all.length - 1];
}

const aRule = { id: 942100, description: 'SQLi', category: 'sql_injection', severity: 5, enabled: true };

describe('Security page, failures are said, never shown as success (G1)', () => {
  it('puts a rule toggle back and says why when the server refuses it', async () => {
    vi.mocked(api.getWafRules).mockResolvedValue({
      data: { rules: [aRule], total: 1, enabled: 1, categories: [] },
    });
    vi.spyOn(api, 'toggleWafRule').mockResolvedValue({
      error: { code: 'internal_error', message: 'internal error' },
    });
    render(Security);
    (screen.getByText('Rules') as HTMLElement).click();
    const box = (await screen.findByLabelText('Rule 942100 enabled')) as HTMLInputElement;

    await fireEvent.click(box);
    await waitFor(() => expect(lastToast()?.type).toBe('error'));
    expect(box.checked).toBe(true);
    expect(screen.getByText('1/0')).toBeInTheDocument();
  });

  it('reports a refused clear, the 429 of its one-a-minute cap included', async () => {
    vi.mocked(api.getWafEvents).mockResolvedValue({
      data: { events: [wafEvent('/own')], total: 1, rule_count: 0 },
    });
    vi.spyOn(api, 'clearWafEvents').mockResolvedValue({
      error: { code: 'rate_limited', message: 'rate limited (retry after 42s)' },
    });
    render(Security);
    await fireEvent.click(await screen.findByText('Clear Events'));
    await fireEvent.click(screen.getByRole('button', { name: 'Clear' }));

    await waitFor(() => expect(lastToast()?.message).toContain('retry after 42s'));
    expect(lastToast()?.type).toBe('error');
  });

  it('does not announce a custom rule deletion the server refused', async () => {
    vi.mocked(api.listCustomRules).mockResolvedValue({
      data: {
        rules: [{ id: 10001, description: 'probe', category: 'SSRF', severity: 3, pattern: 'x' }],
        total: 1,
        categories: [],
      },
    });
    vi.spyOn(api, 'deleteCustomRule').mockResolvedValue({
      error: { code: 'not_found', message: 'not found: custom rule 10001' },
    });
    render(Security);
    (screen.getByText('Custom Rules') as HTMLElement).click();
    await fireEvent.click(await screen.findByRole('button', { name: /^Delete rule / }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

    await waitFor(() => expect(lastToast()?.type).toBe('error'));
    expect(lastToast()?.message).toContain('Rule not deleted');
  });

  it('says the bans could not be read instead of showing none', async () => {
    vi.mocked(api.listBans).mockResolvedValue({
      error: { code: 'service_unavailable', message: 'bans unreadable' },
    } as never);
    render(Security);
    (screen.getByText('Bans') as HTMLElement).click();

    await waitFor(() => expect(screen.getByText(/Could not read the bans: bans unreadable/)).toBeInTheDocument());
    expect(screen.queryByText('No IPs currently banned.')).toBeNull();
  });

  it('says a WAF read failed instead of showing empty rules', async () => {
    vi.mocked(api.getWafRules).mockResolvedValue({
      error: { code: 'internal_error', message: 'internal error' },
    });
    render(Security);
    await waitFor(() => expect(screen.getByText(/Could not read the WAF rules: internal error/)).toBeInTheDocument());
  });

  it('warns when the blocklist turned on but its list could not be fetched', async () => {
    vi.spyOn(api, 'toggleBlocklist').mockResolvedValue({
      data: { enabled: true, ip_count: 0, load_error: 'failed to fetch blocklist' },
    });
    const reload = vi.spyOn(api, 'reloadBlocklist');
    render(Security);
    (screen.getByRole('button', { name: /IP Blocklist/ }) as HTMLElement).click();
    await fireEvent.click(await screen.findByLabelText('IP blocklist enabled'));

    await waitFor(() => expect(lastToast()?.type).toBe('warning'));
    expect(lastToast()?.message).toContain('failed to fetch blocklist');
    // The server fetched on enable; the page no longer fires a second one.
    expect(reload).not.toHaveBeenCalled();
  });
});

describe('Security page, blocklist source (issue #74)', () => {
  /** Render the page on the blocklist tab, once the status naming `source` has landed. */
  async function openBlocklist(source = DEFAULT_FEED) {
    render(Security);
    (screen.getByRole('button', { name: /IP Blocklist/ }) as HTMLElement).click();
    await screen.findByRole('link', { name: source });
  }

  it('lets a super admin point the blocklist at another source and interval', async () => {
    const update = vi
      .spyOn(api, 'updateSettings')
      .mockResolvedValue({ data: {} as GlobalSettingsResponse });
    await openBlocklist();

    const source = (await screen.findByLabelText('Source URL')) as HTMLInputElement;
    expect(source.value).toBe('');
    expect(source.placeholder).toBe(DEFAULT_FEED);
    expect(screen.getByText(/every node must reach this URL/)).toBeInTheDocument();
    expect(screen.getByText(/An https URL/)).toBeInTheDocument();
    const interval = screen.getByLabelText('Refresh interval (seconds)') as HTMLInputElement;
    await waitFor(() => expect(interval.min).toBe('900'));
    expect(interval.max).toBe('604800');
    expect(screen.getByText(/6 h by default/)).toBeInTheDocument();

    const save = screen.getByRole('button', { name: 'Save source' }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    await fireEvent.input(source, { target: { value: ' https://mirror.example.com/v4.txt ' } });
    await fireEvent.input(interval, { target: { value: '3600' } });
    expect(save.disabled).toBe(false);
    await fireEvent.click(save);

    await waitFor(() =>
      expect(update).toHaveBeenCalledWith({
        ip_blocklist_source_url: 'https://mirror.example.com/v4.txt',
        ip_blocklist_extra_source_urls: [],
        ip_blocklist_refresh_interval_s: 3600,
      }),
    );
    await waitFor(() => expect(lastToast()?.type).toBe('success'));
  });

  it('resets the source to the default feed and the interval to the published default', async () => {
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({
      data: blocklistStatus({ source: 'https://mirror.example.com/v4.txt', refresh_interval_s: 3600 }),
    });
    const update = vi
      .spyOn(api, 'updateSettings')
      .mockResolvedValue({ data: {} as GlobalSettingsResponse });
    await openBlocklist('https://mirror.example.com/v4.txt');

    const source = (await screen.findByLabelText('Source URL')) as HTMLInputElement;
    expect(source.value).toBe('https://mirror.example.com/v4.txt');
    const interval = screen.getByLabelText('Refresh interval (seconds)') as HTMLInputElement;
    await waitFor(() => expect(interval.min).toBe('900'));
    await fireEvent.click(screen.getByRole('button', { name: 'Reset to default' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Save source' }));

    await waitFor(() =>
      expect(update).toHaveBeenCalledWith({
        ip_blocklist_source_url: '',
        ip_blocklist_extra_source_urls: [],
        ip_blocklist_refresh_interval_s: 21600,
      }),
    );
  });

  it('saves the extra sources, one per line, and clears them on reset', async () => {
    const extra = 'https://lists.example.com/v4.txt';
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({
      data: blocklistStatus({ sources: [blocklistSource(DEFAULT_FEED), blocklistSource(extra)] }),
    });
    const update = vi
      .spyOn(api, 'updateSettings')
      .mockResolvedValue({ data: {} as GlobalSettingsResponse });
    await openBlocklist();
    const more = (await screen.findByLabelText('More sources')) as HTMLTextAreaElement;
    expect(more.value).toBe(extra);
    await screen.findByText(/At most 4, one URL per line/);
    await fireEvent.input(more, { target: { value: `${extra}\n\n https://other.example.com/v4.txt \n` } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save source' }));
    await waitFor(() =>
      expect(update).toHaveBeenLastCalledWith(
        expect.objectContaining({
          ip_blocklist_source_url: '',
          ip_blocklist_extra_source_urls: [extra, 'https://other.example.com/v4.txt'],
        }),
      ),
    );
    await fireEvent.click(screen.getByRole('button', { name: 'Reset to default' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Save source' }));
    await waitFor(() =>
      expect(update).toHaveBeenLastCalledWith(
        expect.objectContaining({ ip_blocklist_extra_source_urls: [] }),
      ),
    );
  });

  it('shows the count, the age and the failure of each source', async () => {
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({
      data: blocklistStatus({
        enabled: true,
        ip_count: 1500,
        sources: [
          blocklistSource(DEFAULT_FEED, { ip_count: 1200, last_refreshed_at: new Date().toISOString() }),
          blocklistSource('https://lists.example.com/v4.txt', {
            last_error: { class: 'timeout', message: 'the blocklist source did not answer' },
          }),
        ],
      }),
    });
    await openBlocklist();
    expect(screen.getByText(/1,200 addresses/)).toBeInTheDocument();
    expect(screen.getByText(/never loaded/)).toBeInTheDocument();
    const alerts = screen.getAllByText(/Last fetch failed/);
    expect(alerts).toHaveLength(1);
    expect(alerts[0].textContent).toContain('(timeout)');
    expect(alerts[0].textContent).not.toContain('The list in place stays');
  });

  it('says so when a reload left some sources out', async () => {
    vi.spyOn(api, 'reloadBlocklist').mockResolvedValue({
      data: { reloaded: true, ip_count: 10, source: DEFAULT_FEED, failed_sources: 1 },
    });
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({ data: blocklistStatus({ enabled: true }) });
    await openBlocklist();
    await fireEvent.click(screen.getByRole('button', { name: 'Reload Now' }));
    await waitFor(() => expect(lastToast()?.type).toBe('warning'));
    expect(lastToast()?.message).toContain('1 source');
  });

  it('says why a source was refused and keeps what was typed', async () => {
    vi.spyOn(api, 'updateSettings').mockResolvedValue({
      error: { code: 'bad_request', message: 'ip_blocklist_source_url must be http or https' },
    });
    await openBlocklist();
    const source = (await screen.findByLabelText('Source URL')) as HTMLInputElement;
    await fireEvent.input(source, { target: { value: 'ftp://mirror.example.com/v4.txt' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save source' }));

    await waitFor(() => expect(lastToast()?.type).toBe('error'));
    expect(lastToast()?.message).toContain('must be http or https');
    expect(source.value).toBe('ftp://mirror.example.com/v4.txt');
  });

  it('shows the source read-only to an operator', async () => {
    auth.set({ status: 'authenticated', username: 'ops', role: 'operator' });
    const schema = vi.mocked(api.getSettingsSchema);
    await openBlocklist();
    expect(screen.getByText('(default)')).toBeInTheDocument();
    expect(screen.queryByLabelText('Source URL')).toBeNull();
    expect(schema).not.toHaveBeenCalled();
  });

  it('shows the class and the sentence of the last failed fetch', async () => {
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({
      data: blocklistStatus({
        enabled: true,
        ip_count: 12,
        last_refreshed_at: new Date().toISOString(),
        last_error: { class: 'too_large', message: 'the blocklist source is larger than the cap' },
      }),
    });
    await openBlocklist();
    const alert = await screen.findByText(/Last fetch failed \(too_large\)/);
    expect(alert.textContent).toContain('the blocklist source is larger than the cap');
    expect(alert.textContent).toContain('The list in place stays');
  });

  it('says a stored source is withheld from a Viewer rather than showing a blank link', async () => {
    auth.set({ status: 'authenticated', username: 'view', role: 'viewer' });
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({ data: blocklistStatus({ source: null }) });
    render(Security);
    (screen.getByRole('button', { name: /IP Blocklist/ }) as HTMLElement).click();
    expect(await screen.findByText(/a configured source, shown to operators/)).toBeInTheDocument();
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.queryByLabelText('Source URL')).toBeNull();
  });

  it('flags a plaintext source, and tells the operator the URL is not a place for a secret', async () => {
    const mirror = 'http://mirror.example.com/v4.txt';
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({
      data: blocklistStatus({ source: mirror, source_plaintext: true }),
    });
    await openBlocklist(mirror);
    expect(screen.getByText(/fetched over plaintext HTTP/)).toBeInTheDocument();
    expect(screen.getByText(/not a place for a secret/)).toBeInTheDocument();
  });

  it('counts the listed addresses the node never blocks, and only when there are some', async () => {
    vi.mocked(api.getBlocklistStatus).mockResolvedValue({
      data: blocklistStatus({ enabled: true, ip_count: 1200, excluded_count: 3 }),
    });
    await openBlocklist();
    expect(screen.getByText('Listed but never blocked')).toBeInTheDocument();
    expect(screen.getByText('3')).toBeInTheDocument();
  });

  it('offers no source form on a follower outside break-glass, where the server answers 409', async () => {
    clusterStatus.set({ ...controlPlane(), role: 'follower', control_plane: 'cp.example.com:9444' });
    await openBlocklist();
    expect(screen.queryByLabelText('Source URL')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Reload Now' })).toBeNull();
    expect((screen.getByLabelText('IP blocklist enabled') as HTMLInputElement).disabled).toBe(true);
  });
});

describe('Security page, categories come from the server (G6)', () => {
  it('offers every category the server publishes, in the filter and in the custom rule form', async () => {
    render(Security);
    const filter = (await screen.findByLabelText('Filter by category:')) as HTMLSelectElement;
    await waitFor(() =>
      expect(Array.from(filter.options).map((o) => o.value)).toEqual(['', 'sql_injection', 'SSRF', 'ip_blocklist']),
    );

    (screen.getByText('Custom Rules') as HTMLElement).click();
    await fireEvent.click(await screen.findByRole('button', { name: '+ New Rule' }));
    const category = screen.getByLabelText('Category') as HTMLSelectElement;
    expect(Array.from(category.options).map((o) => o.value)).toEqual(['sql_injection', 'SSRF', 'XXE']);
    expect(Array.from(category.options).map((o) => o.textContent)).toContain('XXE');
  });
});

describe('Security page, custom rule form checks (X-6)', () => {
  async function openForm(storedRuleText?: string): Promise<void> {
    render(Security);
    (screen.getByText('Custom Rules') as HTMLElement).click();
    if (storedRuleText) await screen.findByText(storedRuleText);
    await fireEvent.click(await screen.findByRole('button', { name: '+ New Rule' }));
    await fireEvent.input(screen.getByLabelText(/^Description/), { target: { value: 'probe' } });
    await fireEvent.input(screen.getByLabelText(/^Regex Pattern/), { target: { value: '(?i)probe' } });
  }

  it('refuses a severity off the built-in scale before any call', async () => {
    const create = vi.spyOn(api, 'createCustomRule');
    await openForm();
    for (const severity of ['0', '6']) {
      await fireEvent.input(screen.getByLabelText(/^Severity/), { target: { value: severity } });
      await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
      expect(await screen.findByText(/Severity must be a whole number from 1 to 5/)).toBeInTheDocument();
    }
    expect(create).not.toHaveBeenCalled();
  });

  it('refuses the id of a built-in rule before any call', async () => {
    vi.mocked(api.getWafRules).mockResolvedValue({
      data: {
        rules: [{ id: 942100, description: 'SQLi', category: 'sql_injection', severity: 5, enabled: true }],
        total: 1,
        enabled: 1,
        categories: ['sql_injection'],
      },
    });
    const create = vi.spyOn(api, 'createCustomRule');
    await openForm();
    await fireEvent.input(screen.getByLabelText('Rule ID'), { target: { value: '942100' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText(/942100 is a built-in rule/)).toBeInTheDocument();
    expect(create).not.toHaveBeenCalled();
  });

  it('offers an id past the highest custom one, so a deleted gap is not reused', async () => {
    vi.mocked(api.listCustomRules).mockResolvedValue({
      data: {
        rules: [{ id: 10001, description: 'stored probe', category: 'SSRF', severity: 3, pattern: 'x' }],
        total: 1,
        categories: ['SSRF'],
      },
    });
    await openForm('stored probe');
    expect((screen.getByLabelText('Rule ID') as HTMLInputElement).value).toBe('10002');
  });

  it('shows the API refusal in the form', async () => {
    vi.spyOn(api, 'createCustomRule').mockResolvedValue({
      error: { code: 'bad_request', message: 'invalid pattern: repetition operator missing expression' },
    });
    await openForm();
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText(/repetition operator missing expression/)).toBeInTheDocument();
  });
});

describe('Security page, fleet ban bound (X-7)', () => {
  it('keeps the fleet ban button disabled past the API ceiling', async () => {
    render(Security);
    (screen.getByText('Bans') as HTMLElement).click();
    await fireEvent.input(await screen.findByLabelText('Ban across the fleet'), {
      target: { value: '192.0.2.99' },
    });
    const minutes = screen.getByLabelText('for (minutes)');
    const submit = screen.getByRole('button', { name: 'Ban on every node' }) as HTMLButtonElement;
    await fireEvent.input(minutes, { target: { value: String(FLEET_BAN_MAX_MINUTES) } });
    expect(submit.disabled).toBe(false);
    await fireEvent.input(minutes, { target: { value: String(FLEET_BAN_MAX_MINUTES + 1) } });
    expect(submit.disabled).toBe(true);
    await fireEvent.input(minutes, { target: { value: '' } });
    expect(submit.disabled).toBe(true);
  });
});

describe('Security page, audit tab floors (M4)', () => {
  it('hides the tab from a Viewer, whom the server answers 403', async () => {
    auth.set({ status: 'authenticated', username: 'v', role: 'viewer' });
    render(Security);
    await waitFor(() => expect(api.getWafEvents).toHaveBeenCalled());
    expect(screen.queryByText('Audit log')).toBeNull();
  });

  it("reads an Operator's own chain on a control plane and offers nothing else", async () => {
    auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
    render(Security);
    (screen.getByText('Audit log') as HTMLElement).click();

    await waitFor(() => expect(api.listAudit).toHaveBeenCalled());
    expect(vi.mocked(api.listAudit).mock.calls[0][0]).toMatchObject({ node: '' });
    expect(screen.queryByLabelText('Filter audit by node')).toBeNull();
    expect(screen.getByTestId('audit-local-only')).toBeInTheDocument();
  });

  it('offers a SuperAdmin every chain', async () => {
    render(Security);
    (screen.getByText('Audit log') as HTMLElement).click();
    const select = (await screen.findByLabelText('Filter audit by node')) as HTMLSelectElement;
    expect(select.options.length).toBeGreaterThan(1);
  });
});

describe('Security page, bans (L3, G5 and the fleet view)', () => {
  const localBan = {
    ip: '192.0.2.10',
    banned_seconds_ago: 5,
    remaining_seconds: 300,
    reason: 'waf_critical_rule' as const,
  };

  it('describes every source of a ban, not rate limits for an hour', async () => {
    render(Security);
    (screen.getByText('Bans') as HTMLElement).click();
    await waitFor(() => expect(screen.getByText(/WAF auto-ban/)).toBeInTheDocument());
    expect(screen.queryByText(/expire after 1 hour/)).toBeNull();
  });

  it('offers Unban on a follower, where the server serves it', async () => {
    auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
    clusterStatus.set(follower());
    vi.mocked(api.listBans).mockResolvedValue({ data: { bans: [localBan], total: 1 } } as never);
    render(Security);
    (screen.getByText('Bans') as HTMLElement).click();
    expect(await screen.findByRole('button', { name: /^Unban / })).toBeInTheDocument();
  });

  it('unbans after a confirmation and reads the bans again', async () => {
    vi.mocked(api.listBans).mockResolvedValue({ data: { bans: [localBan], total: 1 } } as never);
    const unban = vi.spyOn(api, 'deleteBan').mockResolvedValue({ data: { unbanned: true, ip: localBan.ip } });
    render(Security);
    (screen.getByText('Bans') as HTMLElement).click();
    await fireEvent.click(await screen.findByRole('button', { name: /^Unban / }));
    const reads = vi.mocked(api.listBans).mock.calls.length;
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Unban' }));

    expect(unban).toHaveBeenCalledWith(localBan.ip);
    await waitFor(() => expect(vi.mocked(api.listBans).mock.calls.length).toBeGreaterThan(reads));
    expect(lastToast()?.message).toContain('unbanned');
  });

  it('bans across the fleet after a confirmation and says which nodes it missed', async () => {
    const ban = vi.spyOn(api, 'banAcrossFleet').mockResolvedValue({
      data: { applied: ['cp'], unreachable: ['id-a'] },
    });
    render(Security);
    (screen.getByText('Bans') as HTMLElement).click();
    await fireEvent.input(await screen.findByLabelText('Ban across the fleet'), {
      target: { value: '192.0.2.99' },
    });
    await fireEvent.input(screen.getByLabelText('for (minutes)'), { target: { value: '30' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Ban on every node' }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Ban' }));

    await waitFor(() => expect(ban).toHaveBeenCalledWith({ client_ip: '192.0.2.99', duration_s: 1800 }));
    await waitFor(() => expect(lastToast()?.type).toBe('warning'));
    expect(lastToast()?.message).toContain('edge-a');
  });

  it('offers no fleet ban to an Operator, nor on a follower', async () => {
    auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
    render(Security);
    (screen.getByText('Bans') as HTMLElement).click();
    await waitFor(() => expect(screen.getByText(/WAF auto-ban/)).toBeInTheDocument());
    expect(screen.queryByLabelText('Ban across the fleet')).toBeNull();
  });

  it('names the nodes of fanned-in bans, labels their reasons, and counts them on the tab', async () => {
    vi.mocked(api.getFleetBans).mockResolvedValue({
      data: [
        { node_id: 'id-a', client_ip: '192.0.2.20', remaining_s: 60, reason: 'manual', observed_at: '2026-11-20T10:00:00Z' },
      ],
    });
    vi.mocked(api.listBans).mockResolvedValue({ data: { bans: [localBan, { ...localBan, ip: '192.0.2.11' }], total: 2 } } as never);
    render(Security);
    (screen.getByText('Bans') as HTMLElement).click();
    // The Bans tab mounts its own filter: wait for the tab before taking it.
    await screen.findByText(localBan.ip);
    const nodeFilter = screen.getByLabelText('Filter by node') as HTMLSelectElement;
    await waitFor(() => expect(nodeFilter.querySelector('option[value="id-a"]')).not.toBeNull());
    await fireEvent.change(nodeFilter, { target: { value: 'id-a' } });

    const row = (await screen.findByText('192.0.2.20')).closest('tr') as HTMLElement;
    expect(within(row).getByText('edge-a')).toBeInTheDocument();
    expect(within(row).getByText('Manual')).toBeInTheDocument();
    expect(screen.getByTestId('bans-badge')).toHaveTextContent('1');
  });
});

