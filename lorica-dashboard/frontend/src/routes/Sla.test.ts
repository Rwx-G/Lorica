import { render, screen, fireEvent, waitFor } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api, type SlaSummary } from '../lib/api';
import { auth } from '../lib/auth';
import { clusterStatus, type ClusterNodeResponse, type ClusterStatus } from '../lib/cluster';
import { routeSlaHref } from '../lib/route-links';
import { hash } from '../lib/router';
import { toasts } from '../lib/toast';
import Sla from './Sla.svelte';

const ROUTE_ID = 'route-1';

function controlPlane(): ClusterStatus {
  return {
    role: 'control_plane',
    build_version: '1.11.0',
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

function follower(id: string, name: string): ClusterNodeResponse {
  return {
    node_id: id,
    name,
    status: 'active',
    version: '1.11.0',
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

function summary(window: string): SlaSummary {
  return {
    route_id: ROUTE_ID,
    window,
    total_requests: 1000,
    successful_requests: 999,
    sla_pct: 99.9,
    avg_latency_ms: 12,
    p50_latency_ms: 10,
    p95_latency_ms: 30,
    p99_latency_ms: 50,
    target_pct: 99.9,
    meets_target: true,
  };
}

/** Every route-detail action that acts on this node's store. */
const THIS_NODE_ACTIONS = ['Configure', 'Export CSV', 'Export JSON', 'Clear SLA'];

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(controlPlane());
  vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [follower('node-b', 'edge-b')] });
  vi.spyOn(api, 'listRoutes').mockResolvedValue({ data: { routes: [] } });
  vi.spyOn(api, 'getSlaOverview').mockResolvedValue({ data: [summary('24h')] });
  vi.spyOn(api, 'getRouteSla').mockResolvedValue({ data: [summary('24h')] });
  vi.spyOn(api, 'getRouteSlaActive').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'getRouteSlaBuckets').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'getSlaConfig').mockResolvedValue({
    data: {
      route_id: ROUTE_ID,
      target_pct: 99.9,
      max_latency_ms: 500,
      success_status_min: 200,
      success_status_max: 399,
      created_at: '2026-11-18T10:00:00Z',
      updated_at: '2026-11-18T10:00:00Z',
    },
  });
  vi.spyOn(api, 'getStreamSlaOverview').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'getStreamStatus').mockResolvedValue({ data: { streams: [] } });
});

afterEach(() => {
  clusterStatus.set(null);
  auth.set({ status: 'unauthenticated' });
});

describe('Sla page', () => {
  it("offers no action on this node's store while a follower is picked", async () => {
    render(Sla);
    const card = (await screen.findByText(ROUTE_ID)).closest('button') as HTMLElement;
    await fireEvent.click(card);
    for (const name of THIS_NODE_ACTIONS) {
      expect(await screen.findByRole('button', { name })).toBeInTheDocument();
    }

    await screen.findByRole('option', { name: 'edge-b' });
    await fireEvent.change(screen.getByRole('combobox', { name: 'Filter by node' }), {
      target: { value: 'node-b' },
    });
    await waitFor(() => expect(api.getRouteSla).toHaveBeenCalledWith(ROUTE_ID, 'node-b'));
    await screen.findByText('Passive SLA (Real Traffic)');
    for (const name of THIS_NODE_ACTIONS) {
      expect(screen.queryByRole('button', { name })).toBeNull();
    }
  });

  it("keeps this node's figures when the previous node's answer lands last", async () => {
    // A node switch re-reads the overview while an earlier read may
    // still be in flight; the late one must not overwrite the new
    // node's figures.
    let releaseFirst: (value: { data: SlaSummary[] }) => void = () => {};
    vi.mocked(api.getSlaOverview)
      .mockImplementationOnce(() => new Promise((resolve) => (releaseFirst = resolve)))
      .mockResolvedValue({ data: [{ ...summary('24h'), sla_pct: 42 }] });
    render(Sla);

    await screen.findByRole('option', { name: 'edge-b' });
    await fireEvent.change(screen.getByRole('combobox', { name: 'Filter by node' }), {
      target: { value: 'node-b' },
    });
    await screen.findByText('42.00%');

    releaseFirst({ data: [{ ...summary('24h'), sla_pct: 11 }] });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.getByText('42.00%')).toBeInTheDocument();
    expect(screen.queryByText('11.00%')).toBeNull();
  });

  it('reads the picked follower, and this node again once the session can no longer read fleet', async () => {
    render(Sla);
    const card = (await screen.findByText(ROUTE_ID)).closest('button') as HTMLElement;
    await fireEvent.click(card);
    await screen.findByRole('option', { name: 'edge-b' });
    await fireEvent.change(screen.getByRole('combobox', { name: 'Filter by node' }), {
      target: { value: 'node-b' },
    });
    await waitFor(() => expect(api.getRouteSla).toHaveBeenLastCalledWith(ROUTE_ID, 'node-b'));
    expect(api.getStreamSlaOverview).toHaveBeenLastCalledWith('node-b');

    // The filter goes with `canReadFleet`; the follower choice must go
    // too, and the figures on screen with it.
    auth.set({ status: 'authenticated', username: 'user01', role: 'viewer' });
    await waitFor(() => expect(api.getRouteSla).toHaveBeenLastCalledWith(ROUTE_ID, undefined));
    expect(api.getSlaOverview).toHaveBeenLastCalledWith(undefined);
    expect(api.getStreamSlaOverview).toHaveBeenLastCalledWith(undefined);
    expect(screen.queryByRole('combobox', { name: 'Filter by node' })).toBeNull();
  });
});

describe('Sla page opened from a link', () => {
  afterEach(() => {
    hash.set('/');
  });

  it('opens on the route a Routes page link names, its figures read', async () => {
    hash.set(routeSlaHref(ROUTE_ID).slice(1));
    render(Sla);
    expect(await screen.findByText('Passive SLA (Real Traffic)')).toBeInTheDocument();
    expect(api.getRouteSla).toHaveBeenCalledWith(ROUTE_ID, undefined);
    expect(screen.getByRole('button', { name: /^route-1/ })).toHaveClass('selected');
  });

  it('opens on no route when the link names none', async () => {
    hash.set('/sla');
    render(Sla);
    await screen.findByText(ROUTE_ID);
    expect(api.getRouteSla).not.toHaveBeenCalled();
    expect(screen.queryByText('Passive SLA (Real Traffic)')).toBeNull();
  });
});

describe('Sla page refresh and errors', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('refreshes in place, without taking the stream section and its dialog off screen', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    render(Sla);
    const section = await screen.findByRole('heading', { name: 'Streams' });
    const overviewReads = vi.mocked(api.getSlaOverview).mock.calls.length;

    await vi.advanceTimersByTimeAsync(30_000);
    await waitFor(() => expect(vi.mocked(api.getSlaOverview).mock.calls.length).toBeGreaterThan(overviewReads));
    expect(screen.queryByText('Loading SLA data...')).toBeNull();
    expect(screen.getByRole('heading', { name: 'Streams' })).toBe(section);
  });

  it("says a failed overview read failed and drops the previous node's figures", async () => {
    vi.mocked(api.getSlaOverview)
      .mockResolvedValueOnce({ data: [{ ...summary('24h'), sla_pct: 42 }] })
      .mockResolvedValue({ error: { code: 'conflict', message: 'node node-b: no session', status: 409 } });
    render(Sla);
    await screen.findByText('42.00%');

    await screen.findByRole('option', { name: 'edge-b' });
    await fireEvent.change(screen.getByRole('combobox', { name: 'Filter by node' }), {
      target: { value: 'node-b' },
    });
    expect(await screen.findByText('node node-b: no session')).toBeInTheDocument();
    expect(screen.queryByText('42.00%')).toBeNull();
  });

  it("empties a route's figures when its read fails rather than keep the last ones", async () => {
    vi.mocked(api.getRouteSla)
      .mockResolvedValueOnce({ data: [summary('24h')] })
      .mockResolvedValue({ error: { code: 'conflict', message: 'node node-b: refused', status: 409 } });
    render(Sla);
    const card = (await screen.findByText(ROUTE_ID)).closest('button') as HTMLElement;
    await fireEvent.click(card);
    expect(await screen.findByText('1,000')).toBeInTheDocument();

    await screen.findByRole('option', { name: 'edge-b' });
    await fireEvent.change(screen.getByRole('combobox', { name: 'Filter by node' }), {
      target: { value: 'node-b' },
    });
    expect(await screen.findByText('node node-b: refused')).toBeInTheDocument();
    expect(screen.queryByText('1,000')).toBeNull();
    expect(screen.getByText('No passive SLA data.')).toBeInTheDocument();
  });

  it('says there is no data when every window is empty, and leaves its cells uncoloured', async () => {
    vi.mocked(api.getRouteSla).mockResolvedValue({
      data: ['1h', '24h', '7d', '30d'].map((w) => ({ ...summary(w), total_requests: 0, successful_requests: 0, sla_pct: 0 })),
    });
    vi.mocked(api.getRouteSlaActive).mockResolvedValue({
      data: ['1h', '24h'].map((w) => ({ ...summary(w), total_requests: 0, successful_requests: 0, sla_pct: 0 })),
    });
    render(Sla);
    const card = (await screen.findByText(ROUTE_ID)).closest('button') as HTMLElement;
    await fireEvent.click(card);
    expect(await screen.findByText('No passive SLA data.')).toBeInTheDocument();
    expect(screen.getByText(/No probe results yet/)).toBeInTheDocument();
  });

  it('keeps the dialog open with the reason when the configuration is refused', async () => {
    vi.spyOn(api, 'updateSlaConfig').mockResolvedValue({
      error: { code: 'bad_request', message: 'success_status_min must not exceed success_status_max', status: 400 },
    });
    render(Sla);
    const card = (await screen.findByText(ROUTE_ID)).closest('button') as HTMLElement;
    await fireEvent.click(card);
    await fireEvent.click(await screen.findByRole('button', { name: 'Configure' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    expect(await screen.findByText('success_status_min must not exceed success_status_max')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'SLA Configuration' })).toBeInTheDocument();
  });

  it('says why an export was refused instead of saving the error as the file', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error: { code: 'not_found', message: 'route route-1' } }), { status: 404 }),
    );
    vi.stubGlobal('fetch', fetchMock);
    render(Sla);
    const card = (await screen.findByText(ROUTE_ID)).closest('button') as HTMLElement;
    await fireEvent.click(card);
    await fireEvent.click(await screen.findByRole('button', { name: 'Export CSV' }));

    await waitFor(() =>
      expect(get(toasts).map((t) => t.message)).toContain('Export failed: route route-1'),
    );
    vi.unstubAllGlobals();
  });
});
