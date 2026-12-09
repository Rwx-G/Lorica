import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { auth } from '../lib/auth';
import { api, type ProbeConfigResponse, type RouteResponse } from '../lib/api';
import { PROBE_INTERVAL_S_MIN, PROBE_METHODS } from '../lib/bench-limits.generated';
import { toasts } from '../lib/toast';
import Probes from './Probes.svelte';

function probe(overrides: Partial<ProbeConfigResponse> = {}): ProbeConfigResponse {
  return {
    id: 'probe-1',
    route_id: 'route-1',
    method: 'GET',
    path: '/healthz',
    expected_status: 200,
    interval_s: 30,
    timeout_ms: 5000,
    enabled: true,
    running: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

/** A route as the page reads it: only the fields it shows. */
const shop = { id: 'route-1', hostname: 'shop.example.com', path_prefix: '/', enabled: true } as RouteResponse;

function toastMessages(): string[] {
  return get(toasts).map((toast) => toast.message);
}

beforeEach(() => {
  vi.restoreAllMocks();
  toasts.set([]);
  vi.spyOn(api, 'listRoutes').mockResolvedValue({ data: { routes: [shop] } });
  auth.set({ status: 'authenticated', username: 'someone', role: 'operator' });
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
});

describe('Probes page', () => {
  it('tells a running probe from one over the cap and a disabled one', async () => {
    vi.spyOn(api, 'listProbes').mockResolvedValue({
      data: [
        probe({ id: 'p-run', path: '/run' }),
        probe({ id: 'p-cap', path: '/cap', running: false }),
        probe({ id: 'p-off', path: '/off', enabled: false, running: false }),
      ],
    });
    render(Probes);
    const row = async (path: string) => (await screen.findByText(path)).closest('tr');
    expect(await row('/run')).toHaveTextContent('Active');
    expect(await row('/cap')).toHaveTextContent('Not running');
    expect(await row('/cap')).not.toHaveTextContent('Active');
    expect(await row('/off')).toHaveTextContent('Disabled');
  });

  it('offers exactly the methods the server accepts', async () => {
    vi.spyOn(api, 'listProbes').mockResolvedValue({ data: [] });
    render(Probes);
    await fireEvent.click(await screen.findByRole('button', { name: '+ New Probe' }));
    const options = Array.from((screen.getByLabelText('Method') as HTMLSelectElement).options).map((o) => o.value);
    expect(options).toEqual([...PROBE_METHODS]);
  });

  it('refuses an interval below the minimum before sending anything', async () => {
    vi.spyOn(api, 'listProbes').mockResolvedValue({ data: [] });
    const create = vi.spyOn(api, 'createProbe');
    render(Probes);
    await fireEvent.click(await screen.findByRole('button', { name: '+ New Probe' }));
    await fireEvent.input(screen.getByLabelText('Interval (s)'), { target: { value: String(PROBE_INTERVAL_S_MIN - 1) } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).not.toHaveBeenCalled();
    expect(screen.getByText(/Interval must be between/)).toBeInTheDocument();
  });

  it('says a delete failed instead of toasting success', async () => {
    vi.spyOn(api, 'listProbes').mockResolvedValue({ data: [probe()] });
    vi.spyOn(api, 'deleteProbe').mockResolvedValue({ error: { code: 'not_found', message: 'probe probe-1' } });
    render(Probes);
    await fireEvent.click(await screen.findByRole('button', { name: 'Delete the probe of shop.example.com/ /healthz' }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(toastMessages()).toContain('Probe not deleted: probe probe-1'));
    expect(toastMessages()).not.toContain('Probe deleted');
  });

  it('shows a history that failed to load as an error, not as an empty history', async () => {
    vi.spyOn(api, 'listProbes').mockResolvedValue({ data: [probe()] });
    vi.spyOn(api, 'probeHistory').mockResolvedValue({ error: { code: 'internal', message: 'store locked' } });
    render(Probes);
    await fireEvent.click(await screen.findByRole('button', { name: 'History of the probe of shop.example.com/ /healthz' }));
    expect(await screen.findByText('History not loaded: store locked')).toBeInTheDocument();
    expect(screen.queryByText('No execution history yet.')).toBeNull();
  });
});

describe('Probes search', () => {
  it('matches the route, the method and the path, ignoring case', async () => {
    vi.spyOn(api, 'listProbes').mockResolvedValue({
      data: [probe({ id: 'p-health', path: '/healthz' }), probe({ id: 'p-ready', path: '/ready', method: 'HEAD' })],
    });
    render(Probes);
    await screen.findByText('/healthz');
    const search = screen.getByRole('textbox', { name: 'Search probes' });
    const paths = () => screen.getAllByRole('row').slice(1).map((row) => row.querySelector('.mono')?.textContent);

    await fireEvent.input(search, { target: { value: 'READY' } });
    expect(paths()).toEqual(['/ready']);
    await fireEvent.input(search, { target: { value: 'head' } });
    expect(paths()).toEqual(['/ready']);
    await fireEvent.input(search, { target: { value: 'shop.example' } });
    expect(paths()).toEqual(['/healthz', '/ready']);
  });
});
