import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { auth } from '../lib/auth';
import {
  api,
  type LoadTestConfigResponse,
  type LoadTestProgress,
  type RouteResponse,
} from '../lib/api';
import { LOAD_TEST_METHODS } from '../lib/bench-limits.generated';
import { toasts } from '../lib/toast';
import LoadTest from './LoadTest.svelte';

class FakeWebSocket {
  static instances: FakeWebSocket[] = [];
  onmessage: ((event: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;

  constructor(public url: string) {
    FakeWebSocket.instances.push(this);
  }

  close() {}

  /** Deliver `message` as the server would. */
  send(message: unknown) {
    this.onmessage?.({ data: JSON.stringify(message) });
  }
}

/** A route as the page reads it: only the fields it uses. */
function route(overrides: Partial<RouteResponse> = {}): RouteResponse {
  return {
    id: 'route-1',
    hostname: 'shop.example.com',
    path_prefix: '/',
    enabled: true,
    certificate_id: null,
    force_https: false,
    ...overrides,
  } as RouteResponse;
}

function config(overrides: Partial<LoadTestConfigResponse> = {}): LoadTestConfigResponse {
  return {
    id: 'lt-1',
    name: 'Nightly',
    target_url: 'http://shop.example.com:8080/healthz',
    method: 'GET',
    headers: {},
    body: null,
    concurrency: 2,
    requests_per_second: 10,
    duration_s: 30,
    error_threshold_pct: 10,
    schedule_cron: null,
    enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

function progress(overrides: Partial<LoadTestProgress> = {}): LoadTestProgress {
  return {
    config_id: 'lt-1',
    config_name: 'Nightly',
    total_requests: 40,
    successful_requests: 40,
    failed_requests: 0,
    current_rps: 10,
    avg_latency_ms: 3,
    error_rate_pct: 0,
    elapsed_s: 4,
    active: true,
    aborted: false,
    abort_reason: null,
    ...overrides,
  };
}

function toastMessages(): string[] {
  return get(toasts).map((toast) => toast.message);
}

function socket(): FakeWebSocket {
  const last = FakeWebSocket.instances[FakeWebSocket.instances.length - 1];
  if (!last) throw new Error('the page opened no WebSocket');
  return last;
}

const prefixed = route({ id: 'route-2', hostname: 'shop.example.com', path_prefix: '/shop/' });

beforeEach(() => {
  vi.restoreAllMocks();
  toasts.set([]);
  FakeWebSocket.instances = [];
  vi.stubGlobal('WebSocket', FakeWebSocket);
  vi.spyOn(api, 'listRoutes').mockResolvedValue({ data: { routes: [route(), prefixed] } });
  vi.spyOn(api, 'getSystem').mockResolvedValue({ data: { proxy: { http_port: 8080, https_port: 8443 } } } as never);
  vi.spyOn(api, 'getLoadTestResults').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'compareLoadTestResults').mockResolvedValue({ error: { code: 'not_found', message: 'no results' } });
  auth.set({ status: 'authenticated', username: 'someone', role: 'operator' });
});

afterEach(() => {
  vi.unstubAllGlobals();
  auth.set({ status: 'unauthenticated' });
});

async function openEdit(stored: LoadTestConfigResponse): Promise<void> {
  vi.spyOn(api, 'listLoadTestConfigs').mockResolvedValue({ data: [stored] });
  render(LoadTest);
  await fireEvent.click(await screen.findByRole('button', { name: 'Edit Nightly' }));
}

describe('Load Testing page: the form', () => {
  it('clears a schedule emptied on edit instead of leaving it out', async () => {
    const update = vi.spyOn(api, 'updateLoadTestConfig').mockResolvedValue({ data: config() });
    await openEdit(config({ schedule_cron: '0 3 * * *' }));
    await fireEvent.input(screen.getByLabelText(/^Schedule/), { target: { value: '' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).toHaveBeenCalledTimes(1);
    expect(update.mock.calls[0][1].schedule_cron).toBe('');
  });

  it('leaves the stored headers alone on edit', async () => {
    const update = vi.spyOn(api, 'updateLoadTestConfig').mockResolvedValue({ data: config() });
    await openEdit(config({ headers: { Authorization: 'Bearer <TOKEN>' } }));
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'Nightly renamed' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).toHaveBeenCalledTimes(1);
    expect(update.mock.calls[0][1]).not.toHaveProperty('headers');
  });

  it('pauses the schedule through the enabled box, and sends it only when changed', async () => {
    const update = vi.spyOn(api, 'updateLoadTestConfig').mockResolvedValue({ data: config() });
    await openEdit(config({ schedule_cron: '0 3 * * *' }));
    const enabled = screen.getByLabelText('Enable scheduled runs') as HTMLInputElement;
    expect(enabled.checked).toBe(true);
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update.mock.calls[0][1]).not.toHaveProperty('enabled');
    await fireEvent.click(await screen.findByRole('button', { name: 'Edit Nightly' }));
    await fireEvent.click(screen.getByLabelText('Enable scheduled runs'));
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update.mock.calls[1][1].enabled).toBe(false);
  });

  it('shows a paused schedule as paused', async () => {
    vi.spyOn(api, 'listLoadTestConfigs').mockResolvedValue({
      data: [config({ schedule_cron: '0 3 * * *', enabled: false })],
    });
    render(LoadTest);
    expect(await screen.findByText('0 3 * * * (UTC), paused')).toBeInTheDocument();
  });

  it('targets the path under the route prefix, and reads it back on edit', async () => {
    const create = vi.spyOn(api, 'createLoadTestConfig').mockResolvedValue({ data: config() });
    vi.spyOn(api, 'listLoadTestConfigs').mockResolvedValue({ data: [] });
    render(LoadTest);
    await fireEvent.click(await screen.findByRole('button', { name: '+ New Test Config' }));
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'Shop' } });
    await fireEvent.change(screen.getByLabelText(/^Route/), { target: { value: 'route-2' } });
    await fireEvent.input(screen.getByLabelText('Path'), { target: { value: '/health' } });
    expect(screen.getByTestId('loadtest-target')).toHaveTextContent('http://shop.example.com:8080/shop/health');
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create.mock.calls[0][0].target_url).toBe('http://shop.example.com:8080/shop/health');
  });

  it('loads a prefixed target back as its route and the path below the prefix', async () => {
    await openEdit(config({ target_url: 'http://shop.example.com:8080/shop/health' }));
    expect((screen.getByLabelText(/^Route/) as HTMLSelectElement).value).toBe('route-2');
    expect((screen.getByLabelText('Path') as HTMLInputElement).value).toBe('/health');
  });

  it('offers the methods the server accepts and says the schedule runs in UTC', async () => {
    vi.spyOn(api, 'listLoadTestConfigs').mockResolvedValue({ data: [config({ schedule_cron: '*/15 * * * *' })] });
    render(LoadTest);
    expect(await screen.findByText('*/15 * * * * (UTC)')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: '+ New Test Config' }));
    const options = Array.from((screen.getByLabelText('Method') as HTMLSelectElement).options).map((o) => o.value);
    expect(options).toEqual([...LOAD_TEST_METHODS]);
    expect(screen.getByLabelText(/^Schedule/).closest('.form-group')).toHaveTextContent('UTC');
  });
});

describe('Load Testing page: a run', () => {
  beforeEach(() => {
    vi.spyOn(api, 'listLoadTestConfigs').mockResolvedValue({ data: [config()] });
  });

  it('keeps an aborted run on screen until it ends, then shows its result', async () => {
    render(LoadTest);
    await screen.findByText('Nightly');
    socket().send(progress({ aborted: true, abort_reason: 'user requested abort' }));
    expect(await screen.findByText(/Aborting: Nightly/)).toBeInTheDocument();
    expect(screen.getByText(/Aborted: user requested abort/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Run / })).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Abort' })).toBeNull();

    socket().send({ active: false });
    await waitFor(() => expect(toastMessages()).toContain('Load test Nightly aborted: user requested abort'));
    expect(api.getLoadTestResults).toHaveBeenCalledWith('lt-1');
    expect(screen.queryByText(/Aborting/)).toBeNull();
    expect(screen.getByRole('button', { name: /^Run / })).toBeEnabled();
  });

  it('says an abort, a clone or a delete failed instead of toasting success', async () => {
    vi.spyOn(api, 'abortLoadTest').mockResolvedValue({ error: { code: 'conflict', message: 'no load test is running' } });
    vi.spyOn(api, 'cloneLoadTestConfig').mockResolvedValue({ error: { code: 'not_found', message: 'gone' } });
    vi.spyOn(api, 'deleteLoadTestConfig').mockResolvedValue({ error: { code: 'not_found', message: 'gone' } });
    render(LoadTest);
    await screen.findByText('Nightly');
    socket().send(progress());
    await fireEvent.click(await screen.findByRole('button', { name: 'Abort' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Clone Nightly' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Delete Nightly' }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
    await waitFor(() =>
      expect(toastMessages()).toEqual([
        'Abort failed: no load test is running',
        'Test config not cloned: gone',
        'Test config not deleted: gone',
      ]),
    );
  });

  it('shows results that failed to load as an error, not the previous ones', async () => {
    vi.spyOn(api, 'getLoadTestResults').mockResolvedValue({ error: { code: 'internal', message: 'store locked' } });
    render(LoadTest);
    await fireEvent.click(await screen.findByRole('button', { name: 'Nightly' }));
    expect(await screen.findByText('Results not loaded: store locked')).toBeInTheDocument();
    expect(screen.queryByText('No test runs yet for this configuration.')).toBeNull();
  });
});
