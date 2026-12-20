import { render, screen, fireEvent, within } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { HEALTH_PROBE_MIN_INTERVAL_S } from '../lib/health-probe';

import { auth } from '../lib/auth';
import { api, type BackendResponse, type RouteResponse } from '../lib/api';
import { clusterStatus } from '../lib/cluster';
import {
  EXPECT_MAX_ALTERNATIVES,
  PROBE_TIMEOUT_MS_MAX,
  PROBE_TIMEOUT_MS_MIN,
  SEND_MAX_BYTES,
  TCP_CHECK_TEMPLATES,
  UDP_CHECK_TEMPLATES,
} from '../lib/health-check-templates.generated';
import { BACKEND_WEIGHT_MAX, HEALTH_CHECK_PATH_MAX_BYTES } from '../lib/bench-limits.generated';
import { DRAWN_BYTE, drawnBytesLegend, shownAnswer, shownSend } from '../lib/template-bytes';
import { toasts } from '../lib/toast';
import { get } from 'svelte/store';
import { stream, udpSettings } from '../test-stream-fixtures';
import Backends from './Backends.svelte';

function backend(overrides: Partial<BackendResponse> = {}): BackendResponse {
  return {
    id: 'backend-1',
    address: '10.0.0.10:8080',
    name: 'web-01',
    group_name: '',
    weight: 100,
    health_status: 'healthy',
    lifecycle_state: 'active',
    active_connections: 0,
    health_check_enabled: true,
    health_check_interval_s: 10,
    health_check: { kind: 'tcp_connect' },
    health_check_port: null,
    health_check_path: null,
    tls_upstream: false,
    tls_skip_verify: false,
    tls_sni: null,
    h2_upstream: false,
    ewma_score_us: 0,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

const managedBackend = backend({
  id: 'backend-2',
  address: '10.0.0.11:8080',
  name: 'pr-42-app',
  managed_by: { kind: 'automation', environment: 'pr-42' },
});

beforeEach(() => {
  vi.restoreAllMocks();
  vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends: [backend(), managedBackend] } });
  vi.spyOn(api, 'listRoutes').mockResolvedValue({ data: { routes: [] } });
  vi.spyOn(api, 'listStreams').mockResolvedValue({ data: { streams: [] } });
  auth.set({ status: 'authenticated', username: 'someone', role: 'operator' });
});

afterEach(() => {
  clusterStatus.set(null);
  auth.set({ status: 'unauthenticated' });
});

describe('Backends page: rows the automation API owns (Story 10.4 AC #8)', () => {
  it('badges a managed backend with its environment and not a plain one', async () => {
    render(Backends);
    await screen.findByText('pr-42-app');
    const badge = screen.getByTitle('Managed by the automation API for environment "pr-42"');
    expect(badge).toHaveTextContent('automation');
    expect(badge).toHaveTextContent('pr-42');
    expect(screen.getAllByText('automation')).toHaveLength(1);
  });

  it('disables Edit on a managed backend and leaves a plain one editable', async () => {
    render(Backends);
    const managedEdit = await screen.findByRole('button', { name: 'Edit pr-42-app' });
    expect(managedEdit).toBeDisabled();
    expect(managedEdit).toHaveAttribute(
      'title',
      'Managed by the automation API for environment "pr-42". Update it through the pipeline: the next PUT would overwrite a manual change.',
    );
    expect(screen.getByRole('button', { name: 'Edit web-01' })).toBeEnabled();
  });

  it('disables Delete on a managed backend and names the environment in the hint', async () => {
    render(Backends);
    const del = await screen.findByRole('button', { name: 'Delete pr-42-app' });
    expect(del).toBeDisabled();
    expect(del).toHaveAttribute(
      'title',
      'Managed by the automation API for environment "pr-42". Delete the environment, or update it through the pipeline: a backend removed by hand would be recreated by the next PUT.',
    );
    await fireEvent.click(del);
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.getByRole('button', { name: 'Delete web-01' })).toBeEnabled();
  });

  it('confirms a plain backend delete without mentioning an environment', async () => {
    render(Backends);
    await fireEvent.click(await screen.findByRole('button', { name: 'Delete web-01' }));
    expect(screen.getByRole('dialog')).not.toHaveTextContent('environment');
  });
});

describe('Backends page: the typed health check (Story 12.1 AC #3)', () => {
  async function openCreateForm(): Promise<void> {
    render(Backends);
    await screen.findByText('web-01');
    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '10.0.0.20:8080' } });
  }

  it('creates a backend with a TCP connect check by default, in the typed shape only', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    await openCreateForm();
    expect(screen.queryByLabelText(/^Health Check Path/)).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledTimes(1);
    const body = create.mock.calls[0][0];
    expect(body.health_check).toEqual({ kind: 'tcp_connect' });
    expect(body).not.toHaveProperty('health_check_path');
  });

  it('leaves the interval of a create to the server default unless one is typed', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    await openCreateForm();
    const interval = screen.getByLabelText('Health Check Interval (s)');
    expect(interval).toHaveValue(null);
    expect(interval).toHaveAttribute('placeholder', 'Default (Settings)');
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledTimes(1);
    // What reaches the server is the JSON body, where an undefined field is absent.
    expect(JSON.parse(JSON.stringify(create.mock.calls[0][0]))).not.toHaveProperty('health_check_interval_s');

    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '10.0.0.21:8080' } });
    await fireEvent.input(screen.getByLabelText('Health Check Interval (s)'), { target: { value: '15' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledTimes(2);
    expect(create.mock.calls[1][0].health_check_interval_s).toBe(15);
  });

  it('sends the stored interval back on edit', async () => {
    const slow = backend({ id: 'backend-5', name: 'slow-01', health_check_interval_s: 45 });
    vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends: [slow] } });
    const update = vi.spyOn(api, 'updateBackend').mockResolvedValue({ data: slow });
    render(Backends);
    await fireEvent.click(await screen.findByRole('button', { name: 'Edit slow-01' }));
    expect(screen.getByLabelText('Health Check Interval (s)')).toHaveValue(45);
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update.mock.calls[0][1].health_check_interval_s).toBe(45);
  });

  it('says an emptied interval on edit keeps the current one, and that probes have a floor', async () => {
    // The update leaves an absent interval as stored, so "Default
    // (Settings)" would promise a reset the server does not make.
    const slow = backend({ id: 'backend-5', name: 'slow-01', health_check_interval_s: 45 });
    vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends: [slow] } });
    const update = vi.spyOn(api, 'updateBackend').mockResolvedValue({ data: slow });
    render(Backends);
    await fireEvent.click(await screen.findByRole('button', { name: 'Edit slow-01' }));
    const interval = screen.getByLabelText('Health Check Interval (s)');
    await fireEvent.input(interval, { target: { value: '' } });
    expect(interval).toHaveAttribute('placeholder', 'Current value kept');
    const hint = (interval.parentElement?.textContent ?? '').replace(/\s+/g, ' ');
    expect(hint).toContain('Empty keeps the current interval.');
    expect(hint).toContain(`at most every ${HEALTH_PROBE_MIN_INTERVAL_S} s`);
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(JSON.parse(JSON.stringify(update.mock.calls[0][1]))).not.toHaveProperty('health_check_interval_s');
  });

  it('creates a backend with an HTTP check of the path entered', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    await openCreateForm();
    await fireEvent.change(screen.getByLabelText('Health Check Type'), { target: { value: 'http' } });
    await fireEvent.input(screen.getByLabelText(/^Health Check Path/), { target: { value: '/healthz' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledTimes(1);
    const body = create.mock.calls[0][0];
    expect(body.health_check).toEqual({ kind: 'http', path: '/healthz' });
    expect(body).not.toHaveProperty('health_check_path');
  });

  it('refuses an HTTP check without a path before sending anything', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    await openCreateForm();
    await fireEvent.change(screen.getByLabelText('Health Check Type'), { target: { value: 'http' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).not.toHaveBeenCalled();
    expect(screen.getByText('An HTTP health check needs a path (e.g. /healthz)')).toBeInTheDocument();
  });

  it('refuses a path past the bound the API publishes, or one the probe cannot send', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    await openCreateForm();
    await fireEvent.change(screen.getByLabelText('Health Check Type'), { target: { value: 'http' } });
    const path = screen.getByLabelText(/^Health Check Path/);
    await fireEvent.input(path, { target: { value: '/' + 'a'.repeat(HEALTH_CHECK_PATH_MAX_BYTES) } });
    expect(screen.getByText(`must be <= ${HEALTH_CHECK_PATH_MAX_BYTES} bytes`)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).not.toHaveBeenCalled();
    await fireEvent.input(path, { target: { value: 'healthz' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).not.toHaveBeenCalled();
    expect(screen.getByText("Health check path must start with '/'")).toBeInTheDocument();
  });

  it('edits a backend whose row only a legacy path described, and sends it back typed', async () => {
    // A row 1.10.6 wrote carries no typed definition; the API answers
    // it reconciled from the path, the deprecated field beside it.
    const legacy = backend({
      id: 'backend-3',
      name: 'legacy-01',
      health_check: { kind: 'http', path: '/legacy?deep=1' },
      health_check_path: '/legacy?deep=1',
    });
    vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends: [legacy] } });
    const update = vi.spyOn(api, 'updateBackend').mockResolvedValue({ data: legacy });
    render(Backends);
    await screen.findByText('HTTP /legacy?deep=1');
    await fireEvent.click(screen.getByRole('button', { name: 'Edit legacy-01' }));
    expect(screen.getByLabelText('Health Check Type')).toHaveValue('http');
    expect(screen.getByLabelText(/^Health Check Path/)).toHaveValue('/legacy?deep=1');

    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).toHaveBeenCalledTimes(1);
    const [id, body] = update.mock.calls[0];
    expect(id).toBe('backend-3');
    expect(body.health_check).toEqual({ kind: 'http', path: '/legacy?deep=1' });
    expect(body).not.toHaveProperty('health_check_path');
  });

  it('switches an HTTP check to a TCP connect on edit', async () => {
    const http = backend({
      id: 'backend-4',
      name: 'http-01',
      health_check: { kind: 'http', path: '/ready' },
      health_check_path: '/ready',
    });
    vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends: [http] } });
    const update = vi.spyOn(api, 'updateBackend').mockResolvedValue({ data: http });
    render(Backends);
    await fireEvent.click(await screen.findByRole('button', { name: 'Edit http-01' }));
    await fireEvent.change(screen.getByLabelText('Health Check Type'), { target: { value: 'tcp_connect' } });
    expect(screen.queryByLabelText(/^Health Check Path/)).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update.mock.calls[0][1].health_check).toEqual({ kind: 'tcp_connect' });
  });
});

describe('Backends page: templates and send/expect checks (Story 12.7)', () => {
  async function openCreateFormOfKind(kind: string): Promise<void> {
    render(Backends);
    await screen.findByText('web-01');
    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '10.0.0.20:6379' } });
    await fireEvent.change(screen.getByLabelText('Health Check Type'), { target: { value: kind } });
  }

  it('offers every template of the catalogue, shows its bytes, and sends it by name', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    await openCreateFormOfKind('tcp_template');
    const select = screen.getByLabelText('Template');
    const offered = Array.from(select.querySelectorAll('option')).map((option) => option.value);
    expect(offered).toEqual(TCP_CHECK_TEMPLATES.map((template) => template.name));

    for (const template of TCP_CHECK_TEMPLATES) {
      await fireEvent.change(select, { target: { value: template.name } });
      const shown = screen.getByTestId('template-bytes');
      expect(shown).toHaveTextContent(template.summary);
      expect(shown).toHaveTextContent(shownSend(template) ?? 'Sends nothing');
      for (const answer of template.expect) {
        expect(shown).toHaveTextContent(`${answer.match} ${shownAnswer(template, answer)}`);
      }
    }
    const last = TCP_CHECK_TEMPLATES[TCP_CHECK_TEMPLATES.length - 1];
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledTimes(1);
    expect(create.mock.calls[0][0].health_check).toEqual({ kind: 'tcp_template', template: last.name });
  });

  it('sends a custom check in its typed shape, text escapes decoded and hex as typed', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    await openCreateFormOfKind('tcp_send_expect');
    await fireEvent.input(screen.getByLabelText('Send'), { target: { value: 'PING\\r\\n' } });
    await fireEvent.input(screen.getByLabelText('Answer 1 bytes'), { target: { value: '+PONG' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Add an answer' }));
    await fireEvent.change(screen.getByLabelText('Answer 2 match'), { target: { value: 'contains' } });
    await fireEvent.change(screen.getByLabelText('Answer 2 encoding'), { target: { value: 'hex' } });
    await fireEvent.input(screen.getByLabelText('Answer 2 bytes'), { target: { value: '2d4e4f41555448' } });
    await fireEvent.input(screen.getByLabelText('Probe Timeout (ms)'), { target: { value: '2000' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledTimes(1);
    expect(create.mock.calls[0][0].health_check).toEqual({
      kind: 'tcp_send_expect',
      send: { text: 'PING\r\n' },
      expect: [
        { match: 'prefix', bytes: { text: '+PONG' } },
        { match: 'contains', bytes: { hex: '2d4e4f41555448' } },
      ],
      timeout_ms: 2000,
    });
  });

  it('leaves send out when it is empty and stops adding answers at the limit', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    await openCreateFormOfKind('tcp_send_expect');
    await fireEvent.input(screen.getByLabelText('Answer 1 bytes'), { target: { value: '220' } });
    const add = screen.getByRole('button', { name: 'Add an answer' });
    for (let n = 1; n < EXPECT_MAX_ALTERNATIVES; n++) await fireEvent.click(add);
    expect(add).toBeDisabled();
    for (let n = 2; n <= EXPECT_MAX_ALTERNATIVES; n++) {
      await fireEvent.click(screen.getByRole('button', { name: 'Remove answer 2' }));
    }
    expect(screen.queryByLabelText('Answer 2 bytes')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create.mock.calls[0][0].health_check).toEqual({
      kind: 'tcp_send_expect',
      expect: [{ match: 'prefix', bytes: { text: '220' } }],
    });
  });

  it('refuses what the server would before sending anything', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    await openCreateFormOfKind('tcp_send_expect');
    const answer = screen.getByLabelText('Answer 1 bytes');
    const submit = () => fireEvent.click(screen.getByRole('button', { name: 'Create' }));

    await fireEvent.change(screen.getByLabelText('Answer 1 encoding'), { target: { value: 'hex' } });
    await fireEvent.input(answer, { target: { value: 'abc' } });
    await submit();
    expect(screen.getByText('Answer 1 must be an even number of hexadecimal digits')).toBeInTheDocument();

    await fireEvent.change(screen.getByLabelText('Answer 1 encoding'), { target: { value: 'text' } });
    await fireEvent.input(answer, { target: { value: '' } });
    await submit();
    expect(screen.getByText(/^Answer 1 is empty/)).toBeInTheDocument();

    await fireEvent.input(answer, { target: { value: '+PONG' } });
    await fireEvent.input(screen.getByLabelText('Send'), { target: { value: 'a'.repeat(SEND_MAX_BYTES + 1) } });
    await submit();
    expect(screen.getByText(`Send is ${SEND_MAX_BYTES + 1} bytes, above the limit of ${SEND_MAX_BYTES}`)).toBeInTheDocument();

    await fireEvent.input(screen.getByLabelText('Send'), { target: { value: 'PING\\q' } });
    await submit();
    expect(screen.getByText(/^Send has an unknown escape/)).toBeInTheDocument();

    await fireEvent.input(screen.getByLabelText('Send'), { target: { value: '' } });
    await fireEvent.input(screen.getByLabelText('Probe Timeout (ms)'), { target: { value: String(PROBE_TIMEOUT_MS_MAX + 1) } });
    await submit();
    expect(screen.getByText(`Probe timeout must be between ${PROBE_TIMEOUT_MS_MIN} and ${PROBE_TIMEOUT_MS_MAX} ms`)).toBeInTheDocument();
    expect(create).not.toHaveBeenCalled();
  });

  it('refuses a plaintext exchange on a TLS upstream', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    await openCreateFormOfKind('tcp_template');
    await fireEvent.click(screen.getByLabelText(/^TLS upstream/));
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).not.toHaveBeenCalled();
    expect(screen.getByText(/speaks plaintext TCP/)).toBeInTheDocument();
  });

  it('badges a template by name and a custom check as send/expect', async () => {
    vi.spyOn(api, 'listBackends').mockResolvedValue({
      data: {
        backends: [
          backend({ id: 'b-t', name: 'redis-01', health_check: { kind: 'tcp_template', template: 'redis_ping' } }),
          backend({
            id: 'b-c',
            name: 'custom-01',
            health_check: { kind: 'tcp_send_expect', expect: [{ match: 'prefix', bytes: { text: '220' } }] },
          }),
        ],
      },
    });
    render(Backends);
    expect(await screen.findByText('TCP redis_ping')).toBeInTheDocument();
    expect(screen.getByText('TCP send/expect')).toBeInTheDocument();
  });

  for (const [what, send] of [
    ['a payload read in full', { text: 'AUTH s3cr3t\r\nPING\r\n' }],
    ['a payload read masked', { text: '[redacted]' }],
    ['a hex payload', { hex: '0000000804d2162f' }],
  ] as const) {
    it(`loads ${what} into the form and saves it back unchanged`, async () => {
      const stored = {
        kind: 'tcp_send_expect' as const,
        send,
        expect: [
          { match: 'contains' as const, bytes: { hex: '2b504f4e47' } },
          { match: 'prefix' as const, bytes: { text: 'back\\slash\t' } },
        ],
        timeout_ms: 1500,
      };
      const custom = backend({ id: 'b-c', name: 'custom-01', health_check: stored });
      vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends: [custom] } });
      const update = vi.spyOn(api, 'updateBackend').mockResolvedValue({ data: custom });
      render(Backends);
      await fireEvent.click(await screen.findByRole('button', { name: 'Edit custom-01' }));
      expect(screen.getByLabelText('Health Check Type')).toHaveValue('tcp_send_expect');
      expect(screen.getByLabelText('Probe Timeout (ms)')).toHaveValue(1500);
      await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
      expect(update).toHaveBeenCalledTimes(1);
      expect(update.mock.calls[0][1].health_check).toEqual(stored);
    });
  }
});

describe('Backends page: usage and portless addresses (Story 12.10 Lot E)', () => {
  const pg = stream({ id: 's1', name: 'pg', backend_ids: ['backend-1'] });
  const dns = stream({ id: 's2', name: 'dns', protocol: 'udp', udp: udpSettings(), backend_ids: [], backup_backend_ids: ['backend-1'] });

  beforeEach(() => {
    vi.mocked(api.listRoutes).mockResolvedValue({
      data: { routes: [{ id: 'r1', hostname: 'app.example.com', backends: ['backend-1'] } as RouteResponse] },
    });
    vi.mocked(api.listStreams).mockResolvedValue({ data: { streams: [{ ...pg, bind: null }, { ...dns, bind: null }] } });
  });

  it('counts the routes and streams each backend serves, and lists them in a row of their own', async () => {
    render(Backends);
    const toggle = await screen.findByRole('button', { name: 'Used by web-01: 1 route, 2 streams' });
    const panel = document.getElementById(toggle.getAttribute('aria-controls') ?? '') as HTMLElement;
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(panel.inert).toBe(true);
    expect(panel.closest('tr')).not.toBe(toggle.closest('tr'));

    await fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(panel.inert).toBe(false);
    expect(within(panel).getByRole('link', { name: 'app.example.com' })).toHaveAttribute('href', '#/routes');
    expect(within(panel).getByRole('link', { name: 'pg' })).toHaveAttribute('href', '#/streams');
    expect(panel.textContent).toContain('backup, UDP');

    await fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(panel.inert).toBe(true);

    const managed = screen.getByText('pr-42-app').closest('tbody') as HTMLElement;
    expect(within(managed).queryByRole('button', { name: /^Used by/ })).toBeNull();
    expect(within(managed).queryByTestId('usage-panel')).toBeNull();
  });

  it('opens the usage under the "Used by" column, to the end of the table', async () => {
    render(Backends);
    const toggle = await screen.findByRole('button', { name: /^Used by web-01/ });
    const cell = document.getElementById(toggle.getAttribute('aria-controls') ?? '')?.closest('td') as HTMLTableCellElement;
    const headers = [...document.querySelectorAll('thead th')];
    const spanBefore = [...(cell.parentElement as HTMLTableRowElement).cells]
      .slice(0, cell.cellIndex)
      .reduce((sum, c) => sum + c.colSpan, 0);
    expect(spanBefore).toBe(headers.findIndex((th) => th.textContent?.trim() === 'Used by'));
    expect(spanBefore + cell.colSpan).toBe(headers.length);
  });

  it('leaves out a kind of user the backend has none of', async () => {
    vi.mocked(api.listStreams).mockResolvedValue({ data: { streams: [] } });
    const { unmount } = render(Backends);
    const routesOnly = await screen.findByRole('button', { name: 'Used by web-01: 1 route' });
    await fireEvent.click(routesOnly);
    const routesPanel = document.getElementById(routesOnly.getAttribute('aria-controls') ?? '') as HTMLElement;
    expect(within(routesPanel).getByText('Routes')).toBeInTheDocument();
    expect(within(routesPanel).queryByText('Streams')).toBeNull();
    unmount();

    vi.mocked(api.listRoutes).mockResolvedValue({ data: { routes: [] } });
    vi.mocked(api.listStreams).mockResolvedValue({ data: { streams: [{ ...pg, bind: null }] } });
    render(Backends);
    const streamsOnly = await screen.findByRole('button', { name: 'Used by web-01: 1 stream' });
    await fireEvent.click(streamsOnly);
    const streamsPanel = document.getElementById(streamsOnly.getAttribute('aria-controls') ?? '') as HTMLElement;
    expect(within(streamsPanel).getByText('Streams')).toBeInTheDocument();
    expect(within(streamsPanel).queryByText('Routes')).toBeNull();
  });

  it('names the streams that lose the backend in the delete confirmation, and their drain', async () => {
    render(Backends);
    await fireEvent.click(await screen.findByRole('button', { name: 'Delete web-01' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('Streams pg, dns lose it');
    expect(dialog.textContent).toContain('drain');
    expect(dialog.textContent).toContain('Routes app.example.com');
  });

  it('accepts a portless address and keeps checks off until it names a check port', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    render(Backends);
    await screen.findByText('web-01');
    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '192.0.2.10' } });
    const toggle = screen.getByLabelText('Health check enabled') as HTMLInputElement;
    expect(toggle).toBeDisabled();
    expect(screen.getByRole('note')).toHaveTextContent('No port to probe');
    expect(screen.getByRole('note')).toHaveTextContent('Set a health check port');
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledTimes(1);
    expect(create.mock.calls[0][0]).toMatchObject({ address: '192.0.2.10', health_check_enabled: false });

    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '192.0.2.10' } });
    await fireEvent.input(screen.getByLabelText('Health Check Port'), { target: { value: '27015' } });
    const enabled = screen.getByLabelText('Health check enabled') as HTMLInputElement;
    expect(enabled).toBeEnabled();
    expect(screen.queryByRole('note')).toBeNull();
    await fireEvent.click(enabled);
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledTimes(2);
    expect(create.mock.calls[1][0]).toMatchObject({ address: '192.0.2.10', health_check_enabled: true, health_check_port: 27015 });

    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '192.0.2.10:8080' } });
    expect(screen.getByLabelText('Health check enabled')).toBeEnabled();
  });

  it('refuses an address the server refuses', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    render(Backends);
    await screen.findByText('web-01');
    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '[192.0.2.10]' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).not.toHaveBeenCalled();
    expect(screen.getAllByText(/Invalid bracketed IPv6 literal/).length).toBeGreaterThan(0);
  });
});

describe('Backends page: UDP checks and the check port (Story 12.14)', () => {
  /** The port the catalogue suggests `template` for; every UDP template names one. */
  function wellKnownPortOf(template: (typeof UDP_CHECK_TEMPLATES)[number]): number {
    if (template.wellKnownPort === null) throw new Error(`${template.name} names no well-known port`);
    return template.wellKnownPort;
  }
  const syslog = stream({ id: 's-log', name: 'syslog', protocol: 'udp', udp: udpSettings(), port_first: 514, port_last: 514, backend_ids: ['backend-1'] });

  function serving(streams: ReturnType<typeof stream>[], routes: RouteResponse[] = []) {
    vi.mocked(api.listRoutes).mockResolvedValue({ data: { routes } });
    vi.mocked(api.listStreams).mockResolvedValue({ data: { streams: streams.map((s) => ({ ...s, bind: null })) } });
  }

  async function editWeb01(): Promise<void> {
    render(Backends);
    await fireEvent.click(await screen.findByRole('button', { name: 'Edit web-01' }));
  }

  it('offers every UDP template of the catalogue, shows its bytes, and sends it by name', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    render(Backends);
    await screen.findByText('web-01');
    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '10.0.0.20:53' } });
    await fireEvent.change(screen.getByLabelText('Health Check Type'), { target: { value: 'udp_template' } });
    const select = screen.getByLabelText('Template');
    expect(Array.from(select.querySelectorAll('option')).map((option) => option.value)).toEqual(
      UDP_CHECK_TEMPLATES.map((template) => template.name),
    );
    for (const template of UDP_CHECK_TEMPLATES) {
      await fireEvent.change(select, { target: { value: template.name } });
      const shown = screen.getByTestId('template-bytes');
      expect(shown).toHaveTextContent(template.summary);
      expect(shown).toHaveTextContent(shownSend(template) ?? 'Sends nothing');
      for (const answer of template.expect) expect(shown).toHaveTextContent(`${answer.match} ${shownAnswer(template, answer)}`);
      // Bytes each probe draws are marked, never shown as the zeros the catalogue holds.
      const legend = drawnBytesLegend(template);
      if (legend) {
        expect(shown).toHaveTextContent(legend);
        expect(shown.querySelector('code')?.textContent).toContain(DRAWN_BYTE);
        expect(shown.querySelector('code')?.textContent).not.toBe(template.send?.shown);
      }
    }
    expect(UDP_CHECK_TEMPLATES.some((template) => drawnBytesLegend(template) !== null)).toBe(true);
    expect(screen.getByText(/Send and receive within this deadline/)).toBeInTheDocument();
    const last = UDP_CHECK_TEMPLATES[UDP_CHECK_TEMPLATES.length - 1];
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledTimes(1);
    expect(create.mock.calls[0][0].health_check).toEqual({ kind: 'udp_template', template: last.name });
  });

  it('sends a custom datagram, takes an empty answer list, and refuses an empty datagram', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    render(Backends);
    await screen.findByText('web-01');
    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '10.0.0.20:514' } });
    await fireEvent.change(screen.getByLabelText('Health Check Type'), { target: { value: 'udp_send_expect' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Remove answer 1' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).not.toHaveBeenCalled();
    expect(screen.getByText(/^A UDP send\/expect check needs a datagram to send/)).toBeInTheDocument();

    await fireEvent.input(screen.getByLabelText('Send'), { target: { value: '0102', } });
    await fireEvent.change(screen.getByLabelText('Send as'), { target: { value: 'hex' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledTimes(1);
    expect(create.mock.calls[0][0].health_check).toEqual({ kind: 'udp_send_expect', send: { hex: '0102' }, expect: [] });
  });

  it('allows a UDP check on a TLS upstream, which streams ignore', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    render(Backends);
    await screen.findByText('web-01');
    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '10.0.0.20:53' } });
    await fireEvent.change(screen.getByLabelText('Health Check Type'), { target: { value: 'udp_template' } });
    await fireEvent.click(screen.getByLabelText(/^TLS upstream/));
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledTimes(1);
  });

  it('refuses a non-UDP check on a backend serving a UDP stream while checks are on, and says why', async () => {
    serving([syslog]);
    const update = vi.spyOn(api, 'updateBackend').mockResolvedValue({ data: backend() });
    await editWeb01();
    expect(screen.getByRole('note')).toHaveTextContent('Serves UDP stream syslog: its active check must be a UDP template or a UDP send/expect.');
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).not.toHaveBeenCalled();

    await fireEvent.click(screen.getByLabelText('Health check enabled'));
    expect(screen.queryByRole('note')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).toHaveBeenCalledTimes(1);
    expect(update.mock.calls[0][1]).toMatchObject({ health_check_enabled: false });
  });

  it('refuses a UDP check on a backend serving a route or a TCP stream', async () => {
    serving([stream({ id: 's-pg', name: 'pg', backend_ids: ['backend-1'] })], [
      { id: 'r1', hostname: 'app.example.com', backends: ['backend-1'] } as RouteResponse,
    ]);
    const update = vi.spyOn(api, 'updateBackend').mockResolvedValue({ data: backend() });
    await editWeb01();
    expect(screen.queryByRole('note')).toBeNull();
    await fireEvent.change(screen.getByLabelText('Health Check Type'), { target: { value: 'udp_template' } });
    expect(screen.getByRole('note')).toHaveTextContent('Serves route app.example.com, stream pg over TCP: a UDP check probes nothing it serves.');
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).not.toHaveBeenCalled();
  });

  it.each(UDP_CHECK_TEMPLATES.map((template) => [template.name, template] as const))(
    'suggests %s for a UDP stream on its well-known port, and applies it only when asked',
    async (name, template) => {
      const port = wellKnownPortOf(template);
      serving([stream({ id: 's-udp', name: 'svc', protocol: 'udp', udp: udpSettings(), port_first: port, port_last: port, backend_ids: ['backend-1'] })]);
      const update = vi.spyOn(api, 'updateBackend').mockResolvedValue({ data: backend() });
      await editWeb01();
      expect(screen.getByLabelText('Health Check Type')).toHaveValue('tcp_connect');
      const use = screen.getByRole('button', { name: `Use ${name}` });
      expect(use.closest('[role="note"]')).toHaveTextContent(`UDP stream svc listens on port ${port}`);
      await fireEvent.click(use);
      expect(screen.getByLabelText('Health Check Type')).toHaveValue('udp_template');
      expect(screen.getByLabelText('Template')).toHaveValue(name);
      expect(screen.queryByRole('button', { name: `Use ${name}` })).toBeNull();
      // A backend with a port keeps probing its traffic port.
      expect(screen.getByLabelText('Health Check Port')).toHaveValue(null);
      await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
      expect(update.mock.calls[0][1].health_check).toEqual({ kind: 'udp_template', template: name });
    },
  );

  it('suggests nothing for a UDP stream on a port the catalogue does not know', async () => {
    expect(UDP_CHECK_TEMPLATES.map((template) => template.wellKnownPort)).not.toContain(syslog.port_first);
    serving([syslog]);
    await editWeb01();
    expect(screen.queryByRole('button', { name: /^Use / })).toBeNull();
  });

  it('gives a portless range backend the well-known port the template speaks to', async () => {
    const [template] = UDP_CHECK_TEMPLATES;
    const port = wellKnownPortOf(template);
    const range = stream({ id: 's-r', name: 'udp-range', protocol: 'udp', udp: udpSettings(), port_first: port - 3, port_last: port + 7, backend_ids: ['backend-1'] });
    serving([range]);
    vi.mocked(api.listBackends).mockResolvedValue({
      data: { backends: [backend({ address: '192.0.2.53', health_check_enabled: false })] },
    });
    const update = vi.spyOn(api, 'updateBackend').mockResolvedValue({ data: backend() });
    await editWeb01();
    expect(screen.getByLabelText('Health check enabled')).toBeDisabled();
    await fireEvent.click(screen.getByRole('button', { name: `Use ${template.name}` }));
    expect(screen.getByLabelText('Health Check Port')).toHaveValue(port);
    await fireEvent.click(screen.getByLabelText('Health check enabled'));
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update.mock.calls[0][1]).toMatchObject({
      health_check_enabled: true,
      health_check_port: port,
      health_check: { kind: 'udp_template', template: template.name },
    });
  });

  it('loads a stored check port, sends it back, and clears it with null when emptied', async () => {
    vi.mocked(api.listBackends).mockResolvedValue({ data: { backends: [backend({ health_check_port: 9187 })] } });
    const update = vi.spyOn(api, 'updateBackend').mockResolvedValue({ data: backend() });
    render(Backends);
    expect(await screen.findByText(/on port 9187/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Edit web-01' }));
    expect(screen.getByLabelText('Health Check Port')).toHaveValue(9187);
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update.mock.calls[0][1].health_check_port).toBe(9187);

    await fireEvent.click(await screen.findByRole('button', { name: 'Edit web-01' }));
    await fireEvent.input(screen.getByLabelText('Health Check Port'), { target: { value: '' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).toHaveBeenCalledTimes(2);
    expect(update.mock.calls[1][1].health_check_port).toBeNull();
  });

  it('refuses a check port out of range before sending anything', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    render(Backends);
    await screen.findByText('web-01');
    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '10.0.0.20:8080' } });
    await fireEvent.input(screen.getByLabelText('Health Check Port'), { target: { value: '65536' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).not.toHaveBeenCalled();
    expect(screen.getByText(/^Health check port must be an integer between 1 and 65535/)).toBeInTheDocument();
  });

  it('leaves the check port out of a create that names none', async () => {
    const create = vi.spyOn(api, 'createBackend').mockResolvedValue({ data: backend() });
    render(Backends);
    await screen.findByText('web-01');
    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.input(screen.getByLabelText(/^Address/), { target: { value: '10.0.0.20:8080' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(JSON.parse(JSON.stringify(create.mock.calls[0][0]))).not.toHaveProperty('health_check_port');
  });

  it('badges a UDP template by name and a custom datagram as send/expect', async () => {
    vi.mocked(api.listBackends).mockResolvedValue({
      data: {
        backends: [
          backend({ id: 'b-t', name: 'dns-01', health_check: { kind: 'udp_template', template: 'dns' } }),
          backend({ id: 'b-c', name: 'custom-01', health_check: { kind: 'udp_send_expect', send: { hex: '01' }, expect: [] } }),
        ],
      },
    });
    render(Backends);
    expect(await screen.findByText('UDP dns')).toBeInTheDocument();
    expect(screen.getByText('UDP send/expect')).toBeInTheDocument();
  });
});

describe('Backends page: edits, drains and bounds (1.11.0 end-to-end audit)', () => {
  it('clears a name and a group emptied on edit instead of leaving them out', async () => {
    const update = vi.spyOn(api, 'updateBackend').mockResolvedValue({ data: backend() });
    render(Backends);
    await fireEvent.click(await screen.findByRole('button', { name: 'Edit web-01' }));
    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: '' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).toHaveBeenCalledTimes(1);
    expect(update.mock.calls[0][1]).toMatchObject({ name: '', group_name: '' });
  });

  it('refuses a weight above the published bound before sending anything', async () => {
    const update = vi.spyOn(api, 'updateBackend');
    render(Backends);
    await fireEvent.click(await screen.findByRole('button', { name: 'Edit web-01' }));
    await fireEvent.input(screen.getByLabelText('Weight'), { target: { value: String(BACKEND_WEIGHT_MAX + 1) } });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).not.toHaveBeenCalled();
    expect(screen.getAllByText(new RegExp(`Weight must be .*${BACKEND_WEIGHT_MAX}`)).length).toBeGreaterThan(0);
  });

  it('says a deleted backend drains rather than calling it deleted, and badges it', async () => {
    vi.spyOn(api, 'deleteBackend').mockResolvedValue({ data: { message: 'backend draining', lifecycle_state: 'closing' } });
    toasts.set([]);
    render(Backends);
    await fireEvent.click(await screen.findByRole('button', { name: 'Delete web-01' }));
    vi.mocked(api.listBackends).mockResolvedValue({ data: { backends: [backend({ lifecycle_state: 'closing' })] } });
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
    expect(await screen.findByText('Draining')).toBeInTheDocument();
    const messages = get(toasts).map((toast) => toast.message);
    expect(messages.some((message) => message.startsWith('Backend draining'))).toBe(true);
    expect(messages).not.toContain('Backend deleted');
  });

  it('does not call a backend unused when the routes could not be listed', async () => {
    vi.mocked(api.listRoutes).mockResolvedValue({ error: { code: 'internal', message: 'down' } });
    render(Backends);
    await fireEvent.click(await screen.findByRole('button', { name: 'Delete web-01' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).not.toContain('No route or stream uses it');
    expect(dialog.textContent).toContain('could not all be listed');
  });
});

describe('Backends group filter', () => {
  const names = () =>
    screen.getAllByRole('row').slice(1).flatMap((row) => {
      const name = row.querySelector('td');
      return name ? [name.textContent?.trim() ?? ''] : [];
    });

  it('offers the groups the backends hold and keeps only the one picked', async () => {
    vi.mocked(api.listBackends).mockResolvedValue({
      data: {
        backends: [
          backend({ id: 'b-1', name: 'web-01', group_name: 'web' }),
          backend({ id: 'b-2', name: 'db-01', group_name: 'db' }),
          backend({ id: 'b-3', name: 'spare-01' }),
        ],
      },
    });
    render(Backends);
    await screen.findByText('spare-01');
    const filter = screen.getByRole('combobox', { name: 'Filter by group' });
    expect([...(filter as HTMLSelectElement).options].map((o) => o.textContent)).toEqual(['All groups', 'Ungrouped', 'db', 'web']);

    await fireEvent.change(filter, { target: { value: 'web' } });
    expect(names().some((n) => n.includes('web-01'))).toBe(true);
    expect(names().some((n) => n.includes('db-01') || n.includes('spare-01'))).toBe(false);
    await fireEvent.change(filter, { target: { value: '_none' } });
    expect(names().some((n) => n.includes('spare-01'))).toBe(true);
    expect(names().some((n) => n.includes('web-01') || n.includes('db-01'))).toBe(false);
  });

  it('is absent while no backend has a group', async () => {
    render(Backends);
    await screen.findByText('web-01');
    expect(screen.queryByRole('combobox', { name: 'Filter by group' })).toBeNull();
  });
});

describe('Backends page sort', () => {
  it('orders by name regardless of case, and reverses on a second click', async () => {
    vi.mocked(api.listBackends).mockResolvedValue({
      data: {
        backends: [
          backend({ id: 'b-1', name: 'beta', address: '10.0.0.21:80' }),
          backend({ id: 'b-2', name: 'Alpha', address: '10.0.0.22:80' }),
          backend({ id: 'b-3', name: 'gamma', address: '10.0.0.23:80' }),
        ],
      },
    });
    render(Backends);
    await screen.findByText('gamma');
    const order = () => screen.getAllByRole('button', { name: /^Edit / }).map((b) => b.getAttribute('aria-label'));
    await fireEvent.click(screen.getByRole('button', { name: 'Name' }));
    expect(order()).toEqual(['Edit Alpha', 'Edit beta', 'Edit gamma']);
    await fireEvent.click(screen.getByRole('button', { name: /^Name/ }));
    expect(order()).toEqual(['Edit gamma', 'Edit beta', 'Edit Alpha']);
  });
});

describe('Backends form: upstream options', () => {
  it('names each option briefly and carries its scope in a hint the control is described by', async () => {
    render(Backends);
    await screen.findByText('web-01');
    await fireEvent.click(screen.getByRole('button', { name: '+ New Backend' }));
    await fireEvent.click(screen.getByLabelText('TLS upstream'));
    for (const name of ['TLS upstream', 'HTTP/2 upstream', 'Skip TLS verification', 'TLS SNI override']) {
      const control = screen.getByLabelText(name);
      expect(control).toHaveAccessibleDescription(/HTTP routes only; streams ignore it\.$/);
    }
    expect(screen.getByLabelText('HTTP/2 upstream')).toHaveAccessibleDescription(/^h2c for plaintext, ALPN h2 for TLS\./);
  });
});
