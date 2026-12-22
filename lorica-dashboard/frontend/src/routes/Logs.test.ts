import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api, type LogEntry } from '../lib/api';
import { auth } from '../lib/auth';
import {
  ALL_FOLLOWERS,
  clusterStatus,
  type ClusterNodeResponse,
  type ClusterStatus,
  type FleetAccessRow,
} from '../lib/cluster';
import { toDatetimeLocal } from '../lib/log-view';
import { logsHref, routeHostFilter, routeLogsHref } from '../lib/route-links';
import { hash } from '../lib/router';
import { streamLogsHref } from '../lib/stream-links';
import { toasts } from '../lib/toast';
import Logs from './Logs.svelte';

const POLL_MS = 5000;

function nodeFilter(): HTMLSelectElement {
  return screen.getByLabelText('Filter by node') as HTMLSelectElement;
}

/**
 * A WebSocket whose close event is delivered on a later task, as a
 * browser delivers it: the page's own `close()` call returns first.
 */
class FakeWebSocket {
  static instances: FakeWebSocket[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;

  constructor(public url: string) {
    FakeWebSocket.instances.push(this);
  }

  open() {
    this.onopen?.();
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    setTimeout(() => this.onclose?.(), 0);
  }
}

function controlPlane(): ClusterStatus {
  return {
    role: 'control_plane',
    build_version: '1.10.9',
    schema_version: 90,
    node_id: 'node-a',
    node_name: 'edge-01',
    control_plane: null,
    connection_state: null,
    applied_config_generation: 1,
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
    version: '1.10.9',
    schema_version: 1,
    applied_config_generation: 1,
    applied_config_hash: 'abc',
    last_seen_at: null,
    enrolled_at: '2026-09-09T00:00:00Z',
    connected: true,
    session_peer: '192.0.2.10:9444',
    session_last_seen_unix: null,
    drifted: false,
    applied_generation: 1,
    applied_hash: 'abc',
    from_live_session: true,
    selected_for_hostnames: [],
    certificate_ids: [],
    resources: null,
    stream_plane: null,
    stream_ports: [],
  };
}

function localEntry(id: number, path: string): LogEntry {
  return {
    id,
    timestamp: '2026-11-20T10:00:00Z',
    method: 'GET',
    path,
    host: 'app.example.com',
    status: 200,
    latency_ms: 3,
    backend: '10.0.0.10:8080',
    error: null,
    client_ip: '192.0.2.10',
    is_xff: false,
    xff_proxy_ip: '',
    source: '',
    request_id: `req-${id}`,
  };
}

function fanInRow(id: number, nodeId: string, path: string): FleetAccessRow {
  return {
    id,
    node_id: nodeId,
    timestamp: '2026-11-20T10:00:00Z',
    method: 'GET',
    path,
    host: 'app.example.com',
    status: 200,
    latency_ms: 3,
    backend: '10.0.0.10:8080',
    error: '',
    client_ip: '192.0.2.10',
    request_id: `req-${id}`,
  };
}

/** The text of the first cell of the row showing `path`: the Node cell when there is one. */
function firstCellOf(path: string): string | null | undefined {
  return screen.getByText(path).closest('tr')?.querySelector('td')?.textContent;
}

let getLogs: ReturnType<typeof vi.spyOn>;
let getFleetLogs: ReturnType<typeof vi.spyOn>;
let getStreamLogs: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  vi.restoreAllMocks();
  FakeWebSocket.instances = [];
  vi.stubGlobal('WebSocket', FakeWebSocket);
  localStorage.removeItem('lorica-logs-autorefresh');
  getLogs = vi.spyOn(api, 'getLogs').mockResolvedValue({ data: { entries: [], total: 0 } } as never);
  getFleetLogs = vi
    .spyOn(api, 'getFleetLogs')
    .mockResolvedValue({ data: { rows: [], next_cursor: null } });
  getStreamLogs = vi.spyOn(api, 'getStreamLogs').mockResolvedValue({ data: { entries: [], total: 0 } } as never);
  vi.spyOn(api, 'getStreamStatus').mockResolvedValue({ data: { streams: [] } } as never);
  vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [follower('node-b', 'edge-02')] });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  hash.set('/');
  localStorage.clear();
  clusterStatus.set(null);
  auth.set({ status: 'unauthenticated' });
});

describe('Logs page, HTTP / Streams switch (Story 12.9)', () => {
  beforeEach(() => {
    // No live tail here: these cases are about which table is shown.
    localStorage.setItem('lorica-logs-autorefresh', 'false');
    auth.set({ status: 'authenticated', username: 'user01', role: 'viewer' });
  });

  it('opens on the HTTP table and switches to the stream table', async () => {
    hash.set('/logs');
    render(Logs);
    expect(screen.getByRole('button', { name: 'HTTP' })).toHaveAttribute('aria-pressed', 'true');
    await waitFor(() => expect(api.getLogs).toHaveBeenCalled());
    expect(api.getStreamLogs).not.toHaveBeenCalled();

    await fireEvent.click(screen.getByRole('button', { name: 'Streams' }));
    expect(screen.getByRole('button', { name: 'Streams' })).toHaveAttribute('aria-pressed', 'true');
    await waitFor(() => expect(api.getStreamLogs).toHaveBeenCalled());
    expect(screen.getByLabelText('End reason')).toBeInTheDocument();
  });

  it('opens on the stream table filtered on the stream a Streams page link names', async () => {
    hash.set(streamLogsHref('pg-id').slice(1));
    render(Logs);
    expect(screen.getByRole('button', { name: 'Streams' })).toHaveAttribute('aria-pressed', 'true');
    await waitFor(() => expect(api.getStreamLogs).toHaveBeenCalled());
    expect(vi.mocked(api.getStreamLogs).mock.calls[0][0]).toMatchObject({ stream_id: 'pg-id' });
  });

  it('opens on the HTTP table filtered on the host a Routes page link names', async () => {
    hash.set(routeLogsHref('*.shop.example.com').slice(1));
    render(Logs);
    expect(screen.getByRole('button', { name: 'HTTP' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByPlaceholderText('Filter by host...')).toHaveValue(routeHostFilter('*.shop.example.com'));
    await waitFor(() => expect(api.getLogs).toHaveBeenCalled());
    expect(vi.mocked(api.getLogs).mock.calls[0][0]).toMatchObject({ route: routeHostFilter('*.shop.example.com') });
  });

  it('opens on the stretch of time and the 5xx an Overview chart links to, until the time is removed', async () => {
    const window = { from: Date.parse('2026-12-22T20:00:00Z'), to: Date.parse('2026-12-22T20:15:00Z') };
    hash.set(logsHref({ hostname: 'shop.example.com', status: '5xx', window }).slice(1));
    render(Logs);
    await waitFor(() => expect(api.getLogs).toHaveBeenCalled());
    expect(vi.mocked(api.getLogs).mock.calls[0][0]).toMatchObject({
      route: 'shop.example.com',
      status_min: 500,
      time_from: '2026-12-22T20:00:00.000Z',
      time_to: '2026-12-22T20:15:00.000Z',
    });

    await fireEvent.click(screen.getByRole('button', { name: 'Show any time' }));
    await waitFor(() => expect(api.getLogs).toHaveBeenCalledTimes(2));
    expect(vi.mocked(api.getLogs).mock.calls[1][0]).not.toHaveProperty('time_to');
    expect(screen.queryByRole('button', { name: 'Show any time' })).toBeNull();
  });

  it('drops the linked stretch of time once a range is picked', async () => {
    const window = { from: Date.parse('2026-12-22T20:00:00Z'), to: Date.parse('2026-12-22T20:15:00Z') };
    hash.set(logsHref({ window }).slice(1));
    render(Logs);
    await waitFor(() => expect(api.getLogs).toHaveBeenCalled());

    const range = screen.getByLabelText<HTMLSelectElement>('Filter by time');
    await fireEvent.change(range, { target: { value: range.options[1].value } });
    await waitFor(() => expect(api.getLogs).toHaveBeenCalledTimes(2));
    expect(vi.mocked(api.getLogs).mock.calls[1][0]).not.toHaveProperty('time_to');
  });
});

describe('Logs page live tail', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  });

  it('stops polling once the page is left, after the socket close event lands', async () => {
    const { unmount } = render(Logs);
    expect(FakeWebSocket.instances).toHaveLength(1);

    unmount();
    const callsAtUnmount = getLogs.mock.calls.length;
    await vi.advanceTimersByTimeAsync(POLL_MS * 6);

    expect(FakeWebSocket.instances[0].closed).toBe(true);
    expect(getLogs.mock.calls.length).toBe(callsAtUnmount);
  });

  it('polls until the socket opens, then stops, and polls again when it drops', async () => {
    render(Logs);
    const socket = FakeWebSocket.instances[0];
    const afterMount = getLogs.mock.calls.length;

    socket.open();
    await vi.advanceTimersByTimeAsync(POLL_MS * 2);
    expect(getLogs.mock.calls.length).toBe(afterMount);

    socket.close();
    await vi.advanceTimersByTimeAsync(POLL_MS);
    expect(getLogs.mock.calls.length).toBe(afterMount + 1);
  });

  it('neither polls nor opens a socket with auto-refresh off', async () => {
    localStorage.setItem('lorica-logs-autorefresh', 'false');
    render(Logs);
    await vi.advanceTimersByTimeAsync(POLL_MS * 3);

    expect(FakeWebSocket.instances).toHaveLength(0);
    expect(getLogs).toHaveBeenCalledTimes(1);
  });

  it('closes the socket and stops the HTTP polling when the Streams view is picked', async () => {
    render(Logs);
    const socket = FakeWebSocket.instances[0];
    const afterMount = getLogs.mock.calls.length;
    await vi.advanceTimersByTimeAsync(POLL_MS);
    expect(getLogs.mock.calls.length).toBe(afterMount + 1);

    await fireEvent.click(screen.getByRole('button', { name: 'Streams' }));
    const callsAtSwitch = getLogs.mock.calls.length;
    await vi.advanceTimersByTimeAsync(POLL_MS * 3);

    expect(socket.closed).toBe(true);
    expect(FakeWebSocket.instances).toHaveLength(1);
    expect(getLogs.mock.calls.length).toBe(callsAtSwitch);
    expect(getStreamLogs.mock.calls.length).toBeGreaterThan(1);
  });

  it('stops the stream table polling once the page is left', async () => {
    hash.set(streamLogsHref('pg-id').slice(1));
    const { unmount } = render(Logs);
    await vi.advanceTimersByTimeAsync(POLL_MS);
    expect(getStreamLogs.mock.calls.length).toBeGreaterThan(1);

    unmount();
    const callsAtUnmount = getStreamLogs.mock.calls.length;
    await vi.advanceTimersByTimeAsync(POLL_MS * 3);

    expect(getStreamLogs.mock.calls.length).toBe(callsAtUnmount);
    expect(FakeWebSocket.instances).toHaveLength(0);
  });
});

describe('Logs page opened on a node by a link', () => {
  const window = { from: Date.parse('2026-11-20T09:55:00Z'), to: Date.parse('2026-11-20T10:05:00Z') };

  beforeEach(() => {
    localStorage.setItem('lorica-logs-autorefresh', 'false');
    auth.set({ status: 'authenticated', username: 'user01', role: 'operator' });
    hash.set(logsHref({ node: 'node-b', status: '5xx', window }).slice(1));
  });

  it("reads that node's 5xx over the stretch of time", async () => {
    clusterStatus.set(controlPlane());
    render(Logs);
    await waitFor(() => expect(getFleetLogs).toHaveBeenCalled());
    expect(getFleetLogs.mock.calls[0][0]).toMatchObject({
      node: 'node-b',
      status_class: 5,
      from: '2026-11-20T09:55:00.000Z',
      to: '2026-11-20T10:05:00.000Z',
    });
  });

  it('reads them as soon as the page knows it is on a control plane', async () => {
    render(Logs);
    await waitFor(() => expect(getLogs).toHaveBeenCalled());
    expect(getFleetLogs).not.toHaveBeenCalled();

    clusterStatus.set(controlPlane());
    await waitFor(() => expect(getFleetLogs).toHaveBeenCalled());
    expect(getFleetLogs.mock.calls[0][0]).toMatchObject({ node: 'node-b' });
  });
});

describe('Logs page on a control plane', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  });

  it('shows its own log, live, by default', async () => {
    // The 1.10.8 regression: the control plane opened on the fan-in
    // store, which never holds its own traffic, so its Logs page stayed
    // empty however much it proxied.
    getLogs.mockResolvedValue({ data: { entries: [localEntry(1, '/own')], total: 1 } } as never);
    clusterStatus.set(controlPlane());
    render(Logs);
    await vi.advanceTimersByTimeAsync(POLL_MS);

    expect(FakeWebSocket.instances).toHaveLength(1);
    expect(FakeWebSocket.instances[0].closed).toBe(false);
    expect(getFleetLogs).not.toHaveBeenCalled();
    expect(screen.getByText('/own')).toBeInTheDocument();
    expect(screen.queryByText('Node')).toBeNull();
  });

  it('keeps the live tail when the cluster status arrives after mount', async () => {
    render(Logs);
    const socket = FakeWebSocket.instances[0];

    clusterStatus.set(controlPlane());
    await vi.advanceTimersByTimeAsync(0);

    expect(socket.closed).toBe(false);
    expect(FakeWebSocket.instances).toHaveLength(1);
  });

  it('polls every follower with the socket closed, its actions and local-only filters gone', async () => {
    clusterStatus.set(controlPlane());
    render(Logs);
    const socket = FakeWebSocket.instances[0];
    await vi.advanceTimersByTimeAsync(0);
    // Present first, so their absence below is the switch's doing.
    expect(screen.getByText('Export')).toBeInTheDocument();
    expect(screen.getByText('Clear')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('Search logs...')).toBeInTheDocument();

    await fireEvent.change(nodeFilter(), { target: { value: ALL_FOLLOWERS } });
    await vi.advanceTimersByTimeAsync(POLL_MS);

    expect(socket.closed).toBe(true);
    expect(getFleetLogs).toHaveBeenCalledTimes(2);
    expect(getFleetLogs.mock.calls[0][0]).not.toHaveProperty('node');
    // Export and Clear act on this node's own log, not on the rows shown.
    expect(screen.queryByText('Export')).toBeNull();
    expect(screen.queryByText('Clear')).toBeNull();
    // The fan-in read filters on host, status and time only.
    expect(screen.queryByPlaceholderText('Search logs...')).toBeNull();
    expect(screen.queryByPlaceholderText('Filter by Client IP...')).toBeNull();
    expect(screen.getByPlaceholderText('Filter by host...')).toBeInTheDocument();
    await fireEvent.change(screen.getByLabelText('Filter by status'), { target: { value: '4xx' } });
    expect(getFleetLogs).toHaveBeenLastCalledWith(expect.objectContaining({ status_class: 4 }));
  });

  it('labels each fanned-in row with the name of the node that produced it', async () => {
    getFleetLogs.mockResolvedValue({
      data: {
        rows: [fanInRow(7, 'node-b', '/from-b'), fanInRow(8, 'node-c', '/from-c')],
        next_cursor: null,
      },
    });
    clusterStatus.set({
      ...controlPlane(),
      fleet: [
        {
          node_id: 'node-b',
          name: 'edge-02',
          status: 'active',
          connected: true,
          last_seen_at: null,
          version: '1.10.9',
          applied_config_generation: 1,
        },
      ],
    });
    render(Logs);
    await vi.advanceTimersByTimeAsync(0);

    await fireEvent.change(nodeFilter(), { target: { value: ALL_FOLLOWERS } });
    await vi.advanceTimersByTimeAsync(0);

    expect(screen.getByText('Node')).toBeInTheDocument();
    expect(firstCellOf('/from-b')).toBe('edge-02');
    // A node the roster does not name is shown by its id.
    expect(firstCellOf('/from-c')).toBe('node-c');
    // An empty error is no error, as on this node's own rows.
    const errorCell = screen.getByText('/from-b').closest('tr')?.querySelector('.error-col');
    expect(errorCell?.textContent?.trim()).toBe('-');
  });

  it("drops this node's read when it lands after a follower was picked", async () => {
    // Responses land in any order. A late local page would otherwise
    // replace the follower's rows and carry them under the wrong columns.
    let releaseLocal: (value: unknown) => void = () => {};
    getLogs.mockImplementationOnce(() => new Promise((resolve) => (releaseLocal = resolve)));
    getFleetLogs.mockResolvedValue({
      data: { rows: [fanInRow(7, 'node-b', '/from-b')], next_cursor: null },
    });
    clusterStatus.set(controlPlane());
    render(Logs);
    await vi.advanceTimersByTimeAsync(0);

    await fireEvent.change(nodeFilter(), { target: { value: 'node-b' } });
    await vi.advanceTimersByTimeAsync(0);
    releaseLocal({ data: { entries: [localEntry(7, '/own')], total: 1 } });
    await vi.advanceTimersByTimeAsync(0);

    expect(screen.queryByText('/own')).toBeNull();
    expect(firstCellOf('/from-b')).toBe('node-b');
  });

  it('reads one follower by id, then goes back to the live tail for this node', async () => {
    getFleetLogs.mockResolvedValue({
      data: { rows: [fanInRow(7, 'node-b', '/from-b')], next_cursor: null },
    });
    clusterStatus.set(controlPlane());
    render(Logs);
    await vi.advanceTimersByTimeAsync(0);

    await fireEvent.change(nodeFilter(), { target: { value: 'node-b' } });
    await vi.advanceTimersByTimeAsync(0);
    expect(getFleetLogs).toHaveBeenLastCalledWith(expect.objectContaining({ node: 'node-b' }));
    expect(screen.getByText('/from-b')).toBeInTheDocument();

    const localReads = getLogs.mock.calls.length;
    await fireEvent.change(nodeFilter(), { target: { value: '' } });
    // The follower's rows go at once, not when this node's read lands.
    expect(screen.queryByText('/from-b')).toBeNull();
    await vi.advanceTimersByTimeAsync(0);

    expect(getLogs.mock.calls.length).toBe(localReads + 1);
    expect(FakeWebSocket.instances).toHaveLength(2);
    expect(FakeWebSocket.instances[1].closed).toBe(false);
  });
});

/** The paths of the table's rows, top to bottom. */
function pathsOnScreen(): string[] {
  return Array.from(document.querySelectorAll('tbody tr .path-col')).map((td) => td.textContent ?? '');
}

describe('Logs page fan-in table', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
    clusterStatus.set(controlPlane());
  });

  it('lists the newest row first, as the local table does', async () => {
    // The fan-in store answers newest first.
    getFleetLogs.mockResolvedValue({
      data: { rows: [fanInRow(9, 'node-b', '/newest'), fanInRow(8, 'node-b', '/older')], next_cursor: null },
    });
    render(Logs);
    await vi.advanceTimersByTimeAsync(0);
    await fireEvent.change(nodeFilter(), { target: { value: ALL_FOLLOWERS } });
    await vi.advanceTimersByTimeAsync(0);

    expect(pathsOnScreen()).toEqual(['/newest', '/older']);
  });

  it('follows the cursor to fill a limit above the server page cap', async () => {
    getFleetLogs
      .mockResolvedValueOnce({ data: { rows: [fanInRow(9, 'node-b', '/p1')], next_cursor: 9 } })
      .mockResolvedValueOnce({ data: { rows: [fanInRow(4, 'node-b', '/p2')], next_cursor: null } });
    render(Logs);
    await vi.advanceTimersByTimeAsync(0);
    await fireEvent.change(nodeFilter(), { target: { value: ALL_FOLLOWERS } });
    await vi.advanceTimersByTimeAsync(0);

    expect(getFleetLogs.mock.calls[1][0]).toMatchObject({ before_id: 9 });
    expect(pathsOnScreen()).toEqual(['/p1', '/p2']);
  });
});

describe('Logs page, this node', () => {
  beforeEach(() => {
    localStorage.setItem('lorica-logs-autorefresh', 'false');
    auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  });

  it('shows the error and no empty state when the read fails', async () => {
    getLogs.mockResolvedValue({ error: { code: 'internal', message: 'the log store is not open' } } as never);
    render(Logs);
    expect(await screen.findByText('the log store is not open')).toBeInTheDocument();
    expect(screen.queryByText(/No log entries yet/)).toBeNull();
  });

  it('defaults the export window to the last 24 hours in the browser zone', async () => {
    vi.useFakeTimers({ now: new Date('2026-11-30T17:45:00.000Z'), shouldAdvanceTime: true });
    render(Logs);
    await fireEvent.click(await screen.findByRole('button', { name: 'Export' }));
    expect((screen.getByLabelText('To') as HTMLInputElement).value).toBe(toDatetimeLocal(new Date('2026-11-30T17:45:00.000Z')));
    expect((screen.getByLabelText('From') as HTMLInputElement).value).toBe(toDatetimeLocal(new Date('2026-11-29T17:45:00.000Z')));
    vi.useRealTimers();
  });

  it('exports with the filters on screen and says why an export was refused', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error: { code: 'forbidden', message: 'not allowed here' } }), { status: 403 }),
    );
    vi.stubGlobal('fetch', fetchMock);
    render(Logs);
    await fireEvent.input(await screen.findByPlaceholderText('Search logs...'), { target: { value: 'checkout' } });
    await fireEvent.input(screen.getByPlaceholderText('Filter by Client IP...'), { target: { value: '192.0.2.' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Export' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Download' }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const url = new URL(fetchMock.mock.calls[0][0] as string, 'http://localhost');
    expect(url.pathname).toBe('/api/v1/logs/export');
    expect(url.searchParams.get('search')).toBe('checkout');
    expect(url.searchParams.get('client_ip')).toBe('192.0.2.');
    expect(url.searchParams.get('format')).toBe('csv');
    await waitFor(() =>
      expect(get(toasts).map((t) => t.message)).toContain('Export failed: not allowed here'),
    );
  });
});

describe('Logs page live tail and stored reads', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  });

  it('shows a tail row and a stored row that share an id, one per request', async () => {
    getLogs.mockResolvedValue({ data: { entries: [localEntry(1, '/stored')], total: 1 } } as never);
    render(Logs);
    await vi.advanceTimersByTimeAsync(0);
    const socket = FakeWebSocket.instances[0];
    socket.open();
    // The ring numbers its rows from 1 as the store does.
    socket.onmessage?.({ data: JSON.stringify({ ...localEntry(1, '/tailed'), request_id: 'req-tail' }) });
    await vi.advanceTimersByTimeAsync(0);

    expect(pathsOnScreen()).toEqual(['/tailed', '/stored']);
  });

  it('keeps the tail rows that arrived while a read was in flight', async () => {
    let release: (value: unknown) => void = () => {};
    getLogs
      .mockResolvedValueOnce({ data: { entries: [], total: 0 } } as never)
      .mockImplementationOnce(() => new Promise((resolve) => (release = resolve)));
    render(Logs);
    await vi.advanceTimersByTimeAsync(0);
    const socket = FakeWebSocket.instances[0];
    socket.open();

    await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    socket.onmessage?.({ data: JSON.stringify({ ...localEntry(5, '/while-reading'), request_id: 'req-new' }) });
    release({ data: { entries: [localEntry(3, '/stored')], total: 1 } });
    await vi.advanceTimersByTimeAsync(0);

    expect(pathsOnScreen()).toEqual(['/while-reading', '/stored']);
  });

  it('matches the live tail against the error text, as the stored search does', async () => {
    render(Logs);
    await vi.advanceTimersByTimeAsync(0);
    const socket = FakeWebSocket.instances[0];
    socket.open();
    await fireEvent.input(screen.getByPlaceholderText('Search logs...'), { target: { value: 'refused' } });
    socket.onmessage?.({ data: JSON.stringify({ ...localEntry(2, '/failed'), error: 'connection refused' }) });
    socket.onmessage?.({ data: JSON.stringify({ ...localEntry(3, '/fine'), request_id: 'req-3b' }) });
    await vi.advanceTimersByTimeAsync(0);

    expect(pathsOnScreen()).toEqual(['/failed']);
  });
});

describe('Logs page header, on either table', () => {
  beforeEach(() => {
    localStorage.setItem('lorica-logs-autorefresh', 'false');
    auth.set({ status: 'authenticated', username: 'user01', role: 'operator' });
  });

  const actions = () => {
    const header = within(document.querySelector('.page-header') as HTMLElement);
    return ['Refresh', 'Export', 'Clear'].filter((name) => header.queryByRole('button', { name }) !== null);
  };

  it('offers the same actions on the stream table as on the HTTP table, acting on the stream log', async () => {
    const clear = vi.spyOn(api, 'clearStreamLogs').mockResolvedValue({ data: { message: 'ok' } });
    hash.set('/logs');
    render(Logs);
    await waitFor(() => expect(api.getLogs).toHaveBeenCalled());
    expect(actions()).toEqual(['Refresh', 'Export', 'Clear']);

    await fireEvent.click(screen.getByRole('button', { name: 'Streams' }));
    await waitFor(() => expect(getStreamLogs).toHaveBeenCalledTimes(1));
    expect(actions()).toEqual(['Refresh', 'Export', 'Clear']);
    expect(await screen.findByText(/^Last update:/)).toBeInTheDocument();

    await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(getStreamLogs).toHaveBeenCalledTimes(2));

    await fireEvent.click(screen.getByRole('button', { name: 'Export' }));
    expect(screen.getByText('The rows matching the filters below, oldest first.')).toBeInTheDocument();

    await fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
    await fireEvent.click(within(screen.getByRole('dialog', { name: 'Clear Stream Logs' })).getByRole('button', { name: 'Clear' }));
    expect(clear).toHaveBeenCalled();
  });

  it('offers Clear on the stream table to an Operator and not to a Viewer', async () => {
    auth.set({ status: 'authenticated', username: 'user01', role: 'viewer' });
    hash.set(streamLogsHref('pg-id').slice(1));
    render(Logs);
    await waitFor(() => expect(getStreamLogs).toHaveBeenCalled());
    expect(actions()).toEqual(['Refresh', 'Export']);
  });

  it("drops Export and Clear while the stream table shows a follower's rows", async () => {
    vi.spyOn(api, 'getFleetStreamLogs').mockResolvedValue({ data: { node: 'node-b', entries: [] } });
    clusterStatus.set(controlPlane());
    hash.set(streamLogsHref('pg-id').slice(1));
    render(Logs);
    await screen.findByRole('option', { name: 'edge-02' });
    expect(actions()).toEqual(['Refresh', 'Export', 'Clear']);

    await fireEvent.change(screen.getByLabelText('Filter by node'), { target: { value: 'node-b' } });
    await waitFor(() => expect(actions()).toEqual(['Refresh']));
  });
});
