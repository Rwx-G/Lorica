import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api, type GlobalSettingsResponse } from '../lib/api';
import { auth, type Role } from '../lib/auth';
import { streamLogsHref, streamSlaHref } from '../lib/stream-links';
import { toasts } from '../lib/toast';
import { status, stream, udpSettings } from '../test-stream-fixtures';
import Streams from './Streams.svelte';

const PG = stream();
const DNS = stream({
  id: 'dns-id',
  name: 'dns',
  group_name: 'infra',
  protocol: 'udp',
  listen_address: '::',
  port_first: 53,
  port_last: 53,
  udp: udpSettings({ unbounded_responses: true }),
  backup_backend_ids: ['b2'],
});

function signIn(role: Role) {
  auth.set({ status: 'authenticated', username: 'user01', role });
}

beforeEach(() => {
  vi.restoreAllMocks();
  vi.spyOn(api, 'listStreams').mockResolvedValue({ data: { streams: [PG, DNS] } });
  vi.spyOn(api, 'getStreamStatus').mockResolvedValue({
    data: {
      streams: [
        status({
          counters: {
            node_name: null,
            active: 3,
            pending: 0,
            accepted_total: 10,
            bytes_upload_total: 1024,
            bytes_download_total: 2048,
            refused: [],
            ended: [],
            datagrams_dropped: [],
          },
        }),
        status({
          id: 'dns-id',
          name: 'dns',
          protocol: 'udp',
          bind: { state: 'failed', kind: 'address_in_use', port: 53, os_error: 'Address already in use (os error 98)', since: '2026-11-18T10:00:00Z' },
        }),
      ],
    },
  });
  vi.spyOn(api, 'getSettings').mockResolvedValue({
    data: { worker_drain_timeout_s: 45 } as GlobalSettingsResponse,
  });
  signIn('operator');
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
});

function rowOf(name: string): HTMLElement {
  return screen.getByText(name, { selector: 'td.name, td.name *' }).closest('tr') as HTMLElement;
}

describe('Streams page (Story 12.10 Lot D1)', () => {
  it('lists every stream with its protocol, endpoint, backends and bind state', async () => {
    render(Streams);
    await screen.findByText('[::]:53');
    const dns = rowOf('dns');
    expect(within(dns).getByText('UDP')).toBeInTheDocument();
    expect(within(dns).getByText('1 primary, 1 backup')).toBeInTheDocument();
    expect(within(dns).getByText('failed')).toHaveClass('badge', 'badge-red');
    expect(within(rowOf('pg')).getByText('0.0.0.0:5432')).toBeInTheDocument();
    expect(within(rowOf('pg')).getByText('bound')).toHaveClass('badge-green');
  });

  it('shows the derived badges, and the failed bind with its tooltip', async () => {
    render(Streams);
    await screen.findByText('[::]:53');
    const dns = rowOf('dns');
    expect(within(dns).getByText('unbounded responses')).toHaveClass('badge-orange');
    const failed = within(dns).getByText('failed bind');
    expect(failed.getAttribute('title')).toBe(
      'this node, address_in_use, port 53, Address already in use (os error 98), since 2026-11-18T10:00:00Z',
    );
    expect(within(rowOf('pg')).queryByText('failed bind')).toBeNull();
  });

  it("shows this node's counters", async () => {
    render(Streams);
    await screen.findByText('3 active');
  });

  it('searches over name, group, endpoint and id', async () => {
    render(Streams);
    await screen.findByText('[::]:53');
    const search = screen.getByLabelText('Search streams');
    await fireEvent.input(search, { target: { value: 'infra' } });
    expect(screen.queryByText('0.0.0.0:5432')).toBeNull();
    await fireEvent.input(search, { target: { value: '5432' } });
    expect(screen.queryByText('[::]:53')).toBeNull();
    expect(screen.getByText('0.0.0.0:5432')).toBeInTheDocument();
    await fireEvent.input(search, { target: { value: 'dns-id' } });
    expect(screen.queryByText('0.0.0.0:5432')).toBeNull();
    expect(screen.getByText('[::]:53')).toBeInTheDocument();
  });

  it('sorts by name, and reverses on a second click', async () => {
    render(Streams);
    await screen.findByText('[::]:53');
    const order = () => screen.getAllByRole('button', { name: /^Edit / }).map((b) => b.getAttribute('aria-label'));
    await fireEvent.click(screen.getByRole('button', { name: 'Stream' }));
    expect(order()).toEqual(['Edit dns', 'Edit pg']);
    await fireEvent.click(screen.getByRole('button', { name: /^Stream/ }));
    expect(order()).toEqual(['Edit pg', 'Edit dns']);
  });

  it('shows the TLS mode as a badge beside the protocol', async () => {
    vi.mocked(api.listStreams).mockResolvedValue({ data: { streams: [{ ...PG, tls_mode: 'passthrough' }, DNS] } });
    render(Streams);
    await screen.findByText('[::]:53');
    const tls = within(rowOf('pg')).getByText('TLS passthrough');
    expect(tls).toHaveClass('badge', 'badge-green');
    expect(tls.getAttribute('title')).toContain('SNI');
    expect(within(rowOf('pg')).getByText('TCP')).toBeInTheDocument();
    expect(within(rowOf('dns')).queryByText(/^TLS /)).toBeNull();
  });

  it('says when the counters were read and how often, and reads everything again on demand', async () => {
    render(Streams);
    await screen.findByText('[::]:53');
    expect(await screen.findByText(/^Last update:/)).toHaveAttribute('title', 'Refreshed every 5s');
    expect(api.listStreams).toHaveBeenCalledTimes(1);
    await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(api.listStreams).toHaveBeenCalledTimes(2));
    expect(api.getStreamStatus).toHaveBeenCalledTimes(2);
  });

  it('dims a disabled stream', async () => {
    vi.mocked(api.listStreams).mockResolvedValue({ data: { streams: [{ ...PG, enabled: false }, DNS] } });
    render(Streams);
    await screen.findByText('[::]:53');
    expect(rowOf('pg')).toHaveClass('row-disabled');
    expect(rowOf('dns')).not.toHaveClass('row-disabled');
  });

  it('links each stream to its log table and its SLA', async () => {
    render(Streams);
    await screen.findByText('[::]:53');
    expect(within(rowOf('dns')).getByRole('link', { name: 'Access log of dns' })).toHaveAttribute('href', streamLogsHref('dns-id'));
    expect(within(rowOf('dns')).getByRole('link', { name: 'SLA of dns' })).toHaveAttribute('href', streamSlaHref('dns-id'));
  });

  it('confirms a disable, which drains the connections, then sends enabled alone', async () => {
    const update = vi.spyOn(api, 'updateStream').mockResolvedValue({ data: { ...PG, enabled: false } });
    render(Streams);
    await waitFor(() => expect(api.getSettings).toHaveBeenCalled());
    await fireEvent.click(await screen.findByRole('button', { name: 'Disable pg' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('drain for 45 s');
    expect(update).not.toHaveBeenCalled();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Disable' }));
    expect(update).toHaveBeenCalledWith('pg-id', { enabled: false });
  });

  it('leaves a stream enabled when the disable is cancelled', async () => {
    const update = vi.spyOn(api, 'updateStream');
    render(Streams);
    await fireEvent.click(await screen.findByRole('button', { name: 'Disable pg' }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(update).not.toHaveBeenCalled();
  });

  it('sends enabled alone to enable one', async () => {
    vi.mocked(api.listStreams).mockResolvedValue({ data: { streams: [{ ...PG, enabled: false }] } });
    const update = vi.spyOn(api, 'updateStream').mockResolvedValue({ data: PG });
    render(Streams);
    const enable = await screen.findByRole('button', { name: 'Enable pg' });
    expect(enable).toHaveClass('off');
    await fireEvent.click(enable);
    expect(update).toHaveBeenCalledWith('pg-id', { enabled: true });
  });

  it('shows the power of an enabled stream as on', async () => {
    render(Streams);
    expect(await screen.findByRole('button', { name: 'Disable pg' })).not.toHaveClass('off');
  });

  it('says a delete drains established connections for the drain timeout, then deletes', async () => {
    const del = vi.spyOn(api, 'deleteStream').mockResolvedValue({ data: { message: 'deleted' } });
    render(Streams);
    await waitFor(() => expect(api.getSettings).toHaveBeenCalled());
    await fireEvent.click(await screen.findByRole('button', { name: 'Delete pg' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('drain for 45 s');
    expect(dialog.textContent).toContain('config_removed');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
    expect(del).toHaveBeenCalledWith('pg-id');
  });

  it('offers a Viewer no write action', async () => {
    signIn('viewer');
    render(Streams);
    await screen.findByText('[::]:53');
    expect(screen.queryByRole('button', { name: /^(Enable|Disable|Delete|Edit) / })).toBeNull();
    expect(screen.queryByRole('button', { name: '+ New Stream' })).toBeNull();
    expect(within(rowOf('pg')).getByRole('button', { name: 'View pg' })).toBeInTheDocument();
    expect(within(rowOf('pg')).getByRole('link', { name: 'Access log of pg' })).toBeInTheDocument();
  });

  it('opens the drawer on a new stream for an Operator, with the backends to link', async () => {
    vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends: [] } });
    vi.spyOn(api, 'listCertificates').mockResolvedValue({ data: { certificates: [] } });
    render(Streams);
    await fireEvent.click(await screen.findByRole('button', { name: '+ New Stream' }));
    expect(await screen.findByRole('heading', { name: 'New Stream' })).toBeInTheDocument();
    expect(api.listBackends).toHaveBeenCalled();
  });

  it('offers an Operator the first stream from the empty page, and a Viewer nothing', async () => {
    vi.mocked(api.listStreams).mockResolvedValue({ data: { streams: [] } });
    vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends: [] } });
    vi.spyOn(api, 'listCertificates').mockResolvedValue({ data: { certificates: [] } });
    const { unmount } = render(Streams);
    await fireEvent.click(await screen.findByRole('button', { name: 'Create your first stream' }));
    expect(await screen.findByRole('heading', { name: 'New Stream' })).toBeInTheDocument();
    unmount();

    signIn('viewer');
    render(Streams);
    await screen.findByText(/No streams configured yet/);
    expect(screen.queryByRole('button', { name: 'Create your first stream' })).toBeNull();
  });

  it('does not open the drawer on lists it could not read', async () => {
    vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends: [] } });
    vi.spyOn(api, 'listCertificates').mockResolvedValue({
      error: { code: 'internal_error', message: 'internal error', status: 500 },
    });
    toasts.set([]);
    render(Streams);
    await fireEvent.click(await screen.findByRole('button', { name: '+ New Stream' }));
    await waitFor(() =>
      expect(get(toasts).some((t) => t.type === 'error' && t.message.includes('certificates'))).toBe(true),
    );
    expect(screen.queryByRole('heading', { name: 'New Stream' })).toBeNull();
  });

  it('shows the error alone when the streams cannot be read, not "no streams"', async () => {
    vi.mocked(api.listStreams).mockResolvedValue({
      error: { code: 'internal_error', message: 'store unavailable', status: 500 },
    });
    render(Streams);
    expect(await screen.findByText(/Could not read the streams: store unavailable/)).toBeInTheDocument();
    expect(screen.queryByText(/No streams configured yet/)).toBeNull();
  });

  it('toasts a failed delete and keeps the list', async () => {
    vi.spyOn(api, 'deleteStream').mockResolvedValue({
      error: { code: 'conflict', message: 'stream is busy', status: 409 },
    });
    toasts.set([]);
    render(Streams);
    await fireEvent.click(await screen.findByRole('button', { name: 'Delete pg' }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
    await waitFor(() =>
      expect(get(toasts).some((t) => t.type === 'error' && t.message.includes('stream is busy'))).toBe(true),
    );
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByText('0.0.0.0:5432')).toBeInTheDocument();
  });

  it('says the bind states could not be read rather than showing them unbound', async () => {
    vi.mocked(api.getStreamStatus).mockResolvedValue({
      error: { code: 'internal_error', message: 'internal error', status: 500 },
    });
    render(Streams);
    expect(await screen.findByText(/Could not read the bind states and counters/)).toBeInTheDocument();
  });

  it('shows the refused, ended and dropped totals with their reasons', async () => {
    vi.mocked(api.getStreamStatus).mockResolvedValue({
      data: {
        streams: [
          status({
            id: 'dns-id',
            name: 'dns',
            protocol: 'udp',
            counters: {
              node_name: null,
              active: 1,
              pending: 0,
              accepted_total: 4,
              bytes_upload_total: 0,
              bytes_download_total: 0,
              refused: [{ reason: 'source_denied', count: 3 }],
              ended: [{ reason: 'idle_timeout', count: 2 }, { reason: 'client_close', count: 5 }],
              datagrams_dropped: [{ reason: 'rate_limited', count: 9 }],
            },
          }),
        ],
      },
    });
    render(Streams);
    const dns = await waitFor(() => rowOf('dns'));
    await waitFor(() => expect(within(dns).getByText('3 refused')).toHaveAttribute('title', 'source_denied: 3'));
    expect(within(dns).getByText('7 ended')).toHaveAttribute('title', 'client_close: 5, idle_timeout: 2');
    expect(within(dns).getByText('9 datagrams dropped')).toHaveAttribute('title', 'rate_limited: 9');
  });
});
