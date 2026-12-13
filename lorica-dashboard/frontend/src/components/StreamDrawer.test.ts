import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api, type BackendResponse } from '../lib/api';
import { auth, type Role } from '../lib/auth';
import { clusterStatus, type ClusterStatus } from '../lib/cluster';
import { GROUP_PLACEHOLDER } from '../lib/proxy-wording';
import { toasts } from '../lib/toast';
import iv1Create from '../lib/stream-iv1-create.json';
import { status, stream, udpSettings } from '../test-stream-fixtures';
import StreamDrawer from './StreamDrawer.svelte';

const BACKEND: BackendResponse = {
  id: '<BACKEND_ID>',
  address: '10.0.0.10:5432',
  name: 'pg-01',
  group_name: '',
  weight: 100,
  health_status: 'healthy',
  lifecycle_state: 'active',
  active_connections: 0,
  health_check_enabled: false,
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
};

function signIn(role: Role) {
  auth.set({ status: 'authenticated', username: 'user01', role });
}

function props(overrides: Record<string, unknown> = {}) {
  return {
    open: true,
    editing: null,
    status: null,
    backends: [BACKEND],
    certificates: [],
    onsave: vi.fn(),
    onclose: vi.fn(),
    ...overrides,
  };
}

function tab(name: string): HTMLElement {
  return screen.getByRole('tab', { name });
}

beforeEach(() => {
  vi.restoreAllMocks();
  // jsdom lays nothing out and has no scrollIntoView.
  Element.prototype.scrollIntoView = vi.fn();
  signIn('operator');
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

// StreamDrawer opens the Drawer shell, a listed exception in
// dialog-shell.test.ts, so it owes the naming Modal would have given it.
describe('StreamDrawer dialog', () => {
  it('is a modal dialog named after its heading', () => {
    render(StreamDrawer, { props: props() });
    const dialog = screen.getByRole('dialog', { name: 'New Stream' });
    expect(dialog).toHaveAttribute('aria-modal', 'true');
  });
});

describe('StreamDrawer (Story 12.10 Lot D2)', () => {
  it('creates a stream from a name, a port and one backend with exactly the IV1 request', async () => {
    const create = vi.spyOn(api, 'createStream').mockResolvedValue({ data: { ...stream(), name: 'iv1-tcp' } });
    render(StreamDrawer, { props: props() });
    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: iv1Create.name } });
    await fireEvent.input(screen.getByLabelText('Port (first)'), { target: { value: String(iv1Create.port_first) } });
    await fireEvent.click(tab('Backends'));
    const primaries = screen.getAllByRole('checkbox')[0];
    await fireEvent.click(primaries);
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(create).toHaveBeenCalledWith(iv1Create);
  });

  it('shows the tabs of a TCP stream and of a UDP one', async () => {
    const { unmount } = render(StreamDrawer, { props: props({ editing: stream() }) });
    expect(screen.queryByRole('tab', { name: 'UDP' })).toBeNull();
    expect(tab('TLS')).toBeInTheDocument();
    unmount();
    render(StreamDrawer, { props: props({ editing: stream({ protocol: 'udp', udp: udpSettings() }) }) });
    expect(screen.queryByRole('tab', { name: 'TLS' })).toBeNull();
    expect(tab('UDP')).toBeInTheDocument();
  });

  it('labels every cap per node on the tabs that hold them', async () => {
    render(StreamDrawer, { props: props({ editing: stream({ backend_ids: ['<BACKEND_ID>'] }) }) });
    await fireEvent.click(tab('Connection'));
    expect(screen.getByLabelText('Max connections (per node)')).toBeInTheDocument();
    await fireEvent.click(tab('Protection'));
    for (const label of [
      'Max connections per source (per node)',
      'Max pending connections (per node)',
      'Openings per second per source (per node)',
      'Openings per second (per node)',
    ]) {
      expect(screen.getByLabelText(label)).toBeInTheDocument();
    }
    await fireEvent.click(tab('Backends'));
    expect(screen.getByLabelText(/^Max active to .* \(per node\)$/)).toBeInTheDocument();
  });

  it('shows a refusal on the tab holding the field it names', async () => {
    vi.spyOn(api, 'updateStream').mockResolvedValue({
      error: { code: 'unprocessable', message: 'udp.max_sessions must be between 1 and 1048576', status: 422 },
    });
    render(StreamDrawer, { props: props({ editing: stream({ protocol: 'udp', udp: udpSettings() }) }) });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(tab('UDP')).toHaveAttribute('aria-selected', 'true'));
    expect(screen.getByRole('alert')).toHaveTextContent('udp.max_sessions must be between');
    expect(screen.getByLabelText('Max sessions (per node)')).toBeInTheDocument();
  });

  it('marks the tab of a refusal and puts the operator on the field it names', async () => {
    vi.spyOn(api, 'updateStream').mockResolvedValue({
      error: { code: 'unprocessable', message: 'stream `pg`: connect_timeout_ms must be at least 1', status: 422 },
    });
    render(StreamDrawer, { props: props({ editing: stream() }) });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(tab('Connection')).toHaveAttribute('aria-selected', 'true'));
    expect(tab('Connection')).toHaveClass('has-error');
    const field = screen.getByLabelText('Connect timeout (ms)');
    await waitFor(() => expect(field).toHaveFocus());
    expect(field.closest('.form-group')).toHaveClass('field-flash');
  });

  it('moves along the tabs with the arrow keys', async () => {
    render(StreamDrawer, { props: props({ editing: stream() }) });
    expect(tab('General')).toHaveAttribute('tabindex', '0');
    await fireEvent.keyDown(tab('General'), { key: 'ArrowRight' });
    expect(tab('Backends')).toHaveAttribute('aria-selected', 'true');
    expect(tab('Backends')).toHaveFocus();
    await fireEvent.keyDown(tab('Backends'), { key: 'ArrowLeft' });
    await fireEvent.keyDown(tab('General'), { key: 'ArrowLeft' });
    expect(tab('Protection')).toHaveAttribute('aria-selected', 'true');
  });

  it('shows a refusal naming a field on a tab this shape hides on General', async () => {
    // A UDP stream has no TLS tab: a refusal of a TLS field (one the
    // stored row still held) used to select a tab that is not rendered,
    // so nothing at all was shown.
    vi.spyOn(api, 'updateStream').mockResolvedValue({
      error: {
        code: 'unprocessable',
        message: 'stream `dns`: tls_terminate is refused on a UDP stream',
        status: 422,
      },
    });
    render(StreamDrawer, { props: props({ editing: stream({ protocol: 'udp', udp: udpSettings() }) }) });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('tls_terminate is refused'));
    expect(tab('General')).toHaveAttribute('aria-selected', 'true');
  });

  it('asks for a bound when "No bound" is unticked on an unbounded stream, instead of saving nothing', async () => {
    const update = vi.spyOn(api, 'updateStream');
    render(StreamDrawer, {
      props: props({ editing: stream({ protocol: 'udp', udp: udpSettings({ requests_per_session: null }) }) }),
    });
    await fireEvent.click(tab('UDP'));
    await fireEvent.click(screen.getByLabelText('No bound on requests per session'));
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(screen.getByRole('alert')).toHaveTextContent('enter a bound');
    expect(update).not.toHaveBeenCalled();
  });

  it('says on an edit that an emptied number keeps its current value', async () => {
    render(StreamDrawer, { props: props({ editing: stream() }) });
    await fireEvent.click(tab('Connection'));
    expect(screen.getByLabelText('Connect timeout (ms)')).toHaveAttribute('placeholder', 'current value kept');
    expect(screen.getByText(/An emptied number keeps its current value/)).toBeInTheDocument();
  });

  it("says on a create that an empty field takes the server's default", async () => {
    render(StreamDrawer, { props: props() });
    await fireEvent.click(tab('Connection'));
    expect(screen.getByLabelText('Connect timeout (ms)')).toHaveAttribute('placeholder', 'server default');
    expect(screen.getByText(/Empty fields take the server's default/)).toBeInTheDocument();
  });

  it('suspends the two response bounds while responses are unbounded', async () => {
    render(StreamDrawer, {
      props: props({ editing: stream({ protocol: 'udp', udp: udpSettings({ unbounded_responses: true }) }) }),
    });
    await fireEvent.click(tab('UDP'));
    expect(screen.getByLabelText('Responses per request')).toBeDisabled();
    expect(screen.getByLabelText('Response bytes per request byte')).toBeDisabled();
    expect(screen.getByLabelText('Max sessions (per node)')).toBeEnabled();
  });

  it('states the hole next to each control that opens one', async () => {
    render(StreamDrawer, { props: props({ editing: stream() }) });
    await fireEvent.click(tab('Connection'));
    const accept = screen.getByLabelText('Accept PROXY protocol').closest('.form-group') as HTMLElement;
    expect(accept.textContent).toContain('pose as any client');
    const local = screen.getByLabelText('Allow a local backend').closest('.form-group') as HTMLElement;
    expect(local.textContent).toContain('local address');
    // The HTTPS hairpin (Story 12.15): v2 whatever the stream sends, from the node's own loopback.
    expect(local.textContent).toContain('always receives a PROXY v2 header');
    expect(local.textContent).toContain('needs no source address and no transparent mode');
  });

  it('shows the stream badges in its header', () => {
    render(StreamDrawer, {
      props: props({
        editing: stream({ allow_local_backend: true }),
        status: status({ bind: { state: 'failed', kind: 'fd_budget' } }),
      }),
    });
    const header = screen.getByLabelText('Stream badges');
    expect(within(header).getByText('local backend')).toBeInTheDocument();
    expect(within(header).getByText('failed bind')).toBeInTheDocument();
  });

  it('shows each warning of a save as a warning toast, apart from the saved one', async () => {
    toasts.set([]);
    const warning = 'port 5432 is not bound on node web01 yet';
    vi.spyOn(api, 'updateStream').mockResolvedValue({ data: { ...stream(), warnings: [warning] } });
    render(StreamDrawer, { props: props({ editing: stream() }) });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(get(toasts)).toHaveLength(2));
    const [warned, saved] = get(toasts);
    expect(warned).toMatchObject({ type: 'warning', message: expect.stringContaining(warning) });
    expect(saved.type).toBe('success');
  });

  it('asks before Escape, the backdrop or Cancel discard an edit', async () => {
    const onclose = vi.fn();
    const { container } = render(StreamDrawer, { props: props({ editing: stream(), onclose }) });
    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'pg-renamed' } });
    const closers: [string, () => Promise<boolean>][] = [
      ['Escape', () => fireEvent.keyDown(screen.getByRole('dialog', { name: 'Edit Stream' }), { key: 'Escape' })],
      ['backdrop', () => fireEvent.click(container.querySelector('.drawer-backdrop') as HTMLElement)],
      ['Cancel', () => fireEvent.click(within(screen.getByRole('dialog', { name: 'Edit Stream' })).getByRole('button', { name: 'Cancel' }))],
    ];
    for (const [how, close] of closers) {
      await close();
      const confirm = screen.getByRole('dialog', { name: 'Discard Unsaved Changes' });
      expect(onclose, how).not.toHaveBeenCalled();
      await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Discard Unsaved Changes' })).toBeNull());
    }
    await fireEvent.keyDown(screen.getByRole('dialog', { name: 'Edit Stream' }), { key: 'Escape' });
    await fireEvent.click(screen.getByRole('button', { name: 'Discard' }));
    expect(onclose).toHaveBeenCalledTimes(1);
  });

  it('closes at once when nothing was edited', async () => {
    const onclose = vi.fn();
    render(StreamDrawer, { props: props({ editing: stream(), onclose }) });
    await fireEvent.click(tab('Connection'));
    await fireEvent.keyDown(screen.getByRole('dialog', { name: 'Edit Stream' }), { key: 'Escape' });
    expect(onclose).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('dialog', { name: 'Discard Unsaved Changes' })).toBeNull();
  });

  it('sections the Connection tab, and shows a UDP stream only the sections it takes', async () => {
    const { unmount } = render(StreamDrawer, { props: props({ editing: stream() }) });
    await fireEvent.click(tab('Connection'));
    for (const title of ['Balancing', 'Timeouts', 'Keepalive', 'Limits', 'PROXY protocol', 'Source']) {
      expect(screen.getByRole('heading', { name: title })).toBeInTheDocument();
    }
    const idle = screen.getByLabelText('Idle timeout (s)').closest('.form-row') as HTMLElement;
    expect(within(idle).getByLabelText('Total timeout (s)')).toBeInTheDocument();
    unmount();
    render(StreamDrawer, { props: props({ editing: stream({ protocol: 'udp', udp: udpSettings() }) }) });
    await fireEvent.click(tab('Connection'));
    expect(screen.queryByRole('heading', { name: 'Keepalive' })).toBeNull();
    expect(screen.getByRole('heading', { name: 'Timeouts' })).toBeInTheDocument();
  });

  it('offers the transfer toggle on a stream that can transfer, and saves it (Story 12.16)', async () => {
    const update = vi.spyOn(api, 'updateStream').mockResolvedValue({ data: stream({ transfer_on_upgrade: false }) });
    render(StreamDrawer, { props: props({ editing: stream({ transfer_on_upgrade: true }) }) });
    await fireEvent.click(tab('Connection'));
    expect(screen.getByRole('heading', { name: 'Hot upgrade' })).toBeInTheDocument();
    const toggle = screen.getByLabelText('Transfer connections on a hot upgrade') as HTMLInputElement;
    expect(toggle.checked).toBe(true);
    expect((toggle.closest('.form-group') as HTMLElement).textContent).toContain('node-wide setting');
    expect(screen.queryByTestId('stream-drains-on-upgrade')).toBeNull();
    await fireEvent.click(toggle);
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).toHaveBeenCalledWith('pg-id', expect.objectContaining({ transfer_on_upgrade: false }));
  });

  it('hides the toggle on a stream that drains for TLS, says why, and sends nothing for it', async () => {
    const update = vi.spyOn(api, 'updateStream').mockResolvedValue({ data: stream() });
    render(StreamDrawer, {
      props: props({ editing: stream({ upstream_tls: { skip_verify: false, alpn: [] }, drains_on_upgrade: true }) }),
    });
    await fireEvent.click(tab('Connection'));
    expect(screen.getByRole('heading', { name: 'Hot upgrade' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Transfer connections on a hot upgrade')).toBeNull();
    expect(screen.getByTestId('stream-drains-on-upgrade')).toHaveTextContent('terminates or originates TLS');
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).toHaveBeenCalledTimes(1);
    expect('transfer_on_upgrade' in update.mock.calls[0][1]).toBe(false);
  });

  it('previews a new stream from its draft and chips what it arms', async () => {
    render(StreamDrawer, { props: props() });
    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'db' } });
    await fireEvent.input(screen.getByLabelText('Port (first)'), { target: { value: '5432' } });
    expect(screen.getByText('db on 0.0.0.0:5432')).toBeInTheDocument();
    const chips = screen.getByRole('group', { name: 'Effective configuration summary' });
    expect(within(chips).getByText('TCP')).toBeInTheDocument();
  });

  it('lists a risky change above Save, in place of a standing warning', async () => {
    render(StreamDrawer, { props: props({ editing: stream() }) });
    expect(screen.queryByText(/Risky change/)).toBeNull();
    await fireEvent.click(screen.getByLabelText('Enabled'));
    expect(screen.getByRole('note')).toHaveTextContent(/Risky change before save:.*Stream disabled/);
  });

  it('leaves Enabled to the server on a create and offers it on an edit', () => {
    const { unmount } = render(StreamDrawer, { props: props() });
    expect(screen.queryByLabelText('Enabled')).toBeNull();
    unmount();
    render(StreamDrawer, { props: props({ editing: stream() }) });
    expect(screen.getByLabelText('Enabled')).toBeChecked();
  });

  it('words the group field as the route form does', () => {
    render(StreamDrawer, { props: props() });
    const group = screen.getByLabelText('Group');
    expect(group).toHaveAttribute('placeholder', GROUP_PLACEHOLDER);
    expect(group.closest('.form-group')?.textContent).toContain('filtering in the streams list');
  });

  it('shows the node selector in a fleet or when the stream carries one, as the route form does', async () => {
    clusterStatus.set({ role: 'standalone' } as ClusterStatus);
    const { unmount } = render(StreamDrawer, { props: props({ editing: stream() }) });
    expect(document.getElementById('stream-node_selector')).toBeNull();
    unmount();
    const update = vi.spyOn(api, 'updateStream').mockResolvedValue({ data: stream() });
    render(StreamDrawer, { props: props({ editing: stream({ node_selector: ['edge-1'] }) }) });
    const nodes = document.getElementById('stream-node_selector') as HTMLInputElement;
    expect(nodes.value).toBe('edge-1');
    await fireEvent.input(nodes, { target: { value: 'edge-1, edge-2' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update.mock.calls[0][1].node_selector).toEqual(['edge-1', 'edge-2']);
  });

  it('edits the source lists as CIDR chips, a malformed entry marked', async () => {
    render(StreamDrawer, { props: props({ editing: stream({ source_allow_cidrs: ['10.0.0.0/8', '10.0.0.0/99'] }) }) });
    await fireEvent.click(tab('Protection'));
    const allow = screen.getByRole('list', { name: 'Source allowlist' });
    expect(within(allow).getAllByRole('listitem').filter((c) => c.classList.contains('invalid'))).toHaveLength(1);
    expect(screen.getByText(/1 invalid entry/)).toBeInTheDocument();
  });

  it('lets a Viewer read a stream but not save it', () => {
    signIn('viewer');
    render(StreamDrawer, { props: props({ editing: stream() }) });
    expect(screen.queryByRole('button', { name: 'Update' })).toBeNull();
    expect(screen.getByLabelText('Name')).toBeDisabled();
    expect(screen.getByRole('note')).toHaveTextContent('Read-only');
  });

  it('opens a stream read-only for an Operator too, with the locked banner and no footer hint', () => {
    render(StreamDrawer, { props: props({ editing: stream(), readOnly: true }) });
    expect(screen.getByRole('heading', { name: 'Stream' })).toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent('Read-only');
    expect(screen.queryByRole('button', { name: 'Update' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Close' })).toBeInTheDocument();
    expect(screen.getByLabelText('Name')).toBeDisabled();
    expect(screen.queryByText(/An emptied number keeps its current value/)).toBeNull();
  });
});
