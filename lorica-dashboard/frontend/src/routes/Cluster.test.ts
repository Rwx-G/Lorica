import { render, screen, waitFor, within, fireEvent } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { auth } from '../lib/auth';
import { api, type StreamPortsEntry, type StreamStatus } from '../lib/api';
import {
  clusterStatus,
  type ClusterNodeResponse,
  type ClusterStatus,
  type FleetWafRow,
} from '../lib/cluster';
import { toasts } from '../lib/toast';
import Cluster from './Cluster.svelte';

function status(role: ClusterStatus['role']): ClusterStatus {
  return {
    role,
    build_version: '1.7.0',
    schema_version: 90,
    node_id: 'cp',
    node_name: 'control',
    // A follower names the control plane it dials; a control plane, the
    // address it advertises to joining nodes.
    control_plane: role === 'standalone' ? null : 'cp.example.com:9444',
    connection_state: role === 'follower' ? 'connected' : null,
    applied_config_generation: 4,
    applied_config_hash: 'abc',
    break_glass_until: null,
    fleet: [],
  };
}

function node(id: string, name: string, certificateIds: string[] = []): ClusterNodeResponse {
  // FLAT, matching `#[serde(flatten)]` on the server's registry row.
  // The first version of this fixture nested them under `node`, which
  // made every test here pass against a shape the API never sends.
  return {
    node_id: id,
    name,
    status: 'active',
    version: '1.7.0',
    schema_version: 1,
    applied_config_generation: 4,
    applied_config_hash: 'abc',
    last_seen_at: null,
    enrolled_at: '2026-09-09T00:00:00Z',
    connected: true,
    session_peer: '192.0.2.10:9444',
    session_last_seen_unix: null,
    // The server's verdict, flattened onto the row like the registry
    // fields above it. A fixture that omits it is a shape the API
    // never sends.
    drifted: false,
    applied_generation: 4,
    applied_hash: 'abc',
    from_live_session: true,
    selected_for_hostnames: [],
    certificate_ids: certificateIds,
    resources: null,
    stream_plane: null,
    stream_ports: [],
  };
}

function streamPort(id: string, name: string, portFirst: number, listenAddress = '0.0.0.0'): StreamPortsEntry {
  return { id, name, protocol: 'tcp', listen_address: listenAddress, port_first: portFirst, port_last: portFirst };
}

/** Open `name`'s drawer once the roster has loaded. */
async function openDrawer(name: string) {
  render(Cluster);
  await waitFor(() => expect(screen.getByText(name)).toBeInTheDocument());
  (screen.getAllByText(name)[0] as HTMLElement).click();
  await waitFor(() => expect(screen.getByLabelText('Node detail')).toBeInTheDocument());
  return screen.getByLabelText('Node detail');
}

function wafRow(nodeId: string, clientIp: string): FleetWafRow {
  return {
    id: 1,
    node_id: nodeId,
    rule_id: 942100,
    description: 'SQL injection',
    category: 'sqli',
    severity: 5,
    matched_field: 'ARGS:id',
    matched_value: "1 OR 1=1",
    timestamp: '2026-09-09T10:00:00Z',
    client_ip: clientIp,
    route_hostname: 'shop.example.com',
    action: 'block',
  };
}

function certificate(id: string, domain: string) {
  return {
    id,
    domain,
    san_domains: [],
    san_ips: [],
    fingerprint: 'ab',
    issuer: 'Test CA',
    subject: `CN=${domain}`,
    not_before: '2026-01-01T00:00:00Z',
    not_after: '2027-01-01T00:00:00Z',
    is_acme: false,
    acme_auto_renew: false,
    created_at: '2026-01-01T00:00:00Z',
    source: 'manual' as const,
    adcs_authority_id: null,
    adcs_template: null,
    adcs_template_oid: null,
    adcs_request_id: null,
  };
}

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  vi.spyOn(api, 'getFleetBans').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'listCertificates').mockResolvedValue({ data: { certificates: [] } });
  vi.spyOn(api, 'listClusterTokens').mockResolvedValue({ data: [] });
  vi.spyOn(api, 'getStreamStatus').mockResolvedValue({ data: { streams: [] } });
  vi.spyOn(api, 'getClusterReplication').mockResolvedValue({
    data: {
      current_generation: 4,
      current_hash: 'abc',
      in_flight: null,
      last: null,
      policy_state_reset_by_restart: true,
    },
  });
  vi.spyOn(api, 'getClusterDrift').mockResolvedValue({
    data: { current_generation: 4, current_hash: 'abc', drifted: [], in_sync: 0, quarantined: [] },
  });
});

afterEach(() => {
  clusterStatus.set(null);
  auth.set({ status: 'unauthenticated' });
});

describe('Cluster page, the control plane in the roster', () => {
  function stream(id: string, bind: StreamStatus['bind']): StreamStatus {
    return { id, name: id, protocol: 'tcp', bind, nodes: [], counters: null };
  }

  /** The cells of the control plane's row, once the roster is on screen. */
  async function ownRow(): Promise<(string | undefined)[]> {
    const link = await screen.findByRole('link', { name: 'This node' });
    const row = link.closest('tr') as HTMLElement;
    return within(row)
      .getAllByRole('cell')
      .map((cell) => cell.textContent?.replace(/\s+/g, ' ').trim());
  }

  it('comes first, with its own version, schema, generation and streams', async () => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [node('id-a', 'edge-a')] });
    vi.mocked(api.getStreamStatus).mockResolvedValue({
      data: {
        streams: [
          stream('s1', { state: 'bound' }),
          stream('s2', { state: 'bound' }),
          stream('s3', { state: 'failed' }),
          // Targeted at a follower only.
          stream('s4', null),
        ],
      },
    });
    render(Cluster);
    expect(await ownRow()).toEqual([
      'This node cp.example.com:9444',
      'control plane',
      '-',
      '1.7.0',
      '90',
      '4',
      '2 bound 1 failed',
      '-',
    ]);
    const names = screen.getAllByRole('row').map((row) => row.textContent ?? '');
    expect(names.findIndex((n) => n.includes('This node'))).toBeLessThan(names.findIndex((n) => n.includes('edge-a')));
  });

  it('is listed before any node enrolled, and says nothing of streams it could not read', async () => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [] });
    vi.mocked(api.getStreamStatus).mockResolvedValue({ error: { code: 'internal', message: 'boom' } });
    render(Cluster);
    expect((await ownRow())[6]).toBe('-');
    expect(screen.getByText(/No node has enrolled yet/)).toBeInTheDocument();
  });
});

describe('Cluster page, node drawer', () => {
  it('discards a response for a node the operator has moved off', async () => {
    // The race this pins: open node A, open node B before A answers,
    // A lands last. Without a guard the drawer shows A's WAF events
    // under B's name, which in the incident this drawer exists for is
    // worse than showing nothing at all.
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [node('id-a', 'edge-a'), node('id-b', 'edge-b')],
    });

    // Held in an object so the assignment inside the mock does not
    // narrow the binding to `never` for the later call.
    const slow: { release?: () => void } = {};
    vi.spyOn(api, 'getFleetWafEvents').mockImplementation((params) => {
      if (params.node === 'id-a') {
        return new Promise((resolve) => {
          slow.release = () =>
            resolve({ data: { rows: [wafRow('id-a', '192.0.2.11')], next_cursor: null } });
        });
      }
      return Promise.resolve({
        data: { rows: [wafRow('id-b', '192.0.2.22')], next_cursor: null },
      });
    });

    render(Cluster);
    await waitFor(() => expect(screen.getByText('edge-a')).toBeInTheDocument());

    (screen.getAllByText('edge-a')[0] as HTMLElement).click();
    // The effect has to run between the two clicks. Svelte batches
    // them otherwise, `drawerLoadedFor` goes straight to B, and A's
    // request is never made: a correct outcome, but not the one this
    // test is about.
    await waitFor(() => expect(slow.release).toBeDefined());

    (screen.getAllByText('edge-b')[0] as HTMLElement).click();
    await waitFor(() => expect(screen.getByText('192.0.2.22')).toBeInTheDocument());

    // A's slow response lands now, on a drawer showing B.
    slow.release?.();
    await Promise.resolve();

    expect(screen.queryByText('192.0.2.11')).toBeNull();
    expect(screen.getByText('192.0.2.22')).toBeInTheDocument();
  });

  it('lists the certificates the control plane says the node receives', async () => {
    // Not derived from `selected_for_hostnames`: that field omits
    // fleet-wide routes, so a node holding every fleet-wide
    // certificate used to be shown as holding none.
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [node('id-a', 'edge-a', ['cert-fleetwide'])],
    });
    vi.spyOn(api, 'getFleetWafEvents').mockResolvedValue({
      data: { rows: [], next_cursor: null },
    });
    vi.mocked(api.listCertificates).mockResolvedValue({
      data: {
        certificates: [
          certificate('cert-fleetwide', 'shop.example.com'),
          certificate('cert-other', 'unrelated.example.com'),
        ],
      },
    });

    render(Cluster);
    await waitFor(() => expect(screen.getByText('edge-a')).toBeInTheDocument());
    (screen.getAllByText('edge-a')[0] as HTMLElement).click();

    await waitFor(() => expect(screen.getByText('shop.example.com')).toBeInTheDocument());
    expect(screen.queryByText('unrelated.example.com')).toBeNull();
  });

  it('says a failed read failed rather than reporting nothing to report', async () => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [node('id-a', 'edge-a')] });
    vi.spyOn(api, 'getFleetWafEvents').mockResolvedValue({
      error: { code: 'internal', message: 'the telemetry database is not open' },
    });

    render(Cluster);
    await waitFor(() => expect(screen.getByText('edge-a')).toBeInTheDocument());
    (screen.getAllByText('edge-a')[0] as HTMLElement).click();

    await waitFor(() =>
      expect(screen.getByText(/the telemetry database is not open/)).toBeInTheDocument(),
    );
  });
});

describe('Cluster page, stream bindings', () => {
  beforeEach(() => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'getFleetWafEvents').mockResolvedValue({ data: { rows: [], next_cursor: null } });
  });

  it('shows a failed binding with its kind and OS error, and the rest as bound', async () => {
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [
        {
          ...node('id-a', 'edge-a'),
          stream_ports: [streamPort('s-pg', 'pg', 5432), streamPort('s-smtp', 'smtp', 6000)],
          stream_plane: {
            bound_count: 1,
            listen_sockets_used: 1,
            bindings: [
              {
                stream_id: 's-smtp',
                stream_name: 'smtp',
                state: 'failed',
                kind: 'address_in_use',
                os_error: 'Address already in use (os error 98)',
                port: 6000,
                since: '2026-11-14T10:00:00Z',
              },
            ],
            truncated: false,
            fd_limit: 65536,
            worker_count: 4,
          },
        },
      ],
    });

    const drawer = await openDrawer('edge-a');
    const pgRow = within(drawer).getByText('pg').closest('tr') as HTMLElement;
    expect(within(pgRow).getByText('bound')).toHaveClass('badge', 'badge-green');
    const smtpRow = within(drawer).getByText('smtp').closest('tr') as HTMLElement;
    expect(within(smtpRow).getByText('failed')).toHaveClass('badge', 'badge-red');
    expect(within(drawer).getByText('address_in_use')).toBeInTheDocument();
    expect(within(drawer).getByText('Address already in use (os error 98)')).toBeInTheDocument();
    expect(within(drawer).getByText(/fd limit 65536, 4 workers/)).toBeInTheDocument();

    // The fleet table counts it too, so a failure shows without opening a drawer.
    const tableRow = screen.getAllByText('edge-a')[0].closest('tr') as HTMLElement;
    expect(within(tableRow).getByText('1 failed')).toHaveClass('badge', 'badge-red');
  });

  it('reads the unknown the server sends under drift as unknown', async () => {
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [
        {
          ...node('id-a', 'edge-a'),
          drifted: true,
          stream_ports: [streamPort('s-pg', 'pg', 5432)],
          stream_plane: {
            bound_count: 0,
            listen_sockets_used: 0,
            bindings: [{ stream_id: 's-pg', stream_name: 'pg', state: 'unknown' }],
            truncated: false,
          },
        },
      ],
    });

    const drawer = await openDrawer('edge-a');
    const row = within(drawer).getByText('pg').closest('tr') as HTMLElement;
    expect(within(row).getByText('unknown')).toHaveClass('badge', 'badge-gray');
    expect(within(drawer).getByText(/cannot be vouched for/)).toBeInTheDocument();
    // A Viewer's view carries no fd figures; the summary does not invent them.
    expect(within(drawer).queryByText(/fd limit/)).toBeNull();
  });

  it('claims no state for a node that has not reported yet', async () => {
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [{ ...node('id-a', 'edge-a'), stream_ports: [streamPort('s-pg', 'pg', 5432)] }],
    });

    const drawer = await openDrawer('edge-a');
    expect(within(drawer).getByText('This node has not reported its stream bindings yet.')).toBeInTheDocument();
    const row = within(drawer).getByText('pg').closest('tr') as HTMLElement;
    expect(within(row).queryByText('bound')).toBeNull();
  });

  it('lists the stream ports a pending node will open, fleet-wide ones included', async () => {
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [
        {
          ...node('id-a', 'edge-a'),
          status: 'pending',
          stream_ports: [
            streamPort('s-pg', 'pg', 5432),
            { ...streamPort('s-dns', 'dns-fleetwide', 53, '::'), protocol: 'udp' },
          ],
        },
      ],
    });

    const drawer = await openDrawer('edge-a');
    const ports = within(drawer).getByRole('list', { name: 'Stream ports' });
    expect(within(ports).getByText(/TCP\s+0\.0\.0\.0:5432/)).toBeInTheDocument();
    expect(within(ports).getByText(/UDP\s+\[::\]:53/)).toBeInTheDocument();
    expect(within(ports).getByText(/dns-fleetwide/)).toBeInTheDocument();
  });

  it('names a binding outside the stream ports, and marks one no longer configured', async () => {
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [
        {
          ...node('id-a', 'edge-a'),
          stream_ports: [streamPort('s-pg', 'pg', 5432)],
          stream_plane: {
            bound_count: 1,
            listen_sockets_used: 1,
            bindings: [
              { stream_id: 's-old', stream_name: 'legacy-smtp', state: 'failed', kind: 'source_ports', os_error: 'no source port left', port: 25 },
              { stream_id: '5f0c0000-0000-4000-8000-000000000000', stream_name: null, state: 'pending' },
            ],
            truncated: false,
          },
        },
      ],
    });

    const drawer = await openDrawer('edge-a');
    const named = within(drawer).getByText('legacy-smtp').closest('tr') as HTMLElement;
    expect(within(named).getByText('failed')).toHaveClass('badge-red');
    expect(within(named).queryByText('not in this configuration')).toBeNull();
    expect(within(drawer).getByText('source_ports')).toBeInTheDocument();
    const gone = within(drawer).getByText(/5f0c0000-0000-4000-8000-000000000000/).closest('tr') as HTMLElement;
    expect(within(gone).getByText('not in this configuration')).toBeInTheDocument();
  });

  it('says a pending node no stream targets opens no stream port', async () => {
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [{ ...node('id-a', 'edge-a'), status: 'pending' }],
    });

    const drawer = await openDrawer('edge-a');
    expect(within(drawer).getByText(/opens no stream port/)).toBeInTheDocument();
  });
});

describe('Cluster page, revocation', () => {
  it('keeps the certificates a revoked node walks off with on screen', async () => {
    // Revocation cuts access, not possession: the node keeps the
    // private keys it held. A toast scrolls away; the list stays
    // until the operator dismisses it.
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [node('id-a', 'edge-a', ['cert-1'])],
    });
    vi.spyOn(api, 'getFleetWafEvents').mockResolvedValue({
      data: { rows: [], next_cursor: null },
    });
    vi.mocked(api.listCertificates).mockResolvedValue({
      data: { certificates: [certificate('cert-1', 'fleet.example.com')] },
    });
    vi.spyOn(api, 'revokeClusterNode').mockResolvedValue({
      data: {
        node_id: 'id-a',
        name: 'edge-a',
        newly_revoked: true,
        session_ended: true,
        certificates_to_reissue: ['cert-1'],
        revocation_list_refreshed: true,
      },
    });

    render(Cluster);
    await waitFor(() => expect(screen.getByText('edge-a')).toBeInTheDocument());
    (screen.getAllByText('edge-a')[0] as HTMLElement).click();
    await waitFor(() => expect(screen.getByText('Revoke node')).toBeInTheDocument());
    (screen.getByText('Revoke node') as HTMLElement).click();
    await waitFor(() => expect(screen.getByText('Revoke')).toBeInTheDocument());
    (screen.getByText('Revoke') as HTMLElement).click();

    await waitFor(() =>
      expect(screen.getByText(/keeps the private key of 1 certificate/)).toBeInTheDocument(),
    );
    expect(screen.getByText('cert-1')).toBeInTheDocument();
    expect(screen.getByText(/fleet\.example\.com/)).toBeInTheDocument();
  });
});

describe('Cluster page, an incomplete revocation', () => {
  it('keeps the certificates to re-issue and says a retry is owed', async () => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [node('id-a', 'edge-a', ['cert-1'])] });
    vi.spyOn(api, 'getFleetWafEvents').mockResolvedValue({ data: { rows: [], next_cursor: null } });
    vi.spyOn(api, 'revokeClusterNode').mockResolvedValue({
      data: {
        node_id: 'id-a',
        name: 'edge-a',
        newly_revoked: true,
        session_ended: true,
        certificates_to_reissue: ['cert-1'],
        revocation_list_refreshed: false,
      },
    });
    toasts.set([]);

    render(Cluster);
    await waitFor(() => expect(screen.getByText('edge-a')).toBeInTheDocument());
    (screen.getAllByText('edge-a')[0] as HTMLElement).click();
    await fireEvent.click(await screen.findByText('Revoke node'));
    await fireEvent.click(await screen.findByText('Revoke'));

    await waitFor(() => expect(screen.getByText(/keeps the private key of 1 certificate/)).toBeInTheDocument());
    expect(get(toasts).some((t) => t.type === 'error' && t.message.includes('could not be rebuilt'))).toBe(true);
  });
});

/**
 * A variant class (`btn-primary`, `btn-cancel`, ...) only sets colours;
 * padding, radius and font come from the `btn` base class in `app.css`.
 * This page shipped with bare variants, which rendered as unstyled
 * browser buttons.
 */
function expectVariantButtonsHaveBase() {
  const variants = Array.from(document.querySelectorAll('button')).filter((b) =>
    /\bbtn-(primary|secondary|danger|cancel)\b/.test(b.className),
  );
  expect(variants.length).toBeGreaterThan(0);
  for (const button of variants) expect(button).toHaveClass('btn');
}

describe('Cluster page, button styles', () => {
  it('gives the page, drawer and add-node dialog buttons the shared base class', async () => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [node('id-a', 'edge-a')] });
    vi.spyOn(api, 'getFleetWafEvents').mockResolvedValue({
      data: { rows: [], next_cursor: null },
    });

    render(Cluster);
    await waitFor(() => expect(screen.getByText('edge-a')).toBeInTheDocument());
    (screen.getAllByText('edge-a')[0] as HTMLElement).click();
    await waitFor(() => expect(screen.getByText('Revoke node')).toBeInTheDocument());
    screen.getByRole('button', { name: '+ Add Node' }).click();
    await waitFor(() => expect(screen.getByText('Mint token')).toBeInTheDocument());

    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveClass('btn', 'btn-cancel');
    expect(screen.getByRole('button', { name: 'Mint token' })).toHaveClass('btn', 'btn-primary');
    expectVariantButtonsHaveBase();
  });

  it('gives the follower controls the shared base class', async () => {
    clusterStatus.set(status('follower'));

    render(Cluster);
    await waitFor(() => expect(screen.getByText('Open break-glass')).toBeInTheDocument());

    expect(screen.getByRole('button', { name: 'Leave the fleet' })).toHaveClass('btn', 'btn-danger');
    expectVariantButtonsHaveBase();
  });

  it('renders the node status and connection as the shared badges', async () => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [{ ...node('id-a', 'edge-a'), status: 'pending', connected: false }],
    });

    render(Cluster);
    await waitFor(() => expect(screen.getByText('edge-a')).toBeInTheDocument());

    expect(screen.getByText('pending')).toHaveClass('badge', 'badge-orange');
    expect(screen.getByText('offline')).toHaveClass('badge', 'badge-gray');
  });
});

describe('Cluster page, follower controls', () => {
  it('offers break-glass and leave on a follower', async () => {
    // Story 9.7 AC #7 banners the read-only state; these two are the
    // only ways out of it. Gating them on read-only mode, as the first
    // pass did, left an operator on an unreachable edge with an alarm
    // and no lever.
    clusterStatus.set(status('follower'));
    // The roster lives on the control plane: a follower answers 409, so
    // the page must not ask, let alone every ten seconds.
    const roster = vi.spyOn(api, 'listClusterNodes');

    render(Cluster);

    await waitFor(() => expect(screen.getByText('Open break-glass')).toBeInTheDocument());
    expect(screen.getByText('Leave the fleet')).toBeInTheDocument();
    expect(roster).not.toHaveBeenCalled();
    expect(api.listCertificates).not.toHaveBeenCalled();
    expect(screen.queryByText(/error|409/i)).toBeNull();
  });

  it('offers neither on a control plane, which owns the configuration', async () => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [] });

    render(Cluster);

    await waitFor(() => expect(screen.getByText('+ Add Node')).toBeInTheDocument());
    expect(screen.queryByText('Open break-glass')).toBeNull();
    expect(screen.queryByText('Leave the fleet')).toBeNull();
  });

  it('hides them from an operator, who cannot open a window either way', async () => {
    auth.set({ status: 'authenticated', username: 'ops', role: 'operator' });
    clusterStatus.set(status('follower'));

    render(Cluster);

    await waitFor(() =>
      expect(screen.getByText(/configuration is replaced from the control plane/)).toBeInTheDocument(),
    );
    expect(screen.queryByText('Open break-glass')).toBeNull();
  });
});

describe('Cluster page, who reads the roster', () => {
  it('a Viewer on the control plane makes no roster request and is told why', async () => {
    auth.set({ status: 'authenticated', username: 'v', role: 'viewer' });
    clusterStatus.set(status('control_plane'));
    const roster = vi.spyOn(api, 'listClusterNodes');

    render(Cluster);

    await waitFor(() => expect(screen.getByText(/shown to Operators and above/)).toBeInTheDocument());
    expect(roster).not.toHaveBeenCalled();
    expect(api.getClusterReplication).not.toHaveBeenCalled();
  });
});

describe('Cluster page, adding a node', () => {
  it('builds the join command from the address this control plane advertises', async () => {
    clusterStatus.set({ ...status('control_plane'), control_plane: 'cp.internal:9444', enrollment: 'cp.internal:9500' });
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [] });
    vi.spyOn(api, 'mintClusterToken').mockResolvedValue({
      data: {
        token: 'secret',
        public_id: 'pub',
        expires_at: new Date(Date.now() + 600_000).toISOString(),
        bound_node_name: 'edge-01',
        bound_source_cidr: null,
      },
    });

    render(Cluster);
    await waitFor(() => expect(screen.getByText('+ Add Node')).toBeInTheDocument());
    await fireEvent.click(screen.getByRole('button', { name: '+ Add Node' }));
    await fireEvent.input(screen.getByLabelText('Node name'), { target: { value: 'edge-01' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Mint token' }));

    await waitFor(() =>
      expect(screen.getByText('lorica cluster join --control-plane cp.internal:9444 --enrollment cp.internal:9500 --token-stdin')).toBeInTheDocument(),
    );
    // Editable: a node may reach the control plane by another name.
    await fireEvent.input(screen.getByLabelText('Control plane address the new node dials'), {
      target: { value: 'lb.example.com:9444' },
    });
    expect(screen.getByText(/--control-plane lb.example.com:9444 /)).toBeInTheDocument();
    expect(screen.queryByText(/cp\.example\.com/)).toBeNull();
  });

  it('accepts the shortest lifetime the server does', async () => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [] });
    render(Cluster);
    await waitFor(() => expect(screen.getByText('+ Add Node')).toBeInTheDocument());
    await fireEvent.click(screen.getByRole('button', { name: '+ Add Node' }));
    expect(screen.getByLabelText('Valid for (seconds)')).toHaveAttribute('min', '1');
  });
});

describe('Cluster page, after an action', () => {
  it('re-reads the status after opening break-glass, so the controls follow', async () => {
    clusterStatus.set(status('follower'));
    vi.spyOn(api, 'openBreakGlass').mockResolvedValue({
      data: { active: true, until: '2099-01-01T00:00:00Z', remaining_s: 900 },
    });
    const reread = vi
      .spyOn(api, 'getClusterStatus')
      .mockResolvedValue({ data: { ...status('follower'), break_glass_until: '2099-01-01T00:00:00Z' } });

    render(Cluster);
    await fireEvent.click(await screen.findByRole('button', { name: 'Open break-glass' }));

    await waitFor(() => expect(reread).toHaveBeenCalled());
    await waitFor(() => expect(screen.getByRole('button', { name: 'Close break-glass' })).toBeInTheDocument());
  });

  it('refuses an empty break-glass window before sending it', async () => {
    clusterStatus.set(status('follower'));
    const open = vi.spyOn(api, 'openBreakGlass');
    render(Cluster);
    const input = await screen.findByLabelText('Window (seconds)');
    await fireEvent.input(input, { target: { value: '' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Open break-glass' }));
    expect(open).not.toHaveBeenCalled();
  });

  it('a leave makes the page standalone without a reload', async () => {
    clusterStatus.set(status('follower'));
    vi.spyOn(api, 'leaveCluster').mockResolvedValue({
      data: { node_id: 'n1', control_plane_notified: true },
    });
    vi.spyOn(api, 'getClusterStatus').mockResolvedValue({ data: status('standalone') });

    render(Cluster);
    await fireEvent.click(await screen.findByRole('button', { name: 'Leave the fleet' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Leave' }));

    await waitFor(() => expect(get(clusterStatus)?.role).toBe('standalone'));
    await waitFor(() => expect(screen.getByText('This node is not part of a fleet.')).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: 'Leave the fleet' })).toBeNull();
  });
});

describe('Cluster page, roster figures', () => {
  it('shows the generation the drift verdict was formed against, and flags a version skew', async () => {
    clusterStatus.set({ ...status('control_plane'), build_version: '1.11.0' });
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [
        {
          ...node('id-a', 'edge-a'),
          version: '1.10.9',
          applied_config_generation: 3,
          applied_generation: 9,
          drifted: true,
        },
      ],
    });

    render(Cluster);
    await waitFor(() => expect(screen.getByText('edge-a')).toBeInTheDocument());
    const row = screen.getByText('edge-a').closest('tr') as HTMLElement;
    expect(within(row).getByText(/^\s*9\s*$/)).toBeInTheDocument();
    expect(within(row).getByText('skew')).toHaveAttribute('title', 'Runs 1.10.9; this control plane runs 1.11.0');
    expect(within(row).getByText('drift')).toBeInTheDocument();
  });

  it('flags no skew on a node at the control plane version', async () => {
    clusterStatus.set({ ...status('control_plane'), build_version: '1.7.0' });
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [node('id-a', 'edge-a')] });
    render(Cluster);
    await waitFor(() => expect(screen.getByText('edge-a')).toBeInTheDocument());
    expect(screen.queryByText('skew')).toBeNull();
  });
});

describe('Cluster page, join tokens', () => {
  it('lists the tokens and withdraws a live one', async () => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [] });
    const live = {
      public_id: 'pub-live',
      state: 'unused' as const,
      created_at: '2026-11-30T00:00:00Z',
      expires_at: new Date(Date.now() + 600_000).toISOString(),
      created_by: 'admin',
      bound_node_name: 'edge-09',
      bound_source_cidr: null,
      burned_at: null,
      burned_by_node_id: null,
    };
    const burned = { ...live, public_id: 'pub-burned', state: 'burned' as const, bound_node_name: 'edge-01' };
    vi.mocked(api.listClusterTokens)
      .mockResolvedValueOnce({ data: [live, burned] })
      .mockResolvedValue({ data: [{ ...live, state: 'revoked' as const }, burned] });
    const withdraw = vi.spyOn(api, 'revokeClusterToken').mockResolvedValue({ data: undefined });

    render(Cluster);
    const section = await screen.findByLabelText('Join tokens');
    await waitFor(() => expect(within(section).getByText('pub-live')).toBeInTheDocument());
    expect(within(section).getByText(/1 live token/)).toBeInTheDocument();
    // Only the live token can be withdrawn.
    expect(within(section).getAllByRole('button', { name: /^Withdraw / })).toHaveLength(1);

    await fireEvent.click(within(section).getByRole('button', { name: /^Withdraw / }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Withdraw' }));
    await waitFor(() => expect(withdraw).toHaveBeenCalledWith('pub-live'));
    await waitFor(() => expect(within(section).getByText('withdrawn')).toBeInTheDocument());
  });

  it('is not offered to an operator', async () => {
    auth.set({ status: 'authenticated', username: 'ops', role: 'operator' });
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [] });
    render(Cluster);
    await waitFor(() => expect(screen.getByText(/No node has enrolled yet/)).toBeInTheDocument());
    expect(screen.queryByLabelText('Join tokens')).toBeNull();
    expect(api.listClusterTokens).not.toHaveBeenCalled();
  });
});

describe('Cluster page, replication and drift', () => {
  it('reports the last round, its failures by node name, and the drifted nodes', async () => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [node('id-a', 'edge-a'), node('id-b', 'edge-b')] });
    vi.mocked(api.getClusterReplication).mockResolvedValue({
      data: {
        current_generation: 12,
        current_hash: 'feedfacecafebeef',
        in_flight: null,
        policy_state_reset_by_restart: false,
        last: {
          generation: 12,
          hash: 'feedfacecafebeef',
          targets: ['id-a', 'id-b'],
          prepared: ['id-a'],
          evicted: [{ node_id: 'id-b', reason: 'prepare timed out' }],
          rejected: [],
          committed: ['id-a'],
          commit_failed: [],
          skipped_quarantined: [],
          skipped_break_glass: [],
          aborted: false,
          split_fleet: false,
        },
      },
    });
    vi.mocked(api.getClusterDrift).mockResolvedValue({
      data: {
        current_generation: 12,
        current_hash: 'feedfacecafebeef',
        in_sync: 1,
        quarantined: [],
        drifted: [
          {
            node_id: 'id-b',
            name: 'edge-b',
            status: 'active',
            connected: true,
            applied_generation: 11,
            applied_hash: 'abc',
            break_glass: false,
            quarantined: false,
            since: '2026-11-30T00:00:00Z',
            age_s: 125,
          },
        ],
      },
    });

    render(Cluster);
    const panel = await screen.findByLabelText('Replication and drift');
    await waitFor(() => expect(within(panel).getByText(/1 of 2 nodes applied it/)).toBeInTheDocument());
    expect(within(panel).getByText('edge-b', { selector: 'strong' })).toBeInTheDocument();
    expect(within(panel).getByText('prepare timed out')).toBeInTheDocument();
    expect(within(panel).getByText(/1 node in sync, 1 drifted/)).toBeInTheDocument();
    expect(within(panel).getByText('2m')).toBeInTheDocument();
  });

  it('says so when no round has run since the control plane started', async () => {
    clusterStatus.set(status('control_plane'));
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({ data: [] });
    render(Cluster);
    const panel = await screen.findByLabelText('Replication and drift');
    await waitFor(() => expect(within(panel).getByText(/No round has run/)).toBeInTheDocument());
  });
});
