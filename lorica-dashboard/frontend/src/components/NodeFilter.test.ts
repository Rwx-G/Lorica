import { render, screen, waitFor } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api } from '../lib/api';
import { auth } from '../lib/auth';
import { ALL_FOLLOWERS, clusterStatus, type ClusterStatus } from '../lib/cluster';
import NodeFilter from './NodeFilter.svelte';

function status(role: ClusterStatus['role']): ClusterStatus {
  return {
    role,
    build_version: '1.7.0',
    schema_version: 90,
    node_id: 'node-a',
    node_name: 'edge-01',
    control_plane: role === 'follower' ? 'cp.example.com:9444' : null,
    connection_state: null,
    applied_config_generation: 4,
    applied_config_hash: 'abc',
    break_glass_until: null,
    fleet: [],
  };
}

function node(id: string, name: string, state: 'pending' | 'active' | 'revoked') {
  // FLAT, matching `#[serde(flatten)]` on the server's registry row.
  return {
    node_id: id,
    name,
    status: state,
    version: '1.7.0',
    schema_version: 1,
    applied_config_generation: 4,
    applied_config_hash: 'abc',
    last_seen_at: null,
    enrolled_at: '2026-09-09T00:00:00Z',
    connected: true,
    session_peer: null,
    session_last_seen_unix: null,
    // The server's verdict, flattened onto the row like the registry
    // fields above it. A fixture that omits it is a shape the API
    // never sends.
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

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
});

afterEach(() => {
  clusterStatus.set(null);
  auth.set({ status: 'unauthenticated' });
});

describe('NodeFilter', () => {
  it('offers this node and each follower, and no aggregate unless asked', async () => {
    // The SLA page shows one node at a time (Story 9.7 AC #5): there
    // is no fleet figure to offer.
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [node('node-b', 'edge-02', 'active')],
    });
    clusterStatus.set(status('control_plane'));
    render(NodeFilter, { props: { value: '', onchange: () => {} } });
    await waitFor(() => expect(screen.getByText('edge-02')).toBeInTheDocument());
    expect(screen.getByRole('option', { name: 'This node' })).toHaveValue('');
    expect(screen.queryByText('All followers')).toBeNull();
  });

  it('offers every follower at once under a value no node id takes', async () => {
    // `''` stays this node even where the fan-in aggregate is offered:
    // the control plane's own rows are never fanned in, so the
    // aggregate cannot stand for "all nodes" (the 1.10.8 regression).
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [node('node-b', 'edge-02', 'active')],
    });
    clusterStatus.set(status('control_plane'));
    render(NodeFilter, { props: { value: '', onchange: () => {}, offerAllFollowers: true } });
    await waitFor(() => expect(screen.getByText('edge-02')).toBeInTheDocument());
    expect(screen.getByRole('option', { name: 'This node' })).toHaveValue('');
    expect(screen.getByRole('option', { name: 'All followers' })).toHaveValue(ALL_FOLLOWERS);
    expect(screen.queryByText('All nodes')).toBeNull();
  });

  it('renders nothing on a follower, which has no roster to list', async () => {
    const list = vi.spyOn(api, 'listClusterNodes');
    clusterStatus.set(status('follower'));
    const { container } = render(NodeFilter, {
      props: { value: '', onchange: () => {}, offerAllFollowers: true },
    });
    await Promise.resolve();
    expect(container.querySelector('select')).toBeNull();
    expect(list).not.toHaveBeenCalled();
  });

  it('renders nothing for a viewer, whose roster read is 403', async () => {
    // Fleet reads sit at the Operator floor since the Epic 9 close;
    // a select that cannot be populated is worse than none.
    auth.set({ status: 'authenticated', username: 'v', role: 'viewer' });
    const list = vi.spyOn(api, 'listClusterNodes');
    clusterStatus.set(status('control_plane'));
    const { container } = render(NodeFilter, {
      props: { value: '', onchange: () => {} },
    });
    await Promise.resolve();
    expect(container.querySelector('select')).toBeNull();
    expect(list).not.toHaveBeenCalled();
  });

  it('renders nothing at all on a standalone install', async () => {
    // AC #5 says hidden entirely, not disabled: a select with one
    // option would suggest a cluster that is not there.
    const list = vi.spyOn(api, 'listClusterNodes');
    clusterStatus.set(status('standalone'));
    const { container } = render(NodeFilter, {
      props: { value: '', onchange: () => {} },
    });
    expect(container.querySelector('select')).toBeNull();
    expect(list).not.toHaveBeenCalled();
  });

  it('renders nothing before the cluster status is known', () => {
    // `null` is "not read yet", which is not the same as standalone.
    // Rendering an empty filter here would flash a control that then
    // disappears on a standalone node.
    const { container } = render(NodeFilter, {
      props: { value: '', onchange: () => {} },
    });
    expect(container.querySelector('select')).toBeNull();
  });

  it('populates when the status arrives after it mounted', async () => {
    // The regression this pins: the roster load used to run once at
    // mount, and `clusterStatus` is filled by an async read. A
    // component that mounted first returned early and never loaded, so
    // on a real cluster the select appeared a moment later with one
    // option until the page was navigated away from and back.
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [node('id-a', 'edge-01', 'active')],
    });
    render(NodeFilter, { props: { value: '', onchange: () => {} } });
    clusterStatus.set(status('control_plane'));

    await waitFor(() => expect(screen.getByText('edge-01')).toBeInTheDocument());
  });

  it('lists the fleet, leaving out revoked nodes', async () => {
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [
        node('id-a', 'edge-01', 'active'),
        node('id-b', 'edge-02', 'pending'),
        node('id-c', 'edge-gone', 'revoked'),
      ],
    });
    clusterStatus.set(status('control_plane'));
    render(NodeFilter, { props: { value: '', onchange: () => {} } });

    await waitFor(() => expect(screen.getByText('edge-01')).toBeInTheDocument());
    // A pending node produces rows the moment it connects, so it
    // belongs in the filter; a revoked one never will again.
    expect(screen.getByText('edge-02')).toBeInTheDocument();
    expect(screen.queryByText('edge-gone')).toBeNull();
  });

  it('retries a failed roster read on the next status poll', async () => {
    // The status store emits on every poll while the visibility gate
    // stays true, so the retry has to follow the store itself.
    const list = vi
      .spyOn(api, 'listClusterNodes')
      .mockResolvedValueOnce({ error: { code: 'internal', message: 'nope' } })
      .mockResolvedValue({ data: [node('id-a', 'edge-01', 'active')] });
    clusterStatus.set(status('control_plane'));
    render(NodeFilter, { props: { value: '', onchange: () => {} } });
    await waitFor(() => expect(list).toHaveBeenCalledTimes(1));
    expect(screen.queryByText('edge-01')).toBeNull();

    clusterStatus.set(status('control_plane'));
    await waitFor(() => expect(screen.getByText('edge-01')).toBeInTheDocument());
    expect(list).toHaveBeenCalledTimes(2);
  });

  it('keeps this node and every follower when the roster read fails', async () => {
    // The filter is an aid, not a gate. A failed roster read must
    // leave the page usable rather than trap it on one node.
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      error: { code: 'internal', message: 'nope' },
    });
    clusterStatus.set(status('control_plane'));
    render(NodeFilter, { props: { value: '', onchange: () => {}, offerAllFollowers: true } });

    await waitFor(() => expect(screen.getByText('All followers')).toBeInTheDocument());
    expect(screen.getByText('This node')).toBeInTheDocument();
  });
});
