import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api } from '../../lib/api';
import { auth } from '../../lib/auth';
import { clusterStatus, type ClusterStatus, type ClusterNodeResponse } from '../../lib/cluster';
import { ROUTE_DEFAULTS, formStateToUpdateRequest, type RouteFormState } from '../../lib/route-form';
import { reactive } from '../../test-reactive.svelte';
import GeneralTab from './GeneralTab.svelte';

function routeForm(overrides: Partial<RouteFormState> = {}): RouteFormState {
  return reactive({ ...ROUTE_DEFAULTS, hostname: 'a.example.com', ...overrides });
}

function status(role: ClusterStatus['role']): ClusterStatus {
  return {
    role,
    build_version: '1.11.0',
    schema_version: 90,
    node_id: 'n0',
    node_name: 'cp',
    control_plane: null,
    connection_state: null,
    applied_config_generation: 1,
    applied_config_hash: 'h',
    break_glass_until: null,
    fleet: [],
  };
}

function node(name: string, nodeStatus: ClusterNodeResponse['status'] = 'active'): ClusterNodeResponse {
  return { node_id: `id-${name}`, name, status: nodeStatus } as ClusterNodeResponse;
}

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
});

afterEach(() => {
  clusterStatus.set(null);
  auth.set({ status: 'unauthenticated' });
});

describe('GeneralTab node selector', () => {
  it('stays hidden on a standalone node with no selector', () => {
    clusterStatus.set(status('standalone'));
    render(GeneralTab, { props: { form: routeForm(), editing: true } });
    expect(document.getElementById('route-node-selector')).toBeNull();
  });

  it('shows a selector the route carries even outside a fleet', () => {
    clusterStatus.set(status('standalone'));
    render(GeneralTab, { props: { form: routeForm({ node_selector: 'edge-1' }), editing: true } });
    expect((document.getElementById('route-node-selector') as HTMLInputElement).value).toBe('edge-1');
  });

  it('offers the enrolled nodes on a control plane and toggles them in the selector', async () => {
    vi.spyOn(api, 'listClusterNodes').mockResolvedValue({
      data: [node('edge-1'), node('edge-2'), node('old', 'revoked')],
    });
    clusterStatus.set(status('control_plane'));
    const form = routeForm();
    render(GeneralTab, { props: { form, editing: true } });
    const edge2 = await screen.findByRole('button', { name: 'edge-2' });
    expect(screen.queryByRole('button', { name: 'old' })).not.toBeInTheDocument();
    await fireEvent.click(edge2);
    expect(form.node_selector).toBe('edge-2');
    await fireEvent.click(screen.getByRole('button', { name: 'edge-1' }));
    expect(form.node_selector).toBe('edge-2, edge-1');
    expect(formStateToUpdateRequest(form).node_selector).toEqual(['edge-2', 'edge-1']);
    await fireEvent.click(screen.getByRole('button', { name: 'edge-2' }));
    expect(form.node_selector).toBe('edge-1');
  });
});

describe('GeneralTab return status', () => {
  it('keeps the bound value text and a cleared input empty', async () => {
    const form = routeForm();
    render(GeneralTab, { props: { form, editing: true } });
    const input = document.getElementById('return-status') as HTMLInputElement;
    await fireEvent.input(input, { target: { value: '410' } });
    expect(form.return_status).toBe('410');
    await fireEvent.input(input, { target: { value: '' } });
    expect(form.return_status).toBe('');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});

describe('GeneralTab copy', () => {
  it('says a disabled route lets another route serve and a WebSocket upgrade is refused', () => {
    render(GeneralTab, { props: { form: routeForm(), editing: true } });
    expect(screen.getByText(/another route matching the request serves it instead/)).toBeInTheDocument();
    expect(screen.getByText(/an upgrade request is refused with 403/)).toBeInTheDocument();
  });
});
