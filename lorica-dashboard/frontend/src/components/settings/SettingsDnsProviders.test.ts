import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api, type DnsProviderResponse } from '../../lib/api';
import { auth } from '../../lib/auth';
import { clusterStatus, type ClusterStatus } from '../../lib/cluster';
import SettingsDnsProviders from './SettingsDnsProviders.svelte';

function provider(overrides: Partial<DnsProviderResponse> = {}): DnsProviderResponse {
  return {
    id: 'dp-1',
    name: 'OVH example.com',
    provider_type: 'ovh',
    created_at: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

function props() {
  return {
    dnsProviders: [provider()],
    expandedSections: { dns_providers: true },
    toggleSection: vi.fn(),
    onReload: vi.fn().mockResolvedValue(undefined),
  };
}

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(null);
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

describe('SettingsDnsProviders OVH endpoint on edit', () => {
  it('does not preselect an endpoint the update would then store', async () => {
    // The endpoint is not shown back and an update replaces the whole
    // configuration: preselecting Europe moved every edited provider
    // there, whatever it used before.
    const update = vi.spyOn(api, 'updateDnsProvider');
    render(SettingsDnsProviders, { props: props() });
    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    const dialog = screen.getByRole('dialog');
    expect((within(dialog).getByLabelText(/^API endpoint/) as HTMLSelectElement).value).toBe('');

    await fireEvent.click(within(dialog).getByRole('button', { name: 'Update' }));
    expect(within(dialog).getByText(/Choose the OVH API endpoint/)).toBeInTheDocument();
    expect(update).not.toHaveBeenCalled();
  });

  it('sends the endpoint the operator picked', async () => {
    const update = vi.spyOn(api, 'updateDnsProvider').mockResolvedValue({ data: provider() });
    render(SettingsDnsProviders, { props: props() });
    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    const dialog = screen.getByRole('dialog');
    await fireEvent.change(within(dialog).getByLabelText(/^API endpoint/), { target: { value: 'ca.api.ovh.com' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Update' }));

    await waitFor(() => expect(update).toHaveBeenCalledOnce());
    expect(update.mock.calls[0][1].config.ovh_endpoint).toBe('ca.api.ovh.com');
  });
});

describe('SettingsDnsProviders provider type', () => {
  it('is fixed on edit, since the certificates renewing through it name that type', async () => {
    render(SettingsDnsProviders, { props: props() });
    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    const dialog = screen.getByRole('dialog');
    const type = within(dialog).getByLabelText('Provider type') as HTMLSelectElement;
    expect(type.value).toBe('ovh');
    expect(type).toBeDisabled();
    expect(within(dialog).getByText(/Create a new provider to use another one/)).toBeInTheDocument();
  });

  it('is chosen freely on create', async () => {
    render(SettingsDnsProviders, { props: props() });
    await fireEvent.click(screen.getByRole('button', { name: /New Provider/ }));
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByLabelText('Provider type')).toBeEnabled();
  });
});

describe('SettingsDnsProviders on a follower', () => {
  it('keeps the probe the follower serves, and hides the writes it refuses', () => {
    clusterStatus.set({ role: 'follower', break_glass_until: null } as ClusterStatus);
    render(SettingsDnsProviders, { props: props() });
    expect(screen.getByRole('button', { name: /^Test / })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Edit / })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Delete / })).not.toBeInTheDocument();
  });
});
