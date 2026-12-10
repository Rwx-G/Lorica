import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import { get } from 'svelte/store';

import { api, type NotificationConfigResponse } from '../../lib/api';
import { toasts } from '../../lib/toast';
import SettingsNotifications from './SettingsNotifications.svelte';

function channel(alertTypes: string[]): NotificationConfigResponse {
  return {
    id: 'nc-1',
    channel: 'webhook',
    enabled: true,
    config: '{"url":"********"}',
    alert_types: alertTypes,
  };
}

function props(notifications: NotificationConfigResponse[]) {
  return {
    notifications,
    expandedSections: { notifications: true },
    toggleSection: vi.fn(),
    onReload: vi.fn().mockResolvedValue(undefined),
  };
}

/** Make the new-channel form valid: a webhook with a URL. */
async function fillNewWebhook(): Promise<void> {
  await fireEvent.change(screen.getByLabelText('Channel'), { target: { value: 'webhook' } });
  await fireEvent.input(screen.getByLabelText(/^URL/), { target: { value: 'https://hooks.example.com/x' } });
}

beforeEach(() => {
  vi.restoreAllMocks();
  toasts.set([]);
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(null);
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

describe('SettingsNotifications AD CS alert types', () => {
  it('reflects a stored subscription and saves both AD CS types once ticked', async () => {
    const update = vi
      .spyOn(api, 'updateNotification')
      .mockResolvedValue({ data: channel([]) });
    render(SettingsNotifications, { props: props([channel(['cert_issuance_failed'])]) });

    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    const authority = screen.getByRole('checkbox', { name: 'AD CS authority failed' });
    const issuance = screen.getByRole('checkbox', { name: 'Certificate issuance failed' });
    expect(authority).not.toBeChecked();
    expect(issuance).toBeChecked();

    await fireEvent.click(authority);
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));

    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0][1].alert_types).toEqual([
      'adcs_authority_failed',
      'cert_issuance_failed',
    ]);
  });

  it('includes both AD CS types in Tick all', async () => {
    const create = vi
      .spyOn(api, 'createNotification')
      .mockResolvedValue({ data: channel([]) });
    render(SettingsNotifications, { props: props([]) });

    await fireEvent.click(screen.getByRole('button', { name: '+ New Channel' }));
    await fillNewWebhook();
    await fireEvent.click(screen.getByRole('radio', { name: 'Only the types ticked below' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Tick all' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    const saved = create.mock.calls[0][0].alert_types;
    expect(saved).toContain('adcs_authority_failed');
    expect(saved).toContain('cert_issuance_failed');
  });

  it('leaves both AD CS types out when unticked', async () => {
    const update = vi
      .spyOn(api, 'updateNotification')
      .mockResolvedValue({ data: channel([]) });
    render(SettingsNotifications, { props: props([channel(['backend_down'])]) });

    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    expect(screen.getByRole('checkbox', { name: 'AD CS authority failed' })).not.toBeChecked();
    expect(screen.getByRole('checkbox', { name: 'Certificate issuance failed' })).not.toBeChecked();
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));

    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0][1].alert_types).toEqual(['backend_down']);
  });
});

describe('SettingsNotifications keeps every subscription on edit', () => {
  it('saves the cluster and unknown types a channel holds, after an unrelated change', async () => {
    const update = vi
      .spyOn(api, 'updateNotification')
      .mockResolvedValue({ data: channel([]) });
    render(SettingsNotifications, {
      props: props([channel(['backend_down', 'cluster_drift', 'cluster_node_left', 'future_alert'])]),
    });

    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    expect(screen.getByRole('checkbox', { name: 'Cluster drift' })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: 'Cluster node left' })).toBeChecked();
    await fireEvent.click(screen.getByRole('checkbox', { name: 'WAF alert' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));

    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    const saved = update.mock.calls[0][1].alert_types;
    expect(saved).toEqual(expect.arrayContaining(['backend_down', 'waf_alert', 'cluster_drift', 'cluster_node_left', 'future_alert']));
    expect(saved).toHaveLength(5);
  });

  it('unsubscribes a cluster type the operator unticks', async () => {
    const update = vi
      .spyOn(api, 'updateNotification')
      .mockResolvedValue({ data: channel([]) });
    render(SettingsNotifications, { props: props([channel(['cluster_config_refused', 'backend_down'])]) });

    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Cluster configuration refused' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));

    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0][1].alert_types).toEqual(['backend_down']);
  });
});

describe('SettingsNotifications "all alert types" (an empty list)', () => {
  // The dispatcher sends every alert to a channel whose list is empty
  // or holds the wildcard, so the form must never save an empty list
  // that the operator reads as "none".
  it('refuses a selection left empty instead of saving the list that means all', async () => {
    const update = vi.spyOn(api, 'updateNotification');
    render(SettingsNotifications, { props: props([channel(['cluster_config_refused'])]) });

    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Cluster configuration refused' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));

    expect(within(screen.getByRole('dialog')).getByRole('alert')).toHaveTextContent('untick Enabled');
    expect(update).not.toHaveBeenCalled();
  });

  it('opens a new channel on "All alert types" and saves the empty list', async () => {
    const create = vi.spyOn(api, 'createNotification').mockResolvedValue({ data: channel([]) });
    render(SettingsNotifications, { props: props([]) });

    await fireEvent.click(screen.getByRole('button', { name: '+ New Channel' }));
    expect(screen.getByRole('radio', { name: /^All alert types/ })).toBeChecked();
    expect(screen.queryByRole('checkbox', { name: 'WAF alert' })).toBeNull();
    await fillNewWebhook();
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    expect(create.mock.calls[0][0].alert_types).toEqual([]);
  });

  it.each([[[]], [['*']]])('shows a stored %j as "All" in the list and in the form', async (stored) => {
    render(SettingsNotifications, { props: props([channel(stored)]) });
    expect(screen.getByRole('row', { name: /webhook/i })).toHaveTextContent('All');
    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    expect(screen.getByRole('radio', { name: /^All alert types/ })).toBeChecked();
  });

  it('drops the wildcard when the operator narrows to a selection', async () => {
    const update = vi.spyOn(api, 'updateNotification').mockResolvedValue({ data: channel([]) });
    render(SettingsNotifications, { props: props([channel(['*', 'future_alert'])]) });

    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    await fireEvent.click(screen.getByRole('radio', { name: 'Only the types ticked below' }));
    await fireEvent.click(screen.getByRole('checkbox', { name: 'WAF alert' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));

    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0][1].alert_types).toEqual(['waf_alert', 'future_alert']);
  });
});

describe('SettingsNotifications outcomes', () => {
  it('reports a refused delete and keeps the list as it is', async () => {
    vi.spyOn(api, 'deleteNotification').mockResolvedValue({
      error: { code: 'forbidden', message: 'read-only node' },
    });
    const p = props([channel([])]);
    render(SettingsNotifications, { props: p });
    await fireEvent.click(screen.getByRole('button', { name: /^Delete / }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

    await waitFor(() =>
      expect(get(toasts).some((t) => t.type === 'error' && t.message.includes('read-only node'))).toBe(true),
    );
    expect(p.onReload).not.toHaveBeenCalled();
  });

  it('confirms a deleted channel and reloads the list', async () => {
    vi.spyOn(api, 'deleteNotification').mockResolvedValue({ data: { message: 'deleted' } });
    const p = props([channel([])]);
    render(SettingsNotifications, { props: p });
    await fireEvent.click(screen.getByRole('button', { name: /^Delete / }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

    await waitFor(() => expect(p.onReload).toHaveBeenCalledOnce());
    expect(get(toasts).some((t) => t.type === 'success')).toBe(true);
  });

  it('reports a refused update in a toast as well as in the dialog', async () => {
    vi.spyOn(api, 'updateNotification').mockResolvedValue({
      error: { code: 'bad_request', message: 'url must be https' },
    });
    render(SettingsNotifications, { props: props([channel([])]) });
    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));

    expect(await screen.findByText('url must be https')).toBeInTheDocument();
    expect(get(toasts).some((t) => t.type === 'error' && t.message.includes('url must be https'))).toBe(true);
  });
});
