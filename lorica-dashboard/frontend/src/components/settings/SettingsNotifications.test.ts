import { cleanup, render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import { get } from 'svelte/store';

import { api, type NotificationConfigResponse } from '../../lib/api';
import { SMTP_DEFAULT_PORT } from '../../lib/smtp';
import { HEADER_VALUE_MAX_BYTES } from '../../lib/route-bounds.generated';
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
  vi.spyOn(api, 'notificationDeliveries').mockResolvedValue({
    data: { since: '2026-12-10T00:00:00Z', window_seconds: 86_400, channels: [] },
  });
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

/** A stored channel as the API reads it back, secrets masked. */
function stored(kind: string, config: Record<string, unknown>, id = 'nc-1'): NotificationConfigResponse {
  return { id, channel: kind, enabled: true, config: JSON.stringify(config), alert_types: ['backend_down'] };
}

const RELAY = {
  smtp_host: 'relay.example.com',
  smtp_port: 25,
  smtp_encryption: 'none',
  from_address: 'lorica@example.com',
  to_address: 'ops@example.com',
};

async function editAndSave(nc: NotificationConfigResponse, before?: () => Promise<void>) {
  const update = vi.spyOn(api, 'updateNotification').mockResolvedValue({ data: nc });
  render(SettingsNotifications, { props: props([nc]) });
  await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
  if (before) await before();
  await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
  await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
  return { body: update.mock.calls[0][1], config: JSON.parse(update.mock.calls[0][1].config) };
}

describe('SettingsNotifications Authorization header', () => {
  // The server holds the header to a route's header value rule; the
  // form reads the bound and the refused bytes from what it publishes.
  it.each([
    ['past the bound', 'a'.repeat(HEADER_VALUE_MAX_BYTES + 1)],
    ['past the bound in bytes', 'é'.repeat(HEADER_VALUE_MAX_BYTES / 2 + 1)],
    // A text input drops a typed line break itself; the other controls
    // reach the value.
    ['holding a control character', 'Bearer t\u0001'],
    ['holding a DEL', 'Bearer t\u007f'],
  ])('refuses one %s before sending anything', async (_what, value) => {
    const create = vi.spyOn(api, 'createNotification');
    render(SettingsNotifications, { props: props([]) });
    await fireEvent.click(screen.getByRole('button', { name: '+ New Channel' }));
    await fillNewWebhook();
    await fireEvent.input(screen.getByLabelText('Authorization header'), { target: { value } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(within(screen.getByRole('dialog')).getAllByRole('alert').length).toBeGreaterThan(0);
    expect(create).not.toHaveBeenCalled();
  });

  it('sends one at the bound', async () => {
    const create = vi.spyOn(api, 'createNotification').mockResolvedValue({ data: channel([]) });
    render(SettingsNotifications, { props: props([]) });
    await fireEvent.click(screen.getByRole('button', { name: '+ New Channel' }));
    await fillNewWebhook();
    const value = 'a'.repeat(HEADER_VALUE_MAX_BYTES);
    await fireEvent.input(screen.getByLabelText('Authorization header'), { target: { value } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    expect(JSON.parse(create.mock.calls[0][0].config).auth_header).toBe(value);
  });
});

describe('SettingsNotifications stored secrets', () => {
  // The API restores the mask only for a key the stored config holds
  // and answers 400 for one it lacks, so a channel without a secret
  // could not even be disabled.
  it('disables an email channel that has no password without sending the mask', async () => {
    const { body, config } = await editAndSave(stored('email', RELAY), async () => {
      expect(screen.queryByLabelText('Remove the stored password')).toBeNull();
      await fireEvent.click(screen.getByLabelText('Enabled'));
    });
    expect(body.enabled).toBe(false);
    expect(config).not.toHaveProperty('smtp_password');
  });

  it('keeps a stored password', async () => {
    const nc = stored('email', { ...RELAY, smtp_username: 'lorica', smtp_password: '********' });
    const kept = await editAndSave(nc);
    expect(kept.config.smtp_password).toBe('********');
  });

  it('removes a stored password when asked', async () => {
    const nc = stored('email', { ...RELAY, smtp_username: 'lorica', smtp_password: '********' });
    const { config } = await editAndSave(nc, async () => {
      await fireEvent.click(screen.getByLabelText('Remove the stored password'));
    });
    expect(config).not.toHaveProperty('smtp_password');
  });

  it('saves a webhook that has no auth header without sending the mask for it', async () => {
    const { config } = await editAndSave(stored('webhook', { url: '********' }), async () => {
      expect(screen.queryByLabelText('Remove the stored Authorization header')).toBeNull();
    });
    expect(config).toEqual({ url: '********' });
  });

  it('keeps a stored auth header, and removes it when asked', async () => {
    const nc = stored('webhook', { url: '********', auth_header: '********' });
    const kept = await editAndSave(nc);
    expect(kept.config).toEqual({ url: '********', auth_header: '********' });
    cleanup();
    vi.restoreAllMocks();
    const removed = await editAndSave(nc, async () => {
      await fireEvent.click(screen.getByLabelText('Remove the stored Authorization header'));
    });
    expect(removed.config).toEqual({ url: '********' });
  });

  it('asks for a URL when the channel type changes, since the stored one is not kept', async () => {
    const update = vi.spyOn(api, 'updateNotification');
    render(SettingsNotifications, { props: props([stored('webhook', { url: '********' })]) });
    await fireEvent.click(screen.getByRole('button', { name: /^Edit / }));
    await fireEvent.change(screen.getByLabelText('Channel'), { target: { value: 'slack' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(within(screen.getByRole('dialog')).getByRole('alert')).toHaveTextContent('URL is required');
    expect(update).not.toHaveBeenCalled();
  });
});

describe('SettingsNotifications SMTP port', () => {
  async function newEmail(encryption: string, port?: string) {
    const create = vi.spyOn(api, 'createNotification').mockResolvedValue({ data: stored('email', RELAY) });
    render(SettingsNotifications, { props: props([]) });
    await fireEvent.click(screen.getByRole('button', { name: '+ New Channel' }));
    await fireEvent.input(screen.getByLabelText(/^SMTP host/), { target: { value: 'relay.example.com' } });
    await fireEvent.input(screen.getByLabelText(/^From/), { target: { value: 'a@example.com' } });
    await fireEvent.input(screen.getByLabelText(/^To/), { target: { value: 'b@example.com' } });
    await fireEvent.change(screen.getByLabelText('Encryption'), { target: { value: encryption } });
    if (port !== undefined) await fireEvent.input(screen.getByLabelText('SMTP port'), { target: { value: port } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    return JSON.parse(create.mock.calls[0][0].config);
  }

  // The notifier picks the port that goes with the encryption when the
  // config has none (`default_port_for`); sending one would override it.
  it.each(Object.entries(SMTP_DEFAULT_PORT))('sends no port for %s left untouched, and shows %i', async (encryption, port) => {
    const config = await newEmail(encryption);
    expect(config).not.toHaveProperty('smtp_port');
    expect(config.smtp_encryption).toBe(encryption);
    expect(screen.queryByLabelText('SMTP port')).toBeNull();
    cleanup();
    render(SettingsNotifications, { props: props([]) });
    await fireEvent.click(screen.getByRole('button', { name: '+ New Channel' }));
    await fireEvent.change(screen.getByLabelText('Encryption'), { target: { value: encryption } });
    expect(screen.getByLabelText('SMTP port')).toHaveAttribute('placeholder', String(port));
  });

  it('sends a port the operator typed', async () => {
    expect((await newEmail('tls', '2525')).smtp_port).toBe(2525);
  });

  it('keeps a stored config without a port without one', async () => {
    const withoutPort: Record<string, unknown> = { ...RELAY };
    delete withoutPort.smtp_port;
    const { config } = await editAndSave(stored('email', withoutPort));
    expect(config).not.toHaveProperty('smtp_port');
  });
});

describe('SettingsNotifications checks before saving', () => {
  it.each([
    ['SMTP host', 'SMTP host is required'],
    ['From', 'From must be an email address'],
    ['To', 'To must be an email address'],
  ])('refuses a new email channel with %s left empty', async (label, message) => {
    const create = vi.spyOn(api, 'createNotification');
    render(SettingsNotifications, { props: props([]) });
    await fireEvent.click(screen.getByRole('button', { name: '+ New Channel' }));
    const values: Record<string, string> = { 'SMTP host': 'relay.example.com', From: 'a@example.com', To: 'b@example.com' };
    for (const [field, value] of Object.entries(values)) {
      if (field !== label) await fireEvent.input(screen.getByLabelText(new RegExp(`^${field}`)), { target: { value } });
    }
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(within(screen.getByRole('dialog')).getByRole('alert')).toHaveTextContent(message);
    expect(create).not.toHaveBeenCalled();
  });

  it('refuses a new webhook without a URL', async () => {
    const create = vi.spyOn(api, 'createNotification');
    render(SettingsNotifications, { props: props([]) });
    await fireEvent.click(screen.getByRole('button', { name: '+ New Channel' }));
    await fireEvent.change(screen.getByLabelText('Channel'), { target: { value: 'webhook' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(within(screen.getByRole('dialog')).getByRole('alert')).toHaveTextContent('URL is required');
    expect(create).not.toHaveBeenCalled();
  });

  it('does not carry the previous channel into one whose config cannot be read', async () => {
    const readable = stored('email', RELAY, 'nc-1');
    const corrupt: NotificationConfigResponse = { ...stored('email', {}, 'nc-2'), config: '{not json' };
    render(SettingsNotifications, { props: props([readable, corrupt]) });
    const edits = screen.getAllByRole('button', { name: /^Edit / });
    await fireEvent.click(edits[0]);
    expect(screen.getByLabelText(/^SMTP host/)).toHaveValue('relay.example.com');
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await fireEvent.click(edits[1]);
    expect(screen.getByLabelText(/^SMTP host/)).toHaveValue('');
    expect(within(screen.getByRole('dialog')).getByRole('alert')).toHaveTextContent('could not be read');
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

describe('SettingsNotifications delivery results', () => {
  it("shows each channel's last delivery and last failure with its class", async () => {
    vi.mocked(api.notificationDeliveries).mockResolvedValue({
      data: {
        since: '2026-12-10T00:00:00Z',
        window_seconds: 86_400,
        channels: [
          {
            id: 'nc-1',
            channel: 'webhook',
            enabled: true,
            last_success_at: null,
            last_failure_at: '2026-12-11T09:00:00Z',
            last_failure_class: 'http_5xx',
            failures_in_window: 1,
          },
        ],
      },
    });
    render(SettingsNotifications, { props: props([channel([])]) });

    await waitFor(() => expect(screen.getByTestId('channel-last-failure')).toHaveTextContent('(http_5xx)'));
    expect(screen.getByTestId('channel-last-success')).toHaveTextContent('never');
  });

  it('leaves the columns empty when the results cannot be read', async () => {
    vi.mocked(api.notificationDeliveries).mockResolvedValue({ error: { code: 'internal', message: 'down' } });
    render(SettingsNotifications, { props: props([channel([])]) });

    await waitFor(() => expect(api.notificationDeliveries).toHaveBeenCalled());
    expect(screen.getByTestId('channel-last-success')).toHaveTextContent('-');
    expect(screen.getByTestId('channel-last-failure')).toHaveTextContent('-');
  });
});
