import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach, type Mock } from 'vitest';

import { api, type GlobalSettingsResponse } from '../lib/api';
import { auth } from '../lib/auth';
import { clusterStatus, type ClusterStatus } from '../lib/cluster';
import { nodeLocalSettings } from '../lib/settings-access';
import { hash } from '../lib/router';
import { SETTINGS_SECTIONS } from '../lib/settings-sections';
import { settingsDocument } from '../test-settings-fixtures';
import Settings from './Settings.svelte';

type ApiCall = (...args: never[]) => Promise<unknown>;

/**
 * Every call the page and its sections make, refused, so a section the
 * test does not look at renders its error state instead of reaching
 * for a network that is not there. Each test then answers the calls it
 * is about.
 */
function refuseEveryCall(): void {
  const calls = api as unknown as Record<string, ApiCall>;
  for (const name of Object.keys(calls)) {
    if (typeof calls[name] === 'function') {
      vi.spyOn(calls, name).mockResolvedValue({ error: { code: 'unmocked', message: `${name} is not mocked` } });
    }
  }
}

function answerPageLoad(settings: GlobalSettingsResponse = settingsDocument()): void {
  vi.spyOn(api, 'getSettings').mockResolvedValue({ data: settings });
  vi.spyOn(api, 'getSettingsSchema').mockResolvedValue({ data: {} });
  vi.spyOn(api, 'listNotifications').mockResolvedValue({ data: { notifications: [] } });
  vi.spyOn(api, 'listPreferences').mockResolvedValue({ data: { preferences: [] } });
  vi.spyOn(api, 'notificationHistory').mockResolvedValue({ data: { events: [], total: 0, acknowledgement: null } });
  vi.spyOn(api, 'listDnsProviders').mockResolvedValue({ data: { dns_providers: [] } });
}

/**
 * The section whose collapsible header reads `name`, once the page has
 * finished its first load: until then it shows a loading line and no
 * section at all.
 */
async function section(name: RegExp): Promise<HTMLElement> {
  const header = await screen.findByRole('button', { name });
  const owner = header.closest('section');
  if (!owner) throw new Error(`no section around ${name}`);
  return owner;
}

beforeEach(() => {
  vi.restoreAllMocks();
  localStorage.clear();
  refuseEveryCall();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(null);
  nodeLocalSettings.set(null);
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

describe('Settings save', () => {
  it('sends only the field that changed, and keeps the presets the server holds', async () => {
    answerPageLoad();
    const withPreset = settingsDocument({
      custom_security_presets: [{ name: 'api-strict', headers: { 'X-Frame-Options': 'DENY' } }],
    });
    const update = vi
      .spyOn(api, 'updateSettings')
      .mockResolvedValueOnce({ data: withPreset })
      .mockResolvedValueOnce({ data: { ...withPreset, log_level: 'debug' } });
    render(Settings);

    // Add a preset: the presets section writes its own list.
    await fireEvent.click(await screen.findByRole('button', { name: '+ New Preset' }));
    const dialog = screen.getByRole('dialog');
    await fireEvent.input(within(dialog).getByLabelText(/^Preset name/), { target: { value: 'api-strict' } });
    await fireEvent.input(within(dialog).getByLabelText(/^Headers/), { target: { value: 'X-Frame-Options=DENY' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));

    // Then a log level change, saved from its own section.
    const global = await section(/global configuration/i);
    await fireEvent.change(within(global).getByLabelText(/^log level$/i), { target: { value: 'debug' } });
    await fireEvent.click(within(global).getByRole('button', { name: 'Save changes' }));

    await waitFor(() => expect(update).toHaveBeenCalledTimes(2));
    expect(update.mock.calls[1][0]).toEqual({ log_level: 'debug' });
    expect(within(await section(/security header presets/i)).getByText('api-strict')).toBeInTheDocument();
  });

  it('leaves an edit in another section unsaved, and still there', async () => {
    answerPageLoad();
    const update = vi
      .spyOn(api, 'updateSettings')
      .mockResolvedValue({ data: settingsDocument({ log_level: 'debug' }) });
    render(Settings);

    const network = await section(/^network$/i);
    const trusted = (await within(network).findByLabelText(/^trusted proxies/i)) as HTMLTextAreaElement;
    await fireEvent.input(trusted, { target: { value: '10.0.0.0/8\n192.0.2.10' } });

    const global = await section(/global configuration/i);
    await fireEvent.change(within(global).getByLabelText(/^log level$/i), { target: { value: 'debug' } });
    await fireEvent.click(within(global).getByRole('button', { name: 'Save changes' }));

    await waitFor(() => expect(update).toHaveBeenCalledOnce());
    expect(update.mock.calls[0][0]).toEqual({ log_level: 'debug' });
    expect(trusted.value).toBe('10.0.0.0/8\n192.0.2.10');
    expect(within(network).getByRole('button', { name: 'Save changes' })).toBeEnabled();
    expect(within(global).getByRole('button', { name: 'Save changes' })).toBeDisabled();
  });

  it('shows a refused save in the section that sent it only', async () => {
    answerPageLoad();
    vi.spyOn(api, 'updateSettings').mockResolvedValue({
      error: { code: 'bad_request', message: 'log_level is not a valid filter' },
    });
    render(Settings);

    const global = await section(/global configuration/i);
    await fireEvent.change(await within(global).findByLabelText(/^log level$/i), { target: { value: 'trace' } });
    await fireEvent.click(within(global).getByRole('button', { name: 'Save changes' }));

    expect(await within(global).findByText('log_level is not a valid filter')).toBeInTheDocument();
    expect(within(await section(/^network$/i)).queryByText('log_level is not a valid filter')).not.toBeInTheDocument();
  });
});

describe('Settings access', () => {
  it('disables the settings forms of an Operator and says why', async () => {
    auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
    answerPageLoad();
    render(Settings);

    const global = await section(/global configuration/i);
    const logLevel = (await within(global).findByLabelText(/^log level$/i)) as HTMLSelectElement;
    expect(logLevel).toBeDisabled();
    expect(within(global).getByRole('note')).toHaveTextContent('only a super admin can change these settings');
    expect(within(global).queryByRole('button', { name: 'Save changes' })).not.toBeInTheDocument();
    expect(within(await section(/^network$/i)).getByLabelText(/^trusted proxies/i)).toBeDisabled();
  });

  it('disables them on a follower outside break-glass, and keeps the probes a follower serves', async () => {
    clusterStatus.set({ role: 'follower', node_name: 'edge-2', break_glass_until: null } as ClusterStatus);
    answerPageLoad();
    render(Settings);

    const observability = await section(/observability/i);
    expect(await within(observability).findByLabelText(/^OTLP endpoint/i)).toBeDisabled();
    expect(within(observability).getAllByRole('note').some((n) => /this node is a follower/i.test(n.textContent ?? ''))).toBe(true);
    expect(within(observability).getByRole('button', { name: 'Test connection' })).toBeEnabled();
    expect(screen.getByTestId('settings-node-banner')).toHaveTextContent(/edge-2.*is a follower/);
    // Node-local fields are never replicated, so the control plane does
    // not change them: break-glass is the only way to edit them here.
    const reason = within(observability).getAllByRole('note').map((n) => n.textContent ?? '').join(' ');
    expect(reason).toContain("its node-local ones are this node's own and are changed here only inside a break-glass window");
    expect(screen.getByTestId('settings-node-banner')).toHaveTextContent('Both are read-only here outside a break-glass window');
  });

  it('labels each field node-local or fleet-wide from the list the schema publishes', async () => {
    clusterStatus.set({ role: 'control_plane', node_name: 'cp-1', break_glass_until: null } as ClusterStatus);
    answerPageLoad();
    vi.spyOn(api, 'getSettingsSchema').mockResolvedValue({ data: { node_local_fields: ['log_level'] } });
    render(Settings);

    const global = await section(/global configuration/i);
    const logLevelRow = (await within(global).findByLabelText(/^log level$/i)).closest('.settings-form-row') as HTMLElement;
    const banRow = within(global).getByLabelText(/^waf auto-ban threshold$/i).closest('.settings-form-row') as HTMLElement;
    expect(within(logLevelRow).getByText('Node-local')).toBeInTheDocument();
    expect(within(banRow).getByText('Fleet-wide')).toBeInTheDocument();
    expect(screen.getByTestId('settings-node-banner')).toHaveTextContent('is the control plane');
  });

  it('labels no field on a standalone node', async () => {
    clusterStatus.set({ role: 'standalone', break_glass_until: null } as ClusterStatus);
    answerPageLoad();
    vi.spyOn(api, 'getSettingsSchema').mockResolvedValue({ data: { node_local_fields: ['log_level'] } });
    render(Settings);

    await within(await section(/global configuration/i)).findByLabelText(/^log level$/i);
    expect(screen.queryByText('Node-local')).not.toBeInTheDocument();
    expect(screen.queryByText('Fleet-wide')).not.toBeInTheDocument();
    expect(screen.queryByTestId('settings-node-banner')).not.toBeInTheDocument();
  });

  it('tells a Viewer that a blank sink field is withheld, not empty', async () => {
    auth.set({ status: 'authenticated', username: 'viewer', role: 'viewer' });
    answerPageLoad(settingsDocument({ syslog_endpoint: null }));
    render(Settings);

    const logExport = await section(/log export/i);
    expect(await within(logExport).findByText(/withheld from the Viewer role/)).toBeInTheDocument();
  });
});

describe('Settings theme', () => {
  it('stores the theme on the server, creating the preference the first time', async () => {
    answerPageLoad();
    document.documentElement.setAttribute('data-theme', 'light');
    const update = vi.spyOn(api, 'updatePreference').mockResolvedValue({
      data: {
        id: 'pref-1',
        preference_key: 'theme',
        value: 'never',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    });
    render(Settings);

    await fireEvent.click(await screen.findByRole('button', { name: 'Switch to Dark' }));
    await waitFor(() => expect(update).toHaveBeenCalledWith('theme', 'never'));
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
  });

  it('names the stored theme Light or Dark in the preference table', async () => {
    answerPageLoad();
    vi.spyOn(api, 'listPreferences').mockResolvedValue({
      data: {
        preferences: [
          {
            id: 'pref-1',
            preference_key: 'theme',
            value: 'never',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        ],
      },
    });
    render(Settings);

    const value = (await screen.findByLabelText('Value of theme')) as HTMLSelectElement;
    expect(value.selectedOptions[0].textContent).toBe('Dark');
    expect(Array.from(value.options).map((o) => o.textContent)).toEqual(['Light', 'Dark']);
  });
});

describe('Settings load', () => {
  it('shows no settings form when the document could not be read', async () => {
    // A form over values the page never read would save its own
    // placeholders over the server's settings.
    answerPageLoad();
    vi.spyOn(api, 'getSettings').mockResolvedValue({
      error: { code: 'internal', message: 'store unavailable' },
    });
    render(Settings);

    // The sections that read their own data are still there; waiting for
    // one first means the page has left its loading state, so the
    // absences below are not just the loading line.
    expect(await screen.findByRole('button', { name: /dns providers/i })).toBeInTheDocument();
    expect(screen.getByText(/The settings could not be loaded: store unavailable/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /global configuration/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^network$/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save changes' })).not.toBeInTheDocument();
  });

  it('shows a list that failed to load as a failure, not as empty', async () => {
    answerPageLoad();
    vi.spyOn(api, 'listDnsProviders').mockResolvedValue({ error: { code: 'internal', message: 'boom' } });
    render(Settings);

    const dns = await section(/dns providers/i);
    expect(await within(dns).findByText(/The DNS providers could not be loaded: boom/)).toBeInTheDocument();
    expect(within(dns).queryByText('No DNS providers configured.')).not.toBeInTheDocument();
  });

  it('reloads after an import without remounting the page or dropping an unsaved edit', async () => {
    answerPageLoad();
    const getSettings = vi
      .spyOn(api, 'getSettings')
      .mockResolvedValueOnce({ data: settingsDocument() })
      .mockResolvedValueOnce({ data: settingsDocument({ waf_ban_threshold: 9 }) });
    const listAcls = vi.spyOn(api, 'listCertExportAcls');
    vi.spyOn(api, 'importPreview').mockResolvedValue({
      data: {
        routes: { added: [], modified: [], removed: [] },
        backends: { added: [], modified: [], removed: [] },
        certificates: { added: ['example.com'], modified: [], removed: [] },
        route_backends: { added: [], modified: [], removed: [] },
        streams: { added: [], modified: [], removed: [] },
        stream_backends: { added: [], modified: [], removed: [] },
        notification_configs: { added: [], modified: [], removed: [] },
        user_preferences: { added: [], modified: [], removed: [] },
        users: { added: [], modified: [], removed: [] },
        global_settings: { changes: [] },
      },
    });
    vi.spyOn(api, 'importConfig').mockResolvedValue({ data: { message: 'imported', warnings: [] } });
    render(Settings);

    const network = await section(/^network$/i);
    const trusted = (await within(network).findByLabelText(/^trusted proxies/i)) as HTMLTextAreaElement;
    await fireEvent.input(trusted, { target: { value: '192.0.2.0/24' } });
    const aclReadsBefore = listAcls.mock.calls.length;

    const transfer = await section(/configuration export/i);
    const file = new File(['version = 1\n'], 'lorica-config.toml', { type: 'text/plain' });
    await fireEvent.change(transfer.querySelector('input[type="file"]') as HTMLInputElement, {
      target: { files: [file] },
    });
    await waitFor(() => expect(within(transfer).getByRole('button', { name: 'Preview Changes' })).toBeEnabled());
    await fireEvent.click(within(transfer).getByRole('button', { name: 'Preview Changes' }));
    await fireEvent.click(await within(transfer).findByRole('button', { name: 'Apply Import' }));

    await waitFor(() => expect(getSettings).toHaveBeenCalledTimes(2));
    const global = await section(/global configuration/i);
    await waitFor(() =>
      expect((within(global).getByLabelText(/^waf auto-ban threshold$/i) as HTMLInputElement).value).toBe('9'),
    );
    // The same textarea, still holding the edit: nothing was remounted.
    expect(trusted.isConnected).toBe(true);
    expect(trusted.value).toBe('192.0.2.0/24');
    expect(listAcls.mock.calls.length).toBe(aclReadsBefore);
  });
});

describe('Settings section links', () => {
  const STATES_KEY = 'lorica_settings_sections';
  const stored = () => JSON.parse(localStorage.getItem(STATES_KEY) ?? '{}');
  let scrolled: Mock<(arg?: boolean | ScrollIntoViewOptions) => void>;

  beforeEach(() => {
    // jsdom lays nothing out and has no scrollIntoView, matchMedia or
    // ResizeObserver; `settings-sections.test.ts` covers what the last does.
    scrolled = vi.fn<(arg?: boolean | ScrollIntoViewOptions) => void>();
    Element.prototype.scrollIntoView = scrolled;
    vi.stubGlobal('matchMedia', vi.fn().mockReturnValue({ matches: false }));
    vi.stubGlobal(
      'ResizeObserver',
      class {
        observe() {}
        disconnect() {}
      },
    );
    answerPageLoad();
  });

  afterEach(() => {
    hash.set('/');
    vi.unstubAllGlobals();
  });

  it('opens the section a link names, brings it into view and flashes it, without storing it open', async () => {
    localStorage.setItem(STATES_KEY, JSON.stringify({ history: false, notifications: false }));
    hash.set('/settings?section=history');
    render(Settings);

    const header = await screen.findByRole('button', { name: /notification history/i });
    expect(header).toHaveAttribute('aria-expanded', 'true');
    await waitFor(() => expect(scrolled).toHaveBeenCalledOnce());
    expect(header).toHaveFocus();
    expect(header.closest('[data-settings-section]')).toHaveClass('field-flash');
    expect(screen.getByRole('button', { name: /notification channels/i })).toHaveAttribute('aria-expanded', 'false');

    // The link opened it for this visit: what the operator chose stays stored.
    expect(stored()).toEqual({ history: false, notifications: false });
    await fireEvent.click(screen.getByRole('button', { name: /^network$/i }));
    expect(stored()).toEqual({ history: false, notifications: false, network: false });
  });

  it('opens a section a link names while the page is already open', async () => {
    localStorage.setItem(STATES_KEY, JSON.stringify({ notifications: false }));
    hash.set('/settings');
    render(Settings);
    const header = await screen.findByRole('button', { name: /notification channels/i });
    expect(header).toHaveAttribute('aria-expanded', 'false');

    hash.set('/settings?section=notifications');

    await waitFor(() => expect(header).toHaveAttribute('aria-expanded', 'true'));
    await waitFor(() => expect(scrolled).toHaveBeenCalledOnce());
    expect(stored()).toEqual({ notifications: false });
  });

  it('ignores a section the page does not have', async () => {
    localStorage.setItem(STATES_KEY, JSON.stringify({ history: false }));
    hash.set('/settings?section=nope');
    render(Settings);

    const header = await screen.findByRole('button', { name: /notification history/i });
    expect(header).toHaveAttribute('aria-expanded', 'false');
    expect(scrolled).not.toHaveBeenCalled();
    expect(document.querySelector('.field-flash')).toBeNull();
  });

  it('gives every section it shows a name a link can use, and shows every name', async () => {
    render(Settings);
    await screen.findByRole('button', { name: /users & access/i });

    const anchors = [...document.querySelectorAll('[data-settings-section]')].map((el) => el.getAttribute('data-settings-section'));
    expect(anchors.sort()).toEqual([...SETTINGS_SECTIONS].sort());
  });
});
