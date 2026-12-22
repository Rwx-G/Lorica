import { render, screen, fireEvent, within } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api, type RouteResponse, type RouteProtectionRecord, type GlobalSettingsResponse } from '../lib/api';
import { auth } from '../lib/auth';
import { clusterStatus, type ClusterStatus } from '../lib/cluster';
import { splitHash } from '../lib/router';
import { settingsSectionHref, settingsSectionOf } from '../lib/settings-sections';
import RouteDrawer from './RouteDrawer.svelte';

function route(overrides: Partial<RouteResponse> = {}): RouteResponse {
  return {
    id: 'route-1',
    hostname: 'shop.example.com',
    path_prefix: '/',
    backends: [],
    certificate_id: null,
    load_balancing: 'round_robin',
    waf_enabled: false,
    waf_mode: 'detection',
    enabled: true,
    force_https: false,
    redirect_hostname: null,
    redirect_to: null,
    hostname_aliases: [],
    proxy_headers: {},
    response_headers: {},
    security_headers: 'moderate',
    connect_timeout_s: 5,
    read_timeout_s: 60,
    send_timeout_s: 60,
    strip_path_prefix: null,
    add_path_prefix: null,
    path_rewrite_pattern: null,
    path_rewrite_replacement: null,
    access_log_enabled: true,
    proxy_headers_remove: [],
    response_headers_remove: [],
    max_request_body_bytes: null,
    waf_body_scan_max_bytes: null,
    websocket_enabled: true,
    rate_limit_rps: null,
    rate_limit_burst: null,
    ip_allowlist: [],
    ip_denylist: [],
    cors_allowed_origins: [],
    cors_allowed_methods: [],
    cors_max_age_s: null,
    compression_enabled: false,
    compression_encodings: ['gzip', 'br', 'zstd'],
    compression_gzip_level: 6,
    compression_brotli_level: 6,
    compression_zstd_level: 6,
    retry_attempts: null,
    cache_enabled: false,
    cache_ttl_s: 300,
    cache_max_bytes: 52_428_800,
    max_connections: null,
    slowloris_threshold_ms: 5000,
    auto_ban_threshold: null,
    auto_ban_duration_s: 3600,
    path_rules: [],
    return_status: null,
    sticky_session: false,
    basic_auth_username: null,
    stale_while_revalidate_s: 10,
    stale_if_error_s: 60,
    retry_on_methods: [],
    maintenance_mode: false,
    error_page_html: null,
    cache_vary_headers: [],
    header_rules: [],
    traffic_splits: [],
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

function record(hostname: string): RouteProtectionRecord {
  return {
    id: `rec-${hostname}`,
    route_id: 'gone',
    hostname,
    hostname_aliases: [],
    path_prefix: '/',
    deleted_by: 'token',
    deleted_at: '2026-11-01T00:00:00Z',
    controls: [],
    readable: true,
  };
}

type DrawerProps = {
  editing: RouteResponse | null;
  readOnly: boolean;
  onsave: () => void | Promise<void>;
  onclose: () => void;
};

function drawer(props: Partial<DrawerProps> = {}) {
  return render(RouteDrawer, {
    props: {
      open: true,
      editing: props.editing === undefined ? route() : props.editing,
      readOnly: props.readOnly ?? false,
      backends: [],
      certificates: [],
      onsave: props.onsave ?? (() => {}),
      onclose: props.onclose ?? (() => {}),
    },
  });
}

beforeEach(() => {
  vi.restoreAllMocks();
  vi.spyOn(api, 'getSettings').mockResolvedValue({
    data: { custom_security_presets: [] } as unknown as GlobalSettingsResponse,
  });
  vi.spyOn(api, 'getSettingsSchema').mockResolvedValue({ data: {} });
  vi.spyOn(api, 'listRouteProtectionRecords').mockResolvedValue({ data: { records: [] } });
  auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

// RouteDrawer opens the Drawer shell, a listed exception in
// dialog-shell.test.ts, so it owes the naming Modal would have given it.
describe('RouteDrawer dialog', () => {
  it('is a modal dialog named after its heading', () => {
    drawer({ editing: null });
    const dialog = screen.getByRole('dialog', { name: 'New Route' });
    expect(dialog).toHaveAttribute('aria-modal', 'true');
  });
});

describe('RouteDrawer read-only view', () => {
  it('opens a route to read it with every control disabled and no Save', () => {
    drawer({ readOnly: true });
    expect(screen.getByRole('heading', { name: 'Route' })).toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent('Read-only');
    expect(screen.queryByRole('button', { name: 'Update' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Close' })).toBeInTheDocument();
    expect(document.getElementById('hostname')).toBeDisabled();
  });

  it('does not read the protection records for a read-only view', () => {
    drawer({ readOnly: true });
    expect(api.listRouteProtectionRecords).not.toHaveBeenCalled();
  });

  it('locks itself for a session that cannot write, whatever the caller passed', () => {
    auth.set({ status: 'authenticated', username: 'viewer', role: 'viewer' });
    drawer({ readOnly: false });
    expect(screen.getByRole('heading', { name: 'Route' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Update' })).not.toBeInTheDocument();
    expect(document.getElementById('hostname')).toBeDisabled();
  });

  it('locks itself on a follower, even for an Operator', () => {
    const follower: ClusterStatus = {
      role: 'follower',
      build_version: '1.11.2',
      schema_version: 90,
      node_id: 'n2',
      node_name: 'edge-02',
      control_plane: 'cp.example.com:8444',
      connection_state: 'connected',
      applied_config_generation: 1,
      applied_config_hash: 'abc',
      break_glass_until: null,
      fleet: [],
    };
    clusterStatus.set(follower);
    drawer({ readOnly: false });
    expect(screen.getByRole('note')).toHaveTextContent('Read-only');
    expect(api.listRouteProtectionRecords).not.toHaveBeenCalled();
  });
});

describe('RouteDrawer unsaved edits', () => {
  it('asks before Cancel discards an edit, and closes at once without one', async () => {
    const onclose = vi.fn();
    drawer({ onclose });
    const dialog = screen.getByRole('dialog', { name: 'Edit Route' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(onclose).toHaveBeenCalledTimes(1);

    await fireEvent.input(document.getElementById('hostname') as HTMLInputElement, { target: { value: 'other.example.com' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    const confirm = screen.getByRole('dialog', { name: 'Discard Unsaved Changes' });
    expect(onclose).toHaveBeenCalledTimes(1);
    await fireEvent.click(within(confirm).getByRole('button', { name: 'Discard' }));
    expect(onclose).toHaveBeenCalledTimes(2);
  });
});

describe('RouteDrawer protection records', () => {
  it('says a save clears the record holding the route name', async () => {
    vi.spyOn(api, 'listRouteProtectionRecords').mockResolvedValue({
      data: { records: [record('shop.example.com'), record('elsewhere.example.com')] },
    });
    drawer();
    expect(await screen.findByText(/Saving this route clears the record/)).toHaveTextContent(
      'shop.example.com',
    );
    expect(screen.getByRole('button', { name: 'Review in Settings' })).toBeInTheDocument();
  });

  it('closes and opens Settings on the protection records section', async () => {
    vi.spyOn(api, 'listRouteProtectionRecords').mockResolvedValue({
      data: { records: [record('shop.example.com')] },
    });
    window.location.hash = '#/routes';
    const onclose = vi.fn();
    drawer({ onclose });
    await fireEvent.click(await screen.findByRole('button', { name: 'Review in Settings' }));
    expect(onclose).toHaveBeenCalledTimes(1);
    expect(window.location.hash).toBe(settingsSectionHref('route_protection_records'));
    const { path, query } = splitHash(window.location.hash.slice(1));
    expect(path).toBe('/settings');
    expect(settingsSectionOf(query)).toBe('route_protection_records');
  });

  it('says nothing when no record names the route', async () => {
    drawer();
    await vi.waitFor(() => expect(api.listRouteProtectionRecords).toHaveBeenCalled());
    expect(screen.queryByText(/Route protection record/)).not.toBeInTheDocument();
  });
});

describe('RouteDrawer validation banner', () => {
  it('jumps to the Routing tab for a path-rule error, never to a blank body', async () => {
    drawer({
      editing: route({
        path_rules: [{ path: '/api', match_type: 'prefix', return_status: 42 }],
      }),
    });
    const jump = screen.getByRole('button', { name: 'Go to Routing' });
    await fireEvent.click(jump);
    expect(screen.getByRole('tab', { name: /^Routing/ })).toHaveAttribute('aria-selected', 'true');
  });

  it('puts a new route on its empty hostname, which shows no error of its own yet', async () => {
    // jsdom lays nothing out and has no scrollIntoView.
    const scrolled = vi.fn();
    Element.prototype.scrollIntoView = scrolled;
    drawer({ editing: null });
    expect(screen.getByRole('alert')).toHaveTextContent('Hostname is required');
    const hostname = document.getElementById('hostname') as HTMLInputElement;
    expect(hostname.closest('.form-group')?.querySelector('.field-error')).toBeNull();

    await fireEvent.click(screen.getByRole('button', { name: 'Show' }));

    await vi.waitFor(() => expect(hostname).toHaveFocus());
    expect(scrolled.mock.contexts[0]).toBe(hostname);
    expect(hostname.closest('.form-group')).toHaveClass('field-flash');
    await fireEvent.focusOut(hostname);
    expect(hostname.closest('.form-group')).not.toHaveClass('field-flash');
  });
});

describe('RouteDrawer tabs', () => {
  it('marks the tab holding the validation error and dots a tab with non-default values', () => {
    drawer({ editing: route({ hostname: '', waf_enabled: true }) });
    expect(screen.getByRole('tablist')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /^General/ })).toHaveClass('has-error');
    expect(screen.getByRole('tab', { name: /^Security/ })).not.toHaveClass('has-error');
    expect(screen.getByRole('tab', { name: /^Security/ })).toHaveAccessibleName('Security This tab has non-default values');
  });

  it('marks the tab a server refusal names', async () => {
    vi.spyOn(api, 'updateRoute').mockResolvedValue({
      error: { code: 'bad_request', message: 'path_rewrite_pattern: regex parse error' },
    });
    drawer();
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await vi.waitFor(() => expect(screen.getByRole('tab', { name: /^Transform/ })).toHaveClass('has-error'));
    expect(screen.getByRole('tab', { name: /^Transform/ })).toHaveAttribute('aria-selected', 'true');
  });
});

describe('RouteDrawer save', () => {
  it('closes only once the list reload it triggers has finished', async () => {
    vi.spyOn(api, 'updateRoute').mockResolvedValue({ data: route() });
    let reloaded: () => void = () => {};
    const onsave = vi.fn(() => new Promise<void>((resolve) => { reloaded = resolve; }));
    const onclose = vi.fn();
    drawer({ onsave, onclose });
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await vi.waitFor(() => expect(onsave).toHaveBeenCalled());
    expect(onclose).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Saving...' })).toBeDisabled();
    reloaded();
    await vi.waitFor(() => expect(onclose).toHaveBeenCalledTimes(1));
  });
});

describe('RouteDrawer regex fields (Rust syntax)', () => {
  it('sends a Rust-only pattern the browser engine refuses, and shows the API answer', async () => {
    const update = vi.spyOn(api, 'updateRoute').mockResolvedValue({
      error: { code: 'bad_request', message: 'path_rewrite_pattern: regex parse error: look-around is not supported' },
    });
    drawer({
      editing: route({ path_rewrite_pattern: '(?i)^/api/(?P<rest>.*)', path_rewrite_replacement: '/v2/$1' }),
    });
    expect(screen.queryByRole('alert')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(update).toHaveBeenCalledTimes(1);
    expect(update.mock.calls[0][1].path_rewrite_pattern).toBe('(?i)^/api/(?P<rest>.*)');
    expect(await screen.findByText(/look-around is not supported/)).toBeInTheDocument();
  });
});

describe('RouteDrawer header chips', () => {
  it('shows Basic auth only when a password is stored or entered', () => {
    drawer({ editing: route({ basic_auth_username: 'alice' }) });
    expect(screen.getByText('Basic auth', { selector: '.chip' })).toBeInTheDocument();
  });
});
