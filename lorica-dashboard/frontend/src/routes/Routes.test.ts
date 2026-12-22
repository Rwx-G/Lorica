import { render, screen, fireEvent, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { auth, type Role } from '../lib/auth';
import { api, type CertificateResponse, type RouteResponse } from '../lib/api';
import { clusterStatus, type ClusterStatus } from '../lib/cluster';
import { navAccess, pageOffered, type NavAccess } from '../lib/nav';
import { routeLogsHref, routeSlaHref } from '../lib/route-links';
import Routes from './Routes.svelte';

/** Pages a test withholds from every session, on top of what the sidebar decides. */
const { withheldPages } = vi.hoisted(() => ({ withheldPages: new Set<string>() }));

vi.mock('../lib/nav', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/nav')>();
  return {
    ...actual,
    pageOffered: (path: string, access: NavAccess) => !withheldPages.has(path) && actual.pageOffered(path, access),
  };
});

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
    security_headers: 'none',
    connect_timeout_s: 5,
    read_timeout_s: 30,
    send_timeout_s: 30,
    strip_path_prefix: null,
    add_path_prefix: null,
    path_rewrite_pattern: null,
    path_rewrite_replacement: null,
    access_log_enabled: true,
    proxy_headers_remove: [],
    response_headers_remove: [],
    max_request_body_bytes: null,
    waf_body_scan_max_bytes: null,
    websocket_enabled: false,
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
    cache_ttl_s: 0,
    cache_max_bytes: 0,
    max_connections: null,
    slowloris_threshold_ms: 0,
    auto_ban_threshold: null,
    auto_ban_duration_s: 0,
    path_rules: [],
    return_status: null,
    sticky_session: false,
    basic_auth_username: null,
    stale_while_revalidate_s: 0,
    stale_if_error_s: 0,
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

const managedRoute = route({
  id: 'route-2',
  hostname: 'pr-42.review.example.com',
  managed_by: { kind: 'automation', environment: 'pr-42' },
});

beforeEach(() => {
  vi.restoreAllMocks();
  vi.spyOn(api, 'listRoutes').mockResolvedValue({ data: { routes: [route(), managedRoute] } });
  vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends: [] } });
  vi.spyOn(api, 'listCertificates').mockResolvedValue({ data: { certificates: [] } });
  auth.set({ status: 'authenticated', username: 'someone', role: 'operator' });
});

afterEach(() => {
  withheldPages.clear();
  clusterStatus.set(null);
  auth.set({ status: 'unauthenticated' });
});

describe('Routes page: rows the automation API owns (Story 10.4 AC #8)', () => {
  it('badges a managed route with its environment and not a plain one', async () => {
    render(Routes);
    await screen.findByText('pr-42.review.example.com');
    const badge = screen.getByTitle('Managed by the automation API for environment "pr-42"');
    expect(badge).toHaveTextContent('automation');
    expect(badge).toHaveTextContent('pr-42');
    expect(screen.getAllByText('automation')).toHaveLength(1);
  });

  it('disables Edit and the maintenance toggle on a managed route and leaves a plain one editable', async () => {
    render(Routes);
    const managedEdit = await screen.findByRole('button', { name: 'Edit pr-42.review.example.com/' });
    expect(managedEdit).toBeDisabled();
    expect(managedEdit).toHaveAttribute(
      'title',
      'Managed by the automation API for environment "pr-42". Update it through the pipeline: the next PUT would overwrite a manual change.',
    );
    expect(screen.getByRole('button', { name: 'Edit shop.example.com/' })).toBeEnabled();

    const toggles = screen.getAllByRole('button', { name: 'Enable maintenance' });
    expect(toggles).toHaveLength(2);
    expect(toggles[0]).toBeEnabled();
    expect(toggles[1]).toBeDisabled();
  });

  it('keeps Delete available on a managed route and names the environment in the confirmation', async () => {
    render(Routes);
    const del = await screen.findByRole('button', { name: 'Delete pr-42.review.example.com/' });
    expect(del).toBeEnabled();
    await fireEvent.click(del);
    const dialog = screen.getByRole('dialog');
    expect(dialog).toHaveTextContent('the whole environment "pr-42" is deleted with it');
  });

  it('confirms a plain route delete without mentioning an environment', async () => {
    render(Routes);
    await fireEvent.click(await screen.findByRole('button', { name: 'Delete shop.example.com/' }));
    expect(screen.getByRole('dialog')).not.toHaveTextContent('environment');
  });
});

describe('Routes page: errors and read-only access (1.11.0 audit)', () => {
  it('toasts a failed delete, which the reload would otherwise wipe from the banner', async () => {
    const { get } = await import('svelte/store');
    const { toasts } = await import('../lib/toast');
    toasts.set([]);
    vi.spyOn(api, 'deleteRoute').mockResolvedValue({
      error: { code: 'conflict', message: 'route is referenced' },
    });
    render(Routes);
    await fireEvent.click(await screen.findByRole('button', { name: 'Delete shop.example.com/' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    await vi.waitFor(() => {
      const failure = get(toasts).find((t) => t.type === 'error');
      expect(failure?.message).toContain('route is referenced');
    });
  });

  it('shows the error alone when the routes cannot be read, not "no routes"', async () => {
    vi.spyOn(api, 'listRoutes').mockResolvedValue({
      error: { code: 'internal', message: 'store unavailable' },
    });
    render(Routes);
    expect(await screen.findByText(/Routes: store unavailable/)).toBeInTheDocument();
    expect(screen.queryByText('No routes configured yet.')).not.toBeInTheDocument();
  });

  it('names a failed backend or certificate read beside the routes', async () => {
    vi.spyOn(api, 'listBackends').mockResolvedValue({
      error: { code: 'internal', message: 'backends down' },
    });
    render(Routes);
    expect(await screen.findByText(/Backends: backends down/)).toBeInTheDocument();
    expect(screen.getByText('shop.example.com')).toBeInTheDocument();
  });

  it('lets a Viewer open a route read-only', async () => {
    auth.set({ status: 'authenticated', username: 'v', role: 'viewer' });
    vi.spyOn(api, 'getSettings').mockResolvedValue({ data: undefined });
    vi.spyOn(api, 'getSettingsSchema').mockResolvedValue({ data: {} });
    render(Routes);
    expect(screen.queryByRole('button', { name: 'Edit shop.example.com/' })).not.toBeInTheDocument();
    await fireEvent.click(await screen.findByRole('button', { name: 'View shop.example.com/' }));
    expect(screen.getByRole('heading', { name: 'Route' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Update' })).not.toBeInTheDocument();
  });
});

describe('Routes page sort', () => {
  it('orders by hostname regardless of case, and reverses on a second click', async () => {
    vi.mocked(api.listRoutes).mockResolvedValue({
      data: {
        routes: [
          route({ id: 'r-1', hostname: 'beta.example.com' }),
          route({ id: 'r-2', hostname: 'Alpha.example.com' }),
          route({ id: 'r-3', hostname: 'gamma.example.com' }),
        ],
      },
    });
    render(Routes);
    await screen.findByText('gamma.example.com');
    const order = () => screen.getAllByRole('button', { name: /^Edit / }).map((b) => b.getAttribute('aria-label'));
    await fireEvent.click(screen.getByRole('button', { name: 'Route' }));
    expect(order()).toEqual(['Edit Alpha.example.com/', 'Edit beta.example.com/', 'Edit gamma.example.com/']);
    await fireEvent.click(screen.getByRole('button', { name: /^Route/ }));
    expect(order()).toEqual(['Edit gamma.example.com/', 'Edit beta.example.com/', 'Edit Alpha.example.com/']);
  });
});

describe('Routes page rows', () => {
  it('dims a disabled route and colours its group', async () => {
    vi.mocked(api.listRoutes).mockResolvedValue({
      data: {
        routes: [
          route({ id: 'r-on', hostname: 'on.example.com', group_name: 'infra' }),
          route({ id: 'r-off', hostname: 'off.example.com', enabled: false }),
        ],
      },
    });
    render(Routes);
    const off = (await screen.findByText('off.example.com')).closest('tr') as HTMLElement;
    const on = screen.getByText('on.example.com').closest('tr') as HTMLElement;
    expect(off).toHaveClass('row-disabled');
    expect(on).not.toHaveClass('row-disabled');
    expect(screen.getByTitle('Group: infra')).toHaveTextContent('infra');
  });

  it('shows TLS, WAF and maintenance as the shared badges', async () => {
    vi.mocked(api.listRoutes).mockResolvedValue({
      data: {
        routes: [
          route({ certificate_id: 'cert-1', waf_enabled: true, waf_mode: 'blocking', maintenance_mode: true }),
        ],
      },
    });
    vi.mocked(api.listCertificates).mockResolvedValue({
      data: { certificates: [{ id: 'cert-1', domain: 'shop.example.com' } as CertificateResponse] },
    });
    render(Routes);
    const tls = await screen.findByTitle('shop.example.com');
    expect(tls).toHaveTextContent('TLS');
    expect(tls).toHaveClass('badge', 'badge-green');
    expect(screen.getByText('Block')).toHaveClass('badge', 'badge-orange');
    expect(screen.getByText('MAINT')).toHaveClass('badge', 'badge-orange');
  });
});

describe('Routes page freshness', () => {
  it('says when the list was read, and reads it again on demand', async () => {
    render(Routes);
    await screen.findByText('shop.example.com');
    expect(screen.getByText(/^Last update:/)).toHaveAttribute('title', 'Refreshed on demand');
    expect(api.listRoutes).toHaveBeenCalledTimes(1);
    await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await vi.waitFor(() => expect(api.listRoutes).toHaveBeenCalledTimes(2));
    expect(screen.getByText('shop.example.com')).toBeInTheDocument();
  });
});

function controlPlane(): ClusterStatus {
  return {
    role: 'control_plane',
    build_version: '1.12.0',
    schema_version: 90,
    node_id: 'cp',
    node_name: 'control',
    control_plane: null,
    connection_state: null,
    applied_config_generation: 1,
    applied_config_hash: 'abc',
    break_glass_until: null,
    fleet: [],
  };
}

describe('Routes page: access log and SLA of a route (backlog #101)', () => {
  const roles: Role[] = ['viewer', 'operator', 'super_admin'];

  for (const role of roles) {
    for (const cluster of [null, controlPlane()]) {
      it(`links a ${role}${cluster ? ' on a control plane' : ''} to the pages the sidebar offers, filtered on the route`, async () => {
        auth.set({ status: 'authenticated', username: 'user01', role });
        clusterStatus.set(cluster);
        render(Routes);
        const row = (await screen.findByText('shop.example.com')).closest('tr') as HTMLElement;
        const access = get(navAccess);

        const logs = within(row).queryByRole('link', { name: 'Access log of shop.example.com/' });
        if (pageOffered('/logs', access)) expect(logs).toHaveAttribute('href', routeLogsHref('shop.example.com'));
        else expect(logs).toBeNull();
        const sla = within(row).queryByRole('link', { name: 'SLA of shop.example.com/' });
        if (pageOffered('/sla', access)) expect(sla).toHaveAttribute('href', routeSlaHref('route-1'));
        else expect(sla).toBeNull();
      });
    }
  }

  it('offers neither link where the sidebar withholds the pages', async () => {
    withheldPages.add('/logs').add('/sla');
    render(Routes);
    const row = (await screen.findByText('shop.example.com')).closest('tr') as HTMLElement;
    expect(within(row).queryByRole('link')).toBeNull();
    expect(within(row).getByRole('button', { name: 'Edit shop.example.com/' })).toBeInTheDocument();
  });
});

describe('Routes page search', () => {
  it('matches the group as well as the hostname', async () => {
    vi.mocked(api.listRoutes).mockResolvedValue({
      data: {
        routes: [
          route({ id: 'r-1', hostname: 'a.example.com', group_name: 'infra' }),
          route({ id: 'r-2', hostname: 'b.example.com', group_name: 'shop' }),
        ],
      },
    });
    render(Routes);
    await screen.findByText('a.example.com');
    await fireEvent.input(screen.getByLabelText('Search routes'), { target: { value: 'infra' } });
    expect(screen.getByText('a.example.com')).toBeInTheDocument();
    expect(screen.queryByText('b.example.com')).toBeNull();
  });
});
