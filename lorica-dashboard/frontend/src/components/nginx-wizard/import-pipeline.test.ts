import { describe, it, expect, vi, beforeEach } from 'vitest';

import {
  api,
  type BackendResponse,
  type BuiltinSecurityPreset,
  type GlobalSettingsResponse,
  type RouteResponse,
} from '../../lib/api';
import { DEFAULT_COMPRESSION_LEVEL } from '../../lib/compression.generated';
import { convertToLoricaRoutes, parseNginxConfig, type LoricaRouteImport } from '../../lib/nginx-parser';
import {
  buildCreateRequest,
  importedBackendTls,
  nearestBuiltinPreset,
  resolveSecurityPresets,
  runImport,
} from './import-pipeline';
import type { ApplyResult, BackendCheck } from './types';

const BUILTINS: BuiltinSecurityPreset[] = [
  { name: 'strict', headers: { 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer' } },
  { name: 'moderate', headers: { 'X-Frame-Options': 'SAMEORIGIN', 'X-Content-Type-Options': 'nosniff' } },
  { name: 'none', headers: {} },
];

function routesOf(config: string): LoricaRouteImport[] {
  return convertToLoricaRoutes(parseNginxConfig(config));
}

beforeEach(() => {
  vi.restoreAllMocks();
  vi.spyOn(api, 'getSettings').mockResolvedValue({
    data: { custom_security_presets: [] } as unknown as GlobalSettingsResponse,
  });
  vi.spyOn(api, 'getSettingsSchema').mockResolvedValue({ data: { builtin_security_presets: BUILTINS } });
});

describe('buildCreateRequest', () => {
  it('writes an nginx limit_req as the token bucket the drawer shows, not the legacy pair', () => {
    const [route] = routesOf(`limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
server {
    listen 80;
    server_name api.example.com;
    location / {
        limit_req zone=api burst=20;
        proxy_pass http://127.0.0.1:8080;
    }
}`);
    const request = buildCreateRequest(route, new Map());
    expect(request.rate_limit).toEqual({ capacity: 20, refill_per_sec: 10, scope: 'per_ip' });
    expect(request.rate_limit_rps).toBeUndefined();
    expect(request.rate_limit_burst).toBeUndefined();
  });

  it('sends no rate limit for a server without limit_req', () => {
    const [route] = routesOf(`server {
    listen 80;
    server_name plain.example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}`);
    expect(buildCreateRequest(route, new Map()).rate_limit).toBeUndefined();
  });
});

describe('buildCreateRequest compression', () => {
  // The importer reads gzip and brotli; nothing would notice if the
  // request builder dropped what it read, and the route would be
  // created uncompressed or at the default levels.
  it('carries the compression the importer read into the route payload', () => {
    const [route] = routesOf(`server {
    listen 80;
    server_name static.example.com;
    gzip on;
    gzip_comp_level 4;
    brotli on;
    brotli_comp_level 9;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}`);
    expect(route.compression_enabled).toBe(true);
    expect([route.compression_gzip_level, route.compression_brotli_level]).toEqual([4, 9]);

    const request = buildCreateRequest(route, new Map());
    expect(request.compression_enabled).toBe(true);
    expect(request.compression_encodings).toEqual(route.compression_encodings);
    expect(request.compression_gzip_level).toBe(4);
    expect(request.compression_brotli_level).toBe(9);
    // nginx has no zstd level to import: the route takes the default.
    expect(request.compression_zstd_level).toBe(DEFAULT_COMPRESSION_LEVEL);
  });

  it('carries compression left off as off', () => {
    const [route] = routesOf(`server {
    listen 80;
    server_name plain.example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}`);
    expect(buildCreateRequest(route, new Map()).compression_enabled).toBe(false);
  });
});

describe('importedBackendTls', () => {
  it('reaches an https target over TLS without checking its certificate, as nginx does', () => {
    const routes = routesOf(`server {
    listen 80;
    server_name a.example.com;
    location / {
        proxy_pass https://app.internal;
    }
}
server {
    listen 80;
    server_name b.example.com;
    location / {
        proxy_pass http://10.0.0.9:8080;
        proxy_ssl_verify off;
    }
}`);
    const { tls, skipVerify } = importedBackendTls(routes);
    expect([...tls]).toEqual(['app.internal:443']);
    expect([...skipVerify].sort()).toEqual(['10.0.0.9:8080', 'app.internal:443']);
  });
});

describe('security presets', () => {
  it('picks the built-in preset sharing the most headers', () => {
    expect(nearestBuiltinPreset({ 'x-frame-options': 'DENY' }, BUILTINS)).toBe('strict');
    expect(nearestBuiltinPreset({ 'X-Content-Type-Options': 'nosniff' }, BUILTINS)).toBe('moderate');
    expect(nearestBuiltinPreset({ 'X-Custom': '1' }, BUILTINS)).toBe('none');
  });

  function autoRoute(headers: Record<string, string>): LoricaRouteImport {
    const [route] = routesOf(`server {
    listen 80;
    server_name sec.example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}`);
    return { ...route, security_headers: 'auto', _securityHeaders: headers };
  }

  it('matches a route against the built-ins the API publishes', async () => {
    const route = autoRoute({ 'X-Frame-Options': 'SAMEORIGIN', 'X-Content-Type-Options': 'nosniff' });
    const results: ApplyResult[] = [];
    await resolveSecurityPresets([route], (r) => results.push(r), { canCreatePresets: false });
    expect(route.security_headers).toBe('moderate');
    expect(results).toEqual([]);
  });

  it('falls back to the nearest built-in, with a warning, when it may not create a preset', async () => {
    const update = vi.spyOn(api, 'updateSettings');
    const route = autoRoute({ 'X-Frame-Options': 'DENY', 'X-Custom': '1' });
    const results: ApplyResult[] = [];
    await resolveSecurityPresets([route], (r) => results.push(r), { canCreatePresets: false });
    expect(update).not.toHaveBeenCalled();
    expect(route.security_headers).toBe('strict');
    expect(results).toHaveLength(1);
    expect(results[0].warning).toContain('Super Admin');
  });

  it('creates a custom preset when it may', async () => {
    const update = vi.spyOn(api, 'updateSettings').mockResolvedValue({
      data: {} as unknown as GlobalSettingsResponse,
    });
    const route = autoRoute({ 'X-Custom': '1' });
    await resolveSecurityPresets([route], () => {}, { canCreatePresets: true });
    expect(route.security_headers).toBe('sec.example.com');
    expect(update).toHaveBeenCalledWith({
      custom_security_presets: [{ name: 'sec.example.com', headers: { 'X-Custom': '1' } }],
    });
  });
});

describe('runImport backends', () => {
  const tlsRoutes = () =>
    routesOf(`server {
    listen 80;
    server_name a.example.com;
    location / {
        proxy_pass https://app.internal;
    }
}`);

  it('creates a TLS backend for an https proxy_pass', async () => {
    const create = vi
      .spyOn(api, 'createBackend')
      .mockResolvedValue({ data: { id: 'b1' } as BackendResponse });
    vi.spyOn(api, 'createRoute').mockResolvedValue({ data: { id: 'r1' } as RouteResponse });
    const checks: BackendCheck[] = [{ address: 'app.internal:443', exists: false, willCreate: true }];
    await runImport(tlsRoutes(), checks, [], { canCreatePresets: false });
    expect(create).toHaveBeenCalledWith({
      address: 'app.internal:443',
      name: 'app.internal:443',
      tls_upstream: true,
      tls_skip_verify: true,
    });
  });

  it('reports the TLS update of an existing backend, failure included', async () => {
    vi.spyOn(api, 'updateBackend').mockResolvedValue({
      error: { code: 'forbidden', message: 'managed by automation' },
    });
    vi.spyOn(api, 'createRoute').mockResolvedValue({ data: { id: 'r1' } as RouteResponse });
    const checks: BackendCheck[] = [
      { address: 'app.internal:443', exists: true, willCreate: false, existingId: 'b9' },
    ];
    const results = await runImport(tlsRoutes(), checks, [], { canCreatePresets: false });
    expect(api.updateBackend).toHaveBeenCalledWith('b9', { tls_upstream: true, tls_skip_verify: true });
    expect(results[0]).toEqual({
      type: 'backend',
      label: 'app.internal:443 (TLS settings)',
      success: false,
      error: 'managed by automation',
    });
  });
});
