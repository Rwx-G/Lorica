import { describe, it, expect, vi, beforeEach } from 'vitest';

import {
  api,
  type BackendResponse,
  type BuiltinSecurityPreset,
  type GlobalSettingsResponse,
  type RouteResponse,
  type StreamWriteResponse,
} from '../../lib/api';
import { DEFAULT_COMPRESSION_LEVEL } from '../../lib/compression.generated';
import { convertToLoricaRoutes, parseNginxConfig, type LoricaRouteImport } from '../../lib/nginx-parser';
import { importNginxStreams, type ExistingConfig } from '../../lib/nginx-stream-import';
import {
  buildCreateRequest,
  httpImportPlan,
  importedBackendTls,
  nearestBuiltinPreset,
  resolveSecurityPresets,
  runImport,
  withBackendIds,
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

describe('runImport streams', () => {
  const config = `stream {
    upstream pg {
        server 10.0.0.5:5432 weight=5;
    }
    upstream dns {
        server 10.0.0.53:53;
    }
    server {
        listen 10.0.0.1:5432;
        proxy_pass pg;
    }
    server {
        listen 10.0.0.1:53 udp;
        proxy_pass dns;
    }
}
`;

  function stored(id: string, address: string, fields: Partial<BackendResponse> = {}): BackendResponse {
    return {
      id,
      address,
      weight: 100,
      health_check_enabled: false,
      health_check: { kind: 'tcp_connect' },
      health_check_port: null,
      ...fields,
    } as BackendResponse;
  }

  function plan(existing: ExistingConfig) {
    const imported = importNginxStreams(parseNginxConfig(config), { existingStreamNames: [], certificates: [], existing });
    return { imported, apply: { streams: imported.streams, backends: imported.backends } };
  }

  function mockCreates() {
    let n = 0;
    const createBackend = vi
      .spyOn(api, 'createBackend')
      .mockImplementation(async () => ({ data: { id: `new-${++n}` } as BackendResponse }));
    const createStream = vi
      .spyOn(api, 'createStream')
      .mockImplementation(async (body) => ({ data: { id: `s-${body.name}` } as StreamWriteResponse }));
    const deleteBackend = vi.spyOn(api, 'deleteBackend').mockResolvedValue({ data: undefined } as never);
    return { createBackend, createStream, deleteBackend };
  }

  it('creates the backends, then the streams linking them by id, after the routes', async () => {
    const { createBackend, createStream } = mockCreates();
    const { apply } = plan({ backends: [], streams: [], routes: [] });
    const results = await runImport([], [], [], { canCreatePresets: false }, apply);
    expect(createBackend).toHaveBeenCalledTimes(2);
    expect(createStream.mock.calls.map(([body]) => body.backend_ids)).toEqual([['new-1'], ['new-2']]);
    expect(results.map((r) => [r.type, r.label, r.success])).toEqual([
      ['backend', '10.0.0.5:5432', true],
      ['backend', '10.0.0.53:53', true],
      ['stream', 'pg-5432', true],
      ['stream', 'dns-53-udp', true],
    ]);
  });

  it('Existing backend: a stored backend the rule forbids is not linked, a new one is created at its address', async () => {
    const { createBackend, createStream } = mockCreates();
    // An enabled TCP check on the backend of a UDP stream.
    const { imported, apply } = plan({
      backends: [stored('b-dns', '10.0.0.53:53', { health_check_enabled: true })],
      streams: [],
      routes: [],
    });
    expect(imported.backends.find((b) => b.key === '10.0.0.53:53')?.notReused).toHaveLength(1);
    await runImport([], [], [], { canCreatePresets: false }, apply);
    expect(createBackend.mock.calls.map(([body]) => body.address)).toEqual(['10.0.0.5:5432', '10.0.0.53:53']);
    expect(createStream.mock.calls[1][0].backend_ids).toEqual(['new-2']);
  });

  it('Weight conflict: a reused backend is linked as it is, its weight left alone', async () => {
    const { createBackend, createStream } = mockCreates();
    const update = vi.spyOn(api, 'updateBackend');
    const { imported, apply } = plan({ backends: [stored('b-pg', '10.0.0.5:5432', { weight: 1 })], streams: [], routes: [] });
    expect(imported.backends.find((b) => b.request.address === '10.0.0.5:5432')?.existingId).toBe('b-pg');
    await runImport([], [], [], { canCreatePresets: false }, apply);
    expect(createBackend.mock.calls.map(([body]) => body.address)).toEqual(['10.0.0.53:53']);
    expect(update).not.toHaveBeenCalled();
    expect(createStream.mock.calls[0][0].backend_ids).toEqual(['b-pg']);
  });

  it('Apply refused: the stream the server refuses fails with its message, the others are applied', async () => {
    const { createStream } = mockCreates();
    createStream.mockImplementation(async (body) =>
      body.name === 'pg-5432'
        ? { error: { code: 'validation', message: 'port 5432 is held by stream db' } }
        : { data: { id: `s-${body.name}`, warnings: ['bound on no node yet'] } as StreamWriteResponse },
    );
    const { apply } = plan({ backends: [], streams: [], routes: [] });
    const results = await runImport([], [], [], { canCreatePresets: false }, apply);
    expect(results.filter((r) => r.type === 'stream')).toEqual([
      { type: 'stream', label: 'pg-5432', success: false, error: 'port 5432 is held by stream db' },
      { type: 'stream', label: 'dns-53-udp', success: true, streamId: 's-dns-53-udp', warning: 'bound on no node yet' },
    ]);
  });

  it('Apply refused: a backend created for a stream the server refused is deleted again, one a created stream links is kept', async () => {
    const { createStream, deleteBackend } = mockCreates();
    createStream.mockImplementation(async (body) =>
      body.name === 'pg-5432' ? { error: { code: 'validation', message: 'refused' } } : { data: { id: `s-${body.name}` } as StreamWriteResponse },
    );
    const { apply } = plan({ backends: [], streams: [], routes: [] });
    const results = await runImport([], [], [], { canCreatePresets: false }, apply);
    expect(deleteBackend.mock.calls).toEqual([['new-1']]);
    expect(results.at(-1)).toEqual({ type: 'backend', label: '10.0.0.5:5432 (deleted again: no stream created links it)', success: true });
  });

  it('Apply refused: a reused stored backend is never deleted, and a failed delete is reported', async () => {
    const { createStream, deleteBackend } = mockCreates();
    createStream.mockResolvedValue({ error: { code: 'validation', message: 'refused' } } as never);
    deleteBackend.mockResolvedValue({ error: { code: 'internal', message: 'busy' } } as never);
    const { apply } = plan({ backends: [stored('b-pg', '10.0.0.5:5432')], streams: [], routes: [] });
    const results = await runImport([], [], [], { canCreatePresets: false }, apply);
    expect(deleteBackend.mock.calls).toEqual([['new-1']]);
    expect(results.at(-1)).toMatchObject({ label: '10.0.0.53:53 (created for streams that were not, left in place)', success: false, error: 'busy' });
  });

  it('a stream whose backend could not be created is not sent', async () => {
    const { createStream } = mockCreates();
    vi.spyOn(api, 'createBackend').mockImplementation(async (body) =>
      body.address === '10.0.0.5:5432'
        ? { error: { code: 'validation', message: 'refused' } }
        : { data: { id: 'new-dns' } as BackendResponse },
    );
    const { apply } = plan({ backends: [], streams: [], routes: [] });
    const results = await runImport([], [], [], { canCreatePresets: false }, apply);
    expect(createStream.mock.calls.map(([body]) => body.name)).toEqual(['dns-53-udp']);
    expect(results.find((r) => r.label === 'pg-5432')).toMatchObject({ success: false, error: expect.stringContaining('10.0.0.5:5432') });
  });

  it('replaces draft keys by ids in rules and caps too', () => {
    const ids = new Map([['10.0.0.5:5432', 'b1']]);
    expect(
      withBackendIds(
        {
          name: 'tls',
          protocol: 'tcp',
          listen_address: '0.0.0.0',
          port_first: 443,
          match_rules: [{ name: 'web', matcher: { kind: 'tls', server_names: ['a.example.com'] }, backend_ids: ['10.0.0.5:5432'], backend_max_active: { '10.0.0.5:5432': 10 } }],
        },
        ids,
      ).match_rules,
    ).toEqual([{ name: 'web', matcher: { kind: 'tls', server_names: ['a.example.com'] }, backend_ids: ['b1'], backend_max_active: { b1: 10 } }]);
  });
});

describe('runImport: one address on the HTTP and the stream side', () => {
  const config = `http {
    server {
        listen 80;
        server_name app.example.com;
        location / {
            proxy_pass http://10.0.0.5:5432;
        }
    }
    server {
        listen 80;
        server_name dns.example.com;
        location / {
            proxy_pass http://10.0.0.53:53;
        }
    }
}
stream {
    upstream pg {
        server 10.0.0.5:5432;
    }
    server {
        listen 10.0.0.1:5432;
        proxy_pass pg;
    }
    server {
        listen 10.0.0.1:53 udp;
        proxy_pass 10.0.0.53:53;
    }
}
`;

  /** The routes, the backend checks the wizard derives from them (nothing stored), and the stream import planned against them. */
  function plan(willCreate: (address: string) => boolean = () => true, text = config) {
    const parsed = parseNginxConfig(text);
    const routes = convertToLoricaRoutes(parsed);
    const checks: BackendCheck[] = [...new Set(routes.flatMap((r) => r.backend_addresses))].map((address) => ({
      address,
      exists: false,
      willCreate: willCreate(address),
    }));
    const imported = importNginxStreams(parsed, {
      existingStreamNames: [],
      certificates: [],
      existing: { backends: [], streams: [], routes: [] },
      http: httpImportPlan(routes, checks),
    });
    return { routes, checks, imported, apply: { streams: imported.streams, backends: imported.backends } };
  }

  function mockCreates() {
    const createBackend = vi
      .spyOn(api, 'createBackend')
      .mockImplementation(async (body) => ({ data: { id: `id-${body.address}-${createBackend.mock.calls.length}` } as BackendResponse }));
    vi.spyOn(api, 'createRoute').mockImplementation(async (body) => ({ data: { id: `r-${body.hostname}` } as RouteResponse }));
    const createStream = vi
      .spyOn(api, 'createStream')
      .mockImplementation(async (body) => ({ data: { id: `s-${body.name}` } as StreamWriteResponse }));
    return { createBackend, createStream };
  }

  it('plans each route link to a backend that will exist, and the backends left to create', () => {
    const { routes, checks } = plan((address) => address !== '10.0.0.53:53');
    expect(httpImportPlan(routes, checks)).toEqual({
      backends: [{ address: '10.0.0.5:5432', name: '10.0.0.5:5432' }],
      routeLinks: [{ route: 'app.example.com/', backend: { address: '10.0.0.5:5432' } }],
    });
    const stored = checks.map((check) => ({ ...check, exists: true, willCreate: false, existingId: `b-${check.address}` }));
    expect(httpImportPlan(routes, stored).routeLinks.map((link) => link.backend)).toEqual([
      { id: 'b-10.0.0.5:5432' },
      { id: 'b-10.0.0.53:53' },
    ]);
  });

  it('creates an address both sides use once, and links the stream to the backend the HTTP side created', async () => {
    const { createBackend, createStream } = mockCreates();
    const { routes, checks, imported, apply } = plan();
    expect(imported.backends.map((b) => [b.key, b.reusesHttpBackend])).toEqual([
      ['10.0.0.5:5432', true],
      ['10.0.0.53:53', false],
    ]);
    await runImport(routes, checks, [], { canCreatePresets: false }, apply);
    // The UDP stream's backend serves no route, and an HTTP backend is created with a TCP check: a second one is created.
    expect(createBackend.mock.calls.map(([body]) => body.address)).toEqual(['10.0.0.5:5432', '10.0.0.53:53', '10.0.0.53:53']);
    expect(createStream.mock.calls.map(([body]) => [body.name, body.backend_ids])).toEqual([
      ['pg-5432', ['id-10.0.0.5:5432-1']],
      ['stream-53-udp', ['id-10.0.0.53:53-3']],
    ]);
  });

  it('an address the two sides spell differently is one address, created once', async () => {
    const { createBackend, createStream } = mockCreates();
    const { routes, checks, imported, apply } = plan(() => true, config.replace('server 10.0.0.5:5432;', 'server 10.0.0.5:05432;'));
    expect(imported.backends.find((b) => b.key === '10.0.0.5:05432')?.reusesHttpBackend).toBe(true);
    await runImport(routes, checks, [], { canCreatePresets: false }, apply);
    expect(createBackend.mock.calls.filter(([body]) => body.address.startsWith('10.0.0.5:'))).toHaveLength(1);
    expect(createStream.mock.calls.find(([body]) => body.name === 'pg-5432')?.[0].backend_ids).toEqual(['id-10.0.0.5:5432-1']);
  });

  it('a stream whose shared backend the HTTP side failed to create is not sent, and the backend is not created again', async () => {
    const { createBackend, createStream } = mockCreates();
    createBackend.mockImplementation(async (body) =>
      body.address === '10.0.0.5:5432'
        ? { error: { code: 'validation', message: 'refused' } }
        : { data: { id: `id-${body.address}-${createBackend.mock.calls.length}` } as BackendResponse },
    );
    const { routes, checks, apply } = plan();
    const results = await runImport(routes, checks, [], { canCreatePresets: false }, apply);
    expect(createBackend.mock.calls.filter(([body]) => body.address === '10.0.0.5:5432')).toHaveLength(1);
    expect(createStream.mock.calls.map(([body]) => body.name)).toEqual(['stream-53-udp']);
    expect(results.find((r) => r.label === 'pg-5432')).toMatchObject({
      success: false,
      error: expect.stringContaining('10.0.0.5:5432'),
    });
  });

  it('a backend the operator does not let the HTTP side create is created by the stream side', async () => {
    const { createBackend, createStream } = mockCreates();
    const { routes, checks, imported, apply } = plan((address) => address !== '10.0.0.5:5432');
    expect(imported.backends.find((b) => b.key === '10.0.0.5:5432')?.reusesHttpBackend).toBe(false);
    await runImport(routes, checks, [], { canCreatePresets: false }, apply);
    expect(createBackend.mock.calls.filter(([body]) => body.address === '10.0.0.5:5432')).toHaveLength(1);
    expect(createStream.mock.calls[0][0].backend_ids).toEqual([expect.stringMatching(/^id-10\.0\.0\.5:5432-/)]);
  });
});
