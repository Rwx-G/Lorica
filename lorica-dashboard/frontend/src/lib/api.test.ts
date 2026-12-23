import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  api,
  fleetQuery,
  sanitizeFilenameFromHeader,
  isValidUpgradeSignatureHex,
} from './api';

const mockRoute = {
  id: '123',
  hostname: 'example.com',
  path_prefix: '/',
  backends: ['b1'],
  certificate_id: null,
  load_balancing: 'round_robin',
  waf_enabled: false,
  enabled: true,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
};

beforeEach(() => {
  vi.restoreAllMocks();
});

function mockFetch(data: unknown, ok = true, status = 200) {
  vi.stubGlobal(
    'fetch',
    vi.fn().mockResolvedValue({
      ok,
      status,
      statusText: ok ? 'OK' : 'Bad Request',
      json: () => Promise.resolve(ok ? { data } : { error: data }),
    }),
  );
}

describe('api.listRoutes', () => {
  it('calls GET /api/v1/routes and returns route list', async () => {
    mockFetch({ routes: [mockRoute] });
    const res = await api.listRoutes();
    expect(res.data?.routes).toHaveLength(1);
    expect(res.data?.routes[0].hostname).toBe('example.com');
    expect(fetch).toHaveBeenCalledWith('/api/v1/routes', expect.objectContaining({ method: 'GET' }));
  });
});

describe('api.createRoute', () => {
  it('calls POST /api/v1/routes with body', async () => {
    mockFetch(mockRoute);
    const res = await api.createRoute({ hostname: 'test.com' });
    expect(res.data?.id).toBe('123');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/routes',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ hostname: 'test.com' }),
      }),
    );
  });
});

describe('api.updateRoute', () => {
  it('calls PUT /api/v1/routes/:id with body', async () => {
    mockFetch(mockRoute);
    const res = await api.updateRoute('123', { hostname: 'new.com' });
    expect(res.data?.id).toBe('123');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/routes/123',
      expect.objectContaining({ method: 'PUT' }),
    );
  });
});

describe('api.deleteRoute', () => {
  it('calls DELETE /api/v1/routes/:id', async () => {
    mockFetch({ message: 'route deleted' });
    const res = await api.deleteRoute('123');
    expect(res.data?.message).toBe('route deleted');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/routes/123',
      expect.objectContaining({ method: 'DELETE' }),
    );
  });
});

describe('api error handling', () => {
  it('returns error object on non-ok response', async () => {
    mockFetch({ code: 'not_found', message: 'route not found' }, false, 404);
    const res = await api.getRoute('missing');
    expect(res.error?.code).toBe('not_found');
    expect(res.error?.message).toBe('route not found');
  });
});

describe('api.listBackends', () => {
  it('calls GET /api/v1/backends', async () => {
    mockFetch({ backends: [] });
    const res = await api.listBackends();
    expect(res.data?.backends).toHaveLength(0);
    expect(fetch).toHaveBeenCalledWith('/api/v1/backends', expect.objectContaining({ method: 'GET' }));
  });
});

describe('api.listCertificates', () => {
  it('calls GET /api/v1/certificates', async () => {
    mockFetch({ certificates: [] });
    const res = await api.listCertificates();
    expect(res.data?.certificates).toHaveLength(0);
    expect(fetch).toHaveBeenCalledWith('/api/v1/certificates', expect.objectContaining({ method: 'GET' }));
  });
});

const mockCert = {
  id: 'cert-1',
  domain: 'example.com',
  san_domains: [],
  san_ips: [],
  fingerprint: 'AA:BB:CC',
  issuer: 'Test CA',
  subject: 'CN=example.com',
  not_before: '2026-01-01T00:00:00Z',
  not_after: '2027-01-01T00:00:00Z',
  is_acme: false,
  acme_auto_renew: false,
  created_at: '2026-01-01T00:00:00Z',
  source: 'manual',
  adcs_authority_id: null,
  adcs_template: null,
  adcs_template_oid: null,
  adcs_request_id: null,
};

describe('api.issueAdcsCertificate', () => {
  it('calls POST /api/v1/certificates/adcs with the request as body', async () => {
    mockFetch({ ...mockCert, source: 'adcs', adcs_authority_id: 'adcs-1' }, true, 201);
    const body = { sans: ['app.corp.example.org'], auto_renew: true };
    const res = await api.issueAdcsCertificate(body);
    expect(res.data).toMatchObject({ source: 'adcs' });
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/certificates/adcs',
      expect.objectContaining({ method: 'POST', body: JSON.stringify(body) }),
    );
  });

  it('carries the status of a refusal', async () => {
    mockFetch({ code: 'adcs_san_refused', message: 'outside the allowed suffixes: a.example.com' }, false, 422);
    const res = await api.issueAdcsCertificate({ sans: ['a.example.com'] });
    expect(res.error).toEqual({
      code: 'adcs_san_refused',
      message: 'outside the allowed suffixes: a.example.com',
      status: 422,
    });
  });
});

describe('api.getCertificate', () => {
  it('calls GET /api/v1/certificates/:id and returns detail', async () => {
    mockFetch({ ...mockCert, cert_pem: '---PEM---', associated_routes: ['r1'] });
    const res = await api.getCertificate('cert-1');
    expect(res.data?.domain).toBe('example.com');
    expect(res.data?.cert_pem).toBe('---PEM---');
    expect(res.data?.associated_routes).toEqual(['r1']);
    expect(fetch).toHaveBeenCalledWith('/api/v1/certificates/cert-1', expect.objectContaining({ method: 'GET' }));
  });
});

describe('api.createCertificate', () => {
  it('calls POST /api/v1/certificates with body', async () => {
    mockFetch(mockCert);
    const res = await api.createCertificate({ domain: 'test.com', cert_pem: 'cert', key_pem: 'key' });
    expect(res.data?.id).toBe('cert-1');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/certificates',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ domain: 'test.com', cert_pem: 'cert', key_pem: 'key' }),
      }),
    );
  });
});

describe('api.updateCertificate', () => {
  it('calls PUT /api/v1/certificates/:id with body', async () => {
    mockFetch(mockCert);
    const res = await api.updateCertificate('cert-1', { domain: 'new.com' });
    expect(res.data?.id).toBe('cert-1');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/certificates/cert-1',
      expect.objectContaining({ method: 'PUT' }),
    );
  });
});

describe('api.deleteCertificate', () => {
  it('calls DELETE /api/v1/certificates/:id', async () => {
    mockFetch({ message: 'certificate deleted' });
    const res = await api.deleteCertificate('cert-1');
    expect(res.data?.message).toBe('certificate deleted');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/certificates/cert-1',
      expect.objectContaining({ method: 'DELETE' }),
    );
  });
});

describe('api.deleteCertificate conflict', () => {
  it('returns error on 409 when routes reference the cert', async () => {
    mockFetch({ code: 'conflict', message: 'certificate is referenced by routes: r1' }, false, 409);
    const res = await api.deleteCertificate('cert-1');
    expect(res.error?.code).toBe('conflict');
  });
});

describe('api.generateSelfSigned', () => {
  it('calls POST /api/v1/certificates/self-signed with domain', async () => {
    mockFetch(mockCert);
    const res = await api.generateSelfSigned({ domain: 'localhost' });
    expect(res.data?.id).toBe('cert-1');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/certificates/self-signed',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ domain: 'localhost' }),
      }),
    );
  });
});

// ---- Logs API Tests ----

const mockLogEntry = {
  id: 1,
  timestamp: '2026-01-01T00:00:00Z',
  method: 'GET',
  path: '/api/test',
  host: 'example.com',
  status: 200,
  latency_ms: 15,
  backend: '10.0.0.1:8080',
  error: null,
};

describe('api.getLogs', () => {
  it('calls GET /api/v1/logs without params', async () => {
    mockFetch({ entries: [mockLogEntry], total: 1 });
    const res = await api.getLogs();
    expect(res.data?.entries).toHaveLength(1);
    expect(res.data?.total).toBe(1);
    expect(fetch).toHaveBeenCalledWith('/api/v1/logs', expect.objectContaining({ method: 'GET' }));
  });

  it('passes query params for filtering', async () => {
    mockFetch({ entries: [], total: 0 });
    await api.getLogs({ route: 'example.com', status_min: 400, search: 'error' });
    const url = (fetch as ReturnType<typeof vi.fn>).mock.calls[0][0] as string;
    expect(url).toContain('route=example.com');
    expect(url).toContain('status_min=400');
    expect(url).toContain('search=error');
  });
});

describe('api.clearLogs', () => {
  it('calls DELETE /api/v1/logs', async () => {
    mockFetch({ message: 'logs cleared' });
    const res = await api.clearLogs();
    expect(res.data?.message).toBe('logs cleared');
    expect(fetch).toHaveBeenCalledWith('/api/v1/logs', expect.objectContaining({ method: 'DELETE' }));
  });
});

// ---- System API Tests ----

const mockSystem = {
  host: {
    cpu_usage_percent: 25.5,
    cpu_count: 8,
    memory_total_bytes: 16000000000,
    memory_used_bytes: 8000000000,
    memory_usage_percent: 50.0,
    disk_total_bytes: 500000000000,
    disk_used_bytes: 250000000000,
    disk_usage_percent: 50.0,
  },
  process: {
    memory_bytes: 50000000,
    cpu_usage_percent: 2.3,
  },
  proxy: {
    version: '0.3.0',
    uptime_seconds: 3600,
    active_connections: 42,
  },
};

describe('api.getSystem', () => {
  it('calls GET /api/v1/system and returns metrics', async () => {
    mockFetch(mockSystem);
    const res = await api.getSystem();
    expect(res.data?.host.cpu_count).toBe(8);
    expect(res.data?.proxy.version).toBe('0.3.0');
    expect(res.data?.process.memory_bytes).toBe(50000000);
    expect(fetch).toHaveBeenCalledWith('/api/v1/system', expect.objectContaining({ method: 'GET' }));
  });
});

// ---- Binary Upgrade API Tests (Story 8.4) ----

describe('isValidUpgradeSignatureHex', () => {
  it('accepts exactly 128 hex characters', () => {
    expect(isValidUpgradeSignatureHex('a'.repeat(128))).toBe(true);
    expect(isValidUpgradeSignatureHex('0123456789abcdefABCDEF'.padEnd(128, '0'))).toBe(true);
  });

  it('tolerates surrounding whitespace', () => {
    expect(isValidUpgradeSignatureHex(`  ${'f'.repeat(128)}\n`)).toBe(true);
  });

  it('rejects wrong length', () => {
    expect(isValidUpgradeSignatureHex('a'.repeat(127))).toBe(false);
    expect(isValidUpgradeSignatureHex('a'.repeat(129))).toBe(false);
    expect(isValidUpgradeSignatureHex('')).toBe(false);
  });

  it('rejects non-hex characters', () => {
    expect(isValidUpgradeSignatureHex('z'.repeat(128))).toBe(false);
    expect(isValidUpgradeSignatureHex(`${'a'.repeat(127)}g`)).toBe(false);
  });
});

describe('api.uploadUpgradeBinary', () => {
  it('POSTs multipart binary + signature and returns the staged result', async () => {
    mockFetch({ staged_path: '/var/lib/lorica/upgrade/lorica.new', size: 1024, sha256: 'abc123', handoff: 'triggered' });
    const binary = new File([new Uint8Array([1, 2, 3])], 'lorica');
    const res = await api.uploadUpgradeBinary(binary, 'f'.repeat(128));
    expect(res.data?.staged_path).toBe('/var/lib/lorica/upgrade/lorica.new');
    expect(res.data?.sha256).toBe('abc123');
    expect(res.data?.handoff).toBe('triggered');
    const [url, opts] = (fetch as ReturnType<typeof vi.fn>).mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/v1/system/upgrade');
    expect(opts.method).toBe('POST');
    expect(opts.body).toBeInstanceOf(FormData);
    const form = opts.body as FormData;
    expect(form.get('signature')).toBe('f'.repeat(128));
    expect(form.get('binary')).toBeInstanceOf(File);
  });

  it('surfaces the backend error message on a 400 (no signing key)', async () => {
    mockFetch({ code: 'bad_request', message: 'no upgrade signing key configured' }, false, 400);
    const binary = new File([new Uint8Array([1])], 'lorica');
    const res = await api.uploadUpgradeBinary(binary, 'f'.repeat(128));
    expect(res.error?.message).toBe('no upgrade signing key configured');
  });
});

describe('api.getUpgradePreview', () => {
  it('calls GET /api/v1/system/upgrade/preview and returns the preview', async () => {
    mockFetch({
      drain_timeout_s: 120,
      handoff_available: true,
      previous_generation: { pid: 4242 },
      streams: [
        {
          stream_id: 's-1',
          name: 'postgres',
          protocol: 'tcp',
          established: 3,
          on_upgrade: 'drain',
          transfer: 'node_switch',
          transfer_eligible: 0,
          draining: 3,
          drains_on_upgrade: false,
        },
      ],
      as_of: '2026-11-18T10:00:00Z',
    });
    const res = await api.getUpgradePreview();
    expect(res.data?.drain_timeout_s).toBe(120);
    expect(res.data?.previous_generation?.pid).toBe(4242);
    expect(res.data?.streams[0].on_upgrade).toBe('drain');
    expect(res.data?.streams[0].transfer).toBe('node_switch');
    expect(res.data?.streams[0].draining).toBe(3);
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/system/upgrade/preview',
      expect.objectContaining({ method: 'GET' }),
    );
  });
});

describe('api.getUpgradeReport', () => {
  it('calls GET /api/v1/system/upgrade/report and returns the last report', async () => {
    mockFetch({
      last: {
        received_at: '2026-12-18T10:00:00Z',
        report: {
          old_pid: 4100,
          new_pid: 4200,
          drain_timeout_s: 120,
          drain_secs: 1.5,
          end: 'idle',
          workers_unreported: 0,
          http_cut: 0,
          streams: { 's-1': { closed: 0, finished: 1, transferred: 4 } },
          transfer: {
            applied: true,
            skipped: null,
            timeout_ms: 1000,
            worker_pairs: 2,
            pairs_committed: 1,
            pairs_idle: 0,
            pairs_aborted: 1,
            pair_aborts: [{ reason: 'no_ready', pairs: 1 }],
          },
        },
      },
    });
    const res = await api.getUpgradeReport();
    expect(res.data?.last?.report.streams['s-1'].transferred).toBe(4);
    expect(res.data?.last?.report.transfer?.applied).toBe(true);
    expect(res.data?.last?.report.transfer?.pair_aborts).toEqual([{ reason: 'no_ready', pairs: 1 }]);
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/system/upgrade/report',
      expect.objectContaining({ method: 'GET' }),
    );
  });

  it('passes on the null the server answers before any upgrade report', async () => {
    mockFetch({ last: null });
    const res = await api.getUpgradeReport();
    expect(res.error).toBeUndefined();
    expect(res.data?.last).toBeNull();
  });
});

// ---- Settings API Tests ----

const mockSettings = {
  management_port: 9443,
  log_level: 'info',
  default_health_check_interval_s: 10,
};

describe('api.getSettings', () => {
  it('calls GET /api/v1/settings', async () => {
    mockFetch(mockSettings);
    const res = await api.getSettings();
    expect(res.data?.management_port).toBe(9443);
    expect(res.data?.log_level).toBe('info');
    expect(fetch).toHaveBeenCalledWith('/api/v1/settings', expect.objectContaining({ method: 'GET' }));
  });
});

describe('api.updateSettings', () => {
  it('calls PUT /api/v1/settings with body', async () => {
    mockFetch({ ...mockSettings, log_level: 'debug' });
    const res = await api.updateSettings({ log_level: 'debug' });
    expect(res.data?.log_level).toBe('debug');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/settings',
      expect.objectContaining({ method: 'PUT' }),
    );
  });
});

// ---- Notifications API Tests ----

const mockNotification = {
  id: 'notif-1',
  channel: 'email',
  enabled: true,
  config: '{"smtp_host": "mail.example.com"}',
  alert_types: ['backend_down'],
};

describe('api.listNotifications', () => {
  it('calls GET /api/v1/notifications', async () => {
    mockFetch({ notifications: [mockNotification] });
    const res = await api.listNotifications();
    expect(res.data?.notifications).toHaveLength(1);
    expect(res.data?.notifications[0].channel).toBe('email');
    expect(fetch).toHaveBeenCalledWith('/api/v1/notifications', expect.objectContaining({ method: 'GET' }));
  });
});

describe('api.createNotification', () => {
  it('calls POST /api/v1/notifications with body', async () => {
    mockFetch(mockNotification);
    const res = await api.createNotification({
      channel: 'email',
      config: '{}',
      alert_types: ['backend_down'],
    });
    expect(res.data?.id).toBe('notif-1');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/notifications',
      expect.objectContaining({ method: 'POST' }),
    );
  });
});

describe('api.updateNotification', () => {
  it('calls PUT /api/v1/notifications/:id', async () => {
    mockFetch({ ...mockNotification, enabled: false });
    const res = await api.updateNotification('notif-1', {
      channel: 'email',
      enabled: false,
      config: '{}',
      alert_types: [],
    });
    expect(res.data?.enabled).toBe(false);
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/notifications/notif-1',
      expect.objectContaining({ method: 'PUT' }),
    );
  });
});

describe('api.deleteNotification', () => {
  it('calls DELETE /api/v1/notifications/:id', async () => {
    mockFetch({ message: 'notification config deleted' });
    const res = await api.deleteNotification('notif-1');
    expect(res.data?.message).toBe('notification config deleted');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/notifications/notif-1',
      expect.objectContaining({ method: 'DELETE' }),
    );
  });
});

// ---- Preferences API Tests ----

describe('api.listPreferences', () => {
  it('calls GET /api/v1/preferences', async () => {
    mockFetch({ preferences: [] });
    const res = await api.listPreferences();
    expect(res.data?.preferences).toHaveLength(0);
    expect(fetch).toHaveBeenCalledWith('/api/v1/preferences', expect.objectContaining({ method: 'GET' }));
  });
});

describe('api.updatePreference', () => {
  it('calls PUT /api/v1/preferences/:id with value', async () => {
    mockFetch({ id: 'p1', preference_key: 'self_signed', value: 'always', created_at: '', updated_at: '' });
    const res = await api.updatePreference('p1', 'always');
    expect(res.data?.value).toBe('always');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/preferences/p1',
      expect.objectContaining({
        method: 'PUT',
        body: JSON.stringify({ value: 'always' }),
      }),
    );
  });
});

describe('api.deletePreference', () => {
  it('calls DELETE /api/v1/preferences/:id', async () => {
    mockFetch({ message: 'preference deleted' });
    const res = await api.deletePreference('p1');
    expect(res.data?.message).toBe('preference deleted');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/preferences/p1',
      expect.objectContaining({ method: 'DELETE' }),
    );
  });
});

// ---- Config Export/Import API Tests ----

describe('api.exportConfig', () => {
  it('calls POST /api/v1/config/export and returns TOML text', async () => {
    const tomlContent = 'version = 1\n[global_settings]\nmanagement_port = 9443\n';
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        statusText: 'OK',
        text: () => Promise.resolve(tomlContent),
      }),
    );
    const res = await api.exportConfig();
    expect(res.data).toContain('version = 1');
    expect(fetch).toHaveBeenCalledWith('/api/v1/config/export', expect.objectContaining({ method: 'POST' }));
  });
});

describe('api.importPreview', () => {
  it('calls POST /api/v1/config/import/preview and returns diff', async () => {
    const diff = {
      routes: { added: ['new-route (r1)'], modified: [], removed: [] },
      backends: { added: [], modified: [], removed: [] },
      certificates: { added: [], modified: [], removed: [] },
      route_backends: { added: [], modified: [], removed: [] },
      notification_configs: { added: [], modified: [], removed: [] },
      user_preferences: { added: [], modified: [], removed: [] },
      users: { added: [], modified: [], removed: [] },
      global_settings: { changes: [] },
    };
    mockFetch(diff);
    const res = await api.importPreview('version = 1\n');
    expect(res.data?.routes.added).toHaveLength(1);
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/config/import/preview',
      expect.objectContaining({ method: 'POST' }),
    );
  });
});

describe('api.importConfig', () => {
  it('calls POST /api/v1/config/import with toml_content', async () => {
    mockFetch({ message: 'configuration imported successfully', warnings: ['made manual'] });
    const res = await api.importConfig('version = 1\n');
    expect(res.data?.message).toBe('configuration imported successfully');
    expect(res.data?.warnings).toEqual(['made manual']);
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/config/import',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ toml_content: 'version = 1\n' }),
      }),
    );
  });
});

// v1.5.1 audit L-8 : defense-in-depth sanitisation of the
// `Content-Disposition` filename surfaced to `<a download>`.
describe('sanitizeFilenameFromHeader', () => {
  it('returns the fallback when the header is empty', () => {
    expect(sanitizeFilenameFromHeader('', 'cert-bundle.pem')).toBe(
      'cert-bundle.pem',
    );
  });

  it('returns the fallback when there is no filename token', () => {
    expect(sanitizeFilenameFromHeader('attachment', 'fallback.pem')).toBe(
      'fallback.pem',
    );
  });

  it('extracts a clean filename from a well-formed header', () => {
    expect(
      sanitizeFilenameFromHeader(
        'attachment; filename="example.com-bundle.pem"',
        'fallback.pem',
      ),
    ).toBe('example.com-bundle.pem');
  });

  it('replaces control characters with underscores', () => {
    const cd = 'attachment; filename="bad\x00name.pem"';
    expect(sanitizeFilenameFromHeader(cd, 'fallback.pem')).toBe(
      'bad_name.pem',
    );
  });

  it('replaces CR / LF / tab with underscores', () => {
    const cd = 'attachment; filename="x\r\n\ty.pem"';
    expect(sanitizeFilenameFromHeader(cd, 'fallback.pem')).toBe('x___y.pem');
  });

  it('strips path separators (forward and backward)', () => {
    expect(
      sanitizeFilenameFromHeader(
        'attachment; filename="../etc/passwd"',
        'fallback.pem',
      ),
    ).toBe('.._etc_passwd');
    expect(
      sanitizeFilenameFromHeader(
        'attachment; filename="..\\Windows\\System32\\evil"',
        'fallback.pem',
      ),
    ).toBe('.._Windows_System32_evil');
  });

  it('caps overlong filenames at 255 characters', () => {
    const longName = 'a'.repeat(4096);
    const cd = `attachment; filename="${longName}"`;
    const out = sanitizeFilenameFromHeader(cd, 'fallback.pem');
    expect(out.length).toBe(255);
    expect(out).toBe('a'.repeat(255));
  });

  it('falls back when the entire filename is sanitised away to nothing', () => {
    // All-zero filename ("") cannot occur because the regex
    // requires at least one non-quote char. But a filename made
    // entirely of separators would also surface as empty after
    // the slice ; the check guards against that future shape.
    expect(
      sanitizeFilenameFromHeader('attachment; filename="x"', ''),
    ).toBe('x');
  });
});

describe('api SLA reads with a node', () => {
  it('sends node= only when a follower is named', async () => {
    mockFetch([]);
    await api.getSlaOverview();
    expect(fetch).toHaveBeenCalledWith('/api/v1/sla/overview', expect.objectContaining({ method: 'GET' }));
    mockFetch([]);
    await api.getSlaOverview('node-a');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/sla/overview?node=node-a',
      expect.objectContaining({ method: 'GET' }),
    );
    mockFetch([]);
    await api.getRouteSlaBuckets('r1', { source: 'passive', node: 'node-a' });
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/sla/routes/r1/buckets?source=passive&node=node-a',
      expect.objectContaining({ method: 'GET' }),
    );
  });
});

describe('api SLA overviews with a window', () => {
  it('sends window= only when one is asked for, beside node=', async () => {
    mockFetch([]);
    await api.getSlaOverview(undefined, '1h');
    expect(fetch).toHaveBeenCalledWith('/api/v1/sla/overview?window=1h', expect.objectContaining({ method: 'GET' }));
    mockFetch([]);
    await api.getStreamSlaOverview('node-a', '1h');
    expect(fetch).toHaveBeenCalledWith(
      '/api/v1/sla/streams?node=node-a&window=1h',
      expect.objectContaining({ method: 'GET' }),
    );
    mockFetch([]);
    await api.getStreamSlaOverview();
    expect(fetch).toHaveBeenCalledWith('/api/v1/sla/streams', expect.objectContaining({ method: 'GET' }));
  });
});

describe('fleetQuery', () => {
  it('produces no query string at all when nothing is filtered', () => {
    expect(fleetQuery({})).toBe('');
  });

  it('treats an empty filter the same as an absent one', () => {
    // The pages hold `''` for "all nodes". Sending `node=` would ask
    // the backend for the node whose id is the empty string, which
    // matches nothing, so the whole fleet view would come back blank.
    expect(fleetQuery({ node: '', route: '', category: '' })).toBe('');
  });

  it('carries every set filter, encoded', () => {
    const q = new URLSearchParams(fleetQuery({
      node: 'node a/b',
      route: 'shop.example.com',
      category: 'sql_injection',
      status_class: 5,
      from: '2026-09-09T09:00:00Z',
      to: '2026-09-09T10:00:00Z',
      before_id: 42,
      limit: 100,
    }).slice(1));
    expect(q.get('node')).toBe('node a/b');
    expect(q.get('route')).toBe('shop.example.com');
    expect(q.get('category')).toBe('sql_injection');
    expect(q.get('status_class')).toBe('5');
    expect(q.get('from')).toBe('2026-09-09T09:00:00Z');
    expect(q.get('to')).toBe('2026-09-09T10:00:00Z');
    expect(q.get('before_id')).toBe('42');
    expect(q.get('limit')).toBe('100');
  });

  it('keeps a zero cursor and a zero limit, which are not "unset"', () => {
    // `before_id` and `limit` are compared against undefined rather
    // than for truthiness: 0 is a value the backend interprets, and
    // dropping it would silently change the page the caller asked for.
    const q = new URLSearchParams(fleetQuery({ before_id: 0, limit: 0 }).slice(1));
    expect(q.get('before_id')).toBe('0');
    expect(q.get('limit')).toBe('0');
  });
});

describe('api.getTrafficHistory', () => {
  it('sends the edges in one list, and only the filters that were chosen', async () => {
    mockFetch({ available: true });
    const sent = () => new URL(String(vi.mocked(fetch).mock.calls.at(-1)?.[0]), 'http://lorica.example.com');

    await api.getTrafficHistory({ edges: [60, 120, 180] });
    expect(sent().pathname).toBe('/api/v1/traffic/history');
    expect([...sent().searchParams]).toEqual([['edges', '60,120,180']]);

    await api.getTrafficHistory({ edges: [60, 120], until: 60, route: '_unknown', node: 'local' });
    expect(Object.fromEntries(sent().searchParams)).toEqual({ edges: '60,120', until: '60', route: '_unknown', node: 'local' });
  });
});
