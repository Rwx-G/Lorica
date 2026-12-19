import { describe, expect, it } from 'vitest';
import { parseNginxConfig } from './nginx-parser';
import {
  certificateCandidates,
  importNginxStreams,
  parseNginxDurationMs,
  streamBlockers,
  type ImportCertificate,
  type StreamImportContext,
} from './nginx-stream-import';
import { NGINX_STREAM_DIRECTIVES, streamDirectiveEntry } from './nginx-stream-map';
import { UDP_EXPOSED_SOURCE_SESSION_CAP_MAX } from './stream-vocabulary.generated';

/** A name bound for the tests only; the wizard passes the server's. */
const NAME_MAX = 40;

function run(config: string, context: Partial<StreamImportContext> = {}) {
  const parsed = parseNginxConfig(config);
  return importNginxStreams(parsed, { existingStreamNames: [], certificates: [], nameMaxLen: NAME_MAX, ...context });
}

function stream(body: string, upstreams = '') {
  return `stream {\n${upstreams}\n    server {\n${body}\n    }\n}\n`;
}

/** The line of the first line of `config` holding `needle`. */
function lineOf(config: string, needle: string): number {
  return config.split('\n').findIndex((line) => line.includes(needle)) + 1;
}

describe('nginx stream import: the I/O matrix', () => {
  it('TCP passthrough: one stream, three weighted backends, round_robin', () => {
    const config = `
stream {
    upstream pg {
        server 10.0.0.1:5432 weight=5;
        server 10.0.0.2:5432;
        server 10.0.0.3:5432 weight=2;
    }
    server {
        listen 5432;
        proxy_pass pg;
    }
}
`;
    const out = run(config);
    expect(out.streams).toHaveLength(1);
    expect(out.streams[0].request).toEqual({
      name: 'pg-5432',
      protocol: 'tcp',
      listen_address: '0.0.0.0',
      port_first: 5432,
      load_balancing: 'round_robin',
      backend_ids: ['10.0.0.1:5432', '10.0.0.2:5432', '10.0.0.3:5432'],
    });
    expect(out.backends.map((b) => [b.key, b.request])).toEqual([
      ['10.0.0.1:5432', { address: '10.0.0.1:5432', weight: 5 }],
      ['10.0.0.2:5432', { address: '10.0.0.2:5432', weight: 1 }],
      ['10.0.0.3:5432', { address: '10.0.0.3:5432', weight: 2 }],
    ]);
    expect(out.streams[0].blockers).toEqual([]);
    expect(out.diagnostics).toEqual([]);
  });

  it('UDP DNS: bounds mapped, allowlist set, and the difference from nginx reported', () => {
    const config = stream('        listen 53 udp;\n        proxy_responses 1;\n        allow 10.0.0.0/8;\n        proxy_pass 10.0.0.53:53;');
    const out = run(config);
    const [dns] = out.streams;
    expect(dns.request).toMatchObject({
      name: 'stream-53-udp',
      protocol: 'udp',
      udp: { responses_per_request: 1 },
      source_allow_cidrs: ['10.0.0.0/8'],
      backend_ids: ['10.0.0.53:53'],
    });
    expect(out.backends[0].request).toEqual({ address: '10.0.0.53:53', health_check_enabled: false });
    expect(dns.blockers).toEqual([]);
    const allow = out.diagnostics.find((d) => d.directive === 'allow');
    expect(allow?.line).toBe(lineOf(config, 'allow'));
    expect(allow?.message).toContain('deny all');
  });

  it('public UDP, no cap: the preview blocks it until an allowlist or a cap is given', () => {
    const out = run(stream('        listen 0.0.0.0:53 udp;\n        proxy_pass 10.0.0.53:53;'));
    const [dns] = out.streams;
    expect(dns.blockers.map((b) => b.kind)).toEqual(['udp_exposed']);

    expect(streamBlockers({ ...dns.request, source_allow_cidrs: ['192.0.2.0/24'] })).toEqual([]);
    expect(streamBlockers({ ...dns.request, udp: { source_session_cap: UDP_EXPOSED_SOURCE_SESSION_CAP_MAX } })).toEqual([]);
    expect(streamBlockers({ ...dns.request, udp: { source_session_cap: UDP_EXPOSED_SOURCE_SESSION_CAP_MAX + 1 } }).map((b) => b.kind)).toEqual([
      'udp_exposed',
    ]);
  });

  it('public UDP: a limit_conn on the client address within the bound unblocks it, above it does not', () => {
    const config = (cap: number) => `
stream {
    limit_conn_zone $binary_remote_addr zone=per_ip:10m;
    server {
        listen 53 udp;
        limit_conn per_ip ${cap};
        proxy_pass 10.0.0.53:53;
    }
}
`;
    const within = run(config(UDP_EXPOSED_SOURCE_SESSION_CAP_MAX)).streams[0];
    expect(within.request.udp).toEqual({ source_session_cap: UDP_EXPOSED_SOURCE_SESSION_CAP_MAX });
    expect(within.blockers).toEqual([]);
    expect(run(config(UDP_EXPOSED_SOURCE_SESSION_CAP_MAX + 1)).streams[0].blockers.map((b) => b.kind)).toEqual(['udp_exposed']);
  });

  it('SNI preread: a passthrough stream, one rule per upstream with its names, default reported', () => {
    const config = `
stream {
    upstream up1 {
        server 10.0.0.1:443;
    }
    upstream up2 {
        server 10.0.0.2:443;
    }
    map $ssl_preread_server_name $u {
        hostnames;
        a.example.com up1;
        *.example.org up1;
        b.example.com up2;
        default up2;
    }
    server {
        listen 443;
        ssl_preread on;
        proxy_pass $u;
    }
}
`;
    const out = run(config);
    const [sni] = out.streams;
    expect(sni.request).toMatchObject({ name: 'u-443', tls_mode: 'passthrough' });
    expect(sni.request.backend_ids).toBeUndefined();
    expect(sni.request.match_rules).toEqual([
      { name: 'up1', matcher: { kind: 'tls', server_names: ['a.example.com', '*.example.org'] }, backend_ids: ['10.0.0.1:443'] },
      { name: 'up2', matcher: { kind: 'tls', server_names: ['b.example.com'] }, backend_ids: ['10.0.0.2:443'] },
    ]);
    const fallback = out.diagnostics.find((d) => d.directive === 'default');
    expect(fallback?.line).toBe(lineOf(config, 'default up2'));
    expect(fallback?.message).toContain('no default backend');
  });

  it('SNI preread: a regex key and a wildcard without hostnames are reported, not mapped', () => {
    const config = `
stream {
    map $ssl_preread_server_name $u {
        ~^a\\.example\\.com$ 10.0.0.1:443;
        *.example.org 10.0.0.2:443;
        c.example.com 10.0.0.3:443;
    }
    server {
        listen 443;
        ssl_preread on;
        proxy_pass $u;
    }
}
`;
    const out = run(config);
    expect(out.streams[0].request.match_rules?.map((r) => r.matcher)).toEqual([{ kind: 'tls', server_names: ['c.example.com'] }]);
    expect(out.diagnostics.map((d) => d.line)).toEqual([lineOf(config, '~^a'), lineOf(config, '*.example.org')]);
  });

  it('ssl_preread without a map on the name forwards everything, reported', () => {
    const out = run(stream('        listen 443;\n        ssl_preread on;\n        proxy_pass 10.0.0.40:443;'));
    expect(out.streams[0].request.tls_mode).toBeUndefined();
    expect(out.streams[0].request.backend_ids).toEqual(['10.0.0.40:443']);
    expect(out.diagnostics.map((d) => [d.directive, d.level])).toEqual([['ssl_preread', 'info']]);
  });

  it('PROXY: accept with the trusted peers of set_real_ip_from, send v1', () => {
    const config = stream(
      '        listen 443 proxy_protocol;\n        set_real_ip_from 192.0.2.0/24;\n        proxy_protocol on;\n        proxy_pass 10.0.0.9:443;',
    );
    const out = run(config);
    expect(out.streams[0].request).toMatchObject({
      proxy_protocol_accept: true,
      proxy_protocol_trusted_cidrs: ['192.0.2.0/24'],
      proxy_protocol_send: 'v1',
    });
    expect(out.streams[0].blockers).toEqual([]);
    expect(out.diagnostics).toEqual([]);
  });

  it('PROXY: without set_real_ip_from, a diagnostic and a blocker asking for the trusted peers', () => {
    const config = stream('        listen 443 proxy_protocol;\n        proxy_pass 10.0.0.9:443;');
    const out = run(config);
    expect(out.streams[0].blockers.map((b) => b.kind)).toEqual(['proxy_trusted_cidrs']);
    expect(out.diagnostics.map((d) => d.line)).toEqual([lineOf(config, 'listen 443')]);
  });

  it('PROXY: v1 on UDP is a diagnostic, not a mapping', () => {
    const config = stream('        listen 10.0.0.1:514 udp;\n        proxy_protocol on;\n        proxy_pass 10.0.0.9:514;');
    const out = run(config);
    expect(out.streams[0].request.proxy_protocol_send).toBeUndefined();
    expect(out.diagnostics.map((d) => [d.directive, d.line])).toEqual([['proxy_protocol', lineOf(config, 'proxy_protocol on')]]);
  });

  it('two listens: two streams, the IPv6 one named apart and its dual-stack bind reported', () => {
    const config = stream('        listen 80;\n        listen [::]:80;\n        proxy_pass 10.0.0.8:80;');
    const out = run(config);
    expect(out.streams.map((s) => [s.request.name, s.request.listen_address, s.listenLine])).toEqual([
      ['stream-80', '0.0.0.0', lineOf(config, 'listen 80')],
      ['stream-80-v6', '::', lineOf(config, 'listen [::]')],
    ]);
    expect(out.backends).toHaveLength(1);
    expect(out.diagnostics.map((d) => [d.level, d.line])).toEqual([['info', lineOf(config, 'listen [::]')]]);
  });

  it('port range: a range stream with portless backends; a ported backend is reported and not linked', () => {
    const config = stream(
      '        listen 7300-7315;\n        proxy_pass range;',
      '    upstream range {\n        server 10.0.0.70;\n        server 10.0.0.71:7300;\n    }',
    );
    const out = run(config);
    expect(out.streams[0].request).toMatchObject({ port_first: 7300, port_last: 7315, backend_ids: ['10.0.0.70'] });
    expect(out.backends.map((b) => b.request)).toEqual([{ address: '10.0.0.70', health_check_enabled: false }]);
    expect(out.diagnostics.map((d) => [d.directive, d.line])).toEqual([['server', lineOf(config, '10.0.0.71')]]);
  });

  it('single port: a portless upstream server takes the listen port, as nginx does', () => {
    const out = run(stream('        listen 9000;\n        proxy_pass app;', '    upstream app {\n        server 10.0.0.90;\n    }'));
    expect(out.streams[0].request.backend_ids).toEqual(['10.0.0.90:9000']);
    expect(out.diagnostics.map((d) => d.level)).toEqual(['info']);
  });

  it.each([
    ['hash $remote_addr consistent;', 'consistent_hash', 0],
    ['random two least_conn;', 'p2c', 0],
    ['random two;', 'p2c', 0],
    ['random;', 'random', 0],
    ['least_conn;', 'least_conn', 0],
    ['least_time connect;', 'peak_ewma', 0],
    ['hash $foo;', 'round_robin', 1],
  ])('balancing: %s becomes %s', (directive, expected, diagnostics) => {
    const config = stream('        listen 9000;\n        proxy_pass app;', `    upstream app {\n        ${directive}\n        server 10.0.0.90:9000;\n    }`);
    const out = run(config);
    expect(out.streams[0].request.load_balancing).toBe(expected);
    expect(out.diagnostics).toHaveLength(diagnostics);
    if (diagnostics) expect(out.diagnostics[0].line).toBe(lineOf(config, directive));
  });

  it('balancing: peak_ewma does not apply to a UDP stream, which keeps the server default', () => {
    const config = stream('        listen 10.0.0.1:53 udp;\n        proxy_pass dns;', '    upstream dns {\n        least_time connect;\n        server 10.0.0.53:53;\n    }');
    const out = run(config);
    expect(out.streams[0].request.load_balancing).toBeUndefined();
    expect(out.diagnostics.map((d) => d.line)).toEqual([lineOf(config, 'least_time')]);
  });

  it('unknown directive: a diagnostic naming it with its line, known or not', () => {
    const config = stream('        listen 9000;\n        proxy_buffer_size 16k;\n        frobnicate on;\n        proxy_pass 10.0.0.90:9000;');
    const out = run(config);
    expect(out.diagnostics.map((d) => [d.directive, d.line])).toEqual([
      ['proxy_buffer_size', lineOf(config, 'proxy_buffer_size')],
      ['frobnicate', lineOf(config, 'frobnicate')],
    ]);
    expect(out.diagnostics[1].message).toContain('frobnicate');
  });
});

describe('nginx stream import: directives', () => {
  it('maps the connection settings, in their units', () => {
    const out = run(
      stream(
        [
          'listen 9000;',
          'proxy_connect_timeout 1500ms;',
          'proxy_timeout 1m30s;',
          'proxy_socket_keepalive on;',
          'proxy_upload_rate 10k;',
          'proxy_download_rate 1m;',
          'proxy_next_upstream_tries 3;',
          'proxy_bind 192.0.2.7;',
          'proxy_pass 10.0.0.90:9000;',
        ]
          .map((l) => `        ${l}`)
          .join('\n'),
      ),
    );
    expect(out.streams[0].request).toMatchObject({
      connect_timeout_ms: 1500,
      idle_timeout_s: 90,
      backend_keepalive: true,
      upload_rate_bps: 10240,
      download_rate_bps: 1048576,
      max_connect_attempts: 3,
      source_addresses: ['192.0.2.7'],
    });
    expect(out.diagnostics).toEqual([]);
  });

  it('inherits the mapped stream {} settings a server does not set', () => {
    const config = `
stream {
    proxy_timeout 5m;
    proxy_connect_timeout 2s;
    server {
        listen 9000;
        proxy_connect_timeout 3s;
        proxy_pass 10.0.0.90:9000;
    }
}
`;
    expect(run(config).streams[0].request).toMatchObject({ idle_timeout_s: 300, connect_timeout_ms: 3000 });
  });

  it('a directive the protocol does not take (fieldsFor) is a diagnostic', () => {
    const config = stream('        listen 10.0.0.1:53 udp;\n        proxy_connect_timeout 2s;\n        proxy_bind $remote_addr transparent;\n        proxy_pass 10.0.0.53:53;');
    const out = run(config);
    expect(out.streams[0].request.connect_timeout_ms).toBeUndefined();
    expect(out.streams[0].request.transparent).toBeUndefined();
    expect(out.diagnostics.map((d) => d.directive)).toEqual(['proxy_connect_timeout', 'proxy_bind']);
  });

  it('proxy_bind $remote_addr transparent maps to transparent on TCP', () => {
    expect(run(stream('        listen 9000;\n        proxy_bind $remote_addr transparent;\n        proxy_pass 10.0.0.90:9000;')).streams[0].request.transparent).toBe(true);
  });

  it('proxy_requests 0 never lifts the UDP bound', () => {
    const out = run(stream('        listen 10.0.0.1:53 udp;\n        proxy_requests 0;\n        proxy_pass 10.0.0.53:53;'));
    expect(out.streams[0].request.udp).toBeUndefined();
    expect(out.diagnostics.map((d) => d.directive)).toEqual(['proxy_requests']);
  });

  it('limit_conn on another key is a diagnostic', () => {
    const config = `
stream {
    limit_conn_zone $server_addr zone=per_server:1m;
    server {
        listen 9000;
        limit_conn per_server 10;
        proxy_pass 10.0.0.90:9000;
    }
}
`;
    const out = run(config);
    expect(out.streams[0].request.source_max_connections).toBeUndefined();
    expect(out.diagnostics.map((d) => d.line)).toEqual([lineOf(config, 'limit_conn per_server')]);
  });

  it('max_fails and fail_timeout name the global breaker thresholds', () => {
    const config = stream('        listen 9000;\n        proxy_pass app;', '    upstream app {\n        server 10.0.0.90:9000 max_fails=3 fail_timeout=10s;\n    }');
    const out = run(config);
    expect(out.diagnostics).toHaveLength(2);
    for (const d of out.diagnostics) {
      expect(d.line).toBe(lineOf(config, 'max_fails'));
      expect(d.message).toContain('circuit breaker');
    }
  });

  it('backup and max_conns become a backup link and a link cap', () => {
    const out = run(
      stream('        listen 9000;\n        proxy_pass app;', '    upstream app {\n        server 10.0.0.90:9000 max_conns=50;\n        server 10.0.0.91:9000 backup;\n    }'),
    );
    expect(out.streams[0].request).toMatchObject({
      backend_ids: ['10.0.0.90:9000'],
      backup_backend_ids: ['10.0.0.91:9000'],
      backend_max_active: { '10.0.0.90:9000': 50 },
    });
  });
});

describe('nginx stream import: allow and deny', () => {
  const access = (rules: string) => stream(`        listen 9000;\n${rules}\n        proxy_pass 10.0.0.90:9000;`);

  it('allow then deny all is an allowlist, with nothing to report', () => {
    const out = run(access('        allow 192.0.2.0/24;\n        allow 2001:db8::/32;\n        deny all;'));
    expect(out.streams[0].request.source_allow_cidrs).toEqual(['192.0.2.0/24', '2001:db8::/32']);
    expect(out.diagnostics).toEqual([]);
  });

  it('an allow before an overlapping deny decides differently, and says so', () => {
    const config = access('        allow 10.0.0.1;\n        deny 10.0.0.0/8;\n        allow all;');
    const out = run(config);
    expect(out.streams[0].request.source_allow_cidrs).toBeUndefined();
    expect(out.streams[0].request.source_deny_cidrs).toEqual(['10.0.0.0/8']);
    expect(out.diagnostics.map((d) => d.line)).toEqual([lineOf(config, 'deny 10.0.0.0/8')]);
  });

  it('a deny before an overlapping allow decides the same in both', () => {
    const out = run(access('        deny 10.0.0.1;\n        allow 10.0.0.0/8;\n        deny all;'));
    expect(out.streams[0].request).toMatchObject({ source_allow_cidrs: ['10.0.0.0/8'], source_deny_cidrs: ['10.0.0.1'] });
    expect(out.diagnostics).toEqual([]);
  });

  it('rules after a terminal all are never read by nginx: reported, not imported', () => {
    const config = access('        deny 192.0.2.1;\n        allow all;\n        deny 192.0.2.2;');
    const out = run(config);
    expect(out.streams[0].request.source_deny_cidrs).toEqual(['192.0.2.1']);
    expect(out.diagnostics.map((d) => d.line)).toEqual([lineOf(config, '192.0.2.2')]);
  });

  it('deny all alone imports the stream disabled; a /0 entry is never imported', () => {
    const out = run(access('        deny all;'));
    expect(out.streams[0].request.enabled).toBe(false);
    const zero = run(access('        allow 0.0.0.0/0;\n        deny all;'));
    expect(zero.streams[0].request.source_allow_cidrs).toBeUndefined();
    expect(zero.diagnostics.map((d) => d.directive)).toEqual(['allow', 'deny']);
  });

  it('inherits stream {} rules only when the server sets none', () => {
    const config = `
stream {
    allow 192.0.2.0/24;
    deny all;
    server {
        listen 9000;
        proxy_pass 10.0.0.90:9000;
    }
    server {
        listen 9001;
        deny 198.51.100.7;
        proxy_pass 10.0.0.90:9001;
    }
}
`;
    const out = run(config);
    expect(out.streams[0].request.source_allow_cidrs).toEqual(['192.0.2.0/24']);
    expect(out.streams[1].request.source_allow_cidrs).toBeUndefined();
    expect(out.streams[1].request.source_deny_cidrs).toEqual(['198.51.100.7']);
  });
});

describe('nginx stream import: TLS', () => {
  const certs: ImportCertificate[] = [
    { id: 'c-app', domain: 'app.example.com', san_domains: ['app.example.com', 'www.app.example.com'] },
    { id: 'c-wild', domain: '*.example.org', san_domains: ['*.example.org'] },
    { id: 'c-client', domain: 'client.example.net', san_domains: [] },
  ];

  it('matches a certificate path by its directory or file name, wildcards on the name under them', () => {
    expect(certificateCandidates('/etc/letsencrypt/live/app.example.com/fullchain.pem', certs)).toEqual(['c-app']);
    expect(certificateCandidates('/etc/ssl/example.org.crt', certs)).toEqual(['c-wild']);
    expect(certificateCandidates('/etc/ssl/_.example.org-fullchain.pem', certs)).toEqual(['c-wild']);
    expect(certificateCandidates('/etc/ssl/other.pem', certs)).toEqual([]);
  });

  const terminate = (path: string) =>
    stream(`        listen 8443 ssl;\n        ssl_certificate ${path};\n        ssl_certificate_key /etc/ssl/key.pem;\n        proxy_pass app;`, '    upstream app {\n        server 10.0.0.90:8080;\n    }');

  it('a unique match is pre-selected and the rule serves its names', () => {
    const config = terminate('/etc/letsencrypt/live/app.example.com/fullchain.pem');
    const out = run(config, { certificates: certs });
    const [s] = out.streams;
    expect(s.request).toMatchObject({
      tls_mode: 'terminate',
      tls_terminate: { certificate_ids: ['c-app'] },
      match_rules: [{ name: 'app', matcher: { kind: 'tls', server_names: ['app.example.com', 'www.app.example.com'] }, backend_ids: ['10.0.0.90:8080'] }],
    });
    expect(s.certificates).toEqual([
      { target: 'tls_terminate', path: '/etc/letsencrypt/live/app.example.com/fullchain.pem', line: lineOf(config, 'ssl_certificate '), candidates: ['c-app'], selected: 'c-app' },
    ]);
    expect(s.blockers).toEqual([]);
  });

  it('no match keeps the terminating stream blocked until the operator picks one', () => {
    const config = terminate('/etc/ssl/other.pem');
    const blocked = run(config, { certificates: certs }).streams[0];
    expect(blocked.blockers.map((b) => b.kind)).toEqual(['certificate']);
    const picked = run(config, { certificates: certs, certificateChoices: { '/etc/ssl/other.pem': 'c-wild' } }).streams[0];
    expect(picked.blockers).toEqual([]);
    expect(picked.request.match_rules?.[0].matcher).toEqual({ kind: 'tls', server_names: ['*.example.org'] });
  });

  it('proxy_ssl with nginx default verification off skips verification', () => {
    const out = run(stream('        listen 9000;\n        proxy_ssl on;\n        proxy_pass 10.0.0.90:9443;'));
    expect(out.streams[0].request.upstream_tls).toEqual({ skip_verify: true });
    expect(out.diagnostics).toEqual([]);
  });

  it('proxy_ssl_verify on keeps verification and asks for the CA after import', () => {
    const config = stream(
      '        listen 9000;\n        proxy_ssl on;\n        proxy_ssl_verify on;\n        proxy_ssl_trusted_certificate /etc/ssl/ca.pem;\n        proxy_ssl_server_name on;\n        proxy_ssl_name backend.example.com;\n        proxy_ssl_certificate /etc/ssl/client.example.net.pem;\n        proxy_pass 10.0.0.90:9443;',
    );
    const out = run(config, { certificates: certs });
    expect(out.streams[0].request.upstream_tls).toEqual({
      skip_verify: false,
      server_name: { mode: 'fixed', name: 'backend.example.com' },
      client_certificate_id: 'c-client',
    });
    expect(out.diagnostics.map((d) => d.directive).sort()).toEqual(['proxy_ssl_trusted_certificate', 'proxy_ssl_verify']);
  });

  it('proxy_ssl does not apply to a passthrough stream', () => {
    const config = `
stream {
    map $ssl_preread_server_name $u {
        a.example.com 10.0.0.1:443;
    }
    server {
        listen 443;
        ssl_preread on;
        proxy_ssl on;
        proxy_pass $u;
    }
}
`;
    const out = run(config);
    expect(out.streams[0].request.upstream_tls).toBeUndefined();
    expect(out.diagnostics.map((d) => d.directive)).toEqual(['proxy_ssl']);
  });
});

describe('nginx stream import: names and backends', () => {
  it('names are unique against existing streams and cut to the bound', () => {
    const long = 'a'.repeat(NAME_MAX * 2);
    const out = run(stream(`        listen 9000;\n        proxy_pass ${long};`, `    upstream ${long} {\n        server 10.0.0.90:9000;\n    }`), {
      existingStreamNames: [`${long.slice(0, NAME_MAX)}`],
    });
    const name = out.streams[0].request.name;
    expect(name.length).toBeLessThanOrEqual(NAME_MAX);
    expect(name.endsWith('-2')).toBe(true);
    expect(name).toMatch(/^[a-z0-9_-]+$/);
  });

  it('a UDP stream never shares a backend draft with a TCP stream', () => {
    const config = `
stream {
    upstream dns {
        server 10.0.0.53:53;
    }
    server {
        listen 10.0.0.1:53 udp;
        proxy_pass dns;
    }
    server {
        listen 10.0.0.1:53;
        proxy_pass dns;
    }
}
`;
    const out = run(config);
    expect(out.backends.map((b) => [b.key, b.protocol])).toEqual([
      ['10.0.0.53:53', 'udp'],
      ['10.0.0.53:53#2', 'tcp'],
    ]);
    expect(out.streams.map((s) => s.request.backend_ids)).toEqual([['10.0.0.53:53'], ['10.0.0.53:53#2']]);
  });

  it('a weight differing within the import keeps the first and is reported', () => {
    const config = `
stream {
    upstream a {
        server 10.0.0.90:9000 weight=1;
    }
    upstream b {
        server 10.0.0.90:9000 weight=5;
    }
    server {
        listen 9000;
        proxy_pass a;
    }
    server {
        listen 9001;
        proxy_pass b;
    }
}
`;
    const out = run(config);
    expect(out.backends.map((b) => b.request)).toEqual([{ address: '10.0.0.90:9000', weight: 1 }]);
    expect(out.diagnostics.map((d) => d.line)).toEqual([lineOf(config, 'weight=5')]);
  });

  it('a stream server without listen, and a listen on a name, are reported', () => {
    const config = 'stream {\n    server {\n        proxy_pass 10.0.0.90:9000;\n    }\n    server {\n        listen localhost:9000;\n        proxy_pass 10.0.0.90:9000;\n    }\n}\n';
    const out = run(config);
    expect(out.streams).toEqual([]);
    expect(out.diagnostics.map((d) => d.line)).toEqual([2, 6]);
  });
});

describe('nginx stream import: coverage', () => {
  it('annotates every stream statement line, mapped, reported or unknown', () => {
    const config = `
stream {
    access_log off;
    upstream app {
        zone app 64k;
        server 10.0.0.90:9000;
    }
    server {
        listen 9000;
        mystery on;
        proxy_pass app;
    }
}
`;
    const out = run(config);
    expect(out.annotations.map((a) => [a.line, a.kind])).toEqual([
      [lineOf(config, 'access_log'), 'reported'],
      [lineOf(config, 'upstream app'), 'mapped'],
      [lineOf(config, 'zone'), 'reported'],
      [lineOf(config, 'server 10.0.0.90'), 'mapped'],
      [lineOf(config, 'server {'), 'mapped'],
      [lineOf(config, 'listen'), 'mapped'],
      [lineOf(config, 'mystery'), 'unknown'],
      [lineOf(config, 'proxy_pass'), 'mapped'],
    ]);
  });

  it('every map entry is either mapped to a field or carries a diagnostic', () => {
    for (const entry of NGINX_STREAM_DIRECTIVES) {
      expect(entry.note.length, entry.directive).toBeGreaterThan(0);
      for (const context of entry.contexts) expect(streamDirectiveEntry(context, entry.directive)).toBe(entry);
    }
  });

  it('parses nginx times to milliseconds', () => {
    expect(parseNginxDurationMs('30')).toBe(30_000);
    expect(parseNginxDurationMs('500ms')).toBe(500);
    expect(parseNginxDurationMs('1m30s')).toBe(90_000);
    expect(parseNginxDurationMs('1h')).toBe(3_600_000);
    expect(parseNginxDurationMs('soon')).toBeNull();
  });
});
