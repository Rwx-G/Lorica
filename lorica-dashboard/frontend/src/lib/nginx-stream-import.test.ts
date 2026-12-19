import { describe, expect, it } from 'vitest';
import type { BackendResponse, CreateBackendRequest, StreamResponse } from './api';
import { parseNginxConfig } from './nginx-parser';
import {
  certificateCandidates,
  importNginxStreams,
  parseNginxDurationMs,
  streamBlockers,
  type ExistingConfig,
  type ImportCertificate,
  type StreamImportContext,
} from './nginx-stream-import';
import { NGINX_STREAM_DIRECTIVES, streamDirectiveEntry } from './nginx-stream-map';
import { STREAM_NAME_CHARACTERS, STREAM_NAME_MAX_LEN, UDP_EXPOSED_SOURCE_SESSION_CAP_MAX } from './stream-vocabulary.generated';

function run(config: string, context: Partial<StreamImportContext> = {}) {
  const parsed = parseNginxConfig(config);
  return importNginxStreams(parsed, { existingStreamNames: [], certificates: [], ...context });
}

/** A stored backend as the API answers it, operator-managed, its check off unless given. */
function storedBackend(id: string, address: string, fields: Partial<BackendResponse> = {}): BackendResponse {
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

function existing(backends: BackendResponse[], fields: Partial<ExistingConfig> = {}): ExistingConfig {
  return { backends, streams: [], routes: [], ...fields };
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

  it('PROXY: a set_real_ip_from entry the server would refuse is reported and left out', () => {
    const config = stream(
      '        listen 443 proxy_protocol;\n        set_real_ip_from 010.0.0.1;\n        set_real_ip_from 0.0.0.0/0;\n        set_real_ip_from ::ffff:192.0.2.10;\n        proxy_pass 10.0.0.9:443;',
    );
    const out = run(config);
    expect(out.streams[0].request.proxy_protocol_trusted_cidrs).toEqual(['::ffff:192.0.2.10']);
    expect(out.streams[0].blockers).toEqual([]);
    expect(out.diagnostics.map((d) => [d.directive, d.line])).toEqual([
      ['set_real_ip_from', lineOf(config, '010.0.0.1')],
      ['set_real_ip_from', lineOf(config, '0.0.0.0/0')],
    ]);
  });

  it('PROXY: with every set_real_ip_from refused, the blocker asks for the trusted peers', () => {
    const config = stream('        listen 443 proxy_protocol;\n        set_real_ip_from 192.0.2.0/33;\n        proxy_pass 10.0.0.9:443;');
    const out = run(config);
    expect(out.streams[0].blockers.map((b) => b.kind)).toEqual(['proxy_trusted_cidrs']);
    expect(out.diagnostics.map((d) => d.line).sort((a, b) => a - b)).toEqual([lineOf(config, 'set_real_ip_from'), lineOf(config, 'listen 443')].sort((a, b) => a - b));
  });

  it('a listen address Rust does not read is not imported, and its line says why', () => {
    const cases: [string, string][] = [
      ['010.0.0.1:9000', 'leading zero'],
      ['[1::2:3:4:5:6:7:8]:9000', 'stands for no group'],
      ['backend.example.com:9000', 'not a name'],
      ['::1:9000', 'write it in brackets'],
      ['[192.0.2.1]:9000', 'no IPv6 address'],
    ];
    for (const [spec, why] of cases) {
      const config = stream(`        listen ${spec};\n        proxy_pass 10.0.0.9:9000;`);
      const out = run(config);
      expect(out.streams, spec).toEqual([]);
      expect(out.diagnostics.map((d) => [d.directive, d.level, d.line]), spec).toEqual([['listen', 'warning', lineOf(config, 'listen')]]);
      expect(out.diagnostics[0].message, spec).toContain(why);
    }
  });

  it('a proxy_bind address Rust does not read is not imported, and its line says why', () => {
    const config = stream('        listen 9000;\n        proxy_bind 010.0.0.1;\n        proxy_pass 10.0.0.9:9000;');
    const out = run(config);
    expect(out.streams[0].request.source_addresses).toBeUndefined();
    expect(out.diagnostics.map((d) => [d.directive, d.line])).toEqual([['proxy_bind', lineOf(config, 'proxy_bind')]]);
    expect(out.diagnostics[0].message).toContain('leading zero');
    const empty = run(stream('        listen 9000;\n        proxy_bind 1::2:3:4:5:6:7:8;\n        proxy_pass [2001:db8::9]:9000;'));
    expect(empty.diagnostics.find((d) => d.directive === 'proxy_bind')?.message).toContain('stands for no group');
  });

  it('PROXY: proxy_protocol v2 sends v2, on TCP and UDP', () => {
    const tcp = run(stream('        listen 443;\n        proxy_protocol v2;\n        proxy_pass 10.0.0.9:443;'));
    expect(tcp.streams[0].request.proxy_protocol_send).toBe('v2');
    expect(tcp.diagnostics).toEqual([]);
    const udp = run(stream('        listen 10.0.0.1:514 udp;\n        proxy_protocol v2;\n        proxy_pass 10.0.0.9:514;'));
    expect(udp.streams[0].request.proxy_protocol_send).toBe('v2');
  });

  it('PROXY: v1 on UDP is a diagnostic, not a mapping', () => {
    const config = stream('        listen 10.0.0.1:514 udp;\n        proxy_protocol on;\n        proxy_pass 10.0.0.9:514;');
    const out = run(config);
    expect(out.streams[0].request.proxy_protocol_send).toBeUndefined();
    expect(out.diagnostics.map((d) => [d.directive, d.line])).toEqual([['proxy_protocol', lineOf(config, 'proxy_protocol on')]]);
  });

  it('two listens: two streams on two specific addresses', () => {
    const config = stream('        listen 10.0.0.1:80;\n        listen 10.0.0.2:80;\n        proxy_pass 10.0.0.8:80;');
    const out = run(config);
    expect(out.streams.map((s) => [s.request.name, s.request.listen_address, s.listenLine])).toEqual([
      ['stream-80', '10.0.0.1', lineOf(config, 'listen 10.0.0.1')],
      ['stream-80-2', '10.0.0.2', lineOf(config, 'listen 10.0.0.2')],
    ]);
    expect(out.backends).toHaveLength(1);
    expect(out.diagnostics).toEqual([]);
  });

  it.each([
    ['listen 80;\n        listen [::]:80;', 'listen [::]'],
    ['listen [::]:80;\n        listen 0.0.0.0:80;', 'listen 0.0.0.0'],
    ['listen *:80;\n        listen [::]:80 ipv6only=on;', 'listen [::]'],
  ])('v4 and v6 wildcards (%s): one stream on ::, reported', (listens, second) => {
    const config = stream(`        ${listens}\n        proxy_pass 10.0.0.8:80;`);
    const out = run(config);
    expect(out.streams.map((s) => [s.request.name, s.request.listen_address])).toEqual([['stream-80', '::']]);
    const merged = out.diagnostics.filter((d) => d.message.includes('one stream on ::'));
    expect(merged.map((d) => [d.level, d.line])).toEqual([['info', lineOf(config, second)]]);
  });

  it('nginx binding IPv6 only is reported for the [::] wildcard alone', () => {
    const ipv6only = (config: string) => run(config).diagnostics.filter((d) => d.message.includes('binds IPv6 only'));
    const wildcard = stream('        listen [::]:80;\n        proxy_pass 10.0.0.8:80;');
    expect(ipv6only(wildcard).map((d) => [d.level, d.line])).toEqual([['info', lineOf(wildcard, 'listen [::]')]]);
    expect(ipv6only(stream('        listen [::]:80 ipv6only=off;\n        proxy_pass 10.0.0.8:80;'))).toEqual([]);
    expect(ipv6only(stream('        listen [2001:db8::1]:80;\n        proxy_pass 10.0.0.8:80;'))).toEqual([]);
  });

  it('v4 and v6 wildcards of one port with other parameters stay two streams, the conflict reported', () => {
    const config = stream('        listen 443 ssl;\n        listen [::]:443;\n        proxy_pass 10.0.0.8:443;');
    const out = run(config);
    expect(out.streams.map((s) => s.request.listen_address)).toEqual(['0.0.0.0', '::']);
    expect(out.diagnostics.some((d) => d.level === 'warning' && d.line === lineOf(config, 'listen [::]'))).toBe(true);
  });

  it('wildcards of one port in two servers: the second stream is reported as refused', () => {
    const config = `stream {
    server {
        listen 80;
        proxy_pass 10.0.0.8:80;
    }
    server {
        listen [::]:80;
        proxy_pass 10.0.0.9:80;
    }
}
`;
    const out = run(config);
    expect(out.streams).toHaveLength(2);
    expect(out.diagnostics.filter((d) => d.level === 'warning').map((d) => d.line)).toEqual([lineOf(config, 'listen [::]')]);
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

  it('an entry the server would refuse is reported on its line and not imported, the others are', () => {
    const config = access(
      '        allow 010.0.0.1;\n        allow 192.0.2.0/33;\n        allow 192.0.2.0/24;\n        deny ::ffff:192.0.2.10;\n        deny 192.0.2.66;\n        deny all;',
    );
    const out = run(config);
    expect(out.streams[0].request.source_allow_cidrs).toEqual(['192.0.2.0/24']);
    expect(out.streams[0].request.source_deny_cidrs).toEqual(['192.0.2.66']);
    const refused = out.diagnostics.filter((d) => d.message.endsWith('not imported.'));
    expect(refused.map((d) => [d.level, d.line])).toEqual([
      ['warning', lineOf(config, '010.0.0.1')],
      ['warning', lineOf(config, '/33')],
      ['warning', lineOf(config, '::ffff:')],
    ]);
    expect(refused[0].message).toContain('leading zero');
    expect(refused[2].message).toContain('IPv4-mapped');
  });

  it('an allow overlapping a later deny is judged on the networks Lorica reads, prefix digits included', () => {
    const config = access('        allow 10.0.0.1;\n        deny 10.0.0.0/08;\n        allow all;');
    const out = run(config);
    expect(out.streams[0].request.source_deny_cidrs).toEqual(['10.0.0.0/08']);
    expect(out.diagnostics.map((d) => d.line)).toEqual([lineOf(config, 'deny 10.0.0.0/08')]);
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

  it('proxy_ssl_certificate on a stream upstream TLS does not apply to offers no certificate to choose', () => {
    // UDP: no upstream TLS. The certificate and its key are reported with proxy_ssl, and nothing asks for a choice.
    const config = stream(
      '        listen 10.0.0.1:9000 udp;\n        proxy_ssl on;\n        proxy_ssl_certificate /etc/ssl/client.example.net.pem;\n        proxy_ssl_certificate_key /etc/ssl/client.key;\n        proxy_pass 10.0.0.90:9443;',
    );
    const out = run(config, { certificates: certs });
    const [s] = out.streams;
    expect(s.request.upstream_tls).toBeUndefined();
    expect(s.certificates).toEqual([]);
    const reported = out.diagnostics.filter((d) => d.directive?.startsWith('proxy_ssl'));
    expect(reported.map((d) => [d.directive, d.line]).sort()).toEqual(
      [
        ['proxy_ssl', lineOf(config, 'proxy_ssl on')],
        ['proxy_ssl_certificate', lineOf(config, 'proxy_ssl_certificate ')],
        ['proxy_ssl_certificate_key', lineOf(config, 'proxy_ssl_certificate_key')],
      ].sort(),
    );
    expect(reported.every((d) => d.message.includes('does not apply to'))).toBe(true);
    expect(out.diagnostics.some((d) => d.message.includes('choose one'))).toBe(false);
  });

  it('a certificate key whose certificate is not used is reported on its line', () => {
    const noTls = stream('        listen 9000;\n        ssl_certificate_key /etc/ssl/key.pem;\n        proxy_ssl_certificate_key /etc/ssl/client.key;\n        proxy_pass 10.0.0.90:9443;');
    expect(run(noTls).diagnostics.map((d) => [d.directive, d.line]).sort()).toEqual(
      [
        ['proxy_ssl_certificate_key', lineOf(noTls, 'proxy_ssl_certificate_key')],
        ['ssl_certificate_key', lineOf(noTls, '  ssl_certificate_key')],
      ].sort(),
    );
    // TLS on both sides, but neither certificate given: each key has nothing to go with.
    const keysAlone = stream('        listen 9443 ssl;\n        ssl_certificate_key /etc/ssl/key.pem;\n        proxy_ssl on;\n        proxy_ssl_certificate_key /etc/ssl/client.key;\n        proxy_pass 10.0.0.90:9443;');
    const out = run(keysAlone);
    const keys = out.diagnostics.filter((d) => d.directive?.endsWith('_key'));
    expect(keys.map((d) => [d.directive, d.line, d.message.includes('without')]).sort()).toEqual(
      [
        ['proxy_ssl_certificate_key', lineOf(keysAlone, 'proxy_ssl_certificate_key'), true],
        ['ssl_certificate_key', lineOf(keysAlone, '  ssl_certificate_key'), true],
      ].sort(),
    );
    // With its certificate a key is read silently.
    const paired = terminate('/etc/letsencrypt/live/app.example.com/fullchain.pem');
    expect(run(paired, { certificates: certs }).diagnostics.filter((d) => d.directive?.startsWith('ssl_certificate'))).toEqual([]);
  });
});

describe('nginx stream import: names and backends', () => {
  it('names are unique against existing streams and cut to the bound', () => {
    const long = 'a'.repeat(STREAM_NAME_MAX_LEN * 2);
    const out = run(stream(`        listen 9000;\n        proxy_pass ${long};`, `    upstream ${long} {\n        server 10.0.0.90:9000;\n    }`), {
      existingStreamNames: [`${long.slice(0, STREAM_NAME_MAX_LEN)}`],
    });
    const name = out.streams[0].request.name;
    expect(name.length).toBeLessThanOrEqual(STREAM_NAME_MAX_LEN);
    expect(name.endsWith('-2')).toBe(true);
    expect([...name].every((c) => STREAM_NAME_CHARACTERS.includes(c))).toBe(true);
  });

  it('a name keeps each character the server takes, lowercased, and turns any other into -', () => {
    // Every printable ASCII character but those nginx reads as syntax, in an upstream name.
    const printable = Array.from({ length: 0x7f - 0x21 }, (_, i) => String.fromCharCode(0x21 + i)).filter(
      (c) => !'#;{}$\\\'"'.includes(c),
    );
    for (const c of printable) {
      const upstream = `a${c}b`;
      const out = run(stream(`        listen 9001;\n        proxy_pass ${upstream};`, `    upstream ${upstream} {\n        server 10.0.0.91:9001;\n    }`));
      const kept = STREAM_NAME_CHARACTERS.includes(c.toLowerCase()) ? c.toLowerCase() : '-';
      expect(out.streams[0].request.name, upstream).toBe(`a${kept}b-9001`);
    }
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

describe('nginx stream import: existing backends and the attachment rule', () => {
  const dns = stream('        listen 10.0.0.1:53 udp;\n        proxy_pass 10.0.0.53:53;');
  const pg = (weight = '') =>
    stream('        listen 5432;\n        proxy_pass pg;', `    upstream pg {\n        server 10.0.0.5:5432${weight};\n    }`);

  it('reuses a stored backend at the same address the rule lets serve the stream', () => {
    const out = run(pg(), { existing: existing([storedBackend('b1', '10.0.0.5:5432')]) });
    expect(out.backends.map((b) => [b.key, b.existingId, b.notReused])).toEqual([['10.0.0.5:5432', 'b1', []]]);
    expect(out.attachmentsChecked).toBe(true);
    expect(out.streams[0].refusals).toEqual([]);
  });

  it('Existing backend: a link the rule forbids creates a new backend and says why', () => {
    // A UDP stream's backend may not carry an enabled TCP check.
    const out = run(dns, {
      existing: existing([storedBackend('b1', '10.0.0.53:53', { health_check_enabled: true })]),
    });
    expect(out.backends[0].existingId).toBeNull();
    expect(out.backends[0].notReused).toEqual([{ id: 'b1', reason: expect.stringContaining('does not probe over UDP') }]);
    expect(out.diagnostics.some((d) => d.message.includes('is not reused') && d.line === lineOf(dns, 'proxy_pass'))).toBe(true);
    expect(out.streams[0].refusals).toEqual([]);
  });

  it('Existing backend: one already on a route is not shared with a UDP stream; the next candidate is taken', () => {
    const out = run(dns, {
      existing: existing([storedBackend('b1', '10.0.0.53:53'), storedBackend('b2', '10.0.0.53:53')], {
        routes: [{ id: 'r1', backends: ['b1'] }],
      }),
    });
    expect(out.backends[0].existingId).toBe('b2');
    expect(out.backends[0].notReused.map((n) => n.id)).toEqual(['b1']);
  });

  it('Existing backend: a stored TCP stream on the backend keeps it from a UDP draft', () => {
    const tcp = { id: 's1', name: 'pg', protocol: 'tcp', port_first: 53, backend_ids: ['b1'] } as unknown as StreamResponse;
    const out = run(dns, { existing: existing([storedBackend('b1', '10.0.0.53:53')], { streams: [tcp] }) });
    expect(out.backends[0].existingId).toBeNull();
    expect(out.backends[0].notReused[0].reason).toContain('TCP stream "pg"');
  });

  it('Existing backend: a managed backend is never reused', () => {
    const out = run(pg(), {
      existing: existing([storedBackend('b1', '10.0.0.5:5432', { managed_by: { kind: 'automation', environment: 'staging' } })]),
    });
    expect(out.backends[0].existingId).toBeNull();
  });

  it('Weight conflict: a reused backend keeps its weight and the difference is reported', () => {
    const config = stream(
      '        listen 5432;\n        proxy_pass pg;',
      '    upstream pg {\n        server 10.0.0.5:5432 weight=5;\n        server 10.0.0.6:5432;\n    }',
    );
    const out = run(config, { existing: existing([storedBackend('b1', '10.0.0.5:5432', { weight: 1 })]) });
    expect(out.backends[0].existingId).toBe('b1');
    const reported = out.diagnostics.filter((d) => d.message.includes('existing weight stays'));
    expect(reported.map((d) => [d.level, d.line])).toEqual([['warning', lineOf(config, 'weight=5')]]);
    expect(reported[0].message).toContain('weight 1');
  });

  it.each([
    ['streams', { streams: null }],
    ['routes', { routes: null }],
  ] as const)('with the stored %s unread, a stream linking a stored backend is blocked, not given it', (_, unread) => {
    const out = run(dns, {
      existing: existing([storedBackend('b1', '10.0.0.53:53', { health_check_enabled: true })], unread),
    });
    expect(out.attachmentsChecked).toBe(false);
    expect(out.backends[0].existingId).toBeNull();
    expect(out.backends[0].notReused).toEqual([]);
    const blocker = out.streams[0].blockers.find((b) => b.kind === 'stored_lists_unread');
    expect(blocker).toMatchObject({ addresses: ['10.0.0.53:53'] });
    expect(blocker?.message).toContain('reload');
  });

  it('with the stored lists unread, a stream whose backends exist nowhere is not blocked', () => {
    const out = run(pg(), { existing: existing([storedBackend('b1', '10.0.0.9:5432')], { streams: null, routes: null }) });
    expect(out.attachmentsChecked).toBe(false);
    expect(out.streams[0].blockers).toEqual([]);
  });

  it.each([
    ['[2001:db8::1]:80', '[2001:0db8:0:0::1]:80'],
    ['[2001:db8::1]:80', '[2001:DB8::1]:080'],
    ['10.0.0.5:5432', '10.0.0.5:05432'],
  ])('a stored backend at %s is the one the import names %s', (stored, imported) => {
    const out = run(stream(`        listen 9000;\n        proxy_pass ${imported};`), { existing: existing([storedBackend('b1', stored)]) });
    expect(out.backends.map((b) => b.existingId)).toEqual(['b1']);
  });

  it('a stored backend at another port or host is not the one the import names', () => {
    const out = run(stream('        listen 9000;\n        proxy_pass [2001:db8::1]:80;'), {
      existing: existing([storedBackend('b1', '[2001:db8::1]:81'), storedBackend('b2', '[2001:db8::2]:80'), storedBackend('b3', 'db.example.com:80')]),
    });
    expect(out.backends.map((b) => b.existingId)).toEqual([null]);
  });

  it('a local backend blocks the stream until the operator acknowledges it', () => {
    const out = run(stream('        listen 9000;\n        proxy_pass 127.0.0.1:9000;'), { existing: existing([]) });
    const draft = out.streams[0];
    expect(draft.blockers.map((b) => b.kind)).toEqual(['local_backend']);
    expect(draft.refusals).toEqual([]);
    expect(streamBlockers({ ...draft.request, allow_local_backend: true })).toEqual([]);
  });

  it('what the server would refuse beside a local backend is noted on the stream', () => {
    // A proxy_bind source of one family and a backend literal of the other.
    const out = run(stream('        listen 9000;\n        proxy_bind 192.0.2.1;\n        proxy_pass [2001:db8::9]:9000;'), { existing: existing([]) });
    expect(out.streams[0].refusals).toEqual([expect.stringContaining('none of the source addresses')]);
  });
});

describe('nginx stream import: backends the HTTP side of the import creates', () => {
  const dns = stream('        listen 10.0.0.1:53 udp;\n        proxy_pass 10.0.0.53:53;');
  const pg = (weight = '') =>
    stream('        listen 5432;\n        proxy_pass pg;', `    upstream pg {\n        server 10.0.0.5:5432${weight};\n    }`);
  const created = (address: string, fields: Partial<CreateBackendRequest> = {}): CreateBackendRequest => ({ address, name: address, ...fields });

  it('reuses the backend the HTTP side creates at the same address, so the address is created once', () => {
    const out = run(pg(), {
      existing: existing([]),
      http: { backends: [created('10.0.0.5:5432')], routeLinks: [{ route: 'app.example.com/', backend: { address: '10.0.0.5:5432' } }] },
    });
    expect(out.backends.map((b) => [b.key, b.existingId, b.reusesHttpBackend, b.notReused])).toEqual([['10.0.0.5:5432', null, true, []]]);
    expect(out.streams[0].refusals).toEqual([]);
  });

  it('is judged without the stored lists too', () => {
    const out = run(pg(), { http: { backends: [created('10.0.0.5:5432')], routeLinks: [] } });
    expect(out.backends[0].reusesHttpBackend).toBe(true);
    expect(out.attachmentsChecked).toBe(true);
  });

  it('a UDP draft does not reuse it when it serves a route of the import, and a second backend is created', () => {
    const out = run(dns, {
      existing: existing([]),
      http: {
        backends: [created('10.0.0.53:53', { health_check_enabled: false })],
        routeLinks: [{ route: 'dns.example.com/', backend: { address: '10.0.0.53:53' } }],
      },
    });
    expect(out.backends[0].reusesHttpBackend).toBe(false);
    expect(out.backends[0].existingId).toBeNull();
    expect(out.backends[0].notReused).toEqual([{ id: 'http:10.0.0.53:53', reason: expect.stringContaining('route dns.example.com/') }]);
    const info = out.diagnostics.filter((d) => d.message.includes('which the HTTP side of this import creates'));
    expect(info.map((d) => [d.level, d.line])).toEqual([['info', lineOf(dns, 'proxy_pass')]]);
    expect(out.streams[0].refusals).toEqual([]);
  });

  it('a UDP draft does not reuse it with the TCP check an HTTP backend is created with', () => {
    const out = run(dns, { existing: existing([]), http: { backends: [created('10.0.0.53:53')], routeLinks: [] } });
    expect(out.backends[0].reusesHttpBackend).toBe(false);
    expect(out.backends[0].notReused[0].reason).toContain('does not probe over UDP');
  });

  it('a stored backend an imported route links is not shared with a UDP draft either', () => {
    const out = run(dns, {
      existing: existing([storedBackend('b1', '10.0.0.53:53')]),
      http: { backends: [], routeLinks: [{ route: 'dns.example.com/', backend: { id: 'b1' } }] },
    });
    expect(out.backends[0].existingId).toBeNull();
    expect(out.backends[0].notReused).toEqual([{ id: 'b1', reason: expect.stringContaining('route dns.example.com/') }]);
  });

  it('Weight conflict: the imported weight is reported as not applied to the shared backend', () => {
    const config = pg(' weight=5');
    const out = run(config, { existing: existing([]), http: { backends: [created('10.0.0.5:5432')], routeLinks: [] } });
    expect(out.backends[0].reusesHttpBackend).toBe(true);
    const reported = out.diagnostics.filter((d) => d.message.includes('created by the HTTP side of this import'));
    expect(reported.map((d) => [d.level, d.line])).toEqual([['warning', lineOf(config, 'weight=5')]]);
    expect(reported[0].message).toContain('weight default');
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
