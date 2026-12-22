import { describe, it, expect } from 'vitest';
import {
  parseNginxConfig,
  convertToLoricaRoutes,
  mergeRelatedRoutes,
  type LoricaRouteImport,
  type PathRuleImport,
} from './nginx-parser';
import { buildCreateRequest } from '../components/nginx-wizard/import-pipeline';
import { COMPRESSION_ENCODINGS } from './compression.generated';

/** Helper: create a minimal route for merge testing. */
function makeRoute(overrides: Partial<LoricaRouteImport> = {}): LoricaRouteImport {
  return {
    hostname: '',
    path_prefix: '/',
    hostname_aliases: [],
    force_https: false,
    backend_addresses: [],
    certificate_needed: false,
    proxy_headers: {},
    response_headers: {},
    proxy_headers_remove: [],
    response_headers_remove: [],
    connect_timeout_s: 5,
    read_timeout_s: 30,
    send_timeout_s: 30,
    max_request_body_bytes: null,
    security_headers: 'none',
    strip_path_prefix: null,
    add_path_prefix: null,
    path_rewrite_pattern: null,
    path_rewrite_replacement: null,
    redirect_to: null,
    redirect_hostname: null,
    rate_limit_rps: null,
    rate_limit_burst: null,
    cache_enabled: false,
    cache_ttl_s: 0,
    compression_enabled: false,
    compression_encodings: ['gzip', 'br', 'zstd'],
    compression_gzip_level: 6,
    compression_brotli_level: 6,
    path_rules: [],
    return_status: null,
    importedFields: new Set<string>(),
    ...overrides,
  };
}

describe('mergeRelatedRoutes', () => {
  it('merges HTTP redirect-only route into HTTPS route with backends', () => {
    const httpRedirect = makeRoute({
      hostname: 'example.com',
      hostname_aliases: ['www.example.com'],
      force_https: true,
      backend_addresses: [],
    });
    const httpsRoute = makeRoute({
      hostname: 'example.com',
      backend_addresses: ['127.0.0.1:8080'],
      certificate_needed: true,
    });

    const result = mergeRelatedRoutes([httpRedirect, httpsRoute]);
    expect(result).toHaveLength(1);
    expect(result[0].hostname).toBe('example.com');
    expect(result[0].force_https).toBe(true);
    expect(result[0].backend_addresses).toEqual(['127.0.0.1:8080']);
    expect(result[0].hostname_aliases).toContain('www.example.com');
  });

  it('merges www redirect route into bare domain route', () => {
    const wwwRedirect = makeRoute({
      hostname: 'www.example.com',
      redirect_to: 'https://example.com',
    });
    const bareRoute = makeRoute({
      hostname: 'example.com',
      backend_addresses: ['127.0.0.1:8080'],
    });

    const result = mergeRelatedRoutes([wwwRedirect, bareRoute]);
    expect(result).toHaveLength(1);
    expect(result[0].hostname).toBe('example.com');
    expect(result[0].hostname_aliases).toContain('www.example.com');
    expect(result[0].redirect_hostname).toBe('example.com');
    expect(result[0].backend_addresses).toEqual(['127.0.0.1:8080']);
  });

  it('merges www force_https route (no redirect_to) into bare domain route', () => {
    const wwwRedirect = makeRoute({
      hostname: 'www.example.com',
      force_https: true,
      backend_addresses: [],
    });
    const bareRoute = makeRoute({
      hostname: 'example.com',
      backend_addresses: ['127.0.0.1:8080'],
    });

    const result = mergeRelatedRoutes([wwwRedirect, bareRoute]);
    expect(result).toHaveLength(1);
    expect(result[0].hostname).toBe('example.com');
    expect(result[0].hostname_aliases).toContain('www.example.com');
    expect(result[0].redirect_hostname).toBe('example.com');
  });

  it('does not merge routes with different path prefixes', () => {
    const routeA = makeRoute({
      hostname: 'example.com',
      path_prefix: '/api',
      force_https: true,
      backend_addresses: [],
    });
    const routeB = makeRoute({
      hostname: 'example.com',
      path_prefix: '/',
      backend_addresses: ['127.0.0.1:8080'],
    });

    const result = mergeRelatedRoutes([routeA, routeB]);
    expect(result).toHaveLength(2);
  });

  it('does not merge unrelated routes', () => {
    const routeA = makeRoute({
      hostname: 'a.com',
      backend_addresses: ['127.0.0.1:8080'],
    });
    const routeB = makeRoute({
      hostname: 'b.com',
      backend_addresses: ['127.0.0.1:9090'],
    });

    const result = mergeRelatedRoutes([routeA, routeB]);
    expect(result).toHaveLength(2);
  });

  it('handles the real app.example.com 3-server-block case', () => {
    const config = `
server {
    listen 80;
    server_name app.example.com www.app.example.com;
    return 301 https://app.example.com$request_uri;
}
server {
    listen 443 ssl;
    server_name www.app.example.com;
    return 301 https://app.example.com$request_uri;
}
server {
    listen 443 ssl;
    server_name app.example.com;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
`;
    const parsed = parseNginxConfig(config);
    const routes = convertToLoricaRoutes(parsed);

    expect(routes).toHaveLength(1);
    expect(routes[0].hostname).toBe('app.example.com');
    expect(routes[0].force_https).toBe(true);
    expect(routes[0].backend_addresses).toEqual(['127.0.0.1:3000']);
    expect(routes[0].hostname_aliases).toContain('www.app.example.com');
    expect(routes[0].redirect_hostname).toBe('app.example.com');
  });

  it('preserves single route without modification', () => {
    const route = makeRoute({
      hostname: 'solo.com',
      backend_addresses: ['10.0.0.1:80'],
    });

    const result = mergeRelatedRoutes([route]);
    expect(result).toHaveLength(1);
    expect(result[0]).toBe(route);
  });
});

describe('convertToLoricaRoutes - path rules', () => {
  it('multi-location server produces 1 route with path rules', () => {
    const config = `
server {
    listen 443 ssl;
    server_name app.example.com;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
    location /api {
        proxy_pass http://127.0.0.1:4000;
    }
    location /static {
        proxy_cache my_cache;
        proxy_cache_valid 200 10m;
        proxy_pass http://127.0.0.1:3000;
    }
}
`;
    const parsed = parseNginxConfig(config);
    const routes = convertToLoricaRoutes(parsed);

    expect(routes).toHaveLength(1);
    expect(routes[0].hostname).toBe('app.example.com');
    expect(routes[0].backend_addresses).toEqual(['127.0.0.1:3000']);
    expect(routes[0].path_rules).toHaveLength(2);

    // /api path rule should have different backend
    const apiRule = routes[0].path_rules.find(r => r.path === '/api');
    expect(apiRule).toBeDefined();
    expect(apiRule!.backend_addresses).toEqual(['127.0.0.1:4000']);
    expect(apiRule!.match_type).toBe('prefix');

    // /static path rule should have cache
    const staticRule = routes[0].path_rules.find(r => r.path === '/static');
    expect(staticRule).toBeDefined();
    expect(staticRule!.cache_enabled).toBe(true);
    expect(staticRule!.cache_ttl_s).toBe(600);
  });

  it('return 403 in location creates return_status path rule', () => {
    const config = `
server {
    listen 80;
    server_name example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
    location /admin {
        return 403;
    }
}
`;
    const parsed = parseNginxConfig(config);
    const routes = convertToLoricaRoutes(parsed);

    expect(routes).toHaveLength(1);
    expect(routes[0].path_rules).toHaveLength(1);
    expect(routes[0].path_rules[0].path).toBe('/admin');
    expect(routes[0].path_rules[0].return_status).toBe(403);
  });

  it('different proxy_pass creates backend override path rule', () => {
    const config = `
server {
    listen 80;
    server_name example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
    location /api {
        proxy_pass http://127.0.0.1:9090;
    }
}
`;
    const parsed = parseNginxConfig(config);
    const routes = convertToLoricaRoutes(parsed);

    expect(routes).toHaveLength(1);
    expect(routes[0].backend_addresses).toEqual(['127.0.0.1:8080']);
    expect(routes[0].path_rules).toHaveLength(1);
    expect(routes[0].path_rules[0].path).toBe('/api');
    expect(routes[0].path_rules[0].backend_addresses).toEqual(['127.0.0.1:9090']);
  });

  it('warns on if blocks', () => {
    const config = `
server {
    listen 80;
    server_name example.com;
    if ($http_user_agent ~* "bot") {
        return 403;
    }
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
`;
    const parsed = parseNginxConfig(config);
    const ifWarnings = parsed.diagnostics.filter(
      d => d.level === 'warning' && d.message.includes('if')
    );
    expect(ifWarnings.length).toBeGreaterThanOrEqual(1);
    expect(ifWarnings[0].message).toContain('skipped');
  });

  it('warns on non-standard listen ports', () => {
    const config = `
server {
    listen 8080;
    server_name example.com;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
`;
    const parsed = parseNginxConfig(config);
    const portWarnings = parsed.diagnostics.filter(
      d => d.level === 'warning' && d.message.includes('Non-standard port')
    );
    expect(portWarnings).toHaveLength(1);
    expect(portWarnings[0].message).toContain('8080');
  });

  it('does not warn on standard ports 80 and 443', () => {
    const config = `
server {
    listen 80;
    listen 443 ssl;
    server_name example.com;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
`;
    const parsed = parseNginxConfig(config);
    const portWarnings = parsed.diagnostics.filter(
      d => d.level === 'warning' && d.message.includes('Non-standard port')
    );
    expect(portWarnings).toHaveLength(0);
  });

  it('root location directives apply to the route itself', () => {
    const config = `
server {
    listen 80;
    server_name example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_read_timeout 60s;
    }
}
`;
    const parsed = parseNginxConfig(config);
    const routes = convertToLoricaRoutes(parsed);

    expect(routes).toHaveLength(1);
    expect(routes[0].backend_addresses).toEqual(['127.0.0.1:8080']);
    expect(routes[0].read_timeout_s).toBe(60);
    expect(routes[0].path_rules).toHaveLength(0);
  });

  it('server with no locations still works', () => {
    const config = `
server {
    listen 80;
    server_name example.com;
    return 301 https://example.com$request_uri;
}
`;
    const parsed = parseNginxConfig(config);
    const routes = convertToLoricaRoutes(parsed);

    expect(routes).toHaveLength(1);
    expect(routes[0].force_https).toBe(true);
  });

  it('handles bare return status on route level', () => {
    const config = `
server {
    listen 80;
    server_name example.com;
    return 404;
}
`;
    const parsed = parseNginxConfig(config);
    const routes = convertToLoricaRoutes(parsed);

    expect(routes).toHaveLength(1);
    expect(routes[0].return_status).toBe(404);
  });
});

const HTTP_SITES = `
upstream app {
    server 10.0.0.20:3000;
    server 10.0.0.21:3000;
}
server {
    listen 80;
    server_name app.example.com;
    return 301 https://app.example.com$request_uri;
}
server {
    listen 443 ssl;
    server_name app.example.com;
    location / {
        proxy_pass http://app;
    }
    location /api {
        proxy_pass http://127.0.0.1:4000;
    }
}
server {
    listen 80;
    server_name static.example.com;
    proxy_pass http://127.0.0.1:8081;
}
`;

const MIXED_HTTP_STREAM = `
events {
    worker_connections 1024;
}
http {
${HTTP_SITES}
}
stream {
    upstream tls {
        server 10.0.0.40:443;
    }
    upstream db {
        server 10.0.0.10:5432;
    }
    server {
        listen 443;
        ssl_preread on;
        proxy_pass tls;
    }
    server {
        listen 5432;
        proxy_pass db;
    }
}
`;

describe('stream {} blocks', () => {
  const TLS_PASSTHROUGH = `
stream {
    upstream tls {
        server 10.0.0.40:443;
    }
    server {
        listen 443;
        ssl_preread on;
        proxy_pass tls;
    }
}
`;

  const DATABASE_STREAM = `
stream {
    upstream db {
        server 10.0.0.10:5432;
    }
    server {
        listen 5432;
        proxy_pass db;
    }
}
`;

  it('convertToLoricaRoutes (conversion layer): an ssl_preread passthrough yields no route', () => {
    const routes = convertToLoricaRoutes(parseNginxConfig(TLS_PASSTHROUGH));
    expect(routes).toHaveLength(0);
  });

  it('parseNginxConfig (parser layer): stream server and upstream stay out of the http results', () => {
    const parsed = parseNginxConfig(DATABASE_STREAM);
    expect(parsed.servers).toHaveLength(0);
    expect(parsed.upstreams).toHaveLength(0);
  });

  it('parseNginxConfig (parser layer): http {} and stream {} wrappers close without a brace error', () => {
    const httpWrapped = `
http {
    server {
        listen 80;
        server_name example.com;
        location / {
            proxy_pass http://127.0.0.1:8080;
        }
    }
}
`;
    for (const config of [httpWrapped, DATABASE_STREAM]) {
      const braceErrors = parseNginxConfig(config).diagnostics.filter(
        d => d.level === 'error' && d.message.includes('closing brace')
      );
      expect(braceErrors).toHaveLength(0);
    }
  });

  it('parseNginxConfig (parser layer): stream server and upstream land in the stream results', () => {
    const parsed = parseNginxConfig(DATABASE_STREAM);

    expect(parsed.streamUpstreams).toEqual([
      {
        name: 'db',
        servers: [{ address: '10.0.0.10:5432', params: [], line: 4 }],
        balancing: null,
        directives: [],
        line: 3,
      },
    ]);
    expect(parsed.streamServers).toHaveLength(1);
    expect(parsed.streamServers[0].line).toBe(6);
    expect(parsed.streamServers[0].listen).toEqual(['5432']);
    expect(parsed.streamServers[0].proxyPass).toBe('db');
  });

  it('parseNginxConfig (parser layer): a stream server yields no diagnostic of its own, and no port hint', () => {
    const parsed = parseNginxConfig(DATABASE_STREAM);
    expect(parsed.diagnostics).toEqual([]);
  });

  it('parseNginxConfig (parser layer): upstream server parameters are split, each with its line', () => {
    const parsed = parseNginxConfig(`
stream {
    upstream pg {
        zone pg 64k;
        server 10.0.0.1:5432 weight=5 max_fails=3 fail_timeout=30s;
        server 10.0.0.2:5432 backup;
    }
}
`);
    const [pg] = parsed.streamUpstreams;
    expect(pg.servers).toEqual([
      {
        address: '10.0.0.1:5432',
        params: [
          { name: 'weight', value: '5' },
          { name: 'max_fails', value: '3' },
          { name: 'fail_timeout', value: '30s' },
        ],
        line: 5,
      },
      { address: '10.0.0.2:5432', params: [{ name: 'backup', value: null }], line: 6 },
    ]);
    expect(pg.directives).toEqual([{ name: 'zone', value: 'pg 64k', line: 4 }]);
  });

  it.each([
    ['hash $remote_addr consistent;', { method: 'hash', key: '$remote_addr', consistent: true, line: 4 }],
    ['hash $remote_addr;', { method: 'hash', key: '$remote_addr', consistent: false, line: 4 }],
    ['least_conn;', { method: 'least_conn', line: 4 }],
    ['random;', { method: 'random', two: false, twoMethod: null, line: 4 }],
    ['random two;', { method: 'random', two: true, twoMethod: null, line: 4 }],
    ['random two least_conn;', { method: 'random', two: true, twoMethod: 'least_conn', line: 4 }],
    ['least_time connect inflight;', { method: 'least_time', args: ['connect', 'inflight'], line: 4 }],
  ])('parseNginxConfig (parser layer): the balancing directive %s is parsed', (directive, balancing) => {
    const parsed = parseNginxConfig(`
stream {
    upstream u {
        ${directive}
        server 10.0.0.1:9000;
    }
}
`);
    expect(parsed.streamUpstreams[0].balancing).toEqual(balancing);
    expect(parsed.streamUpstreams[0].directives).toHaveLength(1);
  });

  it('parseNginxConfig (parser layer): a second balancing method is reported and the last one kept', () => {
    const parsed = parseNginxConfig(`
stream {
    upstream u {
        least_conn;
        random;
    }
}
`);
    expect(parsed.streamUpstreams[0].balancing).toEqual({ method: 'random', two: false, twoMethod: null, line: 5 });
    expect(parsed.diagnostics).toHaveLength(1);
    expect(parsed.diagnostics[0]).toMatchObject({ level: 'warning', line: 5, directive: 'random' });
  });

  it('parseNginxConfig (parser layer): a stream statement splits on any whitespace and reads quotes as nginx does', () => {
    const parsed = parseNginxConfig('stream {\n    map $ssl_preread_server_name $u {\n        "a b.example.com"\tup1;\n        \'q\\"x\'  up2;\n    }\n    server {\n        listen\t9000;\n        proxy_pass\t10.0.0.1:9000;\n    }\n}\n');
    expect(parsed.streamMaps[0].entries.map((e) => [e.key, e.value])).toEqual([
      ['a b.example.com', 'up1'],
      ['q"x', 'up2'],
    ]);
    expect(parsed.streamServers[0].directives.map((d) => [d.name, d.value])).toEqual([
      ['listen', '9000'],
      ['proxy_pass', '10.0.0.1:9000'],
    ]);
  });

  it('parseNginxConfig (parser layer): an HTTP directive separated by a tab is read as one by a space', () => {
    const parsed = parseNginxConfig('http {\n    server {\n        listen\t443 ssl;\n        server_name\texample.com;\n        location / {\n            proxy_pass\thttp://10.0.0.1:8080;\n        }\n    }\n}\n');
    const [server] = parsed.servers;
    expect(server.listen).toEqual(['443 ssl']);
    expect(server.serverNames).toEqual(['example.com']);
    expect(server.locations[0].directives.find((d) => d.name === 'proxy_pass')?.value).toBe('http://10.0.0.1:8080');
  });

  it('parseNginxConfig (parser layer): a stream map keeps every entry with its line, keys as nginx reads them', () => {
    const parsed = parseNginxConfig(`
stream {
    map $ssl_preread_server_name $backend {
        hostnames;
        A.example.com    up1;
        "~^b\\d"         up2;
        default          up3;
    }
}
`);
    expect(parsed.streamMaps).toEqual([
      {
        source: '$ssl_preread_server_name',
        variable: '$backend',
        line: 3,
        entries: [
          { key: 'hostnames', value: '', line: 4 },
          { key: 'A.example.com', value: 'up1', line: 5 },
          { key: '~^b\\d', value: 'up2', line: 6 },
          { key: 'default', value: 'up3', line: 7 },
        ],
      },
    ]);
    expect(parsed.diagnostics).toEqual([]);
  });

  it('parseNginxConfig (parser layer): stream {} statements and unknown blocks are kept with their line, not their bodies', () => {
    const parsed = parseNginxConfig(`
stream {
    proxy_timeout 10m;
    geo $blocked {
        default 0;
    }
    server {
        listen 53 udp;
        proxy_pass 10.0.0.53:53;
    }
}
`);
    expect(parsed.streamDirectives).toEqual([
      { name: 'proxy_timeout', value: '10m', line: 3 },
      { name: 'geo', value: '$blocked', line: 4 },
    ]);
    expect(parsed.streamServers[0].directives.map((d) => [d.name, d.line])).toEqual([
      ['listen', 8],
      ['proxy_pass', 9],
    ]);
    expect(parsed.diagnostics).toEqual([]);
  });

  it('parseNginxConfig (parser layer): an unknown block inside a location does not close the location', () => {
    const config = `
server {
    listen 80;
    server_name example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
    location /api {
        limit_except GET {
            deny all;
        }
        proxy_pass http://127.0.0.1:9090;
    }
}
`;
    const parsed = parseNginxConfig(config);
    expect(parsed.diagnostics.filter(d => d.level === 'error')).toHaveLength(0);
    expect(parsed.servers).toHaveLength(1);
    const api = parsed.servers[0].locations.find(l => l.path === '/api');
    expect(api?.proxyPass).toBe('http://127.0.0.1:9090');

    const routes = convertToLoricaRoutes(parsed);
    expect(routes).toHaveLength(1);
    expect(routes[0].backend_addresses).toEqual(['127.0.0.1:8080']);
    expect(routes[0].path_rules).toHaveLength(1);
    expect(routes[0].path_rules[0].path).toBe('/api');
    expect(routes[0].path_rules[0].backend_addresses).toEqual(['127.0.0.1:9090']);
  });

  it('IV1: a mixed http {} + stream {} config imports the same HTTP routes and no stream route', () => {
    const routesBefore = convertToLoricaRoutes(parseNginxConfig(HTTP_SITES));
    const parsed = parseNginxConfig(MIXED_HTTP_STREAM);
    const routes = convertToLoricaRoutes(parsed);

    expect(routesBefore.map(r => r.hostname).sort()).toEqual(['app.example.com', 'static.example.com']);
    expect(routes).toEqual(routesBefore);

    expect(parsed.streamServers).toHaveLength(2);
    // The stream side adds no diagnostic of its own: the importer reports it.
    expect(parsed.diagnostics.map(d => d.message)).toEqual(parseNginxConfig(HTTP_SITES).diagnostics.map(d => d.message));
  });
});

describe('mail {} blocks', () => {
  const MAIL = `
mail {
    server_name mail.example.com;
    auth_http 127.0.0.1:9000/auth;
    server {
        listen 443 ssl;
        protocol imap;
        proxy on;
    }
}
`;

  it('parseNginxConfig (parser layer): a mail server is skipped with one warning and no HTTP server', () => {
    const parsed = parseNginxConfig(MAIL);

    expect(parsed.servers).toHaveLength(0);
    expect(parsed.streamServers).toHaveLength(0);
    expect(parsed.diagnostics).toHaveLength(1);
    expect(parsed.diagnostics[0].level).toBe('warning');
    expect(parsed.diagnostics[0].line).toBe(5);
    expect(parsed.diagnostics[0].message).toContain('not imported');
    expect(parsed.diagnostics[0].message).toContain('mail');
  });

  it('convertToLoricaRoutes (conversion layer): a mail server on 443 with ssl yields no route', () => {
    expect(convertToLoricaRoutes(parseNginxConfig(MAIL))).toHaveLength(0);
  });

  it('IV1 with mail: a mixed http {} + stream {} + mail {} config imports the same HTTP routes', () => {
    const routesBefore = convertToLoricaRoutes(parseNginxConfig(HTTP_SITES));
    const parsed = parseNginxConfig(MIXED_HTTP_STREAM + MAIL);

    expect(convertToLoricaRoutes(parsed)).toEqual(routesBefore);
    expect(parsed.streamServers).toHaveLength(2);
    expect(parsed.diagnostics.filter(d => d.level === 'warning' && d.message.includes('not imported'))).toHaveLength(1);
    expect(parsed.diagnostics.filter(d => d.level === 'error')).toHaveLength(0);
  });
});

describe('compression directives', () => {
  function routeOf(config: string) {
    const parsed = parseNginxConfig(config);
    const routes = convertToLoricaRoutes(parsed);
    expect(routes).toHaveLength(1);
    return { route: routes[0], diagnostics: parsed.diagnostics };
  }

  const server = (body: string) => `
server {
    listen 443 ssl;
    server_name app.example.com;
${body}
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
`;

  it('leaves compression off and unimported when no switch is set', () => {
    const { route } = routeOf(server('    gzip_comp_level 9;'));
    expect(route.compression_enabled).toBe(false);
    expect(route.importedFields.has('compression_enabled')).toBe(false);
    expect(route.compression_encodings).toEqual(COMPRESSION_ENCODINGS.map((e) => e.token));
  });

  it('maps gzip on with its level, and nginx default level 1 without one', () => {
    let { route } = routeOf(server('    gzip on;\n    gzip_comp_level 5;'));
    expect(route.compression_enabled).toBe(true);
    expect(route.compression_encodings).toEqual(['gzip']);
    expect(route.compression_gzip_level).toBe(5);
    expect(route.importedFields.has('compression_gzip_level')).toBe(true);

    ({ route } = routeOf(server('    gzip on;')));
    expect(route.compression_gzip_level).toBe(1);
  });

  it('reads the level whichever side of the switch it is on', () => {
    const { route } = routeOf(server('    gzip_comp_level 7;\n    gzip on;'));
    expect(route.compression_gzip_level).toBe(7);
  });

  it('prefers Brotli when both modules are on, as nginx does', () => {
    const { route } = routeOf(
      server('    gzip on;\n    gzip_comp_level 4;\n    brotli on;\n    brotli_comp_level 11;'),
    );
    expect(route.compression_encodings).toEqual(['br', 'gzip']);
    expect(route.compression_gzip_level).toBe(4);
    expect(route.compression_brotli_level).toBe(11);
  });

  it('gives Brotli on without a level the module default 6', () => {
    const { route } = routeOf(server('    brotli on;'));
    expect(route.compression_encodings).toEqual(['br']);
    expect(route.compression_brotli_level).toBe(6);
  });

  it('moves a level Lorica does not accept to the nearest one, with a warning', () => {
    const { route, diagnostics } = routeOf(server('    brotli on;\n    brotli_comp_level 0;'));
    expect(route.compression_brotli_level).toBe(1);
    expect(
      diagnostics.some((d) => d.level === 'warning' && d.directive === 'brotli_comp_level'),
    ).toBe(true);
  });

  it('keeps nginx default for a level that is not a number, with a warning', () => {
    const { route, diagnostics } = routeOf(server('    gzip on;\n    gzip_comp_level fast;'));
    expect(route.compression_gzip_level).toBe(1);
    expect(diagnostics.some((d) => d.directive === 'gzip_comp_level')).toBe(true);
  });

  it('inherits gzip from http {} and lets a server switch it off', () => {
    const http = (inner: string) => `
http {
    gzip on;
    gzip_comp_level 3;
    ${inner}
}
`;
    let { route } = routeOf(http(server('')));
    expect(route.compression_enabled).toBe(true);
    expect(route.compression_gzip_level).toBe(3);

    ({ route } = routeOf(http(server('    gzip off;'))));
    expect(route.compression_enabled).toBe(false);
    expect(route.importedFields.has('compression_enabled')).toBe(true);
  });

  it('reads gzip set in location /, and says a sub-location one is not imported', () => {
    const config = `
server {
    listen 443 ssl;
    server_name app.example.com;
    location / {
        gzip on;
        proxy_pass http://127.0.0.1:3000;
    }
    location /api {
        brotli on;
        proxy_pass http://127.0.0.1:4000;
    }
}
`;
    const { route, diagnostics } = routeOf(config);
    expect(route.compression_encodings).toEqual(['gzip']);
    expect(
      diagnostics.some((d) => d.level === 'info' && d.message.includes('location /api')),
    ).toBe(true);
  });

  it('sends the imported settings with the route it creates', () => {
    const { route } = routeOf(server('    gzip on;\n    gzip_comp_level 8;\n    brotli on;'));
    const request = buildCreateRequest(route, new Map());
    expect(request.compression_enabled).toBe(true);
    expect(request.compression_encodings).toEqual(['br', 'gzip']);
    expect(request.compression_gzip_level).toBe(8);
    expect(request.compression_brotli_level).toBe(6);
  });
});

describe('proxy_pass targets: scheme and default port', () => {
  function routesOf(config: string): LoricaRouteImport[] {
    return convertToLoricaRoutes(parseNginxConfig(config));
  }

  it('gives a portless http target port 80 and an https one port 443, reached over TLS', () => {
    const [plain] = routesOf(`server {
    listen 80;
    server_name plain.example.com;
    location / {
        proxy_pass http://app.internal;
    }
}`);
    expect(plain.backend_addresses).toEqual(['app.internal:80']);
    expect(plain._tlsBackendAddresses ?? []).toEqual([]);

    const [secure] = routesOf(`server {
    listen 80;
    server_name secure.example.com;
    location / {
        proxy_pass https://app.internal/;
    }
}`);
    expect(secure.backend_addresses).toEqual(['app.internal:443']);
    expect(secure._tlsBackendAddresses).toEqual(['app.internal:443']);
  });

  it('keeps an explicit port and gives upstream servers port 80 whatever the scheme', () => {
    const [route] = routesOf(`upstream pool {
    server 10.0.0.1;
    server 10.0.0.2:8443;
}
server {
    listen 80;
    server_name pool.example.com;
    location / {
        proxy_pass https://pool;
    }
}`);
    expect(route.backend_addresses).toEqual(['10.0.0.1:80', '10.0.0.2:8443']);
    expect(route._tlsBackendAddresses).toEqual(['10.0.0.1:80', '10.0.0.2:8443']);
  });

  it('carries a TLS target of a location path rule to the route', () => {
    const [route] = routesOf(`server {
    listen 80;
    server_name mixed.example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
    location /secure {
        proxy_pass https://vault.internal;
    }
}`);
    expect(route.backend_addresses).toEqual(['127.0.0.1:8080']);
    expect(route.path_rules[0].backend_addresses).toEqual(['vault.internal:443']);
    expect(route._tlsBackendAddresses).toEqual(['vault.internal:443']);
  });
});

describe('parseNginxConfig: includes in stream blocks', () => {
  it('asks for an include in stream, a stream server, upstream or map as for an HTTP one', () => {
    const config = `stream {
    include /etc/nginx/stream/upstreams.conf;
    upstream app {
        include /etc/nginx/stream/app-servers.conf;
    }
    map $ssl_preread_server_name $u {
        include /etc/nginx/stream/names.map;
    }
    server {
        listen 443;
        include /etc/nginx/stream/common.conf;
        proxy_pass $u;
    }
}
`;
    const lines = config.split('\n');
    const includes = parseNginxConfig(config).diagnostics.filter((d) => d.directive === 'include');
    expect(includes.map((d) => [d.level, d.line, d.message])).toEqual(
      ['upstreams.conf', 'app-servers.conf', 'names.map', 'common.conf'].map((file) => {
        const path = `/etc/nginx/stream/${file}`;
        return ['error', lines.findIndex((l) => l.includes(path)) + 1, `Unresolved include: ${path}. Paste file contents to resolve.`];
      }),
    );
  });
});
