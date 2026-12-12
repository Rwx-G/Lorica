import { describe, it, expect } from 'vitest';
import type { RouteResponse } from './api';
import {
  validateRouteForm,
  validateRouteFormWithTab,
  validateHostname,
  validateRedirectHostname,
  routeToFormState,
  formStateToCreateRequest,
  formStateToUpdateRequest,
  getModifiedFields,
  inferTabFromBackendError,
  wafBodyScanMbToBytes,
  validateWafBodyScanMb,
  validateCompressionSettings,
  toggleCompressionEncoding,
  moveCompressionEncoding,
  ROUTE_DEFAULTS,
  WAF_BODY_SCAN_MAX_BYTES,
  WAF_BODY_SCAN_MIN_BYTES,
  WAF_BODY_SCAN_MIN_MB,
  MAX_BODY_MB_MAX,
  TAB_FIELDS,
  numberInputText,
  protectionRecordsNaming,
  validateNodeSelectorText,
  riskyRouteChanges,
  routeSummaryChips,
  type RouteFormState,
} from './route-form';
import {
  validateUrl,
  validateRegex,
  validateRewriteReplacement,
  validateHttpHeaderName,
  validateHttpHeaderValue,
  validateHttpMethod,
  validateCorsOrigin,
  validateHeadersMapText,
  validateHttpHeaderNameList,
  validateHttpMethodList,
  validateCorsOriginList,
  validateMtlsPemShape,
  validateMtlsOrganization,
  validateMtlsOrganizationList,
  validateRoutePath,
  validateHostnameAliasList,
  validateErrorPageHtml,
  validateGroupName,
} from './validators';
import { COMPRESSION_ENCODINGS, DEFAULT_COMPRESSION_LEVEL } from './compression.generated';
import { formatByteLimit } from './format';
import { HOST_SHAPE_VECTORS } from './ip-literal.generated';
import {
  BOT_COOKIE_TTL_MAX,
  DNS_LABEL_MAX_LEN,
  ERROR_PAGE_HTML_MAX_BYTES,
  FORWARD_AUTH_TIMEOUT_MS_DEFAULT,
  FORWARD_AUTH_TIMEOUT_MS_MAX,
  FORWARD_AUTH_TIMEOUT_MS_MIN,
  FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX,
  GROUP_NAME_MAX_LEN,
  HEADER_NAME_MAX_LEN,
  HEADER_VALUE_MAX_BYTES,
  MIRROR_MAX_BODY_BYTES_MAX,
  MIRROR_SAMPLE_PERCENT_DEFAULT,
  MIRROR_TIMEOUT_MS_DEFAULT,
  MIRROR_TIMEOUT_MS_MAX,
  MTLS_ALLOWED_ORGANIZATIONS_MAX,
  MTLS_CA_PEM_MAX_BYTES,
  MTLS_ORGANIZATION_MAX_LEN,
  PATH_REWRITE_REPLACEMENT_MAX_LEN,
  RESPONSE_REWRITE_MAX_BODY_CEILING,
  RESPONSE_REWRITE_PATTERN_MAX_LEN,
  RESPONSE_REWRITE_REPLACEMENT_MAX_LEN,
  ROUTE_FIELD_BOUNDS,
  ROUTE_PATH_MAX_LEN,
} from './route-bounds.generated';

// ---------------------------------------------------------------------------
// validateHostname
// ---------------------------------------------------------------------------

describe('validateHostname', () => {
  it('returns error for empty hostname', () => {
    expect(validateHostname('')).toBe('Hostname is required');
    expect(validateHostname('   ')).toBe('Hostname is required');
  });

  it('accepts catch-all hostname _', () => {
    expect(validateHostname('_')).toBe('');
  });

  it('accepts valid hostnames', () => {
    expect(validateHostname('example.com')).toBe('');
    expect(validateHostname('sub.example.com')).toBe('');
    expect(validateHostname('a.b.c.d.e')).toBe('');
    expect(validateHostname('localhost')).toBe('');
  });

  it('accepts wildcard hostnames', () => {
    expect(validateHostname('*.example.com')).toBe('');
  });

  it('rejects invalid hostnames', () => {
    expect(validateHostname('exam ple.com')).toBe('Invalid hostname');
    expect(validateHostname('-example.com')).toBe('Invalid hostname');
    // Note: example-.com is accepted by the regex (trailing hyphen in label)
    // This is a minor deviation from strict RFC but not a security concern
  });
});

describe('validateHostname, bracketed IPv6 literals', () => {
  // Every bracketed vector the API rendered from `host_shape`: an IPv6
  // literal is a valid route hostname, anything else in brackets is not.
  const bracketed = HOST_SHAPE_VECTORS.filter((v) => v.input.startsWith('[') && v.input.endsWith(']'));

  it('has bracketed vectors of both kinds to replay', () => {
    expect(bracketed.some((v) => v.kind === 'ipv6')).toBe(true);
    expect(bracketed.some((v) => v.kind !== 'ipv6')).toBe(true);
  });

  for (const v of bracketed) {
    it(`${v.kind === 'ipv6' ? 'accepts' : 'refuses'} ${v.input}`, () => {
      if (v.kind === 'ipv6') expect(validateHostname(v.input)).toBe('');
      else expect(validateHostname(v.input)).toMatch(/IPv6/);
    });
  }

  it('lets a route on an IPv6 literal save', () => {
    expect(validateRouteForm({ ...ROUTE_DEFAULTS, hostname: '[2001:db8::1]' })).toBe('');
  });
});

// ---------------------------------------------------------------------------
// validateRedirectHostname
// ---------------------------------------------------------------------------

describe('validateRedirectHostname', () => {
  it('accepts empty as "clear the field"', () => {
    expect(validateRedirectHostname('')).toBe('');
    expect(validateRedirectHostname('   ')).toBe('');
  });

  it('accepts bare hostnames', () => {
    expect(validateRedirectHostname('example.com')).toBe('');
    expect(validateRedirectHostname('www.example.com')).toBe('');
    expect(validateRedirectHostname('a-b.example.co.uk')).toBe('');
    expect(validateRedirectHostname('localhost')).toBe('');
  });

  it('trims surrounding whitespace before validating', () => {
    expect(validateRedirectHostname('  example.com  ')).toBe('');
  });

  it('rejects URL schemes with a scheme-specific message', () => {
    expect(validateRedirectHostname('https://example.com')).toMatch(/http/);
    expect(validateRedirectHostname('http://example.com')).toMatch(/http/);
  });

  it('rejects paths and trailing slashes with a path-specific message', () => {
    expect(validateRedirectHostname('example.com/')).toMatch(/path/);
    expect(validateRedirectHostname('example.com/foo')).toMatch(/path/);
  });

  it('rejects port / query / fragment / user', () => {
    expect(validateRedirectHostname('example.com:8080')).toMatch(/invalid/);
    expect(validateRedirectHostname('example.com?x=1')).toMatch(/invalid/);
    expect(validateRedirectHostname('example.com#frag')).toMatch(/invalid/);
    expect(validateRedirectHostname('user@example.com')).toMatch(/invalid/);
  });

  it('rejects leading or trailing dot', () => {
    expect(validateRedirectHostname('.example.com')).toMatch(/dot/);
    expect(validateRedirectHostname('example.com.')).toMatch(/dot/);
  });

  it('rejects consecutive dots', () => {
    expect(validateRedirectHostname('example..com')).toMatch(/empty DNS label/);
  });

  it('rejects non-ASCII or underscore', () => {
    expect(validateRedirectHostname('exämple.com')).toMatch(/ASCII/);
    expect(validateRedirectHostname('example_underscore.com')).toMatch(/ASCII/);
  });

  it('rejects label leading or trailing dash', () => {
    expect(validateRedirectHostname('-example.com')).toMatch(/`-`/);
    expect(validateRedirectHostname('example-.com')).toMatch(/`-`/);
  });
});

// ---------------------------------------------------------------------------
// validateUrl
// ---------------------------------------------------------------------------

describe('validateUrl (shared validator)', () => {
  it('accepts empty as "clear the field"', () => {
    expect(validateUrl('')).toBeNull();
    expect(validateUrl('   ')).toBeNull();
  });

  it('accepts http and https URLs with hosts', () => {
    expect(validateUrl('https://example.com')).toBeNull();
    expect(validateUrl('http://example.com/legacy')).toBeNull();
    expect(validateUrl('https://www.youtube.com/redirect?q=https://plex.rwx-g.fr/')).toBeNull();
  });

  it('rejects missing or wrong scheme', () => {
    expect(validateUrl('example.com')).toMatch(/http/);
    expect(validateUrl('//example.com')).toMatch(/http/);
    expect(validateUrl('ftp://example.com')).toMatch(/http/);
  });

  it('rejects scheme without host', () => {
    // The shared `validateUrl` uses `new URL(...)` which throws for a
    // bare scheme; accept either "missing hostname" (URL parsed but
    // hostname was empty) or "not a valid URL" (URL constructor threw)
    // as long as it's not null.
    expect(validateUrl('https://')).not.toBeNull();
  });
});

// ---------------------------------------------------------------------------
// validateRegex + validateRewriteReplacement (shared validators)
// ---------------------------------------------------------------------------

describe('validateRegex (shared validator)', () => {
  it('accepts empty', () => {
    expect(validateRegex('')).toBeNull();
  });

  it('accepts valid regex', () => {
    expect(validateRegex(String.raw`^/api/v1/(.*)$`)).toBeNull();
  });

  it('rejects invalid regex', () => {
    expect(validateRegex('(unclosed')).not.toBeNull();
  });

  // The proxy compiles with the Rust `regex` crate; the browser engine
  // refuses part of its syntax, so the form must not ask it.
  it.each([
    ['inline flags', '(?i)^/api/(.*)'],
    ['scoped flags', '(?i:foo)bar'],
    ['Python-style named group', '(?P<id>[0-9]+)'],
    ['nested class', '[a-z[0-9]]+'],
    ['POSIX class', '[[:alpha:]]+'],
    ['literal bracket first in a class', '[]a]'],
    ['escaped parenthesis', String.raw`\(literal\)`],
    ['parenthesis inside a class', '[(]'],
  ])('accepts Rust syntax: %s', (_label, pattern) => {
    expect(validateRegex(pattern)).toBeNull();
  });

  it.each([
    ['unclosed group', '(abc', /unclosed group/],
    ['unopened group', 'abc)', /unopened group/],
    ['unclosed class', '[abc', /unclosed character class/],
    ['trailing backslash', 'abc\\', /trailing backslash/],
  ])('refuses %s', (_label, pattern, message) => {
    expect(validateRegex(pattern)).toMatch(message);
  });
});

describe('validateRewriteReplacement', () => {
  it('accepts empty replacement', () => {
    expect(validateRewriteReplacement('', '')).toBeNull();
    expect(validateRewriteReplacement('', '(.*)')).toBeNull();
  });

  it('accepts in-range capture group refs', () => {
    expect(validateRewriteReplacement('/v2/$1', String.raw`^/api/v1/(.*)$`)).toBeNull();
    expect(validateRewriteReplacement('/$1/$2/$3', '^/(a)/(b)/(c)$')).toBeNull();
  });

  it('accepts $0 whole-match reference', () => {
    expect(validateRewriteReplacement('/static/$0', '^/api/')).toBeNull();
  });

  it('rejects out-of-range capture references', () => {
    expect(validateRewriteReplacement('/v2/$3', String.raw`^/api/v1/(.*)$`)).toMatch(/\$3/);
  });

  it('respects $$ escape (literal dollar)', () => {
    expect(validateRewriteReplacement('price: $$5', '^/x$')).toBeNull();
  });

  it('skips the check when no pattern is given', () => {
    expect(validateRewriteReplacement('/v2/$99', '')).toBeNull();
  });

  it('enforces the replacement cap', () => {
    expect(validateRewriteReplacement('a'.repeat(PATH_REWRITE_REPLACEMENT_MAX_LEN), '')).toBeNull();
    expect(validateRewriteReplacement('a'.repeat(PATH_REWRITE_REPLACEMENT_MAX_LEN + 1), '')).toContain(
      String(PATH_REWRITE_REPLACEMENT_MAX_LEN),
    );
  });

  it('counts Rust capture groups and skips flag groups', () => {
    expect(validateRewriteReplacement('/$1', '(?i)^/api/(.*)')).toBeNull();
    expect(validateRewriteReplacement('/$2', '(?i)^/api/(.*)')).toMatch(/\$2/);
    expect(validateRewriteReplacement('/$1', '(?P<id>[0-9]+)')).toBeNull();
    expect(validateRewriteReplacement('/$1', '[(](x)')).toBeNull();
    expect(validateRewriteReplacement('/$2', '[(](x)')).toMatch(/\$2/);
  });

  it('handles named groups without double-counting', () => {
    // `(?<name>...)` is a capturing group; `(?:...)` is not.
    expect(validateRewriteReplacement('/$1', String.raw`(?<id>\d+)`)).toBeNull();
    expect(validateRewriteReplacement('/$1', String.raw`(?:\d+)`)).toMatch(/\$1/);
  });
});

// ---------------------------------------------------------------------------
// HTTP header / method / CORS validators
// ---------------------------------------------------------------------------

describe('validateHttpHeaderName', () => {
  it('accepts RFC 7230 token chars', () => {
    expect(validateHttpHeaderName('X-Forwarded-For')).toBeNull();
    expect(validateHttpHeaderName('Content-Type')).toBeNull();
    expect(validateHttpHeaderName('X_My_Header')).toBeNull();
    expect(validateHttpHeaderName('!#$%&\'*+-.^_`|~')).toBeNull();
  });

  it('rejects whitespace and special chars', () => {
    expect(validateHttpHeaderName('X Forwarded')).not.toBeNull();
    expect(validateHttpHeaderName('X:Colon')).not.toBeNull();
    expect(validateHttpHeaderName('X\tTab')).not.toBeNull();
    expect(validateHttpHeaderName('')).not.toBeNull();
  });

  it('rejects names past the length cap', () => {
    expect(validateHttpHeaderName('a'.repeat(HEADER_NAME_MAX_LEN))).toBeNull();
    expect(validateHttpHeaderName('a'.repeat(HEADER_NAME_MAX_LEN + 1))).toContain(String(HEADER_NAME_MAX_LEN));
  });
});

describe('validateHttpHeaderValue', () => {
  it('accepts printable ASCII, tabs, and UTF-8', () => {
    expect(validateHttpHeaderValue('foo')).toBeNull();
    expect(validateHttpHeaderValue('no-cache, no-store')).toBeNull();
    expect(validateHttpHeaderValue('café')).toBeNull();
    expect(validateHttpHeaderValue('')).toBeNull();
  });

  it('rejects CR, LF, and NUL', () => {
    expect(validateHttpHeaderValue('foo\r')).not.toBeNull();
    expect(validateHttpHeaderValue('foo\n')).not.toBeNull();
    expect(validateHttpHeaderValue('foo\r\nX-Admin: yes')).not.toBeNull();
    expect(validateHttpHeaderValue('foo\0')).not.toBeNull();
  });

  it('rejects values past the byte cap', () => {
    expect(validateHttpHeaderValue('a'.repeat(HEADER_VALUE_MAX_BYTES))).toBeNull();
    expect(validateHttpHeaderValue('a'.repeat(HEADER_VALUE_MAX_BYTES + 1))).toContain(String(HEADER_VALUE_MAX_BYTES));
  });
});

describe('validateHttpMethod', () => {
  it('accepts uppercase letter tokens', () => {
    expect(validateHttpMethod('GET')).toBeNull();
    expect(validateHttpMethod('POST')).toBeNull();
    expect(validateHttpMethod('MKCOL')).toBeNull();
  });

  it('rejects lowercase, digits, and punctuation', () => {
    expect(validateHttpMethod('get')).not.toBeNull();
    expect(validateHttpMethod('GET1')).not.toBeNull();
    expect(validateHttpMethod('GET,POST')).not.toBeNull();
    expect(validateHttpMethod('')).not.toBeNull();
  });
});

describe('validateCorsOrigin', () => {
  it('accepts wildcard, null, and scheme://host[:port]', () => {
    expect(validateCorsOrigin('*')).toBeNull();
    expect(validateCorsOrigin('null')).toBeNull();
    expect(validateCorsOrigin('https://example.com')).toBeNull();
    expect(validateCorsOrigin('http://example.com:8080')).toBeNull();
  });

  it('rejects path, query, fragment', () => {
    expect(validateCorsOrigin('https://example.com/')).not.toBeNull();
    expect(validateCorsOrigin('https://example.com/foo')).not.toBeNull();
    expect(validateCorsOrigin('https://example.com?x=1')).not.toBeNull();
  });

  it('rejects bare host and bad scheme', () => {
    expect(validateCorsOrigin('example.com')).not.toBeNull();
    expect(validateCorsOrigin('ftp://example.com')).not.toBeNull();
  });
});

describe('headers + CORS list validators', () => {
  it('validateHeadersMapText catches bad name and bad value', () => {
    expect(validateHeadersMapText('X-Good=ok\nBad Name=ok')).toMatch(/Bad Name|header name/);
    // An embedded CR inside one value byte-sequence on a single line.
    // The outer newlines are the textarea record separator, but a lone
    // CR inside the value would still enable response-splitting.
    expect(validateHeadersMapText('X-Admin=foo\rbar')).toMatch(/control character 0x0D/);
    expect(validateHeadersMapText('X-No-Equals')).toMatch(/key=value/);
  });

  it('validateHeadersMapText accepts valid text and empty', () => {
    expect(validateHeadersMapText('')).toBeNull();
    expect(validateHeadersMapText('X-Forwarded-For=$remote_addr\nX-Custom=value')).toBeNull();
  });

  it('validateHttpHeaderNameList flags the first bad entry', () => {
    expect(validateHttpHeaderNameList('')).toBeNull();
    expect(validateHttpHeaderNameList('X-Good, Content-Type')).toBeNull();
    expect(validateHttpHeaderNameList('X-Good, Bad Name')).toMatch(/Bad Name/);
  });

  it('validateHttpMethodList accepts uppercase verbs', () => {
    expect(validateHttpMethodList('')).toBeNull();
    expect(validateHttpMethodList('GET, POST, DELETE')).toBeNull();
    expect(validateHttpMethodList('GET, post')).toMatch(/post/);
  });

  it('validateCorsOriginList handles wildcards and full URLs', () => {
    expect(validateCorsOriginList('')).toBeNull();
    expect(validateCorsOriginList('*')).toBeNull();
    expect(validateCorsOriginList('https://a.com, https://b.com')).toBeNull();
    expect(validateCorsOriginList('https://a.com, example.com')).toMatch(/example.com/);
  });
});

// ---------------------------------------------------------------------------
// mTLS validators
// ---------------------------------------------------------------------------

describe('validateMtlsPemShape', () => {
  const minimalPem = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n';

  it('accepts empty as "feature off"', () => {
    expect(validateMtlsPemShape('')).toBeNull();
    expect(validateMtlsPemShape('   ')).toBeNull();
  });

  it('accepts a shape-valid PEM', () => {
    expect(validateMtlsPemShape(minimalPem)).toBeNull();
  });

  it('rejects missing BEGIN marker', () => {
    expect(validateMtlsPemShape('hello world')).toMatch(/BEGIN/);
  });

  it('rejects missing END marker', () => {
    expect(validateMtlsPemShape('-----BEGIN CERTIFICATE-----\nAAAA\n')).toMatch(/END/);
  });

  it('rejects oversize bundle', () => {
    const big = '-----BEGIN CERTIFICATE-----\n' + 'A'.repeat(MTLS_CA_PEM_MAX_BYTES) + '\n-----END CERTIFICATE-----\n';
    expect(validateMtlsPemShape(big)).toContain(formatByteLimit(MTLS_CA_PEM_MAX_BYTES));
  });
});

describe('validateMtlsOrganization(List)', () => {
  it('accepts valid orgs and flags empty / oversize / control char', () => {
    expect(validateMtlsOrganization('Acme')).toBeNull();
    expect(validateMtlsOrganization('')).toMatch(/empty/);
    expect(validateMtlsOrganization('a'.repeat(MTLS_ORGANIZATION_MAX_LEN))).toBeNull();
    expect(validateMtlsOrganization('a'.repeat(MTLS_ORGANIZATION_MAX_LEN + 1))).toContain(String(MTLS_ORGANIZATION_MAX_LEN));
    // The API counts bytes of UTF-8: half as many two-byte characters
    // fill the bound, one more passes it.
    expect(validateMtlsOrganization('é'.repeat(MTLS_ORGANIZATION_MAX_LEN / 2))).toBeNull();
    expect(validateMtlsOrganization('é'.repeat(MTLS_ORGANIZATION_MAX_LEN / 2 + 1))).toBe(
      `longer than ${MTLS_ORGANIZATION_MAX_LEN} bytes`,
    );
    expect(validateMtlsOrganization('Acme\nInc')).toMatch(/control/);
  });

  it('list validator caps the entry count at the API bound', () => {
    const many = Array.from({ length: MTLS_ALLOWED_ORGANIZATIONS_MAX + 1 }, (_, i) => `Org${i}`).join('\n');
    expect(validateMtlsOrganizationList(many)).toContain(String(MTLS_ALLOWED_ORGANIZATIONS_MAX));
    const ok = Array.from({ length: MTLS_ALLOWED_ORGANIZATIONS_MAX }, (_, i) => `Org${i}`).join('\n');
    expect(validateMtlsOrganizationList(ok)).toBeNull();
  });

  it('list validator tolerates blank lines', () => {
    expect(validateMtlsOrganizationList('\nAcme\n\nBeta\n')).toBeNull();
  });

  it('list validator counts a comma as part of the organization', () => {
    // As many entries as the bound allows, each holding a comma, are
    // that many, not twice as many.
    const commas = Array.from({ length: MTLS_ALLOWED_ORGANIZATIONS_MAX }, (_, i) => `Org${i}, Inc.`).join('\n');
    expect(validateMtlsOrganizationList(commas)).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// validateRoutePath
// ---------------------------------------------------------------------------

describe('validateRoutePath', () => {
  it('accepts empty and well-formed paths', () => {
    expect(validateRoutePath('')).toBeNull();
    expect(validateRoutePath('   ')).toBeNull();
    expect(validateRoutePath('/')).toBeNull();
    expect(validateRoutePath('/api/v1/users')).toBeNull();
  });

  it('rejects missing leading slash', () => {
    expect(validateRoutePath('api')).toMatch(/\//);
    expect(validateRoutePath('foo/bar')).toMatch(/\//);
  });

  it('rejects whitespace and control characters', () => {
    expect(validateRoutePath('/foo bar')).toMatch(/whitespace/);
    expect(validateRoutePath('/foo\tbar')).toMatch(/whitespace/);
    expect(validateRoutePath('/foo\x01bar')).toMatch(/control/);
  });

  it('rejects paths past the length cap', () => {
    expect(validateRoutePath('/' + 'a'.repeat(ROUTE_PATH_MAX_LEN - 1))).toBeNull();
    expect(validateRoutePath('/' + 'a'.repeat(ROUTE_PATH_MAX_LEN))).toContain(String(ROUTE_PATH_MAX_LEN));
  });
});

// ---------------------------------------------------------------------------
// validateHostnameAliasList
// ---------------------------------------------------------------------------

describe('validateHostnameAliasList', () => {
  it('accepts empty and valid lists', () => {
    expect(validateHostnameAliasList('')).toBeNull();
    expect(validateHostnameAliasList('example.com, api.example.com')).toBeNull();
  });

  it('accepts leading-wildcard aliases', () => {
    expect(validateHostnameAliasList('*.example.com, *.api.example.com')).toBeNull();
  });

  it('flags the offending alias with its index', () => {
    expect(validateHostnameAliasList('example.com, https://bad.com')).toMatch(/alias #2/);
    expect(validateHostnameAliasList('example.com, bad hostname')).toMatch(/alias #2/);
  });

  it('rejects leading/trailing dot', () => {
    expect(validateHostnameAliasList('.bad.com')).toMatch(/dot/);
    expect(validateHostnameAliasList('bad.com.')).toMatch(/dot/);
  });

  it('rejects label dash boundaries', () => {
    expect(validateHostnameAliasList('-bad.com')).toMatch(/`-`/);
    expect(validateHostnameAliasList('bad-.com')).toMatch(/`-`/);
  });

  it('rejects too-long label', () => {
    expect(validateHostnameAliasList('a'.repeat(DNS_LABEL_MAX_LEN) + '.com')).toBeNull();
    expect(validateHostnameAliasList('a'.repeat(DNS_LABEL_MAX_LEN + 1) + '.com')).toContain(String(DNS_LABEL_MAX_LEN));
  });
});

// ---------------------------------------------------------------------------
// validateErrorPageHtml
// ---------------------------------------------------------------------------

describe('validateGroupName', () => {
  it('accepts empty / whitespace as ungrouped', () => {
    expect(validateGroupName('')).toBeNull();
    expect(validateGroupName('   ')).toBeNull();
  });

  it('accepts lowercase identifier alphabet', () => {
    expect(validateGroupName('prod')).toBeNull();
    expect(validateGroupName('homelab-staging')).toBeNull();
    expect(validateGroupName('my_group_42')).toBeNull();
    expect(validateGroupName('a')).toBeNull();
  });

  it('rejects uppercase', () => {
    expect(validateGroupName('PROD')).toMatch(/lowercase/);
    expect(validateGroupName('Prod')).toMatch(/lowercase/);
  });

  it('rejects whitespace and special chars', () => {
    expect(validateGroupName('my group')).toMatch(/lowercase/);
    expect(validateGroupName('my.group')).toMatch(/lowercase/);
    expect(validateGroupName('my/group')).toMatch(/lowercase/);
  });

  it('rejects oversize', () => {
    expect(validateGroupName('a'.repeat(GROUP_NAME_MAX_LEN))).toBeNull();
    expect(validateGroupName('a'.repeat(GROUP_NAME_MAX_LEN + 1))).toContain(String(GROUP_NAME_MAX_LEN));
  });
});

describe('validateErrorPageHtml', () => {
  it('accepts empty and small pages', () => {
    expect(validateErrorPageHtml('')).toBeNull();
    expect(validateErrorPageHtml('<h1>oops</h1>')).toBeNull();
  });

  it('rejects pages past the byte cap', () => {
    expect(validateErrorPageHtml('a'.repeat(ERROR_PAGE_HTML_MAX_BYTES))).toBeNull();
    expect(validateErrorPageHtml('a'.repeat(ERROR_PAGE_HTML_MAX_BYTES + 1))).toContain(
      formatByteLimit(ERROR_PAGE_HTML_MAX_BYTES),
    );
  });
});

// ---------------------------------------------------------------------------
// validateRouteForm
// ---------------------------------------------------------------------------

describe('validateRouteForm', () => {
  function makeForm(overrides: Partial<RouteFormState> = {}): RouteFormState {
    return { ...ROUTE_DEFAULTS, hostname: 'test.com', ...overrides };
  }

  it('returns empty string for valid form', () => {
    expect(validateRouteForm(makeForm())).toBe('');
  });

  it('returns error for empty hostname', () => {
    expect(validateRouteForm(makeForm({ hostname: '' }))).toBe('Hostname is required');
  });

  it('returns error for invalid path prefix', () => {
    expect(validateRouteForm(makeForm({ path_prefix: 'no-slash' }))).toMatch(/Path prefix.*\//);
  });

  it('returns error for connect timeout out of range', () => {
    expect(validateRouteForm(makeForm({ connect_timeout_s: 0 }))).toContain('Connect timeout');
    expect(validateRouteForm(makeForm({ connect_timeout_s: ROUTE_FIELD_BOUNDS.connect_timeout_s.max + 1 }))).toContain(
      'Connect timeout',
    );
  });

  it('returns error for read timeout out of range', () => {
    expect(validateRouteForm(makeForm({ read_timeout_s: 0 }))).toContain('Read timeout');
  });

  it('returns error for send timeout out of range', () => {
    expect(validateRouteForm(makeForm({ send_timeout_s: 0 }))).toContain('Send timeout');
  });

  it('returns error for negative max body size', () => {
    expect(validateRouteForm(makeForm({ max_body_mb: '-1' }))).toContain('Max body size');
  });

  it('accepts a 0 max body size, which the hint and the API read as no limit', () => {
    expect(validateRouteForm(makeForm({ max_body_mb: '0' }))).toBe('');
  });

  it('refuses a Basic auth username with no password, new or stored', () => {
    expect(validateRouteForm(makeForm({ basic_auth_username: 'alice' }))).toContain('Basic auth needs a password');
    expect(validateRouteForm(makeForm({ basic_auth_username: 'alice', basic_auth_password: 's3cret' }))).toBe('');
    expect(validateRouteForm(makeForm({ basic_auth_username: 'alice', basic_auth_has_password: true }))).toBe('');
  });

  it('returns error for invalid IP allowlist', () => {
    expect(validateRouteForm(makeForm({ ip_allowlist: 'not-an-ip' }))).toContain('IP allowlist');
  });

  it('returns error for invalid IP denylist', () => {
    expect(validateRouteForm(makeForm({ ip_denylist: 'bad' }))).toContain('IP denylist');
  });

  it('returns error for negative CORS max age', () => {
    expect(validateRouteForm(makeForm({ cors_max_age_s: '-1' }))).toContain('CORS max age');
  });

  it('passes valid IP lists', () => {
    expect(validateRouteForm(makeForm({ ip_allowlist: '10.0.0.0/8\n192.168.1.0/24' }))).toBe('');
    expect(validateRouteForm(makeForm({ ip_denylist: '::1' }))).toBe('');
  });
});

// ---------------------------------------------------------------------------
// routeToFormState
// ---------------------------------------------------------------------------

describe('routeToFormState', () => {
  const mockRoute: RouteResponse = {
    id: 'r1',
    hostname: 'app.example.com',
    path_prefix: '/api',
    backends: ['b1', 'b2'],
    certificate_id: 'cert-1',
    load_balancing: 'peak_ewma',
    waf_enabled: true,
    waf_mode: 'enforcement',
    enabled: true,
    force_https: true,
    redirect_hostname: 'www.example.com',
    redirect_to: null,
    hostname_aliases: ['alias.example.com'],
    websocket_enabled: false,
    access_log_enabled: true,
    compression_enabled: true,
    compression_encodings: ['br', 'gzip'],
    compression_gzip_level: 4,
    compression_brotli_level: 9,
    compression_zstd_level: 12,
    connect_timeout_s: 10,
    read_timeout_s: 30,
    send_timeout_s: 30,
    strip_path_prefix: '/api',
    add_path_prefix: '/v2',
    path_rewrite_pattern: null,
    path_rewrite_replacement: null,
    retry_attempts: 3,
    security_headers: 'strict',
    max_request_body_bytes: 10485760, // 10 MB
    waf_body_scan_max_bytes: 8388608, // 8 MB
    rate_limit_rps: 100,
    rate_limit_burst: 200,
    ip_allowlist: ['10.0.0.0/8'],
    ip_denylist: [],
    proxy_headers: { 'X-Custom': 'value' },
    proxy_headers_remove: ['X-Remove'],
    response_headers: {},
    response_headers_remove: [],
    cors_allowed_origins: ['*'],
    cors_allowed_methods: ['GET', 'POST'],
    cors_max_age_s: 3600,
    cache_enabled: false,
    cache_ttl_s: 300,
    cache_max_bytes: 52428800,
    max_connections: 500,
    slowloris_threshold_ms: 5000,
    auto_ban_threshold: 10,
    auto_ban_duration_s: 7200,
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
    forward_auth: null,
    mirror: null,
    response_rewrite: null,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };

  it('maps hostname and path_prefix', () => {
    const form = routeToFormState(mockRoute);
    expect(form.hostname).toBe('app.example.com');
    expect(form.path_prefix).toBe('/api');
  });

  it('maps backend_ids as a copy', () => {
    const form = routeToFormState(mockRoute);
    expect(form.backend_ids).toEqual(['b1', 'b2']);
    // Ensure it is a copy, not the same reference
    expect(form.backend_ids).not.toBe(mockRoute.backends);
  });

  it('maps certificate_id', () => {
    const form = routeToFormState(mockRoute);
    expect(form.certificate_id).toBe('cert-1');
  });

  it('maps null certificate_id to empty string', () => {
    const form = routeToFormState({ ...mockRoute, certificate_id: null });
    expect(form.certificate_id).toBe('');
  });

  it('converts max_request_body_bytes to MB', () => {
    const form = routeToFormState(mockRoute);
    expect(form.max_body_mb).toBe('10');
  });

  it('converts waf_body_scan_max_bytes to MB', () => {
    const form = routeToFormState(mockRoute);
    expect(form.waf_body_scan_max_mb).toBe('8');
  });

  it('reads case_insensitive_paths, absent as off', () => {
    expect(routeToFormState(mockRoute).case_insensitive_paths).toBe(false);
    expect(
      routeToFormState({ ...mockRoute, case_insensitive_paths: true }).case_insensitive_paths,
    ).toBe(true);
  });

  it('round-trips a stored mTLS organization holding a comma unchanged', () => {
    // A drawer save of an unrelated field must not split `Example,
    // Inc.` into `Example` and `Inc.`: that would refuse the real
    // clients and admit any certificate whose O= is either half.
    const stored = ['Example, Inc.', 'Acme Corp'];
    const pem = '-----BEGIN CERTIFICATE-----\nMIIBdummy\n-----END CERTIFICATE-----\n';
    const form = routeToFormState({
      ...mockRoute,
      mtls: { ca_cert_pem: pem, required: true, allowed_organizations: stored },
    });
    expect(validateRouteForm(form)).toBe('');
    expect(formStateToUpdateRequest(form).mtls?.allowed_organizations).toEqual(stored);
  });

  it('reads the compression encodings in order and each level, and sends them back', () => {
    const form = routeToFormState(mockRoute);
    expect(form.compression_encodings).toEqual(['br', 'gzip']);
    expect(form.compression_encodings).not.toBe(mockRoute.compression_encodings);
    expect(form.compression_gzip_level).toBe(4);
    expect(form.compression_brotli_level).toBe(9);
    expect(form.compression_zstd_level).toBe(12);
    for (const request of [formStateToUpdateRequest(form), formStateToCreateRequest(form)]) {
      expect(request.compression_encodings).toEqual(['br', 'gzip']);
      expect(request.compression_gzip_level).toBe(4);
      expect(request.compression_brotli_level).toBe(9);
      expect(request.compression_zstd_level).toBe(12);
    }
  });

  it('maps a null waf_body_scan_max_bytes to an empty field', () => {
    const form = routeToFormState({ ...mockRoute, waf_body_scan_max_bytes: null });
    expect(form.waf_body_scan_max_mb).toBe('');
  });

  it('round-trips waf_body_scan_max_bytes back to the same byte count', () => {
    const form = routeToFormState(mockRoute);
    expect(formStateToUpdateRequest(form).waf_body_scan_max_bytes).toBe(8 * 1024 * 1024);
  });

  it('round-trips an unset scan cap as the 0 the API reads as unset', () => {
    const form = routeToFormState({ ...mockRoute, waf_body_scan_max_bytes: null });
    expect(formStateToUpdateRequest(form).waf_body_scan_max_bytes).toBe(0);
  });

  it('shows a legacy rate limit as the token bucket the proxy enforces it as', () => {
    // RateLimit::from_legacy: capacity the burst, refilled at the rate.
    const form = routeToFormState({ ...mockRoute, rate_limit: null });
    expect(form.rate_limit_capacity).toBe(200);
    expect(form.rate_limit_refill_per_sec).toBe(100);
    expect(form.rate_limit_scope).toBe('per_ip');
    // No burst: the rate is the capacity.
    const noBurst = routeToFormState({ ...mockRoute, rate_limit: null, rate_limit_burst: null });
    expect(noBurst.rate_limit_capacity).toBe(100);
  });

  it('saves a legacy rate limit as rate_limit and clears the legacy pair', () => {
    const form = routeToFormState({ ...mockRoute, rate_limit: null });
    const req = formStateToUpdateRequest(form);
    expect(req.rate_limit).toEqual({ capacity: 200, refill_per_sec: 100, scope: 'per_ip' });
    expect(req.rate_limit_rps).toBe(0);
    expect(req.rate_limit_burst).toBe(0);
  });

  it('prefers the structured rate limit over the legacy pair', () => {
    const form = routeToFormState({
      ...mockRoute,
      rate_limit: { capacity: 7, refill_per_sec: 3, scope: 'per_route' },
    });
    expect(form.rate_limit_capacity).toBe(7);
    expect(form.rate_limit_scope).toBe('per_route');
  });

  it('reads the forward-auth verdict cache back', () => {
    const form = routeToFormState({
      ...mockRoute,
      forward_auth: { address: 'http://authelia/verify', timeout_ms: 2000, response_headers: [], verdict_cache_ttl_ms: 15000 },
    });
    expect(form.forward_auth_verdict_cache_ttl_ms).toBe(15000);
  });

  it('shows no rate limit when neither is set', () => {
    const form = routeToFormState({ ...mockRoute, rate_limit: null, rate_limit_rps: null, rate_limit_burst: null });
    expect(form.rate_limit_capacity).toBe('');
    expect(form.rate_limit_refill_per_sec).toBe('');
  });

  it('converts ip_allowlist to newline-separated text', () => {
    const form = routeToFormState(mockRoute);
    expect(form.ip_allowlist).toBe('10.0.0.0/8');
  });

  it('converts proxy_headers to key=value text', () => {
    const form = routeToFormState(mockRoute);
    expect(form.proxy_headers).toBe('X-Custom=value');
  });

  it('converts hostname_aliases to comma-separated text', () => {
    const form = routeToFormState(mockRoute);
    expect(form.hostname_aliases).toBe('alias.example.com');
  });

  it('converts cors fields', () => {
    const form = routeToFormState(mockRoute);
    expect(form.cors_allowed_origins).toBe('*');
    expect(form.cors_allowed_methods).toBe('GET, POST');
    expect(form.cors_max_age_s).toBe('3600');
  });

  it('converts cache_max_bytes to MB', () => {
    const form = routeToFormState(mockRoute);
    expect(form.cache_max_mb).toBe(50);
  });

  it('converts return_status null to empty string', () => {
    const form = routeToFormState(mockRoute);
    expect(form.return_status).toBe('');
  });
});

// ---------------------------------------------------------------------------
// formStateToCreateRequest
// ---------------------------------------------------------------------------

describe('formStateToCreateRequest', () => {
  it('sets hostname and path_prefix', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', path_prefix: '/app' };
    const req = formStateToCreateRequest(form);
    expect(req.hostname).toBe('test.com');
    expect(req.path_prefix).toBe('/app');
  });

  it('defaults path_prefix to /', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', path_prefix: '' };
    const req = formStateToCreateRequest(form);
    expect(req.path_prefix).toBe('/');
  });

  it('includes backend_ids when non-empty', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', backend_ids: ['b1'] };
    const req = formStateToCreateRequest(form);
    expect(req.backend_ids).toEqual(['b1']);
  });

  it('excludes backend_ids when empty', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', backend_ids: [] };
    const req = formStateToCreateRequest(form);
    expect(req.backend_ids).toBeUndefined();
  });

  it('includes certificate_id when set', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', certificate_id: 'c1' };
    const req = formStateToCreateRequest(form);
    expect(req.certificate_id).toBe('c1');
  });

  it('excludes certificate_id when empty', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', certificate_id: '' };
    const req = formStateToCreateRequest(form);
    expect(req.certificate_id).toBeUndefined();
  });

  it('never writes the legacy rate limit pair on create', () => {
    const req = formStateToCreateRequest({ ...ROUTE_DEFAULTS, hostname: 'test.com' });
    expect(req.rate_limit_rps).toBeUndefined();
    expect(req.rate_limit_burst).toBeUndefined();
  });

  it('converts max_body_mb to bytes', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', max_body_mb: '10' };
    const req = formStateToCreateRequest(form);
    expect(req.max_request_body_bytes).toBe(10 * 1024 * 1024);
  });

  it('converts ip_allowlist from newline text to array', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', ip_allowlist: '10.0.0.0/8\n192.168.0.0/16' };
    const req = formStateToCreateRequest(form);
    expect(req.ip_allowlist).toEqual(['10.0.0.0/8', '192.168.0.0/16']);
  });

  it('converts proxy_headers from text to record', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', proxy_headers: 'X-Foo=bar\nX-Baz=qux' };
    const req = formStateToCreateRequest(form);
    expect(req.proxy_headers).toEqual({ 'X-Foo': 'bar', 'X-Baz': 'qux' });
  });

  it('converts cors_allowed_origins from CSV to array', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', cors_allowed_origins: '*, https://example.com' };
    const req = formStateToCreateRequest(form);
    expect(req.cors_allowed_origins).toEqual(['*', 'https://example.com']);
  });

  it('converts cache_vary_headers CSV to string array', () => {
    const form = {
      ...ROUTE_DEFAULTS,
      hostname: 'test.com',
      cache_vary_headers: 'Accept-Encoding, Accept-Language',
    };
    const req = formStateToCreateRequest(form);
    expect(req.cache_vary_headers).toEqual(['Accept-Encoding', 'Accept-Language']);
  });

  it('excludes cache_vary_headers from create when empty', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', cache_vary_headers: '' };
    const req = formStateToCreateRequest(form);
    // Create uses undefined (so backend falls back to default) rather than
    // sending an empty array.
    expect(req.cache_vary_headers).toBeUndefined();
  });

  it('trims whitespace and drops blank entries from cache_vary_headers', () => {
    const form = {
      ...ROUTE_DEFAULTS,
      hostname: 'test.com',
      cache_vary_headers: '  Accept-Encoding ,, ,Accept-Language  ',
    };
    const req = formStateToCreateRequest(form);
    expect(req.cache_vary_headers).toEqual(['Accept-Encoding', 'Accept-Language']);
  });
});

// ---------------------------------------------------------------------------
// routeToFormState -> formState -> request round-trip
// ---------------------------------------------------------------------------

describe('header_rules', () => {
  it('drops a rule left with nothing set', () => {
    const form = {
      ...ROUTE_DEFAULTS,
      hostname: 'test.com',
      header_rules: [
        { header_name: '  ', match_type: 'exact', value: '', backend_ids: [] },
        { header_name: 'X-Tenant', match_type: 'exact', value: 'acme', backend_ids: ['b1'] },
      ],
    };
    const req = formStateToCreateRequest(form);
    expect(req.header_rules).toHaveLength(1);
    expect(req.header_rules![0].header_name).toBe('X-Tenant');
  });

  it.each([
    ['a rule left as added', { header_name: '', match_type: 'exact', value: '', backend_ids: [] }, null],
    ['a named exact rule', { header_name: 'X-Tenant', match_type: 'exact', value: 'acme', backend_ids: [] }, null],
    ['a Rust-syntax regex', { header_name: 'X-Tenant', match_type: 'regex', value: '(?i)^acme', backend_ids: [] }, null],
    ['a value without a name', { header_name: ' ', match_type: 'exact', value: 'beta', backend_ids: [] }, /name is required/],
    ['backends without a name', { header_name: '', match_type: 'exact', value: '', backend_ids: ['b1'] }, /name is required/],
    ['a malformed name', { header_name: 'X Tenant', match_type: 'exact', value: 'a', backend_ids: [] }, /header name/],
    ['an exact match without a value', { header_name: 'X-Tenant', match_type: 'exact', value: '', backend_ids: ['b1'] }, /needs a value/],
    ['an unbalanced regex', { header_name: 'X-Tenant', match_type: 'regex', value: '(beta', backend_ids: [] }, /regex value/],
  ])('Save check on %s', (_label, rule, expected) => {
    const result = validateRouteFormWithTab({ ...ROUTE_DEFAULTS, hostname: 'test.com', header_rules: [rule] });
    if (expected === null) {
      expect(result.message).toBe('');
    } else {
      expect(result.message).toMatch(/^Header rule #1: /);
      expect(result.message).toMatch(expected);
      expect(result.tab).toBe('routing');
    }
  });

  it('trims header_name but keeps value verbatim', () => {
    // Values can have meaningful leading/trailing spaces (regex patterns
    // especially). Header names cannot (HTTP grammar) so we trim.
    const form = {
      ...ROUTE_DEFAULTS,
      hostname: 'test.com',
      header_rules: [
        { header_name: ' X-Tenant ', match_type: 'prefix', value: ' acme', backend_ids: [] },
      ],
    };
    const req = formStateToCreateRequest(form);
    expect(req.header_rules![0].header_name).toBe('X-Tenant');
    expect(req.header_rules![0].value).toBe(' acme');
  });

  it('excludes header_rules from create when empty', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'test.com', header_rules: [] };
    const req = formStateToCreateRequest(form);
    expect(req.header_rules).toBeUndefined();
  });

  it('routeToFormState maps header_rules preserving match_type and backend_ids', () => {
    const mock: RouteResponse = {
      id: 'r1',
      hostname: 'a.com',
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
      cache_max_bytes: 52428800,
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
      header_rules: [
        { header_name: 'X-Tenant', match_type: 'exact', value: 'acme', backend_ids: ['b1'] },
        { header_name: 'User-Agent', match_type: 'regex', value: '^Mobile', backend_ids: [] },
      ],
      traffic_splits: [],
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    };

    const form = routeToFormState(mock);
    expect(form.header_rules).toHaveLength(2);
    expect(form.header_rules[0]).toEqual({
      header_name: 'X-Tenant',
      match_type: 'exact',
      value: 'acme',
      backend_ids: ['b1'],
      disabled: false,
    });
    expect(form.header_rules[1].match_type).toBe('regex');
    expect(form.header_rules[1].backend_ids).toEqual([]);
    expect(form.header_rules[1].disabled).toBe(false);

    const req = formStateToCreateRequest(form);
    expect(req.header_rules).toEqual([
      { header_name: 'X-Tenant', match_type: 'exact', value: 'acme', backend_ids: ['b1'] },
      { header_name: 'User-Agent', match_type: 'regex', value: '^Mobile', backend_ids: [] },
    ]);
  });

  it('routeToFormState carries disabled flag from API response', () => {
    const route: RouteResponse = {
      id: 'r-disabled',
      hostname: 'a.com',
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
      cache_max_bytes: 52428800,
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
      // Third-party tool saved a rule with a regex that only an
      // older regex-crate version could compile; server marks it
      // disabled on read. Dashboard must surface that.
      header_rules: [
        {
          header_name: 'X-Legacy',
          match_type: 'regex',
          value: '(?P<old>legacy)',
          backend_ids: [],
          disabled: true,
        },
      ],
      traffic_splits: [],
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    };
    const form = routeToFormState(route);
    expect(form.header_rules[0].disabled).toBe(true);
  });
});

describe('traffic_splits', () => {
  function canaryForm(overrides: Partial<RouteFormState> = {}): RouteFormState {
    return { ...ROUTE_DEFAULTS, hostname: 'a.com', ...overrides };
  }

  it('drops the empty "just added" split when serialising a create request', () => {
    const form = canaryForm({
      traffic_splits: [
        // Default state after clicking "+ Add" but before filling anything.
        { name: '', weight_percent: 0, backend_ids: [] },
        { name: 'v2', weight_percent: 10, backend_ids: ['b-v2'] },
      ],
    });
    const req = formStateToCreateRequest(form);
    expect(req.traffic_splits).toEqual([
      { name: 'v2', weight_percent: 10, backend_ids: ['b-v2'] },
    ]);
  });

  it('keeps non-zero-weight splits even when backend_ids is empty (API rejects)', () => {
    // If the form is in a broken state (weight set, backends forgotten),
    // we forward it so the API returns the actionable 400 rather than
    // silently dropping it and leaving the operator puzzled.
    const form = canaryForm({
      traffic_splits: [{ name: 'typo', weight_percent: 5, backend_ids: [] }],
    });
    const req = formStateToCreateRequest(form);
    expect(req.traffic_splits).toEqual([
      { name: 'typo', weight_percent: 5, backend_ids: [] },
    ]);
  });

  it('validateRouteForm rejects cumulative weight > 100', () => {
    const form = canaryForm({
      traffic_splits: [
        { name: 'a', weight_percent: 60, backend_ids: ['a'] },
        { name: 'b', weight_percent: 50, backend_ids: ['b'] },
      ],
    });
    expect(validateRouteForm(form)).toMatch(/cumulative weight must be <= 100/);
  });

  it('validateRouteForm rejects weight > 100 on a single split', () => {
    const form = canaryForm({
      traffic_splits: [{ name: 'a', weight_percent: 150, backend_ids: ['a'] }],
    });
    expect(validateRouteForm(form)).toMatch(/weight must be 0\.\.100/);
  });

  it('validateRouteForm rejects non-zero weight without backends', () => {
    const form = canaryForm({
      traffic_splits: [{ name: 'a', weight_percent: 5, backend_ids: [] }],
    });
    expect(validateRouteForm(form)).toMatch(/must select at least one backend/);
  });

  it('validateRouteForm accepts cumulative = 100', () => {
    const form = canaryForm({
      traffic_splits: [
        { name: 'a', weight_percent: 40, backend_ids: ['a'] },
        { name: 'b', weight_percent: 60, backend_ids: ['b'] },
      ],
    });
    expect(validateRouteForm(form)).toBe('');
  });

  it('routeToFormState maps response -> form and formStateToCreateRequest round-trips', () => {
    const mock: RouteResponse = {
      id: 'r1',
      hostname: 'a.com',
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
      cache_max_bytes: 52428800,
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
      traffic_splits: [
        { name: 'v2-canary', weight_percent: 5, backend_ids: ['b-v2'] },
        { name: 'v3', weight_percent: 10, backend_ids: ['b-v3a', 'b-v3b'] },
      ],
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    };
    const form = routeToFormState(mock);
    expect(form.traffic_splits).toEqual([
      { name: 'v2-canary', weight_percent: 5, backend_ids: ['b-v2'] },
      { name: 'v3', weight_percent: 10, backend_ids: ['b-v3a', 'b-v3b'] },
    ]);
    const req = formStateToCreateRequest(form);
    expect(req.traffic_splits).toEqual(mock.traffic_splits);
  });
});

describe('forward_auth', () => {
  function fa(overrides: Partial<RouteFormState> = {}): RouteFormState {
    return { ...ROUTE_DEFAULTS, hostname: 'a.com', ...overrides };
  }

  it('omits forward_auth from create when address is empty', () => {
    const req = formStateToCreateRequest(fa({ forward_auth_address: '' }));
    expect(req.forward_auth).toBeUndefined();
  });

  it('emits full ForwardAuthConfigRequest when address is set', () => {
    const req = formStateToCreateRequest(
      fa({
        forward_auth_address: 'http://authelia/verify',
        forward_auth_timeout_ms: 2000,
        forward_auth_response_headers: 'Remote-User, Remote-Groups',
      }),
    );
    expect(req.forward_auth).toEqual({
      address: 'http://authelia/verify',
      timeout_ms: 2000,
      response_headers: ['Remote-User', 'Remote-Groups'],
      verdict_cache_ttl_ms: 0,
    });
  });

  it('sends the verdict cache on every save, since the API resets an absent one to 0', () => {
    const form = fa({ forward_auth_address: 'http://authelia/verify', forward_auth_verdict_cache_ttl_ms: 15000 });
    expect(formStateToUpdateRequest(form).forward_auth?.verdict_cache_ttl_ms).toBe(15000);
    expect(validateRouteForm(form)).toBe('');
    expect(
      validateRouteForm({ ...form, forward_auth_verdict_cache_ttl_ms: FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX + 1 }),
    ).toContain('verdict cache');
  });

  it('validateRouteForm rejects non-absolute URL', () => {
    const err = validateRouteForm(fa({ forward_auth_address: '/verify' }));
    expect(err).toMatch(/http:\/\/.*host/);
  });

  it('validateRouteForm rejects scheme other than http(s)', () => {
    const err = validateRouteForm(fa({ forward_auth_address: 'ftp://a/' }));
    expect(err).toMatch(/http:\/\/.*host/);
  });

  it('validateRouteForm rejects timeout out of range', () => {
    const err = validateRouteForm(
      fa({
        forward_auth_address: 'http://a/',
        forward_auth_timeout_ms: 0,
      }),
    );
    expect(err).toContain(`timeout must be ${FORWARD_AUTH_TIMEOUT_MS_MIN}..${FORWARD_AUTH_TIMEOUT_MS_MAX}`);
  });

  it('validateRouteForm accepts valid config', () => {
    expect(
      validateRouteForm(
        fa({
          forward_auth_address: 'https://auth.example.com:9091/api/verify',
          forward_auth_timeout_ms: 3000,
          forward_auth_response_headers: 'Remote-User',
        }),
      ),
    ).toBe('');
  });

  it('validateRouteForm accepts empty address (feature disabled)', () => {
    expect(validateRouteForm(fa({ forward_auth_address: '' }))).toBe('');
  });

  it('routeToFormState maps a null forward_auth to defaults', () => {
    const form = routeToFormState({
      id: 'r',
      hostname: 'a.com',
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
      cache_max_bytes: 52428800,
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
      forward_auth: null,
    mirror: null,
    response_rewrite: null,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    });
    expect(form.forward_auth_address).toBe('');
    expect(form.forward_auth_timeout_ms).toBe(FORWARD_AUTH_TIMEOUT_MS_DEFAULT);
    expect(form.forward_auth_response_headers).toBe('');
  });
});

describe('mirror', () => {
  function mf(overrides: Partial<RouteFormState> = {}): RouteFormState {
    return { ...ROUTE_DEFAULTS, hostname: 'a.com', ...overrides };
  }

  it('omits mirror from create when backend list is empty', () => {
    const req = formStateToCreateRequest(mf({ mirror_backend_ids: [] }));
    expect(req.mirror).toBeUndefined();
  });

  it('emits full MirrorConfigRequest when backends are set', () => {
    const req = formStateToCreateRequest(
      mf({
        mirror_backend_ids: ['shadow-a', 'shadow-b'],
        mirror_sample_percent: 25,
        mirror_timeout_ms: 3000,
        mirror_max_body_bytes: 524288,
      }),
    );
    expect(req.mirror).toEqual({
      backend_ids: ['shadow-a', 'shadow-b'],
      sample_percent: 25,
      timeout_ms: 3000,
      max_body_bytes: 524288,
    });
  });

  it('validateRouteForm rejects max_body_bytes past the API ceiling', () => {
    expect(
      validateRouteForm(
        mf({
          mirror_backend_ids: ['b'],
          mirror_max_body_bytes: MIRROR_MAX_BODY_BYTES_MAX + 1,
        }),
      ),
    ).toContain(formatByteLimit(MIRROR_MAX_BODY_BYTES_MAX));
  });

  it('validateRouteForm accepts max_body_bytes = 0 (headers-only)', () => {
    expect(
      validateRouteForm(
        mf({
          mirror_backend_ids: ['b'],
          mirror_max_body_bytes: 0,
        }),
      ),
    ).toBe('');
  });

  it('validateRouteForm rejects sample percent out of range', () => {
    expect(
      validateRouteForm(
        mf({
          mirror_backend_ids: ['b'],
          mirror_sample_percent: 150,
        }),
      ),
    ).toMatch(/sample percent/);
  });

  it('validateRouteForm rejects timeout out of range', () => {
    expect(
      validateRouteForm(
        mf({
          mirror_backend_ids: ['b'],
          mirror_timeout_ms: 0,
        }),
      ),
    ).toContain(`timeout must be 1..${MIRROR_TIMEOUT_MS_MAX}`);
  });

  it('validateRouteForm accepts valid config', () => {
    expect(
      validateRouteForm(
        mf({
          mirror_backend_ids: ['b1', 'b2'],
          mirror_sample_percent: 10,
          mirror_timeout_ms: 5000,
        }),
      ),
    ).toBe('');
  });

  it('validateRouteForm accepts empty backends (feature disabled)', () => {
    expect(
      validateRouteForm(
        mf({
          mirror_backend_ids: [],
          // Even invalid values are OK when the feature is off.
          mirror_sample_percent: 999,
          mirror_timeout_ms: 0,
        }),
      ),
    ).toBe('');
  });

  it('routeToFormState maps null mirror to defaults', () => {
    const form = routeToFormState({
      id: 'r',
      hostname: 'a.com',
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
      cache_max_bytes: 52428800,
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
      forward_auth: null,
      mirror: null,
    response_rewrite: null,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    });
    expect(form.mirror_backend_ids).toEqual([]);
    expect(form.mirror_sample_percent).toBe(MIRROR_SAMPLE_PERCENT_DEFAULT);
    expect(form.mirror_timeout_ms).toBe(MIRROR_TIMEOUT_MS_DEFAULT);
  });
});

describe('response_rewrite', () => {
  function rr(overrides: Partial<RouteFormState> = {}): RouteFormState {
    return { ...ROUTE_DEFAULTS, hostname: 'a.com', ...overrides };
  }

  it('omits response_rewrite from create when rules are empty', () => {
    const req = formStateToCreateRequest(rr({ response_rewrite_rules: [] }));
    expect(req.response_rewrite).toBeUndefined();
  });

  it('drops blank-pattern rules silently on save', () => {
    const req = formStateToCreateRequest(
      rr({
        response_rewrite_rules: [
          { pattern: '', replacement: 'x', is_regex: false, max_replacements: '' },
          { pattern: 'real', replacement: 'fake', is_regex: false, max_replacements: '' },
        ],
      }),
    );
    expect(req.response_rewrite?.rules).toHaveLength(1);
    expect(req.response_rewrite?.rules[0].pattern).toBe('real');
  });

  it('parses empty max_replacements as null (unlimited)', () => {
    const req = formStateToCreateRequest(
      rr({
        response_rewrite_rules: [
          { pattern: 'p', replacement: 'r', is_regex: false, max_replacements: '' },
        ],
      }),
    );
    expect(req.response_rewrite?.rules[0].max_replacements).toBeNull();
  });

  it('parses numeric max_replacements', () => {
    const req = formStateToCreateRequest(
      rr({
        response_rewrite_rules: [
          { pattern: 'p', replacement: 'r', is_regex: false, max_replacements: '5' },
        ],
      }),
    );
    expect(req.response_rewrite?.rules[0].max_replacements).toBe(5);
  });

  it('validateRouteForm rejects empty pattern', () => {
    expect(
      validateRouteForm(
        rr({
          response_rewrite_rules: [
            { pattern: '  ', replacement: 'r', is_regex: false, max_replacements: '' },
          ],
        }),
      ),
    ).toMatch(/pattern must not be empty/);
  });

  it('validateRouteForm rejects invalid regex', () => {
    expect(
      validateRouteForm(
        rr({
          response_rewrite_rules: [
            { pattern: '(unclosed', replacement: 'r', is_regex: true, max_replacements: '' },
          ],
        }),
      ),
    ).toMatch(/invalid regex/);
  });

  it('validateRouteForm rejects zero max_replacements', () => {
    expect(
      validateRouteForm(
        rr({
          response_rewrite_rules: [
            { pattern: 'p', replacement: 'r', is_regex: false, max_replacements: '0' },
          ],
        }),
      ),
    ).toMatch(/max_replacements/);
  });

  it('validateRouteForm rejects max_body_bytes out of range', () => {
    expect(
      validateRouteForm(
        rr({
          response_rewrite_rules: [
            { pattern: 'p', replacement: 'r', is_regex: false, max_replacements: '' },
          ],
          response_rewrite_max_body_bytes: RESPONSE_REWRITE_MAX_BODY_CEILING + 1,
        }),
      ),
    ).toContain(String(RESPONSE_REWRITE_MAX_BODY_CEILING));
  });

  it('validateRouteForm accepts valid config', () => {
    expect(
      validateRouteForm(
        rr({
          response_rewrite_rules: [
            { pattern: 'internal', replacement: 'public', is_regex: false, max_replacements: '' },
            { pattern: '\\d+', replacement: '***', is_regex: true, max_replacements: '10' },
          ],
          response_rewrite_content_type_prefixes: 'text/, application/json',
        }),
      ),
    ).toBe('');
  });
});

describe('mtls', () => {
  const DUMMY_PEM = '-----BEGIN CERTIFICATE-----\nMIIBdummy\n-----END CERTIFICATE-----\n';

  function mt(overrides: Partial<RouteFormState> = {}): RouteFormState {
    return { ...ROUTE_DEFAULTS, hostname: 'a.com', ...overrides };
  }

  it('omits mtls from create when ca_cert_pem is empty', () => {
    const req = formStateToCreateRequest(mt({ mtls_ca_cert_pem: '' }));
    expect(req.mtls).toBeUndefined();
  });

  it('includes mtls on create with trimmed PEM and parsed orgs', () => {
    const req = formStateToCreateRequest(
      mt({
        mtls_ca_cert_pem: `  ${DUMMY_PEM}  `,
        mtls_required: true,
        mtls_allowed_organizations: '  Acme \r\n\n Beta \n',
      }),
    );
    expect(req.mtls?.ca_cert_pem).toBe(DUMMY_PEM.trim());
    expect(req.mtls?.required).toBe(true);
    expect(req.mtls?.allowed_organizations).toEqual(['Acme', 'Beta']);
  });

  it('keeps an organization holding a comma whole, one per line', () => {
    const req = formStateToCreateRequest(
      mt({
        mtls_ca_cert_pem: DUMMY_PEM,
        mtls_allowed_organizations: 'Example, Inc.\nAcme\nGamma,Delta',
      }),
    );
    expect(req.mtls?.allowed_organizations).toEqual(['Example, Inc.', 'Acme', 'Gamma,Delta']);
  });

  it('validateRouteForm rejects PEM without a CERTIFICATE block', () => {
    expect(
      validateRouteForm(mt({ mtls_ca_cert_pem: 'totally not a pem' })),
    ).toMatch(/BEGIN CERTIFICATE/);
  });

  it('validateRouteForm rejects oversize PEM', () => {
    expect(
      validateRouteForm(mt({ mtls_ca_cert_pem: DUMMY_PEM + 'x'.repeat(MTLS_CA_PEM_MAX_BYTES) })),
    ).toContain(formatByteLimit(MTLS_CA_PEM_MAX_BYTES));
  });

  it('validateRouteForm tolerates blank lines in the org list', () => {
    // Blank lines are an accidental keystroke; the request drops them,
    // so the server never sees them.
    expect(
      validateRouteForm(
        mt({
          mtls_ca_cert_pem: DUMMY_PEM,
          mtls_allowed_organizations: 'Acme\n\nBeta\n',
        }),
      ),
    ).toBe('');
    expect(
      validateRouteForm(
        mt({
          mtls_ca_cert_pem: DUMMY_PEM,
          mtls_allowed_organizations: '   ',
        }),
      ),
    ).toBe('');
  });

  it('validateRouteForm accepts valid config', () => {
    expect(
      validateRouteForm(
        mt({
          mtls_ca_cert_pem: DUMMY_PEM,
          mtls_required: true,
          mtls_allowed_organizations: 'Acme\nBeta',
        }),
      ),
    ).toBe('');
  });
});

describe('cache_vary_headers round-trip', () => {
  it('maps route response -> form -> create request preserving order', () => {
    const mockRoute: RouteResponse = {
      id: 'r1',
      hostname: 'a.com',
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
      cache_enabled: true,
      cache_ttl_s: 300,
      cache_max_bytes: 52428800,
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
      cache_vary_headers: ['Accept-Encoding', 'X-Tenant'],
      header_rules: [],
      traffic_splits: [],
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    };

    const form = routeToFormState(mockRoute);
    expect(form.cache_vary_headers).toBe('Accept-Encoding, X-Tenant');

    const req = formStateToCreateRequest(form);
    expect(req.cache_vary_headers).toEqual(['Accept-Encoding', 'X-Tenant']);
  });
});

// ---------------------------------------------------------------------------
// getModifiedFields
// ---------------------------------------------------------------------------

describe('getModifiedFields', () => {
  it('returns empty set for defaults', () => {
    const modified = getModifiedFields({ ...ROUTE_DEFAULTS });
    expect(modified.size).toBe(0);
  });

  it('detects changed hostname', () => {
    const form = { ...ROUTE_DEFAULTS, hostname: 'changed.com' };
    const modified = getModifiedFields(form);
    expect(modified.has('hostname')).toBe(true);
  });

  it('detects changed boolean fields', () => {
    const form = { ...ROUTE_DEFAULTS, waf_enabled: true };
    const modified = getModifiedFields(form);
    expect(modified.has('waf_enabled')).toBe(true);
  });

  it('detects changed string fields', () => {
    const form = { ...ROUTE_DEFAULTS, max_connections: '50' };
    const modified = getModifiedFields(form);
    expect(modified.has('max_connections')).toBe(true);
  });

  it('detects non-empty path_rules', () => {
    const form = {
      ...ROUTE_DEFAULTS,
      path_rules: [{
        path: '/api',
        match_type: 'prefix',
        backend_ids: [],
        cache_enabled: null,
        cache_ttl_s: null,
        response_headers: '',
        response_headers_remove: '',
        rate_limit_rps: '',
        rate_limit_burst: '',
        redirect_to: '',
        return_status: '',
      }],
    };
    const modified = getModifiedFields(form);
    expect(modified.has('path_rules')).toBe(true);
  });

  it('detects changed array fields (backend_ids)', () => {
    const form = { ...ROUTE_DEFAULTS, backend_ids: ['b1'] };
    const modified = getModifiedFields(form);
    expect(modified.has('backend_ids')).toBe(true);
  });

  it('does not detect unchanged numeric fields', () => {
    const form = { ...ROUTE_DEFAULTS, connect_timeout_s: 5 }; // same as default
    const modified = getModifiedFields(form);
    expect(modified.has('connect_timeout_s')).toBe(false);
  });
});

describe('validateRouteFormWithTab', () => {
  function base(overrides: Partial<RouteFormState> = {}): RouteFormState {
    return { ...ROUTE_DEFAULTS, hostname: 'a.com', ...overrides };
  }

  it('returns empty message + null tab on valid form', () => {
    const r = validateRouteFormWithTab(base());
    expect(r.message).toBe('');
    expect(r.tab).toBeNull();
  });

  it('accepts cache_ttl_s=0 (always-revalidate) and cache_max_mb=0 (no cap)', () => {
    // v1.5.1 follow-up : 0 is a valid runtime sentinel on both
    // fields. See the matching backend test
    // `cache_ttl_and_max_bytes_accept_zero`.
    const r = validateRouteFormWithTab(base({ cache_ttl_s: 0, cache_max_mb: 0 }));
    expect(r.message).toBe('');
    expect(r.tab).toBeNull();
  });

  it('still rejects cache_ttl_s past its cap', () => {
    const r = validateRouteFormWithTab(base({ cache_ttl_s: ROUTE_FIELD_BOUNDS.cache_ttl_s.max + 1 }));
    expect(r.message).toMatch(/Cache TTL/);
    expect(r.tab).toBe('cache');
  });

  it('attributes timeout errors to the upstream tab', () => {
    const r = validateRouteFormWithTab(base({ connect_timeout_s: ROUTE_FIELD_BOUNDS.connect_timeout_s.max + 1 }));
    expect(r.message).toMatch(/Connect timeout/);
    // Timeouts tab renamed to Upstream in the v1.4.0 UX refactor.
    expect(r.tab).toBe('upstream');
  });

  it('attributes traffic split errors to the traffic_splits tab', () => {
    const r = validateRouteFormWithTab(
      base({
        traffic_splits: [{ name: 'bad', weight_percent: 150, backend_ids: ['b1'] }],
      }),
    );
    expect(r.message).toMatch(/weight/);
    // Traffic splits got absorbed into the Routing tab in the v1.4.0 UX refactor.
    expect(r.tab).toBe('routing');
  });

  it('attributes forward auth errors to the security tab', () => {
    const r = validateRouteFormWithTab(
      base({ forward_auth_address: 'not-a-url' }),
    );
    expect(r.tab).toBe('security');
  });

  it('attributes response rewrite errors to the transform tab', () => {
    const r = validateRouteFormWithTab(
      base({
        response_rewrite_rules: [
          { pattern: '(unclosed', replacement: '', is_regex: true, max_replacements: '' },
        ],
      }),
    );
    expect(r.message).toMatch(/invalid regex/);
    // Rewrite tab absorbed into Transform in the v1.4.0 UX refactor.
    expect(r.tab).toBe('transform');
  });

  it('attributes hostname errors to the general tab', () => {
    const r = validateRouteFormWithTab(base({ hostname: '' }));
    expect(r.tab).toBe('general');
  });
});

// ---------------------------------------------------------------------------
// inferTabFromBackendError
//
// The route drawer now uses this helper to auto-switch to the offending
// tab when a server-side 400 lands (the pre-submit validator already
// handles the client-side case via validateRouteFormWithTab). Coverage
// spans every backend message shape we documented :
//   - flat field name: "max_connections must be in 0..=1000000"
//   - dotted config:   "bot_protection.cookie_ttl_s must be > 0"
//   - indexed path:    "path_rules[3].redirect_to must ..."
//   - label-prefixed:  "forward_auth_response_headers[0]: ..."
// Plus the "no match" fallback so an unknown message keeps the drawer
// on its current tab instead of jumping arbitrarily.
// ---------------------------------------------------------------------------

describe('route form bounds held to the API', () => {
  function base(overrides: Partial<RouteFormState> = {}): RouteFormState {
    return { ...ROUTE_DEFAULTS, hostname: 'a.com', ...overrides };
  }

  // [field overrides, accepted?] per bound the API states
  // (`validate_route_numeric_bounds` and the sub-resource builders).
  const cases: [string, Partial<RouteFormState>, boolean][] = [
    ['max body 0 = no limit', { max_body_mb: '0' }, true],
    ['max body at the API ceiling', { max_body_mb: String(MAX_BODY_MB_MAX) }, true],
    ['max body past the API ceiling', { max_body_mb: String(MAX_BODY_MB_MAX + 1) }, false],
    ['max body fraction, refused inline too', { max_body_mb: '0.5' }, false],
    ['max body negative', { max_body_mb: '-1' }, false],
    ['auto-ban 0 = disabled', { auto_ban_threshold: '0' }, true],
    ['auto-ban at the ceiling', { auto_ban_threshold: String(ROUTE_FIELD_BOUNDS.auto_ban_threshold.max) }, true],
    ['auto-ban past the ceiling', { auto_ban_threshold: String(ROUTE_FIELD_BOUNDS.auto_ban_threshold.max + 1) }, false],
    ['CORS max age at the ceiling', { cors_max_age_s: String(ROUTE_FIELD_BOUNDS.cors_max_age_s.max) }, true],
    ['CORS max age past the ceiling', { cors_max_age_s: String(ROUTE_FIELD_BOUNDS.cors_max_age_s.max + 1) }, false],
    ['CORS max age 0', { cors_max_age_s: '0' }, true],
    ['bot cookie TTL cleared', { bot_enabled: true, bot_cookie_ttl_s: null as unknown as number }, false],
    ['bot cookie TTL at the ceiling', { bot_enabled: true, bot_cookie_ttl_s: BOT_COOKIE_TTL_MAX }, true],
    ['bot cookie TTL past the ceiling', { bot_enabled: true, bot_cookie_ttl_s: BOT_COOKIE_TTL_MAX + 1 }, false],
    ['bot cookie TTL cleared with bot protection off', { bot_enabled: false, bot_cookie_ttl_s: null as unknown as number }, true],
    ['bypass ASNs, prefixed and bare', { bot_enabled: true, bot_bypass_asns: 'AS15169, 13335' }, true],
    ['bypass ASN with a typo', { bot_enabled: true, bot_bypass_asns: 'AS15169, foo' }, false],
    ['bypass ASN 0', { bot_enabled: true, bot_bypass_asns: '0' }, false],
    ['bypass ASN fraction', { bot_enabled: true, bot_bypass_asns: '1.5' }, false],
    ['mirror sample cleared', { mirror_backend_ids: ['b1'], mirror_sample_percent: null as unknown as number }, false],
    ['mirror max body cleared', { mirror_backend_ids: ['b1'], mirror_max_body_bytes: null as unknown as number }, false],
    ['mirror timeout cleared', { mirror_backend_ids: ['b1'], mirror_timeout_ms: null as unknown as number }, false],
    ['mirror fields ignored without a mirror backend', { mirror_sample_percent: null as unknown as number }, true],
  ];

  for (const [label, overrides, accepted] of cases) {
    it(`${accepted ? 'accepts' : 'refuses'} ${label}`, () => {
      const message = validateRouteFormWithTab(base(overrides)).message;
      if (accepted) expect(message).toBe('');
      else expect(message).not.toBe('');
    });
  }

  it('names the malformed ASN and puts the operator on its field', () => {
    const r = validateRouteFormWithTab(base({ bot_enabled: true, bot_bypass_asns: 'AS15169, AS1516x' }));
    expect(r.message).toContain('AS1516x');
    expect(r.tab).toBe('protection');
    expect(r.field).toBe('bot-bypass-asns');
  });

  it('sends a 0 max body and a 0 auto-ban, which the API reads as unset', () => {
    const req = formStateToCreateRequest(base({ max_body_mb: '0', auto_ban_threshold: '0' }));
    expect(req.max_request_body_bytes).toBe(0);
    expect(req.auto_ban_threshold).toBe(0);
  });
});

describe('inferTabFromBackendError', () => {
  it('maps max_connections to protection', () => {
    expect(inferTabFromBackendError('max_connections must be in 0..=1000000')).toBe('protection');
  });

  it('maps auto_ban_threshold to protection', () => {
    expect(inferTabFromBackendError('auto_ban_threshold must be in 0..=10000')).toBe('protection');
  });

  it('maps return_status to general', () => {
    expect(inferTabFromBackendError('return_status must be in 100..=599')).toBe('general');
  });

  it('maps connect_timeout_s to upstream', () => {
    expect(inferTabFromBackendError('connect_timeout_s must be in 1..=3600')).toBe('upstream');
  });

  it('maps cache_ttl_s to cache', () => {
    expect(inferTabFromBackendError('cache_ttl_s must be in 1..=31536000')).toBe('cache');
  });

  it('maps hostname to general', () => {
    expect(inferTabFromBackendError('hostname must not be empty')).toBe('general');
  });

  it('maps dotted bot_protection.* to protection', () => {
    expect(inferTabFromBackendError('bot_protection.cookie_ttl_s must be > 0')).toBe('protection');
    expect(inferTabFromBackendError('bot_protection.pow_difficulty must be in 14..=22')).toBe(
      'protection',
    );
  });

  it('maps dotted rate_limit.* to protection', () => {
    expect(inferTabFromBackendError('rate_limit.capacity must be > 0')).toBe('protection');
  });

  it('maps dotted mtls.* / forward_auth.* to security', () => {
    expect(inferTabFromBackendError('mtls.ca_cert_pem must contain at least one CERTIFICATE')).toBe(
      'security',
    );
    expect(inferTabFromBackendError('forward_auth.address must be an absolute URL')).toBe(
      'security',
    );
  });

  it('maps dotted response_rewrite.* to transform', () => {
    expect(
      inferTabFromBackendError('response_rewrite.rules must not be empty'),
    ).toBe('transform');
  });

  it('maps indexed path_rules[i].x to routing', () => {
    expect(inferTabFromBackendError('path_rules[3].redirect_to must be a valid URL')).toBe(
      'routing',
    );
    expect(inferTabFromBackendError('path_rules[0].path must start with /')).toBe('routing');
  });

  it('maps indexed header_rules[i] / traffic_splits[i] to routing', () => {
    expect(inferTabFromBackendError('header_rules[1].header_name must not be empty')).toBe(
      'routing',
    );
    expect(inferTabFromBackendError('traffic_splits[0]: weight_percent must be 0..=100')).toBe(
      'routing',
    );
  });

  it('returns null when the message has no recognisable field name', () => {
    expect(inferTabFromBackendError('internal server error')).toBeNull();
    expect(inferTabFromBackendError('')).toBeNull();
    expect(inferTabFromBackendError('unknown_new_field_xyz is invalid')).toBeNull();
  });

  it('trims leading whitespace before parsing', () => {
    expect(inferTabFromBackendError('   return_status must be in 100..=599')).toBe('general');
  });
});

// ---------------------------------------------------------------------------
// waf_body_scan_max_bytes (Story 10.6 AC #5 / #9)
// ---------------------------------------------------------------------------

describe('waf_body_scan_max_mb', () => {
  function form(mb: string): RouteFormState {
    return { ...ROUTE_DEFAULTS, hostname: 'test.com', waf_body_scan_max_mb: mb };
  }

  describe('wafBodyScanMbToBytes', () => {
    it('converts MB to bytes', () => {
      expect(wafBodyScanMbToBytes('8')).toBe(8 * 1024 * 1024);
    });

    it('converts the 4 KiB floor without losing precision', () => {
      expect(wafBodyScanMbToBytes(String(WAF_BODY_SCAN_MIN_MB))).toBe(WAF_BODY_SCAN_MIN_BYTES);
    });

    it('treats an empty field as unset', () => {
      expect(wafBodyScanMbToBytes('')).toBeNull();
      expect(wafBodyScanMbToBytes('   ')).toBeNull();
    });

    it('treats the server 0 sentinel as unset rather than as a value', () => {
      expect(wafBodyScanMbToBytes('0')).toBeNull();
    });

    it('treats junk as unset instead of producing a NaN payload', () => {
      expect(wafBodyScanMbToBytes('abc')).toBeNull();
    });
  });

  describe('validateWafBodyScanMb', () => {
    it('accepts an empty field and the 0 sentinel', () => {
      expect(validateWafBodyScanMb('')).toBeNull();
      expect(validateWafBodyScanMb('0')).toBeNull();
    });

    it('accepts both ends of the server range', () => {
      expect(validateWafBodyScanMb(String(WAF_BODY_SCAN_MIN_MB))).toBeNull();
      expect(validateWafBodyScanMb('64')).toBeNull();
    });

    it('rejects below 4 KiB', () => {
      expect(validateWafBodyScanMb('0.001')).toContain('WAF body scan limit');
    });

    it('rejects past 64 MiB', () => {
      expect(validateWafBodyScanMb('65')).toContain('WAF body scan limit');
    });

    it('rejects text that is not a number', () => {
      expect(validateWafBodyScanMb('abc')).toContain('must be a number');
    });
  });

  describe('form conversion', () => {
    it('sends the byte value on create', () => {
      expect(formStateToCreateRequest(form('8')).waf_body_scan_max_bytes).toBe(8 * 1024 * 1024);
    });

    it('omits the field on create when unset', () => {
      expect(formStateToCreateRequest(form('')).waf_body_scan_max_bytes).toBeUndefined();
    });

    it('sends the 0 the server normalises back to unset on update', () => {
      expect(formStateToUpdateRequest(form('')).waf_body_scan_max_bytes).toBe(0);
    });

  });

  describe('form validation', () => {
    it('blocks a save the API would answer 422 to', () => {
      expect(validateRouteForm(form(String(WAF_BODY_SCAN_MAX_BYTES)))).toContain('WAF body scan limit');
    });

    it('points the drawer at the Protection tab', () => {
      const r = validateRouteFormWithTab(form('65'));
      expect(r.message).toContain('WAF body scan limit');
      expect(r.tab).toBe('protection');
    });

    it('leaves a valid value alone', () => {
      expect(validateRouteForm(form('8'))).toBe('');
    });
  });

  it('is tracked as a modified field', () => {
    expect(getModifiedFields(form('8')).has('waf_body_scan_max_mb')).toBe(true);
  });

  it('maps a backend rejection to the Protection tab', () => {
    expect(inferTabFromBackendError('waf_body_scan_max_bytes must be in 4096..=67108864')).toBe('protection');
  });
});

describe('route compression settings', () => {
  function makeForm(overrides: Partial<RouteFormState> = {}): RouteFormState {
    return { ...ROUTE_DEFAULTS, hostname: 'test.com', compression_enabled: true, ...overrides };
  }

  it('defaults to every encoding in the generated order, each at the default level', () => {
    expect(ROUTE_DEFAULTS.compression_encodings).toEqual(COMPRESSION_ENCODINGS.map((e) => e.token));
    for (const spec of COMPRESSION_ENCODINGS) {
      expect(ROUTE_DEFAULTS[spec.levelField]).toBe(DEFAULT_COMPRESSION_LEVEL);
    }
    expect(validateCompressionSettings(makeForm())).toBeNull();
    expect(getModifiedFields(makeForm()).has('compression_encodings')).toBe(false);
  });

  it('holds each level to its own range, at both ends', () => {
    for (const spec of COMPRESSION_ENCODINGS) {
      for (const [level, valid] of [
        [spec.minLevel, true],
        [spec.maxLevel, true],
        [spec.minLevel - 1, false],
        [spec.maxLevel + 1, false],
        [2.5, false],
      ] as const) {
        const form = makeForm();
        form[spec.levelField] = level;
        const message = validateCompressionSettings(form);
        expect(message === null, `${spec.token} at ${level}`).toBe(valid);
        if (message !== null) expect(message).toContain(spec.token);
      }
    }
  });

  it('refuses an empty list and a coding listed twice', () => {
    expect(validateCompressionSettings(makeForm({ compression_encodings: [] }))).toMatch(/at least one/);
    expect(validateCompressionSettings(makeForm({ compression_encodings: ['br', 'br'] }))).toMatch(/once/);
  });

  it('reports a compression error on the Transform tab, from both validators', () => {
    const form = makeForm({ compression_gzip_level: 0 });
    expect(validateRouteFormWithTab(form).tab).toBe('transform');
    expect(validateRouteForm(form)).toContain('gzip');
  });

  it('maps a backend refusal of a level to the Transform tab', () => {
    for (const spec of COMPRESSION_ENCODINGS) {
      expect(inferTabFromBackendError(`${spec.levelField} must be in 1..=9, got 10`)).toBe('transform');
    }
    expect(inferTabFromBackendError('compression_encodings lists `br` twice')).toBe('transform');
  });

  it('adds a coding last, removes one, and reorders within the list', () => {
    expect(toggleCompressionEncoding(['gzip'], 'zstd', true)).toEqual(['gzip', 'zstd']);
    expect(toggleCompressionEncoding(['gzip', 'zstd'], 'gzip', false)).toEqual(['zstd']);
    expect(toggleCompressionEncoding(['gzip', 'zstd'], 'zstd', true)).toEqual(['gzip', 'zstd']);
    expect(moveCompressionEncoding(['gzip', 'br', 'zstd'], 'zstd', -1)).toEqual(['gzip', 'zstd', 'br']);
    expect(moveCompressionEncoding(['gzip', 'br', 'zstd'], 'gzip', -1)).toEqual(['gzip', 'br', 'zstd']);
    expect(moveCompressionEncoding(['gzip', 'br', 'zstd'], 'gzip', 5)).toEqual(['br', 'zstd', 'gzip']);
    expect(moveCompressionEncoding(['gzip'], 'br', 1)).toEqual(['gzip']);
  });

  it('marks a changed order as modified', () => {
    expect(getModifiedFields(makeForm({ compression_encodings: ['br', 'gzip', 'zstd'] })).has('compression_encodings')).toBe(true);
  });
});

describe('route drawer contract fixes (1.11.0 audit)', () => {
  function form(overrides: Partial<RouteFormState> = {}): RouteFormState {
    return { ...ROUTE_DEFAULTS, hostname: 'a.example.com', ...overrides };
  }

  it('numberInputText keeps a numeric input as text and a cleared one as empty', () => {
    expect(numberInputText(12)).toBe('12');
    expect(numberInputText(0)).toBe('0');
    expect(numberInputText(null)).toBe('');
    expect(numberInputText(undefined)).toBe('');
    expect(numberInputText('7')).toBe('7');
  });

  it('spells "inherit the global" for the spoofed AI fallback with the inherit flag on update', () => {
    const update = formStateToUpdateRequest(form({ ai_bot_spoofed_fallback: '' }));
    expect(update.ai_bot_spoofed_fallback_inherit).toBe(true);
    expect(update.ai_bot_spoofed_fallback).toBeUndefined();
    const pinned = formStateToUpdateRequest(form({ ai_bot_spoofed_fallback: 'log' }));
    expect(pinned.ai_bot_spoofed_fallback).toBe('log');
    expect(pinned.ai_bot_spoofed_fallback_inherit).toBeUndefined();
    const created = formStateToCreateRequest(form({ ai_bot_spoofed_fallback: '' }));
    expect(created.ai_bot_spoofed_fallback).toBeUndefined();
  });

  it('sends 0 retries and a 0 max age as values, and clears an emptied field with null', () => {
    const zero = formStateToUpdateRequest(form({ retry_attempts: '0', cors_max_age_s: '0' }));
    expect(zero.retry_attempts).toBe(0);
    expect(zero.cors_max_age_s).toBe(0);
    const cleared = formStateToUpdateRequest(form({ retry_attempts: '', cors_max_age_s: '' }));
    expect(cleared.retry_attempts).toBeNull();
    expect(cleared.cors_max_age_s).toBeNull();
    const created = formStateToCreateRequest(form({ retry_attempts: '', cors_max_age_s: '' }));
    expect(created.retry_attempts).toBeUndefined();
    expect(created.cors_max_age_s).toBeUndefined();
  });

  describe('a path rule path', () => {
    const rule = (path: string) => ({
      path,
      match_type: 'prefix',
      backend_ids: [],
      cache_enabled: null,
      cache_ttl_s: null,
      response_headers: '',
      response_headers_remove: '',
      rate_limit_rps: '',
      rate_limit_burst: '',
      redirect_to: '',
      return_status: '',
    });

    it('is required, as the API requires it', () => {
      for (const path of ['', '   ']) {
        const result = validateRouteFormWithTab(form({ path_rules: [rule(path)] }));
        expect(result.message, JSON.stringify(path)).toBe('Path rule #1 path: required');
        expect(result.tab).toBe('routing');
      }
    });

    it('is sent trimmed, as it was checked', () => {
      const padded = form({ path_rules: [rule('  /api  ')] });
      expect(validateRouteFormWithTab(padded).message).toBe('');
      expect(formStateToCreateRequest(padded).path_rules?.[0].path).toBe('/api');
      expect(formStateToUpdateRequest(padded).path_rules?.[0].path).toBe('/api');
    });
  });

  it('counts a response rewrite pattern and replacement in bytes, as the API does', () => {
    const withRule = (pattern: string, replacement: string) =>
      form({ response_rewrite_rules: [{ pattern, replacement, is_regex: false, max_replacements: '' }] });
    const twoBytes = (bound: number) => 'é'.repeat(bound / 2 + 1);
    expect(validateRouteFormWithTab(withRule('a', 'b')).message).toBe('');
    expect(validateRouteFormWithTab(withRule(twoBytes(RESPONSE_REWRITE_PATTERN_MAX_LEN), 'b')).message).toBe(
      `Response rewrite rule 1: pattern must be <= ${RESPONSE_REWRITE_PATTERN_MAX_LEN} bytes`,
    );
    expect(validateRouteFormWithTab(withRule('a', twoBytes(RESPONSE_REWRITE_REPLACEMENT_MAX_LEN))).message).toBe(
      `Response rewrite rule 1: replacement must be <= ${RESPONSE_REWRITE_REPLACEMENT_MAX_LEN} bytes`,
    );
  });

  it('points a path-rule error at the Routing tab, which exists', () => {
    const rule = {
      path: '/api',
      match_type: 'prefix',
      backend_ids: [],
      cache_enabled: null,
      cache_ttl_s: null,
      response_headers: '',
      response_headers_remove: '',
      rate_limit_rps: '',
      rate_limit_burst: '',
      redirect_to: '',
      return_status: '42',
    };
    const result = validateRouteFormWithTab(form({ path_rules: [rule] }));
    expect(result.message).toContain('Path rule #1');
    expect(result.tab).toBe('routing');
    expect(Object.keys(TAB_FIELDS)).toContain(result.tab);
  });

  it('maps an API message to its tab through the error-class prefix', () => {
    expect(inferTabFromBackendError('bad request: max_connections must be in 0..=1000000')).toBe('protection');
    expect(inferTabFromBackendError('unprocessable: compression_gzip_level must be 1..=9')).toBe('transform');
    expect(inferTabFromBackendError('bad request: ip_denylist: `x` is not a valid IP or CIDR')).toBe('security');
    expect(inferTabFromBackendError('bad request: basic_auth_password is required')).toBe('security');
  });

  it('lists enabled and group_name on the General tab', () => {
    expect(TAB_FIELDS.general).toEqual(expect.arrayContaining(['enabled', 'group_name', 'node_selector']));
  });

  it('keeps a cache cap under half a MiB instead of rounding it to "no cap"', () => {
    const route = routeToFormState({ ...baseRoute(), cache_max_bytes: 262_144 });
    expect(route.cache_max_mb).toBeGreaterThan(0);
    expect(formStateToUpdateRequest(route).cache_max_bytes).toBe(262_144);
  });

  it('round-trips the node selector and checks each name', () => {
    const route = routeToFormState({ ...baseRoute(), node_selector: ['edge-1', 'edge-2'] });
    expect(route.node_selector).toBe('edge-1, edge-2');
    expect(formStateToUpdateRequest(route).node_selector).toEqual(['edge-1', 'edge-2']);
    expect(formStateToUpdateRequest(form({ node_selector: '' })).node_selector).toEqual([]);
    expect(formStateToCreateRequest(form({ node_selector: '' })).node_selector).toBeUndefined();
    expect(validateNodeSelectorText('edge-1, Edge 2')).toContain('Edge 2');
    expect(validateRouteFormWithTab(form({ node_selector: 'Bad Name' })).tab).toBe('general');
  });

  it('refuses a cleared required number field instead of sending null', () => {
    const cleared = form({ cache_ttl_s: null as unknown as number });
    expect(validateRouteFormWithTab(cleared)).toEqual({
      message: expect.stringContaining('Cache TTL'),
      tab: 'cache',
      field: 'cache-ttl',
    });
    expect(validateRouteForm(form({ connect_timeout_s: null as unknown as number }))).toContain('Connect timeout');
  });

  it('checks IP list entries as addresses, not by the presence of a dot', () => {
    expect(validateRouteForm(form({ ip_denylist: '10.0.0.0/8\n192.0.2.300' }))).toContain('192.0.2.300');
    expect(validateRouteForm(form({ ip_allowlist: '10.0.0.0/8\n2001:db8::/32' }))).toBe('');
  });

  it('finds the protection records holding one of the route names', () => {
    const record = (hostname: string, aliases: string[] = []) => ({
      id: hostname,
      route_id: 'gone',
      hostname,
      hostname_aliases: aliases,
      path_prefix: '/',
      deleted_by: 'token',
      deleted_at: '2026-11-01T00:00:00Z',
      controls: [],
      readable: true,
    });
    const records = [record('shop.example.com'), record('other.example.com', ['www.example.com'])];
    expect(protectionRecordsNaming(records, { hostname: 'SHOP.example.com', hostname_aliases: '' }).map((r) => r.id))
      .toEqual(['shop.example.com']);
    expect(protectionRecordsNaming(records, { hostname: 'x.example.com', hostname_aliases: 'www.example.com' }).map((r) => r.id))
      .toEqual(['other.example.com']);
    expect(protectionRecordsNaming(records, { hostname: 'none.example.com', hostname_aliases: '' })).toEqual([]);
  });
});

function baseRoute(): RouteResponse {
  return {
    id: 'r1',
    hostname: 'a.example.com',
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
  };
}

describe('route drawer header and save note', () => {
  const labels = (form: RouteFormState) => routeSummaryChips(form).map((chip) => chip.label);

  it('chips nothing on a plain route and each armed feature once', () => {
    expect(routeSummaryChips(routeToFormState(baseRoute()))).toEqual([]);
    const armed: RouteFormState = {
      ...routeToFormState(baseRoute()),
      certificate_id: 'c1',
      force_https: true,
      waf_enabled: true,
      waf_mode: 'blocking',
      cache_enabled: true,
      cache_ttl_s: 60,
      geoip_mode: 'denylist',
      geoip_countries: 'RU, CN KP',
    };
    expect(labels(armed)).toEqual(['TLS (forced)', 'WAF blocking', 'GeoIP deny RU,CN+1', 'Cache 60s']);
  });

  it('chips Basic auth only with a password stored or entered', () => {
    const named = { ...routeToFormState(baseRoute()), basic_auth_username: 'alice' };
    expect(labels({ ...named, basic_auth_has_password: false, basic_auth_password: '' })).not.toContain('Basic auth');
    expect(labels({ ...named, basic_auth_password: 'secret' })).toContain('Basic auth');
  });

  it('notes no risk on a route not yet created nor on an unchanged one', () => {
    const saved = baseRoute();
    expect(riskyRouteChanges(null, routeToFormState(saved))).toEqual([]);
    expect(riskyRouteChanges(saved, routeToFormState(saved))).toEqual([]);
  });

  it('notes a load balancing change, a certificate change, the WAF turned off and mTLS turned required', () => {
    const saved: RouteResponse = { ...baseRoute(), waf_enabled: true };
    const form: RouteFormState = {
      ...routeToFormState(saved),
      load_balancing: saved.load_balancing === 'random' ? 'round_robin' : 'random',
      certificate_id: 'c1',
      waf_enabled: false,
      mtls_required: true,
      mtls_ca_cert_pem: '-----BEGIN CERTIFICATE-----',
    };
    const risks = riskyRouteChanges(saved, form);
    expect(risks.map((risk) => risk.split(':')[0])).toEqual([
      'Load balancing algorithm',
      'TLS certificate',
      'WAF disabled',
      'mTLS required just turned on',
    ]);
  });
});
