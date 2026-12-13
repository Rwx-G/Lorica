import { describe, it, expect } from 'vitest';
import {
  integerInRange,
  isSettingsDefault,
  parseOctalMode,
  settingsBooleanDefault,
  settingsBound,
  settingsNumberDefault,
  validateAbsolutePath,
  validateCertExportPattern,
  validateCorsOrigin,
  validateErrorPageHtml,
  validateGroupName,
  validateHostnameAliasList,
  validateRewriteReplacement,
  validateRoutePath,
  validateExtraSd,
  validateHeadersMapText,
  validateHealthCheckPath,
  validateHostPort,
  validateHttpHeaderName,
  validateHttpHeaderNameList,
  validateHttpHeaderValue,
  validateHttpMethod,
  validateOctalMode,
  validatePosixId,
} from './validators';
import { HEADER_VALUE_REFUSED_BYTES } from './header-value-refused.generated';
import { HEALTH_CHECK_PATH_MAX_BYTES } from './bench-limits.generated';
import {
  ABSOLUTE_PATH_MAX_LEN,
  CORS_ORIGIN_MAX_LEN,
  DNS_LABEL_MAX_LEN,
  DNS_NAME_MAX_LEN,
  ERROR_PAGE_HTML_MAX_BYTES,
  GROUP_NAME_MAX_LEN,
  HEADER_NAME_MAX_LEN,
  HEADER_VALUE_MAX_BYTES,
  HTTP_METHOD_MAX_LEN,
  PATH_REWRITE_REPLACEMENT_MAX_LEN,
  RESPONSE_REWRITE_REPLACEMENT_MAX_LEN,
  ROUTE_PATH_MAX_LEN,
} from './route-bounds.generated';

describe('validateHttpHeaderValue replays the bytes the API refuses', () => {
  it('holds a vector set to replay', () => {
    expect(HEADER_VALUE_REFUSED_BYTES.length).toBeGreaterThan(0);
  });

  it('refuses a value exactly when one of its ASCII characters is in the set', () => {
    for (let byte = 0; byte <= 0x7f; byte++) {
      const value = `a${String.fromCharCode(byte)}b`;
      const refused = HEADER_VALUE_REFUSED_BYTES.includes(byte);
      expect(validateHttpHeaderValue(value) !== null, `byte ${byte}`).toBe(refused);
    }
  });

  it('accepts UTF-8, whose bytes are all from 0x80 up', () => {
    expect(validateHttpHeaderValue('Zoé, Ünïcode, 💯')).toBeNull();
  });

  it('names the character a header map line holds', () => {
    expect(validateHeadersMapText('X-Good=ok\nX-Note=a\u0001b')).toBe(
      'line 2: header value contains the control character 0x01, which an HTTP header cannot carry',
    );
  });
});

describe('validateHttpHeaderValue caps the length as the API does', () => {
  it('counts bytes of UTF-8, not UTF-16 units', () => {
    const half = HEADER_VALUE_MAX_BYTES / 2;
    expect(validateHttpHeaderValue('a'.repeat(HEADER_VALUE_MAX_BYTES))).toBeNull();
    expect(validateHttpHeaderValue('a'.repeat(HEADER_VALUE_MAX_BYTES + 1))).not.toBeNull();
    // Half as many two-byte characters fill the cap; one more passes
    // it, though the string is far shorter in UTF-16 units.
    expect(validateHttpHeaderValue('é'.repeat(half))).toBeNull();
    expect(validateHttpHeaderValue('é'.repeat(half + 1))).toBe(
      `header value must be <= ${HEADER_VALUE_MAX_BYTES} bytes of UTF-8`,
    );
  });
});

/** A DNS name of exactly `length` characters, in labels of `label` characters but the last. */
function dnsName(length: number, label: number): string {
  return Array.from({ length: Math.ceil(length / label) }, () => 'a'.repeat(label)).join('.').slice(0, length);
}

describe('text fields are held to the API lengths, in the unit the API counts', () => {
  // [validator, the longest accepted value, the shortest refused one]
  const cases: [string, (s: string) => string | null, string, string][] = [
    ['CORS origin', validateCorsOrigin, 'https://' + 'a'.repeat(CORS_ORIGIN_MAX_LEN - 8), 'https://' + 'a'.repeat(CORS_ORIGIN_MAX_LEN - 7)],
    ['group name', validateGroupName, 'a'.repeat(GROUP_NAME_MAX_LEN), 'a'.repeat(GROUP_NAME_MAX_LEN + 1)],
    ['route path', validateRoutePath, '/' + 'a'.repeat(ROUTE_PATH_MAX_LEN - 1), '/' + 'a'.repeat(ROUTE_PATH_MAX_LEN)],
    // Two bytes of UTF-8 each: the API counts bytes, not characters.
    ['route path in bytes', validateRoutePath, '/' + 'é'.repeat((ROUTE_PATH_MAX_LEN - 2) / 2), '/' + 'é'.repeat(ROUTE_PATH_MAX_LEN / 2)],
    ['health check path', validateHealthCheckPath, '/' + 'a'.repeat(HEALTH_CHECK_PATH_MAX_BYTES - 1), '/' + 'a'.repeat(HEALTH_CHECK_PATH_MAX_BYTES)],
    ['health check path in bytes', validateHealthCheckPath, '/' + 'é'.repeat((HEALTH_CHECK_PATH_MAX_BYTES - 2) / 2), '/' + 'é'.repeat(HEALTH_CHECK_PATH_MAX_BYTES / 2)],
    ['absolute path', validateAbsolutePath, '/' + 'a'.repeat(ABSOLUTE_PATH_MAX_LEN - 1), '/' + 'a'.repeat(ABSOLUTE_PATH_MAX_LEN)],
    ['error page', validateErrorPageHtml, 'a'.repeat(ERROR_PAGE_HTML_MAX_BYTES), 'é'.repeat(ERROR_PAGE_HTML_MAX_BYTES / 2 + 1)],
    ['path rewrite replacement', (s) => validateRewriteReplacement(s, ''), 'a'.repeat(PATH_REWRITE_REPLACEMENT_MAX_LEN), 'a'.repeat(PATH_REWRITE_REPLACEMENT_MAX_LEN + 1)],
    ['hostname alias label', validateHostnameAliasList, `${'a'.repeat(DNS_LABEL_MAX_LEN)}.com`, `${'a'.repeat(DNS_LABEL_MAX_LEN + 1)}.com`],
    ['hostname alias', validateHostnameAliasList, dnsName(DNS_NAME_MAX_LEN, DNS_LABEL_MAX_LEN), dnsName(DNS_NAME_MAX_LEN + 1, DNS_LABEL_MAX_LEN)],
    ['cert export pattern label', validateCertExportPattern, `*.${'a'.repeat(DNS_LABEL_MAX_LEN)}.com`, `*.${'a'.repeat(DNS_LABEL_MAX_LEN + 1)}.com`],
    ['cert export pattern', validateCertExportPattern, dnsName(DNS_NAME_MAX_LEN, DNS_LABEL_MAX_LEN), dnsName(DNS_NAME_MAX_LEN + 1, DNS_LABEL_MAX_LEN)],
  ];
  for (const [what, validate, longest, refused] of cases) {
    it(`takes the longest ${what} the API takes and refuses one longer`, () => {
      expect(validate(longest), `${what} at the bound`).toBeNull();
      expect(validate(refused), `${what} past the bound`).not.toBeNull();
    });
  }

  it('holds a response rewrite replacement to its own bound, not the path rewrite one', () => {
    const between = 'a'.repeat(PATH_REWRITE_REPLACEMENT_MAX_LEN + 1);
    expect(RESPONSE_REWRITE_REPLACEMENT_MAX_LEN).toBeGreaterThan(PATH_REWRITE_REPLACEMENT_MAX_LEN);
    expect(validateRewriteReplacement(between, '(a)', RESPONSE_REWRITE_REPLACEMENT_MAX_LEN)).toBeNull();
    expect(
      validateRewriteReplacement('a'.repeat(RESPONSE_REWRITE_REPLACEMENT_MAX_LEN + 1), '(a)', RESPONSE_REWRITE_REPLACEMENT_MAX_LEN),
    ).not.toBeNull();
  });
});

describe('validateHealthCheckPath holds the path the API holds', () => {
  it('refuses a path the probe request line cannot carry, an empty one included', () => {
    for (const path of ['', 'healthz', '/a b', '/a\u0001b', '/a\u007fb']) {
      expect(validateHealthCheckPath(path), JSON.stringify(path)).not.toBeNull();
    }
    for (const path of ['/', '/healthz', ' /ready?deep=1 ']) {
      expect(validateHealthCheckPath(path), JSON.stringify(path)).toBeNull();
    }
  });
});

describe('header names and methods are held to the API lengths', () => {
  it('takes a header name up to the API bound and refuses one longer', () => {
    expect(validateHttpHeaderName('X'.repeat(HEADER_NAME_MAX_LEN))).toBeNull();
    expect(validateHttpHeaderName('X'.repeat(HEADER_NAME_MAX_LEN + 1))).not.toBeNull();
  });

  it('takes a method up to the API bound and refuses one longer', () => {
    expect(validateHttpMethod('G'.repeat(HTTP_METHOD_MAX_LEN))).toBeNull();
    expect(validateHttpMethod('G'.repeat(HTTP_METHOD_MAX_LEN + 1))).not.toBeNull();
  });
});

describe('validateHttpHeaderName checks the name as it is stored', () => {
  it('refuses whitespace around a name, which the API refuses too', () => {
    for (const name of [' X-Note', 'X-Note ', '\tX-Note']) {
      expect(validateHttpHeaderName(name), JSON.stringify(name)).not.toBeNull();
    }
    expect(validateHttpHeaderName('X-Note')).toBeNull();
  });

  it('accepts what the text fields store, which they trim before sending', () => {
    expect(validateHeadersMapText('  X-Note = a  ')).toBeNull();
    expect(validateHttpHeaderNameList(' Server , X-Powered-By ')).toBeNull();
  });
});

describe('validateAbsolutePath', () => {
  it('accepts empty string (feature off)', () => {
    expect(validateAbsolutePath('')).toBeNull();
    expect(validateAbsolutePath('   ')).toBeNull();
  });

  it('accepts a plain absolute path', () => {
    expect(validateAbsolutePath('/var/lib/lorica/exported-certs')).toBeNull();
    expect(validateAbsolutePath('/etc/lorica')).toBeNull();
  });

  it('rejects a relative path', () => {
    expect(validateAbsolutePath('var/lib/x')).toMatch(/absolute/);
    expect(validateAbsolutePath('./relative')).toMatch(/absolute/);
  });

  it('rejects path traversal', () => {
    expect(validateAbsolutePath('/var/lib/../etc/shadow')).toMatch(/traversal/);
    expect(validateAbsolutePath('/var/lib/..')).toMatch(/traversal/);
  });

  it('rejects a path too long', () => {
    const long = '/' + 'a'.repeat(ABSOLUTE_PATH_MAX_LEN);
    expect(validateAbsolutePath(long)).toMatch(/too long/);
  });

  it('rejects a control character', () => {
    expect(validateAbsolutePath('/var/lib/lo\u0001rica')).toMatch(/control/);
  });
});

describe('validateOctalMode', () => {
  it('accepts empty string', () => {
    expect(validateOctalMode('')).toBeNull();
    expect(validateOctalMode('   ')).toBeNull();
  });

  it('accepts bare octal digits', () => {
    expect(validateOctalMode('640')).toBeNull();
    expect(validateOctalMode('755')).toBeNull();
    expect(validateOctalMode('600')).toBeNull();
    expect(validateOctalMode('0')).toBeNull();
    expect(validateOctalMode('777')).toBeNull();
  });

  it('accepts leading 0 and 0o prefixes', () => {
    expect(validateOctalMode('0640')).toBeNull();
    expect(validateOctalMode('0o640')).toBeNull();
    expect(validateOctalMode('0O640')).toBeNull();
  });

  it('rejects non-octal digits', () => {
    expect(validateOctalMode('678')).toMatch(/octal/);
    expect(validateOctalMode('abc')).toMatch(/octal/);
    expect(validateOctalMode('6.4')).toMatch(/octal/);
  });

  it('rejects modes past 0o777', () => {
    expect(validateOctalMode('1000')).toMatch(/9 permission bits/);
    expect(validateOctalMode('7777')).toMatch(/9 permission bits/);
  });
});

describe('parseOctalMode', () => {
  it('returns null for empty / invalid input', () => {
    expect(parseOctalMode('')).toBeNull();
    expect(parseOctalMode('abc')).toBeNull();
    expect(parseOctalMode('9')).toBeNull();
    expect(parseOctalMode('1000')).toBeNull();
  });

  it('parses octal into decimal', () => {
    expect(parseOctalMode('640')).toBe(0o640);
    expect(parseOctalMode('0o640')).toBe(0o640);
    expect(parseOctalMode('0640')).toBe(0o640);
    expect(parseOctalMode('750')).toBe(0o750);
    expect(parseOctalMode('0')).toBe(0);
    expect(parseOctalMode('777')).toBe(0o777);
  });
});

describe('validatePosixId', () => {
  it('accepts empty string (unset)', () => {
    expect(validatePosixId('')).toBeNull();
    expect(validatePosixId('   ')).toBeNull();
  });

  it('accepts a non-negative integer', () => {
    expect(validatePosixId('0')).toBeNull();
    expect(validatePosixId('1001')).toBeNull();
    expect(validatePosixId('65534')).toBeNull();
  });

  it('rejects negatives and decimals', () => {
    expect(validatePosixId('-1')).toMatch(/non-negative/);
    expect(validatePosixId('1.5')).toMatch(/non-negative/);
    expect(validatePosixId('abc')).toMatch(/non-negative/);
  });

  it('rejects values past u32', () => {
    expect(validatePosixId('4294967296')).toMatch(/u32/);
    expect(validatePosixId('99999999999')).toMatch(/u32/);
  });

  it('accepts u32 ceiling', () => {
    expect(validatePosixId('4294967295')).toBeNull();
  });
});

describe('validateCertExportPattern', () => {
  it('accepts exact hostname, wildcard suffix, and catch-all', () => {
    expect(validateCertExportPattern('grafana.mibu.fr')).toBeNull();
    expect(validateCertExportPattern('*.mibu.fr')).toBeNull();
    expect(validateCertExportPattern('*')).toBeNull();
  });

  it('rejects an interior wildcard', () => {
    expect(validateCertExportPattern('foo.*.bar')).toMatch(/leading/);
    expect(validateCertExportPattern('*.foo.*.bar')).toMatch(/empty DNS label|leading/);
  });

  it('rejects empty input', () => {
    expect(validateCertExportPattern('')).toMatch(/not be empty/);
    expect(validateCertExportPattern('   ')).toMatch(/not be empty/);
  });

  it('rejects dots at the edges', () => {
    expect(validateCertExportPattern('.bad.com')).toMatch(/start or end with a dot/);
    expect(validateCertExportPattern('bad.com.')).toMatch(/start or end with a dot/);
  });

  it('rejects empty DNS labels', () => {
    expect(validateCertExportPattern('bad..com')).toMatch(/empty DNS label/);
  });

  it('rejects non-ASCII and underscores', () => {
    expect(validateCertExportPattern('my_group.com')).toMatch(/ASCII/);
    expect(validateCertExportPattern('café.com')).toMatch(/ASCII/);
  });

  it('rejects labels past the DNS label cap, naming it', () => {
    const long = 'a'.repeat(DNS_LABEL_MAX_LEN + 1);
    expect(validateCertExportPattern(`*.${long}.com`)).toContain(String(DNS_LABEL_MAX_LEN));
  });

  it('rejects patterns past the DNS name cap, naming it', () => {
    const long = 'a'.repeat(DNS_NAME_MAX_LEN + 1);
    expect(validateCertExportPattern(long)).toContain(String(DNS_NAME_MAX_LEN));
  });
});

describe('validateHostPort', () => {
  it('accepts empty string (sink disabled)', () => {
    expect(validateHostPort('')).toBeNull();
    expect(validateHostPort('   ')).toBeNull();
  });

  it('accepts hostname:port', () => {
    expect(validateHostPort('syslog.example.com:514')).toBeNull();
    expect(validateHostPort('localhost:1')).toBeNull();
    expect(validateHostPort('host01:65535')).toBeNull();
  });

  it('accepts IPv4:port', () => {
    expect(validateHostPort('192.0.2.10:514')).toBeNull();
    expect(validateHostPort('10.0.0.10:6514')).toBeNull();
  });

  it('accepts bracketed IPv6:port', () => {
    expect(validateHostPort('[::1]:514')).toBeNull();
    expect(validateHostPort('[2001:db8::1]:6514')).toBeNull();
  });

  it('rejects a missing port', () => {
    expect(validateHostPort('syslog.example.com')).toMatch(/host:port/);
    expect(validateHostPort('syslog.example.com:')).toMatch(/port/);
    expect(validateHostPort('[::1]')).toMatch(/port/);
  });

  it('rejects an empty host', () => {
    expect(validateHostPort(':514')).toMatch(/host/);
    expect(validateHostPort('[]:514')).toMatch(/host/);
  });

  it('rejects an unbracketed IPv6 address', () => {
    expect(validateHostPort('::1:514')).toMatch(/bracketed/);
    expect(validateHostPort('2001:db8::1:514')).toMatch(/bracketed/);
  });

  it('rejects a malformed bracketed IPv6 endpoint', () => {
    expect(validateHostPort('[::1:514')).toMatch(/closing/);
    expect(validateHostPort('[::1]514')).toMatch(/\[ipv6\]:port/);
    expect(validateHostPort('[not-hex]:514')).toMatch(/IPv6/);
  });

  it('rejects a non-numeric port', () => {
    expect(validateHostPort('host01:abc')).toMatch(/numeric/);
    expect(validateHostPort('host01:5 14')).toMatch(/numeric/);
    expect(validateHostPort('host01:-1')).toMatch(/numeric/);
  });

  it('rejects a port out of range', () => {
    expect(validateHostPort('host01:0')).toMatch(/1-65535/);
    expect(validateHostPort('host01:65536')).toMatch(/1-65535/);
    expect(validateHostPort('[::1]:70000')).toMatch(/1-65535/);
  });

  it('rejects whitespace in the host', () => {
    expect(validateHostPort('bad host:514')).toMatch(/whitespace/);
  });
});

describe('validateExtraSd', () => {
  it('accepts empty string (no extra structured data)', () => {
    expect(validateExtraSd('')).toBeNull();
    expect(validateExtraSd('   ')).toBeNull();
  });

  it('accepts a single key=value pair', () => {
    expect(validateExtraSd('env=prod')).toBeNull();
    expect(validateExtraSd('node=web01')).toBeNull();
  });

  it('accepts multiple comma-separated pairs', () => {
    expect(validateExtraSd('env=prod,region=eu-west,team=infra')).toBeNull();
    expect(validateExtraSd(' env=prod , region=eu-west ')).toBeNull();
  });

  it('accepts values containing = and special characters', () => {
    expect(validateExtraSd('query=a=b')).toBeNull();
    expect(validateExtraSd('note=hello world')).toBeNull();
  });

  it('accepts an empty value', () => {
    expect(validateExtraSd('flag=')).toBeNull();
  });

  it('rejects a pair without =', () => {
    expect(validateExtraSd('justakey')).toMatch(/key=value/);
    expect(validateExtraSd('env=prod,broken')).toMatch(/key=value/);
  });

  it('rejects an empty key', () => {
    expect(validateExtraSd('=value')).toMatch(/key must not be empty/);
  });

  it('rejects forbidden characters in the key', () => {
    expect(validateExtraSd('bad]key=1')).toMatch(/printable ASCII/);
    expect(validateExtraSd('bad"key=1')).toMatch(/printable ASCII/);
    expect(validateExtraSd('café=1')).toMatch(/printable ASCII/);
    // Control char built explicitly: a raw 0x01 byte in the source is
    // invisible in editors and fooled two review passes.
    expect(validateExtraSd('k' + String.fromCharCode(1) + 'ey=1')).toMatch(/printable ASCII/);
    expect(validateExtraSd('bad key=1')).toMatch(/printable ASCII/);
  });

  it('rejects only commas and whitespace', () => {
    expect(validateExtraSd(' , , ')).toMatch(/key=value/);
  });
});

describe('settingsBound', () => {
  it('reads both bounds from the schema', () => {
    expect(settingsBound({ f: { min: 3, max: 8 } }, 'f')).toEqual({ min: 3, max: 8 });
  });

  it('holds no bound of its own before the schema lists the field', () => {
    expect(settingsBound({}, 'f')).toEqual({ min: null, max: null });
  });

  it('leaves unbounded an end the schema does not state', () => {
    expect(settingsBound({ f: { min: 1 } }, 'f')).toEqual({ min: 1, max: null });
    expect(settingsBound({ f: { max: 9 } }, 'f')).toEqual({ min: null, max: 9 });
  });
});

describe('integerInRange', () => {
  const bound = { min: 1, max: 10 };

  it('accepts an empty input and every integer in the range, ends included', () => {
    expect(integerInRange('', bound)).toBeNull();
    expect(integerInRange(1, bound)).toBeNull();
    expect(integerInRange('10', bound)).toBeNull();
  });

  it('refuses a value outside the range or not an integer, naming the range', () => {
    for (const raw of [0, 11, '2.5', 'abc']) {
      expect(integerInRange(raw, bound)).toBe('value must be an integer in 1..10');
    }
  });

  it('holds only the floor when there is no ceiling', () => {
    const open = { min: 1, max: null };
    expect(integerInRange('2000000000', open)).toBeNull();
    expect(integerInRange(0, open)).toBe('value must be an integer of at least 1');
    expect(integerInRange('2.5', open)).toBe('value must be an integer of at least 1');
  });

  it('holds only the ceiling when there is no floor', () => {
    const capped = { min: null, max: 10 };
    expect(integerInRange(-5, capped)).toBeNull();
    expect(integerInRange(11, capped)).toBe('value must be an integer of at most 10');
  });

  it('asks only for an integer when no bound is known', () => {
    const unknown = { min: null, max: null };
    expect(integerInRange('-7', unknown)).toBeNull();
    expect(integerInRange('2.5', unknown)).toBe('value must be an integer');
  });
});

describe('settings defaults from the schema', () => {
  it('reads a numeric default, and null when the schema has none', () => {
    expect(settingsNumberDefault({ f: { default: 42 } }, 'f')).toBe(42);
    expect(settingsNumberDefault({ f: { default: 'x' } }, 'f')).toBeNull();
    expect(settingsNumberDefault({}, 'f')).toBeNull();
  });

  it('names only the value the schema publishes as the default', () => {
    expect(isSettingsDefault({ f: { default: 'udp' } }, 'f', 'udp')).toBe(true);
    expect(isSettingsDefault({ f: { default: 'udp' } }, 'f', 'tcp')).toBe(false);
    expect(isSettingsDefault({}, 'f', 'udp')).toBe(false);
  });

  it('reads a boolean default, and null when the schema has none', () => {
    expect(settingsBooleanDefault({ f: { default: true } }, 'f')).toBe(true);
    expect(settingsBooleanDefault({ f: { default: false } }, 'f')).toBe(false);
    expect(settingsBooleanDefault({ f: { default: 1 } }, 'f')).toBeNull();
    expect(settingsBooleanDefault({}, 'f')).toBeNull();
  });
});
