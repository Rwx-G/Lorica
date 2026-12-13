/**
 * Field-level validators shared by the Edit Route drawer. Each
 * validator returns `null` on success or a short human-readable
 * error message on failure. They are intentionally tolerant - the
 * API-layer validator in Rust is the source of truth; these
 * frontend checks just catch obvious typos at blur time so the
 * operator does not click Save and get an auto-tab-switch error.
 *
 * Resolves UXUI.md findings #7 (validation au blur) + powers the
 * per-chip validation inside `ChipListInput` (#8).
 */

import { formatByteLimit } from './format';
import { HEALTH_CHECK_PATH_MAX_BYTES } from './bench-limits.generated';
import { HEADER_VALUE_REFUSED_BYTES } from './header-value-refused.generated';
import { SECURITY_PRESET_NAME_MAX_LEN, SECURITY_PRESET_NAME_PATTERN } from './name-bounds.generated';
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
  MTLS_ALLOWED_ORGANIZATIONS_MAX,
  MTLS_CA_PEM_MAX_BYTES,
  MTLS_ORGANIZATION_MAX_LEN,
  ROUTE_PATH_MAX_LEN,
} from './route-bounds.generated';

const HEADER_VALUE_REFUSED = new Set(HEADER_VALUE_REFUSED_BYTES);
const UTF8 = new TextEncoder();

/**
 * The length the API measures a text in: its bytes of UTF-8 (Rust's
 * `str::len`), where a JavaScript string's `length` counts UTF-16 units.
 */
export function utf8Length(s: string): number {
  return UTF8.encode(s).length;
}

/**
 * Validate a CIDR block or bare IPv4/IPv6 address. Accepts:
 *   192.168.1.0/24, 10.0.0.1, 2001:db8::/32, ::1
 * Does not normalise - just checks the shape.
 */
export function validateCidr(input: string): string | null {
  const s = input.trim();
  if (s.length === 0) return null;
  const slash = s.indexOf('/');
  const addr = slash === -1 ? s : s.slice(0, slash);
  const prefix = slash === -1 ? null : s.slice(slash + 1);
  if (prefix !== null) {
    if (!/^\d+$/.test(prefix)) return 'prefix length must be numeric';
    const n = Number(prefix);
    if (n < 0) return 'prefix length must be >= 0';
  }
  if (addr.includes(':')) {
    // IPv6: allow "::" shorthand, hex groups, optional zone id (%eth0)
    if (prefix !== null && Number(prefix) > 128) return 'IPv6 prefix must be <= 128';
    const addrNoZone = addr.split('%')[0];
    if (!/^[0-9a-fA-F:]+$/.test(addrNoZone)) return 'not a valid IPv6 address';
    // Very rough shape check: one "::" allowed, groups at most 8
    const parts = addrNoZone.split(':');
    if (parts.length < 3 || parts.length > 8) return 'not a valid IPv6 address';
    return null;
  }
  // IPv4
  if (prefix !== null && Number(prefix) > 32) return 'IPv4 prefix must be <= 32';
  const octets = addr.split('.');
  if (octets.length !== 4) return 'not a valid IPv4 address';
  for (const octet of octets) {
    if (!/^\d+$/.test(octet)) return 'not a valid IPv4 address';
    const v = Number(octet);
    if (v < 0 || v > 255) return 'IPv4 octet out of range (0-255)';
  }
  return null;
}

/**
 * The structure of a pattern in the Rust `regex` crate's syntax, the
 * one the proxy compiles: its capturing groups, or the first
 * structural mistake. Only structure is checked (groups, classes,
 * escapes); the JS engine is not asked, since it refuses valid Rust
 * syntax such as `(?i)` and `(?P<name>...)` and accepts constructs Rust
 * refuses. Anything subtler is the API's answer, a readable 400 the
 * form shows.
 */
function scanRegex(pattern: string): { error: string } | { groups: number } {
  let groups = 0;
  let openGroups = 0;
  let classDepth = 0;
  let i = 0;
  // Steps past the `[` (and `^`) opening a class at `i`. A `]` right
  // after the opening bracket is a literal, not the close.
  const openClass = () => {
    classDepth++;
    i += pattern[i + 1] === '^' ? 2 : 1;
    if (pattern[i] === ']') i++;
  };
  while (i < pattern.length) {
    const c = pattern[i];
    if (c === '\\') {
      if (i + 1 >= pattern.length) return { error: 'trailing backslash escapes nothing' };
      i += 2;
      continue;
    }
    if (c === '[') {
      // Rust nests classes (`[a-z[0-9]]`, `[[:alpha:]]`).
      openClass();
      continue;
    }
    if (classDepth > 0) {
      if (c === ']') classDepth--;
      i++;
      continue;
    }
    if (c === '(') {
      openGroups++;
      // `(?P<name>` and `(?<name>` capture; every other `(?` form
      // (flags, `(?:`, lookarounds Rust refuses anyway) does not.
      if (pattern[i + 1] !== '?') groups++;
      else if (pattern.startsWith('(?P<', i)) groups++;
      else if (pattern[i + 2] === '<' && pattern[i + 3] !== '=' && pattern[i + 3] !== '!') groups++;
    } else if (c === ')') {
      if (openGroups === 0) return { error: 'unopened group: `)` without a matching `(`' };
      openGroups--;
    }
    i++;
  }
  if (classDepth > 0) return { error: 'unclosed character class: `[` without a matching `]`' };
  if (openGroups > 0) return { error: 'unclosed group: `(` without a matching `)`' };
  return { groups };
}

/**
 * Validate a regex pattern written for the Rust `regex` crate. A
 * lenient structural pre-check (unbalanced groups or classes, a
 * trailing backslash): it never refuses valid Rust syntax, and what it
 * lets through that Rust refuses comes back as the API's error.
 */
export function validateRegex(input: string): string | null {
  const s = input.trim();
  if (s.length === 0) return null;
  const scan = scanRegex(s);
  return 'error' in scan ? scan.error : null;
}

/**
 * Validate an http(s) URL. Rejects anything without a scheme + host
 * (the API validator in Rust requires those too).
 */
export function validateUrl(input: string): string | null {
  const s = input.trim();
  if (s.length === 0) return null;
  if (!/^https?:\/\//i.test(s)) return 'must start with http:// or https://';
  try {
    const u = new URL(s);
    if (!u.hostname) return 'missing hostname';
    return null;
  } catch {
    return 'not a valid URL';
  }
}

/**
 * Validate an ASN. Accepts "AS15169" or "15169". 0 is reserved.
 */
export function validateAsn(input: string): string | null {
  const s = input.trim().replace(/^AS/i, '');
  if (s.length === 0) return null;
  if (!/^\d+$/.test(s)) return 'must be an integer ASN (optional AS prefix)';
  const n = Number(s);
  if (n <= 0) return 'ASN must be > 0 (AS0 is IANA-reserved)';
  if (n > 4294967295) return 'ASN must fit in a 32-bit unsigned integer';
  return null;
}

/**
 * Validate a DNS suffix used for rDNS bypass. Rejects bare TLDs,
 * leading dots, and non-printable characters.
 */
export function validateDnsSuffix(input: string): string | null {
  const s = input.trim();
  if (s.length === 0) return null;
  if (s.startsWith('.')) return 'must not start with a dot';
  if (!s.includes('.')) return 'bare TLD rejected; use e.g. googlebot.com';
  if (!/^[a-zA-Z0-9.-]+$/.test(s)) return 'only letters, digits, dashes and dots allowed';
  return null;
}

/**
 * Validate an ISO 3166-1 alpha-2 country code. Two letters,
 * case-insensitive (the API validator normalises to uppercase).
 */
export function validateIso3166Alpha2(input: string): string | null {
  const s = input.trim();
  if (s.length === 0) return null;
  if (!/^[a-zA-Z]{2}$/.test(s)) return 'must be a 2-letter ISO 3166-1 code (e.g. FR, DE)';
  return null;
}

/**
 * Validate an HTTP field-name per RFC 7230 §3.2.6 (`token`), exactly
 * as it will be sent: the text fields trim each entry before it is
 * stored, so a name reaching here with whitespace around it would be
 * stored with it, and the API refuses that. Mirrors the server-side
 * `validate_http_header_name` in lorica-api.
 */
export function validateHttpHeaderName(s: string): string | null {
  if (s.length === 0) return 'header name must not be empty';
  if (s.trim() !== s) return 'header name has whitespace around it, which an HTTP header name cannot carry';
  if (s.length > HEADER_NAME_MAX_LEN) return `header name must be <= ${HEADER_NAME_MAX_LEN} characters`;
  // RFC 7230 token: letters, digits, and !#$%&'*+-.^_`|~
  if (!/^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/.test(s)) {
    return 'header name contains a character that is not a valid HTTP field-name (RFC 7230 token)';
  }
  return null;
}

/**
 * Validate an HTTP field-value: refused when one of its UTF-8 bytes is
 * one `http::HeaderValue::from_bytes` refuses, read from the vector set
 * the API's own check is pinned to, plus any value longer than
 * `HEADER_VALUE_MAX_BYTES` bytes of UTF-8, counted as the API counts
 * them (a JavaScript string's length counts UTF-16 units). Mirrors
 * `validate_http_header_value` in lorica-api.
 */
export function validateHttpHeaderValue(input: string): string | null {
  const bytes = UTF8.encode(input);
  if (bytes.length > HEADER_VALUE_MAX_BYTES) return `header value must be <= ${HEADER_VALUE_MAX_BYTES} bytes of UTF-8`;
  const refused = bytes.find((byte) => HEADER_VALUE_REFUSED.has(byte));
  if (refused !== undefined) {
    const code = refused.toString(16).toUpperCase().padStart(2, '0');
    return `header value contains the control character 0x${code}, which an HTTP header cannot carry`;
  }
  return null;
}

/**
 * Validate an HTTP method token. Accepts any all-uppercase ASCII
 * letter sequence up to `HTTP_METHOD_MAX_LEN` characters (covers `GET`,
 * `POST`, `PATCH`, `MKCOL`, and operator-defined verbs). Mirrors
 * `validate_http_method` in lorica-config.
 */
export function validateHttpMethod(input: string): string | null {
  const s = input.trim();
  if (s.length === 0) return 'method must not be empty';
  if (s.length > HTTP_METHOD_MAX_LEN) return `method is longer than ${HTTP_METHOD_MAX_LEN} characters`;
  if (!/^[A-Z]+$/.test(s)) return 'method must be ASCII uppercase letters only (e.g. `GET`, `POST`)';
  return null;
}

/**
 * Validate a CORS origin entry. Accepts `*`, `null`, or a full
 * `scheme://host[:port]` URL without path/query/fragment. Mirrors
 * `validate_cors_origin` in lorica-api.
 */
export function validateCorsOrigin(input: string): string | null {
  const s = input.trim();
  if (s.length === 0) return null;
  if (s === '*' || s === 'null') return null;
  if (utf8Length(s) > CORS_ORIGIN_MAX_LEN) return `origin is longer than ${CORS_ORIGIN_MAX_LEN} bytes`;
  if (/\s/.test(s)) return 'origin contains whitespace';
  let rest: string;
  if (s.startsWith('http://')) rest = s.slice('http://'.length);
  else if (s.startsWith('https://')) rest = s.slice('https://'.length);
  else return 'origin must be `*`, `null`, or a `http(s)://host[:port]` URL';
  if (rest.length === 0) return 'origin must include a host after the scheme';
  if (/[/?#]/.test(rest)) return 'origin must not contain a path, query, or fragment';
  return null;
}

/**
 * Validate a comma-separated list of hostname aliases. Accepts bare
 * hostnames and leading-wildcard (`*.example.com`) entries. Mirrors
 * `validate_hostname_alias` in lorica-api.
 */
export function validateHostnameAliasList(input: string): string | null {
  const raw = input.trim();
  if (raw === '') return null;
  const entries = raw.split(/[,\n]/).map((s) => s.trim()).filter((s) => s.length > 0);
  for (let i = 0; i < entries.length; i++) {
    const err = validateHostnameAlias(entries[i]);
    if (err) return `alias #${i + 1} (${entries[i]}): ${err}`;
  }
  return null;
}

function validateHostnameAlias(value: string): string | null {
  if (value.length > DNS_NAME_MAX_LEN) return `longer than ${DNS_NAME_MAX_LEN} characters`;
  if (value.includes('://') || value.includes('/')) return 'must be a bare hostname';
  if (/\s/.test(value)) return 'contains whitespace';
  if (value.startsWith('.') || value.endsWith('.')) return 'starts or ends with a dot';
  const body = value.startsWith('*.') ? value.slice(2) : value;
  for (const label of body.split('.')) {
    if (label === '') return 'empty DNS label';
    if (label.length > DNS_LABEL_MAX_LEN) return `DNS label longer than ${DNS_LABEL_MAX_LEN} chars`;
    if (label.startsWith('-') || label.endsWith('-')) return 'DNS label starts/ends with `-`';
    if (!/^[A-Za-z0-9-]+$/.test(label)) return 'non-ASCII or invalid character in label';
  }
  return null;
}

/**
 * Validate an `error_page_html` body. Only a size cap: the runtime
 * sanitiser strips dangerous elements so we don't try to emulate it
 * on the client.
 */
export function validateErrorPageHtml(input: string): string | null {
  if (utf8Length(input) > ERROR_PAGE_HTML_MAX_BYTES) return `HTML must be <= ${ERROR_PAGE_HTML_MAX_BYTES / 1024} KiB`;
  return null;
}

/**
 * Validate a `group_name` for a Route or a Backend. Empty string
 * (after trim) is accepted as "ungrouped". Non-empty must be 1 to
 * `GROUP_NAME_MAX_LEN` of the RFC-1035-inspired identifier alphabet:
 * lowercase ASCII letters, digits, dash and underscore. Mirrors the
 * server-side `validate_group_name` in lorica-config so the UI can fail
 * fast with the same contract.
 */
export function validateGroupName(input: string): string | null {
  const s = input.trim();
  if (s === '') return null;
  if (s.length > GROUP_NAME_MAX_LEN) return `group name must be <= ${GROUP_NAME_MAX_LEN} characters`;
  if (!/^[a-z0-9_-]+$/.test(s)) {
    return 'group name may only contain ASCII lowercase letters, digits, `-` and `_`';
  }
  return null;
}

/**
 * Validate a path-prefix-style field (route `path_prefix`,
 * `strip_path_prefix`, `add_path_prefix`, path-rule paths). Empty
 * => null ("clear the field"). Non-empty value must start with
 * `/`, have no whitespace or control characters, and fit in
 * `ROUTE_PATH_MAX_LEN` bytes. Mirrors `validate_route_path` in
 * lorica-config.
 */
export function validateRoutePath(input: string): string | null {
  const s = input.trim();
  if (s === '') return null;
  if (!s.startsWith('/')) return "must start with '/'";
  if (utf8Length(s) > ROUTE_PATH_MAX_LEN) return `must be <= ${ROUTE_PATH_MAX_LEN} bytes`;
  if (/\s/.test(s)) return 'must not contain whitespace';
  for (const c of s) {
    const code = c.codePointAt(0) ?? 0;
    if (code < 0x20 || code === 0x7f) return 'contains a control character';
  }
  return null;
}

/**
 * Validate the path of a backend's HTTP health check, as sent (the form
 * trims it): required, starts with `/`, fits in
 * `HEALTH_CHECK_PATH_MAX_BYTES` bytes, no whitespace or control
 * character. Mirrors `validate_health_check_path` in lorica-config.
 */
export function validateHealthCheckPath(input: string): string | null {
  const s = input.trim();
  if (s === '') return 'an HTTP check needs a path';
  if (!s.startsWith('/')) return "must start with '/'";
  if (utf8Length(s) > HEALTH_CHECK_PATH_MAX_BYTES) return `must be <= ${HEALTH_CHECK_PATH_MAX_BYTES} bytes`;
  if (/\s/.test(s)) return 'must not contain whitespace';
  if (/\p{Cc}/u.test(s)) return 'contains a control character';
  return null;
}

/**
 * A pattern the API shares as text (`name-bounds.generated.ts`), as a
 * regular expression a whole value must match. Compiled with the `u`
 * flag, which every browser the dashboard runs in reads; the generated
 * vectors are replayed under it and under the `v` flag an input's
 * `pattern` attribute uses.
 */
export function wholeValuePattern(pattern: string): RegExp {
  return new RegExp(`^(?:${pattern})$`, 'u');
}

const SECURITY_PRESET_NAME_SHAPE = wholeValuePattern(SECURITY_PRESET_NAME_PATTERN);

/**
 * Validate a custom security header preset's name as sent (the form
 * trims it): not empty, at most `SECURITY_PRESET_NAME_MAX_LEN`, and
 * matching `SECURITY_PRESET_NAME_PATTERN`, both rendered from the API's
 * rule. A name another preset uses is the form's own check.
 */
export function validateSecurityPresetName(name: string): string | null {
  if (name === '') return 'name must not be empty';
  if (name.length > SECURITY_PRESET_NAME_MAX_LEN) return `name must be <= ${SECURITY_PRESET_NAME_MAX_LEN} characters`;
  if (!SECURITY_PRESET_NAME_SHAPE.test(name)) return 'name may only contain ASCII letters, digits, `-` and `_`';
  return null;
}

/**
 * Validate a single mTLS "allowed organization" string.
 */
export function validateMtlsOrganization(input: string): string | null {
  const s = input.trim();
  if (s.length === 0) return 'must not be empty';
  if (utf8Length(s) > MTLS_ORGANIZATION_MAX_LEN) return `longer than ${MTLS_ORGANIZATION_MAX_LEN} bytes`;
  for (const c of s) {
    const code = c.codePointAt(0) ?? 0;
    if (code < 0x20 || code === 0x7f) return 'contains a control character';
  }
  return null;
}

/**
 * Validate the one-per-line textarea `mtls_allowed_organizations`. A
 * comma belongs to the organization (`Example, Inc.`), never separates
 * two. Caps the entry count as `build_mtls_config` in lorica-api does.
 */
export function validateMtlsOrganizationList(input: string): string | null {
  const raw = input.trim();
  if (raw === '') return null;
  const parts = raw.split(/\r?\n/).map((s) => s.trim()).filter((s) => s.length > 0);
  if (parts.length > MTLS_ALLOWED_ORGANIZATIONS_MAX) {
    return `at most ${MTLS_ALLOWED_ORGANIZATIONS_MAX} organizations allowed`;
  }
  const seen = new Set<string>();
  for (let i = 0; i < parts.length; i++) {
    const err = validateMtlsOrganization(parts[i]);
    if (err) return `organization #${i + 1}: ${err}`;
    seen.add(parts[i]);
  }
  return null;
}

/**
 * Validate a PEM bundle for the `mtls_ca_cert_pem` field. The
 * authoritative check runs server-side (`build_mtls_config` parses
 * the PEM and each CERTIFICATE block as DER); this shape check
 * catches the common mistakes before the operator clicks Save:
 * missing markers, missing END, empty body, or a bundle larger
 * than the server-side cap.
 */
export function validateMtlsPemShape(input: string): string | null {
  const pem = input.trim();
  if (pem === '') return null;
  if (pem.length > MTLS_CA_PEM_MAX_BYTES) {
    return `bundle is larger than ${formatByteLimit(MTLS_CA_PEM_MAX_BYTES)}; trim to issuing CAs only`;
  }
  const begin = /-----BEGIN CERTIFICATE-----/.test(pem);
  const end = /-----END CERTIFICATE-----/.test(pem);
  if (!begin) return 'must contain at least one `-----BEGIN CERTIFICATE-----` block';
  if (!end) return 'missing `-----END CERTIFICATE-----` marker';
  return null;
}

/**
 * Validate a `key=value\nkey=value` textarea the dashboard uses for
 * `proxy_headers` / `response_headers`. Returns the first error
 * encountered (with a 1-based line number for diagnostics) or `null`
 * if every line parses as a valid HTTP header name + value pair.
 */
export function validateHeadersMapText(input: string): string | null {
  const lines = input.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (trimmed === '') continue;
    const idx = trimmed.indexOf('=');
    if (idx <= 0) {
      return `line ${i + 1}: expected \`key=value\``;
    }
    const name = trimmed.slice(0, idx).trim();
    const value = trimmed.slice(idx + 1).trim();
    const nameErr = validateHttpHeaderName(name);
    if (nameErr) return `line ${i + 1}: ${nameErr}`;
    const valueErr = validateHttpHeaderValue(value);
    if (valueErr) return `line ${i + 1}: ${valueErr}`;
  }
  return null;
}

/**
 * Validate a comma-separated list of HTTP header names. Used for
 * `proxy_headers_remove` / `response_headers_remove` /
 * `cache_vary_headers`.
 */
export function validateHttpHeaderNameList(input: string): string | null {
  const s = input.trim();
  if (s.length === 0) return null;
  const entries = s.split(',').map((e) => e.trim()).filter((e) => e.length > 0);
  for (const name of entries) {
    const err = validateHttpHeaderName(name);
    if (err) return `${name}: ${err}`;
  }
  return null;
}

/**
 * Validate a comma-separated list of HTTP methods. Used for
 * `cors_allowed_methods` and `retry_on_methods`.
 */
export function validateHttpMethodList(input: string): string | null {
  const s = input.trim();
  if (s.length === 0) return null;
  const entries = s.split(',').map((e) => e.trim()).filter((e) => e.length > 0);
  for (const method of entries) {
    const err = validateHttpMethod(method);
    if (err) return `${method}: ${err}`;
  }
  return null;
}

/**
 * Validate a comma-separated list of CORS origins.
 */
export function validateCorsOriginList(input: string): string | null {
  const s = input.trim();
  if (s.length === 0) return null;
  const entries = s.split(',').map((e) => e.trim()).filter((e) => e.length > 0);
  for (const origin of entries) {
    const err = validateCorsOrigin(origin);
    if (err) return `${origin}: ${err}`;
  }
  return null;
}

/**
 * Validate a regex replacement string against its pattern. When the
 * pattern is non-empty, rejects `$N` references to capture groups
 * that don't exist in the pattern (e.g. `$1` against `/foo` would
 * render as a literal `$1` in the rewritten output - a correctness
 * footgun the operator can't diagnose from the proxy log). `$$` in
 * the replacement is treated as a literal `$` and skipped. Mirrors
 * the server-side `validate_path_rewrite_replacement` +
 * `build_response_rewrite` logic so the UI can fail fast with the
 * same contract. `maxBytes` is the field's own length bound: the path
 * rewrite's by default, a response rewrite rule passes its own.
 */
export function validateRewriteReplacement(
  replacement: string,
  pattern: string,
  maxBytes: number = PATH_REWRITE_REPLACEMENT_MAX_LEN,
): string | null {
  if (utf8Length(replacement) > maxBytes) return `replacement longer than ${maxBytes} bytes`;
  const p = pattern.trim();
  if (p === '') return null;
  const scanned = scanRegex(p);
  // A malformed pattern is the pattern validator's to report.
  if ('error' in scanned) return null;
  const groupCount = scanned.groups;
  const scan = replacement.replace(/\$\$/g, '');
  const refRe = /\$(\d+)/g;
  let m: RegExpExecArray | null;
  while ((m = refRe.exec(scan)) !== null) {
    const n = Number(m[1]);
    if (n > groupCount) {
      return `replacement references \`$${n}\` but the pattern has only ${groupCount} capture group${groupCount === 1 ? '' : 's'}`;
    }
  }
  return null;
}

/**
 * Validate an absolute POSIX directory path. Empty => null
 * ("feature off"). Used by `geoip_db_path`, `asn_db_path`, and
 * `cert_export_dir` inputs. Mirrors `validate_abs_path` in
 * lorica-config: must start with `/`, fit in `ABSOLUTE_PATH_MAX_LEN`
 * bytes, and not contain `/../` or a trailing `/..`.
 */
export function validateAbsolutePath(input: string): string | null {
  const s = input.trim();
  if (s === '') return null;
  if (!s.startsWith('/')) return "must be an absolute path (starting with '/')";
  if (utf8Length(s) > ABSOLUTE_PATH_MAX_LEN) return `path too long (> ${ABSOLUTE_PATH_MAX_LEN} bytes)`;
  if (s.includes('/../') || s.endsWith('/..')) {
    return 'must not contain path traversal (../)';
  }
  for (const c of s) {
    const code = c.codePointAt(0) ?? 0;
    if (code < 0x20 || code === 0x7f) return 'contains a control character';
  }
  return null;
}

/**
 * Validate an octal permission mode string. Accepts `0o640`,
 * `0640`, or `640` (all parsed as octal). Empty => null. Range
 * 0..=0o777. Used by `cert_export_file_mode` and
 * `cert_export_dir_mode`. Returns `null` when valid, an error
 * string otherwise.
 */
export function validateOctalMode(input: string): string | null {
  const s = input.trim();
  if (s === '') return null;
  const raw = s.startsWith('0o') || s.startsWith('0O') ? s.slice(2) : s;
  if (!/^[0-7]+$/.test(raw)) {
    return 'mode must be octal digits (0-7) only, e.g. 640 or 0o640';
  }
  const n = parseInt(raw, 8);
  if (!Number.isFinite(n) || n < 0 || n > 0o777) {
    return 'mode must fit in 9 permission bits (0-777 octal)';
  }
  return null;
}

/**
 * Parse an octal mode string (same accepted forms as
 * `validateOctalMode`) into a decimal number. Returns `null` when
 * the input is empty or invalid; callers should run the validator
 * first for user-facing errors.
 */
export function parseOctalMode(input: string): number | null {
  const s = input.trim();
  if (s === '') return null;
  const raw = s.startsWith('0o') || s.startsWith('0O') ? s.slice(2) : s;
  if (!/^[0-7]+$/.test(raw)) return null;
  const n = parseInt(raw, 8);
  if (!Number.isFinite(n) || n < 0 || n > 0o777) return null;
  return n;
}

/**
 * Validate a non-negative POSIX numeric id (uid or gid). Empty =>
 * null ("unset"). Non-empty must parse as a decimal integer in
 * 0..=0xFFFFFFFF (`u32` on the backend).
 */
export function validatePosixId(input: string): string | null {
  const s = input.trim();
  if (s === '') return null;
  if (!/^\d+$/.test(s)) return 'must be a non-negative integer';
  const n = Number(s);
  if (!Number.isFinite(n) || n < 0 || n > 0xFFFFFFFF) {
    return 'must fit in a u32 (0..=4294967295)';
  }
  return null;
}

/**
 * Validate a cert-export ACL hostname pattern. Accepts a bare `*`
 * (match everything), a leading wildcard `*.suffix` (match any
 * hostname under `suffix`), or an exact DNS-ish hostname. Mirrors
 * `validate_pattern` in `lorica-api::routes::cert_export`.
 */
export function validateCertExportPattern(input: string): string | null {
  const s = input.trim();
  if (s === '') return 'pattern must not be empty';
  if (s.length > DNS_NAME_MAX_LEN) return `pattern must be <= ${DNS_NAME_MAX_LEN} characters`;
  if (s === '*') return null;
  let body: string;
  if (s.startsWith('*.')) {
    body = s.slice(2);
  } else if (s.includes('*')) {
    return 'pattern may only use `*` as a leading `*.` wildcard or a bare `*`';
  } else {
    body = s;
  }
  if (body === '' || body.startsWith('.') || body.endsWith('.')) {
    return 'pattern body must not start or end with a dot';
  }
  for (const label of body.split('.')) {
    if (label === '') return 'pattern contains an empty DNS label';
    if (label.length > DNS_LABEL_MAX_LEN) return `pattern has a label longer than ${DNS_LABEL_MAX_LEN} characters`;
    if (!/^[A-Za-z0-9-]+$/.test(label)) {
      return 'pattern may only contain ASCII letters, digits, `-`, `.`, and a leading `*.`';
    }
  }
  return null;
}

/**
 * Validate a `host:port` endpoint (syslog sink, Story 9.8). Empty
 * => null ("sink disabled"). Accepts a hostname or IPv4 address
 * followed by `:port`, or a bracketed IPv6 literal (`[::1]:514`).
 * Port must be 1-65535. Mirrors the server-side endpoint parser in
 * `lorica-api::settings`.
 */
export function validateHostPort(value: string): string | null {
  const s = value.trim();
  if (s === '') return null;
  let host: string;
  let portStr: string;
  if (s.startsWith('[')) {
    // Bracketed IPv6: [addr]:port
    const close = s.indexOf(']');
    if (close === -1) return 'missing closing `]` in IPv6 endpoint';
    host = s.slice(1, close);
    const rest = s.slice(close + 1);
    if (!rest.startsWith(':')) return 'expected `[ipv6]:port`';
    portStr = rest.slice(1);
    if (host === '') return 'host must not be empty';
    const addrNoZone = host.split('%')[0];
    if (!/^[0-9a-fA-F:]+$/.test(addrNoZone)) return 'not a valid IPv6 address';
  } else {
    const idx = s.lastIndexOf(':');
    if (idx === -1) return 'expected `host:port` (e.g. syslog.example.com:514)';
    host = s.slice(0, idx);
    portStr = s.slice(idx + 1);
    if (host === '') return 'host must not be empty';
    if (host.includes(':')) return 'IPv6 addresses must be bracketed, e.g. [::1]:514';
    if (/\s/.test(host)) return 'host must not contain whitespace';
  }
  if (portStr === '') return 'port must not be empty';
  if (!/^\d+$/.test(portStr)) return 'port must be numeric';
  const port = Number(portStr);
  if (port < 1 || port > 65535) return 'port must be in 1-65535';
  return null;
}

/**
 * Validate the `syslog_extra_sd` field: comma-separated `key=value`
 * pairs added as structured data to every syslog message (RFC 5424
 * SD-PARAM). Empty => null ("no extra structured data"). Keys must
 * be printable ASCII without `=`, `]`, `"` or spaces; values may
 * contain anything (the emitter escapes them).
 */
export function validateExtraSd(value: string): string | null {
  const raw = value.trim();
  if (raw === '') return null;
  const pairs = raw.split(',').map((s) => s.trim()).filter((s) => s.length > 0);
  if (pairs.length === 0) return 'expected `key=value` pairs separated by commas';
  for (let i = 0; i < pairs.length; i++) {
    const pair = pairs[i];
    const idx = pair.indexOf('=');
    if (idx === -1) return `pair #${i + 1} (${pair}): expected \`key=value\``;
    if (idx === 0) return `pair #${i + 1}: key must not be empty`;
    const key = pair.slice(0, idx);
    for (const c of key) {
      const code = c.codePointAt(0) ?? 0;
      if (code <= 0x20 || code > 0x7e || c === '=' || c === ']' || c === '"') {
        return `pair #${i + 1} (${key}): key must be printable ASCII without \`=\`, \`]\`, \`"\` or spaces`;
      }
    }
  }
  return null;
}

/** An inclusive integer range a settings field accepts; a `null` end is not bounded. */
export interface SettingsBound {
  min: number | null;
  max: number | null;
}

/**
 * The bounds of a global-settings field, read from the server's
 * `GET /settings/schema` answer (Story 8.10 AC #7). An end the schema
 * does not state is `null`, the field's whole range before the schema
 * has loaded: the form holds no bound of its own, since a copy of the
 * server's would drift from it, and the server's answer to a save
 * still names the range.
 */
export function settingsBound(
  schema: Record<string, { min?: number; max?: number } | undefined>,
  field: string,
): SettingsBound {
  const f = schema[field];
  return {
    min: typeof f?.min === 'number' ? f.min : null,
    max: typeof f?.max === 'number' ? f.max : null,
  };
}

/**
 * The server's default of a numeric global-settings field, as
 * `GET /settings/schema` publishes it (`GlobalSettings::default`), for
 * a hint to state rather than restate; null until the schema lists one.
 */
export function settingsNumberDefault(
  schema: Record<string, { default?: unknown } | undefined>,
  field: string,
): number | null {
  const value = schema[field]?.default;
  return typeof value === 'number' ? value : null;
}

/**
 * The server's default of a boolean global-settings field, as
 * `GET /settings/schema` publishes it; null until the schema lists one.
 */
export function settingsBooleanDefault(
  schema: Record<string, { default?: unknown } | undefined>,
  field: string,
): boolean | null {
  const value = schema[field]?.default;
  return typeof value === 'boolean' ? value : null;
}

/**
 * Whether `value` is the server's default of an enum or string
 * global-settings field, as `GET /settings/schema` publishes it; false
 * until the schema lists one.
 */
export function isSettingsDefault(
  schema: Record<string, { default?: unknown } | undefined>,
  field: string,
  value: string,
): boolean {
  return schema[field]?.default === value;
}

/**
 * Validate an integer settings input against `bound`. Empty => null
 * (the field is left as it is).
 */
export function integerInRange(raw: number | string, bound: SettingsBound): string | null {
  const str = String(raw).trim();
  if (str === '') return null;
  const n = Number(str);
  const { min, max } = bound;
  const inRange = Number.isInteger(n) && (min === null || n >= min) && (max === null || n <= max);
  if (inRange) return null;
  if (min !== null && max !== null) return `value must be an integer in ${min}..${max}`;
  if (min !== null) return `value must be an integer of at least ${min}`;
  if (max !== null) return `value must be an integer of at most ${max}`;
  return 'value must be an integer';
}
