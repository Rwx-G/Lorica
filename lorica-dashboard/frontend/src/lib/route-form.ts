import type { RouteResponse, CreateRouteRequest, UpdateRouteRequest, PathRuleRequest, HeaderRuleRequest, TrafficSplitRequest, ForwardAuthConfigRequest, MirrorConfigRequest, ResponseRewriteConfigRequest, MtlsConfigRequest, AiBotPolicy, AiBotSpoofedFallback, RouteProtectionRecord } from './api';
import {
  validateUrl,
  validateRegex,
  validateRewriteReplacement,
  validateHeadersMapText,
  validateHttpHeaderNameList,
  validateHttpMethodList,
  validateCorsOriginList,
  validateMtlsPemShape,
  validateMtlsOrganizationList,
  validateRoutePath,
  validateHostnameAliasList,
  validateErrorPageHtml,
  validateGroupName,
  validateCidr,
  validateAsn,
  validateHttpHeaderName,
  utf8Length,
} from './validators';
import { hostShape } from './cert-san-match';
import type { DrawerChip } from './drawer';
import { geoipChipLabel, loadBalancingLabel } from './proxy-wording';
import {
  COMPRESSION_ENCODINGS,
  DEFAULT_COMPRESSION_LEVEL,
  type CompressionEncoding,
} from './compression.generated';
import {
  ACCESS_LOG_ENABLED_DEFAULT,
  AUTO_BAN_DURATION_S_DEFAULT,
  BOT_CAPTCHA_ALPHABET_DEFAULT,
  BOT_COOKIE_TTL_MAX,
  BOT_COOKIE_TTL_S_DEFAULT,
  BOT_POW_DIFFICULTY_DEFAULT,
  CACHE_ENABLED_DEFAULT,
  CACHE_MAX_BYTES_DEFAULT,
  CACHE_TTL_S_DEFAULT,
  CASE_INSENSITIVE_PATHS_DEFAULT,
  COMPRESSION_ENABLED_DEFAULT,
  CONNECT_TIMEOUT_S_DEFAULT,
  DNS_LABEL_MAX_LEN,
  DNS_NAME_MAX_LEN,
  FORCE_HTTPS_DEFAULT,
  FORWARD_AUTH_TIMEOUT_MS_DEFAULT,
  FORWARD_AUTH_TIMEOUT_MS_MAX,
  FORWARD_AUTH_TIMEOUT_MS_MIN,
  FORWARD_AUTH_VERDICT_CACHE_TTL_MS_DEFAULT,
  FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX,
  LOAD_BALANCING_DEFAULT,
  MIRROR_MAX_BODY_BYTES_DEFAULT,
  MIRROR_MAX_BODY_BYTES_MAX,
  MIRROR_SAMPLE_PERCENT_DEFAULT,
  MIRROR_TIMEOUT_MS_DEFAULT,
  MIRROR_TIMEOUT_MS_MAX,
  MTLS_REQUIRED_DEFAULT,
  PATH_PREFIX_DEFAULT,
  RATE_LIMIT_SCOPE_DEFAULT,
  READ_TIMEOUT_S_DEFAULT,
  RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT,
  RESPONSE_REWRITE_MAX_BODY_CEILING,
  RESPONSE_REWRITE_PATTERN_MAX_LEN,
  RESPONSE_REWRITE_REPLACEMENT_MAX_LEN,
  ROUTE_FIELD_BOUNDS,
  SECURITY_HEADERS_DEFAULT,
  SEND_TIMEOUT_S_DEFAULT,
  SERVE_ROBOTS_TXT_DEFAULT,
  SLOWLORIS_THRESHOLD_MS_DEFAULT,
  STALE_IF_ERROR_S_DEFAULT,
  STALE_WHILE_REVALIDATE_S_DEFAULT,
  STICKY_SESSION_DEFAULT,
  WAF_ENABLED_DEFAULT,
  WAF_MODE_DEFAULT,
  WEBSOCKET_ENABLED_DEFAULT,
  type RouteBoundedField,
} from './route-bounds.generated';

/** Bytes in a MiB, the unit the form's size inputs are denominated in. */
const MIB = 1024 * 1024;

/**
 * The text a numeric form field holds, from what a `type="number"`
 * input hands back. Svelte binds such an input to a number, or to
 * `null` once it is cleared, while these fields are kept as text so
 * that '' reads as "unset". Every text-typed numeric input binds
 * through this, so the form never holds a number or a `null` where
 * its type says text.
 */
export function numberInputText(value: number | string | null | undefined): string {
  return value == null ? '' : String(value);
}

/**
 * Byte range the API accepts for the per-route WAF body-scan cap
 * (`waf_body_scan_max_bytes`, Story 10.6 AC #5). Anything outside it
 * is answered 422, so the form converts its MB value to bytes and
 * checks the result against these before a save is attempted.
 */
export const WAF_BODY_SCAN_MIN_BYTES = ROUTE_FIELD_BOUNDS.waf_body_scan_max_bytes.min;
export const WAF_BODY_SCAN_MAX_BYTES = ROUTE_FIELD_BOUNDS.waf_body_scan_max_bytes.max;

/** The same bounds in the MB unit the form input is denominated in. */
export const WAF_BODY_SCAN_MIN_MB = WAF_BODY_SCAN_MIN_BYTES / (1024 * 1024);
export const WAF_BODY_SCAN_MAX_MB = WAF_BODY_SCAN_MAX_BYTES / (1024 * 1024);

/** The largest `max_body_mb` the form takes: the API's byte ceiling in MiB. */
export const MAX_BODY_MB_MAX = ROUTE_FIELD_BOUNDS.max_request_body_bytes.max / MIB;

/** The largest `cache_max_mb` the form takes: the API's byte ceiling in MiB. */
export const CACHE_MAX_MB_MAX = ROUTE_FIELD_BOUNDS.cache_max_bytes.max / MIB;

/**
 * Whether a number-typed form field is out of the API's range for
 * `field` or not an integer. A cleared `type="number"` input binds to
 * `null`, which is not a value either.
 */
function outsideBound(value: number | null, field: RouteBoundedField): boolean {
  const { min, max } = ROUTE_FIELD_BOUNDS[field];
  return intOutside(value, min, max);
}

/**
 * Whether the text of an optional numeric field ('' when unset) is not
 * an integer in the API's range for `field`.
 */
function textOutsideBound(text: string, field: RouteBoundedField): boolean {
  const { min, max } = ROUTE_FIELD_BOUNDS[field];
  const n = Number(text);
  return !Number.isInteger(n) || n < min || n > max;
}

/** `"<min> and <max>"` of `field`'s range, for a message. */
function boundRange(field: RouteBoundedField): string {
  const { min, max } = ROUTE_FIELD_BOUNDS[field];
  return `${min} and ${max}`;
}

/**
 * Convert the MB-denominated form value to the byte value the API
 * takes. `null` means "leave it to the engine default": an empty
 * input, and the `0` the server itself normalises to unset. Text that
 * is not a number also maps to `null` rather than to a NaN payload;
 * `validateWafBodyScanMb` rejects it before a save gets this far.
 */
export function wafBodyScanMbToBytes(mb: string): number | null {
  const raw = mb.trim();
  if (raw === '') return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n === 0) return null;
  return Math.round(n * 1024 * 1024);
}

/**
 * `null` when the WAF body-scan field holds something the API will
 * accept, otherwise the message to show. Shared by the two form
 * validators and the Protection tab's blur handler so the three
 * cannot drift apart.
 */
export function validateWafBodyScanMb(mb: string): string | null {
  const raw = mb.trim();
  if (raw === '') return null;
  const n = Number(raw);
  if (!Number.isFinite(n)) {
    return 'WAF body scan limit must be a number of MB';
  }
  if (n === 0) return null;
  const bytes = Math.round(n * 1024 * 1024);
  if (bytes < WAF_BODY_SCAN_MIN_BYTES || bytes > WAF_BODY_SCAN_MAX_BYTES) {
    return `WAF body scan limit must be between ${WAF_BODY_SCAN_MIN_MB} MB (${WAF_BODY_SCAN_MIN_BYTES / 1024} KiB) and ${WAF_BODY_SCAN_MAX_MB} MB`;
  }
  return null;
}

/**
 * `null` when the compression settings hold what the API accepts,
 * otherwise the message to show: at least one encoding, none twice, and
 * each level within its encoding's range (`COMPRESSION_ENCODINGS`,
 * rendered from the Rust model). Every level is checked, an encoding
 * left out included, as the API checks it. Shared by the two form
 * validators.
 */
export function validateCompressionSettings(form: RouteFormState): string | null {
  if (form.compression_encodings.length === 0) {
    return 'Compression needs at least one encoding; switch compression off to compress nothing';
  }
  if (new Set(form.compression_encodings).size !== form.compression_encodings.length) {
    return 'Each compression encoding may be listed once';
  }
  for (const spec of COMPRESSION_ENCODINGS) {
    const level = form[spec.levelField];
    if (!Number.isInteger(level) || level < spec.minLevel || level > spec.maxLevel) {
      return `The ${spec.token} compression level must be an integer between ${spec.minLevel} and ${spec.maxLevel}`;
    }
  }
  return null;
}

/**
 * `encodings` with `token` added at the end (least preferred) or
 * removed. A new list, so a bound form sees the change.
 */
export function toggleCompressionEncoding(
  encodings: readonly CompressionEncoding[],
  token: CompressionEncoding,
  included: boolean,
): CompressionEncoding[] {
  const without = encodings.filter((e) => e !== token);
  return included ? [...without, token] : without;
}

/**
 * `encodings` with `token` moved `delta` places towards the front
 * (negative) or the back (positive), clamped to the list. A token not in
 * the list leaves it as it is.
 */
export function moveCompressionEncoding(
  encodings: readonly CompressionEncoding[],
  token: CompressionEncoding,
  delta: number,
): CompressionEncoding[] {
  const from = encodings.indexOf(token);
  if (from < 0) return [...encodings];
  const to = Math.max(0, Math.min(encodings.length - 1, from + delta));
  const moved = encodings.filter((e) => e !== token);
  moved.splice(to, 0, token);
  return moved;
}

export interface PathRuleFormState {
  path: string;
  match_type: string;
  backend_ids: string[];
  cache_enabled: boolean | null;
  cache_ttl_s: number | null;
  response_headers: string;
  response_headers_remove: string;
  rate_limit_rps: string;
  rate_limit_burst: string;
  redirect_to: string;
  return_status: string;
}

export interface HeaderRuleFormState {
  header_name: string;
  match_type: string;   // 'exact' | 'prefix' | 'regex'
  value: string;
  backend_ids: string[];
  // Read-only runtime signal from the server: true when the proxy
  // skipped the rule because its regex failed to compile. The form
  // never sends this back; we only use it to render a warning badge.
  disabled?: boolean;
}

export interface TrafficSplitFormState {
  name: string;
  weight_percent: number;
  backend_ids: string[];
}

export interface ResponseRewriteRuleFormState {
  pattern: string;
  replacement: string;
  is_regex: boolean;
  max_replacements: string; // "" = unlimited; otherwise parseable int
}

export interface RouteFormState {
  hostname: string;
  path_prefix: string;
  backend_ids: string[];
  certificate_id: string;
  load_balancing: string;
  waf_enabled: boolean;
  waf_mode: string;
  enabled: boolean;
  force_https: boolean;
  redirect_hostname: string;
  redirect_to: string;
  hostname_aliases: string;
  group_name: string;
  websocket_enabled: boolean;
  access_log_enabled: boolean;
  compression_enabled: boolean;
  // The codings compression may use, most preferred first, and the
  // level each one takes.
  compression_encodings: CompressionEncoding[];
  compression_gzip_level: number;
  compression_brotli_level: number;
  compression_zstd_level: number;
  connect_timeout_s: number;
  read_timeout_s: number;
  send_timeout_s: number;
  strip_path_prefix: string;
  add_path_prefix: string;
  path_rewrite_pattern: string;
  path_rewrite_replacement: string;
  retry_attempts: string;
  security_headers: string;
  max_body_mb: string;
  waf_body_scan_max_mb: string;
  ip_allowlist: string;
  ip_denylist: string;
  proxy_headers: string;
  proxy_headers_remove: string;
  response_headers: string;
  response_headers_remove: string;
  cors_allowed_origins: string;
  cors_allowed_methods: string;
  cors_max_age_s: string;
  cache_enabled: boolean;
  cache_ttl_s: number;
  cache_max_mb: number;
  max_connections: string;
  slowloris_threshold_ms: number;
  auto_ban_threshold: string;
  auto_ban_duration_s: number;
  path_rules: PathRuleFormState[];
  return_status: string;
  sticky_session: boolean;
  basic_auth_username: string;
  basic_auth_password: string;
  // Read-only: the stored route already has a Basic auth password, so
  // an empty password field keeps it. Never sent.
  basic_auth_has_password: boolean;
  stale_while_revalidate_s: number;
  stale_if_error_s: number;
  retry_on_methods: string;
  error_page_html: string;
  cache_vary_headers: string;
  header_rules: HeaderRuleFormState[];
  traffic_splits: TrafficSplitFormState[];
  forward_auth_address: string;        // empty = feature off
  forward_auth_timeout_ms: number;
  forward_auth_response_headers: string; // CSV
  forward_auth_verdict_cache_ttl_ms: number; // 0 = verdicts not cached
  mirror_backend_ids: string[];         // empty = feature off
  mirror_sample_percent: number;        // 0..100
  mirror_timeout_ms: number;
  mirror_max_body_bytes: number;        // 0 = headers-only
  response_rewrite_rules: ResponseRewriteRuleFormState[]; // empty = feature off
  response_rewrite_max_body_bytes: number;
  response_rewrite_content_type_prefixes: string; // CSV
  mtls_ca_cert_pem: string;              // empty = feature off
  mtls_required: boolean;
  /**
   * One organization per line. Never split on commas: an `O=` value
   * such as `Example, Inc.` is one entry, matched whole.
   */
  mtls_allowed_organizations: string;
  // Per-route token-bucket rate limit (cross-worker under `--workers`).
  // Empty / 0 capacity = feature off.
  rate_limit_capacity: number | '';
  rate_limit_refill_per_sec: number | '';
  rate_limit_scope: 'per_ip' | 'per_route';
  // GeoIP country filter (v1.4.0 Epic 2). Empty countries = feature
  // off in denylist mode; allowlist mode requires at least one
  // country (API rejects empty allowlist at write time). Countries
  // are ISO 3166-1 alpha-2 comma-separated (e.g. "FR,DE,IT").
  geoip_mode: 'allowlist' | 'denylist';
  geoip_countries: string;
  // Bot protection (v1.4.0 Epic 3). `bot_enabled = false` means
  // the feature is off for this route; the other fields are
  // persisted regardless so toggling the switch does not lose
  // configured values. Bypass user-agent patterns are
  // newline-separated (one regex per line) because commas may
  // legitimately appear inside a regex and would be a UX trap
  // with CSV. `bot_only_country` empty = challenge applies to
  // every request (bypass rules are the only escape hatch).
  bot_enabled: boolean;
  bot_mode: 'cookie' | 'javascript' | 'captcha';
  bot_cookie_ttl_s: number;
  bot_pow_difficulty: number;
  bot_captcha_alphabet: string;
  bot_bypass_ip_cidrs: string;
  bot_bypass_asns: string;
  bot_bypass_countries: string;
  bot_bypass_user_agents: string;
  bot_bypass_rdns: string;
  bot_only_country: string;
  // AI crawler policy (v1.6.0 Story 8.2). `ai_bot_policy` off = the
  // feature is off for this route. `ai_bot_spoofed_fallback` empty
  // string = inherit the global default (null on the wire); the
  // other values pin a per-route fallback for a spoofed AI bot.
  // `serve_robots_txt` off (default) = pass /robots.txt through to
  // the backend.
  ai_bot_policy: AiBotPolicy;
  ai_bot_spoofed_fallback: '' | AiBotSpoofedFallback;
  serve_robots_txt: boolean;
  // The backend treats paths case-insensitively, so the prefix and the
  // path rules match with ASCII case folded.
  case_insensitive_paths: boolean;
  // Cluster node names the route is pinned to, comma or newline
  // separated. Empty = every node of the fleet.
  node_selector: string;
}

/**
 * A new route's form: every field the API fills in when a create leaves
 * it out holds the API's own default (`route-bounds.generated.ts`), so a
 * field the operator does not touch saves as the server would have set
 * it, and `getModifiedFields` marks exactly what differs from it.
 */
export const ROUTE_DEFAULTS: RouteFormState = {
  hostname: '',
  path_prefix: PATH_PREFIX_DEFAULT,
  backend_ids: [],
  certificate_id: '',
  load_balancing: LOAD_BALANCING_DEFAULT,
  waf_enabled: WAF_ENABLED_DEFAULT,
  waf_mode: WAF_MODE_DEFAULT,
  enabled: true,
  force_https: FORCE_HTTPS_DEFAULT,
  redirect_hostname: '',
  redirect_to: '',
  hostname_aliases: '',
  group_name: '',
  websocket_enabled: WEBSOCKET_ENABLED_DEFAULT,
  access_log_enabled: ACCESS_LOG_ENABLED_DEFAULT,
  compression_enabled: COMPRESSION_ENABLED_DEFAULT,
  compression_encodings: COMPRESSION_ENCODINGS.map((e) => e.token),
  compression_gzip_level: DEFAULT_COMPRESSION_LEVEL,
  compression_brotli_level: DEFAULT_COMPRESSION_LEVEL,
  compression_zstd_level: DEFAULT_COMPRESSION_LEVEL,
  connect_timeout_s: CONNECT_TIMEOUT_S_DEFAULT,
  read_timeout_s: READ_TIMEOUT_S_DEFAULT,
  send_timeout_s: SEND_TIMEOUT_S_DEFAULT,
  strip_path_prefix: '',
  add_path_prefix: '',
  path_rewrite_pattern: '',
  path_rewrite_replacement: '',
  retry_attempts: '',
  security_headers: SECURITY_HEADERS_DEFAULT,
  max_body_mb: '',
  waf_body_scan_max_mb: '',
  ip_allowlist: '',
  ip_denylist: '',
  proxy_headers: '',
  proxy_headers_remove: '',
  response_headers: '',
  response_headers_remove: '',
  cors_allowed_origins: '',
  cors_allowed_methods: '',
  cors_max_age_s: '',
  cache_enabled: CACHE_ENABLED_DEFAULT,
  cache_ttl_s: CACHE_TTL_S_DEFAULT,
  cache_max_mb: CACHE_MAX_BYTES_DEFAULT / MIB,
  max_connections: '',
  slowloris_threshold_ms: SLOWLORIS_THRESHOLD_MS_DEFAULT,
  auto_ban_threshold: '',
  auto_ban_duration_s: AUTO_BAN_DURATION_S_DEFAULT,
  path_rules: [],
  return_status: '',
  sticky_session: STICKY_SESSION_DEFAULT,
  basic_auth_username: '',
  basic_auth_password: '',
  basic_auth_has_password: false,
  stale_while_revalidate_s: STALE_WHILE_REVALIDATE_S_DEFAULT,
  stale_if_error_s: STALE_IF_ERROR_S_DEFAULT,
  retry_on_methods: '',
  error_page_html: '',
  cache_vary_headers: '',
  header_rules: [],
  traffic_splits: [],
  forward_auth_address: '',
  forward_auth_timeout_ms: FORWARD_AUTH_TIMEOUT_MS_DEFAULT,
  forward_auth_response_headers: '',
  forward_auth_verdict_cache_ttl_ms: FORWARD_AUTH_VERDICT_CACHE_TTL_MS_DEFAULT,
  mirror_backend_ids: [],
  mirror_sample_percent: MIRROR_SAMPLE_PERCENT_DEFAULT,
  mirror_timeout_ms: MIRROR_TIMEOUT_MS_DEFAULT,
  mirror_max_body_bytes: MIRROR_MAX_BODY_BYTES_DEFAULT,
  response_rewrite_rules: [],
  response_rewrite_max_body_bytes: RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT,
  response_rewrite_content_type_prefixes: '',
  mtls_ca_cert_pem: '',
  mtls_required: MTLS_REQUIRED_DEFAULT,
  mtls_allowed_organizations: '',
  rate_limit_capacity: '',
  rate_limit_refill_per_sec: '',
  rate_limit_scope: RATE_LIMIT_SCOPE_DEFAULT,
  geoip_mode: 'denylist',
  geoip_countries: '',
  bot_enabled: false,
  bot_mode: 'javascript',
  bot_cookie_ttl_s: BOT_COOKIE_TTL_S_DEFAULT,
  bot_pow_difficulty: BOT_POW_DIFFICULTY_DEFAULT,
  bot_captcha_alphabet: BOT_CAPTCHA_ALPHABET_DEFAULT,
  bot_bypass_ip_cidrs: '',
  bot_bypass_asns: '',
  bot_bypass_countries: '',
  bot_bypass_user_agents: '',
  bot_bypass_rdns: '',
  bot_only_country: '',
  ai_bot_policy: 'off',
  ai_bot_spoofed_fallback: '',
  serve_robots_txt: SERVE_ROBOTS_TXT_DEFAULT,
  case_insensitive_paths: CASE_INSENSITIVE_PATHS_DEFAULT,
  node_selector: '',
};

// Tab field mappings for dot indicators
export const TAB_FIELDS: Record<string, (keyof RouteFormState)[]> = {
  general: [
    // Identity + Response override only (v1.4.0 UX refactor pass 1).
    'hostname', 'path_prefix', 'hostname_aliases', 'group_name', 'enabled',
    'node_selector',
    'websocket_enabled', 'access_log_enabled',
    'redirect_to', 'redirect_hostname', 'return_status', 'error_page_html',
  ],
  routing: [
    // Default backends
    'backend_ids', 'certificate_id', 'load_balancing', 'force_https', 'sticky_session',
    // Traffic splits (absorbed from former Canary tab)
    'traffic_splits',
    // Header-based routes (absorbed from former Header Rules tab)
    'header_rules',
    // Path-based overrides (absorbed from former Path Rules tab)
    'path_rules',
    // Shadow / Mirror (absorbed from the Security tab)
    'mirror_backend_ids', 'mirror_sample_percent', 'mirror_timeout_ms', 'mirror_max_body_bytes',
  ],
  transform: [
    // Request headers
    'proxy_headers', 'proxy_headers_remove',
    // Response headers
    'response_headers', 'response_headers_remove',
    // CORS
    'cors_allowed_origins', 'cors_allowed_methods', 'cors_max_age_s',
    // Path rewrite (moved in from former Timeouts tab)
    'strip_path_prefix', 'add_path_prefix', 'path_rewrite_pattern', 'path_rewrite_replacement',
    // Response body rewrite (absorbed from former Rewrite tab)
    'response_rewrite_rules', 'response_rewrite_max_body_bytes', 'response_rewrite_content_type_prefixes',
    // Compression
    'compression_enabled', 'compression_encodings',
    'compression_gzip_level', 'compression_brotli_level', 'compression_zstd_level',
  ],
  upstream: [
    // Renamed from the former Timeouts tab. Path rewrite fields moved to Transform.
    'connect_timeout_s', 'read_timeout_s', 'send_timeout_s',
    'retry_attempts', 'retry_on_methods',
  ],
  security: [
    // WAF absorbed from General (v1.4.0 pass 1).
    'waf_enabled', 'waf_mode',
    // Security headers preset (body-size limit and legacy rate_limit
    // moved to Protection in pass 4).
    'security_headers',
    'ip_allowlist', 'ip_denylist',
    'basic_auth_username', 'basic_auth_password',
    'forward_auth_address', 'forward_auth_timeout_ms', 'forward_auth_response_headers',
    'forward_auth_verdict_cache_ttl_ms',
    'mtls_ca_cert_pem', 'mtls_required', 'mtls_allowed_organizations',
    'case_insensitive_paths',
  ],
  cache: [
    // Renamed from 'caching' (v1.4.0 UX refactor).
    'cache_enabled', 'cache_ttl_s', 'cache_max_mb', 'stale_while_revalidate_s', 'stale_if_error_s',
    'cache_vary_headers',
  ],
  protection: [
    // Rate limit (token bucket, cross-worker)
    'rate_limit_capacity', 'rate_limit_refill_per_sec', 'rate_limit_scope',
    // Connection limits
    'max_connections', 'slowloris_threshold_ms',
    // Body size limit (absorbed from Security in pass 4)
    'max_body_mb',
    // WAF body inspection: how much of an accepted body is scanned.
    'waf_body_scan_max_mb',
    // Auto-ban (counts rate-limit refusals; warning banner without a rate limit)
    'auto_ban_threshold', 'auto_ban_duration_s',
    // GeoIP
    'geoip_mode', 'geoip_countries',
    // Bot protection
    'bot_enabled', 'bot_mode', 'bot_cookie_ttl_s', 'bot_pow_difficulty',
    'bot_captcha_alphabet',
    'bot_bypass_ip_cidrs', 'bot_bypass_asns', 'bot_bypass_countries',
    'bot_bypass_user_agents', 'bot_bypass_rdns', 'bot_only_country',
    // AI crawler policy (Story 8.2)
    'ai_bot_policy', 'ai_bot_spoofed_fallback', 'serve_robots_txt',
  ],
  // path_rules, header_rules, traffic_splits, mirror all absorbed into routing.
  // headers, cors, response_rewrite all absorbed into transform.
  // caching renamed to cache.
  // timeouts split: path rewrite -> transform, everything else -> upstream.
};

/**
 * Extract a field name from a backend 400 error message and map it to
 * the tab that owns the field, so the route drawer can auto-switch +
 * focus the offending input when the server rejects a save the
 * client-side validator let through.
 *
 * Backend messages consistently start with the field name, in one of
 * these shapes :
 *   - `"max_connections must be in 0..=1000000"`          -> flat
 *   - `"bot_protection.cookie_ttl_s must be > 0"`        -> dotted
 *   - `"path_rules[3].redirect_to must be a valid URL"`  -> indexed
 *   - `"rate_limit.capacity must be > 0 ..."`            -> dotted
 *
 * The first token is extracted ; if it contains a `[i]` or `.`, we
 * also try its root ("path_rules", "bot_protection", ...) which maps
 * to a tab via a small explicit prefix table covering the nested
 * route-config shapes that are not individual form fields.
 *
 * The API prefixes each message with its error class (`bad request: `,
 * `unprocessable: `, ...), which is stripped first.
 *
 * Returns `null` when no match - callers stay on the current tab.
 */
export function inferTabFromBackendError(message: string): string | null {
  const field = message.trim().replace(/^(bad request|unprocessable|conflict|forbidden):\s*/i, '');
  const match = field.match(/^([A-Za-z_][A-Za-z0-9_]*(?:\[\d+\])?(?:\.[A-Za-z_][A-Za-z0-9_]*)*)/);
  if (!match) return null;
  const raw = match[1];

  // Try the most-specific name first, then walk down the prefix tree
  // so `path_rules[3].redirect_to` falls back to `path_rules[3]`, then
  // `path_rules`, then `path` etc. TAB_FIELDS only carries flat
  // form-state keys so we strip brackets + trailing `.x` to compare.
  const flat = raw.replace(/\[\d+\]/g, '').split('.')[0];
  for (const [tab, fields] of Object.entries(TAB_FIELDS)) {
    if ((fields as string[]).includes(flat)) return tab;
  }

  // Fallback : nested config shapes that don't map 1:1 onto form
  // state but always live in the same tab. Ordered most-specific
  // prefix first so `bot_protection.pow_difficulty` matches
  // `bot_protection` before falling through to the default branch.
  const prefixToTab: Array<[string, string]> = [
    ['bot_protection', 'protection'],
    ['rate_limit', 'protection'],
    // `waf_body_scan_max_bytes` is `waf_body_scan_max_mb` in the form,
    // so the flat lookup above cannot match the backend's field name.
    ['waf_body_scan', 'protection'],
    ['geoip', 'protection'],
    ['forward_auth', 'security'],
    ['basic_auth', 'security'],
    ['ip_allowlist', 'security'],
    ['ip_denylist', 'security'],
    ['node_selector', 'general'],
    ['mtls', 'security'],
    ['mirror', 'routing'],
    ['response_rewrite', 'transform'],
    ['path_rules', 'routing'],
    ['header_rules', 'routing'],
    ['traffic_splits', 'routing'],
  ];
  for (const [prefix, tab] of prefixToTab) {
    if (flat === prefix || flat.startsWith(`${prefix}_`)) return tab;
  }
  return null;
}

/**
 * The route protection records holding one of the form's names, its
 * hostname or an alias, compared ASCII case-insensitively. An operator's
 * save of the route, enabled, clears such a record for the names and
 * paths the route serves; the API decides which, this only says that a
 * save touches them.
 */
export function protectionRecordsNaming(
  records: readonly RouteProtectionRecord[],
  form: Pick<RouteFormState, 'hostname' | 'hostname_aliases'>,
): RouteProtectionRecord[] {
  const names = new Set(
    [form.hostname, ...tokenListToArray(form.hostname_aliases)]
      .map((n) => n.trim().toLowerCase())
      .filter((n) => n !== ''),
  );
  return records.filter((record) =>
    [record.hostname, ...record.hostname_aliases].some((n) => names.has(n.toLowerCase())),
  );
}

function recordToText(rec: Record<string, string>): string {
  return Object.entries(rec).map(([k, v]) => `${k}=${v}`).join('\n');
}

function textToRecord(text: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const line of text.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf('=');
    if (idx > 0) {
      result[trimmed.slice(0, idx).trim()] = trimmed.slice(idx + 1).trim();
    }
  }
  return result;
}

/**
 * Parse a token list that accepts BOTH comma AND newline separators.
 *
 * Lorica's form inputs are inconsistent in which separator they
 * advertise (CSV for header names, one-per-line for IPs / CIDRs).
 * Accepting both here means a user who pastes from docs / a spread-
 * sheet / a previous route's export doesn't get surprised. Tokens
 * are trimmed and empty ones are dropped; this matches the behaviour
 * operators expect from similar fields in kubectl / nginx.conf.
 *
 * Kept alongside the legacy `csvToArray` / `linesToArray` because
 * some callers rely on the strict single-separator semantics (e.g.
 * preserving user-typed empty entries for validation surfacing).
 */
function tokenListToArray(text: string): string[] {
  return text
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function csvToArray(text: string): string[] {
  return text.split(',').map((s) => s.trim()).filter((s) => s.length > 0);
}

function linesToArray(text: string): string[] {
  return text.split('\n').map((s) => s.trim()).filter((s) => s.length > 0);
}

export function routeToFormState(route: RouteResponse): RouteFormState {
  return {
    hostname: route.hostname,
    path_prefix: route.path_prefix,
    backend_ids: [...route.backends],
    certificate_id: route.certificate_id ?? '',
    load_balancing: route.load_balancing,
    waf_enabled: route.waf_enabled,
    waf_mode: route.waf_mode ?? WAF_MODE_DEFAULT,
    enabled: route.enabled,
    force_https: route.force_https,
    redirect_hostname: route.redirect_hostname ?? '',
    redirect_to: route.redirect_to ?? '',
    hostname_aliases: route.hostname_aliases.join(', '),
    group_name: route.group_name ?? '',
    websocket_enabled: route.websocket_enabled,
    access_log_enabled: route.access_log_enabled,
    compression_enabled: route.compression_enabled,
    compression_encodings: [...(route.compression_encodings ?? ROUTE_DEFAULTS.compression_encodings)],
    compression_gzip_level: route.compression_gzip_level ?? DEFAULT_COMPRESSION_LEVEL,
    compression_brotli_level: route.compression_brotli_level ?? DEFAULT_COMPRESSION_LEVEL,
    compression_zstd_level: route.compression_zstd_level ?? DEFAULT_COMPRESSION_LEVEL,
    connect_timeout_s: route.connect_timeout_s,
    read_timeout_s: route.read_timeout_s,
    send_timeout_s: route.send_timeout_s,
    strip_path_prefix: route.strip_path_prefix ?? '',
    add_path_prefix: route.add_path_prefix ?? '',
    path_rewrite_pattern: route.path_rewrite_pattern ?? '',
    path_rewrite_replacement: route.path_rewrite_replacement ?? '',
    retry_attempts: route.retry_attempts != null ? String(route.retry_attempts) : '',
    security_headers: route.security_headers,
    max_body_mb: route.max_request_body_bytes != null ? String(route.max_request_body_bytes / (1024 * 1024)) : '',
    waf_body_scan_max_mb: route.waf_body_scan_max_bytes != null ? String(route.waf_body_scan_max_bytes / (1024 * 1024)) : '',
    ip_allowlist: route.ip_allowlist.join('\n'),
    ip_denylist: route.ip_denylist.join('\n'),
    proxy_headers: recordToText(route.proxy_headers),
    proxy_headers_remove: route.proxy_headers_remove.join(', '),
    response_headers: recordToText(route.response_headers),
    response_headers_remove: route.response_headers_remove.join(', '),
    cors_allowed_origins: route.cors_allowed_origins.join(', '),
    cors_allowed_methods: route.cors_allowed_methods.join(', '),
    cors_max_age_s: route.cors_max_age_s != null ? String(route.cors_max_age_s) : '',
    cache_enabled: route.cache_enabled,
    cache_ttl_s: route.cache_ttl_s,
    // Exact, not rounded: a cap under half a MiB would round to 0,
    // which is "no cap".
    cache_max_mb: route.cache_max_bytes / MIB,
    max_connections: route.max_connections != null ? String(route.max_connections) : '',
    slowloris_threshold_ms: route.slowloris_threshold_ms,
    auto_ban_threshold: route.auto_ban_threshold != null ? String(route.auto_ban_threshold) : '',
    auto_ban_duration_s: route.auto_ban_duration_s,
    path_rules: (route.path_rules ?? []).map((r) => ({
      path: r.path,
      match_type: r.match_type ?? 'prefix',
      backend_ids: r.backend_ids ?? [],
      cache_enabled: r.cache_enabled ?? null,
      cache_ttl_s: r.cache_ttl_s ?? null,
      response_headers: r.response_headers ? recordToText(r.response_headers) : '',
      response_headers_remove: r.response_headers_remove ? r.response_headers_remove.join(', ') : '',
      rate_limit_rps: r.rate_limit_rps != null ? String(r.rate_limit_rps) : '',
      rate_limit_burst: r.rate_limit_burst != null ? String(r.rate_limit_burst) : '',
      redirect_to: r.redirect_to ?? '',
      return_status: r.return_status != null ? String(r.return_status) : '',
    })),
    return_status: route.return_status != null ? String(route.return_status) : '',
    sticky_session: route.sticky_session ?? STICKY_SESSION_DEFAULT,
    basic_auth_username: route.basic_auth_username ?? '',
    basic_auth_password: '',
    basic_auth_has_password: !!route.basic_auth_username,
    stale_while_revalidate_s: route.stale_while_revalidate_s ?? STALE_WHILE_REVALIDATE_S_DEFAULT,
    stale_if_error_s: route.stale_if_error_s ?? STALE_IF_ERROR_S_DEFAULT,
    retry_on_methods: (route.retry_on_methods ?? []).join(', '),
    error_page_html: route.error_page_html ?? '',
    cache_vary_headers: (route.cache_vary_headers ?? []).join(', '),
    header_rules: (route.header_rules ?? []).map((r) => ({
      header_name: r.header_name,
      match_type: r.match_type ?? 'exact',
      value: r.value,
      backend_ids: [...(r.backend_ids ?? [])],
      disabled: r.disabled ?? false,
    })),
    traffic_splits: (route.traffic_splits ?? []).map((s) => ({
      name: s.name ?? '',
      weight_percent: s.weight_percent,
      backend_ids: [...(s.backend_ids ?? [])],
    })),
    forward_auth_address: route.forward_auth?.address ?? '',
    forward_auth_timeout_ms: route.forward_auth?.timeout_ms ?? FORWARD_AUTH_TIMEOUT_MS_DEFAULT,
    forward_auth_response_headers: (route.forward_auth?.response_headers ?? []).join(', '),
    forward_auth_verdict_cache_ttl_ms: route.forward_auth?.verdict_cache_ttl_ms ?? FORWARD_AUTH_VERDICT_CACHE_TTL_MS_DEFAULT,
    mirror_backend_ids: [...(route.mirror?.backend_ids ?? [])],
    mirror_sample_percent: route.mirror?.sample_percent ?? MIRROR_SAMPLE_PERCENT_DEFAULT,
    mirror_timeout_ms: route.mirror?.timeout_ms ?? MIRROR_TIMEOUT_MS_DEFAULT,
    mirror_max_body_bytes: route.mirror?.max_body_bytes ?? MIRROR_MAX_BODY_BYTES_DEFAULT,
    response_rewrite_rules: (route.response_rewrite?.rules ?? []).map((r) => ({
      pattern: r.pattern,
      replacement: r.replacement,
      is_regex: r.is_regex,
      max_replacements: r.max_replacements != null ? String(r.max_replacements) : '',
    })),
    response_rewrite_max_body_bytes: route.response_rewrite?.max_body_bytes ?? RESPONSE_REWRITE_MAX_BODY_BYTES_DEFAULT,
    response_rewrite_content_type_prefixes: (route.response_rewrite?.content_type_prefixes ?? []).join(', '),
    mtls_ca_cert_pem: route.mtls?.ca_cert_pem ?? '',
    mtls_required: route.mtls?.required ?? MTLS_REQUIRED_DEFAULT,
    mtls_allowed_organizations: (route.mtls?.allowed_organizations ?? []).join('\n'),
    ...rateLimitFormFields(route),
    geoip_mode: route.geoip?.mode ?? 'denylist',
    geoip_countries: (route.geoip?.countries ?? []).join(', '),
    bot_enabled: route.bot_protection != null,
    bot_mode: route.bot_protection?.mode ?? 'javascript',
    bot_cookie_ttl_s: route.bot_protection?.cookie_ttl_s ?? BOT_COOKIE_TTL_S_DEFAULT,
    bot_pow_difficulty: route.bot_protection?.pow_difficulty ?? BOT_POW_DIFFICULTY_DEFAULT,
    bot_captcha_alphabet: route.bot_protection?.captcha_alphabet ?? BOT_CAPTCHA_ALPHABET_DEFAULT,
    bot_bypass_ip_cidrs: (route.bot_protection?.bypass?.ip_cidrs ?? []).join(', '),
    bot_bypass_asns: (route.bot_protection?.bypass?.asns ?? []).map(String).join(', '),
    bot_bypass_countries: (route.bot_protection?.bypass?.countries ?? []).join(', '),
    bot_bypass_user_agents: (route.bot_protection?.bypass?.user_agents ?? []).join('\n'),
    bot_bypass_rdns: (route.bot_protection?.bypass?.rdns ?? []).join('\n'),
    bot_only_country: (route.bot_protection?.only_country ?? []).join(', '),
    ai_bot_policy: route.ai_bot_policy ?? 'off',
    ai_bot_spoofed_fallback: route.ai_bot_spoofed_fallback ?? '',
    serve_robots_txt: route.serve_robots_txt ?? SERVE_ROBOTS_TXT_DEFAULT,
    case_insensitive_paths: route.case_insensitive_paths ?? CASE_INSENSITIVE_PATHS_DEFAULT,
    node_selector: (route.node_selector ?? []).join(', '),
  };
}

/**
 * The form's token-bucket fields for `route`. A route that still carries
 * only the legacy `rate_limit_rps` / `rate_limit_burst` pair shows it as
 * the token bucket the proxy already enforces it as (the API's
 * `RateLimit::from_legacy`: capacity the burst, or the rate when no
 * burst is set, refilled at the rate, per client IP). Saving stores it
 * in `rate_limit` and clears the legacy pair, so the drawer never holds
 * a limit it does not show.
 */
function rateLimitFormFields(
  route: RouteResponse,
): Pick<RouteFormState, 'rate_limit_capacity' | 'rate_limit_refill_per_sec' | 'rate_limit_scope'> {
  if (route.rate_limit) {
    return {
      rate_limit_capacity: route.rate_limit.capacity,
      rate_limit_refill_per_sec: route.rate_limit.refill_per_sec,
      rate_limit_scope: route.rate_limit.scope,
    };
  }
  const rps = route.rate_limit_rps ?? 0;
  if (rps > 0) {
    const burst = route.rate_limit_burst ?? 0;
    return {
      rate_limit_capacity: Math.max(burst > 0 ? burst : rps, 1),
      rate_limit_refill_per_sec: rps,
      rate_limit_scope: 'per_ip',
    };
  }
  return { rate_limit_capacity: '', rate_limit_refill_per_sec: '', rate_limit_scope: RATE_LIMIT_SCOPE_DEFAULT };
}

function headerRuleFormToRequest(rules: HeaderRuleFormState[]): HeaderRuleRequest[] | undefined {
  if (rules.length === 0) return undefined;
  return rules
    // A rule left as "+ Add" created it is dropped; one with anything
    // set but its name is refused by `headerRuleError` before a save.
    .filter((r) => r.header_name.trim().length > 0)
    .map((r) => ({
      header_name: r.header_name.trim(),
      match_type: r.match_type,
      value: r.value,
      backend_ids: [...r.backend_ids],
    }));
}

function responseRewriteFormToRequest(
  form: RouteFormState,
  isUpdate: boolean,
): ResponseRewriteConfigRequest | undefined {
  // An operator clicking "+ Add rule" then not filling anything in
  // produces an all-blank rule; drop those silently so they don't
  // trip API-layer validation.
  const rules = form.response_rewrite_rules
    .filter((r) => r.pattern.trim().length > 0)
    .map((r) => {
      const maxStr = r.max_replacements.trim();
      const max = maxStr === '' ? null : Number(maxStr);
      return {
        pattern: r.pattern,
        replacement: r.replacement,
        is_regex: r.is_regex,
        max_replacements: max,
      };
    });
  if (rules.length === 0) {
    // On update, empty rules = "disable the feature". On create,
    // omit so the row is inserted with NULL.
    return isUpdate
      ? { rules: [], max_body_bytes: 0, content_type_prefixes: [] }
      : undefined;
  }
  return {
    rules,
    max_body_bytes: form.response_rewrite_max_body_bytes,
    content_type_prefixes: form.response_rewrite_content_type_prefixes
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0),
  };
}

function mirrorFormToRequest(
  form: RouteFormState,
  isUpdate: boolean,
): MirrorConfigRequest | undefined {
  if (form.mirror_backend_ids.length === 0) {
    // On update, empty backends is the dashboard's "disable" signal.
    // On create, omit entirely so the row is inserted with NULL.
    return isUpdate
      ? { backend_ids: [], sample_percent: 0, timeout_ms: 0, max_body_bytes: 0 }
      : undefined;
  }
  return {
    backend_ids: [...form.mirror_backend_ids],
    sample_percent: form.mirror_sample_percent,
    timeout_ms: form.mirror_timeout_ms,
    max_body_bytes: form.mirror_max_body_bytes,
  };
}

function forwardAuthFormToRequest(
  form: RouteFormState,
  isUpdate: boolean,
): ForwardAuthConfigRequest | undefined {
  const addr = form.forward_auth_address.trim();
  if (addr === '') {
    // On update, an empty address signals "clear the feature" - send
    // an explicit empty-address object so the API disables it. On create,
    // leave it undefined so the row is inserted with forward_auth = NULL.
    return isUpdate
      ? { address: '', timeout_ms: 0, response_headers: [], verdict_cache_ttl_ms: 0 }
      : undefined;
  }
  return {
    address: addr,
    timeout_ms: form.forward_auth_timeout_ms,
    response_headers: tokenListToArray(form.forward_auth_response_headers),
    verdict_cache_ttl_ms: form.forward_auth_verdict_cache_ttl_ms,
  };
}

function trafficSplitFormToRequest(
  splits: TrafficSplitFormState[],
): TrafficSplitRequest[] | undefined {
  if (splits.length === 0) return undefined;
  // Drop splits with no backends AND zero weight (the "+ Add new" default
  // before the operator fills anything in). A non-zero weight with empty
  // backends is left intact so the API surfaces the validation error.
  return splits
    .filter((s) => !(s.backend_ids.length === 0 && s.weight_percent === 0))
    .map((s) => ({
      name: s.name.trim(),
      weight_percent: s.weight_percent,
      backend_ids: [...s.backend_ids],
    }));
}

function pathRuleFormToRequest(rules: PathRuleFormState[]): PathRuleRequest[] | undefined {
  if (rules.length === 0) return undefined;
  return rules.map((r) => {
    const req: PathRuleRequest = { path: r.path.trim() };
    if (r.match_type) req.match_type = r.match_type;
    if (r.backend_ids.length > 0) req.backend_ids = r.backend_ids;
    if (r.cache_enabled != null) req.cache_enabled = r.cache_enabled;
    if (r.cache_ttl_s != null) req.cache_ttl_s = r.cache_ttl_s;
    if (r.response_headers.trim()) req.response_headers = textToRecord(r.response_headers);
    if (csvToArray(r.response_headers_remove).length > 0) req.response_headers_remove = csvToArray(r.response_headers_remove);
    if (r.rate_limit_rps) req.rate_limit_rps = Number(r.rate_limit_rps);
    if (r.rate_limit_burst) req.rate_limit_burst = Number(r.rate_limit_burst);
    if (r.redirect_to) req.redirect_to = r.redirect_to;
    if (r.return_status) req.return_status = Number(r.return_status);
    return req;
  });
}

function buildAdvancedFields(form: RouteFormState, isUpdate = false) {
  // For updates, empty clearable fields must send explicit empty values
  // (not undefined) so the API clears them. For creates, undefined = use defaults.
  const empty = <T>(val: T): T | undefined => isUpdate ? val : undefined;

  return {
    force_https: form.force_https,
    redirect_hostname: form.redirect_hostname || (isUpdate ? '' : undefined),
    redirect_to: form.redirect_to || (isUpdate ? '' : undefined),
    hostname_aliases: tokenListToArray(form.hostname_aliases).length > 0 ? tokenListToArray(form.hostname_aliases) : empty([]),
    group_name: form.group_name || (isUpdate ? '' : undefined),
    websocket_enabled: form.websocket_enabled,
    access_log_enabled: form.access_log_enabled,
    connect_timeout_s: form.connect_timeout_s,
    read_timeout_s: form.read_timeout_s,
    send_timeout_s: form.send_timeout_s,
    strip_path_prefix: form.strip_path_prefix || (isUpdate ? '' : undefined),
    add_path_prefix: form.add_path_prefix || (isUpdate ? '' : undefined),
    path_rewrite_pattern: form.path_rewrite_pattern || (isUpdate ? '' : undefined),
    path_rewrite_replacement: form.path_rewrite_replacement || (isUpdate ? '' : undefined),
    security_headers: form.security_headers,
    max_request_body_bytes: form.max_body_mb ? Math.round(Number(form.max_body_mb) * 1024 * 1024) : empty(0),
    // `null` here is "unset", which the API spells as the 0 it
    // normalises back to `None`, so an untouched field round-trips
    // as unset instead of being written as a literal 0.
    waf_body_scan_max_bytes: wafBodyScanMbToBytes(form.waf_body_scan_max_mb) ?? empty(0),
    // The legacy pair is shown and saved as `rate_limit` (see
    // `rateLimitFormFields`); an update clears it so the two cannot
    // disagree.
    rate_limit_rps: empty(0),
    rate_limit_burst: empty(0),
    ip_allowlist: linesToArray(form.ip_allowlist).length > 0 ? linesToArray(form.ip_allowlist) : empty([]),
    ip_denylist: linesToArray(form.ip_denylist).length > 0 ? linesToArray(form.ip_denylist) : empty([]),
    proxy_headers: form.proxy_headers.trim() ? textToRecord(form.proxy_headers) : empty({}),
    proxy_headers_remove: csvToArray(form.proxy_headers_remove).length > 0 ? csvToArray(form.proxy_headers_remove) : empty([]),
    response_headers: form.response_headers.trim() ? textToRecord(form.response_headers) : empty({}),
    response_headers_remove: csvToArray(form.response_headers_remove).length > 0 ? csvToArray(form.response_headers_remove) : empty([]),
    cors_allowed_origins: csvToArray(form.cors_allowed_origins).length > 0 ? csvToArray(form.cors_allowed_origins) : empty([]),
    cors_allowed_methods: csvToArray(form.cors_allowed_methods).length > 0 ? csvToArray(form.cors_allowed_methods) : empty([]),
    // 0 is a value here (preflight not cached), so an emptied field is
    // cleared with `null` on an update rather than with the 0 sentinel.
    cors_max_age_s: form.cors_max_age_s !== '' ? Number(form.cors_max_age_s) : (isUpdate ? null : undefined),
    compression_enabled: form.compression_enabled,
    compression_encodings: [...form.compression_encodings],
    compression_gzip_level: form.compression_gzip_level,
    compression_brotli_level: form.compression_brotli_level,
    compression_zstd_level: form.compression_zstd_level,
    // Same: 0 is "never retry", and `null` clears the setting.
    retry_attempts: form.retry_attempts !== '' ? Number(form.retry_attempts) : (isUpdate ? null : undefined),
    cache_enabled: form.cache_enabled,
    cache_ttl_s: form.cache_ttl_s,
    cache_max_bytes: Math.round(form.cache_max_mb * MIB),
    max_connections: form.max_connections ? Number(form.max_connections) : empty(0),
    slowloris_threshold_ms: form.slowloris_threshold_ms,
    auto_ban_threshold: form.auto_ban_threshold ? Number(form.auto_ban_threshold) : empty(0),
    auto_ban_duration_s: form.auto_ban_duration_s,
    path_rules: pathRuleFormToRequest(form.path_rules) ?? (isUpdate ? [] : undefined),
    return_status: form.return_status ? Number(form.return_status) : empty(0),
    sticky_session: form.sticky_session,
    // Basic auth clear-on-empty: clearing the username on an update
    // disables the feature, so send "" (explicit clear) instead of
    // undefined ("leave unchanged"). The password field is nuanced:
    //   - non-empty  -> send it (rotate password)
    //   - empty + username also cleared  -> send "" to drop the stored hash
    //   - empty + username still present -> send undefined to preserve the
    //     existing Argon2id hash ("Send a new value to change it." hint)
    basic_auth_username: form.basic_auth_username || (isUpdate ? '' : undefined),
    basic_auth_password: form.basic_auth_password
      ? form.basic_auth_password
      : isUpdate && !form.basic_auth_username
        ? ''
        : undefined,
    stale_while_revalidate_s: form.stale_while_revalidate_s,
    stale_if_error_s: form.stale_if_error_s,
    retry_on_methods: csvToArray(form.retry_on_methods).length > 0 ? csvToArray(form.retry_on_methods) : empty([]),
    node_selector: tokenListToArray(form.node_selector).length > 0
      ? tokenListToArray(form.node_selector)
      : empty([]),
    // maintenance_mode is deliberately NOT sent from the drawer: it is
    // toggled from the Routes list (inline button) so the drawer is not
    // authoritative. Omitting the field keeps the backend's "missing =
    // no-op" contract, so a stale-form save cannot overwrite a freshly-
    // toggled value.
    // Clear-on-empty: empty text -> send "" on update (backend clears
    // the stored value), `undefined` on create (no field = use default).
    // Previously sent `undefined` on both, which meant an operator
    // wiping the textarea could not actually clear the stored HTML.
    error_page_html: form.error_page_html || (isUpdate ? '' : undefined),
    cache_vary_headers: tokenListToArray(form.cache_vary_headers).length > 0
      ? tokenListToArray(form.cache_vary_headers)
      : empty([]),
    header_rules: headerRuleFormToRequest(form.header_rules) ?? (isUpdate ? [] : undefined),
    traffic_splits: trafficSplitFormToRequest(form.traffic_splits) ?? (isUpdate ? [] : undefined),
    forward_auth: forwardAuthFormToRequest(form, isUpdate),
    mirror: mirrorFormToRequest(form, isUpdate),
    response_rewrite: responseRewriteFormToRequest(form, isUpdate),
    mtls: mtlsFormToRequest(form, isUpdate),
    rate_limit: rateLimitFormToRequest(form, isUpdate),
    geoip: geoipFormToRequest(form, isUpdate),
    bot_protection: botProtectionFormToRequest(form, isUpdate),
    // Explicit clear signal on update when the operator toggles
    // bot-protection off. The API contract is `missing = no-op`,
    // so we only emit the flag when both (a) this is an update
    // AND (b) the user has disabled the feature. A newly-created
    // route with bot_enabled=false simply omits the
    // bot_protection field (undefined above).
    bot_protection_disable: isUpdate && !form.bot_enabled ? true : undefined,
    // AI crawler policy (Story 8.2). Policy always rides (off / deny /
    // log). The form's '' is "inherit the global default": the API
    // reads a `null` fallback as "leave alone", so an update spells
    // inherit with the explicit flag that drops a stored override.
    ai_bot_policy: form.ai_bot_policy,
    ai_bot_spoofed_fallback:
      form.ai_bot_spoofed_fallback === '' ? undefined : form.ai_bot_spoofed_fallback,
    ai_bot_spoofed_fallback_inherit:
      isUpdate && form.ai_bot_spoofed_fallback === '' ? true : undefined,
    serve_robots_txt: form.serve_robots_txt,
    case_insensitive_paths: form.case_insensitive_paths,
  };
}

function geoipFormToRequest(
  form: RouteFormState,
  isUpdate: boolean,
): { mode: 'allowlist' | 'denylist'; countries: string[] } | undefined {
  // Parse the CSV input: split on comma / whitespace, trim, drop
  // empty entries. API validation normalises to uppercase + dedups
  // + rejects non-ISO codes, so we do not try to duplicate that work
  // in the frontend.
  const countries = form.geoip_countries
    .split(/[,\s]+/)
    .map((c) => c.trim())
    .filter((c) => c.length > 0);

  // Empty countries + denylist mode on update is the explicit
  // "clear" signal (API maps this back to geoip=None). On create,
  // omit entirely so we do not store an empty row.
  if (countries.length === 0 && form.geoip_mode === 'denylist') {
    return isUpdate ? { mode: 'denylist', countries: [] } : undefined;
  }
  return { mode: form.geoip_mode, countries };
}

function botProtectionFormToRequest(
  form: RouteFormState,
  _isUpdate: boolean,
): {
  mode: 'cookie' | 'javascript' | 'captcha';
  cookie_ttl_s: number;
  pow_difficulty: number;
  captcha_alphabet: string;
  bypass: {
    ip_cidrs?: string[];
    asns?: number[];
    countries?: string[];
    user_agents?: string[];
    rdns?: string[];
  };
  only_country?: string[];
} | undefined {
  // Feature toggled off: omit the field. An update clears a stored
  // config with `bot_protection_disable` (see `buildAdvancedFields`).
  if (!form.bot_enabled) {
    return undefined;
  }

  const csv = (s: string) =>
    s.split(/[,\s]+/).map((c) => c.trim()).filter((c) => c.length > 0);
  const lines = (s: string) =>
    s.split(/\r?\n/).map((c) => c.trim()).filter((c) => c.length > 0);

  const bypass: {
    ip_cidrs?: string[];
    asns?: number[];
    countries?: string[];
    user_agents?: string[];
    rdns?: string[];
  } = {};
  const ip_cidrs = csv(form.bot_bypass_ip_cidrs);
  if (ip_cidrs.length > 0) bypass.ip_cidrs = ip_cidrs;
  // `validateRouteFormWithTab` refuses a malformed token before a
  // save gets here, so every entry parses.
  const asns = csv(form.bot_bypass_asns).map((v) => Number(v.replace(/^AS/i, '')));
  if (asns.length > 0) bypass.asns = asns;
  const countries = csv(form.bot_bypass_countries);
  if (countries.length > 0) bypass.countries = countries;
  const user_agents = lines(form.bot_bypass_user_agents);
  if (user_agents.length > 0) bypass.user_agents = user_agents;
  const rdns = lines(form.bot_bypass_rdns);
  if (rdns.length > 0) bypass.rdns = rdns;

  const only_country = csv(form.bot_only_country);
  const only_country_opt = only_country.length > 0 ? only_country : undefined;

  return {
    mode: form.bot_mode,
    cookie_ttl_s: form.bot_cookie_ttl_s,
    pow_difficulty: form.bot_pow_difficulty,
    captcha_alphabet: form.bot_captcha_alphabet,
    bypass,
    only_country: only_country_opt,
  };
}

function rateLimitFormToRequest(
  form: RouteFormState,
  isUpdate: boolean,
): { capacity: number; refill_per_sec: number; scope: 'per_ip' | 'per_route' } | undefined {
  const capacity =
    typeof form.rate_limit_capacity === 'number'
      ? form.rate_limit_capacity
      : 0;
  if (capacity === 0) {
    // On update, capacity=0 is the explicit "disable" signal (API
    // clears `rate_limit` to None). On create, omit entirely.
    return isUpdate
      ? { capacity: 0, refill_per_sec: 0, scope: form.rate_limit_scope }
      : undefined;
  }
  const refill =
    typeof form.rate_limit_refill_per_sec === 'number'
      ? form.rate_limit_refill_per_sec
      : 0;
  return {
    capacity,
    refill_per_sec: refill,
    scope: form.rate_limit_scope,
  };
}

function mtlsFormToRequest(
  form: RouteFormState,
  isUpdate: boolean,
): MtlsConfigRequest | undefined {
  const pem = form.mtls_ca_cert_pem.trim();
  if (pem === '') {
    // On update, empty PEM = clear the feature (API treats an
    // empty ca_cert_pem as "disable"). On create, omit entirely.
    return isUpdate
      ? { ca_cert_pem: '', required: false, allowed_organizations: [] }
      : undefined;
  }
  return {
    ca_cert_pem: pem,
    required: form.mtls_required,
    allowed_organizations: linesToArray(form.mtls_allowed_organizations),
  };
}

export function formStateToCreateRequest(form: RouteFormState): CreateRouteRequest {
  return {
    hostname: form.hostname,
    path_prefix: form.path_prefix || '/',
    backend_ids: form.backend_ids.length > 0 ? form.backend_ids : undefined,
    certificate_id: form.certificate_id || undefined,
    load_balancing: form.load_balancing,
    waf_enabled: form.waf_enabled,
    waf_mode: form.waf_mode,
    ...buildAdvancedFields(form),
  };
}

export function formStateToUpdateRequest(form: RouteFormState): UpdateRouteRequest {
  return {
    hostname: form.hostname,
    path_prefix: form.path_prefix,
    backend_ids: form.backend_ids,
    certificate_id: form.certificate_id !== undefined ? form.certificate_id : undefined,
    load_balancing: form.load_balancing,
    waf_enabled: form.waf_enabled,
    waf_mode: form.waf_mode,
    enabled: form.enabled,
    ...buildAdvancedFields(form, true),
  };
}

export function getModifiedFields(form: RouteFormState): Set<string> {
  const modified = new Set<string>();
  for (const key of Object.keys(ROUTE_DEFAULTS) as (keyof RouteFormState)[]) {
    if (key === 'path_rules') {
      if (form.path_rules.length > 0) modified.add(key);
      continue;
    }
    if (key === 'header_rules') {
      if (form.header_rules.length > 0) modified.add(key);
      continue;
    }
    if (key === 'traffic_splits') {
      if (form.traffic_splits.length > 0) modified.add(key);
      continue;
    }
    if (key === 'response_rewrite_rules') {
      if (form.response_rewrite_rules.length > 0) modified.add(key);
      continue;
    }
    const defaultVal = ROUTE_DEFAULTS[key];
    const currentVal = form[key];
    if (Array.isArray(defaultVal) && Array.isArray(currentVal)) {
      if (defaultVal.length !== currentVal.length || defaultVal.some((v, i) => v !== currentVal[i])) {
        modified.add(key);
      }
    } else if (defaultVal !== currentVal) {
      modified.add(key);
    }
  }
  return modified;
}

/**
 * Why a header rule of the form cannot be saved, or `null`. A rule
 * with nothing set (an "+ Add" left alone) is fine: the request drops
 * it. One with a value or backends but no header name is refused,
 * since dropping it would lose what the operator still sees.
 */
export function headerRuleError(rule: HeaderRuleFormState): string | null {
  const name = rule.header_name.trim();
  if (name === '') {
    return rule.value.trim() !== '' || rule.backend_ids.length > 0 ? 'header name is required' : null;
  }
  const nameErr = validateHttpHeaderName(name);
  if (nameErr !== null) return `header name: ${nameErr}`;
  if (rule.match_type === 'regex') {
    const regexErr = validateRegex(rule.value);
    if (regexErr !== null) return `regex value: ${regexErr}`;
  } else if (rule.value === '') {
    return `${rule.match_type} match needs a value (a regex \`.*\` matches any)`;
  }
  return null;
}

const HOSTNAME_PATTERN = /^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$/;

/**
 * Upper bound of a path rule's `rate_limit_rps` and `rate_limit_burst`,
 * the route-level fields' (`route-bounds.generated.ts`). The floor,
 * the route-level one too, is 0, which the runtime reads as a value,
 * not as "unset": an RPS of 0 lifts the route's limit on the rule's
 * paths, a burst of 0 sizes the bucket to the RPS.
 */
export const PATH_RULE_RATE_LIMIT_MAX = ROUTE_FIELD_BOUNDS.rate_limit_rps.max;

/**
 * The refusal of a path rule's RPS or burst text, or null when it is
 * empty (inherit) or an integer in the route-level field's range.
 */
export function pathRuleRateLimitError(raw: string): string | null {
  const text = raw.trim();
  if (text === '') return null;
  const { min, max } = ROUTE_FIELD_BOUNDS.rate_limit_rps;
  const n = Number(text);
  if (!Number.isInteger(n) || n < min || n > max) {
    return `must be an integer in ${min}..${max}`;
  }
  return null;
}

/**
 * Whether a number-typed form field is out of `min..=max` or not an
 * integer. A cleared `type="number"` input binds to `null`, which is
 * not a value either.
 */
function intOutside(value: number | null, min: number, max: number): boolean {
  return value === null || !Number.isInteger(value) || value < min || value > max;
}

/**
 * `null` when every node name of the selector text has the shape the
 * API accepts, the `group_name` alphabet; otherwise the message.
 * Whether each name is enrolled is the API's check, on the control
 * plane.
 */
export function validateNodeSelectorText(text: string): string | null {
  for (const name of tokenListToArray(text)) {
    const err = validateGroupName(name);
    if (err !== null) return `\`${name}\` is not a valid node name (${err})`;
  }
  return null;
}

function validateIpList(text: string): string {
  for (const line of linesToArray(text)) {
    const err = validateCidr(line);
    if (err !== null) return `Invalid IP or CIDR "${line}": ${err}`;
  }
  return '';
}

export function validateHostname(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) return 'Hostname is required';
  if (trimmed === '_') return ''; // catch-all hostname
  // A bracketed name is an IPv6 literal or nothing, as the API's
  // `ROUTE_HOSTNAME_SHAPE` takes it; `hostShape` is held to the API's
  // own reading by the vectors of `ip-literal.generated.ts`.
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    return hostShape(trimmed).kind === 'ipv6' ? '' : 'Invalid hostname: a bracketed literal must be an IPv6 address';
  }
  if (!HOSTNAME_PATTERN.test(trimmed)) return 'Invalid hostname';
  return '';
}

/**
 * Validate a `redirect_hostname` input. Empty = "clear the field" and
 * is accepted. The proxy emits redirects as
 * `{scheme}://{redirect_hostname}{path}{?query}` so the field must be
 * a bare DNS hostname - pasting a full URL results in a malformed
 * Location header on the next client request. Mirrors the server-side
 * `validate_redirect_hostname` in lorica-api so the UI can fail fast
 * with a clear, field-specific message.
 */
export function validateRedirectHostname(value: string): string {
  const trimmed = value.trim();
  if (trimmed === '') return '';
  if (trimmed.includes('://')) {
    return 'Drop the `http://` / `https://` - this field is a bare hostname, not a URL';
  }
  if (trimmed.includes('/')) {
    return 'Drop the path / trailing slash - this field is a bare hostname';
  }
  if (/[\s?#:@]/.test(trimmed)) {
    return 'Hostname contains an invalid character (whitespace, `?`, `#`, `:`, `@`)';
  }
  if (trimmed.length > DNS_NAME_MAX_LEN) return `Hostname is longer than ${DNS_NAME_MAX_LEN} characters (DNS limit)`;
  if (trimmed.startsWith('.') || trimmed.endsWith('.')) return 'Hostname must not start or end with a dot';
  for (const label of trimmed.split('.')) {
    if (label === '') return 'Hostname contains an empty DNS label (consecutive dots)';
    if (label.length > DNS_LABEL_MAX_LEN) return `Hostname contains a DNS label longer than ${DNS_LABEL_MAX_LEN} characters`;
    if (label.startsWith('-') || label.endsWith('-')) return 'Hostname contains a DNS label that starts or ends with `-`';
    if (!/^[A-Za-z0-9-]+$/.test(label)) return 'Hostname may only contain ASCII letters, digits, `-` and `.`';
  }
  return '';
}

/**
 * Result shape for `validateRouteFormWithTab`. `tab` names the drawer
 * tab that owns the offending field so the caller can auto-switch
 * the view and put the user in front of the problem; `null` means
 * the error spans multiple tabs or couldn't be attributed (fall back
 * to just displaying the message).
 */
export interface ValidationResult {
  message: string;
  tab: string | null;
  /**
   * The DOM id of the offending input, so the drawer can put the user
   * on it even before the field shows its own inline error. `null`
   * for a row of a list (a path rule, a traffic split), whose inputs
   * live in a row that may be collapsed.
   */
  field: string | null;
}

/**
 * Every client-side check of the route form, with the tab that owns
 * the first offending field. RouteDrawer uses the tab to auto-switch
 * when a submit fails so users don't have to hunt for the offending
 * field (F-02 UX review finding).
 */
export function validateRouteFormWithTab(form: RouteFormState): ValidationResult {
  const r = (message: string, tab: string | null = null, field: string | null = null): ValidationResult => ({
    message,
    tab,
    field,
  });

  const hostErr = validateHostname(form.hostname);
  if (hostErr) return r(hostErr, 'general', 'hostname');
  const redirHostErr = validateRedirectHostname(form.redirect_hostname);
  if (redirHostErr) return r(`Redirect to another host: ${redirHostErr}`, 'general', 'redirect-hostname');
  const redirToErr = validateUrl(form.redirect_to);
  if (redirToErr !== null) return r(`Redirect to (full URL): ${redirToErr}`, 'general', 'redirect-to');
  const prePatternErr = validateRegex(form.path_rewrite_pattern);
  if (prePatternErr !== null) return r(`Path rewrite pattern: ${prePatternErr}`, 'transform', 'rewrite-pattern');
  const preReplErr = validateRewriteReplacement(form.path_rewrite_replacement, form.path_rewrite_pattern);
  if (preReplErr !== null) return r(`Path rewrite replacement: ${preReplErr}`, 'transform', 'rewrite-replacement');
  for (let i = 0; i < form.path_rules.length; i++) {
    const pr = form.path_rules[i];
    const prRedirErr = validateUrl(pr.redirect_to);
    if (prRedirErr !== null) return r(`Path rule #${i + 1} redirect: ${prRedirErr}`, 'routing');
    if (pr.return_status && textOutsideBound(pr.return_status, 'return_status')) {
      const { min, max } = ROUTE_FIELD_BOUNDS.return_status;
      return r(`Path rule #${i + 1} return status must be in ${min}..${max}`, 'routing');
    }
    const rpsErr = pathRuleRateLimitError(pr.rate_limit_rps);
    if (rpsErr !== null) return r(`Path rule #${i + 1} RPS ${rpsErr}`, 'routing');
    const burstErr = pathRuleRateLimitError(pr.rate_limit_burst);
    if (burstErr !== null) return r(`Path rule #${i + 1} burst ${burstErr}`, 'routing');
  }
  const pathPrefixErr = validateRoutePath(form.path_prefix);
  if (pathPrefixErr !== null) return r(`Path prefix: ${pathPrefixErr}`, 'general', 'path');
  const stripErr = validateRoutePath(form.strip_path_prefix);
  if (stripErr !== null) return r(`Strip path prefix: ${stripErr}`, 'transform', 'strip-path');
  const addErr = validateRoutePath(form.add_path_prefix);
  if (addErr !== null) return r(`Add path prefix: ${addErr}`, 'transform', 'add-path');
  for (let i = 0; i < form.header_rules.length; i++) {
    const hrErr = headerRuleError(form.header_rules[i]);
    if (hrErr !== null) return r(`Header rule #${i + 1}: ${hrErr}`, 'routing');
  }
  for (let i = 0; i < form.path_rules.length; i++) {
    // Unlike a path prefix, a rule's path has no "clear": the API
    // refuses an empty one.
    const prPath = form.path_rules[i].path;
    const prPathErr = prPath.trim() === '' ? 'required' : validateRoutePath(prPath);
    if (prPathErr !== null) return r(`Path rule #${i + 1} path: ${prPathErr}`, 'routing');
  }
  const aliasErr = validateHostnameAliasList(form.hostname_aliases);
  if (aliasErr !== null) return r(`Hostname aliases: ${aliasErr}`, 'general', 'hostname-aliases');
  const groupErr = validateGroupName(form.group_name);
  if (groupErr !== null) return r(`Group: ${groupErr}`, 'general', 'route-group');
  const nodeSelectorErr = validateNodeSelectorText(form.node_selector);
  if (nodeSelectorErr !== null) return r(`Node selector: ${nodeSelectorErr}`, 'general', 'route-node-selector');
  const retryErr = validateHttpMethodList(form.retry_on_methods);
  if (retryErr !== null) return r(`Retry on methods: ${retryErr}`, 'upstream', 'retry-methods');
  const errorPageErr = validateErrorPageHtml(form.error_page_html);
  if (errorPageErr !== null) return r(`Error page HTML: ${errorPageErr}`, 'general', 'error-page-html');
  const proxyHeadersErr = validateHeadersMapText(form.proxy_headers);
  if (proxyHeadersErr) return r(`Proxy headers: ${proxyHeadersErr}`, 'transform', 'proxy-headers');
  const respHeadersErr = validateHeadersMapText(form.response_headers);
  if (respHeadersErr) return r(`Response headers: ${respHeadersErr}`, 'transform', 'response-headers');
  const proxyHeadersRemoveErr = validateHttpHeaderNameList(form.proxy_headers_remove);
  if (proxyHeadersRemoveErr) return r(`Remove proxy headers: ${proxyHeadersRemoveErr}`, 'transform', 'proxy-headers-remove');
  const respHeadersRemoveErr = validateHttpHeaderNameList(form.response_headers_remove);
  if (respHeadersRemoveErr) return r(`Remove response headers: ${respHeadersRemoveErr}`, 'transform', 'response-headers-remove');
  const cacheVaryErr = validateHttpHeaderNameList(form.cache_vary_headers);
  if (cacheVaryErr) return r(`Cache vary headers: ${cacheVaryErr}`, 'cache', 'cache-vary');
  const corsOriginsErr = validateCorsOriginList(form.cors_allowed_origins);
  if (corsOriginsErr) return r(`CORS allowed origins: ${corsOriginsErr}`, 'transform', 'cors-origins');
  const corsMethodsErr = validateHttpMethodList(form.cors_allowed_methods);
  if (corsMethodsErr) return r(`CORS allowed methods: ${corsMethodsErr}`, 'transform', 'cors-methods');
  if (outsideBound(form.connect_timeout_s, 'connect_timeout_s')) return r(`Connect timeout must be between ${boundRange('connect_timeout_s')}`, 'upstream', 'connect-timeout');
  if (outsideBound(form.read_timeout_s, 'read_timeout_s')) return r(`Read timeout must be between ${boundRange('read_timeout_s')}`, 'upstream', 'read-timeout');
  if (outsideBound(form.send_timeout_s, 'send_timeout_s')) return r(`Send timeout must be between ${boundRange('send_timeout_s')}`, 'upstream', 'send-timeout');
  if (form.max_body_mb.trim() !== '') {
    const n = Number(form.max_body_mb);
    if (!Number.isInteger(n) || n < 0 || n > MAX_BODY_MB_MAX) {
      return r(`Max body size must be an integer in 0..${MAX_BODY_MB_MAX} MB (0 = no limit)`, 'protection', 'max-body');
    }
  }
  const wafBodyScanErr = validateWafBodyScanMb(form.waf_body_scan_max_mb);
  if (wafBodyScanErr) return r(wafBodyScanErr, 'protection', 'waf-body-scan-max');
  const compressionErr = validateCompressionSettings(form);
  if (compressionErr) return r(compressionErr, 'transform', 'compression-encodings');
  // Cache TTL / max size : 0 is a valid sentinel (always-
  // revalidate for TTL, no size cap for max_size). See the
  // matching backend comment in `validate_route_numeric_bounds`.
  if (outsideBound(form.cache_ttl_s, 'cache_ttl_s')) return r(`Cache TTL must be between ${boundRange('cache_ttl_s')}`, 'cache', 'cache-ttl');
  if (!Number.isFinite(form.cache_max_mb) || form.cache_max_mb < 0 || form.cache_max_mb > CACHE_MAX_MB_MAX) return r(`Cache max size must be between 0 and ${CACHE_MAX_MB_MAX} MiB`, 'cache', 'cache-max-mb');
  if (outsideBound(form.stale_while_revalidate_s, 'stale_while_revalidate_s')) return r(`Stale-while-revalidate must be between ${boundRange('stale_while_revalidate_s')}`, 'cache', 'stale-revalidate');
  if (outsideBound(form.stale_if_error_s, 'stale_if_error_s')) return r(`Stale-if-error must be between ${boundRange('stale_if_error_s')}`, 'cache', 'stale-error');
  if (form.max_connections && textOutsideBound(form.max_connections, 'max_connections')) {
    return r(`Max connections must be between ${boundRange('max_connections')} (0 = no limit)`, 'protection', 'max-connections');
  }
  if (outsideBound(form.slowloris_threshold_ms, 'slowloris_threshold_ms')) {
    return r(`Slowloris threshold must be between ${boundRange('slowloris_threshold_ms')} ms`, 'protection', 'slowloris-threshold');
  }
  if (form.auto_ban_threshold.trim() !== '' && textOutsideBound(form.auto_ban_threshold, 'auto_ban_threshold')) {
    return r(`Auto-ban threshold must be between ${boundRange('auto_ban_threshold')} (0 = disabled)`, 'protection', 'auto-ban-threshold');
  }
  if (outsideBound(form.auto_ban_duration_s, 'auto_ban_duration_s')) {
    return r(`Auto-ban duration must be between ${boundRange('auto_ban_duration_s')}`, 'protection', 'auto-ban-duration');
  }
  if (form.retry_attempts && textOutsideBound(form.retry_attempts, 'retry_attempts')) {
    return r(`Retry attempts must be between ${boundRange('retry_attempts')}`, 'upstream', 'retry-attempts');
  }
  if (form.return_status && textOutsideBound(form.return_status, 'return_status')) {
    const { min, max } = ROUTE_FIELD_BOUNDS.return_status;
    return r(`Return status must be an HTTP code in ${min}..${max}`, 'general', 'return-status');
  }
  if (form.cors_max_age_s.trim() !== '' && textOutsideBound(form.cors_max_age_s, 'cors_max_age_s')) {
    const { min, max } = ROUTE_FIELD_BOUNDS.cors_max_age_s;
    return r(`CORS max age must be an integer in ${min}..${max}`, 'transform', 'cors-max-age');
  }
  const allowErr = validateIpList(form.ip_allowlist);
  if (allowErr) return r(`IP allowlist: ${allowErr}`, 'security', 'ip-allow');
  const denyErr = validateIpList(form.ip_denylist);
  if (denyErr) return r(`IP denylist: ${denyErr}`, 'security', 'ip-deny');
  if (form.bot_enabled) {
    if (intOutside(form.bot_cookie_ttl_s, 1, BOT_COOKIE_TTL_MAX)) {
      return r(`Bot protection cookie TTL must be between 1 and ${BOT_COOKIE_TTL_MAX}`, 'protection', 'bot-cookie-ttl');
    }
    for (const token of form.bot_bypass_asns.split(/[,\s]+/).filter((t) => t !== '')) {
      const asnErr = validateAsn(token);
      if (asnErr !== null) return r(`Bot bypass ASN "${token}": ${asnErr}`, 'protection', 'bot-bypass-asns');
    }
  }
  if (form.basic_auth_username.trim() !== '' && form.basic_auth_password === '' && !form.basic_auth_has_password) {
    return r('Basic auth needs a password; clear the username to turn it off', 'security', 'basic-auth-pass');
  }
  // Traffic splits
  let totalWeight = 0;
  for (const s of form.traffic_splits) {
    if (!Number.isInteger(s.weight_percent) || s.weight_percent < 0 || s.weight_percent > 100) {
      return r(`Traffic split weight must be 0..100 (got ${s.weight_percent})`, 'routing');
    }
    if (s.weight_percent > 0 && s.backend_ids.length === 0) {
      return r('Traffic split with non-zero weight must select at least one backend', 'routing');
    }
    totalWeight += s.weight_percent;
  }
  if (totalWeight > 100) {
    return r(`Traffic splits: cumulative weight must be <= 100 (got ${totalWeight})`, 'routing');
  }
  // Forward auth
  if (form.forward_auth_address.trim() !== '') {
    const addr = form.forward_auth_address.trim();
    if (!/^https?:\/\/[^\s/]+/.test(addr)) {
      return r('Forward auth URL must start with http:// or https:// and include a host', 'security', 'fa-address');
    }
    if (intOutside(form.forward_auth_timeout_ms, FORWARD_AUTH_TIMEOUT_MS_MIN, FORWARD_AUTH_TIMEOUT_MS_MAX)) {
      return r(
        `Forward auth timeout must be ${FORWARD_AUTH_TIMEOUT_MS_MIN}..${FORWARD_AUTH_TIMEOUT_MS_MAX} ms`,
        'security',
        'fa-timeout',
      );
    }
    if (intOutside(form.forward_auth_verdict_cache_ttl_ms, 0, FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX)) {
      return r(`Forward auth verdict cache must be 0..${FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX} ms`, 'security', 'fa-verdict-cache');
    }
  }
  // Mirror (absorbed into Routing tab in the v1.4.0 UX refactor)
  if (form.mirror_backend_ids.length > 0) {
    if (intOutside(form.mirror_sample_percent, 0, 100)) {
      return r('Mirror sample percent must be 0..100', 'routing', 'mirror-sample');
    }
    if (intOutside(form.mirror_timeout_ms, 1, MIRROR_TIMEOUT_MS_MAX)) {
      return r(`Mirror timeout must be 1..${MIRROR_TIMEOUT_MS_MAX} ms`, 'routing', 'mirror-timeout');
    }
    if (intOutside(form.mirror_max_body_bytes, 0, MIRROR_MAX_BODY_BYTES_MAX)) {
      return r(
        `Mirror max body bytes must be 0..${MIRROR_MAX_BODY_BYTES_MAX} (${MIRROR_MAX_BODY_BYTES_MAX / MIB} MiB; 0 = headers only)`,
        'routing',
        'mirror-max-body',
      );
    }
  }
  // Response rewrite
  if (form.response_rewrite_rules.length > 0) {
    const mb = Number(form.response_rewrite_max_body_bytes);
    if (!Number.isInteger(mb) || mb < 1 || mb > RESPONSE_REWRITE_MAX_BODY_CEILING) {
      return r(
        `Response rewrite max body bytes must be 1..${RESPONSE_REWRITE_MAX_BODY_CEILING} (${RESPONSE_REWRITE_MAX_BODY_CEILING / MIB} MiB)`,
        'transform',
        'rr-max-body',
      );
    }
    for (let i = 0; i < form.response_rewrite_rules.length; i++) {
      const rule = form.response_rewrite_rules[i];
      if (!rule.pattern.trim()) {
        return r(`Response rewrite rule ${i + 1}: pattern must not be empty`, 'transform', `rr-pattern-${i}`);
      }
      if (utf8Length(rule.pattern) > RESPONSE_REWRITE_PATTERN_MAX_LEN) {
        return r(`Response rewrite rule ${i + 1}: pattern must be <= ${RESPONSE_REWRITE_PATTERN_MAX_LEN} bytes`, 'transform', `rr-pattern-${i}`);
      }
      if (utf8Length(rule.replacement) > RESPONSE_REWRITE_REPLACEMENT_MAX_LEN) {
        return r(`Response rewrite rule ${i + 1}: replacement must be <= ${RESPONSE_REWRITE_REPLACEMENT_MAX_LEN} bytes`, 'transform', `rr-replacement-${i}`);
      }
      if (rule.is_regex) {
        const patternErr = validateRegex(rule.pattern);
        if (patternErr !== null) {
          return r(`Response rewrite rule ${i + 1}: invalid regex (${patternErr})`, 'transform', `rr-pattern-${i}`);
        }
        const replErr = validateRewriteReplacement(rule.replacement, rule.pattern, RESPONSE_REWRITE_REPLACEMENT_MAX_LEN);
        if (replErr) {
          return r(`Response rewrite rule ${i + 1}: ${replErr}`, 'transform', `rr-replacement-${i}`);
        }
      }
      const maxStr = rule.max_replacements.trim();
      if (maxStr !== '') {
        const n = Number(maxStr);
        if (!Number.isInteger(n) || n < 1) {
          return r(`Response rewrite rule ${i + 1}: max_replacements must be a positive integer (or empty for unlimited)`, 'transform', `rr-max-${i}`);
        }
      }
    }
  }
  // mTLS
  const mtlsPemErr = validateMtlsPemShape(form.mtls_ca_cert_pem);
  if (mtlsPemErr) return r(`mTLS CA PEM: ${mtlsPemErr}`, 'security', 'mtls-ca');
  if (form.mtls_ca_cert_pem.trim() !== '') {
    const orgErr = validateMtlsOrganizationList(form.mtls_allowed_organizations);
    if (orgErr) return r(`mTLS allowed organizations: ${orgErr}`, 'security', 'mtls-orgs');
  }
  return r('', null);
}

/**
 * `validateRouteFormWithTab` without the tab: the message alone, empty
 * when the form is clean.
 */
export function validateRouteForm(form: RouteFormState): string {
  return validateRouteFormWithTab(form).message;
}

/**
 * The drawer header's chips for a route form as it stands: one derived
 * fact each, so an operator can tell which features are armed without
 * clicking through the tabs. Tones follow the subsection accents.
 */
export function routeSummaryChips(form: RouteFormState): DrawerChip[] {
  const chips: DrawerChip[] = [];
  if (form.certificate_id) chips.push({ label: form.force_https ? 'TLS (forced)' : 'TLS', tone: 'green' });

  // Terminal responses: the proxy answers without a backend.
  if (form.redirect_to || form.redirect_hostname) chips.push({ label: 'Redirect', tone: 'pink' });
  if (form.return_status) chips.push({ label: `Returns ${form.return_status}`, tone: 'pink' });

  if (form.sticky_session) chips.push({ label: 'Sticky', tone: 'cyan' });
  if (form.traffic_splits.length > 0) {
    const total = form.traffic_splits.reduce((sum, split) => sum + (split.weight_percent || 0), 0);
    chips.push({ label: `Split ${total}%`, tone: 'cyan' });
  }
  if (form.header_rules.length > 0) {
    chips.push({ label: `${form.header_rules.length} header rule${form.header_rules.length > 1 ? 's' : ''}`, tone: 'purple' });
  }
  if (form.path_rules.length > 0) {
    chips.push({ label: `${form.path_rules.length} path rule${form.path_rules.length > 1 ? 's' : ''}`, tone: 'orange' });
  }
  if (form.mirror_backend_ids.length > 0) chips.push({ label: `Mirror ${form.mirror_sample_percent}%`, tone: 'slate' });

  if (form.waf_enabled) chips.push({ label: form.waf_mode === 'blocking' ? 'WAF blocking' : 'WAF detect', tone: 'red' });
  if (form.basic_auth_username && (form.basic_auth_password || form.basic_auth_has_password)) {
    chips.push({ label: 'Basic auth', tone: 'cyan' });
  }
  if (form.forward_auth_address) chips.push({ label: 'Forward auth', tone: 'teal' });
  if (form.mtls_ca_cert_pem.trim()) chips.push({ label: form.mtls_required ? 'mTLS required' : 'mTLS optional', tone: 'slate' });

  if (form.rate_limit_capacity && Number(form.rate_limit_capacity) > 0) {
    chips.push({ label: `Rate ${form.rate_limit_refill_per_sec}/s`, tone: 'blue' });
  }
  if (form.geoip_mode && form.geoip_countries.trim()) {
    const countries = form.geoip_countries.split(/[,\s]+/).filter((country) => country.length > 0);
    chips.push({ label: geoipChipLabel(form.geoip_mode, countries), tone: 'orange' });
  }
  if (form.bot_enabled) {
    const mode =
      form.bot_mode === 'javascript' ? `JS(${form.bot_pow_difficulty})` : form.bot_mode === 'captcha' ? 'Captcha' : 'Cookie';
    chips.push({ label: `Bot ${mode}`, tone: 'pink' });
  }

  if (form.cache_enabled) chips.push({ label: `Cache ${form.cache_ttl_s}s`, tone: 'cyan' });
  // Compression is the smallest Transform flag worth surfacing.
  if (form.compression_enabled) chips.push({ label: form.compression_encodings.join(' / ') || 'compression', tone: 'teal' });
  return chips;
}

/**
 * The changes from `saved` to `form` with a large blast radius if saved
 * by mistake, worded for the warn note above the drawer's Save button.
 * Empty when none, and for a route not yet created.
 */
export function riskyRouteChanges(saved: RouteResponse | null, form: RouteFormState): string[] {
  if (!saved) return [];
  const risks: string[] = [];
  if (form.load_balancing !== saved.load_balancing) {
    risks.push(
      `Load balancing algorithm: ${loadBalancingLabel(saved.load_balancing)} -> ${loadBalancingLabel(form.load_balancing)}. Breaks sticky affinity for existing sessions.`,
    );
  }
  if ((form.certificate_id || '') !== (saved.certificate_id || '')) {
    const before = saved.certificate_id ? 'a TLS cert' : 'HTTP only';
    const after = form.certificate_id ? 'a different TLS cert' : 'HTTP only';
    risks.push(`TLS certificate: ${before} -> ${after}. Clients may see a handshake error during rollout.`);
  }
  if (saved.waf_enabled && !form.waf_enabled) {
    risks.push(
      'WAF disabled: incoming traffic is no longer inspected against the rule set, and its findings stop feeding the global WAF auto-ban.',
    );
  }
  if (!saved.mtls?.required && form.mtls_required && form.mtls_ca_cert_pem.trim()) {
    risks.push('mTLS required just turned on: clients without a valid client certificate will be rejected with 496.');
  }
  return risks;
}
