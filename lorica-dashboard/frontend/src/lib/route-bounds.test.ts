import { describe, it, expect } from 'vitest';
import { ROUTE_DEFAULTS, validateRouteFormWithTab, type RouteFormState } from './route-form';
import {
  BOT_CAPTCHA_ALPHABET_DEFAULT,
  BOT_CAPTCHA_ALPHABET_MAX,
  BOT_CAPTCHA_ALPHABET_MIN,
  BOT_COOKIE_TTL_MAX,
  FORWARD_AUTH_TIMEOUT_MS_MAX,
  FORWARD_AUTH_TIMEOUT_MS_MIN,
  FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX,
  MIRROR_MAX_BODY_BYTES_MAX,
  MIRROR_TIMEOUT_MS_MAX,
  RESPONSE_REWRITE_MAX_BODY_CEILING,
  ROUTE_FIELD_BOUNDS,
  type RouteBoundedField,
} from './route-bounds.generated';

const MIB = 1024 * 1024;

/**
 * How a value of each bounded route field reaches the form, in the
 * form's own unit and type; `null` for a field the form does not edit.
 * A field added to the generated table is a type error here until it
 * is given a probe or a reason.
 */
const PROBES: Record<RouteBoundedField, ((value: number) => Partial<RouteFormState>) | null> = {
  connect_timeout_s: (v) => ({ connect_timeout_s: v }),
  read_timeout_s: (v) => ({ read_timeout_s: v }),
  send_timeout_s: (v) => ({ send_timeout_s: v }),
  cache_ttl_s: (v) => ({ cache_ttl_s: v }),
  cache_max_bytes: (v) => ({ cache_max_mb: v / MIB }),
  max_connections: (v) => ({ max_connections: String(v) }),
  slowloris_threshold_ms: (v) => ({ slowloris_threshold_ms: v }),
  auto_ban_threshold: (v) => ({ auto_ban_threshold: String(v) }),
  auto_ban_duration_s: (v) => ({ auto_ban_duration_s: v }),
  return_status: (v) => ({ return_status: String(v) }),
  retry_attempts: (v) => ({ retry_attempts: String(v) }),
  stale_while_revalidate_s: (v) => ({ stale_while_revalidate_s: v }),
  stale_if_error_s: (v) => ({ stale_if_error_s: v }),
  cors_max_age_s: (v) => ({ cors_max_age_s: String(v) }),
  max_request_body_bytes: (v) => ({ max_body_mb: String(v / MIB) }),
  // The route-level legacy limit is not on the form; a path rule's RPS
  // and burst take its bounds (`path-rule-bounds.test.ts`).
  rate_limit_rps: null,
  rate_limit_burst: null,
  waf_body_scan_max_bytes: (v) => ({ waf_body_scan_max_mb: String(v / MIB) }),
};

function messageFor(overrides: Partial<RouteFormState>): string {
  return validateRouteFormWithTab({ ...ROUTE_DEFAULTS, hostname: 'app.example.com', ...overrides }).message;
}

describe('route form bounds rendered from the API', () => {
  for (const [field, { min, max }] of Object.entries(ROUTE_FIELD_BOUNDS) as [RouteBoundedField, { min: number; max: number }][]) {
    const probe = PROBES[field];
    if (probe === null) continue;
    it(`accepts ${field} at ${min} and ${max}, refuses one past either`, () => {
      expect(messageFor(probe(min)), `${field}=${min}`).toBe('');
      expect(messageFor(probe(max)), `${field}=${max}`).toBe('');
      expect(messageFor(probe(min - 1)), `${field}=${min - 1}`).not.toBe('');
      expect(messageFor(probe(max + 1)), `${field}=${max + 1}`).not.toBe('');
    });
  }

  it('holds the nested configurations to their ceilings', () => {
    const forwardAuth = { forward_auth_address: 'https://auth.example.com/check' };
    const cases: [Partial<RouteFormState>, Partial<RouteFormState>][] = [
      [
        { ...forwardAuth, forward_auth_timeout_ms: FORWARD_AUTH_TIMEOUT_MS_MIN },
        { ...forwardAuth, forward_auth_timeout_ms: FORWARD_AUTH_TIMEOUT_MS_MIN - 1 },
      ],
      [
        { ...forwardAuth, forward_auth_timeout_ms: FORWARD_AUTH_TIMEOUT_MS_MAX },
        { ...forwardAuth, forward_auth_timeout_ms: FORWARD_AUTH_TIMEOUT_MS_MAX + 1 },
      ],
      [
        { ...forwardAuth, forward_auth_verdict_cache_ttl_ms: FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX },
        { ...forwardAuth, forward_auth_verdict_cache_ttl_ms: FORWARD_AUTH_VERDICT_CACHE_TTL_MS_MAX + 1 },
      ],
      [
        { bot_enabled: true, bot_cookie_ttl_s: BOT_COOKIE_TTL_MAX },
        { bot_enabled: true, bot_cookie_ttl_s: BOT_COOKIE_TTL_MAX + 1 },
      ],
      [
        { mirror_backend_ids: ['b1'], mirror_timeout_ms: MIRROR_TIMEOUT_MS_MAX },
        { mirror_backend_ids: ['b1'], mirror_timeout_ms: MIRROR_TIMEOUT_MS_MAX + 1 },
      ],
      [
        { mirror_backend_ids: ['b1'], mirror_max_body_bytes: MIRROR_MAX_BODY_BYTES_MAX },
        { mirror_backend_ids: ['b1'], mirror_max_body_bytes: MIRROR_MAX_BODY_BYTES_MAX + 1 },
      ],
    ];
    for (const [accepted, refused] of cases) {
      expect(messageFor(accepted), JSON.stringify(accepted)).toBe('');
      expect(messageFor(refused), JSON.stringify(refused)).not.toBe('');
    }
    const rule = { pattern: 'a', replacement: 'b', is_regex: false, max_replacements: '' };
    expect(
      messageFor({
        response_rewrite_rules: [rule],
        response_rewrite_max_body_bytes: RESPONSE_REWRITE_MAX_BODY_CEILING + 1,
      }),
    ).toContain('Response rewrite max body bytes');
  });
});

describe('the default captcha alphabet the Protection tab describes', () => {
  // The tab's hint says the default leaves out the confusable glyphs and
  // the ones the bundled font cannot render; this holds it to that.
  it('holds none of the glyphs the hint names', () => {
    for (const glyph of '0O1lILo') {
      expect(BOT_CAPTCHA_ALPHABET_DEFAULT, glyph).not.toContain(glyph);
    }
  });

  it('is an alphabet the API accepts', () => {
    expect(BOT_CAPTCHA_ALPHABET_DEFAULT.length).toBeGreaterThanOrEqual(BOT_CAPTCHA_ALPHABET_MIN);
    expect(BOT_CAPTCHA_ALPHABET_DEFAULT.length).toBeLessThanOrEqual(BOT_CAPTCHA_ALPHABET_MAX);
    expect(new Set(BOT_CAPTCHA_ALPHABET_DEFAULT).size).toBe(BOT_CAPTCHA_ALPHABET_DEFAULT.length);
  });
});
