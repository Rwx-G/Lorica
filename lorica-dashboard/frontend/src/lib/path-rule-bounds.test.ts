import { describe, it, expect } from 'vitest';
import {
  PATH_RULE_RATE_LIMIT_MAX,
  ROUTE_DEFAULTS,
  pathRuleRateLimitError,
  validateRouteFormWithTab,
  type PathRuleFormState,
  type RouteFormState,
} from './route-form';
import { ROUTE_FIELD_BOUNDS } from './route-bounds.generated';

function formWithRule(overrides: Partial<PathRuleFormState>): RouteFormState {
  const rule: PathRuleFormState = {
    path: '/login',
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
    ...overrides,
  };
  return { ...ROUTE_DEFAULTS, hostname: 'app.example.com', path_rules: [rule] };
}

describe('path rule rate-limit bounds', () => {
  it('hold the RPS and burst to the route-level bounds the API states', () => {
    expect(PATH_RULE_RATE_LIMIT_MAX).toBe(ROUTE_FIELD_BOUNDS.rate_limit_rps.max);
    expect(PATH_RULE_RATE_LIMIT_MAX).toBe(ROUTE_FIELD_BOUNDS.rate_limit_burst.max);
    expect(ROUTE_FIELD_BOUNDS.rate_limit_rps.min).toBe(ROUTE_FIELD_BOUNDS.rate_limit_burst.min);
  });

  it('accept 0 and the ceiling, refuse below, above and fractions', () => {
    for (const ok of ['', '0', '1', String(PATH_RULE_RATE_LIMIT_MAX)]) {
      expect(pathRuleRateLimitError(ok), ok).toBeNull();
    }
    for (const bad of ['-1', String(PATH_RULE_RATE_LIMIT_MAX + 1), '1.5', 'abc']) {
      expect(pathRuleRateLimitError(bad), bad).not.toBeNull();
    }
  });

  it('let a rule lifting the limit with RPS 0 and burst 0 be saved', () => {
    expect(validateRouteFormWithTab(formWithRule({ rate_limit_rps: '0', rate_limit_burst: '0' })).message).toBe('');
  });

  it('stop the save on an RPS or burst out of bounds', () => {
    const rps = validateRouteFormWithTab(formWithRule({ rate_limit_rps: '-1' }));
    expect(rps.message).toContain('Path rule #1 RPS');
    expect(rps.tab).toBe('routing');
    const burst = validateRouteFormWithTab(formWithRule({ rate_limit_burst: String(PATH_RULE_RATE_LIMIT_MAX + 1) }));
    expect(burst.message).toContain('Path rule #1 burst');
  });
});
