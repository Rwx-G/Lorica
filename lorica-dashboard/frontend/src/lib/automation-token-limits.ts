/**
 * The automation token defaults and ceilings the mint form explains.
 * The API still decides: the form shows these and sends nothing it
 * would not send without them. They mirror constants the generated
 * scope file does not carry, and `automation-token-limits.test.ts`
 * holds each to its Rust source.
 */
import type { AutomationScope } from './api';

/** `AUTOMATION_TOKEN_DEFAULT_LIFETIME_DAYS` in `lorica-config`: the lifetime an empty field gets. */
export const AUTOMATION_TOKEN_DEFAULT_LIFETIME_DAYS = 365;

/** `AUTOMATION_TOKEN_DEFAULT_MAX_TTL_SECONDS` in `lorica-config`: the environment TTL ceiling an empty field gets. */
export const AUTOMATION_TOKEN_DEFAULT_MAX_TTL_SECONDS = 7 * 24 * 60 * 60;

/**
 * The scopes that cap a token's lifetime below the default, with the
 * cap in days: `AUTOMATION_SETTINGS_WRITE_MAX_LIFETIME_DAYS` in
 * `lorica-automation-policy`, applied by `AutomationToken::validate`.
 */
export const LIFETIME_CEILING_DAYS: Readonly<Partial<Record<AutomationScope, number>>> = {
  'settings:write': 7,
};

/** The tightest lifetime cap `scopes` carry, and the scope that sets it; `null` when none does. */
export function lifetimeCeiling(
  scopes: readonly AutomationScope[],
): { days: number; scope: AutomationScope } | null {
  let tightest: { days: number; scope: AutomationScope } | null = null;
  for (const scope of scopes) {
    const days = LIFETIME_CEILING_DAYS[scope];
    if (days !== undefined && (tightest === null || days < tightest.days)) tightest = { days, scope };
  }
  return tightest;
}
