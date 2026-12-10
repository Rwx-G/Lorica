// @vitest-environment node
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';

import {
  AUTOMATION_TOKEN_DEFAULT_LIFETIME_DAYS,
  AUTOMATION_TOKEN_DEFAULT_MAX_TTL_SECONDS,
  LIFETIME_CEILING_DAYS,
  lifetimeCeiling,
} from './automation-token-limits';

function source(path: string): string {
  return readFileSync(new URL(`../../../../${path}`, import.meta.url), 'utf8');
}

const MODEL = source('lorica-config/src/models/automation_token.rs');
const SCOPE = source('lorica-automation-policy/src/scope.rs');

/** The value of `pub const NAME: T = a * b * ...;`, its factors multiplied. */
function rustConst(src: string, name: string): number {
  const match = new RegExp(`pub const ${name}: \\w+ = ([\\d\\s*_]+);`).exec(src);
  if (!match) throw new Error(`${name} not found`);
  return match[1]
    .split('*')
    .map((factor) => Number(factor.trim().replaceAll('_', '')))
    .reduce((a, b) => a * b, 1);
}

describe('the automation token limits the mint form shows', () => {
  it('match the Rust defaults', () => {
    expect(AUTOMATION_TOKEN_DEFAULT_LIFETIME_DAYS).toBe(rustConst(MODEL, 'AUTOMATION_TOKEN_DEFAULT_LIFETIME_DAYS'));
    expect(AUTOMATION_TOKEN_DEFAULT_MAX_TTL_SECONDS).toBe(rustConst(MODEL, 'AUTOMATION_TOKEN_DEFAULT_MAX_TTL_SECONDS'));
  });

  it('cap exactly the scopes the validator caps, at its ceiling', () => {
    const validate = MODEL.slice(MODEL.indexOf('let ceiling = chrono::Duration::days('));
    const capped = validate.slice(0, validate.indexOf('Ok(())'));
    expect([...capped.matchAll(/has_scope\(AutomationScope::(\w+)\)/g)].map((m) => m[1])).toEqual(['SettingsWrite']);
    expect(capped).toContain('AUTOMATION_SETTINGS_WRITE_MAX_LIFETIME_DAYS');
    expect(LIFETIME_CEILING_DAYS).toEqual({
      'settings:write': rustConst(SCOPE, 'AUTOMATION_SETTINGS_WRITE_MAX_LIFETIME_DAYS'),
    });
  });

  it('names the tightest cap a selection carries, or none', () => {
    expect(lifetimeCeiling(['environments:read'])).toBeNull();
    expect(lifetimeCeiling(['logs:read', 'settings:write'])).toEqual({
      days: LIFETIME_CEILING_DAYS['settings:write'],
      scope: 'settings:write',
    });
  });
});
