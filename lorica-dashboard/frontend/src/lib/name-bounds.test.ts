import { describe, expect, it } from 'vitest';
import {
  SECURITY_PRESET_NAME_MAX_LEN,
  SECURITY_PRESET_NAME_PATTERN,
  SECURITY_PRESET_NAME_VECTORS,
  USERNAME_MAX_LEN,
  USERNAME_MIN_LEN,
  USERNAME_PATTERN,
  USERNAME_VECTORS,
} from './name-bounds.generated';
import { validateSecurityPresetName } from './validators';

// The vectors carry the verdict of the API's own validator for each
// name (lorica-api/tests/name_bounds_fixture.rs); these replay them
// through what the dashboard applies, so a pattern the regex dialects
// read apart turns red here. A browser compiles an input's `pattern`
// with the `v` flag, or `u` where it lacks it; the dashboard's own
// checks use `u`.
const FLAGS = ['u', 'v'];

function inBounds(input: string, min: number, max: number): boolean {
  return input.length >= min && input.length <= max;
}

describe('username rule', () => {
  for (const flags of FLAGS) {
    it(`takes what the API takes, the pattern read with the ${flags} flag`, () => {
      const shape = new RegExp(`^(?:${USERNAME_PATTERN})$`, flags);
      for (const { input, accepted } of USERNAME_VECTORS) {
        const taken = inBounds(input, USERNAME_MIN_LEN, USERNAME_MAX_LEN) && shape.test(input);
        expect(taken, JSON.stringify(input)).toBe(accepted);
      }
    });
  }
});

describe('security preset name rule', () => {
  it('takes what the API takes through the form check', () => {
    for (const { input, accepted } of SECURITY_PRESET_NAME_VECTORS) {
      expect(validateSecurityPresetName(input) === null, JSON.stringify(input)).toBe(accepted);
    }
  });

  for (const flags of FLAGS) {
    it(`takes what the API takes, the pattern read with the ${flags} flag`, () => {
      const shape = new RegExp(`^(?:${SECURITY_PRESET_NAME_PATTERN})$`, flags);
      for (const { input, accepted } of SECURITY_PRESET_NAME_VECTORS) {
        const taken = inBounds(input, 1, SECURITY_PRESET_NAME_MAX_LEN) && shape.test(input);
        expect(taken, JSON.stringify(input)).toBe(accepted);
      }
    });
  }
});
