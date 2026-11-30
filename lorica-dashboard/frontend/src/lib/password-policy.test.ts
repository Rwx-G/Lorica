import { describe, it, expect } from 'vitest';

import type { PasswordPolicy } from './api';
import { describePasswordPolicy, passwordPolicyError } from './password-policy';

const strict: PasswordPolicy = { min_length: 14, max_length_bytes: 128, require_complexity: true };
const lenient: PasswordPolicy = { min_length: 8, max_length_bytes: 128, require_complexity: false };

// The cases of `password_policy.rs`'s own tests, so the two sides
// answer the same inputs the same way.
describe('passwordPolicyError', () => {
  it('refuses below the minimum, counted in characters', () => {
    expect(passwordPolicyError('Short1!', strict)).toContain('at least 14');
    expect(passwordPolicyError('Éaaaaaaaaaa42!', strict)).toBeNull();
  });

  it('refuses over the byte cap', () => {
    expect(passwordPolicyError(`Aa1!${'x'.repeat(130)}`, strict)).toContain('128');
    // 64 two-byte characters are 128 bytes: at the cap, not over it.
    expect(passwordPolicyError(`Aa1!${'é'.repeat(62)}`, strict)).toBeNull();
  });

  it('refuses a missing character class', () => {
    expect(passwordPolicyError('OnlyLettersHereAbc', strict)).toContain('uppercase');
  });

  it('counts a space as a symbol and any script as a letter', () => {
    expect(passwordPolicyError('Correct Horse 42x', strict)).toBeNull();
    expect(passwordPolicyError('Ωmega-letters-42x', strict)).toBeNull();
  });

  it('checks only the length when complexity is off', () => {
    expect(passwordPolicyError('aaaaaaaa', lenient)).toBeNull();
    expect(passwordPolicyError('aaaa', lenient)).toContain('at least 8');
  });

  it('follows the policy it is given, not a copy of the defaults', () => {
    const longer: PasswordPolicy = { ...strict, min_length: 20 };
    expect(passwordPolicyError('Correct-Horse-42!', longer)).toContain('at least 20');
  });
});

describe('describePasswordPolicy', () => {
  it('names the length, and the classes only when required', () => {
    expect(describePasswordPolicy(strict)).toContain('14');
    expect(describePasswordPolicy(strict)).toContain('symbol');
    expect(describePasswordPolicy(lenient)).toBe('At least 8 characters.');
  });
});
