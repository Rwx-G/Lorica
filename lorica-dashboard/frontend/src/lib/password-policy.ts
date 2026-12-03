/**
 * The password policy, checked before a change is sent.
 *
 * The server is the enforcement (`validate_password` in
 * `lorica-api/src/password_policy.rs`) and its refusal is shown as is;
 * this check only spares a round trip. The policy itself is not
 * restated here: it is read from `/auth/me` (`password_policy`), which
 * serves the settings the server enforces, so an operator who changes
 * them in Settings changes what this checks.
 *
 * The character classes follow the server's Unicode semantics: an
 * uppercase and a lowercase letter in any script, an ASCII digit, and a
 * "symbol" that is anything neither a letter nor a number (a space
 * counts, so a passphrase qualifies). Length is counted in code points
 * for the minimum and in UTF-8 bytes for the cap, as the server counts.
 */

import type { PasswordPolicy } from './api';

const UPPER = /\p{Uppercase}/u;
const LOWER = /\p{Lowercase}/u;
const DIGIT = /[0-9]/;
const SYMBOL = /[^\p{Alphabetic}\p{N}]/u;

/** Why `password` fails `policy`, or `null` when it meets it. */
export function passwordPolicyError(password: string, policy: PasswordPolicy): string | null {
  if ([...password].length < policy.min_length) {
    return `Password must be at least ${policy.min_length} characters`;
  }
  if (new TextEncoder().encode(password).length > policy.max_length_bytes) {
    return `Password must not exceed ${policy.max_length_bytes} bytes`;
  }
  if (
    policy.require_complexity &&
    !(UPPER.test(password) && LOWER.test(password) && DIGIT.test(password) && SYMBOL.test(password))
  ) {
    return 'Password must contain an uppercase letter, a lowercase letter, a digit, and a symbol';
  }
  return null;
}

/** One line describing `policy`, for the form's hint. */
export function describePasswordPolicy(policy: PasswordPolicy): string {
  const length = `At least ${policy.min_length} characters`;
  return policy.require_complexity
    ? `${length}, with an uppercase letter, a lowercase letter, a digit and a symbol (a space counts).`
    : `${length}.`;
}
