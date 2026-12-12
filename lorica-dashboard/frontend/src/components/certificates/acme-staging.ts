/**
 * Whether a certificate's issuer is the ACME staging directory's, read
 * the way the API reads it to pick the directory a renewal orders from:
 * `STAGING` in any ASCII case.
 *
 * A regular expression without the `u` flag folds ASCII letters only,
 * as Rust's `to_ascii_uppercase` does, where `toUpperCase` would also
 * turn `ſ` into `S`. `acme-staging.generated.ts` holds the vectors both
 * sides are tested against.
 */
export function isStagingIssuer(issuer: string): boolean {
  return /STAGING/i.test(issuer);
}
