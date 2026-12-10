/**
 * Certificate issuers, each with whether the API reads it as the ACME
 * staging directory's, which a renewal of the certificate orders from.
 *
 * Rendered by `the_dashboard_staging_vectors_are_what_a_renewal_reads`
 * in `lorica-api/src/acme/tests.rs` from `renewal_acme_config` and
 * compared byte for byte on every `cargo test` run. Nothing writes it
 * automatically: when that test goes red, replace this file with the one
 * it prints. `acme-staging.test.ts` replays every vector against
 * `isStagingIssuer`.
 */
export const ACME_STAGING_ISSUER_VECTORS: readonly (readonly [string, boolean])[] = [
  ["CN=(STAGING) Pretend Pear X1,O=(STAGING) Internet Security Research Group", true],
  ["CN=(staging) Private CA", true],
  ["CN=Staging Root", true],
  ["CN=R11,O=Let's Encrypt,C=US", false],
  ["CN=(ſtaging) Long S", false],
  ["CN=(STAGıNG) Dotless I", false],
  ["", false],
];
