import { describe, expect, it } from 'vitest';
import { isStagingIssuer } from './acme-staging';
import { ACME_STAGING_ISSUER_VECTORS } from './acme-staging.generated';

describe('isStagingIssuer', () => {
  it.each(ACME_STAGING_ISSUER_VECTORS.map(([issuer, staging]): [string, boolean] => [issuer, staging]))(
    'reads %j as the API does (%s)',
    (issuer, staging) => {
      expect(isStagingIssuer(issuer)).toBe(staging);
    },
  );
});
