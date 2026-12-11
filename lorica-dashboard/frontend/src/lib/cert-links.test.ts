import { describe, it, expect } from 'vitest';

import { certificateHref, certificateOf } from './cert-links';
import { splitHash } from './router';

describe('certificate links', () => {
  it('opens the Certificates page on the certificate it names', () => {
    const { path, query } = splitHash(certificateHref('5f0c id&x').replace(/^#/, ''));
    expect(path).toBe('/certificates');
    expect(certificateOf(query)).toBe('5f0c id&x');
  });

  it('names no certificate on a plain link', () => {
    expect(certificateOf(splitHash('/certificates').query)).toBe('');
  });
});
