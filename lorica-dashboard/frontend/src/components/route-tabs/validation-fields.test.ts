import { describe, it, expect } from 'vitest';
import validatorSource from '../../lib/route-form.ts?raw';

// The route validator names the input it rejects by DOM id, and the
// drawer's "Show" button jumps to that id. An id no tab renders makes
// the button land nowhere, which is the bug this guards against.
const tabSources = import.meta.glob('./*.svelte', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const renderedIds = new Set(
  Object.values(tabSources).flatMap((source) => [...source.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1])),
);

// `'general', 'hostname')` or, for a row of a list, `'transform', `rr-pattern-${i}`)`,
// which the tab renders as `id="rr-pattern-{index}"`.
const namedFields = [
  ...validatorSource.matchAll(/, '[a-z]+', '([^']+)'\)/g),
  ...[...validatorSource.matchAll(/, '[a-z]+', `([^`$]+)\$\{i\}`\)/g)].map((m) => [m[0], `${m[1]}{index}`]),
].map((m) => m[1]);

describe('route validation field ids', () => {
  it('finds the fields the validator names', () => {
    expect(namedFields.length).toBeGreaterThan(0);
  });

  it('name an element some route tab renders', () => {
    expect(namedFields.filter((id) => !renderedIds.has(id))).toEqual([]);
  });
});
