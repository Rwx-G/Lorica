// @vitest-environment node
/// <reference types="node" />
// The node environment gives `import.meta.url` the file: scheme the read
// of the Rust source below needs; nothing here touches the DOM.
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import { FORWARD_AUTH_TIMEOUT_MAX_MS, FORWARD_AUTH_VERDICT_CACHE_MAX_MS } from './route-form';

// The API's validator is the authority; the form's bounds only spare a
// round trip. Reading the Rust source keeps them equal: a ceiling moved
// in `forward_auth.rs` turns this test red until the form follows.
const source = readFileSync(
  new URL('../../../../lorica-api/src/routes/forward_auth.rs', import.meta.url),
  'utf8',
);

function ceiling(name: string): number {
  const m = source.match(new RegExp(`pub const ${name}: u32 = ([0-9_]+);`));
  if (!m) throw new Error(`${name} not found in forward_auth.rs`);
  return Number(m[1].replace(/_/g, ''));
}

describe('forward-auth bounds of the route form', () => {
  it('hold the verdict cache to the API ceiling', () => {
    expect(FORWARD_AUTH_VERDICT_CACHE_MAX_MS).toBe(ceiling('FORWARD_AUTH_VERDICT_CACHE_TTL_CEILING_MS'));
  });

  it('hold the timeout to the API ceiling', () => {
    expect(FORWARD_AUTH_TIMEOUT_MAX_MS).toBe(ceiling('FORWARD_AUTH_TIMEOUT_CEILING_MS'));
  });
});
