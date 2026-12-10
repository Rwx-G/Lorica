// @vitest-environment node
/// <reference types="node" />
// The node environment gives `import.meta.url` the file: scheme the read
// of the Rust source below needs; nothing here touches the DOM.
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import { FLEET_BAN_MAX_MINUTES } from './cluster';

// The API's validator is the authority; the form's bound only spares a
// round trip. Reading the Rust source keeps them equal.
const source = readFileSync(new URL('../../../../lorica-api/src/cluster/mod.rs', import.meta.url), 'utf8');

function ceilingSeconds(): number {
  const m = source.match(/pub const MAX_FLEET_BAN_DURATION_S: u64 = ([0-9_ *]+);/);
  if (!m) throw new Error('MAX_FLEET_BAN_DURATION_S not found in cluster/mod.rs');
  return m[1].split('*').reduce((product, factor) => product * Number(factor.trim().replace(/_/g, '')), 1);
}

describe('fleet ban bound of the Security page', () => {
  it('holds the minutes to the API ceiling', () => {
    expect(FLEET_BAN_MAX_MINUTES * 60).toBe(ceilingSeconds());
  });
});
