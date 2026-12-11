// @vitest-environment node
/// <reference types="node" />
// The node environment gives `import.meta.url` the file: scheme the read
// of the Rust source below needs; nothing here touches the DOM.
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import {
  BREAK_GLASS_MAX_S,
  FLEET_BAN_MAX_MINUTES,
  JOIN_TOKEN_TTL_DEFAULT_S,
  JOIN_TOKEN_TTL_MAX_S,
} from './cluster';

// The API's validator is the authority; the forms' bounds only spare a
// round trip. Reading the Rust source keeps them equal.
function rustSource(path: string): string {
  return readFileSync(new URL(`../../../../${path}`, import.meta.url), 'utf8');
}

/** The value of `pub const <name>: u64 = <a> * <b> ...;` in `source`. */
function u64Const(source: string, name: string): number {
  const m = source.match(new RegExp(`pub const ${name}: u64 = ([0-9_ *]+);`));
  if (!m) throw new Error(`${name} not found`);
  return m[1].split('*').reduce((product, factor) => product * Number(factor.trim().replace(/_/g, '')), 1);
}

const clusterApi = rustSource('lorica-api/src/cluster/mod.rs');
const fleetRuntime = rustSource('lorica-fleet/src/runtime.rs');

describe('cluster bounds of the dashboard', () => {
  it('holds the fleet ban minutes to the API ceiling', () => {
    expect(FLEET_BAN_MAX_MINUTES * 60).toBe(u64Const(clusterApi, 'MAX_FLEET_BAN_DURATION_S'));
  });

  it('offers the join token lifetime the API defaults to, within its ceiling', () => {
    expect(JOIN_TOKEN_TTL_DEFAULT_S).toBe(u64Const(clusterApi, 'DEFAULT_TOKEN_TTL_S'));
    expect(JOIN_TOKEN_TTL_MAX_S).toBe(u64Const(clusterApi, 'MAX_TOKEN_TTL_S'));
  });

  it('holds the break-glass window to the ceiling the API opens', () => {
    expect(BREAK_GLASS_MAX_S).toBe(u64Const(fleetRuntime, 'MAX_BREAK_GLASS_SECS'));
  });
});
