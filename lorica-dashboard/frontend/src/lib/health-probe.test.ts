// @vitest-environment node
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';

import { HEALTH_PROBE_MIN_INTERVAL_S } from './health-probe';

const HEALTH_RS = readFileSync(new URL('../../../../lorica/src/health.rs', import.meta.url), 'utf8');

describe('HEALTH_PROBE_MIN_INTERVAL_S', () => {
  it('is the checker floor on the probe interval', () => {
    const match = /const MIN_PROBE_INTERVAL: Duration = Duration::from_secs\((\d+)\);/.exec(HEALTH_RS);
    expect(match).not.toBeNull();
    expect(HEALTH_PROBE_MIN_INTERVAL_S).toBe(Number(match?.[1]));
  });
});
