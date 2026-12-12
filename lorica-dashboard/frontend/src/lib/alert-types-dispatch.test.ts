// @vitest-environment node
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';

import { ALERT_TYPE_WILDCARD } from './alert-types';

const DISPATCHER = readFileSync(
  new URL('../../../../lorica-notify/src/channels/mod.rs', import.meta.url),
  'utf8',
);

describe('the dispatcher subscription rule the form shows', () => {
  // The form presents an empty list and the wildcard as "All alert
  // types"; this fails if the dispatcher stops reading them that way.
  it('sends every alert to a channel whose list is empty or holds the wildcard', () => {
    const check = DISPATCHER.slice(DISPATCHER.indexOf('if !ch.alert_types.is_empty()'));
    expect(check.length).toBeLessThan(DISPATCHER.length);
    const condition = check.slice(0, check.indexOf('{'));
    expect(condition).toContain(`t == "${ALERT_TYPE_WILDCARD}"`);
  });
});
