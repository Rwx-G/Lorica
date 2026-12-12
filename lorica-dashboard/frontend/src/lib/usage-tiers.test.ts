import { describe, it, expect } from 'vitest';

import { USAGE_CRITICAL_PERCENT, USAGE_WARNING_PERCENT, usageTone } from './usage-tiers';

describe('usageTone', () => {
  it('turns orange at the warning threshold and red at the critical one', () => {
    expect(usageTone(USAGE_WARNING_PERCENT - 0.1)).toBe('green');
    expect(usageTone(USAGE_WARNING_PERCENT)).toBe('orange');
    expect(usageTone(USAGE_CRITICAL_PERCENT - 0.1)).toBe('orange');
    expect(usageTone(USAGE_CRITICAL_PERCENT)).toBe('red');
  });
});
