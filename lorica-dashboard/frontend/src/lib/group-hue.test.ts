import { describe, it, expect } from 'vitest';
import { groupHue } from './group-hue';

describe('groupHue', () => {
  it('gives a name the same hue every time, on the colour wheel', () => {
    for (const name of ['', 'infra', 'production', 'dmz', 'kubernetes']) {
      const hue = groupHue(name);
      expect(hue).toBe(groupHue(name));
      expect(Number.isInteger(hue)).toBe(true);
      expect(hue).toBeGreaterThanOrEqual(0);
      expect(hue).toBeLessThan(360);
    }
  });

  it('spreads different names over different hues', () => {
    const names = ['infra', 'production', 'staging', 'dmz', 'kubernetes', 'legacy'];
    expect(new Set(names.map(groupHue)).size).toBe(names.length);
  });
});
