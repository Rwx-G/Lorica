import { describe, expect, it } from 'vitest';
import { selectionOf, selectionQuery, type OverviewSelection } from './overview-selection';
import { DEFAULT_RANGE } from './traffic-periods';

const DEFAULTS: OverviewSelection = { range: DEFAULT_RANGE, node: '', route: '', compare: true };

describe('the selection in the URL', () => {
  it('comes back as it was, and leaves the defaults out', () => {
    const chosen: OverviewSelection = { range: '7d', node: 'n1', route: 'a&b', compare: false };
    expect(selectionOf(new URLSearchParams(selectionQuery(chosen).toString()))).toEqual(chosen);
    expect(selectionQuery(DEFAULTS).toString()).toBe('');
  });

  it('falls back to the defaults for what cannot be read', () => {
    expect(selectionOf(new URLSearchParams('range=3y&compare=maybe'))).toEqual(DEFAULTS);
  });
});
