import { describe, expect, it } from 'vitest';
import { itemsThatFit } from './fit-rows';

const row = (container: number, items: number[]) => ({ container, gap: 10, title: 100, items, more: 60 });

describe('itemsThatFit', () => {
  it('shows everything that fits in the lines', () => {
    expect(itemsThatFit(row(500, [180, 180, 200, 200]), 2)).toBe(4);
  });

  it('folds the rest and keeps room for the count', () => {
    // Two lines of 500: 100+180+180, then 200+200; the count needs one of those places.
    expect(itemsThatFit(row(500, [180, 180, 200, 200, 200]), 2)).toBe(4);
    expect(itemsThatFit(row(460, [180, 180, 200, 200, 200]), 2)).toBe(3);
  });

  it('always shows the first, however narrow', () => {
    expect(itemsThatFit(row(50, [300, 300]), 2)).toBe(1);
    expect(itemsThatFit(row(50, []), 2)).toBe(0);
  });

  it('folds nothing before the row was measured', () => {
    expect(itemsThatFit(row(0, [300, 300]), 2)).toBe(2);
  });
});
