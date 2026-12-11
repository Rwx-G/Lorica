import { describe, it, expect, vi } from 'vitest';
import { nextSort, sortedByKey } from './sort';

const rows = [
  { name: 'beta', n: 2 },
  { name: 'Alpha', n: 1 },
  { name: 'gamma', n: 2 },
  { name: 'alpha', n: 3 },
];

describe('sortedByKey', () => {
  it('sorts ascending and descending by the key', () => {
    const byName = (r: { name: string }) => r.name.toLowerCase();
    expect(sortedByKey(rows, byName, 'asc').map((r) => r.name)).toEqual(['Alpha', 'alpha', 'beta', 'gamma']);
    expect(sortedByKey(rows, byName, 'desc').map((r) => r.name)).toEqual(['gamma', 'beta', 'Alpha', 'alpha']);
  });

  it('sorts numbers as numbers', () => {
    const many = [10, 9, 100].map((n) => ({ n }));
    expect(sortedByKey(many, (r) => r.n, 'asc').map((r) => r.n)).toEqual([9, 10, 100]);
  });

  it('keeps rows with equal keys in their order, either way', () => {
    expect(sortedByKey(rows, (r) => r.n, 'asc').map((r) => r.name)).toEqual(['Alpha', 'beta', 'gamma', 'alpha']);
    expect(sortedByKey(rows, (r) => r.n, 'desc').map((r) => r.name)).toEqual(['alpha', 'beta', 'gamma', 'Alpha']);
  });

  it('computes each key once per row', () => {
    const keyOf = vi.fn((r: { name: string }) => r.name.toLowerCase());
    sortedByKey(rows, keyOf, 'asc');
    expect(keyOf).toHaveBeenCalledTimes(rows.length);
  });

  it('leaves its input as it was', () => {
    const before = rows.map((r) => r.name);
    sortedByKey(rows, (r) => r.name, 'desc');
    expect(rows.map((r) => r.name)).toEqual(before);
  });
});

describe('nextSort', () => {
  it('flips the direction of the column already sorted on', () => {
    expect(nextSort('name', 'asc', 'name')).toEqual({ column: 'name', direction: 'desc' });
    expect(nextSort('name', 'desc', 'name')).toEqual({ column: 'name', direction: 'asc' });
  });

  it('starts another column ascending, whatever the direction was', () => {
    expect(nextSort('name', 'desc', 'health')).toEqual({ column: 'health', direction: 'asc' });
    expect(nextSort('', 'asc', 'health')).toEqual({ column: 'health', direction: 'asc' });
  });
});
