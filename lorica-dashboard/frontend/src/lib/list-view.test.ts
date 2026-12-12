import { describe, it, expect } from 'vitest';

import { UNGROUPED, groupNames, listView, type ListQuery } from './list-view';

interface Row {
  id: string;
  name: string;
  group_name?: string | null;
  size: number;
}

const rows: Row[] = [
  { id: 'r1', name: 'Shop', group_name: 'web', size: 3 },
  { id: 'r2', name: 'api', group_name: '', size: 1 },
  { id: 'r3', name: 'Blog', group_name: 'web', size: 2 },
  { id: 'r4', name: 'db', group_name: null, size: 5 },
  { id: 'r5', name: 'cache', group_name: 'infra', size: 4 },
];

function query(overrides: Partial<ListQuery<Row>> = {}): ListQuery<Row> {
  return {
    search: '',
    searchedBy: (row) => [row.name, row.id],
    group: '',
    sortKeys: { name: (row) => row.name.toLowerCase(), size: (row) => row.size },
    sortColumn: '',
    sortDirection: 'asc',
    ...overrides,
  };
}

const ids = (shown: Row[]) => shown.map((row) => row.id);

describe('groupNames', () => {
  it('lists each named group once, sorted, never the empty one', () => {
    expect(groupNames(rows)).toEqual(['infra', 'web']);
    expect(groupNames([])).toEqual([]);
  });
});

describe('listView', () => {
  it('keeps every row in its order when nothing is asked', () => {
    expect(ids(listView(rows, query()))).toEqual(ids(rows));
  });

  it('searches every text the page names, trimmed and case-insensitively', () => {
    expect(ids(listView(rows, query({ search: '  SHO ' })))).toEqual(['r1']);
    expect(ids(listView(rows, query({ search: 'r4' })))).toEqual(['r4']);
    expect(listView(rows, query({ search: 'nothing' }))).toEqual([]);
  });

  it('keeps one group, or the rows in none whether their group is empty, null or absent', () => {
    expect(ids(listView(rows, query({ group: 'web' })))).toEqual(['r1', 'r3']);
    const loose: Row[] = [...rows, { id: 'r6', name: 'bare', size: 0 }];
    expect(ids(listView(loose, query({ group: UNGROUPED })))).toEqual(['r2', 'r4', 'r6']);
  });

  it('sorts what the search and the group left, either way', () => {
    expect(ids(listView(rows, query({ group: 'web', sortColumn: 'name' })))).toEqual(['r3', 'r1']);
    expect(ids(listView(rows, query({ sortColumn: 'size', sortDirection: 'desc' })))).toEqual(['r4', 'r5', 'r1', 'r3', 'r2']);
  });

  it('leaves the rows in their order for a column it has no key for', () => {
    expect(ids(listView(rows, query({ sortColumn: 'actions' })))).toEqual(ids(rows));
  });
});
