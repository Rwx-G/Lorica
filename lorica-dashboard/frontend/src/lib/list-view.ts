/**
 * What the Routes and Streams lists share between their rows and the
 * table: the group filter's choices, and the search, group filter and
 * sort applied in that order.
 */

import { sortedByKey, type SortKey } from './sort';

/** The group filter's value that keeps the rows in no group. */
export const UNGROUPED = '_none';

/** A row that may belong to a group; empty, `null` or absent is none. */
export interface GroupedRow {
  group_name?: string | null;
}

/** Every group the rows name, sorted, each once. */
export function groupNames(rows: readonly GroupedRow[]): string[] {
  const names = rows.map((row) => row.group_name ?? '').filter((name) => name !== '');
  return [...new Set(names)].sort();
}

/** What the list's controls ask for. */
export interface ListQuery<T> {
  /** The search box as typed: trimmed, matched case-insensitively within any searched text. */
  search: string;
  /** The texts a row is searched by. */
  searchedBy: (row: T) => readonly string[];
  /** `''` for every group, `UNGROUPED`, or one group's name. */
  group: string;
  /** What each sortable column orders the rows by. */
  sortKeys: Partial<Record<string, (row: T) => SortKey>>;
  /** The column sorted on; one without a key leaves the rows in their order. */
  sortColumn: string;
  sortDirection: 'asc' | 'desc';
}

/** The rows the list shows for `query`. */
export function listView<T extends GroupedRow>(rows: readonly T[], query: ListQuery<T>): T[] {
  const needle = query.search.trim().toLowerCase();
  const group = query.group;
  const shown = rows.filter((row) => {
    if (needle && !query.searchedBy(row).some((text) => text.toLowerCase().includes(needle))) return false;
    if (group === UNGROUPED) return !row.group_name;
    return group === '' || row.group_name === group;
  });
  const keyOf = query.sortKeys[query.sortColumn];
  return keyOf ? sortedByKey(shown, keyOf, query.sortDirection) : shown;
}
