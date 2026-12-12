/** What a column sorts by; compared with `<` and `>`. */
export type SortKey = string | number;

/**
 * `rows` ordered by the key `keyOf` gives each, ascending or descending.
 *
 * `keyOf` runs once per row, not twice per comparison: a list re-sorts at
 * every keystroke of its search box, and a key that lowercases a string
 * would otherwise allocate about 2 n log n strings each time. Rows whose
 * keys are equal keep their order.
 */
export function sortedByKey<T>(
  rows: readonly T[],
  keyOf: (row: T) => SortKey,
  direction: 'asc' | 'desc',
): T[] {
  const sign = direction === 'asc' ? 1 : -1;
  return rows
    .map((row) => ({ row, key: keyOf(row) }))
    .sort((a, b) => (a.key < b.key ? -sign : a.key > b.key ? sign : 0))
    .map(({ row }) => row);
}

/**
 * The sort a click on the header of `clicked` leads to: the column
 * already sorted on flips its direction, any other starts ascending.
 */
export function nextSort(
  column: string,
  direction: 'asc' | 'desc',
  clicked: string,
): { column: string; direction: 'asc' | 'desc' } {
  if (column === clicked) return { column, direction: direction === 'asc' ? 'desc' : 'asc' };
  return { column: clicked, direction: 'asc' };
}
