/**
 * How many items a wrapping row of labels can show within a number of
 * lines, the way `flex-wrap` places them, so the rest can be folded
 * behind a count.
 */

/** The widths of what is laid out, in pixels. */
export interface RowWidths {
  container: number;
  gap: number;
  /** Always shown first. */
  title: number;
  items: readonly number[];
  /** Shown last, once an item is folded. */
  more: number;
}

function lineCount(widths: readonly number[], container: number, gap: number): number {
  let lines = 1;
  let used = 0;
  for (const width of widths) {
    if (used > 0 && used + gap + width > container) {
      lines += 1;
      used = width;
    } else {
      used += (used > 0 ? gap : 0) + width;
    }
  }
  return lines;
}

/** At least one, whatever the room: the first item is the most urgent. */
export function itemsThatFit({ container, gap, title, items, more }: RowWidths, lines: number): number {
  if (container <= 0) return items.length;
  for (let shown = items.length; shown > 1; shown--) {
    const row = [title, ...items.slice(0, shown), ...(shown < items.length ? [more] : [])];
    if (lineCount(row, container, gap) <= lines) return shown;
  }
  return Math.min(1, items.length);
}
