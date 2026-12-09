import { describe, it, expect } from 'vitest';

// Every list's action column takes one shape, which app.css sizes and
// puts flush right: `<th class="col-actions">` over `<td
// class="col-actions">` cells whose buttons sit in a `.row-actions`. A
// cell styled on its own drifted with the other columns' widths, and a
// flex `<td>` stopped being a table cell.
const sources = import.meta.glob('./**/*.svelte', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

function count(source: string, pattern: RegExp): number {
  return source.match(pattern)?.length ?? 0;
}

describe('table action columns', () => {
  it('finds the action columns it guards', () => {
    const headers = Object.values(sources).reduce((sum, s) => sum + count(s, /<th class="col-actions">/g), 0);
    expect(headers).toBeGreaterThan(0);
  });

  it('head every action column with the shared class', () => {
    const bare = Object.entries(sources)
      .filter(([, source]) => /<th>Actions<\/th>/.test(source))
      .map(([file]) => file);
    expect(bare).toEqual([]);
  });

  it('give each action header its cells, and each cell its button row', () => {
    const mismatched = Object.entries(sources)
      .map(([file, source]) => ({
        file,
        headers: count(source, /<th class="col-actions">/g),
        cells: count(source, /<td class="col-actions">\s*<div class="row-actions">/g),
      }))
      .filter((f) => f.headers !== f.cells)
      .map((f) => `${f.file}: ${f.headers} headers, ${f.cells} cells`);
    expect(mismatched).toEqual([]);
  });

  // Ten rows of "Delete" buttons are ten identical names to a screen
  // reader: a row action's name says which row it acts on.
  it('name the row each action acts on', () => {
    const unnamed = Object.entries(sources).flatMap(([file, source]) =>
      [...source.matchAll(/<td class="col-actions">([\s\S]*?)<\/td>/g)].flatMap((cell) =>
        [...cell[1].matchAll(/aria-label="([^"{]*)"/g)].map((label) => `${file}: ${label[1]}`),
      ),
    );
    expect(unnamed).toEqual([]);
  });

  // A row action is an icon with a tooltip on every list, Settings
  // included: a cell of text buttons is wider than its column on one
  // page and reads differently from the next. A menu the action opens
  // (the certificate download choices) is not itself a row action.
  it('draw every row action as an icon', () => {
    const textual = Object.entries(sources).flatMap(([file, source]) =>
      [...source.matchAll(/<td class="col-actions">([\s\S]*?)<\/td>/g)].flatMap((cell) =>
        [...cell[1].matchAll(/<(button|a)\b((?:[^>"]|"[^"]*")*)>([\s\S]*?)<\/\1>/g)]
          .filter((control) => !control[2].includes('role="menuitem"') && !control[3].includes('<Icon'))
          .map((control) => `${file}: ${control[3].trim()}`),
      ),
    );
    expect(textual).toEqual([]);
  });
});
