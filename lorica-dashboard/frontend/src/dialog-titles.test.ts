import { describe, it, expect } from 'vitest';

// A confirmation dialog is titled with what it does to what, in Title
// Case, as a heading rather than a question: "Delete Capture Rule",
// "Withdraw Join Token". The message under it names the item and the
// consequence. That every dialog has a name at all is structural: see
// dialog-shell.test.ts.
const sources = import.meta.glob('./**/*.svelte', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const MINOR_WORDS = new Set(['a', 'an', 'and', 'the', 'of', 'to', 'for', 'from', 'in', 'on', 'across']);

const titles = Object.entries(sources).flatMap(([file, source]) =>
  [...source.matchAll(/<ConfirmDialog\b[\s\S]*?\btitle=(?:"([^"]*)"|\{[^}]*\})/g)].map((m) => ({
    file,
    title: m[1],
  })),
);

describe('confirmation dialog titles', () => {
  it('finds the dialogs it checks', () => {
    expect(titles.length).toBeGreaterThan(0);
  });

  it('are fixed text, so every dialog reads the same way', () => {
    expect(titles.filter((t) => t.title === undefined).map((t) => t.file)).toEqual([]);
  });

  it('are Title Case headings, not questions', () => {
    const wrong = titles
      .filter(({ title }) => title !== undefined)
      .filter(({ title }) =>
        title.includes('?') ||
        title.split(' ').some((word, i) => (i === 0 || !MINOR_WORDS.has(word)) && !/^[A-Z0-9]/.test(word)),
      )
      .map(({ file, title }) => `${file}: ${title}`);
    expect(wrong).toEqual([]);
  });
});
