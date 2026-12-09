import { describe, it, expect } from 'vitest';

// A confirmation dialog is titled with what it does to what, in Title
// Case, as a heading rather than a question: "Delete Capture Rule",
// "Withdraw Join Token". The message under it names the item and the
// consequence.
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

/**
 * The opening tag that starts at `start`, read past the `>` of an arrow
 * function inside an attribute expression, which a plain `[^>]*` would
 * stop at.
 */
function openingTagAt(source: string, start: number): string {
  let depth = 0;
  let quote: string | null = null;
  for (let i = start; i < source.length; i++) {
    const c = source[i];
    if (quote) {
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'" || c === '`') {
      quote = c;
    } else if (c === '{') {
      depth++;
    } else if (c === '}') {
      depth--;
    } else if (c === '>' && depth === 0) {
      return source.slice(start, i + 1);
    }
  }
  return source.slice(start);
}

const dialogTags = Object.entries(sources).flatMap(([file, source]) =>
  [...source.matchAll(/role="dialog"/g)].map((m) => ({
    file,
    tag: openingTagAt(source, source.lastIndexOf('<', m.index)),
  })),
);

describe('modal dialogs', () => {
  it('finds the dialogs it checks', () => {
    expect(dialogTags.length).toBeGreaterThan(0);
  });

  // A screen reader announces a dialog by its name: without one it says
  // "dialog" and nothing of what opened.
  it('are each named, after their title or by a label', () => {
    const unnamed = dialogTags
      .filter(({ tag }) => !/\baria-label(ledby)?=/.test(tag))
      .map(({ file, tag }) => `${file}: ${tag.slice(0, 60)}`);
    expect(unnamed).toEqual([]);
  });
});
