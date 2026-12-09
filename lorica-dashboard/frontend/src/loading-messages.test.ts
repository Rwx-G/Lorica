import { describe, it, expect } from 'vitest';

// A page or panel that is still reading says what it reads, with the
// shared spinner of `.loading`: "Loading users...", not "Loading...".
// A button's own busy label ("Loading..." while it fetches) is not a
// loading message and is not checked here.
const sources = import.meta.glob('./**/*.svelte', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const messages = Object.entries(sources).flatMap(([file, source]) =>
  [...source.matchAll(/<p( class="[^"]*")?>\s*(Loading[^<]*?)\s*<\/p>/g)].map((m) => ({
    file,
    className: m[1] ?? '',
    text: m[2],
  })),
);

describe('loading messages', () => {
  it('finds the loading messages it checks', () => {
    expect(messages.length).toBeGreaterThan(0);
  });

  it('say what they load', () => {
    expect(messages.filter((m) => !/^Loading \S/.test(m.text)).map((m) => `${m.file}: ${m.text}`)).toEqual([]);
  });

  it('show the shared spinner', () => {
    expect(messages.filter((m) => m.className !== ' class="loading"').map((m) => `${m.file}: ${m.text}`)).toEqual([]);
  });
});
