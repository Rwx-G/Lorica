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

interface LoadingMessage {
  /** The element holding the text, or null when the text follows a sibling. */
  tag: string | null;
  classes: string[];
  text: string;
}

const NOT_A_MESSAGE = new Set(['button', 'option']);

/** Every text in a component's markup that starts with "Loading", in any element. */
function loadingMessages(source: string): LoadingMessage[] {
  const markup = source.replace(/<script[\s\S]*?<\/script>/g, '').replace(/<style[\s\S]*?<\/style>/g, '');
  return [...markup.matchAll(/(<\/?[\w-]+[^>]*>)\s*(Loading\b[^<]*?)\s*(?=<)/g)]
    .map((m) => {
      const opening = m[1].endsWith('/>') ? null : m[1].match(/^<([\w-]+)([^>]*)>$/);
      return {
        tag: opening ? opening[1] : null,
        classes: opening ? (opening[2].match(/\bclass="([^"]*)"/)?.[1].split(/\s+/) ?? []) : [],
        text: m[2],
      };
    })
    .filter((m) => m.tag === null || !NOT_A_MESSAGE.has(m.tag));
}

const messages = Object.entries(sources).flatMap(([file, source]) =>
  loadingMessages(source).map((m) => ({ file, ...m })),
);

describe('loading messages', () => {
  it('finds the loading messages it checks', () => {
    expect(messages.length).toBeGreaterThan(0);
  });

  it('say what they load', () => {
    expect(messages.filter((m) => !/^Loading \S/.test(m.text)).map((m) => `${m.file}: ${m.text}`)).toEqual([]);
  });

  it('show the shared spinner', () => {
    expect(
      messages.filter((m) => !m.classes.includes('loading')).map((m) => `${m.file}: <${m.tag ?? '?'}> ${m.text}`),
    ).toEqual([]);
  });

  it('are found in any element, and a busy button is left alone', () => {
    expect(loadingMessages('<div class="panel">Loading...</div>')).toEqual([
      { tag: 'div', classes: ['panel'], text: 'Loading...' },
    ]);
    expect(loadingMessages('<span role="status" class="loading hint">\n  Loading {name}...\n</span>')).toEqual([
      { tag: 'span', classes: ['loading', 'hint'], text: 'Loading {name}...' },
    ]);
    expect(loadingMessages('<div><span class="spinner"></span>Loading routes...</div>')).toEqual([
      { tag: null, classes: [], text: 'Loading routes...' },
    ]);
    expect(loadingMessages('<button class="btn">Loading...</button>')).toEqual([]);
  });
});
