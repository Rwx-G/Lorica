import { get } from 'svelte/store';
import { afterEach, describe, expect, it } from 'vitest';
import { currentPath, currentQuery, hash, replaceQuery } from './router';

afterEach(() => {
  replaceQuery(new URLSearchParams());
});

describe('replaceQuery', () => {
  it('changes the query of the page on screen without a step in the history', () => {
    const entries = history.length;
    replaceQuery(new URLSearchParams({ range: '7d', route: 'a&b' }));
    expect(get(currentPath)).toBe('/');
    expect(get(currentQuery).get('route')).toBe('a&b');
    expect(window.location.hash).toBe('#/?range=7d&route=a%26b');
    expect(history.length).toBe(entries);
  });

  it('leaves no question mark behind an empty query', () => {
    replaceQuery(new URLSearchParams({ range: '7d' }));
    replaceQuery(new URLSearchParams());
    expect(window.location.hash).toBe('#/');
    expect(get(hash)).toBe('/');
  });
});
