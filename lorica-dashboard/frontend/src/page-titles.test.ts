import { describe, it, expect } from 'vitest';
import nav from './components/Nav.svelte?raw';

// A page is titled as the navigation names it: an operator who clicks
// "Probes" lands on "Probes", not on "Active Probes".
const pages = import.meta.glob('./routes/*.svelte', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const navLabels = [...nav.matchAll(/\{ path: '[^']+', label: '([^']+)'/g)].map((m) => m[1]);
const titles = new Set(
  Object.values(pages).flatMap((source) => [...source.matchAll(/<h1>([^<{]+)<\/h1>/g)].map((m) => m[1])),
);

describe('page titles', () => {
  it('reads the navigation entries', () => {
    expect(navLabels).toContain('Overview');
  });

  it('title a page with its navigation label', () => {
    expect(navLabels.filter((label) => !titles.has(label))).toEqual([]);
  });
});
