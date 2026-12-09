// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs';

import { describe, it, expect } from 'vitest';

// Read from disk, in the node environment: see app-contrast.test.ts.
const appCss = readFileSync(new URL('../../app.css', import.meta.url), 'utf8');
const wizardCss = readFileSync(new URL('./wizard.css', import.meta.url), 'utf8');

// wizard.css is a global stylesheet loaded with the Routes page. A class
// it shares with app.css is not scoped to the wizard: it restyles that
// class on every page once Routes has been opened.
function classNames(css: string): Set<string> {
  const withoutComments = css.replace(/\/\*[\s\S]*?\*\//g, '');
  const selectors = withoutComments.match(/[^{}]+(?=\{)/g) ?? [];
  const names = selectors.flatMap((s) => s.match(/\.[a-zA-Z][\w-]*/g) ?? []);
  return new Set(names.map((n) => n.slice(1)));
}

describe('wizard.css', () => {
  it('reads class names from both stylesheets', () => {
    expect(classNames(wizardCss).size).toBeGreaterThan(0);
    expect(classNames(appCss).size).toBeGreaterThan(0);
  });

  it('defines no class that app.css defines', () => {
    const shared = classNames(appCss);
    expect([...classNames(wizardCss)].filter((n) => shared.has(n))).toEqual([]);
  });
});
