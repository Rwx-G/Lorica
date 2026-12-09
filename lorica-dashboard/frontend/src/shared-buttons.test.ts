// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs';

import { describe, it, expect } from 'vitest';

// The dashboard's buttons are app.css's `.btn*` classes. A component
// that restyles one of them in its own <style> draws a button unlike
// every other page's: eight certificate dialogs once kept their own
// pre-theme primary colour, and four rule editors an icon button whose
// hover was invisible in the light theme. A component that needs a
// different look composes a modifier (`.btn-sm`, `.btn-icon-sm`) or
// adds a class of its own.
const appCss = readFileSync(new URL('./app.css', import.meta.url), 'utf8');
const sources = import.meta.glob('./**/*.svelte', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const SHARED_BUTTONS = new Set(
  [...appCss.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/^\.(btn[\w-]*)/gm)].map((m) => m[1]),
);

function localStyle(source: string): string {
  const style = source.match(/<style[^>]*>([\s\S]*?)<\/style>/);
  return (style?.[1] ?? '').replace(/\/\*[\s\S]*?\*\//g, '');
}

// Rules whose selector starts with a shared button class: a redefinition,
// where `.step-row .btn` is a layout tweak in a context of the page's own.
function redefinitions(css: string): string[] {
  const selectors = css.match(/[^{}]+(?=\{)/g) ?? [];
  return selectors
    .flatMap((s) => s.split(','))
    .map((s) => s.trim())
    .filter((s) => {
      const lead = s.match(/^\.(btn[\w-]*)/);
      return lead !== null && SHARED_BUTTONS.has(lead[1]);
    });
}

describe('shared buttons', () => {
  it('reads the button classes app.css defines', () => {
    expect(SHARED_BUTTONS.has('btn')).toBe(true);
    expect(SHARED_BUTTONS.has('btn-primary')).toBe(true);
  });

  it('are not restyled by any component', () => {
    const found = Object.entries(sources).flatMap(([file, source]) =>
      redefinitions(localStyle(source)).map((selector) => `${file}: ${selector}`),
    );
    expect(found).toEqual([]);
  });
});
