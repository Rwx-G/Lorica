// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs';

import { describe, it, expect } from 'vitest';

// The dashboard's buttons are app.css's `.btn*` classes, and only those.
// A component that styles a button class in its own <style> draws a
// button unlike every other page's: eight certificate dialogs once kept
// their own pre-theme primary colour, four rule editors an "add" button
// with a hard-coded blue hover, and a guard that only refused restyling
// the shared classes let every new local `.btn-*` class through. A
// component that needs a different look composes the shared classes, or
// adds a variant to app.css; a layout tweak in a context of its own
// (`.step-row .btn`) leads with that context.
const appCss = readFileSync(new URL('./app.css', import.meta.url), 'utf8');
const sources = import.meta.glob('./**/*.svelte', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const BUTTON_CLASS = /\.(btn(?:-[\w-]+)?)(?![\w-])/;

const SHARED_BUTTONS = new Set(
  [...appCss.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/^\.(btn[\w-]*)/gm)].map((m) => m[1]),
);

function localStyle(source: string): string {
  const style = source.match(/<style[^>]*>([\s\S]*?)<\/style>/);
  return (style?.[1] ?? '').replace(/\/\*[\s\S]*?\*\//g, '');
}

/** The selectors of a stylesheet whose first compound names a button class. */
function buttonRules(css: string): string[] {
  const selectors = css.match(/[^{}]+(?=\{)/g) ?? [];
  return selectors
    .filter((s) => !s.trim().startsWith('@'))
    .flatMap((s) => s.split(','))
    .map((s) => s.trim())
    .filter((s) => BUTTON_CLASS.test(s.replace(/:global\(([^)]*)\)/g, '$1').split(/\s*[\s>+~]\s*/)[0]));
}

/** Every `btn*` class a component's markup or script names as text. */
function buttonClassesUsed(source: string): string[] {
  const markup = source.replace(/<style[^>]*>[\s\S]*?<\/style>/g, '');
  const inAttributes = [...markup.matchAll(/\bclass="([^"]*)"/g)].flatMap((m) =>
    m[1].replace(/\{[^}]*\}/g, ' ').split(/\s+/),
  );
  const inDirectives = [...markup.matchAll(/\bclass:([\w-]+)/g)].map((m) => m[1]);
  const inStrings = [...markup.matchAll(/['"`](btn(?:-[\w-]+)?)['"`]/g)].map((m) => m[1]);
  return [...inAttributes, ...inDirectives, ...inStrings].filter((c) => /^btn(-|$)/.test(c));
}

describe('shared buttons', () => {
  it('reads the button classes app.css defines', () => {
    expect(SHARED_BUTTONS.has('btn')).toBe(true);
    expect(SHARED_BUTTONS.has('btn-primary')).toBe(true);
  });

  it('are styled by no component', () => {
    const found = Object.entries(sources).flatMap(([file, source]) =>
      buttonRules(localStyle(source)).map((selector) => `${file}: ${selector}`),
    );
    expect(found).toEqual([]);
  });

  it('are the only button classes components use', () => {
    const unknown = Object.entries(sources).flatMap(([file, source]) =>
      buttonClassesUsed(source)
        .filter((name) => !SHARED_BUTTONS.has(name))
        .map((name) => `${file}: ${name}`),
    );
    expect(unknown).toEqual([]);
  });

  it('finds the button classes components use', () => {
    const used = Object.values(sources).flatMap(buttonClassesUsed);
    expect(used).toContain('btn-primary');
    expect(used).toContain('btn-danger-solid');
  });

  it('tells a button rule from a contextual one', () => {
    const css = [
      '.btn-add { color: red; }',
      '.btn-add:hover { color: red; }',
      ':global(.btn-x) span { color: red; }',
      'button.btn-y { color: red; }',
      '.step-row .btn { margin: 0; }',
      'form > .btn-full { margin: 0; }',
      '.tab-btn { color: red; }',
    ].join('\n');
    expect(buttonRules(css)).toEqual(['.btn-add', '.btn-add:hover', ':global(.btn-x) span', 'button.btn-y']);
  });
});
