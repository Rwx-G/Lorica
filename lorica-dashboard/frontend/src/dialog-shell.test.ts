import { describe, it, expect } from 'vitest';

// A modal dialog is a <Modal>: it owns the overlay, the name taken from
// its required title, focus, Escape and the backdrop, so none of them can
// drift page by page. Markup that makes a dialog of its own is refused
// here unless it is listed below with the reason it is not a Modal.
const sources = import.meta.glob('./**/*.svelte', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const SHELL = './components/Modal.svelte';

const NOT_A_MODAL: Record<string, string> = {
  './components/RouteDrawer.svelte':
    'a drawer docked to the right edge, with its own backdrop branch, sticky header and footer, ' +
    'and a discard confirmation on close',
  './components/StreamDrawer.svelte': 'a drawer docked to the right edge, laid out like RouteDrawer',
};

// Every spelling that makes an element a modal dialog for assistive
// technology: the role in any quoting, aria-modal, or a native <dialog>.
const DIALOG_MARKUP = [
  /\brole\s*=\s*(?:"|'|\{\s*["'`])\s*(?:alert)?dialog\b/g,
  /\baria-modal\b/g,
  /<dialog[\s/>]/g,
];

function dialogMarkup(source: string): string[] {
  return DIALOG_MARKUP.flatMap((pattern) => [...source.matchAll(pattern)].map((m) => m[0]));
}

const filesWithDialogs = Object.entries(sources)
  .filter(([, source]) => dialogMarkup(source).length > 0)
  .map(([file]) => file);

describe('dialog shell', () => {
  it('finds the shell and reads every component', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(1);
    expect(filesWithDialogs).toContain(SHELL);
  });

  it('is the only place that makes a modal dialog, bar the listed exceptions', () => {
    const allowed = new Set([SHELL, ...Object.keys(NOT_A_MODAL)]);
    expect(filesWithDialogs.filter((file) => !allowed.has(file))).toEqual([]);
  });

  // An exception that no longer draws a dialog has been migrated or
  // deleted; its entry would excuse the next file to take its name.
  it('lists only exceptions that still draw a dialog of their own', () => {
    expect(Object.keys(NOT_A_MODAL).filter((file) => !filesWithDialogs.includes(file))).toEqual([]);
  });

  it('gives each exception a reason', () => {
    expect(Object.entries(NOT_A_MODAL).filter(([, reason]) => reason.trim() === '')).toEqual([]);
  });

  it('recognises every spelling of a dialog it refuses', () => {
    const spellings = [
      '<div role="dialog">',
      "<div role='dialog'>",
      "<div role={'dialog'}>",
      '<div role = "alertdialog">',
      '<div aria-modal="true">',
      '<dialog open>',
    ];
    expect(spellings.filter((markup) => dialogMarkup(markup).length === 0)).toEqual([]);
    expect(dialogMarkup('<div role="document"><p>A dialogue</p></div>')).toEqual([]);
  });
});
