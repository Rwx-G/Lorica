// @vitest-environment node
/// <reference types="node" />
// The node environment gives `import.meta.url` the file: scheme the
// document read below needs; nothing here touches the DOM.
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';

import { NGINX_STREAM_DIRECTIVES, type NginxStreamContext, type NginxStreamDirectiveEntry } from './nginx-stream-map';
import { FIELD_TAB } from './stream-form';

/**
 * The "Directive by directive" table of `docs/streams.md`, held to the
 * importer's directive map both ways (Story 12.17).
 *
 * How the nginx column is read: a directive is a code span linked to the
 * nginx documentation (`[`listen`][n-listen]`), its name the span's
 * first word; a parameter is a code span written `... name` after the
 * directive it belongs to (`[`server`][n-server] `... weight=``). A row
 * is about the parameters it names, or else about the directives it
 * links. Variables (`$...`) and bare values (`<port>`, `on`) are not
 * statements.
 *
 * How strictly the Lorica column is compared: a mapped entry's fields
 * must each be named, as a code span, by one of the rows about it; a
 * reported entry's rows must each say "not imported", and one of them
 * must carry its diagnostic word for word. The field names and the
 * diagnostic are what the import does, so the table may not drift from
 * them. The other way, a row about mapped entries only, which says
 * nothing is "not imported", names no Lorica field they do not set: a
 * span whose first word is a stream field (a key of `FIELD_TAB`), or one
 * a map entry reaches, or a sub-field of either. A row that says "not
 * imported" may name the field the operator sets instead. The annotation text of a mapped entry is not compared: it is
 * the preview's wording, and a row says what the field means beside
 * HAProxy's, which a one-line annotation does not.
 */

const DOC = readFileSync(new URL('../../../../docs/streams.md', import.meta.url), 'utf8').replace(/\r\n/g, '\n');

/** Where the parameters written after a directive are looked up in the map. */
const PARAMETER_CONTEXT: Readonly<Record<string, NginxStreamContext>> = {
  listen: 'listen',
  server: 'upstream_server',
  map: 'map',
};

/** The contexts of a statement written on its own line, as opposed to a parameter. */
const STATEMENT_CONTEXTS: ReadonlySet<NginxStreamContext> = new Set(['stream', 'server', 'upstream']);

/**
 * The context a directive's nginx module documents it in, for a name two
 * statements share: `server` is a block of `stream {}` in the core
 * module and a line of `upstream {}` in the upstream module.
 */
const MODULE_CONTEXT: Readonly<Record<string, NginxStreamContext>> = {
  ngx_stream_core_module: 'stream',
  ngx_stream_upstream_module: 'upstream',
};

interface NamedDirective {
  name: string;
  /** The `#fragment` of the link it carries. */
  anchor: string;
  /** The whole link target. */
  target: string;
  params: string[];
}

interface Row {
  line: string;
  directives: NamedDirective[];
  lorica: string;
}

function linkTargets(): Map<string, string> {
  const targets = new Map<string, string>();
  for (const match of DOC.matchAll(/^\[([a-z0-9-]+)\]: (\S+)$/gm)) targets.set(match[1], match[2]);
  return targets;
}

function tableRows(): Row[] {
  const lines = DOC.split('\n');
  const heading = lines.indexOf('### Directive by directive');
  expect(heading, 'the "Directive by directive" heading').toBeGreaterThan(-1);
  const header = lines.findIndex((line, i) => i > heading && line.startsWith('| nginx `stream` |'));
  expect(header, 'the table header').toBeGreaterThan(heading);
  const end = lines.findIndex((line, i) => i > header && !line.startsWith('|'));
  const targets = linkTargets();
  return lines.slice(header + 2, end).map((line) => {
    const cells = line.slice(1, -1).split('|').map((cell) => cell.trim());
    expect(cells, line).toHaveLength(3);
    const directives: NamedDirective[] = [];
    let holder: NamedDirective | null = null;
    for (const span of cells[0].matchAll(/\[`([^`]+)`\]\[([a-z0-9-]+)\]|`([^`]+)`/g)) {
      if (span[1] !== undefined) {
        const target = targets.get(span[2]);
        expect(target, `link [${span[2]}] of ${line}`).toBeDefined();
        const anchor = target!.split('#')[1] ?? '';
        if (span[1].startsWith('$')) {
          expect(anchor, line).toBe(`var_${span[1].slice(1)}`);
          holder = null;
          continue;
        }
        holder = { name: span[1].split(/\s+/)[0], anchor, target: target!, params: [] };
        directives.push(holder);
      } else if (span[3].startsWith('... ')) {
        expect(holder, `a parameter with no directive before it in ${line}`).not.toBeNull();
        holder!.params.push(span[3].slice(4).split(/[=\s]/)[0]);
      }
    }
    return { line, directives, lorica: cells[2] };
  });
}

function directiveEntry(name: string, target: string): NginxStreamDirectiveEntry | undefined {
  let found = NGINX_STREAM_DIRECTIVES.filter((e) => e.directive === name && e.contexts.some((c) => STATEMENT_CONTEXTS.has(c)));
  if (found.length > 1) {
    const context = MODULE_CONTEXT[/\/(ngx_stream_\w+)\.html/.exec(target)?.[1] ?? ''];
    found = found.filter((e) => context !== undefined && e.contexts.includes(context));
  }
  expect(found.length, `entries for the directive ${name} at ${target}`).toBeLessThanOrEqual(1);
  return found[0];
}

function parameterEntry(holder: string, name: string): NginxStreamDirectiveEntry | undefined {
  const context = PARAMETER_CONTEXT[holder];
  expect(context, `${holder} takes no parameters in the map`).toBeDefined();
  return NGINX_STREAM_DIRECTIVES.find((e) => e.directive === name && e.contexts.includes(context));
}

/** The entries a row is about: the parameters it names, else the directives it links. */
function subjects(row: Row): NginxStreamDirectiveEntry[] {
  const entries: NginxStreamDirectiveEntry[] = [];
  for (const d of row.directives) {
    const found = d.params.length > 0 ? d.params.map((p) => parameterEntry(d.name, p)) : [directiveEntry(d.name, d.target)];
    for (const entry of found) if (entry) entries.push(entry);
  }
  return entries;
}

/** The code spans of a cell. */
function codeSpans(cell: string): string[] {
  return [...cell.matchAll(/`([^`]+)`/g)].map((m) => m[1].trim());
}

/** Whether a span names `field`: the field itself, or the field then a value (`tls_mode: passthrough`). */
function namesField(span: string, field: string): boolean {
  return span === field || (span.startsWith(field) && /[^a-z0-9_.]/.test(span[field.length]));
}

/** A cell as text: links reduced to their text, code marks dropped, spaces collapsed. */
function plain(cell: string): string {
  return cell
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]*)\]\[[^\]]*\]/g, '$1')
    .replace(/`/g, '')
    .replace(/\s+/g, ' ');
}

describe('docs/streams.md "Directive by directive" against NGINX_STREAM_DIRECTIVES', () => {
  const rows = tableRows();

  it('links every nginx directive to its own entry of the nginx documentation', () => {
    for (const row of rows) for (const d of row.directives) expect(d.anchor, row.line).toBe(d.name);
  });

  it('names only directives and parameters the import knows', () => {
    for (const row of rows) {
      for (const d of row.directives) {
        expect(directiveEntry(d.name, d.target), `${d.name} in ${row.line}`).toBeDefined();
        for (const p of d.params) expect(parameterEntry(d.name, p), `${d.name} ... ${p} in ${row.line}`).toBeDefined();
      }
    }
  });

  it('has a row for every entry of the map', () => {
    const covered = new Set(rows.flatMap(subjects));
    const missing = NGINX_STREAM_DIRECTIVES.filter((e) => !covered.has(e)).map((e) => `${e.directive} (${e.contexts.join(', ')})`);
    expect(missing).toEqual([]);
  });

  it('names every Lorica field a mapped entry reaches', () => {
    for (const entry of NGINX_STREAM_DIRECTIVES.filter((e) => e.lorica.length > 0)) {
      const spans = rows.filter((row) => subjects(row).includes(entry)).flatMap((row) => codeSpans(row.lorica));
      for (const field of entry.lorica) {
        expect(
          spans.some((span) => namesField(span, field)),
          `${entry.directive} (${entry.contexts.join(', ')}) reaches ${field}`,
        ).toBe(true);
      }
    }
  });

  it('names, in a row about mapped entries that imports them, only the fields they set', () => {
    const fields = [...Object.keys(FIELD_TAB), ...NGINX_STREAM_DIRECTIVES.flatMap((e) => e.lorica)];
    const roots = new Set(fields.map((field) => field.split('.')[0]));
    for (const row of rows) {
      const entries = subjects(row);
      if (entries.length === 0 || entries.some((e) => e.lorica.length === 0) || plain(row.lorica).includes('not imported')) continue;
      for (const span of codeSpans(row.lorica)) {
        const word = span.split(/[\s:=]/)[0];
        if (!/^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$/.test(word) || !roots.has(word.split('.')[0])) continue;
        const set = entries.some((e) => e.lorica.some((field) => word === field || word.startsWith(`${field}.`) || field.startsWith(`${word}.`)));
        expect(set, `${word} in ${row.line}`).toBe(true);
      }
    }
  });

  it('says "not imported" with the diagnostic of every reported entry', () => {
    for (const entry of NGINX_STREAM_DIRECTIVES.filter((e) => e.lorica.length === 0)) {
      const cells = rows.filter((row) => subjects(row).includes(entry)).map((row) => plain(row.lorica));
      for (const cell of cells) expect(cell, entry.directive).toContain('not imported');
      const diagnostic = entry.note.replace(/\.$/, '');
      expect(
        cells.some((cell) => cell.includes(diagnostic)),
        `${entry.directive}: a row carries "${diagnostic}"`,
      ).toBe(true);
    }
  });
});
