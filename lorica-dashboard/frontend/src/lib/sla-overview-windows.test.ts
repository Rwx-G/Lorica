// @vitest-environment node
/// <reference types="node" />
// The node environment gives `import.meta.url` the file: scheme the read
// of openapi.yaml below needs; nothing here touches the DOM.
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import { SLA_OVERVIEW_WINDOWS } from './api';

// lorica-api pins the documented enum to the windows the overviews
// compute (`the_documented_overview_windows_are_the_overviews`); this
// pins the dashboard's list to the document, so a window renamed in Rust
// turns one side or the other red.
const openapi = readFileSync(new URL('../../../../lorica-api/openapi.yaml', import.meta.url), 'utf8').replace(/\r\n/g, '\n');

describe('SLA overview windows', () => {
  it('are the ones openapi.yaml documents for ?window=', () => {
    const start = openapi.indexOf('\n    SlaOverviewWindow:\n');
    expect(start, 'SlaOverviewWindow in openapi.yaml').toBeGreaterThan(-1);
    const documented = /\n\s+enum: \[([^\]]*)\]/.exec(openapi.slice(start))?.[1];
    expect(documented, 'SlaOverviewWindow enum in openapi.yaml').toBeDefined();
    expect(documented?.split(',').map((label) => label.trim().replace(/"/g, ''))).toEqual([...SLA_OVERVIEW_WINDOWS]);
  });
});
