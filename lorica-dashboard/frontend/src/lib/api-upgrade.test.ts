// @vitest-environment node
/// <reference types="node" />
// The node environment gives `import.meta.url` the file: scheme the read
// of openapi.yaml below needs; nothing here touches the DOM.
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import {
  GENERATION_DRAIN_ENDS,
  PAIR_ABORTS,
  TRANSFER_DECISIONS,
  TRANSFER_SKIPS,
  type DrainReport,
  type GenerationTransfer,
  type PairAborts,
  type StreamDrainCounts,
  type UpgradePreviewStream,
  type UpgradeReport,
} from './api';

// lorica-api pins these schemas to the structs it serializes
// (`the_published_upgrade_preview_names_exactly_the_fields_it_answers`,
// `the_upgrade_report_serves_the_last_drain_report_received`); this pins the dashboard's types to the
// document. Each fixture below is typed as the dashboard's interface, so
// a field the interface gains must appear in it to compile, and its keys
// are then compared with what the document requires.
const openapi = readFileSync(new URL('../../../../lorica-api/openapi.yaml', import.meta.url), 'utf8').replace(/\r\n/g, '\n');

/** The text of a `components.schemas` entry, up to the next one. */
function schemaBlock(name: string): string {
  const start = openapi.indexOf(`\n    ${name}:\n`);
  expect(start, `${name} in openapi.yaml`).toBeGreaterThan(-1);
  const body = openapi.slice(start + 1);
  const next = /\n {4}[A-Za-z]\w*:\n/.exec(body);
  return next ? body.slice(0, next.index) : body;
}

/** Every `required: [...]` list of a block, in document order. */
function requiredLists(block: string): string[][] {
  return [...block.matchAll(/\n\s+required: \[([^\]]*)\]/g)].map((m) =>
    m[1].split(',').map((field) => field.trim()).sort(),
  );
}

/** The first `enum: [...]` after the property line `marker`. */
function enumAfter(block: string, marker: string): string[] {
  const at = block.indexOf(`\n${marker}\n`);
  expect(at, `${marker.trim()} in the block`).toBeGreaterThan(-1);
  const found = /\n\s+enum: \[([^\]]*)\]/.exec(block.slice(at));
  expect(found, `enum of ${marker.trim()}`).not.toBeNull();
  return (found?.[1] ?? '').split(',').map((word) => word.trim().replace(/"/g, ''));
}

const keysOf = (value: object): string[] => Object.keys(value).sort();

const previewStream: UpgradePreviewStream = {
  stream_id: 's-1',
  name: 'ssh',
  protocol: 'tcp',
  established: 3,
  on_upgrade: 'transfer',
  transfer: 'transfer',
  transfer_eligible: 2,
  draining: 1,
  drains_on_upgrade: false,
};

const counts: StreamDrainCounts = { closed: 0, finished: 1, transferred: 2, slot_overflow: 3 };
const pairAborts: PairAborts = { reason: 'no_ready', pairs: 1 };
const transfer: GenerationTransfer = {
  applied: true,
  skipped: null,
  timeout_ms: 1000,
  worker_pairs: 3,
  pairs_committed: 1,
  pairs_idle: 1,
  pairs_aborted: 1,
  pair_aborts: [pairAborts],
};
const drainReport: DrainReport = {
  old_pid: 1,
  new_pid: 2,
  drain_timeout_s: 120,
  drain_secs: 0.5,
  end: 'idle',
  workers_unreported: 0,
  http_cut: 0,
  streams: { 's-1': counts },
  transfer,
};
const report: UpgradeReport = { last: { received_at: '2026-12-18T10:00:00Z', report: drainReport } };

describe('upgrade preview and report types', () => {
  it('carry exactly the fields openapi.yaml requires of a preview stream', () => {
    expect(requiredLists(schemaBlock('UpgradePreviewStream'))[0]).toEqual(keysOf(previewStream));
  });

  it('carry exactly the fields openapi.yaml requires of the report envelope', () => {
    const [envelope, last] = requiredLists(schemaBlock('UpgradeReport'));
    expect(envelope).toEqual(keysOf(report));
    expect(last).toEqual(keysOf(report.last ?? {}));
  });

  it('carry exactly the fields openapi.yaml requires of a drain report, its counts, its transfer and its pair aborts', () => {
    const lists = requiredLists(schemaBlock('DrainReport'));
    expect(lists).toHaveLength(4);
    const [own, streamCounts, generationTransfer, aborts] = lists;
    expect(own).toEqual(keysOf(drainReport));
    expect(streamCounts).toEqual(keysOf(counts));
    expect(generationTransfer).toEqual(keysOf(transfer));
    expect(aborts).toEqual(keysOf(pairAborts));
  });

  it('name the transfer decisions openapi.yaml documents', () => {
    expect(enumAfter(schemaBlock('UpgradePreviewStream'), '        transfer:')).toEqual([...TRANSFER_DECISIONS]);
  });

  it('name the drain ends openapi.yaml documents', () => {
    expect(enumAfter(schemaBlock('DrainReport'), '        end:')).toEqual([...GENERATION_DRAIN_ENDS]);
  });

  it('name the transfer skips openapi.yaml documents', () => {
    expect(enumAfter(schemaBlock('DrainReport'), '            skipped:')).toEqual([...TRANSFER_SKIPS]);
  });

  it('name the pair abort reasons openapi.yaml documents', () => {
    expect(enumAfter(schemaBlock('DrainReport'), '                  reason:')).toEqual([...PAIR_ABORTS]);
  });
});
