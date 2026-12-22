// @vitest-environment node
/// <reference types="node" />
// Story 12.17 IV1: the importer's output on the reference nginx stream
// configuration equals the committed fixture, which the L4 scenario
// 12.17-iv1-nginx-reference-import applies and drives traffic through.
// Both files live in tests-e2e-docker/test-runner/l4/, the one place
// this suite and the L4 runner image both read. The node environment
// gives `import.meta.url` the file: scheme they are read through.
//
// The fixture is what the wizard sends: the import is applied by
// `runImport`, its API mocked, and every create body recorded in order.
// A backend create answers the placeholder `<BACKEND:address>` as its
// id, so the stream bodies link those placeholders, which the scenario
// replaces with the ids its own creates answer.
//
// To regenerate it after a deliberate change of the importer, run this
// suite with NGINX_STREAM_FIXTURE=write (for instance
// `NGINX_STREAM_FIXTURE=write pnpm exec vitest run
// src/components/nginx-wizard/nginx-stream-reference.test.ts`), then
// read the diff of the JSON file: it is the change the import makes.
import { readFileSync, writeFileSync } from 'node:fs';
import { describe, it, expect, vi, afterEach } from 'vitest';

import { api, type BackendResponse, type CreateBackendRequest, type CreateStreamRequest, type StreamWriteResponse } from '../../lib/api';
import { parseNginxConfig } from '../../lib/nginx-parser';
import { importNginxStreams } from '../../lib/nginx-stream-import';
import { runImport } from './import-pipeline';

const CONFIG_URL = new URL('../../../../../tests-e2e-docker/test-runner/l4/nginx-stream-reference.conf', import.meta.url);
const FIXTURE_URL = new URL('../../../../../tests-e2e-docker/test-runner/l4/nginx-stream-reference.json', import.meta.url);

interface ReferenceFixture {
  /** The backend creates, in order, each with the placeholder its id is. */
  backends: { ref: string; body: CreateBackendRequest }[];
  /** The stream creates, in order, linking backend placeholders, and what the preview would block. */
  streams: { body: CreateStreamRequest; blockers: string[] }[];
  diagnostics: { level: string; line: number; directive?: string; message: string }[];
}

async function importReference(): Promise<ReferenceFixture> {
  const parsed = parseNginxConfig(readFileSync(CONFIG_URL, 'utf8').replace(/\r\n/g, '\n'));
  const imported = importNginxStreams(parsed, { existingStreamNames: [], certificates: [] });
  const backends: ReferenceFixture['backends'] = [];
  const streamBodies: CreateStreamRequest[] = [];
  vi.spyOn(api, 'createBackend').mockImplementation(async (body) => {
    let ref = `<BACKEND:${body.address}>`;
    for (let n = 2; backends.some((b) => b.ref === ref); n++) ref = `<BACKEND:${body.address}#${n}>`;
    backends.push({ ref, body });
    return { data: { id: ref } as BackendResponse };
  });
  vi.spyOn(api, 'createStream').mockImplementation(async (body) => {
    streamBodies.push(body);
    return { data: { id: `stream-${streamBodies.length}` } as StreamWriteResponse };
  });
  const results = await runImport([], [], [], { canCreatePresets: false }, { streams: imported.streams, backends: imported.backends });
  expect(results.filter((r) => !r.success)).toEqual([]);
  return {
    backends,
    streams: streamBodies.map((body, i) => ({ body, blockers: imported.streams[i].blockers.map((b) => b.kind) })),
    diagnostics: imported.diagnostics.map(({ level, line, directive, message }) => ({ level, line, directive, message })),
  };
}

describe('the Story 12.17 reference nginx stream configuration', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('imports to the committed fixture', async () => {
    const output = await importReference();
    if (process.env.NGINX_STREAM_FIXTURE === 'write') {
      writeFileSync(FIXTURE_URL, `${JSON.stringify(output, null, 2)}\n`);
    }
    const fixture = JSON.parse(readFileSync(FIXTURE_URL, 'utf8')) as ReferenceFixture;
    expect(output).toEqual(fixture);
  });

  it('blocks no stream, so the scenario applies the fixture as the wizard would', async () => {
    const output = await importReference();
    expect(output.streams.length).toBeGreaterThan(0);
    expect(output.streams.flatMap((s) => s.blockers)).toEqual([]);
  });
});
