// @vitest-environment node
/// <reference types="node" />
// The node environment gives `import.meta.url` the file: scheme the
// contract read below needs; nothing here touches the DOM.
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';

import type { StreamMatcher, StreamMatcherKind, StreamProtocol, StreamResponse, StreamTlsMode } from './api';
import {
  FIELD_TAB,
  MATCHER_KIND_LABELS,
  SCALAR_SPECS,
  UDP_SPECS,
  buildBody,
  buildCreateBody,
  draftChips,
  draftDrainsOnUpgrade,
  draftFields,
  draftOf,
  draftPreview,
  editDraftError,
  fieldTab,
  fieldsFor,
  labelOf,
  matcherKindsOf,
  newDraft,
  emptyRule,
  pairRows,
  refusedFieldId,
  riskyDraftChanges,
  scalarRows,
  shapeOf,
  silentClientConflict,
  tabsFor,
  type RuleDraft,
  type ScalarField,
  type ScalarSpec,
  type UdpField,
  type StreamField,
} from './stream-form';
import iv1Create from './stream-iv1-create.json';
import {
  STREAM_FIELDS_APPLYING_ON_UDP,
  STREAM_FIELDS_DEFAULT_ON_UDP,
  STREAM_MATCHER_KINDS,
  STREAM_MATCHER_KINDS_CLIENTS_MAY_WAIT,
  STREAM_TLS_MODES,
  STREAM_UPGRADE_DRAIN_VECTORS,
} from './stream-vocabulary.generated';
import { stream, udpSettings } from '../test-stream-fixtures';

/** A stream of each (protocol, TLS mode) pair, every field it takes set, a port range so `port_last` is sent. */
function storedFor(protocol: StreamProtocol, tlsMode: StreamTlsMode): StreamResponse {
  const base = stream({ port_first: 6000, port_last: 6009, total_timeout_s: 3600, geoip: { mode: 'denylist', countries: ['XX'] } });
  if (protocol === 'udp') return { ...base, protocol, idle_timeout_s: 10, udp: udpSettings() };
  if (tlsMode === 'none') return { ...base, upstream_tls: { skip_verify: false, alpn: [] } };
  const rules = [
    { name: 'db', matcher: { kind: 'tls' as const, server_names: ['db.example.com'], alpn: [] }, backend_ids: ['b1'], backup_backend_ids: [], backend_max_active: {} },
  ];
  const tls = { ...base, tls_mode: tlsMode, match_rules: rules, backend_ids: [], clienthello_timeout_ms: 5000 };
  return tlsMode === 'terminate'
    ? { ...tls, tls_terminate: { certificate_ids: ['c1'], client_auth: null }, upstream_tls: null }
    : tls;
}

/** Every TLS mode Rust renders on TCP, and UDP, which takes none. */
const PAIRS: [StreamProtocol, StreamTlsMode][] = [
  ...STREAM_TLS_MODES.map((mode): [StreamProtocol, StreamTlsMode] => ['tcp', mode]),
  ['udp', 'none'],
];

/**
 * Fields the server refuses for each pair, as `openapi.yaml` words its
 * rules: the TCP-only settings (rendered from the Rust `OnUdp` rule)
 * and every TLS field on UDP, the stream-level links and `upstream_tls`
 * in passthrough, the rule fields on a stream that does not route on TLS.
 */
const REFUSED: Record<string, StreamField[]> = {
  'tcp/none': ['udp', 'match_rules', 'clienthello_timeout_ms', 'tls_terminate', 'no_sni_acknowledged', 'silent_client_acknowledged'],
  'tcp/passthrough': [
    'udp',
    'backend_ids',
    'backup_backend_ids',
    'backend_max_active',
    'tls_terminate',
    'upstream_tls',
    'silent_client_acknowledged',
  ],
  'tcp/terminate': ['udp', 'backend_ids', 'backup_backend_ids', 'backend_max_active', 'silent_client_acknowledged'],
  'tcp/detect': ['udp', 'backend_ids', 'backup_backend_ids', 'backend_max_active', 'tls_terminate', 'upstream_tls'],
  'udp/none': [
    'tls_mode',
    'match_rules',
    'tls_terminate',
    'upstream_tls',
    'clienthello_timeout_ms',
    'no_sni_acknowledged',
    'silent_client_acknowledged',
    ...STREAM_FIELDS_DEFAULT_ON_UDP,
  ],
};

describe('fieldsFor and the body an edit sends', () => {
  it.each(PAIRS)('sends exactly the fields it shows for %s/%s', (protocol, tlsMode) => {
    const draft = draftOf(storedFor(protocol, tlsMode));
    const body = buildBody(draft, 'edit');
    expect(new Set(Object.keys(body))).toEqual(new Set(draftFields(draft)));
  });

  it.each(PAIRS)('shows for %s/%s no field its shape does not take', (protocol, tlsMode) => {
    const shown = draftFields(draftOf(storedFor(protocol, tlsMode)));
    const taken = fieldsFor(protocol, tlsMode);
    for (const field of shown) expect(taken.has(field), field).toBe(true);
  });

  it.each(PAIRS)('never shows a field the server refuses for %s/%s', (protocol, tlsMode) => {
    const shown = fieldsFor(protocol, tlsMode);
    const refused = REFUSED[`${protocol}/${tlsMode}`];
    expect(refused, `the refusals of ${protocol}/${tlsMode} are listed`).toBeDefined();
    for (const field of refused) expect(shown.has(field), field).toBe(false);
  });

  it('takes the acknowledgement of a kind exactly where the mode takes that kind', () => {
    for (const mode of STREAM_TLS_MODES) {
      const shown = fieldsFor('tcp', mode);
      const kinds = matcherKindsOf(mode);
      expect(shown.has('no_sni_acknowledged'), mode).toBe(kinds.includes('no_sni'));
      expect(shown.has('silent_client_acknowledged'), mode).toBe(kinds.includes('silent_client'));
      expect(shown.has('match_rules'), mode).toBe(kinds.length > 0);
    }
  });

  it('reads every TLS mode Rust renders back from a draft, and none on UDP', () => {
    for (const mode of STREAM_TLS_MODES) {
      const draft = newDraft();
      draft.scalars.tls_mode = mode;
      expect(shapeOf(draft).tlsMode).toBe(mode);
      draft.scalars.protocol = 'udp';
      expect(shapeOf(draft).tlsMode).toBe('none');
    }
  });

  it('places every writable field on a tab, and shows only tabs holding one', () => {
    for (const [protocol, tlsMode] of PAIRS) {
      for (const field of fieldsFor(protocol, tlsMode)) {
        expect(tabsFor(protocol, tlsMode)).toContain(FIELD_TAB[field]);
      }
    }
    expect(tabsFor('udp', 'none')).not.toContain('tls');
    expect(tabsFor('tcp', 'none')).not.toContain('udp');
    // A TLS stream links its backends per rule, on the Backends tab.
    expect(tabsFor('tcp', 'passthrough')).toContain('backends');
  });

  it('shows on a UDP stream every setting the Rust rule gives a UDP meaning', () => {
    const shown = fieldsFor('udp', 'none');
    for (const field of STREAM_FIELDS_APPLYING_ON_UDP) expect(shown.has(field), field).toBe(true);
  });
});

describe('the transfer toggle (Story 12.16)', () => {
  // Each shape the server accepts with what `Stream::drains_on_upgrade`
  // answers for it, rendered from Rust: the form agrees on every one.
  it.each(STREAM_UPGRADE_DRAIN_VECTORS)(
    'is shown and sent on $protocol/$tls_mode, upstream TLS $upstream_tls, exactly when the stream does not drain on upgrade',
    ({ protocol, tls_mode, upstream_tls, drains }) => {
      const stored = storedFor(protocol, tls_mode);
      const draft = draftOf({ ...stored, upstream_tls: upstream_tls ? { skip_verify: false, alpn: [] } : null });
      expect(draftDrainsOnUpgrade(draft)).toBe(drains);
      expect(draftFields(draft).has('transfer_on_upgrade')).toBe(!drains);
      expect('transfer_on_upgrade' in buildBody(draft, 'edit')).toBe(!drains);
    },
  );

  it('holds a drain vector for every shape the form edits', () => {
    for (const [protocol, tlsMode] of PAIRS) {
      const held = STREAM_UPGRADE_DRAIN_VECTORS.some((v) => v.protocol === protocol && v.tls_mode === tlsMode);
      expect(held, `${protocol}/${tlsMode}`).toBe(true);
    }
  });

  it('follows the TLS fields the draft holds, not the stored stream', () => {
    const draft = draftOf(stream());
    expect(draftFields(draft).has('transfer_on_upgrade')).toBe(true);
    draft.upstreamTls = true;
    expect(draftFields(draft).has('transfer_on_upgrade')).toBe(false);
    // A UDP stream takes no upstream TLS, so a leftover tick decides nothing.
    draft.scalars.protocol = 'udp';
    expect(draftFields(draft).has('transfer_on_upgrade')).toBe(true);
    draft.scalars.protocol = 'tcp';
    draft.upstreamTls = false;
    draft.scalars.tls_mode = 'terminate';
    expect(draftFields(draft).has('transfer_on_upgrade')).toBe(false);
  });

  it('reads the stored setting, sends it on an edit, and only once set on a create', () => {
    const edit = draftOf(stream({ transfer_on_upgrade: false }));
    expect(edit.scalars.transfer_on_upgrade).toBe(false);
    expect(buildBody(edit, 'edit').transfer_on_upgrade).toBe(false);
    const create = newDraft();
    create.scalars.name = 'ssh';
    create.scalars.port_first = 2222;
    expect('transfer_on_upgrade' in buildCreateBody(create)).toBe(false);
    create.scalars.transfer_on_upgrade = false;
    expect(buildCreateBody(create).transfer_on_upgrade).toBe(false);
  });

  it('sits in the Hot upgrade section of the Connection tab, on TCP and UDP alike', () => {
    for (const protocol of ['tcp', 'udp'] as const) {
      const draft = draftOf(stream({ protocol, udp: protocol === 'udp' ? udpSettings() : null }));
      expect(scalarRows('connection', 'upgrade', draftFields(draft), false)).toEqual([['transfer_on_upgrade']]);
    }
  });
});

describe('the body a create sends', () => {
  it('sends only what the operator set: the IV1 request', () => {
    const draft = newDraft();
    draft.scalars.name = iv1Create.name;
    draft.scalars.port_first = iv1Create.port_first;
    draft.backend_ids = iv1Create.backend_ids;
    expect(buildCreateBody(draft)).toEqual(iv1Create);
  });

  it('leaves an empty optional field to the server on a create, and clears it to null on an edit', () => {
    const create = newDraft();
    create.scalars.name = 'pg';
    create.scalars.port_first = 5432;
    expect('total_timeout_s' in buildCreateBody(create)).toBe(false);

    const edit = draftOf(stream({ total_timeout_s: 3600 }));
    edit.scalars.total_timeout_s = null;
    expect(buildBody(edit, 'edit').total_timeout_s).toBeNull();
  });

  it('keeps a required number left empty on an edit as stored, by not sending it', () => {
    const edit = draftOf(stream());
    edit.scalars.connect_timeout_ms = null;
    expect('connect_timeout_ms' in buildBody(edit, 'edit')).toBe(false);
  });

  it('sends transparent as stored on an edit, and only once set on a create', () => {
    expect(buildBody(draftOf(stream({ transparent: true })), 'edit').transparent).toBe(true);
    const create = newDraft();
    create.scalars.name = 'pg';
    create.scalars.port_first = 5432;
    expect('transparent' in buildCreateBody(create)).toBe(false);
    create.scalars.transparent = true;
    expect(buildCreateBody(create).transparent).toBe(true);
  });

  it('sends a single port by leaving port_last out', () => {
    const edit = draftOf(stream({ port_first: 5432, port_last: 5432 }));
    expect('port_last' in buildBody(edit, 'edit')).toBe(false);
  });
});

describe('a protocol switch', () => {
  it('sends no udp key once a UDP stream turns TCP', () => {
    const draft = draftOf(stream({ protocol: 'udp', udp: udpSettings() }));
    draft.scalars.protocol = 'tcp';
    const body = buildBody(draft, 'edit');
    expect(body.protocol).toBe('tcp');
    expect('udp' in body).toBe(false);
  });

  it('sends the new shape only once a TCP stream turns UDP: the server resets the old one', () => {
    // The stored TLS fields and TCP-only settings are not sent at their
    // reset values: an edit that changes the protocol or the TLS mode is
    // reset to the new shape by the server (`Stream::reset_for_shape`),
    // for every caller, before the body is applied. Sending them would
    // be refused, since UDP takes none of them.
    const draft = draftOf(storedFor('tcp', 'terminate'));
    draft.scalars.protocol = 'udp';
    const body = buildBody(draft, 'edit');
    for (const field of REFUSED['udp/none']) expect(field in body, field).toBe(false);
    // Every UDP setting left empty takes its default from the server; the
    // one that is nullable says so.
    expect(body.udp).toEqual({ source_session_cap: null });
  });

  it('sends a TLS-mode switch to none with the stream-level links and no TLS field', () => {
    const draft = draftOf(storedFor('tcp', 'terminate'));
    draft.scalars.tls_mode = 'none';
    const body = buildBody(draft, 'edit');
    expect(body.tls_mode).toBe('none');
    for (const field of REFUSED['tcp/none']) expect(field in body, field).toBe(false);
    expect(body.backend_ids).toEqual(draft.backend_ids);
  });
});

describe('scalarRows', () => {
  it('pairs a range and both timeouts side by side', () => {
    const tcp = fieldsFor('tcp', 'none');
    expect(scalarRows('general', 'listener', tcp, false)).toEqual([['protocol'], ['listen_address'], ['port_first', 'port_last']]);
    expect(scalarRows('connection', 'timeouts', tcp, false)).toEqual([['connect_timeout_ms'], ['idle_timeout_s', 'total_timeout_s']]);
  });

  it('keeps a pair together when the field before it is not taken, and drops a section the shape takes nothing of', () => {
    const udp = fieldsFor('udp', 'none');
    expect(scalarRows('connection', 'timeouts', udp, false)).toEqual([['idle_timeout_s', 'total_timeout_s']]);
    expect(scalarRows('connection', 'keepalive', udp, false)).toEqual([]);
  });

  it('leaves an edit-only field out of a create', () => {
    const tcp = fieldsFor('tcp', 'none');
    expect(scalarRows('general', 'identity', tcp, false).flat()).toContain('enabled');
    expect(scalarRows('general', 'identity', tcp, true).flat()).not.toContain('enabled');
  });

  it('places every scalar field in one section of its own tab, once', () => {
    const every = new Set(Object.keys(FIELD_TAB) as StreamField[]);
    for (const field of Object.keys(SCALAR_SPECS) as ScalarField[]) {
      const rows = scalarRows(FIELD_TAB[field], SCALAR_SPECS[field].section, every, false);
      expect(rows.flat().filter((f) => f === field), field).toHaveLength(1);
    }
  });
});

describe('the drawer header', () => {
  it('previews the draft as it stands, also on a create', () => {
    const draft = newDraft();
    expect(draftPreview(draft, null)).toBe('');
    draft.scalars.name = 'db';
    expect(draftPreview(draft, null)).toBe('db');
    draft.scalars.port_first = 5432;
    expect(draftPreview(draft, null)).toBe('db on 0.0.0.0:5432');
    draft.scalars.port_last = 5439;
    expect(draftPreview(draft, null)).toBe('db on 0.0.0.0:5432-5439');
  });

  it('previews an emptied port of an edit as the stored one, which the save keeps', () => {
    const saved = stream({ listen_address: '::', port_first: 7000, port_last: 7000 });
    const draft = draftOf(saved);
    draft.scalars.port_first = null;
    expect(draftPreview(draft, saved)).toBe('pg on [::]:7000');
  });

  it('chips what the draft arms among the fields its shape takes', () => {
    const draft = draftOf(stream({ port_first: 6000, port_last: 6009, proxy_protocol_send: 'v2', proxy_protocol_accept: true, open_rate: 50 }));
    draft.geoipMode = 'denylist';
    draft.geoipCountries = 'FR,DE,IT';
    expect(draftChips(draft).map((c) => c.label)).toEqual([
      'TCP',
      '10 ports',
      'PROXY v2 out',
      'PROXY in',
      'GeoIP deny FR,DE+1',
      'Open 50/s',
    ]);
    draft.scalars.protocol = 'udp';
    expect(draftChips(draft).map((c) => c.label)).not.toContain('PROXY in');
    draft.scalars.protocol = 'tcp';
    draft.scalars.tls_mode = 'terminate';
    expect(draftChips(draft).map((c) => c.label)).toContain('TLS terminate');
    draft.scalars.tls_mode = 'detect';
    expect(draftChips(draft).map((c) => c.label)).toContain('Detect');
  });
});

describe('riskyDraftChanges', () => {
  it('says nothing of an untouched stream, nor of an emptied port the save keeps', () => {
    const saved = stream();
    const draft = draftOf(saved);
    expect(riskyDraftChanges(saved, draft)).toEqual([]);
    draft.scalars.port_first = null;
    expect(riskyDraftChanges(saved, draft)).toEqual([]);
  });

  it('names a protocol switch, a TLS mode switch, a new listener and a disable', () => {
    const saved = stream();
    const udp = draftOf(saved);
    udp.scalars.protocol = 'udp';
    expect(riskyDraftChanges(saved, udp)).toEqual([expect.stringMatching(/^Protocol: TCP -> UDP\. Saving resets/)]);
    const tls = draftOf(saved);
    tls.scalars.tls_mode = 'passthrough';
    expect(riskyDraftChanges(saved, tls)).toEqual([expect.stringMatching(/^TLS mode: None \(forward bytes\) -> Passthrough/)]);
    const moved = draftOf(saved);
    moved.scalars.port_first = 5433;
    moved.scalars.enabled = false;
    expect(riskyDraftChanges(saved, moved)).toEqual([
      expect.stringMatching(/^Listener: 0\.0\.0\.0:5432 -> 0\.0\.0\.0:5433\./),
      expect.stringMatching(/^Stream disabled/),
    ]);
  });
});

describe('pairRows', () => {
  it('joins a paired key to a lone key before it, never to a full row', () => {
    const specs: Record<'a' | 'b' | 'c', ScalarSpec> = {
      a: { label: 'A', kind: 'int' },
      b: { label: 'B', kind: 'int', pairsWithPrevious: true },
      c: { label: 'C', kind: 'int', pairsWithPrevious: true },
    };
    expect(pairRows(['a', 'b', 'c'], specs)).toEqual([['a', 'b'], ['c']]);
  });
});

describe('the node selector', () => {
  it('reads as comma-separated names, as the route form holds it, and sends a list', () => {
    const draft = draftOf(stream({ node_selector: ['edge-1', 'edge-2'] }));
    expect(draft.nodeSelector).toBe('edge-1, edge-2');
    draft.nodeSelector = 'edge-2,\nedge-3 ';
    expect(buildBody(draft, 'edit').node_selector).toEqual(['edge-2', 'edge-3']);
  });

  it('is left to the server on a create when empty, and cleared on an edit', () => {
    expect(buildCreateBody(newDraft())).not.toHaveProperty('node_selector');
    const draft = draftOf(stream({ node_selector: ['edge-1'] }));
    draft.nodeSelector = '';
    expect(buildBody(draft, 'edit').node_selector).toEqual([]);
  });
});

describe('UDP settings', () => {
  it('clears source_session_cap on an edit by sending null, and sends nothing for it on a create', () => {
    // Left out, an edit keeps the stored cap: only null restores the
    // default, so an emptied field must say null.
    const draft = draftOf(stream({ protocol: 'udp', udp: { ...udpSettings(), source_session_cap: 8 } }));
    draft.udp.source_session_cap = null;
    expect(buildBody(draft, 'edit').udp?.source_session_cap).toBeNull();
    expect('source_session_cap' in (buildBody(draft, 'create').udp ?? {})).toBe(false);
  });

  it('sends requests_per_session null for no bound, and an empty one not at all', () => {
    const draft = draftOf(stream({ protocol: 'udp', udp: udpSettings() }));
    draft.udpRequestsUnbounded = true;
    expect(buildBody(draft, 'edit').udp?.requests_per_session).toBeNull();
    draft.udpRequestsUnbounded = false;
    draft.udp.requests_per_session = null;
    expect('requests_per_session' in (buildBody(draft, 'edit').udp ?? {})).toBe(false);
  });

  it('reads a stored null requests_per_session as no bound', () => {
    expect(draftOf(stream({ protocol: 'udp', udp: udpSettings({ requests_per_session: null }) })).udpRequestsUnbounded).toBe(true);
  });

  it('refuses an edit that unticks "No bound" with no bound entered, which would save nothing', () => {
    const draft = draftOf(stream({ protocol: 'udp', udp: udpSettings({ requests_per_session: null }) }));
    expect(editDraftError(draft)).toBeNull();
    draft.udpRequestsUnbounded = false;
    expect(editDraftError(draft)).toEqual({ tab: 'udp', message: expect.stringMatching(/Requests per session/) });
    draft.udp.requests_per_session = 64;
    expect(editDraftError(draft)).toBeNull();
    expect(buildBody(draft, 'edit').udp?.requests_per_session).toBe(64);
  });

  it('has nothing to refuse on a TCP stream', () => {
    expect(editDraftError(draftOf(stream()))).toBeNull();
  });
});

describe('fieldTab', () => {
  it('reads the reason, not the stream name the server opens with', () => {
    // A stream named after a field used to route its refusal there.
    expect(fieldTab('stream `udp`: name is taken')).toBe('general');
    expect(fieldTab('stream `enabled`: max_connections is out of range')).toBe(FIELD_TAB.max_connections);
  });

  it('routes a refusal naming each field to the tab holding it', () => {
    for (const field of Object.keys(FIELD_TAB) as StreamField[]) {
      expect(fieldTab(`${field} is out of range`), field).toBe(FIELD_TAB[field]);
      expect(fieldTab(`stream pg: ${field}: refused`), field).toBe(FIELD_TAB[field]);
    }
  });

  it('reads a field whole, never inside a longer one', () => {
    expect(fieldTab('source_max_connections must be at most max_pending_connections')).toBe('protection');
    expect(fieldTab('max_connections must be positive')).toBe('connection');
  });

  it("puts a UDP setting on the UDP tab and a rule's links on the Backends tab", () => {
    expect(fieldTab('udp.max_sessions must be between 1 and 1048576')).toBe('udp');
    expect(fieldTab('match_rules[0].backend_ids names no backend')).toBe('backends');
    expect(fieldTab('match_rules[0].matcher.server_names must not be empty')).toBe('tls');
  });

  it('falls back to General when no field is named', () => {
    expect(fieldTab('stream port conflict on host01')).toBe('general');
  });

  it("puts a refusal naming a rule and no field on the TLS tab, a rule's backend on the Backends tab", () => {
    expect(fieldTab('stream `edge`: rules `ssh` and `ssh-again` are both ssh rules; a protocol matcher appears in one rule at most')).toBe('tls');
    expect(fieldTab('stream `edge`: the silent_client rule `banner` is refused beside the ssh rule `ssh`')).toBe('tls');
    expect(
      fieldTab('backend 192.0.2.10:25 serves the silent_client rule `banner` of stream `edge`, which is served by exactly one backend, a primary'),
    ).toBe('backends');
  });
});

describe('refusedFieldId', () => {
  it('names the control of each scalar field a refusal names', () => {
    for (const field of Object.keys(SCALAR_SPECS) as ScalarField[]) {
      expect(refusedFieldId(`stream \`${field}\`: ${field} is out of range`), field).toBe(`stream-${field}`);
    }
  });

  it('names the control of each UDP setting', () => {
    for (const field of Object.keys(UDP_SPECS) as UdpField[]) {
      expect(refusedFieldId(`udp.${field} must be between 1 and 2`), field).toBe(`stream-udp-${field}`);
    }
  });

  it('names the hand-built controls of the node selector and the country filter', () => {
    expect(refusedFieldId('node_selector names no enrolled node: edge-9')).toBe('stream-node_selector');
    expect(refusedFieldId('geoip.countries must not be empty on an allowlist')).toBe('stream-geoip-mode');
  });

  it('names no control for a list without one, or no field at all', () => {
    expect(refusedFieldId('match_rules[0].backend_ids names no backend')).toBeNull();
    expect(refusedFieldId('stream port conflict on host01')).toBeNull();
  });
});

const OPENAPI = readFileSync(new URL('../../../../lorica-api/openapi.yaml', import.meta.url), 'utf8').replace(/\r\n/g, '\n');

/**
 * The properties of an `openapi.yaml` schema whose description says the
 * value holds per node: the API contract's own statement of which
 * fields are caps (12.6 D-k), read rather than retyped here.
 */
function perNodeInContract(schema: string): Set<string> {
  const lines = OPENAPI.split('\n');
  const start = lines.indexOf(`    ${schema}:`);
  expect(start, `${schema} in openapi.yaml`).toBeGreaterThan(-1);
  const end = lines.findIndex((line, i) => i > start && /^ {4}\S/.test(line));
  const descriptions: Record<string, string> = {};
  let property = '';
  for (const line of lines.slice(start + 1, end)) {
    const name = /^ {8}([a-z0-9_]+):\s*$/.exec(line);
    if (name) {
      property = name[1];
      descriptions[property] = '';
    } else if (property && line.startsWith(' '.repeat(10))) {
      descriptions[property] += ` ${line.trim()}`;
    }
  }
  return new Set(Object.keys(descriptions).filter((p) => /\bper\s+node\b/.test(descriptions[p])));
}

function perNodeSpecs<K extends string>(specs: Record<K, ScalarSpec>): K[] {
  return (Object.keys(specs) as K[]).filter((field) => specs[field].perNode);
}

describe('every cap is labelled per node (12.6 D-k)', () => {
  it.each(perNodeSpecs(SCALAR_SPECS))('%s', (field) => {
    expect(labelOf(SCALAR_SPECS[field])).toMatch(/\(per node\)$/);
  });

  it.each(perNodeSpecs(UDP_SPECS))('udp.%s', (field) => {
    expect(labelOf(UDP_SPECS[field])).toMatch(/\(per node\)$/);
  });

  it('flags as perNode exactly the stream fields the API documents per node', () => {
    const contract = [...perNodeInContract('StreamResponse')];
    // The link cap is edited per backend, and LinkSet labels it.
    expect(contract.filter((field) => !(field in SCALAR_SPECS))).toEqual(['backend_max_active']);
    expect(new Set<string>(perNodeSpecs(SCALAR_SPECS))).toEqual(new Set(contract.filter((field) => field in SCALAR_SPECS)));
  });

  it('flags as perNode exactly the UDP settings the API documents per node', () => {
    expect(new Set<string>(perNodeSpecs(UDP_SPECS))).toEqual(perNodeInContract('StreamUdpSettings'));
  });
});

/** A matcher of `kind` with every field it carries set off its default. */
function matcherFor(kind: StreamMatcherKind): StreamMatcher {
  switch (kind) {
    case 'tls':
      return { kind, server_names: ['db.example.com'], alpn: ['h2'] };
    case 'no_sni':
      return { kind, alpn: ['postgresql'] };
    case 'silent_client':
      return { kind, after_ms: 1500 };
    default:
      return { kind };
  }
}

function ruleDraft(kind: StreamMatcherKind, name = kind.replace('_', '-')): RuleDraft {
  return { ...emptyRule(), name, kind };
}

describe('the rules of a detecting stream (Story 12.15)', () => {
  it('offers on each mode the kinds Rust renders for it, a passthrough kind on detect too, each with a label', () => {
    for (const mode of STREAM_TLS_MODES) {
      for (const kind of matcherKindsOf(mode)) expect(STREAM_MATCHER_KINDS).toContain(kind);
    }
    for (const kind of matcherKindsOf('passthrough')) expect(matcherKindsOf('detect')).toContain(kind);
    for (const kind of STREAM_MATCHER_KINDS) expect(MATCHER_KIND_LABELS[kind].length, kind).toBeGreaterThan(0);
  });

  it.each([...STREAM_MATCHER_KINDS])('writes a %s rule with its own fields, as it reads it', (kind) => {
    const rule = { name: 'only', matcher: matcherFor(kind), backend_ids: ['b1'], backup_backend_ids: [], backend_max_active: {} };
    const saved = { ...storedFor('tcp', 'detect'), match_rules: [rule] };
    const body = buildBody(draftOf(saved), 'edit');
    expect(body.match_rules).toEqual([rule]);
  });

  it('leaves an empty silent delay to the server', () => {
    const draft = draftOf(storedFor('tcp', 'detect'));
    draft.rules = [ruleDraft('silent_client', 'banner')];
    expect(buildBody(draft, 'edit').match_rules?.[0].matcher).toEqual({ kind: 'silent_client' });
  });

  it('sends no TLS field of a rule turned into a protocol rule', () => {
    const draft = draftOf(storedFor('tcp', 'detect'));
    draft.rules[0].kind = 'ssh';
    expect(buildBody(draft, 'edit').match_rules?.[0].matcher).toEqual({ kind: 'ssh' });
  });

  it('names each kind a silent client is refused beside, from the list Rust renders, and no other', () => {
    const waiting: readonly StreamMatcherKind[] = STREAM_MATCHER_KINDS_CLIENTS_MAY_WAIT;
    expect(silentClientConflict([ruleDraft('silent_client')])).toBeNull();
    for (const kind of STREAM_MATCHER_KINDS.filter((k) => k !== 'silent_client')) {
      const conflict = silentClientConflict([ruleDraft('silent_client'), ruleDraft(kind)]);
      if (waiting.includes(kind)) expect(conflict, kind).toContain(MATCHER_KIND_LABELS[kind]);
      else expect(conflict, kind).toBeNull();
      expect(silentClientConflict([ruleDraft(kind)]), kind).toBeNull();
    }
  });
});
