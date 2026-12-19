import { describe, it, expect } from 'vitest';

import type { NodeStreamPlane, StreamLiveCounters, StreamPortsEntry, StreamResponse } from './api';
import {
  BIND_FAILURE_REMEDY,
  BIND_STATE_BADGE,
  STREAM_BADGES,
  STREAM_OPTED_OUT_OF_TRANSFER,
  bindSummary,
  nodeStreamRows,
  ratesBetween,
  reasonTotals,
  streamBackendCounts,
  streamBackendIds,
  streamBadges,
  streamEndpoint,
  tlsModeBadge,
  unboundCounts,
  type StreamBadgeKind,
} from './streams';
import { SCALAR_SPECS } from './stream-form';
import { STREAM_BIND_FAILURE_KINDS } from './stream-vocabulary.generated';
import { status, stream, udpSettings } from '../test-stream-fixtures';
import networkTabSource from '../components/settings-tabs/NetworkTab.svelte?raw';

/** The text of the label a Settings control carries, read from the component the operator sees. */
function settingsLabel(id: string): string {
  const label = new RegExp(`<label for="${id}">([^<]+)</label>`).exec(networkTabSource);
  if (label === null) throw new Error(`no label for ${id} in NetworkTab.svelte`);
  return label[1];
}

/**
 * A stream that carries `kind` and nothing else, built from the field
 * the badge is derived from. A `switch` without a default arm, so a new
 * kind is a type error here until it has its fixture.
 */
function carrying(kind: StreamBadgeKind): { stream: StreamResponse; status: ReturnType<typeof status> } {
  switch (kind) {
    case 'failed_bind':
      return {
        stream: stream(),
        status: status({
          bind: { state: 'failed', kind: 'address_in_use', port: 5432, os_error: 'Address already in use (os error 98)', since: '2026-11-18T10:00:00Z' },
        }),
      };
    case 'unbounded_responses':
      return { stream: stream({ protocol: 'udp', udp: udpSettings({ unbounded_responses: true }) }), status: status() };
    case 'no_sni':
      return {
        stream: stream({
          tls_mode: 'passthrough',
          backend_ids: [],
          match_rules: [{ name: 'bare', matcher: { kind: 'no_sni' }, backend_ids: ['b1'] }],
        }),
        status: status(),
      };
    case 'silent_client':
      return {
        stream: stream({
          tls_mode: 'detect',
          backend_ids: [],
          match_rules: [{ name: 'banner', matcher: { kind: 'silent_client', after_ms: 1500 }, backend_ids: ['b1'] }],
        }),
        status: status(),
      };
    case 'local_backend':
      return { stream: stream({ allow_local_backend: true }), status: status() };
    case 'transparent':
      return { stream: stream({ transparent: true }), status: status() };
    case 'drains_on_upgrade':
      return { stream: stream({ drains_on_upgrade: true }), status: status() };
    case 'unverified_upstream':
      return { stream: stream({ upstream_tls: { skip_verify: true } }), status: status() };
  }
}

const KINDS = Object.keys(STREAM_BADGES) as StreamBadgeKind[];

function counters(overrides: Partial<StreamLiveCounters> = {}): StreamLiveCounters {
  return {
    node_name: null,
    active: 0,
    pending: 0,
    accepted_total: 0,
    bytes_upload_total: 0,
    bytes_download_total: 0,
    refused: [],
    ended: [],
    datagrams_dropped: [],
    ...overrides,
  };
}

describe('streamBadges', () => {
  it('derives no badge from a stream with every flag at its default', () => {
    expect(streamBadges(stream(), status())).toEqual([]);
  });

  it.each(KINDS)('derives %s from its field, and only it', (kind) => {
    const { stream: s, status: st } = carrying(kind);
    expect(streamBadges(s, st).map((b) => b.kind)).toEqual([kind]);
  });

  it('renders every kind with a shared badge class, a label and a help text', () => {
    for (const kind of KINDS) {
      const { stream: s, status: st } = carrying(kind);
      const [b] = streamBadges(s, st);
      expect(['badge-green', 'badge-orange', 'badge-red', 'badge-blue', 'badge-gray']).toContain(b.className);
      expect(b.label).toContain(STREAM_BADGES[kind].label);
      expect(b.help.length).toBeGreaterThan(0);
    }
  });

  it('suffixes unbounded responses with "allowlisted" behind a source allowlist', () => {
    const open = streamBadges(stream({ protocol: 'udp', udp: udpSettings({ unbounded_responses: true }) }), null);
    expect(open[0].label).toBe('unbounded responses');
    const fenced = streamBadges(
      stream({ protocol: 'udp', udp: udpSettings({ unbounded_responses: true }), source_allow_cidrs: ['192.0.2.0/24'] }),
      null,
    );
    expect(fenced[0].label).toBe('unbounded responses (allowlisted)');
  });

  it('suffixes no SNI with "allowlisted" or "acknowledged", the allowlist first', () => {
    const base = carrying('no_sni').stream;
    expect(streamBadges({ ...base, no_sni_acknowledged: true }, null)[0].label).toBe('no SNI (acknowledged)');
    expect(
      streamBadges({ ...base, no_sni_acknowledged: true, source_allow_cidrs: ['192.0.2.0/24'] }, null)[0].label,
    ).toBe('no SNI (allowlisted)');
  });

  it('suffixes a silent client with "allowlisted" or "acknowledged", the allowlist first', () => {
    const base = carrying('silent_client').stream;
    expect(streamBadges(base, null)[0].label).toBe('silent client');
    expect(streamBadges({ ...base, silent_client_acknowledged: true }, null)[0].label).toBe('silent client (acknowledged)');
    expect(
      streamBadges({ ...base, silent_client_acknowledged: true, source_allow_cidrs: ['192.0.2.0/24'] }, null)[0].label,
    ).toBe('silent client (allowlisted)');
  });

  it('names a stream opted out of transfer as draining on upgrade, with its reason (Story 12.16)', () => {
    const [b] = streamBadges(stream({ transfer_on_upgrade: false }), null);
    expect(b.kind).toBe('drains_on_upgrade');
    expect(b.label).toBe(`${STREAM_BADGES.drains_on_upgrade.label} (${STREAM_OPTED_OUT_OF_TRANSFER.suffix})`);
    expect(b.help).toBe(STREAM_OPTED_OUT_OF_TRANSFER.help);
    expect(b.className).toBe(`badge-${STREAM_BADGES.drains_on_upgrade.tone}`);
  });

  it('names TLS, not the transfer setting, for a stream that drains for TLS', () => {
    for (const transfer_on_upgrade of [true, false]) {
      const [b] = streamBadges(stream({ drains_on_upgrade: true, transfer_on_upgrade }), null);
      expect(b.label, String(transfer_on_upgrade)).toBe(STREAM_BADGES.drains_on_upgrade.label);
      expect(b.help, String(transfer_on_upgrade)).toBe(STREAM_BADGES.drains_on_upgrade.help);
    }
  });

  it('names a mode that reads before choosing as the list shows it', () => {
    expect(tlsModeBadge('passthrough')).toBe('TLS passthrough');
    expect(tlsModeBadge('terminate')).toBe('TLS terminate');
    expect(tlsModeBadge('detect')).toBe('Detect');
  });

  it('puts every failed node in the failed-bind tooltip: node, kind, port, OS error, since', () => {
    const st = status({
      bind: null,
      nodes: [
        { node_id: 'n1', node_name: 'host01', state: 'bound' },
        { node_id: 'n2', node_name: 'host02', state: 'failed', kind: 'address_in_use', port: 5432, os_error: 'Address already in use (os error 98)', since: '2026-11-18T10:00:00Z' },
        { node_id: 'n3', node_name: 'host03', state: 'failed', kind: 'source_ports' },
      ],
    });
    const [b] = streamBadges(stream(), st);
    expect(b.help.split('\n')).toEqual([
      'host02, address_in_use, port 5432, Address already in use (os error 98), since 2026-11-18T10:00:00Z',
      'host03, source_ports',
    ]);
  });

  it('names the remedy of a transparent stream on a node without the capability', () => {
    const st = status({ bind: { state: 'failed', kind: 'transparent_capability', port: 5432 } });
    const [b] = streamBadges(stream({ transparent: true }), st).filter((badge) => badge.kind === 'failed_bind');
    expect(b.help).toBe(`this node, transparent_capability, port 5432, ${BIND_FAILURE_REMEDY.transparent_capability}`);
    expect(b.help).toContain('CAP_NET_RAW');
  });

  // The kernel lets a socket set IP_TRANSPARENT under either capability
  // (`probe_transparent_capability` in lorica-worker's stream_sockets.rs),
  // so no text the operator reads may name one alone as the requirement.
  it('names both capabilities that let a worker bind transparently', () => {
    const texts = [STREAM_BADGES.transparent.help, BIND_FAILURE_REMEDY.transparent_capability ?? '', SCALAR_SPECS.transparent.help ?? ''];
    for (const text of texts) {
      expect(text).toContain('CAP_NET_RAW');
      expect(text).toContain('CAP_NET_ADMIN');
    }
  });

  it('names the two Settings controls an untrusted hairpin needs, as the Settings page labels them', () => {
    const remedy = BIND_FAILURE_REMEDY.hairpin_untrusted ?? '';
    expect(remedy).toContain(settingsLabel('proxy-protocol-https'));
    expect(remedy).toContain(settingsLabel('proxy-protocol-cidrs'));
    expect(remedy).toContain('always sends a PROXY v2 header');
  });

  it('says what every bind failure kind the API reports means, a remedy or a deliberate null', () => {
    expect(Object.keys(BIND_FAILURE_REMEDY).sort()).toEqual([...STREAM_BIND_FAILURE_KINDS].sort());
  });
});

describe('bindSummary', () => {
  it('counts the nodes bound on a control plane', () => {
    const summary = bindSummary(
      status({
        bind: null,
        nodes: [
          { node_id: 'n1', node_name: 'host01', state: 'bound' },
          { node_id: 'n2', node_name: 'host02', state: 'failed', kind: 'fd_budget' },
        ],
      }),
    );
    expect(summary).toEqual({ state: 'failed', label: 'bound on 1 of 2 nodes' });
  });

  it('counts the control plane itself when it binds the stream', () => {
    // A fleet-wide stream with no follower yet: the control plane binds
    // it, and the column used to show nothing at all.
    expect(bindSummary(status({ nodes: [] }))).toEqual({ state: 'bound', label: 'bound on 1 of 1 node' });
    expect(
      bindSummary(
        status({
          bind: { state: 'failed', kind: 'address_in_use' },
          nodes: [{ node_id: 'n1', node_name: 'host01', state: 'bound' }],
        }),
      ),
    ).toEqual({ state: 'failed', label: 'bound on 1 of 2 nodes' });
  });

  it('reads this node elsewhere, naming workers that have not acknowledged', () => {
    expect(bindSummary(status())?.label).toBe('bound');
    expect(bindSummary(status({ bind: { state: 'bound', workers_serving: 1, workers: 2 } }))?.label).toBe(
      'bound (1/2 workers)',
    );
    expect(bindSummary(status({ bind: null }))).toBeNull();
  });
});

describe('reasonTotals', () => {
  it('sums a family and lists its reasons, largest first', () => {
    expect(
      reasonTotals([
        { reason: 'source_denied', count: 2 },
        { reason: 'max_connections', count: 5 },
      ]),
    ).toEqual({ total: 7, detail: 'max_connections: 5, source_denied: 2' });
    expect(reasonTotals([])).toEqual({ total: 0, detail: '' });
  });
});

describe('ratesBetween', () => {
  it('divides the growth of each total by the seconds between readings', () => {
    const rates = ratesBetween(
      { at: 0, counters: counters({ accepted_total: 10, bytes_upload_total: 1000, bytes_download_total: 0 }) },
      { at: 5000, counters: counters({ accepted_total: 20, bytes_upload_total: 6000, bytes_download_total: 500 }) },
    );
    expect(rates).toEqual({ accepted_per_s: 2, upload_bytes_per_s: 1000, download_bytes_per_s: 100 });
  });

  it('gives no rate, never a negative one, across a restart', () => {
    const rates = ratesBetween(
      { at: 0, counters: counters({ accepted_total: 100, bytes_upload_total: 9000 }) },
      { at: 5000, counters: counters({ accepted_total: 3, bytes_upload_total: 9000 }) },
    );
    expect(rates.accepted_per_s).toBeNull();
    expect(rates.upload_bytes_per_s).toBe(0);
  });

  it('gives no rate when no time passed', () => {
    const sample = { at: 1000, counters: counters({ accepted_total: 1 }) };
    expect(ratesBetween(sample, sample).accepted_per_s).toBeNull();
  });
});

describe('stream backends', () => {
  it('counts primaries and backups, a TLS stream over its rules', () => {
    expect(streamBackendCounts(stream({ backend_ids: ['a', 'b'], backup_backend_ids: ['c'] }))).toEqual({
      primaries: 2,
      backups: 1,
    });
    const tls = stream({
      tls_mode: 'passthrough',
      backend_ids: [],
      match_rules: [
        { name: 'one', matcher: { kind: 'tls', server_names: ['a.example.com'] }, backend_ids: ['a'], backup_backend_ids: ['b'] },
        { name: 'two', matcher: { kind: 'tls', server_names: ['b.example.com'] }, backend_ids: ['c'] },
      ],
    });
    expect(streamBackendCounts(tls)).toEqual({ primaries: 2, backups: 1 });
    expect(streamBackendIds(tls).sort()).toEqual(['a', 'b', 'c']);
  });
});

function port(id: string, name: string): StreamPortsEntry {
  return { id, name, protocol: 'tcp', listen_address: '0.0.0.0', port_first: 5432, port_last: 5432 };
}

function plane(overrides: Partial<NodeStreamPlane> = {}): NodeStreamPlane {
  return { bound_count: 0, listen_sockets_used: 0, bindings: [], truncated: false, ...overrides };
}

describe('streamEndpoint', () => {
  it('writes a single port, a range, and brackets an IPv6 address', () => {
    expect(streamEndpoint('0.0.0.0', 5432, 5432)).toBe('0.0.0.0:5432');
    expect(streamEndpoint('192.0.2.10', 6000, 6009)).toBe('192.0.2.10:6000-6009');
    expect(streamEndpoint('::', 7000, 7000)).toBe('[::]:7000');
  });
});

describe('BIND_STATE_BADGE', () => {
  it('maps every state to a shared badge class', () => {
    // The shared badges are the ones `app-contrast.test.ts` holds to AA.
    for (const badge of Object.values(BIND_STATE_BADGE)) {
      expect(['badge-green', 'badge-orange', 'badge-red', 'badge-gray']).toContain(badge);
    }
    expect(BIND_STATE_BADGE.failed).toBe('badge-red');
  });
});

describe('nodeStreamRows', () => {
  it('reads a targeted stream the report does not list as bound', () => {
    const rows = nodeStreamRows([port('s1', 'pg')], plane({ bound_count: 1 }));
    expect(rows).toHaveLength(1);
    expect(rows[0].state).toBe('bound');
    expect(rows[0].binding).toBeNull();
  });

  it('takes a listed binding state and its failure', () => {
    const rows = nodeStreamRows(
      [port('s1', 'pg'), port('s2', 'dns')],
      plane({
        bindings: [
          {
            stream_id: 's2',
            stream_name: 'dns',
            state: 'failed',
            kind: 'address_in_use',
            os_error: 'Address already in use (os error 98)',
            port: 53,
            since: '2026-11-14T10:00:00Z',
          },
        ],
      }),
    );
    expect(rows.map((r) => [r.name, r.state])).toEqual([
      ['pg', 'bound'],
      ['dns', 'failed'],
    ]);
    expect(rows[1].binding?.os_error).toContain('os error 98');
  });

  it('reads an unlisted stream as unknown once the report was cut', () => {
    // A cut list says nothing of what it left out, failures included.
    const rows = nodeStreamRows([port('s1', 'pg')], plane({ truncated: true }));
    expect(rows[0].state).toBe('unknown');
  });

  it('claims no state at all before the node has reported', () => {
    // No report is not "bound": nothing vouches for the node yet.
    const rows = nodeStreamRows([port('s1', 'pg')], null);
    expect(rows[0].state).toBeNull();
  });

  it('keeps a binding the control plane does not target there, under its name', () => {
    const binding = { stream_id: 's-9', stream_name: 'smtp', state: 'pending' as const };
    const rows = nodeStreamRows([], plane({ bindings: [binding] }));
    expect(rows).toEqual([
      { id: 's-9', name: 'smtp', notInConfiguration: false, port: null, state: 'pending', binding },
    ]);
  });

  it('keeps a binding of a stream no longer in the configuration, by id', () => {
    const binding = { stream_id: 'orphan', stream_name: null, state: 'pending' as const };
    const rows = nodeStreamRows([], plane({ bindings: [binding] }));
    expect(rows).toEqual([
      { id: 'orphan', name: 'orphan', notInConfiguration: true, port: null, state: 'pending', binding },
    ]);
  });
});

describe('unboundCounts', () => {
  it('counts each state that is not bound', () => {
    const counts = unboundCounts(
      plane({
        bindings: [
          { stream_id: 'a', stream_name: 'a', state: 'failed' },
          { stream_id: 'b', stream_name: 'b', state: 'failed' },
          { stream_id: 'c', stream_name: 'c', state: 'pending' },
          { stream_id: 'd', stream_name: null, state: 'unknown' },
        ],
      }),
    );
    expect(counts).toEqual({ failed: 2, pending: 1, unknown: 1 });
  });
});
