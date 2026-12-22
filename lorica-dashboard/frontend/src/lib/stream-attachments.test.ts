import { describe, it, expect } from 'vitest';

import type { BackendResponse, StreamResponse } from './api';
import {
  attachmentBackendOf,
  attachmentLinksOf,
  attachmentReason,
  attachmentRouteLinksOf,
  attachmentStreamOf,
  backendAddressHost,
  backendAddressKey,
  checkBackendAttachments,
  isPortlessBackendAddress,
  needsLocalBackendFlag,
} from './stream-attachments';
import {
  STREAM_ATTACHMENT_VECTORS,
  STREAM_BACKEND_ADDRESS_VECTORS,
  STREAM_LOCAL_BACKEND_HOST_VECTORS,
} from './stream-vocabulary.generated';

// The vectors are rendered from lorica-config by
// lorica-api/tests/stream_vocabulary_fixture.rs; this replays them.
describe('the attachment rule, as Rust renders it', () => {
  it.each(STREAM_BACKEND_ADDRESS_VECTORS.map((v) => [v.address, v]))('reads the backend address %s', (_, vector) => {
    expect(backendAddressHost(vector.address)).toBe(vector.host);
    expect(isPortlessBackendAddress(vector.address)).toBe(vector.portless);
  });

  it.each(STREAM_LOCAL_BACKEND_HOST_VECTORS.map((v) => [v.host, v.local]))('judges %s local: %s', (host, local) => {
    expect(needsLocalBackendFlag(host)).toBe(local);
  });

  it.each(STREAM_ATTACHMENT_VECTORS.map((v) => [v.case, v]))('%s', (_, vector) => {
    expect(checkBackendAttachments(vector.snapshot)).toEqual(vector.conflict);
  });

  it('gives every refusal of the vectors a reason naming its stream', () => {
    for (const { conflict } of STREAM_ATTACHMENT_VECTORS) {
      if (conflict?.stream) expect(attachmentReason(conflict)).toContain(`"${conflict.stream}"`);
    }
  });
});

describe('one backend address, however it is spelled', () => {
  it.each([
    ['[2001:db8::1]:80', '[2001:0db8:0:0::1]:80'],
    ['[2001:db8::1]:80', '[2001:DB8::1]:080'],
    ['[::ffff:192.0.2.1]:80', '[::ffff:c000:201]:80'],
    // canonicalIp: an IPv4-mapped address is the IPv4 address it carries.
    ['192.0.2.1:80', '[::ffff:192.0.2.1]:80'],
    ['192.0.2.1:5432', '192.0.2.1:05432'],
    ['[2001:db8::1]', '[2001:0db8::1]'],
    ['db.example.com:80', 'db.example.com:0080'],
  ])('%s and %s are one', (a, b) => {
    expect(backendAddressKey(a)).toBe(backendAddressKey(b));
  });

  it.each([
    ['[2001:db8::1]:80', '[2001:db8::1]:81'],
    ['[2001:db8::1]:80', '[2001:db8::2]:80'],
    ['[2001:db8::1]:80', '[2001:db8::1]'],
    ['db.example.com:80', 'db2.example.com:80'],
  ])('%s and %s are two', (a, b) => {
    expect(backendAddressKey(a)).not.toBe(backendAddressKey(b));
  });
});

describe('reading the API', () => {
  const stored = {
    id: 's1',
    name: 'tls',
    protocol: 'tcp',
    port_first: 443,
    port_last: 443,
    tls_mode: 'passthrough',
    allow_local_backend: false,
    close_on_backend_down: false,
    source_addresses: [],
    match_rules: [
      { name: 'web', matcher: { kind: 'tls', server_names: ['a.example.com'] }, backend_ids: ['b1'], backup_backend_ids: ['b2'] },
    ],
    backend_ids: [],
    backup_backend_ids: [],
  } as unknown as StreamResponse;

  it('lists the links a stored stream holds in its rules', () => {
    expect(attachmentLinksOf(stored)).toEqual([
      { stream_id: 's1', backend_id: 'b1', backup: false, rule: 'web' },
      { stream_id: 's1', backend_id: 'b2', backup: true, rule: 'web' },
    ]);
    expect(attachmentStreamOf(stored).match_rules).toEqual([{ name: 'web', matcher: { kind: 'tls' } }]);
  });

  it('reads a create body with the server defaults', () => {
    const stream = attachmentStreamOf({ id: 'draft', name: 'dns', protocol: 'udp', port_first: 53, backend_ids: ['k'] });
    expect(stream).toMatchObject({ port_last: 53, tls_mode: 'none', allow_local_backend: false, source_addresses: [], match_rules: [] });
  });

  it('reads a backend and a route', () => {
    const backend = {
      id: 'b1',
      address: '192.0.2.10',
      health_check_enabled: true,
      health_check: { kind: 'tcp_connect' },
      health_check_port: null,
      managed_by: { kind: 'automation', environment: 'staging' },
    } as unknown as BackendResponse;
    expect(attachmentBackendOf(backend)).toEqual({
      id: 'b1',
      address: '192.0.2.10',
      managed: true,
      health_check_enabled: true,
      health_check: { kind: 'tcp_connect' },
      health_check_port: null,
    });
    expect(attachmentRouteLinksOf({ id: 'r1', backends: ['b1', 'b2'] })).toEqual([
      { route_id: 'r1', backend_id: 'b1' },
      { route_id: 'r1', backend_id: 'b2' },
    ]);
  });
});
