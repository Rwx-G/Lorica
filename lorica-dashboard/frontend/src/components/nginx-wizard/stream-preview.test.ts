import { describe, it, expect } from 'vitest';

import { parseNginxConfig } from '../../lib/nginx-parser';
import { importNginxStreams } from '../../lib/nginx-stream-import';
import { UDP_EXPOSED_SOURCE_SESSION_CAP_MAX } from '../../lib/stream-vocabulary.generated';
import { cidrList, editedDraft, streamsReady } from './stream-preview';

function drafts(body: string) {
  const parsed = parseNginxConfig(`stream {\n    server {\n${body}\n    }\n}\n`);
  return importNginxStreams(parsed, { existingStreamNames: [], certificates: [] }).streams;
}

describe('stream preview edits', () => {
  it('reads a CIDR list typed with commas, spaces or new lines', () => {
    expect(cidrList(' 192.0.2.0/24,2001:db8::/32\n10.0.0.0/8 ')).toEqual(['192.0.2.0/24', '2001:db8::/32', '10.0.0.0/8']);
  });

  it('an allowlist or a cap within the bound unblocks an exposed UDP stream', () => {
    const [dns] = drafts('        listen 53 udp;\n        proxy_pass 10.0.0.53:53;');
    expect(dns.blockers.map((b) => b.kind)).toEqual(['udp_exposed']);
    expect(editedDraft(dns, { include: true, source_allow_cidrs: ['192.0.2.0/24'] }).blockers).toEqual([]);
    expect(editedDraft(dns, { include: true, source_session_cap: UDP_EXPOSED_SOURCE_SESSION_CAP_MAX }).blockers).toEqual([]);
    expect(editedDraft(dns, { include: true, source_session_cap: UDP_EXPOSED_SOURCE_SESSION_CAP_MAX + 1 }).blockers).toHaveLength(1);
  });

  it('acknowledging a local backend sets allow_local_backend and unblocks the stream', () => {
    const [local] = drafts('        listen 9000;\n        proxy_pass 127.0.0.1:9000;');
    expect(local.blockers.map((b) => b.kind)).toEqual(['local_backend']);
    const acknowledged = editedDraft(local, { include: true, allow_local_backend: true });
    expect(acknowledged.request.allow_local_backend).toBe(true);
    expect(acknowledged.blockers).toEqual([]);
  });

  it('trusted PROXY peers unblock a PROXY accepting stream', () => {
    const [proxy] = drafts('        listen 443 proxy_protocol;\n        proxy_pass 10.0.0.9:443;');
    expect(editedDraft(proxy, { include: true, proxy_protocol_trusted_cidrs: ['192.0.2.10/32'] }).blockers).toEqual([]);
  });

  it('a blocked stream blocks the apply until it is left out', () => {
    const [dns] = drafts('        listen 53 udp;\n        proxy_pass 10.0.0.53:53;');
    expect(streamsReady([dns], {})).toBe(false);
    expect(streamsReady([dns], { [dns.request.name]: { include: false } })).toBe(true);
  });
});
