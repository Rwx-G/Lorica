import { describe, it, expect } from 'vitest';

import {
  canonicalServerName,
  clampToRange,
  fixedServerNameRefusal,
  inRange,
  listenAddressesConflict,
  listenAddressRefusal,
  pemBundleRefusal,
  serverNameRefusal,
  upstreamTlsRefusal,
} from './stream-import-rules';
import {
  STREAM_FIELD_RANGES,
  STREAM_FIXED_SERVER_NAME_VECTORS,
  STREAM_LISTEN_ADDRESS_VECTORS,
  STREAM_LISTEN_CONFLICT_VECTORS,
  STREAM_PEM_BUNDLE_MAX_BYTES,
  STREAM_PEM_VECTORS,
  STREAM_SERVER_NAME_VECTORS,
  STREAM_UPSTREAM_TLS_VECTORS,
} from './stream-vocabulary.generated';

// The vectors are rendered from lorica-config by
// lorica-api/tests/stream_vocabulary_fixture.rs; this replays them.
describe('the refusals the nginx import predicts, as Rust renders them', () => {
  it.each(STREAM_LISTEN_CONFLICT_VECTORS.map((v) => [v.a, v.b, v.conflict]))('%s and %s conflict: %s', (a, b, conflict) => {
    expect(listenAddressesConflict(a, b)).toBe(conflict);
  });

  it.each(STREAM_LISTEN_ADDRESS_VECTORS.map((v) => [v.listen, v.refused]))('a stream on %s is refused: %s', (listen, refused) => {
    expect(listenAddressRefusal(listen) !== null).toBe(refused);
  });

  it.each(STREAM_SERVER_NAME_VECTORS.map((v) => [v.name, v]))('reads the server name %j', (_, vector) => {
    expect(canonicalServerName(vector.name)).toBe(vector.canonical);
    expect(serverNameRefusal(vector.name) !== null).toBe(vector.refused);
  });

  it.each(STREAM_UPSTREAM_TLS_VECTORS.map((v) => [JSON.stringify(v), v]))('upstream TLS %s', (_, v) => {
    const refusal = upstreamTlsRefusal({
      skip_verify: v.skip_verify,
      ca_cert_pem: v.ca_cert_pem ? '-----BEGIN CERTIFICATE-----' : undefined,
      client_certificate_id: v.client_certificate ? 'cert-2' : undefined,
    });
    expect(refusal !== null).toBe(v.refused);
  });

  it.each(STREAM_PEM_VECTORS.map((v) => [JSON.stringify(v.pem), v]))('a CA bundle %s', (_, v) => {
    expect(v.refused_as_upstream_ca).toBe(v.refused_as_client_ca);
    expect(pemBundleRefusal(v.pem) !== null).toBe(v.refused_as_upstream_ca);
  });

  it('refuses a bundle past the bound, by its bytes', () => {
    const block = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
    expect(pemBundleRefusal(block + '#'.repeat(STREAM_PEM_BUNDLE_MAX_BYTES - block.length))).toBeNull();
    expect(pemBundleRefusal(block + '#'.repeat(STREAM_PEM_BUNDLE_MAX_BYTES - block.length + 1))).not.toBeNull();
    // One character, two bytes.
    expect(pemBundleRefusal(block + '\u00e9'.repeat((STREAM_PEM_BUNDLE_MAX_BYTES - block.length) / 2 + 1))).not.toBeNull();
  });

  it.each(STREAM_FIXED_SERVER_NAME_VECTORS.map((v) => [v.name, v.refused]))('a fixed upstream name %j is refused: %s', (name, refused) => {
    expect(fixedServerNameRefusal(name) !== null).toBe(refused);
  });

  it('clamps to the rendered ranges and reads an integer within them', () => {
    const { min, max } = STREAM_FIELD_RANGES.connect_timeout_ms;
    expect(clampToRange('connect_timeout_ms', max + 1)).toEqual({ value: max, clamped: true });
    expect(clampToRange('connect_timeout_ms', min - 1)).toEqual({ value: min, clamped: true });
    expect(clampToRange('connect_timeout_ms', min)).toEqual({ value: min, clamped: false });
    const cap = STREAM_FIELD_RANGES.source_session_cap;
    expect([cap.min - 1, cap.min, cap.max, cap.max + 1, 1.5].map((n) => inRange('source_session_cap', n))).toEqual([false, true, true, false, false]);
  });
});
