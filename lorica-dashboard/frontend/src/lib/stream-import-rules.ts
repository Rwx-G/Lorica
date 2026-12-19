/**
 * The server refusals the nginx stream import predicts before anything
 * is applied (Story 12.17): the ranges a value is clamped to, the
 * listener conflict and listen-address rules, the server names a TLS
 * rule takes, the TLS modes that need a rule, the upstream TLS
 * combinations and the PEM bundles refused, and the fixed upstream
 * name. Each reading is held to its lorica-config rule by a vector set
 * `lorica-api/tests/stream_vocabulary_fixture.rs` renders into
 * `stream-vocabulary.generated.ts` and `stream-import-rules.test.ts`
 * replays; the ranges and bounds are the rendered constants themselves.
 *
 * @module stream-import-rules
 * @author Romain G.
 * @license Apache-2.0
 */

import { hostShape } from './cert-san-match';
import { isIpv4Mapped, readIp } from './ip-parse';
import { validateRedirectHostname } from './route-form';
import {
  STREAM_FIELD_RANGES,
  STREAM_PEM_BUNDLE_MAX_BYTES,
  STREAM_TLS_MODES_REQUIRING_RULES,
} from './stream-vocabulary.generated';
import type { StreamTlsMode, StreamUpstreamTls } from './api';

/** A field `STREAM_FIELD_RANGES` bounds. */
export type StreamRangedField = keyof typeof STREAM_FIELD_RANGES;

/** `value` within the range of `field`, and whether it had to be moved there. */
export function clampToRange(field: StreamRangedField, value: number): { value: number; clamped: boolean } {
  const { min, max } = STREAM_FIELD_RANGES[field];
  const within = Math.min(max, Math.max(min, value));
  return { value: within, clamped: within !== value };
}

/** Whether an integer lies in the range of `field`. */
export function inRange(field: StreamRangedField, value: number): boolean {
  const { min, max } = STREAM_FIELD_RANGES[field];
  return Number.isInteger(value) && value >= min && value <= max;
}

/**
 * Whether two streams of one protocol on overlapping ports, one
 * listening on `a` and one on `b`, conflict (lorica-config's
 * `listen_addresses_conflict`): `::` with every address, `0.0.0.0` with
 * every IPv4 address, any other address with itself. A text that is no
 * address conflicts with its own spelling only.
 */
export function listenAddressesConflict(a: string, b: string): boolean {
  const x = readIp(a);
  const y = readIp(b);
  if (!x || !y) return a === b;
  const unspecified = (ip: { v6: number[] } | { v4: number[] }) => ('v4' in ip ? ip.v4 : ip.v6).every((part) => part === 0);
  if ('v6' in x && unspecified(x)) return true;
  if ('v6' in y && unspecified(y)) return true;
  if ('v4' in x && 'v4' in y) return x.v4.join('.') === y.v4.join('.') || unspecified(x) || unspecified(y);
  if ('v6' in x && 'v6' in y) return x.v6.join(':') === y.v6.join(':');
  return false;
}

/** Why the server refuses a stream listening on `address`, or null: an IPv4-mapped IPv6 address. */
export function listenAddressRefusal(address: string): string | null {
  const ip = readIp(address);
  if (ip && 'v6' in ip && isIpv4Mapped(ip.v6)) return `${address} is an IPv4-mapped IPv6 address, which a Lorica stream does not listen on: give the IPv4 address itself`;
  return null;
}

/** A server name of a TLS rule as the server stores and compares it (`canonical_server_name`): trimmed, one trailing dot dropped, lowercased. */
export function canonicalServerName(raw: string): string {
  const trimmed = raw.trim();
  return (trimmed.endsWith('.') ? trimmed.slice(0, -1) : trimmed).toLowerCase();
}

/**
 * Why the server refuses `raw` as a server name of a TLS rule, among the
 * refusals the import predicts, or null: an empty name, or an address
 * (a ClientHello never names one). Its other syntax rules are the
 * server's to apply.
 */
export function serverNameRefusal(raw: string): string | null {
  const canonical = canonicalServerName(raw);
  if (canonical === '') return 'an empty name';
  const body = canonical.startsWith('*.') ? canonical.slice(2) : canonical;
  return hostShape(body).kind === 'not_an_address' ? null : 'an address, which a ClientHello never names';
}

/** Whether the server refuses a TCP stream in `mode` without a rule. */
export function tlsModeRequiresRules(mode: StreamTlsMode): boolean {
  return (STREAM_TLS_MODES_REQUIRING_RULES as readonly string[]).includes(mode);
}

/** Why the server refuses the upstream TLS `tls` as combined, or null. */
export function upstreamTlsRefusal(tls: Pick<StreamUpstreamTls, 'skip_verify' | 'ca_cert_pem' | 'client_certificate_id'>): string | null {
  if (!tls.skip_verify) return null;
  if (tls.client_certificate_id) return 'a client certificate is never presented to a backend whose certificate is not verified';
  if (tls.ca_cert_pem !== undefined && tls.ca_cert_pem !== null) return 'a CA bundle contradicts skipping verification';
  return null;
}

/** Why the server refuses `pem` as a CA bundle, or null: empty, larger than `STREAM_PEM_BUNDLE_MAX_BYTES`, or holding no certificate block. */
export function pemBundleRefusal(pem: string): string | null {
  if (pem.trim() === '') return 'it is empty';
  if (new TextEncoder().encode(pem).length > STREAM_PEM_BUNDLE_MAX_BYTES) return `it is larger than ${STREAM_PEM_BUNDLE_MAX_BYTES} bytes`;
  if (!pem.includes('-----BEGIN CERTIFICATE-----')) return 'it holds no PEM certificate block';
  return null;
}

/** Why the server refuses `name` as the fixed upstream name, or null: an address, or a bare DNS name. */
export function fixedServerNameRefusal(name: string): string | null {
  const trimmed = name.trim();
  if (readIp(trimmed)) return null;
  if (trimmed === '') return 'it is empty';
  const refusal = validateRedirectHostname(trimmed);
  return refusal === '' ? null : refusal;
}
