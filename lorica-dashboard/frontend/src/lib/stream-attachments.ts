/**
 * Which backends a stream may reach (Story 12.1 D-6 and the stories that
 * extended it) as the dashboard asks it before a write: lorica-config's
 * `check_backend_attachments`, then `check_range_close_backends`, as the
 * management writes run them. The nginx import (Story 12.17) asks it
 * whether an imported upstream server may reuse a backend that exists at
 * its address, and what the server would refuse of a stream draft.
 *
 * This module's reading of the rule is held to the Rust one by the
 * vector sets of `stream-vocabulary.generated.ts`
 * (`STREAM_ATTACHMENT_VECTORS`, `STREAM_LOCAL_BACKEND_HOST_VECTORS`,
 * `STREAM_BACKEND_ADDRESS_VECTORS`), which `stream-attachments.test.ts`
 * replays. The server stays the authority: a write it refuses answers
 * the same rule's message.
 *
 * @module stream-attachments
 * @author Romain G.
 * @license Apache-2.0
 */

import type { BackendResponse, RouteResponse, StreamMatchRule, StreamResponse } from './api';
import { validateBackendAddress } from './backend-address';
import {
  STREAM_INSTANCE_METADATA_ADDRESSES,
  STREAM_UDP_HEALTH_CHECK_KINDS,
  type StreamAttachmentBackend,
  type StreamAttachmentConflict,
  type StreamAttachmentLink,
  type StreamAttachmentRouteLink,
  type StreamAttachmentRule,
  type StreamAttachmentSnapshot,
  type StreamAttachmentStream,
} from './stream-vocabulary.generated';

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

/** The octets of `text` when it is four decimal numbers from 0 to 255 without leading zeros, the spelling Rust's `Ipv4Addr` reads; null otherwise. */
function ipv4Octets(text: string): number[] | null {
  const parts = text.split('.');
  if (parts.length !== 4 || !parts.every((part) => /^(0|[1-9][0-9]{0,2})$/.test(part))) return null;
  const octets = parts.map(Number);
  return octets.every((octet) => octet <= 255) ? octets : null;
}

/** The eight 16-bit groups of `text` as an IPv6 address, or null. The browser's URL parser reads it, and writes it back in hex groups with one run of zero groups as `::`. */
function ipv6Groups(text: string): number[] | null {
  if (!/^[0-9a-f:.]+$/i.test(text) || !text.includes(':')) return null;
  let host: string;
  try {
    host = new URL(`http://[${text}]/`).hostname;
  } catch {
    return null;
  }
  const groupsOf = (part: string) => (part === '' ? [] : part.split(':').map((group) => parseInt(group, 16)));
  const [head, tail] = host.slice(1, -1).split('::');
  if (tail === undefined) return groupsOf(head);
  const before = groupsOf(head);
  const after = groupsOf(tail);
  return [...before, ...new Array<number>(8 - before.length - after.length).fill(0), ...after];
}

/** An address read as Rust's `IpAddr` reads it, then `to_canonical`: an IPv4-mapped IPv6 address is the IPv4 address it carries. */
type CanonicalIp = { v4: number[] } | { v6: number[] };

function canonicalIp(text: string): CanonicalIp | null {
  const v4 = ipv4Octets(text);
  if (v4) return { v4 };
  const v6 = ipv6Groups(text);
  if (!v6) return null;
  const mapped = v6.slice(0, 5).every((group) => group === 0) && v6[5] === 0xffff;
  return mapped ? { v4: [v6[6] >> 8, v6[6] & 0xff, v6[7] >> 8, v6[7] & 0xff] } : { v6 };
}

function sameIp(a: CanonicalIp, b: CanonicalIp): boolean {
  const left = 'v4' in a ? a.v4 : a.v6;
  const right = 'v4' in b ? b.v4 : b.v6;
  return 'v4' in a === 'v4' in b && left.every((part, i) => part === right[i]);
}

/** Loopback, unspecified or link-local, of either family (lorica-config's `is_local_ip`). */
function isLocalIp(ip: CanonicalIp): boolean {
  if ('v4' in ip) {
    const [first, second] = ip.v4;
    return first === 127 || ip.v4.every((octet) => octet === 0) || (first === 169 && second === 254);
  }
  const zeroUpTo = (end: number) => ip.v6.slice(0, end).every((group) => group === 0);
  return (zeroUpTo(7) && ip.v6[7] <= 1) || (ip.v6[0] & 0xffc0) === 0xfe80;
}

const METADATA_IPS: readonly CanonicalIp[] = STREAM_INSTANCE_METADATA_ADDRESSES.map((text) => {
  const ip = canonicalIp(text);
  if (!ip) throw new Error(`instance metadata address ${text} does not read`);
  return ip;
});

/** `localhost` or a name under it, in any case, with or without the trailing root dot. */
function isLocalHostName(name: string): boolean {
  const bare = (name.endsWith('.') ? name.slice(0, -1) : name).toLowerCase();
  return bare === 'localhost' || bare.endsWith('.localhost');
}

/**
 * Whether a stream needs `allow_local_backend` to forward to `host`, the
 * host part of a backend address, judged without resolving it: a local
 * address or name, or a cloud instance metadata address.
 */
export function needsLocalBackendFlag(host: string): boolean {
  const ip = canonicalIp(host);
  if (!ip) return isLocalHostName(host);
  return isLocalIp(ip) || METADATA_IPS.some((metadata) => sameIp(metadata, ip));
}

/** The host part of a backend address, brackets removed (lorica-config's `backend_address_host`). */
export function backendAddressHost(address: string): string {
  let host = address;
  if (!(address.startsWith('[') && address.endsWith(']'))) {
    const cut = address.lastIndexOf(':');
    if (cut !== -1) host = address.slice(0, cut);
  }
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

/** Whether a backend address carries no port; an address the server refuses reads as carrying one, as the rule reads it. */
export function isPortlessBackendAddress(address: string): boolean {
  const check = validateBackendAddress(address);
  return 'portless' in check && check.portless;
}

// ---------------------------------------------------------------------------
// The rule
// ---------------------------------------------------------------------------

function byNameThenId(a: StreamAttachmentStream, b: StreamAttachmentStream): number {
  if (a.name !== b.name) return a.name < b.name ? -1 : 1;
  if (a.id !== b.id) return a.id < b.id ? -1 : 1;
  return 0;
}

const pair = (first: string, second: string) => `${first}\u0000${second}`;

/**
 * The first refusal of `snapshot` by the attachment rule, or null: the
 * backends in snapshot order, each one's streams by name, as the server
 * reports them.
 */
export function checkBackendAttachments(snapshot: StreamAttachmentSnapshot): StreamAttachmentConflict | null {
  const streamsById = new Map(snapshot.streams.map((stream) => [stream.id, stream]));
  const streamsOf = new Map<string, StreamAttachmentStream[]>();
  const linksByPair = new Map<string, StreamAttachmentLink>();
  const streamsWithAPrimary = new Set<string>();
  const rulesWithAPrimary = new Set<string>();
  const linksPerRule = new Map<string, number>();
  for (const link of snapshot.stream_backends) {
    const stream = streamsById.get(link.stream_id);
    if (!stream) continue;
    streamsOf.set(link.backend_id, [...(streamsOf.get(link.backend_id) ?? []), stream]);
    linksByPair.set(pair(link.stream_id, link.backend_id), link);
    if (link.rule !== null) {
      const key = pair(link.stream_id, link.rule);
      linksPerRule.set(key, (linksPerRule.get(key) ?? 0) + 1);
    }
    if (!link.backup) {
      streamsWithAPrimary.add(link.stream_id);
      if (link.rule !== null) rulesWithAPrimary.add(pair(link.stream_id, link.rule));
    }
  }
  const firstRouteOf = new Map<string, string>();
  for (const link of snapshot.route_backends) {
    const first = firstRouteOf.get(link.backend_id);
    if (first === undefined || link.route_id < first) firstRouteOf.set(link.backend_id, link.route_id);
  }

  for (const backend of snapshot.backends) {
    const streams = [...(streamsOf.get(backend.id) ?? [])].sort(byNameThenId);
    const firstRoute = firstRouteOf.get(backend.id) ?? null;
    const conflict = (
      stream: StreamAttachmentStream | undefined,
      rule: StreamAttachmentRule,
      detail: string | null = null,
    ): StreamAttachmentConflict => ({ backend_id: backend.id, stream: stream?.name ?? null, rule, detail });

    if (backend.managed && streams.length > 0) return conflict(streams[0], 'managed_backend');

    const overUdp = (STREAM_UDP_HEALTH_CHECK_KINDS as readonly string[]).includes(backend.health_check.kind);
    const udp = streams.find((s) => s.protocol === 'udp');
    const tcp = streams.find((s) => s.protocol === 'tcp');
    if (udp) {
      if (firstRoute !== null) return conflict(udp, 'udp_shared_with_route', firstRoute);
      if (tcp) return conflict(udp, 'udp_shared_with_tcp_stream', tcp.name);
      if (backend.health_check_enabled && !overUdp) {
        return conflict(udp, 'non_udp_check_on_udp_stream', backend.health_check.kind);
      }
    } else if (backend.health_check_enabled && overUdp) {
      if (firstRoute !== null) return conflict(streams[0], 'udp_check_on_route', firstRoute);
      if (tcp) return conflict(tcp, 'udp_check_on_tcp_stream');
    }

    const portless = isPortlessBackendAddress(backend.address);
    for (const stream of streams) {
      const range = stream.port_first !== stream.port_last;
      if (range && !portless) return conflict(stream, 'ported_on_range_stream');
      if (!range && portless) return conflict(stream, 'portless_on_single_port_stream');
    }
    if (portless) {
      if (firstRoute !== null) return conflict(streams[0], 'portless_on_route', firstRoute);
      if (backend.health_check_enabled && backend.health_check_port === null) {
        return conflict(streams[0], 'portless_with_active_checks');
      }
    }

    const host = backendAddressHost(backend.address);
    const local = needsLocalBackendFlag(host);
    const literal = canonicalIp(host);
    for (const stream of streams) {
      const link = linksByPair.get(pair(stream.id, backend.id));
      if (!link) continue;
      if (link.backup && !streamsWithAPrimary.has(stream.id)) return conflict(stream, 'no_primary_backend');
      const routesByRules = stream.protocol === 'tcp' && stream.tls_mode !== 'none';
      if (link.rule === null && routesByRules) return conflict(stream, 'link_without_rule');
      if (link.rule !== null && !routesByRules) return conflict(stream, 'rule_on_non_tls_stream', link.rule);
      if (link.rule !== null) {
        const matched = stream.match_rules.find((rule) => rule.name === link.rule);
        if (!matched) return conflict(stream, 'unknown_rule', link.rule);
        const servedBy = linksPerRule.get(pair(stream.id, link.rule)) ?? 0;
        if (matched.matcher.kind === 'silent_client' && (link.backup || servedBy > 1)) {
          return conflict(stream, 'silent_client_links', link.rule);
        }
        if (link.backup && !rulesWithAPrimary.has(pair(stream.id, link.rule))) {
          return conflict(stream, 'rule_without_primary', link.rule);
        }
      }
      if (local && !stream.allow_local_backend) return conflict(stream, 'local_backend');
      if (literal && stream.source_addresses.length > 0) {
        // The sources are judged by their own family, unmapped, as
        // `IpAddr::is_ipv4` judges them.
        const hasV4 = stream.source_addresses.some((source) => ipv4Octets(source) !== null);
        const hasV6 = stream.source_addresses.some((source) => ipv4Octets(source) === null);
        const isV4 = 'v4' in literal;
        if ((isV4 && !hasV4) || (!isV4 && !hasV6)) return conflict(stream, 'source_family_mismatch');
      }
    }
  }

  // The range-stream rule of `close_on_backend_down`, which the
  // management writes run after the attachment rule.
  const closingRanges = new Map(
    snapshot.streams.filter((s) => s.port_first !== s.port_last && s.close_on_backend_down).map((s) => [s.id, s]),
  );
  for (const backend of snapshot.backends.filter((b) => !b.health_check_enabled)) {
    const first = snapshot.stream_backends
      .filter((link) => link.backend_id === backend.id)
      .map((link) => closingRanges.get(link.stream_id))
      .filter((stream): stream is StreamAttachmentStream => stream !== undefined)
      .sort(byNameThenId)[0];
    if (first) return { backend_id: backend.id, stream: first.name, rule: 'range_close_without_check', detail: null };
  }
  return null;
}

// ---------------------------------------------------------------------------
// From the API
// ---------------------------------------------------------------------------

/** A backend as the API answers it, read by the rule. */
export function attachmentBackendOf(backend: BackendResponse): StreamAttachmentBackend {
  return {
    id: backend.id,
    address: backend.address,
    managed: backend.managed_by !== undefined && backend.managed_by !== null,
    health_check_enabled: backend.health_check_enabled,
    health_check: { kind: backend.health_check.kind },
    health_check_port: backend.health_check_port ?? null,
  };
}

/** The fields of a stream, stored or a create body, the rule reads, with the server defaults for those a body leaves out. */
export type AttachmentStreamSource = Pick<StreamResponse, 'id' | 'name' | 'protocol' | 'port_first'> &
  Partial<Pick<StreamResponse, 'port_last' | 'tls_mode' | 'allow_local_backend' | 'close_on_backend_down' | 'source_addresses'>> & {
    match_rules?: readonly Pick<StreamMatchRule, 'name' | 'matcher' | 'backend_ids' | 'backup_backend_ids'>[];
    backend_ids?: readonly string[];
    backup_backend_ids?: readonly string[];
  };

export function attachmentStreamOf(stream: AttachmentStreamSource): StreamAttachmentStream {
  return {
    id: stream.id,
    name: stream.name,
    protocol: stream.protocol,
    port_first: stream.port_first,
    port_last: stream.port_last ?? stream.port_first,
    tls_mode: stream.tls_mode ?? 'none',
    allow_local_backend: stream.allow_local_backend ?? false,
    close_on_backend_down: stream.close_on_backend_down ?? false,
    source_addresses: stream.source_addresses ?? [],
    match_rules: (stream.match_rules ?? []).map((rule) => ({ name: rule.name, matcher: { kind: rule.matcher.kind } })),
  };
}

/** Every link a stream holds, at the stream level and in its rules. */
export function attachmentLinksOf(stream: AttachmentStreamSource): StreamAttachmentLink[] {
  const links: StreamAttachmentLink[] = [];
  const add = (ids: readonly string[] | undefined, backup: boolean, rule: string | null) => {
    for (const backendId of ids ?? []) links.push({ stream_id: stream.id, backend_id: backendId, backup, rule });
  };
  add(stream.backend_ids, false, null);
  add(stream.backup_backend_ids, true, null);
  for (const rule of stream.match_rules ?? []) {
    add(rule.backend_ids, false, rule.name);
    add(rule.backup_backend_ids, true, rule.name);
  }
  return links;
}

/** Every link a route holds to a backend. */
export function attachmentRouteLinksOf(route: Pick<RouteResponse, 'id' | 'backends'>): StreamAttachmentRouteLink[] {
  return route.backends.map((backendId) => ({ route_id: route.id, backend_id: backendId }));
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

const REASONS: Record<StreamAttachmentRule, (on: string, detail: string) => string> = {
  managed_backend: (on) => `it is managed by an automation environment and cannot serve ${on}`,
  udp_shared_with_route: (on, route) => `it would serve UDP ${on} and route ${route}`,
  udp_shared_with_tcp_stream: (on, tcp) => `it would serve UDP ${on} and TCP stream "${tcp}"`,
  non_udp_check_on_udp_stream: (on, kind) => `its enabled ${kind} health check does not probe over UDP, and it would serve UDP ${on}`,
  udp_check_on_route: (on, route) => `its enabled UDP health check cannot probe route ${route} (${on} involved)`,
  udp_check_on_tcp_stream: (on) => `its enabled UDP health check cannot probe TCP ${on}`,
  ported_on_range_stream: (on) => `it carries a port and cannot serve port-range ${on}`,
  portless_on_single_port_stream: (on) => `it has no port and cannot serve single-port ${on}`,
  portless_on_route: (on, route) => `it has no port and serves route ${route} (${on} involved)`,
  portless_with_active_checks: (on) => `it has no port to probe and its health check is enabled without a health_check_port (${on} involved)`,
  range_close_without_check: (on) => `port-range ${on} closes on backend down, and it has no enabled health check to mark it down`,
  local_backend: (on) => `it is a local or cloud instance metadata address, which ${on} reaches only with allow_local_backend`,
  no_primary_backend: (on) => `every backend of ${on} would be a backup`,
  source_family_mismatch: (on) => `its address family is none of the source addresses of ${on}`,
  link_without_rule: (on) => `${on} routes by rules and the link names none`,
  unknown_rule: (on, rule) => `${on} has no rule "${rule}"`,
  rule_without_primary: (on, rule) => `every backend of rule "${rule}" of ${on} would be a backup`,
  rule_on_non_tls_stream: (on, rule) => `${on} reads no ClientHello and the link names rule "${rule}"`,
  silent_client_links: (on, rule) => `the silent_client rule "${rule}" of ${on} is served by exactly one primary backend`,
};

/** Why the rule refuses `conflict`, as a clause about the backend ("it ..."). */
export function attachmentReason(conflict: StreamAttachmentConflict): string {
  const on = conflict.stream === null ? 'no stream' : `stream "${conflict.stream}"`;
  return REASONS[conflict.rule](on, conflict.detail ?? '');
}
