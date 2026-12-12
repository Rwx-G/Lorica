/**
 * Wording the route and stream editors share, so an HTTP route and a
 * TCP/UDP stream name the same setting the same way.
 */

import type { GeoIpMode, StreamLoadBalancing } from './api';

/** The balancing algorithms, one enum on the server for routes and streams alike. */
export type LoadBalancing = StreamLoadBalancing;

/** Each algorithm's label, in the order a picker offers them, which is `LOAD_BALANCING_VALUES`'. */
export const LOAD_BALANCING_LABELS: Record<LoadBalancing, string> = {
  round_robin: 'Round robin',
  consistent_hash: 'Consistent hash',
  random: 'Random',
  peak_ewma: 'Peak EWMA',
  least_conn: 'Least connections',
  p2c: 'Power of two choices',
};

/** What each algorithm does, one sentence each, for the route form's help. */
export const LOAD_BALANCING_HELP: Record<LoadBalancing, string> = {
  round_robin: 'Rotates through the backends, respecting their weight. Simple, fair, predictable.',
  consistent_hash:
    'Hashes the client IP (or a custom header) to the same backend, respecting weight. Good when backends hold per-client state and a sticky cookie is not usable.',
  random: 'A uniformly random pick, weights ignored. Useful under heavy load when the choice matters less than contention.',
  peak_ewma:
    'Picks the backend with the lowest exponentially-weighted moving average of response time. Adapts to backend latency drift.',
  least_conn:
    'Sends the next request to the backend with the fewest in-flight requests. Good for long-lived connections (WebSockets, streaming).',
  p2c: 'Draws two distinct backends in proportion to their weight and keeps the one with fewer open connections. Spreads load like least connections without every request piling onto the same idle backend.',
};

/** The label of an algorithm a route stores as free text; an unknown value reads as itself. */
export function loadBalancingLabel(value: string): string {
  return value in LOAD_BALANCING_LABELS ? LOAD_BALANCING_LABELS[value as LoadBalancing] : value;
}

/** The group field's placeholder. */
export const GROUP_PLACEHOLDER = 'e.g. prod, staging, homelab';

/** The group field's hint; `items` is the list it filters, `routes` or `streams`. */
export function groupHint(items: string): string {
  return `Free-form classification for filtering in the ${items} list. Lowercase letters, digits, - and _, up to 64 characters. Empty = ungrouped.`;
}

/** Each GeoIP mode's label, in the order a picker offers them. */
export const GEOIP_MODE_LABELS: Record<GeoIpMode, string> = {
  denylist: 'Denylist (block listed countries)',
  allowlist: 'Allowlist (block everything except listed)',
};

/** A country filter as a header chip: `GeoIP deny FR,DE+3`. */
export function geoipChipLabel(mode: GeoIpMode, countries: readonly string[]): string {
  const preview = countries.slice(0, 2).join(',');
  const more = countries.length > 2 ? `+${countries.length - 2}` : '';
  return `GeoIP ${mode === 'denylist' ? 'deny' : 'allow'} ${preview}${more}`;
}
