/**
 * Wording the route and stream editors share, so an HTTP route and a
 * TCP/UDP stream name the same setting the same way.
 */

import type { GeoIpMode, StreamLoadBalancing } from './api';

/** The balancing algorithms, one enum on the server for routes and streams alike. */
export type LoadBalancing = StreamLoadBalancing;

/** Each algorithm's label, in the order a picker offers them. */
export const LOAD_BALANCING_LABELS: Record<LoadBalancing, string> = {
  round_robin: 'Round robin',
  consistent_hash: 'Consistent hash',
  random: 'Random',
  peak_ewma: 'Peak EWMA',
  least_conn: 'Least connections',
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
