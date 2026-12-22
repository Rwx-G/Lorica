/**
 * The links that open the Logs and SLA pages on one route, built and
 * read in one place so the Routes page's links and the pages they open
 * cannot disagree on a parameter name. The stream counterpart is
 * `stream-links.ts`.
 *
 * @module route-links
 * @author Romain G.
 * @license Apache-2.0
 */

const HOST = 'host';
const ROUTE = 'route';

/**
 * The value of the Logs page's host filter that holds a route's
 * requests. The filter matches any host containing it, so a wildcard
 * `*.example.com` becomes `.example.com`, which every name it covers
 * contains; the bare `*` would match nothing.
 */
export function routeHostFilter(hostname: string): string {
  return hostname.startsWith('*.') ? hostname.slice(1) : hostname;
}

/** `#/logs` showing the HTTP table filtered on the host of the route `hostname`. */
export function routeLogsHref(hostname: string): string {
  return `#/logs?${new URLSearchParams({ [HOST]: routeHostFilter(hostname) })}`;
}

/** `#/sla` with the route `routeId` selected. */
export function routeSlaHref(routeId: string): string {
  return `#/sla?${new URLSearchParams({ [ROUTE]: routeId })}`;
}

/** The host filter a Logs link carries, `''` for none. */
export function hostFilterOf(query: URLSearchParams): string {
  return query.get(HOST) ?? '';
}

/** The route an SLA link names, `''` for none. */
export function routeOf(query: URLSearchParams): string {
  return query.get(ROUTE) ?? '';
}
