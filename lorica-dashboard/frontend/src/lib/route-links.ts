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
const NODE = 'node';
const STATUS = 'status';
const FROM = 'from';
const TO = 'to';

/** What a Logs link asks for; an absent filter is not in the link. */
export interface LogsLink {
  /** A route's `hostname`. */
  hostname?: string;
  /** A choice of the node filter: a node id or `ALL_FOLLOWERS`. Absent for the node that answers. */
  node?: string;
  /** A choice of the status filter, as `5xx`. */
  status?: string;
  /** Milliseconds, both or neither. */
  window?: { from: number; to: number };
}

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

/** `#/logs` showing the HTTP table filtered as `link` asks. */
export function logsHref(link: LogsLink): string {
  const query = new URLSearchParams();
  if (link.hostname) query.set(HOST, routeHostFilter(link.hostname));
  if (link.node) query.set(NODE, link.node);
  if (link.status) query.set(STATUS, link.status);
  if (link.window) {
    query.set(FROM, new Date(link.window.from).toISOString());
    query.set(TO, new Date(link.window.to).toISOString());
  }
  const text = query.toString();
  return text ? `#/logs?${text}` : '#/logs';
}

/** `#/sla` with the route `routeId` selected. */
export function routeSlaHref(routeId: string): string {
  return `#/sla?${new URLSearchParams({ [ROUTE]: routeId })}`;
}

/** The host filter a Logs link carries, `''` for none. */
export function hostFilterOf(query: URLSearchParams): string {
  return query.get(HOST) ?? '';
}

/** The node filter, status filter and time window a Logs link carries; its host is `hostFilterOf`. */
export function logsFiltersOf(query: URLSearchParams): Required<Pick<LogsLink, 'node' | 'status'>> & Pick<LogsLink, 'window'> {
  const from = Date.parse(query.get(FROM) ?? '');
  const to = Date.parse(query.get(TO) ?? '');
  return {
    node: query.get(NODE) ?? '',
    status: query.get(STATUS) ?? '',
    ...(from < to ? { window: { from, to } } : {}),
  };
}

/** The route an SLA link names, `''` for none. */
export function routeOf(query: URLSearchParams): string {
  return query.get(ROUTE) ?? '';
}
