/**
 * What the Overview is showing, as its URL carries it: a refresh of the
 * browser, a bookmark or a link brings the same view back. A default is
 * left out of the URL, and a value nobody can read falls back to it.
 */

import { DEFAULT_RANGE, isRangeKey, type RangeKey } from './traffic-periods';

export interface OverviewSelection {
  range: RangeKey;
  /** A node id of the traffic history, `''` for every node. */
  node: string;
  /** A route id of the traffic history, `''` for every route. */
  route: string;
  compare: boolean;
}

const RANGE = 'range';
const NODE = 'node';
const ROUTE = 'route';
const COMPARE = 'compare';
const COMPARE_OFF = 'off';

export function selectionOf(query: URLSearchParams): OverviewSelection {
  const range = query.get(RANGE) ?? '';
  return {
    range: isRangeKey(range) ? range : DEFAULT_RANGE,
    node: query.get(NODE) ?? '',
    route: query.get(ROUTE) ?? '',
    compare: query.get(COMPARE) !== COMPARE_OFF,
  };
}

export function selectionQuery(selection: OverviewSelection): URLSearchParams {
  const query = new URLSearchParams();
  if (selection.range !== DEFAULT_RANGE) query.set(RANGE, selection.range);
  if (selection.node) query.set(NODE, selection.node);
  if (selection.route) query.set(ROUTE, selection.route);
  if (!selection.compare) query.set(COMPARE, COMPARE_OFF);
  return query;
}
