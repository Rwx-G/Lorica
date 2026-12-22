/**
 * What the Overview says of the traffic history: the four charted
 * figures, their wording, the comparison with an earlier period, the
 * last minutes and the peak. Pure functions of the API's answers.
 */

import {
  TRAFFIC_NO_ROUTE,
  type TrafficBlocked,
  type TrafficCounts,
  type TrafficHistory,
  type TrafficInterval,
  type TrafficLatency,
  type TrafficNode,
} from './api';
import { formatBytes } from './format';
import { clockText, DAY, dayText, periodEnd, periodLength, type Period } from './traffic-periods';

// ---- Formatting ----

export function wholeText(n: number): string {
  return Math.round(n).toLocaleString('en-US');
}

/** Three figures or so: `7,971`, `23.4K`, `518K`, `1.32M`. */
export function shortText(n: number): string {
  if (n >= 999_500) return `${(n / 1e6).toFixed(n >= 1e7 ? 1 : 2)}M`;
  if (n >= 1e4) return `${(n / 1e3).toFixed(n >= 99_950 ? 0 : 1)}K`;
  return wholeText(n);
}

export function percentText(share: number, digits = 2): string {
  return `${(share * 100).toFixed(digits)}%`;
}

/** A share, with the digits its size deserves: `0.26%`, `1.0%`, `38%`. */
export function rateText(share: number): string {
  if (share >= 0.1) return percentText(share, 0);
  return percentText(share, share >= 0.01 ? 1 : 2);
}

/** A part of a whole, in a legend: a tenth of a percent, and finer under it so that what happened is not `0.0%`. */
export function shareText(share: number): string {
  return percentText(share, share > 0 && share < 0.001 ? 2 : 1);
}

export function perSecondText(perSecond: number): string {
  if (perSecond >= 100) return `${wholeText(perSecond)} per second`;
  if (perSecond > 0 && perSecond < 0.01) return 'under 0.01 per second';
  return `${perSecond.toFixed(perSecond > 0 && perSecond < 0.1 ? 2 : 1)} per second`;
}

/**
 * What the API answers for a percentile past the last bound of its
 * histogram: at least that, not exactly that (`traffic-history.md`).
 */
export const LATENCY_CEILING_MS = 30_000;

/** Two significant digits: the figure is interpolated between histogram bounds. */
export function latencyText(ms: number): string {
  if (ms >= LATENCY_CEILING_MS) return `over ${LATENCY_CEILING_MS / 1000} s`;
  if (ms < 1) return 'under 1 ms';
  const unit = 10 ** Math.max(0, Math.floor(Math.log10(ms)) - 1);
  const rounded = Math.round(ms / unit) * unit;
  return rounded >= 1000 ? `${rounded / 1000} s` : `${rounded} ms`;
}

export function trafficBytesText(bytes: number): string {
  return formatBytes(bytes, { units: 'decimal' });
}

/** Cut in its middle, which keeps both ends of a long host name readable. */
export function middleText(text: string): string {
  return text.length > 32 ? `${text.slice(0, 17)}…${text.slice(-13)}` : text;
}

function share(part: number, whole: number): number {
  return whole > 0 ? part / whole : 0;
}

// ---- The four figures ----

export type MetricId = 'requests' | 'errors' | 'latency' | 'blocked';

/** One column of a chart's table, one line of its tooltip. */
export interface MetricColumn {
  name: string;
  value: (counts: TrafficCounts) => number;
  text: (value: number) => string;
}

export interface MetricLine extends MetricColumn {
  name: Percentile;
  color: string;
}

type Percentile = 'p50' | 'p95' | 'p99';

export interface Metric {
  id: MetricId;
  title: string;
  /** The theme token of its bars, or of its main line. */
  color: string;
  /** Drawn as lines, lowest first; absent for bars. */
  lines?: MetricLine[];
  /** The figure compared and read out; `null` where there is none to read. */
  amount: (counts: TrafficCounts) => number | null;
  text: (value: number) => string;
  /** The breakdown of the amount. */
  columns: MetricColumn[];
}

const count = (name: string, value: (counts: TrafficCounts) => number): MetricColumn => ({ name, value, text: wholeText });

const percentile = (name: Percentile): MetricLine => ({
  name,
  color: `--chart-${name}`,
  value: (counts) => counts.latency?.[`${name}_ms` satisfies keyof TrafficLatency] ?? 0,
  text: latencyText,
});

const LATENCY_LINES = [percentile('p50'), percentile('p95'), percentile('p99')];

/** The features that refuse, in the order of the legend. */
export const BLOCKED_BY: readonly { key: Exclude<keyof TrafficBlocked, 'total'>; name: string }[] = [
  { key: 'waf', name: 'WAF' },
  { key: 'rate_limit', name: 'Rate limit' },
  { key: 'banned_ip', name: 'Banned IP' },
  { key: 'ip_list', name: 'IP list' },
  { key: 'ai_crawler', name: 'AI crawlers' },
  { key: 'country', name: 'Country' },
  { key: 'slow_request', name: 'Slow requests' },
];

export const METRICS: Record<MetricId, Metric> = {
  requests: {
    id: 'requests',
    title: 'Requests',
    color: '--chart-requests',
    amount: (counts) => counts.requests,
    text: wholeText,
    columns: [
      count('2xx', (c) => c.status_2xx),
      count('3xx', (c) => c.status_3xx),
      count('4xx', (c) => c.status_4xx),
      count('5xx', (c) => c.status_5xx),
    ],
  },
  errors: {
    id: 'errors',
    title: '5xx errors',
    color: '--chart-errors',
    amount: (counts) => counts.status_5xx,
    text: wholeText,
    columns: [
      { name: 'of requests', value: (c) => share(c.status_5xx, c.requests), text: rateText },
      count('502', (c) => c.status_502),
      count('504', (c) => c.status_504),
      count('503', (c) => c.status_503),
      count('500', (c) => c.status_500),
      count('other 5xx', (c) => Math.max(0, c.status_5xx - c.status_500 - c.status_502 - c.status_503 - c.status_504)),
    ],
  },
  latency: {
    id: 'latency',
    title: 'Response time',
    color: '--chart-p95',
    lines: LATENCY_LINES,
    amount: (counts) => counts.latency?.p95_ms ?? null,
    text: latencyText,
    columns: LATENCY_LINES,
  },
  blocked: {
    id: 'blocked',
    title: 'Blocked by security',
    color: '--chart-blocked',
    amount: (counts) => counts.blocked.total,
    text: wholeText,
    columns: BLOCKED_BY.map(({ key, name }) => count(name, (c) => c.blocked[key])),
  },
};

/** The breakdown's non-zero parts, in an order that does not move from one refresh to the next. */
export function shownColumns(metric: Metric, counts: TrafficCounts): { name: string; value: number; text: string }[] {
  return metric.columns
    .filter((column) => column.name !== 'of requests')
    .map((column) => ({ name: column.name, value: column.value(counts), text: shortText(column.value(counts)) }))
    .filter((column) => column.value > 0);
}

// ---- What was recorded ----

/** One reading of the history: what was asked, when, and the answers. */
export interface TrafficView {
  period: Period;
  /** When it was read, in milliseconds. */
  now: number;
  /** The chosen node and route, `''` for all. */
  node: string;
  route: string;
  history: TrafficHistory;
  /** The period it is compared with; `null` when nothing is compared. */
  earlier: TrafficHistory | null;
  /** Where the totals of the earlier period stop, in Unix seconds. */
  earlierUntilS: number;
}

export function isRecorded(interval: TrafficInterval): boolean {
  return interval.recorded_minutes > 0;
}

/** Seconds of the period something was recorded for: what a rate is over. */
export function recordedSeconds(intervals: readonly TrafficInterval[]): number {
  return intervals.reduce((sum, interval) => sum + interval.recorded_minutes * 60, 0);
}

/** How long a node may lag the newest one before it counts as silent; the server's own margin (`LATE_S`). */
const LATE_S = 3 * 60;

function newestRecorded(history: TrafficHistory): number {
  return Math.max(0, ...history.nodes.map((node) => node.recorded_until ?? 0));
}

/**
 * Up to when, in Unix seconds, an interval without a minute is a gap:
 * past it the minutes may still be on their way.
 */
export function settledUntil(view: TrafficView): number {
  return view.now / 1000 - LATE_S;
}

/**
 * The nodes that stopped reporting before the end of the period, inside
 * it or before it began. Judged against the newest node rather than the
 * viewer's clock, which may be off.
 */
function stoppedNodes(history: TrafficHistory): TrafficNode[] {
  const newest = newestRecorded(history);
  const last = history.intervals[history.intervals.length - 1]?.end ?? 0;
  return history.nodes.filter(
    ({ removed, recorded_until: until }) => !removed && until !== null && newest - until > LATE_S && until < last,
  );
}

/** The nodes that stopped reporting inside the period, which a chart can mark. */
export function silentNodes(history: TrafficHistory): TrafficNode[] {
  const first = history.intervals[0]?.start ?? 0;
  return stoppedNodes(history).filter((node) => (node.recorded_until ?? 0) > first);
}

// ---- The comparison ----

/** The current totals beside the earlier ones, over the same nodes. */
export interface Comparison {
  current: TrafficCounts;
  earlier: TrafficCounts;
  /** The counts on each side of the nodes that stopped reporting, taken out of what can be added up. */
  leftOut: { name: string; current: TrafficCounts; earlier: TrafficCounts | null }[];
  /** The nodes that recorded too little of the earlier period to be compared. */
  joined: string[];
  /** The share of the elapsed part each side has minutes for. */
  currentCoverage: number;
  earlierCoverage: number;
}

/** The share of `[first, until)` that `intervals` were recorded for. */
function coverage(intervals: readonly TrafficInterval[], until: number): number {
  let recorded = 0;
  let elapsed = 0;
  for (const interval of intervals) {
    const minutes = (Math.min(interval.end, until) - interval.start) / 60;
    if (minutes <= 0) break;
    elapsed += minutes;
    recorded += Math.min(interval.recorded_minutes, minutes);
  }
  return share(recorded, elapsed);
}

/** Under this share of the elapsed time, two totals are not over the same thing. */
const COMPARABLE_COVERAGE = 0.9;

/**
 * `node` is the chosen one, `''` for all: only then can the others hide
 * one that stopped or came later. `untilS` and `earlierUntilS` are where
 * each period stops.
 */
export function compare(
  history: TrafficHistory,
  earlier: TrafficHistory,
  scope: { node: string; untilS: number; earlierUntilS: number; nameOf: (node: TrafficNode) => string },
): Comparison {
  const all = scope.node === '';
  const stopped = all ? stoppedNodes(history) : [];
  const leftOut = stopped
    .map((node) => ({
      name: scope.nameOf(node),
      current: node,
      earlier: earlier.nodes.find((other) => other.node_id === node.node_id) ?? null,
    }))
    .filter((node) => node.current.requests + (node.earlier?.requests ?? 0) > 0);
  const start = earlier.intervals[0]?.start ?? 0;
  const latest = start + (1 - COMPARABLE_COVERAGE) * (scope.earlierUntilS - start);
  const joined = (all ? history.nodes : [])
    .filter((node) => !node.removed && !stopped.includes(node) && node.requests > 0 && (node.recorded_from ?? 0) > latest)
    .map(scope.nameOf);
  return {
    current: history.total,
    earlier: earlier.total,
    leftOut,
    joined,
    currentCoverage: coverage(history.intervals, scope.untilS),
    earlierCoverage: coverage(earlier.intervals, scope.earlierUntilS),
  };
}

/** The comparison a view makes, `null` when it makes none. */
export function comparisonOf(view: TrafficView, nameOf: (node: TrafficNode) => string): Comparison | null {
  if (!view.earlier) return null;
  return compare(view.history, view.earlier, {
    node: view.node,
    untilS: Math.min(view.now, periodEnd(view.period)) / 1000,
    earlierUntilS: view.earlierUntilS,
    nameOf,
  });
}

/** Why the two periods cannot be compared, `null` when they can. */
export function notComparable(comparison: Comparison, versus: string): string | null {
  if (comparison.earlierCoverage === 0) return `nothing recorded for ${versus} yet`;
  if (comparison.earlierCoverage < COMPARABLE_COVERAGE) return `only part of ${versus} was recorded`;
  if (comparison.currentCoverage < COMPARABLE_COVERAGE) return 'only part of this time was recorded';
  if (comparison.joined.length > 0) return `${someNodes(comparison.joined)} recorded only part of ${versus}`;
  return null;
}

const someNodes = (names: readonly string[]) => (names.length === 1 ? names[0] : `${names.length} nodes`);

/** How far a figure moves before it is called a change: percentiles are estimates. */
const NOTABLE = { count: 0.005, latency: 0.25 };

export interface Delta {
  text: string;
  direction: 'up' | 'down' | null;
}

/** How the figure compares with the earlier period, in the words under it. */
export function deltaOf(metric: Metric, comparison: Comparison, versus: string): Delta {
  const plain = (text: string): Delta => ({ text, direction: null });
  const why = notComparable(comparison, versus);
  if (why !== null) return plain(why);
  // Percentiles cannot be taken out of one another, so a node that stopped stays in the response time.
  const leftOut = metric.lines ? [] : comparison.leftOut;
  const without = (total: TrafficCounts, side: 'current' | 'earlier') => {
    const whole = metric.amount(total);
    return whole === null
      ? null
      : whole - leftOut.reduce((sum, node) => sum + (node[side] ? (metric.amount(node[side]) ?? 0) : 0), 0);
  };
  const now = without(comparison.current, 'current');
  const was = without(comparison.earlier, 'earlier');
  if (now === null) return plain('');
  if (was === null) return plain(`none in ${versus}`);
  if (was <= 0) return plain(now <= 0 ? `none in ${versus} either` : `none in ${versus}`);
  const change = (now - was) / was;
  if (Math.abs(change) < (metric.lines ? NOTABLE.latency : NOTABLE.count)) return plain(`no clear change from ${versus}`);
  const names = leftOut.map((node) => node.name);
  const suffix = names.length === 0 ? '' : `, without ${someNodes(names)}`;
  if (change >= 2) {
    const times = now / was;
    return plain(`${times < 9.95 ? times.toFixed(1) : wholeText(times)} times ${versus}${suffix}`);
  }
  const size = `${change > 0 ? '+' : '-'}${Math.abs(change * 100).toFixed(Math.abs(change) < 0.0995 ? 1 : 0)}%`;
  return { text: `${size} vs ${versus}${suffix}`, direction: change > 0 ? 'up' : 'down' };
}

// ---- Targets ----

/**
 * The SLA target of a route nobody set one for, in percent:
 * `SlaConfig::DEFAULT_TARGET_PCT` in `lorica-config/src/models/sla.rs`,
 * which no answer of the API carries. The tests hold the two equal.
 */
export const DEFAULT_SLA_TARGET_PCT = 99.9;

/** Whether `errors` of `requests` are more than the target leaves room for. */
export function overAllowance(errors: number, requests: number, targetPct: number): boolean {
  // The subtraction is rounded: 100 - 99.9 is not 0.1 in floating point.
  const allowancePct = Number((100 - targetPct).toFixed(6));
  return requests > 0 && errors * 100 > allowancePct * requests;
}

/** Whether the SLA counts of a period miss the target; never without a judged request. */
export function belowTarget(counts: TrafficCounts, targetPct: number): boolean {
  return counts.sla_judged > 0 && overAllowance(counts.sla_judged - counts.sla_met, counts.sla_judged, targetPct);
}

// ---- The last minutes and the peak ----

/** What the last minutes say, a total over a long range hiding it. */
export interface Pulse {
  text: string;
  /** What is wrong with it, in words; `null` when nothing is. */
  remark: 'high' | 'well below yesterday' | null;
}

/** Fewer errors than this in the last minutes are an accident, whatever share of a quiet route they make. */
const HIGH_ERRORS_MIN = 3;

/** Under this many requests a quarter of an hour the day before, half of it is chance. */
const PACE_REQUESTS_MIN = 300;

function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

/**
 * `null` when the chosen nodes have no recent minute: `recent` is then
 * the last minutes before they stopped, not the last five.
 */
export function pulseOf(metric: Metric, history: TrafficHistory, targetPct: number): Pulse | null {
  const { recent, pace } = history;
  if (!recent || newestRecorded(history) - recent.end > LATE_S) return null;
  switch (metric.id) {
    case 'requests': {
      const seconds = recent.end - Math.max(recent.start, history.recording_since ?? 0);
      if (seconds <= 0) return null;
      const yesterday = pace?.requests_yesterday ?? 0;
      const low = pace !== null && yesterday >= PACE_REQUESTS_MIN && pace.requests < yesterday / 2;
      return { text: perSecondText(recent.requests / seconds), remark: low ? 'well below yesterday' : null };
    }
    case 'errors':
      if (recent.requests === 0) return { text: 'no request', remark: null };
      return {
        text: rateText(share(recent.status_5xx, recent.requests)),
        remark: recent.status_5xx >= HIGH_ERRORS_MIN && overAllowance(recent.status_5xx, recent.requests, targetPct) ? 'high' : null,
      };
    case 'latency': {
      if (!recent.latency) return null;
      const p95 = recent.latency.p95_ms;
      const usual = median(history.intervals.flatMap((interval) => (interval.latency ? [interval.latency.p95_ms] : [])));
      const whole = history.total.latency?.p95_ms;
      const high = usual !== null && whole !== undefined && p95 > 1.5 * usual && p95 > 1.3 * whole;
      return { text: latencyText(p95), remark: high ? 'high' : null };
    }
    case 'blocked':
      return { text: `${wholeText(recent.blocked.total)} blocked`, remark: null };
  }
}

/** Fewer requests than this in an interval make its error rate an accident. */
const PEAK_REQUESTS_MIN = 6;

/** The worst interval: the highest amount, or the highest 5xx rate. */
export function peakOf(metric: Metric, intervals: readonly TrafficInterval[]): { interval: TrafficInterval; text: string } | null {
  const errors = metric.id === 'errors';
  const height = (interval: TrafficInterval): number => {
    if (!errors) return metric.amount(interval) ?? 0;
    return interval.requests >= PEAK_REQUESTS_MIN ? share(interval.status_5xx, interval.requests) : 0;
  };
  let top: TrafficInterval | null = null;
  for (const interval of intervals) if (height(interval) > (top ? height(top) : 0)) top = interval;
  if (!top) return null;
  return { interval: top, text: errors ? rateText(height(top)) : metric.id === 'latency' ? latencyText(height(top)) : shortText(height(top)) };
}

/** `at 15:15`, `on 21 Dec`, or both once the period is longer than a day. */
export function peakTimeText(period: Period, interval: TrafficInterval): string {
  const at = interval.start * 1000;
  if (period.step === DAY) return `on ${dayText(at)}`;
  return `${periodLength(period) > DAY ? `on ${dayText(at)} ` : ''}at ${clockText(at)}`;
}

/** Under this many errors no route stands out. */
const MAIN_ROUTE_ERRORS_MIN = 20;

/** The route at least half of the errors come from, when there is one. */
export function mainErrorRoute(history: TrafficHistory): { routeId: string; share: number } | null {
  const errors = history.total.status_5xx;
  if (errors < MAIN_ROUTE_ERRORS_MIN || history.routes.length === 0) return null;
  const top = history.routes.reduce((most, route) => (route.status_5xx > most.status_5xx ? route : most));
  const part = share(top.status_5xx, errors);
  return part >= 0.5 && top.route_id !== TRAFFIC_NO_ROUTE ? { routeId: top.route_id, share: part } : null;
}

/** The headline figure and its unit. */
export function headlineOf(metric: Metric, history: TrafficHistory): { value: string; unit: string } {
  const { total } = history;
  const ofRequests = (part: number) => `${rateText(share(part, total.requests))} of requests`;
  switch (metric.id) {
    case 'requests': {
      const seconds = recordedSeconds(history.intervals);
      return { value: shortText(total.requests), unit: seconds > 0 ? perSecondText(total.requests / seconds) : '' };
    }
    case 'errors':
      return { value: shortText(total.status_5xx), unit: ofRequests(total.status_5xx) };
    case 'latency':
      return total.latency
        ? { value: latencyText(total.latency.p95_ms), unit: '95% of requests are faster' }
        : { value: '-', unit: 'no request was timed' };
    case 'blocked':
      return { value: shortText(total.blocked.total), unit: ofRequests(total.blocked.total) };
  }
}
