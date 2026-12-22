/**
 * The periods the Overview charts: which intervals a range or a zoom
 * reads, and the earlier ones it is compared with. Times are in
 * milliseconds here; the API takes seconds (`apiEdges`).
 *
 * The server knows no time zone, so the bars are put on the viewer's
 * local time here: a day's bar on local midnight, across a clock change
 * included. Every offset in use is a multiple of a quarter of an hour,
 * so the steps of a quarter and under need no conversion.
 */

export const MINUTE = 60_000;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;
export const QUARTER = 15 * MINUTE;

/**
 * How long the server keeps counts by the minute (`SPANS` in
 * `lorica-api/src/traffic_history/store.rs`, held equal by the tests).
 * Past it an edge must fall on a quarter of an hour.
 */
export const MINUTES_KEPT_DAYS = 3;

/** Kept clear of that limit, so a clock a few minutes ahead on the server refuses nothing. */
const MINUTES_KEPT_MS = MINUTES_KEPT_DAYS * DAY - QUARTER;

interface RangeDefinition {
  /** The width of a bar. A two-hour or a day bar follows the local clock. */
  step: number;
  bars: number;
  /** The range in a table's title. */
  last: string;
  /** What it is compared with, in a sentence. */
  versus: string;
  /** The same, in a legend. */
  legend: string;
}

/** The ranges the filter bar offers, in its order. */
export const RANGES = {
  '1h': { step: MINUTE, bars: 60, last: 'last hour', versus: 'the same hour yesterday', legend: 'same hour yesterday' },
  '6h': { step: 5 * MINUTE, bars: 72, last: 'last 6 hours', versus: 'the same hours yesterday', legend: 'same hours yesterday' },
  '24h': { step: QUARTER, bars: 96, last: 'last 24 hours', versus: 'the 24 hours before', legend: '24 hours before' },
  '7d': { step: 2 * HOUR, bars: 84, last: 'last 7 days', versus: 'the week before', legend: 'week before' },
  '28d': { step: DAY, bars: 28, last: 'last 28 days', versus: 'the 28 days before', legend: '28 days before' },
} as const satisfies Record<string, RangeDefinition>;

export type RangeKey = keyof typeof RANGES;

export const RANGE_KEYS = Object.keys(RANGES) as RangeKey[];

export const DEFAULT_RANGE: RangeKey = '24h';

export function isRangeKey(value: string): value is RangeKey {
  return Object.hasOwn(RANGES, value);
}

/** The intervals a view reads: N edges are N - 1 bars. */
export interface Period {
  edges: number[];
  /** As many edges, over the period it is compared with. */
  earlierEdges: number[];
  step: number;
  last: string;
  versus: string;
  legend: string;
  zoomed: boolean;
}

export function periodStart(period: Period): number {
  return period.edges[0];
}

export function periodEnd(period: Period): number {
  return period.edges[period.edges.length - 1];
}

export function periodLength(period: Period): number {
  return periodEnd(period) - periodStart(period);
}

/** Whether the period reaches `now`: its last bar is then in progress. */
export function isLive(period: Period, now: number): boolean {
  return now >= periodStart(period) && now <= periodEnd(period);
}

export function floorTo(at: number, step: number): number {
  return Math.floor(at / step) * step;
}

/** The same local time `days` away, whatever the clock did in between. */
function shiftDays(at: number, days: number): number {
  const d = new Date(at);
  return new Date(d.getFullYear(), d.getMonth(), d.getDate() + days, d.getHours(), d.getMinutes()).getTime();
}

function evenEdges(first: number, step: number, bars: number): number[] {
  return Array.from({ length: bars + 1 }, (_, i) => first + i * step);
}

/**
 * `count` boundaries of the local clock, ascending, the last one the
 * first after `at`. Counted in local days or hours from one origin, so
 * the bar that holds a clock change is an hour longer or shorter and
 * the ones around it stay on the local clock.
 */
function localBoundaries(at: number, step: number, count: number): number[] {
  const d = new Date(at);
  const [year, month, date] = [d.getFullYear(), d.getMonth(), d.getDate()];
  const hours = step / HOUR;
  const slot = Math.floor(d.getHours() / hours) * hours;
  const boundary = (back: number) =>
    step === DAY
      ? new Date(year, month, date + 1 - back).getTime()
      : new Date(year, month, date, slot + hours - back * hours).getTime();
  return Array.from({ length: count }, (_, i) => boundary(count - 1 - i));
}

/** The period of `range` that ends with the bar `now` falls in. */
export function rangePeriod(range: RangeKey, now: number): Period {
  const { step, bars, last, versus, legend } = RANGES[range];
  const named = { step, last, versus, legend, zoomed: false };
  if (step >= HOUR) {
    const boundaries = localBoundaries(now - 1, step, 2 * bars + 1);
    return { ...named, edges: boundaries.slice(bars), earlierEdges: boundaries.slice(0, bars + 1) };
  }
  const end = floorTo(now - 1, step) + step;
  const edges = evenEdges(end - bars * step, step, bars);
  const back = range === '24h' ? DAY : edges[0] - shiftDays(edges[0], -1);
  return { ...named, edges, earlierEdges: edges.map((edge) => edge - back) };
}

/**
 * The period a click on the bar `[start, end)` of `from` opens, `null`
 * when the counts kept for that time are no finer than the bars already
 * on screen. A day opens whole; anything shorter opens with the bar in
 * its middle.
 */
export function zoomPeriod(from: Period, start: number, end: number, now: number): Period | null {
  const named = { last: 'zoomed', zoomed: true };
  if (from.step === DAY) {
    const edges = evenEdges(start, QUARTER, Math.round((end - start) / QUARTER));
    const back = start - shiftDays(start, -1);
    return {
      ...named,
      step: QUARTER,
      edges,
      earlierEdges: edges.map((edge) => edge - back),
      versus: 'the day before',
      legend: 'day before',
    };
  }
  const length = from.step >= HOUR ? 6 * HOUR : HOUR;
  const fine = length === HOUR ? MINUTE : 5 * MINUTE;
  const middle = Math.min((start + end) / 2 - length / 2, now - length);
  // The day before is read with the same bars, so it decides too.
  const step = shiftDays(middle, -1) > now - MINUTES_KEPT_MS ? fine : QUARTER;
  if (step >= from.step) return null;
  const edges = evenEdges(floorTo(middle, step), step, length / step);
  const back = edges[0] - shiftDays(edges[0], -1);
  return {
    ...named,
    step,
    edges,
    earlierEdges: edges.map((edge) => edge - back),
    versus: 'the same time the day before',
    legend: 'same time the day before',
  };
}

/**
 * `zoom` as the server still answers it: by the quarter of an hour once
 * the minutes of either period are no longer kept, `zoom` itself before.
 */
export function readableZoom(zoom: Period, now: number): Period {
  if (zoom.step >= QUARTER || zoom.earlierEdges[0] > now - MINUTES_KEPT_MS) return zoom;
  const edges = evenEdges(floorTo(periodStart(zoom), QUARTER), QUARTER, Math.round(periodLength(zoom) / QUARTER));
  const back = edges[0] - shiftDays(edges[0], -1);
  return { ...zoom, step: QUARTER, edges, earlierEdges: edges.map((edge) => edge - back) };
}

/** The index of the interval of `edges` that holds `at`, -1 outside them. */
export function intervalAt(edges: readonly number[], at: number): number {
  if (at < edges[0] || at >= edges[edges.length - 1]) return -1;
  return edges.findIndex((edge) => edge > at) - 1;
}

/**
 * Where the totals of the earlier period stop, so that a period in
 * progress is compared with the same elapsed part of it; `undefined`
 * once the period is over. Rounded to a quarter of an hour where the
 * server holds nothing finer, which on those ranges is under a
 * thousandth of what is compared.
 */
export function earlierUntil(period: Period, now: number): number | undefined {
  const index = intervalAt(period.edges, now);
  if (index < 0) return undefined;
  const elapsed = now - period.edges[index];
  const until = Math.min(period.earlierEdges[index] + elapsed, period.earlierEdges[index + 1]);
  const minutes = period.step < HOUR && period.earlierEdges[0] > now - MINUTES_KEPT_MS;
  return minutes ? floorTo(until, MINUTE) : Math.round(until / QUARTER) * QUARTER;
}

/** Edges as the API takes them. */
export function apiEdges(edges: readonly number[]): number[] {
  return edges.map((edge) => edge / 1000);
}

/** The width of a bar, as a chart's title says it. */
export function perStep(step: number): string {
  if (step === MINUTE) return 'per minute';
  if (step === DAY) return 'per day';
  return step >= HOUR ? `per ${step / HOUR} hours` : `per ${step / MINUTE} min`;
}

const pad = (n: number) => String(n).padStart(2, '0');

export function clockText(at: number): string {
  const d = new Date(at);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function dayText(at: number): string {
  return new Date(at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
}

/** When something happened, the day said unless it is today's. */
export function sinceText(at: number, now: number): string {
  return new Date(at).toDateString() === new Date(now).toDateString() ? clockText(at) : `${dayText(at)} ${clockText(at)}`;
}

/** One bar's time: `21 Dec`, `21:00 to 21:15`, or both when the period needs it. */
export function intervalText(period: Period, start: number, end: number, now: number): string {
  if (period.step === DAY) return dayText(start);
  const hours = `${clockText(start)} to ${clockText(end)}`;
  return periodLength(period) > DAY || start < now - DAY ? `${dayText(start)} ${hours}` : hours;
}

/** The period, as the filter bar says it: a chip for a zoom, a caption for a range. */
export function periodText(period: Period, now: number): string {
  const [start, end] = [periodStart(period), periodEnd(period)];
  if (period.zoomed && period.versus === 'the day before') return dayText(start);
  const from = periodLength(period) >= DAY - HOUR || start < now - DAY ? `${dayText(start)} ${clockText(start)}` : clockText(start);
  return `${from} to ${period.zoomed ? clockText(end) : 'now'}`;
}

const LABEL_STEPS = [
  5 * MINUTE, 10 * MINUTE, QUARTER, 20 * MINUTE, 30 * MINUTE,
  HOUR, 2 * HOUR, 3 * HOUR, 4 * HOUR, 6 * HOUR, 8 * HOUR, 12 * HOUR,
  DAY, 2 * DAY, 4 * DAY, 7 * DAY, 14 * DAY,
];

/** The bars that carry a label under the axis when `room` labels fit, by index. */
export function labelledBars(period: Period, room: number): { index: number; text: string }[] {
  const length = periodLength(period);
  const every = LABEL_STEPS.find((step) => length / step <= Math.max(1, room)) ?? LABEL_STEPS[LABEL_STEPS.length - 1];
  const long = length > DAY + HOUR;
  return period.edges.slice(0, -1).flatMap((start, index) => {
    const d = new Date(start);
    const sinceMidnight = (d.getHours() * 60 + d.getMinutes()) * MINUTE;
    // The local day's number, so the labels stay on the same days from one refresh to the next.
    const dayNumber = Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) / DAY;
    const shown = every >= DAY
      ? sinceMidnight < period.step && dayNumber % (every / DAY) === 0
      : sinceMidnight % every < period.step;
    return shown ? [{ index, text: long ? dayText(start) : clockText(start) }] : [];
  });
}
