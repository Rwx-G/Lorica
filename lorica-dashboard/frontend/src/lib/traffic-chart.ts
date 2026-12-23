/**
 * The geometry of the Overview's charts: where a time, a value and an
 * interval fall, and the SVG paths through them. Values in, coordinates
 * out, so the drawing is tested without rendering it.
 */

import type { TrafficInterval } from './api';
import { isRecorded, type Metric } from './traffic-figures';
import { labelledBars, DAY, type Period } from './traffic-periods';

const HEIGHT = 176;
const TOP = 10;
const BOTTOM = 22;
const LEFT = 46;
/** Lines are named at their right end; bars need no room there. */
const RIGHT = { lines: 34, bars: 6 };

const GRID_LINES = 4;

/** The top of an axis over `max`: four round steps, whole numbers for small counts. */
export function axisTop(max: number): number {
  if (max <= 0) return GRID_LINES;
  const magnitude = 10 ** Math.floor(Math.log10(max / GRID_LINES));
  // Every other line is labelled, so a step of 1.25 would label 2.5 requests.
  const steps = [1, 1.25, 1.5, 2, 2.5, 3, 4, 5, 6, 7.5, 10].filter((step) => magnitude !== 1 || step !== 1.25);
  const round = steps.find((step) => step * magnitude * GRID_LINES >= max) ?? 10;
  return Math.max(round * magnitude, max < GRID_LINES ? 1 : 0) * GRID_LINES;
}

export function tickText(metric: Metric, value: number, top: number): string {
  if (metric.lines) return top >= 1000 ? `${Number((value / 1000).toFixed(2))} s` : `${value} ms`;
  if (top >= 1e6 && value) return `${value / 1e6}M`;
  if (top >= 1e4 && value) return `${value / 1e3}K`;
  return value.toLocaleString('en-US');
}

/** The value an interval reaches on the axis: the highest line, or its bar. */
function reach(metric: Metric, interval: TrafficInterval): number {
  if (!isRecorded(interval)) return 0;
  return metric.lines ? metric.lines[metric.lines.length - 1].value(interval) : (metric.amount(interval) ?? 0);
}

export interface Plot {
  width: number;
  height: number;
  left: number;
  right: number;
  top: number;
  /** The y of the axis. */
  base: number;
  axisTop: number;
  bar: number;
  x: (index: number) => number;
  y: (value: number) => number;
  /** A time, in milliseconds. */
  at: (time: number) => number;
}

/** `earlier` is empty when nothing is compared. */
export function plotOf(
  metric: Metric,
  period: Period,
  intervals: readonly TrafficInterval[],
  earlier: readonly TrafficInterval[],
  width: number,
): Plot {
  const right = width - (metric.lines ? RIGHT.lines : RIGHT.bars);
  const base = HEIGHT - BOTTOM;
  const bar = (right - LEFT) / Math.max(1, intervals.length);
  // Errors never fill the axis on their own: it tops out at 1% of the
  // busiest interval or more, so that a calm day looks calm.
  const floor = metric.id === 'errors' ? Math.max(0, ...intervals.map((i) => i.requests)) * 0.01 : 0;
  const top = axisTop(
    Math.max(
      floor,
      ...intervals.map((interval) => reach(metric, interval)),
      ...earlier.map((interval) => (isRecorded(interval) ? (metric.amount(interval) ?? 0) : 0)),
    ),
  );
  const x = (index: number) => LEFT + index * bar;
  return {
    width,
    height: HEIGHT,
    left: LEFT,
    right,
    top: TOP,
    base,
    axisTop: top,
    bar,
    x,
    y: (value) => base - (Math.min(value, top) / top) * (base - TOP),
    // Bar by bar: the day of a clock change is an hour longer or shorter than the others.
    at: (time) => {
      const index = period.edges.findIndex((edge) => edge > time) - 1;
      if (index < 0) return time < period.edges[0] ? LEFT : right;
      const [start, end] = [period.edges[index], period.edges[index + 1]];
      return x(index) + ((time - start) / (end - start)) * bar;
    },
  };
}

const at = (x: number, y: number) => `${x.toFixed(1)} ${y.toFixed(1)}`;

/** A bar with rounded tops, `null` for nothing to draw. */
export function barPath(plot: Plot, index: number, value: number): string | null {
  if (value <= 0) return null;
  const width = Math.min(24, Math.max(1, plot.bar - (plot.bar > 5 ? 2 : plot.bar > 2.5 ? 1 : 0.5)));
  const left = plot.x(index) + (plot.bar - width) / 2;
  const top = Math.min(plot.y(value), plot.base - 1.5);
  const round = Math.min(3, width / 2, plot.base - top);
  return (
    `M${at(left, plot.base)}V${(top + round).toFixed(1)}Q${at(left, top)} ${at(left + round, top)}` +
    `H${(left + width - round).toFixed(1)}Q${at(left + width, top)} ${at(left + width, top + round)}V${plot.base.toFixed(1)}Z`
  );
}

/**
 * The line through the values, broken where there is none. A lone point
 * between two breaks gets a hair of length, which round caps draw as a dot.
 */
export function linePath(plot: Plot, values: readonly (number | null)[]): string {
  let path = '';
  values.forEach((value, index) => {
    if (value === null) return;
    const x = plot.x(index) + plot.bar / 2;
    const started = index > 0 && values[index - 1] !== null;
    path += `${started ? 'L' : 'M'}${at(x, plot.y(value))}`;
    if (!started && (values[index + 1] ?? null) === null) path += 'h0.1';
  });
  return path;
}

/** The runs of intervals nothing was recorded for, before `until` (Unix seconds). */
export function gapsOf(intervals: readonly TrafficInterval[], until: number): { from: number; to: number }[] {
  const gaps: { from: number; to: number }[] = [];
  intervals.forEach((interval, index) => {
    if (isRecorded(interval) || interval.start >= until) return;
    const last = gaps[gaps.length - 1];
    if (last && last.to === index) last.to = index + 1;
    else gaps.push({ from: index, to: index + 1 });
  });
  return gaps;
}

export function gridLines(metric: Metric, plot: Plot): { y: number; label: string | null }[] {
  return Array.from({ length: GRID_LINES + 1 }, (_, k) => {
    const value = (plot.axisTop / GRID_LINES) * k;
    return { y: Math.round(plot.y(value)) + 0.5, label: k % 2 === 0 ? tickText(metric, value, plot.axisTop) : null };
  });
}

/** The labels under the axis; those that would touch an edge or `now` are left out. */
export function axisLabels(period: Period, plot: Plot, nowX: number | null): { x: number; text: string }[] {
  const room = Math.max(3, Math.floor((plot.right - plot.left) / 72));
  return labelledBars(period, room)
    .map(({ index, text }) => ({ x: plot.x(index) + (period.step === DAY ? plot.bar / 2 : 0), text }))
    .filter(({ x }) => x >= plot.left + 14 && x <= plot.right - 14 && (nowX === null || nowX - x >= 48));
}

/** Label heights moved apart, in the order given, so that none covers another. */
export function spreadLabels(heights: readonly number[], lowest: number, gap = 12): number[] {
  const order = heights.map((_, index) => index).sort((a, b) => heights[b] - heights[a]);
  const placed = [...heights];
  let limit = lowest;
  for (const index of order) {
    placed[index] = Math.min(heights[index], limit);
    limit = placed[index] - gap;
  }
  return placed;
}

/** The interval under a horizontal position given in the plot's own units. */
export function intervalUnder(plot: Plot, x: number, count: number): number {
  return Math.max(0, Math.min(count - 1, Math.floor((x - plot.left) / plot.bar)));
}
