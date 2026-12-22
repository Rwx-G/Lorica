import { describe, expect, it } from 'vitest';
import { counts, intervals, latency } from '../test-traffic-fixtures';
import { axisLabels, axisTop, barPath, gapsOf, gridLines, intervalUnder, linePath, plotOf, spreadLabels, tickText } from './traffic-chart';
import { METRICS } from './traffic-figures';
import { apiEdges, rangePeriod } from './traffic-periods';

const NOW = new Date(2026, 11, 22, 21, 7).getTime();
const period = rangePeriod('24h', NOW);
const edges = apiEdges(period.edges);
const plotWith = (rows: ReturnType<typeof intervals>, metric = METRICS.requests) => plotOf(metric, period, rows, [], 640);

describe('axisTop', () => {
  it('covers the highest value with four round steps', () => {
    for (const max of [1, 3, 5, 7, 9, 42, 99, 133, 7_792, 60_900, 3_400_000]) {
      const top = axisTop(max);
      expect(top).toBeGreaterThanOrEqual(max);
      expect(top).toBeLessThanOrEqual(Math.max(4, max * 2));
      // Every other line carries a label, a whole number of requests.
      expect(Number.isInteger(top / 2)).toBe(true);
    }
  });

  it('has a height for nothing at all', () => {
    expect(axisTop(0)).toBe(4);
  });
});

describe('plotOf', () => {
  it('keeps the errors of a calm day low: the axis reaches 1% of the traffic', () => {
    const rows = intervals(edges, NOW / 1000, () => counts(10_000, { status_5xx: 1 }));
    expect(plotWith(rows, METRICS.errors).axisTop).toBeGreaterThanOrEqual(100);
  });

  it('leaves room for the earlier period', () => {
    const earlier = intervals(edges, NOW / 1000, () => counts(5000));
    expect(plotOf(METRICS.requests, period, intervals(edges, NOW / 1000), earlier, 640).axisTop).toBeGreaterThanOrEqual(5000);
  });

  it('places a time inside its bar and finds the bar again', () => {
    const plot = plotWith(intervals(edges, NOW / 1000));
    for (const index of [0, 41, 95]) {
      const x = plot.at((period.edges[index] + period.edges[index + 1]) / 2);
      expect(x).toBeCloseTo(plot.x(index) + plot.bar / 2);
      expect(intervalUnder(plot, x, 96)).toBe(index);
    }
    expect(intervalUnder(plot, -50, 96)).toBe(0);
    expect(intervalUnder(plot, 9_999, 96)).toBe(95);
  });
});

describe('the paths', () => {
  const plot = plotWith(intervals(edges, NOW / 1000));

  it('draw no bar for zero, and a visible one for a single request', () => {
    expect(barPath(plot, 0, 0)).toBeNull();
    expect(barPath({ ...plot, axisTop: 1e6, y: () => plot.base - 0.001 }, 0, 1)).not.toBeNull();
  });

  it('break the line where nothing was read, and keep a lone point visible', () => {
    const path = linePath(plot, [1, 2, null, 3, null]);
    expect(path.match(/M/g)).toHaveLength(2);
    expect(path.match(/L/g)).toHaveLength(1);
    expect(path.match(/h0\.1/g)).toHaveLength(1);
  });

  it('gather the unrecorded intervals into gaps, up to what may still arrive', () => {
    const rows = intervals([0, 60, 120, 180, 240, 300], 300);
    for (const i of [1, 2, 4]) rows[i].recorded_minutes = 0;
    expect(gapsOf(rows, 300)).toEqual([{ from: 1, to: 3 }, { from: 4, to: 5 }]);
    expect(gapsOf(rows, 240)).toEqual([{ from: 1, to: 3 }]);
  });
});

describe('the labels', () => {
  it('name every other grid line in the unit of the figure', () => {
    const rows = intervals(edges, NOW / 1000, () => counts(100, { latency: latency(700) }));
    const labels = gridLines(METRICS.latency, plotWith(rows, METRICS.latency)).map((line) => line.label);
    expect(labels.filter((label) => label !== null)).toHaveLength(3);
    expect(labels.at(-1)).toMatch(/ s$/);
    expect(tickText(METRICS.requests, 40_000, 80_000)).toBe('40K');
    expect(tickText(METRICS.requests, 4_000, 8_000)).toBe('4,000');
  });

  it('keep clear of "now" and of the edges, on a narrow chart too', () => {
    for (const width of [150, 320, 640]) {
      const plot = plotOf(METRICS.requests, period, intervals(edges, NOW / 1000), [], width);
      const nowX = plot.at(NOW);
      for (const label of axisLabels(period, plot, nowX)) {
        expect(nowX - label.x).toBeGreaterThanOrEqual(48);
        expect(label.x).toBeGreaterThan(plot.left);
      }
    }
  });

  it('are moved apart when lines end close together', () => {
    const placed = spreadLabels([100, 98, 20], 150);
    expect(Math.abs(placed[0] - placed[1])).toBeGreaterThanOrEqual(12);
    expect(placed[2]).toBe(20);
  });
});
