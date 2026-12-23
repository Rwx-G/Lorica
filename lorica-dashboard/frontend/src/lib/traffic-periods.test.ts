// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  apiEdges,
  clockText,
  DAY,
  dayText,
  DEFAULT_RANGE,
  earlierUntil,
  floorTo,
  HOUR,
  intervalAt,
  intervalText,
  isLive,
  isRangeKey,
  labelledBars,
  MINUTE,
  MINUTES_KEPT_DAYS,
  periodText,
  perStep,
  QUARTER,
  RANGE_KEYS,
  rangePeriod,
  readableZoom,
  RANGES,
  sinceText,
  zoomPeriod,
  type Period,
} from './traffic-periods';

// A zone whose clock changes: the bars are on the viewer's local time.
beforeAll(() => {
  vi.stubEnv('TZ', 'Europe/Paris');
});

afterAll(() => {
  vi.unstubAllEnvs();
});

const local = (...parts: [number, number, number, number?, number?]) => {
  const [year, month, day, hour = 0, minute = 0] = parts;
  return new Date(year, month - 1, day, hour, minute).getTime();
};

/** A winter evening with no clock change within reach. */
const NOW = () => local(2026, 12, 22, 21, 7) + 23_000;

const widths = (edges: readonly number[]) => edges.slice(1).map((edge, i) => edge - edges[i]);

/** What the server refuses (docs/architecture/traffic-history.md). */
function expectServable(edges: readonly number[], until: number | undefined, now: number) {
  const old = edges[0] < now - MINUTES_KEPT_DAYS * DAY;
  const unit = old ? QUARTER : MINUTE;
  for (const at of [...edges, ...(until === undefined ? [] : [until])]) expect(at % unit).toBe(0);
  expect(widths(edges).every((width) => width > 0)).toBe(true);
  if (until !== undefined) {
    expect(until).toBeGreaterThanOrEqual(edges[0]);
    expect(until).toBeLessThanOrEqual(edges[edges.length - 1]);
  }
}

describe('the server keeps minutes', () => {
  it('for as long as this file believes', () => {
    const store = readFileSync(new URL('../../../../lorica-api/src/traffic_history/store.rs', import.meta.url), 'utf8');
    const kept = store.match(/SPANS[^=]*=\s*\[\s*Span\s*\{\s*seconds:\s*60,\s*kept:\s*(\d+) \* DAY/);
    expect(Number(kept?.[1])).toBe(MINUTES_KEPT_DAYS);
  });
});

describe('rangePeriod', () => {
  it('ends with the bar in progress and has the bars its range declares', () => {
    for (const key of RANGE_KEYS) {
      const period = rangePeriod(key, NOW());
      expect(period.edges).toHaveLength(RANGES[key].bars + 1);
      expect(period.earlierEdges).toHaveLength(period.edges.length);
      expect(isLive(period, NOW())).toBe(true);
      expect(intervalAt(period.edges, NOW())).toBe(RANGES[key].bars - 1);
    }
  });

  it('gives a bar that starts now its place only once it holds something', () => {
    const sharp = local(2026, 12, 22, 21, 0);
    expect(rangePeriod('24h', sharp).edges.at(-1)).toBe(sharp);
    expect(rangePeriod('24h', sharp + 1).edges.at(-1)).toBe(sharp + QUARTER);
  });

  it('puts every bar on the local clock', () => {
    const hours = rangePeriod('7d', NOW()).edges.map((edge) => new Date(edge));
    expect(hours.every((d) => d.getHours() % 2 === 0 && d.getMinutes() === 0)).toBe(true);
    const days = rangePeriod('28d', NOW()).edges.map((edge) => new Date(edge));
    expect(days.every((d) => d.getHours() === 0 && d.getMinutes() === 0)).toBe(true);
    expect(days.at(-1)?.getTime()).toBe(local(2026, 12, 23));
  });

  it('compares the short ranges with the same hours yesterday, the others with the period just before', () => {
    for (const key of ['1h', '6h', '24h'] as const) {
      const period = rangePeriod(key, NOW());
      expect(period.edges.map((edge, i) => edge - period.earlierEdges[i]).every((back) => back === DAY)).toBe(true);
    }
    for (const key of ['7d', '28d'] as const) {
      const period = rangePeriod(key, NOW());
      expect(period.earlierEdges.at(-1)).toBe(period.edges[0]);
    }
  });

  it('keeps day bars on local midnight across both clock changes', () => {
    // Clocks went back on 25 October 2026 and forward on 29 March 2026.
    for (const [now, day, hours] of [
      [local(2026, 11, 5, 10), local(2026, 10, 25), 25],
      [local(2026, 4, 5, 10), local(2026, 3, 29), 23],
    ]) {
      const { edges, earlierEdges } = rangePeriod('28d', now);
      const all = [...earlierEdges, ...edges.slice(1)];
      expect(all.every((edge) => new Date(edge).getHours() === 0)).toBe(true);
      expect(edges[edges.indexOf(day) + 1] - day).toBe(hours * HOUR);
      expect(new Set(widths(all))).toEqual(new Set([DAY, hours * HOUR]));
    }
  });

  it('keeps two-hour bars ascending and on the local clock across both clock changes', () => {
    for (const now of [local(2026, 10, 27, 10), local(2026, 3, 31, 10)]) {
      const { edges, earlierEdges } = rangePeriod('7d', now);
      expect(widths(edges).every((width) => width >= HOUR && width <= 3 * HOUR)).toBe(true);
      expect(earlierEdges.at(-1)).toBe(edges[0]);
      const midnights = edges.filter((edge) => new Date(edge).getHours() === 0);
      expect(midnights).toHaveLength(7);
    }
  });

  it('compares the hour of the day after a clock change with the same local hour', () => {
    const { edges, earlierEdges } = rangePeriod('1h', local(2026, 10, 25, 21, 7));
    expect(edges[0] - earlierEdges[0]).toBe(25 * HOUR);
    expect(clockText(earlierEdges[0])).toBe(clockText(edges[0]));
  });

  it('asks nothing the server refuses, at any minute of a day', () => {
    for (let now = local(2026, 12, 22) + 1_234; now < local(2026, 12, 23); now += 7 * MINUTE) {
      for (const key of RANGE_KEYS) {
        const period = rangePeriod(key, now);
        expectServable(period.edges, undefined, now);
        expectServable(period.earlierEdges, earlierUntil(period, now), now);
      }
    }
  });
});

describe('earlierUntil', () => {
  it('stops the earlier period at the same elapsed part, to the minute where minutes are kept', () => {
    expect(earlierUntil(rangePeriod('1h', NOW()), NOW())).toBe(local(2026, 12, 21, 21, 7));
    expect(earlierUntil(rangePeriod('24h', NOW()), NOW())).toBe(local(2026, 12, 21, 21, 7));
  });

  it('rounds to a quarter of an hour where they are not', () => {
    expect(earlierUntil(rangePeriod('7d', NOW()), NOW())).toBe(local(2026, 12, 15, 21, 0));
    expect(earlierUntil(rangePeriod('28d', NOW()), NOW() + MINUTE)).toBe(local(2026, 11, 24, 21, 15));
  });

  it('stays inside a bar an hour shorter than its counterpart', () => {
    // 29 March has 23 hours: at 23:50 on the bar 28 days later, the elapsed part is longer than it.
    const now = local(2026, 4, 26, 23, 50);
    const period = rangePeriod('28d', now);
    const until = earlierUntil(period, now);
    expect(until).toBe(local(2026, 3, 30));
    expectServable(period.earlierEdges, until, now);
  });

  it('is none once the period is over', () => {
    const past = zoomPeriod(rangePeriod('24h', NOW()), local(2026, 12, 22, 9), local(2026, 12, 22, 9, 15), NOW());
    expect(past && earlierUntil(past, NOW())).toBeUndefined();
  });
});

describe('zoomPeriod', () => {
  const zoomLast = (from: Period, back: number, now = NOW()) => {
    const index = intervalAt(from.edges, now) - back;
    return zoomPeriod(from, from.edges[index], from.edges[index + 1], now);
  };

  it('opens an hour of minutes around a recent bar', () => {
    const zoom = zoomLast(rangePeriod('24h', NOW()), 40);
    expect(zoom?.step).toBe(MINUTE);
    expect(zoom?.edges).toHaveLength(61);
    expect(zoom?.versus).toBe('the same time the day before');
    expect(zoom && zoom.edges[0] - zoom.earlierEdges[0]).toBe(DAY);
  });

  it('does not run past now', () => {
    const zoom = zoomLast(rangePeriod('24h', NOW()), 0);
    expect(zoom?.edges.at(-1)).toBe(floorTo(NOW(), MINUTE));
  });

  it('falls back to quarters of an hour past the minutes kept', () => {
    expect(zoomLast(rangePeriod('7d', NOW()), 2)?.step).toBe(5 * MINUTE);
    const old = zoomLast(rangePeriod('7d', NOW()), 60);
    expect(old?.step).toBe(QUARTER);
    expect(old?.edges).toHaveLength(25);
  });

  it('goes on in quarters of an hour once its minutes are gone', () => {
    const zoom = zoomLast(rangePeriod('7d', NOW()), 2)!;
    expect(readableZoom(zoom, NOW())).toBe(zoom);
    const later = NOW() + 2 * DAY + 12 * HOUR;
    const kept = readableZoom(zoom, later);
    expect(kept.step).toBe(QUARTER);
    for (const edges of [kept.edges, kept.earlierEdges]) {
      expect(edges).toHaveLength(25);
      expect(edges.every((edge) => edge % QUARTER === 0)).toBe(true);
    }
    expect(Math.abs(kept.edges[0] - zoom.edges[0])).toBeLessThan(QUARTER);
    expect(readableZoom(kept, later)).toBe(kept);
  });

  it('opens a whole local day, the day of a clock change included', () => {
    const now = local(2026, 11, 5, 10);
    const zoom = zoomPeriod(rangePeriod('28d', now), local(2026, 10, 25), local(2026, 10, 26), now);
    expect(zoom?.edges[0]).toBe(local(2026, 10, 25));
    expect(zoom?.edges.at(-1)).toBe(local(2026, 10, 26));
    expect(zoom?.edges).toHaveLength(25 * 4 + 1);
    expect(zoom?.versus).toBe('the day before');
  });

  it('offers nothing where the counts are no finer than the bars', () => {
    expect(zoomLast(rangePeriod('1h', NOW()), 3)).toBeNull();
    const quarters = zoomLast(rangePeriod('7d', NOW()), 60);
    expect(quarters && zoomPeriod(quarters, quarters.edges[4], quarters.edges[5], NOW())).toBeNull();
  });

  it('asks nothing the server refuses, from any bar of any range', () => {
    for (const key of RANGE_KEYS) {
      const from = rangePeriod(key, NOW());
      for (let i = 0; i < from.edges.length - 1; i++) {
        const zoom = zoomPeriod(from, from.edges[i], from.edges[i + 1], NOW());
        if (!zoom) continue;
        expectServable(zoom.edges, undefined, NOW());
        expectServable(zoom.earlierEdges, earlierUntil(zoom, NOW()), NOW());
      }
    }
  });
});

describe('the words for times', () => {
  it('sends whole seconds', () => {
    expect(apiEdges([60_000, 120_000])).toEqual([60, 120]);
  });

  it('names the width of a bar', () => {
    expect(RANGE_KEYS.map((key) => perStep(RANGES[key].step))).toEqual(['per minute', 'per 5 min', 'per 15 min', 'per 2 hours', 'per day']);
  });

  it('says the day of a time only when it is not today', () => {
    expect(sinceText(local(2026, 12, 22, 9, 5), NOW())).toBe('09:05');
    expect(sinceText(local(2026, 12, 21, 9, 5), NOW())).toBe('21 Dec 09:05');
    expect(dayText(local(2026, 12, 1))).toBe('1 Dec');
  });

  it('says a bar by its hours, with its day once the range is longer than one', () => {
    const [start, end] = [local(2026, 12, 22, 9), local(2026, 12, 22, 9, 15)];
    expect(intervalText(rangePeriod('24h', NOW()), start, end, NOW())).toBe('09:00 to 09:15');
    expect(intervalText(rangePeriod('7d', NOW()), start, local(2026, 12, 22, 11), NOW())).toBe('22 Dec 09:00 to 11:00');
    expect(intervalText(rangePeriod('28d', NOW()), local(2026, 12, 22), local(2026, 12, 23), NOW())).toBe('22 Dec');
  });

  it('says the period in the filter bar', () => {
    expect(periodText(rangePeriod('1h', NOW()), NOW())).toBe('20:08 to now');
    expect(periodText(rangePeriod('24h', NOW()), NOW())).toBe('21 Dec 21:15 to now');
    const day = zoomPeriod(rangePeriod('28d', NOW()), local(2026, 12, 3), local(2026, 12, 4), NOW());
    expect(day && periodText(day, NOW())).toBe('3 Dec');
  });

  it('labels bars on round local times that stay put from one refresh to the next', () => {
    const texts = (now: number) => labelledBars(rangePeriod('24h', now), 6).map((label) => label.text);
    expect(texts(NOW())).toEqual(['00:00', '04:00', '08:00', '12:00', '16:00', '20:00']);
    expect(texts(NOW() + QUARTER)).toEqual(texts(NOW()));
    const days = labelledBars(rangePeriod('28d', NOW()), 7);
    expect(days.length).toBeGreaterThan(3);
    expect(days.length).toBeLessThanOrEqual(7);
  });

  it('knows its own ranges only', () => {
    expect(isRangeKey(DEFAULT_RANGE)).toBe(true);
    expect(isRangeKey('toString')).toBe(false);
  });
});
