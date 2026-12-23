// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { blocked, counts, intervals, latency, trafficHistory, trafficNode, trafficRoute, trafficView } from '../test-traffic-fixtures';
import type { TrafficHistory } from './api';
import {
  belowTarget,
  BLOCKED_BY,
  compare,
  DEFAULT_SLA_TARGET_PCT,
  deltaOf,
  headlineOf,
  latencyText,
  LATENCY_CEILING_MS,
  mainErrorRoute,
  METRICS,
  middleText,
  overAllowance,
  peakOf,
  peakTimeText,
  percentText,
  pulseOf,
  rateText,
  settledUntil,
  shareText,
  shortText,
  shownColumns,
  silentNodes,
  trafficBytesText,
  wholeText,
} from './traffic-figures';
import { rangePeriod } from './traffic-periods';

const VERSUS = 'the 24 hours before';
const EDGES = [0, 900, 1800, 2700, 3600];
const END = 3600;

const deltaText = (now: TrafficHistory, was: TrafficHistory, metric = METRICS.requests, node = '') =>
  deltaOf(metric, compare(now, was, { node, untilS: END, earlierUntilS: END, nameOf: (n) => n.name ?? 'this node' }), VERSUS);

const over = (requests: number, more = {}) => trafficHistory(EDGES, END, { total: counts(requests, more) });

describe('formatting', () => {
  it('keeps the figures short', () => {
    expect([shortText(941), shortText(9_999), shortText(62_400), shortText(518_000), shortText(3_390_000)]).toEqual(['941', '9,999', '62.4K', '518K', '3.39M']);
    expect(wholeText(12_345.4)).toBe('12,345');
    expect(percentText(0.9976)).toBe('99.76%');
    expect([rateText(0), rateText(0.0024), rateText(0.099), rateText(0.31)]).toEqual(['0.00%', '0.24%', '9.9%', '31%']);
    expect(trafficBytesText(24 * 1024 ** 3)).toBe('24.0 GB');
  });

  it('says a latency to two figures, and the ceiling of what is measured as such', () => {
    expect(latencyText(163)).toBe('160 ms');
    expect(latencyText(LATENCY_CEILING_MS)).toMatch(/30 s/);
  });

  it('shortens a long name by its middle, both ends kept', () => {
    const long = 'customer-portal-04.preproduction.eu-west.example.org';
    expect(middleText(long).length).toBeLessThan(long.length);
    expect(long.startsWith(middleText(long).split(/…|\.\.\./)[0])).toBe(true);
    expect(middleText(long).endsWith('example.org')).toBe(true);
    expect(middleText('api.example.com')).toBe('api.example.com');
  });
});

describe('the legends', () => {
  it('cover every feature the server counts a refusal for', () => {
    const { total: _total, ...parts } = blocked();
    expect(BLOCKED_BY.map(({ key }) => key).sort()).toEqual(Object.keys(parts).sort());
  });

  it('list what there is, in an order that does not follow the figures', () => {
    const shown = (waf: number, banned: number) =>
      shownColumns(METRICS.blocked, counts(100, { blocked: blocked({ waf, banned_ip: banned }) })).map((column) => column.name);
    expect(shown(1, 9)).toEqual(['WAF', 'Banned IP']);
    expect(shown(9, 1)).toEqual(shown(1, 9));
  });

  it('account for every 5xx, the codes without a column included', () => {
    const total = counts(100, { status_5xx: 10, status_502: 4, status_504: 1 });
    const sum = shownColumns(METRICS.errors, total).reduce((all, column) => all + column.value, 0);
    expect(sum).toBe(10);
  });
});

describe('deltaOf', () => {
  it('says a rise and a fall with their sign and direction', () => {
    expect(deltaText(over(1100), over(1000))).toEqual({ text: `+10% vs ${VERSUS}`, direction: 'up' });
    expect(deltaText(over(950), over(1000))).toEqual({ text: `-5.0% vs ${VERSUS}`, direction: 'down' });
  });

  it('calls a few thousandths, or a percentile within its precision, no change', () => {
    expect(deltaText(over(1004), over(1000)).text).toBe(`no clear change from ${VERSUS}`);
    const slow = over(1000, { latency: latency(120) });
    expect(deltaText(slow, over(1000), METRICS.latency).text).toBe(`no clear change from ${VERSUS}`);
  });

  it('counts in times past a tripling', () => {
    expect(deltaText(over(5800), over(1000)).text).toBe(`5.8 times ${VERSUS}`);
  });

  it('never divides by nothing', () => {
    expect(deltaText(over(10), over(0)).text).toBe(`none in ${VERSUS}`);
    expect(deltaText(over(0), over(0)).text).toBe(`none in ${VERSUS} either`);
  });

  it('compares nothing when one side was not recorded', () => {
    const none = trafficHistory(EDGES, 0);
    expect(deltaText(over(10), none).text).toBe(`nothing recorded for ${VERSUS} yet`);
    expect(deltaText(over(10), trafficHistory(EDGES, 1800)).text).toBe(`only part of ${VERSUS} was recorded`);
    expect(deltaText(trafficHistory(EDGES, 1800), over(10)).text).toBe('only part of this time was recorded');
  });

  it('leaves a silent node out of both sides, unless it is the one chosen or cannot be taken out', () => {
    const nodes = (silent: number, requests: number) => [trafficNode('local', END), trafficNode('web-03', silent, counts(requests))];
    const now = { ...over(1000), nodes: nodes(1800, 100) };
    const was = { ...over(1400), nodes: nodes(END, 500) };
    expect(silentNodes(now).map((node) => node.name)).toEqual(['web-03']);
    // 900 against 900, not 1000 against 1400.
    expect(deltaText(now, was).text).toBe(`no clear change from ${VERSUS}`);
    expect(deltaText({ ...now, total: counts(1200) }, was).text).toBe(`+22% vs ${VERSUS}, without web-03`);
    expect(deltaText(now, was, METRICS.requests, 'web-03').text).toBe(`-29% vs ${VERSUS}`);
    const slower = { ...now, total: counts(1000, { latency: latency(200) }) };
    expect(deltaText(slower, was, METRICS.latency).text).toBe(`+100% vs ${VERSUS}`);
  });
});

describe('a node that recorded one side alone', () => {
  it('is left out when it stopped before the period began, though no chart marks it', () => {
    const nodes = (until: number, requests: number) => [trafficNode('local', END), trafficNode('web-03', until, counts(requests))];
    const now = { ...over(1200), nodes: nodes(-600, 0) };
    const was = { ...over(1500), nodes: nodes(END, 500) };
    expect(silentNodes(now)).toEqual([]);
    expect(deltaText(now, was).text).toBe(`+20% vs ${VERSUS}, without web-03`);
  });

  it('is said to have come later, not counted as growth', () => {
    const joined = trafficNode('web-03', END, { ...counts(1000), recorded_from: 1800 });
    const now = { ...over(2000), nodes: [trafficNode('local', END), joined] };
    expect(deltaText(now, over(1000)).text).toBe(`web-03 recorded only part of ${VERSUS}`);
    const barely = { ...now, nodes: [now.nodes[0], { ...joined, recorded_from: 120 }] };
    expect(deltaText(barely, over(1000)).text).toBe(`+100% vs ${VERSUS}`);
  });
});

describe('silentNodes', () => {
  it('never counts a node that left the cluster', () => {
    const nodes = [trafficNode('local', END), trafficNode('gone', 1800, { removed: true, name: null })];
    expect(silentNodes(trafficHistory(EDGES, END, { nodes }))).toEqual([]);
  });

  it('allows a node the time to report', () => {
    const nodes = [trafficNode('local', END), trafficNode('late', END - 120)];
    expect(silentNodes(trafficHistory(EDGES, END, { nodes }))).toEqual([]);
  });
});

describe('targets', () => {
  it('default to the one the server gives a route', () => {
    const sla = readFileSync(new URL('../../../../lorica-config/src/models/sla.rs', import.meta.url), 'utf8');
    const config = sla.slice(sla.indexOf('impl SlaConfig'));
    expect(Number(config.match(/DEFAULT_TARGET_PCT: f64 = ([0-9.]+);/)?.[1])).toBe(DEFAULT_SLA_TARGET_PCT);
  });

  it('are met at exactly the errors they allow', () => {
    expect(overAllowance(1, 1000, 99.9)).toBe(false);
    expect(overAllowance(2, 1000, 99.9)).toBe(true);
    expect(overAllowance(0, 0, 99.9)).toBe(false);
    expect(overAllowance(1, 1000, 100)).toBe(true);
  });

  it('are not judged without a judged request', () => {
    expect(belowTarget(counts(0), 99.9)).toBe(false);
    expect(belowTarget(counts(100, { sla_judged: 100, sla_met: 98 }), 99)).toBe(true);
  });
});

describe('shareText', () => {
  it('does not round what happened down to nothing', () => {
    expect(shareText(0.0004)).toBe('0.04%');
    expect(shareText(0.0012)).toBe('0.1%');
    expect(shareText(0)).toBe('0.0%');
  });
});

describe('pulseOf', () => {
  const recent = (more: object) => over(1000, {}).recent && { ...over(1000).recent!, ...more };

  it('calls 5xx high against the target it is given', () => {
    const history = { ...over(1000), recent: recent(counts(1000, { status_5xx: 4 })) };
    expect(pulseOf(METRICS.errors, history, 99.9)).toEqual({ text: '0.40%', remark: 'high' });
    expect(pulseOf(METRICS.errors, history, 99.5)?.remark).toBeNull();
  });

  it('does not call a handful of errors high, whatever share they are', () => {
    const remark = (errors: number) =>
      pulseOf(METRICS.errors, { ...over(1000), recent: recent(counts(20, { status_5xx: errors })) }, 99.9)?.remark;
    expect(remark(2)).toBeNull();
    expect(remark(3)).toBe('high');
  });

  it('calls requests low under half of the same minutes yesterday, once there were enough', () => {
    const paced = (requests: number, yesterday: number | null) =>
      pulseOf(METRICS.requests, { ...over(1000), pace: { requests, requests_yesterday: yesterday } }, 99.9)?.remark;
    expect(paced(149, 300)).toBe('well below yesterday');
    expect(paced(150, 300)).toBeNull();
    expect(paced(0, 299)).toBeNull();
    expect(paced(0, null)).toBeNull();
  });

  it('says a rate over the seconds recorded, for a node that has just started', () => {
    const history = { ...over(1000), recording_since: END - 60, recent: recent({ ...counts(60) }) };
    expect(pulseOf(METRICS.requests, history, 99.9)?.text).toBe('1.0 per second');
  });

  it('calls the response time high against what is usual in the period', () => {
    const slow = { ...over(1000), recent: recent({ latency: latency(400) }) };
    expect(pulseOf(METRICS.latency, slow, 99.9)).toEqual({ text: '400 ms', remark: 'high' });
    expect(pulseOf(METRICS.latency, over(1000), 99.9)?.remark).toBeNull();
  });

  it('says nothing for nodes that stopped, whose last minutes are old', () => {
    const history = { ...over(1000), nodes: [trafficNode('local', END + 600)] };
    expect(pulseOf(METRICS.requests, history, 99.9)).toBeNull();
    expect(pulseOf(METRICS.requests, { ...over(1000), recent: null }, 99.9)).toBeNull();
  });
});

describe('peakOf and mainErrorRoute', () => {
  it('finds the worst error rate, not the most errors, and skips a handful of requests', () => {
    const rows = [counts(10_000, { status_5xx: 50 }), counts(100, { status_5xx: 20 }), counts(1, { status_5xx: 1 }), counts(100)];
    const peak = peakOf(METRICS.errors, intervals(EDGES, END, (i) => rows[i]));
    expect(peak?.interval.start).toBe(900);
    expect(peak?.text).toBe('20%');
    expect(peakOf(METRICS.errors, intervals(EDGES, END))).toBeNull();
  });

  it('says the day of the peak once the period has several', () => {
    const now = new Date(2026, 11, 22, 21, 7).getTime();
    const [interval] = intervals([new Date(2026, 11, 20, 14).getTime() / 1000, new Date(2026, 11, 20, 16).getTime() / 1000], END * 1e6);
    expect(peakTimeText(rangePeriod('24h', now), interval)).toBe('at 14:00');
    expect(peakTimeText(rangePeriod('7d', now), interval)).toBe('on 20 Dec at 14:00');
    expect(peakTimeText(rangePeriod('28d', now), interval)).toBe('on 20 Dec');
  });

  it('names a route only when half of enough errors are its own', () => {
    const history = (a: number, b: number, id = 'a') => ({
      ...over(1000, { status_5xx: a + b }),
      routes: [trafficRoute(id, counts(500, { status_5xx: a })), trafficRoute('b', counts(500, { status_5xx: b }))],
    });
    expect(mainErrorRoute(history(30, 10))).toEqual({ routeId: 'a', share: 0.75 });
    expect(mainErrorRoute(history(9, 1))).toBeNull();
    expect(mainErrorRoute(history(30, 10, '_unknown'))).toBeNull();
  });
});

describe('headlineOf', () => {
  it('says a rate over the time recorded, not over the whole range', () => {
    const history = trafficHistory(EDGES, 1800, { total: counts(3600) });
    expect(headlineOf(METRICS.requests, history)).toEqual({ value: '3,600', unit: '2.0 per second' });
  });

  it('has no response time to show without a timed request', () => {
    expect(headlineOf(METRICS.latency, over(0, { latency: null }))).toEqual({ value: '-', unit: 'no request was timed' });
  });
});

describe('settledUntil', () => {
  it('gives the last minutes time to arrive before they count as a gap', () => {
    const now = 10_000_000;
    const view = trafficView(rangePeriod('1h', now), now, over(1));
    expect(settledUntil(view)).toBeLessThan(now / 1000);
  });
});
