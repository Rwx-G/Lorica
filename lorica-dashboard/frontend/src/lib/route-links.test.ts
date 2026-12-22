import { describe, it, expect } from 'vitest';

import { hostFilterOf, logsFiltersOf, logsHref, routeHostFilter, routeLogsHref, routeOf, routeSlaHref } from './route-links';
import { splitHash } from './router';
import { logsViewOf, streamOf } from './stream-links';

/** What the page a link opens reads from it, through the router's own split. */
function opened(href: string) {
  return splitHash(href.replace(/^#/, ''));
}

describe('route links', () => {
  it('opens the Logs page on the HTTP table filtered on the route host', () => {
    const { path, query } = opened(routeLogsHref('shop.example.com'));
    expect(path).toBe('/logs');
    expect(logsViewOf(query)).toBe('http');
    expect(hostFilterOf(query)).toBe('shop.example.com');
    expect(streamOf(query)).toBe('');
  });

  it('filters a wildcard route on the suffix every name it covers contains', () => {
    expect(routeHostFilter('*.example.com')).toBe('.example.com');
    expect('api.example.com').toContain(routeHostFilter('*.example.com'));
    expect(hostFilterOf(opened(routeLogsHref('*.example.com')).query)).toBe('.example.com');
  });

  it('opens the SLA page with the route selected, whatever its id holds', () => {
    for (const id of ['route-1', 'a&b=c d']) {
      const { path, query } = opened(routeSlaHref(id));
      expect(path).toBe('/sla');
      expect(routeOf(query)).toBe(id);
      expect(streamOf(query)).toBe('');
    }
  });

  it('opens the Logs page on a host, a node, a class of status and a stretch of time', () => {
    const window = { from: Date.parse('2026-12-22T20:00:00Z'), to: Date.parse('2026-12-22T20:15:00Z') };
    const { path, query } = opened(logsHref({ hostname: '*.example.com', node: 'n&1', status: '5xx', window }));
    expect(path).toBe('/logs');
    expect(logsViewOf(query)).toBe('http');
    expect(hostFilterOf(query)).toBe('.example.com');
    expect(logsFiltersOf(query)).toEqual({ node: 'n&1', status: '5xx', window });
  });

  it('leaves out of a Logs link what was not asked, and ignores half a window', () => {
    expect(logsHref({})).toBe('#/logs');
    expect(logsHref({ hostname: 'shop.example.com' })).toBe(routeLogsHref('shop.example.com'));
    for (const query of ['', 'from=2026-12-22T20:00:00Z', 'from=x&to=y', 'from=2026-12-22T21:00:00Z&to=2026-12-22T20:00:00Z']) {
      expect(logsFiltersOf(new URLSearchParams(query))).toEqual({ node: '', status: '' });
    }
  });

  it('reads no filter from a plain link', () => {
    expect(hostFilterOf(opened('/logs').query)).toBe('');
    expect(routeOf(opened('/sla').query)).toBe('');
  });
});
