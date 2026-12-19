import { describe, it, expect } from 'vitest';

import { hostFilterOf, routeHostFilter, routeLogsHref, routeOf, routeSlaHref } from './route-links';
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

  it('reads no filter from a plain link', () => {
    expect(hostFilterOf(opened('/logs').query)).toBe('');
    expect(routeOf(opened('/sla').query)).toBe('');
  });
});
