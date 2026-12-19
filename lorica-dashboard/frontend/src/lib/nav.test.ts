import { describe, it, expect } from 'vitest';

import { NAV_ITEMS, navItemShown, pageOffered, type NavAccess, type NavItem } from './nav';

const VIEWER: NavAccess = { clustered: false, writeRole: false };
const OPERATOR: NavAccess = { clustered: false, writeRole: true };
const CLUSTERED_VIEWER: NavAccess = { clustered: true, writeRole: false };
const CLUSTERED_OPERATOR: NavAccess = { clustered: true, writeRole: true };

const ITEMS: readonly NavItem[] = [
  { path: '/open', label: 'Open', icon: 'grid' },
  { path: '/operator', label: 'Operator', icon: 'grid', operator: true },
  { section: 'Fleet', cluster: true },
  { path: '/fleet', label: 'Fleet', icon: 'cluster', cluster: true },
];

describe('nav entries', () => {
  it('offers a plain entry to every session', () => {
    for (const access of [VIEWER, OPERATOR, CLUSTERED_VIEWER, CLUSTERED_OPERATOR]) {
      expect(pageOffered('/open', access, ITEMS)).toBe(true);
    }
  });

  it('offers an operator entry to an Operator only', () => {
    expect(pageOffered('/operator', VIEWER, ITEMS)).toBe(false);
    expect(pageOffered('/operator', CLUSTERED_VIEWER, ITEMS)).toBe(false);
    expect(pageOffered('/operator', OPERATOR, ITEMS)).toBe(true);
  });

  it('offers a fleet entry and its section to an Operator of a fleet only', () => {
    const fleetSection = ITEMS[2];
    for (const access of [VIEWER, OPERATOR, CLUSTERED_VIEWER]) {
      expect(pageOffered('/fleet', access, ITEMS)).toBe(false);
      expect(navItemShown(fleetSection, access)).toBe(false);
    }
    expect(pageOffered('/fleet', CLUSTERED_OPERATOR, ITEMS)).toBe(true);
    expect(navItemShown(fleetSection, CLUSTERED_OPERATOR)).toBe(true);
  });

  it('offers no page the sidebar does not list', () => {
    expect(pageOffered('/nowhere', CLUSTERED_OPERATOR, ITEMS)).toBe(false);
  });

  it('lists each page once, so a link reads one entry', () => {
    const paths = NAV_ITEMS.flatMap((item) => ('path' in item ? [item.path] : []));
    expect(new Set(paths).size).toBe(paths.length);
  });
});
