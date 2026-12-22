/**
 * The dashboard's pages as the sidebar lists them, and who is offered
 * each: one table, so a link into a page from elsewhere in the dashboard
 * is offered to exactly the sessions the sidebar offers that page to.
 *
 * @module nav
 * @author Romain G.
 * @license Apache-2.0
 */

import { derived } from 'svelte/store';

import { canWriteRole } from './auth';
import { clusterStatus, isClustered } from './cluster';
import type { IconName } from './icons';

/**
 * A sidebar entry. `cluster: true` hides it on a standalone install: an
 * operator who never clustered must not see fleet navigation. Fleet
 * entries also need an Operator, since every fleet read sits at that
 * floor. `operator: true` hides it from a Viewer: every read on that
 * page sits at the Operator floor, so a Viewer would open a page of 403s.
 */
export type NavItem =
  | { path: string; label: string; icon: IconName; cluster?: boolean; operator?: boolean }
  | { section: string; cluster?: boolean };

export const NAV_ITEMS: readonly NavItem[] = [
  { path: '/', label: 'Overview', icon: 'grid' },
  { section: 'Infrastructure' },
  { path: '/backends', label: 'Backends', icon: 'server' },
  { path: '/certificates', label: 'Certificates', icon: 'lock' },
  { path: '/routes', label: 'Routes', icon: 'route' },
  { path: '/streams', label: 'Streams', icon: 'stream' },
  { section: 'Security' },
  { path: '/security', label: 'Security', icon: 'shield' },
  { path: '/probes', label: 'Probes', icon: 'radio' },
  { section: 'Monitoring' },
  { path: '/sla', label: 'SLA', icon: 'activity' },
  { path: '/logs', label: 'Logs', icon: 'list' },
  { path: '/capture', label: 'Capture', icon: 'aperture', operator: true },
  { path: '/loadtest', label: 'Load Test', icon: 'zap' },
  { section: 'Fleet', cluster: true },
  { path: '/cluster', label: 'Cluster', icon: 'cluster', cluster: true },
  { section: 'System' },
  { path: '/system', label: 'System', icon: 'cpu' },
  { path: '/settings', label: 'Settings', icon: 'settings' },
];

/** What decides whether a session is offered an entry. */
export interface NavAccess {
  /** Whether this node is part of a fleet. */
  clustered: boolean;
  /** Whether the session's role is Operator or above, read-only mode aside. */
  writeRole: boolean;
}

/** The session's `NavAccess`, from the fleet state and the role. */
export const navAccess = derived(
  [clusterStatus, canWriteRole],
  ([cluster, writeRole]): NavAccess => ({ clustered: isClustered(cluster), writeRole }),
);

/** Whether `item` is offered to a session with `access`. */
export function navItemShown(item: NavItem, access: NavAccess): boolean {
  if (item.cluster && !(access.clustered && access.writeRole)) return false;
  return !('operator' in item && item.operator) || access.writeRole;
}

/**
 * Whether the sidebar offers the page at `path` to a session with
 * `access`: what a link into that page from another page asks before it
 * is shown. A path no entry names is offered to nobody.
 */
export function pageOffered(path: string, access: NavAccess, items: readonly NavItem[] = NAV_ITEMS): boolean {
  const item = items.find((i) => 'path' in i && i.path === path);
  return item !== undefined && navItemShown(item, access);
}
