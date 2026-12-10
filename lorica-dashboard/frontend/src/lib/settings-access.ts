/**
 * Who may change what on the Settings page, and where a setting lives.
 */

import { derived, writable } from 'svelte/store';

import { auth, type AuthState } from './auth';
import { clusterStatus, isReadOnlyNode, type ClusterStatus } from './cluster';

type WriteFloor = 'super_admin' | 'operator';

function readOnlyReason(a: AuthState, cluster: ClusterStatus | null, floor: WriteFloor): string | null {
  if (a.status !== 'authenticated') return 'Read-only: you are not signed in.';
  if (isReadOnlyNode(cluster)) {
    return "Read-only: this node is a follower. Its fleet-wide settings come from the control plane; its node-local ones are this node's own and are changed here only inside a break-glass window.";
  }
  if (floor === 'super_admin' && a.role !== 'super_admin') {
    return 'Read-only: only a super admin can change these settings.';
  }
  if (floor === 'operator' && a.role === 'viewer') {
    return 'Read-only: only an operator or a super admin can change these.';
  }
  return null;
}

/**
 * Why the settings document is read-only for this session, or null when
 * it is writable. Null exactly when `isSuperAdmin` holds: the settings
 * PUT is SuperAdmin, and a follower refuses it outside break-glass.
 */
export const settingsReadOnlyReason = derived([auth, clusterStatus], ([a, cluster]) =>
  readOnlyReason(a, cluster, 'super_admin'),
);

/** The same, for the writes an Operator may make (`canWrite`). */
export const operatorReadOnlyReason = derived([auth, clusterStatus], ([a, cluster]) =>
  readOnlyReason(a, cluster, 'operator'),
);

/**
 * The settings fields that are node-local (never replicated), as the
 * settings schema publishes them in `node_local_fields`. Null until the
 * schema is read, and then no field is labelled either way: the list is
 * the server's, never one the dashboard would guess.
 */
export const nodeLocalSettings = writable<readonly string[] | null>(null);
