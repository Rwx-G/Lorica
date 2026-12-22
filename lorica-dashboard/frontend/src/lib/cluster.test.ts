import { describe, it, expect } from 'vitest';
import {
  ALL_AUDIT_CHAINS,
  ALL_FOLLOWERS,
  breakGlassActive,
  fleetBadge,
  gaugePercent,
  isClustered,
  isControlPlane,
  isReadOnlyNode,
  nodeScope,
  joinCommand,
  secondsUntil,
  tokenIsLive,
  versionSkew,
  type ClusterStatus,
  type FleetEntry,
} from './cluster';

const NOW = new Date('2026-09-09T12:00:00Z');

function node(over: Partial<FleetEntry> = {}): FleetEntry {
  return {
    node_id: 'node-a',
    name: 'edge-01',
    status: 'active',
    connected: true,
    last_seen_at: '2026-09-09T11:59:50Z',
    version: '1.7.0',
    applied_config_generation: 7,
    ...over,
  };
}

function status(over: Partial<ClusterStatus> = {}): ClusterStatus {
  return {
    role: 'control_plane',
    build_version: '1.7.0',
    schema_version: 90,
    node_id: null,
    node_name: null,
    control_plane: null,
    connection_state: null,
    applied_config_generation: 7,
    applied_config_hash: 'abc',
    break_glass_until: null,
    fleet: [],
    ...over,
  };
}

describe('break-glass', () => {
  it('is recomputed from the timestamp, not trusted as a flag', () => {
    // A window that lapses while the tab is open must stop reading as
    // open without waiting for the next poll.
    const open = status({ break_glass_until: '2026-09-09T12:00:01Z' });
    const lapsed = status({ break_glass_until: '2026-09-09T11:59:59Z' });
    expect(breakGlassActive(open, NOW)).toBe(true);
    expect(breakGlassActive(lapsed, NOW)).toBe(false);
  });

  it('treats an unparseable timestamp as closed', () => {
    expect(breakGlassActive(status({ break_glass_until: 'not a date' }), NOW)).toBe(false);
  });
});

describe('read-only gating', () => {
  it('a follower is read-only unless break-glass is open', () => {
    expect(isReadOnlyNode(status({ role: 'follower' }), NOW)).toBe(true);
    expect(
      isReadOnlyNode(
        status({ role: 'follower', break_glass_until: '2026-09-09T12:30:00Z' }),
        NOW,
      ),
    ).toBe(false);
  });

  it('a control plane and a standalone node are never read-only', () => {
    expect(isReadOnlyNode(status({ role: 'control_plane' }), NOW)).toBe(false);
    expect(isReadOnlyNode(status({ role: 'standalone' }), NOW)).toBe(false);
  });

  it('an unknown role does not blank the UI', () => {
    // The server is the enforcement. Hiding every control during a
    // slow status read would be worse than briefly showing one the
    // server will refuse.
    expect(isReadOnlyNode(null, NOW)).toBe(false);
  });
});

describe('isClustered', () => {
  it('is false on a standalone install and while unknown', () => {
    expect(isClustered(status({ role: 'standalone' }))).toBe(false);
    expect(isClustered(null)).toBe(false);
  });

  it('is true on both sides of a fleet', () => {
    expect(isClustered(status({ role: 'control_plane' }))).toBe(true);
    expect(isClustered(status({ role: 'follower' }))).toBe(true);
  });
});

describe('isControlPlane', () => {
  it('is true on a control plane only', () => {
    expect(isControlPlane(status({ role: 'control_plane' }))).toBe(true);
    expect(isControlPlane(status({ role: 'follower' }))).toBe(false);
    expect(isControlPlane(status({ role: 'standalone' }))).toBe(false);
    expect(isControlPlane(null)).toBe(false);
  });
});

describe('nodeScope', () => {
  it("reads this node's own tables for the empty choice", () => {
    // Not the fan-in aggregate: this node's rows never fan in (9.6
    // AC #2), so reading it for '' is the 1.10.8 regression.
    expect(nodeScope('')).toEqual({ store: 'local' });
  });

  it('reads the fan-in store without a node for every follower', () => {
    expect(nodeScope(ALL_FOLLOWERS)).toEqual({ store: 'fan-in', node: undefined });
  });

  it("reads one follower's fan-in rows for its id", () => {
    const id = '3f2b8c1e-7a4d-4e9b-8c2f-1d6e5a4b3c2d';
    expect(nodeScope(id)).toEqual({ store: 'fan-in', node: id });
  });

  it('keeps the two aggregates apart', () => {
    // Audit's aggregate includes this node, telemetry's cannot.
    expect(ALL_AUDIT_CHAINS).not.toBe(ALL_FOLLOWERS);
  });
});

describe('fleet badge', () => {
  it('is absent on a standalone install, which hides the whole cluster UI', () => {
    expect(fleetBadge(status({ role: 'standalone' }), NOW)).toBeNull();
    expect(fleetBadge(null, NOW)).toBeNull();
  });

  it('counts connected against expected and stays calm when they match', () => {
    const s = status({ fleet: [node(), node({ node_id: 'node-b', name: 'edge-02' })] });
    expect(fleetBadge(s, NOW)).toEqual({
      tone: 'ok',
      label: 'Control plane 2/2',
      reason: null,
    });
  });

  it('excludes revoked nodes from both sides of the count', () => {
    // A revoked node is not expected to connect, so counting it would
    // leave the badge permanently warning after a deliberate removal.
    const s = status({
      fleet: [node(), node({ node_id: 'node-b', status: 'revoked', connected: false })],
    });
    expect(fleetBadge(s, NOW)?.label).toBe('Control plane 1/1');
    expect(fleetBadge(s, NOW)?.tone).toBe('ok');
  });

  it('warns and says how many nodes are missing', () => {
    const s = status({
      fleet: [node(), node({ node_id: 'node-b', connected: false })],
    });
    const badge = fleetBadge(s, NOW);
    expect(badge?.tone).toBe('warning');
    expect(badge?.reason).toBe('1 node not connected');
  });

  it('warns on a stale heartbeat even when every node is connected', () => {
    const s = status({
      fleet: [node({ last_seen_at: '2026-09-09T11:58:00Z' })],
    });
    const badge = fleetBadge(s, NOW);
    expect(badge?.tone).toBe('warning');
    expect(badge?.reason).toContain('last seen');
  });

  it('warns while break-glass is open on the control plane', () => {
    const s = status({
      fleet: [node()],
      break_glass_until: '2026-09-09T12:30:00Z',
    });
    expect(fleetBadge(s, NOW)?.reason).toBe('A break-glass window is open');
  });

  it('reports a follower as a follower, warning under break-glass', () => {
    expect(fleetBadge(status({ role: 'follower', connection_state: 'connected' }), NOW)).toEqual({
      tone: 'ok',
      label: 'Follower',
      reason: null,
    });
    const glass = status({
      role: 'follower',
      connection_state: 'connected',
      break_glass_until: '2026-09-09T12:30:00Z',
    });
    expect(fleetBadge(glass, NOW)?.tone).toBe('warning');
  });

  it('warns on a follower whose session to the control plane is down', () => {
    const badge = fleetBadge(
      status({ role: 'follower', connection_state: 'disconnected', control_plane: 'cp.internal:9444' }),
      NOW,
    );
    expect(badge?.tone).toBe('warning');
    expect(badge?.reason).toContain('Not connected to cp.internal:9444');
  });
});

describe('join command', () => {
  it('never contains the token', () => {
    // argv is readable through /proc, lands in shell history and is
    // logged verbatim by CI and config-management command modules.
    const cmd = joinCommand('cp.example.com:9444');
    expect(cmd).toContain('--token-stdin');
    expect(cmd).not.toContain('--token ');
    expect(cmd).toBe('lorica cluster join --control-plane cp.example.com:9444 --token-stdin');
  });

  it('names the enrollment listener only when it is not the derived next port', () => {
    expect(joinCommand('cp.example.com:9444', null)).not.toContain('--enrollment');
    expect(joinCommand('cp.example.com:9444', 'cp.example.com:9500')).toBe(
      'lorica cluster join --control-plane cp.example.com:9444 --enrollment cp.example.com:9500 --token-stdin',
    );
  });
});

describe('versionSkew', () => {
  it('flags another build, and not a node that never reported one', () => {
    expect(versionSkew('1.10.9', '1.11.0')).toBe(true);
    expect(versionSkew('1.11.0', '1.11.0')).toBe(false);
    expect(versionSkew('', '1.11.0')).toBe(false);
    expect(versionSkew('1.11.0', null)).toBe(false);
  });
});

describe('tokenIsLive', () => {
  const token = {
    public_id: 'p',
    state: 'unused' as const,
    created_at: '2026-09-09T11:00:00Z',
    expires_at: '2026-09-09T13:00:00Z',
    created_by: 'admin',
    bound_node_name: 'edge-01',
    bound_source_cidr: null,
    burned_at: null,
    burned_by_node_id: null,
  };
  it('is an unused token before its expiry, and nothing else', () => {
    expect(tokenIsLive(token, NOW)).toBe(true);
    expect(tokenIsLive({ ...token, expires_at: '2026-09-09T11:59:00Z' }, NOW)).toBe(false);
    expect(tokenIsLive({ ...token, state: 'burned' }, NOW)).toBe(false);
    expect(tokenIsLive({ ...token, state: 'revoked' }, NOW)).toBe(false);
  });
});

describe('secondsUntil', () => {
  it('counts down and floors at zero', () => {
    expect(secondsUntil('2026-09-09T12:01:00Z', NOW)).toBe(60);
    expect(secondsUntil('2026-09-09T11:59:00Z', NOW)).toBe(0);
  });

  it('treats an unparseable expiry as already expired', () => {
    expect(secondsUntil('nonsense', NOW)).toBe(0);
  });
});

describe('gaugePercent', () => {
  it('rounds a ratio to whole percent', () => {
    expect(gaugePercent(1, 3)).toBe(33);
    expect(gaugePercent(2, 3)).toBe(67);
  });

  it('returns null rather than 0 when the total is missing', () => {
    // A node that could not read its disk size has not got an empty
    // disk. A gauge at zero would say it has, which is the reading an
    // operator would act on at 03:00.
    expect(gaugePercent(0, 0)).toBeNull();
    expect(gaugePercent(500, 0)).toBeNull();
  });

  it('caps at 100 rather than overflowing the bar', () => {
    expect(gaugePercent(3, 2)).toBe(100);
  });

  it('rejects a negative or non-finite reading', () => {
    expect(gaugePercent(-1, 100)).toBeNull();
    expect(gaugePercent(Number.NaN, 100)).toBeNull();
    expect(gaugePercent(1, Number.NaN)).toBeNull();
  });
});
