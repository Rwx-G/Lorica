import { describe, it, expect } from 'vitest';

import { ALERT_TYPES } from './adcs.generated';
import type {
  AutomationTokenResponse,
  CaptureRuleResponse,
  CertificateResponse,
  DiskUsage,
  NodeStreamBudget,
  StatusResponse,
  StreamSlaSummary,
  StreamStatus,
  SystemResponse,
} from './api';
import type { CertThresholds } from './cert-tiers';
import type { ClusterStatus, DriftEntry, ReplicationRound } from './cluster';
import {
  ATTENTION_KINDS,
  PROBLEM_ALERT_WINDOW_HOURS,
  TOKEN_EXPIRY_NOTICE_DAYS,
  backendHealth,
  certificateSources,
  needsAttention,
  routeSlaHour,
  streamSamples,
  summedStreamRates,
  type AttentionInputs,
  type AttentionKind,
} from './overview';
import { streamSlaHref } from './stream-links';
import { USAGE_CRITICAL_PERCENT } from './usage-tiers';

const NOW = Date.parse('2026-12-11T12:00:00Z');
const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
const thresholds: CertThresholds = { warningDays: 30, criticalDays: 7 };

function iso(offsetMs: number): string {
  return new Date(NOW + offsetMs).toISOString();
}

function status(overrides: Partial<StatusResponse> = {}): StatusResponse {
  return {
    routes_count: 1,
    backends_count: 4,
    backends_healthy: 4,
    backends_degraded: 0,
    backends_down: 0,
    certificates_count: 0,
    certificates_expiring_soon: 0,
    log_store: { persisting: true, cause: null },
    ...overrides,
  };
}

function disk(mount_label: string, usage_percent: number, total_bytes = 100): DiskUsage {
  return { mount_label, usage_percent, total_bytes, used_bytes: (total_bytes * usage_percent) / 100 };
}

function system(root: DiskUsage | null, data: DiskUsage | null): SystemResponse {
  return {
    host: {
      cpu_usage_percent: 5,
      cpu_count: 4,
      memory_total_bytes: 100,
      memory_used_bytes: 10,
      memory_usage_percent: 10,
      disk_root: root,
      disk_data: data,
    },
    process: { memory_bytes: 1, cpu_usage_percent: 1, process_count: 1 },
    proxy: { version: '1.11.2', uptime_seconds: 60, active_connections: 0, http_port: 80, https_port: 443, pid: 1 },
  };
}

function certificate(notAfterOffsetMs: number, source: CertificateResponse['source'] = 'acme'): CertificateResponse {
  return { id: `c${notAfterOffsetMs}`, domain: 'example.com', not_after: iso(notAfterOffsetMs), source } as CertificateResponse;
}

function streamStatus(overrides: Partial<StreamStatus> = {}): StreamStatus {
  return { id: 's1', name: 'pg', protocol: 'tcp', bind: { state: 'bound' }, nodes: null, counters: null, ...overrides };
}

function streamHour(overrides: Partial<StreamSlaSummary> = {}): StreamSlaSummary {
  return {
    stream_id: 's1',
    window: '1h',
    judged_count: 100,
    success_count: 100,
    failure_count: 0,
    sla_pct: 100,
    avg_connect_latency_ms: null,
    p50_connect_latency_ms: null,
    p95_connect_latency_ms: null,
    p99_connect_latency_ms: null,
    target_pct: 99.9,
    meets_target: true,
    ...overrides,
  };
}

function cluster(overrides: Partial<ClusterStatus> = {}): ClusterStatus {
  return {
    role: 'control_plane',
    build_version: '1.11.2',
    node_id: 'cp',
    node_name: 'cp',
    control_plane: 'cp.example.com:8444',
    connection_state: null,
    applied_config_generation: 3,
    applied_config_hash: 'h',
    break_glass_until: null,
    fleet: [],
    ...overrides,
  };
}

function driftEntry(overrides: Partial<DriftEntry> = {}): DriftEntry {
  return {
    node_id: 'n1',
    name: 'edge-02',
    status: 'active',
    connected: true,
    applied_generation: 2,
    applied_hash: 'old',
    break_glass: false,
    quarantined: false,
    since: null,
    age_s: null,
    ...overrides,
  };
}

function token(expiresOffsetMs: number, revoked_at: string | null = null): AutomationTokenResponse {
  return { public_id: 't', name: 'ci', expires_at: iso(expiresOffsetMs), revoked_at } as AutomationTokenResponse;
}

function capture(enabled: boolean, expiresOffsetMs: number): CaptureRuleResponse {
  return { id: 'cap', name: 'debug', enabled, expires_at: iso(expiresOffsetMs) } as CaptureRuleResponse;
}

const problemType = ALERT_TYPES.find((definition) => definition.tone === 'problem')!.value;
const infoType = ALERT_TYPES.find((definition) => definition.tone === 'info')!.value;

/**
 * Inputs that raise exactly one kind of line. Typed over every kind, so
 * a kind added to `ATTENTION_KINDS` does not compile here until it has
 * a case.
 */
const RAISES: Record<AttentionKind, Omit<AttentionInputs, 'now'>> = {
  backends_down: { status: status({ backends_healthy: 3, backends_down: 1 }) },
  stream_bind_failed: { streams: [streamStatus({ bind: { state: 'failed', kind: 'address_in_use', port: 5432 } })] },
  certs_expired: { certificates: [certificate(-HOUR_MS)], certThresholds: thresholds },
  certs_critical: { certificates: [certificate(2 * DAY_MS)], certThresholds: thresholds },
  route_sla_breach: {
    routeSla: [
      {
        route_id: 'r1',
        window: '1h',
        total_requests: 10,
        successful_requests: 5,
        sla_pct: 50,
        avg_latency_ms: 1,
        p50_latency_ms: 1,
        p95_latency_ms: 1,
        p99_latency_ms: 1,
        target_pct: 99.9,
        meets_target: false,
      },
    ],
  },
  stream_sla_breach: { streamSla: [streamHour({ sla_pct: 90, meets_target: false })] },
  worker_unhealthy: {
    workers: [{ worker_id: 1, pid: 10, last_heartbeat_ms: 0, last_heartbeat_ago_s: 40, healthy: false }],
  },
  disk_full: { system: system(disk('root', USAGE_CRITICAL_PERCENT), null) },
  follower_disconnected: { cluster: cluster({ role: 'follower', connection_state: 'reconnecting' }) },
  nodes_disconnected: {
    cluster: cluster({
      fleet: [{ node_id: 'n1', name: 'edge-02', status: 'active', connected: false, last_seen_at: null, version: '1.11.2', applied_config_generation: 3 }],
    }),
  },
  nodes_drifting: { drift: { current_generation: 3, current_hash: 'h', drifted: [driftEntry()], in_sync: 1, quarantined: [] } },
  nodes_quarantined: {
    drift: { current_generation: 3, current_hash: 'h', drifted: [], in_sync: 1, quarantined: ['n1'] },
  },
  replication_aborted: {
    replication: {
      current_generation: 3,
      current_hash: 'h',
      in_flight: null,
      last: { generation: 3, aborted: true } as ReplicationRound,
      policy_state_reset_by_restart: false,
    },
  },
  certs_warning: { certificates: [certificate(20 * DAY_MS)], certThresholds: thresholds },
  backends_degraded: { status: status({ backends_healthy: 3, backends_degraded: 1 }) },
  break_glass: { cluster: cluster({ role: 'follower', connection_state: 'connected', break_glass_until: iso(HOUR_MS) }) },
  capture_armed: { captures: [capture(true, HOUR_MS)] },
  load_test_running: {
    loadTest: {
      config_id: 'l',
      config_name: 'smoke',
      total_requests: 0,
      successful_requests: 0,
      failed_requests: 0,
      current_rps: 0,
      avg_latency_ms: 0,
      error_rate_pct: 0,
      elapsed_s: 1,
      active: true,
      aborted: false,
      abort_reason: null,
    },
  },
  no_alert_channel: { notifications: [{ id: 'n', channel: 'email', enabled: false, config: '{}', alert_types: [] }] },
  tokens_expiring: { tokens: [token(DAY_MS)] },
  problem_alerts: { alerts: [{ alert_type: problemType, timestamp: iso(-HOUR_MS) }] },
  stream_budget_over: { streamBudget: { nodes: [{ node_name: null, over_ceiling: true } as NodeStreamBudget] } },
  probes_not_running: {
    probes: [
      {
        id: 'p',
        route_id: 'r1',
        method: 'GET',
        path: '/',
        expected_status: 200,
        interval_s: 30,
        timeout_ms: 1000,
        enabled: true,
        running: false,
        created_at: iso(0),
        updated_at: iso(0),
      },
    ],
  },
};

describe('needsAttention', () => {
  it('says nothing when nothing was read', () => {
    expect(needsAttention({ now: NOW })).toEqual([]);
  });

  for (const kind of Object.keys(ATTENTION_KINDS) as AttentionKind[]) {
    it(`raises ${kind} alone, at its level, with a link`, () => {
      const lines = needsAttention({ now: NOW, ...RAISES[kind] });
      expect(lines.map((line) => line.kind)).toEqual([kind]);
      expect(lines[0].level).toBe(ATTENTION_KINDS[kind]);
      expect(lines[0].href).toMatch(/^#\//);
    });
  }

  it('lists every red line before any orange one', () => {
    const everything = Object.assign({ now: NOW }, ...Object.values(RAISES)) as AttentionInputs;
    const levels = needsAttention(everything).map((line) => line.level);
    expect(levels.indexOf('orange')).toBeGreaterThan(levels.lastIndexOf('red'));
  });

  it('stays quiet on a healthy reading of each input', () => {
    const lines = needsAttention({
      now: NOW,
      status: status(),
      system: system(disk('root', USAGE_CRITICAL_PERCENT - 1), null),
      workers: [{ worker_id: 1, pid: 10, last_heartbeat_ms: 0, last_heartbeat_ago_s: 1, healthy: true }],
      streams: [streamStatus()],
      streamSla: [streamHour()],
      certificates: [certificate((thresholds.warningDays + 2) * DAY_MS)],
      certThresholds: thresholds,
      cluster: cluster({ role: 'follower', connection_state: 'connected' }),
      notifications: [{ id: 'n', channel: 'slack', enabled: true, config: '{}', alert_types: [] }],
      alerts: [
        { alert_type: problemType, timestamp: iso(-(PROBLEM_ALERT_WINDOW_HOURS + 1) * HOUR_MS) },
        { alert_type: infoType, timestamp: iso(-HOUR_MS) },
      ],
      captures: [capture(true, -HOUR_MS), capture(false, HOUR_MS)],
      tokens: [token((TOKEN_EXPIRY_NOTICE_DAYS + 1) * DAY_MS), token(DAY_MS, iso(-HOUR_MS)), token(-HOUR_MS)],
    });
    expect(lines).toEqual([]);
  });

  it('reads the certificate tiers from the thresholds it is given', () => {
    const certificates = [certificate(20 * DAY_MS)];
    expect(needsAttention({ now: NOW, certificates, certThresholds: thresholds })[0].kind).toBe('certs_warning');
    const narrow = { warningDays: 10, criticalDays: 3 };
    expect(needsAttention({ now: NOW, certificates, certThresholds: narrow })).toEqual([]);
    expect(needsAttention({ now: NOW, certificates })).toEqual([]);
  });

  it('names the one failing stream and links one stream SLA breach to that stream', () => {
    const [bind] = needsAttention({ now: NOW, ...RAISES.stream_bind_failed });
    expect(bind.text).toBe('Stream pg failed to bind');
    expect(bind.detail).toContain('address_in_use');
    const [sla] = needsAttention({ now: NOW, ...RAISES.stream_sla_breach });
    expect(sla.href).toBe(streamSlaHref('s1'));
  });

  it('counts the data disk once when it is the root one', () => {
    const full = disk('root', 95);
    const [line] = needsAttention({ now: NOW, system: system(full, { ...full, mount_label: 'data' }) });
    expect(line.text).toBe('Disk almost full: root 95%');
  });

  it('leaves a node under break-glass or quarantine out of the drifting count', () => {
    const lines = needsAttention({
      now: NOW,
      drift: {
        current_generation: 3,
        current_hash: 'h',
        drifted: [driftEntry({ break_glass: true }), driftEntry({ quarantined: true })],
        in_sync: 0,
        quarantined: [],
      },
    });
    expect(lines).toEqual([]);
  });
});

describe('figures', () => {
  it('adds the backends without a verdict so the parts add up', () => {
    expect(backendHealth(status({ backends_count: 5, backends_healthy: 2, backends_degraded: 1, backends_down: 1 }))).toEqual({
      total: 5,
      healthy: 2,
      degraded: 1,
      down: 1,
      unknown: 1,
    });
  });

  it('weighs every request the same across routes and counts the breaches', () => {
    const base = RAISES.route_sla_breach.routeSla![0];
    const hour = routeSlaHour([
      { ...base, route_id: 'busy', total_requests: 1000, successful_requests: 1000, avg_latency_ms: 10, meets_target: true },
      { ...base, route_id: 'quiet', total_requests: 10, successful_requests: 0, avg_latency_ms: 1010, meets_target: false },
      { ...base, route_id: 'idle', total_requests: 0, successful_requests: 0, meets_target: false },
    ]);
    expect(hour.successPct).toBeCloseTo((1000 / 1010) * 100);
    expect(hour.avgLatencyMs).toBeCloseTo(20, 0);
    expect(hour.routes).toBe(2);
    expect(hour.breaches).toBe(1);
  });

  it('lists the certificate sources by their labels, only those present', () => {
    expect(certificateSources([certificate(DAY_MS, 'manual'), certificate(DAY_MS, 'acme'), certificate(2 * DAY_MS, 'acme')])).toBe(
      'ACME 2, Manual 1',
    );
  });

  it('turns the stream totals into rates between two readings, never a lifetime total', () => {
    const counters = (accepted: number, bytes: number) => ({
      node_name: null,
      active: 1,
      pending: 0,
      accepted_total: accepted,
      bytes_upload_total: bytes,
      bytes_download_total: bytes,
      refused: [],
      ended: [],
      datagrams_dropped: [],
    });
    const first = streamSamples([streamStatus({ counters: counters(1000, 5000) })], NOW);
    expect(summedStreamRates(new Map(), first)).toEqual({ acceptedPerS: null, bytesPerS: null });
    const second = streamSamples(
      [streamStatus({ counters: counters(1020, 6000) }), streamStatus({ id: 's2', counters: counters(9, 9) })],
      NOW + 10_000,
    );
    expect(summedStreamRates(first, second)).toEqual({ acceptedPerS: 2, bytesPerS: 200 });
    const restarted = streamSamples([streamStatus({ counters: counters(3, 10) })], NOW + 20_000);
    expect(summedStreamRates(second, restarted)).toEqual({ acceptedPerS: null, bytesPerS: null });
  });
});
