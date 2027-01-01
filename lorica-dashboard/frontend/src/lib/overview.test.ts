import { describe, it, expect } from 'vitest';

import { ALERT_TYPES } from './adcs.generated';
import type {
  AutomationTokenResponse,
  BackendResponse,
  BackendHealthCounts,
  BlocklistStatus,
  CaptureRuleResponse,
  CertificateResponse,
  ChannelDeliveries,
  DiskUsage,
  NodeStreamBudget,
  NotificationDeliveries,
  PendingDnsChallenge,
  ProbeConfigResponse,
  SecuritySummary,
  SecurityWindowCounts,
  StatusResponse,
  StreamSlaSummary,
  StreamStatus,
  SystemResponse,
} from './api';
import { certificateHref } from './cert-links';
import type { ClusterStatus, DriftEntry, ReplicationRound } from './cluster';
import {
  ATTENTION_KINDS,
  BLOCKLIST_STALE_INTERVALS,
  DNS_CHALLENGE_URGENT_SHARE,
  GEO_DATABASE_STALE_DAYS,
  PROBLEM_ALERT_WINDOW_HOURS,
  TOKEN_EXPIRY_NOTICE_DAYS,
  backendHealth,
  backendHealthDetail,
  backendUseDetail,
  blocklistTrouble,
  certificateSources,
  certificateTiers,
  durationText,
  expiryText,
  needsAttention,
  probeText,
  securityWindowLabel,
  routeSlaHour,
  streamSamples,
  summedStreamRates,
  troubledBackends,
  type AttentionInputs,
  type AttentionKind,
} from './overview';
import { splitHash } from './router';
import { sinceText } from './traffic-periods';
import { settingsSectionHref, settingsSectionOf, type SettingsSection } from './settings-sections';
import { routeSlaHref } from './route-links';
import { streamSlaHref } from './stream-links';
import { USAGE_CRITICAL_PERCENT } from './usage-tiers';

const NOW = Date.parse('2026-12-11T12:00:00Z');
const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

function iso(offsetMs: number): string {
  return new Date(NOW + offsetMs).toISOString();
}

function healthCounts(overrides: Partial<BackendHealthCounts> = {}): BackendHealthCounts {
  return { total: 0, healthy: 0, degraded: 0, down: 0, unknown: 0, draining: 0, ...overrides };
}

function status(overrides: Partial<StatusResponse> = {}): StatusResponse {
  return {
    routes_count: 1,
    backends_count: 4,
    backends_healthy: 4,
    backends_degraded: 0,
    backends_down: 0,
    backends_unknown: 0,
    backends_draining: 0,
    backends_by_use: {
      routes: healthCounts({ total: 4, healthy: 4 }),
      streams: healthCounts(),
      both: healthCounts(),
      unused: healthCounts(),
    },
    certificates_count: 0,
    certificates_expired: 0,
    certificates_critical: 0,
    certificates_warning: 0,
    certificates_expiring_soon: 0,
    cert_warning_days: 30,
    cert_critical_days: 7,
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
    schema_version: 90,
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

function probe(overrides: Partial<ProbeConfigResponse> = {}): ProbeConfigResponse {
  return {
    id: 'p',
    route_id: 'r1',
    method: 'GET',
    path: '/',
    expected_status: 200,
    interval_s: 30,
    timeout_ms: 1000,
    enabled: true,
    running: true,
    created_at: iso(0),
    updated_at: iso(0),
    ...overrides,
  };
}

function failedRun(error: string | null = 'connection refused') {
  return { executed_at: iso(-HOUR_MS), success: false, status_code: 0, latency_ms: 5, error };
}

/** An order created `ageMs` ago that the server keeps `lifeMs`. */
function dnsOrder(ageMs: number, lifeMs = 10 * 60_000): PendingDnsChallenge {
  return {
    domain: 'example.com',
    domains: ['example.com'],
    record_names: ['_acme-challenge.example.com'],
    staging: false,
    certificate_id: null,
    created_at: iso(-ageMs),
    expires_at: iso(lifeMs - ageMs),
  };
}

function channelDeliveries(overrides: Partial<ChannelDeliveries> = {}): ChannelDeliveries {
  return {
    id: 'n1',
    channel: 'webhook',
    enabled: true,
    last_success_at: null,
    last_failure_at: null,
    last_failure_class: null,
    failures_in_window: 0,
    ...overrides,
  };
}

function deliveries(channels: ChannelDeliveries[]): NotificationDeliveries {
  return { since: iso(-2 * DAY_MS), window_seconds: 86_400, channels };
}

const failingChannel = channelDeliveries({
  last_failure_at: iso(-HOUR_MS),
  last_failure_class: 'timeout',
  failures_in_window: 3,
});

function windowCounts(overrides: Partial<SecurityWindowCounts> = {}): SecurityWindowCounts {
  return {
    covered_seconds: 3600,
    bot_challenges_shown: 0,
    bot_challenges_solved: 0,
    bot_challenges_failed: 0,
    ai_crawlers_denied: 0,
    ai_crawlers_spoofed: 0,
    geoip_blocked_requests: 0,
    geoip_refused_stream_connections: 0,
    ...overrides,
  };
}

function security(overrides: Partial<SecuritySummary> = {}): SecuritySummary {
  return {
    last_hour: windowCounts(),
    last_24h: windowCounts({ covered_seconds: 86_400 }),
    flood_defence: { threshold_rps: 0, proxy_rps: null, active: null },
    geoip_database: null,
    asn_database: null,
    ...overrides,
  };
}

const BLOCKLIST_REFRESH_INTERVAL_S = 6 * 3600;

function blocklist(lastRefreshedAt: string | null): BlocklistStatus {
  return {
    enabled: true,
    ip_count: 1000,
    excluded_count: 0,
    source: 'https://lists.example.com/ipv4.txt',
    source_plaintext: false,
    sources: [
      {
        url: 'https://lists.example.com/ipv4.txt',
        plaintext: false,
        ip_count: 1000,
        excluded_count: 0,
        last_refreshed_at: lastRefreshedAt,
        last_error: null,
      },
    ],
    default_source: 'https://lists.example.com/ipv4.txt',
    refresh_interval_s: BLOCKLIST_REFRESH_INTERVAL_S,
    last_error: null,
    last_refreshed_at: lastRefreshedAt,
  };
}

const BLOCKLIST_STALE_MS = BLOCKLIST_STALE_INTERVALS * BLOCKLIST_REFRESH_INTERVAL_S * 1000;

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
  certs_expired: { status: status({ certificates_count: 1, certificates_expired: 1 }) },
  certs_critical: { status: status({ certificates_count: 1, certificates_critical: 1 }) },
  renewal_failed: {
    certificates: [
      {
        ...certificate(60 * DAY_MS),
        last_renewal: { attempted_at: iso(-HOUR_MS), outcome: 'failed', error_class: 'rate_limited' },
      },
    ],
  },
  dns_challenge_expiring: { pendingDns: [dnsOrder(9 * 60_000)] },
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
  flood_defence_active: { security: security({ flood_defence: { threshold_rps: 500, proxy_rps: 900, active: true } }) },
  probes_failing: { probes: [probe({ last_result: failedRun() })] },
  worker_unhealthy: {
    workers: [{ worker_id: 1, pid: 10, last_heartbeat_ms: 0, last_heartbeat_ago_s: 40, healthy: false }],
  },
  disk_full: { system: system(disk('root', USAGE_CRITICAL_PERCENT), null) },
  alert_delivery_down: { deliveries: deliveries([failingChannel, channelDeliveries({ enabled: false })]) },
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
  certs_warning: { status: status({ certificates_count: 1, certificates_warning: 1 }) },
  dns_challenge_pending: { pendingDns: [dnsOrder(60_000)] },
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
  no_alert_channel: { deliveries: deliveries([channelDeliveries({ enabled: false })]) },
  alert_delivery_failing: {
    deliveries: deliveries([failingChannel, channelDeliveries({ id: 'n2', last_success_at: iso(-60_000) })]),
  },
  tokens_expiring: { tokens: [token(DAY_MS)] },
  problem_alerts: { alerts: [{ alert_type: problemType, timestamp: iso(-HOUR_MS), acknowledged: false }] },
  stream_budget_over: { streamBudget: { nodes: [{ node_name: null, over_ceiling: true } as NodeStreamBudget] } },
  probes_not_running: { probes: [probe({ running: false })] },
  geo_database_stale: {
    security: security({
      geoip_database: { loaded_at: iso(-HOUR_MS), built_at: iso(-(GEO_DATABASE_STALE_DAYS + 1) * DAY_MS), node_count: 10 },
    }),
  },
  blocklist_stale: { blocklist: blocklist(iso(-BLOCKLIST_STALE_MS - HOUR_MS)) },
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

  it('opens the Settings section a line is about, never the bare page', () => {
    for (const kind of Object.keys(ATTENTION_KINDS) as AttentionKind[]) {
      const [line] = needsAttention({ now: NOW, ...RAISES[kind] });
      const { path, query } = splitHash(line.href.replace(/^#/, ''));
      if (path === '/settings') expect(settingsSectionOf(query), kind).not.toBeNull();
    }
  });

  it('sends each Settings line to the section that holds its cause', () => {
    const sections: Partial<Record<AttentionKind, SettingsSection>> = {
      problem_alerts: 'history',
      no_alert_channel: 'notifications',
      alert_delivery_failing: 'notifications',
      alert_delivery_down: 'notifications',
      tokens_expiring: 'automation_tokens',
      flood_defence_active: 'global',
      geo_database_stale: 'network',
    };
    for (const [kind, section] of Object.entries(sections) as [AttentionKind, SettingsSection][]) {
      const [line] = needsAttention({ now: NOW, ...RAISES[kind] });
      expect(line.href, kind).toBe(settingsSectionHref(section));
    }
  });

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
      certificates: [certificate(90 * DAY_MS)],
      cluster: cluster({ role: 'follower', connection_state: 'connected' }),
      alerts: [
        { alert_type: problemType, timestamp: iso(-(PROBLEM_ALERT_WINDOW_HOURS + 1) * HOUR_MS), acknowledged: false },
        { alert_type: problemType, timestamp: iso(-HOUR_MS), acknowledged: true },
        { alert_type: infoType, timestamp: iso(-HOUR_MS), acknowledged: false },
      ],
      captures: [capture(true, -HOUR_MS), capture(false, HOUR_MS)],
      tokens: [token((TOKEN_EXPIRY_NOTICE_DAYS + 1) * DAY_MS), token(DAY_MS, iso(-HOUR_MS)), token(-HOUR_MS)],
      probes: [
        probe({ last_result: { ...failedRun(), success: true, status_code: 200, error: null } }),
        probe({ id: 'off', enabled: false, running: false, last_result: failedRun() }),
      ],
      deliveries: deliveries([
        channelDeliveries({ last_success_at: iso(-HOUR_MS) }),
        channelDeliveries({ id: 'off', enabled: false, last_failure_at: iso(-HOUR_MS), failures_in_window: 2 }),
      ]),
      security: security({
        flood_defence: { threshold_rps: 500, proxy_rps: 100, active: false },
        geoip_database: { loaded_at: iso(-HOUR_MS), built_at: iso(-(GEO_DATABASE_STALE_DAYS - 1) * DAY_MS), node_count: 1 },
        asn_database: { loaded_at: iso(-HOUR_MS), built_at: null, node_count: 1 },
      }),
      blocklist: blocklist(iso(-BLOCKLIST_STALE_MS + HOUR_MS)),
    });
    expect(lines).toEqual([]);
  });

  it('turns a manual DNS-01 order red in the last share of its life, read from its own times', () => {
    const life = 30 * 60_000;
    const justInside = life * (1 - DNS_CHALLENGE_URGENT_SHARE) + 60_000;
    expect(needsAttention({ now: NOW, pendingDns: [dnsOrder(justInside, life)] }).map((l) => l.kind)).toEqual([
      'dns_challenge_expiring',
    ]);
    expect(needsAttention({ now: NOW, pendingDns: [dnsOrder(justInside - 2 * 60_000, life)] }).map((l) => l.kind)).toEqual([
      'dns_challenge_pending',
    ]);
  });

  it('links one failed renewal to its certificate and names the cause', () => {
    const [line] = needsAttention({ now: NOW, ...RAISES.renewal_failed });
    const cert = RAISES.renewal_failed.certificates![0];
    expect(line.href).toBe(certificateHref(cert.id));
    expect(line.text).toBe(`Renewal of ${cert.domain} failed (rate_limited)`);
    const two = needsAttention({ now: NOW, certificates: [cert, { ...cert, id: 'c2', domain: 'app.example.com' }] });
    expect(two[0].text).toBe('2 certificate renewals failed');
    expect(two[0].href).toBe('#/certificates');
  });

  it('keeps a channel that delivered after its failure out of the red line', () => {
    const recovered = { ...failingChannel, last_success_at: iso(-60_000) };
    expect(needsAttention({ now: NOW, deliveries: deliveries([recovered]) }).map((l) => l.kind)).toEqual([
      'alert_delivery_failing',
    ]);
  });

  it('names the probe and why its newest run failed', () => {
    const [line] = needsAttention({
      now: NOW,
      probes: [probe({ path: '/health', last_result: { ...failedRun(null), status_code: 503 } })],
    });
    expect(line.detail).toBe('GET /health: status 503, expected 200');
  });

  it('reads the certificate tiers and their thresholds from the status, never from the list', () => {
    const counted = status({ certificates_count: 2, certificates_critical: 2, cert_critical_days: 3 });
    expect(needsAttention({ now: NOW, status: counted }).map((line) => line.text)).toEqual([
      '2 certificates expiring within 3 days',
    ]);
    expect(needsAttention({ now: NOW, certificates: [certificate(-HOUR_MS)] })).toEqual([]);
    expect(certificateTiers(counted).thresholds).toEqual({ warningDays: counted.cert_warning_days, criticalDays: 3 });
  });

  it('names the one failing stream and links one stream SLA breach to that stream', () => {
    const [bind] = needsAttention({ now: NOW, ...RAISES.stream_bind_failed });
    expect(bind.text).toBe('Stream pg failed to bind');
    expect(bind.detail).toContain('address_in_use');
    const [sla] = needsAttention({ now: NOW, ...RAISES.stream_sla_breach });
    expect(sla.href).toBe(streamSlaHref('s1'));
  });

  it('links one route SLA breach to that route, and several to the SLA page', () => {
    const [one] = needsAttention({ now: NOW, ...RAISES.route_sla_breach });
    expect(one.href).toBe(routeSlaHref('r1'));
    const base = RAISES.route_sla_breach.routeSla![0];
    const [two] = needsAttention({ now: NOW, routeSla: [base, { ...base, route_id: 'r2' }] });
    expect(two.text).toBe('2 routes below the SLA target over the last hour');
    expect(two.href).toBe('#/sla');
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
  it('reads the backends without a verdict and the draining ones from the status', () => {
    const health = backendHealth(
      status({
        backends_count: 5,
        backends_healthy: 2,
        backends_degraded: 1,
        backends_down: 1,
        backends_unknown: 1,
        backends_draining: 2,
      }),
    );
    expect(health).toEqual({ total: 5, healthy: 2, degraded: 1, down: 1, unknown: 1, draining: 2 });
    expect(backendHealthDetail(health)).toBe('1 down, 1 degraded, 1 unknown, 2 draining');
  });

  it('splits the backends by use only once a stream uses one', () => {
    expect(backendUseDetail(status().backends_by_use)).toBe('');
    expect(
      backendUseDetail({
        routes: healthCounts({ total: 4, healthy: 3, down: 1 }),
        streams: healthCounts({ total: 2, unknown: 2 }),
        both: healthCounts(),
        unused: healthCounts({ total: 1, unknown: 1 }),
      }),
    ).toBe('routes 3/4, streams 0/2 healthy');
  });

  it('says how long in the largest whole unit', () => {
    expect(durationText(30_000)).toBe('1 minute');
    expect(durationText(90 * 60_000)).toBe('90 minutes');
    expect(durationText(5 * HOUR_MS)).toBe('5 hours');
    expect(durationText(3 * DAY_MS)).toBe('3 days');
  });

  it('labels a security window since start while the process is younger than it', () => {
    expect(securityWindowLabel(windowCounts({ covered_seconds: 600 }), '1h', 3600)).toBe('since start');
    expect(securityWindowLabel(windowCounts(), '1h', 3600)).toBe('1h');
  });

  it('names a blocklist source never loaded once it has failed, and an off list never', () => {
    const waiting = blocklist(null);
    expect(blocklistTrouble(waiting, NOW)).toBeNull();
    const failed = {
      ...waiting,
      sources: [{ ...waiting.sources[0], last_error: { class: 'timeout', message: 'no answer' } as const }],
    };
    expect(blocklistTrouble(failed, NOW)).toBe('IP blocklist could not be loaded');
    const old = blocklist(iso(-10 * DAY_MS));
    expect(blocklistTrouble({ ...old, sources: [...old.sources, ...failed.sources] }, NOW)).toBe(
      'An IP blocklist source could not be loaded',
    );
    expect(blocklistTrouble({ ...failed, enabled: false }, NOW)).toBeNull();
    expect(blocklistTrouble({ ...old, enabled: false }, NOW)).toBeNull();
  });

  it('judges the blocklist by its stalest source, one just added aside', () => {
    const fresh = blocklist(iso(-HOUR_MS));
    const dead = blocklist(iso(-BLOCKLIST_STALE_MS - HOUR_MS));
    const all = [...fresh.sources, ...dead.sources, ...blocklist(null).sources];
    expect(blocklistTrouble({ ...fresh, sources: all }, NOW)).toBe(
      `An IP blocklist source not refreshed for ${durationText(BLOCKLIST_STALE_MS + HOUR_MS)}`,
    );
    const added = [...fresh.sources, ...blocklist(null).sources];
    expect(blocklistTrouble({ ...fresh, sources: added }, NOW)).toBeNull();
  });

  it('judges the blocklist by the interval its status reports', () => {
    const list = blocklist(iso(-3 * HOUR_MS));
    expect(blocklistTrouble({ ...list, refresh_interval_s: 3600 }, NOW)).toBe(
      `IP blocklist not refreshed for ${durationText(3 * HOUR_MS)}`,
    );
    expect(blocklistTrouble(list, NOW)).toBeNull();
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
    expect(hour.breaches.map((s) => s.route_id)).toEqual(['quiet']);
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

describe('the acknowledgement of the problem alerts', () => {
  const problem = (offsetMs: number, acknowledged = false) => ({ alert_type: problemType, timestamp: iso(offsetMs), acknowledged });
  const problemLine = (alerts: AttentionInputs['alerts']) =>
    needsAttention({ now: NOW, alerts }).find((line) => line.kind === 'problem_alerts');

  it('counts only the problem alerts the acknowledgement does not cover', () => {
    const line = problemLine([problem(-HOUR_MS), problem(-2 * HOUR_MS, true), problem(-3 * HOUR_MS, true)]);
    expect(line?.text).toBe(`1 problem alert in the last ${PROBLEM_ALERT_WINDOW_HOURS} hours`);
    expect(line?.acknowledge).toEqual({ upTo: iso(-HOUR_MS), count: 1 });
  });

  it('drops the line once every problem alert is acknowledged, and a new one brings it back', () => {
    const acknowledged = [problem(-2 * HOUR_MS, true), problem(-3 * HOUR_MS, true)];
    expect(problemLine(acknowledged)).toBeUndefined();
    const raisedSince = problemLine([problem(-60_000), ...acknowledged]);
    expect(raisedSince?.acknowledge).toEqual({ upTo: iso(-60_000), count: 1 });
  });

  it('acknowledges up to the newest problem alert the line counted, whatever the order read', () => {
    const line = problemLine([problem(-3 * HOUR_MS), problem(-HOUR_MS), problem(-2 * HOUR_MS)]);
    expect(line?.acknowledge).toEqual({ upTo: iso(-HOUR_MS), count: 3 });
  });

  it('offers it on the event line alone: a state line clears when its cause is fixed', () => {
    for (const kind of Object.keys(ATTENTION_KINDS) as AttentionKind[]) {
      const [line] = needsAttention({ now: NOW, ...RAISES[kind] });
      expect(line.acknowledge !== undefined, kind).toBe(kind === 'problem_alerts');
    }
  });
});

describe('what the lines name', () => {
  const only = (kind: AttentionKind, inputs: Omit<AttentionInputs, 'now'>) =>
    needsAttention({ now: NOW, ...inputs }).find((line) => line.kind === kind);
  const backend = (id: string, health_status: string, name = id): BackendResponse =>
    ({ id, name, address: '10.0.0.10:8080', health_status }) as BackendResponse;
  const down = (backend_id: string, offsetMs: number) => ({
    alert_type: 'backend_down',
    timestamp: iso(offsetMs),
    details: { backend_id },
    acknowledged: true,
  });
  const NAMES = new Map([['r1', 'app.example.com']]);

  it('names the one backend down and dates it from its newest alert', () => {
    const inputs = {
      status: status({ backends_healthy: 3, backends_down: 1 }),
      backends: [backend('a', 'healthy'), backend('b', 'down', 'api-2')],
      alerts: [down('b', -DAY_MS), down('b', -HOUR_MS), down('a', -60_000)],
    };
    expect(only('backends_down', inputs)?.text).toBe(`Backend api-2 down since ${sinceText(NOW - HOUR_MS, NOW)}`);
    expect(only('backends_down', { ...inputs, alerts: [] })?.text).toBe('Backend api-2 down');
  });

  it('counts several of a kind, naming each in the detail', () => {
    const line = only('backends_down', {
      status: status({ backends_healthy: 2, backends_down: 2 }),
      backends: [backend('a', 'down'), backend('b', 'down')],
    });
    expect(line?.text).toBe('2 backends down');
    expect(line?.detail?.split('\n')).toEqual(['a down', 'b down']);
  });

  it("keeps the server's count when the list does not agree with it", () => {
    const inputs = { status: status({ backends_healthy: 3, backends_down: 1 }) };
    expect(only('backends_down', { ...inputs, backends: null })?.text).toBe('1 backend down');
    expect(only('backends_down', { ...inputs, backends: [backend('a', 'healthy')] })?.text).toBe('1 backend down');
  });

  it('never dates a degraded backend from an alert about it being down', () => {
    expect(troubledBackends([backend('a', 'degraded')], [down('a', -HOUR_MS)], 'degraded')).toEqual([{ name: 'a', since: null }]);
  });

  it('names a backend without a name by its address', () => {
    expect(troubledBackends([backend('a', 'down', '')], [], 'down')[0].name).toBe('10.0.0.10:8080');
  });

  it('names the one certificate about to expire and links to it', () => {
    const line = only('certs_warning', {
      status: status({ certificates_count: 2, certificates_warning: 1 }),
      certificates: [
        { ...certificate(12 * DAY_MS + HOUR_MS), id: 'c1', domain: 'shop.example.com' },
        { ...certificate(200 * DAY_MS), id: 'c2', domain: 'app.example.com' },
      ],
    });
    expect(line?.text).toBe('Certificate shop.example.com expires in 12 days');
    expect(line?.href).toBe(certificateHref('c1'));
  });

  it('says how far an expiry is, on either side of it', () => {
    expect(expiryText(iso(DAY_MS + HOUR_MS), NOW)).toBe('in 1 day');
    expect(expiryText(iso(-3 * DAY_MS), NOW)).toBe('3 days ago');
  });

  it('names the one failing probe by what it asks', () => {
    const failing = probe({ path: '/health', last_result: failedRun() });
    expect(only('probes_failing', { probes: [failing], routeNames: NAMES })?.text).toBe('Probe GET app.example.com/health failing');
    expect(probeText(failing)).toBe('GET /health');
  });

  it('names the one node away and since when, and the one drifting', () => {
    const away = { node_id: 'n', name: 'web-03', status: 'active', connected: false, last_seen_at: iso(-HOUR_MS), version: '1.11.2', applied_config_generation: 3 } as const;
    expect(only('nodes_disconnected', { cluster: cluster({ fleet: [away] }) })?.text).toBe(
      `web-03 not connected since ${sinceText(NOW - HOUR_MS, NOW)}`,
    );
    const two = cluster({ fleet: [away, { ...away, node_id: 'm', name: 'web-04' }] });
    expect(only('nodes_disconnected', { cluster: two })?.text).toBe('2 nodes not connected');
  });
});
