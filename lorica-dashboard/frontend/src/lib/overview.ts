/**
 * What the Overview derives from the reads it makes: the "Needs
 * attention" lines and the figures its cards show. Pure functions of the
 * data, so each line kind is tested without rendering the page, and a
 * new source of trouble is a new optional input and a new kind rather
 * than a change of shape.
 */

import { ALERT_TYPES, CERTIFICATE_SOURCE_LABELS, type CertificateSource } from './adcs.generated';
import type {
  AutomationTokenResponse,
  CaptureRuleResponse,
  CertificateResponse,
  DiskUsage,
  LoadTestProgress,
  NotificationConfigResponse,
  ProbeConfigResponse,
  SlaSummary,
  StatusResponse,
  StreamBudgetView,
  StreamSlaSummary,
  StreamStatus,
  SystemResponse,
  WorkerStatus,
} from './api';
import { countByTier, type CertExpiryTier, type CertThresholds } from './cert-tiers';
import { breakGlassActive, type ClusterStatus, type DriftReport, type ReplicationStatus } from './cluster';
import { streamSlaHref } from './stream-links';
import { bindFailures, describeBindFailure, ratesBetween, type CounterSample } from './streams';
import { USAGE_CRITICAL_PERCENT } from './usage-tiers';

/** How urgent a line is: red is broken now, orange will be or is risky. */
export type AttentionLevel = 'red' | 'orange';

/**
 * Every kind of line, with its level. The order here is the order on
 * screen within a level, red lines first.
 */
export const ATTENTION_KINDS = {
  backends_down: 'red',
  stream_bind_failed: 'red',
  certs_expired: 'red',
  certs_critical: 'red',
  route_sla_breach: 'red',
  stream_sla_breach: 'red',
  worker_unhealthy: 'red',
  disk_full: 'red',
  follower_disconnected: 'red',
  nodes_disconnected: 'red',
  nodes_drifting: 'red',
  nodes_quarantined: 'red',
  replication_aborted: 'red',
  certs_warning: 'orange',
  backends_degraded: 'orange',
  break_glass: 'orange',
  capture_armed: 'orange',
  load_test_running: 'orange',
  no_alert_channel: 'orange',
  tokens_expiring: 'orange',
  problem_alerts: 'orange',
  stream_budget_over: 'orange',
  probes_not_running: 'orange',
} as const satisfies Record<string, AttentionLevel>;

export type AttentionKind = keyof typeof ATTENTION_KINDS;

/** One line of the "Needs attention" block. */
export interface AttentionLine {
  kind: AttentionKind;
  level: AttentionLevel;
  text: string;
  /** The hash link to the page where it is dealt with. */
  href: string;
  /** The specifics behind a line that sums several, for its tooltip. */
  detail?: string;
}

/** One entry of `GET /notifications/history`, the fields read here. */
export interface AlertHistoryEntry {
  alert_type: string;
  timestamp: string;
}

/**
 * Everything the lines are drawn from. An absent input was not read
 * (the feature is off, the role may not read it, or the read failed)
 * and produces no line: absence of data is never an all-clear line nor
 * a problem line.
 */
export interface AttentionInputs {
  now: number;
  status?: StatusResponse | null;
  system?: SystemResponse | null;
  workers?: readonly WorkerStatus[] | null;
  routeSla?: readonly SlaSummary[] | null;
  streamSla?: readonly StreamSlaSummary[] | null;
  streams?: readonly StreamStatus[] | null;
  certificates?: readonly CertificateResponse[] | null;
  certThresholds?: CertThresholds | null;
  cluster?: ClusterStatus | null;
  /** Operator and above, control plane only. */
  drift?: DriftReport | null;
  /** Operator and above, control plane only. */
  replication?: ReplicationStatus | null;
  probes?: readonly ProbeConfigResponse[] | null;
  notifications?: readonly NotificationConfigResponse[] | null;
  alerts?: readonly AlertHistoryEntry[] | null;
  /** Operator and above. */
  captures?: readonly CaptureRuleResponse[] | null;
  loadTest?: LoadTestProgress | null;
  /** SuperAdmin. */
  tokens?: readonly AutomationTokenResponse[] | null;
  /** Operator and above. */
  streamBudget?: StreamBudgetView | null;
}

/** How long before its end an automation token is listed. */
export const TOKEN_EXPIRY_NOTICE_DAYS = 7;

/** How far back the problem alerts of the history are counted. */
export const PROBLEM_ALERT_WINDOW_HOURS = 24;

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

/** `count` and `noun`, the noun plural unless the count is one. */
export function plural(count: number, noun: string, nouns = `${noun}s`): string {
  return `${count} ${count === 1 ? noun : nouns}`;
}

/** The route SLA over the last hour, every request weighing the same. */
export interface RouteSlaHour {
  requests: number;
  /** `null` without a request. */
  successPct: number | null;
  avgLatencyMs: number | null;
  /** Routes that served requests. */
  routes: number;
  /** Of those, the routes below their target. */
  breaches: number;
}

/**
 * Every route together over the last hour. Weighted by requests: a mean
 * of per-route percentages would let a route that served ten requests
 * weigh as much as one that served a million.
 */
export function routeSlaHour(summaries: readonly SlaSummary[]): RouteSlaHour {
  const hourly = summaries.filter((s) => s.window === '1h' && s.total_requests > 0);
  const requests = hourly.reduce((sum, s) => sum + s.total_requests, 0);
  const successful = hourly.reduce((sum, s) => sum + s.successful_requests, 0);
  const latency = hourly.reduce((sum, s) => sum + s.avg_latency_ms * s.total_requests, 0);
  return {
    requests,
    successPct: requests > 0 ? (successful / requests) * 100 : null,
    avgLatencyMs: requests > 0 ? latency / requests : null,
    routes: hourly.length,
    breaches: hourly.filter((s) => !s.meets_target).length,
  };
}

/** The stream SLA over the last hour, every judged connection weighing the same. */
export interface StreamSlaHour {
  judged: number;
  successPct: number | null;
  streams: number;
  breaches: StreamSlaSummary[];
}

/** Every stream together over the last hour. */
export function streamSlaHour(summaries: readonly StreamSlaSummary[]): StreamSlaHour {
  const hourly = summaries.filter((s) => s.window === '1h' && s.judged_count > 0);
  const judged = hourly.reduce((sum, s) => sum + s.judged_count, 0);
  const successful = hourly.reduce((sum, s) => sum + s.success_count, 0);
  return {
    judged,
    successPct: judged > 0 ? (successful / judged) * 100 : null,
    streams: hourly.length,
    breaches: hourly.filter((s) => !s.meets_target),
  };
}

/** The backends by health verdict. */
export interface BackendHealth {
  total: number;
  healthy: number;
  degraded: number;
  down: number;
  /** No verdict yet, or no active check: what the three others leave. */
  unknown: number;
}

/** The backends by health, the ones without a verdict included so the parts add up. */
export function backendHealth(status: StatusResponse): BackendHealth {
  const { backends_count: total, backends_healthy: healthy, backends_degraded: degraded, backends_down: down } = status;
  return { total, healthy, degraded, down, unknown: Math.max(0, total - healthy - degraded - down) };
}

/** The certificates by where they come from, as a detail line (`ACME 3, Manual 1`). */
export function certificateSources(certificates: readonly CertificateResponse[]): string {
  const counts = new Map<CertificateSource, number>();
  for (const cert of certificates) counts.set(cert.source, (counts.get(cert.source) ?? 0) + 1);
  return (Object.keys(CERTIFICATE_SOURCE_LABELS) as CertificateSource[])
    .filter((source) => counts.has(source))
    .map((source) => `${CERTIFICATE_SOURCE_LABELS[source]} ${counts.get(source)}`)
    .join(', ');
}

/** This node's stream counters at one reading, by stream id. */
export function streamSamples(streams: readonly StreamStatus[], at: number): Map<string, CounterSample> {
  const samples = new Map<string, CounterSample>();
  for (const stream of streams) {
    if (stream.counters) samples.set(stream.id, { at, counters: stream.counters });
  }
  return samples;
}

/** Every stream's rates added up; `null` where no stream had two readings to compare. */
export interface StreamRateTotals {
  acceptedPerS: number | null;
  bytesPerS: number | null;
}

/**
 * The streams' rates between two readings, added up. The counters are
 * totals since the process started, which say nothing about now; the
 * difference between two reads does. A stream whose totals went down
 * (a restart) or that has no earlier reading is left out.
 */
export function summedStreamRates(
  previous: ReadonlyMap<string, CounterSample>,
  current: ReadonlyMap<string, CounterSample>,
): StreamRateTotals {
  let accepted: number | null = null;
  let bytes: number | null = null;
  for (const [id, sample] of current) {
    const before = previous.get(id);
    if (!before) continue;
    const rates = ratesBetween(before, sample);
    if (rates.accepted_per_s !== null) accepted = (accepted ?? 0) + rates.accepted_per_s;
    if (rates.upload_bytes_per_s !== null && rates.download_bytes_per_s !== null) {
      bytes = (bytes ?? 0) + rates.upload_bytes_per_s + rates.download_bytes_per_s;
    }
  }
  return { acceptedPerS: accepted, bytesPerS: bytes };
}

/** The capture rules recording now: enabled and not past their end. */
export function armedCaptures(captures: readonly CaptureRuleResponse[], now: number): CaptureRuleResponse[] {
  return captures.filter((rule) => rule.enabled && Date.parse(rule.expires_at) > now);
}

/** The automation tokens still usable. */
export function liveTokens(tokens: readonly AutomationTokenResponse[], now: number): AutomationTokenResponse[] {
  return tokens.filter((token) => token.revoked_at === null && Date.parse(token.expires_at) > now);
}

/** The disks of the host at or above the critical usage, the data disk once when it is the root one. */
export function fullDisks(system: SystemResponse): DiskUsage[] {
  const { disk_root: root, disk_data: data } = system.host;
  const sameMount =
    root !== null && data !== null && root.total_bytes === data.total_bytes && root.used_bytes === data.used_bytes;
  const disks = [root, sameMount ? null : data].filter((disk): disk is DiskUsage => disk !== null);
  return disks.filter((disk) => disk.usage_percent >= USAGE_CRITICAL_PERCENT);
}

const PROBLEM_TYPES: ReadonlySet<string> = new Set(
  ALERT_TYPES.filter((definition) => definition.tone === 'problem').map((definition) => definition.value),
);

function alertLabelOf(type: string): string {
  return ALERT_TYPES.find((definition) => definition.value === type)?.label ?? type;
}

type Draft = Omit<AttentionLine, 'level'>;

function certificateLines(inputs: AttentionInputs): Draft[] {
  const { certificates, certThresholds } = inputs;
  if (!certificates || !certThresholds) return [];
  const counts = countByTier(certificates, certThresholds, inputs.now);
  const line = (kind: AttentionKind, tier: CertExpiryTier, text: (n: number) => string): Draft[] =>
    counts[tier] > 0 ? [{ kind, text: text(counts[tier]), href: '#/certificates' }] : [];
  return [
    ...line('certs_expired', 'expired', (n) => `${plural(n, 'certificate')} expired`),
    ...line('certs_critical', 'critical', (n) => `${plural(n, 'certificate')} expiring within ${plural(certThresholds.criticalDays, 'day')}`),
    ...line('certs_warning', 'warning', (n) => `${plural(n, 'certificate')} expiring within ${plural(certThresholds.warningDays, 'day')}`),
  ];
}

function streamLines(inputs: AttentionInputs): Draft[] {
  const drafts: Draft[] = [];
  const failing = (inputs.streams ?? [])
    .map((stream) => ({ stream, failures: bindFailures(stream) }))
    .filter(({ failures }) => failures.length > 0);
  if (failing.length > 0) {
    drafts.push({
      kind: 'stream_bind_failed',
      text: failing.length === 1 ? `Stream ${failing[0].stream.name} failed to bind` : `${failing.length} streams failed to bind`,
      href: '#/streams',
      detail: failing
        .flatMap(({ stream, failures }) => failures.map((f) => `${stream.name}: ${describeBindFailure(f)}`))
        .join('\n'),
    });
  }
  const breaches = inputs.streamSla ? streamSlaHour(inputs.streamSla).breaches : [];
  if (breaches.length > 0) {
    const names = new Map((inputs.streams ?? []).map((s) => [s.id, s.name]));
    drafts.push({
      kind: 'stream_sla_breach',
      text: `${plural(breaches.length, 'stream')} below the SLA target over the last hour`,
      href: breaches.length === 1 ? streamSlaHref(breaches[0].stream_id) : '#/sla',
      detail: breaches.map((s) => `${names.get(s.stream_id) ?? s.stream_id}: ${s.sla_pct.toFixed(2)}% for ${s.target_pct}%`).join('\n'),
    });
  }
  return drafts;
}

function clusterLines(inputs: AttentionInputs): Draft[] {
  const { cluster, drift, replication, now } = inputs;
  const drafts: Draft[] = [];
  if (cluster?.role === 'follower' && cluster.connection_state !== 'connected') {
    drafts.push({
      kind: 'follower_disconnected',
      text: `Not connected to the control plane${cluster.control_plane ? ` ${cluster.control_plane}` : ''}: no change reaches this node`,
      href: '#/cluster',
    });
  }
  if (cluster?.role === 'control_plane') {
    const away = cluster.fleet.filter((node) => node.status === 'active' && !node.connected);
    if (away.length > 0) {
      drafts.push({
        kind: 'nodes_disconnected',
        text: `${plural(away.length, 'node')} not connected`,
        href: '#/cluster',
        detail: away.map((node) => node.name).join(', '),
      });
    }
  }
  const drifting = (drift?.drifted ?? []).filter((entry) => !entry.quarantined && !entry.break_glass);
  if (drifting.length > 0) {
    drafts.push({
      kind: 'nodes_drifting',
      text: `${plural(drifting.length, 'node')} not on the current configuration`,
      href: '#/cluster',
      detail: drifting.map((entry) => entry.name).join(', '),
    });
  }
  if (drift && drift.quarantined.length > 0) {
    drafts.push({ kind: 'nodes_quarantined', text: `${plural(drift.quarantined.length, 'node')} quarantined`, href: '#/cluster' });
  }
  if (replication?.last?.aborted) {
    drafts.push({
      kind: 'replication_aborted',
      text: `The last replication round (generation ${replication.last.generation}) aborted`,
      href: '#/cluster',
    });
  }
  if (breakGlassActive(cluster ?? null, new Date(now))) {
    drafts.push({ kind: 'break_glass', text: 'A break-glass window is open: local edits will be overwritten', href: '#/cluster' });
  }
  return drafts;
}

function operationLines(inputs: AttentionInputs): Draft[] {
  const { now } = inputs;
  const drafts: Draft[] = [];
  const unhealthy = (inputs.workers ?? []).filter((worker) => !worker.healthy);
  if (unhealthy.length > 0) {
    drafts.push({
      kind: 'worker_unhealthy',
      text: `${plural(unhealthy.length, 'worker')} unhealthy`,
      href: '#/system',
      detail: unhealthy.map((w) => `worker ${w.worker_id}: last heartbeat ${w.last_heartbeat_ago_s}s ago`).join('\n'),
    });
  }
  const disks = inputs.system ? fullDisks(inputs.system) : [];
  if (disks.length > 0) {
    drafts.push({
      kind: 'disk_full',
      text: `Disk almost full: ${disks.map((d) => `${d.mount_label} ${d.usage_percent.toFixed(0)}%`).join(', ')}`,
      href: '#/system',
    });
  }
  const armed = armedCaptures(inputs.captures ?? [], now);
  if (armed.length > 0) {
    drafts.push({
      kind: 'capture_armed',
      text: `${plural(armed.length, 'capture rule')} recording`,
      href: '#/capture',
      detail: armed.map((rule) => rule.name).join(', '),
    });
  }
  if (inputs.loadTest?.active) {
    drafts.push({ kind: 'load_test_running', text: `Load test running: ${inputs.loadTest.config_name}`, href: '#/loadtest' });
  }
  if (inputs.notifications && !inputs.notifications.some((channel) => channel.enabled)) {
    drafts.push({ kind: 'no_alert_channel', text: 'No alert channel enabled: alerts reach no one', href: '#/settings' });
  }
  const expiring = liveTokens(inputs.tokens ?? [], now).filter(
    (token) => Date.parse(token.expires_at) - now <= TOKEN_EXPIRY_NOTICE_DAYS * DAY_MS,
  );
  if (expiring.length > 0) {
    drafts.push({
      kind: 'tokens_expiring',
      text: `${plural(expiring.length, 'automation token')} expiring within ${plural(TOKEN_EXPIRY_NOTICE_DAYS, 'day')}`,
      href: '#/settings',
      detail: expiring.map((token) => token.name).join(', '),
    });
  }
  const problems = (inputs.alerts ?? []).filter(
    (alert) => PROBLEM_TYPES.has(alert.alert_type) && now - Date.parse(alert.timestamp) <= PROBLEM_ALERT_WINDOW_HOURS * HOUR_MS,
  );
  if (problems.length > 0) {
    const byType = new Map<string, number>();
    for (const alert of problems) byType.set(alert.alert_type, (byType.get(alert.alert_type) ?? 0) + 1);
    drafts.push({
      kind: 'problem_alerts',
      text: `${plural(problems.length, 'problem alert')} in the last ${PROBLEM_ALERT_WINDOW_HOURS} hours`,
      href: '#/settings',
      detail: [...byType].map(([type, count]) => `${alertLabelOf(type)}: ${count}`).join('\n'),
    });
  }
  const overCeiling = (inputs.streamBudget?.nodes ?? []).filter((node) => node.over_ceiling);
  if (overCeiling.length > 0) {
    drafts.push({
      kind: 'stream_budget_over',
      text:
        overCeiling.length === 1 && overCeiling[0].node_name === null
          ? 'UDP sessions committed past what this node can hold'
          : `UDP sessions committed past what ${plural(overCeiling.length, 'node')} can hold`,
      href: '#/system',
      detail: overCeiling.map((node) => node.node_name ?? 'this node').join(', '),
    });
  }
  const idle = (inputs.probes ?? []).filter((probe) => probe.enabled && !probe.running);
  if (idle.length > 0) {
    drafts.push({
      kind: 'probes_not_running',
      text: `${plural(idle.length, 'enabled probe')} not running (over the active probe limit)`,
      href: '#/probes',
    });
  }
  return drafts;
}

function trafficLines(inputs: AttentionInputs): Draft[] {
  const drafts: Draft[] = [];
  if (inputs.status) {
    const health = backendHealth(inputs.status);
    if (health.down > 0) drafts.push({ kind: 'backends_down', text: `${plural(health.down, 'backend')} down`, href: '#/backends' });
    if (health.degraded > 0) {
      drafts.push({ kind: 'backends_degraded', text: `${plural(health.degraded, 'backend')} degraded`, href: '#/backends' });
    }
  }
  const routeBreaches = inputs.routeSla ? routeSlaHour(inputs.routeSla).breaches : 0;
  if (routeBreaches > 0) {
    drafts.push({ kind: 'route_sla_breach', text: `${plural(routeBreaches, 'route')} below the SLA target over the last hour`, href: '#/sla' });
  }
  return drafts;
}

/**
 * The "Needs attention" lines: red ones first, then orange, each level
 * in the order of `ATTENTION_KINDS`. Empty when nothing read calls for
 * action.
 */
export function needsAttention(inputs: AttentionInputs): AttentionLine[] {
  const drafts = [
    ...trafficLines(inputs),
    ...streamLines(inputs),
    ...certificateLines(inputs),
    ...clusterLines(inputs),
    ...operationLines(inputs),
  ];
  const order = Object.keys(ATTENTION_KINDS) as AttentionKind[];
  const rank = (kind: AttentionKind) => (ATTENTION_KINDS[kind] === 'red' ? 0 : 1) * order.length + order.indexOf(kind);
  return drafts
    .map((draft) => ({ ...draft, level: ATTENTION_KINDS[draft.kind] }))
    .sort((a, b) => rank(a.kind) - rank(b.kind));
}
