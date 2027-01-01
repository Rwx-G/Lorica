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
  BackendHealthCounts,
  BackendResponse,
  BlocklistStatus,
  CaptureRuleResponse,
  CertificateResponse,
  ChannelDeliveries,
  DiskUsage,
  GeoDatabaseFreshness,
  LoadTestProgress,
  NotificationDeliveries,
  PendingDnsChallenge,
  ProbeConfigResponse,
  ProbeLastResult,
  SecuritySummary,
  SecurityWindowCounts,
  SlaSummary,
  StatusResponse,
  StreamBudgetView,
  StreamSlaSummary,
  StreamStatus,
  SystemResponse,
  WorkerStatus,
} from './api';
import { certificateHref } from './cert-links';
import { certExpiryTier, daysLeft, type CertExpiryTier, type CertThresholds } from './cert-tiers';
import { breakGlassActive, type ClusterStatus, type DriftReport, type ReplicationStatus } from './cluster';
import { settingsSectionHref } from './settings-sections';
import { routeSlaHref } from './route-links';
import { streamSlaHref } from './stream-links';
import { bindFailures, describeBindFailure, ratesBetween, type CounterSample } from './streams';
import { sinceText } from './traffic-periods';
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
  renewal_failed: 'red',
  dns_challenge_expiring: 'red',
  route_sla_breach: 'red',
  stream_sla_breach: 'red',
  flood_defence_active: 'red',
  probes_failing: 'red',
  worker_unhealthy: 'red',
  disk_full: 'red',
  alert_delivery_down: 'red',
  follower_disconnected: 'red',
  nodes_disconnected: 'red',
  nodes_drifting: 'red',
  nodes_quarantined: 'red',
  replication_aborted: 'red',
  certs_warning: 'orange',
  dns_challenge_pending: 'orange',
  backends_degraded: 'orange',
  break_glass: 'orange',
  capture_armed: 'orange',
  load_test_running: 'orange',
  no_alert_channel: 'orange',
  alert_delivery_failing: 'orange',
  tokens_expiring: 'orange',
  problem_alerts: 'orange',
  stream_budget_over: 'orange',
  probes_not_running: 'orange',
  geo_database_stale: 'orange',
  blocklist_stale: 'orange',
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
  /**
   * What acknowledging the line covers, on a line about events rather
   * than a state: a state line resolves when its cause is fixed, an
   * event line only when someone says it was seen.
   */
  acknowledge?: AlertAcknowledgement;
}

/** The problem alerts one acknowledgement covers. */
export interface AlertAcknowledgement {
  /** The newest one's `timestamp`, as the history answered it: the mark sent to the server. */
  upTo: string;
  count: number;
}

/** One entry of `GET /notifications/history`, the fields read here. */
export interface AlertHistoryEntry {
  alert_type: string;
  timestamp: string;
  acknowledged: boolean;
  details?: Readonly<Record<string, string>>;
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
  /** To name the backends in trouble, which `status` only counts. */
  backends?: readonly BackendResponse[] | null;
  /** How to call a route, by id. */
  routeNames?: ReadonlyMap<string, string> | null;
  system?: SystemResponse | null;
  workers?: readonly WorkerStatus[] | null;
  routeSla?: readonly SlaSummary[] | null;
  streamSla?: readonly StreamSlaSummary[] | null;
  streams?: readonly StreamStatus[] | null;
  /** Read for the renewal lines and to name a certificate; the expiry tiers come from `status`. */
  certificates?: readonly CertificateResponse[] | null;
  cluster?: ClusterStatus | null;
  /** Operator and above, control plane only. */
  drift?: DriftReport | null;
  /** Operator and above, control plane only. */
  replication?: ReplicationStatus | null;
  probes?: readonly ProbeConfigResponse[] | null;
  alerts?: readonly AlertHistoryEntry[] | null;
  /** Operator and above. */
  captures?: readonly CaptureRuleResponse[] | null;
  loadTest?: LoadTestProgress | null;
  /** SuperAdmin. */
  tokens?: readonly AutomationTokenResponse[] | null;
  /** Operator and above. */
  streamBudget?: StreamBudgetView | null;
  /** Operator and above. */
  pendingDns?: readonly PendingDnsChallenge[] | null;
  /** Every configured alert channel, enabled or not, with what its sends achieved. */
  deliveries?: NotificationDeliveries | null;
  security?: SecuritySummary | null;
  blocklist?: BlocklistStatus | null;
}

/** How long before its end an automation token is listed. */
export const TOKEN_EXPIRY_NOTICE_DAYS = 7;

/** How far back the problem alerts of the history are counted. */
export const PROBLEM_ALERT_WINDOW_HOURS = 24;

/**
 * The share of a manual DNS-01 order's life under which its line turns
 * red: read against the order's own `created_at` and `expires_at`, so a
 * change of the server's pending lifetime moves it too.
 */
export const DNS_CHALLENGE_URGENT_SHARE = 1 / 3;

/**
 * How old a GeoIP or ASN database may be, from its build date, before
 * it is listed. The publishers build these monthly: 45 days is one
 * missed monthly update plus two weeks of grace, so a database is
 * listed only once an update has clearly not been installed.
 */
export const GEO_DATABASE_STALE_DAYS = 45;

/**
 * How many refresh intervals the blocklist may miss before it is
 * listed: one missed refresh is a transient failure of the feed, two
 * in a row are not.
 */
export const BLOCKLIST_STALE_INTERVALS = 2;

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
const MINUTE_MS = 60_000;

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
  breaches: SlaSummary[];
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
    breaches: hourly.filter((s) => !s.meets_target),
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

/** The backends by health verdict, as `/status` counts them. */
export interface BackendHealth {
  total: number;
  healthy: number;
  degraded: number;
  down: number;
  /** No verdict yet, or no active check; with the three above it sums to `total`. */
  unknown: number;
  /** Being drained, whatever their health: a count across the four above. */
  draining: number;
}

/** The backends by health, the ones without a verdict included so the parts add up. */
export function backendHealth(status: StatusResponse): BackendHealth {
  return {
    total: status.backends_count,
    healthy: status.backends_healthy,
    degraded: status.backends_degraded,
    down: status.backends_down,
    unknown: status.backends_unknown,
    draining: status.backends_draining,
  };
}

/** `count label` for each non-zero count, joined (`1 down, 2 unknown`). */
export function countsDetail(parts: readonly [number, string][]): string {
  return parts
    .filter(([count]) => count > 0)
    .map(([count, label]) => `${count} ${label}`)
    .join(', ');
}

/** The parts of the backends that are not healthy, and the draining ones. */
export function backendHealthDetail(health: BackendHealth): string {
  return countsDetail([
    [health.down, 'down'],
    [health.degraded, 'degraded'],
    [health.unknown, 'unknown'],
    [health.draining, 'draining'],
  ]);
}

/**
 * How healthy the backends are by what they serve (`routes 3/4, streams
 * 0/2 healthy`), or `''` when no stream uses a backend: the split then
 * says nothing the total does not. The sets partition the backends, so
 * one a route and a stream both use is counted once, under `both`.
 */
export function backendUseDetail(byUse: StatusResponse['backends_by_use']): string {
  if (byUse.streams.total + byUse.both.total === 0) return '';
  const sets: [string, BackendHealthCounts][] = [
    ['routes', byUse.routes],
    ['streams', byUse.streams],
    ['both', byUse.both],
  ];
  const parts = sets.filter(([, set]) => set.total > 0).map(([label, set]) => `${label} ${set.healthy}/${set.total}`);
  return `${parts.join(', ')} healthy`;
}

/** A backend that is down or degraded. */
export interface TroubledBackend {
  name: string;
  /** When it went down, from the alert raised then; `null` when the history holds none. */
  since: number | null;
}

/**
 * The backends whose health is `verdict`. An alert is raised once per
 * transition, so the newest one of a backend that is still down dates
 * the state it is in.
 */
export function troubledBackends(
  backends: readonly BackendResponse[],
  alerts: readonly AlertHistoryEntry[],
  verdict: 'down' | 'degraded',
): TroubledBackend[] {
  return backends
    .filter((backend) => backend.health_status === verdict)
    .map((backend) => {
      const raised = alerts
        .filter((alert) => verdict === 'down' && alert.alert_type === 'backend_down' && alert.details?.backend_id === backend.id)
        .map((alert) => Date.parse(alert.timestamp));
      return { name: backend.name || backend.address, since: raised.length > 0 ? Math.max(...raised) : null };
    });
}

/** The certificates by expiry tier, and the thresholds they were counted on. */
export interface CertificateTiers {
  expired: number;
  critical: number;
  warning: number;
  thresholds: CertThresholds;
}

/**
 * The certificates by expiry tier as `/status` counts them, with the
 * expiry reminders' tiering on the settings' thresholds: the Overview
 * reads the server's counts rather than tiering a list again.
 */
export function certificateTiers(status: StatusResponse): CertificateTiers {
  return {
    expired: status.certificates_expired,
    critical: status.certificates_critical,
    warning: status.certificates_warning,
    thresholds: { warningDays: status.cert_warning_days, criticalDays: status.cert_critical_days },
  };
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

/** How long `ms` is, in the largest unit that keeps it a whole number above zero (`3 days`, `5 hours`). */
export function durationText(ms: number): string {
  if (ms >= 2 * DAY_MS) return plural(Math.floor(ms / DAY_MS), 'day');
  if (ms >= 2 * HOUR_MS) return plural(Math.floor(ms / HOUR_MS), 'hour');
  return plural(Math.max(1, Math.floor(ms / MINUTE_MS)), 'minute');
}

/** A probe this node runs whose newest run failed, with that run. */
export interface FailingProbe {
  probe: ProbeConfigResponse;
  run: ProbeLastResult;
}

/**
 * The probes this node runs whose newest run failed. A probe it does not
 * run keeps the result of its last run, from before it was disabled or
 * left out by the limit, which says nothing about now.
 */
export function failingProbes(probes: readonly ProbeConfigResponse[]): FailingProbe[] {
  return probes.flatMap((probe) =>
    probe.running && probe.last_result && !probe.last_result.success ? [{ probe, run: probe.last_result }] : [],
  );
}

/** What a probe asks, a probe having no name: `GET app.example.com/health`. */
export function probeText(probe: ProbeConfigResponse, routeNames?: ReadonlyMap<string, string> | null): string {
  return `${probe.method} ${routeNames?.get(probe.route_id) ?? ''}${probe.path}`;
}

/** Whether a channel's newest send failed. */
function lastSendFailed(channel: ChannelDeliveries): boolean {
  if (channel.last_failure_at === null) return false;
  return channel.last_success_at === null || Date.parse(channel.last_failure_at) > Date.parse(channel.last_success_at);
}

/** The enabled channels with a failed send within the deliveries' window. */
export function failingChannels(deliveries: NotificationDeliveries): ChannelDeliveries[] {
  return deliveries.channels.filter((channel) => channel.enabled && channel.failures_in_window > 0);
}

/**
 * Whether no enabled channel delivers: every one failed within the
 * window and its newest send failed too. A channel that failed once and
 * delivered since is not counted out, or one blip would leave the line
 * red for the whole window.
 */
export function everyChannelFailing(deliveries: NotificationDeliveries): boolean {
  const enabled = deliveries.channels.filter((channel) => channel.enabled);
  return enabled.length > 0 && enabled.every((channel) => channel.failures_in_window > 0 && lastSendFailed(channel));
}

/** The label of a security summary window: `since start` while the process is younger than it. */
export function securityWindowLabel(counts: SecurityWindowCounts, label: string, windowSeconds: number): string {
  return counts.covered_seconds < windowSeconds ? 'since start' : label;
}

/** How old a database is from its build date, `null` when its build date is unknown. */
export function databaseAgeMs(database: GeoDatabaseFreshness, now: number): number | null {
  return database.built_at === null ? null : now - Date.parse(database.built_at);
}

/**
 * What is wrong with the sources of the enabled blocklist, or `null`. One
 * that failed and never brought a list comes first, without a duration:
 * nothing says when it was configured, and the age of the process is not
 * its own. Otherwise the stalest one past the interval the status reports,
 * which is the one the refresh applies (issue #74): the others refreshing
 * does not make up for it (issue #88).
 */
export function blocklistTrouble(blocklist: BlocklistStatus, now: number): string | null {
  if (!blocklist.enabled) return null;
  const what = blocklist.sources.length > 1 ? 'An IP blocklist source' : 'IP blocklist';
  if (blocklist.sources.some((source) => source.last_refreshed_at === null && source.last_error !== null)) {
    return `${what} could not be loaded`;
  }
  const ages = blocklist.sources.flatMap(({ last_refreshed_at }) =>
    last_refreshed_at === null ? [] : [now - Date.parse(last_refreshed_at)],
  );
  const stalest = Math.max(0, ...ages);
  const limit = BLOCKLIST_STALE_INTERVALS * blocklist.refresh_interval_s * 1000;
  return stalest > limit ? `${what} not refreshed for ${durationText(stalest)}` : null;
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

/**
 * The problem alerts of the window nobody acknowledged yet. Which alerts
 * the acknowledgement covers is the server's answer (`acknowledged`),
 * not a comparison made again here against its mark.
 */
export function unacknowledgedProblemAlerts(alerts: readonly AlertHistoryEntry[], now: number): AlertHistoryEntry[] {
  return alerts.filter(
    (alert) =>
      PROBLEM_TYPES.has(alert.alert_type) &&
      !alert.acknowledged &&
      now - Date.parse(alert.timestamp) <= PROBLEM_ALERT_WINDOW_HOURS * HOUR_MS,
  );
}

function alertLabelOf(type: string): string {
  return ALERT_TYPES.find((definition) => definition.value === type)?.label ?? type;
}

type Draft = Omit<AttentionLine, 'level'>;

/** `in 12 days`, `today`, `3 days ago`: a certificate's end seen from `now`. */
export function expiryText(notAfter: string, now: number): string {
  const days = daysLeft(notAfter, now);
  if (days === 0) return 'today';
  return days > 0 ? `in ${plural(days, 'day')}` : `${plural(-days, 'day')} ago`;
}

function certificateLines(inputs: AttentionInputs): Draft[] {
  if (!inputs.status) return [];
  const { thresholds, ...counts } = certificateTiers(inputs.status);
  const line = (kind: AttentionKind, tier: CertExpiryTier, count: number, text: (n: number) => string): Draft[] => {
    if (count === 0) return [];
    // The count is the server's; the list only names what it counted.
    const members = (inputs.certificates ?? []).filter((c) => certExpiryTier(c.not_after, thresholds, inputs.now) === tier);
    if (count !== 1 || members.length !== 1) {
      return [{ kind, text: text(count), href: '#/certificates', detail: members.map((c) => c.domain).join('\n') || undefined }];
    }
    const [cert] = members;
    const verb = tier === 'expired' ? 'expired' : 'expires';
    return [{ kind, text: `Certificate ${cert.domain} ${verb} ${expiryText(cert.not_after, inputs.now)}`, href: certificateHref(cert.id) }];
  };
  return [
    ...line('certs_expired', 'expired', counts.expired, (n) => `${plural(n, 'certificate')} expired`),
    ...line('certs_critical', 'critical', counts.critical, (n) => `${plural(n, 'certificate')} expiring within ${plural(thresholds.criticalDays, 'day')}`),
    ...line('certs_warning', 'warning', counts.warning, (n) => `${plural(n, 'certificate')} expiring within ${plural(thresholds.warningDays, 'day')}`),
  ];
}

function renewalLines(inputs: AttentionInputs): Draft[] {
  const failed = (inputs.certificates ?? []).filter((cert) => cert.last_renewal?.outcome === 'failed');
  if (failed.length === 0) return [];
  const why = (cert: CertificateResponse) => cert.last_renewal?.error_class ?? 'unknown cause';
  return [
    failed.length === 1
      ? { kind: 'renewal_failed', text: `Renewal of ${failed[0].domain} failed (${why(failed[0])})`, href: certificateHref(failed[0].id) }
      : {
          kind: 'renewal_failed',
          text: `${plural(failed.length, 'certificate renewal')} failed`,
          href: '#/certificates',
          detail: failed.map((cert) => `${cert.domain}: ${why(cert)}`).join('\n'),
        },
  ];
}

function dnsChallengeLines(inputs: AttentionInputs): Draft[] {
  const { now } = inputs;
  const pending = inputs.pendingDns ?? [];
  const isUrgent = (order: PendingDnsChallenge) => {
    const end = Date.parse(order.expires_at);
    return end - now < (end - Date.parse(order.created_at)) * DNS_CHALLENGE_URGENT_SHARE;
  };
  const urgent = pending.filter(isUrgent);
  const waiting = pending.filter((order) => !isUrgent(order));
  const describe = (order: PendingDnsChallenge) =>
    `${order.domain}: ${order.record_names.join(', ')}, expires in ${durationText(Date.parse(order.expires_at) - now)}`;
  const drafts: Draft[] = [];
  if (urgent.length > 0) {
    drafts.push({
      kind: 'dns_challenge_expiring',
      text:
        urgent.length === 1
          ? `Manual DNS-01 order for ${urgent[0].domain} expires in ${durationText(Date.parse(urgent[0].expires_at) - now)}: publish its TXT record and confirm`
          : `${plural(urgent.length, 'manual DNS-01 order')} about to expire: publish their TXT records and confirm`,
      href: '#/certificates',
      detail: urgent.map(describe).join('\n'),
    });
  }
  if (waiting.length > 0) {
    drafts.push({
      kind: 'dns_challenge_pending',
      text: `${plural(waiting.length, 'manual DNS-01 order')} waiting for ${waiting.length === 1 ? 'its TXT record' : 'their TXT records'}`,
      href: '#/certificates',
      detail: waiting.map(describe).join('\n'),
    });
  }
  return drafts;
}

function securityLines(inputs: AttentionInputs): Draft[] {
  const { now, security, blocklist } = inputs;
  const drafts: Draft[] = [];
  const flood = security?.flood_defence;
  if (flood?.active) {
    drafts.push({
      kind: 'flood_defence_active',
      text: `Flood defence engaged: ${Math.round(flood.proxy_rps ?? 0)} requests/s against a threshold of ${flood.threshold_rps}, per-client rate limits tightened`,
      href: settingsSectionHref('global'),
    });
  }
  const databases: [string, GeoDatabaseFreshness | null | undefined][] = [
    ['GeoIP', security?.geoip_database],
    ['ASN', security?.asn_database],
  ];
  const stale = databases.flatMap(([name, database]) => {
    const age = database ? databaseAgeMs(database, now) : null;
    return age !== null && age > GEO_DATABASE_STALE_DAYS * DAY_MS ? [{ name, age }] : [];
  });
  if (stale.length > 0) {
    drafts.push({
      kind: 'geo_database_stale',
      text:
        stale.length === 1
          ? `${stale[0].name} database built ${durationText(stale[0].age)} ago`
          : `GeoIP and ASN databases built over ${plural(GEO_DATABASE_STALE_DAYS, 'day')} ago`,
      href: settingsSectionHref('network'),
      detail: stale.map(({ name, age }) => `${name}: built ${durationText(age)} ago`).join('\n'),
    });
  }
  if (blocklist) {
    const text = blocklistTrouble(blocklist, now);
    if (text !== null) {
      drafts.push({ kind: 'blocklist_stale', text, href: '#/security' });
    }
  }
  return drafts;
}

function deliveryLines(inputs: AttentionInputs): Draft[] {
  const { deliveries } = inputs;
  if (!deliveries) return [];
  const failing = failingChannels(deliveries);
  if (failing.length === 0) return [];
  const window = plural(Math.round(deliveries.window_seconds / 3600), 'hour');
  const detail = failing
    .map((channel) => `${channel.channel}: ${plural(channel.failures_in_window, 'failed send')}, last ${channel.last_failure_class ?? 'failure'}`)
    .join('\n');
  if (everyChannelFailing(deliveries)) {
    return [{ kind: 'alert_delivery_down', text: 'Every alert channel is failing to deliver: alerts reach no one', href: settingsSectionHref('notifications'), detail }];
  }
  return [
    {
      kind: 'alert_delivery_failing',
      text: `${failing.length === 1 ? `Alert channel ${failing[0].channel}` : `${failing.length} alert channels`} failed to deliver in the last ${window}`,
      href: settingsSectionHref('notifications'),
      detail,
    },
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
      text:
        breaches.length === 1 && names.has(breaches[0].stream_id)
          ? `Stream ${names.get(breaches[0].stream_id)} below its SLA target`
          : `${plural(breaches.length, 'stream')} below the SLA target over the last hour`,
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
    const awayText = (node: { name: string; last_seen_at: string | null }) =>
      `${node.name} not connected${node.last_seen_at ? ` since ${sinceText(Date.parse(node.last_seen_at), now)}` : ''}`;
    const away = cluster.fleet.filter((node) => node.status === 'active' && !node.connected);
    if (away.length > 0) {
      drafts.push({
        kind: 'nodes_disconnected',
        text: away.length === 1 ? awayText(away[0]) : `${away.length} nodes not connected`,
        href: '#/cluster',
        detail: away.map(awayText).join('\n'),
      });
    }
  }
  const drifting = (drift?.drifted ?? []).filter((entry) => !entry.quarantined && !entry.break_glass);
  if (drifting.length > 0) {
    drafts.push({
      kind: 'nodes_drifting',
      text: `${drifting.length === 1 ? drifting[0].name : `${drifting.length} nodes`} not on the current configuration`,
      href: '#/cluster',
      detail: drifting.map((entry) => entry.name).join(', '),
    });
  }
  if (drift && drift.quarantined.length > 0) {
    const names = drift.quarantined.map((id) => cluster?.fleet.find((node) => node.node_id === id)?.name);
    drafts.push({
      kind: 'nodes_quarantined',
      text: `${names.length === 1 && names[0] ? names[0] : plural(names.length, 'node')} quarantined`,
      href: '#/cluster',
      detail: names.filter((name) => name !== undefined).join(', ') || undefined,
    });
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
      text: unhealthy.length === 1 ? `Worker ${unhealthy[0].worker_id} unhealthy` : `${unhealthy.length} workers unhealthy`,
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
      text: armed.length === 1 ? `Capture rule ${armed[0].name} recording` : `${armed.length} capture rules recording`,
      href: '#/capture',
      detail: armed.map((rule) => rule.name).join(', '),
    });
  }
  if (inputs.loadTest?.active) {
    drafts.push({ kind: 'load_test_running', text: `Load test running: ${inputs.loadTest.config_name}`, href: '#/loadtest' });
  }
  if (inputs.deliveries && !inputs.deliveries.channels.some((channel) => channel.enabled)) {
    drafts.push({ kind: 'no_alert_channel', text: 'No alert channel enabled: alerts reach no one', href: settingsSectionHref('notifications') });
  }
  const expiring = liveTokens(inputs.tokens ?? [], now).filter(
    (token) => Date.parse(token.expires_at) - now <= TOKEN_EXPIRY_NOTICE_DAYS * DAY_MS,
  );
  if (expiring.length > 0) {
    drafts.push({
      kind: 'tokens_expiring',
      text:
        expiring.length === 1
          ? `Automation token ${expiring[0].name} expires in ${durationText(Date.parse(expiring[0].expires_at) - now)}`
          : `${expiring.length} automation tokens expiring within ${plural(TOKEN_EXPIRY_NOTICE_DAYS, 'day')}`,
      href: settingsSectionHref('automation_tokens'),
      detail: expiring.map((token) => token.name).join(', '),
    });
  }
  const problems = unacknowledgedProblemAlerts(inputs.alerts ?? [], now);
  if (problems.length > 0) {
    const byType = new Map<string, number>();
    for (const alert of problems) byType.set(alert.alert_type, (byType.get(alert.alert_type) ?? 0) + 1);
    const newest = problems.reduce((latest, alert) =>
      Date.parse(alert.timestamp) > Date.parse(latest.timestamp) ? alert : latest,
    );
    drafts.push({
      kind: 'problem_alerts',
      text: `${plural(problems.length, 'problem alert')} in the last ${PROBLEM_ALERT_WINDOW_HOURS} hours`,
      href: settingsSectionHref('history'),
      detail: [...byType].map(([type, count]) => `${alertLabelOf(type)}: ${count}`).join('\n'),
      acknowledge: { upTo: newest.timestamp, count: problems.length },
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
  const failingRuns = failingProbes(inputs.probes ?? []);
  if (failingRuns.length > 0) {
    drafts.push({
      kind: 'probes_failing',
      text:
        failingRuns.length === 1
          ? `Probe ${probeText(failingRuns[0].probe, inputs.routeNames)} failing`
          : `${failingRuns.length} probes failing`,
      href: '#/probes',
      detail: failingRuns
        .map(({ probe, run }) => `${probeText(probe, inputs.routeNames)}: ${run.error ?? `status ${run.status_code}, expected ${probe.expected_status}`}`)
        .join('\n'),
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
    const line = (kind: AttentionKind, verdict: 'down' | 'degraded', count: number) => {
      if (count === 0) return;
      const texts = troubledBackends(inputs.backends ?? [], inputs.alerts ?? [], verdict).map(
        ({ name, since }) => `${name} ${verdict}${since === null ? '' : ` since ${sinceText(since, inputs.now)}`}`,
      );
      drafts.push({
        kind,
        text: count === 1 && texts.length === 1 ? `Backend ${texts[0]}` : `${plural(count, 'backend')} ${verdict}`,
        href: '#/backends',
        detail: texts.join('\n') || undefined,
      });
    };
    line('backends_down', 'down', health.down);
    line('backends_degraded', 'degraded', health.degraded);
  }
  const routeBreaches = inputs.routeSla ? routeSlaHour(inputs.routeSla).breaches : [];
  if (routeBreaches.length > 0) {
    const name = (id: string) => inputs.routeNames?.get(id);
    const only = routeBreaches.length === 1 ? name(routeBreaches[0].route_id) : undefined;
    drafts.push({
      kind: 'route_sla_breach',
      text: only ? `${only} below its SLA target` : `${plural(routeBreaches.length, 'route')} below the SLA target over the last hour`,
      href: routeBreaches.length === 1 ? routeSlaHref(routeBreaches[0].route_id) : '#/sla',
      detail: routeBreaches
        .map((s) => `${name(s.route_id) ?? s.route_id}: ${s.sla_pct.toFixed(2)}% for ${s.target_pct}% over the last hour`)
        .join('\n'),
    });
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
    ...renewalLines(inputs),
    ...dnsChallengeLines(inputs),
    ...securityLines(inputs),
    ...deliveryLines(inputs),
    ...clusterLines(inputs),
    ...operationLines(inputs),
  ];
  const order = Object.keys(ATTENTION_KINDS) as AttentionKind[];
  const rank = (kind: AttentionKind) => (ATTENTION_KINDS[kind] === 'red' ? 0 : 1) * order.length + order.indexOf(kind);
  return drafts
    .map((draft) => ({ ...draft, level: ATTENTION_KINDS[draft.kind] }))
    .sort((a, b) => rank(a.kind) - rank(b.kind));
}
