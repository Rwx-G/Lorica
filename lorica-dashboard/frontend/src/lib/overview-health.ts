/**
 * The rows of the Overview's "Health now" panel: what this node sees of
 * the parts the traffic depends on, whatever period the charts show.
 * Pure functions of the reads. A part that is not in use has no row; one
 * whose read failed has a row that says so.
 */

import type {
  BackendResponse,
  CertificateResponse,
  NotificationDeliveries,
  ProbeConfigResponse,
  StatusResponse,
  StreamStatus,
  WorkerStatus,
} from './api';
import { daysLeft } from './cert-tiers';
import type { ClusterStatus } from './cluster';
import {
  backendHealth,
  backendHealthDetail,
  backendUseDetail,
  certificateSources,
  certificateTiers,
  countsDetail,
  expiryText,
  failingChannels,
  failingProbes,
  plural,
  probeText,
  troubledBackends,
  type AlertHistoryEntry,
  type StreamRateTotals,
  type StreamSlaHour,
} from './overview';
import { settingsSectionHref } from './settings-sections';
import { bindSummary } from './streams';
import { sinceText } from './traffic-periods';

export type HealthTone = 'ok' | 'warn' | 'bad' | 'unknown';

/** What each tone is called, for a reader who does not see its mark. */
export const HEALTH_WORDS: Record<HealthTone, string> = { ok: 'OK', warn: 'Warning', bad: 'Problem', unknown: 'Unknown' };

export interface HealthRow {
  key: string;
  title: string;
  tone: HealthTone;
  detail: string;
  /** How many are well, of how many. */
  value: string;
  href: string;
}

/** `null` where the read failed. */
export interface HealthInputs {
  now: number;
  status: StatusResponse | null;
  backends: readonly BackendResponse[] | null;
  alerts: readonly AlertHistoryEntry[] | null;
  streams: readonly StreamStatus[] | null;
  streamHour: StreamSlaHour | null;
  streamRates: StreamRateTotals;
  certificates: readonly CertificateResponse[] | null;
  probes: readonly ProbeConfigResponse[] | null;
  workers: readonly WorkerStatus[] | null;
  deliveries: NotificationDeliveries | null;
  cluster: ClusterStatus | null;
  routeNames: ReadonlyMap<string, string>;
}

const sentence = (...parts: string[]) => parts.filter((part) => part !== '').join('; ');

function unread(key: string, title: string, href: string): HealthRow {
  return { key, title, tone: 'unknown', detail: 'could not be read', value: '-', href };
}

function backendsRow(inputs: HealthInputs): HealthRow {
  const base = { key: 'backends', title: 'Backends', href: '#/backends' };
  if (!inputs.status) return unread(base.key, base.title, base.href);
  const health = backendHealth(inputs.status);
  const down = troubledBackends(inputs.backends ?? [], inputs.alerts ?? [], 'down');
  const counts = backendHealthDetail(health);
  const what =
    health.total === 0
      ? 'none configured'
      : health.down === 1 && down.length === 1
        ? sentence(
            `${down[0].name} down${down[0].since === null ? '' : ` since ${sinceText(down[0].since, inputs.now)}`}`,
            backendHealthDetail({ ...health, down: 0 }),
          )
        : counts || 'all healthy';
  return {
    ...base,
    tone: health.down > 0 ? 'bad' : health.degraded > 0 ? 'warn' : health.unknown > 0 ? 'unknown' : 'ok',
    detail: sentence(what, backendUseDetail(inputs.status.backends_by_use)),
    value: `${health.healthy}/${health.total}`,
  };
}

function streamsRow({ streams, streamHour, streamRates }: HealthInputs): HealthRow[] {
  const base = { key: 'streams', title: 'Streams', href: '#/streams' };
  if (!streams) return [unread(base.key, base.title, base.href)];
  if (streams.length === 0) return [];
  // One without a state is off, or not this node's to bind.
  const states = streams.flatMap((stream) => bindSummary(stream)?.state ?? []);
  const bound = states.filter((state) => state === 'bound').length;
  const failed = states.filter((state) => state === 'failed').length;
  const breaches = streamHour?.breaches.length ?? 0;
  return [
    {
      ...base,
      tone: failed > 0 || breaches > 0 ? 'bad' : bound < states.length ? 'unknown' : 'ok',
      detail: sentence(
        failed > 0
          ? `${failed} failed to bind`
          : bound < states.length
            ? `${states.length - bound} not listening yet`
            : states.length > 0
              ? 'listening'
              : 'none to listen for here',
        [
          streamHour?.successPct == null ? '' : `SLA ${streamHour.successPct.toFixed(2)}% over the last hour`,
          breaches > 0 ? `${breaches} below target` : '',
          streamRates.acceptedPerS === null ? '' : `${streamRates.acceptedPerS.toFixed(1)} new connections/s`,
        ]
          .filter((part) => part !== '')
          .join(', '),
      ),
      value: `${bound}/${states.length}`,
    },
  ];
}

/** Past this an expiry is not news: a self-signed certificate made here outlives the reader. */
const FAR_DAYS = 3650;

function certificatesRow({ status, certificates, now }: HealthInputs): HealthRow[] {
  const base = { key: 'certificates', title: 'Certificates', href: '#/certificates' };
  if (!status) return [unread(base.key, base.title, base.href)];
  const total = status.certificates_count;
  if (total === 0) return [];
  const { expired, critical, warning, thresholds } = certificateTiers(status);
  const due = critical + warning;
  const next = certificates?.length
    ? certificates.reduce((first, cert) => (Date.parse(cert.not_after) < Date.parse(first.not_after) ? cert : first)).not_after
    : null;
  const what =
    expired === 0 && due === 1 && next
      ? `1 expires ${expiryText(next, now)}`
      : expired + due > 0
        ? countsDetail([
            [expired, 'expired'],
            [due, `expiring within ${plural(warning > 0 ? thresholds.warningDays : thresholds.criticalDays, 'day')}`],
          ])
        : next && daysLeft(next, now) <= FAR_DAYS
          ? `next expiry ${expiryText(next, now)}`
          : 'none about to expire';
  return [
    {
      ...base,
      tone: expired + critical > 0 ? 'bad' : warning > 0 ? 'warn' : 'ok',
      detail: sentence(what, certificates ? certificateSources(certificates) : ''),
      value: `${total - expired - due}/${total}`,
    },
  ];
}

function probesRow({ probes, routeNames }: HealthInputs): HealthRow[] {
  const base = { key: 'probes', title: 'Probes', href: '#/probes' };
  if (!probes) return [unread(base.key, base.title, base.href)];
  const enabled = probes.filter((probe) => probe.enabled);
  if (enabled.length === 0) return [];
  const failing = failingProbes(probes);
  const idle = enabled.filter((probe) => !probe.running).length;
  return [
    {
      ...base,
      tone: failing.length > 0 ? 'bad' : idle > 0 ? 'warn' : 'ok',
      detail:
        sentence(
          failing.length === 1 ? `${probeText(failing[0].probe, routeNames)} failing` : failing.length > 1 ? `${failing.length} failing` : '',
          idle > 0 ? `${idle} not running, over the active probe limit` : '',
        ) || 'all passing',
      value: `${enabled.length - failing.length - idle}/${enabled.length}`,
    },
  ];
}

function workersRow({ workers }: HealthInputs): HealthRow[] {
  const base = { key: 'workers', title: 'Workers', href: '#/system' };
  if (!workers) return [unread(base.key, base.title, base.href)];
  if (workers.length === 0) return [];
  const healthy = workers.filter((worker) => worker.healthy).length;
  return [
    {
      ...base,
      tone: healthy < workers.length ? 'bad' : 'ok',
      detail: healthy < workers.length ? `${workers.length - healthy} unhealthy` : 'all healthy',
      value: `${healthy}/${workers.length}`,
    },
  ];
}

function channelsRow({ deliveries }: HealthInputs): HealthRow {
  const base = { key: 'channels', title: 'Alert channels', href: settingsSectionHref('notifications') };
  if (!deliveries) return unread(base.key, base.title, base.href);
  const enabled = deliveries.channels.filter((channel) => channel.enabled).length;
  if (enabled === 0) return { ...base, tone: 'warn', detail: 'none enabled: alerts reach no one', value: '0' };
  const failing = failingChannels(deliveries).length;
  const off = deliveries.channels.length - enabled;
  return {
    ...base,
    tone: failing > 0 ? 'warn' : 'ok',
    detail: sentence(failing > 0 ? `${failing} failing to deliver` : 'delivering', off > 0 ? `${off} not enabled` : ''),
    value: `${enabled - failing}/${enabled}`,
  };
}

function controlPlaneRow({ cluster }: HealthInputs): HealthRow[] {
  if (cluster?.role !== 'follower') return [];
  const connected = cluster.connection_state === 'connected';
  return [
    {
      key: 'control_plane',
      title: 'Control plane',
      tone: connected ? 'ok' : 'bad',
      detail: sentence(
        `${cluster.connection_state ?? 'not connected'}${cluster.control_plane ? `, ${cluster.control_plane}` : ''}`,
        `generation ${cluster.applied_config_generation} applied`,
      ),
      value: connected ? '1/1' : '0/1',
      href: '#/cluster',
    },
  ];
}

export function healthRows(inputs: HealthInputs): HealthRow[] {
  return [
    backendsRow(inputs),
    ...streamsRow(inputs),
    ...certificatesRow(inputs),
    ...probesRow(inputs),
    ...workersRow(inputs),
    channelsRow(inputs),
    ...controlPlaneRow(inputs),
  ];
}
