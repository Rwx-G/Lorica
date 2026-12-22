<script lang="ts">
  import { onMount } from 'svelte';
  import { navigate } from '../lib/router';
  import {
    api,
    type ApiResponse,
    type AutomationTokenResponse,
    type BanListResponse,
    type BlocklistStatus,
    type CacheStatsResponse,
    type CaptureRuleResponse,
    type CertificateResponse,
    type LoadTestProgress,
    type NotificationDeliveries,
    type PendingDnsChallenge,
    type ProbeConfigResponse,
    type RouteResponse,
    type SecuritySummary,
    type SlaSummary,
    type StatusResponse,
    type StreamBudgetView,
    type StreamSlaSummary,
    type StreamStatus,
    type SystemResponse,
    type WafStatsResponse,
    type WorkerStatus,
  } from '../lib/api';
  import { canReadFleet, canWriteRole, isSuperAdminRole } from '../lib/auth';
  import { clusterStatus, versionSkew, type DriftReport, type ReplicationStatus } from '../lib/cluster';
  import { formatBytes, formatDateTime } from '../lib/format';
  import {
    armedCaptures,
    backendHealth,
    backendHealthDetail,
    backendUseDetail,
    certificateSources,
    certificateTiers,
    countsDetail,
    databaseAgeMs,
    durationText,
    failingChannels,
    failingProbes,
    liveTokens,
    needsAttention,
    plural,
    routeSlaHour,
    securityWindowLabel,
    streamSamples,
    streamSlaHour,
    summedStreamRates,
    TOKEN_EXPIRY_NOTICE_DAYS,
    type AlertAcknowledgement,
    type AlertHistoryEntry,
    type StreamRateTotals,
  } from '../lib/overview';
  import { showToast } from '../lib/toast';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { bindSummary, type CounterSample } from '../lib/streams';
  import { usageTone } from '../lib/usage-tiers';
  import { settingsSectionHref } from '../lib/settings-sections';
  import Card from '../components/Card.svelte';
  import ThisNodeNote from '../components/ThisNodeNote.svelte';
  import { visibleInterval } from '../lib/visible-interval';
  import RefreshControl from '../components/RefreshControl.svelte';
  import Icon from '../components/Icon.svelte';

  let status = $state<StatusResponse | null>(null);
  let system = $state<SystemResponse | null>(null);
  let wafStats = $state<WafStatsResponse | null>(null);
  let routeSla = $state<SlaSummary[] | null>(null);
  let streamSla = $state<StreamSlaSummary[] | null>(null);
  let cacheStats = $state<CacheStatsResponse | null>(null);
  let bans = $state<BanListResponse | null>(null);
  let workers = $state<WorkerStatus[] | null>(null);
  let probes = $state<ProbeConfigResponse[] | null>(null);
  let streams = $state<StreamStatus[] | null>(null);
  /** For the renewal lines and the sources; the expiry tiers are the status's. */
  let certificates = $state<CertificateResponse[] | null>(null);
  let alerts = $state<AlertHistoryEntry[] | null>(null);
  let loadTest = $state<LoadTestProgress | null>(null);
  let blocklist = $state<BlocklistStatus | null>(null);
  /** Operator and above. */
  let streamBudget = $state<StreamBudgetView | null>(null);
  /** Operator and above. */
  let captures = $state<CaptureRuleResponse[] | null>(null);
  /** Operator and above. */
  let pendingDns = $state<PendingDnsChallenge[] | null>(null);
  let deliveries = $state<NotificationDeliveries | null>(null);
  let security = $state<SecuritySummary | null>(null);
  /** Operator and above, control plane only. */
  let drift = $state<DriftReport | null>(null);
  /** Operator and above, control plane only. */
  let replication = $state<ReplicationStatus | null>(null);
  /** SuperAdmin. */
  let tokens = $state<AutomationTokenResponse[] | null>(null);
  /** Read only while the getting-started guide is on screen, which is all that uses them. */
  let routes: RouteResponse[] = $state([]);
  let streamRates: StreamRateTotals = $state({ acceptedPerS: null, bytesPerS: null });
  let error = $state('');
  let loading = $state(true);
  let lastRefresh = $state<Date | null>(null);
  let now = $state(Date.now());

  // The previous reading of the stream counters, which are totals since
  // the process started: the rates shown are the difference between it
  // and the next one.
  let previousSamples = new Map<string, CounterSample>();

  /**
   * The reads that failed on the last refresh, by what they feed. A card
   * fed by one shows "-" rather than a zero, which on these cards reads
   * as "all clear" (no WAF event, no breach, a single process).
   */
  let failedReads: Record<string, string> = $state({});
  const failedList = $derived(Object.entries(failedReads));

  // Helper / getting started guide
  const HELPER_KEY = 'lorica_helper_dismissed';
  let helperDismissed = $state(localStorage.getItem(HELPER_KEY) === 'true');
  let helperClosing = $state(false);
  let expandedHelpers: Record<string, boolean> = $state({});

  // The guide walks through creating configuration, which a Viewer
  // cannot do and a follower receives from its control plane.
  const guideVisible = $derived(!helperDismissed && $canWriteRole && $clusterStatus?.role !== 'follower');

  function dismissHelper() {
    helperClosing = true;
    setTimeout(() => {
      helperDismissed = true;
      helperClosing = false;
      localStorage.setItem(HELPER_KEY, 'true');
    }, 300);
  }

  function toggleHelperDetail(key: string) {
    expandedHelpers[key] = !expandedHelpers[key];
  }

  // Auto-check setup steps based on live data
  let setupSteps = $derived.by(() => {
    if (!status) return [];
    return [
      {
        key: 'backend',
        done: status.backends_count > 0,
        label: 'Add a backend',
        summary: 'Your application server that Lorica will forward traffic to.',
        detail: 'A backend is the actual server running your application (e.g. 10.0.0.5:8080). Lorica acts as a middleman between your users and your backends, forwarding requests and returning responses. You can add multiple backends per route or stream for load balancing and failover.',
        route: '/backends',
      },
      {
        key: 'route',
        done: status.routes_count > 0 || (streams?.length ?? 0) > 0,
        label: 'Create a route or a stream',
        summary: 'Map a hostname, or a TCP or UDP port, to one or more backends.',
        detail: 'A route tells Lorica: "when someone visits app.example.com, send them to backend 10.0.0.5:8080". You define the hostname, path prefix, and which backends should receive traffic. A stream does the same for any TCP or UDP protocol on a port, without reading HTTP: a database, a message broker, DNS. Both support load balancing and health-aware failover.',
        route: '/routes',
      },
      {
        key: 'certificate',
        done: status.certificates_count > 0,
        label: 'Set up TLS certificates',
        summary: 'Enable HTTPS for your routes.',
        detail: 'TLS certificates encrypt traffic between your users and Lorica (HTTPS). You can upload your own certificates, generate self-signed ones for testing, provision them over ACME (Let\'s Encrypt or another ACME authority, through HTTP-01 or DNS-01 challenges), or issue them from an Active Directory Certificate Services authority. ACME and AD CS certificates renew themselves. Assign a certificate to a route to enable HTTPS.',
        route: '/certificates',
      },
      {
        key: 'waf',
        done: routes.some((r) => r.waf_enabled),
        label: 'Enable WAF protection',
        summary: 'Protect your routes against common web attacks.',
        detail: `The Web Application Firewall (WAF) inspects incoming requests for SQL injection, XSS, path traversal, SSRF, Log4Shell, and other attacks. Enable it per route in detection mode (log only) or blocking mode (reject with 403). Lorica includes ${wafStats ? `${wafStats.rule_count} ` : ''}built-in rules inspired by OWASP Core Rule Set.`,
        route: '/routes',
      },
      {
        key: 'ratelimit',
        done: routes.some((r) => r.rate_limit_rps !== null && r.rate_limit_rps !== undefined),
        label: 'Configure rate limiting',
        summary: 'Prevent abuse by limiting requests per IP.',
        detail: 'Rate limiting caps the number of requests a single IP can make per second to a route. Exceeding the limit returns 429 Too Many Requests. Repeated offenders are auto-banned temporarily. Configure per-route via rate_limit_rps and rate_limit_burst. Also supports global flood defense that halves all limits under extreme load.',
        route: '/routes',
      },
      {
        key: 'blocklist',
        done: blocklist?.enabled ?? false,
        label: 'Enable IP blocklist',
        summary: 'Block known malicious IPs automatically.',
        detail: `The IPv4 blocklist${blocklist && blocklist.ip_count > 0 ? ` holds ${blocklist.ip_count.toLocaleString()} IPs` : ' holds IPs'} flagged for scanning, brute-force, and botnet activity, refreshed from its source (the Data-Shield feed unless set otherwise on the Security page). Blocked IPs receive 403 before any route lookup or WAF evaluation. Toggle it on the Security page. You can also manually ban/unban individual IPs.`,
        route: '/security',
      },
      {
        key: 'logs',
        done: true,
        label: 'Monitor access logs',
        summary: 'Watch real-time traffic flowing through Lorica.',
        detail: 'The Logs page shows live access logs streamed via WebSocket. Each entry shows the client IP, method, path, status code, latency, and which route/backend handled the request. Use filters to find specific requests. Its stream table lists each stream connection or UDP session as it ends: client, backend, bytes each way and why it ended. In worker mode, logs are forwarded from all workers to the supervisor in real-time.',
        route: '/logs',
      },
      {
        key: 'sla',
        done: true,
        label: 'Track SLA and performance',
        summary: 'Monitor uptime, latency, and error rates per route and stream.',
        detail: 'SLA monitoring collects metrics from real traffic: success rate, average/p50/p95/p99 latency, and total requests per route, judged connections per stream. Data is aggregated in 1-minute buckets with rolling windows (1h, 24h, 7d, 30d). Set a target SLA per route or stream and get alerted when it drops below. Export data as CSV or JSON.',
        route: '/sla',
      },
      {
        key: 'probes',
        done: (probes?.length ?? 0) > 0,
        label: 'Set up active probes',
        summary: 'Synthetic health checks independent of real traffic.',
        detail: 'Active probes send HTTP requests to your backends at regular intervals (e.g. every 30s). Unlike passive SLA which only measures real user traffic, probes detect problems before users are affected - useful for low-traffic routes or scheduled maintenance windows.',
        route: '/probes',
      },
      {
        key: 'system',
        done: true,
        label: 'Review system settings',
        summary: 'Workers, notifications, global limits, and more.',
        detail: 'The Settings page lets you configure the notification channels that receive alerts such as a backend down, a certificate expiring or a stream failing to bind. Global settings include max connections and flood defense threshold. The System page shows worker health, CPU/memory, and process metrics.',
        route: '/settings',
      },
    ];
  });

  interface HelperTip {
    key: string;
    title: string;
    description: string;
  }

  const sectionHelpers: Record<string, HelperTip> = {
    traffic: {
      key: 'traffic',
      title: 'Traffic',
      description: 'What this node serves right now and over the last hour. HTTP requests in flight are the ones being forwarded to a backend at this moment. Stream rates are measured between two refreshes of this page. The SLA counts real traffic: the share of requests (routes) and judged connections (streams) that succeeded, against each one\'s target.',
    },
    inventory: {
      key: 'inventory',
      title: 'Routes, streams and backends',
      description: 'Routes map hostnames to backends; streams map TCP and UDP ports to backends. A backend is healthy, degraded (slow), down (unreachable) or unknown: not checked yet, or never checked actively (a backend only UDP streams use). Lorica takes unhealthy backends out of rotation.',
    },
    certificates: {
      key: 'certificates',
      title: 'Certificates',
      description: 'TLS certificates, by where they come from. The expiry tiers follow the warning and critical thresholds of the settings, the ones the expiry alert uses. ACME and AD CS certificates renew themselves; an uploaded one is renewed by hand.',
    },
    security: {
      key: 'security',
      title: 'Security',
      description: 'What this node refused. WAF events show detected or blocked attacks. Active bans are IPs temporarily blocked by the auto-ban system (triggered when an IP exceeds the rate limit threshold repeatedly). The IPv4 blocklist holds known malicious IPs. Bot challenges, AI crawler denials and GeoIP blocks appear once a route uses them; hover a card for the last 24 hours.',
    },
    fleet: {
      key: 'fleet',
      title: 'Fleet',
      description: 'The cluster this node belongs to. A control plane replicates its configuration to every follower; a follower serves what it last applied and receives changes while it is connected.',
    },
    operations: {
      key: 'operations',
      title: 'Operations',
      description: 'The machinery around the traffic: worker processes, active probes, the channels alerts are sent to, and, for the roles that hold them, traffic captures and automation tokens.',
    },
  };

  function formatUptime(seconds: number): string {
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
  }

  const attention = $derived(
    needsAttention({
      now,
      status,
      system,
      workers,
      routeSla,
      streamSla,
      streams,
      certificates,
      cluster: $clusterStatus,
      drift,
      replication,
      probes,
      alerts,
      captures,
      loadTest,
      tokens,
      streamBudget,
      pendingDns,
      deliveries,
      security,
      blocklist,
    }),
  );

  const routeHour = $derived(routeSla ? routeSlaHour(routeSla) : null);
  const streamHour = $derived(streamSla ? streamSlaHour(streamSla) : null);
  const health = $derived(status ? backendHealth(status) : null);
  const hasStreams = $derived((streams?.length ?? 0) > 0);
  const streamsBound = $derived((streams ?? []).filter((s) => bindSummary(s)?.state === 'bound').length);
  const streamsFailed = $derived((streams ?? []).some((s) => bindSummary(s)?.state === 'failed'));
  const streamActive = $derived((streams ?? []).reduce((sum, s) => sum + (s.counters?.active ?? 0), 0));
  const certTiers = $derived(status ? certificateTiers(status) : null);
  const workersUnhealthy = $derived((workers ?? []).filter((w) => !w.healthy).length);
  const probesEnabled = $derived((probes ?? []).filter((p) => p.enabled).length);
  const probesRunning = $derived((probes ?? []).filter((p) => p.running).length);
  const probesFailing = $derived(failingProbes(probes ?? []).length);
  const channelsEnabled = $derived((deliveries?.channels ?? []).filter((n) => n.enabled).length);
  const channelsFailing = $derived(deliveries ? failingChannels(deliveries).length : 0);
  const capturesArmed = $derived(captures ? armedCaptures(captures, now).length : 0);
  const tokensLive = $derived(tokens ? liveTokens(tokens, now) : []);
  const tokensExpiring = $derived(
    tokensLive.filter((t) => Date.parse(t.expires_at) - now <= TOKEN_EXPIRY_NOTICE_DAYS * 86_400_000).length,
  );
  const fleetNodes = $derived(($clusterStatus?.fleet ?? []).filter((n) => n.status === 'active'));
  const fleetSkewed = $derived(fleetNodes.filter((n) => versionSkew(n.version, $clusterStatus?.build_version)).length);

  const wafTopCategory = $derived.by(() => {
    if (!wafStats || wafStats.by_category_1h.length === 0) return null;
    return [...wafStats.by_category_1h].sort((a, b) => b.count - a.count)[0];
  });

  const hourLabel = $derived(security ? securityWindowLabel(security.last_hour, '1h', 3600) : '1h');
  const dayLabel = $derived(security ? securityWindowLabel(security.last_24h, 'over the last 24 hours', 86_400) : '');
  const geoBlocked = (counts: SecuritySummary['last_hour']) =>
    counts.geoip_blocked_requests + counts.geoip_refused_stream_connections;

  /** `GeoIP database built 12 days ago`, or why the age is unknown. */
  function databaseAge(name: string, database: SecuritySummary['geoip_database']): string | null {
    if (!database) return null;
    const age = databaseAgeMs(database, now);
    return age === null ? `${name} database: build date unknown` : `${name} database built ${durationText(age)} ago`;
  }

  /** `database 12 days old`: the short form, under a card whose title already names the database. */
  function databaseAgeShort(database: NonNullable<SecuritySummary['geoip_database']>): string {
    const age = databaseAgeMs(database, now);
    return age === null ? 'database age unknown' : `database ${durationText(age)} old`;
  }

  const bansByReason = $derived.by(() => {
    const counts: Record<string, number> = {};
    for (const ban of bans?.bans ?? []) counts[ban.reason] = (counts[ban.reason] ?? 0) + 1;
    return Object.entries(counts).map(([reason, count]) => `${reason}: ${count}`).join(', ');
  });

  /** The worse of the two disks, the one the header line shows. */
  const disk = $derived.by(() => {
    const disks = [system?.host.disk_root, system?.host.disk_data].filter((d) => d != null);
    return disks.length === 0 ? null : disks.reduce((worst, d) => (d.usage_percent > worst.usage_percent ? d : worst));
  });

  function percent(value: number | null): string {
    return value === null ? 'no traffic' : `${value.toFixed(2)}%`;
  }

  /** Whether the read feeding `what` failed on the last refresh. */
  function failed(what: string): boolean {
    return what in failedReads;
  }

  /** A read only this role may make, or none. */
  const NOT_READ: Promise<null> = Promise.resolve(null);

  async function settle<T extends Record<string, Promise<unknown>>>(reads: T): Promise<{ [K in keyof T]: Awaited<T[K]> }> {
    const entries = await Promise.all(Object.entries(reads).map(async ([key, read]) => [key, await read] as const));
    return Object.fromEntries(entries) as { [K in keyof T]: Awaited<T[K]> };
  }

  /**
   * Every read of a refresh, one per answer the page shows: a figure
   * another answer already carries is taken from it (the expiry tiers and
   * their thresholds from the status, the alert channels from their
   * deliveries), and the SLA overviews are asked for the hour alone,
   * the only window shown, since the server computes each row on request.
   */
  async function fetchAll() {
    try {
      const operator = $canWriteRole;
      const r = await settle({
        status: api.getStatus(),
        system: api.getSystem(),
        waf: api.getWafStats(),
        routeSla: api.getSlaOverview(undefined, '1h'),
        streamSla: api.getStreamSlaOverview(undefined, '1h'),
        cache: api.getCacheStats(),
        bans: api.listBans(),
        workers: api.getWorkers(),
        probes: api.listProbes(),
        streams: api.getStreamStatus(),
        certificates: api.listCertificates(),
        alerts: api.notificationHistory(),
        loadTest: api.getLoadTestStatus(),
        blocklist: api.getBlocklistStatus(),
        budget: operator ? api.getStreamBudget() : NOT_READ,
        captures: operator ? api.listCaptureRules() : NOT_READ,
        pendingDns: operator ? api.listPendingAcmeDnsManual() : NOT_READ,
        deliveries: api.notificationDeliveries(),
        security: api.getSecuritySummary(),
        drift: $canReadFleet ? api.getClusterDrift() : NOT_READ,
        replication: $canReadFleet ? api.getClusterReplication() : NOT_READ,
        tokens: $isSuperAdminRole ? api.listAutomationTokens() : NOT_READ,
        routes: guideVisible ? api.listRoutes() : NOT_READ,
      });

      if (r.status.error) {
        error = r.status.error.message;
        return;
      }

      const failures: Record<string, string> = {};
      const take = <T,>(what: string, res: ApiResponse<T> | null): T | null => {
        if (res?.error) failures[what] = res.error.message;
        return res?.data ?? null;
      };

      const at = Date.now();
      status = r.status.data ?? null;
      system = take('system', r.system);
      wafStats = take('WAF statistics', r.waf);
      routeSla = take('SLA overview', r.routeSla);
      streamSla = take('stream SLA overview', r.streamSla);
      cacheStats = take('cache statistics', r.cache);
      bans = take('bans', r.bans);
      workers = take('workers', r.workers)?.workers ?? null;
      probes = take('probes', r.probes);
      streams = take('streams', r.streams)?.streams ?? null;
      certificates = take('certificates', r.certificates)?.certificates ?? null;
      alerts = take('alert history', r.alerts)?.events ?? null;
      loadTest = take('load test', r.loadTest);
      blocklist = take('blocklist', r.blocklist);
      streamBudget = take('stream budget', r.budget);
      captures = take('capture rules', r.captures)?.rules ?? null;
      pendingDns = take('manual DNS-01 orders', r.pendingDns)?.pending ?? null;
      deliveries = take('alert deliveries', r.deliveries);
      security = take('security summary', r.security);
      drift = take('fleet drift', r.drift);
      replication = take('replication', r.replication);
      tokens = take('automation tokens', r.tokens)?.tokens ?? null;
      const guideRoutes = take('routes', r.routes);
      if (guideRoutes) routes = guideRoutes.routes;
      failedReads = failures;

      const samples = streamSamples(streams ?? [], at);
      streamRates = summedStreamRates(previousSamples, samples);
      previousSamples = samples;

      now = at;
      error = '';
      lastRefresh = new Date(at);
    } catch (e) {
      error = e instanceof Error ? e.message : 'Failed to load dashboard data';
    } finally {
      loading = false;
    }
  }

  /** The problem alerts the confirmation on screen would acknowledge, or none. */
  let acknowledging = $state<AlertAcknowledgement | null>(null);

  /**
   * Acknowledge, for every operator of this node, the problem alerts the
   * line counted: up to the newest one it showed, so an alert raised
   * since the last refresh stays counted. The history is read again
   * rather than patched here: which alerts the mark covers is the
   * server's answer.
   */
  async function acknowledgeProblemAlerts(covered: AlertAcknowledgement) {
    acknowledging = null;
    const res = await api.acknowledgeProblemAlerts(covered.upTo);
    if (res.error) {
      showToast(res.error.message, 'error');
      return;
    }
    showToast(`${plural(covered.count, 'problem alert')} acknowledged`, 'success');
    await fetchAll();
  }

  onMount(() => {
    void fetchAll();
    return visibleInterval(() => void fetchAll(), REFRESH_MS);
  });

  const refreshedEvery = `every ${REFRESH_MS / 1000}s`;
</script>

<script lang="ts" module>
  /** How often the page re-reads everything it shows. */
  export const REFRESH_MS = 30000;

  /** What the passive SLA counts, said wherever its figures are. */
  export const SLA_SCOPE =
    'Requests the passive SLA counts: a backend that refused, timed out or broke off counts as a failure; requests the proxy refused itself (WAF, ban, rate limit, configured status), WebSocket upgrades and client aborts are left out.';

  /** What the note on a control plane says is this node's. */
  export const NODE_SCOPE =
    "route, stream, backend and certificate counts and the fleet section are the fleet's; every traffic, health and usage figure is this node's.";
</script>

<div class="overview">
  <div class="page-header">
    <h1>Overview</h1>
    <div class="header-actions">
      <RefreshControl {lastRefresh} everyMs={REFRESH_MS} onrefresh={() => void fetchAll()} />
    </div>
  </div>

  {#if system}
    <p class="node-line">
      <a href="#/system">
        Lorica {system.proxy.version}, up {formatUptime(system.proxy.uptime_seconds)},
        CPU <span class="tone-{usageTone(system.host.cpu_usage_percent)}">{system.host.cpu_usage_percent.toFixed(0)}%</span>,
        memory <span class="tone-{usageTone(system.host.memory_usage_percent)}">{system.host.memory_usage_percent.toFixed(0)}%</span>{#if disk},
          disk <span class="tone-{usageTone(disk.usage_percent)}">{disk.usage_percent.toFixed(0)}%</span>{/if}
      </a>
    </p>
  {/if}

  <ThisNodeNote scope={NODE_SCOPE} />

  {#if error}
    <div class="error-banner">{error}</div>
  {:else if loading}
    <p class="loading">Loading the overview...</p>
  {:else}
    {#if failedList.length > 0}
      <div class="error-banner">
        Some figures could not be read and show "-":
        {failedList.map(([what, message]) => `${what} (${message})`).join(', ')}.
      </div>
    {/if}

    <!-- NEEDS ATTENTION -->
    <section class="attention" aria-label="Needs attention">
      <h2>Needs attention</h2>
      {#if attention.length === 0}
        <p class="all-clear">
          {failedList.length > 0 ? 'Nothing to report in the figures that could be read' : 'Nothing to report'}
        </p>
      {:else}
        <ul>
          {#each attention as line (line.kind)}
            <li>
              <a class="attention-line {line.level}" href={line.href} title={line.detail ?? ''}>{line.text}</a>
              <!-- `canWriteRole`, not `canWrite`: the alerts are this node's,
                   and authorize.rs admits the acknowledgement on a follower. -->
              {#if line.acknowledge && $canWriteRole}
                {@const covered = line.acknowledge}
                <button class="btn btn-secondary btn-sm" onclick={() => (acknowledging = covered)}>Acknowledge</button>
              {/if}
            </li>
          {/each}
        </ul>
      {/if}
    </section>

    {#if acknowledging}
      {@const covered = acknowledging}
      <ConfirmDialog
        title="Acknowledge Problem Alerts"
        message={`Acknowledge ${plural(covered.count, 'problem alert')} of this node, the newest raised ${formatDateTime(covered.upTo)}, for every operator? The line clears until a new problem alert is raised; the notification history keeps them, marked acknowledged.`}
        confirmLabel="Acknowledge"
        confirmStyle="primary"
        onconfirm={() => void acknowledgeProblemAlerts(covered)}
        oncancel={() => (acknowledging = null)}
      />
    {/if}

    <!-- GETTING STARTED GUIDE -->
    {#if guideVisible}
      <div class="helper-banner" class:closing={helperClosing}>
        <div class="helper-banner-header">
          <div>
            <h2>Welcome to Lorica</h2>
            <p class="helper-subtitle">A reverse proxy sits between your users and your application servers. It handles TLS, load balancing, caching, rate limiting, and security - so your apps don't have to. Follow these steps to get started:</p>
          </div>
          <button class="btn-icon" onclick={dismissHelper} title="Dismiss" aria-label="Dismiss guide"><Icon name="x" size={18} /></button>
        </div>
        <ol class="setup-steps">
          {#each setupSteps as step (step.key)}
            <li class="setup-step" class:done={step.done}>
              <div class="step-row">
                <span class="step-check">{step.done ? '✓' : '○'}</span>
                <div class="step-content">
                  <button class="step-toggle" onclick={() => toggleHelperDetail(step.key)}>
                    <strong>{step.label}</strong>
                    <span class="step-summary">{step.summary}</span>
                    <span class="chevron" class:expanded={expandedHelpers[step.key]}></span>
                  </button>
                  <div class="detail-anim" class:open={expandedHelpers[step.key]}>
                    <p class="step-detail">{step.detail}</p>
                  </div>
                </div>
                <button class="btn btn-primary btn-sm" onclick={() => navigate(step.route)}>Go</button>
              </div>
            </li>
          {/each}
        </ol>
        <label class="dismiss-label">
          <input type="checkbox" onchange={dismissHelper} />
          Don't show this again
        </label>
      </div>
    {/if}

    {#snippet sectionHeader(key: string)}
      <div class="section-header-row">
        <h2 class="section-header">{sectionHelpers[key].title}</h2>
        <button class="helper-toggle" class:active={expandedHelpers[`section-${key}`]} onclick={() => toggleHelperDetail(`section-${key}`)} title="What is this?">?</button>
      </div>
      <div class="detail-anim" class:open={expandedHelpers[`section-${key}`]}>
        <div class="detail-anim-inner">
          <p class="section-helper-text">{sectionHelpers[key].description}</p>
        </div>
      </div>
    {/snippet}

    <!-- TRAFFIC -->
    <div class="section-group">
      {@render sectionHeader('traffic')}
      <div class="card-grid">
        <Card
          title="Requests In Flight"
          value={system ? system.proxy.active_connections : '-'}
          href="#/logs"
          tooltip="HTTP requests being forwarded to a backend right now, on this node"
        />
        {#if hasStreams}
          <Card
            title="Stream Connections"
            value={streamActive}
            href="#/streams"
            detail={streamRates.acceptedPerS === null
              ? 'rates after the next refresh'
              : `${streamRates.acceptedPerS.toFixed(1)} new/s, ${formatBytes(streamRates.bytesPerS ?? 0)}/s`}
            tooltip="Open stream connections and UDP sessions on this node; the rates are measured between the last two refreshes ({refreshedEvery})"
          />
        {/if}
        <Card
          title="Route SLA (1h)"
          value={routeHour ? percent(routeHour.successPct) : '-'}
          color={routeHour && routeHour.breaches.length > 0 ? 'red' : routeHour?.successPct != null ? 'green' : 'default'}
          detail={routeHour ? `breaches ${routeHour.breaches.length}/${routeHour.routes}, ${plural(routeHour.requests, 'request')}` : undefined}
          href="#/sla"
          tooltip="Successful requests over SLA requests, every route together; a breach is a route below its own target. {SLA_SCOPE}"
        />
        {#if hasStreams}
          <Card
            title="Stream SLA (1h)"
            value={streamHour ? percent(streamHour.successPct) : '-'}
            color={streamHour && streamHour.breaches.length > 0 ? 'red' : streamHour?.successPct != null ? 'green' : 'default'}
            detail={streamHour ? `breaches ${streamHour.breaches.length}/${streamHour.streams}, ${plural(streamHour.judged, 'connection')}` : undefined}
            href="#/sla"
            tooltip="Successful connections over judged connections, every stream together; a breach is a stream below its own target"
          />
        {/if}
        <Card
          title="Avg Latency (1h)"
          value={routeHour?.avgLatencyMs != null ? `${routeHour.avgLatencyMs.toFixed(0)} ms` : '-'}
          href="#/sla"
          tooltip="Mean latency of the SLA requests, every route together. {SLA_SCOPE}"
        />
        {#if cacheStats && cacheStats.total > 0}
          <Card
            title="Cache Hit Rate"
            value="{cacheStats.hit_rate.toFixed(1)}%"
            detail="since start, {plural(cacheStats.total, 'lookup')}"
            href="#/routes"
            tooltip="Responses served from the HTTP cache since this process started"
          />
        {/if}
      </div>
    </div>

    <!-- ROUTES, STREAMS AND BACKENDS -->
    <div class="section-group">
      {@render sectionHeader('inventory')}
      <div class="card-grid">
        <Card title="Routes" value={status?.routes_count ?? '-'} href="#/routes" />
        {#if hasStreams && streams}
          <Card
            title="Streams"
            value={streams.length}
            detail="bound {streamsBound}/{streams.length}"
            color={streamsFailed ? 'red' : 'default'}
            href="#/streams"
          />
        {/if}
        {#if health && status}
          <Card
            title="Backends Healthy"
            value="{health.healthy}/{health.total}"
            detail={[backendHealthDetail(health), backendUseDetail(status.backends_by_use)]}
            color={health.down > 0 ? 'red' : health.degraded > 0 ? 'orange' : health.total > 0 && health.healthy === health.total ? 'green' : 'default'}
            href="#/backends"
            tooltip="Unknown: not checked yet, or never checked actively (a backend only UDP streams use). Draining: being removed, counted in its health too."
          />
        {/if}
      </div>
    </div>

    <!-- CERTIFICATES -->
    {#if status && certTiers && status.certificates_count > 0}
      <div class="section-group">
        {@render sectionHeader('certificates')}
        <div class="card-grid">
          <Card
            title="Certificates"
            value={status.certificates_count}
            detail={certificates ? certificateSources(certificates) : undefined}
            href="#/certificates"
          />
          <Card
            title="Expiring"
            value={certTiers.expired + certTiers.critical + certTiers.warning}
            detail={countsDetail([[certTiers.expired, 'expired'], [certTiers.critical, 'critical'], [certTiers.warning, 'warning']]) ||
              `none within ${plural(certTiers.thresholds.warningDays, 'day')}`}
            color={certTiers.expired + certTiers.critical > 0 ? 'red' : certTiers.warning > 0 ? 'orange' : 'green'}
            href="#/certificates"
            tooltip="Critical within {plural(certTiers.thresholds.criticalDays, 'day')}, warning within {plural(certTiers.thresholds.warningDays, 'day')}, the thresholds of the settings"
          />
        </div>
      </div>
    {/if}

    <!-- SECURITY -->
    <div class="section-group">
      {@render sectionHeader('security')}
      <div class="card-grid">
        {#if wafStats}
          <Card
            title="WAF Events (1h)"
            value={wafStats.total_1h}
            detail={wafTopCategory ? `top: ${wafTopCategory.category} (${wafTopCategory.count})` : undefined}
            href="#/security"
            tooltip="WAF events in the last hour on this node, refreshed {refreshedEvery}"
          />
        {:else}
          <Card title="WAF Events (1h)" value="-" href="#/security" tooltip="The WAF statistics could not be read" />
        {/if}
        <Card
          title="Active Bans"
          value={bans ? bans.total : '-'}
          href="#/security"
          tooltip={bansByReason ? `By reason: ${bansByReason}` : 'Clients banned on this node right now'}
        />
        {#if blocklist?.enabled}
          <Card
            title="Blocklist IPs"
            value={blocklist.ip_count.toLocaleString()}
            detail={blocklist.last_refreshed_at
              ? `refreshed ${durationText(now - Date.parse(blocklist.last_refreshed_at))} ago`
              : 'not loaded yet'}
            href="#/security"
          />
        {/if}
        {#if security && security.last_24h.bot_challenges_shown > 0}
          <Card
            title="Bot Challenges ({hourLabel})"
            value={security.last_hour.bot_challenges_shown}
            detail="{security.last_hour.bot_challenges_solved} solved"
            href="#/routes"
            tooltip="Challenges served on this node; {dayLabel}: {security.last_24h.bot_challenges_shown} served, {security.last_24h.bot_challenges_solved} solved, {security.last_24h.bot_challenges_failed} failed"
          />
        {/if}
        {#if security && security.last_24h.ai_crawlers_denied > 0}
          <Card
            title="AI Crawlers ({hourLabel})"
            value={security.last_hour.ai_crawlers_denied}
            detail="denied"
            href={settingsSectionHref('ai_crawlers')}
            tooltip="AI crawler requests this node refused; {dayLabel}: {security.last_24h.ai_crawlers_denied}"
          />
        {/if}
        {#if security?.geoip_database}
          <Card
            title="GeoIP Blocks ({hourLabel})"
            value={geoBlocked(security.last_hour)}
            detail={databaseAgeShort(security.geoip_database)}
            href="#/routes"
            tooltip={[
              `Requests and stream connections this node refused by country; ${dayLabel}: ${geoBlocked(security.last_24h)}`,
              databaseAge('ASN', security.asn_database),
            ]
              .filter((part) => part !== null)
              .join('. ')}
          />
        {/if}
      </div>
    </div>

    <!-- FLEET -->
    {#if $clusterStatus?.role === 'control_plane'}
      <div class="section-group">
        {@render sectionHeader('fleet')}
        <div class="card-grid">
          <Card
            title="Nodes Connected"
            value="{fleetNodes.filter((n) => n.connected).length}/{fleetNodes.length}"
            color={fleetNodes.some((n) => !n.connected) ? 'red' : 'green'}
            detail={fleetSkewed > 0 ? `${plural(fleetSkewed, 'node')} on another version` : undefined}
            href="#/cluster"
          />
          {#if drift}
            <Card
              title="Nodes In Sync"
              value="{drift.in_sync}/{drift.in_sync + drift.drifted.length}"
              color={drift.drifted.length > 0 ? 'orange' : 'green'}
              detail={replication?.last
                ? `generation ${drift.current_generation}, last round ${replication.last.aborted ? 'aborted' : 'committed'}`
                : `generation ${drift.current_generation}`}
              href="#/cluster"
            />
          {/if}
        </div>
      </div>
    {:else if $clusterStatus?.role === 'follower'}
      <div class="section-group">
        {@render sectionHeader('fleet')}
        <div class="card-grid">
          <Card
            title="Control Plane"
            value={$clusterStatus.connection_state ?? 'unknown'}
            color={$clusterStatus.connection_state === 'connected' ? 'green' : 'red'}
            detail={$clusterStatus.control_plane ?? undefined}
            href="#/cluster"
          />
          <Card title="Applied Generation" value={$clusterStatus.applied_config_generation} href="#/cluster" />
        </div>
      </div>
    {/if}

    <!-- OPERATIONS -->
    <div class="section-group">
      {@render sectionHeader('operations')}
      <div class="card-grid">
        {#if failed('workers')}
          <Card title="Workers Healthy" value="-" href="#/system" tooltip="The worker list could not be read" />
        {:else if workers && workers.length > 0}
          <Card
            title="Workers Healthy"
            value="{workers.length - workersUnhealthy}/{workers.length}"
            color={workersUnhealthy > 0 ? 'red' : 'green'}
            href="#/system"
          />
        {/if}
        {#if failed('probes')}
          <Card title="Probes Running" value="-" href="#/probes" tooltip="The probes could not be read" />
        {:else if probesEnabled > 0}
          <Card
            title="Probes Running"
            value="{probesRunning}/{probesEnabled}"
            detail={probesFailing > 0 ? `${probesFailing} failing` : undefined}
            color={probesFailing > 0 ? 'red' : probesRunning < probesEnabled ? 'orange' : 'green'}
            href="#/probes"
            tooltip="Enabled probes this node's scheduler runs, within the active probe limit; failing: the newest run did not get the expected status"
          />
        {/if}
        <Card
          title="Alert Channels"
          value={deliveries ? channelsEnabled : '-'}
          detail={deliveries
            ? `enabled, of ${deliveries.channels.length}${channelsFailing > 0 ? `; ${channelsFailing} failing` : ''}`
            : undefined}
          color={deliveries && (channelsEnabled === 0 || channelsFailing > 0) ? 'orange' : 'default'}
          href={settingsSectionHref('notifications')}
        />
        {#if capturesArmed > 0}
          <Card title="Captures Recording" value={capturesArmed} color="orange" href="#/capture" />
        {/if}
        {#if tokensLive.length > 0}
          <Card
            title="Automation Tokens"
            value={tokensLive.length}
            detail={tokensExpiring > 0 ? `${tokensExpiring} expiring within ${plural(TOKEN_EXPIRY_NOTICE_DAYS, 'day')}` : undefined}
            color={tokensExpiring > 0 ? 'orange' : 'default'}
            href={settingsSectionHref('automation_tokens')}
          />
        {/if}
      </div>
    </div>
  {/if}
</div>

<style>
  .overview {
    max-width: none;
  }

  .section-group {
    margin-top: var(--space-5);
  }

  .section-group:first-child {
    margin-top: 0;
  }

  .section-header {
    flex: 1;
    margin: 0;
    padding: var(--space-2) var(--space-3);
    background: var(--color-bg-input);
    border-radius: var(--radius-md);
    font-size: 0.875rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    font-weight: 600;
    color: var(--color-text-heading);
  }

  .node-line {
    margin: 0 0 var(--space-3);
    font-size: var(--text-sm);
  }

  .node-line a {
    color: var(--color-text-muted);
    text-decoration: none;
  }

  .node-line a:hover {
    color: var(--color-primary);
  }

  .tone-green { color: var(--color-green-text); }
  .tone-orange { color: var(--color-orange-text); }
  .tone-red { color: var(--color-red-text); }

  /* Needs attention */

  .attention {
    margin-bottom: var(--space-5);
    padding: var(--space-3) var(--space-4);
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-xl);
  }

  .attention h2 {
    margin: 0 0 var(--space-2);
    font-size: 0.875rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    font-weight: 600;
    color: var(--color-text-heading);
  }

  .attention ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .attention li {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .attention-line {
    flex: 1;
    display: block;
    padding: var(--space-1) var(--space-3);
    border-left: 3px solid;
    border-radius: var(--radius-md);
    text-decoration: none;
    font-size: var(--text-md);
  }

  .attention-line.red {
    border-left-color: var(--color-red);
    color: var(--color-red-text);
    background: rgba(239, 68, 68, 0.08);
  }

  .attention-line.orange {
    border-left-color: var(--color-orange);
    color: var(--color-orange-text);
    background: rgba(245, 158, 11, 0.08);
  }

  .attention-line:hover {
    text-decoration: underline;
  }

  .all-clear {
    margin: 0;
    color: var(--color-green-text);
  }

  /* Every row as tall as the tallest card, so a card with a second
     detail line does not stand out from the others of its group. */
  .card-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(180px, 1fr));
    grid-auto-rows: 1fr;
    gap: var(--space-3);
  }

  /* Animations */

  .detail-anim {
    display: grid;
    grid-template-rows: 0fr;
    transition: grid-template-rows 0.35s ease;
  }

  .detail-anim:not(.open) {
    pointer-events: none;
  }

  .detail-anim.open {
    grid-template-rows: 1fr;
  }

  .detail-anim-inner {
    overflow: hidden;
    min-height: 0;
  }

  /* Helper / Getting Started banner */

  .helper-banner {
    animation: banner-in 0.3s ease-out;
    background: var(--color-primary-subtle);
    border: 1px solid var(--color-primary);
    border-radius: var(--radius-xl);
    padding: var(--space-5);
    margin-bottom: var(--space-4);
  }

  .helper-banner.closing {
    animation: banner-out 0.3s ease-in forwards;
  }

  @keyframes banner-in {
    from { opacity: 0; transform: translateY(-1rem); }
    to { opacity: 1; transform: translateY(0); }
  }

  @keyframes banner-out {
    from { opacity: 1; transform: translateY(0); }
    to { opacity: 0; transform: translateY(-1rem); }
  }

  .helper-banner-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: var(--space-4);
  }

  .helper-banner-header h2 {
    margin: 0 0 var(--space-1);
    font-size: 1.125rem;
    color: var(--color-text-heading);
  }

  .helper-subtitle {
    margin: 0;
    font-size: var(--text-md);
    color: var(--color-text-muted);
    line-height: 1.5;
  }

  .helper-banner .btn-icon {
    flex-shrink: 0;
  }

  .setup-steps {
    list-style: none;
    padding: 0;
    margin: var(--space-4) 0 var(--space-3);
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .setup-step {
    border-radius: var(--radius-md);
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    padding: var(--space-2) var(--space-4);
  }

  .setup-step.done {
    border-left: 3px solid var(--color-green);
  }

  .step-row {
    display: flex;
    align-items: first baseline;
    gap: var(--space-3);
  }

  .step-check {
    flex-shrink: 0;
    font-size: 0.875rem;
    line-height: 1;
  }

  .setup-step.done .step-check {
    color: var(--color-green);
    font-weight: 700;
  }

  .step-content {
    flex: 1;
    min-width: 0;
  }

  .step-toggle {
    display: inline;
    background: none;
    border: none;
    padding: 0;
    cursor: pointer;
    text-align: left;
    color: var(--color-text);
    font-size: var(--text-md);
  }

  .step-toggle strong {
    color: var(--color-text-heading);
    margin-right: var(--space-2);
  }

  .step-summary {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }

  .chevron {
    display: inline-block;
    font-size: 0.625rem;
    transition: transform var(--transition-fast);
    color: var(--color-text-muted);
  }

  .chevron::after {
    content: '\25BC';
  }

  .chevron.expanded {
    transform: rotate(180deg);
  }

  .step-detail {
    margin: 0;
    font-size: var(--text-sm);
    color: var(--color-text-muted);
    line-height: 1.5;
  }

  .step-row .btn {
    flex-shrink: 0;
  }

  .dismiss-label {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    font-size: var(--text-sm);
    color: var(--color-text-muted);
    cursor: pointer;
  }

  .dismiss-label input {
    accent-color: var(--color-primary);
  }

  /* Section helper toggle */

  .section-header-row {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    margin-bottom: var(--space-2);
  }

  .helper-toggle {
    flex-shrink: 0;
    width: 1.5rem;
    height: 1.5rem;
    border-radius: 50%;
    border: 1px solid var(--color-primary);
    background: none;
    color: var(--color-primary);
    font-size: 0.75rem;
    font-weight: 700;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    transition: background-color var(--transition-fast), color var(--transition-fast);
  }

  .helper-toggle:hover,
  .helper-toggle.active {
    background: var(--color-primary);
    color: white;
  }

  .section-helper-text {
    margin: 0 0 var(--space-2) 0;
    padding: var(--space-3);
    font-size: var(--text-sm);
    color: var(--color-text-muted);
    line-height: 1.5;
    background: var(--color-primary-subtle);
    border-radius: var(--radius-md);
    border-left: 3px solid var(--color-primary);
  }
</style>
