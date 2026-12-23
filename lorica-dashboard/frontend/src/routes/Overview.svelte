<script lang="ts">
  import { onMount } from 'svelte';
  import { get } from 'svelte/store';
  import {
    api,
    TRAFFIC_LOCAL_NODE,
    TRAFFIC_NO_ROUTE,
    type ApiResponse,
    type AutomationTokenResponse,
    type BackendResponse,
    type BanListResponse,
    type BlocklistStatus,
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
    type TrafficInterval,
    type TrafficNode,
    type WafStatsResponse,
    type WorkerStatus,
  } from '../lib/api';
  import { canReadFleet, canWriteRole, isSuperAdminRole } from '../lib/auth';
  import {
    ALL_FOLLOWERS,
    clusterStatus,
    gaugePercent,
    isControlPlane,
    versionSkew,
    type ClusterNodeResponse,
    type DriftReport,
    type ReplicationStatus,
  } from '../lib/cluster';
  import { formatBytes, formatDateTime } from '../lib/format';
  import {
    durationText,
    liveTokens,
    needsAttention,
    plural,
    securityWindowLabel,
    streamSamples,
    streamSlaHour,
    summedStreamRates,
    TOKEN_EXPIRY_NOTICE_DAYS,
    type AlertAcknowledgement,
    type AlertHistoryEntry,
    type StreamRateTotals,
  } from '../lib/overview';
  import { healthRows } from '../lib/overview-health';
  import { selectionOf, selectionQuery, type OverviewSelection } from '../lib/overview-selection';
  import { historyNodeName, historyRouteName, NO_ROUTE_NAME, nodeRows, routeNames, routeRows, type NodeRow } from '../lib/overview-tables';
  import { logsHref, routeSlaHref } from '../lib/route-links';
  import { hash, replaceQuery, splitHash } from '../lib/router';
  import { settingsSectionHref } from '../lib/settings-sections';
  import type { CounterSample } from '../lib/streams';
  import { showToast } from '../lib/toast';
  import {
    belowTarget,
    comparisonOf,
    DEFAULT_SLA_TARGET_PCT,
    middleText,
    notComparable,
    percentText,
    shortText,
    trafficBytesText,
    wholeText,
    type MetricId,
    type TrafficView,
  } from '../lib/traffic-figures';
  import {
    apiEdges,
    clockText,
    earlierUntil,
    HOUR,
    periodText,
    rangePeriod,
    readableZoom,
    sinceText,
    zoomPeriod,
    type Period,
  } from '../lib/traffic-periods';
  import { usageTone } from '../lib/usage-tiers';
  import { visibleInterval } from '../lib/visible-interval';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import AttentionBar from '../components/overview/AttentionBar.svelte';
  import FigureStrip, { type Figure } from '../components/overview/FigureStrip.svelte';
  import FilterBar from '../components/overview/FilterBar.svelte';
  import GettingStarted, { type SetupStep } from '../components/overview/GettingStarted.svelte';
  import HealthPanel from '../components/overview/HealthPanel.svelte';
  import NodesTable from '../components/overview/NodesTable.svelte';
  import RoutesTable from '../components/overview/RoutesTable.svelte';
  import TrafficCharts, { type LogLink } from '../components/overview/TrafficCharts.svelte';

  let status = $state<StatusResponse | null>(null);
  let system = $state<SystemResponse | null>(null);
  let wafStats = $state<WafStatsResponse | null>(null);
  let routeSla = $state<SlaSummary[] | null>(null);
  let streamSla = $state<StreamSlaSummary[] | null>(null);
  let bans = $state<BanListResponse | null>(null);
  let workers = $state<WorkerStatus[] | null>(null);
  let probes = $state<ProbeConfigResponse[] | null>(null);
  let streams = $state<StreamStatus[] | null>(null);
  /** For the renewal lines, the sources and the names; the expiry tiers are the status's. */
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
  /** Operator and above, control plane only: what each node uses of its host. */
  let roster = $state<ClusterNodeResponse[] | null>(null);
  /** SuperAdmin. */
  let tokens = $state<AutomationTokenResponse[] | null>(null);
  /** Read only while a backend is in trouble, to name it. */
  let backends = $state<BackendResponse[] | null>(null);
  let routes = $state<RouteResponse[]>([]);
  let streamRates = $state<StreamRateTotals>({ acceptedPerS: null, bytesPerS: null });

  // The previous reading of the stream counters, which are totals since
  // the process started: the rates shown are the difference between it
  // and the next one.
  let previousSamples = new Map<string, CounterSample>();

  /**
   * The reads that failed on the last refresh, by what they feed. A
   * figure fed by one shows "-" rather than a zero, which on this page
   * reads as "all clear" (no ban, no breach, a single process).
   */
  let failedReads = $state<Record<string, string>>({});
  /** The same for the reads of a control plane alone. */
  let failedFleetReads = $state<Record<string, string>>({});
  const failedList = $derived(Object.entries({ ...failedReads, ...failedFleetReads }));

  let now = $state(Date.now());

  // ---- What is shown ----

  let selection = $state<OverviewSelection>(selectionOf(splitHash(get(hash)).query));
  /** The stretch of time zoomed into, in place of the range. Not in the URL: it only moves away. */
  let zoom = $state<Period | null>(null);
  const period = $derived(zoom ?? rangePeriod(selection.range, now));

  function select(change: Partial<OverviewSelection>) {
    replaceQuery(selectionQuery({ ...selection, ...change }));
  }

  function selectRange(range: OverviewSelection['range']) {
    const zoomed = zoom !== null;
    zoom = null;
    if (range !== selection.range) select({ range });
    else if (zoomed) void readHistory();
  }

  function zoomInto(interval: TrafficInterval) {
    if (!view) return;
    zoom = zoomPeriod(view.period, interval.start * 1000, interval.end * 1000, view.now) ?? zoom;
    void readHistory();
  }

  function unzoom() {
    zoom = null;
    void readHistory();
  }

  const controlPlane = $derived(isControlPlane($clusterStatus));
  const followers = $derived(controlPlane ? ($clusterStatus?.fleet ?? []).filter((node) => node.status === 'active') : []);
  /** A control plane is not told its own name. */
  const localName = $derived($clusterStatus?.node_name ?? 'This node');
  const nodeOptions = $derived(
    followers.length === 0
      ? []
      : [{ id: TRAFFIC_LOCAL_NODE, name: localName }, ...followers.map((node) => ({ id: node.node_id, name: node.name }))],
  );

  // A link may name a node that has left, or be opened on another node.
  $effect(() => {
    if ($clusterStatus && selection.node !== '' && !nodeOptions.some((node) => node.id === selection.node)) select({ node: '' });
  });

  const nodeName = (node: TrafficNode) => historyNodeName(node, localName);

  const names = $derived(routeNames(routes));
  const routeName = (id: string) => historyRouteName(id, names, routesListed);
  const routeOptions = $derived([
    ...routes.map((route) => ({ id: route.id, name: names.get(route.id) ?? '' })).sort((a, b) => a.name.localeCompare(b.name)),
    { id: TRAFFIC_NO_ROUTE, name: NO_ROUTE_NAME },
  ]);
  const chosenRoute = $derived(routes.find((route) => route.id === selection.route));
  const routeLinks = $derived(
    chosenRoute
      ? [
          { label: 'Open route', href: '#/routes' },
          { label: 'SLA', href: routeSlaHref(chosenRoute.id) },
          { label: 'Logs', href: logsHref({ hostname: chosenRoute.hostname }) },
        ]
      : [],
  );

  const targets = $derived(new Map((routeSla ?? []).map((sla) => [sla.route_id, sla.target_pct])));
  const targetPct = $derived(targets.get(selection.route) ?? DEFAULT_SLA_TARGET_PCT);

  // ---- The traffic history ----

  let view = $state<TrafficView | null>(null);
  let historyLoading = $state(true);
  /** Why the figures asked for could not be read, when others are on screen or none. */
  let historyError = $state('');
  let viewKey = '';
  let ticket = 0;

  /** A read only this role may make, or none. */
  const NOT_READ: Promise<null> = Promise.resolve(null);

  /** The failure, `''` when the figures on screen are the ones asked for. */
  async function readHistory(): Promise<string> {
    const asked = ++ticket;
    const at = Date.now();
    const { node, route, compare } = selection;
    if (zoom) zoom = readableZoom(zoom, at);
    const wanted = zoom ?? rangePeriod(selection.range, at);
    const key = JSON.stringify([selection, zoom?.edges[0] ?? null, zoom?.step ?? null]);
    const until = earlierUntil(wanted, at);
    const filter = { ...(route ? { route } : {}), ...(node ? { node } : {}) };
    historyLoading = key !== viewKey;
    const [current, earlier] = await Promise.all([
      api.getTrafficHistory({ edges: apiEdges(wanted.edges), ...filter }),
      compare
        ? api.getTrafficHistory({ edges: apiEdges(wanted.earlierEdges), ...(until === undefined ? {} : { until: until / 1000 }), ...filter })
        : NOT_READ,
    ]);
    // A later choice is on its way: its answer is the one to show.
    if (asked !== ticket) return '';
    historyLoading = false;
    const failure = current.error ?? earlier?.error;
    if (failure || !current.data) {
      const message = failure?.message ?? 'the answer was empty';
      if (key !== viewKey) historyError = message;
      return message;
    }
    historyError = '';
    viewKey = key;
    view = {
      period: wanted,
      now: at,
      node,
      route,
      history: current.data,
      earlier: earlier?.data ?? null,
      earlierUntilS: (until ?? wanted.earlierEdges[wanted.earlierEdges.length - 1]) / 1000,
    };
    await nameRoutes();
    return '';
  }

  let routesReadAt = 0;
  /** Whether the last read of the routes was answered. */
  let routesListed = $state(false);
  /** The route ids already looked for, so a deleted route is not looked for at every refresh. */
  let soughtRoutes: string[] = [];

  async function readRoutes() {
    const res = await api.listRoutes();
    routesListed = !res.error;
    if (!res.error) {
      routes = res.data?.routes ?? [];
      routesReadAt = Date.now();
    }
    return res;
  }

  async function nameRoutes() {
    const unknown = (view?.history.routes ?? [])
      .map((route) => route.route_id)
      .filter((id) => id !== TRAFFIC_NO_ROUTE && !names.has(id) && !soughtRoutes.includes(id));
    if (unknown.length === 0) return;
    soughtRoutes = [...soughtRoutes, ...unknown];
    await readRoutes();
  }

  // ---- The other reads ----

  async function settle<T extends Record<string, Promise<unknown>>>(reads: T): Promise<{ [K in keyof T]: Awaited<T[K]> }> {
    const entries = await Promise.all(Object.entries(reads).map(async ([key, read]) => [key, await read] as const));
    return Object.fromEntries(entries) as { [K in keyof T]: Awaited<T[K]> };
  }

  /** Takes the data of the answers and keeps the failures, by what each feeds. */
  function taker() {
    const failures: Record<string, string> = {};
    const take = <T,>(what: string, res: ApiResponse<T> | null): T | null => {
      if (res?.error) failures[what] = res.error.message;
      return res?.data ?? null;
    };
    return { failures, take };
  }

  let fleetAsked = false;

  /** What an Operator of a control plane reads of its followers. */
  async function readFleet() {
    const allowed = $canReadFleet;
    fleetAsked = allowed;
    const r = await settle({
      drift: allowed ? api.getClusterDrift() : NOT_READ,
      replication: allowed ? api.getClusterReplication() : NOT_READ,
      roster: allowed ? api.listClusterNodes() : NOT_READ,
    });
    const { failures, take } = taker();
    drift = take('fleet drift', r.drift);
    replication = take('replication', r.replication);
    roster = take('node resources', r.roster);
    failedFleetReads = failures;
  }

  /**
   * Every other read of a refresh, one per answer the page shows: a
   * figure another answer already carries is taken from it (the expiry
   * tiers and their thresholds from the status, the alert channels from
   * their deliveries), and the SLA overviews are asked for the hour
   * alone, the only window shown, since the server computes each row on
   * request. Returns the failure of the status, without which nothing
   * else is worth showing.
   */
  async function readState(): Promise<string> {
    const operator = $canWriteRole;
    const r = await settle({
      status: api.getStatus(),
      system: api.getSystem(),
      waf: api.getWafStats(),
      routeSla: api.getSlaOverview(undefined, '1h'),
      streamSla: api.getStreamSlaOverview(undefined, '1h'),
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
      tokens: $isSuperAdminRole ? api.listAutomationTokens() : NOT_READ,
      routes: guideVisible || Date.now() - routesReadAt >= SLOW_REFRESH_MS ? readRoutes() : NOT_READ,
    });

    if (r.status.error || !r.status.data) return r.status.error?.message ?? 'the answer was empty';
    const troubled = r.status.data.backends_down + r.status.data.backends_degraded > 0;
    const listed = troubled ? await api.listBackends() : null;

    const { failures, take } = taker();

    const at = Date.now();
    status = r.status.data;
    backends = listed?.data?.backends ?? null;
    system = take('system', r.system);
    wafStats = take('WAF statistics', r.waf);
    routeSla = take('SLA overview', r.routeSla);
    streamSla = take('stream SLA overview', r.streamSla);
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
    tokens = take('automation tokens', r.tokens)?.tokens ?? null;
    take('routes', r.routes);
    failedReads = failures;

    const samples = streamSamples(streams ?? [], at);
    streamRates = summedStreamRates(previousSamples, samples);
    previousSamples = samples;
    now = at;
    return '';
  }

  // ---- Refreshing ----

  let lastRefresh = $state<number | null>(null);
  let misses = $state(0);
  let lastFailure = $state('');
  let refreshing = false;
  const stale = $derived(misses >= MISSES_SHOWN);

  /** The long ranges move by the hour and cost the most to add up, so they are read less often. */
  function historyDue(): boolean {
    return !view || view.period.step < HOUR || Date.now() - view.now >= SLOW_REFRESH_MS - REFRESH_MS / 2;
  }

  async function refresh(asked: boolean) {
    if (refreshing && !asked) return;
    refreshing = true;
    const [stateFailure, historyFailure] = await Promise.all([readState(), asked || historyDue() ? readHistory() : '', readFleet()]);
    refreshing = false;
    const failure = stateFailure || historyFailure;
    if (!failure) {
      misses = 0;
      lastFailure = '';
      lastRefresh = Date.now();
      return;
    }
    misses += 1;
    lastFailure = failure;
    if (asked && lastRefresh !== null) showToast(`Refresh failed: ${failure}`, 'error');
  }

  onMount(() => {
    void refresh(true);
    const stopRefresh = visibleInterval(() => void refresh(false), REFRESH_MS);
    // The URL is what says which figures are shown, so a link to this
    // page or a step back in the browser's history changes them too.
    const stopSelection = hash.subscribe((value) => {
      const { path, query } = splitHash(value);
      const next = selectionOf(query);
      if (path !== '/' || JSON.stringify(next) === JSON.stringify(selection)) return;
      if (next.range !== selection.range) zoom = null;
      selection = next;
      void readHistory();
    });
    return () => {
      stopRefresh();
      stopSelection();
    };
  });

  // On a page opened first, the cluster's status arrives after the first refresh.
  $effect(() => {
    if ($canReadFleet && !fleetAsked) void readFleet();
  });

  // ---- The guide ----

  const HELPER_KEY = 'lorica_helper_dismissed';
  let helperDismissed = $state(localStorage.getItem(HELPER_KEY) === 'true');

  // The guide walks through creating configuration, which a Viewer
  // cannot do and a follower receives from its control plane.
  const guideVisible = $derived(!helperDismissed && $canWriteRole && $clusterStatus?.role !== 'follower');

  function dismissHelper() {
    helperDismissed = true;
    localStorage.setItem(HELPER_KEY, 'true');
  }

  /** Checked from what is configured; the pages to know about have nothing to check. */
  const setupSteps = $derived.by((): SetupStep[] => {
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
        done: null,
        label: 'Monitor access logs',
        summary: 'Watch real-time traffic flowing through Lorica.',
        detail: 'The Logs page shows live access logs streamed via WebSocket. Each entry shows the client IP, method, path, status code, latency, and which route/backend handled the request. Use filters to find specific requests. Its stream table lists each stream connection or UDP session as it ends: client, backend, bytes each way and why it ended. In worker mode, logs are forwarded from all workers to the supervisor in real-time.',
        route: '/logs',
      },
      {
        key: 'sla',
        done: null,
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
        done: null,
        label: 'Review system settings',
        summary: 'Workers, notifications, global limits, and more.',
        detail: 'The Settings page lets you configure the notification channels that receive alerts such as a backend down, a certificate expiring or a stream failing to bind. Global settings include max connections and flood defense threshold. The System page shows worker health, CPU/memory, and process metrics.',
        route: '/settings',
      },
    ];
  });

  // ---- The head ----

  /** The worse of the two disks, the one the header line shows. */
  const disk = $derived.by(() => {
    const disks = [system?.host.disk_root, system?.host.disk_data].filter((d) => d != null);
    return disks.length === 0 ? null : disks.reduce((worst, d) => (d.usage_percent > worst.usage_percent ? d : worst));
  });

  const localLoad = $derived<NodeRow['load']>(
    system
      ? {
          cpu: Math.round(system.host.cpu_usage_percent),
          memory: Math.round(system.host.memory_usage_percent),
          disk: disk ? Math.round(disk.usage_percent) : null,
        }
      : null,
  );

  interface HeadLine {
    text: string;
    load: NodeRow['load'];
    after: string;
    href: string;
  }

  const headLine = $derived.by((): HeadLine | null => {
    const cluster = $clusterStatus;
    if (cluster && followers.length > 0) {
      const href = '#/cluster';
      const follower = followers.find((node) => node.node_id === selection.node);
      if (follower && !follower.connected) {
        const since = follower.last_seen_at ? ` since ${sinceText(Date.parse(follower.last_seen_at), now)}` : '';
        return { text: `${follower.name}: not connected${since}. It may still be serving traffic.`, load: null, after: '', href };
      }
      if (follower) {
        const resources = roster?.find((node) => node.node_id === follower.node_id)?.resources;
        const load = resources
          ? {
              cpu: Math.round(resources.cpu_percent),
              memory: gaugePercent(resources.memory_used_bytes, resources.memory_total_bytes),
              disk: gaugePercent(resources.disk_used_bytes, resources.disk_total_bytes),
            }
          : null;
        return { text: `${follower.name}: Lorica ${follower.version}`, load, after: '', href };
      }
      if (selection.node === '') {
        const connected = followers.filter((node) => node.connected).length + 1;
        const skewed = followers.filter((node) => versionSkew(node.version, cluster.build_version)).length;
        const versions = skewed > 0
          ? `${plural(skewed, 'node')} on another version than Lorica ${cluster.build_version}`
          : `all on Lorica ${cluster.build_version}`;
        return {
          text: `Cluster: ${connected} of ${followers.length + 1} nodes reporting, ${versions}, generation ${cluster.applied_config_generation}`,
          load: null,
          after: '',
          href,
        };
      }
    }
    if (!system) return null;
    return {
      text: `Lorica ${system.proxy.version}, up ${durationText(system.proxy.uptime_seconds * 1000)}`,
      load: localLoad,
      after: cluster?.role === 'follower' ? '. This node only: the control plane shows the cluster.' : '',
      href: '#/system',
    };
  });

  const loadFigures = (load: NonNullable<NodeRow['load']>) =>
    ([['CPU', load.cpu], ['memory', load.memory], ['disk', load.disk]] as const).flatMap(([name, value]) => (value === null ? [] : [{ name, value }]));

  // ---- Needs attention and health ----

  const attention = $derived(
    needsAttention({
      now,
      status,
      backends,
      routeNames: names,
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

  const health = $derived(
    healthRows({
      now,
      status,
      backends,
      alerts,
      streams,
      streamHour: streamSla ? streamSlaHour(streamSla) : null,
      streamRates,
      certificates,
      probes,
      workers,
      deliveries,
      cluster: $clusterStatus,
      routeNames: names,
    }),
  );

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
    await readState();
  }

  // ---- Under the charts ----

  /** The history, once there is one to show. */
  const recorded = $derived(view?.history.available && view.history.recording_since !== null ? view : null);
  const rows = $derived(recorded ? routeRows(recorded.history, names, targets, routesListed) : []);
  const scoped = (what: string, over: TrafficView) => (what === '' ? over.period.last : `${what}, ${over.period.last}`);
  const viewNode = $derived(view ? view.history.nodes.find((node) => node.node_id === view?.node) : undefined);

  const notes = $derived.by(() => {
    const said: Record<string, string> = {};
    const top = wafStats && wafStats.by_category_1h.length > 0
      ? wafStats.by_category_1h.reduce((most, category) => (category.count > most.count ? category : most))
      : null;
    if (top) said.WAF = `Most frequent over the last hour on this node: ${top.category} (${top.count})`;
    return said;
  });

  const figures = $derived.by((): Figure[] => {
    const total = recorded?.history.total;
    const comparison = recorded && comparisonOf(recorded, nodeName);
    const earlier =
      comparison && comparison.leftOut.length === 0 && notComparable(comparison, '') === null ? comparison.earlier : null;
    const judged = rows.filter((row) => row.judged);
    const below = judged.filter((row) => row.below).length;
    const slaDetail = !total || total.sla_judged === 0
      ? 'no request judged'
      : recorded?.route
        ? `${belowTarget(total, targetPct) ? 'below' : 'on'} its ${targetPct}% target`
        : below > 0
          ? `${below} of ${plural(judged.length, 'route')} below target`
          : `${judged.length === 1 ? 'the one route' : `all ${judged.length} routes`} on target`;
    const onThisNode = nodeOptions.length > 0 ? `on ${localName === 'This node' ? 'this node' : localName}` : '';
    const list: Figure[] = [
      {
        label: 'Route SLA',
        value: total && total.sla_judged > 0 ? percentText(total.sla_met / total.sla_judged) : '-',
        detail: slaDetail,
        href: selection.route && selection.route !== TRAFFIC_NO_ROUTE ? routeSlaHref(selection.route) : '#/sla',
        title: SLA_SCOPE,
      },
      {
        label: 'Traffic sent',
        value: total ? trafficBytesText(total.bytes_sent) : '-',
        detail: earlier && recorded ? `${trafficBytesText(earlier.bytes_sent)} ${recorded.period.versus}` : 'to clients',
        href: '#/routes',
        title: 'Bytes of HTTP responses sent to clients',
      },
    ];
    if (recorded && total && [total, ...recorded.history.routes].some((counts) => counts.cache_lookups > 0)) {
      list.push({
        label: 'Cache hit rate',
        value: total.cache_lookups > 0 ? percentText(total.cache_hits / total.cache_lookups, 1) : '-',
        detail: total.cache_lookups > 0 ? `of ${shortText(total.cache_lookups)} lookups` : 'no lookup',
        href: '#/routes',
        title: 'Responses served from the HTTP cache, of the requests that looked in it',
      });
    }
    list.push({
      label: 'Requests in flight, now',
      value: system ? wholeText(system.proxy.active_connections) : '-',
      detail: onThisNode || 'HTTP requests',
      href: '#/logs',
      title: 'HTTP requests this node is forwarding to a backend right now, every route together',
      apart: true,
    });
    if (streams === null || streams.length > 0) {
      const open = (streams ?? []).reduce((sum, stream) => sum + (stream.counters?.active ?? 0), 0);
      const pace = streamRates.bytesPerS === null ? '' : `${formatBytes(streamRates.bytesPerS, { units: 'decimal' })}/s`;
      list.push({
        label: 'Stream connections, now',
        value: streams ? wholeText(open) : '-',
        detail: [onThisNode || 'open', pace].filter((part) => part !== '').join(', '),
        href: '#/streams',
        title: `Open stream connections and UDP sessions on this node; the rate is measured between the last two refreshes (every ${REFRESH_MS / 1000} s)`,
      });
    }
    return list;
  });

  const bansByReason = $derived.by(() => {
    const counts: Record<string, number> = {};
    for (const ban of bans?.bans ?? []) counts[ban.reason] = (counts[ban.reason] ?? 0) + 1;
    return Object.entries(counts).map(([reason, count]) => `${reason.replaceAll('_', ' ')} ${count}`).join(', ');
  });

  const accessFigures = $derived.by((): Figure[] => {
    const wafTop = wafStats?.by_category_1h.length
      ? wafStats.by_category_1h.reduce((most, category) => (category.count > most.count ? category : most))
      : null;
    const list: Figure[] = [
      {
        label: 'Active bans',
        value: bans ? wholeText(bans.total) : '-',
        detail: bansByReason,
        href: '#/security',
        title: 'IPs blocked for a while by the auto-ban or by hand',
      },
      {
        label: 'WAF events, last hour',
        value: wafStats ? wholeText(wafStats.total_1h) : '-',
        detail: wafTop ? `top: ${wafTop.category} (${wafTop.count})` : '',
        href: '#/security',
        title: 'Requests the WAF flagged, the ones a detection-only route let through included',
      },
    ];
    if (blocklist?.enabled) {
      list.push({
        label: 'Blocklist IPs',
        value: wholeText(blocklist.ip_count),
        detail: blocklist.last_refreshed_at ? `refreshed ${durationText(now - Date.parse(blocklist.last_refreshed_at))} ago` : 'not loaded yet',
        href: '#/security',
        title: 'Known malicious IPs, refused at once',
      });
    }
    if (security && security.last_24h.bot_challenges_shown > 0) {
      const { last_hour: hour, last_24h: day } = security;
      list.push({
        label: `Bot challenges, ${securityWindowLabel(hour, 'last hour', 3600)}`,
        value: wholeText(hour.bot_challenges_shown),
        detail: `${hour.bot_challenges_solved} solved`,
        href: '#/routes',
        title: `${securityWindowLabel(day, 'Over the last 24 hours', 86_400)}: ${day.bot_challenges_shown} served, ${day.bot_challenges_solved} solved, ${day.bot_challenges_failed} failed`,
      });
    }
    const refused = security?.last_24h.geoip_refused_stream_connections ?? 0;
    if (security && refused > 0) {
      list.push({
        label: `Streams refused by country, ${securityWindowLabel(security.last_24h, 'last 24 hours', 86_400)}`,
        value: wholeText(refused),
        detail: 'connections',
        href: '#/streams',
        title: 'Stream connections refused by a country filter; the charts count HTTP requests alone',
      });
    }
    const usable = tokens ? liveTokens(tokens, now) : [];
    if (usable.length > 0) {
      const expiring = usable.filter((token) => Date.parse(token.expires_at) - now <= TOKEN_EXPIRY_NOTICE_DAYS * 86_400_000).length;
      list.push({
        label: 'Automation tokens',
        value: String(usable.length),
        detail: `${expiring > 0 ? expiring : 'none'} expiring within ${plural(TOKEN_EXPIRY_NOTICE_DAYS, 'day')}`,
        href: settingsSectionHref('automation_tokens'),
      });
    }
    return list;
  });

  // ---- From an interval to its logs ----

  function logLinks(metric: MetricId, interval: TrafficInterval): LogLink[] {
    // The logs are filtered on a host name: without one they would show every route's.
    if (selection.route !== '' && !chosenRoute) return [];
    const link = {
      hostname: chosenRoute?.hostname,
      window: { from: interval.start * 1000, to: interval.end * 1000 },
      status: metric === 'errors' ? '5xx' : undefined,
    };
    const here = (label: string): LogLink => ({ label, href: logsHref(link) });
    if (nodeOptions.length === 0 || selection.node === TRAFFIC_LOCAL_NODE) return [here('Open logs')];
    // Another node's requests are read from Operator up.
    if (selection.node !== '') return $canReadFleet ? [{ label: 'Open logs', href: logsHref({ ...link, node: selection.node }) }] : [];
    return $canReadFleet
      ? [{ label: "Open followers' logs", href: logsHref({ ...link, node: ALL_FOLLOWERS }) }, here("Open this node's logs")]
      : [here("Open this node's logs")];
  }

  /**
   * Whether the logs still go back to `interval`: the oldest rows are
   * dropped first, so one row from before its end says they do. An
   * answer that fails is not a reason to hide the link.
   */
  async function logsKept(interval: TrafficInterval): Promise<boolean> {
    const to = new Date(interval.end * 1000).toISOString();
    const reads: Promise<boolean>[] = [];
    if (nodeOptions.length === 0 || selection.node === '' || selection.node === TRAFFIC_LOCAL_NODE) {
      reads.push(api.getLogs({ time_to: to, limit: 1 }).then((res) => !res.data || res.data.entries.length > 0));
    }
    if ($canReadFleet && nodeOptions.length > 0 && selection.node !== TRAFFIC_LOCAL_NODE) {
      reads.push(
        api
          .getFleetLogs({ ...(selection.node ? { node: selection.node } : {}), to, limit: 1 })
          .then((res) => !res.data || res.data.rows.length > 0),
      );
    }
    return (await Promise.all(reads)).some((kept) => kept);
  }
</script>

<script lang="ts" module>
  /** How often the page re-reads what it shows. */
  export const REFRESH_MS = 30_000;

  /** The same for what changes slowly: the charts of 7 and 28 days, the names of the routes. */
  export const SLOW_REFRESH_MS = 120_000;

  /** One refresh lost is a blip; from this many on, the page says its figures are old. */
  export const MISSES_SHOWN = 2;

  /** What the passive SLA counts, said wherever its figures are. */
  export const SLA_SCOPE =
    'Requests the passive SLA counts: a backend that refused, timed out or broke off counts as a failure; requests the proxy refused itself (WAF, ban, rate limit, configured status), WebSocket upgrades and client aborts are left out.';

  /** What the note on a control plane says is this node's. */
  export const NODE_SCOPE = 'These figures and "Health now" are this node\'s alone, whichever node is chosen above.';
</script>

<div class="overview">
  <div class="page">
    <header>
      <div>
        <h1>Overview</h1>
        {#if headLine}
          <p class="node-line">
            <a href={headLine.href}>{headLine.text}{#if headLine.load}{#each loadFigures(headLine.load) as { name, value } (name)}, {name} <span class="tone-{usageTone(value)}">{value}%</span>{/each}{/if}{headLine.after}</a>
          </p>
        {/if}
      </div>
      <p class={{ fresh: true, stale }}>
        {#if lastRefresh !== null}
          <span class="dot" aria-hidden="true"></span>
          <span title="Refreshed every {REFRESH_MS / 1000} s while this tab is visible">{stale ? 'Not updated since' : 'Updated at'} {clockText(lastRefresh)}</span>
        {/if}
        <button type="button" onclick={() => void refresh(true)}>Refresh</button>
      </p>
    </header>

    {#if status === null}
      {#if lastFailure}
        <div class="error-banner" role="alert">{lastFailure}</div>
      {:else}
        <p class="loading">Loading the overview...</p>
      {/if}
    {:else}
      {#if stale}
        <div class="error-banner" role="alert">The figures could not be refreshed: {lastFailure}</div>
      {/if}
      {#if failedList.length > 0}
        <div class="error-banner" role="alert">
          Some figures could not be read and show "-":
          {failedList.map(([what, message]) => `${what} (${message})`).join(', ')}.
        </div>
      {/if}

      <!-- `canWriteRole`, not `canWrite`: the alerts are this node's, and
           authorize.rs admits the acknowledgement on a follower. -->
      <AttentionBar
        lines={attention}
        partial={failedList.length > 0}
        canAcknowledge={$canWriteRole}
        onacknowledge={(covered) => (acknowledging = covered)}
      />

      {#if guideVisible}
        <GettingStarted steps={setupSteps} ondismiss={dismissHelper} />
      {/if}

      <FilterBar
        nodes={nodeOptions}
        node={selection.node}
        range={selection.range}
        routes={routeOptions}
        route={selection.route}
        routeName={selection.route === '' ? '' : routeName(selection.route)}
        {routeLinks}
        zoom={zoom ? periodText(zoom, now) : null}
        compare={selection.compare}
        versus={period.versus}
        span={periodText(period, now)}
        onnode={(node) => select({ node })}
        onrange={selectRange}
        onroute={(route) => select({ route })}
        onunzoom={unzoom}
        oncompare={(compare) => select({ compare })}
      />

      <div class="traffic">
        {#if historyError}
          <div class="message">
            <p>The traffic history could not be read: {historyError}</p>
            <button type="button" class="btn btn-secondary btn-sm" onclick={() => void readHistory()}>Try again</button>
          </div>
        {:else if view === null}
          <div class="message"><p class="loading">Loading the traffic history...</p></div>
        {:else if !view.history.available}
          <div class="message"><p>The traffic history is not available: this node could not open its database. Its log says why. Traffic is served as usual.</p></div>
        {:else if !recorded}
          <div class="message">
            {#if view.node !== '' && view.node !== TRAFFIC_LOCAL_NODE}
              <p>{viewNode ? nodeName(viewNode) : 'This node'} has sent no traffic figures yet. A node sends them once it runs Lorica 1.12.2 or later.</p>
            {:else}
              <p>No traffic history yet. Figures appear here within two minutes of the first start.</p>
            {/if}
          </div>
        {:else}
          <TrafficCharts
            view={recorded}
            {targetPct}
            {stale}
            loading={historyLoading}
            {routeName}
            {nodeName}
            {notes}
            onroute={(route) => select({ route })}
            onzoom={zoomInto}
            {logLinks}
            {logsKept}
          />
        {/if}
        <FigureStrip label="Other figures" {figures} />
      </div>

      {#if view?.history.available && $clusterStatus && nodeOptions.length > 0}
        <div class="nodes">
          <NodesTable
            rows={nodeRows({
              now,
              history: view.history,
              cluster: $clusterStatus,
              roster,
              drift,
              localName,
              localLoad,
              targetPct,
            })}
            scope={scoped(view.route ? middleText(routeName(view.route)) : '', view)}
            {now}
            node={selection.node}
            onnode={(node) => select({ node })}
          />
        </div>
      {/if}

      <div class="low">
        {#if recorded}
          <div class="routes">
            <RoutesTable
              {rows}
              scope={scoped(viewNode ? nodeName(viewNode) : '', recorded)}
              route={selection.route}
              onroute={(route) => select({ route })}
            />
          </div>
        {/if}
        <div class="health">
          <HealthPanel rows={health} scope={nodeOptions.length > 0 ? `seen from ${localName === 'This node' ? 'this node' : localName}` : undefined} />
        </div>
      </div>

      <div class="access">
        <FigureStrip label="Security and access" figures={accessFigures} caption={nodeOptions.length > 0 ? NODE_SCOPE : undefined} />
      </div>
    {/if}
  </div>
</div>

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

<style>
  /* The page answers to its own width, not the window's: the sidebar
     takes a fixed part of it. */
  .overview {
    container: overview / inline-size;
  }

  /* The shell's content area clips what overflows it, which would keep
     the filter bar from sticking to the top of the window. */
  :global(main.content:has(> .overview)) {
    overflow: visible;
  }

  .page {
    display: flex;
    flex-direction: column;
  }

  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px 20px;
    margin-bottom: 14px;
  }

  h1 {
    margin: 0;
  }

  .node-line {
    margin: 2px 0 0;
    font-size: var(--text-base);
  }

  .node-line a {
    color: var(--color-text-muted);
  }

  .node-line a:hover {
    color: var(--color-primary-text);
  }

  .tone-orange { color: var(--color-orange-text); }
  .tone-red { color: var(--color-red-text); }

  .fresh {
    display: flex;
    align-items: center;
    gap: 7px;
    margin: 0;
    font-size: var(--text-base);
    color: var(--color-text-muted);
  }

  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--color-green);
  }

  .stale {
    font-weight: 600;
    color: var(--color-red-text);
  }

  .stale .dot {
    background: var(--color-text-muted);
  }

  .fresh button {
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    padding: 3px 10px;
    background: var(--color-bg-card);
    font-size: var(--text-base);
    font-weight: 400;
    color: var(--color-text);
  }

  .fresh button:hover {
    border-color: var(--color-primary);
  }

  .fresh button:focus-visible,
  .node-line a:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
  }

  .traffic {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 14px;
    margin-top: 6px;
  }

  .message {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: var(--space-3);
    min-height: 240px;
    padding: var(--space-5);
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-xl);
    font-size: var(--text-md);
    text-align: center;
  }

  .message p {
    margin: 0;
  }

  .nodes,
  .low,
  .access {
    margin-top: 14px;
  }

  .low {
    display: grid;
    grid-template-columns: minmax(0, 2fr) minmax(290px, 1fr);
    align-items: start;
    gap: 14px;
  }

  .health:only-child {
    grid-column: 1 / -1;
  }

  @container overview (max-width: 860px) {
    .low {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  /* Narrow, what is wrong now comes before the filters and the charts. */
  @container overview (max-width: 620px) {
    .low {
      display: contents;
    }

    .health {
      order: 1;
      margin-top: 12px;
    }

    .page > :global(.filters) {
      order: 2;
    }

    .traffic { order: 3; }
    .nodes { order: 4; }

    .routes {
      order: 5;
      margin-top: 14px;
    }

    .access { order: 6; }
  }
</style>
