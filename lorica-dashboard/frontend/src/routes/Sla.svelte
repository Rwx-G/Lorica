<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import {
    api,
    type SlaSummary,
    type RouteResponse,
    type SlaConfigResponse,
    type SlaBucket,
  } from '../lib/api';
  import { canReadFleet, canWrite } from '../lib/auth';
  import NodeFilter from '../components/NodeFilter.svelte';
  import StreamSlaSection from '../components/StreamSlaSection.svelte';
  import { get } from 'svelte/store';
  import { downloadFrom } from '../lib/download';
  import { currentQuery } from '../lib/router';
  import { streamOf } from '../lib/stream-links';
  import { showToast } from '../lib/toast';
  import { visibleInterval } from '../lib/visible-interval';

  /** How often the figures on screen are re-read. */
  const REFRESH_MS = 30_000;
  /** How many of the newest minute buckets the detail table lists. */
  const RECENT_BUCKETS_SHOWN = 30;

  /** The stream a link from the Streams page opened the page on. */
  const linkedStream = streamOf(get(currentQuery));

  // Story 9.7 AC #5: on a control plane the page shows ONE node at a
  // time. `''` is this node; a follower's id asks the control plane to
  // read that follower's own figures over its session. There is no
  // "all nodes": a fleet percentile is not a function of per-node
  // percentiles, and nothing SLA fans in. These reads are pulls from the
  // follower, not fan-in reads, so `nodeScope` does not apply; the gate
  // is the same `canReadFleet`, read here as well as by the filter, so a
  // session that loses it falls back to this node rather than keep
  // asking for a follower it can no longer read.
  let selectedNode = $state('');
  /** The follower the reads ask for, `undefined` for this node. */
  const nodeParam = $derived($canReadFleet && selectedNode ? selectedNode : undefined);

  let routes: RouteResponse[] = $state([]);
  let overview: SlaSummary[] = $state([]);
  let error = $state('');
  let loading = $state(true);

  let selectedRouteId = $state('');
  let passiveSla: SlaSummary[] = $state([]);
  let activeSla: SlaSummary[] = $state([]);
  let slaConfig: SlaConfigResponse | null = $state(null);
  let buckets: SlaBucket[] = $state([]);
  let detailLoading = $state(false);
  let detailError = $state('');

  let showConfigModal = $state(false);
  let cfgTargetPct = $state(99.9);
  let cfgMaxLatency = $state(500);
  let cfgStatusMin = $state(200);
  let cfgStatusMax = $state(399);
  let cfgSaving = $state(false);
  let cfgError = $state('');

  let lastRefresh: Date | null = $state(null);

  /**
   * Bumped by every overview read. A node switch overlaps the 30 s
   * refresh, and a response that is no longer the latest would put the
   * previous node's figures under the new one's name.
   */
  let latestOverviewLoad = 0;

  /**
   * Read the routes and the overview. `fresh` is the first load and a
   * node switch, which show the loading state; the periodic refresh
   * does not, because the loading state takes the whole page body off
   * screen and the stream section and its open dialog with it.
   *
   * A failed overview read empties the overview rather than leave the
   * previous node's figures under the node now read.
   */
  async function loadData(fresh: boolean) {
    const load = ++latestOverviewLoad;
    if (fresh) loading = true;
    const [routesRes, overviewRes] = await Promise.all([
      api.listRoutes(),
      api.getSlaOverview(nodeParam),
    ]);
    if (load !== latestOverviewLoad) return;
    if (routesRes.data) routes = routesRes.data.routes;
    overview = overviewRes.data ?? [];
    error = overviewRes.error?.message ?? routesRes.error?.message ?? '';
    loading = false;
    lastRefresh = new Date();
  }

  async function refreshAll(fresh: boolean) {
    await loadData(fresh);
    if (selectedRouteId) {
      await selectRoute(selectedRouteId, fresh);
    }
  }

  // The first run is the first load; a later one is the node read
  // moving, by the picker or by `canReadFleet` dropping, and re-reads
  // every figure on screen for the node now read.
  $effect(() => {
    void nodeParam;
    untrack(() => void refreshAll(true));
  });

  onMount(() => visibleInterval(() => void refreshAll(false), REFRESH_MS));

  /**
   * Read one route's figures. `fresh` (a click, a node switch) shows the
   * loading state; the periodic refresh replaces the figures in place.
   * A read that fails empties what it would have filled and says so,
   * rather than leave another route's or another node's figures there.
   */
  async function selectRoute(routeId: string, fresh = true) {
    selectedRouteId = routeId;
    if (fresh) detailLoading = true;
    // v1.5.1 audit M-11 : capture the requested routeId before
    // the concurrent fetches start. If the user clicks another
    // route (or the 30 s refreshTimer fires with a different
    // selection) before all four promises resolve, the stale
    // responses must NOT overwrite the freshly-selected route's
    // view. `selectedRouteId` is the source of truth for the
    // current selection ; we compare against our local `captured`
    // and bail out if they differ. The node is captured with it: a
    // node switch re-reads the same route, and the previous node's
    // answer must not land last.
    const captured = routeId;
    const capturedNode = nodeParam;
    const [passiveRes, activeRes, configRes, bucketsRes] = await Promise.all([
      api.getRouteSla(routeId, nodeParam),
      api.getRouteSlaActive(routeId, nodeParam),
      api.getSlaConfig(routeId),
      api.getRouteSlaBuckets(routeId, { source: 'passive', node: nodeParam }),
    ]);
    if (selectedRouteId !== captured || nodeParam !== capturedNode) return;
    passiveSla = passiveRes.data ?? [];
    activeSla = activeRes.data ?? [];
    slaConfig = configRes.data ?? null;
    buckets = bucketsRes.data ?? [];
    detailError = [passiveRes, activeRes, configRes, bucketsRes]
      .map((res) => res.error?.message)
      .find((message) => message !== undefined) ?? '';
    detailLoading = false;
  }

  /** Whether any window holds a request: the windows always come back, empty or not. */
  function hasData(windows: SlaSummary[]): boolean {
    return windows.some((s) => s.total_requests > 0);
  }

  function openConfigModal() {
    if (!slaConfig) return;
    cfgTargetPct = slaConfig.target_pct;
    cfgMaxLatency = slaConfig.max_latency_ms;
    cfgStatusMin = slaConfig.success_status_min;
    cfgStatusMax = slaConfig.success_status_max;
    cfgError = '';
    showConfigModal = true;
  }

  async function saveConfig() {
    cfgSaving = true;
    cfgError = '';
    const res = await api.updateSlaConfig(selectedRouteId, {
      target_pct: cfgTargetPct,
      max_latency_ms: cfgMaxLatency,
      success_status_min: cfgStatusMin,
      success_status_max: cfgStatusMax,
    });
    cfgSaving = false;
    if (res.error) {
      cfgError = res.error.message;
      return;
    }
    if (res.data) {
      slaConfig = res.data;
      showConfigModal = false;
      showToast('SLA configuration saved', 'success');
    }
  }

  async function handleExport(format: 'json' | 'csv') {
    const outcome = await downloadFrom(api.slaExportUrl(selectedRouteId, format), `sla-${selectedRouteId}.${format}`);
    if (!outcome.ok) showToast(`Export failed: ${outcome.message}`, 'error');
  }

  let showClearModal = $state(false);
  let clearing = $state(false);

  async function clearSlaData() {
    clearing = true;
    const res = await api.clearRouteSla(selectedRouteId);
    clearing = false;
    if (res.error) {
      showClearModal = false;
      showToast(`Clear failed: ${res.error.message}`, 'error');
    } else if (res.data) {
      showClearModal = false;
      showToast(`Cleared ${res.data.deleted_buckets} SLA buckets`, 'success');
      await refreshAll(false);
    }
  }

  function slaColor(pct: number, target: number): string {
    if (pct >= target) return 'var(--color-green)';
    if (pct >= target - 1) return 'var(--color-orange)';
    return 'var(--color-red)';
  }

  function getRouteHostname(routeId: string): string {
    return routes.find((r) => r.id === routeId)?.hostname ?? routeId;
  }
</script>

<div class="sla-page">
  <div class="page-header">
    <h1>SLA Monitoring</h1>
    <NodeFilter
      value={selectedNode}
      onchange={(id) => (selectedNode = id)}
    />
    {#if lastRefresh}
      <span class="refresh-indicator" title="Auto-refresh every 30s">
        <span class="refresh-dot"></span>
        Last update: {lastRefresh.toLocaleTimeString()}
      </span>
    {/if}
  </div>

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}
  {#if nodeParam}
    <p class="text-muted">
      Showing that node's own figures, computed on the node. Export and
      clear act on this node's store, so they are hidden here.
    </p>
  {/if}
  <p class="text-muted sla-scope">
    The passive SLA counts every request a route answered, a backend that
    refused the connection, timed out or broke off counting as a failure.
    Requests the proxy refused itself (WAF, ban, rate limit, a configured
    status), WebSocket upgrades and requests the client abandoned are left
    out, from the SLA and from the request counts alike.
  </p>

  {#if loading}
    <p class="loading">Loading SLA data...</p>
  {:else}
    <!-- Overview cards -->
    <div class="overview-grid">
      {#each overview.filter(s => s.window === '24h') as s (s.route_id)}
        {@const hostname = getRouteHostname(s.route_id)}
        <button
          class="sla-card"
          class:selected={selectedRouteId === s.route_id}
          onclick={() => selectRoute(s.route_id)}
        >
          <div class="sla-card-header">
            <span class="sla-hostname">{hostname}</span>
            <span class="sla-window">24h</span>
          </div>
          <div class="sla-pct" style="color: {s.total_requests > 0 ? slaColor(s.sla_pct, s.target_pct) : 'var(--color-orange)'}">
            {s.total_requests > 0 ? s.sla_pct.toFixed(2) + '%' : 'No data'}
          </div>
          <div class="sla-meta">
            <span>{s.total_requests.toLocaleString()} req</span>
            <span>{s.avg_latency_ms.toFixed(0)}ms avg</span>
          </div>
        </button>
      {/each}
      {#if overview.length === 0}
        <p class="text-muted">No routes with SLA data yet.</p>
      {/if}
    </div>

    <!-- Detail view -->
    {#if selectedRouteId}
      <div class="detail-section">
        {#if detailLoading}
          <p class="loading">Loading route SLA...</p>
        {:else}
          {#if detailError}
            <div class="error-banner">{detailError}</div>
          {/if}
          <div class="detail-header">
            <h2>{getRouteHostname(selectedRouteId)}</h2>
            <div class="detail-actions">
              <!-- The export and the clear take no ?node=: they act on
                   this node's store, never on a picked follower's. -->
              {#if !nodeParam}
                {#if $canWrite}
                  <button class="btn btn-small" onclick={openConfigModal}>Configure</button>
                {/if}
                <button class="btn btn-small" onclick={() => handleExport('csv')}>Export CSV</button>
                <button class="btn btn-small" onclick={() => handleExport('json')}>Export JSON</button>
                {#if $canWrite}
                  <button class="btn btn-small btn-danger" onclick={() => (showClearModal = true)}>Clear SLA</button>
                {/if}
              {/if}
            </div>
          </div>

          <!-- Passive vs Active side-by-side -->
          <div class="sla-comparison">
            <div class="sla-column">
              <h3>Passive SLA (Real Traffic)</h3>
              {#if hasData(passiveSla)}
                <table>
                  <thead><tr><th>Window</th><th>SLA %</th><th>Requests</th><th>p50</th><th>p95</th><th>p99</th></tr></thead>
                  <tbody>
                    {#each passiveSla as s (s.window)}
                      <tr>
                        <td>{s.window}</td>
                        <td style={s.total_requests > 0 ? `color: ${slaColor(s.sla_pct, s.target_pct)}; font-weight: 600;` : ''}>
                          {s.total_requests > 0 ? s.sla_pct.toFixed(2) + '%' : '-'}
                        </td>
                        <td>{s.total_requests.toLocaleString()}</td>
                        <td class="mono">{s.p50_latency_ms}ms</td>
                        <td class="mono">{s.p95_latency_ms}ms</td>
                        <td class="mono">{s.p99_latency_ms}ms</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
                <p class="text-muted percentile-note">
                  A window's p50, p95 and p99 are the highest of its minutes' own, an upper bound rather than a percentile of the window's requests.
                </p>
              {:else}
                <p class="text-muted">No passive SLA data.</p>
              {/if}
            </div>

            <div class="sla-column">
              <h3>Active SLA (Probes)</h3>
              {#if hasData(activeSla)}
                <table>
                  <thead><tr><th>Window</th><th>SLA %</th><th>Probes</th><th>p50</th><th>p95</th><th>p99</th></tr></thead>
                  <tbody>
                    {#each activeSla as s (s.window)}
                      <tr>
                        <td>{s.window}</td>
                        <td style={s.total_requests > 0 ? `color: ${slaColor(s.sla_pct, s.target_pct)}; font-weight: 600;` : ''}>
                          {s.total_requests > 0 ? s.sla_pct.toFixed(2) + '%' : '-'}
                        </td>
                        <td>{s.total_requests.toLocaleString()}</td>
                        <td class="mono">{s.p50_latency_ms}ms</td>
                        <td class="mono">{s.p95_latency_ms}ms</td>
                        <td class="mono">{s.p99_latency_ms}ms</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}
                <p class="text-muted">No probe results yet. Probes are configured on the Probes page.</p>
              {/if}
            </div>
          </div>

          <!-- Config info -->
          {#if slaConfig}
            <div class="config-info">
              <span>Target: <strong>{slaConfig.target_pct}%</strong></span>
              <span>Max latency: <strong>{slaConfig.max_latency_ms}ms</strong></span>
              <span>Success: <strong>{slaConfig.success_status_min}-{slaConfig.success_status_max}</strong></span>
            </div>
          {/if}

          <!-- Recent buckets -->
          {#if buckets.length > 0}
            <h3>Latest minutes ({Math.min(buckets.length, RECENT_BUCKETS_SHOWN)} of the {buckets.length} recorded in the last 24h)</h3>
            <div class="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Requests</th>
                    <th>Success</th>
                    <th>Errors</th>
                    <th>Avg Latency</th>
                    <th>p95</th>
                  </tr>
                </thead>
                <tbody>
                  {#each [...buckets].reverse().slice(0, RECENT_BUCKETS_SHOWN) as b (b.bucket_start)}
                    <tr>
                      <td class="mono">{new Date(b.bucket_start).toLocaleString([], { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' })}</td>
                      <td>{b.request_count}</td>
                      <td style="color: var(--color-green)">{b.success_count}</td>
                      <td style="color: {b.error_count > 0 ? 'var(--color-red)' : 'var(--color-text-muted)'}">{b.error_count}</td>
                      <td class="mono">{b.request_count > 0 ? (b.latency_sum_ms / b.request_count).toFixed(0) : 0}ms</td>
                      <td class="mono">{b.latency_p95_ms}ms</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        {/if}
      </div>
    {/if}

    <StreamSlaSection initialStreamId={linkedStream} node={nodeParam} />
  {/if}

  <!-- Config modal -->
  {#if showConfigModal}
    <div class="overlay" role="dialog" aria-modal="true" tabindex="-1" onclick={(e) => { if (e.target === e.currentTarget) showConfigModal = false; }} onkeydown={(e) => { if (e.key === 'Escape') showConfigModal = false; }}>
      <div class="modal">
        <h2>SLA Configuration</h2>
        {#if cfgError}
          <div class="error-banner">{cfgError}</div>
        {/if}
        <div class="form-group">
          <label for="sla-target-pct">Target SLA (%)</label>
          <input id="sla-target-pct" type="number" bind:value={cfgTargetPct} step="0.1" min="0" max="100" />
        </div>
        <div class="form-group">
          <label for="sla-max-latency">Max Latency (ms)</label>
          <input id="sla-max-latency" type="number" bind:value={cfgMaxLatency} min="1" />
        </div>
        <div class="form-row">
          <div class="form-group">
            <label for="sla-status-min">Success Status Min</label>
            <input id="sla-status-min" type="number" bind:value={cfgStatusMin} min="100" max="599" />
          </div>
          <div class="form-group">
            <label for="sla-status-max">Success Status Max</label>
            <input id="sla-status-max" type="number" bind:value={cfgStatusMax} min="100" max="599" />
          </div>
        </div>
        <div class="form-actions">
          <button class="btn btn-cancel" onclick={() => (showConfigModal = false)}>Cancel</button>
          <button class="btn btn-primary" onclick={saveConfig} disabled={cfgSaving}>
            {cfgSaving ? 'Saving...' : 'Save'}
          </button>
        </div>
      </div>
    </div>
  {/if}

  <!-- Clear SLA confirmation modal -->
  {#if showClearModal}
    <div class="overlay" role="dialog" aria-modal="true" tabindex="-1" onclick={(e) => { if (e.target === e.currentTarget) showClearModal = false; }} onkeydown={(e) => { if (e.key === 'Escape') showClearModal = false; }}>
      <div class="modal">
        <h2>Clear SLA Data</h2>
        <p>This will permanently delete all SLA buckets for <strong>{getRouteHostname(selectedRouteId)}</strong>.</p>
        <p class="text-muted">This action cannot be undone.</p>
        <div class="form-actions">
          <button class="btn btn-cancel" onclick={() => (showClearModal = false)}>Cancel</button>
          <button class="btn btn-danger" onclick={clearSlaData} disabled={clearing}>
            {clearing ? 'Clearing...' : 'Clear all data'}
          </button>
        </div>
      </div>
    </div>
  {/if}
</div>

<style>
  .sla-page { max-width: none; }

  .page-header { display: flex; align-items: baseline; gap: var(--space-4); margin-bottom: var(--space-2); }
  .page-header h1 { margin: 0; }

  .refresh-indicator { font-size: var(--text-xs); color: var(--color-text-muted); display: flex; align-items: center; gap: var(--space-2); }
  .refresh-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--color-green); animation: pulse 2s ease-in-out infinite; }
  @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.4; } }

  .overview-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: var(--space-4); margin-bottom: var(--space-8); }
  .sla-card { background: var(--color-bg-card); border: 1px solid var(--color-border); border-radius: var(--radius-xl); padding: var(--space-4); text-align: left; cursor: pointer; box-shadow: var(--shadow-sm); transition: border-color var(--transition-fast), box-shadow var(--transition-base), transform var(--transition-fast); }
  .sla-card:hover { border-color: var(--color-primary); box-shadow: var(--shadow-md); transform: translateY(-1px); }
  .sla-card.selected { border-color: var(--color-primary); box-shadow: 0 0 0 1px var(--color-primary), var(--shadow-md); }
  .sla-card-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: var(--space-2); }
  .sla-hostname { font-weight: 600; font-size: var(--text-md); color: var(--color-text-heading); }
  .sla-window { font-size: var(--text-sm); color: var(--color-text-muted); }
  .sla-pct { font-size: var(--text-xl); font-weight: 700; font-family: var(--mono); margin-bottom: var(--space-1); letter-spacing: -0.02em; }
  .sla-meta { display: flex; gap: var(--space-4); font-size: var(--text-sm); color: var(--color-text-muted); }

  .detail-section { margin-top: var(--space-4); }
  .detail-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: var(--space-4); }
  .detail-header h2 { margin: 0; }
  .detail-actions { display: flex; gap: var(--space-2); }

  .sla-comparison { display: grid; grid-template-columns: 1fr 1fr; gap: var(--space-6); margin-bottom: var(--space-6); }
  .sla-column { background: var(--color-bg-card); border: 1px solid var(--color-border); border-radius: var(--radius-xl); padding: var(--space-4); box-shadow: var(--shadow-sm); }
  .sla-column h3 { margin: 0 0 var(--space-3); font-size: var(--text-md); }

  .sla-scope { margin: 0 0 var(--space-4); font-size: var(--text-sm); }
  .percentile-note { margin: var(--space-2) 0 0; font-size: var(--text-xs); }

  .config-info { display: flex; gap: var(--space-6); padding: var(--space-3) var(--space-4); background: var(--color-bg-card); border: 1px solid var(--color-border); border-radius: var(--radius-lg); font-size: var(--text-base); color: var(--color-text-muted); margin-bottom: var(--space-6); }

  .btn-small { padding: var(--space-1) var(--space-3); border-radius: var(--radius-md); font-size: var(--text-base); font-weight: 500; border: 1px solid var(--color-border); background: transparent; color: var(--color-text); cursor: pointer; transition: background-color var(--transition-fast); }
  .btn-small:hover { background: var(--color-bg-hover); }
</style>
