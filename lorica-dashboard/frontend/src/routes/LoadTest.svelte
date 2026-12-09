<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import {
    api,
    type LoadTestConfigResponse,
    type LoadTestResultResponse,
    type LoadTestProgress,
    type LoadTestComparison,
    type CreateLoadTestRequest,
    type UpdateLoadTestRequest,
    type RouteResponse,
  } from '../lib/api';
  import {
    LOAD_TEST_CONCURRENCY_MAX,
    LOAD_TEST_CONCURRENCY_MIN,
    LOAD_TEST_DURATION_S_MAX,
    LOAD_TEST_DURATION_S_MIN,
    LOAD_TEST_ERROR_THRESHOLD_PCT_MAX,
    LOAD_TEST_ERROR_THRESHOLD_PCT_MIN,
    LOAD_TEST_METHODS,
    LOAD_TEST_RPS_MAX,
    LOAD_TEST_RPS_MIN,
  } from '../lib/bench-limits.generated';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { showToast } from '../lib/toast';
  import { canWrite, canWriteRole } from '../lib/auth';

  let configs: LoadTestConfigResponse[] = $state([]);
  let routes: RouteResponse[] = $state([]);
  let proxyHttpPort = $state(8080);
  let proxyHttpsPort = $state(8443);
  let error = $state('');
  let loading = $state(true);

  // Live test state
  let progress: LoadTestProgress | null = $state(null);
  let wsConn: WebSocket | null = $state(null);
  // v1.5.1 audit M-13 : the `ws.onclose` reconnect path used to
  // call `setTimeout(connectWS, 3000)` without storing the timer
  // id, so navigating away during the 3 s backoff window left
  // the timer alive ; it fired after `onDestroy`, opened a fresh
  // WebSocket with no consumer, and accumulated one zombie
  // connection per navigate-out-and-back-in cycle. Track the
  // pending reconnect timer + the mounted state so onDestroy can
  // cancel both pending and future reconnects.
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let mounted = false;

  // Results
  let selectedConfigId = $state('');
  let results: LoadTestResultResponse[] = $state([]);
  let comparison: LoadTestComparison | null = $state(null);
  let resultsLoading = $state(false);
  let resultsError = $state('');

  // Form
  let showForm = $state(false);
  let editingConfig: LoadTestConfigResponse | null = $state(null);
  let formName = $state('');
  let formRouteId = $state('');
  let formPathSuffix = $state('/');
  let formMethod = $state('GET');
  let formConcurrency = $state(10);
  let formRps = $state(100);
  let formDuration = $state(30);
  let formErrorThreshold = $state(10.0);
  let formCron = $state('');
  let formError = $state('');
  let formSubmitting = $state(false);

  // Confirm
  let pendingStartId = $state('');
  let startWarnings: string[] = $state([]);
  let showConfirmStart = $state(false);
  let deletingConfig: LoadTestConfigResponse | null = $state(null);

  async function loadData() {
    loading = true;
    error = '';
    const [res, routesRes] = await Promise.all([
      api.listLoadTestConfigs(),
      api.listRoutes(),
    ]);
    if (res.data) configs = res.data;
    if (res.error) error = res.error.message;
    routes = (routesRes.data?.routes ?? []).filter((r) => r.enabled);
    // Fetch proxy ports from system API
    const sysRes = await api.getSystem();
    if (sysRes.data) {
      proxyHttpPort = sysRes.data.proxy?.http_port ?? 8080;
      proxyHttpsPort = sysRes.data.proxy?.https_port ?? 8443;
    }
    loading = false;
  }

  onMount(() => {
    mounted = true;
    loadData();
    connectWS();
  });

  onDestroy(() => {
    // v1.5.1 audit M-13 : cancel a pending reconnect AND mark
    // the component unmounted so any in-flight `ws.onclose`
    // that fires after this point short-circuits in `connectWS`
    // instead of opening a zombie WebSocket.
    mounted = false;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (wsConn) wsConn.close();
  });

  function connectWS() {
    // Gate the spawn on the mounted flag so a stale reconnect
    // timer that survived the cancel race in onDestroy (or a
    // future caller from a different lifecycle hook) cannot
    // open a fresh WebSocket on a destroyed component.
    if (!mounted) return;
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${location.host}/api/v1/loadtest/ws`);
    ws.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data) as LoadTestProgress | { active: false };
        if (data.active === false) {
          if (progress) runEnded(progress);
          progress = null;
        } else {
          progress = data as LoadTestProgress;
        }
      } catch { /* ignore malformed messages */ }
    };
    ws.onerror = () => { progress = null; };
    ws.onclose = () => {
      wsConn = null;
      // Track the reconnect timer so onDestroy can cancel it
      // (v1.5.1 audit M-13). Skip scheduling the reconnect at
      // all when the component is already unmounting - the
      // close was triggered by our own onDestroy and there is
      // nothing to reconnect to.
      if (!mounted) return;
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        connectWS();
      }, 3000);
    };
    wsConn = ws;
  }

  /// The run `last` described has ended and its result is stored: say
  /// how it ended and show the results of its configuration.
  function runEnded(last: LoadTestProgress) {
    if (last.aborted) {
      showToast(`Load test ${last.config_name} aborted: ${last.abort_reason ?? 'no reason given'}`, 'warning');
    } else {
      showToast(`Load test ${last.config_name} finished`, 'success');
    }
    loadResults(last.config_id);
  }

  /// The path a route's prefix adds before the suffix the form takes:
  /// empty for `/`, the prefix without its trailing slash otherwise.
  function routePrefix(route: RouteResponse): string {
    return route.path_prefix === '/' ? '' : route.path_prefix.replace(/\/+$/, '');
  }

  function suffixOf(path: string): string {
    return path.startsWith('/') ? path : `/${path}`;
  }

  /// The URL a configuration on `route` with path `suffix` targets: the
  /// route's hostname on the proxy's port, its prefix, then the suffix.
  function targetUrlFor(route: RouteResponse, suffix: string): string {
    const hasHttps = route.certificate_id || route.force_https;
    const proto = hasHttps ? 'https' : 'http';
    const port = hasHttps ? proxyHttpsPort : proxyHttpPort;
    return `${proto}://${route.hostname}:${port}${routePrefix(route)}${suffixOf(suffix)}`;
  }

  /// The route a stored target belongs to, the one with the longest
  /// prefix matching its path, and the path below that prefix.
  function routeAndSuffixOf(config: LoadTestConfigResponse): { routeId: string; suffix: string } {
    let host = config.headers?.Host ?? '';
    let pathname = '/';
    try {
      const u = new URL(config.target_url);
      if (!host) host = u.hostname;
      pathname = u.pathname || '/';
    } catch { /* keep the defaults */ }
    const under = (route: RouteResponse) => {
      const prefix = routePrefix(route);
      return prefix === '' || pathname === prefix || pathname.startsWith(`${prefix}/`);
    };
    const matched = routes
      .filter((r) => r.hostname === host && under(r))
      .sort((a, b) => routePrefix(b).length - routePrefix(a).length)[0];
    if (!matched) return { routeId: '', suffix: pathname };
    return { routeId: matched.id, suffix: pathname.slice(routePrefix(matched).length) || '/' };
  }

  let formTarget: string = $derived.by(() => {
    const route = routes.find((r) => r.id === formRouteId);
    return route ? targetUrlFor(route, formPathSuffix) : '';
  });

  function openCreateForm() {
    editingConfig = null;
    formName = '';
    formRouteId = '';
    formPathSuffix = '/';
    formMethod = 'GET';
    formConcurrency = 10;
    formRps = 100;
    formDuration = 30;
    formErrorThreshold = 10.0;
    formCron = '';
    formError = '';
    showForm = true;
  }

  function openEditForm(config: LoadTestConfigResponse) {
    editingConfig = config;
    formName = config.name;

    const target = routeAndSuffixOf(config);
    formRouteId = target.routeId;
    formPathSuffix = target.suffix;

    formMethod = config.method;
    formConcurrency = config.concurrency;
    formRps = config.requests_per_second;
    formDuration = config.duration_s;
    formErrorThreshold = config.error_threshold_pct;
    formCron = config.schedule_cron ?? '';
    formError = '';
    showForm = true;
  }

  function validate(): string {
    if (!formName.trim()) return 'Name is required';
    if (!formRouteId) return 'Select a route';
    if (formConcurrency < LOAD_TEST_CONCURRENCY_MIN || formConcurrency > LOAD_TEST_CONCURRENCY_MAX) {
      return `Concurrency must be between ${LOAD_TEST_CONCURRENCY_MIN} and ${LOAD_TEST_CONCURRENCY_MAX}`;
    }
    if (formRps < LOAD_TEST_RPS_MIN || formRps > LOAD_TEST_RPS_MAX) {
      return `Requests/sec must be between ${LOAD_TEST_RPS_MIN} and ${LOAD_TEST_RPS_MAX}`;
    }
    if (formDuration < LOAD_TEST_DURATION_S_MIN || formDuration > LOAD_TEST_DURATION_S_MAX) {
      return `Duration must be between ${LOAD_TEST_DURATION_S_MIN} and ${LOAD_TEST_DURATION_S_MAX} seconds`;
    }
    if (formErrorThreshold < LOAD_TEST_ERROR_THRESHOLD_PCT_MIN || formErrorThreshold > LOAD_TEST_ERROR_THRESHOLD_PCT_MAX) {
      return `Error threshold must be between ${LOAD_TEST_ERROR_THRESHOLD_PCT_MIN} and ${LOAD_TEST_ERROR_THRESHOLD_PCT_MAX}%`;
    }
    return '';
  }

  async function handleSubmit() {
    const err = validate();
    if (err) {
      formError = err;
      return;
    }

    const selectedRoute = routes.find((r) => r.id === formRouteId);
    if (!selectedRoute) {
      formError = 'Select a route';
      return;
    }

    // The load test engine resolves the hostname to 127.0.0.1 internally,
    // ensuring correct SNI for TLS while keeping traffic local.
    const targetUrl = targetUrlFor(selectedRoute, formPathSuffix);
    const headers: Record<string, string> = {};

    formSubmitting = true;
    formError = '';

    if (editingConfig) {
      const body: UpdateLoadTestRequest = {
        name: formName,
        target_url: targetUrl,
        method: formMethod,
        headers,
        concurrency: formConcurrency,
        requests_per_second: formRps,
        duration_s: formDuration,
        error_threshold_pct: formErrorThreshold,
        // Sent even when empty: the empty string clears a schedule.
        schedule_cron: formCron.trim(),
      };
      const res = await api.updateLoadTestConfig(editingConfig.id, body);
      formSubmitting = false;
      if (res.error) { formError = res.error.message; return; }
      showToast('Test config updated', 'success');
    } else {
      const body: CreateLoadTestRequest = {
        name: formName,
        target_url: targetUrl,
        method: formMethod,
        headers,
        concurrency: formConcurrency,
        requests_per_second: formRps,
        duration_s: formDuration,
        error_threshold_pct: formErrorThreshold,
        schedule_cron: formCron.trim() || undefined,
      };
      const res = await api.createLoadTestConfig(body);
      formSubmitting = false;
      if (res.error) { formError = res.error.message; return; }
      showToast('Test config created', 'success');
    }

    showForm = false;
    editingConfig = null;
    await loadData();
  }

  async function handleStart(configId: string) {
    const res = await api.startLoadTest(configId);
    if (res.error) { error = res.error.message; return; }
    if (res.data?.status === 'requires_confirmation') {
      pendingStartId = configId;
      startWarnings = res.data.warnings ?? [];
      showConfirmStart = true;
    } else {
      showToast('Load test started', 'success');
    }
  }

  async function handleConfirmedStart() {
    showConfirmStart = false;
    const res = await api.startLoadTestConfirmed(pendingStartId);
    if (res.error) error = res.error.message;
    pendingStartId = '';
  }

  async function handleAbort() {
    const res = await api.abortLoadTest();
    if (res.error) {
      showToast(`Abort failed: ${res.error.message}`, 'error');
      return;
    }
    showToast('Abort requested: the run stops once its in-flight requests end', 'success');
  }

  async function handleClone(id: string, name: string) {
    const res = await api.cloneLoadTestConfig(id, `${name} (copy)`);
    if (res.error) {
      showToast(`Test config not cloned: ${res.error.message}`, 'error');
      return;
    }
    showToast('Test config cloned', 'success');
    await loadData();
  }

  async function handleDelete() {
    if (!deletingConfig) return;
    const deletedId = deletingConfig.id;
    const res = await api.deleteLoadTestConfig(deletedId);
    deletingConfig = null;
    if (res.error) {
      showToast(`Test config not deleted: ${res.error.message}`, 'error');
      return;
    }
    showToast('Test config deleted', 'success');
    if (selectedConfigId === deletedId) {
      selectedConfigId = '';
      results = [];
      comparison = null;
    }
    await loadData();
  }

  async function loadResults(configId: string) {
    selectedConfigId = configId;
    resultsLoading = true;
    const [resResults, resCompare] = await Promise.all([
      api.getLoadTestResults(configId),
      api.compareLoadTestResults(configId),
    ]);
    // A configuration with no run answers the comparison 404: nothing
    // to compare, not an error to show.
    results = resResults.data ?? [];
    resultsError = resResults.error?.message ?? '';
    comparison = resCompare.data ?? null;
    resultsLoading = false;
  }

  function formatDelta(val: number | null): string {
    if (val === null) return '-';
    const sign = val >= 0 ? '+' : '';
    return `${sign}${val.toFixed(1)}%`;
  }

  function formatTarget(config: LoadTestConfigResponse): string {
    const host = config.headers?.Host;
    let path = '';
    try { path = new URL(config.target_url).pathname; } catch { /* ignore */ }
    return host ? `${host}${path}` : config.target_url;
  }

  function deltaColor(val: number | null, invertGood: boolean = false): string {
    if (val === null) return 'var(--color-text-muted)';
    const good = invertGood ? val > 0 : val < 0;
    if (Math.abs(val) < 2) return 'var(--color-text-muted)';
    return good ? 'var(--color-green)' : 'var(--color-red)';
  }
</script>

<div class="loadtest-page">
  <div class="page-header">
    <h1>Load Testing</h1>
    {#if $canWrite}
      <button class="btn btn-primary" onclick={openCreateForm}>+ New Test Config</button>
    {/if}
  </div>

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}

  <!-- Live progress panel -->
  {#if progress?.active}
    <div class="live-panel">
      <div class="live-header">
        <span class="live-dot"></span>
        <span class="live-title">{progress.aborted ? 'Aborting' : 'Test Running'}: {progress.config_name}</span>
        <!--
          Running and aborting a test are probes, not configuration:
          `follower_local_request` names `/api/v1/loadtest/abort` and
          `/api/v1/loadtest/start/`, so a follower still serves them
          and hiding them here would withhold a control the server
          would have honoured. Editing a test config is a different
          matter and stays on `canWrite` below.
        -->
        {#if $canWriteRole && !progress.aborted}
          <button class="btn btn-danger-small" onclick={handleAbort}>Abort</button>
        {/if}
      </div>
      <div class="live-stats">
        <div class="live-stat">
          <span class="live-label">Requests</span>
          <span class="live-value">{progress.total_requests.toLocaleString()}</span>
        </div>
        <div class="live-stat">
          <span class="live-label">RPS</span>
          <span class="live-value">{progress.current_rps.toFixed(0)}</span>
        </div>
        <div class="live-stat">
          <span class="live-label">Avg Latency</span>
          <span class="live-value">{progress.avg_latency_ms.toFixed(0)}ms</span>
        </div>
        <div class="live-stat">
          <span class="live-label">Error Rate</span>
          <span class="live-value" style="color: {progress.error_rate_pct > 5 ? 'var(--color-red)' : 'var(--color-green)'}">
            {progress.error_rate_pct.toFixed(1)}%
          </span>
        </div>
        <div class="live-stat">
          <span class="live-label">Elapsed</span>
          <span class="live-value">{progress.elapsed_s.toFixed(0)}s</span>
        </div>
      </div>
      {#if progress.aborted}
        <div class="abort-reason">Aborted: {progress.abort_reason}. The run ends once its in-flight requests do.</div>
      {/if}
    </div>
  {/if}

  {#if loading}
    <p class="loading">Loading test configurations...</p>
  {:else if configs.length === 0}
    <div class="empty-state">
      <p>No load test configurations yet.</p>
      {#if $canWrite}
        <button class="btn btn-primary" onclick={openCreateForm}>Create your first test</button>
      {/if}
    </div>
  {:else}
    <div class="table-wrapper">
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>Target</th>
            <th>Concurrency</th>
            <th>RPS</th>
            <th>Duration</th>
            <th>Schedule</th>
            <th class="col-actions">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each configs as c (c.id)}
            <tr class:selected={selectedConfigId === c.id}>
              <td>
                <button class="link-btn" onclick={() => loadResults(c.id)}>{c.name}</button>
              </td>
              <td class="mono small">{formatTarget(c)}</td>
              <td>{c.concurrency}</td>
              <td>{c.requests_per_second}</td>
              <td>{c.duration_s}s</td>
              <td class="mono small">{c.schedule_cron ? `${c.schedule_cron} (UTC)` : 'Manual'}</td>
              <td class="col-actions">
                <div class="row-actions">
                  {#if $canWriteRole}
                    <button class="btn btn-small btn-run" onclick={() => handleStart(c.id)} disabled={!!progress?.active} title={progress?.active ? 'Another test is already running' : 'Run this test'}>
                      Run
                    </button>
                  {/if}
                  {#if $canWrite}
                    <button class="btn-icon" onclick={() => openEditForm(c)} title="Edit" aria-label="Edit">
                      <!-- eslint-disable-next-line svelte/no-at-html-tags -->
                      {@html editIcon}
                    </button>
                    <button class="btn-icon" onclick={() => handleClone(c.id, c.name)} title="Clone" aria-label="Clone">
                      <!-- eslint-disable-next-line svelte/no-at-html-tags -->
                      {@html cloneIcon}
                    </button>
                    <button class="btn-icon btn-icon-danger" onclick={() => (deletingConfig = c)} title="Delete" aria-label="Delete">
                      <!-- eslint-disable-next-line svelte/no-at-html-tags -->
                      {@html trashIcon}
                    </button>
                  {/if}
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  <!-- Results panel -->
  {#if selectedConfigId}
    <div class="results-section">
      <h2>Results</h2>
      {#if resultsLoading}
        <p class="loading">Loading results...</p>
      {:else if resultsError}
        <div class="error-banner">Results not loaded: {resultsError}</div>
      {:else if results.length === 0}
        <div class="empty-state">
          <p>No test runs yet for this configuration.</p>
          <p class="text-muted">Click the Run button in the table above to execute a test.</p>
        </div>
      {:else}
        <!-- Comparison card -->
        {#if comparison}
          <div class="comparison-card">
            <h3>Latest vs Previous</h3>
            <div class="comparison-grid">
              <div class="comp-item">
                <span class="comp-label">Avg Latency</span>
                <span class="comp-value">{comparison.current.avg_latency_ms.toFixed(1)}ms</span>
                <span class="comp-delta" style="color: {deltaColor(comparison.latency_delta_pct)}">
                  {formatDelta(comparison.latency_delta_pct)}
                </span>
              </div>
              <div class="comp-item">
                <span class="comp-label">Throughput</span>
                <span class="comp-value">{comparison.current.throughput_rps.toFixed(0)} rps</span>
                <span class="comp-delta" style="color: {deltaColor(comparison.throughput_delta_pct, true)}">
                  {formatDelta(comparison.throughput_delta_pct)}
                </span>
              </div>
              <div class="comp-item">
                <span class="comp-label">p99</span>
                <span class="comp-value">{comparison.current.p99_latency_ms}ms</span>
              </div>
              <div class="comp-item">
                <span class="comp-label">Errors</span>
                <span class="comp-value">{comparison.current.failed_requests}</span>
              </div>
            </div>
          </div>
        {/if}

        <!-- History table -->
        <div class="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Date</th>
                <th>Requests</th>
                <th>Success</th>
                <th>Failed</th>
                <th>Avg Latency</th>
                <th>p95</th>
                <th>p99</th>
                <th>RPS</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {#each results as r (r.started_at)}
                <tr>
                  <td class="mono small">{new Date(r.started_at).toLocaleString()}</td>
                  <td>{r.total_requests.toLocaleString()}</td>
                  <td style="color: var(--color-green)">{r.successful_requests.toLocaleString()}</td>
                  <td style="color: {r.failed_requests > 0 ? 'var(--color-red)' : 'var(--color-text-muted)'}">{r.failed_requests}</td>
                  <td class="mono">{r.avg_latency_ms.toFixed(1)}ms</td>
                  <td class="mono">{r.p95_latency_ms}ms</td>
                  <td class="mono">{r.p99_latency_ms}ms</td>
                  <td>{r.throughput_rps.toFixed(0)}</td>
                  <td>
                    {#if r.aborted}
                      <span class="status-aborted" title={r.abort_reason ?? ''}>Aborted</span>
                    {:else}
                      <span class="status-done">Done</span>
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  {/if}

  {#if deletingConfig}
    <ConfirmDialog
      title="Delete Test Config"
      message="Delete '{deletingConfig.name}'? All associated results will be lost."
      confirmLabel="Delete"
      onconfirm={handleDelete}
      oncancel={() => (deletingConfig = null)}
    />
  {/if}

  {#if showConfirmStart}
    <ConfirmDialog
      title="Exceeds Safe Limits"
      message="This test exceeds configured safe limits: {startWarnings.join(', ')}. Proceed anyway?"
      confirmLabel="Start Anyway"
      onconfirm={handleConfirmedStart}
      oncancel={() => (showConfirmStart = false)}
    />
  {/if}

  {#if showForm}
    <div class="overlay" role="dialog" aria-modal="true" tabindex="-1" onclick={(e) => { if (e.target === e.currentTarget) { showForm = false; editingConfig = null; } }} onkeydown={(e) => { if (e.key === 'Escape') { showForm = false; editingConfig = null; } }}>
      <div class="modal">
        <h2>{editingConfig ? 'Edit Load Test' : 'New Load Test'}</h2>
        {#if formError}
          <div class="form-error">{formError}</div>
        {/if}

        <div class="form-group">
          <label for="loadtest-name">Name <span class="required">*</span></label>
          <input id="loadtest-name" type="text" bind:value={formName} placeholder="Weekly backend stress test" />
        </div>

        <div class="form-group">
          <label for="loadtest-route">Route <span class="required">*</span></label>
          <select id="loadtest-route" bind:value={formRouteId}>
            <option value="">Select a route...</option>
            {#each routes as route (route.id)}
              <option value={route.id}>{route.hostname}{route.path_prefix !== '/' ? route.path_prefix : ''}</option>
            {/each}
          </select>
        </div>
        <div class="form-group">
          <label for="loadtest-path">Path</label>
          <input id="loadtest-path" type="text" bind:value={formPathSuffix} placeholder="/" />
          <span class="hint">Path under the route's prefix, e.g. /health.</span>
          {#if formTarget}
            <span class="hint" data-testid="loadtest-target">Target: <code>{formTarget}</code></span>
          {/if}
        </div>

        <div class="form-row">
          <div class="form-group">
            <label for="loadtest-method">Method</label>
            <select id="loadtest-method" bind:value={formMethod}>
              {#each LOAD_TEST_METHODS as m (m)}
                <option value={m}>{m}</option>
              {/each}
            </select>
          </div>
          <div class="form-group">
            <label for="loadtest-duration">Duration (s)</label>
            <input id="loadtest-duration" type="number" bind:value={formDuration} min={LOAD_TEST_DURATION_S_MIN} max={LOAD_TEST_DURATION_S_MAX} />
          </div>
        </div>

        <div class="form-row">
          <div class="form-group">
            <label for="loadtest-concurrency">Concurrency</label>
            <input id="loadtest-concurrency" type="number" bind:value={formConcurrency} min={LOAD_TEST_CONCURRENCY_MIN} max={LOAD_TEST_CONCURRENCY_MAX} />
            <span class="hint">Number of simultaneous connections to the target.</span>
          </div>
          <div class="form-group">
            <label for="loadtest-rps">Requests/sec</label>
            <input id="loadtest-rps" type="number" bind:value={formRps} min={LOAD_TEST_RPS_MIN} max={LOAD_TEST_RPS_MAX} />
            <span class="hint">Target throughput. Total requests = RPS x Duration.</span>
          </div>
        </div>

        <div class="form-group">
          <label for="loadtest-error-threshold">Error Abort Threshold (%)</label>
          <input id="loadtest-error-threshold" type="number" bind:value={formErrorThreshold} min={LOAD_TEST_ERROR_THRESHOLD_PCT_MIN} max={LOAD_TEST_ERROR_THRESHOLD_PCT_MAX} step="0.5" />
        </div>

        <div class="form-group">
          <label for="loadtest-cron">Schedule (cron in UTC, optional)</label>
          <input id="loadtest-cron" type="text" bind:value={formCron} placeholder="0 3 * * 1 (Mon 03:00 UTC)" />
          <span class="hint">
            5 fields, min hour dom month dow, evaluated in UTC. A field takes *, a number, a list (0,30),
            a range (1-5) or a step (*/15). A run beyond the safe limits (Settings) is skipped, since
            nobody is there to confirm it. Empty for manual runs only.
          </span>
        </div>

        <div class="form-actions">
          <button class="btn btn-cancel" onclick={() => { showForm = false; editingConfig = null; }}>Cancel</button>
          <button class="btn btn-primary" onclick={handleSubmit} disabled={formSubmitting}>
            {formSubmitting ? 'Saving...' : editingConfig ? 'Update' : 'Create'}
          </button>
        </div>
      </div>
    </div>
  {/if}
</div>

<script lang="ts" module>
  const editIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>';
  const cloneIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
  const trashIcon = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg>';
</script>

<style>
  .loadtest-page { max-width: none; }

  /* Live progress panel */
  .live-panel { background: var(--color-bg-card); border: 2px solid var(--color-primary); border-radius: var(--radius-xl); padding: var(--space-4) var(--space-5); margin-bottom: var(--space-6); box-shadow: var(--shadow-md); }
  .live-header { display: flex; align-items: center; gap: var(--space-3); margin-bottom: var(--space-3); }
  .live-dot { width: 10px; height: 10px; border-radius: 50%; background: var(--color-green); animation: pulse 1.5s infinite; }
  @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.4; } }
  .live-title { font-weight: 600; flex: 1; }
  .btn-danger-small { padding: var(--space-1) var(--space-3); border-radius: var(--radius-md); font-size: var(--text-base); font-weight: 500; border: none; background: var(--color-red); color: white; cursor: pointer; transition: background-color var(--transition-fast); }
  .btn-danger-small:hover { filter: brightness(0.9); }
  .live-stats { display: grid; grid-template-columns: repeat(5, 1fr); gap: var(--space-4); }
  .live-stat { text-align: center; }
  .live-label { display: block; font-size: var(--text-xs); text-transform: uppercase; letter-spacing: 0.05em; color: var(--color-text-muted); margin-bottom: var(--space-1); }
  .live-value { font-size: 1.25rem; font-weight: 700; font-family: var(--mono); }
  .abort-reason { margin-top: var(--space-3); padding: var(--space-2) var(--space-3); background: var(--color-red-subtle); border-radius: var(--radius-md); color: var(--color-red); font-size: var(--text-base); }

  /* Config table extras */
  tr.selected td { background: var(--color-primary-subtle); }
  .btn-small { padding: var(--space-1) 0.625rem; border-radius: var(--radius-md); font-size: var(--text-base); font-weight: 500; border: 1px solid var(--color-border); background: transparent; color: var(--color-text); cursor: pointer; transition: background-color var(--transition-fast); }
  .btn-run { border-color: var(--color-green); color: var(--color-green); }
  .btn-run:hover { background: var(--color-green-subtle); }
  .btn-run:disabled { opacity: 0.4; cursor: not-allowed; }

  /* Comparison card */
  .results-section { margin-top: var(--space-8); }
  .results-section h2 { margin: 0 0 var(--space-4); }
  .comparison-card { background: var(--color-bg-card); border: 1px solid var(--color-border); border-radius: var(--radius-xl); padding: var(--space-4) var(--space-5); margin-bottom: var(--space-6); box-shadow: var(--shadow-sm); }
  .comparison-card h3 { margin: 0 0 var(--space-3); font-size: var(--text-md); }
  .comparison-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: var(--space-4); }
  .comp-item { text-align: center; }
  .comp-label { display: block; font-size: var(--text-xs); text-transform: uppercase; letter-spacing: 0.05em; color: var(--color-text-muted); margin-bottom: var(--space-1); }
  .comp-value { display: block; font-size: var(--text-lg); font-weight: 700; font-family: var(--mono); }
  .comp-delta { display: block; font-size: var(--text-base); font-weight: 600; margin-top: 2px; }
  .status-done { color: var(--color-green); font-weight: 500; }
  .status-aborted { color: var(--color-red); font-weight: 500; cursor: help; }
</style>
