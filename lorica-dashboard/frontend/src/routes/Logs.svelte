<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { get } from 'svelte/store';
  import { api, type LogEntry, type LogsQuery } from '../lib/api';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import NodeFilter from '../components/NodeFilter.svelte';
  import StreamLogView, { STREAM_LOG_REFRESH_MS } from '../components/StreamLogView.svelte';
  import { canReadFleet, canWrite } from '../lib/auth';
  import { clusterStatus, nodeScope, type NodeScope } from '../lib/cluster';
  import { downloadFrom } from '../lib/download';
  import {
    TIME_RANGES,
    createScopedLoader,
    formatLogTimestamp,
    logRowKey,
    mergeLiveTail,
    rangeStart,
    readFleetPages,
    toDatetimeLocal,
  } from '../lib/log-view';
  import { hostFilterOf, logsFiltersOf } from '../lib/route-links';
  import { currentQuery } from '../lib/router';
  import { logsViewOf, streamOf, type LogsView } from '../lib/stream-links';
  import { showToast } from '../lib/toast';
  import { sinceText } from '../lib/traffic-periods';
  import { visibleInterval } from '../lib/visible-interval';
  import Icon from '../components/Icon.svelte';
  import RefreshControl from '../components/RefreshControl.svelte';

  // HTTP access log or stream access log (Story 12.9), as the link that
  // opened the page asks; the stream table may arrive filtered on one
  // stream, the HTTP one on one route's host, one node, one class of
  // status and one stretch of time.
  const openedWith = get(currentQuery);
  let view = $state<LogsView>(logsViewOf(openedWith));
  const linkedStream = streamOf(openedWith);
  const linked = logsFiltersOf(openedWith);

  let entries: LogEntry[] = $state([]);
  let total = $state(0);
  let error = $state('');
  let loading = $state(true);
  let lastRefresh: Date | null = $state(null);
  let streamLog: StreamLogView | undefined = $state();
  let streamLastRefresh: Date | null = $state(null);
  let streamEntriesSource: 'local' | 'fan-in' = $state('local');
  let showClearConfirm = $state(false);

  // Filters
  let searchText = $state('');
  let filterRoute = $state(hostFilterOf(openedWith));
  let filterClientIp = $state('');
  let filterStatusCategory = $state(linked.status);
  let filterTimeRange = $state('');
  /** The stretch of time a link asked for. It stands in for the time range until it is removed or a range is picked. */
  let linkedWindow = $state(linked.window ?? null);
  let filterLimit = $state(500);
  /**
   * Node filter choice (Story 9.7 AC #5): `''` for this node, a
   * follower's id, or every follower. This node is the default because
   * the control plane's own traffic is never fanned in, so no fan-in
   * read can show it.
   */
  let filterNode = $state(linked.node);
  /** Where the next read goes. Without `canReadFleet` there is no filter, so always here. */
  const scope = $derived<NodeScope>($canReadFleet ? nodeScope(filterNode) : { store: 'local' });
  /** Whether the next read goes to the FAN-IN store; the live tail follows it. */
  const readsFanIn = $derived(scope.store === 'fan-in');
  /**
   * Which store the rows on screen came from. The Node column and the
   * actions on this node's own log follow it rather than the filter, so
   * the table never carries one store's rows under the other's controls.
   */
  let entriesSource = $state<NodeScope['store']>('local');
  /**
   * Row id to the node that produced it, for the fan-in table's Node
   * column.
   *
   * Keyed by id rather than held parallel to `entries`, because the
   * table renders them reversed and an index-aligned array would
   * silently mislabel every row. Kept beside the rows rather than
   * pushed into `LogEntry`: that type is the single-node shape the
   * rest of the page and the export path share, and widening it for a
   * column only the fleet view shows would put an always-empty field
   * on every standalone install.
   */
  let fleetNodeById = $state<Record<number, string>>({});
  let autoRefresh = $state(localStorage.getItem('lorica-logs-autorefresh') !== 'false');

  // Export controls
  let showExport = $state(false);
  let exportFormat = $state<'csv' | 'json'>('csv');
  let exportFrom = $state('');
  let exportTo = $state('');

  // The default export window: the last 24 hours, in the browser's zone,
  // which is how the `datetime-local` inputs read their values.
  function initExportDefaults() {
    const now = new Date();
    exportTo = toDatetimeLocal(now);
    exportFrom = toDatetimeLocal(new Date(now.getTime() - 24 * 60 * 60 * 1000));
  }

  // The header's Refresh, Export and Clear act on whichever table is shown.
  function refreshView() {
    if (view === 'streams') streamLog?.refresh();
    else void loadLogs();
  }

  function toggleExport() {
    if (view === 'streams') {
      streamLog?.toggleExport();
      return;
    }
    if (!showExport) initExportDefaults();
    showExport = !showExport;
  }

  function askClear() {
    if (view === 'streams') streamLog?.askClear();
    else showClearConfirm = true;
  }

  /** The first digit of the status filter's choice, if it has one. */
  function statusClass(category: string): number | null {
    return /^[1-5]xx$/.test(category) ? Number(category.charAt(0)) : null;
  }

  /** The same as the bounds this node's own log is filtered by. */
  function statusBounds(category: string): { status_min: number; status_max: number } | null {
    const hundreds = statusClass(category);
    return hundreds === null ? null : { status_min: hundreds * 100, status_max: hundreds * 100 + 99 };
  }

  /** The search, host, client IP and status filters on screen, as the backend reads them. */
  function screenFilters(): LogsQuery {
    const params: LogsQuery = {};
    if (searchText.trim()) params.search = searchText.trim();
    if (filterRoute.trim()) params.route = filterRoute.trim();
    if (filterClientIp.trim()) params.client_ip = filterClientIp.trim();
    const bounds = statusBounds(filterStatusCategory);
    if (bounds) Object.assign(params, bounds);
    return params;
  }

  let exporting = $state(false);

  // The export takes the filters on screen, and its own window in
  // place of the time-range filter.
  async function exportLogs() {
    const url = api.logsExportUrl({
      ...screenFilters(),
      ...(exportFrom ? { time_from: new Date(exportFrom).toISOString() } : {}),
      ...(exportTo ? { time_to: new Date(exportTo).toISOString() } : {}),
      format: exportFormat,
    });
    exporting = true;
    const outcome = await downloadFrom(url, `access-logs.${exportFormat}`);
    exporting = false;
    if (!outcome.ok) showToast(`Export failed: ${outcome.message}`, 'error');
  }

  const POLL_INTERVAL_MS = 5000;
  let wsConnected = $state(false);

  function matchesFilters(e: LogEntry): boolean {
    const bounds = statusBounds(filterStatusCategory);
    if (bounds && (e.status < bounds.status_min || e.status > bounds.status_max)) return false;
    if (searchText.trim()) {
      const s = searchText.trim().toLowerCase();
      if (!e.method.toLowerCase().includes(s)
        && !e.path.toLowerCase().includes(s)
        && !e.host.toLowerCase().includes(s)
        && !e.backend.toLowerCase().includes(s)
        && !(e.error ?? '').toLowerCase().includes(s)) return false;
    }
    if (filterRoute.trim() && !e.host.includes(filterRoute.trim())) return false;
    if (filterClientIp.trim() && !e.client_ip.startsWith(filterClientIp.trim())) return false;
    if (linkedWindow) {
      const at = Date.parse(e.timestamp);
      if (at < linkedWindow.from || at > linkedWindow.to) return false;
    }
    return true;
  }

  /** A late fan-in page would otherwise land under this node's live tail, or the reverse. */
  const readScoped = createScopedLoader();

  /**
   * The live-tail rows that arrived since the latest read of this
   * node's log started. The stored page may not hold them yet (each
   * writer batches its inserts), so they are kept on top of it when it
   * lands rather than replaced by it.
   */
  let tailSinceRead: LogEntry[] = [];

  /** Follower id to name, from the roster the shell already polls. */
  const nodeNames = $derived(
    new Map(($clusterStatus?.fleet ?? []).map((n) => [n.node_id, n.name])),
  );

  async function loadLogs() {
    const params: LogsQuery = { ...screenFilters(), limit: filterLimit };
    const from = linkedWindow ? new Date(linkedWindow.from).toISOString() : rangeStart(filterTimeRange);
    const to = linkedWindow ? new Date(linkedWindow.to).toISOString() : null;
    if (from) params.time_from = from;
    if (to) params.time_to = to;
    const status = statusClass(filterStatusCategory);
    tailSinceRead = [];

    const outcome = await readScoped(scope, {
      local: () => api.getLogs(params),
      // On a control plane with a follower picked, or all of them, read
      // the FAN-IN store rather than this node's own log. It filters on
      // host, status and time only, so the page hides the other filters there.
      fanIn: (node) =>
        readFleetPages(filterLimit, (page) =>
          api.getFleetLogs({
            ...(node ? { node } : {}),
            ...(filterRoute.trim() ? { route: filterRoute.trim() } : {}),
            ...(status === null ? {} : { status_class: status }),
            ...(from ? { from } : {}),
            ...(to ? { to } : {}),
            ...page,
          }),
        ),
      showLocal: (data) => {
        entries = mergeLiveTail(data.entries, tailSinceRead, filterLimit);
        entriesSource = 'local';
        total = data.total + (entries.length - Math.min(data.entries.length, entries.length));
      },
      // The fan-in view has no total, by design, so the count is the
      // rows read rather than a number the server had to scan for. The
      // fan-in store answers newest first and the table, like this
      // node's, shows `entries` reversed, so they are put oldest first.
      showFanIn: (rows) => {
        entries = [...rows].reverse().map((r) => ({
          id: r.id,
          timestamp: r.timestamp,
          method: r.method,
          path: r.path,
          host: r.host,
          status: r.status,
          latency_ms: r.latency_ms,
          backend: r.backend,
          error: r.error === '' ? null : r.error,
          client_ip: r.client_ip,
          // The fan-in view does not carry these: they are local
          // request details the fleet table has no column for.
          is_xff: false,
          xff_proxy_ip: '',
          source: '',
          request_id: r.request_id,
        }));
        fleetNodeById = Object.fromEntries(rows.map((r) => [r.id, r.node_id]));
        entriesSource = 'fan-in';
        total = rows.length;
      },
    });
    if (outcome.stale) return;
    error = outcome.error;
    loading = false;
    lastRefresh = new Date();
  }

  /**
   * A new node filter choice. The rows on screen belong to the previous
   * one, possibly in the other store, so they go before the read rather
   * than sitting under the new choice's controls until it lands.
   */
  function selectNode(choice: string) {
    filterNode = choice;
    entries = [];
    fleetNodeById = {};
    total = 0;
    entriesSource = scope.store;
    error = '';
    loading = true;
    void loadLogs();
  }

  function showAnyTime() {
    linkedWindow = null;
    void loadLogs();
  }

  // A link that names a node may be opened before this page knows it is
  // on a control plane, and the first read is then this node's own log.
  let fleetReadable = get(canReadFleet);
  $effect(() => {
    if ($canReadFleet === fleetReadable) return;
    fleetReadable = $canReadFleet;
    untrack(() => {
      if (filterNode !== '') selectNode(filterNode);
    });
  });

  async function handleClearLogs() {
    const res = await api.clearLogs();
    if (res.error) {
      error = res.error.message;
    } else {
      entries = [];
      total = 0;
    }
  }

  function statusColor(status: number): string {
    if (status >= 500) return 'var(--color-red)';
    if (status >= 400) return 'var(--color-orange)';
    if (status >= 300) return 'var(--color-text-muted)';
    if (status >= 200) return 'var(--color-green)';
    return 'var(--color-text)';
  }

  onMount(() => {
    loadLogs();
  });

  // The live tail and its polling fallback belong to this effect alone:
  // its cleanup runs when the page unmounts and before every re-run.
  // The cleanup detaches the socket's handlers before closing it,
  // because the close event arrives after `close()` returns, and a
  // handler still attached would restart polling on a page that no
  // longer exists (#60).
  //
  // The live tail carries only THIS node's rows and the fan-in view
  // has no node id for them, so they would render under "-" beside
  // genuinely fanned-in rows: the control plane's own traffic,
  // labelled as if its origin were unknown. A fan-in read polls
  // instead. Reading `readsFanIn` here moves the page between the tail
  // and polling as the operator picks this node or a follower.
  //
  // The live tail and the poll feed the HTTP table only; the stream
  // table polls on its own, so switching to it ends both here.
  $effect(() => {
    localStorage.setItem('lorica-logs-autorefresh', String(autoRefresh));
    if (!autoRefresh || view !== 'http') return;

    let stopPollTimer: (() => void) | null = null;
    const startPolling = () => {
      stopPollTimer ??= visibleInterval(() => void loadLogs(), POLL_INTERVAL_MS);
    };
    const stopPolling = () => {
      stopPollTimer?.();
      stopPollTimer = null;
    };

    startPolling();
    if (readsFanIn) return stopPolling;

    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const socket = new WebSocket(`${proto}//${location.host}/api/v1/logs/ws`);
    socket.onopen = () => {
      wsConnected = true;
      stopPolling();
    };
    socket.onmessage = (event) => {
      try {
        const entry: LogEntry = JSON.parse(event.data);
        if (matchesFilters(entry)) {
          entries = [...entries.slice(-(filterLimit - 1)), entry];
          tailSinceRead.push(entry);
          total += 1;
        }
      } catch { /* ignore malformed messages */ }
    };
    socket.onclose = () => {
      wsConnected = false;
      startPolling();
    };
    socket.onerror = () => socket.close();

    return () => {
      socket.onopen = null;
      socket.onmessage = null;
      socket.onclose = null;
      socket.onerror = null;
      socket.close();
      wsConnected = false;
      stopPolling();
    };
  });

  const statusCategories = [
    { value: '', label: 'All statuses' },
    { value: '2xx', label: '2xx Success' },
    { value: '3xx', label: '3xx Redirect' },
    { value: '4xx', label: '4xx Client Error' },
    { value: '5xx', label: '5xx Server Error' },
  ];
</script>

<div class="logs-page">
  <div class="page-header">
    <h1>Logs</h1>
    <div class="header-actions">
      <div class="view-switch" role="group" aria-label="Log table">
        <button class="btn btn-secondary" class:active={view === 'http'} aria-pressed={view === 'http'} onclick={() => (view = 'http')}>HTTP</button>
        <button class="btn btn-secondary" class:active={view === 'streams'} aria-pressed={view === 'streams'} onclick={() => (view = 'streams')}>Streams</button>
      </div>
      <RefreshControl
        lastRefresh={view === 'http' ? lastRefresh : streamLastRefresh}
        everyMs={view === 'http' ? POLL_INTERVAL_MS : STREAM_LOG_REFRESH_MS}
        pausable
        bind:auto={autoRefresh}
        liveLabel={view === 'http' && wsConnected ? 'Live (WebSocket)' : null}
        onrefresh={refreshView}
      />
      <!-- Export and Clear act on this node's own log, so they are
           absent while the table shows followers' rows rather than
           wired to a target other than the one displayed. -->
      {#if (view === 'http' ? entriesSource : streamEntriesSource) === 'local'}
        <button class="btn btn-secondary" onclick={toggleExport}>Export</button>
        {#if $canWrite}
          <button class="btn btn-danger" onclick={askClear}>Clear</button>
        {/if}
      {/if}
    </div>
  </div>

  {#if view === 'streams'}
    <StreamLogView
      bind:this={streamLog}
      bind:lastRefresh={streamLastRefresh}
      bind:entriesSource={streamEntriesSource}
      initialStreamId={linkedStream}
      {autoRefresh}
    />
  {:else}

  {#if showExport && entriesSource === 'local'}
    <div class="export-panel">
      <div class="export-row">
        <label class="export-label">
          From
          <input type="datetime-local" class="export-input" bind:value={exportFrom} />
        </label>
        <label class="export-label">
          To
          <input type="datetime-local" class="export-input" bind:value={exportTo} />
        </label>
        <label class="export-label">
          Format
          <select class="export-select" bind:value={exportFormat}>
            <option value="csv">CSV</option>
            <option value="json">JSON</option>
          </select>
        </label>
        <button class="btn btn-primary" onclick={exportLogs} disabled={exporting}>{exporting ? 'Downloading...' : 'Download'}</button>
      </div>
      <p class="export-hint">Exports this node's rows matching the search, host, client IP and status filters above, over this window, up to the server's export cap.</p>
    </div>
  {/if}

  <div class="filters">
    <NodeFilter
      value={filterNode}
      offerAllFollowers
      onchange={selectNode}
    />
    <!-- The fan-in read filters on host, status and time only. A search or
         a client IP filter left on screen there would filter nothing, so
         they are hidden rather than shown and ignored. -->
    {#if !readsFanIn}
      <input
        type="text"
        class="filter-input search-input"
        placeholder="Search logs..."
        bind:value={searchText}
        onkeydown={(e) => { if (e.key === 'Enter') loadLogs(); }}
      />
      <input
        type="text"
        class="filter-input ip-input"
        placeholder="Filter by Client IP..."
        bind:value={filterClientIp}
        onkeydown={(e) => { if (e.key === 'Enter') loadLogs(); }}
      />
    {/if}
    <input
      type="text"
      class="filter-input route-input"
      placeholder="Filter by host..."
      bind:value={filterRoute}
      onkeydown={(e) => { if (e.key === 'Enter') loadLogs(); }}
    />
    <select class="filter-select" aria-label="Filter by status" bind:value={filterStatusCategory} onchange={loadLogs}>
      {#each statusCategories as cat (cat.value)}
        <option value={cat.value}>{cat.label}</option>
      {/each}
    </select>
    {#if linkedWindow}
      <span class="time-window">
        {sinceText(linkedWindow.from, Date.now())} to {sinceText(linkedWindow.to, Date.now())}
        <button type="button" class="btn-icon" aria-label="Show any time" title="Show any time" onclick={showAnyTime}><Icon name="x" size={14} /></button>
      </span>
    {/if}
    <select
      class="filter-select"
      aria-label="Filter by time"
      bind:value={filterTimeRange}
      onchange={() => { linkedWindow = null; void loadLogs(); }}
    >
      {#each TIME_RANGES as tr (tr.value)}
        <option value={tr.value}>{tr.label}</option>
      {/each}
    </select>
    <select class="filter-select" bind:value={filterLimit} onchange={loadLogs}>
      <option value={100}>100</option>
      <option value={500}>500</option>
      <option value={1000}>1 000</option>
      <option value={5000}>5 000</option>
      <option value={10000}>10 000</option>
    </select>
    <span class="entry-count">{entries.length === total ? `${total} entries` : `${entries.length} of ${total} entries`}</span>
  </div>

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}

  {#if loading}
    <p class="loading">Loading logs...</p>
  {:else if entries.length === 0 && !error}
    <div class="empty-state">
      <p>No log entries yet. Logs appear when requests are proxied.</p>
    </div>
  {:else if entries.length > 0}
    <div class="table-wrapper">
      <table>
        <thead>
          <tr>
            {#if entriesSource === 'fan-in'}
              <th>Node</th>
            {/if}
            <th>Time</th>
            <th>Method</th>
            <th>Client IP</th>
            <th>Host</th>
            <th>Path</th>
            <th>Status</th>
            <th>Latency</th>
            <th>Backend</th>
            <th>Error</th>
          </tr>
        </thead>
        <tbody>
          {#each [...entries].reverse() as entry (entriesSource === 'fan-in' ? `fan-in:${entry.id}` : logRowKey(entry))}
            <tr>
              {#if entriesSource === 'fan-in'}
                {@const nodeId = fleetNodeById[entry.id]}
                <td class="mono" title={nodeId}>{(nodeId && nodeNames.get(nodeId)) || nodeId || '-'}</td>
              {/if}
              <td class="mono time-col">{formatLogTimestamp(entry.timestamp)}</td>
              <td class="method-col">
                <span class="method-badge">{entry.method}</span>
              </td>
              <td class="mono ip-col">
                {#if entry.source === 'loadtest'}
                  <span class="source-badge loadtest" title="Request from Lorica load test engine">Load Test</span>
                {:else if entry.client_ip === '127.0.0.1' && !entry.is_xff}
                  <span class="source-badge internal" title="Request from localhost (health check or internal)">Internal</span>
                {:else}
                  {entry.client_ip || '-'}
                  {#if entry.is_xff}
                    <span class="xff-indicator" title="IP from X-Forwarded-For{entry.xff_proxy_ip ? ` - forwarded by ${entry.xff_proxy_ip}` : ''}">(i)</span>
                  {/if}
                {/if}
              </td>
              <td class="host-col">{entry.host}</td>
              <td class="mono path-col" title={entry.path}>{entry.path}</td>
              <td>
                <span class="status-code" style="color: {statusColor(entry.status)}">
                  {entry.status}
                </span>
              </td>
              <td class="mono">{entry.latency_ms}ms</td>
              <td class="mono backend-col">{entry.backend}</td>
              <td class="error-col">
                {#if entry.error}
                  <span class="error-text" title={entry.error}>{entry.error}</span>
                {:else}
                  <span class="text-muted">-</span>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  {/if}

  {#if showClearConfirm}
    <ConfirmDialog
      title="Clear Logs"
      message="This will permanently delete all log entries. This action cannot be undone."
      confirmLabel="Clear"
      onconfirm={() => { showClearConfirm = false; handleClearLogs(); }}
      oncancel={() => (showClearConfirm = false)}
    />
  {/if}
</div>

<style>
  .logs-page { max-width: none; }

  .view-switch {
    display: flex;
  }

  .view-switch .btn {
    border-radius: 0;
  }

  .view-switch .btn:first-child {
    border-radius: var(--radius-md) 0 0 var(--radius-md);
  }

  .view-switch .btn:last-child {
    border-radius: 0 var(--radius-md) var(--radius-md) 0;
  }

  .view-switch .btn.active {
    background: var(--color-primary-subtle);
    color: var(--color-primary-text);
    border-color: var(--color-primary);
  }


  .export-panel {
    padding: var(--space-3) var(--space-4);
    margin-bottom: var(--space-4);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    background: var(--color-bg-card);
  }

  .export-row {
    display: flex;
    align-items: flex-end;
    gap: var(--space-4);
    flex-wrap: wrap;
  }

  .export-hint {
    margin: var(--space-2) 0 0;
    font-size: var(--text-sm);
    color: var(--color-text-muted);
  }

  .export-label {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    font-size: var(--text-sm);
    color: var(--color-text-muted);
    font-weight: 500;
  }

  .export-input,
  .export-select {
    padding: var(--space-2) var(--space-3);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    background: var(--color-bg-input);
    color: var(--color-text);
    font-size: var(--text-md);
  }

  .export-input:focus,
  .export-select:focus {
    outline: none;
    border-color: var(--color-primary);
    box-shadow: 0 0 0 3px var(--color-primary-subtle);
  }

  .filters {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
    margin-bottom: var(--space-4);
  }

  .filter-input {
    padding: var(--space-2) var(--space-3);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    background: var(--color-bg-input);
    color: var(--color-text);
    font-size: var(--text-md);
  }

  .filter-input:focus {
    outline: none;
    border-color: var(--color-primary);
    box-shadow: 0 0 0 3px var(--color-primary-subtle);
  }

  .search-input {
    flex: 1;
    min-width: 200px;
    max-width: none;
  }

  .route-input {
    width: 180px;
  }

  .time-window {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
    padding-left: var(--space-3);
    border-radius: var(--radius-md);
    background: var(--color-primary-subtle);
    color: var(--color-primary-text);
    font-size: var(--text-md);
    white-space: nowrap;
  }

  .ip-input {
    width: 160px;
  }

  .filter-select {
    padding: var(--space-2) var(--space-3);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    background: var(--color-bg-input);
    color: var(--color-text);
    font-size: var(--text-md);
  }

  .filter-select:focus {
    outline: none;
    border-color: var(--color-primary);
    box-shadow: 0 0 0 3px var(--color-primary-subtle);
  }

  .entry-count {
    font-size: var(--text-base);
    color: var(--color-text-muted);
    white-space: nowrap;
  }

  .time-col {
    white-space: nowrap;
    color: var(--color-text-muted);
  }

  .method-badge {
    display: inline-block;
    padding: 0.0625rem 0.375rem;
    border-radius: var(--radius-sm);
    font-size: 0.6875rem;
    font-weight: 600;
    font-family: var(--mono);
    background: var(--color-primary-subtle);
    color: var(--color-primary-text);
  }

  .ip-col {
    white-space: nowrap;
  }

  .xff-indicator {
    display: inline-block;
    font-size: 0.625rem;
    font-weight: 700;
    color: var(--color-primary);
    margin-left: 0.25rem;
    cursor: help;
  }

  .source-badge {
    display: inline-block;
    font-size: 0.625rem;
    font-weight: 600;
    padding: 0.1rem 0.375rem;
    border-radius: 9999px;
    cursor: help;
  }

  .source-badge.loadtest {
    background: rgba(245, 158, 11, 0.15);
    color: var(--color-orange-text);
  }

  .source-badge.internal {
    background: rgba(148, 163, 184, 0.15);
    color: var(--color-text);
  }

  .host-col {
    max-width: 180px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .path-col {
    max-width: 250px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .status-code {
    font-family: var(--mono);
    font-weight: 600;
    font-size: var(--text-base);
  }

  .backend-col {
    max-width: 160px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--color-text-muted);
  }

  .error-col {
    max-width: 200px;
  }

  .error-text {
    color: var(--color-red);
    font-size: var(--text-sm);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    display: block;
    max-width: 200px;
  }
</style>
