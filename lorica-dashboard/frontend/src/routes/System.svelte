<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type NodeStreamBudget, type SystemResponse, type WorkerStatus } from '../lib/api';
  import { canWriteRole } from '../lib/auth';
  import { formatBytes } from '../lib/format';
  import { visibleInterval } from '../lib/visible-interval';
  import Card from '../components/Card.svelte';
  import StreamBudget from '../components/StreamBudget.svelte';
  import ThisNodeNote from '../components/ThisNodeNote.svelte';

  /** How often the page re-reads while auto-refresh is on. */
  const REFRESH_MS = 5000;

  let system: SystemResponse | null = $state(null);
  let workers: WorkerStatus[] = $state([]);
  let error = $state('');
  let loading = $state(true);
  let autoRefresh = $state(true);

  // The stream fd budget (Story 12.2 D-e) is node capacity, which the
  // server gives Operators and above only, the reasoning of the cluster
  // view's `resources`. The role alone decides, not read-only mode: it
  // is a read, and a follower answers it for its own node.
  let budgetNodes: NodeStreamBudget[] = $state([]);
  let budgetError = $state('');

  async function loadBudget() {
    const res = await api.getStreamBudget();
    if (res.error) {
      budgetError = res.error.message;
    } else if (res.data) {
      budgetNodes = res.data.nodes;
      budgetError = '';
    }
  }

  async function loadSystem() {
    const [sysRes, workersRes] = await Promise.all([
      api.getSystem(),
      api.getWorkers(),
      $canWriteRole ? loadBudget() : Promise.resolve(),
    ]);
    if (sysRes.error) {
      error = sysRes.error.message;
    } else if (sysRes.data) {
      system = sysRes.data;
      error = '';
    }
    if (workersRes.data) {
      workers = workersRes.data.workers;
    }
    loading = false;
  }

  function formatUptime(seconds: number): string {
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = seconds % 60;
    const parts: string[] = [];
    if (d > 0) parts.push(`${d}d`);
    if (h > 0) parts.push(`${h}h`);
    if (m > 0) parts.push(`${m}m`);
    parts.push(`${s}s`);
    return parts.join(' ');
  }

  function gaugeColor(percent: number): string {
    if (percent >= 90) return 'var(--color-red)';
    if (percent >= 70) return 'var(--color-orange)';
    return 'var(--color-green)';
  }

  onMount(() => {
    void loadSystem();
  });

  $effect(() => {
    if (!autoRefresh) return;
    return visibleInterval(() => void loadSystem(), REFRESH_MS);
  });
</script>

<div class="system-page">
  <div class="page-header">
    <h1>System</h1>
    <div class="header-actions">
      <label class="auto-refresh">
        <input type="checkbox" bind:checked={autoRefresh} />
        <span>Auto-refresh (5s)</span>
      </label>
      <button class="btn btn-secondary" onclick={loadSystem}>Refresh</button>
    </div>
  </div>

  <ThisNodeNote />

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}

  {#if loading}
    <p class="loading">Loading...</p>
  {:else if system}
    <h2>Proxy</h2>
    <div class="card-grid">
      <Card title="Version" value={system.proxy.version} />
      <Card title="Uptime" value={formatUptime(system.proxy.uptime_seconds)} />
      <Card title="Active Connections" value={system.proxy.active_connections} />
    </div>

    {#if workers.length > 0}
    <h2>Workers</h2>
    <div class="workers-table">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>PID</th>
            <th>Status</th>
            <th>Heartbeat Latency</th>
            <th>Last Seen</th>
          </tr>
        </thead>
        <tbody>
          {#each workers as w (w.worker_id)}
          <tr>
            <td>#{w.worker_id}</td>
            <td>{w.pid}</td>
            <td>
              <span class="status-dot" style="background: {w.healthy ? 'var(--color-green)' : 'var(--color-red)'}"></span>
              {w.healthy ? 'Healthy' : 'Unresponsive'}
            </td>
            <td>{w.last_heartbeat_ms}ms</td>
            <td>{w.last_heartbeat_ago_s}s ago</td>
          </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {/if}

    <h2>Host Resources</h2>
    <div class="gauges-grid">
      <div class="gauge-card">
        <span class="gauge-label">CPU</span>
        <div class="gauge-bar-bg">
          <div
            class="gauge-bar-fill"
            style="width: {system.host.cpu_usage_percent}%; background: {gaugeColor(system.host.cpu_usage_percent)}"
          ></div>
        </div>
        <span class="gauge-value" style="color: {gaugeColor(system.host.cpu_usage_percent)}">
          {system.host.cpu_usage_percent.toFixed(1)}%
        </span>
        <span class="gauge-detail">{system.host.cpu_count} cores</span>
      </div>

      <div class="gauge-card">
        <span class="gauge-label">Memory</span>
        <div class="gauge-bar-bg">
          <div
            class="gauge-bar-fill"
            style="width: {system.host.memory_usage_percent}%; background: {gaugeColor(system.host.memory_usage_percent)}"
          ></div>
        </div>
        <span class="gauge-value" style="color: {gaugeColor(system.host.memory_usage_percent)}">
          {system.host.memory_usage_percent.toFixed(1)}%
        </span>
        <span class="gauge-detail">{formatBytes(system.host.memory_used_bytes, { units: 'decimal' })} / {formatBytes(system.host.memory_total_bytes, { units: 'decimal' })}</span>
      </div>

      {#if system.host.disk_root}
      <div class="gauge-card">
        <span class="gauge-label">Disk - Root</span>
        <span class="gauge-sublabel">{system.host.disk_root.mount_label}</span>
        <div class="gauge-bar-bg">
          <div
            class="gauge-bar-fill"
            style="width: {system.host.disk_root.usage_percent}%; background: {gaugeColor(system.host.disk_root.usage_percent)}"
          ></div>
        </div>
        <span class="gauge-value" style="color: {gaugeColor(system.host.disk_root.usage_percent)}">
          {system.host.disk_root.usage_percent.toFixed(1)}%
        </span>
        <span class="gauge-detail">{formatBytes(system.host.disk_root.used_bytes, { units: 'decimal' })} / {formatBytes(system.host.disk_root.total_bytes, { units: 'decimal' })}</span>
      </div>
      {/if}

      {#if system.host.disk_data}
      <div class="gauge-card">
        <span class="gauge-label">
          Disk - Lorica data
          {#if system.host.disk_root && system.host.disk_data.total_bytes === system.host.disk_root.total_bytes && system.host.disk_data.used_bytes === system.host.disk_root.used_bytes}
            <span class="same-mount-tag">same as root</span>
          {/if}
        </span>
        <span class="gauge-sublabel">{system.host.disk_data.mount_label}</span>
        <div class="gauge-bar-bg">
          <div
            class="gauge-bar-fill"
            style="width: {system.host.disk_data.usage_percent}%; background: {gaugeColor(system.host.disk_data.usage_percent)}"
          ></div>
        </div>
        <span class="gauge-value" style="color: {gaugeColor(system.host.disk_data.usage_percent)}">
          {system.host.disk_data.usage_percent.toFixed(1)}%
        </span>
        <span class="gauge-detail">{formatBytes(system.host.disk_data.used_bytes, { units: 'decimal' })} / {formatBytes(system.host.disk_data.total_bytes, { units: 'decimal' })}</span>
      </div>
      {/if}
    </div>

    <h2>Lorica Processes</h2>
    <p class="text-muted process-note">
      Summed over {system.process.process_count === 1 ? 'the one Lorica process' : `${system.process.process_count} Lorica processes, the supervisor and its workers`}.
      CPU is summed over cores: 100% is one core fully busy, so a busy node reads above 100%.
    </p>
    <div class="card-grid">
      <Card title="Memory (RSS)" value={formatBytes(system.process.memory_bytes, { units: 'decimal' })} />
      <Card title="CPU (100% = one core)" value="{system.process.cpu_usage_percent.toFixed(1)}%" />
    </div>

    {#if $canWriteRole}
      <h2>Stream fd budget</h2>
      {#if budgetError}
        <p class="error-text">Could not read the stream fd budget: {budgetError}</p>
      {:else}
        <StreamBudget nodes={budgetNodes} />
      {/if}
    {/if}
  {/if}
</div>

<style>
  .system-page { max-width: none; }

  .process-note { margin: 0 0 var(--space-3); font-size: var(--text-sm); }

  .header-actions {
    display: flex;
    align-items: center;
    gap: var(--space-3);
  }

  .auto-refresh {
    display: flex;
    align-items: center;
    gap: 0.375rem;
    font-size: var(--text-base);
    color: var(--color-text-muted);
    cursor: pointer;
  }

  .auto-refresh input {
    accent-color: var(--color-primary);
  }

  h2 {
    margin-top: var(--space-6);
    margin-bottom: var(--space-3);
    font-size: 1rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--color-text-muted);
  }

  .card-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(180px, 1fr));
    gap: var(--space-4);
  }

  .gauges-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(250px, 1fr));
    gap: var(--space-4);
  }

  .gauge-card {
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: 0.75rem;
    padding: 1.25rem;
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
  }

  .gauge-label {
    font-size: 0.8125rem;
    color: var(--color-text-muted);
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }

  .gauge-sublabel {
    font-size: 0.75rem;
    color: var(--color-text-muted);
    opacity: 0.75;
    font-family: var(--font-mono, ui-monospace, monospace);
    margin-top: -0.25rem;
  }

  .gauge-bar-bg {
    width: 100%;
    height: 0.5rem;
    background: var(--color-bg-input);
    border-radius: 9999px;
    overflow: hidden;
  }

  .gauge-bar-fill {
    height: 100%;
    border-radius: 9999px;
    transition: width 0.3s ease;
  }

  .gauge-value {
    font-size: 1.75rem;
    font-weight: 700;
  }

  .gauge-detail {
    font-size: 0.8125rem;
    color: var(--color-text-muted);
  }

  .same-mount-tag {
    display: inline-block;
    margin-left: 0.5rem;
    padding: 0 0.5rem;
    font-size: 0.6875rem;
    text-transform: none;
    letter-spacing: 0;
    color: var(--color-text-muted);
    background: var(--color-bg-input);
    border-radius: 9999px;
  }

  .workers-table {
    overflow-x: auto;
    margin-bottom: 1.5rem;
  }

  .workers-table table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.875rem;
  }

  .workers-table th,
  .workers-table td {
    padding: 0.5rem 1rem;
    text-align: left;
    border-bottom: 1px solid var(--color-border);
  }

  .workers-table th {
    color: var(--color-text-muted);
    font-weight: 500;
  }

  .error-text {
    color: var(--color-red-text);
  }

  .status-dot {
    display: inline-block;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    margin-right: 6px;
    vertical-align: middle;
  }
</style>
