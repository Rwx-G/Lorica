<script lang="ts">
  import { onMount } from 'svelte';
  import {
    api,
    type BackendResponse,
    type CertificateResponse,
    type StreamReadResponse,
    type StreamStatus,
    type StreamTlsMode,
  } from '../lib/api';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import StreamDrawer from '../components/StreamDrawer.svelte';
  import { canWrite } from '../lib/auth';
  import { nodeRole } from '../lib/cluster';
  import { formatBytes } from '../lib/format';
  import { navAccess, pageOffered } from '../lib/nav';
  import { streamLogsHref, streamSlaHref } from '../lib/stream-links';
  import {
    BIND_STATE_BADGE,
    bindFailures,
    bindSummary,
    describeBindFailure,
    ratesBetween,
    reasonTotals,
    streamBackendCounts,
    streamBadges,
    streamEndpoint,
    tlsModeBadge,
    type CounterSample,
    type StreamRates,
  } from '../lib/streams';
  import { showToast } from '../lib/toast';
  import Icon from '../components/Icon.svelte';
  import SortHeader from '../components/SortHeader.svelte';
  import RefreshControl from '../components/RefreshControl.svelte';
  import { visibleInterval } from '../lib/visible-interval';
  import GroupPill from '../components/GroupPill.svelte';
  import { UNGROUPED, groupNames, listView } from '../lib/list-view';
  import { nextSort, type SortKey } from '../lib/sort';

  /** As on the System page: the live counters move every 5 s. */
  const REFRESH_MS = 5000;

  let streams: StreamReadResponse[] = $state([]);
  let statuses: Record<string, StreamStatus> = $state({});
  let rates: Record<string, StreamRates> = $state({});
  // The previous reading of each stream, for the rates; not rendered.
  let lastSamples: Record<string, CounterSample> = {};
  let drainTimeoutS: number | null = $state(null);
  /** Why the stream list could not be read, if it could not. */
  let loadError = $state('');
  /** Why the bind states and counters could not be read, if they could not. */
  let statusError = $state('');
  let loading = $state(true);
  /** When the bind states and counters on screen were read. */
  let lastRefresh: Date | null = $state(null);

  // A stream's access log and SLA links, for the sessions the sidebar
  // offers those pages to.
  const logsOffered = $derived(pageOffered('/logs', $navAccess));
  const slaOffered = $derived(pageOffered('/sla', $navAccess));

  let searchQuery = $state('');
  let groupFilter = $state('');
  let sortColumn = $state('');
  let sortDirection: 'asc' | 'desc' = $state('asc');

  let deleting: StreamReadResponse | null = $state(null);
  // Disabling drains every connection the stream holds, so it is
  // confirmed; enabling only binds, so it is not.
  let disabling: StreamReadResponse | null = $state(null);

  // The drawer: the backends and certificates it links are read when it opens.
  let showDrawer = $state(false);
  let editing: StreamReadResponse | null = $state(null);
  let backends: BackendResponse[] = $state([]);
  let certificates: CertificateResponse[] = $state([]);

  async function openDrawer(stream: StreamReadResponse | null) {
    editing = stream;
    const [backendsRes, certsRes] = await Promise.all([api.listBackends(), api.listCertificates()]);
    // An unreadable list must not read as an empty one: the TLS tab
    // would say no certificate is stored, the Backends tab offer none.
    const failed = backendsRes.error ?? certsRes.error;
    if (failed) {
      showToast(`Could not read the ${backendsRes.error ? 'backends' : 'certificates'} this stream links: ${failed.message}`, 'error');
      return;
    }
    backends = backendsRes.data?.backends ?? [];
    certificates = certsRes.data?.certificates ?? [];
    showDrawer = true;
  }
  let togglingId: string | null = $state(null);

  async function loadStreams() {
    const res = await api.listStreams();
    if (res.error) {
      loadError = res.error.message;
    } else if (res.data) {
      streams = res.data.streams;
      loadError = '';
    }
    loading = false;
  }

  async function loadStatus() {
    const res = await api.getStreamStatus();
    if (!res.data) {
      // Kept on screen rather than read as "not bound": the last states
      // stay, under a banner saying they are no longer current.
      statusError = res.error?.message ?? 'no answer';
      return;
    }
    statusError = '';
    lastRefresh = new Date();
    const now = Date.now();
    const nextStatuses: Record<string, StreamStatus> = {};
    const nextRates: Record<string, StreamRates> = {};
    const nextSamples: Record<string, CounterSample> = {};
    for (const status of res.data.streams) {
      nextStatuses[status.id] = status;
      if (!status.counters) continue;
      const sample = { at: now, counters: status.counters };
      const previous = lastSamples[status.id];
      if (previous) nextRates[status.id] = ratesBetween(previous, sample);
      nextSamples[status.id] = sample;
    }
    statuses = nextStatuses;
    rates = nextRates;
    lastSamples = nextSamples;
  }

  async function loadDrainTimeout() {
    const res = await api.getSettings();
    if (res.data) drainTimeoutS = res.data.worker_drain_timeout_s;
  }

  async function reload() {
    await Promise.all([loadStreams(), loadStatus()]);
  }

  onMount(() => {
    void reload();
    void loadDrainTimeout();
    return visibleInterval(() => void loadStatus(), REFRESH_MS);
  });

  function requestToggle(stream: StreamReadResponse) {
    if (togglingId === stream.id) return;
    if (stream.enabled) disabling = stream;
    else void applyEnabled(stream);
  }

  async function confirmDisable() {
    const target = disabling;
    disabling = null;
    if (target) await applyEnabled(target);
  }

  async function applyEnabled(stream: StreamReadResponse) {
    togglingId = stream.id;
    const res = await api.updateStream(stream.id, { enabled: !stream.enabled });
    togglingId = null;
    if (res.error) {
      showToast(`Failed to ${stream.enabled ? 'disable' : 'enable'} ${stream.name}: ${res.error.message}`, 'error');
      return;
    }
    showToast(`${stream.name} ${stream.enabled ? 'disabled' : 'enabled'}`, 'success');
    await reload();
  }

  async function handleDelete() {
    const target = deleting;
    deleting = null;
    if (!target) return;
    const res = await api.deleteStream(target.id);
    // A toast, not the page banner, which reports the list's own read.
    if (res.error) {
      showToast(`Failed to delete ${target.name}: ${res.error.message}`, 'error');
      return;
    }
    showToast(`Stream ${target.name} deleted`, 'success');
    await reload();
  }

  /** What a delete does to the connections the stream holds (Story 12.2 AC #8). */
  function deleteMessage(stream: StreamReadResponse): string {
    return `Delete the stream ${stream.name}? Its listening ports close on every node. Established connections drain for ${drainDescription()}, then close with the end reason config_removed. This action cannot be undone.`;
  }

  function drainDescription(): string {
    return drainTimeoutS === null ? 'the drain timeout (Settings)' : `${drainTimeoutS} s`;
  }

  function disableMessage(stream: StreamReadResponse): string {
    return `Disable the stream ${stream.name}? Its listening ports close on every node and stay reserved. Established connections drain for ${drainDescription()}, then close with the end reason config_removed.`;
  }

  function disableHint(stream: StreamReadResponse): string {
    return stream.enabled
      ? 'Disable: the stream is unbound on every node, its connections drain, and its ports stay reserved'
      : 'Enable';
  }

  /** The tooltip of the badge in the Protocol column of a stream that reads before choosing. */
  const TLS_MODE_HELP: Record<Exclude<StreamTlsMode, 'none'>, string> = {
    terminate: 'Lorica terminates TLS with a stored certificate',
    passthrough: 'TLS passes through untouched, routed on the SNI the client sends',
    detect: "Each client is routed by the protocol its first bytes open, which pass through untouched; bytes no rule recognises are refused",
  };

  function endpointOf(s: StreamReadResponse): string {
    return streamEndpoint(s.listen_address, s.port_first, s.port_last);
  }

  function perSecond(value: number | null | undefined, unit: 'bytes' | 'count'): string {
    if (value === null || value === undefined) return '-';
    return unit === 'bytes' ? `${formatBytes(value)}/s` : `${value.toFixed(1)}/s`;
  }

  /** What each sortable column orders the streams by. */
  const SORT_KEYS: Partial<Record<string, (s: StreamReadResponse) => SortKey>> = {
    name: (s) => s.name,
    protocol: (s) => s.protocol,
    endpoint: (s) => endpointOf(s),
    backends: (s) => {
      const counts = streamBackendCounts(s);
      return counts.primaries + counts.backups;
    },
    bind: (s) => bindSummary(statuses[s.id] ?? null)?.state ?? '',
    traffic: (s) => statuses[s.id]?.counters?.active ?? -1,
    enabled: (s) => (s.enabled ? 1 : 0),
  };

  function toggleSort(col: string) {
    ({ column: sortColumn, direction: sortDirection } = nextSort(sortColumn, sortDirection, col));
  }

  const availableGroups: string[] = $derived(groupNames(streams));

  const visible: StreamReadResponse[] = $derived(
    listView(streams, {
      search: searchQuery,
      searchedBy: (s) => [s.name, s.group_name, endpointOf(s), s.id],
      group: groupFilter,
      sortKeys: SORT_KEYS,
      sortColumn,
      sortDirection,
    }),
  );

  const COLUMNS: { key: string; label: string }[] = [
    { key: 'name', label: 'Stream' },
    { key: 'protocol', label: 'Protocol' },
    { key: 'endpoint', label: 'Endpoint' },
    { key: 'backends', label: 'Backends' },
    { key: 'bind', label: 'Bind' },
    { key: 'traffic', label: 'Traffic on this node' },
    { key: 'enabled', label: 'Enabled' },
  ];
</script>

<div class="streams-page">
  <div class="page-header">
    <h1>Streams</h1>
    <div class="header-actions">
      <RefreshControl {lastRefresh} everyMs={REFRESH_MS} onrefresh={() => void reload()} />
      {#if $canWrite}
        <button class="btn btn-primary" onclick={() => void openDrawer(null)}>+ New Stream</button>
      {/if}
    </div>
  </div>

  {#if $nodeRole === 'control_plane'}
    <p class="text-muted fleet-note">
      Traffic figures are this node's own counters; most stream traffic runs on
      the followers that bind the streams. The fleet's view is the
      <a href="#/sla">stream SLA</a>.
    </p>
  {/if}

  {#if loadError}
    <div class="error-banner" role="alert">Could not read the streams: {loadError}</div>
  {/if}
  {#if statusError}
    <div class="error-banner" role="alert">
      Could not read the bind states and counters: {statusError}. What the table
      shows for them is the last reading, not the current one.
    </div>
  {/if}

  {#if loading}
    <p class="loading">Loading streams...</p>
  {:else if streams.length === 0 && loadError}
    <!-- The banner above says why; "no streams" would be a claim. -->
  {:else if streams.length === 0}
    <div class="empty-state">
      <p>No streams configured yet. A stream forwards TCP connections or UDP datagrams from a listening port to its backends.</p>
      {#if $canWrite}
        <button class="btn btn-primary" onclick={() => void openDrawer(null)}>Create your first stream</button>
      {/if}
    </div>
  {:else}
    <div class="filter-bar">
      <input
        type="text"
        class="search-input"
        bind:value={searchQuery}
        placeholder="Search by name, group, endpoint or stream id..."
        aria-label="Search streams"
      />
      {#if availableGroups.length > 0}
        <select class="group-filter" bind:value={groupFilter} aria-label="Filter by group">
          <option value="">All groups</option>
          <option value={UNGROUPED}>Ungrouped</option>
          {#each availableGroups as g (g)}
            <option value={g}>{g}</option>
          {/each}
        </select>
      {/if}
    </div>
    <div class="table-wrapper">
      <table>
        <thead>
          <tr>
            {#each COLUMNS as col (col.key)}
              <SortHeader column={col.key} label={col.label} {sortColumn} {sortDirection} onsort={toggleSort} />
            {/each}
            <th class="col-actions">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each visible as stream (stream.id)}
            {@const status = statuses[stream.id] ?? null}
            {@const summary = bindSummary(status)}
            {@const failures = bindFailures(status)}
            {@const counts = streamBackendCounts(stream)}
            {@const counters = status?.counters ?? null}
            <tr class:row-disabled={!stream.enabled}>
              <td class="name">
                {stream.name}
                {#if stream.group_name}
                  <GroupPill name={stream.group_name} />
                {/if}
                <div class="badges">
                  {#each streamBadges(stream, status) as b (b.kind)}
                    <span class="badge {b.className}" title={b.help}>{b.label}</span>
                  {/each}
                </div>
              </td>
              <td>
                <span>{stream.protocol.toUpperCase()}</span>
                {#if stream.tls_mode !== 'none'}
                  <span class="badge badge-green" title={TLS_MODE_HELP[stream.tls_mode]}>{tlsModeBadge(stream.tls_mode)}</span>
                {/if}
              </td>
              <td class="mono">{endpointOf(stream)}</td>
              <td>
                {#if counts.primaries + counts.backups === 0}
                  <span class="text-muted">None</span>
                {:else}
                  {counts.primaries} primary{counts.backups > 0 ? `, ${counts.backups} backup` : ''}
                {/if}
              </td>
              <td>
                {#if summary}
                  <span class="badge {BIND_STATE_BADGE[summary.state]}">{summary.label}</span>
                  {#each failures as f (f.node)}
                    <div class="failure" title={describeBindFailure(f)}>{f.node}: {f.kind ?? 'failed'}{f.port !== undefined ? ` (port ${f.port})` : ''}</div>
                  {/each}
                {:else}
                  <span class="text-muted" title="Not bound on this node: disabled, not targeted here, or not reconciled yet">-</span>
                {/if}
              </td>
              <td class="traffic">
                {#if counters}
                  {@const refused = reasonTotals(counters.refused)}
                  {@const ended = reasonTotals(counters.ended)}
                  {@const dropped = reasonTotals(counters.datagrams_dropped)}
                  <div>{counters.active} active{counters.pending > 0 ? `, ${counters.pending} pending` : ''}</div>
                  <div class="text-muted">
                    <span>{perSecond(rates[stream.id]?.accepted_per_s, 'count')} new</span>,
                    <span>up {perSecond(rates[stream.id]?.upload_bytes_per_s, 'bytes')}</span>,
                    <span>down {perSecond(rates[stream.id]?.download_bytes_per_s, 'bytes')}</span>
                  </div>
                  <div class="text-muted outcomes">
                    <span title={refused.detail || 'Nothing refused'}>{refused.total} refused</span>,
                    <span title={ended.detail || 'Nothing ended'}>{ended.total} ended</span>{#if stream.protocol === 'udp'},
                      <span title={dropped.detail || 'Nothing dropped'}>{dropped.total} datagrams dropped</span>{/if}
                  </div>
                {:else}
                  <span class="text-muted" title="Nothing has counted this stream on this node yet">-</span>
                {/if}
              </td>
              <td>
                <span class="enabled-indicator" class:on={stream.enabled}>{stream.enabled ? 'Yes' : 'No'}</span>
              </td>
              <td class="col-actions">
                <div class="row-actions">
                  <button
                    class="btn-icon"
                    title={$canWrite ? 'Edit' : 'View'}
                    aria-label="{$canWrite ? 'Edit' : 'View'} {stream.name}"
                    onclick={() => void openDrawer(stream)}
                  >
                    <Icon name={$canWrite ? 'edit' : 'eye'} />
                  </button>
                  {#if logsOffered}
                    <a class="btn-icon" href={streamLogsHref(stream.id)} title="Access log" aria-label="Access log of {stream.name}">
                      <Icon name="list" />
                    </a>
                  {/if}
                  {#if slaOffered}
                    <a class="btn-icon" href={streamSlaHref(stream.id)} title="SLA" aria-label="SLA of {stream.name}">
                      <Icon name="activity" />
                    </a>
                  {/if}
                  {#if $canWrite}
                    <button
                      class="btn-icon btn-icon-power"
                      class:off={!stream.enabled}
                      title={disableHint(stream)}
                      aria-label="{stream.enabled ? 'Disable' : 'Enable'} {stream.name}"
                      disabled={togglingId === stream.id}
                      onclick={() => requestToggle(stream)}
                    >
                      <Icon name="power" />
                    </button>
                    <button class="btn-icon btn-icon-danger" title="Delete" aria-label="Delete {stream.name}" onclick={() => (deleting = stream)}>
                      <Icon name="trash" />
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
</div>

<StreamDrawer
  open={showDrawer}
  {editing}
  status={editing ? (statuses[editing.id] ?? null) : null}
  {backends}
  {certificates}
  onsave={reload}
  onclose={() => { showDrawer = false; editing = null; }}
/>

{#if disabling}
  <ConfirmDialog
    title="Disable Stream"
    message={disableMessage(disabling)}
    confirmLabel="Disable"
    confirmStyle="warning"
    onconfirm={() => void confirmDisable()}
    oncancel={() => (disabling = null)}
  />
{/if}

{#if deleting}
  <ConfirmDialog
    title="Delete Stream"
    message={deleteMessage(deleting)}
    onconfirm={() => void handleDelete()}
    oncancel={() => (deleting = null)}
  />
{/if}

<style>
  .streams-page { max-width: none; }
  .fleet-note { margin: 0 0 var(--space-4); font-size: var(--text-sm); }
  .name { font-weight: 600; color: var(--color-text-heading); }
  .badges { display: flex; flex-wrap: wrap; gap: var(--space-1); margin-top: var(--space-1); font-weight: 400; }
  .badges .badge { cursor: help; font-size: var(--text-xs); }
  .failure { font-size: var(--text-xs); color: var(--color-red-text); margin-top: var(--space-1); cursor: help; }
  /* The line breaks between figures, never inside one ("1.2 KB/s"), so
     the column takes the width the table has instead of widening it. */
  .traffic { font-size: var(--text-sm); }
  .traffic span { white-space: nowrap; }
  .outcomes span { cursor: help; }
</style>
