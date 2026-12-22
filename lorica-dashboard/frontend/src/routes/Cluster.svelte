<script lang="ts">
  import { onMount, onDestroy, untrack } from 'svelte';

  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import ClusterFleetHealth from '../components/ClusterFleetHealth.svelte';
  import ClusterTokens from '../components/ClusterTokens.svelte';
  import { api } from '../lib/api';
  import type { CertificateResponse, MintedTokenResponse, NodeStreamPlane, StreamStatus } from '../lib/api';
  import { canWriteRole, isSuperAdmin, isSuperAdminRole } from '../lib/auth';
  import {
    BREAK_GLASS_MAX_S,
    JOIN_TOKEN_TTL_DEFAULT_S,
    JOIN_TOKEN_TTL_MAX_S,
    clusterStatus,
    breakGlassActive,
    gaugePercent,
    joinCommand,
    secondsUntil,
    versionSkew,
    type ClusterNodeResponse,
    type FleetBanRow,
    type FleetWafRow,
    type RevokeNodeResponse,
  } from '../lib/cluster';
  import { BIND_STATE_BADGE, localBindCounts, nodeStreamRows, streamEndpoint, unboundCounts } from '../lib/streams';
  import { showToast } from '../lib/toast';
  import Icon from '../components/Icon.svelte';
  import RefreshControl from '../components/RefreshControl.svelte';
  import Modal from '../components/Modal.svelte';

  /** How often the roster refreshes while the page is open. */
  const REFRESH_MS = 10_000;

  let nodes = $state<ClusterNodeResponse[]>([]);
  /** This control plane's own streams; `null` while they could not be read. */
  let ownStreams = $state<StreamStatus[] | null>(null);
  let loading = $state(true);
  let lastRefresh: Date | null = $state(null);
  let loadError = $state<string | null>(null);
  let timer: ReturnType<typeof setInterval> | null = null;

  let selected = $state<ClusterNodeResponse | null>(null);
  /** Bumped after a mint, so the token list re-reads. */
  let tokensVersion = $state(0);
  let revoking = $state<ClusterNodeResponse | null>(null);
  /**
   * The last revocation that left keys behind. A revoked node keeps
   * the private keys it was entitled to, so the certificates named
   * here must be re-issued; a toast would scroll away before an
   * operator acted on it.
   */
  let reissue = $state<RevokeNodeResponse | null>(null);

  // Drawer contents (AC #3), loaded per node rather than with the
  // roster: the roster refreshes every ten seconds for every node, and
  // these three reads are only worth making for the one node an
  // operator has open.
  const DRAWER_EVENTS = 10;
  let drawerWaf = $state<FleetWafRow[]>([]);
  let drawerBans = $state<FleetBanRow[]>([]);
  let drawerError = $state<string | null>(null);
  /**
   * The fleet's certificates, fetched once per page mount rather than
   * per drawer: the set is fleet-wide and identical whichever node is
   * open, so refetching it on every node switch is work nobody asked
   * for.
   */
  let certificates = $state<CertificateResponse[]>([]);
  /** The node id `loadDrawer` last ran for, so a roster poll that
      replaces the `selected` object does not refetch everything. */
  let drawerLoadedFor: string | null = null;

  async function loadDrawer(nodeId: string) {
    const [waf, bans] = await Promise.all([
      api.getFleetWafEvents({ node: nodeId, limit: DRAWER_EVENTS }),
      api.getFleetBans(nodeId),
    ]);
    // Two nodes opened in quick succession race here. Without this
    // guard the slower response wins and the drawer shows one node's
    // WAF events under another node's name, which in the incident this
    // drawer exists for is worse than showing nothing.
    if (drawerLoadedFor !== nodeId) return;
    // A failed read must not read as "this node reported nothing".
    // That is the sentence an operator would act on.
    drawerError = waf.error?.message ?? bans.error?.message ?? null;
    drawerWaf = waf.data?.rows ?? [];
    drawerBans = bans.data ?? [];
  }

  let certificatesLoaded = false;
  async function loadCertificates() {
    certificatesLoaded = true;
    const res = await api.listCertificates();
    if (res.data) certificates = res.data.certificates;
  }

  $effect(() => {
    const id = selected?.node_id ?? null;
    if (id === null) {
      drawerLoadedFor = null;
      return;
    }
    if (id === drawerLoadedFor) return;
    drawerLoadedFor = id;
    drawerWaf = [];
    drawerBans = [];
    drawerError = null;
    void loadDrawer(id);
  });

  /**
   * The certificates whose private keys this node receives.
   *
   * Reported by the control plane, not derived here. The first version
   * of this intersected `selected_for_hostnames` with each
   * certificate's subject names and claimed to reproduce the push
   * path's rule. It did not: that field deliberately omits fleet-wide
   * routes, which entitle every Active node, so a node holding every
   * fleet-wide certificate was shown as holding none, on the page
   * built to answer exactly that question.
   */
  function certificatesFor(node: ClusterNodeResponse): CertificateResponse[] {
    const entitled = new Set(node.certificate_ids);
    return certificates.filter((c) => entitled.has(c.id));
  }

  function daysUntil(iso: string): number {
    return Math.floor((Date.parse(iso) - Date.now()) / 86_400_000);
  }

  /** Bytes as the nearest sensible unit, for a gauge caption. */
  function bytes(n: number): string {
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let value = n;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
      value /= 1024;
      unit += 1;
    }
    return `${value < 10 && unit > 0 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
  }

  // Token dialog.
  let showMint = $state(false);
  let mintName = $state('');
  let mintTtl = $state(JOIN_TOKEN_TTL_DEFAULT_S);
  let mintCidr = $state('');
  let minting = $state(false);
  let minted = $state<MintedTokenResponse | null>(null);
  /**
   * The address the join command dials. Prefilled from what this
   * control plane advertises (`--cluster-advertise` and its operational
   * port) and editable, because a node may reach it through a name or a
   * NAT the control plane cannot know.
   */
  let joinAddress = $state('');
  /** Ticks while a minted token is on screen, so its countdown moves. */
  let now = $state(Date.now());
  $effect(() => {
    if (!minted) return;
    const tick = setInterval(() => (now = Date.now()), 1000);
    return () => clearInterval(tick);
  });

  const status = $derived($clusterStatus);
  const superAdmin = $derived($isSuperAdmin);
  /**
   * Whether this session reads the roster: it lives on the control
   * plane, and every fleet read sits at the Operator floor. Anywhere
   * else the page makes no roster request at all, rather than polling
   * one the server refuses (409 on a follower, 403 for a Viewer).
   */
  const readsRoster = $derived(status?.role === 'control_plane' && $canWriteRole);
  /**
   * Role alone, ignoring read-only mode. Break-glass and leave are the
   * two ways out of read-only mode, so gating them on it would lock
   * the door from the inside: an operator on an edge whose control
   * plane is unreachable would have no way to act on that node.
   */
  const superAdminRole = $derived($isSuperAdminRole);

  // Break-glass and leave (Story 9.4 AC #11, 9.3 AC #13). Follower
  // only; the control plane owns the configuration and has nothing to
  // break out of.
  let glassDuration = $state(900);
  let glassBusy = $state(false);
  let leaving = $state(false);
  let confirmLeave = $state(false);

  /**
   * Re-read the fleet state after an action that changes it.
   *
   * `Dashboard.svelte` polls the status and owns the store; this page
   * reads it. But break-glass and leave change the very role and window
   * every control here derives from, so waiting up to a poll interval
   * would leave the page offering the action just taken, or hiding the
   * one now open. One read, the same store.
   */
  async function refreshStatus() {
    const res = await api.getClusterStatus();
    if (res.data) clusterStatus.set(res.data);
  }

  async function openGlass() {
    // An emptied number input binds `null`, which the server's JSON
    // extractor refuses with a body this client cannot read.
    if (!Number.isInteger(glassDuration) || glassDuration < 1 || glassDuration > BREAK_GLASS_MAX_S) {
      showToast(`The window must be a whole number of seconds from 1 to ${BREAK_GLASS_MAX_S}`, 'error');
      return;
    }
    glassBusy = true;
    const res = await api.openBreakGlass(glassDuration);
    glassBusy = false;
    if (res.error) {
      showToast(res.error.message, 'error');
      return;
    }
    showToast('Break-glass open; local edits are allowed until it closes');
    await refreshStatus();
  }

  async function closeGlass() {
    glassBusy = true;
    const res = await api.closeBreakGlass();
    glassBusy = false;
    if (res.error) {
      showToast(res.error.message, 'error');
      return;
    }
    showToast('Break-glass closed; this node will reconcile with the control plane');
    await refreshStatus();
  }

  async function leaveFleet() {
    confirmLeave = false;
    leaving = true;
    const res = await api.leaveCluster();
    leaving = false;
    if (res.error) {
      showToast(res.error.message, 'error');
      return;
    }
    // The node is standalone as soon as the leave answers, no restart:
    // re-reading the status takes the read-only banner and the follower
    // controls away and re-enables editing on every page.
    showToast(
      res.data?.control_plane_notified === false
        ? 'Left the fleet; this node is standalone. The control plane could not be told: revoke this node there'
        : 'Left the fleet; this node is standalone',
    );
    await refreshStatus();
  }

  async function load() {
    if (!readsRoster) {
      nodes = [];
      loadError = null;
      loading = false;
      return;
    }
    if (!certificatesLoaded) void loadCertificates();
    const [nodesRes, streamsRes] = await Promise.all([api.listClusterNodes(), api.getStreamStatus()]);
    ownStreams = streamsRes.data?.streams ?? null;
    if (nodesRes.error) {
      loadError = nodesRes.error.message;
    } else {
      loadError = null;
      nodes = nodesRes.data ?? [];
      lastRefresh = new Date();
      // Keep the open drawer pointing at fresh data rather than a
      // snapshot from whenever it was opened.
      if (selected) {
        selected = nodes.find((n) => n.node_id === selected?.node_id) ?? null;
      }
    }
    loading = false;
  }

  onMount(() => {
    timer = setInterval(() => void load(), REFRESH_MS);
  });

  // The status arrives from the shell's poll, possibly after this page
  // mounted: the first roster read waits for it rather than guessing,
  // and runs again only when the answer to "may this session read it"
  // changes, not on every status poll.
  $effect(() => {
    if (readsRoster) untrack(() => void load());
  });

  onDestroy(() => {
    if (timer !== null) clearInterval(timer);
  });

  async function activate(node: ClusterNodeResponse) {
    const res = await api.activateClusterNode(node.node_id);
    if (res.error) {
      showToast(res.error.message, 'error');
      return;
    }
    showToast(`${node.name} activated`);
    await load();
  }

  async function confirmRevoke() {
    const node = revoking;
    revoking = null;
    if (!node) return;
    const res = await api.revokeClusterNode(node.node_id);
    if (res.error) {
      showToast(res.error.message, 'error');
      return;
    }
    const keys = res.data?.certificates_to_reissue ?? [];
    if (keys.length > 0) {
      reissue = res.data ?? null;
      showToast(
        `${node.name} revoked; it keeps ${keys.length} certificate key${keys.length === 1 ? '' : 's'} to re-issue`,
        'error',
      );
    } else {
      showToast(`${node.name} revoked`);
    }
    if (res.data && !res.data.revocation_list_refreshed) {
      // The node is revoked and its session ended, but its certificate
      // may still pass TLS until the revocation list is rebuilt; the
      // list above is kept on screen, since a retry would not repeat it.
      showToast(
        `${node.name}: the revocation list could not be rebuilt; revoke it again until this clears`,
        'error',
        10_000,
      );
    }
    if (selected?.node_id === node.node_id) selected = null;
    await load();
  }

  async function mint() {
    minting = true;
    const res = await api.mintClusterToken({
      node_name: mintName.trim(),
      ttl_seconds: mintTtl,
      ...(mintCidr.trim() ? { source_cidr: mintCidr.trim() } : {}),
    });
    minting = false;
    if (res.error) {
      showToast(res.error.message, 'error');
      return;
    }
    minted = res.data ?? null;
    tokensVersion += 1;
  }

  function openMint() {
    joinAddress = status?.control_plane ?? '';
    showMint = true;
  }

  function closeMint() {
    showMint = false;
    minted = null;
    mintName = '';
    mintCidr = '';
  }

  async function copy(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${what} copied`);
    } catch {
      showToast('Could not copy; select the text manually', 'error');
    }
  }

  const STATUS_BADGE: Record<ClusterNodeResponse['status'], string> = {
    active: 'badge-green',
    pending: 'badge-orange',
    revoked: 'badge-gray',
  };

  // The server forms this verdict; the page shows it. Recomputing it
  // here is what made the pill disagree with `/cluster/drift`
  // (backlog #71).
  function driftedFrom(node: ClusterNodeResponse): boolean {
    return node.status === 'active' && node.drifted;
  }

  function plural(n: number, word: string): string {
    return `${n} ${word}${n === 1 ? '' : 's'}`;
  }

  /**
   * The heartbeat's totals. The server withholds the fd figures from a
   * Viewer; the roster itself is Operator+, so this page always has
   * them, and the other branch serves a caller that does not.
   */
  function streamSummary(plane: NodeStreamPlane): string {
    const totals = `${plane.bound_count} bound, ${plural(plane.listen_sockets_used, 'listening socket')}`;
    if (plane.fd_limit === undefined || plane.worker_count === undefined) return totals;
    return `${totals}; fd limit ${plane.fd_limit}, ${plural(plane.worker_count, 'worker')}`;
  }

  function relative(iso: string | null): string {
    if (!iso) return 'never';
    const t = Date.parse(iso);
    if (!Number.isFinite(t)) return 'unknown';
    const secs = Math.max(0, Math.floor((Date.now() - t) / 1000));
    if (secs < 60) return `${secs}s ago`;
    if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
    return `${Math.floor(secs / 3600)}h ago`;
  }

  const joinCmd = $derived(joinCommand(joinAddress.trim(), status?.enrollment));
  const nodeNames = $derived(Object.fromEntries(nodes.map((n) => [n.node_id, n.name])));
</script>

{#snippet streamCounts(bound: number, counts: ReturnType<typeof unboundCounts>)}
  {bound} bound
  {#if counts.failed > 0}
    <span class="badge {BIND_STATE_BADGE.failed}">{counts.failed} failed</span>
  {/if}
  {#if counts.pending > 0}
    <span class="badge {BIND_STATE_BADGE.pending}">{counts.pending} pending</span>
  {/if}
  {#if counts.unknown > 0}
    <span class="badge {BIND_STATE_BADGE.unknown}">{counts.unknown} unknown</span>
  {/if}
{/snippet}

<div>
  <header class="page-header">
    <div>
      <h1>Cluster</h1>
      <p class="subtitle">
        {#if status?.role === 'control_plane'}
          This node is the control plane. It owns the fleet's configuration and
          certificate authority.
        {:else if status?.role === 'follower'}
          This node is a follower of {status.control_plane}. Its configuration is
          replaced from the control plane on every apply.
        {:else}
          This node is not part of a fleet.
        {/if}
      </p>
    </div>
    <div class="header-actions">
      {#if readsRoster}
        <RefreshControl {lastRefresh} everyMs={REFRESH_MS} onrefresh={() => void load()} />
      {/if}
      {#if status?.role === 'control_plane' && superAdmin}
        <button class="btn btn-primary" onclick={openMint}>+ Add Node</button>
      {/if}
    </div>
  </header>

  {#if reissue}
    <div class="reissue" role="alert">
      <p>
        <strong>{reissue.name}</strong> was revoked but keeps the private key of
        {reissue.certificates_to_reissue.length} certificate{reissue.certificates_to_reissue.length === 1
          ? ''
          : 's'}. Revocation cannot take a key back: re-issue each one so the copy
        that node holds stops matching what the fleet serves.
      </p>
      <ul>
        {#each reissue.certificates_to_reissue as certId (certId)}
          <li>
            <code>{certId}</code>
            {#if certificates.find((c) => c.id === certId)}
              ({certificates.find((c) => c.id === certId)?.domain})
            {/if}
          </li>
        {/each}
      </ul>
      <button class="btn btn-secondary" onclick={() => (reissue = null)}>Dismiss</button>
    </div>
  {/if}

  {#if status?.role !== 'control_plane'}
    {#if status?.role === 'follower'}
      <p class="muted">
        The node roster is held by the control plane. Open this page there to see
        the fleet.
      </p>
    {/if}
  {:else if !readsRoster}
    <p class="muted">
      The roster names each node's address and the certificates it holds, so it
      is shown to Operators and above.
    </p>
  {:else if loading}
    <p class="loading">Loading the fleet...</p>
  {:else if loadError}
    <p class="error-text">{loadError}</p>
  {:else}
    <table class="data-table">
      <thead>
        <tr>
          <th>Name</th>
          <th>Status</th>
          <th>Connected</th>
          <th>Version</th>
          <th>Schema</th>
          <th>Applied</th>
          <th>Streams</th>
          <th>Last seen</th>
        </tr>
      </thead>
      <tbody>
        <!--
          The control plane is not in the roster, which lists what
          enrolled with it, but it is a node of the fleet all the same: it
          serves traffic, and every other row is read against it.
        -->
        {#if status}
          <tr>
            <td>
              <a href="#/system">This node</a>
              {#if status.control_plane}
                <span class="muted-inline" title="The address joining nodes dial">{status.control_plane}</span>
              {/if}
            </td>
            <td><span class="badge badge-blue">control plane</span></td>
            <td>-</td>
            <td>{status.build_version}</td>
            <td>{status.schema_version}</td>
            <td>{status.applied_config_generation}</td>
            <td>
              {#if ownStreams}
                {@const counts = localBindCounts(ownStreams)}
                {@render streamCounts(counts.bound, counts)}
              {:else}
                -
              {/if}
            </td>
            <td>-</td>
          </tr>
        {/if}
        {#each nodes as n (n.node_id)}
          <tr class="row" onclick={() => (selected = n)}>
            <td>
              <button class="link-btn" onclick={(e) => { e.stopPropagation(); selected = n; }}>
                {n.name}
              </button>
            </td>
            <td><span class="badge {STATUS_BADGE[n.status]}">{n.status}</span></td>
            <td>
              {#if n.connected}
                <span class="badge badge-green">connected</span>
              {:else}
                <span class="badge badge-gray">offline</span>
              {/if}
            </td>
            <td>
              {n.version || '-'}
              {#if versionSkew(n.version, status?.build_version)}
                <span
                  class="badge badge-orange"
                  title="Runs {n.version}; this control plane runs {status?.build_version}"
                >
                  skew
                </span>
              {/if}
            </td>
            <td>{n.schema_version}</td>
            <td>
              {n.applied_generation}
              {#if driftedFrom(n)}
                <span
                  class="badge badge-orange"
                  title="Its applied generation or configuration hash differs from what the control plane expects this node to hold"
                >
                  drift
                </span>
              {/if}
            </td>
            <td>
              {#if n.stream_plane}
                {@render streamCounts(n.stream_plane.bound_count, unboundCounts(n.stream_plane))}
              {:else}
                -
              {/if}
            </td>
            <td>{relative(n.last_seen_at)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if nodes.length === 0}
      <p class="muted empty-fleet">
        No node has enrolled yet. Use <strong>Add node</strong> to mint a join
        token, then run <code>lorica cluster join</code> on the new machine.
      </p>
    {/if}
  {/if}

  {#if readsRoster}
    <ClusterFleetHealth names={nodeNames} />
  {/if}

  {#if status?.role === 'control_plane' && superAdmin}
    <ClusterTokens version={tokensVersion} />
  {/if}
</div>

{#if selected}
  {@const node = selected}
  <aside class="drawer" aria-label="Node detail">
    <header class="drawer-header">
      <h2>{node.name}</h2>
      <button class="btn-icon" title="Close" aria-label="Close" onclick={() => (selected = null)}>
        <Icon name="x" size={18} />
      </button>
    </header>

    <dl class="detail">
      <dt>Node id</dt>
      <dd class="mono">{node.node_id}</dd>
      <dt>Status</dt>
      <dd><span class="badge {STATUS_BADGE[node.status]}">{node.status}</span></dd>
      <dt>Session</dt>
      <dd>{node.connected ? (node.session_peer ?? 'connected') : 'not connected'}</dd>
      <dt>Version</dt>
      <dd>
        {node.version || '-'} (schema {node.schema_version})
        {#if versionSkew(node.version, status?.build_version)}
          <span class="badge badge-orange">this control plane runs {status?.build_version}</span>
        {/if}
      </dd>
      <dt>Applied generation</dt>
      <dd>{node.applied_generation}</dd>
      <dt>Applied hash</dt>
      <dd class="mono">{node.applied_hash || '-'}</dd>
      <dt>Reported by</dt>
      <dd>
        {node.from_live_session
          ? 'its live session'
          : 'the registry row, written every 30 s, so it can lag a node that converged'}
      </dd>
      <dt>Enrolled</dt>
      <dd>{node.enrolled_at}</dd>
      <dt>Last seen</dt>
      <dd>{relative(node.last_seen_at)}</dd>
    </dl>

    {#if node.status === 'pending'}
      <section class="approve">
        <h3>Approve this node</h3>
        {#if node.selected_for_hostnames.length > 0}
          <p class="warn-text">
            Route selectors already name <strong>{node.name}</strong>. Activating
            it will start sending it the private keys for these hostnames:
          </p>
          <ul class="hostnames">
            {#each node.selected_for_hostnames as host (host)}
              <li class="mono">{host}</li>
            {/each}
          </ul>
        {:else}
          <p class="muted">
            No route selector names this node yet, so activating it sends no
            certificate keys until one does.
          </p>
        {/if}
        <!--
          Fleet-wide streams included, unlike the hostnames above: a port
          a node opens is a perimeter change whether one node or all of
          them open it.
        -->
        {#if node.stream_ports.length > 0}
          <p class="warn-text">
            Activating it also makes it open these stream ports:
          </p>
          <ul class="hostnames" aria-label="Stream ports">
            {#each node.stream_ports as entry (entry.id)}
              <li>
                <span class="mono">
                  {entry.protocol.toUpperCase()}
                  {streamEndpoint(entry.listen_address, entry.port_first, entry.port_last)}
                </span>
                ({entry.name})
              </li>
            {/each}
          </ul>
        {:else}
          <p class="muted">No stream targets this node, so activating it opens no stream port.</p>
        {/if}
        {#if superAdmin}
          <button class="btn btn-primary" onclick={() => void activate(node)}>
            Activate {node.name}
          </button>
        {/if}
      </section>
    {/if}

    <section class="drawer-section">
      <h3>Resources</h3>
      {#if !node.resources}
        <p class="muted">
          {node.connected
            ? 'This node has not reported a reading yet.'
            : 'Not connected: readings are session state and are re-learned on reconnect.'}
        </p>
      {:else}
        {@const res = node.resources}
        {@const mem = gaugePercent(res.memory_used_bytes, res.memory_total_bytes)}
        {@const disk = gaugePercent(res.disk_used_bytes, res.disk_total_bytes)}
        <div class="gauge">
          <span class="gauge-label">CPU</span>
          <div class="gauge-track">
            <!--
              Bounded here as well as at the wire decode boundary. The
              other two gauges go through `gaugePercent`, which caps;
              leaving this one to depend on a `.min(100)` in another
              crate means a regression there widens an element on the
              operator's page.
            -->
            <div class="gauge-fill" style="width: {gaugePercent(res.cpu_percent, 100) ?? 0}%"></div>
          </div>
          <span class="gauge-value">{res.cpu_percent}%</span>
        </div>
        <div class="gauge">
          <span class="gauge-label">Memory</span>
          <div class="gauge-track">
            <div class="gauge-fill" style="width: {mem ?? 0}%"></div>
          </div>
          <span class="gauge-value">
            {#if mem === null}
              unknown
            {:else}
              {mem}% of {bytes(res.memory_total_bytes)}
            {/if}
          </span>
        </div>
        <div class="gauge">
          <span class="gauge-label">Disk</span>
          <div class="gauge-track">
            <div class="gauge-fill" style="width: {disk ?? 0}%"></div>
          </div>
          <span class="gauge-value">
            {#if disk === null}
              unknown
            {:else}
              {disk}% of {bytes(res.disk_total_bytes)}
            {/if}
          </span>
        </div>
        <p class="muted">
          The data directory's filesystem, not the root one: what fills up on
          a proxy is where its logs and databases live.
        </p>
      {/if}
    </section>

    <section class="drawer-section">
      <h3>Streams</h3>
      {#if node.stream_ports.length === 0 && (node.stream_plane?.bindings.length ?? 0) === 0}
        <p class="muted">No stream binds on this node.</p>
      {:else}
        {@const plane = node.stream_plane}
        {#if !plane}
          <p class="muted">
            {node.connected
              ? 'This node has not reported its stream bindings yet.'
              : 'Not connected: bind states are session state and are re-learned on reconnect.'}
          </p>
        {:else}
          <p class="stream-summary">{streamSummary(plane)}</p>
          {#if driftedFrom(node)}
            <p class="muted">
              This node drifts from the control plane's configuration, so a
              stream it does not list cannot be vouched for and reads unknown.
            </p>
          {/if}
        {/if}
        <table class="mini-table">
          <thead>
            <tr><th>Stream</th><th>Listens on</th><th>State</th></tr>
          </thead>
          <tbody>
            {#each nodeStreamRows(node.stream_ports, plane) as row (row.id)}
              <tr>
                <td>
                  {row.name}
                  {#if row.notInConfiguration}
                    <span class="muted-inline">not in this configuration</span>
                  {/if}
                </td>
                <td class="mono">
                  {#if row.port}
                    {row.port.protocol.toUpperCase()}
                    {streamEndpoint(row.port.listen_address, row.port.port_first, row.port.port_last)}
                  {:else}
                    -
                  {/if}
                </td>
                <td>
                  {#if row.state}
                    <span class="badge {BIND_STATE_BADGE[row.state]}">{row.state}</span>
                  {:else}
                    -
                  {/if}
                </td>
              </tr>
              {#if row.binding?.state === 'failed'}
                <tr class="bind-failure">
                  <td colspan="3">
                    <code>{row.binding.kind ?? 'other'}</code>
                    {#if row.binding.port}on port {row.binding.port}{/if}:
                    <span class="os-error">{row.binding.os_error ?? ''}</span>
                    {#if row.binding.since}
                      <span class="muted-inline">since {row.binding.since}</span>
                    {/if}
                  </td>
                </tr>
              {/if}
            {/each}
          </tbody>
        </table>
        {#if plane?.truncated}
          <p class="muted">
            More bindings are not bound on this node than its report carries;
            a stream the report leaves out reads unknown.
          </p>
        {/if}
      {/if}
    </section>

    <section class="drawer-section">
      <h3>Certificates</h3>
      {#if certificatesFor(node).length === 0}
        <p class="muted">
          No route selector names this node, so it receives no certificate
          keys.
        </p>
      {:else}
        <table class="mini-table">
          <thead>
            <tr><th>Subject</th><th>Expires</th></tr>
          </thead>
          <tbody>
            {#each certificatesFor(node) as cert (cert.id)}
              {@const days = daysUntil(cert.not_after)}
              <tr>
                <td class="mono">{cert.domain}</td>
                <td class:expiry-warn={days < 30} class:expiry-crit={days < 7}>
                  {#if days < 0}
                    expired
                  {:else}
                    {days}d
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </section>

    {#if drawerError}
      <p class="error-text">
        Could not read this node's recent activity: {drawerError}
      </p>
    {/if}

    <section class="drawer-section">
      <h3>Recent WAF events</h3>
      {#if drawerWaf.length === 0}
        <p class="muted">Nothing this node reported.</p>
      {:else}
        <table class="mini-table">
          <thead>
            <tr><th>Time</th><th>Client</th><th>Rule</th><th>Action</th></tr>
          </thead>
          <tbody>
            {#each drawerWaf as event (event.id)}
              <tr>
                <td class="mono">{event.timestamp}</td>
                <td class="mono">{event.client_ip}</td>
                <td class="mono">{event.rule_id}</td>
                <td>{event.action}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </section>

    <section class="drawer-section">
      <h3>Bans this node holds</h3>
      {#if drawerBans.length === 0}
        <p class="muted">None reported.</p>
      {:else}
        <table class="mini-table">
          <thead>
            <tr><th>Client</th><th>Reason</th><th>Expires in</th></tr>
          </thead>
          <tbody>
            {#each drawerBans as ban (ban.client_ip)}
              <tr>
                <td class="mono">{ban.client_ip}</td>
                <td>{ban.reason}</td>
                <td>{ban.remaining_s}s</td>
              </tr>
            {/each}
          </tbody>
        </table>
        <p class="muted">
          A snapshot of what this node last reported. Bans live in its memory,
          so a restart clears them, and lifting one is done on that node.
        </p>
      {/if}
    </section>

    {#if superAdmin && node.status !== 'revoked'}
      <footer class="drawer-footer">
        <button class="btn btn-danger" onclick={() => (revoking = node)}>Revoke node</button>
      </footer>
    {/if}
  </aside>
{/if}

{#if revoking}
  <ConfirmDialog
    title="Revoke Node"
    message="{revoking.name}'s certificate goes on the revocation list and its session is dropped immediately. The node keeps serving the configuration it already has until it is stopped, and it cannot rejoin without a new token."
    confirmLabel="Revoke"
    onconfirm={() => void confirmRevoke()}
    oncancel={() => (revoking = null)}
  />
{/if}

{#if showMint}
  <!-- Neither Escape nor the backdrop closes it: the minted token is
       shown once, and a stray press would lose it. -->
  <Modal title={minted ? `Token for ${minted.bound_node_name}` : 'Add Node'} closeOnEscape={false} closeOnBackdrop={false} onrequestclose={closeMint}>
    {#if !minted}
      <p class="text-muted">
        The token names the node it may enrol. That name is what route
        selectors resolve against, so it decides which certificate keys the
        node receives; binding it here is what makes the choice yours rather
        than the joining machine's.
      </p>
      <div class="form-group">
        <label for="mint-name">Node name</label>
        <input
          id="mint-name"
          type="text"
          bind:value={mintName}
          placeholder="edge-01"
          autocomplete="off"
        />
      </div>
      <div class="form-group">
        <label for="mint-ttl">Valid for (seconds)</label>
        <input id="mint-ttl" type="number" bind:value={mintTtl} min="1" max={JOIN_TOKEN_TTL_MAX_S} />
      </div>
      <div class="form-group">
        <label for="mint-cidr">Source CIDR (optional)</label>
        <input
          id="mint-cidr"
          type="text"
          bind:value={mintCidr}
          placeholder="192.0.2.0/24"
          autocomplete="off"
        />
      </div>
      <div class="form-actions">
        <button class="btn btn-cancel" onclick={closeMint}>Cancel</button>
        <button
          class="btn btn-primary"
          disabled={minting || mintName.trim() === ''}
          onclick={() => void mint()}
        >
          {minting ? 'Minting…' : 'Mint token'}
        </button>
      </div>
    {:else}
      <!--
        Bound once here rather than read through `minted` at each use:
        the copy handler is a closure, and TypeScript cannot carry the
        `{#if !minted}` narrowing into a callback that runs later.
      -->
      {@const token = minted}
      <p class="warn-text">
        This is shown once and is not recoverable. It expires in
        {secondsUntil(token.expires_at, new Date(now))} seconds.
      </p>

      <div class="form-group">
        <label for="join-address">Control plane address the new node dials</label>
        <input
          id="join-address"
          type="text"
          bind:value={joinAddress}
          placeholder="host:port"
          autocomplete="off"
        />
        {#if !status?.control_plane}
          <p class="text-muted">
            This control plane advertises no address a node can dial (it binds a
            wildcard without <code>--cluster-advertise</code>): enter the
            <code>host:port</code> the new node reaches it at.
          </p>
        {/if}
      </div>

      <div class="form-group">
        <label for="join-cmd">1. Run this on the new node</label>
        <div class="copy-row">
          <code id="join-cmd" class="mono block">{joinCmd}</code>
          <button
            class="btn btn-cancel"
            disabled={joinAddress.trim() === ''}
            onclick={() => void copy(joinCmd, 'Command')}
          >
            Copy
          </button>
        </div>
      </div>

      <div class="form-group">
        <label for="join-token">2. Paste the token into its stdin</label>
        <div class="copy-row">
          <code id="join-token" class="mono block secret">{token.token}</code>
          <button class="btn btn-cancel" onclick={() => void copy(token.token, 'Token')}>
            Copy
          </button>
        </div>
      </div>
      <p class="text-muted">
        The token is deliberately kept off the command line: argv is readable
        through <code>/proc</code>, lands in shell history, and is logged
        verbatim by CI and configuration-management tools.
      </p>

      <div class="form-actions">
        <button class="btn btn-primary" onclick={closeMint}>Done</button>
      </div>
    {/if}
  </Modal>
{/if}

{#if status && breakGlassActive(status)}
  <div class="glass-banner" role="status">
    Break-glass is open. Local edits are allowed on this node and will be
    overwritten when the window closes.
  </div>
{/if}

{#if status?.role === 'follower' && superAdminRole}
  <!--
    Gated on the role alone, never on read-only mode. These are the two
    ways out of read-only mode, so gating them on it would lock the door
    from the inside: an operator on an edge whose control plane is
    unreachable would see a banner explaining that edits are refused and
    no way to act.
  -->
  <section class="follower-actions">
    <h2>This node</h2>
    {#if breakGlassActive(status)}
      <p class="muted">
        A break-glass window is open. Closing it now makes this node pull the
        control plane's current configuration and discard local edits.
      </p>
      <button class="btn btn-secondary" disabled={glassBusy} onclick={() => void closeGlass()}>
        Close break-glass
      </button>
    {:else}
      <p class="muted">
        Configuration is owned by {status.control_plane}. Break-glass allows
        local edits for a bounded window, for use when the control plane
        cannot be reached. Edits are reconciled away when it closes, and the
        window is audited here and reported in every heartbeat.
      </p>
      <label for="glass-duration">Window (seconds)</label>
      <input
        id="glass-duration"
        type="number"
        bind:value={glassDuration}
        min="1"
        max={BREAK_GLASS_MAX_S}
      />
      <button class="btn btn-secondary" disabled={glassBusy} onclick={() => void openGlass()}>
        Open break-glass
      </button>
    {/if}

    <p class="muted">
      Leaving tells the control plane over the live session, then wipes this
      node's fleet identity, and the node is standalone at once, no restart:
      it keeps the configuration it last applied, as its own. If the control
      plane cannot be reached the node still leaves and must be revoked there
      by hand.
    </p>
    <button class="btn btn-danger" disabled={leaving} onclick={() => (confirmLeave = true)}>
      Leave the fleet
    </button>
  </section>
{/if}

{#if confirmLeave}
  <ConfirmDialog
    title="Leave Fleet"
    message="This node stops receiving configuration and certificate keys from the control plane and keeps only what it already has. Its fleet identity is wiped, so rejoining needs a new join token."
    confirmLabel="Leave"
    onconfirm={() => void leaveFleet()}
    oncancel={() => (confirmLeave = false)}
  />
{/if}

<style>
  .drawer-section {
    border-top: 1px solid var(--color-border);
    padding-top: 0.75rem;
    margin-top: 0.75rem;
  }
  .drawer-section h3 {
    font-size: 0.8rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--color-text-muted);
    margin: 0 0 0.5rem;
  }
  .mini-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.8rem;
  }
  .mini-table th {
    text-align: left;
    font-weight: 500;
    color: var(--color-text-muted);
    padding-bottom: 0.25rem;
  }
  .mini-table td {
    padding: 0.2rem 0.4rem 0.2rem 0;
    border-top: 1px solid var(--color-border);
  }
  .stream-summary {
    font-size: 0.85rem;
    margin: 0 0 0.5rem;
  }
  .bind-failure td {
    border-top: none;
    padding-bottom: 0.4rem;
    color: var(--color-red-text);
    overflow-wrap: anywhere;
  }
  .empty-fleet {
    margin-top: var(--space-4);
  }
  .muted-inline {
    color: var(--color-text-muted);
  }
  .expiry-warn {
    color: var(--color-orange);
  }
  .expiry-crit {
    color: var(--color-red);
    font-weight: 600;
  }
  .gauge {
    display: grid;
    grid-template-columns: 4.5rem 1fr auto;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.8rem;
    margin-bottom: 0.35rem;
  }
  .gauge-label {
    color: var(--color-text-muted);
  }
  .gauge-track {
    height: 0.5rem;
    border-radius: 0.25rem;
    background: var(--color-border);
    overflow: hidden;
  }
  .gauge-fill {
    height: 100%;
    background: var(--color-orange);
  }
  .gauge-value {
    font-variant-numeric: tabular-nums;
  }
  .follower-actions {
    margin: 1rem 0;
    padding: 1rem;
    border: 1px solid var(--color-border);
    border-radius: 0.5rem;
    max-width: 40rem;
  }
  .follower-actions h2 {
    font-size: 0.95rem;
    margin: 0 0 0.5rem;
  }
  .follower-actions input {
    display: block;
    margin-bottom: 0.5rem;
  }
  .subtitle,
  .muted {
    color: var(--color-text-muted);
    margin: 0;
  }
  .subtitle {
    margin-top: var(--space-1);
  }
  .error-text {
    color: var(--color-red);
  }
  .reissue {
    border: 1px solid var(--color-red);
    border-radius: 6px;
    padding: 0.75rem 1rem;
    margin-bottom: 1rem;
  }
  .reissue ul {
    margin: 0.5rem 0;
  }
  .warn-text {
    color: var(--color-orange);
  }
  .data-table {
    width: 100%;
    border-collapse: collapse;
  }
  .data-table th,
  .data-table td {
    text-align: left;
    padding: 0.55rem 0.65rem;
    border-bottom: 1px solid var(--color-border);
  }
  .row {
    cursor: pointer;
  }
  .row:hover {
    background: var(--color-bg-hover);
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.85rem;
  }
  .block {
    display: block;
    padding: 0.5rem;
    background: var(--color-bg-input);
    border-radius: 4px;
    overflow-wrap: anywhere;
  }
  .secret {
    border: 1px dashed var(--color-orange);
  }
  .drawer {
    position: fixed;
    top: 0;
    right: 0;
    width: min(30rem, 100%);
    height: 100%;
    background: var(--color-bg-elevated);
    border-left: 1px solid var(--color-border);
    padding: 1.25rem;
    overflow-y: auto;
    box-shadow: -4px 0 16px rgb(0 0 0 / 8%);
  }
  .drawer-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .drawer-header h2 {
    margin: 0;
    font-size: 1.15rem;
  }
  .detail {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 0.35rem 0.9rem;
    margin: 1rem 0;
  }
  .detail dt {
    color: var(--color-text-muted);
    font-size: 0.85rem;
  }
  .detail dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
  .approve {
    border-top: 1px solid var(--color-border);
    padding-top: 1rem;
  }
  .approve h3 {
    margin: 0 0 0.5rem;
    font-size: 1rem;
  }
  .hostnames {
    margin: 0.5rem 0 1rem;
    padding-left: 1.1rem;
  }
  .drawer-footer {
    border-top: 1px solid var(--color-border);
    margin-top: 1.25rem;
    padding-top: 1rem;
  }
  .copy-row {
    display: flex;
    gap: 0.5rem;
    align-items: flex-start;
  }
  .copy-row code {
    flex: 1;
  }
  .glass-banner {
    position: fixed;
    bottom: 0;
    left: 0;
    right: 0;
    padding: 0.6rem 1rem;
    /* Fixed over the page, so the tint is laid on an opaque surface:
       the subtle token alone is translucent and the content under it
       would show through the text. */
    background:
      linear-gradient(var(--color-orange-subtle), var(--color-orange-subtle)),
      var(--color-bg-elevated);
    border-top: 2px solid var(--color-orange);
    color: var(--color-text-heading);
    text-align: center;
  }
</style>
