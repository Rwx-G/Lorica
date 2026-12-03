<script lang="ts">
  import { onMount, type Component } from 'svelte';

  import { api, type LogStoreStatus } from '../lib/api';
  import {
    clusterStatus,
    breakGlassActive,
    fleetBadge,
    isClustered,
    type BadgeTone,
  } from '../lib/cluster';

  /** The shared app.css badge for each fleet tone, themed in both modes. */
  const BADGE_CLASS: Record<BadgeTone, string> = {
    ok: 'badge-green',
    warning: 'badge-orange',
  };

  /** How often the fleet state is refreshed while a tab is open. */
  const CLUSTER_POLL_MS = 10_000;
  /** How often the log-store state behind the banner is re-read. */
  const LOG_STORE_POLL_MS = 30_000;
  import Nav from '../components/Nav.svelte';
  import LogStoreBanner from '../components/LogStoreBanner.svelte';
  import Placeholder from './Placeholder.svelte';
  import { currentPath } from '../lib/router';
  import { isDynamicImportError } from '../lib/chunk-reload';
  import { visibleInterval } from '../lib/visible-interval';

  // Lazy-load each route component so Vite emits a separate chunk per
  // page. The login flow no longer pays for the admin code, and a
  // one-route edit no longer invalidates the entire dashboard bundle.
  // All components share the same () => import() shape so the loader
  // below is a single map instead of one branch per route.
  const routeLoaders: Record<string, () => Promise<{ default: Component }>> = {
    '/':            () => import('./Overview.svelte'),
    '/routes':      () => import('./Routes.svelte'),
    '/streams':     () => import('./Streams.svelte'),
    '/backends':    () => import('./Backends.svelte'),
    '/certificates':() => import('./Certificates.svelte'),
    '/security':    () => import('./Security.svelte'),
    '/sla':         () => import('./Sla.svelte'),
    '/probes':      () => import('./Probes.svelte'),
    '/loadtest':    () => import('./LoadTest.svelte'),
    '/logs':        () => import('./Logs.svelte'),
    '/capture':     () => import('./Capture.svelte'),
    '/cluster':     () => import('./Cluster.svelte'),
    '/system':      () => import('./System.svelte'),
    '/settings':    () => import('./Settings.svelte'),
  };

  let path = $state('/');
  let CurrentRoute: Component | null = $state(null);
  let loadError = $state<string | null>(null);

  // Stale-chunk recovery. When the operator upgrades Lorica while a
  // dashboard tab is open, the in-memory bundle still references the
  // old lazy-chunk hash for any route not yet visited in this session.
  // The new binary embeds different hashes, so the first navigation
  // into that route 404s with "error loading dynamically imported
  // module". We catch that one class of failure and force a single
  // reload to pick up the fresh index.html and its current chunk map.
  // A sessionStorage flag prevents a reload loop if the chunk is truly
  // missing for another reason (proxy bug, asset corruption); the flag
  // clears as soon as any route loads successfully again.
  const RELOAD_GUARD_KEY = 'lorica:chunk-reload';

  currentPath.subscribe((v) => {
    path = v;
  });

  /** The path the page on screen was loaded for, so a second call for it loads nothing. */
  let loadedPath: string | null = null;

  async function loadRoute(p: string) {
    // Called from the mount and from the path effect, which both run
    // on the first render: one load, not two.
    if (p === loadedPath) return;
    loadedPath = p;
    const loader = routeLoaders[p];
    if (!loader) {
      CurrentRoute = null;
      loadError = null;
      return;
    }
    try {
      const mod = await loader();
      CurrentRoute = mod.default;
      loadError = null;
      sessionStorage.removeItem(RELOAD_GUARD_KEY);
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      if (
        isDynamicImportError(message) &&
        !sessionStorage.getItem(RELOAD_GUARD_KEY)
      ) {
        sessionStorage.setItem(RELOAD_GUARD_KEY, '1');
        window.location.reload();
        return;
      }
      loadError = message;
      CurrentRoute = null;
      // A failed load may be retried by navigating back to the path.
      loadedPath = null;
    }
  }

  // The fleet state feeds the nav (which hides itself on a standalone
  // install), the header badge, the read-only banner, AND the auth
  // derivation that decides whether mutating controls are offered at
  // all. It is polled here, once, rather than by each consumer.
  async function refreshCluster() {
    const res = await api.getClusterStatus();
    if (res.data) clusterStatus.set(res.data);
  }

  // A node that cannot open its access-log store keeps serving, so
  // nothing else on screen would say its audit trail, access logs and
  // WAF events are being lost. Polled here so the banner is on every
  // page, not only the one that happens to read the status.
  let logStore: LogStoreStatus | null = $state(null);
  async function refreshLogStore() {
    const res = await api.getStatus();
    if (res.data) logStore = res.data.log_store;
  }

  onMount(() => {
    void loadRoute(path);
    void refreshCluster();
    void refreshLogStore();
    const stopCluster = visibleInterval(() => void refreshCluster(), CLUSTER_POLL_MS);
    const stopLogStore = visibleInterval(() => void refreshLogStore(), LOG_STORE_POLL_MS);
    return () => {
      stopCluster();
      stopLogStore();
    };
  });

  $effect(() => {
    void loadRoute(path);
  });
</script>

<Nav />
<main class="content">
  <LogStoreBanner status={logStore} />
  {#if $clusterStatus && isClustered($clusterStatus)}
    {@const badge = fleetBadge($clusterStatus)}
    <div class="fleet-bar">
      {#if badge}
        <span class="badge {BADGE_CLASS[badge.tone]}" title={badge.reason ?? ''}>
          {badge.label}
        </span>
      {/if}
      {#if $clusterStatus.role === 'follower' && !breakGlassActive($clusterStatus)}
        <span class="readonly">
          Read-only: this node follows {$clusterStatus.control_plane}. Changes
          made here would be replaced at the next apply.
        </span>
      {/if}
      {#if breakGlassActive($clusterStatus)}
        <span class="glass">
          Break-glass open: local edits are allowed and will be overwritten when
          the window closes.
        </span>
      {/if}
    </div>
  {/if}
  {#if loadError}
    <Placeholder
      title="This page could not be loaded"
      message={`${loadError}. Reload the dashboard; if it persists, the build on the server may not match this tab.`}
    />
  {:else if CurrentRoute}
    <CurrentRoute />
  {:else if !routeLoaders[path]}
    <Placeholder title="Not Found" message="No dashboard page has this address. Pick one in the sidebar." />
  {/if}
</main>

<style>
  .fleet-bar {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    flex-wrap: wrap;
    padding: var(--space-2) 0 var(--space-3);
    margin-bottom: var(--space-6);
    border-bottom: 1px solid var(--color-border);
    font-size: 0.85rem;
  }
  .readonly {
    color: var(--color-text-muted);
  }
  .glass {
    color: var(--color-orange);
    font-weight: 600;
  }
  .content {
    flex: 1;
    padding: var(--space-8) var(--space-10);
    overflow-y: auto;
    min-width: 0;
  }
</style>
