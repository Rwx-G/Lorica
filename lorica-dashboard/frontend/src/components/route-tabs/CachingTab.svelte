<script lang="ts">
  import type { RouteFormState } from '../../lib/route-form';
  import { ROUTE_DEFAULTS } from '../../lib/route-form';
  import SubsectionHeader from '../SubsectionHeader.svelte';
  import FieldHelpButton from '../FieldHelpButton.svelte';
  import HelpModal from '../HelpModal.svelte';
  import ConfirmDialog from '../ConfirmDialog.svelte';
  import { validateHttpHeaderNameList } from '../../lib/validators';
  import { api } from '../../lib/api';
  import { canWrite } from '../../lib/auth';
  import { showToast } from '../../lib/toast';

  interface Props {
    form: RouteFormState;
    importedFields?: Set<string>;
    /** The persisted route id, or `null` for a route not saved yet. */
    routeId?: string | null;
  }

  let { form = $bindable(), importedFields, routeId = null }: Props = $props();

  // These fields are number-typed and required: a cleared input binds
  // `null`, which is no value.
  function numErr(raw: number | null, min: number, max: number, label: string, integer = true): string | null {
    if (raw === null || !Number.isFinite(raw)) return `${label} is required`;
    if ((integer && !Number.isInteger(raw)) || raw < min || raw > max) {
      return `${label} must be ${integer ? 'an integer' : 'a number'} in ${min}..${max}`;
    }
    return null;
  }

  let showPurgeConfirm = $state(false);
  let purging = $state(false);

  async function purgeCache() {
    showPurgeConfirm = false;
    if (!routeId) return;
    purging = true;
    const res = await api.purgeRouteCache(routeId);
    purging = false;
    if (res.error) {
      showToast(`Cache purge failed: ${res.error.message}`, 'error');
      return;
    }
    const cleared = res.data?.entries_cleared ?? 0;
    showToast(`Cache purged: ${cleared} ${cleared === 1 ? 'entry' : 'entries'} cleared`, 'success');
  }
  let ttlError = $state<string | null>(null);
  let maxMbError = $state<string | null>(null);
  let staleRevalError = $state<string | null>(null);
  let staleErrorError = $state<string | null>(null);
  let varyError = $state<string | null>(null);
  function checkTtl() { ttlError = numErr(form.cache_ttl_s, 0, 31_536_000, 'value'); }
  function checkMaxMb() { maxMbError = numErr(form.cache_max_mb, 0, 131_072, 'value', false); }
  function checkStaleReval() { staleRevalError = numErr(form.stale_while_revalidate_s, 0, 86_400, 'value'); }
  function checkStaleError() { staleErrorError = numErr(form.stale_if_error_s, 0, 86_400, 'value'); }
  function checkVary() { varyError = validateHttpHeaderNameList(form.cache_vary_headers); }

  let activeHelp = $state<
    | null
    | 'section:cache_config'
    | 'section:vary_headers'
    | 'cache_enabled'
    | 'cache_ttl_s'
    | 'cache_max_mb'
    | 'stale_while_revalidate_s'
    | 'stale_if_error_s'
    | 'cache_vary_headers'
  >(null);

  function isModified(field: keyof RouteFormState): boolean {
    return ROUTE_DEFAULTS[field] !== form[field];
  }

  function isImported(field: string): boolean {
    return importedFields?.has(field) ?? false;
  }

  // A response the cache handles is not rewritten, so cached bytes do
  // not drift from the rules; a request the cache bypasses still is
  // (`request_cache_filter` in the proxy). The route then behaves two
  // ways depending on the request, which the operator should see
  // before saving. (Resolves UXUI.md finding #21.)
  let cacheRewriteClash = $derived(form.cache_enabled && form.response_rewrite_rules.length > 0);
</script>

<div class="tab-content">

  <!-- ============ Cache config ============ -->
  <section class="subsection">
    <SubsectionHeader
      title="Cache config"
      description="Response caching with TTL + stale serving. A response the cache handles skips the response body rewrite; one it bypasses is still rewritten."
      accent="cyan"
      onhelp={() => { activeHelp = 'section:cache_config'; }}
    />
    <div class="subsection-body">
      {#if cacheRewriteClash}
        <div class="warn-banner" role="note">
          <strong>Caching and response body rewrite apply to different requests.</strong>
          This route has response-rewrite rules configured (Transform &rarr; Response body rewrite).
          A response the cache handles is not rewritten, so cached bytes do not drift from the active rules,
          and with compression on, the responses a rewrite would have edited go out uncompressed.
          A request the cache bypasses is still rewritten: a method other than GET or HEAD, a request
          carrying <code>Authorization</code> or <code>Cookie</code>, or one sending
          <code>Cache-Control: no-cache</code> or <code>no-store</code>.
          Turn caching off or clear the rewrite rules for one behaviour on every request.
        </div>
      {/if}
      <div class="form-group" class:modified={isModified('cache_enabled')}>
        <label class="checkbox-item">
          <input type="checkbox" bind:checked={form.cache_enabled} />
          <span>Enable cache</span>
          <FieldHelpButton fieldLabel="Enable cache" onhelp={() => { activeHelp = 'cache_enabled'; }} />
        </label>
        {#if isImported('cache_enabled')}<span class="imported-badge">imported</span>{/if}
        <span class="hint">Off = every request hits the backend. Nginx: <code>proxy_cache</code>.</span>
      </div>

      <div class="form-row">
        <div class="form-group" class:modified={isModified('cache_ttl_s')}>
          <label for="cache-ttl">
            Cache TTL (s)
            <FieldHelpButton fieldLabel="Cache TTL" onhelp={() => { activeHelp = 'cache_ttl_s'; }} />
          </label>
          {#if isImported('cache_ttl_s')}<span class="imported-badge">imported</span>{/if}
          <input id="cache-ttl" type="number" min="0" max="31536000" bind:value={form.cache_ttl_s} placeholder="300" onblur={checkTtl} oninput={checkTtl} />
          {#if ttlError}<span class="field-error" role="alert">{ttlError}</span>{/if}
          <span class="hint">How long a response stays fresh before re-fetching.</span>
        </div>
        <div class="form-group" class:modified={isModified('cache_max_mb')}>
          <label for="cache-max-mb">
            Cache max size (MB)
            <FieldHelpButton fieldLabel="Cache max size" onhelp={() => { activeHelp = 'cache_max_mb'; }} />
          </label>
          {#if isImported('cache_max_mb')}<span class="imported-badge">imported</span>{/if}
          <input id="cache-max-mb" type="number" min="0" max="131072" step="any" bind:value={form.cache_max_mb} placeholder="50" onblur={checkMaxMb} oninput={checkMaxMb} />
          {#if maxMbError}<span class="field-error" role="alert">{maxMbError}</span>{/if}
          <span class="hint">Largest single response cached; a bigger one is passed through uncached. 0 = no per-response cap.</span>
        </div>
      </div>

      <div class="form-row">
        <div class="form-group" class:modified={isModified('stale_while_revalidate_s')}>
          <label for="stale-revalidate">
            Stale-while-revalidate (s)
            <FieldHelpButton fieldLabel="Stale-while-revalidate" onhelp={() => { activeHelp = 'stale_while_revalidate_s'; }} />
          </label>
          <input id="stale-revalidate" type="number" min="0" max="86400" bind:value={form.stale_while_revalidate_s} placeholder="10" onblur={checkStaleReval} oninput={checkStaleReval} />
          {#if staleRevalError}<span class="field-error" role="alert">{staleRevalError}</span>{/if}
          <span class="hint">Serve stale content while refreshing in the background. 0 = off.</span>
        </div>
        <div class="form-group" class:modified={isModified('stale_if_error_s')}>
          <label for="stale-error">
            Stale-if-error (s)
            <FieldHelpButton fieldLabel="Stale-if-error" onhelp={() => { activeHelp = 'stale_if_error_s'; }} />
          </label>
          <input id="stale-error" type="number" min="0" max="86400" bind:value={form.stale_if_error_s} placeholder="60" onblur={checkStaleError} oninput={checkStaleError} />
          {#if staleErrorError}<span class="field-error" role="alert">{staleErrorError}</span>{/if}
          <span class="hint">Serve stale content when the upstream returns an error. 0 = off.</span>
        </div>
      </div>
    </div>
  </section>

  <!-- ============ Vary headers ============ -->
  <section class="subsection">
    <SubsectionHeader
      title="Vary headers"
      description="Partition the cache key by request header values so different clients (gzip vs identity, en vs fr) get separate cache entries."
      accent="purple"
      onhelp={() => { activeHelp = 'section:vary_headers'; }}
    />
    <div class="subsection-body">
      <div class="form-group" class:modified={isModified('cache_vary_headers')}>
        <label for="cache-vary">
          Vary headers
          <FieldHelpButton fieldLabel="Vary headers" onhelp={() => { activeHelp = 'cache_vary_headers'; }} />
        </label>
        <input id="cache-vary" type="text" bind:value={form.cache_vary_headers} placeholder="Accept-Encoding, Accept-Language" onblur={checkVary} oninput={checkVary} />
        {#if varyError}<span class="field-error" role="alert">{varyError}</span>{/if}
        <span class="hint">Comma-separated request header names. Merged with the origin's <code>Vary</code> response header.</span>
      </div>
    </div>
  </section>

  {#if routeId && $canWrite}
    <!-- ============ Purge ============ -->
    <section class="subsection">
      <SubsectionHeader
        title="Purge"
        description="Empty the response cache now, so the next requests are fetched from the backend."
        accent="red"
      />
      <div class="subsection-body">
        <div class="form-group">
          <button type="button" class="btn btn-danger" disabled={purging} onclick={() => { showPurgeConfirm = true; }}>
            {purging ? 'Purging...' : 'Purge cache'}
          </button>
          <span class="hint">
            Cache entries are keyed by host, path and query, not by route, so this
            empties the whole response cache: every route's entries, not only this
            one's. Not available when Lorica runs with <code>--workers</code>, where
            each worker holds its own cache.
          </span>
        </div>
      </div>
    </section>
  {/if}
</div>

{#if showPurgeConfirm}
  <ConfirmDialog
    title="Purge Response Cache"
    message="This empties the whole response cache, every route's entries included. The next requests on every cached route go to their backends."
    confirmLabel="Purge"
    confirmStyle="danger"
    onconfirm={purgeCache}
    oncancel={() => { showPurgeConfirm = false; }}
  />
{/if}

{#if activeHelp === 'section:cache_config'}
  <HelpModal title="Cache config" onclose={() => { activeHelp = null; }}>
    <p>
      Per-route response cache with TTL-based freshness and stale
      serving for availability during upstream failures or refresh
      windows.
    </p>
    <p>
      Lorica caches responses at the proxy layer. Cache hits return
      instantly without calling the backend; cache misses proxy
      normally and populate the cache on a 2xx response. Typical
      use: high-read low-write public APIs, static HTML pages,
      CDN-like behaviour for non-authenticated traffic.
    </p>
    <p>
      <strong>Interaction with Response body rewrite</strong>: mutually
      exclusive. If both are configured, Lorica silently skips the
      rewrite (to avoid serving stale rewritten bytes after a rule
      edit). Pick one.
    </p>
    <p>
      For finer cache control per path, use the <strong>Routing &gt;
      Path-based overrides</strong> subsection with cache-override on
      each path rule.
    </p>
  </HelpModal>
{:else if activeHelp === 'section:vary_headers'}
  <HelpModal title="Vary headers" onclose={() => { activeHelp = null; }}>
    <p>
      Cache partitioning by request header values. Each listed header
      becomes part of the cache key so different client profiles get
      distinct cache entries.
    </p>
    <p>Typical use cases:</p>
    <ul>
      <li><code>Accept-Encoding</code> - serve a gzipped response only
        to clients that advertise gzip support (otherwise a plain
        identity client would receive encoded bytes it cannot
        decode).</li>
      <li><code>Accept-Language</code> - partition by language so en /
        fr / de get separate cache entries.</li>
      <li><code>Cookie</code> - avoid when possible (each unique
        cookie creates a cache entry; hit ratio collapses quickly).</li>
    </ul>
    <p>
      Merged with the origin's <code>Vary</code> response header, so
      an upstream that already advertises <code>Vary: Accept-Encoding</code>
      still gets correct cache partitioning even if this field is
      empty.
    </p>
  </HelpModal>
{:else if activeHelp === 'cache_enabled'}
  <HelpModal title="Enable cache" onclose={() => { activeHelp = null; }}>
    <p>
      Master switch for response caching on this route. Off = every
      request proxies to the backend unchanged.
    </p>
    <p>
      Turn on for read-heavy endpoints (public content, search
      results, product listings). Leave off for mutating endpoints
      (POST / PUT / DELETE), authenticated user data, or any response
      that must reflect a live backend state.
    </p>
    <p>
      Lorica caches only methods + statuses that are safe to cache
      per RFC 7234 (GET / HEAD with 200 / 203 / 204 / 206 / 300 /
      301 / 404 / 405 / 410 / 414 / 501). Other combinations always
      bypass the cache regardless of this toggle.
    </p>
  </HelpModal>
{:else if activeHelp === 'cache_ttl_s'}
  <HelpModal title="Cache TTL" onclose={() => { activeHelp = null; }}>
    <p>
      How long (in seconds) a cached response stays fresh before
      Lorica refetches it from the backend. After TTL expiry, the
      next request is a cache miss and repopulates the entry.
    </p>
    <p>
      Overridden when the backend sets its own cache directives
      (<code>Cache-Control: max-age=...</code>, <code>Expires</code>,
      <code>s-maxage</code>). Lorica picks the most specific directive
      per RFC 7234 precedence.
    </p>
    <p>
      Typical values: 60 s for hot data you can tolerate being a
      minute stale, 3600 s for daily reports, 86400 s for fully
      static content. Setting <code>0</code> caches the entry but
      marks it already expired on every request, forcing
      revalidation - equivalent to the backend sending
      <code>Cache-Control: max-age=0</code>, useful paired with
      stale-while-revalidate so the stale copy is served while
      the revalidation happens in the background.
    </p>
  </HelpModal>
{:else if activeHelp === 'cache_max_mb'}
  <HelpModal title="Cache max size" onclose={() => { activeHelp = null; }}>
    <p>
      The largest single response this route caches, in megabytes. A
      response bigger than this is served normally but not stored. It
      is not a budget for the route's whole footprint: every route
      shares one in-memory cache, bounded globally and evicted LRU-style.
    </p>
    <p>
      Raise it for routes serving large assets you want cached; keep it
      low so one big download cannot push many small useful entries out.
      Setting <code>0</code> removes the per-response cap: responses of
      any size are admitted.
    </p>
  </HelpModal>
{:else if activeHelp === 'stale_while_revalidate_s'}
  <HelpModal title="Stale-while-revalidate" onclose={() => { activeHelp = null; }}>
    <p>
      Grace window (in seconds) after TTL expiry during which Lorica
      returns the stale cached response to the client AND kicks off
      a background refresh.
    </p>
    <p>
      The first client after expiry still gets a fast response (no
      latency spike on cache-miss) while the cache repopulates
      asynchronously. Subsequent requests within the window get
      either the fresh response (if refresh finished) or the same
      stale copy.
    </p>
    <p>
      Typical value: 10-60 s. Set to 0 to disable - every
      post-expiry request becomes a synchronous cache miss.
    </p>
  </HelpModal>
{:else if activeHelp === 'stale_if_error_s'}
  <HelpModal title="Stale-if-error" onclose={() => { activeHelp = null; }}>
    <p>
      Grace window (in seconds) during which Lorica serves the last
      known stale cached response when the upstream returns an
      error or is unreachable.
    </p>
    <p>
      Protects the client from transient upstream failures at the
      cost of serving slightly outdated data. The stale window
      starts at TTL expiry and extends for this duration.
    </p>
    <p>
      Typical value: 60-600 s. Long enough to ride out a backend
      restart or brief outage, short enough that clients do not see
      wildly outdated content on a long-running failure.
    </p>
  </HelpModal>
{:else if activeHelp === 'cache_vary_headers'}
  <HelpModal title="Vary headers" onclose={() => { activeHelp = null; }}>
    <p>
      Comma-separated request header names that partition the cache
      key for this route. Each unique combination of values becomes a
      distinct cache entry.
    </p>
    <p>
      Example: with <code>Accept-Encoding, Accept-Language</code>, a
      request with <code>gzip + fr</code> populates one entry and a
      request with <code>identity + en</code> populates another.
      Neither collides with nor overwrites the other.
    </p>
    <p>
      <strong>Cache-hit trade-off</strong>: adding a header
      multiplies the number of entries. Partition by
      <code>Accept-Encoding</code> almost always (cheap and
      correctness-critical). Partition by <code>Cookie</code> or
      <code>Authorization</code> almost never (hit ratio collapses
      toward zero).
    </p>
  </HelpModal>
{/if}

<style>
  .tab-content { display: flex; flex-direction: column; gap: 1.25rem; }

  .subsection {
    display: flex;
    flex-direction: column;
    border-radius: 0.5rem;
    overflow: hidden;
  }

  .subsection-body {
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-top: none;
    border-radius: 0 0 0.5rem 0.5rem;
    padding: 1rem 1rem 0.5rem;
  }

  .warn-banner {
    margin-bottom: 1rem;
    padding: 0.5rem 0.75rem;
    background: rgba(245, 158, 11, 0.08);
    border-left: 3px solid var(--color-orange, #f59e0b);
    border-radius: 0 0.25rem 0.25rem 0;
    font-size: 0.8125rem;
    color: var(--color-text);
    line-height: 1.45;
  }
  .warn-banner strong { color: var(--color-text-heading); }

  .form-group { margin-bottom: 1rem; }
  .form-group:last-child { margin-bottom: 0.5rem; }
  .form-group.modified { border-left: 3px solid var(--color-primary); padding-left: 0.75rem; }

  .form-group label {
    display: block;
    font-size: 0.8125rem;
    font-weight: 500;
    color: var(--color-text-muted);
    margin-bottom: 0.375rem;
  }

  .form-group input[type="number"],
  .form-group input[type="text"] {
    width: 100%;
    padding: 0.5rem 0.75rem;
    border: 1px solid var(--color-border);
    border-radius: 0.375rem;
    background: var(--color-bg-input);
    color: var(--color-text);
    font-size: 0.875rem;
  }

  .form-group input:focus { outline: none; border-color: var(--color-primary); }

  .checkbox-item {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.8125rem;
    cursor: pointer;
  }

  .checkbox-item input[type="checkbox"] { accent-color: var(--color-primary); }

  .form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }

  .hint { display: block; font-weight: 400; color: var(--color-text-muted); font-size: 0.75rem; margin-top: 0.25rem; }
  .field-error { display: block; color: var(--color-red); font-size: var(--text-xs); margin-top: 0.25rem; }

  .imported-badge {
    display: inline-block;
    padding: 0.0625rem 0.375rem;
    border-radius: 9999px;
    font-size: 0.625rem;
    font-weight: 600;
    text-transform: uppercase;
    background: rgba(59, 130, 246, 0.15);
    color: var(--color-primary-text);
    margin-left: 0.375rem;
    vertical-align: middle;
  }
</style>
