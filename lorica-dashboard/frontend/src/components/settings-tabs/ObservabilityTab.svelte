<script lang="ts">
  import { api } from '../../lib/api';
  import { validateUrl } from '../../lib/validators';
  import { isSuperAdminRole, isViewerRole } from '../../lib/auth';
  import { REDACTED_SECRET } from '../../lib/settings-form';
  import SettingsSaveBar from '../settings/SettingsSaveBar.svelte';
  import { settingsReadOnlyReason } from '../../lib/settings-access';
  import ScopeBadge from '../settings/ScopeBadge.svelte';

  interface ObservabilityFormShape {
    otlp_endpoint: string;
    otlp_protocol: string;
    otlp_service_name: string;
    otlp_sampling_ratio: number;
    metrics_require_auth: boolean;
    prometheus_scrape_token: string;
  }

  interface Props {
    settingsForm: ObservabilityFormShape;
    /** Whether the server holds a scrape token, which it never shows. */
    scrapeTokenStored: boolean;
    expanded: boolean;
    toggleSection: () => void;
    onSave: () => void | Promise<void>;
    settingsSaving: boolean;
    settingsError: string;
    /** Whether this section holds a change the page has not saved. */
    dirty: boolean;
  }

  let {
    settingsForm = $bindable(),
    scrapeTokenStored,
    expanded,
    toggleSection,
    onSave,
    settingsSaving,
    settingsError,
    dirty,
  }: Props = $props();

  // Derived rather than set on blur: a value the form holds is judged
  // whatever put it there, and a section with an error cannot save.
  const endpointError = $derived(validateUrl(settingsForm.otlp_endpoint));
  const serviceNameError = $derived(serviceNameProblem(settingsForm.otlp_service_name));
  function serviceNameProblem(name: string): string | null {
    const s = name.trim();
    if (s.length === 0) return 'service name must not be empty';
    if (s.length > 256) return 'service name must be <= 256 characters';
    // eslint-disable-next-line no-control-regex -- intentional control-char rejection, mirror of the backend validator
    if (/[\u0000-\u001f\u007f]/.test(s)) return 'service name must not contain control characters';
    return null;
  }
  const hasFieldError = $derived(endpointError !== null || serviceNameError !== null);

  // The scrape token is write-only: the field starts empty whether or not
  // a token is stored, an empty field leaves the stored one as it is
  // (the sentinel the server takes as "unchanged"), and removing it is
  // its own action.
  const tokenInput = $derived(
    settingsForm.prometheus_scrape_token === REDACTED_SECRET ? '' : settingsForm.prometheus_scrape_token,
  );
  const tokenRemovalPending = $derived(scrapeTokenStored && settingsForm.prometheus_scrape_token === '');
  function onTokenInput(value: string) {
    settingsForm.prometheus_scrape_token = value === '' && scrapeTokenStored ? REDACTED_SECRET : value;
  }

  // --- Test connection state ---
  let testing = $state(false);
  let testMsg = $state('');
  let testOk = $state(false);

  async function testConnection() {
    testing = true;
    testMsg = '';
    testOk = false;
    try {
      const res = await api.testOtel();
      if (res.error) {
        testOk = false;
        testMsg = res.error.message || 'Test connection failed (unknown error)';
      } else if (res.data) {
        testOk = res.data.ok;
        if (res.data.ok) {
          const latency = res.data.latency_ms ?? '?';
          testMsg = `Reachable (${latency} ms)`;
        } else {
          testMsg = res.data.message || 'Collector unreachable';
        }
      } else {
        testOk = false;
        testMsg = 'No response from server';
      }
    } catch (e) {
      testOk = false;
      testMsg = `Request failed: ${e instanceof Error ? e.message : String(e)}`;
    } finally {
      testing = false;
    }
    setTimeout(() => {
      testMsg = '';
    }, 10000);
  }
</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Observability</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      {#if $isViewerRole}
        <p class="settings-readonly-note" role="note">
          The collector endpoint is withheld from the Viewer role: an empty
          endpoint here does not mean tracing is off.
        </p>
      {/if}
      {#if $settingsReadOnlyReason}
        <p class="settings-readonly-note" role="note">{$settingsReadOnlyReason}</p>
      {/if}
      <fieldset class="settings-form-fieldset" disabled={$settingsReadOnlyReason !== null}>
        <legend class="sr-only">Observability</legend>
      <p class="section-hint">
        OpenTelemetry distributed tracing via OTLP (HTTP/protobuf, HTTP/JSON,
        or gRPC). The exporter hot-reloads on save - no proxy restart needed.
        Leave the endpoint empty to disable tracing.
      </p>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="otlp-endpoint">OTLP endpoint</label>
          <ScopeBadge field="otlp_endpoint" />
        </div>
        <input
          id="otlp-endpoint"
          type="text"
          bind:value={settingsForm.otlp_endpoint}
          placeholder="e.g. http://jaeger:4318 or https://tempo.example.com:4317"
          autocomplete="off"
        />
        {#if endpointError}<span class="field-error" role="alert">{endpointError}</span>{/if}
        <span class="hint">
          Full base URL. For <code>http-proto</code> / <code>http-json</code>
          Lorica appends <code>/v1/traces</code> automatically if missing.
          Leave empty to disable OTel export.
        </span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="otlp-protocol">Protocol</label>
          <ScopeBadge field="otlp_protocol" />
        </div>
        <select id="otlp-protocol" bind:value={settingsForm.otlp_protocol}>
          <option value="http-proto">HTTP + protobuf (default)</option>
          <option value="http-json">HTTP + JSON</option>
          <option value="grpc">gRPC</option>
        </select>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="otlp-service-name">Service name</label>
          <ScopeBadge field="otlp_service_name" />
        </div>
        <input
          id="otlp-service-name"
          type="text"
          bind:value={settingsForm.otlp_service_name}
          placeholder="lorica"
          autocomplete="off"
        />
        {#if serviceNameError}<span class="field-error" role="alert">{serviceNameError}</span>{/if}
        <span class="hint">
          Exposed as <code>service.name</code> on every exported span.
          Defaults to <code>lorica</code>.
        </span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="otlp-sampling">
            Sampling ratio
            <strong>{(settingsForm.otlp_sampling_ratio ?? 0).toFixed(2)}</strong>
          </label>
          <ScopeBadge field="otlp_sampling_ratio" />
        </div>
        <input
          id="otlp-sampling"
          type="range"
          min="0"
          max="1"
          step="0.05"
          bind:value={settingsForm.otlp_sampling_ratio}
        />
        <span class="hint">
          Fraction of requests exported. 0.1 is the Grafana / Tempo default,
          1.0 = every request (development). Uses ParentBased so a sampled
          upstream trace always carries through.
        </span>
      </div>

      <h3 class="subsection-title">Prometheus metrics</h3>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label class="toggle-label" for="metrics-require-auth">
            <input id="metrics-require-auth" type="checkbox" bind:checked={settingsForm.metrics_require_auth} />
            Require authentication on <code>/metrics</code>
          </label>
          <ScopeBadge field="metrics_require_auth" />
        </div>
        <span class="hint">
          When on, a scrape needs a dashboard session or the scrape token
          below. When off, <code>/metrics</code> answers anyone who reaches
          the management port.
        </span>
      </div>
      {#if $isSuperAdminRole}
        <div class="settings-form-row">
          <div class="settings-field-head">
            <label for="prometheus-scrape-token">Scrape token</label>
            <ScopeBadge field="prometheus_scrape_token" />
          </div>
          <input
            id="prometheus-scrape-token"
            type="password"
            value={tokenInput}
            oninput={(e) => onTokenInput(e.currentTarget.value)}
            placeholder={scrapeTokenStored && !tokenRemovalPending ? 'A token is stored; type a new one to replace it' : 'No token'}
            autocomplete="new-password"
            spellcheck="false"
          />
          <span class="hint">
            Bearer token a scraper presents on <code>/metrics</code>. It is
            never shown back. The <code>LORICA_PROMETHEUS_SCRAPE_TOKEN</code>
            environment variable, when set, takes precedence over it.
          </span>
          {#if scrapeTokenStored}
            {#if tokenRemovalPending}
              <span class="hint" role="status">The stored token is removed when you save.</span>
              <button type="button" class="settings-btn-link" onclick={() => (settingsForm.prometheus_scrape_token = REDACTED_SECRET)}>Keep the stored token</button>
            {:else if tokenInput === ''}
              <button type="button" class="settings-btn-link" onclick={() => (settingsForm.prometheus_scrape_token = '')}>Remove the stored token</button>
            {/if}
          {/if}
        </div>
      {/if}

      </fieldset>

      {#if $isSuperAdminRole}
        <div class="settings-form-row test-connection-row">
          <div class="test-connection-inner">
            <button
              type="button"
              class="btn btn-secondary"
              onclick={testConnection}
              disabled={testing}
            >
              {testing ? 'Testing...' : 'Test connection'}
            </button>
            {#if testMsg}
              <span class="test-msg {testOk ? 'test-ok' : 'test-err'}" role="status">
                {testMsg}
              </span>
            {/if}
          </div>
          <span class="hint">
            Probes the CURRENTLY SAVED endpoint (not the form values above).
            Save first if you changed the endpoint. A 4xx response from the
            collector still counts as reachable - only connection refused, DNS
            failure, or timeout mean unreachable.
          </span>
        </div>
      {/if}

      <SettingsSaveBar saving={settingsSaving} error={settingsError} {dirty} blocked={hasFieldError} {onSave} />
    </div>
  {/if}
</section>

<style>
  .section-hint {
    color: var(--color-text-muted, #666);
    font-size: 0.9em;
    margin: 0 0 1rem;
  }
  .hint {
    display: block;
    font-size: 0.75rem;
    color: var(--color-text-muted);
    margin-top: 0.25rem;
  }
  .subsection-title {
    margin: var(--space-4) 0 var(--space-2);
    font-size: var(--text-md);
    color: var(--color-text-heading);
    border-top: 1px solid var(--color-border);
    padding-top: var(--space-4);
  }
  .toggle-label {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    font-size: var(--text-sm);
    color: var(--color-text-muted);
  }
  .test-connection-row {
    border-top: 1px solid var(--color-border);
    padding-top: var(--space-4);
    margin-top: var(--space-4);
  }
  .test-connection-inner {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    margin-bottom: 0.25rem;
  }
  .test-msg {
    font-size: 0.8125rem;
    padding: 0.25rem 0.5rem;
    border-radius: 4px;
  }
  .test-ok {
    color: var(--color-green, #1a7f37);
    background: var(--color-green-subtle, rgba(26, 127, 55, 0.1));
  }
  .test-err {
    color: var(--color-danger, #b32);
    background: var(--color-danger-subtle, rgba(187, 51, 51, 0.1));
  }
  .field-error { display: block; color: var(--color-red); font-size: var(--text-xs); margin-top: 0.25rem; }
</style>
