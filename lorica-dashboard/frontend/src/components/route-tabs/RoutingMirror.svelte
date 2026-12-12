<script lang="ts">
  import type { RouteFormState } from '../../lib/route-form';
  import { ROUTE_DEFAULTS } from '../../lib/route-form';
  import type { BackendResponse } from '../../lib/api';
  import { formatByteLimit } from '../../lib/format';
  import {
    MIRROR_MAX_BODY_BYTES_DEFAULT,
    MIRROR_MAX_BODY_BYTES_MAX,
    MIRROR_TIMEOUT_MS_MAX,
  } from '../../lib/route-bounds.generated';
  import BackendCheckboxList from '../BackendCheckboxList.svelte';

  interface Props {
    form: RouteFormState;
    backends: BackendResponse[];
  }

  let { form = $bindable(), backends }: Props = $props();

  function toggleMirrorBackend(id: string) {
    if (form.mirror_backend_ids.includes(id)) {
      form.mirror_backend_ids = form.mirror_backend_ids.filter((b) => b !== id);
    } else {
      form.mirror_backend_ids = [...form.mirror_backend_ids, id];
    }
  }

  function numErr(raw: number | string, min: number, max: number): string | null {
    const str = String(raw).trim();
    if (str === '') return null;
    const n = Number(str);
    if (!Number.isInteger(n) || n < min || n > max) {
      return `value must be an integer in ${min}..${max}`;
    }
    return null;
  }
  let sampleErr = $state<string | null>(null);
  let timeoutErr = $state<string | null>(null);
  let maxBodyErr = $state<string | null>(null);
  function checkSample() { sampleErr = numErr(form.mirror_sample_percent, 0, 100); }
  function checkTimeout() { timeoutErr = numErr(form.mirror_timeout_ms, 1, MIRROR_TIMEOUT_MS_MAX); }
  function checkMaxBody() { maxBodyErr = numErr(form.mirror_max_body_bytes, 0, MIRROR_MAX_BODY_BYTES_MAX); }
</script>

<div class="mirror-panel">
  <div class="form-group" class:modified={form.mirror_backend_ids.length > 0}>
    <!-- The label is linked to the BackendCheckboxList group via
         aria-labelledby below ; svelte-check cannot see through
         the component boundary. -->
    <!-- svelte-ignore a11y_label_has_associated_control -->
    <label id="mirror-backends-label">Shadow backends</label>
    <BackendCheckboxList
      {backends}
      selected={form.mirror_backend_ids}
      onToggle={toggleMirrorBackend}
      showHealth={false}
      ariaLabelledBy="mirror-backends-label"
    />
    <span class="hint">Leave empty to disable mirroring.</span>
    {#if form.mirror_backend_ids.length > 0}
      <div class="mirror-summary" aria-live="polite">
        <strong>{form.mirror_backend_ids.length}</strong> shadow backend{form.mirror_backend_ids.length === 1 ? '' : 's'}
        <span class="sep" aria-hidden="true">·</span>
        sampling <strong>{form.mirror_sample_percent}%</strong>
        <span class="sep" aria-hidden="true">·</span>
        {form.mirror_max_body_bytes === 0
          ? 'headers-only'
          : `max body ${(form.mirror_max_body_bytes / 1048576).toFixed(form.mirror_max_body_bytes >= 1048576 ? 0 : 2)} MiB`}
        <span class="sep" aria-hidden="true">·</span>
        {form.mirror_backend_ids.length * form.mirror_sample_percent / 100} mirror request{(form.mirror_backend_ids.length * form.mirror_sample_percent / 100) === 1 ? '' : 's'} per primary (avg)
      </div>
    {/if}
  </div>

  <div class="form-row">
    <div class="form-group" class:modified={form.mirror_sample_percent !== ROUTE_DEFAULTS.mirror_sample_percent}>
      <label for="mirror-sample">Sample percent</label>
      <input
        id="mirror-sample"
        type="number"
        min="0"
        max="100"
        bind:value={form.mirror_sample_percent}
        disabled={form.mirror_backend_ids.length === 0}
        title={form.mirror_backend_ids.length === 0 ? 'Select at least one shadow backend to enable this option' : ''}
        onblur={checkSample} oninput={checkSample}
      />
      {#if sampleErr}<span class="field-error" role="alert">{sampleErr}</span>{/if}
      <span class="hint">0..100. Sticky per X-Request-Id so retries of the same request stay in or out.</span>
    </div>
    <div class="form-group" class:modified={form.mirror_timeout_ms !== ROUTE_DEFAULTS.mirror_timeout_ms}>
      <label for="mirror-timeout">Timeout (ms)</label>
      <input
        id="mirror-timeout"
        type="number"
        min="1"
        max={MIRROR_TIMEOUT_MS_MAX}
        bind:value={form.mirror_timeout_ms}
        disabled={form.mirror_backend_ids.length === 0}
        title={form.mirror_backend_ids.length === 0 ? 'Select at least one shadow backend to enable this option' : ''}
        onblur={checkTimeout} oninput={checkTimeout}
      />
      {#if timeoutErr}<span class="field-error" role="alert">{timeoutErr}</span>{/if}
      <span class="hint">Slow mirrors are dropped silently; never impacts the primary request.</span>
    </div>
  </div>

  <div class="form-group" class:modified={form.mirror_max_body_bytes !== ROUTE_DEFAULTS.mirror_max_body_bytes}>
    <label for="mirror-max-body">Max body bytes</label>
    <input
      id="mirror-max-body"
      type="number"
      min="0"
      max={MIRROR_MAX_BODY_BYTES_MAX}
      bind:value={form.mirror_max_body_bytes}
      disabled={form.mirror_backend_ids.length === 0}
      title={form.mirror_backend_ids.length === 0 ? 'Select at least one shadow backend to enable this option' : ''}
      onblur={checkMaxBody} oninput={checkMaxBody}
    />
    {#if maxBodyErr}<span class="field-error" role="alert">{maxBodyErr}</span>{/if}
    <span class="hint">
      Max body size buffered for mirror sub-requests. Requests with a body
      larger than this are sent to the primary normally but NOT mirrored
      (a truncated body would mislead the shadow). Default
      {formatByteLimit(MIRROR_MAX_BODY_BYTES_DEFAULT)} ({MIRROR_MAX_BODY_BYTES_DEFAULT}). Set to 0 for
      headers-only mirroring. Max {formatByteLimit(MIRROR_MAX_BODY_BYTES_MAX)}.
    </span>
  </div>
</div>

<style>
  .mirror-panel { display: flex; flex-direction: column; gap: 0; }

  .mirror-summary {
    margin-top: 0.5rem;
    padding: 0.375rem 0.5rem;
    border-radius: 0.25rem;
    background: rgba(59, 130, 246, 0.08);
    color: var(--color-text);
    font-size: 0.75rem;
  }

  .mirror-summary .sep {
    margin: 0 0.25rem;
    color: var(--color-text-muted);
  }
</style>
