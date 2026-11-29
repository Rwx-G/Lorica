<script lang="ts">
  import {
    api,
    type BuiltinSecurityPreset,
    type GlobalSettingsResponse,
    type SecurityHeaderPreset,
  } from '../../lib/api';
  import ConfirmDialog from '../ConfirmDialog.svelte';
  import { showToast } from '../../lib/toast';
  import { validateHeadersMapText } from '../../lib/validators';
  import { isSuperAdmin } from '../../lib/auth';

  interface Props {
    customPresets: SecurityHeaderPreset[];
    /** The presets the server ships, from the schema; null when it did not say. */
    builtinPresets: BuiltinSecurityPreset[] | null;
    expanded: boolean;
    toggleSection: () => void;
    /** The settings document a preset write answered, for the page to adopt. */
    onSaved: (settings: GlobalSettingsResponse) => void;
  }

  let {
    customPresets = $bindable(),
    builtinPresets,
    expanded,
    toggleSection,
    onSaved,
  }: Props = $props();

  /** A preset's headers as one line, the way the table lists them. */
  function describeHeaders(headers: Record<string, string>): string {
    const pairs = Object.entries(headers);
    return pairs.length === 0 ? 'No security headers added' : pairs.map(([k, v]) => `${k}: ${v}`).join(', ');
  }

  let showPresetForm = $state(false);
  let presetEditing: number | null = $state(null);
  let presetName = $state('');
  let presetHeaders = $state('');
  let presetError = $state('');
  let presetSaving = $state(false);
  let deletingPresetIdx: number | null = $state(null);

  // Blur-time validators. Preset name: 1..64 ASCII letters/digits/
  // dash/underscore (it's a DB key referenced by routes); header
  // map: same rule as the route-level `response_headers` textarea.
  let presetNameError = $state<string | null>(null);
  let presetHeadersError = $state<string | null>(null);
  function checkPresetName() {
    const s = presetName.trim();
    if (s === '') { presetNameError = 'name must not be empty'; return; }
    if (s.length > 64) { presetNameError = 'name must be <= 64 characters'; return; }
    if (!/^[A-Za-z0-9_-]+$/.test(s)) {
      presetNameError = 'name may only contain ASCII letters, digits, `-` and `_`';
      return;
    }
    // A route names its preset, so two presets of one name are one too
    // many: the server stores the list as sent and does not check it.
    const taken =
      (builtinPresets ?? []).some((p) => p.name === s) ||
      customPresets.some((p, i) => p.name === s && i !== presetEditing);
    if (taken) { presetNameError = `a preset named ${s} already exists`; return; }
    presetNameError = null;
  }
  function checkPresetHeaders() {
    presetHeadersError = validateHeadersMapText(presetHeaders);
  }

  function headersToText(headers: Record<string, string>): string {
    return Object.entries(headers).map(([k, v]) => `${k}=${v}`).join('\n');
  }

  function textToHeaders(text: string): Record<string, string> {
    const headers: Record<string, string> = {};
    for (const line of text.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf('=');
      if (idx < 1) continue;
      headers[trimmed.slice(0, idx).trim()] = trimmed.slice(idx + 1).trim();
    }
    return headers;
  }

  function openPresetCreate() {
    presetEditing = null;
    presetName = '';
    presetHeaders = '';
    presetError = '';
    presetNameError = null;
    presetHeadersError = null;
    showPresetForm = true;
  }

  function openPresetEdit(idx: number) {
    const p = customPresets[idx];
    presetEditing = idx;
    presetName = p.name;
    presetHeaders = headersToText(p.headers);
    presetError = '';
    presetNameError = null;
    presetHeadersError = null;
    showPresetForm = true;
  }

  async function savePreset() {
    checkPresetName();
    checkPresetHeaders();
    if (presetNameError || presetHeadersError) return;
    const headers = textToHeaders(presetHeaders);
    if (Object.keys(headers).length === 0) {
      presetError = 'At least one header (Key=Value) is required.';
      return;
    }
    presetSaving = true;
    presetError = '';
    const updated = [...customPresets];
    if (presetEditing !== null) {
      updated[presetEditing] = { name: presetName.trim(), headers };
    } else {
      updated.push({ name: presetName.trim(), headers });
    }
    const res = await api.updateSettings({ custom_security_presets: updated });
    if (res.error) {
      presetError = res.error.message;
      showToast(`Failed to save the preset: ${res.error.message}`, 'error');
    } else {
      customPresets = res.data?.custom_security_presets ?? updated;
      if (res.data) onSaved(res.data);
      showPresetForm = false;
      showToast(presetEditing !== null ? 'Preset updated' : 'Preset created', 'success');
    }
    presetSaving = false;
  }

  async function confirmDeletePreset() {
    if (deletingPresetIdx === null) return;
    const name = customPresets[deletingPresetIdx]?.name;
    const updated = customPresets.filter((_, i) => i !== deletingPresetIdx);
    deletingPresetIdx = null;
    const res = await api.updateSettings({ custom_security_presets: updated });
    if (res.error) {
      showToast(`Failed to delete the preset: ${res.error.message}`, 'error');
      return;
    }
    customPresets = res.data?.custom_security_presets ?? updated;
    if (res.data) onSaved(res.data);
    showToast(`Preset ${name} deleted`, 'success');
  }
</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Security Header Presets</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      <p class="settings-hint">Custom presets appear beside the built-in ones in the route security headers dropdown.</p>

      <div class="settings-table-wrap">
        <table class="settings-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Headers</th>
              <th>Type</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {#if builtinPresets === null}
              <tr>
                <td colspan="4" class="text-muted">The built-in presets could not be read from the server.</td>
              </tr>
            {:else}
              {#each builtinPresets as bp (bp.name)}
                <tr>
                  <td><code>{bp.name}</code></td>
                  <td class="preset-desc" title={describeHeaders(bp.headers)}>{describeHeaders(bp.headers)}</td>
                  <td><span class="badge badge-builtin">builtin</span></td>
                  <td><span class="text-muted">builtin</span></td>
                </tr>
              {/each}
            {/if}
            {#each customPresets as cp, idx (idx)}
              <tr>
                <td><code>{cp.name}</code></td>
                <td class="preset-desc">{Object.keys(cp.headers).length} header{Object.keys(cp.headers).length !== 1 ? 's' : ''}</td>
                <td><span class="badge badge-custom">custom</span></td>
                <td class="settings-actions-cell">
                  {#if $isSuperAdmin}
                    <button class="settings-btn-action settings-btn-edit" onclick={() => openPresetEdit(idx)}>Edit</button>
                    <button class="settings-btn-action settings-btn-delete" onclick={() => deletingPresetIdx = idx}>Delete</button>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if $isSuperAdmin}
        <div class="settings-dialog-actions">
          <button class="btn btn-primary" onclick={openPresetCreate}>Add Preset</button>
        </div>
      {/if}
    </div>
  {/if}
</section>

<!-- Preset form modal -->
{#if showPresetForm}
  <div class="settings-overlay" onclick={(e) => { if (e.target === e.currentTarget) showPresetForm = false; }} onkeydown={(e) => { if (e.key === 'Escape') showPresetForm = false; }} role="dialog" aria-modal="true" tabindex="-1">
    <div class="settings-dialog" role="document">
      <h3>{presetEditing !== null ? 'Edit' : 'Add'} Security Header Preset</h3>
      <div class="settings-form-row">
        <label for="preset-name">Preset Name <span class="settings-required">*</span></label>
        <input id="preset-name" type="text" bind:value={presetName} placeholder="e.g. my-api-preset" onblur={checkPresetName} oninput={checkPresetName} />
        {#if presetNameError}<span class="field-error" role="alert">{presetNameError}</span>{/if}
      </div>
      <div class="settings-form-row">
        <label for="preset-headers">Headers (one per line, Key=Value) <span class="settings-required">*</span></label>
        <textarea id="preset-headers" bind:value={presetHeaders} rows="6" placeholder="X-Frame-Options=DENY&#10;X-Content-Type-Options=nosniff&#10;Referrer-Policy=no-referrer" onblur={checkPresetHeaders} oninput={checkPresetHeaders}></textarea>
        {#if presetHeadersError}<span class="field-error" role="alert">{presetHeadersError}</span>{/if}
      </div>
      {#if presetError}
        <div class="settings-form-error">{presetError}</div>
      {/if}
      <div class="settings-dialog-actions">
        <button class="btn btn-cancel" onclick={() => showPresetForm = false}>Cancel</button>
        <button class="btn btn-primary" onclick={savePreset} disabled={presetSaving || presetNameError !== null || presetHeadersError !== null}>
          {presetSaving ? 'Saving...' : 'Save'}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- Delete preset confirm -->
{#if deletingPresetIdx !== null}
  <ConfirmDialog
    title="Delete Security Header Preset"
    message="Are you sure you want to delete the preset '{customPresets[deletingPresetIdx]?.name}'?"
    onconfirm={confirmDeletePreset}
    oncancel={() => deletingPresetIdx = null}
  />
{/if}

<style>
  .badge {
    display: inline-block;
    padding: 0.125rem 0.5rem;
    border-radius: 0.25rem;
    font-size: 0.75rem;
    font-weight: 500;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }

  .badge-builtin {
    background: var(--color-bg-input);
    color: var(--color-text);
  }

  .badge-custom {
    background: var(--color-primary-subtle);
    color: var(--color-primary-text);
  }

  .preset-desc {
    font-size: 0.8125rem;
    color: var(--color-text-muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .text-muted {
    color: var(--color-text-muted);
    font-size: var(--text-xs);
    font-style: italic;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.875rem;
  }

  th {
    text-align: left;
    padding: 0.625rem 0.75rem;
    border-bottom: 1px solid var(--color-border);
    color: var(--color-text-muted);
    font-weight: 500;
    font-size: 0.8125rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }

  td {
    padding: 0.625rem 0.75rem;
    border-bottom: 1px solid var(--color-border);
    vertical-align: middle;
  }

  td code {
    font-family: var(--mono);
    font-size: 0.8125rem;
    background: var(--color-bg-input);
    padding: 0.125rem 0.375rem;
    border-radius: 0.25rem;
  }
  .field-error { display: block; color: var(--color-red); font-size: var(--text-xs); margin-top: 0.25rem; }
</style>
