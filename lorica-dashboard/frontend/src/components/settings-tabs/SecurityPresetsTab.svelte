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
  import { SECURITY_PRESET_NAME_MAX_LEN } from '../../lib/name-bounds.generated';
  import { isSuperAdmin } from '../../lib/auth';
  import Icon from '../Icon.svelte';
  import Modal from '../Modal.svelte';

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

  // Blur-time validators. Preset name: ASCII letters/digits/dash/
  // underscore up to the bound the server publishes (a route names
  // its preset by it); header map: same rule as the route-level
  // `response_headers` textarea.
  let presetNameError = $state<string | null>(null);
  let presetHeadersError = $state<string | null>(null);
  function checkPresetName() {
    const s = presetName.trim();
    if (s === '') { presetNameError = 'name must not be empty'; return; }
    if (s.length > SECURITY_PRESET_NAME_MAX_LEN) { presetNameError = `name must be <= ${SECURITY_PRESET_NAME_MAX_LEN} characters`; return; }
    if (!/^[A-Za-z0-9_-]+$/.test(s)) {
      presetNameError = 'name may only contain ASCII letters, digits, `-` and `_`';
      return;
    }
    // A route names its preset, so two presets of one name are one too
    // many: the server stores the list as sent and does not check it.
    // A custom preset already stored under a built-in's name (through
    // the API or an import) overrides that built-in at runtime; editing
    // it under the same name stays possible.
    const keepsStoredName = presetEditing !== null && customPresets[presetEditing]?.name === s;
    const taken =
      (!keepsStoredName && (builtinPresets ?? []).some((p) => p.name === s)) ||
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
    <h2>Security header presets</h2>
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
              <th class="col-actions">Actions</th>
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
                  <td><span class="badge badge-gray">builtin</span></td>
                  <td><span class="text-muted">builtin</span></td>
                </tr>
              {/each}
            {/if}
            {#each customPresets as cp, idx (idx)}
              <tr>
                <td><code>{cp.name}</code></td>
                <td class="preset-desc">{Object.keys(cp.headers).length} header{Object.keys(cp.headers).length !== 1 ? 's' : ''}</td>
                <td><span class="badge badge-blue">custom</span></td>
                <td class="col-actions">
                  <div class="row-actions">
                    {#if $isSuperAdmin}
                      <button class="btn-icon" title="Edit" aria-label="Edit {cp.name}" onclick={() => openPresetEdit(idx)}><Icon name="edit" /></button>
                      <button class="btn-icon btn-icon-danger" title="Delete" aria-label="Delete {cp.name}" onclick={() => deletingPresetIdx = idx}><Icon name="trash" /></button>
                    {/if}
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if $isSuperAdmin}
        <div class="settings-dialog-actions">
          <button class="btn btn-primary" onclick={openPresetCreate}>+ New Preset</button>
        </div>
      {/if}
    </div>
  {/if}
</section>

<!-- Preset form modal -->
{#if showPresetForm}
  <Modal title={`${presetEditing !== null ? 'Edit' : 'New'} Security Header Preset`} onrequestclose={() => (showPresetForm = false)}>
    <div class="settings-form-row">
      <label for="preset-name">Preset name <span class="settings-required">*</span></label>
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
        {presetSaving ? 'Saving...' : presetEditing !== null ? 'Update' : 'Create'}
      </button>
    </div>
  </Modal>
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
  .preset-desc {
    font-size: var(--text-sm);
    color: var(--color-text-muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
