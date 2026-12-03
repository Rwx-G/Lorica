<script module lang="ts">
  import type { EntityDiff, ImportDiffResponse } from '../../lib/api';

  /** One table of an import preview, as the preview lists it. */
  export interface DiffSection {
    key: string;
    label: string;
    diff: EntityDiff;
  }

  function isEntityDiff(value: unknown): value is EntityDiff {
    if (typeof value !== 'object' || value === null) return false;
    const fields = value as Record<string, unknown>;
    return ['added', 'modified', 'removed'].every((name) => Array.isArray(fields[name]));
  }

  function hasEntityChanges(diff: EntityDiff): boolean {
    return diff.added.length > 0 || diff.modified.length > 0 || diff.removed.length > 0;
  }

  /**
   * Every table the preview answered with a change, in its order. Read
   * from the answer rather than listed here: a table the server's diff
   * gains (streams did, in 1.11.0) is previewed and applicable from the
   * day it ships, instead of reading as "no changes".
   *
   * Exported for the test beside this file and for no other reason.
   */
  export function changedDiffSections(diff: ImportDiffResponse): DiffSection[] {
    return Object.entries(diff)
      .filter((entry): entry is [string, EntityDiff] => isEntityDiff(entry[1]))
      .filter(([, entity]) => hasEntityChanges(entity))
      .map(([key, entity]) => ({
        key,
        label: key.charAt(0).toUpperCase() + key.slice(1).replace(/_/g, ' '),
        diff: entity,
      }));
  }

  /** Whether applying the previewed import would change anything. */
  export function diffHasChanges(diff: ImportDiffResponse): boolean {
    return changedDiffSections(diff).length > 0 || diff.global_settings.changes.length > 0;
  }
</script>

<script lang="ts">
  import { api } from '../../lib/api';
  import { showToast } from '../../lib/toast';
  import { canWriteRole, isSuperAdmin } from '../../lib/auth';

  interface Props {
    expanded: boolean;
    toggleSection: () => void;
    onReload: () => Promise<void>;
  }

  let { expanded, toggleSection, onReload }: Props = $props();

  let exporting = $state(false);
  let exportError = $state('');
  let importFile: File | null = $state(null);
  let importToml = $state('');
  let importError = $state('');
  let importDiff: ImportDiffResponse | null = $state(null);
  let importPreviewing = $state(false);
  let importApplying = $state(false);
  let importWarnings: string[] = $state([]);

  async function handleExport() {
    exporting = true;
    exportError = '';
    const res = await api.exportConfig();
    if (res.error) {
      exportError = res.error.message;
      showToast(`Export failed: ${res.error.message}`, 'error');
    } else if (res.data) {
      const blob = new Blob([res.data], { type: 'application/toml' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'lorica-config.toml';
      a.click();
      URL.revokeObjectURL(url);
    }
    exporting = false;
  }

  async function handleFileSelect(e: Event) {
    const target = e.target as HTMLInputElement;
    const file = target.files?.[0];
    if (!file) return;
    importFile = file;
    importToml = await file.text();
    importDiff = null;
    importError = '';
    importWarnings = [];
  }

  async function previewImport() {
    if (!importToml.trim()) {
      importError = 'No TOML content provided.';
      return;
    }
    importPreviewing = true;
    importError = '';
    importDiff = null;
    const res = await api.importPreview(importToml);
    if (res.error) {
      importError = res.error.message;
      showToast(`Import preview failed: ${res.error.message}`, 'error');
    } else if (res.data) {
      importDiff = res.data;
    }
    importPreviewing = false;
  }

  async function applyImport() {
    importApplying = true;
    importError = '';
    importWarnings = [];
    const res = await api.importConfig(importToml);
    if (res.error) {
      importError = res.error.message;
      showToast(`Import failed: ${res.error.message}`, 'error');
    } else {
      showToast('Configuration imported.', 'success');
      importWarnings = res.data?.warnings ?? [];
      importDiff = null;
      importToml = '';
      importFile = null;
      await onReload();
    }
    importApplying = false;
  }

  function cancelImport() {
    importDiff = null;
    importError = '';
    importToml = '';
    importFile = null;
  }

</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Configuration export / import</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      <div class="export-import-grid">
        <!-- Export -->
        <div class="settings-form-card">
          <h3>Export</h3>
          <p class="settings-hint">Download the full configuration as a TOML file.</p>
          {#if exportError}
            <div class="settings-form-error">{exportError}</div>
          {/if}
          <!--
            `follower_local_request` names `/api/v1/config/export`: a
            follower can hand out its own configuration snapshot, which
            is exactly what an operator diagnosing drift wants. Import
            stays on `isSuperAdmin` because the apply is refused there;
            offering a preview that cannot be applied is a dead end.
          -->
          {#if $canWriteRole}
            <div class="actions-center">
              <button class="btn btn-primary" onclick={handleExport} disabled={exporting}>
                {exporting ? 'Exporting...' : 'Download TOML'}
              </button>
            </div>
          {/if}
        </div>

        <!-- Import -->
        <div class="settings-form-card">
          <h3>Import</h3>
          <p class="settings-hint">Upload a TOML file to preview and apply changes.</p>
          {#if $isSuperAdmin && !importDiff}
            <div class="actions-center">
              <!-- Visually hidden, not display:none, so Tab reaches it and the label shows its focus. -->
              <label class="file-input-label">
                <input type="file" class="sr-only" accept=".toml,text/plain" onchange={handleFileSelect} />
                {importFile ? importFile.name : 'Choose TOML file...'}
              </label>
            </div>
            {#if importToml}
              <p class="file-info">File loaded: {importFile?.name} ({importToml.length} bytes)</p>
            {/if}
            {#if importError}
              <div class="settings-form-error">{importError}</div>
            {/if}
            {#if importWarnings.length > 0}
              <div class="import-warnings" role="alert">
                <h4>The import changed the following on its own:</h4>
                <ul>
                  {#each importWarnings as warning, i (i)}
                    <li>{warning}</li>
                  {/each}
                </ul>
              </div>
            {/if}
            <div class="actions-center">
              <button class="btn btn-primary" onclick={previewImport} disabled={!importToml || importPreviewing}>
                {importPreviewing ? 'Analyzing...' : 'Preview Changes'}
              </button>
            </div>
          {/if}
        </div>
      </div>

      <!-- Diff preview -->
      {#if importDiff}
        <div class="diff-preview">
          <h3>Import Preview</h3>
          {#if !diffHasChanges(importDiff)}
            <p class="settings-empty-text">No changes detected - the imported configuration is identical to the current one.</p>
          {:else}
            {#each changedDiffSections(importDiff) as sec (sec.key)}
              <div class="diff-section">
                <h4>{sec.label}</h4>
                {#if sec.diff.added.length > 0}
                  <ul class="diff-list diff-added">
                    {#each sec.diff.added as item, i (i)}
                      <li>+ {item}</li>
                    {/each}
                  </ul>
                {/if}
                {#if sec.diff.modified.length > 0}
                  <ul class="diff-list diff-modified">
                    {#each sec.diff.modified as item, i (i)}
                      <li>~ {item}</li>
                    {/each}
                  </ul>
                {/if}
                {#if sec.diff.removed.length > 0}
                  <ul class="diff-list diff-removed">
                    {#each sec.diff.removed as item, i (i)}
                      <li>- {item}</li>
                    {/each}
                  </ul>
                {/if}
              </div>
            {/each}
            {#if importDiff.global_settings.changes.length > 0}
              <div class="diff-section">
                <h4>Global Settings</h4>
                <ul class="diff-list diff-modified">
                  {#each importDiff.global_settings.changes as ch (ch.key)}
                    <li>~ {ch.key}: {ch.old_value} -&gt; {ch.new_value}</li>
                  {/each}
                </ul>
              </div>
            {/if}
          {/if}
          {#if importDiff.warnings && importDiff.warnings.length > 0}
            <div class="import-warnings" role="note" data-testid="import-preview-warnings">
              <h4>The import would also report:</h4>
              <ul>
                {#each importDiff.warnings as warning, i (i)}
                  <li>{warning}</li>
                {/each}
              </ul>
            </div>
          {/if}
          {#if importError}
            <div class="settings-form-error">{importError}</div>
          {/if}
          <div class="diff-actions">
            <button class="btn btn-cancel" onclick={cancelImport}>Cancel</button>
            {#if diffHasChanges(importDiff)}
              <button class="btn btn-primary" onclick={applyImport} disabled={importApplying}>
                {importApplying ? 'Applying...' : 'Apply Import'}
              </button>
            {/if}
          </div>
        </div>
      {/if}
    </div>
  {/if}
</section>

<style>
  .import-warnings {
    background: var(--color-orange-subtle);
    border: 1px solid var(--color-orange);
    border-radius: var(--radius-md);
    color: var(--color-orange-text);
    font-size: 0.8125rem;
    margin: 0.5rem 0;
    padding: 0.75rem 1rem;
  }

  .import-warnings h4 {
    font-size: 0.8125rem;
    margin: 0 0 0.5rem;
  }

  .import-warnings ul {
    margin: 0;
    padding-left: 1.25rem;
  }

  .file-info {
    font-size: 0.8125rem;
    color: var(--color-text-muted);
    margin: 0.5rem 0;
  }

  .export-import-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 1rem;
    margin-bottom: 1rem;
  }

  @media (max-width: 720px) {
    .export-import-grid {
      grid-template-columns: 1fr;
    }
  }

  .diff-preview {
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: 0.75rem;
    padding: 1.25rem;
  }

  .diff-preview h3 {
    margin: 0 0 1rem;
  }

  .diff-section {
    margin-bottom: 1rem;
  }

  .diff-section h4 {
    color: var(--color-text-heading);
    font-size: 0.875rem;
    margin: 0 0 0.5rem;
  }

  .diff-list {
    list-style: none;
    margin: 0;
    padding: 0;
    font-family: var(--mono);
    font-size: 0.8125rem;
  }

  .diff-list li {
    padding: 0.25rem 0.5rem;
    border-radius: 0.25rem;
    margin-bottom: 0.125rem;
  }

  .diff-added li {
    background: var(--color-green-subtle);
    color: var(--color-green-text);
  }

  .diff-modified li {
    background: var(--color-orange-subtle);
    color: var(--color-orange-text);
  }

  .diff-removed li {
    background: var(--color-red-subtle);
    color: var(--color-red-text);
  }

  .diff-actions {
    display: flex;
    justify-content: flex-end;
    gap: 0.75rem;
    margin-top: 1rem;
  }

  :global(.actions-center) {
    display: flex;
    justify-content: center;
    gap: 0.75rem;
    margin-top: 0.75rem;
  }

  .file-input-label {
    display: inline-flex;
    align-items: center;
    padding: 0.5rem 1rem;
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    background: var(--color-bg-input);
    color: var(--color-text-muted);
    font-size: 0.875rem;
    cursor: pointer;
    transition: all 0.15s;
  }
  .file-input-label:focus-within {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
  }
  .file-input-label:hover {
    background: var(--color-bg-hover);
    border-color: var(--color-primary);
    color: var(--color-text);
  }
</style>
