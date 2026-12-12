<script lang="ts">
  import { api, type UserPreferenceResponse } from '../../lib/api';
  import ConfirmDialog from '../ConfirmDialog.svelte';
  import { canWrite } from '../../lib/auth';
  import { operatorReadOnlyReason } from '../../lib/settings-access';
  import { showToast } from '../../lib/toast';
  import { THEME_PREFERENCE_KEY } from '../../lib/theme';
  import Icon from '../Icon.svelte';

  interface Props {
    preferences: UserPreferenceResponse[];
    /** Why the preferences could not be read, or ''; shown instead of an empty list. */
    loadError?: string;
    expanded: boolean;
    toggleSection: () => void;
    onReload: () => Promise<void>;
  }

  let {
    preferences,
    loadError = '',
    expanded,
    toggleSection,
    onReload,
  }: Props = $props();

  const HELPER_KEY = 'lorica_helper_dismissed';
  const SS_PREF_KEY = 'lorica_self_signed_pref';

  // Browser storage may be refused (a private window, a blocked site):
  // the toggles then work for the visit and are not remembered.
  function stored(key: string): string | null {
    try {
      return localStorage.getItem(key);
    } catch {
      return null;
    }
  }

  function remember(key: string, value: string | null): void {
    try {
      if (value === null) localStorage.removeItem(key);
      else localStorage.setItem(key, value);
    } catch {
      // Not remembered; the choice still holds for this visit.
    }
  }

  let helperGuideVisible = $state(stored(HELPER_KEY) !== 'true');
  let selfSignedPrefValue = $state<string | null>(stored(SS_PREF_KEY));
  let deletingPref: UserPreferenceResponse | null = $state(null);

  function toggleHelperGuide() {
    helperGuideVisible = !helperGuideVisible;
    remember(HELPER_KEY, helperGuideVisible ? null : 'true');
  }

  function setSelfSignedPref(value: 'never' | 'always' | 'once') {
    remember(SS_PREF_KEY, value);
    selfSignedPrefValue = value;
  }

  async function changePrefValue(pref: UserPreferenceResponse, newVal: string) {
    const res = await api.updatePreference(pref.id, newVal);
    if (res.error) {
      showToast(`Failed to update ${pref.preference_key}: ${res.error.message}`, 'error');
    } else {
      showToast(`Preference ${pref.preference_key} updated`, 'success');
    }
    // Reloaded either way: a refused change must show the stored value
    // again, not the one the select was moved to.
    await onReload();
  }

  async function confirmDeletePref() {
    if (!deletingPref) return;
    const target = deletingPref;
    deletingPref = null;
    const res = await api.deletePreference(target.id);
    if (res.error) {
      showToast(`Failed to delete ${target.preference_key}: ${res.error.message}`, 'error');
      return;
    }
    showToast(`Preference ${target.preference_key} deleted`, 'success');
    await onReload();
  }
</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Preference memory</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      <p class="settings-hint">Stored decisions for prompts and UI preferences. The first two are kept in this browser only; the table lists the ones stored on the server.</p>
      {#if $operatorReadOnlyReason}
        <p class="settings-readonly-note" role="note">The stored preferences below are read-only. {$operatorReadOnlyReason}</p>
      {/if}

      <div class="pref-row">
        <div class="pref-info">
          <code>getting_started_guide</code>
          <span class="pref-hint">Show the getting started guide on the Overview page. Stored in this browser only.</span>
        </div>
        <label class="toggle-label">
          <span>{helperGuideVisible ? 'Visible' : 'Hidden'}</span>
          <button class="toggle" class:on={helperGuideVisible} onclick={toggleHelperGuide} aria-label="Show the getting started guide" aria-pressed={helperGuideVisible}>
            <span class="toggle-knob"></span>
          </button>
        </label>
      </div>

      <div class="pref-row">
        <div class="pref-info">
          <code>self_signed_cert</code>
          <span class="pref-hint">Self-signed certificate generation prompt preference. Stored in this browser only.</span>
        </div>
        <div class="toggle-triple" role="group" aria-label="Self-signed certificate prompt">
          <button class:active={selfSignedPrefValue === 'never'} aria-pressed={selfSignedPrefValue === 'never'} onclick={() => setSelfSignedPref('never')}>Never</button>
          <button class:active={selfSignedPrefValue === 'once' || !selfSignedPrefValue} aria-pressed={selfSignedPrefValue === 'once' || !selfSignedPrefValue} onclick={() => setSelfSignedPref('once')}>Ask</button>
          <button class:active={selfSignedPrefValue === 'always'} aria-pressed={selfSignedPrefValue === 'always'} onclick={() => setSelfSignedPref('always')}>Always</button>
        </div>
      </div>

      {#if loadError}
        <div class="settings-form-error" role="alert">The stored preferences could not be loaded: {loadError}</div>
      {:else if preferences.length === 0}
        <p class="settings-empty-text">No other stored preferences.</p>
      {:else}
        <div class="settings-table-wrap">
          <table class="settings-table settings-table-wide">
            <thead>
              <tr>
                <th>Key</th>
                <th>Value</th>
                <th class="col-actions">Actions</th>
              </tr>
            </thead>
            <tbody>
              {#each preferences as pref (pref.preference_key)}
                <tr>
                  <td><code>{pref.preference_key}</code></td>
                  <td>
                    <select
                      value={pref.value}
                      disabled={!$canWrite}
                      aria-label={`Value of ${pref.preference_key}`}
                      onchange={(e) => changePrefValue(pref, (e.target as HTMLSelectElement).value)}
                    >
                      {#if pref.preference_key === THEME_PREFERENCE_KEY}
                        <!-- The theme reuses the prompt vocabulary (lib/theme.ts). -->
                        <option value="always">Light</option>
                        <option value="never">Dark</option>
                      {:else}
                        <option value="never">never</option>
                        <option value="always">always</option>
                        <option value="once">once</option>
                      {/if}
                    </select>
                  </td>
                  <td class="col-actions">
                    <div class="row-actions">
                      {#if $canWrite}
                        <button class="btn-icon btn-icon-danger" title="Delete" aria-label="Delete {pref.preference_key}" onclick={() => deletingPref = pref}><Icon name="trash" /></button>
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
  {/if}
</section>

{#if deletingPref}
  <ConfirmDialog
    title="Delete Preference"
    message="Are you sure you want to delete the preference '{deletingPref.preference_key}'?"
    onconfirm={confirmDeletePref}
    oncancel={() => deletingPref = null}
  />
{/if}

<style>
  td select {
    padding: 0.25rem 0.5rem;
    background: var(--color-bg-input);
    border: 1px solid var(--color-border);
    border-radius: 0.375rem;
    color: var(--color-text);
    font-size: 0.8125rem;
  }

  .pref-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--space-3);
    padding: var(--space-3) var(--space-4);
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    margin-bottom: var(--space-4);
  }

  .pref-info {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .pref-hint {
    font-size: var(--text-sm);
    color: var(--color-text-muted);
  }

  .toggle-label {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    font-size: var(--text-sm);
    color: var(--color-text-muted);
  }

  .toggle {
    position: relative;
    width: 36px;
    min-width: 36px;
    max-width: 36px;
    height: 20px;
    min-height: 20px;
    max-height: 20px;
    border-radius: var(--radius-full);
    border: none;
    background: var(--color-bg-input);
    cursor: pointer;
    transition: background-color var(--transition-fast);
    padding: 0;
    flex-shrink: 0;
  }

  .toggle.on {
    background: var(--color-primary-fill);
  }

  .toggle-knob {
    position: absolute;
    top: 2px;
    left: 2px;
    width: 16px;
    height: 16px;
    border-radius: 50%;
    background: var(--color-text-on-fill);
    transition: transform var(--transition-fast);
  }

  .toggle.on .toggle-knob {
    transform: translateX(16px);
  }

  .toggle-triple {
    display: inline-flex;
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    overflow: hidden;
  }

  .toggle-triple button {
    padding: 0.25rem 0.75rem;
    font-size: var(--text-xs);
    border: none;
    background: var(--color-bg-input);
    color: var(--color-text-muted);
    cursor: pointer;
    transition: background-color var(--transition-fast), color var(--transition-fast);
  }

  .toggle-triple button:not(:last-child) {
    border-right: 1px solid var(--color-border);
  }

  .toggle-triple button.active {
    background: var(--color-primary-fill);
    color: var(--color-text-on-fill);
    font-weight: 600;
  }

  .toggle-triple button:hover:not(.active) {
    background: var(--color-bg-hover);
  }
</style>
