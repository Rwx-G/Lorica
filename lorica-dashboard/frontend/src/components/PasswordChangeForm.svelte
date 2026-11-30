<script lang="ts">
  import { onMount } from 'svelte';

  import { api, type PasswordPolicy } from '../lib/api';
  import { describePasswordPolicy, passwordPolicyError } from '../lib/password-policy';

  interface Props {
    /** Called once the server accepted the new password. */
    onchanged: () => void | Promise<void>;
    /** Shown as a Cancel button when set. */
    oncancel?: () => void;
    /** Prefix for the input ids, so two forms never share one. */
    idPrefix?: string;
  }

  let { onchanged, oncancel, idPrefix = 'pw' }: Props = $props();

  let currentPassword = $state('');
  let newPassword = $state('');
  let confirmPassword = $state('');
  let error = $state('');
  let loading = $state(false);
  let showCurrent = $state(false);
  let showNew = $state(false);
  let showConfirm = $state(false);
  /**
   * The policy the server enforces, from `/auth/me`. `null` until read:
   * the form still submits, and the server's refusal is shown.
   */
  let policy = $state<PasswordPolicy | null>(null);

  onMount(async () => {
    const me = await api.getMe();
    if (me.data) policy = me.data.password_policy;
  });

  async function handleSubmit(e: Event) {
    e.preventDefault();
    error = '';

    if (newPassword !== confirmPassword) {
      error = 'Passwords do not match';
      return;
    }
    const refused = policy ? passwordPolicyError(newPassword, policy) : null;
    if (refused) {
      error = refused;
      return;
    }

    loading = true;
    const res = await api.changePassword(currentPassword, newPassword);
    loading = false;
    if (res.error) {
      error = res.error.message;
      return;
    }
    currentPassword = '';
    newPassword = '';
    confirmPassword = '';
    await onchanged();
  }
</script>

<form onsubmit={handleSubmit}>
  <div class="field">
    <label for="{idPrefix}-current">Current password</label>
    <div class="input-with-toggle">
      <input
        id="{idPrefix}-current"
        type={showCurrent ? 'text' : 'password'}
        bind:value={currentPassword}
        required
        autocomplete="current-password"
      />
      <button type="button" class="toggle-pw" onclick={() => (showCurrent = !showCurrent)} aria-label={showCurrent ? 'Hide password' : 'Show password'}>
        <!-- eslint-disable-next-line svelte/no-at-html-tags -->
        {#if showCurrent}{@html eyeOffIcon}{:else}{@html eyeIcon}{/if}
      </button>
    </div>
  </div>

  <div class="field">
    <label for="{idPrefix}-new">New password</label>
    <div class="input-with-toggle">
      <input
        id="{idPrefix}-new"
        type={showNew ? 'text' : 'password'}
        bind:value={newPassword}
        required
        autocomplete="new-password"
        minlength={policy?.min_length}
      />
      <button type="button" class="toggle-pw" onclick={() => (showNew = !showNew)} aria-label={showNew ? 'Hide password' : 'Show password'}>
        <!-- eslint-disable-next-line svelte/no-at-html-tags -->
        {#if showNew}{@html eyeOffIcon}{:else}{@html eyeIcon}{/if}
      </button>
    </div>
    {#if policy}
      <p class="hint">{describePasswordPolicy(policy)}</p>
    {/if}
  </div>

  <div class="field">
    <label for="{idPrefix}-confirm">Confirm new password</label>
    <div class="input-with-toggle">
      <input
        id="{idPrefix}-confirm"
        type={showConfirm ? 'text' : 'password'}
        bind:value={confirmPassword}
        required
        autocomplete="new-password"
      />
      <button type="button" class="toggle-pw" onclick={() => (showConfirm = !showConfirm)} aria-label={showConfirm ? 'Hide password' : 'Show password'}>
        <!-- eslint-disable-next-line svelte/no-at-html-tags -->
        {#if showConfirm}{@html eyeOffIcon}{:else}{@html eyeIcon}{/if}
      </button>
    </div>
  </div>

  {#if error}
    <div class="error-msg" role="alert">{error}</div>
  {/if}

  <div class="actions">
    {#if oncancel}
      <button type="button" class="btn btn-cancel" onclick={oncancel}>Cancel</button>
    {/if}
    <button type="submit" class="btn btn-primary" class:btn-full={!oncancel} disabled={loading}>
      {loading ? 'Updating...' : 'Update password'}
    </button>
  </div>
</form>

<style>
  .field {
    margin-bottom: 1rem;
  }

  .field label {
    display: block;
    font-size: 0.875rem;
    font-weight: 500;
    margin-bottom: 0.375rem;
    color: var(--color-text);
  }

  .hint {
    margin: 0.375rem 0 0;
    font-size: 0.8rem;
    color: var(--color-text-muted);
  }

  .error-msg {
    color: var(--color-error);
    font-size: 0.875rem;
    margin-bottom: 1rem;
    text-align: center;
  }

  .input-with-toggle {
    position: relative;
  }

  .input-with-toggle input {
    width: 100%;
    padding: 0.5rem 2.25rem 0.5rem 0.75rem;
    background: var(--color-bg-input);
    border: 1px solid var(--color-border);
    border-radius: 0.375rem;
    color: var(--color-text);
    outline: none;
    transition: border-color 0.15s;
  }

  .input-with-toggle input:focus {
    border-color: var(--color-primary);
  }

  .toggle-pw {
    position: absolute;
    right: 0.5rem;
    top: 50%;
    transform: translateY(-50%);
    background: none;
    border: none;
    color: var(--color-text-muted);
    cursor: pointer;
    padding: 0.125rem;
    display: flex;
    align-items: center;
  }

  .toggle-pw:hover {
    color: var(--color-text);
  }

  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 0.5rem;
    margin-top: 0.5rem;
  }

  .btn-full {
    width: 100%;
    padding: 0.625rem;
  }
</style>

<script lang="ts" module>
  const eyeIcon = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
  const eyeOffIcon = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';
</script>
