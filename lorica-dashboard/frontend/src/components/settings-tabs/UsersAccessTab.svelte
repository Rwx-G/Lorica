<script lang="ts">
  // Users & access management (Story 8.3 AC #7). Rendered for every
  // role but the API rejects non-SuperAdmin with 403, so the load
  // error doubles as the access notice; the Settings page only
  // mounts it for SuperAdmin anyway.
  import { onMount } from 'svelte';
  import { api, type UserResponse, type Role, type SettingsFieldBounds } from '../../lib/api';
  import { integerInRange, settingsBound } from '../../lib/validators';
  import SettingsSaveBar from '../settings/SettingsSaveBar.svelte';
  import { settingsReadOnlyReason } from '../../lib/settings-access';
  import ScopeBadge from '../settings/ScopeBadge.svelte';
  import { auth } from '../../lib/auth';
  import { showToast } from '../../lib/toast';
  import ConfirmDialog from '../ConfirmDialog.svelte';

  /** The policy the server applies where a password is set. */
  interface PasswordPolicy {
    minLength: number;
    requireComplexity: boolean;
  }

  /** The two global settings this section edits beside the accounts. */
  interface PasswordPolicyForm {
    password_min_length: number;
    password_require_complexity: boolean;
  }

  interface Props {
    expanded: boolean;
    toggleSection: () => void;
    /**
     * The saved policy, which a new password is checked against before
     * it is sent; null while the settings are not loaded, and then the
     * server's answer is the only check.
     */
    passwordPolicy?: PasswordPolicy | null;
    /** The settings form, or null while the settings are not loaded. */
    settingsForm?: PasswordPolicyForm | null;
    schema?: SettingsFieldBounds;
    settingsSaving?: boolean;
    settingsError?: string;
    dirty?: boolean;
    onSave?: () => void | Promise<void>;
  }

  let {
    expanded,
    toggleSection,
    passwordPolicy = null,
    settingsForm = $bindable(null),
    schema = {},
    settingsSaving = false,
    settingsError = '',
    dirty = false,
    onSave = () => {},
  }: Props = $props();

  // The server's ceiling is a fixed 128 bytes (`password_policy.rs`);
  // the floor is the schema's, with a UI fallback before it loads.
  const PASSWORD_MAX_BYTES = 128;
  const minLengthBound = $derived(settingsBound(schema, 'password_min_length', 1, PASSWORD_MAX_BYTES));
  const minLengthErr = $derived(
    settingsForm ? integerInRange(settingsForm.password_min_length, minLengthBound) : null,
  );

  let users: UserResponse[] = $state([]);
  let loadError = $state('');
  let loaded = $state(false);

  let ownUsername = $state('');
  auth.subscribe((a) => {
    ownUsername = a.status === 'authenticated' ? a.username : '';
  });

  // Create dialog state
  let creating = $state(false);
  let newUsername = $state('');
  let newPassword = $state('');
  let newRole: Role = $state('viewer');
  let createError = $state('');
  let submitting = $state(false);

  // Password-reset dialog state
  let resetTarget: UserResponse | null = $state(null);
  let resetPassword = $state('');
  let resetError = $state('');

  // Delete confirmation state
  let deleteTarget: UserResponse | null = $state(null);

  const roleLabels: Record<Role, string> = {
    super_admin: 'Super admin',
    operator: 'Operator',
    viewer: 'Viewer',
  };

  async function load() {
    const res = await api.listUsers();
    if (res.error) {
      loadError = res.error.message;
    } else if (res.data) {
      users = res.data;
      loadError = '';
    }
    loaded = true;
  }

  onMount(load);

  /**
   * The saved policy's verdict on `pw`, the way `validate_password` in
   * `lorica-api/src/password_policy.rs` reads it: a length in
   * characters, a ceiling in bytes, and Unicode letter classes.
   */
  function validatePassword(pw: string): string {
    if (passwordPolicy === null) return '';
    if ([...pw].length < passwordPolicy.minLength) {
      return `Password must be at least ${passwordPolicy.minLength} characters`;
    }
    if (new TextEncoder().encode(pw).length > PASSWORD_MAX_BYTES) {
      return `Password must not exceed ${PASSWORD_MAX_BYTES} bytes`;
    }
    if (
      passwordPolicy.requireComplexity &&
      !(/\p{Lu}/u.test(pw) && /\p{Ll}/u.test(pw) && /[0-9]/.test(pw) && /[^\p{L}\p{N}]/u.test(pw))
    ) {
      return 'Password must contain an uppercase letter, a lowercase letter, a digit, and a symbol';
    }
    return '';
  }

  const passwordRule = $derived(
    passwordPolicy === null
      ? 'The password policy could not be read; the server checks the password.'
      : `At least ${passwordPolicy.minLength} characters${passwordPolicy.requireComplexity ? ', with an uppercase and a lowercase letter, a digit and a symbol' : ''}.`,
  );

  async function submitCreate(e: Event) {
    e.preventDefault();
    createError = validatePassword(newPassword);
    if (createError) return;
    submitting = true;
    const res = await api.createUser({
      username: newUsername,
      password: newPassword,
      role: newRole,
    });
    submitting = false;
    if (res.error) {
      createError = res.error.message;
      return;
    }
    showToast(`User ${newUsername} created`);
    creating = false;
    newUsername = '';
    newPassword = '';
    newRole = 'viewer';
    createError = '';
    await load();
  }

  // A role change takes effect on the account's next request, so it is
  // confirmed first; until it is, the select shows the stored role.
  let pendingRole: { user: UserResponse; role: Role; select: HTMLSelectElement } | null = $state(null);

  function requestRoleChange(user: UserResponse, e: Event) {
    const select = e.currentTarget as HTMLSelectElement;
    pendingRole = { user, role: select.value as Role, select };
  }

  function cancelRoleChange() {
    if (pendingRole) pendingRole.select.value = pendingRole.user.role;
    pendingRole = null;
  }

  async function confirmRoleChange() {
    if (pendingRole === null) return;
    const { user, role, select } = pendingRole;
    pendingRole = null;
    const res = await api.updateUser(user.id, { role });
    if (res.error) {
      showToast(res.error.message, 'error');
      select.value = user.role;
      return;
    }
    showToast(`${user.username} is now ${roleLabels[role]}`);
    await load();
  }

  async function toggleDisabled(user: UserResponse) {
    const res = await api.updateUser(user.id, { disabled: !user.disabled });
    if (res.error) {
      showToast(res.error.message, 'error');
      return;
    }
    showToast(user.disabled ? `${user.username} re-enabled` : `${user.username} disabled`);
    await load();
  }

  async function submitReset(e: Event) {
    e.preventDefault();
    if (resetTarget === null) return;
    resetError = validatePassword(resetPassword);
    if (resetError) return;
    const res = await api.updateUser(resetTarget.id, { password: resetPassword });
    if (res.error) {
      resetError = res.error.message;
      return;
    }
    showToast(`Password reset for ${resetTarget.username}; they must change it on next login`);
    resetTarget = null;
    resetPassword = '';
    resetError = '';
    await load();
  }

  async function confirmDelete() {
    if (deleteTarget === null) return;
    const res = await api.deleteUser(deleteTarget.id);
    if (res.error) {
      showToast(res.error.message, 'error');
    } else {
      showToast(`User ${deleteTarget.username} deleted`);
    }
    deleteTarget = null;
    await load();
  }

  function formatDate(iso: string | null): string {
    if (iso === null) return 'never';
    return new Date(iso).toLocaleString();
  }
</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Users &amp; access</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      <p class="section-hint">
        Team accounts with role-based access. Super admins manage
        everything including users and settings; operators have full
        control over routes, backends, certificates and protections;
        viewers are read-only with secrets hidden.
      </p>

      {#if loadError}
        <div class="settings-form-error">{loadError}</div>
      {:else if !loaded}
        <p class="hint">Loading...</p>
      {:else}
        <div class="users-table-wrap">
          <table class="users-table">
            <thead>
              <tr>
                <th>Username</th>
                <th>Role</th>
                <th>Last login</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {#each users as user (user.id)}
                <tr class:disabled-row={user.disabled}>
                  <td>
                    {user.username}
                    {#if user.username === ownUsername}<span class="you-badge">you</span>{/if}
                  </td>
                  <td>
                    <!--
                      Your own role is not changed from here: a super admin
                      demoting themselves loses this page on the next request.
                    -->
                    <select
                      value={user.role}
                      onchange={(e) => requestRoleChange(user, e)}
                      aria-label={`Role of ${user.username}`}
                      disabled={user.username === ownUsername}
                      title={user.username === ownUsername ? 'You cannot change your own role' : undefined}
                    >
                      <option value="super_admin">Super admin</option>
                      <option value="operator">Operator</option>
                      <option value="viewer">Viewer</option>
                    </select>
                  </td>
                  <td>{formatDate(user.last_login_at)}</td>
                  <td>
                    <span class="status-pill" class:pill-disabled={user.disabled}>
                      {user.disabled ? 'Disabled' : 'Active'}
                    </span>
                  </td>
                  <td class="actions-cell">
                    <button class="btn btn-small" onclick={() => { resetTarget = user; resetPassword = ''; resetError = ''; }}>
                      Reset password
                    </button>
                    <button class="btn btn-small" onclick={() => toggleDisabled(user)}>
                      {user.disabled ? 'Enable' : 'Disable'}
                    </button>
                    {#if user.username !== ownUsername}
                      <button class="btn btn-small btn-danger" onclick={() => (deleteTarget = user)}>
                        Delete
                      </button>
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>

        {#if creating}
          <form class="create-form" onsubmit={submitCreate}>
            <h3>New user</h3>
            <div class="settings-form-row">
              <label for="new-user-name">Username</label>
              <input
                id="new-user-name"
                type="text"
                bind:value={newUsername}
                required
                minlength="3"
                maxlength="32"
                pattern="[a-z0-9][a-z0-9._\-]*"
                autocomplete="off"
                placeholder="jdoe"
              />
              <span class="hint">3-32 chars, lowercase letters, digits, '.', '_' or '-'.</span>
            </div>
            <div class="settings-form-row">
              <label for="new-user-pass">Initial password</label>
              <input
                id="new-user-pass"
                type="password"
                bind:value={newPassword}
                required
                minlength={passwordPolicy?.minLength}
                autocomplete="new-password"
              />
              <span class="hint">{passwordRule}</span>
            </div>
            <div class="settings-form-row">
              <label for="new-user-role">Role</label>
              <select id="new-user-role" bind:value={newRole}>
                <option value="viewer">Viewer</option>
                <option value="operator">Operator</option>
                <option value="super_admin">Super admin</option>
              </select>
            </div>
            {#if createError}
              <div class="settings-form-error">{createError}</div>
            {/if}
            <div class="form-actions">
              <button type="submit" class="btn btn-primary" disabled={submitting}>
                {submitting ? 'Creating...' : 'Create user'}
              </button>
              <button type="button" class="btn" onclick={() => { creating = false; createError = ''; }}>
                Cancel
              </button>
            </div>
          </form>
        {:else}
          <button class="btn btn-primary" onclick={() => (creating = true)}>Add user</button>
        {/if}
      {/if}

      {#if settingsForm}
        <h3 class="policy-title">Password policy</h3>
        <p class="hint">
          Applied wherever a password is set: a new account, a reset and a
          password change. Existing passwords keep working until they are next
          changed.
        </p>
        {#if $settingsReadOnlyReason}
          <p class="settings-readonly-note" role="note">{$settingsReadOnlyReason}</p>
        {/if}
        <fieldset class="settings-form-fieldset" disabled={$settingsReadOnlyReason !== null}>
          <legend class="sr-only">Password policy</legend>
        <div class="settings-form-row">
          <div class="settings-field-head">
            <label for="password-min-length">Minimum length (characters)</label>
            <ScopeBadge field="password_min_length" />
          </div>
          <input
            id="password-min-length"
            type="number"
            bind:value={settingsForm.password_min_length}
            min={minLengthBound.min}
            max={minLengthBound.max}
          />
          {#if minLengthErr}<span class="field-error" role="alert">{minLengthErr}</span>{/if}
        </div>
        <div class="settings-form-row">
          <div class="settings-field-head">
            <label class="policy-toggle" for="password-complexity">
              <input id="password-complexity" type="checkbox" bind:checked={settingsForm.password_require_complexity} />
              Require an uppercase and a lowercase letter, a digit and a symbol
            </label>
            <ScopeBadge field="password_require_complexity" />
          </div>
        </div>
        </fieldset>
        <SettingsSaveBar saving={settingsSaving} error={settingsError} {dirty} blocked={minLengthErr !== null} {onSave} />
      {/if}
    </div>
  {/if}
</section>

{#if resetTarget !== null}
  <div class="overlay">
    <form class="dialog reset-dialog" onsubmit={submitReset}>
      <h3>Reset password for {resetTarget.username}</h3>
      <p class="hint">
        They will be forced to choose a new password on their next
        login, and every active session of theirs is logged out now.
      </p>
      <div class="settings-form-row">
        <label for="reset-pass">Temporary password</label>
        <input
          id="reset-pass"
          type="password"
          bind:value={resetPassword}
          required
          minlength={passwordPolicy?.minLength}
          autocomplete="new-password"
        />
        <span class="hint">{passwordRule}</span>
      </div>
      {#if resetError}
        <div class="settings-form-error">{resetError}</div>
      {/if}
      <div class="form-actions">
        <button type="submit" class="btn btn-primary">Reset password</button>
        <button type="button" class="btn" onclick={() => (resetTarget = null)}>Cancel</button>
      </div>
    </form>
  </div>
{/if}

{#if pendingRole !== null}
  <ConfirmDialog
    title={`Change the role of ${pendingRole.user.username}?`}
    message={`${pendingRole.user.username} becomes ${roleLabels[pendingRole.role]} (was ${roleLabels[pendingRole.user.role]}). The change applies to their next request.`}
    confirmLabel="Change role"
    confirmStyle="primary"
    onconfirm={confirmRoleChange}
    oncancel={cancelRoleChange}
  />
{/if}

{#if deleteTarget !== null}
  <ConfirmDialog
    title={`Delete user ${deleteTarget.username}?`}
    message="The account is removed permanently and every active session of this user is logged out. This cannot be undone."
    confirmLabel="Delete user"
    onconfirm={confirmDelete}
    oncancel={() => (deleteTarget = null)}
  />
{/if}

<style>
  .users-table-wrap {
    overflow-x: auto;
    margin-bottom: 1rem;
  }

  .users-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.875rem;
  }

  .users-table th,
  .users-table td {
    text-align: left;
    padding: 0.5rem 0.75rem;
    border-bottom: 1px solid var(--color-border);
  }

  .users-table th {
    color: var(--color-text-muted);
    font-weight: 500;
  }

  .disabled-row td {
    opacity: 0.6;
  }

  .you-badge {
    margin-left: 0.375rem;
    font-size: 0.6875rem;
    padding: 0.0625rem 0.375rem;
    border-radius: 999px;
    background: var(--color-primary);
    color: var(--color-text-on-solid);
  }

  .status-pill {
    font-size: 0.75rem;
    padding: 0.125rem 0.5rem;
    border-radius: 999px;
    background: var(--color-success, #16a34a);
    color: #fff;
  }

  .pill-disabled {
    background: var(--color-text-muted);
  }

  .actions-cell {
    white-space: nowrap;
  }

  .actions-cell .btn {
    margin-right: 0.375rem;
  }

  .btn-small {
    font-size: 0.75rem;
    padding: 0.25rem 0.5rem;
  }

  .policy-title {
    margin: var(--space-4) 0 var(--space-2);
    font-size: var(--text-md);
    color: var(--color-text-heading);
    border-top: 1px solid var(--color-border);
    padding-top: var(--space-4);
  }

  .policy-toggle {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    font-size: var(--text-sm);
  }

  .create-form {
    margin-top: 0.5rem;
    padding-top: 0.75rem;
    border-top: 1px solid var(--color-border);
  }

  .form-actions {
    display: flex;
    gap: 0.5rem;
    margin-top: 0.75rem;
  }

  .overlay {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.5);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 100;
  }

  .reset-dialog {
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: 0.75rem;
    padding: 1.5rem;
    width: 100%;
    max-width: 420px;
  }
</style>
