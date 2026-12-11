<script lang="ts">
  // Users & access management (Story 8.3 AC #7). Rendered for every
  // role but the API rejects non-SuperAdmin with 403, so the load
  // error doubles as the access notice; the Settings page only
  // mounts it for SuperAdmin anyway.
  import { onMount } from 'svelte';
  import { api, type UserResponse, type Role, type SettingsFieldBounds } from '../../lib/api';
  import { integerInRange, settingsBound } from '../../lib/validators';
  import { USERNAME_MAX_LEN, USERNAME_MIN_LEN, USERNAME_PATTERN } from '../../lib/name-bounds.generated';
  import SettingsSaveBar from '../settings/SettingsSaveBar.svelte';
  import { settingsReadOnlyReason } from '../../lib/settings-access';
  import ScopeBadge from '../settings/ScopeBadge.svelte';
  import { auth } from '../../lib/auth';
  import { showToast } from '../../lib/toast';
  import { formatDateTime } from '../../lib/format';
  import ConfirmDialog from '../ConfirmDialog.svelte';
  import Icon from '../Icon.svelte';
  import Modal from '../Modal.svelte';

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

  const minLengthBound = $derived(settingsBound(schema, 'password_min_length'));
  // The schema's ceiling on `password_min_length` is
  // `GlobalSettings::PASSWORD_MAX_LENGTH`, the very byte cap
  // `validate_password` holds a password to; null until the schema
  // loads, and then the server's answer is the check.
  const passwordMaxBytes = $derived(minLengthBound.max);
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
  let newMustChangePassword = $state(true);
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
    if (passwordMaxBytes !== null && new TextEncoder().encode(pw).length > passwordMaxBytes) {
      return `Password must not exceed ${passwordMaxBytes} bytes`;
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
      must_change_password: newMustChangePassword,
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
    newMustChangePassword = true;
    createError = '';
    await load();
  }

  // A role change ends the account's sessions at once, so it is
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

</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Users &amp; access</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      <p class="settings-hint">
        Team accounts with role-based access. Super admins manage
        everything including users and settings; operators have full
        control over routes, backends, certificates and protections;
        viewers are read-only with secrets hidden.
      </p>

      {#if loadError}
        <div class="settings-form-error">{loadError}</div>
      {:else if !loaded}
        <p class="loading">Loading users...</p>
      {:else}
        <div class="settings-table-wrap users-table-wrap">
          <table class="settings-table settings-table-wide">
            <thead>
              <tr>
                <th>Username</th>
                <th>Role</th>
                <th>Last login</th>
                <th>Status</th>
                <th class="col-actions">Actions</th>
              </tr>
            </thead>
            <tbody>
              {#each users as user (user.id)}
                <tr class:disabled-row={user.disabled}>
                  <td>
                    {user.username}
                    {#if user.username === ownUsername}<span class="badge badge-blue you-badge">you</span>{/if}
                  </td>
                  <td>
                    <!--
                      Your own role is not changed from here: a super admin
                      demoting themselves is signed out on the spot.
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
                  <td>{formatDateTime(user.last_login_at)}</td>
                  <td>
                    <span class="badge {user.disabled ? 'badge-gray' : 'badge-green'}">
                      {user.disabled ? 'Disabled' : 'Active'}
                    </span>
                  </td>
                  <td class="col-actions">
                    <div class="row-actions">
                      <button class="btn-icon" title="Reset password" aria-label="Reset the password of {user.username}" onclick={() => { resetTarget = user; resetPassword = ''; resetError = ''; }}>
                        <Icon name="key" />
                      </button>
                      <!-- Disabling yourself signs you out at once, with no confirmation: like Delete, not offered on your own row. -->
                      {#if user.username !== ownUsername}
                        <button
                          class="btn-icon btn-icon-power"
                          class:off={user.disabled}
                          title={user.disabled ? 'Enable' : 'Disable'}
                          aria-label="{user.disabled ? 'Enable' : 'Disable'} {user.username}"
                          onclick={() => toggleDisabled(user)}
                        >
                          <Icon name="power" />
                        </button>
                        <button class="btn-icon btn-icon-danger" title="Delete" aria-label="Delete {user.username}" onclick={() => (deleteTarget = user)}>
                          <Icon name="trash" />
                        </button>
                      {/if}
                    </div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>

        {#if creating}
          <form class="create-form" onsubmit={submitCreate}>
            <h3>New User</h3>
            <div class="settings-form-row">
              <label for="new-user-name">Username</label>
              <input
                id="new-user-name"
                type="text"
                bind:value={newUsername}
                required
                minlength={USERNAME_MIN_LEN}
                maxlength={USERNAME_MAX_LEN}
                pattern={USERNAME_PATTERN}
                autocomplete="off"
                placeholder="jdoe"
              />
              <span class="hint">{USERNAME_MIN_LEN}-{USERNAME_MAX_LEN} chars, lowercase letters, digits, '.', '_' or '-'.</span>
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
            <div class="settings-form-row">
              <label class="settings-toggle" for="new-user-must-change">
                <input id="new-user-must-change" type="checkbox" bind:checked={newMustChangePassword} />
                Require a password change at first sign-in
              </label>
              <span class="hint">
                You know the password you set here. Leave this on unless the
                password is already the account's own.
              </span>
            </div>
            {#if createError}
              <div class="settings-form-error">{createError}</div>
            {/if}
            <div class="settings-dialog-actions">
              <button type="button" class="btn btn-cancel" onclick={() => { creating = false; createError = ''; }}>
                Cancel
              </button>
              <button type="submit" class="btn btn-primary" disabled={submitting}>
                {submitting ? 'Creating...' : 'Create'}
              </button>
            </div>
          </form>
        {:else}
          <button class="btn btn-primary" onclick={() => (creating = true)}>+ New User</button>
        {/if}
      {/if}

      {#if settingsForm}
        <h3 class="settings-subheading">Password policy</h3>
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
            <label class="settings-toggle" for="password-complexity">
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
  <Modal title={`Reset password for ${resetTarget.username}`} onrequestclose={() => (resetTarget = null)}>
    <form onsubmit={submitReset}>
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
      <div class="settings-dialog-actions">
        <button type="button" class="btn btn-cancel" onclick={() => (resetTarget = null)}>Cancel</button>
        <button type="submit" class="btn btn-primary">Reset password</button>
      </div>
    </form>
  </Modal>
{/if}

{#if pendingRole !== null}
  <ConfirmDialog
    title="Change User Role"
    message={`${pendingRole.user.username} becomes ${roleLabels[pendingRole.role]} (was ${roleLabels[pendingRole.user.role]}). Their sessions end now; they sign in again with the new role.`}
    confirmLabel="Change role"
    confirmStyle="primary"
    onconfirm={confirmRoleChange}
    oncancel={cancelRoleChange}
  />
{/if}

{#if deleteTarget !== null}
  <ConfirmDialog
    title="Delete User"
    message={`${deleteTarget.username} is removed permanently and every active session of this user is logged out. This cannot be undone.`}
    confirmLabel="Delete"
    onconfirm={confirmDelete}
    oncancel={() => (deleteTarget = null)}
  />
{/if}

<style>
  .users-table-wrap {
    margin-bottom: 1rem;
  }

  .disabled-row td {
    opacity: 0.6;
  }

  .you-badge {
    margin-left: 0.375rem;
    font-size: var(--text-xs);
  }

  .create-form {
    margin-top: 0.5rem;
    padding-top: 0.75rem;
    border-top: 1px solid var(--color-border);
  }

</style>
