<script lang="ts">
  import {
    api,
    type NotificationConfigResponse,
  } from '../../lib/api';
  import ConfirmDialog from '../ConfirmDialog.svelte';
  import { showToast } from '../../lib/toast';
  import { validateUrl } from '../../lib/validators';
  import { isSuperAdmin, isSuperAdminRole } from '../../lib/auth';
  import {
    ALERT_TYPE_CHOICES,
    ALERT_TYPE_WILDCARD,
    choiceSelected,
    mergeAlertTypes,
    subscribesToAll,
  } from '../../lib/alert-types';
  import Icon from '../Icon.svelte';
  import Modal from '../Modal.svelte';

  let {
    notifications = $bindable([]),
    loadError = '',
    expandedSections = $bindable({}),
    toggleSection,
    onReload,
  }: {
    notifications: NotificationConfigResponse[];
    /** Why the list could not be read, or ''; shown instead of an empty list. */
    loadError?: string;
    expandedSections: Record<string, boolean>;
    toggleSection: (key: string) => void;
    onReload: () => Promise<void>;
  } = $props();

  // Notification form state
  let showNotifForm = $state(false);
  let notifEditing: NotificationConfigResponse | null = $state(null);
  let notifChannel = $state('email');
  let notifEnabled = $state(true);
  let notifConfig = $state('');
  // Email fields
  let notifSmtpHost = $state('');
  let notifSmtpPort = $state(587);
  let notifSmtpEncryption = $state<'starttls' | 'tls' | 'none'>('starttls');
  let notifSmtpUsername = $state('');
  let notifSmtpPassword = $state('');
  let notifFromAddress = $state('');
  let notifToAddress = $state('');
  // Webhook/Slack fields
  let notifUrl = $state('');
  let notifAuthHeader = $state('');
  // Blur-time validators so the operator sees the problem before
  // they click Save. Auth header value = Authorization header raw
  // value (e.g. `Bearer xyz`, `Basic abc==`). Reject CR / LF / NUL
  // so a malformed value can not enable response splitting.
  let notifUrlError = $state<string | null>(null);
  let notifAuthHeaderError = $state<string | null>(null);
  function checkNotifUrl() {
    notifUrlError = validateUrl(notifUrl);
  }
  function checkNotifAuthHeader() {
    const raw = notifAuthHeader;
    if (raw.trim() === '') { notifAuthHeaderError = null; return; }
    if (/[\r\n\0]/.test(raw)) {
      notifAuthHeaderError = 'must not contain CR, LF, or NUL';
      return;
    }
    if (raw.length > 4096) {
      notifAuthHeaderError = 'must be <= 4096 characters';
      return;
    }
    notifAuthHeaderError = null;
  }
  // Alert type checkboxes, keyed by choice label. The stored list is
  // kept so a save preserves the types the checkboxes do not show.
  let notifAlerts = $state<Record<string, boolean>>({});
  let notifStoredAlertTypes = $state<string[]>([]);
  // An empty list is "every alert type" to the dispatcher, so the form
  // offers that as its own choice instead of letting an empty selection
  // read as "none". A channel meant to receive nothing is disabled.
  let notifAllAlerts = $state(true);

  function setAllAlerts(value: boolean) {
    notifAlerts = Object.fromEntries(ALERT_TYPE_CHOICES.map((choice) => [choice.label, value]));
  }
  let notifError = $state('');
  let notifSaving = $state(false);
  let deletingNotif: NotificationConfigResponse | null = $state(null);
  let testingNotif = $state('');

  function openNotifCreate() {
    notifEditing = null;
    notifChannel = 'email';
    notifEnabled = true;
    notifConfig = '';
    notifSmtpHost = '';
    notifSmtpPort = 587;
    notifSmtpEncryption = 'starttls';
    notifSmtpUsername = '';
    notifSmtpPassword = '';
    notifFromAddress = '';
    notifToAddress = '';
    notifUrl = '';
    notifAuthHeader = '';
    notifStoredAlertTypes = [];
    notifAllAlerts = true;
    setAllAlerts(false);
    notifError = '';
    showNotifForm = true;
  }

  function openNotifEdit(nc: NotificationConfigResponse) {
    notifEditing = nc;
    notifChannel = nc.channel;
    notifEnabled = nc.enabled;
    notifConfig = nc.config;

    // Parse config JSON into individual fields
    try {
      const cfg = JSON.parse(nc.config);
      if (nc.channel === 'email') {
        notifSmtpHost = cfg.smtp_host || '';
        notifSmtpPort = cfg.smtp_port || 587;
        // Pre-v1.5.2 configs omit this field : default to starttls
        // so the drawer reflects the real transport behaviour.
        notifSmtpEncryption = (cfg.smtp_encryption === 'tls' || cfg.smtp_encryption === 'none')
          ? cfg.smtp_encryption
          : 'starttls';
        notifSmtpUsername = cfg.smtp_username || '';
        notifSmtpPassword = ''; // masked, don't populate
        notifFromAddress = cfg.from_address || '';
        notifToAddress = cfg.to_address || '';
        notifUrl = '';
        notifAuthHeader = '';
      } else {
        // Server scrubs `url` + `auth_header` to "********" on read
        // (audit M-1) ; never paint the mask into the form, mirror
        // the smtp_password convention. Operator types a new value
        // or leaves empty + we send "********" on save to preserve.
        notifUrl = '';
        notifAuthHeader = '';
        notifSmtpHost = '';
        notifSmtpPort = 587;
        notifSmtpEncryption = 'starttls';
        notifSmtpUsername = '';
        notifSmtpPassword = '';
        notifFromAddress = '';
        notifToAddress = '';
      }
    } catch {
      // ignore parse errors, fields stay at defaults
    }

    // Populate alert type checkboxes
    notifStoredAlertTypes = [...(nc.alert_types || [])];
    notifAllAlerts = subscribesToAll(notifStoredAlertTypes);
    notifAlerts = Object.fromEntries(
      ALERT_TYPE_CHOICES.map((choice) => [choice.label, choiceSelected(choice, notifStoredAlertTypes)]),
    );

    notifError = '';
    showNotifForm = true;
  }

  /**
   * The `alert_types` to save, or `null` when the selection is empty.
   * Under "All alert types" a stored list that already means all is
   * kept as it is. Under a selection the wildcard is dropped, or the
   * channel would still receive everything.
   */
  function alertTypesToSave(): string[] | null {
    if (notifAllAlerts) return subscribesToAll(notifStoredAlertTypes) ? notifStoredAlertTypes : [];
    const stored = notifStoredAlertTypes.filter((type) => type !== ALERT_TYPE_WILDCARD);
    const selected = new Set(ALERT_TYPE_CHOICES.filter((choice) => notifAlerts[choice.label]).map((choice) => choice.label));
    const merged = mergeAlertTypes(stored, selected);
    return merged.length === 0 ? null : merged;
  }

  async function saveNotification() {
    notifError = '';
    const alertArr = alertTypesToSave();
    if (alertArr === null) {
      notifError = 'Tick at least one alert type, or choose "All alert types". To receive nothing, untick Enabled.';
      return;
    }
    notifSaving = true;

    // Build config JSON from individual fields
    let configObj: Record<string, unknown>;
    if (notifChannel === 'email') {
      configObj = {
        smtp_host: notifSmtpHost,
        smtp_port: notifSmtpPort,
        smtp_encryption: notifSmtpEncryption,
        from_address: notifFromAddress,
        to_address: notifToAddress,
      };
      if (notifSmtpUsername) configObj.smtp_username = notifSmtpUsername;
      if (notifSmtpPassword) configObj.smtp_password = notifSmtpPassword;
      else if (notifEditing) configObj.smtp_password = '********'; // preserve existing
    } else {
      // Match the smtp_password convention : empty form field on
      // edit means "keep stored secret". The server side accepts
      // the literal "********" sentinel and restores from the DB.
      configObj = { url: notifUrl || (notifEditing ? '********' : '') };
      if (notifChannel === 'webhook') {
        if (notifAuthHeader) configObj.auth_header = notifAuthHeader;
        else if (notifEditing) configObj.auth_header = '********';
      }
    }
    const configStr = JSON.stringify(configObj);

    const body = { channel: notifChannel, enabled: notifEnabled, config: configStr, alert_types: alertArr };

    const editing = notifEditing !== null;
    const res = notifEditing
      ? await api.updateNotification(notifEditing.id, body)
      : await api.createNotification(body);
    notifSaving = false;
    if (res.error) {
      notifError = res.error.message;
      showToast(`Failed to save the notification channel: ${res.error.message}`, 'error');
      return;
    }
    showNotifForm = false;
    showToast(editing ? 'Notification channel updated' : 'Notification channel created', 'success');
    await onReload();
  }

  async function confirmDeleteNotif() {
    if (!deletingNotif) return;
    const target = deletingNotif;
    deletingNotif = null;
    const res = await api.deleteNotification(target.id);
    if (res.error) {
      showToast(`Failed to delete the ${target.channel} channel: ${res.error.message}`, 'error');
      return;
    }
    showToast(`Notification channel ${target.channel} deleted`, 'success');
    await onReload();
  }

  async function handleTestNotif(id: string) {
    testingNotif = id;
    const res = await api.testNotification(id);
    if (res.error) {
      showToast(`Test failed: ${res.error.message}`, 'error');
    } else {
      showToast(`Test notification sent via ${res.data?.channel}`, 'success');
    }
    testingNotif = '';
  }
</script>

<!-- Notification Channels -->
<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expandedSections.notifications} aria-expanded={Boolean(expandedSections.notifications)} onclick={() => toggleSection('notifications')}>
    <h2>Notification channels</h2>
    <span class="settings-chevron" class:expanded={expandedSections.notifications}></span>
  </button>
  {#if expandedSections.notifications}
    <div class="settings-section-body">
      <p class="settings-hint">Stdout logging is always enabled. Configure additional channels below.</p>

      {#if loadError}
        <div class="settings-form-error" role="alert">The notification channels could not be loaded: {loadError}</div>
      {:else if notifications.length === 0}
        <p class="settings-empty-text">No notification channels configured.</p>
      {:else}
        <div class="settings-table-wrap">
          <table class="settings-table">
            <thead>
              <tr>
                <th>Channel</th>
                <th>Alert Types</th>
                <th>Enabled</th>
                <th class="col-actions">Actions</th>
              </tr>
            </thead>
            <tbody>
              {#each notifications as nc (nc.id)}
                <tr>
                  <td class="settings-capitalize">{nc.channel}</td>
                  <td>{subscribesToAll(nc.alert_types) ? 'All' : nc.alert_types.join(', ')}</td>
                  <td>
                    <span class="settings-status-dot" class:enabled={nc.enabled} class:disabled={!nc.enabled}></span>
                    {nc.enabled ? 'Yes' : 'No'}
                  </td>
                  <td class="col-actions">
                    <div class="row-actions">
                      <!-- The probe is served on a follower (`follower_local_request`), so it gates on the role alone. -->
                      {#if $isSuperAdminRole}
                        <button class="btn-icon" title={testingNotif === nc.id ? 'Testing...' : 'Send a test'} aria-label="Test the {nc.channel} channel" onclick={() => handleTestNotif(nc.id)} disabled={testingNotif === nc.id}><Icon name="send" /></button>
                      {/if}
                      {#if $isSuperAdmin}
                        <button class="btn-icon" title="Edit" aria-label="Edit the {nc.channel} channel" onclick={() => openNotifEdit(nc)}><Icon name="edit" /></button>
                        <button class="btn-icon btn-icon-danger" title="Delete" aria-label="Delete the {nc.channel} channel" onclick={() => deletingNotif = nc}><Icon name="trash" /></button>
                      {/if}
                    </div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
      {#if $isSuperAdmin}
        <div class="settings-dialog-actions">
          <button class="btn btn-primary" onclick={openNotifCreate}>+ New Channel</button>
        </div>
      {/if}
    </div>
  {/if}
</section>

<!-- Notification form modal -->
{#if showNotifForm}
  <Modal title={`${notifEditing ? 'Edit' : 'New'} Notification Channel`} onrequestclose={() => (showNotifForm = false)}>
    <div class="settings-form-row">
      <label for="notif-channel">Channel</label>
      <select id="notif-channel" bind:value={notifChannel}>
        <option value="email">Email (SMTP)</option>
        <option value="webhook">Webhook (HTTP)</option>
        <option value="slack">Slack</option>
      </select>
    </div>
    <div class="settings-form-row">
      <label for="notif-enabled">
        <input id="notif-enabled" type="checkbox" bind:checked={notifEnabled} />
        Enabled
      </label>
    </div>

    {#if notifChannel === 'email'}
      <fieldset class="settings-fieldset">
        <legend>SMTP server</legend>
        <div class="settings-form-row">
          <label for="notif-smtp-host">SMTP host <span class="settings-required">*</span></label>
          <input id="notif-smtp-host" type="text" bind:value={notifSmtpHost} placeholder="smtp.example.com" required />
        </div>
        <div class="settings-form-row">
          <label for="notif-smtp-encryption">Encryption</label>
          <select id="notif-smtp-encryption" bind:value={notifSmtpEncryption}>
            <option value="starttls">STARTTLS (port 587)</option>
            <option value="tls">Implicit TLS / SMTPS (port 465)</option>
            <option value="none">None (plaintext, port 25)</option>
          </select>
          <span class="settings-form-hint">
            {#if notifSmtpEncryption === 'none'}
              Plaintext SMTP for LAN relays (Postfix, sendmail, mailhog). Never use over an untrusted network.
            {:else if notifSmtpEncryption === 'tls'}
              Implicit TLS from the start of the connection.
            {:else}
              Start plaintext then upgrade to TLS via STARTTLS.
            {/if}
          </span>
        </div>
        <div class="settings-form-row">
          <label for="notif-smtp-port">SMTP port</label>
          <input id="notif-smtp-port" type="number" bind:value={notifSmtpPort} placeholder="587" min="1" max="65535" />
          <span class="settings-form-hint">Leave at the default for the selected encryption (587 / 465 / 25) unless your relay uses a custom port.</span>
        </div>
        <div class="settings-form-row">
          <label for="notif-smtp-user">Username</label>
          <input id="notif-smtp-user" type="text" bind:value={notifSmtpUsername} placeholder="user@example.com" />
        </div>
        <div class="settings-form-row">
          <label for="notif-smtp-pass">Password</label>
          <input id="notif-smtp-pass" type="password" bind:value={notifSmtpPassword} placeholder={notifEditing ? 'Leave empty to keep current' : ''} />
        </div>
      </fieldset>
      <fieldset class="settings-fieldset">
        <legend>Addresses</legend>
        <div class="settings-form-row">
          <label for="notif-from">From <span class="settings-required">*</span></label>
          <input id="notif-from" type="email" bind:value={notifFromAddress} placeholder="noreply@example.com" required />
        </div>
        <div class="settings-form-row">
          <label for="notif-to">To <span class="settings-required">*</span></label>
          <input id="notif-to" type="email" bind:value={notifToAddress} placeholder="admin@example.com" required />
        </div>
      </fieldset>
    {:else}
      <div class="settings-form-row">
        <label for="notif-url">URL <span class="settings-required">*</span></label>
        <input id="notif-url" type="url" bind:value={notifUrl} placeholder={notifEditing ? 'Leave empty to keep current' : (notifChannel === 'slack' ? 'https://hooks.slack.com/services/T.../B.../xxx' : 'https://example.com/webhook')} required={!notifEditing} onblur={checkNotifUrl} oninput={checkNotifUrl} />
        {#if notifUrlError}<span class="field-error" role="alert">{notifUrlError}</span>{/if}
      </div>
      {#if notifChannel === 'webhook'}
        <div class="settings-form-row">
          <label for="notif-auth">Authorization header</label>
          <input id="notif-auth" type="text" bind:value={notifAuthHeader} placeholder={notifEditing ? 'Leave empty to keep current' : 'Bearer your-token'} onblur={checkNotifAuthHeader} oninput={checkNotifAuthHeader} />
          {#if notifAuthHeaderError}<span class="field-error" role="alert">{notifAuthHeaderError}</span>{/if}
          <span class="settings-form-hint">Optional - sent as Authorization header</span>
        </div>
      {/if}
    {/if}

    <fieldset class="settings-fieldset">
      <legend>Alert types</legend>
      <label>
        <input type="radio" name="notif-alert-scope" value={true} bind:group={notifAllAlerts} />
        All alert types, including ones added in later releases
      </label>
      <label>
        <input type="radio" name="notif-alert-scope" value={false} bind:group={notifAllAlerts} />
        Only the types ticked below
      </label>
      {#if !notifAllAlerts}
        <div class="settings-alert-select-all">
          <button type="button" class="settings-btn-link" onclick={() => setAllAlerts(true)}>Tick all</button>
          <span class="settings-separator">|</span>
          <button type="button" class="settings-btn-link" onclick={() => setAllAlerts(false)}>Untick all</button>
        </div>
        <div class="settings-alert-checkboxes">
          {#each ALERT_TYPE_CHOICES as choice (choice.label)}
            <label><input type="checkbox" bind:checked={notifAlerts[choice.label]} /> {choice.label}</label>
          {/each}
        </div>
      {/if}
    </fieldset>
    {#if notifError}
      <div class="settings-form-error" role="alert">{notifError}</div>
    {/if}
    <div class="settings-dialog-actions">
      <button class="btn btn-cancel" onclick={() => showNotifForm = false}>Cancel</button>
      <button class="btn btn-primary" onclick={saveNotification} disabled={notifSaving}>
        {notifSaving ? 'Saving...' : notifEditing ? 'Update' : 'Create'}
      </button>
    </div>
  </Modal>
{/if}

<!-- Delete notification confirm -->
{#if deletingNotif}
  <ConfirmDialog
    title="Delete Notification Channel"
    message="Are you sure you want to delete the {deletingNotif.channel} notification channel?"
    onconfirm={confirmDeleteNotif}
    oncancel={() => deletingNotif = null}
  />
{/if}
