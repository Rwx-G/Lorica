<script lang="ts">
  import {
    api,
    type ChannelDeliveries,
    type NotificationConfigResponse,
  } from '../../lib/api';
  import { formatDateTime } from '../../lib/format';
  import ConfirmDialog from '../ConfirmDialog.svelte';
  import { showToast } from '../../lib/toast';
  import { validateUrl } from '../../lib/validators';
  import { SMTP_DEFAULT_PORT, type SmtpEncryption } from '../../lib/smtp';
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

  // What each channel's sends achieved on this node, re-read whenever
  // the list is; a read that fails leaves the columns empty rather than
  // hiding the channels.
  let deliveries = $state<ReadonlyMap<string, ChannelDeliveries>>(new Map());
  let deliveriesSince = $state<string | null>(null);
  $effect(() => {
    if (notifications.length === 0) return;
    void api.notificationDeliveries().then((res) => {
      deliveries = new Map((res.data?.channels ?? []).map((channel) => [channel.id, channel]));
      deliveriesSince = res.data?.since ?? null;
    });
  });

  // Notification form state
  let showNotifForm = $state(false);
  let notifEditing: NotificationConfigResponse | null = $state(null);
  let notifChannel = $state('email');
  let notifEnabled = $state(true);
  let notifConfig = $state('');
  // Email fields
  let notifSmtpHost = $state('');
  // `null` sends no port, so the notifier picks the one that goes with
  // the encryption; a fixed default here would override that.
  let notifSmtpPort = $state<number | null>(null);
  let notifSmtpEncryption = $state<SmtpEncryption>('starttls');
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

  // The API answers a read with every stored secret replaced by this
  // mask, and on a write restores the stored value for a key that
  // carries it. It refuses the mask for a key the stored config does
  // not hold, so the form sends it only for a secret the channel has.
  const SECRET_MASK = '********';
  type SecretField = 'smtp_password' | 'url' | 'auth_header';
  let storedChannel = $state<string | null>(null);
  let storedSecrets = $state<Record<SecretField, boolean>>({ smtp_password: false, url: false, auth_header: false });
  // Omitting a secret key on a write clears it; these say so on purpose.
  let clearSmtpPassword = $state(false);
  let clearAuthHeader = $state(false);

  /** Whether leaving `field` empty keeps the secret the channel holds. */
  function keepsSecret(field: SecretField): boolean {
    return notifEditing !== null && storedChannel === notifChannel && storedSecrets[field];
  }

  /** Every field back to a new channel's value, so nothing of the channel opened before survives. */
  function resetForm() {
    notifChannel = 'email';
    notifEnabled = true;
    notifConfig = '';
    notifSmtpHost = '';
    notifSmtpPort = null;
    notifSmtpEncryption = 'starttls';
    notifSmtpUsername = '';
    notifSmtpPassword = '';
    notifFromAddress = '';
    notifToAddress = '';
    notifUrl = '';
    notifAuthHeader = '';
    notifUrlError = null;
    notifAuthHeaderError = null;
    storedChannel = null;
    storedSecrets = { smtp_password: false, url: false, auth_header: false };
    clearSmtpPassword = false;
    clearAuthHeader = false;
    notifStoredAlertTypes = [];
    notifAllAlerts = true;
    setAllAlerts(false);
    notifError = '';
  }

  function openNotifCreate() {
    notifEditing = null;
    resetForm();
    showNotifForm = true;
  }

  function openNotifEdit(nc: NotificationConfigResponse) {
    notifEditing = nc;
    resetForm();
    notifChannel = nc.channel;
    notifEnabled = nc.enabled;
    notifConfig = nc.config;
    storedChannel = nc.channel;

    try {
      const cfg = JSON.parse(nc.config);
      storedSecrets = {
        smtp_password: cfg.smtp_password === SECRET_MASK,
        url: cfg.url === SECRET_MASK,
        auth_header: cfg.auth_header === SECRET_MASK,
      };
      if (nc.channel === 'email') {
        notifSmtpHost = cfg.smtp_host || '';
        notifSmtpPort = typeof cfg.smtp_port === 'number' ? cfg.smtp_port : null;
        // Pre-v1.5.2 configs omit this field : default to starttls
        // so the drawer reflects the real transport behaviour.
        notifSmtpEncryption = (cfg.smtp_encryption === 'tls' || cfg.smtp_encryption === 'none')
          ? cfg.smtp_encryption
          : 'starttls';
        notifSmtpUsername = cfg.smtp_username || '';
        notifFromAddress = cfg.from_address || '';
        notifToAddress = cfg.to_address || '';
      }
    } catch {
      notifError = 'The stored configuration could not be read: enter the channel settings again.';
    }

    // Populate alert type checkboxes
    notifStoredAlertTypes = [...(nc.alert_types || [])];
    notifAllAlerts = subscribesToAll(notifStoredAlertTypes);
    notifAlerts = Object.fromEntries(
      ALERT_TYPE_CHOICES.map((choice) => [choice.label, choiceSelected(choice, notifStoredAlertTypes)]),
    );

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

  /**
   * Why the channel settings cannot be saved, or `''`. The dialog has
   * no `<form>`, so the inputs' own `required`, `min` and `max` never
   * run: the checks live here. Addresses are only checked for an `@`;
   * the server parses them, display names included.
   */
  function configError(): string {
    if (notifChannel === 'email') {
      if (notifSmtpHost.trim() === '') return 'SMTP host is required';
      const port = notifSmtpPort;
      if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) {
        return 'SMTP port must be a whole number from 1 to 65535';
      }
      if (!notifFromAddress.includes('@')) return 'From must be an email address';
      if (!notifToAddress.includes('@')) return 'To must be an email address';
      return '';
    }
    if (notifUrl.trim() === '') return keepsSecret('url') ? '' : 'URL is required';
    checkNotifUrl();
    if (notifUrlError) return `URL ${notifUrlError}`;
    if (notifChannel === 'webhook') {
      checkNotifAuthHeader();
      if (notifAuthHeaderError) return `Authorization header ${notifAuthHeaderError}`;
    }
    return '';
  }

  async function saveNotification() {
    notifError = configError();
    if (notifError) return;
    const alertArr = alertTypesToSave();
    if (alertArr === null) {
      notifError = 'Tick at least one alert type, or choose "All alert types". To receive nothing, untick Enabled.';
      return;
    }
    notifSaving = true;

    // An empty secret field keeps the stored secret only when there is
    // one; otherwise, or when the operator asked to remove it, the key
    // is left out, which the API stores as "no secret".
    let configObj: Record<string, unknown>;
    if (notifChannel === 'email') {
      configObj = {
        smtp_host: notifSmtpHost,
        smtp_encryption: notifSmtpEncryption,
        from_address: notifFromAddress,
        to_address: notifToAddress,
      };
      if (notifSmtpPort !== null) configObj.smtp_port = notifSmtpPort;
      if (notifSmtpUsername) configObj.smtp_username = notifSmtpUsername;
      if (notifSmtpPassword && !clearSmtpPassword) configObj.smtp_password = notifSmtpPassword;
      else if (keepsSecret('smtp_password') && !clearSmtpPassword) configObj.smtp_password = SECRET_MASK;
    } else {
      configObj = { url: notifUrl.trim() || SECRET_MASK };
      if (notifChannel === 'webhook') {
        if (notifAuthHeader && !clearAuthHeader) configObj.auth_header = notifAuthHeader;
        else if (keepsSecret('auth_header') && !clearAuthHeader) configObj.auth_header = SECRET_MASK;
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
          <table class="settings-table settings-table-wide">
            <thead>
              <tr>
                <th>Channel</th>
                <th>Alert Types</th>
                <th>Enabled</th>
                <th title={deliveriesSince ? `Recorded on this node since ${formatDateTime(deliveriesSince)}` : undefined}>Last delivered</th>
                <th>Last failure</th>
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
                  {#if true}
                    {@const delivery = deliveries.get(nc.id)}
                    <td data-testid="channel-last-success">{delivery ? formatDateTime(delivery.last_success_at) : '-'}</td>
                    <td data-testid="channel-last-failure">
                      {#if delivery?.last_failure_at}
                        {formatDateTime(delivery.last_failure_at)}{delivery.last_failure_class ? ` (${delivery.last_failure_class})` : ''}
                      {:else}
                        {delivery ? 'never' : '-'}
                      {/if}
                    </td>
                  {/if}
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
            <option value="starttls">STARTTLS (port {SMTP_DEFAULT_PORT.starttls})</option>
            <option value="tls">Implicit TLS / SMTPS (port {SMTP_DEFAULT_PORT.tls})</option>
            <option value="none">None (plaintext, port {SMTP_DEFAULT_PORT.none})</option>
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
          <input id="notif-smtp-port" type="number" bind:value={notifSmtpPort} placeholder={String(SMTP_DEFAULT_PORT[notifSmtpEncryption])} min="1" max="65535" />
          <span class="settings-form-hint">Leave empty to use port {SMTP_DEFAULT_PORT[notifSmtpEncryption]}, the default for the selected encryption; set one only when your relay listens elsewhere.</span>
        </div>
        <div class="settings-form-row">
          <label for="notif-smtp-user">Username</label>
          <input id="notif-smtp-user" type="text" bind:value={notifSmtpUsername} placeholder="user@example.com" />
        </div>
        <div class="settings-form-row">
          <label for="notif-smtp-pass">Password</label>
          <input id="notif-smtp-pass" type="password" bind:value={notifSmtpPassword} placeholder={keepsSecret('smtp_password') ? 'Leave empty to keep current' : ''} disabled={clearSmtpPassword} />
          {#if keepsSecret('smtp_password')}
            <label>
              <input type="checkbox" bind:checked={clearSmtpPassword} onchange={() => { notifSmtpPassword = ''; }} />
              Remove the stored password
            </label>
          {/if}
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
        <input id="notif-url" type="url" bind:value={notifUrl} placeholder={keepsSecret('url') ? 'Leave empty to keep current' : (notifChannel === 'slack' ? 'https://hooks.slack.com/services/T.../B.../xxx' : 'https://example.com/webhook')} required={!keepsSecret('url')} onblur={checkNotifUrl} oninput={checkNotifUrl} />
        {#if notifUrlError}<span class="field-error" role="alert">{notifUrlError}</span>{/if}
      </div>
      {#if notifChannel === 'webhook'}
        <div class="settings-form-row">
          <label for="notif-auth">Authorization header</label>
          <input id="notif-auth" type="text" bind:value={notifAuthHeader} placeholder={keepsSecret('auth_header') ? 'Leave empty to keep current' : 'Bearer your-token'} disabled={clearAuthHeader} onblur={checkNotifAuthHeader} oninput={checkNotifAuthHeader} />
          {#if notifAuthHeaderError}<span class="field-error" role="alert">{notifAuthHeaderError}</span>{/if}
          {#if keepsSecret('auth_header')}
            <label>
              <input type="checkbox" bind:checked={clearAuthHeader} onchange={() => { notifAuthHeader = ''; notifAuthHeaderError = null; }} />
              Remove the stored Authorization header
            </label>
          {/if}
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
