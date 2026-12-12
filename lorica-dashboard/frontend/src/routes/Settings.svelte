<script lang="ts">
  import { onMount } from 'svelte';
  import {
    api,
    type GlobalSettingsResponse,
    type NotificationConfigResponse,
    type UserPreferenceResponse,
    type SecurityHeaderPreset,
    type DnsProviderResponse,
    type BuiltinSecurityPreset,
    type SettingsFieldBounds,
  } from '../lib/api';
  import { showToast } from '../lib/toast';
  import SettingsDnsProviders from '../components/settings/SettingsDnsProviders.svelte';
  import SettingsNotifications from '../components/settings/SettingsNotifications.svelte';
  import AppearanceTab from '../components/settings-tabs/AppearanceTab.svelte';
  import GlobalConfigTab from '../components/settings-tabs/GlobalConfigTab.svelte';
  import NetworkTab from '../components/settings-tabs/NetworkTab.svelte';
  import ObservabilityTab from '../components/settings-tabs/ObservabilityTab.svelte';
  import LogExportTab from '../components/settings-tabs/LogExportTab.svelte';
  import SecurityPresetsTab from '../components/settings-tabs/SecurityPresetsTab.svelte';
  import BanRulesTab from '../components/settings-tabs/BanRulesTab.svelte';
  import AiCrawlersTab from '../components/settings-tabs/AiCrawlersTab.svelte';
  import NotificationHistoryTab from '../components/settings-tabs/NotificationHistoryTab.svelte';
  import PreferencesTab from '../components/settings-tabs/PreferencesTab.svelte';
  import ExportImportTab from '../components/settings-tabs/ExportImportTab.svelte';
  import CertExportTab from '../components/settings-tabs/CertExportTab.svelte';
  import BinaryUpgradeTab from '../components/settings-tabs/BinaryUpgradeTab.svelte';
  import UsersAccessTab from '../components/settings-tabs/UsersAccessTab.svelte';
  import AutomationTokensTab from '../components/settings-tabs/AutomationTokensTab.svelte';
  import RouteProtectionRecordsTab from '../components/settings-tabs/RouteProtectionRecordsTab.svelte';
  import AdcsAuthorityTab from '../components/settings-tabs/AdcsAuthorityTab.svelte';
  import { canWriteRole, isSuperAdmin, isSuperAdminRole } from '../lib/auth';
  import { clusterStatus, isClustered, isReadOnlyNode } from '../lib/cluster';
  import { nodeLocalSettings } from '../lib/settings-access';
  import {
    applyTheme,
    currentTheme,
    saveTheme,
    themeFromPreference,
    themePreference,
    type Theme,
  } from '../lib/theme';
  import {
    SETTINGS_FORM_SECTIONS,
    SETTINGS_FORM_SECTION_NAMES,
    changedFields,
    rebaseForm,
    settingsPatch,
    settingsToForm,
    splitSettingsSchema,
    type SettingsForm,
    type SettingsFormField,
    type SettingsFormSection,
  } from '../lib/settings-form';

  // Global settings: the document as last loaded or saved, and the form
  // over it. Every section saves its own changed fields against
  // `settings` and nothing else (`lib/settings-form.ts`).
  let settings: GlobalSettingsResponse | null = $state(null);
  // Story 8.10 AC #7. Server-authoritative field bounds; empty until
  // loaded, so the child components fall back to their UI defaults.
  let settingsSchema = $state<SettingsFieldBounds>({});
  // The server's built-in presets, from the schema; null until read.
  let builtinPresets = $state<BuiltinSecurityPreset[] | null>(null);
  let settingsForm = $state<SettingsForm | null>(null);
  const baseline = $derived(settings ? settingsToForm(settings) : null);

  interface SectionSaveState {
    saving: boolean;
    error: string;
  }
  let sectionSave = $state(
    Object.fromEntries(
      SETTINGS_FORM_SECTION_NAMES.map((section) => [section, { saving: false, error: '' }]),
    ) as Record<SettingsFormSection, SectionSaveState>,
  );
  const dirty = $derived(
    Object.fromEntries(
      SETTINGS_FORM_SECTION_NAMES.map((section) => [
        section,
        settingsForm !== null &&
          baseline !== null &&
          changedFields(settingsForm, baseline, SETTINGS_FORM_SECTIONS[section]).length > 0,
      ]),
    ) as Record<SettingsFormSection, boolean>,
  );

  // Security header presets
  let customPresets: SecurityHeaderPreset[] = $state([]);

  // Notifications
  let notifications: NotificationConfigResponse[] = $state([]);

  // DNS Providers
  let dnsProviders: DnsProviderResponse[] = $state([]);

  // Preferences
  let preferences: UserPreferenceResponse[] = $state([]);

  // Notification history
  interface NotifEvent {
    alert_type: string;
    summary: string;
    timestamp: string;
    details: Record<string, string>;
  }
  let notifHistory: NotifEvent[] = $state([]);

  // Theme, stored on the server as the `theme` preference.
  let theme = $state<Theme>(currentTheme());

  // Collapsible sections
  const SECTIONS_KEY = 'lorica_settings_sections';
  const defaultSections: Record<string, boolean> = {
    appearance: true,
    global: true,
    network: true,
    observability: true,
    log_export: true,
    dns_providers: true,
    adcs_authority: true,
    notifications: true,
    presets: true,
    history: true,
    preferences: true,
    export: true,
    ban_rules: true,
    ai_crawlers: true,
    cert_export: true,
    binary_upgrade: true,
    users_access: true,
    automation_tokens: true,
    route_protection_records: true,
  };
  let expandedSections = $state<Record<string, boolean>>((() => {
    try {
      const saved = localStorage.getItem(SECTIONS_KEY);
      return saved ? { ...defaultSections, ...JSON.parse(saved) } : { ...defaultSections };
    } catch {
      return { ...defaultSections };
    }
  })());

  function toggleSection(key: string) {
    expandedSections[key] = !expandedSections[key];
    try {
      localStorage.setItem(SECTIONS_KEY, JSON.stringify(expandedSections));
    } catch {
      // Storage refused: the sections stay as toggled for this visit.
    }
  }

  // Page-wide `loading` covers the first load only. A later reload is
  // scoped to what changed, so it neither unmounts the sections (their
  // own state and timers) nor replaces an edit the operator has not
  // saved. Each list keeps its own load error, so a failed read shows
  // as a failure and not as an empty list.
  let loading = $state(true);
  let settingsLoadError = $state('');
  let notificationsError = $state('');
  let historyError = $state('');
  let dnsError = $state('');
  let preferencesError = $state('');

  async function loadSettings() {
    const [settingsRes, schemaRes] = await Promise.all([api.getSettings(), api.getSettingsSchema()]);
    if (schemaRes.data) {
      const parts = splitSettingsSchema(schemaRes.data);
      settingsSchema = parts.fields;
      builtinPresets = parts.builtinPresets;
      nodeLocalSettings.set(parts.nodeLocalFields);
    }
    if (settingsRes.error) {
      settingsLoadError = settingsRes.error.message;
    } else if (settingsRes.data) {
      settingsLoadError = '';
      adoptSettings(settingsRes.data);
    }
  }

  async function reloadNotifications() {
    const res = await api.listNotifications();
    if (res.error) {
      notificationsError = res.error.message;
    } else if (res.data) {
      notifications = res.data.notifications;
      notificationsError = '';
    }
  }

  async function reloadHistory() {
    const res = await api.notificationHistory();
    if (res.error) {
      historyError = res.error.message;
    } else if (res.data) {
      notifHistory = res.data.events;
      historyError = '';
    }
  }

  async function reloadDnsProviders() {
    const res = await api.listDnsProviders();
    if (res.error) {
      dnsError = res.error.message;
    } else if (res.data) {
      dnsProviders = res.data.dns_providers;
      dnsError = '';
    }
  }

  async function reloadPreferences() {
    const res = await api.listPreferences();
    if (res.error) {
      preferencesError = res.error.message;
      return;
    }
    if (res.data) {
      preferences = res.data.preferences;
      preferencesError = '';
      const stored = themePreference(res.data.preferences);
      const storedTheme = stored ? themeFromPreference(stored.value) : null;
      if (storedTheme) {
        theme = storedTheme;
        applyTheme(storedTheme);
      }
    }
  }

  /** Everything the page reads itself, after an import replaced it. */
  async function reloadAll() {
    await Promise.all([
      loadSettings(),
      reloadNotifications(),
      reloadHistory(),
      reloadDnsProviders(),
      reloadPreferences(),
    ]);
  }

  onMount(async () => {
    await reloadAll();
    loading = false;
  });

  // ---- Theme ----

  async function toggleTheme() {
    const next: Theme = theme === 'dark' ? 'light' : 'dark';
    theme = next;
    applyTheme(next);
    const res = await saveTheme(next, preferences);
    if (res.error) {
      showToast(`The theme could not be saved: ${res.error.message}`, 'error');
      return;
    }
    await reloadPreferences();
  }

  // ---- Settings ----

  /**
   * Take a document the server answered: it becomes the baseline, and
   * the form follows it except where the operator holds an unsaved edit.
   * `taken` are the fields the answering save wrote, which follow the
   * answer even though they differ from the old baseline.
   */
  function adoptSettings(next: GlobalSettingsResponse, taken: readonly SettingsFormField[] = []) {
    const previous = baseline;
    settings = next;
    customPresets = next.custom_security_presets ?? [];
    settingsForm =
      settingsForm !== null && previous !== null
        ? rebaseForm(settingsForm, previous, settingsToForm(next), taken)
        : settingsToForm(next);
  }

  async function saveSection(section: SettingsFormSection) {
    if (settingsForm === null || baseline === null) return;
    const fields = SETTINGS_FORM_SECTIONS[section];
    const patch = settingsPatch(settingsForm, baseline, fields);
    if (Object.keys(patch).length === 0) return;
    sectionSave[section] = { saving: true, error: '' };
    const res = await api.updateSettings(patch);
    if (res.error) {
      sectionSave[section] = { saving: false, error: res.error.message };
      showToast(`Failed to save settings: ${res.error.message}`, 'error');
      return;
    }
    if (res.data) adoptSettings(res.data, fields);
    sectionSave[section] = { saving: false, error: '' };
    showToast('Settings saved.', 'success');
  }
</script>

<div class="settings-page">
  <div class="page-header">
    <h1>Settings</h1>
  </div>

  <!--
    Settings has no node filter: every value is read from and written to
    this node. In a fleet, the page says which node that is and how its
    values relate to the others; each field carries its own scope badge.
  -->
  {#if isClustered($clusterStatus)}
    <p class="settings-scope-banner" role="note" data-testid="settings-node-banner">
      {#if $clusterStatus?.role === 'follower'}
        This node{$clusterStatus.node_name ? ` (${$clusterStatus.node_name})` : ''} is a follower. Its
        fleet-wide settings are replicated from the control plane{isReadOnlyNode($clusterStatus)
          ? "; its node-local settings are this node's own. Both are read-only here outside a break-glass window, the only way to change them on a follower."
          : ", which replaces a change made here at its next replication; its node-local settings are this node's own, and a change made to them in this break-glass window stays."}
      {:else}
        This node{$clusterStatus?.node_name ? ` (${$clusterStatus.node_name})` : ''} is the control plane. A
        fleet-wide setting saved here replicates to every follower; a node-local one applies to this node
        only.
      {/if}
    </p>
  {/if}

  {#if settingsLoadError}
    <div class="error-banner" role="alert">
      The settings could not be loaded: {settingsLoadError}.
      {#if settingsForm}
        The sections below show the values last read.
      {:else}
        Their sections are not shown, so nothing is saved over values this page never read.
      {/if}
    </div>
  {/if}

  {#if loading}
    <p class="loading">Loading settings...</p>
  {:else}
    <AppearanceTab
      {theme}
      expanded={expandedSections.appearance}
      toggleSection={() => toggleSection('appearance')}
      onToggleTheme={toggleTheme}
    />

    {#if settingsForm}
      <GlobalConfigTab
        bind:settingsForm
        schema={settingsSchema}
        expanded={expandedSections.global}
        toggleSection={() => toggleSection('global')}
        settingsSaving={sectionSave.global.saving}
        settingsError={sectionSave.global.error}
        dirty={dirty.global}
        onSave={() => saveSection('global')}
      />

      <NetworkTab
        bind:settingsForm
        schema={settingsSchema}
        expanded={expandedSections.network}
        toggleSection={() => toggleSection('network')}
        settingsSaving={sectionSave.network.saving}
        settingsError={sectionSave.network.error}
        dirty={dirty.network}
        onSave={() => saveSection('network')}
      />

      <ObservabilityTab
        bind:settingsForm
        schema={settingsSchema}
        scrapeTokenStored={settings?.prometheus_scrape_token != null}
        expanded={expandedSections.observability}
        toggleSection={() => toggleSection('observability')}
        settingsSaving={sectionSave.observability.saving}
        settingsError={sectionSave.observability.error}
        dirty={dirty.observability}
        onSave={() => saveSection('observability')}
      />

      <LogExportTab
        bind:settingsForm
        schema={settingsSchema}
        expanded={expandedSections.log_export}
        toggleSection={() => toggleSection('log_export')}
        settingsSaving={sectionSave.log_export.saving}
        settingsError={sectionSave.log_export.error}
        dirty={dirty.log_export}
        onSave={() => saveSection('log_export')}
      />

      <CertExportTab
        bind:settingsForm
        schema={settingsSchema}
        expanded={expandedSections.cert_export}
        toggleSection={() => toggleSection('cert_export')}
        settingsSaving={sectionSave.cert_export.saving}
        settingsError={sectionSave.cert_export.error}
        dirty={dirty.cert_export}
        onSave={() => saveSection('cert_export')}
      />
    {/if}

    <SecurityPresetsTab
      bind:customPresets
      {builtinPresets}
      expanded={expandedSections.presets}
      toggleSection={() => toggleSection('presets')}
      onSaved={(next) => adoptSettings(next)}
    />

    <BanRulesTab
      expanded={expandedSections.ban_rules}
      toggleSection={() => toggleSection('ban_rules')}
    />

    <AiCrawlersTab
      bind:settingsForm
      schema={settingsSchema}
      expanded={expandedSections.ai_crawlers}
      toggleSection={() => toggleSection('ai_crawlers')}
      settingsSaving={sectionSave.ai_crawlers.saving}
      settingsError={sectionSave.ai_crawlers.error}
      dirty={dirty.ai_crawlers}
      onSave={() => saveSection('ai_crawlers')}
    />

    <SettingsDnsProviders bind:dnsProviders loadError={dnsError} {expandedSections} {toggleSection} onReload={reloadDnsProviders} />

    <!--
      Every role sees it: reads are Viewer server-side. The tab gates
      its own writes (SuperAdmin), its test (Operator) and its follower
      notice, since the authority never leaves the control plane.
    -->
    <AdcsAuthorityTab
      expanded={expandedSections.adcs_authority}
      toggleSection={() => toggleSection('adcs_authority')}
    />

    <SettingsNotifications bind:notifications loadError={notificationsError} {expandedSections} {toggleSection} onReload={reloadNotifications} />

    <NotificationHistoryTab
      {notifHistory}
      loadError={historyError}
      expanded={expandedSections.history}
      toggleSection={() => toggleSection('history')}
    />

    <PreferencesTab
      {preferences}
      loadError={preferencesError}
      expanded={expandedSections.preferences}
      toggleSection={() => toggleSection('preferences')}
      onReload={reloadPreferences}
    />

    <ExportImportTab
      expanded={expandedSections.export}
      toggleSection={() => toggleSection('export')}
      onReload={reloadAll}
    />

    <BinaryUpgradeTab
      bind:settingsForm
      expanded={expandedSections.binary_upgrade}
      toggleSection={() => toggleSection('binary_upgrade')}
      settingsSaving={sectionSave.binary_upgrade.saving}
      settingsError={sectionSave.binary_upgrade.error}
      dirty={dirty.binary_upgrade}
      onSave={() => saveSection('binary_upgrade')}
    />

    <!--
      Automation tokens are credentials, so every verb on
      `/api/v1/automation/tokens` is SuperAdmin server-side and the
      whole section is hidden below that role rather than rendered
      empty.

      `isSuperAdmin` rather than `isSuperAdminRole`: the rows do not
      replicate and `follower_local_request` does not name this path,
      so a follower refuses these mutations. Offering a form the node
      will reject is worse than not offering it.
    -->
    {#if $isSuperAdmin}
      <AutomationTokensTab
        expanded={expandedSections.automation_tokens}
        toggleSection={() => toggleSection('automation_tokens')}
      />
    {/if}

    <!--
      Route protection records are Operator on both verbs server-side,
      so the section is hidden from a Viewer, whose listing the server
      refuses. `canWriteRole` rather than `canWrite` for the section: a
      follower answers the listing (empty, since records never
      replicate) and refuses the clear, which the tab gates on
      `canWrite` itself.
    -->
    {#if $canWriteRole}
      <RouteProtectionRecordsTab
        expanded={expandedSections.route_protection_records}
        toggleSection={() => toggleSection('route_protection_records')}
      />
    {/if}

    <!--
      Accounts are node-local: `replica.rs` never writes `users`, and
      `follower_local_request` names the `/api/v1/users` prefix. A
      follower whose only SuperAdmin credential is compromised must be
      able to rotate it without first opening a break-glass window.
    -->
    {#if $isSuperAdminRole}
      <UsersAccessTab
        bind:settingsForm
        schema={settingsSchema}
        passwordPolicy={settings
          ? { minLength: settings.password_min_length, requireComplexity: settings.password_require_complexity }
          : null}
        expanded={expandedSections.users_access}
        toggleSection={() => toggleSection('users_access')}
        settingsSaving={sectionSave.users_access.saving}
        settingsError={sectionSave.users_access.error}
        dirty={dirty.users_access}
        onSave={() => saveSection('users_access')}
      />
    {/if}
  {/if}
</div>

<style>
  .settings-page { max-width: none; }
</style>
