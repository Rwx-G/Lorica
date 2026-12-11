<script lang="ts">
  import { untrack } from 'svelte';
  import type { RouteResponse, BackendResponse, CertificateResponse, SecurityHeaderPreset, RouteProtectionRecord } from '../lib/api';
  import { api } from '../lib/api';
  import { canWrite } from '../lib/auth';
  import { navigate } from '../lib/router';
  import {
    type RouteFormState,
    ROUTE_DEFAULTS,
    TAB_FIELDS,
    routeToFormState,
    formStateToCreateRequest,
    formStateToUpdateRequest,
    getModifiedFields,
    validateRouteFormWithTab,
    inferTabFromBackendError,
    protectionRecordsNaming,
  } from '../lib/route-form';
  import { showToast } from '../lib/toast';
  import { managedEditHint } from '../lib/managed-by';
  import { readOnlyHint, revealField, type DrawerChip, type DrawerTab } from '../lib/drawer';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import Drawer from './Drawer.svelte';
  import GeneralTab from './route-tabs/GeneralTab.svelte';
  import RoutingTab from './route-tabs/RoutingTab.svelte';
  import TransformTab from './route-tabs/TransformTab.svelte';
  import CachingTab from './route-tabs/CachingTab.svelte';
  import SecurityTab from './route-tabs/SecurityTab.svelte';
  import ProtectionTab from './route-tabs/ProtectionTab.svelte';
  import UpstreamTab from './route-tabs/UpstreamTab.svelte';

  // Former standalone tabs (HeadersTab, CorsTab, TimeoutsTab) have
  // been absorbed as inline subsections and their files deleted.
  // Still-alive tab components that live as embedded panels inside
  // RoutingTab / TransformTab: CanaryTab, HeaderRulesTab, PathRulesTab,
  // ResponseRewriteTab. They are imported by their parent tab, not
  // registered here.

  interface Props {
    open: boolean;
    editing: RouteResponse | null;
    backends: BackendResponse[];
    certificates: CertificateResponse[];
    importedFields?: Set<string>;
    /** Open the route to read it: every control disabled, no Save. */
    readOnly?: boolean;
    /** Reloads the list; awaited before the drawer closes, so the list it reveals is the saved one. */
    onsave: () => void | Promise<void>;
    onclose: () => void;
  }

  let { open, editing, backends, certificates = $bindable(), importedFields, readOnly = false, onsave, onclose }: Props = $props();

  let form: RouteFormState = $state({ ...ROUTE_DEFAULTS });
  let formError = $state('');
  let formSubmitting = $state(false);
  let customPresets: SecurityHeaderPreset[] = $state([]);
  let builtinPresetNames: string[] = $state([]);
  let protectionRecords: RouteProtectionRecord[] = $state([]);
  let activeTab = $state('general');
  let initialFormJson = $state('');

  const TABS = [
    { id: 'general', label: 'General' },
    { id: 'routing', label: 'Routing' },
    { id: 'transform', label: 'Transform' },
    { id: 'cache', label: 'Cache' },
    { id: 'security', label: 'Security' },
    { id: 'protection', label: 'Protection' },
    { id: 'upstream', label: 'Upstream' },
  ];

  // Live validation: re-runs every time `form` changes. `message` is
  // the error (empty when the form is clean), `tab` is the offending
  // tab id so the pre-save banner can name the section the user
  // needs to jump to. Used for both the Save-button disabled state
  // and the inline banner above the footer actions.
  let liveValidation = $derived(validateRouteFormWithTab(form));

  // A route the automation API owns opens read-only: every control
  // inside the body is disabled through the fieldset and Save is
  // refused, whatever path opened the drawer (Story 10.4 AC #8).
  let managedHint: string = $derived(editing?.managed_by ? managedEditHint(editing.managed_by) : '');
  // Why the controls are disabled, when they are.
  let lockedHint: string = $derived(
    managedHint || (readOnly ? readOnlyHint('routes') : ''),
  );

  // The automation route protection records this save would clear or
  // narrow: an operator's write of an enabled route clears a record for
  // the names it serves (Settings > Route protection records).
  let recordsNamed: RouteProtectionRecord[] = $derived(
    form.enabled ? protectionRecordsNaming(protectionRecords, form) : [],
  );
  function tabLabel(id: string | null): string {
    if (!id) return '';
    const t = TABS.find((x) => x.id === id);
    return t?.label ?? id;
  }

  let drawerEl: HTMLElement | undefined = $state();
  /** The tab a server refusal was attributed to, until the next save. */
  let refusedTab: string | null = $state(null);

  /**
   * Jump from the validation banner to the offending field: switch to
   * its tab, then bring the field into view once the tab has mounted.
   * The validator names the field, because a required field left
   * empty shows no inline error until it is blurred.
   */
  function jumpToError(targetTab: string, field: string | null) {
    activeTab = targetTab;
    if (drawerEl) revealField(drawerEl, field);
  }

  // Reset form when drawer opens - untrack body so form/editing changes
  // don't re-trigger this effect (would reset activeTab on every keystroke)
  $effect(() => {
    if (open) {
      untrack(() => {
        if (editing) {
          form = routeToFormState(editing);
        } else {
          form = { ...ROUTE_DEFAULTS, backend_ids: [] };
        }
        initialFormJson = JSON.stringify(form);
        formError = '';
        refusedTab = null;
        formSubmitting = false;
        activeTab = 'general';
        // Fetch custom security header presets
        api.getSettings().then((res) => {
          if (res.data) {
            customPresets = res.data.custom_security_presets ?? [];
          }
        });
        // The built-in preset names, as the API publishes them.
        api.getSettingsSchema().then((res) => {
          builtinPresetNames = (res.data?.builtin_security_presets ?? []).map((p) => p.name);
        });
        // Records are an Operator read; a session that cannot write
        // cannot save either, so it has nothing to be warned about.
        protectionRecords = [];
        if (!readOnly && $canWrite) {
          api.listRouteProtectionRecords().then((res) => {
            protectionRecords = res.data?.records ?? [];
          });
        }
      });
    }
  });

  // Track unsaved changes (derived - no side effects)
  let hasUnsavedChanges = $derived(open && initialFormJson ? JSON.stringify(form) !== initialFormJson : false);

  let modifiedFields: Set<string> = $derived(getModifiedFields(form));

  /**
   * Flag changes that have a large blast radius if saved by mistake.
   * Displayed as a warn banner above the footer's Save button so the
   * operator reads "you are about to do X to a live route" before
   * clicking. Empty list (or create mode) = no banner.
   *
   * Resolves UXUI.md finding #18.
   */
  let riskyChanges: string[] = $derived.by(() => {
    if (!editing) return [];
    const warnings: string[] = [];

    if (form.load_balancing !== editing.load_balancing) {
      warnings.push(
        `Load balancing algorithm: ${editing.load_balancing} -> ${form.load_balancing}. Breaks sticky affinity for existing sessions.`,
      );
    }
    if ((form.certificate_id || '') !== (editing.certificate_id || '')) {
      const before = editing.certificate_id ? 'a TLS cert' : 'HTTP only';
      const after = form.certificate_id ? 'a different TLS cert' : 'HTTP only';
      warnings.push(
        `TLS certificate: ${before} -> ${after}. Clients may see a handshake error during rollout.`,
      );
    }
    if (editing.waf_enabled && !form.waf_enabled) {
      warnings.push(
        'WAF disabled: incoming traffic is no longer inspected against the rule set, and its findings stop feeding the global WAF auto-ban.',
      );
    }
    const initialMtlsRequired = Boolean(editing.mtls?.required);
    if (!initialMtlsRequired && form.mtls_required && form.mtls_ca_cert_pem.trim()) {
      warnings.push(
        'mTLS required just turned on: clients without a valid client certificate will be rejected with 496.',
      );
    }
    return warnings;
  });

  /**
   * Summary chips rendered in the drawer header, right under the
   * hostname preview. Each chip is one derived fact about the route
   * so an operator can tell at a glance which features are armed
   * without clicking into the tabs. Resolves finding #14.
   *
   * Tones map to the palette used for subsection accents elsewhere
   * in the drawer so the header picks up the same colour language.
   */
  let summaryChips: DrawerChip[] = $derived.by(() => {
    const chips: DrawerChip[] = [];

    // TLS
    if (form.certificate_id) {
      chips.push({ label: form.force_https ? 'TLS (forced)' : 'TLS', tone: 'green' });
    }

    // Terminal responses (short-circuit proxy)
    if (form.redirect_to || form.redirect_hostname) {
      chips.push({ label: 'Redirect', tone: 'pink' });
    }
    if (form.return_status) {
      chips.push({ label: `Returns ${form.return_status}`, tone: 'pink' });
    }

    // Routing decorations
    if (form.sticky_session) {
      chips.push({ label: 'Sticky', tone: 'cyan' });
    }
    if (form.traffic_splits.length > 0) {
      const total = form.traffic_splits.reduce((s, t) => s + (t.weight_percent || 0), 0);
      chips.push({ label: `Split ${total}%`, tone: 'cyan' });
    }
    if (form.header_rules.length > 0) {
      chips.push({ label: `${form.header_rules.length} header rule${form.header_rules.length > 1 ? 's' : ''}`, tone: 'purple' });
    }
    if (form.path_rules.length > 0) {
      chips.push({ label: `${form.path_rules.length} path rule${form.path_rules.length > 1 ? 's' : ''}`, tone: 'orange' });
    }
    if (form.mirror_backend_ids.length > 0) {
      chips.push({ label: `Mirror ${form.mirror_sample_percent}%`, tone: 'slate' });
    }

    // Security
    if (form.waf_enabled) {
      chips.push({
        label: form.waf_mode === 'blocking' ? 'WAF blocking' : 'WAF detect',
        tone: 'red',
      });
    }
    if (form.basic_auth_username && (form.basic_auth_password || form.basic_auth_has_password)) {
      chips.push({ label: 'Basic auth', tone: 'cyan' });
    }
    if (form.forward_auth_address) {
      chips.push({ label: 'Forward auth', tone: 'teal' });
    }
    if (form.mtls_ca_cert_pem.trim()) {
      chips.push({
        label: form.mtls_required ? 'mTLS required' : 'mTLS optional',
        tone: 'slate',
      });
    }

    // Protection
    if (form.rate_limit_capacity && Number(form.rate_limit_capacity) > 0) {
      chips.push({
        label: `Rate ${form.rate_limit_refill_per_sec}/s`,
        tone: 'blue',
      });
    }
    if (form.geoip_mode && form.geoip_countries.trim()) {
      const countries = form.geoip_countries
        .split(/[,\s]+/)
        .filter((c) => c.length > 0);
      const preview = countries.slice(0, 2).join(',');
      const more = countries.length > 2 ? `+${countries.length - 2}` : '';
      chips.push({
        label: `GeoIP ${form.geoip_mode === 'denylist' ? 'deny' : 'allow'} ${preview}${more}`,
        tone: 'orange',
      });
    }
    if (form.bot_enabled) {
      const mode =
        form.bot_mode === 'javascript'
          ? `JS(${form.bot_pow_difficulty})`
          : form.bot_mode === 'captcha'
            ? 'Captcha'
            : 'Cookie';
      chips.push({ label: `Bot ${mode}`, tone: 'pink' });
    }

    // Cache
    if (form.cache_enabled) {
      chips.push({ label: `Cache ${form.cache_ttl_s}s`, tone: 'cyan' });
    }

    // Transform (compression is the smallest flag worth surfacing)
    if (form.compression_enabled) {
      chips.push({ label: form.compression_encodings.join(' / ') || 'compression', tone: 'teal' });
    }

    return chips;
  });

  function tabHasModifiedFields(tabId: string): boolean {
    const fields = TAB_FIELDS[tabId];
    if (!fields) return false;
    return fields.some((f) => modifiedFields.has(f));
  }

  // The tab holding an error: the server's refusal once a save is
  // refused, otherwise the live validation's.
  let errorTab: string | null = $derived(refusedTab ?? (readOnly ? null : liveValidation.tab));

  let drawerTabs: DrawerTab[] = $derived(
    TABS.map((t) => ({
      ...t,
      error: t.id === errorTab,
      dot: tabHasModifiedFields(t.id) ? 'This tab has non-default values' : undefined,
    })),
  );

  let hostnamePreview = $derived(
    form.hostname ? `${form.hostname}${form.path_prefix !== '/' ? form.path_prefix : ''}` : '',
  );

  // Confirmation modal for discarding unsaved changes. Replaces the
  // previous `window.confirm` which broke theming and A11y.
  let showUnsavedConfirm = $state(false);

  function handleClose() {
    if (hasUnsavedChanges) {
      showUnsavedConfirm = true;
      return;
    }
    onclose();
  }

  function confirmDiscardAndClose() {
    showUnsavedConfirm = false;
    onclose();
  }

  async function handleSubmit() {
    if (lockedHint) {
      formError = lockedHint;
      return;
    }
    const { message, tab } = validateRouteFormWithTab(form);
    if (message) {
      formError = message;
      // Auto-switch to the tab that owns the offending field so the
      // user doesn't have to hunt for it. Falls back to staying put
      // when the validator couldn't attribute the error.
      if (tab && tab !== activeTab) {
        activeTab = tab;
      }
      return;
    }
    formSubmitting = true;
    formError = '';
    refusedTab = null;

    if (editing) {
      const body = formStateToUpdateRequest(form);
      const res = await api.updateRoute(editing.id, body);
      if (res.error) {
        formError = res.error.message;
        // Route the operator to the offending tab when the backend
        // gives us an identifiable field name. Falls back to staying
        // put when the message doesn't map to a known field.
        const inferredTab = inferTabFromBackendError(res.error.message);
        refusedTab = inferredTab;
        if (inferredTab) jumpToError(inferredTab, null);
        formSubmitting = false;
        return;
      }
      showToast('Route updated', 'success');
    } else {
      const body = formStateToCreateRequest(form);
      const res = await api.createRoute(body);
      if (res.error) {
        formError = res.error.message;
        const inferredTab = inferTabFromBackendError(res.error.message);
        refusedTab = inferredTab;
        if (inferredTab) jumpToError(inferredTab, null);
        formSubmitting = false;
        return;
      }
      showToast('Route created', 'success');
    }

    await onsave();
    formSubmitting = false;
    onclose();
  }
</script>

{#if open}
  <Drawer
    title={readOnly ? 'Route' : editing ? 'Edit Route' : 'New Route'}
    preview={hostnamePreview}
    chips={summaryChips}
    {lockedHint}
    error={formError}
    tabs={drawerTabs}
    bind:activeTab
    risks={riskyChanges}
    bind:panel={drawerEl}
    onclose={handleClose}
  >
    {#if activeTab === 'general'}
      <GeneralTab bind:form={form} editing={!!editing} {importedFields} />
    {:else if activeTab === 'routing'}
      <RoutingTab bind:form={form} {backends} bind:certificates {importedFields} />
    {:else if activeTab === 'transform'}
      <TransformTab bind:form={form} {importedFields} />
    {:else if activeTab === 'cache'}
      <CachingTab bind:form={form} {importedFields} routeId={readOnly ? null : editing?.id ?? null} />
    {:else if activeTab === 'security'}
      <SecurityTab bind:form={form} {importedFields} {customPresets} {builtinPresetNames} {backends} initialMtlsCaCertPem={editing?.mtls?.ca_cert_pem ?? ''} />
    {:else if activeTab === 'protection'}
      <ProtectionTab bind:form={form} {importedFields} routeId={editing?.id ?? null} />
    {:else if activeTab === 'upstream'}
      <UpstreamTab bind:form={form} {importedFields} />
    {/if}

    {#snippet footerNotes()}
      {#if recordsNamed.length > 0 && !lockedHint}
        <div class="drawer-note" role="note">
          <strong>Route protection record{recordsNamed.length > 1 ? 's' : ''}:</strong>
          Saving this route clears {recordsNamed.length > 1 ? `${recordsNamed.length} records` : 'the record'} an
          automation token's deletion left on
          {recordsNamed.map((r) => r.hostname).join(', ')}, for the names and paths
          this route serves.
          <button type="button" class="link-button" onclick={() => { onclose(); navigate('/settings'); }}>Review in Settings</button>
        </div>
      {/if}
      {#if liveValidation.message && !readOnly}
        <div class="validation-banner" role="alert">
          <strong>Fix before saving:</strong>
          <span>{liveValidation.message}</span>
          {#if liveValidation.tab}
            <button
              type="button"
              class="validation-banner-jump"
              onclick={() => { if (liveValidation.tab) jumpToError(liveValidation.tab, liveValidation.field); }}
            >{liveValidation.tab !== activeTab ? `Go to ${tabLabel(liveValidation.tab)}` : 'Show'}</button>
          {/if}
        </div>
      {/if}
    {/snippet}

    {#snippet actions()}
      <button class="btn btn-cancel" onclick={handleClose}>{readOnly ? 'Close' : 'Cancel'}</button>
      {#if !readOnly}
        <button
          class="btn btn-primary"
          disabled={formSubmitting || liveValidation.message !== '' || managedHint !== ''}
          title={managedHint ? managedHint : liveValidation.message ? liveValidation.message : ''}
          onclick={handleSubmit}
        >
          {formSubmitting ? 'Saving...' : editing ? 'Update' : 'Create'}
        </button>
      {/if}
    {/snippet}
  </Drawer>
{/if}

{#if showUnsavedConfirm}
  <ConfirmDialog
    title="Discard Unsaved Changes"
    message="You have unsaved edits in this drawer. Closing now will lose them."
    confirmLabel="Discard"
    confirmStyle="danger"
    onconfirm={confirmDiscardAndClose}
    oncancel={() => { showUnsavedConfirm = false; }}
  />
{/if}

<style>
  .link-button {
    border: none;
    background: none;
    padding: 0;
    color: var(--color-primary);
    text-decoration: underline;
    cursor: pointer;
    font-size: inherit;
  }

  .validation-banner {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.5rem 0.75rem;
    margin-bottom: 0.5rem;
    background: var(--color-red-subtle, rgba(220, 38, 38, 0.08));
    border-left: 3px solid var(--color-red);
    border-radius: 0 0.25rem 0.25rem 0;
    font-size: 0.8125rem;
    color: var(--color-text);
    line-height: 1.4;
  }
  .validation-banner strong { flex-shrink: 0; color: var(--color-red); }
  /* A message can quote a long hostname or pattern with no break
     opportunity: it wraps anywhere rather than pushing the button out. */
  .validation-banner span { flex: 1; min-width: 0; overflow-wrap: anywhere; }
  .validation-banner-jump {
    flex-shrink: 0;
    padding: 0.25rem 0.625rem;
    border: 1px solid var(--color-red);
    background: transparent;
    color: var(--color-red);
    border-radius: 0.25rem;
    cursor: pointer;
    font-size: 0.75rem;
    font-weight: 500;
  }
  .validation-banner-jump:hover { background: var(--color-red); color: var(--color-bg); }
</style>
