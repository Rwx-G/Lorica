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
  import ConfirmDialog from './ConfirmDialog.svelte';
  import GeneralTab from './route-tabs/GeneralTab.svelte';
  import RoutingTab from './route-tabs/RoutingTab.svelte';
  import TransformTab from './route-tabs/TransformTab.svelte';
  import CachingTab from './route-tabs/CachingTab.svelte';
  import SecurityTab from './route-tabs/SecurityTab.svelte';
  import ProtectionTab from './route-tabs/ProtectionTab.svelte';
  import UpstreamTab from './route-tabs/UpstreamTab.svelte';
  import Icon from './Icon.svelte';

  const dialogTitleId = $props.id();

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
    onsave: () => void;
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
    managedHint || (readOnly ? 'Read-only: your role, or this node being a fleet follower, does not allow editing routes here.' : ''),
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

  /**
   * Jump from the validation banner to the offending field: switch to
   * its tab, wait one animation frame for the tab to mount, then
   * scroll the field into view, focus it and flash its form group.
   * The validator names the field, because a required field left
   * empty shows no inline error until it is blurred. A row of a list
   * has no field id: the first `.field-error` or `.invalid` stands in.
   */
  function jumpToError(targetTab: string, field: string | null) {
    activeTab = targetTab;
    requestAnimationFrame(() => {
      if (!drawerEl) return;
      const byId = field ? document.getElementById(field) : null;
      const named = byId && drawerEl.contains(byId) ? byId : null;
      const shown = drawerEl.querySelector<HTMLElement>('.field-error, .invalid');
      const input = named ?? (shown?.classList.contains('field-error')
        ? (shown.previousElementSibling as HTMLElement | null)
        : shown);
      const target = input ?? shown;
      if (!target) return;
      target.scrollIntoView({ behavior: 'smooth', block: 'center' });
      input?.focus({ preventScroll: true });
      flash(target.closest<HTMLElement>('.form-group') ?? target);
    });
  }

  function flash(element: HTMLElement) {
    element.classList.remove('field-flash');
    // Restart the animation when the same field is shown twice.
    void element.offsetWidth;
    element.classList.add('field-flash');
    // The pulse ends by itself; the outline drawn instead under reduced
    // motion stays until the user moves on from the field.
    element.addEventListener('focusout', () => element.classList.remove('field-flash'), { once: true });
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
   * in the drawer (blue / cyan / purple / red / orange / slate /
   * teal / pink) so the header picks up the same colour language.
   */
  type Chip = { label: string; tone: 'blue' | 'cyan' | 'purple' | 'red' | 'orange' | 'slate' | 'teal' | 'pink' | 'green' };
  let summaryChips: Chip[] = $derived.by(() => {
    const chips: Chip[] = [];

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

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      handleClose();
    }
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

    if (editing) {
      const body = formStateToUpdateRequest(form);
      const res = await api.updateRoute(editing.id, body);
      if (res.error) {
        formError = res.error.message;
        // Route the operator to the offending tab when the backend
        // gives us an identifiable field name. Falls back to staying
        // put when the message doesn't map to a known field.
        const inferredTab = inferTabFromBackendError(res.error.message);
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
        if (inferredTab) jumpToError(inferredTab, null);
        formSubmitting = false;
        return;
      }
      showToast('Route created', 'success');
    }

    formSubmitting = false;
    onclose();
    onsave();
  }
</script>

{#if open}
  <div
    class="drawer-overlay"
    onkeydown={handleKeydown}
    role="dialog" aria-labelledby={dialogTitleId}
    aria-modal="true"
    tabindex="-1"
  >
    <!-- Backdrop: separate DOM branch so clicks don't interfere with drawer buttons (Svelte 5 event delegation) -->
    <div class="drawer-backdrop" role="presentation" onclick={handleClose} onkeydown={(e) => { if (e.key === 'Escape') handleClose(); }}></div>
    <div class="drawer" role="document" bind:this={drawerEl}>
      <!-- Header -->
      <div class="drawer-header">
        <div class="drawer-header-left">
          <div class="drawer-title-row">
            <h2 id={dialogTitleId}>{readOnly ? 'Route' : editing ? 'Edit Route' : 'New Route'}</h2>
            {#if form.hostname}
              <span class="hostname-preview">{form.hostname}{form.path_prefix !== '/' ? form.path_prefix : ''}</span>
            {/if}
          </div>
          {#if summaryChips.length > 0}
            <div class="summary-chips" aria-label="Effective configuration summary">
              {#each summaryChips as chip, i (i)}
                <span class="chip" data-tone={chip.tone}>{chip.label}</span>
              {/each}
            </div>
          {/if}
        </div>
        <div class="drawer-header-right">
          <button class="btn-close" onclick={handleClose} title="Close" aria-label="Close drawer">
            <Icon name="x" size={20} />
          </button>
        </div>
      </div>

      {#if lockedHint}
        <div class="managed-banner" role="note">{lockedHint}</div>
      {/if}

      {#if formError}
        <div class="form-error">{formError}</div>
      {/if}

      <!-- Tab bar -->
      <div class="tab-bar">
        {#each TABS as tab (tab.id)}
          <button
            class="tab-btn"
            class:active={activeTab === tab.id}
            aria-label={tabHasModifiedFields(tab.id) ? `${tab.label} (modified)` : tab.label}
            onclick={() => { activeTab = tab.id; }}
          >
            {tab.label}
            {#if tabHasModifiedFields(tab.id)}
              <span
                class="tab-dot"
                role="img"
                aria-label="has non-default values"
                title="This tab has non-default values"
              ></span>
            {/if}
          </button>
        {/each}
      </div>

      <!-- Tab content -->
      <fieldset class="drawer-body" disabled={lockedHint !== ''}>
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
      </fieldset>

      <!-- Footer -->
      <div class="drawer-footer">
        {#if riskyChanges.length > 0}
          <div class="risky-banner" role="note">
            <strong>Risky change{riskyChanges.length > 1 ? 's' : ''} before save:</strong>
            <ul>
              {#each riskyChanges as w, i (i)}
                <li>{w}</li>
              {/each}
            </ul>
          </div>
        {/if}
        {#if recordsNamed.length > 0 && !lockedHint}
          <div class="risky-banner" role="note">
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
        <div class="drawer-footer-actions">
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
        </div>
      </div>
    </div>
  </div>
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
  .drawer-overlay {
    position: fixed;
    inset: 0;
    z-index: 100;
    display: flex;
    justify-content: flex-end;
  }

  .drawer-backdrop {
    position: absolute;
    inset: 0;
    background: rgba(0, 0, 0, 0.5);
  }

  .drawer {
    position: relative;
    z-index: 1;
    /* clamp(min, preferred, max): 900px minimum on narrow screens,
       55 % of viewport for comfortable editing on full-HD and above,
       1280px hard cap so 4K screens do not drown the form in
       whitespace. */
    width: clamp(900px, 55vw, 1280px);
    max-width: 100vw;
    height: 100vh;
    background: var(--color-bg-card);
    border-left: 1px solid var(--color-border);
    display: flex;
    flex-direction: column;
    animation: slide-in 0.25s ease-out;
  }

  @keyframes slide-in {
    from { transform: translateX(100%); }
    to { transform: translateX(0); }
  }

  .drawer-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 1rem 1.5rem;
    border-bottom: 1px solid var(--color-border);
    flex-shrink: 0;
  }

  .drawer-header-left {
    display: flex;
    flex-direction: column;
    gap: 0.375rem;
    min-width: 0;
    flex: 1;
  }

  .drawer-title-row {
    display: flex;
    align-items: baseline;
    gap: 1rem;
    min-width: 0;
  }

  .drawer-header-left h2 {
    margin: 0;
    white-space: nowrap;
  }

  .hostname-preview {
    font-size: 0.8125rem;
    color: var(--color-text-muted);
    font-family: var(--mono);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* Summary chips: a compact, colour-coded read-out of the route's
     effective configuration. Stays visible regardless of the active
     tab so an operator can tell at a glance "this route has WAF
     blocking, GeoIP deny FR, and a 301 redirect" without clicking
     through each tab. */
  .summary-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3125rem;
    max-width: 100%;
  }

  .chip {
    display: inline-block;
    padding: 0.125rem 0.5rem;
    border-radius: 9999px;
    font-size: 0.6875rem;
    font-weight: 600;
    line-height: 1.4;
    white-space: nowrap;
    border: 1px solid transparent;
  }

  .chip[data-tone='blue']   { color: #3b82f6; background: rgba(59,  130, 246, 0.12); border-color: rgba(59,  130, 246, 0.25); }
  .chip[data-tone='green']  { color: #10b981; background: rgba(16,  185, 129, 0.12); border-color: rgba(16,  185, 129, 0.25); }
  .chip[data-tone='purple'] { color: #8b5cf6; background: rgba(139, 92,  246, 0.12); border-color: rgba(139, 92,  246, 0.25); }
  .chip[data-tone='cyan']   { color: #06b6d4; background: rgba(6,   182, 212, 0.12); border-color: rgba(6,   182, 212, 0.25); }
  .chip[data-tone='red']    { color: #ef4444; background: rgba(239, 68,  68,  0.12); border-color: rgba(239, 68,  68,  0.25); }
  .chip[data-tone='orange'] { color: #f59e0b; background: rgba(245, 158, 11,  0.12); border-color: rgba(245, 158, 11,  0.25); }
  .chip[data-tone='slate']  { color: #64748b; background: rgba(100, 116, 139, 0.12); border-color: rgba(100, 116, 139, 0.25); }
  .chip[data-tone='teal']   { color: #14b8a6; background: rgba(20,  184, 166, 0.12); border-color: rgba(20,  184, 166, 0.25); }
  .chip[data-tone='pink']   { color: #ec4899; background: rgba(236, 72,  153, 0.12); border-color: rgba(236, 72,  153, 0.25); }

  .drawer-header-right {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    flex-shrink: 0;
  }

  .btn-close {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 2rem;
    height: 2rem;
    border: none;
    border-radius: 0.375rem;
    background: none;
    color: var(--color-text-muted);
    cursor: pointer;
    transition: background-color 0.15s, color 0.15s;
  }

  .btn-close:hover {
    background: var(--color-bg-hover);
    color: var(--color-text);
  }

  .form-error {
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid var(--color-red);
    border-radius: 0.375rem;
    color: var(--color-red);
    padding: 0.5rem 0.75rem;
    font-size: 0.8125rem;
    margin: 0.75rem 1.5rem 0;
    flex-shrink: 0;
  }

  /* Horizontally scrollable tab bar with a right-edge fade to hint
     at off-screen tabs. The CSS mask keeps ~1.5rem of tab area
     faded, nudging the user to scroll right when they don't see
     the rule / canary / rewrite tabs that were added in v1.3.0. */
  .tab-bar {
    display: flex;
    gap: 0;
    padding: 0 1.5rem;
    border-bottom: 1px solid var(--color-border);
    overflow-x: auto;
    flex-shrink: 0;
    scrollbar-width: thin;
    mask-image: linear-gradient(
      to right,
      black 0,
      black calc(100% - 2rem),
      transparent 100%
    );
    -webkit-mask-image: linear-gradient(
      to right,
      black 0,
      black calc(100% - 2rem),
      transparent 100%
    );
  }

  .tab-btn {
    position: relative;
    padding: 0.75rem 1rem;
    border: none;
    background: none;
    color: var(--color-text-muted);
    font-size: 0.8125rem;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    border-bottom: 2px solid transparent;
    transition: color 0.15s, border-color 0.15s;
  }

  .tab-btn:hover {
    color: var(--color-text);
  }

  .tab-btn.active {
    color: var(--color-primary);
    border-bottom-color: var(--color-primary);
  }

  /* Tab-dot visual. The primary-colour fill signals "modified" to
     sighted users; the 1px outer ring keeps the dot visible when
     color perception alone is not enough (contrast + forced-colors
     modes, WCAG 1.4.1). Screen readers read the paired aria-label
     on both the button and the dot itself. */
  .tab-dot {
    position: absolute;
    top: 0.5rem;
    right: 0.25rem;
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--color-primary);
    box-shadow: 0 0 0 1px var(--color-bg-card);
    outline: 1px solid var(--color-primary);
    outline-offset: 0;
  }

  .drawer-body {
    flex: 1;
    overflow-y: auto;
    padding: 1.5rem;
    /* It is a fieldset so a managed route can disable every control in
       one attribute; undo the UA fieldset chrome. */
    border: none;
    margin: 0;
    min-width: 0;
  }

  .managed-banner {
    background: var(--color-primary-subtle);
    border: 1px solid var(--color-primary);
    border-radius: 0.375rem;
    color: var(--color-primary);
    padding: 0.5rem 0.75rem;
    font-size: 0.8125rem;
    line-height: 1.4;
    margin: 0.75rem 1.5rem 0;
    flex-shrink: 0;
  }

  .drawer-footer {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
    padding: 1rem 1.5rem;
    border-top: 1px solid var(--color-border);
    flex-shrink: 0;
  }

  .drawer-footer-actions {
    display: flex;
    justify-content: flex-end;
    gap: 0.75rem;
  }

  /* Risky-change warn banner. Shown above the Save button so an
     operator reads the warning before clicking Update. Lists each
     risky change (LB algo change, TLS cert swap, WAF disabled, mTLS
     required turned on) as a bullet so the blast radius is explicit. */
  .risky-banner {
    padding: 0.625rem 0.875rem;
    background: rgba(245, 158, 11, 0.08);
    border-left: 3px solid var(--color-orange, #f59e0b);
    border-radius: 0 0.25rem 0.25rem 0;
    font-size: 0.8125rem;
    color: var(--color-text);
    line-height: 1.45;
  }
  .risky-banner strong { display: block; color: var(--color-text-heading); margin-bottom: 0.25rem; }
  .risky-banner ul { margin: 0; padding-left: 1.125rem; }
  .risky-banner li { margin-bottom: 0.25rem; }
  .risky-banner li:last-child { margin-bottom: 0; }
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
  .validation-banner strong { color: var(--color-red); }
  .validation-banner span { flex: 1; min-width: 0; }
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

  @media (max-width: 960px) {
    .drawer {
      width: 100vw;
    }
  }
</style>
